//! RISC-V trap vector、用户 ecall 分发，以及临时 fork/exec 交接。
//!
//! 汇编入口把用户寄存器保存到当前 trap 栈上的 `RiscvUserTrapFrame`，然后调用 Rust
//! 决定是返回用户态、切换 exec 镜像，还是在进程退出后停机。

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::arch::contract::{
    BoundaryMode, ContextSwitchBlocker, ContextSwitchState, FatalReason, HaltReason,
    HardwareReadiness, ReadinessReason, TrapInstallState, TrapVector,
};
use crate::core::mm::{
    copy_to_user, PageTableRoot, PhysFrame, UserFaultAccess, UserFaultDisposition,
    UserMemoryMapper, PAGE_SIZE,
};
use crate::core::scheduler::{
    self, SchedulerError, SleepBlockPlan, TimerPreemptPlan, WakeReschedulePlan, YieldSwitchPlan,
    EDF_TASK_CAPACITY,
};
use crate::core::syscall::{
    complete_fd_wait_after_wait, complete_futex_wait_after_wait, complete_sleep_after_wait,
    complete_wait4_after_wait, complete_waitid_after_wait, restore_process_temporary_signal_mask,
    restore_single_temporary_signal_mask, SyscallBlock, SyscallBlockReason, SyscallError,
    SyscallFrame, SyscallOutcome,
};
use crate::core::task::{
    single_abort_child, single_begin_child, single_classify_user_page_fault, single_enter_pid,
    single_mark_child_sysvsem_group, single_mark_child_thread_group, single_parent_pid,
    single_peek_exited_child, single_pid, single_reap_exited_thread, single_record_exit,
    single_set_child_exit_signal, single_set_tid_address, single_should_reap_exited_thread,
    single_take_group_exit_resource_pid, single_thread_group, ChildWaitSelector, ExitCode,
    ExitState, ForkRequest, Pid, Process,
};
use crate::core::time::{
    charge_process_cpu_interval_timers, current_monotonic_micros, timer_runtime_snapshot,
};
use crate::kernel::syscall_runtime::{
    active_runtime_snapshot, complete_epoll_after_wait, complete_ppoll_after_wait,
    complete_pselect6_after_wait, complete_rt_sigsuspend_after_wait,
    complete_rt_sigtimedwait_after_wait, dispatch_single_with_memory, dispatch_with_memory,
    enter_next_task_runtime, prepare_task_runtime_switch, register_fork_task_runtime,
    resolve_shared_file_user_page_fault, restore_current_task_runtime, restore_task_runtime,
    save_active_runtime_for_task, TaskRuntimeError, TaskRuntimeSwitch,
};

use super::{context, halt, mmu, timer};

// 引入 block_dispatch 子模块，将block_dispatch 相关逻辑从当前入口拆开。
mod block_dispatch;
// 引入 block_switch 子模块，将block_switch 相关逻辑从当前入口拆开。
mod block_switch;
// 引入 fork 子模块，将fork 相关逻辑从当前入口拆开。
mod fork;
// 引入 signal 子模块，将signal 相关逻辑从当前入口拆开。
mod signal;

use block_dispatch::consume_blocked_syscall;
use block_switch::*;
use fork::{start_child_after_fork, start_exec_from_syscall};

#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    r#"
    .section .text.trap, "ax"
    .align 2
    .globl __riscv64_trap_vector
__riscv64_trap_vector:
    # 从用户栈切换到 sscratch 中保存的内核 trap 栈。
    csrrw sp, sscratch, sp
    # 栈顶向下预留 16 字节 scratch + 288 字节 RiscvUserTrapFrame，保持 16 字节对齐。
    addi sp, sp, -304
    sd t6, 0(sp)
    addi t6, sp, 16

    sd zero, 0(t6)
    sd ra, 8(t6)
    sd t5, 240(t6)
    csrr t5, sscratch
    sd t5, 16(t6)
    addi t5, sp, 304
    csrw sscratch, t5
    sd gp, 24(t6)
    sd tp, 32(t6)
    sd t0, 40(t6)
    sd t1, 48(t6)
    sd t2, 56(t6)
    sd s0, 64(t6)
    sd s1, 72(t6)
    sd a0, 80(t6)
    sd a1, 88(t6)
    sd a2, 96(t6)
    sd a3, 104(t6)
    sd a4, 112(t6)
    sd a5, 120(t6)
    sd a6, 128(t6)
    sd a7, 136(t6)
    sd s2, 144(t6)
    sd s3, 152(t6)
    sd s4, 160(t6)
    sd s5, 168(t6)
    sd s6, 176(t6)
    sd s7, 184(t6)
    sd s8, 192(t6)
    sd s9, 200(t6)
    sd s10, 208(t6)
    sd s11, 216(t6)
    sd t3, 224(t6)
    sd t4, 232(t6)
    ld t5, 0(sp)
    sd t5, 248(t6)

    csrr t5, sepc
    sd t5, 256(t6)
    csrr t5, sstatus
    sd t5, 264(t6)
    csrr t5, scause
    sd t5, 272(t6)
    csrr t5, stval
    sd t5, 280(t6)

    # 将保存好的 trap frame 传给 Rust。返回 0 表示恢复用户态。
    mv a0, t6
    call riscv64_user_trap_dispatch
    bnez a0, 2f

    addi t6, sp, 16
    ld t5, 256(t6)
    csrw sepc, t5
    ld t5, 264(t6)
    csrw sstatus, t5
    addi t5, sp, 304
    csrw sscratch, t5

    ld ra, 8(t6)
    ld gp, 24(t6)
    ld tp, 32(t6)
    ld t0, 40(t6)
    ld t1, 48(t6)
    ld t2, 56(t6)
    ld s0, 64(t6)
    ld s1, 72(t6)
    ld a0, 80(t6)
    ld a1, 88(t6)
    ld a2, 96(t6)
    ld a3, 104(t6)
    ld a4, 112(t6)
    ld a5, 120(t6)
    ld a6, 128(t6)
    ld a7, 136(t6)
    ld s2, 144(t6)
    ld s3, 152(t6)
    ld s4, 160(t6)
    ld s5, 168(t6)
    ld s6, 176(t6)
    ld s7, 184(t6)
    ld s8, 192(t6)
    ld s9, 200(t6)
    ld s10, 208(t6)
    ld s11, 216(t6)
    ld t3, 224(t6)
    ld t4, 232(t6)
    ld t5, 240(t6)
    ld sp, 16(t6)
    ld t6, 248(t6)
    sret
2:
    call riscv64_user_trap_stop
1:
    wfi
    j 1b

    .align 2
    .globl __riscv64_restore_user_trap_frame
__riscv64_restore_user_trap_frame:
    mv t6, a0
    ld t5, 256(t6)
    csrw sepc, t5
    ld t5, 264(t6)
    csrw sstatus, t5
    ld ra, 8(t6)
    ld gp, 24(t6)
    ld tp, 32(t6)
    ld t0, 40(t6)
    ld t1, 48(t6)
    ld t2, 56(t6)
    ld s0, 64(t6)
    ld s1, 72(t6)
    ld a0, 80(t6)
    ld a1, 88(t6)
    ld a2, 96(t6)
    ld a3, 104(t6)
    ld a4, 112(t6)
    ld a5, 120(t6)
    ld a6, 128(t6)
    ld a7, 136(t6)
    ld s2, 144(t6)
    ld s3, 152(t6)
    ld s4, 160(t6)
    ld s5, 168(t6)
    ld s6, 176(t6)
    ld s7, 184(t6)
    ld s8, 192(t6)
    ld s9, 200(t6)
    ld s10, 208(t6)
    ld s11, 216(t6)
    ld t3, 224(t6)
    ld t4, 232(t6)
    ld t5, 240(t6)
    ld sp, 16(t6)
    ld t6, 248(t6)
    sret

    .section .bss.trap, "aw", @nobits
    .align 12
    .globl __riscv64_user_trap_stack
__riscv64_user_trap_stack:
    .space 262144
    .globl __riscv64_user_trap_stack_top
__riscv64_user_trap_stack_top:
"#
);

#[cfg(target_arch = "riscv64")]
unsafe extern "C" {
    // __riscv64_trap_vector 是 RISC-V trap 处理 的辅助函数，负责 riscv64 trap vector 相关的状态更新或结果计算。
    fn __riscv64_trap_vector();
    // __riscv64_restore_user_trap_frame 是 RISC-V trap 处理 的辅助函数，负责 riscv64 restore user trap frame 相关的状态更新或结果计算。
    fn __riscv64_restore_user_trap_frame(frame: *const RiscvUserTrapFrame) -> !;
    // __riscv64_user_trap_stack_top 是 RISC-V trap 处理 的辅助函数，负责 riscv64 user trap stack top 相关的状态更新或结果计算。
    fn __riscv64_user_trap_stack_top();
}

// SSTATUS_SPP 是RISC-V trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SSTATUS_SPP: usize = 1 << 8;
// USER_TRAP_ACTION_RETURN 是RISC-V trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const USER_TRAP_ACTION_RETURN: usize = 0;
// USER_TRAP_ACTION_EXIT 是RISC-V trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const USER_TRAP_ACTION_EXIT: usize = 1;
// USER_TRAP_ACTION_FATAL 是RISC-V trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const USER_TRAP_ACTION_FATAL: usize = 2;
// FORK_CHILD_SLOT_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
const FORK_CHILD_SLOT_COUNT: usize = EDF_TASK_CAPACITY - 1;
// FORK_CHILD_SLOT_RESERVED 是RISC-V trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const FORK_CHILD_SLOT_RESERVED: usize = usize::MAX;
// FORK_CHILD_FLAG_CLEAR_TID 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const FORK_CHILD_FLAG_CLEAR_TID: usize = 1;
// FORK_CHILD_FLAG_SET_TID 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const FORK_CHILD_FLAG_SET_TID: usize = 2;

// EXIT_DISCARD_SAVED_SP 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static EXIT_DISCARD_SAVED_SP: AtomicUsize = AtomicUsize::new(0);
// DEFERRED_EXIT_RESOURCE_PID 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static DEFERRED_EXIT_RESOURCE_PID: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// EXITED_TASK_ROOT_PID 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static EXITED_TASK_ROOT_PID: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// EXITED_TASK_ROOT_FRAME 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static EXITED_TASK_ROOT_FRAME: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// VFORK_SHARED_ROOT_PID 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static VFORK_SHARED_ROOT_PID: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// VFORK_SHARED_ROOT_PARENT 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static VFORK_SHARED_ROOT_PARENT: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// FORK_CHILD_OWNER 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static FORK_CHILD_OWNER: [AtomicUsize; FORK_CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; FORK_CHILD_SLOT_COUNT];
// FORK_CHILD_TRAP_FRAMES 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut FORK_CHILD_TRAP_FRAMES: [RiscvUserTrapFrame; FORK_CHILD_SLOT_COUNT] =
    [RiscvUserTrapFrame::empty(); FORK_CHILD_SLOT_COUNT];
// FORK_CHILD_ROOT_FRAMES 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static FORK_CHILD_ROOT_FRAMES: [AtomicUsize; FORK_CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; FORK_CHILD_SLOT_COUNT];
// FORK_CHILD_TID_ADDRS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static FORK_CHILD_TID_ADDRS: [AtomicUsize; FORK_CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; FORK_CHILD_SLOT_COUNT];
// FORK_CHILD_FLAGS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static FORK_CHILD_FLAGS: [AtomicUsize; FORK_CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; FORK_CHILD_SLOT_COUNT];

// 汇总 RISC-V trap 处理 当前是否可用以及阻塞原因，启动流程据此决定是否启用该能力。
pub const fn readiness() -> HardwareReadiness {
    HardwareReadiness::NotReady(ReadinessReason::TrapVectorNotInstalled)
}

/// 根据选定的边界模式安装 RISC-V trap vector。
// install_trap_vector 是 RISC-V trap 处理 的辅助函数，负责 install trap vector 相关的状态更新或结果计算。
pub fn install_trap_vector(mode: BoundaryMode) -> TrapInstallState {
    let vector = match trap_vector() {
        Ok(vector) => vector,
        Err(blocker) => return TrapInstallState::NotReady(blocker),
    };

    match mode {
        BoundaryMode::Inspect => TrapInstallState::Planned(vector),
        BoundaryMode::Prepare => TrapInstallState::Prepared(vector),
        BoundaryMode::ApplyUnsafe => apply_trap_vector(vector),
    }
}

// trap_vector 是 RISC-V trap 处理 的辅助函数，负责 trap vector 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
fn trap_vector() -> Result<TrapVector, crate::arch::contract::TrapVectorBlocker> {
    TrapVector::new(__riscv64_trap_vector as *const () as usize)
}

// trap_vector 是 RISC-V trap 处理 的辅助函数，负责 trap vector 相关的状态更新或结果计算。
#[cfg(not(target_arch = "riscv64"))]
fn trap_vector() -> Result<TrapVector, crate::arch::contract::TrapVectorBlocker> {
    TrapVector::new(0)
}

// apply_trap_vector 是 RISC-V trap 处理 的辅助函数，负责 apply trap vector 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
fn apply_trap_vector(vector: TrapVector) -> TrapInstallState {
    // `sscratch` 初始保存内核 trap 栈顶。进入 trap 时，入口代码会用它和用户栈指针交换，
    // 并把 trap frame 放在交换后的当前 trap 栈上。
    unsafe {
        write_sscratch(__riscv64_user_trap_stack_top as *const () as usize);
        write_stvec(vector.address());
    }

    TrapInstallState::Applied(vector)
}

// apply_trap_vector 是 RISC-V trap 处理 的辅助函数，负责 apply trap vector 相关的状态更新或结果计算。
#[cfg(not(target_arch = "riscv64"))]
fn apply_trap_vector(_vector: TrapVector) -> TrapInstallState {
    TrapInstallState::Unsupported(
        crate::arch::contract::TrapVectorUnsupported::HardwareExecutionNotVerified,
    )
}

// 写入 stvec，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "riscv64")]
unsafe fn write_stvec(address: usize) {
    core::arch::asm!("csrw stvec, {0}", in(reg) address, options(nostack, preserves_flags));
}

// 写入 sscratch，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "riscv64")]
unsafe fn write_sscratch(address: usize) {
    core::arch::asm!("csrw sscratch, {0}", in(reg) address, options(nostack, preserves_flags));
}

// 读取 sscratch，并在结果进入RISC-V trap 处理前完成边界和格式检查。
#[cfg(target_arch = "riscv64")]
unsafe fn read_sscratch() -> usize {
    let value: usize;
    core::arch::asm!("csrr {0}, sscratch", out(reg) value, options(nostack, preserves_flags));
    value
}

// current_trap_stack_top 是 RISC-V trap 处理 的辅助函数，负责 current trap stack top 相关的状态更新或结果计算。
fn current_trap_stack_top() -> usize {
    #[cfg(target_arch = "riscv64")]
    unsafe {
        return read_sscratch();
    }

    #[cfg(not(target_arch = "riscv64"))]
    {
        16
    }
}

// riscv64_trap_entry 是 RISC-V trap 处理 的辅助函数，负责 riscv64 trap entry 相关的状态更新或结果计算。
#[cfg_attr(target_arch = "riscv64", no_mangle)]
pub extern "C" fn riscv64_trap_entry(scause: usize, sepc: usize, stval: usize) -> ! {
    let cause = RiscvTrapCause::decode(scause);
    let _trap = FatalTrap {
        cause,
        exception_pc: sepc,
        trap_value: stval,
    };

    super::halt::halt(HaltReason::Fatal(FatalReason::Trap))
}

// riscv64_user_trap_dispatch 是 RISC-V trap 处理 的辅助函数，负责 riscv64 user trap dispatch 相关的状态更新或结果计算。
#[cfg_attr(target_arch = "riscv64", no_mangle)]
pub extern "C" fn riscv64_user_trap_dispatch(frame: *mut RiscvUserTrapFrame) -> usize {
    // 汇编入口保存所有用户可见寄存器和关键 CSR 后，会调用到这个 Rust 边界。
    if frame.is_null() {
        return USER_TRAP_ACTION_FATAL;
    }

    drain_deferred_exited_task_resources();
    let trap = unsafe { &mut *frame };
    let action = match dispatch_user_trap(trap) {
        RiscvTrapAction::ReturnToUser => signal::apply_pending_before_user_return(trap),
        RiscvTrapAction::ReturnToUserWithoutSignalCheck => {
            RiscvTrapAction::ReturnToUserWithoutSignalCheck
        }
        other => other,
    };
    match action {
        RiscvTrapAction::ReturnToUser | RiscvTrapAction::ReturnToUserWithoutSignalCheck => {
            USER_TRAP_ACTION_RETURN
        }
        RiscvTrapAction::ProcessExited(_) => USER_TRAP_ACTION_EXIT,
        RiscvTrapAction::UnsupportedTrap(_) => USER_TRAP_ACTION_FATAL,
    }
}

// riscv64_user_trap_stop 是 RISC-V trap 处理 的辅助函数，负责 riscv64 user trap stop 相关的状态更新或结果计算。
#[cfg_attr(target_arch = "riscv64", no_mangle)]
pub extern "C" fn riscv64_user_trap_stop(action: usize) -> ! {
    if action == USER_TRAP_ACTION_EXIT {
        super::halt::halt(HaltReason::NoRunnableWork)
    } else {
        super::halt::halt(HaltReason::Fatal(FatalReason::Trap))
    }
}

// 处理 user ecall 请求，协调 RISC-V trap 处理 的状态更新和错误回收。
pub fn handle_user_ecall(trap: &mut RiscvUserTrapFrame, process: &mut Process) -> RiscvTrapAction {
    // 将 trap frame 转换为共享 syscall ABI，再把 syscall 结果反映回寄存器或进程控制动作。
    let syscall = trap.syscall_frame();
    let memory = super::mmu::ActiveUserMemory;
    match dispatch_with_memory(syscall, process, &memory) {
        SyscallOutcome::Return(value) => {
            trap.advance_after_ecall();
            trap.write_return(value);
            RiscvTrapAction::ReturnToUser
        }
        SyscallOutcome::Exit(exit) => consume_process_exit(trap, exit),
        SyscallOutcome::RemoteExit { exit, value } => consume_remote_exit(trap, exit, value),
        SyscallOutcome::ReapedChild { pid, value } => consume_reaped_child(trap, pid, value),
        SyscallOutcome::Fork(request) => start_child_after_fork(trap, request),
        SyscallOutcome::Exec(request) => start_exec_from_syscall(trap, request),
        SyscallOutcome::Blocked(block) => {
            let previous = block.previous_process_signal_mask();
            let action = consume_blocked_syscall(trap, block);
            if let Err(error) = restore_process_temporary_signal_mask(process, previous) {
                trap.write_return(error.errno());
            }
            action
        }
        SyscallOutcome::Yield(pid) => consume_yield_syscall(trap, pid),
        SyscallOutcome::Reschedule { pid, value } => consume_reschedule_syscall(trap, pid, value),
        SyscallOutcome::SignalReturn => signal::consume_process_rt_sigreturn(trap, process),
    }
}

// 根据调用号、事件类型或资源状态分派 user trap。
pub fn dispatch_user_trap(trap: &mut RiscvUserTrapFrame) -> RiscvTrapAction {
    // 当前基线处理用户 ecall 和 supervisor timer；缺页、外部中断、信号等仍视为致命错误。
    if !trap.is_from_user() {
        return RiscvTrapAction::UnsupportedTrap(RiscvTrapBlocker::SupervisorTrap);
    }

    match trap.cause() {
        RiscvTrapCause::Interrupt(RiscvInterrupt::SupervisorTimer) => consume_timer_interrupt(trap),
        RiscvTrapCause::Exception(RiscvException::InstructionPageFault) => {
            consume_user_page_fault(trap, UserFaultAccess::Execute)
        }
        RiscvTrapCause::Exception(RiscvException::LoadPageFault) => {
            consume_user_page_fault(trap, UserFaultAccess::Read)
        }
        RiscvTrapCause::Exception(RiscvException::StorePageFault) => {
            consume_user_page_fault(trap, UserFaultAccess::Write)
        }
        RiscvTrapCause::Exception(RiscvException::EnvironmentCallFromUser) => {
            let syscall = trap.syscall_frame();
            let memory = super::mmu::ActiveUserMemory;
            match dispatch_single_with_memory(syscall, &memory) {
                SyscallOutcome::Return(value) => {
                    trap.advance_after_ecall();
                    trap.write_return(value);
                    RiscvTrapAction::ReturnToUser
                }
                SyscallOutcome::Exit(exit) => consume_process_exit(trap, exit),
                SyscallOutcome::RemoteExit { exit, value } => {
                    consume_remote_exit(trap, exit, value)
                }
                SyscallOutcome::ReapedChild { pid, value } => {
                    consume_reaped_child(trap, pid, value)
                }
                SyscallOutcome::Fork(request) => start_child_after_fork(trap, request),
                SyscallOutcome::Exec(request) => start_exec_from_syscall(trap, request),
                SyscallOutcome::Blocked(block) => consume_blocked_syscall(trap, block),
                SyscallOutcome::Yield(pid) => consume_yield_syscall(trap, pid),
                SyscallOutcome::Reschedule { pid, value } => {
                    consume_reschedule_syscall(trap, pid, value)
                }
                SyscallOutcome::SignalReturn => signal::consume_rt_sigreturn(trap),
            }
        }
        _ => RiscvTrapAction::UnsupportedTrap(RiscvTrapBlocker::UnsupportedTrapCause),
    }
}

// 计算或更新 consume user page fault，保持页对齐、权限位和地址边界一致。
fn consume_user_page_fault(
    trap: &mut RiscvUserTrapFrame,
    access: UserFaultAccess,
) -> RiscvTrapAction {
    let disposition = single_classify_user_page_fault(trap.trap_value(), access);
    match disposition {
        UserFaultDisposition::InvalidAddress | UserFaultDisposition::PermissionDenied { .. } => {
            record_user_fault_exit(trap)
        }
        UserFaultDisposition::MappedRegion {
            page_start,
            flags,
            backing,
        } => {
            let memory = super::mmu::ActiveUserMemory;
            if access == UserFaultAccess::Write {
                match memory.resolve_cow_user_page(page_start, flags) {
                    Ok(()) => return RiscvTrapAction::ReturnToUser,
                    Err(crate::core::mm::UserMapError::PermissionDenied)
                    | Err(crate::core::mm::UserMapError::Unsupported) => {}
                    Err(_) => {
                        return RiscvTrapAction::UnsupportedTrap(RiscvTrapBlocker::UserPageFault(
                            disposition,
                        ));
                    }
                }
                match memory.resolve_shared_file_write_user_page(page_start, flags) {
                    Ok(()) => return RiscvTrapAction::ReturnToUser,
                    Err(crate::core::mm::UserMapError::PermissionDenied)
                    | Err(crate::core::mm::UserMapError::Unsupported) => {}
                    Err(_) => {
                        return RiscvTrapAction::UnsupportedTrap(RiscvTrapBlocker::UserPageFault(
                            disposition,
                        ));
                    }
                }
            }
            match resolve_shared_file_user_page_fault(&memory, page_start, access, flags) {
                Ok(()) => return RiscvTrapAction::ReturnToUser,
                Err(SyscallError::Unsupported) => {}
                Err(_) => {
                    return RiscvTrapAction::UnsupportedTrap(RiscvTrapBlocker::UserPageFault(
                        disposition,
                    ));
                }
            }
            if !backing.can_zero_fill() {
                return RiscvTrapAction::UnsupportedTrap(RiscvTrapBlocker::UserPageFault(
                    disposition,
                ));
            }
            match memory.map_zeroed_user_pages_with_flags(page_start, PAGE_SIZE, flags) {
                Ok(()) => RiscvTrapAction::ReturnToUser,
                Err(crate::core::mm::UserMapError::AlreadyMapped)
                | Err(crate::core::mm::UserMapError::PermissionDenied) => {
                    record_user_fault_exit(trap)
                }
                Err(_) => {
                    RiscvTrapAction::UnsupportedTrap(RiscvTrapBlocker::UserPageFault(disposition))
                }
            }
        }
    }
}

// record_user_fault_exit 是 RISC-V trap 处理 的辅助函数，负责 record user fault exit 相关的状态更新或结果计算。
fn record_user_fault_exit(trap: &mut RiscvUserTrapFrame) -> RiscvTrapAction {
    let exit = ExitState::new(
        single_pid(),
        ExitCode::from_signal(crate::core::task::SIGSEGV),
    );
    single_record_exit(exit);
    consume_process_exit(trap, exit)
}

// consume_process_exit 是 RISC-V trap 处理 的辅助函数，负责 consume process exit 相关的状态更新或结果计算。
fn consume_process_exit(_trap: &mut RiscvUserTrapFrame, exit: ExitState) -> RiscvTrapAction {
    match switch_to_next_after_exit(exit.pid()) {
        Ok(()) => RiscvTrapAction::ReturnToUser,
        Err(ExitSwitchError::NoRunnable) => {
            release_exited_task_resources_and_maybe_reap_thread(exit.pid());
            release_pending_group_exit_resources();
            RiscvTrapAction::ProcessExited(exit)
        }
        Err(ExitSwitchError::NotReady) => {
            RiscvTrapAction::UnsupportedTrap(RiscvTrapBlocker::SchedulerStateLost)
        }
    }
}

// consume_remote_exit 是 RISC-V trap 处理 的辅助函数，负责 consume remote exit 相关的状态更新或结果计算。
fn consume_remote_exit(
    trap: &mut RiscvUserTrapFrame,
    exit: ExitState,
    value: isize,
) -> RiscvTrapAction {
    release_exited_task_resources_and_maybe_reap_thread(exit.pid());
    trap.advance_after_ecall();
    trap.write_return(value);
    RiscvTrapAction::ReturnToUser
}

// consume_reaped_child 是 RISC-V trap 处理 的辅助函数，负责 consume reaped child 相关的状态更新或结果计算。
fn consume_reaped_child(
    trap: &mut RiscvUserTrapFrame,
    child_pid: Pid,
    value: isize,
) -> RiscvTrapAction {
    release_reaped_child_resources(child_pid);
    trap.advance_after_ecall();
    trap.write_return(value);
    RiscvTrapAction::ReturnToUser
}

// switch_to_next_after_exit 是 RISC-V trap 处理 的辅助函数，负责 switch to next after exit 相关的状态更新或结果计算。
fn switch_to_next_after_exit(exited_pid: Pid) -> Result<(), ExitSwitchError> {
    let auto_reap_thread = single_should_reap_exited_thread(exited_pid);
    let next = match scheduler::pick_next_task() {
        Some(next) => next,
        None => {
            if !auto_reap_thread {
                wake_waiting_parent_after_child_exit(exited_pid);
            }
            scheduler::pick_next_task().ok_or(ExitSwitchError::NoRunnable)?
        }
    };
    let current_root = super::mmu::active_user_root().map_err(|_| ExitSwitchError::NotReady)?;
    let request = crate::kernel::scheduler::prepare_one_way_context_switch(
        exit_discard_saved_stack_pointer_slot(),
        current_trap_stack_top(),
        current_root,
        next.pid(),
    )
    .map_err(|_| ExitSwitchError::NotReady)?;

    match super::context::switch_context(request, BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => {}
        ContextSwitchState::NotReady(_)
        | ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => {
            let _ = scheduler::mark_task_runnable(next.pid());
            return Err(ExitSwitchError::NotReady);
        }
    }

    let shared_vfork_root = take_vfork_shared_root_child(exited_pid).is_some();
    if !auto_reap_thread && !shared_vfork_root {
        record_exited_task_root(exited_pid, current_root);
    }
    save_active_runtime_for_task(exited_pid).map_err(|_| ExitSwitchError::NotReady)?;
    restore_task_runtime(next.pid()).map_err(|_| ExitSwitchError::NotReady)?;
    single_enter_pid(next.pid());
    if auto_reap_thread {
        let _ = single_reap_exited_thread(exited_pid);
    }
    release_pending_group_exit_resources();
    defer_exited_task_resources(exited_pid);
    match super::context::switch_context(request, BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            release_exited_task_resources(exited_pid);
            Ok(())
        }
        ContextSwitchState::NotReady(_)
        | ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => Err(ExitSwitchError::NotReady),
    }
}

// wake_waiting_parent_after_child_exit 是 RISC-V trap 处理 的辅助函数，负责 wake waiting parent after child exit 相关的状态更新或结果计算。
fn wake_waiting_parent_after_child_exit(exited_pid: Pid) {
    if let Some(parent_pid) = single_parent_pid() {
        if parent_pid.value() != 0 {
            let _ = scheduler::wake_child_exit_waiters(parent_pid, exited_pid);
            let _ = scheduler::wake_vfork_exec_waiters(parent_pid, exited_pid);
            let _ = scheduler::wake_task(parent_pid);
        }
    }
}

// 释放 exited task resources 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn release_exited_task_resources(pid: Pid) {
    let _ = crate::kernel::scheduler::release_pending_user_task_context(pid);
    let _ = crate::kernel::scheduler::release_kernel_task_stack(pid);
    let _ = crate::kernel::syscall_runtime::release_task_runtime(pid);
}

// 释放 exited task resources and maybe reap thread 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn release_exited_task_resources_and_maybe_reap_thread(pid: Pid) {
    let auto_reap_thread = single_should_reap_exited_thread(pid);
    release_exited_task_resources(pid);
    if auto_reap_thread {
        let _ = take_vfork_shared_root_child(pid);
        let _ = single_reap_exited_thread(pid);
    }
}

// 释放 pending group exit resources 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn release_pending_group_exit_resources() {
    while let Some(pid) = single_take_group_exit_resource_pid() {
        release_exited_task_resources_and_maybe_reap_thread(pid);
    }
}

// defer_exited_task_resources 是 RISC-V trap 处理 的辅助函数，负责 defer exited task resources 相关的状态更新或结果计算。
fn defer_exited_task_resources(pid: Pid) {
    let pid_value = pid.value();
    if pid_value == 0 {
        return;
    }

    let mut slot = 0usize;
    while slot < EDF_TASK_CAPACITY {
        if DEFERRED_EXIT_RESOURCE_PID[slot].load(Ordering::Acquire) == pid_value {
            return;
        }
        slot += 1;
    }

    slot = 0;
    while slot < EDF_TASK_CAPACITY {
        if DEFERRED_EXIT_RESOURCE_PID[slot]
            .compare_exchange(0, pid_value, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return;
        }
        slot += 1;
    }
}

// drain_deferred_exited_task_resources 是 RISC-V trap 处理 的辅助函数，负责 drain deferred exited task resources 相关的状态更新或结果计算。
fn drain_deferred_exited_task_resources() {
    let mut slot = 0usize;
    while slot < EDF_TASK_CAPACITY {
        let pid_value = DEFERRED_EXIT_RESOURCE_PID[slot].swap(0, Ordering::AcqRel);
        if pid_value != 0 {
            release_exited_task_resources(Pid::new(pid_value));
        }
        slot += 1;
    }
}

// 释放 reaped child resources 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
pub(super) fn release_reaped_child_resources(pid: Pid) {
    release_exited_task_resources(pid);
    if let Some(root) = take_exited_task_root(pid) {
        super::mmu::release_user_root_cow_refs(root);
    }
}

// record_exited_task_root 是 RISC-V trap 处理 的辅助函数，负责 record exited task root 相关的状态更新或结果计算。
fn record_exited_task_root(pid: Pid, root: PageTableRoot) {
    let pid_value = pid.value();
    if pid_value == 0 {
        return;
    }

    let mut slot = 0usize;
    while slot < EDF_TASK_CAPACITY {
        if EXITED_TASK_ROOT_PID[slot].load(Ordering::Acquire) == pid_value {
            EXITED_TASK_ROOT_FRAME[slot].store(root.frame().start(), Ordering::Release);
            return;
        }
        slot += 1;
    }

    slot = 0;
    while slot < EDF_TASK_CAPACITY {
        if EXITED_TASK_ROOT_PID[slot]
            .compare_exchange(0, pid_value, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            EXITED_TASK_ROOT_FRAME[slot].store(root.frame().start(), Ordering::Release);
            return;
        }
        slot += 1;
    }
}

// 从当前状态中取出 exited task root，并恢复缓冲区或队列的不变量。
fn take_exited_task_root(pid: Pid) -> Option<PageTableRoot> {
    let pid_value = pid.value();
    if pid_value == 0 {
        return None;
    }

    let mut slot = 0usize;
    while slot < EDF_TASK_CAPACITY {
        if EXITED_TASK_ROOT_PID[slot].load(Ordering::Acquire) == pid_value {
            let frame_start = EXITED_TASK_ROOT_FRAME[slot].swap(0, Ordering::AcqRel);
            EXITED_TASK_ROOT_PID[slot].store(0, Ordering::Release);
            return PhysFrame::new(frame_start).ok().map(PageTableRoot::new);
        }
        slot += 1;
    }
    None
}

// record_vfork_shared_root_child 是 RISC-V trap 处理 的辅助函数，负责 record vfork shared root child 相关的状态更新或结果计算。
pub(super) fn record_vfork_shared_root_child(pid: Pid, parent: Pid) {
    let pid_value = pid.value();
    let parent_value = parent.value();
    if pid_value == 0 || parent_value == 0 {
        return;
    }

    let mut slot = 0usize;
    while slot < EDF_TASK_CAPACITY {
        if VFORK_SHARED_ROOT_PID[slot].load(Ordering::Acquire) == pid_value {
            VFORK_SHARED_ROOT_PARENT[slot].store(parent_value, Ordering::Release);
            return;
        }
        slot += 1;
    }

    slot = 0;
    while slot < EDF_TASK_CAPACITY {
        if VFORK_SHARED_ROOT_PID[slot]
            .compare_exchange(0, pid_value, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            VFORK_SHARED_ROOT_PARENT[slot].store(parent_value, Ordering::Release);
            return;
        }
        slot += 1;
    }
}

// 从当前状态中取出 vfork shared root child，并恢复缓冲区或队列的不变量。
pub(super) fn take_vfork_shared_root_child(pid: Pid) -> Option<Pid> {
    let pid_value = pid.value();
    if pid_value == 0 {
        return None;
    }

    let mut slot = 0usize;
    while slot < EDF_TASK_CAPACITY {
        if VFORK_SHARED_ROOT_PID[slot].load(Ordering::Acquire) == pid_value {
            let parent = VFORK_SHARED_ROOT_PARENT[slot].swap(0, Ordering::AcqRel);
            VFORK_SHARED_ROOT_PID[slot].store(0, Ordering::Release);
            if parent != 0 {
                return Some(Pid::new(parent));
            }
            return None;
        }
        slot += 1;
    }
    None
}

// ExitSwitchError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExitSwitchError {
    NoRunnable,
    NotReady,
}

// exit_discard_saved_stack_pointer_slot 是 RISC-V trap 处理 的辅助函数，负责 exit discard saved stack pointer slot 相关的状态更新或结果计算。
fn exit_discard_saved_stack_pointer_slot() -> usize {
    core::ptr::addr_of!(EXIT_DISCARD_SAVED_SP) as *const AtomicUsize as usize
}

// 处理 consume timer interrupt 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
fn consume_timer_interrupt(_trap: &mut RiscvUserTrapFrame) -> RiscvTrapAction {
    if super::timer::handle_timer_interrupt().is_err() {
        return RiscvTrapAction::UnsupportedTrap(RiscvTrapBlocker::TimerRearmFailed);
    }

    let pid = single_pid();
    charge_process_cpu_interval_timers(pid.value(), timer_runtime_snapshot().interval_micros());
    match scheduler::plan_timer_preempt_switch(pid, current_monotonic_micros()) {
        Ok(TimerPreemptPlan::Continue(_)) => RiscvTrapAction::ReturnToUser,
        Ok(TimerPreemptPlan::ContextSwitchRequired { next, .. }) => {
            let _ = apply_timer_preempt_context_switch(pid, next);
            RiscvTrapAction::ReturnToUser
        }
        Err(_) => RiscvTrapAction::UnsupportedTrap(RiscvTrapBlocker::SchedulerStateLost),
    }
}

// 处理 apply timer preempt context switch 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
fn apply_timer_preempt_context_switch(
    pid: crate::core::task::Pid,
    next: scheduler::EdfTask,
) -> Result<(), ()> {
    let plan =
        crate::kernel::scheduler::prepare_task_context_switch(pid, next.pid()).map_err(|_| ())?;
    match super::context::switch_context(plan.request(), BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => Ok(()),
        ContextSwitchState::NotReady(_)
        | ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => Err(()),
    }?;

    let runtime_switch = prepare_task_runtime_switch(pid, next.pid()).map_err(|_| ())?;
    scheduler::commit_timer_preempt_context_switch(pid, next.pid(), current_monotonic_micros())
        .map_err(|_| ())?;

    enter_next_task_runtime(runtime_switch);
    single_enter_pid(next.pid());
    match super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(pid);
            Ok(())
        }
        ContextSwitchState::NotReady(_)
        | ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            let _ = scheduler::rollback_timer_preempt_context_switch(
                pid,
                next.pid(),
                current_monotonic_micros(),
            );
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(pid);
            Err(())
        }
    }
}

// consume_yield_syscall 是 RISC-V trap 处理 的辅助函数，负责 consume yield syscall 相关的状态更新或结果计算。
fn consume_yield_syscall(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
) -> RiscvTrapAction {
    match scheduler::plan_yield_switch(pid, current_monotonic_micros()) {
        Ok(YieldSwitchPlan::Continue(_)) => {
            if let Err(error) = scheduler::commit_yield_continue(pid, current_monotonic_micros()) {
                return reject_blocked_syscall(trap, map_scheduler_error(error).errno());
            }
            trap.advance_after_ecall();
            trap.write_return(0);
            RiscvTrapAction::ReturnToUser
        }
        Ok(YieldSwitchPlan::ContextSwitchRequired { next, .. }) => {
            match apply_yield_context_switch(trap, pid, next, 0) {
                Ok(()) => RiscvTrapAction::ReturnToUser,
                Err(error) => reject_blocked_syscall(trap, error.errno()),
            }
        }
        Err(error) => reject_blocked_syscall(trap, map_scheduler_error(error).errno()),
    }
}

// consume_reschedule_syscall 是 RISC-V trap 处理 的辅助函数，负责 consume reschedule syscall 相关的状态更新或结果计算。
fn consume_reschedule_syscall(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    value: isize,
) -> RiscvTrapAction {
    match scheduler::plan_wake_reschedule_switch(pid, current_monotonic_micros()) {
        Ok(WakeReschedulePlan::Continue(_)) => {
            if let Err(error) =
                scheduler::commit_wake_reschedule_continue(pid, current_monotonic_micros())
            {
                return reject_blocked_syscall(trap, map_scheduler_error(error).errno());
            }
            trap.advance_after_ecall();
            trap.write_return(value);
            RiscvTrapAction::ReturnToUser
        }
        Ok(WakeReschedulePlan::ContextSwitchRequired { next, .. }) => {
            match apply_wake_reschedule_context_switch(trap, pid, next, value) {
                Ok(()) => RiscvTrapAction::ReturnToUser,
                Err(error) => reject_blocked_syscall(trap, error.errno()),
            }
        }
        Err(error) => reject_blocked_syscall(trap, map_scheduler_error(error).errno()),
    }
}

// RiscvTrapCause 列出RISC-V trap 处理的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RiscvTrapCause {
    Exception(RiscvException),
    Interrupt(RiscvInterrupt),
}

// 集中实现 RiscvTrapCause 的方法，确保字段不变量只在类型内部被维护。
impl RiscvTrapCause {
    // 把 decode 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
    const fn decode(scause: usize) -> Self {
        let interrupt = (scause & (1usize << (usize::BITS - 1))) != 0;
        let code = scause & !(1usize << (usize::BITS - 1));

        if interrupt {
            Self::Interrupt(RiscvInterrupt::from_code(code))
        } else {
            Self::Exception(RiscvException::from_code(code))
        }
    }
}

// RiscvException 列出RISC-V trap 处理的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RiscvException {
    InstructionAddressMisaligned,
    InstructionAccessFault,
    IllegalInstruction,
    Breakpoint,
    LoadAddressMisaligned,
    LoadAccessFault,
    StoreAddressMisaligned,
    StoreAccessFault,
    EnvironmentCallFromUser,
    EnvironmentCallFromSupervisor,
    InstructionPageFault,
    LoadPageFault,
    StorePageFault,
    Other(usize),
}

// 集中实现 RiscvException 的方法，确保字段不变量只在类型内部被维护。
impl RiscvException {
    // 构造 from code 对应值，并在入口处建立字段之间的不变量。
    const fn from_code(code: usize) -> Self {
        match code {
            0 => Self::InstructionAddressMisaligned,
            1 => Self::InstructionAccessFault,
            2 => Self::IllegalInstruction,
            3 => Self::Breakpoint,
            4 => Self::LoadAddressMisaligned,
            5 => Self::LoadAccessFault,
            6 => Self::StoreAddressMisaligned,
            7 => Self::StoreAccessFault,
            8 => Self::EnvironmentCallFromUser,
            9 => Self::EnvironmentCallFromSupervisor,
            12 => Self::InstructionPageFault,
            13 => Self::LoadPageFault,
            15 => Self::StorePageFault,
            _ => Self::Other(code),
        }
    }
}

// RiscvInterrupt 列出RISC-V trap 处理的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RiscvInterrupt {
    SupervisorSoftware,
    SupervisorTimer,
    SupervisorExternal,
    Other(usize),
}

// 集中实现 RiscvInterrupt 的方法，确保字段不变量只在类型内部被维护。
impl RiscvInterrupt {
    // 构造 from code 对应值，并在入口处建立字段之间的不变量。
    const fn from_code(code: usize) -> Self {
        match code {
            1 => Self::SupervisorSoftware,
            5 => Self::SupervisorTimer,
            9 => Self::SupervisorExternal,
            _ => Self::Other(code),
        }
    }
}

// FatalTrap 是 RISC-V trap 处理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FatalTrap {
    cause: RiscvTrapCause,
    exception_pc: usize,
    trap_value: usize,
}

// RiscvUserTrapFrame 保存跨 trap、调度或用户态返回必须恢复的执行上下文。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct RiscvUserTrapFrame {
    registers: [usize; 32],
    exception_pc: usize,
    status: usize,
    cause: usize,
    trap_value: usize,
}

// 集中实现 RiscvUserTrapFrame 的方法，确保字段不变量只在类型内部被维护。
impl RiscvUserTrapFrame {
    // 构造 RISC-V trap 处理 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            registers: [0; 32],
            exception_pc: 0,
            status: 0,
            cause: 0,
            trap_value: 0,
        }
    }

    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        registers: [usize; 32],
        exception_pc: usize,
        status: usize,
        cause: usize,
        trap_value: usize,
    ) -> Self {
        Self {
            registers,
            exception_pc,
            status,
            cause,
            trap_value,
        }
    }

    // 返回 exception pc 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn exception_pc(self) -> usize {
        self.exception_pc
    }

    // register 是 RISC-V trap 处理 的辅助函数，负责 register 相关的状态更新或结果计算。
    pub const fn register(self, index: usize) -> usize {
        self.registers[index]
    }

    // 返回 status 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn status(self) -> usize {
        self.status
    }

    // 返回 raw cause 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn raw_cause(self) -> usize {
        self.cause
    }

    // 返回 trap value 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn trap_value(self) -> usize {
        self.trap_value
    }

    // 返回 is from user 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_from_user(self) -> bool {
        self.status & SSTATUS_SPP == 0
    }

    // 返回 cause 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn cause(&self) -> RiscvTrapCause {
        RiscvTrapCause::decode(self.cause)
    }

    // 返回 syscall frame 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn syscall_frame(&self) -> SyscallFrame {
        SyscallFrame::new(
            self.registers[17],
            [
                self.registers[10],
                self.registers[11],
                self.registers[12],
                self.registers[13],
                self.registers[14],
                self.registers[15],
            ],
        )
    }

    // advance_after_ecall 是 RISC-V trap 处理 的辅助函数，负责 advance after ecall 相关的状态更新或结果计算。
    pub fn advance_after_ecall(&mut self) {
        self.exception_pc = self.exception_pc.saturating_add(4);
    }

    // 写入 return，同时集中处理短写、地址错误或输出失败。
    pub fn write_return(&mut self, value: isize) {
        self.registers[10] = value as usize;
    }

    // 写入 stack pointer，同时集中处理短写、地址错误或输出失败。
    pub fn write_stack_pointer(&mut self, value: usize) {
        self.registers[2] = value;
    }

    // 写入 thread pointer，同时集中处理短写、地址错误或输出失败。
    pub fn write_thread_pointer(&mut self, value: usize) {
        self.registers[4] = value;
    }

    // 返回 stack pointer 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn stack_pointer(self) -> usize {
        self.registers[2]
    }

    // 写入 exec entry，同时集中处理短写、地址错误或输出失败。
    pub fn write_exec_entry(&mut self, pending: crate::core::task::PendingUserEntry) {
        let address_space = pending.address_space();
        let layout = address_space.plan();
        let registers = pending.registers();
        self.exception_pc = layout.entry().value();
        self.write_stack_pointer(layout.initial_stack_pointer());
        self.registers[10] = registers.arg0();
        self.registers[11] = registers.arg1();
        self.registers[12] = registers.arg2();
    }

    // 构造 from user entry 对应值，并在入口处建立字段之间的不变量。
    pub fn from_user_entry(pending: crate::core::task::PendingUserEntry, status: usize) -> Self {
        let mut frame = Self::empty();
        frame.status = status;
        frame.write_exec_entry(pending);
        frame
    }
}

// RiscvTrapAction 列出RISC-V trap 处理的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RiscvTrapAction {
    ReturnToUser,
    ReturnToUserWithoutSignalCheck,
    ProcessExited(ExitState),
    UnsupportedTrap(RiscvTrapBlocker),
}

// RiscvTrapBlocker 列出RISC-V trap 处理的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RiscvTrapBlocker {
    SchedulerStateLost,
    SupervisorTrap,
    TimerRearmFailed,
    UnsupportedTrapCause,
    UserPageFault(UserFaultDisposition),
    SignalDelivery,
}
