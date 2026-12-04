use core::sync::atomic::{AtomicUsize, Ordering};

use crate::arch::contract::{
    BoundaryMode, ContextSwitchBlocker, ContextSwitchState, FatalReason, HaltReason,
    HardwareReadiness, ReadinessReason, TrapInstallState, TrapVector,
};
use crate::core::mm::{
    copy_to_user, PageTableRoot, PhysFrame, UserFaultAccess, UserFaultDisposition, UserMapError,
    UserMemoryMapper, PAGE_SIZE,
};
use crate::core::scheduler::{
    self, SchedulerError, TimerPreemptPlan, WakeReschedulePlan, YieldSwitchPlan, EDF_TASK_CAPACITY,
};
use crate::core::syscall::{SyscallError, SyscallFrame, SyscallOutcome, SYS_CLONE};
use crate::core::task::{
    single_abort_child, single_begin_child, single_classify_user_page_fault, single_enter_pid,
    single_mark_child_sysvsem_group, single_mark_child_thread_group, single_parent_pid, single_pid,
    single_reap_exited_thread, single_record_exit, single_set_child_exit_signal,
    single_set_tid_address, single_should_reap_exited_thread, single_take_group_exit_resource_pid,
    single_thread_group, ExitCode, ExitState, ForkRequest, PendingUserEntry, Pid,
};
use crate::core::time::{
    charge_process_cpu_interval_timers, current_monotonic_micros, timer_runtime_snapshot,
};
use crate::kernel::syscall_runtime::{
    active_runtime_snapshot, dispatch_single_with_memory, enter_next_task_runtime,
    exec_from_syscall, prepare_task_runtime_switch, register_fork_task_runtime,
    resolve_shared_file_user_page_fault, restore_current_task_runtime, restore_task_runtime,
    save_active_runtime_for_task, TaskRuntimeError, TaskRuntimeSwitch,
};

use super::{context, halt, mmu};

// 引入 fork 子模块，将fork 相关逻辑从当前入口拆开。
mod fork;
// 引入 signal 子模块，将signal 相关逻辑从当前入口拆开。
mod signal;

use fork::start_child_after_fork;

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

#[cfg(target_arch = "loongarch64")]
core::arch::global_asm!(
    r#"
    .section .text.trap, "ax"
    .align 2
    .globl __loongarch64_trap_vector
__loongarch64_trap_vector:
    csrwr $t0, 0x31
    csrwr $t1, 0x32
    csrrd $t0, 0x30
    beqz $t0, 1f
    move $t1, $sp
    move $sp, $t0
    addi.d $sp, $sp, -288
    st.d $t1, $sp, 24
    b 2f
1:
    addi.d $sp, $sp, -288
    addi.d $t1, $sp, 288
    st.d $t1, $sp, 24
2:
    st.d $zero, $sp, 0
    st.d $ra, $sp, 8
    st.d $tp, $sp, 16
    st.d $a0, $sp, 32
    st.d $a1, $sp, 40
    st.d $a2, $sp, 48
    st.d $a3, $sp, 56
    st.d $a4, $sp, 64
    st.d $a5, $sp, 72
    st.d $a6, $sp, 80
    st.d $a7, $sp, 88
    csrrd $t0, 0x31
    csrrd $t1, 0x32
    st.d $t0, $sp, 96
    st.d $t1, $sp, 104
    st.d $t2, $sp, 112
    st.d $t3, $sp, 120
    st.d $t4, $sp, 128
    st.d $t5, $sp, 136
    st.d $t6, $sp, 144
    st.d $t7, $sp, 152
    st.d $t8, $sp, 160
    st.d $r21, $sp, 168
    st.d $fp, $sp, 176
    st.d $s0, $sp, 184
    st.d $s1, $sp, 192
    st.d $s2, $sp, 200
    st.d $s3, $sp, 208
    st.d $s4, $sp, 216
    st.d $s5, $sp, 224
    st.d $s6, $sp, 232
    st.d $s7, $sp, 240
    st.d $s8, $sp, 248
    csrrd $t0, 0x6
    st.d $t0, $sp, 256
    csrrd $t0, 0x5
    st.d $t0, $sp, 264
    csrrd $t0, 0x7
    st.d $t0, $sp, 272
    csrrd $t0, 0x1
    st.d $t0, $sp, 280

    move $a0, $sp
    bl loongarch64_trap_dispatch
    bnez $a0, 3f

    ld.d $t0, $sp, 256
    csrwr $t0, 0x6
    ld.d $ra, $sp, 8
    ld.d $tp, $sp, 16
    ld.d $a0, $sp, 32
    ld.d $a1, $sp, 40
    ld.d $a2, $sp, 48
    ld.d $a3, $sp, 56
    ld.d $a4, $sp, 64
    ld.d $a5, $sp, 72
    ld.d $a6, $sp, 80
    ld.d $a7, $sp, 88
    ld.d $t0, $sp, 96
    ld.d $t1, $sp, 104
    ld.d $t2, $sp, 112
    ld.d $t3, $sp, 120
    ld.d $t4, $sp, 128
    ld.d $t5, $sp, 136
    ld.d $t6, $sp, 144
    ld.d $t7, $sp, 152
    ld.d $t8, $sp, 160
    ld.d $r21, $sp, 168
    ld.d $fp, $sp, 176
    ld.d $s0, $sp, 184
    ld.d $s1, $sp, 192
    ld.d $s2, $sp, 200
    ld.d $s3, $sp, 208
    ld.d $s4, $sp, 216
    ld.d $s5, $sp, 224
    ld.d $s6, $sp, 232
    ld.d $s7, $sp, 240
    ld.d $s8, $sp, 248
    ld.d $sp, $sp, 24
    ertn
3:
    bl loongarch64_trap_stop
4:
    idle 0
    b 4b

    .align 2
    .globl __loongarch64_restore_user_trap_frame
__loongarch64_restore_user_trap_frame:
    move $t8, $a0
    ld.d $t0, $t8, 256
    csrwr $t0, 0x6
    ld.d $t0, $t8, 280
    csrwr $t0, 0x1
    ld.d $ra, $t8, 8
    ld.d $tp, $t8, 16
    ld.d $a0, $t8, 32
    ld.d $a1, $t8, 40
    ld.d $a2, $t8, 48
    ld.d $a3, $t8, 56
    ld.d $a4, $t8, 64
    ld.d $a5, $t8, 72
    ld.d $a6, $t8, 80
    ld.d $a7, $t8, 88
    ld.d $t0, $t8, 96
    ld.d $t1, $t8, 104
    ld.d $t2, $t8, 112
    ld.d $t3, $t8, 120
    ld.d $t4, $t8, 128
    ld.d $t5, $t8, 136
    ld.d $t6, $t8, 144
    ld.d $t7, $t8, 152
    ld.d $r21, $t8, 168
    ld.d $fp, $t8, 176
    ld.d $s0, $t8, 184
    ld.d $s1, $t8, 192
    ld.d $s2, $t8, 200
    ld.d $s3, $t8, 208
    ld.d $s4, $t8, 216
    ld.d $s5, $t8, 224
    ld.d $s6, $t8, 232
    ld.d $s7, $t8, 240
    ld.d $s8, $t8, 248
    ld.d $sp, $t8, 24
    ld.d $t8, $t8, 160
    ertn

    .align 2
    .globl __loongarch64_tlb_refill
__loongarch64_tlb_refill:
    csrwr $t0, 0x8b
    csrrd $t0, 0x1b
    lddir $t0, $t0, 3
    lddir $t0, $t0, 1
    ldpte $t0, 0
    ldpte $t0, 1
    tlbfill
    csrrd $t0, 0x8b
    ertn
"#
);

#[cfg(target_arch = "loongarch64")]
unsafe extern "C" {
    // __loongarch64_trap_vector 是 LoongArch64 trap 处理 的辅助函数，负责 loongarch64 trap vector 相关的状态更新或结果计算。
    fn __loongarch64_trap_vector();
    // __loongarch64_tlb_refill 是 LoongArch64 trap 处理 的辅助函数，负责 loongarch64 tlb refill 相关的状态更新或结果计算。
    fn __loongarch64_tlb_refill();
    // __loongarch64_restore_user_trap_frame 是 LoongArch64 trap 处理 的辅助函数，负责 loongarch64 restore user trap frame 相关的状态更新或结果计算。
    fn __loongarch64_restore_user_trap_frame(frame: *const LoongArchTrapFrame) -> !;
}

// 汇总 LoongArch64 trap 处理 当前是否可用以及阻塞原因，启动流程据此决定是否启用该能力。
pub const fn readiness() -> HardwareReadiness {
    HardwareReadiness::NotReady(ReadinessReason::TrapVectorNotInstalled)
}

// install_trap_vector 是 LoongArch64 trap 处理 的辅助函数，负责 install trap vector 相关的状态更新或结果计算。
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

// trap_vector 是 LoongArch64 trap 处理 的辅助函数，负责 trap vector 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
fn trap_vector() -> Result<TrapVector, crate::arch::contract::TrapVectorBlocker> {
    TrapVector::new(__loongarch64_trap_vector as *const () as usize)
}

// trap_vector 是 LoongArch64 trap 处理 的辅助函数，负责 trap vector 相关的状态更新或结果计算。
#[cfg(not(target_arch = "loongarch64"))]
fn trap_vector() -> Result<TrapVector, crate::arch::contract::TrapVectorBlocker> {
    TrapVector::new(0)
}

// apply_trap_vector 是 LoongArch64 trap 处理 的辅助函数，负责 apply trap vector 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
fn apply_trap_vector(vector: TrapVector) -> TrapInstallState {
    unsafe {
        write_eentry(vector.address());
        write_tlbrentry(__loongarch64_tlb_refill as *const () as usize);
    }

    TrapInstallState::Applied(vector)
}

// apply_trap_vector 是 LoongArch64 trap 处理 的辅助函数，负责 apply trap vector 相关的状态更新或结果计算。
#[cfg(not(target_arch = "loongarch64"))]
fn apply_trap_vector(_vector: TrapVector) -> TrapInstallState {
    TrapInstallState::Unsupported(
        crate::arch::contract::TrapVectorUnsupported::HardwareExecutionNotVerified,
    )
}

// 写入 eentry，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
unsafe fn write_eentry(address: usize) {
    core::arch::asm!("csrwr {0}, 0xc", inout(reg) address => _, options(nostack));
}

// 写入 tlbrentry，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
unsafe fn write_tlbrentry(address: usize) {
    core::arch::asm!("csrwr {0}, 0x88", inout(reg) address => _, options(nostack));
}

// loongarch64_trap_dispatch 是 LoongArch64 trap 处理 的辅助函数，负责 loongarch64 trap dispatch 相关的状态更新或结果计算。
#[cfg_attr(target_arch = "loongarch64", no_mangle)]
pub extern "C" fn loongarch64_trap_dispatch(frame: *mut LoongArchTrapFrame) -> usize {
    if frame.is_null() {
        return LOONGARCH_TRAP_ACTION_FATAL;
    }

    drain_deferred_exited_task_resources();
    let trap = unsafe { &mut *frame };
    if trap.estat & ESTAT_IS_TIMER != 0 {
        if trap.is_from_user() {
            let action = consume_timer_interrupt(trap);
            return finish_user_trap_action(trap, action);
        }
        return match super::timer::handle_timer_interrupt() {
            Ok(()) => LOONGARCH_TRAP_ACTION_RETURN,
            Err(_) => LOONGARCH_TRAP_ACTION_FATAL,
        };
    }

    if !trap.is_from_user() {
        return LOONGARCH_TRAP_ACTION_FATAL;
    }

    let action = match trap.exception_code() {
        EXCCODE_SYS => consume_syscall(trap),
        EXCCODE_TLBL => consume_user_page_fault(trap, UserFaultAccess::Read),
        EXCCODE_TLBS => consume_user_page_fault(trap, UserFaultAccess::Write),
        EXCCODE_TLBI => consume_user_page_fault(trap, UserFaultAccess::Execute),
        EXCCODE_TLBM => consume_user_page_fault(trap, UserFaultAccess::Write),
        _ => LOONGARCH_TRAP_ACTION_FATAL,
    };
    finish_user_trap_action(trap, action)
}

// loongarch64_trap_stop 是 LoongArch64 trap 处理 的辅助函数，负责 loongarch64 trap stop 相关的状态更新或结果计算。
#[cfg_attr(target_arch = "loongarch64", no_mangle)]
pub extern "C" fn loongarch64_trap_stop(action: usize) -> ! {
    if action == LOONGARCH_TRAP_ACTION_EXIT {
        super::halt::halt(HaltReason::NoRunnableWork)
    } else {
        super::halt::halt(HaltReason::Fatal(FatalReason::Trap))
    }
}

// consume_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 consume syscall 相关的状态更新或结果计算。
fn consume_syscall(trap: &mut LoongArchTrapFrame) -> usize {
    let memory = super::mmu::ActiveUserMemory;
    match dispatch_single_with_memory(trap.syscall_frame(), &memory) {
        SyscallOutcome::Return(value) => {
            trap.advance_after_syscall();
            trap.write_return(value);
            LOONGARCH_TRAP_ACTION_RETURN
        }
        SyscallOutcome::Exit(exit) => consume_process_exit(exit),
        SyscallOutcome::RemoteExit { exit, value } => consume_remote_exit(trap, exit, value),
        SyscallOutcome::ReapedChild { pid, value } => consume_reaped_child(trap, pid, value),
        SyscallOutcome::Fork(request) => start_child_after_fork(trap, request),
        SyscallOutcome::Exec(request) => {
            let old_root = super::mmu::active_user_root().ok();
            match exec_from_syscall(request) {
                Ok(pending) => {
                    let shared_vfork_root = take_vfork_shared_root_child(single_pid()).is_some();
                    if let Some(root) = old_root {
                        if !shared_vfork_root {
                            super::mmu::release_user_root_cow_refs(root);
                        }
                    }
                    trap.write_exec_entry(pending);
                    LOONGARCH_TRAP_ACTION_RETURN
                }
                Err(errno) => reject_syscall(trap, errno),
            }
        }
        SyscallOutcome::Yield(pid) => consume_yield_syscall(trap, pid),
        SyscallOutcome::Reschedule { pid, value } => consume_reschedule_syscall(trap, pid, value),
        SyscallOutcome::Blocked(block) => {
            super::trap_block::consume_blocked_syscall(trap, block);
            LOONGARCH_TRAP_ACTION_RETURN
        }
        SyscallOutcome::SignalReturn => signal::consume_rt_sigreturn(trap),
    }
}

// finish_user_trap_action 是 LoongArch64 trap 处理 的辅助函数，负责 finish user trap action 相关的状态更新或结果计算。
fn finish_user_trap_action(trap: &mut LoongArchTrapFrame, action: usize) -> usize {
    if action == LOONGARCH_TRAP_ACTION_RETURN {
        signal::apply_pending_before_user_return(trap)
    } else if action == LOONGARCH_TRAP_ACTION_RETURN_NO_SIGNAL_CHECK {
        LOONGARCH_TRAP_ACTION_RETURN
    } else {
        action
    }
}

// 计算或更新 consume user page fault，保持页对齐、权限位和地址边界一致。
fn consume_user_page_fault(trap: &mut LoongArchTrapFrame, access: UserFaultAccess) -> usize {
    let disposition = single_classify_user_page_fault(trap.badv, access);
    match disposition {
        UserFaultDisposition::InvalidAddress | UserFaultDisposition::PermissionDenied { .. } => {
            record_user_fault_exit()
        }
        UserFaultDisposition::MappedRegion {
            page_start,
            flags,
            backing,
        } => {
            let memory = super::mmu::ActiveUserMemory;
            if access == UserFaultAccess::Write {
                match memory.resolve_cow_user_page(page_start, flags) {
                    Ok(()) => return LOONGARCH_TRAP_ACTION_RETURN,
                    Err(UserMapError::PermissionDenied) | Err(UserMapError::Unsupported) => {}
                    Err(_) => return LOONGARCH_TRAP_ACTION_FATAL,
                }
                match memory.resolve_shared_file_write_user_page(page_start, flags) {
                    Ok(()) => return LOONGARCH_TRAP_ACTION_RETURN,
                    Err(UserMapError::PermissionDenied) | Err(UserMapError::Unsupported) => {}
                    Err(_) => return LOONGARCH_TRAP_ACTION_FATAL,
                }
            }
            match resolve_shared_file_user_page_fault(&memory, page_start, access, flags) {
                Ok(()) => return LOONGARCH_TRAP_ACTION_RETURN,
                Err(SyscallError::Unsupported) => {}
                Err(_) => return LOONGARCH_TRAP_ACTION_FATAL,
            }
            if !backing.can_zero_fill() {
                return record_user_fault_exit();
            }
            match memory.map_zeroed_user_pages_with_flags(page_start, PAGE_SIZE, flags) {
                Ok(()) => LOONGARCH_TRAP_ACTION_RETURN,
                Err(UserMapError::AlreadyMapped) | Err(UserMapError::PermissionDenied) => {
                    record_user_fault_exit()
                }
                Err(_) => LOONGARCH_TRAP_ACTION_FATAL,
            }
        }
    }
}

// record_user_fault_exit 是 LoongArch64 trap 处理 的辅助函数，负责 record user fault exit 相关的状态更新或结果计算。
fn record_user_fault_exit() -> usize {
    let exit = ExitState::new(
        single_pid(),
        ExitCode::from_signal(crate::core::task::SIGSEGV),
    );
    single_record_exit(exit);
    consume_process_exit(exit)
}

// 处理 consume timer interrupt 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
fn consume_timer_interrupt(_trap: &mut LoongArchTrapFrame) -> usize {
    if super::timer::handle_timer_interrupt().is_err() {
        return LOONGARCH_TRAP_ACTION_FATAL;
    }
    let pid = single_pid();
    charge_process_cpu_interval_timers(pid.value(), timer_runtime_snapshot().interval_micros());
    match scheduler::plan_timer_preempt_switch(pid, current_monotonic_micros()) {
        Ok(TimerPreemptPlan::Continue(_)) => LOONGARCH_TRAP_ACTION_RETURN,
        Ok(TimerPreemptPlan::ContextSwitchRequired { next, .. }) => {
            if apply_timer_preempt_context_switch(pid, next).is_ok() {
                LOONGARCH_TRAP_ACTION_RETURN
            } else {
                LOONGARCH_TRAP_ACTION_FATAL
            }
        }
        Err(_) => LOONGARCH_TRAP_ACTION_FATAL,
    }
}

// 处理 apply timer preempt context switch 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
fn apply_timer_preempt_context_switch(pid: Pid, next: scheduler::EdfTask) -> Result<(), ()> {
    let plan =
        crate::kernel::scheduler::prepare_task_context_switch(pid, next.pid()).map_err(|_| ())?;
    match super::context::switch_context(plan.request(), BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => {}
        ContextSwitchState::NotReady(_)
        | ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => return Err(()),
    }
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

// consume_yield_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 consume yield syscall 相关的状态更新或结果计算。
fn consume_yield_syscall(trap: &mut LoongArchTrapFrame, pid: Pid) -> usize {
    match scheduler::plan_yield_switch(pid, current_monotonic_micros()) {
        Ok(YieldSwitchPlan::Continue(_)) => {
            match scheduler::commit_yield_continue(pid, current_monotonic_micros()) {
                Ok(()) => reject_syscall(trap, 0),
                Err(error) => reject_syscall(trap, map_scheduler_error(error).errno()),
            }
        }
        Ok(YieldSwitchPlan::ContextSwitchRequired { next, .. }) => {
            match apply_yield_context_switch(trap, pid, next, 0) {
                Ok(()) => LOONGARCH_TRAP_ACTION_RETURN,
                Err(error) => reject_syscall(trap, error.errno()),
            }
        }
        Err(error) => reject_syscall(trap, map_scheduler_error(error).errno()),
    }
}

// consume_reschedule_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 consume reschedule syscall 相关的状态更新或结果计算。
fn consume_reschedule_syscall(trap: &mut LoongArchTrapFrame, pid: Pid, value: isize) -> usize {
    match scheduler::plan_wake_reschedule_switch(pid, current_monotonic_micros()) {
        Ok(WakeReschedulePlan::Continue(_)) => {
            match scheduler::commit_wake_reschedule_continue(pid, current_monotonic_micros()) {
                Ok(()) => reject_syscall(trap, value),
                Err(error) => reject_syscall(trap, map_scheduler_error(error).errno()),
            }
        }
        Ok(WakeReschedulePlan::ContextSwitchRequired { next, .. }) => {
            match apply_wake_reschedule_context_switch(trap, pid, next, value) {
                Ok(()) => LOONGARCH_TRAP_ACTION_RETURN,
                Err(error) => reject_syscall(trap, error.errno()),
            }
        }
        Err(error) => reject_syscall(trap, map_scheduler_error(error).errno()),
    }
}

// apply_yield_context_switch 是 LoongArch64 trap 处理 的辅助函数，负责 apply yield context switch 相关的状态更新或结果计算。
fn apply_yield_context_switch(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    next: scheduler::EdfTask,
    return_value: isize,
) -> Result<(), SyscallError> {
    let plan = crate::kernel::scheduler::prepare_task_context_switch(pid, next.pid())
        .map_err(map_blocked_context_switch_blocker)?;
    match super::context::switch_context(plan.request(), BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => {}
        ContextSwitchState::NotReady(blocker) => return Err(map_context_switch_blocker(blocker)),
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => return Err(SyscallError::NotSupported),
    }
    let runtime_switch = prepare_runtime_switch(pid, next.pid())?;
    scheduler::commit_yield_context_switch(pid, next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;

    enter_next_task_runtime(runtime_switch);
    single_enter_pid(next.pid());
    match super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(pid);
            trap.advance_after_syscall();
            trap.write_return(return_value);
            Ok(())
        }
        ContextSwitchState::NotReady(blocker) => {
            rollback_yield_switch(pid, next.pid(), runtime_switch);
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            rollback_yield_switch(pid, next.pid(), runtime_switch);
            Err(SyscallError::NotSupported)
        }
    }
}

// rollback_yield_switch 是 LoongArch64 trap 处理 的辅助函数，负责 rollback yield switch 相关的状态更新或结果计算。
fn rollback_yield_switch(pid: Pid, next_pid: Pid, runtime_switch: TaskRuntimeSwitch) {
    let _ = scheduler::rollback_yield_context_switch(pid, next_pid, current_monotonic_micros());
    restore_current_task_runtime(runtime_switch);
    single_enter_pid(pid);
}

// apply_wake_reschedule_context_switch 是 LoongArch64 trap 处理 的辅助函数，负责 apply wake reschedule context switch 相关的状态更新或结果计算。
fn apply_wake_reschedule_context_switch(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    next: scheduler::EdfTask,
    return_value: isize,
) -> Result<(), SyscallError> {
    let plan = crate::kernel::scheduler::prepare_task_context_switch(pid, next.pid())
        .map_err(map_blocked_context_switch_blocker)?;
    match super::context::switch_context(plan.request(), BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => {}
        ContextSwitchState::NotReady(blocker) => return Err(map_context_switch_blocker(blocker)),
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => return Err(SyscallError::NotSupported),
    }
    let runtime_switch = prepare_runtime_switch(pid, next.pid())?;
    scheduler::commit_wake_reschedule_context_switch(pid, next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;

    enter_next_task_runtime(runtime_switch);
    single_enter_pid(next.pid());
    match super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(pid);
            trap.advance_after_syscall();
            trap.write_return(return_value);
            Ok(())
        }
        ContextSwitchState::NotReady(blocker) => {
            rollback_wake_reschedule_switch(pid, next.pid(), runtime_switch);
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            rollback_wake_reschedule_switch(pid, next.pid(), runtime_switch);
            Err(SyscallError::NotSupported)
        }
    }
}

// rollback_wake_reschedule_switch 是 LoongArch64 trap 处理 的辅助函数，负责 rollback wake reschedule switch 相关的状态更新或结果计算。
fn rollback_wake_reschedule_switch(pid: Pid, next_pid: Pid, runtime_switch: TaskRuntimeSwitch) {
    let _ = scheduler::rollback_wake_reschedule_context_switch(
        pid,
        next_pid,
        current_monotonic_micros(),
    );
    restore_current_task_runtime(runtime_switch);
    single_enter_pid(pid);
}

// consume_process_exit 是 LoongArch64 trap 处理 的辅助函数，负责 consume process exit 相关的状态更新或结果计算。
fn consume_process_exit(exit: ExitState) -> usize {
    match switch_to_next_after_exit(exit.pid()) {
        Ok(()) => LOONGARCH_TRAP_ACTION_RETURN,
        Err(ExitSwitchError::NoRunnable) => {
            release_exited_task_resources_and_maybe_reap_thread(exit.pid());
            release_pending_group_exit_resources();
            LOONGARCH_TRAP_ACTION_EXIT
        }
        Err(ExitSwitchError::NotReady) => LOONGARCH_TRAP_ACTION_FATAL,
    }
}

// consume_remote_exit 是 LoongArch64 trap 处理 的辅助函数，负责 consume remote exit 相关的状态更新或结果计算。
fn consume_remote_exit(trap: &mut LoongArchTrapFrame, exit: ExitState, value: isize) -> usize {
    release_exited_task_resources_and_maybe_reap_thread(exit.pid());
    trap.advance_after_syscall();
    trap.write_return(value);
    LOONGARCH_TRAP_ACTION_RETURN
}

// consume_reaped_child 是 LoongArch64 trap 处理 的辅助函数，负责 consume reaped child 相关的状态更新或结果计算。
fn consume_reaped_child(trap: &mut LoongArchTrapFrame, child_pid: Pid, value: isize) -> usize {
    release_reaped_child_resources(child_pid);
    trap.advance_after_syscall();
    trap.write_return(value);
    LOONGARCH_TRAP_ACTION_RETURN
}

// switch_to_next_after_exit 是 LoongArch64 trap 处理 的辅助函数，负责 switch to next after exit 相关的状态更新或结果计算。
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

// wake_waiting_parent_after_child_exit 是 LoongArch64 trap 处理 的辅助函数，负责 wake waiting parent after child exit 相关的状态更新或结果计算。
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

// defer_exited_task_resources 是 LoongArch64 trap 处理 的辅助函数，负责 defer exited task resources 相关的状态更新或结果计算。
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

// drain_deferred_exited_task_resources 是 LoongArch64 trap 处理 的辅助函数，负责 drain deferred exited task resources 相关的状态更新或结果计算。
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

// record_exited_task_root 是 LoongArch64 trap 处理 的辅助函数，负责 record exited task root 相关的状态更新或结果计算。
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

// record_vfork_shared_root_child 是 LoongArch64 trap 处理 的辅助函数，负责 record vfork shared root child 相关的状态更新或结果计算。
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

// current_trap_stack_top 是 LoongArch64 trap 处理 的辅助函数，负责 current trap stack top 相关的状态更新或结果计算。
fn current_trap_stack_top() -> usize {
    #[cfg(target_arch = "loongarch64")]
    unsafe {
        let value: usize;
        core::arch::asm!("csrrd {value}, 0x30", value = out(reg) value, options(nostack));
        return value;
    }
    #[cfg(not(target_arch = "loongarch64"))]
    {
        16
    }
}

// exit_discard_saved_stack_pointer_slot 是 LoongArch64 trap 处理 的辅助函数，负责 exit discard saved stack pointer slot 相关的状态更新或结果计算。
fn exit_discard_saved_stack_pointer_slot() -> usize {
    core::ptr::addr_of!(EXIT_DISCARD_SAVED_SP) as *const AtomicUsize as usize
}

// ExitSwitchError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExitSwitchError {
    NoRunnable,
    NotReady,
}

// reject_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 reject syscall 相关的状态更新或结果计算。
fn reject_syscall(trap: &mut LoongArchTrapFrame, value: isize) -> usize {
    trap.advance_after_syscall();
    trap.write_return(value);
    LOONGARCH_TRAP_ACTION_RETURN
}

// prepare_runtime_switch 是 LoongArch64 trap 处理 的辅助函数，负责 prepare runtime switch 相关的状态更新或结果计算。
fn prepare_runtime_switch(
    current_pid: Pid,
    next_pid: Pid,
) -> Result<TaskRuntimeSwitch, SyscallError> {
    prepare_task_runtime_switch(current_pid, next_pid).map_err(map_task_runtime_error)
}

// 将 task runtime error 映射为调用方需要的错误码或状态。
const fn map_task_runtime_error(error: TaskRuntimeError) -> SyscallError {
    match error {
        TaskRuntimeError::FileDescriptor(_) => SyscallError::Invalid,
        TaskRuntimeError::InvalidPid | TaskRuntimeError::NotRegistered => SyscallError::NoProcess,
        TaskRuntimeError::SlotFull => SyscallError::NoMemory,
    }
}

// 将 scheduler error 映射为调用方需要的错误码或状态。
const fn map_scheduler_error(error: SchedulerError) -> SyscallError {
    match error {
        SchedulerError::AddressSpaceRootInvalid
        | SchedulerError::DeadlineOverflow
        | SchedulerError::InvalidDeadline
        | SchedulerError::KernelStackMissing
        | SchedulerError::KernelStackUnaligned
        | SchedulerError::SavedStackPointerSlotMissing
        | SchedulerError::SavedStackPointerSlotUnaligned => SyscallError::Invalid,
        SchedulerError::InvalidPid | SchedulerError::NotRegistered => SyscallError::NoProcess,
        SchedulerError::QueueFull => SyscallError::NoMemory,
        SchedulerError::NotRunning
        | SchedulerError::SameKernelStack
        | SchedulerError::SameSavedStackPointerSlot
        | SchedulerError::SameTask
        | SchedulerError::TaskContextMissing
        | SchedulerError::TaskExists
        | SchedulerError::TaskNotPrepared
        | SchedulerError::TaskPrepared
        | SchedulerError::TaskSleeping
        | SchedulerError::TaskWaiting => SyscallError::NotSupported,
    }
}

// 将 blocked context switch blocker 映射为调用方需要的错误码或状态。
fn map_blocked_context_switch_blocker(
    blocker: crate::kernel::scheduler::BlockedContextSwitchBlocker,
) -> SyscallError {
    match blocker {
        crate::kernel::scheduler::BlockedContextSwitchBlocker::Scheduler(error) => {
            map_scheduler_error(error)
        }
        crate::kernel::scheduler::BlockedContextSwitchBlocker::Context(error) => {
            map_context_switch_blocker(error)
        }
    }
}

// 将 context switch blocker 映射为调用方需要的错误码或状态。
const fn map_context_switch_blocker(blocker: ContextSwitchBlocker) -> SyscallError {
    match blocker {
        ContextSwitchBlocker::SavedStackPointerSlotMissing
        | ContextSwitchBlocker::SavedStackPointerSlotUnaligned
        | ContextSwitchBlocker::KernelStackMissing
        | ContextSwitchBlocker::KernelStackUnaligned => SyscallError::Invalid,
        ContextSwitchBlocker::SameSavedStackPointerSlot | ContextSwitchBlocker::SameKernelStack => {
            SyscallError::NotSupported
        }
    }
}

// 将 user map error 映射为调用方需要的错误码或状态。
const fn map_user_map_error(error: UserMapError) -> isize {
    match error {
        UserMapError::FrameExhausted => SyscallError::NoMemory.errno(),
        UserMapError::NotReady => SyscallError::NoDevice.errno(),
        UserMapError::Unsupported => SyscallError::NotSupported.errno(),
        UserMapError::AddressOverflow
        | UserMapError::AlreadyMapped
        | UserMapError::InvalidRange
        | UserMapError::PermissionDenied => SyscallError::Invalid.errno(),
    }
}

// ESTAT_IS_TIMER 是架构定时器相关常量，用来配置周期中断或清除计时器状态。
const ESTAT_IS_TIMER: usize = 1 << 11;
// ESTAT_EXCCODE_SHIFT 是架构定时器相关常量，用来配置周期中断或清除计时器状态。
const ESTAT_EXCCODE_SHIFT: usize = 16;
// ESTAT_EXCCODE_MASK 是架构定时器相关常量，用来配置周期中断或清除计时器状态。
const ESTAT_EXCCODE_MASK: usize = 0x3f;
// PRMD_PPLV_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const PRMD_PPLV_MASK: usize = 0x3;
// PRMD_PPLV_USER 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PRMD_PPLV_USER: usize = 0x3;
// EXCCODE_TLBL 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXCCODE_TLBL: usize = 1;
// EXCCODE_TLBS 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXCCODE_TLBS: usize = 2;
// EXCCODE_TLBI 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXCCODE_TLBI: usize = 3;
// EXCCODE_TLBM 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXCCODE_TLBM: usize = 4;
// EXCCODE_SYS 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXCCODE_SYS: usize = 11;
// LOONGARCH_TRAP_ACTION_RETURN 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LOONGARCH_TRAP_ACTION_RETURN: usize = 0;
// LOONGARCH_TRAP_ACTION_FATAL 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LOONGARCH_TRAP_ACTION_FATAL: usize = 1;
// LOONGARCH_TRAP_ACTION_EXIT 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LOONGARCH_TRAP_ACTION_EXIT: usize = 2;
// LOONGARCH_TRAP_ACTION_RETURN_NO_SIGNAL_CHECK 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LOONGARCH_TRAP_ACTION_RETURN_NO_SIGNAL_CHECK: usize = 3;

// LoongArchTrapFrame 保存跨 trap、调度或用户态返回必须恢复的执行上下文。
#[derive(Clone, Copy)]
#[repr(C)]
pub struct LoongArchTrapFrame {
    regs: [usize; 32],
    era: usize,
    estat: usize,
    badv: usize,
    prmd: usize,
}

// _ 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const _: [(); 288] = [(); core::mem::size_of::<LoongArchTrapFrame>()];

// 集中实现 LoongArchTrapFrame 的方法，确保字段不变量只在类型内部被维护。
impl LoongArchTrapFrame {
    // 构造 LoongArch64 trap 处理 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            regs: [0; 32],
            era: 0,
            estat: 0,
            badv: 0,
            prmd: 0,
        }
    }

    // 返回 is from user 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_from_user(&self) -> bool {
        self.prmd & PRMD_PPLV_MASK == PRMD_PPLV_USER
    }

    // 返回 exception code 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn exception_code(&self) -> usize {
        (self.estat >> ESTAT_EXCCODE_SHIFT) & ESTAT_EXCCODE_MASK
    }

    // 返回 syscall frame 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn syscall_frame(&self) -> SyscallFrame {
        let number = self.regs[11];
        let mut arguments = [
            self.regs[4],
            self.regs[5],
            self.regs[6],
            self.regs[7],
            self.regs[8],
            self.regs[9],
        ];
        if number == SYS_CLONE {
            arguments.swap(3, 4);
        }
        SyscallFrame::new(number, arguments)
    }

    // advance_after_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 advance after syscall 相关的状态更新或结果计算。
    pub fn advance_after_syscall(&mut self) {
        self.era = self.era.saturating_add(4);
    }

    // 写入 return，同时集中处理短写、地址错误或输出失败。
    pub fn write_return(&mut self, value: isize) {
        self.regs[4] = value as usize;
    }

    // 写入 stack pointer，同时集中处理短写、地址错误或输出失败。
    pub fn write_stack_pointer(&mut self, value: usize) {
        self.regs[3] = value;
    }

    // 写入 thread pointer，同时集中处理短写、地址错误或输出失败。
    pub fn write_thread_pointer(&mut self, value: usize) {
        self.regs[2] = value;
    }

    // 返回 stack pointer 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn stack_pointer(self) -> usize {
        self.regs[3]
    }

    // 写入 exec entry，同时集中处理短写、地址错误或输出失败。
    pub fn write_exec_entry(&mut self, pending: PendingUserEntry) {
        let layout = pending.address_space().plan();
        let registers = pending.registers();
        self.era = layout.entry().value();
        self.regs[3] = layout.initial_stack_pointer();
        self.regs[4] = registers.arg0();
        self.regs[5] = registers.arg1();
        self.regs[6] = registers.arg2();
    }

    // 构造 from user entry 对应值，并在入口处建立字段之间的不变量。
    pub fn from_user_entry(pending: PendingUserEntry, prmd: usize) -> Self {
        let mut frame = Self::empty();
        frame.prmd = prmd;
        frame.write_exec_entry(pending);
        frame
    }
}
