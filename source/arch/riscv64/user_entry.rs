//! RISC-V 从 supervisor 模式进入用户模式的最后一步。
//!
//! 共享内核准备 `PendingUserEntry`；本 BSP 模块把这个架构中立状态转换为 CSR 写入、
//! 用户寄存器设置，以及最终的 `sret`。

use crate::arch::contract::{
    BoundaryMode, HardwareReadiness, ReadinessReason, UserEntryState, UserEntryTrapStackRequest,
    UserEntryTrapStackState,
};
use crate::core::task::PendingUserEntry;

#[cfg(target_arch = "riscv64")]
use super::trap::RiscvUserTrapFrame;

#[cfg(target_arch = "riscv64")]
unsafe extern "C" {
    // __riscv64_user_trap_stack_top 是 内核核心代码 的辅助函数，负责 riscv64 user trap stack top 相关的状态更新或结果计算。
    fn __riscv64_user_trap_stack_top();
    // __riscv64_restore_user_trap_frame 是 内核核心代码 的辅助函数，负责 riscv64 restore user trap frame 相关的状态更新或结果计算。
    fn __riscv64_restore_user_trap_frame(frame: *const RiscvUserTrapFrame) -> !;
}

// SSTATUS_SPP 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "riscv64")]
const SSTATUS_SPP: usize = 1 << 8;
// SSTATUS_SPIE 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "riscv64")]
const SSTATUS_SPIE: usize = 1 << 5;

// 汇总 内核核心代码 当前是否可用以及阻塞原因，启动流程据此决定是否启用该能力。
pub const fn readiness() -> HardwareReadiness {
    HardwareReadiness::NotReady(ReadinessReason::UserAddressSpaceMissing)
}

/// 根据请求的边界模式规划、准备或真正执行用户态返回。
// enter_user 是 内核核心代码 的辅助函数，负责 enter user 相关的状态更新或结果计算。
pub fn enter_user(pending: PendingUserEntry, mode: BoundaryMode) -> UserEntryState {
    match mode {
        BoundaryMode::Inspect => UserEntryState::Planned(pending),
        BoundaryMode::Prepare => UserEntryState::Prepared(pending),
        BoundaryMode::ApplyUnsafe => unsafe { apply_user_return(pending) },
    }
}

// enter_user_with_trap_stack 是 内核核心代码 的辅助函数，负责 enter user with trap stack 相关的状态更新或结果计算。
pub fn enter_user_with_trap_stack(
    request: UserEntryTrapStackRequest,
    mode: BoundaryMode,
) -> UserEntryTrapStackState {
    match mode {
        BoundaryMode::Inspect => UserEntryTrapStackState::Planned(request),
        BoundaryMode::Prepare => UserEntryTrapStackState::Prepared(request),
        BoundaryMode::ApplyUnsafe => unsafe {
            apply_user_return_with_trap_stack(request.pending(), request.trap_stack_top())
        },
    }
}

// apply_user_return 是 内核核心代码 的辅助函数，负责 apply user return 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
unsafe fn apply_user_return(pending: PendingUserEntry) -> ! {
    // `sret` 会在 `sepc` 处恢复执行，并通过清除 SPP 进入用户模式。
    // `sscratch` 预先设置为内核 trap 栈，使下一次异常或 syscall 时 trap 入口
    // 能从用户栈切换出来。
    let trap_stack_top = __riscv64_user_trap_stack_top as *const () as usize;
    apply_user_return_with_trap_stack(pending, trap_stack_top)
}

// apply_user_return_with_trap_stack 是 内核核心代码 的辅助函数，负责 apply user return with trap stack 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
unsafe fn apply_user_return_with_trap_stack(pending: PendingUserEntry, trap_stack_top: usize) -> ! {
    let status = initial_user_status();
    let frame = RiscvUserTrapFrame::from_user_entry(pending, status);
    core::arch::asm!("csrw sscratch, {0}", in(reg) trap_stack_top, options(nostack, preserves_flags));
    __riscv64_restore_user_trap_frame(&frame)
}

// initial_user_status 是 内核核心代码 的辅助函数，负责 initial user status 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
unsafe fn initial_user_status() -> usize {
    let status: usize;
    core::arch::asm!("csrr {0}, sstatus", out(reg) status, options(nomem, nostack, preserves_flags));
    (status & !SSTATUS_SPP) | SSTATUS_SPIE
}

// apply_user_return 是 内核核心代码 的辅助函数，负责 apply user return 相关的状态更新或结果计算。
#[cfg(not(target_arch = "riscv64"))]
unsafe fn apply_user_return(_pending: PendingUserEntry) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

// apply_user_return_with_trap_stack 是 内核核心代码 的辅助函数，负责 apply user return with trap stack 相关的状态更新或结果计算。
#[cfg(not(target_arch = "riscv64"))]
unsafe fn apply_user_return_with_trap_stack(
    _pending: PendingUserEntry,
    _trap_stack_top: usize,
) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
