use crate::arch::contract::{
    BoundaryMode, HardwareReadiness, ReadinessReason, UserEntryState, UserEntryTrapStackRequest,
    UserEntryTrapStackState,
};
use crate::core::task::PendingUserEntry;

#[cfg(target_arch = "loongarch64")]
use super::trap::LoongArchTrapFrame;

#[cfg(target_arch = "loongarch64")]
core::arch::global_asm!(
    r#"
    .section .bss.trap, "aw", @nobits
    .align 12
    .globl __loongarch64_user_trap_stack
__loongarch64_user_trap_stack:
    .space 262144
    .globl __loongarch64_user_trap_stack_top
__loongarch64_user_trap_stack_top:
"#
);

#[cfg(target_arch = "loongarch64")]
unsafe extern "C" {
    // __loongarch64_user_trap_stack_top 是 内核核心代码 的辅助函数，负责 loongarch64 user trap stack top 相关的状态更新或结果计算。
    fn __loongarch64_user_trap_stack_top();
    // __loongarch64_restore_user_trap_frame 是 内核核心代码 的辅助函数，负责 loongarch64 restore user trap frame 相关的状态更新或结果计算。
    fn __loongarch64_restore_user_trap_frame(frame: *const LoongArchTrapFrame) -> !;
}

// PRMD_PPLV_USER 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const PRMD_PPLV_USER: usize = 3;
// PRMD_PIE 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const PRMD_PIE: usize = 1 << 2;
// EUEN_FPE 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const EUEN_FPE: usize = 1;

// 汇总 内核核心代码 当前是否可用以及阻塞原因，启动流程据此决定是否启用该能力。
pub const fn readiness() -> HardwareReadiness {
    HardwareReadiness::NotReady(ReadinessReason::UserAddressSpaceMissing)
}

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
#[cfg(target_arch = "loongarch64")]
unsafe fn apply_user_return(pending: PendingUserEntry) -> ! {
    let trap_stack_top = __loongarch64_user_trap_stack_top as *const () as usize;
    apply_user_return_with_trap_stack(pending, trap_stack_top)
}

// apply_user_return_with_trap_stack 是 内核核心代码 的辅助函数，负责 apply user return with trap stack 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
unsafe fn apply_user_return_with_trap_stack(pending: PendingUserEntry, trap_stack_top: usize) -> ! {
    let prmd = PRMD_PPLV_USER | PRMD_PIE;
    let frame = LoongArchTrapFrame::from_user_entry(pending, prmd);

    enable_floating_point();
    write_ks0(trap_stack_top);
    __loongarch64_restore_user_trap_frame(&frame)
}

// enable_floating_point 是 内核核心代码 的辅助函数，负责 enable floating point 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
unsafe fn enable_floating_point() {
    let mut euen: usize;
    core::arch::asm!("csrrd {value}, 0x2", value = out(reg) euen, options(nostack));
    euen |= EUEN_FPE;
    core::arch::asm!("csrwr {value}, 0x2", value = inout(reg) euen => _, options(nostack));
}

// 写入 ks0，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
unsafe fn write_ks0(value: usize) {
    core::arch::asm!("csrwr {value}, 0x30", value = inout(reg) value => _, options(nostack));
}

// apply_user_return 是 内核核心代码 的辅助函数，负责 apply user return 相关的状态更新或结果计算。
#[cfg(not(target_arch = "loongarch64"))]
unsafe fn apply_user_return(_pending: PendingUserEntry) -> UserEntryState {
    UserEntryState::Unsupported(
        crate::arch::contract::UserEntryUnsupported::HardwareExecutionNotVerified,
    )
}

// apply_user_return_with_trap_stack 是 内核核心代码 的辅助函数，负责 apply user return with trap stack 相关的状态更新或结果计算。
#[cfg(not(target_arch = "loongarch64"))]
unsafe fn apply_user_return_with_trap_stack(
    _pending: PendingUserEntry,
    _trap_stack_top: usize,
) -> UserEntryTrapStackState {
    UserEntryTrapStackState::Unsupported(
        crate::arch::contract::UserEntryUnsupported::HardwareExecutionNotVerified,
    )
}
