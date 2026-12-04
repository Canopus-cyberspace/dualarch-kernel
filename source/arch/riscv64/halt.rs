//! RISC-V halt and QEMU/OpenSBI shutdown path.

use crate::arch::contract::HaltReason;

// SBI_EXT_SRST 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "riscv64")]
const SBI_EXT_SRST: usize = 0x5352_5354;
// SBI_SRST_SYSTEM_RESET 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "riscv64")]
const SBI_SRST_SYSTEM_RESET: usize = 0;
// SBI_RESET_TYPE_SHUTDOWN 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "riscv64")]
const SBI_RESET_TYPE_SHUTDOWN: usize = 0;
// SBI_RESET_REASON_NONE 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "riscv64")]
const SBI_RESET_REASON_NONE: usize = 0;

/// 在 fatal 或内核已完成条件下停驻当前 hart。
// halt 是 内核核心代码 的辅助函数，负责 halt 相关的状态更新或结果计算。
pub fn halt(reason: HaltReason) -> ! {
    if matches!(reason, HaltReason::NoRunnableWork) {
        try_shutdown();
    }

    loop {
        wait_for_interrupt();
    }
}

// try_shutdown 是 内核核心代码 的辅助函数，负责 try shutdown 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
fn try_shutdown() {
    unsafe {
        let _ = sbi_system_reset(SBI_RESET_TYPE_SHUTDOWN, SBI_RESET_REASON_NONE);
    }
}

// try_shutdown 是 内核核心代码 的辅助函数，负责 try shutdown 相关的状态更新或结果计算。
#[cfg(not(target_arch = "riscv64"))]
fn try_shutdown() {}

// wait_for_interrupt 是 内核核心代码 的辅助函数，负责 wait for interrupt 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
#[inline(always)]
fn wait_for_interrupt() {
    unsafe {
        core::arch::asm!("wfi", options(nomem, nostack));
    }
}

// wait_for_interrupt 是 内核核心代码 的辅助函数，负责 wait for interrupt 相关的状态更新或结果计算。
#[cfg(not(target_arch = "riscv64"))]
#[inline(always)]
fn wait_for_interrupt() {
    core::hint::spin_loop();
}

// sbi_system_reset 是 内核核心代码 的辅助函数，负责 sbi system reset 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
unsafe fn sbi_system_reset(reset_type: usize, reset_reason: usize) -> isize {
    let mut error = reset_type;
    core::arch::asm!(
        "ecall",
        inlateout("a0") error,
        inlateout("a1") reset_reason => _,
        in("a6") SBI_SRST_SYSTEM_RESET,
        in("a7") SBI_EXT_SRST,
        options(nostack)
    );
    error as isize
}
