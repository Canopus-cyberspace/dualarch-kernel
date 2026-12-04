use crate::arch::contract::HaltReason;

// LS7A_RESET_REG 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const LS7A_RESET_REG: usize = 0x100e_001c;
// LS7A_SHUTDOWN_VALUE 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const LS7A_SHUTDOWN_VALUE: u8 = 0x34;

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
#[cfg(target_arch = "loongarch64")]
fn try_shutdown() {
    unsafe {
        core::ptr::write_volatile(
            super::mmu::uncached_mmio_address(LS7A_RESET_REG) as *mut u8,
            LS7A_SHUTDOWN_VALUE,
        );
    }
}

// try_shutdown 是 内核核心代码 的辅助函数，负责 try shutdown 相关的状态更新或结果计算。
#[cfg(not(target_arch = "loongarch64"))]
fn try_shutdown() {}

// wait_for_interrupt 是 内核核心代码 的辅助函数，负责 wait for interrupt 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
#[inline(always)]
fn wait_for_interrupt() {
    unsafe {
        core::arch::asm!("idle 0", options(nomem, nostack));
    }
}

// wait_for_interrupt 是 内核核心代码 的辅助函数，负责 wait for interrupt 相关的状态更新或结果计算。
#[cfg(not(target_arch = "loongarch64"))]
#[inline(always)]
fn wait_for_interrupt() {
    core::hint::spin_loop();
}
