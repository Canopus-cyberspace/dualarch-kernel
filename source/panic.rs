use core::panic::PanicInfo;

// panic 处理入口直接停机，避免裸机环境继续执行到未知状态。
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    write_fatal(b"fatal panic\n");
    halt_fatal()
}

// 写入 fatal，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "riscv64")]
fn write_fatal(bytes: &[u8]) -> usize {
    crate::arch::riscv64::console::write_fatal(bytes)
}

// 写入 fatal，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
fn write_fatal(bytes: &[u8]) -> usize {
    crate::arch::loongarch64::console::write_fatal(bytes)
}

// 写入 fatal，同时集中处理短写、地址错误或输出失败。
#[cfg(not(any(target_arch = "riscv64", target_arch = "loongarch64")))]
fn write_fatal(_bytes: &[u8]) -> usize {
    0
}

// 进入不可恢复停机路径，用于 panic 或致命初始化错误。
#[cfg(target_arch = "riscv64")]
fn halt_fatal() -> ! {
    crate::arch::riscv64::halt::halt(crate::arch::contract::HaltReason::Fatal(
        crate::arch::contract::FatalReason::Panic,
    ))
}

// 进入不可恢复停机路径，用于 panic 或致命初始化错误。
#[cfg(target_arch = "loongarch64")]
fn halt_fatal() -> ! {
    crate::arch::loongarch64::halt::halt(crate::arch::contract::HaltReason::Fatal(
        crate::arch::contract::FatalReason::Panic,
    ))
}

// 进入不可恢复停机路径，用于 panic 或致命初始化错误。
#[cfg(not(any(target_arch = "riscv64", target_arch = "loongarch64")))]
fn halt_fatal() -> ! {
    loop {
        core::hint::spin_loop();
    }
}
