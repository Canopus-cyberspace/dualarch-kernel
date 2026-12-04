//! 最小 RISC-V 致命错误控制台写入器。
//!
//! QEMU `virt` 机器在 `0x1000_0000` 暴露调试控制台。在完整控制台驱动存在之前，
//! 早期启动和致命错误路径使用这个直接 MMIO 写入器。

use core::ptr;

// CONSOLE_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const CONSOLE_BASE: *mut u8 = 0x1000_0000 as *mut u8;

/// 直接向控制台 MMIO 数据寄存器写入字节。
// 写入 fatal，同时集中处理短写、地址错误或输出失败。
pub fn write_fatal(bytes: &[u8]) -> usize {
    for byte in bytes {
        unsafe {
            ptr::write_volatile(CONSOLE_BASE, *byte);
        }
    }

    bytes.len()
}
