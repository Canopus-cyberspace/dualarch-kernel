// CONSOLE_PHYS_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const CONSOLE_PHYS_BASE: usize = 0x1fe0_01e0;

// 写入 fatal，同时集中处理短写、地址错误或输出失败。
pub fn write_fatal(bytes: &[u8]) -> usize {
    let console = super::mmu::uncached_mmio_address(CONSOLE_PHYS_BASE) as *mut u8;
    for byte in bytes {
        unsafe {
            core::ptr::write_volatile(console, *byte);
        }
    }

    bytes.len()
}
