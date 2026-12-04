use crate::core::mm::{KernelImageRange, KernelImageRangeError, KernelLayout, KernelSectionRange};

unsafe extern "C" {
    // __kernel_start 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
    static __kernel_start: u8;
    // __kernel_end 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
    static __kernel_end: u8;
    // __text_start 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
    static __text_start: u8;
    // __text_end 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
    static __text_end: u8;
    // __rodata_start 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
    static __rodata_start: u8;
    // __rodata_end 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
    static __rodata_end: u8;
    // __data_start 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
    static __data_start: u8;
    // __data_end 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
    static __data_end: u8;
    // __bss_start 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
    static __bss_start: u8;
    // __bss_end 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
    static __bss_end: u8;
}

// kernel_image_range 是 内核编排层 的辅助函数，负责 kernel image range 相关的状态更新或结果计算。
pub fn kernel_image_range() -> Result<KernelImageRange, KernelImageRangeError> {
    let start = core::ptr::addr_of!(__kernel_start) as usize;
    let end = core::ptr::addr_of!(__kernel_end) as usize;

    KernelImageRange::new(start, end)
}

// kernel_layout 是 内核编排层 的辅助函数，负责 kernel layout 相关的状态更新或结果计算。
pub fn kernel_layout() -> Result<KernelLayout, KernelImageRangeError> {
    let image = kernel_image_range()?;
    let text = KernelSectionRange::new(
        core::ptr::addr_of!(__text_start) as usize,
        core::ptr::addr_of!(__text_end) as usize,
    )?;
    let rodata = KernelSectionRange::new(
        core::ptr::addr_of!(__rodata_start) as usize,
        core::ptr::addr_of!(__rodata_end) as usize,
    )?;
    let data = KernelSectionRange::new(
        core::ptr::addr_of!(__data_start) as usize,
        core::ptr::addr_of!(__data_end) as usize,
    )?;
    let bss = KernelSectionRange::new(
        core::ptr::addr_of!(__bss_start) as usize,
        core::ptr::addr_of!(__bss_end) as usize,
    )?;

    KernelLayout::new(image, text, rodata, data, bss)
}
