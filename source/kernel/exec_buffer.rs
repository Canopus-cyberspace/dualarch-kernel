//! Shared kernel exec staging buffer.

// EXEC_SCRATCH_BUFFER_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(crate) const EXEC_SCRATCH_BUFFER_SIZE: usize = 16 * 1024 * 1024;

// ExecScratchBuffer 同时保存缓冲区内容和有效长度，避免容量与实际数据范围混淆。
#[repr(align(4096))]
struct ExecScratchBuffer {
    bytes: [u8; EXEC_SCRATCH_BUFFER_SIZE],
}

// EXEC_SCRATCH_BUFFER 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut EXEC_SCRATCH_BUFFER: ExecScratchBuffer = ExecScratchBuffer {
    bytes: [0; EXEC_SCRATCH_BUFFER_SIZE],
};

// 返回 exec 阶段复用的临时缓冲区，避免在无堆环境中动态分配。
pub(crate) unsafe fn exec_scratch_buffer() -> &'static mut [u8] {
    let ptr = core::ptr::addr_of_mut!(EXEC_SCRATCH_BUFFER.bytes) as *mut u8;
    unsafe { core::slice::from_raw_parts_mut(ptr, EXEC_SCRATCH_BUFFER_SIZE) }
}
