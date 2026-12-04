//! Linux stat ABI encoding for VFS metadata.

use super::vfs::VfsStat;

// LINUX_STAT_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub const LINUX_STAT_SIZE: usize = 128;

// StatEncodingError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatEncodingError {
    ValueOutOfRange,
}

// 把内部状态编码为 linux stat 的 ABI 布局，保证写回格式稳定。
pub fn encode_linux_stat(
    stat: VfsStat,
    out: &mut [u8; LINUX_STAT_SIZE],
) -> Result<(), StatEncodingError> {
    if stat.byte_len() > i64::MAX as u64 || stat.blocks() > i64::MAX as u64 {
        return Err(StatEncodingError::ValueOutOfRange);
    }

    out.fill(0);
    put_u64(out, 0, 0);
    put_u64(out, 8, stat.inode() as u64);
    put_u32(out, 16, stat.mode() as u32);
    put_u32(out, 20, stat.links() as u32);
    put_u32(out, 24, stat.uid());
    put_u32(out, 28, stat.gid());
    put_u64(out, 32, 0);
    put_u64(out, 40, 0);
    put_i64(out, 48, stat.byte_len() as i64);
    put_u32(out, 56, stat.block_size());
    put_u32(out, 60, 0);
    put_i64(out, 64, stat.blocks() as i64);
    put_stat_timestamp(out, 72, stat.access_time());
    put_stat_timestamp(out, 88, stat.modification_time());
    put_stat_timestamp(out, 104, stat.change_time());
    Ok(())
}

// put_stat_timestamp 是 内核核心代码 的辅助函数，负责 put stat timestamp 相关的状态更新或结果计算。
fn put_stat_timestamp(
    out: &mut [u8; LINUX_STAT_SIZE],
    offset: usize,
    timestamp: super::vfs::VfsTimestamp,
) {
    put_i64(out, offset, timestamp.seconds());
    put_i64(out, offset + 8, timestamp.nanos() as i64);
}

// put_u64 是 内核核心代码 的辅助函数，负责 put u64 相关的状态更新或结果计算。
fn put_u64(out: &mut [u8; LINUX_STAT_SIZE], offset: usize, value: u64) {
    out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

// put_i64 是 内核核心代码 的辅助函数，负责 put i64 相关的状态更新或结果计算。
fn put_i64(out: &mut [u8; LINUX_STAT_SIZE], offset: usize, value: i64) {
    out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

// put_u32 是 内核核心代码 的辅助函数，负责 put u32 相关的状态更新或结果计算。
fn put_u32(out: &mut [u8; LINUX_STAT_SIZE], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
