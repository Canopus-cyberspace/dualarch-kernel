use core::sync::atomic::{AtomicUsize, Ordering};

// 标准输出 fd 编号，用户输出适配层用它识别普通输出。
const STDOUT_FD: usize = 1;
// 标准错误 fd 编号，用户输出适配层用它识别错误输出。
const STDERR_FD: usize = 2;

// OutputWriter 给复杂类型取语义化名称，让函数签名更接近业务含义。
type OutputWriter = fn(&[u8]) -> usize;

// USER_OUTPUT_WRITER 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static USER_OUTPUT_WRITER: AtomicUsize = AtomicUsize::new(0);

// UserOutputError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserOutputError {
    SinkMissing,
    UnsupportedFd,
}

// install_user_output_writer 是 评测输出适配 的辅助函数，负责 install user output writer 相关的状态更新或结果计算。
pub fn install_user_output_writer(writer: OutputWriter) {
    USER_OUTPUT_WRITER.store(writer as usize, Ordering::Release);
}

// 写入 user fd，同时集中处理短写、地址错误或输出失败。
pub fn write_user_fd(fd: usize, bytes: &[u8]) -> Result<usize, UserOutputError> {
    if fd != STDOUT_FD && fd != STDERR_FD {
        return Err(UserOutputError::UnsupportedFd);
    }

    let raw = USER_OUTPUT_WRITER.load(Ordering::Acquire);
    if raw == 0 {
        return Err(UserOutputError::SinkMissing);
    }

    let writer: OutputWriter = unsafe { core::mem::transmute(raw) };
    Ok(writer(bytes))
}
