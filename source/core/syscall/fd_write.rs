use super::*;

// 引入 descriptor 子模块，将descriptor 相关逻辑从当前入口拆开。
mod descriptor;
// 引入 ioctl 子模块，将ioctl 相关逻辑从当前入口拆开。
mod ioctl;
// 引入 limits 子模块，将limits 相关逻辑从当前入口拆开。
mod limits;
// 引入 pipe_write 子模块，将pipe_write 相关逻辑从当前入口拆开。
mod pipe_write;
// 引入 range_copy 子模块，将range_copy 相关逻辑从当前入口拆开。
mod range_copy;
// 引入 util 子模块，将util 相关逻辑从当前入口拆开。
mod util;

pub(super) use self::descriptor::{
    close_fd_pair, ensure_new_fd_capacity, limit_new_fd, sys_dup, sys_dup3,
};
pub(super) use self::ioctl::sys_ioctl;
pub(super) use self::limits::{
    current_file_size_limit_cursor, positioned_file_size_limit_cursor, FileSizeLimitCursor,
};
pub(super) use self::pipe_write::{
    ensure_pipe_buf_atomic_write, fd_write_block_or_errno, pipe_broken_signal_outcome,
};
pub(super) use self::range_copy::{
    sys_copy_file_range, sys_sendfile, sys_splice, sys_tee, sys_vmsplice,
};
pub(super) use self::util::{is_stdio_fd, min_usize};

// sys_pwrite64 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_pwrite64<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    file_size_limit: u64,
) -> isize {
    let offset = frame.arg(3);
    if offset > isize::MAX as usize {
        return SyscallError::Invalid.errno();
    }
    match write_at_from_user_buffer(
        frame.arg(0),
        offset as u64,
        frame.arg(1),
        frame.arg(2),
        memory,
        vfs,
        file_size_limit,
    ) {
        Ok(written) => written as isize,
        Err(error) => error.errno(),
    }
}
// sys_write 负责从用户缓冲区取出数据并写入文件描述符。
pub(super) fn sys_write<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
    file_size_limit: u64,
    process: Option<&mut Process>,
) -> SyscallOutcome {
    let fd = frame.arg(0);
    let user_ptr = frame.arg(1);
    let len = frame.arg(2);
    if let Err(error) = ensure_pipe_buf_atomic_write(fd, len, vfs) {
        return match error {
            SyscallError::WouldBlock => {
                fd_write_block_or_errno(current_pid, SYS_WRITE, fd, user_ptr, len, vfs)
            }
            SyscallError::BrokenPipe => pipe_broken_signal_outcome(memory, process),
            error => SyscallOutcome::Return(error.errno()),
        };
    }
    match write_user_buffer(fd, user_ptr, len, memory, vfs, file_size_limit) {
        Ok(written) => SyscallOutcome::Return(written as isize),
        Err(SyscallError::WouldBlock) => {
            fd_write_block_or_errno(current_pid, SYS_WRITE, fd, user_ptr, len, vfs)
        }
        Err(SyscallError::BrokenPipe) => pipe_broken_signal_outcome(memory, process),
        Err(error) => SyscallOutcome::Return(error.errno()),
    }
}
// sys_writev 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_writev<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
    file_size_limit: u64,
    process: Option<&mut Process>,
) -> SyscallOutcome {
    let fd = frame.arg(0);
    let iov = frame.arg(1);
    let iovcnt = frame.arg(2);
    let vectors = match copy_user_iovecs(memory, iov, iovcnt) {
        Ok(vectors) => vectors,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };

    if let Err(error) = ensure_pipe_buf_atomic_write(fd, vectors.total_len, vfs) {
        return match error {
            SyscallError::WouldBlock => {
                fd_write_block_or_errno(current_pid, SYS_WRITEV, fd, iov, iovcnt, vfs)
            }
            SyscallError::BrokenPipe => pipe_broken_signal_outcome(memory, process),
            error => SyscallOutcome::Return(error.errno()),
        };
    }
    match writev_from_user_buffers(fd, vectors, memory, vfs, file_size_limit) {
        Ok(written) => SyscallOutcome::Return(written as isize),
        Err(SyscallError::WouldBlock) => {
            fd_write_block_or_errno(current_pid, SYS_WRITEV, fd, iov, iovcnt, vfs)
        }
        Err(SyscallError::BrokenPipe) => pipe_broken_signal_outcome(memory, process),
        Err(error) => SyscallOutcome::Return(error.errno()),
    }
}
// writev_from_user_buffers 是 文件写入系统调用 的辅助函数，负责 writev from user buffers 相关的状态更新或结果计算。
pub(super) fn writev_from_user_buffers<R: UserMemoryReader, V: SyscallVfs>(
    fd: usize,
    vectors: UserIoVecs,
    memory: &R,
    vfs: &V,
    file_size_limit: u64,
) -> Result<usize, SyscallError> {
    let mut total = 0usize;
    let mut index = 0usize;
    let mut file_limit = current_file_size_limit_cursor(fd, file_size_limit, vfs)?;
    while index < vectors.count {
        let (base, len) = match copy_user_iovec_at(memory, vectors.table, index) {
            Ok(entry) => entry,
            Err(_) if total != 0 => break,
            Err(error) => return Err(error),
        };
        let write_len = match file_limit.allowed_len(len) {
            Ok(len) => len,
            Err(_) if total != 0 => break,
            Err(error) => return Err(error),
        };
        let written =
            match write_user_buffer_with_limit(fd, base, write_len, memory, vfs, &mut file_limit) {
                Ok(written) => written,
                Err(_) if total != 0 => break,
                Err(error) => return Err(error),
            };
        match checked_partial_io_total(total, written)? {
            Some(value) => total = value,
            None => break,
        }
        if written < len {
            break;
        }
        index += 1;
    }

    Ok(total)
}

// sys_pwritev 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_pwritev<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    offset: usize,
    flags: usize,
    file_size_limit: u64,
) -> isize {
    if let Err(error) = validate_pwritev2_flags(flags) {
        return error.errno();
    }
    let offset = match pwritev_effective_offset(frame.arg(0), offset, flags, vfs) {
        Ok(offset) => offset,
        Err(error) => return error.errno(),
    };
    if offset > isize::MAX as usize {
        return SyscallError::Invalid.errno();
    }
    let vectors = match copy_user_iovecs(memory, frame.arg(1), frame.arg(2)) {
        Ok(vectors) => vectors,
        Err(error) => return error.errno(),
    };
    match writev_at_from_user_buffers(
        frame.arg(0),
        vectors,
        offset as u64,
        memory,
        vfs,
        file_size_limit,
    ) {
        Ok(written) => written as isize,
        Err(error) => error.errno(),
    }
}

// sys_pwritev2 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_pwritev2<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    file_size_limit: u64,
) -> isize {
    let flags = frame.arg(5);
    let offset = match preadwritev2_offset(frame.arg(3), frame.arg(4)) {
        Ok(offset) => offset,
        Err(error) => return error.errno(),
    };
    sys_pwritev(frame, memory, vfs, offset, flags, file_size_limit)
}

// pwritev_effective_offset 是 文件写入系统调用 的辅助函数，负责 pwritev effective offset 相关的状态更新或结果计算。
fn pwritev_effective_offset<V: SyscallVfs>(
    fd: usize,
    offset: usize,
    flags: usize,
    vfs: &V,
) -> Result<usize, SyscallError> {
    if flags & RWF_APPEND == 0 {
        return Ok(offset);
    }
    let byte_len = vfs.fstat_fd(fd).map_err(map_vfs_runtime_error)?.byte_len();
    if byte_len > isize::MAX as u64 {
        return Err(SyscallError::Invalid);
    }
    Ok(byte_len as usize)
}

// writev_at_from_user_buffers 是 文件写入系统调用 的辅助函数，负责 writev at from user buffers 相关的状态更新或结果计算。
pub(super) fn writev_at_from_user_buffers<R: UserMemoryReader, V: SyscallVfs>(
    fd: usize,
    vectors: UserIoVecs,
    offset: u64,
    memory: &R,
    vfs: &V,
    file_size_limit: u64,
) -> Result<usize, SyscallError> {
    let mut total = 0usize;
    let mut index = 0usize;
    let mut file_limit = positioned_file_size_limit_cursor(fd, offset, file_size_limit, vfs)?;
    while index < vectors.count {
        let (base, len) = match copy_user_iovec_at(memory, vectors.table, index) {
            Ok(entry) => entry,
            Err(_) if total != 0 => break,
            Err(error) => return Err(error),
        };
        let write_offset = offset
            .checked_add(total as u64)
            .ok_or(SyscallError::Invalid)?;
        let write_len = match file_limit.allowed_len(len) {
            Ok(len) => len,
            Err(_) if total != 0 => break,
            Err(error) => return Err(error),
        };
        let written = match write_at_from_user_buffer_with_limit(
            fd,
            write_offset,
            base,
            write_len,
            memory,
            vfs,
            &mut file_limit,
        ) {
            Ok(written) => written,
            Err(_) if total != 0 => break,
            Err(error) => return Err(error),
        };
        match checked_partial_io_total(total, written)? {
            Some(value) => total = value,
            None => break,
        }
        if written < len {
            break;
        }
        index += 1;
    }

    Ok(total)
}

// 写入 at from user buffer，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_at_from_user_buffer<R: UserMemoryReader, V: SyscallVfs>(
    fd: usize,
    offset: u64,
    user_ptr: usize,
    len: usize,
    memory: &R,
    vfs: &V,
    file_size_limit: u64,
) -> Result<usize, SyscallError> {
    let mut file_limit = positioned_file_size_limit_cursor(fd, offset, file_size_limit, vfs)?;
    write_at_from_user_buffer_with_limit(fd, offset, user_ptr, len, memory, vfs, &mut file_limit)
}

// 写入 at from user buffer with limit，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_at_from_user_buffer_with_limit<R: UserMemoryReader, V: SyscallVfs>(
    fd: usize,
    offset: u64,
    user_ptr: usize,
    len: usize,
    memory: &R,
    vfs: &V,
    file_limit: &mut FileSizeLimitCursor,
) -> Result<usize, SyscallError> {
    if len == 0 {
        return Ok(0);
    }
    if len > isize::MAX as usize {
        return Err(SyscallError::Invalid);
    }
    if user_ptr == 0 {
        return Err(SyscallError::Fault);
    }

    let mut total = 0usize;
    let mut buffer = [0u8; WRITE_CHUNK];
    while total < len {
        let chunk_len = min_usize(WRITE_CHUNK, len - total);
        let chunk_len = match file_limit.allowed_len(chunk_len) {
            Ok(chunk_len) => chunk_len,
            Err(_) if total != 0 => break,
            Err(error) => return Err(error),
        };
        let chunk_ptr = user_ptr.checked_add(total).ok_or(SyscallError::Fault)?;
        if copy_from_user(memory, chunk_ptr, &mut buffer[..chunk_len]).is_err() {
            return Err(SyscallError::Fault);
        }
        let write_offset = offset
            .checked_add(total as u64)
            .ok_or(SyscallError::Invalid)?;
        let written = match vfs.write_fd_at(fd, write_offset, &buffer[..chunk_len]) {
            Ok(written) => written,
            Err(error) => {
                let syscall_error = map_vfs_runtime_error(error);
                if total != 0 {
                    break;
                }
                return Err(syscall_error);
            }
        };
        total += written;
        file_limit.advance(written)?;
        if written < chunk_len {
            break;
        }
    }

    Ok(total)
}
// 写入 user buffer，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_user_buffer<R: UserMemoryReader, V: SyscallVfs>(
    fd: usize,
    user_ptr: usize,
    len: usize,
    memory: &R,
    vfs: &V,
    file_size_limit: u64,
) -> Result<usize, SyscallError> {
    let mut file_limit = current_file_size_limit_cursor(fd, file_size_limit, vfs)?;
    write_user_buffer_with_limit(fd, user_ptr, len, memory, vfs, &mut file_limit)
}

// 写入 user buffer with limit，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_user_buffer_with_limit<R: UserMemoryReader, V: SyscallVfs>(
    fd: usize,
    user_ptr: usize,
    len: usize,
    memory: &R,
    vfs: &V,
    file_limit: &mut FileSizeLimitCursor,
) -> Result<usize, SyscallError> {
    if len == 0 {
        return Ok(0);
    }
    if len > isize::MAX as usize {
        return Err(SyscallError::Invalid);
    }

    let mut written = 0usize;
    let mut buffer = [0u8; WRITE_CHUNK];
    while written < len {
        let chunk_len = min_usize(WRITE_CHUNK, len - written);
        let chunk_len = match file_limit.allowed_len(chunk_len) {
            Ok(chunk_len) => chunk_len,
            Err(_) if written != 0 => break,
            Err(error) => return Err(error),
        };
        let chunk_ptr = match user_ptr.checked_add(written) {
            Some(address) => address,
            None => return Err(SyscallError::Fault),
        };
        if copy_from_user(memory, chunk_ptr, &mut buffer[..chunk_len]).is_err() {
            return Err(SyscallError::Fault);
        }

        let sink_written = if is_stdio_fd(fd) && !vfs.owns_stdio_fds() {
            match write_user_fd(fd, &buffer[..chunk_len]) {
                Ok(count) => count,
                Err(UserOutputError::UnsupportedFd) => return Err(SyscallError::BadFileDescriptor),
                Err(UserOutputError::SinkMissing) => return Err(SyscallError::Io),
            }
        } else {
            match vfs.write_fd(fd, &buffer[..chunk_len]) {
                Ok(count) => count,
                Err(error) => {
                    let syscall_error = map_vfs_runtime_error(error);
                    if syscall_error == SyscallError::WouldBlock && written != 0 {
                        break;
                    }
                    return Err(syscall_error);
                }
            }
        };
        written += sink_written;
        file_limit.advance(sink_written)?;
        if sink_written < chunk_len {
            break;
        }
    }

    Ok(written)
}
