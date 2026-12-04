use super::*;

// SPLICE_F_MOVE 是文件写入系统调用依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SPLICE_F_MOVE: usize = 0x01;
// SPLICE_F_NONBLOCK 是文件写入系统调用依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SPLICE_F_NONBLOCK: usize = 0x02;
// SPLICE_F_MORE 是文件写入系统调用依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SPLICE_F_MORE: usize = 0x04;
// SPLICE_F_GIFT 是文件写入系统调用依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SPLICE_F_GIFT: usize = 0x08;
// SPLICE_SUPPORTED_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const SPLICE_SUPPORTED_FLAGS: usize =
    SPLICE_F_MOVE | SPLICE_F_NONBLOCK | SPLICE_F_MORE | SPLICE_F_GIFT;

// sys_sendfile 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_sendfile<
    R: UserMemoryReader + UserMemoryWriter,
    V: SyscallVfs,
>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    file_size_limit: u64,
    process: Option<&mut Process>,
) -> SyscallOutcome {
    let out_fd = frame.arg(0);
    let in_fd = frame.arg(1);
    let offset_ptr = frame.arg(2);
    let count = frame.arg(3);
    if count > isize::MAX as usize {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    if count == 0 {
        return SyscallOutcome::Return(0);
    }

    let input_stat = match vfs.fstat_fd(in_fd) {
        Ok(stat) => stat,
        Err(error) => return SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    };
    if !input_stat.kind().is_regular() {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    match vfs.fd_readable(in_fd) {
        Ok(true) => {}
        Ok(false) => return SyscallOutcome::Return(SyscallError::BadFileDescriptor.errno()),
        Err(error) => return SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
    if !(is_stdio_fd(out_fd) && !vfs.owns_stdio_fds()) {
        match vfs.fd_writable(out_fd) {
            Ok(true) => {}
            Ok(false) => return SyscallOutcome::Return(SyscallError::BadFileDescriptor.errno()),
            Err(error) => return SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
        }
        if let Ok(output_stat) = vfs.fstat_fd(out_fd) {
            if output_stat.kind().is_regular() && output_stat.inode() == input_stat.inode() {
                return SyscallOutcome::Return(SyscallError::Invalid.errno());
            }
        }
    }

    let in_offset = match copy_file_range_start_offset(memory, vfs, in_fd, offset_ptr) {
        Ok(offset) => offset,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let copied = match sendfile_bytes(in_fd, out_fd, in_offset, count, vfs, file_size_limit) {
        Ok(copied) => copied,
        Err(SyscallError::BrokenPipe) => return pipe_broken_signal_outcome(memory, process),
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    if copied == 0 {
        return SyscallOutcome::Return(0);
    }
    if let Err(error) =
        copy_file_range_store_offset(memory, vfs, in_fd, offset_ptr, in_offset + copied as u64)
    {
        return SyscallOutcome::Return(error.errno());
    }
    SyscallOutcome::Return(copied as isize)
}

// sys_splice 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_splice<
    R: UserMemoryReader + UserMemoryWriter,
    V: SyscallVfs,
>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
    file_size_limit: u64,
    process: Option<&mut Process>,
) -> SyscallOutcome {
    let in_fd = frame.arg(0);
    let in_offset_ptr = frame.arg(1);
    let out_fd = frame.arg(2);
    let out_offset_ptr = frame.arg(3);
    let len = frame.arg(4);
    let flags = frame.arg(5);
    if flags & !SPLICE_SUPPORTED_FLAGS != 0 {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    if len > isize::MAX as usize {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    if len == 0 {
        return SyscallOutcome::Return(0);
    }

    let in_is_pipe = match fd_is_pipe(vfs, in_fd) {
        Ok(value) => value,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let out_is_pipe = match fd_is_pipe(vfs, out_fd) {
        Ok(value) => value,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    if !in_is_pipe && !out_is_pipe {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    if (in_is_pipe && in_offset_ptr != 0) || (out_is_pipe && out_offset_ptr != 0) {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }

    if let Some(outcome) = splice_output_wait_precheck(
        frame,
        vfs,
        current_pid,
        out_fd,
        out_is_pipe,
        flags & SPLICE_F_NONBLOCK != 0,
    ) {
        return outcome;
    }

    let in_offset = match splice_start_offset(memory, vfs, in_fd, in_is_pipe, in_offset_ptr) {
        Ok(offset) => offset,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let out_offset = match splice_start_offset(memory, vfs, out_fd, out_is_pipe, out_offset_ptr) {
        Ok(offset) => offset,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let out_is_socket = match fd_is_socket(vfs, out_fd) {
        Ok(value) => value,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };

    let copied = match splice_bytes(
        in_fd,
        out_fd,
        in_offset,
        out_offset,
        out_is_pipe,
        out_is_socket,
        len,
        vfs,
        file_size_limit,
    ) {
        Ok(copied) => copied,
        Err(SyscallError::WouldBlock) => {
            return splice_input_wait_or_errno(
                frame,
                vfs,
                current_pid,
                in_fd,
                flags & SPLICE_F_NONBLOCK != 0,
            );
        }
        Err(SyscallError::BrokenPipe) => return pipe_broken_signal_outcome(memory, process),
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    if copied == 0 {
        return SyscallOutcome::Return(0);
    }
    if let Err(error) = splice_store_offset(memory, in_offset_ptr, in_offset, copied) {
        return SyscallOutcome::Return(error.errno());
    }
    if let Err(error) = splice_store_offset(memory, out_offset_ptr, out_offset, copied) {
        return SyscallOutcome::Return(error.errno());
    }
    SyscallOutcome::Return(copied as isize)
}

// sys_vmsplice 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_vmsplice<
    R: UserMemoryReader + UserMemoryWriter,
    V: SyscallVfs,
>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
    process: Option<&mut Process>,
) -> SyscallOutcome {
    let fd = frame.arg(0);
    let iov = frame.arg(1);
    let iovcnt = frame.arg(2);
    let flags = frame.arg(3);
    if flags & !SPLICE_SUPPORTED_FLAGS != 0 {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    match vfs.fd_pipe_id(fd) {
        Ok(Some(_)) => {}
        Ok(None) => return SyscallOutcome::Return(SyscallError::Invalid.errno()),
        Err(error) => return SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
    let vectors = match copy_user_iovecs(memory, iov, iovcnt) {
        Ok(vectors) => vectors,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    if vectors.total_len == 0 {
        return SyscallOutcome::Return(0);
    }
    match writev_from_user_buffers(fd, vectors, memory, vfs, u64::MAX) {
        Ok(written) => SyscallOutcome::Return(written as isize),
        Err(SyscallError::WouldBlock) => {
            if flags & SPLICE_F_NONBLOCK != 0 {
                SyscallOutcome::Return(SyscallError::WouldBlock.errno())
            } else {
                vmsplice_write_wait_or_errno(frame, vfs, current_pid, fd)
            }
        }
        Err(SyscallError::BrokenPipe) => pipe_broken_signal_outcome(memory, process),
        Err(error) => SyscallOutcome::Return(error.errno()),
    }
}

// sys_tee 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_tee<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
    process: Option<&mut Process>,
) -> SyscallOutcome {
    let in_fd = frame.arg(0);
    let out_fd = frame.arg(1);
    let len = frame.arg(2);
    let flags = frame.arg(3);
    if flags & !SPLICE_SUPPORTED_FLAGS != 0 {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    if len > isize::MAX as usize {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    if len == 0 {
        return SyscallOutcome::Return(0);
    }

    let in_pipe = match vfs.fd_pipe_id(in_fd) {
        Ok(Some(pipe_id)) => pipe_id,
        Ok(None) => return SyscallOutcome::Return(SyscallError::Invalid.errno()),
        Err(error) => return SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    };
    let out_pipe = match vfs.fd_pipe_id(out_fd) {
        Ok(Some(pipe_id)) => pipe_id,
        Ok(None) => return SyscallOutcome::Return(SyscallError::Invalid.errno()),
        Err(error) => return SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    };
    if in_pipe == out_pipe {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }

    match tee_bytes(in_fd, out_fd, len, vfs) {
        Ok(copied) => SyscallOutcome::Return(copied as isize),
        Err(SyscallError::WouldBlock) => tee_wait_or_errno(
            frame,
            vfs,
            current_pid,
            in_fd,
            out_fd,
            flags & SPLICE_F_NONBLOCK != 0,
        ),
        Err(SyscallError::BrokenPipe) => pipe_broken_signal_outcome(memory, process),
        Err(error) => SyscallOutcome::Return(error.errno()),
    }
}

// tee_bytes 是 文件写入系统调用 的辅助函数，负责 tee bytes 相关的状态更新或结果计算。
fn tee_bytes<V: SyscallVfs>(
    in_fd: usize,
    out_fd: usize,
    len: usize,
    vfs: &V,
) -> Result<usize, SyscallError> {
    let mut copied = 0usize;
    let mut buffer = [0u8; READ_CHUNK];
    while copied < len {
        let requested = min_usize(READ_CHUNK, len - copied);
        let read = match vfs.peek_pipe_fd(in_fd, copied, &mut buffer[..requested]) {
            Ok(read) => read,
            Err(error) => {
                let error = map_vfs_runtime_error(error);
                if copied != 0 {
                    break;
                }
                return Err(error);
            }
        };
        if read == 0 {
            break;
        }
        let written = match vfs.write_fd(out_fd, &buffer[..read]) {
            Ok(written) => written,
            Err(error) => {
                let error = map_vfs_runtime_error(error);
                if copied != 0 {
                    break;
                }
                return Err(error);
            }
        };
        copied = copied.checked_add(written).ok_or(SyscallError::Invalid)?;
        if written == 0 || written < read {
            break;
        }
    }
    Ok(copied)
}

// tee_wait_or_errno 是 文件写入系统调用 的辅助函数，负责 tee wait or errno 相关的状态更新或结果计算。
fn tee_wait_or_errno<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    current_pid: Pid,
    in_fd: usize,
    out_fd: usize,
    nonblocking: bool,
) -> SyscallOutcome {
    if nonblocking {
        return SyscallOutcome::Return(SyscallError::WouldBlock.errno());
    }
    match vfs.fd_readable(in_fd) {
        Ok(false) => return tee_input_wait_or_errno(frame, vfs, current_pid, in_fd),
        Ok(true) => {}
        Err(error) => return SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
    match vfs.fd_writable(out_fd) {
        Ok(false) => tee_output_wait_or_errno(frame, vfs, current_pid, out_fd),
        Ok(true) => SyscallOutcome::Return(SyscallError::WouldBlock.errno()),
        Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
}

// tee_input_wait_or_errno 是 文件写入系统调用 的辅助函数，负责 tee input wait or errno 相关的状态更新或结果计算。
fn tee_input_wait_or_errno<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    current_pid: Pid,
    in_fd: usize,
) -> SyscallOutcome {
    match vfs.fd_pipe_id(in_fd) {
        Ok(Some(pipe_id)) => fd_wait_or_errno_on_fd(
            current_pid,
            frame,
            in_fd,
            vfs,
            scheduler::WaitChannel::pipe_readable(pipe_id),
            0,
        ),
        Ok(None) => SyscallOutcome::Return(SyscallError::Invalid.errno()),
        Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
}

// tee_output_wait_or_errno 是 文件写入系统调用 的辅助函数，负责 tee output wait or errno 相关的状态更新或结果计算。
fn tee_output_wait_or_errno<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    current_pid: Pid,
    out_fd: usize,
) -> SyscallOutcome {
    match vfs.fd_pipe_id(out_fd) {
        Ok(Some(pipe_id)) => fd_wait_or_errno_on_fd(
            current_pid,
            frame,
            out_fd,
            vfs,
            scheduler::WaitChannel::pipe_writable(pipe_id),
            0,
        ),
        Ok(None) => SyscallOutcome::Return(SyscallError::Invalid.errno()),
        Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
}

// vmsplice_write_wait_or_errno 是 文件写入系统调用 的辅助函数，负责 vmsplice write wait or errno 相关的状态更新或结果计算。
fn vmsplice_write_wait_or_errno<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    current_pid: Pid,
    fd: usize,
) -> SyscallOutcome {
    match vfs.fd_pipe_id(fd) {
        Ok(Some(pipe_id)) => fd_wait_or_errno_on_fd(
            current_pid,
            frame,
            fd,
            vfs,
            scheduler::WaitChannel::pipe_writable(pipe_id),
            0,
        ),
        Ok(None) => SyscallOutcome::Return(SyscallError::Invalid.errno()),
        Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
}

// 处理 fd is pipe 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn fd_is_pipe<V: SyscallVfs>(vfs: &V, fd: usize) -> Result<bool, SyscallError> {
    vfs.fd_pipe_id(fd)
        .map(|pipe| pipe.is_some())
        .map_err(map_vfs_runtime_error)
}

// 处理 fd is socket 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn fd_is_socket<V: SyscallVfs>(vfs: &V, fd: usize) -> Result<bool, SyscallError> {
    vfs.fd_socket_id(fd)
        .map(|socket| socket.is_some())
        .map_err(map_vfs_runtime_error)
}

// splice_start_offset 是 文件写入系统调用 的辅助函数，负责 splice start offset 相关的状态更新或结果计算。
fn splice_start_offset<R: UserMemoryReader, V: SyscallVfs>(
    memory: &R,
    vfs: &V,
    fd: usize,
    is_pipe: bool,
    offset_ptr: usize,
) -> Result<Option<u64>, SyscallError> {
    if is_pipe || offset_ptr == 0 {
        return Ok(None);
    }
    let offset = read_user_u64(memory, offset_ptr)?;
    if offset > isize::MAX as u64 {
        return Err(SyscallError::Invalid);
    }
    if !vfs
        .fstat_fd(fd)
        .map_err(map_vfs_runtime_error)?
        .kind()
        .is_regular()
    {
        return Err(SyscallError::Invalid);
    }
    Ok(Some(offset))
}

// splice_store_offset 是 文件写入系统调用 的辅助函数，负责 splice store offset 相关的状态更新或结果计算。
fn splice_store_offset<W: UserMemoryWriter>(
    memory: &W,
    offset_ptr: usize,
    offset: Option<u64>,
    copied: usize,
) -> Result<(), SyscallError> {
    let Some(offset) = offset else {
        return Ok(());
    };
    let next = offset
        .checked_add(copied as u64)
        .ok_or(SyscallError::Invalid)?;
    if offset_ptr != 0 {
        write_user_u64(memory, offset_ptr, next)?;
    }
    Ok(())
}

// splice_output_wait_precheck 是 文件写入系统调用 的辅助函数，负责 splice output wait precheck 相关的状态更新或结果计算。
fn splice_output_wait_precheck<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    current_pid: Pid,
    out_fd: usize,
    out_is_pipe: bool,
    nonblocking: bool,
) -> Option<SyscallOutcome> {
    let out_is_socket = match fd_is_socket(vfs, out_fd) {
        Ok(value) => value,
        Err(error) => return Some(SyscallOutcome::Return(error.errno())),
    };
    if !out_is_pipe && !out_is_socket {
        return None;
    }
    if let Err(error) = vfs.write_fd(out_fd, &[]) {
        return Some(SyscallOutcome::Return(map_vfs_runtime_error(error).errno()));
    }
    match vfs.fd_writable(out_fd) {
        Ok(true) => None,
        Ok(false) => Some(splice_output_wait_or_errno(
            frame,
            vfs,
            current_pid,
            out_fd,
            out_is_pipe,
            out_is_socket,
            nonblocking,
        )),
        Err(error) => Some(SyscallOutcome::Return(map_vfs_runtime_error(error).errno())),
    }
}

// splice_input_wait_or_errno 是 文件写入系统调用 的辅助函数，负责 splice input wait or errno 相关的状态更新或结果计算。
fn splice_input_wait_or_errno<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    current_pid: Pid,
    in_fd: usize,
    nonblocking: bool,
) -> SyscallOutcome {
    if nonblocking {
        return SyscallOutcome::Return(SyscallError::WouldBlock.errno());
    }
    match vfs.fd_pipe_id(in_fd) {
        Ok(Some(pipe_id)) => fd_wait_or_errno_on_fd(
            current_pid,
            frame,
            in_fd,
            vfs,
            scheduler::WaitChannel::pipe_readable(pipe_id),
            0,
        ),
        Ok(None) => match vfs.fd_socket_id(in_fd) {
            Ok(Some(socket_id)) => fd_wait_or_errno_on_fd(
                current_pid,
                frame,
                in_fd,
                vfs,
                scheduler::WaitChannel::socket_readable(socket_id),
                0,
            ),
            Ok(None) => SyscallOutcome::Return(SyscallError::WouldBlock.errno()),
            Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
        },
        Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
}

// splice_output_wait_or_errno 是 文件写入系统调用 的辅助函数，负责 splice output wait or errno 相关的状态更新或结果计算。
fn splice_output_wait_or_errno<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    current_pid: Pid,
    out_fd: usize,
    out_is_pipe: bool,
    out_is_socket: bool,
    nonblocking: bool,
) -> SyscallOutcome {
    if nonblocking {
        return SyscallOutcome::Return(SyscallError::WouldBlock.errno());
    }
    if out_is_pipe {
        return match vfs.fd_pipe_id(out_fd) {
            Ok(Some(pipe_id)) => fd_wait_or_errno_on_fd(
                current_pid,
                frame,
                out_fd,
                vfs,
                scheduler::WaitChannel::pipe_writable(pipe_id),
                0,
            ),
            Ok(None) => SyscallOutcome::Return(SyscallError::WouldBlock.errno()),
            Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
        };
    }
    if out_is_socket {
        return match vfs.fd_socket_id(out_fd) {
            Ok(Some(socket_id)) => fd_wait_or_errno_on_fd(
                current_pid,
                frame,
                out_fd,
                vfs,
                scheduler::WaitChannel::socket_writable(socket_id),
                0,
            ),
            Ok(None) => SyscallOutcome::Return(SyscallError::WouldBlock.errno()),
            Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
        };
    }
    SyscallOutcome::Return(SyscallError::WouldBlock.errno())
}

// splice_bytes 是 文件写入系统调用 的辅助函数，负责 splice bytes 相关的状态更新或结果计算。
fn splice_bytes<V: SyscallVfs>(
    in_fd: usize,
    out_fd: usize,
    in_offset: Option<u64>,
    out_offset: Option<u64>,
    out_is_pipe: bool,
    out_is_socket: bool,
    len: usize,
    vfs: &V,
    file_size_limit: u64,
) -> Result<usize, SyscallError> {
    let mut copied = 0usize;
    let mut buffer = [0u8; READ_CHUNK];
    let mut output_limit = splice_output_limit(out_fd, out_offset, file_size_limit, vfs)?;
    while copied < len {
        let chunk_len = min_usize(READ_CHUNK, len - copied);
        let chunk_len =
            match splice_output_chunk_len(out_fd, out_is_pipe, out_is_socket, chunk_len, vfs) {
                Ok(chunk_len) => chunk_len,
                Err(_) if copied != 0 => break,
                Err(error) => return Err(error),
            };
        let chunk_len = match output_limit.allowed_len(chunk_len) {
            Ok(chunk_len) => chunk_len,
            Err(_) if copied != 0 => break,
            Err(error) => return Err(error),
        };
        if chunk_len == 0 {
            break;
        }
        let read = match splice_read_input(in_fd, in_offset, copied, &mut buffer[..chunk_len], vfs)
        {
            Ok(read) => read,
            Err(_) if copied != 0 => break,
            Err(error) => return Err(error),
        };
        if read == 0 {
            break;
        }
        let written = match splice_write_output(out_fd, out_offset, copied, &buffer[..read], vfs) {
            Ok(written) => written,
            Err(_) if copied != 0 => break,
            Err(error) => return Err(error),
        };
        copied = copied.checked_add(written).ok_or(SyscallError::Invalid)?;
        output_limit.advance(written)?;
        if written == 0 || written < read {
            break;
        }
    }
    Ok(copied)
}

// splice_output_limit 是 文件写入系统调用 的辅助函数，负责 splice output limit 相关的状态更新或结果计算。
fn splice_output_limit<V: SyscallVfs>(
    out_fd: usize,
    out_offset: Option<u64>,
    file_size_limit: u64,
    vfs: &V,
) -> Result<FileSizeLimitCursor, SyscallError> {
    match out_offset {
        Some(offset) => positioned_file_size_limit_cursor(out_fd, offset, file_size_limit, vfs),
        None => current_file_size_limit_cursor(out_fd, file_size_limit, vfs),
    }
}

// splice_output_chunk_len 是 文件写入系统调用 的辅助函数，负责 splice output chunk len 相关的状态更新或结果计算。
fn splice_output_chunk_len<V: SyscallVfs>(
    out_fd: usize,
    out_is_pipe: bool,
    out_is_socket: bool,
    requested: usize,
    vfs: &V,
) -> Result<usize, SyscallError> {
    if out_is_pipe {
        return match vfs.fd_pipe_write_capacity(out_fd) {
            Ok(Some(0)) => Err(SyscallError::WouldBlock),
            Ok(Some(capacity)) => Ok(min_usize(requested, capacity)),
            Ok(None) => Ok(requested),
            Err(error) => Err(map_vfs_runtime_error(error)),
        };
    }
    if out_is_socket {
        return Ok(min_usize(requested, 1));
    }
    Ok(requested)
}

// splice_read_input 是 文件写入系统调用 的辅助函数，负责 splice read input 相关的状态更新或结果计算。
fn splice_read_input<V: SyscallVfs>(
    in_fd: usize,
    in_offset: Option<u64>,
    copied: usize,
    out: &mut [u8],
    vfs: &V,
) -> Result<usize, SyscallError> {
    match in_offset {
        Some(offset) => vfs
            .read_fd_at(
                in_fd,
                offset
                    .checked_add(copied as u64)
                    .ok_or(SyscallError::Invalid)?,
                out,
            )
            .map_err(map_vfs_runtime_error),
        None => vfs.read_fd(in_fd, out).map_err(map_vfs_runtime_error),
    }
}

// splice_write_output 是 文件写入系统调用 的辅助函数，负责 splice write output 相关的状态更新或结果计算。
fn splice_write_output<V: SyscallVfs>(
    out_fd: usize,
    out_offset: Option<u64>,
    copied: usize,
    bytes: &[u8],
    vfs: &V,
) -> Result<usize, SyscallError> {
    match out_offset {
        Some(offset) => vfs
            .write_fd_at(
                out_fd,
                offset
                    .checked_add(copied as u64)
                    .ok_or(SyscallError::Invalid)?,
                bytes,
            )
            .map_err(map_vfs_runtime_error),
        None => sendfile_write_output(out_fd, bytes, vfs),
    }
}

// 处理 sendfile bytes 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(in crate::core::syscall) fn sendfile_bytes<V: SyscallVfs>(
    in_fd: usize,
    out_fd: usize,
    in_offset: u64,
    count: usize,
    vfs: &V,
    file_size_limit: u64,
) -> Result<usize, SyscallError> {
    let mut copied = 0usize;
    let mut buffer = [0u8; READ_CHUNK];
    let mut output_limit = current_file_size_limit_cursor(out_fd, file_size_limit, vfs)?;
    while copied < count {
        let chunk_len = min_usize(READ_CHUNK, count - copied);
        let chunk_len = match output_limit.allowed_len(chunk_len) {
            Ok(chunk_len) => chunk_len,
            Err(_) if copied != 0 => break,
            Err(error) => return Err(error),
        };
        let read_offset = in_offset
            .checked_add(copied as u64)
            .ok_or(SyscallError::Invalid)?;
        let read = match vfs.read_fd_at(in_fd, read_offset, &mut buffer[..chunk_len]) {
            Ok(read) => read,
            Err(error) => {
                if copied != 0 {
                    break;
                }
                return Err(map_vfs_runtime_error(error));
            }
        };
        if read == 0 {
            break;
        }
        let written = match sendfile_write_output(out_fd, &buffer[..read], vfs) {
            Ok(written) => written,
            Err(error) => {
                if copied != 0 {
                    break;
                }
                return Err(error);
            }
        };
        copied = copied.checked_add(written).ok_or(SyscallError::Invalid)?;
        output_limit.advance(written)?;
        if written < read {
            break;
        }
    }
    Ok(copied)
}

// 处理 sendfile write output 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(in crate::core::syscall) fn sendfile_write_output<V: SyscallVfs>(
    out_fd: usize,
    bytes: &[u8],
    vfs: &V,
) -> Result<usize, SyscallError> {
    if is_stdio_fd(out_fd) && !vfs.owns_stdio_fds() {
        match write_user_fd(out_fd, bytes) {
            Ok(count) => Ok(count),
            Err(UserOutputError::UnsupportedFd) => Err(SyscallError::BadFileDescriptor),
            Err(UserOutputError::SinkMissing) => Err(SyscallError::Io),
        }
    } else {
        vfs.write_fd(out_fd, bytes).map_err(map_vfs_runtime_error)
    }
}

// sys_copy_file_range 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_copy_file_range<
    R: UserMemoryReader + UserMemoryWriter,
    V: SyscallVfs,
>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    file_size_limit: u64,
) -> isize {
    let in_fd = frame.arg(0);
    let in_offset_ptr = frame.arg(1);
    let out_fd = frame.arg(2);
    let out_offset_ptr = frame.arg(3);
    let len = frame.arg(4);
    let flags = frame.arg(5);
    if flags != 0 {
        return SyscallError::NotSupported.errno();
    }
    if len > isize::MAX as usize {
        return SyscallError::Invalid.errno();
    }
    if len == 0 {
        return 0;
    }

    let input_stat = match vfs.fstat_fd(in_fd) {
        Ok(stat) => stat,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    let output_stat = match vfs.fstat_fd(out_fd) {
        Ok(stat) => stat,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if !input_stat.kind().is_regular() || !output_stat.kind().is_regular() {
        return SyscallError::Invalid.errno();
    }
    match vfs.fd_readable(in_fd) {
        Ok(true) => {}
        Ok(false) => return SyscallError::BadFileDescriptor.errno(),
        Err(error) => return map_vfs_runtime_error(error).errno(),
    }
    match vfs.fd_writable(out_fd) {
        Ok(true) => {}
        Ok(false) => return SyscallError::BadFileDescriptor.errno(),
        Err(error) => return map_vfs_runtime_error(error).errno(),
    }

    let in_offset = match copy_file_range_start_offset(memory, vfs, in_fd, in_offset_ptr) {
        Ok(offset) => offset,
        Err(error) => return error.errno(),
    };
    let out_offset = match copy_file_range_start_offset(memory, vfs, out_fd, out_offset_ptr) {
        Ok(offset) => offset,
        Err(error) => return error.errno(),
    };
    if input_stat.inode() == output_stat.inode()
        && ranges_overlap_u64(in_offset, out_offset, len as u64)
    {
        return SyscallError::Invalid.errno();
    }

    let copied = match copy_file_range_bytes(
        in_fd,
        out_fd,
        in_offset,
        out_offset,
        len,
        vfs,
        file_size_limit,
    ) {
        Ok(copied) => copied,
        Err(error) => return error.errno(),
    };
    if copied == 0 {
        return 0;
    }
    if let Err(error) =
        copy_file_range_store_offset(memory, vfs, in_fd, in_offset_ptr, in_offset + copied as u64)
    {
        return error.errno();
    }
    if let Err(error) = copy_file_range_store_offset(
        memory,
        vfs,
        out_fd,
        out_offset_ptr,
        out_offset + copied as u64,
    ) {
        return error.errno();
    }
    copied as isize
}

// 在用户空间和内核缓冲之间复制 file range start offset，所有访问都经过地址边界校验。
pub(in crate::core::syscall) fn copy_file_range_start_offset<R: UserMemoryReader, V: SyscallVfs>(
    memory: &R,
    vfs: &V,
    fd: usize,
    offset_ptr: usize,
) -> Result<u64, SyscallError> {
    let offset = if offset_ptr == 0 {
        vfs.lseek_fd(fd, 0, 1).map_err(map_vfs_runtime_error)?
    } else {
        read_user_u64(memory, offset_ptr)?
    };
    if offset > isize::MAX as u64 {
        return Err(SyscallError::Invalid);
    }
    Ok(offset)
}

// 在用户空间和内核缓冲之间复制 file range store offset，所有访问都经过地址边界校验。
pub(in crate::core::syscall) fn copy_file_range_store_offset<W: UserMemoryWriter, V: SyscallVfs>(
    memory: &W,
    vfs: &V,
    fd: usize,
    offset_ptr: usize,
    offset: u64,
) -> Result<(), SyscallError> {
    if offset > isize::MAX as u64 {
        return Err(SyscallError::Invalid);
    }
    if offset_ptr == 0 {
        vfs.set_fd_offset(fd, offset).map_err(map_fd_error)
    } else {
        write_user_u64(memory, offset_ptr, offset)
    }
}

// 在用户空间和内核缓冲之间复制 file range bytes，所有访问都经过地址边界校验。
pub(in crate::core::syscall) fn copy_file_range_bytes<V: SyscallVfs>(
    in_fd: usize,
    out_fd: usize,
    in_offset: u64,
    out_offset: u64,
    len: usize,
    vfs: &V,
    file_size_limit: u64,
) -> Result<usize, SyscallError> {
    let mut copied = 0usize;
    let mut buffer = [0u8; READ_CHUNK];
    let mut output_limit =
        positioned_file_size_limit_cursor(out_fd, out_offset, file_size_limit, vfs)?;
    while copied < len {
        let chunk_len = min_usize(READ_CHUNK, len - copied);
        let chunk_len = match output_limit.allowed_len(chunk_len) {
            Ok(chunk_len) => chunk_len,
            Err(_) if copied != 0 => break,
            Err(error) => return Err(error),
        };
        let read_offset = in_offset
            .checked_add(copied as u64)
            .ok_or(SyscallError::Invalid)?;
        let read = match vfs.read_fd_at(in_fd, read_offset, &mut buffer[..chunk_len]) {
            Ok(read) => read,
            Err(error) => {
                if copied != 0 {
                    break;
                }
                return Err(map_vfs_runtime_error(error));
            }
        };
        if read == 0 {
            break;
        }
        let write_offset = out_offset
            .checked_add(copied as u64)
            .ok_or(SyscallError::Invalid)?;
        let written = match vfs.write_fd_at(out_fd, write_offset, &buffer[..read]) {
            Ok(written) => written,
            Err(error) => {
                if copied != 0 {
                    break;
                }
                return Err(map_vfs_runtime_error(error));
            }
        };
        copied = copied.checked_add(written).ok_or(SyscallError::Invalid)?;
        output_limit.advance(written)?;
        if written < read {
            break;
        }
    }
    Ok(copied)
}

// ranges_overlap_u64 是 文件写入系统调用 的辅助函数，负责 ranges overlap u64 相关的状态更新或结果计算。
pub(in crate::core::syscall) fn ranges_overlap_u64(left: u64, right: u64, len: u64) -> bool {
    if len == 0 {
        return false;
    }
    let left_end = match left.checked_add(len) {
        Some(value) => value,
        None => return true,
    };
    let right_end = match right.checked_add(len) {
        Some(value) => value,
        None => return true,
    };
    left < right_end && right < left_end
}
