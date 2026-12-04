use super::*;

// sys_pipe2 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_pipe2<W: UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &W,
    vfs: &V,
    nofile_limit: usize,
) -> isize {
    let pipefd = frame.arg(0);
    let flags = frame.arg(1);
    if pipefd == 0 {
        return SyscallError::Fault.errno();
    }
    if flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
        return SyscallError::NotSupported.errno();
    }
    if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 2) {
        return error.errno();
    }

    let (read_fd, write_fd) = match vfs.pipe(flags & O_CLOEXEC != 0, flags & O_NONBLOCK != 0) {
        Ok(pair) => pair,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if read_fd > u32::MAX as usize || write_fd > u32::MAX as usize {
        close_fd_pair(vfs, read_fd, write_fd);
        return SyscallError::Invalid.errno();
    }
    if read_fd >= nofile_limit || write_fd >= nofile_limit {
        close_fd_pair(vfs, read_fd, write_fd);
        return SyscallError::TooManyOpenFiles.errno();
    }

    let mut raw = [0u8; 8];
    raw[..4].copy_from_slice(&(read_fd as u32).to_le_bytes());
    raw[4..].copy_from_slice(&(write_fd as u32).to_le_bytes());
    if copy_to_user(memory, pipefd, &raw).is_err() {
        close_fd_pair(vfs, read_fd, write_fd);
        SyscallError::Fault.errno()
    } else {
        0
    }
}
