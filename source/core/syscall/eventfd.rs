use super::*;

// sys_eventfd2 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_eventfd2<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    nofile_limit: usize,
) -> isize {
    let initval = frame.arg(0) as u32 as u64;
    let flags = frame.arg(1);
    if flags & !(EFD_SEMAPHORE | EFD_CLOEXEC | EFD_NONBLOCK) != 0 {
        return SyscallError::Invalid.errno();
    }
    if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 1) {
        return error.errno();
    }

    match vfs.eventfd(
        initval,
        flags & EFD_CLOEXEC != 0,
        flags & EFD_NONBLOCK != 0,
        flags & EFD_SEMAPHORE != 0,
    ) {
        Ok(fd) => limit_new_fd(vfs, fd, nofile_limit),
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}
