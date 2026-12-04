use super::*;

// 处理 limit new fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(in crate::core::syscall) fn limit_new_fd<V: SyscallVfs>(
    vfs: &V,
    fd: usize,
    nofile_limit: usize,
) -> isize {
    if fd >= nofile_limit {
        let _ = vfs.close_fd(fd);
        SyscallError::TooManyOpenFiles.errno()
    } else {
        fd as isize
    }
}

// 确认 new fd capacity 的前置条件已经满足，失败时保持现有状态不变。
pub(in crate::core::syscall) fn ensure_new_fd_capacity<V: SyscallVfs>(
    vfs: &V,
    nofile_limit: usize,
    needed: usize,
) -> Result<(), SyscallError> {
    if needed == 0 || vfs.available_fd_slots_below(nofile_limit) >= needed {
        Ok(())
    } else {
        Err(SyscallError::TooManyOpenFiles)
    }
}

// 处理 close fd pair 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(in crate::core::syscall) fn close_fd_pair<V: SyscallVfs>(
    vfs: &V,
    read_fd: usize,
    write_fd: usize,
) {
    let _ = vfs.close_fd(write_fd);
    if read_fd != write_fd {
        let _ = vfs.close_fd(read_fd);
    }
}

// sys_dup 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_dup<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    nofile_limit: usize,
) -> isize {
    match vfs.duplicate_fd_min(frame.arg(0), 0, false) {
        Ok(fd) => limit_new_fd(vfs, fd, nofile_limit),
        Err(error) => map_fd_error(error).errno(),
    }
}

// sys_dup3 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_dup3<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    nofile_limit: usize,
) -> isize {
    let old_fd = frame.arg(0);
    let new_fd = frame.arg(1);
    let flags = frame.arg(2);
    if flags & !O_CLOEXEC != 0 {
        return SyscallError::Invalid.errno();
    }
    if old_fd == new_fd {
        return SyscallError::Invalid.errno();
    }
    if new_fd >= nofile_limit {
        return SyscallError::BadFileDescriptor.errno();
    }
    match vfs.duplicate_fd_to(old_fd, new_fd, flags & O_CLOEXEC != 0) {
        Ok(fd) => fd as isize,
        Err(error) => map_fd_error(error).errno(),
    }
}
