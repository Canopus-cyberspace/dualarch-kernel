use super::*;

// sys_inotify_init1 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_inotify_init1<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    nofile_limit: usize,
) -> isize {
    let flags = frame.arg(0);
    if flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
        return SyscallError::Invalid.errno();
    }
    if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 1) {
        return error.errno();
    }
    match vfs.inotify(flags & O_CLOEXEC != 0, flags & O_NONBLOCK != 0) {
        Ok(fd) => limit_new_fd(vfs, fd, nofile_limit),
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_inotify_add_watch 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_inotify_add_watch<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let path_ptr = frame.arg(1);
    if path_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if frame.arg(2) > u32::MAX as usize {
        return SyscallError::Invalid.errno();
    }
    let mask = frame.arg(2) as u32;
    if mask & !INOTIFY_SUPPORTED_MASK != 0 || mask & INOTIFY_WATCH_MASK == 0 {
        return SyscallError::Invalid.errno();
    }
    if mask & IN_MASK_ADD != 0 && mask & IN_MASK_CREATE != 0 {
        return SyscallError::Invalid.errno();
    }

    let mut path = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if path_len == 0 {
        return SyscallError::NoEntry.errno();
    }

    match vfs.inotify_add_watch(frame.arg(0), &path[..path_len], mask) {
        Ok(wd) => wd as isize,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_inotify_rm_watch 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_inotify_rm_watch<V: SyscallVfs>(frame: SyscallFrame, vfs: &V) -> isize {
    if frame.arg(1) > i32::MAX as usize {
        return SyscallError::Invalid.errno();
    }
    match vfs.inotify_remove_watch(frame.arg(0), frame.arg(1) as i32) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}
