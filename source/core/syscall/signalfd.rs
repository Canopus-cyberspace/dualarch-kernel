use super::*;

// sys_signalfd4 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_signalfd4<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    nofile_limit: usize,
) -> isize {
    let raw_fd = frame.arg(0) as isize;
    let mask_ptr = frame.arg(1);
    let sigset_size = frame.arg(2);
    let flags = frame.arg(3);
    if sigset_size != LINUX_RT_SIGSET_SIZE {
        return SyscallError::Invalid.errno();
    }
    if mask_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if flags & !(SFD_CLOEXEC | SFD_NONBLOCK) != 0 {
        return SyscallError::Invalid.errno();
    }

    let mut raw_mask = [0u8; LINUX_RT_SIGSET_SIZE];
    if copy_from_user(memory, mask_ptr, &mut raw_mask).is_err() {
        return SyscallError::Fault.errno();
    }
    let mask = usize::from_le_bytes(raw_mask);
    let existing_fd = if raw_fd == -1 {
        None
    } else if raw_fd < 0 {
        return SyscallError::BadFileDescriptor.errno();
    } else {
        Some(raw_fd as usize)
    };
    if existing_fd.is_none() {
        if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 1) {
            return error.errno();
        }
    }

    match vfs.signalfd(
        existing_fd,
        mask,
        flags & SFD_CLOEXEC != 0,
        flags & SFD_NONBLOCK != 0,
    ) {
        Ok(fd) if existing_fd.is_some() => fd as isize,
        Ok(fd) => limit_new_fd(vfs, fd, nofile_limit),
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}
