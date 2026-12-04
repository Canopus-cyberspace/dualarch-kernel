use super::*;

// sys_newfstatat 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_newfstatat<
    R: UserMemoryReader + UserMemoryWriter,
    V: SyscallVfs,
>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let dirfd = frame.arg(0) as isize;
    let path_ptr = frame.arg(1);
    let statbuf = frame.arg(2);
    let flags = frame.arg(3);

    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return SyscallError::NotSupported.errno();
    }
    if path_ptr == 0 || statbuf == 0 {
        return SyscallError::Fault.errno();
    }

    let mut path_bytes = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path_bytes) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if path_len == 0 {
        if flags & AT_EMPTY_PATH == 0 {
            return SyscallError::NoEntry.errno();
        }
        if dirfd < 0 {
            return SyscallError::BadFileDescriptor.errno();
        }
        let stat = match vfs.fstat_fd(dirfd as usize) {
            Ok(stat) => stat,
            Err(error) => return map_vfs_runtime_error(error).errno(),
        };
        record_newfstatat_stat(stat);
        return write_stat_to_user(memory, statbuf, stat);
    }

    let path_slice = &path_bytes[..path_len];
    record_newfstatat_path(path_slice);
    let stat_result = if flags & AT_SYMLINK_NOFOLLOW != 0 {
        vfs.stat_path_at_nofollow(dirfd, path_slice)
    } else {
        vfs.stat_path_at(dirfd, path_slice)
    };
    let stat = match stat_result {
        Ok(stat) => stat,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    record_newfstatat_stat(stat);

    write_stat_to_user(memory, statbuf, stat)
}

// sys_statx 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_statx<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let dirfd = frame.arg(0) as isize;
    let path_ptr = frame.arg(1);
    let flags = frame.arg(2);
    let mask = frame.arg(3) as u32;
    let statbuf = frame.arg(4);

    let sync_flags = flags & AT_STATX_SYNC_TYPE;
    let supported_flags =
        AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH | AT_STATX_SYNC_TYPE;
    if flags & !supported_flags != 0 || sync_flags == AT_STATX_SYNC_TYPE {
        return SyscallError::Invalid.errno();
    }
    if mask & STATX_RESERVED != 0 {
        return SyscallError::Invalid.errno();
    }
    if path_ptr == 0 || statbuf == 0 {
        return SyscallError::Fault.errno();
    }

    let mut path_bytes = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path_bytes) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    let stat_result = if path_len == 0 {
        if flags & AT_EMPTY_PATH == 0 {
            return SyscallError::NoEntry.errno();
        }
        if dirfd == AT_FDCWD {
            vfs.stat_path_at(dirfd, b".")
        } else if dirfd < 0 {
            return SyscallError::BadFileDescriptor.errno();
        } else {
            vfs.fstat_fd(dirfd as usize)
        }
    } else if flags & AT_SYMLINK_NOFOLLOW != 0 {
        vfs.stat_path_at_nofollow(dirfd, &path_bytes[..path_len])
    } else {
        vfs.stat_path_at(dirfd, &path_bytes[..path_len])
    };
    let stat = match stat_result {
        Ok(stat) => stat,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };

    write_statx_to_user(memory, statbuf, stat)
}

// sys_readlinkat 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_readlinkat<
    R: UserMemoryReader + UserMemoryWriter,
    V: SyscallVfs,
>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let dirfd = frame.arg(0) as isize;
    let path_ptr = frame.arg(1);
    let buf = frame.arg(2);
    let bufsiz = frame.arg(3);

    if path_ptr == 0 || buf == 0 {
        return SyscallError::Fault.errno();
    }
    if bufsiz == 0 {
        return SyscallError::Invalid.errno();
    }

    let mut path_bytes = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path_bytes) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if path_len == 0 {
        return SyscallError::NoEntry.errno();
    }

    let mut target = [0u8; SYSCALL_PATH_MAX];
    let target_cap = min_usize(bufsiz, target.len());
    let copied = match vfs.readlink_at(dirfd, &path_bytes[..path_len], &mut target[..target_cap]) {
        Ok(copied) => copied,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if copy_to_user(memory, buf, &target[..copied]).is_err() {
        SyscallError::Fault.errno()
    } else {
        copied as isize
    }
}

// sys_statfs 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_statfs<
    R: UserMemoryReader + UserMemoryWriter,
    V: SyscallVfs,
>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let path_ptr = frame.arg(0);
    let statfs = frame.arg(1);
    if path_ptr == 0 || statfs == 0 {
        return SyscallError::Fault.errno();
    }
    let mut path = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if path_len == 0 {
        return SyscallError::NoEntry.errno();
    }
    let stat = match vfs.stat_path_at(AT_FDCWD, &path[..path_len]) {
        Ok(stat) => stat,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    write_statfs_to_user(memory, statfs, stat)
}

// sys_fstatfs 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_fstatfs<W: UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &W,
    vfs: &V,
) -> isize {
    let statfs = frame.arg(1);
    if statfs == 0 {
        return SyscallError::Fault.errno();
    }
    let stat = match vfs.fstat_fd(frame.arg(0)) {
        Ok(stat) => stat,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    write_statfs_to_user(memory, statfs, stat)
}
