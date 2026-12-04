use super::*;

// sys_mount 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_mount<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let source_ptr = frame.arg(0);
    let target_ptr = frame.arg(1);
    let filesystem_ptr = frame.arg(2);
    let flags = frame.arg(3);
    let data_ptr = frame.arg(4);
    if source_ptr == 0 || target_ptr == 0 || filesystem_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if data_ptr != 0 {
        return SyscallError::NotSupported.errno();
    }

    let mut source = [0u8; SYSCALL_PATH_MAX];
    let source_len = match copy_user_c_string(memory, source_ptr, &mut source) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    let mut target = [0u8; SYSCALL_PATH_MAX];
    let target_len = match copy_user_c_string(memory, target_ptr, &mut target) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    let mut filesystem = [0u8; SYSCALL_PATH_MAX];
    let filesystem_len = match copy_user_c_string(memory, filesystem_ptr, &mut filesystem) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if target_len == 0 {
        return SyscallError::NoEntry.errno();
    }
    if source_len == 0 || filesystem_len == 0 {
        return SyscallError::Invalid.errno();
    }

    match vfs.mount(
        &source[..source_len],
        &target[..target_len],
        &filesystem[..filesystem_len],
        flags,
    ) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_umount2 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_umount2<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let target_ptr = frame.arg(0);
    if target_ptr == 0 {
        return SyscallError::Fault.errno();
    }

    let mut target = [0u8; SYSCALL_PATH_MAX];
    let target_len = match copy_user_c_string(memory, target_ptr, &mut target) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if target_len == 0 {
        return SyscallError::NoEntry.errno();
    }

    match vfs.unmount(&target[..target_len], frame.arg(1)) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}
