use super::*;

// XATTR_LIST_BUFFER_MAX 固定长度或数量边界，相关检查统一引用这个约束。
const XATTR_LIST_BUFFER_MAX: usize = 4096;

// sys_setxattr 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_setxattr<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    follow_final_symlink: bool,
) -> isize {
    let request = match read_setxattr_request(frame, memory) {
        Ok(request) => request,
        Err(error) => return error.errno(),
    };
    let (path, path_len) = match read_xattr_path(memory, frame.arg(0)) {
        Ok(path) => path,
        Err(error) => return error.errno(),
    };
    match vfs.set_xattr_path_at(
        AT_FDCWD,
        &path[..path_len],
        follow_final_symlink,
        &request.name[..request.name_len],
        &request.value[..request.value_len],
        request.mode,
    ) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_fsetxattr 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_fsetxattr<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let request = match read_setxattr_request(frame, memory) {
        Ok(request) => request,
        Err(error) => return error.errno(),
    };
    match vfs.set_xattr_fd(
        frame.arg(0),
        &request.name[..request.name_len],
        &request.value[..request.value_len],
        request.mode,
    ) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_getxattr 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_getxattr<
    R: UserMemoryReader + UserMemoryWriter,
    V: SyscallVfs,
>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    follow_final_symlink: bool,
) -> isize {
    let (path, path_len) = match read_xattr_path(memory, frame.arg(0)) {
        Ok(path) => path,
        Err(error) => return error.errno(),
    };
    let (name, name_len) = match read_xattr_name(memory, frame.arg(1)) {
        Ok(name) => name,
        Err(error) => return error.errno(),
    };
    get_xattr_to_user(frame.arg(2), frame.arg(3), memory, |out| {
        vfs.get_xattr_path_at(
            AT_FDCWD,
            &path[..path_len],
            follow_final_symlink,
            &name[..name_len],
            out,
        )
    })
}

// sys_fgetxattr 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_fgetxattr<
    R: UserMemoryReader + UserMemoryWriter,
    V: SyscallVfs,
>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let (name, name_len) = match read_xattr_name(memory, frame.arg(1)) {
        Ok(name) => name,
        Err(error) => return error.errno(),
    };
    get_xattr_to_user(frame.arg(2), frame.arg(3), memory, |out| {
        vfs.get_xattr_fd(frame.arg(0), &name[..name_len], out)
    })
}

// sys_listxattr 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_listxattr<
    R: UserMemoryReader + UserMemoryWriter,
    V: SyscallVfs,
>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    follow_final_symlink: bool,
) -> isize {
    let (path, path_len) = match read_xattr_path(memory, frame.arg(0)) {
        Ok(path) => path,
        Err(error) => return error.errno(),
    };
    list_xattrs_to_user(frame.arg(1), frame.arg(2), memory, |out| {
        vfs.list_xattr_path_at(AT_FDCWD, &path[..path_len], follow_final_symlink, out)
    })
}

// sys_flistxattr 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_flistxattr<W: UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &W,
    vfs: &V,
) -> isize {
    list_xattrs_to_user(frame.arg(1), frame.arg(2), memory, |out| {
        vfs.list_xattr_fd(frame.arg(0), out)
    })
}

// sys_removexattr 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_removexattr<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    follow_final_symlink: bool,
) -> isize {
    let (path, path_len) = match read_xattr_path(memory, frame.arg(0)) {
        Ok(path) => path,
        Err(error) => return error.errno(),
    };
    let (name, name_len) = match read_xattr_name(memory, frame.arg(1)) {
        Ok(name) => name,
        Err(error) => return error.errno(),
    };
    match vfs.remove_xattr_path_at(
        AT_FDCWD,
        &path[..path_len],
        follow_final_symlink,
        &name[..name_len],
    ) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_fremovexattr 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_fremovexattr<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let (name, name_len) = match read_xattr_name(memory, frame.arg(1)) {
        Ok(name) => name,
        Err(error) => return error.errno(),
    };
    match vfs.remove_xattr_fd(frame.arg(0), &name[..name_len]) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// SetXattrRequest 是 路径类系统调用 的状态载体，字段组合表达需要一起维护的不变量。
struct SetXattrRequest {
    name: [u8; XATTR_NAME_MAX],
    name_len: usize,
    value: [u8; VFS_OVERLAY_XATTR_VALUE_MAX],
    value_len: usize,
    mode: VfsXattrSetMode,
}

// 读取 setxattr request，并在结果进入路径类系统调用前完成边界和格式检查。
fn read_setxattr_request<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
) -> Result<SetXattrRequest, SyscallError> {
    let flags = frame.arg(4);
    if flags & !(XATTR_CREATE | XATTR_REPLACE) != 0 || flags == (XATTR_CREATE | XATTR_REPLACE) {
        return Err(SyscallError::Invalid);
    }
    let value_len = frame.arg(3);
    if value_len > XATTR_SIZE_MAX {
        return Err(SyscallError::MessageTooLong);
    }
    if value_len > VFS_OVERLAY_XATTR_VALUE_MAX {
        return Err(SyscallError::NoSpace);
    }
    if value_len != 0 && frame.arg(2) == 0 {
        return Err(SyscallError::Fault);
    }
    let (name, name_len) = read_xattr_name(memory, frame.arg(1))?;
    let mut value = [0u8; VFS_OVERLAY_XATTR_VALUE_MAX];
    if value_len != 0 {
        copy_from_user(memory, frame.arg(2), &mut value[..value_len])
            .map_err(|_| SyscallError::Fault)?;
    }
    let mode = match flags {
        XATTR_CREATE => VfsXattrSetMode::Create,
        XATTR_REPLACE => VfsXattrSetMode::Replace,
        _ => VfsXattrSetMode::Upsert,
    };
    Ok(SetXattrRequest {
        name,
        name_len,
        value,
        value_len,
        mode,
    })
}

// get_xattr_to_user 是 路径类系统调用 的辅助函数，负责 get xattr to user 相关的状态更新或结果计算。
fn get_xattr_to_user<W: UserMemoryWriter>(
    user_value: usize,
    user_size: usize,
    memory: &W,
    read: impl FnOnce(&mut [u8]) -> Result<usize, VfsRuntimeError>,
) -> isize {
    if user_size != 0 && user_value == 0 {
        return SyscallError::Fault.errno();
    }
    let mut value = [0u8; VFS_OVERLAY_XATTR_VALUE_MAX];
    let value_capacity = value.len();
    let out = if user_size == 0 {
        &mut value[..0]
    } else {
        &mut value[..user_size.min(value_capacity)]
    };
    let len = match read(out) {
        Ok(len) => len,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if user_size != 0 && copy_to_user(memory, user_value, &value[..len]).is_err() {
        return SyscallError::Fault.errno();
    }
    len as isize
}

// list_xattrs_to_user 是 路径类系统调用 的辅助函数，负责 list xattrs to user 相关的状态更新或结果计算。
fn list_xattrs_to_user<W: UserMemoryWriter>(
    user_list: usize,
    user_size: usize,
    memory: &W,
    list: impl Fn(&mut [u8]) -> Result<usize, VfsRuntimeError>,
) -> isize {
    if user_size != 0 && user_list == 0 {
        return SyscallError::Fault.errno();
    }
    let mut names = [0u8; XATTR_LIST_BUFFER_MAX];
    let required = match list(&mut names[..0]) {
        Ok(required) => required,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if user_size == 0 {
        return required as isize;
    }
    if required > names.len() {
        return SyscallError::NoSpace.errno();
    }
    if user_size < required {
        return SyscallError::Range.errno();
    }
    let written = match list(&mut names[..required]) {
        Ok(written) => written,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if copy_to_user(memory, user_list, &names[..written]).is_err() {
        return SyscallError::Fault.errno();
    }
    written as isize
}

// 读取 xattr path，并在结果进入路径类系统调用前完成边界和格式检查。
fn read_xattr_path<R: UserMemoryReader>(
    memory: &R,
    path_ptr: usize,
) -> Result<([u8; SYSCALL_PATH_MAX], usize), SyscallError> {
    if path_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let mut path = [0u8; SYSCALL_PATH_MAX];
    let path_len = copy_user_c_string(memory, path_ptr, &mut path)?;
    if path_len == 0 {
        return Err(SyscallError::NoEntry);
    }
    Ok((path, path_len))
}

// 读取 xattr name，并在结果进入路径类系统调用前完成边界和格式检查。
fn read_xattr_name<R: UserMemoryReader>(
    memory: &R,
    name_ptr: usize,
) -> Result<([u8; XATTR_NAME_MAX], usize), SyscallError> {
    if name_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let mut name_with_nul = [0u8; XATTR_NAME_MAX + 1];
    let name_len = match copy_user_c_string(memory, name_ptr, &mut name_with_nul) {
        Ok(len) => len,
        Err(SyscallError::NameTooLong) => return Err(SyscallError::Range),
        Err(error) => return Err(error),
    };
    if name_len == 0 {
        return Err(SyscallError::Range);
    }
    let mut name = [0u8; XATTR_NAME_MAX];
    name[..name_len].copy_from_slice(&name_with_nul[..name_len]);
    Ok((name, name_len))
}
