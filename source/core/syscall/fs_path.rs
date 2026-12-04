use super::*;

// 引入 metadata 子模块，将metadata 相关逻辑从当前入口拆开。
mod metadata;
// 引入 mount 子模块，将mount 相关逻辑从当前入口拆开。
mod mount;
// 引入 pipe 子模块，将pipe 相关逻辑从当前入口拆开。
mod pipe;
// 引入 xattr 子模块，将xattr 相关逻辑从当前入口拆开。
mod xattr;

// MKNOD_MODE_TYPE_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const MKNOD_MODE_TYPE_MASK: usize = 0o170000;
// MKNOD_MODE_REGULAR 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const MKNOD_MODE_REGULAR: usize = 0o100000;
// MKNOD_MODE_FIFO 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const MKNOD_MODE_FIFO: usize = 0o010000;
// MKNOD_MODE_CHAR 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const MKNOD_MODE_CHAR: usize = 0o020000;
// MKNOD_MODE_BLOCK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const MKNOD_MODE_BLOCK: usize = 0o060000;
// MKNOD_MODE_SOCKET 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const MKNOD_MODE_SOCKET: usize = 0o140000;

// EmptyPathTarget 列出路径类系统调用的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy)]
enum EmptyPathTarget {
    CurrentWorkingDirectory,
    FileDescriptor(usize),
}

pub(super) use metadata::{sys_fstatfs, sys_newfstatat, sys_readlinkat, sys_statfs, sys_statx};
pub(super) use mount::{sys_mount, sys_umount2};
pub(super) use pipe::sys_pipe2;

pub(super) use xattr::{
    sys_fgetxattr, sys_flistxattr, sys_fremovexattr, sys_fsetxattr, sys_getxattr, sys_listxattr,
    sys_removexattr, sys_setxattr,
};

// 处理 empty path target 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn empty_path_target(raw_dirfd: usize) -> Result<EmptyPathTarget, SyscallError> {
    let dirfd = raw_dirfd as isize;
    if dirfd == AT_FDCWD {
        Ok(EmptyPathTarget::CurrentWorkingDirectory)
    } else if dirfd < 0 {
        Err(SyscallError::BadFileDescriptor)
    } else {
        Ok(EmptyPathTarget::FileDescriptor(raw_dirfd))
    }
}

// 处理 stat empty path target 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn stat_empty_path_target<V: SyscallVfs>(
    vfs: &V,
    target: EmptyPathTarget,
) -> Result<VfsStat, VfsRuntimeError> {
    match target {
        EmptyPathTarget::CurrentWorkingDirectory => vfs.stat_path_at(AT_FDCWD, b"."),
        EmptyPathTarget::FileDescriptor(fd) => vfs.fstat_fd(fd),
    }
}

// sys_faccessat 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_faccessat<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> isize {
    sys_faccessat_common(frame, memory, vfs, current_pid, 0)
}

// sys_faccessat2 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_faccessat2<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> isize {
    sys_faccessat_common(frame, memory, vfs, current_pid, frame.arg(3))
}

// sys_faccessat_common 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_faccessat_common<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
    flags: usize,
) -> isize {
    let dirfd = frame.arg(0) as isize;
    let path_ptr = frame.arg(1);
    let mode = frame.arg(2);

    if path_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if mode & !0x7 != 0 {
        return SyscallError::Invalid.errno();
    }
    if flags & !(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return SyscallError::Invalid.errno();
    }

    let mut path_bytes = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path_bytes) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    let stat = if path_len == 0 {
        if flags & AT_EMPTY_PATH == 0 {
            return SyscallError::NoEntry.errno();
        }
        let target = match empty_path_target(frame.arg(0)) {
            Ok(target) => target,
            Err(error) => return error.errno(),
        };
        stat_empty_path_target(vfs, target)
    } else if flags & AT_SYMLINK_NOFOLLOW != 0 {
        vfs.stat_path_at_nofollow(dirfd, &path_bytes[..path_len])
    } else {
        vfs.stat_path_at(dirfd, &path_bytes[..path_len])
    };
    let stat = match stat {
        Ok(stat) => stat,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };

    let credentials = credentials_for_process(current_pid.value());
    let (uid, gid) = if flags & AT_EACCESS != 0 {
        (credentials.effective_uid(), credentials.effective_gid())
    } else {
        (credentials.real_uid(), credentials.real_gid())
    };
    let group_member = gid == stat.gid() || supplementary_group_contains(stat.gid());
    if stat.allows_access_for(mode as u8, uid, group_member) {
        0
    } else {
        SyscallError::PermissionDenied.errno()
    }
}

// sys_openat 负责基于目录 fd 和路径解析 VFS 节点并分配 fd。
pub(super) fn sys_openat<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    nofile_limit: usize,
) -> isize {
    let path_ptr = frame.arg(1);
    let flags = frame.arg(2);
    if path_ptr == 0 {
        return SyscallError::Fault.errno();
    }

    let options = match OpenOptions::from_linux_flags(flags) {
        Ok(options) => options,
        Err(error) => return map_open_options_error(error).errno(),
    };
    let mut path_bytes = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path_bytes) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if path_len == 0 {
        return SyscallError::NoEntry.errno();
    }
    if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 1) {
        return error.errno();
    }

    let fd = match vfs.open_path_at(
        frame.arg(0) as isize,
        &path_bytes[..path_len],
        options,
        mode_after_umask(frame.arg(3)),
    ) {
        Ok(fd) => fd,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    limit_new_fd(vfs, fd, nofile_limit)
}

// OpenHow 是 路径类系统调用 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct OpenHow {
    flags: usize,
    mode: usize,
    resolve: usize,
}

// sys_openat2 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_openat2<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    nofile_limit: usize,
) -> isize {
    let path_ptr = frame.arg(1);
    if path_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    let how = match read_open_how(memory, frame.arg(2), frame.arg(3)) {
        Ok(how) => how,
        Err(error) => return error.errno(),
    };
    let resolve = match open_resolve_flags(how.resolve) {
        Ok(resolve) => resolve,
        Err(error) => return error.errno(),
    };
    if how.mode & !FILE_MODE_BITS != 0 {
        return SyscallError::Invalid.errno();
    }
    if how.mode != 0 && how.flags & O_CREAT == 0 {
        return SyscallError::Invalid.errno();
    }

    let options = match OpenOptions::from_linux_flags(how.flags) {
        Ok(options) => options,
        Err(error) => return map_open_options_error(error).errno(),
    };
    let mut path_bytes = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path_bytes) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if path_len == 0 {
        return SyscallError::NoEntry.errno();
    }
    if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 1) {
        return error.errno();
    }

    let fd = match vfs.open_path_at_resolved(
        frame.arg(0) as isize,
        &path_bytes[..path_len],
        options,
        mode_after_umask(how.mode),
        resolve,
    ) {
        Ok(fd) => fd,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    limit_new_fd(vfs, fd, nofile_limit)
}

// sys_memfd_create 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_memfd_create<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    nofile_limit: usize,
) -> isize {
    let name_ptr = frame.arg(0);
    let flags = frame.arg(1);
    if name_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if flags & !MFD_KNOWN_MASK != 0 {
        return SyscallError::Invalid.errno();
    }
    if flags & MFD_HUGE_MASK != 0 && flags & MFD_HUGETLB == 0 {
        return SyscallError::Invalid.errno();
    }
    if flags & MFD_HUGETLB != 0 {
        return SyscallError::NotSupported.errno();
    }
    if flags & MFD_NOEXEC_SEAL != 0 && flags & MFD_EXEC != 0 {
        return SyscallError::Invalid.errno();
    }

    let mut name = [0u8; SYSCALL_PATH_MAX];
    let name_len = match copy_user_c_string(memory, name_ptr, &mut name) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if name_len > MEMFD_NAME_MAX {
        return SyscallError::Invalid.errno();
    }
    if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 1) {
        return error.errno();
    }

    let mut seals = if flags & MFD_ALLOW_SEALING != 0 {
        0
    } else {
        F_SEAL_SEAL
    };
    if flags & MFD_NOEXEC_SEAL != 0 {
        seals |= F_SEAL_EXEC;
    }
    match vfs.memfd(flags & MFD_CLOEXEC != 0, 0o600, seals) {
        Ok(fd) => limit_new_fd(vfs, fd, nofile_limit),
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// open_resolve_flags 是 路径类系统调用 的辅助函数，负责 open resolve flags 相关的状态更新或结果计算。
fn open_resolve_flags(raw: usize) -> Result<OpenResolveFlags, SyscallError> {
    if raw & !OPEN_RESOLVE_KNOWN_MASK != 0 {
        return Err(SyscallError::Invalid);
    }
    if raw & !OPEN_RESOLVE_SUPPORTED_MASK != 0 {
        return Err(SyscallError::NotSupported);
    }
    if raw & OPEN_RESOLVE_BENEATH != 0 && raw & OPEN_RESOLVE_IN_ROOT != 0 {
        return Err(SyscallError::Invalid);
    }

    Ok(OpenResolveFlags::new(
        raw & OPEN_RESOLVE_NO_XDEV != 0,
        raw & OPEN_RESOLVE_NO_MAGICLINKS != 0,
        raw & OPEN_RESOLVE_NO_SYMLINKS != 0,
        raw & OPEN_RESOLVE_BENEATH != 0,
        raw & OPEN_RESOLVE_IN_ROOT != 0,
    ))
}

// 读取 open how，并在结果进入路径类系统调用前完成边界和格式检查。
fn read_open_how<R: UserMemoryReader>(
    memory: &R,
    how_ptr: usize,
    size: usize,
) -> Result<OpenHow, SyscallError> {
    if how_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    if !(LINUX_OPEN_HOW_SIZE..=LINUX_OPEN_HOW_MAX_SIZE).contains(&size) {
        return Err(SyscallError::Invalid);
    }

    let mut raw = [0u8; LINUX_OPEN_HOW_MAX_SIZE];
    copy_from_user(memory, how_ptr, &mut raw[..size]).map_err(|_| SyscallError::Fault)?;
    let mut index = LINUX_OPEN_HOW_SIZE;
    while index < size {
        if raw[index] != 0 {
            return Err(SyscallError::Invalid);
        }
        index += 1;
    }

    Ok(OpenHow {
        flags: open_how_u64_field(&raw, LINUX_OPEN_HOW_FLAGS_OFFSET)?,
        mode: open_how_u64_field(&raw, LINUX_OPEN_HOW_MODE_OFFSET)?,
        resolve: open_how_u64_field(&raw, LINUX_OPEN_HOW_RESOLVE_OFFSET)?,
    })
}

// open_how_u64_field 是 路径类系统调用 的辅助函数，负责 open how u64 field 相关的状态更新或结果计算。
fn open_how_u64_field(
    raw: &[u8; LINUX_OPEN_HOW_MAX_SIZE],
    offset: usize,
) -> Result<usize, SyscallError> {
    let value = u64::from_le_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
        raw[offset + 4],
        raw[offset + 5],
        raw[offset + 6],
        raw[offset + 7],
    ]);
    usize::try_from(value).map_err(|_| SyscallError::Invalid)
}

// sys_chdir 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_chdir<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let path_ptr = frame.arg(0);
    if path_ptr == 0 {
        return SyscallError::Fault.errno();
    }

    let mut path_bytes = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path_bytes) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if path_len == 0 {
        return SyscallError::NoEntry.errno();
    }

    match vfs.change_dir(&path_bytes[..path_len]) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_fchdir 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_fchdir<V: SyscallVfs>(frame: SyscallFrame, vfs: &V) -> isize {
    match vfs.change_dir_fd(frame.arg(0)) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_chroot 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_chroot<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> isize {
    let path_ptr = frame.arg(0);
    if path_ptr == 0 {
        return SyscallError::Fault.errno();
    }

    let mut path_bytes = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path_bytes) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if path_len == 0 {
        return SyscallError::NoEntry.errno();
    }

    let path = &path_bytes[..path_len];
    let stat = match vfs.stat_path_at(AT_FDCWD, path) {
        Ok(stat) => stat,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if !stat.kind().is_directory() {
        return SyscallError::NotDirectory.errno();
    }

    let credentials = credentials_for_process(current_pid.value());
    let group_member =
        stat.gid() == credentials.filesystem_gid() || supplementary_group_contains(stat.gid());
    if !stat.allows_access_for(VFS_ACCESS_X_OK, credentials.filesystem_uid(), group_member) {
        return SyscallError::PermissionDenied.errno();
    }
    if !credentials.has_effective_capability(CAP_SYS_CHROOT) {
        return SyscallError::OperationNotPermitted.errno();
    }

    match vfs.change_root(path) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_fchmod 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_fchmod<V: SyscallVfs>(frame: SyscallFrame, vfs: &V, current_pid: Pid) -> isize {
    let stat = match vfs.fstat_fd(frame.arg(0)) {
        Ok(stat) => stat,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if !may_change_mode(stat, current_pid) {
        return SyscallError::OperationNotPermitted.errno();
    }
    match vfs.chmod_fd(frame.arg(0), (frame.arg(1) & FILE_MODE_BITS) as u16) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_fchmodat 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_fchmodat<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> isize {
    sys_fchmodat_common(frame, memory, vfs, current_pid, 0)
}

// sys_fchmodat2 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_fchmodat2<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> isize {
    sys_fchmodat_common(frame, memory, vfs, current_pid, frame.arg(3))
}

// sys_fchmodat_common 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_fchmodat_common<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
    flags: usize,
) -> isize {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return SyscallError::Invalid.errno();
    }
    let path_ptr = frame.arg(1);
    if path_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    let mut path = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if path_len == 0 {
        if flags & AT_EMPTY_PATH == 0 {
            return SyscallError::NoEntry.errno();
        }
        let target = match empty_path_target(frame.arg(0)) {
            Ok(target) => target,
            Err(error) => return error.errno(),
        };
        let stat = match stat_empty_path_target(vfs, target) {
            Ok(stat) => stat,
            Err(error) => return map_vfs_runtime_error(error).errno(),
        };
        if !may_change_mode(stat, current_pid) {
            return SyscallError::OperationNotPermitted.errno();
        }
        let mode = (frame.arg(2) & FILE_MODE_BITS) as u16;
        let result = match target {
            EmptyPathTarget::CurrentWorkingDirectory => vfs.chmod_path_at(AT_FDCWD, b".", mode),
            EmptyPathTarget::FileDescriptor(fd) => vfs.chmod_fd(fd, mode),
        };
        return match result {
            Ok(()) => 0,
            Err(error) => map_vfs_runtime_error(error).errno(),
        };
    }
    let dirfd = frame.arg(0) as isize;
    let path = &path[..path_len];
    let stat = if flags & AT_SYMLINK_NOFOLLOW != 0 {
        vfs.stat_path_at_nofollow(dirfd, path)
    } else {
        vfs.stat_path_at(dirfd, path)
    };
    let stat = match stat {
        Ok(stat) => stat,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if flags & AT_SYMLINK_NOFOLLOW != 0 && stat.kind().is_symlink() {
        return SyscallError::NotSupported.errno();
    }
    if !may_change_mode(stat, current_pid) {
        return SyscallError::OperationNotPermitted.errno();
    }
    match vfs.chmod_path_at(dirfd, path, (frame.arg(2) & FILE_MODE_BITS) as u16) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_fchown 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_fchown<V: SyscallVfs>(frame: SyscallFrame, vfs: &V, current_pid: Pid) -> isize {
    let uid = match optional_credential_id(frame.arg(1)) {
        Ok(uid) => uid,
        Err(error) => return error.errno(),
    };
    let gid = match optional_credential_id(frame.arg(2)) {
        Ok(gid) => gid,
        Err(error) => return error.errno(),
    };
    let stat = match vfs.fstat_fd(frame.arg(0)) {
        Ok(stat) => stat,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if !may_change_owner(stat, current_pid, uid, gid) {
        return SyscallError::OperationNotPermitted.errno();
    }
    match vfs.chown_fd(frame.arg(0), uid, gid) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_fchownat 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_fchownat<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> isize {
    let flags = frame.arg(4);
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return SyscallError::Invalid.errno();
    }
    let uid = match optional_credential_id(frame.arg(2)) {
        Ok(uid) => uid,
        Err(error) => return error.errno(),
    };
    let gid = match optional_credential_id(frame.arg(3)) {
        Ok(gid) => gid,
        Err(error) => return error.errno(),
    };
    let path_ptr = frame.arg(1);
    if path_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    let mut path = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if path_len == 0 {
        if flags & AT_EMPTY_PATH == 0 {
            return SyscallError::NoEntry.errno();
        }
        let target = match empty_path_target(frame.arg(0)) {
            Ok(target) => target,
            Err(error) => return error.errno(),
        };
        let stat = match stat_empty_path_target(vfs, target) {
            Ok(stat) => stat,
            Err(error) => return map_vfs_runtime_error(error).errno(),
        };
        if !may_change_owner(stat, current_pid, uid, gid) {
            return SyscallError::OperationNotPermitted.errno();
        }
        let follow_final_symlink = flags & AT_SYMLINK_NOFOLLOW == 0;
        let result = match target {
            EmptyPathTarget::CurrentWorkingDirectory => {
                vfs.chown_path_at(AT_FDCWD, b".", uid, gid, follow_final_symlink)
            }
            EmptyPathTarget::FileDescriptor(fd) => vfs.chown_fd(fd, uid, gid),
        };
        return match result {
            Ok(()) => 0,
            Err(error) => map_vfs_runtime_error(error).errno(),
        };
    }

    let dirfd = frame.arg(0) as isize;
    let path = &path[..path_len];
    let stat = if flags & AT_SYMLINK_NOFOLLOW != 0 {
        vfs.stat_path_at_nofollow(dirfd, path)
    } else {
        vfs.stat_path_at(dirfd, path)
    };
    let stat = match stat {
        Ok(stat) => stat,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if !may_change_owner(stat, current_pid, uid, gid) {
        return SyscallError::OperationNotPermitted.errno();
    }
    match vfs.chown_path_at(dirfd, path, uid, gid, flags & AT_SYMLINK_NOFOLLOW == 0) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// may_change_owner 是 路径类系统调用 的辅助函数，负责 may change owner 相关的状态更新或结果计算。
fn may_change_owner(stat: VfsStat, current_pid: Pid, uid: Option<u32>, gid: Option<u32>) -> bool {
    let credentials = credentials_for_process(current_pid.value());
    if credentials.effective_uid() == 0 {
        return true;
    }
    if credentials.filesystem_uid() != stat.uid() || uid.is_some_and(|uid| uid != stat.uid()) {
        return false;
    }
    match gid {
        None => true,
        Some(gid) if gid == stat.gid() || gid == credentials.effective_gid() => true,
        Some(gid) => supplementary_group_contains(gid),
    }
}

// may_change_mode 是 路径类系统调用 的辅助函数，负责 may change mode 相关的状态更新或结果计算。
fn may_change_mode(stat: VfsStat, current_pid: Pid) -> bool {
    let credentials = credentials_for_process(current_pid.value());
    credentials.effective_uid() == 0 || credentials.filesystem_uid() == stat.uid()
}

// supplementary_group_contains 是 路径类系统调用 的辅助函数，负责 supplementary group contains 相关的状态更新或结果计算。
fn supplementary_group_contains(gid: u32) -> bool {
    let count = single_supplementary_group_count();
    let mut index = 0usize;
    while index < count {
        if single_supplementary_group_at(index) == Some(gid as usize) {
            return true;
        }
        index += 1;
    }
    false
}

// sys_truncate 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_truncate<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    file_size_limit: u64,
) -> isize {
    if frame.arg(1) > isize::MAX as usize {
        return SyscallError::Invalid.errno();
    }
    if frame.arg(1) as u64 > file_size_limit {
        return SyscallError::FileTooLarge.errno();
    }
    let path_ptr = frame.arg(0);
    if path_ptr == 0 {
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
    match vfs.truncate_path_at(AT_FDCWD, &path[..path_len], frame.arg(1) as u64) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_mkdirat 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_mkdirat<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let path_ptr = frame.arg(1);
    if path_ptr == 0 {
        return SyscallError::Fault.errno();
    }

    let mut path_bytes = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path_bytes) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if path_len == 0 {
        return SyscallError::NoEntry.errno();
    }

    match vfs.mkdir_at(
        frame.arg(0) as isize,
        &path_bytes[..path_len],
        mode_after_umask(frame.arg(2)),
    ) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_mknodat 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_mknodat<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let path_ptr = frame.arg(1);
    let mode = frame.arg(2);
    if path_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if mode & !(MKNOD_MODE_TYPE_MASK | FILE_MODE_BITS) != 0 {
        return SyscallError::Invalid.errno();
    }

    let file_type = mode & MKNOD_MODE_TYPE_MASK;
    if !matches!(file_type, 0 | MKNOD_MODE_REGULAR) {
        return match file_type {
            MKNOD_MODE_FIFO | MKNOD_MODE_CHAR | MKNOD_MODE_BLOCK | MKNOD_MODE_SOCKET => {
                SyscallError::NotSupported.errno()
            }
            _ => SyscallError::Invalid.errno(),
        };
    }

    let mut path_bytes = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path_bytes) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if path_len == 0 {
        return SyscallError::NoEntry.errno();
    }

    match vfs.create_regular_node_at(
        frame.arg(0) as isize,
        &path_bytes[..path_len],
        mode_after_umask(mode & FILE_MODE_BITS),
    ) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// 维护 mode after umask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn mode_after_umask(mode: usize) -> u16 {
    let mask = single_file_creation_mask() & FILE_CREATION_MASK_BITS;
    ((mode & !mask) & 0o7777) as u16
}

// sys_unlinkat 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_unlinkat<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let path_ptr = frame.arg(1);
    let flags = frame.arg(2);
    if path_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if flags & !AT_REMOVEDIR != 0 {
        return SyscallError::NotSupported.errno();
    }

    let mut path_bytes = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path_bytes) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if path_len == 0 {
        return SyscallError::NoEntry.errno();
    }

    match vfs.unlink_at(frame.arg(0) as isize, &path_bytes[..path_len], flags) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_symlinkat 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_symlinkat<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let target_ptr = frame.arg(0);
    let link_path_ptr = frame.arg(2);
    if target_ptr == 0 || link_path_ptr == 0 {
        return SyscallError::Fault.errno();
    }

    let mut target = [0u8; SYSCALL_PATH_MAX];
    let target_len = match copy_user_c_string(memory, target_ptr, &mut target) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    let mut link_path = [0u8; SYSCALL_PATH_MAX];
    let link_len = match copy_user_c_string(memory, link_path_ptr, &mut link_path) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if target_len == 0 || link_len == 0 {
        return SyscallError::NoEntry.errno();
    }

    match vfs.symlink_at(
        &target[..target_len],
        frame.arg(1) as isize,
        &link_path[..link_len],
    ) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_linkat 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_linkat<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let old_path_ptr = frame.arg(1);
    let new_path_ptr = frame.arg(3);
    let flags = frame.arg(4);
    if old_path_ptr == 0 || new_path_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
        return SyscallError::Invalid.errno();
    }

    let mut old_path = [0u8; SYSCALL_PATH_MAX];
    let old_len = match copy_user_c_string(memory, old_path_ptr, &mut old_path) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    let mut new_path = [0u8; SYSCALL_PATH_MAX];
    let new_len = match copy_user_c_string(memory, new_path_ptr, &mut new_path) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if new_len == 0 {
        return SyscallError::NoEntry.errno();
    }
    if old_len == 0 {
        if flags & AT_EMPTY_PATH == 0 {
            return SyscallError::NoEntry.errno();
        }
        let target = match empty_path_target(frame.arg(0)) {
            Ok(target) => target,
            Err(error) => return error.errno(),
        };
        let new_dirfd = frame.arg(2) as isize;
        let result = match target {
            EmptyPathTarget::CurrentWorkingDirectory => {
                vfs.link_at(AT_FDCWD, b".", new_dirfd, &new_path[..new_len], flags)
            }
            EmptyPathTarget::FileDescriptor(fd) => {
                vfs.link_fd_at(fd, new_dirfd, &new_path[..new_len])
            }
        };
        return match result {
            Ok(()) => 0,
            Err(error) => map_vfs_runtime_error(error).errno(),
        };
    }

    match vfs.link_at(
        frame.arg(0) as isize,
        &old_path[..old_len],
        frame.arg(2) as isize,
        &new_path[..new_len],
        flags,
    ) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_name_to_handle_at 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_name_to_handle_at<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let dirfd = frame.arg(0) as isize;
    let path_ptr = frame.arg(1);
    let handle_ptr = frame.arg(2);
    let mount_id_ptr = frame.arg(3);
    let flags = frame.arg(4);
    if path_ptr == 0 || handle_ptr == 0 || mount_id_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
        return SyscallError::Invalid.errno();
    }

    let mut path = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    let stat = if path_len == 0 {
        if flags & AT_EMPTY_PATH == 0 {
            return SyscallError::NoEntry.errno();
        }
        let target = match empty_path_target(frame.arg(0)) {
            Ok(target) => target,
            Err(error) => return error.errno(),
        };
        stat_empty_path_target(vfs, target)
    } else if flags & AT_SYMLINK_FOLLOW != 0 {
        vfs.stat_path_at(dirfd, &path[..path_len])
    } else {
        vfs.stat_path_at_nofollow(dirfd, &path[..path_len])
    };
    let stat = match stat {
        Ok(stat) => stat,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };

    let handle_bytes = match read_file_handle_bytes(memory, handle_ptr) {
        Ok(bytes) => bytes,
        Err(error) => return error.errno(),
    };
    if handle_bytes > LINUX_FILE_HANDLE_MAX_BYTES {
        return SyscallError::Invalid.errno();
    }
    if copy_to_user(memory, mount_id_ptr, &1i32.to_le_bytes()).is_err() {
        return SyscallError::Fault.errno();
    }
    if handle_bytes < LINUX_FILE_HANDLE_REQUIRED_BYTES {
        let _ = write_file_handle_bytes(memory, handle_ptr, LINUX_FILE_HANDLE_REQUIRED_BYTES);
        return SyscallError::Overflow.errno();
    }

    match write_file_handle(memory, handle_ptr, stat) {
        Ok(()) => 0,
        Err(error) => error.errno(),
    }
}

// sys_open_by_handle_at 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_open_by_handle_at<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
    nofile_limit: usize,
) -> isize {
    let mount_fd = frame.arg(0) as isize;
    let handle_ptr = frame.arg(1);
    let flags = frame.arg(2);
    if handle_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if mount_fd == -1 {
        return SyscallError::BadFileDescriptor.errno();
    }
    if mount_fd >= 0 {
        match vfs.fstat_fd(mount_fd as usize) {
            Ok(stat) if stat.kind().is_directory() => {}
            Ok(_) => return SyscallError::Stale.errno(),
            Err(error) => return map_vfs_runtime_error(error).errno(),
        }
    }

    let options = match OpenOptions::from_linux_flags(flags) {
        Ok(options) => options,
        Err(error) => return map_open_options_error(error).errno(),
    };
    if options.create() || options.exclusive() {
        return SyscallError::Invalid.errno();
    }
    let handle = match read_file_handle(memory, handle_ptr) {
        Ok(handle) => handle,
        Err(error) => return error.errno(),
    };
    if handle.kind.is_symlink() {
        return SyscallError::TooManySymlinks.errno();
    }
    if !credentials_for_process(current_pid.value()).has_effective_capability(CAP_DAC_READ_SEARCH) {
        return SyscallError::OperationNotPermitted.errno();
    }
    if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 1) {
        return error.errno();
    }

    let fd = match vfs.open_by_handle(handle.inode, handle.kind, options) {
        Ok(fd) => fd,
        Err(VfsRuntimeError::Vfs(VfsError::PathNotFound)) => return SyscallError::Stale.errno(),
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    limit_new_fd(vfs, fd, nofile_limit)
}

// DecodedFileHandle 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DecodedFileHandle {
    inode: u32,
    kind: VfsNodeKind,
}

// 读取 file handle bytes，并在结果进入路径类系统调用前完成边界和格式检查。
fn read_file_handle_bytes<R: UserMemoryReader>(
    memory: &R,
    handle_ptr: usize,
) -> Result<usize, SyscallError> {
    let mut header = [0u8; LINUX_FILE_HANDLE_HEADER_SIZE];
    copy_from_user(memory, handle_ptr, &mut header).map_err(|_| SyscallError::Fault)?;
    Ok(u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize)
}

// 写入 file handle bytes，同时集中处理短写、地址错误或输出失败。
fn write_file_handle_bytes<W: UserMemoryWriter>(
    memory: &W,
    handle_ptr: usize,
    handle_bytes: usize,
) -> Result<(), SyscallError> {
    let value = u32::try_from(handle_bytes).map_err(|_| SyscallError::Invalid)?;
    copy_to_user(memory, handle_ptr, &value.to_le_bytes()).map_err(|_| SyscallError::Fault)
}

// 写入 file handle，同时集中处理短写、地址错误或输出失败。
fn write_file_handle<W: UserMemoryWriter>(
    memory: &W,
    handle_ptr: usize,
    stat: VfsStat,
) -> Result<(), SyscallError> {
    let mut raw = [0u8; LINUX_FILE_HANDLE_HEADER_SIZE + LINUX_FILE_HANDLE_REQUIRED_BYTES];
    raw[..4].copy_from_slice(&(LINUX_FILE_HANDLE_REQUIRED_BYTES as u32).to_le_bytes());
    raw[4..8].copy_from_slice(&LINUX_FILE_HANDLE_TYPE_SOURCE.to_le_bytes());
    raw[8..12].copy_from_slice(&LINUX_FILE_HANDLE_MAGIC.to_le_bytes());
    raw[12..16].copy_from_slice(&stat.inode().to_le_bytes());
    raw[16] = encode_file_handle_kind(stat.kind());
    raw[17..19].copy_from_slice(&stat.mode().to_le_bytes());
    copy_to_user(memory, handle_ptr, &raw).map_err(|_| SyscallError::Fault)
}

// 读取 file handle，并在结果进入路径类系统调用前完成边界和格式检查。
fn read_file_handle<R: UserMemoryReader>(
    memory: &R,
    handle_ptr: usize,
) -> Result<DecodedFileHandle, SyscallError> {
    let mut header = [0u8; LINUX_FILE_HANDLE_HEADER_SIZE];
    copy_from_user(memory, handle_ptr, &mut header).map_err(|_| SyscallError::Fault)?;
    let handle_bytes = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let handle_type = i32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if handle_bytes == 0 || handle_bytes > LINUX_FILE_HANDLE_MAX_BYTES {
        return Err(SyscallError::Invalid);
    }
    if handle_bytes != LINUX_FILE_HANDLE_REQUIRED_BYTES
        || handle_type != LINUX_FILE_HANDLE_TYPE_SOURCE
    {
        return Err(SyscallError::Stale);
    }

    let mut raw = [0u8; LINUX_FILE_HANDLE_REQUIRED_BYTES];
    copy_from_user(memory, handle_ptr + LINUX_FILE_HANDLE_HEADER_SIZE, &mut raw)
        .map_err(|_| SyscallError::Fault)?;
    let magic = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if magic != LINUX_FILE_HANDLE_MAGIC {
        return Err(SyscallError::Stale);
    }
    let inode = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let kind = decode_file_handle_kind(raw[8]).ok_or(SyscallError::Stale)?;
    Ok(DecodedFileHandle { inode, kind })
}

// 把内部状态编码为 file handle kind 的 ABI 布局，保证写回格式稳定。
const fn encode_file_handle_kind(kind: VfsNodeKind) -> u8 {
    match kind {
        VfsNodeKind::CharacterDevice => 1,
        VfsNodeKind::Directory => 2,
        VfsNodeKind::Fifo => 3,
        VfsNodeKind::RegularFile => 4,
        VfsNodeKind::Symlink => 5,
        VfsNodeKind::Socket => 6,
    }
}

// 解析 file handle kind 的原始字节或标志位，生成后续代码可直接使用的语义字段。
const fn decode_file_handle_kind(kind: u8) -> Option<VfsNodeKind> {
    match kind {
        1 => Some(VfsNodeKind::CharacterDevice),
        2 => Some(VfsNodeKind::Directory),
        3 => Some(VfsNodeKind::Fifo),
        4 => Some(VfsNodeKind::RegularFile),
        5 => Some(VfsNodeKind::Symlink),
        6 => Some(VfsNodeKind::Socket),
        _ => None,
    }
}

// sys_renameat 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_renameat<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    flags: usize,
) -> isize {
    let old_path_ptr = frame.arg(1);
    let new_path_ptr = frame.arg(3);
    if old_path_ptr == 0 || new_path_ptr == 0 {
        return SyscallError::Fault.errno();
    }

    let mut old_path = [0u8; SYSCALL_PATH_MAX];
    let old_len = match copy_user_c_string(memory, old_path_ptr, &mut old_path) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    let mut new_path = [0u8; SYSCALL_PATH_MAX];
    let new_len = match copy_user_c_string(memory, new_path_ptr, &mut new_path) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if old_len == 0 || new_len == 0 {
        return SyscallError::NoEntry.errno();
    }

    match vfs.rename_at(
        frame.arg(0) as isize,
        &old_path[..old_len],
        frame.arg(2) as isize,
        &new_path[..new_len],
        flags,
    ) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}
