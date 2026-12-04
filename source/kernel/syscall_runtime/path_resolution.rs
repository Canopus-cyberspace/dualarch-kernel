use super::*;

// 处理 stat runtime path no follow 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn stat_runtime_path_no_follow(path: VfsPath<'_>) -> Result<VfsStat, VfsRuntimeError> {
    if proc_exe_link_matches(path.bytes()) {
        let Some(exec_path) = proc_exe_path_for_path(path.bytes()) else {
            return Err(VfsRuntimeError::Vfs(VfsError::PathNotFound));
        };
        return Ok(proc_exe_link_stat(exec_path.bytes().len()));
    }
    if let Some(stat) = proc_pid_generated_stat(path.bytes()) {
        return Ok(stat);
    }
    if let Some(cmdline) = proc_cmdline_for_path(path.bytes()) {
        if let Some(stat) = proc_cmdline_stat(path.bytes(), cmdline.len()) {
            return Ok(stat);
        }
    }
    if let Some(stat) = proc_fdinfo_stat_for_path(path.bytes())? {
        return Ok(stat);
    }
    if let Some((fd, description)) = proc_fd_link_description_for_path(path.bytes())? {
        return Ok(proc_fd_link_stat(
            fd,
            proc_fd_link_target_len(fd, description),
        ));
    }
    if let Some(stat) = builtin_stat(path, active_mounts()) {
        return Ok(stat);
    }
    if let Some(stat) = active_overlay().stat(path).map_err(VfsRuntimeError::Vfs)? {
        return Ok(stat);
    }
    match active_rootfs_mut()?.stat_no_follow(path) {
        Ok(stat) => Ok(stat),
        Err(VfsError::PathNotFound) => match active_exec_alias_for_missing_path(path)? {
            Some((_, _, stat)) => Ok(stat),
            None => Err(VfsRuntimeError::Vfs(VfsError::PathNotFound)),
        },
        Err(error) => Err(VfsRuntimeError::Vfs(error)),
    }
}

// 读取 runtime symlink raw，并在结果进入系统调用运行时前完成边界和格式检查。
pub(super) fn read_runtime_symlink_raw(
    path: VfsPath<'_>,
    out: &mut [u8],
) -> Result<usize, VfsRuntimeError> {
    if proc_exe_link_matches(path.bytes()) {
        let Some(exec_path) = proc_exe_path_for_path(path.bytes()) else {
            return Err(VfsRuntimeError::Vfs(VfsError::PathNotFound));
        };
        return Ok(copy_link_target(exec_path.bytes(), out));
    }
    if let Some((fd, description)) = proc_fd_link_description_for_path(path.bytes())? {
        return Ok(write_proc_fd_link_target(fd, description, out));
    }
    if let Some(result) = builtin_readlink(path, out) {
        return result.map_err(VfsRuntimeError::Vfs);
    }
    if let Some(stat) = active_overlay().stat(path).map_err(VfsRuntimeError::Vfs)? {
        if stat.kind().is_symlink() {
            return active_overlay()
                .readlink(path, out)
                .map_err(VfsRuntimeError::Vfs);
        }
        return Err(VfsRuntimeError::Vfs(VfsError::InvalidPath));
    }
    if builtin_stat(path, active_mounts()).is_some() {
        return Err(VfsRuntimeError::Vfs(VfsError::InvalidPath));
    }
    active_rootfs_mut()?
        .readlink(path, out)
        .map_err(VfsRuntimeError::Vfs)
}

// 读取 runtime symlink path target，并在结果进入系统调用运行时前完成边界和格式检查。
pub(super) fn read_runtime_symlink_path_target(
    path: VfsPath<'_>,
    out: &mut [u8],
) -> Result<RuntimeSymlinkTarget, VfsRuntimeError> {
    if proc_fd_link_number(path.bytes()).is_some() || parse_proc_pid_fd_link(path.bytes()).is_some()
    {
        return Ok(RuntimeSymlinkTarget::NonPath);
    }
    match read_runtime_symlink_raw(path, out) {
        Ok(len) => Ok(RuntimeSymlinkTarget::Path(len)),
        Err(VfsRuntimeError::Vfs(VfsError::InvalidPath | VfsError::PathNotFound)) => {
            Ok(RuntimeSymlinkTarget::None)
        }
        Err(error) => Err(error),
    }
}

// 把 runtime path from active cwd 中的外部标识解析成 系统调用运行时 可以操作的内部对象。
pub(super) fn resolve_runtime_path_from_active_cwd(
    dirfd: isize,
    path: &[u8],
    final_symlink: RuntimeFinalSymlink,
) -> Result<VfsPathBuffer, VfsRuntimeError> {
    resolve_runtime_path_from_active_cwd_with_flags(
        dirfd,
        path,
        final_symlink,
        OpenResolveFlags::empty(),
    )
}

// 把 runtime path from active cwd with flags 中的外部标识解析成 系统调用运行时 可以操作的内部对象。
pub(super) fn resolve_runtime_path_from_active_cwd_with_flags(
    dirfd: isize,
    path: &[u8],
    final_symlink: RuntimeFinalSymlink,
    resolve: OpenResolveFlags,
) -> Result<VfsPathBuffer, VfsRuntimeError> {
    if path.is_empty() {
        return Err(VfsRuntimeError::Vfs(VfsError::InvalidPath));
    }
    let (base, tail, root) = runtime_resolution_base_tail_and_root_at(dirfd, path, resolve)?;
    resolve_runtime_path_components_in_scope(base, tail, final_symlink, 0, resolve, root)
}

// 把 runtime absolute path 中的外部标识解析成 系统调用运行时 可以操作的内部对象。
pub(super) fn resolve_runtime_absolute_path(
    path: &[u8],
    final_symlink: RuntimeFinalSymlink,
    depth: usize,
) -> Result<VfsPathBuffer, VfsRuntimeError> {
    resolve_runtime_absolute_path_with_flags(path, final_symlink, depth, OpenResolveFlags::empty())
}

// 把 runtime absolute path with flags 中的外部标识解析成 系统调用运行时 可以操作的内部对象。
pub(super) fn resolve_runtime_absolute_path_with_flags(
    path: &[u8],
    final_symlink: RuntimeFinalSymlink,
    depth: usize,
    resolve: OpenResolveFlags,
) -> Result<VfsPathBuffer, VfsRuntimeError> {
    if path.first() != Some(&b'/') {
        return Err(VfsRuntimeError::Vfs(VfsError::InvalidPath));
    }
    let root = active_fs_root();
    resolve_runtime_path_components_in_scope(root, path, final_symlink, depth, resolve, root)
}

// 把 runtime path components in scope 中的外部标识解析成 系统调用运行时 可以操作的内部对象。
fn resolve_runtime_path_components_in_scope(
    mut current: VfsPathBuffer,
    path: &[u8],
    final_symlink: RuntimeFinalSymlink,
    depth: usize,
    resolve: OpenResolveFlags,
    root: VfsPathBuffer,
) -> Result<VfsPathBuffer, VfsRuntimeError> {
    if depth > RUNTIME_SYMLINK_MAX_DEPTH {
        return Err(VfsRuntimeError::Vfs(VfsError::TooManySymlinks));
    }
    if path.is_empty() {
        return Ok(current);
    }
    let mut cursor = if path[0] == b'/' {
        if resolve.beneath() {
            return Err(VfsRuntimeError::Vfs(VfsError::CrossDevice));
        }
        current = if resolve.in_root() {
            root
        } else {
            active_fs_root()
        };
        1
    } else {
        0
    };
    loop {
        cursor = skip_runtime_separators(path, cursor);
        if cursor >= path.len() {
            return Ok(current);
        }
        let start = cursor;
        while cursor < path.len() && path[cursor] != b'/' {
            if path[cursor] == 0 {
                return Err(VfsRuntimeError::Vfs(VfsError::InvalidPath));
            }
            cursor += 1;
        }
        let component = &path[start..cursor];
        if component == b"." {
            continue;
        }
        if component == b".." {
            if current.bytes() == root.bytes() {
                if resolve.beneath() {
                    return Err(VfsRuntimeError::Vfs(VfsError::CrossDevice));
                }
                continue;
            }
            let parent =
                VfsPathBuffer::parent_of_absolute(current.bytes()).map_err(VfsRuntimeError::Vfs)?;
            if runtime_path_is_under_root(parent.bytes(), root.bytes()) {
                current = parent;
            } else if resolve.beneath() {
                return Err(VfsRuntimeError::Vfs(VfsError::CrossDevice));
            } else {
                current = root;
            }
            continue;
        }

        let parent = current;
        let child = append_runtime_child_path(parent, component)?;
        if resolve.no_xdev() && runtime_path_is_mount_target(child.bytes()) {
            return Err(VfsRuntimeError::Vfs(VfsError::CrossDevice));
        }
        let rest_start = cursor;
        let is_final = skip_runtime_separators(path, cursor) >= path.len();
        if final_symlink == RuntimeFinalSymlink::Follow || !is_final || resolve.no_symlinks() {
            let mut target = [0u8; VFS_PATH_MAX];
            match read_runtime_symlink_path_target(
                child.as_path().map_err(VfsRuntimeError::Vfs)?,
                &mut target,
            )? {
                RuntimeSymlinkTarget::Path(target_len) => {
                    if resolve.no_symlinks() {
                        return Err(VfsRuntimeError::Vfs(VfsError::TooManySymlinks));
                    }
                    return resolve_runtime_symlink_components_in_scope(
                        parent,
                        &target[..target_len],
                        &path[rest_start..],
                        final_symlink,
                        depth + 1,
                        resolve,
                        root,
                    );
                }
                RuntimeSymlinkTarget::NonPath if resolve.rejects_magiclinks() => {
                    return Err(VfsRuntimeError::Vfs(VfsError::TooManySymlinks));
                }
                RuntimeSymlinkTarget::NonPath if !is_final => {
                    return Err(VfsRuntimeError::Vfs(VfsError::DirectoryExpected));
                }
                RuntimeSymlinkTarget::NonPath | RuntimeSymlinkTarget::None => {}
            }
        }
        if !is_final {
            let stat = stat_runtime_path_no_follow(child.as_path().map_err(VfsRuntimeError::Vfs)?)?;
            if !stat.kind().is_directory() {
                return Err(VfsRuntimeError::Vfs(VfsError::DirectoryExpected));
            }
        }
        current = child;
    }
}

// 把 runtime symlink components in scope 中的外部标识解析成 系统调用运行时 可以操作的内部对象。
fn resolve_runtime_symlink_components_in_scope(
    base: VfsPathBuffer,
    target: &[u8],
    rest: &[u8],
    final_symlink: RuntimeFinalSymlink,
    depth: usize,
    resolve: OpenResolveFlags,
    root: VfsPathBuffer,
) -> Result<VfsPathBuffer, VfsRuntimeError> {
    if target.is_empty() {
        return Err(VfsRuntimeError::Vfs(VfsError::InvalidPath));
    }

    let mut tail = [0u8; VFS_PATH_MAX];
    let mut cursor = 0usize;
    let start = if target[0] == b'/' {
        if resolve.beneath() {
            return Err(VfsRuntimeError::Vfs(VfsError::CrossDevice));
        }
        let target_tail = strip_runtime_leading_separators(target);
        append_runtime_path_bytes(&mut tail, &mut cursor, target_tail)?;
        if resolve.in_root() {
            root
        } else {
            active_fs_root()
        }
    } else {
        append_runtime_path_bytes(&mut tail, &mut cursor, target)?;
        base
    };
    append_runtime_path_bytes(&mut tail, &mut cursor, rest)?;
    resolve_runtime_path_components_in_scope(
        start,
        &tail[..cursor],
        final_symlink,
        depth,
        resolve,
        root,
    )
}

// 处理 runtime path is mount target 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn runtime_path_is_mount_target(path: &[u8]) -> bool {
    let mut index = 0usize;
    while index < VFS_MOUNT_CAPACITY {
        if let Some(record) = active_mounts().record_at(index) {
            if record.target_bytes() == path {
                return true;
            }
        }
        index += 1;
    }
    false
}

// 把 runtime child path 加入当前状态集合，并同步维护长度、索引或等待关系。
pub(super) fn append_runtime_child_path(
    parent: VfsPathBuffer,
    component: &[u8],
) -> Result<VfsPathBuffer, VfsRuntimeError> {
    let parent_path = parent.as_path().map_err(VfsRuntimeError::Vfs)?;
    resolve_path(parent_path, component).map_err(VfsRuntimeError::Vfs)
}

// runtime_resolution_base_and_tail_at 是 系统调用运行时 的辅助函数，负责 runtime resolution base and tail at 相关的状态更新或结果计算。
pub(super) fn runtime_resolution_base_and_tail_at(
    dirfd: isize,
    path: &[u8],
) -> Result<(VfsPathBuffer, &[u8]), VfsRuntimeError> {
    if path.first() == Some(&b'/') {
        return Ok((active_fs_root(), strip_runtime_leading_separators(path)));
    }
    if dirfd == -100 {
        return Ok((active_cwd(), path));
    }

    let description = active_fd_table_mut()
        .get(active_open_file_table(), dirfd as usize)
        .map_err(VfsRuntimeError::Fd)?;
    if !description.is_directory() {
        return Err(VfsRuntimeError::Fd(FdError::NotDirectory));
    }
    let base = description
        .path()
        .ok_or(VfsRuntimeError::Fd(FdError::NotDirectory))?;
    Ok((base, path))
}

// runtime_resolution_base_tail_and_root_at 是 系统调用运行时 的辅助函数，负责 runtime resolution base tail and root at 相关的状态更新或结果计算。
fn runtime_resolution_base_tail_and_root_at(
    dirfd: isize,
    path: &[u8],
    resolve: OpenResolveFlags,
) -> Result<(VfsPathBuffer, &[u8], VfsPathBuffer), VfsRuntimeError> {
    if resolve.in_root() {
        let base = runtime_dirfd_base(dirfd)?;
        let tail = if path.first() == Some(&b'/') {
            strip_runtime_leading_separators(path)
        } else {
            path
        };
        return Ok((base, tail, base));
    }

    if resolve.beneath() {
        if path.first() == Some(&b'/') {
            return Err(VfsRuntimeError::Vfs(VfsError::CrossDevice));
        }
        let base = runtime_dirfd_base(dirfd)?;
        return Ok((base, path, base));
    }

    let (base, tail) = runtime_resolution_base_and_tail_at(dirfd, path)?;
    Ok((base, tail, active_fs_root()))
}

// 处理 runtime dirfd base 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn runtime_dirfd_base(dirfd: isize) -> Result<VfsPathBuffer, VfsRuntimeError> {
    if dirfd == -100 {
        return Ok(active_cwd());
    }

    let description = active_fd_table_mut()
        .get(active_open_file_table(), dirfd as usize)
        .map_err(VfsRuntimeError::Fd)?;
    if !description.is_directory() {
        return Err(VfsRuntimeError::Fd(FdError::NotDirectory));
    }
    description
        .path()
        .ok_or(VfsRuntimeError::Fd(FdError::NotDirectory))
}

// strip_runtime_leading_separators 是 系统调用运行时 的辅助函数，负责 strip runtime leading separators 相关的状态更新或结果计算。
pub(super) fn strip_runtime_leading_separators(path: &[u8]) -> &[u8] {
    let mut cursor = 0usize;
    while cursor < path.len() && path[cursor] == b'/' {
        cursor += 1;
    }
    &path[cursor..]
}

// 处理 runtime path is under root 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn runtime_path_is_under_root(path: &[u8], root: &[u8]) -> bool {
    if root == b"/" || path == root {
        return true;
    }
    path.len() > root.len() && path.starts_with(root) && path[root.len()] == b'/'
}

// 处理 user visible runtime path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn user_visible_runtime_path(
    path: VfsPathBuffer,
) -> Result<VfsPathBuffer, VfsRuntimeError> {
    let root = active_fs_root();
    if root.bytes() == b"/" {
        return Ok(path);
    }
    if path.bytes() == root.bytes() {
        return Ok(VfsPathBuffer::root());
    }
    if runtime_path_is_under_root(path.bytes(), root.bytes()) {
        return VfsPathBuffer::from_absolute(&path.bytes()[root.bytes().len()..])
            .map_err(VfsRuntimeError::Vfs);
    }
    Ok(path)
}

// 把 runtime path bytes 加入当前状态集合，并同步维护长度、索引或等待关系。
pub(super) fn append_runtime_path_bytes(
    out: &mut [u8; VFS_PATH_MAX],
    cursor: &mut usize,
    bytes: &[u8],
) -> Result<(), VfsRuntimeError> {
    let next = cursor
        .checked_add(bytes.len())
        .ok_or(VfsRuntimeError::Vfs(VfsError::InvalidPath))?;
    if next > out.len() {
        return Err(VfsRuntimeError::Vfs(VfsError::InvalidPath));
    }
    out[*cursor..next].copy_from_slice(bytes);
    *cursor = next;
    Ok(())
}

// skip_runtime_separators 是 系统调用运行时 的辅助函数，负责 skip runtime separators 相关的状态更新或结果计算。
pub(super) fn skip_runtime_separators(path: &[u8], mut cursor: usize) -> usize {
    while cursor < path.len() && path[cursor] == b'/' {
        cursor += 1;
    }
    cursor
}

// 把 from active cwd 中的外部标识解析成 系统调用运行时 可以操作的内部对象。
pub(super) fn resolve_from_active_cwd(
    dirfd: isize,
    path: &[u8],
) -> Result<VfsPathBuffer, VfsRuntimeError> {
    let (base, tail) = runtime_resolution_base_and_tail_at(dirfd, path)?;
    if tail.is_empty() {
        return Ok(base);
    }
    resolve_path(base.as_path().map_err(VfsRuntimeError::Vfs)?, tail).map_err(VfsRuntimeError::Vfs)
}

// 处理 active exec alias for missing path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn active_exec_alias_for_missing_path(
    path: VfsPath<'_>,
) -> Result<Option<(VfsPathBuffer, OpenFileDescription, VfsStat)>, VfsRuntimeError> {
    let active = active_exec_path();
    if active.bytes() == b"/" || active.bytes() == path.bytes() {
        return Ok(None);
    }
    let requested_name = runtime_basename(path.bytes());
    if !runtime_alias_name_is_valid(requested_name) {
        return Ok(None);
    }
    let requested_parent =
        VfsPathBuffer::parent_of_absolute(path.bytes()).map_err(VfsRuntimeError::Vfs)?;
    let active_parent =
        VfsPathBuffer::parent_of_absolute(active.bytes()).map_err(VfsRuntimeError::Vfs)?;
    if requested_parent.bytes() != active_parent.bytes() {
        return Ok(None);
    }

    let active_path = active.as_path().map_err(VfsRuntimeError::Vfs)?;
    let rootfs = active_rootfs_mut()?;
    let file = match rootfs.open(active_path) {
        Ok(file) => file,
        Err(VfsError::PathNotFound) => return Ok(None),
        Err(error) => return Err(VfsRuntimeError::Vfs(error)),
    };
    if !file.identity().is_regular() || !file.identity().executable() {
        return Ok(None);
    }
    if !active_exec_binary_contains_name(rootfs, &file, requested_name)? {
        return Ok(None);
    }
    Ok(Some((active, file, rootfs.stat_open(file))))
}

// active_exec_binary_contains_name 是 系统调用运行时 的辅助函数，负责 active exec binary contains name 相关的状态更新或结果计算。
fn active_exec_binary_contains_name(
    rootfs: &mut MountedRootfs,
    file: &OpenFileDescription,
    name: &[u8],
) -> Result<bool, VfsRuntimeError> {
    let buffer = syscall_exec_buffer();
    let read = rootfs
        .read_all(file, buffer)
        .map_err(VfsRuntimeError::Vfs)?;
    Ok(runtime_bytes_contain_nul_name(
        &buffer[..read.bytes()],
        name,
    ))
}

// runtime_bytes_contain_nul_name 是 系统调用运行时 的辅助函数，负责 runtime bytes contain nul name 相关的状态更新或结果计算。
fn runtime_bytes_contain_nul_name(bytes: &[u8], name: &[u8]) -> bool {
    if name.is_empty() || name.len() >= bytes.len() {
        return false;
    }
    let mut index = 0usize;
    while index + name.len() < bytes.len() {
        let starts_at_boundary = index == 0 || bytes[index - 1] == 0;
        let ends_at_boundary = bytes[index + name.len()] == 0;
        if starts_at_boundary && ends_at_boundary && &bytes[index..index + name.len()] == name {
            return true;
        }
        index += 1;
    }
    false
}

// runtime_alias_name_is_valid 是 系统调用运行时 的辅助函数，负责 runtime alias name is valid 相关的状态更新或结果计算。
fn runtime_alias_name_is_valid(name: &[u8]) -> bool {
    !name.is_empty() && name != b"." && name != b".."
}

// runtime_basename 是 系统调用运行时 的辅助函数，负责 runtime basename 相关的状态更新或结果计算。
fn runtime_basename(path: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut index = 0usize;
    while index < path.len() {
        if path[index] == b'/' {
            start = index + 1;
        }
        index += 1;
    }
    &path[start..]
}

// 把 runtime to vfs error 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
pub(super) fn runtime_to_vfs_error(error: VfsRuntimeError) -> VfsError {
    match error {
        VfsRuntimeError::Vfs(error) => error,
        VfsRuntimeError::Fd(_) => VfsError::RootfsSourceMissing,
    }
}

// 将 runtime errno 映射为调用方需要的错误码或状态。
pub(super) fn map_runtime_errno(error: VfsRuntimeError) -> isize {
    match error {
        VfsRuntimeError::Fd(FdError::AlreadyConnected) => SyscallError::AlreadyConnected.errno(),
        VfsRuntimeError::Fd(FdError::BadFileDescriptor) => SyscallError::BadFileDescriptor.errno(),
        VfsRuntimeError::Fd(FdError::BrokenPipe) => SyscallError::BrokenPipe.errno(),
        VfsRuntimeError::Fd(FdError::ConnectionRefused) => SyscallError::ConnectionRefused.errno(),
        VfsRuntimeError::Fd(FdError::Exists) => SyscallError::Exists.errno(),
        VfsRuntimeError::Fd(FdError::IllegalSeek) => SyscallError::IllegalSeek.errno(),
        VfsRuntimeError::Fd(FdError::InvalidOffset) => SyscallError::Invalid.errno(),
        VfsRuntimeError::Fd(FdError::NoEntry) => SyscallError::NoEntry.errno(),
        VfsRuntimeError::Fd(FdError::NotDirectory) => SyscallError::NotDirectory.errno(),
        VfsRuntimeError::Fd(FdError::NotRegularFile) => SyscallError::IsDirectory.errno(),
        VfsRuntimeError::Fd(FdError::NotSupported) => SyscallError::NotSupported.errno(),
        VfsRuntimeError::Fd(FdError::MessageSize) => SyscallError::MessageSize.errno(),
        VfsRuntimeError::Fd(FdError::PermissionDenied) => SyscallError::PermissionDenied.errno(),
        VfsRuntimeError::Fd(FdError::ResourceBusy) => SyscallError::Busy.errno(),
        VfsRuntimeError::Fd(FdError::NoSpace) => SyscallError::NoSpace.errno(),
        VfsRuntimeError::Fd(FdError::NotConnected) => SyscallError::NotConnected.errno(),
        VfsRuntimeError::Fd(FdError::TableFull) => SyscallError::TooManyOpenFiles.errno(),
        VfsRuntimeError::Fd(FdError::WouldBlock) => SyscallError::WouldBlock.errno(),
        VfsRuntimeError::Vfs(VfsError::AlreadyExists) => SyscallError::Exists.errno(),
        VfsRuntimeError::Vfs(VfsError::PathNotFound) => SyscallError::NoEntry.errno(),
        VfsRuntimeError::Vfs(VfsError::CrossDevice) => SyscallError::CrossDevice.errno(),
        VfsRuntimeError::Vfs(VfsError::DirectoryExpected) => SyscallError::NotDirectory.errno(),
        VfsRuntimeError::Vfs(VfsError::DirectoryNotEmpty) => {
            SyscallError::DirectoryNotEmpty.errno()
        }
        VfsRuntimeError::Vfs(VfsError::NotRegularFile) => SyscallError::IsDirectory.errno(),
        VfsRuntimeError::Vfs(VfsError::NoData) => SyscallError::NoData.errno(),
        VfsRuntimeError::Vfs(VfsError::NoSpace) => SyscallError::NoSpace.errno(),
        VfsRuntimeError::Vfs(VfsError::Range) => SyscallError::Range.errno(),
        VfsRuntimeError::Vfs(VfsError::OperationNotPermitted) => {
            SyscallError::OperationNotPermitted.errno()
        }
        VfsRuntimeError::Vfs(VfsError::PermissionDenied) => SyscallError::PermissionDenied.errno(),
        VfsRuntimeError::Vfs(VfsError::ReadOnlyFilesystem) => {
            SyscallError::ReadOnlyFilesystem.errno()
        }
        VfsRuntimeError::Vfs(VfsError::TooManySymlinks) => SyscallError::TooManySymlinks.errno(),
        VfsRuntimeError::Vfs(VfsError::UnsupportedPath | VfsError::UnsupportedRootfs) => {
            SyscallError::NotSupported.errno()
        }
        VfsRuntimeError::Vfs(
            VfsError::Block(_)
            | VfsError::EmptyFile
            | VfsError::FileTooLarge
            | VfsError::InvalidPath
            | VfsError::MetadataCorrupt
            | VfsError::NotExecutable
            | VfsError::RootfsSourceMissing,
        ) => SyscallError::Invalid.errno(),
    }
}
