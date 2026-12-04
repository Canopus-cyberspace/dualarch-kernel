use super::*;

// 引入 notify 子模块，将notify 相关逻辑从当前入口拆开。
mod notify;

pub(super) use notify::notify_inotify_description;
use notify::{notify_inotify_path, wake_socket_readable, wake_socket_writable};

// ActiveSyscallVfs 是 系统调用 VFS 后端 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
pub(super) struct ActiveSyscallVfs;

// ROOTFS_COPY_UP_CHUNK 是系统调用 VFS 后端依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ROOTFS_COPY_UP_CHUNK: usize = FILE_PAGE_CACHE_PAGE_BYTES;
// COPY_UP_READ_WRITE_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const COPY_UP_READ_WRITE_FLAGS: usize = 0x2;
// MKNOD_REGULAR_OPEN_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const MKNOD_REGULAR_OPEN_FLAGS: usize = 0x1 | 0x40 | 0x80;

// CreatedUnixSocketNode 是 系统调用 VFS 后端 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct CreatedUnixSocketNode {
    path: VfsPathBuffer,
    restore_whiteout: bool,
}

// socket_endpoint_domain 是 系统调用 VFS 后端 的辅助函数，负责 socket endpoint domain 相关的状态更新或结果计算。
fn socket_endpoint_domain(endpoint: SocketEndpoint) -> SocketDomain {
    match endpoint {
        SocketEndpoint::Inet(_) => SocketDomain::Inet,
        SocketEndpoint::UnixUnnamed | SocketEndpoint::UnixPath(_) => SocketDomain::Unix,
    }
}

// current_socket_credentials 是 系统调用 VFS 后端 的辅助函数，负责 current socket credentials 相关的状态更新或结果计算。
fn current_socket_credentials() -> SocketPeerCredentials {
    let pid = single_pid().value();
    let credentials = credentials_for_process(pid);
    SocketPeerCredentials::new(pid, credentials.real_uid(), credentials.real_gid())
}

// create_unix_socket_node_for_bind 是 系统调用 VFS 后端 的辅助函数，负责 create unix socket node for bind 相关的状态更新或结果计算。
fn create_unix_socket_node_for_bind(
    endpoint: SocketEndpoint,
) -> Result<Option<CreatedUnixSocketNode>, VfsRuntimeError> {
    let SocketEndpoint::UnixPath(address) = endpoint else {
        return Ok(None);
    };
    if address.abstract_namespace() {
        return Ok(None);
    }

    let path = address.path();
    if address.len() == 0 || address.len() > path.len() {
        return Err(VfsRuntimeError::Vfs(VfsError::InvalidPath));
    }
    let resolved = resolve_runtime_path_from_active_cwd(
        -100,
        &path[..address.len()],
        RuntimeFinalSymlink::Keep,
    )?;
    let resolved_path = resolved.as_path().map_err(VfsRuntimeError::Vfs)?;
    match stat_runtime_path_no_follow(resolved_path) {
        Ok(_) => return Err(VfsRuntimeError::Vfs(VfsError::AlreadyExists)),
        Err(VfsRuntimeError::Vfs(VfsError::PathNotFound)) => {}
        Err(error) => return Err(error),
    }

    let parent_stat = require_active_parent_mutation_access(resolved)?;
    let credentials = credentials_for_process(single_pid().value());
    let (mode, gid) = active_creation_mode_and_gid(parent_stat, 0o777, false);
    let restore_whiteout = active_overlay_mut()
        .create_socket_node(resolved_path, mode, credentials.filesystem_uid(), gid)
        .map_err(VfsRuntimeError::Vfs)?;
    Ok(Some(CreatedUnixSocketNode {
        path: resolved,
        restore_whiteout,
    }))
}

// 确认 unix socket node for lookup 的前置条件已经满足，失败时保持现有状态不变。
fn require_unix_socket_node_for_lookup(endpoint: SocketEndpoint) -> Result<(), VfsRuntimeError> {
    let SocketEndpoint::UnixPath(address) = endpoint else {
        return Ok(());
    };
    if address.abstract_namespace() {
        return Ok(());
    }

    let path = address.path();
    if address.len() == 0 || address.len() > path.len() {
        return Err(VfsRuntimeError::Vfs(VfsError::InvalidPath));
    }
    let resolved = resolve_runtime_path_from_active_cwd(
        -100,
        &path[..address.len()],
        RuntimeFinalSymlink::Keep,
    )?;
    let stat = stat_runtime_path_no_follow(resolved.as_path().map_err(VfsRuntimeError::Vfs)?)?;
    if stat.kind().is_socket() {
        Ok(())
    } else {
        Err(VfsRuntimeError::Fd(FdError::ConnectionRefused))
    }
}

// rollback_unix_socket_node 是 系统调用 VFS 后端 的辅助函数，负责 rollback unix socket node 相关的状态更新或结果计算。
fn rollback_unix_socket_node(created: CreatedUnixSocketNode) {
    if let Ok(path) = created.path.as_path() {
        let _ = active_overlay_mut().unlink(path, false);
        if created.restore_whiteout {
            let _ = active_overlay_mut().whiteout(path);
        }
    }
}

// 处理 link resolved path to path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn link_resolved_path_to_path(
    old_resolved: VfsPathBuffer,
    new_resolved: VfsPathBuffer,
    expected_source: Option<FileIdentity>,
) -> Result<(), VfsRuntimeError> {
    let old_vfs_path = old_resolved.as_path().map_err(VfsRuntimeError::Vfs)?;
    let new_vfs_path = new_resolved.as_path().map_err(VfsRuntimeError::Vfs)?;
    match stat_runtime_path_no_follow(new_vfs_path) {
        Ok(_) => return Err(VfsRuntimeError::Vfs(VfsError::AlreadyExists)),
        Err(VfsRuntimeError::Vfs(VfsError::PathNotFound)) => {}
        Err(error) => return Err(error),
    }

    let source_stat = stat_runtime_path_no_follow(old_vfs_path)?;
    if let Some(expected) = expected_source {
        if source_stat.inode() != expected.inode() || source_stat.kind() != expected.kind() {
            return Err(VfsRuntimeError::Vfs(VfsError::InvalidPath));
        }
    }
    if source_stat.kind().is_directory() {
        return Err(VfsRuntimeError::Vfs(VfsError::OperationNotPermitted));
    }
    let _ = require_active_parent_mutation_access(new_resolved)?;

    let copied_source = if active_overlay()
        .stat(old_vfs_path)
        .map_err(VfsRuntimeError::Vfs)?
        .is_none()
    {
        copy_up_rootfs_regular_for_metadata(old_vfs_path)?;
        true
    } else {
        false
    };
    if let Err(error) = active_overlay_mut().link(old_vfs_path, new_vfs_path) {
        if copied_source {
            rollback_overlay_copy_up(old_vfs_path);
        }
        return Err(VfsRuntimeError::Vfs(error));
    }
    notify_inotify_path(
        old_resolved,
        IN_ATTRIB,
        0,
        source_stat.kind().is_directory(),
        0,
    );
    notify_inotify_path(new_resolved, 0, IN_CREATE, false, 0);
    Ok(())
}

// 处理 mutate metadata path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn mutate_metadata_path<F>(resolved: VfsPathBuffer, mut mutate: F) -> Result<(), VfsRuntimeError>
where
    F: FnMut(VfsPath<'_>) -> Result<(), VfsError>,
{
    let path = resolved.as_path().map_err(VfsRuntimeError::Vfs)?;
    if active_overlay()
        .stat(path)
        .map_err(VfsRuntimeError::Vfs)?
        .is_some()
    {
        mutate(path).map_err(VfsRuntimeError::Vfs)?;
        let is_directory = stat_runtime_path_no_follow(path)?.kind().is_directory();
        notify_inotify_path(resolved, IN_ATTRIB, IN_ATTRIB, is_directory, 0);
        return Ok(());
    }

    copy_up_rootfs_regular_for_metadata(path)?;
    mutate(path).map_err(VfsRuntimeError::Vfs)?;
    notify_inotify_path(resolved, IN_ATTRIB, IN_ATTRIB, false, 0);
    Ok(())
}

// 为 ActiveSyscallVfs 实现 SyscallVfs，让该类型满足上层抽象接口。
impl SyscallVfs for ActiveSyscallVfs {
    // 处理 stat path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn stat_path(&self, path: VfsPath<'_>) -> Result<VfsStat, VfsError> {
        let resolved = resolve_runtime_absolute_path(path.bytes(), RuntimeFinalSymlink::Follow, 0)
            .map_err(runtime_to_vfs_error)?;
        stat_runtime_path_no_follow(resolved.as_path()?).map_err(runtime_to_vfs_error)
    }

    // 处理 stat path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn stat_path_at(&self, dirfd: isize, path: &[u8]) -> Result<VfsStat, VfsRuntimeError> {
        let resolved =
            resolve_runtime_path_from_active_cwd(dirfd, path, RuntimeFinalSymlink::Follow)?;
        stat_runtime_path_no_follow(resolved.as_path().map_err(VfsRuntimeError::Vfs)?)
    }

    // 处理 stat path at nofollow 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn stat_path_at_nofollow(&self, dirfd: isize, path: &[u8]) -> Result<VfsStat, VfsRuntimeError> {
        let resolved =
            resolve_runtime_path_from_active_cwd(dirfd, path, RuntimeFinalSymlink::Keep)?;
        stat_runtime_path_no_follow(resolved.as_path().map_err(VfsRuntimeError::Vfs)?)
    }

    // 处理 set xattr path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn set_xattr_path_at(
        &self,
        dirfd: isize,
        path: &[u8],
        follow_final_symlink: bool,
        name: &[u8],
        value: &[u8],
        mode: VfsXattrSetMode,
    ) -> Result<(), VfsRuntimeError> {
        let identity = xattr_path_identity(dirfd, path, follow_final_symlink)?;
        active_overlay_mut()
            .set_xattr(identity, name, value, mode)
            .map_err(VfsRuntimeError::Vfs)
    }

    // 处理 set xattr fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_xattr_fd(
        &self,
        fd: usize,
        name: &[u8],
        value: &[u8],
        mode: VfsXattrSetMode,
    ) -> Result<(), VfsRuntimeError> {
        let identity = xattr_fd_identity(fd)?;
        active_overlay_mut()
            .set_xattr(identity, name, value, mode)
            .map_err(VfsRuntimeError::Vfs)
    }

    // 处理 get xattr path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn get_xattr_path_at(
        &self,
        dirfd: isize,
        path: &[u8],
        follow_final_symlink: bool,
        name: &[u8],
        out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        let identity = xattr_path_identity(dirfd, path, follow_final_symlink)?;
        active_overlay()
            .get_xattr(identity, name, out)
            .map_err(VfsRuntimeError::Vfs)
    }

    // 处理 get xattr fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn get_xattr_fd(
        &self,
        fd: usize,
        name: &[u8],
        out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        active_overlay()
            .get_xattr(xattr_fd_identity(fd)?, name, out)
            .map_err(VfsRuntimeError::Vfs)
    }

    // 处理 list xattr path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn list_xattr_path_at(
        &self,
        dirfd: isize,
        path: &[u8],
        follow_final_symlink: bool,
        out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        let identity = xattr_path_identity(dirfd, path, follow_final_symlink)?;
        active_overlay()
            .list_xattrs(identity, out)
            .map_err(VfsRuntimeError::Vfs)
    }

    // 处理 list xattr fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn list_xattr_fd(&self, fd: usize, out: &mut [u8]) -> Result<usize, VfsRuntimeError> {
        active_overlay()
            .list_xattrs(xattr_fd_identity(fd)?, out)
            .map_err(VfsRuntimeError::Vfs)
    }

    // 从当前状态中取出 xattr path at，并恢复缓冲区或队列的不变量。
    fn remove_xattr_path_at(
        &self,
        dirfd: isize,
        path: &[u8],
        follow_final_symlink: bool,
        name: &[u8],
    ) -> Result<(), VfsRuntimeError> {
        let identity = xattr_path_identity(dirfd, path, follow_final_symlink)?;
        active_overlay_mut()
            .remove_xattr(identity, name)
            .map_err(VfsRuntimeError::Vfs)
    }

    // 从当前状态中取出 xattr fd，并恢复缓冲区或队列的不变量。
    fn remove_xattr_fd(&self, fd: usize, name: &[u8]) -> Result<(), VfsRuntimeError> {
        active_overlay_mut()
            .remove_xattr(xattr_fd_identity(fd)?, name)
            .map_err(VfsRuntimeError::Vfs)
    }

    // 处理 open path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn open_path(
        &self,
        path: VfsPath<'_>,
        options: OpenOptions,
        mode: u16,
    ) -> Result<usize, VfsRuntimeError> {
        let final_symlink = open_final_symlink_mode(options);
        let resolved = resolve_runtime_absolute_path(path.bytes(), final_symlink, 0)?;
        let resolved_path = resolved.as_path().map_err(VfsRuntimeError::Vfs)?;
        let create_parent = authorize_active_open(resolved_path, options)?;
        if options.create() && options.exclusive() && create_parent.is_none() {
            return Err(VfsRuntimeError::Vfs(VfsError::AlreadyExists));
        }
        if let Some(fd) = open_proc_cmdline_path(resolved_path, options)? {
            notify_inotify_path(resolved, IN_OPEN, IN_OPEN, false, 0);
            return Ok(fd);
        }
        if let Some(fd) = open_proc_fdinfo_path(resolved_path, options)? {
            notify_inotify_path(resolved, IN_OPEN, IN_OPEN, false, 0);
            return Ok(fd);
        }
        if let Some(fd) = open_proc_maps_path(resolved_path, options)? {
            notify_inotify_path(resolved, IN_OPEN, IN_OPEN, false, 0);
            return Ok(fd);
        }
        if let Some(fd) = open_builtin_link_path(resolved_path, options, mode)? {
            let description = active_fd_table_mut()
                .get(active_open_file_table(), fd)
                .map_err(VfsRuntimeError::Fd)?;
            notify_inotify_path(resolved, IN_OPEN, IN_OPEN, description.is_directory(), 0);
            return Ok(fd);
        }
        let credentials = credentials_for_process(single_pid().value());
        let (create_mode, create_gid) = match create_parent {
            Some(parent) => active_creation_mode_and_gid(parent, mode, false),
            None => (mode, credentials.filesystem_gid()),
        };
        let description = match active_overlay_mut()
            .open(
                resolved_path,
                options,
                create_mode,
                credentials.filesystem_uid(),
                create_gid,
            )
            .map_err(VfsRuntimeError::Vfs)?
        {
            Some(description) => description,
            None => {
                match builtin_open(resolved_path, options, active_mounts())
                    .map_err(VfsRuntimeError::Vfs)?
                {
                    Some(description) => description,
                    None => {
                        if options.writable() {
                            copy_up_rootfs_regular(resolved_path, options)?
                        } else {
                            match active_rootfs_mut()?.open_with_options(resolved_path, options) {
                                Ok(description) => description,
                                Err(VfsError::PathNotFound)
                                    if !options.create() && !options.directory_required() =>
                                {
                                    match active_exec_alias_for_missing_path(resolved_path)? {
                                        Some((target, _, _)) => active_rootfs_mut()?
                                            .open_with_options(
                                                target.as_path().map_err(VfsRuntimeError::Vfs)?,
                                                options,
                                            )
                                            .map_err(VfsRuntimeError::Vfs)?,
                                        None => {
                                            return Err(VfsRuntimeError::Vfs(
                                                VfsError::PathNotFound,
                                            ));
                                        }
                                    }
                                }
                                Err(error) => return Err(VfsRuntimeError::Vfs(error)),
                            }
                        }
                    }
                }
            }
        };
        let fd = active_fd_table_mut()
            .insert(
                active_open_file_table_mut(),
                description,
                options.close_on_exec(),
            )
            .map_err(VfsRuntimeError::Fd)?;
        if create_parent.is_some() {
            notify_inotify_path(resolved, 0, IN_CREATE, description.is_directory(), 0);
        }
        notify_inotify_path(resolved, IN_OPEN, IN_OPEN, description.is_directory(), 0);
        if options.truncate() && options.writable() && create_parent.is_none() {
            notify_inotify_path(
                resolved,
                IN_MODIFY,
                IN_MODIFY,
                description.is_directory(),
                0,
            );
        }
        Ok(fd)
    }

    // 处理 open path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn open_path_at(
        &self,
        dirfd: isize,
        path: &[u8],
        options: OpenOptions,
        mode: u16,
    ) -> Result<usize, VfsRuntimeError> {
        let resolved =
            resolve_runtime_path_from_active_cwd(dirfd, path, open_final_symlink_mode(options))?;
        self.open_path(
            resolved.as_path().map_err(VfsRuntimeError::Vfs)?,
            options,
            mode,
        )
    }

    // 处理 open path at resolved 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn open_path_at_resolved(
        &self,
        dirfd: isize,
        path: &[u8],
        options: OpenOptions,
        mode: u16,
        resolve: OpenResolveFlags,
    ) -> Result<usize, VfsRuntimeError> {
        if resolve.is_empty() {
            return self.open_path_at(dirfd, path, options, mode);
        }
        let resolved = resolve_runtime_path_from_active_cwd_with_flags(
            dirfd,
            path,
            open_final_symlink_mode(options),
            resolve,
        )?;
        self.open_path(
            resolved.as_path().map_err(VfsRuntimeError::Vfs)?,
            options,
            mode,
        )
    }

    // 处理 truncate path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn truncate_path_at(
        &self,
        dirfd: isize,
        path: &[u8],
        byte_len: u64,
    ) -> Result<(), VfsRuntimeError> {
        let resolved =
            resolve_runtime_path_from_active_cwd(dirfd, path, RuntimeFinalSymlink::Follow)?;
        let resolved_path = resolved.as_path().map_err(VfsRuntimeError::Vfs)?;
        let stat = stat_runtime_path_no_follow(resolved_path)?;
        if !stat.kind().is_regular() {
            return Err(VfsRuntimeError::Vfs(VfsError::NotRegularFile));
        }
        require_active_fs_access(stat, VFS_ACCESS_W_OK)?;
        if active_overlay()
            .stat(resolved_path)
            .map_err(VfsRuntimeError::Vfs)?
            .is_some()
        {
            active_overlay_mut()
                .truncate_path(resolved_path, byte_len)
                .map_err(VfsRuntimeError::Vfs)?;
            active_file_page_cache_mut().invalidate_inode(stat.inode());
            notify_inotify_path(resolved, IN_MODIFY, IN_MODIFY, false, 0);
            return Ok(());
        }
        copy_up_rootfs_regular_for_truncate(resolved_path, byte_len)?;
        active_file_page_cache_mut().reset();
        notify_inotify_path(resolved, IN_MODIFY, IN_MODIFY, false, 0);
        Ok(())
    }

    // readlink_at 是 系统调用 VFS 后端 的辅助函数，负责 readlink at 相关的状态更新或结果计算。
    fn readlink_at(
        &self,
        dirfd: isize,
        path: &[u8],
        out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        let resolved =
            resolve_runtime_path_from_active_cwd(dirfd, path, RuntimeFinalSymlink::Keep)?;
        read_runtime_symlink_raw(resolved.as_path().map_err(VfsRuntimeError::Vfs)?, out)
    }

    // symlink_at 是 系统调用 VFS 后端 的辅助函数，负责 symlink at 相关的状态更新或结果计算。
    fn symlink_at(
        &self,
        target: &[u8],
        new_dirfd: isize,
        link_path: &[u8],
    ) -> Result<(), VfsRuntimeError> {
        let resolved =
            resolve_runtime_path_from_active_cwd(new_dirfd, link_path, RuntimeFinalSymlink::Keep)?;
        let resolved_path = resolved.as_path().map_err(VfsRuntimeError::Vfs)?;
        match stat_runtime_path_no_follow(resolved_path) {
            Ok(_) => return Err(VfsRuntimeError::Vfs(VfsError::AlreadyExists)),
            Err(VfsRuntimeError::Vfs(VfsError::PathNotFound)) => {}
            Err(error) => return Err(error),
        }

        let parent =
            VfsPathBuffer::parent_of_absolute(resolved.bytes()).map_err(VfsRuntimeError::Vfs)?;
        let parent_stat = self
            .stat_path(parent.as_path().map_err(VfsRuntimeError::Vfs)?)
            .map_err(VfsRuntimeError::Vfs)?;
        if !parent_stat.kind().is_directory() {
            return Err(VfsRuntimeError::Vfs(VfsError::DirectoryExpected));
        }
        require_active_fs_access(parent_stat, VFS_ACCESS_W_OK | VFS_ACCESS_X_OK)?;
        let credentials = credentials_for_process(single_pid().value());
        let (_, gid) = active_creation_mode_and_gid(parent_stat, 0o777, false);
        active_overlay_mut()
            .symlink(target, resolved_path, credentials.filesystem_uid(), gid)
            .map_err(VfsRuntimeError::Vfs)?;
        notify_inotify_path(resolved, 0, IN_CREATE, false, 0);
        Ok(())
    }

    // link_at 是 系统调用 VFS 后端 的辅助函数，负责 link at 相关的状态更新或结果计算。
    fn link_at(
        &self,
        old_dirfd: isize,
        old_path: &[u8],
        new_dirfd: isize,
        new_path: &[u8],
        flags: usize,
    ) -> Result<(), VfsRuntimeError> {
        if flags & !(LINK_AT_SYMLINK_FOLLOW | LINK_AT_EMPTY_PATH) != 0 {
            return Err(VfsRuntimeError::Vfs(VfsError::InvalidPath));
        }
        let final_symlink = if flags & LINK_AT_SYMLINK_FOLLOW != 0 {
            RuntimeFinalSymlink::Follow
        } else {
            RuntimeFinalSymlink::Keep
        };
        let old_resolved =
            resolve_runtime_path_from_active_cwd(old_dirfd, old_path, final_symlink)?;
        let new_resolved =
            resolve_runtime_path_from_active_cwd(new_dirfd, new_path, RuntimeFinalSymlink::Keep)?;
        link_resolved_path_to_path(old_resolved, new_resolved, None)
    }

    // 处理 link fd at 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn link_fd_at(
        &self,
        old_fd: usize,
        new_dirfd: isize,
        new_path: &[u8],
    ) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), old_fd)
            .map_err(VfsRuntimeError::Fd)?;
        if description.identity().kind().is_directory() {
            return Err(VfsRuntimeError::Vfs(VfsError::OperationNotPermitted));
        }
        let old_resolved = description
            .path()
            .ok_or(VfsRuntimeError::Vfs(VfsError::UnsupportedPath))?;
        let new_resolved =
            resolve_runtime_path_from_active_cwd(new_dirfd, new_path, RuntimeFinalSymlink::Keep)?;
        link_resolved_path_to_path(old_resolved, new_resolved, Some(description.identity()))
    }

    // change_dir 是 系统调用 VFS 后端 的辅助函数，负责 change dir 相关的状态更新或结果计算。
    fn change_dir(&self, path: &[u8]) -> Result<(), VfsRuntimeError> {
        let resolved =
            resolve_runtime_path_from_active_cwd(-100, path, RuntimeFinalSymlink::Follow)?;
        let stat = stat_runtime_path_no_follow(resolved.as_path().map_err(VfsRuntimeError::Vfs)?)?;
        if !stat.kind().is_directory() {
            return Err(VfsRuntimeError::Vfs(VfsError::DirectoryExpected));
        }
        require_active_fs_access(stat, VFS_ACCESS_X_OK)?;
        set_active_cwd(resolved);
        Ok(())
    }

    // 处理 change dir fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn change_dir_fd(&self, fd: usize) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if !description.is_directory() {
            return Err(VfsRuntimeError::Fd(FdError::NotDirectory));
        }
        let path = description
            .path()
            .ok_or(VfsRuntimeError::Vfs(VfsError::InvalidPath))?;
        let stat = stat_runtime_path_no_follow(path.as_path().map_err(VfsRuntimeError::Vfs)?)?;
        if !stat.kind().is_directory() {
            return Err(VfsRuntimeError::Vfs(VfsError::DirectoryExpected));
        }
        require_active_fs_access(stat, VFS_ACCESS_X_OK)?;
        set_active_cwd(path);
        Ok(())
    }

    // change_root 是 系统调用 VFS 后端 的辅助函数，负责 change root 相关的状态更新或结果计算。
    fn change_root(&self, path: &[u8]) -> Result<(), VfsRuntimeError> {
        let resolved =
            resolve_runtime_path_from_active_cwd(-100, path, RuntimeFinalSymlink::Follow)?;
        let resolved_path = resolved.as_path().map_err(VfsRuntimeError::Vfs)?;
        let stat = stat_runtime_path_no_follow(resolved_path)?;
        if !stat.kind().is_directory() {
            return Err(VfsRuntimeError::Vfs(VfsError::DirectoryExpected));
        }
        require_active_fs_access(stat, VFS_ACCESS_X_OK)?;
        set_active_fs_root(resolved);
        if !runtime_path_is_under_root(active_cwd().bytes(), resolved.bytes()) {
            set_active_cwd(resolved);
        }
        Ok(())
    }

    // 处理 chmod path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn chmod_path_at(&self, dirfd: isize, path: &[u8], mode: u16) -> Result<(), VfsRuntimeError> {
        let resolved =
            resolve_runtime_path_from_active_cwd(dirfd, path, RuntimeFinalSymlink::Follow)?;
        mutate_metadata_path(resolved, |path| active_overlay_mut().chmod_path(path, mode))
    }

    // 处理 chmod fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn chmod_fd(&self, fd: usize, mode: u16) -> Result<(), VfsRuntimeError> {
        let mut description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if !active_overlay().owns_identity(description.identity()) {
            description = copy_up_fd_metadata_description(fd, description)?;
        }
        active_overlay_mut()
            .chmod_file(description, mode)
            .map_err(VfsRuntimeError::Vfs)?;
        notify_inotify_description(description, IN_ATTRIB, IN_ATTRIB, 0);
        Ok(())
    }

    // 处理 chown path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn chown_path_at(
        &self,
        dirfd: isize,
        path: &[u8],
        uid: Option<u32>,
        gid: Option<u32>,
        follow_final_symlink: bool,
    ) -> Result<(), VfsRuntimeError> {
        let final_symlink = if follow_final_symlink {
            RuntimeFinalSymlink::Follow
        } else {
            RuntimeFinalSymlink::Keep
        };
        let resolved = resolve_runtime_path_from_active_cwd(dirfd, path, final_symlink)?;
        mutate_metadata_path(resolved, |path| {
            active_overlay_mut().chown_path(path, uid, gid)
        })
    }

    // 处理 chown fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn chown_fd(
        &self,
        fd: usize,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), VfsRuntimeError> {
        let mut description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if !active_overlay().owns_identity(description.identity()) {
            description = copy_up_fd_metadata_description(fd, description)?;
        }
        active_overlay_mut()
            .chown_file(description, uid, gid)
            .map_err(VfsRuntimeError::Vfs)?;
        notify_inotify_description(description, IN_ATTRIB, IN_ATTRIB, 0);
        Ok(())
    }

    // 处理 set times path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn set_times_path_at(
        &self,
        dirfd: isize,
        path: &[u8],
        follow_final_symlink: bool,
        access_time: Option<VfsTimestamp>,
        modification_time: Option<VfsTimestamp>,
        change_time: VfsTimestamp,
    ) -> Result<(), VfsRuntimeError> {
        let final_symlink = if follow_final_symlink {
            RuntimeFinalSymlink::Follow
        } else {
            RuntimeFinalSymlink::Keep
        };
        let resolved = resolve_runtime_path_from_active_cwd(dirfd, path, final_symlink)?;
        mutate_metadata_path(resolved, |path| {
            active_overlay_mut().set_times_path(path, access_time, modification_time, change_time)
        })
    }

    // 处理 set times fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_times_fd(
        &self,
        fd: usize,
        access_time: Option<VfsTimestamp>,
        modification_time: Option<VfsTimestamp>,
        change_time: VfsTimestamp,
    ) -> Result<(), VfsRuntimeError> {
        let mut description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if !active_overlay().owns_identity(description.identity()) {
            description = copy_up_fd_metadata_description(fd, description)?;
        }
        active_overlay_mut()
            .set_times_file(description, access_time, modification_time, change_time)
            .map_err(VfsRuntimeError::Vfs)?;
        notify_inotify_description(description, IN_ATTRIB, IN_ATTRIB, 0);
        Ok(())
    }

    // create_regular_node_at 是 系统调用 VFS 后端 的辅助函数，负责 create regular node at 相关的状态更新或结果计算。
    fn create_regular_node_at(
        &self,
        dirfd: isize,
        path: &[u8],
        mode: u16,
    ) -> Result<(), VfsRuntimeError> {
        let resolved = resolve_from_active_cwd(dirfd, path)?;
        let resolved_path = resolved.as_path().map_err(VfsRuntimeError::Vfs)?;
        match stat_runtime_path_no_follow(resolved_path) {
            Ok(_) => return Err(VfsRuntimeError::Vfs(VfsError::AlreadyExists)),
            Err(VfsRuntimeError::Vfs(VfsError::PathNotFound)) => {}
            Err(error) => return Err(error),
        }

        let parent_stat = require_active_parent_mutation_access(resolved)?;
        let credentials = credentials_for_process(single_pid().value());
        let (mode, gid) = active_creation_mode_and_gid(parent_stat, mode, false);
        let options = OpenOptions::from_linux_flags(MKNOD_REGULAR_OPEN_FLAGS)
            .map_err(|_| VfsRuntimeError::Vfs(VfsError::InvalidPath))?;
        active_overlay_mut()
            .create_regular_copy_up(
                resolved_path,
                options,
                mode,
                credentials.filesystem_uid(),
                gid,
            )
            .map_err(VfsRuntimeError::Vfs)?;
        notify_inotify_path(resolved, 0, IN_CREATE, false, 0);
        Ok(())
    }

    // mkdir_at 是 系统调用 VFS 后端 的辅助函数，负责 mkdir at 相关的状态更新或结果计算。
    fn mkdir_at(&self, dirfd: isize, path: &[u8], mode: u16) -> Result<(), VfsRuntimeError> {
        let resolved = resolve_from_active_cwd(dirfd, path)?;
        let resolved_path = resolved.as_path().map_err(VfsRuntimeError::Vfs)?;
        if active_overlay()
            .stat(resolved_path)
            .map_err(VfsRuntimeError::Vfs)?
            .is_some()
        {
            return Err(VfsRuntimeError::Vfs(VfsError::AlreadyExists));
        }
        match active_rootfs_mut()?.stat(resolved_path) {
            Ok(_) => return Err(VfsRuntimeError::Vfs(VfsError::AlreadyExists)),
            Err(VfsError::PathNotFound) => {}
            Err(error) => return Err(VfsRuntimeError::Vfs(error)),
        }

        let parent =
            VfsPathBuffer::parent_of_absolute(resolved.bytes()).map_err(VfsRuntimeError::Vfs)?;
        let parent_stat = self
            .stat_path(parent.as_path().map_err(VfsRuntimeError::Vfs)?)
            .map_err(VfsRuntimeError::Vfs)?;
        if !parent_stat.kind().is_directory() {
            return Err(VfsRuntimeError::Vfs(VfsError::DirectoryExpected));
        }
        require_active_fs_access(parent_stat, VFS_ACCESS_W_OK | VFS_ACCESS_X_OK)?;

        let credentials = credentials_for_process(single_pid().value());
        let (mode, gid) = active_creation_mode_and_gid(parent_stat, mode, true);
        active_overlay_mut()
            .mkdir(resolved_path, mode, credentials.filesystem_uid(), gid)
            .map_err(VfsRuntimeError::Vfs)?;
        notify_inotify_path(resolved, 0, IN_CREATE, true, 0);
        Ok(())
    }

    // unlink_at 是 系统调用 VFS 后端 的辅助函数，负责 unlink at 相关的状态更新或结果计算。
    fn unlink_at(&self, dirfd: isize, path: &[u8], flags: usize) -> Result<(), VfsRuntimeError> {
        // AT_REMOVEDIR 是 ELF auxv 键，启动用户程序时写入用户栈。
        const AT_REMOVEDIR: usize = 0x200;
        if flags != 0 && flags != AT_REMOVEDIR {
            return Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath));
        }
        let resolved = resolve_from_active_cwd(dirfd, path)?;
        let resolved_path = resolved.as_path().map_err(VfsRuntimeError::Vfs)?;
        let parent_stat = require_active_parent_mutation_access(resolved)?;
        let target_stat = stat_runtime_path_no_follow(resolved_path)?;
        require_active_sticky_ownership(parent_stat, target_stat)?;
        if active_overlay()
            .stat(resolved_path)
            .map_err(VfsRuntimeError::Vfs)?
            .is_some()
        {
            let lower_exists = match active_rootfs_mut()?.stat(resolved_path) {
                Ok(_) => true,
                Err(VfsError::PathNotFound) => false,
                Err(error) => return Err(VfsRuntimeError::Vfs(error)),
            };
            let keep_inode = active_open_file_table().contains_inode(target_stat.inode());
            let result = if flags == AT_REMOVEDIR {
                active_overlay_mut().rmdir(resolved_path)
            } else {
                active_overlay_mut().unlink(resolved_path, keep_inode)
            };
            result.map_err(VfsRuntimeError::Vfs)?;
            if !target_stat.kind().is_directory() && lower_exists {
                active_overlay_mut()
                    .whiteout(resolved_path)
                    .map_err(VfsRuntimeError::Vfs)?;
            }
            active_file_page_cache_mut().reset();
            if !target_stat.kind().is_directory() {
                notify_inotify_path(resolved, IN_ATTRIB, 0, false, 0);
            }
            notify_inotify_path(
                resolved,
                IN_DELETE_SELF,
                IN_DELETE,
                target_stat.kind().is_directory(),
                0,
            );
            return Ok(());
        }
        match active_rootfs_mut()?.stat(resolved_path) {
            Ok(_) if flags == AT_REMOVEDIR || target_stat.kind().is_directory() => {
                Err(VfsRuntimeError::Vfs(VfsError::DirectoryExpected))
            }
            Ok(_) => {
                active_overlay_mut()
                    .whiteout(resolved_path)
                    .map_err(VfsRuntimeError::Vfs)?;
                active_file_page_cache_mut().reset();
                notify_inotify_path(resolved, IN_DELETE_SELF, IN_DELETE, false, 0);
                Ok(())
            }
            Err(error) => Err(VfsRuntimeError::Vfs(error)),
        }
    }

    // rename_at 是 系统调用 VFS 后端 的辅助函数，负责 rename at 相关的状态更新或结果计算。
    fn rename_at(
        &self,
        old_dirfd: isize,
        old_path: &[u8],
        new_dirfd: isize,
        new_path: &[u8],
        flags: usize,
    ) -> Result<(), VfsRuntimeError> {
        if flags & !RENAME_SUPPORTED_FLAGS != 0 {
            return Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath));
        }
        if flags & RENAME_EXCHANGE != 0 && flags & RENAME_NOREPLACE != 0 {
            return Err(VfsRuntimeError::Vfs(VfsError::InvalidPath));
        }
        if flags & RENAME_EXCHANGE != 0 && flags & RENAME_WHITEOUT != 0 {
            return Err(VfsRuntimeError::Vfs(VfsError::InvalidPath));
        }
        let rename_whiteout = flags & RENAME_WHITEOUT != 0;
        if rename_whiteout
            && !credentials_for_process(single_pid().value()).has_effective_capability(CAP_MKNOD)
        {
            return Err(VfsRuntimeError::Vfs(VfsError::PermissionDenied));
        }
        let old_resolved = resolve_from_active_cwd(old_dirfd, old_path)?;
        let new_resolved = resolve_from_active_cwd(new_dirfd, new_path)?;
        let old_vfs_path = old_resolved.as_path().map_err(VfsRuntimeError::Vfs)?;
        let new_vfs_path = new_resolved.as_path().map_err(VfsRuntimeError::Vfs)?;
        if old_vfs_path.bytes() == new_vfs_path.bytes() {
            if rename_whiteout {
                return Err(VfsRuntimeError::Vfs(VfsError::InvalidPath));
            }
            stat_runtime_path_no_follow(old_vfs_path)?;
            return Ok(());
        }
        let source_overlay_stat = active_overlay()
            .stat(old_vfs_path)
            .map_err(VfsRuntimeError::Vfs)?;
        let source_stat = if let Some(stat) = source_overlay_stat {
            stat
        } else {
            if flags & RENAME_EXCHANGE != 0 {
                return Err(VfsRuntimeError::Vfs(VfsError::ReadOnlyFilesystem));
            }
            match active_rootfs_mut()?.stat_no_follow(old_vfs_path) {
                Ok(stat) if stat.kind().is_regular() => stat,
                Ok(_) => return Err(VfsRuntimeError::Vfs(VfsError::ReadOnlyFilesystem)),
                Err(error) => return Err(VfsRuntimeError::Vfs(error)),
            }
        };
        let old_parent_stat = require_active_parent_mutation_access(old_resolved)?;
        require_active_sticky_ownership(old_parent_stat, source_stat)?;
        let parent = VfsPathBuffer::parent_of_absolute(new_resolved.bytes())
            .map_err(VfsRuntimeError::Vfs)?;
        let parent_stat = self
            .stat_path(parent.as_path().map_err(VfsRuntimeError::Vfs)?)
            .map_err(VfsRuntimeError::Vfs)?;
        if !parent_stat.kind().is_directory() {
            return Err(VfsRuntimeError::Vfs(VfsError::DirectoryExpected));
        }
        require_active_fs_access(parent_stat, VFS_ACCESS_W_OK | VFS_ACCESS_X_OK)?;
        let mut keep_replaced_inode = false;
        if let Some(target_stat) = active_overlay()
            .stat(new_vfs_path)
            .map_err(VfsRuntimeError::Vfs)?
        {
            if flags & RENAME_NOREPLACE != 0 {
                return Err(VfsRuntimeError::Vfs(VfsError::AlreadyExists));
            }
            require_active_sticky_ownership(parent_stat, target_stat)?;
            if flags & RENAME_EXCHANGE != 0 {
                active_overlay_mut()
                    .exchange(old_vfs_path, new_vfs_path)
                    .map_err(VfsRuntimeError::Vfs)?;
                active_file_page_cache_mut().reset();
                let cookie = active_inotify_table_mut().allocate_cookie();
                notify_inotify_path(
                    old_resolved,
                    IN_MOVE_SELF,
                    IN_MOVED_FROM,
                    source_stat.kind().is_directory(),
                    cookie,
                );
                notify_inotify_path(
                    new_resolved,
                    IN_MOVE_SELF,
                    IN_MOVED_TO,
                    target_stat.kind().is_directory(),
                    cookie,
                );
                return Ok(());
            }
            keep_replaced_inode = !target_stat.kind().is_directory()
                && active_open_file_table().contains_inode(target_stat.inode());
        } else {
            match active_rootfs_mut()?.stat(new_vfs_path) {
                Ok(target_stat) => {
                    if flags & RENAME_NOREPLACE != 0 {
                        return Err(VfsRuntimeError::Vfs(VfsError::AlreadyExists));
                    }
                    require_active_sticky_ownership(parent_stat, target_stat)?;
                    if flags & RENAME_EXCHANGE != 0 {
                        return Err(VfsRuntimeError::Vfs(VfsError::ReadOnlyFilesystem));
                    }
                    if !source_stat.kind().is_regular() || !target_stat.kind().is_regular() {
                        return Err(VfsRuntimeError::Vfs(VfsError::ReadOnlyFilesystem));
                    }
                }
                Err(VfsError::PathNotFound) => {
                    if flags & RENAME_EXCHANGE != 0 {
                        return Err(VfsRuntimeError::Vfs(VfsError::PathNotFound));
                    }
                }
                Err(error) => return Err(VfsRuntimeError::Vfs(error)),
            }
        }
        let copied_source = if source_overlay_stat.is_none() {
            copy_up_rootfs_regular_for_metadata(old_vfs_path)?;
            true
        } else {
            false
        };
        let rename_result = if copied_source || rename_whiteout {
            active_overlay_mut().rename_with_source_whiteout(
                old_vfs_path,
                new_vfs_path,
                keep_replaced_inode,
            )
        } else {
            active_overlay_mut().rename(old_vfs_path, new_vfs_path, keep_replaced_inode)
        };
        if let Err(error) = rename_result {
            if copied_source {
                rollback_overlay_copy_up(old_vfs_path);
            }
            return Err(VfsRuntimeError::Vfs(error));
        }
        active_file_page_cache_mut().reset();
        let cookie = active_inotify_table_mut().allocate_cookie();
        notify_inotify_path(
            old_resolved,
            IN_MOVE_SELF,
            IN_MOVED_FROM,
            source_stat.kind().is_directory(),
            cookie,
        );
        notify_inotify_path(
            new_resolved,
            0,
            IN_MOVED_TO,
            source_stat.kind().is_directory(),
            cookie,
        );
        active_inotify_table_mut().remap_watches(old_resolved, new_resolved);
        Ok(())
    }

    // open_by_handle 是 系统调用 VFS 后端 的辅助函数，负责 open by handle 相关的状态更新或结果计算。
    fn open_by_handle(
        &self,
        inode: u32,
        kind: VfsNodeKind,
        options: OpenOptions,
    ) -> Result<usize, VfsRuntimeError> {
        let description = active_overlay_mut()
            .open_inode(inode, kind, options)
            .map_err(VfsRuntimeError::Vfs)?;
        let fd = active_fd_table_mut()
            .insert(
                active_open_file_table_mut(),
                description,
                options.close_on_exec(),
            )
            .map_err(VfsRuntimeError::Fd)?;
        if let Some(path) = description.path() {
            notify_inotify_path(path, IN_OPEN, IN_OPEN, description.is_directory(), 0);
        }
        Ok(fd)
    }

    // 处理 memfd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn memfd(
        &self,
        close_on_exec: bool,
        mode: u16,
        initial_seals: u32,
    ) -> Result<usize, VfsRuntimeError> {
        let options = OpenOptions::from_linux_flags(COPY_UP_READ_WRITE_FLAGS)
            .map_err(|_| VfsRuntimeError::Vfs(VfsError::UnsupportedPath))?;
        let credentials = credentials_for_process(single_pid().value());
        let description = active_overlay_mut()
            .create_anonymous_regular(
                options,
                mode,
                credentials.filesystem_uid(),
                credentials.filesystem_gid(),
                initial_seals,
            )
            .map_err(VfsRuntimeError::Vfs)?;
        active_fd_table_mut()
            .insert(active_open_file_table_mut(), description, close_on_exec)
            .map_err(VfsRuntimeError::Fd)
    }

    // 处理 mount 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn mount(
        &self,
        source: &[u8],
        target: &[u8],
        filesystem: &[u8],
        flags: usize,
    ) -> Result<(), VfsRuntimeError> {
        let resolved = resolve_from_active_cwd(-100, target)?;
        let resolved_path = resolved.as_path().map_err(VfsRuntimeError::Vfs)?;
        let stat = self
            .stat_path(resolved_path)
            .map_err(VfsRuntimeError::Vfs)?;
        if !stat.kind().is_directory() {
            return Err(VfsRuntimeError::Vfs(VfsError::DirectoryExpected));
        }
        active_mounts_mut()
            .mount(resolved_path, source, filesystem, flags)
            .map_err(VfsRuntimeError::Vfs)
    }

    // 处理 unmount 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn unmount(&self, target: &[u8], flags: usize) -> Result<(), VfsRuntimeError> {
        if flags != 0 {
            return Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath));
        }
        let resolved = resolve_from_active_cwd(-100, target)?;
        let resolved_path = resolved.as_path().map_err(VfsRuntimeError::Vfs)?;
        active_mounts_mut()
            .unmount(resolved_path)
            .map_err(VfsRuntimeError::Vfs)
    }

    // pipe 是 系统调用 VFS 后端 的辅助函数，负责 pipe 相关的状态更新或结果计算。
    fn pipe(
        &self,
        close_on_exec: bool,
        nonblocking: bool,
    ) -> Result<(usize, usize), VfsRuntimeError> {
        let (pipe_id, reader, writer) = active_pipe_table_mut()
            .create(nonblocking)
            .map_err(VfsRuntimeError::Fd)?;
        let read_fd =
            match active_fd_table_mut().insert(active_open_file_table_mut(), reader, close_on_exec)
            {
                Ok(fd) => fd,
                Err(error) => {
                    let _ = active_pipe_table_mut().release(pipe_id);
                    return Err(VfsRuntimeError::Fd(error));
                }
            };
        let write_fd =
            match active_fd_table_mut().insert(active_open_file_table_mut(), writer, close_on_exec)
            {
                Ok(fd) => fd,
                Err(error) => {
                    let _ = active_fd_table_mut().close(active_open_file_table_mut(), read_fd);
                    let _ = active_pipe_table_mut().release(pipe_id);
                    return Err(VfsRuntimeError::Fd(error));
                }
            };
        Ok((read_fd, write_fd))
    }

    // 处理 eventfd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn eventfd(
        &self,
        initval: u64,
        close_on_exec: bool,
        nonblocking: bool,
        semaphore: bool,
    ) -> Result<usize, VfsRuntimeError> {
        let (eventfd_id, description) = active_eventfd_table_mut()
            .create(initval, nonblocking, semaphore)
            .map_err(VfsRuntimeError::Fd)?;
        match active_fd_table_mut().insert(active_open_file_table_mut(), description, close_on_exec)
        {
            Ok(fd) => Ok(fd),
            Err(error) => {
                let _ = active_eventfd_table_mut().release(eventfd_id);
                Err(VfsRuntimeError::Fd(error))
            }
        }
    }

    // 处理 timerfd 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    fn timerfd(
        &self,
        clock_id: usize,
        close_on_exec: bool,
        nonblocking: bool,
    ) -> Result<usize, VfsRuntimeError> {
        let (timerfd_id, description) = active_timerfd_table_mut()
            .create(clock_id, nonblocking)
            .map_err(VfsRuntimeError::Fd)?;
        match active_fd_table_mut().insert(active_open_file_table_mut(), description, close_on_exec)
        {
            Ok(fd) => Ok(fd),
            Err(error) => {
                let _ = active_timerfd_table_mut().release(timerfd_id);
                Err(VfsRuntimeError::Fd(error))
            }
        }
    }

    // epoll 是 系统调用 VFS 后端 的辅助函数，负责 epoll 相关的状态更新或结果计算。
    fn epoll(&self, close_on_exec: bool) -> Result<usize, VfsRuntimeError> {
        let (epoll_id, description) = active_epoll_table_mut()
            .create()
            .map_err(VfsRuntimeError::Fd)?;
        match active_fd_table_mut().insert(active_open_file_table_mut(), description, close_on_exec)
        {
            Ok(fd) => Ok(fd),
            Err(error) => {
                let _ = active_epoll_table_mut().release(epoll_id);
                Err(VfsRuntimeError::Fd(error))
            }
        }
    }

    // epoll_add 是 系统调用 VFS 后端 的辅助函数，负责 epoll add 相关的状态更新或结果计算。
    fn epoll_add(&self, epfd: usize, fd: usize, event: EpollEvent) -> Result<(), VfsRuntimeError> {
        let epoll_description = active_fd_table_mut()
            .get(active_open_file_table(), epfd)
            .map_err(VfsRuntimeError::Fd)?;
        let target_description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if fd == epfd || target_description.is_epoll() {
            return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
        }
        active_epoll_table_mut()
            .add(epoll_description, fd, event)
            .map_err(VfsRuntimeError::Fd)
    }

    // epoll_modify 是 系统调用 VFS 后端 的辅助函数，负责 epoll modify 相关的状态更新或结果计算。
    fn epoll_modify(
        &self,
        epfd: usize,
        fd: usize,
        event: EpollEvent,
    ) -> Result<(), VfsRuntimeError> {
        let epoll_description = active_fd_table_mut()
            .get(active_open_file_table(), epfd)
            .map_err(VfsRuntimeError::Fd)?;
        let target_description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if fd == epfd || target_description.is_epoll() {
            return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
        }
        active_epoll_table_mut()
            .modify(epoll_description, fd, event)
            .map_err(VfsRuntimeError::Fd)
    }

    // epoll_delete 是 系统调用 VFS 后端 的辅助函数，负责 epoll delete 相关的状态更新或结果计算。
    fn epoll_delete(&self, epfd: usize, fd: usize) -> Result<(), VfsRuntimeError> {
        let epoll_description = active_fd_table_mut()
            .get(active_open_file_table(), epfd)
            .map_err(VfsRuntimeError::Fd)?;
        let _ = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_epoll_table_mut()
            .delete(epoll_description, fd)
            .map_err(VfsRuntimeError::Fd)
    }

    // epoll_interest_at 是 系统调用 VFS 后端 的辅助函数，负责 epoll interest at 相关的状态更新或结果计算。
    fn epoll_interest_at(
        &self,
        epfd: usize,
        index: usize,
    ) -> Result<Option<EpollInterest>, VfsRuntimeError> {
        let epoll_description = active_fd_table_mut()
            .get(active_open_file_table(), epfd)
            .map_err(VfsRuntimeError::Fd)?;
        active_epoll_table()
            .interest_at(epoll_description, index)
            .map_err(VfsRuntimeError::Fd)
    }

    // epoll_disable_interest_at 是 系统调用 VFS 后端 的辅助函数，负责 epoll disable interest at 相关的状态更新或结果计算。
    fn epoll_disable_interest_at(&self, epfd: usize, index: usize) -> Result<(), VfsRuntimeError> {
        let epoll_description = active_fd_table_mut()
            .get(active_open_file_table(), epfd)
            .map_err(VfsRuntimeError::Fd)?;
        active_epoll_table_mut()
            .disable_interest_at(epoll_description, index)
            .map_err(VfsRuntimeError::Fd)
    }

    // 维护 signalfd 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    fn signalfd(
        &self,
        fd: Option<usize>,
        mask: usize,
        close_on_exec: bool,
        nonblocking: bool,
    ) -> Result<usize, VfsRuntimeError> {
        if let Some(fd) = fd {
            let description = active_fd_table_mut()
                .get(active_open_file_table(), fd)
                .map_err(VfsRuntimeError::Fd)?;
            active_signalfd_table_mut()
                .update(description, mask)
                .map_err(VfsRuntimeError::Fd)?;
            return Ok(fd);
        }

        let (signalfd_id, description) = active_signalfd_table_mut()
            .create(mask, nonblocking)
            .map_err(VfsRuntimeError::Fd)?;
        match active_fd_table_mut().insert(active_open_file_table_mut(), description, close_on_exec)
        {
            Ok(fd) => Ok(fd),
            Err(error) => {
                let _ = active_signalfd_table_mut().release(signalfd_id);
                Err(VfsRuntimeError::Fd(error))
            }
        }
    }

    // inotify 是 系统调用 VFS 后端 的辅助函数，负责 inotify 相关的状态更新或结果计算。
    fn inotify(&self, close_on_exec: bool, nonblocking: bool) -> Result<usize, VfsRuntimeError> {
        let (inotify_id, description) = active_inotify_table_mut()
            .create(nonblocking)
            .map_err(VfsRuntimeError::Fd)?;
        match active_fd_table_mut().insert(active_open_file_table_mut(), description, close_on_exec)
        {
            Ok(fd) => Ok(fd),
            Err(error) => {
                let _ = active_inotify_table_mut().release(inotify_id);
                Err(VfsRuntimeError::Fd(error))
            }
        }
    }

    // 处理 pidfd open 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn pidfd_open(&self, pid: Pid, nonblocking: bool) -> Result<usize, VfsRuntimeError> {
        if single_proc_snapshot(pid).is_none() {
            return Err(VfsRuntimeError::Vfs(VfsError::PathNotFound));
        }
        let description = OpenFileDescription::pidfd(pid.value(), nonblocking);
        active_fd_table_mut()
            .insert(active_open_file_table_mut(), description, true)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket 是 系统调用 VFS 后端 的辅助函数，负责 socket 相关的状态更新或结果计算。
    fn socket(
        &self,
        domain: SocketDomain,
        socket_type: SocketType,
        protocol: usize,
        close_on_exec: bool,
        nonblocking: bool,
    ) -> Result<usize, VfsRuntimeError> {
        let credentials = current_socket_credentials();
        let (socket_id, description) = active_socket_table_mut()
            .create(domain, socket_type, protocol, nonblocking, credentials)
            .map_err(VfsRuntimeError::Fd)?;
        match active_fd_table_mut().insert(active_open_file_table_mut(), description, close_on_exec)
        {
            Ok(fd) => Ok(fd),
            Err(error) => {
                let _ = active_socket_table_mut().release(socket_id);
                Err(VfsRuntimeError::Fd(error))
            }
        }
    }

    // socket_pair 是 系统调用 VFS 后端 的辅助函数，负责 socket pair 相关的状态更新或结果计算。
    fn socket_pair(
        &self,
        socket_type: SocketType,
        protocol: usize,
        close_on_exec: bool,
        nonblocking: bool,
    ) -> Result<(usize, usize), VfsRuntimeError> {
        let credentials = current_socket_credentials();
        let (first_id, first, second_id, second) = active_socket_table_mut()
            .create_pair(socket_type, protocol, nonblocking, credentials)
            .map_err(VfsRuntimeError::Fd)?;
        let first_fd = match active_fd_table_mut().insert(
            active_open_file_table_mut(),
            first,
            close_on_exec,
        ) {
            Ok(fd) => fd,
            Err(error) => {
                let _ = active_socket_table_mut().release(first_id);
                let _ = active_socket_table_mut().release(second_id);
                return Err(VfsRuntimeError::Fd(error));
            }
        };
        let second_fd =
            match active_fd_table_mut().insert(active_open_file_table_mut(), second, close_on_exec)
            {
                Ok(fd) => fd,
                Err(error) => {
                    let _ = active_fd_table_mut().close(active_open_file_table_mut(), first_fd);
                    let _ = active_socket_table_mut().release(first_id);
                    let _ = active_socket_table_mut().release(second_id);
                    return Err(VfsRuntimeError::Fd(error));
                }
            };
        Ok((first_fd, second_fd))
    }

    // socket_bind 是 系统调用 VFS 后端 的辅助函数，负责 socket bind 相关的状态更新或结果计算。
    fn socket_bind(&self, fd: usize, endpoint: SocketEndpoint) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        let info = active_socket_table()
            .info(description)
            .map_err(VfsRuntimeError::Fd)?;
        if socket_endpoint_domain(endpoint) != info.domain() {
            return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
        }
        let created_socket_node = create_unix_socket_node_for_bind(endpoint)?;
        match active_socket_table_mut().bind(description, endpoint) {
            Ok(()) => {
                if let Some(created) = created_socket_node {
                    notify_inotify_path(created.path, 0, IN_CREATE, false, 0);
                }
                Ok(())
            }
            Err(error) => {
                if let Some(created) = created_socket_node {
                    rollback_unix_socket_node(created);
                }
                Err(VfsRuntimeError::Fd(error))
            }
        }
    }

    // socket_listen 是 系统调用 VFS 后端 的辅助函数，负责 socket listen 相关的状态更新或结果计算。
    fn socket_listen(&self, fd: usize, backlog: usize) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table_mut()
            .listen(description, backlog)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_connect 是 系统调用 VFS 后端 的辅助函数，负责 socket connect 相关的状态更新或结果计算。
    fn socket_connect(&self, fd: usize, endpoint: SocketEndpoint) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        let info = active_socket_table()
            .info(description)
            .map_err(VfsRuntimeError::Fd)?;
        if socket_endpoint_domain(endpoint) != info.domain() {
            return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
        }
        require_unix_socket_node_for_lookup(endpoint)?;
        let readable_target = active_socket_table_mut()
            .connect(description, endpoint)
            .map_err(VfsRuntimeError::Fd)?;
        if let Some(socket_id) = readable_target {
            wake_socket_readable(socket_id);
        }
        Ok(())
    }

    // socket_accept 是 系统调用 VFS 后端 的辅助函数，负责 socket accept 相关的状态更新或结果计算。
    fn socket_accept(
        &self,
        fd: usize,
        close_on_exec: bool,
        nonblocking: bool,
    ) -> Result<(usize, SocketEndpoint), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        let (socket_id, accepted, peer) = active_socket_table_mut()
            .accept(description, nonblocking)
            .map_err(VfsRuntimeError::Fd)?;
        match active_fd_table_mut().insert(active_open_file_table_mut(), accepted, close_on_exec) {
            Ok(fd) => Ok((fd, peer)),
            Err(error) => {
                let _ = active_socket_table_mut().release(socket_id);
                Err(VfsRuntimeError::Fd(error))
            }
        }
    }

    // socket_name 是 系统调用 VFS 后端 的辅助函数，负责 socket name 相关的状态更新或结果计算。
    fn socket_name(&self, fd: usize) -> Result<SocketEndpoint, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table()
            .local_endpoint(description)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_peer_name 是 系统调用 VFS 后端 的辅助函数，负责 socket peer name 相关的状态更新或结果计算。
    fn socket_peer_name(&self, fd: usize) -> Result<SocketEndpoint, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table()
            .peer_endpoint(description)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_type_of 是 系统调用 VFS 后端 的辅助函数，负责 socket type of 相关的状态更新或结果计算。
    fn socket_type_of(&self, fd: usize) -> Result<SocketType, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table()
            .socket_type(description)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_info 是 系统调用 VFS 后端 的辅助函数，负责 socket info 相关的状态更新或结果计算。
    fn socket_info(&self, fd: usize) -> Result<SocketInfo, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table()
            .info(description)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_peer_credentials 是 系统调用 VFS 后端 的辅助函数，负责 socket peer credentials 相关的状态更新或结果计算。
    fn socket_peer_credentials(&self, fd: usize) -> Result<SocketPeerCredentials, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table()
            .peer_credentials(description)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_set_peek_offset 是 系统调用 VFS 后端 的辅助函数，负责 socket set peek offset 相关的状态更新或结果计算。
    fn socket_set_peek_offset(&self, fd: usize, offset: i32) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table_mut()
            .set_peek_offset(description, offset)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_peek_offset 是 系统调用 VFS 后端 的辅助函数，负责 socket peek offset 相关的状态更新或结果计算。
    fn socket_peek_offset(&self, fd: usize) -> Result<i32, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table()
            .peek_offset(description)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_set_bind_device 是 系统调用 VFS 后端 的辅助函数，负责 socket set bind device 相关的状态更新或结果计算。
    fn socket_set_bind_device(&self, fd: usize, name: &[u8]) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table_mut()
            .set_bind_device(description, name)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_bind_device 是 系统调用 VFS 后端 的辅助函数，负责 socket bind device 相关的状态更新或结果计算。
    fn socket_bind_device(
        &self,
        fd: usize,
        out: &mut [u8; SOCKET_BIND_DEVICE_BYTES],
    ) -> Result<usize, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table()
            .bind_device(description, out)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_timeout 是 系统调用 VFS 后端 的辅助函数，负责 socket timeout 相关的状态更新或结果计算。
    fn socket_timeout(
        &self,
        fd: usize,
        receive: bool,
    ) -> Result<[u8; SOCKET_TIMEVAL_BYTES], VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table()
            .timeout(description, receive)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_shutdown 是 系统调用 VFS 后端 的辅助函数，负责 socket shutdown 相关的状态更新或结果计算。
    fn socket_shutdown(&self, fd: usize, how: SocketShutdown) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        let socket_id = description.socket_id();
        let peer_socket = active_socket_table()
            .peer_socket_id(description)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table_mut()
            .shutdown(description, how)
            .map_err(VfsRuntimeError::Fd)?;
        if let Some(socket_id) = socket_id {
            wake_socket_readable(socket_id);
            wake_socket_writable(socket_id);
        }
        if let Some(peer_socket) = peer_socket {
            wake_socket_readable(peer_socket);
            wake_socket_writable(peer_socket);
        }
        Ok(())
    }

    // socket_send_to 是 系统调用 VFS 后端 的辅助函数，负责 socket send to 相关的状态更新或结果计算。
    fn socket_send_to(
        &self,
        fd: usize,
        bytes: &[u8],
        endpoint: Option<SocketEndpoint>,
    ) -> Result<usize, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if let Some(endpoint) = endpoint {
            let info = active_socket_table()
                .info(description)
                .map_err(VfsRuntimeError::Fd)?;
            if socket_endpoint_domain(endpoint) != info.domain() {
                return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
            }
            require_unix_socket_node_for_lookup(endpoint)?;
        }
        let (written, readable_target) = active_socket_table_mut()
            .send_to_with_readable_target(description, bytes, endpoint)
            .map_err(VfsRuntimeError::Fd)?;
        if let Some(socket_id) = readable_target {
            wake_socket_readable(socket_id);
        }
        Ok(written)
    }

    // socket_recv_from 是 系统调用 VFS 后端 的辅助函数，负责 socket recv from 相关的状态更新或结果计算。
    fn socket_recv_from(
        &self,
        fd: usize,
        out: &mut [u8],
        mode: SocketReceiveMode,
    ) -> Result<SocketReceiveResult, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        let peer_socket = active_socket_table()
            .peer_socket_id(description)
            .map_err(VfsRuntimeError::Fd)?;
        let result = active_socket_table_mut()
            .recv_from_with_mode(description, out, mode)
            .map_err(VfsRuntimeError::Fd)?;
        if result.consumed() != 0 {
            if let Some(socket_id) = peer_socket {
                wake_socket_writable(socket_id);
            }
        }
        Ok(result)
    }

    // socket_set_timeout 是 系统调用 VFS 后端 的辅助函数，负责 socket set timeout 相关的状态更新或结果计算。
    fn socket_set_timeout(
        &self,
        fd: usize,
        receive: bool,
        value: &[u8],
    ) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table_mut()
            .set_timeout(description, receive, value)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_set_boolean_option 是 系统调用 VFS 后端 的辅助函数，负责 socket set boolean option 相关的状态更新或结果计算。
    fn socket_set_boolean_option(
        &self,
        fd: usize,
        option: SocketBooleanOption,
        enabled: bool,
    ) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table_mut()
            .set_boolean_option(description, option, enabled)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_boolean_option 是 系统调用 VFS 后端 的辅助函数，负责 socket boolean option 相关的状态更新或结果计算。
    fn socket_boolean_option(
        &self,
        fd: usize,
        option: SocketBooleanOption,
    ) -> Result<bool, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table()
            .boolean_option(description, option)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_set_integer_option 是 系统调用 VFS 后端 的辅助函数，负责 socket set integer option 相关的状态更新或结果计算。
    fn socket_set_integer_option(
        &self,
        fd: usize,
        option: SocketIntegerOption,
        value: usize,
    ) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table_mut()
            .set_integer_option(description, option, value)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_integer_option 是 系统调用 VFS 后端 的辅助函数，负责 socket integer option 相关的状态更新或结果计算。
    fn socket_integer_option(
        &self,
        fd: usize,
        option: SocketIntegerOption,
    ) -> Result<usize, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table()
            .integer_option(description, option)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_set_linger 是 系统调用 VFS 后端 的辅助函数，负责 socket set linger 相关的状态更新或结果计算。
    fn socket_set_linger(&self, fd: usize, linger: SocketLinger) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table_mut()
            .set_linger(description, linger)
            .map_err(VfsRuntimeError::Fd)
    }

    // socket_linger 是 系统调用 VFS 后端 的辅助函数，负责 socket linger 相关的状态更新或结果计算。
    fn socket_linger(&self, fd: usize) -> Result<SocketLinger, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_socket_table()
            .linger(description)
            .map_err(VfsRuntimeError::Fd)
    }

    // inotify_add_watch 是 系统调用 VFS 后端 的辅助函数，负责 inotify add watch 相关的状态更新或结果计算。
    fn inotify_add_watch(&self, fd: usize, path: &[u8], mask: u32) -> Result<i32, VfsRuntimeError> {
        let final_symlink = if mask & IN_DONT_FOLLOW != 0 {
            RuntimeFinalSymlink::Keep
        } else {
            RuntimeFinalSymlink::Follow
        };
        let resolved = resolve_runtime_path_from_active_cwd(-100, path, final_symlink)?;
        let resolved_path = resolved.as_path().map_err(VfsRuntimeError::Vfs)?;
        let stat = stat_runtime_path_no_follow(resolved_path)?;
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_inotify_table_mut()
            .add_watch(description, resolved, mask, stat.kind().is_directory())
            .map_err(VfsRuntimeError::Fd)
    }

    // inotify_remove_watch 是 系统调用 VFS 后端 的辅助函数，负责 inotify remove watch 相关的状态更新或结果计算。
    fn inotify_remove_watch(&self, fd: usize, wd: i32) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        let inotify_id = description
            .inotify_id()
            .ok_or(VfsRuntimeError::Fd(FdError::BadFileDescriptor))?;
        active_inotify_table_mut()
            .remove_watch(description, wd)
            .map_err(VfsRuntimeError::Fd)?;
        let _ = scheduler::wake_inotify_readable_waiters(inotify_id);
        Ok(())
    }

    // message_queue_open 是 系统调用 VFS 后端 的辅助函数，负责 message queue open 相关的状态更新或结果计算。
    fn message_queue_open(
        &self,
        name: &[u8],
        options: OpenOptions,
        mode: u16,
        attr: MessageQueueCreateAttr,
        credentials: ProcessCredentials,
    ) -> Result<usize, VfsRuntimeError> {
        let (queue_id, description) = active_message_queue_table_mut()
            .open(name, options, mode, attr, credentials)
            .map_err(VfsRuntimeError::Fd)?;
        match active_fd_table_mut().insert(
            active_open_file_table_mut(),
            description,
            options.close_on_exec(),
        ) {
            Ok(fd) => Ok(fd),
            Err(error) => {
                let _ = active_message_queue_table_mut().release_open(queue_id);
                Err(VfsRuntimeError::Fd(error))
            }
        }
    }

    // message_queue_unlink 是 系统调用 VFS 后端 的辅助函数，负责 message queue unlink 相关的状态更新或结果计算。
    fn message_queue_unlink(&self, name: &[u8]) -> Result<(), VfsRuntimeError> {
        active_message_queue_table_mut()
            .unlink(name)
            .map_err(VfsRuntimeError::Fd)
    }

    // message_queue_send 是 系统调用 VFS 后端 的辅助函数，负责 message queue send 相关的状态更新或结果计算。
    fn message_queue_send(
        &self,
        fd: usize,
        bytes: &[u8],
        priority: u32,
    ) -> Result<MessageQueueSendResult, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        let queue_id = description
            .message_queue_id()
            .ok_or(VfsRuntimeError::Fd(FdError::BadFileDescriptor))?;
        let result = active_message_queue_table_mut()
            .send(description, bytes, priority)
            .map_err(VfsRuntimeError::Fd)?;
        let _ = scheduler::wake_message_queue_readable_waiters(queue_id);
        Ok(result)
    }

    // message_queue_receive 是 系统调用 VFS 后端 的辅助函数，负责 message queue receive 相关的状态更新或结果计算。
    fn message_queue_receive(
        &self,
        fd: usize,
        out: &mut [u8],
    ) -> Result<MessageQueueReceiveResult, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        let queue_id = description
            .message_queue_id()
            .ok_or(VfsRuntimeError::Fd(FdError::BadFileDescriptor))?;
        let result = active_message_queue_table_mut()
            .receive(description, out)
            .map_err(VfsRuntimeError::Fd)?;
        let _ = scheduler::wake_message_queue_writable_waiters(queue_id);
        Ok(result)
    }

    // message_queue_getsetattr 是 系统调用 VFS 后端 的辅助函数，负责 message queue getsetattr 相关的状态更新或结果计算。
    fn message_queue_getsetattr(
        &self,
        fd: usize,
        set_nonblocking: Option<bool>,
    ) -> Result<MessageQueueAttributes, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        let old_attr = active_message_queue_table()
            .attributes(description)
            .map_err(VfsRuntimeError::Fd)?;
        if let Some(nonblocking) = set_nonblocking {
            let mut flags = description.status_flags();
            if nonblocking {
                flags |= OPEN_FLAG_NONBLOCK;
            } else {
                flags &= !OPEN_FLAG_NONBLOCK;
            }
            active_fd_table_mut()
                .set_status_flags(active_open_file_table_mut(), fd, flags)
                .map_err(VfsRuntimeError::Fd)?;
        }
        Ok(old_attr)
    }

    // message_queue_notify 是 系统调用 VFS 后端 的辅助函数，负责 message queue notify 相关的状态更新或结果计算。
    fn message_queue_notify(
        &self,
        fd: usize,
        notification: Option<MessageQueueNotification>,
    ) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_message_queue_table_mut()
            .notify(description, notification)
            .map_err(VfsRuntimeError::Fd)
    }

    // 处理 set timerfd time 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    fn set_timerfd_time(
        &self,
        fd: usize,
        now_micros: usize,
        flags: usize,
        initial_micros: usize,
        interval_micros: usize,
        absolute_flag: usize,
    ) -> Result<TimerFdSpec, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        let previous = active_timerfd_table_mut()
            .set_time(
                description,
                now_micros,
                flags,
                initial_micros,
                interval_micros,
                absolute_flag,
            )
            .map_err(VfsRuntimeError::Fd)?;
        if let Some(timerfd_id) = description.timerfd_id() {
            let _ = scheduler::wake_timerfd_readable_waiters(timerfd_id);
        }
        Ok(previous)
    }

    // 处理 timerfd time 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    fn timerfd_time(&self, fd: usize, now_micros: usize) -> Result<TimerFdSpec, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_timerfd_table()
            .spec(description, now_micros)
            .map_err(VfsRuntimeError::Fd)
    }

    // 返回 owns stdio fds 字段或派生状态，让调用方无需直接访问内部结构。
    fn owns_stdio_fds(&self) -> bool {
        true
    }

    // 处理 available fd slots below 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn available_fd_slots_below(&self, limit: usize) -> usize {
        active_fd_table().available_slots_below(limit)
    }

    // 处理 getcwd 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn getcwd(&self, out: &mut [u8]) -> Result<usize, VfsRuntimeError> {
        let cwd = user_visible_runtime_path(active_cwd())?;
        let bytes = cwd.bytes();
        let len = bytes
            .len()
            .checked_add(1)
            .ok_or(VfsRuntimeError::Vfs(VfsError::InvalidPath))?;
        if len > out.len() {
            return Err(VfsRuntimeError::Vfs(VfsError::InvalidPath));
        }
        out[..bytes.len()].copy_from_slice(bytes);
        out[bytes.len()] = 0;
        Ok(len)
    }

    // 处理 close fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn close_fd(&self, fd: usize) -> Result<(), FdError> {
        active_epoll_table_mut().remove_fd_from_all(fd);
        let record_lock_key = release_active_record_locks_for_fd(fd)?;
        let closed = active_fd_table_mut().close_and_take(active_open_file_table_mut(), fd)?;
        if let Some(description) = closed {
            close_final_runtime_description(description);
        }
        wake_record_lock_key(record_lock_key);
        Ok(())
    }

    // 返回 unshare fd table 字段或派生状态，让调用方无需直接访问内部结构。
    fn unshare_fd_table(&self) -> Result<(), FdError> {
        super::unshare_active_fd_table().map_err(|_| FdError::BadFileDescriptor)
    }

    // 处理 fstat fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fstat_fd(&self, fd: usize) -> Result<VfsStat, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if description.is_pipe()
            || description.is_eventfd()
            || description.is_timerfd()
            || description.is_epoll()
            || description.is_signalfd()
            || description.is_inotify()
            || description.is_message_queue()
            || description.is_pidfd()
            || description.is_socket()
        {
            return Ok(VfsStat::new(description.identity(), 4096));
        }
        if let Some(stat) = proc_pid_generated_stat_open(description) {
            return Ok(stat);
        }
        if let Some(stat) = proc_fdinfo_stat_open(description) {
            return Ok(stat);
        }
        if let Some(cmdline) = proc_cmdline_for_open_file(description) {
            if let Some(stat) = proc_cmdline_stat_open(description, cmdline.len()) {
                return Ok(stat);
            }
        }
        if let Some(stat) = builtin_stat_open(description, active_mounts()) {
            return Ok(stat);
        }
        if let Some(stat) = active_overlay().stat_open(description) {
            return Ok(stat);
        }
        Ok(active_rootfs_mut()?.stat_open(description))
    }

    // 读取 fd，并在结果进入系统调用 VFS 后端前完成边界和格式检查。
    fn read_fd(&self, fd: usize, out: &mut [u8]) -> Result<usize, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        let offset = description.offset();
        let read = self.read_description_at(description, offset, out)?;
        if read != 0
            && !description.is_pipe()
            && !description.is_eventfd()
            && !description.is_timerfd()
            && !description.is_epoll()
            && !description.is_signalfd()
            && !description.is_inotify()
            && !description.is_message_queue()
            && !description.is_pidfd()
            && !description.is_socket()
        {
            let next_offset = offset
                .checked_add(read as u64)
                .ok_or(VfsRuntimeError::Fd(FdError::InvalidOffset))?;
            active_fd_table_mut()
                .set_offset(active_open_file_table_mut(), fd, next_offset)
                .map_err(VfsRuntimeError::Fd)?;
        }
        if read != 0 {
            notify_inotify_description(description, IN_ACCESS, IN_ACCESS, 0);
        }
        Ok(read)
    }

    // 读取 fd at，并在结果进入系统调用 VFS 后端前完成边界和格式检查。
    fn read_fd_at(&self, fd: usize, offset: u64, out: &mut [u8]) -> Result<usize, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if description.is_signalfd()
            || description.is_inotify()
            || description.is_message_queue()
            || description.is_pidfd()
            || description.is_socket()
        {
            return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
        }
        let read = self.read_description_at(description, offset, out)?;
        if read != 0 {
            notify_inotify_description(description, IN_ACCESS, IN_ACCESS, 0);
        }
        Ok(read)
    }

    // 处理 peek pipe fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn peek_pipe_fd(
        &self,
        fd: usize,
        skip: usize,
        out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if !description.is_pipe() {
            return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
        }
        active_pipe_table()
            .peek(description, skip, out)
            .map_err(VfsRuntimeError::Fd)
    }

    // 写入 fd，同时集中处理短写、地址错误或输出失败。
    fn write_fd(&self, fd: usize, bytes: &[u8]) -> Result<usize, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if let Some(user_fd) = description.user_output_fd() {
            return write_user_fd(user_fd, bytes).map_err(map_user_output_to_runtime);
        }
        if !description.writable() {
            return Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor));
        }
        if let Some(user_fd) = builtin_user_output_fd(description) {
            return write_user_fd(user_fd, bytes).map_err(map_user_output_to_runtime);
        }
        if let Some(result) = builtin_write(description, bytes) {
            return result.map_err(VfsRuntimeError::Vfs);
        }
        if description.is_pipe() {
            let written = active_pipe_table_mut()
                .write(description, bytes)
                .map_err(VfsRuntimeError::Fd)?;
            if written != 0 {
                if let Some(pipe_id) = description.pipe_id() {
                    let _ = scheduler::wake_pipe_readable_waiters(pipe_id);
                }
            }
            return Ok(written);
        }
        if description.is_eventfd() {
            let written = active_eventfd_table_mut()
                .write(description, bytes)
                .map_err(VfsRuntimeError::Fd)?;
            if matches!(active_eventfd_table().readable(description), Ok(true)) {
                if let Some(eventfd_id) = description.eventfd_id() {
                    let _ = scheduler::wake_eventfd_readable_waiters(eventfd_id);
                }
            }
            return Ok(written);
        }
        if description.is_socket() {
            let (written, readable_target) = active_socket_table_mut()
                .send_to_with_readable_target(description, bytes, None)
                .map_err(VfsRuntimeError::Fd)?;
            if let Some(socket_id) = readable_target {
                wake_socket_readable(socket_id);
            }
            return Ok(written);
        }
        if description.is_signalfd()
            || description.is_inotify()
            || description.is_message_queue()
            || description.is_pidfd()
        {
            return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
        }
        if active_overlay().owns_identity(description.identity()) {
            let offset = if description.append() {
                active_overlay()
                    .file_len(description)
                    .map_err(VfsRuntimeError::Vfs)?
            } else {
                description.offset()
            };
            let written = active_overlay_mut()
                .write_at(description, offset, bytes)
                .map_err(VfsRuntimeError::Vfs)?;
            active_fd_table_mut()
                .set_offset(active_open_file_table_mut(), fd, offset + written as u64)
                .map_err(VfsRuntimeError::Fd)?;
            if written != 0 {
                active_file_page_cache_mut().update_after_write(
                    regular_file_cache_key(description),
                    offset,
                    &bytes[..written],
                );
                notify_inotify_description(description, IN_MODIFY, IN_MODIFY, 0);
            }
            return Ok(written);
        }
        Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath))
    }

    // 写入 fd at，同时集中处理短写、地址错误或输出失败。
    fn write_fd_at(&self, fd: usize, offset: u64, bytes: &[u8]) -> Result<usize, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if !description.writable() {
            return Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor));
        }
        if !description.is_regular() {
            return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
        }
        if active_overlay().owns_identity(description.identity()) {
            let written = active_overlay_mut()
                .write_at(description, offset, bytes)
                .map_err(VfsRuntimeError::Vfs)?;
            if written != 0 {
                active_file_page_cache_mut().update_after_write(
                    regular_file_cache_key(description),
                    offset,
                    &bytes[..written],
                );
                notify_inotify_description(description, IN_MODIFY, IN_MODIFY, 0);
            }
            return Ok(written);
        }
        Err(VfsRuntimeError::Vfs(VfsError::UnsupportedRootfs))
    }

    // 处理 zero fd range 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn zero_fd_range(&self, fd: usize, start: u64, end: u64) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if !description.writable() {
            return Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor));
        }
        if !description.is_regular() {
            return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
        }
        if !active_overlay().owns_identity(description.identity()) {
            return Err(VfsRuntimeError::Vfs(VfsError::UnsupportedRootfs));
        }
        active_overlay_mut()
            .zero_range(description, start, end)
            .map_err(VfsRuntimeError::Vfs)?;
        active_file_page_cache_mut().invalidate_inode(description.identity().inode());
        notify_inotify_description(description, IN_MODIFY, IN_MODIFY, 0);
        Ok(())
    }

    // 处理 mmap file backing 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn mmap_file_backing(
        &self,
        fd: usize,
        shared: bool,
        writable: bool,
    ) -> Result<MmapFileBacking, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if !description.is_regular() {
            return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
        }
        if !description.readable() {
            return Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor));
        }
        if shared && writable {
            if !description.writable() {
                return Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor));
            }
            if !active_overlay().owns_identity(description.identity()) {
                return Err(VfsRuntimeError::Vfs(VfsError::ReadOnlyFilesystem));
            }
        }
        Ok(MmapFileBacking::new(description.identity()))
    }

    // 计算或更新 pin mapped file pages，保持页对齐、权限位和地址边界一致。
    fn pin_mapped_file_pages(&self, inode: u32, pages: usize) -> Result<(), VfsRuntimeError> {
        if active_overlay().owns_inode(inode) {
            active_overlay_mut()
                .pin_mapped_inode_pages(inode, pages)
                .map_err(VfsRuntimeError::Vfs)?;
        }
        Ok(())
    }

    // 计算或更新 unpin mapped file pages，保持页对齐、权限位和地址边界一致。
    fn unpin_mapped_file_pages(&self, inode: u32, pages: usize) {
        if active_overlay().owns_inode(inode) {
            active_overlay_mut().unpin_mapped_inode_pages(inode, pages);
        }
    }

    // 读取 mapped file，并在结果进入系统调用 VFS 后端前完成边界和格式检查。
    fn read_mapped_file(
        &self,
        inode: u32,
        file_byte_len: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        let options = OpenOptions::from_linux_flags(0)
            .map_err(|_| VfsRuntimeError::Vfs(VfsError::UnsupportedPath))?;
        let description = if active_overlay().owns_inode(inode) {
            active_overlay_mut()
                .open_inode(inode, VfsNodeKind::RegularFile, options)
                .map_err(VfsRuntimeError::Vfs)?
        } else {
            OpenFileDescription::with_options(
                FileIdentity::new(
                    inode,
                    file_byte_len,
                    false,
                    0o100444,
                    1,
                    0,
                    VfsNodeKind::RegularFile,
                ),
                options,
            )
        };
        self.read_regular_description_at(description, offset, out)
    }

    // 写入 mapped file，同时集中处理短写、地址错误或输出失败。
    fn write_mapped_file(
        &self,
        inode: u32,
        offset: u64,
        bytes: &[u8],
    ) -> Result<usize, VfsRuntimeError> {
        let options = OpenOptions::from_linux_flags(COPY_UP_READ_WRITE_FLAGS)
            .map_err(|_| VfsRuntimeError::Vfs(VfsError::UnsupportedPath))?;
        let description = active_overlay_mut()
            .open_inode(inode, VfsNodeKind::RegularFile, options)
            .map_err(VfsRuntimeError::Vfs)?;
        let written = active_overlay_mut()
            .write_at(description, offset, bytes)
            .map_err(VfsRuntimeError::Vfs)?;
        if written != 0 {
            active_file_page_cache_mut().update_after_write(
                FilePageCacheKey::overlay(inode),
                offset,
                &bytes[..written],
            );
            notify_inotify_description(description, IN_MODIFY, IN_MODIFY, 0);
        }
        Ok(written)
    }

    // 处理 truncate fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn truncate_fd(&self, fd: usize, byte_len: u64) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if !description.is_regular() || !description.writable() {
            return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
        }
        if !active_overlay().owns_identity(description.identity()) {
            return Err(VfsRuntimeError::Vfs(VfsError::UnsupportedRootfs));
        }
        active_overlay_mut()
            .truncate_file(description, byte_len)
            .map_err(VfsRuntimeError::Vfs)?;
        active_file_page_cache_mut().invalidate_inode(description.identity().inode());
        notify_inotify_description(description, IN_MODIFY, IN_MODIFY, 0);
        Ok(())
    }

    // 返回 sync all 字段或派生状态，让调用方无需直接访问内部结构。
    fn sync_all(&self) -> Result<(), VfsRuntimeError> {
        active_overlay_mut().sync_all();
        active_file_page_cache_mut().sync_all();
        Ok(())
    }

    // 处理 sync fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn sync_fd(&self, fd: usize) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if !description.is_regular() && !description.is_directory() {
            return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
        }
        if active_overlay().owns_identity(description.identity()) {
            active_overlay_mut()
                .sync_file(description)
                .map_err(VfsRuntimeError::Vfs)?;
        }
        active_file_page_cache_mut().sync_inode(description.identity().inode());
        Ok(())
    }

    // 处理 fd pipe id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_pipe_id(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        Ok(description.pipe_id())
    }

    // 处理 fd eventfd id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_eventfd_id(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        Ok(description.eventfd_id())
    }

    // 处理 fd timerfd id 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    fn fd_timerfd_id(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        Ok(description.timerfd_id())
    }

    // 处理 fd epoll id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_epoll_id(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        Ok(description.epoll_id())
    }

    // 维护 fd signalfd id 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    fn fd_signalfd_id(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        Ok(description.signalfd_id())
    }

    // 处理 fd inotify id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_inotify_id(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        Ok(description.inotify_id())
    }

    // 处理 fd message queue id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_message_queue_id(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        Ok(description.message_queue_id())
    }

    // 处理 fd socket id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_socket_id(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        Ok(description.socket_id())
    }

    // 处理 fd pidfd pid 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_pidfd_pid(&self, fd: usize) -> Result<Option<Pid>, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        Ok(description.pidfd_pid().map(Pid::new))
    }

    // 处理 fd process id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_process_id(&self, fd: usize) -> Result<Option<Pid>, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if let Some(pid) = description.pidfd_pid() {
            return Ok(Some(Pid::new(pid)));
        }
        if !description.is_directory() {
            return Ok(None);
        }
        let Some(path) = description.path() else {
            return Ok(None);
        };
        if path.bytes() == b"/proc/self" {
            return Ok(Some(single_pid()));
        }
        Ok(parse_proc_pid_with_suffix(path.bytes(), b""))
    }

    // 处理 kcmp file 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn kcmp_file(
        &self,
        pid1: Pid,
        pid2: Pid,
        fd1: usize,
        fd2: usize,
    ) -> Result<i32, VfsRuntimeError> {
        let table1 = proc_fd_table_for_pid(pid1)?;
        let table2 = proc_fd_table_for_pid(pid2)?;
        let ofd1 = table1
            .open_file_index(active_open_file_table(), fd1)
            .map_err(VfsRuntimeError::Fd)?;
        let ofd2 = table2
            .open_file_index(active_open_file_table(), fd2)
            .map_err(VfsRuntimeError::Fd)?;
        Ok(kcmp_compare_runtime_ids(ofd1, ofd2))
    }

    // 处理 kcmp files 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn kcmp_files(&self, pid1: Pid, pid2: Pid) -> Result<i32, VfsRuntimeError> {
        Ok(kcmp_compare_runtime_ids(
            kcmp_fd_group(pid1)?,
            kcmp_fd_group(pid2)?,
        ))
    }

    // 处理 fd timerfd wake micros 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    fn fd_timerfd_wake_micros(
        &self,
        fd: usize,
        now_micros: usize,
    ) -> Result<Option<usize>, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_timerfd_table()
            .next_deadline(description, now_micros)
            .map_err(VfsRuntimeError::Fd)
    }

    // 处理 fd pipe write capacity 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_pipe_write_capacity(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if !description.is_pipe() {
            return Ok(None);
        }
        active_pipe_table()
            .write_capacity(description)
            .map(Some)
            .map_err(VfsRuntimeError::Fd)
    }

    // 处理 ioctl fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn ioctl_fd(&self, fd: usize, request: usize) -> Result<VfsIoctl, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if let Some(result) = stdio_terminal_ioctl(description, request) {
            return result.map_err(VfsRuntimeError::Vfs);
        }
        if let Some(result) = builtin_ioctl(description, request) {
            return result.map_err(VfsRuntimeError::Vfs);
        }
        if description.socket_id().is_some() {
            return match request {
                FIONREAD_REQUEST => {
                    let available = active_socket_table()
                        .bytes_available(description)
                        .map_err(VfsRuntimeError::Fd)?;
                    Ok(VfsIoctl::SocketBytesAvailable(available))
                }
                TIOCOUTQ_REQUEST | SIOCOUTQNSD_REQUEST => Ok(VfsIoctl::SocketBytesPending(0)),
                SIOCGIFNAME_REQUEST => Ok(VfsIoctl::SocketLoopbackInterfaceName),
                SIOCGIFCONF_REQUEST => Ok(VfsIoctl::SocketLoopbackInterfaceConfig),
                SIOCGIFFLAGS_REQUEST => Ok(VfsIoctl::SocketLoopbackInterfaceFlags),
                SIOCGIFADDR_REQUEST => Ok(VfsIoctl::SocketLoopbackInterfaceAddress),
                SIOCGIFDSTADDR_REQUEST => Ok(VfsIoctl::SocketLoopbackInterfaceDestination),
                SIOCGIFBRDADDR_REQUEST => Ok(VfsIoctl::SocketLoopbackInterfaceBroadcast),
                SIOCGIFNETMASK_REQUEST => Ok(VfsIoctl::SocketLoopbackInterfaceNetmask),
                SIOCGIFMTU_REQUEST => Ok(VfsIoctl::SocketLoopbackInterfaceMtu),
                SIOCGIFHWADDR_REQUEST => Ok(VfsIoctl::SocketLoopbackInterfaceHardwareAddress),
                SIOCGIFINDEX_REQUEST => Ok(VfsIoctl::SocketLoopbackInterfaceIndex),
                SIOCGIFPFLAGS_REQUEST => Ok(VfsIoctl::SocketLoopbackInterfacePrivateFlags),
                SIOCGIFTXQLEN_REQUEST => Ok(VfsIoctl::SocketLoopbackInterfaceTransmitQueueLength),
                SIOCGIFMAP_REQUEST => Ok(VfsIoctl::SocketLoopbackInterfaceMap),
                _ => Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath)),
            };
        }
        Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath))
    }

    // 处理 fd readable 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_readable(&self, fd: usize) -> Result<bool, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if !description.readable() {
            return Ok(false);
        }
        if description.is_pipe() {
            return active_pipe_table_mut()
                .readable(description)
                .map_err(VfsRuntimeError::Fd);
        }
        if description.is_eventfd() {
            return active_eventfd_table()
                .readable(description)
                .map_err(VfsRuntimeError::Fd);
        }
        if description.is_timerfd() {
            return active_timerfd_table()
                .readable(description, crate::core::time::current_monotonic_micros())
                .map_err(VfsRuntimeError::Fd);
        }
        if description.is_epoll() {
            return Ok(false);
        }
        if description.is_signalfd() {
            return active_signalfd_table()
                .readable(description, single_signal_pending_mask())
                .map_err(VfsRuntimeError::Fd);
        }
        if description.is_inotify() {
            return active_inotify_table()
                .readable(description)
                .map_err(VfsRuntimeError::Fd);
        }
        if description.is_message_queue() {
            return active_message_queue_table()
                .readable(description)
                .map_err(VfsRuntimeError::Fd);
        }
        if description.is_socket() {
            return active_socket_table()
                .readable(description)
                .map_err(VfsRuntimeError::Fd);
        }
        if let Some(pid) = description.pidfd_pid() {
            return Ok(
                single_proc_snapshot(Pid::new(pid)).is_some_and(|snapshot| snapshot.exited())
            );
        }
        Ok(true)
    }

    // 处理 fd writable 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_writable(&self, fd: usize) -> Result<bool, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if !description.writable() {
            return Ok(false);
        }
        if description.is_pipe() {
            return active_pipe_table_mut()
                .writable(description)
                .map_err(VfsRuntimeError::Fd);
        }
        if description.is_eventfd() {
            return active_eventfd_table()
                .writable(description)
                .map_err(VfsRuntimeError::Fd);
        }
        if description.is_timerfd() {
            return Ok(false);
        }
        if description.is_epoll() {
            return Ok(false);
        }
        if description.is_signalfd() {
            return Ok(false);
        }
        if description.is_inotify() {
            return Ok(false);
        }
        if description.is_message_queue() {
            return active_message_queue_table()
                .writable(description)
                .map_err(VfsRuntimeError::Fd);
        }
        if description.is_socket() {
            return active_socket_table()
                .writable(description)
                .map_err(VfsRuntimeError::Fd);
        }
        if description.is_pidfd() {
            return Ok(false);
        }
        Ok(true)
    }

    // 处理 fd read hangup 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_read_hangup(&self, fd: usize) -> Result<bool, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if description.is_pipe() {
            return active_pipe_table()
                .read_hangup(description)
                .map_err(VfsRuntimeError::Fd);
        }
        if description.is_socket() {
            return active_socket_table()
                .read_hangup(description)
                .map_err(VfsRuntimeError::Fd);
        }
        Ok(false)
    }

    // 把 fd write error 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
    fn fd_write_error(&self, fd: usize) -> Result<bool, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if description.is_pipe() {
            return active_pipe_table()
                .write_error(description)
                .map_err(VfsRuntimeError::Fd);
        }
        if description.is_socket() {
            return active_socket_table()
                .write_error(description)
                .map_err(VfsRuntimeError::Fd);
        }
        Ok(false)
    }

    // 处理 lseek fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn lseek_fd(&self, fd: usize, offset: i64, whence: usize) -> Result<u64, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if description.is_signalfd() || description.is_inotify() || description.is_pidfd() {
            return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
        }
        if description.is_pipe()
            || description.is_eventfd()
            || description.is_timerfd()
            || description.is_epoll()
            || description.is_inotify()
            || description.is_message_queue()
            || description.is_pidfd()
            || description.is_socket()
        {
            return Err(VfsRuntimeError::Fd(FdError::IllegalSeek));
        }
        let byte_len =
            if description.is_regular() && active_overlay().owns_identity(description.identity()) {
                active_overlay()
                    .file_len(description)
                    .map_err(VfsRuntimeError::Vfs)?
            } else if let Some(cmdline) = proc_cmdline_for_open_file(description) {
                cmdline.len() as u64
            } else {
                description.identity().byte_len()
            };
        let next = seek_offset(description.offset(), byte_len, offset, whence)
            .map_err(VfsRuntimeError::Fd)?;
        active_fd_table_mut()
            .set_offset(active_open_file_table_mut(), fd, next)
            .map_err(VfsRuntimeError::Fd)?;
        Ok(next)
    }

    // 处理 dir entry at fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn dir_entry_at_fd(&self, fd: usize) -> Result<Option<VfsDirEntry>, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        if !description.is_directory() {
            return Err(VfsRuntimeError::Fd(FdError::NotDirectory));
        }
        if builtin_is_proc_fd_dir(description) {
            return proc_fd_dir_entry_at(description);
        }
        if builtin_is_proc_fdinfo_dir(description) {
            return proc_fdinfo_dir_entry_at(description);
        }
        if let Some(result) = builtin_dir_entry_at(description, description.offset()) {
            let entry = result.map_err(VfsRuntimeError::Vfs)?;
            if entry.is_some() || !builtin_directory_uses_overlay_entries(description) {
                return Ok(entry);
            }
            return overlay_dir_entry_after_underlay(description);
        }
        if active_overlay().owns_identity(description.identity()) {
            return active_overlay()
                .dir_entry_at(description, description.offset())
                .map_err(VfsRuntimeError::Vfs);
        }
        match active_rootfs_mut()?
            .dir_entry_at(description, description.offset())
            .map_err(VfsRuntimeError::Vfs)?
        {
            Some(entry) => Ok(Some(entry)),
            None => overlay_dir_entry_after_underlay(description),
        }
    }

    // 处理 set fd offset 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_fd_offset(&self, fd: usize, offset: u64) -> Result<(), FdError> {
        active_fd_table_mut().set_offset(active_open_file_table_mut(), fd, offset)
    }

    // 处理 set fd close on exec 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_fd_close_on_exec(&self, fd: usize, close_on_exec: bool) -> Result<(), FdError> {
        active_fd_table_mut().set_close_on_exec(fd, close_on_exec)
    }

    // 处理 fd close on exec 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_close_on_exec(&self, fd: usize) -> Result<bool, FdError> {
        active_fd_table_mut().close_on_exec(fd)
    }

    // 处理 fd status flags 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_status_flags(&self, fd: usize) -> Result<usize, FdError> {
        active_fd_table_mut().status_flags(active_open_file_table(), fd)
    }

    // 处理 set fd status flags 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_fd_status_flags(&self, fd: usize, flags: usize) -> Result<(), FdError> {
        active_fd_table_mut().set_status_flags(active_open_file_table_mut(), fd, flags)
    }

    // 处理 fd get seals 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_get_seals(&self, fd: usize) -> Result<u32, VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_overlay()
            .seals_for_file(description)
            .map_err(VfsRuntimeError::Vfs)
    }

    // 处理 fd add seals 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_add_seals(&self, fd: usize, seals: u32) -> Result<(), VfsRuntimeError> {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(VfsRuntimeError::Fd)?;
        active_overlay_mut()
            .add_seals(description, seals)
            .map_err(VfsRuntimeError::Vfs)
    }

    // 处理 flock fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn flock_fd(
        &self,
        fd: usize,
        operation: FlockOperation,
        nonblocking: bool,
    ) -> Result<(), FdError> {
        let key = active_fd_table().flock_wait_key(active_open_file_table(), fd)?;
        active_fd_table_mut().flock(active_open_file_table_mut(), fd, operation, nonblocking)?;
        let _ = scheduler::wake_flock_waiters(key.inode(), key.kind());
        Ok(())
    }

    // 处理 flock wait key fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn flock_wait_key_fd(&self, fd: usize) -> Result<FileFlockWaitKey, FdError> {
        active_fd_table().flock_wait_key(active_open_file_table(), fd)
    }

    // 处理 get record lock fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn get_record_lock_fd(
        &self,
        fd: usize,
        request: FileRecordLockRequest,
        owner_pid: usize,
    ) -> Result<Option<FileRecordLock>, FdError> {
        active_fd_table_mut().get_record_lock(active_open_file_table(), fd, request, owner_pid)
    }

    // 处理 set record lock fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_record_lock_fd(
        &self,
        fd: usize,
        request: FileRecordLockRequest,
        owner_pid: usize,
        _wait: bool,
    ) -> Result<(), FdError> {
        let key = active_fd_table().record_lock_wait_key(
            active_open_file_table(),
            fd,
            request,
            owner_pid,
        )?;
        active_fd_table_mut().set_record_lock(
            active_open_file_table_mut(),
            fd,
            request,
            owner_pid,
        )?;
        let _ = scheduler::wake_record_lock_waiters(key.inode(), key.kind());
        Ok(())
    }

    // 处理 record lock wait key fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn record_lock_wait_key_fd(
        &self,
        fd: usize,
        request: FileRecordLockRequest,
        owner_pid: usize,
    ) -> Result<FileRecordLockWaitKey, FdError> {
        active_fd_table().record_lock_wait_key(active_open_file_table(), fd, request, owner_pid)
    }

    // 处理 duplicate fd min 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn duplicate_fd_min(
        &self,
        old_fd: usize,
        min_fd: usize,
        close_on_exec: bool,
    ) -> Result<usize, FdError> {
        active_fd_table_mut().duplicate_min(
            active_open_file_table_mut(),
            old_fd,
            min_fd,
            close_on_exec,
        )
    }

    // 处理 duplicate fd to 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn duplicate_fd_to(
        &self,
        old_fd: usize,
        new_fd: usize,
        close_on_exec: bool,
    ) -> Result<usize, FdError> {
        let (record_lock_key, closed) = if old_fd == new_fd {
            (None, None)
        } else {
            let _ = active_fd_table().get(active_open_file_table(), old_fd)?;
            let record_lock_key = active_fd_table().release_record_locks_for_fd_if_present(
                active_open_file_table_mut(),
                new_fd,
                single_pid().value(),
            )?;
            let closed = active_fd_table_mut()
                .last_description_on_close_if_present(active_open_file_table(), new_fd)?;
            (record_lock_key, closed)
        };
        let duplicated = active_fd_table_mut().duplicate_to(
            active_open_file_table_mut(),
            old_fd,
            new_fd,
            close_on_exec,
        )?;
        if let Some(description) = closed {
            close_final_runtime_description(description);
        }
        wake_record_lock_key(record_lock_key);
        Ok(duplicated)
    }

    // 处理 duplicate process fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn duplicate_process_fd(
        &self,
        current_pid: Pid,
        target_pid: Pid,
        target_fd: usize,
        close_on_exec: bool,
    ) -> Result<usize, VfsRuntimeError> {
        if target_pid == current_pid {
            return active_fd_table_mut()
                .duplicate_min(active_open_file_table_mut(), target_fd, 0, close_on_exec)
                .map_err(VfsRuntimeError::Fd);
        }
        let target_table = proc_fd_table_for_pid(target_pid)?;
        active_fd_table_mut()
            .duplicate_from_table_min(
                &target_table,
                active_open_file_table_mut(),
                target_fd,
                0,
                close_on_exec,
            )
            .map_err(VfsRuntimeError::Fd)
    }
}

// 处理 kcmp fd group 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn kcmp_fd_group(pid: Pid) -> Result<usize, VfsRuntimeError> {
    if single_proc_snapshot(pid).is_none() {
        return Err(VfsRuntimeError::Vfs(VfsError::PathNotFound));
    }
    if pid == single_pid() {
        return Ok(task_runtime_fd_group(pid).unwrap_or(pid.value()));
    }
    task_runtime_fd_group(pid).ok_or(VfsRuntimeError::Vfs(VfsError::PathNotFound))
}

// kcmp_compare_runtime_ids 是 系统调用 VFS 后端 的辅助函数，负责 kcmp compare runtime ids 相关的状态更新或结果计算。
const fn kcmp_compare_runtime_ids(left: usize, right: usize) -> i32 {
    if left == right {
        0
    } else if left < right {
        1
    } else {
        2
    }
}

// 处理 xattr path identity 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn xattr_path_identity(
    dirfd: isize,
    path: &[u8],
    follow_final_symlink: bool,
) -> Result<FileIdentity, VfsRuntimeError> {
    let final_symlink = if follow_final_symlink {
        RuntimeFinalSymlink::Follow
    } else {
        RuntimeFinalSymlink::Keep
    };
    let resolved = resolve_runtime_path_from_active_cwd(dirfd, path, final_symlink)?;
    let stat = stat_runtime_path_no_follow(resolved.as_path().map_err(VfsRuntimeError::Vfs)?)?;
    let identity = stat.identity();
    if !matches!(
        identity.kind(),
        VfsNodeKind::RegularFile | VfsNodeKind::Directory | VfsNodeKind::Symlink
    ) {
        return Err(VfsRuntimeError::Vfs(VfsError::OperationNotPermitted));
    }
    if !active_overlay().owns_identity(identity) {
        return Err(VfsRuntimeError::Vfs(VfsError::UnsupportedRootfs));
    }
    Ok(identity)
}

// 处理 xattr fd identity 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn xattr_fd_identity(fd: usize) -> Result<FileIdentity, VfsRuntimeError> {
    let description = active_fd_table_mut()
        .get(active_open_file_table(), fd)
        .map_err(VfsRuntimeError::Fd)?;
    let identity = description.identity();
    if !matches!(
        identity.kind(),
        VfsNodeKind::RegularFile | VfsNodeKind::Directory | VfsNodeKind::Symlink
    ) {
        return Err(VfsRuntimeError::Vfs(VfsError::OperationNotPermitted));
    }
    if !active_overlay().owns_identity(identity) {
        return Err(VfsRuntimeError::Vfs(VfsError::UnsupportedRootfs));
    }
    Ok(identity)
}

// 在用户空间和内核缓冲之间复制 up rootfs regular，所有访问都经过地址边界校验。
fn copy_up_rootfs_regular(
    path: VfsPath<'_>,
    options: OpenOptions,
) -> Result<OpenFileDescription, VfsRuntimeError> {
    copy_up_rootfs_regular_with_limit(path, options, None)
}

// 在用户空间和内核缓冲之间复制 up rootfs regular for truncate，所有访问都经过地址边界校验。
fn copy_up_rootfs_regular_for_truncate(
    path: VfsPath<'_>,
    byte_len: u64,
) -> Result<(), VfsRuntimeError> {
    let options = OpenOptions::from_linux_flags(COPY_UP_READ_WRITE_FLAGS)
        .map_err(|_| VfsRuntimeError::Vfs(VfsError::UnsupportedPath))?;
    let description = copy_up_rootfs_regular_with_limit(path, options, Some(byte_len))?;
    match active_overlay_mut().truncate_file(description, byte_len) {
        Ok(()) => Ok(()),
        Err(error) => {
            rollback_overlay_copy_up(path);
            Err(VfsRuntimeError::Vfs(error))
        }
    }
}

// 在用户空间和内核缓冲之间复制 up rootfs regular for metadata，所有访问都经过地址边界校验。
fn copy_up_rootfs_regular_for_metadata(path: VfsPath<'_>) -> Result<(), VfsRuntimeError> {
    let options = OpenOptions::from_linux_flags(COPY_UP_READ_WRITE_FLAGS)
        .map_err(|_| VfsRuntimeError::Vfs(VfsError::UnsupportedPath))?;
    copy_up_rootfs_regular_with_limit(path, options, None).map(|_| ())
}

// 在用户空间和内核缓冲之间复制 up fd metadata description，所有访问都经过地址边界校验。
fn copy_up_fd_metadata_description(
    fd: usize,
    description: OpenFileDescription,
) -> Result<OpenFileDescription, VfsRuntimeError> {
    if !description.is_regular() {
        return Err(VfsRuntimeError::Vfs(VfsError::ReadOnlyFilesystem));
    }
    let path = description
        .path()
        .ok_or(VfsRuntimeError::Vfs(VfsError::ReadOnlyFilesystem))?;
    let path = path.as_path().map_err(VfsRuntimeError::Vfs)?;
    match active_overlay().stat(path).map_err(VfsRuntimeError::Vfs) {
        Ok(None) => {}
        Ok(Some(_)) | Err(VfsRuntimeError::Vfs(VfsError::PathNotFound)) => {
            return Err(VfsRuntimeError::Vfs(VfsError::ReadOnlyFilesystem));
        }
        Err(error) => return Err(error),
    }
    let lower_stat = active_rootfs_mut()?
        .stat_no_follow(path)
        .map_err(VfsRuntimeError::Vfs)?;
    if !lower_stat.kind().is_regular()
        || lower_stat.inode() != description.identity().inode()
        || lower_stat.kind() != description.identity().kind()
    {
        return Err(VfsRuntimeError::Vfs(VfsError::ReadOnlyFilesystem));
    }

    let options = OpenOptions::from_linux_flags(COPY_UP_READ_WRITE_FLAGS)
        .map_err(|_| VfsRuntimeError::Vfs(VfsError::UnsupportedPath))?;
    let replacement = copy_up_rootfs_regular_with_limit(path, options, None)?;
    let open_description = active_fd_table_mut()
        .get_mut(active_open_file_table_mut(), fd)
        .map_err(VfsRuntimeError::Fd)?;
    open_description.replace_vfs_backing(replacement);
    Ok(*open_description)
}

// 在用户空间和内核缓冲之间复制 up rootfs regular with limit，所有访问都经过地址边界校验。
fn copy_up_rootfs_regular_with_limit(
    path: VfsPath<'_>,
    options: OpenOptions,
    copy_limit: Option<u64>,
) -> Result<OpenFileDescription, VfsRuntimeError> {
    let lower_stat = active_rootfs_mut()?
        .stat_no_follow(path)
        .map_err(VfsRuntimeError::Vfs)?;
    if !lower_stat.kind().is_regular() || options.directory_required() {
        return Err(VfsRuntimeError::Vfs(VfsError::ReadOnlyFilesystem));
    }
    let description = active_overlay_mut()
        .create_regular_copy_up(
            path,
            options,
            lower_stat.mode(),
            lower_stat.uid(),
            lower_stat.gid(),
        )
        .map_err(VfsRuntimeError::Vfs)?;
    if options.truncate() && options.writable() {
        return Ok(description);
    }

    let lower = active_rootfs_mut()?.open(path).map_err(|error| {
        rollback_overlay_copy_up(path);
        VfsRuntimeError::Vfs(error)
    })?;
    let mut offset = 0u64;
    let mut buffer = [0u8; ROOTFS_COPY_UP_CHUNK];
    loop {
        let chunk_capacity = match copy_limit {
            Some(limit) if offset >= limit => break,
            Some(limit) => {
                let remaining = (limit - offset) as usize;
                core::cmp::min(remaining, ROOTFS_COPY_UP_CHUNK)
            }
            None => ROOTFS_COPY_UP_CHUNK,
        };
        let read = active_rootfs_mut()?
            .read_at(&lower, offset, &mut buffer[..chunk_capacity])
            .map_err(|error| {
                rollback_overlay_copy_up(path);
                VfsRuntimeError::Vfs(error)
            })?
            .bytes();
        if read == 0 {
            break;
        }
        let written = active_overlay_mut()
            .write_at(description, offset, &buffer[..read])
            .map_err(|error| {
                rollback_overlay_copy_up(path);
                VfsRuntimeError::Vfs(error)
            })?;
        if written != read {
            rollback_overlay_copy_up(path);
            return Err(VfsRuntimeError::Vfs(VfsError::FileTooLarge));
        }
        offset = offset
            .checked_add(read as u64)
            .ok_or(VfsRuntimeError::Vfs(VfsError::FileTooLarge))?;
    }
    active_overlay_mut()
        .set_times_path(
            path,
            Some(lower_stat.access_time()),
            Some(lower_stat.modification_time()),
            lower_stat.change_time(),
        )
        .map_err(|error| {
            rollback_overlay_copy_up(path);
            VfsRuntimeError::Vfs(error)
        })?;
    Ok(description)
}

// rollback_overlay_copy_up 是 系统调用 VFS 后端 的辅助函数，负责 rollback overlay copy up 相关的状态更新或结果计算。
fn rollback_overlay_copy_up(path: VfsPath<'_>) {
    let _ = active_overlay_mut().unlink(path, false);
}

// open_final_symlink_mode 是 系统调用 VFS 后端 的辅助函数，负责 open final symlink mode 相关的状态更新或结果计算。
fn open_final_symlink_mode(options: OpenOptions) -> RuntimeFinalSymlink {
    if options.no_follow() {
        RuntimeFinalSymlink::Keep
    } else {
        RuntimeFinalSymlink::Follow
    }
}

// 处理 regular file cache key 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn regular_file_cache_key(description: OpenFileDescription) -> FilePageCacheKey {
    let inode = description.identity().inode();
    if active_overlay().owns_identity(description.identity()) {
        FilePageCacheKey::overlay(inode)
    } else {
        FilePageCacheKey::rootfs(inode)
    }
}

// 集中实现 ActiveSyscallVfs 的方法，确保字段不变量只在类型内部被维护。
impl ActiveSyscallVfs {
    // 读取 description at，并在结果进入系统调用 VFS 后端前完成边界和格式检查。
    fn read_description_at(
        &self,
        description: OpenFileDescription,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        if !description.readable() {
            return Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor));
        }
        if is_user_input_open_file(description) {
            return Ok(0);
        }
        if let Some(result) = proc_pid_generated_read_at(description, offset, out) {
            return result.map_err(VfsRuntimeError::Vfs);
        }
        if let Some(cmdline) = proc_cmdline_for_open_file(description) {
            return Ok(read_runtime_bytes(cmdline.bytes(), offset, out));
        }
        if let Some(result) = proc_fdinfo_read_at(description, offset, out) {
            return result;
        }
        if let Some(result) = builtin_read_at(description, active_mounts(), offset, out) {
            return result.map_err(VfsRuntimeError::Vfs);
        }
        if description.is_regular() {
            return self.read_regular_description_at(description, offset, out);
        }
        if active_overlay().owns_identity(description.identity()) {
            return active_overlay_mut()
                .read_at(description, offset, out)
                .map_err(VfsRuntimeError::Vfs);
        }
        if description.is_pipe() {
            let read = active_pipe_table_mut()
                .read(description, out)
                .map_err(VfsRuntimeError::Fd)?;
            if read != 0 {
                if let Some(pipe_id) = description.pipe_id() {
                    let _ = scheduler::wake_pipe_writable_waiters(pipe_id);
                }
            }
            return Ok(read);
        }
        if description.is_eventfd() {
            let read = active_eventfd_table_mut()
                .read(description, out)
                .map_err(VfsRuntimeError::Fd)?;
            if matches!(active_eventfd_table().writable(description), Ok(true)) {
                if let Some(eventfd_id) = description.eventfd_id() {
                    let _ = scheduler::wake_eventfd_writable_waiters(eventfd_id);
                }
            }
            return Ok(read);
        }
        if description.is_timerfd() {
            return active_timerfd_table_mut()
                .read(
                    description,
                    crate::core::time::current_monotonic_micros(),
                    out,
                )
                .map_err(VfsRuntimeError::Fd);
        }
        if description.is_epoll() {
            return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
        }
        if description.is_signalfd() {
            if out.len() < SIGNALFD_SIGINFO_SIZE {
                return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
            }
            let mask = active_signalfd_table()
                .mask(description)
                .map_err(VfsRuntimeError::Fd)?;
            let info = single_take_pending_signal_info(mask)
                .ok_or(VfsRuntimeError::Fd(FdError::WouldBlock))?;
            let signal = info.signal_number();
            let record = if info.has_payload() {
                SignalFdRecord::queued(
                    signal,
                    info.code(),
                    info.pid(),
                    info.uid(),
                    info.value(),
                    info.status(),
                )
            } else if signal == SIGCHLD {
                if let Some(exit) = single_peek_exited_child(ChildWaitSelector::any()) {
                    let killed = exit.code().signaled();
                    let status = if killed {
                        exit.code().wait_status()
                    } else {
                        exit.code().value() & 0xff
                    };
                    SignalFdRecord::child(signal, exit.pid().value(), 0, status, killed)
                } else {
                    SignalFdRecord::signal(signal)
                }
            } else {
                SignalFdRecord::signal(signal)
            };
            return active_signalfd_table()
                .write_record(description, record, out)
                .map_err(VfsRuntimeError::Fd);
        }
        if description.is_inotify() {
            return active_inotify_table_mut()
                .read(description, out)
                .map_err(VfsRuntimeError::Fd);
        }
        if description.is_message_queue() {
            return Err(VfsRuntimeError::Fd(FdError::InvalidOffset));
        }
        if description.is_socket() {
            let peer_socket = active_socket_table()
                .peer_socket_id(description)
                .map_err(VfsRuntimeError::Fd)?;
            let result = active_socket_table_mut()
                .recv_from_with_mode(description, out, SocketReceiveMode::Consume)
                .map_err(VfsRuntimeError::Fd)?;
            if result.consumed() != 0 {
                if let Some(socket_id) = peer_socket {
                    wake_socket_writable(socket_id);
                }
            }
            return Ok(result.copied());
        }
        Err(VfsRuntimeError::Fd(FdError::NotRegularFile))
    }

    // 读取 regular description at，并在结果进入系统调用 VFS 后端前完成边界和格式检查。
    fn read_regular_description_at(
        &self,
        description: OpenFileDescription,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        let key = regular_file_cache_key(description);
        let mut total = 0usize;
        while total < out.len() {
            let current_offset = offset
                .checked_add(total as u64)
                .ok_or(VfsRuntimeError::Fd(FdError::InvalidOffset))?;
            let page_index = current_offset / FILE_PAGE_CACHE_PAGE_BYTES as u64;
            let page_offset = (current_offset % FILE_PAGE_CACHE_PAGE_BYTES as u64) as usize;
            let requested =
                core::cmp::min(FILE_PAGE_CACHE_PAGE_BYTES - page_offset, out.len() - total);
            let target = &mut out[total..total + requested];
            let read = if let Some(read) =
                active_file_page_cache().read(key, page_index, page_offset, target)
            {
                read
            } else {
                self.fill_regular_page_cache_miss(
                    description,
                    key,
                    page_index,
                    page_offset,
                    target,
                )?
            };
            total += read;
            if read < requested {
                break;
            }
        }
        Ok(total)
    }

    // 计算或更新 fill regular page cache miss，保持页对齐、权限位和地址边界一致。
    fn fill_regular_page_cache_miss(
        &self,
        description: OpenFileDescription,
        key: FilePageCacheKey,
        page_index: u64,
        page_offset: usize,
        out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        let offset = page_index
            .checked_mul(FILE_PAGE_CACHE_PAGE_BYTES as u64)
            .ok_or(VfsRuntimeError::Fd(FdError::InvalidOffset))?;
        let mut page = [0; FILE_PAGE_CACHE_PAGE_BYTES];
        let valid_len = if active_overlay().owns_identity(description.identity()) {
            active_overlay_mut()
                .read_at(description, offset, &mut page)
                .map_err(VfsRuntimeError::Vfs)?
        } else {
            active_rootfs_mut()?
                .read_at(&description, offset, &mut page)
                .map(|read| read.bytes())
                .map_err(VfsRuntimeError::Vfs)?
        };
        active_file_page_cache_mut().insert(key, page_index, &page, valid_len);
        let copy_len = core::cmp::min(valid_len.saturating_sub(page_offset), out.len());
        out[..copy_len].copy_from_slice(&page[page_offset..page_offset + copy_len]);
        Ok(copy_len)
    }
}
