use super::*;

// PROC_FDINFO_TEXT_BYTES 是系统调用运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_FDINFO_TEXT_BYTES: usize = 128;

// 处理 open proc cmdline path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn open_proc_cmdline_path(
    path: VfsPath<'_>,
    options: OpenOptions,
) -> Result<Option<usize>, VfsRuntimeError> {
    let Some(cmdline) = proc_cmdline_for_path(path.bytes()) else {
        return Ok(None);
    };
    let Some(description) = proc_cmdline_open_description(path.bytes(), cmdline.len(), options)
    else {
        return Ok(None);
    };
    let fd = active_fd_table_mut()
        .insert(
            active_open_file_table_mut(),
            description.map_err(VfsRuntimeError::Vfs)?,
            options.close_on_exec(),
        )
        .map_err(VfsRuntimeError::Fd)?;
    Ok(Some(fd))
}

// 处理 open proc fdinfo path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn open_proc_fdinfo_path(
    path: VfsPath<'_>,
    options: OpenOptions,
) -> Result<Option<usize>, VfsRuntimeError> {
    let Some((target_fd, target)) = proc_fdinfo_description_for_path(path.bytes())? else {
        return Ok(None);
    };
    let byte_len = proc_fdinfo_len(target_fd, target);
    let description = proc_fdinfo_open_description(target_fd, byte_len, options, path.bytes())
        .map_err(VfsRuntimeError::Vfs)?;
    let fd = active_fd_table_mut()
        .insert(
            active_open_file_table_mut(),
            description,
            options.close_on_exec(),
        )
        .map_err(VfsRuntimeError::Fd)?;
    Ok(Some(fd))
}

// 处理 open proc maps path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn open_proc_maps_path(
    path: VfsPath<'_>,
    options: OpenOptions,
) -> Result<Option<usize>, VfsRuntimeError> {
    let Some(description) = proc_maps_open_description(path.bytes(), options) else {
        return Ok(None);
    };
    let fd = active_fd_table_mut()
        .insert(
            active_open_file_table_mut(),
            description.map_err(VfsRuntimeError::Vfs)?,
            options.close_on_exec(),
        )
        .map_err(VfsRuntimeError::Fd)?;
    Ok(Some(fd))
}

// 处理 proc cmdline for open file 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn proc_cmdline_for_open_file(file: OpenFileDescription) -> Option<ActiveCmdline> {
    let path = file.path()?;
    proc_cmdline_for_path(path.bytes())
}

// 处理 proc cmdline for path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn proc_cmdline_for_path(path: &[u8]) -> Option<ActiveCmdline> {
    if path == b"/proc/self/cmdline" {
        return Some(active_cmdline());
    }
    let pid = parse_proc_pid_with_suffix(path, b"/cmdline")?;
    if pid == single_pid() {
        return Some(active_cmdline());
    }
    task_runtime_snapshot(pid)
        .ok()
        .map(|snapshot| snapshot.cmdline)
}

// 处理 proc exe path for path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn proc_exe_path_for_path(path: &[u8]) -> Option<VfsPathBuffer> {
    if path == b"/proc/self/exe" {
        return Some(active_exec_path());
    }
    let pid = parse_proc_pid_with_suffix(path, b"/exe")?;
    if pid == single_pid() {
        return Some(active_exec_path());
    }
    task_runtime_snapshot(pid)
        .ok()
        .map(|snapshot| snapshot.exec_path)
}

// 解析 proc pid with suffix 的原始字节或标志位，生成后续代码可直接使用的语义字段。
pub(super) fn parse_proc_pid_with_suffix(path: &[u8], suffix: &[u8]) -> Option<Pid> {
    let prefix = b"/proc/";
    if !path.starts_with(prefix) {
        return None;
    }

    let mut index = prefix.len();
    if index >= path.len() || !path[index].is_ascii_digit() {
        return None;
    }
    let mut value = 0usize;
    while index < path.len() && path[index].is_ascii_digit() {
        value = value
            .checked_mul(10)?
            .checked_add((path[index] - b'0') as usize)?;
        index += 1;
    }
    if value == 0 || &path[index..] != suffix {
        return None;
    }
    Some(Pid::new(value))
}

// 解析 proc pid fd link 的原始字节或标志位，生成后续代码可直接使用的语义字段。
pub(super) fn parse_proc_pid_fd_link(path: &[u8]) -> Option<(Pid, usize)> {
    let prefix = b"/proc/";
    let middle = b"/fd/";
    if !path.starts_with(prefix) {
        return None;
    }

    let mut index = prefix.len();
    if index >= path.len() || !path[index].is_ascii_digit() {
        return None;
    }
    let mut pid_value = 0usize;
    while index < path.len() && path[index].is_ascii_digit() {
        pid_value = pid_value
            .checked_mul(10)?
            .checked_add((path[index] - b'0') as usize)?;
        index += 1;
    }
    if pid_value == 0 || path.get(index..index + middle.len()) != Some(middle) {
        return None;
    }

    index += middle.len();
    if index >= path.len() || !path[index].is_ascii_digit() {
        return None;
    }
    let mut fd = 0usize;
    while index < path.len() {
        if !path[index].is_ascii_digit() {
            return None;
        }
        fd = fd
            .checked_mul(10)?
            .checked_add((path[index] - b'0') as usize)?;
        index += 1;
    }

    Some((Pid::new(pid_value), fd))
}

// 解析 proc pid fdinfo 的原始字节或标志位，生成后续代码可直接使用的语义字段。
fn parse_proc_pid_fdinfo(path: &[u8]) -> Option<(Pid, usize)> {
    let prefix = b"/proc/";
    let middle = b"/fdinfo/";
    if !path.starts_with(prefix) {
        return None;
    }

    let mut index = prefix.len();
    if index >= path.len() || !path[index].is_ascii_digit() {
        return None;
    }
    let mut pid_value = 0usize;
    while index < path.len() && path[index].is_ascii_digit() {
        pid_value = pid_value
            .checked_mul(10)?
            .checked_add((path[index] - b'0') as usize)?;
        index += 1;
    }
    if pid_value == 0 || path.get(index..index + middle.len()) != Some(middle) {
        return None;
    }

    index += middle.len();
    let fd = parse_decimal_tail(&path[index..])?;
    Some((Pid::new(pid_value), fd))
}

// 解析 decimal tail 的原始字节或标志位，生成后续代码可直接使用的语义字段。
fn parse_decimal_tail(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let mut value = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((byte - b'0') as usize)?;
        index += 1;
    }
    Some(value)
}

// 处理 open builtin link path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn open_builtin_link_path(
    path: VfsPath<'_>,
    options: OpenOptions,
    mode: u16,
) -> Result<Option<usize>, VfsRuntimeError> {
    if proc_exe_link_matches(path.bytes()) {
        if options.no_follow() {
            return Err(VfsRuntimeError::Vfs(VfsError::TooManySymlinks));
        }
        let Some(exec_path) = proc_exe_path_for_path(path.bytes()) else {
            return Err(VfsRuntimeError::Vfs(VfsError::PathNotFound));
        };
        let vfs = ActiveSyscallVfs;
        return vfs
            .open_path(
                exec_path.as_path().map_err(VfsRuntimeError::Vfs)?,
                options,
                mode,
            )
            .map(Some);
    }
    if let Some(fd) = proc_fd_link_number(path.bytes()) {
        if options.no_follow() {
            return Err(VfsRuntimeError::Vfs(VfsError::TooManySymlinks));
        }
        return duplicate_open_fd_link(fd, options).map(Some);
    }

    let mut target = [0u8; VFS_PATH_MAX];
    let target_len = match builtin_readlink(path, &mut target) {
        Some(Ok(len)) => len,
        Some(Err(error)) => return Err(VfsRuntimeError::Vfs(error)),
        None => return Ok(None),
    };
    if options.no_follow() {
        return Err(VfsRuntimeError::Vfs(VfsError::TooManySymlinks));
    }
    let target = &target[..target_len];
    if let Some(fd) = proc_fd_link_number(target) {
        return duplicate_open_fd_link(fd, options).map(Some);
    }

    let target_path = VfsPath::new(target).map_err(VfsRuntimeError::Vfs)?;
    let vfs = ActiveSyscallVfs;
    vfs.open_path(target_path, options, mode).map(Some)
}

// 处理 duplicate open fd link 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn duplicate_open_fd_link(
    fd: usize,
    options: OpenOptions,
) -> Result<usize, VfsRuntimeError> {
    let description = active_fd_table_mut()
        .get(active_open_file_table(), fd)
        .map_err(|_| VfsRuntimeError::Vfs(VfsError::PathNotFound))?;
    validate_fd_link_open_options(description, options)?;
    active_fd_table_mut()
        .duplicate_min(active_open_file_table_mut(), fd, 0, options.close_on_exec())
        .map_err(VfsRuntimeError::Fd)
}

// 校验 fd link open options，提前拒绝越界、空指针或不受支持的组合。
pub(super) fn validate_fd_link_open_options(
    description: OpenFileDescription,
    options: OpenOptions,
) -> Result<(), VfsRuntimeError> {
    if options.create() && options.exclusive() {
        return Err(VfsRuntimeError::Vfs(VfsError::AlreadyExists));
    }
    if options.truncate() {
        return Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath));
    }
    if options.directory_required() && !description.is_directory() {
        return Err(VfsRuntimeError::Vfs(VfsError::DirectoryExpected));
    }
    if options.readable() && !description.readable() {
        return Err(VfsRuntimeError::Vfs(VfsError::PermissionDenied));
    }
    if options.writable() && !description.writable() {
        return Err(VfsRuntimeError::Vfs(VfsError::PermissionDenied));
    }
    Ok(())
}

// 处理 proc fd dir entry at 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn proc_fd_dir_entry_at(
    description: OpenFileDescription,
) -> Result<Option<VfsDirEntry>, VfsRuntimeError> {
    if description.offset() > usize::MAX as u64 {
        return Ok(None);
    }
    let Some(path) = description.path() else {
        return Ok(None);
    };
    let Some(table) = proc_fd_table_for_dir_path(path.bytes()) else {
        return Ok(None);
    };
    let mut ordinal = 0usize;
    let mut start = 0usize;
    while let Some(fd) = table.next_open_fd_at_or_after(active_open_file_table(), start) {
        if ordinal == description.offset() as usize {
            return proc_fd_dir_entry(fd, description.offset() + 1)
                .map(Some)
                .map_err(VfsRuntimeError::Vfs);
        }
        ordinal += 1;
        start = fd.saturating_add(1);
    }
    Ok(None)
}

// 处理 proc fdinfo dir entry at 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn proc_fdinfo_dir_entry_at(
    description: OpenFileDescription,
) -> Result<Option<VfsDirEntry>, VfsRuntimeError> {
    if description.offset() > usize::MAX as u64 {
        return Ok(None);
    }
    let Some(path) = description.path() else {
        return Ok(None);
    };
    let Some(table) = proc_fdinfo_table_for_dir_path(path.bytes()) else {
        return Ok(None);
    };
    let mut ordinal = 0usize;
    let mut start = 0usize;
    while let Some(fd) = table.next_open_fd_at_or_after(active_open_file_table(), start) {
        if ordinal == description.offset() as usize {
            return proc_fdinfo_dir_entry(fd, description.offset() + 1)
                .map(Some)
                .map_err(VfsRuntimeError::Vfs);
        }
        ordinal += 1;
        start = fd.saturating_add(1);
    }
    Ok(None)
}

// 处理 proc fd table for dir path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn proc_fd_table_for_dir_path(path: &[u8]) -> Option<FdTable> {
    if path == b"/proc/self/fd" {
        return Some(active_fd_table());
    }
    let pid = parse_proc_pid_with_suffix(path, b"/fd")?;
    proc_fd_table_for_pid(pid).ok()
}

// 处理 proc fdinfo table for dir path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn proc_fdinfo_table_for_dir_path(path: &[u8]) -> Option<FdTable> {
    if path == b"/proc/self/fdinfo" {
        return Some(active_fd_table());
    }
    let pid = parse_proc_pid_with_suffix(path, b"/fdinfo")?;
    proc_fd_table_for_pid(pid).ok()
}

// 处理 proc fd table for pid 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn proc_fd_table_for_pid(pid: Pid) -> Result<FdTable, VfsRuntimeError> {
    if pid == single_pid() {
        return Ok(active_fd_table());
    }
    task_runtime_snapshot(pid)
        .map(|snapshot| snapshot.fd_table)
        .map_err(|_| VfsRuntimeError::Vfs(VfsError::PathNotFound))
}

// 处理 proc fd link description for path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn proc_fd_link_description_for_path(
    path: &[u8],
) -> Result<Option<(usize, OpenFileDescription)>, VfsRuntimeError> {
    if let Some(fd) = proc_fd_link_number(path) {
        let description = active_fd_table_mut()
            .get(active_open_file_table(), fd)
            .map_err(|_| VfsRuntimeError::Vfs(VfsError::PathNotFound))?;
        return Ok(Some((fd, description)));
    }

    let Some((pid, fd)) = parse_proc_pid_fd_link(path) else {
        return Ok(None);
    };
    let table = proc_fd_table_for_pid(pid)?;
    let description = table
        .get(active_open_file_table(), fd)
        .map_err(|_| VfsRuntimeError::Vfs(VfsError::PathNotFound))?;
    Ok(Some((fd, description)))
}

// 处理 proc fdinfo stat for path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn proc_fdinfo_stat_for_path(path: &[u8]) -> Result<Option<VfsStat>, VfsRuntimeError> {
    let Some((fd, description)) = proc_fdinfo_description_for_path(path)? else {
        return Ok(None);
    };
    Ok(Some(proc_fdinfo_stat(fd, proc_fdinfo_len(fd, description))))
}

// 处理 proc fdinfo stat open 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn proc_fdinfo_stat_open(file: OpenFileDescription) -> Option<VfsStat> {
    let fd = proc_fdinfo_fd_from_inode(file.identity().inode())?;
    let byte_len = file
        .path()
        .and_then(|path| {
            proc_fdinfo_description_for_path(path.bytes())
                .ok()
                .flatten()
        })
        .map_or(file.identity().byte_len() as usize, |(_, description)| {
            proc_fdinfo_len(fd, description)
        });
    Some(proc_fdinfo_stat(fd, byte_len))
}

// 处理 proc fdinfo read at 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn proc_fdinfo_read_at(
    file: OpenFileDescription,
    offset: u64,
    out: &mut [u8],
) -> Option<Result<usize, VfsRuntimeError>> {
    // Only fdinfo nodes own this read. A regular file also carries a path,
    // and must fall through to the builtin or filesystem backend.
    proc_fdinfo_fd_from_inode(file.identity().inode())?;
    let path = file.path()?;
    let result = match proc_fdinfo_description_for_path(path.bytes()) {
        Ok(Some((fd, description))) => {
            let mut text = [0u8; PROC_FDINFO_TEXT_BYTES];
            let len = write_proc_fdinfo(fd, description, &mut text);
            Ok(read_runtime_bytes(&text[..len], offset, out))
        }
        Ok(None) => Err(VfsRuntimeError::Vfs(VfsError::PathNotFound)),
        Err(error) => Err(error),
    };
    Some(result)
}

// 处理 proc fdinfo description for path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn proc_fdinfo_description_for_path(
    path: &[u8],
) -> Result<Option<(usize, OpenFileDescription)>, VfsRuntimeError> {
    if let Some(fd) = parse_prefixed_fd(path, b"/proc/self/fdinfo/") {
        let description = active_fd_table()
            .get(active_open_file_table(), fd)
            .map_err(|_| VfsRuntimeError::Vfs(VfsError::PathNotFound))?;
        return Ok(Some((fd, description)));
    }

    let Some((pid, fd)) = parse_proc_pid_fdinfo(path) else {
        return Ok(None);
    };
    let table = proc_fd_table_for_pid(pid)?;
    let description = table
        .get(active_open_file_table(), fd)
        .map_err(|_| VfsRuntimeError::Vfs(VfsError::PathNotFound))?;
    Ok(Some((fd, description)))
}

// 解析 prefixed fd 的原始字节或标志位，生成后续代码可直接使用的语义字段。
fn parse_prefixed_fd(path: &[u8], prefix: &[u8]) -> Option<usize> {
    if !path.starts_with(prefix) {
        return None;
    }
    parse_decimal_tail(&path[prefix.len()..])
}

// overlay_dir_entry_after_underlay 是 系统调用运行时 的辅助函数，负责 overlay dir entry after underlay 相关的状态更新或结果计算。
pub(super) fn overlay_dir_entry_after_underlay(
    description: OpenFileDescription,
) -> Result<Option<VfsDirEntry>, VfsRuntimeError> {
    let Some(path) = description.path() else {
        return Ok(None);
    };
    let base = description.identity().byte_len();
    let offset = description.offset();
    if offset < base {
        return Ok(None);
    }
    active_overlay()
        .dir_entry_at_path(
            path.as_path().map_err(VfsRuntimeError::Vfs)?,
            offset - base,
            base,
        )
        .map_err(VfsRuntimeError::Vfs)
}

// 处理 proc fd link target len 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn proc_fd_link_target_len(fd: usize, description: OpenFileDescription) -> usize {
    if proc_fd_is_tty_alias(fd, description) {
        return b"/dev/tty".len();
    }
    if let Some(path) = description.path() {
        return path.bytes().len();
    }
    if let Some(target) = proc_fd_static_target(fd, description) {
        return target.len();
    }
    if let Some(pipe_id) = description.pipe_id() {
        return b"pipe:[".len() + usize_digit_len(pipe_id) + 1;
    }
    if description.is_eventfd() {
        return b"anon_inode:[eventfd]".len();
    }
    if description.is_timerfd() {
        return b"anon_inode:[timerfd]".len();
    }
    if description.is_epoll() {
        return b"anon_inode:[eventpoll]".len();
    }
    if description.is_signalfd() {
        return b"anon_inode:[signalfd]".len();
    }
    if description.is_inotify() {
        return b"anon_inode:inotify".len();
    }
    if let Some(pid) = description.pidfd_pid() {
        return b"anon_inode:[pidfd:".len() + usize_digit_len(pid) + 1;
    }
    let inode = description.identity().inode() as usize;
    if active_overlay().owns_identity(description.identity()) {
        return b"overlay:[".len() + usize_digit_len(inode) + 1;
    }
    match description.identity().kind() {
        VfsNodeKind::RegularFile | VfsNodeKind::Directory => {
            b"inode:[".len() + usize_digit_len(inode) + 1
        }
        _ => b"anon_inode:[".len() + usize_digit_len(inode) + 1,
    }
}

// 写入 proc fd link target，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_proc_fd_link_target(
    fd: usize,
    description: OpenFileDescription,
    out: &mut [u8],
) -> usize {
    if proc_fd_is_tty_alias(fd, description) {
        return copy_link_target(b"/dev/tty", out);
    }
    if let Some(path) = description.path() {
        return copy_link_target(path.bytes(), out);
    }
    if let Some(target) = proc_fd_static_target(fd, description) {
        return copy_link_target(target, out);
    }
    let mut cursor = 0usize;
    if let Some(pipe_id) = description.pipe_id() {
        append_runtime_bytes(out, &mut cursor, b"pipe:[");
        append_runtime_usize(out, &mut cursor, pipe_id);
        append_runtime_bytes(out, &mut cursor, b"]");
    } else if description.is_eventfd() {
        append_runtime_bytes(out, &mut cursor, b"anon_inode:[eventfd]");
    } else if description.is_timerfd() {
        append_runtime_bytes(out, &mut cursor, b"anon_inode:[timerfd]");
    } else if description.is_epoll() {
        append_runtime_bytes(out, &mut cursor, b"anon_inode:[eventpoll]");
    } else if description.is_signalfd() {
        append_runtime_bytes(out, &mut cursor, b"anon_inode:[signalfd]");
    } else if description.is_inotify() {
        append_runtime_bytes(out, &mut cursor, b"anon_inode:inotify");
    } else if let Some(pid) = description.pidfd_pid() {
        append_runtime_bytes(out, &mut cursor, b"anon_inode:[pidfd:");
        append_runtime_usize(out, &mut cursor, pid);
        append_runtime_bytes(out, &mut cursor, b"]");
    } else {
        let inode = description.identity().inode() as usize;
        if active_overlay().owns_identity(description.identity()) {
            append_runtime_bytes(out, &mut cursor, b"overlay:[");
        } else if matches!(
            description.identity().kind(),
            VfsNodeKind::RegularFile | VfsNodeKind::Directory
        ) {
            append_runtime_bytes(out, &mut cursor, b"inode:[");
        } else {
            append_runtime_bytes(out, &mut cursor, b"anon_inode:[");
        }
        append_runtime_usize(out, &mut cursor, inode);
        append_runtime_bytes(out, &mut cursor, b"]");
    }
    core::cmp::min(cursor, out.len())
}

// 处理 proc fdinfo len 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn proc_fdinfo_len(fd: usize, description: OpenFileDescription) -> usize {
    let mut text = [0u8; PROC_FDINFO_TEXT_BYTES];
    write_proc_fdinfo(fd, description, &mut text)
}

// 写入 proc fdinfo，同时集中处理短写、地址错误或输出失败。
fn write_proc_fdinfo(fd: usize, description: OpenFileDescription, out: &mut [u8]) -> usize {
    let mut cursor = 0usize;
    append_runtime_bytes(out, &mut cursor, b"pos:\t");
    append_runtime_u64(out, &mut cursor, description.offset());
    append_runtime_bytes(out, &mut cursor, b"\nflags:\t");
    append_runtime_octal(out, &mut cursor, description.status_flags());
    append_runtime_bytes(out, &mut cursor, b"\nmnt_id:\t1\nino:\t");
    append_runtime_usize(out, &mut cursor, description.identity().inode() as usize);
    append_runtime_bytes(out, &mut cursor, b"\ntfd:\t");
    append_runtime_usize(out, &mut cursor, fd);
    append_runtime_bytes(out, &mut cursor, b"\n");
    core::cmp::min(cursor, out.len())
}

// 处理 proc fd static target 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn proc_fd_static_target(
    fd: usize,
    description: OpenFileDescription,
) -> Option<&'static [u8]> {
    if let Some(target) = builtin_path_for_open_file(description) {
        return Some(target);
    }
    if proc_fd_is_tty_alias(fd, description) {
        return Some(b"/dev/tty");
    }
    None
}

// 处理 proc fd is tty alias 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn proc_fd_is_tty_alias(fd: usize, description: OpenFileDescription) -> bool {
    description.user_output_fd().is_some() || is_user_input_description(fd, description)
}

// 判断 is user input description 是否成立，让调用方在产生副作用前先做条件分支。
pub(super) fn is_user_input_description(fd: usize, description: OpenFileDescription) -> bool {
    fd == 0 && is_user_input_open_file(description)
}

// 判断 is user input open file 是否成立，让调用方在产生副作用前先做条件分支。
pub(super) fn is_user_input_open_file(description: OpenFileDescription) -> bool {
    matches!(description.identity().kind(), VfsNodeKind::CharacterDevice)
        && description.identity().inode() == 0
        && description.readable()
        && !description.writable()
}

// 把 runtime bytes 加入当前状态集合，并同步维护长度、索引或等待关系。
pub(super) fn append_runtime_bytes(out: &mut [u8], cursor: &mut usize, bytes: &[u8]) {
    let available = out.len().saturating_sub(*cursor);
    let count = core::cmp::min(available, bytes.len());
    if count != 0 {
        out[*cursor..*cursor + count].copy_from_slice(&bytes[..count]);
    }
    *cursor += bytes.len();
}

// 把 runtime usize 加入当前状态集合，并同步维护长度、索引或等待关系。
pub(super) fn append_runtime_usize(out: &mut [u8], cursor: &mut usize, value: usize) {
    let mut digits = [0u8; 20];
    let len = write_runtime_usize(value, &mut digits);
    append_runtime_bytes(out, cursor, &digits[..len]);
}

// 把 runtime u64 加入当前状态集合，并同步维护长度、索引或等待关系。
fn append_runtime_u64(out: &mut [u8], cursor: &mut usize, value: u64) {
    let mut digits = [0u8; 20];
    let len = write_runtime_u64(value, &mut digits);
    append_runtime_bytes(out, cursor, &digits[..len]);
}

// 把 runtime octal 加入当前状态集合，并同步维护长度、索引或等待关系。
fn append_runtime_octal(out: &mut [u8], cursor: &mut usize, value: usize) {
    let mut digits = [0u8; 22];
    let len = write_runtime_octal(value, &mut digits);
    append_runtime_bytes(out, cursor, &digits[..len]);
}

// 读取 runtime bytes，并在结果进入系统调用运行时前完成边界和格式检查。
pub(super) fn read_runtime_bytes(bytes: &[u8], offset: u64, out: &mut [u8]) -> usize {
    if offset > usize::MAX as u64 {
        return 0;
    }
    let start = offset as usize;
    if start >= bytes.len() {
        return 0;
    }
    let count = core::cmp::min(out.len(), bytes.len() - start);
    if count != 0 {
        out[..count].copy_from_slice(&bytes[start..start + count]);
    }
    count
}

// 写入 runtime usize，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_runtime_usize(mut value: usize, out: &mut [u8; 20]) -> usize {
    if value == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut reversed = [0u8; 20];
    let mut len = 0usize;
    while value != 0 && len < reversed.len() {
        reversed[len] = b'0' + (value % 10) as u8;
        value /= 10;
        len += 1;
    }
    let mut index = 0usize;
    while index < len {
        out[index] = reversed[len - 1 - index];
        index += 1;
    }
    len
}

// 写入 runtime u64，同时集中处理短写、地址错误或输出失败。
fn write_runtime_u64(mut value: u64, out: &mut [u8; 20]) -> usize {
    if value == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut reversed = [0u8; 20];
    let mut len = 0usize;
    while value != 0 && len < reversed.len() {
        reversed[len] = b'0' + (value % 10) as u8;
        value /= 10;
        len += 1;
    }
    let mut index = 0usize;
    while index < len {
        out[index] = reversed[len - 1 - index];
        index += 1;
    }
    len
}

// 写入 runtime octal，同时集中处理短写、地址错误或输出失败。
fn write_runtime_octal(mut value: usize, out: &mut [u8; 22]) -> usize {
    out[0] = b'0';
    if value == 0 {
        return 1;
    }
    let mut reversed = [0u8; 21];
    let mut len = 0usize;
    while value != 0 && len < reversed.len() {
        reversed[len] = b'0' + (value & 0x7) as u8;
        value >>= 3;
        len += 1;
    }
    let mut index = 0usize;
    while index < len {
        out[index + 1] = reversed[len - 1 - index];
        index += 1;
    }
    len + 1
}

// usize_digit_len 是 系统调用运行时 的辅助函数，负责 usize digit len 相关的状态更新或结果计算。
pub(super) fn usize_digit_len(mut value: usize) -> usize {
    if value == 0 {
        return 1;
    }
    let mut len = 0usize;
    while value != 0 {
        value /= 10;
        len += 1;
    }
    len
}

// 将 user output to runtime 映射为调用方需要的错误码或状态。
pub(super) fn map_user_output_to_runtime(error: UserOutputError) -> VfsRuntimeError {
    match error {
        UserOutputError::UnsupportedFd => VfsRuntimeError::Fd(FdError::BadFileDescriptor),
        UserOutputError::SinkMissing => VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing),
    }
}

// authorize_active_open 是 系统调用运行时 的辅助函数，负责 authorize active open 相关的状态更新或结果计算。
pub(super) fn authorize_active_open(
    path: VfsPath<'_>,
    options: OpenOptions,
) -> Result<Option<VfsStat>, VfsRuntimeError> {
    match stat_runtime_path_no_follow(path) {
        Ok(_) if options.create() && options.exclusive() => Ok(None),
        Ok(stat) => {
            let mut access = 0;
            if options.readable() {
                access |= VFS_ACCESS_R_OK;
            }
            if options.writable() || options.truncate() {
                access |= VFS_ACCESS_W_OK;
            }
            require_active_fs_access(stat, access)?;
            Ok(None)
        }
        Err(VfsRuntimeError::Vfs(VfsError::PathNotFound)) if options.create() => {
            let path = VfsPathBuffer::from_absolute(path.bytes()).map_err(VfsRuntimeError::Vfs)?;
            require_active_parent_mutation_access(path).map(Some)
        }
        Err(error) => Err(error),
    }
}

// 确认 active parent mutation access 的前置条件已经满足，失败时保持现有状态不变。
pub(super) fn require_active_parent_mutation_access(
    path: VfsPathBuffer,
) -> Result<VfsStat, VfsRuntimeError> {
    let parent = VfsPathBuffer::parent_of_absolute(path.bytes()).map_err(VfsRuntimeError::Vfs)?;
    let stat = stat_runtime_path_no_follow(parent.as_path().map_err(VfsRuntimeError::Vfs)?)?;
    if !stat.kind().is_directory() {
        return Err(VfsRuntimeError::Vfs(VfsError::DirectoryExpected));
    }
    require_active_fs_access(stat, VFS_ACCESS_W_OK | VFS_ACCESS_X_OK)?;
    Ok(stat)
}

// active_creation_mode_and_gid 是 系统调用运行时 的辅助函数，负责 active creation mode and gid 相关的状态更新或结果计算。
pub(super) fn active_creation_mode_and_gid(
    parent: VfsStat,
    mode: u16,
    directory: bool,
) -> (u16, u32) {
    let credentials = credentials_for_process(single_pid().value());
    if parent.mode() & VFS_MODE_SETGID == 0 {
        return (mode, credentials.filesystem_gid());
    }

    let gid = parent.gid();
    let mut inherited_mode = mode;
    if directory {
        inherited_mode |= VFS_MODE_SETGID;
    } else if inherited_mode & VFS_MODE_SETGID != 0
        && credentials.filesystem_uid() != 0
        && credentials.filesystem_gid() != gid
        && !active_group_contains(gid)
    {
        inherited_mode &= !VFS_MODE_SETGID;
    }
    (inherited_mode, gid)
}

// 确认 active sticky ownership 的前置条件已经满足，失败时保持现有状态不变。
pub(super) fn require_active_sticky_ownership(
    parent: VfsStat,
    target: VfsStat,
) -> Result<(), VfsRuntimeError> {
    if parent.mode() & VFS_MODE_STICKY == 0 {
        return Ok(());
    }
    let uid = credentials_for_process(single_pid().value()).filesystem_uid();
    if uid == 0 || uid == parent.uid() || uid == target.uid() {
        Ok(())
    } else {
        Err(VfsRuntimeError::Vfs(VfsError::OperationNotPermitted))
    }
}

// 确认 active fs access 的前置条件已经满足，失败时保持现有状态不变。
pub(super) fn require_active_fs_access(stat: VfsStat, access: u8) -> Result<(), VfsRuntimeError> {
    let credentials = credentials_for_process(single_pid().value());
    let gid = stat.gid();
    let group_member = credentials.filesystem_gid() == gid || active_group_contains(gid);
    if stat.allows_access_for(access, credentials.filesystem_uid(), group_member) {
        Ok(())
    } else {
        Err(VfsRuntimeError::Vfs(VfsError::PermissionDenied))
    }
}

// active_group_contains 是 系统调用运行时 的辅助函数，负责 active group contains 相关的状态更新或结果计算。
pub(super) fn active_group_contains(gid: u32) -> bool {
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
