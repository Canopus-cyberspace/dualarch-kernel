use super::*;

// PROC_MAPS_TEXT_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_MAPS_TEXT_BYTES: usize = 12 * 1024;
// PROC_MAPS_HEX_WIDTH 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_MAPS_HEX_WIDTH: usize = 16;

// proc_generated_len 是 VFS 的辅助函数，负责 proc generated len 相关的状态更新或结果计算。
pub(super) fn proc_generated_len(node: BuiltinNode) -> usize {
    if matches!(node, BuiltinNode::ProcSelfMaps | BuiltinNode::ProcPidMaps) {
        let mut text = [0u8; PROC_MAPS_TEXT_BYTES];
        return write_proc_generated(node, current_proc_snapshot(), &mut text);
    }
    let mut text = [0u8; VFS_BUILTIN_TEXT_BYTES];
    write_proc_generated(node, current_proc_snapshot(), &mut text)
}

// 写入 proc generated，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_proc_generated(
    node: BuiltinNode,
    snapshot: SingleProcSnapshot,
    out: &mut [u8],
) -> usize {
    match node {
        BuiltinNode::ProcDualarch => write_dualarch_stats(out),
        BuiltinNode::ProcMeminfo => write_meminfo(out),
        BuiltinNode::ProcBuddyinfo => write_buddyinfo(out),
        BuiltinNode::ProcUptime => write_proc_uptime(out),
        BuiltinNode::ProcStat => write_proc_kernel_stat(out),
        BuiltinNode::ProcLoadavg => write_proc_loadavg(out),
        BuiltinNode::ProcSelfStatus | BuiltinNode::ProcPidStatus => {
            write_proc_status(snapshot, out)
        }
        BuiltinNode::ProcSelfStat | BuiltinNode::ProcPidStat => write_proc_stat(snapshot, out),
        BuiltinNode::ProcSelfLimits | BuiltinNode::ProcPidLimits => write_proc_limits(out),
        BuiltinNode::ProcSelfStatm | BuiltinNode::ProcPidStatm => write_proc_statm(out),
        BuiltinNode::ProcSelfMaps | BuiltinNode::ProcPidMaps => {
            write_proc_maps(snapshot.pid(), out)
        }
        _ => 0,
    }
}

// proc_mqueue_sysctl_len 是 VFS 的辅助函数，负责 proc mqueue sysctl len 相关的状态更新或结果计算。
pub(super) fn proc_mqueue_sysctl_len(node: BuiltinNode) -> usize {
    let mut text = [0u8; 32];
    write_proc_mqueue_sysctl(node, &mut text)
}

// 写入 proc mqueue sysctl，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_proc_mqueue_sysctl(node: BuiltinNode, out: &mut [u8]) -> usize {
    let value = match node {
        BuiltinNode::ProcSysFsMqueueQueuesMax => message_queue_limit(),
        BuiltinNode::ProcSysFsMqueueMsgMax => message_queue_message_limit(),
        BuiltinNode::ProcSysFsMqueueMsgsizeMax => message_queue_message_size_limit(),
        _ => return 0,
    };
    let mut cursor = 0usize;
    append_usize(out, &mut cursor, value);
    append_bytes(out, &mut cursor, b"\n");
    cursor
}

// 写入 proc mqueue sysctl value，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_proc_mqueue_sysctl_value(
    node: BuiltinNode,
    bytes: &[u8],
) -> Result<usize, VfsError> {
    let value = parse_proc_usize(bytes).ok_or(VfsError::InvalidPath)?;
    let result = match node {
        BuiltinNode::ProcSysFsMqueueQueuesMax => message_queue_set_limit(value),
        BuiltinNode::ProcSysFsMqueueMsgMax => message_queue_set_message_limit(value),
        BuiltinNode::ProcSysFsMqueueMsgsizeMax => message_queue_set_message_size_limit(value),
        _ => return Err(VfsError::UnsupportedPath),
    };
    result.map_err(|_| VfsError::InvalidPath)?;
    Ok(bytes.len())
}

// 解析 proc usize 的原始字节或标志位，生成后续代码可直接使用的语义字段。
fn parse_proc_usize(bytes: &[u8]) -> Option<usize> {
    let mut index = 0usize;
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    let start = index;
    let mut value = 0usize;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        value = value
            .checked_mul(10)?
            .checked_add((bytes[index] - b'0') as usize)?;
        index += 1;
    }
    if index == start {
        return None;
    }
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    (index == bytes.len()).then_some(value)
}

// 写入 proc kernel stat，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_proc_kernel_stat(out: &mut [u8]) -> usize {
    let micros = current_monotonic_micros();
    let jiffies = micros / (1_000_000 / LINUX_CLOCK_TICKS_PER_SECOND);
    let proc_count = single_proc_count();
    let mut cursor = 0usize;
    append_bytes(out, &mut cursor, b"cpu  0 0 0 ");
    append_usize(out, &mut cursor, jiffies);
    append_bytes(out, &mut cursor, b" 0 0 0 0 0 0\ncpu0 0 0 0 ");
    append_usize(out, &mut cursor, jiffies);
    append_bytes(out, &mut cursor, b" 0 0 0 0 0 0\nintr 0\nctxt ");
    append_usize(out, &mut cursor, jiffies);
    append_bytes(out, &mut cursor, b"\nbtime 0\nprocesses ");
    append_usize(out, &mut cursor, proc_count);
    append_bytes(out, &mut cursor, b"\nprocs_running 1\nprocs_blocked 0\n");
    cursor
}

// 写入 proc loadavg，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_proc_loadavg(out: &mut [u8]) -> usize {
    let mut cursor = 0usize;
    append_bytes(out, &mut cursor, b"0.00 0.00 0.00 1/");
    append_usize(out, &mut cursor, single_proc_count());
    append_bytes(out, &mut cursor, b" ");
    append_usize(out, &mut cursor, single_pid().value());
    append_bytes(out, &mut cursor, b"\n");
    cursor
}

// 写入 proc uptime，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_proc_uptime(out: &mut [u8]) -> usize {
    let micros = current_monotonic_micros();
    let seconds = micros / 1_000_000;
    let hundredths = (micros % 1_000_000) / 10_000;
    let mut cursor = 0usize;
    append_usize(out, &mut cursor, seconds);
    append_bytes(out, &mut cursor, b".");
    append_two_digits(out, &mut cursor, hundredths);
    append_bytes(out, &mut cursor, b" ");
    append_usize(out, &mut cursor, seconds);
    append_bytes(out, &mut cursor, b".");
    append_two_digits(out, &mut cursor, hundredths);
    append_bytes(out, &mut cursor, b"\n");
    cursor
}

// 写入 proc status，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_proc_status(snapshot: SingleProcSnapshot, out: &mut [u8]) -> usize {
    let pid = snapshot.pid().value();
    let ppid = snapshot.parent_pid().map_or(0, |pid| pid.value());
    let mut cursor = 0usize;
    append_bytes(out, &mut cursor, b"Name:\tsource\n");
    append_bytes(out, &mut cursor, b"State:\t");
    append_bytes(out, &mut cursor, proc_state_bytes(snapshot));
    append_bytes(out, &mut cursor, b"\n");
    append_bytes(out, &mut cursor, b"Pid:\t");
    append_usize(out, &mut cursor, pid);
    append_bytes(out, &mut cursor, b"\nPPid:\t");
    append_usize(out, &mut cursor, ppid);
    append_bytes(
        out,
        &mut cursor,
        b"\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nThreads:\t1\n",
    );
    cursor
}

// 写入 proc stat，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_proc_stat(snapshot: SingleProcSnapshot, out: &mut [u8]) -> usize {
    let pid = snapshot.pid().value();
    let ppid = snapshot.parent_pid().map_or(0, |pid| pid.value());
    let mut cursor = 0usize;
    append_usize(out, &mut cursor, pid);
    append_bytes(out, &mut cursor, b" (source) ");
    append_bytes(out, &mut cursor, proc_stat_state_bytes(snapshot));
    append_bytes(out, &mut cursor, b" ");
    append_usize(out, &mut cursor, ppid);
    append_bytes(out, &mut cursor, b" ");
    append_usize(out, &mut cursor, pid);
    append_bytes(out, &mut cursor, b" ");
    append_usize(out, &mut cursor, pid);
    append_bytes(
        out,
        &mut cursor,
        b" 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 0 0 0\n",
    );
    cursor
}

// 写入 proc limits，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_proc_limits(out: &mut [u8]) -> usize {
    let mut cursor = 0usize;
    append_bytes(
        out,
        &mut cursor,
        b"Limit                     Soft Limit           Hard Limit           Units\n",
    );
    append_limit_line(
        out,
        &mut cursor,
        b"Max cpu time",
        ResourceLimitKind::CpuTime,
        b"seconds",
    );
    append_limit_line(
        out,
        &mut cursor,
        b"Max file size",
        ResourceLimitKind::FileSize,
        b"bytes",
    );
    append_limit_line(
        out,
        &mut cursor,
        b"Max data size",
        ResourceLimitKind::DataSize,
        b"bytes",
    );
    append_limit_line(
        out,
        &mut cursor,
        b"Max stack size",
        ResourceLimitKind::Stack,
        b"bytes",
    );
    append_limit_line(
        out,
        &mut cursor,
        b"Max core file size",
        ResourceLimitKind::CoreFile,
        b"bytes",
    );
    append_limit_line(
        out,
        &mut cursor,
        b"Max resident set",
        ResourceLimitKind::ResidentSet,
        b"bytes",
    );
    append_limit_line(
        out,
        &mut cursor,
        b"Max processes",
        ResourceLimitKind::ProcessCount,
        b"processes",
    );
    append_limit_line(
        out,
        &mut cursor,
        b"Max open files",
        ResourceLimitKind::OpenFiles,
        b"files",
    );
    append_limit_line(
        out,
        &mut cursor,
        b"Max locked memory",
        ResourceLimitKind::MemoryLock,
        b"bytes",
    );
    append_limit_line(
        out,
        &mut cursor,
        b"Max address space",
        ResourceLimitKind::AddressSpace,
        b"bytes",
    );
    append_limit_line(
        out,
        &mut cursor,
        b"Max file locks",
        ResourceLimitKind::Locks,
        b"locks",
    );
    append_limit_line(
        out,
        &mut cursor,
        b"Max pending signals",
        ResourceLimitKind::PendingSignals,
        b"signals",
    );
    append_limit_line(
        out,
        &mut cursor,
        b"Max msgqueue size",
        ResourceLimitKind::MessageQueueBytes,
        b"bytes",
    );
    append_limit_line(
        out,
        &mut cursor,
        b"Max nice priority",
        ResourceLimitKind::Nice,
        b"",
    );
    append_limit_line(
        out,
        &mut cursor,
        b"Max realtime priority",
        ResourceLimitKind::RealtimePriority,
        b"",
    );
    append_limit_line(
        out,
        &mut cursor,
        b"Max realtime timeout",
        ResourceLimitKind::RealtimeTimeout,
        b"us",
    );
    cursor
}

// 写入 proc statm，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_proc_statm(out: &mut [u8]) -> usize {
    // PROC_STATM_PAGE_BYTES 表示地址或页布局参数，底层地址计算必须和它保持一致。
    const PROC_STATM_PAGE_BYTES: usize = 4096;

    let mapped_bytes = single_user_vma_mapped_bytes().unwrap_or(0);
    let pages = mapped_bytes.saturating_add(PROC_STATM_PAGE_BYTES - 1) / PROC_STATM_PAGE_BYTES;
    let mut cursor = 0usize;
    append_usize(out, &mut cursor, pages);
    append_bytes(out, &mut cursor, b" ");
    append_usize(out, &mut cursor, pages);
    append_bytes(out, &mut cursor, b" 0 0 0 ");
    append_usize(out, &mut cursor, pages);
    append_bytes(out, &mut cursor, b" 0\n");
    cursor
}

// 写入 proc maps，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_proc_maps(pid: Pid, out: &mut [u8]) -> usize {
    let Some(snapshot) = single_user_vma_map_snapshot(pid) else {
        return 0;
    };
    let mut cursor = 0usize;
    let mut index = 0usize;
    while index < snapshot.len() {
        let Some(entry) = snapshot.entry(index) else {
            break;
        };
        append_proc_maps_line(out, &mut cursor, entry);
        index += 1;
    }
    cursor
}

// current_proc_snapshot 是 VFS 的辅助函数，负责 current proc snapshot 相关的状态更新或结果计算。
pub(super) fn current_proc_snapshot() -> SingleProcSnapshot {
    let pid = single_pid();
    single_proc_snapshot(pid).unwrap_or(SingleProcSnapshot::new(pid, single_parent_pid(), false))
}

// proc_state_bytes 是 VFS 的辅助函数，负责 proc state bytes 相关的状态更新或结果计算。
pub(super) fn proc_state_bytes(snapshot: SingleProcSnapshot) -> &'static [u8] {
    if snapshot.exited() {
        b"Z (zombie)"
    } else if snapshot.pid() == single_pid() {
        b"R (running)"
    } else {
        b"S (sleeping)"
    }
}

// proc_stat_state_bytes 是 VFS 的辅助函数，负责 proc stat state bytes 相关的状态更新或结果计算。
pub(super) fn proc_stat_state_bytes(snapshot: SingleProcSnapshot) -> &'static [u8] {
    if snapshot.exited() {
        b"Z"
    } else if snapshot.pid() == single_pid() {
        b"R"
    } else {
        b"S"
    }
}

// proc_root_dir_entry 是 VFS 的辅助函数，负责 proc root dir entry 相关的状态更新或结果计算。
pub(super) fn proc_root_dir_entry(offset: u64) -> Result<Option<VfsDirEntry>, VfsError> {
    match offset {
        0 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_MOUNTS_INODE,
            1,
            b"mounts",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        1 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_MEMINFO_INODE,
            2,
            b"meminfo",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        2 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_CPUINFO_INODE,
            3,
            b"cpuinfo",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        3 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_UPTIME_INODE,
            4,
            b"uptime",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        4 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_STAT_INODE,
            5,
            b"stat",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        5 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_LOADAVG_INODE,
            6,
            b"loadavg",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        6 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_VERSION_INODE,
            7,
            b"version",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        7 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_FILESYSTEMS_INODE,
            8,
            b"filesystems",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        8 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_SELF_DIR_INODE,
            9,
            b"self",
            VfsDirEntryKind::Directory,
        )
        .map(Some),
        9 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_SYS_DIR_INODE,
            10,
            b"sys",
            VfsDirEntryKind::Directory,
        )
        .map(Some),
        10 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_NET_DIR_INODE,
            11,
            b"net",
            VfsDirEntryKind::Directory,
        )
        .map(Some),
        11 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_DUALARCH_INODE,
            12,
            b"dualarch",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        12 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_BUDDYINFO_INODE,
            13,
            b"buddyinfo",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        _ if offset >= 13 => {
            let ordinal = offset - 13;
            if ordinal > usize::MAX as u64 {
                return Ok(None);
            }
            let Some(pid) = single_proc_pid_at(ordinal as usize) else {
                return Ok(None);
            };
            let mut name = [0u8; 20];
            let len = write_usize_bytes(pid.value(), &mut name);
            VfsDirEntry::new(
                VFS_BUILTIN_PROC_PID_DIR_INODE,
                offset + 1,
                &name[..len],
                VfsDirEntryKind::Directory,
            )
            .map(Some)
        }
        _ => Ok(None),
    }
}

// proc_numeric_pid_dir_entry 是 VFS 的辅助函数，负责 proc numeric pid dir entry 相关的状态更新或结果计算。
pub(super) fn proc_numeric_pid_dir_entry(offset: u64) -> Result<Option<VfsDirEntry>, VfsError> {
    match offset {
        0 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_PID_STATUS_INODE,
            1,
            b"status",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        1 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_PID_STAT_INODE,
            2,
            b"stat",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        2 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_PID_STATM_INODE,
            3,
            b"statm",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        3 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_PID_LIMITS_INODE,
            4,
            b"limits",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        4 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_PID_FD_DIR_INODE,
            5,
            b"fd",
            VfsDirEntryKind::Directory,
        )
        .map(Some),
        5 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_PID_MAPS_INODE,
            6,
            b"maps",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        6 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_PID_FDINFO_DIR_INODE,
            7,
            b"fdinfo",
            VfsDirEntryKind::Directory,
        )
        .map(Some),
        7 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_EXE_LINK_INODE,
            8,
            b"exe",
            VfsDirEntryKind::Symlink,
        )
        .map(Some),
        8 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_PID_CMDLINE_INODE,
            9,
            b"cmdline",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        9 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_PID_MOUNTS_INODE,
            10,
            b"mounts",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        10 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_PID_MOUNTINFO_INODE,
            11,
            b"mountinfo",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        _ => Ok(None),
    }
}

// proc_pid_dir_entry 是 VFS 的辅助函数，负责 proc pid dir entry 相关的状态更新或结果计算。
pub(super) fn proc_pid_dir_entry(offset: u64) -> Result<Option<VfsDirEntry>, VfsError> {
    match offset {
        0 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_SELF_STATUS_INODE,
            1,
            b"status",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        1 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_SELF_STAT_INODE,
            2,
            b"stat",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        2 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_SELF_STATM_INODE,
            3,
            b"statm",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        3 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_SELF_LIMITS_INODE,
            4,
            b"limits",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        4 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_SELF_FD_DIR_INODE,
            5,
            b"fd",
            VfsDirEntryKind::Directory,
        )
        .map(Some),
        5 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_SELF_MAPS_INODE,
            6,
            b"maps",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        6 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_SELF_FDINFO_DIR_INODE,
            7,
            b"fdinfo",
            VfsDirEntryKind::Directory,
        )
        .map(Some),
        7 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_EXE_LINK_INODE,
            8,
            b"exe",
            VfsDirEntryKind::Symlink,
        )
        .map(Some),
        8 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_SELF_CMDLINE_INODE,
            9,
            b"cmdline",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        9 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_SELF_MOUNTS_INODE,
            10,
            b"mounts",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        10 => VfsDirEntry::new(
            VFS_BUILTIN_PROC_SELF_MOUNTINFO_INODE,
            11,
            b"mountinfo",
            VfsDirEntryKind::RegularFile,
        )
        .map(Some),
        _ => Ok(None),
    }
}

// 处理 proc fd link number 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn proc_fd_link_number(path: &[u8]) -> Option<usize> {
    parse_proc_fd_link_with_prefix(path, b"/proc/self/fd/")
        .or_else(|| parse_proc_fd_link_with_prefix(path, b"/dev/fd/"))
        .or_else(|| {
            let mut prefix = [0u8; 64];
            let mut cursor = 0usize;
            append_bytes(&mut prefix, &mut cursor, b"/proc/");
            append_usize(&mut prefix, &mut cursor, single_pid().value());
            append_bytes(&mut prefix, &mut cursor, b"/fd/");
            if cursor > prefix.len() {
                None
            } else {
                parse_proc_fd_link_with_prefix(path, &prefix[..cursor])
            }
        })
}

// 处理 proc fd link stat 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn proc_fd_link_stat(fd: usize, target_len: usize) -> VfsStat {
    let len = target_len as u64;
    VfsStat::new(
        FileIdentity::new(
            proc_fd_link_inode(fd),
            len,
            false,
            VFS_BUILTIN_SYMLINK_MODE,
            1,
            blocks_for_len(target_len),
            VfsNodeKind::Symlink,
        ),
        VFS_BUILTIN_BLOCK_SIZE,
    )
}

// proc_exe_link_matches 是 VFS 的辅助函数，负责 proc exe link matches 相关的状态更新或结果计算。
pub fn proc_exe_link_matches(path: &[u8]) -> bool {
    path == b"/proc/self/exe" || live_pid_path_matches(path, b"/exe")
}

// proc_exe_link_stat 是 VFS 的辅助函数，负责 proc exe link stat 相关的状态更新或结果计算。
pub fn proc_exe_link_stat(target_len: usize) -> VfsStat {
    let len = target_len as u64;
    VfsStat::new(
        FileIdentity::new(
            VFS_BUILTIN_PROC_EXE_LINK_INODE,
            len,
            false,
            VFS_BUILTIN_SYMLINK_MODE,
            1,
            blocks_for_len(target_len),
            VfsNodeKind::Symlink,
        ),
        VFS_BUILTIN_BLOCK_SIZE,
    )
}

// proc_cmdline_stat 是 VFS 的辅助函数，负责 proc cmdline stat 相关的状态更新或结果计算。
pub fn proc_cmdline_stat(path: &[u8], byte_len: usize) -> Option<VfsStat> {
    let node = proc_cmdline_node(path)?;
    Some(VfsStat::new(
        node.identity_with_len(byte_len),
        VFS_BUILTIN_BLOCK_SIZE,
    ))
}

// proc_pid_generated_stat 是 VFS 的辅助函数，负责 proc pid generated stat 相关的状态更新或结果计算。
pub fn proc_pid_generated_stat(path: &[u8]) -> Option<VfsStat> {
    let (node, snapshot) = proc_pid_generated_file(path)?;
    Some(VfsStat::new(
        node.identity_with_len(proc_generated_len_for_snapshot(node, snapshot)),
        VFS_BUILTIN_BLOCK_SIZE,
    ))
}

// proc_pid_generated_stat_open 是 VFS 的辅助函数，负责 proc pid generated stat open 相关的状态更新或结果计算。
pub fn proc_pid_generated_stat_open(file: OpenFileDescription) -> Option<VfsStat> {
    let path = file.path()?;
    proc_pid_generated_stat(path.bytes())
}

// proc_pid_generated_read_at 是 VFS 的辅助函数，负责 proc pid generated read at 相关的状态更新或结果计算。
pub fn proc_pid_generated_read_at(
    file: OpenFileDescription,
    offset: u64,
    out: &mut [u8],
) -> Option<Result<usize, VfsError>> {
    let path = file.path()?;
    let (node, snapshot) = proc_pid_generated_file(path.bytes())?;
    if matches!(node, BuiltinNode::ProcSelfMaps | BuiltinNode::ProcPidMaps) {
        let mut text = [0u8; PROC_MAPS_TEXT_BYTES];
        let len = write_proc_generated(node, snapshot, &mut text);
        return Some(Ok(read_builtin_bytes(&text[..len], offset, out)));
    }
    let mut text = [0u8; VFS_BUILTIN_TEXT_BYTES];
    let len = write_proc_generated(node, snapshot, &mut text);
    Some(Ok(read_builtin_bytes(&text[..len], offset, out)))
}

// proc_maps_open_description 是 VFS 的辅助函数，负责 proc maps open description 相关的状态更新或结果计算。
pub fn proc_maps_open_description(
    path: &[u8],
    options: OpenOptions,
) -> Option<Result<OpenFileDescription, VfsError>> {
    let (node, snapshot) = proc_maps_file(path)?;
    Some(open_dynamic_proc_regular(
        node.identity_with_len(proc_generated_len_for_snapshot(node, snapshot)),
        options,
        path,
    ))
}

// proc_cmdline_open_description 是 VFS 的辅助函数，负责 proc cmdline open description 相关的状态更新或结果计算。
pub fn proc_cmdline_open_description(
    path: &[u8],
    byte_len: usize,
    options: OpenOptions,
) -> Option<Result<OpenFileDescription, VfsError>> {
    let node = proc_cmdline_node(path)?;
    Some(open_dynamic_proc_regular(
        node.identity_with_len(byte_len),
        options,
        path,
    ))
}

// proc_cmdline_stat_open 是 VFS 的辅助函数，负责 proc cmdline stat open 相关的状态更新或结果计算。
pub fn proc_cmdline_stat_open(file: OpenFileDescription, byte_len: usize) -> Option<VfsStat> {
    let node = proc_cmdline_node_from_inode(file.identity().inode())?;
    Some(VfsStat::new(
        node.identity_with_len(byte_len),
        VFS_BUILTIN_BLOCK_SIZE,
    ))
}

// builtin_is_proc_cmdline 是 VFS 的辅助函数，负责 builtin is proc cmdline 相关的状态更新或结果计算。
pub fn builtin_is_proc_cmdline(file: OpenFileDescription) -> bool {
    proc_cmdline_node_from_inode(file.identity().inode()).is_some()
}

// proc_cmdline_node 是 VFS 的辅助函数，负责 proc cmdline node 相关的状态更新或结果计算。
pub(super) fn proc_cmdline_node(path: &[u8]) -> Option<BuiltinNode> {
    match BuiltinNode::from_path(path)? {
        node @ (BuiltinNode::ProcSelfCmdline | BuiltinNode::ProcPidCmdline) => Some(node),
        _ => None,
    }
}

// 处理 proc pid generated file 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn proc_pid_generated_file(path: &[u8]) -> Option<(BuiltinNode, SingleProcSnapshot)> {
    if path == b"/proc/self/status" {
        return Some((BuiltinNode::ProcSelfStatus, current_proc_snapshot()));
    }
    if path == b"/proc/self/stat" {
        return Some((BuiltinNode::ProcSelfStat, current_proc_snapshot()));
    }
    if path == b"/proc/self/limits" {
        return Some((BuiltinNode::ProcSelfLimits, current_proc_snapshot()));
    }
    if path == b"/proc/self/statm" {
        return Some((BuiltinNode::ProcSelfStatm, current_proc_snapshot()));
    }
    if path == b"/proc/self/maps" {
        return Some((BuiltinNode::ProcSelfMaps, current_proc_snapshot()));
    }
    if let Some(snapshot) = live_pid_snapshot_from_path(path, b"/status") {
        return Some((BuiltinNode::ProcPidStatus, snapshot));
    }
    if let Some(snapshot) = live_pid_snapshot_from_path(path, b"/stat") {
        return Some((BuiltinNode::ProcPidStat, snapshot));
    }
    if let Some(snapshot) = live_pid_snapshot_from_path(path, b"/limits") {
        return Some((BuiltinNode::ProcPidLimits, snapshot));
    }
    if let Some(snapshot) = live_pid_snapshot_from_path(path, b"/statm") {
        return Some((BuiltinNode::ProcPidStatm, snapshot));
    }
    if let Some(snapshot) = live_pid_snapshot_from_path(path, b"/maps") {
        return Some((BuiltinNode::ProcPidMaps, snapshot));
    }
    None
}

// proc_generated_len_for_snapshot 是 VFS 的辅助函数，负责 proc generated len for snapshot 相关的状态更新或结果计算。
pub(super) fn proc_generated_len_for_snapshot(
    node: BuiltinNode,
    snapshot: SingleProcSnapshot,
) -> usize {
    if matches!(node, BuiltinNode::ProcSelfMaps | BuiltinNode::ProcPidMaps) {
        let mut text = [0u8; PROC_MAPS_TEXT_BYTES];
        return write_proc_generated(node, snapshot, &mut text);
    }
    let mut text = [0u8; VFS_BUILTIN_TEXT_BYTES];
    write_proc_generated(node, snapshot, &mut text)
}

// 处理 proc maps file 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn proc_maps_file(path: &[u8]) -> Option<(BuiltinNode, SingleProcSnapshot)> {
    let file = proc_pid_generated_file(path)?;
    match file.0 {
        BuiltinNode::ProcSelfMaps | BuiltinNode::ProcPidMaps => Some(file),
        _ => None,
    }
}

// proc_cmdline_node_from_inode 是 VFS 的辅助函数，负责 proc cmdline node from inode 相关的状态更新或结果计算。
pub(super) fn proc_cmdline_node_from_inode(inode: u32) -> Option<BuiltinNode> {
    match BuiltinNode::from_inode(inode)? {
        node @ (BuiltinNode::ProcSelfCmdline | BuiltinNode::ProcPidCmdline) => Some(node),
        _ => None,
    }
}

// open_dynamic_proc_regular 是 VFS 的辅助函数，负责 open dynamic proc regular 相关的状态更新或结果计算。
pub(super) fn open_dynamic_proc_regular(
    identity: FileIdentity,
    options: OpenOptions,
    path: &[u8],
) -> Result<OpenFileDescription, VfsError> {
    if options.create() && options.exclusive() {
        return Err(VfsError::AlreadyExists);
    }
    if options.directory_required() {
        return Err(VfsError::DirectoryExpected);
    }
    if options.writable() || options.truncate() {
        return Err(VfsError::UnsupportedPath);
    }
    Ok(OpenFileDescription::with_path_options(
        identity,
        options,
        VfsPathBuffer::from_absolute(path)?,
    ))
}

// 处理 proc fd dir entry 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn proc_fd_dir_entry(fd: usize, next_offset: u64) -> Result<VfsDirEntry, VfsError> {
    let mut name = [0u8; 20];
    let len = write_usize_bytes(fd, &mut name);
    VfsDirEntry::new(
        proc_fd_link_inode(fd),
        next_offset,
        &name[..len],
        VfsDirEntryKind::Symlink,
    )
}

// 处理 proc fdinfo dir entry 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn proc_fdinfo_dir_entry(fd: usize, next_offset: u64) -> Result<VfsDirEntry, VfsError> {
    let mut name = [0u8; 20];
    let len = write_usize_bytes(fd, &mut name);
    VfsDirEntry::new(
        proc_fdinfo_inode(fd),
        next_offset,
        &name[..len],
        VfsDirEntryKind::RegularFile,
    )
}

// 处理 proc fdinfo stat 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn proc_fdinfo_stat(fd: usize, byte_len: usize) -> VfsStat {
    VfsStat::new(proc_fdinfo_identity(fd, byte_len), VFS_BUILTIN_BLOCK_SIZE)
}

// 处理 proc fdinfo open description 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn proc_fdinfo_open_description(
    fd: usize,
    byte_len: usize,
    options: OpenOptions,
    path: &[u8],
) -> Result<OpenFileDescription, VfsError> {
    open_dynamic_proc_regular(proc_fdinfo_identity(fd, byte_len), options, path)
}

// 处理 proc fdinfo fd from inode 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn proc_fdinfo_fd_from_inode(inode: u32) -> Option<usize> {
    if inode < VFS_BUILTIN_PROC_FDINFO_FILE_INODE_BASE {
        return None;
    }
    let fd = (inode - VFS_BUILTIN_PROC_FDINFO_FILE_INODE_BASE) as usize;
    if fd < FD_TABLE_CAPACITY {
        Some(fd)
    } else {
        None
    }
}

// 处理 builtin is proc fd dir 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn builtin_is_proc_fd_dir(file: OpenFileDescription) -> bool {
    matches!(
        BuiltinNode::from_inode(file.identity().inode()),
        Some(BuiltinNode::ProcSelfFdDir | BuiltinNode::ProcPidFdDir)
    )
}

// 处理 builtin is proc fdinfo dir 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn builtin_is_proc_fdinfo_dir(file: OpenFileDescription) -> bool {
    matches!(
        BuiltinNode::from_inode(file.identity().inode()),
        Some(BuiltinNode::ProcSelfFdinfoDir | BuiltinNode::ProcPidFdinfoDir)
    )
}

// proc_pid_dir_is_current 是 VFS 的辅助函数，负责 proc pid dir is current 相关的状态更新或结果计算。
pub(super) fn proc_pid_dir_is_current(file: OpenFileDescription) -> bool {
    match file.path() {
        Some(path) => {
            path.bytes() == b"/proc/self"
                || current_pid_path_matches(path.bytes(), b"")
                || path.bytes() == b"/proc/self/fd"
                || current_pid_path_matches(path.bytes(), b"/fd")
        }
        None => true,
    }
}

// 处理 builtin path for open file 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub fn builtin_path_for_open_file(file: OpenFileDescription) -> Option<&'static [u8]> {
    match BuiltinNode::from_inode(file.identity().inode())? {
        BuiltinNode::DevNull => Some(b"/dev/null"),
        BuiltinNode::DevZero => Some(b"/dev/zero"),
        BuiltinNode::DevTty => Some(b"/dev/tty"),
        BuiltinNode::DevConsole => Some(b"/dev/console"),
        BuiltinNode::DevUrandom => Some(b"/dev/urandom"),
        BuiltinNode::DevRtc => Some(b"/dev/misc/rtc"),
        BuiltinNode::ProcMounts => Some(b"/proc/mounts"),
        BuiltinNode::ProcSelfMounts | BuiltinNode::ProcPidMounts => Some(b"/proc/self/mounts"),
        BuiltinNode::ProcSelfMountinfo | BuiltinNode::ProcPidMountinfo => {
            Some(b"/proc/self/mountinfo")
        }
        BuiltinNode::ProcMeminfo => Some(b"/proc/meminfo"),
        BuiltinNode::ProcCpuinfo => Some(b"/proc/cpuinfo"),
        BuiltinNode::ProcUptime => Some(b"/proc/uptime"),
        BuiltinNode::ProcDualarch => Some(b"/proc/dualarch"),
        BuiltinNode::ProcBuddyinfo => Some(b"/proc/buddyinfo"),
        BuiltinNode::ProcStat => Some(b"/proc/stat"),
        BuiltinNode::ProcLoadavg => Some(b"/proc/loadavg"),
        BuiltinNode::ProcVersion => Some(b"/proc/version"),
        BuiltinNode::ProcFilesystems => Some(b"/proc/filesystems"),
        BuiltinNode::ProcNetDev => Some(b"/proc/net/dev"),
        BuiltinNode::ProcNetRoute => Some(b"/proc/net/route"),
        BuiltinNode::ProcNetTcp => Some(b"/proc/net/tcp"),
        BuiltinNode::ProcNetUdp => Some(b"/proc/net/udp"),
        BuiltinNode::ProcNetRaw => Some(b"/proc/net/raw"),
        BuiltinNode::ProcNetIfInet6 => Some(b"/proc/net/if_inet6"),
        BuiltinNode::ProcNetTcp6 => Some(b"/proc/net/tcp6"),
        BuiltinNode::ProcNetUdp6 => Some(b"/proc/net/udp6"),
        BuiltinNode::ProcNetRaw6 => Some(b"/proc/net/raw6"),
        BuiltinNode::ProcNetUnix => Some(b"/proc/net/unix"),
        BuiltinNode::ProcNetSnmp => Some(b"/proc/net/snmp"),
        BuiltinNode::ProcNetNetstat => Some(b"/proc/net/netstat"),
        BuiltinNode::ProcNetSockstat => Some(b"/proc/net/sockstat"),
        BuiltinNode::ProcNetSockstat6 => Some(b"/proc/net/sockstat6"),
        BuiltinNode::ProcNetProtocols => Some(b"/proc/net/protocols"),
        BuiltinNode::ProcSelfStatus | BuiltinNode::ProcPidStatus => Some(b"/proc/self/status"),
        BuiltinNode::ProcSelfStat | BuiltinNode::ProcPidStat => Some(b"/proc/self/stat"),
        BuiltinNode::ProcSelfLimits | BuiltinNode::ProcPidLimits => Some(b"/proc/self/limits"),
        BuiltinNode::ProcSelfStatm | BuiltinNode::ProcPidStatm => Some(b"/proc/self/statm"),
        BuiltinNode::ProcSelfMaps | BuiltinNode::ProcPidMaps => Some(b"/proc/self/maps"),
        BuiltinNode::ProcSelfCmdline | BuiltinNode::ProcPidCmdline => Some(b"/proc/self/cmdline"),
        BuiltinNode::ProcSysFsMqueueQueuesMax => Some(b"/proc/sys/fs/mqueue/queues_max"),
        BuiltinNode::ProcSysFsMqueueMsgMax => Some(b"/proc/sys/fs/mqueue/msg_max"),
        BuiltinNode::ProcSysFsMqueueMsgsizeMax => Some(b"/proc/sys/fs/mqueue/msgsize_max"),
        BuiltinNode::ProcSysKernelOstype => Some(b"/proc/sys/kernel/ostype"),
        BuiltinNode::ProcSysKernelOsrelease => Some(b"/proc/sys/kernel/osrelease"),
        BuiltinNode::ProcSysKernelVersion => Some(b"/proc/sys/kernel/version"),
        BuiltinNode::ProcSysKernelHostname => Some(b"/proc/sys/kernel/hostname"),
        BuiltinNode::ProcSysKernelDomainname => Some(b"/proc/sys/kernel/domainname"),
        BuiltinNode::ProcSysKernelPidMax => Some(b"/proc/sys/kernel/pid_max"),
        BuiltinNode::ProcSysKernelThreadsMax => Some(b"/proc/sys/kernel/threads-max"),
        BuiltinNode::ProcSysKernelRandomizeVaSpace => Some(b"/proc/sys/kernel/randomize_va_space"),
        BuiltinNode::ProcSysKernelPanic => Some(b"/proc/sys/kernel/panic"),
        BuiltinNode::ProcSysKernelNgroupsMax => Some(b"/proc/sys/kernel/ngroups_max"),
        BuiltinNode::ProcSysKernelCapLastCap => Some(b"/proc/sys/kernel/cap_last_cap"),
        BuiltinNode::ProcSysVmOvercommitMemory => Some(b"/proc/sys/vm/overcommit_memory"),
        BuiltinNode::ProcSysVmMaxMapCount => Some(b"/proc/sys/vm/max_map_count"),
        BuiltinNode::ProcSysVmMmapMinAddr => Some(b"/proc/sys/vm/mmap_min_addr"),
        BuiltinNode::ProcSysVmSwappiness => Some(b"/proc/sys/vm/swappiness"),
        BuiltinNode::ProcSysVmDirtyBackgroundRatio => Some(b"/proc/sys/vm/dirty_background_ratio"),
        BuiltinNode::ProcSysVmDirtyRatio => Some(b"/proc/sys/vm/dirty_ratio"),
        BuiltinNode::ProcSysNetCoreSomaxconn => Some(b"/proc/sys/net/core/somaxconn"),
        BuiltinNode::ProcSysNetCoreRmemDefault => Some(b"/proc/sys/net/core/rmem_default"),
        BuiltinNode::ProcSysNetCoreRmemMax => Some(b"/proc/sys/net/core/rmem_max"),
        BuiltinNode::ProcSysNetCoreWmemDefault => Some(b"/proc/sys/net/core/wmem_default"),
        BuiltinNode::ProcSysNetCoreWmemMax => Some(b"/proc/sys/net/core/wmem_max"),
        BuiltinNode::ProcSysNetCoreNetdevMaxBacklog => {
            Some(b"/proc/sys/net/core/netdev_max_backlog")
        }
        BuiltinNode::ProcSysNetIpv4IpForward => Some(b"/proc/sys/net/ipv4/ip_forward"),
        BuiltinNode::ProcSysNetIpv4IpLocalPortRange => {
            Some(b"/proc/sys/net/ipv4/ip_local_port_range")
        }
        BuiltinNode::ProcSysNetIpv4TcpSyncookies => Some(b"/proc/sys/net/ipv4/tcp_syncookies"),
        BuiltinNode::ProcSysNetIpv4TcpFinTimeout => Some(b"/proc/sys/net/ipv4/tcp_fin_timeout"),
        BuiltinNode::ProcSysNetIpv4TcpKeepaliveTime => {
            Some(b"/proc/sys/net/ipv4/tcp_keepalive_time")
        }
        BuiltinNode::ProcSysNetIpv4TcpKeepaliveIntvl => {
            Some(b"/proc/sys/net/ipv4/tcp_keepalive_intvl")
        }
        BuiltinNode::ProcSysNetIpv4TcpKeepaliveProbes => {
            Some(b"/proc/sys/net/ipv4/tcp_keepalive_probes")
        }
        BuiltinNode::ProcSysNetIpv4TcpSynRetries => Some(b"/proc/sys/net/ipv4/tcp_syn_retries"),
        BuiltinNode::ProcSysNetIpv4TcpSynackRetries => {
            Some(b"/proc/sys/net/ipv4/tcp_synack_retries")
        }
        BuiltinNode::ProcSysNetIpv4TcpRetries1 => Some(b"/proc/sys/net/ipv4/tcp_retries1"),
        BuiltinNode::ProcSysNetIpv4TcpRetries2 => Some(b"/proc/sys/net/ipv4/tcp_retries2"),
        BuiltinNode::ProcSysNetIpv4TcpCongestionControl => {
            Some(b"/proc/sys/net/ipv4/tcp_congestion_control")
        }
        BuiltinNode::ProcSysNetIpv6ConfAllDisableIpv6 => {
            Some(b"/proc/sys/net/ipv6/conf/all/disable_ipv6")
        }
        BuiltinNode::ProcSysNetIpv6ConfAllForwarding => {
            Some(b"/proc/sys/net/ipv6/conf/all/forwarding")
        }
        BuiltinNode::ProcSysNetIpv6ConfDefaultDisableIpv6 => {
            Some(b"/proc/sys/net/ipv6/conf/default/disable_ipv6")
        }
        BuiltinNode::ProcSysNetIpv6ConfDefaultForwarding => {
            Some(b"/proc/sys/net/ipv6/conf/default/forwarding")
        }
        BuiltinNode::ProcDir
        | BuiltinNode::ProcSelfDir
        | BuiltinNode::ProcSelfFdDir
        | BuiltinNode::ProcSelfFdinfoDir
        | BuiltinNode::ProcPidDir
        | BuiltinNode::ProcPidFdDir
        | BuiltinNode::ProcPidFdinfoDir
        | BuiltinNode::ProcNetDir
        | BuiltinNode::ProcSysDir
        | BuiltinNode::ProcSysFsDir
        | BuiltinNode::ProcSysFsMqueueDir
        | BuiltinNode::ProcSysKernelDir
        | BuiltinNode::ProcSysVmDir
        | BuiltinNode::ProcSysNetDir
        | BuiltinNode::ProcSysNetCoreDir
        | BuiltinNode::ProcSysNetIpv4Dir
        | BuiltinNode::ProcSysNetIpv6Dir
        | BuiltinNode::ProcSysNetIpv6ConfDir
        | BuiltinNode::ProcSysNetIpv6ConfAllDir
        | BuiltinNode::ProcSysNetIpv6ConfDefaultDir
        | BuiltinNode::DevDir
        | BuiltinNode::DevShm
        | BuiltinNode::DevMisc
        | BuiltinNode::TmpDir
        | BuiltinNode::VarDir
        | BuiltinNode::VarTmpDir
        | BuiltinNode::RunDir
        | BuiltinNode::DevFdLink
        | BuiltinNode::DevStdinLink
        | BuiltinNode::DevStdoutLink
        | BuiltinNode::DevStderrLink => None,
    }
}

// 处理 proc mounts len 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn proc_mounts_len(mounts: &VfsMountTable) -> usize {
    let mut text = [0u8; VFS_BUILTIN_TEXT_BYTES];
    write_proc_mounts(mounts, &mut text)
}

// 处理 proc mountinfo len 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn proc_mountinfo_len(mounts: &VfsMountTable) -> usize {
    let mut text = [0u8; VFS_BUILTIN_TEXT_BYTES];
    write_proc_mountinfo(mounts, &mut text)
}

// 写入 proc mounts，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_proc_mounts(mounts: &VfsMountTable, out: &mut [u8]) -> usize {
    let mut cursor = 0usize;
    append_mount_line(out, &mut cursor, b"rootfs", b"/", b"rootfs");
    append_mount_line(out, &mut cursor, b"proc", b"/proc", b"proc");
    append_mount_line(out, &mut cursor, b"devtmpfs", b"/dev", b"devtmpfs");
    append_mount_line(out, &mut cursor, b"tmpfs", b"/dev/shm", b"tmpfs");
    append_mount_line(out, &mut cursor, b"tmpfs", b"/tmp", b"tmpfs");
    append_mount_line(out, &mut cursor, b"tmpfs", b"/var/tmp", b"tmpfs");
    append_mount_line(out, &mut cursor, b"tmpfs", b"/run", b"tmpfs");

    let mut index = 0usize;
    while index < VFS_MOUNT_CAPACITY {
        if let Some(record) = mounts.record_at(index) {
            append_mount_line(
                out,
                &mut cursor,
                record.source_bytes(),
                record.target_bytes(),
                record.filesystem_bytes(),
            );
        }
        index += 1;
    }
    cursor
}

// 写入 proc mountinfo，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_proc_mountinfo(mounts: &VfsMountTable, out: &mut [u8]) -> usize {
    let mut cursor = 0usize;
    append_mountinfo_line(out, &mut cursor, 1, 0, b"rootfs", b"/", b"rootfs");
    append_mountinfo_line(out, &mut cursor, 2, 1, b"proc", b"/proc", b"proc");
    append_mountinfo_line(out, &mut cursor, 3, 1, b"devtmpfs", b"/dev", b"devtmpfs");
    append_mountinfo_line(out, &mut cursor, 4, 1, b"tmpfs", b"/dev/shm", b"tmpfs");
    append_mountinfo_line(out, &mut cursor, 5, 1, b"tmpfs", b"/tmp", b"tmpfs");
    append_mountinfo_line(out, &mut cursor, 6, 1, b"tmpfs", b"/var/tmp", b"tmpfs");
    append_mountinfo_line(out, &mut cursor, 7, 1, b"tmpfs", b"/run", b"tmpfs");

    let mut index = 0usize;
    while index < VFS_MOUNT_CAPACITY {
        if let Some(record) = mounts.record_at(index) {
            append_mountinfo_line(
                out,
                &mut cursor,
                index + 8,
                1,
                record.source_bytes(),
                record.target_bytes(),
                record.filesystem_bytes(),
            );
        }
        index += 1;
    }
    cursor
}

// 把 mount line 加入当前状态集合，并同步维护长度、索引或等待关系。
pub(super) fn append_mount_line(
    out: &mut [u8],
    cursor: &mut usize,
    source: &[u8],
    target: &[u8],
    filesystem: &[u8],
) {
    append_bytes(out, cursor, source);
    append_bytes(out, cursor, b" ");
    append_bytes(out, cursor, target);
    append_bytes(out, cursor, b" ");
    append_bytes(out, cursor, filesystem);
    append_bytes(out, cursor, b" rw 0 0\n");
}

// 把 mountinfo line 加入当前状态集合，并同步维护长度、索引或等待关系。
fn append_mountinfo_line(
    out: &mut [u8],
    cursor: &mut usize,
    id: usize,
    parent: usize,
    source: &[u8],
    target: &[u8],
    filesystem: &[u8],
) {
    append_usize(out, cursor, id);
    append_bytes(out, cursor, b" ");
    append_usize(out, cursor, parent);
    append_bytes(out, cursor, b" 0:");
    append_usize(out, cursor, id);
    append_bytes(out, cursor, b" / ");
    append_bytes(out, cursor, target);
    append_bytes(out, cursor, b" rw - ");
    append_bytes(out, cursor, filesystem);
    append_bytes(out, cursor, b" ");
    append_bytes(out, cursor, source);
    append_bytes(out, cursor, b" rw\n");
}

// 把 limit line 加入当前状态集合，并同步维护长度、索引或等待关系。
fn append_limit_line(
    out: &mut [u8],
    cursor: &mut usize,
    name: &[u8],
    kind: ResourceLimitKind,
    units: &[u8],
) {
    // NAME_WIDTH 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    const NAME_WIDTH: usize = 26;

    let limit = single_resource_limit(kind);
    append_padded_bytes(out, cursor, name, NAME_WIDTH);
    append_limit_value_field(out, cursor, limit.current());
    append_limit_value_field(out, cursor, limit.maximum());
    append_bytes(out, cursor, units);
    append_bytes(out, cursor, b"\n");
}

// 把 limit value field 加入当前状态集合，并同步维护长度、索引或等待关系。
fn append_limit_value_field(out: &mut [u8], cursor: &mut usize, value: u64) {
    // VALUE_WIDTH 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    const VALUE_WIDTH: usize = 21;

    let start = *cursor;
    if value == u64::MAX {
        append_bytes(out, cursor, b"unlimited");
    } else {
        append_u64(out, cursor, value);
    }
    let width = (*cursor).saturating_sub(start);
    append_spaces(out, cursor, VALUE_WIDTH.saturating_sub(width));
}

// 把 padded bytes 加入当前状态集合，并同步维护长度、索引或等待关系。
fn append_padded_bytes(out: &mut [u8], cursor: &mut usize, bytes: &[u8], width: usize) {
    append_bytes(out, cursor, bytes);
    append_spaces(out, cursor, width.saturating_sub(bytes.len()));
}

// 把 spaces 加入当前状态集合，并同步维护长度、索引或等待关系。
fn append_spaces(out: &mut [u8], cursor: &mut usize, count: usize) {
    let mut index = 0usize;
    while index < count {
        append_bytes(out, cursor, b" ");
        index += 1;
    }
}

// 把 u64 加入当前状态集合，并同步维护长度、索引或等待关系。
fn append_u64(out: &mut [u8], cursor: &mut usize, value: u64) {
    let mut digits = [0u8; 20];
    let len = write_u64_bytes(value, &mut digits);
    append_bytes(out, cursor, &digits[..len]);
}

// 把 proc maps line 加入当前状态集合，并同步维护长度、索引或等待关系。
fn append_proc_maps_line(out: &mut [u8], cursor: &mut usize, entry: UserVmaMapEntry) {
    append_hex_usize(out, cursor, entry.start(), PROC_MAPS_HEX_WIDTH);
    append_bytes(out, cursor, b"-");
    append_hex_usize(out, cursor, entry.end(), PROC_MAPS_HEX_WIDTH);
    append_bytes(out, cursor, b" ");
    append_proc_maps_perms(out, cursor, entry);
    append_bytes(out, cursor, b" ");
    append_hex_u64(
        out,
        cursor,
        entry.file_offset().unwrap_or(0),
        PROC_MAPS_HEX_WIDTH,
    );
    append_bytes(out, cursor, b" 00:00 ");
    append_usize(out, cursor, entry.file_inode().unwrap_or(0) as usize);
    append_bytes(out, cursor, b"\n");
}

// 把 proc maps perms 加入当前状态集合，并同步维护长度、索引或等待关系。
fn append_proc_maps_perms(out: &mut [u8], cursor: &mut usize, entry: UserVmaMapEntry) {
    let flags = entry.flags();
    append_bytes(
        out,
        cursor,
        &[if flags.is_readable() { b'r' } else { b'-' }],
    );
    append_bytes(
        out,
        cursor,
        &[if flags.is_writable() { b'w' } else { b'-' }],
    );
    append_bytes(
        out,
        cursor,
        &[if flags.is_executable() { b'x' } else { b'-' }],
    );
    append_bytes(
        out,
        cursor,
        &[if entry.file_inode().is_some() {
            b's'
        } else {
            b'p'
        }],
    );
}

// 把 bytes 加入当前状态集合，并同步维护长度、索引或等待关系。
pub(super) fn append_bytes(out: &mut [u8], cursor: &mut usize, bytes: &[u8]) {
    let available = out.len().saturating_sub(*cursor);
    let count = core::cmp::min(available, bytes.len());
    if count != 0 {
        out[*cursor..*cursor + count].copy_from_slice(&bytes[..count]);
    }
    *cursor += count;
}

// 把 usize 加入当前状态集合，并同步维护长度、索引或等待关系。
pub(super) fn append_usize(out: &mut [u8], cursor: &mut usize, value: usize) {
    let mut digits = [0u8; 20];
    let len = write_usize_bytes(value, &mut digits);
    append_bytes(out, cursor, &digits[..len]);
}

// 把 two digits 加入当前状态集合，并同步维护长度、索引或等待关系。
pub(super) fn append_two_digits(out: &mut [u8], cursor: &mut usize, value: usize) {
    let tens = ((value / 10) % 10) as u8;
    let ones = (value % 10) as u8;
    let digits = [b'0' + tens, b'0' + ones];
    append_bytes(out, cursor, &digits);
}

// 把 hex usize 加入当前状态集合，并同步维护长度、索引或等待关系。
fn append_hex_usize(out: &mut [u8], cursor: &mut usize, value: usize, width: usize) {
    append_hex_u64(out, cursor, value as u64, width);
}

// 把 hex u64 加入当前状态集合，并同步维护长度、索引或等待关系。
fn append_hex_u64(out: &mut [u8], cursor: &mut usize, value: u64, width: usize) {
    let mut shift = width.saturating_sub(1).saturating_mul(4);
    let mut remaining = width;
    while remaining != 0 {
        let digit = ((value >> shift) & 0xf) as u8;
        let byte = if digit < 10 {
            b'0' + digit
        } else {
            b'a' + digit - 10
        };
        append_bytes(out, cursor, &[byte]);
        if shift >= 4 {
            shift -= 4;
        }
        remaining -= 1;
    }
}

// 写入 u64 bytes，同时集中处理短写、地址错误或输出失败。
fn write_u64_bytes(mut value: u64, out: &mut [u8; 20]) -> usize {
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

// 写入 usize bytes，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_usize_bytes(mut value: usize, out: &mut [u8; 20]) -> usize {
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

// 处理 current pid path matches 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn current_pid_path_matches(path: &[u8], suffix: &[u8]) -> bool {
    let mut expected = [0u8; 64];
    let mut cursor = 0usize;
    append_bytes(&mut expected, &mut cursor, b"/proc/");
    append_usize(&mut expected, &mut cursor, single_pid().value());
    append_bytes(&mut expected, &mut cursor, suffix);
    cursor == path.len() && cursor <= expected.len() && &expected[..cursor] == path
}

// 处理 live pid path matches 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn live_pid_path_matches(path: &[u8], suffix: &[u8]) -> bool {
    live_pid_snapshot_from_path(path, suffix).is_some()
}

// 处理 live pid snapshot from path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn live_pid_snapshot_from_path(
    path: &[u8],
    suffix: &[u8],
) -> Option<SingleProcSnapshot> {
    let pid = parse_live_proc_pid(path, suffix)?;
    single_proc_snapshot(pid)
}

// 解析 live proc pid 的原始字节或标志位，生成后续代码可直接使用的语义字段。
pub(super) fn parse_live_proc_pid(path: &[u8], suffix: &[u8]) -> Option<Pid> {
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
    let pid = Pid::new(value);
    single_proc_snapshot(pid).map(|_| pid)
}

// 解析 proc fd link with prefix 的原始字节或标志位，生成后续代码可直接使用的语义字段。
pub(super) fn parse_proc_fd_link_with_prefix(path: &[u8], prefix: &[u8]) -> Option<usize> {
    if !path.starts_with(prefix) || path.len() == prefix.len() {
        return None;
    }
    let mut value = 0usize;
    let mut index = prefix.len();
    while index < path.len() {
        let byte = path[index];
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((byte - b'0') as usize)?;
        index += 1;
    }
    if value < FD_TABLE_CAPACITY {
        Some(value)
    } else {
        None
    }
}

// 处理 proc fd link inode 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) const fn proc_fd_link_inode(fd: usize) -> u32 {
    VFS_BUILTIN_PROC_FD_LINK_INODE_BASE + fd as u32
}

// 处理 proc fdinfo inode 的文件资源，统一 fd 所有权、权限检查和错误返回。
const fn proc_fdinfo_inode(fd: usize) -> u32 {
    VFS_BUILTIN_PROC_FDINFO_FILE_INODE_BASE + fd as u32
}

// 处理 proc fdinfo identity 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn proc_fdinfo_identity(fd: usize, byte_len: usize) -> FileIdentity {
    FileIdentity::new(
        proc_fdinfo_inode(fd),
        byte_len as u64,
        false,
        VFS_BUILTIN_REG_MODE,
        1,
        blocks_for_len(byte_len),
        VfsNodeKind::RegularFile,
    )
}

// 读取 builtin bytes，并在结果进入VFS前完成边界和格式检查。
pub(super) fn read_builtin_bytes(bytes: &[u8], offset: u64, out: &mut [u8]) -> usize {
    let start = offset as usize;
    if start >= bytes.len() {
        return 0;
    }
    let count = core::cmp::min(out.len(), bytes.len() - start);
    out[..count].copy_from_slice(&bytes[start..start + count]);
    count
}

// 在用户空间和内核缓冲之间复制 link target，所有访问都经过地址边界校验。
pub fn copy_link_target(target: &[u8], out: &mut [u8]) -> usize {
    let count = core::cmp::min(target.len(), out.len());
    if count != 0 {
        out[..count].copy_from_slice(&target[..count]);
    }
    count
}

// fill_zeroes 是 VFS 的辅助函数，负责 fill zeroes 相关的状态更新或结果计算。
pub(super) fn fill_zeroes(out: &mut [u8]) {
    let mut index = 0usize;
    while index < out.len() {
        out[index] = 0;
        index += 1;
    }
}

// fill_urandom 是 VFS 的辅助函数，负责 fill urandom 相关的状态更新或结果计算。
pub(super) fn fill_urandom(offset: u64, out: &mut [u8]) {
    fill_pseudorandom(offset, out);
}

// builtin_dir_entry 是 VFS 的辅助函数，负责 builtin dir entry 相关的状态更新或结果计算。
pub(super) fn builtin_dir_entry(
    offset: u64,
    entries: &[(&[u8], VfsDirEntryKind)],
) -> Result<Option<VfsDirEntry>, VfsError> {
    let index = offset as usize;
    if index >= entries.len() {
        return Ok(None);
    }
    let (name, kind) = entries[index];
    VfsDirEntry::new(
        VFS_BUILTIN_PROC_DIR_INODE + index as u32 + 0x100,
        offset + 1,
        name,
        kind,
    )
    .map(Some)
}

// 引入 tests 子模块，将tests 相关逻辑从当前入口拆开。
#[cfg(test)]
mod tests {
    use super::*;

    // mqueue_sysctl_writes_update_kernel_limits 是 VFS 的辅助函数，负责 mqueue sysctl writes update kernel limits 相关的状态更新或结果计算。
    #[test]
    fn mqueue_sysctl_writes_update_kernel_limits() {
        message_queue_reset_limits();
        assert_eq!(
            write_proc_mqueue_sysctl_value(BuiltinNode::ProcSysFsMqueueQueuesMax, b"1\n"),
            Ok(2)
        );
        assert_eq!(message_queue_limit(), 1);
        assert_eq!(
            write_proc_mqueue_sysctl_value(BuiltinNode::ProcSysFsMqueueMsgMax, b"4"),
            Ok(1)
        );
        assert_eq!(message_queue_message_limit(), 4);
        assert_eq!(
            write_proc_mqueue_sysctl_value(BuiltinNode::ProcSysFsMqueueMsgsizeMax, b"4096\n"),
            Ok(5)
        );
        assert_eq!(message_queue_message_size_limit(), 4096);
        assert_eq!(
            write_proc_mqueue_sysctl_value(BuiltinNode::ProcSysFsMqueueQueuesMax, b"1x"),
            Err(VfsError::InvalidPath)
        );
        message_queue_reset_limits();
    }
}

fn padded_number(out: &mut [u8], cursor: &mut usize, value: usize) {
    let mut digits = [0; 20];
    let len = write_usize_bytes(value, &mut digits);
    append_bytes(out, cursor, &[b' '; 21][..21 - len]);
    append_bytes(out, cursor, &digits[..len]);
}

fn write_buddyinfo(out: &mut [u8]) -> usize {
    let mut cursor = 0;
    append_bytes(out, &mut cursor, b"Node 0, zone   Normal");
    for blocks in crate::core::mm::buddy::snapshot().blocks {
        padded_number(out, &mut cursor, blocks);
    }
    append_bytes(out, &mut cursor, b"\n");
    cursor
}

fn write_meminfo(out: &mut [u8]) -> usize {
    let stats = crate::core::mm::buddy::snapshot();
    let mut cursor = 0;
    let mut field = |key: &[u8], pages: usize| {
        append_bytes(out, &mut cursor, key);
        padded_number(out, &mut cursor, pages * (crate::core::mm::PAGE_SIZE / 1024));
        append_bytes(out, &mut cursor, b" kB\n");
    };
    field(b"MemTotal:", stats.total);
    field(b"MemFree:", stats.free);
    // No swap or reclaimable page cache in the managed arena.
    field(b"MemAvailable:", stats.free);
    field(b"Buffers:", 0);
    field(b"Cached:", 0);
    field(b"SwapTotal:", 0);
    field(b"SwapFree:", 0);
    cursor
}

// Keep every field at a stable offset even if its value gains a digit
// between two short reads. Values are sampled independently.
fn write_dualarch_stats(out: &mut [u8]) -> usize {
    use crate::core::{klog::LOG, metrics, time};
    use core::sync::atomic::Ordering::Relaxed;

    let mut cursor = 0;
    let mut field = |key: &[u8], value: usize| {
        append_bytes(out, &mut cursor, key);
        padded_number(out, &mut cursor, value);
        append_bytes(out, &mut cursor, b"\n");
    };
    let calls = &metrics::SYSCALLS;
    field(b"syscalls", calls.dispatched.value());
    field(b"negative_returns", calls.negative_returns.value());
    field(b"enosys", calls.unsupported.value());
    field(b"blocked", calls.blocked.value());
    field(b"yields", calls.yields.value());
    field(b"fork_requests", calls.forks.value());
    field(b"exec_requests", calls.execs.value());
    field(b"cache_hits", metrics::CACHE_HITS.value());
    field(b"cache_fills", metrics::CACHE_FILLS.value());
    field(b"cache_evictions", metrics::CACHE_EVICTIONS.value());
    field(b"block_errors", metrics::BLOCK_ERRORS.value());
    field(b"log_unread", LOG.unread());
    field(b"log_dropped_messages", LOG.dropped.load(Relaxed));
    field(b"log_overwritten_bytes", LOG.overwritten.load(Relaxed));
    field(b"timer_interrupts", time::timer_runtime_snapshot().interrupts());
    let frames = crate::core::mm::buddy::snapshot();
    field(b"frames_total", frames.total);
    field(b"frames_free", frames.free);
    field(b"frames_largest_run", frames.largest);
    field(b"frames_released", frames.released);
    field(b"buddy_splits", frames.splits);
    field(b"buddy_merges", frames.merges);
    field(b"buddy_batches", frames.batches);
    field(b"buddy_invalid_frees", frames.rejected);
    field(b"buddy_failures", frames.failures);
    field(b"frames_shared", frames.shared);
    field(b"cow_retains", frames.retains);
    field(b"cow_copies", frames.copies);
    cursor
}

#[cfg(test)]
mod metrics_tests {
    use super::*;

    #[test]
    fn stats_are_listed_read_only_and_support_offset_reads() {
        let mounts = VfsMountTable::new();
        let path = VfsPath::new(b"/proc/dualarch").unwrap();
        let entry = proc_root_dir_entry(11).unwrap().unwrap();
        assert_eq!(entry.name(), b"dualarch");
        assert_eq!(entry.next_offset(), 12);
        assert!(builtin_open(path, OpenOptions::from_linux_flags(1).unwrap(), &mounts).is_err());
        let file = builtin_open(path, OpenOptions::from_linux_flags(0).unwrap(), &mounts)
            .unwrap().unwrap();
        assert_eq!(builtin_path_for_open_file(file), Some(path.bytes()));
        let len = file.identity().byte_len();
        let mut out = [0; 8];
        assert_eq!(builtin_read_at(file, &mounts, 0, &mut out), Some(Ok(8)));
        assert_eq!(&out, b"syscalls");
        assert_eq!(builtin_read_at(file, &mounts, len - 1, &mut out), Some(Ok(1)));
        assert_eq!(out[0], b'\n');
        assert_eq!(builtin_read_at(file, &mounts, len, &mut out), Some(Ok(0)));
    }
}
