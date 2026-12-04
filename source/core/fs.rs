//! Shared read-only rootfs and VFS gateway.

// 引入 ext4 子模块，将ext4 相关逻辑从当前入口拆开。
pub mod ext4;
// 引入 fd 子模块，将fd 相关逻辑从当前入口拆开。
pub mod fd;
// 引入 page_cache 子模块，将page_cache 相关逻辑从当前入口拆开。
pub mod page_cache;
// 引入 stat 子模块，将stat 相关逻辑从当前入口拆开。
pub mod stat;
// 引入 vfs 子模块，将vfs 相关逻辑从当前入口拆开。
pub mod vfs;

pub use fd::{
    seek_offset, EpollEvent, EpollInterest, EpollTable, EventFdTable, FdError, FdTable,
    FileFlockWaitKey, FileRecordLock, FileRecordLockRequest, FileRecordLockType,
    FileRecordLockWaitKey, FlockOperation, InotifyTable, MessageQueueAttributes,
    MessageQueueCreateAttr, MessageQueueNotification, MessageQueueReceiveResult,
    MessageQueueSendResult, MessageQueueTable, OpenFileDescription, OpenFileTable, OpenOptions,
    OpenOptionsError, PipeTable, SignalFdRecord, SignalFdTable, SocketAddress, SocketBooleanOption,
    SocketDomain, SocketEndpoint, SocketInfo, SocketIntegerOption, SocketLinger,
    SocketPeerCredentials, SocketReceiveMode, SocketReceiveResult, SocketShutdown, SocketTable,
    SocketType, SocketUnixAddress, TimerFdSpec, TimerFdTable, EPOLL_INTEREST_CAPACITY,
    INOTIFY_EVENT_HEADER_SIZE, INOTIFY_SUPPORTED_MASK, INOTIFY_WATCH_MASK, IN_ACCESS, IN_ATTRIB,
    IN_CLOSE_NOWRITE, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_DONT_FOLLOW,
    IN_EXCL_UNLINK, IN_IGNORED, IN_ISDIR, IN_MASK_ADD, IN_MASK_CREATE, IN_MODIFY, IN_MOVED_FROM,
    IN_MOVED_TO, IN_MOVE_SELF, IN_ONESHOT, IN_ONLYDIR, IN_OPEN, IN_Q_OVERFLOW, MQ_MESSAGE_SIZE_MAX,
    OPEN_FLAG_NONBLOCK, PIPE_ATOMIC_WRITE_BYTES, PIPE_BUFFER_BYTES, SIGNALFD_SIGINFO_SIZE,
    SOCKET_BIND_DEVICE_BYTES, SOCKET_PACKET_BYTES, SOCKET_TIMEVAL_BYTES, SOCKET_UNIX_PATH_BYTES,
};
pub use page_cache::{FilePageCache, FilePageCacheKey, FILE_PAGE_CACHE_PAGE_BYTES};
pub use stat::{encode_linux_stat, StatEncodingError, LINUX_STAT_SIZE};
pub use vfs::{
    builtin_dir_entry_at, builtin_directory_uses_overlay_entries, builtin_ioctl,
    builtin_is_proc_cmdline, builtin_is_proc_fd_dir, builtin_is_proc_fdinfo_dir, builtin_open,
    builtin_path_for_open_file, builtin_read_at, builtin_readlink, builtin_stat, builtin_stat_open,
    builtin_user_output_fd, builtin_write, copy_link_target, proc_cmdline_open_description,
    proc_cmdline_stat, proc_cmdline_stat_open, proc_exe_link_matches, proc_exe_link_stat,
    proc_fd_dir_entry, proc_fd_link_number, proc_fd_link_stat, proc_fdinfo_dir_entry,
    proc_fdinfo_fd_from_inode, proc_fdinfo_open_description, proc_fdinfo_stat,
    proc_maps_open_description, proc_pid_generated_read_at, proc_pid_generated_stat,
    proc_pid_generated_stat_open, resolve_path, stdio_terminal_ioctl, FileIdentity,
    MmapFileBacking, MountedRootfs, NoSyscallVfs, OpenResolveFlags, SyscallVfs, VfsDirEntry,
    VfsDirEntryKind, VfsError, VfsIoctl, VfsMountRecord, VfsMountTable, VfsNodeKind, VfsPath,
    VfsPathBuffer, VfsReadResult, VfsRuntimeError, VfsStat, VfsTimestamp, VfsXattrSetMode,
    WritableOverlay, FIONBIO_REQUEST, FIONREAD_REQUEST, SIOCGIFADDR_REQUEST,
    SIOCGIFBRDADDR_REQUEST, SIOCGIFCONF_REQUEST, SIOCGIFDSTADDR_REQUEST, SIOCGIFFLAGS_REQUEST,
    SIOCGIFHWADDR_REQUEST, SIOCGIFINDEX_REQUEST, SIOCGIFMAP_REQUEST, SIOCGIFMTU_REQUEST,
    SIOCGIFNAME_REQUEST, SIOCGIFNETMASK_REQUEST, SIOCGIFPFLAGS_REQUEST, SIOCGIFTXQLEN_REQUEST,
    SIOCOUTQNSD_REQUEST, TIOCGWINSZ_REQUEST, TIOCOUTQ_REQUEST, VFS_ACCESS_R_OK, VFS_ACCESS_W_OK,
    VFS_ACCESS_X_OK, VFS_MOUNT_CAPACITY, VFS_NAME_MAX, VFS_OVERLAY_DIR_CAPACITY,
    VFS_OVERLAY_XATTR_VALUE_MAX, VFS_PATH_MAX,
};
