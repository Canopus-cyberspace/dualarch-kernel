//! Fixed process fd tables and system-wide open-file-description ownership.

use super::vfs::{FileIdentity, VfsNodeKind, VfsPathBuffer};

// 引入 epoll 子模块，将epoll 相关逻辑从当前入口拆开。
mod epoll;
// 引入 eventfd 子模块，将eventfd 相关逻辑从当前入口拆开。
mod eventfd;
// 引入 inotify 子模块，将inotify 相关逻辑从当前入口拆开。
mod inotify;
// 引入 mqueue 子模块，将mqueue 相关逻辑从当前入口拆开。
mod mqueue;
// 引入 pipe 子模块，将pipe 相关逻辑从当前入口拆开。
mod pipe;
// 引入 signalfd 子模块，将signalfd 相关逻辑从当前入口拆开。
mod signalfd;
// 引入 socket 子模块，将socket 相关逻辑从当前入口拆开。
mod socket;
// 引入 timerfd 子模块，将timerfd 相关逻辑从当前入口拆开。
mod timerfd;

pub use epoll::{EpollEvent, EpollInterest, EpollTable};
pub use eventfd::EventFdTable;
pub use inotify::{
    InotifyTable, INOTIFY_EVENT_HEADER_SIZE, INOTIFY_SUPPORTED_MASK, INOTIFY_WATCH_MASK, IN_ACCESS,
    IN_ATTRIB, IN_CLOSE_NOWRITE, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_DELETE_SELF,
    IN_DONT_FOLLOW, IN_EXCL_UNLINK, IN_IGNORED, IN_ISDIR, IN_MASK_ADD, IN_MASK_CREATE, IN_MODIFY,
    IN_MOVED_FROM, IN_MOVED_TO, IN_MOVE_SELF, IN_ONESHOT, IN_ONLYDIR, IN_OPEN, IN_Q_OVERFLOW,
};
pub use mqueue::{
    message_queue_limit, message_queue_message_limit, message_queue_message_size_limit,
    message_queue_reset_limits, message_queue_set_limit, message_queue_set_message_limit,
    message_queue_set_message_size_limit, MessageQueueAttributes, MessageQueueCreateAttr,
    MessageQueueNotification, MessageQueueReceiveResult, MessageQueueSendResult, MessageQueueTable,
    MQ_MESSAGES_PER_QUEUE, MQ_MESSAGE_SIZE_MAX,
};
pub use pipe::PipeTable;
pub use signalfd::{SignalFdRecord, SignalFdTable, SIGNALFD_SIGINFO_SIZE};
pub use socket::{
    SocketAddress, SocketBooleanOption, SocketDomain, SocketEndpoint, SocketInfo,
    SocketIntegerOption, SocketLinger, SocketPeerCredentials, SocketReceiveMode,
    SocketReceiveResult, SocketShutdown, SocketTable, SocketType, SocketUnixAddress,
    SOCKET_BIND_DEVICE_BYTES, SOCKET_PACKET_BYTES, SOCKET_TIMEVAL_BYTES, SOCKET_UNIX_PATH_BYTES,
};
pub use timerfd::{TimerFdSpec, TimerFdTable};

// FD_TABLE_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const FD_TABLE_CAPACITY: usize = 512;
// OPEN_FILE_TABLE_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const OPEN_FILE_TABLE_CAPACITY: usize = 1024;
// FIRST_VFS_FD 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const FIRST_VFS_FD: usize = 3;
// PIPE_TABLE_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const PIPE_TABLE_CAPACITY: usize = 128;
// EVENTFD_TABLE_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const EVENTFD_TABLE_CAPACITY: usize = 16;
// TIMERFD_TABLE_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const TIMERFD_TABLE_CAPACITY: usize = 16;
// EPOLL_TABLE_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const EPOLL_TABLE_CAPACITY: usize = 16;
// EPOLL_INTEREST_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const EPOLL_INTEREST_CAPACITY: usize = 64;
// SIGNALFD_TABLE_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGNALFD_TABLE_CAPACITY: usize = 16;
// INOTIFY_TABLE_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const INOTIFY_TABLE_CAPACITY: usize = 16;
// MESSAGE_QUEUE_TABLE_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const MESSAGE_QUEUE_TABLE_CAPACITY: usize = 16;
// SOCKET_TABLE_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SOCKET_TABLE_CAPACITY: usize = 32;
// PIPE_ATOMIC_WRITE_BYTES 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const PIPE_ATOMIC_WRITE_BYTES: usize = 4096;
// PIPE_BUFFER_BYTES 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const PIPE_BUFFER_BYTES: usize = 64 * 1024;

// 在用户空间和内核缓冲之间复制 from ring，所有访问都经过地址边界校验。
fn copy_from_ring<const N: usize>(ring: &[u8; N], start: usize, out: &mut [u8]) {
    let first = core::cmp::min(out.len(), N - start);
    out[..first].copy_from_slice(&ring[start..start + first]);
    let remaining = out.len() - first;
    if remaining != 0 {
        out[first..].copy_from_slice(&ring[..remaining]);
    }
}

// 在用户空间和内核缓冲之间复制 to ring，所有访问都经过地址边界校验。
fn copy_to_ring<const N: usize>(ring: &mut [u8; N], start: usize, input: &[u8]) {
    let first = core::cmp::min(input.len(), N - start);
    ring[start..start + first].copy_from_slice(&input[..first]);
    let remaining = input.len() - first;
    if remaining != 0 {
        ring[..remaining].copy_from_slice(&input[first..]);
    }
}

// advance_ring_index 是 文件描述符层 的辅助函数，负责 advance ring index 相关的状态更新或结果计算。
const fn advance_ring_index<const N: usize>(index: usize, by: usize) -> usize {
    (index + by) % N
}

// O_ACCMODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const O_ACCMODE: usize = 0x3;
// O_WRONLY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const O_WRONLY: usize = 0x1;
// O_RDWR 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const O_RDWR: usize = 0x2;
// O_CREAT 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const O_CREAT: usize = 0x40;
// O_EXCL 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const O_EXCL: usize = 0x80;
// O_NOCTTY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const O_NOCTTY: usize = 0x100;
// O_TRUNC 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const O_TRUNC: usize = 0x200;
// O_APPEND 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const O_APPEND: usize = 0x400;
// O_NONBLOCK 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const O_NONBLOCK: usize = 0x800;
// O_LARGEFILE 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const O_LARGEFILE: usize = 0x8000;
// O_DIRECTORY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const O_DIRECTORY: usize = 0x1_0000;
// O_NOFOLLOW 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const O_NOFOLLOW: usize = 0x2_0000;
// O_CLOEXEC 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const O_CLOEXEC: usize = 0x8_0000;
// SUPPORTED_OPEN_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const SUPPORTED_OPEN_FLAGS: usize = O_ACCMODE
    | O_CREAT
    | O_EXCL
    | O_NOCTTY
    | O_TRUNC
    | O_APPEND
    | O_NONBLOCK
    | O_LARGEFILE
    | O_DIRECTORY
    | O_NOFOLLOW
    | O_CLOEXEC;
// OPEN_FLAG_NONBLOCK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub const OPEN_FLAG_NONBLOCK: usize = O_NONBLOCK;
// PIPE_INODE_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const PIPE_INODE_BASE: u32 = 0x9000_0000;
// EVENTFD_INODE_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const EVENTFD_INODE_BASE: u32 = 0xa000_0000;
// TIMERFD_INODE_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const TIMERFD_INODE_BASE: u32 = 0xa100_0000;
// EPOLL_INODE_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const EPOLL_INODE_BASE: u32 = 0xa200_0000;
// SIGNALFD_INODE_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const SIGNALFD_INODE_BASE: u32 = 0xa300_0000;
// INOTIFY_INODE_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const INOTIFY_INODE_BASE: u32 = 0xa400_0000;
// MESSAGE_QUEUE_INODE_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const MESSAGE_QUEUE_INODE_BASE: u32 = 0xa500_0000;
// PIDFD_INODE_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const PIDFD_INODE_BASE: u32 = 0xa600_0000;
// SOCKET_INODE_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const SOCKET_INODE_BASE: u32 = 0xa700_0000;
// PIDFD_MAX_PID 固定长度或数量边界，相关检查统一引用这个约束。
pub const PIDFD_MAX_PID: usize = (u32::MAX - PIDFD_INODE_BASE) as usize;
// PIPE_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const PIPE_MODE: u16 = 0o010600;
// EVENTFD_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const EVENTFD_MODE: u16 = 0o020600;
// TIMERFD_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const TIMERFD_MODE: u16 = 0o020600;
// EPOLL_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const EPOLL_MODE: u16 = 0o020600;
// SIGNALFD_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const SIGNALFD_MODE: u16 = 0o020600;
// INOTIFY_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const INOTIFY_MODE: u16 = 0o020600;
// MESSAGE_QUEUE_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const MESSAGE_QUEUE_MODE: u16 = 0o020600;
// PIDFD_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const PIDFD_MODE: u16 = 0o020600;
// SOCKET_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const SOCKET_MODE: u16 = 0o140600;

// OpenOptions 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenOptions {
    readable: bool,
    writable: bool,
    create: bool,
    exclusive: bool,
    truncate: bool,
    append: bool,
    nonblocking: bool,
    directory_required: bool,
    no_follow: bool,
    close_on_exec: bool,
}

// 集中实现 OpenOptions 的方法，确保字段不变量只在类型内部被维护。
impl OpenOptions {
    // 构造 from linux flags 对应值，并在入口处建立字段之间的不变量。
    pub const fn from_linux_flags(flags: usize) -> Result<Self, OpenOptionsError> {
        if flags & !SUPPORTED_OPEN_FLAGS != 0 {
            return Err(OpenOptionsError::UnsupportedFlags);
        }
        let access = flags & O_ACCMODE;

        Ok(Self {
            readable: access != O_WRONLY,
            writable: access == O_WRONLY || access == O_RDWR,
            create: flags & O_CREAT != 0,
            exclusive: flags & O_EXCL != 0,
            truncate: flags & O_TRUNC != 0,
            append: flags & O_APPEND != 0,
            nonblocking: flags & O_NONBLOCK != 0,
            directory_required: flags & O_DIRECTORY != 0,
            no_follow: flags & O_NOFOLLOW != 0,
            close_on_exec: flags & O_CLOEXEC != 0,
        })
    }

    // 返回 readable 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn readable(self) -> bool {
        self.readable
    }

    // 返回 writable 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn writable(self) -> bool {
        self.writable
    }

    // 返回 create 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn create(self) -> bool {
        self.create
    }

    // 返回 exclusive 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn exclusive(self) -> bool {
        self.exclusive
    }

    // 返回 truncate 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn truncate(self) -> bool {
        self.truncate
    }

    // 返回 append 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn append(self) -> bool {
        self.append
    }

    // 返回 nonblocking 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn nonblocking(self) -> bool {
        self.nonblocking
    }

    // 返回 directory required 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn directory_required(self) -> bool {
        self.directory_required
    }

    // 返回 no follow 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn no_follow(self) -> bool {
        self.no_follow
    }

    // 返回 close on exec 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn close_on_exec(self) -> bool {
        self.close_on_exec
    }

    // set_close_on_exec 是 文件描述符层 的辅助函数，负责 set close on exec 相关的状态更新或结果计算。
    pub fn set_close_on_exec(&mut self, close_on_exec: bool) {
        self.close_on_exec = close_on_exec;
    }
}

// OpenOptionsError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenOptionsError {
    ReadOnlyFilesystem,
    UnsupportedFlags,
}

// OpenFileDescription 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenFileDescription {
    identity: FileIdentity,
    offset: u64,
    readable: bool,
    writable: bool,
    append: bool,
    nonblocking: bool,
    user_output_fd: Option<usize>,
    path: Option<VfsPathBuffer>,
}

// 集中实现 OpenFileDescription 的方法，确保字段不变量只在类型内部被维护。
impl OpenFileDescription {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(identity: FileIdentity) -> Self {
        Self {
            identity,
            offset: 0,
            readable: true,
            writable: false,
            append: false,
            nonblocking: false,
            user_output_fd: None,
            path: None,
        }
    }

    // 构造 with options 对应值，并在入口处建立字段之间的不变量。
    pub const fn with_options(identity: FileIdentity, options: OpenOptions) -> Self {
        Self {
            identity,
            offset: 0,
            readable: options.readable(),
            writable: options.writable(),
            append: options.append(),
            nonblocking: options.nonblocking(),
            user_output_fd: None,
            path: None,
        }
    }

    // 构造 with path options 对应值，并在入口处建立字段之间的不变量。
    pub const fn with_path_options(
        identity: FileIdentity,
        options: OpenOptions,
        path: VfsPathBuffer,
    ) -> Self {
        Self {
            identity,
            offset: 0,
            readable: options.readable(),
            writable: options.writable(),
            append: options.append(),
            nonblocking: options.nonblocking(),
            user_output_fd: None,
            path: Some(path),
        }
    }

    // user_output 是 文件描述符层 的辅助函数，负责 user output 相关的状态更新或结果计算。
    pub const fn user_output(fd: usize) -> Self {
        Self {
            identity: FileIdentity::new(0, 0, false, 0o020666, 1, 0, VfsNodeKind::CharacterDevice),
            offset: 0,
            readable: false,
            writable: true,
            append: false,
            nonblocking: false,
            user_output_fd: Some(fd),
            path: None,
        }
    }

    // user_input 是 文件描述符层 的辅助函数，负责 user input 相关的状态更新或结果计算。
    pub const fn user_input() -> Self {
        Self {
            identity: FileIdentity::new(0, 0, false, 0o020444, 1, 0, VfsNodeKind::CharacterDevice),
            offset: 0,
            readable: true,
            writable: false,
            append: false,
            nonblocking: false,
            user_output_fd: None,
            path: None,
        }
    }

    // pipe_reader 是 文件描述符层 的辅助函数，负责 pipe reader 相关的状态更新或结果计算。
    pub const fn pipe_reader(pipe_id: usize, nonblocking: bool) -> Self {
        Self {
            identity: FileIdentity::new(
                PIPE_INODE_BASE + pipe_id as u32,
                0,
                false,
                PIPE_MODE,
                1,
                0,
                VfsNodeKind::Fifo,
            ),
            offset: 0,
            readable: true,
            writable: false,
            append: false,
            nonblocking,
            user_output_fd: None,
            path: None,
        }
    }

    // pipe_writer 是 文件描述符层 的辅助函数，负责 pipe writer 相关的状态更新或结果计算。
    pub const fn pipe_writer(pipe_id: usize, nonblocking: bool) -> Self {
        Self {
            identity: FileIdentity::new(
                PIPE_INODE_BASE + pipe_id as u32,
                0,
                false,
                PIPE_MODE,
                1,
                0,
                VfsNodeKind::Fifo,
            ),
            offset: 0,
            readable: false,
            writable: true,
            append: false,
            nonblocking,
            user_output_fd: None,
            path: None,
        }
    }

    // 处理 eventfd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    pub const fn eventfd(eventfd_id: usize, nonblocking: bool) -> Self {
        Self {
            identity: FileIdentity::new(
                EVENTFD_INODE_BASE + eventfd_id as u32,
                0,
                false,
                EVENTFD_MODE,
                1,
                0,
                VfsNodeKind::CharacterDevice,
            ),
            offset: 0,
            readable: true,
            writable: true,
            append: false,
            nonblocking,
            user_output_fd: None,
            path: None,
        }
    }

    // 处理 timerfd 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    pub const fn timerfd(timerfd_id: usize, nonblocking: bool) -> Self {
        Self {
            identity: FileIdentity::new(
                TIMERFD_INODE_BASE + timerfd_id as u32,
                0,
                false,
                TIMERFD_MODE,
                1,
                0,
                VfsNodeKind::CharacterDevice,
            ),
            offset: 0,
            readable: true,
            writable: false,
            append: false,
            nonblocking,
            user_output_fd: None,
            path: None,
        }
    }

    // epoll 是 文件描述符层 的辅助函数，负责 epoll 相关的状态更新或结果计算。
    pub const fn epoll(epoll_id: usize) -> Self {
        Self {
            identity: FileIdentity::new(
                EPOLL_INODE_BASE + epoll_id as u32,
                0,
                false,
                EPOLL_MODE,
                1,
                0,
                VfsNodeKind::CharacterDevice,
            ),
            offset: 0,
            readable: true,
            writable: false,
            append: false,
            nonblocking: false,
            user_output_fd: None,
            path: None,
        }
    }

    // 维护 signalfd 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub const fn signalfd(signalfd_id: usize, nonblocking: bool) -> Self {
        Self {
            identity: FileIdentity::new(
                SIGNALFD_INODE_BASE + signalfd_id as u32,
                0,
                false,
                SIGNALFD_MODE,
                1,
                0,
                VfsNodeKind::CharacterDevice,
            ),
            offset: 0,
            readable: true,
            writable: true,
            append: false,
            nonblocking,
            user_output_fd: None,
            path: None,
        }
    }

    // inotify 是 文件描述符层 的辅助函数，负责 inotify 相关的状态更新或结果计算。
    pub const fn inotify(inotify_id: usize, nonblocking: bool) -> Self {
        Self {
            identity: FileIdentity::new(
                INOTIFY_INODE_BASE + inotify_id as u32,
                0,
                false,
                INOTIFY_MODE,
                1,
                0,
                VfsNodeKind::CharacterDevice,
            ),
            offset: 0,
            readable: true,
            writable: false,
            append: false,
            nonblocking,
            user_output_fd: None,
            path: None,
        }
    }

    // message_queue 是 文件描述符层 的辅助函数，负责 message queue 相关的状态更新或结果计算。
    pub const fn message_queue(
        queue_id: usize,
        readable: bool,
        writable: bool,
        nonblocking: bool,
    ) -> Self {
        Self {
            identity: FileIdentity::new(
                MESSAGE_QUEUE_INODE_BASE + queue_id as u32,
                0,
                false,
                MESSAGE_QUEUE_MODE,
                1,
                0,
                VfsNodeKind::CharacterDevice,
            ),
            offset: 0,
            readable,
            writable,
            append: false,
            nonblocking,
            user_output_fd: None,
            path: None,
        }
    }

    // 处理 pidfd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    pub const fn pidfd(pid: usize, nonblocking: bool) -> Self {
        Self {
            identity: FileIdentity::new(
                PIDFD_INODE_BASE + pid as u32,
                0,
                false,
                PIDFD_MODE,
                1,
                0,
                VfsNodeKind::CharacterDevice,
            ),
            offset: 0,
            readable: true,
            writable: false,
            append: false,
            nonblocking,
            user_output_fd: None,
            path: None,
        }
    }

    // socket 是 文件描述符层 的辅助函数，负责 socket 相关的状态更新或结果计算。
    pub const fn socket(socket_id: usize, nonblocking: bool) -> Self {
        Self {
            identity: FileIdentity::new(
                SOCKET_INODE_BASE + socket_id as u32,
                0,
                false,
                SOCKET_MODE,
                1,
                0,
                VfsNodeKind::CharacterDevice,
            ),
            offset: 0,
            readable: true,
            writable: true,
            append: false,
            nonblocking,
            user_output_fd: None,
            path: None,
        }
    }

    // 返回 identity 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn identity(self) -> FileIdentity {
        self.identity
    }

    // 返回 offset 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn offset(self) -> u64 {
        self.offset
    }

    // 返回 is directory 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_directory(self) -> bool {
        matches!(self.identity.kind(), VfsNodeKind::Directory)
    }

    // 返回 is regular 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_regular(self) -> bool {
        matches!(self.identity.kind(), VfsNodeKind::RegularFile)
    }

    // 返回 is pipe 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_pipe(self) -> bool {
        matches!(self.identity.kind(), VfsNodeKind::Fifo)
            && self.identity.inode() >= PIPE_INODE_BASE
            && self.identity.inode() < PIPE_INODE_BASE + PIPE_TABLE_CAPACITY as u32
    }

    // 返回 pipe id 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pipe_id(self) -> Option<usize> {
        if self.is_pipe() {
            Some((self.identity.inode() - PIPE_INODE_BASE) as usize)
        } else {
            None
        }
    }

    // 返回 is eventfd 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_eventfd(self) -> bool {
        matches!(self.identity.kind(), VfsNodeKind::CharacterDevice)
            && self.identity.inode() >= EVENTFD_INODE_BASE
            && self.identity.inode() < EVENTFD_INODE_BASE + EVENTFD_TABLE_CAPACITY as u32
    }

    // 返回 eventfd id 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn eventfd_id(self) -> Option<usize> {
        if self.is_eventfd() {
            Some((self.identity.inode() - EVENTFD_INODE_BASE) as usize)
        } else {
            None
        }
    }

    // 返回 is timerfd 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_timerfd(self) -> bool {
        matches!(self.identity.kind(), VfsNodeKind::CharacterDevice)
            && self.identity.inode() >= TIMERFD_INODE_BASE
            && self.identity.inode() < TIMERFD_INODE_BASE + TIMERFD_TABLE_CAPACITY as u32
    }

    // 返回 timerfd id 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn timerfd_id(self) -> Option<usize> {
        if self.is_timerfd() {
            Some((self.identity.inode() - TIMERFD_INODE_BASE) as usize)
        } else {
            None
        }
    }

    // 返回 is epoll 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_epoll(self) -> bool {
        matches!(self.identity.kind(), VfsNodeKind::CharacterDevice)
            && self.identity.inode() >= EPOLL_INODE_BASE
            && self.identity.inode() < EPOLL_INODE_BASE + EPOLL_TABLE_CAPACITY as u32
    }

    // 返回 epoll id 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn epoll_id(self) -> Option<usize> {
        if self.is_epoll() {
            Some((self.identity.inode() - EPOLL_INODE_BASE) as usize)
        } else {
            None
        }
    }

    // 返回 is signalfd 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_signalfd(self) -> bool {
        matches!(self.identity.kind(), VfsNodeKind::CharacterDevice)
            && self.identity.inode() >= SIGNALFD_INODE_BASE
            && self.identity.inode() < SIGNALFD_INODE_BASE + SIGNALFD_TABLE_CAPACITY as u32
    }

    // 返回 signalfd id 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn signalfd_id(self) -> Option<usize> {
        if self.is_signalfd() {
            Some((self.identity.inode() - SIGNALFD_INODE_BASE) as usize)
        } else {
            None
        }
    }

    // 返回 is inotify 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_inotify(self) -> bool {
        matches!(self.identity.kind(), VfsNodeKind::CharacterDevice)
            && self.identity.inode() >= INOTIFY_INODE_BASE
            && self.identity.inode() < INOTIFY_INODE_BASE + INOTIFY_TABLE_CAPACITY as u32
    }

    // 返回 inotify id 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn inotify_id(self) -> Option<usize> {
        if self.is_inotify() {
            Some((self.identity.inode() - INOTIFY_INODE_BASE) as usize)
        } else {
            None
        }
    }

    // 返回 is message queue 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_message_queue(self) -> bool {
        matches!(self.identity.kind(), VfsNodeKind::CharacterDevice)
            && self.identity.inode() >= MESSAGE_QUEUE_INODE_BASE
            && self.identity.inode()
                < MESSAGE_QUEUE_INODE_BASE + MESSAGE_QUEUE_TABLE_CAPACITY as u32
    }

    // 返回 message queue id 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn message_queue_id(self) -> Option<usize> {
        if self.is_message_queue() {
            Some((self.identity.inode() - MESSAGE_QUEUE_INODE_BASE) as usize)
        } else {
            None
        }
    }

    // 返回 is pidfd 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_pidfd(self) -> bool {
        matches!(self.identity.kind(), VfsNodeKind::CharacterDevice)
            && self.identity.inode() >= PIDFD_INODE_BASE
    }

    // 返回 pidfd pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pidfd_pid(self) -> Option<usize> {
        if self.is_pidfd() {
            Some((self.identity.inode() - PIDFD_INODE_BASE) as usize)
        } else {
            None
        }
    }

    // 返回 is socket 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_socket(self) -> bool {
        matches!(self.identity.kind(), VfsNodeKind::CharacterDevice)
            && self.identity.inode() >= SOCKET_INODE_BASE
            && self.identity.inode() < SOCKET_INODE_BASE + SOCKET_TABLE_CAPACITY as u32
    }

    // 返回 socket id 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn socket_id(self) -> Option<usize> {
        if self.is_socket() {
            Some((self.identity.inode() - SOCKET_INODE_BASE) as usize)
        } else {
            None
        }
    }

    // 返回 readable 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn readable(self) -> bool {
        self.readable
    }

    // 返回 writable 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn writable(self) -> bool {
        self.writable
    }

    // 返回 append 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn append(self) -> bool {
        self.append
    }

    // 返回 nonblocking 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn nonblocking(self) -> bool {
        self.nonblocking
    }

    // 返回 status flags 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn status_flags(self) -> usize {
        let access = if self.readable && self.writable {
            O_RDWR
        } else if self.writable {
            O_WRONLY
        } else {
            0
        };
        let append = if self.append { O_APPEND } else { 0 };
        let nonblocking = if self.nonblocking { O_NONBLOCK } else { 0 };
        access | append | nonblocking
    }

    // 返回 user output fd 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn user_output_fd(self) -> Option<usize> {
        self.user_output_fd
    }

    // 返回 path 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn path(self) -> Option<VfsPathBuffer> {
        self.path
    }

    // set_offset 是 文件描述符层 的辅助函数，负责 set offset 相关的状态更新或结果计算。
    pub fn set_offset(&mut self, offset: u64) {
        self.offset = offset;
    }

    // set_status_flags 是 文件描述符层 的辅助函数，负责 set status flags 相关的状态更新或结果计算。
    pub fn set_status_flags(&mut self, flags: usize) {
        self.append = flags & O_APPEND != 0;
        self.nonblocking = flags & O_NONBLOCK != 0;
    }

    // replace_vfs_backing 是 文件描述符层 的辅助函数，负责 replace vfs backing 相关的状态更新或结果计算。
    pub fn replace_vfs_backing(&mut self, replacement: OpenFileDescription) {
        self.identity = replacement.identity();
        self.path = replacement.path();
    }

    // advance_offset 是 文件描述符层 的辅助函数，负责 advance offset 相关的状态更新或结果计算。
    pub fn advance_offset(&mut self, bytes: usize) -> Result<u64, FdError> {
        let next = self
            .offset
            .checked_add(bytes as u64)
            .ok_or(FdError::InvalidOffset)?;
        self.offset = next;
        Ok(next)
    }
}

// FdError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FdError {
    AlreadyConnected,
    BadFileDescriptor,
    BrokenPipe,
    ConnectionRefused,
    Exists,
    IllegalSeek,
    InvalidOffset,
    MessageSize,
    NoEntry,
    NoSpace,
    NotConnected,
    NotDirectory,
    NotRegularFile,
    NotSupported,
    PermissionDenied,
    ResourceBusy,
    TableFull,
    WouldBlock,
}

// FlockOperation 列出文件描述符层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlockOperation {
    Shared,
    Exclusive,
    Unlock,
}

// FileRecordLockType 列出文件描述符层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileRecordLockType {
    Read,
    Write,
    Unlock,
}

// FileRecordLockRequest 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileRecordLockRequest {
    lock_type: FileRecordLockType,
    whence: usize,
    start: i64,
    len: i64,
}

// 集中实现 FileRecordLockRequest 的方法，确保字段不变量只在类型内部被维护。
impl FileRecordLockRequest {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(lock_type: FileRecordLockType, whence: usize, start: i64, len: i64) -> Self {
        Self {
            lock_type,
            whence,
            start,
            len,
        }
    }

    // 返回 lock type 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn lock_type(self) -> FileRecordLockType {
        self.lock_type
    }

    // 返回 whence 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn whence(self) -> usize {
        self.whence
    }

    // 返回 start 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn start(self) -> i64 {
        self.start
    }

    // 返回 len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn len(self) -> i64 {
        self.len
    }
}

// FileRecordLock 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileRecordLock {
    lock_type: FileRecordLockType,
    start: u64,
    len: u64,
    owner_pid: usize,
}

// 集中实现 FileRecordLock 的方法，确保字段不变量只在类型内部被维护。
impl FileRecordLock {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    const fn new(lock_type: FileRecordLockType, start: u64, len: u64, owner_pid: usize) -> Self {
        Self {
            lock_type,
            start,
            len,
            owner_pid,
        }
    }

    // 返回 lock type 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn lock_type(self) -> FileRecordLockType {
        self.lock_type
    }

    // 返回 start 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn start(self) -> u64 {
        self.start
    }

    // 返回 len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn len(self) -> u64 {
        self.len
    }

    // 返回 owner pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn owner_pid(self) -> usize {
        self.owner_pid
    }
}

// FileRecordLockWaitKey 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileRecordLockWaitKey {
    inode: usize,
    kind: usize,
}

// 集中实现 FileRecordLockWaitKey 的方法，确保字段不变量只在类型内部被维护。
impl FileRecordLockWaitKey {
    // 构造 from identity 对应值，并在入口处建立字段之间的不变量。
    const fn from_identity(identity: FileIdentity) -> Self {
        Self {
            inode: identity.inode() as usize,
            kind: file_kind_wait_key(identity.kind()),
        }
    }

    // 返回 inode 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn inode(self) -> usize {
        self.inode
    }

    // 返回 kind 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn kind(self) -> usize {
        self.kind
    }
}

// FileFlockWaitKey 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileFlockWaitKey {
    inode: usize,
    kind: usize,
}

// 集中实现 FileFlockWaitKey 的方法，确保字段不变量只在类型内部被维护。
impl FileFlockWaitKey {
    // 构造 from identity 对应值，并在入口处建立字段之间的不变量。
    pub const fn from_identity(identity: FileIdentity) -> Self {
        Self {
            inode: identity.inode() as usize,
            kind: file_kind_wait_key(identity.kind()),
        }
    }

    // 返回 inode 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn inode(self) -> usize {
        self.inode
    }

    // 返回 kind 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn kind(self) -> usize {
        self.kind
    }
}

// FlockState 表示 文件描述符层 的状态机阶段，避免用裸整数传递流程状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FlockState {
    Shared,
    Exclusive,
}

// 集中实现 FlockState 的方法，确保字段不变量只在类型内部被维护。
impl FlockState {
    // 构造 from operation 对应值，并在入口处建立字段之间的不变量。
    const fn from_operation(operation: FlockOperation) -> Option<Self> {
        match operation {
            FlockOperation::Shared => Some(Self::Shared),
            FlockOperation::Exclusive => Some(Self::Exclusive),
            FlockOperation::Unlock => None,
        }
    }

    // compatible_with 是 文件描述符层 的辅助函数，负责 compatible with 相关的状态更新或结果计算。
    const fn compatible_with(self, requested: Self) -> bool {
        matches!((self, requested), (Self::Shared, Self::Shared))
    }
}

// RecordLockState 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecordLockState {
    target: FileIdentity,
    lock: FileRecordLock,
}

// 集中实现 RecordLockState 的方法，确保字段不变量只在类型内部被维护。
impl RecordLockState {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    const fn new(target: FileIdentity, lock: FileRecordLock) -> Self {
        Self { target, lock }
    }
}

// FdSlot 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FdSlot {
    ofd_index: usize,
    close_on_exec: bool,
}

// 集中实现 FdSlot 的方法，确保字段不变量只在类型内部被维护。
impl FdSlot {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(ofd_index: usize, close_on_exec: bool) -> Self {
        Self {
            ofd_index,
            close_on_exec,
        }
    }

    // 返回 ofd index 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn ofd_index(self) -> usize {
        self.ofd_index
    }

    // 返回 close on exec 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn close_on_exec(self) -> bool {
        self.close_on_exec
    }

    // set_close_on_exec 是 文件描述符层 的辅助函数，负责 set close on exec 相关的状态更新或结果计算。
    pub fn set_close_on_exec(&mut self, close_on_exec: bool) {
        self.close_on_exec = close_on_exec;
    }
}

// FdTable 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FdTable {
    slots: [Option<FdSlot>; FD_TABLE_CAPACITY],
}

// 集中实现 FdTable 的方法，确保字段不变量只在类型内部被维护。
impl FdTable {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            slots: [None; FD_TABLE_CAPACITY],
        }
    }

    pub fn reset(&mut self) {
        self.slots.fill(None);
    }

    // available_slots_below 是 文件描述符层 的辅助函数，负责 available slots below 相关的状态更新或结果计算。
    pub fn available_slots_below(&self, limit: usize) -> usize {
        let end = core::cmp::min(limit, self.slots.len());
        let mut available = 0usize;
        let mut fd = 0usize;
        while fd < end {
            if self.slots[fd].is_none() {
                available += 1;
            }
            fd += 1;
        }
        available
    }

    // insert 是 文件描述符层 的辅助函数，负责 insert 相关的状态更新或结果计算。
    pub fn insert(
        &mut self,
        open_files: &mut OpenFileTable,
        description: OpenFileDescription,
        close_on_exec: bool,
    ) -> Result<usize, FdError> {
        let mut fd = 0usize;
        while fd < self.slots.len() {
            if self.slots[fd].is_none() {
                let ofd_index = open_files.allocate(description)?;
                self.slots[fd] = Some(FdSlot::new(ofd_index, close_on_exec));
                return Ok(fd);
            }
            fd += 1;
        }

        Err(FdError::TableFull)
    }

    // 把 at 加入当前状态集合，并同步维护长度、索引或等待关系。
    pub fn insert_at(
        &mut self,
        open_files: &mut OpenFileTable,
        fd: usize,
        description: OpenFileDescription,
        close_on_exec: bool,
    ) -> Result<usize, FdError> {
        if fd >= self.slots.len() {
            return Err(FdError::BadFileDescriptor);
        }
        if self.slots[fd].is_some() {
            self.close(open_files, fd)?;
        }
        let ofd_index = open_files.allocate(description)?;
        self.slots[fd] = Some(FdSlot::new(ofd_index, close_on_exec));
        Ok(fd)
    }

    // close 是 文件描述符层 的辅助函数，负责 close 相关的状态更新或结果计算。
    pub fn close(&mut self, open_files: &mut OpenFileTable, fd: usize) -> Result<(), FdError> {
        self.close_and_take(open_files, fd).map(|_| ())
    }

    // close_and_take 是 文件描述符层 的辅助函数，负责 close and take 相关的状态更新或结果计算。
    pub fn close_and_take(
        &mut self,
        open_files: &mut OpenFileTable,
        fd: usize,
    ) -> Result<Option<OpenFileDescription>, FdError> {
        let slot = self.slot(fd)?;
        self.slots[fd] = None;
        open_files.release(slot.ofd_index())
    }

    // close_marked_on_exec 是 文件描述符层 的辅助函数，负责 close marked on exec 相关的状态更新或结果计算。
    pub fn close_marked_on_exec(&mut self, open_files: &mut OpenFileTable) -> usize {
        self.close_marked_on_exec_with(open_files, |_| {})
    }

    // close_marked_on_exec_with 是 文件描述符层 的辅助函数，负责 close marked on exec with 相关的状态更新或结果计算。
    pub fn close_marked_on_exec_with<F>(
        &mut self,
        open_files: &mut OpenFileTable,
        mut on_last_close: F,
    ) -> usize
    where
        F: FnMut(OpenFileDescription),
    {
        self.close_marked_on_exec_inner(open_files, None, |_| {}, &mut on_last_close)
    }

    // close_marked_on_exec_with_record_locks 是 文件描述符层 的辅助函数，负责 close marked on exec with record locks 相关的状态更新或结果计算。
    pub fn close_marked_on_exec_with_record_locks<F, G>(
        &mut self,
        open_files: &mut OpenFileTable,
        owner_pid: usize,
        mut on_record_lock_released: F,
        mut on_last_close: G,
    ) -> usize
    where
        F: FnMut(FileRecordLockWaitKey),
        G: FnMut(OpenFileDescription),
    {
        self.close_marked_on_exec_inner(
            open_files,
            Some(owner_pid),
            &mut on_record_lock_released,
            &mut on_last_close,
        )
    }

    // close_marked_on_exec_inner 是 文件描述符层 的辅助函数，负责 close marked on exec inner 相关的状态更新或结果计算。
    fn close_marked_on_exec_inner<F, G>(
        &mut self,
        open_files: &mut OpenFileTable,
        owner_pid: Option<usize>,
        mut on_record_lock_released: F,
        mut on_last_close: G,
    ) -> usize
    where
        F: FnMut(FileRecordLockWaitKey),
        G: FnMut(OpenFileDescription),
    {
        let mut closed = 0usize;
        let mut fd = 0usize;
        while fd < self.slots.len() {
            if let Some(slot) = self.slots[fd] {
                if slot.close_on_exec() {
                    if let Some(owner_pid) = owner_pid {
                        if let Ok(Some(key)) =
                            open_files.release_record_locks_for_fd(slot.ofd_index(), owner_pid)
                        {
                            on_record_lock_released(key);
                        }
                    }
                    self.slots[fd] = None;
                    if let Ok(Some(description)) = open_files.release(slot.ofd_index()) {
                        on_last_close(description);
                    }
                    closed += 1;
                }
            }
            fd += 1;
        }
        closed
    }

    // last_description_on_close_if_present 是 文件描述符层 的辅助函数，负责 last description on close if present 相关的状态更新或结果计算。
    pub fn last_description_on_close_if_present(
        &self,
        open_files: &OpenFileTable,
        fd: usize,
    ) -> Result<Option<OpenFileDescription>, FdError> {
        if fd >= self.slots.len() {
            return Err(FdError::BadFileDescriptor);
        }
        let Some(slot) = self.slots[fd] else {
            return Ok(None);
        };
        let ofd_index = slot.ofd_index();
        if open_files.reference_count(ofd_index)? == 1 {
            Ok(Some(open_files.get(ofd_index)?))
        } else {
            Ok(None)
        }
    }

    // get 是 文件描述符层 的辅助函数，负责 get 相关的状态更新或结果计算。
    pub fn get(
        &self,
        open_files: &OpenFileTable,
        fd: usize,
    ) -> Result<OpenFileDescription, FdError> {
        let ofd_index = self.slot(fd)?.ofd_index();
        open_files.get(ofd_index)
    }

    // 处理 open file index 的文件资源，统一 fd 所有权、权限检查和错误返回。
    pub fn open_file_index(&self, open_files: &OpenFileTable, fd: usize) -> Result<usize, FdError> {
        let ofd_index = self.slot(fd)?.ofd_index();
        let _ = open_files.get(ofd_index)?;
        Ok(ofd_index)
    }

    // contains 是 文件描述符层 的辅助函数，负责 contains 相关的状态更新或结果计算。
    pub fn contains(&self, open_files: &OpenFileTable, fd: usize) -> bool {
        self.slot(fd)
            .ok()
            .is_some_and(|slot| open_files.get(slot.ofd_index()).is_ok())
    }

    // 处理 next open fd at or after 的文件资源，统一 fd 所有权、权限检查和错误返回。
    pub fn next_open_fd_at_or_after(
        &self,
        open_files: &OpenFileTable,
        start: usize,
    ) -> Option<usize> {
        let mut fd = start;
        while fd < self.slots.len() {
            if self.contains(open_files, fd) {
                return Some(fd);
            }
            fd += 1;
        }
        None
    }

    // get_mut 是 文件描述符层 的辅助函数，负责 get mut 相关的状态更新或结果计算。
    pub fn get_mut<'a>(
        &self,
        open_files: &'a mut OpenFileTable,
        fd: usize,
    ) -> Result<&'a mut OpenFileDescription, FdError> {
        let ofd_index = self.slot(fd)?.ofd_index();
        open_files.get_mut(ofd_index)
    }

    // set_offset 是 文件描述符层 的辅助函数，负责 set offset 相关的状态更新或结果计算。
    pub fn set_offset(
        &self,
        open_files: &mut OpenFileTable,
        fd: usize,
        offset: u64,
    ) -> Result<(), FdError> {
        let description = self.get_mut(open_files, fd)?;
        description.set_offset(offset);
        Ok(())
    }

    // set_close_on_exec 是 文件描述符层 的辅助函数，负责 set close on exec 相关的状态更新或结果计算。
    pub fn set_close_on_exec(&mut self, fd: usize, close_on_exec: bool) -> Result<(), FdError> {
        let slot = self.slot_mut(fd)?;
        slot.set_close_on_exec(close_on_exec);
        Ok(())
    }

    // close_on_exec 是 文件描述符层 的辅助函数，负责 close on exec 相关的状态更新或结果计算。
    pub fn close_on_exec(&self, fd: usize) -> Result<bool, FdError> {
        Ok(self.slot(fd)?.close_on_exec())
    }

    // status_flags 是 文件描述符层 的辅助函数，负责 status flags 相关的状态更新或结果计算。
    pub fn status_flags(&self, open_files: &OpenFileTable, fd: usize) -> Result<usize, FdError> {
        Ok(self.get(open_files, fd)?.status_flags())
    }

    // set_status_flags 是 文件描述符层 的辅助函数，负责 set status flags 相关的状态更新或结果计算。
    pub fn set_status_flags(
        &self,
        open_files: &mut OpenFileTable,
        fd: usize,
        flags: usize,
    ) -> Result<(), FdError> {
        let description = self.get_mut(open_files, fd)?;
        description.set_status_flags(flags);
        Ok(())
    }

    // flock 是 文件描述符层 的辅助函数，负责 flock 相关的状态更新或结果计算。
    pub fn flock(
        &self,
        open_files: &mut OpenFileTable,
        fd: usize,
        operation: FlockOperation,
        nonblocking: bool,
    ) -> Result<(), FdError> {
        let ofd_index = self.slot(fd)?.ofd_index();
        open_files.flock(ofd_index, operation, nonblocking)
    }

    // flock_wait_key 是 文件描述符层 的辅助函数，负责 flock wait key 相关的状态更新或结果计算。
    pub fn flock_wait_key(
        &self,
        open_files: &OpenFileTable,
        fd: usize,
    ) -> Result<FileFlockWaitKey, FdError> {
        let ofd_index = self.slot(fd)?.ofd_index();
        open_files.flock_wait_key(ofd_index)
    }

    // get_record_lock 是 文件描述符层 的辅助函数，负责 get record lock 相关的状态更新或结果计算。
    pub fn get_record_lock(
        &self,
        open_files: &OpenFileTable,
        fd: usize,
        request: FileRecordLockRequest,
        owner_pid: usize,
    ) -> Result<Option<FileRecordLock>, FdError> {
        let ofd_index = self.slot(fd)?.ofd_index();
        open_files.get_record_lock(ofd_index, request, owner_pid)
    }

    // set_record_lock 是 文件描述符层 的辅助函数，负责 set record lock 相关的状态更新或结果计算。
    pub fn set_record_lock(
        &self,
        open_files: &mut OpenFileTable,
        fd: usize,
        request: FileRecordLockRequest,
        owner_pid: usize,
    ) -> Result<(), FdError> {
        let ofd_index = self.slot(fd)?.ofd_index();
        open_files.set_record_lock(ofd_index, request, owner_pid)
    }

    // 释放 record locks for fd 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
    pub fn release_record_locks_for_fd(
        &self,
        open_files: &mut OpenFileTable,
        fd: usize,
        owner_pid: usize,
    ) -> Result<Option<FileRecordLockWaitKey>, FdError> {
        let ofd_index = self.slot(fd)?.ofd_index();
        open_files.release_record_locks_for_fd(ofd_index, owner_pid)
    }

    // 释放 record locks for fd if present 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
    pub fn release_record_locks_for_fd_if_present(
        &self,
        open_files: &mut OpenFileTable,
        fd: usize,
        owner_pid: usize,
    ) -> Result<Option<FileRecordLockWaitKey>, FdError> {
        if fd >= self.slots.len() {
            return Err(FdError::BadFileDescriptor);
        }
        let Some(slot) = self.slots[fd] else {
            return Ok(None);
        };
        open_files.release_record_locks_for_fd(slot.ofd_index(), owner_pid)
    }

    // record_lock_wait_key 是 文件描述符层 的辅助函数，负责 record lock wait key 相关的状态更新或结果计算。
    pub fn record_lock_wait_key(
        &self,
        open_files: &OpenFileTable,
        fd: usize,
        request: FileRecordLockRequest,
        owner_pid: usize,
    ) -> Result<FileRecordLockWaitKey, FdError> {
        let ofd_index = self.slot(fd)?.ofd_index();
        open_files.record_lock_wait_key(ofd_index, request, owner_pid)
    }

    // duplicate_min 是 文件描述符层 的辅助函数，负责 duplicate min 相关的状态更新或结果计算。
    pub fn duplicate_min(
        &mut self,
        open_files: &mut OpenFileTable,
        old_fd: usize,
        min_fd: usize,
        close_on_exec: bool,
    ) -> Result<usize, FdError> {
        if min_fd >= self.slots.len() {
            return Err(FdError::InvalidOffset);
        }
        let old_slot = self.slot(old_fd)?;
        let ofd_index = old_slot.ofd_index();
        let _ = open_files.get(ofd_index)?;

        let mut fd = min_fd;
        while fd < self.slots.len() {
            if self.slots[fd].is_none() {
                open_files.retain(ofd_index)?;
                self.slots[fd] = Some(FdSlot::new(ofd_index, close_on_exec));
                return Ok(fd);
            }
            fd += 1;
        }

        Err(FdError::TableFull)
    }

    // duplicate_to 是 文件描述符层 的辅助函数，负责 duplicate to 相关的状态更新或结果计算。
    pub fn duplicate_to(
        &mut self,
        open_files: &mut OpenFileTable,
        old_fd: usize,
        new_fd: usize,
        close_on_exec: bool,
    ) -> Result<usize, FdError> {
        if new_fd >= self.slots.len() {
            return Err(FdError::BadFileDescriptor);
        }
        let old_slot = self.slot(old_fd)?;
        let ofd_index = old_slot.ofd_index();
        let _ = open_files.get(ofd_index)?;
        if old_fd == new_fd {
            return Ok(new_fd);
        }
        if self.slots[new_fd].is_some() {
            self.close(open_files, new_fd)?;
        }
        open_files.retain(ofd_index)?;
        self.slots[new_fd] = Some(FdSlot::new(ofd_index, close_on_exec));
        Ok(new_fd)
    }

    // duplicate_from_table_min 是 文件描述符层 的辅助函数，负责 duplicate from table min 相关的状态更新或结果计算。
    pub fn duplicate_from_table_min(
        &mut self,
        source: &FdTable,
        open_files: &mut OpenFileTable,
        source_fd: usize,
        min_fd: usize,
        close_on_exec: bool,
    ) -> Result<usize, FdError> {
        if min_fd >= self.slots.len() {
            return Err(FdError::InvalidOffset);
        }
        let source_slot = source.slot(source_fd)?;
        let ofd_index = source_slot.ofd_index();
        let _ = open_files.get(ofd_index)?;

        let mut fd = min_fd;
        while fd < self.slots.len() {
            if self.slots[fd].is_none() {
                open_files.retain(ofd_index)?;
                self.slots[fd] = Some(FdSlot::new(ofd_index, close_on_exec));
                return Ok(fd);
            }
            fd += 1;
        }

        Err(FdError::TableFull)
    }

    // clone_for_fork 是 文件描述符层 的辅助函数，负责 clone for fork 相关的状态更新或结果计算。
    pub fn clone_for_fork(&self, open_files: &mut OpenFileTable) -> Result<Self, FdError> {
        let mut retained_fds = 0usize;
        let mut fd = 0usize;
        while fd < self.slots.len() {
            if let Some(slot) = self.slots[fd] {
                if let Err(error) = open_files.retain(slot.ofd_index()) {
                    self.release_retained_prefix(open_files, retained_fds);
                    return Err(error);
                }
                retained_fds += 1;
            }
            fd += 1;
        }

        Ok(*self)
    }

    // close_all_with 是 文件描述符层 的辅助函数，负责 close all with 相关的状态更新或结果计算。
    pub fn close_all_with<F>(&mut self, open_files: &mut OpenFileTable, mut on_last_close: F)
    where
        F: FnMut(OpenFileDescription),
    {
        self.close_all_inner(open_files, None, |_| {}, &mut on_last_close);
    }

    // close_all_with_record_locks 是 文件描述符层 的辅助函数，负责 close all with record locks 相关的状态更新或结果计算。
    pub fn close_all_with_record_locks<F, G>(
        &mut self,
        open_files: &mut OpenFileTable,
        owner_pid: usize,
        mut on_record_lock_released: F,
        mut on_last_close: G,
    ) where
        F: FnMut(FileRecordLockWaitKey),
        G: FnMut(OpenFileDescription),
    {
        self.close_all_inner(
            open_files,
            Some(owner_pid),
            &mut on_record_lock_released,
            &mut on_last_close,
        );
    }

    // close_all_inner 是 文件描述符层 的辅助函数，负责 close all inner 相关的状态更新或结果计算。
    fn close_all_inner<F, G>(
        &mut self,
        open_files: &mut OpenFileTable,
        owner_pid: Option<usize>,
        mut on_record_lock_released: F,
        mut on_last_close: G,
    ) where
        F: FnMut(FileRecordLockWaitKey),
        G: FnMut(OpenFileDescription),
    {
        let mut fd = 0usize;
        while fd < self.slots.len() {
            if let Some(slot) = self.slots[fd] {
                if let Some(owner_pid) = owner_pid {
                    if let Ok(Some(key)) =
                        open_files.release_record_locks_for_fd(slot.ofd_index(), owner_pid)
                    {
                        on_record_lock_released(key);
                    }
                }
                self.slots[fd] = None;
                if let Ok(Some(description)) = open_files.release(slot.ofd_index()) {
                    on_last_close(description);
                }
            }
            fd += 1;
        }
    }

    // 释放 retained prefix 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
    fn release_retained_prefix(&self, open_files: &mut OpenFileTable, retained_fds: usize) {
        let mut remaining = retained_fds;
        let mut fd = 0usize;
        while remaining != 0 && fd < self.slots.len() {
            if let Some(slot) = self.slots[fd] {
                let _ = open_files.release(slot.ofd_index());
                remaining -= 1;
            }
            fd += 1;
        }
    }

    // slot 是 文件描述符层 的辅助函数，负责 slot 相关的状态更新或结果计算。
    fn slot(&self, fd: usize) -> Result<FdSlot, FdError> {
        if fd >= self.slots.len() {
            return Err(FdError::BadFileDescriptor);
        }
        self.slots[fd].ok_or(FdError::BadFileDescriptor)
    }

    // slot_mut 是 文件描述符层 的辅助函数，负责 slot mut 相关的状态更新或结果计算。
    fn slot_mut(&mut self, fd: usize) -> Result<&mut FdSlot, FdError> {
        if fd >= self.slots.len() {
            return Err(FdError::BadFileDescriptor);
        }
        self.slots[fd].as_mut().ok_or(FdError::BadFileDescriptor)
    }
}

// OpenFileTable 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
pub struct OpenFileTable {
    descriptions: [Option<OpenFileDescription>; OPEN_FILE_TABLE_CAPACITY],
    ref_counts: [usize; OPEN_FILE_TABLE_CAPACITY],
    flocks: [Option<FlockState>; OPEN_FILE_TABLE_CAPACITY],
    record_locks: [Option<RecordLockState>; OPEN_FILE_TABLE_CAPACITY],
}

// 集中实现 OpenFileTable 的方法，确保字段不变量只在类型内部被维护。
impl OpenFileTable {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            descriptions: [None; OPEN_FILE_TABLE_CAPACITY],
            ref_counts: [0; OPEN_FILE_TABLE_CAPACITY],
            flocks: [None; OPEN_FILE_TABLE_CAPACITY],
            record_locks: [None; OPEN_FILE_TABLE_CAPACITY],
        }
    }

    pub fn reset(&mut self) {
        self.descriptions.fill(None);
        self.ref_counts.fill(0);
        self.flocks.fill(None);
        self.record_locks.fill(None);
    }

    // allocate 是 文件描述符层 的辅助函数，负责 allocate 相关的状态更新或结果计算。
    fn allocate(&mut self, description: OpenFileDescription) -> Result<usize, FdError> {
        let mut index = 0usize;
        while index < self.descriptions.len() {
            if self.descriptions[index].is_none() {
                self.descriptions[index] = Some(description);
                self.ref_counts[index] = 1;
                self.flocks[index] = None;
                self.record_locks[index] = None;
                return Ok(index);
            }
            index += 1;
        }

        Err(FdError::TableFull)
    }

    // retain 是 文件描述符层 的辅助函数，负责 retain 相关的状态更新或结果计算。
    fn retain(&mut self, index: usize) -> Result<(), FdError> {
        let count = self.reference_count(index)?;
        self.ref_counts[index] = count.checked_add(1).ok_or(FdError::TableFull)?;
        Ok(())
    }

    // release 是 文件描述符层 的辅助函数，负责 release 相关的状态更新或结果计算。
    fn release(&mut self, index: usize) -> Result<Option<OpenFileDescription>, FdError> {
        let count = self.reference_count(index)?;
        if count == 1 {
            let description = self.descriptions[index].take();
            self.ref_counts[index] = 0;
            self.flocks[index] = None;
            self.record_locks[index] = None;
            return description.map(Some).ok_or(FdError::BadFileDescriptor);
        }
        self.ref_counts[index] = count - 1;
        Ok(None)
    }

    // get 是 文件描述符层 的辅助函数，负责 get 相关的状态更新或结果计算。
    fn get(&self, index: usize) -> Result<OpenFileDescription, FdError> {
        self.descriptions
            .get(index)
            .copied()
            .flatten()
            .ok_or(FdError::BadFileDescriptor)
    }

    // get_mut 是 文件描述符层 的辅助函数，负责 get mut 相关的状态更新或结果计算。
    fn get_mut(&mut self, index: usize) -> Result<&mut OpenFileDescription, FdError> {
        self.descriptions
            .get_mut(index)
            .and_then(Option::as_mut)
            .ok_or(FdError::BadFileDescriptor)
    }

    // reference_count 是 文件描述符层 的辅助函数，负责 reference count 相关的状态更新或结果计算。
    fn reference_count(&self, index: usize) -> Result<usize, FdError> {
        let count = *self
            .ref_counts
            .get(index)
            .ok_or(FdError::BadFileDescriptor)?;
        if count == 0
            || self
                .descriptions
                .get(index)
                .and_then(Option::as_ref)
                .is_none()
        {
            return Err(FdError::BadFileDescriptor);
        }
        Ok(count)
    }

    // flock 是 文件描述符层 的辅助函数，负责 flock 相关的状态更新或结果计算。
    fn flock(
        &mut self,
        index: usize,
        operation: FlockOperation,
        _nonblocking: bool,
    ) -> Result<(), FdError> {
        let _ = self.reference_count(index)?;
        let requested = match FlockState::from_operation(operation) {
            Some(requested) => requested,
            None => {
                self.flocks[index] = None;
                return Ok(());
            }
        };
        let target = self.get(index)?;

        let mut other = 0usize;
        while other < self.descriptions.len() {
            if other != index
                && self.ref_counts[other] != 0
                && self.flocks[other].is_some()
                && self.descriptions[other].is_some_and(|description| {
                    same_flock_target(description, target)
                        && !self.flocks[other].unwrap().compatible_with(requested)
                })
            {
                return Err(FdError::WouldBlock);
            }
            other += 1;
        }

        self.flocks[index] = Some(requested);
        Ok(())
    }

    // flock_wait_key 是 文件描述符层 的辅助函数，负责 flock wait key 相关的状态更新或结果计算。
    fn flock_wait_key(&self, index: usize) -> Result<FileFlockWaitKey, FdError> {
        Ok(FileFlockWaitKey::from_identity(self.get(index)?.identity()))
    }

    // get_record_lock 是 文件描述符层 的辅助函数，负责 get record lock 相关的状态更新或结果计算。
    fn get_record_lock(
        &self,
        index: usize,
        request: FileRecordLockRequest,
        owner_pid: usize,
    ) -> Result<Option<FileRecordLock>, FdError> {
        let description = self.get(index)?;
        let lock = normalize_record_lock(description, request, owner_pid)?;
        if lock.lock_type() == FileRecordLockType::Unlock {
            return Ok(None);
        }
        Ok(self.conflicting_record_lock(description.identity(), lock, owner_pid))
    }

    // set_record_lock 是 文件描述符层 的辅助函数，负责 set record lock 相关的状态更新或结果计算。
    fn set_record_lock(
        &mut self,
        index: usize,
        request: FileRecordLockRequest,
        owner_pid: usize,
    ) -> Result<(), FdError> {
        let description = self.get(index)?;
        let lock = normalize_record_lock(description, request, owner_pid)?;
        if lock.lock_type() == FileRecordLockType::Unlock {
            self.unlock_record_lock_range(description.identity(), lock)?;
            return Ok(());
        }
        if self
            .conflicting_record_lock(description.identity(), lock, owner_pid)
            .is_some()
        {
            return Err(FdError::WouldBlock);
        }
        let merged = self.merged_record_lock(description.identity(), lock);
        self.ensure_record_lock_update_capacity(description.identity(), merged)?;
        self.apply_record_lock_update(description.identity(), merged)?;
        Ok(())
    }

    // 释放 record locks for fd 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
    fn release_record_locks_for_fd(
        &mut self,
        index: usize,
        owner_pid: usize,
    ) -> Result<Option<FileRecordLockWaitKey>, FdError> {
        let description = self.get(index)?;
        if self.unlock_record_locks(description.identity(), owner_pid) {
            Ok(Some(FileRecordLockWaitKey::from_identity(
                description.identity(),
            )))
        } else {
            Ok(None)
        }
    }

    // record_lock_wait_key 是 文件描述符层 的辅助函数，负责 record lock wait key 相关的状态更新或结果计算。
    fn record_lock_wait_key(
        &self,
        index: usize,
        request: FileRecordLockRequest,
        owner_pid: usize,
    ) -> Result<FileRecordLockWaitKey, FdError> {
        let description = self.get(index)?;
        let _ = normalize_record_lock(description, request, owner_pid)?;
        Ok(FileRecordLockWaitKey::from_identity(description.identity()))
    }

    // conflicting_record_lock 是 文件描述符层 的辅助函数，负责 conflicting record lock 相关的状态更新或结果计算。
    fn conflicting_record_lock(
        &self,
        target: FileIdentity,
        requested: FileRecordLock,
        owner_pid: usize,
    ) -> Option<FileRecordLock> {
        let mut index = 0usize;
        while index < self.record_locks.len() {
            if let Some(state) = self.record_locks[index] {
                if state.lock.owner_pid() != owner_pid
                    && same_file_identity(state.target, target)
                    && record_locks_conflict(state.lock, requested)
                {
                    return Some(state.lock);
                }
            }
            index += 1;
        }
        None
    }

    // unlock_record_locks 是 文件描述符层 的辅助函数，负责 unlock record locks 相关的状态更新或结果计算。
    fn unlock_record_locks(&mut self, target: FileIdentity, owner_pid: usize) -> bool {
        let mut removed = false;
        let mut index = 0usize;
        while index < self.record_locks.len() {
            if let Some(state) = self.record_locks[index] {
                if state.lock.owner_pid() == owner_pid && same_file_identity(state.target, target) {
                    self.record_locks[index] = None;
                    removed = true;
                }
            }
            index += 1;
        }
        removed
    }

    // unlock_record_lock_range 是 文件描述符层 的辅助函数，负责 unlock record lock range 相关的状态更新或结果计算。
    fn unlock_record_lock_range(
        &mut self,
        target: FileIdentity,
        requested: FileRecordLock,
    ) -> Result<bool, FdError> {
        self.ensure_record_lock_unlock_capacity(target, requested)?;
        let mut removed = false;
        let mut index = 0usize;
        while index < self.record_locks.len() {
            if let Some(state) = self.record_locks[index] {
                if owned_record_lock_matches(state, target, requested.owner_pid())
                    && record_lock_ranges_overlap(
                        state.lock.start(),
                        state.lock.len(),
                        requested.start(),
                        requested.len(),
                    )
                {
                    let old = state.lock;
                    self.record_locks[index] = None;
                    self.insert_record_lock_remainders(state.target, old, requested)?;
                    removed = true;
                }
            }
            index += 1;
        }
        Ok(removed)
    }

    // merged_record_lock 是 文件描述符层 的辅助函数，负责 merged record lock 相关的状态更新或结果计算。
    fn merged_record_lock(&self, target: FileIdentity, mut lock: FileRecordLock) -> FileRecordLock {
        let mut changed = true;
        while changed {
            changed = false;
            let mut index = 0usize;
            while index < self.record_locks.len() {
                if let Some(state) = self.record_locks[index] {
                    if owned_record_lock_matches(state, target, lock.owner_pid())
                        && state.lock.lock_type() == lock.lock_type()
                        && record_lock_ranges_touch_or_overlap(
                            state.lock.start(),
                            state.lock.len(),
                            lock.start(),
                            lock.len(),
                        )
                    {
                        let merged = merge_record_locks(state.lock, lock);
                        if merged != lock {
                            lock = merged;
                            changed = true;
                        }
                    }
                }
                index += 1;
            }
        }
        lock
    }

    // 确认 record lock update capacity 的前置条件已经满足，失败时保持现有状态不变。
    fn ensure_record_lock_update_capacity(
        &self,
        target: FileIdentity,
        lock: FileRecordLock,
    ) -> Result<(), FdError> {
        let mut occupied = 0usize;
        let mut cleared = 0usize;
        let mut inserted = 1usize;
        let mut index = 0usize;
        while index < self.record_locks.len() {
            if let Some(state) = self.record_locks[index] {
                occupied += 1;
                if owned_record_lock_matches(state, target, lock.owner_pid()) {
                    if state.lock.lock_type() == lock.lock_type()
                        && record_lock_ranges_touch_or_overlap(
                            state.lock.start(),
                            state.lock.len(),
                            lock.start(),
                            lock.len(),
                        )
                    {
                        cleared += 1;
                    } else if record_locks_conflict(state.lock, lock) {
                        cleared += 1;
                        inserted += record_lock_remainder_count(state.lock, lock);
                    }
                }
            }
            index += 1;
        }
        if occupied - cleared + inserted > self.record_locks.len() {
            return Err(FdError::TableFull);
        }
        Ok(())
    }

    // 确认 record lock unlock capacity 的前置条件已经满足，失败时保持现有状态不变。
    fn ensure_record_lock_unlock_capacity(
        &self,
        target: FileIdentity,
        requested: FileRecordLock,
    ) -> Result<(), FdError> {
        let mut occupied = 0usize;
        let mut cleared = 0usize;
        let mut inserted = 0usize;
        let mut index = 0usize;
        while index < self.record_locks.len() {
            if let Some(state) = self.record_locks[index] {
                occupied += 1;
                if owned_record_lock_matches(state, target, requested.owner_pid())
                    && record_lock_ranges_overlap(
                        state.lock.start(),
                        state.lock.len(),
                        requested.start(),
                        requested.len(),
                    )
                {
                    cleared += 1;
                    inserted += record_lock_remainder_count(state.lock, requested);
                }
            }
            index += 1;
        }
        if occupied - cleared + inserted > self.record_locks.len() {
            return Err(FdError::TableFull);
        }
        Ok(())
    }

    // apply_record_lock_update 是 文件描述符层 的辅助函数，负责 apply record lock update 相关的状态更新或结果计算。
    fn apply_record_lock_update(
        &mut self,
        target: FileIdentity,
        lock: FileRecordLock,
    ) -> Result<(), FdError> {
        let mut index = 0usize;
        while index < self.record_locks.len() {
            if let Some(state) = self.record_locks[index] {
                if owned_record_lock_matches(state, target, lock.owner_pid()) {
                    if state.lock.lock_type() == lock.lock_type()
                        && record_lock_ranges_touch_or_overlap(
                            state.lock.start(),
                            state.lock.len(),
                            lock.start(),
                            lock.len(),
                        )
                    {
                        self.record_locks[index] = None;
                    } else if record_locks_conflict(state.lock, lock) {
                        let old = state.lock;
                        self.record_locks[index] = None;
                        self.insert_record_lock_remainders(state.target, old, lock)?;
                    }
                }
            }
            index += 1;
        }
        self.insert_record_lock_state(RecordLockState::new(target, lock))
    }

    // 把 record lock remainders 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn insert_record_lock_remainders(
        &mut self,
        target: FileIdentity,
        old: FileRecordLock,
        cut: FileRecordLock,
    ) -> Result<(), FdError> {
        if let Some(left) = record_lock_left_remainder(old, cut) {
            self.insert_record_lock_state(RecordLockState::new(target, left))?;
        }
        if let Some(right) = record_lock_right_remainder(old, cut) {
            self.insert_record_lock_state(RecordLockState::new(target, right))?;
        }
        Ok(())
    }

    // 把 record lock state 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn insert_record_lock_state(&mut self, state: RecordLockState) -> Result<(), FdError> {
        let mut index = 0usize;
        while index < self.record_locks.len() {
            if self.record_locks[index].is_none() {
                self.record_locks[index] = Some(state);
                return Ok(());
            }
            index += 1;
        }
        Err(FdError::TableFull)
    }

    // contains_inode 是 文件描述符层 的辅助函数，负责 contains inode 相关的状态更新或结果计算。
    pub fn contains_inode(&self, inode: u32) -> bool {
        let mut index = 0usize;
        while index < self.descriptions.len() {
            if self.descriptions[index]
                .is_some_and(|description| description.identity().inode() == inode)
                && self.ref_counts[index] != 0
            {
                return true;
            }
            index += 1;
        }
        false
    }
}

// same_flock_target 是 文件描述符层 的辅助函数，负责 same flock target 相关的状态更新或结果计算。
fn same_flock_target(left: OpenFileDescription, right: OpenFileDescription) -> bool {
    left.identity().inode() == right.identity().inode()
        && left.identity().kind() == right.identity().kind()
}

// 处理 same file identity 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn same_file_identity(left: FileIdentity, right: FileIdentity) -> bool {
    left.inode() == right.inode() && left.kind() == right.kind()
}

// owned_record_lock_matches 是 文件描述符层 的辅助函数，负责 owned record lock matches 相关的状态更新或结果计算。
fn owned_record_lock_matches(
    state: RecordLockState,
    target: FileIdentity,
    owner_pid: usize,
) -> bool {
    state.lock.owner_pid() == owner_pid && same_file_identity(state.target, target)
}

// 处理 file kind wait key 的文件资源，统一 fd 所有权、权限检查和错误返回。
const fn file_kind_wait_key(kind: VfsNodeKind) -> usize {
    match kind {
        VfsNodeKind::CharacterDevice => 1,
        VfsNodeKind::Directory => 2,
        VfsNodeKind::Fifo => 3,
        VfsNodeKind::RegularFile => 4,
        VfsNodeKind::Symlink => 5,
        VfsNodeKind::Socket => 6,
    }
}

// normalize_record_lock 是 文件描述符层 的辅助函数，负责 normalize record lock 相关的状态更新或结果计算。
fn normalize_record_lock(
    description: OpenFileDescription,
    request: FileRecordLockRequest,
    owner_pid: usize,
) -> Result<FileRecordLock, FdError> {
    let base = match request.whence() {
        0 => 0i128,
        1 => description.offset() as i128,
        2 => description.identity().byte_len() as i128,
        _ => return Err(FdError::InvalidOffset),
    };
    let raw_start = base + request.start() as i128;
    let raw_len = request.len() as i128;
    let (start, len) = if raw_len < 0 {
        let normalized_start = raw_start + raw_len;
        if normalized_start < 0 {
            return Err(FdError::InvalidOffset);
        }
        (normalized_start, -raw_len)
    } else {
        if raw_start < 0 {
            return Err(FdError::InvalidOffset);
        }
        (raw_start, raw_len)
    };
    if start > u64::MAX as i128 || len > u64::MAX as i128 {
        return Err(FdError::InvalidOffset);
    }
    Ok(FileRecordLock::new(
        request.lock_type(),
        start as u64,
        len as u64,
        owner_pid,
    ))
}

// record_locks_conflict 是 文件描述符层 的辅助函数，负责 record locks conflict 相关的状态更新或结果计算。
fn record_locks_conflict(held: FileRecordLock, requested: FileRecordLock) -> bool {
    if held.lock_type() == FileRecordLockType::Unlock
        || requested.lock_type() == FileRecordLockType::Unlock
    {
        return false;
    }
    if held.lock_type() == FileRecordLockType::Read
        && requested.lock_type() == FileRecordLockType::Read
    {
        return false;
    }
    record_lock_ranges_overlap(held.start(), held.len(), requested.start(), requested.len())
}

// merge_record_locks 是 文件描述符层 的辅助函数，负责 merge record locks 相关的状态更新或结果计算。
fn merge_record_locks(left: FileRecordLock, right: FileRecordLock) -> FileRecordLock {
    let start = core::cmp::min(left.start(), right.start());
    let len = match (
        record_lock_end(left.start(), left.len()),
        record_lock_end(right.start(), right.len()),
    ) {
        (Some(left_end), Some(right_end)) => core::cmp::max(left_end, right_end) - start,
        _ => 0,
    };
    FileRecordLock::new(left.lock_type(), start, len, left.owner_pid())
}

// record_lock_remainder_count 是 文件描述符层 的辅助函数，负责 record lock remainder count 相关的状态更新或结果计算。
fn record_lock_remainder_count(old: FileRecordLock, cut: FileRecordLock) -> usize {
    usize::from(record_lock_left_remainder(old, cut).is_some())
        + usize::from(record_lock_right_remainder(old, cut).is_some())
}

// record_lock_left_remainder 是 文件描述符层 的辅助函数，负责 record lock left remainder 相关的状态更新或结果计算。
fn record_lock_left_remainder(old: FileRecordLock, cut: FileRecordLock) -> Option<FileRecordLock> {
    if cut.start() <= old.start() {
        return None;
    }
    let old_end = record_lock_end(old.start(), old.len());
    if old_end.is_some_and(|end| end <= cut.start()) {
        return None;
    }
    Some(FileRecordLock::new(
        old.lock_type(),
        old.start(),
        cut.start() - old.start(),
        old.owner_pid(),
    ))
}

// record_lock_right_remainder 是 文件描述符层 的辅助函数，负责 record lock right remainder 相关的状态更新或结果计算。
fn record_lock_right_remainder(old: FileRecordLock, cut: FileRecordLock) -> Option<FileRecordLock> {
    let cut_end = record_lock_end(cut.start(), cut.len())?;
    let old_end = record_lock_end(old.start(), old.len());
    if old_end.is_some_and(|end| end <= cut_end) {
        return None;
    }
    let len = old_end.map_or(0, |end| end - cut_end);
    Some(FileRecordLock::new(
        old.lock_type(),
        cut_end,
        len,
        old.owner_pid(),
    ))
}

// record_lock_ranges_overlap 是 文件描述符层 的辅助函数，负责 record lock ranges overlap 相关的状态更新或结果计算。
fn record_lock_ranges_overlap(
    left_start: u64,
    left_len: u64,
    right_start: u64,
    right_len: u64,
) -> bool {
    let left_open_end = left_len == 0;
    let right_open_end = right_len == 0;
    let left_end = left_start.saturating_add(left_len);
    let right_end = right_start.saturating_add(right_len);
    (left_open_end || left_end > right_start) && (right_open_end || right_end > left_start)
}

// record_lock_ranges_touch_or_overlap 是 文件描述符层 的辅助函数，负责 record lock ranges touch or overlap 相关的状态更新或结果计算。
fn record_lock_ranges_touch_or_overlap(
    left_start: u64,
    left_len: u64,
    right_start: u64,
    right_len: u64,
) -> bool {
    if record_lock_ranges_overlap(left_start, left_len, right_start, right_len) {
        return true;
    }
    match (
        record_lock_end(left_start, left_len),
        record_lock_end(right_start, right_len),
    ) {
        (Some(left_end), _) if left_end == right_start => true,
        (_, Some(right_end)) if right_end == left_start => true,
        _ => false,
    }
}

// record_lock_end 是 文件描述符层 的辅助函数，负责 record lock end 相关的状态更新或结果计算。
fn record_lock_end(start: u64, len: u64) -> Option<u64> {
    if len == 0 {
        None
    } else {
        Some(start.saturating_add(len))
    }
}

// seek_offset 是 文件描述符层 的辅助函数，负责 seek offset 相关的状态更新或结果计算。
pub fn seek_offset(
    current: u64,
    file_size: u64,
    offset: i64,
    whence: usize,
) -> Result<u64, FdError> {
    let base = match whence {
        0 => 0,
        1 => current,
        2 => file_size,
        _ => return Err(FdError::InvalidOffset),
    };
    let next = base as i128 + offset as i128;
    if next < 0 || next > u64::MAX as i128 {
        return Err(FdError::InvalidOffset);
    }
    Ok(next as u64)
}

// 引入 tests 子模块，将tests 相关逻辑从当前入口拆开。
#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    #[test]
    fn reset_live_pools_on_a_small_stack() {
        // Allocate the pools on the test worker, as the kernel does in static
        // storage. Only reset runs on the deliberately small stack.
        static EMPTY_PIPES: PipeTable = PipeTable::new();
        static EMPTY_SOCKETS: SocketTable = SocketTable::new();
        let mut pipes = PipeTable::new();
        let mut sockets = SocketTable::new();
        let (_, _, writer) = pipes.create(false).unwrap();
        assert_eq!(pipes.write(writer, b"dirty"), Ok(5));
        let (_, tx, _, _) = sockets
            .create_pair(SocketType::Stream, 0, false, SocketPeerCredentials::root())
            .unwrap();
        assert_eq!(sockets.send_to(tx, b"queued", None), Ok(6));

        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn_scoped(scope, || {
                    pipes.reset();
                    sockets.reset();
                })
                .unwrap()
                .join()
                .unwrap();
        });
        assert!(pipes == EMPTY_PIPES);
        assert!(sockets == EMPTY_SOCKETS);
    }

    // regular_description 是 文件描述符层 的辅助函数，负责 regular description 相关的状态更新或结果计算。
    fn regular_description(inode: u32) -> OpenFileDescription {
        OpenFileDescription::new(FileIdentity::new(
            inode,
            0,
            false,
            0o100644,
            1,
            0,
            VfsNodeKind::RegularFile,
        ))
    }

    // 处理 flock conflicts across distinct open file descriptions 的文件资源，统一 fd 所有权、权限检查和错误返回。
    #[test]
    fn flock_conflicts_across_distinct_open_file_descriptions() {
        let mut fds = FdTable::new();
        let mut open_files = OpenFileTable::new();
        let fd1 = fds
            .insert(&mut open_files, regular_description(42), false)
            .unwrap();
        let fd2 = fds
            .insert(&mut open_files, regular_description(42), false)
            .unwrap();

        assert_eq!(
            fds.flock(&mut open_files, fd1, FlockOperation::Exclusive, true),
            Ok(())
        );
        assert_eq!(
            fds.flock(&mut open_files, fd2, FlockOperation::Exclusive, true),
            Err(FdError::WouldBlock)
        );
        assert_eq!(
            fds.flock(&mut open_files, fd1, FlockOperation::Unlock, false),
            Ok(())
        );
        assert_eq!(
            fds.flock(&mut open_files, fd2, FlockOperation::Exclusive, true),
            Ok(())
        );
    }

    // flock_shared_locks_coexist_and_dup_unlocks_owner 是 文件描述符层 的辅助函数，负责 flock shared locks coexist and dup unlocks owner 相关的状态更新或结果计算。
    #[test]
    fn flock_shared_locks_coexist_and_dup_unlocks_owner() {
        let mut fds = FdTable::new();
        let mut open_files = OpenFileTable::new();
        let fd1 = fds
            .insert(&mut open_files, regular_description(7), false)
            .unwrap();
        let fd2 = fds
            .insert(&mut open_files, regular_description(7), false)
            .unwrap();
        let dup = fds.duplicate_min(&mut open_files, fd1, 10, false).unwrap();

        assert_eq!(
            fds.flock(&mut open_files, fd1, FlockOperation::Shared, false),
            Ok(())
        );
        assert_eq!(
            fds.flock(&mut open_files, fd2, FlockOperation::Shared, true),
            Ok(())
        );
        assert_eq!(
            fds.flock(&mut open_files, fd2, FlockOperation::Exclusive, true),
            Err(FdError::WouldBlock)
        );
        assert_eq!(
            fds.flock(&mut open_files, dup, FlockOperation::Unlock, false),
            Ok(())
        );
        assert_eq!(
            fds.flock(&mut open_files, fd2, FlockOperation::Exclusive, true),
            Ok(())
        );
    }

    // 处理 duplicate from table shares open file description 的文件资源，统一 fd 所有权、权限检查和错误返回。
    #[test]
    fn duplicate_from_table_shares_open_file_description() {
        let mut target_fds = FdTable::new();
        let mut caller_fds = FdTable::new();
        let mut open_files = OpenFileTable::new();
        let target_fd = target_fds
            .insert(&mut open_files, regular_description(99), false)
            .unwrap();
        target_fds
            .set_offset(&mut open_files, target_fd, 123)
            .unwrap();

        let caller_fd = caller_fds
            .duplicate_from_table_min(&target_fds, &mut open_files, target_fd, 0, true)
            .unwrap();

        assert_eq!(caller_fds.close_on_exec(caller_fd), Ok(true));
        assert_eq!(
            caller_fds.get(&open_files, caller_fd).unwrap().offset(),
            123
        );
        caller_fds
            .set_offset(&mut open_files, caller_fd, 456)
            .unwrap();
        assert_eq!(
            target_fds.get(&open_files, target_fd).unwrap().offset(),
            456
        );
        assert_eq!(target_fds.close(&mut open_files, target_fd), Ok(()));
        assert_eq!(
            caller_fds.get(&open_files, caller_fd).unwrap().offset(),
            456
        );
    }

    // record_locks_report_conflict_and_owner_unlocks 是 文件描述符层 的辅助函数，负责 record locks report conflict and owner unlocks 相关的状态更新或结果计算。
    #[test]
    fn record_locks_report_conflict_and_owner_unlocks() {
        let mut fds = FdTable::new();
        let mut open_files = OpenFileTable::new();
        let fd1 = fds
            .insert(&mut open_files, regular_description(11), false)
            .unwrap();
        let fd2 = fds
            .insert(&mut open_files, regular_description(11), false)
            .unwrap();
        let write_lock = FileRecordLockRequest::new(FileRecordLockType::Write, 0, 0, 10);
        let read_lock = FileRecordLockRequest::new(FileRecordLockType::Read, 0, 5, 10);
        let unlock = FileRecordLockRequest::new(FileRecordLockType::Unlock, 0, 0, 0);

        assert_eq!(
            fds.set_record_lock(&mut open_files, fd1, write_lock, 1),
            Ok(())
        );
        assert_eq!(
            fds.get_record_lock(&open_files, fd2, read_lock, 2)
                .unwrap()
                .map(|lock| (lock.lock_type(), lock.owner_pid())),
            Some((FileRecordLockType::Write, 1))
        );
        assert_eq!(
            fds.set_record_lock(&mut open_files, fd2, read_lock, 2),
            Err(FdError::WouldBlock)
        );
        assert_eq!(fds.set_record_lock(&mut open_files, fd2, unlock, 2), Ok(()));
        assert_eq!(
            fds.get_record_lock(&open_files, fd2, read_lock, 2).unwrap(),
            Some(FileRecordLock::new(FileRecordLockType::Write, 0, 10, 1))
        );
        assert_eq!(fds.set_record_lock(&mut open_files, fd1, unlock, 1), Ok(()));
        assert_eq!(
            fds.get_record_lock(&open_files, fd2, read_lock, 2).unwrap(),
            None
        );
    }
}
