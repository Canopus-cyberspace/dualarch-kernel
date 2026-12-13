use core::sync::atomic::{AtomicUsize, Ordering};

use crate::arch::contract::{BoundaryMode, BspServices, UserMmuState};
use crate::core::fs::{
    builtin_dir_entry_at, builtin_directory_uses_overlay_entries, builtin_ioctl,
    builtin_is_proc_fd_dir, builtin_is_proc_fdinfo_dir, builtin_open, builtin_path_for_open_file,
    builtin_read_at, builtin_readlink, builtin_stat, builtin_stat_open, builtin_user_output_fd,
    builtin_write, copy_link_target, proc_cmdline_open_description, proc_cmdline_stat,
    proc_cmdline_stat_open, proc_exe_link_matches, proc_exe_link_stat, proc_fd_dir_entry,
    proc_fd_link_number, proc_fd_link_stat, proc_fdinfo_dir_entry, proc_fdinfo_fd_from_inode,
    proc_fdinfo_open_description, proc_fdinfo_stat, proc_maps_open_description,
    proc_pid_generated_read_at, proc_pid_generated_stat, proc_pid_generated_stat_open,
    resolve_path, seek_offset, stdio_terminal_ioctl, EpollEvent, EpollInterest, EpollTable,
    EventFdTable, FdError, FdTable, FileFlockWaitKey, FileIdentity, FilePageCache,
    FilePageCacheKey, FileRecordLock, FileRecordLockRequest, FileRecordLockWaitKey, FlockOperation,
    InotifyTable, MessageQueueAttributes, MessageQueueCreateAttr, MessageQueueNotification,
    MessageQueueReceiveResult, MessageQueueSendResult, MessageQueueTable, MmapFileBacking,
    MountedRootfs, OpenFileDescription, OpenFileTable, OpenOptions, OpenResolveFlags, PipeTable,
    SignalFdRecord, SignalFdTable, SocketBooleanOption, SocketDomain, SocketEndpoint, SocketInfo,
    SocketIntegerOption, SocketLinger, SocketPeerCredentials, SocketReceiveMode,
    SocketReceiveResult, SocketShutdown, SocketTable, SocketType, SyscallVfs, TimerFdSpec,
    TimerFdTable, VfsDirEntry, VfsError, VfsIoctl, VfsMountTable, VfsNodeKind, VfsPath,
    VfsPathBuffer, VfsRuntimeError, VfsStat, VfsTimestamp, VfsXattrSetMode, WritableOverlay,
    FILE_PAGE_CACHE_PAGE_BYTES, FIONREAD_REQUEST, IN_ACCESS, IN_ATTRIB, IN_CLOSE_NOWRITE,
    IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_DONT_FOLLOW, IN_MODIFY, IN_MOVED_FROM,
    IN_MOVED_TO, IN_MOVE_SELF, IN_OPEN, OPEN_FLAG_NONBLOCK, SIGNALFD_SIGINFO_SIZE,
    SIOCGIFADDR_REQUEST, SIOCGIFBRDADDR_REQUEST, SIOCGIFCONF_REQUEST, SIOCGIFDSTADDR_REQUEST,
    SIOCGIFFLAGS_REQUEST, SIOCGIFHWADDR_REQUEST, SIOCGIFINDEX_REQUEST, SIOCGIFMAP_REQUEST,
    SIOCGIFMTU_REQUEST, SIOCGIFNAME_REQUEST, SIOCGIFNETMASK_REQUEST, SIOCGIFPFLAGS_REQUEST,
    SIOCGIFTXQLEN_REQUEST, SIOCOUTQNSD_REQUEST, SOCKET_BIND_DEVICE_BYTES, SOCKET_TIMEVAL_BYTES,
    TIOCOUTQ_REQUEST, VFS_ACCESS_R_OK, VFS_ACCESS_W_OK, VFS_ACCESS_X_OK, VFS_MOUNT_CAPACITY,
    VFS_PATH_MAX,
};
use crate::core::loader::{
    executable_interpreter, prepare_executable_image, prepare_interpreted_executable_image,
    AuxEntry,
};
use crate::core::mm::{
    MappingFlags, MemoryFoundation, PageTableRoot, ProcessMemoryAccess, UserFaultAccess,
    UserMemoryMapper, UserMemoryReader, UserMemoryWriter, PAGE_SIZE,
};
use crate::core::scheduler::{self, SchedulerError, EDF_TASK_CAPACITY};
use crate::core::syscall::{
    dispatch_single_with_runtime, dispatch_with_runtime, ExecRequest, SyscallError, SyscallFrame,
    SyscallOutcome,
};
use crate::core::task::{
    credentials_for_process, single_exec_identity_snapshot, single_mark_shared_file_page_dirty,
    single_parent_pid, single_peek_exited_child, single_pid, single_proc_snapshot,
    single_reset_signal_state_for_exec, single_restore_exec_identity, single_set_rseq_registration,
    single_set_user_memory_state_from_address_space, single_signal_pending_mask,
    single_supplementary_group_at, single_supplementary_group_count,
    single_take_pending_signal_info, single_thread_group, single_user_shared_file_vma_at,
    ChildWaitSelector, PendingUserEntry, Pid, Process, ProcessCredentials, CAP_MKNOD, SIGCHLD,
};
use crate::kernel::exec::executable_abi;
use crate::official::user_output::{write_user_fd, UserOutputError};

// 引入 exec_runtime 子模块，将exec_runtime 相关逻辑从当前入口拆开。
mod exec_runtime;
// 引入 path_resolution 子模块，将path_resolution 相关逻辑从当前入口拆开。
mod path_resolution;
pub(crate) mod prefault;
// 引入 runtime_nodes 子模块，将runtime_nodes 相关逻辑从当前入口拆开。
mod runtime_nodes;
// 引入 vfs_backend 子模块，将vfs_backend 相关逻辑从当前入口拆开。
mod vfs_backend;

use super::exec_buffer::exec_scratch_buffer;
use exec_runtime::close_final_runtime_description;
pub use exec_runtime::exec_from_syscall;
use path_resolution::*;
use runtime_nodes::*;
use vfs_backend::{notify_inotify_description, ActiveSyscallVfs};

// ACTIVE_ROOTFS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static ACTIVE_ROOTFS: AtomicUsize = AtomicUsize::new(0);
// ACTIVE_MEMORY 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static ACTIVE_MEMORY: AtomicUsize = AtomicUsize::new(0);
// PRIVATE_FD_GROUP_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const PRIVATE_FD_GROUP_BASE: usize = usize::MAX - EDF_TASK_CAPACITY + 1;
// ACTIVE_FD_TABLE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut ACTIVE_FD_TABLE: FdTable = FdTable::new();
// OPEN_FILE_TABLE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut OPEN_FILE_TABLE: OpenFileTable = OpenFileTable::new();
// ACTIVE_OVERLAY 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[cfg_attr(target_arch = "riscv64", link_section = ".sdata.active_overlay")]
static mut ACTIVE_OVERLAY: WritableOverlay = WritableOverlay::new();
// ACTIVE_MOUNTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut ACTIVE_MOUNTS: VfsMountTable = VfsMountTable::new();
// ACTIVE_PIPES 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut ACTIVE_PIPES: PipeTable = PipeTable::new();
// ACTIVE_EVENTFDS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut ACTIVE_EVENTFDS: EventFdTable = EventFdTable::new();
// ACTIVE_TIMERFDS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut ACTIVE_TIMERFDS: TimerFdTable = TimerFdTable::new();
// ACTIVE_EPOLLS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut ACTIVE_EPOLLS: EpollTable = EpollTable::new();
// ACTIVE_SIGNALFDS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut ACTIVE_SIGNALFDS: SignalFdTable = SignalFdTable::new();
// ACTIVE_INOTIFIES 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut ACTIVE_INOTIFIES: InotifyTable = InotifyTable::new();
// ACTIVE_MQUEUES 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut ACTIVE_MQUEUES: MessageQueueTable = MessageQueueTable::new();
// ACTIVE_SOCKETS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut ACTIVE_SOCKETS: SocketTable = SocketTable::new();
// ACTIVE_FILE_PAGE_CACHE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut ACTIVE_FILE_PAGE_CACHE: FilePageCache = FilePageCache::new();
// ACTIVE_FS_ROOT 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut ACTIVE_FS_ROOT: VfsPathBuffer = VfsPathBuffer::root();
// ACTIVE_CWD 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut ACTIVE_CWD: VfsPathBuffer = VfsPathBuffer::root();
// ACTIVE_EXEC_PATH 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut ACTIVE_EXEC_PATH: VfsPathBuffer = VfsPathBuffer::root();
// ACTIVE_CMDLINE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut ACTIVE_CMDLINE: ActiveCmdline = ActiveCmdline::empty();
// ACTIVE_BSP 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut ACTIVE_BSP: Option<BspServices> = None;
// TASK_RUNTIME_PID 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_RUNTIME_PID: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// TASK_RUNTIME_FD_GROUP 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_RUNTIME_FD_GROUP: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];

// SYSCALL_EXEC_ARG_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
const SYSCALL_EXEC_ARG_COUNT: usize = 64;
// SYSCALL_EXEC_ENV_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
const SYSCALL_EXEC_ENV_COUNT: usize = 64;
// SYSCALL_INTERPRETER_ARG_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
const SYSCALL_INTERPRETER_ARG_COUNT: usize = SYSCALL_EXEC_ARG_COUNT + 3;
// ACTIVE_CMDLINE_BYTES 是系统调用运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ACTIVE_CMDLINE_BYTES: usize = 2048;
// 用户 mmap 区域起点，避开程序段、堆和用户栈的常用地址范围。
const USER_MMAP_BASE: usize = 0x1_0000_0000;
// AT_PAGESZ 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_PAGESZ: usize = 6;
// AT_UID 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_UID: usize = 11;
// AT_EUID 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_EUID: usize = 12;
// AT_GID 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_GID: usize = 13;
// AT_EGID 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_EGID: usize = 14;
// AT_CLKTCK 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_CLKTCK: usize = 17;
// AT_SECURE 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_SECURE: usize = 23;
// Linux 用户态时间 tick 频率，times 等接口按这个约定换算。
const LINUX_USER_HZ: usize = 100;
// 写入用户栈的 auxv 项数量，用来预先计算栈布局。
const EXEC_AUXV_COUNT: usize = 7;
// EMPTY_RUNTIME_PID 是系统调用运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EMPTY_RUNTIME_PID: usize = 0;
// RUNTIME_SYMLINK_MAX_DEPTH 固定长度或数量边界，相关检查统一引用这个约束。
const RUNTIME_SYMLINK_MAX_DEPTH: usize = 16;
// LINK_AT_SYMLINK_FOLLOW 是系统调用运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LINK_AT_SYMLINK_FOLLOW: usize = 0x400;
// LINK_AT_EMPTY_PATH 是系统调用运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LINK_AT_EMPTY_PATH: usize = 0x1000;
// RENAME_NOREPLACE 是系统调用运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const RENAME_NOREPLACE: usize = 1;
// RENAME_EXCHANGE 是系统调用运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const RENAME_EXCHANGE: usize = 2;
// RENAME_WHITEOUT 是系统调用运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const RENAME_WHITEOUT: usize = 4;
// RENAME_SUPPORTED_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const RENAME_SUPPORTED_FLAGS: usize = RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT;
// VFS_MODE_STICKY 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const VFS_MODE_STICKY: u16 = 0o1000;
// VFS_MODE_SETGID 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const VFS_MODE_SETGID: u16 = 0o2000;
// STANDARD_TMP_COMPONENT 是系统调用运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const STANDARD_TMP_COMPONENT: &[u8] = b"tmp";
// STANDARD_TMP_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const STANDARD_TMP_MODE: u16 = 0o1777;

// ActiveCmdline 是 系统调用运行时 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct ActiveCmdline {
    bytes: [u8; ACTIVE_CMDLINE_BYTES],
    len: usize,
}

// RuntimeFinalSymlink 列出系统调用运行时的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RuntimeFinalSymlink {
    Follow,
    Keep,
}

// RuntimeSymlinkTarget 列出系统调用运行时的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RuntimeSymlinkTarget {
    None,
    Path(usize),
    NonPath,
}

// 集中实现 ActiveCmdline 的方法，确保字段不变量只在类型内部被维护。
impl ActiveCmdline {
    // 构造 系统调用运行时 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            bytes: [0; ACTIVE_CMDLINE_BYTES],
            len: 0,
        }
    }

    // 构造 from argv 对应值，并在入口处建立字段之间的不变量。
    fn from_argv(argv: &[&[u8]]) -> Self {
        let mut cmdline = Self::empty();
        let mut arg_index = 0usize;
        while arg_index < argv.len() {
            cmdline.push_arg(argv[arg_index]);
            arg_index += 1;
        }
        cmdline
    }

    // 把 arg 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn push_arg(&mut self, arg: &[u8]) {
        let available = self.bytes.len().saturating_sub(self.len);
        let copy_len = core::cmp::min(available, arg.len());
        if copy_len != 0 {
            self.bytes[self.len..self.len + copy_len].copy_from_slice(&arg[..copy_len]);
            self.len += copy_len;
        }
        if self.len < self.bytes.len() {
            self.bytes[self.len] = 0;
            self.len += 1;
        }
    }

    // 返回 bytes 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    // 返回 len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn len(self) -> usize {
        self.len
    }
}

// ActiveRuntimeSnapshot 是 系统调用运行时 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
pub struct ActiveRuntimeSnapshot {
    root: VfsPathBuffer,
    cwd: VfsPathBuffer,
    exec_path: VfsPathBuffer,
    cmdline: ActiveCmdline,
    fd_table: FdTable,
}

// 集中实现 ActiveRuntimeSnapshot 的方法，确保字段不变量只在类型内部被维护。
impl ActiveRuntimeSnapshot {
    // 构造 系统调用运行时 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            root: VfsPathBuffer::root(),
            cwd: VfsPathBuffer::root(),
            exec_path: VfsPathBuffer::root(),
            cmdline: ActiveCmdline::empty(),
            fd_table: FdTable::new(),
        }
    }
}

// TASK_RUNTIME_SNAPSHOT 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut TASK_RUNTIME_SNAPSHOT: [ActiveRuntimeSnapshot; EDF_TASK_CAPACITY] =
    [ActiveRuntimeSnapshot::empty(); EDF_TASK_CAPACITY];

// TaskRuntimeError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskRuntimeError {
    FileDescriptor(FdError),
    InvalidPid,
    NotRegistered,
    SlotFull,
}

// TaskRuntimeSwitch 是 系统调用运行时 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
pub struct TaskRuntimeSwitch {
    current_pid: Pid,
    next_pid: Pid,
}

// install_rootfs 是 系统调用运行时 的辅助函数，负责 install rootfs 相关的状态更新或结果计算。
pub fn install_rootfs(
    bsp: BspServices,
    memory: &mut MemoryFoundation,
    rootfs: &mut MountedRootfs,
    cwd: VfsPathBuffer,
    exec_path: VfsPathBuffer,
) {
    install_rootfs_with_root(bsp, memory, rootfs, VfsPathBuffer::root(), cwd, exec_path);
}

// install_rootfs_with_root 是 系统调用运行时 的辅助函数，负责 install rootfs with root 相关的状态更新或结果计算。
pub fn install_rootfs_with_root(
    bsp: BspServices,
    memory: &mut MemoryFoundation,
    rootfs: &mut MountedRootfs,
    root: VfsPathBuffer,
    cwd: VfsPathBuffer,
    exec_path: VfsPathBuffer,
) {
    active_open_file_table_mut().reset();
    active_fd_table_mut().reset();
    install_stdio_fds();
    active_overlay_mut().reset();
    seed_standard_runtime_dirs(root);
    active_mounts_mut().reset();
    active_pipe_table_mut().reset();
    active_eventfd_table_mut().reset();
    active_timerfd_table_mut().reset();
    active_epoll_table_mut().reset();
    active_signalfd_table_mut().reset();
    active_inotify_table_mut().reset();
    active_message_queue_table_mut().reset();
    active_socket_table_mut().reset();
    active_file_page_cache_mut().reset();
    set_active_fs_root(root);
    set_active_cwd(cwd);
    set_active_exec_path(exec_path);
    set_active_cmdline_from_argv(&[exec_path.bytes()]);
    unsafe {
        core::ptr::addr_of_mut!(ACTIVE_BSP).write(Some(bsp));
    }
    ACTIVE_MEMORY.store(memory as *mut MemoryFoundation as usize, Ordering::Release);
    ACTIVE_ROOTFS.store(rootfs as *mut MountedRootfs as usize, Ordering::Release);
    let _ = save_active_runtime_for_task(single_pid());
}

// seed_standard_runtime_dirs 是 系统调用运行时 的辅助函数，负责 seed standard runtime dirs 相关的状态更新或结果计算。
fn seed_standard_runtime_dirs(root: VfsPathBuffer) {
    let root_path = match root.as_path() {
        Ok(path) => path,
        Err(_) => return,
    };
    let tmp_path = match resolve_path(root_path, STANDARD_TMP_COMPONENT) {
        Ok(path) => path,
        Err(_) => return,
    };
    let tmp_vfs_path = match tmp_path.as_path() {
        Ok(path) => path,
        Err(_) => return,
    };
    let _ = active_overlay_mut().mkdir(tmp_vfs_path, STANDARD_TMP_MODE, 0, 0);
}

// clear_rootfs 是 系统调用运行时 的辅助函数，负责 clear rootfs 相关的状态更新或结果计算。
pub fn clear_rootfs() {
    ACTIVE_ROOTFS.store(0, Ordering::Release);
    ACTIVE_MEMORY.store(0, Ordering::Release);
    unsafe {
        core::ptr::addr_of_mut!(ACTIVE_BSP).write(None);
    }
    active_fd_table_mut().reset();
    active_open_file_table_mut().reset();
    active_overlay_mut().reset();
    active_mounts_mut().reset();
    active_pipe_table_mut().reset();
    active_eventfd_table_mut().reset();
    active_timerfd_table_mut().reset();
    active_epoll_table_mut().reset();
    active_signalfd_table_mut().reset();
    active_inotify_table_mut().reset();
    active_message_queue_table_mut().reset();
    active_file_page_cache_mut().reset();
    set_active_fs_root(VfsPathBuffer::root());
    set_active_cwd(VfsPathBuffer::root());
    set_active_exec_path(VfsPathBuffer::root());
    set_active_cmdline(ActiveCmdline::empty());
    clear_task_runtimes();
}

// active_runtime_snapshot 是 系统调用运行时 的辅助函数，负责 active runtime snapshot 相关的状态更新或结果计算。
pub fn active_runtime_snapshot() -> ActiveRuntimeSnapshot {
    ActiveRuntimeSnapshot {
        root: active_fs_root(),
        cwd: active_cwd(),
        exec_path: active_exec_path(),
        cmdline: active_cmdline(),
        fd_table: active_fd_table(),
    }
}

// restore_active_runtime_snapshot 是 系统调用运行时 的辅助函数，负责 restore active runtime snapshot 相关的状态更新或结果计算。
pub fn restore_active_runtime_snapshot(snapshot: ActiveRuntimeSnapshot) {
    set_active_fs_root(snapshot.root);
    set_active_cwd(snapshot.cwd);
    set_active_exec_path(snapshot.exec_path);
    set_active_cmdline(snapshot.cmdline);
    set_active_fd_table(snapshot.fd_table);
}

// register_task_runtime 是 系统调用运行时 的辅助函数，负责 register task runtime 相关的状态更新或结果计算。
pub fn register_task_runtime(
    pid: Pid,
    snapshot: ActiveRuntimeSnapshot,
) -> Result<(), TaskRuntimeError> {
    let fd_group = task_runtime_fd_group(pid).unwrap_or(pid.value());
    register_task_runtime_with_fd_group(pid, snapshot, fd_group)
}

// 处理 unshare active fd table 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn unshare_active_fd_table() -> Result<(), TaskRuntimeError> {
    let current = single_pid();
    let pid_value = validate_runtime_pid(current)?;
    let slot = match find_task_runtime_slot(pid_value) {
        Some(slot) => slot,
        None => return Ok(()),
    };
    let fd_group = TASK_RUNTIME_FD_GROUP[slot].load(Ordering::Acquire);
    if fd_group == 0 {
        return Ok(());
    }

    let active = active_fd_table();
    let shared = fd_group_has_other_member(fd_group, slot);
    let private = if shared {
        active
            .clone_for_fork(active_open_file_table_mut())
            .map_err(TaskRuntimeError::FileDescriptor)?
    } else {
        active
    };
    if shared {
        propagate_fd_table_to_group(fd_group, active, Some(slot));
        set_active_fd_table(private);
    }
    TASK_RUNTIME_FD_GROUP[slot].store(private_fd_group_for_slot(slot), Ordering::Release);
    let mut snapshot = active_runtime_snapshot();
    snapshot.fd_table = private;
    write_task_runtime_slot(slot, snapshot);
    Ok(())
}

// 处理 register task runtime with fd group 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn register_task_runtime_with_fd_group(
    pid: Pid,
    snapshot: ActiveRuntimeSnapshot,
    fd_group: usize,
) -> Result<(), TaskRuntimeError> {
    let pid_value = validate_runtime_pid(pid)?;
    let slot = match find_task_runtime_slot(pid_value) {
        Some(slot) => slot,
        None => reserve_task_runtime_slot(pid_value)?,
    };
    TASK_RUNTIME_FD_GROUP[slot].store(fd_group, Ordering::Release);
    write_task_runtime_slot(slot, snapshot);
    propagate_fd_table_to_group(fd_group, snapshot.fd_table, Some(slot));
    Ok(())
}

// register_fork_task_runtime 是 系统调用运行时 的辅助函数，负责 register fork task runtime 相关的状态更新或结果计算。
pub fn register_fork_task_runtime(
    pid: Pid,
    snapshot: ActiveRuntimeSnapshot,
    share_files: bool,
) -> Result<(), TaskRuntimeError> {
    let mut child_snapshot = snapshot;
    if share_files {
        let parent = single_pid();
        let fd_group = task_runtime_fd_group(parent)
            .or_else(|| single_thread_group(parent).map(|pid| pid.value()))
            .unwrap_or(parent.value());
        return register_task_runtime_with_fd_group(pid, child_snapshot, fd_group);
    }

    child_snapshot.fd_table = snapshot
        .fd_table
        .clone_for_fork(active_open_file_table_mut())
        .map_err(TaskRuntimeError::FileDescriptor)?;
    if let Err(error) = register_task_runtime_with_fd_group(pid, child_snapshot, pid.value()) {
        child_snapshot
            .fd_table
            .close_all_with(active_open_file_table_mut(), |_| {});
        return Err(error);
    }
    Ok(())
}

// 处理 open pidfd for fork child 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn open_pidfd_for_fork_child(pid: Pid) -> Result<usize, SyscallError> {
    if single_proc_snapshot(pid).is_none() {
        return Err(SyscallError::NoProcess);
    }
    let description = OpenFileDescription::pidfd(pid.value(), false);
    active_fd_table_mut()
        .insert(active_open_file_table_mut(), description, true)
        .map_err(map_runtime_fd_error)
}

// 处理 close active runtime fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn close_active_runtime_fd(fd: usize) {
    active_epoll_table_mut().remove_fd_from_all(fd);
    let record_lock_key = release_active_record_locks_for_fd(fd).ok().flatten();
    if let Ok(Some(description)) =
        active_fd_table_mut().close_and_take(active_open_file_table_mut(), fd)
    {
        close_final_runtime_description(description);
    }
    wake_record_lock_key(record_lock_key);
}

// 释放 active record locks for fd 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn release_active_record_locks_for_fd(fd: usize) -> Result<Option<FileRecordLockWaitKey>, FdError> {
    active_fd_table_mut().release_record_locks_for_fd(
        active_open_file_table_mut(),
        fd,
        single_pid().value(),
    )
}

// wake_record_lock_key 是 系统调用运行时 的辅助函数，负责 wake record lock key 相关的状态更新或结果计算。
fn wake_record_lock_key(key: Option<FileRecordLockWaitKey>) {
    if let Some(key) = key {
        wake_record_lock_waiters_for_key(key);
    }
}

// wake_record_lock_waiters_for_key 是 系统调用运行时 的辅助函数，负责 wake record lock waiters for key 相关的状态更新或结果计算。
fn wake_record_lock_waiters_for_key(key: FileRecordLockWaitKey) {
    let _ = scheduler::wake_record_lock_waiters(key.inode(), key.kind());
}

// 将 runtime fd error 映射为调用方需要的错误码或状态。
const fn map_runtime_fd_error(error: FdError) -> SyscallError {
    match error {
        FdError::AlreadyConnected => SyscallError::AlreadyConnected,
        FdError::BadFileDescriptor => SyscallError::BadFileDescriptor,
        FdError::BrokenPipe => SyscallError::BrokenPipe,
        FdError::ConnectionRefused => SyscallError::ConnectionRefused,
        FdError::Exists => SyscallError::Exists,
        FdError::IllegalSeek => SyscallError::IllegalSeek,
        FdError::InvalidOffset => SyscallError::Invalid,
        FdError::MessageSize => SyscallError::MessageSize,
        FdError::NoEntry => SyscallError::NoEntry,
        FdError::NoSpace => SyscallError::NoSpace,
        FdError::NotConnected => SyscallError::NotConnected,
        FdError::NotDirectory => SyscallError::NotDirectory,
        FdError::NotRegularFile => SyscallError::IsDirectory,
        FdError::NotSupported => SyscallError::NotSupported,
        FdError::PermissionDenied => SyscallError::PermissionDenied,
        FdError::ResourceBusy => SyscallError::Busy,
        FdError::TableFull => SyscallError::TooManyOpenFiles,
        FdError::WouldBlock => SyscallError::WouldBlock,
    }
}

// 将 runtime vfs error 映射为调用方需要的错误码或状态。
const fn map_runtime_vfs_error(error: VfsRuntimeError) -> SyscallError {
    match error {
        VfsRuntimeError::Fd(error) => map_runtime_fd_error(error),
        VfsRuntimeError::Vfs(error) => match error {
            VfsError::AlreadyExists => SyscallError::Exists,
            VfsError::Block(_) => SyscallError::Io,
            VfsError::CrossDevice => SyscallError::CrossDevice,
            VfsError::DirectoryExpected => SyscallError::NotDirectory,
            VfsError::DirectoryNotEmpty => SyscallError::DirectoryNotEmpty,
            VfsError::EmptyFile => SyscallError::Invalid,
            VfsError::FileTooLarge => SyscallError::FileTooLarge,
            VfsError::InvalidPath | VfsError::MetadataCorrupt | VfsError::Range => {
                SyscallError::Invalid
            }
            VfsError::NoData => SyscallError::NoData,
            VfsError::NoSpace => SyscallError::NoSpace,
            VfsError::NotExecutable => SyscallError::PermissionDenied,
            VfsError::NotRegularFile => SyscallError::IsDirectory,
            VfsError::OperationNotPermitted => SyscallError::OperationNotPermitted,
            VfsError::PathNotFound => SyscallError::NoEntry,
            VfsError::PermissionDenied => SyscallError::PermissionDenied,
            VfsError::ReadOnlyFilesystem => SyscallError::ReadOnlyFilesystem,
            VfsError::RootfsSourceMissing => SyscallError::NoDevice,
            VfsError::TooManySymlinks => SyscallError::TooManySymlinks,
            VfsError::UnsupportedPath | VfsError::UnsupportedRootfs => SyscallError::Unsupported,
        },
    }
}

// 将 runtime user map error 映射为调用方需要的错误码或状态。
const fn map_runtime_user_map_error(error: crate::core::mm::UserMapError) -> SyscallError {
    match error {
        crate::core::mm::UserMapError::FrameExhausted => SyscallError::NoMemory,
        crate::core::mm::UserMapError::AddressOverflow
        | crate::core::mm::UserMapError::AlreadyMapped
        | crate::core::mm::UserMapError::InvalidRange
        | crate::core::mm::UserMapError::PermissionDenied => SyscallError::Invalid,
        crate::core::mm::UserMapError::NotReady => SyscallError::NoDevice,
        crate::core::mm::UserMapError::Unsupported => SyscallError::Unsupported,
    }
}

// save_active_runtime_for_task 是 系统调用运行时 的辅助函数，负责 save active runtime for task 相关的状态更新或结果计算。
pub fn save_active_runtime_for_task(pid: Pid) -> Result<(), TaskRuntimeError> {
    register_task_runtime(pid, active_runtime_snapshot())
}

// restore_task_runtime 是 系统调用运行时 的辅助函数，负责 restore task runtime 相关的状态更新或结果计算。
pub fn restore_task_runtime(pid: Pid) -> Result<(), TaskRuntimeError> {
    let snapshot = task_runtime_snapshot(pid)?;
    restore_active_runtime_snapshot(snapshot);
    Ok(())
}

// 释放 task runtime 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
pub fn release_task_runtime(pid: Pid) -> Result<(), TaskRuntimeError> {
    let pid_value = validate_runtime_pid(pid)?;
    let slot = find_task_runtime_slot(pid_value).ok_or(TaskRuntimeError::NotRegistered)?;
    let fd_group = TASK_RUNTIME_FD_GROUP[slot].load(Ordering::Acquire);
    let mut snapshot = if pid == single_pid() {
        active_runtime_snapshot()
    } else {
        task_runtime_snapshot(pid)?
    };
    if fd_group != 0 && fd_group_has_other_member(fd_group, slot) {
        propagate_fd_table_to_group(fd_group, snapshot.fd_table, Some(slot));
    } else {
        snapshot.fd_table.close_all_with_record_locks(
            active_open_file_table_mut(),
            pid.value(),
            wake_record_lock_waiters_for_key,
            close_final_runtime_description,
        );
    }
    if pid == single_pid() {
        set_active_fd_table(FdTable::new());
    }
    TASK_RUNTIME_FD_GROUP[slot].store(0, Ordering::Release);
    TASK_RUNTIME_PID[slot].store(EMPTY_RUNTIME_PID, Ordering::Release);
    write_task_runtime_slot(slot, ActiveRuntimeSnapshot::empty());
    Ok(())
}

// prepare_task_runtime_switch 是 系统调用运行时 的辅助函数，负责 prepare task runtime switch 相关的状态更新或结果计算。
pub fn prepare_task_runtime_switch(
    current_pid: Pid,
    next_pid: Pid,
) -> Result<TaskRuntimeSwitch, TaskRuntimeError> {
    let current_snapshot = active_runtime_snapshot();
    register_task_runtime(current_pid, current_snapshot)?;
    let _ = task_runtime_snapshot(next_pid)?;
    Ok(TaskRuntimeSwitch {
        current_pid,
        next_pid,
    })
}

// enter_next_task_runtime 是 系统调用运行时 的辅助函数，负责 enter next task runtime 相关的状态更新或结果计算。
pub fn enter_next_task_runtime(runtime_switch: TaskRuntimeSwitch) {
    if let Ok(snapshot) = task_runtime_snapshot(runtime_switch.next_pid) {
        restore_active_runtime_snapshot(snapshot);
    }
}

// restore_current_task_runtime 是 系统调用运行时 的辅助函数，负责 restore current task runtime 相关的状态更新或结果计算。
pub fn restore_current_task_runtime(runtime_switch: TaskRuntimeSwitch) {
    if let Ok(snapshot) = task_runtime_snapshot(runtime_switch.current_pid) {
        restore_active_runtime_snapshot(snapshot);
    }
}

// 根据调用号、事件类型或资源状态分派 with memory。
pub fn dispatch_with_memory<
    R: UserMemoryReader + UserMemoryWriter + UserMemoryMapper + ProcessMemoryAccess,
>(
    frame: SyscallFrame,
    process: &mut Process,
    memory: &R,
) -> SyscallOutcome {
    let vfs = ActiveSyscallVfs;
    dispatch_with_runtime(frame, process, memory, &vfs)
}

// 根据调用号、事件类型或资源状态分派 single with memory。
pub fn dispatch_single_with_memory<
    R: UserMemoryReader + UserMemoryWriter + UserMemoryMapper + ProcessMemoryAccess,
>(
    frame: SyscallFrame,
    memory: &R,
) -> SyscallOutcome {
    let vfs = ActiveSyscallVfs;
    dispatch_single_with_runtime(frame, memory, &vfs)
}

// 把 shared file user page fault 中的外部标识解析成 系统调用运行时 可以操作的内部对象。
pub fn resolve_shared_file_user_page_fault<M: UserMemoryMapper>(
    memory: &M,
    page_start: usize,
    access: UserFaultAccess,
    flags: MappingFlags,
) -> Result<(), SyscallError> {
    let shared = single_user_shared_file_vma_at(page_start).ok_or(SyscallError::Unsupported)?;
    let file_offset = shared
        .file_offset_for(page_start)
        .ok_or(SyscallError::Invalid)?;
    let vfs = ActiveSyscallVfs;
    let mut page = [0u8; PAGE_SIZE];
    let read = vfs
        .read_mapped_file(
            shared.inode(),
            shared.file_byte_len() as u64,
            file_offset,
            &mut page,
        )
        .map_err(map_runtime_vfs_error)?;
    if read < PAGE_SIZE {
        page[read..].fill(0);
    }

    let map_flags = if access == UserFaultAccess::Write && flags.is_writable() {
        if !single_mark_shared_file_page_dirty(page_start) {
            return Err(SyscallError::NoMemory);
        }
        flags
    } else if flags.is_writable() {
        MappingFlags::user(flags.is_readable(), false, flags.is_executable())
    } else {
        flags
    };
    memory
        .map_user_page_with_bytes(page_start, map_flags, &page)
        .map_err(map_runtime_user_map_error)
}

// complete_ppoll_after_wait 是 系统调用运行时 的辅助函数，负责 complete ppoll after wait 相关的状态更新或结果计算。
pub fn complete_ppoll_after_wait<R: UserMemoryReader + UserMemoryWriter>(
    pid: Pid,
    fds: usize,
    nfds: usize,
    memory: &R,
) -> isize {
    let vfs = ActiveSyscallVfs;
    crate::core::syscall::complete_ppoll_after_wait(pid, fds, nfds, memory, &vfs)
}

// complete_pselect6_after_wait 是 系统调用运行时 的辅助函数，负责 complete pselect6 after wait 相关的状态更新或结果计算。
pub fn complete_pselect6_after_wait<R: UserMemoryReader + UserMemoryWriter>(
    pid: Pid,
    nfds: usize,
    readfds: usize,
    writefds: usize,
    exceptfds: usize,
    memory: &R,
) -> isize {
    let vfs = ActiveSyscallVfs;
    crate::core::syscall::complete_pselect6_after_wait(
        pid, nfds, readfds, writefds, exceptfds, memory, &vfs,
    )
}

// complete_epoll_after_wait 是 系统调用运行时 的辅助函数，负责 complete epoll after wait 相关的状态更新或结果计算。
pub fn complete_epoll_after_wait<R: UserMemoryWriter>(
    pid: Pid,
    epfd: usize,
    events: usize,
    maxevents: usize,
    memory: &R,
) -> isize {
    let vfs = ActiveSyscallVfs;
    crate::core::syscall::complete_epoll_after_wait(pid, epfd, events, maxevents, memory, &vfs)
}

// complete_rt_sigtimedwait_after_wait 是 系统调用运行时 的辅助函数，负责 complete rt sigtimedwait after wait 相关的状态更新或结果计算。
pub fn complete_rt_sigtimedwait_after_wait<R: UserMemoryWriter>(
    pid: Pid,
    signal_set: usize,
    info_ptr: usize,
    wake_micros: usize,
    memory: &R,
) -> isize {
    crate::core::syscall::complete_rt_sigtimedwait_after_wait(
        pid,
        signal_set,
        info_ptr,
        wake_micros,
        memory,
    )
}

// complete_rt_sigsuspend_after_wait 是 系统调用运行时 的辅助函数，负责 complete rt sigsuspend after wait 相关的状态更新或结果计算。
pub fn complete_rt_sigsuspend_after_wait(
    pid: Pid,
    signal_set: usize,
    previous_mask: usize,
) -> isize {
    crate::core::syscall::complete_rt_sigsuspend_after_wait(pid, signal_set, previous_mask)
}

// 校验 runtime pid，提前拒绝越界、空指针或不受支持的组合。
fn validate_runtime_pid(pid: Pid) -> Result<usize, TaskRuntimeError> {
    let pid_value = pid.value();
    if pid_value == EMPTY_RUNTIME_PID {
        Err(TaskRuntimeError::InvalidPid)
    } else {
        Ok(pid_value)
    }
}

// 把 task runtime slot 中的外部标识解析成 系统调用运行时 可以操作的内部对象。
fn find_task_runtime_slot(pid_value: usize) -> Option<usize> {
    let mut slot = 0usize;
    while slot < EDF_TASK_CAPACITY {
        if TASK_RUNTIME_PID[slot].load(Ordering::Acquire) == pid_value {
            return Some(slot);
        }
        slot += 1;
    }
    None
}

// 为 task runtime slot 预留资源，容量不足时不修改已有状态。
fn reserve_task_runtime_slot(pid_value: usize) -> Result<usize, TaskRuntimeError> {
    let mut slot = 0usize;
    while slot < EDF_TASK_CAPACITY {
        if TASK_RUNTIME_PID[slot]
            .compare_exchange(
                EMPTY_RUNTIME_PID,
                pid_value,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            return Ok(slot);
        }
        slot += 1;
    }
    Err(TaskRuntimeError::SlotFull)
}

// task_runtime_snapshot 是 系统调用运行时 的辅助函数，负责 task runtime snapshot 相关的状态更新或结果计算。
fn task_runtime_snapshot(pid: Pid) -> Result<ActiveRuntimeSnapshot, TaskRuntimeError> {
    let pid_value = validate_runtime_pid(pid)?;
    let slot = find_task_runtime_slot(pid_value).ok_or(TaskRuntimeError::NotRegistered)?;
    Ok(unsafe {
        core::ptr::addr_of!(TASK_RUNTIME_SNAPSHOT)
            .cast::<ActiveRuntimeSnapshot>()
            .add(slot)
            .read()
    })
}

// 处理 task runtime fd group 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn task_runtime_fd_group(pid: Pid) -> Option<usize> {
    let slot = find_task_runtime_slot(pid.value())?;
    let group = TASK_RUNTIME_FD_GROUP[slot].load(Ordering::Acquire);
    (group != 0).then_some(group)
}

// 处理 fd group has other member 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn fd_group_has_other_member(fd_group: usize, skip_slot: usize) -> bool {
    let mut slot = 0usize;
    while slot < EDF_TASK_CAPACITY {
        if slot != skip_slot
            && TASK_RUNTIME_PID[slot].load(Ordering::Acquire) != EMPTY_RUNTIME_PID
            && TASK_RUNTIME_FD_GROUP[slot].load(Ordering::Acquire) == fd_group
        {
            return true;
        }
        slot += 1;
    }
    false
}

// 处理 private fd group for slot 的文件资源，统一 fd 所有权、权限检查和错误返回。
const fn private_fd_group_for_slot(slot: usize) -> usize {
    PRIVATE_FD_GROUP_BASE + slot
}

// 处理 propagate fd table to group 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn propagate_fd_table_to_group(fd_group: usize, fd_table: FdTable, skip_slot: Option<usize>) {
    if fd_group == 0 {
        return;
    }
    let mut slot = 0usize;
    while slot < EDF_TASK_CAPACITY {
        if skip_slot != Some(slot)
            && TASK_RUNTIME_PID[slot].load(Ordering::Acquire) != EMPTY_RUNTIME_PID
            && TASK_RUNTIME_FD_GROUP[slot].load(Ordering::Acquire) == fd_group
        {
            let mut snapshot = unsafe {
                core::ptr::addr_of!(TASK_RUNTIME_SNAPSHOT)
                    .cast::<ActiveRuntimeSnapshot>()
                    .add(slot)
                    .read()
            };
            snapshot.fd_table = fd_table;
            write_task_runtime_slot(slot, snapshot);
        }
        slot += 1;
    }
}

// 写入 task runtime slot，同时集中处理短写、地址错误或输出失败。
fn write_task_runtime_slot(slot: usize, snapshot: ActiveRuntimeSnapshot) {
    unsafe {
        core::ptr::addr_of_mut!(TASK_RUNTIME_SNAPSHOT)
            .cast::<ActiveRuntimeSnapshot>()
            .add(slot)
            .write(snapshot);
    }
}

// clear_task_runtimes 是 系统调用运行时 的辅助函数，负责 clear task runtimes 相关的状态更新或结果计算。
fn clear_task_runtimes() {
    let mut slot = 0usize;
    while slot < EDF_TASK_CAPACITY {
        TASK_RUNTIME_PID[slot].store(EMPTY_RUNTIME_PID, Ordering::Release);
        TASK_RUNTIME_FD_GROUP[slot].store(0, Ordering::Release);
        write_task_runtime_slot(slot, ActiveRuntimeSnapshot::empty());
        slot += 1;
    }
}

// active_rootfs_mut 是 系统调用运行时 的辅助函数，负责 active rootfs mut 相关的状态更新或结果计算。
fn active_rootfs_mut() -> Result<&'static mut MountedRootfs, VfsRuntimeError> {
    let raw = ACTIVE_ROOTFS.load(Ordering::Acquire);
    if raw == 0 {
        return Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing));
    }

    Ok(unsafe { &mut *(raw as *mut MountedRootfs) })
}

// active_memory_mut 是 系统调用运行时 的辅助函数，负责 active memory mut 相关的状态更新或结果计算。
fn active_memory_mut() -> Result<&'static mut MemoryFoundation, isize> {
    let raw = ACTIVE_MEMORY.load(Ordering::Acquire);
    if raw == 0 {
        return Err(SyscallError::NoDevice.errno());
    }

    Ok(unsafe { &mut *(raw as *mut MemoryFoundation) })
}

// active_bsp 是 系统调用运行时 的辅助函数，负责 active bsp 相关的状态更新或结果计算。
fn active_bsp() -> Result<BspServices, isize> {
    match unsafe { core::ptr::addr_of!(ACTIVE_BSP).read() } {
        Some(bsp) => Ok(bsp),
        None => Err(SyscallError::NoDevice.errno()),
    }
}

// 处理 active fd table mut 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn active_fd_table_mut() -> &'static mut FdTable {
    unsafe { &mut *core::ptr::addr_of_mut!(ACTIVE_FD_TABLE) }
}

// 处理 active open file table mut 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn active_open_file_table_mut() -> &'static mut OpenFileTable {
    unsafe { &mut *core::ptr::addr_of_mut!(OPEN_FILE_TABLE) }
}

// 处理 active open file table 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn active_open_file_table() -> &'static OpenFileTable {
    unsafe { &*core::ptr::addr_of!(OPEN_FILE_TABLE) }
}

// 处理 active mounts 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn active_mounts() -> &'static VfsMountTable {
    unsafe { &*core::ptr::addr_of!(ACTIVE_MOUNTS) }
}

// 处理 install stdio fds 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn install_stdio_fds() {
    let _ = active_fd_table_mut().insert_at(
        active_open_file_table_mut(),
        0,
        OpenFileDescription::user_input(),
        false,
    );
    let _ = active_fd_table_mut().insert_at(
        active_open_file_table_mut(),
        1,
        OpenFileDescription::user_output(1),
        false,
    );
    let _ = active_fd_table_mut().insert_at(
        active_open_file_table_mut(),
        2,
        OpenFileDescription::user_output(2),
        false,
    );
}

// 处理 active fd table 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn active_fd_table() -> FdTable {
    unsafe { core::ptr::addr_of!(ACTIVE_FD_TABLE).read() }
}

// 处理 set active fd table 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn set_active_fd_table(table: FdTable) {
    unsafe {
        core::ptr::addr_of_mut!(ACTIVE_FD_TABLE).write(table);
    }
}

// active_overlay 是 系统调用运行时 的辅助函数，负责 active overlay 相关的状态更新或结果计算。
fn active_overlay() -> &'static WritableOverlay {
    unsafe { &*core::ptr::addr_of!(ACTIVE_OVERLAY) }
}

// active_overlay_mut 是 系统调用运行时 的辅助函数，负责 active overlay mut 相关的状态更新或结果计算。
fn active_overlay_mut() -> &'static mut WritableOverlay {
    unsafe { &mut *core::ptr::addr_of_mut!(ACTIVE_OVERLAY) }
}

// 计算或更新 active file page cache，保持页对齐、权限位和地址边界一致。
fn active_file_page_cache() -> &'static FilePageCache {
    unsafe { &*core::ptr::addr_of!(ACTIVE_FILE_PAGE_CACHE) }
}

// 计算或更新 active file page cache mut，保持页对齐、权限位和地址边界一致。
fn active_file_page_cache_mut() -> &'static mut FilePageCache {
    unsafe { &mut *core::ptr::addr_of_mut!(ACTIVE_FILE_PAGE_CACHE) }
}

// 处理 active mounts mut 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn active_mounts_mut() -> &'static mut VfsMountTable {
    unsafe { &mut *core::ptr::addr_of_mut!(ACTIVE_MOUNTS) }
}

// active_pipe_table_mut 是 系统调用运行时 的辅助函数，负责 active pipe table mut 相关的状态更新或结果计算。
fn active_pipe_table_mut() -> &'static mut PipeTable {
    unsafe { &mut *core::ptr::addr_of_mut!(ACTIVE_PIPES) }
}

// active_pipe_table 是 系统调用运行时 的辅助函数，负责 active pipe table 相关的状态更新或结果计算。
fn active_pipe_table() -> &'static PipeTable {
    unsafe { &*core::ptr::addr_of!(ACTIVE_PIPES) }
}

// 处理 active eventfd table mut 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn active_eventfd_table_mut() -> &'static mut EventFdTable {
    unsafe { &mut *core::ptr::addr_of_mut!(ACTIVE_EVENTFDS) }
}

// 处理 active eventfd table 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn active_eventfd_table() -> &'static EventFdTable {
    unsafe { &*core::ptr::addr_of!(ACTIVE_EVENTFDS) }
}

// 处理 active timerfd table mut 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
fn active_timerfd_table_mut() -> &'static mut TimerFdTable {
    unsafe { &mut *core::ptr::addr_of_mut!(ACTIVE_TIMERFDS) }
}

// 处理 active timerfd table 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
fn active_timerfd_table() -> &'static TimerFdTable {
    unsafe { &*core::ptr::addr_of!(ACTIVE_TIMERFDS) }
}

// active_epoll_table_mut 是 系统调用运行时 的辅助函数，负责 active epoll table mut 相关的状态更新或结果计算。
fn active_epoll_table_mut() -> &'static mut EpollTable {
    unsafe { &mut *core::ptr::addr_of_mut!(ACTIVE_EPOLLS) }
}

// active_epoll_table 是 系统调用运行时 的辅助函数，负责 active epoll table 相关的状态更新或结果计算。
fn active_epoll_table() -> &'static EpollTable {
    unsafe { &*core::ptr::addr_of!(ACTIVE_EPOLLS) }
}

// 维护 active signalfd table mut 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn active_signalfd_table_mut() -> &'static mut SignalFdTable {
    unsafe { &mut *core::ptr::addr_of_mut!(ACTIVE_SIGNALFDS) }
}

// 维护 active signalfd table 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn active_signalfd_table() -> &'static SignalFdTable {
    unsafe { &*core::ptr::addr_of!(ACTIVE_SIGNALFDS) }
}

// active_inotify_table_mut 是 系统调用运行时 的辅助函数，负责 active inotify table mut 相关的状态更新或结果计算。
fn active_inotify_table_mut() -> &'static mut InotifyTable {
    unsafe { &mut *core::ptr::addr_of_mut!(ACTIVE_INOTIFIES) }
}

// active_inotify_table 是 系统调用运行时 的辅助函数，负责 active inotify table 相关的状态更新或结果计算。
fn active_inotify_table() -> &'static InotifyTable {
    unsafe { &*core::ptr::addr_of!(ACTIVE_INOTIFIES) }
}

// active_message_queue_table_mut 是 系统调用运行时 的辅助函数，负责 active message queue table mut 相关的状态更新或结果计算。
fn active_message_queue_table_mut() -> &'static mut MessageQueueTable {
    unsafe { &mut *core::ptr::addr_of_mut!(ACTIVE_MQUEUES) }
}

// active_message_queue_table 是 系统调用运行时 的辅助函数，负责 active message queue table 相关的状态更新或结果计算。
fn active_message_queue_table() -> &'static MessageQueueTable {
    unsafe { &*core::ptr::addr_of!(ACTIVE_MQUEUES) }
}

// active_socket_table_mut 是 系统调用运行时 的辅助函数，负责 active socket table mut 相关的状态更新或结果计算。
fn active_socket_table_mut() -> &'static mut SocketTable {
    unsafe { &mut *core::ptr::addr_of_mut!(ACTIVE_SOCKETS) }
}

// active_socket_table 是 系统调用运行时 的辅助函数，负责 active socket table 相关的状态更新或结果计算。
fn active_socket_table() -> &'static SocketTable {
    unsafe { &*core::ptr::addr_of!(ACTIVE_SOCKETS) }
}

// set_active_fs_root 是 系统调用运行时 的辅助函数，负责 set active fs root 相关的状态更新或结果计算。
fn set_active_fs_root(root: VfsPathBuffer) {
    unsafe {
        core::ptr::addr_of_mut!(ACTIVE_FS_ROOT).write(root);
    }
}

// active_fs_root 是 系统调用运行时 的辅助函数，负责 active fs root 相关的状态更新或结果计算。
fn active_fs_root() -> VfsPathBuffer {
    unsafe { core::ptr::addr_of!(ACTIVE_FS_ROOT).read() }
}

// 处理 set active cwd 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn set_active_cwd(cwd: VfsPathBuffer) {
    unsafe {
        core::ptr::addr_of_mut!(ACTIVE_CWD).write(cwd);
    }
}

// 处理 active cwd 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn active_cwd() -> VfsPathBuffer {
    unsafe { core::ptr::addr_of!(ACTIVE_CWD).read() }
}

// 处理 set active exec path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn set_active_exec_path(path: VfsPathBuffer) {
    unsafe {
        core::ptr::addr_of_mut!(ACTIVE_EXEC_PATH).write(path);
    }
}

// 处理 active exec path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn active_exec_path() -> VfsPathBuffer {
    unsafe { core::ptr::addr_of!(ACTIVE_EXEC_PATH).read() }
}

// set_active_cmdline 是 系统调用运行时 的辅助函数，负责 set active cmdline 相关的状态更新或结果计算。
fn set_active_cmdline(cmdline: ActiveCmdline) {
    unsafe {
        core::ptr::addr_of_mut!(ACTIVE_CMDLINE).write(cmdline);
    }
}

// set_active_cmdline_from_argv 是 系统调用运行时 的辅助函数，负责 set active cmdline from argv 相关的状态更新或结果计算。
fn set_active_cmdline_from_argv(argv: &[&[u8]]) {
    set_active_cmdline(ActiveCmdline::from_argv(argv));
}

// active_cmdline 是 系统调用运行时 的辅助函数，负责 active cmdline 相关的状态更新或结果计算。
fn active_cmdline() -> ActiveCmdline {
    unsafe { core::ptr::addr_of!(ACTIVE_CMDLINE).read() }
}

// syscall_exec_buffer 是 系统调用运行时 的辅助函数，负责 syscall exec buffer 相关的状态更新或结果计算。
fn syscall_exec_buffer() -> &'static mut [u8] {
    unsafe { exec_scratch_buffer() }
}
