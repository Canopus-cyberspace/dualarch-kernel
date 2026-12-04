use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::core::fs::fd::{FD_TABLE_CAPACITY, PIDFD_MAX_PID};
use crate::core::fs::{
    encode_linux_stat, EpollEvent, EpollInterest, FdError, FileRecordLock, FileRecordLockRequest,
    FileRecordLockType, FlockOperation, MessageQueueCreateAttr, MessageQueueNotification,
    NoSyscallVfs, OpenOptions, OpenOptionsError, OpenResolveFlags, SocketAddress,
    SocketBooleanOption, SocketDomain, SocketEndpoint, SocketInfo, SocketIntegerOption,
    SocketLinger, SocketPeerCredentials, SocketReceiveMode, SocketShutdown, SocketType,
    SocketUnixAddress, StatEncodingError, SyscallVfs, TimerFdSpec, VfsDirEntry, VfsDirEntryKind,
    VfsError, VfsIoctl, VfsNodeKind, VfsRuntimeError, VfsStat, VfsTimestamp, VfsXattrSetMode,
    EPOLL_INTEREST_CAPACITY, FIONBIO_REQUEST, INOTIFY_SUPPORTED_MASK, INOTIFY_WATCH_MASK,
    IN_MASK_ADD, IN_MASK_CREATE, LINUX_STAT_SIZE, MQ_MESSAGE_SIZE_MAX, OPEN_FLAG_NONBLOCK,
    PIPE_ATOMIC_WRITE_BYTES, SOCKET_BIND_DEVICE_BYTES, SOCKET_PACKET_BYTES, SOCKET_TIMEVAL_BYTES,
    SOCKET_UNIX_PATH_BYTES, TIOCGWINSZ_REQUEST, VFS_ACCESS_X_OK, VFS_NAME_MAX,
    VFS_OVERLAY_XATTR_VALUE_MAX,
};
use crate::core::mm::{
    copy_from_user, copy_to_user, MappingFlags, NoUserMemory, ProcessMemoryAccess,
    UserFaultBacking, UserMapError, UserMemoryMapper, UserMemoryReader, UserMemoryWriter,
    PAGE_SIZE,
};
use crate::core::random::fill_pseudorandom;
use crate::core::scheduler::{self, SchedulerError};
use crate::core::task::{
    cleanup_thread_exit_futexes, credentials_for_process, replace_process_credentials,
    signal_is_valid, single_apply_signal, single_apply_signal_info_to_pid,
    single_apply_signal_to_all_permitted, single_apply_signal_to_pid,
    single_apply_signal_to_process_group, single_can_protect_user_vma, single_can_remove_user_vma,
    single_clear_child_tid, single_clear_shared_file_dirty_range,
    single_clear_shared_file_page_dirty, single_create_session, single_dumpable,
    single_file_creation_mask, single_find_free_user_vma, single_has_child, single_heap_base,
    single_io_priority, single_memory_policy, single_mmap_cursor, single_move_user_vma_range,
    single_no_new_privs, single_parent_death_signal, single_parent_pid_of,
    single_peek_exited_child, single_personality, single_pid, single_priority, single_proc_count,
    single_proc_snapshot, single_process_comm, single_process_group, single_process_in_group,
    single_program_break, single_protect_user_vma, single_record_exit, single_record_exit_group,
    single_register_user_shared_file_vma, single_register_user_vma,
    single_register_user_vma_with_backing, single_remove_user_vma,
    single_replace_file_creation_mask, single_replace_memory_policy, single_replace_personality,
    single_replace_process_comm, single_replace_resource_limit, single_replace_signal_action,
    single_replace_signal_mask, single_replace_signal_stack, single_replace_supplementary_groups,
    single_replace_user_shared_file_vma, single_replace_user_vma_with_backing,
    single_resource_limit, single_robust_list, single_rseq_registration, single_session,
    single_set_dumpable, single_set_io_priority, single_set_mmap_cursor, single_set_no_new_privs,
    single_set_parent_death_signal, single_set_priority, single_set_process_group,
    single_set_program_break, single_set_robust_list, single_set_rseq_registration,
    single_set_tid_address, single_set_timer_slack_ns, single_shared_file_page_dirty,
    single_signal_action, single_signal_mask, single_signal_pending_mask, single_signal_stack,
    single_supplementary_group_at, single_supplementary_group_count, single_sysvsem_group,
    single_sysvsem_group_has_live_peer, single_take_pending_signal,
    single_take_pending_signal_info, single_thread_exit_futex_state, single_thread_group,
    single_timer_slack_ns, single_user_shared_file_vma_at, single_user_shared_file_vma_covers,
    single_user_vma_allows_zero_fill, single_user_vma_covers, single_user_vma_end_at,
    single_user_vma_mapped_bytes, single_user_vma_overlaps,
    single_user_vma_projected_bytes_after_move, single_user_vma_projected_bytes_after_register,
    single_user_vma_projected_bytes_after_register_shared_file,
    single_user_vma_projected_bytes_after_replace,
    single_user_vma_projected_bytes_after_replace_shared_file, single_user_vma_uniform_mapping,
    single_wait_for_child, validate_mutable_signal, ChildWaitSelector, CredentialChangeError,
    ExitCode, ExitState, ForkRequest, ForkRequestError, MemoryPolicy, Pid, Process,
    ProcessControlError, ProcessCredentials, QueuedSignalInfo, ResourceLimit, ResourceLimitKind,
    RseqRegistration, SignalAction, SignalActionError, SignalEffect, SignalFanoutSummary,
    SignalMaskError, SignalStack, SignalStackError, CAP_DAC_READ_SEARCH, CAP_KILL, CAP_SYS_CHROOT,
    CAP_SYS_PTRACE, CAP_SYS_TIME, PROCESS_CAPABILITY_MASK, SIGCHLD, SIGPIPE, SIG_SETMASK,
    TASK_COMM_LEN,
};
use crate::core::time::{
    clock_resolution, current_clock_ticks, current_monotonic_micros, current_time_value,
    process_cpu_clock_ticks, process_cpu_time_value, process_interval_timer,
    replace_process_interval_timer, set_realtime_time_value, ProcessIntervalTimer,
    ProcessIntervalTimerError, ProcessIntervalTimerKind, SleepDuration, TimeSetError, TimeValue,
};
use crate::official::user_output::{write_user_fd, UserOutputError};

// RWF_HIPRI 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const RWF_HIPRI: usize = 0x01;
// RWF_DSYNC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const RWF_DSYNC: usize = 0x02;
// RWF_SYNC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const RWF_SYNC: usize = 0x04;
// RWF_NOWAIT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const RWF_NOWAIT: usize = 0x08;
// RWF_APPEND 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const RWF_APPEND: usize = 0x10;
// PREADV2_SUPPORTED_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const PREADV2_SUPPORTED_FLAGS: usize = RWF_HIPRI;
// PWRITEV2_SUPPORTED_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const PWRITEV2_SUPPORTED_FLAGS: usize = RWF_HIPRI | RWF_DSYNC | RWF_SYNC | RWF_APPEND;
// RWF_COMMON_UNSUPPORTED_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const RWF_COMMON_UNSUPPORTED_FLAGS: usize = RWF_NOWAIT;

// 校验 preadv2 flags，提前拒绝越界、空指针或不受支持的组合。
fn validate_preadv2_flags(flags: usize) -> Result<(), SyscallError> {
    if flags & !(PREADV2_SUPPORTED_FLAGS | RWF_COMMON_UNSUPPORTED_FLAGS) != 0 {
        return Err(SyscallError::Invalid);
    }
    if flags & RWF_COMMON_UNSUPPORTED_FLAGS != 0 {
        return Err(SyscallError::NotSupported);
    }
    Ok(())
}

// 校验 pwritev2 flags，提前拒绝越界、空指针或不受支持的组合。
fn validate_pwritev2_flags(flags: usize) -> Result<(), SyscallError> {
    if flags & !(PWRITEV2_SUPPORTED_FLAGS | RWF_COMMON_UNSUPPORTED_FLAGS) != 0 {
        return Err(SyscallError::Invalid);
    }
    if flags & RWF_COMMON_UNSUPPORTED_FLAGS != 0 {
        return Err(SyscallError::NotSupported);
    }
    Ok(())
}

// 引入 aio 子模块，将aio 相关逻辑从当前入口拆开。
mod aio;
// 引入 dispatch 子模块，将dispatch 相关逻辑从当前入口拆开。
mod dispatch;
// 引入 epoll 子模块，将epoll 相关逻辑从当前入口拆开。
mod epoll;
// 引入 eventfd 子模块，将eventfd 相关逻辑从当前入口拆开。
mod eventfd;
// 引入 fd_read 子模块，将fd_read 相关逻辑从当前入口拆开。
mod fd_read;
// 引入 fd_write 子模块，将fd_write 相关逻辑从当前入口拆开。
mod fd_write;
// 引入 fs_path 子模块，将fs_path 相关逻辑从当前入口拆开。
mod fs_path;
// 引入 inotify 子模块，将inotify 相关逻辑从当前入口拆开。
mod inotify;
// 引入 keyring 子模块，将keyring 相关逻辑从当前入口拆开。
mod keyring;
// 引入 linux_abi 子模块，将linux_abi 相关逻辑从当前入口拆开。
mod linux_abi;
// 引入 memory 子模块，将memory 相关逻辑从当前入口拆开。
mod memory;
// 引入 mqueue 子模块，将mqueue 相关逻辑从当前入口拆开。
mod mqueue;
// 引入 poll 子模块，将poll 相关逻辑从当前入口拆开。
mod poll;
// 引入 process_control 子模块，将process_control 相关逻辑从当前入口拆开。
mod process_control;
// 引入 process_lifecycle 子模块，将process_lifecycle 相关逻辑从当前入口拆开。
mod process_lifecycle;
// 引入 process_runtime 子模块，将process_runtime 相关逻辑从当前入口拆开。
mod process_runtime;
// 引入 process_vm 子模块，将process_vm 相关逻辑从当前入口拆开。
mod process_vm;
// 引入 sched 子模块，将sched 相关逻辑从当前入口拆开。
mod sched;
// 引入 signal 子模块，将signal 相关逻辑从当前入口拆开。
mod signal;
// 引入 signalfd 子模块，将signalfd 相关逻辑从当前入口拆开。
mod signalfd;
// 引入 socket 子模块，将socket 相关逻辑从当前入口拆开。
mod socket;
// 引入 system 子模块，将system 相关逻辑从当前入口拆开。
mod system;
// 引入 sysv_msg 子模块，将sysv_msg 相关逻辑从当前入口拆开。
mod sysv_msg;
// 引入 sysv_sem 子模块，将sysv_sem 相关逻辑从当前入口拆开。
mod sysv_sem;
// 引入 time 子模块，将时间子系统从当前入口拆开。
mod time;
// 引入 timerfd 子模块，将timerfd 相关逻辑从当前入口拆开。
mod timerfd;
// 引入 trace 子模块，将trace 相关逻辑从当前入口拆开。
mod trace;
// 引入 uio 子模块，将uio 相关逻辑从当前入口拆开。
mod uio;

use aio::{
    sys_io_cancel, sys_io_destroy, sys_io_getevents, sys_io_pgetevents, sys_io_setup, sys_io_submit,
};
pub use dispatch::{
    dispatch, dispatch_single, dispatch_single_with_memory, dispatch_single_with_runtime,
    dispatch_with_memory, dispatch_with_runtime,
};
pub use epoll::complete_epoll_after_wait;
use epoll::{sys_epoll_create1, sys_epoll_ctl, sys_epoll_pwait, sys_epoll_pwait2};
use eventfd::sys_eventfd2;
use fd_read::*;
use fd_write::*;
use fs_path::*;
use inotify::{sys_inotify_add_watch, sys_inotify_init1, sys_inotify_rm_watch};
use keyring::{sys_add_key, sys_keyctl, sys_request_key};
pub use linux_abi::*;
use memory::*;
use mqueue::{
    sys_mq_getsetattr, sys_mq_notify, sys_mq_open, sys_mq_timedreceive, sys_mq_timedsend,
    sys_mq_unlink,
};
pub use poll::{complete_ppoll_after_wait, complete_pselect6_after_wait};
use poll::{sys_ppoll, sys_pselect6};
use process_control::*;
use process_lifecycle::*;
pub use process_lifecycle::{complete_wait4_after_wait, complete_waitid_after_wait};
use process_runtime::*;
use process_vm::{sys_process_vm_readv, sys_process_vm_writev};
pub use sched::complete_futex_wait_after_wait;
use sched::{
    map_scheduler_error, sys_futex, sys_getcpu, sys_sched_get_priority_limit,
    sys_sched_getaffinity, sys_sched_getattr, sys_sched_getparam, sys_sched_getscheduler,
    sys_sched_rr_get_interval, sys_sched_setaffinity, sys_sched_setattr, sys_sched_setparam,
    sys_sched_setscheduler, sys_sched_yield,
};
pub use signal::{complete_rt_sigsuspend_after_wait, complete_rt_sigtimedwait_after_wait};
use signal::{
    map_signal_action_error, map_signal_mask_error, read_optional_signal_mask_with_size,
    read_pselect6_signal_mask, sys_kill_process, sys_kill_single, sys_rt_sigaction_process,
    sys_rt_sigaction_single, sys_rt_sigpending_process, sys_rt_sigpending_single,
    sys_rt_sigprocmask_process, sys_rt_sigprocmask_single, sys_rt_sigsuspend_process,
    sys_rt_sigsuspend_single, sys_rt_sigtimedwait_process, sys_rt_sigtimedwait_single,
    sys_sigaltstack_process, sys_sigaltstack_single, sys_tgkill_process, sys_tgkill_single,
    sys_tkill_process, sys_tkill_single,
};
use signalfd::sys_signalfd4;
use socket::{
    sys_accept, sys_bind, sys_connect, sys_getpeername, sys_getsockname, sys_getsockopt,
    sys_listen, sys_recvfrom, sys_recvmmsg, sys_recvmsg, sys_sendmmsg, sys_sendmsg, sys_sendto,
    sys_setsockopt, sys_shutdown, sys_socket, sys_socketpair,
};
use system::*;
use sysv_msg::{sys_msgctl, sys_msgget, sys_msgrcv, sys_msgsnd};
use sysv_sem::{cleanup_sysv_sem_undo, sys_semctl, sys_semget, sys_semop, sys_semtimedop};
pub use time::complete_sleep_after_wait;
use time::{
    sys_adjtimex, sys_clock_adjtime, sys_clock_getres, sys_clock_gettime, sys_clock_nanosleep,
    sys_getitimer, sys_gettimeofday, sys_nanosleep, sys_setitimer, sys_settimeofday, sys_times,
};
use timerfd::{sys_timerfd_create, sys_timerfd_gettime, sys_timerfd_settime};
use trace::*;
use uio::*;

// SyscallFrame 保存跨 trap、调度或用户态返回必须恢复的执行上下文。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyscallFrame {
    number: usize,
    args: [usize; 6],
}

// 集中实现 SyscallFrame 的方法，确保字段不变量只在类型内部被维护。
impl SyscallFrame {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(number: usize, args: [usize; 6]) -> Self {
        Self { number, args }
    }

    // 返回 number 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn number(self) -> usize {
        self.number
    }

    // arg 是 系统调用兼容层 的辅助函数，负责 arg 相关的状态更新或结果计算。
    pub const fn arg(self, index: usize) -> usize {
        self.args[index]
    }
}

// SyscallOutcome 列出系统调用兼容层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyscallOutcome {
    Return(isize),
    Exit(ExitState),
    RemoteExit { exit: ExitState, value: isize },
    ReapedChild { pid: Pid, value: isize },
    Fork(ForkRequest),
    Exec(ExecRequest),
    Blocked(SyscallBlock),
    Yield(Pid),
    Reschedule { pid: Pid, value: isize },
    SignalReturn,
}

// SyscallBlock 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyscallBlock {
    pid: Pid,
    reason: SyscallBlockReason,
    signal_mask: BlockedSignalMask,
}

// BlockedSignalMask 列出系统调用兼容层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BlockedSignalMask {
    Unchanged,
    Requested {
        replacement: usize,
    },
    Active {
        previous: usize,
        owner: SignalMaskOwner,
    },
}

// SignalMaskOwner 列出系统调用兼容层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SignalMaskOwner {
    Process,
    SingleRuntime,
}

// 集中实现 SyscallBlock 的方法，确保字段不变量只在类型内部被维护。
impl SyscallBlock {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    const fn new(pid: Pid, reason: SyscallBlockReason) -> Self {
        Self {
            pid,
            reason,
            signal_mask: BlockedSignalMask::Unchanged,
        }
    }

    // sleep_until 是 系统调用兼容层 的辅助函数，负责 sleep until 相关的状态更新或结果计算。
    pub const fn sleep_until(pid: Pid, wake_micros: usize, remaining_ptr: usize) -> Self {
        Self::new(
            pid,
            SyscallBlockReason::SleepUntil {
                wake_micros,
                remaining_ptr,
            },
        )
    }

    // wait_child 是 系统调用兼容层 的辅助函数，负责 wait child 相关的状态更新或结果计算。
    pub const fn wait_child(
        pid: Pid,
        selector: ChildWaitSelector,
        status_ptr: usize,
        rusage_ptr: usize,
    ) -> Self {
        Self::new(
            pid,
            SyscallBlockReason::WaitChild {
                selector,
                status_ptr,
                rusage_ptr,
            },
        )
    }

    // waitid_child 是 系统调用兼容层 的辅助函数，负责 waitid child 相关的状态更新或结果计算。
    pub const fn waitid_child(
        pid: Pid,
        selector: ChildWaitSelector,
        info_ptr: usize,
        rusage_ptr: usize,
        no_reap: bool,
    ) -> Self {
        Self::new(
            pid,
            SyscallBlockReason::WaitIdChild {
                selector,
                info_ptr,
                rusage_ptr,
                no_reap,
            },
        )
    }

    // 处理 fd wait 的文件资源，统一 fd 所有权、权限检查和错误返回。
    pub const fn fd_wait(
        pid: Pid,
        frame: SyscallFrame,
        channel: scheduler::WaitChannel,
        wake_micros: usize,
    ) -> Self {
        Self::new(
            pid,
            SyscallBlockReason::FdWait {
                frame,
                channel,
                wake_micros,
            },
        )
    }

    // poll_readable 是 系统调用兼容层 的辅助函数，负责 poll readable 相关的状态更新或结果计算。
    pub const fn poll_readable(
        pid: Pid,
        fds: usize,
        nfds: usize,
        channel: scheduler::WaitChannel,
        wake_micros: usize,
    ) -> Self {
        Self::new(
            pid,
            SyscallBlockReason::PollReadable {
                fds,
                nfds,
                channel,
                wake_micros,
            },
        )
    }

    // poll_writable 是 系统调用兼容层 的辅助函数，负责 poll writable 相关的状态更新或结果计算。
    pub const fn poll_writable(
        pid: Pid,
        fds: usize,
        nfds: usize,
        channel: scheduler::WaitChannel,
        wake_micros: usize,
    ) -> Self {
        Self::new(
            pid,
            SyscallBlockReason::PollWritable {
                fds,
                nfds,
                channel,
                wake_micros,
            },
        )
    }

    // select_readable 是 系统调用兼容层 的辅助函数，负责 select readable 相关的状态更新或结果计算。
    pub const fn select_readable(
        pid: Pid,
        nfds: usize,
        readfds: usize,
        writefds: usize,
        exceptfds: usize,
        channel: scheduler::WaitChannel,
        wake_micros: usize,
    ) -> Self {
        Self::new(
            pid,
            SyscallBlockReason::SelectReadable {
                nfds,
                readfds,
                writefds,
                exceptfds,
                channel,
                wake_micros,
            },
        )
    }

    // select_writable 是 系统调用兼容层 的辅助函数，负责 select writable 相关的状态更新或结果计算。
    pub const fn select_writable(
        pid: Pid,
        nfds: usize,
        readfds: usize,
        writefds: usize,
        exceptfds: usize,
        channel: scheduler::WaitChannel,
        wake_micros: usize,
    ) -> Self {
        Self::new(
            pid,
            SyscallBlockReason::SelectWritable {
                nfds,
                readfds,
                writefds,
                exceptfds,
                channel,
                wake_micros,
            },
        )
    }

    // epoll_wait 是 系统调用兼容层 的辅助函数，负责 epoll wait 相关的状态更新或结果计算。
    pub const fn epoll_wait(
        pid: Pid,
        epfd: usize,
        events: usize,
        maxevents: usize,
        channel: scheduler::WaitChannel,
        wake_micros: usize,
    ) -> Self {
        Self::new(
            pid,
            SyscallBlockReason::EpollWait {
                epfd,
                events,
                maxevents,
                channel,
                wake_micros,
            },
        )
    }

    // futex_wait 是 系统调用兼容层 的辅助函数，负责 futex wait 相关的状态更新或结果计算。
    pub const fn futex_wait(
        pid: Pid,
        futex_key: usize,
        futex_bitset: usize,
        wake_micros: usize,
    ) -> Self {
        Self::new(
            pid,
            SyscallBlockReason::FutexWait {
                futex_key,
                futex_bitset,
                wake_micros,
            },
        )
    }

    // 维护 signal wait 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub const fn signal_wait(
        pid: Pid,
        signal_set: usize,
        info_ptr: usize,
        wake_micros: usize,
    ) -> Self {
        Self::new(
            pid,
            SyscallBlockReason::SignalWait {
                signal_set,
                info_ptr,
                wake_micros,
            },
        )
    }

    // 维护 signal suspend 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub const fn signal_suspend(pid: Pid, signal_set: usize, previous_mask: usize) -> Self {
        Self::new(
            pid,
            SyscallBlockReason::SignalSuspend {
                signal_set,
                previous_mask,
            },
        )
    }

    // 维护 request interruptible signal mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    const fn request_interruptible_signal_mask(
        mut self,
        requested: Option<usize>,
        current: usize,
    ) -> Self {
        let replacement = match requested {
            Some(replacement) => replacement,
            None => current,
        };
        self.signal_mask = BlockedSignalMask::Requested { replacement };
        self
    }

    // 返回 requested signal mask 字段或派生状态，让调用方无需直接访问内部结构。
    const fn requested_signal_mask(self) -> Option<usize> {
        match self.signal_mask {
            BlockedSignalMask::Requested { replacement } => Some(replacement),
            BlockedSignalMask::Unchanged | BlockedSignalMask::Active { .. } => None,
        }
    }

    // 维护 activate temporary signal mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    const fn activate_temporary_signal_mask(
        mut self,
        previous: usize,
        owner: SignalMaskOwner,
    ) -> Self {
        self.signal_mask = BlockedSignalMask::Active { previous, owner };
        self
    }

    // 返回 clear signal mask request 字段或派生状态，让调用方无需直接访问内部结构。
    const fn clear_signal_mask_request(mut self) -> Self {
        self.signal_mask = BlockedSignalMask::Unchanged;
        self
    }

    // 返回 previous single signal mask 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn previous_single_signal_mask(self) -> Option<usize> {
        match self.signal_mask {
            BlockedSignalMask::Active {
                previous,
                owner: SignalMaskOwner::SingleRuntime,
            } => Some(previous),
            BlockedSignalMask::Active { .. }
            | BlockedSignalMask::Unchanged
            | BlockedSignalMask::Requested { .. } => None,
        }
    }

    // 返回 previous process signal mask 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn previous_process_signal_mask(self) -> Option<usize> {
        match self.signal_mask {
            BlockedSignalMask::Active {
                previous,
                owner: SignalMaskOwner::Process,
            } => Some(previous),
            BlockedSignalMask::Unchanged | BlockedSignalMask::Requested { .. } => None,
            BlockedSignalMask::Active { .. } => None,
        }
    }

    // 返回 pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pid(self) -> Pid {
        self.pid
    }

    // 返回 reason 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn reason(self) -> SyscallBlockReason {
        self.reason
    }

    // 返回 wake micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn wake_micros(self) -> usize {
        match self.reason {
            SyscallBlockReason::SleepUntil { wake_micros, .. } => wake_micros,
            SyscallBlockReason::WaitChild { .. }
            | SyscallBlockReason::WaitIdChild { .. }
            | SyscallBlockReason::SignalSuspend { .. } => 0,
            SyscallBlockReason::FdWait { wake_micros, .. } => wake_micros,
            SyscallBlockReason::FutexWait { wake_micros, .. } => wake_micros,
            SyscallBlockReason::PollReadable { wake_micros, .. }
            | SyscallBlockReason::PollWritable { wake_micros, .. }
            | SyscallBlockReason::SelectReadable { wake_micros, .. }
            | SyscallBlockReason::SelectWritable { wake_micros, .. }
            | SyscallBlockReason::EpollWait { wake_micros, .. }
            | SyscallBlockReason::SignalWait { wake_micros, .. } => wake_micros,
        }
    }
}

// 维护 block with interruptible signal mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn block_with_interruptible_signal_mask(
    outcome: SyscallOutcome,
    requested: Option<usize>,
    current: usize,
) -> SyscallOutcome {
    match outcome {
        SyscallOutcome::Blocked(block) => {
            SyscallOutcome::Blocked(block.request_interruptible_signal_mask(requested, current))
        }
        other => other,
    }
}

// InterruptibleSignalState 抽象系统调用兼容层需要调用的能力，调用方依赖接口而不是绑定具体后端。
trait InterruptibleSignalState {
    // 返回 blocked mask 字段或派生状态，让调用方无需直接访问内部结构。
    fn blocked_mask(&self) -> usize;
    // 返回 pending mask 字段或派生状态，让调用方无需直接访问内部结构。
    fn pending_mask(&self) -> usize;
    // 维护 replace blocked mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    fn replace_blocked_mask(&mut self, mask: usize) -> Result<usize, SignalMaskError>;
    // 返回 owner 字段或派生状态，让调用方无需直接访问内部结构。
    fn owner(&self) -> SignalMaskOwner;
}

// 为 Process 实现 InterruptibleSignalState，让该类型满足上层抽象接口。
impl InterruptibleSignalState for Process {
    // 返回 blocked mask 字段或派生状态，让调用方无需直接访问内部结构。
    fn blocked_mask(&self) -> usize {
        self.signal_mask()
    }

    // 返回 pending mask 字段或派生状态，让调用方无需直接访问内部结构。
    fn pending_mask(&self) -> usize {
        self.signal_pending_mask()
    }

    // 维护 replace blocked mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    fn replace_blocked_mask(&mut self, mask: usize) -> Result<usize, SignalMaskError> {
        self.replace_signal_mask(SIG_SETMASK, mask)
    }

    // 返回 owner 字段或派生状态，让调用方无需直接访问内部结构。
    fn owner(&self) -> SignalMaskOwner {
        SignalMaskOwner::Process
    }
}

// SingleSignalState 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
struct SingleSignalState;

// 为 SingleSignalState 实现 InterruptibleSignalState，让该类型满足上层抽象接口。
impl InterruptibleSignalState for SingleSignalState {
    // 返回 blocked mask 字段或派生状态，让调用方无需直接访问内部结构。
    fn blocked_mask(&self) -> usize {
        single_signal_mask()
    }

    // 返回 pending mask 字段或派生状态，让调用方无需直接访问内部结构。
    fn pending_mask(&self) -> usize {
        single_signal_pending_mask()
    }

    // 维护 replace blocked mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    fn replace_blocked_mask(&mut self, mask: usize) -> Result<usize, SignalMaskError> {
        single_replace_signal_mask(SIG_SETMASK, mask)
    }

    // 返回 owner 字段或派生状态，让调用方无需直接访问内部结构。
    fn owner(&self) -> SignalMaskOwner {
        SignalMaskOwner::SingleRuntime
    }
}

// 维护 activate temporary signal mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn activate_temporary_signal_mask<S: InterruptibleSignalState>(
    outcome: SyscallOutcome,
    state: &mut S,
) -> SyscallOutcome {
    let SyscallOutcome::Blocked(block) = outcome else {
        return outcome;
    };
    let Some(replacement) = block.requested_signal_mask() else {
        return outcome;
    };
    if replacement == state.blocked_mask() {
        if state.pending_mask() & !state.blocked_mask() != 0 {
            return SyscallOutcome::Return(SyscallError::Interrupted.errno());
        }
        return SyscallOutcome::Blocked(block.clear_signal_mask_request());
    }
    let previous = match state.replace_blocked_mask(replacement) {
        Ok(previous) => previous,
        Err(error) => return SyscallOutcome::Return(map_signal_mask_error(error).errno()),
    };
    if state.pending_mask() & !state.blocked_mask() != 0 {
        return match state.replace_blocked_mask(previous) {
            Ok(_) => SyscallOutcome::Return(SyscallError::Interrupted.errno()),
            Err(error) => SyscallOutcome::Return(map_signal_mask_error(error).errno()),
        };
    }
    SyscallOutcome::Blocked(block.activate_temporary_signal_mask(previous, state.owner()))
}

// 维护 restore single temporary signal mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn restore_single_temporary_signal_mask(previous: Option<usize>) -> Result<(), SyscallError> {
    let Some(previous) = previous else {
        return Ok(());
    };
    single_replace_signal_mask(SIG_SETMASK, previous)
        .map(|_| ())
        .map_err(map_signal_mask_error)
}

// 维护 restore process temporary signal mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn restore_process_temporary_signal_mask(
    process: &mut Process,
    previous: Option<usize>,
) -> Result<(), SyscallError> {
    let Some(previous) = previous else {
        return Ok(());
    };
    process
        .replace_signal_mask(SIG_SETMASK, previous)
        .map(|_| ())
        .map_err(map_signal_mask_error)
}

// complete_interruptible_wait 是 系统调用兼容层 的辅助函数，负责 complete interruptible wait 相关的状态更新或结果计算。
pub fn complete_interruptible_wait(pid: Pid, value: isize) -> isize {
    let reason = match scheduler::take_task_wake_reason(pid) {
        Ok(reason) => reason,
        Err(error) => return map_scheduler_error(error).errno(),
    };
    if value == 0 && matches!(reason, scheduler::SchedulerWakeReason::Signal) {
        SyscallError::Interrupted.errno()
    } else {
        value
    }
}

// 处理 complete fd wait after wait 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn complete_fd_wait_after_wait(pid: Pid, frame: SyscallFrame, wake_micros: usize) -> isize {
    let reason = match scheduler::take_task_wake_reason(pid) {
        Ok(reason) => reason,
        Err(error) => return map_scheduler_error(error).errno(),
    };
    if matches!(reason, scheduler::SchedulerWakeReason::Signal) {
        return SyscallError::Interrupted.errno();
    }
    let timed_out = wake_micros != 0
        && (matches!(reason, scheduler::SchedulerWakeReason::Timeout)
            || current_monotonic_micros() >= wake_micros);
    if timed_out {
        return fd_wait_timeout_errno(frame.number());
    }
    0
}

// 处理 fd wait timeout errno 的文件资源，统一 fd 所有权、权限检查和错误返回。
const fn fd_wait_timeout_errno(syscall_number: usize) -> isize {
    match syscall_number {
        SYS_MQ_TIMEDSEND | SYS_MQ_TIMEDRECEIVE => SyscallError::TimedOut.errno(),
        SYS_SEMTIMEDOP => SyscallError::WouldBlock.errno(),
        SYS_ACCEPT | SYS_ACCEPT4 | SYS_SENDTO | SYS_RECVFROM | SYS_SENDMSG | SYS_RECVMSG
        | SYS_SENDMMSG | SYS_RECVMMSG => SyscallError::WouldBlock.errno(),
        _ => 0,
    }
}

// 处理 fd wait or errno 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(in crate::core::syscall) fn fd_wait_or_errno<V: SyscallVfs>(
    current_pid: Pid,
    frame: SyscallFrame,
    vfs: &V,
    channel: scheduler::WaitChannel,
    wake_micros: usize,
) -> SyscallOutcome {
    fd_wait_or_errno_on_fd(current_pid, frame, frame.arg(0), vfs, channel, wake_micros)
}

// 处理 fd wait or errno on fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(in crate::core::syscall) fn fd_wait_or_errno_on_fd<V: SyscallVfs>(
    current_pid: Pid,
    retry_frame: SyscallFrame,
    wait_fd: usize,
    vfs: &V,
    channel: scheduler::WaitChannel,
    wake_micros: usize,
) -> SyscallOutcome {
    match vfs.fd_status_flags(wait_fd) {
        Ok(flags) if flags & O_NONBLOCK != 0 => {
            SyscallOutcome::Return(SyscallError::WouldBlock.errno())
        }
        Ok(_) => SyscallOutcome::Blocked(SyscallBlock::fd_wait(
            current_pid,
            retry_frame,
            channel,
            wake_micros,
        )),
        Err(error) => SyscallOutcome::Return(map_fd_error(error).errno()),
    }
}

// SyscallBlockReason 列出系统调用兼容层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyscallBlockReason {
    SleepUntil {
        wake_micros: usize,
        remaining_ptr: usize,
    },
    WaitChild {
        selector: ChildWaitSelector,
        status_ptr: usize,
        rusage_ptr: usize,
    },
    WaitIdChild {
        selector: ChildWaitSelector,
        info_ptr: usize,
        rusage_ptr: usize,
        no_reap: bool,
    },
    FdWait {
        frame: SyscallFrame,
        channel: scheduler::WaitChannel,
        wake_micros: usize,
    },
    PollReadable {
        fds: usize,
        nfds: usize,
        channel: scheduler::WaitChannel,
        wake_micros: usize,
    },
    PollWritable {
        fds: usize,
        nfds: usize,
        channel: scheduler::WaitChannel,
        wake_micros: usize,
    },
    SelectReadable {
        nfds: usize,
        readfds: usize,
        writefds: usize,
        exceptfds: usize,
        channel: scheduler::WaitChannel,
        wake_micros: usize,
    },
    SelectWritable {
        nfds: usize,
        readfds: usize,
        writefds: usize,
        exceptfds: usize,
        channel: scheduler::WaitChannel,
        wake_micros: usize,
    },
    EpollWait {
        epfd: usize,
        events: usize,
        maxevents: usize,
        channel: scheduler::WaitChannel,
        wake_micros: usize,
    },
    FutexWait {
        futex_key: usize,
        futex_bitset: usize,
        wake_micros: usize,
    },
    SignalWait {
        signal_set: usize,
        info_ptr: usize,
        wake_micros: usize,
    },
    SignalSuspend {
        signal_set: usize,
        previous_mask: usize,
    },
}

// ExecRequest 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecRequest {
    dirfd: isize,
    path: [u8; SYSCALL_PATH_MAX],
    path_len: usize,
    args: [[u8; EXEC_ARG_MAX]; EXEC_ARG_COUNT],
    arg_lens: [usize; EXEC_ARG_COUNT],
    arg_count: usize,
    envs: [[u8; EXEC_ARG_MAX]; EXEC_ENV_COUNT],
    env_lens: [usize; EXEC_ENV_COUNT],
    env_count: usize,
}

// 集中实现 ExecRequest 的方法，确保字段不变量只在类型内部被维护。
impl ExecRequest {
    // 返回 dirfd 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn dirfd(self) -> isize {
        self.dirfd
    }

    // 返回 path 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn path(&self) -> &[u8] {
        &self.path[..self.path_len]
    }

    // 返回 arg count 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn arg_count(self) -> usize {
        self.arg_count
    }

    // arg 是 系统调用兼容层 的辅助函数，负责 arg 相关的状态更新或结果计算。
    pub fn arg(&self, index: usize) -> Option<&[u8]> {
        if index < self.arg_count {
            Some(&self.args[index][..self.arg_lens[index]])
        } else {
            None
        }
    }

    // 返回 env count 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn env_count(self) -> usize {
        self.env_count
    }

    // env 是 系统调用兼容层 的辅助函数，负责 env 相关的状态更新或结果计算。
    pub fn env(&self, index: usize) -> Option<&[u8]> {
        if index < self.env_count {
            Some(&self.envs[index][..self.env_lens[index]])
        } else {
            None
        }
    }
}

// SyscallError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyscallError {
    AlreadyConnected,
    BadFileDescriptor,
    BadMessage,
    BrokenPipe,
    Busy,
    Child,
    ConnectionRefused,
    CrossDevice,
    DirectoryNotEmpty,
    ExecFormat,
    Exists,
    Fault,
    FileTooLarge,
    IllegalSeek,
    Invalid,
    Io,
    IsDirectory,
    MessageTooLong,
    MessageSize,
    NameTooLong,
    NoDevice,
    NoEntry,
    NoMemory,
    NoSpace,
    NoData,
    NoKey,
    NoMessage,
    NoProcess,
    NotConnected,
    NotDirectory,
    NotTerminal,
    NotSupported,
    OperationNotPermitted,
    Overflow,
    PermissionDenied,
    Range,
    ReadOnlyFilesystem,
    Interrupted,
    KeyExpired,
    KeyRevoked,
    Stale,
    TimedOut,
    TooManyOpenFiles,
    TooManySymlinks,
    Unsupported,
    WouldBlock,
}

// 集中实现 SyscallError 的方法，确保字段不变量只在类型内部被维护。
impl SyscallError {
    // 返回 errno 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn errno(self) -> isize {
        match self {
            Self::AlreadyConnected => -106,
            Self::BadFileDescriptor => -9,
            Self::BadMessage => -74,
            Self::BrokenPipe => -32,
            Self::Busy => -16,
            Self::Child => -10,
            Self::ConnectionRefused => -111,
            Self::CrossDevice => -18,
            Self::DirectoryNotEmpty => -39,
            Self::ExecFormat => -8,
            Self::Exists => -17,
            Self::Fault => -14,
            Self::FileTooLarge => -27,
            Self::IllegalSeek => -29,
            Self::Invalid => -22,
            Self::Io => -5,
            Self::IsDirectory => -21,
            Self::MessageTooLong => -7,
            Self::MessageSize => -90,
            Self::NameTooLong => -36,
            Self::NoDevice => -19,
            Self::NoEntry => -2,
            Self::NoMemory => -12,
            Self::NoSpace => -28,
            Self::NoData => -61,
            Self::NoKey => -126,
            Self::NoMessage => -42,
            Self::NoProcess => -3,
            Self::NotConnected => -107,
            Self::NotDirectory => -20,
            Self::NotTerminal => -25,
            Self::NotSupported => -95,
            Self::OperationNotPermitted => -1,
            Self::Overflow => -75,
            Self::PermissionDenied => -13,
            Self::Range => -34,
            Self::ReadOnlyFilesystem => -30,
            Self::Interrupted => -4,
            Self::KeyExpired => -127,
            Self::KeyRevoked => -128,
            Self::Stale => -116,
            Self::TimedOut => -110,
            Self::TooManyOpenFiles => -24,
            Self::TooManySymlinks => -40,
            Self::Unsupported => -38,
            Self::WouldBlock => -11,
        }
    }
}

// 读取 optional sleep duration，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_optional_sleep_duration<R: UserMemoryReader>(
    memory: &R,
    timespec: usize,
) -> Result<Option<SleepDuration>, SyscallError> {
    if timespec == 0 {
        return Ok(None);
    }

    Ok(Some(read_sleep_duration(memory, timespec)?))
}

// 读取 sleep duration，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_sleep_duration<R: UserMemoryReader>(
    memory: &R,
    timespec: usize,
) -> Result<SleepDuration, SyscallError> {
    let mut raw = [0u8; 16];
    if copy_from_user(memory, timespec, &mut raw).is_err() {
        return Err(SyscallError::Fault);
    }

    SleepDuration::from_linux_timespec_bytes(&raw).map_err(|_| SyscallError::Invalid)
}

// 计算或更新 rounded user page range，保持页对齐、权限位和地址边界一致。
fn rounded_user_page_range(start: usize, byte_len: usize) -> Option<(usize, usize)> {
    if byte_len == 0 {
        return None;
    }
    let page_start = start / PAGE_SIZE * PAGE_SIZE;
    let end = align_up(start.checked_add(byte_len)?, PAGE_SIZE)?;
    if end <= page_start {
        return None;
    }
    Some((page_start, end - page_start))
}

// align_up_usize 是 系统调用兼容层 的辅助函数，负责 align up usize 相关的状态更新或结果计算。
const fn align_up_usize(value: usize, align: usize) -> usize {
    let remainder = value % align;
    if remainder == 0 {
        value
    } else {
        value + (align - remainder)
    }
}

// 在用户空间和内核缓冲之间复制 user c string，所有访问都经过地址边界校验。
fn copy_user_c_string<R: UserMemoryReader>(
    memory: &R,
    address: usize,
    out: &mut [u8],
) -> Result<usize, SyscallError> {
    let mut index = 0usize;
    while index < out.len() {
        let user_byte = match address.checked_add(index) {
            Some(value) => value,
            None => return Err(SyscallError::Fault),
        };
        let mut byte = [0u8; 1];
        if copy_from_user(memory, user_byte, &mut byte).is_err() {
            return Err(SyscallError::Fault);
        }
        if byte[0] == 0 {
            return Ok(index);
        }
        out[index] = byte[0];
        index += 1;
    }

    Err(SyscallError::NameTooLong)
}

// 读取 user usize，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_user_usize<R: UserMemoryReader>(memory: &R, address: usize) -> Result<usize, SyscallError> {
    let mut raw = [0u8; core::mem::size_of::<usize>()];
    if copy_from_user(memory, address, &mut raw).is_err() {
        return Err(SyscallError::Fault);
    }
    Ok(usize::from_le_bytes(raw))
}

// 写入 user usize，同时集中处理短写、地址错误或输出失败。
fn write_user_usize<W: UserMemoryWriter>(
    memory: &W,
    address: usize,
    value: usize,
) -> Result<(), SyscallError> {
    copy_to_user(memory, address, &value.to_le_bytes()).map_err(|_| SyscallError::Fault)
}

// 读取 user usize at，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_user_usize_at<R: UserMemoryReader>(
    memory: &R,
    base: usize,
    index: usize,
) -> Result<usize, SyscallError> {
    let offset = index
        .checked_mul(core::mem::size_of::<usize>())
        .ok_or(SyscallError::Fault)?;
    let address = base.checked_add(offset).ok_or(SyscallError::Fault)?;
    read_user_usize(memory, address)
}

// 写入 user usize at，同时集中处理短写、地址错误或输出失败。
fn write_user_usize_at<W: UserMemoryWriter>(
    memory: &W,
    base: usize,
    index: usize,
    value: usize,
) -> Result<(), SyscallError> {
    let offset = index
        .checked_mul(core::mem::size_of::<usize>())
        .ok_or(SyscallError::Fault)?;
    let address = base.checked_add(offset).ok_or(SyscallError::Fault)?;
    write_user_usize(memory, address, value)
}

// 读取 user u32，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_user_u32<R: UserMemoryReader>(memory: &R, address: usize) -> Result<u32, SyscallError> {
    let mut raw = [0u8; core::mem::size_of::<u32>()];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok(u32::from_le_bytes(raw))
}

// 写入 user u32，同时集中处理短写、地址错误或输出失败。
fn write_user_u32<W: UserMemoryWriter>(
    memory: &W,
    address: usize,
    value: u32,
) -> Result<(), SyscallError> {
    copy_to_user(memory, address, &value.to_le_bytes()).map_err(|_| SyscallError::Fault)
}

// 读取 user u32 at，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_user_u32_at<R: UserMemoryReader>(
    memory: &R,
    base: usize,
    index: usize,
) -> Result<u32, SyscallError> {
    let offset = index
        .checked_mul(core::mem::size_of::<u32>())
        .ok_or(SyscallError::Fault)?;
    let address = base.checked_add(offset).ok_or(SyscallError::Fault)?;
    read_user_u32(memory, address)
}

// 写入 user u32 at，同时集中处理短写、地址错误或输出失败。
fn write_user_u32_at<W: UserMemoryWriter>(
    memory: &W,
    base: usize,
    index: usize,
    value: u32,
) -> Result<(), SyscallError> {
    let offset = index
        .checked_mul(core::mem::size_of::<u32>())
        .ok_or(SyscallError::Fault)?;
    let address = base.checked_add(offset).ok_or(SyscallError::Fault)?;
    write_user_u32(memory, address, value)
}

// 读取 user i32，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_user_i32<R: UserMemoryReader>(memory: &R, address: usize) -> Result<i32, SyscallError> {
    let mut raw = [0u8; core::mem::size_of::<i32>()];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok(i32::from_le_bytes(raw))
}

// 读取 user i32 at，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_user_i32_at<R: UserMemoryReader>(
    memory: &R,
    base: usize,
    index: usize,
) -> Result<i32, SyscallError> {
    let offset = index
        .checked_mul(core::mem::size_of::<i32>())
        .ok_or(SyscallError::Fault)?;
    let address = base.checked_add(offset).ok_or(SyscallError::Fault)?;
    read_user_i32(memory, address)
}

// 写入 user i32，同时集中处理短写、地址错误或输出失败。
fn write_user_i32<W: UserMemoryWriter>(
    memory: &W,
    address: usize,
    value: i32,
) -> Result<(), SyscallError> {
    copy_to_user(memory, address, &value.to_le_bytes()).map_err(|_| SyscallError::Fault)
}

// 写入 user i32 at，同时集中处理短写、地址错误或输出失败。
fn write_user_i32_at<W: UserMemoryWriter>(
    memory: &W,
    base: usize,
    index: usize,
    value: i32,
) -> Result<(), SyscallError> {
    let offset = index.checked_mul(4).ok_or(SyscallError::Fault)?;
    let address = base.checked_add(offset).ok_or(SyscallError::Fault)?;
    write_user_i32(memory, address, value)
}

// ptrace_access_permitted 是 系统调用兼容层 的辅助函数，负责 ptrace access permitted 相关的状态更新或结果计算。
fn ptrace_access_permitted(current_pid: Pid, target_pid: Pid) -> bool {
    if current_pid == target_pid {
        return true;
    }
    let current = credentials_for_process(current_pid.value());
    if current.has_effective_capability(CAP_SYS_PTRACE) {
        return true;
    }
    let target = credentials_for_process(target_pid.value());
    current.real_uid() == target.real_uid()
        && current.real_uid() == target.effective_uid()
        && current.real_uid() == target.saved_uid()
}

// 读取 user u64，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_user_u64<R: UserMemoryReader>(memory: &R, address: usize) -> Result<u64, SyscallError> {
    let mut raw = [0u8; 8];
    if copy_from_user(memory, address, &mut raw).is_err() {
        return Err(SyscallError::Fault);
    }
    Ok(u64::from_le_bytes(raw))
}

// 写入 user u64，同时集中处理短写、地址错误或输出失败。
fn write_user_u64<W: UserMemoryWriter>(
    memory: &W,
    address: usize,
    value: u64,
) -> Result<(), SyscallError> {
    copy_to_user(memory, address, &value.to_le_bytes()).map_err(|_| SyscallError::Fault)
}

// 写入 stat to user，同时集中处理短写、地址错误或输出失败。
fn write_stat_to_user<W: UserMemoryWriter>(memory: &W, address: usize, stat: VfsStat) -> isize {
    let mut bytes = [0u8; LINUX_STAT_SIZE];
    if let Err(error) = encode_linux_stat(stat, &mut bytes) {
        return map_stat_encoding_error(error).errno();
    }
    if copy_to_user(memory, address, &bytes).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// 写入 statx to user，同时集中处理短写、地址错误或输出失败。
fn write_statx_to_user<W: UserMemoryWriter>(memory: &W, address: usize, stat: VfsStat) -> isize {
    let mut bytes = [0u8; LINUX_STATX_SIZE];
    put_u32(&mut bytes, 0, STATX_BASIC_STATS);
    put_u32(&mut bytes, 4, stat.block_size());
    put_u32(&mut bytes, 16, stat.links() as u32);
    put_u32(&mut bytes, 20, stat.uid());
    put_u32(&mut bytes, 24, stat.gid());
    put_u16(&mut bytes, 28, stat.mode());
    put_u64(&mut bytes, 32, stat.inode() as u64);
    put_u64(&mut bytes, 40, stat.byte_len());
    put_u64(&mut bytes, 48, stat.blocks());
    put_statx_timestamp(&mut bytes, 64, stat.access_time());
    put_statx_timestamp(&mut bytes, 96, stat.change_time());
    put_statx_timestamp(&mut bytes, 112, stat.modification_time());
    if copy_to_user(memory, address, &bytes).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// put_statx_timestamp 是 系统调用兼容层 的辅助函数，负责 put statx timestamp 相关的状态更新或结果计算。
fn put_statx_timestamp(out: &mut [u8], offset: usize, timestamp: VfsTimestamp) {
    put_i64(out, offset, timestamp.seconds());
    put_u32(out, offset + 8, timestamp.nanos());
}

// 写入 statfs to user，同时集中处理短写、地址错误或输出失败。
fn write_statfs_to_user<W: UserMemoryWriter>(memory: &W, address: usize, stat: VfsStat) -> isize {
    let mut bytes = [0u8; LINUX_STATFS_SIZE];
    let blocks = if stat.kind().is_directory() {
        262_144
    } else if stat.blocks() == 0 {
        1
    } else {
        stat.blocks()
    };
    let free = blocks / 2;
    put_u64(&mut bytes, 0, 0xEF53);
    put_u64(&mut bytes, 8, stat.block_size() as u64);
    put_u64(&mut bytes, 16, blocks);
    put_u64(&mut bytes, 24, free);
    put_u64(&mut bytes, 32, free);
    put_u64(&mut bytes, 40, 1024);
    put_u64(&mut bytes, 48, 512);
    put_u64(&mut bytes, 64, VFS_NAME_MAX as u64);
    put_u64(&mut bytes, 72, stat.block_size() as u64);
    if copy_to_user(memory, address, &bytes).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// 把内部状态编码为 linux dirent64 的 ABI 布局，保证写回格式稳定。
fn encode_linux_dirent64(
    entry: VfsDirEntry,
    out: &mut [u8; LINUX_DIRENT64_MAX_SIZE],
) -> Result<usize, SyscallError> {
    let name = entry.name();
    let record_len = linux_dirent64_record_len(name.len());
    if record_len > out.len()
        || record_len > u16::MAX as usize
        || entry.next_offset() > i64::MAX as u64
    {
        return Err(SyscallError::Invalid);
    }

    out[..record_len].fill(0);
    put_u64(out, 0, entry.inode() as u64);
    put_i64(out, 8, entry.next_offset() as i64);
    put_u16(out, 16, record_len as u16);
    out[18] = linux_dirent_type(entry.kind());
    out[LINUX_DIRENT64_HEADER_SIZE..LINUX_DIRENT64_HEADER_SIZE + name.len()].copy_from_slice(name);
    Ok(record_len)
}

// linux_dirent64_record_len 是 系统调用兼容层 的辅助函数，负责 linux dirent64 record len 相关的状态更新或结果计算。
fn linux_dirent64_record_len(name_len: usize) -> usize {
    align_up_usize(
        LINUX_DIRENT64_HEADER_SIZE + name_len + 1,
        LINUX_DIRENT64_ALIGN,
    )
}

// linux_dirent_type 是 系统调用兼容层 的辅助函数，负责 linux dirent type 相关的状态更新或结果计算。
fn linux_dirent_type(kind: VfsDirEntryKind) -> u8 {
    match kind {
        VfsDirEntryKind::Unknown => 0,
        VfsDirEntryKind::Fifo => 1,
        VfsDirEntryKind::CharacterDevice => 2,
        VfsDirEntryKind::Directory => 4,
        VfsDirEntryKind::BlockDevice => 6,
        VfsDirEntryKind::RegularFile => 8,
        VfsDirEntryKind::Symlink => 10,
        VfsDirEntryKind::Socket => 12,
    }
}

// put_u64 是 系统调用兼容层 的辅助函数，负责 put u64 相关的状态更新或结果计算。
fn put_u64(out: &mut [u8], offset: usize, value: u64) {
    out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

// put_i64 是 系统调用兼容层 的辅助函数，负责 put i64 相关的状态更新或结果计算。
fn put_i64(out: &mut [u8], offset: usize, value: i64) {
    out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

// put_i32 是 系统调用兼容层 的辅助函数，负责 put i32 相关的状态更新或结果计算。
fn put_i32(out: &mut [u8], offset: usize, value: i32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

// put_u32 是 系统调用兼容层 的辅助函数，负责 put u32 相关的状态更新或结果计算。
fn put_u32(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

// put_u16 是 系统调用兼容层 的辅助函数，负责 put u16 相关的状态更新或结果计算。
fn put_u16(out: &mut [u8], offset: usize, value: u16) {
    out[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

// 写入 packed trace byte，同时集中处理短写、地址错误或输出失败。
fn store_packed_trace_byte(slots: &[AtomicUsize], offset: usize, byte: u8) {
    let width = core::mem::size_of::<usize>();
    let word_offset = offset / width;
    if word_offset >= slots.len() {
        return;
    }
    let byte_offset = offset % width;
    slots[word_offset].fetch_or((byte as usize) << (byte_offset * 8), Ordering::Relaxed);
}

// align_up 是 系统调用兼容层 的辅助函数，负责 align up 相关的状态更新或结果计算。
fn align_up(value: usize, align: usize) -> Option<usize> {
    if value % align == 0 {
        Some(value)
    } else {
        value
            .checked_div(align)?
            .checked_mul(align)?
            .checked_add(align)
    }
}

// 将 user map error 映射为调用方需要的错误码或状态。
const fn map_user_map_error(error: UserMapError) -> isize {
    match error {
        UserMapError::FrameExhausted => SyscallError::NoMemory.errno(),
        UserMapError::AddressOverflow
        | UserMapError::AlreadyMapped
        | UserMapError::InvalidRange
        | UserMapError::PermissionDenied => SyscallError::Invalid.errno(),
        UserMapError::NotReady => SyscallError::NoDevice.errno(),
        UserMapError::Unsupported => SyscallError::Unsupported.errno(),
    }
}

// 将 open options error 映射为调用方需要的错误码或状态。
const fn map_open_options_error(error: OpenOptionsError) -> SyscallError {
    match error {
        OpenOptionsError::ReadOnlyFilesystem => SyscallError::ReadOnlyFilesystem,
        OpenOptionsError::UnsupportedFlags => SyscallError::NotSupported,
    }
}

// 将 fd error 映射为调用方需要的错误码或状态。
const fn map_fd_error(error: FdError) -> SyscallError {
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

// 将 vfs runtime error 映射为调用方需要的错误码或状态。
const fn map_vfs_runtime_error(error: VfsRuntimeError) -> SyscallError {
    match error {
        VfsRuntimeError::Fd(error) => map_fd_error(error),
        VfsRuntimeError::Vfs(error) => map_vfs_error(error),
    }
}

// 将 stat encoding error 映射为调用方需要的错误码或状态。
const fn map_stat_encoding_error(error: StatEncodingError) -> SyscallError {
    match error {
        StatEncodingError::ValueOutOfRange => SyscallError::Invalid,
    }
}

// 将 vfs error 映射为调用方需要的错误码或状态。
const fn map_vfs_error(error: VfsError) -> SyscallError {
    match error {
        VfsError::AlreadyExists => SyscallError::Exists,
        VfsError::PathNotFound => SyscallError::NoEntry,
        VfsError::CrossDevice => SyscallError::CrossDevice,
        VfsError::InvalidPath => SyscallError::Invalid,
        VfsError::UnsupportedPath | VfsError::UnsupportedRootfs => SyscallError::NotSupported,
        VfsError::TooManySymlinks => SyscallError::TooManySymlinks,
        VfsError::DirectoryExpected => SyscallError::NotDirectory,
        VfsError::DirectoryNotEmpty => SyscallError::DirectoryNotEmpty,
        VfsError::Block(_) | VfsError::MetadataCorrupt | VfsError::RootfsSourceMissing => {
            SyscallError::Io
        }
        VfsError::NoSpace => SyscallError::NoSpace,
        VfsError::NoData => SyscallError::NoData,
        VfsError::Range => SyscallError::Range,
        VfsError::FileTooLarge => SyscallError::FileTooLarge,
        VfsError::EmptyFile | VfsError::NotExecutable => SyscallError::Invalid,
        VfsError::OperationNotPermitted => SyscallError::OperationNotPermitted,
        VfsError::PermissionDenied => SyscallError::PermissionDenied,
        VfsError::ReadOnlyFilesystem => SyscallError::ReadOnlyFilesystem,
        VfsError::NotRegularFile => SyscallError::IsDirectory,
    }
}
