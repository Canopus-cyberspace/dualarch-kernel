use super::*;

// 引入 futex 子模块，将futex 相关逻辑从当前入口拆开。
mod futex;

use self::futex::{requeue_futex_wait_bucket, wake_futex_wait_bucket};

// SchedulerSleepRequest 是 调度器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchedulerSleepRequest {
    pid: Pid,
    wake_micros: usize,
}

// 集中实现 SchedulerSleepRequest 的方法，确保字段不变量只在类型内部被维护。
impl SchedulerSleepRequest {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(pid: Pid, wake_micros: usize) -> Self {
        Self { pid, wake_micros }
    }

    // 返回 pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pid(self) -> Pid {
        self.pid
    }

    // 返回 wake micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn wake_micros(self) -> usize {
        self.wake_micros
    }
}

// SchedulerWaitChildRequest 是 调度器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchedulerWaitChildRequest {
    pid: Pid,
    selector: ChildWaitSelector,
}

// 集中实现 SchedulerWaitChildRequest 的方法，确保字段不变量只在类型内部被维护。
impl SchedulerWaitChildRequest {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(pid: Pid, selector: ChildWaitSelector) -> Self {
        Self { pid, selector }
    }

    // 返回 pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pid(self) -> Pid {
        self.pid
    }

    // 返回 selector 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn selector(self) -> ChildWaitSelector {
        self.selector
    }

    // 返回 wake target pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn wake_target_pid(self) -> usize {
        self.selector.wake_target_pid()
    }
}

// SchedulerWaitChannelRequest 是 调度器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchedulerWaitChannelRequest {
    pid: Pid,
    channel: WaitChannel,
    wake_micros: usize,
}

// 集中实现 SchedulerWaitChannelRequest 的方法，确保字段不变量只在类型内部被维护。
impl SchedulerWaitChannelRequest {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(pid: Pid, channel: WaitChannel) -> Self {
        Self {
            pid,
            channel,
            wake_micros: 0,
        }
    }

    // until 是 调度器 的辅助函数，负责 until 相关的状态更新或结果计算。
    pub const fn until(pid: Pid, channel: WaitChannel, wake_micros: usize) -> Self {
        Self {
            pid,
            channel,
            wake_micros,
        }
    }

    // 返回 pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pid(self) -> Pid {
        self.pid
    }

    // 返回 channel 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn channel(self) -> WaitChannel {
        self.channel
    }

    // 返回 wake micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn wake_micros(self) -> usize {
        self.wake_micros
    }
}

// WaitChannel 列出调度器的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitChannel {
    ChildExit {
        parent_pid: Pid,
        target_pid: usize,
    },
    VforkExec {
        parent_pid: Pid,
        child_pid: usize,
    },
    PipeReadable {
        pipe_id: usize,
    },
    PipeWritable {
        pipe_id: usize,
    },
    EventFdReadable {
        eventfd_id: usize,
    },
    EventFdWritable {
        eventfd_id: usize,
    },
    TimerFdReadable {
        timerfd_id: usize,
    },
    InotifyReadable {
        inotify_id: usize,
    },
    SocketReadable {
        socket_id: usize,
    },
    SocketWritable {
        socket_id: usize,
    },
    RecordLock {
        inode: usize,
        kind: usize,
    },
    Flock {
        inode: usize,
        kind: usize,
    },
    MessageQueueReadable {
        queue_id: usize,
    },
    MessageQueueWritable {
        queue_id: usize,
    },
    SysvMessageQueueReadable {
        queue_id: usize,
    },
    SysvMessageQueueWritable {
        queue_id: usize,
    },
    SysvSemaphore {
        set_id: usize,
        sem_num: usize,
        zero_wait: bool,
    },
    Futex {
        key: usize,
        bitset: usize,
    },
    Signal {
        pid: Pid,
    },
}

// 集中实现 WaitChannel 的方法，确保字段不变量只在类型内部被维护。
impl WaitChannel {
    // child_exit 是 调度器 的辅助函数，负责 child exit 相关的状态更新或结果计算。
    pub const fn child_exit(parent_pid: Pid, target_pid: usize) -> Self {
        Self::ChildExit {
            parent_pid,
            target_pid,
        }
    }

    // vfork_exec 是 调度器 的辅助函数，负责 vfork exec 相关的状态更新或结果计算。
    pub const fn vfork_exec(parent_pid: Pid, child_pid: usize) -> Self {
        Self::VforkExec {
            parent_pid,
            child_pid,
        }
    }

    // pipe_readable 是 调度器 的辅助函数，负责 pipe readable 相关的状态更新或结果计算。
    pub const fn pipe_readable(pipe_id: usize) -> Self {
        Self::PipeReadable { pipe_id }
    }

    // pipe_writable 是 调度器 的辅助函数，负责 pipe writable 相关的状态更新或结果计算。
    pub const fn pipe_writable(pipe_id: usize) -> Self {
        Self::PipeWritable { pipe_id }
    }

    // 处理 eventfd readable 的文件资源，统一 fd 所有权、权限检查和错误返回。
    pub const fn eventfd_readable(eventfd_id: usize) -> Self {
        Self::EventFdReadable { eventfd_id }
    }

    // 处理 eventfd writable 的文件资源，统一 fd 所有权、权限检查和错误返回。
    pub const fn eventfd_writable(eventfd_id: usize) -> Self {
        Self::EventFdWritable { eventfd_id }
    }

    // 处理 timerfd readable 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    pub const fn timerfd_readable(timerfd_id: usize) -> Self {
        Self::TimerFdReadable { timerfd_id }
    }

    // inotify_readable 是 调度器 的辅助函数，负责 inotify readable 相关的状态更新或结果计算。
    pub const fn inotify_readable(inotify_id: usize) -> Self {
        Self::InotifyReadable { inotify_id }
    }

    // socket_readable 是 调度器 的辅助函数，负责 socket readable 相关的状态更新或结果计算。
    pub const fn socket_readable(socket_id: usize) -> Self {
        Self::SocketReadable { socket_id }
    }

    // socket_writable 是 调度器 的辅助函数，负责 socket writable 相关的状态更新或结果计算。
    pub const fn socket_writable(socket_id: usize) -> Self {
        Self::SocketWritable { socket_id }
    }

    // record_lock 是 调度器 的辅助函数，负责 record lock 相关的状态更新或结果计算。
    pub const fn record_lock(inode: usize, kind: usize) -> Self {
        Self::RecordLock { inode, kind }
    }

    // flock 是 调度器 的辅助函数，负责 flock 相关的状态更新或结果计算。
    pub const fn flock(inode: usize, kind: usize) -> Self {
        Self::Flock { inode, kind }
    }

    // message_queue_readable 是 调度器 的辅助函数，负责 message queue readable 相关的状态更新或结果计算。
    pub const fn message_queue_readable(queue_id: usize) -> Self {
        Self::MessageQueueReadable { queue_id }
    }

    // message_queue_writable 是 调度器 的辅助函数，负责 message queue writable 相关的状态更新或结果计算。
    pub const fn message_queue_writable(queue_id: usize) -> Self {
        Self::MessageQueueWritable { queue_id }
    }

    // sysv_message_queue_readable 是 调度器 的辅助函数，负责 sysv message queue readable 相关的状态更新或结果计算。
    pub const fn sysv_message_queue_readable(queue_id: usize) -> Self {
        Self::SysvMessageQueueReadable { queue_id }
    }

    // sysv_message_queue_writable 是 调度器 的辅助函数，负责 sysv message queue writable 相关的状态更新或结果计算。
    pub const fn sysv_message_queue_writable(queue_id: usize) -> Self {
        Self::SysvMessageQueueWritable { queue_id }
    }

    // sysv_semaphore 是 调度器 的辅助函数，负责 sysv semaphore 相关的状态更新或结果计算。
    pub const fn sysv_semaphore(set_id: usize) -> Self {
        Self::SysvSemaphore {
            set_id,
            sem_num: SYSV_SEMAPHORE_WAIT_ANY,
            zero_wait: false,
        }
    }

    // sysv_semaphore_wait 是 调度器 的辅助函数，负责 sysv semaphore wait 相关的状态更新或结果计算。
    pub const fn sysv_semaphore_wait(set_id: usize, sem_num: usize, zero_wait: bool) -> Self {
        Self::SysvSemaphore {
            set_id,
            sem_num,
            zero_wait,
        }
    }

    // futex 是 调度器 的辅助函数，负责 futex 相关的状态更新或结果计算。
    pub const fn futex(key: usize) -> Self {
        Self::futex_bitset(key, FUTEX_MATCH_ANY)
    }

    // futex_bitset 是 调度器 的辅助函数，负责 futex bitset 相关的状态更新或结果计算。
    pub const fn futex_bitset(key: usize, bitset: usize) -> Self {
        Self::Futex { key, bitset }
    }

    // 维护 signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub const fn signal(pid: Pid) -> Self {
        Self::Signal { pid }
    }

    // 返回 kind 字段或派生状态，让调用方无需直接访问内部结构。
    const fn kind(self) -> usize {
        match self {
            Self::ChildExit { .. } => WAIT_CHILD_EXIT,
            Self::VforkExec { .. } => WAIT_VFORK_EXEC,
            Self::PipeReadable { .. } => WAIT_PIPE_READABLE,
            Self::PipeWritable { .. } => WAIT_PIPE_WRITABLE,
            Self::EventFdReadable { .. } => WAIT_EVENTFD_READABLE,
            Self::EventFdWritable { .. } => WAIT_EVENTFD_WRITABLE,
            Self::TimerFdReadable { .. } => WAIT_TIMERFD_READABLE,
            Self::InotifyReadable { .. } => WAIT_INOTIFY_READABLE,
            Self::SocketReadable { .. } => WAIT_SOCKET_READABLE,
            Self::SocketWritable { .. } => WAIT_SOCKET_WRITABLE,
            Self::RecordLock { .. } => WAIT_RECORD_LOCK,
            Self::Flock { .. } => WAIT_FLOCK,
            Self::MessageQueueReadable { .. } => WAIT_MESSAGE_QUEUE_READABLE,
            Self::MessageQueueWritable { .. } => WAIT_MESSAGE_QUEUE_WRITABLE,
            Self::SysvMessageQueueReadable { .. } => WAIT_SYSV_MESSAGE_QUEUE_READABLE,
            Self::SysvMessageQueueWritable { .. } => WAIT_SYSV_MESSAGE_QUEUE_WRITABLE,
            Self::SysvSemaphore { .. } => WAIT_SYSV_SEMAPHORE,
            Self::Futex { .. } => WAIT_FUTEX,
            Self::Signal { .. } => WAIT_SIGNAL,
        }
    }

    // 返回 key0 字段或派生状态，让调用方无需直接访问内部结构。
    const fn key0(self) -> usize {
        match self {
            Self::ChildExit { parent_pid, .. } | Self::VforkExec { parent_pid, .. } => {
                parent_pid.value()
            }
            Self::PipeReadable { pipe_id } | Self::PipeWritable { pipe_id } => pipe_id,
            Self::EventFdReadable { eventfd_id } | Self::EventFdWritable { eventfd_id } => {
                eventfd_id
            }
            Self::TimerFdReadable { timerfd_id } => timerfd_id,
            Self::InotifyReadable { inotify_id } => inotify_id,
            Self::SocketReadable { socket_id } | Self::SocketWritable { socket_id } => socket_id,
            Self::RecordLock { inode, .. } | Self::Flock { inode, .. } => inode,
            Self::MessageQueueReadable { queue_id } | Self::MessageQueueWritable { queue_id } => {
                queue_id
            }
            Self::SysvMessageQueueReadable { queue_id }
            | Self::SysvMessageQueueWritable { queue_id } => queue_id,
            Self::SysvSemaphore { set_id, .. } => set_id,
            Self::Futex { key, .. } => key,
            Self::Signal { pid } => pid.value(),
        }
    }

    // 返回 key1 字段或派生状态，让调用方无需直接访问内部结构。
    const fn key1(self) -> usize {
        match self {
            Self::ChildExit { target_pid, .. } => target_pid,
            Self::VforkExec { child_pid, .. } => child_pid,
            Self::RecordLock { kind, .. } | Self::Flock { kind, .. } => kind,
            Self::SysvSemaphore {
                sem_num, zero_wait, ..
            } => sysv_semaphore_wait_key(sem_num, zero_wait),
            Self::Futex { bitset, .. } => bitset,
            Self::PipeReadable { .. }
            | Self::PipeWritable { .. }
            | Self::EventFdReadable { .. }
            | Self::EventFdWritable { .. }
            | Self::TimerFdReadable { .. }
            | Self::InotifyReadable { .. }
            | Self::SocketReadable { .. }
            | Self::SocketWritable { .. }
            | Self::MessageQueueReadable { .. }
            | Self::MessageQueueWritable { .. }
            | Self::SysvMessageQueueReadable { .. }
            | Self::SysvMessageQueueWritable { .. }
            | Self::Signal { .. } => 0,
        }
    }
}

// SleepBlockPlan 列出调度器的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SleepBlockPlan {
    IdleUntilWake(SchedulerSleepRequest),
    ContextSwitchRequired {
        request: SchedulerSleepRequest,
        next: EdfTask,
    },
}

// 集中实现 SleepBlockPlan 的方法，确保字段不变量只在类型内部被维护。
impl SleepBlockPlan {
    // 返回 request 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn request(self) -> SchedulerSleepRequest {
        match self {
            Self::IdleUntilWake(request) | Self::ContextSwitchRequired { request, .. } => request,
        }
    }
}

// WaitChildBlockPlan 列出调度器的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitChildBlockPlan {
    NoRunnable(SchedulerWaitChildRequest),
    ContextSwitchRequired {
        request: SchedulerWaitChildRequest,
        next: EdfTask,
    },
}

// 集中实现 WaitChildBlockPlan 的方法，确保字段不变量只在类型内部被维护。
impl WaitChildBlockPlan {
    // 返回 request 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn request(self) -> SchedulerWaitChildRequest {
        match self {
            Self::NoRunnable(request) | Self::ContextSwitchRequired { request, .. } => request,
        }
    }
}

// WaitChannelBlockPlan 列出调度器的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitChannelBlockPlan {
    NoRunnable(SchedulerWaitChannelRequest),
    ContextSwitchRequired {
        request: SchedulerWaitChannelRequest,
        next: EdfTask,
    },
}

// 集中实现 WaitChannelBlockPlan 的方法，确保字段不变量只在类型内部被维护。
impl WaitChannelBlockPlan {
    // 返回 request 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn request(self) -> SchedulerWaitChannelRequest {
        match self {
            Self::NoRunnable(request) | Self::ContextSwitchRequired { request, .. } => request,
        }
    }
}

// TimerWakeSummary 是 调度器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimerWakeSummary {
    woken: usize,
}

// 集中实现 TimerWakeSummary 的方法，确保字段不变量只在类型内部被维护。
impl TimerWakeSummary {
    // 返回 woken 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn woken(self) -> usize {
        self.woken
    }
}

// WaitWakeSummary 是 调度器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaitWakeSummary {
    woken: usize,
}

// 集中实现 WaitWakeSummary 的方法，确保字段不变量只在类型内部被维护。
impl WaitWakeSummary {
    // 返回 woken 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn woken(self) -> usize {
        self.woken
    }
}

// FutexRequeueSummary 是 调度器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FutexRequeueSummary {
    woken: usize,
    requeued: usize,
}

// 集中实现 FutexRequeueSummary 的方法，确保字段不变量只在类型内部被维护。
impl FutexRequeueSummary {
    // 返回 woken 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn woken(self) -> usize {
        self.woken
    }

    // 返回 requeued 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn requeued(self) -> usize {
        self.requeued
    }

    // 返回 affected 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn affected(self) -> usize {
        self.woken + self.requeued
    }
}

// SchedulerWakeReason 列出调度器的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchedulerWakeReason {
    None,
    Channel,
    Signal,
    Timeout,
}

// prepare_sleep 是 调度器 的辅助函数，负责 prepare sleep 相关的状态更新或结果计算。
pub fn prepare_sleep(
    pid: Pid,
    now_micros: usize,
    duration_micros: usize,
) -> Result<SchedulerSleepRequest, SchedulerError> {
    ensure_task_registered(pid, now_micros)?;
    let wake_micros = now_micros
        .checked_add(duration_micros)
        .ok_or(SchedulerError::DeadlineOverflow)?;
    Ok(SchedulerSleepRequest::new(pid, wake_micros))
}

// plan_sleep_block 是 调度器 的辅助函数，负责 plan sleep block 相关的状态更新或结果计算。
pub fn plan_sleep_block(
    request: SchedulerSleepRequest,
    now_micros: usize,
) -> Result<SleepBlockPlan, SchedulerError> {
    mark_task_running(request.pid(), now_micros)?;
    if let Some(next) = peek_next_runnable_task() {
        Ok(SleepBlockPlan::ContextSwitchRequired { request, next })
    } else {
        Ok(SleepBlockPlan::IdleUntilWake(request))
    }
}

// commit_sleep_block 是 调度器 的辅助函数，负责 commit sleep block 相关的状态更新或结果计算。
pub fn commit_sleep_block(request: SchedulerSleepRequest) -> Result<(), SchedulerError> {
    sleep_task_until(request.pid(), request.wake_micros())
}

// commit_sleep_context_switch 是 调度器 的辅助函数，负责 commit sleep context switch 相关的状态更新或结果计算。
pub fn commit_sleep_context_switch(
    request: SchedulerSleepRequest,
    next_pid: Pid,
    now_micros: usize,
) -> Result<(), SchedulerError> {
    if request.pid().value() == next_pid.value() {
        return Err(SchedulerError::SameTask);
    }
    sleep_task_until(request.pid(), request.wake_micros())?;
    match mark_task_running(next_pid, now_micros) {
        Ok(_) => Ok(()),
        Err(error) => {
            let _ = wake_task(request.pid());
            let _ = mark_task_running(request.pid(), now_micros);
            Err(error)
        }
    }
}

// rollback_sleep_context_switch 是 调度器 的辅助函数，负责 rollback sleep context switch 相关的状态更新或结果计算。
pub fn rollback_sleep_context_switch(
    request: SchedulerSleepRequest,
    next_pid: Pid,
    now_micros: usize,
) -> Result<(), SchedulerError> {
    let _ = mark_task_runnable(next_pid);
    wake_task(request.pid())?;
    mark_task_running(request.pid(), now_micros).map(|_| ())
}

// plan_wait_child_block 是 调度器 的辅助函数，负责 plan wait child block 相关的状态更新或结果计算。
pub fn plan_wait_child_block(
    request: SchedulerWaitChildRequest,
    now_micros: usize,
) -> Result<WaitChildBlockPlan, SchedulerError> {
    mark_task_running(request.pid(), now_micros)?;
    if let Some(next) = peek_next_runnable_task() {
        Ok(WaitChildBlockPlan::ContextSwitchRequired { request, next })
    } else {
        Ok(WaitChildBlockPlan::NoRunnable(request))
    }
}

// commit_wait_child_block 是 调度器 的辅助函数，负责 commit wait child block 相关的状态更新或结果计算。
pub fn commit_wait_child_block(request: SchedulerWaitChildRequest) -> Result<(), SchedulerError> {
    wait_task_for_child(request.pid(), request.wake_target_pid())
}

// commit_wait_child_context_switch 是 调度器 的辅助函数，负责 commit wait child context switch 相关的状态更新或结果计算。
pub fn commit_wait_child_context_switch(
    request: SchedulerWaitChildRequest,
    next_pid: Pid,
    now_micros: usize,
) -> Result<(), SchedulerError> {
    if request.pid().value() == next_pid.value() {
        return Err(SchedulerError::SameTask);
    }
    wait_task_for_child(request.pid(), request.wake_target_pid())?;
    match mark_task_running(next_pid, now_micros) {
        Ok(_) => Ok(()),
        Err(error) => {
            let _ = wake_task(request.pid());
            let _ = mark_task_running(request.pid(), now_micros);
            Err(error)
        }
    }
}

// rollback_wait_child_context_switch 是 调度器 的辅助函数，负责 rollback wait child context switch 相关的状态更新或结果计算。
pub fn rollback_wait_child_context_switch(
    request: SchedulerWaitChildRequest,
    next_pid: Pid,
    now_micros: usize,
) -> Result<(), SchedulerError> {
    let _ = mark_task_runnable(next_pid);
    wake_task(request.pid())?;
    mark_task_running(request.pid(), now_micros).map(|_| ())
}

// plan_wait_channel_block 是 调度器 的辅助函数，负责 plan wait channel block 相关的状态更新或结果计算。
pub fn plan_wait_channel_block(
    request: SchedulerWaitChannelRequest,
    now_micros: usize,
) -> Result<WaitChannelBlockPlan, SchedulerError> {
    mark_task_running(request.pid(), now_micros)?;
    if let Some(next) = peek_next_runnable_task() {
        Ok(WaitChannelBlockPlan::ContextSwitchRequired { request, next })
    } else {
        Ok(WaitChannelBlockPlan::NoRunnable(request))
    }
}

// commit_wait_channel_block 是 调度器 的辅助函数，负责 commit wait channel block 相关的状态更新或结果计算。
pub fn commit_wait_channel_block(
    request: SchedulerWaitChannelRequest,
) -> Result<(), SchedulerError> {
    wait_task_on_channel_until(request.pid(), request.channel(), request.wake_micros())
}

// commit_wait_channel_context_switch 是 调度器 的辅助函数，负责 commit wait channel context switch 相关的状态更新或结果计算。
pub fn commit_wait_channel_context_switch(
    request: SchedulerWaitChannelRequest,
    next_pid: Pid,
    now_micros: usize,
) -> Result<(), SchedulerError> {
    if request.pid().value() == next_pid.value() {
        return Err(SchedulerError::SameTask);
    }
    wait_task_on_channel_until(request.pid(), request.channel(), request.wake_micros())?;
    match mark_task_running(next_pid, now_micros) {
        Ok(_) => Ok(()),
        Err(error) => {
            let _ = wake_task(request.pid());
            let _ = mark_task_running(request.pid(), now_micros);
            Err(error)
        }
    }
}

// rollback_wait_channel_context_switch 是 调度器 的辅助函数，负责 rollback wait channel context switch 相关的状态更新或结果计算。
pub fn rollback_wait_channel_context_switch(
    request: SchedulerWaitChannelRequest,
    next_pid: Pid,
    now_micros: usize,
) -> Result<(), SchedulerError> {
    let _ = mark_task_runnable(next_pid);
    wake_task(request.pid())?;
    mark_task_running(request.pid(), now_micros).map(|_| ())
}

// sleep_task_until 是 调度器 的辅助函数，负责 sleep task until 相关的状态更新或结果计算。
pub fn sleep_task_until(pid: Pid, wake_micros: usize) -> Result<(), SchedulerError> {
    let slot = slot_for_pid(pid)?;
    if TASK_STATE[slot].load(Ordering::Acquire) == STATE_PREPARED {
        return Err(SchedulerError::TaskPrepared);
    }
    clear_task_wake_reason_slot(slot);
    store_task_wake_slot(slot, wake_micros);
    clear_task_wait_slot(slot);
    store_task_state(slot, STATE_SLEEPING);
    record_wake_deadline(wake_micros);
    Ok(())
}

// wait_task_for_child 是 调度器 的辅助函数，负责 wait task for child 相关的状态更新或结果计算。
pub fn wait_task_for_child(pid: Pid, target_pid: usize) -> Result<(), SchedulerError> {
    wait_task_on_channel(pid, WaitChannel::child_exit(pid, target_pid))
}

// wait_task_for_pipe_readable 是 调度器 的辅助函数，负责 wait task for pipe readable 相关的状态更新或结果计算。
pub fn wait_task_for_pipe_readable(pid: Pid, pipe_id: usize) -> Result<(), SchedulerError> {
    wait_task_on_channel(pid, WaitChannel::pipe_readable(pipe_id))
}

// wait_task_for_pipe_writable 是 调度器 的辅助函数，负责 wait task for pipe writable 相关的状态更新或结果计算。
pub fn wait_task_for_pipe_writable(pid: Pid, pipe_id: usize) -> Result<(), SchedulerError> {
    wait_task_on_channel(pid, WaitChannel::pipe_writable(pipe_id))
}

// wait_task_on_channel 是 调度器 的辅助函数，负责 wait task on channel 相关的状态更新或结果计算。
pub fn wait_task_on_channel(pid: Pid, channel: WaitChannel) -> Result<(), SchedulerError> {
    wait_task_on_channel_until(pid, channel, 0)
}

// wait_task_on_channel_until 是 调度器 的辅助函数，负责 wait task on channel until 相关的状态更新或结果计算。
pub fn wait_task_on_channel_until(
    pid: Pid,
    channel: WaitChannel,
    wake_micros: usize,
) -> Result<(), SchedulerError> {
    validate_wait_channel(channel)?;
    let slot = slot_for_pid(pid)?;
    if TASK_STATE[slot].load(Ordering::Acquire) == STATE_PREPARED {
        return Err(SchedulerError::TaskPrepared);
    }
    clear_task_wait_slot(slot);
    clear_task_wake_reason_slot(slot);
    store_task_wake_slot(slot, wake_micros);
    TASK_WAIT_KIND[slot].store(channel.kind(), Ordering::Release);
    TASK_WAIT_KEY0[slot].store(channel.key0(), Ordering::Release);
    TASK_WAIT_KEY1[slot].store(channel.key1(), Ordering::Release);
    insert_wait_index(slot, channel);
    store_task_state(slot, STATE_WAITING);
    record_wake_deadline(wake_micros);
    Ok(())
}

// 判断 is task runnable 是否成立，让调用方在产生副作用前先做条件分支。
pub fn is_task_runnable(pid: Pid) -> Result<bool, SchedulerError> {
    Ok(matches!(task_state(pid)?, SchedulerTaskState::Runnable))
}

// wake_task 是 调度器 的辅助函数，负责 wake task 相关的状态更新或结果计算。
pub fn wake_task(pid: Pid) -> Result<(), SchedulerError> {
    let slot = slot_for_pid(pid)?;
    if TASK_STATE[slot].load(Ordering::Acquire) == STATE_PREPARED {
        return Err(SchedulerError::TaskPrepared);
    }
    store_task_wake_reason_slot(slot, WAKE_REASON_CHANNEL);
    clear_task_wake_slot(slot);
    clear_task_wait_slot(slot);
    store_task_state(slot, STATE_RUNNABLE);
    Ok(())
}

// 维护 wake futex waiter for signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn wake_futex_waiter_for_signal(pid: Pid) -> Result<bool, SchedulerError> {
    let slot = slot_for_pid(pid)?;
    if TASK_STATE[slot].load(Ordering::Acquire) != STATE_WAITING {
        return Ok(false);
    }
    if TASK_WAIT_KIND[slot].load(Ordering::Acquire) != WAIT_FUTEX {
        return Ok(false);
    }

    wake_waiting_slot(slot, WAKE_REASON_SIGNAL);
    Ok(true)
}

// 维护 wake interruptible task for signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn wake_interruptible_task_for_signal(pid: Pid) -> Result<bool, SchedulerError> {
    let slot = slot_for_pid(pid)?;
    match TASK_STATE[slot].load(Ordering::Acquire) {
        STATE_SLEEPING => {
            clear_task_wake_slot(slot);
            store_task_wake_reason_slot(slot, WAKE_REASON_SIGNAL);
            store_task_state(slot, STATE_RUNNABLE);
            Ok(true)
        }
        STATE_WAITING => {
            wake_waiting_slot(slot, WAKE_REASON_SIGNAL);
            Ok(true)
        }
        _ => Ok(false),
    }
}

// wake_wait_channel 是 调度器 的辅助函数，负责 wake wait channel 相关的状态更新或结果计算。
pub fn wake_wait_channel(channel: WaitChannel) -> WaitWakeSummary {
    match channel {
        WaitChannel::ChildExit { parent_pid, .. } => {
            return wake_child_wait_bucket(channel, child_wait_bucket(parent_pid.value()));
        }
        WaitChannel::PipeReadable { pipe_id } if pipe_id < WAIT_PIPE_BUCKETS => {
            return wake_indexed_wait_bucket(&PIPE_READABLE_WAIT_SLOTS, channel, pipe_id);
        }
        WaitChannel::PipeWritable { pipe_id } if pipe_id < WAIT_PIPE_BUCKETS => {
            return wake_indexed_wait_bucket(&PIPE_WRITABLE_WAIT_SLOTS, channel, pipe_id);
        }
        WaitChannel::EventFdReadable { eventfd_id } if eventfd_id < WAIT_EVENTFD_BUCKETS => {
            return wake_indexed_wait_bucket(&EVENTFD_READABLE_WAIT_SLOTS, channel, eventfd_id);
        }
        WaitChannel::EventFdWritable { eventfd_id } if eventfd_id < WAIT_EVENTFD_BUCKETS => {
            return wake_indexed_wait_bucket(&EVENTFD_WRITABLE_WAIT_SLOTS, channel, eventfd_id);
        }
        WaitChannel::TimerFdReadable { timerfd_id } if timerfd_id < WAIT_TIMERFD_BUCKETS => {
            return wake_indexed_wait_bucket(&TIMERFD_READABLE_WAIT_SLOTS, channel, timerfd_id);
        }
        WaitChannel::InotifyReadable { inotify_id } if inotify_id < WAIT_INOTIFY_BUCKETS => {
            return wake_indexed_wait_bucket(&INOTIFY_READABLE_WAIT_SLOTS, channel, inotify_id);
        }
        WaitChannel::SocketReadable { socket_id } if socket_id < WAIT_SOCKET_BUCKETS => {
            return wake_indexed_wait_bucket(&SOCKET_READABLE_WAIT_SLOTS, channel, socket_id);
        }
        WaitChannel::SocketWritable { socket_id } if socket_id < WAIT_SOCKET_BUCKETS => {
            return wake_indexed_wait_bucket(&SOCKET_WRITABLE_WAIT_SLOTS, channel, socket_id);
        }
        WaitChannel::RecordLock { inode, .. } => {
            return wake_indexed_wait_bucket(
                &RECORD_LOCK_WAIT_SLOTS,
                channel,
                record_lock_wait_bucket(inode),
            );
        }
        WaitChannel::Flock { inode, .. } => {
            return wake_indexed_wait_bucket(&FLOCK_WAIT_SLOTS, channel, flock_wait_bucket(inode));
        }
        WaitChannel::MessageQueueReadable { queue_id } if queue_id < WAIT_MESSAGE_QUEUE_BUCKETS => {
            return wake_indexed_wait_bucket(&MESSAGE_QUEUE_READABLE_WAIT_SLOTS, channel, queue_id);
        }
        WaitChannel::MessageQueueWritable { queue_id } if queue_id < WAIT_MESSAGE_QUEUE_BUCKETS => {
            return wake_indexed_wait_bucket(&MESSAGE_QUEUE_WRITABLE_WAIT_SLOTS, channel, queue_id);
        }
        WaitChannel::SysvMessageQueueReadable { queue_id }
            if queue_id < WAIT_SYSV_MESSAGE_QUEUE_BUCKETS =>
        {
            return wake_indexed_wait_bucket(
                &SYSV_MESSAGE_QUEUE_READABLE_WAIT_SLOTS,
                channel,
                queue_id,
            );
        }
        WaitChannel::SysvMessageQueueWritable { queue_id }
            if queue_id < WAIT_SYSV_MESSAGE_QUEUE_BUCKETS =>
        {
            return wake_indexed_wait_bucket(
                &SYSV_MESSAGE_QUEUE_WRITABLE_WAIT_SLOTS,
                channel,
                queue_id,
            );
        }
        WaitChannel::SysvSemaphore { set_id, .. } if set_id < WAIT_SYSV_SEMAPHORE_BUCKETS => {
            return wake_indexed_wait_bucket(&SYSV_SEMAPHORE_WAIT_SLOTS, channel, set_id);
        }
        WaitChannel::Futex { key, .. } => {
            return wake_futex_wait_bucket(channel, futex_wait_bucket(key), usize::MAX);
        }
        WaitChannel::VforkExec { parent_pid, .. } => {
            return wake_single_task_waiter(parent_pid, channel);
        }
        WaitChannel::Signal { pid } => {
            return wake_single_task_waiter(pid, channel);
        }
        _ => {}
    }

    wake_wait_channel_by_scan(channel)
}

// wake_waiting_slot 是 调度器 的辅助函数，负责 wake waiting slot 相关的状态更新或结果计算。
fn wake_waiting_slot(slot: usize, reason: usize) {
    clear_task_wake_slot(slot);
    clear_task_wait_slot(slot);
    store_task_wake_reason_slot(slot, reason);
    store_task_state(slot, STATE_RUNNABLE);
}

// wake_wait_channel_by_scan 是 调度器 的辅助函数，负责 wake wait channel by scan 相关的状态更新或结果计算。
fn wake_wait_channel_by_scan(channel: WaitChannel) -> WaitWakeSummary {
    let mut woken = 0usize;
    let mut slot = 0usize;
    while slot < EDF_TASK_CAPACITY {
        if TASK_STATE[slot].load(Ordering::Acquire) == STATE_WAITING {
            if wait_channel_matches(slot, channel) {
                wake_waiting_slot(slot, WAKE_REASON_CHANNEL);
                woken += 1;
            }
        }
        slot += 1;
    }
    WaitWakeSummary { woken }
}

// wake_single_task_waiter 是 调度器 的辅助函数，负责 wake single task waiter 相关的状态更新或结果计算。
fn wake_single_task_waiter(pid: Pid, channel: WaitChannel) -> WaitWakeSummary {
    let Ok(slot) = slot_for_pid(pid) else {
        return WaitWakeSummary { woken: 0 };
    };
    if TASK_STATE[slot].load(Ordering::Acquire) != STATE_WAITING
        || !wait_channel_matches(slot, channel)
    {
        return WaitWakeSummary { woken: 0 };
    }

    wake_waiting_slot(slot, WAKE_REASON_CHANNEL);
    WaitWakeSummary { woken: 1 }
}

// wake_indexed_wait_bucket 是 调度器 的辅助函数，负责 wake indexed wait bucket 相关的状态更新或结果计算。
fn wake_indexed_wait_bucket<const N: usize>(
    buckets: &[AtomicUsize; N],
    channel: WaitChannel,
    bucket: usize,
) -> WaitWakeSummary {
    let mut woken = 0usize;
    let mut mask = buckets[bucket].load(Ordering::Acquire);
    while let Some((slot, bit, next_mask)) = take_lowest_slot_bit(mask) {
        if slot >= EDF_TASK_CAPACITY || TASK_STATE[slot].load(Ordering::Acquire) != STATE_WAITING {
            buckets[bucket].fetch_and(!bit, Ordering::AcqRel);
        } else if wait_channel_matches(slot, channel) {
            wake_waiting_slot(slot, WAKE_REASON_CHANNEL);
            woken += 1;
        }
        mask = next_mask;
    }
    WaitWakeSummary { woken }
}

// wake_child_wait_bucket 是 调度器 的辅助函数，负责 wake child wait bucket 相关的状态更新或结果计算。
fn wake_child_wait_bucket(channel: WaitChannel, bucket: usize) -> WaitWakeSummary {
    let mut woken = 0usize;
    let mut mask = CHILD_EXIT_WAIT_SLOTS[bucket].load(Ordering::Acquire);
    while let Some((slot, bit, next_mask)) = take_lowest_slot_bit(mask) {
        if slot >= EDF_TASK_CAPACITY {
            CHILD_EXIT_WAIT_SLOTS[bucket].fetch_and(!bit, Ordering::AcqRel);
        } else if TASK_STATE[slot].load(Ordering::Acquire) != STATE_WAITING {
            CHILD_EXIT_WAIT_SLOTS[bucket].fetch_and(!bit, Ordering::AcqRel);
        } else if wait_channel_matches(slot, channel) {
            wake_waiting_slot(slot, WAKE_REASON_CHANNEL);
            woken += 1;
        } else if !slot_still_in_child_bucket(slot, bucket) {
            CHILD_EXIT_WAIT_SLOTS[bucket].fetch_and(!bit, Ordering::AcqRel);
        }
        mask = next_mask;
    }
    WaitWakeSummary { woken }
}

// wake_child_exit_waiters 是 调度器 的辅助函数，负责 wake child exit waiters 相关的状态更新或结果计算。
pub fn wake_child_exit_waiters(parent_pid: Pid, child_pid: Pid) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::child_exit(parent_pid, child_pid.value()))
}

// wake_vfork_exec_waiters 是 调度器 的辅助函数，负责 wake vfork exec waiters 相关的状态更新或结果计算。
pub fn wake_vfork_exec_waiters(parent_pid: Pid, child_pid: Pid) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::vfork_exec(parent_pid, child_pid.value()))
}

// wake_pipe_readable_waiters 是 调度器 的辅助函数，负责 wake pipe readable waiters 相关的状态更新或结果计算。
pub fn wake_pipe_readable_waiters(pipe_id: usize) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::pipe_readable(pipe_id))
}

// wake_pipe_writable_waiters 是 调度器 的辅助函数，负责 wake pipe writable waiters 相关的状态更新或结果计算。
pub fn wake_pipe_writable_waiters(pipe_id: usize) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::pipe_writable(pipe_id))
}

// 处理 wake eventfd readable waiters 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn wake_eventfd_readable_waiters(eventfd_id: usize) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::eventfd_readable(eventfd_id))
}

// 处理 wake eventfd writable waiters 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn wake_eventfd_writable_waiters(eventfd_id: usize) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::eventfd_writable(eventfd_id))
}

// 处理 wake timerfd readable waiters 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
pub fn wake_timerfd_readable_waiters(timerfd_id: usize) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::timerfd_readable(timerfd_id))
}

// wake_inotify_readable_waiters 是 调度器 的辅助函数，负责 wake inotify readable waiters 相关的状态更新或结果计算。
pub fn wake_inotify_readable_waiters(inotify_id: usize) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::inotify_readable(inotify_id))
}

// wake_socket_readable_waiters 是 调度器 的辅助函数，负责 wake socket readable waiters 相关的状态更新或结果计算。
pub fn wake_socket_readable_waiters(socket_id: usize) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::socket_readable(socket_id))
}

// wake_socket_writable_waiters 是 调度器 的辅助函数，负责 wake socket writable waiters 相关的状态更新或结果计算。
pub fn wake_socket_writable_waiters(socket_id: usize) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::socket_writable(socket_id))
}

// wake_record_lock_waiters 是 调度器 的辅助函数，负责 wake record lock waiters 相关的状态更新或结果计算。
pub fn wake_record_lock_waiters(inode: usize, kind: usize) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::record_lock(inode, kind))
}

// wake_flock_waiters 是 调度器 的辅助函数，负责 wake flock waiters 相关的状态更新或结果计算。
pub fn wake_flock_waiters(inode: usize, kind: usize) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::flock(inode, kind))
}

// wake_message_queue_readable_waiters 是 调度器 的辅助函数，负责 wake message queue readable waiters 相关的状态更新或结果计算。
pub fn wake_message_queue_readable_waiters(queue_id: usize) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::message_queue_readable(queue_id))
}

// wake_message_queue_writable_waiters 是 调度器 的辅助函数，负责 wake message queue writable waiters 相关的状态更新或结果计算。
pub fn wake_message_queue_writable_waiters(queue_id: usize) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::message_queue_writable(queue_id))
}

// wake_sysv_message_queue_readable_waiters 是 调度器 的辅助函数，负责 wake sysv message queue readable waiters 相关的状态更新或结果计算。
pub fn wake_sysv_message_queue_readable_waiters(queue_id: usize) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::sysv_message_queue_readable(queue_id))
}

// wake_sysv_message_queue_writable_waiters 是 调度器 的辅助函数，负责 wake sysv message queue writable waiters 相关的状态更新或结果计算。
pub fn wake_sysv_message_queue_writable_waiters(queue_id: usize) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::sysv_message_queue_writable(queue_id))
}

// wake_sysv_semaphore_waiters 是 调度器 的辅助函数，负责 wake sysv semaphore waiters 相关的状态更新或结果计算。
pub fn wake_sysv_semaphore_waiters(set_id: usize) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::sysv_semaphore(set_id))
}

// count_sysv_semaphore_waiters 是 调度器 的辅助函数，负责 count sysv semaphore waiters 相关的状态更新或结果计算。
pub fn count_sysv_semaphore_waiters(set_id: usize, sem_num: usize, zero_wait: bool) -> usize {
    if set_id >= WAIT_SYSV_SEMAPHORE_BUCKETS {
        return 0;
    }
    count_indexed_wait_bucket(
        &SYSV_SEMAPHORE_WAIT_SLOTS,
        WaitChannel::sysv_semaphore_wait(set_id, sem_num, zero_wait),
        set_id,
    )
}

// wake_futex_waiters 是 调度器 的辅助函数，负责 wake futex waiters 相关的状态更新或结果计算。
pub fn wake_futex_waiters(key: usize, max_wake: usize) -> WaitWakeSummary {
    wake_futex_wait_bucket(WaitChannel::futex(key), futex_wait_bucket(key), max_wake)
}

// wake_futex_waiters_bitset 是 调度器 的辅助函数，负责 wake futex waiters bitset 相关的状态更新或结果计算。
pub fn wake_futex_waiters_bitset(key: usize, max_wake: usize, bitset: usize) -> WaitWakeSummary {
    wake_futex_wait_bucket(
        WaitChannel::futex_bitset(key, bitset),
        futex_wait_bucket(key),
        max_wake,
    )
}

// 维护 wake signal waiters 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn wake_signal_waiters(pid: Pid) -> WaitWakeSummary {
    wake_wait_channel(WaitChannel::signal(pid))
}

// requeue_futex_waiters 是 调度器 的辅助函数，负责 requeue futex waiters 相关的状态更新或结果计算。
pub fn requeue_futex_waiters(
    key: usize,
    requeue_key: usize,
    max_wake: usize,
    max_requeue: usize,
) -> FutexRequeueSummary {
    requeue_futex_wait_bucket(
        WaitChannel::futex(key),
        futex_wait_bucket(key),
        requeue_key,
        max_wake,
        max_requeue,
    )
}

// 从当前状态中取出 task wake reason，并恢复缓冲区或队列的不变量。
pub fn take_task_wake_reason(pid: Pid) -> Result<SchedulerWakeReason, SchedulerError> {
    let slot = slot_for_pid(pid)?;
    let raw = TASK_WAKE_REASON[slot].swap(WAKE_REASON_NONE, Ordering::AcqRel);
    Ok(match raw {
        WAKE_REASON_CHANNEL => SchedulerWakeReason::Channel,
        WAKE_REASON_SIGNAL => SchedulerWakeReason::Signal,
        WAKE_REASON_TIMEOUT => SchedulerWakeReason::Timeout,
        _ => SchedulerWakeReason::None,
    })
}

// 处理 on timer tick 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
pub fn on_timer_tick(now_micros: usize) -> TimerWakeSummary {
    let next_wake = NEXT_WAKE_MICROS.load(Ordering::Acquire);
    if next_wake == NO_WAKE_MICROS || now_micros < next_wake {
        return TimerWakeSummary { woken: 0 };
    }

    let mut woken = 0usize;
    let mut next_pending_wake = NO_WAKE_MICROS;
    let mut mask = TIMED_WAKE_TASK_SLOTS.load(Ordering::Acquire);
    while let Some((slot, _, next_mask)) = take_lowest_slot_bit(mask) {
        match TASK_STATE[slot].load(Ordering::Acquire) {
            STATE_SLEEPING => {
                let wake = TASK_WAKE_MICROS[slot].load(Ordering::Acquire);
                if wake == 0 {
                    clear_task_wake_slot(slot);
                } else if wake <= now_micros {
                    clear_task_wake_slot(slot);
                    store_task_wake_reason_slot(slot, WAKE_REASON_TIMEOUT);
                    store_task_state(slot, STATE_RUNNABLE);
                    woken += 1;
                } else {
                    next_pending_wake = min_wake_deadline(next_pending_wake, wake);
                }
            }
            STATE_WAITING => {
                let wake = TASK_WAKE_MICROS[slot].load(Ordering::Acquire);
                if wake == 0 {
                    clear_task_wake_slot(slot);
                } else if wake <= now_micros {
                    wake_waiting_slot(slot, WAKE_REASON_TIMEOUT);
                    woken += 1;
                } else {
                    next_pending_wake = min_wake_deadline(next_pending_wake, wake);
                }
            }
            _ => clear_task_wake_slot(slot),
        }
        mask = next_mask;
    }
    NEXT_WAKE_MICROS.store(next_pending_wake, Ordering::Release);
    TimerWakeSummary { woken }
}

// 校验 wait channel，提前拒绝越界、空指针或不受支持的组合。
fn validate_wait_channel(channel: WaitChannel) -> Result<(), SchedulerError> {
    match channel {
        WaitChannel::ChildExit { parent_pid, .. } => {
            validate_pid(parent_pid)?;
            Ok(())
        }
        WaitChannel::VforkExec {
            parent_pid,
            child_pid,
        } => {
            validate_pid(parent_pid)?;
            if child_pid == EMPTY_PID {
                Err(SchedulerError::InvalidPid)
            } else {
                Ok(())
            }
        }
        WaitChannel::Futex { key, .. } if key == 0 => Err(SchedulerError::InvalidPid),
        WaitChannel::Futex { bitset, .. } if bitset == 0 => Err(SchedulerError::InvalidPid),
        WaitChannel::Signal { pid } => {
            validate_pid(pid)?;
            Ok(())
        }
        WaitChannel::PipeReadable { .. }
        | WaitChannel::PipeWritable { .. }
        | WaitChannel::EventFdReadable { .. }
        | WaitChannel::EventFdWritable { .. }
        | WaitChannel::TimerFdReadable { .. }
        | WaitChannel::InotifyReadable { .. }
        | WaitChannel::SocketReadable { .. }
        | WaitChannel::SocketWritable { .. }
        | WaitChannel::RecordLock { .. }
        | WaitChannel::Flock { .. }
        | WaitChannel::MessageQueueReadable { .. }
        | WaitChannel::MessageQueueWritable { .. }
        | WaitChannel::SysvMessageQueueReadable { .. }
        | WaitChannel::SysvMessageQueueWritable { .. }
        | WaitChannel::SysvSemaphore { .. }
        | WaitChannel::Futex { .. } => Ok(()),
    }
}

// wait_channel_matches 是 调度器 的辅助函数，负责 wait channel matches 相关的状态更新或结果计算。
fn wait_channel_matches(slot: usize, channel: WaitChannel) -> bool {
    let stored_kind = TASK_WAIT_KIND[slot].load(Ordering::Acquire);
    if stored_kind != channel.kind() {
        return false;
    }

    match channel {
        WaitChannel::ChildExit {
            parent_pid,
            target_pid,
        } => {
            let stored_parent = TASK_WAIT_KEY0[slot].load(Ordering::Acquire);
            let stored_target = TASK_WAIT_KEY1[slot].load(Ordering::Acquire);
            stored_parent == parent_pid.value()
                && (stored_target == 0 || stored_target == target_pid)
        }
        WaitChannel::VforkExec {
            parent_pid,
            child_pid,
        } => {
            TASK_WAIT_KEY0[slot].load(Ordering::Acquire) == parent_pid.value()
                && TASK_WAIT_KEY1[slot].load(Ordering::Acquire) == child_pid
        }
        WaitChannel::PipeReadable { pipe_id } | WaitChannel::PipeWritable { pipe_id } => {
            TASK_WAIT_KEY0[slot].load(Ordering::Acquire) == pipe_id
        }
        WaitChannel::EventFdReadable { eventfd_id }
        | WaitChannel::EventFdWritable { eventfd_id } => {
            TASK_WAIT_KEY0[slot].load(Ordering::Acquire) == eventfd_id
        }
        WaitChannel::TimerFdReadable { timerfd_id } => {
            TASK_WAIT_KEY0[slot].load(Ordering::Acquire) == timerfd_id
        }
        WaitChannel::InotifyReadable { inotify_id } => {
            TASK_WAIT_KEY0[slot].load(Ordering::Acquire) == inotify_id
        }
        WaitChannel::SocketReadable { socket_id } | WaitChannel::SocketWritable { socket_id } => {
            TASK_WAIT_KEY0[slot].load(Ordering::Acquire) == socket_id
        }
        WaitChannel::RecordLock { inode, kind } => {
            TASK_WAIT_KEY0[slot].load(Ordering::Acquire) == inode
                && TASK_WAIT_KEY1[slot].load(Ordering::Acquire) == kind
        }
        WaitChannel::Flock { inode, kind } => {
            TASK_WAIT_KEY0[slot].load(Ordering::Acquire) == inode
                && TASK_WAIT_KEY1[slot].load(Ordering::Acquire) == kind
        }
        WaitChannel::MessageQueueReadable { queue_id }
        | WaitChannel::MessageQueueWritable { queue_id } => {
            TASK_WAIT_KEY0[slot].load(Ordering::Acquire) == queue_id
        }
        WaitChannel::SysvMessageQueueReadable { queue_id }
        | WaitChannel::SysvMessageQueueWritable { queue_id } => {
            TASK_WAIT_KEY0[slot].load(Ordering::Acquire) == queue_id
        }
        WaitChannel::SysvSemaphore {
            set_id,
            sem_num,
            zero_wait,
        } => {
            let stored_key1 = TASK_WAIT_KEY1[slot].load(Ordering::Acquire);
            TASK_WAIT_KEY0[slot].load(Ordering::Acquire) == set_id
                && (sem_num == SYSV_SEMAPHORE_WAIT_ANY
                    || stored_key1 == sysv_semaphore_wait_key(sem_num, zero_wait))
        }
        WaitChannel::Futex { key, bitset } => {
            TASK_WAIT_KEY0[slot].load(Ordering::Acquire) == key
                && (TASK_WAIT_KEY1[slot].load(Ordering::Acquire) & bitset) != 0
        }
        WaitChannel::Signal { pid } => TASK_WAIT_KEY0[slot].load(Ordering::Acquire) == pid.value(),
    }
}

// 把 wait index 加入当前状态集合，并同步维护长度、索引或等待关系。
fn insert_wait_index(slot: usize, channel: WaitChannel) {
    let mask = slot_bit(slot);
    match channel {
        WaitChannel::ChildExit { parent_pid, .. } => {
            CHILD_EXIT_WAIT_SLOTS[child_wait_bucket(parent_pid.value())]
                .fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::PipeReadable { pipe_id } if pipe_id < WAIT_PIPE_BUCKETS => {
            PIPE_READABLE_WAIT_SLOTS[pipe_id].fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::PipeWritable { pipe_id } if pipe_id < WAIT_PIPE_BUCKETS => {
            PIPE_WRITABLE_WAIT_SLOTS[pipe_id].fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::EventFdReadable { eventfd_id } if eventfd_id < WAIT_EVENTFD_BUCKETS => {
            EVENTFD_READABLE_WAIT_SLOTS[eventfd_id].fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::EventFdWritable { eventfd_id } if eventfd_id < WAIT_EVENTFD_BUCKETS => {
            EVENTFD_WRITABLE_WAIT_SLOTS[eventfd_id].fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::TimerFdReadable { timerfd_id } if timerfd_id < WAIT_TIMERFD_BUCKETS => {
            TIMERFD_READABLE_WAIT_SLOTS[timerfd_id].fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::InotifyReadable { inotify_id } if inotify_id < WAIT_INOTIFY_BUCKETS => {
            INOTIFY_READABLE_WAIT_SLOTS[inotify_id].fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::SocketReadable { socket_id } if socket_id < WAIT_SOCKET_BUCKETS => {
            SOCKET_READABLE_WAIT_SLOTS[socket_id].fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::SocketWritable { socket_id } if socket_id < WAIT_SOCKET_BUCKETS => {
            SOCKET_WRITABLE_WAIT_SLOTS[socket_id].fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::RecordLock { inode, .. } => {
            RECORD_LOCK_WAIT_SLOTS[record_lock_wait_bucket(inode)].fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::Flock { inode, .. } => {
            FLOCK_WAIT_SLOTS[flock_wait_bucket(inode)].fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::MessageQueueReadable { queue_id } if queue_id < WAIT_MESSAGE_QUEUE_BUCKETS => {
            MESSAGE_QUEUE_READABLE_WAIT_SLOTS[queue_id].fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::MessageQueueWritable { queue_id } if queue_id < WAIT_MESSAGE_QUEUE_BUCKETS => {
            MESSAGE_QUEUE_WRITABLE_WAIT_SLOTS[queue_id].fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::SysvMessageQueueReadable { queue_id }
            if queue_id < WAIT_SYSV_MESSAGE_QUEUE_BUCKETS =>
        {
            SYSV_MESSAGE_QUEUE_READABLE_WAIT_SLOTS[queue_id].fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::SysvMessageQueueWritable { queue_id }
            if queue_id < WAIT_SYSV_MESSAGE_QUEUE_BUCKETS =>
        {
            SYSV_MESSAGE_QUEUE_WRITABLE_WAIT_SLOTS[queue_id].fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::SysvSemaphore { set_id, .. } if set_id < WAIT_SYSV_SEMAPHORE_BUCKETS => {
            SYSV_SEMAPHORE_WAIT_SLOTS[set_id].fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::Futex { key, .. } => {
            FUTEX_WAIT_SLOTS[futex_wait_bucket(key)].fetch_or(mask, Ordering::AcqRel);
        }
        WaitChannel::VforkExec { .. } | WaitChannel::Signal { .. } => {}
        _ => {}
    }
}

// 从当前状态中取出 wait index，并恢复缓冲区或队列的不变量。
fn remove_wait_index(slot: usize, kind: usize, key0: usize) {
    let mask = !slot_bit(slot);
    match kind {
        WAIT_CHILD_EXIT if key0 != 0 => {
            CHILD_EXIT_WAIT_SLOTS[child_wait_bucket(key0)].fetch_and(mask, Ordering::AcqRel);
        }
        WAIT_PIPE_READABLE if key0 < WAIT_PIPE_BUCKETS => {
            PIPE_READABLE_WAIT_SLOTS[key0].fetch_and(mask, Ordering::AcqRel);
        }
        WAIT_PIPE_WRITABLE if key0 < WAIT_PIPE_BUCKETS => {
            PIPE_WRITABLE_WAIT_SLOTS[key0].fetch_and(mask, Ordering::AcqRel);
        }
        WAIT_EVENTFD_READABLE if key0 < WAIT_EVENTFD_BUCKETS => {
            EVENTFD_READABLE_WAIT_SLOTS[key0].fetch_and(mask, Ordering::AcqRel);
        }
        WAIT_EVENTFD_WRITABLE if key0 < WAIT_EVENTFD_BUCKETS => {
            EVENTFD_WRITABLE_WAIT_SLOTS[key0].fetch_and(mask, Ordering::AcqRel);
        }
        WAIT_TIMERFD_READABLE if key0 < WAIT_TIMERFD_BUCKETS => {
            TIMERFD_READABLE_WAIT_SLOTS[key0].fetch_and(mask, Ordering::AcqRel);
        }
        WAIT_INOTIFY_READABLE if key0 < WAIT_INOTIFY_BUCKETS => {
            INOTIFY_READABLE_WAIT_SLOTS[key0].fetch_and(mask, Ordering::AcqRel);
        }
        WAIT_SOCKET_READABLE if key0 < WAIT_SOCKET_BUCKETS => {
            SOCKET_READABLE_WAIT_SLOTS[key0].fetch_and(mask, Ordering::AcqRel);
        }
        WAIT_SOCKET_WRITABLE if key0 < WAIT_SOCKET_BUCKETS => {
            SOCKET_WRITABLE_WAIT_SLOTS[key0].fetch_and(mask, Ordering::AcqRel);
        }
        WAIT_RECORD_LOCK => {
            RECORD_LOCK_WAIT_SLOTS[record_lock_wait_bucket(key0)].fetch_and(mask, Ordering::AcqRel);
        }
        WAIT_FLOCK => {
            FLOCK_WAIT_SLOTS[flock_wait_bucket(key0)].fetch_and(mask, Ordering::AcqRel);
        }
        WAIT_MESSAGE_QUEUE_READABLE if key0 < WAIT_MESSAGE_QUEUE_BUCKETS => {
            MESSAGE_QUEUE_READABLE_WAIT_SLOTS[key0].fetch_and(mask, Ordering::AcqRel);
        }
        WAIT_MESSAGE_QUEUE_WRITABLE if key0 < WAIT_MESSAGE_QUEUE_BUCKETS => {
            MESSAGE_QUEUE_WRITABLE_WAIT_SLOTS[key0].fetch_and(mask, Ordering::AcqRel);
        }
        WAIT_SYSV_MESSAGE_QUEUE_READABLE if key0 < WAIT_SYSV_MESSAGE_QUEUE_BUCKETS => {
            SYSV_MESSAGE_QUEUE_READABLE_WAIT_SLOTS[key0].fetch_and(mask, Ordering::AcqRel);
        }
        WAIT_SYSV_MESSAGE_QUEUE_WRITABLE if key0 < WAIT_SYSV_MESSAGE_QUEUE_BUCKETS => {
            SYSV_MESSAGE_QUEUE_WRITABLE_WAIT_SLOTS[key0].fetch_and(mask, Ordering::AcqRel);
        }
        WAIT_SYSV_SEMAPHORE if key0 < WAIT_SYSV_SEMAPHORE_BUCKETS => {
            SYSV_SEMAPHORE_WAIT_SLOTS[key0].fetch_and(mask, Ordering::AcqRel);
        }
        WAIT_FUTEX if key0 != 0 => {
            FUTEX_WAIT_SLOTS[futex_wait_bucket(key0)].fetch_and(mask, Ordering::AcqRel);
        }
        _ => {}
    }
}

// count_indexed_wait_bucket 是 调度器 的辅助函数，负责 count indexed wait bucket 相关的状态更新或结果计算。
fn count_indexed_wait_bucket<const N: usize>(
    buckets: &[AtomicUsize; N],
    channel: WaitChannel,
    bucket: usize,
) -> usize {
    let mut count = 0usize;
    let mut mask = buckets[bucket].load(Ordering::Acquire);
    while let Some((slot, _, next_mask)) = take_lowest_slot_bit(mask) {
        if slot < EDF_TASK_CAPACITY
            && TASK_STATE[slot].load(Ordering::Acquire) == STATE_WAITING
            && wait_channel_matches(slot, channel)
        {
            count += 1;
        }
        mask = next_mask;
    }
    count
}

// slot_still_in_child_bucket 是 调度器 的辅助函数，负责 slot still in child bucket 相关的状态更新或结果计算。
fn slot_still_in_child_bucket(slot: usize, bucket: usize) -> bool {
    TASK_WAIT_KIND[slot].load(Ordering::Acquire) == WAIT_CHILD_EXIT
        && child_wait_bucket(TASK_WAIT_KEY0[slot].load(Ordering::Acquire)) == bucket
}

// record_wake_deadline 是 调度器 的辅助函数，负责 record wake deadline 相关的状态更新或结果计算。
fn record_wake_deadline(wake_micros: usize) {
    if wake_micros == 0 || wake_micros == NO_WAKE_MICROS {
        return;
    }
    loop {
        let current = NEXT_WAKE_MICROS.load(Ordering::Acquire);
        if current != 0 && current <= wake_micros {
            return;
        }
        if NEXT_WAKE_MICROS
            .compare_exchange(current, wake_micros, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return;
        }
    }
}

// min_wake_deadline 是 调度器 的辅助函数，负责 min wake deadline 相关的状态更新或结果计算。
const fn min_wake_deadline(current: usize, candidate: usize) -> usize {
    if candidate != 0 && candidate < current {
        candidate
    } else {
        current
    }
}

// child_wait_bucket 是 调度器 的辅助函数，负责 child wait bucket 相关的状态更新或结果计算。
const fn child_wait_bucket(parent_pid_value: usize) -> usize {
    parent_pid_value % WAIT_CHILD_BUCKETS
}

// futex_wait_bucket 是 调度器 的辅助函数，负责 futex wait bucket 相关的状态更新或结果计算。
const fn futex_wait_bucket(key: usize) -> usize {
    key % WAIT_FUTEX_BUCKETS
}

// record_lock_wait_bucket 是 调度器 的辅助函数，负责 record lock wait bucket 相关的状态更新或结果计算。
const fn record_lock_wait_bucket(inode: usize) -> usize {
    inode % WAIT_RECORD_LOCK_BUCKETS
}

// flock_wait_bucket 是 调度器 的辅助函数，负责 flock wait bucket 相关的状态更新或结果计算。
const fn flock_wait_bucket(inode: usize) -> usize {
    inode % WAIT_FLOCK_BUCKETS
}

// sysv_semaphore_wait_key 是 调度器 的辅助函数，负责 sysv semaphore wait key 相关的状态更新或结果计算。
const fn sysv_semaphore_wait_key(sem_num: usize, zero_wait: bool) -> usize {
    if sem_num == SYSV_SEMAPHORE_WAIT_ANY {
        SYSV_SEMAPHORE_WAIT_ANY
    } else if zero_wait {
        (sem_num << 1) | 1
    } else {
        sem_num << 1
    }
}

// 写入 task wake slot，同时集中处理短写、地址错误或输出失败。
fn store_task_wake_slot(slot: usize, wake_micros: usize) {
    TASK_WAKE_MICROS[slot].store(wake_micros, Ordering::Release);
    let bit = slot_bit(slot);
    if wake_micros == 0 || wake_micros == NO_WAKE_MICROS {
        TIMED_WAKE_TASK_SLOTS.fetch_and(!bit, Ordering::AcqRel);
    } else {
        TIMED_WAKE_TASK_SLOTS.fetch_or(bit, Ordering::AcqRel);
    }
}

// clear_task_wake_slot 是 调度器 的辅助函数，负责 clear task wake slot 相关的状态更新或结果计算。
pub(super) fn clear_task_wake_slot(slot: usize) {
    TASK_WAKE_MICROS[slot].store(0, Ordering::Release);
    TIMED_WAKE_TASK_SLOTS.fetch_and(!slot_bit(slot), Ordering::AcqRel);
}

// 写入 task wake reason slot，同时集中处理短写、地址错误或输出失败。
fn store_task_wake_reason_slot(slot: usize, reason: usize) {
    TASK_WAKE_REASON[slot].store(reason, Ordering::Release);
}

// clear_task_wake_reason_slot 是 调度器 的辅助函数，负责 clear task wake reason slot 相关的状态更新或结果计算。
pub(super) fn clear_task_wake_reason_slot(slot: usize) {
    store_task_wake_reason_slot(slot, WAKE_REASON_NONE);
}

// clear_task_wait_slot 是 调度器 的辅助函数，负责 clear task wait slot 相关的状态更新或结果计算。
pub(super) fn clear_task_wait_slot(slot: usize) {
    let old_kind = TASK_WAIT_KIND[slot].load(Ordering::Acquire);
    let old_key0 = TASK_WAIT_KEY0[slot].load(Ordering::Acquire);
    remove_wait_index(slot, old_kind, old_key0);
    TASK_WAIT_KIND[slot].store(WAIT_NONE, Ordering::Release);
    TASK_WAIT_KEY0[slot].store(0, Ordering::Release);
    TASK_WAIT_KEY1[slot].store(0, Ordering::Release);
}
