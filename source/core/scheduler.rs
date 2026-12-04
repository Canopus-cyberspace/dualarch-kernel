//! Architecture-neutral EDF scheduler core.

use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use crate::core::mm::{PageTableRoot, PhysFrame};
use crate::core::task::{ChildWaitSelector, Pid};

// EDF_TASK_CAPACITY 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const EDF_TASK_CAPACITY: usize = 64;
// DEFAULT_TASK_PERIOD_MICROS 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const DEFAULT_TASK_PERIOD_MICROS: usize = 10_000;
// TASK_CONTEXT_STACK_ALIGN 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const TASK_CONTEXT_STACK_ALIGN: usize = 16;
// TASK_CONTEXT_SLOT_ALIGN 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const TASK_CONTEXT_SLOT_ALIGN: usize = core::mem::size_of::<usize>();

// EMPTY_PID 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EMPTY_PID: usize = 0;
// STATE_EMPTY 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const STATE_EMPTY: usize = 0;
// STATE_PREPARED 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const STATE_PREPARED: usize = 1;
// STATE_RUNNABLE 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const STATE_RUNNABLE: usize = 2;
// STATE_RUNNING 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const STATE_RUNNING: usize = 3;
// STATE_SLEEPING 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const STATE_SLEEPING: usize = 4;
// STATE_WAITING 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const STATE_WAITING: usize = 5;
// WAIT_NONE 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_NONE: usize = 0;
// WAIT_CHILD_EXIT 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_CHILD_EXIT: usize = 1;
// WAIT_PIPE_READABLE 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_PIPE_READABLE: usize = 2;
// WAIT_PIPE_WRITABLE 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_PIPE_WRITABLE: usize = 3;
// WAIT_FUTEX 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_FUTEX: usize = 4;
// WAIT_SIGNAL 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_SIGNAL: usize = 5;
// WAIT_VFORK_EXEC 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_VFORK_EXEC: usize = 6;
// WAIT_EVENTFD_READABLE 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_EVENTFD_READABLE: usize = 7;
// WAIT_EVENTFD_WRITABLE 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_EVENTFD_WRITABLE: usize = 8;
// WAIT_TIMERFD_READABLE 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_TIMERFD_READABLE: usize = 9;
// WAIT_INOTIFY_READABLE 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_INOTIFY_READABLE: usize = 10;
// WAIT_SOCKET_READABLE 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_SOCKET_READABLE: usize = 11;
// WAIT_SOCKET_WRITABLE 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_SOCKET_WRITABLE: usize = 12;
// WAIT_RECORD_LOCK 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_RECORD_LOCK: usize = 13;
// WAIT_FLOCK 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_FLOCK: usize = 14;
// WAIT_MESSAGE_QUEUE_READABLE 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_MESSAGE_QUEUE_READABLE: usize = 15;
// WAIT_MESSAGE_QUEUE_WRITABLE 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_MESSAGE_QUEUE_WRITABLE: usize = 16;
// WAIT_SYSV_MESSAGE_QUEUE_READABLE 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_SYSV_MESSAGE_QUEUE_READABLE: usize = 17;
// WAIT_SYSV_MESSAGE_QUEUE_WRITABLE 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_SYSV_MESSAGE_QUEUE_WRITABLE: usize = 18;
// WAIT_SYSV_SEMAPHORE 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_SYSV_SEMAPHORE: usize = 19;
// SYSV_SEMAPHORE_WAIT_ANY 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SYSV_SEMAPHORE_WAIT_ANY: usize = usize::MAX;
// WAIT_CHILD_BUCKETS 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_CHILD_BUCKETS: usize = EDF_TASK_CAPACITY;
// WAIT_PIPE_BUCKETS 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_PIPE_BUCKETS: usize = EDF_TASK_CAPACITY;
// WAIT_EVENTFD_BUCKETS 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_EVENTFD_BUCKETS: usize = EDF_TASK_CAPACITY;
// WAIT_TIMERFD_BUCKETS 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_TIMERFD_BUCKETS: usize = EDF_TASK_CAPACITY;
// WAIT_INOTIFY_BUCKETS 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_INOTIFY_BUCKETS: usize = EDF_TASK_CAPACITY;
// WAIT_SOCKET_BUCKETS 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_SOCKET_BUCKETS: usize = EDF_TASK_CAPACITY;
// WAIT_FUTEX_BUCKETS 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_FUTEX_BUCKETS: usize = EDF_TASK_CAPACITY;
// WAIT_RECORD_LOCK_BUCKETS 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_RECORD_LOCK_BUCKETS: usize = EDF_TASK_CAPACITY;
// WAIT_FLOCK_BUCKETS 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_FLOCK_BUCKETS: usize = EDF_TASK_CAPACITY;
// WAIT_MESSAGE_QUEUE_BUCKETS 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_MESSAGE_QUEUE_BUCKETS: usize = EDF_TASK_CAPACITY;
// WAIT_SYSV_MESSAGE_QUEUE_BUCKETS 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_SYSV_MESSAGE_QUEUE_BUCKETS: usize = EDF_TASK_CAPACITY;
// WAIT_SYSV_SEMAPHORE_BUCKETS 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAIT_SYSV_SEMAPHORE_BUCKETS: usize = EDF_TASK_CAPACITY;
// FUTEX_MATCH_ANY 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const FUTEX_MATCH_ANY: usize = u32::MAX as usize;
// NO_WAKE_MICROS 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const NO_WAKE_MICROS: usize = usize::MAX;
// WAKE_REASON_NONE 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAKE_REASON_NONE: usize = 0;
// WAKE_REASON_CHANNEL 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAKE_REASON_CHANNEL: usize = 1;
// WAKE_REASON_TIMEOUT 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAKE_REASON_TIMEOUT: usize = 2;
// WAKE_REASON_SIGNAL 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const WAKE_REASON_SIGNAL: usize = 3;

// _ 是调度器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const _: () = assert!(EDF_TASK_CAPACITY <= usize::BITS as usize);

// TASK_PID 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_PID: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// TASK_PID_SLOT_HINT 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_PID_SLOT_HINT: [AtomicU8; EDF_TASK_CAPACITY] =
    [const { AtomicU8::new(0) }; EDF_TASK_CAPACITY];
// TASK_STATE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_STATE: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// TASK_DEADLINE_MICROS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_DEADLINE_MICROS: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// TASK_PERIOD_MICROS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_PERIOD_MICROS: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// TASK_POLICY 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_POLICY: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// TASK_RUNTIME_MICROS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_RUNTIME_MICROS: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// TASK_RELATIVE_DEADLINE_MICROS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_RELATIVE_DEADLINE_MICROS: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// TASK_WAKE_MICROS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_WAKE_MICROS: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// TASK_WAKE_REASON 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_WAKE_REASON: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// TASK_WAIT_KIND 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_WAIT_KIND: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// TASK_WAIT_KEY0 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_WAIT_KEY0: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// TASK_WAIT_KEY1 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_WAIT_KEY1: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// TASK_CONTEXT_SAVED_SP_SLOT 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_CONTEXT_SAVED_SP_SLOT: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// TASK_CONTEXT_KERNEL_SP 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_CONTEXT_KERNEL_SP: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// TASK_CONTEXT_ROOT_FRAME 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TASK_CONTEXT_ROOT_FRAME: [AtomicUsize; EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; EDF_TASK_CAPACITY];
// CHILD_EXIT_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_EXIT_WAIT_SLOTS: [AtomicUsize; WAIT_CHILD_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_CHILD_BUCKETS];
// PIPE_READABLE_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static PIPE_READABLE_WAIT_SLOTS: [AtomicUsize; WAIT_PIPE_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_PIPE_BUCKETS];
// PIPE_WRITABLE_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static PIPE_WRITABLE_WAIT_SLOTS: [AtomicUsize; WAIT_PIPE_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_PIPE_BUCKETS];
// EVENTFD_READABLE_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static EVENTFD_READABLE_WAIT_SLOTS: [AtomicUsize; WAIT_EVENTFD_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_EVENTFD_BUCKETS];
// EVENTFD_WRITABLE_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static EVENTFD_WRITABLE_WAIT_SLOTS: [AtomicUsize; WAIT_EVENTFD_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_EVENTFD_BUCKETS];
// TIMERFD_READABLE_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TIMERFD_READABLE_WAIT_SLOTS: [AtomicUsize; WAIT_TIMERFD_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_TIMERFD_BUCKETS];
// INOTIFY_READABLE_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static INOTIFY_READABLE_WAIT_SLOTS: [AtomicUsize; WAIT_INOTIFY_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_INOTIFY_BUCKETS];
// SOCKET_READABLE_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static SOCKET_READABLE_WAIT_SLOTS: [AtomicUsize; WAIT_SOCKET_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_SOCKET_BUCKETS];
// SOCKET_WRITABLE_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static SOCKET_WRITABLE_WAIT_SLOTS: [AtomicUsize; WAIT_SOCKET_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_SOCKET_BUCKETS];
// FUTEX_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static FUTEX_WAIT_SLOTS: [AtomicUsize; WAIT_FUTEX_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_FUTEX_BUCKETS];
// RECORD_LOCK_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static RECORD_LOCK_WAIT_SLOTS: [AtomicUsize; WAIT_RECORD_LOCK_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_RECORD_LOCK_BUCKETS];
// FLOCK_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static FLOCK_WAIT_SLOTS: [AtomicUsize; WAIT_FLOCK_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_FLOCK_BUCKETS];
// MESSAGE_QUEUE_READABLE_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static MESSAGE_QUEUE_READABLE_WAIT_SLOTS: [AtomicUsize; WAIT_MESSAGE_QUEUE_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_MESSAGE_QUEUE_BUCKETS];
// MESSAGE_QUEUE_WRITABLE_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static MESSAGE_QUEUE_WRITABLE_WAIT_SLOTS: [AtomicUsize; WAIT_MESSAGE_QUEUE_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_MESSAGE_QUEUE_BUCKETS];
// SYSV_MESSAGE_QUEUE_READABLE_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static SYSV_MESSAGE_QUEUE_READABLE_WAIT_SLOTS: [AtomicUsize; WAIT_SYSV_MESSAGE_QUEUE_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_SYSV_MESSAGE_QUEUE_BUCKETS];
// SYSV_MESSAGE_QUEUE_WRITABLE_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static SYSV_MESSAGE_QUEUE_WRITABLE_WAIT_SLOTS: [AtomicUsize; WAIT_SYSV_MESSAGE_QUEUE_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_SYSV_MESSAGE_QUEUE_BUCKETS];
// SYSV_SEMAPHORE_WAIT_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static SYSV_SEMAPHORE_WAIT_SLOTS: [AtomicUsize; WAIT_SYSV_SEMAPHORE_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAIT_SYSV_SEMAPHORE_BUCKETS];
// RUNNABLE_TASK_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static RUNNABLE_TASK_SLOTS: AtomicUsize = AtomicUsize::new(0);
// TIMED_WAKE_TASK_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TIMED_WAKE_TASK_SLOTS: AtomicUsize = AtomicUsize::new(0);
// NEXT_WAKE_MICROS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static NEXT_WAKE_MICROS: AtomicUsize = AtomicUsize::new(NO_WAKE_MICROS);

// 引入 blocking 子模块，将blocking 相关逻辑从当前入口拆开。
mod blocking;

use blocking::{clear_task_wait_slot, clear_task_wake_reason_slot, clear_task_wake_slot};
pub use blocking::{
    commit_sleep_block, commit_sleep_context_switch, commit_wait_channel_block,
    commit_wait_channel_context_switch, commit_wait_child_block, commit_wait_child_context_switch,
    count_sysv_semaphore_waiters, is_task_runnable, on_timer_tick, plan_sleep_block,
    plan_wait_channel_block, plan_wait_child_block, prepare_sleep, requeue_futex_waiters,
    rollback_sleep_context_switch, rollback_wait_channel_context_switch,
    rollback_wait_child_context_switch, sleep_task_until, take_task_wake_reason,
    wait_task_for_child, wait_task_for_pipe_readable, wait_task_for_pipe_writable,
    wait_task_on_channel, wait_task_on_channel_until, wake_child_exit_waiters,
    wake_eventfd_readable_waiters, wake_eventfd_writable_waiters, wake_flock_waiters,
    wake_futex_waiter_for_signal, wake_futex_waiters, wake_futex_waiters_bitset,
    wake_inotify_readable_waiters, wake_interruptible_task_for_signal,
    wake_message_queue_readable_waiters, wake_message_queue_writable_waiters,
    wake_pipe_readable_waiters, wake_pipe_writable_waiters, wake_record_lock_waiters,
    wake_signal_waiters, wake_socket_readable_waiters, wake_socket_writable_waiters,
    wake_sysv_message_queue_readable_waiters, wake_sysv_message_queue_writable_waiters,
    wake_sysv_semaphore_waiters, wake_task, wake_timerfd_readable_waiters, wake_vfork_exec_waiters,
    wake_wait_channel, FutexRequeueSummary, SchedulerSleepRequest, SchedulerWaitChannelRequest,
    SchedulerWaitChildRequest, SchedulerWakeReason, SleepBlockPlan, TimerWakeSummary, WaitChannel,
    WaitChannelBlockPlan, WaitChildBlockPlan, WaitWakeSummary,
};

// EdfTaskConfig 是 调度器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EdfTaskConfig {
    relative_deadline_micros: usize,
    period_micros: usize,
}

// 集中实现 EdfTaskConfig 的方法，确保字段不变量只在类型内部被维护。
impl EdfTaskConfig {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        relative_deadline_micros: usize,
        period_micros: usize,
    ) -> Result<Self, SchedulerError> {
        if relative_deadline_micros == 0 || period_micros == 0 {
            Err(SchedulerError::InvalidDeadline)
        } else {
            Ok(Self {
                relative_deadline_micros,
                period_micros,
            })
        }
    }

    // 返回 relative deadline micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn relative_deadline_micros(self) -> usize {
        self.relative_deadline_micros
    }

    // 返回 period micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn period_micros(self) -> usize {
        self.period_micros
    }
}

// EdfTask 是 调度器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EdfTask {
    pid: Pid,
    deadline_micros: usize,
    period_micros: usize,
}

// SchedulerPolicy 列出调度器的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchedulerPolicy {
    Normal,
    Deadline,
}

// TaskSchedulingParameters 是 调度器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaskSchedulingParameters {
    policy: SchedulerPolicy,
    runtime_micros: usize,
    relative_deadline_micros: usize,
    period_micros: usize,
}

// 集中实现 TaskSchedulingParameters 的方法，确保字段不变量只在类型内部被维护。
impl TaskSchedulingParameters {
    // 返回 policy 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn policy(self) -> SchedulerPolicy {
        self.policy
    }

    // 返回 runtime micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn runtime_micros(self) -> usize {
        self.runtime_micros
    }

    // 返回 relative deadline micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn relative_deadline_micros(self) -> usize {
        self.relative_deadline_micros
    }

    // 返回 period micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn period_micros(self) -> usize {
        self.period_micros
    }
}

// 集中实现 EdfTask 的方法，确保字段不变量只在类型内部被维护。
impl EdfTask {
    // 返回 pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pid(self) -> Pid {
        self.pid
    }

    // 返回 deadline micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn deadline_micros(self) -> usize {
        self.deadline_micros
    }

    // 返回 period micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn period_micros(self) -> usize {
        self.period_micros
    }
}

// SchedulerTaskState 表示 调度器 的状态机阶段，避免用裸整数传递流程状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchedulerTaskState {
    Prepared,
    Runnable,
    Running,
    Sleeping,
    Waiting,
}

// SchedulerTaskContext 保存跨 trap、调度或用户态返回必须恢复的执行上下文。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchedulerTaskContext {
    saved_stack_pointer_slot: usize,
    kernel_stack_pointer: usize,
    address_space_root: PageTableRoot,
}

// 集中实现 SchedulerTaskContext 的方法，确保字段不变量只在类型内部被维护。
impl SchedulerTaskContext {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        saved_stack_pointer_slot: usize,
        kernel_stack_pointer: usize,
        address_space_root: PageTableRoot,
    ) -> Result<Self, SchedulerError> {
        if saved_stack_pointer_slot == 0 {
            Err(SchedulerError::SavedStackPointerSlotMissing)
        } else if saved_stack_pointer_slot % TASK_CONTEXT_SLOT_ALIGN != 0 {
            Err(SchedulerError::SavedStackPointerSlotUnaligned)
        } else if kernel_stack_pointer == 0 {
            Err(SchedulerError::KernelStackMissing)
        } else if kernel_stack_pointer % TASK_CONTEXT_STACK_ALIGN != 0 {
            Err(SchedulerError::KernelStackUnaligned)
        } else {
            Ok(Self {
                saved_stack_pointer_slot,
                kernel_stack_pointer,
                address_space_root,
            })
        }
    }

    // 返回 saved stack pointer slot 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn saved_stack_pointer_slot(self) -> usize {
        self.saved_stack_pointer_slot
    }

    // 返回 kernel stack pointer 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn kernel_stack_pointer(self) -> usize {
        self.kernel_stack_pointer
    }

    // 返回 address space root 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn address_space_root(self) -> PageTableRoot {
        self.address_space_root
    }
}

// SchedulerContextSwitchPlan 保存跨 trap、调度或用户态返回必须恢复的执行上下文。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchedulerContextSwitchPlan {
    current_pid: Pid,
    next_pid: Pid,
    current_context: SchedulerTaskContext,
    next_context: SchedulerTaskContext,
}

// 集中实现 SchedulerContextSwitchPlan 的方法，确保字段不变量只在类型内部被维护。
impl SchedulerContextSwitchPlan {
    // 返回 current pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn current_pid(self) -> Pid {
        self.current_pid
    }

    // 返回 next pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn next_pid(self) -> Pid {
        self.next_pid
    }

    // 返回 current context 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn current_context(self) -> SchedulerTaskContext {
        self.current_context
    }

    // 返回 next context 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn next_context(self) -> SchedulerTaskContext {
        self.next_context
    }
}

// YieldSwitchPlan 列出调度器的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum YieldSwitchPlan {
    Continue(EdfTask),
    ContextSwitchRequired { current: EdfTask, next: EdfTask },
}

// WakeReschedulePlan 列出调度器的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WakeReschedulePlan {
    Continue(EdfTask),
    ContextSwitchRequired { current: EdfTask, next: EdfTask },
}

// TimerPreemptPlan 列出调度器的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimerPreemptPlan {
    Continue(EdfTask),
    ContextSwitchRequired { current: EdfTask, next: EdfTask },
}

// EdfSchedulerSnapshot 是 调度器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EdfSchedulerSnapshot {
    tasks: usize,
    runnable: usize,
    running: usize,
    sleeping: usize,
    waiting: usize,
    contexts: usize,
}

// 集中实现 EdfSchedulerSnapshot 的方法，确保字段不变量只在类型内部被维护。
impl EdfSchedulerSnapshot {
    // 返回 tasks 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn tasks(self) -> usize {
        self.tasks
    }

    // 返回 runnable 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn runnable(self) -> usize {
        self.runnable
    }

    // 返回 running 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn running(self) -> usize {
        self.running
    }

    // 返回 sleeping 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn sleeping(self) -> usize {
        self.sleeping
    }

    // 返回 waiting 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn waiting(self) -> usize {
        self.waiting
    }

    // 返回 contexts 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn contexts(self) -> usize {
        self.contexts
    }
}

// SchedulerError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchedulerError {
    DeadlineOverflow,
    InvalidDeadline,
    InvalidPid,
    KernelStackMissing,
    KernelStackUnaligned,
    NotRegistered,
    NotRunning,
    QueueFull,
    SavedStackPointerSlotMissing,
    SavedStackPointerSlotUnaligned,
    TaskContextMissing,
    TaskNotPrepared,
    TaskPrepared,
    TaskSleeping,
    TaskWaiting,
    TaskExists,
    SameTask,
    AddressSpaceRootInvalid,
    SameKernelStack,
    SameSavedStackPointerSlot,
}

// 确认 task registered 的前置条件已经满足，失败时保持现有状态不变。
pub fn ensure_task_registered(pid: Pid, now_micros: usize) -> Result<EdfTask, SchedulerError> {
    let pid_value = validate_pid(pid)?;
    if let Some(slot) = find_slot(pid_value) {
        return Ok(task_at(slot, pid_value));
    }

    register_task(
        pid,
        now_micros,
        EdfTaskConfig {
            relative_deadline_micros: DEFAULT_TASK_PERIOD_MICROS,
            period_micros: DEFAULT_TASK_PERIOD_MICROS,
        },
    )
}

// register_task 是 调度器 的辅助函数，负责 register task 相关的状态更新或结果计算。
pub fn register_task(
    pid: Pid,
    now_micros: usize,
    config: EdfTaskConfig,
) -> Result<EdfTask, SchedulerError> {
    register_task_with_initial_state(pid, now_micros, config, STATE_RUNNABLE)
}

// register_prepared_task 是 调度器 的辅助函数，负责 register prepared task 相关的状态更新或结果计算。
pub fn register_prepared_task(pid: Pid, now_micros: usize) -> Result<EdfTask, SchedulerError> {
    register_task_with_initial_state(
        pid,
        now_micros,
        EdfTaskConfig {
            relative_deadline_micros: DEFAULT_TASK_PERIOD_MICROS,
            period_micros: DEFAULT_TASK_PERIOD_MICROS,
        },
        STATE_PREPARED,
    )
}

// register_task_with_initial_state 是 调度器 的辅助函数，负责 register task with initial state 相关的状态更新或结果计算。
fn register_task_with_initial_state(
    pid: Pid,
    now_micros: usize,
    config: EdfTaskConfig,
    initial_state: usize,
) -> Result<EdfTask, SchedulerError> {
    let pid_value = validate_pid(pid)?;
    if find_slot(pid_value).is_some() {
        return Err(SchedulerError::TaskExists);
    }
    let slot = free_slot().ok_or(SchedulerError::QueueFull)?;
    let deadline = now_micros
        .checked_add(config.relative_deadline_micros())
        .ok_or(SchedulerError::DeadlineOverflow)?;

    clear_task_context_slot(slot);
    TASK_PID[slot].store(pid_value, Ordering::Release);
    cache_pid_slot(pid_value, slot);
    TASK_DEADLINE_MICROS[slot].store(deadline, Ordering::Release);
    TASK_PERIOD_MICROS[slot].store(config.period_micros(), Ordering::Release);
    TASK_POLICY[slot].store(0, Ordering::Release);
    TASK_RUNTIME_MICROS[slot].store(config.period_micros(), Ordering::Release);
    TASK_RELATIVE_DEADLINE_MICROS[slot].store(config.relative_deadline_micros(), Ordering::Release);
    clear_task_wake_slot(slot);
    clear_task_wake_reason_slot(slot);
    clear_task_wait_slot(slot);
    store_task_state(slot, initial_state);
    Ok(task_at(slot, pid_value))
}

// task_state 是 调度器 的辅助函数，负责 task state 相关的状态更新或结果计算。
pub fn task_state(pid: Pid) -> Result<SchedulerTaskState, SchedulerError> {
    let slot = slot_for_pid(pid)?;
    match TASK_STATE[slot].load(Ordering::Acquire) {
        STATE_PREPARED => Ok(SchedulerTaskState::Prepared),
        STATE_RUNNABLE => Ok(SchedulerTaskState::Runnable),
        STATE_RUNNING => Ok(SchedulerTaskState::Running),
        STATE_SLEEPING => Ok(SchedulerTaskState::Sleeping),
        STATE_WAITING => Ok(SchedulerTaskState::Waiting),
        _ => Err(SchedulerError::NotRegistered),
    }
}

// 从当前状态中取出 task，并恢复缓冲区或队列的不变量。
pub fn remove_task(pid: Pid) -> Result<(), SchedulerError> {
    let slot = slot_for_pid(pid)?;
    store_task_state(slot, STATE_EMPTY);
    TASK_PID[slot].store(EMPTY_PID, Ordering::Release);
    clear_pid_slot_hint(pid.value(), slot);
    TASK_DEADLINE_MICROS[slot].store(0, Ordering::Release);
    TASK_PERIOD_MICROS[slot].store(0, Ordering::Release);
    TASK_POLICY[slot].store(0, Ordering::Release);
    TASK_RUNTIME_MICROS[slot].store(0, Ordering::Release);
    TASK_RELATIVE_DEADLINE_MICROS[slot].store(0, Ordering::Release);
    clear_task_wake_slot(slot);
    clear_task_wake_reason_slot(slot);
    clear_task_wait_slot(slot);
    clear_task_context_slot(slot);
    Ok(())
}

// set_deadline 是 调度器 的辅助函数，负责 set deadline 相关的状态更新或结果计算。
pub fn set_deadline(pid: Pid, deadline_micros: usize) -> Result<(), SchedulerError> {
    if deadline_micros == 0 {
        return Err(SchedulerError::InvalidDeadline);
    }
    let slot = slot_for_pid(pid)?;
    TASK_DEADLINE_MICROS[slot].store(deadline_micros, Ordering::Release);
    Ok(())
}

// 访问 configure normal task 寄存器，集中处理 volatile 读写和偏移计算。
pub fn configure_normal_task(pid: Pid, now_micros: usize) -> Result<(), SchedulerError> {
    ensure_task_registered(pid, now_micros)?;
    let slot = slot_for_pid(pid)?;
    let deadline = now_micros
        .checked_add(DEFAULT_TASK_PERIOD_MICROS)
        .ok_or(SchedulerError::DeadlineOverflow)?;
    TASK_RUNTIME_MICROS[slot].store(DEFAULT_TASK_PERIOD_MICROS, Ordering::Release);
    TASK_RELATIVE_DEADLINE_MICROS[slot].store(DEFAULT_TASK_PERIOD_MICROS, Ordering::Release);
    TASK_PERIOD_MICROS[slot].store(DEFAULT_TASK_PERIOD_MICROS, Ordering::Release);
    TASK_DEADLINE_MICROS[slot].store(deadline, Ordering::Release);
    TASK_POLICY[slot].store(0, Ordering::Release);
    Ok(())
}

// 访问 configure deadline task 寄存器，集中处理 volatile 读写和偏移计算。
pub fn configure_deadline_task(
    pid: Pid,
    now_micros: usize,
    runtime_micros: usize,
    relative_deadline_micros: usize,
    period_micros: usize,
) -> Result<(), SchedulerError> {
    if runtime_micros == 0
        || relative_deadline_micros == 0
        || period_micros == 0
        || runtime_micros > relative_deadline_micros
        || relative_deadline_micros > period_micros
    {
        return Err(SchedulerError::InvalidDeadline);
    }
    ensure_task_registered(pid, now_micros)?;
    let slot = slot_for_pid(pid)?;
    let deadline = now_micros
        .checked_add(relative_deadline_micros)
        .ok_or(SchedulerError::DeadlineOverflow)?;
    TASK_RUNTIME_MICROS[slot].store(runtime_micros, Ordering::Release);
    TASK_RELATIVE_DEADLINE_MICROS[slot].store(relative_deadline_micros, Ordering::Release);
    TASK_PERIOD_MICROS[slot].store(period_micros, Ordering::Release);
    TASK_DEADLINE_MICROS[slot].store(deadline, Ordering::Release);
    TASK_POLICY[slot].store(1, Ordering::Release);
    Ok(())
}

// task_scheduling_parameters 是 调度器 的辅助函数，负责 task scheduling parameters 相关的状态更新或结果计算。
pub fn task_scheduling_parameters(pid: Pid) -> Result<TaskSchedulingParameters, SchedulerError> {
    let slot = slot_for_pid(pid)?;
    Ok(TaskSchedulingParameters {
        policy: if TASK_POLICY[slot].load(Ordering::Acquire) == 0 {
            SchedulerPolicy::Normal
        } else {
            SchedulerPolicy::Deadline
        },
        runtime_micros: TASK_RUNTIME_MICROS[slot].load(Ordering::Acquire),
        relative_deadline_micros: TASK_RELATIVE_DEADLINE_MICROS[slot].load(Ordering::Acquire),
        period_micros: TASK_PERIOD_MICROS[slot].load(Ordering::Acquire),
    })
}

// mark_task_running 是 调度器 的辅助函数，负责 mark task running 相关的状态更新或结果计算。
pub fn mark_task_running(pid: Pid, now_micros: usize) -> Result<EdfTask, SchedulerError> {
    let task = ensure_task_registered(pid, now_micros)?;
    let slot = slot_for_pid(pid)?;
    match TASK_STATE[slot].load(Ordering::Acquire) {
        STATE_PREPARED => return Err(SchedulerError::TaskPrepared),
        STATE_SLEEPING => return Err(SchedulerError::TaskSleeping),
        STATE_WAITING => return Err(SchedulerError::TaskWaiting),
        _ => {}
    }
    clear_task_wait_slot(slot);
    store_task_state(slot, STATE_RUNNING);
    Ok(task)
}

// activate_prepared_task 是 调度器 的辅助函数，负责 activate prepared task 相关的状态更新或结果计算。
pub fn activate_prepared_task(pid: Pid) -> Result<EdfTask, SchedulerError> {
    let slot = slot_for_pid(pid)?;
    if TASK_STATE[slot].load(Ordering::Acquire) != STATE_PREPARED {
        return Err(SchedulerError::TaskNotPrepared);
    }
    let _ = task_context_at(slot)?;
    clear_task_wake_slot(slot);
    clear_task_wait_slot(slot);
    store_task_state(slot, STATE_RUNNABLE);
    Ok(task_at(slot, pid.value()))
}

// mark_task_runnable 是 调度器 的辅助函数，负责 mark task runnable 相关的状态更新或结果计算。
pub fn mark_task_runnable(pid: Pid) -> Result<EdfTask, SchedulerError> {
    let slot = slot_for_pid(pid)?;
    if TASK_STATE[slot].load(Ordering::Acquire) == STATE_PREPARED {
        return Err(SchedulerError::TaskPrepared);
    }
    clear_task_wake_slot(slot);
    clear_task_wait_slot(slot);
    store_task_state(slot, STATE_RUNNABLE);
    Ok(task_at(slot, pid.value()))
}

// pick_next_task 是 调度器 的辅助函数，负责 pick next task 相关的状态更新或结果计算。
pub fn pick_next_task() -> Option<EdfTask> {
    let slot = earliest_runnable_slot()?;
    let pid_value = TASK_PID[slot].load(Ordering::Acquire);
    store_task_state(slot, STATE_RUNNING);
    Some(task_at(slot, pid_value))
}

// yield_task 是 调度器 的辅助函数，负责 yield task 相关的状态更新或结果计算。
pub fn yield_task(pid: Pid, now_micros: usize) -> Result<EdfTask, SchedulerError> {
    ensure_task_registered(pid, now_micros)?;
    mark_task_running(pid, now_micros)?;
    yield_running_task(pid, now_micros)
}

// yield_running_task 是 调度器 的辅助函数，负责 yield running task 相关的状态更新或结果计算。
pub fn yield_running_task(pid: Pid, now_micros: usize) -> Result<EdfTask, SchedulerError> {
    let slot = slot_for_pid(pid)?;
    if TASK_STATE[slot].load(Ordering::Acquire) != STATE_RUNNING {
        return Err(SchedulerError::NotRunning);
    }
    let period = TASK_PERIOD_MICROS[slot].load(Ordering::Acquire);
    let current_deadline = TASK_DEADLINE_MICROS[slot].load(Ordering::Acquire);
    let base = if current_deadline > now_micros {
        current_deadline
    } else {
        now_micros
    };
    let next_deadline = base
        .checked_add(period)
        .ok_or(SchedulerError::DeadlineOverflow)?;
    TASK_DEADLINE_MICROS[slot].store(next_deadline, Ordering::Release);
    store_task_state(slot, STATE_RUNNABLE);
    Ok(task_at(slot, pid.value()))
}

// plan_yield_switch 是 调度器 的辅助函数，负责 plan yield switch 相关的状态更新或结果计算。
pub fn plan_yield_switch(pid: Pid, now_micros: usize) -> Result<YieldSwitchPlan, SchedulerError> {
    let task = mark_task_running(pid, now_micros)?;
    let slot = slot_for_pid(pid)?;
    let projected_deadline = projected_yield_deadline(slot, now_micros)?;
    match earliest_runnable_slot_with_projection(slot, projected_deadline) {
        Some(next_slot) if next_slot != slot => {
            let next_pid = TASK_PID[next_slot].load(Ordering::Acquire);
            Ok(YieldSwitchPlan::ContextSwitchRequired {
                current: task,
                next: task_at(next_slot, next_pid),
            })
        }
        _ => Ok(YieldSwitchPlan::Continue(task)),
    }
}

// commit_yield_continue 是 调度器 的辅助函数，负责 commit yield continue 相关的状态更新或结果计算。
pub fn commit_yield_continue(pid: Pid, now_micros: usize) -> Result<(), SchedulerError> {
    yield_running_task(pid, now_micros)?;
    mark_task_running(pid, now_micros).map(|_| ())
}

// commit_yield_context_switch 是 调度器 的辅助函数，负责 commit yield context switch 相关的状态更新或结果计算。
pub fn commit_yield_context_switch(
    current_pid: Pid,
    next_pid: Pid,
    now_micros: usize,
) -> Result<(), SchedulerError> {
    if current_pid.value() == next_pid.value() {
        return Err(SchedulerError::SameTask);
    }
    yield_running_task(current_pid, now_micros)?;
    match mark_task_running(next_pid, now_micros) {
        Ok(_) => Ok(()),
        Err(error) => {
            let _ = mark_task_running(current_pid, now_micros);
            Err(error)
        }
    }
}

// rollback_yield_context_switch 是 调度器 的辅助函数，负责 rollback yield context switch 相关的状态更新或结果计算。
pub fn rollback_yield_context_switch(
    current_pid: Pid,
    next_pid: Pid,
    now_micros: usize,
) -> Result<(), SchedulerError> {
    let _ = mark_task_runnable(next_pid);
    mark_task_running(current_pid, now_micros).map(|_| ())
}

// plan_wake_reschedule_switch 是 调度器 的辅助函数，负责 plan wake reschedule switch 相关的状态更新或结果计算。
pub fn plan_wake_reschedule_switch(
    pid: Pid,
    now_micros: usize,
) -> Result<WakeReschedulePlan, SchedulerError> {
    let current = mark_task_running(pid, now_micros)?;
    match earliest_runnable_slot() {
        Some(next_slot) => {
            let next_pid = TASK_PID[next_slot].load(Ordering::Acquire);
            Ok(WakeReschedulePlan::ContextSwitchRequired {
                current,
                next: task_at(next_slot, next_pid),
            })
        }
        None => Ok(WakeReschedulePlan::Continue(current)),
    }
}

// commit_wake_reschedule_continue 是 调度器 的辅助函数，负责 commit wake reschedule continue 相关的状态更新或结果计算。
pub fn commit_wake_reschedule_continue(pid: Pid, now_micros: usize) -> Result<(), SchedulerError> {
    mark_task_running(pid, now_micros).map(|_| ())
}

// commit_wake_reschedule_context_switch 是 调度器 的辅助函数，负责 commit wake reschedule context switch 相关的状态更新或结果计算。
pub fn commit_wake_reschedule_context_switch(
    current_pid: Pid,
    next_pid: Pid,
    now_micros: usize,
) -> Result<(), SchedulerError> {
    if current_pid.value() == next_pid.value() {
        return Err(SchedulerError::SameTask);
    }
    mark_task_runnable(current_pid)?;
    match mark_task_running(next_pid, now_micros) {
        Ok(_) => Ok(()),
        Err(error) => {
            let _ = mark_task_running(current_pid, now_micros);
            Err(error)
        }
    }
}

// rollback_wake_reschedule_context_switch 是 调度器 的辅助函数，负责 rollback wake reschedule context switch 相关的状态更新或结果计算。
pub fn rollback_wake_reschedule_context_switch(
    current_pid: Pid,
    next_pid: Pid,
    now_micros: usize,
) -> Result<(), SchedulerError> {
    let _ = mark_task_runnable(next_pid);
    mark_task_running(current_pid, now_micros).map(|_| ())
}

// 处理 plan timer preempt switch 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
pub fn plan_timer_preempt_switch(
    pid: Pid,
    now_micros: usize,
) -> Result<TimerPreemptPlan, SchedulerError> {
    let current = mark_task_running(pid, now_micros)?;
    let current_slot = slot_for_pid(pid)?;
    let projected_deadline = projected_yield_deadline(current_slot, now_micros)?;
    match earliest_runnable_slot_with_projection(current_slot, projected_deadline) {
        Some(next_slot) if next_slot != current_slot => {
            let next_pid = TASK_PID[next_slot].load(Ordering::Acquire);
            Ok(TimerPreemptPlan::ContextSwitchRequired {
                current,
                next: task_at(next_slot, next_pid),
            })
        }
        _ => Ok(TimerPreemptPlan::Continue(current)),
    }
}

// 处理 commit timer preempt context switch 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
pub fn commit_timer_preempt_context_switch(
    current_pid: Pid,
    next_pid: Pid,
    now_micros: usize,
) -> Result<(), SchedulerError> {
    if current_pid.value() == next_pid.value() {
        return Err(SchedulerError::SameTask);
    }
    yield_running_task(current_pid, now_micros)?;
    match mark_task_running(next_pid, now_micros) {
        Ok(_) => Ok(()),
        Err(error) => {
            let _ = mark_task_running(current_pid, now_micros);
            Err(error)
        }
    }
}

// 处理 rollback timer preempt context switch 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
pub fn rollback_timer_preempt_context_switch(
    current_pid: Pid,
    next_pid: Pid,
    now_micros: usize,
) -> Result<(), SchedulerError> {
    let _ = mark_task_runnable(next_pid);
    mark_task_running(current_pid, now_micros).map(|_| ())
}

// register_task_context 是 调度器 的辅助函数，负责 register task context 相关的状态更新或结果计算。
pub fn register_task_context(
    pid: Pid,
    context: SchedulerTaskContext,
) -> Result<SchedulerTaskContext, SchedulerError> {
    let slot = slot_for_pid(pid)?;
    TASK_CONTEXT_SAVED_SP_SLOT[slot].store(context.saved_stack_pointer_slot(), Ordering::Release);
    TASK_CONTEXT_KERNEL_SP[slot].store(context.kernel_stack_pointer(), Ordering::Release);
    TASK_CONTEXT_ROOT_FRAME[slot].store(
        context.address_space_root().frame().start(),
        Ordering::Release,
    );
    Ok(context)
}

// update_task_saved_stack 是 调度器 的辅助函数，负责 update task saved stack 相关的状态更新或结果计算。
pub fn update_task_saved_stack(
    pid: Pid,
    kernel_stack_pointer: usize,
) -> Result<SchedulerTaskContext, SchedulerError> {
    if kernel_stack_pointer == 0 {
        return Err(SchedulerError::KernelStackMissing);
    }
    if kernel_stack_pointer % TASK_CONTEXT_STACK_ALIGN != 0 {
        return Err(SchedulerError::KernelStackUnaligned);
    }
    let slot = slot_for_pid(pid)?;
    if TASK_CONTEXT_SAVED_SP_SLOT[slot].load(Ordering::Acquire) == 0 {
        return Err(SchedulerError::TaskContextMissing);
    }
    TASK_CONTEXT_KERNEL_SP[slot].store(kernel_stack_pointer, Ordering::Release);
    task_context(pid)
}

// 计算或更新 update task address space root，保持页对齐、权限位和地址边界一致。
pub fn update_task_address_space_root(
    pid: Pid,
    address_space_root: PageTableRoot,
) -> Result<SchedulerTaskContext, SchedulerError> {
    let slot = slot_for_pid(pid)?;
    if TASK_CONTEXT_SAVED_SP_SLOT[slot].load(Ordering::Acquire) == 0 {
        return Err(SchedulerError::TaskContextMissing);
    }
    if TASK_CONTEXT_KERNEL_SP[slot].load(Ordering::Acquire) == 0 {
        return Err(SchedulerError::KernelStackMissing);
    }
    TASK_CONTEXT_ROOT_FRAME[slot].store(address_space_root.frame().start(), Ordering::Release);
    task_context(pid)
}

// task_context 是 调度器 的辅助函数，负责 task context 相关的状态更新或结果计算。
pub fn task_context(pid: Pid) -> Result<SchedulerTaskContext, SchedulerError> {
    let slot = slot_for_pid(pid)?;
    task_context_at(slot)
}

// plan_context_switch 是 调度器 的辅助函数，负责 plan context switch 相关的状态更新或结果计算。
pub fn plan_context_switch(
    current_pid: Pid,
    next_pid: Pid,
) -> Result<SchedulerContextSwitchPlan, SchedulerError> {
    if current_pid.value() == next_pid.value() {
        return Err(SchedulerError::SameTask);
    }
    let current_context = task_context(current_pid)?;
    let next_context = task_context(next_pid)?;
    if current_context.saved_stack_pointer_slot() == next_context.saved_stack_pointer_slot() {
        return Err(SchedulerError::SameSavedStackPointerSlot);
    }
    if current_context.kernel_stack_pointer() == next_context.kernel_stack_pointer() {
        return Err(SchedulerError::SameKernelStack);
    }
    Ok(SchedulerContextSwitchPlan {
        current_pid,
        next_pid,
        current_context,
        next_context,
    })
}

// snapshot 是 调度器 的辅助函数，负责 snapshot 相关的状态更新或结果计算。
pub fn snapshot() -> EdfSchedulerSnapshot {
    let mut tasks = 0usize;
    let mut runnable = 0usize;
    let mut running = 0usize;
    let mut sleeping = 0usize;
    let mut waiting = 0usize;
    let mut contexts = 0usize;
    let mut slot = 0usize;
    while slot < EDF_TASK_CAPACITY {
        match TASK_STATE[slot].load(Ordering::Acquire) {
            STATE_PREPARED => {
                tasks += 1;
            }
            STATE_RUNNABLE => {
                tasks += 1;
                runnable += 1;
            }
            STATE_RUNNING => {
                tasks += 1;
                running += 1;
            }
            STATE_SLEEPING => {
                tasks += 1;
                sleeping += 1;
            }
            STATE_WAITING => {
                tasks += 1;
                waiting += 1;
            }
            _ => {}
        }
        if TASK_CONTEXT_SAVED_SP_SLOT[slot].load(Ordering::Acquire) != 0 {
            contexts += 1;
        }
        slot += 1;
    }
    EdfSchedulerSnapshot {
        tasks,
        runnable,
        running,
        sleeping,
        waiting,
        contexts,
    }
}

// 校验 pid，提前拒绝越界、空指针或不受支持的组合。
fn validate_pid(pid: Pid) -> Result<usize, SchedulerError> {
    let value = pid.value();
    if value == EMPTY_PID {
        Err(SchedulerError::InvalidPid)
    } else {
        Ok(value)
    }
}

// slot_for_pid 是 调度器 的辅助函数，负责 slot for pid 相关的状态更新或结果计算。
fn slot_for_pid(pid: Pid) -> Result<usize, SchedulerError> {
    let pid_value = validate_pid(pid)?;
    find_slot(pid_value).ok_or(SchedulerError::NotRegistered)
}

// 释放 slot 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn free_slot() -> Option<usize> {
    let mut slot = 0usize;
    while slot < EDF_TASK_CAPACITY {
        if TASK_STATE[slot].load(Ordering::Acquire) == STATE_EMPTY
            && TASK_PID[slot].load(Ordering::Acquire) == EMPTY_PID
        {
            return Some(slot);
        }
        slot += 1;
    }
    None
}

// 把 slot 中的外部标识解析成 调度器 可以操作的内部对象。
fn find_slot(pid_value: usize) -> Option<usize> {
    let hint = TASK_PID_SLOT_HINT[pid_slot_hint_index(pid_value)].load(Ordering::Acquire) as usize;
    if hint != 0 {
        let slot = hint - 1;
        if slot < EDF_TASK_CAPACITY && TASK_PID[slot].load(Ordering::Acquire) == pid_value {
            return Some(slot);
        }
    }

    let mut slot = 0usize;
    while slot < EDF_TASK_CAPACITY {
        if TASK_PID[slot].load(Ordering::Acquire) == pid_value {
            cache_pid_slot(pid_value, slot);
            return Some(slot);
        }
        slot += 1;
    }
    None
}

// pid_slot_hint_index 是 调度器 的辅助函数，负责 pid slot hint index 相关的状态更新或结果计算。
const fn pid_slot_hint_index(pid_value: usize) -> usize {
    pid_value % EDF_TASK_CAPACITY
}

// cache_pid_slot 是 调度器 的辅助函数，负责 cache pid slot 相关的状态更新或结果计算。
fn cache_pid_slot(pid_value: usize, slot: usize) {
    TASK_PID_SLOT_HINT[pid_slot_hint_index(pid_value)].store((slot + 1) as u8, Ordering::Release);
}

// clear_pid_slot_hint 是 调度器 的辅助函数，负责 clear pid slot hint 相关的状态更新或结果计算。
fn clear_pid_slot_hint(pid_value: usize, slot: usize) {
    let _ = TASK_PID_SLOT_HINT[pid_slot_hint_index(pid_value)].compare_exchange(
        (slot + 1) as u8,
        0,
        Ordering::AcqRel,
        Ordering::Acquire,
    );
}

// earliest_runnable_slot 是 调度器 的辅助函数，负责 earliest runnable slot 相关的状态更新或结果计算。
fn earliest_runnable_slot() -> Option<usize> {
    earliest_runnable_slot_with_candidate(None)
}

// earliest_runnable_slot_with_projection 是 调度器 的辅助函数，负责 earliest runnable slot with projection 相关的状态更新或结果计算。
fn earliest_runnable_slot_with_projection(
    projected_slot: usize,
    projected_deadline: usize,
) -> Option<usize> {
    earliest_runnable_slot_with_candidate(Some((projected_slot, projected_deadline)))
}

// earliest_runnable_slot_with_candidate 是 调度器 的辅助函数，负责 earliest runnable slot with candidate 相关的状态更新或结果计算。
fn earliest_runnable_slot_with_candidate(candidate: Option<(usize, usize)>) -> Option<usize> {
    let mut best = candidate.map(|(slot, _)| slot);
    let mut best_deadline = candidate.map_or(usize::MAX, |(_, deadline)| deadline);
    let mut best_pid = candidate.map_or(usize::MAX, |(slot, _)| {
        TASK_PID[slot].load(Ordering::Acquire)
    });
    let mut mask = RUNNABLE_TASK_SLOTS.load(Ordering::Acquire);
    while let Some((slot, _, next_mask)) = take_lowest_slot_bit(mask) {
        if TASK_STATE[slot].load(Ordering::Acquire) == STATE_RUNNABLE {
            let deadline = TASK_DEADLINE_MICROS[slot].load(Ordering::Acquire);
            let pid = TASK_PID[slot].load(Ordering::Acquire);
            if deadline < best_deadline || (deadline == best_deadline && pid < best_pid) {
                best = Some(slot);
                best_deadline = deadline;
                best_pid = pid;
            }
        }
        mask = next_mask;
    }
    best
}

// 从当前状态中取出 lowest slot bit，并恢复缓冲区或队列的不变量。
fn take_lowest_slot_bit(mask: usize) -> Option<(usize, usize, usize)> {
    if mask == 0 {
        return None;
    }
    let bit = mask & mask.wrapping_neg();
    Some((bit.trailing_zeros() as usize, bit, mask & !bit))
}

// projected_yield_deadline 是 调度器 的辅助函数，负责 projected yield deadline 相关的状态更新或结果计算。
fn projected_yield_deadline(slot: usize, now_micros: usize) -> Result<usize, SchedulerError> {
    let period = TASK_PERIOD_MICROS[slot].load(Ordering::Acquire);
    let current_deadline = TASK_DEADLINE_MICROS[slot].load(Ordering::Acquire);
    let base = if current_deadline > now_micros {
        current_deadline
    } else {
        now_micros
    };
    base.checked_add(period)
        .ok_or(SchedulerError::DeadlineOverflow)
}

// slot_bit 是 调度器 的辅助函数，负责 slot bit 相关的状态更新或结果计算。
const fn slot_bit(slot: usize) -> usize {
    1usize << slot
}

// 写入 task state，同时集中处理短写、地址错误或输出失败。
fn store_task_state(slot: usize, state: usize) {
    let bit = slot_bit(slot);
    TASK_STATE[slot].store(state, Ordering::Release);
    if state == STATE_RUNNABLE {
        RUNNABLE_TASK_SLOTS.fetch_or(bit, Ordering::AcqRel);
    } else {
        RUNNABLE_TASK_SLOTS.fetch_and(!bit, Ordering::AcqRel);
    }
}

// peek_next_runnable_task 是 调度器 的辅助函数，负责 peek next runnable task 相关的状态更新或结果计算。
pub fn peek_next_runnable_task() -> Option<EdfTask> {
    let slot = earliest_runnable_slot()?;
    let pid_value = TASK_PID[slot].load(Ordering::Acquire);
    Some(task_at(slot, pid_value))
}

// task_at 是 调度器 的辅助函数，负责 task at 相关的状态更新或结果计算。
fn task_at(slot: usize, pid_value: usize) -> EdfTask {
    EdfTask {
        pid: Pid::new(pid_value),
        deadline_micros: TASK_DEADLINE_MICROS[slot].load(Ordering::Acquire),
        period_micros: TASK_PERIOD_MICROS[slot].load(Ordering::Acquire),
    }
}

// task_context_at 是 调度器 的辅助函数，负责 task context at 相关的状态更新或结果计算。
fn task_context_at(slot: usize) -> Result<SchedulerTaskContext, SchedulerError> {
    let saved_stack_pointer_slot = TASK_CONTEXT_SAVED_SP_SLOT[slot].load(Ordering::Acquire);
    if saved_stack_pointer_slot == 0 {
        return Err(SchedulerError::TaskContextMissing);
    }
    let kernel_stack_pointer = TASK_CONTEXT_KERNEL_SP[slot].load(Ordering::Acquire);
    let root_start = TASK_CONTEXT_ROOT_FRAME[slot].load(Ordering::Acquire);
    let root_frame =
        PhysFrame::new(root_start).map_err(|_| SchedulerError::AddressSpaceRootInvalid)?;
    SchedulerTaskContext::new(
        saved_stack_pointer_slot,
        kernel_stack_pointer,
        PageTableRoot::new(root_frame),
    )
}

// clear_task_context_slot 是 调度器 的辅助函数，负责 clear task context slot 相关的状态更新或结果计算。
fn clear_task_context_slot(slot: usize) {
    TASK_CONTEXT_SAVED_SP_SLOT[slot].store(0, Ordering::Release);
    TASK_CONTEXT_KERNEL_SP[slot].store(0, Ordering::Release);
    TASK_CONTEXT_ROOT_FRAME[slot].store(0, Ordering::Release);
}
