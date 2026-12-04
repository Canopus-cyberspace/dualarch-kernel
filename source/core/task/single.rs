use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU8, AtomicUsize, Ordering};

use crate::core::{
    mm::{
        user_fault_page_start, MappingFlags, UserAddressSpace, UserFaultAccess, UserFaultBacking,
        UserFaultDisposition,
    },
    scheduler,
    time::{clear_process_time_state, current_monotonic_micros},
};

use super::credentials::{clear_process_credentials, inherit_process_credentials};
use super::process::{
    ChildWaitSelector, ExitCode, ExitState, MemoryPolicy, Pid, ResourceLimit, ResourceLimitKind,
    RseqRegistration, DEFAULT_MEMORY_POLICY, DEFAULT_PERSONALITY, DEFAULT_PROCESS_COMM,
    DEFAULT_TIMER_SLACK_NS, RESOURCE_LIMIT_KIND_COUNT, TASK_COMM_LEN,
};
use super::signal::{
    apply_signal_mask, delivery_blocked_mask, signal_bit, signal_effect, signal_exit_code,
    signal_is_valid, validate_mutable_signal, QueuedSignalInfo, SignalAction, SignalActionError,
    SignalDelivery, SignalDeliveryError, SignalEffect, SignalMaskError, SignalStack, SA_RESETHAND,
    SIGCHLD, SIGNAL_ACTION_SLOT_COUNT, SIG_DFL, SIG_IGN, SS_DISABLE,
};

// 引入 memory_runtime 子模块，将memory_runtime 相关逻辑从当前入口拆开。
mod memory_runtime;
// 引入 process_runtime 子模块，将process_runtime 相关逻辑从当前入口拆开。
mod process_runtime;

// 引入 slots 子模块，将slots 相关逻辑从当前入口拆开。
mod slots;

use slots::{GroupStateSlot, PrctlStateSlot, ResourceLimitSlot, SignalStateSlot, UserMemorySlot};

pub use memory_runtime::*;
use memory_runtime::{backing_from_bits, VmaSnapshot};
use process_runtime::single_apply_child_exit_signal_to_pid;
pub use process_runtime::*;

// INIT_PID 是单任务运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const INIT_PID: usize = 1;
// FIRST_CHILD_PID 是单任务运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const FIRST_CHILD_PID: usize = 2;
// CHILD_SLOT_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
const CHILD_SLOT_COUNT: usize = scheduler::EDF_TASK_CAPACITY - 1;
// VMA_SLOT_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
const VMA_SLOT_COUNT: usize = 128;
// SHARED_FILE_DIRTY_SLOT_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
const SHARED_FILE_DIRTY_SLOT_COUNT: usize = 4096;
// INIT_USER_MEMORY_SLOT 是单任务运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const INIT_USER_MEMORY_SLOT: usize = 0;
// USER_MEMORY_SLOT_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
const USER_MEMORY_SLOT_COUNT: usize = scheduler::EDF_TASK_CAPACITY;
// DEFAULT_FILE_CREATION_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const DEFAULT_FILE_CREATION_MASK: usize = 0o022;
// FILE_CREATION_MASK_BITS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const FILE_CREATION_MASK_BITS: usize = 0o777;
// DEFAULT_NICE 是单任务运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const DEFAULT_NICE: i32 = 0;
// DEFAULT_IO_PRIORITY 是单任务运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const DEFAULT_IO_PRIORITY: usize = 0;
// SUPPLEMENTARY_GROUP_SLOT_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
const SUPPLEMENTARY_GROUP_SLOT_COUNT: usize = 16;
// CHILD_EXITED_CODE 是单任务运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CHILD_EXITED_CODE: i32 = 1;
// CHILD_KILLED_CODE 是单任务运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CHILD_KILLED_CODE: i32 = 2;

// _ 是单任务运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const _: () = assert!(scheduler::EDF_TASK_CAPACITY > 1);
// _ 是单任务运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const _: () = assert!(VMA_SLOT_COUNT < u8::MAX as usize);

// SingleProcSnapshot 是 单任务运行时 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SingleProcSnapshot {
    pid: Pid,
    parent_pid: Option<Pid>,
    exited: bool,
}

// 集中实现 SingleProcSnapshot 的方法，确保字段不变量只在类型内部被维护。
impl SingleProcSnapshot {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(pid: Pid, parent_pid: Option<Pid>, exited: bool) -> Self {
        Self {
            pid,
            parent_pid,
            exited,
        }
    }

    // 返回 pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pid(self) -> Pid {
        self.pid
    }

    // 返回 parent pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn parent_pid(self) -> Option<Pid> {
        self.parent_pid
    }

    // 返回 exited 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn exited(self) -> bool {
        self.exited
    }
}

// ProcessControlError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessControlError {
    InvalidGroup,
    InvalidPid,
    PermissionDenied,
}

// SignalFanoutSummary 是 单任务运行时 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignalFanoutSummary {
    matched: usize,
    unsupported: bool,
}

// 集中实现 SignalFanoutSummary 的方法，确保字段不变量只在类型内部被维护。
impl SignalFanoutSummary {
    // 构造 单任务运行时 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            matched: 0,
            unsupported: false,
        }
    }

    // 返回 matched 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn matched(self) -> usize {
        self.matched
    }

    // 返回 unsupported 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn unsupported(self) -> bool {
        self.unsupported
    }

    // record 是 单任务运行时 的辅助函数，负责 record 相关的状态更新或结果计算。
    fn record(&mut self, effect: SignalEffect) {
        self.matched += 1;
        if matches!(effect, SignalEffect::Stop | SignalEffect::Continue) {
            self.unsupported = true;
        }
    }
}

// CURRENT_PID 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CURRENT_PID: AtomicUsize = AtomicUsize::new(INIT_PID);
// NEXT_PID 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static NEXT_PID: AtomicUsize = AtomicUsize::new(FIRST_CHILD_PID);
// EXITED 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static EXITED: AtomicBool = AtomicBool::new(false);
// EXIT_PID 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static EXIT_PID: AtomicUsize = AtomicUsize::new(0);
// EXIT_CODE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static EXIT_CODE: AtomicI32 = AtomicI32::new(0);
// EXIT_SIGNALED 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static EXIT_SIGNALED: AtomicBool = AtomicBool::new(false);
// INIT_PROCESS_GROUP 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static INIT_PROCESS_GROUP: AtomicUsize = AtomicUsize::new(INIT_PID);
// INIT_SESSION 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static INIT_SESSION: AtomicUsize = AtomicUsize::new(INIT_PID);
// INIT_SYSVSEM_GROUP 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static INIT_SYSVSEM_GROUP: AtomicUsize = AtomicUsize::new(INIT_PID);
// INIT_FILE_CREATION_MASK 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static INIT_FILE_CREATION_MASK: AtomicUsize = AtomicUsize::new(DEFAULT_FILE_CREATION_MASK);
// INIT_NICE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static INIT_NICE: AtomicI32 = AtomicI32::new(DEFAULT_NICE);
// INIT_IO_PRIORITY 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static INIT_IO_PRIORITY: AtomicUsize = AtomicUsize::new(DEFAULT_IO_PRIORITY);
// INIT_PERSONALITY 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static INIT_PERSONALITY: AtomicUsize = AtomicUsize::new(DEFAULT_PERSONALITY);
// INIT_MEMORY_POLICY_MODE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static INIT_MEMORY_POLICY_MODE: AtomicUsize = AtomicUsize::new(DEFAULT_MEMORY_POLICY.mode());
// INIT_MEMORY_POLICY_MASK 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static INIT_MEMORY_POLICY_MASK: AtomicUsize = AtomicUsize::new(DEFAULT_MEMORY_POLICY.nodemask());
// INIT_RESOURCE_LIMITS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static INIT_RESOURCE_LIMITS: ResourceLimitSlot = ResourceLimitSlot::defaults();
// CHILD_PID 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_PID: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_PID_SLOT_HINT 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_PID_SLOT_HINT: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_PARENT_PID 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_PARENT_PID: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_THREAD_GROUP 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_THREAD_GROUP: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_PROCESS_GROUP 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_PROCESS_GROUP: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_SESSION 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_SESSION: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_SYSVSEM_GROUP 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_SYSVSEM_GROUP: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_FILE_CREATION_MASK 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_FILE_CREATION_MASK: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_NICE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_NICE: [AtomicI32; CHILD_SLOT_COUNT] = [const { AtomicI32::new(0) }; CHILD_SLOT_COUNT];
// CHILD_IO_PRIORITY 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_IO_PRIORITY: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_PERSONALITY 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_PERSONALITY: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_MEMORY_POLICY_MODE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_MEMORY_POLICY_MODE: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_MEMORY_POLICY_MASK 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_MEMORY_POLICY_MASK: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_RESOURCE_LIMITS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_RESOURCE_LIMITS: [ResourceLimitSlot; CHILD_SLOT_COUNT] =
    [const { ResourceLimitSlot::empty() }; CHILD_SLOT_COUNT];
// CHILD_EXITED 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_EXITED: [AtomicBool; CHILD_SLOT_COUNT] =
    [const { AtomicBool::new(false) }; CHILD_SLOT_COUNT];
// CHILD_EXIT_CODE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_EXIT_CODE: [AtomicI32; CHILD_SLOT_COUNT] =
    [const { AtomicI32::new(0) }; CHILD_SLOT_COUNT];
// CHILD_EXIT_SIGNALED 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_EXIT_SIGNALED: [AtomicBool; CHILD_SLOT_COUNT] =
    [const { AtomicBool::new(false) }; CHILD_SLOT_COUNT];
// CHILD_EXIT_SIGNAL 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_EXIT_SIGNAL: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(SIGCHLD) }; CHILD_SLOT_COUNT];
// CLEAR_CHILD_TID 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CLEAR_CHILD_TID: AtomicUsize = AtomicUsize::new(0);
// ROBUST_LIST_HEAD 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static ROBUST_LIST_HEAD: AtomicUsize = AtomicUsize::new(0);
// ROBUST_LIST_LEN 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static ROBUST_LIST_LEN: AtomicUsize = AtomicUsize::new(0);
// RSEQ_USER_PTR 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static RSEQ_USER_PTR: AtomicUsize = AtomicUsize::new(0);
// RSEQ_LEN 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static RSEQ_LEN: AtomicUsize = AtomicUsize::new(0);
// RSEQ_SIGNATURE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static RSEQ_SIGNATURE: AtomicUsize = AtomicUsize::new(0);
// CHILD_CLEAR_CHILD_TID 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_CLEAR_CHILD_TID: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_ROBUST_LIST_HEAD 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_ROBUST_LIST_HEAD: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_ROBUST_LIST_LEN 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_ROBUST_LIST_LEN: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_RSEQ_USER_PTR 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_RSEQ_USER_PTR: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_RSEQ_LEN 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_RSEQ_LEN: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// CHILD_RSEQ_SIGNATURE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CHILD_RSEQ_SIGNATURE: [AtomicUsize; CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; CHILD_SLOT_COUNT];
// ACTIVE_USER_MEMORY_SLOT 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static ACTIVE_USER_MEMORY_SLOT: AtomicUsize = AtomicUsize::new(INIT_USER_MEMORY_SLOT);
// USER_MEMORY_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static USER_MEMORY_SLOTS: [UserMemorySlot; USER_MEMORY_SLOT_COUNT] =
    [const { UserMemorySlot::empty() }; USER_MEMORY_SLOT_COUNT];
// SIGNAL_STATE_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static SIGNAL_STATE_SLOTS: [SignalStateSlot; USER_MEMORY_SLOT_COUNT] =
    [const { SignalStateSlot::empty() }; USER_MEMORY_SLOT_COUNT];
// GROUP_STATE_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static GROUP_STATE_SLOTS: [GroupStateSlot; USER_MEMORY_SLOT_COUNT] =
    [const { GroupStateSlot::empty() }; USER_MEMORY_SLOT_COUNT];
// PRCTL_STATE_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static PRCTL_STATE_SLOTS: [PrctlStateSlot; USER_MEMORY_SLOT_COUNT] =
    [const { PrctlStateSlot::empty() }; USER_MEMORY_SLOT_COUNT];

// 释放 child slot 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn free_child_slot() -> Option<usize> {
    let mut index = 0usize;
    while index < CHILD_SLOT_COUNT {
        if CHILD_PID[index].load(Ordering::Acquire) == 0 {
            return Some(index);
        }
        index += 1;
    }

    None
}

// active_user_memory_slot 是 单任务运行时 的辅助函数，负责 active user memory slot 相关的状态更新或结果计算。
fn active_user_memory_slot() -> &'static UserMemorySlot {
    let current = CURRENT_PID.load(Ordering::Acquire);
    let index = shared_user_memory_slot_for_pid(current)
        .unwrap_or_else(|| ACTIVE_USER_MEMORY_SLOT.load(Ordering::Acquire));
    &USER_MEMORY_SLOTS[index]
}

// 维护 active signal state slot 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn active_signal_state_slot() -> &'static SignalStateSlot {
    let index = ACTIVE_USER_MEMORY_SLOT.load(Ordering::Acquire);
    &SIGNAL_STATE_SLOTS[index]
}

// active_group_state_slot 是 单任务运行时 的辅助函数，负责 active group state slot 相关的状态更新或结果计算。
fn active_group_state_slot() -> &'static GroupStateSlot {
    let index = ACTIVE_USER_MEMORY_SLOT.load(Ordering::Acquire);
    &GROUP_STATE_SLOTS[index]
}

// active_prctl_state_slot 是 单任务运行时 的辅助函数，负责 active prctl state slot 相关的状态更新或结果计算。
fn active_prctl_state_slot() -> &'static PrctlStateSlot {
    let index = ACTIVE_USER_MEMORY_SLOT.load(Ordering::Acquire);
    &PRCTL_STATE_SLOTS[index]
}

// child_user_memory_slot 是 单任务运行时 的辅助函数，负责 child user memory slot 相关的状态更新或结果计算。
const fn child_user_memory_slot(child_slot: usize) -> usize {
    child_slot + 1
}

// user_memory_slot_for_pid 是 单任务运行时 的辅助函数，负责 user memory slot for pid 相关的状态更新或结果计算。
fn user_memory_slot_for_pid(pid: usize) -> Option<usize> {
    if pid == INIT_PID {
        Some(INIT_USER_MEMORY_SLOT)
    } else {
        child_slot_by_pid(pid).map(child_user_memory_slot)
    }
}

// shared_user_memory_slot_for_pid 是 单任务运行时 的辅助函数，负责 shared user memory slot for pid 相关的状态更新或结果计算。
fn shared_user_memory_slot_for_pid(pid: usize) -> Option<usize> {
    let leader = thread_group_value(pid)?;
    user_memory_slot_for_pid(leader)
}

// 维护 record child signal exit 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn record_child_signal_exit(slot: usize, pid: Pid, signal: usize) {
    let parent_pid = CHILD_PARENT_PID[slot].load(Ordering::Acquire);
    let thread_group = CHILD_THREAD_GROUP[slot].load(Ordering::Acquire);
    clear_process_credentials(pid.value());
    clear_process_time_state(pid.value());
    CHILD_EXIT_CODE[slot].store(signal_exit_code(signal), Ordering::Release);
    CHILD_EXIT_SIGNALED[slot].store(true, Ordering::Release);
    CHILD_EXITED[slot].store(true, Ordering::Release);
    let _ = scheduler::remove_task(pid);
    if parent_pid != 0 && thread_group == pid.value() {
        let parent = Pid::new(parent_pid);
        let _ = single_apply_child_exit_signal_to_pid(parent, slot, child_exit_state(slot));
        let _ = scheduler::wake_child_exit_waiters(parent, pid);
        let _ = scheduler::wake_vfork_exec_waiters(parent, pid);
    }
}

// 处理 group value 请求，协调 单任务运行时 的状态更新和错误回收。
fn process_group_value(pid: usize) -> Option<usize> {
    if pid == INIT_PID {
        Some(INIT_PROCESS_GROUP.load(Ordering::Acquire))
    } else {
        let slot = child_slot_by_pid(pid)?;
        Some(CHILD_PROCESS_GROUP[slot].load(Ordering::Acquire))
    }
}

// thread_group_value 是 单任务运行时 的辅助函数，负责 thread group value 相关的状态更新或结果计算。
fn thread_group_value(pid: usize) -> Option<usize> {
    if pid == INIT_PID {
        Some(INIT_PID)
    } else {
        let slot = child_slot_by_pid(pid)?;
        let group = CHILD_THREAD_GROUP[slot].load(Ordering::Acquire);
        if group == 0 {
            None
        } else {
            Some(group)
        }
    }
}

// sysvsem_group_value 是 单任务运行时 的辅助函数，负责 sysvsem group value 相关的状态更新或结果计算。
fn sysvsem_group_value(pid: usize) -> Option<usize> {
    if pid == INIT_PID {
        Some(INIT_SYSVSEM_GROUP.load(Ordering::Acquire))
    } else {
        let slot = child_slot_by_pid(pid)?;
        let group = CHILD_SYSVSEM_GROUP[slot].load(Ordering::Acquire);
        if group == 0 {
            None
        } else {
            Some(group)
        }
    }
}

// sysvsem_group_has_live_member_except 是 单任务运行时 的辅助函数，负责 sysvsem group has live member except 相关的状态更新或结果计算。
fn sysvsem_group_has_live_member_except(group: usize, skip_pid: usize) -> bool {
    if group == 0 {
        return false;
    }
    if skip_pid != INIT_PID
        && !EXITED.load(Ordering::Acquire)
        && INIT_SYSVSEM_GROUP.load(Ordering::Acquire) == group
    {
        return true;
    }

    let mut slot = 0usize;
    while slot < CHILD_SLOT_COUNT {
        let pid = CHILD_PID[slot].load(Ordering::Acquire);
        if pid != 0
            && pid != skip_pid
            && !CHILD_EXITED[slot].load(Ordering::Acquire)
            && CHILD_SYSVSEM_GROUP[slot].load(Ordering::Acquire) == group
        {
            return true;
        }
        slot += 1;
    }
    false
}

// session_value 是 单任务运行时 的辅助函数，负责 session value 相关的状态更新或结果计算。
fn session_value(pid: usize) -> Option<usize> {
    if pid == INIT_PID {
        Some(INIT_SESSION.load(Ordering::Acquire))
    } else {
        let slot = child_slot_by_pid(pid)?;
        Some(CHILD_SESSION[slot].load(Ordering::Acquire))
    }
}

// 维护 file creation mask value 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn file_creation_mask_value(pid: usize) -> Option<usize> {
    if pid == INIT_PID {
        Some(INIT_FILE_CREATION_MASK.load(Ordering::Acquire))
    } else {
        let slot = child_slot_by_pid(pid)?;
        Some(CHILD_FILE_CREATION_MASK[slot].load(Ordering::Acquire))
    }
}

// priority_value 是 单任务运行时 的辅助函数，负责 priority value 相关的状态更新或结果计算。
fn priority_value(pid: usize) -> Option<i32> {
    if pid == INIT_PID {
        Some(INIT_NICE.load(Ordering::Acquire))
    } else {
        let slot = child_slot_by_pid(pid)?;
        Some(CHILD_NICE[slot].load(Ordering::Acquire))
    }
}

// io_priority_value 是 单任务运行时 的辅助函数，负责 io priority value 相关的状态更新或结果计算。
fn io_priority_value(pid: usize) -> Option<usize> {
    if pid == INIT_PID {
        Some(INIT_IO_PRIORITY.load(Ordering::Acquire))
    } else {
        let slot = child_slot_by_pid(pid)?;
        Some(CHILD_IO_PRIORITY[slot].load(Ordering::Acquire))
    }
}

// personality_value 是 单任务运行时 的辅助函数，负责 personality value 相关的状态更新或结果计算。
fn personality_value(pid: usize) -> Option<usize> {
    if pid == INIT_PID {
        Some(INIT_PERSONALITY.load(Ordering::Acquire))
    } else {
        let slot = child_slot_by_pid(pid)?;
        Some(CHILD_PERSONALITY[slot].load(Ordering::Acquire))
    }
}

// memory_policy_value 是 单任务运行时 的辅助函数，负责 memory policy value 相关的状态更新或结果计算。
fn memory_policy_value(pid: usize) -> Option<MemoryPolicy> {
    if pid == INIT_PID {
        Some(MemoryPolicy::new(
            INIT_MEMORY_POLICY_MODE.load(Ordering::Acquire),
            INIT_MEMORY_POLICY_MASK.load(Ordering::Acquire),
        ))
    } else {
        let slot = child_slot_by_pid(pid)?;
        Some(MemoryPolicy::new(
            CHILD_MEMORY_POLICY_MODE[slot].load(Ordering::Acquire),
            CHILD_MEMORY_POLICY_MASK[slot].load(Ordering::Acquire),
        ))
    }
}

// 写入 priority value，同时集中处理短写、地址错误或输出失败。
fn store_priority_value(pid: usize, nice: i32) -> bool {
    if pid == INIT_PID {
        INIT_NICE.store(nice, Ordering::Release);
        true
    } else if let Some(slot) = child_slot_by_pid(pid) {
        CHILD_NICE[slot].store(nice, Ordering::Release);
        true
    } else {
        false
    }
}

// 写入 io priority value，同时集中处理短写、地址错误或输出失败。
fn store_io_priority_value(pid: usize, priority: usize) -> bool {
    if pid == INIT_PID {
        INIT_IO_PRIORITY.store(priority, Ordering::Release);
        true
    } else if let Some(slot) = child_slot_by_pid(pid) {
        CHILD_IO_PRIORITY[slot].store(priority, Ordering::Release);
        true
    } else {
        false
    }
}

// 写入 personality value，同时集中处理短写、地址错误或输出失败。
fn store_personality_value(pid: usize, value: usize) -> bool {
    if pid == INIT_PID {
        INIT_PERSONALITY.store(value, Ordering::Release);
        true
    } else if let Some(slot) = child_slot_by_pid(pid) {
        CHILD_PERSONALITY[slot].store(value, Ordering::Release);
        true
    } else {
        false
    }
}

// 写入 memory policy value，同时集中处理短写、地址错误或输出失败。
fn store_memory_policy_value(pid: usize, policy: MemoryPolicy) -> bool {
    if pid == INIT_PID {
        INIT_MEMORY_POLICY_MODE.store(policy.mode(), Ordering::Release);
        INIT_MEMORY_POLICY_MASK.store(policy.nodemask(), Ordering::Release);
        true
    } else if let Some(slot) = child_slot_by_pid(pid) {
        CHILD_MEMORY_POLICY_MODE[slot].store(policy.mode(), Ordering::Release);
        CHILD_MEMORY_POLICY_MASK[slot].store(policy.nodemask(), Ordering::Release);
        true
    } else {
        false
    }
}

// active_resource_limit_slot 是 单任务运行时 的辅助函数，负责 active resource limit slot 相关的状态更新或结果计算。
fn active_resource_limit_slot() -> &'static ResourceLimitSlot {
    let pid = CURRENT_PID.load(Ordering::Acquire);
    if pid == INIT_PID {
        &INIT_RESOURCE_LIMITS
    } else if let Some(slot) = child_slot_by_pid(pid) {
        &CHILD_RESOURCE_LIMITS[slot]
    } else {
        &INIT_RESOURCE_LIMITS
    }
}

// 写入 process group value，同时集中处理短写、地址错误或输出失败。
fn store_process_group_value(pid: usize, group: usize) -> bool {
    if pid == INIT_PID {
        INIT_PROCESS_GROUP.store(group, Ordering::Release);
        true
    } else if let Some(slot) = child_slot_by_pid(pid) {
        CHILD_PROCESS_GROUP[slot].store(group, Ordering::Release);
        true
    } else {
        false
    }
}

// 写入 session value，同时集中处理短写、地址错误或输出失败。
fn store_session_value(pid: usize, session: usize) -> bool {
    if pid == INIT_PID {
        INIT_SESSION.store(session, Ordering::Release);
        true
    } else if let Some(slot) = child_slot_by_pid(pid) {
        CHILD_SESSION[slot].store(session, Ordering::Release);
        true
    } else {
        false
    }
}

// 处理 group exists in session 请求，协调 单任务运行时 的状态更新和错误回收。
fn process_group_exists_in_session(group: usize, session: usize) -> bool {
    if group == 0 || session == 0 {
        return false;
    }
    if INIT_PROCESS_GROUP.load(Ordering::Acquire) == group
        && INIT_SESSION.load(Ordering::Acquire) == session
    {
        return true;
    }

    let mut index = 0usize;
    while index < CHILD_SLOT_COUNT {
        let child_pid = CHILD_PID[index].load(Ordering::Acquire);
        let child_exited = CHILD_EXITED[index].load(Ordering::Acquire);
        let child_group = CHILD_PROCESS_GROUP[index].load(Ordering::Acquire);
        let child_session = CHILD_SESSION[index].load(Ordering::Acquire);
        if child_pid != 0 && !child_exited && child_group == group && child_session == session {
            return true;
        }
        index += 1;
    }

    false
}

// 判断 is current or child process 是否成立，让调用方在产生副作用前先做条件分支。
fn is_current_or_child_process(current_pid: usize, target_pid: usize) -> bool {
    if target_pid == current_pid {
        return true;
    }

    let Some(slot) = child_slot_by_pid(target_pid) else {
        return false;
    };
    if CHILD_EXITED[slot].load(Ordering::Acquire) {
        return false;
    }

    CHILD_PARENT_PID[slot].load(Ordering::Acquire) == current_pid
}

// child_slot_by_pid 是 单任务运行时 的辅助函数，负责 child slot by pid 相关的状态更新或结果计算。
fn child_slot_by_pid(pid: usize) -> Option<usize> {
    if pid == 0 {
        return None;
    }
    if let Some(slot) = hinted_child_slot(pid) {
        return Some(slot);
    }

    let mut index = 0usize;
    while index < CHILD_SLOT_COUNT {
        if CHILD_PID[index].load(Ordering::Acquire) == pid {
            cache_child_pid_slot(pid, index);
            return Some(index);
        }
        index += 1;
    }

    None
}

// hinted_child_slot 是 单任务运行时 的辅助函数，负责 hinted child slot 相关的状态更新或结果计算。
fn hinted_child_slot(pid: usize) -> Option<usize> {
    let hint = CHILD_PID_SLOT_HINT[child_pid_hint_index(pid)].load(Ordering::Acquire);
    if hint == 0 {
        return None;
    }
    let slot = hint - 1;
    if slot < CHILD_SLOT_COUNT && CHILD_PID[slot].load(Ordering::Acquire) == pid {
        Some(slot)
    } else {
        None
    }
}

// cache_child_pid_slot 是 单任务运行时 的辅助函数，负责 cache child pid slot 相关的状态更新或结果计算。
fn cache_child_pid_slot(pid: usize, slot: usize) {
    if pid != 0 && slot < CHILD_SLOT_COUNT {
        CHILD_PID_SLOT_HINT[child_pid_hint_index(pid)].store(slot + 1, Ordering::Release);
    }
}

// clear_child_pid_slot_hint 是 单任务运行时 的辅助函数，负责 clear child pid slot hint 相关的状态更新或结果计算。
fn clear_child_pid_slot_hint(pid: usize, slot: usize) {
    if pid == 0 || slot >= CHILD_SLOT_COUNT {
        return;
    }
    let index = child_pid_hint_index(pid);
    if CHILD_PID_SLOT_HINT[index].load(Ordering::Acquire) == slot + 1 {
        CHILD_PID_SLOT_HINT[index].store(0, Ordering::Release);
    }
}

// child_pid_hint_index 是 单任务运行时 的辅助函数，负责 child pid hint index 相关的状态更新或结果计算。
fn child_pid_hint_index(pid: usize) -> usize {
    pid.wrapping_mul(2_654_435_761usize) % CHILD_SLOT_COUNT
}

// active_child_slot 是 单任务运行时 的辅助函数，负责 active child slot 相关的状态更新或结果计算。
fn active_child_slot() -> Option<usize> {
    let pid = CURRENT_PID.load(Ordering::Acquire);
    if pid == INIT_PID {
        None
    } else {
        child_slot_by_pid(pid)
    }
}

// child_slot_for_parent 是 单任务运行时 的辅助函数，负责 child slot for parent 相关的状态更新或结果计算。
fn child_slot_for_parent(parent_pid: usize, selector: ChildWaitSelector) -> Option<usize> {
    let mut index = 0usize;
    while index < CHILD_SLOT_COUNT {
        let child_pid = CHILD_PID[index].load(Ordering::Acquire);
        let parent_matches = CHILD_PARENT_PID[index].load(Ordering::Acquire) == parent_pid;
        if child_pid != 0 && parent_matches && child_matches_wait_selector(index, selector) {
            return Some(index);
        }
        index += 1;
    }

    None
}

// exited_child_slot 是 单任务运行时 的辅助函数，负责 exited child slot 相关的状态更新或结果计算。
fn exited_child_slot(parent_pid: usize, selector: ChildWaitSelector) -> Option<usize> {
    let mut index = 0usize;
    while index < CHILD_SLOT_COUNT {
        let child_pid = CHILD_PID[index].load(Ordering::Acquire);
        let parent_matches = CHILD_PARENT_PID[index].load(Ordering::Acquire) == parent_pid;
        if child_pid != 0
            && parent_matches
            && child_matches_wait_selector(index, selector)
            && CHILD_EXITED[index].load(Ordering::Acquire)
        {
            return Some(index);
        }
        index += 1;
    }

    None
}

// child_matches_wait_selector 是 单任务运行时 的辅助函数，负责 child matches wait selector 相关的状态更新或结果计算。
fn child_matches_wait_selector(slot: usize, selector: ChildWaitSelector) -> bool {
    match selector {
        ChildWaitSelector::Any => true,
        ChildWaitSelector::Pid(pid) => CHILD_PID[slot].load(Ordering::Acquire) == pid.value(),
        ChildWaitSelector::ProcessGroup(group) => {
            CHILD_PROCESS_GROUP[slot].load(Ordering::Acquire) == group.value()
        }
    }
}

// child_exit_state 是 单任务运行时 的辅助函数，负责 child exit state 相关的状态更新或结果计算。
fn child_exit_state(slot: usize) -> ExitState {
    ExitState::new(
        Pid::new(CHILD_PID[slot].load(Ordering::Acquire)),
        ExitCode::from_stored(
            CHILD_EXIT_CODE[slot].load(Ordering::Acquire),
            CHILD_EXIT_SIGNALED[slot].load(Ordering::Acquire),
        ),
    )
}

// 维护 child exit signal info 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn child_exit_signal_info(slot: usize, exit: ExitState) -> Option<QueuedSignalInfo> {
    let signal = CHILD_EXIT_SIGNAL[slot].load(Ordering::Acquire);
    if signal == 0 {
        return None;
    }
    let code = if exit.code().signaled() {
        CHILD_KILLED_CODE
    } else {
        CHILD_EXITED_CODE
    };
    let status = if exit.code().signaled() {
        exit.code().signal_number() as i32
    } else {
        exit.code().value() & 0xff
    };
    Some(QueuedSignalInfo::child(
        signal,
        code,
        exit.pid().value(),
        0,
        status,
    ))
}
