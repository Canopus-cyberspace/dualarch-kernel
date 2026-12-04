use crate::core::loader::LoadedUserImage;
use crate::core::{scheduler, time::current_monotonic_micros};

use super::signal::{
    signal_exit_code, signal_is_valid, SignalAction, SignalActionError, SignalEffect,
    SignalMaskError, SignalStack, SignalState,
};
use super::user_entry::PendingUserEntry;

// Pid 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pid {
    value: usize,
}

// 集中实现 Pid 的方法，确保字段不变量只在类型内部被维护。
impl Pid {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(value: usize) -> Self {
        Self { value }
    }

    // 返回 value 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn value(self) -> usize {
        self.value
    }
}

// ChildWaitSelector 列出任务模型的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildWaitSelector {
    Any,
    Pid(Pid),
    ProcessGroup(Pid),
}

// 集中实现 ChildWaitSelector 的方法，确保字段不变量只在类型内部被维护。
impl ChildWaitSelector {
    // any 是 任务模型 的辅助函数，负责 any 相关的状态更新或结果计算。
    pub const fn any() -> Self {
        Self::Any
    }

    // pid 是 任务模型 的辅助函数，负责 pid 相关的状态更新或结果计算。
    pub const fn pid(pid: Pid) -> Self {
        Self::Pid(pid)
    }

    // 处理 group 请求，协调 任务模型 的状态更新和错误回收。
    pub const fn process_group(group: Pid) -> Self {
        Self::ProcessGroup(group)
    }

    // 返回 wake target pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn wake_target_pid(self) -> usize {
        match self {
            Self::Pid(pid) => pid.value(),
            Self::Any | Self::ProcessGroup(_) => 0,
        }
    }
}

// ExitCode 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExitCode {
    value: i32,
    signaled: bool,
}

// 集中实现 ExitCode 的方法，确保字段不变量只在类型内部被维护。
impl ExitCode {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(value: i32) -> Self {
        Self {
            value,
            signaled: false,
        }
    }

    // 构造 from signal 对应值，并在入口处建立字段之间的不变量。
    pub const fn from_signal(signal: usize) -> Self {
        Self {
            value: signal_exit_code(signal),
            signaled: true,
        }
    }

    // 构造 from stored 对应值，并在入口处建立字段之间的不变量。
    pub const fn from_stored(value: i32, signaled: bool) -> Self {
        Self { value, signaled }
    }

    // 返回 value 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn value(self) -> i32 {
        self.value
    }

    // 返回 signaled 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn signaled(self) -> bool {
        self.signaled
    }

    // 返回 wait status 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn wait_status(self) -> i32 {
        if self.signaled {
            self.signal_number() as i32
        } else {
            (self.value & 0xff) << 8
        }
    }

    // 返回 signal number 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn signal_number(self) -> usize {
        if self.value > 128 {
            (self.value - 128) as usize
        } else {
            0
        }
    }
}

// ExitState 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExitState {
    pid: Pid,
    code: ExitCode,
}

// 集中实现 ExitState 的方法，确保字段不变量只在类型内部被维护。
impl ExitState {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(pid: Pid, code: ExitCode) -> Self {
        Self { pid, code }
    }

    // 返回 pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pid(self) -> Pid {
        self.pid
    }

    // 返回 code 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn code(self) -> ExitCode {
        self.code
    }
}

// ProcessState 表示 任务模型 的状态机阶段，避免用裸整数传递流程状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessState {
    Runnable,
    Exited(ExitState),
}

// ResourceLimitKind 列出任务模型的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceLimitKind {
    CpuTime,
    FileSize,
    DataSize,
    Stack,
    CoreFile,
    ResidentSet,
    ProcessCount,
    OpenFiles,
    MemoryLock,
    AddressSpace,
    Locks,
    PendingSignals,
    MessageQueueBytes,
    Nice,
    RealtimePriority,
    RealtimeTimeout,
}

// 集中实现 ResourceLimitKind 的方法，确保字段不变量只在类型内部被维护。
impl ResourceLimitKind {
    // 返回 index 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn index(self) -> usize {
        match self {
            Self::CpuTime => 0,
            Self::FileSize => 1,
            Self::DataSize => 2,
            Self::Stack => 3,
            Self::CoreFile => 4,
            Self::ResidentSet => 5,
            Self::ProcessCount => 6,
            Self::OpenFiles => 7,
            Self::MemoryLock => 8,
            Self::AddressSpace => 9,
            Self::Locks => 10,
            Self::PendingSignals => 11,
            Self::MessageQueueBytes => 12,
            Self::Nice => 13,
            Self::RealtimePriority => 14,
            Self::RealtimeTimeout => 15,
        }
    }
}

// RESOURCE_LIMIT_KIND_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
pub const RESOURCE_LIMIT_KIND_COUNT: usize = 16;

// MemoryPolicy 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryPolicy {
    mode: usize,
    nodemask: usize,
}

// 集中实现 MemoryPolicy 的方法，确保字段不变量只在类型内部被维护。
impl MemoryPolicy {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(mode: usize, nodemask: usize) -> Self {
        Self { mode, nodemask }
    }

    // 返回 mode 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn mode(self) -> usize {
        self.mode
    }

    // 返回 nodemask 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn nodemask(self) -> usize {
        self.nodemask
    }
}

// DEFAULT_MEMORY_POLICY 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const DEFAULT_MEMORY_POLICY: MemoryPolicy = MemoryPolicy::new(0, 0);

// ResourceLimit 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceLimit {
    current: u64,
    maximum: u64,
}

// 集中实现 ResourceLimit 的方法，确保字段不变量只在类型内部被维护。
impl ResourceLimit {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(current: u64, maximum: u64) -> Self {
        Self { current, maximum }
    }

    // 返回 current 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn current(self) -> u64 {
        self.current
    }

    // 返回 maximum 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn maximum(self) -> u64 {
        self.maximum
    }
}

// RESOURCE_LIMIT_INFINITY 固定长度或数量边界，相关检查统一引用这个约束。
const RESOURCE_LIMIT_INFINITY: u64 = u64::MAX;
// DEFAULT_STACK_LIMIT_BYTES 固定长度或数量边界，相关检查统一引用这个约束。
const DEFAULT_STACK_LIMIT_BYTES: u64 = 8 * 1024 * 1024;
// DEFAULT_DATA_LIMIT_BYTES 固定长度或数量边界，相关检查统一引用这个约束。
const DEFAULT_DATA_LIMIT_BYTES: u64 = 64 * 1024 * 1024;
// DEFAULT_ADDRESS_SPACE_LIMIT_BYTES 固定长度或数量边界，相关检查统一引用这个约束。
const DEFAULT_ADDRESS_SPACE_LIMIT_BYTES: u64 = 1 << 37;
// DEFAULT_NOFILE_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const DEFAULT_NOFILE_LIMIT: u64 = 512;
// DEFAULT_PROCESS_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const DEFAULT_PROCESS_LIMIT: u64 = 1024;
// DEFAULT_MEMLOCK_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const DEFAULT_MEMLOCK_LIMIT: u64 = 64 * 1024;
// DEFAULT_PENDING_SIGNAL_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const DEFAULT_PENDING_SIGNAL_LIMIT: u64 = 1024;
// DEFAULT_MESSAGE_QUEUE_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const DEFAULT_MESSAGE_QUEUE_LIMIT: u64 = 819_200;
// DEFAULT_NICE_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const DEFAULT_NICE_LIMIT: u64 = 0;
// DEFAULT_RTPRIO_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const DEFAULT_RTPRIO_LIMIT: u64 = 0;

// DEFAULT_RESOURCE_LIMITS 固定长度或数量边界，相关检查统一引用这个约束。
pub const DEFAULT_RESOURCE_LIMITS: [ResourceLimit; RESOURCE_LIMIT_KIND_COUNT] = [
    process_resource_limit(ResourceLimitKind::CpuTime),
    process_resource_limit(ResourceLimitKind::FileSize),
    process_resource_limit(ResourceLimitKind::DataSize),
    process_resource_limit(ResourceLimitKind::Stack),
    process_resource_limit(ResourceLimitKind::CoreFile),
    process_resource_limit(ResourceLimitKind::ResidentSet),
    process_resource_limit(ResourceLimitKind::ProcessCount),
    process_resource_limit(ResourceLimitKind::OpenFiles),
    process_resource_limit(ResourceLimitKind::MemoryLock),
    process_resource_limit(ResourceLimitKind::AddressSpace),
    process_resource_limit(ResourceLimitKind::Locks),
    process_resource_limit(ResourceLimitKind::PendingSignals),
    process_resource_limit(ResourceLimitKind::MessageQueueBytes),
    process_resource_limit(ResourceLimitKind::Nice),
    process_resource_limit(ResourceLimitKind::RealtimePriority),
    process_resource_limit(ResourceLimitKind::RealtimeTimeout),
];

// 处理 resource limit 请求，协调 任务模型 的状态更新和错误回收。
pub const fn process_resource_limit(kind: ResourceLimitKind) -> ResourceLimit {
    match kind {
        ResourceLimitKind::CpuTime => {
            ResourceLimit::new(RESOURCE_LIMIT_INFINITY, RESOURCE_LIMIT_INFINITY)
        }
        ResourceLimitKind::FileSize => {
            ResourceLimit::new(RESOURCE_LIMIT_INFINITY, RESOURCE_LIMIT_INFINITY)
        }
        ResourceLimitKind::DataSize => {
            ResourceLimit::new(DEFAULT_DATA_LIMIT_BYTES, DEFAULT_DATA_LIMIT_BYTES)
        }
        ResourceLimitKind::Stack => {
            ResourceLimit::new(DEFAULT_STACK_LIMIT_BYTES, DEFAULT_STACK_LIMIT_BYTES)
        }
        ResourceLimitKind::CoreFile => ResourceLimit::new(0, RESOURCE_LIMIT_INFINITY),
        ResourceLimitKind::ResidentSet => {
            ResourceLimit::new(RESOURCE_LIMIT_INFINITY, RESOURCE_LIMIT_INFINITY)
        }
        ResourceLimitKind::ProcessCount => {
            ResourceLimit::new(DEFAULT_PROCESS_LIMIT, DEFAULT_PROCESS_LIMIT)
        }
        ResourceLimitKind::OpenFiles => {
            ResourceLimit::new(DEFAULT_NOFILE_LIMIT, DEFAULT_NOFILE_LIMIT)
        }
        ResourceLimitKind::MemoryLock => {
            ResourceLimit::new(DEFAULT_MEMLOCK_LIMIT, DEFAULT_MEMLOCK_LIMIT)
        }
        ResourceLimitKind::AddressSpace => ResourceLimit::new(
            DEFAULT_ADDRESS_SPACE_LIMIT_BYTES,
            DEFAULT_ADDRESS_SPACE_LIMIT_BYTES,
        ),
        ResourceLimitKind::Locks => {
            ResourceLimit::new(RESOURCE_LIMIT_INFINITY, RESOURCE_LIMIT_INFINITY)
        }
        ResourceLimitKind::PendingSignals => {
            ResourceLimit::new(DEFAULT_PENDING_SIGNAL_LIMIT, DEFAULT_PENDING_SIGNAL_LIMIT)
        }
        ResourceLimitKind::MessageQueueBytes => {
            ResourceLimit::new(DEFAULT_MESSAGE_QUEUE_LIMIT, DEFAULT_MESSAGE_QUEUE_LIMIT)
        }
        ResourceLimitKind::Nice => ResourceLimit::new(DEFAULT_NICE_LIMIT, DEFAULT_NICE_LIMIT),
        ResourceLimitKind::RealtimePriority => {
            ResourceLimit::new(DEFAULT_RTPRIO_LIMIT, DEFAULT_RTPRIO_LIMIT)
        }
        ResourceLimitKind::RealtimeTimeout => {
            ResourceLimit::new(RESOURCE_LIMIT_INFINITY, RESOURCE_LIMIT_INFINITY)
        }
    }
}

// CLONE_SIGNAL_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const CLONE_SIGNAL_MASK: usize = 0xff;
// CLONE_VM 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CLONE_VM: usize = 0x0000_0100;
// CLONE_FS 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CLONE_FS: usize = 0x0000_0200;
// CLONE_FILES 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CLONE_FILES: usize = 0x0000_0400;
// CLONE_SIGHAND 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CLONE_SIGHAND: usize = 0x0000_0800;
// CLONE_VFORK 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CLONE_VFORK: usize = 0x0000_4000;
// CLONE_THREAD 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CLONE_THREAD: usize = 0x0001_0000;
// CLONE_SYSVSEM 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CLONE_SYSVSEM: usize = 0x0004_0000;
// CLONE_SETTLS 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CLONE_SETTLS: usize = 0x0008_0000;
// CLONE_PARENT_SETTID 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CLONE_PARENT_SETTID: usize = 0x0010_0000;
// CLONE_CHILD_CLEARTID 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CLONE_CHILD_CLEARTID: usize = 0x0020_0000;
// CLONE_DETACHED 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CLONE_DETACHED: usize = 0x0040_0000;
// CLONE_CHILD_SETTID 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CLONE_CHILD_SETTID: usize = 0x0100_0000;
// SUPPORTED_FORK_CLONE_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const SUPPORTED_FORK_CLONE_FLAGS: usize = CLONE_SIGNAL_MASK
    | CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_VFORK
    | CLONE_THREAD
    | CLONE_SYSVSEM
    | CLONE_SETTLS
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID
    | CLONE_DETACHED
    | CLONE_CHILD_SETTID;
// TASK_COMM_LEN 固定长度或数量边界，相关检查统一引用这个约束。
pub const TASK_COMM_LEN: usize = 16;
// DEFAULT_PROCESS_COMM 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const DEFAULT_PROCESS_COMM: [u8; TASK_COMM_LEN] = [
    b's', b'o', b'u', b'r', b'c', b'e', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
// DEFAULT_TIMER_SLACK_NS 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const DEFAULT_TIMER_SLACK_NS: usize = 50_000;
// DEFAULT_PERSONALITY 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const DEFAULT_PERSONALITY: usize = 0;

// ForkRequestError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForkRequestError {
    InvalidSignal,
    MissingChildTid,
    MissingParentTid,
    UnsupportedFlags,
}

// ForkRequest 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForkRequest {
    child_stack: usize,
    parent_tid: usize,
    child_tid: usize,
    pidfd: usize,
    tls: usize,
    exit_signal: usize,
    set_parent_tid: bool,
    set_child_tid: bool,
    clear_child_tid: bool,
    set_tls: bool,
    share_files: bool,
    share_sysvsem: bool,
    share_vm: bool,
    vfork: bool,
}

// 集中实现 ForkRequest 的方法，确保字段不变量只在类型内部被维护。
impl ForkRequest {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        child_stack: usize,
        parent_tid: usize,
        child_tid: usize,
        pidfd: usize,
        tls: usize,
        exit_signal: usize,
        set_parent_tid: bool,
        set_child_tid: bool,
        clear_child_tid: bool,
        set_tls: bool,
        share_files: bool,
        share_sysvsem: bool,
        share_vm: bool,
        vfork: bool,
    ) -> Self {
        Self {
            child_stack,
            parent_tid,
            child_tid,
            pidfd,
            tls,
            exit_signal,
            set_parent_tid,
            set_child_tid,
            clear_child_tid,
            set_tls,
            share_files,
            share_sysvsem,
            share_vm,
            vfork,
        }
    }

    // 构造 from linux clone 对应值，并在入口处建立字段之间的不变量。
    pub fn from_linux_clone(
        flags: usize,
        child_stack: usize,
        parent_tid: usize,
        tls: usize,
        child_tid: usize,
    ) -> Result<Self, ForkRequestError> {
        let signal = flags & CLONE_SIGNAL_MASK;
        let clone_vm = flags & CLONE_VM != 0;
        let clone_files = flags & CLONE_FILES != 0;
        let clone_sighand = flags & CLONE_SIGHAND != 0;
        let clone_sysvsem = flags & CLONE_SYSVSEM != 0;
        let clone_vfork = flags & CLONE_VFORK != 0;
        let clone_thread = flags & CLONE_THREAD != 0;
        if flags & !SUPPORTED_FORK_CLONE_FLAGS != 0 {
            return Err(ForkRequestError::UnsupportedFlags);
        }
        if signal != 0 && !signal_is_valid(signal) {
            return Err(ForkRequestError::InvalidSignal);
        }
        if clone_thread {
            if signal != 0 || !clone_vm || !clone_sighand || clone_vfork {
                return Err(ForkRequestError::UnsupportedFlags);
            }
        } else if clone_vm != clone_vfork || clone_sighand {
            return Err(ForkRequestError::UnsupportedFlags);
        }

        let set_parent_tid = flags & CLONE_PARENT_SETTID != 0;
        let set_child_tid = flags & CLONE_CHILD_SETTID != 0;
        let clear_child_tid = flags & CLONE_CHILD_CLEARTID != 0;
        let set_tls = flags & CLONE_SETTLS != 0;
        if set_parent_tid && parent_tid == 0 {
            return Err(ForkRequestError::MissingParentTid);
        }
        if (set_child_tid || clear_child_tid) && child_tid == 0 {
            return Err(ForkRequestError::MissingChildTid);
        }

        Ok(Self::new(
            child_stack,
            parent_tid,
            child_tid,
            0,
            tls,
            signal,
            set_parent_tid,
            set_child_tid,
            clear_child_tid,
            set_tls,
            clone_files,
            clone_sysvsem,
            clone_vm,
            clone_vfork,
        ))
    }

    // 返回 child stack 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn child_stack(self) -> usize {
        self.child_stack
    }

    // 返回 child tid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn child_tid(self) -> usize {
        self.child_tid
    }

    // 返回 pidfd 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pidfd(self) -> usize {
        self.pidfd
    }

    // 构造 with pidfd 对应值，并在入口处建立字段之间的不变量。
    pub const fn with_pidfd(mut self, pidfd: usize) -> Self {
        self.pidfd = pidfd;
        self
    }

    // 返回 parent tid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn parent_tid(self) -> usize {
        self.parent_tid
    }

    // 返回 tls 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn tls(self) -> usize {
        self.tls
    }

    // 返回 exit signal 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn exit_signal(self) -> usize {
        self.exit_signal
    }

    // 返回 set parent tid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn set_parent_tid(self) -> bool {
        self.set_parent_tid
    }

    // 返回 set child tid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn set_child_tid(self) -> bool {
        self.set_child_tid
    }

    // 返回 clear child tid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn clear_child_tid(self) -> bool {
        self.clear_child_tid
    }

    // 返回 set tls 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn set_tls(self) -> bool {
        self.set_tls
    }

    // 返回 share files 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn share_files(self) -> bool {
        self.share_files
    }

    // 返回 share sysvsem 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn share_sysvsem(self) -> bool {
        self.share_sysvsem
    }

    // 返回 share vm 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn share_vm(self) -> bool {
        self.share_vm
    }

    // 返回 vfork 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn vfork(self) -> bool {
        self.vfork
    }
}

// RseqRegistration 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RseqRegistration {
    user_ptr: usize,
    len: usize,
    signature: u32,
}

// 集中实现 RseqRegistration 的方法，确保字段不变量只在类型内部被维护。
impl RseqRegistration {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(user_ptr: usize, len: usize, signature: u32) -> Self {
        Self {
            user_ptr,
            len,
            signature,
        }
    }

    // 返回 user ptr 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn user_ptr(self) -> usize {
        self.user_ptr
    }

    // 返回 len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn len(self) -> usize {
        self.len
    }

    // 返回 signature 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn signature(self) -> u32 {
        self.signature
    }
}

// Process 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Process {
    pid: Pid,
    parent_pid: Option<Pid>,
    state: ProcessState,
    pending_entry: Option<PendingUserEntry>,
    clear_child_tid: usize,
    robust_list_head: usize,
    robust_list_len: usize,
    rseq: Option<RseqRegistration>,
    heap_base: usize,
    program_break: usize,
    signal_state: SignalState,
    comm: [u8; TASK_COMM_LEN],
    parent_death_signal: usize,
    dumpable: usize,
    no_new_privs: bool,
    timer_slack_ns: usize,
    personality: usize,
    memory_policy: MemoryPolicy,
    resource_limits: [ResourceLimit; RESOURCE_LIMIT_KIND_COUNT],
}

// 集中实现 Process 的方法，确保字段不变量只在类型内部被维护。
impl Process {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(pid: Pid) -> Self {
        Self {
            pid,
            parent_pid: None,
            state: ProcessState::Runnable,
            pending_entry: None,
            clear_child_tid: 0,
            robust_list_head: 0,
            robust_list_len: 0,
            rseq: None,
            heap_base: 0,
            program_break: 0,
            signal_state: SignalState::new(),
            comm: DEFAULT_PROCESS_COMM,
            parent_death_signal: 0,
            dumpable: 1,
            no_new_privs: false,
            timer_slack_ns: DEFAULT_TIMER_SLACK_NS,
            personality: DEFAULT_PERSONALITY,
            memory_policy: DEFAULT_MEMORY_POLICY,
            resource_limits: DEFAULT_RESOURCE_LIMITS,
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

    // 返回 state 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn state(self) -> ProcessState {
        self.state
    }

    // 返回 pending entry 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pending_entry(self) -> Option<PendingUserEntry> {
        self.pending_entry
    }

    // exit 是 任务模型 的辅助函数，负责 exit 相关的状态更新或结果计算。
    pub fn exit(&mut self, code: ExitCode) -> ExitState {
        let exit = ExitState::new(self.pid, code);
        self.state = ProcessState::Exited(exit);
        self.pending_entry = None;
        let _ = scheduler::remove_task(self.pid);
        exit
    }

    // commit_exec 是 任务模型 的辅助函数，负责 commit exec 相关的状态更新或结果计算。
    pub fn commit_exec(
        &mut self,
        image: LoadedUserImage,
    ) -> Result<PendingUserEntry, ExecCommitBlocker> {
        if matches!(self.state, ProcessState::Exited(_)) {
            return Err(ExecCommitBlocker::ProcessExited);
        }

        let entry = image.entry();
        let address_space = image.address_space();
        let layout = address_space.plan();
        if !address_space.contains_mapped_address(entry.entry_pc())
            || !address_space.covers_mapped_region(layout.stack())
        {
            return Err(ExecCommitBlocker::AddressSpaceNotReady);
        }

        let initial_break = address_space.initial_program_break();
        let pending = PendingUserEntry::new(address_space, entry.registers());
        scheduler::ensure_task_registered(self.pid, current_monotonic_micros())
            .map_err(ExecCommitBlocker::Scheduler)?;
        self.pending_entry = Some(pending);
        self.state = ProcessState::Runnable;
        self.rseq = None;
        self.heap_base = initial_break;
        self.program_break = initial_break;
        Ok(pending)
    }

    // 返回 take pending entry 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn take_pending_entry(self) -> Result<PendingUserEntry, ExecCommitBlocker> {
        match self.pending_entry {
            Some(pending) => Ok(pending),
            None => Err(ExecCommitBlocker::PendingEntryMissing),
        }
    }

    // 计算或更新 set tid address，保持页对齐、权限位和地址边界一致。
    pub fn set_tid_address(&mut self, tidptr: usize) {
        self.clear_child_tid = tidptr;
    }

    // 返回 clear child tid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn clear_child_tid(self) -> usize {
        self.clear_child_tid
    }

    // set_robust_list 是 任务模型 的辅助函数，负责 set robust list 相关的状态更新或结果计算。
    pub fn set_robust_list(&mut self, head: usize, len: usize) {
        self.robust_list_head = head;
        self.robust_list_len = len;
    }

    // 返回 robust list head 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn robust_list_head(self) -> usize {
        self.robust_list_head
    }

    // 返回 robust list len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn robust_list_len(self) -> usize {
        self.robust_list_len
    }

    // 返回 rseq registration 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn rseq_registration(self) -> Option<RseqRegistration> {
        self.rseq
    }

    // set_rseq_registration 是 任务模型 的辅助函数，负责 set rseq registration 相关的状态更新或结果计算。
    pub fn set_rseq_registration(&mut self, registration: Option<RseqRegistration>) {
        self.rseq = registration;
    }

    // 返回 heap base 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn heap_base(self) -> usize {
        self.heap_base
    }

    // 返回 program break 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn program_break(self) -> usize {
        self.program_break
    }

    // set_program_break 是 任务模型 的辅助函数，负责 set program break 相关的状态更新或结果计算。
    pub fn set_program_break(&mut self, value: usize) {
        self.program_break = value;
    }

    // 维护 signal action 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub fn signal_action(self, signal: usize) -> Result<SignalAction, SignalActionError> {
        self.signal_state.action(signal)
    }

    // 维护 replace signal action 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub fn replace_signal_action(
        &mut self,
        signal: usize,
        action: SignalAction,
    ) -> Result<SignalAction, SignalActionError> {
        self.signal_state.replace_action(signal, action)
    }

    // 返回 signal stack 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn signal_stack(self) -> SignalStack {
        self.signal_state.stack()
    }

    // 维护 replace signal stack 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub fn replace_signal_stack(&mut self, stack: SignalStack) -> SignalStack {
        self.signal_state.replace_stack(stack)
    }

    // 返回 signal mask 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn signal_mask(self) -> usize {
        self.signal_state.blocked_mask()
    }

    // 返回 signal pending mask 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn signal_pending_mask(self) -> usize {
        self.signal_state.pending_mask()
    }

    // 从当前状态中取出 pending signal，并恢复缓冲区或队列的不变量。
    pub fn take_pending_signal(&mut self, mask: usize) -> Option<usize> {
        self.signal_state.take_pending_signal(mask)
    }

    // 从当前状态中取出 pending signal info，并恢复缓冲区或队列的不变量。
    pub fn take_pending_signal_info(
        &mut self,
        mask: usize,
    ) -> Option<super::signal::QueuedSignalInfo> {
        self.signal_state.take_pending_signal_info(mask)
    }

    // 维护 replace signal mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub fn replace_signal_mask(
        &mut self,
        how: usize,
        mask: usize,
    ) -> Result<usize, SignalMaskError> {
        self.signal_state.replace_blocked_mask(how, mask)
    }

    // 维护 apply signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub fn apply_signal(&mut self, signal: usize) -> Result<SignalEffect, SignalActionError> {
        self.signal_state.apply_signal(signal)
    }

    // 维护 apply signal info 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub fn apply_signal_info(
        &mut self,
        info: super::signal::QueuedSignalInfo,
    ) -> Result<SignalEffect, SignalActionError> {
        self.signal_state.apply_signal_info(info)
    }

    // 维护 begin signal delivery 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub fn begin_signal_delivery(
        &mut self,
        require_restorer: bool,
    ) -> Result<Option<super::signal::SignalDelivery>, super::signal::SignalDeliveryError> {
        self.signal_state.begin_delivery(require_restorer)
    }

    // 维护 complete signal delivery 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub fn complete_signal_delivery(&mut self, previous_mask: usize) {
        self.signal_state.complete_delivery(previous_mask);
    }

    // 维护 abort signal delivery 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub fn abort_signal_delivery(&mut self, delivery: super::signal::SignalDelivery) {
        self.signal_state.abort_delivery(delivery);
    }

    // 返回 comm 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn comm(self) -> [u8; TASK_COMM_LEN] {
        self.comm
    }

    // replace_comm 是 任务模型 的辅助函数，负责 replace comm 相关的状态更新或结果计算。
    pub fn replace_comm(&mut self, comm: [u8; TASK_COMM_LEN]) {
        self.comm = comm;
    }

    // 返回 parent death signal 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn parent_death_signal(self) -> usize {
        self.parent_death_signal
    }

    // 维护 set parent death signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub fn set_parent_death_signal(&mut self, signal: usize) {
        self.parent_death_signal = signal;
    }

    // 返回 dumpable 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn dumpable(self) -> usize {
        self.dumpable
    }

    // set_dumpable 是 任务模型 的辅助函数，负责 set dumpable 相关的状态更新或结果计算。
    pub fn set_dumpable(&mut self, value: usize) {
        self.dumpable = value;
    }

    // 返回 no new privs 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn no_new_privs(self) -> bool {
        self.no_new_privs
    }

    // set_no_new_privs 是 任务模型 的辅助函数，负责 set no new privs 相关的状态更新或结果计算。
    pub fn set_no_new_privs(&mut self) {
        self.no_new_privs = true;
    }

    // 返回 timer slack ns 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn timer_slack_ns(self) -> usize {
        self.timer_slack_ns
    }

    // 处理 set timer slack ns 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    pub fn set_timer_slack_ns(&mut self, value: usize) {
        self.timer_slack_ns = if value == 0 {
            DEFAULT_TIMER_SLACK_NS
        } else {
            value
        };
    }

    // 返回 personality 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn personality(self) -> usize {
        self.personality
    }

    // replace_personality 是 任务模型 的辅助函数，负责 replace personality 相关的状态更新或结果计算。
    pub fn replace_personality(&mut self, value: usize) -> usize {
        let previous = self.personality;
        self.personality = value;
        previous
    }

    // 返回 memory policy 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn memory_policy(self) -> MemoryPolicy {
        self.memory_policy
    }

    // replace_memory_policy 是 任务模型 的辅助函数，负责 replace memory policy 相关的状态更新或结果计算。
    pub fn replace_memory_policy(&mut self, policy: MemoryPolicy) -> MemoryPolicy {
        let previous = self.memory_policy;
        self.memory_policy = policy;
        previous
    }

    // resource_limit 是 任务模型 的辅助函数，负责 resource limit 相关的状态更新或结果计算。
    pub const fn resource_limit(self, kind: ResourceLimitKind) -> ResourceLimit {
        self.resource_limits[kind.index()]
    }

    // replace_resource_limit 是 任务模型 的辅助函数，负责 replace resource limit 相关的状态更新或结果计算。
    pub fn replace_resource_limit(
        &mut self,
        kind: ResourceLimitKind,
        limit: ResourceLimit,
    ) -> ResourceLimit {
        let previous = self.resource_limits[kind.index()];
        self.resource_limits[kind.index()] = limit;
        previous
    }
}

// ExecCommitBlocker 列出任务模型的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecCommitBlocker {
    AddressSpaceNotReady,
    PendingEntryMissing,
    ProcessExited,
    Scheduler(scheduler::SchedulerError),
}
