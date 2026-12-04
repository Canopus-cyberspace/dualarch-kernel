//! Architecture-neutral scheduler orchestration helpers.

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::arch::contract::{
    BoundaryMode, BspServices, ContextFirstRunBlocker, ContextFirstRunRequest,
    ContextFirstRunState, ContextSwitchBlocker, ContextSwitchFrame, ContextSwitchRequest,
    ContextSwitchUnsupported, FatalReason, UserEntryTrapStackRequest, UserEntryTrapStackState,
};
use crate::core::mm::PageTableRoot;
use crate::core::scheduler::{
    self, SchedulerContextSwitchPlan, SchedulerError, SchedulerTaskContext, EDF_TASK_CAPACITY,
};
use crate::core::task::{PendingUserEntry, Pid};

// 引入 user_task 子模块，将user_task 相关逻辑从当前入口拆开。
mod user_task;

pub use self::user_task::{
    prepare_pending_user_task_context, release_pending_user_task_context, UserTaskSlotError,
};

// KERNEL_TASK_STACK_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub const KERNEL_TASK_STACK_SIZE: usize = 256 * 1024;
// KERNEL_TASK_STACK_CAPACITY 是用户任务调度桥接依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const KERNEL_TASK_STACK_CAPACITY: usize = EDF_TASK_CAPACITY;

// EMPTY_STACK_OWNER 是用户任务调度桥接依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EMPTY_STACK_OWNER: usize = 0;

// KernelTaskStackSlot 是 用户任务调度桥接 的状态载体，字段组合表达需要一起维护的不变量。
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct KernelTaskStackSlot {
    bytes: [u8; KERNEL_TASK_STACK_SIZE],
}

// 集中实现 KernelTaskStackSlot 的方法，确保字段不变量只在类型内部被维护。
impl KernelTaskStackSlot {
    // 构造 用户任务调度桥接 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            bytes: [0; KERNEL_TASK_STACK_SIZE],
        }
    }
}

// KERNEL_TASK_STACK_OWNER 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static KERNEL_TASK_STACK_OWNER: [AtomicUsize; KERNEL_TASK_STACK_CAPACITY] =
    [const { AtomicUsize::new(0) }; KERNEL_TASK_STACK_CAPACITY];
// KERNEL_TASK_SAVED_SP 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut KERNEL_TASK_SAVED_SP: [usize; KERNEL_TASK_STACK_CAPACITY] =
    [0; KERNEL_TASK_STACK_CAPACITY];
// KERNEL_TASK_STACKS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut KERNEL_TASK_STACKS: [KernelTaskStackSlot; KERNEL_TASK_STACK_CAPACITY] =
    [KernelTaskStackSlot::empty(); KERNEL_TASK_STACK_CAPACITY];
// USER_TASK_BSP 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut USER_TASK_BSP: [Option<BspServices>; KERNEL_TASK_STACK_CAPACITY] =
    [None; KERNEL_TASK_STACK_CAPACITY];

// FirstRunTaskContextState 表示 用户任务调度桥接 的状态机阶段，避免用裸整数传递流程状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FirstRunTaskContextState {
    Planned(ContextFirstRunRequest),
    Registered(SchedulerTaskContext),
    NotReady(FirstRunTaskContextBlocker),
    Unsupported(ContextSwitchUnsupported),
}

// FirstRunTaskContextBlocker 列出用户任务调度桥接的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FirstRunTaskContextBlocker {
    Context(ContextFirstRunBlocker),
    KernelStack(KernelTaskStackError),
    Scheduler(SchedulerError),
}

// UserTaskContextState 表示 用户任务调度桥接 的状态机阶段，避免用裸整数传递流程状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserTaskContextState {
    Planned(ContextFirstRunRequest),
    Registered(SchedulerTaskContext),
    NotReady(UserTaskContextBlocker),
    Unsupported(ContextSwitchUnsupported),
}

// UserTaskContextBlocker 列出用户任务调度桥接的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserTaskContextBlocker {
    FirstRun(FirstRunTaskContextBlocker),
    Slot(UserTaskSlotError),
}

// KernelTaskStackError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelTaskStackError {
    InvalidPid,
    PoolFull,
    StackNotOwned,
}

// KernelTaskStack 是 用户任务调度桥接 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelTaskStack {
    pid: Pid,
    slot: usize,
    stack_start: usize,
    stack_end: usize,
    saved_stack_pointer_slot: usize,
}

// 集中实现 KernelTaskStack 的方法，确保字段不变量只在类型内部被维护。
impl KernelTaskStack {
    // 返回 pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pid(self) -> Pid {
        self.pid
    }

    // 返回 slot 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn slot(self) -> usize {
        self.slot
    }

    // 返回 stack start 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn stack_start(self) -> usize {
        self.stack_start
    }

    // 返回 stack end 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn stack_end(self) -> usize {
        self.stack_end
    }

    // 返回 saved stack pointer slot 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn saved_stack_pointer_slot(self) -> usize {
        self.saved_stack_pointer_slot
    }

    // 返回 size 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn size(self) -> usize {
        self.stack_end - self.stack_start
    }
}

// KernelTaskStackPoolSnapshot 是 用户任务调度桥接 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelTaskStackPoolSnapshot {
    capacity: usize,
    allocated: usize,
}

// 集中实现 KernelTaskStackPoolSnapshot 的方法，确保字段不变量只在类型内部被维护。
impl KernelTaskStackPoolSnapshot {
    // 返回 capacity 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn capacity(self) -> usize {
        self.capacity
    }

    // 返回 allocated 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn allocated(self) -> usize {
        self.allocated
    }
}

// BlockedContextSwitchPlan 保存跨 trap、调度或用户态返回必须恢复的执行上下文。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockedContextSwitchPlan {
    current_pid: Pid,
    next_pid: Pid,
    request: ContextSwitchRequest,
}

// 集中实现 BlockedContextSwitchPlan 的方法，确保字段不变量只在类型内部被维护。
impl BlockedContextSwitchPlan {
    // 返回 current pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn current_pid(self) -> Pid {
        self.current_pid
    }

    // 返回 next pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn next_pid(self) -> Pid {
        self.next_pid
    }

    // 返回 request 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn request(self) -> ContextSwitchRequest {
        self.request
    }
}

// BlockedContextSwitchBlocker 列出用户任务调度桥接的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockedContextSwitchBlocker {
    Scheduler(SchedulerError),
    Context(ContextSwitchBlocker),
}

// OneWayContextSwitchBlocker 列出用户任务调度桥接的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OneWayContextSwitchBlocker {
    Scheduler(SchedulerError),
    Context(ContextSwitchBlocker),
}

// allocate_kernel_task_stack 是 用户任务调度桥接 的辅助函数，负责 allocate kernel task stack 相关的状态更新或结果计算。
pub fn allocate_kernel_task_stack(pid: Pid) -> Result<KernelTaskStack, KernelTaskStackError> {
    reserve_kernel_task_stack(pid).map(|reservation| reservation.stack)
}

// 释放 kernel task stack 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
pub fn release_kernel_task_stack(pid: Pid) -> Result<(), KernelTaskStackError> {
    let pid_value = validate_stack_pid(pid)?;
    let slot = find_stack_slot_for_pid(pid_value).ok_or(KernelTaskStackError::StackNotOwned)?;
    release_kernel_task_stack_slot(slot, pid_value)
}

// kernel_task_stack 是 用户任务调度桥接 的辅助函数，负责 kernel task stack 相关的状态更新或结果计算。
pub fn kernel_task_stack(pid: Pid) -> Result<KernelTaskStack, KernelTaskStackError> {
    let pid_value = validate_stack_pid(pid)?;
    let slot = find_stack_slot_for_pid(pid_value).ok_or(KernelTaskStackError::StackNotOwned)?;
    Ok(kernel_task_stack_at(slot, pid))
}

// kernel_task_stack_pool_snapshot 是 用户任务调度桥接 的辅助函数，负责 kernel task stack pool snapshot 相关的状态更新或结果计算。
pub fn kernel_task_stack_pool_snapshot() -> KernelTaskStackPoolSnapshot {
    let mut allocated = 0usize;
    let mut slot = 0usize;
    while slot < KERNEL_TASK_STACK_CAPACITY {
        if KERNEL_TASK_STACK_OWNER[slot].load(Ordering::Acquire) != EMPTY_STACK_OWNER {
            allocated += 1;
        }
        slot += 1;
    }
    KernelTaskStackPoolSnapshot {
        capacity: KERNEL_TASK_STACK_CAPACITY,
        allocated,
    }
}

// prepare_first_run_task_stack_context 是 用户任务调度桥接 的辅助函数，负责 prepare first run task stack context 相关的状态更新或结果计算。
pub fn prepare_first_run_task_stack_context(
    bsp: BspServices,
    pid: Pid,
    address_space_root: PageTableRoot,
    entry: usize,
    arg0: usize,
    arg1: usize,
    mode: BoundaryMode,
) -> FirstRunTaskContextState {
    prepare_first_run_task_stack_context_with(
        |request, mode| bsp.prepare_context_first_run(request, mode),
        pid,
        address_space_root,
        entry,
        arg0,
        arg1,
        mode,
    )
}

// prepare_first_run_task_stack_context_with_provider 是 用户任务调度桥接 的辅助函数，负责 prepare first run task stack context with provider 相关的状态更新或结果计算。
pub fn prepare_first_run_task_stack_context_with_provider(
    provider: fn(ContextFirstRunRequest, BoundaryMode) -> ContextFirstRunState,
    pid: Pid,
    address_space_root: PageTableRoot,
    entry: usize,
    arg0: usize,
    arg1: usize,
    mode: BoundaryMode,
) -> FirstRunTaskContextState {
    prepare_first_run_task_stack_context_with(
        provider,
        pid,
        address_space_root,
        entry,
        arg0,
        arg1,
        mode,
    )
}

// prepare_first_run_task_stack_context_with 是 用户任务调度桥接 的辅助函数，负责 prepare first run task stack context with 相关的状态更新或结果计算。
fn prepare_first_run_task_stack_context_with<F>(
    mut prepare_context_first_run: F,
    pid: Pid,
    address_space_root: PageTableRoot,
    entry: usize,
    arg0: usize,
    arg1: usize,
    mode: BoundaryMode,
) -> FirstRunTaskContextState
where
    F: FnMut(ContextFirstRunRequest, BoundaryMode) -> ContextFirstRunState,
{
    if mode == BoundaryMode::Inspect {
        let reservation = match plan_kernel_task_stack(pid) {
            Ok(reservation) => reservation,
            Err(error) => {
                return FirstRunTaskContextState::NotReady(
                    FirstRunTaskContextBlocker::KernelStack(error),
                );
            }
        };
        let stack = reservation.stack;
        let request = match ContextFirstRunRequest::new(
            stack.stack_start(),
            stack.stack_end(),
            entry,
            arg0,
            arg1,
        ) {
            Ok(request) => request,
            Err(blocker) => {
                return FirstRunTaskContextState::NotReady(FirstRunTaskContextBlocker::Context(
                    blocker,
                ));
            }
        };
        return match prepare_context_first_run(request, mode) {
            ContextFirstRunState::Planned(request) => FirstRunTaskContextState::Planned(request),
            ContextFirstRunState::Prepared(_) | ContextFirstRunState::Applied(_) => {
                FirstRunTaskContextState::NotReady(FirstRunTaskContextBlocker::KernelStack(
                    KernelTaskStackError::StackNotOwned,
                ))
            }
            ContextFirstRunState::NotReady(blocker) => {
                FirstRunTaskContextState::NotReady(FirstRunTaskContextBlocker::Context(blocker))
            }
            ContextFirstRunState::Unsupported(unsupported) => {
                FirstRunTaskContextState::Unsupported(unsupported)
            }
        };
    }

    let reservation = match reserve_kernel_task_stack(pid) {
        Ok(reservation) => reservation,
        Err(error) => {
            return FirstRunTaskContextState::NotReady(FirstRunTaskContextBlocker::KernelStack(
                error,
            ));
        }
    };
    let stack = reservation.stack;
    let request = match ContextFirstRunRequest::new(
        stack.stack_start(),
        stack.stack_end(),
        entry,
        arg0,
        arg1,
    ) {
        Ok(request) => request,
        Err(blocker) => {
            release_stack_reservation_if_new(reservation);
            return FirstRunTaskContextState::NotReady(FirstRunTaskContextBlocker::Context(
                blocker,
            ));
        }
    };

    match prepare_context_first_run(request, mode) {
        ContextFirstRunState::Planned(request) => {
            release_stack_reservation_if_new(reservation);
            FirstRunTaskContextState::Planned(request)
        }
        ContextFirstRunState::Prepared(frame) | ContextFirstRunState::Applied(frame) => {
            let context = match SchedulerTaskContext::new(
                stack.saved_stack_pointer_slot(),
                frame.kernel_stack_pointer(),
                address_space_root,
            ) {
                Ok(context) => context,
                Err(error) => {
                    release_stack_reservation_if_new(reservation);
                    return FirstRunTaskContextState::NotReady(
                        FirstRunTaskContextBlocker::Scheduler(error),
                    );
                }
            };
            match scheduler::register_task_context(pid, context) {
                Ok(context) => FirstRunTaskContextState::Registered(context),
                Err(error) => {
                    release_stack_reservation_if_new(reservation);
                    FirstRunTaskContextState::NotReady(FirstRunTaskContextBlocker::Scheduler(error))
                }
            }
        }
        ContextFirstRunState::NotReady(blocker) => {
            release_stack_reservation_if_new(reservation);
            FirstRunTaskContextState::NotReady(FirstRunTaskContextBlocker::Context(blocker))
        }
        ContextFirstRunState::Unsupported(unsupported) => {
            release_stack_reservation_if_new(reservation);
            FirstRunTaskContextState::Unsupported(unsupported)
        }
    }
}

// prepare_first_run_task_context 是 用户任务调度桥接 的辅助函数，负责 prepare first run task context 相关的状态更新或结果计算。
pub fn prepare_first_run_task_context(
    bsp: BspServices,
    pid: Pid,
    address_space_root: PageTableRoot,
    saved_stack_pointer_slot: usize,
    request: ContextFirstRunRequest,
    mode: BoundaryMode,
) -> FirstRunTaskContextState {
    match bsp.prepare_context_first_run(request, mode) {
        ContextFirstRunState::Planned(request) => FirstRunTaskContextState::Planned(request),
        ContextFirstRunState::Prepared(frame) | ContextFirstRunState::Applied(frame) => {
            let context = match SchedulerTaskContext::new(
                saved_stack_pointer_slot,
                frame.kernel_stack_pointer(),
                address_space_root,
            ) {
                Ok(context) => context,
                Err(error) => {
                    return FirstRunTaskContextState::NotReady(
                        FirstRunTaskContextBlocker::Scheduler(error),
                    );
                }
            };
            match scheduler::register_task_context(pid, context) {
                Ok(context) => FirstRunTaskContextState::Registered(context),
                Err(error) => {
                    FirstRunTaskContextState::NotReady(FirstRunTaskContextBlocker::Scheduler(error))
                }
            }
        }
        ContextFirstRunState::NotReady(blocker) => {
            FirstRunTaskContextState::NotReady(FirstRunTaskContextBlocker::Context(blocker))
        }
        ContextFirstRunState::Unsupported(unsupported) => {
            FirstRunTaskContextState::Unsupported(unsupported)
        }
    }
}

// prepare_context_switch_request 是 用户任务调度桥接 的辅助函数，负责 prepare context switch request 相关的状态更新或结果计算。
pub fn prepare_context_switch_request(
    plan: SchedulerContextSwitchPlan,
) -> Result<ContextSwitchRequest, ContextSwitchBlocker> {
    let current = context_with_latest_saved_stack(plan.current_context())?;
    let next = context_with_latest_saved_stack(plan.next_context())?;
    let current_frame = ContextSwitchFrame::new(
        current.saved_stack_pointer_slot(),
        current.kernel_stack_pointer(),
        current.address_space_root(),
    )?;
    let next_frame = ContextSwitchFrame::new(
        next.saved_stack_pointer_slot(),
        next.kernel_stack_pointer(),
        next.address_space_root(),
    )?;
    ContextSwitchRequest::new(current_frame, next_frame)
}

// prepare_blocked_context_switch 是 用户任务调度桥接 的辅助函数，负责 prepare blocked context switch 相关的状态更新或结果计算。
pub fn prepare_blocked_context_switch(
    current_pid: Pid,
    next_pid: Pid,
) -> Result<BlockedContextSwitchPlan, BlockedContextSwitchBlocker> {
    prepare_task_context_switch(current_pid, next_pid)
}

// prepare_task_context_switch 是 用户任务调度桥接 的辅助函数，负责 prepare task context switch 相关的状态更新或结果计算。
pub fn prepare_task_context_switch(
    current_pid: Pid,
    next_pid: Pid,
) -> Result<BlockedContextSwitchPlan, BlockedContextSwitchBlocker> {
    let plan = scheduler::plan_context_switch(current_pid, next_pid)
        .map_err(BlockedContextSwitchBlocker::Scheduler)?;
    let request =
        prepare_context_switch_request(plan).map_err(BlockedContextSwitchBlocker::Context)?;
    Ok(BlockedContextSwitchPlan {
        current_pid,
        next_pid,
        request,
    })
}

// prepare_one_way_context_switch 是 用户任务调度桥接 的辅助函数，负责 prepare one way context switch 相关的状态更新或结果计算。
pub fn prepare_one_way_context_switch(
    current_saved_stack_pointer_slot: usize,
    current_kernel_stack_pointer: usize,
    current_address_space_root: PageTableRoot,
    next_pid: Pid,
) -> Result<ContextSwitchRequest, OneWayContextSwitchBlocker> {
    let next = scheduler::task_context(next_pid).map_err(OneWayContextSwitchBlocker::Scheduler)?;
    let next =
        context_with_latest_saved_stack(next).map_err(OneWayContextSwitchBlocker::Context)?;
    let current_frame = ContextSwitchFrame::new(
        current_saved_stack_pointer_slot,
        current_kernel_stack_pointer,
        current_address_space_root,
    )
    .map_err(OneWayContextSwitchBlocker::Context)?;
    let next_frame = ContextSwitchFrame::new(
        next.saved_stack_pointer_slot(),
        next.kernel_stack_pointer(),
        next.address_space_root(),
    )
    .map_err(OneWayContextSwitchBlocker::Context)?;
    ContextSwitchRequest::new(current_frame, next_frame)
        .map_err(OneWayContextSwitchBlocker::Context)
}

// context_with_latest_saved_stack 是 用户任务调度桥接 的辅助函数，负责 context with latest saved stack 相关的状态更新或结果计算。
fn context_with_latest_saved_stack(
    context: SchedulerTaskContext,
) -> Result<SchedulerTaskContext, ContextSwitchBlocker> {
    let saved_stack_pointer =
        unsafe { (context.saved_stack_pointer_slot() as *const usize).read_volatile() };
    if saved_stack_pointer == 0 {
        Ok(context)
    } else {
        SchedulerTaskContext::new(
            context.saved_stack_pointer_slot(),
            saved_stack_pointer,
            context.address_space_root(),
        )
        .map_err(map_scheduler_context_error)
    }
}

// 将 scheduler context error 映射为调用方需要的错误码或状态。
const fn map_scheduler_context_error(error: SchedulerError) -> ContextSwitchBlocker {
    match error {
        SchedulerError::SavedStackPointerSlotMissing => {
            ContextSwitchBlocker::SavedStackPointerSlotMissing
        }
        SchedulerError::SavedStackPointerSlotUnaligned => {
            ContextSwitchBlocker::SavedStackPointerSlotUnaligned
        }
        SchedulerError::KernelStackMissing => ContextSwitchBlocker::KernelStackMissing,
        SchedulerError::KernelStackUnaligned => ContextSwitchBlocker::KernelStackUnaligned,
        _ => ContextSwitchBlocker::KernelStackMissing,
    }
}

// KernelTaskStackReservation 是 用户任务调度桥接 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct KernelTaskStackReservation {
    stack: KernelTaskStack,
    allocated_now: bool,
}

// 校验 stack pid，提前拒绝越界、空指针或不受支持的组合。
fn validate_stack_pid(pid: Pid) -> Result<usize, KernelTaskStackError> {
    let pid_value = pid.value();
    if pid_value == EMPTY_STACK_OWNER {
        Err(KernelTaskStackError::InvalidPid)
    } else {
        Ok(pid_value)
    }
}

// 为 kernel task stack 预留资源，容量不足时不修改已有状态。
fn reserve_kernel_task_stack(pid: Pid) -> Result<KernelTaskStackReservation, KernelTaskStackError> {
    let pid_value = validate_stack_pid(pid)?;
    if let Some(slot) = find_stack_slot_for_pid(pid_value) {
        return Ok(KernelTaskStackReservation {
            stack: kernel_task_stack_at(slot, pid),
            allocated_now: false,
        });
    }

    let mut slot = 0usize;
    while slot < KERNEL_TASK_STACK_CAPACITY {
        match KERNEL_TASK_STACK_OWNER[slot].compare_exchange(
            EMPTY_STACK_OWNER,
            pid_value,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                clear_saved_stack_pointer_slot(slot);
                return Ok(KernelTaskStackReservation {
                    stack: kernel_task_stack_at(slot, pid),
                    allocated_now: true,
                });
            }
            Err(owner) if owner == pid_value => {
                return Ok(KernelTaskStackReservation {
                    stack: kernel_task_stack_at(slot, pid),
                    allocated_now: false,
                });
            }
            Err(_) => {}
        }
        slot += 1;
    }
    Err(KernelTaskStackError::PoolFull)
}

// plan_kernel_task_stack 是 用户任务调度桥接 的辅助函数，负责 plan kernel task stack 相关的状态更新或结果计算。
fn plan_kernel_task_stack(pid: Pid) -> Result<KernelTaskStackReservation, KernelTaskStackError> {
    let pid_value = validate_stack_pid(pid)?;
    if let Some(slot) = find_stack_slot_for_pid(pid_value) {
        return Ok(KernelTaskStackReservation {
            stack: kernel_task_stack_at(slot, pid),
            allocated_now: false,
        });
    }
    let mut slot = 0usize;
    while slot < KERNEL_TASK_STACK_CAPACITY {
        if KERNEL_TASK_STACK_OWNER[slot].load(Ordering::Acquire) == EMPTY_STACK_OWNER {
            return Ok(KernelTaskStackReservation {
                stack: kernel_task_stack_at(slot, pid),
                allocated_now: false,
            });
        }
        slot += 1;
    }
    Err(KernelTaskStackError::PoolFull)
}

// 把 stack slot for pid 中的外部标识解析成 用户任务调度桥接 可以操作的内部对象。
fn find_stack_slot_for_pid(pid_value: usize) -> Option<usize> {
    let mut slot = 0usize;
    while slot < KERNEL_TASK_STACK_CAPACITY {
        if KERNEL_TASK_STACK_OWNER[slot].load(Ordering::Acquire) == pid_value {
            return Some(slot);
        }
        slot += 1;
    }
    None
}

// 释放 stack reservation if new 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn release_stack_reservation_if_new(reservation: KernelTaskStackReservation) {
    if reservation.allocated_now {
        let _ = release_kernel_task_stack_slot(
            reservation.stack.slot(),
            reservation.stack.pid().value(),
        );
    }
}

// 释放 kernel task stack slot 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn release_kernel_task_stack_slot(
    slot: usize,
    pid_value: usize,
) -> Result<(), KernelTaskStackError> {
    KERNEL_TASK_STACK_OWNER[slot]
        .compare_exchange(
            pid_value,
            EMPTY_STACK_OWNER,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .map_err(|_| KernelTaskStackError::StackNotOwned)?;
    clear_saved_stack_pointer_slot(slot);
    Ok(())
}

// kernel_task_stack_at 是 用户任务调度桥接 的辅助函数，负责 kernel task stack at 相关的状态更新或结果计算。
fn kernel_task_stack_at(slot: usize, pid: Pid) -> KernelTaskStack {
    let stack_start = kernel_task_stack_start(slot);
    KernelTaskStack {
        pid,
        slot,
        stack_start,
        stack_end: stack_start + KERNEL_TASK_STACK_SIZE,
        saved_stack_pointer_slot: saved_stack_pointer_slot_address(slot),
    }
}

// clear_saved_stack_pointer_slot 是 用户任务调度桥接 的辅助函数，负责 clear saved stack pointer slot 相关的状态更新或结果计算。
fn clear_saved_stack_pointer_slot(slot: usize) {
    unsafe {
        core::ptr::addr_of_mut!(KERNEL_TASK_SAVED_SP)
            .cast::<usize>()
            .add(slot)
            .write_volatile(0);
    }
}

// 计算或更新 saved stack pointer slot address，保持页对齐、权限位和地址边界一致。
fn saved_stack_pointer_slot_address(slot: usize) -> usize {
    unsafe {
        core::ptr::addr_of_mut!(KERNEL_TASK_SAVED_SP)
            .cast::<usize>()
            .add(slot) as usize
    }
}

// kernel_task_stack_start 是 用户任务调度桥接 的辅助函数，负责 kernel task stack start 相关的状态更新或结果计算。
fn kernel_task_stack_start(slot: usize) -> usize {
    unsafe {
        core::ptr::addr_of_mut!(KERNEL_TASK_STACKS)
            .cast::<KernelTaskStackSlot>()
            .add(slot) as usize
    }
}
