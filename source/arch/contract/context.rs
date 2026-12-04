use super::boundary::BoundaryMode;
use super::readiness::{HardwareReadiness, ReadinessReason};
use crate::core::mm::PageTableRoot;

// CONTEXT_STACK_ALIGN 是跨架构契约依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const CONTEXT_STACK_ALIGN: usize = 16;
// CONTEXT_STACK_SLOT_ALIGN 是跨架构契约依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const CONTEXT_STACK_SLOT_ALIGN: usize = core::mem::size_of::<usize>();

// ContextFirstRunRequest 保存跨 trap、调度或用户态返回必须恢复的执行上下文。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContextFirstRunRequest {
    stack_start: usize,
    stack_end: usize,
    entry: usize,
    arg0: usize,
    arg1: usize,
}

// 集中实现 ContextFirstRunRequest 的方法，确保字段不变量只在类型内部被维护。
impl ContextFirstRunRequest {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        stack_start: usize,
        stack_end: usize,
        entry: usize,
        arg0: usize,
        arg1: usize,
    ) -> Result<Self, ContextFirstRunBlocker> {
        if stack_start == 0 || stack_start >= stack_end {
            Err(ContextFirstRunBlocker::StackRangeInvalid)
        } else if stack_end % CONTEXT_STACK_ALIGN != 0 {
            Err(ContextFirstRunBlocker::StackTopUnaligned)
        } else if entry == 0 {
            Err(ContextFirstRunBlocker::EntryMissing)
        } else {
            Ok(Self {
                stack_start,
                stack_end,
                entry,
                arg0,
                arg1,
            })
        }
    }

    // 返回 stack start 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn stack_start(self) -> usize {
        self.stack_start
    }

    // 返回 stack end 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn stack_end(self) -> usize {
        self.stack_end
    }

    // 返回 entry 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn entry(self) -> usize {
        self.entry
    }

    // 返回 arg0 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn arg0(self) -> usize {
        self.arg0
    }

    // 返回 arg1 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn arg1(self) -> usize {
        self.arg1
    }
}

// ContextFirstRunFrame 保存跨 trap、调度或用户态返回必须恢复的执行上下文。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContextFirstRunFrame {
    kernel_stack_pointer: usize,
}

// 集中实现 ContextFirstRunFrame 的方法，确保字段不变量只在类型内部被维护。
impl ContextFirstRunFrame {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(kernel_stack_pointer: usize) -> Result<Self, ContextFirstRunBlocker> {
        if kernel_stack_pointer == 0 {
            Err(ContextFirstRunBlocker::KernelStackMissing)
        } else if kernel_stack_pointer % CONTEXT_STACK_ALIGN != 0 {
            Err(ContextFirstRunBlocker::KernelStackUnaligned)
        } else {
            Ok(Self {
                kernel_stack_pointer,
            })
        }
    }

    // 返回 kernel stack pointer 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn kernel_stack_pointer(self) -> usize {
        self.kernel_stack_pointer
    }
}

// ContextSwitchFrame 保存跨 trap、调度或用户态返回必须恢复的执行上下文。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContextSwitchFrame {
    saved_stack_pointer_slot: usize,
    kernel_stack_pointer: usize,
    address_space_root: PageTableRoot,
}

// 集中实现 ContextSwitchFrame 的方法，确保字段不变量只在类型内部被维护。
impl ContextSwitchFrame {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        saved_stack_pointer_slot: usize,
        kernel_stack_pointer: usize,
        address_space_root: PageTableRoot,
    ) -> Result<Self, ContextSwitchBlocker> {
        if saved_stack_pointer_slot == 0 {
            Err(ContextSwitchBlocker::SavedStackPointerSlotMissing)
        } else if saved_stack_pointer_slot % CONTEXT_STACK_SLOT_ALIGN != 0 {
            Err(ContextSwitchBlocker::SavedStackPointerSlotUnaligned)
        } else if kernel_stack_pointer == 0 {
            Err(ContextSwitchBlocker::KernelStackMissing)
        } else if kernel_stack_pointer % CONTEXT_STACK_ALIGN != 0 {
            Err(ContextSwitchBlocker::KernelStackUnaligned)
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

// ContextSwitchRequest 保存跨 trap、调度或用户态返回必须恢复的执行上下文。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContextSwitchRequest {
    current: ContextSwitchFrame,
    next: ContextSwitchFrame,
}

// 集中实现 ContextSwitchRequest 的方法，确保字段不变量只在类型内部被维护。
impl ContextSwitchRequest {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        current: ContextSwitchFrame,
        next: ContextSwitchFrame,
    ) -> Result<Self, ContextSwitchBlocker> {
        if current.saved_stack_pointer_slot() == next.saved_stack_pointer_slot() {
            Err(ContextSwitchBlocker::SameSavedStackPointerSlot)
        } else if current.kernel_stack_pointer() == next.kernel_stack_pointer() {
            Err(ContextSwitchBlocker::SameKernelStack)
        } else {
            Ok(Self { current, next })
        }
    }

    // 返回 current 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn current(self) -> ContextSwitchFrame {
        self.current
    }

    // 返回 next 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn next(self) -> ContextSwitchFrame {
        self.next
    }
}

// ContextSwitchServices 保存跨 trap、调度或用户态返回必须恢复的执行上下文。
#[derive(Clone, Copy)]
pub struct ContextSwitchServices {
    switch: fn(ContextSwitchRequest, BoundaryMode) -> ContextSwitchState,
    first_run: fn(ContextFirstRunRequest, BoundaryMode) -> ContextFirstRunState,
}

// 集中实现 ContextSwitchServices 的方法，确保字段不变量只在类型内部被维护。
impl ContextSwitchServices {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        switch: fn(ContextSwitchRequest, BoundaryMode) -> ContextSwitchState,
        first_run: fn(ContextFirstRunRequest, BoundaryMode) -> ContextFirstRunState,
    ) -> Self {
        Self { switch, first_run }
    }

    // switch 是 跨架构契约 的辅助函数，负责 switch 相关的状态更新或结果计算。
    pub fn switch(self, request: ContextSwitchRequest, mode: BoundaryMode) -> ContextSwitchState {
        (self.switch)(request, mode)
    }

    // first_run 是 跨架构契约 的辅助函数，负责 first run 相关的状态更新或结果计算。
    pub fn first_run(
        self,
        request: ContextFirstRunRequest,
        mode: BoundaryMode,
    ) -> ContextFirstRunState {
        (self.first_run)(request, mode)
    }
}

// ContextSwitchState 表示 跨架构契约 的状态机阶段，避免用裸整数传递流程状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContextSwitchState {
    Planned(ContextSwitchRequest),
    Prepared(ContextSwitchRequest),
    Applied(ContextSwitchRequest),
    NotReady(ContextSwitchBlocker),
    Unsupported(ContextSwitchUnsupported),
}

// 集中实现 ContextSwitchState 的方法，确保字段不变量只在类型内部被维护。
impl ContextSwitchState {
    // 返回 readiness 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn readiness(self) -> HardwareReadiness {
        match self {
            Self::Applied(_) => HardwareReadiness::Ready,
            Self::Planned(_) | Self::Prepared(_) | Self::NotReady(_) => {
                HardwareReadiness::NotReady(ReadinessReason::ContextSwitchNotBound)
            }
            Self::Unsupported(_) => {
                HardwareReadiness::Unsupported(ReadinessReason::HardwareExecutionNotVerified)
            }
        }
    }
}

// ContextFirstRunState 表示 跨架构契约 的状态机阶段，避免用裸整数传递流程状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContextFirstRunState {
    Planned(ContextFirstRunRequest),
    Prepared(ContextFirstRunFrame),
    Applied(ContextFirstRunFrame),
    NotReady(ContextFirstRunBlocker),
    Unsupported(ContextSwitchUnsupported),
}

// 集中实现 ContextFirstRunState 的方法，确保字段不变量只在类型内部被维护。
impl ContextFirstRunState {
    // 返回 frame 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn frame(self) -> Option<ContextFirstRunFrame> {
        match self {
            Self::Prepared(frame) | Self::Applied(frame) => Some(frame),
            Self::Planned(_) | Self::NotReady(_) | Self::Unsupported(_) => None,
        }
    }

    // 返回 readiness 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn readiness(self) -> HardwareReadiness {
        match self {
            Self::Applied(_) => HardwareReadiness::Ready,
            Self::Planned(_) | Self::Prepared(_) | Self::NotReady(_) => {
                HardwareReadiness::NotReady(ReadinessReason::ContextSwitchNotBound)
            }
            Self::Unsupported(_) => {
                HardwareReadiness::Unsupported(ReadinessReason::HardwareExecutionNotVerified)
            }
        }
    }
}

// ContextFirstRunBlocker 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContextFirstRunBlocker {
    EntryMissing,
    KernelStackMissing,
    KernelStackUnaligned,
    StackRangeInvalid,
    StackTooSmall,
    StackTopUnaligned,
}

// ContextSwitchBlocker 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContextSwitchBlocker {
    SavedStackPointerSlotMissing,
    SavedStackPointerSlotUnaligned,
    KernelStackMissing,
    KernelStackUnaligned,
    SameSavedStackPointerSlot,
    SameKernelStack,
}

// ContextSwitchUnsupported 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContextSwitchUnsupported {
    HardwareExecutionNotVerified,
}
