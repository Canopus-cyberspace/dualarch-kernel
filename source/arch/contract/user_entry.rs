use super::boundary::BoundaryMode;
use super::context::CONTEXT_STACK_ALIGN;
use crate::core::task::PendingUserEntry;

// UserEntryServices 是 跨架构契约 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
pub struct UserEntryServices {
    enter: fn(PendingUserEntry, BoundaryMode) -> UserEntryState,
    enter_with_trap_stack: fn(UserEntryTrapStackRequest, BoundaryMode) -> UserEntryTrapStackState,
}

// 集中实现 UserEntryServices 的方法，确保字段不变量只在类型内部被维护。
impl UserEntryServices {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        enter: fn(PendingUserEntry, BoundaryMode) -> UserEntryState,
        enter_with_trap_stack: fn(
            UserEntryTrapStackRequest,
            BoundaryMode,
        ) -> UserEntryTrapStackState,
    ) -> Self {
        Self {
            enter,
            enter_with_trap_stack,
        }
    }

    // enter 是 跨架构契约 的辅助函数，负责 enter 相关的状态更新或结果计算。
    pub fn enter(self, pending: PendingUserEntry, mode: BoundaryMode) -> UserEntryState {
        (self.enter)(pending, mode)
    }

    // enter_with_trap_stack 是 跨架构契约 的辅助函数，负责 enter with trap stack 相关的状态更新或结果计算。
    pub fn enter_with_trap_stack(
        self,
        request: UserEntryTrapStackRequest,
        mode: BoundaryMode,
    ) -> UserEntryTrapStackState {
        (self.enter_with_trap_stack)(request, mode)
    }
}

// UserEntryState 表示 跨架构契约 的状态机阶段，避免用裸整数传递流程状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserEntryState {
    Planned(PendingUserEntry),
    Prepared(PendingUserEntry),
    Unsupported(UserEntryUnsupported),
}

// UserEntryUnsupported 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserEntryUnsupported {
    HardwareExecutionNotVerified,
}

// UserEntryTrapStackRequest 是 跨架构契约 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserEntryTrapStackRequest {
    pending: PendingUserEntry,
    trap_stack_top: usize,
}

// 集中实现 UserEntryTrapStackRequest 的方法，确保字段不变量只在类型内部被维护。
impl UserEntryTrapStackRequest {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        pending: PendingUserEntry,
        trap_stack_top: usize,
    ) -> Result<Self, UserEntryTrapStackBlocker> {
        if trap_stack_top == 0 {
            Err(UserEntryTrapStackBlocker::TrapStackMissing)
        } else if trap_stack_top % CONTEXT_STACK_ALIGN != 0 {
            Err(UserEntryTrapStackBlocker::TrapStackUnaligned)
        } else {
            Ok(Self {
                pending,
                trap_stack_top,
            })
        }
    }

    // 返回 pending 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pending(self) -> PendingUserEntry {
        self.pending
    }

    // 返回 trap stack top 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn trap_stack_top(self) -> usize {
        self.trap_stack_top
    }
}

// UserEntryTrapStackBlocker 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserEntryTrapStackBlocker {
    TrapStackMissing,
    TrapStackUnaligned,
}

// UserEntryTrapStackState 表示 跨架构契约 的状态机阶段，避免用裸整数传递流程状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserEntryTrapStackState {
    Planned(UserEntryTrapStackRequest),
    Prepared(UserEntryTrapStackRequest),
    Unsupported(UserEntryUnsupported),
}
