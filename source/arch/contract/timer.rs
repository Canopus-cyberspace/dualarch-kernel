use super::boundary::BoundaryMode;
use super::readiness::{HardwareReadiness, ReadinessReason};

// TimerConfig 是 跨架构契约 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimerConfig {
    interval_ticks: usize,
    interval_micros: usize,
}

// 集中实现 TimerConfig 的方法，确保字段不变量只在类型内部被维护。
impl TimerConfig {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        interval_ticks: usize,
        interval_micros: usize,
    ) -> Result<Self, TimerStartBlocker> {
        if interval_ticks == 0 || interval_micros == 0 {
            Err(TimerStartBlocker::InvalidInterval)
        } else {
            Ok(Self {
                interval_ticks,
                interval_micros,
            })
        }
    }

    // 返回 interval ticks 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn interval_ticks(self) -> usize {
        self.interval_ticks
    }

    // 返回 interval micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn interval_micros(self) -> usize {
        self.interval_micros
    }
}

// TimerServices 是 跨架构契约 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
pub struct TimerServices {
    start: fn(BoundaryMode) -> TimerStartState,
}

// 集中实现 TimerServices 的方法，确保字段不变量只在类型内部被维护。
impl TimerServices {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(start: fn(BoundaryMode) -> TimerStartState) -> Self {
        Self { start }
    }

    // start 是 跨架构契约 的辅助函数，负责 start 相关的状态更新或结果计算。
    pub fn start(self, mode: BoundaryMode) -> TimerStartState {
        (self.start)(mode)
    }
}

// TimerStartState 表示 跨架构契约 的状态机阶段，避免用裸整数传递流程状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimerStartState {
    Planned(TimerConfig),
    Prepared(TimerConfig),
    Applied(TimerConfig),
    NotReady(TimerStartBlocker),
    Unsupported(TimerUnsupported),
}

// 集中实现 TimerStartState 的方法，确保字段不变量只在类型内部被维护。
impl TimerStartState {
    // 返回 readiness 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn readiness(self) -> HardwareReadiness {
        match self {
            Self::Applied(_) => HardwareReadiness::Ready,
            Self::Planned(_) | Self::Prepared(_) | Self::NotReady(_) => {
                HardwareReadiness::NotReady(ReadinessReason::TimerSourceNotBound)
            }
            Self::Unsupported(_) => {
                HardwareReadiness::Unsupported(ReadinessReason::HardwareExecutionNotVerified)
            }
        }
    }
}

// TimerStartBlocker 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimerStartBlocker {
    DeadlineOverflow,
    FirmwareRejected,
    InvalidInterval,
}

// TimerUnsupported 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimerUnsupported {
    HardwareExecutionNotVerified,
}
