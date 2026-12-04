use super::boundary::BoundaryMode;
use super::readiness::{HardwareReadiness, ReadinessReason};

// TrapVector 是 跨架构契约 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrapVector {
    address: usize,
}

// 集中实现 TrapVector 的方法，确保字段不变量只在类型内部被维护。
impl TrapVector {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(address: usize) -> Result<Self, TrapVectorBlocker> {
        if address == 0 {
            Err(TrapVectorBlocker::MissingVectorAddress)
        } else if address % 4 != 0 {
            Err(TrapVectorBlocker::UnalignedVectorAddress)
        } else {
            Ok(Self { address })
        }
    }

    // 返回 address 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn address(self) -> usize {
        self.address
    }
}

// TrapServices 是 跨架构契约 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
pub struct TrapServices {
    install: fn(BoundaryMode) -> TrapInstallState,
}

// 集中实现 TrapServices 的方法，确保字段不变量只在类型内部被维护。
impl TrapServices {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(install: fn(BoundaryMode) -> TrapInstallState) -> Self {
        Self { install }
    }

    // install 是 跨架构契约 的辅助函数，负责 install 相关的状态更新或结果计算。
    pub fn install(self, mode: BoundaryMode) -> TrapInstallState {
        (self.install)(mode)
    }
}

// TrapInstallState 表示 跨架构契约 的状态机阶段，避免用裸整数传递流程状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrapInstallState {
    Planned(TrapVector),
    Prepared(TrapVector),
    Applied(TrapVector),
    NotReady(TrapVectorBlocker),
    Unsupported(TrapVectorUnsupported),
}

// 集中实现 TrapInstallState 的方法，确保字段不变量只在类型内部被维护。
impl TrapInstallState {
    // 返回 vector 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn vector(self) -> Option<TrapVector> {
        match self {
            Self::Planned(vector) | Self::Prepared(vector) | Self::Applied(vector) => Some(vector),
            Self::NotReady(_) | Self::Unsupported(_) => None,
        }
    }

    // 返回 readiness 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn readiness(self) -> HardwareReadiness {
        match self {
            Self::Applied(_) => HardwareReadiness::Ready,
            Self::Planned(_) | Self::Prepared(_) | Self::NotReady(_) => {
                HardwareReadiness::NotReady(ReadinessReason::TrapVectorNotInstalled)
            }
            Self::Unsupported(_) => {
                HardwareReadiness::Unsupported(ReadinessReason::HardwareExecutionNotVerified)
            }
        }
    }
}

// TrapVectorBlocker 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrapVectorBlocker {
    MissingVectorAddress,
    UnalignedVectorAddress,
}

// TrapVectorUnsupported 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrapVectorUnsupported {
    HardwareExecutionNotVerified,
}
