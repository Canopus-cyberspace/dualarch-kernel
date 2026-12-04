use super::boundary::BoundaryMode;
use super::readiness::{HardwareReadiness, ReadinessReason};
use super::trap::TrapVector;
use crate::core::mm::{
    BootFrameAllocator, KernelGlobalMappings, KernelLayout, PageTableRoot, UserAddressSpace,
    UserAddressSpaceLoadPlan, UserMemoryBlocker,
};

// KernelMmuRequest 是 跨架构契约 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelMmuRequest {
    layout: KernelLayout,
    kernel_globals: KernelGlobalMappings,
    trap_vector: Option<TrapVector>,
}

// 集中实现 KernelMmuRequest 的方法，确保字段不变量只在类型内部被维护。
impl KernelMmuRequest {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        layout: KernelLayout,
        kernel_globals: KernelGlobalMappings,
        trap_vector: Option<TrapVector>,
    ) -> Self {
        Self {
            layout,
            kernel_globals,
            trap_vector,
        }
    }

    // 返回 layout 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn layout(self) -> KernelLayout {
        self.layout
    }

    // 返回 kernel globals 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn kernel_globals(self) -> KernelGlobalMappings {
        self.kernel_globals
    }

    // 返回 trap vector 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn trap_vector(self) -> Option<TrapVector> {
        self.trap_vector
    }
}

// MmuServices 是 跨架构契约 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
pub struct MmuServices {
    activate_kernel: fn(KernelMmuRequest, BoundaryMode) -> KernelMmuState,
    prepare_user: for<'a> fn(
        &mut BootFrameAllocator,
        UserAddressSpaceLoadPlan<'a>,
        BoundaryMode,
    ) -> UserMmuState,
}

// 集中实现 MmuServices 的方法，确保字段不变量只在类型内部被维护。
impl MmuServices {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        activate_kernel: fn(KernelMmuRequest, BoundaryMode) -> KernelMmuState,
        prepare_user: for<'a> fn(
            &mut BootFrameAllocator,
            UserAddressSpaceLoadPlan<'a>,
            BoundaryMode,
        ) -> UserMmuState,
    ) -> Self {
        Self {
            activate_kernel,
            prepare_user,
        }
    }

    // activate_kernel 是 跨架构契约 的辅助函数，负责 activate kernel 相关的状态更新或结果计算。
    pub fn activate_kernel(self, request: KernelMmuRequest, mode: BoundaryMode) -> KernelMmuState {
        (self.activate_kernel)(request, mode)
    }

    // prepare_user 是 跨架构契约 的辅助函数，负责 prepare user 相关的状态更新或结果计算。
    pub fn prepare_user(
        self,
        frames: &mut BootFrameAllocator,
        load: UserAddressSpaceLoadPlan<'_>,
        mode: BoundaryMode,
    ) -> UserMmuState {
        (self.prepare_user)(frames, load, mode)
    }
}

// KernelMmuState 表示 跨架构契约 的状态机阶段，避免用裸整数传递流程状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelMmuState {
    Planned(PageTableRoot),
    Prepared(PageTableRoot),
    Applied(PageTableRoot),
    NotReady(KernelMmuBlocker),
    Unsupported(KernelMmuUnsupported),
}

// 集中实现 KernelMmuState 的方法，确保字段不变量只在类型内部被维护。
impl KernelMmuState {
    // 返回 root 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn root(self) -> Option<PageTableRoot> {
        match self {
            Self::Planned(root) | Self::Prepared(root) | Self::Applied(root) => Some(root),
            Self::NotReady(_) | Self::Unsupported(_) => None,
        }
    }

    // 返回 readiness 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn readiness(self) -> HardwareReadiness {
        match self {
            Self::Applied(_) => HardwareReadiness::Ready,
            Self::Planned(_) | Self::Prepared(_) | Self::NotReady(_) => {
                HardwareReadiness::NotReady(ReadinessReason::PageTableRootMissing)
            }
            Self::Unsupported(_) => {
                HardwareReadiness::Unsupported(ReadinessReason::HardwareExecutionNotVerified)
            }
        }
    }
}

// KernelMmuBlocker 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelMmuBlocker {
    CurrentInstructionUnmapped,
    CurrentStackUnmapped,
    KernelImageOutsideIdentityWindow,
    PageTableRootInvalid,
    TrapVectorMissing,
    TrapVectorUnmapped,
}

// KernelMmuUnsupported 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelMmuUnsupported {
    HardwareExecutionNotVerified,
}

// UserMmuState 表示 跨架构契约 的状态机阶段，避免用裸整数传递流程状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserMmuState {
    Planned(crate::core::mm::UserAddressSpacePlan),
    Prepared(UserAddressSpace),
    Applied(UserAddressSpace),
    NotReady(UserMmuBlocker),
    Unsupported(UserMmuUnsupported),
}

// 集中实现 UserMmuState 的方法，确保字段不变量只在类型内部被维护。
impl UserMmuState {
    // 返回 address space 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn address_space(self) -> Option<UserAddressSpace> {
        match self {
            Self::Prepared(address_space) | Self::Applied(address_space) => Some(address_space),
            Self::Planned(_) | Self::NotReady(_) | Self::Unsupported(_) => None,
        }
    }

    // 返回 readiness 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn readiness(self) -> HardwareReadiness {
        match self {
            Self::Applied(_) => HardwareReadiness::Ready,
            Self::Planned(_) | Self::Prepared(_) | Self::NotReady(_) => {
                HardwareReadiness::NotReady(ReadinessReason::UserAddressSpaceMissing)
            }
            Self::Unsupported(_) => {
                HardwareReadiness::Unsupported(ReadinessReason::HardwareExecutionNotVerified)
            }
        }
    }
}

// UserMmuBlocker 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserMmuBlocker {
    FrameAllocator(crate::core::mm::FrameAllocError),
    KernelMappingsMissing,
    PageTableRootMissing,
    Permissions(UserMemoryBlocker),
}

// UserMmuUnsupported 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserMmuUnsupported {
    HardwareExecutionNotVerified,
}
