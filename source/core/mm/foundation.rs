use super::address_space::AddressSpace;
use super::frame::{BootFrameAllocator, KernelImageRange, PhysRange};
use super::page_table::{HardwareRootBlocker, HardwareRootReadiness, KernelGlobalMappings};

// BootMemory 列出内存管理的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootMemory {
    NotReady(BootMemoryBlocker),
    UsableRange(PhysRange),
}

// 集中实现 BootMemory 的方法，确保字段不变量只在类型内部被维护。
impl BootMemory {
    // discovery_required 是 内存管理 的辅助函数，负责 discovery required 相关的状态更新或结果计算。
    pub const fn discovery_required() -> Self {
        Self::NotReady(BootMemoryBlocker::DiscoveryRequired)
    }
}

// BootMemoryBlocker 列出内存管理的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootMemoryBlocker {
    DiscoveryRequired,
    FirmwarePointerMissing,
    FirmwareTableMalformed,
    KernelImageOutsideUsableMemory,
    MemoryNodeMissing,
    NoUsableFramesAfterKernel,
}

// MemoryFoundation 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryFoundation {
    frames: BootFrameAllocator,
    kernel_globals: KernelGlobalMappings,
    kernel_address_space: AddressSpace,
}

// 集中实现 MemoryFoundation 的方法，确保字段不变量只在类型内部被维护。
impl MemoryFoundation {
    // prepare 是 内存管理 的辅助函数，负责 prepare 相关的状态更新或结果计算。
    pub fn prepare(kernel_image: KernelImageRange, boot_memory: BootMemory) -> Self {
        let mut frames = boot_frame_allocator(boot_memory);
        let kernel_globals = KernelGlobalMappings::required(kernel_image);
        let kernel_address_space = AddressSpace::prepare_kernel(&mut frames, kernel_globals);

        Self {
            frames,
            kernel_globals,
            kernel_address_space,
        }
    }

    // 构造 from kernel mmu 对应值，并在入口处建立字段之间的不变量。
    pub const fn from_kernel_mmu(
        kernel_globals: KernelGlobalMappings,
        hardware_root: Option<super::page_table::PageTableRoot>,
        boot_memory: BootMemory,
    ) -> Self {
        let frames = boot_frame_allocator(boot_memory);
        let root = match hardware_root {
            Some(root) => HardwareRootReadiness::Ready(root),
            None => HardwareRootReadiness::NotReady(HardwareRootBlocker::PageTableRootMissing),
        };
        let kernel_address_space = AddressSpace::from_hardware_root(root, kernel_globals);

        Self {
            frames,
            kernel_globals,
            kernel_address_space,
        }
    }

    // 返回 summary 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn summary(self) -> MemorySummary {
        MemorySummary {
            hardware_root: self.kernel_address_space.hardware_root(),
        }
    }

    // 返回 frames mut 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn frames_mut(&mut self) -> &mut BootFrameAllocator {
        &mut self.frames
    }

    // 返回 kernel globals 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn kernel_globals(self) -> KernelGlobalMappings {
        self.kernel_globals
    }

    // 返回 kernel address space 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn kernel_address_space(self) -> AddressSpace {
        self.kernel_address_space
    }
}

// boot_frame_allocator 是 内存管理 的辅助函数，负责 boot frame allocator 相关的状态更新或结果计算。
const fn boot_frame_allocator(boot_memory: BootMemory) -> BootFrameAllocator {
    match boot_memory {
        BootMemory::NotReady(_) => BootFrameAllocator::discovery_required(),
        BootMemory::UsableRange(range) => BootFrameAllocator::from_range(range),
    }
}

// MemorySummary 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemorySummary {
    hardware_root: HardwareRootReadiness,
}

// 集中实现 MemorySummary 的方法，确保字段不变量只在类型内部被维护。
impl MemorySummary {
    // 返回 hardware root 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn hardware_root(self) -> HardwareRootReadiness {
        self.hardware_root
    }
}
