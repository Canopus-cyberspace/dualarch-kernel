use super::frame::{FrameAllocError, KernelImageRange, PhysFrame, PAGE_SIZE};

// PageTableRoot 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageTableRoot {
    frame: PhysFrame,
}

// 集中实现 PageTableRoot 的方法，确保字段不变量只在类型内部被维护。
impl PageTableRoot {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(frame: PhysFrame) -> Self {
        Self { frame }
    }

    // 返回 frame 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn frame(self) -> PhysFrame {
        self.frame
    }
}

// KernelGlobalMappings 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelGlobalMappings {
    image: KernelImageRange,
    image_mapping: KernelGlobalMapping,
}

// 集中实现 KernelGlobalMappings 的方法，确保字段不变量只在类型内部被维护。
impl KernelGlobalMappings {
    // required 是 内存管理 的辅助函数，负责 required 相关的状态更新或结果计算。
    pub const fn required(image: KernelImageRange) -> Self {
        let mapping = KernelGlobalMapping::identity(
            align_down(image.start(), PAGE_SIZE),
            align_up(image.end(), PAGE_SIZE),
            MappingFlags::KERNEL_IMAGE,
        );

        Self {
            image,
            image_mapping: mapping,
        }
    }

    // 返回 image 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn image(self) -> KernelImageRange {
        self.image
    }

    // 返回 image mapping 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn image_mapping(self) -> KernelGlobalMapping {
        self.image_mapping
    }

    // 计算或更新 contains kernel address，保持页对齐、权限位和地址边界一致。
    pub const fn contains_kernel_address(self, address: usize) -> bool {
        self.image_mapping.contains_virtual(address)
    }
}

// KernelGlobalMapping 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelGlobalMapping {
    virt_start: usize,
    phys_start: usize,
    byte_len: usize,
    flags: MappingFlags,
}

// 集中实现 KernelGlobalMapping 的方法，确保字段不变量只在类型内部被维护。
impl KernelGlobalMapping {
    // identity 是 内存管理 的辅助函数，负责 identity 相关的状态更新或结果计算。
    pub const fn identity(virt_start: usize, virt_end: usize, flags: MappingFlags) -> Self {
        Self {
            virt_start,
            phys_start: virt_start,
            byte_len: virt_end - virt_start,
            flags,
        }
    }

    // 返回 virt start 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn virt_start(self) -> usize {
        self.virt_start
    }

    // 返回 phys start 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn phys_start(self) -> usize {
        self.phys_start
    }

    // 返回 byte len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn byte_len(self) -> usize {
        self.byte_len
    }

    // 返回 flags 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn flags(self) -> MappingFlags {
        self.flags
    }

    // contains_virtual 是 内存管理 的辅助函数，负责 contains virtual 相关的状态更新或结果计算。
    pub const fn contains_virtual(self, address: usize) -> bool {
        self.virt_start <= address && address < self.virt_start + self.byte_len
    }
}

// MappingFlags 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MappingFlags {
    bits: u8,
}

// 集中实现 MappingFlags 的方法，确保字段不变量只在类型内部被维护。
impl MappingFlags {
    // READ 是内存管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    pub const READ: Self = Self { bits: 1 << 0 };
    // WRITE 是内存管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    pub const WRITE: Self = Self { bits: 1 << 1 };
    // EXECUTE 是内存管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    pub const EXECUTE: Self = Self { bits: 1 << 2 };
    // GLOBAL 是内存管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    pub const GLOBAL: Self = Self { bits: 1 << 3 };
    // USER 是内存管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    pub const USER: Self = Self { bits: 1 << 4 };
    // KERNEL_IMAGE 是内存管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    pub const KERNEL_IMAGE: Self = Self {
        bits: Self::READ.bits | Self::WRITE.bits | Self::EXECUTE.bits | Self::GLOBAL.bits,
    };
    // USER_TEXT 是内存管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    pub const USER_TEXT: Self = Self {
        bits: Self::READ.bits | Self::EXECUTE.bits | Self::USER.bits,
    };
    // USER_DATA 是内存管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    pub const USER_DATA: Self = Self {
        bits: Self::READ.bits | Self::WRITE.bits | Self::USER.bits,
    };
    // USER_STACK 是内存管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    pub const USER_STACK: Self = Self {
        bits: Self::READ.bits | Self::WRITE.bits | Self::USER.bits,
    };

    // user 是 内存管理 的辅助函数，负责 user 相关的状态更新或结果计算。
    pub const fn user(read: bool, write: bool, execute: bool) -> Self {
        let mut bits = Self::USER.bits;
        if read {
            bits |= Self::READ.bits;
        }
        if write {
            bits |= Self::WRITE.bits;
        }
        if execute {
            bits |= Self::EXECUTE.bits;
        }

        Self { bits }
    }

    // 返回 bits 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn bits(self) -> u8 {
        self.bits
    }

    // 构造 from bits 对应值，并在入口处建立字段之间的不变量。
    pub const fn from_bits(bits: u8) -> Self {
        Self { bits }
    }

    // contains 是 内存管理 的辅助函数，负责 contains 相关的状态更新或结果计算。
    pub const fn contains(self, required: Self) -> bool {
        self.bits & required.bits == required.bits
    }

    // 返回 is user accessible 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_user_accessible(self) -> bool {
        self.contains(Self::USER)
    }

    // 返回 is writable 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_writable(self) -> bool {
        self.contains(Self::WRITE)
    }

    // 返回 is executable 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_executable(self) -> bool {
        self.contains(Self::EXECUTE)
    }

    // 返回 is readable 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_readable(self) -> bool {
        self.contains(Self::READ)
    }
}

// HardwareRootBlocker 列出内存管理的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HardwareRootBlocker {
    FrameAllocator(FrameAllocError),
    PageTableRootMissing,
}

// HardwareRootReadiness 列出内存管理的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HardwareRootReadiness {
    Ready(PageTableRoot),
    NotReady(HardwareRootBlocker),
}

// align_down 是 内存管理 的辅助函数，负责 align down 相关的状态更新或结果计算。
const fn align_down(value: usize, align: usize) -> usize {
    value / align * align
}

// align_up 是 内存管理 的辅助函数，负责 align up 相关的状态更新或结果计算。
const fn align_up(value: usize, align: usize) -> usize {
    if value % align == 0 {
        value
    } else {
        align_down(value, align) + align
    }
}

// 集中实现 HardwareRootReadiness 的方法，确保字段不变量只在类型内部被维护。
impl HardwareRootReadiness {
    // 返回 is ready 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_ready(self) -> bool {
        matches!(self, Self::Ready(_))
    }
}
