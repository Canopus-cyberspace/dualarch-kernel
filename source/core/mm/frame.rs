// PAGE_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub const PAGE_SIZE: usize = 4096;

// PhysFrame 保存跨 trap、调度或用户态返回必须恢复的执行上下文。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct PhysFrame {
    start: usize,
}

// 集中实现 PhysFrame 的方法，确保字段不变量只在类型内部被维护。
impl PhysFrame {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(start: usize) -> Result<Self, FrameAllocError> {
        if start % PAGE_SIZE == 0 {
            Ok(Self { start })
        } else {
            Err(FrameAllocError::UnalignedAddress)
        }
    }

    // 返回 start 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn start(self) -> usize {
        self.start
    }

    // 返回 end 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn end(self) -> usize {
        self.start + PAGE_SIZE
    }
}

// PhysRange 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhysRange {
    start: usize,
    end: usize,
}

// 集中实现 PhysRange 的方法，确保字段不变量只在类型内部被维护。
impl PhysRange {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(start: usize, end: usize) -> Result<Self, FrameAllocError> {
        if start % PAGE_SIZE != 0 || end % PAGE_SIZE != 0 {
            Err(FrameAllocError::UnalignedAddress)
        } else if start >= end {
            Err(FrameAllocError::EmptyRange)
        } else {
            Ok(Self { start, end })
        }
    }

    // 返回 start 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn start(self) -> usize {
        self.start
    }

    // 返回 end 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn end(self) -> usize {
        self.end
    }

    // contains 是 内存管理 的辅助函数，负责 contains 相关的状态更新或结果计算。
    pub const fn contains(self, address: usize) -> bool {
        self.start <= address && address < self.end
    }

    // contains_range 是 内存管理 的辅助函数，负责 contains range 相关的状态更新或结果计算。
    pub const fn contains_range(self, start: usize, end: usize) -> bool {
        self.start <= start && start < end && end <= self.end
    }
}

// KernelImageRange 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelImageRange {
    start: usize,
    end: usize,
}

// 集中实现 KernelImageRange 的方法，确保字段不变量只在类型内部被维护。
impl KernelImageRange {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(start: usize, end: usize) -> Result<Self, KernelImageRangeError> {
        if start >= end {
            Err(KernelImageRangeError::Empty)
        } else {
            Ok(Self { start, end })
        }
    }

    // 返回 start 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn start(self) -> usize {
        self.start
    }

    // 返回 end 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn end(self) -> usize {
        self.end
    }

    // contains 是 内存管理 的辅助函数，负责 contains 相关的状态更新或结果计算。
    pub const fn contains(self, address: usize) -> bool {
        self.start <= address && address < self.end
    }
}

// KernelImageRangeError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelImageRangeError {
    Empty,
    InvalidSectionOrder,
    SectionOutsideImage,
}

// KernelSectionRange 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelSectionRange {
    start: usize,
    end: usize,
}

// 集中实现 KernelSectionRange 的方法，确保字段不变量只在类型内部被维护。
impl KernelSectionRange {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(start: usize, end: usize) -> Result<Self, KernelImageRangeError> {
        if start > end {
            Err(KernelImageRangeError::InvalidSectionOrder)
        } else {
            Ok(Self { start, end })
        }
    }

    // 返回 start 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn start(self) -> usize {
        self.start
    }

    // 返回 end 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn end(self) -> usize {
        self.end
    }

    // contains 是 内存管理 的辅助函数，负责 contains 相关的状态更新或结果计算。
    pub const fn contains(self, address: usize) -> bool {
        self.start <= address && address < self.end
    }
}

// KernelLayout 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelLayout {
    image: KernelImageRange,
    text: KernelSectionRange,
    rodata: KernelSectionRange,
    data: KernelSectionRange,
    bss: KernelSectionRange,
}

// 集中实现 KernelLayout 的方法，确保字段不变量只在类型内部被维护。
impl KernelLayout {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        image: KernelImageRange,
        text: KernelSectionRange,
        rodata: KernelSectionRange,
        data: KernelSectionRange,
        bss: KernelSectionRange,
    ) -> Result<Self, KernelImageRangeError> {
        if !range_contains(image, text)
            || !range_contains(image, rodata)
            || !range_contains(image, data)
            || !range_contains(image, bss)
        {
            Err(KernelImageRangeError::SectionOutsideImage)
        } else if text.end() > rodata.start()
            || rodata.end() > data.start()
            || data.end() > bss.start()
        {
            Err(KernelImageRangeError::InvalidSectionOrder)
        } else {
            Ok(Self {
                image,
                text,
                rodata,
                data,
                bss,
            })
        }
    }

    // 返回 image 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn image(self) -> KernelImageRange {
        self.image
    }

    // 返回 text 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn text(self) -> KernelSectionRange {
        self.text
    }

    // 返回 rodata 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn rodata(self) -> KernelSectionRange {
        self.rodata
    }

    // 返回 data 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn data(self) -> KernelSectionRange {
        self.data
    }

    // 返回 bss 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn bss(self) -> KernelSectionRange {
        self.bss
    }
}

// range_contains 是 内存管理 的辅助函数，负责 range contains 相关的状态更新或结果计算。
const fn range_contains(outer: KernelImageRange, inner: KernelSectionRange) -> bool {
    outer.start() <= inner.start() && inner.end() <= outer.end()
}

// FrameAllocatorBlocker 列出内存管理的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameAllocatorBlocker {
    MemoryMapMissing,
}

// FrameAllocError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameAllocError {
    EmptyRange,
    Exhausted,
    NotReady(FrameAllocatorBlocker),
    UnalignedAddress,
}

// BootFrameAllocator 列出内存管理的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootFrameAllocator {
    Ready { next: usize, end: usize },
    Managed,
    NotReady(FrameAllocatorBlocker),
}

// 集中实现 BootFrameAllocator 的方法，确保字段不变量只在类型内部被维护。
impl BootFrameAllocator {
    // discovery_required 是 内存管理 的辅助函数，负责 discovery required 相关的状态更新或结果计算。
    pub const fn discovery_required() -> Self {
        Self::NotReady(FrameAllocatorBlocker::MemoryMapMissing)
    }

    // 构造 from range 对应值，并在入口处建立字段之间的不变量。
    pub const fn from_range(range: PhysRange) -> Self {
        Self::Ready {
            next: range.start(),
            end: range.end(),
        }
    }

    // 返回 allocate 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn allocate(&mut self) -> Result<PhysFrame, FrameAllocError> {
        match self {
            Self::Ready { next, end } => {
                if *next >= *end {
                    Err(FrameAllocError::Exhausted)
                } else {
                    let frame = PhysFrame::new(*next)?;
                    *next += PAGE_SIZE;
                    Ok(frame)
                }
            }
            Self::Managed => super::buddy::allocate(),
            Self::NotReady(blocker) => Err(FrameAllocError::NotReady(*blocker)),
        }
    }
}
