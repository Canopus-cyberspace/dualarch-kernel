use super::frame::{BootFrameAllocator, PAGE_SIZE};
use super::page_table::{
    HardwareRootBlocker, HardwareRootReadiness, KernelGlobalMappings, MappingFlags, PageTableRoot,
};

// MAX_USER_LOAD_SEGMENTS 固定长度或数量边界，相关检查统一引用这个约束。
pub const MAX_USER_LOAD_SEGMENTS: usize = 16;
// MAX_USER_MAPPED_REGIONS 固定长度或数量边界，相关检查统一引用这个约束。
pub const MAX_USER_MAPPED_REGIONS: usize = MAX_USER_LOAD_SEGMENTS + 1;
// MAX_USER_STACK_INIT_PAGES 固定长度或数量边界，相关检查统一引用这个约束。
pub const MAX_USER_STACK_INIT_PAGES: usize = 18;

// AddressSpace 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AddressSpace {
    hardware_root: HardwareRootReadiness,
    kernel_globals: KernelGlobalMappings,
}

// 集中实现 AddressSpace 的方法，确保字段不变量只在类型内部被维护。
impl AddressSpace {
    // prepare_kernel 是 内存管理 的辅助函数，负责 prepare kernel 相关的状态更新或结果计算。
    pub fn prepare_kernel(
        frames: &mut BootFrameAllocator,
        kernel_globals: KernelGlobalMappings,
    ) -> Self {
        let hardware_root = match frames.allocate() {
            Ok(frame) => HardwareRootReadiness::Ready(PageTableRoot::new(frame)),
            Err(error) => {
                HardwareRootReadiness::NotReady(HardwareRootBlocker::FrameAllocator(error))
            }
        };

        Self {
            hardware_root,
            kernel_globals,
        }
    }

    // 构造 from hardware root 对应值，并在入口处建立字段之间的不变量。
    pub const fn from_hardware_root(
        hardware_root: HardwareRootReadiness,
        kernel_globals: KernelGlobalMappings,
    ) -> Self {
        Self {
            hardware_root,
            kernel_globals,
        }
    }

    // 返回 hardware root 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn hardware_root(self) -> HardwareRootReadiness {
        self.hardware_root
    }

    // 返回 kernel globals 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn kernel_globals(self) -> KernelGlobalMappings {
        self.kernel_globals
    }
}

// UserMemoryRegion 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserMemoryRegion {
    start: usize,
    end: usize,
    permissions: MappingFlags,
}

// 集中实现 UserMemoryRegion 的方法，确保字段不变量只在类型内部被维护。
impl UserMemoryRegion {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        start: usize,
        end: usize,
        permissions: MappingFlags,
    ) -> Result<Self, UserMemoryBlocker> {
        if start % PAGE_SIZE != 0 || end % PAGE_SIZE != 0 {
            Err(UserMemoryBlocker::UnalignedRegion)
        } else if start >= end {
            Err(UserMemoryBlocker::EmptyRegion)
        } else if !is_user_range(start, end) {
            Err(UserMemoryBlocker::RegionOutsideUserRange)
        } else {
            Ok(Self {
                start,
                end,
                permissions,
            })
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

    // 返回 byte len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn byte_len(self) -> usize {
        self.end - self.start
    }

    // 返回 permissions 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn permissions(self) -> MappingFlags {
        self.permissions
    }

    // contains 是 内存管理 的辅助函数，负责 contains 相关的状态更新或结果计算。
    pub const fn contains(self, address: usize) -> bool {
        self.start <= address && address < self.end
    }

    // covers 是 内存管理 的辅助函数，负责 covers 相关的状态更新或结果计算。
    pub const fn covers(self, other: Self) -> bool {
        self.start <= other.start && other.end <= self.end
    }

    // overlaps 是 内存管理 的辅助函数，负责 overlaps 相关的状态更新或结果计算。
    pub const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}

// UserEntryAddress 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserEntryAddress {
    value: usize,
}

// 集中实现 UserEntryAddress 的方法，确保字段不变量只在类型内部被维护。
impl UserEntryAddress {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(value: usize) -> Result<Self, UserMemoryBlocker> {
        if value % 2 != 0 {
            Err(UserMemoryBlocker::UnalignedEntry)
        } else if !is_user_address(value) {
            Err(UserMemoryBlocker::EntryOutsideUserRange)
        } else {
            Ok(Self { value })
        }
    }

    // 返回 value 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn value(self) -> usize {
        self.value
    }
}

// UserAddressSpacePlan 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserAddressSpacePlan {
    kernel_globals: KernelGlobalMappings,
    text: UserMemoryRegion,
    stack: UserMemoryRegion,
    entry: UserEntryAddress,
    initial_stack_pointer: usize,
}

// 集中实现 UserAddressSpacePlan 的方法，确保字段不变量只在类型内部被维护。
impl UserAddressSpacePlan {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        kernel_globals: KernelGlobalMappings,
        text: UserMemoryRegion,
        stack: UserMemoryRegion,
        entry: UserEntryAddress,
        initial_stack_pointer: usize,
    ) -> Result<Self, UserMemoryBlocker> {
        if !text.permissions().is_user_accessible()
            || !text.permissions().is_readable()
            || !text.permissions().is_executable()
            || text.permissions().is_writable()
        {
            Err(UserMemoryBlocker::InvalidTextPermissions)
        } else if !stack.permissions().is_user_accessible()
            || !stack.permissions().is_readable()
            || !stack.permissions().is_writable()
            || stack.permissions().is_executable()
        {
            Err(UserMemoryBlocker::InvalidStackPermissions)
        } else if text.overlaps(stack) {
            Err(UserMemoryBlocker::OverlappingRegions)
        } else if region_overlaps_kernel_globals(text, kernel_globals)
            || region_overlaps_kernel_globals(stack, kernel_globals)
        {
            Err(UserMemoryBlocker::KernelRangeViolation)
        } else if !text.contains(entry.value()) {
            Err(UserMemoryBlocker::EntryOutsideText)
        } else if initial_stack_pointer < stack.start() || initial_stack_pointer > stack.end() {
            Err(UserMemoryBlocker::StackPointerOutsideStack)
        } else {
            Ok(Self {
                kernel_globals,
                text,
                stack,
                entry,
                initial_stack_pointer,
            })
        }
    }

    // 返回 kernel globals 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn kernel_globals(self) -> KernelGlobalMappings {
        self.kernel_globals
    }

    // 返回 text 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn text(self) -> UserMemoryRegion {
        self.text
    }

    // 返回 stack 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn stack(self) -> UserMemoryRegion {
        self.stack
    }

    // 返回 entry 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn entry(self) -> UserEntryAddress {
        self.entry
    }

    // 返回 initial stack pointer 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn initial_stack_pointer(self) -> usize {
        self.initial_stack_pointer
    }
}

// UserPageInit 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserPageInit {
    region: UserMemoryRegion,
    bytes: [u8; PAGE_SIZE],
}

// 集中实现 UserPageInit 的方法，确保字段不变量只在类型内部被维护。
impl UserPageInit {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        region: UserMemoryRegion,
        bytes: [u8; PAGE_SIZE],
    ) -> Result<Self, UserMemoryBlocker> {
        if region.byte_len() != PAGE_SIZE {
            Err(UserMemoryBlocker::RegionNotSinglePage)
        } else {
            Ok(Self { region, bytes })
        }
    }

    // 返回 region 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn region(self) -> UserMemoryRegion {
        self.region
    }

    // 返回 bytes ref 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn bytes_ref(&self) -> &[u8; PAGE_SIZE] {
        &self.bytes
    }

    // 返回 bytes mut 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn bytes_mut(&mut self) -> &mut [u8; PAGE_SIZE] {
        &mut self.bytes
    }
}

// UserStackInitPages 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserStackInitPages {
    entries: [Option<UserPageInit>; MAX_USER_STACK_INIT_PAGES],
    len: usize,
}

// 集中实现 UserStackInitPages 的方法，确保字段不变量只在类型内部被维护。
impl UserStackInitPages {
    // 构造 内存管理 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            entries: [None; MAX_USER_STACK_INIT_PAGES],
            len: 0,
        }
    }

    // push 是 内存管理 的辅助函数，负责 push 相关的状态更新或结果计算。
    pub fn push(&mut self, init: UserPageInit) -> Result<(), UserMemoryBlocker> {
        if self.len >= MAX_USER_STACK_INIT_PAGES {
            return Err(UserMemoryBlocker::TooManyStackInitPages);
        }

        let mut index = 0usize;
        while index < self.len {
            if let Some(existing) = self.entries[index] {
                if existing.region().overlaps(init.region()) {
                    return Err(UserMemoryBlocker::OverlappingRegions);
                }
            }
            index += 1;
        }

        self.entries[self.len] = Some(init);
        self.len += 1;
        Ok(())
    }

    // 确认 page 的前置条件已经满足，失败时保持现有状态不变。
    pub fn ensure_page(
        &mut self,
        region: UserMemoryRegion,
    ) -> Result<&mut UserPageInit, UserMemoryBlocker> {
        let index = match self.index_of_region(region) {
            Some(index) => index,
            None => {
                let init = UserPageInit::new(region, [0; PAGE_SIZE])?;
                self.push(init)?;
                self.len - 1
            }
        };

        match self.entries[index].as_mut() {
            Some(init) => Ok(init),
            None => Err(UserMemoryBlocker::UserPayloadMissing),
        }
    }

    // 返回 len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn len(&self) -> usize {
        self.len
    }

    // get 是 内存管理 的辅助函数，负责 get 相关的状态更新或结果计算。
    pub const fn get(&self, index: usize) -> Option<UserPageInit> {
        if index < self.len {
            self.entries[index]
        } else {
            None
        }
    }

    // 计算或更新 page for start，保持页对齐、权限位和地址边界一致。
    pub const fn page_for_start(&self, start: usize) -> Option<UserPageInit> {
        let mut index = 0usize;
        while index < self.len {
            match self.entries[index] {
                Some(init) if init.region().start() == start => return Some(init),
                _ => {}
            }
            index += 1;
        }

        None
    }

    // index_of_region 是 内存管理 的辅助函数，负责 index of region 相关的状态更新或结果计算。
    fn index_of_region(&self, region: UserMemoryRegion) -> Option<usize> {
        let mut index = 0usize;
        while index < self.len {
            if let Some(init) = self.entries[index] {
                if init.region() == region {
                    return Some(index);
                }
            }
            index += 1;
        }

        None
    }
}

// UserPageCopy 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserPageCopy {
    source_offset: usize,
    destination_offset: usize,
    len: usize,
}

// 集中实现 UserPageCopy 的方法，确保字段不变量只在类型内部被维护。
impl UserPageCopy {
    // 返回 source offset 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn source_offset(self) -> usize {
        self.source_offset
    }

    // 返回 destination offset 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn destination_offset(self) -> usize {
        self.destination_offset
    }

    // 返回 len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn len(self) -> usize {
        self.len
    }
}

// UserLoadSegment 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserLoadSegment {
    region: UserMemoryRegion,
    virtual_start: usize,
    source_base: usize,
    file_offset: usize,
    file_size: usize,
    memory_size: usize,
}

// 集中实现 UserLoadSegment 的方法，确保字段不变量只在类型内部被维护。
impl UserLoadSegment {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub fn new(
        virtual_start: usize,
        file_offset: usize,
        file_size: usize,
        memory_size: usize,
        permissions: MappingFlags,
        source_len: usize,
    ) -> Result<Self, UserMemoryBlocker> {
        Self::new_with_source_base(
            virtual_start,
            0,
            file_offset,
            file_size,
            memory_size,
            permissions,
            source_len,
        )
    }

    // 构造 new with source base 对应值，并在入口处建立字段之间的不变量。
    pub fn new_with_source_base(
        virtual_start: usize,
        source_base: usize,
        file_offset: usize,
        file_size: usize,
        memory_size: usize,
        permissions: MappingFlags,
        source_len: usize,
    ) -> Result<Self, UserMemoryBlocker> {
        if memory_size == 0 || file_size > memory_size {
            return Err(UserMemoryBlocker::InvalidSegmentSize);
        }
        if !permissions.is_user_accessible() || !permissions.is_readable() {
            return Err(UserMemoryBlocker::InvalidSegmentPermissions);
        }
        let virtual_end = virtual_start
            .checked_add(memory_size)
            .ok_or(UserMemoryBlocker::AddressOverflow)?;
        let file_end = file_offset
            .checked_add(file_size)
            .ok_or(UserMemoryBlocker::PayloadRangeOutsideSource)?;
        let source_end = source_base
            .checked_add(file_end)
            .ok_or(UserMemoryBlocker::PayloadRangeOutsideSource)?;
        if source_end > source_len {
            return Err(UserMemoryBlocker::PayloadRangeOutsideSource);
        }

        let page_start = align_down(virtual_start, PAGE_SIZE);
        let page_end = align_up(virtual_end, PAGE_SIZE)?;
        let region = UserMemoryRegion::new(page_start, page_end, permissions)?;
        Ok(Self {
            region,
            virtual_start,
            source_base,
            file_offset,
            file_size,
            memory_size,
        })
    }

    // 返回 region 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn region(self) -> UserMemoryRegion {
        self.region
    }

    // 返回 virtual start 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn virtual_start(self) -> usize {
        self.virtual_start
    }

    // 返回 file offset 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn file_offset(self) -> usize {
        self.file_offset
    }

    // 返回 source base 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn source_base(self) -> usize {
        self.source_base
    }

    // 返回 file size 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn file_size(self) -> usize {
        self.file_size
    }

    // 返回 memory size 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn memory_size(self) -> usize {
        self.memory_size
    }

    // 返回 permissions 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn permissions(self) -> MappingFlags {
        self.region.permissions()
    }

    // 计算或更新 page copy，保持页对齐、权限位和地址边界一致。
    pub fn page_copy(self, page_start: usize) -> Result<Option<UserPageCopy>, UserMemoryBlocker> {
        if page_start % PAGE_SIZE != 0 || !self.region.contains(page_start) {
            return Err(UserMemoryBlocker::RegionOutsideUserRange);
        }
        let page_end = page_start
            .checked_add(PAGE_SIZE)
            .ok_or(UserMemoryBlocker::AddressOverflow)?;
        let file_virtual_end = self
            .virtual_start
            .checked_add(self.file_size)
            .ok_or(UserMemoryBlocker::AddressOverflow)?;
        let copy_start = max_usize(page_start, self.virtual_start);
        let copy_end = min_usize(page_end, file_virtual_end);
        if copy_start >= copy_end {
            return Ok(None);
        }

        let source_offset = self
            .source_base
            .checked_add(
                self.file_offset
                    .checked_add(copy_start - self.virtual_start)
                    .ok_or(UserMemoryBlocker::PayloadRangeOutsideSource)?,
            )
            .ok_or(UserMemoryBlocker::PayloadRangeOutsideSource)?;
        Ok(Some(UserPageCopy {
            source_offset,
            destination_offset: copy_start - page_start,
            len: copy_end - copy_start,
        }))
    }
}

// UserLoadSegmentSet 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserLoadSegmentSet {
    entries: [Option<UserLoadSegment>; MAX_USER_LOAD_SEGMENTS],
    len: usize,
}

// 集中实现 UserLoadSegmentSet 的方法，确保字段不变量只在类型内部被维护。
impl UserLoadSegmentSet {
    // 构造 内存管理 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            entries: [None; MAX_USER_LOAD_SEGMENTS],
            len: 0,
        }
    }

    // push 是 内存管理 的辅助函数，负责 push 相关的状态更新或结果计算。
    pub fn push(&mut self, segment: UserLoadSegment) -> Result<(), UserMemoryBlocker> {
        if self.len >= MAX_USER_LOAD_SEGMENTS {
            return Err(UserMemoryBlocker::TooManyUserSegments);
        }

        let mut index = 0usize;
        while index < self.len {
            if let Some(existing) = self.entries[index] {
                if existing.region().overlaps(segment.region()) {
                    return Err(UserMemoryBlocker::OverlappingRegions);
                }
            }
            index += 1;
        }

        self.entries[self.len] = Some(segment);
        self.len += 1;
        Ok(())
    }

    // 返回 len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn len(self) -> usize {
        self.len
    }

    // get 是 内存管理 的辅助函数，负责 get 相关的状态更新或结果计算。
    pub const fn get(self, index: usize) -> Option<UserLoadSegment> {
        if index < self.len {
            self.entries[index]
        } else {
            None
        }
    }

    // 计算或更新 contains address，保持页对齐、权限位和地址边界一致。
    pub const fn contains_address(self, address: usize) -> bool {
        let mut index = 0usize;
        while index < self.len {
            match self.entries[index] {
                Some(segment) if segment.region().contains(address) => return true,
                _ => {}
            }
            index += 1;
        }

        false
    }

    // overlaps_region 是 内存管理 的辅助函数，负责 overlaps region 相关的状态更新或结果计算。
    pub const fn overlaps_region(self, region: UserMemoryRegion) -> bool {
        let mut index = 0usize;
        while index < self.len {
            match self.entries[index] {
                Some(segment) if segment.region().overlaps(region) => return true,
                _ => {}
            }
            index += 1;
        }

        false
    }

    // overlaps_kernel_globals 是 内存管理 的辅助函数，负责 overlaps kernel globals 相关的状态更新或结果计算。
    pub const fn overlaps_kernel_globals(self, kernel_globals: KernelGlobalMappings) -> bool {
        let mut index = 0usize;
        while index < self.len {
            match self.entries[index] {
                Some(segment)
                    if region_overlaps_kernel_globals(segment.region(), kernel_globals) =>
                {
                    return true;
                }
                _ => {}
            }
            index += 1;
        }

        false
    }
}

// UserAddressSpaceLoadPlan 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserAddressSpaceLoadPlan<'a> {
    address_space: UserAddressSpacePlan,
    source: &'a [u8],
    segments: UserLoadSegmentSet,
    stack_init: UserStackInitPages,
}

// 集中实现 UserAddressSpaceLoadPlan<'a> 的方法，确保字段不变量只在类型内部被维护。
impl<'a> UserAddressSpaceLoadPlan<'a> {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub fn new(
        address_space: UserAddressSpacePlan,
        source: &'a [u8],
        segments: UserLoadSegmentSet,
        stack_init: UserStackInitPages,
    ) -> Result<Self, UserMemoryBlocker> {
        if source.is_empty() || segments.len() == 0 {
            Err(UserMemoryBlocker::UserPayloadMissing)
        } else if segments.overlaps_kernel_globals(address_space.kernel_globals()) {
            Err(UserMemoryBlocker::KernelRangeViolation)
        } else if let Err(blocker) = validate_stack_init_pages(address_space, &stack_init) {
            Err(blocker)
        } else if !segments.contains_address(address_space.entry().value()) {
            Err(UserMemoryBlocker::EntryOutsideText)
        } else if segments.overlaps_region(address_space.stack()) {
            Err(UserMemoryBlocker::OverlappingRegions)
        } else {
            Ok(Self {
                address_space,
                source,
                segments,
                stack_init,
            })
        }
    }

    // 返回 address space 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn address_space(&self) -> UserAddressSpacePlan {
        self.address_space
    }

    // 返回 source 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn source(&self) -> &'a [u8] {
        self.source
    }

    // 返回 segments 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn segments(&self) -> UserLoadSegmentSet {
        self.segments
    }

    // 返回 stack region 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn stack_region(&self) -> UserMemoryRegion {
        self.address_space.stack()
    }

    // 返回 stack init pages 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn stack_init_pages(&self) -> &UserStackInitPages {
        &self.stack_init
    }
}

// 校验 stack init pages，提前拒绝越界、空指针或不受支持的组合。
fn validate_stack_init_pages(
    address_space: UserAddressSpacePlan,
    stack_init: &UserStackInitPages,
) -> Result<(), UserMemoryBlocker> {
    if stack_init.len() == 0 {
        return Err(UserMemoryBlocker::StackPointerOutsideStack);
    }

    let mut index = 0usize;
    while index < stack_init.len() {
        let init = match stack_init.get(index) {
            Some(init) => init,
            None => return Err(UserMemoryBlocker::UserPayloadMissing),
        };
        if init.region().byte_len() != PAGE_SIZE || !address_space.stack().covers(init.region()) {
            return Err(UserMemoryBlocker::StackPointerOutsideStack);
        }
        index += 1;
    }

    Ok(())
}

// UserMappedRegionSet 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserMappedRegionSet {
    entries: [Option<UserMemoryRegion>; MAX_USER_MAPPED_REGIONS],
    len: usize,
}

// 集中实现 UserMappedRegionSet 的方法，确保字段不变量只在类型内部被维护。
impl UserMappedRegionSet {
    // 构造 内存管理 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            entries: [None; MAX_USER_MAPPED_REGIONS],
            len: 0,
        }
    }

    // push 是 内存管理 的辅助函数，负责 push 相关的状态更新或结果计算。
    pub fn push(&mut self, region: UserMemoryRegion) -> Result<(), UserMemoryBlocker> {
        if self.len >= MAX_USER_MAPPED_REGIONS {
            return Err(UserMemoryBlocker::TooManyMappedRegions);
        }

        let mut index = 0usize;
        while index < self.len {
            if let Some(existing) = self.entries[index] {
                if existing.overlaps(region) {
                    return Err(UserMemoryBlocker::OverlappingRegions);
                }
            }
            index += 1;
        }

        self.entries[self.len] = Some(region);
        self.len += 1;
        Ok(())
    }

    // 返回 len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn len(self) -> usize {
        self.len
    }

    // get 是 内存管理 的辅助函数，负责 get 相关的状态更新或结果计算。
    pub const fn get(self, index: usize) -> Option<UserMemoryRegion> {
        if index < self.len {
            self.entries[index]
        } else {
            None
        }
    }

    // 计算或更新 contains address，保持页对齐、权限位和地址边界一致。
    pub const fn contains_address(self, address: usize) -> bool {
        let mut index = 0usize;
        while index < self.len {
            match self.entries[index] {
                Some(region) if region.contains(address) => return true,
                _ => {}
            }
            index += 1;
        }

        false
    }

    // covers_region 是 内存管理 的辅助函数，负责 covers region 相关的状态更新或结果计算。
    pub const fn covers_region(self, region: UserMemoryRegion) -> bool {
        let mut index = 0usize;
        while index < self.len {
            match self.entries[index] {
                Some(mapped) if mapped.covers(region) => return true,
                _ => {}
            }
            index += 1;
        }

        false
    }

    // max_end_below 是 内存管理 的辅助函数，负责 max end below 相关的状态更新或结果计算。
    pub const fn max_end_below(self, limit: usize) -> usize {
        let mut max_end = 0usize;
        let mut index = 0usize;
        while index < self.len {
            match self.entries[index] {
                Some(region) if region.end() <= limit && region.end() > max_end => {
                    max_end = region.end();
                }
                _ => {}
            }
            index += 1;
        }

        max_end
    }
}

// UserAddressSpace 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserAddressSpace {
    plan: UserAddressSpacePlan,
    hardware_root: PageTableRoot,
    mapped_regions: UserMappedRegionSet,
}

// 集中实现 UserAddressSpace 的方法，确保字段不变量只在类型内部被维护。
impl UserAddressSpace {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        plan: UserAddressSpacePlan,
        hardware_root: PageTableRoot,
        mapped_regions: UserMappedRegionSet,
    ) -> Result<Self, UserMemoryBlocker> {
        if !mapped_regions.contains_address(plan.entry().value()) {
            Err(UserMemoryBlocker::EntryOutsideText)
        } else if !mapped_regions.covers_region(plan.stack()) {
            Err(UserMemoryBlocker::StackPointerOutsideStack)
        } else {
            Ok(Self {
                plan,
                hardware_root,
                mapped_regions,
            })
        }
    }

    // 返回 plan 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn plan(self) -> UserAddressSpacePlan {
        self.plan
    }

    // 返回 hardware root 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn hardware_root(self) -> PageTableRoot {
        self.hardware_root
    }

    // 返回 mapped regions 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn mapped_regions(self) -> UserMappedRegionSet {
        self.mapped_regions
    }

    // 计算或更新 contains mapped address，保持页对齐、权限位和地址边界一致。
    pub const fn contains_mapped_address(self, address: usize) -> bool {
        self.mapped_regions.contains_address(address)
    }

    // covers_mapped_region 是 内存管理 的辅助函数，负责 covers mapped region 相关的状态更新或结果计算。
    pub const fn covers_mapped_region(self, region: UserMemoryRegion) -> bool {
        self.mapped_regions.covers_region(region)
    }

    // 返回 initial program break 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn initial_program_break(self) -> usize {
        self.mapped_regions.max_end_below(self.plan.stack().start())
    }
}

// UserMemoryBlocker 列出内存管理的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserMemoryBlocker {
    AddressOverflow,
    EmptyRegion,
    EntryOutsideText,
    EntryOutsideUserRange,
    FrameAllocator(super::frame::FrameAllocError),
    InvalidSegmentPermissions,
    InvalidSegmentSize,
    InvalidStackPermissions,
    InvalidTextPermissions,
    KernelMappingsMissing,
    KernelRangeViolation,
    OverlappingRegions,
    PageTableRootMissing,
    PayloadRangeOutsideSource,
    RegionOutsideUserRange,
    RegionNotSinglePage,
    StackPointerOutsideStack,
    TooManyMappedRegions,
    TooManyStackInitPages,
    TooManyUserSegments,
    UnalignedEntry,
    UnalignedRegion,
    UserPayloadMissing,
}

// USER_TOP 是内存管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const USER_TOP: usize = 1usize << 38;

// 判断 is user address 是否成立，让调用方在产生副作用前先做条件分支。
const fn is_user_address(address: usize) -> bool {
    address < USER_TOP
}

// 判断 is user range 是否成立，让调用方在产生副作用前先做条件分支。
const fn is_user_range(start: usize, end: usize) -> bool {
    start < end && end <= USER_TOP
}

// region_overlaps_kernel_globals 是 内存管理 的辅助函数，负责 region overlaps kernel globals 相关的状态更新或结果计算。
const fn region_overlaps_kernel_globals(
    region: UserMemoryRegion,
    kernel_globals: KernelGlobalMappings,
) -> bool {
    let mapping = kernel_globals.image_mapping();
    let kernel_start = mapping.virt_start();
    let kernel_end = mapping.virt_start() + mapping.byte_len();

    region.start() < kernel_end && kernel_start < region.end()
}

// align_down 是 内存管理 的辅助函数，负责 align down 相关的状态更新或结果计算。
const fn align_down(value: usize, align: usize) -> usize {
    value / align * align
}

// align_up 是 内存管理 的辅助函数，负责 align up 相关的状态更新或结果计算。
fn align_up(value: usize, align: usize) -> Result<usize, UserMemoryBlocker> {
    if value % align == 0 {
        Ok(value)
    } else {
        align_down(value, align)
            .checked_add(align)
            .ok_or(UserMemoryBlocker::AddressOverflow)
    }
}

// 返回两个 usize 的较小值，供无标准库路径复用。
const fn min_usize(lhs: usize, rhs: usize) -> usize {
    if lhs < rhs {
        lhs
    } else {
        rhs
    }
}

// max_usize 是 内存管理 的辅助函数，负责 max usize 相关的状态更新或结果计算。
const fn max_usize(lhs: usize, rhs: usize) -> usize {
    if lhs > rhs {
        lhs
    } else {
        rhs
    }
}
