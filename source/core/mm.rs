//! Shared memory-management gateway.

// 引入 address_space 子模块，将address_space 相关逻辑从当前入口拆开。
pub mod address_space;
pub(crate) mod buddy;
pub(crate) mod cow_refs;
pub(crate) mod user_tables;
// 引入 fault 子模块，将fault 相关逻辑从当前入口拆开。
pub mod fault;
// 引入 foundation 子模块，将foundation 相关逻辑从当前入口拆开。
pub mod foundation;
// 引入 frame 子模块，将frame 相关逻辑从当前入口拆开。
pub mod frame;
// 引入 page_table 子模块，将page_table 相关逻辑从当前入口拆开。
pub mod page_table;
// 引入 user_copy 子模块，将user_copy 相关逻辑从当前入口拆开。
pub mod user_copy;

pub use address_space::{
    AddressSpace, UserAddressSpace, UserAddressSpaceLoadPlan, UserAddressSpacePlan,
    UserEntryAddress, UserLoadSegment, UserLoadSegmentSet, UserMappedRegionSet, UserMemoryBlocker,
    UserMemoryRegion, UserPageCopy, UserPageInit, UserStackInitPages, MAX_USER_LOAD_SEGMENTS,
    MAX_USER_MAPPED_REGIONS, MAX_USER_STACK_INIT_PAGES,
};
pub use fault::{user_fault_page_start, UserFaultAccess, UserFaultBacking, UserFaultDisposition};
pub use foundation::{BootMemory, BootMemoryBlocker, MemoryFoundation, MemorySummary};
pub use frame::{
    BootFrameAllocator, FrameAllocError, FrameAllocatorBlocker, KernelImageRange,
    KernelImageRangeError, KernelLayout, KernelSectionRange, PhysFrame, PhysRange, PAGE_SIZE,
};
pub use page_table::{
    HardwareRootBlocker, HardwareRootReadiness, KernelGlobalMapping, KernelGlobalMappings,
    MappingFlags, PageTableRoot,
};
pub use user_copy::{
    copy_from_user, copy_to_user, map_zeroed_user_pages, NoUserMemory, ProcessMemoryAccess,
    UserCopyError, UserMapError, UserMemoryMapper, UserMemoryReader, UserMemoryWriter,
};
