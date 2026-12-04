use core::sync::atomic::{AtomicUsize, Ordering};

use crate::arch::contract::{
    BoundaryMode, HardwareReadiness, KernelMmuBlocker, KernelMmuRequest, KernelMmuState,
    ReadinessReason, UserMmuBlocker, UserMmuState,
};
use crate::core::mm::{
    BootFrameAllocator, FrameAllocError, MappingFlags, PageTableRoot, PhysFrame,
    ProcessMemoryAccess, UserAddressSpace, UserAddressSpaceLoadPlan, UserCopyError,
    UserFaultAccess, UserFaultDisposition, UserLoadSegment, UserMapError, UserMappedRegionSet,
    UserMemoryBlocker, UserMemoryMapper, UserMemoryReader, UserMemoryRegion, UserMemoryWriter,
    PAGE_SIZE,
};
use crate::core::syscall::SyscallError;
use crate::core::task::{
    single_classify_user_page_fault, single_mark_shared_file_page_dirty,
    single_user_shared_file_vma_at, Pid,
};
use crate::kernel::syscall_runtime::resolve_shared_file_user_page_fault;

// LOONGARCH_ROOT_ENTRIES 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LOONGARCH_ROOT_ENTRIES: usize = 512;
// LOW_DIRECT_MAP_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const LOW_DIRECT_MAP_LIMIT: usize = 1usize << 48;
// USER_TOP 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const USER_TOP: usize = 1usize << 38;
// PAGE_SHIFT 表示地址或页布局参数，底层地址计算必须和它保持一致。
const PAGE_SHIFT: usize = 12;
// PAGE_TABLE_BITS 表示地址或页布局参数，底层地址计算必须和它保持一致。
const PAGE_TABLE_BITS: usize = 9;
// PAGE_TABLE_INDEX_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const PAGE_TABLE_INDEX_MASK: usize = (1 << PAGE_TABLE_BITS) - 1;
// PAGE_TABLE_PHYS_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const PAGE_TABLE_PHYS_MASK: usize = ((1usize << 48) - 1) & !(PAGE_SIZE - 1);
// USER_ROOT_LEVEL 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const USER_ROOT_LEVEL: usize = 2;
// PTE_VALID 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_VALID: usize = 1 << 0;
// PTE_DIRTY 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_DIRTY: usize = 1 << 1;
// PTE_PLV_USER 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_PLV_USER: usize = 3 << 2;
// PTE_CACHE_COHERENT 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_CACHE_COHERENT: usize = 1 << 4;
// PTE_PRESENT 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_PRESENT: usize = 1 << 7;
// PTE_WRITE 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_WRITE: usize = 1 << 8;
// PTE_MODIFIED 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_MODIFIED: usize = 1 << 9;
// PTE_COW 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_COW: usize = 1 << 11;
// PTE_PLV_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const PTE_PLV_MASK: usize = 3 << 2;
// PTE_NO_READ 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_NO_READ: usize = 1usize << 61;
// PTE_NO_EXEC 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_NO_EXEC: usize = 1usize << 62;
// COW_FRAME_REFCOUNT_SLOTS 固定长度或数量边界，相关检查统一引用这个约束。
const COW_FRAME_REFCOUNT_SLOTS: usize = 8192;
// RECYCLED_USER_FRAME_SLOTS 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const RECYCLED_USER_FRAME_SLOTS: usize = 8192;
// CRMD_DA 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const CRMD_DA: usize = 1 << 3;
// CRMD_PG 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const CRMD_PG: usize = 1 << 4;
// PWCTL0_VALUE 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const PWCTL0_VALUE: usize = PAGE_SHIFT
    | (PAGE_TABLE_BITS << 5)
    | ((PAGE_SHIFT + PAGE_TABLE_BITS) << 10)
    | (PAGE_TABLE_BITS << 15);
// PWCTL1_ENABLE_PTW 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const PWCTL1_ENABLE_PTW: usize = 1 << 24;
// PWCTL1_VALUE 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const PWCTL1_VALUE: usize =
    (PAGE_SHIFT + PAGE_TABLE_BITS * 2) | (PAGE_TABLE_BITS << 6) | PWCTL1_ENABLE_PTW;
// DMW_PLV0 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const DMW_PLV0: usize = 1 << 0;
// DMW_MAT_COHERENT_CACHED 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const DMW_MAT_COHERENT_CACHED: usize = 1 << 4;
// LOW_DIRECT_MAP_DMW 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const LOW_DIRECT_MAP_DMW: usize = DMW_PLV0 | DMW_MAT_COHERENT_CACHED;
// UNCACHED_MMIO_DMW_VSEG 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const UNCACHED_MMIO_DMW_VSEG: usize = 8usize << 60;
// UNCACHED_MMIO_DMW 是LoongArch64 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const UNCACHED_MMIO_DMW: usize = UNCACHED_MMIO_DMW_VSEG | DMW_PLV0;

// RootPageTable 是 LoongArch64 页表管理 的状态载体，字段组合表达需要一起维护的不变量。
#[repr(align(4096))]
struct RootPageTable {
    entries: [usize; LOONGARCH_ROOT_ENTRIES],
}

// KERNEL_ROOT_TABLE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut KERNEL_ROOT_TABLE: RootPageTable = RootPageTable {
    entries: [0; LOONGARCH_ROOT_ENTRIES],
};
// ACTIVE_USER_FRAME_ALLOCATOR 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static ACTIVE_USER_FRAME_ALLOCATOR: AtomicUsize = AtomicUsize::new(0);

macro_rules! cow_refcount_slots {
    () => {
        [const { AtomicUsize::new(0) }; COW_FRAME_REFCOUNT_SLOTS]
    };
}

macro_rules! recycled_user_frame_slots {
    () => {
        [const { AtomicUsize::new(0) }; RECYCLED_USER_FRAME_SLOTS]
    };
}

// COW_FRAME_ADDRESS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static COW_FRAME_ADDRESS: [AtomicUsize; COW_FRAME_REFCOUNT_SLOTS] = cow_refcount_slots!();
// COW_FRAME_REFS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static COW_FRAME_REFS: [AtomicUsize; COW_FRAME_REFCOUNT_SLOTS] = cow_refcount_slots!();
// RECYCLED_USER_FRAMES 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static RECYCLED_USER_FRAMES: [AtomicUsize; RECYCLED_USER_FRAME_SLOTS] =
    recycled_user_frame_slots!();

// 引入 hardware 子模块，将hardware 相关逻辑从当前入口拆开。
mod hardware;
// 引入 pte 子模块，将pte 相关逻辑从当前入口拆开。
mod pte;
// 引入 user_memory 子模块，将user_memory 相关逻辑从当前入口拆开。
mod user_memory;

use self::hardware::{
    apply_user_root, clear_kernel_root_table, current_instruction, current_stack,
    flush_tlb_after_user_mapping,
};
#[cfg(target_arch = "loongarch64")]
use self::hardware::{
    configure_page_walker, enable_paged_translation, flush_tlb, install_direct_map_windows,
    read_pgdl, write_pgdh, write_pgdl,
};
use self::pte::{
    cow_shared_flags, leaf_pte, level0_index, level1_index, level_index, low_direct_map_contains,
    min_usize, protected_user_pte_flags, pte_is_cow, pte_is_leaf, pte_phys, root_index, table_pte,
    user_pte_flags,
};

pub use user_memory::{
    active_user_root, clone_active_user_root, release_user_root_cow_refs, switch_to_user_root,
    ActiveUserMemory,
};

// 汇总 LoongArch64 页表管理 当前是否可用以及阻塞原因，启动流程据此决定是否启用该能力。
pub const fn readiness() -> HardwareReadiness {
    HardwareReadiness::NotReady(ReadinessReason::PageTableRootMissing)
}

// 访问 uncached mmio address 寄存器，集中处理 volatile 读写和偏移计算。
pub(super) const fn uncached_mmio_address(physical: usize) -> usize {
    #[cfg(target_arch = "loongarch64")]
    {
        UNCACHED_MMIO_DMW_VSEG | physical
    }
    #[cfg(not(target_arch = "loongarch64"))]
    {
        physical
    }
}

// 计算或更新 activate kernel address space，保持页对齐、权限位和地址边界一致。
pub fn activate_kernel_address_space(
    request: KernelMmuRequest,
    mode: BoundaryMode,
) -> KernelMmuState {
    match validate_root(request) {
        Ok(root) => match mode {
            BoundaryMode::Inspect => KernelMmuState::Planned(root),
            BoundaryMode::Prepare => prepare_root(root),
            BoundaryMode::ApplyUnsafe => apply_root(root),
        },
        Err(blocker) => KernelMmuState::NotReady(blocker),
    }
}

// 计算或更新 prepare user address space，保持页对齐、权限位和地址边界一致。
pub fn prepare_user_address_space(
    frames: &mut BootFrameAllocator,
    load: UserAddressSpaceLoadPlan<'_>,
    mode: BoundaryMode,
) -> UserMmuState {
    match validate_user_load(&load) {
        Ok(()) => match mode {
            BoundaryMode::Inspect => UserMmuState::Planned(load.address_space()),
            BoundaryMode::Prepare => materialize_user_root(frames, load, false),
            BoundaryMode::ApplyUnsafe => materialize_user_root(frames, load, true),
        },
        Err(blocker) => UserMmuState::NotReady(blocker),
    }
}

// 校验 root，提前拒绝越界、空指针或不受支持的组合。
fn validate_root(request: KernelMmuRequest) -> Result<PageTableRoot, KernelMmuBlocker> {
    let image = request.layout().image();
    if !low_direct_map_contains(image.start())
        || !low_direct_map_contains(image.end().saturating_sub(1))
    {
        return Err(KernelMmuBlocker::KernelImageOutsideIdentityWindow);
    }

    let trap_vector = match request.trap_vector() {
        Some(vector) => vector,
        None => return Err(KernelMmuBlocker::TrapVectorMissing),
    };

    if !low_direct_map_contains(trap_vector.address()) {
        return Err(KernelMmuBlocker::TrapVectorUnmapped);
    }
    if !low_direct_map_contains(current_instruction()) {
        return Err(KernelMmuBlocker::CurrentInstructionUnmapped);
    }
    if !low_direct_map_contains(current_stack()) {
        return Err(KernelMmuBlocker::CurrentStackUnmapped);
    }

    let frame =
        PhysFrame::new(root_table_address()).map_err(|_| KernelMmuBlocker::PageTableRootInvalid)?;
    Ok(PageTableRoot::new(frame))
}

// prepare_root 是 LoongArch64 页表管理 的辅助函数，负责 prepare root 相关的状态更新或结果计算。
fn prepare_root(root: PageTableRoot) -> KernelMmuState {
    unsafe {
        clear_kernel_root_table();
    }

    KernelMmuState::Prepared(root)
}

// apply_root 是 LoongArch64 页表管理 的辅助函数，负责 apply root 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
fn apply_root(root: PageTableRoot) -> KernelMmuState {
    unsafe {
        clear_kernel_root_table();
        configure_page_walker();
        write_pgdl(root.frame().start());
        write_pgdh(root.frame().start());
        install_direct_map_windows();
        enable_paged_translation();
        flush_tlb();
    }

    KernelMmuState::Applied(root)
}

// apply_root 是 LoongArch64 页表管理 的辅助函数，负责 apply root 相关的状态更新或结果计算。
#[cfg(not(target_arch = "loongarch64"))]
fn apply_root(_root: PageTableRoot) -> KernelMmuState {
    KernelMmuState::Unsupported(
        crate::arch::contract::KernelMmuUnsupported::HardwareExecutionNotVerified,
    )
}

// 校验 user load，提前拒绝越界、空指针或不受支持的组合。
fn validate_user_load(load: &UserAddressSpaceLoadPlan<'_>) -> Result<(), UserMmuBlocker> {
    let plan = load.address_space();
    if !low_direct_map_contains(plan.kernel_globals().image().start())
        || !low_direct_map_contains(plan.kernel_globals().image().end().saturating_sub(1))
    {
        return Err(UserMmuBlocker::KernelMappingsMissing);
    }
    if plan.entry().value() >= USER_TOP || plan.initial_stack_pointer() > USER_TOP {
        return Err(UserMmuBlocker::Permissions(
            UserMemoryBlocker::EntryOutsideUserRange,
        ));
    }
    if plan.stack().end() > USER_TOP {
        return Err(UserMmuBlocker::Permissions(
            UserMemoryBlocker::RegionOutsideUserRange,
        ));
    }

    validate_page_aligned_region(plan.stack())?;
    validate_stack_init_pages(load)?;

    let segments = load.segments();
    let mut index = 0usize;
    while index < segments.len() {
        let segment = match segments.get(index) {
            Some(segment) => segment,
            None => {
                return Err(UserMmuBlocker::Permissions(
                    UserMemoryBlocker::UserPayloadMissing,
                ));
            }
        };
        validate_page_aligned_region(segment.region())?;
        if segment.region().end() > USER_TOP {
            return Err(UserMmuBlocker::Permissions(
                UserMemoryBlocker::RegionOutsideUserRange,
            ));
        }
        index += 1;
    }

    Ok(())
}

// 校验 single page region，提前拒绝越界、空指针或不受支持的组合。
fn validate_single_page_region(region: UserMemoryRegion) -> Result<(), UserMmuBlocker> {
    if region.byte_len() != PAGE_SIZE {
        Err(UserMmuBlocker::Permissions(
            UserMemoryBlocker::RegionNotSinglePage,
        ))
    } else {
        Ok(())
    }
}

// 校验 stack init pages，提前拒绝越界、空指针或不受支持的组合。
fn validate_stack_init_pages(load: &UserAddressSpaceLoadPlan<'_>) -> Result<(), UserMmuBlocker> {
    let stack = load.stack_region();
    let init_pages = load.stack_init_pages();
    if init_pages.len() == 0 {
        return Err(UserMmuBlocker::Permissions(
            UserMemoryBlocker::StackPointerOutsideStack,
        ));
    }

    let mut index = 0usize;
    while index < init_pages.len() {
        let init = match init_pages.get(index) {
            Some(init) => init,
            None => {
                return Err(UserMmuBlocker::Permissions(
                    UserMemoryBlocker::UserPayloadMissing,
                ));
            }
        };
        validate_single_page_region(init.region())?;
        if !stack.covers(init.region()) {
            return Err(UserMmuBlocker::Permissions(
                UserMemoryBlocker::StackPointerOutsideStack,
            ));
        }
        index += 1;
    }

    Ok(())
}

// 校验 page aligned region，提前拒绝越界、空指针或不受支持的组合。
fn validate_page_aligned_region(region: UserMemoryRegion) -> Result<(), UserMmuBlocker> {
    if region.byte_len() == 0 || region.start() % PAGE_SIZE != 0 || region.end() % PAGE_SIZE != 0 {
        Err(UserMmuBlocker::Permissions(
            UserMemoryBlocker::RegionNotSinglePage,
        ))
    } else {
        Ok(())
    }
}

// materialize_user_root 是 LoongArch64 页表管理 的辅助函数，负责 materialize user root 相关的状态更新或结果计算。
fn materialize_user_root(
    frames: &mut BootFrameAllocator,
    load: UserAddressSpaceLoadPlan<'_>,
    apply: bool,
) -> UserMmuState {
    let plan = load.address_space();
    let root_frame = match alloc_frame(frames) {
        Ok(frame) => frame,
        Err(blocker) => return UserMmuState::NotReady(blocker),
    };

    unsafe {
        zero_frame(root_frame);
    }

    let mut mapped_regions = UserMappedRegionSet::empty();
    if let Err(blocker) =
        unsafe { materialize_load_segments(frames, root_frame, &load, &mut mapped_regions) }
    {
        release_user_root_cow_refs(PageTableRoot::new(root_frame));
        return UserMmuState::NotReady(blocker);
    }
    if let Err(blocker) =
        unsafe { materialize_stack_pages(frames, root_frame, &load, &mut mapped_regions) }
    {
        release_user_root_cow_refs(PageTableRoot::new(root_frame));
        return UserMmuState::NotReady(blocker);
    }

    let root = PageTableRoot::new(root_frame);
    let address_space = match UserAddressSpace::new(plan, root, mapped_regions) {
        Ok(address_space) => address_space,
        Err(blocker) => {
            release_user_root_cow_refs(root);
            return UserMmuState::NotReady(UserMmuBlocker::Permissions(blocker));
        }
    };

    if apply {
        if unsafe { apply_user_root(root) } {
            install_active_user_allocator(frames);
            UserMmuState::Applied(address_space)
        } else {
            UserMmuState::Unsupported(
                crate::arch::contract::UserMmuUnsupported::HardwareExecutionNotVerified,
            )
        }
    } else {
        UserMmuState::Prepared(address_space)
    }
}

// install_active_user_allocator 是 LoongArch64 页表管理 的辅助函数，负责 install active user allocator 相关的状态更新或结果计算。
fn install_active_user_allocator(frames: &mut BootFrameAllocator) {
    ACTIVE_USER_FRAME_ALLOCATOR.store(
        frames as *mut BootFrameAllocator as usize,
        Ordering::Release,
    );
}

// 为 frame 预留资源，容量不足时不修改已有状态。
fn alloc_frame(frames: &mut BootFrameAllocator) -> Result<PhysFrame, UserMmuBlocker> {
    alloc_user_frame(frames).map_err(UserMmuBlocker::FrameAllocator)
}

// materialize_load_segments 是 LoongArch64 页表管理 的辅助函数，负责 materialize load segments 相关的状态更新或结果计算。
unsafe fn materialize_load_segments(
    frames: &mut BootFrameAllocator,
    root_frame: PhysFrame,
    load: &UserAddressSpaceLoadPlan<'_>,
    mapped_regions: &mut UserMappedRegionSet,
) -> Result<(), UserMmuBlocker> {
    let segments = load.segments();
    let mut segment_index = 0usize;
    while segment_index < segments.len() {
        let segment = match segments.get(segment_index) {
            Some(segment) => segment,
            None => {
                return Err(UserMmuBlocker::Permissions(
                    UserMemoryBlocker::UserPayloadMissing,
                ));
            }
        };
        materialize_segment_pages(frames, root_frame, load.source(), segment)?;
        mapped_regions
            .push(segment.region())
            .map_err(UserMmuBlocker::Permissions)?;
        segment_index += 1;
    }

    Ok(())
}

// 计算或更新 materialize segment pages，保持页对齐、权限位和地址边界一致。
unsafe fn materialize_segment_pages(
    frames: &mut BootFrameAllocator,
    root_frame: PhysFrame,
    source: &[u8],
    segment: UserLoadSegment,
) -> Result<(), UserMmuBlocker> {
    let mut page_start = segment.region().start();
    while page_start < segment.region().end() {
        let data_frame = alloc_frame(frames)?;
        zero_frame(data_frame);
        if let Some(copy) = segment
            .page_copy(page_start)
            .map_err(UserMmuBlocker::Permissions)?
        {
            let source_end =
                copy.source_offset()
                    .checked_add(copy.len())
                    .ok_or(UserMmuBlocker::Permissions(
                        UserMemoryBlocker::PayloadRangeOutsideSource,
                    ))?;
            if source_end > source.len() {
                return Err(UserMmuBlocker::Permissions(
                    UserMemoryBlocker::PayloadRangeOutsideSource,
                ));
            }
            copy_source_bytes(
                data_frame,
                copy.destination_offset(),
                &source[copy.source_offset()..source_end],
            )?;
        }

        let page_region =
            UserMemoryRegion::new(page_start, page_start + PAGE_SIZE, segment.permissions())
                .map_err(UserMmuBlocker::Permissions)?;
        map_user_page_allocating(frames, root_frame, page_region, data_frame)?;
        page_start += PAGE_SIZE;
    }

    Ok(())
}

// 计算或更新 materialize stack pages，保持页对齐、权限位和地址边界一致。
unsafe fn materialize_stack_pages(
    frames: &mut BootFrameAllocator,
    root_frame: PhysFrame,
    load: &UserAddressSpaceLoadPlan<'_>,
    mapped_regions: &mut UserMappedRegionSet,
) -> Result<(), UserMmuBlocker> {
    let stack = load.stack_region();
    let stack_init = load.stack_init_pages();
    let mut index = 0usize;
    while index < stack_init.len() {
        let init = match stack_init.get(index) {
            Some(init) => init,
            None => {
                return Err(UserMmuBlocker::Permissions(
                    UserMemoryBlocker::UserPayloadMissing,
                ));
            }
        };
        let data_frame = alloc_frame(frames)?;
        zero_frame(data_frame);
        copy_page_bytes(data_frame, init.bytes_ref());
        map_user_page_allocating(frames, root_frame, init.region(), data_frame)?;
        index += 1;
    }

    mapped_regions
        .push(stack)
        .map_err(UserMmuBlocker::Permissions)
}

// 将 user page allocating 映射为调用方需要的错误码或状态。
unsafe fn map_user_page_allocating(
    frames: &mut BootFrameAllocator,
    root_frame: PhysFrame,
    region: UserMemoryRegion,
    data_frame: PhysFrame,
) -> Result<(), UserMmuBlocker> {
    let root = root_frame.start() as *mut usize;
    let virtual_address = region.start();
    let l1 = ensure_table(frames, root.add(root_index(virtual_address)))?;
    let l0 = ensure_table(frames, l1.add(level1_index(virtual_address)))?;
    let entry = l0.add(level0_index(virtual_address));
    if entry.read() != 0 {
        return Err(UserMmuBlocker::Permissions(
            UserMemoryBlocker::OverlappingRegions,
        ));
    }

    entry.write(leaf_pte(
        data_frame.start(),
        user_pte_flags(region.permissions()),
    ));
    Ok(())
}

// 确认 table 的前置条件已经满足，失败时保持现有状态不变。
unsafe fn ensure_table(
    frames: &mut BootFrameAllocator,
    entry: *mut usize,
) -> Result<*mut usize, UserMmuBlocker> {
    let raw = entry.read();
    if raw == 0 {
        let frame = alloc_frame(frames)?;
        zero_frame(frame);
        entry.write(table_pte(frame.start()));
        Ok(frame.start() as *mut usize)
    } else if pte_is_leaf(raw) {
        Err(UserMmuBlocker::Permissions(
            UserMemoryBlocker::KernelMappingsMissing,
        ))
    } else {
        Ok(pte_phys(raw) as *mut usize)
    }
}

// zero_frame 是 LoongArch64 页表管理 的辅助函数，负责 zero frame 相关的状态更新或结果计算。
unsafe fn zero_frame(frame: PhysFrame) {
    let words = frame.start() as *mut usize;
    let mut index = 0usize;
    while index < LOONGARCH_ROOT_ENTRIES {
        words.add(index).write(0);
        index += 1;
    }
}

// 在用户空间和内核缓冲之间复制 page bytes，所有访问都经过地址边界校验。
unsafe fn copy_page_bytes(frame: PhysFrame, bytes: &[u8; PAGE_SIZE]) {
    let target = frame.start() as *mut u8;
    let mut index = 0usize;
    while index < PAGE_SIZE {
        target.add(index).write(bytes[index]);
        index += 1;
    }
}

// 在用户空间和内核缓冲之间复制 source bytes，所有访问都经过地址边界校验。
unsafe fn copy_source_bytes(
    frame: PhysFrame,
    destination_offset: usize,
    bytes: &[u8],
) -> Result<(), UserMmuBlocker> {
    let end = destination_offset
        .checked_add(bytes.len())
        .ok_or(UserMmuBlocker::Permissions(
            UserMemoryBlocker::PayloadRangeOutsideSource,
        ))?;
    if end > PAGE_SIZE {
        return Err(UserMmuBlocker::Permissions(
            UserMemoryBlocker::PayloadRangeOutsideSource,
        ));
    }

    let target = (frame.start() + destination_offset) as *mut u8;
    let mut index = 0usize;
    while index < bytes.len() {
        target.add(index).write(bytes[index]);
        index += 1;
    }
    Ok(())
}

// 释放 user table cow refs 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
unsafe fn release_user_table_cow_refs(table: *mut usize, level: usize) {
    let mut index = 0usize;
    while index < LOONGARCH_ROOT_ENTRIES {
        let entry = table.add(index);
        let raw = entry.read_volatile();
        if raw != 0 {
            if pte_is_leaf(raw) {
                if level == 0 && raw & PTE_PLV_MASK == PTE_PLV_USER {
                    release_user_leaf_mapping(raw);
                    entry.write_volatile(0);
                }
            } else if level > 0 {
                release_user_table_cow_refs(pte_phys(raw) as *mut usize, level - 1);
                recycle_user_frame_start(pte_phys(raw));
                entry.write_volatile(0);
            }
        }
        index += 1;
    }
}

// clone_user_table 是 LoongArch64 页表管理 的辅助函数，负责 clone user table 相关的状态更新或结果计算。
unsafe fn clone_user_table(
    frames: &mut BootFrameAllocator,
    source_table: *mut usize,
    destination_root: PhysFrame,
    level: usize,
    prefix: usize,
) -> Result<(), UserMapError> {
    let mut index = 0usize;
    while index < LOONGARCH_ROOT_ENTRIES {
        let source_entry = source_table.add(index);
        let raw = source_entry.read_volatile();
        if raw != 0 {
            let virtual_address = prefix | (index << (PAGE_SHIFT + level * PAGE_TABLE_BITS));
            if pte_is_leaf(raw) {
                if level != 0 || raw & PTE_PLV_MASK != PTE_PLV_USER || virtual_address >= USER_TOP {
                    return Err(UserMapError::Unsupported);
                }
                clone_user_leaf(frames, source_entry, destination_root, virtual_address)?;
            } else if level > 0 {
                clone_user_table(
                    frames,
                    pte_phys(raw) as *mut usize,
                    destination_root,
                    level - 1,
                    virtual_address,
                )?;
            }
        }
        index += 1;
    }
    Ok(())
}

// clone_user_leaf 是 LoongArch64 页表管理 的辅助函数，负责 clone user leaf 相关的状态更新或结果计算。
unsafe fn clone_user_leaf(
    frames: &mut BootFrameAllocator,
    source_entry: *mut usize,
    destination_root: PhysFrame,
    virtual_address: usize,
) -> Result<(), UserMapError> {
    let source_pte = source_entry.read_volatile();
    let frame_start = pte_phys(source_pte);
    cow_retain_for_fork(frame_start)?;
    let flags = cow_shared_flags(source_pte);
    if !pte_is_cow(source_pte) {
        source_entry.write_volatile(leaf_pte(frame_start, flags));
    }
    let result = map_user_page_raw_flags(
        frames,
        destination_root,
        virtual_address,
        PhysFrame::new(frame_start).map_err(|_| UserMapError::NotReady)?,
        flags,
    );
    if result.is_err() {
        cow_release_frame(frame_start);
    }
    result
}

// 将 user page raw flags 映射为调用方需要的错误码或状态。
unsafe fn map_user_page_raw_flags(
    frames: &mut BootFrameAllocator,
    root: PhysFrame,
    virtual_address: usize,
    data_frame: PhysFrame,
    flags: usize,
) -> Result<(), UserMapError> {
    let root_table = root.start() as *mut usize;
    let l1 = ensure_table(frames, root_table.add(root_index(virtual_address)))
        .map_err(user_mmu_blocker_to_map)?;
    let l0 = ensure_table(frames, l1.add(level1_index(virtual_address)))
        .map_err(user_mmu_blocker_to_map)?;
    let entry = l0.add(level0_index(virtual_address));
    if entry.read_volatile() != 0 {
        return Err(UserMapError::AlreadyMapped);
    }
    entry.write_volatile(leaf_pte(data_frame.start(), flags));
    Ok(())
}

// 在用户空间和内核缓冲之间复制 frame bytes，所有访问都经过地址边界校验。
unsafe fn copy_frame_bytes(destination: PhysFrame, source: usize) {
    let target = destination.start() as *mut u8;
    let source = source as *const u8;
    let mut index = 0usize;
    while index < PAGE_SIZE {
        target.add(index).write(source.add(index).read());
        index += 1;
    }
}

// cow_retain_for_fork 是 LoongArch64 页表管理 的辅助函数，负责 cow retain for fork 相关的状态更新或结果计算。
fn cow_retain_for_fork(frame_start: usize) -> Result<(), UserMapError> {
    let mut index = 0usize;
    while index < COW_FRAME_REFCOUNT_SLOTS {
        let address = COW_FRAME_ADDRESS[index].load(Ordering::Acquire);
        if address == frame_start {
            COW_FRAME_REFS[index].fetch_add(1, Ordering::AcqRel);
            return Ok(());
        }
        if address == 0
            && COW_FRAME_ADDRESS[index]
                .compare_exchange(0, frame_start, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            COW_FRAME_REFS[index].store(2, Ordering::Release);
            return Ok(());
        }
        index += 1;
    }
    Err(UserMapError::FrameExhausted)
}

// 释放 user leaf mapping 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn release_user_leaf_mapping(pte: usize) {
    if pte_is_cow(pte) {
        cow_release_frame(pte_phys(pte));
    } else {
        recycle_user_frame_start(pte_phys(pte));
    }
}

// cow_release_frame 是 LoongArch64 页表管理 的辅助函数，负责 cow release frame 相关的状态更新或结果计算。
fn cow_release_frame(frame_start: usize) {
    let mut index = 0usize;
    while index < COW_FRAME_REFCOUNT_SLOTS {
        if COW_FRAME_ADDRESS[index].load(Ordering::Acquire) == frame_start {
            let refs = COW_FRAME_REFS[index].load(Ordering::Acquire);
            if refs <= 1 {
                COW_FRAME_REFS[index].store(0, Ordering::Release);
                COW_FRAME_ADDRESS[index].store(0, Ordering::Release);
                recycle_user_frame_start(frame_start);
            } else {
                COW_FRAME_REFS[index].store(refs - 1, Ordering::Release);
            }
            return;
        }
        index += 1;
    }
}

// 为 user frame 预留资源，容量不足时不修改已有状态。
fn alloc_user_frame(frames: &mut BootFrameAllocator) -> Result<PhysFrame, FrameAllocError> {
    match take_recycled_user_frame() {
        Some(frame) => Ok(frame),
        None => frames.allocate(),
    }
}

// 从当前状态中取出 recycled user frame，并恢复缓冲区或队列的不变量。
fn take_recycled_user_frame() -> Option<PhysFrame> {
    let mut index = 0usize;
    while index < RECYCLED_USER_FRAME_SLOTS {
        let start = RECYCLED_USER_FRAMES[index].swap(0, Ordering::AcqRel);
        if start != 0 {
            if let Ok(frame) = PhysFrame::new(start) {
                return Some(frame);
            }
        }
        index += 1;
    }
    None
}

// recycle_user_frame 是 LoongArch64 页表管理 的辅助函数，负责 recycle user frame 相关的状态更新或结果计算。
fn recycle_user_frame(frame: PhysFrame) {
    recycle_user_frame_start(frame.start());
}

// recycle_user_frame_start 是 LoongArch64 页表管理 的辅助函数，负责 recycle user frame start 相关的状态更新或结果计算。
fn recycle_user_frame_start(frame_start: usize) {
    if frame_start == 0 {
        return;
    }

    let mut index = 0usize;
    while index < RECYCLED_USER_FRAME_SLOTS {
        if RECYCLED_USER_FRAMES[index]
            .compare_exchange(0, frame_start, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return;
        }
        index += 1;
    }
}

// cow_forget_frame 是 LoongArch64 页表管理 的辅助函数，负责 cow forget frame 相关的状态更新或结果计算。
fn cow_forget_frame(frame_start: usize) {
    let mut index = 0usize;
    while index < COW_FRAME_REFCOUNT_SLOTS {
        if COW_FRAME_ADDRESS[index].load(Ordering::Acquire) == frame_start {
            COW_FRAME_REFS[index].store(0, Ordering::Release);
            COW_FRAME_ADDRESS[index].store(0, Ordering::Release);
            return;
        }
        index += 1;
    }
}

// cow_frame_ref_count 是 LoongArch64 页表管理 的辅助函数，负责 cow frame ref count 相关的状态更新或结果计算。
fn cow_frame_ref_count(frame_start: usize) -> usize {
    let mut index = 0usize;
    while index < COW_FRAME_REFCOUNT_SLOTS {
        if COW_FRAME_ADDRESS[index].load(Ordering::Acquire) == frame_start {
            return COW_FRAME_REFS[index].load(Ordering::Acquire);
        }
        index += 1;
    }
    1
}

// active_user_root_start_for_map 是 LoongArch64 页表管理 的辅助函数，负责 active user root start for map 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
fn active_user_root_start_for_map() -> Result<usize, UserMapError> {
    let root = unsafe { read_pgdl() } & PAGE_TABLE_PHYS_MASK;
    if root == 0 {
        Err(UserMapError::NotReady)
    } else {
        Ok(root)
    }
}

// active_user_root_start_for_map 是 LoongArch64 页表管理 的辅助函数，负责 active user root start for map 相关的状态更新或结果计算。
#[cfg(not(target_arch = "loongarch64"))]
fn active_user_root_start_for_map() -> Result<usize, UserMapError> {
    Err(UserMapError::NotReady)
}

// active_user_root_start_for_copy 是 LoongArch64 页表管理 的辅助函数，负责 active user root start for copy 相关的状态更新或结果计算。
unsafe fn active_user_root_start_for_copy() -> Result<usize, UserCopyError> {
    active_user_root_start_for_map().map_err(|_| UserCopyError::Unsupported)
}

// 把 frame alloc error to map 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
const fn frame_alloc_error_to_map(error: FrameAllocError) -> UserMapError {
    match error {
        FrameAllocError::Exhausted => UserMapError::FrameExhausted,
        FrameAllocError::EmptyRange
        | FrameAllocError::NotReady(_)
        | FrameAllocError::UnalignedAddress => UserMapError::NotReady,
    }
}

// user_mmu_blocker_to_map 是 LoongArch64 页表管理 的辅助函数，负责 user mmu blocker to map 相关的状态更新或结果计算。
const fn user_mmu_blocker_to_map(blocker: UserMmuBlocker) -> UserMapError {
    match blocker {
        UserMmuBlocker::FrameAllocator(error) => frame_alloc_error_to_map(error),
        UserMmuBlocker::Permissions(UserMemoryBlocker::OverlappingRegions) => {
            UserMapError::AlreadyMapped
        }
        UserMmuBlocker::Permissions(_) => UserMapError::InvalidRange,
        UserMmuBlocker::KernelMappingsMissing | UserMmuBlocker::PageTableRootMissing => {
            UserMapError::NotReady
        }
    }
}

// 计算或更新 root table address，保持页对齐、权限位和地址边界一致。
fn root_table_address() -> usize {
    unsafe { core::ptr::addr_of!(KERNEL_ROOT_TABLE.entries) as *const usize as usize }
}
