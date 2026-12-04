//! RISC-V Sv39 MMU 与当前用户内存访问。
//!
//! 本模块负责构造内核根页表、根据加载器计划物化用户地址空间、切换当前页表根，
//! 并为系统调用的用户读入/写回翻译用户指针。

use core::ptr;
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

// SV39_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
#[cfg(target_arch = "riscv64")]
const SV39_MODE: usize = 8usize << 60;
// SATP_MODE_SHIFT 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const SATP_MODE_SHIFT: usize = 60;
// SATP_PPN_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const SATP_PPN_MASK: usize = (1usize << 44) - 1;
// SV39_ROOT_ENTRIES 是RISC-V 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SV39_ROOT_ENTRIES: usize = 512;
// IDENTITY_GIB 是RISC-V 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IDENTITY_GIB: usize = 1024 * 1024 * 1024;
// DEVICE_IDENTITY_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const DEVICE_IDENTITY_BASE: usize = 0x0000_0000;
// CONSOLE_MMIO_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const CONSOLE_MMIO_BASE: usize = 0x1000_0000;
// BLOCK_MMIO_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const BLOCK_MMIO_BASE: usize = 0x1000_1000;
// KERNEL_IDENTITY_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const KERNEL_IDENTITY_BASE: usize = 0x8000_0000;
// KERNEL_IDENTITY_END 是RISC-V 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KERNEL_IDENTITY_END: usize = KERNEL_IDENTITY_BASE + IDENTITY_GIB;
// USER_TOP 是RISC-V 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const USER_TOP: usize = 1usize << 38;

// PTE_V 是RISC-V 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_V: usize = 1 << 0;
// PTE_R 是RISC-V 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_R: usize = 1 << 1;
// PTE_W 是RISC-V 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_W: usize = 1 << 2;
// PTE_X 是RISC-V 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_X: usize = 1 << 3;
// PTE_U 是RISC-V 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_U: usize = 1 << 4;
// PTE_G 是RISC-V 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_G: usize = 1 << 5;
// PTE_A 是RISC-V 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_A: usize = 1 << 6;
// PTE_D 是RISC-V 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_D: usize = 1 << 7;
// PTE_COW 是RISC-V 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PTE_COW: usize = 1 << 8;
// COW_FRAME_REFCOUNT_SLOTS 固定长度或数量边界，相关检查统一引用这个约束。
const COW_FRAME_REFCOUNT_SLOTS: usize = 8192;
// RECYCLED_USER_FRAME_SLOTS 是RISC-V 页表管理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const RECYCLED_USER_FRAME_SLOTS: usize = 8192;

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

// RootPageTable 是 RISC-V 页表管理 的状态载体，字段组合表达需要一起维护的不变量。
#[repr(align(4096))]
struct RootPageTable {
    entries: [usize; SV39_ROOT_ENTRIES],
}

// KERNEL_ROOT_TABLE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut KERNEL_ROOT_TABLE: RootPageTable = RootPageTable {
    entries: [0; SV39_ROOT_ENTRIES],
};

// ACTIVE_USER_FRAME_ALLOCATOR 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static ACTIVE_USER_FRAME_ALLOCATOR: AtomicUsize = AtomicUsize::new(0);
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

#[cfg(target_arch = "riscv64")]
use self::hardware::write_satp;
use self::hardware::{apply_user_root, current_instruction, current_stack, read_satp, sfence_vma};
use self::pte::{
    cow_shared_flags, kernel_identity_window_contains, leaf_pte, level0_index, level1_index,
    level_index, min_usize, protected_user_pte_flags, pte_is_cow, pte_is_leaf,
    pte_is_protected_user_leaf, pte_phys, root_index, table_pte, user_pte_flags,
};

pub use user_memory::{
    active_user_root, clone_active_user_root, release_user_root_cow_refs, switch_to_user_root,
    ActiveUserMemory,
};

// 汇总 RISC-V 页表管理 当前是否可用以及阻塞原因，启动流程据此决定是否启用该能力。
pub const fn readiness() -> HardwareReadiness {
    HardwareReadiness::NotReady(ReadinessReason::PageTableRootMissing)
}

/// 根据边界模式验证、准备或应用内核 Sv39 根页表。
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

/// 根据 ELF/用户栈加载计划构造用户 Sv39 根页表。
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
    // 启用分页之前，确保当前 PC、栈、trap vector 和内核镜像都被恒等/全局
    // 映射覆盖。
    let image = request.layout().image();
    if !kernel_identity_window_contains(image.start())
        || !kernel_identity_window_contains(image.end().saturating_sub(1))
    {
        return Err(KernelMmuBlocker::KernelImageOutsideIdentityWindow);
    }

    let trap_vector = match request.trap_vector() {
        Some(vector) => vector,
        None => return Err(KernelMmuBlocker::TrapVectorMissing),
    };

    if !request
        .kernel_globals()
        .contains_kernel_address(trap_vector.address())
    {
        return Err(KernelMmuBlocker::TrapVectorUnmapped);
    }

    if !request
        .kernel_globals()
        .contains_kernel_address(current_instruction())
    {
        return Err(KernelMmuBlocker::CurrentInstructionUnmapped);
    }

    if !request
        .kernel_globals()
        .contains_kernel_address(current_stack())
    {
        return Err(KernelMmuBlocker::CurrentStackUnmapped);
    }

    let root_address = root_table_address();
    let frame = PhysFrame::new(root_address).map_err(|_| KernelMmuBlocker::PageTableRootInvalid)?;

    Ok(PageTableRoot::new(frame))
}

// prepare_root 是 RISC-V 页表管理 的辅助函数，负责 prepare root 相关的状态更新或结果计算。
fn prepare_root(root: PageTableRoot) -> KernelMmuState {
    unsafe {
        materialize_root_table();
    }

    KernelMmuState::Prepared(root)
}

// 校验 user load，提前拒绝越界、空指针或不受支持的组合。
fn validate_user_load(load: &UserAddressSpaceLoadPlan<'_>) -> Result<(), UserMmuBlocker> {
    // ELF 段的语义校验由加载器负责；本层只检查 Sv39 物化所需的映射约束。
    let plan = load.address_space();
    if !kernel_identity_window_contains(plan.kernel_globals().image().start())
        || !kernel_identity_window_contains(plan.kernel_globals().image().end().saturating_sub(1))
    {
        return Err(UserMmuBlocker::KernelMappingsMissing);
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

// materialize_user_root 是 RISC-V 页表管理 的辅助函数，负责 materialize user root 相关的状态更新或结果计算。
fn materialize_user_root(
    frames: &mut BootFrameAllocator,
    load: UserAddressSpaceLoadPlan<'_>,
    apply: bool,
) -> UserMmuState {
    // 使用启动期分配的页帧构造新的用户根页表。内核全局映射也会放进去，
    // 这样用户地址空间激活时 trap/syscall 代码仍然可达。
    let plan = load.address_space();
    let root_frame = match alloc_frame(frames) {
        Ok(frame) => frame,
        Err(blocker) => return UserMmuState::NotReady(blocker),
    };

    unsafe {
        zero_frame(root_frame);
        if let Err(blocker) = map_kernel_globals(frames, root_frame) {
            release_user_root_cow_refs(PageTableRoot::new(root_frame));
            return UserMmuState::NotReady(blocker);
        }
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
        install_active_user_allocator(frames);
        apply_user_root(root);
        UserMmuState::Applied(address_space)
    } else {
        UserMmuState::Prepared(address_space)
    }
}

// install_active_user_allocator 是 RISC-V 页表管理 的辅助函数，负责 install active user allocator 相关的状态更新或结果计算。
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

// materialize_load_segments 是 RISC-V 页表管理 的辅助函数，负责 materialize load segments 相关的状态更新或结果计算。
unsafe fn materialize_load_segments(
    frames: &mut BootFrameAllocator,
    root_frame: PhysFrame,
    load: &UserAddressSpaceLoadPlan<'_>,
    mapped_regions: &mut UserMappedRegionSet,
) -> Result<(), UserMmuBlocker> {
    // 将每个 PT_LOAD 段流式写入新分配的页。加载器计划提供精确的文件字节和清零范围；
    // 本层只负责把它们物化为 Sv39 映射。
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
    // The VMA covers the full stack, but only argc/argv/envp/auxv pages are
    // materialized eagerly. Remaining stack pages are demand-zeroed on fault.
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

// 将 kernel globals 映射为调用方需要的错误码或状态。
unsafe fn map_kernel_globals(
    frames: &mut BootFrameAllocator,
    root_frame: PhysFrame,
) -> Result<(), UserMmuBlocker> {
    // 用户根页表刻意包含内核恒等映射窗口，以及内核拥有的 trap、控制台、
    // 块设备路径所需的 MMIO 页。
    let root = root_frame.start() as *mut usize;

    root.add(root_index(KERNEL_IDENTITY_BASE)).write(leaf_pte(
        KERNEL_IDENTITY_BASE,
        PTE_R | PTE_W | PTE_X | PTE_G,
    ));
    map_kernel_page_allocating(
        frames,
        root_frame,
        CONSOLE_MMIO_BASE,
        CONSOLE_MMIO_BASE,
        PTE_R | PTE_W | PTE_G,
    )?;
    map_kernel_page_allocating(
        frames,
        root_frame,
        BLOCK_MMIO_BASE,
        BLOCK_MMIO_BASE,
        PTE_R | PTE_W | PTE_G,
    )
}

// 将 kernel page allocating 映射为调用方需要的错误码或状态。
unsafe fn map_kernel_page_allocating(
    frames: &mut BootFrameAllocator,
    root_frame: PhysFrame,
    virtual_address: usize,
    physical_address: usize,
    flags: usize,
) -> Result<(), UserMmuBlocker> {
    let root = root_frame.start() as *mut usize;
    let l1 = ensure_table(frames, root.add(root_index(virtual_address)))?;
    let l0 = ensure_table(frames, l1.add(level1_index(virtual_address)))?;
    let entry = l0.add(level0_index(virtual_address));
    if entry.read() & PTE_V != 0 {
        return Err(UserMmuBlocker::Permissions(
            UserMemoryBlocker::OverlappingRegions,
        ));
    }
    entry.write(leaf_pte(physical_address, flags));
    Ok(())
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
    if entry.read() & PTE_V != 0 {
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
    let pte = entry.read();
    if pte & PTE_V == 0 {
        let frame = alloc_frame(frames)?;
        zero_frame(frame);
        entry.write(table_pte(frame.start()));
        Ok(frame.start() as *mut usize)
    } else if pte_is_leaf(pte) {
        Err(UserMmuBlocker::Permissions(
            UserMemoryBlocker::KernelMappingsMissing,
        ))
    } else {
        Ok(pte_phys(pte) as *mut usize)
    }
}

// zero_frame 是 RISC-V 页表管理 的辅助函数，负责 zero frame 相关的状态更新或结果计算。
unsafe fn zero_frame(frame: PhysFrame) {
    let words = frame.start() as *mut usize;
    for index in 0..SV39_ROOT_ENTRIES {
        words.add(index).write(0);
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
    while index < SV39_ROOT_ENTRIES {
        let entry = table.add(index);
        let raw = entry.read_volatile();
        if raw & PTE_V != 0 {
            if pte_is_leaf(raw) || pte_is_protected_user_leaf(raw, level) {
                if level == 0 && raw & PTE_U != 0 {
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

// clone_user_table 是 RISC-V 页表管理 的辅助函数，负责 clone user table 相关的状态更新或结果计算。
unsafe fn clone_user_table(
    frames: &mut BootFrameAllocator,
    source_table: *mut usize,
    destination_root: PhysFrame,
    level: usize,
    prefix: usize,
) -> Result<(), UserMapError> {
    let mut index = 0usize;
    while index < SV39_ROOT_ENTRIES {
        let source_entry = source_table.add(index);
        let entry = source_entry.read_volatile();
        if entry & PTE_V != 0 {
            let virtual_prefix = prefix | (index << (12 + level * 9));
            if pte_is_leaf(entry) || pte_is_protected_user_leaf(entry, level) {
                if entry & PTE_U != 0 {
                    if level != 0 || virtual_prefix >= USER_TOP {
                        return Err(UserMapError::Unsupported);
                    }
                    clone_user_leaf(frames, source_entry, destination_root, virtual_prefix)?;
                }
            } else if level > 0 {
                clone_user_table(
                    frames,
                    pte_phys(entry) as *mut usize,
                    destination_root,
                    level - 1,
                    virtual_prefix,
                )?;
            }
        }
        index += 1;
    }

    Ok(())
}

// clone_user_leaf 是 RISC-V 页表管理 的辅助函数，负责 clone user leaf 相关的状态更新或结果计算。
unsafe fn clone_user_leaf(
    frames: &mut BootFrameAllocator,
    source_entry: *mut usize,
    destination_root: PhysFrame,
    virtual_address: usize,
) -> Result<(), UserMapError> {
    let source_pte = source_entry.read_volatile();
    let frame_start = pte_phys(source_pte);
    cow_retain_for_fork(frame_start)?;
    let cow_flags = cow_shared_flags(source_pte);
    if source_pte & PTE_COW == 0 {
        source_entry.write_volatile(leaf_pte(frame_start, cow_flags));
    }
    let result = map_user_page_raw_flags(
        frames,
        destination_root,
        virtual_address,
        PhysFrame::new(frame_start).map_err(|_| UserMapError::NotReady)?,
        cow_flags,
    );
    if result.is_err() {
        cow_release_frame(frame_start);
    }
    result
}

// 将 user page raw flags 映射为调用方需要的错误码或状态。
unsafe fn map_user_page_raw_flags(
    frames: &mut BootFrameAllocator,
    root_frame: PhysFrame,
    virtual_address: usize,
    data_frame: PhysFrame,
    flags: usize,
) -> Result<(), UserMapError> {
    let root = root_frame.start() as *mut usize;
    let l1 = ensure_table(frames, root.add(root_index(virtual_address)))
        .map_err(user_mmu_blocker_to_map)?;
    let l0 = ensure_table(frames, l1.add(level1_index(virtual_address)))
        .map_err(user_mmu_blocker_to_map)?;
    let entry = l0.add(level0_index(virtual_address));
    if entry.read() & PTE_V != 0 {
        return Err(UserMapError::AlreadyMapped);
    }

    entry.write(leaf_pte(data_frame.start(), flags));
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

// cow_retain_for_fork 是 RISC-V 页表管理 的辅助函数，负责 cow retain for fork 相关的状态更新或结果计算。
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

// cow_release_frame 是 RISC-V 页表管理 的辅助函数，负责 cow release frame 相关的状态更新或结果计算。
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

// recycle_user_frame 是 RISC-V 页表管理 的辅助函数，负责 recycle user frame 相关的状态更新或结果计算。
fn recycle_user_frame(frame: PhysFrame) {
    recycle_user_frame_start(frame.start());
}

// recycle_user_frame_start 是 RISC-V 页表管理 的辅助函数，负责 recycle user frame start 相关的状态更新或结果计算。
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

// cow_forget_frame 是 RISC-V 页表管理 的辅助函数，负责 cow forget frame 相关的状态更新或结果计算。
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

// cow_frame_ref_count 是 RISC-V 页表管理 的辅助函数，负责 cow frame ref count 相关的状态更新或结果计算。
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

// 把 frame alloc error to map 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
const fn frame_alloc_error_to_map(error: FrameAllocError) -> UserMapError {
    match error {
        FrameAllocError::Exhausted => UserMapError::FrameExhausted,
        FrameAllocError::EmptyRange
        | FrameAllocError::NotReady(_)
        | FrameAllocError::UnalignedAddress => UserMapError::NotReady,
    }
}

// user_memory_blocker_to_map 是 RISC-V 页表管理 的辅助函数，负责 user memory blocker to map 相关的状态更新或结果计算。
const fn user_memory_blocker_to_map(blocker: UserMemoryBlocker) -> UserMapError {
    match blocker {
        UserMemoryBlocker::AddressOverflow => UserMapError::AddressOverflow,
        UserMemoryBlocker::FrameAllocator(error) => frame_alloc_error_to_map(error),
        UserMemoryBlocker::OverlappingRegions => UserMapError::AlreadyMapped,
        UserMemoryBlocker::EmptyRegion
        | UserMemoryBlocker::EntryOutsideText
        | UserMemoryBlocker::EntryOutsideUserRange
        | UserMemoryBlocker::InvalidSegmentPermissions
        | UserMemoryBlocker::InvalidSegmentSize
        | UserMemoryBlocker::InvalidStackPermissions
        | UserMemoryBlocker::InvalidTextPermissions
        | UserMemoryBlocker::KernelMappingsMissing
        | UserMemoryBlocker::KernelRangeViolation
        | UserMemoryBlocker::PageTableRootMissing
        | UserMemoryBlocker::PayloadRangeOutsideSource
        | UserMemoryBlocker::RegionOutsideUserRange
        | UserMemoryBlocker::RegionNotSinglePage
        | UserMemoryBlocker::StackPointerOutsideStack
        | UserMemoryBlocker::TooManyMappedRegions
        | UserMemoryBlocker::TooManyStackInitPages
        | UserMemoryBlocker::TooManyUserSegments
        | UserMemoryBlocker::UnalignedEntry
        | UserMemoryBlocker::UnalignedRegion
        | UserMemoryBlocker::UserPayloadMissing => UserMapError::InvalidRange,
    }
}

// user_mmu_blocker_to_map 是 RISC-V 页表管理 的辅助函数，负责 user mmu blocker to map 相关的状态更新或结果计算。
const fn user_mmu_blocker_to_map(blocker: UserMmuBlocker) -> UserMapError {
    match blocker {
        UserMmuBlocker::FrameAllocator(error) => frame_alloc_error_to_map(error),
        UserMmuBlocker::KernelMappingsMissing | UserMmuBlocker::PageTableRootMissing => {
            UserMapError::NotReady
        }
        UserMmuBlocker::Permissions(blocker) => user_memory_blocker_to_map(blocker),
    }
}

// apply_root 是 RISC-V 页表管理 的辅助函数，负责 apply root 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
fn apply_root(root: PageTableRoot) -> KernelMmuState {
    // `satp` 同时包含 Sv39 模式位和根页表物理页号。`sfence.vma` 用于刷新翻译缓存。
    unsafe {
        materialize_root_table();
        write_satp(SV39_MODE | (root.frame().start() >> 12));
        sfence_vma();
    }

    KernelMmuState::Applied(root)
}

// apply_root 是 RISC-V 页表管理 的辅助函数，负责 apply root 相关的状态更新或结果计算。
#[cfg(not(target_arch = "riscv64"))]
fn apply_root(_root: PageTableRoot) -> KernelMmuState {
    KernelMmuState::Unsupported(
        crate::arch::contract::KernelMmuUnsupported::HardwareExecutionNotVerified,
    )
}

// materialize_root_table 是 RISC-V 页表管理 的辅助函数，负责 materialize root table 相关的状态更新或结果计算。
unsafe fn materialize_root_table() {
    // 激活期间会原地重建内核根页表。QEMU 设备窗口和内核镜像窗口使用大页恒等映射。
    let entries = ptr::addr_of_mut!(KERNEL_ROOT_TABLE.entries) as *mut usize;

    for index in 0..SV39_ROOT_ENTRIES {
        entries.add(index).write(0);
    }

    entries
        .add(root_index(DEVICE_IDENTITY_BASE))
        .write(leaf_pte(DEVICE_IDENTITY_BASE, PTE_R | PTE_W | PTE_G));
    entries
        .add(root_index(KERNEL_IDENTITY_BASE))
        .write(leaf_pte(
            KERNEL_IDENTITY_BASE,
            PTE_R | PTE_W | PTE_X | PTE_G,
        ));
}

// 计算或更新 root table address，保持页对齐、权限位和地址边界一致。
fn root_table_address() -> usize {
    ptr::addr_of!(KERNEL_ROOT_TABLE) as usize
}
