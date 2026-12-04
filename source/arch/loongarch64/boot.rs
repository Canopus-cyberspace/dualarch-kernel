use crate::arch::contract::{
    fdt, Architecture, BootInitBlocker, BootInitPath, BspServices, BspSnapshot,
    ContextSwitchServices, EarlyBootInfo, FatalConsole, HardwareReadiness, MmuServices,
    TimerServices, TrapServices, UserEntryServices,
};
use crate::core::mm::{BootMemory, BootMemoryBlocker, KernelLayout, PhysRange, PAGE_SIZE};

// QEMU_VIRT_HIGH_RAM_START 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const QEMU_VIRT_HIGH_RAM_START: usize = 0x9000_0000;
// QEMU_VIRT_MIN_HIGH_RAM_END 固定长度或数量边界，相关检查统一引用这个约束。
const QEMU_VIRT_MIN_HIGH_RAM_END: usize = 0xc000_0000;

// early_boot_info 是 内核核心代码 的辅助函数，负责 early boot info 相关的状态更新或结果计算。
pub fn early_boot_info(arg0: usize, arg1: usize) -> EarlyBootInfo {
    EarlyBootInfo::new(Architecture::LoongArch64, arg0, arg0, arg1)
}

// bsp_services 是 内核核心代码 的辅助函数，负责 bsp services 相关的状态更新或结果计算。
pub fn bsp_services(boot: EarlyBootInfo) -> BspServices {
    let snapshot = BspSnapshot::new(
        boot,
        HardwareReadiness::Ready,
        super::trap::readiness(),
        super::timer::readiness(),
        super::mmu::readiness(),
        super::user_entry::readiness(),
        super::context::readiness(),
        super::block::readiness(),
    );

    BspServices::new(
        snapshot,
        FatalConsole::new(super::console::write_fatal),
        TrapServices::new(super::trap::install_trap_vector),
        TimerServices::new(super::timer::start_timer),
        MmuServices::new(
            super::mmu::activate_kernel_address_space,
            super::mmu::prepare_user_address_space,
        ),
        UserEntryServices::new(
            super::user_entry::enter_user,
            super::user_entry::enter_user_with_trap_stack,
        ),
        ContextSwitchServices::new(
            super::context::switch_context,
            super::context::prepare_first_run_context,
        ),
        crate::arch::contract::BlockServices::new(super::block::read_sector),
        discover_boot_memory,
        discover_boot_init_path,
        super::halt::halt,
    )
}

// discover_boot_memory 是 内核核心代码 的辅助函数，负责 discover boot memory 相关的状态更新或结果计算。
pub fn discover_boot_memory(boot: EarlyBootInfo, layout: KernelLayout) -> BootMemory {
    let fdt_address = boot.firmware_arg1();
    if fdt_address == 0 {
        return qemu_virt_boot_memory(layout);
    }

    match unsafe { fdt::discover_memory(fdt_address, layout) } {
        Ok(range) => BootMemory::UsableRange(range),
        Err(blocker) => BootMemory::NotReady(blocker),
    }
}

// 处理 discover boot init path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub fn discover_boot_init_path(boot: EarlyBootInfo) -> Result<BootInitPath, BootInitBlocker> {
    let fdt_address = boot.firmware_arg1();
    if fdt_address == 0 {
        return Err(BootInitBlocker::NoBootInitPath);
    }

    unsafe { fdt::discover_boot_init_path(fdt_address) }
}

// qemu_virt_boot_memory 是 内核核心代码 的辅助函数，负责 qemu virt boot memory 相关的状态更新或结果计算。
fn qemu_virt_boot_memory(layout: KernelLayout) -> BootMemory {
    let image = layout.image();
    if image.start() < QEMU_VIRT_HIGH_RAM_START || image.end() > QEMU_VIRT_MIN_HIGH_RAM_END {
        return BootMemory::NotReady(BootMemoryBlocker::KernelImageOutsideUsableMemory);
    }

    let first_free = match image
        .end()
        .checked_add(PAGE_SIZE - 1)
        .map(|end| end & !(PAGE_SIZE - 1))
    {
        Some(first_free) if first_free < QEMU_VIRT_MIN_HIGH_RAM_END => first_free,
        _ => return BootMemory::NotReady(BootMemoryBlocker::NoUsableFramesAfterKernel),
    };

    match PhysRange::new(first_free, QEMU_VIRT_MIN_HIGH_RAM_END) {
        Ok(range) => BootMemory::UsableRange(range),
        Err(_) => BootMemory::NotReady(BootMemoryBlocker::NoUsableFramesAfterKernel),
    }
}
