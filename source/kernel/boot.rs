use core::sync::atomic::{AtomicUsize, Ordering};

use crate::arch::contract::{
    BootInitBlocker, BootInitPath, BoundaryMode, BspServices, HaltReason, KernelMmuRequest,
    BOOT_INIT_ARG_COUNT,
};
use crate::core::mm::{KernelGlobalMappings, MemoryFoundation};
use crate::kernel::exec::{drive_boot_discovered_exec, drive_boot_init_exec};

// BOOT_STAGE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static BOOT_STAGE: AtomicUsize = AtomicUsize::new(0);

// INIT_PATH_LEN 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static INIT_PATH_LEN: AtomicUsize = AtomicUsize::new(0);

// INIT_PATH_BYTES 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static INIT_PATH_BYTES: [AtomicUsize; 32] = [
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
];

// INIT_ARG_COUNT 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static INIT_ARG_COUNT: AtomicUsize = AtomicUsize::new(0);

// INIT_ARG_LEN 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static INIT_ARG_LEN: [AtomicUsize; BOOT_INIT_ARG_COUNT] = [
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
];

// INIT_ARG_BYTES 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static INIT_ARG_BYTES: [AtomicUsize; 32] = [
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
];

// kernel_start 是 内核编排层 的辅助函数，负责 kernel start 相关的状态更新或结果计算。
pub fn kernel_start(bsp: BspServices) -> ! {
    crate::core::klog::LOG.append(b"<6>dualarch: kernel start\n");
    BOOT_STAGE.store(1, Ordering::Relaxed);
    crate::official::user_output::install_user_output_writer(bsp.console_writer());
    let kernel_layout = match crate::kernel::linker::kernel_layout() {
        Ok(layout) => layout,
        Err(_) => bsp.fatal(crate::arch::contract::FatalReason::InvalidKernelImageRange),
    };

    let trap = bsp.install_trap_vector(BoundaryMode::ApplyUnsafe);
    let timer = bsp.start_timer(BoundaryMode::ApplyUnsafe);
    BOOT_STAGE.store(2, Ordering::Relaxed);
    let kernel_globals = KernelGlobalMappings::required(kernel_layout.image());
    let boot_memory = bsp.discover_boot_memory(kernel_layout);
    let mmu_request = KernelMmuRequest::new(kernel_layout, kernel_globals, trap.vector());
    let mmu = bsp.activate_kernel_mmu(mmu_request, BoundaryMode::ApplyUnsafe);
    BOOT_STAGE.store(3, Ordering::Relaxed);
    #[cfg(embedded_rootfs)]
    crate::core::klog::LOG.append(b"<6>rootfs: embedded ext4\n");
    #[cfg(not(embedded_rootfs))]
    crate::core::klog::LOG.append(b"<6>rootfs: platform block device\n");
    let mut memory = MemoryFoundation::from_kernel_mmu(kernel_globals, mmu.root(), boot_memory);
    #[cfg(embedded_rootfs)]
    let boot_init_path = BootInitPath::new(b"/init");
    #[cfg(not(embedded_rootfs))]
    let boot_init_path = bsp.discover_boot_init_path();

    if mmu.root().is_some() {
        // SAFETY: the BSP returned exclusive RAM after the kernel image;
        // the direct map is active and no user frames have been handed out.
        unsafe { crate::core::mm::buddy::install(memory.frames_mut()) };
    }

    match &boot_init_path {
        Ok(path) => {
            record_init_trace(path);
            BOOT_STAGE.store(5, Ordering::Relaxed);
        }
        Err(BootInitBlocker::NoBootInitPath) => {
            BOOT_STAGE.store(15, Ordering::Relaxed);
        }
        Err(_) => {
            BOOT_STAGE.store(14, Ordering::Relaxed);
        }
    }

    let _boot_init_exec = match boot_init_path {
        Ok(init_path) => Some(drive_boot_init_exec(bsp, &mut memory, init_path)),
        Err(BootInitBlocker::NoBootInitPath) => Some(drive_boot_discovered_exec(bsp, &mut memory)),
        Err(_) => None,
    };
    let _closure_summary = (
        bsp.snapshot(),
        boot_memory,
        trap.readiness(),
        timer.readiness(),
        mmu.readiness(),
        memory.summary(),
        _boot_init_exec,
    );

    bsp.halt(HaltReason::NoRunnableWork)
}

// record_init_trace 是 内核编排层 的辅助函数，负责 record init trace 相关的状态更新或结果计算。
fn record_init_trace(path: &BootInitPath) {
    let bytes = path.bytes();
    INIT_PATH_LEN.store(bytes.len(), Ordering::Relaxed);
    let mut i = 0usize;
    while i < bytes.len() && i < INIT_PATH_BYTES.len() * core::mem::size_of::<usize>() {
        store_packed_byte(&INIT_PATH_BYTES, i, bytes[i]);
        i += 1;
    }

    INIT_ARG_COUNT.store(path.arg_count(), Ordering::Relaxed);
    let mut arg_index = 0usize;
    let mut byte_offset = 0usize;
    while arg_index < path.arg_count() && arg_index < BOOT_INIT_ARG_COUNT {
        if let Some(arg) = path.arg(arg_index) {
            INIT_ARG_LEN[arg_index].store(arg.len(), Ordering::Relaxed);
            let mut index = 0usize;
            while index < arg.len()
                && byte_offset < INIT_ARG_BYTES.len() * core::mem::size_of::<usize>()
            {
                store_packed_byte(&INIT_ARG_BYTES, byte_offset, arg[index]);
                byte_offset += 1;
                index += 1;
            }
            byte_offset += 1;
        }
        arg_index += 1;
    }
}

// 写入 packed byte，同时集中处理短写、地址错误或输出失败。
fn store_packed_byte(slots: &[AtomicUsize], offset: usize, byte: u8) {
    let width = core::mem::size_of::<usize>();
    let word_offset = offset / width;
    if word_offset >= slots.len() {
        return;
    }
    let byte_offset = offset % width;
    slots[word_offset].fetch_or((byte as usize) << (byte_offset * 8), Ordering::Relaxed);
}
