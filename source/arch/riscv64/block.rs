//! 最小 RISC-V virtio-mmio 块设备读取器。
//!
//! 官方 QEMU RISC-V 机器把第一个 virtio 块设备暴露在 `0x1000_1000`。
//! 这个驱动刻意保持小而同步：只建立一个虚拟队列，并自旋等待单个扇区读取完成。

use core::sync::atomic::{compiler_fence, Ordering};

use crate::arch::contract::{HardwareReadiness, ReadinessReason};
use crate::core::block::{
    BlockIoError, BlockReadCompletion, BlockReadRequest, BlockSector, BLOCK_SECTOR_SIZE,
};

// VIRTIO0 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VIRTIO0: usize = 0x1000_1000;

// REG_MAGIC 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_MAGIC: usize = 0x000;
// REG_VERSION 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_VERSION: usize = 0x004;
// REG_DEVICE_ID 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_DEVICE_ID: usize = 0x008;
// REG_DEVICE_FEATURES 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_DEVICE_FEATURES: usize = 0x010;
// REG_DEVICE_FEATURES_SEL 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_DEVICE_FEATURES_SEL: usize = 0x014;
// REG_DRIVER_FEATURES 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_DRIVER_FEATURES: usize = 0x020;
// REG_DRIVER_FEATURES_SEL 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_DRIVER_FEATURES_SEL: usize = 0x024;
// REG_GUEST_PAGE_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const REG_GUEST_PAGE_SIZE: usize = 0x028;
// REG_QUEUE_SEL 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_QUEUE_SEL: usize = 0x030;
// REG_QUEUE_NUM_MAX 固定长度或数量边界，相关检查统一引用这个约束。
const REG_QUEUE_NUM_MAX: usize = 0x034;
// REG_QUEUE_NUM 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_QUEUE_NUM: usize = 0x038;
// REG_QUEUE_ALIGN 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_QUEUE_ALIGN: usize = 0x03c;
// REG_QUEUE_PFN 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_QUEUE_PFN: usize = 0x040;
// REG_QUEUE_READY 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_QUEUE_READY: usize = 0x044;
// REG_QUEUE_NOTIFY 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_QUEUE_NOTIFY: usize = 0x050;
// REG_INTERRUPT_STATUS 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_INTERRUPT_STATUS: usize = 0x060;
// REG_INTERRUPT_ACK 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_INTERRUPT_ACK: usize = 0x064;
// REG_STATUS 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_STATUS: usize = 0x070;
// REG_QUEUE_DESC_LOW 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_QUEUE_DESC_LOW: usize = 0x080;
// REG_QUEUE_DESC_HIGH 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_QUEUE_DESC_HIGH: usize = 0x084;
// REG_QUEUE_DRIVER_LOW 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_QUEUE_DRIVER_LOW: usize = 0x090;
// REG_QUEUE_DRIVER_HIGH 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_QUEUE_DRIVER_HIGH: usize = 0x094;
// REG_QUEUE_DEVICE_LOW 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_QUEUE_DEVICE_LOW: usize = 0x0a0;
// REG_QUEUE_DEVICE_HIGH 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const REG_QUEUE_DEVICE_HIGH: usize = 0x0a4;

// STATUS_ACKNOWLEDGE 是 VirtIO 设备状态位，驱动按规范顺序设置或检查它。
const STATUS_ACKNOWLEDGE: u32 = 1;
// STATUS_DRIVER 是 VirtIO 设备状态位，驱动按规范顺序设置或检查它。
const STATUS_DRIVER: u32 = 2;
// STATUS_DRIVER_OK 是 VirtIO 设备状态位，驱动按规范顺序设置或检查它。
const STATUS_DRIVER_OK: u32 = 4;
// STATUS_FEATURES_OK 是 VirtIO 设备状态位，驱动按规范顺序设置或检查它。
const STATUS_FEATURES_OK: u32 = 8;
// STATUS_FAILED 是 VirtIO 设备状态位，驱动按规范顺序设置或检查它。
const STATUS_FAILED: u32 = 128;

// VIRTIO_MAGIC 是 VirtIO 协议常量，驱动初始化和队列提交时按规范使用。
const VIRTIO_MAGIC: u32 = 0x7472_6976;
// VIRTIO_VERSION_MMIO_V1 是 VirtIO 协议常量，驱动初始化和队列提交时按规范使用。
const VIRTIO_VERSION_MMIO_V1: u32 = 1;
// VIRTIO_VERSION_MODERN 是 VirtIO 协议常量，驱动初始化和队列提交时按规范使用。
const VIRTIO_VERSION_MODERN: u32 = 2;
// VIRTIO_DEVICE_BLOCK 是 VirtIO 协议常量，驱动初始化和队列提交时按规范使用。
const VIRTIO_DEVICE_BLOCK: u32 = 2;
// VIRTIO_F_VERSION_1_HIGH 是 VirtIO 协议常量，驱动初始化和队列提交时按规范使用。
const VIRTIO_F_VERSION_1_HIGH: u32 = 1;

// QUEUE_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const QUEUE_SIZE: usize = 8;
// QUEUE_BYTES 是RISC-V VirtIO 块设备驱动依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const QUEUE_BYTES: usize = 8192;
// PFN_USED_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const PFN_USED_OFFSET: usize = 4096;
// VRING_DESC_F_NEXT 是 virtqueue 描述符标志，决定缓冲区链表和设备写入方向。
const VRING_DESC_F_NEXT: u16 = 1;
// VRING_DESC_F_WRITE 是 virtqueue 描述符标志，决定缓冲区链表和设备写入方向。
const VRING_DESC_F_WRITE: u16 = 2;
// VIRTIO_BLK_T_IN 是 VirtIO 协议常量，驱动初始化和队列提交时按规范使用。
const VIRTIO_BLK_T_IN: u32 = 0;
// COMPLETION_SPIN_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const COMPLETION_SPIN_LIMIT: usize = 100_000_000;

/// virtio 环形队列布局定义的虚拟队列描述符。
// VirtqDesc 是 RISC-V VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
#[repr(C)]
#[derive(Copy, Clone)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

// 集中实现 VirtqDesc 的方法，确保字段不变量只在类型内部被维护。
impl VirtqDesc {
    // 构造 RISC-V VirtIO 块设备驱动 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            addr: 0,
            len: 0,
            flags: 0,
            next: 0,
        }
    }
}

// VirtqDescTable 是 RISC-V VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
#[repr(C, align(16))]
struct VirtqDescTable {
    desc: [VirtqDesc; QUEUE_SIZE],
}

// VirtqAvail 是 RISC-V VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
#[repr(C, align(2))]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; QUEUE_SIZE],
    used_event: u16,
}

// VirtqUsedElem 是 RISC-V VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
#[repr(C)]
#[derive(Copy, Clone)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

// 集中实现 VirtqUsedElem 的方法，确保字段不变量只在类型内部被维护。
impl VirtqUsedElem {
    // 构造 RISC-V VirtIO 块设备驱动 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self { id: 0, len: 0 }
    }
}

// VirtqUsed 是 RISC-V VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
#[repr(C, align(4))]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; QUEUE_SIZE],
    avail_event: u16,
}

// VirtioBlkReq 是 RISC-V VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
#[repr(C, align(16))]
struct VirtioBlkReq {
    req_type: u32,
    reserved: u32,
    sector: u64,
}

// PfnQueue 是 RISC-V VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
#[repr(C, align(4096))]
struct PfnQueue([u8; QUEUE_BYTES]);

// DESC_TABLE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut DESC_TABLE: VirtqDescTable = VirtqDescTable {
    desc: [VirtqDesc::empty(); QUEUE_SIZE],
};
// AVAIL_RING 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut AVAIL_RING: VirtqAvail = VirtqAvail {
    flags: 0,
    idx: 0,
    ring: [0; QUEUE_SIZE],
    used_event: 0,
};
// USED_RING 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut USED_RING: VirtqUsed = VirtqUsed {
    flags: 0,
    idx: 0,
    ring: [VirtqUsedElem::empty(); QUEUE_SIZE],
    avail_event: 0,
};
// PFN_QUEUE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut PFN_QUEUE: PfnQueue = PfnQueue([0; QUEUE_BYTES]);
// REQUEST 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut REQUEST: VirtioBlkReq = VirtioBlkReq {
    req_type: 0,
    reserved: 0,
    sector: 0,
};
// DATA 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut DATA: BlockSector = [0; BLOCK_SECTOR_SIZE];
// REQ_STATUS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut REQ_STATUS: u8 = 0xff;
// READY 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut READY: bool = false;
// PFN_QUEUE_MODE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut PFN_QUEUE_MODE: bool = false;
// LAST_USED_IDX 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut LAST_USED_IDX: u16 = 0;

// 汇总 RISC-V VirtIO 块设备驱动 当前是否可用以及阻塞原因，启动流程据此决定是否启用该能力。
pub const fn readiness() -> HardwareReadiness {
    HardwareReadiness::NotReady(ReadinessReason::BlockProviderMissing)
}

/// 通过通用块设备提供者契约读取一个 512 字节扇区。
// 读取 sector，并在结果进入RISC-V VirtIO 块设备驱动前完成边界和格式检查。
pub fn read_sector(request: BlockReadRequest, out: &mut BlockSector) -> BlockReadCompletion {
    match read_sector_inner(request.sector(), out) {
        Ok(()) => BlockReadCompletion::completed(request),
        Err(error) => BlockReadCompletion::failed(request, error),
    }
}

// 读取 sector inner，并在结果进入RISC-V VirtIO 块设备驱动前完成边界和格式检查。
fn read_sector_inner(sector: u64, out: &mut BlockSector) -> Result<(), BlockIoError> {
    ensure_ready()?;
    unsafe {
        // 描述符链：请求头 -> 可写数据缓冲区 -> 可写状态字节。
        REQUEST = VirtioBlkReq {
            req_type: VIRTIO_BLK_T_IN,
            reserved: 0,
            sector,
        };
        DATA = [0; BLOCK_SECTOR_SIZE];
        REQ_STATUS = 0xff;

        let desc = desc_ptr();
        let avail = avail_ptr();
        let used = used_ptr();

        core::ptr::write(
            desc.add(0),
            VirtqDesc {
                addr: core::ptr::addr_of!(REQUEST) as u64,
                len: core::mem::size_of::<VirtioBlkReq>() as u32,
                flags: VRING_DESC_F_NEXT,
                next: 1,
            },
        );
        core::ptr::write(
            desc.add(1),
            VirtqDesc {
                addr: core::ptr::addr_of!(DATA) as u64,
                len: BLOCK_SECTOR_SIZE as u32,
                flags: VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
                next: 2,
            },
        );
        core::ptr::write(
            desc.add(2),
            VirtqDesc {
                addr: core::ptr::addr_of!(REQ_STATUS) as u64,
                len: 1,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            },
        );

        let avail_idx = core::ptr::read_volatile(core::ptr::addr_of!((*avail).idx));
        (*avail).ring[avail_idx as usize % QUEUE_SIZE] = 0;
        compiler_fence(Ordering::SeqCst);
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*avail).idx),
            avail_idx.wrapping_add(1),
        );
        compiler_fence(Ordering::SeqCst);
        mmio_write(REG_QUEUE_NOTIFY, 0);

        // 当前内核还没有中断驱动的块设备完成路径，所以早期读取器等待 used 索引前进。
        let start = LAST_USED_IDX;
        let mut spin = 0usize;
        while core::ptr::read_volatile(core::ptr::addr_of!((*used).idx)) == start
            && spin < COMPLETION_SPIN_LIMIT
        {
            core::hint::spin_loop();
            spin += 1;
        }
        let used_idx = core::ptr::read_volatile(core::ptr::addr_of!((*used).idx));
        if used_idx == start {
            return Err(BlockIoError::CompletionTimeout);
        }
        LAST_USED_IDX = used_idx;
        let interrupt = mmio_read(REG_INTERRUPT_STATUS);
        if interrupt != 0 {
            mmio_write(REG_INTERRUPT_ACK, interrupt);
        }
        if core::ptr::read_volatile(core::ptr::addr_of!(REQ_STATUS)) != 0 {
            return Err(BlockIoError::DeviceStatusNonZero);
        }

        let mut index = 0usize;
        while index < BLOCK_SECTOR_SIZE {
            out[index] = core::ptr::read_volatile(core::ptr::addr_of!(DATA[index]));
            index += 1;
        }
    }
    Ok(())
}

// 确认 ready 的前置条件已经满足，失败时保持现有状态不变。
fn ensure_ready() -> Result<(), BlockIoError> {
    // 优先使用新版 virtio-mmio；同时保留旧版 PFN 队列初始化，因为部分 OS
    // 比赛环境仍使用较旧的设备模型。
    unsafe {
        if READY {
            return Ok(());
        }
        if mmio_read(REG_MAGIC) != VIRTIO_MAGIC {
            return Err(BlockIoError::ProviderMissing);
        }
        match mmio_read(REG_VERSION) {
            VIRTIO_VERSION_MODERN => ensure_ready_modern(),
            VIRTIO_VERSION_MMIO_V1 => ensure_ready_mmio_v1(),
            _ => Err(BlockIoError::UnsupportedTransport),
        }
    }
}

// 确认 ready modern 的前置条件已经满足，失败时保持现有状态不变。
unsafe fn ensure_ready_modern() -> Result<(), BlockIoError> {
    if mmio_read(REG_DEVICE_ID) != VIRTIO_DEVICE_BLOCK {
        return Err(BlockIoError::DeviceKindMismatch);
    }
    PFN_QUEUE_MODE = false;

    mmio_write(REG_STATUS, 0);
    mmio_write(REG_STATUS, STATUS_ACKNOWLEDGE);
    mmio_write(REG_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);

    mmio_write(REG_DEVICE_FEATURES_SEL, 1);
    if mmio_read(REG_DEVICE_FEATURES) & VIRTIO_F_VERSION_1_HIGH == 0 {
        mmio_write(REG_STATUS, mmio_read(REG_STATUS) | STATUS_FAILED);
        return Err(BlockIoError::FeatureNegotiationFailed);
    }
    mmio_write(REG_DRIVER_FEATURES_SEL, 0);
    mmio_write(REG_DRIVER_FEATURES, 0);
    mmio_write(REG_DRIVER_FEATURES_SEL, 1);
    mmio_write(REG_DRIVER_FEATURES, VIRTIO_F_VERSION_1_HIGH);
    mmio_write(REG_STATUS, mmio_read(REG_STATUS) | STATUS_FEATURES_OK);
    if mmio_read(REG_STATUS) & STATUS_FEATURES_OK == 0 {
        return Err(BlockIoError::FeatureNegotiationFailed);
    }

    mmio_write(REG_QUEUE_SEL, 0);
    let max = mmio_read(REG_QUEUE_NUM_MAX) as usize;
    if max < QUEUE_SIZE || max == 0 {
        return Err(BlockIoError::QueueUnavailable);
    }
    mmio_write(REG_QUEUE_READY, 0);
    mmio_write(REG_QUEUE_NUM, QUEUE_SIZE as u32);
    AVAIL_RING = VirtqAvail {
        flags: 0,
        idx: 0,
        ring: [0; QUEUE_SIZE],
        used_event: 0,
    };
    USED_RING = VirtqUsed {
        flags: 0,
        idx: 0,
        ring: [VirtqUsedElem::empty(); QUEUE_SIZE],
        avail_event: 0,
    };
    LAST_USED_IDX = 0;

    let desc = core::ptr::addr_of!(DESC_TABLE) as u64;
    let avail = core::ptr::addr_of!(AVAIL_RING) as u64;
    let used = core::ptr::addr_of!(USED_RING) as u64;
    mmio_write(REG_QUEUE_DESC_LOW, desc as u32);
    mmio_write(REG_QUEUE_DESC_HIGH, (desc >> 32) as u32);
    mmio_write(REG_QUEUE_DRIVER_LOW, avail as u32);
    mmio_write(REG_QUEUE_DRIVER_HIGH, (avail >> 32) as u32);
    mmio_write(REG_QUEUE_DEVICE_LOW, used as u32);
    mmio_write(REG_QUEUE_DEVICE_HIGH, (used >> 32) as u32);
    mmio_write(REG_QUEUE_READY, 1);
    mmio_write(REG_STATUS, mmio_read(REG_STATUS) | STATUS_DRIVER_OK);
    compiler_fence(Ordering::SeqCst);
    READY = true;
    Ok(())
}

// 确认 ready mmio v1 的前置条件已经满足，失败时保持现有状态不变。
unsafe fn ensure_ready_mmio_v1() -> Result<(), BlockIoError> {
    if mmio_read(REG_DEVICE_ID) != VIRTIO_DEVICE_BLOCK {
        return Err(BlockIoError::DeviceKindMismatch);
    }
    PFN_QUEUE_MODE = true;
    mmio_write(REG_STATUS, 0);
    mmio_write(REG_STATUS, STATUS_ACKNOWLEDGE);
    mmio_write(REG_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);

    mmio_write(REG_DRIVER_FEATURES_SEL, 0);
    mmio_write(REG_DRIVER_FEATURES, 0);
    mmio_write(REG_GUEST_PAGE_SIZE, 4096);
    mmio_write(REG_QUEUE_SEL, 0);
    let max = mmio_read(REG_QUEUE_NUM_MAX) as usize;
    if max < QUEUE_SIZE || max == 0 {
        return Err(BlockIoError::QueueUnavailable);
    }

    let base = core::ptr::addr_of_mut!(PFN_QUEUE) as *mut u8;
    let mut index = 0usize;
    while index < QUEUE_BYTES {
        core::ptr::write_volatile(base.add(index), 0);
        index += 1;
    }
    LAST_USED_IDX = 0;
    mmio_write(REG_QUEUE_NUM, QUEUE_SIZE as u32);
    mmio_write(REG_QUEUE_ALIGN, 4096);
    mmio_write(REG_QUEUE_PFN, (base as usize >> 12) as u32);
    mmio_write(REG_STATUS, mmio_read(REG_STATUS) | STATUS_DRIVER_OK);
    compiler_fence(Ordering::SeqCst);
    READY = true;
    Ok(())
}

// desc_ptr 是 RISC-V VirtIO 块设备驱动 的辅助函数，负责 desc ptr 相关的状态更新或结果计算。
unsafe fn desc_ptr() -> *mut VirtqDesc {
    if PFN_QUEUE_MODE {
        core::ptr::addr_of_mut!(PFN_QUEUE) as *mut VirtqDesc
    } else {
        core::ptr::addr_of_mut!(DESC_TABLE.desc[0])
    }
}

// avail_ptr 是 RISC-V VirtIO 块设备驱动 的辅助函数，负责 avail ptr 相关的状态更新或结果计算。
unsafe fn avail_ptr() -> *mut VirtqAvail {
    if PFN_QUEUE_MODE {
        (core::ptr::addr_of_mut!(PFN_QUEUE) as *mut u8)
            .add(QUEUE_SIZE * core::mem::size_of::<VirtqDesc>()) as *mut VirtqAvail
    } else {
        core::ptr::addr_of_mut!(AVAIL_RING)
    }
}

// used_ptr 是 RISC-V VirtIO 块设备驱动 的辅助函数，负责 used ptr 相关的状态更新或结果计算。
unsafe fn used_ptr() -> *mut VirtqUsed {
    if PFN_QUEUE_MODE {
        (core::ptr::addr_of_mut!(PFN_QUEUE) as *mut u8).add(PFN_USED_OFFSET) as *mut VirtqUsed
    } else {
        core::ptr::addr_of_mut!(USED_RING)
    }
}

// 访问 mmio read 寄存器，集中处理 volatile 读写和偏移计算。
unsafe fn mmio_read(offset: usize) -> u32 {
    core::ptr::read_volatile((VIRTIO0 + offset) as *const u32)
}

// 访问 mmio write 寄存器，集中处理 volatile 读写和偏移计算。
unsafe fn mmio_write(offset: usize, value: u32) {
    core::ptr::write_volatile((VIRTIO0 + offset) as *mut u32, value);
}
