//! LoongArch virtio-pci block provider for the QEMU `virt` machine.
//!
//! Direct kernel boot has no PCI firmware, so this provider discovers the
//! device through ECAM, assigns its memory BAR, and initializes a modern
//! virtio queue before issuing synchronous boot/rootfs reads.

use core::sync::atomic::{compiler_fence, Ordering};

use crate::arch::contract::{HardwareReadiness, ReadinessReason};
use crate::core::block::{
    BlockIoError, BlockReadCompletion, BlockReadRequest, BlockSector, BLOCK_SECTOR_SIZE,
};

// PCI_ECAM_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const PCI_ECAM_BASE: usize = 0x2000_0000;
// PCI_BUS_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
const PCI_BUS_COUNT: usize = 128;
// PCI_DEVICE_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
const PCI_DEVICE_COUNT: usize = 32;
// PCI_FUNCTION_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
const PCI_FUNCTION_COUNT: usize = 8;
// PCI_CONFIG_VENDOR_ID 是 PCI 配置空间寄存器偏移，VirtIO 设备探测按它读取配置头字段。
const PCI_CONFIG_VENDOR_ID: usize = 0x00;
// PCI_CONFIG_DEVICE_ID 是 PCI 配置空间寄存器偏移，VirtIO 设备探测按它读取配置头字段。
const PCI_CONFIG_DEVICE_ID: usize = 0x02;
// PCI_CONFIG_COMMAND 是 PCI 配置空间寄存器偏移，VirtIO 设备探测按它读取配置头字段。
const PCI_CONFIG_COMMAND: usize = 0x04;
// PCI_CONFIG_STATUS 是 PCI 配置空间寄存器偏移，VirtIO 设备探测按它读取配置头字段。
const PCI_CONFIG_STATUS: usize = 0x06;
// PCI_CONFIG_HEADER_TYPE 是 PCI 配置空间寄存器偏移，VirtIO 设备探测按它读取配置头字段。
const PCI_CONFIG_HEADER_TYPE: usize = 0x0e;
// PCI_CONFIG_BAR0 是 PCI 配置空间寄存器偏移，VirtIO 设备探测按它读取配置头字段。
const PCI_CONFIG_BAR0: usize = 0x10;
// PCI_CONFIG_CAPABILITIES 是 PCI 配置空间寄存器偏移，VirtIO 设备探测按它读取配置头字段。
const PCI_CONFIG_CAPABILITIES: usize = 0x34;
// PCI_STATUS_CAPABILITIES 是 PCI 配置头中的标志位，用来判断或打开设备能力。
const PCI_STATUS_CAPABILITIES: u16 = 1 << 4;
// PCI_COMMAND_MEMORY_SPACE 是 PCI 配置头中的标志位，用来判断或打开设备能力。
const PCI_COMMAND_MEMORY_SPACE: u16 = 1 << 1;
// PCI_COMMAND_BUS_MASTER 是 PCI 配置头中的标志位，用来判断或打开设备能力。
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
// PCI_COMMAND_INTERRUPT_DISABLE 是 PCI 配置头中的标志位，用来判断或打开设备能力。
const PCI_COMMAND_INTERRUPT_DISABLE: u16 = 1 << 10;
// PCI_HEADER_MULTIFUNCTION 是 PCI 配置头中的标志位，用来判断或打开设备能力。
const PCI_HEADER_MULTIFUNCTION: u8 = 1 << 7;
// PCI_VENDOR_VIRTIO 是 VirtIO PCI 设备识别值，扫描总线时用它确认块设备类型。
const PCI_VENDOR_VIRTIO: u16 = 0x1af4;
// PCI_DEVICE_VIRTIO_BLOCK_TRANSITIONAL 是 VirtIO PCI 设备识别值，扫描总线时用它确认块设备类型。
const PCI_DEVICE_VIRTIO_BLOCK_TRANSITIONAL: u16 = 0x1001;
// PCI_DEVICE_VIRTIO_BLOCK_MODERN 是 VirtIO PCI 设备识别值，扫描总线时用它确认块设备类型。
const PCI_DEVICE_VIRTIO_BLOCK_MODERN: u16 = 0x1042;
// PCI_CAP_ID_VENDOR_SPECIFIC 是 PCI capability 类型编号，用来识别厂商扩展能力。
const PCI_CAP_ID_VENDOR_SPECIFIC: u8 = 0x09;
// PCI_BAR_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
const PCI_BAR_COUNT: usize = 6;
// PCI_BAR_IO_SPACE 描述 PCI BAR 的类型或地址掩码，分配 MMIO 窗口时必须按它解释 BAR 值。
const PCI_BAR_IO_SPACE: u32 = 1;
// PCI_BAR_MEMORY_TYPE_MASK 描述 PCI BAR 的类型或地址掩码，分配 MMIO 窗口时必须按它解释 BAR 值。
const PCI_BAR_MEMORY_TYPE_MASK: u32 = 0x6;
// PCI_BAR_MEMORY_64 描述 PCI BAR 的类型或地址掩码，分配 MMIO 窗口时必须按它解释 BAR 值。
const PCI_BAR_MEMORY_64: u32 = 0x4;
// PCI_BAR_ADDRESS_MASK 描述 PCI BAR 的类型或地址掩码，分配 MMIO 窗口时必须按它解释 BAR 值。
const PCI_BAR_ADDRESS_MASK: u32 = !0xf;
// PCI_MMIO_WINDOW_START 限定手动分配 PCI MMIO BAR 的地址窗口。
const PCI_MMIO_WINDOW_START: usize = 0x4000_0000;
// PCI_MMIO_WINDOW_END 限定手动分配 PCI MMIO BAR 的地址窗口。
const PCI_MMIO_WINDOW_END: usize = 0x8000_0000;

// VIRTIO_PCI_CAP_COMMON_CFG 是 VirtIO PCI capability 类型编号，用来定位 common、notify 或 ISR 配置区域。
const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
// VIRTIO_PCI_CAP_NOTIFY_CFG 是 VirtIO PCI capability 类型编号，用来定位 common、notify 或 ISR 配置区域。
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
// VIRTIO_PCI_CAP_ISR_CFG 是 VirtIO PCI capability 类型编号，用来定位 common、notify 或 ISR 配置区域。
const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
// VIRTIO_PCI_COMMON_DFSELECT 是 VirtIO common config 寄存器偏移，队列和设备状态配置都通过它访问。
const VIRTIO_PCI_COMMON_DFSELECT: usize = 0x00;
// VIRTIO_PCI_COMMON_DF 是 VirtIO common config 寄存器偏移，队列和设备状态配置都通过它访问。
const VIRTIO_PCI_COMMON_DF: usize = 0x04;
// VIRTIO_PCI_COMMON_GFSELECT 是 VirtIO common config 寄存器偏移，队列和设备状态配置都通过它访问。
const VIRTIO_PCI_COMMON_GFSELECT: usize = 0x08;
// VIRTIO_PCI_COMMON_GF 是 VirtIO common config 寄存器偏移，队列和设备状态配置都通过它访问。
const VIRTIO_PCI_COMMON_GF: usize = 0x0c;
// VIRTIO_PCI_COMMON_MSIX 是 VirtIO common config 寄存器偏移，队列和设备状态配置都通过它访问。
const VIRTIO_PCI_COMMON_MSIX: usize = 0x10;
// VIRTIO_PCI_COMMON_STATUS 是 VirtIO common config 寄存器偏移，队列和设备状态配置都通过它访问。
const VIRTIO_PCI_COMMON_STATUS: usize = 0x14;
// VIRTIO_PCI_COMMON_Q_SELECT 是 VirtIO common config 寄存器偏移，队列和设备状态配置都通过它访问。
const VIRTIO_PCI_COMMON_Q_SELECT: usize = 0x16;
// VIRTIO_PCI_COMMON_Q_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const VIRTIO_PCI_COMMON_Q_SIZE: usize = 0x18;
// VIRTIO_PCI_COMMON_Q_MSIX 是 VirtIO common config 寄存器偏移，队列和设备状态配置都通过它访问。
const VIRTIO_PCI_COMMON_Q_MSIX: usize = 0x1a;
// VIRTIO_PCI_COMMON_Q_ENABLE 是 VirtIO common config 寄存器偏移，队列和设备状态配置都通过它访问。
const VIRTIO_PCI_COMMON_Q_ENABLE: usize = 0x1c;
// VIRTIO_PCI_COMMON_Q_NOFF 是 VirtIO common config 寄存器偏移，队列和设备状态配置都通过它访问。
const VIRTIO_PCI_COMMON_Q_NOFF: usize = 0x1e;
// VIRTIO_PCI_COMMON_Q_DESC 是 VirtIO common config 寄存器偏移，队列和设备状态配置都通过它访问。
const VIRTIO_PCI_COMMON_Q_DESC: usize = 0x20;
// VIRTIO_PCI_COMMON_Q_AVAIL 是 VirtIO common config 寄存器偏移，队列和设备状态配置都通过它访问。
const VIRTIO_PCI_COMMON_Q_AVAIL: usize = 0x28;
// VIRTIO_PCI_COMMON_Q_USED 是 VirtIO common config 寄存器偏移，队列和设备状态配置都通过它访问。
const VIRTIO_PCI_COMMON_Q_USED: usize = 0x30;
// VIRTIO_F_VERSION_1_HIGH 是 VirtIO 协议常量，驱动初始化和队列提交时按规范使用。
const VIRTIO_F_VERSION_1_HIGH: u32 = 1;
// VIRTIO_MSI_NO_VECTOR 是 VirtIO 协议常量，驱动初始化和队列提交时按规范使用。
const VIRTIO_MSI_NO_VECTOR: u16 = u16::MAX;

// STATUS_ACKNOWLEDGE 是 VirtIO 设备状态位，驱动按规范顺序设置或检查它。
const STATUS_ACKNOWLEDGE: u8 = 1;
// STATUS_DRIVER 是 VirtIO 设备状态位，驱动按规范顺序设置或检查它。
const STATUS_DRIVER: u8 = 2;
// STATUS_DRIVER_OK 是 VirtIO 设备状态位，驱动按规范顺序设置或检查它。
const STATUS_DRIVER_OK: u8 = 4;
// STATUS_FEATURES_OK 是 VirtIO 设备状态位，驱动按规范顺序设置或检查它。
const STATUS_FEATURES_OK: u8 = 8;
// STATUS_FAILED 是 VirtIO 设备状态位，驱动按规范顺序设置或检查它。
const STATUS_FAILED: u8 = 128;

// QUEUE_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const QUEUE_SIZE: usize = 8;
// VRING_DESC_F_NEXT 是 virtqueue 描述符标志，决定缓冲区链表和设备写入方向。
const VRING_DESC_F_NEXT: u16 = 1;
// VRING_DESC_F_WRITE 是 virtqueue 描述符标志，决定缓冲区链表和设备写入方向。
const VRING_DESC_F_WRITE: u16 = 2;
// VIRTIO_BLK_T_IN 是 VirtIO 协议常量，驱动初始化和队列提交时按规范使用。
const VIRTIO_BLK_T_IN: u32 = 0;
// COMPLETION_SPIN_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const COMPLETION_SPIN_LIMIT: usize = 100_000_000;
// RESET_SPIN_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const RESET_SPIN_LIMIT: usize = 1_000_000;
// CAPABILITY_WALK_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const CAPABILITY_WALK_LIMIT: usize = 48;
// MAX_MAPPED_BARS 固定长度或数量边界，相关检查统一引用这个约束。
const MAX_MAPPED_BARS: usize = 3;

// VirtqDesc 是 LoongArch64 VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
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
    // 构造 LoongArch64 VirtIO 块设备驱动 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            addr: 0,
            len: 0,
            flags: 0,
            next: 0,
        }
    }
}

// VirtqDescTable 是 LoongArch64 VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
#[repr(C, align(16))]
struct VirtqDescTable {
    desc: [VirtqDesc; QUEUE_SIZE],
}

// VirtqAvail 是 LoongArch64 VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
#[repr(C, align(2))]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; QUEUE_SIZE],
    used_event: u16,
}

// VirtqUsedElem 是 LoongArch64 VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
#[repr(C)]
#[derive(Copy, Clone)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

// 集中实现 VirtqUsedElem 的方法，确保字段不变量只在类型内部被维护。
impl VirtqUsedElem {
    // 构造 LoongArch64 VirtIO 块设备驱动 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self { id: 0, len: 0 }
    }
}

// VirtqUsed 是 LoongArch64 VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
#[repr(C, align(4))]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; QUEUE_SIZE],
    avail_event: u16,
}

// VirtioBlkReq 是 LoongArch64 VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
#[repr(C, align(16))]
struct VirtioBlkReq {
    req_type: u32,
    reserved: u32,
    sector: u64,
}

// PciCapability 是 LoongArch64 VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Copy, Clone)]
struct PciCapability {
    bar: u8,
    offset: u32,
    length: u32,
}

// 集中实现 PciCapability 的方法，确保字段不变量只在类型内部被维护。
impl PciCapability {
    // 构造 LoongArch64 VirtIO 块设备驱动 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            bar: 0,
            offset: 0,
            length: 0,
        }
    }

    // 返回 is present 字段或派生状态，让调用方无需直接访问内部结构。
    const fn is_present(self) -> bool {
        self.length != 0
    }
}

// VirtioCapabilities 是 LoongArch64 VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Copy, Clone)]
struct VirtioCapabilities {
    common: PciCapability,
    notify: PciCapability,
    isr: PciCapability,
    notify_multiplier: u32,
}

// BarMapping 是 LoongArch64 VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Copy, Clone)]
struct BarMapping {
    bar: u8,
    physical_base: usize,
    size: usize,
}

// 集中实现 BarMapping 的方法，确保字段不变量只在类型内部被维护。
impl BarMapping {
    // 构造 LoongArch64 VirtIO 块设备驱动 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            bar: u8::MAX,
            physical_base: 0,
            size: 0,
        }
    }
}

// VirtioPciTransport 是 LoongArch64 VirtIO 块设备驱动 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Copy, Clone)]
struct VirtioPciTransport {
    notify: usize,
    isr: usize,
}

// 集中实现 VirtioPciTransport 的方法，确保字段不变量只在类型内部被维护。
impl VirtioPciTransport {
    // 构造 LoongArch64 VirtIO 块设备驱动 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self { notify: 0, isr: 0 }
    }
}

// The boot/rootfs path permits one request at a time, so one allocation-free
// queue and request buffer are sufficient until the shared block layer becomes async.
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
// TRANSPORT 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut TRANSPORT: VirtioPciTransport = VirtioPciTransport::empty();
// READY 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut READY: bool = false;
// LAST_USED_IDX 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut LAST_USED_IDX: u16 = 0;

// 汇总 LoongArch64 VirtIO 块设备驱动 当前是否可用以及阻塞原因，启动流程据此决定是否启用该能力。
pub const fn readiness() -> HardwareReadiness {
    HardwareReadiness::NotReady(ReadinessReason::BlockProviderMissing)
}

// 读取 sector，并在结果进入LoongArch64 VirtIO 块设备驱动前完成边界和格式检查。
pub fn read_sector(request: BlockReadRequest, out: &mut BlockSector) -> BlockReadCompletion {
    match read_sector_inner(request.sector(), out) {
        Ok(()) => BlockReadCompletion::completed(request),
        Err(error) => BlockReadCompletion::failed(request, error),
    }
}

// 读取 sector inner，并在结果进入LoongArch64 VirtIO 块设备驱动前完成边界和格式检查。
fn read_sector_inner(sector: u64, out: &mut BlockSector) -> Result<(), BlockIoError> {
    ensure_ready()?;
    unsafe {
        REQUEST = VirtioBlkReq {
            req_type: VIRTIO_BLK_T_IN,
            reserved: 0,
            sector,
        };
        DATA = [0; BLOCK_SECTOR_SIZE];
        REQ_STATUS = 0xff;

        core::ptr::write(
            core::ptr::addr_of_mut!(DESC_TABLE.desc[0]),
            VirtqDesc {
                addr: core::ptr::addr_of!(REQUEST) as u64,
                len: core::mem::size_of::<VirtioBlkReq>() as u32,
                flags: VRING_DESC_F_NEXT,
                next: 1,
            },
        );
        core::ptr::write(
            core::ptr::addr_of_mut!(DESC_TABLE.desc[1]),
            VirtqDesc {
                addr: core::ptr::addr_of!(DATA) as u64,
                len: BLOCK_SECTOR_SIZE as u32,
                flags: VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
                next: 2,
            },
        );
        core::ptr::write(
            core::ptr::addr_of_mut!(DESC_TABLE.desc[2]),
            VirtqDesc {
                addr: core::ptr::addr_of!(REQ_STATUS) as u64,
                len: 1,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            },
        );

        let avail = core::ptr::addr_of_mut!(AVAIL_RING);
        let used = core::ptr::addr_of!(USED_RING);
        let avail_idx = core::ptr::read_volatile(core::ptr::addr_of!((*avail).idx));
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*avail).ring[avail_idx as usize % QUEUE_SIZE]),
            0,
        );
        dma_fence();
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*avail).idx),
            avail_idx.wrapping_add(1),
        );
        dma_fence();
        mmio_write_u16(TRANSPORT.notify, 0);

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
        dma_fence();
        let used_slot = used_idx.wrapping_sub(1) as usize % QUEUE_SIZE;
        let completed_id =
            core::ptr::read_volatile(core::ptr::addr_of!((*used).ring[used_slot].id));
        LAST_USED_IDX = used_idx;
        let _interrupt_status = mmio_read_u8(TRANSPORT.isr);
        if completed_id != 0 || core::ptr::read_volatile(core::ptr::addr_of!(REQ_STATUS)) != 0 {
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
    unsafe {
        if READY {
            return Ok(());
        }
        let config = find_virtio_block_device().ok_or(BlockIoError::ProviderMissing)?;
        let capabilities = discover_virtio_capabilities(config)?;
        let transport = map_transport(config, capabilities)?;
        TRANSPORT = transport;
        READY = true;
        Ok(())
    }
}

// 把 virtio block device 中的外部标识解析成 LoongArch64 VirtIO 块设备驱动 可以操作的内部对象。
unsafe fn find_virtio_block_device() -> Option<usize> {
    let mut bus = 0usize;
    while bus < PCI_BUS_COUNT {
        let mut device = 0usize;
        while device < PCI_DEVICE_COUNT {
            let function_zero = pci_config_address(bus, device, 0);
            let vendor = config_read_u16(function_zero, PCI_CONFIG_VENDOR_ID);
            if vendor != u16::MAX {
                if is_virtio_block_device(function_zero, vendor) {
                    return Some(function_zero);
                }
                let functions = if config_read_u8(function_zero, PCI_CONFIG_HEADER_TYPE)
                    & PCI_HEADER_MULTIFUNCTION
                    != 0
                {
                    PCI_FUNCTION_COUNT
                } else {
                    1
                };
                let mut function = 1usize;
                while function < functions {
                    let config = pci_config_address(bus, device, function);
                    let vendor = config_read_u16(config, PCI_CONFIG_VENDOR_ID);
                    if vendor != u16::MAX && is_virtio_block_device(config, vendor) {
                        return Some(config);
                    }
                    function += 1;
                }
            }
            device += 1;
        }
        bus += 1;
    }
    None
}

// 判断 is virtio block device 是否成立，让调用方在产生副作用前先做条件分支。
unsafe fn is_virtio_block_device(config: usize, vendor: u16) -> bool {
    if vendor != PCI_VENDOR_VIRTIO {
        return false;
    }
    matches!(
        config_read_u16(config, PCI_CONFIG_DEVICE_ID),
        PCI_DEVICE_VIRTIO_BLOCK_TRANSITIONAL | PCI_DEVICE_VIRTIO_BLOCK_MODERN
    )
}

// 处理 discover virtio capabilities 的设备发现或配置步骤，保证 VirtIO/PCI 状态按规范推进。
unsafe fn discover_virtio_capabilities(config: usize) -> Result<VirtioCapabilities, BlockIoError> {
    if config_read_u16(config, PCI_CONFIG_STATUS) & PCI_STATUS_CAPABILITIES == 0 {
        return Err(BlockIoError::UnsupportedTransport);
    }

    let mut result = VirtioCapabilities {
        common: PciCapability::empty(),
        notify: PciCapability::empty(),
        isr: PciCapability::empty(),
        notify_multiplier: 0,
    };
    let mut pointer = config_read_u8(config, PCI_CONFIG_CAPABILITIES) & !3;
    let mut walked = 0usize;
    while pointer >= 0x40 && walked < CAPABILITY_WALK_LIMIT {
        let offset = pointer as usize;
        let next = config_read_u8(config, offset + 1) & !3;
        let length = config_read_u8(config, offset + 2);
        if config_read_u8(config, offset) == PCI_CAP_ID_VENDOR_SPECIFIC && length >= 16 {
            let capability = PciCapability {
                bar: config_read_u8(config, offset + 4),
                offset: config_read_u32(config, offset + 8),
                length: config_read_u32(config, offset + 12),
            };
            if capability.bar as usize >= PCI_BAR_COUNT {
                return Err(BlockIoError::UnsupportedTransport);
            }
            match config_read_u8(config, offset + 3) {
                VIRTIO_PCI_CAP_COMMON_CFG if !result.common.is_present() => {
                    result.common = capability;
                }
                VIRTIO_PCI_CAP_NOTIFY_CFG if !result.notify.is_present() && length >= 20 => {
                    result.notify = capability;
                    result.notify_multiplier = config_read_u32(config, offset + 16);
                }
                VIRTIO_PCI_CAP_ISR_CFG if !result.isr.is_present() => {
                    result.isr = capability;
                }
                _ => {}
            }
        }
        if next == 0 {
            break;
        }
        if next == pointer {
            return Err(BlockIoError::UnsupportedTransport);
        }
        pointer = next;
        walked += 1;
    }

    if !result.common.is_present()
        || result.common.length < 0x38
        || !result.notify.is_present()
        || result.notify.length < 2
        || !result.isr.is_present()
        || result.isr.length < 1
    {
        return Err(BlockIoError::UnsupportedTransport);
    }
    Ok(result)
}

// 将 transport 映射为调用方需要的错误码或状态。
unsafe fn map_transport(
    config: usize,
    capabilities: VirtioCapabilities,
) -> Result<VirtioPciTransport, BlockIoError> {
    let mut mappings = [BarMapping::empty(); MAX_MAPPED_BARS];
    let mut mapping_count = 0usize;
    let mut next_mmio = PCI_MMIO_WINDOW_START;
    let common = map_capability(
        config,
        capabilities.common,
        &mut mappings,
        &mut mapping_count,
        &mut next_mmio,
    )?;
    let notify_base = map_capability(
        config,
        capabilities.notify,
        &mut mappings,
        &mut mapping_count,
        &mut next_mmio,
    )?;
    let isr = map_capability(
        config,
        capabilities.isr,
        &mut mappings,
        &mut mapping_count,
        &mut next_mmio,
    )?;

    let command = config_read_u16(config, PCI_CONFIG_COMMAND);
    config_write_u16(
        config,
        PCI_CONFIG_COMMAND,
        command | PCI_COMMAND_MEMORY_SPACE | PCI_COMMAND_BUS_MASTER | PCI_COMMAND_INTERRUPT_DISABLE,
    );

    reset_device(common)?;
    mmio_write_u8(common + VIRTIO_PCI_COMMON_STATUS, STATUS_ACKNOWLEDGE);
    mmio_write_u8(
        common + VIRTIO_PCI_COMMON_STATUS,
        STATUS_ACKNOWLEDGE | STATUS_DRIVER,
    );
    mmio_write_u32(common + VIRTIO_PCI_COMMON_DFSELECT, 1);
    if mmio_read_u32(common + VIRTIO_PCI_COMMON_DF) & VIRTIO_F_VERSION_1_HIGH == 0 {
        mark_device_failed(common);
        return Err(BlockIoError::FeatureNegotiationFailed);
    }
    mmio_write_u32(common + VIRTIO_PCI_COMMON_GFSELECT, 0);
    mmio_write_u32(common + VIRTIO_PCI_COMMON_GF, 0);
    mmio_write_u32(common + VIRTIO_PCI_COMMON_GFSELECT, 1);
    mmio_write_u32(common + VIRTIO_PCI_COMMON_GF, VIRTIO_F_VERSION_1_HIGH);
    let status = mmio_read_u8(common + VIRTIO_PCI_COMMON_STATUS) | STATUS_FEATURES_OK;
    mmio_write_u8(common + VIRTIO_PCI_COMMON_STATUS, status);
    if mmio_read_u8(common + VIRTIO_PCI_COMMON_STATUS) & STATUS_FEATURES_OK == 0 {
        mark_device_failed(common);
        return Err(BlockIoError::FeatureNegotiationFailed);
    }

    mmio_write_u16(common + VIRTIO_PCI_COMMON_MSIX, VIRTIO_MSI_NO_VECTOR);
    mmio_write_u16(common + VIRTIO_PCI_COMMON_Q_SELECT, 0);
    let max_queue_size = mmio_read_u16(common + VIRTIO_PCI_COMMON_Q_SIZE) as usize;
    if max_queue_size < QUEUE_SIZE {
        mark_device_failed(common);
        return Err(BlockIoError::QueueUnavailable);
    }
    if mmio_read_u16(common + VIRTIO_PCI_COMMON_Q_ENABLE) != 0 {
        mark_device_failed(common);
        return Err(BlockIoError::QueueUnavailable);
    }

    mmio_write_u16(common + VIRTIO_PCI_COMMON_Q_SIZE, QUEUE_SIZE as u16);
    mmio_write_u16(common + VIRTIO_PCI_COMMON_Q_MSIX, VIRTIO_MSI_NO_VECTOR);
    clear_queue();
    mmio_write_u64(
        common + VIRTIO_PCI_COMMON_Q_DESC,
        core::ptr::addr_of!(DESC_TABLE) as u64,
    );
    mmio_write_u64(
        common + VIRTIO_PCI_COMMON_Q_AVAIL,
        core::ptr::addr_of!(AVAIL_RING) as u64,
    );
    mmio_write_u64(
        common + VIRTIO_PCI_COMMON_Q_USED,
        core::ptr::addr_of!(USED_RING) as u64,
    );
    mmio_write_u16(common + VIRTIO_PCI_COMMON_Q_ENABLE, 1);
    if mmio_read_u16(common + VIRTIO_PCI_COMMON_Q_ENABLE) != 1 {
        mark_device_failed(common);
        return Err(BlockIoError::QueueUnavailable);
    }

    let queue_notify_offset = mmio_read_u16(common + VIRTIO_PCI_COMMON_Q_NOFF) as usize;
    let notify_offset = queue_notify_offset
        .checked_mul(capabilities.notify_multiplier as usize)
        .ok_or(BlockIoError::UnsupportedTransport)?;
    if notify_offset
        .checked_add(core::mem::size_of::<u16>())
        .filter(|end| *end <= capabilities.notify.length as usize)
        .is_none()
    {
        mark_device_failed(common);
        return Err(BlockIoError::UnsupportedTransport);
    }

    let status = mmio_read_u8(common + VIRTIO_PCI_COMMON_STATUS) | STATUS_DRIVER_OK;
    mmio_write_u8(common + VIRTIO_PCI_COMMON_STATUS, status);
    dma_fence();

    Ok(VirtioPciTransport {
        notify: notify_base + notify_offset,
        isr,
    })
}

// reset_device 是 LoongArch64 VirtIO 块设备驱动 的辅助函数，负责 reset device 相关的状态更新或结果计算。
unsafe fn reset_device(common: usize) -> Result<(), BlockIoError> {
    mmio_write_u8(common + VIRTIO_PCI_COMMON_STATUS, 0);
    let mut spin = 0usize;
    while mmio_read_u8(common + VIRTIO_PCI_COMMON_STATUS) != 0 && spin < RESET_SPIN_LIMIT {
        core::hint::spin_loop();
        spin += 1;
    }
    if spin == RESET_SPIN_LIMIT {
        return Err(BlockIoError::CompletionTimeout);
    }
    Ok(())
}

// mark_device_failed 是 LoongArch64 VirtIO 块设备驱动 的辅助函数，负责 mark device failed 相关的状态更新或结果计算。
unsafe fn mark_device_failed(common: usize) {
    let status = mmio_read_u8(common + VIRTIO_PCI_COMMON_STATUS) | STATUS_FAILED;
    mmio_write_u8(common + VIRTIO_PCI_COMMON_STATUS, status);
}

// clear_queue 是 LoongArch64 VirtIO 块设备驱动 的辅助函数，负责 clear queue 相关的状态更新或结果计算。
unsafe fn clear_queue() {
    DESC_TABLE = VirtqDescTable {
        desc: [VirtqDesc::empty(); QUEUE_SIZE],
    };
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
    dma_fence();
}

// 将 capability 映射为调用方需要的错误码或状态。
unsafe fn map_capability(
    config: usize,
    capability: PciCapability,
    mappings: &mut [BarMapping; MAX_MAPPED_BARS],
    mapping_count: &mut usize,
    next_mmio: &mut usize,
) -> Result<usize, BlockIoError> {
    let mapping = if let Some(mapping) = mappings[..*mapping_count]
        .iter()
        .find(|mapping| mapping.bar == capability.bar)
        .copied()
    {
        mapping
    } else {
        if *mapping_count == mappings.len() {
            return Err(BlockIoError::UnsupportedTransport);
        }
        let mapping = assign_memory_bar(config, capability.bar, next_mmio)?;
        mappings[*mapping_count] = mapping;
        *mapping_count += 1;
        mapping
    };
    let end = (capability.offset as usize)
        .checked_add(capability.length as usize)
        .ok_or(BlockIoError::UnsupportedTransport)?;
    if end > mapping.size {
        return Err(BlockIoError::UnsupportedTransport);
    }
    let physical = mapping
        .physical_base
        .checked_add(capability.offset as usize)
        .ok_or(BlockIoError::UnsupportedTransport)?;
    Ok(super::mmu::uncached_mmio_address(physical))
}

// 处理 assign memory bar 的设备发现或配置步骤，保证 VirtIO/PCI 状态按规范推进。
unsafe fn assign_memory_bar(
    config: usize,
    bar: u8,
    next_mmio: &mut usize,
) -> Result<BarMapping, BlockIoError> {
    let bar_offset = PCI_CONFIG_BAR0 + bar as usize * 4;
    let original_low = config_read_u32(config, bar_offset);
    if original_low & PCI_BAR_IO_SPACE != 0 {
        return Err(BlockIoError::UnsupportedTransport);
    }
    let memory_type = original_low & PCI_BAR_MEMORY_TYPE_MASK;
    let is_64_bit = memory_type == PCI_BAR_MEMORY_64;
    if (memory_type != 0 && !is_64_bit) || (is_64_bit && bar as usize + 1 >= PCI_BAR_COUNT) {
        return Err(BlockIoError::UnsupportedTransport);
    }
    let original_high = if is_64_bit {
        config_read_u32(config, bar_offset + 4)
    } else {
        0
    };

    let command = config_read_u16(config, PCI_CONFIG_COMMAND);
    config_write_u16(
        config,
        PCI_CONFIG_COMMAND,
        command & !PCI_COMMAND_MEMORY_SPACE,
    );
    config_write_u32(config, bar_offset, u32::MAX);
    if is_64_bit {
        config_write_u32(config, bar_offset + 4, u32::MAX);
    }
    let size_low = config_read_u32(config, bar_offset) & PCI_BAR_ADDRESS_MASK;
    let size_high = if is_64_bit {
        config_read_u32(config, bar_offset + 4)
    } else {
        0
    };
    if is_64_bit {
        config_write_u32(config, bar_offset + 4, original_high);
    }
    config_write_u32(config, bar_offset, original_low);
    config_write_u16(config, PCI_CONFIG_COMMAND, command);

    let size = if is_64_bit {
        let mask = ((size_high as u64) << 32) | size_low as u64;
        (!mask).wrapping_add(1)
    } else {
        ((!size_low).wrapping_add(1)) as u64
    };
    if size == 0 || !size.is_power_of_two() || size > usize::MAX as u64 {
        return Err(BlockIoError::UnsupportedTransport);
    }
    let size = size as usize;
    let original_base = if is_64_bit {
        (((original_high as u64) << 32) | (original_low & PCI_BAR_ADDRESS_MASK) as u64) as usize
    } else {
        (original_low & PCI_BAR_ADDRESS_MASK) as usize
    };
    let physical_base = if original_base == 0 {
        let base = align_up(*next_mmio, size).ok_or(BlockIoError::UnsupportedTransport)?;
        let end = base
            .checked_add(size)
            .ok_or(BlockIoError::UnsupportedTransport)?;
        if end > PCI_MMIO_WINDOW_END {
            return Err(BlockIoError::UnsupportedTransport);
        }
        if is_64_bit {
            config_write_u32(config, bar_offset + 4, (base as u64 >> 32) as u32);
        }
        config_write_u32(
            config,
            bar_offset,
            (base as u32 & PCI_BAR_ADDRESS_MASK) | (original_low & !PCI_BAR_ADDRESS_MASK),
        );
        *next_mmio = end;
        base
    } else {
        original_base
    };

    Ok(BarMapping {
        bar,
        physical_base,
        size,
    })
}

// align_up 是 LoongArch64 VirtIO 块设备驱动 的辅助函数，负责 align up 相关的状态更新或结果计算。
fn align_up(value: usize, alignment: usize) -> Option<usize> {
    let mask = alignment.wrapping_sub(1);
    match value.checked_add(mask) {
        Some(aligned) => Some(aligned & !mask),
        None => None,
    }
}

// 访问 pci config address 寄存器，集中处理 volatile 读写和偏移计算。
const fn pci_config_address(bus: usize, device: usize, function: usize) -> usize {
    super::mmu::uncached_mmio_address(
        PCI_ECAM_BASE | (bus << 20) | (device << 15) | (function << 12),
    )
}

// dma_fence 是 LoongArch64 VirtIO 块设备驱动 的辅助函数，负责 dma fence 相关的状态更新或结果计算。
fn dma_fence() {
    compiler_fence(Ordering::SeqCst);
    #[cfg(target_arch = "loongarch64")]
    unsafe {
        core::arch::asm!("dbar 0", options(nostack));
    }
    compiler_fence(Ordering::SeqCst);
}

// 访问 config read u8 寄存器，集中处理 volatile 读写和偏移计算。
unsafe fn config_read_u8(config: usize, offset: usize) -> u8 {
    mmio_read_u8(config + offset)
}

// 访问 config read u16 寄存器，集中处理 volatile 读写和偏移计算。
unsafe fn config_read_u16(config: usize, offset: usize) -> u16 {
    mmio_read_u16(config + offset)
}

// 访问 config read u32 寄存器，集中处理 volatile 读写和偏移计算。
unsafe fn config_read_u32(config: usize, offset: usize) -> u32 {
    mmio_read_u32(config + offset)
}

// 访问 config write u16 寄存器，集中处理 volatile 读写和偏移计算。
unsafe fn config_write_u16(config: usize, offset: usize, value: u16) {
    mmio_write_u16(config + offset, value);
}

// 访问 config write u32 寄存器，集中处理 volatile 读写和偏移计算。
unsafe fn config_write_u32(config: usize, offset: usize, value: u32) {
    mmio_write_u32(config + offset, value);
}

// 访问 mmio read u8 寄存器，集中处理 volatile 读写和偏移计算。
unsafe fn mmio_read_u8(address: usize) -> u8 {
    core::ptr::read_volatile(address as *const u8)
}

// 访问 mmio read u16 寄存器，集中处理 volatile 读写和偏移计算。
unsafe fn mmio_read_u16(address: usize) -> u16 {
    core::ptr::read_volatile(address as *const u16)
}

// 访问 mmio read u32 寄存器，集中处理 volatile 读写和偏移计算。
unsafe fn mmio_read_u32(address: usize) -> u32 {
    core::ptr::read_volatile(address as *const u32)
}

// 访问 mmio write u8 寄存器，集中处理 volatile 读写和偏移计算。
unsafe fn mmio_write_u8(address: usize, value: u8) {
    core::ptr::write_volatile(address as *mut u8, value);
}

// 访问 mmio write u16 寄存器，集中处理 volatile 读写和偏移计算。
unsafe fn mmio_write_u16(address: usize, value: u16) {
    core::ptr::write_volatile(address as *mut u16, value);
}

// 访问 mmio write u32 寄存器，集中处理 volatile 读写和偏移计算。
unsafe fn mmio_write_u32(address: usize, value: u32) {
    core::ptr::write_volatile(address as *mut u32, value);
}

// 访问 mmio write u64 寄存器，集中处理 volatile 读写和偏移计算。
unsafe fn mmio_write_u64(address: usize, value: u64) {
    mmio_write_u32(address, value as u32);
    mmio_write_u32(address + 4, (value >> 32) as u32);
}
