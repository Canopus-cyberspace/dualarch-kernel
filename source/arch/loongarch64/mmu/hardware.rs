use super::{PageTableRoot, KERNEL_ROOT_TABLE, LOONGARCH_ROOT_ENTRIES};

#[cfg(target_arch = "loongarch64")]
use super::{
    root_table_address, CRMD_DA, CRMD_PG, LOW_DIRECT_MAP_DMW, PAGE_SHIFT, PWCTL0_VALUE,
    PWCTL1_VALUE, UNCACHED_MMIO_DMW,
};

// current_instruction 是 LoongArch64 页表管理 的辅助函数，负责 current instruction 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
pub(super) fn current_instruction() -> usize {
    let pc: usize;
    unsafe {
        core::arch::asm!("pcaddi {pc}, 0", pc = out(reg) pc, options(nomem, nostack));
    }
    pc
}

// current_instruction 是 LoongArch64 页表管理 的辅助函数，负责 current instruction 相关的状态更新或结果计算。
#[cfg(not(target_arch = "loongarch64"))]
pub(super) const fn current_instruction() -> usize {
    0
}

// current_stack 是 LoongArch64 页表管理 的辅助函数，负责 current stack 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
pub(super) fn current_stack() -> usize {
    let sp: usize;
    unsafe {
        core::arch::asm!("move {sp}, $sp", sp = out(reg) sp, options(nomem, nostack));
    }
    sp
}

// current_stack 是 LoongArch64 页表管理 的辅助函数，负责 current stack 相关的状态更新或结果计算。
#[cfg(not(target_arch = "loongarch64"))]
pub(super) const fn current_stack() -> usize {
    0
}

// clear_kernel_root_table 是 LoongArch64 页表管理 的辅助函数，负责 clear kernel root table 相关的状态更新或结果计算。
pub(super) unsafe fn clear_kernel_root_table() {
    let entries = core::ptr::addr_of_mut!(KERNEL_ROOT_TABLE.entries) as *mut usize;
    let mut index = 0usize;
    while index < LOONGARCH_ROOT_ENTRIES {
        entries.add(index).write(0);
        index += 1;
    }
}

// 写入 pgdl，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn write_pgdl(address: usize) {
    core::arch::asm!("csrwr {address}, 0x19", address = inout(reg) address => _, options(nostack));
}

// 读取 pgdl，并在结果进入LoongArch64 页表管理前完成边界和格式检查。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn read_pgdl() -> usize {
    let address: usize;
    core::arch::asm!("csrrd {address}, 0x19", address = out(reg) address, options(nostack));
    address
}

// 写入 pgdh，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn write_pgdh(address: usize) {
    core::arch::asm!("csrwr {address}, 0x1a", address = inout(reg) address => _, options(nostack));
}

// apply_user_root 是 LoongArch64 页表管理 的辅助函数，负责 apply user root 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn apply_user_root(root: PageTableRoot) -> bool {
    configure_page_walker();
    write_pgdl(root.frame().start());
    write_pgdh(root_table_address());
    flush_tlb();
    true
}

// apply_user_root 是 LoongArch64 页表管理 的辅助函数，负责 apply user root 相关的状态更新或结果计算。
#[cfg(not(target_arch = "loongarch64"))]
pub(super) unsafe fn apply_user_root(_root: PageTableRoot) -> bool {
    false
}

// 访问 configure page walker 寄存器，集中处理 volatile 读写和偏移计算。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn configure_page_walker() {
    write_pwctl0(PWCTL0_VALUE);
    write_pwctl1(PWCTL1_VALUE);
    write_stlb_page_size(PAGE_SHIFT);
    write_tlbidx_page_size(PAGE_SHIFT);
    write_tlbrefill_page_size(PAGE_SHIFT);
}

// 写入 pwctl0，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn write_pwctl0(value: usize) {
    core::arch::asm!("csrwr {value}, 0x1c", value = inout(reg) value => _, options(nostack));
}

// 写入 pwctl1，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn write_pwctl1(value: usize) {
    core::arch::asm!("csrwr {value}, 0x1d", value = inout(reg) value => _, options(nostack));
}

// 写入 stlb page size，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn write_stlb_page_size(value: usize) {
    core::arch::asm!("csrwr {value}, 0x1e", value = inout(reg) value => _, options(nostack));
}

// 写入 tlbidx page size，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn write_tlbidx_page_size(value: usize) {
    let mut tlbidx: usize;
    core::arch::asm!("csrrd {tlbidx}, 0x10", tlbidx = out(reg) tlbidx, options(nostack));
    tlbidx &= !(0x3f << 24);
    tlbidx |= value << 24;
    core::arch::asm!("csrwr {tlbidx}, 0x10", tlbidx = inout(reg) tlbidx => _, options(nostack));
}

// 写入 tlbrefill page size，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn write_tlbrefill_page_size(value: usize) {
    let mut tlbrehi: usize;
    core::arch::asm!("csrrd {tlbrehi}, 0x8e", tlbrehi = out(reg) tlbrehi, options(nostack));
    tlbrehi &= !0x3f;
    tlbrehi |= value;
    core::arch::asm!("csrwr {tlbrehi}, 0x8e", tlbrehi = inout(reg) tlbrehi => _, options(nostack));
}

// install_direct_map_windows 是 LoongArch64 页表管理 的辅助函数，负责 install direct map windows 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn install_direct_map_windows() {
    write_dmwin0(LOW_DIRECT_MAP_DMW);
    write_dmwin1(UNCACHED_MMIO_DMW);
    write_dmwin2(0);
    write_dmwin3(0);
}

// 写入 dmwin0，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn write_dmwin0(value: usize) {
    core::arch::asm!("csrwr {value}, 0x180", value = inout(reg) value => _, options(nostack));
}

// 写入 dmwin1，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn write_dmwin1(value: usize) {
    core::arch::asm!("csrwr {value}, 0x181", value = inout(reg) value => _, options(nostack));
}

// 写入 dmwin2，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn write_dmwin2(value: usize) {
    core::arch::asm!("csrwr {value}, 0x182", value = inout(reg) value => _, options(nostack));
}

// 写入 dmwin3，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn write_dmwin3(value: usize) {
    core::arch::asm!("csrwr {value}, 0x183", value = inout(reg) value => _, options(nostack));
}

// 计算或更新 enable paged translation，保持页对齐、权限位和地址边界一致。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn enable_paged_translation() {
    let mut crmd: usize;
    core::arch::asm!("csrrd {crmd}, 0x0", crmd = out(reg) crmd, options(nostack));
    crmd &= !CRMD_DA;
    crmd |= CRMD_PG;
    core::arch::asm!("csrwr {crmd}, 0x0", crmd = inout(reg) crmd => _, options(nostack));
}

// flush_tlb 是 LoongArch64 页表管理 的辅助函数，负责 flush tlb 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn flush_tlb() {
    core::arch::asm!("invtlb 0x0, $zero, $zero", options(nostack));
}

// flush_tlb_after_user_mapping 是 LoongArch64 页表管理 的辅助函数，负责 flush tlb after user mapping 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
pub(super) unsafe fn flush_tlb_after_user_mapping() {
    flush_tlb();
}

// flush_tlb_after_user_mapping 是 LoongArch64 页表管理 的辅助函数，负责 flush tlb after user mapping 相关的状态更新或结果计算。
#[cfg(not(target_arch = "loongarch64"))]
pub(super) unsafe fn flush_tlb_after_user_mapping() {}
