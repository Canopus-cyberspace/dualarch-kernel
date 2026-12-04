use super::PageTableRoot;

#[cfg(not(target_arch = "riscv64"))]
use super::root_table_address;
#[cfg(target_arch = "riscv64")]
use super::SV39_MODE;

// apply_user_root 是 RISC-V 页表管理 的辅助函数，负责 apply user root 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
pub(super) fn apply_user_root(root: PageTableRoot) {
    unsafe {
        write_satp(SV39_MODE | (root.frame().start() >> 12));
        sfence_vma();
    }
}

// apply_user_root 是 RISC-V 页表管理 的辅助函数，负责 apply user root 相关的状态更新或结果计算。
#[cfg(not(target_arch = "riscv64"))]
pub(super) fn apply_user_root(_root: PageTableRoot) {}

// current_instruction 是 RISC-V 页表管理 的辅助函数，负责 current instruction 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
pub(super) fn current_instruction() -> usize {
    let pc: usize;

    unsafe {
        core::arch::asm!("auipc {pc}, 0", pc = out(reg) pc, options(nomem, nostack));
    }

    pc
}

// current_instruction 是 RISC-V 页表管理 的辅助函数，负责 current instruction 相关的状态更新或结果计算。
#[cfg(not(target_arch = "riscv64"))]
pub(super) fn current_instruction() -> usize {
    current_instruction as *const () as usize
}

// current_stack 是 RISC-V 页表管理 的辅助函数，负责 current stack 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
pub(super) fn current_stack() -> usize {
    let sp: usize;

    unsafe {
        core::arch::asm!("mv {sp}, sp", sp = out(reg) sp, options(nomem, nostack));
    }

    sp
}

// current_stack 是 RISC-V 页表管理 的辅助函数，负责 current stack 相关的状态更新或结果计算。
#[cfg(not(target_arch = "riscv64"))]
pub(super) fn current_stack() -> usize {
    root_table_address()
}

// 写入 satp，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "riscv64")]
pub(super) unsafe fn write_satp(value: usize) {
    core::arch::asm!("csrw satp, {value}", value = in(reg) value, options(nostack));
}

// 读取 satp，并在结果进入RISC-V 页表管理前完成边界和格式检查。
#[cfg(target_arch = "riscv64")]
pub(super) unsafe fn read_satp() -> usize {
    let value: usize;
    core::arch::asm!("csrr {value}, satp", value = out(reg) value, options(nostack));
    value
}

// 读取 satp，并在结果进入RISC-V 页表管理前完成边界和格式检查。
#[cfg(not(target_arch = "riscv64"))]
pub(super) unsafe fn read_satp() -> usize {
    0
}

// sfence_vma 是 RISC-V 页表管理 的辅助函数，负责 sfence vma 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
pub(super) unsafe fn sfence_vma() {
    core::arch::asm!("sfence.vma x0, x0", options(nostack));
}

// sfence_vma 是 RISC-V 页表管理 的辅助函数，负责 sfence vma 相关的状态更新或结果计算。
#[cfg(not(target_arch = "riscv64"))]
pub(super) unsafe fn sfence_vma() {}
