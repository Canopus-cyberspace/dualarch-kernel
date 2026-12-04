use super::*;

// 计算或更新 table pte，保持页对齐、权限位和地址边界一致。
pub(super) const fn table_pte(phys: usize) -> usize {
    ((phys >> 12) << 10) | PTE_V
}

// 计算或更新 leaf pte，保持页对齐、权限位和地址边界一致。
pub(super) const fn leaf_pte(phys: usize, flags: usize) -> usize {
    ((phys >> 12) << 10) | flags | PTE_V | PTE_A | PTE_D
}

// 计算或更新 pte phys，保持页对齐、权限位和地址边界一致。
pub(super) const fn pte_phys(pte: usize) -> usize {
    ((pte >> 10) << 12) & !0xfff
}

// 计算或更新 pte is leaf，保持页对齐、权限位和地址边界一致。
pub(super) const fn pte_is_leaf(pte: usize) -> bool {
    pte & (PTE_R | PTE_W | PTE_X) != 0
}

// 计算或更新 pte is cow，保持页对齐、权限位和地址边界一致。
pub(super) const fn pte_is_cow(pte: usize) -> bool {
    pte & PTE_COW != 0
}

// 计算或更新 pte is protected user leaf，保持页对齐、权限位和地址边界一致。
pub(super) const fn pte_is_protected_user_leaf(pte: usize, level: usize) -> bool {
    level == 0 && pte & PTE_V != 0 && pte & PTE_U != 0 && !pte_is_leaf(pte)
}

// root_index 是 RISC-V 页表管理 的辅助函数，负责 root index 相关的状态更新或结果计算。
pub(super) const fn root_index(virt: usize) -> usize {
    (virt >> 30) & 0x1ff
}

// level1_index 是 RISC-V 页表管理 的辅助函数，负责 level1 index 相关的状态更新或结果计算。
pub(super) const fn level1_index(virt: usize) -> usize {
    (virt >> 21) & 0x1ff
}

// level0_index 是 RISC-V 页表管理 的辅助函数，负责 level0 index 相关的状态更新或结果计算。
pub(super) const fn level0_index(virt: usize) -> usize {
    (virt >> 12) & 0x1ff
}

// level_index 是 RISC-V 页表管理 的辅助函数，负责 level index 相关的状态更新或结果计算。
pub(super) const fn level_index(virt: usize, level: usize) -> usize {
    match level {
        2 => root_index(virt),
        1 => level1_index(virt),
        _ => level0_index(virt),
    }
}

// 返回两个 usize 的较小值，供无标准库路径复用。
pub(super) const fn min_usize(lhs: usize, rhs: usize) -> usize {
    if lhs < rhs {
        lhs
    } else {
        rhs
    }
}

// 计算或更新 user pte flags，保持页对齐、权限位和地址边界一致。
pub(super) fn user_pte_flags(flags: MappingFlags) -> usize {
    let mut pte = PTE_U;
    if flags.is_readable() {
        pte |= PTE_R;
    }
    if flags.is_writable() {
        pte |= PTE_W;
    }
    if flags.is_executable() {
        pte |= PTE_X;
    }
    pte
}

// cow_shared_flags 是 RISC-V 页表管理 的辅助函数，负责 cow shared flags 相关的状态更新或结果计算。
pub(super) fn cow_shared_flags(pte: usize) -> usize {
    (pte & (PTE_R | PTE_X | PTE_U)) | PTE_COW
}

// 计算或更新 protected user pte flags，保持页对齐、权限位和地址边界一致。
pub(super) fn protected_user_pte_flags(raw: usize, flags: MappingFlags) -> usize {
    let mut pte = user_pte_flags(flags);
    if pte_is_cow(raw) {
        pte &= !PTE_W;
        pte |= PTE_COW;
    }
    pte
}

// kernel_identity_window_contains 是 RISC-V 页表管理 的辅助函数，负责 kernel identity window contains 相关的状态更新或结果计算。
pub(super) const fn kernel_identity_window_contains(address: usize) -> bool {
    KERNEL_IDENTITY_BASE <= address && address < KERNEL_IDENTITY_END
}
