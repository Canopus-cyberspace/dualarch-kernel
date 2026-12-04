use super::*;

// 返回两个 usize 的较小值，供无标准库路径复用。
pub(super) const fn min_usize(left: usize, right: usize) -> usize {
    if left < right {
        left
    } else {
        right
    }
}

// root_index 是 LoongArch64 页表管理 的辅助函数，负责 root index 相关的状态更新或结果计算。
pub(super) const fn root_index(address: usize) -> usize {
    level_index(address, USER_ROOT_LEVEL)
}

// level1_index 是 LoongArch64 页表管理 的辅助函数，负责 level1 index 相关的状态更新或结果计算。
pub(super) const fn level1_index(address: usize) -> usize {
    level_index(address, 1)
}

// level0_index 是 LoongArch64 页表管理 的辅助函数，负责 level0 index 相关的状态更新或结果计算。
pub(super) const fn level0_index(address: usize) -> usize {
    level_index(address, 0)
}

// level_index 是 LoongArch64 页表管理 的辅助函数，负责 level index 相关的状态更新或结果计算。
pub(super) const fn level_index(address: usize, level: usize) -> usize {
    (address >> (PAGE_SHIFT + level * PAGE_TABLE_BITS)) & PAGE_TABLE_INDEX_MASK
}

// 计算或更新 table pte，保持页对齐、权限位和地址边界一致。
pub(super) const fn table_pte(physical_address: usize) -> usize {
    physical_address & PAGE_TABLE_PHYS_MASK
}

// 计算或更新 leaf pte，保持页对齐、权限位和地址边界一致。
pub(super) const fn leaf_pte(physical_address: usize, flags: usize) -> usize {
    (physical_address & PAGE_TABLE_PHYS_MASK) | flags
}

// 计算或更新 pte phys，保持页对齐、权限位和地址边界一致。
pub(super) const fn pte_phys(pte: usize) -> usize {
    pte & PAGE_TABLE_PHYS_MASK
}

// 计算或更新 pte is leaf，保持页对齐、权限位和地址边界一致。
pub(super) const fn pte_is_leaf(pte: usize) -> bool {
    pte & PTE_PRESENT != 0
}

// 计算或更新 pte is cow，保持页对齐、权限位和地址边界一致。
pub(super) const fn pte_is_cow(pte: usize) -> bool {
    pte & PTE_COW != 0
}

// 计算或更新 user pte flags，保持页对齐、权限位和地址边界一致。
pub(super) const fn user_pte_flags(flags: MappingFlags) -> usize {
    let mut pte = PTE_PRESENT | PTE_VALID | PTE_PLV_USER | PTE_CACHE_COHERENT;
    if flags.is_writable() {
        pte |= PTE_WRITE | PTE_DIRTY | PTE_MODIFIED;
    }
    if !flags.is_readable() {
        pte |= PTE_NO_READ;
    }
    if !flags.is_executable() {
        pte |= PTE_NO_EXEC;
    }
    pte
}

// cow_shared_flags 是 LoongArch64 页表管理 的辅助函数，负责 cow shared flags 相关的状态更新或结果计算。
pub(super) const fn cow_shared_flags(pte: usize) -> usize {
    (pte & !PAGE_TABLE_PHYS_MASK & !(PTE_WRITE | PTE_DIRTY)) | PTE_COW
}

// 计算或更新 protected user pte flags，保持页对齐、权限位和地址边界一致。
pub(super) const fn protected_user_pte_flags(raw: usize, flags: MappingFlags) -> usize {
    let mut pte = user_pte_flags(flags);
    if pte_is_cow(raw) {
        pte &= !(PTE_WRITE | PTE_DIRTY);
        pte |= PTE_COW;
    }
    pte
}

// low_direct_map_contains 是 LoongArch64 页表管理 的辅助函数，负责 low direct map contains 相关的状态更新或结果计算。
pub(super) const fn low_direct_map_contains(address: usize) -> bool {
    address < LOW_DIRECT_MAP_LIMIT
}
