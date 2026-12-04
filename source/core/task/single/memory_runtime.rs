use super::*;
use crate::core::mm::PAGE_SIZE;

// NO_SHARED_FILE_INODE 是单任务运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const NO_SHARED_FILE_INODE: usize = 0;

// UserSharedFileVma 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserSharedFileVma {
    start: usize,
    end: usize,
    inode: u32,
    file_page_offset: usize,
    file_byte_len: usize,
}

// 集中实现 UserSharedFileVma 的方法，确保字段不变量只在类型内部被维护。
impl UserSharedFileVma {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    const fn new(
        start: usize,
        end: usize,
        inode: usize,
        file_page_offset: usize,
        file_byte_len: usize,
    ) -> Option<Self> {
        if inode == NO_SHARED_FILE_INODE || inode > u32::MAX as usize {
            return None;
        }
        Some(Self {
            start,
            end,
            inode: inode as u32,
            file_page_offset,
            file_byte_len,
        })
    }

    // 返回 start 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn start(self) -> usize {
        self.start
    }

    // 返回 end 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn end(self) -> usize {
        self.end
    }

    // 返回 inode 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn inode(self) -> u32 {
        self.inode
    }

    // 返回 file byte len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn file_byte_len(self) -> usize {
        self.file_byte_len
    }

    // 处理 file offset for 的文件资源，统一 fd 所有权、权限检查和错误返回。
    pub fn file_offset_for(self, address: usize) -> Option<u64> {
        if address < self.start || address >= self.end {
            return None;
        }
        let byte_delta = address.checked_sub(self.start)?;
        let file_base = self.file_page_offset.checked_mul(PAGE_SIZE)?;
        file_base
            .checked_add(byte_delta)
            .map(|offset| offset as u64)
    }
}

// UserVmaMapEntry 是 单任务运行时 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserVmaMapEntry {
    start: usize,
    end: usize,
    flags: MappingFlags,
    file_inode: u32,
    file_page_offset: usize,
}

// 集中实现 UserVmaMapEntry 的方法，确保字段不变量只在类型内部被维护。
impl UserVmaMapEntry {
    // EMPTY 是单任务运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    const EMPTY: Self = Self {
        start: 0,
        end: 0,
        flags: MappingFlags::from_bits(0),
        file_inode: 0,
        file_page_offset: 0,
    };

    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    const fn new(
        start: usize,
        end: usize,
        flags: MappingFlags,
        file_inode: usize,
        file_page_offset: usize,
    ) -> Option<Self> {
        if start >= end || file_inode > u32::MAX as usize {
            return None;
        }
        Some(Self {
            start,
            end,
            flags,
            file_inode: file_inode as u32,
            file_page_offset,
        })
    }

    // 返回 start 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn start(self) -> usize {
        self.start
    }

    // 返回 end 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn end(self) -> usize {
        self.end
    }

    // 返回 flags 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn flags(self) -> MappingFlags {
        self.flags
    }

    // 返回 file inode 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn file_inode(self) -> Option<u32> {
        if self.file_inode == 0 {
            None
        } else {
            Some(self.file_inode)
        }
    }

    // 返回 file offset 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn file_offset(self) -> Option<u64> {
        self.file_page_offset
            .checked_mul(PAGE_SIZE)
            .map(|offset| offset as u64)
    }
}

// UserVmaMapSnapshot 是 单任务运行时 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserVmaMapSnapshot {
    entries: [UserVmaMapEntry; VMA_SLOT_COUNT],
    len: usize,
}

// 集中实现 UserVmaMapSnapshot 的方法，确保字段不变量只在类型内部被维护。
impl UserVmaMapSnapshot {
    // 构造 单任务运行时 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            entries: [UserVmaMapEntry::EMPTY; VMA_SLOT_COUNT],
            len: 0,
        }
    }

    // 构造 from slot 对应值，并在入口处建立字段之间的不变量。
    fn from_slot(slot: &UserMemorySlot) -> Self {
        let vmas = VmaSnapshot::load_from(slot);
        let mut snapshot = Self::empty();
        let mut index = 0usize;
        while index < VMA_SLOT_COUNT {
            if vmas.active(index) {
                if let Some(entry) = UserVmaMapEntry::new(
                    vmas.start[index],
                    vmas.end[index],
                    MappingFlags::from_bits(vmas.flags[index] as u8),
                    vmas.file_inode[index],
                    vmas.file_page_offset[index],
                ) {
                    snapshot.push_sorted(entry);
                }
            }
            index += 1;
        }
        snapshot
    }

    // 把 sorted 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn push_sorted(&mut self, entry: UserVmaMapEntry) {
        if self.len >= self.entries.len() {
            return;
        }
        let mut index = self.len;
        while index > 0 && self.entries[index - 1].start() > entry.start() {
            self.entries[index] = self.entries[index - 1];
            index -= 1;
        }
        self.entries[index] = entry;
        self.len += 1;
    }

    // 返回 len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn len(&self) -> usize {
        self.len
    }

    // entry 是 单任务运行时 的辅助函数，负责 entry 相关的状态更新或结果计算。
    pub const fn entry(&self, index: usize) -> Option<UserVmaMapEntry> {
        if index < self.len {
            Some(self.entries[index])
        } else {
            None
        }
    }
}

// single_user_vma_map_snapshot 是 单任务运行时 的辅助函数，负责 single user vma map snapshot 相关的状态更新或结果计算。
pub fn single_user_vma_map_snapshot(pid: Pid) -> Option<UserVmaMapSnapshot> {
    let index = shared_user_memory_slot_for_pid(pid.value())?;
    Some(UserVmaMapSnapshot::from_slot(&USER_MEMORY_SLOTS[index]))
}

// single_set_user_memory_state 是 单任务运行时 的辅助函数，负责 single set user memory state 相关的状态更新或结果计算。
pub fn single_set_user_memory_state(heap_base: usize, program_break: usize, mmap_cursor: usize) {
    let mut vmas = VmaSnapshot::empty();
    if heap_base < program_break {
        let _ = vmas.insert_bounds(
            heap_base,
            program_break,
            flags_bits(MappingFlags::USER_DATA),
            backing_bits(UserFaultBacking::DemandZero),
            NO_SHARED_FILE_INODE,
            0,
            0,
        );
    }
    commit_user_memory_state(heap_base, program_break, mmap_cursor, vmas);
}

// 计算或更新 single set user memory state from address space，保持页对齐、权限位和地址边界一致。
pub fn single_set_user_memory_state_from_address_space(
    heap_base: usize,
    program_break: usize,
    mmap_cursor: usize,
    address_space: UserAddressSpace,
) -> bool {
    let mut vmas = VmaSnapshot::empty();
    if !vmas.insert_address_space(address_space) {
        return false;
    }
    if heap_base < program_break
        && !vmas.insert_bounds(
            heap_base,
            program_break,
            flags_bits(MappingFlags::USER_DATA),
            backing_bits(UserFaultBacking::DemandZero),
            NO_SHARED_FILE_INODE,
            0,
            0,
        )
    {
        return false;
    }

    commit_user_memory_state(heap_base, program_break, mmap_cursor, vmas);
    true
}

// commit_user_memory_state 是 单任务运行时 的辅助函数，负责 commit user memory state 相关的状态更新或结果计算。
fn commit_user_memory_state(
    heap_base: usize,
    program_break: usize,
    mmap_cursor: usize,
    vmas: VmaSnapshot,
) {
    let slot = active_user_memory_slot();
    slot.heap_base.store(heap_base, Ordering::Release);
    slot.program_break.store(program_break, Ordering::Release);
    slot.mmap_cursor.store(mmap_cursor, Ordering::Release);
    vmas.store();
}

// single_heap_base 是 单任务运行时 的辅助函数，负责 single heap base 相关的状态更新或结果计算。
pub fn single_heap_base() -> usize {
    active_user_memory_slot().heap_base.load(Ordering::Acquire)
}

// single_program_break 是 单任务运行时 的辅助函数，负责 single program break 相关的状态更新或结果计算。
pub fn single_program_break() -> usize {
    active_user_memory_slot()
        .program_break
        .load(Ordering::Acquire)
}

// single_set_program_break 是 单任务运行时 的辅助函数，负责 single set program break 相关的状态更新或结果计算。
pub fn single_set_program_break(program_break: usize) {
    active_user_memory_slot()
        .program_break
        .store(program_break, Ordering::Release);
}

// single_mmap_cursor 是 单任务运行时 的辅助函数，负责 single mmap cursor 相关的状态更新或结果计算。
pub fn single_mmap_cursor() -> usize {
    active_user_memory_slot()
        .mmap_cursor
        .load(Ordering::Acquire)
}

// single_set_mmap_cursor 是 单任务运行时 的辅助函数，负责 single set mmap cursor 相关的状态更新或结果计算。
pub fn single_set_mmap_cursor(cursor: usize) {
    active_user_memory_slot()
        .mmap_cursor
        .store(cursor, Ordering::Release);
}

// 计算或更新 single classify user page fault，保持页对齐、权限位和地址边界一致。
pub fn single_classify_user_page_fault(
    address: usize,
    access: UserFaultAccess,
) -> UserFaultDisposition {
    let slot = active_user_memory_slot();
    match slot.find_vma(address) {
        Some(vma) if access.is_allowed_by(vma.flags) => UserFaultDisposition::MappedRegion {
            page_start: user_fault_page_start(address),
            flags: vma.flags,
            backing: vma.backing,
        },
        Some(vma) => UserFaultDisposition::PermissionDenied {
            region_start: vma.start,
            region_end: vma.end,
            flags: vma.flags,
        },
        None => classify_heap_user_page_fault(slot, address, access),
    }
}

// 计算或更新 classify heap user page fault，保持页对齐、权限位和地址边界一致。
fn classify_heap_user_page_fault(
    slot: &UserMemorySlot,
    address: usize,
    access: UserFaultAccess,
) -> UserFaultDisposition {
    let heap_base = slot.heap_base.load(Ordering::Acquire);
    let program_break = slot.program_break.load(Ordering::Acquire);
    if heap_base >= program_break || address < heap_base || address >= program_break {
        return UserFaultDisposition::InvalidAddress;
    }

    let flags = MappingFlags::USER_DATA;
    if !access.is_allowed_by(flags) {
        return UserFaultDisposition::PermissionDenied {
            region_start: heap_base,
            region_end: program_break,
            flags,
        };
    }

    UserFaultDisposition::MappedRegion {
        page_start: user_fault_page_start(address),
        flags,
        backing: UserFaultBacking::DemandZero,
    }
}

// single_user_vma_overlaps 是 单任务运行时 的辅助函数，负责 single user vma overlaps 相关的状态更新或结果计算。
pub fn single_user_vma_overlaps(start: usize, byte_len: usize) -> bool {
    let (start, end) = match VmaSnapshot::range(start, byte_len) {
        Some(range) => range,
        None => return false,
    };

    active_user_memory_slot().overlaps_vma_range(start, end)
}

// single_user_vma_covers 是 单任务运行时 的辅助函数，负责 single user vma covers 相关的状态更新或结果计算。
pub fn single_user_vma_covers(start: usize, byte_len: usize) -> bool {
    let (start, end) = match VmaSnapshot::range(start, byte_len) {
        Some(range) => range,
        None => return false,
    };

    active_user_memory_slot().covers_vma_range(start, end)
}

// single_user_vma_allows_zero_fill 是 单任务运行时 的辅助函数，负责 single user vma allows zero fill 相关的状态更新或结果计算。
pub fn single_user_vma_allows_zero_fill(start: usize, byte_len: usize) -> bool {
    let (start, end) = match VmaSnapshot::range(start, byte_len) {
        Some(range) => range,
        None => return false,
    };

    VmaSnapshot::load().covers_bounds_with_zero_fill(start, end)
}

// single_user_vma_uniform_mapping 是 单任务运行时 的辅助函数，负责 single user vma uniform mapping 相关的状态更新或结果计算。
pub fn single_user_vma_uniform_mapping(
    start: usize,
    byte_len: usize,
) -> Option<(MappingFlags, UserFaultBacking)> {
    let (start, end) = VmaSnapshot::range(start, byte_len)?;
    let (flags, backing) = VmaSnapshot::load().uniform_mapping_bounds(start, end)?;
    Some((
        MappingFlags::from_bits(flags as u8),
        backing_from_bits(backing),
    ))
}

// single_user_vma_end_at 是 单任务运行时 的辅助函数，负责 single user vma end at 相关的状态更新或结果计算。
pub fn single_user_vma_end_at(address: usize) -> Option<usize> {
    active_user_memory_slot()
        .find_vma(address)
        .map(|vma| vma.end)
}

// 处理 single user shared file vma at 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn single_user_shared_file_vma_at(address: usize) -> Option<UserSharedFileVma> {
    let vma = active_user_memory_slot().find_vma(address)?;
    UserSharedFileVma::new(
        vma.start,
        vma.end,
        vma.file_inode,
        vma.file_page_offset,
        vma.file_byte_len,
    )
}

// 处理 single user shared file vma covers 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn single_user_shared_file_vma_covers(start: usize, byte_len: usize) -> bool {
    let (start, end) = match VmaSnapshot::range(start, byte_len) {
        Some(range) => range,
        None => return false,
    };
    match VmaSnapshot::load().uniform_file_bounds(start, end) {
        Some((inode, _, _)) => inode != NO_SHARED_FILE_INODE,
        None => false,
    }
}

// 计算或更新 single mark shared file page dirty，保持页对齐、权限位和地址边界一致。
pub fn single_mark_shared_file_page_dirty(page_start: usize) -> bool {
    if single_user_shared_file_vma_at(page_start).is_none() {
        return false;
    }
    active_user_memory_slot().mark_shared_file_page_dirty(page_start)
}

// 计算或更新 single shared file page dirty，保持页对齐、权限位和地址边界一致。
pub fn single_shared_file_page_dirty(page_start: usize) -> bool {
    active_user_memory_slot().shared_file_page_dirty(page_start)
}

// 计算或更新 single clear shared file page dirty，保持页对齐、权限位和地址边界一致。
pub fn single_clear_shared_file_page_dirty(page_start: usize) {
    active_user_memory_slot().clear_shared_file_page_dirty(page_start);
}

// 处理 single clear shared file dirty range 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn single_clear_shared_file_dirty_range(start: usize, byte_len: usize) {
    if let Some(end) = start.checked_add(byte_len) {
        active_user_memory_slot().clear_shared_file_dirty_range(start, end);
    }
}

// single_user_vma_projected_bytes_after_register 是 单任务运行时 的辅助函数，负责 single user vma projected bytes after register 相关的状态更新或结果计算。
pub fn single_user_vma_projected_bytes_after_register(
    start: usize,
    byte_len: usize,
    flags: MappingFlags,
    backing: UserFaultBacking,
) -> Option<usize> {
    let mut vmas = VmaSnapshot::load();
    if !vmas.insert_range(start, byte_len, flags_bits(flags), backing_bits(backing)) {
        return None;
    }
    vmas.mapped_bytes()
}

// 处理 single user vma projected bytes after register shared file 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn single_user_vma_projected_bytes_after_register_shared_file(
    start: usize,
    byte_len: usize,
    flags: MappingFlags,
    backing: UserFaultBacking,
    inode: u32,
    file_offset: u64,
    file_byte_len: u64,
) -> Option<usize> {
    let mut vmas = VmaSnapshot::load();
    if !vmas.insert_file_range(
        start,
        byte_len,
        flags_bits(flags),
        backing_bits(backing),
        inode as usize,
        file_page_offset(file_offset),
        file_byte_len as usize,
    ) {
        return None;
    }
    vmas.mapped_bytes()
}

// single_user_vma_projected_bytes_after_replace 是 单任务运行时 的辅助函数，负责 single user vma projected bytes after replace 相关的状态更新或结果计算。
pub fn single_user_vma_projected_bytes_after_replace(
    start: usize,
    byte_len: usize,
    flags: MappingFlags,
    backing: UserFaultBacking,
) -> Option<usize> {
    let mut vmas = VmaSnapshot::load();
    if !vmas.replace_range(start, byte_len, flags_bits(flags), backing_bits(backing)) {
        return None;
    }
    vmas.mapped_bytes()
}

// 处理 single user vma projected bytes after replace shared file 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn single_user_vma_projected_bytes_after_replace_shared_file(
    start: usize,
    byte_len: usize,
    flags: MappingFlags,
    backing: UserFaultBacking,
    inode: u32,
    file_offset: u64,
    file_byte_len: u64,
) -> Option<usize> {
    let mut vmas = VmaSnapshot::load();
    if !vmas.replace_file_range(
        start,
        byte_len,
        flags_bits(flags),
        backing_bits(backing),
        inode as usize,
        file_page_offset(file_offset),
        file_byte_len as usize,
    ) {
        return None;
    }
    vmas.mapped_bytes()
}

// single_user_vma_projected_bytes_after_move 是 单任务运行时 的辅助函数，负责 single user vma projected bytes after move 相关的状态更新或结果计算。
pub fn single_user_vma_projected_bytes_after_move(
    old_start: usize,
    old_byte_len: usize,
    new_start: usize,
    new_byte_len: usize,
) -> Option<usize> {
    let mut vmas = VmaSnapshot::load();
    if !vmas.move_range(old_start, old_byte_len, new_start, new_byte_len) {
        return None;
    }
    vmas.mapped_bytes()
}

// single_user_vma_mapped_bytes 是 单任务运行时 的辅助函数，负责 single user vma mapped bytes 相关的状态更新或结果计算。
pub fn single_user_vma_mapped_bytes() -> Option<usize> {
    VmaSnapshot::load().mapped_bytes()
}

// single_find_free_user_vma 是 单任务运行时 的辅助函数，负责 single find free user vma 相关的状态更新或结果计算。
pub fn single_find_free_user_vma(
    start_hint: usize,
    byte_len: usize,
    limit: usize,
    align: usize,
) -> Option<usize> {
    let snapshot = VmaSnapshot::load();
    let mut start = align_up_usize(start_hint, align)?;
    loop {
        let end = start.checked_add(byte_len)?;
        if end > limit {
            return None;
        }
        match snapshot.overlap_end(start, end) {
            Some(next_start) => start = align_up_usize(next_start, align)?,
            None => return Some(start),
        }
    }
}

// single_register_user_vma 是 单任务运行时 的辅助函数，负责 single register user vma 相关的状态更新或结果计算。
pub fn single_register_user_vma(start: usize, byte_len: usize, flags: MappingFlags) -> bool {
    single_register_user_vma_with_backing(start, byte_len, flags, UserFaultBacking::DemandZero)
}

// single_register_user_vma_with_backing 是 单任务运行时 的辅助函数，负责 single register user vma with backing 相关的状态更新或结果计算。
pub fn single_register_user_vma_with_backing(
    start: usize,
    byte_len: usize,
    flags: MappingFlags,
    backing: UserFaultBacking,
) -> bool {
    let mut vmas = VmaSnapshot::load();
    if !vmas.insert_range(start, byte_len, flags_bits(flags), backing_bits(backing)) {
        return false;
    }
    vmas.store();
    true
}

// 处理 single register user shared file vma 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn single_register_user_shared_file_vma(
    start: usize,
    byte_len: usize,
    flags: MappingFlags,
    backing: UserFaultBacking,
    inode: u32,
    file_offset: u64,
    file_byte_len: u64,
) -> bool {
    let mut vmas = VmaSnapshot::load();
    if !vmas.insert_file_range(
        start,
        byte_len,
        flags_bits(flags),
        backing_bits(backing),
        inode as usize,
        file_page_offset(file_offset),
        file_byte_len as usize,
    ) {
        return false;
    }
    vmas.store();
    true
}

// single_replace_user_vma 是 单任务运行时 的辅助函数，负责 single replace user vma 相关的状态更新或结果计算。
pub fn single_replace_user_vma(start: usize, byte_len: usize, flags: MappingFlags) -> bool {
    single_replace_user_vma_with_backing(start, byte_len, flags, UserFaultBacking::DemandZero)
}

// single_replace_user_vma_with_backing 是 单任务运行时 的辅助函数，负责 single replace user vma with backing 相关的状态更新或结果计算。
pub fn single_replace_user_vma_with_backing(
    start: usize,
    byte_len: usize,
    flags: MappingFlags,
    backing: UserFaultBacking,
) -> bool {
    let mut vmas = VmaSnapshot::load();
    if !vmas.replace_range(start, byte_len, flags_bits(flags), backing_bits(backing)) {
        return false;
    }
    vmas.store();
    true
}

// 处理 single replace user shared file vma 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn single_replace_user_shared_file_vma(
    start: usize,
    byte_len: usize,
    flags: MappingFlags,
    backing: UserFaultBacking,
    inode: u32,
    file_offset: u64,
    file_byte_len: u64,
) -> bool {
    let mut vmas = VmaSnapshot::load();
    if !vmas.replace_file_range(
        start,
        byte_len,
        flags_bits(flags),
        backing_bits(backing),
        inode as usize,
        file_page_offset(file_offset),
        file_byte_len as usize,
    ) {
        return false;
    }
    vmas.store();
    true
}

// single_can_remove_user_vma 是 单任务运行时 的辅助函数，负责 single can remove user vma 相关的状态更新或结果计算。
pub fn single_can_remove_user_vma(start: usize, byte_len: usize) -> bool {
    let mut vmas = VmaSnapshot::load();
    vmas.remove_range(start, byte_len)
}

// single_remove_user_vma 是 单任务运行时 的辅助函数，负责 single remove user vma 相关的状态更新或结果计算。
pub fn single_remove_user_vma(start: usize, byte_len: usize) -> bool {
    let mut vmas = VmaSnapshot::load();
    if !vmas.remove_range(start, byte_len) {
        return false;
    }
    vmas.store();
    true
}

// single_move_user_vma_range 是 单任务运行时 的辅助函数，负责 single move user vma range 相关的状态更新或结果计算。
pub fn single_move_user_vma_range(
    old_start: usize,
    old_byte_len: usize,
    new_start: usize,
    new_byte_len: usize,
) -> bool {
    let (old_start, old_end) = match VmaSnapshot::range(old_start, old_byte_len) {
        Some(range) => range,
        None => return false,
    };
    let (new_start, new_end) = match VmaSnapshot::range(new_start, new_byte_len) {
        Some(range) => range,
        None => return false,
    };
    if old_start == new_start && old_end == new_end {
        return true;
    }

    let mut vmas = VmaSnapshot::load();
    if !vmas.move_range(old_start, old_byte_len, new_start, new_byte_len) {
        return false;
    }

    vmas.store();
    true
}

// single_can_protect_user_vma 是 单任务运行时 的辅助函数，负责 single can protect user vma 相关的状态更新或结果计算。
pub fn single_can_protect_user_vma(start: usize, byte_len: usize, flags: MappingFlags) -> bool {
    let mut vmas = VmaSnapshot::load();
    vmas.protect_range(start, byte_len, flags_bits(flags))
}

// single_protect_user_vma 是 单任务运行时 的辅助函数，负责 single protect user vma 相关的状态更新或结果计算。
pub fn single_protect_user_vma(start: usize, byte_len: usize, flags: MappingFlags) -> bool {
    let mut vmas = VmaSnapshot::load();
    if !vmas.protect_range(start, byte_len, flags_bits(flags)) {
        return false;
    }
    vmas.store();
    true
}

// VmaSnapshot 是 单任务运行时 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
pub(super) struct VmaSnapshot {
    start: [usize; VMA_SLOT_COUNT],
    end: [usize; VMA_SLOT_COUNT],
    flags: [usize; VMA_SLOT_COUNT],
    backing: [usize; VMA_SLOT_COUNT],
    file_inode: [usize; VMA_SLOT_COUNT],
    file_page_offset: [usize; VMA_SLOT_COUNT],
    file_byte_len: [usize; VMA_SLOT_COUNT],
}

// 集中实现 VmaSnapshot 的方法，确保字段不变量只在类型内部被维护。
impl VmaSnapshot {
    // 构造 单任务运行时 的初始空状态，后续写入会从这个稳定基线开始。
    pub(super) const fn empty() -> Self {
        Self {
            start: [0; VMA_SLOT_COUNT],
            end: [0; VMA_SLOT_COUNT],
            flags: [0; VMA_SLOT_COUNT],
            backing: [0; VMA_SLOT_COUNT],
            file_inode: [0; VMA_SLOT_COUNT],
            file_page_offset: [0; VMA_SLOT_COUNT],
            file_byte_len: [0; VMA_SLOT_COUNT],
        }
    }

    // load 是 单任务运行时 的辅助函数，负责 load 相关的状态更新或结果计算。
    fn load() -> Self {
        Self::load_from(active_user_memory_slot())
    }

    // 读取 from，并在结果进入单任务运行时前完成边界和格式检查。
    pub(super) fn load_from(slot: &UserMemorySlot) -> Self {
        let mut snapshot = Self::empty();
        let mut index = 0usize;
        while index < VMA_SLOT_COUNT {
            snapshot.start[index] = slot.vma_start[index].load(Ordering::Acquire);
            snapshot.end[index] = slot.vma_end[index].load(Ordering::Acquire);
            snapshot.flags[index] = slot.vma_flags[index].load(Ordering::Acquire) as usize;
            snapshot.backing[index] = slot.vma_backing[index].load(Ordering::Acquire) as usize;
            snapshot.file_inode[index] =
                slot.vma_file_inode[index].load(Ordering::Acquire) as usize;
            snapshot.file_page_offset[index] =
                slot.vma_file_page_offset[index].load(Ordering::Acquire);
            snapshot.file_byte_len[index] = slot.vma_file_byte_len[index].load(Ordering::Acquire);
            index += 1;
        }

        snapshot
    }

    // store 是 单任务运行时 的辅助函数，负责 store 相关的状态更新或结果计算。
    fn store(self) {
        self.store_to(active_user_memory_slot());
    }

    // 写入 to，同时集中处理短写、地址错误或输出失败。
    pub(super) fn store_to(self, slot: &UserMemorySlot) {
        let mut index = 0usize;
        while index < VMA_SLOT_COUNT {
            slot.vma_start[index].store(self.start[index], Ordering::Release);
            slot.vma_end[index].store(self.end[index], Ordering::Release);
            slot.vma_flags[index].store(self.flags[index] as u8, Ordering::Release);
            slot.vma_backing[index].store(self.backing[index] as u8, Ordering::Release);
            slot.vma_file_inode[index].store(self.file_inode[index] as u32, Ordering::Release);
            slot.vma_file_page_offset[index].store(self.file_page_offset[index], Ordering::Release);
            slot.vma_file_byte_len[index].store(self.file_byte_len[index], Ordering::Release);
            index += 1;
        }
        slot.vma_lookup_hint.store(0, Ordering::Release);
    }

    // 把 address space 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn insert_address_space(&mut self, address_space: UserAddressSpace) -> bool {
        let regions = address_space.mapped_regions();
        let stack = address_space.plan().stack();
        let mut index = 0usize;
        while index < regions.len() {
            let region = match regions.get(index) {
                Some(region) => region,
                None => return false,
            };
            let backing = if region == stack {
                UserFaultBacking::DemandZero
            } else {
                UserFaultBacking::Resident
            };
            if !self.insert_bounds(
                region.start(),
                region.end(),
                flags_bits(region.permissions()),
                backing_bits(backing),
                NO_SHARED_FILE_INODE,
                0,
                0,
            ) {
                return false;
            }
            index += 1;
        }

        true
    }

    // 把 range 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn insert_range(
        &mut self,
        start: usize,
        byte_len: usize,
        flags: usize,
        backing: usize,
    ) -> bool {
        let (start, end) = match Self::range(start, byte_len) {
            Some(range) => range,
            None => return false,
        };

        self.insert_bounds(start, end, flags, backing, NO_SHARED_FILE_INODE, 0, 0)
    }

    // 把 file range 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn insert_file_range(
        &mut self,
        start: usize,
        byte_len: usize,
        flags: usize,
        backing: usize,
        file_inode: usize,
        file_page_offset: usize,
        file_byte_len: usize,
    ) -> bool {
        let (start, end) = match Self::range(start, byte_len) {
            Some(range) => range,
            None => return false,
        };

        self.insert_bounds(
            start,
            end,
            flags,
            backing,
            file_inode,
            file_page_offset,
            file_byte_len,
        )
    }

    // 把 bounds 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn insert_bounds(
        &mut self,
        start: usize,
        end: usize,
        flags: usize,
        backing: usize,
        file_inode: usize,
        file_page_offset: usize,
        file_byte_len: usize,
    ) -> bool {
        if start >= end || self.overlaps_any(start, end) {
            return false;
        }
        if self.extend_adjacent(
            start,
            end,
            flags,
            backing,
            file_inode,
            file_page_offset,
            file_byte_len,
        ) {
            self.merge_adjacent();
            return true;
        }
        if !self.insert_raw(
            start,
            end,
            flags,
            backing,
            file_inode,
            file_page_offset,
            file_byte_len,
        ) {
            return false;
        }

        self.merge_adjacent();
        true
    }

    // replace_range 是 单任务运行时 的辅助函数，负责 replace range 相关的状态更新或结果计算。
    fn replace_range(
        &mut self,
        start: usize,
        byte_len: usize,
        flags: usize,
        backing: usize,
    ) -> bool {
        let (start, end) = match Self::range(start, byte_len) {
            Some(range) => range,
            None => return false,
        };
        if !self.remove_bounds(start, end) {
            return false;
        }
        if !self.insert_bounds(start, end, flags, backing, NO_SHARED_FILE_INODE, 0, 0) {
            return false;
        }

        true
    }

    // 处理 replace file range 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn replace_file_range(
        &mut self,
        start: usize,
        byte_len: usize,
        flags: usize,
        backing: usize,
        file_inode: usize,
        file_page_offset: usize,
        file_byte_len: usize,
    ) -> bool {
        let (start, end) = match Self::range(start, byte_len) {
            Some(range) => range,
            None => return false,
        };
        if !self.remove_bounds(start, end) {
            return false;
        }
        if !self.insert_bounds(
            start,
            end,
            flags,
            backing,
            file_inode,
            file_page_offset,
            file_byte_len,
        ) {
            return false;
        }

        true
    }

    // 从当前状态中取出 range，并恢复缓冲区或队列的不变量。
    fn remove_range(&mut self, start: usize, byte_len: usize) -> bool {
        let (start, end) = match Self::range(start, byte_len) {
            Some(range) => range,
            None => return false,
        };

        self.remove_bounds(start, end)
    }

    // 从当前状态中取出 bounds，并恢复缓冲区或队列的不变量。
    fn remove_bounds(&mut self, start: usize, end: usize) -> bool {
        if start >= end {
            return false;
        }

        let mut index = 0usize;
        while index < VMA_SLOT_COUNT {
            if self.active(index) && Self::overlaps(self.start[index], self.end[index], start, end)
            {
                let old_start = self.start[index];
                let old_end = self.end[index];
                let old_flags = self.flags[index];
                let old_backing = self.backing[index];
                let old_file_inode = self.file_inode[index];
                let old_file_page_offset = self.file_page_offset[index];
                let old_file_byte_len = self.file_byte_len[index];
                self.clear(index);

                if old_start < start
                    && !self.insert_raw(
                        old_start,
                        start,
                        old_flags,
                        old_backing,
                        old_file_inode,
                        old_file_page_offset,
                        old_file_byte_len,
                    )
                {
                    return false;
                }
                if end < old_end {
                    let right_file_page_offset = match advance_vma_file_page_offset(
                        old_file_inode,
                        old_file_page_offset,
                        old_start,
                        end,
                    ) {
                        Some(offset) => offset,
                        None => return false,
                    };
                    if !self.insert_raw(
                        end,
                        old_end,
                        old_flags,
                        old_backing,
                        old_file_inode,
                        right_file_page_offset,
                        old_file_byte_len,
                    ) {
                        return false;
                    }
                }

                index = 0;
                continue;
            }

            index += 1;
        }

        self.merge_adjacent();
        true
    }

    // protect_range 是 单任务运行时 的辅助函数，负责 protect range 相关的状态更新或结果计算。
    fn protect_range(&mut self, start: usize, byte_len: usize, flags: usize) -> bool {
        let (start, end) = match Self::range(start, byte_len) {
            Some(range) => range,
            None => return false,
        };
        if !self.covers_bounds(start, end) {
            return false;
        }

        let mut index = 0usize;
        while index < VMA_SLOT_COUNT {
            if self.active(index)
                && self.flags[index] != flags
                && Self::overlaps(self.start[index], self.end[index], start, end)
            {
                let old_start = self.start[index];
                let old_end = self.end[index];
                let old_flags = self.flags[index];
                let old_backing = self.backing[index];
                let old_file_inode = self.file_inode[index];
                let old_file_page_offset = self.file_page_offset[index];
                let old_file_byte_len = self.file_byte_len[index];
                let middle_start = max_usize(old_start, start);
                let middle_end = min_usize(old_end, end);
                self.clear(index);

                if old_start < middle_start
                    && !self.insert_raw(
                        old_start,
                        middle_start,
                        old_flags,
                        old_backing,
                        old_file_inode,
                        old_file_page_offset,
                        old_file_byte_len,
                    )
                {
                    return false;
                }
                let middle_file_page_offset = match advance_vma_file_page_offset(
                    old_file_inode,
                    old_file_page_offset,
                    old_start,
                    middle_start,
                ) {
                    Some(offset) => offset,
                    None => return false,
                };
                if !self.insert_raw(
                    middle_start,
                    middle_end,
                    flags,
                    old_backing,
                    old_file_inode,
                    middle_file_page_offset,
                    old_file_byte_len,
                ) {
                    return false;
                }
                let right_file_page_offset = match advance_vma_file_page_offset(
                    old_file_inode,
                    old_file_page_offset,
                    old_start,
                    middle_end,
                ) {
                    Some(offset) => offset,
                    None => return false,
                };
                if middle_end < old_end
                    && !self.insert_raw(
                        middle_end,
                        old_end,
                        old_flags,
                        old_backing,
                        old_file_inode,
                        right_file_page_offset,
                        old_file_byte_len,
                    )
                {
                    return false;
                }

                index = 0;
                continue;
            }

            index += 1;
        }

        self.merge_adjacent();
        true
    }

    // overlaps_any 是 单任务运行时 的辅助函数，负责 overlaps any 相关的状态更新或结果计算。
    fn overlaps_any(&self, start: usize, end: usize) -> bool {
        let mut index = 0usize;
        while index < VMA_SLOT_COUNT {
            if self.active(index) && Self::overlaps(self.start[index], self.end[index], start, end)
            {
                return true;
            }
            index += 1;
        }

        false
    }

    // overlap_end 是 单任务运行时 的辅助函数，负责 overlap end 相关的状态更新或结果计算。
    fn overlap_end(&self, start: usize, end: usize) -> Option<usize> {
        let mut next_start = 0usize;
        let mut found = false;
        let mut index = 0usize;
        while index < VMA_SLOT_COUNT {
            if self.active(index) && Self::overlaps(self.start[index], self.end[index], start, end)
            {
                next_start = max_usize(next_start, self.end[index]);
                found = true;
            }
            index += 1;
        }

        if found {
            Some(next_start)
        } else {
            None
        }
    }

    // covers_bounds 是 单任务运行时 的辅助函数，负责 covers bounds 相关的状态更新或结果计算。
    fn covers_bounds(&self, start: usize, end: usize) -> bool {
        if start >= end {
            return false;
        }

        let mut cursor = start;
        while cursor < end {
            let Some((_, next)) = self.covering_segment(cursor, end) else {
                return false;
            };
            cursor = next;
        }

        true
    }

    // covers_bounds_with_zero_fill 是 单任务运行时 的辅助函数，负责 covers bounds with zero fill 相关的状态更新或结果计算。
    fn covers_bounds_with_zero_fill(&self, start: usize, end: usize) -> bool {
        if start >= end {
            return false;
        }

        let mut cursor = start;
        while cursor < end {
            let Some((index, next)) = self.covering_segment(cursor, end) else {
                return false;
            };
            if !backing_from_bits(self.backing[index]).can_zero_fill() {
                return false;
            }
            cursor = next;
        }

        true
    }

    // uniform_mapping_bounds 是 单任务运行时 的辅助函数，负责 uniform mapping bounds 相关的状态更新或结果计算。
    fn uniform_mapping_bounds(&self, start: usize, end: usize) -> Option<(usize, usize)> {
        if start >= end {
            return None;
        }

        let mut cursor = start;
        let mut mapping: Option<(usize, usize)> = None;
        while cursor < end {
            let Some((index, next)) = self.covering_segment(cursor, end) else {
                return None;
            };
            let current = (self.flags[index], self.backing[index]);
            match mapping {
                Some(expected) if expected != current => return None,
                None => mapping = Some(current),
                _ => {}
            }
            cursor = next;
        }

        mapping
    }

    // 处理 uniform file bounds 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn uniform_file_bounds(&self, start: usize, end: usize) -> Option<(usize, usize, usize)> {
        if start >= end {
            return None;
        }

        let mut cursor = start;
        let mut mapping: Option<(usize, usize, usize)> = None;
        let mut expected_file_page = 0usize;
        while cursor < end {
            let Some((index, next)) = self.covering_segment(cursor, end) else {
                return None;
            };
            let current_page = advance_vma_file_page_offset(
                self.file_inode[index],
                self.file_page_offset[index],
                self.start[index],
                cursor,
            )?;
            let current = (
                self.file_inode[index],
                current_page,
                self.file_byte_len[index],
            );
            match mapping {
                Some((inode, _, file_byte_len))
                    if inode != current.0 || file_byte_len != current.2 =>
                {
                    return None;
                }
                Some(_) if current.0 != NO_SHARED_FILE_INODE && current.1 != expected_file_page => {
                    return None;
                }
                Some(_) => {}
                None => {
                    mapping = Some(current);
                }
            }
            expected_file_page = advance_vma_file_page_offset(current.0, current.1, cursor, next)?;
            cursor = next;
        }

        mapping
    }

    // uniform_move_bounds 是 单任务运行时 的辅助函数，负责 uniform move bounds 相关的状态更新或结果计算。
    fn uniform_move_bounds(
        &self,
        start: usize,
        end: usize,
    ) -> Option<(usize, usize, usize, usize, usize)> {
        if start >= end {
            return None;
        }

        let mut cursor = start;
        let mut mapping: Option<(usize, usize)> = None;
        let mut file_mapping: Option<(usize, usize, usize)> = None;
        let mut expected_file_page = 0usize;
        while cursor < end {
            let (index, next) = self.covering_segment(cursor, end)?;
            let current_mapping = (self.flags[index], self.backing[index]);
            match mapping {
                Some(expected) if expected != current_mapping => return None,
                None => mapping = Some(current_mapping),
                _ => {}
            }

            let current_page = advance_vma_file_page_offset(
                self.file_inode[index],
                self.file_page_offset[index],
                self.start[index],
                cursor,
            )?;
            let current_file = (
                self.file_inode[index],
                current_page,
                self.file_byte_len[index],
            );
            match file_mapping {
                Some((inode, _, file_byte_len))
                    if inode != current_file.0 || file_byte_len != current_file.2 =>
                {
                    return None;
                }
                Some(_)
                    if current_file.0 != NO_SHARED_FILE_INODE
                        && current_file.1 != expected_file_page =>
                {
                    return None;
                }
                Some(_) => {}
                None => file_mapping = Some(current_file),
            }
            expected_file_page =
                advance_vma_file_page_offset(current_file.0, current_file.1, cursor, next)?;
            cursor = next;
        }

        let (flags, backing) = mapping?;
        let (file_inode, file_page_offset, file_byte_len) = file_mapping?;
        Some((flags, backing, file_inode, file_page_offset, file_byte_len))
    }

    // move_range 是 单任务运行时 的辅助函数，负责 move range 相关的状态更新或结果计算。
    fn move_range(
        &mut self,
        old_start: usize,
        old_byte_len: usize,
        new_start: usize,
        new_byte_len: usize,
    ) -> bool {
        let (old_start, old_end) = match Self::range(old_start, old_byte_len) {
            Some(range) => range,
            None => return false,
        };
        let (new_start, new_end) = match Self::range(new_start, new_byte_len) {
            Some(range) => range,
            None => return false,
        };
        if old_start == new_start && old_end == new_end {
            return true;
        }
        let (flags, backing, file_inode, file_page_offset, file_byte_len) =
            match self.uniform_move_bounds(old_start, old_end) {
                Some(mapping) => mapping,
                None => return false,
            };
        if self.overlaps_any(new_start, new_end) {
            return false;
        }
        if !self.remove_bounds(old_start, old_end) {
            return false;
        }
        if !self.insert_bounds(
            new_start,
            new_end,
            flags,
            backing,
            file_inode,
            file_page_offset,
            file_byte_len,
        ) {
            return false;
        }

        true
    }

    // 返回 mapped bytes 字段或派生状态，让调用方无需直接访问内部结构。
    fn mapped_bytes(&self) -> Option<usize> {
        let mut total = 0usize;
        let mut index = 0usize;
        while index < VMA_SLOT_COUNT {
            if self.active(index) {
                let len = self.end[index].checked_sub(self.start[index])?;
                total = total.checked_add(len)?;
            }
            index += 1;
        }

        Some(total)
    }

    // covering_segment 是 单任务运行时 的辅助函数，负责 covering segment 相关的状态更新或结果计算。
    fn covering_segment(&self, cursor: usize, end: usize) -> Option<(usize, usize)> {
        let mut index = 0usize;
        while index < VMA_SLOT_COUNT {
            if self.active(index) && self.start[index] <= cursor && cursor < self.end[index] {
                return Some((index, min_usize(self.end[index], end)));
            }
            index += 1;
        }

        None
    }

    // 把 raw 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn insert_raw(
        &mut self,
        start: usize,
        end: usize,
        flags: usize,
        backing: usize,
        file_inode: usize,
        file_page_offset: usize,
        file_byte_len: usize,
    ) -> bool {
        if start >= end {
            return true;
        }

        let mut index = 0usize;
        while index < VMA_SLOT_COUNT {
            if !self.active(index) {
                self.start[index] = start;
                self.end[index] = end;
                self.flags[index] = flags;
                self.backing[index] = backing;
                self.file_inode[index] = file_inode;
                self.file_page_offset[index] = file_page_offset;
                self.file_byte_len[index] = file_byte_len;
                return true;
            }
            index += 1;
        }

        false
    }

    // extend_adjacent 是 单任务运行时 的辅助函数，负责 extend adjacent 相关的状态更新或结果计算。
    fn extend_adjacent(
        &mut self,
        start: usize,
        end: usize,
        flags: usize,
        backing: usize,
        file_inode: usize,
        file_page_offset: usize,
        file_byte_len: usize,
    ) -> bool {
        let mut index = 0usize;
        while index < VMA_SLOT_COUNT {
            if self.active(index)
                && self.flags[index] == flags
                && self.backing[index] == backing
                && self.file_inode[index] == file_inode
                && self.file_byte_len[index] == file_byte_len
                && self.file_mapping_adjacent(index, start, end, file_page_offset)
                && (self.end[index] == start || self.start[index] == end)
            {
                if self.start[index] == end {
                    self.file_page_offset[index] = file_page_offset;
                }
                self.start[index] = min_usize(self.start[index], start);
                self.end[index] = max_usize(self.end[index], end);
                return true;
            }
            index += 1;
        }

        false
    }

    // 处理 file mapping adjacent 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn file_mapping_adjacent(
        &self,
        index: usize,
        start: usize,
        end: usize,
        file_page_offset: usize,
    ) -> bool {
        if self.file_inode[index] == NO_SHARED_FILE_INODE {
            return file_page_offset == 0;
        }
        if self.end[index] == start {
            return advance_vma_file_page_offset(
                self.file_inode[index],
                self.file_page_offset[index],
                self.start[index],
                self.end[index],
            ) == Some(file_page_offset);
        }
        if self.start[index] == end {
            return advance_vma_file_page_offset(
                self.file_inode[index],
                file_page_offset,
                start,
                end,
            ) == Some(self.file_page_offset[index]);
        }
        false
    }

    // 处理 file mappings mergeable 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn file_mappings_mergeable(&self, left: usize, right: usize) -> bool {
        if self.file_inode[left] == NO_SHARED_FILE_INODE {
            return true;
        }
        if self.end[left] == self.start[right] {
            return advance_vma_file_page_offset(
                self.file_inode[left],
                self.file_page_offset[left],
                self.start[left],
                self.end[left],
            ) == Some(self.file_page_offset[right]);
        }
        if self.end[right] == self.start[left] {
            return advance_vma_file_page_offset(
                self.file_inode[right],
                self.file_page_offset[right],
                self.start[right],
                self.end[right],
            ) == Some(self.file_page_offset[left]);
        }
        false
    }

    // merge_adjacent 是 单任务运行时 的辅助函数，负责 merge adjacent 相关的状态更新或结果计算。
    fn merge_adjacent(&mut self) {
        let mut index = 0usize;
        while index < VMA_SLOT_COUNT {
            if self.active(index) {
                let mut other = 0usize;
                while other < VMA_SLOT_COUNT {
                    if other == index {
                        other += 1;
                        continue;
                    }
                    if self.merge_pair_into(index, other) {
                        other = 0;
                    } else {
                        other += 1;
                    }
                }
            }
            index += 1;
        }
    }

    // merge_pair_into 是 单任务运行时 的辅助函数，负责 merge pair into 相关的状态更新或结果计算。
    fn merge_pair_into(&mut self, index: usize, other: usize) -> bool {
        if !self.active(index)
            || !self.active(other)
            || self.flags[index] != self.flags[other]
            || self.backing[index] != self.backing[other]
            || self.file_inode[index] != self.file_inode[other]
            || self.file_byte_len[index] != self.file_byte_len[other]
            || !self.file_mappings_mergeable(index, other)
            || self.start[index] > self.end[other]
            || self.start[other] > self.end[index]
        {
            return false;
        }

        let new_start = min_usize(self.start[index], self.start[other]);
        let new_end = max_usize(self.end[index], self.end[other]);
        if self.start[other] < self.start[index] {
            self.file_page_offset[index] = self.file_page_offset[other];
        }
        self.start[index] = new_start;
        self.end[index] = new_end;
        self.clear(other);
        true
    }

    // active 是 单任务运行时 的辅助函数，负责 active 相关的状态更新或结果计算。
    const fn active(&self, index: usize) -> bool {
        self.start[index] < self.end[index]
    }

    // clear 是 单任务运行时 的辅助函数，负责 clear 相关的状态更新或结果计算。
    fn clear(&mut self, index: usize) {
        self.start[index] = 0;
        self.end[index] = 0;
        self.flags[index] = 0;
        self.backing[index] = 0;
        self.file_inode[index] = 0;
        self.file_page_offset[index] = 0;
        self.file_byte_len[index] = 0;
    }

    // range 是 单任务运行时 的辅助函数，负责 range 相关的状态更新或结果计算。
    fn range(start: usize, byte_len: usize) -> Option<(usize, usize)> {
        if byte_len == 0 {
            return None;
        }
        let end = match start.checked_add(byte_len) {
            Some(end) => end,
            None => return None,
        };
        if start >= end {
            return None;
        }

        Some((start, end))
    }

    // overlaps 是 单任务运行时 的辅助函数，负责 overlaps 相关的状态更新或结果计算。
    const fn overlaps(
        left_start: usize,
        left_end: usize,
        right_start: usize,
        right_end: usize,
    ) -> bool {
        left_start < right_end && right_start < left_end
    }
}

// flags_bits 是 单任务运行时 的辅助函数，负责 flags bits 相关的状态更新或结果计算。
const fn flags_bits(flags: MappingFlags) -> usize {
    flags.bits() as usize
}

// backing_bits 是 单任务运行时 的辅助函数，负责 backing bits 相关的状态更新或结果计算。
const fn backing_bits(backing: UserFaultBacking) -> usize {
    match backing {
        UserFaultBacking::DemandZero => 1,
        UserFaultBacking::Resident => 2,
    }
}

// backing_from_bits 是 单任务运行时 的辅助函数，负责 backing from bits 相关的状态更新或结果计算。
pub(super) const fn backing_from_bits(bits: usize) -> UserFaultBacking {
    match bits {
        1 => UserFaultBacking::DemandZero,
        _ => UserFaultBacking::Resident,
    }
}

// 计算或更新 file page offset，保持页对齐、权限位和地址边界一致。
fn file_page_offset(file_offset: u64) -> usize {
    (file_offset / PAGE_SIZE as u64) as usize
}

// 计算或更新 advance vma file page offset，保持页对齐、权限位和地址边界一致。
fn advance_vma_file_page_offset(
    inode: usize,
    file_page_offset: usize,
    start: usize,
    end: usize,
) -> Option<usize> {
    if inode == NO_SHARED_FILE_INODE {
        return Some(0);
    }
    let bytes = end.checked_sub(start)?;
    let pages = bytes / PAGE_SIZE;
    file_page_offset.checked_add(pages)
}

// 返回两个 usize 的较小值，供无标准库路径复用。
const fn min_usize(lhs: usize, rhs: usize) -> usize {
    if lhs < rhs {
        lhs
    } else {
        rhs
    }
}

// max_usize 是 单任务运行时 的辅助函数，负责 max usize 相关的状态更新或结果计算。
const fn max_usize(lhs: usize, rhs: usize) -> usize {
    if lhs > rhs {
        lhs
    } else {
        rhs
    }
}

// align_up_usize 是 单任务运行时 的辅助函数，负责 align up usize 相关的状态更新或结果计算。
fn align_up_usize(value: usize, align: usize) -> Option<usize> {
    if align == 0 {
        return None;
    }
    if value % align == 0 {
        Some(value)
    } else {
        value
            .checked_div(align)?
            .checked_mul(align)?
            .checked_add(align)
    }
}
