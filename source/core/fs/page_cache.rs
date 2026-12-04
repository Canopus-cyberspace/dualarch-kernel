use crate::core::mm::PAGE_SIZE;

// FILE_PAGE_CACHE_PAGE_BYTES 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub const FILE_PAGE_CACHE_PAGE_BYTES: usize = PAGE_SIZE;
// FILE_PAGE_CACHE_SLOT_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
const FILE_PAGE_CACHE_SLOT_COUNT: usize = 128;

// FilePageCacheKey 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FilePageCacheKey {
    source: u8,
    inode: u32,
}

// 集中实现 FilePageCacheKey 的方法，确保字段不变量只在类型内部被维护。
impl FilePageCacheKey {
    // ROOTFS_SOURCE 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    const ROOTFS_SOURCE: u8 = 0;
    // OVERLAY_SOURCE 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    const OVERLAY_SOURCE: u8 = 1;

    // rootfs 是 内核核心代码 的辅助函数，负责 rootfs 相关的状态更新或结果计算。
    pub const fn rootfs(inode: u32) -> Self {
        Self {
            source: Self::ROOTFS_SOURCE,
            inode,
        }
    }

    // overlay 是 内核核心代码 的辅助函数，负责 overlay 相关的状态更新或结果计算。
    pub const fn overlay(inode: u32) -> Self {
        Self {
            source: Self::OVERLAY_SOURCE,
            inode,
        }
    }
}

// FilePageCacheEntry 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy)]
struct FilePageCacheEntry {
    valid: bool,
    dirty: bool,
    key: FilePageCacheKey,
    page_index: u64,
    valid_len: usize,
    bytes: [u8; FILE_PAGE_CACHE_PAGE_BYTES],
}

// 集中实现 FilePageCacheEntry 的方法，确保字段不变量只在类型内部被维护。
impl FilePageCacheEntry {
    // 构造 内核核心代码 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            valid: false,
            dirty: false,
            key: FilePageCacheKey::rootfs(0),
            page_index: 0,
            valid_len: 0,
            bytes: [0; FILE_PAGE_CACHE_PAGE_BYTES],
        }
    }
}

// FilePageCache 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
pub struct FilePageCache {
    entries: [FilePageCacheEntry; FILE_PAGE_CACHE_SLOT_COUNT],
}

// 集中实现 FilePageCache 的方法，确保字段不变量只在类型内部被维护。
impl FilePageCache {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            entries: [FilePageCacheEntry::empty(); FILE_PAGE_CACHE_SLOT_COUNT],
        }
    }

    // reset 是 内核核心代码 的辅助函数，负责 reset 相关的状态更新或结果计算。
    pub fn reset(&mut self) {
        for entry in &mut self.entries {
            entry.valid = false;
            entry.dirty = false;
            entry.valid_len = 0;
        }
    }

    // read 是 内核核心代码 的辅助函数，负责 read 相关的状态更新或结果计算。
    pub fn read(
        &self,
        key: FilePageCacheKey,
        page_index: u64,
        page_offset: usize,
        out: &mut [u8],
    ) -> Option<usize> {
        if page_offset > FILE_PAGE_CACHE_PAGE_BYTES {
            return None;
        }
        let entry = &self.entries[Self::slot(key, page_index)];
        if !entry.valid || entry.key != key || entry.page_index != page_index {
            return None;
        }
        let available = entry.valid_len.saturating_sub(page_offset);
        let copy_len = core::cmp::min(available, out.len());
        out[..copy_len].copy_from_slice(&entry.bytes[page_offset..page_offset + copy_len]);
        Some(copy_len)
    }

    // insert 是 内核核心代码 的辅助函数，负责 insert 相关的状态更新或结果计算。
    pub fn insert(
        &mut self,
        key: FilePageCacheKey,
        page_index: u64,
        bytes: &[u8; FILE_PAGE_CACHE_PAGE_BYTES],
        valid_len: usize,
    ) {
        let valid_len = core::cmp::min(valid_len, FILE_PAGE_CACHE_PAGE_BYTES);
        let entry = &mut self.entries[Self::slot(key, page_index)];
        entry.valid = true;
        entry.dirty = false;
        entry.key = key;
        entry.page_index = page_index;
        entry.valid_len = valid_len;
        entry.bytes[..valid_len].copy_from_slice(&bytes[..valid_len]);
        entry.bytes[valid_len..].fill(0);
    }

    // update_after_write 是 内核核心代码 的辅助函数，负责 update after write 相关的状态更新或结果计算。
    pub fn update_after_write(&mut self, key: FilePageCacheKey, offset: u64, bytes: &[u8]) {
        if offset.checked_add(bytes.len() as u64).is_none() {
            self.invalidate_key(key);
            return;
        }
        let mut updated = 0usize;
        while updated < bytes.len() {
            let Some(current_offset) = offset.checked_add(updated as u64) else {
                return;
            };
            let page_index = current_offset / FILE_PAGE_CACHE_PAGE_BYTES as u64;
            let page_offset = (current_offset % FILE_PAGE_CACHE_PAGE_BYTES as u64) as usize;
            let amount = core::cmp::min(
                FILE_PAGE_CACHE_PAGE_BYTES - page_offset,
                bytes.len() - updated,
            );
            let entry = &mut self.entries[Self::slot(key, page_index)];
            if entry.valid && entry.key == key && entry.page_index == page_index {
                if entry.valid_len < page_offset {
                    entry.bytes[entry.valid_len..page_offset].fill(0);
                }
                entry.bytes[page_offset..page_offset + amount]
                    .copy_from_slice(&bytes[updated..updated + amount]);
                entry.valid_len = core::cmp::max(entry.valid_len, page_offset + amount);
                entry.dirty = true;
            }
            updated += amount;
        }
    }

    // sync_all 是 内核核心代码 的辅助函数，负责 sync all 相关的状态更新或结果计算。
    pub fn sync_all(&mut self) {
        for entry in &mut self.entries {
            if entry.dirty {
                entry.dirty = false;
            }
        }
    }

    // sync_inode 是 内核核心代码 的辅助函数，负责 sync inode 相关的状态更新或结果计算。
    pub fn sync_inode(&mut self, inode: u32) {
        for entry in &mut self.entries {
            if entry.valid && entry.key.inode == inode && entry.dirty {
                entry.dirty = false;
            }
        }
    }

    // invalidate_inode 是 内核核心代码 的辅助函数，负责 invalidate inode 相关的状态更新或结果计算。
    pub fn invalidate_inode(&mut self, inode: u32) {
        for entry in &mut self.entries {
            if entry.valid && entry.key.inode == inode {
                entry.valid = false;
                entry.dirty = false;
            }
        }
    }

    // invalidate_key 是 内核核心代码 的辅助函数，负责 invalidate key 相关的状态更新或结果计算。
    fn invalidate_key(&mut self, key: FilePageCacheKey) {
        for entry in &mut self.entries {
            if entry.valid && entry.key == key {
                entry.valid = false;
                entry.dirty = false;
            }
        }
    }

    // slot 是 内核核心代码 的辅助函数，负责 slot 相关的状态更新或结果计算。
    const fn slot(key: FilePageCacheKey, page_index: u64) -> usize {
        ((key.inode as usize).wrapping_mul(0x9e37_79b1)
            ^ (key.source as usize).wrapping_mul(0x85eb_ca6b)
            ^ page_index as usize)
            & (FILE_PAGE_CACHE_SLOT_COUNT - 1)
    }
}
