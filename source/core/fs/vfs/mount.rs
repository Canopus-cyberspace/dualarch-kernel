use super::*;

// VfsMountTable 是 VFS 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VfsMountTable {
    records: [VfsMountRecord; VFS_MOUNT_CAPACITY],
    used: [bool; VFS_MOUNT_CAPACITY],
}

// 集中实现 VfsMountTable 的方法，确保字段不变量只在类型内部被维护。
impl VfsMountTable {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            records: [VfsMountRecord::empty(); VFS_MOUNT_CAPACITY],
            used: [false; VFS_MOUNT_CAPACITY],
        }
    }

    pub fn reset(&mut self) {
        self.records.fill(VfsMountRecord::empty());
        self.used.fill(false);
    }

    // 处理 mount 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    pub fn mount(
        &mut self,
        target: VfsPath<'_>,
        source: &[u8],
        filesystem: &[u8],
        flags: usize,
    ) -> Result<(), VfsError> {
        validate_path(target.bytes())?;
        validate_mount_text(source)?;
        validate_mount_text(filesystem)?;
        if flags != 0 {
            return Err(VfsError::UnsupportedPath);
        }
        if self.target_index(target.bytes()).is_some() {
            return Err(VfsError::AlreadyExists);
        }

        let slot = self.free_slot().ok_or(VfsError::NoSpace)?;
        self.records[slot] = VfsMountRecord::new(target, source, filesystem, flags)?;
        self.used[slot] = true;
        Ok(())
    }

    // 处理 unmount 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    pub fn unmount(&mut self, target: VfsPath<'_>) -> Result<(), VfsError> {
        validate_path(target.bytes())?;
        let index = self
            .target_index(target.bytes())
            .ok_or(VfsError::PathNotFound)?;
        self.records[index] = VfsMountRecord::empty();
        self.used[index] = false;
        Ok(())
    }

    // record_at 是 VFS 的辅助函数，负责 record at 相关的状态更新或结果计算。
    pub fn record_at(&self, index: usize) -> Option<VfsMountRecord> {
        if index < self.records.len() && self.used[index] {
            Some(self.records[index])
        } else {
            None
        }
    }

    // target_index 是 VFS 的辅助函数，负责 target index 相关的状态更新或结果计算。
    fn target_index(&self, target: &[u8]) -> Option<usize> {
        let mut index = 0usize;
        while index < self.records.len() {
            if self.used[index] && self.records[index].target_bytes() == target {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // 返回 free slot 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_slot(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.used.len() {
            if !self.used[index] {
                return Some(index);
            }
            index += 1;
        }
        None
    }
}

// VfsMountRecord 是 VFS 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VfsMountRecord {
    target: VfsPathBuffer,
    source: VfsMountText,
    filesystem: VfsMountText,
    flags: usize,
}

// 集中实现 VfsMountRecord 的方法，确保字段不变量只在类型内部被维护。
impl VfsMountRecord {
    // 构造 VFS 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            target: VfsPathBuffer::root(),
            source: VfsMountText::empty(),
            filesystem: VfsMountText::empty(),
            flags: 0,
        }
    }

    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    fn new(
        target: VfsPath<'_>,
        source: &[u8],
        filesystem: &[u8],
        flags: usize,
    ) -> Result<Self, VfsError> {
        Ok(Self {
            target: VfsPathBuffer::from_absolute(target.bytes())?,
            source: VfsMountText::from_bytes(source)?,
            filesystem: VfsMountText::from_bytes(filesystem)?,
            flags,
        })
    }

    // 返回 target bytes 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn target_bytes(&self) -> &[u8] {
        self.target.bytes()
    }

    // 返回 source bytes 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn source_bytes(&self) -> &[u8] {
        self.source.bytes()
    }

    // 返回 filesystem bytes 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn filesystem_bytes(&self) -> &[u8] {
        self.filesystem.bytes()
    }

    // 返回 flags 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn flags(self) -> usize {
        self.flags
    }
}

// VfsMountText 是 VFS 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct VfsMountText {
    bytes: [u8; VFS_MOUNT_TEXT_MAX],
    len: usize,
}

// 集中实现 VfsMountText 的方法，确保字段不变量只在类型内部被维护。
impl VfsMountText {
    // 构造 VFS 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            bytes: [0; VFS_MOUNT_TEXT_MAX],
            len: 0,
        }
    }

    // 构造 from bytes 对应值，并在入口处建立字段之间的不变量。
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VfsError> {
        validate_mount_text(bytes)?;
        let mut text = Self::empty();
        text.bytes[..bytes.len()].copy_from_slice(bytes);
        text.len = bytes.len();
        Ok(text)
    }

    // 返回 bytes 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}
