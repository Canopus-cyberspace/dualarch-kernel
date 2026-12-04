use super::*;

// 集中实现 WritableOverlay 的方法，确保字段不变量只在类型内部被维护。
impl WritableOverlay {
    // set_xattr 是 可写 overlay VFS 的辅助函数，负责 set xattr 相关的状态更新或结果计算。
    pub fn set_xattr(
        &mut self,
        identity: FileIdentity,
        name: &[u8],
        value: &[u8],
        mode: VfsXattrSetMode,
    ) -> Result<(), VfsError> {
        self.validate_xattr_target(identity, name)?;
        if value.len() > VFS_OVERLAY_XATTR_VALUE_MAX {
            return Err(VfsError::NoSpace);
        }
        let existing = self.xattr_index(identity.inode(), name);
        match (mode, existing) {
            (VfsXattrSetMode::Create, Some(_)) => return Err(VfsError::AlreadyExists),
            (VfsXattrSetMode::Replace, None) => return Err(VfsError::NoData),
            _ => {}
        }
        let index = match existing {
            Some(index) => index,
            None => self.free_xattr_slot().ok_or(VfsError::NoSpace)?,
        };
        self.xattr_used[index] = true;
        self.xattr_inodes[index] = identity.inode();
        self.xattr_name_lens[index] = name.len() as u16;
        self.xattr_names[index].fill(0);
        self.xattr_names[index][..name.len()].copy_from_slice(name);
        self.xattr_value_lens[index] = value.len() as u16;
        self.xattr_values[index].fill(0);
        self.xattr_values[index][..value.len()].copy_from_slice(value);
        self.mark_inode_metadata_dirty(identity.inode());
        Ok(())
    }

    // get_xattr 是 可写 overlay VFS 的辅助函数，负责 get xattr 相关的状态更新或结果计算。
    pub fn get_xattr(
        &self,
        identity: FileIdentity,
        name: &[u8],
        out: &mut [u8],
    ) -> Result<usize, VfsError> {
        self.validate_xattr_target(identity, name)?;
        let index = self
            .xattr_index(identity.inode(), name)
            .ok_or(VfsError::NoData)?;
        let len = self.xattr_value_lens[index] as usize;
        if out.is_empty() {
            return Ok(len);
        }
        if out.len() < len {
            return Err(VfsError::Range);
        }
        out[..len].copy_from_slice(&self.xattr_values[index][..len]);
        Ok(len)
    }

    // list_xattrs 是 可写 overlay VFS 的辅助函数，负责 list xattrs 相关的状态更新或结果计算。
    pub fn list_xattrs(&self, identity: FileIdentity, out: &mut [u8]) -> Result<usize, VfsError> {
        if !self.owns_identity(identity) {
            return Err(VfsError::UnsupportedPath);
        }
        let mut required = 0usize;
        let mut index = 0usize;
        while index < self.xattr_used.len() {
            if self.xattr_used[index] && self.xattr_inodes[index] == identity.inode() {
                required += self.xattr_name_lens[index] as usize + 1;
            }
            index += 1;
        }
        if out.is_empty() {
            return Ok(required);
        }
        if out.len() < required {
            return Err(VfsError::Range);
        }
        let mut written = 0usize;
        index = 0;
        while index < self.xattr_used.len() {
            if self.xattr_used[index] && self.xattr_inodes[index] == identity.inode() {
                let len = self.xattr_name_lens[index] as usize;
                out[written..written + len].copy_from_slice(&self.xattr_names[index][..len]);
                out[written + len] = 0;
                written += len + 1;
            }
            index += 1;
        }
        Ok(written)
    }

    // 从当前状态中取出 xattr，并恢复缓冲区或队列的不变量。
    pub fn remove_xattr(&mut self, identity: FileIdentity, name: &[u8]) -> Result<(), VfsError> {
        self.validate_xattr_target(identity, name)?;
        let index = self
            .xattr_index(identity.inode(), name)
            .ok_or(VfsError::NoData)?;
        self.clear_xattr_slot(index);
        self.mark_inode_metadata_dirty(identity.inode());
        Ok(())
    }

    // 校验 xattr target，提前拒绝越界、空指针或不受支持的组合。
    fn validate_xattr_target(&self, identity: FileIdentity, name: &[u8]) -> Result<(), VfsError> {
        if !self.owns_identity(identity) {
            return Err(VfsError::UnsupportedPath);
        }
        if name.is_empty() || name.len() > VFS_NAME_MAX {
            return Err(VfsError::Range);
        }
        if name.starts_with(b"user.")
            && !matches!(
                identity.kind(),
                VfsNodeKind::RegularFile | VfsNodeKind::Directory
            )
        {
            return Err(VfsError::OperationNotPermitted);
        }
        Ok(())
    }

    // xattr_index 是 可写 overlay VFS 的辅助函数，负责 xattr index 相关的状态更新或结果计算。
    fn xattr_index(&self, inode: u32, name: &[u8]) -> Option<usize> {
        let mut index = 0usize;
        while index < self.xattr_used.len() {
            if self.xattr_used[index]
                && self.xattr_inodes[index] == inode
                && self.xattr_name_lens[index] as usize == name.len()
                && &self.xattr_names[index][..name.len()] == name
            {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // 返回 free xattr slot 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_xattr_slot(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.xattr_used.len() {
            if !self.xattr_used[index] {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // reset_xattrs 是 可写 overlay VFS 的辅助函数，负责 reset xattrs 相关的状态更新或结果计算。
    pub(super) fn reset_xattrs(&mut self) {
        self.xattr_used = [false; VFS_OVERLAY_XATTR_CAPACITY];
        self.xattr_inodes = [0; VFS_OVERLAY_XATTR_CAPACITY];
        self.xattr_name_lens = [0; VFS_OVERLAY_XATTR_CAPACITY];
        self.xattr_names = [[0; VFS_NAME_MAX]; VFS_OVERLAY_XATTR_CAPACITY];
        self.xattr_value_lens = [0; VFS_OVERLAY_XATTR_CAPACITY];
        self.xattr_values = [[0; VFS_OVERLAY_XATTR_VALUE_MAX]; VFS_OVERLAY_XATTR_CAPACITY];
    }

    // clear_xattrs_for_inode 是 可写 overlay VFS 的辅助函数，负责 clear xattrs for inode 相关的状态更新或结果计算。
    pub(super) fn clear_xattrs_for_inode(&mut self, inode: u32) {
        let mut index = 0usize;
        while index < self.xattr_used.len() {
            if self.xattr_used[index] && self.xattr_inodes[index] == inode {
                self.clear_xattr_slot(index);
            }
            index += 1;
        }
    }

    // clear_xattr_slot 是 可写 overlay VFS 的辅助函数，负责 clear xattr slot 相关的状态更新或结果计算。
    fn clear_xattr_slot(&mut self, index: usize) {
        self.xattr_used[index] = false;
        self.xattr_inodes[index] = 0;
        self.xattr_name_lens[index] = 0;
        self.xattr_names[index].fill(0);
        self.xattr_value_lens[index] = 0;
        self.xattr_values[index].fill(0);
    }
}
