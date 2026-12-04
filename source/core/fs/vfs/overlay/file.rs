use super::*;

// OverlayFile 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct OverlayFile {
    pub(super) path: VfsPathBuffer,
    pub(super) mode: u16,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) times: VfsFileTimes,
    pub(super) len: usize,
    pub(super) blocks: [usize; VFS_OVERLAY_FILE_BLOCKS_PER_FILE],
    dirty: bool,
}

// 集中实现 OverlayFile 的方法，确保字段不变量只在类型内部被维护。
impl OverlayFile {
    // 构造 可写 overlay VFS 的初始空状态，后续写入会从这个稳定基线开始。
    pub(super) const fn empty() -> Self {
        Self {
            path: VfsPathBuffer::root(),
            mode: VFS_OVERLAY_REG_TYPE | 0o666,
            uid: 0,
            gid: 0,
            times: VfsFileTimes::zero(),
            len: 0,
            blocks: [VFS_OVERLAY_FILE_BLOCK_NONE; VFS_OVERLAY_FILE_BLOCKS_PER_FILE],
            dirty: false,
        }
    }

    // clear_metadata 是 可写 overlay VFS 的辅助函数，负责 clear metadata 相关的状态更新或结果计算。
    pub(super) fn clear_metadata(&mut self) {
        self.path = VfsPathBuffer::root();
        self.mode = VFS_OVERLAY_REG_TYPE | 0o666;
        self.uid = 0;
        self.gid = 0;
        self.times = VfsFileTimes::zero();
        self.len = 0;
        self.blocks = [VFS_OVERLAY_FILE_BLOCK_NONE; VFS_OVERLAY_FILE_BLOCKS_PER_FILE];
        self.dirty = false;
    }

    // 初始化 regular 相关硬件或运行时状态，为 可写 overlay VFS 后续工作做准备。
    pub(super) fn init_regular(
        &mut self,
        path: VfsPath<'_>,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Result<(), VfsError> {
        self.path = VfsPathBuffer::from_absolute(path.bytes())?;
        self.mode = VFS_OVERLAY_REG_TYPE | (mode & 0o7777);
        self.uid = uid;
        self.gid = gid;
        self.times = VfsFileTimes::all(current_vfs_timestamp());
        self.len = 0;
        self.blocks = [VFS_OVERLAY_FILE_BLOCK_NONE; VFS_OVERLAY_FILE_BLOCKS_PER_FILE];
        self.dirty = true;
        Ok(())
    }

    // 初始化 anonymous regular 相关硬件或运行时状态，为 可写 overlay VFS 后续工作做准备。
    pub(super) fn init_anonymous_regular(&mut self, mode: u16, uid: u32, gid: u32) {
        self.path = VfsPathBuffer::root();
        self.mode = VFS_OVERLAY_REG_TYPE | (mode & 0o7777);
        self.uid = uid;
        self.gid = gid;
        self.times = VfsFileTimes::all(current_vfs_timestamp());
        self.len = 0;
        self.blocks = [VFS_OVERLAY_FILE_BLOCK_NONE; VFS_OVERLAY_FILE_BLOCKS_PER_FILE];
        self.dirty = true;
    }

    // 初始化 symlink metadata 相关硬件或运行时状态，为 可写 overlay VFS 后续工作做准备。
    pub(super) fn init_symlink_metadata(
        &mut self,
        path: VfsPath<'_>,
        uid: u32,
        gid: u32,
    ) -> Result<(), VfsError> {
        self.path = VfsPathBuffer::from_absolute(path.bytes())?;
        self.mode = VFS_OVERLAY_SYMLINK_TYPE | 0o777;
        self.uid = uid;
        self.gid = gid;
        self.times = VfsFileTimes::all(current_vfs_timestamp());
        self.len = 0;
        self.blocks = [VFS_OVERLAY_FILE_BLOCK_NONE; VFS_OVERLAY_FILE_BLOCKS_PER_FILE];
        self.dirty = true;
        Ok(())
    }

    // 初始化 socket metadata 相关硬件或运行时状态，为 可写 overlay VFS 后续工作做准备。
    pub(super) fn init_socket_metadata(
        &mut self,
        path: VfsPath<'_>,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Result<(), VfsError> {
        self.path = VfsPathBuffer::from_absolute(path.bytes())?;
        self.mode = VFS_OVERLAY_SOCKET_TYPE | (mode & 0o7777);
        self.uid = uid;
        self.gid = gid;
        self.times = VfsFileTimes::all(current_vfs_timestamp());
        self.len = 0;
        self.blocks = [VFS_OVERLAY_FILE_BLOCK_NONE; VFS_OVERLAY_FILE_BLOCKS_PER_FILE];
        self.dirty = true;
        Ok(())
    }

    // kind 是 可写 overlay VFS 的辅助函数，负责 kind 相关的状态更新或结果计算。
    pub(super) const fn kind(self) -> VfsNodeKind {
        match self.mode & VFS_OVERLAY_TYPE_MASK {
            VFS_OVERLAY_SYMLINK_TYPE => VfsNodeKind::Symlink,
            VFS_OVERLAY_SOCKET_TYPE => VfsNodeKind::Socket,
            _ => VfsNodeKind::RegularFile,
        }
    }

    // dir_entry_kind 是 可写 overlay VFS 的辅助函数，负责 dir entry kind 相关的状态更新或结果计算。
    pub(super) const fn dir_entry_kind(self) -> VfsDirEntryKind {
        match self.kind() {
            VfsNodeKind::Symlink => VfsDirEntryKind::Symlink,
            VfsNodeKind::Socket => VfsDirEntryKind::Socket,
            _ => VfsDirEntryKind::RegularFile,
        }
    }

    // mark_accessed 是 可写 overlay VFS 的辅助函数，负责 mark accessed 相关的状态更新或结果计算。
    pub(super) fn mark_accessed(&mut self, time: VfsTimestamp) {
        self.times.set_access(time);
    }

    // mark_changed 是 可写 overlay VFS 的辅助函数，负责 mark changed 相关的状态更新或结果计算。
    pub(super) fn mark_changed(&mut self, time: VfsTimestamp) {
        self.times.set_change(time);
        self.dirty = true;
    }

    // set_times 是 可写 overlay VFS 的辅助函数，负责 set times 相关的状态更新或结果计算。
    pub(super) fn set_times(
        &mut self,
        access_time: Option<VfsTimestamp>,
        modification_time: Option<VfsTimestamp>,
        change_time: VfsTimestamp,
    ) {
        if let Some(access_time) = access_time {
            self.times.set_access(access_time);
        }
        if let Some(modification_time) = modification_time {
            self.times.set_modification(modification_time);
        }
        if access_time.is_some() || modification_time.is_some() {
            self.times.set_change(change_time);
            self.dirty = true;
        }
    }

    // mark_modified 是 可写 overlay VFS 的辅助函数，负责 mark modified 相关的状态更新或结果计算。
    pub(super) fn mark_modified(&mut self, time: VfsTimestamp) {
        self.times.set_modification(time);
        self.times.set_change(time);
        self.dirty = true;
    }

    // clear_dirty 是 可写 overlay VFS 的辅助函数，负责 clear dirty 相关的状态更新或结果计算。
    pub(super) fn clear_dirty(&mut self) {
        self.dirty = false;
    }
}
