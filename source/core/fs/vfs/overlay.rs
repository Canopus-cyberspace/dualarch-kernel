use super::*;

// 引入 file 子模块，将file 相关逻辑从当前入口拆开。
mod file;
// 引入 xattr 子模块，将xattr 相关逻辑从当前入口拆开。
mod xattr;

use self::file::OverlayFile;

// VFS_OVERLAY_FILE_LINK_CAPACITY 是可写 overlay VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_OVERLAY_FILE_LINK_CAPACITY: usize = 8;
// VFS_FILE_SEAL_SEAL 是可写 overlay VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_FILE_SEAL_SEAL: u32 = 0x0001;
// VFS_FILE_SEAL_SHRINK 是可写 overlay VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_FILE_SEAL_SHRINK: u32 = 0x0002;
// VFS_FILE_SEAL_GROW 是可写 overlay VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_FILE_SEAL_GROW: u32 = 0x0004;
// VFS_FILE_SEAL_WRITE 是可写 overlay VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_FILE_SEAL_WRITE: u32 = 0x0008;
// VFS_FILE_SEAL_FUTURE_WRITE 是可写 overlay VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_FILE_SEAL_FUTURE_WRITE: u32 = 0x0010;
// VFS_FILE_SEAL_SUPPORTED_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const VFS_FILE_SEAL_SUPPORTED_MASK: u32 = VFS_FILE_SEAL_SEAL
    | VFS_FILE_SEAL_SHRINK
    | VFS_FILE_SEAL_GROW
    | VFS_FILE_SEAL_WRITE
    | VFS_FILE_SEAL_FUTURE_WRITE
    | 0x0020;

// current_vfs_timestamp 是 可写 overlay VFS 的辅助函数，负责 current vfs timestamp 相关的状态更新或结果计算。
fn current_vfs_timestamp() -> VfsTimestamp {
    let time = current_time_value();
    VfsTimestamp::new(time.seconds() as i64, time.subsecond_nanos() as u32)
}

// 处理 update file times 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn update_file_times(
    times: &mut VfsFileTimes,
    access_time: Option<VfsTimestamp>,
    modification_time: Option<VfsTimestamp>,
    change_time: VfsTimestamp,
) {
    if let Some(access_time) = access_time {
        times.set_access(access_time);
    }
    if let Some(modification_time) = modification_time {
        times.set_modification(modification_time);
    }
    if access_time.is_some() || modification_time.is_some() {
        times.set_change(change_time);
    }
}

// WritableOverlay 是 可写 overlay VFS 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WritableOverlay {
    directories: [VfsPathBuffer; VFS_OVERLAY_DIR_CAPACITY],
    modes: [u16; VFS_OVERLAY_DIR_CAPACITY],
    directory_uids: [u32; VFS_OVERLAY_DIR_CAPACITY],
    directory_gids: [u32; VFS_OVERLAY_DIR_CAPACITY],
    directory_times: [VfsFileTimes; VFS_OVERLAY_DIR_CAPACITY],
    used: [bool; VFS_OVERLAY_DIR_CAPACITY],
    files: [OverlayFile; VFS_OVERLAY_FILE_CAPACITY],
    file_used: [bool; VFS_OVERLAY_FILE_CAPACITY],
    file_linked: [bool; VFS_OVERLAY_FILE_CAPACITY],
    file_links: [[VfsPathBuffer; VFS_OVERLAY_FILE_LINK_CAPACITY]; VFS_OVERLAY_FILE_CAPACITY],
    file_link_counts: [u16; VFS_OVERLAY_FILE_CAPACITY],
    file_mmap_pins: [u16; VFS_OVERLAY_FILE_CAPACITY],
    file_sealable: [bool; VFS_OVERLAY_FILE_CAPACITY],
    file_seals: [u32; VFS_OVERLAY_FILE_CAPACITY],
    file_blocks: [[u8; VFS_OVERLAY_FILE_BLOCK_BYTES]; VFS_OVERLAY_FILE_BLOCK_CAPACITY],
    file_block_used: [bool; VFS_OVERLAY_FILE_BLOCK_CAPACITY],
    next_free_file_block: usize,
    whiteouts: [VfsPathBuffer; VFS_OVERLAY_WHITEOUT_CAPACITY],
    whiteout_used: [bool; VFS_OVERLAY_WHITEOUT_CAPACITY],
    xattr_used: [bool; VFS_OVERLAY_XATTR_CAPACITY],
    xattr_inodes: [u32; VFS_OVERLAY_XATTR_CAPACITY],
    xattr_name_lens: [u16; VFS_OVERLAY_XATTR_CAPACITY],
    xattr_names: [[u8; VFS_NAME_MAX]; VFS_OVERLAY_XATTR_CAPACITY],
    xattr_value_lens: [u16; VFS_OVERLAY_XATTR_CAPACITY],
    xattr_values: [[u8; VFS_OVERLAY_XATTR_VALUE_MAX]; VFS_OVERLAY_XATTR_CAPACITY],
    metadata_dirty: bool,
}

// 集中实现 WritableOverlay 的方法，确保字段不变量只在类型内部被维护。
impl WritableOverlay {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            directories: [VfsPathBuffer::root(); VFS_OVERLAY_DIR_CAPACITY],
            modes: [0; VFS_OVERLAY_DIR_CAPACITY],
            directory_uids: [0; VFS_OVERLAY_DIR_CAPACITY],
            directory_gids: [0; VFS_OVERLAY_DIR_CAPACITY],
            directory_times: [VfsFileTimes::zero(); VFS_OVERLAY_DIR_CAPACITY],
            used: [false; VFS_OVERLAY_DIR_CAPACITY],
            files: [OverlayFile::empty(); VFS_OVERLAY_FILE_CAPACITY],
            file_used: [false; VFS_OVERLAY_FILE_CAPACITY],
            file_linked: [false; VFS_OVERLAY_FILE_CAPACITY],
            file_links: [[VfsPathBuffer::root(); VFS_OVERLAY_FILE_LINK_CAPACITY];
                VFS_OVERLAY_FILE_CAPACITY],
            file_link_counts: [0; VFS_OVERLAY_FILE_CAPACITY],
            file_mmap_pins: [0; VFS_OVERLAY_FILE_CAPACITY],
            file_sealable: [false; VFS_OVERLAY_FILE_CAPACITY],
            file_seals: [0; VFS_OVERLAY_FILE_CAPACITY],
            file_blocks: [[0; VFS_OVERLAY_FILE_BLOCK_BYTES]; VFS_OVERLAY_FILE_BLOCK_CAPACITY],
            file_block_used: [false; VFS_OVERLAY_FILE_BLOCK_CAPACITY],
            next_free_file_block: 0,
            whiteouts: [VfsPathBuffer::root(); VFS_OVERLAY_WHITEOUT_CAPACITY],
            whiteout_used: [false; VFS_OVERLAY_WHITEOUT_CAPACITY],
            xattr_used: [false; VFS_OVERLAY_XATTR_CAPACITY],
            xattr_inodes: [0; VFS_OVERLAY_XATTR_CAPACITY],
            xattr_name_lens: [0; VFS_OVERLAY_XATTR_CAPACITY],
            xattr_names: [[0; VFS_NAME_MAX]; VFS_OVERLAY_XATTR_CAPACITY],
            xattr_value_lens: [0; VFS_OVERLAY_XATTR_CAPACITY],
            xattr_values: [[0; VFS_OVERLAY_XATTR_VALUE_MAX]; VFS_OVERLAY_XATTR_CAPACITY],
            metadata_dirty: false,
        }
    }

    // reset 是 可写 overlay VFS 的辅助函数，负责 reset 相关的状态更新或结果计算。
    pub fn reset(&mut self) {
        self.directories = [VfsPathBuffer::root(); VFS_OVERLAY_DIR_CAPACITY];
        self.modes = [0; VFS_OVERLAY_DIR_CAPACITY];
        self.directory_uids = [0; VFS_OVERLAY_DIR_CAPACITY];
        self.directory_gids = [0; VFS_OVERLAY_DIR_CAPACITY];
        self.directory_times = [VfsFileTimes::zero(); VFS_OVERLAY_DIR_CAPACITY];
        self.used = [false; VFS_OVERLAY_DIR_CAPACITY];
        self.file_used = [false; VFS_OVERLAY_FILE_CAPACITY];
        self.file_linked = [false; VFS_OVERLAY_FILE_CAPACITY];
        self.file_links =
            [[VfsPathBuffer::root(); VFS_OVERLAY_FILE_LINK_CAPACITY]; VFS_OVERLAY_FILE_CAPACITY];
        self.file_link_counts = [0; VFS_OVERLAY_FILE_CAPACITY];
        self.file_mmap_pins = [0; VFS_OVERLAY_FILE_CAPACITY];
        self.file_sealable = [false; VFS_OVERLAY_FILE_CAPACITY];
        self.file_seals = [0; VFS_OVERLAY_FILE_CAPACITY];
        self.file_blocks = [[0; VFS_OVERLAY_FILE_BLOCK_BYTES]; VFS_OVERLAY_FILE_BLOCK_CAPACITY];
        self.file_block_used = [false; VFS_OVERLAY_FILE_BLOCK_CAPACITY];
        self.next_free_file_block = 0;
        self.whiteouts = [VfsPathBuffer::root(); VFS_OVERLAY_WHITEOUT_CAPACITY];
        self.whiteout_used = [false; VFS_OVERLAY_WHITEOUT_CAPACITY];
        self.reset_xattrs();
        self.metadata_dirty = false;

        let mut index = 0usize;
        while index < self.files.len() {
            self.files[index].clear_metadata();
            index += 1;
        }
    }

    // mkdir 是 可写 overlay VFS 的辅助函数，负责 mkdir 相关的状态更新或结果计算。
    pub fn mkdir(
        &mut self,
        path: VfsPath<'_>,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Result<(), VfsError> {
        validate_path(path.bytes())?;
        if path.bytes() == b"/"
            || self.directory_index(path.bytes()).is_some()
            || self.file_index(path.bytes()).is_some()
        {
            return Err(VfsError::AlreadyExists);
        }

        let whiteout = self.whiteout_index(path.bytes());
        let slot = self.free_directory_slot().ok_or(VfsError::NoSpace)?;
        self.directories[slot] = VfsPathBuffer::from_absolute(path.bytes())?;
        self.modes[slot] = VFS_OVERLAY_DIR_TYPE | (mode & 0o7777);
        self.directory_uids[slot] = uid;
        self.directory_gids[slot] = gid;
        self.directory_times[slot] = VfsFileTimes::all(current_vfs_timestamp());
        self.used[slot] = true;
        self.mark_metadata_dirty();
        if let Some(index) = whiteout {
            self.clear_whiteout_slot(index);
        }
        Ok(())
    }

    // stat 是 可写 overlay VFS 的辅助函数，负责 stat 相关的状态更新或结果计算。
    pub fn stat(&self, path: VfsPath<'_>) -> Result<Option<VfsStat>, VfsError> {
        validate_path(path.bytes())?;
        if self.whiteout_index(path.bytes()).is_some() {
            return Err(VfsError::PathNotFound);
        }
        if let Some(index) = self.directory_index(path.bytes()) {
            return Ok(Some(self.directory_stat(index)));
        }
        Ok(self
            .file_index(path.bytes())
            .map(|index| self.file_stat(index)))
    }

    // open 是 可写 overlay VFS 的辅助函数，负责 open 相关的状态更新或结果计算。
    pub fn open(
        &mut self,
        path: VfsPath<'_>,
        options: OpenOptions,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Result<Option<OpenFileDescription>, VfsError> {
        validate_path(path.bytes())?;
        if let Some(index) = self.directory_index(path.bytes()) {
            if options.create() && options.exclusive() {
                return Err(VfsError::AlreadyExists);
            }
            let identity = self.directory_identity(index);
            return Ok(Some(OpenFileDescription::with_path_options(
                identity,
                options,
                VfsPathBuffer::from_absolute(path.bytes())?,
            )));
        }
        if let Some(index) = self.file_index(path.bytes()) {
            if options.create() && options.exclusive() {
                return Err(VfsError::AlreadyExists);
            }
            if !self.files[index].kind().is_regular() {
                return Err(VfsError::UnsupportedPath);
            }
            if options.truncate() && options.writable() {
                self.truncate_file_index(index)?;
            }
            let identity = self.file_identity(index);
            return Ok(Some(OpenFileDescription::with_path_options(
                identity,
                options,
                VfsPathBuffer::from_absolute(path.bytes())?,
            )));
        }
        let whiteout = self.whiteout_index(path.bytes());
        if whiteout.is_some() && !options.create() {
            return Err(VfsError::PathNotFound);
        }
        if !options.create() {
            return Ok(None);
        }

        let slot = self.create_regular_file(path, mode, uid, gid)?;
        Ok(Some(OpenFileDescription::with_path_options(
            self.file_identity(slot),
            options,
            VfsPathBuffer::from_absolute(path.bytes())?,
        )))
    }

    // create_regular_copy_up 是 可写 overlay VFS 的辅助函数，负责 create regular copy up 相关的状态更新或结果计算。
    pub fn create_regular_copy_up(
        &mut self,
        path: VfsPath<'_>,
        options: OpenOptions,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Result<OpenFileDescription, VfsError> {
        validate_path(path.bytes())?;
        if self.directory_index(path.bytes()).is_some()
            || self.file_index(path.bytes()).is_some()
            || path.bytes() == b"/"
        {
            return Err(VfsError::AlreadyExists);
        }
        let slot = self.create_regular_file(path, mode, uid, gid)?;
        Ok(OpenFileDescription::with_path_options(
            self.file_identity(slot),
            options,
            VfsPathBuffer::from_absolute(path.bytes())?,
        ))
    }

    // create_anonymous_regular 是 可写 overlay VFS 的辅助函数，负责 create anonymous regular 相关的状态更新或结果计算。
    pub fn create_anonymous_regular(
        &mut self,
        options: OpenOptions,
        mode: u16,
        uid: u32,
        gid: u32,
        initial_seals: u32,
    ) -> Result<OpenFileDescription, VfsError> {
        if initial_seals & !VFS_FILE_SEAL_SUPPORTED_MASK != 0 {
            return Err(VfsError::InvalidPath);
        }
        let slot = self.free_file_slot().ok_or(VfsError::NoSpace)?;
        self.files[slot].init_anonymous_regular(mode, uid, gid);
        self.file_used[slot] = true;
        self.file_linked[slot] = false;
        self.file_links[slot] = [VfsPathBuffer::root(); VFS_OVERLAY_FILE_LINK_CAPACITY];
        self.file_link_counts[slot] = 0;
        self.file_mmap_pins[slot] = 0;
        self.file_sealable[slot] = true;
        self.file_seals[slot] = initial_seals;
        Ok(OpenFileDescription::with_options(
            self.file_identity(slot),
            options,
        ))
    }

    // create_socket_node 是 可写 overlay VFS 的辅助函数，负责 create socket node 相关的状态更新或结果计算。
    pub fn create_socket_node(
        &mut self,
        path: VfsPath<'_>,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Result<bool, VfsError> {
        validate_path(path.bytes())?;
        if path.bytes() == b"/"
            || self.directory_index(path.bytes()).is_some()
            || self.file_index(path.bytes()).is_some()
        {
            return Err(VfsError::AlreadyExists);
        }
        let whiteout = self.whiteout_index(path.bytes());
        let slot = self.free_file_slot().ok_or(VfsError::NoSpace)?;
        self.files[slot].init_socket_metadata(path, mode, uid, gid)?;
        self.finish_linked_file_slot(slot, path.bytes(), whiteout)
    }

    // symlink 是 可写 overlay VFS 的辅助函数，负责 symlink 相关的状态更新或结果计算。
    pub fn symlink(
        &mut self,
        target: &[u8],
        link_path: VfsPath<'_>,
        uid: u32,
        gid: u32,
    ) -> Result<(), VfsError> {
        validate_path(link_path.bytes())?;
        validate_symlink_target(target)?;
        if link_path.bytes() == b"/"
            || self.directory_index(link_path.bytes()).is_some()
            || self.file_index(link_path.bytes()).is_some()
        {
            return Err(VfsError::AlreadyExists);
        }
        let whiteout = self.whiteout_index(link_path.bytes());
        let slot = self.free_file_slot().ok_or(VfsError::NoSpace)?;
        self.files[slot].init_symlink_metadata(link_path, uid, gid)?;
        self.file_used[slot] = true;
        self.set_initial_file_link(slot, link_path.bytes())?;
        match self.write_file_at(slot, 0, target) {
            Ok(count) if count == target.len() => {}
            Ok(_) => {
                self.clear_file_slot(slot);
                return Err(VfsError::NoSpace);
            }
            Err(error) => {
                self.clear_file_slot(slot);
                return Err(error);
            }
        }
        if let Some(index) = whiteout {
            self.clear_whiteout_slot(index);
        }
        self.mark_metadata_dirty();
        Ok(())
    }

    // link 是 可写 overlay VFS 的辅助函数，负责 link 相关的状态更新或结果计算。
    pub fn link(&mut self, old: VfsPath<'_>, new: VfsPath<'_>) -> Result<(), VfsError> {
        validate_path(old.bytes())?;
        validate_path(new.bytes())?;
        if new.bytes() == b"/"
            || self.directory_index(new.bytes()).is_some()
            || self.file_index(new.bytes()).is_some()
        {
            return Err(VfsError::AlreadyExists);
        }
        if self.directory_index(old.bytes()).is_some() {
            return Err(VfsError::OperationNotPermitted);
        }
        let index = self.file_index(old.bytes()).ok_or(VfsError::PathNotFound)?;
        let whiteout = self.whiteout_index(new.bytes());
        self.add_file_link(index, new.bytes())?;
        if let Some(index) = whiteout {
            self.clear_whiteout_slot(index);
        }
        self.mark_metadata_dirty();
        Ok(())
    }

    // readlink 是 可写 overlay VFS 的辅助函数，负责 readlink 相关的状态更新或结果计算。
    pub fn readlink(&self, path: VfsPath<'_>, out: &mut [u8]) -> Result<usize, VfsError> {
        validate_path(path.bytes())?;
        if self.whiteout_index(path.bytes()).is_some() {
            return Err(VfsError::PathNotFound);
        }
        let index = self
            .file_index(path.bytes())
            .ok_or(VfsError::PathNotFound)?;
        if !self.files[index].kind().is_symlink() {
            return Err(VfsError::InvalidPath);
        }
        Ok(self.read_file_bytes(index, 0, out))
    }

    // stat_open 是 可写 overlay VFS 的辅助函数，负责 stat open 相关的状态更新或结果计算。
    pub fn stat_open(&self, file: OpenFileDescription) -> Option<VfsStat> {
        let inode = file.identity().inode();
        if !self.owns_inode(inode) {
            return None;
        }
        let (uid, gid, times) = self.metadata_for_inode(inode)?;
        Some(
            VfsStat::new(self.identity_for_inode(inode)?, VFS_OVERLAY_BLOCK_SIZE)
                .with_owner(uid, gid)
                .with_times(times),
        )
    }

    // 读取 at，并在结果进入可写 overlay VFS前完成边界和格式检查。
    pub fn read_at(
        &mut self,
        file: OpenFileDescription,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, VfsError> {
        let index = self.file_index_by_inode(file.identity().inode())?;
        if !self.files[index].kind().is_regular() {
            return Err(VfsError::NotRegularFile);
        }
        let start = offset as usize;
        if start >= self.files[index].len {
            return Ok(0);
        }
        let count = self.read_file_bytes(index, start, out);
        if count != 0 {
            self.files[index].mark_accessed(current_vfs_timestamp());
        }
        Ok(count)
    }

    // 写入 at，同时集中处理短写、地址错误或输出失败。
    pub fn write_at(
        &mut self,
        file: OpenFileDescription,
        offset: u64,
        bytes: &[u8],
    ) -> Result<usize, VfsError> {
        let index = self.file_index_by_inode(file.identity().inode())?;
        if !self.files[index].kind().is_regular() {
            return Err(VfsError::NotRegularFile);
        }
        self.write_file_at(index, offset, bytes)
    }

    // zero_range 是 可写 overlay VFS 的辅助函数，负责 zero range 相关的状态更新或结果计算。
    pub fn zero_range(
        &mut self,
        file: OpenFileDescription,
        start: u64,
        end: u64,
    ) -> Result<(), VfsError> {
        let index = self.file_index_by_inode(file.identity().inode())?;
        if !self.files[index].kind().is_regular() {
            return Err(VfsError::NotRegularFile);
        }
        if self.file_seals[index] & (VFS_FILE_SEAL_WRITE | VFS_FILE_SEAL_FUTURE_WRITE) != 0 {
            return Err(VfsError::OperationNotPermitted);
        }
        let start = usize::try_from(start).map_err(|_| VfsError::NoSpace)?;
        let end = usize::try_from(end).map_err(|_| VfsError::NoSpace)?;
        let end = core::cmp::min(end, self.files[index].len);
        if start >= end {
            return Ok(());
        }
        self.zero_file_range(index, start, end);
        self.files[index].mark_modified(current_vfs_timestamp());
        Ok(())
    }

    // 处理 file len 的文件资源，统一 fd 所有权、权限检查和错误返回。
    pub fn file_len(&self, file: OpenFileDescription) -> Result<u64, VfsError> {
        let index = self.file_index_by_inode(file.identity().inode())?;
        if !self.files[index].kind().is_regular() {
            return Err(VfsError::NotRegularFile);
        }
        Ok(self.files[index].len as u64)
    }

    // open_inode 是 可写 overlay VFS 的辅助函数，负责 open inode 相关的状态更新或结果计算。
    pub fn open_inode(
        &mut self,
        inode: u32,
        kind: VfsNodeKind,
        options: OpenOptions,
    ) -> Result<OpenFileDescription, VfsError> {
        if kind.is_directory() {
            if inode < VFS_OVERLAY_INODE_BASE
                || inode >= VFS_OVERLAY_INODE_BASE + VFS_OVERLAY_DIR_CAPACITY as u32
            {
                return Err(VfsError::PathNotFound);
            }
            let index = (inode - VFS_OVERLAY_INODE_BASE) as usize;
            if !self.used[index] {
                return Err(VfsError::PathNotFound);
            }
            return Ok(OpenFileDescription::with_path_options(
                self.directory_identity(index),
                options,
                self.directories[index],
            ));
        }

        let index = self.file_index_by_inode(inode)?;
        if self.files[index].kind() != kind
            || (self.file_link_counts[index] == 0 && self.file_mmap_pins[index] == 0)
        {
            return Err(VfsError::PathNotFound);
        }
        if !kind.is_regular() {
            return if kind.is_symlink() {
                Err(VfsError::TooManySymlinks)
            } else {
                Err(VfsError::UnsupportedPath)
            };
        }
        if options.truncate() && options.writable() {
            self.truncate_file_index(index)?;
        }
        if self.file_link_counts[index] == 0 {
            Ok(OpenFileDescription::with_options(
                self.file_identity(index),
                options,
            ))
        } else {
            Ok(OpenFileDescription::with_path_options(
                self.file_identity(index),
                options,
                self.file_links[index][0],
            ))
        }
    }

    // 处理 truncate file 的文件资源，统一 fd 所有权、权限检查和错误返回。
    pub fn truncate_file(
        &mut self,
        file: OpenFileDescription,
        byte_len: u64,
    ) -> Result<(), VfsError> {
        let index = self.file_index_by_inode(file.identity().inode())?;
        if !self.files[index].kind().is_regular() {
            return Err(VfsError::NotRegularFile);
        }
        let byte_len = usize::try_from(byte_len).map_err(|_| VfsError::FileTooLarge)?;
        self.resize_file(index, byte_len)
    }

    // 处理 seals for file 的文件资源，统一 fd 所有权、权限检查和错误返回。
    pub fn seals_for_file(&self, file: OpenFileDescription) -> Result<u32, VfsError> {
        let index = self.file_index_by_inode(file.identity().inode())?;
        if !self.file_sealable[index] {
            return Err(VfsError::InvalidPath);
        }
        Ok(self.file_seals[index])
    }

    // 把 seals 加入当前状态集合，并同步维护长度、索引或等待关系。
    pub fn add_seals(&mut self, file: OpenFileDescription, seals: u32) -> Result<(), VfsError> {
        if seals & !VFS_FILE_SEAL_SUPPORTED_MASK != 0 {
            return Err(VfsError::InvalidPath);
        }
        let index = self.file_index_by_inode(file.identity().inode())?;
        if !self.file_sealable[index] {
            return Err(VfsError::InvalidPath);
        }
        let current = self.file_seals[index];
        if current & VFS_FILE_SEAL_SEAL != 0 && seals & !current != 0 {
            return Err(VfsError::OperationNotPermitted);
        }
        self.file_seals[index] = current | seals;
        if seals != 0 {
            self.files[index].mark_changed(current_vfs_timestamp());
        }
        Ok(())
    }

    // 处理 truncate path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    pub fn truncate_path(&mut self, path: VfsPath<'_>, byte_len: u64) -> Result<(), VfsError> {
        validate_path(path.bytes())?;
        let index = self
            .file_index(path.bytes())
            .ok_or(VfsError::PathNotFound)?;
        if !self.files[index].kind().is_regular() {
            return Err(VfsError::NotRegularFile);
        }
        let byte_len = usize::try_from(byte_len).map_err(|_| VfsError::FileTooLarge)?;
        self.resize_file(index, byte_len)
    }

    // 处理 chmod path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    pub fn chmod_path(&mut self, path: VfsPath<'_>, mode: u16) -> Result<(), VfsError> {
        validate_path(path.bytes())?;
        if let Some(index) = self.directory_index(path.bytes()) {
            self.modes[index] = VFS_OVERLAY_DIR_TYPE | (mode & 0o7777);
            self.directory_times[index].set_change(current_vfs_timestamp());
            self.mark_metadata_dirty();
            return Ok(());
        }
        let index = self
            .file_index(path.bytes())
            .ok_or(VfsError::PathNotFound)?;
        self.files[index].mode = (self.files[index].mode & VFS_OVERLAY_TYPE_MASK) | (mode & 0o7777);
        self.files[index].mark_changed(current_vfs_timestamp());
        Ok(())
    }

    // whiteout 是 可写 overlay VFS 的辅助函数，负责 whiteout 相关的状态更新或结果计算。
    pub fn whiteout(&mut self, path: VfsPath<'_>) -> Result<(), VfsError> {
        validate_path(path.bytes())?;
        if path.bytes() == b"/" {
            return Err(VfsError::OperationNotPermitted);
        }
        if self.directory_index(path.bytes()).is_some() || self.file_index(path.bytes()).is_some() {
            return Err(VfsError::AlreadyExists);
        }
        if self.whiteout_index(path.bytes()).is_some() {
            return Ok(());
        }
        let slot = self.free_whiteout_slot().ok_or(VfsError::NoSpace)?;
        self.whiteouts[slot] = VfsPathBuffer::from_absolute(path.bytes())?;
        self.whiteout_used[slot] = true;
        self.mark_metadata_dirty();
        Ok(())
    }

    // 处理 chmod file 的文件资源，统一 fd 所有权、权限检查和错误返回。
    pub fn chmod_file(&mut self, file: OpenFileDescription, mode: u16) -> Result<(), VfsError> {
        let inode = file.identity().inode();
        if inode >= VFS_OVERLAY_INODE_BASE
            && inode < VFS_OVERLAY_INODE_BASE + VFS_OVERLAY_DIR_CAPACITY as u32
        {
            let index = (inode - VFS_OVERLAY_INODE_BASE) as usize;
            if !self.used[index] {
                return Err(VfsError::PathNotFound);
            }
            self.modes[index] = VFS_OVERLAY_DIR_TYPE | (mode & 0o7777);
            self.directory_times[index].set_change(current_vfs_timestamp());
            self.mark_metadata_dirty();
            return Ok(());
        }
        let index = self.file_index_by_inode(inode)?;
        self.files[index].mode = (self.files[index].mode & VFS_OVERLAY_TYPE_MASK) | (mode & 0o7777);
        self.files[index].mark_changed(current_vfs_timestamp());
        Ok(())
    }

    // 处理 chown path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    pub fn chown_path(
        &mut self,
        path: VfsPath<'_>,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), VfsError> {
        validate_path(path.bytes())?;
        if let Some(index) = self.directory_index(path.bytes()) {
            let changed = uid.is_some_and(|uid| uid != self.directory_uids[index])
                || gid.is_some_and(|gid| gid != self.directory_gids[index]);
            if let Some(uid) = uid {
                self.directory_uids[index] = uid;
            }
            if let Some(gid) = gid {
                self.directory_gids[index] = gid;
            }
            if changed {
                self.modes[index] &= !0o6000;
            }
            if changed {
                self.directory_times[index].set_change(current_vfs_timestamp());
                self.mark_metadata_dirty();
            }
            return Ok(());
        }
        let index = self
            .file_index(path.bytes())
            .ok_or(VfsError::PathNotFound)?;
        self.chown_file_index(index, uid, gid);
        Ok(())
    }

    // 处理 chown file 的文件资源，统一 fd 所有权、权限检查和错误返回。
    pub fn chown_file(
        &mut self,
        file: OpenFileDescription,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), VfsError> {
        let inode = file.identity().inode();
        if inode >= VFS_OVERLAY_INODE_BASE
            && inode < VFS_OVERLAY_INODE_BASE + VFS_OVERLAY_DIR_CAPACITY as u32
        {
            let index = (inode - VFS_OVERLAY_INODE_BASE) as usize;
            if !self.used[index] {
                return Err(VfsError::PathNotFound);
            }
            let changed = uid.is_some_and(|uid| uid != self.directory_uids[index])
                || gid.is_some_and(|gid| gid != self.directory_gids[index]);
            if let Some(uid) = uid {
                self.directory_uids[index] = uid;
            }
            if let Some(gid) = gid {
                self.directory_gids[index] = gid;
            }
            if changed {
                self.modes[index] &= !0o6000;
            }
            if changed {
                self.directory_times[index].set_change(current_vfs_timestamp());
                self.mark_metadata_dirty();
            }
            return Ok(());
        }
        let index = self.file_index_by_inode(inode)?;
        self.chown_file_index(index, uid, gid);
        Ok(())
    }

    // 处理 set times path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    pub fn set_times_path(
        &mut self,
        path: VfsPath<'_>,
        access_time: Option<VfsTimestamp>,
        modification_time: Option<VfsTimestamp>,
        change_time: VfsTimestamp,
    ) -> Result<(), VfsError> {
        validate_path(path.bytes())?;
        if let Some(index) = self.directory_index(path.bytes()) {
            update_file_times(
                &mut self.directory_times[index],
                access_time,
                modification_time,
                change_time,
            );
            if access_time.is_some() || modification_time.is_some() {
                self.mark_metadata_dirty();
            }
            return Ok(());
        }
        let index = self
            .file_index(path.bytes())
            .ok_or(VfsError::PathNotFound)?;
        self.files[index].set_times(access_time, modification_time, change_time);
        Ok(())
    }

    // 处理 set times file 的文件资源，统一 fd 所有权、权限检查和错误返回。
    pub fn set_times_file(
        &mut self,
        file: OpenFileDescription,
        access_time: Option<VfsTimestamp>,
        modification_time: Option<VfsTimestamp>,
        change_time: VfsTimestamp,
    ) -> Result<(), VfsError> {
        let inode = file.identity().inode();
        if inode >= VFS_OVERLAY_INODE_BASE
            && inode < VFS_OVERLAY_INODE_BASE + VFS_OVERLAY_DIR_CAPACITY as u32
        {
            let index = (inode - VFS_OVERLAY_INODE_BASE) as usize;
            if !self.used[index] {
                return Err(VfsError::PathNotFound);
            }
            update_file_times(
                &mut self.directory_times[index],
                access_time,
                modification_time,
                change_time,
            );
            if access_time.is_some() || modification_time.is_some() {
                self.mark_metadata_dirty();
            }
            return Ok(());
        }
        let index = self.file_index_by_inode(inode)?;
        self.files[index].set_times(access_time, modification_time, change_time);
        Ok(())
    }

    // unlink 是 可写 overlay VFS 的辅助函数，负责 unlink 相关的状态更新或结果计算。
    pub fn unlink(&mut self, path: VfsPath<'_>, keep_inode: bool) -> Result<(), VfsError> {
        validate_path(path.bytes())?;
        if self.directory_index(path.bytes()).is_some() {
            return Err(VfsError::DirectoryExpected);
        }
        let index = self
            .file_index(path.bytes())
            .ok_or(VfsError::PathNotFound)?;
        self.remove_file_link(index, path.bytes(), keep_inode)?;
        self.mark_metadata_dirty();
        Ok(())
    }

    // 释放 unlinked 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
    pub fn release_unlinked(&mut self, file: OpenFileDescription) {
        let inode = file.identity().inode();
        if inode < VFS_OVERLAY_FILE_INODE_BASE {
            return;
        }
        let index = (inode - VFS_OVERLAY_FILE_INODE_BASE) as usize;
        if index < self.files.len()
            && self.file_used[index]
            && self.file_link_counts[index] == 0
            && self.file_mmap_pins[index] == 0
        {
            self.clear_file_slot(index);
        }
    }

    // pin_mapped_inode 是 可写 overlay VFS 的辅助函数，负责 pin mapped inode 相关的状态更新或结果计算。
    pub fn pin_mapped_inode(&mut self, inode: u32) -> Result<(), VfsError> {
        self.pin_mapped_inode_pages(inode, 1)
    }

    // 计算或更新 pin mapped inode pages，保持页对齐、权限位和地址边界一致。
    pub fn pin_mapped_inode_pages(&mut self, inode: u32, pages: usize) -> Result<(), VfsError> {
        let index = self.file_index_by_inode(inode)?;
        if !self.files[index].kind().is_regular() {
            return Err(VfsError::NotRegularFile);
        }
        let pages = if pages > u16::MAX as usize {
            return Err(VfsError::NoSpace);
        } else {
            pages as u16
        };
        self.file_mmap_pins[index] = self.file_mmap_pins[index]
            .checked_add(pages)
            .ok_or(VfsError::NoSpace)?;
        Ok(())
    }

    // unpin_mapped_inode 是 可写 overlay VFS 的辅助函数，负责 unpin mapped inode 相关的状态更新或结果计算。
    pub fn unpin_mapped_inode(&mut self, inode: u32) {
        self.unpin_mapped_inode_pages(inode, 1);
    }

    // 计算或更新 unpin mapped inode pages，保持页对齐、权限位和地址边界一致。
    pub fn unpin_mapped_inode_pages(&mut self, inode: u32, pages: usize) {
        if inode < VFS_OVERLAY_FILE_INODE_BASE {
            return;
        }
        let index = (inode - VFS_OVERLAY_FILE_INODE_BASE) as usize;
        if index >= self.files.len() || !self.file_used[index] || self.file_mmap_pins[index] == 0 {
            return;
        }
        let pages = core::cmp::min(pages, u16::MAX as usize) as u16;
        self.file_mmap_pins[index] = self.file_mmap_pins[index].saturating_sub(pages);
        if self.file_mmap_pins[index] == 0 && self.file_link_counts[index] == 0 {
            self.clear_file_slot(index);
        }
    }

    // 判断 is linked identity 是否成立，让调用方在产生副作用前先做条件分支。
    pub const fn is_linked_identity(&self, identity: FileIdentity) -> bool {
        let inode = identity.inode();
        if inode >= VFS_OVERLAY_INODE_BASE
            && inode < VFS_OVERLAY_INODE_BASE + VFS_OVERLAY_DIR_CAPACITY as u32
        {
            return self.used[(inode - VFS_OVERLAY_INODE_BASE) as usize];
        }
        if inode >= VFS_OVERLAY_FILE_INODE_BASE
            && inode < VFS_OVERLAY_FILE_INODE_BASE + VFS_OVERLAY_FILE_CAPACITY as u32
        {
            return self.file_link_counts[(inode - VFS_OVERLAY_FILE_INODE_BASE) as usize] != 0;
        }
        false
    }

    // rmdir 是 可写 overlay VFS 的辅助函数，负责 rmdir 相关的状态更新或结果计算。
    pub fn rmdir(&mut self, path: VfsPath<'_>) -> Result<(), VfsError> {
        validate_path(path.bytes())?;
        let index = self
            .directory_index(path.bytes())
            .ok_or(VfsError::PathNotFound)?;
        if self.directory_has_child(path.bytes()) {
            return Err(VfsError::DirectoryNotEmpty);
        }
        self.directories[index] = VfsPathBuffer::root();
        self.modes[index] = 0;
        self.directory_uids[index] = 0;
        self.directory_gids[index] = 0;
        self.used[index] = false;
        self.clear_xattrs_for_inode(VFS_OVERLAY_INODE_BASE + index as u32);
        self.mark_metadata_dirty();
        Ok(())
    }

    // rename 是 可写 overlay VFS 的辅助函数，负责 rename 相关的状态更新或结果计算。
    pub fn rename(
        &mut self,
        old: VfsPath<'_>,
        new: VfsPath<'_>,
        keep_replaced_inode: bool,
    ) -> Result<(), VfsError> {
        validate_path(old.bytes())?;
        validate_path(new.bytes())?;
        if old.bytes() == new.bytes() {
            return Ok(());
        }
        if new.bytes() == b"/" {
            return Err(VfsError::AlreadyExists);
        }
        if self.directory_index(old.bytes()).is_some() {
            if path_is_child(old.bytes(), new.bytes()) {
                return Err(VfsError::InvalidPath);
            }
            self.validate_tree_prefix_rewrite(old.bytes(), new.bytes())?;
            if let Some(target_dir) = self.directory_index(new.bytes()) {
                if self.directory_has_child(new.bytes()) {
                    return Err(VfsError::DirectoryNotEmpty);
                }
                self.directories[target_dir] = VfsPathBuffer::root();
                self.modes[target_dir] = 0;
                self.directory_uids[target_dir] = 0;
                self.directory_gids[target_dir] = 0;
                self.used[target_dir] = false;
                self.clear_xattrs_for_inode(VFS_OVERLAY_INODE_BASE + target_dir as u32);
                self.mark_metadata_dirty();
            }
            if self.file_index(new.bytes()).is_some() {
                return Err(VfsError::DirectoryExpected);
            }
            let whiteout = self.whiteout_index(new.bytes());
            self.apply_tree_prefix_rewrite(old.bytes(), new.bytes())?;
            if let Some(index) = whiteout {
                self.clear_whiteout_slot(index);
            }
            self.mark_metadata_dirty();
            return Ok(());
        }
        if let Some(index) = self.file_index(old.bytes()) {
            if self.directory_index(new.bytes()).is_some() {
                return Err(VfsError::NotRegularFile);
            }
            if let Some(target_file) = self.file_index(new.bytes()) {
                if target_file == index {
                    return Ok(());
                }
                self.remove_file_link(target_file, new.bytes(), keep_replaced_inode)?;
            }
            let whiteout = self.whiteout_index(new.bytes());
            self.rename_file_link(index, old.bytes(), new.bytes())?;
            if let Some(index) = whiteout {
                self.clear_whiteout_slot(index);
            }
            self.mark_metadata_dirty();
            return Ok(());
        }
        Err(VfsError::PathNotFound)
    }

    // rename_with_source_whiteout 是 可写 overlay VFS 的辅助函数，负责 rename with source whiteout 相关的状态更新或结果计算。
    pub fn rename_with_source_whiteout(
        &mut self,
        old: VfsPath<'_>,
        new: VfsPath<'_>,
        keep_replaced_inode: bool,
    ) -> Result<(), VfsError> {
        validate_path(old.bytes())?;
        validate_path(new.bytes())?;
        if old.bytes() == new.bytes() {
            return Ok(());
        }
        if self.directory_index(old.bytes()).is_some() {
            return Err(VfsError::OperationNotPermitted);
        }
        self.file_index(old.bytes()).ok_or(VfsError::PathNotFound)?;
        let source_whiteout = self.whiteout_index(old.bytes());
        let target_whiteout = self.whiteout_index(new.bytes());
        let source_whiteout_slot = source_whiteout
            .or(target_whiteout)
            .or_else(|| self.free_whiteout_slot())
            .ok_or(VfsError::NoSpace)?;
        let source_whiteout_path = VfsPathBuffer::from_absolute(old.bytes())?;

        self.rename(old, new, keep_replaced_inode)?;
        self.whiteouts[source_whiteout_slot] = source_whiteout_path;
        self.whiteout_used[source_whiteout_slot] = true;
        self.mark_metadata_dirty();
        Ok(())
    }

    // exchange 是 可写 overlay VFS 的辅助函数，负责 exchange 相关的状态更新或结果计算。
    pub fn exchange(&mut self, old: VfsPath<'_>, new: VfsPath<'_>) -> Result<(), VfsError> {
        validate_path(old.bytes())?;
        validate_path(new.bytes())?;
        if old.bytes() == new.bytes() {
            if self.directory_index(old.bytes()).is_some() || self.file_index(old.bytes()).is_some()
            {
                return Ok(());
            }
            return Err(VfsError::PathNotFound);
        }

        let old_directory = self.directory_index(old.bytes()).is_some();
        let old_file = self.file_index(old.bytes()).is_some();
        let new_directory = self.directory_index(new.bytes()).is_some();
        let new_file = self.file_index(new.bytes()).is_some();
        if !(old_directory || old_file) || !(new_directory || new_file) {
            return Err(VfsError::PathNotFound);
        }
        if old_directory && path_is_child(old.bytes(), new.bytes()) {
            return Err(VfsError::InvalidPath);
        }
        if new_directory && path_is_child(new.bytes(), old.bytes()) {
            return Err(VfsError::InvalidPath);
        }

        self.validate_exchange_rewrite(old.bytes(), old_directory, new.bytes(), new_directory)?;
        self.apply_exchange_rewrite(old.bytes(), old_directory, new.bytes(), new_directory)?;
        self.mark_metadata_dirty();
        Ok(())
    }

    // sync_all 是 可写 overlay VFS 的辅助函数，负责 sync all 相关的状态更新或结果计算。
    pub fn sync_all(&mut self) {
        self.metadata_dirty = false;
        let mut index = 0usize;
        while index < self.files.len() {
            if self.file_used[index] {
                self.files[index].clear_dirty();
            }
            index += 1;
        }
    }

    // 处理 sync file 的文件资源，统一 fd 所有权、权限检查和错误返回。
    pub fn sync_file(&mut self, file: OpenFileDescription) -> Result<(), VfsError> {
        let inode = file.identity().inode();
        if inode >= VFS_OVERLAY_INODE_BASE
            && inode < VFS_OVERLAY_INODE_BASE + VFS_OVERLAY_DIR_CAPACITY as u32
        {
            let index = (inode - VFS_OVERLAY_INODE_BASE) as usize;
            if !self.used[index] {
                return Err(VfsError::PathNotFound);
            }
            self.metadata_dirty = false;
            return Ok(());
        }

        let index = self.file_index_by_inode(inode)?;
        self.files[index].clear_dirty();
        Ok(())
    }

    // dir_entry_at 是 可写 overlay VFS 的辅助函数，负责 dir entry at 相关的状态更新或结果计算。
    pub fn dir_entry_at(
        &self,
        file: OpenFileDescription,
        offset: u64,
    ) -> Result<Option<VfsDirEntry>, VfsError> {
        if !self.owns_inode(file.identity().inode()) {
            return Err(VfsError::PathNotFound);
        }
        if !file.is_directory() {
            return Err(VfsError::DirectoryExpected);
        }
        let path = file.path().ok_or(VfsError::InvalidPath)?;
        self.dir_entry_at_path(path.as_path()?, offset, 0)
    }

    // 处理 dir entry at path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    pub fn dir_entry_at_path(
        &self,
        path: VfsPath<'_>,
        offset: u64,
        next_offset_base: u64,
    ) -> Result<Option<VfsDirEntry>, VfsError> {
        validate_path(path.bytes())?;
        if offset > usize::MAX as u64 {
            return Ok(None);
        }
        let target_ordinal = offset as usize;
        let mut ordinal = 0usize;

        let mut index = 0usize;
        while index < self.directories.len() {
            if self.used[index] {
                if let Some(name) = direct_child_name(path.bytes(), self.directories[index].bytes())
                {
                    if ordinal == target_ordinal {
                        return VfsDirEntry::new(
                            self.directory_identity(index).inode(),
                            next_offset_base
                                .checked_add(offset)
                                .and_then(|value| value.checked_add(1))
                                .ok_or(VfsError::InvalidPath)?,
                            name,
                            VfsDirEntryKind::Directory,
                        )
                        .map(Some);
                    }
                    ordinal += 1;
                }
            }
            index += 1;
        }

        let mut file_index = 0usize;
        while file_index < self.files.len() {
            if self.file_used[file_index] {
                let mut link = 0usize;
                while link < self.file_link_counts[file_index] as usize {
                    if let Some(name) =
                        direct_child_name(path.bytes(), self.file_links[file_index][link].bytes())
                    {
                        if ordinal == target_ordinal {
                            return VfsDirEntry::new(
                                self.file_identity(file_index).inode(),
                                next_offset_base
                                    .checked_add(offset)
                                    .and_then(|value| value.checked_add(1))
                                    .ok_or(VfsError::InvalidPath)?,
                                name,
                                self.files[file_index].dir_entry_kind(),
                            )
                            .map(Some);
                        }
                        ordinal += 1;
                    }
                    link += 1;
                }
            }
            file_index += 1;
        }

        Ok(None)
    }

    // owns_identity 是 可写 overlay VFS 的辅助函数，负责 owns identity 相关的状态更新或结果计算。
    pub const fn owns_identity(&self, identity: FileIdentity) -> bool {
        let inode = identity.inode();
        if inode >= VFS_OVERLAY_INODE_BASE
            && inode < VFS_OVERLAY_INODE_BASE + VFS_OVERLAY_DIR_CAPACITY as u32
        {
            return self.used[(inode - VFS_OVERLAY_INODE_BASE) as usize];
        }
        if inode >= VFS_OVERLAY_FILE_INODE_BASE
            && inode < VFS_OVERLAY_FILE_INODE_BASE + VFS_OVERLAY_FILE_CAPACITY as u32
        {
            return self.file_used[(inode - VFS_OVERLAY_FILE_INODE_BASE) as usize];
        }
        false
    }

    // owns_inode 是 可写 overlay VFS 的辅助函数，负责 owns inode 相关的状态更新或结果计算。
    pub const fn owns_inode(&self, inode: u32) -> bool {
        (inode >= VFS_OVERLAY_INODE_BASE
            && inode < VFS_OVERLAY_INODE_BASE + VFS_OVERLAY_DIR_CAPACITY as u32)
            || (inode >= VFS_OVERLAY_FILE_INODE_BASE
                && inode < VFS_OVERLAY_FILE_INODE_BASE + VFS_OVERLAY_FILE_CAPACITY as u32)
    }

    // directory_index 是 可写 overlay VFS 的辅助函数，负责 directory index 相关的状态更新或结果计算。
    fn directory_index(&self, path: &[u8]) -> Option<usize> {
        let mut index = 0usize;
        while index < self.directories.len() {
            if self.used[index] && self.directories[index].bytes() == path {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // whiteout_index 是 可写 overlay VFS 的辅助函数，负责 whiteout index 相关的状态更新或结果计算。
    fn whiteout_index(&self, path: &[u8]) -> Option<usize> {
        let mut index = 0usize;
        while index < self.whiteouts.len() {
            if self.whiteout_used[index] && self.whiteouts[index].bytes() == path {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // 返回 free whiteout slot 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_whiteout_slot(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.whiteout_used.len() {
            if !self.whiteout_used[index] {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // clear_whiteout_slot 是 可写 overlay VFS 的辅助函数，负责 clear whiteout slot 相关的状态更新或结果计算。
    fn clear_whiteout_slot(&mut self, index: usize) {
        if index < self.whiteout_used.len() {
            self.whiteouts[index] = VfsPathBuffer::root();
            self.whiteout_used[index] = false;
            self.mark_metadata_dirty();
        }
    }

    // directory_has_child 是 可写 overlay VFS 的辅助函数，负责 directory has child 相关的状态更新或结果计算。
    fn directory_has_child(&self, path: &[u8]) -> bool {
        let mut index = 0usize;
        while index < self.directories.len() {
            if self.used[index] && path_is_child(path, self.directories[index].bytes()) {
                return true;
            }
            index += 1;
        }
        let mut file = 0usize;
        while file < self.files.len() {
            if self.file_used[file] {
                let count = self.file_link_counts[file] as usize;
                if count != 0 && path_is_child(path, self.files[file].path.bytes()) {
                    return true;
                }
                let mut link = 1usize;
                while link < count {
                    if path_is_child(path, self.file_links[file][link].bytes()) {
                        return true;
                    }
                    link += 1;
                }
            }
            file += 1;
        }
        let mut whiteout = 0usize;
        while whiteout < self.whiteouts.len() {
            if self.whiteout_used[whiteout] && path_is_child(path, self.whiteouts[whiteout].bytes())
            {
                return true;
            }
            whiteout += 1;
        }
        false
    }

    // 校验 tree prefix rewrite，提前拒绝越界、空指针或不受支持的组合。
    fn validate_tree_prefix_rewrite(&self, old: &[u8], new: &[u8]) -> Result<(), VfsError> {
        let mut index = 0usize;
        while index < self.directories.len() {
            if self.used[index] && path_has_prefix(old, self.directories[index].bytes()) {
                rewrite_path_prefix(self.directories[index].bytes(), old, new)?;
            }
            index += 1;
        }
        let mut file = 0usize;
        while file < self.files.len() {
            if self.file_used[file] {
                let mut link = 0usize;
                while link < self.file_link_counts[file] as usize {
                    if path_has_prefix(old, self.file_links[file][link].bytes()) {
                        rewrite_path_prefix(self.file_links[file][link].bytes(), old, new)?;
                    }
                    link += 1;
                }
            }
            file += 1;
        }
        let mut whiteout = 0usize;
        while whiteout < self.whiteouts.len() {
            if self.whiteout_used[whiteout]
                && path_has_prefix(old, self.whiteouts[whiteout].bytes())
            {
                rewrite_path_prefix(self.whiteouts[whiteout].bytes(), old, new)?;
            }
            whiteout += 1;
        }
        Ok(())
    }

    // apply_tree_prefix_rewrite 是 可写 overlay VFS 的辅助函数，负责 apply tree prefix rewrite 相关的状态更新或结果计算。
    fn apply_tree_prefix_rewrite(&mut self, old: &[u8], new: &[u8]) -> Result<(), VfsError> {
        let mut index = 0usize;
        while index < self.directories.len() {
            if self.used[index] && path_has_prefix(old, self.directories[index].bytes()) {
                self.directories[index] =
                    rewrite_path_prefix(self.directories[index].bytes(), old, new)?;
            }
            index += 1;
        }
        let mut file = 0usize;
        while file < self.files.len() {
            if self.file_used[file] {
                let mut link = 0usize;
                while link < self.file_link_counts[file] as usize {
                    if path_has_prefix(old, self.file_links[file][link].bytes()) {
                        self.file_links[file][link] =
                            rewrite_path_prefix(self.file_links[file][link].bytes(), old, new)?;
                    }
                    link += 1;
                }
                self.refresh_canonical_file_path(file);
            }
            file += 1;
        }
        let mut whiteout = 0usize;
        while whiteout < self.whiteouts.len() {
            if self.whiteout_used[whiteout]
                && path_has_prefix(old, self.whiteouts[whiteout].bytes())
            {
                self.whiteouts[whiteout] =
                    rewrite_path_prefix(self.whiteouts[whiteout].bytes(), old, new)?;
            }
            whiteout += 1;
        }
        Ok(())
    }

    // 处理 exchange rewrite path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn exchange_rewrite_path(
        path: &[u8],
        old: &[u8],
        old_directory: bool,
        new: &[u8],
        new_directory: bool,
    ) -> Result<Option<VfsPathBuffer>, VfsError> {
        if old_directory && path_has_prefix(old, path) {
            return rewrite_path_prefix(path, old, new).map(Some);
        }
        if new_directory && path_has_prefix(new, path) {
            return rewrite_path_prefix(path, new, old).map(Some);
        }
        if path == old {
            return VfsPathBuffer::from_absolute(new).map(Some);
        }
        if path == new {
            return VfsPathBuffer::from_absolute(old).map(Some);
        }
        Ok(None)
    }

    // 校验 exchange rewrite，提前拒绝越界、空指针或不受支持的组合。
    fn validate_exchange_rewrite(
        &self,
        old: &[u8],
        old_directory: bool,
        new: &[u8],
        new_directory: bool,
    ) -> Result<(), VfsError> {
        let mut index = 0usize;
        while index < self.directories.len() {
            if self.used[index] {
                Self::exchange_rewrite_path(
                    self.directories[index].bytes(),
                    old,
                    old_directory,
                    new,
                    new_directory,
                )?;
            }
            index += 1;
        }
        let mut file = 0usize;
        while file < self.files.len() {
            if self.file_used[file] {
                let mut link = 0usize;
                while link < self.file_link_counts[file] as usize {
                    Self::exchange_rewrite_path(
                        self.file_links[file][link].bytes(),
                        old,
                        old_directory,
                        new,
                        new_directory,
                    )?;
                    link += 1;
                }
            }
            file += 1;
        }
        let mut whiteout = 0usize;
        while whiteout < self.whiteouts.len() {
            if self.whiteout_used[whiteout] {
                Self::exchange_rewrite_path(
                    self.whiteouts[whiteout].bytes(),
                    old,
                    old_directory,
                    new,
                    new_directory,
                )?;
            }
            whiteout += 1;
        }
        Ok(())
    }

    // apply_exchange_rewrite 是 可写 overlay VFS 的辅助函数，负责 apply exchange rewrite 相关的状态更新或结果计算。
    fn apply_exchange_rewrite(
        &mut self,
        old: &[u8],
        old_directory: bool,
        new: &[u8],
        new_directory: bool,
    ) -> Result<(), VfsError> {
        let mut index = 0usize;
        while index < self.directories.len() {
            if self.used[index] {
                if let Some(rewritten) = Self::exchange_rewrite_path(
                    self.directories[index].bytes(),
                    old,
                    old_directory,
                    new,
                    new_directory,
                )? {
                    self.directories[index] = rewritten;
                }
            }
            index += 1;
        }
        let mut file = 0usize;
        while file < self.files.len() {
            if self.file_used[file] {
                let mut link = 0usize;
                while link < self.file_link_counts[file] as usize {
                    if let Some(rewritten) = Self::exchange_rewrite_path(
                        self.file_links[file][link].bytes(),
                        old,
                        old_directory,
                        new,
                        new_directory,
                    )? {
                        self.file_links[file][link] = rewritten;
                    }
                    link += 1;
                }
                self.refresh_canonical_file_path(file);
            }
            file += 1;
        }
        let mut whiteout = 0usize;
        while whiteout < self.whiteouts.len() {
            if self.whiteout_used[whiteout] {
                if let Some(rewritten) = Self::exchange_rewrite_path(
                    self.whiteouts[whiteout].bytes(),
                    old,
                    old_directory,
                    new,
                    new_directory,
                )? {
                    self.whiteouts[whiteout] = rewritten;
                }
            }
            whiteout += 1;
        }
        Ok(())
    }

    // 返回 free directory slot 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_directory_slot(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.used.len() {
            if !self.used[index] {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // 处理 file index 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn file_index(&self, path: &[u8]) -> Option<usize> {
        let mut index = 0usize;
        while index < self.files.len() {
            if self.file_used[index] {
                let count = self.file_link_counts[index] as usize;
                if count != 0 && self.files[index].path.bytes() == path {
                    return Some(index);
                }
                let mut link = 1usize;
                while link < count {
                    if self.file_links[index][link].bytes() == path {
                        return Some(index);
                    }
                    link += 1;
                }
            }
            index += 1;
        }
        None
    }

    // 处理 file index by inode 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn file_index_by_inode(&self, inode: u32) -> Result<usize, VfsError> {
        if inode < VFS_OVERLAY_FILE_INODE_BASE {
            return Err(VfsError::NotRegularFile);
        }
        let index = (inode - VFS_OVERLAY_FILE_INODE_BASE) as usize;
        if index >= self.files.len() || !self.file_used[index] {
            return Err(VfsError::PathNotFound);
        }
        Ok(index)
    }

    // 返回 free file slot 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_file_slot(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.file_used.len() {
            if !self.file_used[index] {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // 读取 file bytes，并在结果进入可写 overlay VFS前完成边界和格式检查。
    fn read_file_bytes(&self, index: usize, offset: usize, out: &mut [u8]) -> usize {
        if offset >= self.files[index].len {
            return 0;
        }
        let total = core::cmp::min(out.len(), self.files[index].len - offset);
        let mut copied = 0usize;
        while copied < total {
            let file_offset = offset + copied;
            let file_block = file_offset / VFS_OVERLAY_FILE_BLOCK_BYTES;
            let block_offset = file_offset % VFS_OVERLAY_FILE_BLOCK_BYTES;
            let count = core::cmp::min(total - copied, VFS_OVERLAY_FILE_BLOCK_BYTES - block_offset);
            let block = self.files[index].blocks[file_block];
            if block == VFS_OVERLAY_FILE_BLOCK_NONE {
                out[copied..copied + count].fill(0);
            } else {
                out[copied..copied + count]
                    .copy_from_slice(&self.file_blocks[block][block_offset..block_offset + count]);
            }
            copied += count;
        }
        copied
    }

    // 写入 file at，同时集中处理短写、地址错误或输出失败。
    fn write_file_at(
        &mut self,
        index: usize,
        offset: u64,
        bytes: &[u8],
    ) -> Result<usize, VfsError> {
        let start = usize::try_from(offset).map_err(|_| VfsError::NoSpace)?;
        if start > VFS_OVERLAY_FILE_BYTES {
            return Err(VfsError::NoSpace);
        }
        if bytes.is_empty() {
            return Ok(0);
        }
        let old_len = self.files[index].len;
        let requested_end = start.checked_add(bytes.len()).ok_or(VfsError::NoSpace)?;
        if self.file_seals[index] & (VFS_FILE_SEAL_WRITE | VFS_FILE_SEAL_FUTURE_WRITE) != 0 {
            return Err(VfsError::OperationNotPermitted);
        }
        if requested_end > old_len && self.file_seals[index] & VFS_FILE_SEAL_GROW != 0 {
            return Err(VfsError::OperationNotPermitted);
        }
        let writable = core::cmp::min(bytes.len(), VFS_OVERLAY_FILE_BYTES - start);
        if writable == 0 {
            return Ok(0);
        }

        let mut written = 0usize;
        while written < writable {
            let file_offset = start + written;
            let file_block = file_offset / VFS_OVERLAY_FILE_BLOCK_BYTES;
            let block_offset = file_offset % VFS_OVERLAY_FILE_BLOCK_BYTES;
            let count = core::cmp::min(
                writable - written,
                VFS_OVERLAY_FILE_BLOCK_BYTES - block_offset,
            );
            let block = match self.ensure_file_block(index, file_block) {
                Ok(block) => block,
                Err(error) => {
                    if written == 0 {
                        return Err(error);
                    }
                    break;
                }
            };
            self.file_blocks[block][block_offset..block_offset + count]
                .copy_from_slice(&bytes[written..written + count]);
            written += count;
        }

        if written != 0 {
            self.files[index].len = core::cmp::max(self.files[index].len, start + written);
            self.files[index].mark_modified(current_vfs_timestamp());
        }
        Ok(written)
    }

    // 处理 truncate file index 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn truncate_file_index(&mut self, index: usize) -> Result<(), VfsError> {
        self.resize_file(index, 0)
    }

    // 处理 resize file 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn resize_file(&mut self, index: usize, byte_len: usize) -> Result<(), VfsError> {
        if byte_len > VFS_OVERLAY_FILE_BYTES {
            return Err(VfsError::FileTooLarge);
        }
        let old_len = self.files[index].len;
        if byte_len < old_len && self.file_seals[index] & VFS_FILE_SEAL_SHRINK != 0 {
            return Err(VfsError::OperationNotPermitted);
        }
        if byte_len > old_len && self.file_seals[index] & VFS_FILE_SEAL_GROW != 0 {
            return Err(VfsError::OperationNotPermitted);
        }
        if byte_len < old_len {
            self.clear_file_tail_after_len(index, byte_len, old_len);
            self.release_file_blocks_after_len(index, byte_len);
        }
        self.files[index].len = byte_len;
        self.files[index].mark_modified(current_vfs_timestamp());
        Ok(())
    }

    // 处理 clear file tail after len 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn clear_file_tail_after_len(&mut self, index: usize, len: usize, old_len: usize) {
        let block_offset = len % VFS_OVERLAY_FILE_BLOCK_BYTES;
        if block_offset == 0 || len >= old_len {
            return;
        }
        let file_block = len / VFS_OVERLAY_FILE_BLOCK_BYTES;
        let block = self.files[index].blocks[file_block];
        if block != VFS_OVERLAY_FILE_BLOCK_NONE {
            let block_start = file_block * VFS_OVERLAY_FILE_BLOCK_BYTES;
            let block_end = block_start + VFS_OVERLAY_FILE_BLOCK_BYTES;
            let clear_end = core::cmp::min(old_len, block_end);
            let clear_end_offset = clear_end - block_start;
            self.file_blocks[block][block_offset..clear_end_offset].fill(0);
        }
    }

    // 处理 zero file range 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn zero_file_range(&mut self, index: usize, start: usize, end: usize) {
        let mut file_block = start / VFS_OVERLAY_FILE_BLOCK_BYTES;
        while file_block * VFS_OVERLAY_FILE_BLOCK_BYTES < end {
            let block_start = file_block * VFS_OVERLAY_FILE_BLOCK_BYTES;
            let block_end = block_start + VFS_OVERLAY_FILE_BLOCK_BYTES;
            let clear_start = core::cmp::max(start, block_start);
            let clear_end = core::cmp::min(end, block_end);
            let block = self.files[index].blocks[file_block];
            if block != VFS_OVERLAY_FILE_BLOCK_NONE {
                if clear_start == block_start && clear_end == block_end {
                    self.release_file_block(block);
                    self.files[index].blocks[file_block] = VFS_OVERLAY_FILE_BLOCK_NONE;
                } else {
                    self.file_blocks[block][clear_start - block_start..clear_end - block_start]
                        .fill(0);
                }
            }
            file_block += 1;
        }
    }

    // 释放 file blocks after len 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
    fn release_file_blocks_after_len(&mut self, index: usize, len: usize) {
        let first_free = if len == 0 {
            0
        } else {
            (len + VFS_OVERLAY_FILE_BLOCK_BYTES - 1) / VFS_OVERLAY_FILE_BLOCK_BYTES
        };
        self.release_file_blocks_from(index, first_free);
    }

    // 释放 file blocks from 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
    fn release_file_blocks_from(&mut self, index: usize, first_block: usize) {
        let mut file_block = first_block;
        while file_block < self.files[index].blocks.len() {
            let block = self.files[index].blocks[file_block];
            if block != VFS_OVERLAY_FILE_BLOCK_NONE {
                self.release_file_block(block);
                self.files[index].blocks[file_block] = VFS_OVERLAY_FILE_BLOCK_NONE;
            }
            file_block += 1;
        }
    }

    // 确认 file block 的前置条件已经满足，失败时保持现有状态不变。
    fn ensure_file_block(&mut self, index: usize, file_block: usize) -> Result<usize, VfsError> {
        if file_block >= self.files[index].blocks.len() {
            return Err(VfsError::NoSpace);
        }
        let block = self.files[index].blocks[file_block];
        if block != VFS_OVERLAY_FILE_BLOCK_NONE {
            return Ok(block);
        }
        let block = self.allocate_file_block().ok_or(VfsError::NoSpace)?;
        self.files[index].blocks[file_block] = block;
        Ok(block)
    }

    // 返回 allocate file block 字段或派生状态，让调用方无需直接访问内部结构。
    fn allocate_file_block(&mut self) -> Option<usize> {
        let len = self.file_block_used.len();
        let mut scanned = 0usize;
        let mut index = self.next_free_file_block;
        while scanned < len {
            if !self.file_block_used[index] {
                self.file_block_used[index] = true;
                self.file_blocks[index].fill(0);
                self.next_free_file_block = next_overlay_file_block_index(index);
                return Some(index);
            }
            index = next_overlay_file_block_index(index);
            scanned += 1;
        }
        None
    }

    // 释放 file block 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
    fn release_file_block(&mut self, block: usize) {
        self.file_block_used[block] = false;
        self.next_free_file_block = block;
    }

    // 处理 create regular file 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn create_regular_file(
        &mut self,
        path: VfsPath<'_>,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Result<usize, VfsError> {
        let whiteout = self.whiteout_index(path.bytes());
        let slot = self.free_file_slot().ok_or(VfsError::NoSpace)?;
        self.files[slot].init_regular(path, mode, uid, gid)?;
        let _ = self.finish_linked_file_slot(slot, path.bytes(), whiteout)?;
        Ok(slot)
    }

    // 处理 finish linked file slot 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn finish_linked_file_slot(
        &mut self,
        slot: usize,
        path: &[u8],
        whiteout: Option<usize>,
    ) -> Result<bool, VfsError> {
        self.file_used[slot] = true;
        self.file_mmap_pins[slot] = 0;
        self.file_sealable[slot] = false;
        self.file_seals[slot] = 0;
        if let Err(error) = self.set_initial_file_link(slot, path) {
            self.clear_file_slot(slot);
            return Err(error);
        }
        if let Some(index) = whiteout {
            self.clear_whiteout_slot(index);
        }
        self.mark_metadata_dirty();
        Ok(whiteout.is_some())
    }

    // directory_stat 是 可写 overlay VFS 的辅助函数，负责 directory stat 相关的状态更新或结果计算。
    fn directory_stat(&self, index: usize) -> VfsStat {
        VfsStat::new(self.directory_identity(index), VFS_OVERLAY_BLOCK_SIZE)
            .with_owner(self.directory_uids[index], self.directory_gids[index])
            .with_times(self.directory_times[index])
    }

    // 处理 file stat 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn file_stat(&self, index: usize) -> VfsStat {
        VfsStat::new(self.file_identity(index), VFS_OVERLAY_BLOCK_SIZE)
            .with_owner(self.files[index].uid, self.files[index].gid)
            .with_times(self.files[index].times)
    }

    // directory_identity 是 可写 overlay VFS 的辅助函数，负责 directory identity 相关的状态更新或结果计算。
    fn directory_identity(&self, index: usize) -> FileIdentity {
        FileIdentity::new(
            VFS_OVERLAY_INODE_BASE + index as u32,
            0,
            false,
            self.modes[index],
            2,
            0,
            VfsNodeKind::Directory,
        )
    }

    // 处理 file identity 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn file_identity(&self, index: usize) -> FileIdentity {
        let kind = self.files[index].kind();
        FileIdentity::new(
            VFS_OVERLAY_FILE_INODE_BASE + index as u32,
            self.files[index].len as u64,
            kind.is_regular() && self.files[index].mode & 0o111 != 0,
            self.files[index].mode,
            self.file_link_counts[index],
            blocks_for_len(self.files[index].len),
            kind,
        )
    }

    // identity_for_inode 是 可写 overlay VFS 的辅助函数，负责 identity for inode 相关的状态更新或结果计算。
    fn identity_for_inode(&self, inode: u32) -> Option<FileIdentity> {
        if inode >= VFS_OVERLAY_INODE_BASE
            && inode < VFS_OVERLAY_INODE_BASE + VFS_OVERLAY_DIR_CAPACITY as u32
        {
            let index = (inode - VFS_OVERLAY_INODE_BASE) as usize;
            if self.used[index] {
                return Some(self.directory_identity(index));
            }
        }
        if inode >= VFS_OVERLAY_FILE_INODE_BASE
            && inode < VFS_OVERLAY_FILE_INODE_BASE + VFS_OVERLAY_FILE_CAPACITY as u32
        {
            let index = (inode - VFS_OVERLAY_FILE_INODE_BASE) as usize;
            if self.file_used[index] {
                return Some(self.file_identity(index));
            }
        }
        None
    }

    // metadata_for_inode 是 可写 overlay VFS 的辅助函数，负责 metadata for inode 相关的状态更新或结果计算。
    fn metadata_for_inode(&self, inode: u32) -> Option<(u32, u32, VfsFileTimes)> {
        if inode >= VFS_OVERLAY_INODE_BASE
            && inode < VFS_OVERLAY_INODE_BASE + VFS_OVERLAY_DIR_CAPACITY as u32
        {
            let index = (inode - VFS_OVERLAY_INODE_BASE) as usize;
            return self.used[index].then_some((
                self.directory_uids[index],
                self.directory_gids[index],
                self.directory_times[index],
            ));
        }
        let index = self.file_index_by_inode(inode).ok()?;
        Some((
            self.files[index].uid,
            self.files[index].gid,
            self.files[index].times,
        ))
    }

    // 处理 chown file index 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn chown_file_index(&mut self, index: usize, uid: Option<u32>, gid: Option<u32>) {
        let changed = uid.is_some_and(|uid| uid != self.files[index].uid)
            || gid.is_some_and(|gid| gid != self.files[index].gid);
        if let Some(uid) = uid {
            self.files[index].uid = uid;
        }
        if let Some(gid) = gid {
            self.files[index].gid = gid;
        }
        if changed {
            self.files[index].mode &= !0o6000;
            self.files[index].mark_changed(current_vfs_timestamp());
        }
    }

    // 处理 set initial file link 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_initial_file_link(&mut self, index: usize, path: &[u8]) -> Result<(), VfsError> {
        self.file_links[index] = [VfsPathBuffer::root(); VFS_OVERLAY_FILE_LINK_CAPACITY];
        self.file_links[index][0] = VfsPathBuffer::from_absolute(path)?;
        self.file_link_counts[index] = 1;
        self.file_linked[index] = true;
        self.files[index].path = self.file_links[index][0];
        self.mark_metadata_dirty();
        Ok(())
    }

    // 把 file link 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn add_file_link(&mut self, index: usize, path: &[u8]) -> Result<(), VfsError> {
        let count = self.file_link_counts[index] as usize;
        if count >= VFS_OVERLAY_FILE_LINK_CAPACITY {
            return Err(VfsError::NoSpace);
        }
        self.file_links[index][count] = VfsPathBuffer::from_absolute(path)?;
        self.file_link_counts[index] += 1;
        self.file_linked[index] = true;
        self.refresh_canonical_file_path(index);
        self.mark_metadata_dirty();
        self.files[index].mark_changed(current_vfs_timestamp());
        Ok(())
    }

    // 从当前状态中取出 file link，并恢复缓冲区或队列的不变量。
    fn remove_file_link(
        &mut self,
        index: usize,
        path: &[u8],
        keep_inode: bool,
    ) -> Result<(), VfsError> {
        let link = self
            .file_link_index(index, path)
            .ok_or(VfsError::PathNotFound)?;
        let count = self.file_link_counts[index] as usize;
        let mut cursor = link;
        while cursor + 1 < count {
            self.file_links[index][cursor] = self.file_links[index][cursor + 1];
            cursor += 1;
        }
        self.file_links[index][count - 1] = VfsPathBuffer::root();
        self.file_link_counts[index] -= 1;
        self.files[index].mark_changed(current_vfs_timestamp());
        if self.file_link_counts[index] == 0 {
            self.file_linked[index] = false;
            self.files[index].path = VfsPathBuffer::root();
            if !keep_inode && self.file_mmap_pins[index] == 0 {
                self.clear_file_slot(index);
            }
        } else {
            self.file_linked[index] = true;
            self.refresh_canonical_file_path(index);
        }
        self.mark_metadata_dirty();
        Ok(())
    }

    // 处理 rename file link 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn rename_file_link(&mut self, index: usize, old: &[u8], new: &[u8]) -> Result<(), VfsError> {
        let link = self
            .file_link_index(index, old)
            .ok_or(VfsError::PathNotFound)?;
        self.file_links[index][link] = VfsPathBuffer::from_absolute(new)?;
        self.refresh_canonical_file_path(index);
        self.mark_metadata_dirty();
        self.files[index].mark_changed(current_vfs_timestamp());
        Ok(())
    }

    // mark_metadata_dirty 是 可写 overlay VFS 的辅助函数，负责 mark metadata dirty 相关的状态更新或结果计算。
    pub(super) fn mark_metadata_dirty(&mut self) {
        self.metadata_dirty = true;
    }

    // mark_inode_metadata_dirty 是 可写 overlay VFS 的辅助函数，负责 mark inode metadata dirty 相关的状态更新或结果计算。
    pub(super) fn mark_inode_metadata_dirty(&mut self, inode: u32) {
        if inode >= VFS_OVERLAY_FILE_INODE_BASE
            && inode < VFS_OVERLAY_FILE_INODE_BASE + VFS_OVERLAY_FILE_CAPACITY as u32
        {
            let index = (inode - VFS_OVERLAY_FILE_INODE_BASE) as usize;
            if self.file_used[index] {
                self.files[index].mark_changed(current_vfs_timestamp());
                return;
            }
        }
        self.mark_metadata_dirty();
    }

    // 处理 file link index 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn file_link_index(&self, index: usize, path: &[u8]) -> Option<usize> {
        let count = self.file_link_counts[index] as usize;
        if count != 0 && self.files[index].path.bytes() == path {
            return Some(0);
        }
        let mut link = 1usize;
        while link < count {
            if self.file_links[index][link].bytes() == path {
                return Some(link);
            }
            link += 1;
        }
        None
    }

    // 处理 refresh canonical file path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn refresh_canonical_file_path(&mut self, index: usize) {
        if self.file_link_counts[index] == 0 {
            self.files[index].path = VfsPathBuffer::root();
        } else {
            self.files[index].path = self.file_links[index][0];
        }
    }

    // 处理 clear file slot 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn clear_file_slot(&mut self, index: usize) {
        self.clear_xattrs_for_inode(VFS_OVERLAY_FILE_INODE_BASE + index as u32);
        self.release_file_blocks_from(index, 0);
        self.files[index].clear_metadata();
        self.file_used[index] = false;
        self.file_linked[index] = false;
        self.file_links[index] = [VfsPathBuffer::root(); VFS_OVERLAY_FILE_LINK_CAPACITY];
        self.file_link_counts[index] = 0;
        self.file_mmap_pins[index] = 0;
        self.file_sealable[index] = false;
        self.file_seals[index] = 0;
    }
}

// 处理 path is child 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn path_is_child(parent: &[u8], child: &[u8]) -> bool {
    if parent == b"/" {
        return child != b"/";
    }
    child.len() > parent.len()
        && child.starts_with(parent)
        && child.get(parent.len()) == Some(&b'/')
}

// 处理 path has prefix 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn path_has_prefix(prefix: &[u8], path: &[u8]) -> bool {
    path == prefix || path_is_child(prefix, path)
}

// 处理 rewrite path prefix 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn rewrite_path_prefix(path: &[u8], old: &[u8], new: &[u8]) -> Result<VfsPathBuffer, VfsError> {
    if path == old {
        return VfsPathBuffer::from_absolute(new);
    }
    if !path_is_child(old, path) {
        return VfsPathBuffer::from_absolute(path);
    }
    let suffix = &path[old.len()..];
    let mut bytes = [0u8; VFS_PATH_MAX];
    let len = if new == b"/" {
        let tail = &suffix[1..];
        let len = 1usize
            .checked_add(tail.len())
            .ok_or(VfsError::InvalidPath)?;
        if len > VFS_PATH_MAX {
            return Err(VfsError::InvalidPath);
        }
        bytes[0] = b'/';
        bytes[1..len].copy_from_slice(tail);
        len
    } else {
        let len = new
            .len()
            .checked_add(suffix.len())
            .ok_or(VfsError::InvalidPath)?;
        if len > VFS_PATH_MAX {
            return Err(VfsError::InvalidPath);
        }
        bytes[..new.len()].copy_from_slice(new);
        bytes[new.len()..len].copy_from_slice(suffix);
        len
    };
    validate_path(&bytes[..len])?;
    Ok(VfsPathBuffer { bytes, len })
}

// direct_child_name 是 可写 overlay VFS 的辅助函数，负责 direct child name 相关的状态更新或结果计算。
fn direct_child_name<'a>(parent: &[u8], child: &'a [u8]) -> Option<&'a [u8]> {
    let rest = if parent == b"/" {
        child.strip_prefix(b"/")?
    } else {
        child.strip_prefix(parent)?.strip_prefix(b"/")?
    };
    if rest.is_empty() {
        return None;
    }
    let mut index = 0usize;
    while index < rest.len() {
        if rest[index] == b'/' {
            return None;
        }
        index += 1;
    }
    Some(rest)
}

// blocks_for_len 是 可写 overlay VFS 的辅助函数，负责 blocks for len 相关的状态更新或结果计算。
pub(super) const fn blocks_for_len(len: usize) -> u64 {
    if len == 0 {
        0
    } else {
        ((len + VFS_OVERLAY_BLOCK_SIZE as usize - 1) / VFS_OVERLAY_BLOCK_SIZE as usize) as u64
    }
}

// 处理 next overlay file block index 的文件资源，统一 fd 所有权、权限检查和错误返回。
const fn next_overlay_file_block_index(index: usize) -> usize {
    if index + 1 == VFS_OVERLAY_FILE_BLOCK_CAPACITY {
        0
    } else {
        index + 1
    }
}

// 引入 tests 子模块，将tests 相关逻辑从当前入口拆开。
#[cfg(test)]
mod tests {
    use super::*;

    // 处理 unlinked open file survives until release 的文件资源，统一 fd 所有权、权限检查和错误返回。
    #[test]
    fn unlinked_open_file_survives_until_release() {
        let mut overlay = WritableOverlay::new();
        let path = VfsPath::new(b"/file").unwrap();
        let options = OpenOptions::from_linux_flags(0x42).unwrap();
        let description = overlay.open(path, options, 0o600, 0, 0).unwrap().unwrap();
        overlay.write_at(description, 0, b"a").unwrap();

        overlay.unlink(path, true).unwrap();
        assert_eq!(overlay.stat(path), Ok(None));
        assert_eq!(overlay.write_at(description, 1, b"b"), Ok(1));
        assert_eq!(overlay.file_len(description), Ok(2));

        overlay.release_unlinked(description);
        assert_eq!(
            overlay.write_at(description, 0, b"x"),
            Err(VfsError::PathNotFound)
        );
    }

    // 处理 unlinked mapped file survives until unpin 的文件资源，统一 fd 所有权、权限检查和错误返回。
    #[test]
    fn unlinked_mapped_file_survives_until_unpin() {
        let mut overlay = WritableOverlay::new();
        let path = VfsPath::new(b"/file").unwrap();
        let options = OpenOptions::from_linux_flags(0x42).unwrap();
        let description = overlay.open(path, options, 0o600, 0, 0).unwrap().unwrap();
        overlay.write_at(description, 0, b"abc").unwrap();
        let inode = description.identity().inode();

        overlay.pin_mapped_inode(inode).unwrap();
        overlay.unlink(path, false).unwrap();
        assert_eq!(overlay.stat(path), Ok(None));
        let mapped = overlay
            .open_inode(
                inode,
                VfsNodeKind::RegularFile,
                OpenOptions::from_linux_flags(0).unwrap(),
            )
            .unwrap();
        let mut bytes = [0u8; 3];
        assert_eq!(overlay.read_at(mapped, 0, &mut bytes), Ok(3));
        assert_eq!(&bytes, b"abc");

        overlay.unpin_mapped_inode(inode);
        assert_eq!(
            overlay.read_at(description, 0, &mut [0u8; 1]),
            Err(VfsError::PathNotFound)
        );
    }

    // 处理 closed unlinked file slot is reused 的文件资源，统一 fd 所有权、权限检查和错误返回。
    #[test]
    fn closed_unlinked_file_slot_is_reused() {
        let mut overlay = WritableOverlay::new();
        let options = OpenOptions::from_linux_flags(0x42).unwrap();
        let mut index = 0usize;
        while index < VFS_OVERLAY_FILE_CAPACITY + 4 {
            let path = if index % 2 == 0 {
                VfsPath::new(b"/tmp-a").unwrap()
            } else {
                VfsPath::new(b"/tmp-b").unwrap()
            };
            let description = overlay.open(path, options, 0o600, 0, 0).unwrap().unwrap();
            overlay.write_at(description, 0, b"x").unwrap();
            overlay.unlink(path, false).unwrap();
            assert_eq!(overlay.stat(path), Ok(None));
            assert_eq!(
                overlay.read_at(description, 0, &mut [0u8; 1]),
                Err(VfsError::PathNotFound)
            );
            index += 1;
        }

        let final_path = VfsPath::new(b"/final").unwrap();
        assert!(overlay
            .open(final_path, options, 0o600, 0, 0)
            .unwrap()
            .is_some());
    }

    // sparse_write_reads_holes_as_zero 是 可写 overlay VFS 的辅助函数，负责 sparse write reads holes as zero 相关的状态更新或结果计算。
    #[test]
    fn sparse_write_reads_holes_as_zero() {
        let mut overlay = WritableOverlay::new();
        let path = VfsPath::new(b"/sparse").unwrap();
        let options = OpenOptions::from_linux_flags(0x42).unwrap();
        let description = overlay.open(path, options, 0o600, 0, 0).unwrap().unwrap();

        assert_eq!(overlay.write_at(description, 8192, b"x"), Ok(1));
        assert_eq!(overlay.file_len(description), Ok(8193));

        let mut prefix = [0xffu8; 3];
        assert_eq!(overlay.read_at(description, 0, &mut prefix), Ok(3));
        assert_eq!(prefix, [0, 0, 0]);

        let mut edge = [0xffu8; 2];
        assert_eq!(overlay.read_at(description, 8191, &mut edge), Ok(2));
        assert_eq!(edge, [0, b'x']);

        let mut used_blocks = 0usize;
        let mut block = 0usize;
        while block < overlay.file_block_used.len() {
            if overlay.file_block_used[block] {
                used_blocks += 1;
            }
            block += 1;
        }
        assert_eq!(used_blocks, 1);
    }

    // 处理 many small files share payload pool 的文件资源，统一 fd 所有权、权限检查和错误返回。
    #[test]
    fn many_small_files_share_payload_pool() {
        let mut overlay = WritableOverlay::new();
        let options = OpenOptions::from_linux_flags(0x42).unwrap();
        let mut index = 0usize;
        while index < 40 {
            let mut bytes = [0u8; 8];
            bytes[0] = b'/';
            bytes[1] = b'f';
            bytes[2] = b'0' + (index / 10) as u8;
            bytes[3] = b'0' + (index % 10) as u8;
            let path = VfsPath::new(&bytes[..4]).unwrap();
            let description = overlay.open(path, options, 0o600, 0, 0).unwrap().unwrap();
            assert_eq!(overlay.write_at(description, 0, &[index as u8]), Ok(1));
            index += 1;
        }

        let mut used_files = 0usize;
        let mut file = 0usize;
        while file < overlay.file_used.len() {
            if overlay.file_used[file] {
                used_files += 1;
            }
            file += 1;
        }
        assert_eq!(used_files, 40);
    }

    // 在用户空间和内核缓冲之间复制 up create does not require create flag，所有访问都经过地址边界校验。
    #[test]
    fn copy_up_create_does_not_require_create_flag() {
        let mut overlay = WritableOverlay::new();
        let path = VfsPath::new(b"/lower").unwrap();
        let options = OpenOptions::from_linux_flags(0x2).unwrap();
        let description = overlay
            .create_regular_copy_up(path, options, 0o100644, 7, 9)
            .unwrap();

        assert!(description.writable());
        assert_eq!(overlay.write_at(description, 0, b"abc"), Ok(3));
        let stat = overlay.stat(path).unwrap().unwrap();
        assert_eq!(stat.uid(), 7);
        assert_eq!(stat.gid(), 9);
        assert_eq!(stat.mode() & 0o777, 0o644);

        let reopened = overlay
            .open(path, OpenOptions::from_linux_flags(0).unwrap(), 0, 0, 0)
            .unwrap()
            .unwrap();
        let mut bytes = [0u8; 3];
        assert_eq!(overlay.read_at(reopened, 0, &mut bytes), Ok(3));
        assert_eq!(&bytes, b"abc");
    }

    // 处理 replaced open file survives rename until release 的文件资源，统一 fd 所有权、权限检查和错误返回。
    #[test]
    fn replaced_open_file_survives_rename_until_release() {
        let mut overlay = WritableOverlay::new();
        let source_path = VfsPath::new(b"/source").unwrap();
        let target_path = VfsPath::new(b"/target").unwrap();
        let options = OpenOptions::from_linux_flags(0x42).unwrap();
        let source = overlay
            .open(source_path, options, 0o600, 0, 0)
            .unwrap()
            .unwrap();
        let target = overlay
            .open(target_path, options, 0o600, 0, 0)
            .unwrap()
            .unwrap();
        overlay.write_at(source, 0, b"new").unwrap();
        overlay.write_at(target, 0, b"old").unwrap();

        overlay.rename(source_path, target_path, true).unwrap();
        let renamed = overlay
            .open(
                target_path,
                OpenOptions::from_linux_flags(0).unwrap(),
                0,
                0,
                0,
            )
            .unwrap()
            .unwrap();
        let mut bytes = [0u8; 3];
        assert_eq!(overlay.read_at(renamed, 0, &mut bytes), Ok(3));
        assert_eq!(&bytes, b"new");
        assert_eq!(overlay.read_at(target, 0, &mut bytes), Ok(3));
        assert_eq!(&bytes, b"old");

        overlay.release_unlinked(target);
        assert_eq!(
            overlay.read_at(target, 0, &mut bytes),
            Err(VfsError::PathNotFound)
        );
    }

    // hard_link_shares_inode_data_and_link_count 是 可写 overlay VFS 的辅助函数，负责 hard link shares inode data and link count 相关的状态更新或结果计算。
    #[test]
    fn hard_link_shares_inode_data_and_link_count() {
        let mut overlay = WritableOverlay::new();
        let path = VfsPath::new(b"/file").unwrap();
        let alias = VfsPath::new(b"/alias").unwrap();
        let options = OpenOptions::from_linux_flags(0x42).unwrap();
        let description = overlay.open(path, options, 0o600, 0, 0).unwrap().unwrap();
        overlay.write_at(description, 0, b"abc").unwrap();

        overlay.link(path, alias).unwrap();
        let original = overlay.stat(path).unwrap().unwrap();
        let linked = overlay.stat(alias).unwrap().unwrap();
        assert_eq!(original.inode(), linked.inode());
        assert_eq!(original.links(), 2);
        assert_eq!(linked.links(), 2);

        let linked_file = overlay
            .open(alias, OpenOptions::from_linux_flags(0).unwrap(), 0, 0, 0)
            .unwrap()
            .unwrap();
        let mut bytes = [0u8; 3];
        assert_eq!(overlay.read_at(linked_file, 0, &mut bytes), Ok(3));
        assert_eq!(&bytes, b"abc");

        overlay.unlink(path, false).unwrap();
        assert_eq!(overlay.stat(path), Ok(None));
        assert_eq!(overlay.stat(alias).unwrap().unwrap().links(), 1);
        assert_eq!(overlay.read_at(linked_file, 0, &mut bytes), Ok(3));
        assert_eq!(&bytes, b"abc");
    }

    // 处理 rename with source whiteout hides old path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    #[test]
    fn rename_with_source_whiteout_hides_old_path() {
        let mut overlay = WritableOverlay::new();
        let path = VfsPath::new(b"/file").unwrap();
        let moved = VfsPath::new(b"/moved").unwrap();
        let options = OpenOptions::from_linux_flags(0x42).unwrap();
        let description = overlay.open(path, options, 0o600, 0, 0).unwrap().unwrap();
        overlay.write_at(description, 0, b"abc").unwrap();

        overlay
            .rename_with_source_whiteout(path, moved, false)
            .unwrap();

        assert_eq!(overlay.stat(path), Err(VfsError::PathNotFound));
        assert_eq!(overlay.stat(moved).unwrap().unwrap().byte_len(), 3);
    }

    // 处理 open inode reopens linked overlay file 的文件资源，统一 fd 所有权、权限检查和错误返回。
    #[test]
    fn open_inode_reopens_linked_overlay_file() {
        let mut overlay = WritableOverlay::new();
        let path = VfsPath::new(b"/file").unwrap();
        let options = OpenOptions::from_linux_flags(0x42).unwrap();
        let description = overlay.open(path, options, 0o600, 0, 0).unwrap().unwrap();
        overlay.write_at(description, 0, b"handle").unwrap();

        let stat = overlay.stat(path).unwrap().unwrap();
        let reopened = overlay
            .open_inode(
                stat.inode(),
                stat.kind(),
                OpenOptions::from_linux_flags(0).unwrap(),
            )
            .unwrap();
        let mut bytes = [0u8; 6];
        assert_eq!(overlay.read_at(reopened, 0, &mut bytes), Ok(6));
        assert_eq!(&bytes, b"handle");
    }

    // 处理 whiteout hides underlay path until recreated 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    #[test]
    fn whiteout_hides_underlay_path_until_recreated() {
        let mut overlay = WritableOverlay::new();
        let path = VfsPath::new(b"/lower-file").unwrap();

        overlay.whiteout(path).unwrap();
        assert_eq!(overlay.stat(path), Err(VfsError::PathNotFound));
        assert_eq!(
            overlay.open(path, OpenOptions::from_linux_flags(0).unwrap(), 0, 0, 0),
            Err(VfsError::PathNotFound)
        );

        let created = overlay
            .open(
                path,
                OpenOptions::from_linux_flags(0x42).unwrap(),
                0o600,
                0,
                0,
            )
            .unwrap()
            .unwrap();
        overlay.write_at(created, 0, b"new").unwrap();
        let reopened = overlay
            .open(path, OpenOptions::from_linux_flags(0).unwrap(), 0, 0, 0)
            .unwrap()
            .unwrap();
        let mut bytes = [0u8; 3];
        assert_eq!(overlay.read_at(reopened, 0, &mut bytes), Ok(3));
        assert_eq!(&bytes, b"new");
    }

    // xattrs_follow_inode_links_and_lifetime 是 可写 overlay VFS 的辅助函数，负责 xattrs follow inode links and lifetime 相关的状态更新或结果计算。
    #[test]
    fn xattrs_follow_inode_links_and_lifetime() {
        let mut overlay = WritableOverlay::new();
        let path = VfsPath::new(b"/file").unwrap();
        let alias = VfsPath::new(b"/alias").unwrap();
        let options = OpenOptions::from_linux_flags(0x42).unwrap();
        let description = overlay.open(path, options, 0o600, 0, 0).unwrap().unwrap();
        let identity = description.identity();

        assert_eq!(
            overlay.set_xattr(identity, b"user.test", b"value", VfsXattrSetMode::Create),
            Ok(())
        );
        assert_eq!(
            overlay.set_xattr(identity, b"user.test", b"again", VfsXattrSetMode::Create),
            Err(VfsError::AlreadyExists)
        );
        overlay.link(path, alias).unwrap();
        let alias_identity = overlay.stat(alias).unwrap().unwrap().identity();
        let mut value = [0u8; 8];
        assert_eq!(
            overlay.get_xattr(alias_identity, b"user.test", &mut value),
            Ok(5)
        );
        assert_eq!(&value[..5], b"value");

        let mut names = [0u8; 16];
        assert_eq!(overlay.list_xattrs(identity, &mut names), Ok(10));
        assert_eq!(&names[..10], b"user.test\0");

        overlay.unlink(path, false).unwrap();
        assert_eq!(
            overlay.get_xattr(alias_identity, b"user.test", &mut value),
            Ok(5)
        );
        overlay.unlink(alias, false).unwrap();
        assert_eq!(
            overlay.get_xattr(alias_identity, b"user.test", &mut value),
            Err(VfsError::UnsupportedPath)
        );
    }
}
