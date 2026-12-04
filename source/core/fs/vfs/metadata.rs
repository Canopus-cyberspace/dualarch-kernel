use super::*;

// FileIdentity 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileIdentity {
    inode: u32,
    byte_len: u64,
    executable: bool,
    mode: u16,
    links: u16,
    blocks: u64,
    kind: VfsNodeKind,
}

// 集中实现 FileIdentity 的方法，确保字段不变量只在类型内部被维护。
impl FileIdentity {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        inode: u32,
        byte_len: u64,
        executable: bool,
        mode: u16,
        links: u16,
        blocks: u64,
        kind: VfsNodeKind,
    ) -> Self {
        Self {
            inode,
            byte_len,
            executable,
            mode,
            links,
            blocks,
            kind,
        }
    }

    // 返回 inode 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn inode(self) -> u32 {
        self.inode
    }

    // 返回 byte len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn byte_len(self) -> u64 {
        self.byte_len
    }

    // 返回 executable 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn executable(self) -> bool {
        self.executable
    }

    // 返回 mode 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn mode(self) -> u16 {
        self.mode
    }

    // 返回 links 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn links(self) -> u16 {
        self.links
    }

    // 返回 blocks 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn blocks(self) -> u64 {
        self.blocks
    }

    // 返回 kind 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn kind(self) -> VfsNodeKind {
        self.kind
    }

    // 返回 is directory 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_directory(self) -> bool {
        matches!(self.kind, VfsNodeKind::Directory)
    }

    // 返回 is regular 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_regular(self) -> bool {
        matches!(self.kind, VfsNodeKind::RegularFile)
    }
}

// VfsNodeKind 列出VFS的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsNodeKind {
    CharacterDevice,
    Directory,
    Fifo,
    RegularFile,
    Socket,
    Symlink,
}

// 集中实现 VfsNodeKind 的方法，确保字段不变量只在类型内部被维护。
impl VfsNodeKind {
    // 返回 is directory 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_directory(self) -> bool {
        matches!(self, Self::Directory)
    }

    // 返回 is regular 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_regular(self) -> bool {
        matches!(self, Self::RegularFile)
    }

    // 返回 is socket 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_socket(self) -> bool {
        matches!(self, Self::Socket)
    }

    // 返回 is symlink 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_symlink(self) -> bool {
        matches!(self, Self::Symlink)
    }
}

// VfsDirEntryKind 列出VFS的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsDirEntryKind {
    Unknown,
    RegularFile,
    Directory,
    CharacterDevice,
    BlockDevice,
    Fifo,
    Socket,
    Symlink,
}

// VfsDirEntry 是 VFS 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VfsDirEntry {
    inode: u32,
    next_offset: u64,
    name: [u8; VFS_NAME_MAX],
    name_len: usize,
    kind: VfsDirEntryKind,
}

// 集中实现 VfsDirEntry 的方法，确保字段不变量只在类型内部被维护。
impl VfsDirEntry {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub fn new(
        inode: u32,
        next_offset: u64,
        name: &[u8],
        kind: VfsDirEntryKind,
    ) -> Result<Self, VfsError> {
        if name.is_empty() || name.len() > VFS_NAME_MAX {
            return Err(VfsError::MetadataCorrupt);
        }
        let mut stored = [0u8; VFS_NAME_MAX];
        stored[..name.len()].copy_from_slice(name);
        Ok(Self {
            inode,
            next_offset,
            name: stored,
            name_len: name.len(),
            kind,
        })
    }

    // 返回 inode 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn inode(self) -> u32 {
        self.inode
    }

    // 返回 next offset 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn next_offset(self) -> u64 {
        self.next_offset
    }

    // 返回 name 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len]
    }

    // 返回 kind 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn kind(self) -> VfsDirEntryKind {
        self.kind
    }
}

// VfsStat 是 VFS 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VfsStat {
    inode: u32,
    byte_len: u64,
    mode: u16,
    links: u16,
    block_size: u32,
    blocks: u64,
    kind: VfsNodeKind,
    uid: u32,
    gid: u32,
    times: VfsFileTimes,
}

// 集中实现 VfsStat 的方法，确保字段不变量只在类型内部被维护。
impl VfsStat {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(identity: FileIdentity, block_size: u32) -> Self {
        Self {
            inode: identity.inode(),
            byte_len: identity.byte_len(),
            mode: identity.mode(),
            links: identity.links(),
            block_size,
            blocks: identity.blocks(),
            kind: identity.kind(),
            uid: 0,
            gid: 0,
            times: VfsFileTimes::zero(),
        }
    }

    // 构造 with owner 对应值，并在入口处建立字段之间的不变量。
    pub const fn with_owner(mut self, uid: u32, gid: u32) -> Self {
        self.uid = uid;
        self.gid = gid;
        self
    }

    // 构造 with times 对应值，并在入口处建立字段之间的不变量。
    pub const fn with_times(mut self, times: VfsFileTimes) -> Self {
        self.times = times;
        self
    }

    // 返回 inode 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn inode(self) -> u32 {
        self.inode
    }

    // 返回 byte len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn byte_len(self) -> u64 {
        self.byte_len
    }

    // 返回 mode 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn mode(self) -> u16 {
        self.mode
    }

    // 返回 links 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn links(self) -> u16 {
        self.links
    }

    // 返回 block size 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn block_size(self) -> u32 {
        self.block_size
    }

    // 返回 blocks 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn blocks(self) -> u64 {
        self.blocks
    }

    // 返回 kind 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn kind(self) -> VfsNodeKind {
        self.kind
    }

    // 返回 identity 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn identity(self) -> FileIdentity {
        FileIdentity::new(
            self.inode,
            self.byte_len,
            self.mode & 0o111 != 0,
            self.mode,
            self.links,
            self.blocks,
            self.kind,
        )
    }

    // 返回 uid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn uid(self) -> u32 {
        self.uid
    }

    // 返回 gid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn gid(self) -> u32 {
        self.gid
    }

    // 返回 access time 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn access_time(self) -> VfsTimestamp {
        self.times.access()
    }

    // 返回 modification time 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn modification_time(self) -> VfsTimestamp {
        self.times.modification()
    }

    // 返回 change time 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn change_time(self) -> VfsTimestamp {
        self.times.change()
    }

    // 判断 allows access for 是否成立，让调用方在产生副作用前先做条件分支。
    pub const fn allows_access_for(self, access: u8, uid: u32, group_member: bool) -> bool {
        if access == 0 {
            return true;
        }
        if uid == 0 {
            return access & VFS_ACCESS_X_OK == 0
                || !self.kind.is_regular()
                || self.mode & 0o111 != 0;
        }

        let allowed = if uid == self.uid {
            (self.mode >> 6) & 0o7
        } else if group_member {
            (self.mode >> 3) & 0o7
        } else {
            self.mode & 0o7
        };
        allowed & access as u16 == access as u16
    }
}

// VfsTimestamp 是 VFS 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VfsTimestamp {
    seconds: i64,
    nanos: u32,
}

// 集中实现 VfsTimestamp 的方法，确保字段不变量只在类型内部被维护。
impl VfsTimestamp {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(seconds: i64, nanos: u32) -> Self {
        Self { seconds, nanos }
    }

    // zero 是 VFS 的辅助函数，负责 zero 相关的状态更新或结果计算。
    pub const fn zero() -> Self {
        Self::new(0, 0)
    }

    // 返回 seconds 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn seconds(self) -> i64 {
        self.seconds
    }

    // 返回 nanos 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn nanos(self) -> u32 {
        self.nanos
    }
}

// VfsFileTimes 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VfsFileTimes {
    access: VfsTimestamp,
    modification: VfsTimestamp,
    change: VfsTimestamp,
}

// 集中实现 VfsFileTimes 的方法，确保字段不变量只在类型内部被维护。
impl VfsFileTimes {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        access: VfsTimestamp,
        modification: VfsTimestamp,
        change: VfsTimestamp,
    ) -> Self {
        Self {
            access,
            modification,
            change,
        }
    }

    // all 是 VFS 的辅助函数，负责 all 相关的状态更新或结果计算。
    pub const fn all(time: VfsTimestamp) -> Self {
        Self::new(time, time, time)
    }

    // zero 是 VFS 的辅助函数，负责 zero 相关的状态更新或结果计算。
    pub const fn zero() -> Self {
        Self::all(VfsTimestamp::zero())
    }

    // 返回 access 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn access(self) -> VfsTimestamp {
        self.access
    }

    // 返回 modification 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn modification(self) -> VfsTimestamp {
        self.modification
    }

    // 返回 change 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn change(self) -> VfsTimestamp {
        self.change
    }

    // set_access 是 VFS 的辅助函数，负责 set access 相关的状态更新或结果计算。
    pub fn set_access(&mut self, time: VfsTimestamp) {
        self.access = time;
    }

    // set_modification 是 VFS 的辅助函数，负责 set modification 相关的状态更新或结果计算。
    pub fn set_modification(&mut self, time: VfsTimestamp) {
        self.modification = time;
    }

    // set_change 是 VFS 的辅助函数，负责 set change 相关的状态更新或结果计算。
    pub fn set_change(&mut self, time: VfsTimestamp) {
        self.change = time;
    }
}

// VfsIoctl 列出VFS的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsIoctl {
    RtcReadTime,
    SocketBytesAvailable(usize),
    SocketBytesPending(usize),
    SocketLoopbackInterfaceAddress,
    SocketLoopbackInterfaceBroadcast,
    SocketLoopbackInterfaceConfig,
    SocketLoopbackInterfaceDestination,
    SocketLoopbackInterfaceFlags,
    SocketLoopbackInterfaceHardwareAddress,
    SocketLoopbackInterfaceIndex,
    SocketLoopbackInterfaceMap,
    SocketLoopbackInterfaceMtu,
    SocketLoopbackInterfaceName,
    SocketLoopbackInterfaceNetmask,
    SocketLoopbackInterfacePrivateFlags,
    SocketLoopbackInterfaceTransmitQueueLength,
    TerminalWindowSize,
}
