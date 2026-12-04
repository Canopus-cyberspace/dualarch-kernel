//! Minimal read-only ext4 reader for file-backed exec.

use crate::core::block::{BlockCache, BlockIoError, BlockProvider};

use super::vfs::{resolve_path, FileIdentity, VfsDirEntry, VfsDirEntryKind, VfsPathBuffer};

// 引入 extents 子模块，将extents 相关逻辑从当前入口拆开。
mod extents;
// 引入 inode 子模块，将inode 相关逻辑从当前入口拆开。
mod inode;

use self::extents::{extent_depth, extent_index_lookup, extent_leaf_lookup};
pub use self::inode::Ext4File;
use self::inode::{Ext4Inode, GroupDescriptor};

// EXT4_SUPER_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const EXT4_SUPER_OFFSET: u64 = 1024;
// EXT4_SUPER_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const EXT4_SUPER_SIZE: usize = 1024;
// EXT4_SUPER_MAGIC 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_SUPER_MAGIC: u16 = 0xef53;
// EXT4_ROOT_INODE 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_ROOT_INODE: u32 = 2;
// EXT4_MIN_BLOCK_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const EXT4_MIN_BLOCK_SIZE: usize = 1024;
// EXT4_MAX_BLOCK_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const EXT4_MAX_BLOCK_SIZE: usize = 4096;
// EXT4_MAX_INODE_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const EXT4_MAX_INODE_SIZE: usize = 512;
// EXT4_NAME_MAX 固定长度或数量边界，相关检查统一引用这个约束。
const EXT4_NAME_MAX: usize = 255;
// EXT4_EXTENTS_FL 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
// EXT4_INDEX_FL 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_INDEX_FL: u32 = 0x0000_1000;
// EXT4_EXTENT_MAGIC 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_EXTENT_MAGIC: u16 = 0xf30a;
// EXT4_EXTENT_HEADER_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const EXT4_EXTENT_HEADER_SIZE: usize = 12;
// EXT4_EXTENT_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const EXT4_EXTENT_SIZE: usize = 12;
// EXT4_EXTENT_INDEX_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const EXT4_EXTENT_INDEX_SIZE: usize = 12;
// EXT4_INCOMPAT_FILETYPE 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_INCOMPAT_FILETYPE: u32 = 0x0002;
// EXT4_INCOMPAT_EXTENTS 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_INCOMPAT_EXTENTS: u32 = 0x0040;
// EXT4_INCOMPAT_64BIT 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_INCOMPAT_64BIT: u32 = 0x0080;
// EXT4_INCOMPAT_FLEX_BG 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_INCOMPAT_FLEX_BG: u32 = 0x0200;
// EXT4_ALLOWED_INCOMPAT 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_ALLOWED_INCOMPAT: u32 =
    EXT4_INCOMPAT_FILETYPE | EXT4_INCOMPAT_EXTENTS | EXT4_INCOMPAT_64BIT | EXT4_INCOMPAT_FLEX_BG;
// EXT4_S_IFMT 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_S_IFMT: u16 = 0xf000;
// EXT4_S_IFDIR 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_S_IFDIR: u16 = 0x4000;
// EXT4_S_IFREG 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_S_IFREG: u16 = 0x8000;
// EXT4_S_IFLNK 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_S_IFLNK: u16 = 0xa000;
// EXT4_EXEC_BITS 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_EXEC_BITS: u16 = 0o111;
// EXT4_FAST_SYMLINK_MAX 固定长度或数量边界，相关检查统一引用这个约束。
const EXT4_FAST_SYMLINK_MAX: usize = 60;
// EXT4_SYMLINK_MAX_DEPTH 固定长度或数量边界，相关检查统一引用这个约束。
const EXT4_SYMLINK_MAX_DEPTH: usize = 16;
// EXT4_FT_REG_FILE 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_FT_REG_FILE: u8 = 1;
// EXT4_FT_DIR 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_FT_DIR: u8 = 2;
// EXT4_FT_CHRDEV 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_FT_CHRDEV: u8 = 3;
// EXT4_FT_BLKDEV 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_FT_BLKDEV: u8 = 4;
// EXT4_FT_FIFO 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_FT_FIFO: u8 = 5;
// EXT4_FT_SOCK 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_FT_SOCK: u8 = 6;
// EXT4_FT_SYMLINK 是EXT4 解析器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EXT4_FT_SYMLINK: u8 = 7;

// Ext4Error 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ext4Error {
    Block(BlockIoError),
    DirectoryExpected,
    FileTooLarge,
    MetadataCorrupt,
    NotRegularFile,
    PathNotFound,
    TooManySymlinks,
    UnsupportedPath,
    UnsupportedRootfs,
}

// Ext4Volume 是 EXT4 解析器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ext4Volume {
    block_size: usize,
    block_count: u64,
    blocks_per_group: u32,
    inodes_per_group: u32,
    inode_size: usize,
    descriptor_size: usize,
    descriptor_table_block: u64,
    first_data_block: u32,
}

// Ext4Scratch 是 EXT4 解析器 的状态载体，字段组合表达需要一起维护的不变量。
pub struct Ext4Scratch {
    data_block: [u8; EXT4_MAX_BLOCK_SIZE],
    extent_node: [u8; EXT4_MAX_BLOCK_SIZE],
}

// 集中实现 Ext4Scratch 的方法，确保字段不变量只在类型内部被维护。
impl Ext4Scratch {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            data_block: [0; EXT4_MAX_BLOCK_SIZE],
            extent_node: [0; EXT4_MAX_BLOCK_SIZE],
        }
    }
}

// 集中实现 Ext4Volume 的方法，确保字段不变量只在类型内部被维护。
impl Ext4Volume {
    // 处理 mount 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    pub fn mount(cache: &mut BlockCache, provider: BlockProvider) -> Result<Self, Ext4Error> {
        let mut superblock = [0u8; EXT4_SUPER_SIZE];
        read_bytes(cache, provider, EXT4_SUPER_OFFSET, &mut superblock)?;
        Self::from_superblock(&superblock)
    }

    // 把 path 中的外部标识解析成 EXT4 解析器 可以操作的内部对象。
    pub fn lookup_path(
        self,
        cache: &mut BlockCache,
        provider: BlockProvider,
        path: &[u8],
        scratch: &mut Ext4Scratch,
    ) -> Result<Ext4File, Ext4Error> {
        self.lookup_path_followed(cache, provider, path, true, scratch)
    }

    // 把 path no follow 中的外部标识解析成 EXT4 解析器 可以操作的内部对象。
    pub fn lookup_path_no_follow(
        self,
        cache: &mut BlockCache,
        provider: BlockProvider,
        path: &[u8],
        scratch: &mut Ext4Scratch,
    ) -> Result<Ext4File, Ext4Error> {
        self.lookup_path_followed(cache, provider, path, false, scratch)
    }

    // 读取 symlink，并在结果进入EXT4 解析器前完成边界和格式检查。
    pub fn read_symlink(
        self,
        cache: &mut BlockCache,
        provider: BlockProvider,
        file: Ext4File,
        out: &mut [u8],
        scratch: &mut Ext4Scratch,
    ) -> Result<usize, Ext4Error> {
        let inode = self.read_inode(cache, provider, file.inode())?;
        if !inode.is_symlink() {
            return Err(Ext4Error::UnsupportedPath);
        }
        self.read_symlink_inode(cache, provider, inode, out, scratch)
    }

    // 把 path followed 中的外部标识解析成 EXT4 解析器 可以操作的内部对象。
    fn lookup_path_followed(
        self,
        cache: &mut BlockCache,
        provider: BlockProvider,
        path: &[u8],
        follow_final: bool,
        scratch: &mut Ext4Scratch,
    ) -> Result<Ext4File, Ext4Error> {
        if path.is_empty() || path[0] != b'/' {
            return Err(Ext4Error::UnsupportedPath);
        }
        self.lookup_path_followed_at(cache, provider, path, follow_final, 0, scratch)
    }

    // 把 path followed at 中的外部标识解析成 EXT4 解析器 可以操作的内部对象。
    fn lookup_path_followed_at(
        self,
        cache: &mut BlockCache,
        provider: BlockProvider,
        path: &[u8],
        follow_final: bool,
        depth: usize,
        scratch: &mut Ext4Scratch,
    ) -> Result<Ext4File, Ext4Error> {
        if depth > EXT4_SYMLINK_MAX_DEPTH {
            return Err(Ext4Error::TooManySymlinks);
        }
        let mut inode = self.read_inode(cache, provider, EXT4_ROOT_INODE)?;
        let mut parent = VfsPathBuffer::root();
        let mut cursor = 1usize;
        loop {
            cursor = skip_separators(path, cursor);
            if cursor >= path.len() {
                return Ok(Ext4File::from_inode(inode));
            }

            let start = cursor;
            while cursor < path.len() && path[cursor] != b'/' {
                cursor += 1;
            }
            let component = &path[start..cursor];
            validate_component(component)?;
            let child = self.lookup_child(cache, provider, inode, component, scratch)?;
            let rest_start = cursor;
            let is_final = skip_separators(path, cursor) >= path.len();
            if child.is_symlink() && (follow_final || !is_final) {
                let mut target = [0u8; super::vfs::VFS_PATH_MAX];
                let target_len =
                    self.read_symlink_inode(cache, provider, child, &mut target, scratch)?;
                let next = resolve_symlink_path(
                    parent.bytes(),
                    &target[..target_len],
                    &path[rest_start..],
                )?;
                return self.lookup_path_followed_at(
                    cache,
                    provider,
                    next.bytes(),
                    follow_final,
                    depth + 1,
                    scratch,
                );
            }
            inode = child;
            parent = append_child_path(parent, component)?;
        }
    }

    // 读取 file，并在结果进入EXT4 解析器前完成边界和格式检查。
    pub fn read_file(
        self,
        cache: &mut BlockCache,
        provider: BlockProvider,
        file: Ext4File,
        offset: u64,
        out: &mut [u8],
        scratch: &mut Ext4Scratch,
    ) -> Result<usize, Ext4Error> {
        if !file.is_regular() {
            return Err(Ext4Error::NotRegularFile);
        }
        let inode = self.read_inode(cache, provider, file.inode())?;
        if !inode.is_regular() {
            return Err(Ext4Error::NotRegularFile);
        }
        self.read_inode_data_bytes(cache, provider, inode, offset, out, scratch)
    }

    // 读取 dir entry at，并在结果进入EXT4 解析器前完成边界和格式检查。
    pub fn read_dir_entry_at(
        self,
        cache: &mut BlockCache,
        provider: BlockProvider,
        directory: FileIdentity,
        offset: u64,
        scratch: &mut Ext4Scratch,
    ) -> Result<Option<VfsDirEntry>, Ext4Error> {
        if !directory.is_directory() {
            return Err(Ext4Error::DirectoryExpected);
        }
        let inode = self.read_inode(cache, provider, directory.inode())?;
        if !inode.is_dir() {
            return Err(Ext4Error::DirectoryExpected);
        }
        if inode.flags & EXT4_INDEX_FL != 0 {
            return Err(Ext4Error::UnsupportedRootfs);
        }
        if offset >= inode.size {
            return Ok(None);
        }

        let mut cursor = offset;
        while cursor < inode.size {
            let logical_block = (cursor / self.block_size as u64) as u32;
            let in_block = (cursor % self.block_size as u64) as usize;
            if self
                .read_inode_block(
                    cache,
                    provider,
                    inode,
                    logical_block,
                    &mut scratch.data_block,
                    &mut scratch.extent_node,
                )?
                .is_none()
            {
                cursor = next_logical_block_offset(cursor, self.block_size)?;
                continue;
            }
            if self.block_size - in_block < 8 {
                return Err(Ext4Error::MetadataCorrupt);
            }

            let inode_number = read_u32(&scratch.data_block, in_block)?;
            let rec_len = read_u16(&scratch.data_block, in_block + 4)? as usize;
            let name_len = scratch.data_block[in_block + 6] as usize;
            let file_type = scratch.data_block[in_block + 7];
            if rec_len < 8 || rec_len % 4 != 0 || in_block + rec_len > self.block_size {
                return Err(Ext4Error::MetadataCorrupt);
            }
            if name_len > rec_len - 8 || name_len > EXT4_NAME_MAX {
                return Err(Ext4Error::MetadataCorrupt);
            }
            let next_offset = cursor
                .checked_add(rec_len as u64)
                .ok_or(Ext4Error::MetadataCorrupt)?;
            if inode_number != 0 {
                if name_len == 0 {
                    return Err(Ext4Error::MetadataCorrupt);
                }
                let name = &scratch.data_block[in_block + 8..in_block + 8 + name_len];
                let kind = dir_entry_kind(file_type);
                let entry = VfsDirEntry::new(inode_number, next_offset, name, kind)
                    .map_err(|_| Ext4Error::MetadataCorrupt)?;
                return Ok(Some(entry));
            }
            cursor = next_offset;
        }

        Ok(None)
    }

    // 返回 block size 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn block_size(self) -> usize {
        self.block_size
    }

    // 构造 from superblock 对应值，并在入口处建立字段之间的不变量。
    fn from_superblock(superblock: &[u8; EXT4_SUPER_SIZE]) -> Result<Self, Ext4Error> {
        if read_u16(superblock, 56)? != EXT4_SUPER_MAGIC {
            return Err(Ext4Error::UnsupportedRootfs);
        }

        let log_block_size = read_u32(superblock, 24)?;
        if log_block_size > 2 {
            return Err(Ext4Error::UnsupportedRootfs);
        }
        let block_size = EXT4_MIN_BLOCK_SIZE
            .checked_shl(log_block_size)
            .ok_or(Ext4Error::UnsupportedRootfs)?;
        if !(EXT4_MIN_BLOCK_SIZE..=EXT4_MAX_BLOCK_SIZE).contains(&block_size) {
            return Err(Ext4Error::UnsupportedRootfs);
        }

        let incompat = read_u32(superblock, 96)?;
        if incompat & !EXT4_ALLOWED_INCOMPAT != 0 {
            return Err(Ext4Error::UnsupportedRootfs);
        }
        if incompat & EXT4_INCOMPAT_EXTENTS == 0 {
            return Err(Ext4Error::UnsupportedRootfs);
        }

        let blocks_lo = read_u32(superblock, 4)? as u64;
        let blocks_hi = read_u32(superblock, 0x150)? as u64;
        let block_count = blocks_lo | (blocks_hi << 32);
        let blocks_per_group = read_u32(superblock, 32)?;
        let inodes_per_group = read_u32(superblock, 40)?;
        let inode_size = read_u16(superblock, 88)? as usize;
        let first_data_block = read_u32(superblock, 20)?;
        let descriptor_size = if incompat & EXT4_INCOMPAT_64BIT != 0 {
            read_u16(superblock, 0xfe)? as usize
        } else {
            32
        };

        if block_count == 0
            || blocks_per_group == 0
            || inodes_per_group == 0
            || inode_size < 128
            || inode_size > EXT4_MAX_INODE_SIZE
            || descriptor_size < 32
            || descriptor_size > block_size
        {
            return Err(Ext4Error::MetadataCorrupt);
        }

        Ok(Self {
            block_size,
            block_count,
            blocks_per_group,
            inodes_per_group,
            inode_size,
            descriptor_size,
            descriptor_table_block: first_data_block as u64 + 1,
            first_data_block,
        })
    }

    // 读取 inode，并在结果进入EXT4 解析器前完成边界和格式检查。
    fn read_inode(
        self,
        cache: &mut BlockCache,
        provider: BlockProvider,
        inode_number: u32,
    ) -> Result<Ext4Inode, Ext4Error> {
        if inode_number == 0 {
            return Err(Ext4Error::MetadataCorrupt);
        }

        let group = (inode_number - 1) / self.inodes_per_group;
        let index = (inode_number - 1) % self.inodes_per_group;
        let descriptor = self.read_group_descriptor(cache, provider, group)?;
        let byte_offset = (index as u64)
            .checked_mul(self.inode_size as u64)
            .ok_or(Ext4Error::MetadataCorrupt)?;
        let table_offset = descriptor
            .inode_table_block
            .checked_mul(self.block_size as u64)
            .and_then(|base| base.checked_add(byte_offset))
            .ok_or(Ext4Error::MetadataCorrupt)?;
        let mut bytes = [0u8; EXT4_MAX_INODE_SIZE];
        read_bytes(cache, provider, table_offset, &mut bytes[..self.inode_size])?;
        Ext4Inode::parse(inode_number, &bytes[..self.inode_size])
    }

    // 读取 group descriptor，并在结果进入EXT4 解析器前完成边界和格式检查。
    fn read_group_descriptor(
        self,
        cache: &mut BlockCache,
        provider: BlockProvider,
        group: u32,
    ) -> Result<GroupDescriptor, Ext4Error> {
        let groups = div_ceil_u64(
            self.block_count
                .saturating_sub(self.first_data_block as u64),
            self.blocks_per_group as u64,
        );
        if group as u64 >= groups {
            return Err(Ext4Error::MetadataCorrupt);
        }

        let descriptor_offset = self
            .descriptor_table_block
            .checked_mul(self.block_size as u64)
            .and_then(|base| base.checked_add(group as u64 * self.descriptor_size as u64))
            .ok_or(Ext4Error::MetadataCorrupt)?;
        let mut descriptor = [0u8; 64];
        let read_len = min_usize(self.descriptor_size, descriptor.len());
        read_bytes(
            cache,
            provider,
            descriptor_offset,
            &mut descriptor[..read_len],
        )?;

        let inode_table_lo = read_u32(&descriptor, 8)? as u64;
        let inode_table_hi = if self.descriptor_size >= 64 {
            read_u32(&descriptor, 40)? as u64
        } else {
            0
        };
        let inode_table_block = inode_table_lo | (inode_table_hi << 32);
        if inode_table_block == 0 || inode_table_block >= self.block_count {
            return Err(Ext4Error::MetadataCorrupt);
        }

        Ok(GroupDescriptor { inode_table_block })
    }

    // 把 child 中的外部标识解析成 EXT4 解析器 可以操作的内部对象。
    fn lookup_child(
        self,
        cache: &mut BlockCache,
        provider: BlockProvider,
        directory: Ext4Inode,
        name: &[u8],
        scratch: &mut Ext4Scratch,
    ) -> Result<Ext4Inode, Ext4Error> {
        if !directory.is_dir() {
            return Err(Ext4Error::DirectoryExpected);
        }
        if directory.flags & EXT4_INDEX_FL != 0 {
            return Err(Ext4Error::UnsupportedRootfs);
        }

        let mut logical_block = 0u32;
        let block_count = div_ceil_u64(directory.size, self.block_size as u64);
        while (logical_block as u64) < block_count {
            if self
                .read_inode_block(
                    cache,
                    provider,
                    directory,
                    logical_block,
                    &mut scratch.data_block,
                    &mut scratch.extent_node,
                )?
                .is_some()
            {
                if let Some(inode_number) = self.find_dir_entry(&scratch.data_block, name)? {
                    return self.read_inode(cache, provider, inode_number);
                }
            }
            logical_block += 1;
        }

        Err(Ext4Error::PathNotFound)
    }

    // 把 dir entry 中的外部标识解析成 EXT4 解析器 可以操作的内部对象。
    fn find_dir_entry(
        self,
        block: &[u8; EXT4_MAX_BLOCK_SIZE],
        name: &[u8],
    ) -> Result<Option<u32>, Ext4Error> {
        let mut offset = 0usize;
        while offset < self.block_size {
            if self.block_size - offset < 8 {
                return Err(Ext4Error::MetadataCorrupt);
            }
            let inode_number = read_u32(block, offset)?;
            let rec_len = read_u16(block, offset + 4)? as usize;
            let name_len = block[offset + 6] as usize;
            if rec_len < 8 || rec_len % 4 != 0 || offset + rec_len > self.block_size {
                return Err(Ext4Error::MetadataCorrupt);
            }
            if name_len > rec_len - 8 || name_len > EXT4_NAME_MAX {
                return Err(Ext4Error::MetadataCorrupt);
            }

            if inode_number != 0
                && name_len == name.len()
                && bytes_eq(&block[offset + 8..offset + 8 + name_len], name)
            {
                return Ok(Some(inode_number));
            }
            offset += rec_len;
        }

        Ok(None)
    }

    // 读取 symlink inode，并在结果进入EXT4 解析器前完成边界和格式检查。
    fn read_symlink_inode(
        self,
        cache: &mut BlockCache,
        provider: BlockProvider,
        inode: Ext4Inode,
        out: &mut [u8],
        scratch: &mut Ext4Scratch,
    ) -> Result<usize, Ext4Error> {
        if !inode.is_symlink() {
            return Err(Ext4Error::UnsupportedPath);
        }
        if inode.size > out.len() as u64 {
            return Err(Ext4Error::FileTooLarge);
        }
        if inode.size as usize <= EXT4_FAST_SYMLINK_MAX && inode.flags & EXT4_EXTENTS_FL == 0 {
            let len = inode.size as usize;
            out[..len].copy_from_slice(&inode.extent_root[..len]);
            return Ok(len);
        }
        if inode.flags & EXT4_EXTENTS_FL == 0 {
            return Err(Ext4Error::UnsupportedRootfs);
        }
        self.read_inode_data_bytes(cache, provider, inode, 0, out, scratch)
    }

    // 读取 inode data bytes，并在结果进入EXT4 解析器前完成边界和格式检查。
    fn read_inode_data_bytes(
        self,
        cache: &mut BlockCache,
        provider: BlockProvider,
        inode: Ext4Inode,
        offset: u64,
        out: &mut [u8],
        scratch: &mut Ext4Scratch,
    ) -> Result<usize, Ext4Error> {
        if offset >= inode.size {
            return Ok(0);
        }

        let remaining_in_file = inode.size - offset;
        let want = min_usize(
            out.len(),
            min_u64(remaining_in_file, usize::MAX as u64) as usize,
        );
        let mut copied = 0usize;
        while copied < want {
            let absolute = offset + copied as u64;
            let logical_block = (absolute / self.block_size as u64) as u32;
            let in_block = (absolute % self.block_size as u64) as usize;
            self.read_inode_block(
                cache,
                provider,
                inode,
                logical_block,
                &mut scratch.data_block,
                &mut scratch.extent_node,
            )?;
            let take = min_usize(want - copied, self.block_size - in_block);
            out[copied..copied + take]
                .copy_from_slice(&scratch.data_block[in_block..in_block + take]);
            copied += take;
        }

        Ok(copied)
    }

    // 读取 inode block，并在结果进入EXT4 解析器前完成边界和格式检查。
    fn read_inode_block(
        self,
        cache: &mut BlockCache,
        provider: BlockProvider,
        inode: Ext4Inode,
        logical_block: u32,
        out: &mut [u8; EXT4_MAX_BLOCK_SIZE],
        extent_node: &mut [u8; EXT4_MAX_BLOCK_SIZE],
    ) -> Result<Option<u64>, Ext4Error> {
        zero_block(out);
        let physical =
            match self.extent_physical_block(cache, provider, inode, logical_block, extent_node)? {
                Some(block) => block,
                None => return Ok(None),
            };
        self.read_block(cache, provider, physical, out)?;
        Ok(Some(physical))
    }

    // 读取 block，并在结果进入EXT4 解析器前完成边界和格式检查。
    fn read_block(
        self,
        cache: &mut BlockCache,
        provider: BlockProvider,
        block: u64,
        out: &mut [u8; EXT4_MAX_BLOCK_SIZE],
    ) -> Result<(), Ext4Error> {
        if block >= self.block_count {
            return Err(Ext4Error::MetadataCorrupt);
        }
        zero_block(out);
        let offset = block
            .checked_mul(self.block_size as u64)
            .ok_or(Ext4Error::MetadataCorrupt)?;
        read_bytes(cache, provider, offset, &mut out[..self.block_size])?;
        Ok(())
    }

    // extent_physical_block 是 EXT4 解析器 的辅助函数，负责 extent physical block 相关的状态更新或结果计算。
    fn extent_physical_block(
        self,
        cache: &mut BlockCache,
        provider: BlockProvider,
        inode: Ext4Inode,
        logical_block: u32,
        node: &mut [u8; EXT4_MAX_BLOCK_SIZE],
    ) -> Result<Option<u64>, Ext4Error> {
        if inode.flags & EXT4_EXTENTS_FL == 0 {
            return Err(Ext4Error::UnsupportedRootfs);
        }

        zero_block(node);
        node[..inode.extent_root.len()].copy_from_slice(&inode.extent_root);
        let mut depth = extent_depth(node)?;
        loop {
            if depth == 0 {
                return extent_leaf_lookup(node, logical_block);
            }

            let child = extent_index_lookup(node, logical_block)?;
            self.read_block(cache, provider, child, node)?;
            let child_depth = extent_depth(node)?;
            if child_depth + 1 != depth {
                return Err(Ext4Error::MetadataCorrupt);
            }
            depth = child_depth;
        }
    }
}

// 校验 component，提前拒绝越界、空指针或不受支持的组合。
fn validate_component(component: &[u8]) -> Result<(), Ext4Error> {
    if component.is_empty() || component.len() > EXT4_NAME_MAX {
        return Err(Ext4Error::UnsupportedPath);
    }
    if component == b"." || component == b".." {
        return Err(Ext4Error::UnsupportedPath);
    }
    let mut index = 0usize;
    while index < component.len() {
        if component[index] == 0 {
            return Err(Ext4Error::UnsupportedPath);
        }
        index += 1;
    }
    Ok(())
}

// 读取 bytes，并在结果进入EXT4 解析器前完成边界和格式检查。
fn read_bytes(
    cache: &mut BlockCache,
    provider: BlockProvider,
    offset: u64,
    out: &mut [u8],
) -> Result<usize, Ext4Error> {
    cache
        .read_bytes(provider, offset, out)
        .map_err(Ext4Error::Block)
}

// 读取 u16，并在结果进入EXT4 解析器前完成边界和格式检查。
fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, Ext4Error> {
    let data = read_array::<2>(bytes, offset)?;
    Ok(u16::from_le_bytes(data))
}

// 读取 u32，并在结果进入EXT4 解析器前完成边界和格式检查。
fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, Ext4Error> {
    let data = read_array::<4>(bytes, offset)?;
    Ok(u32::from_le_bytes(data))
}

// 读取 array，并在结果进入EXT4 解析器前完成边界和格式检查。
fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], Ext4Error> {
    let end = offset.checked_add(N).ok_or(Ext4Error::MetadataCorrupt)?;
    if end > bytes.len() {
        return Err(Ext4Error::MetadataCorrupt);
    }

    let mut data = [0u8; N];
    data.copy_from_slice(&bytes[offset..end]);
    Ok(data)
}

// skip_separators 是 EXT4 解析器 的辅助函数，负责 skip separators 相关的状态更新或结果计算。
fn skip_separators(path: &[u8], mut cursor: usize) -> usize {
    while cursor < path.len() && path[cursor] == b'/' {
        cursor += 1;
    }
    cursor
}

// 把 child path 加入当前状态集合，并同步维护长度、索引或等待关系。
fn append_child_path(parent: VfsPathBuffer, component: &[u8]) -> Result<VfsPathBuffer, Ext4Error> {
    let parent_path = parent.as_path().map_err(|_| Ext4Error::UnsupportedPath)?;
    resolve_path(parent_path, component).map_err(|_| Ext4Error::UnsupportedPath)
}

// 把 symlink path 中的外部标识解析成 EXT4 解析器 可以操作的内部对象。
fn resolve_symlink_path(
    parent: &[u8],
    target: &[u8],
    rest: &[u8],
) -> Result<VfsPathBuffer, Ext4Error> {
    if target.is_empty() {
        return Err(Ext4Error::UnsupportedPath);
    }

    let mut combined = [0u8; super::vfs::VFS_PATH_MAX];
    let mut cursor = 0usize;
    if target[0] == b'/' {
        append_path_bytes(&mut combined, &mut cursor, target)?;
    } else {
        append_path_bytes(&mut combined, &mut cursor, parent)?;
        if parent != b"/" {
            append_path_bytes(&mut combined, &mut cursor, b"/")?;
        }
        append_path_bytes(&mut combined, &mut cursor, target)?;
    }
    append_path_bytes(&mut combined, &mut cursor, rest)?;

    VfsPathBuffer::from_absolute(&combined[..cursor]).map_err(|_| Ext4Error::UnsupportedPath)
}

// 把 path bytes 加入当前状态集合，并同步维护长度、索引或等待关系。
fn append_path_bytes(
    out: &mut [u8; super::vfs::VFS_PATH_MAX],
    cursor: &mut usize,
    bytes: &[u8],
) -> Result<(), Ext4Error> {
    let next = cursor
        .checked_add(bytes.len())
        .ok_or(Ext4Error::UnsupportedPath)?;
    if next > out.len() {
        return Err(Ext4Error::UnsupportedPath);
    }
    out[*cursor..next].copy_from_slice(bytes);
    *cursor = next;
    Ok(())
}

// dir_entry_kind 是 EXT4 解析器 的辅助函数，负责 dir entry kind 相关的状态更新或结果计算。
fn dir_entry_kind(file_type: u8) -> VfsDirEntryKind {
    match file_type {
        EXT4_FT_REG_FILE => VfsDirEntryKind::RegularFile,
        EXT4_FT_DIR => VfsDirEntryKind::Directory,
        EXT4_FT_CHRDEV => VfsDirEntryKind::CharacterDevice,
        EXT4_FT_BLKDEV => VfsDirEntryKind::BlockDevice,
        EXT4_FT_FIFO => VfsDirEntryKind::Fifo,
        EXT4_FT_SOCK => VfsDirEntryKind::Socket,
        EXT4_FT_SYMLINK => VfsDirEntryKind::Symlink,
        _ => VfsDirEntryKind::Unknown,
    }
}

// next_logical_block_offset 是 EXT4 解析器 的辅助函数，负责 next logical block offset 相关的状态更新或结果计算。
fn next_logical_block_offset(offset: u64, block_size: usize) -> Result<u64, Ext4Error> {
    let block = offset / block_size as u64;
    block
        .checked_add(1)
        .and_then(|next| next.checked_mul(block_size as u64))
        .ok_or(Ext4Error::MetadataCorrupt)
}

// zero_block 是 EXT4 解析器 的辅助函数，负责 zero block 相关的状态更新或结果计算。
fn zero_block(out: &mut [u8; EXT4_MAX_BLOCK_SIZE]) {
    let mut index = 0usize;
    while index < out.len() {
        out[index] = 0;
        index += 1;
    }
}

// bytes_eq 是 EXT4 解析器 的辅助函数，负责 bytes eq 相关的状态更新或结果计算。
fn bytes_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let mut index = 0usize;
    while index < lhs.len() {
        if lhs[index] != rhs[index] {
            return false;
        }
        index += 1;
    }
    true
}

// 返回两个 usize 的较小值，供无标准库路径复用。
const fn min_usize(lhs: usize, rhs: usize) -> usize {
    if lhs < rhs {
        lhs
    } else {
        rhs
    }
}

// min_u64 是 EXT4 解析器 的辅助函数，负责 min u64 相关的状态更新或结果计算。
const fn min_u64(lhs: u64, rhs: u64) -> u64 {
    if lhs < rhs {
        lhs
    } else {
        rhs
    }
}

// div_ceil_u64 是 EXT4 解析器 的辅助函数，负责 div ceil u64 相关的状态更新或结果计算。
const fn div_ceil_u64(value: u64, divisor: u64) -> u64 {
    if value == 0 {
        0
    } else {
        1 + (value - 1) / divisor
    }
}
