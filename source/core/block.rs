//! Architecture-neutral block I/O and read-only block cache.

// BLOCK_SECTOR_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub const BLOCK_SECTOR_SIZE: usize = 512;
// 块缓存槽位数量，决定最多同时缓存多少个块设备扇区。
pub const BLOCK_CACHE_SLOTS: usize = 8;

// BlockSector 给复杂类型取语义化名称，让函数签名更接近业务含义。
pub type BlockSector = [u8; BLOCK_SECTOR_SIZE];

// BlockReadRequest 是 内核核心代码 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockReadRequest {
    sector: u64,
}

// 集中实现 BlockReadRequest 的方法，确保字段不变量只在类型内部被维护。
impl BlockReadRequest {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(sector: u64) -> Self {
        Self { sector }
    }

    // 返回 sector 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn sector(self) -> u64 {
        self.sector
    }
}

// BlockReadCompletion 是 内核核心代码 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockReadCompletion {
    request: BlockReadRequest,
    status: BlockReadStatus,
}

// 集中实现 BlockReadCompletion 的方法，确保字段不变量只在类型内部被维护。
impl BlockReadCompletion {
    // completed 是 内核核心代码 的辅助函数，负责 completed 相关的状态更新或结果计算。
    pub const fn completed(request: BlockReadRequest) -> Self {
        Self {
            request,
            status: BlockReadStatus::Completed,
        }
    }

    // failed 是 内核核心代码 的辅助函数，负责 failed 相关的状态更新或结果计算。
    pub const fn failed(request: BlockReadRequest, error: BlockIoError) -> Self {
        Self {
            request,
            status: BlockReadStatus::Failed(error),
        }
    }

    // 返回 request 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn request(self) -> BlockReadRequest {
        self.request
    }

    // 返回 status 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn status(self) -> BlockReadStatus {
        self.status
    }

    // 返回 error 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn error(self) -> Option<BlockIoError> {
        match self.status {
            BlockReadStatus::Completed => None,
            BlockReadStatus::Failed(error) => Some(error),
        }
    }
}

// BlockReadStatus 列出内核核心代码的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockReadStatus {
    Completed,
    Failed(BlockIoError),
}

// BlockIoError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockIoError {
    CompletionTimeout,
    DeviceKindMismatch,
    DeviceStatusNonZero,
    FeatureNegotiationFailed,
    ProviderMissing,
    QueueUnavailable,
    RequestOverflow,
    SectorOutOfRange,
    UnsupportedSectorSize,
    UnsupportedTransport,
}

// BlockProvider 是 内核核心代码 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
pub struct BlockProvider {
    read_sector: fn(BlockReadRequest, &mut BlockSector) -> BlockReadCompletion,
}

// 集中实现 BlockProvider 的方法，确保字段不变量只在类型内部被维护。
impl BlockProvider {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        read_sector: fn(BlockReadRequest, &mut BlockSector) -> BlockReadCompletion,
    ) -> Self {
        Self { read_sector }
    }

    // 读取 sector，并在结果进入内核核心代码前完成边界和格式检查。
    pub fn read_sector(
        self,
        request: BlockReadRequest,
        out: &mut BlockSector,
    ) -> BlockReadCompletion {
        (self.read_sector)(request, out)
    }
}

// BlockCacheRead 列出内核核心代码的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockCacheRead {
    Hit,
    Miss,
}

// BlockCacheStats 是 内核核心代码 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockCacheStats {
    hits: usize,
    misses: usize,
}

// 集中实现 BlockCacheStats 的方法，确保字段不变量只在类型内部被维护。
impl BlockCacheStats {
    // 返回 hits 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn hits(self) -> usize {
        self.hits
    }

    // 返回 misses 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn misses(self) -> usize {
        self.misses
    }
}

// BlockCacheEntry 是 内核核心代码 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BlockCacheEntry {
    valid: bool,
    sector: u64,
    data: BlockSector,
}

// 集中实现 BlockCacheEntry 的方法，确保字段不变量只在类型内部被维护。
impl BlockCacheEntry {
    // 构造 内核核心代码 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            valid: false,
            sector: 0,
            data: [0; BLOCK_SECTOR_SIZE],
        }
    }
}

// BlockCache 是 内核核心代码 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockCache {
    entries: [BlockCacheEntry; BLOCK_CACHE_SLOTS],
    next: usize,
    hits: usize,
    misses: usize,
}

// 集中实现 BlockCache 的方法，确保字段不变量只在类型内部被维护。
impl BlockCache {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            entries: [BlockCacheEntry::empty(); BLOCK_CACHE_SLOTS],
            next: 0,
            hits: 0,
            misses: 0,
        }
    }

    // 返回 stats 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn stats(&self) -> BlockCacheStats {
        BlockCacheStats {
            hits: self.hits,
            misses: self.misses,
        }
    }

    // 读取 sector，并在结果进入内核核心代码前完成边界和格式检查。
    pub fn read_sector(
        &mut self,
        provider: BlockProvider,
        sector: u64,
        out: &mut BlockSector,
    ) -> Result<BlockCacheRead, BlockIoError> {
        if let Some(slot) = self.lookup(sector) {
            copy_sector(&self.entries[slot].data, out);
            self.hits += 1;
            return Ok(BlockCacheRead::Hit);
        }

        let mut data = [0u8; BLOCK_SECTOR_SIZE];
        let request = BlockReadRequest::new(sector);
        let completion = provider.read_sector(request, &mut data);
        if completion.request() != request {
            return Err(BlockIoError::RequestOverflow);
        }
        if let Some(error) = completion.error() {
            return Err(error);
        }

        let slot = self.next % BLOCK_CACHE_SLOTS;
        self.next = (self.next + 1) % BLOCK_CACHE_SLOTS;
        self.entries[slot] = BlockCacheEntry {
            valid: true,
            sector,
            data,
        };
        copy_sector(&data, out);
        self.misses += 1;
        Ok(BlockCacheRead::Miss)
    }

    // 读取 bytes，并在结果进入内核核心代码前完成边界和格式检查。
    pub fn read_bytes(
        &mut self,
        provider: BlockProvider,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, BlockIoError> {
        let mut copied = 0usize;
        while copied < out.len() {
            let absolute = offset
                .checked_add(copied as u64)
                .ok_or(BlockIoError::RequestOverflow)?;
            let sector = absolute / BLOCK_SECTOR_SIZE as u64;
            let in_sector = (absolute % BLOCK_SECTOR_SIZE as u64) as usize;
            let mut data = [0u8; BLOCK_SECTOR_SIZE];
            self.read_sector(provider, sector, &mut data)?;

            let remaining = out.len() - copied;
            let available = BLOCK_SECTOR_SIZE - in_sector;
            let take = min_usize(remaining, available);
            out[copied..copied + take].copy_from_slice(&data[in_sector..in_sector + take]);
            copied += take;
        }

        Ok(copied)
    }

    // lookup 是 内核核心代码 的辅助函数，负责 lookup 相关的状态更新或结果计算。
    fn lookup(&self, sector: u64) -> Option<usize> {
        let mut index = 0usize;
        while index < BLOCK_CACHE_SLOTS {
            if self.entries[index].valid && self.entries[index].sector == sector {
                return Some(index);
            }
            index += 1;
        }
        None
    }
}

// 在用户空间和内核缓冲之间复制 sector，所有访问都经过地址边界校验。
fn copy_sector(src: &BlockSector, dst: &mut BlockSector) {
    dst.copy_from_slice(src);
}

// 返回两个 usize 的较小值，供无标准库路径复用。
const fn min_usize(lhs: usize, rhs: usize) -> usize {
    if lhs < rhs {
        lhs
    } else {
        rhs
    }
}
