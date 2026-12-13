use super::*;

// PipeTable 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PipeTable {
    pipes: [Pipe; PIPE_TABLE_CAPACITY],
    blocks: [[u8; PIPE_BUFFER_BLOCK_BYTES]; PIPE_BUFFER_BLOCK_CAPACITY],
    block_used: [bool; PIPE_BUFFER_BLOCK_CAPACITY],
    next_free_block: usize,
}

// 集中实现 PipeTable 的方法，确保字段不变量只在类型内部被维护。
impl PipeTable {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            pipes: [Pipe::empty(); PIPE_TABLE_CAPACITY],
            blocks: [[0; PIPE_BUFFER_BLOCK_BYTES]; PIPE_BUFFER_BLOCK_CAPACITY],
            block_used: [false; PIPE_BUFFER_BLOCK_CAPACITY],
            next_free_block: 0,
        }
    }

    // Keep boot stack usage bounded by one element, independent of pool capacity.
    #[inline(never)]
    pub fn reset(&mut self) {
        self.pipes.fill(Pipe::empty());
        self.blocks.fill([0; PIPE_BUFFER_BLOCK_BYTES]);
        self.block_used.fill(false);
        self.next_free_block = 0;
    }

    // create 是 文件描述符层 的辅助函数，负责 create 相关的状态更新或结果计算。
    pub fn create(
        &mut self,
        nonblocking: bool,
    ) -> Result<(usize, OpenFileDescription, OpenFileDescription), FdError> {
        let pipe_id = self.free_pipe().ok_or(FdError::TableFull)?;
        self.pipes[pipe_id] = Pipe::new();
        Ok((
            pipe_id,
            OpenFileDescription::pipe_reader(pipe_id, nonblocking),
            OpenFileDescription::pipe_writer(pipe_id, nonblocking),
        ))
    }

    // release 是 文件描述符层 的辅助函数，负责 release 相关的状态更新或结果计算。
    pub fn release(&mut self, pipe_id: usize) -> Result<(), FdError> {
        if pipe_id >= self.pipes.len() || !self.pipes[pipe_id].used {
            return Err(FdError::BadFileDescriptor);
        }
        self.clear_pipe_slot(pipe_id);
        Ok(())
    }

    // close_reader 是 文件描述符层 的辅助函数，负责 close reader 相关的状态更新或结果计算。
    pub fn close_reader(&mut self, pipe_id: usize) -> Result<(), FdError> {
        if pipe_id >= self.pipes.len()
            || !self.pipes[pipe_id].used
            || self.pipes[pipe_id].reader_count == 0
        {
            return Err(FdError::BadFileDescriptor);
        }
        self.pipes[pipe_id].reader_count -= 1;
        self.clear_if_unreferenced(pipe_id);
        Ok(())
    }

    // close_writer 是 文件描述符层 的辅助函数，负责 close writer 相关的状态更新或结果计算。
    pub fn close_writer(&mut self, pipe_id: usize) -> Result<(), FdError> {
        if pipe_id >= self.pipes.len()
            || !self.pipes[pipe_id].used
            || self.pipes[pipe_id].writer_count == 0
        {
            return Err(FdError::BadFileDescriptor);
        }
        self.pipes[pipe_id].writer_count -= 1;
        self.clear_if_unreferenced(pipe_id);
        Ok(())
    }

    // read 是 文件描述符层 的辅助函数，负责 read 相关的状态更新或结果计算。
    pub fn read(
        &mut self,
        description: OpenFileDescription,
        out: &mut [u8],
    ) -> Result<usize, FdError> {
        if !description.readable() {
            return Err(FdError::BadFileDescriptor);
        }
        let pipe_id = description.pipe_id().ok_or(FdError::BadFileDescriptor)?;
        let read = self
            .pipes
            .get_mut(pipe_id)
            .ok_or(FdError::BadFileDescriptor)?
            .read(&self.blocks, out)?;
        if self.pipes[pipe_id].len == 0 {
            self.release_pipe_blocks(pipe_id);
        }
        Ok(read)
    }

    // peek 是 文件描述符层 的辅助函数，负责 peek 相关的状态更新或结果计算。
    pub fn peek(
        &self,
        description: OpenFileDescription,
        skip: usize,
        out: &mut [u8],
    ) -> Result<usize, FdError> {
        if !description.readable() {
            return Err(FdError::BadFileDescriptor);
        }
        let pipe_id = description.pipe_id().ok_or(FdError::BadFileDescriptor)?;
        self.pipes
            .get(pipe_id)
            .ok_or(FdError::BadFileDescriptor)?
            .peek(&self.blocks, skip, out)
    }

    // readable 是 文件描述符层 的辅助函数，负责 readable 相关的状态更新或结果计算。
    pub fn readable(&self, description: OpenFileDescription) -> Result<bool, FdError> {
        if !description.readable() {
            return Ok(false);
        }
        let pipe_id = description.pipe_id().ok_or(FdError::BadFileDescriptor)?;
        self.pipes
            .get(pipe_id)
            .ok_or(FdError::BadFileDescriptor)
            .map(Pipe::readable)
    }

    // write 是 文件描述符层 的辅助函数，负责 write 相关的状态更新或结果计算。
    pub fn write(
        &mut self,
        description: OpenFileDescription,
        bytes: &[u8],
    ) -> Result<usize, FdError> {
        if !description.writable() {
            return Err(FdError::BadFileDescriptor);
        }
        let pipe_id = description.pipe_id().ok_or(FdError::BadFileDescriptor)?;
        self.write_to_pipe(pipe_id, bytes)
    }

    // writable 是 文件描述符层 的辅助函数，负责 writable 相关的状态更新或结果计算。
    pub fn writable(&self, description: OpenFileDescription) -> Result<bool, FdError> {
        if !description.writable() {
            return Ok(false);
        }
        let pipe_id = description.pipe_id().ok_or(FdError::BadFileDescriptor)?;
        self.pipes
            .get(pipe_id)
            .ok_or(FdError::BadFileDescriptor)
            .map(Pipe::writable)
    }

    // 写入 capacity，同时集中处理短写、地址错误或输出失败。
    pub fn write_capacity(&self, description: OpenFileDescription) -> Result<usize, FdError> {
        if !description.writable() {
            return Err(FdError::BadFileDescriptor);
        }
        let pipe_id = description.pipe_id().ok_or(FdError::BadFileDescriptor)?;
        self.pipes
            .get(pipe_id)
            .ok_or(FdError::BadFileDescriptor)?
            .write_capacity()
    }

    // 读取 hangup，并在结果进入文件描述符层前完成边界和格式检查。
    pub fn read_hangup(&self, description: OpenFileDescription) -> Result<bool, FdError> {
        if !description.readable() {
            return Ok(false);
        }
        let pipe_id = description.pipe_id().ok_or(FdError::BadFileDescriptor)?;
        self.pipes
            .get(pipe_id)
            .ok_or(FdError::BadFileDescriptor)
            .map(Pipe::read_hangup)
    }

    // 写入 error，同时集中处理短写、地址错误或输出失败。
    pub fn write_error(&self, description: OpenFileDescription) -> Result<bool, FdError> {
        if !description.writable() {
            return Ok(false);
        }
        let pipe_id = description.pipe_id().ok_or(FdError::BadFileDescriptor)?;
        self.pipes
            .get(pipe_id)
            .ok_or(FdError::BadFileDescriptor)
            .map(Pipe::write_error)
    }

    // 返回 free pipe 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_pipe(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.pipes.len() {
            if !self.pipes[index].used {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // 写入 to pipe，同时集中处理短写、地址错误或输出失败。
    fn write_to_pipe(&mut self, pipe_id: usize, bytes: &[u8]) -> Result<usize, FdError> {
        if pipe_id >= self.pipes.len() || !self.pipes[pipe_id].used {
            return Err(FdError::BadFileDescriptor);
        }
        if bytes.is_empty() {
            return Ok(0);
        }
        if self.pipes[pipe_id].reader_count == 0 {
            return Err(FdError::BrokenPipe);
        }

        let available = PIPE_BUFFER_BYTES - self.pipes[pipe_id].len;
        if available == 0 {
            return Err(FdError::WouldBlock);
        }
        let writable = core::cmp::min(bytes.len(), available);
        if bytes.len() <= PIPE_ATOMIC_WRITE_BYTES
            && writable == bytes.len()
            && self.free_pipe_block_count() < self.missing_pipe_blocks_for_write(pipe_id, writable)
        {
            return Err(FdError::NoSpace);
        }
        let mut written = 0usize;
        while written < writable {
            let tail = advance_pipe_ring_index(
                self.pipes[pipe_id].head,
                self.pipes[pipe_id].len + written,
            );
            let ring_block = tail / PIPE_BUFFER_BLOCK_BYTES;
            let block_offset = tail % PIPE_BUFFER_BLOCK_BYTES;
            let count = core::cmp::min(writable - written, PIPE_BUFFER_BLOCK_BYTES - block_offset);
            let block = match self.ensure_pipe_block(pipe_id, ring_block) {
                Ok(block) => block,
                Err(error) => {
                    if written == 0 {
                        return Err(error);
                    }
                    break;
                }
            };
            self.blocks[block][block_offset..block_offset + count]
                .copy_from_slice(&bytes[written..written + count]);
            written += count;
        }
        self.pipes[pipe_id].len += written;
        Ok(written)
    }

    // missing_pipe_blocks_for_write 是 文件描述符层 的辅助函数，负责 missing pipe blocks for write 相关的状态更新或结果计算。
    fn missing_pipe_blocks_for_write(&self, pipe_id: usize, len: usize) -> usize {
        let mut missing = [false; PIPE_BUFFER_BLOCKS_PER_PIPE];
        let mut count = 0usize;
        let mut scanned = 0usize;
        while scanned < len {
            let tail = advance_pipe_ring_index(
                self.pipes[pipe_id].head,
                self.pipes[pipe_id].len + scanned,
            );
            let ring_block = tail / PIPE_BUFFER_BLOCK_BYTES;
            if self.pipes[pipe_id].blocks[ring_block] == PIPE_BUFFER_BLOCK_NONE
                && !missing[ring_block]
            {
                missing[ring_block] = true;
                count += 1;
            }
            scanned += core::cmp::min(
                len - scanned,
                PIPE_BUFFER_BLOCK_BYTES - tail % PIPE_BUFFER_BLOCK_BYTES,
            );
        }
        count
    }

    // 返回 free pipe block count 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_pipe_block_count(&self) -> usize {
        let mut count = 0usize;
        let mut index = 0usize;
        while index < self.block_used.len() {
            if !self.block_used[index] {
                count += 1;
            }
            index += 1;
        }
        count
    }

    // 确认 pipe block 的前置条件已经满足，失败时保持现有状态不变。
    fn ensure_pipe_block(&mut self, pipe_id: usize, ring_block: usize) -> Result<usize, FdError> {
        let handle = self.pipes[pipe_id].blocks[ring_block];
        if handle != PIPE_BUFFER_BLOCK_NONE {
            return Ok(pipe_block_index(handle));
        }
        let block = self.allocate_pipe_block().ok_or(FdError::NoSpace)?;
        self.pipes[pipe_id].blocks[ring_block] = pipe_block_handle(block);
        Ok(block)
    }

    // 返回 allocate pipe block 字段或派生状态，让调用方无需直接访问内部结构。
    fn allocate_pipe_block(&mut self) -> Option<usize> {
        let mut scanned = 0usize;
        let mut index = self.next_free_block;
        while scanned < self.block_used.len() {
            if !self.block_used[index] {
                self.block_used[index] = true;
                self.blocks[index].fill(0);
                self.next_free_block = next_pipe_table_block(index);
                return Some(index);
            }
            index = next_pipe_table_block(index);
            scanned += 1;
        }
        None
    }

    // clear_if_unreferenced 是 文件描述符层 的辅助函数，负责 clear if unreferenced 相关的状态更新或结果计算。
    fn clear_if_unreferenced(&mut self, pipe_id: usize) {
        if self.pipes[pipe_id].reader_count == 0 && self.pipes[pipe_id].writer_count == 0 {
            self.clear_pipe_slot(pipe_id);
        }
    }

    // clear_pipe_slot 是 文件描述符层 的辅助函数，负责 clear pipe slot 相关的状态更新或结果计算。
    fn clear_pipe_slot(&mut self, pipe_id: usize) {
        self.release_pipe_blocks(pipe_id);
        self.pipes[pipe_id] = Pipe::empty();
    }

    // 释放 pipe blocks 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
    fn release_pipe_blocks(&mut self, pipe_id: usize) {
        let mut ring_block = 0usize;
        while ring_block < PIPE_BUFFER_BLOCKS_PER_PIPE {
            let handle = self.pipes[pipe_id].blocks[ring_block];
            if handle != PIPE_BUFFER_BLOCK_NONE {
                let block = pipe_block_index(handle);
                self.block_used[block] = false;
                self.pipes[pipe_id].blocks[ring_block] = PIPE_BUFFER_BLOCK_NONE;
                self.next_free_block = block;
            }
            ring_block += 1;
        }
    }
}

// PIPE_BUFFER_BLOCK_BYTES 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PIPE_BUFFER_BLOCK_BYTES: usize = PIPE_ATOMIC_WRITE_BYTES;
// PIPE_BUFFER_BLOCKS_PER_PIPE 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PIPE_BUFFER_BLOCKS_PER_PIPE: usize = PIPE_BUFFER_BYTES / PIPE_BUFFER_BLOCK_BYTES;
// PIPE_BUFFER_BLOCK_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PIPE_BUFFER_BLOCK_CAPACITY: usize = PIPE_TABLE_CAPACITY * 4;
// PIPE_BUFFER_BLOCK_NONE 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PIPE_BUFFER_BLOCK_NONE: usize = 0;
// _ 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const _: () = assert!(PIPE_BUFFER_BYTES % PIPE_BUFFER_BLOCK_BYTES == 0);
// _ 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const _: () = assert!(PIPE_BUFFER_BLOCKS_PER_PIPE > 0);

// Pipe 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pipe {
    used: bool,
    reader_count: usize,
    writer_count: usize,
    head: usize,
    len: usize,
    blocks: [usize; PIPE_BUFFER_BLOCKS_PER_PIPE],
}

// 集中实现 Pipe 的方法，确保字段不变量只在类型内部被维护。
impl Pipe {
    // 构造 文件描述符层 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            used: false,
            reader_count: 0,
            writer_count: 0,
            head: 0,
            len: 0,
            blocks: [PIPE_BUFFER_BLOCK_NONE; PIPE_BUFFER_BLOCKS_PER_PIPE],
        }
    }

    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            used: true,
            reader_count: 1,
            writer_count: 1,
            head: 0,
            len: 0,
            blocks: [PIPE_BUFFER_BLOCK_NONE; PIPE_BUFFER_BLOCKS_PER_PIPE],
        }
    }

    // read 是 文件描述符层 的辅助函数，负责 read 相关的状态更新或结果计算。
    pub fn read(
        &mut self,
        blocks: &[[u8; PIPE_BUFFER_BLOCK_BYTES]; PIPE_BUFFER_BLOCK_CAPACITY],
        out: &mut [u8],
    ) -> Result<usize, FdError> {
        if !self.used {
            return Err(FdError::BadFileDescriptor);
        }
        if out.is_empty() {
            return Ok(0);
        }
        if self.len == 0 {
            if self.writer_count == 0 {
                return Ok(0);
            }
            return Err(FdError::WouldBlock);
        }

        let count = core::cmp::min(out.len(), self.len);
        copy_from_pipe_ring(blocks, self, self.head, &mut out[..count]);
        self.head = advance_pipe_ring_index(self.head, count);
        self.len -= count;
        if self.len == 0 {
            self.head = 0;
        }
        Ok(count)
    }

    // peek 是 文件描述符层 的辅助函数，负责 peek 相关的状态更新或结果计算。
    pub fn peek(
        &self,
        blocks: &[[u8; PIPE_BUFFER_BLOCK_BYTES]; PIPE_BUFFER_BLOCK_CAPACITY],
        skip: usize,
        out: &mut [u8],
    ) -> Result<usize, FdError> {
        if !self.used {
            return Err(FdError::BadFileDescriptor);
        }
        if out.is_empty() {
            return Ok(0);
        }
        if skip >= self.len {
            if skip == 0 && self.writer_count != 0 {
                return Err(FdError::WouldBlock);
            }
            return Ok(0);
        }

        let count = core::cmp::min(out.len(), self.len - skip);
        let start = advance_pipe_ring_index(self.head, skip);
        copy_from_pipe_ring(blocks, self, start, &mut out[..count]);
        Ok(count)
    }

    // 返回 readable 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn readable(&self) -> bool {
        self.used && (self.len > 0 || self.writer_count == 0)
    }

    // 返回 read hangup 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn read_hangup(&self) -> bool {
        self.used && self.writer_count == 0
    }

    // 返回 writable 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn writable(&self) -> bool {
        self.used && (self.reader_count == 0 || self.len < PIPE_BUFFER_BYTES)
    }

    // 返回 write error 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn write_error(&self) -> bool {
        self.used && self.reader_count == 0
    }

    // 返回 write capacity 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn write_capacity(&self) -> Result<usize, FdError> {
        if !self.used {
            return Err(FdError::BadFileDescriptor);
        }
        if self.reader_count == 0 {
            return Err(FdError::BrokenPipe);
        }
        Ok(PIPE_BUFFER_BYTES - self.len)
    }
}

// 在用户空间和内核缓冲之间复制 from pipe ring，所有访问都经过地址边界校验。
fn copy_from_pipe_ring(
    blocks: &[[u8; PIPE_BUFFER_BLOCK_BYTES]; PIPE_BUFFER_BLOCK_CAPACITY],
    pipe: &Pipe,
    start: usize,
    out: &mut [u8],
) {
    let mut copied = 0usize;
    while copied < out.len() {
        let offset = advance_pipe_ring_index(start, copied);
        let ring_block = offset / PIPE_BUFFER_BLOCK_BYTES;
        let block_offset = offset % PIPE_BUFFER_BLOCK_BYTES;
        let count = core::cmp::min(out.len() - copied, PIPE_BUFFER_BLOCK_BYTES - block_offset);
        let handle = pipe.blocks[ring_block];
        if handle == PIPE_BUFFER_BLOCK_NONE {
            out[copied..copied + count].fill(0);
        } else {
            let block = pipe_block_index(handle);
            out[copied..copied + count]
                .copy_from_slice(&blocks[block][block_offset..block_offset + count]);
        }
        copied += count;
    }
}

// advance_pipe_ring_index 是 文件描述符层 的辅助函数，负责 advance pipe ring index 相关的状态更新或结果计算。
const fn advance_pipe_ring_index(index: usize, by: usize) -> usize {
    (index + by) % PIPE_BUFFER_BYTES
}

// next_pipe_table_block 是 文件描述符层 的辅助函数，负责 next pipe table block 相关的状态更新或结果计算。
const fn next_pipe_table_block(index: usize) -> usize {
    if index + 1 == PIPE_BUFFER_BLOCK_CAPACITY {
        0
    } else {
        index + 1
    }
}

// pipe_block_handle 是 文件描述符层 的辅助函数，负责 pipe block handle 相关的状态更新或结果计算。
const fn pipe_block_handle(index: usize) -> usize {
    index + 1
}

// pipe_block_index 是 文件描述符层 的辅助函数，负责 pipe block index 相关的状态更新或结果计算。
const fn pipe_block_index(handle: usize) -> usize {
    handle - 1
}
