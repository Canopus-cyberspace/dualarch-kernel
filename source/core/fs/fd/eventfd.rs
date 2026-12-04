use super::*;

// EVENTFD_VALUE_BYTES 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const EVENTFD_VALUE_BYTES: usize = 8;
// EVENTFD_COUNTER_MAX 固定长度或数量边界，相关检查统一引用这个约束。
const EVENTFD_COUNTER_MAX: u64 = u64::MAX - 1;

// EventFdTable 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventFdTable {
    events: [EventFd; EVENTFD_TABLE_CAPACITY],
}

// 集中实现 EventFdTable 的方法，确保字段不变量只在类型内部被维护。
impl EventFdTable {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            events: [EventFd::empty(); EVENTFD_TABLE_CAPACITY],
        }
    }

    // reset 是 文件描述符层 的辅助函数，负责 reset 相关的状态更新或结果计算。
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    // create 是 文件描述符层 的辅助函数，负责 create 相关的状态更新或结果计算。
    pub fn create(
        &mut self,
        initval: u64,
        nonblocking: bool,
        semaphore: bool,
    ) -> Result<(usize, OpenFileDescription), FdError> {
        let eventfd_id = self.free_eventfd().ok_or(FdError::TableFull)?;
        self.events[eventfd_id] = EventFd::new(initval, semaphore);
        Ok((
            eventfd_id,
            OpenFileDescription::eventfd(eventfd_id, nonblocking),
        ))
    }

    // release 是 文件描述符层 的辅助函数，负责 release 相关的状态更新或结果计算。
    pub fn release(&mut self, eventfd_id: usize) -> Result<(), FdError> {
        if eventfd_id >= self.events.len() || !self.events[eventfd_id].used {
            return Err(FdError::BadFileDescriptor);
        }
        self.events[eventfd_id] = EventFd::empty();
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
        if out.len() < EVENTFD_VALUE_BYTES {
            return Err(FdError::InvalidOffset);
        }
        let eventfd_id = description.eventfd_id().ok_or(FdError::BadFileDescriptor)?;
        let value = self
            .events
            .get_mut(eventfd_id)
            .ok_or(FdError::BadFileDescriptor)?
            .read()?;
        out[..EVENTFD_VALUE_BYTES].copy_from_slice(&value.to_le_bytes());
        Ok(EVENTFD_VALUE_BYTES)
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
        if bytes.len() != EVENTFD_VALUE_BYTES {
            return Err(FdError::InvalidOffset);
        }
        let mut raw = [0u8; EVENTFD_VALUE_BYTES];
        raw.copy_from_slice(bytes);
        let value = u64::from_le_bytes(raw);
        if value == u64::MAX {
            return Err(FdError::InvalidOffset);
        }
        let eventfd_id = description.eventfd_id().ok_or(FdError::BadFileDescriptor)?;
        self.events
            .get_mut(eventfd_id)
            .ok_or(FdError::BadFileDescriptor)?
            .write(value)?;
        Ok(EVENTFD_VALUE_BYTES)
    }

    // readable 是 文件描述符层 的辅助函数，负责 readable 相关的状态更新或结果计算。
    pub fn readable(&self, description: OpenFileDescription) -> Result<bool, FdError> {
        if !description.readable() {
            return Ok(false);
        }
        let eventfd_id = description.eventfd_id().ok_or(FdError::BadFileDescriptor)?;
        self.events
            .get(eventfd_id)
            .ok_or(FdError::BadFileDescriptor)
            .map(EventFd::readable)
    }

    // writable 是 文件描述符层 的辅助函数，负责 writable 相关的状态更新或结果计算。
    pub fn writable(&self, description: OpenFileDescription) -> Result<bool, FdError> {
        if !description.writable() {
            return Ok(false);
        }
        let eventfd_id = description.eventfd_id().ok_or(FdError::BadFileDescriptor)?;
        self.events
            .get(eventfd_id)
            .ok_or(FdError::BadFileDescriptor)
            .map(EventFd::writable)
    }

    // 返回 free eventfd 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_eventfd(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.events.len() {
            if !self.events[index].used {
                return Some(index);
            }
            index += 1;
        }
        None
    }
}

// EventFd 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EventFd {
    used: bool,
    counter: u64,
    semaphore: bool,
}

// 集中实现 EventFd 的方法，确保字段不变量只在类型内部被维护。
impl EventFd {
    // 构造 文件描述符层 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            used: false,
            counter: 0,
            semaphore: false,
        }
    }

    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(counter: u64, semaphore: bool) -> Self {
        Self {
            used: true,
            counter,
            semaphore,
        }
    }

    // 返回 read 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn read(&mut self) -> Result<u64, FdError> {
        if !self.used {
            return Err(FdError::BadFileDescriptor);
        }
        if self.counter == 0 {
            return Err(FdError::WouldBlock);
        }
        if self.semaphore {
            self.counter -= 1;
            Ok(1)
        } else {
            let value = self.counter;
            self.counter = 0;
            Ok(value)
        }
    }

    // write 是 文件描述符层 的辅助函数，负责 write 相关的状态更新或结果计算。
    pub fn write(&mut self, value: u64) -> Result<(), FdError> {
        if !self.used {
            return Err(FdError::BadFileDescriptor);
        }
        if value > EVENTFD_COUNTER_MAX.saturating_sub(self.counter) {
            return Err(FdError::WouldBlock);
        }
        self.counter += value;
        Ok(())
    }

    // 返回 readable 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn readable(&self) -> bool {
        self.used && self.counter != 0
    }

    // 返回 writable 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn writable(&self) -> bool {
        self.used && self.counter < EVENTFD_COUNTER_MAX
    }
}
