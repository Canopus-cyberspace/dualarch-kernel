use super::*;

// EpollEvent 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpollEvent {
    events: u32,
    data: u64,
}

// 集中实现 EpollEvent 的方法，确保字段不变量只在类型内部被维护。
impl EpollEvent {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(events: u32, data: u64) -> Self {
        Self { events, data }
    }

    // 返回 events 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn events(self) -> u32 {
        self.events
    }

    // 返回 data 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn data(self) -> u64 {
        self.data
    }

    // 构造 with events 对应值，并在入口处建立字段之间的不变量。
    pub const fn with_events(self, events: u32) -> Self {
        Self {
            events,
            data: self.data,
        }
    }
}

// EpollInterest 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpollInterest {
    fd: usize,
    event: EpollEvent,
    disabled: bool,
}

// 集中实现 EpollInterest 的方法，确保字段不变量只在类型内部被维护。
impl EpollInterest {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(fd: usize, event: EpollEvent) -> Self {
        Self {
            fd,
            event,
            disabled: false,
        }
    }

    // 返回 fd 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn fd(self) -> usize {
        self.fd
    }

    // 返回 event 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn event(self) -> EpollEvent {
        self.event
    }

    // 返回 disabled 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn disabled(self) -> bool {
        self.disabled
    }

    // 返回 disable 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn disable(self) -> Self {
        Self {
            fd: self.fd,
            event: self.event,
            disabled: true,
        }
    }
}

// EpollTable 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpollTable {
    epolls: [Epoll; EPOLL_TABLE_CAPACITY],
}

// 集中实现 EpollTable 的方法，确保字段不变量只在类型内部被维护。
impl EpollTable {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            epolls: [Epoll::empty(); EPOLL_TABLE_CAPACITY],
        }
    }

    // reset 是 文件描述符层 的辅助函数，负责 reset 相关的状态更新或结果计算。
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    // 返回 create 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn create(&mut self) -> Result<(usize, OpenFileDescription), FdError> {
        let epoll_id = self.free_epoll().ok_or(FdError::TableFull)?;
        self.epolls[epoll_id] = Epoll::new();
        Ok((epoll_id, OpenFileDescription::epoll(epoll_id)))
    }

    // release 是 文件描述符层 的辅助函数，负责 release 相关的状态更新或结果计算。
    pub fn release(&mut self, epoll_id: usize) -> Result<(), FdError> {
        if epoll_id >= self.epolls.len() || !self.epolls[epoll_id].used {
            return Err(FdError::BadFileDescriptor);
        }
        self.epolls[epoll_id] = Epoll::empty();
        Ok(())
    }

    // add 是 文件描述符层 的辅助函数，负责 add 相关的状态更新或结果计算。
    pub fn add(
        &mut self,
        description: OpenFileDescription,
        fd: usize,
        event: EpollEvent,
    ) -> Result<(), FdError> {
        let epoll_id = description.epoll_id().ok_or(FdError::InvalidOffset)?;
        self.epolls
            .get_mut(epoll_id)
            .ok_or(FdError::BadFileDescriptor)?
            .add(fd, event)
    }

    // modify 是 文件描述符层 的辅助函数，负责 modify 相关的状态更新或结果计算。
    pub fn modify(
        &mut self,
        description: OpenFileDescription,
        fd: usize,
        event: EpollEvent,
    ) -> Result<(), FdError> {
        let epoll_id = description.epoll_id().ok_or(FdError::InvalidOffset)?;
        self.epolls
            .get_mut(epoll_id)
            .ok_or(FdError::BadFileDescriptor)?
            .modify(fd, event)
    }

    // delete 是 文件描述符层 的辅助函数，负责 delete 相关的状态更新或结果计算。
    pub fn delete(&mut self, description: OpenFileDescription, fd: usize) -> Result<(), FdError> {
        let epoll_id = description.epoll_id().ok_or(FdError::InvalidOffset)?;
        self.epolls
            .get_mut(epoll_id)
            .ok_or(FdError::BadFileDescriptor)?
            .delete(fd)
    }

    // interest_at 是 文件描述符层 的辅助函数，负责 interest at 相关的状态更新或结果计算。
    pub fn interest_at(
        &self,
        description: OpenFileDescription,
        index: usize,
    ) -> Result<Option<EpollInterest>, FdError> {
        if index >= EPOLL_INTEREST_CAPACITY {
            return Ok(None);
        }
        let epoll_id = description.epoll_id().ok_or(FdError::InvalidOffset)?;
        self.epolls
            .get(epoll_id)
            .ok_or(FdError::BadFileDescriptor)?
            .interest_at(index)
    }

    // disable_interest_at 是 文件描述符层 的辅助函数，负责 disable interest at 相关的状态更新或结果计算。
    pub fn disable_interest_at(
        &mut self,
        description: OpenFileDescription,
        index: usize,
    ) -> Result<(), FdError> {
        if index >= EPOLL_INTEREST_CAPACITY {
            return Err(FdError::InvalidOffset);
        }
        let epoll_id = description.epoll_id().ok_or(FdError::InvalidOffset)?;
        self.epolls
            .get_mut(epoll_id)
            .ok_or(FdError::BadFileDescriptor)?
            .disable_interest_at(index)
    }

    // 从当前状态中取出 fd from all，并恢复缓冲区或队列的不变量。
    pub fn remove_fd_from_all(&mut self, fd: usize) {
        let mut epoll_id = 0usize;
        while epoll_id < self.epolls.len() {
            if self.epolls[epoll_id].used {
                self.epolls[epoll_id].remove_fd(fd);
            }
            epoll_id += 1;
        }
    }

    // 返回 free epoll 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_epoll(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.epolls.len() {
            if !self.epolls[index].used {
                return Some(index);
            }
            index += 1;
        }
        None
    }
}

// Epoll 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Epoll {
    used: bool,
    interests: [Option<EpollInterest>; EPOLL_INTEREST_CAPACITY],
}

// 集中实现 Epoll 的方法，确保字段不变量只在类型内部被维护。
impl Epoll {
    // 构造 文件描述符层 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            used: false,
            interests: [None; EPOLL_INTEREST_CAPACITY],
        }
    }

    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            used: true,
            interests: [None; EPOLL_INTEREST_CAPACITY],
        }
    }

    // add 是 文件描述符层 的辅助函数，负责 add 相关的状态更新或结果计算。
    pub fn add(&mut self, fd: usize, event: EpollEvent) -> Result<(), FdError> {
        self.ensure_used()?;
        if self.find(fd).is_some() {
            return Err(FdError::Exists);
        }
        let slot = self.free_slot().ok_or(FdError::TableFull)?;
        self.interests[slot] = Some(EpollInterest::new(fd, event));
        Ok(())
    }

    // modify 是 文件描述符层 的辅助函数，负责 modify 相关的状态更新或结果计算。
    pub fn modify(&mut self, fd: usize, event: EpollEvent) -> Result<(), FdError> {
        self.ensure_used()?;
        let slot = self.find(fd).ok_or(FdError::NoEntry)?;
        self.interests[slot] = Some(EpollInterest::new(fd, event));
        Ok(())
    }

    // delete 是 文件描述符层 的辅助函数，负责 delete 相关的状态更新或结果计算。
    pub fn delete(&mut self, fd: usize) -> Result<(), FdError> {
        self.ensure_used()?;
        let slot = self.find(fd).ok_or(FdError::NoEntry)?;
        self.interests[slot] = None;
        Ok(())
    }

    // interest_at 是 文件描述符层 的辅助函数，负责 interest at 相关的状态更新或结果计算。
    pub fn interest_at(&self, index: usize) -> Result<Option<EpollInterest>, FdError> {
        self.ensure_used()?;
        Ok(self.interests[index])
    }

    // disable_interest_at 是 文件描述符层 的辅助函数，负责 disable interest at 相关的状态更新或结果计算。
    pub fn disable_interest_at(&mut self, index: usize) -> Result<(), FdError> {
        self.ensure_used()?;
        let interest = self.interests[index].ok_or(FdError::NoEntry)?;
        self.interests[index] = Some(interest.disable());
        Ok(())
    }

    // 从当前状态中取出 fd，并恢复缓冲区或队列的不变量。
    pub fn remove_fd(&mut self, fd: usize) {
        if let Some(slot) = self.find(fd) {
            self.interests[slot] = None;
        }
    }

    // 返回 ensure used 字段或派生状态，让调用方无需直接访问内部结构。
    fn ensure_used(&self) -> Result<(), FdError> {
        if self.used {
            Ok(())
        } else {
            Err(FdError::BadFileDescriptor)
        }
    }

    // find 是 文件描述符层 的辅助函数，负责 find 相关的状态更新或结果计算。
    fn find(&self, fd: usize) -> Option<usize> {
        let mut index = 0usize;
        while index < self.interests.len() {
            if let Some(interest) = self.interests[index] {
                if interest.fd() == fd {
                    return Some(index);
                }
            }
            index += 1;
        }
        None
    }

    // 返回 free slot 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_slot(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.interests.len() {
            if self.interests[index].is_none() {
                return Some(index);
            }
            index += 1;
        }
        None
    }
}
