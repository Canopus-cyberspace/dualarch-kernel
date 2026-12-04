use super::*;

// TIMERFD_VALUE_BYTES 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const TIMERFD_VALUE_BYTES: usize = 8;

// TimerFdTable 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimerFdTable {
    timers: [TimerFd; TIMERFD_TABLE_CAPACITY],
}

// 集中实现 TimerFdTable 的方法，确保字段不变量只在类型内部被维护。
impl TimerFdTable {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            timers: [TimerFd::empty(); TIMERFD_TABLE_CAPACITY],
        }
    }

    // reset 是 文件描述符层 的辅助函数，负责 reset 相关的状态更新或结果计算。
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    // create 是 文件描述符层 的辅助函数，负责 create 相关的状态更新或结果计算。
    pub fn create(
        &mut self,
        clock_id: usize,
        nonblocking: bool,
    ) -> Result<(usize, OpenFileDescription), FdError> {
        let timerfd_id = self.free_timerfd().ok_or(FdError::TableFull)?;
        self.timers[timerfd_id] = TimerFd::new(clock_id);
        Ok((
            timerfd_id,
            OpenFileDescription::timerfd(timerfd_id, nonblocking),
        ))
    }

    // release 是 文件描述符层 的辅助函数，负责 release 相关的状态更新或结果计算。
    pub fn release(&mut self, timerfd_id: usize) -> Result<(), FdError> {
        if timerfd_id >= self.timers.len() || !self.timers[timerfd_id].used {
            return Err(FdError::BadFileDescriptor);
        }
        self.timers[timerfd_id] = TimerFd::empty();
        Ok(())
    }

    // set_time 是 文件描述符层 的辅助函数，负责 set time 相关的状态更新或结果计算。
    pub fn set_time(
        &mut self,
        description: OpenFileDescription,
        now_micros: usize,
        flags: usize,
        initial_micros: usize,
        interval_micros: usize,
        absolute_flag: usize,
    ) -> Result<TimerFdSpec, FdError> {
        let timerfd_id = description.timerfd_id().ok_or(FdError::BadFileDescriptor)?;
        self.timers
            .get_mut(timerfd_id)
            .ok_or(FdError::BadFileDescriptor)?
            .set_time(
                now_micros,
                flags,
                initial_micros,
                interval_micros,
                absolute_flag,
            )
    }

    // spec 是 文件描述符层 的辅助函数，负责 spec 相关的状态更新或结果计算。
    pub fn spec(
        &self,
        description: OpenFileDescription,
        now_micros: usize,
    ) -> Result<TimerFdSpec, FdError> {
        let timerfd_id = description.timerfd_id().ok_or(FdError::BadFileDescriptor)?;
        self.timers
            .get(timerfd_id)
            .ok_or(FdError::BadFileDescriptor)?
            .spec(now_micros)
    }

    // read 是 文件描述符层 的辅助函数，负责 read 相关的状态更新或结果计算。
    pub fn read(
        &mut self,
        description: OpenFileDescription,
        now_micros: usize,
        out: &mut [u8],
    ) -> Result<usize, FdError> {
        if !description.readable() {
            return Err(FdError::BadFileDescriptor);
        }
        if out.len() < TIMERFD_VALUE_BYTES {
            return Err(FdError::InvalidOffset);
        }
        let timerfd_id = description.timerfd_id().ok_or(FdError::BadFileDescriptor)?;
        let expirations = self
            .timers
            .get_mut(timerfd_id)
            .ok_or(FdError::BadFileDescriptor)?
            .read_expirations(now_micros)?;
        out[..TIMERFD_VALUE_BYTES].copy_from_slice(&expirations.to_le_bytes());
        Ok(TIMERFD_VALUE_BYTES)
    }

    // readable 是 文件描述符层 的辅助函数，负责 readable 相关的状态更新或结果计算。
    pub fn readable(
        &self,
        description: OpenFileDescription,
        now_micros: usize,
    ) -> Result<bool, FdError> {
        if !description.readable() {
            return Ok(false);
        }
        let timerfd_id = description.timerfd_id().ok_or(FdError::BadFileDescriptor)?;
        self.timers
            .get(timerfd_id)
            .ok_or(FdError::BadFileDescriptor)
            .map(|timer| timer.readable(now_micros))
    }

    // next_deadline 是 文件描述符层 的辅助函数，负责 next deadline 相关的状态更新或结果计算。
    pub fn next_deadline(
        &self,
        description: OpenFileDescription,
        now_micros: usize,
    ) -> Result<Option<usize>, FdError> {
        let timerfd_id = description.timerfd_id().ok_or(FdError::BadFileDescriptor)?;
        self.timers
            .get(timerfd_id)
            .ok_or(FdError::BadFileDescriptor)?
            .next_deadline(now_micros)
    }

    // 返回 free timerfd 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_timerfd(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.timers.len() {
            if !self.timers[index].used {
                return Some(index);
            }
            index += 1;
        }
        None
    }
}

// TimerFdSpec 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimerFdSpec {
    interval_micros: usize,
    remaining_micros: usize,
}

// 集中实现 TimerFdSpec 的方法，确保字段不变量只在类型内部被维护。
impl TimerFdSpec {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(interval_micros: usize, remaining_micros: usize) -> Self {
        Self {
            interval_micros,
            remaining_micros,
        }
    }

    // 返回 interval micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn interval_micros(self) -> usize {
        self.interval_micros
    }

    // 返回 remaining micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn remaining_micros(self) -> usize {
        self.remaining_micros
    }
}

// TimerFd 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TimerFd {
    used: bool,
    clock_id: usize,
    deadline_micros: usize,
    interval_micros: usize,
}

// 集中实现 TimerFd 的方法，确保字段不变量只在类型内部被维护。
impl TimerFd {
    // 构造 文件描述符层 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            used: false,
            clock_id: 0,
            deadline_micros: 0,
            interval_micros: 0,
        }
    }

    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(clock_id: usize) -> Self {
        Self {
            used: true,
            clock_id,
            deadline_micros: 0,
            interval_micros: 0,
        }
    }

    // set_time 是 文件描述符层 的辅助函数，负责 set time 相关的状态更新或结果计算。
    pub fn set_time(
        &mut self,
        now_micros: usize,
        flags: usize,
        initial_micros: usize,
        interval_micros: usize,
        absolute_flag: usize,
    ) -> Result<TimerFdSpec, FdError> {
        if !self.used {
            return Err(FdError::BadFileDescriptor);
        }
        let previous = self.spec(now_micros)?;
        self.interval_micros = interval_micros;
        self.deadline_micros = if initial_micros == 0 {
            0
        } else if flags & absolute_flag != 0 {
            initial_micros
        } else {
            now_micros
                .checked_add(initial_micros)
                .ok_or(FdError::InvalidOffset)?
        };
        Ok(previous)
    }

    // spec 是 文件描述符层 的辅助函数，负责 spec 相关的状态更新或结果计算。
    pub fn spec(&self, now_micros: usize) -> Result<TimerFdSpec, FdError> {
        if !self.used {
            return Err(FdError::BadFileDescriptor);
        }
        Ok(TimerFdSpec::new(
            self.interval_micros,
            self.remaining_micros(now_micros),
        ))
    }

    // 读取 expirations，并在结果进入文件描述符层前完成边界和格式检查。
    pub fn read_expirations(&mut self, now_micros: usize) -> Result<u64, FdError> {
        if !self.used {
            return Err(FdError::BadFileDescriptor);
        }
        let expirations = self.expirations(now_micros);
        if expirations == 0 {
            return Err(FdError::WouldBlock);
        }
        if self.interval_micros == 0 {
            self.deadline_micros = 0;
        } else {
            let elapsed = (expirations as usize)
                .checked_mul(self.interval_micros)
                .ok_or(FdError::InvalidOffset)?;
            self.deadline_micros = self
                .deadline_micros
                .checked_add(elapsed)
                .ok_or(FdError::InvalidOffset)?;
        }
        Ok(expirations)
    }

    // readable 是 文件描述符层 的辅助函数，负责 readable 相关的状态更新或结果计算。
    pub fn readable(&self, now_micros: usize) -> bool {
        self.used && self.expirations(now_micros) != 0
    }

    // next_deadline 是 文件描述符层 的辅助函数，负责 next deadline 相关的状态更新或结果计算。
    pub fn next_deadline(&self, now_micros: usize) -> Result<Option<usize>, FdError> {
        if !self.used {
            return Err(FdError::BadFileDescriptor);
        }
        if self.deadline_micros == 0 || self.deadline_micros <= now_micros {
            Ok(None)
        } else {
            Ok(Some(self.deadline_micros))
        }
    }

    // expirations 是 文件描述符层 的辅助函数，负责 expirations 相关的状态更新或结果计算。
    fn expirations(&self, now_micros: usize) -> u64 {
        if !self.used || self.deadline_micros == 0 || now_micros < self.deadline_micros {
            return 0;
        }
        if self.interval_micros == 0 {
            return 1;
        }
        1 + ((now_micros - self.deadline_micros) / self.interval_micros) as u64
    }

    // remaining_micros 是 文件描述符层 的辅助函数，负责 remaining micros 相关的状态更新或结果计算。
    fn remaining_micros(&self, now_micros: usize) -> usize {
        if self.deadline_micros == 0 {
            return 0;
        }
        if now_micros < self.deadline_micros {
            return self.deadline_micros - now_micros;
        }
        if self.interval_micros == 0 {
            return 0;
        }
        let elapsed = now_micros - self.deadline_micros;
        let remainder = elapsed % self.interval_micros;
        if remainder == 0 {
            self.interval_micros
        } else {
            self.interval_micros - remainder
        }
    }
}
