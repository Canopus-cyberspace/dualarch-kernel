use super::*;

// SIGNALFD_SIGINFO_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub const SIGNALFD_SIGINFO_SIZE: usize = 128;
// CLD_EXITED 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CLD_EXITED: i32 = 1;
// CLD_KILLED 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CLD_KILLED: i32 = 2;

// SignalFdTable 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignalFdTable {
    signals: [SignalFd; SIGNALFD_TABLE_CAPACITY],
}

// 集中实现 SignalFdTable 的方法，确保字段不变量只在类型内部被维护。
impl SignalFdTable {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            signals: [SignalFd::empty(); SIGNALFD_TABLE_CAPACITY],
        }
    }

    // reset 是 文件描述符层 的辅助函数，负责 reset 相关的状态更新或结果计算。
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    // create 是 文件描述符层 的辅助函数，负责 create 相关的状态更新或结果计算。
    pub fn create(
        &mut self,
        mask: usize,
        nonblocking: bool,
    ) -> Result<(usize, OpenFileDescription), FdError> {
        let signalfd_id = self.free_signalfd().ok_or(FdError::TableFull)?;
        self.signals[signalfd_id] = SignalFd::new(mask);
        Ok((
            signalfd_id,
            OpenFileDescription::signalfd(signalfd_id, nonblocking),
        ))
    }

    // update 是 文件描述符层 的辅助函数，负责 update 相关的状态更新或结果计算。
    pub fn update(&mut self, description: OpenFileDescription, mask: usize) -> Result<(), FdError> {
        let signalfd_id = description.signalfd_id().ok_or(FdError::InvalidOffset)?;
        self.signals
            .get_mut(signalfd_id)
            .ok_or(FdError::BadFileDescriptor)?
            .update(mask)
    }

    // release 是 文件描述符层 的辅助函数，负责 release 相关的状态更新或结果计算。
    pub fn release(&mut self, signalfd_id: usize) -> Result<(), FdError> {
        if signalfd_id >= self.signals.len() || !self.signals[signalfd_id].used {
            return Err(FdError::BadFileDescriptor);
        }
        self.signals[signalfd_id] = SignalFd::empty();
        Ok(())
    }

    // 维护 mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub fn mask(&self, description: OpenFileDescription) -> Result<usize, FdError> {
        let signalfd_id = description
            .signalfd_id()
            .ok_or(FdError::BadFileDescriptor)?;
        self.signals
            .get(signalfd_id)
            .ok_or(FdError::BadFileDescriptor)?
            .mask()
    }

    // readable 是 文件描述符层 的辅助函数，负责 readable 相关的状态更新或结果计算。
    pub fn readable(
        &self,
        description: OpenFileDescription,
        pending_mask: usize,
    ) -> Result<bool, FdError> {
        Ok(self.mask(description)? & pending_mask != 0)
    }

    // 写入 record，同时集中处理短写、地址错误或输出失败。
    pub fn write_record(
        &self,
        description: OpenFileDescription,
        record: SignalFdRecord,
        out: &mut [u8],
    ) -> Result<usize, FdError> {
        let _ = self.mask(description)?;
        if out.len() < SIGNALFD_SIGINFO_SIZE {
            return Err(FdError::InvalidOffset);
        }
        record.encode(&mut out[..SIGNALFD_SIGINFO_SIZE]);
        Ok(SIGNALFD_SIGINFO_SIZE)
    }

    // 返回 free signalfd 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_signalfd(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.signals.len() {
            if !self.signals[index].used {
                return Some(index);
            }
            index += 1;
        }
        None
    }
}

// SignalFd 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SignalFd {
    used: bool,
    mask: usize,
}

// 集中实现 SignalFd 的方法，确保字段不变量只在类型内部被维护。
impl SignalFd {
    // 构造 文件描述符层 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            used: false,
            mask: 0,
        }
    }

    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(mask: usize) -> Self {
        Self { used: true, mask }
    }

    // update 是 文件描述符层 的辅助函数，负责 update 相关的状态更新或结果计算。
    pub fn update(&mut self, mask: usize) -> Result<(), FdError> {
        if !self.used {
            return Err(FdError::BadFileDescriptor);
        }
        self.mask = mask;
        Ok(())
    }

    // 返回 mask 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn mask(self) -> Result<usize, FdError> {
        if self.used {
            Ok(self.mask)
        } else {
            Err(FdError::BadFileDescriptor)
        }
    }
}

// SignalFdRecord 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignalFdRecord {
    signal: u32,
    code: i32,
    pid: u32,
    uid: u32,
    status: i32,
    value: usize,
}

// 集中实现 SignalFdRecord 的方法，确保字段不变量只在类型内部被维护。
impl SignalFdRecord {
    // 维护 signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub const fn signal(signal: usize) -> Self {
        Self {
            signal: signal as u32,
            code: 0,
            pid: 0,
            uid: 0,
            status: 0,
            value: 0,
        }
    }

    // child 是 文件描述符层 的辅助函数，负责 child 相关的状态更新或结果计算。
    pub const fn child(signal: usize, pid: usize, uid: u32, status: i32, killed: bool) -> Self {
        Self {
            signal: signal as u32,
            code: if killed { CLD_KILLED } else { CLD_EXITED },
            pid: pid as u32,
            uid,
            status,
            value: 0,
        }
    }

    // queued 是 文件描述符层 的辅助函数，负责 queued 相关的状态更新或结果计算。
    pub const fn queued(
        signal: usize,
        code: i32,
        pid: usize,
        uid: usize,
        value: usize,
        status: i32,
    ) -> Self {
        Self {
            signal: signal as u32,
            code,
            pid: pid as u32,
            uid: uid as u32,
            status,
            value,
        }
    }

    // 把 encode 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
    fn encode(self, out: &mut [u8]) {
        out.fill(0);
        put_u32(out, 0, self.signal);
        put_i32(out, 8, self.code);
        put_u32(out, 12, self.pid);
        put_u32(out, 16, self.uid);
        put_i32(out, 40, self.status);
        put_i32(out, 44, self.value as i32);
        put_u64(out, 48, self.value as u64);
    }
}

// put_u32 是 文件描述符层 的辅助函数，负责 put u32 相关的状态更新或结果计算。
fn put_u32(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

// put_i32 是 文件描述符层 的辅助函数，负责 put i32 相关的状态更新或结果计算。
fn put_i32(out: &mut [u8], offset: usize, value: i32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

// put_u64 是 文件描述符层 的辅助函数，负责 put u64 相关的状态更新或结果计算。
fn put_u64(out: &mut [u8], offset: usize, value: u64) {
    out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
