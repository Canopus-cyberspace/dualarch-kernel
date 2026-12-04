use super::*;

// AIO_CONTEXT_CAPACITY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const AIO_CONTEXT_CAPACITY: usize = 16;
// AIO_EVENT_CAPACITY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const AIO_EVENT_CAPACITY: usize = 64;
// AIO_SUBMIT_MAX 固定长度或数量边界，相关检查统一引用这个约束。
const AIO_SUBMIT_MAX: usize = 64;
// AIO_CONTEXT_FIRST_ID 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const AIO_CONTEXT_FIRST_ID: usize = 0x1000;
// AIO_CONTEXT_ID_STEP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const AIO_CONTEXT_ID_STEP: usize = 0x10;
// AIO_CONTEXT_ID_NONE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const AIO_CONTEXT_ID_NONE: usize = 0;

// LINUX_IOCB_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_IOCB_SIZE: usize = 64;
// LINUX_IOEVENT_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_IOEVENT_SIZE: usize = 32;

// IOCB_CMD_PREAD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IOCB_CMD_PREAD: usize = 0;
// IOCB_CMD_PWRITE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IOCB_CMD_PWRITE: usize = 1;
// IOCB_CMD_FSYNC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IOCB_CMD_FSYNC: usize = 2;
// IOCB_CMD_FDSYNC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IOCB_CMD_FDSYNC: usize = 3;
// IOCB_CMD_NOOP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IOCB_CMD_NOOP: usize = 6;
// IOCB_CMD_PREADV 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IOCB_CMD_PREADV: usize = 7;
// IOCB_CMD_PWRITEV 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IOCB_CMD_PWRITEV: usize = 8;
// IOCB_FLAG_RESFD 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const IOCB_FLAG_RESFD: usize = 1;

// AIO_CONTEXTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static AIO_CONTEXTS: [AioContextSlot; AIO_CONTEXT_CAPACITY] =
    [const { AioContextSlot::empty() }; AIO_CONTEXT_CAPACITY];

// sys_io_setup 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_io_setup<W: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
) -> isize {
    let nr_events = frame.arg(0);
    let ctx_ptr = frame.arg(1);
    if nr_events == 0 {
        return SyscallError::Invalid.errno();
    }
    if ctx_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    match read_user_usize(memory, ctx_ptr) {
        Ok(0) => {}
        Ok(_) => return SyscallError::Invalid.errno(),
        Err(error) => return error.errno(),
    }

    let slot = match free_aio_context_slot() {
        Some(slot) => slot,
        None => return SyscallError::NoMemory.errno(),
    };
    let context_id = AIO_CONTEXT_FIRST_ID + slot * AIO_CONTEXT_ID_STEP;
    let max_events = min_usize(nr_events, AIO_EVENT_CAPACITY);
    AIO_CONTEXTS[slot].activate(context_id, max_events);
    if write_user_usize(memory, ctx_ptr, context_id).is_err() {
        AIO_CONTEXTS[slot].clear();
        return SyscallError::Fault.errno();
    }
    0
}

// sys_io_destroy 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_io_destroy(frame: SyscallFrame) -> isize {
    let slot = match aio_context_slot(frame.arg(0)) {
        Some(slot) => slot,
        None => return SyscallError::Invalid.errno(),
    };
    AIO_CONTEXTS[slot].clear();
    0
}

// sys_io_submit 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_io_submit<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    file_size_limit: u64,
) -> isize {
    let slot = match aio_context_slot(frame.arg(0)) {
        Some(slot) => slot,
        None => return SyscallError::Invalid.errno(),
    };
    let nr = frame.arg(1);
    let iocbpp = frame.arg(2);
    if nr > AIO_SUBMIT_MAX {
        return SyscallError::Invalid.errno();
    }
    if nr != 0 && iocbpp == 0 {
        return SyscallError::Fault.errno();
    }

    let mut submitted = 0usize;
    while submitted < nr {
        let iocb_ptr = match read_iocb_pointer(memory, iocbpp, submitted) {
            Ok(ptr) => ptr,
            Err(_) if submitted != 0 => return submitted as isize,
            Err(error) => return error.errno(),
        };
        let iocb = match read_iocb(memory, iocb_ptr) {
            Ok(iocb) => iocb,
            Err(_) if submitted != 0 => return submitted as isize,
            Err(error) => return error.errno(),
        };
        let res = execute_iocb(iocb, memory, vfs, file_size_limit);
        let event = AioEvent {
            data: iocb.data,
            obj: iocb_ptr,
            res: res as i64,
            res2: 0,
        };
        match AIO_CONTEXTS[slot].push_event(event) {
            Ok(()) => submitted += 1,
            Err(_) if submitted != 0 => return submitted as isize,
            Err(error) => return error.errno(),
        }
    }
    submitted as isize
}

// sys_io_cancel 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_io_cancel<R: UserMemoryReader>(frame: SyscallFrame, memory: &R) -> isize {
    if aio_context_slot(frame.arg(0)).is_none() {
        return SyscallError::Invalid.errno();
    }
    let iocb_ptr = frame.arg(1);
    if iocb_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if let Err(error) = read_iocb(memory, iocb_ptr) {
        return error.errno();
    }
    SyscallError::Invalid.errno()
}

// sys_io_getevents 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_io_getevents<W: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
) -> isize {
    io_getevents_common(
        frame.arg(0),
        frame.arg(1),
        frame.arg(2),
        frame.arg(3),
        frame.arg(4),
        memory,
    )
}

// sys_io_pgetevents 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_io_pgetevents<W: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
) -> isize {
    if let Err(error) = read_pselect6_signal_mask(memory, frame.arg(5)) {
        return error.errno();
    }
    io_getevents_common(
        frame.arg(0),
        frame.arg(1),
        frame.arg(2),
        frame.arg(3),
        frame.arg(4),
        memory,
    )
}

// io_getevents_common 是 系统调用兼容层 的辅助函数，负责 io getevents common 相关的状态更新或结果计算。
fn io_getevents_common<W: UserMemoryReader + UserMemoryWriter>(
    context_id: usize,
    min_nr: usize,
    nr: usize,
    events_ptr: usize,
    timeout_ptr: usize,
    memory: &W,
) -> isize {
    let slot = match aio_context_slot(context_id) {
        Some(slot) => slot,
        None => return SyscallError::Invalid.errno(),
    };
    if min_nr > nr {
        return SyscallError::Invalid.errno();
    }
    if nr != 0 && events_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if let Err(error) = read_optional_sleep_duration(memory, timeout_ptr) {
        return error.errno();
    }

    let mut copied = 0usize;
    while copied < nr {
        let event = match AIO_CONTEXTS[slot].pop_event() {
            Some(event) => event,
            None => break,
        };
        let target = match events_ptr.checked_add(copied * LINUX_IOEVENT_SIZE) {
            Some(target) => target,
            None => return SyscallError::Fault.errno(),
        };
        if write_io_event(memory, target, event).is_err() {
            return SyscallError::Fault.errno();
        }
        copied += 1;
    }
    copied as isize
}

// execute_iocb 是 系统调用兼容层 的辅助函数，负责 execute iocb 相关的状态更新或结果计算。
fn execute_iocb<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    iocb: AioIocb,
    memory: &R,
    vfs: &V,
    file_size_limit: u64,
) -> isize {
    if iocb.reqprio != 0 {
        return SyscallError::Invalid.errno();
    }
    if iocb.flags & !IOCB_FLAG_RESFD != 0 {
        return SyscallError::Invalid.errno();
    }
    if iocb.rw_flags != 0 {
        return SyscallError::NotSupported.errno();
    }
    if iocb.offset < 0 {
        return SyscallError::Invalid.errno();
    }
    let offset = iocb.offset as u64;
    match iocb.opcode {
        IOCB_CMD_PREAD => {
            match read_at_to_user_buffer(iocb.fd, offset, iocb.buffer, iocb.byte_len, memory, vfs) {
                Ok(read) => read as isize,
                Err(error) => error.errno(),
            }
        }
        IOCB_CMD_PWRITE => match write_at_from_user_buffer(
            iocb.fd,
            offset,
            iocb.buffer,
            iocb.byte_len,
            memory,
            vfs,
            file_size_limit,
        ) {
            Ok(written) => written as isize,
            Err(error) => error.errno(),
        },
        IOCB_CMD_FSYNC | IOCB_CMD_FDSYNC => match vfs.sync_fd(iocb.fd) {
            Ok(()) => 0,
            Err(error) => map_vfs_runtime_error(error).errno(),
        },
        IOCB_CMD_NOOP => 0,
        IOCB_CMD_PREADV => match copy_user_iovecs(memory, iocb.buffer, iocb.byte_len) {
            Ok(vectors) => match readv_at_to_user_buffers(iocb.fd, vectors, offset, memory, vfs) {
                Ok(read) => read as isize,
                Err(error) => error.errno(),
            },
            Err(error) => error.errno(),
        },
        IOCB_CMD_PWRITEV => match copy_user_iovecs(memory, iocb.buffer, iocb.byte_len) {
            Ok(vectors) => match writev_at_from_user_buffers(
                iocb.fd,
                vectors,
                offset,
                memory,
                vfs,
                file_size_limit,
            ) {
                Ok(written) => written as isize,
                Err(error) => error.errno(),
            },
            Err(error) => error.errno(),
        },
        _ => SyscallError::Invalid.errno(),
    }
}

// 读取 iocb pointer，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_iocb_pointer<R: UserMemoryReader>(
    memory: &R,
    iocbpp: usize,
    index: usize,
) -> Result<usize, SyscallError> {
    let pointer_address = iocbpp
        .checked_add(index * core::mem::size_of::<usize>())
        .ok_or(SyscallError::Fault)?;
    read_user_usize(memory, pointer_address).and_then(|ptr| {
        if ptr == 0 {
            Err(SyscallError::Fault)
        } else {
            Ok(ptr)
        }
    })
}

// AioIocb 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AioIocb {
    data: usize,
    rw_flags: usize,
    opcode: usize,
    reqprio: isize,
    fd: usize,
    buffer: usize,
    byte_len: usize,
    offset: i64,
    flags: usize,
}

// 读取 iocb，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_iocb<R: UserMemoryReader>(memory: &R, iocb_ptr: usize) -> Result<AioIocb, SyscallError> {
    let mut raw = [0u8; LINUX_IOCB_SIZE];
    copy_from_user(memory, iocb_ptr, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok(AioIocb {
        data: read_aio_usize_le(&raw, 0),
        rw_flags: read_u32_le(&raw, 12) as usize,
        opcode: read_u16_le(&raw, 16) as usize,
        reqprio: read_i16_le(&raw, 18) as isize,
        fd: read_u32_le(&raw, 20) as usize,
        buffer: read_aio_usize_le(&raw, 24),
        byte_len: read_aio_usize_le(&raw, 32),
        offset: read_i64_le(&raw, 40),
        flags: read_u32_le(&raw, 56) as usize,
    })
}

// AioEvent 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AioEvent {
    data: usize,
    obj: usize,
    res: i64,
    res2: i64,
}

// 写入 io event，同时集中处理短写、地址错误或输出失败。
fn write_io_event<W: UserMemoryWriter>(
    memory: &W,
    event_ptr: usize,
    event: AioEvent,
) -> Result<(), SyscallError> {
    let mut raw = [0u8; LINUX_IOEVENT_SIZE];
    put_usize(&mut raw, 0, event.data);
    put_usize(&mut raw, 8, event.obj);
    put_i64(&mut raw, 16, event.res);
    put_i64(&mut raw, 24, event.res2);
    copy_to_user(memory, event_ptr, &raw).map_err(|_| SyscallError::Fault)
}

// aio_context_slot 是 系统调用兼容层 的辅助函数，负责 aio context slot 相关的状态更新或结果计算。
fn aio_context_slot(context_id: usize) -> Option<usize> {
    let mut slot = 0usize;
    while slot < AIO_CONTEXT_CAPACITY {
        if AIO_CONTEXTS[slot].context_id.load(Ordering::Acquire) == context_id
            && context_id != AIO_CONTEXT_ID_NONE
        {
            return Some(slot);
        }
        slot += 1;
    }
    None
}

// 释放 aio context slot 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn free_aio_context_slot() -> Option<usize> {
    let mut slot = 0usize;
    while slot < AIO_CONTEXT_CAPACITY {
        if AIO_CONTEXTS[slot]
            .context_id
            .compare_exchange(
                AIO_CONTEXT_ID_NONE,
                usize::MAX,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            return Some(slot);
        }
        slot += 1;
    }
    None
}

// AioContextSlot 保存跨 trap、调度或用户态返回必须恢复的执行上下文。
struct AioContextSlot {
    context_id: AtomicUsize,
    max_events: AtomicUsize,
    head: AtomicUsize,
    tail: AtomicUsize,
    count: AtomicUsize,
    event_data: [AtomicUsize; AIO_EVENT_CAPACITY],
    event_obj: [AtomicUsize; AIO_EVENT_CAPACITY],
    event_res: [AtomicUsize; AIO_EVENT_CAPACITY],
    event_res2: [AtomicUsize; AIO_EVENT_CAPACITY],
}

// 集中实现 AioContextSlot 的方法，确保字段不变量只在类型内部被维护。
impl AioContextSlot {
    // 构造 系统调用兼容层 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            context_id: AtomicUsize::new(AIO_CONTEXT_ID_NONE),
            max_events: AtomicUsize::new(0),
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            count: AtomicUsize::new(0),
            event_data: [const { AtomicUsize::new(0) }; AIO_EVENT_CAPACITY],
            event_obj: [const { AtomicUsize::new(0) }; AIO_EVENT_CAPACITY],
            event_res: [const { AtomicUsize::new(0) }; AIO_EVENT_CAPACITY],
            event_res2: [const { AtomicUsize::new(0) }; AIO_EVENT_CAPACITY],
        }
    }

    // activate 是 系统调用兼容层 的辅助函数，负责 activate 相关的状态更新或结果计算。
    fn activate(&self, context_id: usize, max_events: usize) {
        self.max_events.store(max_events, Ordering::Release);
        self.head.store(0, Ordering::Release);
        self.tail.store(0, Ordering::Release);
        self.count.store(0, Ordering::Release);
        self.context_id.store(context_id, Ordering::Release);
    }

    // clear 是 系统调用兼容层 的辅助函数，负责 clear 相关的状态更新或结果计算。
    fn clear(&self) {
        self.context_id
            .store(AIO_CONTEXT_ID_NONE, Ordering::Release);
        self.max_events.store(0, Ordering::Release);
        self.head.store(0, Ordering::Release);
        self.tail.store(0, Ordering::Release);
        self.count.store(0, Ordering::Release);
    }

    // 把 event 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn push_event(&self, event: AioEvent) -> Result<(), SyscallError> {
        let count = self.count.load(Ordering::Acquire);
        let max_events = self.max_events.load(Ordering::Acquire);
        if count >= max_events {
            return Err(SyscallError::WouldBlock);
        }
        let tail = self.tail.load(Ordering::Acquire);
        self.event_data[tail].store(event.data, Ordering::Release);
        self.event_obj[tail].store(event.obj, Ordering::Release);
        self.event_res[tail].store(event.res as usize, Ordering::Release);
        self.event_res2[tail].store(event.res2 as usize, Ordering::Release);
        self.tail
            .store((tail + 1) % AIO_EVENT_CAPACITY, Ordering::Release);
        self.count.store(count + 1, Ordering::Release);
        Ok(())
    }

    // 返回 pop event 字段或派生状态，让调用方无需直接访问内部结构。
    fn pop_event(&self) -> Option<AioEvent> {
        let count = self.count.load(Ordering::Acquire);
        if count == 0 {
            return None;
        }
        let head = self.head.load(Ordering::Acquire);
        let event = AioEvent {
            data: self.event_data[head].load(Ordering::Acquire),
            obj: self.event_obj[head].load(Ordering::Acquire),
            res: self.event_res[head].load(Ordering::Acquire) as i64,
            res2: self.event_res2[head].load(Ordering::Acquire) as i64,
        };
        self.head
            .store((head + 1) % AIO_EVENT_CAPACITY, Ordering::Release);
        self.count.store(count - 1, Ordering::Release);
        Some(event)
    }
}

// 读取 u16 le，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_u16_le(raw: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([raw[offset], raw[offset + 1]])
}

// 读取 i16 le，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_i16_le(raw: &[u8], offset: usize) -> i16 {
    i16::from_le_bytes([raw[offset], raw[offset + 1]])
}

// 读取 u32 le，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_u32_le(raw: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
    ])
}

// 读取 i64 le，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_i64_le(raw: &[u8], offset: usize) -> i64 {
    i64::from_le_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
        raw[offset + 4],
        raw[offset + 5],
        raw[offset + 6],
        raw[offset + 7],
    ])
}

// 读取 aio usize le，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_aio_usize_le(raw: &[u8], offset: usize) -> usize {
    let mut bytes = [0u8; core::mem::size_of::<usize>()];
    bytes.copy_from_slice(&raw[offset..offset + core::mem::size_of::<usize>()]);
    usize::from_le_bytes(bytes)
}

// put_usize 是 系统调用兼容层 的辅助函数，负责 put usize 相关的状态更新或结果计算。
fn put_usize(raw: &mut [u8], offset: usize, value: usize) {
    raw[offset..offset + core::mem::size_of::<usize>()].copy_from_slice(&value.to_le_bytes());
}

// put_i64 是 系统调用兼容层 的辅助函数，负责 put i64 相关的状态更新或结果计算。
fn put_i64(raw: &mut [u8], offset: usize, value: i64) {
    raw[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

// 引入 tests 子模块，将tests 相关逻辑从当前入口拆开。
#[cfg(test)]
mod tests {
    use super::*;

    // aio_context_queue_preserves_event_order 是 系统调用兼容层 的辅助函数，负责 aio context queue preserves event order 相关的状态更新或结果计算。
    #[test]
    fn aio_context_queue_preserves_event_order() {
        AIO_CONTEXTS[0].activate(AIO_CONTEXT_FIRST_ID, 2);
        AIO_CONTEXTS[0]
            .push_event(AioEvent {
                data: 1,
                obj: 2,
                res: 3,
                res2: 4,
            })
            .unwrap();
        AIO_CONTEXTS[0]
            .push_event(AioEvent {
                data: 5,
                obj: 6,
                res: -7,
                res2: 8,
            })
            .unwrap();
        assert_eq!(
            AIO_CONTEXTS[0].push_event(AioEvent {
                data: 9,
                obj: 10,
                res: 11,
                res2: 12,
            }),
            Err(SyscallError::WouldBlock)
        );
        assert_eq!(
            AIO_CONTEXTS[0].pop_event(),
            Some(AioEvent {
                data: 1,
                obj: 2,
                res: 3,
                res2: 4,
            })
        );
        assert_eq!(
            AIO_CONTEXTS[0].pop_event(),
            Some(AioEvent {
                data: 5,
                obj: 6,
                res: -7,
                res2: 8,
            })
        );
        assert_eq!(AIO_CONTEXTS[0].pop_event(), None);
        AIO_CONTEXTS[0].clear();
    }
}
