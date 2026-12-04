use super::*;

// MSG_QUEUE_CAPACITY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_QUEUE_CAPACITY: usize = 16;
// MSG_QUEUE_MESSAGES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_QUEUE_MESSAGES: usize = 16;
// MSG_TEXT_MAX 固定长度或数量边界，相关检查统一引用这个约束。
const MSG_TEXT_MAX: usize = 1024;
// MSG_TEXT_STORAGE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_TEXT_STORAGE: usize = MSG_QUEUE_MESSAGES * MSG_TEXT_MAX;
// MSG_DEFAULT_QBYTES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_DEFAULT_QBYTES: usize = 16 * 1024;
// MSG_PRIVATE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_PRIVATE: usize = 0;
// MSG_FIRST_ID 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_FIRST_ID: usize = 1;
// MSG_ID_SEQUENCE_MULTIPLIER 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_ID_SEQUENCE_MULTIPLIER: usize = MSG_QUEUE_CAPACITY;
// IPC_SEQUENCE_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const IPC_SEQUENCE_MASK: usize = 0xffff;

// IPC_CREAT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IPC_CREAT: usize = 0o1000;
// IPC_EXCL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IPC_EXCL: usize = 0o2000;
// IPC_NOWAIT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IPC_NOWAIT: usize = 0o4000;
// MSG_NOERROR 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_NOERROR: usize = 0o10000;
// MSG_EXCEPT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_EXCEPT: usize = 0o20000;
// MSG_COPY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_COPY: usize = 0o40000;
// MSG_SUPPORTED_RCV_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const MSG_SUPPORTED_RCV_FLAGS: usize = IPC_NOWAIT | MSG_NOERROR | MSG_EXCEPT | MSG_COPY;
// MSG_SUPPORTED_SND_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const MSG_SUPPORTED_SND_FLAGS: usize = IPC_NOWAIT;

// IPC_RMID 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IPC_RMID: usize = 0;
// IPC_SET 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IPC_SET: usize = 1;
// IPC_STAT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IPC_STAT: usize = 2;
// IPC_INFO 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IPC_INFO: usize = 3;
// MSG_STAT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_STAT: usize = 11;
// MSG_INFO 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_INFO: usize = 12;

// IPC_PERM_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const IPC_PERM_SIZE: usize = 48;
// MSGID_DS_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const MSGID_DS_SIZE: usize = 120;

// MSG_QUEUES 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static MSG_QUEUES: [MsgQueueSlot; MSG_QUEUE_CAPACITY] =
    [const { MsgQueueSlot::empty() }; MSG_QUEUE_CAPACITY];

// sys_msgget 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_msgget(frame: SyscallFrame) -> isize {
    let key = frame.arg(0);
    let flags = frame.arg(1);
    if key != MSG_PRIVATE {
        if let Some(index) = find_queue_by_key(key) {
            if flags & (IPC_CREAT | IPC_EXCL) == (IPC_CREAT | IPC_EXCL) {
                return SyscallError::Exists.errno();
            }
            return queue_id(index) as isize;
        }
        if flags & IPC_CREAT == 0 {
            return SyscallError::NoEntry.errno();
        }
    }

    let index = match free_queue_slot() {
        Some(index) => index,
        None => return SyscallError::NoSpace.errno(),
    };
    MSG_QUEUES[index].activate(key, flags & FILE_MODE_BITS);
    queue_id(index) as isize
}

// sys_msgsnd 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_msgsnd<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> SyscallOutcome {
    let queue = match queue_index(frame.arg(0)) {
        Some(index) => index,
        None => return SyscallOutcome::Return(SyscallError::Invalid.errno()),
    };
    let msg_ptr = frame.arg(1);
    let msg_len = frame.arg(2);
    let flags = frame.arg(3);
    if flags & !MSG_SUPPORTED_SND_FLAGS != 0 {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    if msg_ptr == 0 {
        return SyscallOutcome::Return(SyscallError::Fault.errno());
    }
    if msg_len > MSG_TEXT_MAX {
        return SyscallOutcome::Return(SyscallError::MessageTooLong.errno());
    }
    let msg_type = match read_user_i64(memory, msg_ptr) {
        Ok(value) if value > 0 => value as usize,
        Ok(_) => return SyscallOutcome::Return(SyscallError::Invalid.errno()),
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let text_ptr = match msg_ptr.checked_add(core::mem::size_of::<isize>()) {
        Some(ptr) => ptr,
        None => return SyscallOutcome::Return(SyscallError::Fault.errno()),
    };
    let mut text = [0u8; MSG_TEXT_MAX];
    if msg_len != 0 && copy_from_user(memory, text_ptr, &mut text[..msg_len]).is_err() {
        return SyscallOutcome::Return(SyscallError::Fault.errno());
    }

    match MSG_QUEUES[queue].push_message(msg_type, &text[..msg_len], current_pid.value()) {
        Ok(()) => {
            let _ = scheduler::wake_sysv_message_queue_readable_waiters(queue);
            SyscallOutcome::Return(0)
        }
        Err(SyscallError::WouldBlock) if flags & IPC_NOWAIT == 0 => {
            sysv_msg_wait(current_pid, frame, queue, SysvMsgWaitDirection::Writable)
        }
        Err(error) => SyscallOutcome::Return(error.errno()),
    }
}

// sys_msgrcv 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_msgrcv<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    current_pid: Pid,
) -> SyscallOutcome {
    let queue = match queue_index(frame.arg(0)) {
        Some(index) => index,
        None => return SyscallOutcome::Return(SyscallError::Invalid.errno()),
    };
    let msg_ptr = frame.arg(1);
    let max_len = frame.arg(2);
    let msg_type = frame.arg(3) as isize;
    let flags = frame.arg(4);
    if flags & !MSG_SUPPORTED_RCV_FLAGS != 0 {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    if msg_ptr == 0 {
        return SyscallOutcome::Return(SyscallError::Fault.errno());
    }
    let selection = match MSG_QUEUES[queue].select_message(msg_type, flags) {
        Some(selection) => selection,
        None if flags & (IPC_NOWAIT | MSG_COPY) == 0 => {
            return sysv_msg_wait(current_pid, frame, queue, SysvMsgWaitDirection::Readable);
        }
        None => return SyscallOutcome::Return(SyscallError::NoMessage.errno()),
    };
    if selection.len > max_len && flags & MSG_NOERROR == 0 {
        return SyscallOutcome::Return(SyscallError::MessageTooLong.errno());
    }

    let copy_len = min_usize(selection.len, max_len);
    if write_user_i64(memory, msg_ptr, selection.message_type as i64).is_err() {
        return SyscallOutcome::Return(SyscallError::Fault.errno());
    }
    let text_ptr = match msg_ptr.checked_add(core::mem::size_of::<isize>()) {
        Some(ptr) => ptr,
        None => return SyscallOutcome::Return(SyscallError::Fault.errno()),
    };
    if copy_len != 0 {
        let mut text = [0u8; MSG_TEXT_MAX];
        MSG_QUEUES[queue].load_message_text(selection.slot, &mut text[..copy_len]);
        if copy_to_user(memory, text_ptr, &text[..copy_len]).is_err() {
            return SyscallOutcome::Return(SyscallError::Fault.errno());
        }
    }
    if flags & MSG_COPY == 0 {
        MSG_QUEUES[queue].remove_message(selection.slot, current_pid.value());
        let _ = scheduler::wake_sysv_message_queue_writable_waiters(queue);
    }
    SyscallOutcome::Return(copy_len as isize)
}

// sys_msgctl 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_msgctl<W: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
) -> isize {
    let id = frame.arg(0);
    let command = frame.arg(1);
    let buf = frame.arg(2);
    match command {
        IPC_RMID => match queue_index(id) {
            Some(index) => {
                MSG_QUEUES[index].clear();
                let _ = scheduler::wake_sysv_message_queue_readable_waiters(index);
                let _ = scheduler::wake_sysv_message_queue_writable_waiters(index);
                0
            }
            None => SyscallError::Invalid.errno(),
        },
        IPC_STAT => {
            let index = match queue_index(id) {
                Some(index) => index,
                None => return SyscallError::Invalid.errno(),
            };
            write_msgid_ds(memory, buf, index)
        }
        IPC_SET => {
            let index = match queue_index(id) {
                Some(index) => index,
                None => return SyscallError::Invalid.errno(),
            };
            let mode = match read_msg_perm_mode(memory, buf) {
                Ok(mode) => mode,
                Err(error) => return error.errno(),
            };
            MSG_QUEUES[index]
                .mode
                .store(mode & FILE_MODE_BITS, Ordering::Release);
            MSG_QUEUES[index]
                .change_time
                .store(current_monotonic_micros(), Ordering::Release);
            0
        }
        IPC_INFO | MSG_INFO => write_msginfo(memory, buf),
        MSG_STAT => {
            if id >= MSG_QUEUE_CAPACITY || MSG_QUEUES[id].active.load(Ordering::Acquire) != 1 {
                return SyscallError::Invalid.errno();
            }
            let ret = queue_id(id) as isize;
            let write = write_msgid_ds(memory, buf, id);
            if write == 0 {
                ret
            } else {
                write
            }
        }
        _ => SyscallError::Invalid.errno(),
    }
}

// SysvMsgWaitDirection 列出系统调用兼容层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SysvMsgWaitDirection {
    Readable,
    Writable,
}

// sysv_msg_wait 是 系统调用兼容层 的辅助函数，负责 sysv msg wait 相关的状态更新或结果计算。
fn sysv_msg_wait(
    current_pid: Pid,
    frame: SyscallFrame,
    queue: usize,
    direction: SysvMsgWaitDirection,
) -> SyscallOutcome {
    let channel = match direction {
        SysvMsgWaitDirection::Readable => {
            scheduler::WaitChannel::sysv_message_queue_readable(queue)
        }
        SysvMsgWaitDirection::Writable => {
            scheduler::WaitChannel::sysv_message_queue_writable(queue)
        }
    };
    SyscallOutcome::Blocked(SyscallBlock::fd_wait(current_pid, frame, channel, 0))
}

// MessageSelection 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MessageSelection {
    slot: usize,
    message_type: usize,
    len: usize,
}

// MsgQueueSlot 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
struct MsgQueueSlot {
    active: AtomicUsize,
    sequence: AtomicUsize,
    key: AtomicUsize,
    mode: AtomicUsize,
    qbytes: AtomicUsize,
    qnum: AtomicUsize,
    cbytes: AtomicUsize,
    last_send_pid: AtomicUsize,
    last_recv_pid: AtomicUsize,
    send_time: AtomicUsize,
    recv_time: AtomicUsize,
    change_time: AtomicUsize,
    message_used: [AtomicUsize; MSG_QUEUE_MESSAGES],
    message_type: [AtomicUsize; MSG_QUEUE_MESSAGES],
    message_len: [AtomicUsize; MSG_QUEUE_MESSAGES],
    message_text: [AtomicUsize; MSG_TEXT_STORAGE],
}

// 集中实现 MsgQueueSlot 的方法，确保字段不变量只在类型内部被维护。
impl MsgQueueSlot {
    // 构造 系统调用兼容层 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            active: AtomicUsize::new(0),
            sequence: AtomicUsize::new(0),
            key: AtomicUsize::new(0),
            mode: AtomicUsize::new(0),
            qbytes: AtomicUsize::new(MSG_DEFAULT_QBYTES),
            qnum: AtomicUsize::new(0),
            cbytes: AtomicUsize::new(0),
            last_send_pid: AtomicUsize::new(0),
            last_recv_pid: AtomicUsize::new(0),
            send_time: AtomicUsize::new(0),
            recv_time: AtomicUsize::new(0),
            change_time: AtomicUsize::new(0),
            message_used: [const { AtomicUsize::new(0) }; MSG_QUEUE_MESSAGES],
            message_type: [const { AtomicUsize::new(0) }; MSG_QUEUE_MESSAGES],
            message_len: [const { AtomicUsize::new(0) }; MSG_QUEUE_MESSAGES],
            message_text: [const { AtomicUsize::new(0) }; MSG_TEXT_STORAGE],
        }
    }

    // activate 是 系统调用兼容层 的辅助函数，负责 activate 相关的状态更新或结果计算。
    fn activate(&self, key: usize, mode: usize) {
        self.key.store(key, Ordering::Release);
        self.mode.store(mode, Ordering::Release);
        self.qbytes.store(MSG_DEFAULT_QBYTES, Ordering::Release);
        self.qnum.store(0, Ordering::Release);
        self.cbytes.store(0, Ordering::Release);
        self.last_send_pid.store(0, Ordering::Release);
        self.last_recv_pid.store(0, Ordering::Release);
        self.send_time.store(0, Ordering::Release);
        self.recv_time.store(0, Ordering::Release);
        self.change_time
            .store(current_monotonic_micros(), Ordering::Release);
        let mut slot = 0usize;
        while slot < MSG_QUEUE_MESSAGES {
            self.message_used[slot].store(0, Ordering::Release);
            self.message_len[slot].store(0, Ordering::Release);
            slot += 1;
        }
        self.active.store(1, Ordering::Release);
    }

    // clear 是 系统调用兼容层 的辅助函数，负责 clear 相关的状态更新或结果计算。
    fn clear(&self) {
        self.advance_sequence();
        self.qnum.store(0, Ordering::Release);
        self.cbytes.store(0, Ordering::Release);
        let mut slot = 0usize;
        while slot < MSG_QUEUE_MESSAGES {
            self.message_used[slot].store(0, Ordering::Release);
            self.message_len[slot].store(0, Ordering::Release);
            slot += 1;
        }
        self.active.store(0, Ordering::Release);
    }

    // 返回 sequence 字段或派生状态，让调用方无需直接访问内部结构。
    fn sequence(&self) -> usize {
        self.sequence.load(Ordering::Acquire)
    }

    // advance_sequence 是 系统调用兼容层 的辅助函数，负责 advance sequence 相关的状态更新或结果计算。
    fn advance_sequence(&self) {
        let next = (self.sequence.load(Ordering::Acquire) + 1) & IPC_SEQUENCE_MASK;
        self.sequence.store(next, Ordering::Release);
    }

    // 把 message 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn push_message(
        &self,
        message_type: usize,
        text: &[u8],
        pid: usize,
    ) -> Result<(), SyscallError> {
        let current_bytes = self.cbytes.load(Ordering::Acquire);
        if current_bytes.saturating_add(text.len()) > self.qbytes.load(Ordering::Acquire) {
            return Err(SyscallError::WouldBlock);
        }
        let slot = match self.free_message_slot() {
            Some(slot) => slot,
            None => return Err(SyscallError::WouldBlock),
        };
        self.message_type[slot].store(message_type, Ordering::Release);
        self.store_message_text(slot, text);
        self.message_len[slot].store(text.len(), Ordering::Release);
        self.message_used[slot].store(1, Ordering::Release);
        self.qnum
            .store(self.qnum.load(Ordering::Acquire) + 1, Ordering::Release);
        self.cbytes
            .store(current_bytes + text.len(), Ordering::Release);
        self.last_send_pid.store(pid, Ordering::Release);
        self.send_time
            .store(current_monotonic_micros(), Ordering::Release);
        Ok(())
    }

    // 返回 free message slot 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_message_slot(&self) -> Option<usize> {
        let mut slot = 0usize;
        while slot < MSG_QUEUE_MESSAGES {
            if self.message_used[slot].load(Ordering::Acquire) == 0 {
                return Some(slot);
            }
            slot += 1;
        }
        None
    }

    // select_message 是 系统调用兼容层 的辅助函数，负责 select message 相关的状态更新或结果计算。
    fn select_message(&self, msg_type: isize, flags: usize) -> Option<MessageSelection> {
        if flags & MSG_COPY != 0 {
            if msg_type < 0 {
                return None;
            }
            return self.message_by_ordinal(msg_type as usize);
        }
        if msg_type == 0 {
            return self.first_message();
        }
        if msg_type > 0 {
            if flags & MSG_EXCEPT != 0 {
                return self.first_message_except(msg_type as usize);
            }
            return self.first_message_equal(msg_type as usize);
        }
        self.lowest_type_not_greater_than((-msg_type) as usize)
    }

    // 返回 first message 字段或派生状态，让调用方无需直接访问内部结构。
    fn first_message(&self) -> Option<MessageSelection> {
        let mut slot = 0usize;
        while slot < MSG_QUEUE_MESSAGES {
            if self.message_used[slot].load(Ordering::Acquire) != 0 {
                return Some(self.message_selection(slot));
            }
            slot += 1;
        }
        None
    }

    // message_by_ordinal 是 系统调用兼容层 的辅助函数，负责 message by ordinal 相关的状态更新或结果计算。
    fn message_by_ordinal(&self, ordinal: usize) -> Option<MessageSelection> {
        let mut seen = 0usize;
        let mut slot = 0usize;
        while slot < MSG_QUEUE_MESSAGES {
            if self.message_used[slot].load(Ordering::Acquire) != 0 {
                if seen == ordinal {
                    return Some(self.message_selection(slot));
                }
                seen += 1;
            }
            slot += 1;
        }
        None
    }

    // first_message_equal 是 系统调用兼容层 的辅助函数，负责 first message equal 相关的状态更新或结果计算。
    fn first_message_equal(&self, wanted: usize) -> Option<MessageSelection> {
        let mut slot = 0usize;
        while slot < MSG_QUEUE_MESSAGES {
            if self.message_used[slot].load(Ordering::Acquire) != 0
                && self.message_type[slot].load(Ordering::Acquire) == wanted
            {
                return Some(self.message_selection(slot));
            }
            slot += 1;
        }
        None
    }

    // first_message_except 是 系统调用兼容层 的辅助函数，负责 first message except 相关的状态更新或结果计算。
    fn first_message_except(&self, excluded: usize) -> Option<MessageSelection> {
        let mut slot = 0usize;
        while slot < MSG_QUEUE_MESSAGES {
            if self.message_used[slot].load(Ordering::Acquire) != 0
                && self.message_type[slot].load(Ordering::Acquire) != excluded
            {
                return Some(self.message_selection(slot));
            }
            slot += 1;
        }
        None
    }

    // lowest_type_not_greater_than 是 系统调用兼容层 的辅助函数，负责 lowest type not greater than 相关的状态更新或结果计算。
    fn lowest_type_not_greater_than(&self, max_type: usize) -> Option<MessageSelection> {
        let mut selected = None;
        let mut selected_type = usize::MAX;
        let mut slot = 0usize;
        while slot < MSG_QUEUE_MESSAGES {
            if self.message_used[slot].load(Ordering::Acquire) != 0 {
                let message_type = self.message_type[slot].load(Ordering::Acquire);
                if message_type <= max_type && message_type < selected_type {
                    selected = Some(slot);
                    selected_type = message_type;
                }
            }
            slot += 1;
        }
        selected.map(|slot| self.message_selection(slot))
    }

    // message_selection 是 系统调用兼容层 的辅助函数，负责 message selection 相关的状态更新或结果计算。
    fn message_selection(&self, slot: usize) -> MessageSelection {
        MessageSelection {
            slot,
            message_type: self.message_type[slot].load(Ordering::Acquire),
            len: self.message_len[slot].load(Ordering::Acquire),
        }
    }

    // 写入 message text，同时集中处理短写、地址错误或输出失败。
    fn store_message_text(&self, slot: usize, text: &[u8]) {
        let base = slot * MSG_TEXT_MAX;
        let mut index = 0usize;
        while index < MSG_TEXT_MAX {
            let value = if index < text.len() { text[index] } else { 0 };
            self.message_text[base + index].store(value as usize, Ordering::Release);
            index += 1;
        }
    }

    // 读取 message text，并在结果进入系统调用兼容层前完成边界和格式检查。
    fn load_message_text(&self, slot: usize, out: &mut [u8]) {
        let base = slot * MSG_TEXT_MAX;
        let mut index = 0usize;
        while index < out.len() {
            out[index] = self.message_text[base + index].load(Ordering::Acquire) as u8;
            index += 1;
        }
    }

    // 从当前状态中取出 message，并恢复缓冲区或队列的不变量。
    fn remove_message(&self, slot: usize, pid: usize) {
        let len = self.message_len[slot].load(Ordering::Acquire);
        self.message_used[slot].store(0, Ordering::Release);
        self.message_len[slot].store(0, Ordering::Release);
        self.qnum.store(
            self.qnum.load(Ordering::Acquire).saturating_sub(1),
            Ordering::Release,
        );
        self.cbytes.store(
            self.cbytes.load(Ordering::Acquire).saturating_sub(len),
            Ordering::Release,
        );
        self.last_recv_pid.store(pid, Ordering::Release);
        self.recv_time
            .store(current_monotonic_micros(), Ordering::Release);
    }
}

// 把 queue by key 中的外部标识解析成 系统调用兼容层 可以操作的内部对象。
fn find_queue_by_key(key: usize) -> Option<usize> {
    let mut index = 0usize;
    while index < MSG_QUEUE_CAPACITY {
        if MSG_QUEUES[index].active.load(Ordering::Acquire) == 1
            && MSG_QUEUES[index].key.load(Ordering::Acquire) == key
        {
            return Some(index);
        }
        index += 1;
    }
    None
}

// 释放 queue slot 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn free_queue_slot() -> Option<usize> {
    let mut index = 0usize;
    while index < MSG_QUEUE_CAPACITY {
        if MSG_QUEUES[index]
            .active
            .compare_exchange(0, usize::MAX, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Some(index);
        }
        index += 1;
    }
    None
}

// queue_index 是 系统调用兼容层 的辅助函数，负责 queue index 相关的状态更新或结果计算。
fn queue_index(id: usize) -> Option<usize> {
    if id < MSG_FIRST_ID {
        return None;
    }
    let raw = id - MSG_FIRST_ID;
    let index = raw % MSG_ID_SEQUENCE_MULTIPLIER;
    let sequence = raw / MSG_ID_SEQUENCE_MULTIPLIER;
    if index < MSG_QUEUE_CAPACITY
        && MSG_QUEUES[index].active.load(Ordering::Acquire) == 1
        && MSG_QUEUES[index].sequence() == sequence
    {
        Some(index)
    } else {
        None
    }
}

// queue_id 是 系统调用兼容层 的辅助函数，负责 queue id 相关的状态更新或结果计算。
fn queue_id(index: usize) -> usize {
    queue_id_from_parts(index, MSG_QUEUES[index].sequence())
}

// queue_id_from_parts 是 系统调用兼容层 的辅助函数，负责 queue id from parts 相关的状态更新或结果计算。
const fn queue_id_from_parts(index: usize, sequence: usize) -> usize {
    sequence * MSG_ID_SEQUENCE_MULTIPLIER + index + MSG_FIRST_ID
}

// 写入 msgid ds，同时集中处理短写、地址错误或输出失败。
fn write_msgid_ds<W: UserMemoryWriter>(memory: &W, address: usize, index: usize) -> isize {
    if address == 0 {
        return SyscallError::Fault.errno();
    }
    let queue = &MSG_QUEUES[index];
    let mut raw = [0u8; MSGID_DS_SIZE];
    put_u32(&mut raw, 0, queue.key.load(Ordering::Acquire) as u32);
    put_u32(&mut raw, 4, 0);
    put_u32(&mut raw, 8, 0);
    put_u32(&mut raw, 12, 0);
    put_u32(&mut raw, 16, 0);
    put_u32(&mut raw, 20, queue.mode.load(Ordering::Acquire) as u32);
    put_u32(&mut raw, 24, queue.sequence() as u32);
    put_u64(
        &mut raw,
        48,
        queue.send_time.load(Ordering::Acquire) as u64 / 1_000_000,
    );
    put_u64(
        &mut raw,
        56,
        queue.recv_time.load(Ordering::Acquire) as u64 / 1_000_000,
    );
    put_u64(
        &mut raw,
        64,
        queue.change_time.load(Ordering::Acquire) as u64 / 1_000_000,
    );
    put_u64(&mut raw, 72, queue.cbytes.load(Ordering::Acquire) as u64);
    put_u64(&mut raw, 80, queue.qnum.load(Ordering::Acquire) as u64);
    put_u64(&mut raw, 88, queue.qbytes.load(Ordering::Acquire) as u64);
    put_u32(
        &mut raw,
        96,
        queue.last_send_pid.load(Ordering::Acquire) as u32,
    );
    put_u32(
        &mut raw,
        100,
        queue.last_recv_pid.load(Ordering::Acquire) as u32,
    );
    if copy_to_user(memory, address, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// 读取 msg perm mode，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_msg_perm_mode<R: UserMemoryReader>(
    memory: &R,
    address: usize,
) -> Result<usize, SyscallError> {
    if address == 0 {
        return Err(SyscallError::Fault);
    }
    let mut raw = [0u8; IPC_PERM_SIZE];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok(read_u32(&raw, 20) as usize)
}

// 写入 msginfo，同时集中处理短写、地址错误或输出失败。
fn write_msginfo<W: UserMemoryWriter>(memory: &W, address: usize) -> isize {
    if address == 0 {
        return SyscallError::Fault.errno();
    }
    let mut raw = [0u8; 64];
    put_u32(&mut raw, 0, MSG_QUEUE_CAPACITY as u32);
    put_u32(&mut raw, 4, MSG_TEXT_MAX as u32);
    put_u32(&mut raw, 8, MSG_DEFAULT_QBYTES as u32);
    put_u32(&mut raw, 12, MSG_QUEUE_MESSAGES as u32);
    if copy_to_user(memory, address, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        MSG_QUEUE_CAPACITY as isize
    }
}

// 读取 user i64，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_user_i64<R: UserMemoryReader>(memory: &R, address: usize) -> Result<i64, SyscallError> {
    let mut raw = [0u8; core::mem::size_of::<isize>()];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok(isize::from_le_bytes(raw) as i64)
}

// 写入 user i64，同时集中处理短写、地址错误或输出失败。
fn write_user_i64<W: UserMemoryWriter>(
    memory: &W,
    address: usize,
    value: i64,
) -> Result<(), SyscallError> {
    copy_to_user(memory, address, &(value as isize).to_le_bytes()).map_err(|_| SyscallError::Fault)
}

// 读取 u32，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_u32(raw: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
    ])
}

// put_u32 是 系统调用兼容层 的辅助函数，负责 put u32 相关的状态更新或结果计算。
fn put_u32(raw: &mut [u8], offset: usize, value: u32) {
    raw[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

// put_u64 是 系统调用兼容层 的辅助函数，负责 put u64 相关的状态更新或结果计算。
fn put_u64(raw: &mut [u8], offset: usize, value: u64) {
    raw[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

// 引入 tests 子模块，将tests 相关逻辑从当前入口拆开。
#[cfg(test)]
mod tests {
    use super::*;

    // message_selection_respects_type_rules 是 系统调用兼容层 的辅助函数，负责 message selection respects type rules 相关的状态更新或结果计算。
    #[test]
    fn message_selection_respects_type_rules() {
        let queue = &MSG_QUEUES[0];
        queue.activate(MSG_PRIVATE, 0o600);
        queue.push_message(5, b"five", 1).unwrap();
        queue.push_message(2, b"two", 1).unwrap();
        queue.push_message(7, b"seven", 1).unwrap();

        assert_eq!(queue.select_message(0, 0).unwrap().message_type, 5);
        assert_eq!(queue.select_message(7, 0).unwrap().message_type, 7);
        assert_eq!(queue.select_message(5, MSG_EXCEPT).unwrap().message_type, 2);
        assert_eq!(queue.select_message(-6, 0).unwrap().message_type, 2);
        assert_eq!(queue.select_message(1, MSG_COPY).unwrap().message_type, 2);
        queue.clear();
    }
}
