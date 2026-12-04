use super::*;
use crate::core::task::ProcessCredentials;
use core::sync::atomic::{AtomicUsize, Ordering};

// MQ_NAME_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub const MQ_NAME_MAX: usize = 255;
// MQ_MESSAGE_SIZE_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub const MQ_MESSAGE_SIZE_MAX: usize = 16 * 1024;
// MQ_MESSAGES_PER_QUEUE 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const MQ_MESSAGES_PER_QUEUE: usize = 20;
// MQ_DEFAULT_MAXMSG 固定长度或数量边界，相关检查统一引用这个约束。
pub const MQ_DEFAULT_MAXMSG: usize = 10;
// MQ_DEFAULT_MSGSIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub const MQ_DEFAULT_MSGSIZE: usize = 8192;
// MQ_PRIO_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub const MQ_PRIO_MAX: u32 = 32768;
// MQ_MESSAGE_STORAGE_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MQ_MESSAGE_STORAGE_CAPACITY: usize = MESSAGE_QUEUE_TABLE_CAPACITY * 4;
// MQ_MESSAGE_HANDLE_NONE 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MQ_MESSAGE_HANDLE_NONE: usize = 0;

// MESSAGE_QUEUE_LIMIT 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static MESSAGE_QUEUE_LIMIT: AtomicUsize = AtomicUsize::new(MESSAGE_QUEUE_TABLE_CAPACITY);
// MESSAGE_QUEUE_MESSAGE_LIMIT 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static MESSAGE_QUEUE_MESSAGE_LIMIT: AtomicUsize = AtomicUsize::new(MQ_MESSAGES_PER_QUEUE);
// MESSAGE_QUEUE_MESSAGE_SIZE_LIMIT 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static MESSAGE_QUEUE_MESSAGE_SIZE_LIMIT: AtomicUsize = AtomicUsize::new(MQ_MESSAGE_SIZE_MAX);

// message_queue_limit 是 文件描述符层 的辅助函数，负责 message queue limit 相关的状态更新或结果计算。
pub fn message_queue_limit() -> usize {
    MESSAGE_QUEUE_LIMIT.load(Ordering::Acquire)
}

// message_queue_reset_limits 是 文件描述符层 的辅助函数，负责 message queue reset limits 相关的状态更新或结果计算。
pub fn message_queue_reset_limits() {
    MESSAGE_QUEUE_LIMIT.store(MESSAGE_QUEUE_TABLE_CAPACITY, Ordering::Release);
    MESSAGE_QUEUE_MESSAGE_LIMIT.store(MQ_MESSAGES_PER_QUEUE, Ordering::Release);
    MESSAGE_QUEUE_MESSAGE_SIZE_LIMIT.store(MQ_MESSAGE_SIZE_MAX, Ordering::Release);
}

// message_queue_set_limit 是 文件描述符层 的辅助函数，负责 message queue set limit 相关的状态更新或结果计算。
pub fn message_queue_set_limit(limit: usize) -> Result<(), FdError> {
    if limit == 0 || limit > MESSAGE_QUEUE_TABLE_CAPACITY {
        return Err(FdError::InvalidOffset);
    }
    MESSAGE_QUEUE_LIMIT.store(limit, Ordering::Release);
    Ok(())
}

// message_queue_message_limit 是 文件描述符层 的辅助函数，负责 message queue message limit 相关的状态更新或结果计算。
pub fn message_queue_message_limit() -> usize {
    MESSAGE_QUEUE_MESSAGE_LIMIT.load(Ordering::Acquire)
}

// message_queue_set_message_limit 是 文件描述符层 的辅助函数，负责 message queue set message limit 相关的状态更新或结果计算。
pub fn message_queue_set_message_limit(limit: usize) -> Result<(), FdError> {
    if limit == 0 || limit > MQ_MESSAGES_PER_QUEUE {
        return Err(FdError::InvalidOffset);
    }
    MESSAGE_QUEUE_MESSAGE_LIMIT.store(limit, Ordering::Release);
    Ok(())
}

// message_queue_message_size_limit 是 文件描述符层 的辅助函数，负责 message queue message size limit 相关的状态更新或结果计算。
pub fn message_queue_message_size_limit() -> usize {
    MESSAGE_QUEUE_MESSAGE_SIZE_LIMIT.load(Ordering::Acquire)
}

// message_queue_set_message_size_limit 是 文件描述符层 的辅助函数，负责 message queue set message size limit 相关的状态更新或结果计算。
pub fn message_queue_set_message_size_limit(limit: usize) -> Result<(), FdError> {
    if limit == 0 || limit > MQ_MESSAGE_SIZE_MAX {
        return Err(FdError::InvalidOffset);
    }
    MESSAGE_QUEUE_MESSAGE_SIZE_LIMIT.store(limit, Ordering::Release);
    Ok(())
}

// MessageQueueCreateAttr 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MessageQueueCreateAttr {
    max_messages: usize,
    message_size: usize,
}

// 集中实现 MessageQueueCreateAttr 的方法，确保字段不变量只在类型内部被维护。
impl MessageQueueCreateAttr {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(max_messages: usize, message_size: usize) -> Self {
        Self {
            max_messages,
            message_size,
        }
    }

    // 构造 文件描述符层 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn default() -> Self {
        Self {
            max_messages: MQ_DEFAULT_MAXMSG,
            message_size: MQ_DEFAULT_MSGSIZE,
        }
    }

    // 返回 max messages 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn max_messages(self) -> usize {
        self.max_messages
    }

    // 返回 message size 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn message_size(self) -> usize {
        self.message_size
    }
}

// MessageQueueAttributes 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MessageQueueAttributes {
    flags: usize,
    max_messages: usize,
    message_size: usize,
    current_messages: usize,
}

// 集中实现 MessageQueueAttributes 的方法，确保字段不变量只在类型内部被维护。
impl MessageQueueAttributes {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        flags: usize,
        max_messages: usize,
        message_size: usize,
        current_messages: usize,
    ) -> Self {
        Self {
            flags,
            max_messages,
            message_size,
            current_messages,
        }
    }

    // 返回 flags 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn flags(self) -> usize {
        self.flags
    }

    // 返回 max messages 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn max_messages(self) -> usize {
        self.max_messages
    }

    // 返回 message size 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn message_size(self) -> usize {
        self.message_size
    }

    // 返回 current messages 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn current_messages(self) -> usize {
        self.current_messages
    }
}

// MessageQueueNotification 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MessageQueueNotification {
    pid: usize,
    uid: u32,
    signal: Option<usize>,
    value: usize,
}

// 集中实现 MessageQueueNotification 的方法，确保字段不变量只在类型内部被维护。
impl MessageQueueNotification {
    // none 是 文件描述符层 的辅助函数，负责 none 相关的状态更新或结果计算。
    pub const fn none(pid: usize, uid: u32, value: usize) -> Self {
        Self {
            pid,
            uid,
            signal: None,
            value,
        }
    }

    // 构造 with signal 对应值，并在入口处建立字段之间的不变量。
    pub const fn with_signal(pid: usize, uid: u32, signal: usize, value: usize) -> Self {
        Self {
            pid,
            uid,
            signal: Some(signal),
            value,
        }
    }

    // 返回 pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pid(self) -> usize {
        self.pid
    }

    // 返回 uid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn uid(self) -> u32 {
        self.uid
    }

    // 返回 signal number 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn signal_number(self) -> Option<usize> {
        self.signal
    }

    // 返回 value 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn value(self) -> usize {
        self.value
    }
}

// MessageQueueSendResult 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MessageQueueSendResult {
    notification: Option<MessageQueueNotification>,
}

// 集中实现 MessageQueueSendResult 的方法，确保字段不变量只在类型内部被维护。
impl MessageQueueSendResult {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(notification: Option<MessageQueueNotification>) -> Self {
        Self { notification }
    }

    // 返回 notification 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn notification(self) -> Option<MessageQueueNotification> {
        self.notification
    }
}

// MessageQueueReceiveResult 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MessageQueueReceiveResult {
    len: usize,
    priority: u32,
}

// 集中实现 MessageQueueReceiveResult 的方法，确保字段不变量只在类型内部被维护。
impl MessageQueueReceiveResult {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(len: usize, priority: u32) -> Self {
        Self { len, priority }
    }

    // 返回 len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn len(self) -> usize {
        self.len
    }

    // 返回 priority 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn priority(self) -> u32 {
        self.priority
    }
}

// MessageQueueTable 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
pub struct MessageQueueTable {
    queues: [MessageQueue; MESSAGE_QUEUE_TABLE_CAPACITY],
    messages: [QueuedMessage; MQ_MESSAGE_STORAGE_CAPACITY],
    next_order: usize,
}

// 集中实现 MessageQueueTable 的方法，确保字段不变量只在类型内部被维护。
impl MessageQueueTable {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            queues: [MessageQueue::empty(); MESSAGE_QUEUE_TABLE_CAPACITY],
            messages: [QueuedMessage::empty(); MQ_MESSAGE_STORAGE_CAPACITY],
            next_order: 1,
        }
    }

    // reset 是 文件描述符层 的辅助函数，负责 reset 相关的状态更新或结果计算。
    pub fn reset(&mut self) {
        let mut index = 0usize;
        while index < self.queues.len() {
            self.clear_queue(index);
            index += 1;
        }
        index = 0;
        while index < self.messages.len() {
            self.messages[index].clear();
            index += 1;
        }
        self.next_order = 1;
        message_queue_reset_limits();
    }

    // open 是 文件描述符层 的辅助函数，负责 open 相关的状态更新或结果计算。
    pub fn open(
        &mut self,
        name: &[u8],
        options: OpenOptions,
        mode: u16,
        attr: MessageQueueCreateAttr,
        credentials: ProcessCredentials,
    ) -> Result<(usize, OpenFileDescription), FdError> {
        if name.is_empty() || name.len() > MQ_NAME_MAX {
            return Err(FdError::InvalidOffset);
        }
        if let Some(index) = self.find_linked_name(name) {
            if options.create() && options.exclusive() {
                return Err(FdError::Exists);
            }
            let queue = &mut self.queues[index];
            if !queue.can_access(options, credentials) {
                return Err(FdError::PermissionDenied);
            }
            queue.open_count += 1;
            return Ok((index, queue.description(index, options)));
        }
        if !options.create() {
            return Err(FdError::NoEntry);
        }
        if attr.max_messages == 0
            || attr.max_messages > message_queue_message_limit()
            || attr.message_size == 0
            || attr.message_size > message_queue_message_size_limit()
        {
            return Err(FdError::InvalidOffset);
        }
        if queue_limit_reached(self.linked_queue_count()) {
            return Err(FdError::NoSpace);
        }
        let index = self.free_queue().ok_or(FdError::NoSpace)?;
        self.queues[index].init(name, mode, attr, credentials);
        Ok((index, self.queues[index].description(index, options)))
    }

    // unlink 是 文件描述符层 的辅助函数，负责 unlink 相关的状态更新或结果计算。
    pub fn unlink(&mut self, name: &[u8]) -> Result<(), FdError> {
        let index = self.find_linked_name(name).ok_or(FdError::NoEntry)?;
        self.queues[index].linked = false;
        self.clear_queue_if_unreferenced(index);
        Ok(())
    }

    // 释放 open 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
    pub fn release_open(&mut self, queue_id: usize) -> Result<(), FdError> {
        let queue = self
            .queues
            .get_mut(queue_id)
            .ok_or(FdError::BadFileDescriptor)?;
        queue.ensure_used()?;
        if queue.open_count == 0 {
            return Err(FdError::BadFileDescriptor);
        }
        queue.open_count -= 1;
        self.clear_queue_if_unreferenced(queue_id);
        Ok(())
    }

    // send 是 文件描述符层 的辅助函数，负责 send 相关的状态更新或结果计算。
    pub fn send(
        &mut self,
        description: OpenFileDescription,
        bytes: &[u8],
        priority: u32,
    ) -> Result<MessageQueueSendResult, FdError> {
        if !description.writable() {
            return Err(FdError::BadFileDescriptor);
        }
        if priority >= MQ_PRIO_MAX {
            return Err(FdError::InvalidOffset);
        }
        let queue_id = description
            .message_queue_id()
            .ok_or(FdError::BadFileDescriptor)?;
        self.queues
            .get(queue_id)
            .ok_or(FdError::BadFileDescriptor)?
            .send_admission(bytes)?;
        let slot = self.free_storage_message().ok_or(FdError::TableFull)?;
        let order = self.allocate_order();
        self.messages[slot].store(bytes, priority, order);
        match self.queues[queue_id].enqueue_message(message_handle(slot)) {
            Ok(result) => Ok(result),
            Err(error) => {
                self.messages[slot].clear();
                Err(error)
            }
        }
    }

    // receive 是 文件描述符层 的辅助函数，负责 receive 相关的状态更新或结果计算。
    pub fn receive(
        &mut self,
        description: OpenFileDescription,
        out: &mut [u8],
    ) -> Result<MessageQueueReceiveResult, FdError> {
        if !description.readable() {
            return Err(FdError::BadFileDescriptor);
        }
        let queue_id = description
            .message_queue_id()
            .ok_or(FdError::BadFileDescriptor)?;
        let queue = self
            .queues
            .get(queue_id)
            .ok_or(FdError::BadFileDescriptor)?;
        queue.ensure_used()?;
        if out.len() < queue.message_size {
            return Err(FdError::MessageSize);
        }
        let message = self
            .queues
            .get(queue_id)
            .ok_or(FdError::BadFileDescriptor)?
            .next_message(&self.messages)
            .ok_or(FdError::WouldBlock)?;
        let handle = self.queues[queue_id].take_message(message)?;
        let slot = message_index(handle);
        let len = self.messages[slot].len;
        let priority = self.messages[slot].priority;
        out[..len].copy_from_slice(&self.messages[slot].bytes[..len]);
        self.messages[slot].clear();
        Ok(MessageQueueReceiveResult::new(len, priority))
    }

    // attributes 是 文件描述符层 的辅助函数，负责 attributes 相关的状态更新或结果计算。
    pub fn attributes(
        &self,
        description: OpenFileDescription,
    ) -> Result<MessageQueueAttributes, FdError> {
        let queue_id = description
            .message_queue_id()
            .ok_or(FdError::BadFileDescriptor)?;
        self.queues
            .get(queue_id)
            .ok_or(FdError::BadFileDescriptor)?
            .attributes(description.nonblocking())
    }

    // notify 是 文件描述符层 的辅助函数，负责 notify 相关的状态更新或结果计算。
    pub fn notify(
        &mut self,
        description: OpenFileDescription,
        notification: Option<MessageQueueNotification>,
    ) -> Result<(), FdError> {
        let queue_id = description
            .message_queue_id()
            .ok_or(FdError::BadFileDescriptor)?;
        self.queues
            .get_mut(queue_id)
            .ok_or(FdError::BadFileDescriptor)?
            .notify(notification)
    }

    // readable 是 文件描述符层 的辅助函数，负责 readable 相关的状态更新或结果计算。
    pub fn readable(&self, description: OpenFileDescription) -> Result<bool, FdError> {
        if !description.readable() {
            return Ok(false);
        }
        let queue_id = description
            .message_queue_id()
            .ok_or(FdError::BadFileDescriptor)?;
        self.queues
            .get(queue_id)
            .ok_or(FdError::BadFileDescriptor)
            .map(MessageQueue::readable)
    }

    // writable 是 文件描述符层 的辅助函数，负责 writable 相关的状态更新或结果计算。
    pub fn writable(&self, description: OpenFileDescription) -> Result<bool, FdError> {
        if !description.writable() {
            return Ok(false);
        }
        let queue_id = description
            .message_queue_id()
            .ok_or(FdError::BadFileDescriptor)?;
        self.queues
            .get(queue_id)
            .ok_or(FdError::BadFileDescriptor)
            .map(MessageQueue::writable)
    }

    // 把 linked name 中的外部标识解析成 文件描述符层 可以操作的内部对象。
    fn find_linked_name(&self, name: &[u8]) -> Option<usize> {
        let mut index = 0usize;
        while index < self.queues.len() {
            if self.queues[index].linked && self.queues[index].name_matches(name) {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // 返回 free queue 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_queue(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.queues.len() {
            if !self.queues[index].used {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // 返回 linked queue count 字段或派生状态，让调用方无需直接访问内部结构。
    fn linked_queue_count(&self) -> usize {
        let mut count = 0usize;
        let mut index = 0usize;
        while index < self.queues.len() {
            if self.queues[index].linked {
                count += 1;
            }
            index += 1;
        }
        count
    }

    // 返回 allocate order 字段或派生状态，让调用方无需直接访问内部结构。
    fn allocate_order(&mut self) -> usize {
        let order = self.next_order;
        self.next_order = self.next_order.wrapping_add(1);
        if self.next_order == 0 {
            self.next_order = 1;
        }
        order
    }

    // 返回 free storage message 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_storage_message(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.messages.len() {
            if !self.messages[index].used {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // clear_queue_if_unreferenced 是 文件描述符层 的辅助函数，负责 clear queue if unreferenced 相关的状态更新或结果计算。
    fn clear_queue_if_unreferenced(&mut self, index: usize) {
        if !self.queues[index].linked && self.queues[index].open_count == 0 {
            self.clear_queue(index);
        }
    }

    // clear_queue 是 文件描述符层 的辅助函数，负责 clear queue 相关的状态更新或结果计算。
    fn clear_queue(&mut self, index: usize) {
        let mut message = 0usize;
        while message < self.queues[index].messages.len() {
            let handle = self.queues[index].messages[message];
            if handle != MQ_MESSAGE_HANDLE_NONE {
                self.messages[message_index(handle)].clear();
            }
            message += 1;
        }
        self.queues[index].clear();
    }
}

// queue_limit_reached 是 文件描述符层 的辅助函数，负责 queue limit reached 相关的状态更新或结果计算。
fn queue_limit_reached(linked_queue_count: usize) -> bool {
    queue_limit_reached_at(message_queue_limit(), linked_queue_count)
}

// queue_limit_reached_at 是 文件描述符层 的辅助函数，负责 queue limit reached at 相关的状态更新或结果计算。
const fn queue_limit_reached_at(limit: usize, linked_queue_count: usize) -> bool {
    linked_queue_count >= limit
}

// MessageQueue 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct MessageQueue {
    used: bool,
    linked: bool,
    name: [u8; MQ_NAME_MAX],
    name_len: usize,
    mode: u16,
    uid: u32,
    gid: u32,
    max_messages: usize,
    message_size: usize,
    open_count: usize,
    messages: [usize; MQ_MESSAGES_PER_QUEUE],
    current_messages: usize,
    notification: Option<MessageQueueNotification>,
}

// 集中实现 MessageQueue 的方法，确保字段不变量只在类型内部被维护。
impl MessageQueue {
    // 构造 文件描述符层 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            used: false,
            linked: false,
            name: [0; MQ_NAME_MAX],
            name_len: 0,
            mode: 0,
            uid: 0,
            gid: 0,
            max_messages: 0,
            message_size: 0,
            open_count: 0,
            messages: [MQ_MESSAGE_HANDLE_NONE; MQ_MESSAGES_PER_QUEUE],
            current_messages: 0,
            notification: None,
        }
    }

    // init 是 文件描述符层 的辅助函数，负责 init 相关的状态更新或结果计算。
    fn init(
        &mut self,
        name: &[u8],
        mode: u16,
        attr: MessageQueueCreateAttr,
        credentials: ProcessCredentials,
    ) {
        self.clear();
        self.used = true;
        self.linked = true;
        self.name_len = name.len();
        self.name[..name.len()].copy_from_slice(name);
        self.mode = mode & 0o777;
        self.uid = credentials.effective_uid();
        self.gid = credentials.effective_gid();
        self.max_messages = attr.max_messages();
        self.message_size = attr.message_size();
        self.open_count = 1;
    }

    // 返回 ensure used 字段或派生状态，让调用方无需直接访问内部结构。
    fn ensure_used(&self) -> Result<(), FdError> {
        if self.used {
            Ok(())
        } else {
            Err(FdError::BadFileDescriptor)
        }
    }

    // name_matches 是 文件描述符层 的辅助函数，负责 name matches 相关的状态更新或结果计算。
    fn name_matches(&self, name: &[u8]) -> bool {
        self.used && self.name_len == name.len() && &self.name[..self.name_len] == name
    }

    // description 是 文件描述符层 的辅助函数，负责 description 相关的状态更新或结果计算。
    fn description(&self, queue_id: usize, options: OpenOptions) -> OpenFileDescription {
        OpenFileDescription::message_queue(
            queue_id,
            options.readable(),
            options.writable(),
            options.nonblocking(),
        )
    }

    // 判断 can access 是否成立，让调用方在产生副作用前先做条件分支。
    fn can_access(&self, options: OpenOptions, credentials: ProcessCredentials) -> bool {
        if credentials.effective_uid() == 0 {
            return true;
        }
        let mut requested = 0usize;
        if options.readable() {
            requested |= 0o4;
        }
        if options.writable() {
            requested |= 0o2;
        }
        if requested == 0 {
            return true;
        }
        let mode = self.mode as usize;
        let mut allowed = mode & 0o7;
        if credentials.effective_gid() == self.gid {
            allowed |= (mode >> 3) & 0o7;
        }
        if credentials.effective_uid() == self.uid {
            allowed |= (mode >> 6) & 0o7;
        }
        allowed & requested == requested
    }

    // send_admission 是 文件描述符层 的辅助函数，负责 send admission 相关的状态更新或结果计算。
    fn send_admission(&self, bytes: &[u8]) -> Result<(), FdError> {
        self.ensure_used()?;
        if bytes.len() > self.message_size {
            return Err(FdError::MessageSize);
        }
        if self.current_messages >= self.max_messages {
            return Err(FdError::WouldBlock);
        }
        self.free_message().ok_or(FdError::TableFull)?;
        Ok(())
    }

    // enqueue_message 是 文件描述符层 的辅助函数，负责 enqueue message 相关的状态更新或结果计算。
    fn enqueue_message(&mut self, handle: usize) -> Result<MessageQueueSendResult, FdError> {
        self.ensure_used()?;
        let was_empty = self.current_messages == 0;
        let slot = self.free_message().ok_or(FdError::TableFull)?;
        self.messages[slot] = handle;
        self.current_messages += 1;
        let notification = if was_empty {
            self.notification.take()
        } else {
            None
        };
        Ok(MessageQueueSendResult::new(notification))
    }

    // 从当前状态中取出 message，并恢复缓冲区或队列的不变量。
    fn take_message(&mut self, slot: usize) -> Result<usize, FdError> {
        self.ensure_used()?;
        if slot >= self.messages.len() || self.messages[slot] == MQ_MESSAGE_HANDLE_NONE {
            return Err(FdError::WouldBlock);
        }
        let handle = self.messages[slot];
        self.messages[slot] = MQ_MESSAGE_HANDLE_NONE;
        self.current_messages -= 1;
        Ok(handle)
    }

    // attributes 是 文件描述符层 的辅助函数，负责 attributes 相关的状态更新或结果计算。
    fn attributes(&self, nonblocking: bool) -> Result<MessageQueueAttributes, FdError> {
        self.ensure_used()?;
        Ok(MessageQueueAttributes::new(
            if nonblocking { O_NONBLOCK } else { 0 },
            self.max_messages,
            self.message_size,
            self.current_messages,
        ))
    }

    // notify 是 文件描述符层 的辅助函数，负责 notify 相关的状态更新或结果计算。
    fn notify(&mut self, notification: Option<MessageQueueNotification>) -> Result<(), FdError> {
        self.ensure_used()?;
        if notification.is_some() && self.notification.is_some() {
            return Err(FdError::ResourceBusy);
        }
        self.notification = notification;
        Ok(())
    }

    // 返回 readable 字段或派生状态，让调用方无需直接访问内部结构。
    fn readable(&self) -> bool {
        self.used && self.current_messages != 0
    }

    // 返回 writable 字段或派生状态，让调用方无需直接访问内部结构。
    fn writable(&self) -> bool {
        self.used && self.current_messages < self.max_messages
    }

    // 返回 free message 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_message(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.messages.len() {
            if self.messages[index] == MQ_MESSAGE_HANDLE_NONE {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // next_message 是 文件描述符层 的辅助函数，负责 next message 相关的状态更新或结果计算。
    fn next_message(
        &self,
        storage: &[QueuedMessage; MQ_MESSAGE_STORAGE_CAPACITY],
    ) -> Option<usize> {
        let mut selected = None;
        let mut selected_priority = 0u32;
        let mut selected_order = usize::MAX;
        let mut index = 0usize;
        while index < self.messages.len() {
            let handle = self.messages[index];
            if handle != MQ_MESSAGE_HANDLE_NONE {
                let message = &storage[message_index(handle)];
                if message.used
                    && (selected.is_none()
                        || message.priority > selected_priority
                        || (message.priority == selected_priority
                            && message.order < selected_order))
                {
                    selected = Some(index);
                    selected_priority = message.priority;
                    selected_order = message.order;
                }
            }
            index += 1;
        }
        selected
    }

    // clear 是 文件描述符层 的辅助函数，负责 clear 相关的状态更新或结果计算。
    fn clear(&mut self) {
        self.used = false;
        self.linked = false;
        self.name_len = 0;
        self.mode = 0;
        self.uid = 0;
        self.gid = 0;
        self.max_messages = 0;
        self.message_size = 0;
        self.open_count = 0;
        self.current_messages = 0;
        self.notification = None;
        let mut index = 0usize;
        while index < self.messages.len() {
            self.messages[index] = MQ_MESSAGE_HANDLE_NONE;
            index += 1;
        }
    }
}

// message_handle 是 文件描述符层 的辅助函数，负责 message handle 相关的状态更新或结果计算。
const fn message_handle(index: usize) -> usize {
    index + 1
}

// message_index 是 文件描述符层 的辅助函数，负责 message index 相关的状态更新或结果计算。
const fn message_index(handle: usize) -> usize {
    handle - 1
}

// QueuedMessage 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct QueuedMessage {
    used: bool,
    priority: u32,
    order: usize,
    len: usize,
    bytes: [u8; MQ_MESSAGE_SIZE_MAX],
}

// 集中实现 QueuedMessage 的方法，确保字段不变量只在类型内部被维护。
impl QueuedMessage {
    // 构造 文件描述符层 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            used: false,
            priority: 0,
            order: 0,
            len: 0,
            bytes: [0; MQ_MESSAGE_SIZE_MAX],
        }
    }

    // store 是 文件描述符层 的辅助函数，负责 store 相关的状态更新或结果计算。
    fn store(&mut self, bytes: &[u8], priority: u32, order: usize) {
        self.used = true;
        self.priority = priority;
        self.order = order;
        self.len = bytes.len();
        self.bytes[..bytes.len()].copy_from_slice(bytes);
    }

    // clear 是 文件描述符层 的辅助函数，负责 clear 相关的状态更新或结果计算。
    fn clear(&mut self) {
        self.used = false;
        self.priority = 0;
        self.order = 0;
        self.len = 0;
    }
}

// 引入 tests 子模块，将tests 相关逻辑从当前入口拆开。
#[cfg(test)]
mod tests {
    use super::*;

    // queues_receive_highest_priority_fifo 是 文件描述符层 的辅助函数，负责 queues receive highest priority fifo 相关的状态更新或结果计算。
    #[test]
    fn queues_receive_highest_priority_fifo() {
        let mut table = MessageQueueTable::new();
        let options = OpenOptions::from_linux_flags(0x42).unwrap();
        let (_, description) = table
            .open(
                b"/queue",
                options,
                0o600,
                MessageQueueCreateAttr::new(4, 8),
                ProcessCredentials::root(),
            )
            .unwrap();

        table.send(description, b"low", 1).unwrap();
        table.send(description, b"high1", 5).unwrap();
        table.send(description, b"high2", 5).unwrap();

        let mut out = [0u8; 8];
        let first = table.receive(description, &mut out).unwrap();
        assert_eq!(first.priority(), 5);
        assert_eq!(&out[..first.len()], b"high1");
        let second = table.receive(description, &mut out).unwrap();
        assert_eq!(second.priority(), 5);
        assert_eq!(&out[..second.len()], b"high2");
    }

    // 访问 configured queue limit controls new queue admission 寄存器，集中处理 volatile 读写和偏移计算。
    #[test]
    fn configured_queue_limit_controls_new_queue_admission() {
        assert!(!queue_limit_reached_at(1, 0));
        assert!(queue_limit_reached_at(1, 1));
        assert!(queue_limit_reached_at(1, 2));
    }
}
