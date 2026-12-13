use super::*;
use crate::core::fs::vfs::{VFS_NAME_MAX, VFS_PATH_MAX};

// INOTIFY_EVENT_HEADER_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub const INOTIFY_EVENT_HEADER_SIZE: usize = 16;
// INOTIFY_WATCH_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub const INOTIFY_WATCH_MASK: u32 = IN_ACCESS
    | IN_MODIFY
    | IN_ATTRIB
    | IN_CLOSE_WRITE
    | IN_CLOSE_NOWRITE
    | IN_OPEN
    | IN_MOVED_FROM
    | IN_MOVED_TO
    | IN_CREATE
    | IN_DELETE
    | IN_DELETE_SELF
    | IN_MOVE_SELF;
// IN_ACCESS 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_ACCESS: u32 = 0x0000_0001;
// IN_MODIFY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_MODIFY: u32 = 0x0000_0002;
// IN_ATTRIB 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_ATTRIB: u32 = 0x0000_0004;
// IN_CLOSE_WRITE 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_CLOSE_WRITE: u32 = 0x0000_0008;
// IN_CLOSE_NOWRITE 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_CLOSE_NOWRITE: u32 = 0x0000_0010;
// IN_OPEN 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_OPEN: u32 = 0x0000_0020;
// IN_MOVED_FROM 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_MOVED_FROM: u32 = 0x0000_0040;
// IN_MOVED_TO 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_MOVED_TO: u32 = 0x0000_0080;
// IN_CREATE 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_CREATE: u32 = 0x0000_0100;
// IN_DELETE 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_DELETE: u32 = 0x0000_0200;
// IN_DELETE_SELF 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_DELETE_SELF: u32 = 0x0000_0400;
// IN_MOVE_SELF 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_MOVE_SELF: u32 = 0x0000_0800;
// IN_Q_OVERFLOW 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_Q_OVERFLOW: u32 = 0x0000_4000;
// IN_IGNORED 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_IGNORED: u32 = 0x0000_8000;
// IN_ONLYDIR 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_ONLYDIR: u32 = 0x0100_0000;
// IN_DONT_FOLLOW 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_DONT_FOLLOW: u32 = 0x0200_0000;
// IN_EXCL_UNLINK 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_EXCL_UNLINK: u32 = 0x0400_0000;
// IN_MASK_CREATE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub const IN_MASK_CREATE: u32 = 0x1000_0000;
// IN_MASK_ADD 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub const IN_MASK_ADD: u32 = 0x2000_0000;
// IN_ISDIR 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_ISDIR: u32 = 0x4000_0000;
// IN_ONESHOT 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const IN_ONESHOT: u32 = 0x8000_0000;
// INOTIFY_SUPPORTED_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub const INOTIFY_SUPPORTED_MASK: u32 = INOTIFY_WATCH_MASK
    | IN_ONLYDIR
    | IN_DONT_FOLLOW
    | IN_EXCL_UNLINK
    | IN_MASK_CREATE
    | IN_MASK_ADD
    | IN_ONESHOT;

// INOTIFY_WATCH_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const INOTIFY_WATCH_CAPACITY: usize = 32;
// INOTIFY_EVENT_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const INOTIFY_EVENT_CAPACITY: usize = 64;

// InotifyTable 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Debug, Eq, PartialEq)]
pub struct InotifyTable {
    instances: [InotifyInstance; INOTIFY_TABLE_CAPACITY],
    next_cookie: u32,
}

// 集中实现 InotifyTable 的方法，确保字段不变量只在类型内部被维护。
impl InotifyTable {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            instances: [InotifyInstance::empty(); INOTIFY_TABLE_CAPACITY],
            next_cookie: 1,
        }
    }

    #[inline(never)]
    pub fn reset(&mut self) {
        self.instances.fill(InotifyInstance::empty());
        self.next_cookie = 1;
    }

    // create 是 文件描述符层 的辅助函数，负责 create 相关的状态更新或结果计算。
    pub fn create(&mut self, nonblocking: bool) -> Result<(usize, OpenFileDescription), FdError> {
        let inotify_id = self.free_instance().ok_or(FdError::TableFull)?;
        self.instances[inotify_id] = InotifyInstance::new();
        Ok((
            inotify_id,
            OpenFileDescription::inotify(inotify_id, nonblocking),
        ))
    }

    // release 是 文件描述符层 的辅助函数，负责 release 相关的状态更新或结果计算。
    pub fn release(&mut self, inotify_id: usize) -> Result<(), FdError> {
        let instance = self
            .instances
            .get_mut(inotify_id)
            .ok_or(FdError::BadFileDescriptor)?;
        instance.ensure_used()?;
        *instance = InotifyInstance::empty();
        Ok(())
    }

    // 把 watch 加入当前状态集合，并同步维护长度、索引或等待关系。
    pub fn add_watch(
        &mut self,
        description: OpenFileDescription,
        path: VfsPathBuffer,
        mask: u32,
        is_directory: bool,
    ) -> Result<i32, FdError> {
        let inotify_id = description.inotify_id().ok_or(FdError::BadFileDescriptor)?;
        self.instances
            .get_mut(inotify_id)
            .ok_or(FdError::BadFileDescriptor)?
            .add_watch(path, mask, is_directory)
    }

    // 从当前状态中取出 watch，并恢复缓冲区或队列的不变量。
    pub fn remove_watch(
        &mut self,
        description: OpenFileDescription,
        wd: i32,
    ) -> Result<bool, FdError> {
        let inotify_id = description.inotify_id().ok_or(FdError::BadFileDescriptor)?;
        self.instances
            .get_mut(inotify_id)
            .ok_or(FdError::BadFileDescriptor)?
            .remove_watch(wd)
            .map(|_| true)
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
        let inotify_id = description.inotify_id().ok_or(FdError::BadFileDescriptor)?;
        self.instances
            .get_mut(inotify_id)
            .ok_or(FdError::BadFileDescriptor)?
            .read(out)
    }

    // readable 是 文件描述符层 的辅助函数，负责 readable 相关的状态更新或结果计算。
    pub fn readable(&self, description: OpenFileDescription) -> Result<bool, FdError> {
        let inotify_id = description.inotify_id().ok_or(FdError::BadFileDescriptor)?;
        self.instances
            .get(inotify_id)
            .ok_or(FdError::BadFileDescriptor)?
            .readable()
    }

    // notify 是 文件描述符层 的辅助函数，负责 notify 相关的状态更新或结果计算。
    pub fn notify(
        &mut self,
        path: VfsPathBuffer,
        self_mask: u32,
        parent_mask: u32,
        is_directory: bool,
        cookie: u32,
        linked: bool,
    ) -> usize {
        let mut wake_mask = 0usize;
        let mut index = 0usize;
        while index < self.instances.len() {
            if self.instances[index].notify(
                path,
                self_mask,
                parent_mask,
                is_directory,
                cookie,
                linked,
            ) {
                wake_mask |= 1usize << index;
            }
            index += 1;
        }
        wake_mask
    }

    // 返回 allocate cookie 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn allocate_cookie(&mut self) -> u32 {
        let cookie = self.next_cookie;
        self.next_cookie = self.next_cookie.wrapping_add(1);
        if self.next_cookie == 0 {
            self.next_cookie = 1;
        }
        cookie
    }

    // remap_watches 是 文件描述符层 的辅助函数，负责 remap watches 相关的状态更新或结果计算。
    pub fn remap_watches(&mut self, old: VfsPathBuffer, new: VfsPathBuffer) {
        let mut index = 0usize;
        while index < self.instances.len() {
            self.instances[index].remap_watches(old, new);
            index += 1;
        }
    }

    // 返回 free instance 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_instance(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.instances.len() {
            if !self.instances[index].used {
                return Some(index);
            }
            index += 1;
        }
        None
    }
}

// InotifyInstance 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct InotifyInstance {
    used: bool,
    next_wd: i32,
    watches: [Option<InotifyWatch>; INOTIFY_WATCH_CAPACITY],
    events: [InotifyEvent; INOTIFY_EVENT_CAPACITY],
    event_head: usize,
    event_len: usize,
}

// 集中实现 InotifyInstance 的方法，确保字段不变量只在类型内部被维护。
impl InotifyInstance {
    // 构造 文件描述符层 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            used: false,
            next_wd: 1,
            watches: [None; INOTIFY_WATCH_CAPACITY],
            events: [InotifyEvent::empty(); INOTIFY_EVENT_CAPACITY],
            event_head: 0,
            event_len: 0,
        }
    }

    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    const fn new() -> Self {
        Self {
            used: true,
            ..Self::empty()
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

    // 把 watch 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn add_watch(
        &mut self,
        path: VfsPathBuffer,
        mask: u32,
        is_directory: bool,
    ) -> Result<i32, FdError> {
        self.ensure_used()?;
        if mask & IN_ONLYDIR != 0 && !is_directory {
            return Err(FdError::NotDirectory);
        }
        if let Some(index) = self.watch_for_path(path) {
            if mask & IN_MASK_CREATE != 0 {
                return Err(FdError::Exists);
            }
            let watch = self.watches[index].as_mut().ok_or(FdError::NoEntry)?;
            if mask & IN_MASK_ADD != 0 {
                watch.mask |= mask & !(IN_MASK_ADD | IN_MASK_CREATE);
            } else {
                watch.mask = mask & !(IN_MASK_ADD | IN_MASK_CREATE);
            }
            watch.is_directory = is_directory;
            return Ok(watch.wd);
        }

        let slot = self.free_watch().ok_or(FdError::TableFull)?;
        let wd = self.allocate_wd()?;
        self.watches[slot] = Some(InotifyWatch {
            wd,
            path,
            mask: mask & !(IN_MASK_ADD | IN_MASK_CREATE),
            is_directory,
        });
        Ok(wd)
    }

    // 从当前状态中取出 watch，并恢复缓冲区或队列的不变量。
    fn remove_watch(&mut self, wd: i32) -> Result<(), FdError> {
        self.ensure_used()?;
        let index = self.watch_for_wd(wd).ok_or(FdError::InvalidOffset)?;
        self.watches[index] = None;
        self.enqueue(InotifyEvent::new(wd, IN_IGNORED, 0, &[]));
        Ok(())
    }

    // read 是 文件描述符层 的辅助函数，负责 read 相关的状态更新或结果计算。
    fn read(&mut self, out: &mut [u8]) -> Result<usize, FdError> {
        self.ensure_used()?;
        if self.event_len == 0 {
            return Err(FdError::WouldBlock);
        }
        let first = self.events[self.event_head];
        if first.encoded_len() > out.len() {
            return Err(FdError::InvalidOffset);
        }

        let mut written = 0usize;
        while self.event_len != 0 {
            let event = self.events[self.event_head];
            let len = event.encoded_len();
            if len > out.len() - written {
                break;
            }
            event.encode(&mut out[written..written + len]);
            written += len;
            self.events[self.event_head] = InotifyEvent::empty();
            self.event_head = (self.event_head + 1) % self.events.len();
            self.event_len -= 1;
        }
        Ok(written)
    }

    // 返回 readable 字段或派生状态，让调用方无需直接访问内部结构。
    fn readable(&self) -> Result<bool, FdError> {
        self.ensure_used()?;
        Ok(self.event_len != 0)
    }

    // notify 是 文件描述符层 的辅助函数，负责 notify 相关的状态更新或结果计算。
    fn notify(
        &mut self,
        path: VfsPathBuffer,
        self_mask: u32,
        parent_mask: u32,
        is_directory: bool,
        cookie: u32,
        linked: bool,
    ) -> bool {
        if !self.used {
            return false;
        }
        let was_empty = self.event_len == 0;
        let parent = VfsPathBuffer::parent_of_absolute(path.bytes()).ok();
        let name = path_basename(path.bytes());
        let mut remove = [false; INOTIFY_WATCH_CAPACITY];
        let mut index = 0usize;
        while index < self.watches.len() {
            if let Some(watch) = self.watches[index] {
                let exact = watch.path.bytes() == path.bytes();
                let parent_matches = parent
                    .as_ref()
                    .is_some_and(|parent| parent.bytes() == watch.path.bytes());
                let (event_mask, event_name) = if exact {
                    (self_mask, &[][..])
                } else if watch.is_directory
                    && parent_matches
                    && (linked || watch.mask & IN_EXCL_UNLINK == 0)
                {
                    (parent_mask, name)
                } else {
                    (0, &[][..])
                };
                if event_mask != 0 && watch.mask & event_mask != 0 {
                    let mask = event_mask | if is_directory { IN_ISDIR } else { 0 };
                    self.enqueue(InotifyEvent::new(watch.wd, mask, cookie, event_name));
                    if watch.mask & IN_ONESHOT != 0 {
                        remove[index] = true;
                    }
                }
                if exact && self_mask & IN_DELETE_SELF != 0 {
                    remove[index] = true;
                }
            }
            index += 1;
        }

        index = 0;
        while index < remove.len() {
            if remove[index] {
                if let Some(watch) = self.watches[index].take() {
                    self.enqueue(InotifyEvent::new(watch.wd, IN_IGNORED, 0, &[]));
                }
            }
            index += 1;
        }
        was_empty && self.event_len != 0
    }

    // remap_watches 是 文件描述符层 的辅助函数，负责 remap watches 相关的状态更新或结果计算。
    fn remap_watches(&mut self, old: VfsPathBuffer, new: VfsPathBuffer) {
        if !self.used {
            return;
        }
        let mut index = 0usize;
        while index < self.watches.len() {
            if let Some(watch) = self.watches[index].as_mut() {
                if let Some(remapped) = remap_path_prefix(watch.path, old, new) {
                    watch.path = remapped;
                }
            }
            index += 1;
        }
    }

    // enqueue 是 文件描述符层 的辅助函数，负责 enqueue 相关的状态更新或结果计算。
    fn enqueue(&mut self, event: InotifyEvent) {
        if self.event_len != 0 {
            let last = (self.event_head + self.event_len - 1) % self.events.len();
            if self.events[last] == event {
                return;
            }
        }
        if self.event_len == self.events.len() {
            let last = (self.event_head + self.event_len - 1) % self.events.len();
            if self.events[last].mask != IN_Q_OVERFLOW {
                self.events[last] = InotifyEvent::new(-1, IN_Q_OVERFLOW, 0, &[]);
            }
            return;
        }
        let tail = (self.event_head + self.event_len) % self.events.len();
        self.events[tail] = event;
        self.event_len += 1;
    }

    // 处理 watch for path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn watch_for_path(&self, path: VfsPathBuffer) -> Option<usize> {
        let mut index = 0usize;
        while index < self.watches.len() {
            if self.watches[index].is_some_and(|watch| watch.path.bytes() == path.bytes()) {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // watch_for_wd 是 文件描述符层 的辅助函数，负责 watch for wd 相关的状态更新或结果计算。
    fn watch_for_wd(&self, wd: i32) -> Option<usize> {
        let mut index = 0usize;
        while index < self.watches.len() {
            if self.watches[index].is_some_and(|watch| watch.wd == wd) {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // 返回 free watch 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_watch(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.watches.len() {
            if self.watches[index].is_none() {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // 返回 allocate wd 字段或派生状态，让调用方无需直接访问内部结构。
    fn allocate_wd(&mut self) -> Result<i32, FdError> {
        let mut checked = 0usize;
        while checked <= self.watches.len() {
            let wd = self.next_wd;
            self.next_wd = self.next_wd.checked_add(1).unwrap_or(1);
            if wd > 0 && self.watch_for_wd(wd).is_none() {
                return Ok(wd);
            }
            checked += 1;
        }
        Err(FdError::TableFull)
    }
}

// InotifyWatch 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct InotifyWatch {
    wd: i32,
    path: VfsPathBuffer,
    mask: u32,
    is_directory: bool,
}

// InotifyEvent 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct InotifyEvent {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: [u8; VFS_NAME_MAX],
    name_len: usize,
}

// 集中实现 InotifyEvent 的方法，确保字段不变量只在类型内部被维护。
impl InotifyEvent {
    // 构造 文件描述符层 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            wd: 0,
            mask: 0,
            cookie: 0,
            name: [0; VFS_NAME_MAX],
            name_len: 0,
        }
    }

    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    fn new(wd: i32, mask: u32, cookie: u32, name: &[u8]) -> Self {
        let mut event = Self::empty();
        event.wd = wd;
        event.mask = mask;
        event.cookie = cookie;
        event.name_len = core::cmp::min(name.len(), event.name.len());
        event.name[..event.name_len].copy_from_slice(&name[..event.name_len]);
        event
    }

    // 返回 encoded len 字段或派生状态，让调用方无需直接访问内部结构。
    fn encoded_len(self) -> usize {
        if self.name_len == 0 {
            INOTIFY_EVENT_HEADER_SIZE
        } else {
            align_event_len(INOTIFY_EVENT_HEADER_SIZE + self.name_len + 1)
        }
    }

    // 把 encode 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
    fn encode(self, out: &mut [u8]) {
        out.fill(0);
        out[..4].copy_from_slice(&self.wd.to_le_bytes());
        out[4..8].copy_from_slice(&self.mask.to_le_bytes());
        out[8..12].copy_from_slice(&self.cookie.to_le_bytes());
        let name_bytes = (out.len() - INOTIFY_EVENT_HEADER_SIZE) as u32;
        out[12..16].copy_from_slice(&name_bytes.to_le_bytes());
        if self.name_len != 0 {
            out[INOTIFY_EVENT_HEADER_SIZE..INOTIFY_EVENT_HEADER_SIZE + self.name_len]
                .copy_from_slice(&self.name[..self.name_len]);
        }
    }
}

// 处理 path basename 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn path_basename(path: &[u8]) -> &[u8] {
    let mut start = path.len();
    while start > 1 && path[start - 1] != b'/' {
        start -= 1;
    }
    &path[start..]
}

// 处理 remap path prefix 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn remap_path_prefix(
    path: VfsPathBuffer,
    old: VfsPathBuffer,
    new: VfsPathBuffer,
) -> Option<VfsPathBuffer> {
    let path_bytes = path.bytes();
    let old_bytes = old.bytes();
    if path_bytes != old_bytes
        && !(path_bytes.len() > old_bytes.len()
            && path_bytes.starts_with(old_bytes)
            && path_bytes[old_bytes.len()] == b'/')
    {
        return None;
    }
    let suffix = &path_bytes[old_bytes.len()..];
    let mut bytes = [0u8; VFS_PATH_MAX];
    let len = new.bytes().len().checked_add(suffix.len())?;
    if len > bytes.len() {
        return None;
    }
    bytes[..new.bytes().len()].copy_from_slice(new.bytes());
    bytes[new.bytes().len()..len].copy_from_slice(suffix);
    VfsPathBuffer::from_absolute(&bytes[..len]).ok()
}

// align_event_len 是 文件描述符层 的辅助函数，负责 align event len 相关的状态更新或结果计算。
const fn align_event_len(value: usize) -> usize {
    (value + INOTIFY_EVENT_HEADER_SIZE - 1) & !(INOTIFY_EVENT_HEADER_SIZE - 1)
}

// 引入 tests 子模块，将tests 相关逻辑从当前入口拆开。
#[cfg(test)]
mod tests {
    use super::*;

    // directory_watch_queues_named_create_event 是 文件描述符层 的辅助函数，负责 directory watch queues named create event 相关的状态更新或结果计算。
    #[test]
    fn directory_watch_queues_named_create_event() {
        let mut table = InotifyTable::new();
        let (_, description) = table.create(true).unwrap();
        let watched = VfsPathBuffer::from_absolute(b"/tmp").unwrap();
        let wd = table
            .add_watch(description, watched, IN_CREATE, true)
            .unwrap();
        let child = VfsPathBuffer::from_absolute(b"/tmp/file").unwrap();

        assert_eq!(table.notify(child, 0, IN_CREATE, false, 0, true), 1);
        assert_eq!(table.readable(description), Ok(true));
        let mut out = [0u8; 64];
        let read = table.read(description, &mut out).unwrap();
        assert_eq!(read, 32);
        assert_eq!(i32::from_le_bytes(out[..4].try_into().unwrap()), wd);
        assert_eq!(u32::from_le_bytes(out[4..8].try_into().unwrap()), IN_CREATE);
        assert_eq!(&out[16..20], b"file");
    }

    // removing_watch_queues_ignored_event 是 文件描述符层 的辅助函数，负责 removing watch queues ignored event 相关的状态更新或结果计算。
    #[test]
    fn removing_watch_queues_ignored_event() {
        let mut table = InotifyTable::new();
        let (_, description) = table.create(false).unwrap();
        let watched = VfsPathBuffer::from_absolute(b"/tmp").unwrap();
        let wd = table
            .add_watch(description, watched, IN_ATTRIB, true)
            .unwrap();

        table.remove_watch(description, wd).unwrap();
        let mut out = [0u8; INOTIFY_EVENT_HEADER_SIZE];
        assert_eq!(table.read(description, &mut out), Ok(out.len()));
        assert_eq!(i32::from_le_bytes(out[..4].try_into().unwrap()), wd);
        assert_eq!(
            u32::from_le_bytes(out[4..8].try_into().unwrap()),
            IN_IGNORED
        );
    }

    // short_read_preserves_the_first_event 是 文件描述符层 的辅助函数，负责 short read preserves the first event 相关的状态更新或结果计算。
    #[test]
    fn short_read_preserves_the_first_event() {
        let mut table = InotifyTable::new();
        let (_, description) = table.create(false).unwrap();
        let watched = VfsPathBuffer::from_absolute(b"/tmp").unwrap();
        table
            .add_watch(description, watched, IN_CREATE, true)
            .unwrap();
        let child = VfsPathBuffer::from_absolute(b"/tmp/long-name").unwrap();
        table.notify(child, 0, IN_CREATE, false, 0, true);

        let mut short = [0u8; INOTIFY_EVENT_HEADER_SIZE];
        assert_eq!(
            table.read(description, &mut short),
            Err(FdError::InvalidOffset)
        );
        assert_eq!(table.readable(description), Ok(true));
    }
}
