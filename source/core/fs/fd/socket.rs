use super::*;

// SOCKET_PACKET_BYTES 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SOCKET_PACKET_BYTES: usize = 32 * 1024;
// SOCKET_TIMEVAL_BYTES 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SOCKET_TIMEVAL_BYTES: usize = 16;
// SOCKET_UNIX_PATH_BYTES 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SOCKET_UNIX_PATH_BYTES: usize = 108;
// SOCKET_BIND_DEVICE_BYTES 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SOCKET_BIND_DEVICE_BYTES: usize = 16;
// SOCKET_LISTEN_BACKLOG_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_LISTEN_BACKLOG_CAPACITY: usize = SOCKET_TABLE_CAPACITY;
// SOCKET_PACKET_POOL_CAPACITY 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_PACKET_POOL_CAPACITY: usize = SOCKET_TABLE_CAPACITY / 2;
// SOCKET_PACKET_HANDLE_NONE 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_PACKET_HANDLE_NONE: usize = 0;
// SOCKET_MIN_BUFFER_BYTES 固定长度或数量边界，相关检查统一引用这个约束。
const SOCKET_MIN_BUFFER_BYTES: usize = 1;
// SOCKET_DEFAULT_BUFFER_BYTES 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_DEFAULT_BUFFER_BYTES: usize = SOCKET_PACKET_BYTES;
// SOCKET_DEFAULT_TCP_MAXSEG 固定长度或数量边界，相关检查统一引用这个约束。
const SOCKET_DEFAULT_TCP_MAXSEG: usize = 1460;
// SOCKET_DEFAULT_IP_TTL 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_DEFAULT_IP_TTL: usize = 64;
// SOCKET_DEFAULT_IP_MULTICAST_TTL 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_DEFAULT_IP_MULTICAST_TTL: usize = 1;
// SOCKET_DEFAULT_IP_MTU_DISCOVER 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_DEFAULT_IP_MTU_DISCOVER: usize = 1;
// SOCKET_DEFAULT_IP_MTU 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_DEFAULT_IP_MTU: usize = 65_535;
// SOCKET_DEFAULT_TCP_KEEPIDLE 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_DEFAULT_TCP_KEEPIDLE: usize = 7_200;
// SOCKET_DEFAULT_TCP_KEEPINTVL 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_DEFAULT_TCP_KEEPINTVL: usize = 75;
// SOCKET_DEFAULT_TCP_KEEPCNT 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_DEFAULT_TCP_KEEPCNT: usize = 9;
// SOCKET_DEFAULT_TCP_SYNCNT 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_DEFAULT_TCP_SYNCNT: usize = 6;
// SOCKET_DEFAULT_TCP_LINGER2 是文件描述符层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_DEFAULT_TCP_LINGER2: usize = 60;

// SocketDomain 列出文件描述符层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocketDomain {
    Unix,
    Inet,
}

// SocketType 列出文件描述符层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocketType {
    Stream,
    Datagram,
    SeqPacket,
}

// SocketShutdown 列出文件描述符层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocketShutdown {
    Read,
    Write,
    Both,
}

// SocketBooleanOption 列出文件描述符层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocketBooleanOption {
    ReuseAddress,
    ReusePort,
    Broadcast,
    DontRoute,
    KeepAlive,
    NoCheck,
    OobInline,
    PassCredentials,
    PassSecurity,
    SelectErrorQueue,
    Timestamp,
    TimestampNs,
    IpReceiveOptions,
    IpReceivePacketInfo,
    IpReceiveError,
    IpReceiveTimeToLive,
    IpReceiveTypeOfService,
    IpFreeBind,
    IpTransparent,
    IpReceiveOriginalDestination,
    IpBindAddressNoPort,
    IpReceiveFragmentSize,
    IpReceiveErrorRfc4884,
    IpMulticastLoop,
    IpMulticastAll,
    TcpCork,
    TcpFastOpenConnect,
    TcpNoDelay,
    TcpQuickAck,
}

// 集中实现 SocketBooleanOption 的方法，确保字段不变量只在类型内部被维护。
impl SocketBooleanOption {
    // 返回 requires stream 字段或派生状态，让调用方无需直接访问内部结构。
    const fn requires_stream(self) -> bool {
        matches!(
            self,
            Self::TcpCork | Self::TcpFastOpenConnect | Self::TcpNoDelay | Self::TcpQuickAck
        )
    }

    // 返回 requires inet 字段或派生状态，让调用方无需直接访问内部结构。
    const fn requires_inet(self) -> bool {
        matches!(
            self,
            Self::IpReceiveOptions
                | Self::IpReceivePacketInfo
                | Self::IpReceiveError
                | Self::IpReceiveTimeToLive
                | Self::IpReceiveTypeOfService
                | Self::IpFreeBind
                | Self::IpTransparent
                | Self::IpReceiveOriginalDestination
                | Self::IpBindAddressNoPort
                | Self::IpReceiveFragmentSize
                | Self::IpReceiveErrorRfc4884
                | Self::IpMulticastLoop
                | Self::IpMulticastAll
                | Self::TcpCork
                | Self::TcpFastOpenConnect
                | Self::TcpNoDelay
                | Self::TcpQuickAck
        )
    }
}

// SocketIntegerOption 列出文件描述符层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocketIntegerOption {
    ReceiveBuffer,
    SendBuffer,
    ReceiveLowWater,
    SendLowWater,
    Priority,
    Mark,
    BusyPoll,
    IpTypeOfService,
    IpTimeToLive,
    IpMtuDiscover,
    IpMinimumTimeToLive,
    IpMulticastTimeToLive,
    IpMulticastInterface,
    IpUnicastInterface,
    IpMaximumTransmissionUnit,
    TcpKeepIdle,
    TcpKeepInterval,
    TcpKeepCount,
    TcpSynCount,
    TcpLinger2,
    TcpDeferAccept,
    TcpWindowClamp,
    TcpUserTimeout,
    TcpNotSentLowWater,
    TcpTransmitDelay,
    TcpMaxSegment,
}

// 集中实现 SocketIntegerOption 的方法，确保字段不变量只在类型内部被维护。
impl SocketIntegerOption {
    // 返回 requires stream 字段或派生状态，让调用方无需直接访问内部结构。
    const fn requires_stream(self) -> bool {
        matches!(
            self,
            Self::TcpKeepIdle
                | Self::TcpKeepInterval
                | Self::TcpKeepCount
                | Self::TcpSynCount
                | Self::TcpLinger2
                | Self::TcpDeferAccept
                | Self::TcpWindowClamp
                | Self::TcpUserTimeout
                | Self::TcpNotSentLowWater
                | Self::TcpTransmitDelay
                | Self::TcpMaxSegment
        )
    }

    // 返回 requires inet 字段或派生状态，让调用方无需直接访问内部结构。
    const fn requires_inet(self) -> bool {
        matches!(
            self,
            Self::IpTypeOfService
                | Self::IpTimeToLive
                | Self::IpMtuDiscover
                | Self::IpMinimumTimeToLive
                | Self::IpMulticastTimeToLive
                | Self::IpMulticastInterface
                | Self::IpUnicastInterface
                | Self::IpMaximumTransmissionUnit
                | Self::TcpKeepIdle
                | Self::TcpKeepInterval
                | Self::TcpKeepCount
                | Self::TcpSynCount
                | Self::TcpLinger2
                | Self::TcpDeferAccept
                | Self::TcpWindowClamp
                | Self::TcpUserTimeout
                | Self::TcpNotSentLowWater
                | Self::TcpTransmitDelay
                | Self::TcpMaxSegment
        )
    }
}

// SocketLinger 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocketLinger {
    enabled: bool,
    seconds: i32,
}

// 集中实现 SocketLinger 的方法，确保字段不变量只在类型内部被维护。
impl SocketLinger {
    // disabled 是 文件描述符层 的辅助函数，负责 disabled 相关的状态更新或结果计算。
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            seconds: 0,
        }
    }

    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(enabled: bool, seconds: i32) -> Self {
        Self { enabled, seconds }
    }

    // 返回 enabled 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn enabled(self) -> bool {
        self.enabled
    }

    // 返回 seconds 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn seconds(self) -> i32 {
        self.seconds
    }
}

// SocketAddress 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocketAddress {
    address: [u8; 4],
    port: u16,
}

// SocketUnixAddress 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocketUnixAddress {
    path: [u8; SOCKET_UNIX_PATH_BYTES],
    len: usize,
    abstract_namespace: bool,
}

// SocketInfo 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocketInfo {
    domain: SocketDomain,
    socket_type: SocketType,
    protocol: usize,
    accepting: bool,
}

// 集中实现 SocketInfo 的方法，确保字段不变量只在类型内部被维护。
impl SocketInfo {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    const fn new(
        domain: SocketDomain,
        socket_type: SocketType,
        protocol: usize,
        accepting: bool,
    ) -> Self {
        Self {
            domain,
            socket_type,
            protocol,
            accepting,
        }
    }

    // 返回 domain 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn domain(self) -> SocketDomain {
        self.domain
    }

    // 返回 socket type 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn socket_type(self) -> SocketType {
        self.socket_type
    }

    // 返回 protocol 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn protocol(self) -> usize {
        self.protocol
    }

    // 返回 accepting 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn accepting(self) -> bool {
        self.accepting
    }
}

// 集中实现 SocketType 的方法，确保字段不变量只在类型内部被维护。
impl SocketType {
    // 返回 connection oriented 字段或派生状态，让调用方无需直接访问内部结构。
    const fn connection_oriented(self) -> bool {
        matches!(self, Self::Stream | Self::SeqPacket)
    }

    // 返回 preserves message boundary 字段或派生状态，让调用方无需直接访问内部结构。
    const fn preserves_message_boundary(self) -> bool {
        matches!(self, Self::Datagram | Self::SeqPacket)
    }
}

// SocketPeerCredentials 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocketPeerCredentials {
    pid: usize,
    uid: u32,
    gid: u32,
}

// 集中实现 SocketPeerCredentials 的方法，确保字段不变量只在类型内部被维护。
impl SocketPeerCredentials {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(pid: usize, uid: u32, gid: u32) -> Self {
        Self { pid, uid, gid }
    }

    // 构造 文件描述符层 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn root() -> Self {
        Self {
            pid: 0,
            uid: 0,
            gid: 0,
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

    // 返回 gid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn gid(self) -> u32 {
        self.gid
    }
}

// SocketEndpoint 列出文件描述符层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocketEndpoint {
    Inet(SocketAddress),
    UnixUnnamed,
    UnixPath(SocketUnixAddress),
}

// SocketReceiveMode 列出文件描述符层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocketReceiveMode {
    Consume,
    Peek,
}

// SocketReceiveResult 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocketReceiveResult {
    copied: usize,
    available: usize,
    consumed: usize,
    from: SocketEndpoint,
    credentials: Option<SocketPeerCredentials>,
}

// 集中实现 SocketReceiveResult 的方法，确保字段不变量只在类型内部被维护。
impl SocketReceiveResult {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    const fn new(
        copied: usize,
        available: usize,
        consumed: usize,
        from: SocketEndpoint,
        credentials: Option<SocketPeerCredentials>,
    ) -> Self {
        Self {
            copied,
            available,
            consumed,
            from,
            credentials,
        }
    }

    // 返回 copied 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn copied(self) -> usize {
        self.copied
    }

    // 返回 available 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn available(self) -> usize {
        self.available
    }

    // 返回 consumed 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn consumed(self) -> usize {
        self.consumed
    }

    // 返回 from 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn from(self) -> SocketEndpoint {
        self.from
    }

    // 返回 credentials 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn credentials(self) -> Option<SocketPeerCredentials> {
        self.credentials
    }
}

// 集中实现 SocketAddress 的方法，确保字段不变量只在类型内部被维护。
impl SocketAddress {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(address: [u8; 4], port: u16) -> Self {
        Self { address, port }
    }

    // unspecified 是 文件描述符层 的辅助函数，负责 unspecified 相关的状态更新或结果计算。
    pub const fn unspecified() -> Self {
        Self {
            address: [0, 0, 0, 0],
            port: 0,
        }
    }

    // 返回 address 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn address(self) -> [u8; 4] {
        self.address
    }

    // 返回 port 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn port(self) -> u16 {
        self.port
    }

    // 构造 with port 对应值，并在入口处建立字段之间的不变量。
    const fn with_port(self, port: u16) -> Self {
        Self {
            address: self.address,
            port,
        }
    }

    // accepts 是 文件描述符层 的辅助函数，负责 accepts 相关的状态更新或结果计算。
    fn accepts(self, target: Self) -> bool {
        self.port == target.port
            && (self.address == [0, 0, 0, 0]
                || target.address == [0, 0, 0, 0]
                || self.address == target.address)
    }

    // conflicts 是 文件描述符层 的辅助函数，负责 conflicts 相关的状态更新或结果计算。
    fn conflicts(self, other: Self) -> bool {
        self.port == other.port
            && (self.address == [0, 0, 0, 0]
                || other.address == [0, 0, 0, 0]
                || self.address == other.address)
    }
}

// 集中实现 SocketUnixAddress 的方法，确保字段不变量只在类型内部被维护。
impl SocketUnixAddress {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        path: [u8; SOCKET_UNIX_PATH_BYTES],
        len: usize,
        abstract_namespace: bool,
    ) -> Self {
        Self {
            path,
            len,
            abstract_namespace,
        }
    }

    // 返回 path 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn path(self) -> [u8; SOCKET_UNIX_PATH_BYTES] {
        self.path
    }

    // 返回 len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn len(self) -> usize {
        self.len
    }

    // 返回 abstract namespace 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn abstract_namespace(self) -> bool {
        self.abstract_namespace
    }

    // matches 是 文件描述符层 的辅助函数，负责 matches 相关的状态更新或结果计算。
    fn matches(self, other: Self) -> bool {
        if self.len != other.len || self.abstract_namespace != other.abstract_namespace {
            return false;
        }
        let mut index = 0usize;
        while index < self.len {
            if self.path[index] != other.path[index] {
                return false;
            }
            index += 1;
        }
        true
    }
}

// 集中实现 SocketEndpoint 的方法，确保字段不变量只在类型内部被维护。
impl SocketEndpoint {
    // 返回 domain 字段或派生状态，让调用方无需直接访问内部结构。
    const fn domain(self) -> SocketDomain {
        match self {
            SocketEndpoint::Inet(_) => SocketDomain::Inet,
            SocketEndpoint::UnixUnnamed | SocketEndpoint::UnixPath(_) => SocketDomain::Unix,
        }
    }

    // unnamed_for_domain 是 文件描述符层 的辅助函数，负责 unnamed for domain 相关的状态更新或结果计算。
    const fn unnamed_for_domain(domain: SocketDomain) -> Self {
        match domain {
            SocketDomain::Inet => SocketEndpoint::Inet(SocketAddress::unspecified()),
            SocketDomain::Unix => SocketEndpoint::UnixUnnamed,
        }
    }

    // accepts 是 文件描述符层 的辅助函数，负责 accepts 相关的状态更新或结果计算。
    fn accepts(self, target: Self) -> bool {
        match (self, target) {
            (SocketEndpoint::Inet(local), SocketEndpoint::Inet(target)) => local.accepts(target),
            (SocketEndpoint::UnixPath(local), SocketEndpoint::UnixPath(target)) => {
                local.matches(target)
            }
            _ => false,
        }
    }

    // conflicts 是 文件描述符层 的辅助函数，负责 conflicts 相关的状态更新或结果计算。
    fn conflicts(self, other: Self) -> bool {
        match (self, other) {
            (SocketEndpoint::Inet(left), SocketEndpoint::Inet(right)) => left.conflicts(right),
            (SocketEndpoint::UnixPath(left), SocketEndpoint::UnixPath(right)) => {
                left.matches(right)
            }
            _ => false,
        }
    }
}

// SocketTable 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocketTable {
    sockets: [Socket; SOCKET_TABLE_CAPACITY],
    packets: [SocketPacket; SOCKET_PACKET_POOL_CAPACITY],
    next_ephemeral_port: u16,
}

// 集中实现 SocketTable 的方法，确保字段不变量只在类型内部被维护。
impl SocketTable {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            sockets: [Socket::empty(); SOCKET_TABLE_CAPACITY],
            packets: [SocketPacket::empty(); SOCKET_PACKET_POOL_CAPACITY],
            next_ephemeral_port: 49152,
        }
    }

    // Keep boot stack usage bounded by one element, independent of pool capacity.
    #[inline(never)]
    pub fn reset(&mut self) {
        self.sockets.fill(Socket::empty());
        self.packets.fill(SocketPacket::empty());
        self.next_ephemeral_port = 49152;
    }

    // 返回 allocate packet 字段或派生状态，让调用方无需直接访问内部结构。
    fn allocate_packet(&mut self) -> Result<usize, FdError> {
        let mut index = 0usize;
        while index < self.packets.len() {
            if !self.packets[index].used {
                self.packets[index].used = true;
                return Ok(packet_handle(index));
            }
            index += 1;
        }
        Err(FdError::WouldBlock)
    }

    // 释放 packet 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
    fn release_packet(&mut self, handle: usize) {
        if handle == SOCKET_PACKET_HANDLE_NONE {
            return;
        }
        if let Some(index) = packet_index(handle) {
            if index < self.packets.len() {
                self.packets[index] = SocketPacket::empty();
            }
        }
    }

    // 确认 incoming packet 的前置条件已经满足，失败时保持现有状态不变。
    fn ensure_incoming_packet(&mut self, socket_id: usize) -> Result<usize, FdError> {
        let handle = self.sockets[socket_id].incoming_packet;
        if handle != SOCKET_PACKET_HANDLE_NONE {
            return Ok(handle);
        }
        let handle = self.allocate_packet()?;
        self.sockets[socket_id].incoming_packet = handle;
        Ok(handle)
    }

    // clear_incoming 是 文件描述符层 的辅助函数，负责 clear incoming 相关的状态更新或结果计算。
    fn clear_incoming(&mut self, socket_id: usize) {
        let handle = self.sockets[socket_id].incoming_packet;
        self.sockets[socket_id].incoming_packet = SOCKET_PACKET_HANDLE_NONE;
        self.sockets[socket_id].incoming_offset = 0;
        self.sockets[socket_id].incoming_len = 0;
        self.sockets[socket_id].incoming_from = None;
        self.sockets[socket_id].incoming_credentials = None;
        self.release_packet(handle);
    }

    // packet_bytes 是 文件描述符层 的辅助函数，负责 packet bytes 相关的状态更新或结果计算。
    fn packet_bytes(&self, handle: usize) -> Result<&[u8; SOCKET_PACKET_BYTES], FdError> {
        let index = packet_index(handle).ok_or(FdError::WouldBlock)?;
        if index >= self.packets.len() || !self.packets[index].used {
            return Err(FdError::WouldBlock);
        }
        Ok(&self.packets[index].bytes)
    }

    // packet_bytes_mut 是 文件描述符层 的辅助函数，负责 packet bytes mut 相关的状态更新或结果计算。
    fn packet_bytes_mut(
        &mut self,
        handle: usize,
    ) -> Result<&mut [u8; SOCKET_PACKET_BYTES], FdError> {
        let index = packet_index(handle).ok_or(FdError::WouldBlock)?;
        if index >= self.packets.len() || !self.packets[index].used {
            return Err(FdError::WouldBlock);
        }
        Ok(&mut self.packets[index].bytes)
    }

    // create 是 文件描述符层 的辅助函数，负责 create 相关的状态更新或结果计算。
    pub fn create(
        &mut self,
        domain: SocketDomain,
        socket_type: SocketType,
        protocol: usize,
        nonblocking: bool,
        credentials: SocketPeerCredentials,
    ) -> Result<(usize, OpenFileDescription), FdError> {
        let socket_id = self.free_socket().ok_or(FdError::TableFull)?;
        self.sockets[socket_id] = Socket::new(domain, socket_type, protocol, credentials);
        Ok((
            socket_id,
            OpenFileDescription::socket(socket_id, nonblocking),
        ))
    }

    // create_pair 是 文件描述符层 的辅助函数，负责 create pair 相关的状态更新或结果计算。
    pub fn create_pair(
        &mut self,
        socket_type: SocketType,
        protocol: usize,
        nonblocking: bool,
        credentials: SocketPeerCredentials,
    ) -> Result<(usize, OpenFileDescription, usize, OpenFileDescription), FdError> {
        let first_id = self.free_socket().ok_or(FdError::TableFull)?;
        self.sockets[first_id] =
            Socket::new(SocketDomain::Unix, socket_type, protocol, credentials);
        let Some(second_id) = self.free_socket() else {
            self.sockets[first_id] = Socket::empty();
            return Err(FdError::TableFull);
        };
        self.sockets[second_id] =
            Socket::new(SocketDomain::Unix, socket_type, protocol, credentials);
        self.sockets[first_id].connected = true;
        self.sockets[first_id].peer_socket = Some(second_id);
        self.sockets[second_id].connected = true;
        self.sockets[second_id].peer_socket = Some(first_id);
        Ok((
            first_id,
            OpenFileDescription::socket(first_id, nonblocking),
            second_id,
            OpenFileDescription::socket(second_id, nonblocking),
        ))
    }

    // release 是 文件描述符层 的辅助函数，负责 release 相关的状态更新或结果计算。
    pub fn release(&mut self, socket_id: usize) -> Result<(), FdError> {
        if socket_id >= self.sockets.len() || !self.sockets[socket_id].used {
            return Err(FdError::BadFileDescriptor);
        }
        let pending_snapshot = self.sockets[socket_id];
        let pending_len = pending_snapshot.pending_len;
        let mut pending_index = 0usize;
        while pending_index < pending_len {
            let accepted_id = pending_snapshot.pending_at(pending_index);
            if accepted_id < self.sockets.len() && self.sockets[accepted_id].used {
                if let Some(peer_id) = self.sockets[accepted_id].peer_socket {
                    if peer_id < self.sockets.len() && self.sockets[peer_id].used {
                        self.sockets[peer_id].peer_socket = None;
                        self.sockets[peer_id].peer_closed = true;
                    }
                }
                self.clear_incoming(accepted_id);
                self.sockets[accepted_id] = Socket::empty();
            }
            pending_index += 1;
        }
        self.clear_incoming(socket_id);
        self.sockets[socket_id] = Socket::empty();
        let mut index = 0usize;
        while index < self.sockets.len() {
            self.sockets[index].remove_pending_accepted(socket_id);
            if self.sockets[index].peer_socket == Some(socket_id) {
                self.sockets[index].peer_socket = None;
                self.sockets[index].peer_closed = true;
            }
            index += 1;
        }
        Ok(())
    }

    // bind 是 文件描述符层 的辅助函数，负责 bind 相关的状态更新或结果计算。
    pub fn bind(
        &mut self,
        description: OpenFileDescription,
        endpoint: SocketEndpoint,
    ) -> Result<(), FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        if endpoint.domain() != self.sockets[socket_id].domain {
            return Err(FdError::InvalidOffset);
        }
        let local = match endpoint {
            SocketEndpoint::Inet(address) if address.port() == 0 => {
                SocketEndpoint::Inet(address.with_port(self.allocate_ephemeral_port()?))
            }
            SocketEndpoint::UnixUnnamed => return Err(FdError::InvalidOffset),
            other => other,
        };
        if self.local_endpoint_in_use(socket_id, local) {
            return Err(FdError::ResourceBusy);
        }
        self.sockets[socket_id].local = Some(local);
        Ok(())
    }

    // listen 是 文件描述符层 的辅助函数，负责 listen 相关的状态更新或结果计算。
    pub fn listen(
        &mut self,
        description: OpenFileDescription,
        backlog: usize,
    ) -> Result<(), FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        if !self.sockets[socket_id].socket_type.connection_oriented() {
            return Err(FdError::InvalidOffset);
        }
        if self.sockets[socket_id].local.is_none() {
            if self.sockets[socket_id].domain != SocketDomain::Inet {
                return Err(FdError::InvalidOffset);
            }
            self.sockets[socket_id].local = Some(SocketEndpoint::Inet(
                SocketAddress::unspecified().with_port(self.allocate_ephemeral_port()?),
            ));
        }
        self.sockets[socket_id].listening = true;
        self.sockets[socket_id].listen_backlog = backlog_limit(backlog);
        Ok(())
    }

    // connect 是 文件描述符层 的辅助函数，负责 connect 相关的状态更新或结果计算。
    pub fn connect(
        &mut self,
        description: OpenFileDescription,
        remote: SocketEndpoint,
    ) -> Result<Option<usize>, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        if remote.domain() != self.sockets[socket_id].domain {
            return Err(FdError::InvalidOffset);
        }
        if self.sockets[socket_id].socket_type.connection_oriented() {
            if self.sockets[socket_id].connected {
                return Err(FdError::AlreadyConnected);
            }
            let listener = self
                .find_listener(remote)
                .ok_or(FdError::ConnectionRefused)?;
            if self.sockets[listener].pending_len >= self.sockets[listener].listen_backlog {
                return Err(FdError::WouldBlock);
            }
            let accepted_id = self.free_socket().ok_or(FdError::TableFull)?;
            if self.sockets[socket_id].local.is_none() {
                let local = self.default_client_endpoint(remote)?;
                self.sockets[socket_id].local = Some(local);
            }
            let local =
                self.sockets[socket_id]
                    .local
                    .unwrap_or(SocketEndpoint::unnamed_for_domain(
                        self.sockets[socket_id].domain,
                    ));
            self.sockets[accepted_id] =
                Socket::accepted_from(self.sockets[listener], remote, local);
            self.sockets[accepted_id].peer_socket = Some(socket_id);
            self.sockets[socket_id].peer = Some(remote);
            self.sockets[socket_id].connected = true;
            self.sockets[socket_id].peer_socket = Some(accepted_id);
            self.sockets[listener].push_pending_accepted(accepted_id)?;
            return Ok(Some(listener));
        }
        if self.sockets[socket_id].socket_type == SocketType::Datagram
            && remote.domain() == SocketDomain::Unix
            && self.find_datagram_receiver(remote).is_none()
        {
            return Err(FdError::ConnectionRefused);
        }
        if self.sockets[socket_id].local.is_none() {
            let local = self.default_client_endpoint(remote)?;
            self.sockets[socket_id].local = Some(local);
        }
        self.sockets[socket_id].peer = Some(remote);
        self.sockets[socket_id].connected = true;
        Ok(None)
    }

    // accept 是 文件描述符层 的辅助函数，负责 accept 相关的状态更新或结果计算。
    pub fn accept(
        &mut self,
        description: OpenFileDescription,
        nonblocking: bool,
    ) -> Result<(usize, OpenFileDescription, SocketEndpoint), FdError> {
        let listener_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(listener_id)?;
        if !self.sockets[listener_id].socket_type.connection_oriented() {
            return Err(FdError::NotSupported);
        }
        if !self.sockets[listener_id].listening {
            return Err(FdError::InvalidOffset);
        }
        let accepted_id = self.sockets[listener_id]
            .pop_pending_accepted()
            .ok_or(FdError::WouldBlock)?;
        self.ensure_socket(accepted_id)?;
        let peer = self.sockets[accepted_id]
            .peer
            .unwrap_or(SocketEndpoint::unnamed_for_domain(
                self.sockets[accepted_id].domain,
            ));
        Ok((
            accepted_id,
            OpenFileDescription::socket(accepted_id, nonblocking),
            peer,
        ))
    }

    // 计算或更新 local address，保持页对齐、权限位和地址边界一致。
    pub fn local_address(
        &self,
        description: OpenFileDescription,
    ) -> Result<SocketAddress, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        match self.sockets[socket_id].local {
            Some(SocketEndpoint::Inet(address)) => Ok(address),
            None if self.sockets[socket_id].domain == SocketDomain::Inet => {
                Ok(SocketAddress::unspecified())
            }
            _ => Err(FdError::InvalidOffset),
        }
    }

    // local_endpoint 是 文件描述符层 的辅助函数，负责 local endpoint 相关的状态更新或结果计算。
    pub fn local_endpoint(
        &self,
        description: OpenFileDescription,
    ) -> Result<SocketEndpoint, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        let socket = self.sockets[socket_id];
        Ok(socket
            .local
            .unwrap_or(SocketEndpoint::unnamed_for_domain(socket.domain)))
    }

    // peer_endpoint 是 文件描述符层 的辅助函数，负责 peer endpoint 相关的状态更新或结果计算。
    pub fn peer_endpoint(
        &self,
        description: OpenFileDescription,
    ) -> Result<SocketEndpoint, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        let socket = self.sockets[socket_id];
        match socket.domain {
            SocketDomain::Unix if socket.connected => {
                Ok(socket.peer.unwrap_or(SocketEndpoint::UnixUnnamed))
            }
            SocketDomain::Unix => Err(FdError::NotConnected),
            SocketDomain::Inet => socket.peer.ok_or(FdError::NotConnected),
        }
    }

    // socket_type 是 文件描述符层 的辅助函数，负责 socket type 相关的状态更新或结果计算。
    pub fn socket_type(&self, description: OpenFileDescription) -> Result<SocketType, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        Ok(self.sockets[socket_id].socket_type)
    }

    // info 是 文件描述符层 的辅助函数，负责 info 相关的状态更新或结果计算。
    pub fn info(&self, description: OpenFileDescription) -> Result<SocketInfo, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        let socket = self.sockets[socket_id];
        Ok(SocketInfo::new(
            socket.domain,
            socket.socket_type,
            socket.protocol,
            socket.listening,
        ))
    }

    // peer_credentials 是 文件描述符层 的辅助函数，负责 peer credentials 相关的状态更新或结果计算。
    pub fn peer_credentials(
        &self,
        description: OpenFileDescription,
    ) -> Result<SocketPeerCredentials, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        let socket = self.sockets[socket_id];
        if let Some(peer_socket) = socket.peer_socket {
            self.ensure_socket(peer_socket)?;
            return Ok(self.sockets[peer_socket].credentials);
        }
        if socket.socket_type == SocketType::Datagram {
            if let Some(peer) = socket.peer {
                if let Some(receiver) = self.find_datagram_receiver(peer) {
                    return Ok(self.sockets[receiver].credentials);
                }
            }
        }
        Err(FdError::NotConnected)
    }

    // set_peek_offset 是 文件描述符层 的辅助函数，负责 set peek offset 相关的状态更新或结果计算。
    pub fn set_peek_offset(
        &mut self,
        description: OpenFileDescription,
        offset: i32,
    ) -> Result<(), FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        if offset < -1 {
            return Err(FdError::InvalidOffset);
        }
        self.sockets[socket_id].peek_offset = offset;
        Ok(())
    }

    // peek_offset 是 文件描述符层 的辅助函数，负责 peek offset 相关的状态更新或结果计算。
    pub fn peek_offset(&self, description: OpenFileDescription) -> Result<i32, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        Ok(self.sockets[socket_id].peek_offset)
    }

    // set_bind_device 是 文件描述符层 的辅助函数，负责 set bind device 相关的状态更新或结果计算。
    pub fn set_bind_device(
        &mut self,
        description: OpenFileDescription,
        name: &[u8],
    ) -> Result<(), FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        if name.len() > SOCKET_BIND_DEVICE_BYTES {
            return Err(FdError::InvalidOffset);
        }
        let len = nul_terminated_len(name);
        if len == 0 {
            self.sockets[socket_id].bind_device = [0; SOCKET_BIND_DEVICE_BYTES];
            self.sockets[socket_id].bind_device_len = 0;
            return Ok(());
        }
        if len != 2 || name[0] != b'l' || name[1] != b'o' {
            return Err(FdError::InvalidOffset);
        }
        self.sockets[socket_id].bind_device = [0; SOCKET_BIND_DEVICE_BYTES];
        self.sockets[socket_id].bind_device[..len].copy_from_slice(&name[..len]);
        self.sockets[socket_id].bind_device_len = len;
        Ok(())
    }

    // bind_device 是 文件描述符层 的辅助函数，负责 bind device 相关的状态更新或结果计算。
    pub fn bind_device(
        &self,
        description: OpenFileDescription,
        out: &mut [u8; SOCKET_BIND_DEVICE_BYTES],
    ) -> Result<usize, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        let len = self.sockets[socket_id].bind_device_len;
        out[..len].copy_from_slice(&self.sockets[socket_id].bind_device[..len]);
        if len != 0 && len < out.len() {
            out[len] = 0;
            return Ok(len + 1);
        }
        Ok(len)
    }

    // set_timeout 是 文件描述符层 的辅助函数，负责 set timeout 相关的状态更新或结果计算。
    pub fn set_timeout(
        &mut self,
        description: OpenFileDescription,
        receive: bool,
        value: &[u8],
    ) -> Result<(), FdError> {
        if value.len() != SOCKET_TIMEVAL_BYTES {
            return Err(FdError::InvalidOffset);
        }
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        if receive {
            self.sockets[socket_id]
                .receive_timeout
                .copy_from_slice(value);
        } else {
            self.sockets[socket_id].send_timeout.copy_from_slice(value);
        }
        Ok(())
    }

    // timeout 是 文件描述符层 的辅助函数，负责 timeout 相关的状态更新或结果计算。
    pub fn timeout(
        &self,
        description: OpenFileDescription,
        receive: bool,
    ) -> Result<[u8; SOCKET_TIMEVAL_BYTES], FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        Ok(if receive {
            self.sockets[socket_id].receive_timeout
        } else {
            self.sockets[socket_id].send_timeout
        })
    }

    // set_boolean_option 是 文件描述符层 的辅助函数，负责 set boolean option 相关的状态更新或结果计算。
    pub fn set_boolean_option(
        &mut self,
        description: OpenFileDescription,
        option: SocketBooleanOption,
        enabled: bool,
    ) -> Result<(), FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        if option.requires_inet() && self.sockets[socket_id].domain != SocketDomain::Inet {
            return Err(FdError::InvalidOffset);
        }
        if option.requires_stream() && self.sockets[socket_id].socket_type != SocketType::Stream {
            return Err(FdError::InvalidOffset);
        }
        match option {
            SocketBooleanOption::ReuseAddress => self.sockets[socket_id].reuse_address = enabled,
            SocketBooleanOption::ReusePort => self.sockets[socket_id].reuse_port = enabled,
            SocketBooleanOption::Broadcast => self.sockets[socket_id].broadcast = enabled,
            SocketBooleanOption::DontRoute => self.sockets[socket_id].dont_route = enabled,
            SocketBooleanOption::KeepAlive => self.sockets[socket_id].keepalive = enabled,
            SocketBooleanOption::NoCheck => self.sockets[socket_id].no_check = enabled,
            SocketBooleanOption::OobInline => self.sockets[socket_id].oob_inline = enabled,
            SocketBooleanOption::PassCredentials => self.sockets[socket_id].passcred = enabled,
            SocketBooleanOption::PassSecurity => self.sockets[socket_id].passsec = enabled,
            SocketBooleanOption::SelectErrorQueue => {
                self.sockets[socket_id].select_error_queue = enabled;
            }
            SocketBooleanOption::Timestamp => self.sockets[socket_id].timestamp = enabled,
            SocketBooleanOption::TimestampNs => self.sockets[socket_id].timestamp_ns = enabled,
            SocketBooleanOption::IpReceiveOptions => {
                self.sockets[socket_id].ip_receive_options = enabled;
            }
            SocketBooleanOption::IpReceivePacketInfo => {
                self.sockets[socket_id].ip_receive_packet_info = enabled;
            }
            SocketBooleanOption::IpReceiveError => {
                self.sockets[socket_id].ip_receive_error = enabled;
            }
            SocketBooleanOption::IpReceiveTimeToLive => {
                self.sockets[socket_id].ip_receive_ttl = enabled;
            }
            SocketBooleanOption::IpReceiveTypeOfService => {
                self.sockets[socket_id].ip_receive_tos = enabled;
            }
            SocketBooleanOption::IpFreeBind => self.sockets[socket_id].ip_freebind = enabled,
            SocketBooleanOption::IpTransparent => {
                self.sockets[socket_id].ip_transparent = enabled;
            }
            SocketBooleanOption::IpReceiveOriginalDestination => {
                self.sockets[socket_id].ip_receive_original_destination = enabled;
            }
            SocketBooleanOption::IpBindAddressNoPort => {
                self.sockets[socket_id].ip_bind_address_no_port = enabled;
            }
            SocketBooleanOption::IpReceiveFragmentSize => {
                self.sockets[socket_id].ip_receive_fragment_size = enabled;
            }
            SocketBooleanOption::IpReceiveErrorRfc4884 => {
                self.sockets[socket_id].ip_receive_error_rfc4884 = enabled;
            }
            SocketBooleanOption::IpMulticastLoop => {
                self.sockets[socket_id].ip_multicast_loop = enabled;
            }
            SocketBooleanOption::IpMulticastAll => {
                self.sockets[socket_id].ip_multicast_all = enabled;
            }
            SocketBooleanOption::TcpCork => self.sockets[socket_id].tcp_cork = enabled,
            SocketBooleanOption::TcpFastOpenConnect => {
                self.sockets[socket_id].tcp_fastopen_connect = enabled;
            }
            SocketBooleanOption::TcpNoDelay => self.sockets[socket_id].tcp_nodelay = enabled,
            SocketBooleanOption::TcpQuickAck => self.sockets[socket_id].tcp_quickack = enabled,
        }
        Ok(())
    }

    // boolean_option 是 文件描述符层 的辅助函数，负责 boolean option 相关的状态更新或结果计算。
    pub fn boolean_option(
        &self,
        description: OpenFileDescription,
        option: SocketBooleanOption,
    ) -> Result<bool, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        if option.requires_inet() && self.sockets[socket_id].domain != SocketDomain::Inet {
            return Err(FdError::InvalidOffset);
        }
        if option.requires_stream() && self.sockets[socket_id].socket_type != SocketType::Stream {
            return Err(FdError::InvalidOffset);
        }
        Ok(match option {
            SocketBooleanOption::ReuseAddress => self.sockets[socket_id].reuse_address,
            SocketBooleanOption::ReusePort => self.sockets[socket_id].reuse_port,
            SocketBooleanOption::Broadcast => self.sockets[socket_id].broadcast,
            SocketBooleanOption::DontRoute => self.sockets[socket_id].dont_route,
            SocketBooleanOption::KeepAlive => self.sockets[socket_id].keepalive,
            SocketBooleanOption::NoCheck => self.sockets[socket_id].no_check,
            SocketBooleanOption::OobInline => self.sockets[socket_id].oob_inline,
            SocketBooleanOption::PassCredentials => self.sockets[socket_id].passcred,
            SocketBooleanOption::PassSecurity => self.sockets[socket_id].passsec,
            SocketBooleanOption::SelectErrorQueue => self.sockets[socket_id].select_error_queue,
            SocketBooleanOption::Timestamp => self.sockets[socket_id].timestamp,
            SocketBooleanOption::TimestampNs => self.sockets[socket_id].timestamp_ns,
            SocketBooleanOption::IpReceiveOptions => self.sockets[socket_id].ip_receive_options,
            SocketBooleanOption::IpReceivePacketInfo => {
                self.sockets[socket_id].ip_receive_packet_info
            }
            SocketBooleanOption::IpReceiveError => self.sockets[socket_id].ip_receive_error,
            SocketBooleanOption::IpReceiveTimeToLive => self.sockets[socket_id].ip_receive_ttl,
            SocketBooleanOption::IpReceiveTypeOfService => self.sockets[socket_id].ip_receive_tos,
            SocketBooleanOption::IpFreeBind => self.sockets[socket_id].ip_freebind,
            SocketBooleanOption::IpTransparent => self.sockets[socket_id].ip_transparent,
            SocketBooleanOption::IpReceiveOriginalDestination => {
                self.sockets[socket_id].ip_receive_original_destination
            }
            SocketBooleanOption::IpBindAddressNoPort => {
                self.sockets[socket_id].ip_bind_address_no_port
            }
            SocketBooleanOption::IpReceiveFragmentSize => {
                self.sockets[socket_id].ip_receive_fragment_size
            }
            SocketBooleanOption::IpReceiveErrorRfc4884 => {
                self.sockets[socket_id].ip_receive_error_rfc4884
            }
            SocketBooleanOption::IpMulticastLoop => self.sockets[socket_id].ip_multicast_loop,
            SocketBooleanOption::IpMulticastAll => self.sockets[socket_id].ip_multicast_all,
            SocketBooleanOption::TcpCork => self.sockets[socket_id].tcp_cork,
            SocketBooleanOption::TcpFastOpenConnect => self.sockets[socket_id].tcp_fastopen_connect,
            SocketBooleanOption::TcpNoDelay => self.sockets[socket_id].tcp_nodelay,
            SocketBooleanOption::TcpQuickAck => self.sockets[socket_id].tcp_quickack,
        })
    }

    // set_integer_option 是 文件描述符层 的辅助函数，负责 set integer option 相关的状态更新或结果计算。
    pub fn set_integer_option(
        &mut self,
        description: OpenFileDescription,
        option: SocketIntegerOption,
        value: usize,
    ) -> Result<(), FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        if option.requires_inet() && self.sockets[socket_id].domain != SocketDomain::Inet {
            return Err(FdError::InvalidOffset);
        }
        if option.requires_stream() && self.sockets[socket_id].socket_type != SocketType::Stream {
            return Err(FdError::InvalidOffset);
        }
        match option {
            SocketIntegerOption::ReceiveBuffer => {
                if value < SOCKET_MIN_BUFFER_BYTES {
                    return Err(FdError::InvalidOffset);
                }
                let value = core::cmp::min(value, SOCKET_PACKET_BYTES);
                self.sockets[socket_id].receive_buffer = value;
                self.sockets[socket_id].receive_low_water =
                    core::cmp::min(self.sockets[socket_id].receive_low_water, value);
            }
            SocketIntegerOption::SendBuffer => {
                if value < SOCKET_MIN_BUFFER_BYTES {
                    return Err(FdError::InvalidOffset);
                }
                let value = core::cmp::min(value, SOCKET_PACKET_BYTES);
                self.sockets[socket_id].send_buffer = value;
                self.sockets[socket_id].send_low_water =
                    core::cmp::min(self.sockets[socket_id].send_low_water, value);
            }
            SocketIntegerOption::ReceiveLowWater => {
                if value < SOCKET_MIN_BUFFER_BYTES {
                    return Err(FdError::InvalidOffset);
                }
                self.sockets[socket_id].receive_low_water =
                    core::cmp::min(value, self.sockets[socket_id].receive_capacity());
            }
            SocketIntegerOption::SendLowWater => {
                if value < SOCKET_MIN_BUFFER_BYTES {
                    return Err(FdError::InvalidOffset);
                }
                self.sockets[socket_id].send_low_water =
                    core::cmp::min(value, self.sockets[socket_id].send_capacity());
            }
            SocketIntegerOption::Priority => {
                self.sockets[socket_id].priority = core::cmp::min(value, i32::MAX as usize);
            }
            SocketIntegerOption::Mark => {
                self.sockets[socket_id].mark = core::cmp::min(value, u32::MAX as usize);
            }
            SocketIntegerOption::BusyPoll => {
                self.sockets[socket_id].busy_poll_micros = core::cmp::min(value, i32::MAX as usize);
            }
            SocketIntegerOption::IpTypeOfService => {
                if value > u8::MAX as usize {
                    return Err(FdError::InvalidOffset);
                }
                self.sockets[socket_id].ip_type_of_service = value;
            }
            SocketIntegerOption::IpTimeToLive => {
                if value == 0 || value > u8::MAX as usize {
                    return Err(FdError::InvalidOffset);
                }
                self.sockets[socket_id].ip_time_to_live = value;
            }
            SocketIntegerOption::IpMtuDiscover => {
                if value > 5 {
                    return Err(FdError::InvalidOffset);
                }
                self.sockets[socket_id].ip_mtu_discover = value;
            }
            SocketIntegerOption::IpMinimumTimeToLive => {
                if value > u8::MAX as usize {
                    return Err(FdError::InvalidOffset);
                }
                self.sockets[socket_id].ip_minimum_ttl = value;
            }
            SocketIntegerOption::IpMulticastTimeToLive => {
                if value > u8::MAX as usize {
                    return Err(FdError::InvalidOffset);
                }
                self.sockets[socket_id].ip_multicast_ttl = value;
            }
            SocketIntegerOption::IpMulticastInterface => {
                self.sockets[socket_id].ip_multicast_interface =
                    core::cmp::min(value, u32::MAX as usize);
            }
            SocketIntegerOption::IpUnicastInterface => {
                self.sockets[socket_id].ip_unicast_interface =
                    core::cmp::min(value, i32::MAX as usize);
            }
            SocketIntegerOption::IpMaximumTransmissionUnit => return Err(FdError::InvalidOffset),
            SocketIntegerOption::TcpKeepIdle => {
                if value == 0 || value > i32::MAX as usize {
                    return Err(FdError::InvalidOffset);
                }
                self.sockets[socket_id].tcp_keepidle = value;
            }
            SocketIntegerOption::TcpKeepInterval => {
                if value == 0 || value > i32::MAX as usize {
                    return Err(FdError::InvalidOffset);
                }
                self.sockets[socket_id].tcp_keepintvl = value;
            }
            SocketIntegerOption::TcpKeepCount => {
                if value == 0 || value > i32::MAX as usize {
                    return Err(FdError::InvalidOffset);
                }
                self.sockets[socket_id].tcp_keepcnt = value;
            }
            SocketIntegerOption::TcpSynCount => {
                if value == 0 || value > i32::MAX as usize {
                    return Err(FdError::InvalidOffset);
                }
                self.sockets[socket_id].tcp_syncnt = value;
            }
            SocketIntegerOption::TcpLinger2 => {
                self.sockets[socket_id].tcp_linger2 = core::cmp::min(value, i32::MAX as usize);
            }
            SocketIntegerOption::TcpDeferAccept => {
                self.sockets[socket_id].tcp_defer_accept = core::cmp::min(value, i32::MAX as usize);
            }
            SocketIntegerOption::TcpWindowClamp => {
                self.sockets[socket_id].tcp_window_clamp = core::cmp::min(value, u32::MAX as usize);
            }
            SocketIntegerOption::TcpUserTimeout => {
                self.sockets[socket_id].tcp_user_timeout = core::cmp::min(value, u32::MAX as usize);
            }
            SocketIntegerOption::TcpNotSentLowWater => {
                self.sockets[socket_id].tcp_notsent_lowat =
                    core::cmp::min(value, u32::MAX as usize);
            }
            SocketIntegerOption::TcpTransmitDelay => {
                self.sockets[socket_id].tcp_tx_delay = core::cmp::min(value, u32::MAX as usize);
            }
            SocketIntegerOption::TcpMaxSegment => {
                self.sockets[socket_id].tcp_maxseg = core::cmp::min(value, u16::MAX as usize);
            }
        }
        Ok(())
    }

    // integer_option 是 文件描述符层 的辅助函数，负责 integer option 相关的状态更新或结果计算。
    pub fn integer_option(
        &self,
        description: OpenFileDescription,
        option: SocketIntegerOption,
    ) -> Result<usize, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        if option.requires_inet() && self.sockets[socket_id].domain != SocketDomain::Inet {
            return Err(FdError::InvalidOffset);
        }
        if option.requires_stream() && self.sockets[socket_id].socket_type != SocketType::Stream {
            return Err(FdError::InvalidOffset);
        }
        Ok(match option {
            SocketIntegerOption::ReceiveBuffer => self.sockets[socket_id].receive_buffer,
            SocketIntegerOption::SendBuffer => self.sockets[socket_id].send_buffer,
            SocketIntegerOption::ReceiveLowWater => self.sockets[socket_id].receive_low_water,
            SocketIntegerOption::SendLowWater => self.sockets[socket_id].send_low_water,
            SocketIntegerOption::Priority => self.sockets[socket_id].priority,
            SocketIntegerOption::Mark => self.sockets[socket_id].mark,
            SocketIntegerOption::BusyPoll => self.sockets[socket_id].busy_poll_micros,
            SocketIntegerOption::IpTypeOfService => self.sockets[socket_id].ip_type_of_service,
            SocketIntegerOption::IpTimeToLive => self.sockets[socket_id].ip_time_to_live,
            SocketIntegerOption::IpMtuDiscover => self.sockets[socket_id].ip_mtu_discover,
            SocketIntegerOption::IpMinimumTimeToLive => self.sockets[socket_id].ip_minimum_ttl,
            SocketIntegerOption::IpMulticastTimeToLive => self.sockets[socket_id].ip_multicast_ttl,
            SocketIntegerOption::IpMulticastInterface => {
                self.sockets[socket_id].ip_multicast_interface
            }
            SocketIntegerOption::IpUnicastInterface => self.sockets[socket_id].ip_unicast_interface,
            SocketIntegerOption::IpMaximumTransmissionUnit => self.sockets[socket_id].ip_mtu,
            SocketIntegerOption::TcpKeepIdle => self.sockets[socket_id].tcp_keepidle,
            SocketIntegerOption::TcpKeepInterval => self.sockets[socket_id].tcp_keepintvl,
            SocketIntegerOption::TcpKeepCount => self.sockets[socket_id].tcp_keepcnt,
            SocketIntegerOption::TcpSynCount => self.sockets[socket_id].tcp_syncnt,
            SocketIntegerOption::TcpLinger2 => self.sockets[socket_id].tcp_linger2,
            SocketIntegerOption::TcpDeferAccept => self.sockets[socket_id].tcp_defer_accept,
            SocketIntegerOption::TcpWindowClamp => self.sockets[socket_id].tcp_window_clamp,
            SocketIntegerOption::TcpUserTimeout => self.sockets[socket_id].tcp_user_timeout,
            SocketIntegerOption::TcpNotSentLowWater => self.sockets[socket_id].tcp_notsent_lowat,
            SocketIntegerOption::TcpTransmitDelay => self.sockets[socket_id].tcp_tx_delay,
            SocketIntegerOption::TcpMaxSegment => self.sockets[socket_id].tcp_maxseg,
        })
    }

    // set_linger 是 文件描述符层 的辅助函数，负责 set linger 相关的状态更新或结果计算。
    pub fn set_linger(
        &mut self,
        description: OpenFileDescription,
        linger: SocketLinger,
    ) -> Result<(), FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        self.sockets[socket_id].linger = linger;
        Ok(())
    }

    // linger 是 文件描述符层 的辅助函数，负责 linger 相关的状态更新或结果计算。
    pub fn linger(&self, description: OpenFileDescription) -> Result<SocketLinger, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        Ok(self.sockets[socket_id].linger)
    }

    // shutdown 是 文件描述符层 的辅助函数，负责 shutdown 相关的状态更新或结果计算。
    pub fn shutdown(
        &mut self,
        description: OpenFileDescription,
        how: SocketShutdown,
    ) -> Result<(), FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        if matches!(how, SocketShutdown::Read | SocketShutdown::Both) {
            self.sockets[socket_id].read_shutdown = true;
            self.clear_incoming(socket_id);
        }
        if matches!(how, SocketShutdown::Write | SocketShutdown::Both) {
            self.sockets[socket_id].write_shutdown = true;
            if let Some(peer_socket) = self.sockets[socket_id].peer_socket {
                self.sockets[peer_socket].peer_closed = true;
            }
        }
        Ok(())
    }

    // send_to 是 文件描述符层 的辅助函数，负责 send to 相关的状态更新或结果计算。
    pub fn send_to(
        &mut self,
        description: OpenFileDescription,
        bytes: &[u8],
        remote: Option<SocketEndpoint>,
    ) -> Result<usize, FdError> {
        self.send_to_with_readable_target(description, bytes, remote)
            .map(|(written, _)| written)
    }

    // send_to_with_readable_target 是 文件描述符层 的辅助函数，负责 send to with readable target 相关的状态更新或结果计算。
    pub fn send_to_with_readable_target(
        &mut self,
        description: OpenFileDescription,
        bytes: &[u8],
        remote: Option<SocketEndpoint>,
    ) -> Result<(usize, Option<usize>), FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        let socket_type = self.sockets[socket_id].socket_type;
        let send_capacity = self.sockets[socket_id].send_capacity();
        if socket_type.preserves_message_boundary() && bytes.len() > send_capacity {
            return Err(FdError::MessageSize);
        }
        if self.sockets[socket_id].write_shutdown || self.sockets[socket_id].peer_closed {
            return Err(FdError::BrokenPipe);
        }
        if let Some(peer_socket) = self.sockets[socket_id].peer_socket {
            let credentials = self.sockets[socket_id].credentials;
            let from = self.sockets[socket_id]
                .local
                .unwrap_or(SocketEndpoint::unnamed_for_domain(
                    self.sockets[socket_id].domain,
                ));
            let send_len = core::cmp::min(bytes.len(), send_capacity);
            let written =
                self.queue_incoming(peer_socket, from, credentials, &bytes[..send_len])?;
            return Ok((written, (written != 0).then_some(peer_socket)));
        }
        if socket_type.connection_oriented() {
            return Err(FdError::NotConnected);
        }
        if self.sockets[socket_id].local.is_none() {
            let target = remote.or(self.sockets[socket_id].peer);
            let local = match target {
                Some(target) => self.default_client_endpoint(target)?,
                None => self.default_unconnected_endpoint(socket_id)?,
            };
            self.sockets[socket_id].local = Some(local);
        }
        let target = match remote.or(self.sockets[socket_id].peer) {
            Some(target) => target,
            None => return Err(FdError::InvalidOffset),
        };
        if target.domain() != self.sockets[socket_id].domain {
            return Err(FdError::InvalidOffset);
        }
        let from = self.sockets[socket_id]
            .local
            .unwrap_or(SocketEndpoint::unnamed_for_domain(
                self.sockets[socket_id].domain,
            ));
        if let Some(receiver) = self.find_datagram_receiver(target) {
            let credentials = self.sockets[socket_id].credentials;
            let send_len = core::cmp::min(bytes.len(), send_capacity);
            let written = self.queue_incoming(receiver, from, credentials, &bytes[..send_len])?;
            return Ok((written, (written != 0).then_some(receiver)));
        }
        if target.domain() == SocketDomain::Unix {
            return Err(FdError::ConnectionRefused);
        }
        Ok((core::cmp::min(bytes.len(), send_capacity), None))
    }

    // recv_from 是 文件描述符层 的辅助函数，负责 recv from 相关的状态更新或结果计算。
    pub fn recv_from(
        &mut self,
        description: OpenFileDescription,
        out: &mut [u8],
    ) -> Result<(usize, SocketEndpoint), FdError> {
        let result = self.recv_from_with_mode(description, out, SocketReceiveMode::Consume)?;
        Ok((result.copied(), result.from()))
    }

    // recv_from_with_mode 是 文件描述符层 的辅助函数，负责 recv from with mode 相关的状态更新或结果计算。
    pub fn recv_from_with_mode(
        &mut self,
        description: OpenFileDescription,
        out: &mut [u8],
        mode: SocketReceiveMode,
    ) -> Result<SocketReceiveResult, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        let socket = self.sockets[socket_id];
        if socket.read_shutdown {
            return Ok(SocketReceiveResult::new(
                0,
                0,
                0,
                SocketEndpoint::unnamed_for_domain(socket.domain),
                None,
            ));
        }
        if socket.incoming_len == 0 {
            if socket.socket_type.connection_oriented() && socket.peer_closed {
                return Ok(SocketReceiveResult::new(
                    0,
                    0,
                    0,
                    SocketEndpoint::unnamed_for_domain(socket.domain),
                    None,
                ));
            }
            return Err(FdError::WouldBlock);
        }
        if socket.incoming_packet == SOCKET_PACKET_HANDLE_NONE {
            return Err(FdError::WouldBlock);
        }
        let available = socket.incoming_len;
        let peek_offset = if mode == SocketReceiveMode::Peek && socket.peek_offset >= 0 {
            core::cmp::min(socket.peek_offset as usize, available)
        } else {
            0
        };
        let readable = available - peek_offset;
        let copy_len = core::cmp::min(out.len(), readable);
        if copy_len == 0 && peek_offset == available && !out.is_empty() {
            return Err(FdError::WouldBlock);
        }
        copy_from_ring(
            self.packet_bytes(socket.incoming_packet)?,
            advance_ring_index::<SOCKET_PACKET_BYTES>(socket.incoming_offset, peek_offset),
            &mut out[..copy_len],
        );
        let from = socket
            .incoming_from
            .unwrap_or(SocketEndpoint::unnamed_for_domain(socket.domain));
        let credentials = socket.incoming_credentials;
        let mut consumed = 0usize;
        if mode == SocketReceiveMode::Peek {
            if self.sockets[socket_id].peek_offset >= 0 {
                self.sockets[socket_id].peek_offset =
                    core::cmp::min(socket.peek_offset as usize + copy_len, i32::MAX as usize)
                        as i32;
            }
        } else {
            consumed = match socket.socket_type {
                SocketType::Datagram | SocketType::SeqPacket => available,
                SocketType::Stream => copy_len,
            };
            if consumed != 0 {
                if self.sockets[socket_id].peek_offset > 0 {
                    self.sockets[socket_id].peek_offset =
                        socket.peek_offset.saturating_sub(consumed as i32).max(0);
                }
                if socket.socket_type == SocketType::Stream && consumed < available {
                    self.sockets[socket_id].incoming_offset =
                        advance_ring_index::<SOCKET_PACKET_BYTES>(socket.incoming_offset, consumed);
                    self.sockets[socket_id].incoming_len -= consumed;
                } else {
                    self.clear_incoming(socket_id);
                }
            }
        }
        Ok(SocketReceiveResult::new(
            copy_len,
            available,
            consumed,
            from,
            credentials,
        ))
    }

    // readable 是 文件描述符层 的辅助函数，负责 readable 相关的状态更新或结果计算。
    pub fn readable(&self, description: OpenFileDescription) -> Result<bool, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        let socket = self.sockets[socket_id];
        let data_readable = match socket.socket_type {
            SocketType::Datagram | SocketType::SeqPacket => socket.incoming_len != 0,
            SocketType::Stream => socket.incoming_len >= socket.receive_low_water,
        };
        Ok(socket.read_shutdown
            || data_readable
            || socket.pending_len != 0
            || (socket.socket_type == SocketType::Stream && socket.peer_closed))
    }

    // bytes_available 是 文件描述符层 的辅助函数，负责 bytes available 相关的状态更新或结果计算。
    pub fn bytes_available(&self, description: OpenFileDescription) -> Result<usize, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        Ok(if self.sockets[socket_id].read_shutdown {
            0
        } else {
            self.sockets[socket_id].incoming_len
        })
    }

    // writable 是 文件描述符层 的辅助函数，负责 writable 相关的状态更新或结果计算。
    pub fn writable(&self, description: OpenFileDescription) -> Result<bool, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        let socket = self.sockets[socket_id];
        if socket.write_shutdown || socket.peer_closed {
            return Ok(false);
        }
        if let Some(peer_socket) = socket.peer_socket {
            let peer = self.sockets[peer_socket];
            let has_capacity = match socket.socket_type {
                SocketType::Stream => peer.incoming_len < peer.receive_capacity(),
                SocketType::Datagram | SocketType::SeqPacket => peer.incoming_len == 0,
            };
            return Ok(!peer.read_shutdown && has_capacity);
        }
        Ok(true)
    }

    // peer_socket_id 是 文件描述符层 的辅助函数，负责 peer socket id 相关的状态更新或结果计算。
    pub fn peer_socket_id(
        &self,
        description: OpenFileDescription,
    ) -> Result<Option<usize>, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        Ok(self.sockets[socket_id].peer_socket)
    }

    // 读取 hangup，并在结果进入文件描述符层前完成边界和格式检查。
    pub fn read_hangup(&self, description: OpenFileDescription) -> Result<bool, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        let socket = self.sockets[socket_id];
        Ok(socket.read_shutdown
            || (socket.socket_type.connection_oriented()
                && socket.peer_closed
                && socket.incoming_len == 0))
    }

    // 写入 error，同时集中处理短写、地址错误或输出失败。
    pub fn write_error(&self, description: OpenFileDescription) -> Result<bool, FdError> {
        let socket_id = description.socket_id().ok_or(FdError::BadFileDescriptor)?;
        self.ensure_socket(socket_id)?;
        let socket = self.sockets[socket_id];
        Ok(socket.write_shutdown
            || socket.peer_closed
            || socket
                .peer_socket
                .is_some_and(|peer_socket| self.sockets[peer_socket].read_shutdown))
    }

    // queue_incoming 是 文件描述符层 的辅助函数，负责 queue incoming 相关的状态更新或结果计算。
    fn queue_incoming(
        &mut self,
        socket_id: usize,
        from: SocketEndpoint,
        credentials: SocketPeerCredentials,
        bytes: &[u8],
    ) -> Result<usize, FdError> {
        let socket = self.sockets[socket_id];
        if socket.read_shutdown {
            return Err(FdError::BrokenPipe);
        }
        if bytes.is_empty() {
            return Ok(0);
        }
        match socket.socket_type {
            SocketType::Datagram | SocketType::SeqPacket => {
                if bytes.len() > socket.receive_capacity() {
                    return Err(FdError::MessageSize);
                }
                if socket.incoming_len != 0 {
                    return Err(FdError::WouldBlock);
                }
                let packet = self.ensure_incoming_packet(socket_id)?;
                self.packet_bytes_mut(packet)?[..bytes.len()].copy_from_slice(bytes);
                self.sockets[socket_id].incoming_offset = 0;
                self.sockets[socket_id].incoming_len = bytes.len();
                self.sockets[socket_id].incoming_from = Some(from);
                self.sockets[socket_id].incoming_credentials = Some(credentials);
                Ok(bytes.len())
            }
            SocketType::Stream => {
                let available = socket
                    .receive_capacity()
                    .saturating_sub(socket.incoming_len);
                if available == 0 {
                    return Err(FdError::WouldBlock);
                }
                let written = core::cmp::min(bytes.len(), available);
                let tail = advance_ring_index::<SOCKET_PACKET_BYTES>(
                    socket.incoming_offset,
                    socket.incoming_len,
                );
                let packet = self.ensure_incoming_packet(socket_id)?;
                copy_to_ring(self.packet_bytes_mut(packet)?, tail, &bytes[..written]);
                if socket.incoming_len == 0 {
                    self.sockets[socket_id].incoming_from = Some(from);
                    self.sockets[socket_id].incoming_credentials = Some(credentials);
                }
                self.sockets[socket_id].incoming_len += written;
                Ok(written)
            }
        }
    }

    // 把 datagram receiver 中的外部标识解析成 文件描述符层 可以操作的内部对象。
    fn find_datagram_receiver(&self, target: SocketEndpoint) -> Option<usize> {
        let mut index = 0usize;
        while index < self.sockets.len() {
            let socket = self.sockets[index];
            if socket.used
                && socket.socket_type == SocketType::Datagram
                && socket.local.is_some_and(|local| local.accepts(target))
            {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // 把 listener 中的外部标识解析成 文件描述符层 可以操作的内部对象。
    fn find_listener(&self, target: SocketEndpoint) -> Option<usize> {
        let mut index = 0usize;
        while index < self.sockets.len() {
            let socket = self.sockets[index];
            if socket.used
                && socket.socket_type.connection_oriented()
                && socket.listening
                && socket.local.is_some_and(|local| local.accepts(target))
            {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // local_endpoint_in_use 是 文件描述符层 的辅助函数，负责 local endpoint in use 相关的状态更新或结果计算。
    fn local_endpoint_in_use(&self, owner: usize, endpoint: SocketEndpoint) -> bool {
        let owner_reuse = self.sockets[owner].can_share_port();
        let mut index = 0usize;
        while index < self.sockets.len() {
            if index != owner
                && self.sockets[index].used
                && self.sockets[index]
                    .local
                    .is_some_and(|local| local.conflicts(endpoint))
                && (endpoint.domain() != SocketDomain::Inet
                    || !owner_reuse
                    || !self.sockets[index].can_share_port())
            {
                return true;
            }
            index += 1;
        }
        false
    }

    // 返回 allocate ephemeral port 字段或派生状态，让调用方无需直接访问内部结构。
    fn allocate_ephemeral_port(&mut self) -> Result<u16, FdError> {
        let mut attempts = 0usize;
        while attempts < u16::MAX as usize {
            let port = self.next_ephemeral_port;
            self.next_ephemeral_port = if self.next_ephemeral_port == u16::MAX {
                49152
            } else {
                self.next_ephemeral_port + 1
            };
            if !self.port_used(port) {
                return Ok(port);
            }
            attempts += 1;
        }
        Err(FdError::NoSpace)
    }

    // port_used 是 文件描述符层 的辅助函数，负责 port used 相关的状态更新或结果计算。
    fn port_used(&self, port: u16) -> bool {
        let mut index = 0usize;
        while index < self.sockets.len() {
            if self.sockets[index]
                .local
                .is_some_and(|endpoint| match endpoint {
                    SocketEndpoint::Inet(address) => address.port() == port,
                    SocketEndpoint::UnixUnnamed | SocketEndpoint::UnixPath(_) => false,
                })
            {
                return true;
            }
            index += 1;
        }
        false
    }

    // 确认 socket 的前置条件已经满足，失败时保持现有状态不变。
    fn ensure_socket(&self, socket_id: usize) -> Result<(), FdError> {
        if socket_id >= self.sockets.len() || !self.sockets[socket_id].used {
            Err(FdError::BadFileDescriptor)
        } else {
            Ok(())
        }
    }

    // 返回 free socket 字段或派生状态，让调用方无需直接访问内部结构。
    fn free_socket(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < self.sockets.len() {
            if !self.sockets[index].used {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // default_client_endpoint 是 文件描述符层 的辅助函数，负责 default client endpoint 相关的状态更新或结果计算。
    fn default_client_endpoint(
        &mut self,
        remote: SocketEndpoint,
    ) -> Result<SocketEndpoint, FdError> {
        match remote {
            SocketEndpoint::Inet(remote_address) => {
                let address = if remote_address.address() == [0, 0, 0, 0] {
                    [127, 0, 0, 1]
                } else {
                    remote_address.address()
                };
                Ok(SocketEndpoint::Inet(
                    SocketAddress::new(address, 0).with_port(self.allocate_ephemeral_port()?),
                ))
            }
            SocketEndpoint::UnixUnnamed | SocketEndpoint::UnixPath(_) => {
                Ok(SocketEndpoint::UnixUnnamed)
            }
        }
    }

    // default_unconnected_endpoint 是 文件描述符层 的辅助函数，负责 default unconnected endpoint 相关的状态更新或结果计算。
    fn default_unconnected_endpoint(
        &mut self,
        socket_id: usize,
    ) -> Result<SocketEndpoint, FdError> {
        match self.sockets[socket_id].domain {
            SocketDomain::Inet => Ok(SocketEndpoint::Inet(
                SocketAddress::unspecified().with_port(self.allocate_ephemeral_port()?),
            )),
            SocketDomain::Unix => Ok(SocketEndpoint::UnixUnnamed),
        }
    }
}

// SocketPacket 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SocketPacket {
    used: bool,
    bytes: [u8; SOCKET_PACKET_BYTES],
}

// 集中实现 SocketPacket 的方法，确保字段不变量只在类型内部被维护。
impl SocketPacket {
    // 构造 文件描述符层 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            used: false,
            bytes: [0; SOCKET_PACKET_BYTES],
        }
    }
}

// Socket 是 文件描述符层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Socket {
    used: bool,
    domain: SocketDomain,
    socket_type: SocketType,
    protocol: usize,
    credentials: SocketPeerCredentials,
    local: Option<SocketEndpoint>,
    peer: Option<SocketEndpoint>,
    peer_socket: Option<usize>,
    peer_closed: bool,
    read_shutdown: bool,
    write_shutdown: bool,
    connected: bool,
    listening: bool,
    peek_offset: i32,
    bind_device: [u8; SOCKET_BIND_DEVICE_BYTES],
    bind_device_len: usize,
    listen_backlog: usize,
    pending_accepted: [usize; SOCKET_LISTEN_BACKLOG_CAPACITY],
    pending_head: usize,
    pending_len: usize,
    incoming_packet: usize,
    incoming_offset: usize,
    incoming_len: usize,
    incoming_from: Option<SocketEndpoint>,
    incoming_credentials: Option<SocketPeerCredentials>,
    receive_timeout: [u8; SOCKET_TIMEVAL_BYTES],
    send_timeout: [u8; SOCKET_TIMEVAL_BYTES],
    reuse_address: bool,
    reuse_port: bool,
    broadcast: bool,
    dont_route: bool,
    keepalive: bool,
    no_check: bool,
    oob_inline: bool,
    passcred: bool,
    passsec: bool,
    select_error_queue: bool,
    timestamp: bool,
    timestamp_ns: bool,
    ip_receive_options: bool,
    ip_receive_packet_info: bool,
    ip_receive_error: bool,
    ip_receive_ttl: bool,
    ip_receive_tos: bool,
    ip_freebind: bool,
    ip_transparent: bool,
    ip_receive_original_destination: bool,
    ip_bind_address_no_port: bool,
    ip_receive_fragment_size: bool,
    ip_receive_error_rfc4884: bool,
    ip_multicast_loop: bool,
    ip_multicast_all: bool,
    ip_type_of_service: usize,
    ip_time_to_live: usize,
    ip_mtu_discover: usize,
    ip_minimum_ttl: usize,
    ip_multicast_ttl: usize,
    ip_multicast_interface: usize,
    ip_unicast_interface: usize,
    ip_mtu: usize,
    tcp_cork: bool,
    tcp_fastopen_connect: bool,
    tcp_nodelay: bool,
    tcp_quickack: bool,
    tcp_keepidle: usize,
    tcp_keepintvl: usize,
    tcp_keepcnt: usize,
    tcp_syncnt: usize,
    tcp_linger2: usize,
    tcp_defer_accept: usize,
    tcp_window_clamp: usize,
    tcp_user_timeout: usize,
    tcp_notsent_lowat: usize,
    tcp_tx_delay: usize,
    tcp_maxseg: usize,
    receive_buffer: usize,
    send_buffer: usize,
    receive_low_water: usize,
    send_low_water: usize,
    priority: usize,
    mark: usize,
    busy_poll_micros: usize,
    linger: SocketLinger,
}

// 集中实现 Socket 的方法，确保字段不变量只在类型内部被维护。
impl Socket {
    // 构造 文件描述符层 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self::with_defaults(
            false,
            SocketDomain::Inet,
            SocketType::Datagram,
            0,
            SocketPeerCredentials::root(),
        )
    }

    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        domain: SocketDomain,
        socket_type: SocketType,
        protocol: usize,
        credentials: SocketPeerCredentials,
    ) -> Self {
        Self::with_defaults(true, domain, socket_type, protocol, credentials)
    }

    // 构造 with defaults 对应值，并在入口处建立字段之间的不变量。
    const fn with_defaults(
        used: bool,
        domain: SocketDomain,
        socket_type: SocketType,
        protocol: usize,
        credentials: SocketPeerCredentials,
    ) -> Self {
        Self {
            used,
            domain,
            socket_type,
            protocol,
            credentials,
            local: None,
            peer: None,
            peer_socket: None,
            peer_closed: false,
            read_shutdown: false,
            write_shutdown: false,
            connected: false,
            listening: false,
            peek_offset: -1,
            bind_device: [0; SOCKET_BIND_DEVICE_BYTES],
            bind_device_len: 0,
            listen_backlog: 1,
            pending_accepted: [0; SOCKET_LISTEN_BACKLOG_CAPACITY],
            pending_head: 0,
            pending_len: 0,
            incoming_packet: SOCKET_PACKET_HANDLE_NONE,
            incoming_offset: 0,
            incoming_len: 0,
            incoming_from: None,
            incoming_credentials: None,
            receive_timeout: [0; SOCKET_TIMEVAL_BYTES],
            send_timeout: [0; SOCKET_TIMEVAL_BYTES],
            reuse_address: false,
            reuse_port: false,
            broadcast: false,
            dont_route: false,
            keepalive: false,
            no_check: false,
            oob_inline: false,
            passcred: false,
            passsec: false,
            select_error_queue: false,
            timestamp: false,
            timestamp_ns: false,
            ip_receive_options: false,
            ip_receive_packet_info: false,
            ip_receive_error: false,
            ip_receive_ttl: false,
            ip_receive_tos: false,
            ip_freebind: false,
            ip_transparent: false,
            ip_receive_original_destination: false,
            ip_bind_address_no_port: false,
            ip_receive_fragment_size: false,
            ip_receive_error_rfc4884: false,
            ip_multicast_loop: true,
            ip_multicast_all: true,
            ip_type_of_service: 0,
            ip_time_to_live: SOCKET_DEFAULT_IP_TTL,
            ip_mtu_discover: SOCKET_DEFAULT_IP_MTU_DISCOVER,
            ip_minimum_ttl: 0,
            ip_multicast_ttl: SOCKET_DEFAULT_IP_MULTICAST_TTL,
            ip_multicast_interface: 0,
            ip_unicast_interface: 0,
            ip_mtu: SOCKET_DEFAULT_IP_MTU,
            tcp_cork: false,
            tcp_fastopen_connect: false,
            tcp_nodelay: false,
            tcp_quickack: true,
            tcp_keepidle: SOCKET_DEFAULT_TCP_KEEPIDLE,
            tcp_keepintvl: SOCKET_DEFAULT_TCP_KEEPINTVL,
            tcp_keepcnt: SOCKET_DEFAULT_TCP_KEEPCNT,
            tcp_syncnt: SOCKET_DEFAULT_TCP_SYNCNT,
            tcp_linger2: SOCKET_DEFAULT_TCP_LINGER2,
            tcp_defer_accept: 0,
            tcp_window_clamp: 0,
            tcp_user_timeout: 0,
            tcp_notsent_lowat: 0,
            tcp_tx_delay: 0,
            tcp_maxseg: SOCKET_DEFAULT_TCP_MAXSEG,
            receive_buffer: SOCKET_DEFAULT_BUFFER_BYTES,
            send_buffer: SOCKET_DEFAULT_BUFFER_BYTES,
            receive_low_water: 1,
            send_low_water: 1,
            priority: 0,
            mark: 0,
            busy_poll_micros: 0,
            linger: SocketLinger::disabled(),
        }
    }

    // 计算或更新 accepted from，保持页对齐、权限位和地址边界一致。
    pub const fn accepted_from(
        listener: Self,
        local: SocketEndpoint,
        peer: SocketEndpoint,
    ) -> Self {
        Self {
            used: true,
            domain: listener.domain,
            socket_type: listener.socket_type,
            protocol: listener.protocol,
            credentials: listener.credentials,
            local: Some(local),
            peer: Some(peer),
            peer_socket: None,
            peer_closed: false,
            read_shutdown: false,
            write_shutdown: false,
            connected: true,
            listening: false,
            peek_offset: listener.peek_offset,
            bind_device: listener.bind_device,
            bind_device_len: listener.bind_device_len,
            listen_backlog: 1,
            pending_accepted: [0; SOCKET_LISTEN_BACKLOG_CAPACITY],
            pending_head: 0,
            pending_len: 0,
            incoming_packet: SOCKET_PACKET_HANDLE_NONE,
            incoming_offset: 0,
            incoming_len: 0,
            incoming_from: None,
            incoming_credentials: None,
            receive_timeout: listener.receive_timeout,
            send_timeout: listener.send_timeout,
            reuse_address: listener.reuse_address,
            reuse_port: listener.reuse_port,
            broadcast: listener.broadcast,
            dont_route: listener.dont_route,
            keepalive: listener.keepalive,
            no_check: listener.no_check,
            oob_inline: listener.oob_inline,
            passcred: listener.passcred,
            passsec: listener.passsec,
            select_error_queue: listener.select_error_queue,
            timestamp: listener.timestamp,
            timestamp_ns: listener.timestamp_ns,
            ip_receive_options: listener.ip_receive_options,
            ip_receive_packet_info: listener.ip_receive_packet_info,
            ip_receive_error: listener.ip_receive_error,
            ip_receive_ttl: listener.ip_receive_ttl,
            ip_receive_tos: listener.ip_receive_tos,
            ip_freebind: listener.ip_freebind,
            ip_transparent: listener.ip_transparent,
            ip_receive_original_destination: listener.ip_receive_original_destination,
            ip_bind_address_no_port: listener.ip_bind_address_no_port,
            ip_receive_fragment_size: listener.ip_receive_fragment_size,
            ip_receive_error_rfc4884: listener.ip_receive_error_rfc4884,
            ip_multicast_loop: listener.ip_multicast_loop,
            ip_multicast_all: listener.ip_multicast_all,
            ip_type_of_service: listener.ip_type_of_service,
            ip_time_to_live: listener.ip_time_to_live,
            ip_mtu_discover: listener.ip_mtu_discover,
            ip_minimum_ttl: listener.ip_minimum_ttl,
            ip_multicast_ttl: listener.ip_multicast_ttl,
            ip_multicast_interface: listener.ip_multicast_interface,
            ip_unicast_interface: listener.ip_unicast_interface,
            ip_mtu: listener.ip_mtu,
            tcp_cork: listener.tcp_cork,
            tcp_fastopen_connect: listener.tcp_fastopen_connect,
            tcp_nodelay: listener.tcp_nodelay,
            tcp_quickack: listener.tcp_quickack,
            tcp_keepidle: listener.tcp_keepidle,
            tcp_keepintvl: listener.tcp_keepintvl,
            tcp_keepcnt: listener.tcp_keepcnt,
            tcp_syncnt: listener.tcp_syncnt,
            tcp_linger2: listener.tcp_linger2,
            tcp_defer_accept: listener.tcp_defer_accept,
            tcp_window_clamp: listener.tcp_window_clamp,
            tcp_user_timeout: listener.tcp_user_timeout,
            tcp_notsent_lowat: listener.tcp_notsent_lowat,
            tcp_tx_delay: listener.tcp_tx_delay,
            tcp_maxseg: listener.tcp_maxseg,
            receive_buffer: listener.receive_buffer,
            send_buffer: listener.send_buffer,
            receive_low_water: listener.receive_low_water,
            send_low_water: listener.send_low_water,
            priority: listener.priority,
            mark: listener.mark,
            busy_poll_micros: listener.busy_poll_micros,
            linger: listener.linger,
        }
    }

    // 返回 can share port 字段或派生状态，让调用方无需直接访问内部结构。
    const fn can_share_port(self) -> bool {
        self.reuse_address || self.reuse_port
    }

    // 返回 receive capacity 字段或派生状态，让调用方无需直接访问内部结构。
    const fn receive_capacity(self) -> usize {
        if self.receive_buffer < SOCKET_PACKET_BYTES {
            self.receive_buffer
        } else {
            SOCKET_PACKET_BYTES
        }
    }

    // 返回 send capacity 字段或派生状态，让调用方无需直接访问内部结构。
    const fn send_capacity(self) -> usize {
        if self.send_buffer < SOCKET_PACKET_BYTES {
            self.send_buffer
        } else {
            SOCKET_PACKET_BYTES
        }
    }

    // 把 pending accepted 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn push_pending_accepted(&mut self, accepted_id: usize) -> Result<(), FdError> {
        if self.pending_len >= self.listen_backlog {
            return Err(FdError::WouldBlock);
        }
        let tail = self.pending_slot_index(self.pending_len);
        self.pending_accepted[tail] = accepted_id;
        self.pending_len += 1;
        Ok(())
    }

    // 返回 pop pending accepted 字段或派生状态，让调用方无需直接访问内部结构。
    fn pop_pending_accepted(&mut self) -> Option<usize> {
        if self.pending_len == 0 {
            return None;
        }
        let accepted_id = self.pending_accepted[self.pending_head];
        self.pending_accepted[self.pending_head] = 0;
        self.pending_head = self.next_pending_slot(self.pending_head);
        self.pending_len -= 1;
        if self.pending_len == 0 {
            self.pending_head = 0;
        }
        Some(accepted_id)
    }

    // 从当前状态中取出 pending accepted，并恢复缓冲区或队列的不变量。
    fn remove_pending_accepted(&mut self, accepted_id: usize) -> bool {
        let mut offset = 0usize;
        while offset < self.pending_len {
            if self.pending_at(offset) == accepted_id {
                let mut move_offset = offset + 1;
                while move_offset < self.pending_len {
                    let previous = self.pending_slot_index(move_offset - 1);
                    let next = self.pending_slot_index(move_offset);
                    self.pending_accepted[previous] = self.pending_accepted[next];
                    move_offset += 1;
                }
                self.pending_len -= 1;
                let tail = self.pending_slot_index(self.pending_len);
                self.pending_accepted[tail] = 0;
                if self.pending_len == 0 {
                    self.pending_head = 0;
                }
                return true;
            }
            offset += 1;
        }
        false
    }

    // pending_at 是 文件描述符层 的辅助函数，负责 pending at 相关的状态更新或结果计算。
    fn pending_at(self, offset: usize) -> usize {
        self.pending_accepted[self.pending_slot_index(offset)]
    }

    // pending_slot_index 是 文件描述符层 的辅助函数，负责 pending slot index 相关的状态更新或结果计算。
    fn pending_slot_index(self, offset: usize) -> usize {
        let index = self.pending_head + offset;
        if index >= SOCKET_LISTEN_BACKLOG_CAPACITY {
            index - SOCKET_LISTEN_BACKLOG_CAPACITY
        } else {
            index
        }
    }

    // next_pending_slot 是 文件描述符层 的辅助函数，负责 next pending slot 相关的状态更新或结果计算。
    fn next_pending_slot(self, index: usize) -> usize {
        if index + 1 == SOCKET_LISTEN_BACKLOG_CAPACITY {
            0
        } else {
            index + 1
        }
    }
}

// nul_terminated_len 是 文件描述符层 的辅助函数，负责 nul terminated len 相关的状态更新或结果计算。
fn nul_terminated_len(bytes: &[u8]) -> usize {
    let mut len = 0usize;
    while len < bytes.len() && bytes[len] != 0 {
        len += 1;
    }
    len
}

// backlog_limit 是 文件描述符层 的辅助函数，负责 backlog limit 相关的状态更新或结果计算。
const fn backlog_limit(backlog: usize) -> usize {
    if backlog == 0 {
        1
    } else if backlog > SOCKET_LISTEN_BACKLOG_CAPACITY {
        SOCKET_LISTEN_BACKLOG_CAPACITY
    } else {
        backlog
    }
}

// packet_handle 是 文件描述符层 的辅助函数，负责 packet handle 相关的状态更新或结果计算。
const fn packet_handle(index: usize) -> usize {
    index + 1
}

// packet_index 是 文件描述符层 的辅助函数，负责 packet index 相关的状态更新或结果计算。
const fn packet_index(handle: usize) -> Option<usize> {
    if handle == SOCKET_PACKET_HANDLE_NONE {
        None
    } else {
        Some(handle - 1)
    }
}

// 引入 tests 子模块，将tests 相关逻辑从当前入口拆开。
#[cfg(test)]
mod tests {
    use super::*;

    // shutdown_write_preserves_buffered_stream_data_then_reports_eof 是 文件描述符层 的辅助函数，负责 shutdown write preserves buffered stream data then reports eof 相关的状态更新或结果计算。
    #[test]
    fn shutdown_write_preserves_buffered_stream_data_then_reports_eof() {
        let mut sockets = SocketTable::new();
        let (_, first, _, second) = sockets
            .create_pair(SocketType::Stream, 0, false, SocketPeerCredentials::root())
            .expect("socketpair");
        assert_eq!(sockets.send_to(first, b"abc", None), Ok(3));
        assert_eq!(sockets.shutdown(first, SocketShutdown::Write), Ok(()));

        let mut out = [0u8; 8];
        assert_eq!(
            sockets.recv_from(second, &mut out),
            Ok((3, SocketEndpoint::UnixUnnamed))
        );
        assert_eq!(&out[..3], b"abc");
        assert_eq!(
            sockets.recv_from(second, &mut out),
            Ok((0, SocketEndpoint::UnixUnnamed))
        );
        assert_eq!(sockets.read_hangup(second), Ok(true));
        assert_eq!(sockets.send_to(first, b"x", None), Err(FdError::BrokenPipe));
    }

    // shutdown_read_rejects_peer_writes_and_returns_local_eof 是 文件描述符层 的辅助函数，负责 shutdown read rejects peer writes and returns local eof 相关的状态更新或结果计算。
    #[test]
    fn shutdown_read_rejects_peer_writes_and_returns_local_eof() {
        let mut sockets = SocketTable::new();
        let (_, first, _, second) = sockets
            .create_pair(SocketType::Stream, 0, false, SocketPeerCredentials::root())
            .expect("socketpair");
        assert_eq!(sockets.shutdown(first, SocketShutdown::Read), Ok(()));

        let mut out = [0u8; 8];
        assert_eq!(
            sockets.recv_from(first, &mut out),
            Ok((0, SocketEndpoint::UnixUnnamed))
        );
        assert_eq!(sockets.readable(first), Ok(true));
        assert_eq!(
            sockets.send_to(second, b"x", None),
            Err(FdError::BrokenPipe)
        );
        assert_eq!(sockets.writable(second), Ok(false));
        assert_eq!(sockets.write_error(second), Ok(true));
    }
}
