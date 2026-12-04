use super::*;

// AF_UNIX 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const AF_UNIX: usize = 1;
// AF_INET 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const AF_INET: usize = 2;
// SOCK_STREAM 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCK_STREAM: usize = 1;
// SOCK_DGRAM 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCK_DGRAM: usize = 2;
// SOCK_SEQPACKET 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCK_SEQPACKET: usize = 5;
// SOCK_TYPE_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const SOCK_TYPE_MASK: usize = 0xf;
// SOCK_CLOEXEC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCK_CLOEXEC: usize = O_CLOEXEC;
// SOCK_NONBLOCK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCK_NONBLOCK: usize = O_NONBLOCK;
// IPPROTO_IP 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const IPPROTO_IP: usize = 0;
// IPPROTO_TCP 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const IPPROTO_TCP: usize = 6;
// IPPROTO_UDP 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const IPPROTO_UDP: usize = 17;
// SOCKADDR_IN_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const SOCKADDR_IN_SIZE: usize = 16;
// SOCKADDR_UNIX_UNNAMED_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const SOCKADDR_UNIX_UNNAMED_SIZE: usize = 2;
// SOCKADDR_UNIX_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const SOCKADDR_UNIX_SIZE: usize = SOCKADDR_UNIX_UNNAMED_SIZE + SOCKET_UNIX_PATH_BYTES;
// SOL_SOCKET 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOL_SOCKET: usize = 1;
// SO_REUSEADDR 表示地址或页布局参数，底层地址计算必须和它保持一致。
const SO_REUSEADDR: usize = 2;
// SO_TYPE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_TYPE: usize = 3;
// SO_ERROR 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_ERROR: usize = 4;
// SO_DONTROUTE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_DONTROUTE: usize = 5;
// SO_BROADCAST 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_BROADCAST: usize = 6;
// SO_SNDBUF 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_SNDBUF: usize = 7;
// SO_RCVBUF 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_RCVBUF: usize = 8;
// SO_KEEPALIVE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_KEEPALIVE: usize = 9;
// SO_OOBINLINE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_OOBINLINE: usize = 10;
// SO_NO_CHECK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_NO_CHECK: usize = 11;
// SO_PRIORITY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_PRIORITY: usize = 12;
// SO_LINGER 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_LINGER: usize = 13;
// SO_REUSEPORT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_REUSEPORT: usize = 15;
// SO_PASSCRED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_PASSCRED: usize = 16;
// SO_PEERCRED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_PEERCRED: usize = 17;
// SO_RCVLOWAT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_RCVLOWAT: usize = 18;
// SO_SNDLOWAT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_SNDLOWAT: usize = 19;
// SO_RCVTIMEO_OLD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_RCVTIMEO_OLD: usize = 20;
// SO_SNDTIMEO_OLD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_SNDTIMEO_OLD: usize = 21;
// SO_BINDTODEVICE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_BINDTODEVICE: usize = 25;
// SO_TIMESTAMP_OLD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_TIMESTAMP_OLD: usize = 29;
// SO_ACCEPTCONN 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_ACCEPTCONN: usize = 30;
// SO_SNDBUFFORCE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_SNDBUFFORCE: usize = 32;
// SO_RCVBUFFORCE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_RCVBUFFORCE: usize = 33;
// SO_PASSSEC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_PASSSEC: usize = 34;
// SO_TIMESTAMPNS_OLD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_TIMESTAMPNS_OLD: usize = 35;
// SO_MARK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_MARK: usize = 36;
// SO_TIMESTAMPING_OLD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_TIMESTAMPING_OLD: usize = 37;
// SO_PROTOCOL 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const SO_PROTOCOL: usize = 38;
// SO_DOMAIN 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_DOMAIN: usize = 39;
// SO_PEEK_OFF 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_PEEK_OFF: usize = 42;
// SO_SELECT_ERR_QUEUE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_SELECT_ERR_QUEUE: usize = 45;
// SO_BUSY_POLL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_BUSY_POLL: usize = 46;
// SO_MAX_PACING_RATE 固定长度或数量边界，相关检查统一引用这个约束。
const SO_MAX_PACING_RATE: usize = 47;
// SO_INCOMING_CPU 固定长度或数量边界，相关检查统一引用这个约束。
const SO_INCOMING_CPU: usize = 49;
// SO_MEMINFO 固定长度或数量边界，相关检查统一引用这个约束。
const SO_MEMINFO: usize = 55;
// SO_INCOMING_NAPI_ID 固定长度或数量边界，相关检查统一引用这个约束。
const SO_INCOMING_NAPI_ID: usize = 56;
// SO_COOKIE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_COOKIE: usize = 57;
// SO_ZEROCOPY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_ZEROCOPY: usize = 60;
// SO_BINDTOIFINDEX 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_BINDTOIFINDEX: usize = 62;
// SO_TIMESTAMP_NEW 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_TIMESTAMP_NEW: usize = 63;
// SO_TIMESTAMPNS_NEW 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_TIMESTAMPNS_NEW: usize = 64;
// SO_TIMESTAMPING_NEW 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_TIMESTAMPING_NEW: usize = 65;
// SO_RCVTIMEO_NEW 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_RCVTIMEO_NEW: usize = 66;
// SO_SNDTIMEO_NEW 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_SNDTIMEO_NEW: usize = 67;
// SO_PREFER_BUSY_POLL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_PREFER_BUSY_POLL: usize = 69;
// SO_BUSY_POLL_BUDGET 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_BUSY_POLL_BUDGET: usize = 70;
// SO_NETNS_COOKIE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SO_NETNS_COOKIE: usize = 71;
// IP_TOS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_TOS: usize = 1;
// IP_TTL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_TTL: usize = 2;
// IP_RECVOPTS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_RECVOPTS: usize = 6;
// IP_PKTINFO 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_PKTINFO: usize = 8;
// IP_MTU_DISCOVER 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_MTU_DISCOVER: usize = 10;
// IP_RECVERR 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_RECVERR: usize = 11;
// IP_RECVTTL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_RECVTTL: usize = 12;
// IP_RECVTOS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_RECVTOS: usize = 13;
// IP_MTU 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_MTU: usize = 14;
// IP_FREEBIND 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_FREEBIND: usize = 15;
// IP_TRANSPARENT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_TRANSPARENT: usize = 19;
// IP_RECVORIGDSTADDR 表示地址或页布局参数，底层地址计算必须和它保持一致。
const IP_RECVORIGDSTADDR: usize = 20;
// IP_MINTTL 固定长度或数量边界，相关检查统一引用这个约束。
const IP_MINTTL: usize = 21;
// IP_BIND_ADDRESS_NO_PORT 表示地址或页布局参数，底层地址计算必须和它保持一致。
const IP_BIND_ADDRESS_NO_PORT: usize = 24;
// IP_RECVFRAGSIZE 固定长度或数量边界，相关检查统一引用这个约束。
const IP_RECVFRAGSIZE: usize = 25;
// IP_RECVERR_RFC4884 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_RECVERR_RFC4884: usize = 26;
// IP_MULTICAST_IF 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_MULTICAST_IF: usize = 32;
// IP_MULTICAST_TTL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_MULTICAST_TTL: usize = 33;
// IP_MULTICAST_LOOP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_MULTICAST_LOOP: usize = 34;
// IP_MULTICAST_ALL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_MULTICAST_ALL: usize = 49;
// IP_UNICAST_IF 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IP_UNICAST_IF: usize = 50;
// IP_PROTOCOL 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const IP_PROTOCOL: usize = 52;
// SCM_CREDENTIALS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SCM_CREDENTIALS: usize = 2;
// SCM_TIMESTAMP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SCM_TIMESTAMP: usize = SO_TIMESTAMP_OLD;
// SCM_TIMESTAMPNS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SCM_TIMESTAMPNS: usize = SO_TIMESTAMPNS_OLD;
// TCP_NODELAY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_NODELAY: usize = 1;
// TCP_MAXSEG 固定长度或数量边界，相关检查统一引用这个约束。
const TCP_MAXSEG: usize = 2;
// TCP_CORK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_CORK: usize = 3;
// TCP_KEEPIDLE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_KEEPIDLE: usize = 4;
// TCP_KEEPINTVL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_KEEPINTVL: usize = 5;
// TCP_KEEPCNT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_KEEPCNT: usize = 6;
// TCP_SYNCNT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_SYNCNT: usize = 7;
// TCP_LINGER2 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_LINGER2: usize = 8;
// TCP_DEFER_ACCEPT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_DEFER_ACCEPT: usize = 9;
// TCP_WINDOW_CLAMP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_WINDOW_CLAMP: usize = 10;
// TCP_INFO 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_INFO: usize = 11;
// TCP_QUICKACK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_QUICKACK: usize = 12;
// TCP_CONGESTION 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_CONGESTION: usize = 13;
// TCP_USER_TIMEOUT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_USER_TIMEOUT: usize = 18;
// TCP_NOTSENT_LOWAT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_NOTSENT_LOWAT: usize = 25;
// TCP_FASTOPEN_CONNECT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_FASTOPEN_CONNECT: usize = 30;
// TCP_INQ 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_INQ: usize = 36;
// TCP_TX_DELAY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_TX_DELAY: usize = 37;
// TCP_ESTABLISHED_STATE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_ESTABLISHED_STATE: u8 = 1;
// TCP_CLOSE_STATE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_CLOSE_STATE: u8 = 7;
// TCP_LISTEN_STATE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TCP_LISTEN_STATE: u8 = 10;
// SHUT_RD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SHUT_RD: usize = 0;
// SHUT_WR 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SHUT_WR: usize = 1;
// SHUT_RDWR 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SHUT_RDWR: usize = 2;
// SOCKET_INT_OPTION_BYTES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_INT_OPTION_BYTES: usize = 4;
// SOCKET_LINGER_BYTES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_LINGER_BYTES: usize = 8;
// SOCKET_UCRED_BYTES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_UCRED_BYTES: usize = 12;
// SOCKET_GETOPT_VALUE_BYTES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SOCKET_GETOPT_VALUE_BYTES: usize = 128;
// SOCKET_MEMINFO_WORDS 固定长度或数量边界，相关检查统一引用这个约束。
const SOCKET_MEMINFO_WORDS: usize = 9;
// SOCKET_MEMINFO_BYTES 固定长度或数量边界，相关检查统一引用这个约束。
const SOCKET_MEMINFO_BYTES: usize = SOCKET_MEMINFO_WORDS * 4;
// LINUX_TCP_INFO_BYTES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LINUX_TCP_INFO_BYTES: usize = 104;
// LINUX_TCP_CONGESTION_BYTES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LINUX_TCP_CONGESTION_BYTES: usize = 5;
// MSG_PEEK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_PEEK: usize = 0x2;
// MSG_CTRUNC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_CTRUNC: usize = 0x8;
// MSG_TRUNC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_TRUNC: usize = 0x20;
// MSG_DONTWAIT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_DONTWAIT: usize = 0x40;
// MSG_WAITALL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_WAITALL: usize = 0x100;
// MSG_NOSIGNAL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_NOSIGNAL: usize = 0x4000;
// MSG_WAITFORONE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_WAITFORONE: usize = 0x10000;
// MSG_CMSG_CLOEXEC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MSG_CMSG_CLOEXEC: usize = 0x4000_0000;
// SENDMSG_SUPPORTED_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const SENDMSG_SUPPORTED_FLAGS: usize = MSG_DONTWAIT | MSG_NOSIGNAL;
// RECVMSG_SUPPORTED_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const RECVMSG_SUPPORTED_FLAGS: usize =
    MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT | MSG_WAITALL | MSG_CMSG_CLOEXEC;
// SENDTO_SUPPORTED_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const SENDTO_SUPPORTED_FLAGS: usize = SENDMSG_SUPPORTED_FLAGS;
// RECVFROM_SUPPORTED_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const RECVFROM_SUPPORTED_FLAGS: usize = MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT | MSG_WAITALL;
// RECVMMSG_SUPPORTED_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const RECVMMSG_SUPPORTED_FLAGS: usize = RECVMSG_SUPPORTED_FLAGS | MSG_WAITFORONE;
// LINUX_MSGHDR_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_MSGHDR_SIZE: usize = 56;
// LINUX_MMSGHDR_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_MMSGHDR_SIZE: usize = 64;
// LINUX_MMSGHDR_LEN_OFFSET 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_MMSGHDR_LEN_OFFSET: usize = 56;
// LINUX_MSGHDR_NAME_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_MSGHDR_NAME_OFFSET: usize = 0;
// LINUX_MSGHDR_NAMELEN_OFFSET 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_MSGHDR_NAMELEN_OFFSET: usize = 8;
// LINUX_MSGHDR_IOV_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_MSGHDR_IOV_OFFSET: usize = 16;
// LINUX_MSGHDR_IOVLEN_OFFSET 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_MSGHDR_IOVLEN_OFFSET: usize = 24;
// LINUX_MSGHDR_CONTROL_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_MSGHDR_CONTROL_OFFSET: usize = 32;
// LINUX_MSGHDR_CONTROLLEN_OFFSET 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_MSGHDR_CONTROLLEN_OFFSET: usize = 40;
// LINUX_MSGHDR_FLAGS_OFFSET 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const LINUX_MSGHDR_FLAGS_OFFSET: usize = 48;
// LINUX_CMSGHDR_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_CMSGHDR_SIZE: usize = 16;
// LINUX_CMSGHDR_LEVEL_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_CMSGHDR_LEVEL_OFFSET: usize = 8;
// LINUX_CMSGHDR_TYPE_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_CMSGHDR_TYPE_OFFSET: usize = 12;
// LINUX_CMSGHDR_DATA_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_CMSGHDR_DATA_OFFSET: usize = 16;
// LINUX_CMSG_UCRED_LEN 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_CMSG_UCRED_LEN: usize = LINUX_CMSGHDR_SIZE + SOCKET_UCRED_BYTES;
// LINUX_CMSG_UCRED_SPACE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LINUX_CMSG_UCRED_SPACE: usize = 32;
// LINUX_CMSG_TIME_BYTES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LINUX_CMSG_TIME_BYTES: usize = 16;
// LINUX_CMSG_TIME_LEN 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_CMSG_TIME_LEN: usize = LINUX_CMSGHDR_SIZE + LINUX_CMSG_TIME_BYTES;
// LINUX_CMSG_TIME_SPACE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LINUX_CMSG_TIME_SPACE: usize = 32;
// LINUX_CMSG_IP_INT_BYTES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LINUX_CMSG_IP_INT_BYTES: usize = 4;
// LINUX_CMSG_IP_INT_LEN 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_CMSG_IP_INT_LEN: usize = LINUX_CMSGHDR_SIZE + LINUX_CMSG_IP_INT_BYTES;
// LINUX_CMSG_IP_INT_SPACE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LINUX_CMSG_IP_INT_SPACE: usize = 24;
// LINUX_CMSG_IP_PKTINFO_BYTES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LINUX_CMSG_IP_PKTINFO_BYTES: usize = 12;
// LINUX_CMSG_IP_PKTINFO_LEN 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_CMSG_IP_PKTINFO_LEN: usize = LINUX_CMSGHDR_SIZE + LINUX_CMSG_IP_PKTINFO_BYTES;
// LINUX_CMSG_IP_PKTINFO_SPACE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LINUX_CMSG_IP_PKTINFO_SPACE: usize = 32;

// SocketWaitDirection 列出系统调用兼容层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy)]
enum SocketWaitDirection {
    Readable,
    Writable,
}

// SocketIpControlOptions 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct SocketIpControlOptions {
    packet_info: bool,
    receive_ttl: bool,
    receive_tos: bool,
    ttl: usize,
    tos: usize,
}

// 集中实现 SocketIpControlOptions 的方法，确保字段不变量只在类型内部被维护。
impl SocketIpControlOptions {
    // disabled 是 系统调用兼容层 的辅助函数，负责 disabled 相关的状态更新或结果计算。
    const fn disabled() -> Self {
        Self {
            packet_info: false,
            receive_ttl: false,
            receive_tos: false,
            ttl: 0,
            tos: 0,
        }
    }
}

// socket_wait_outcome 是 系统调用兼容层 的辅助函数，负责 socket wait outcome 相关的状态更新或结果计算。
fn socket_wait_outcome<V: SyscallVfs>(
    frame: SyscallFrame,
    current_pid: Pid,
    vfs: &V,
    dont_wait: bool,
    direction: SocketWaitDirection,
    result: isize,
) -> SyscallOutcome {
    if result != SyscallError::WouldBlock.errno() || dont_wait {
        return SyscallOutcome::Return(result);
    }
    let wake_micros = match socket_timeout_wake_micros(
        vfs,
        frame.arg(0),
        matches!(direction, SocketWaitDirection::Readable),
    ) {
        Ok(wake_micros) => wake_micros,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    socket_wait_outcome_with_wake(frame, current_pid, vfs, direction, result, wake_micros)
}

// socket_wait_outcome_with_wake 是 系统调用兼容层 的辅助函数，负责 socket wait outcome with wake 相关的状态更新或结果计算。
fn socket_wait_outcome_with_wake<V: SyscallVfs>(
    frame: SyscallFrame,
    current_pid: Pid,
    vfs: &V,
    direction: SocketWaitDirection,
    result: isize,
    wake_micros: usize,
) -> SyscallOutcome {
    let socket_id = match vfs.fd_socket_id(frame.arg(0)) {
        Ok(Some(socket_id)) => socket_id,
        Ok(None) => return SyscallOutcome::Return(result),
        Err(error) => {
            return SyscallOutcome::Return(map_vfs_runtime_error(error).errno());
        }
    };
    let channel = match direction {
        SocketWaitDirection::Readable => scheduler::WaitChannel::socket_readable(socket_id),
        SocketWaitDirection::Writable => scheduler::WaitChannel::socket_writable(socket_id),
    };
    fd_wait_or_errno(current_pid, frame, vfs, channel, wake_micros)
}

// socket_receive_mode 是 系统调用兼容层 的辅助函数，负责 socket receive mode 相关的状态更新或结果计算。
const fn socket_receive_mode(flags: usize) -> SocketReceiveMode {
    if flags & MSG_PEEK != 0 {
        SocketReceiveMode::Peek
    } else {
        SocketReceiveMode::Consume
    }
}

// socket_receive_return_len 是 系统调用兼容层 的辅助函数，负责 socket receive return len 相关的状态更新或结果计算。
const fn socket_receive_return_len(
    socket_type: SocketType,
    flags: usize,
    copied: usize,
    available: usize,
) -> usize {
    if matches!(socket_type, SocketType::Datagram | SocketType::SeqPacket) && flags & MSG_TRUNC != 0
    {
        available
    } else {
        copied
    }
}

// socket_receive_msg_flags 是 系统调用兼容层 的辅助函数，负责 socket receive msg flags 相关的状态更新或结果计算。
const fn socket_receive_msg_flags(socket_type: SocketType, copied: usize, available: usize) -> u32 {
    if matches!(socket_type, SocketType::Datagram | SocketType::SeqPacket) && copied < available {
        MSG_TRUNC as u32
    } else {
        0
    }
}

// sys_socket 负责创建 socket 资源并返回对应文件描述符。
pub(super) fn sys_socket<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    nofile_limit: usize,
) -> isize {
    let domain = match frame.arg(0) {
        AF_UNIX => SocketDomain::Unix,
        AF_INET => SocketDomain::Inet,
        _ => return SyscallError::NotSupported.errno(),
    };
    let raw_type = frame.arg(1);
    if raw_type & !(SOCK_TYPE_MASK | SOCK_CLOEXEC | SOCK_NONBLOCK) != 0 {
        return SyscallError::Invalid.errno();
    }
    let socket_type = match raw_type & SOCK_TYPE_MASK {
        SOCK_STREAM => SocketType::Stream,
        SOCK_DGRAM => SocketType::Datagram,
        SOCK_SEQPACKET => SocketType::SeqPacket,
        _ => return SyscallError::NotSupported.errno(),
    };
    let protocol = frame.arg(2);
    if !socket_protocol_supported(domain, socket_type, protocol) {
        return SyscallError::NotSupported.errno();
    }
    if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 1) {
        return error.errno();
    }
    match vfs.socket(
        domain,
        socket_type,
        protocol,
        raw_type & SOCK_CLOEXEC != 0,
        raw_type & SOCK_NONBLOCK != 0,
    ) {
        Ok(fd) => limit_new_fd(vfs, fd, nofile_limit),
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_socketpair 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_socketpair<W: UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &W,
    vfs: &V,
    nofile_limit: usize,
) -> isize {
    if frame.arg(0) != AF_UNIX {
        return SyscallError::NotSupported.errno();
    }
    let raw_type = frame.arg(1);
    if raw_type & !(SOCK_TYPE_MASK | SOCK_CLOEXEC | SOCK_NONBLOCK) != 0 {
        return SyscallError::Invalid.errno();
    }
    let socket_type = match raw_type & SOCK_TYPE_MASK {
        SOCK_STREAM => SocketType::Stream,
        SOCK_DGRAM => SocketType::Datagram,
        SOCK_SEQPACKET => SocketType::SeqPacket,
        _ => return SyscallError::NotSupported.errno(),
    };
    let protocol = frame.arg(2);
    if protocol != 0 {
        return SyscallError::NotSupported.errno();
    }
    let pair_ptr = frame.arg(3);
    if pair_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 2) {
        return error.errno();
    }

    let (first_fd, second_fd) = match vfs.socket_pair(
        socket_type,
        protocol,
        raw_type & SOCK_CLOEXEC != 0,
        raw_type & SOCK_NONBLOCK != 0,
    ) {
        Ok(pair) => pair,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if first_fd > u32::MAX as usize || second_fd > u32::MAX as usize {
        close_fd_pair(vfs, first_fd, second_fd);
        return SyscallError::Invalid.errno();
    }
    if first_fd >= nofile_limit || second_fd >= nofile_limit {
        close_fd_pair(vfs, first_fd, second_fd);
        return SyscallError::TooManyOpenFiles.errno();
    }

    let mut raw = [0u8; 8];
    raw[..4].copy_from_slice(&(first_fd as u32).to_le_bytes());
    raw[4..].copy_from_slice(&(second_fd as u32).to_le_bytes());
    if copy_to_user(memory, pair_ptr, &raw).is_err() {
        close_fd_pair(vfs, first_fd, second_fd);
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// sys_bind 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_bind<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let endpoint = match read_socket_endpoint(memory, frame.arg(1), frame.arg(2)) {
        Ok(endpoint) => endpoint,
        Err(error) => return error.errno(),
    };
    match vfs.socket_bind(frame.arg(0), endpoint) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_listen 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_listen<V: SyscallVfs>(frame: SyscallFrame, vfs: &V) -> isize {
    match vfs.socket_listen(frame.arg(0), frame.arg(1)) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_connect 负责发起 socket 连接并更新连接状态。
pub(super) fn sys_connect<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let endpoint = match read_socket_endpoint(memory, frame.arg(1), frame.arg(2)) {
        Ok(endpoint) => endpoint,
        Err(error) => return error.errno(),
    };
    match vfs.socket_connect(frame.arg(0), endpoint) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_accept 负责从监听队列取出连接并分配新的 socket fd。
pub(super) fn sys_accept<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    flags: usize,
    nofile_limit: usize,
    current_pid: Pid,
) -> SyscallOutcome {
    let result = try_accept(frame, memory, vfs, flags, nofile_limit);
    socket_wait_outcome(
        frame,
        current_pid,
        vfs,
        false,
        SocketWaitDirection::Readable,
        result,
    )
}

// try_accept 是 系统调用兼容层 的辅助函数，负责 try accept 相关的状态更新或结果计算。
fn try_accept<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    flags: usize,
    nofile_limit: usize,
) -> isize {
    if flags & !(SOCK_CLOEXEC | SOCK_NONBLOCK) != 0 {
        return SyscallError::Invalid.errno();
    }
    if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 1) {
        return error.errno();
    }
    match vfs.socket_accept(
        frame.arg(0),
        flags & SOCK_CLOEXEC != 0,
        flags & SOCK_NONBLOCK != 0,
    ) {
        Ok((fd, peer)) => {
            if frame.arg(1) != 0
                && write_socket_endpoint(memory, frame.arg(1), frame.arg(2), peer).is_err()
            {
                let _ = vfs.close_fd(fd);
                return SyscallError::Fault.errno();
            }
            limit_new_fd(vfs, fd, nofile_limit)
        }
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_getsockname 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getsockname<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    match vfs.socket_name(frame.arg(0)) {
        Ok(endpoint) => match write_socket_endpoint(memory, frame.arg(1), frame.arg(2), endpoint) {
            Ok(()) => 0,
            Err(error) => error.errno(),
        },
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_getpeername 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getpeername<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    match vfs.socket_peer_name(frame.arg(0)) {
        Ok(endpoint) => match write_socket_endpoint(memory, frame.arg(1), frame.arg(2), endpoint) {
            Ok(()) => 0,
            Err(error) => error.errno(),
        },
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_sendto 负责发送用户缓冲区中的 socket 数据。
pub(super) fn sys_sendto<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> SyscallOutcome {
    let result = try_sendto(frame, memory, vfs);
    socket_wait_outcome(
        frame,
        current_pid,
        vfs,
        frame.arg(3) & MSG_DONTWAIT != 0,
        SocketWaitDirection::Writable,
        result,
    )
}

// try_sendto 是 系统调用兼容层 的辅助函数，负责 try sendto 相关的状态更新或结果计算。
fn try_sendto<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let flags = frame.arg(3);
    if flags & !SENDTO_SUPPORTED_FLAGS != 0 {
        return SyscallError::NotSupported.errno();
    }
    let len = frame.arg(2);
    let socket_type = match vfs.socket_type_of(frame.arg(0)) {
        Ok(socket_type) => socket_type,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    let send_len = match socket_type {
        SocketType::Datagram | SocketType::SeqPacket if len > SOCKET_PACKET_BYTES => {
            return SyscallError::MessageSize.errno();
        }
        SocketType::Datagram | SocketType::SeqPacket => len,
        SocketType::Stream => min_usize(len, SOCKET_PACKET_BYTES),
    };
    if send_len == 0 {
        return 0;
    }
    let mut buffer = [0u8; SOCKET_PACKET_BYTES];
    if copy_from_user(memory, frame.arg(1), &mut buffer[..send_len]).is_err() {
        return SyscallError::Fault.errno();
    }
    let address = if frame.arg(4) == 0 {
        None
    } else {
        match read_socket_endpoint(memory, frame.arg(4), frame.arg(5)) {
            Ok(endpoint) => Some(endpoint),
            Err(error) => return error.errno(),
        }
    };
    match vfs.socket_send_to(frame.arg(0), &buffer[..send_len], address) {
        Ok(written) => written as isize,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_recvfrom 负责接收 socket 数据并可选写回来源地址。
pub(super) fn sys_recvfrom<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> SyscallOutcome {
    let result = try_recvfrom(frame, memory, vfs);
    socket_wait_outcome(
        frame,
        current_pid,
        vfs,
        frame.arg(3) & MSG_DONTWAIT != 0,
        SocketWaitDirection::Readable,
        result,
    )
}

// try_recvfrom 是 系统调用兼容层 的辅助函数，负责 try recvfrom 相关的状态更新或结果计算。
fn try_recvfrom<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let flags = frame.arg(3);
    if flags & !RECVFROM_SUPPORTED_FLAGS != 0 {
        return SyscallError::NotSupported.errno();
    }
    let socket_type = match vfs.socket_type_of(frame.arg(0)) {
        Ok(socket_type) => socket_type,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    let len = core::cmp::min(frame.arg(2), SOCKET_PACKET_BYTES);
    if let Err(error) = probe_stream_waitall(vfs, frame.arg(0), socket_type, flags, len) {
        return error.errno();
    }
    let mut buffer = [0u8; SOCKET_PACKET_BYTES];
    match vfs.socket_recv_from(frame.arg(0), &mut buffer[..len], socket_receive_mode(flags)) {
        Ok(result) => {
            if result.copied() != 0
                && copy_to_user(memory, frame.arg(1), &buffer[..result.copied()]).is_err()
            {
                return SyscallError::Fault.errno();
            }
            if frame.arg(4) != 0
                && write_socket_endpoint(memory, frame.arg(4), frame.arg(5), result.from()).is_err()
            {
                return SyscallError::Fault.errno();
            }
            socket_receive_return_len(socket_type, flags, result.copied(), result.available())
                as isize
        }
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_sendmsg 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sendmsg<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> SyscallOutcome {
    let result = try_sendmsg(frame, memory, vfs, current_pid);
    socket_wait_outcome(
        frame,
        current_pid,
        vfs,
        frame.arg(2) & MSG_DONTWAIT != 0,
        SocketWaitDirection::Writable,
        result,
    )
}

// try_sendmsg 是 系统调用兼容层 的辅助函数，负责 try sendmsg 相关的状态更新或结果计算。
fn try_sendmsg<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> isize {
    try_sendmsg_at(
        frame.arg(0),
        frame.arg(1),
        frame.arg(2),
        memory,
        vfs,
        current_pid,
    )
}

// try_sendmsg_at 是 系统调用兼容层 的辅助函数，负责 try sendmsg at 相关的状态更新或结果计算。
fn try_sendmsg_at<R: UserMemoryReader, V: SyscallVfs>(
    fd: usize,
    message_ptr: usize,
    flags: usize,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> isize {
    if flags & !SENDMSG_SUPPORTED_FLAGS != 0 {
        return SyscallError::NotSupported.errno();
    }
    let message = match read_msghdr(memory, message_ptr) {
        Ok(message) => message,
        Err(error) => return error.errno(),
    };
    if let Err(error) = validate_sendmsg_control(memory, message, current_pid) {
        return error.errno();
    }
    let vectors = match copy_user_iovecs(memory, message.iov, message.iovlen) {
        Ok(vectors) => vectors,
        Err(error) => return error.errno(),
    };
    let socket_type = match vfs.socket_type_of(fd) {
        Ok(socket_type) => socket_type,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    let send_len = match socket_type {
        SocketType::Datagram | SocketType::SeqPacket if vectors.total_len > SOCKET_PACKET_BYTES => {
            return SyscallError::MessageSize.errno();
        }
        SocketType::Datagram | SocketType::SeqPacket => vectors.total_len,
        SocketType::Stream => min_usize(vectors.total_len, SOCKET_PACKET_BYTES),
    };
    let address = if message.name == 0 || message.namelen == 0 {
        None
    } else {
        match read_socket_endpoint(memory, message.name, message.namelen) {
            Ok(endpoint) => Some(endpoint),
            Err(error) => return error.errno(),
        }
    };
    if send_len == 0 {
        return 0;
    }
    let mut buffer = [0u8; SOCKET_PACKET_BYTES];
    let copied = match copy_user_iovecs_to_kernel_buffer(memory, vectors, send_len, &mut buffer) {
        Ok(copied) => copied,
        Err(error) => return error.errno(),
    };
    match vfs.socket_send_to(fd, &buffer[..copied], address) {
        Ok(written) => written as isize,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_sendmmsg 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sendmmsg<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> SyscallOutcome {
    let result = try_sendmmsg(frame, memory, vfs, current_pid);
    socket_wait_outcome(
        frame,
        current_pid,
        vfs,
        frame.arg(3) & MSG_DONTWAIT != 0,
        SocketWaitDirection::Writable,
        result,
    )
}

// try_sendmmsg 是 系统调用兼容层 的辅助函数，负责 try sendmmsg 相关的状态更新或结果计算。
fn try_sendmmsg<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> isize {
    let fd = frame.arg(0);
    let messages = frame.arg(1);
    let vlen = frame.arg(2);
    let flags = frame.arg(3);
    if flags & !SENDMSG_SUPPORTED_FLAGS != 0 {
        return SyscallError::NotSupported.errno();
    }
    if vlen > IOV_MAX {
        return SyscallError::Invalid.errno();
    }
    if vlen == 0 {
        return 0;
    }
    if messages == 0 {
        return SyscallError::Fault.errno();
    }
    let mut completed = 0usize;
    while completed < vlen {
        let message_ptr = match completed
            .checked_mul(LINUX_MMSGHDR_SIZE)
            .and_then(|offset| messages.checked_add(offset))
        {
            Some(value) => value,
            None => return mmsg_partial_or_error(completed, SyscallError::Fault.errno()),
        };
        let result = try_sendmsg_at(fd, message_ptr, flags, memory, vfs, current_pid);
        if result < 0 {
            return mmsg_partial_or_error(completed, result);
        }
        if write_mmsghdr_len(memory, message_ptr, result as usize).is_err() {
            return mmsg_partial_or_error(completed, SyscallError::Fault.errno());
        }
        completed += 1;
    }
    completed as isize
}

// sys_recvmsg 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_recvmsg<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> SyscallOutcome {
    let result = try_recvmsg(frame, memory, vfs);
    socket_wait_outcome(
        frame,
        current_pid,
        vfs,
        frame.arg(2) & MSG_DONTWAIT != 0,
        SocketWaitDirection::Readable,
        result,
    )
}

// try_recvmsg 是 系统调用兼容层 的辅助函数，负责 try recvmsg 相关的状态更新或结果计算。
fn try_recvmsg<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    try_recvmsg_at(frame.arg(0), frame.arg(1), frame.arg(2), memory, vfs)
}

// try_recvmsg_at 是 系统调用兼容层 的辅助函数，负责 try recvmsg at 相关的状态更新或结果计算。
fn try_recvmsg_at<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    fd: usize,
    message_ptr: usize,
    flags: usize,
    memory: &R,
    vfs: &V,
) -> isize {
    if flags & !RECVMSG_SUPPORTED_FLAGS != 0 {
        return SyscallError::NotSupported.errno();
    }
    let info = match vfs.socket_info(fd) {
        Ok(info) => info,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    let socket_type = info.socket_type();
    let message = match read_msghdr(memory, message_ptr) {
        Ok(message) => message,
        Err(error) => return error.errno(),
    };
    let passcred = match vfs.socket_boolean_option(fd, SocketBooleanOption::PassCredentials) {
        Ok(enabled) => enabled,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    let timestamp = match vfs.socket_boolean_option(fd, SocketBooleanOption::Timestamp) {
        Ok(enabled) => enabled,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    let timestamp_ns = match vfs.socket_boolean_option(fd, SocketBooleanOption::TimestampNs) {
        Ok(enabled) => enabled,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    let ip_control = match socket_ip_control_options(vfs, fd, info.domain()) {
        Ok(options) => options,
        Err(error) => return error.errno(),
    };
    let vectors = match copy_user_iovecs(memory, message.iov, message.iovlen) {
        Ok(vectors) => vectors,
        Err(error) => return error.errno(),
    };
    let recv_len = min_usize(vectors.total_len, SOCKET_PACKET_BYTES);
    if let Err(error) = probe_stream_waitall(vfs, fd, socket_type, flags, recv_len) {
        return error.errno();
    }
    let mut buffer = [0u8; SOCKET_PACKET_BYTES];
    match vfs.socket_recv_from(fd, &mut buffer[..recv_len], socket_receive_mode(flags)) {
        Ok(result) => {
            if result.copied() != 0
                && copy_kernel_buffer_to_user_iovecs(memory, vectors, &buffer[..result.copied()])
                    .is_err()
            {
                return SyscallError::Fault.errno();
            }
            if message.name != 0 {
                match write_socket_endpoint_to_buffer(
                    memory,
                    message.name,
                    message.namelen,
                    result.from(),
                ) {
                    Ok(namelen) => {
                        if write_msghdr_u32(
                            memory,
                            message_ptr,
                            LINUX_MSGHDR_NAMELEN_OFFSET,
                            namelen as u32,
                        )
                        .is_err()
                        {
                            return SyscallError::Fault.errno();
                        }
                    }
                    Err(error) => return error.errno(),
                }
            }
            let local_endpoint = if ip_control.packet_info && result.copied() != 0 {
                match vfs.socket_name(fd) {
                    Ok(endpoint) => Some(endpoint),
                    Err(error) => return map_vfs_runtime_error(error).errno(),
                }
            } else {
                None
            };
            let (control_len, control_flags) = match recvmsg_control(
                memory,
                message,
                result.credentials(),
                passcred,
                timestamp,
                timestamp_ns,
                ip_control,
                local_endpoint,
                result.copied() != 0,
            ) {
                Ok(result) => result,
                Err(error) => return error.errno(),
            };
            if write_msghdr_usize(
                memory,
                message_ptr,
                LINUX_MSGHDR_CONTROLLEN_OFFSET,
                control_len,
            )
            .is_err()
            {
                return SyscallError::Fault.errno();
            }
            let message_flags =
                socket_receive_msg_flags(socket_type, result.copied(), result.available())
                    | control_flags;
            if write_msghdr_u32(
                memory,
                message_ptr,
                LINUX_MSGHDR_FLAGS_OFFSET,
                message_flags,
            )
            .is_err()
            {
                return SyscallError::Fault.errno();
            }
            socket_receive_return_len(socket_type, flags, result.copied(), result.available())
                as isize
        }
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_recvmmsg 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_recvmmsg<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> SyscallOutcome {
    if frame.arg(3) & !RECVMMSG_SUPPORTED_FLAGS != 0 {
        return SyscallOutcome::Return(SyscallError::NotSupported.errno());
    }
    if frame.arg(2) > IOV_MAX {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    if frame.arg(2) == 0 {
        return SyscallOutcome::Return(0);
    }
    if frame.arg(1) == 0 {
        return SyscallOutcome::Return(SyscallError::Fault.errno());
    }
    let timeout = match read_optional_sleep_duration(memory, frame.arg(4)) {
        Ok(timeout) => timeout,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let result = try_recvmmsg(frame, memory, vfs, timeout);
    if result != SyscallError::WouldBlock.errno() || frame.arg(3) & MSG_DONTWAIT != 0 {
        return SyscallOutcome::Return(result);
    }
    let socket_wake_micros = match socket_timeout_wake_micros(vfs, frame.arg(0), true) {
        Ok(wake_micros) => wake_micros,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let timeout_wake_micros = match socket_relative_timeout_wake_micros(timeout) {
        Ok(wake_micros) => wake_micros,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    socket_wait_outcome_with_wake(
        frame,
        current_pid,
        vfs,
        SocketWaitDirection::Readable,
        result,
        min_nonzero_micros(socket_wake_micros, timeout_wake_micros),
    )
}

// try_recvmmsg 是 系统调用兼容层 的辅助函数，负责 try recvmmsg 相关的状态更新或结果计算。
fn try_recvmmsg<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    timeout: Option<SleepDuration>,
) -> isize {
    let fd = frame.arg(0);
    let messages = frame.arg(1);
    let vlen = frame.arg(2);
    let flags = frame.arg(3);
    if flags & !RECVMMSG_SUPPORTED_FLAGS != 0 {
        return SyscallError::NotSupported.errno();
    }
    if vlen > IOV_MAX {
        return SyscallError::Invalid.errno();
    }
    if vlen == 0 {
        return 0;
    }
    if messages == 0 {
        return SyscallError::Fault.errno();
    }
    if matches!(timeout, Some(duration) if duration.is_zero()) {
        match vfs.fd_readable(fd) {
            Ok(true) => {}
            Ok(false) => return 0,
            Err(error) => return map_vfs_runtime_error(error).errno(),
        }
    }

    let mut completed = 0usize;
    let mut message_flags = flags & !MSG_WAITFORONE;
    while completed < vlen {
        let message_ptr = match completed
            .checked_mul(LINUX_MMSGHDR_SIZE)
            .and_then(|offset| messages.checked_add(offset))
        {
            Some(value) => value,
            None => return mmsg_partial_or_error(completed, SyscallError::Fault.errno()),
        };
        let result = try_recvmsg_at(fd, message_ptr, message_flags, memory, vfs);
        if result < 0 {
            return mmsg_partial_or_error(completed, result);
        }
        if write_mmsghdr_len(memory, message_ptr, result as usize).is_err() {
            return mmsg_partial_or_error(completed, SyscallError::Fault.errno());
        }
        completed += 1;
        if flags & MSG_WAITFORONE != 0 {
            message_flags |= MSG_DONTWAIT;
        }
    }
    completed as isize
}

// sys_shutdown 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_shutdown<V: SyscallVfs>(frame: SyscallFrame, vfs: &V) -> isize {
    let how = match frame.arg(1) {
        SHUT_RD => SocketShutdown::Read,
        SHUT_WR => SocketShutdown::Write,
        SHUT_RDWR => SocketShutdown::Both,
        _ => return SyscallError::Invalid.errno(),
    };
    match vfs.socket_shutdown(frame.arg(0), how) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_setsockopt 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setsockopt<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let level = frame.arg(1);
    let option = frame.arg(2);
    let len = frame.arg(4);
    if let Some(option) = socket_boolean_option(level, option) {
        let enabled = match read_socket_bool_option_value(
            memory,
            frame.arg(3),
            len,
            socket_option_accepts_byte_value(level, frame.arg(2)),
        ) {
            Ok(enabled) => enabled,
            Err(error) => return error.errno(),
        };
        return match vfs.socket_set_boolean_option(frame.arg(0), option, enabled) {
            Ok(()) => 0,
            Err(error) => map_vfs_runtime_error(error).errno(),
        };
    }
    if let Some(integer_option) = socket_integer_option_for_set(level, option) {
        let value = match read_socket_int_option_value(
            memory,
            frame.arg(3),
            len,
            socket_option_accepts_byte_value(level, option),
        ) {
            Ok(value) if value >= 0 => value as usize,
            Ok(_) => return SyscallError::Invalid.errno(),
            Err(error) => return error.errno(),
        };
        return match vfs.socket_set_integer_option(frame.arg(0), integer_option, value) {
            Ok(()) => 0,
            Err(error) => map_vfs_runtime_error(error).errno(),
        };
    }
    if level == SOL_SOCKET && option == SO_PEEK_OFF {
        let offset = match read_socket_int_option_value(memory, frame.arg(3), len, false) {
            Ok(offset) => offset,
            Err(error) => return error.errno(),
        };
        return match vfs.socket_set_peek_offset(frame.arg(0), offset) {
            Ok(()) => 0,
            Err(error) => map_vfs_runtime_error(error).errno(),
        };
    }
    if level == SOL_SOCKET && option == SO_BINDTODEVICE {
        let name = match read_socket_bind_device(memory, frame.arg(3), len) {
            Ok(name) => name,
            Err(error) => return error.errno(),
        };
        return match vfs.socket_set_bind_device(frame.arg(0), &name[..len]) {
            Ok(()) => 0,
            Err(error) => map_vfs_runtime_error(error).errno(),
        };
    }
    if level == SOL_SOCKET && option == SO_LINGER {
        let linger = match read_socket_linger(memory, frame.arg(3), len) {
            Ok(linger) => linger,
            Err(error) => return error.errno(),
        };
        return match vfs.socket_set_linger(frame.arg(0), linger) {
            Ok(()) => 0,
            Err(error) => map_vfs_runtime_error(error).errno(),
        };
    }
    let Some(receive) = socket_timeout_option_receive(level, option) else {
        return SyscallError::NotSupported.errno();
    };
    let value = match read_socket_timeval(memory, frame.arg(3), len) {
        Ok(value) => value,
        Err(error) => return error.errno(),
    };
    match vfs.socket_set_timeout(frame.arg(0), receive, &value) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_getsockopt 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getsockopt<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let level = frame.arg(1);
    let option = frame.arg(2);
    let optval = frame.arg(3);
    let optlen_ptr = frame.arg(4);
    if optval == 0 || optlen_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    let user_len = match read_user_u32(memory, optlen_ptr) {
        Ok(len) => len as usize,
        Err(error) => return error.errno(),
    };
    let mut value = [0u8; SOCKET_GETOPT_VALUE_BYTES];
    let value_len = if let Some(boolean_option) = socket_boolean_option(level, option) {
        let enabled = match vfs.socket_boolean_option(frame.arg(0), boolean_option) {
            Ok(enabled) => enabled,
            Err(error) => return map_vfs_runtime_error(error).errno(),
        };
        let raw = if enabled { 1i32 } else { 0i32 };
        value[..SOCKET_INT_OPTION_BYTES].copy_from_slice(&raw.to_le_bytes());
        SOCKET_INT_OPTION_BYTES
    } else if let Some(integer_option) = socket_integer_option_for_get(level, option) {
        let raw = match vfs.socket_integer_option(frame.arg(0), integer_option) {
            Ok(value) if value <= i32::MAX as usize => value as i32,
            Ok(_) => i32::MAX,
            Err(error) => return map_vfs_runtime_error(error).errno(),
        };
        value[..SOCKET_INT_OPTION_BYTES].copy_from_slice(&raw.to_le_bytes());
        SOCKET_INT_OPTION_BYTES
    } else {
        match (level, option) {
            (SOL_SOCKET, SO_TYPE) => {
                let info = match vfs.socket_info(frame.arg(0)) {
                    Ok(info) => info,
                    Err(error) => return map_vfs_runtime_error(error).errno(),
                };
                let raw_type = match info.socket_type() {
                    SocketType::Stream => SOCK_STREAM as i32,
                    SocketType::Datagram => SOCK_DGRAM as i32,
                    SocketType::SeqPacket => SOCK_SEQPACKET as i32,
                };
                value[..SOCKET_INT_OPTION_BYTES].copy_from_slice(&raw_type.to_le_bytes());
                SOCKET_INT_OPTION_BYTES
            }
            (SOL_SOCKET, SO_ERROR) => {
                if let Err(error) = vfs.socket_type_of(frame.arg(0)) {
                    return map_vfs_runtime_error(error).errno();
                }
                value[..SOCKET_INT_OPTION_BYTES].copy_from_slice(&0i32.to_le_bytes());
                SOCKET_INT_OPTION_BYTES
            }
            (SOL_SOCKET, SO_DOMAIN) => {
                let info = match vfs.socket_info(frame.arg(0)) {
                    Ok(info) => info,
                    Err(error) => return map_vfs_runtime_error(error).errno(),
                };
                let domain = match info.domain() {
                    SocketDomain::Unix => AF_UNIX as i32,
                    SocketDomain::Inet => AF_INET as i32,
                };
                value[..SOCKET_INT_OPTION_BYTES].copy_from_slice(&domain.to_le_bytes());
                SOCKET_INT_OPTION_BYTES
            }
            (SOL_SOCKET, SO_PROTOCOL) => {
                let info = match vfs.socket_info(frame.arg(0)) {
                    Ok(info) => info,
                    Err(error) => return map_vfs_runtime_error(error).errno(),
                };
                let protocol =
                    socket_effective_protocol(info.domain(), info.socket_type(), info.protocol());
                value[..SOCKET_INT_OPTION_BYTES].copy_from_slice(&(protocol as i32).to_le_bytes());
                SOCKET_INT_OPTION_BYTES
            }
            (IPPROTO_IP, IP_PROTOCOL) => {
                let info = match vfs.socket_info(frame.arg(0)) {
                    Ok(info) => info,
                    Err(error) => return map_vfs_runtime_error(error).errno(),
                };
                if info.domain() != SocketDomain::Inet {
                    return SyscallError::Invalid.errno();
                }
                let protocol =
                    socket_effective_protocol(info.domain(), info.socket_type(), info.protocol());
                value[..SOCKET_INT_OPTION_BYTES].copy_from_slice(&(protocol as i32).to_le_bytes());
                SOCKET_INT_OPTION_BYTES
            }
            (SOL_SOCKET, SO_ACCEPTCONN) => {
                let info = match vfs.socket_info(frame.arg(0)) {
                    Ok(info) => info,
                    Err(error) => return map_vfs_runtime_error(error).errno(),
                };
                let accepting = if info.accepting() { 1i32 } else { 0i32 };
                value[..SOCKET_INT_OPTION_BYTES].copy_from_slice(&accepting.to_le_bytes());
                SOCKET_INT_OPTION_BYTES
            }
            (SOL_SOCKET, SO_PEERCRED) => {
                let credentials = match vfs.socket_peer_credentials(frame.arg(0)) {
                    Ok(credentials) => credentials,
                    Err(error) => return map_vfs_runtime_error(error).errno(),
                };
                let pid = core::cmp::min(credentials.pid(), i32::MAX as usize) as i32;
                value[..4].copy_from_slice(&pid.to_le_bytes());
                value[4..8].copy_from_slice(&credentials.uid().to_le_bytes());
                value[8..12].copy_from_slice(&credentials.gid().to_le_bytes());
                SOCKET_UCRED_BYTES
            }
            (SOL_SOCKET, SO_LINGER) => {
                let linger = match vfs.socket_linger(frame.arg(0)) {
                    Ok(linger) => linger,
                    Err(error) => return map_vfs_runtime_error(error).errno(),
                };
                let enabled = if linger.enabled() { 1i32 } else { 0i32 };
                value[..4].copy_from_slice(&enabled.to_le_bytes());
                value[4..8].copy_from_slice(&linger.seconds().to_le_bytes());
                SOCKET_LINGER_BYTES
            }
            (SOL_SOCKET, SO_PEEK_OFF) => {
                let offset = match vfs.socket_peek_offset(frame.arg(0)) {
                    Ok(offset) => offset,
                    Err(error) => return map_vfs_runtime_error(error).errno(),
                };
                value[..SOCKET_INT_OPTION_BYTES].copy_from_slice(&offset.to_le_bytes());
                SOCKET_INT_OPTION_BYTES
            }
            (SOL_SOCKET, SO_BINDTODEVICE) => {
                let mut name = [0u8; SOCKET_BIND_DEVICE_BYTES];
                let len = match vfs.socket_bind_device(frame.arg(0), &mut name) {
                    Ok(len) => len,
                    Err(error) => return map_vfs_runtime_error(error).errno(),
                };
                value[..len].copy_from_slice(&name[..len]);
                len
            }
            (SOL_SOCKET, SO_COOKIE) => {
                let socket_id = match vfs.fd_socket_id(frame.arg(0)) {
                    Ok(Some(socket_id)) => socket_id,
                    Ok(None) => return SyscallError::BadFileDescriptor.errno(),
                    Err(error) => return map_vfs_runtime_error(error).errno(),
                };
                let cookie = (socket_id as u64).saturating_add(1);
                value[..8].copy_from_slice(&cookie.to_le_bytes());
                8
            }
            (SOL_SOCKET, SO_MEMINFO) => {
                if let Err(error) = vfs.socket_type_of(frame.arg(0)) {
                    return map_vfs_runtime_error(error).errno();
                }
                value[..SOCKET_MEMINFO_BYTES].fill(0);
                SOCKET_MEMINFO_BYTES
            }
            (SOL_SOCKET, SO_INCOMING_CPU | SO_INCOMING_NAPI_ID | SO_BINDTOIFINDEX) => {
                if let Err(error) = vfs.socket_type_of(frame.arg(0)) {
                    return map_vfs_runtime_error(error).errno();
                }
                value[..SOCKET_INT_OPTION_BYTES].copy_from_slice(&0i32.to_le_bytes());
                SOCKET_INT_OPTION_BYTES
            }
            (SOL_SOCKET, SO_ZEROCOPY | SO_PREFER_BUSY_POLL | SO_BUSY_POLL_BUDGET) => {
                if let Err(error) = vfs.socket_type_of(frame.arg(0)) {
                    return map_vfs_runtime_error(error).errno();
                }
                value[..SOCKET_INT_OPTION_BYTES].copy_from_slice(&0i32.to_le_bytes());
                SOCKET_INT_OPTION_BYTES
            }
            (SOL_SOCKET, SO_TIMESTAMPING_OLD | SO_TIMESTAMPING_NEW) => {
                if let Err(error) = vfs.socket_type_of(frame.arg(0)) {
                    return map_vfs_runtime_error(error).errno();
                }
                value[..SOCKET_INT_OPTION_BYTES].copy_from_slice(&0i32.to_le_bytes());
                SOCKET_INT_OPTION_BYTES
            }
            (SOL_SOCKET, SO_MAX_PACING_RATE) => {
                if let Err(error) = vfs.socket_type_of(frame.arg(0)) {
                    return map_vfs_runtime_error(error).errno();
                }
                value[..8].copy_from_slice(&u64::MAX.to_le_bytes());
                8
            }
            (SOL_SOCKET, SO_NETNS_COOKIE) => {
                if let Err(error) = vfs.socket_type_of(frame.arg(0)) {
                    return map_vfs_runtime_error(error).errno();
                }
                value[..8].copy_from_slice(&1u64.to_le_bytes());
                8
            }
            (SOL_SOCKET, SO_RCVTIMEO_OLD | SO_SNDTIMEO_OLD)
            | (SOL_SOCKET, SO_RCVTIMEO_NEW | SO_SNDTIMEO_NEW) => {
                let receive = matches!(option, SO_RCVTIMEO_OLD | SO_RCVTIMEO_NEW);
                let timeout = match vfs.socket_timeout(frame.arg(0), receive) {
                    Ok(timeout) => timeout,
                    Err(error) => return map_vfs_runtime_error(error).errno(),
                };
                value[..SOCKET_TIMEVAL_BYTES].copy_from_slice(&timeout);
                SOCKET_TIMEVAL_BYTES
            }
            (IPPROTO_TCP, TCP_INFO) => {
                let info = match vfs.socket_info(frame.arg(0)) {
                    Ok(info) => info,
                    Err(error) => return map_vfs_runtime_error(error).errno(),
                };
                if info.domain() != SocketDomain::Inet || info.socket_type() != SocketType::Stream {
                    return SyscallError::Invalid.errno();
                }
                let state = match tcp_socket_state(frame.arg(0), info, vfs) {
                    Ok(state) => state,
                    Err(error) => return error.errno(),
                };
                let max_segment = match vfs
                    .socket_integer_option(frame.arg(0), SocketIntegerOption::TcpMaxSegment)
                {
                    Ok(value) => value,
                    Err(error) => return map_vfs_runtime_error(error).errno(),
                };
                write_tcp_info(&mut value[..LINUX_TCP_INFO_BYTES], state, max_segment);
                LINUX_TCP_INFO_BYTES
            }
            (IPPROTO_TCP, TCP_CONGESTION) => {
                let info = match vfs.socket_info(frame.arg(0)) {
                    Ok(info) => info,
                    Err(error) => return map_vfs_runtime_error(error).errno(),
                };
                if info.domain() != SocketDomain::Inet || info.socket_type() != SocketType::Stream {
                    return SyscallError::Invalid.errno();
                }
                value[..LINUX_TCP_CONGESTION_BYTES].copy_from_slice(b"reno\0");
                LINUX_TCP_CONGESTION_BYTES
            }
            (IPPROTO_TCP, TCP_INQ) => {
                let info = match vfs.socket_info(frame.arg(0)) {
                    Ok(info) => info,
                    Err(error) => return map_vfs_runtime_error(error).errno(),
                };
                if info.domain() != SocketDomain::Inet || info.socket_type() != SocketType::Stream {
                    return SyscallError::Invalid.errno();
                }
                value[..SOCKET_INT_OPTION_BYTES].copy_from_slice(&0i32.to_le_bytes());
                SOCKET_INT_OPTION_BYTES
            }
            _ => return SyscallError::NotSupported.errno(),
        }
    };
    if user_len < value_len {
        return SyscallError::Invalid.errno();
    }
    if copy_to_user(memory, optval, &value[..value_len]).is_err() {
        return SyscallError::Fault.errno();
    }
    if write_user_u32(memory, optlen_ptr, value_len as u32).is_err() {
        return SyscallError::Fault.errno();
    }
    0
}

// tcp_socket_state 是 系统调用兼容层 的辅助函数，负责 tcp socket state 相关的状态更新或结果计算。
fn tcp_socket_state<V: SyscallVfs>(
    fd: usize,
    info: SocketInfo,
    vfs: &V,
) -> Result<u8, SyscallError> {
    if info.accepting() {
        return Ok(TCP_LISTEN_STATE);
    }
    match vfs.socket_peer_name(fd) {
        Ok(_) => Ok(TCP_ESTABLISHED_STATE),
        Err(VfsRuntimeError::Fd(FdError::NotConnected)) => Ok(TCP_CLOSE_STATE),
        Err(error) => Err(map_vfs_runtime_error(error)),
    }
}

// 写入 tcp info，同时集中处理短写、地址错误或输出失败。
fn write_tcp_info(out: &mut [u8], state: u8, max_segment: usize) {
    out.fill(0);
    out[0] = state;
    put_u32(out, 8, 200_000);
    put_u32(
        out,
        16,
        core::cmp::min(max_segment, u32::MAX as usize) as u32,
    );
    put_u32(
        out,
        20,
        core::cmp::min(max_segment, u32::MAX as usize) as u32,
    );
    put_u32(out, 68, 65_535);
}

// socket_timeout_option_receive 是 系统调用兼容层 的辅助函数，负责 socket timeout option receive 相关的状态更新或结果计算。
const fn socket_timeout_option_receive(level: usize, option: usize) -> Option<bool> {
    if level != SOL_SOCKET {
        return None;
    }
    match option {
        SO_RCVTIMEO_OLD | SO_RCVTIMEO_NEW => Some(true),
        SO_SNDTIMEO_OLD | SO_SNDTIMEO_NEW => Some(false),
        _ => None,
    }
}

// socket_option_accepts_byte_value 是 系统调用兼容层 的辅助函数，负责 socket option accepts byte value 相关的状态更新或结果计算。
const fn socket_option_accepts_byte_value(level: usize, option: usize) -> bool {
    matches!(
        (level, option),
        (IPPROTO_IP, IP_MULTICAST_LOOP | IP_MULTICAST_TTL)
    )
}

// socket_boolean_option 是 系统调用兼容层 的辅助函数，负责 socket boolean option 相关的状态更新或结果计算。
const fn socket_boolean_option(level: usize, option: usize) -> Option<SocketBooleanOption> {
    match (level, option) {
        (SOL_SOCKET, SO_REUSEADDR) => Some(SocketBooleanOption::ReuseAddress),
        (SOL_SOCKET, SO_REUSEPORT) => Some(SocketBooleanOption::ReusePort),
        (SOL_SOCKET, SO_BROADCAST) => Some(SocketBooleanOption::Broadcast),
        (SOL_SOCKET, SO_DONTROUTE) => Some(SocketBooleanOption::DontRoute),
        (SOL_SOCKET, SO_KEEPALIVE) => Some(SocketBooleanOption::KeepAlive),
        (SOL_SOCKET, SO_NO_CHECK) => Some(SocketBooleanOption::NoCheck),
        (SOL_SOCKET, SO_OOBINLINE) => Some(SocketBooleanOption::OobInline),
        (SOL_SOCKET, SO_PASSCRED) => Some(SocketBooleanOption::PassCredentials),
        (SOL_SOCKET, SO_PASSSEC) => Some(SocketBooleanOption::PassSecurity),
        (SOL_SOCKET, SO_SELECT_ERR_QUEUE) => Some(SocketBooleanOption::SelectErrorQueue),
        (SOL_SOCKET, SO_TIMESTAMP_OLD | SO_TIMESTAMP_NEW) => Some(SocketBooleanOption::Timestamp),
        (SOL_SOCKET, SO_TIMESTAMPNS_OLD | SO_TIMESTAMPNS_NEW) => {
            Some(SocketBooleanOption::TimestampNs)
        }
        (IPPROTO_IP, IP_RECVOPTS) => Some(SocketBooleanOption::IpReceiveOptions),
        (IPPROTO_IP, IP_PKTINFO) => Some(SocketBooleanOption::IpReceivePacketInfo),
        (IPPROTO_IP, IP_RECVERR) => Some(SocketBooleanOption::IpReceiveError),
        (IPPROTO_IP, IP_RECVTTL) => Some(SocketBooleanOption::IpReceiveTimeToLive),
        (IPPROTO_IP, IP_RECVTOS) => Some(SocketBooleanOption::IpReceiveTypeOfService),
        (IPPROTO_IP, IP_FREEBIND) => Some(SocketBooleanOption::IpFreeBind),
        (IPPROTO_IP, IP_TRANSPARENT) => Some(SocketBooleanOption::IpTransparent),
        (IPPROTO_IP, IP_RECVORIGDSTADDR) => Some(SocketBooleanOption::IpReceiveOriginalDestination),
        (IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT) => Some(SocketBooleanOption::IpBindAddressNoPort),
        (IPPROTO_IP, IP_RECVFRAGSIZE) => Some(SocketBooleanOption::IpReceiveFragmentSize),
        (IPPROTO_IP, IP_RECVERR_RFC4884) => Some(SocketBooleanOption::IpReceiveErrorRfc4884),
        (IPPROTO_IP, IP_MULTICAST_LOOP) => Some(SocketBooleanOption::IpMulticastLoop),
        (IPPROTO_IP, IP_MULTICAST_ALL) => Some(SocketBooleanOption::IpMulticastAll),
        (IPPROTO_TCP, TCP_NODELAY) => Some(SocketBooleanOption::TcpNoDelay),
        (IPPROTO_TCP, TCP_CORK) => Some(SocketBooleanOption::TcpCork),
        (IPPROTO_TCP, TCP_QUICKACK) => Some(SocketBooleanOption::TcpQuickAck),
        (IPPROTO_TCP, TCP_FASTOPEN_CONNECT) => Some(SocketBooleanOption::TcpFastOpenConnect),
        _ => None,
    }
}

// socket_integer_option_for_set 是 系统调用兼容层 的辅助函数，负责 socket integer option for set 相关的状态更新或结果计算。
const fn socket_integer_option_for_set(level: usize, option: usize) -> Option<SocketIntegerOption> {
    match (level, option) {
        (SOL_SOCKET, SO_RCVBUF) => Some(SocketIntegerOption::ReceiveBuffer),
        (SOL_SOCKET, SO_RCVBUFFORCE) => Some(SocketIntegerOption::ReceiveBuffer),
        (SOL_SOCKET, SO_SNDBUF) => Some(SocketIntegerOption::SendBuffer),
        (SOL_SOCKET, SO_SNDBUFFORCE) => Some(SocketIntegerOption::SendBuffer),
        (SOL_SOCKET, SO_RCVLOWAT) => Some(SocketIntegerOption::ReceiveLowWater),
        (SOL_SOCKET, SO_SNDLOWAT) => Some(SocketIntegerOption::SendLowWater),
        (SOL_SOCKET, SO_PRIORITY) => Some(SocketIntegerOption::Priority),
        (SOL_SOCKET, SO_MARK) => Some(SocketIntegerOption::Mark),
        (SOL_SOCKET, SO_BUSY_POLL) => Some(SocketIntegerOption::BusyPoll),
        (IPPROTO_IP, IP_TOS) => Some(SocketIntegerOption::IpTypeOfService),
        (IPPROTO_IP, IP_TTL) => Some(SocketIntegerOption::IpTimeToLive),
        (IPPROTO_IP, IP_MTU_DISCOVER) => Some(SocketIntegerOption::IpMtuDiscover),
        (IPPROTO_IP, IP_MINTTL) => Some(SocketIntegerOption::IpMinimumTimeToLive),
        (IPPROTO_IP, IP_MULTICAST_TTL) => Some(SocketIntegerOption::IpMulticastTimeToLive),
        (IPPROTO_IP, IP_MULTICAST_IF) => Some(SocketIntegerOption::IpMulticastInterface),
        (IPPROTO_IP, IP_UNICAST_IF) => Some(SocketIntegerOption::IpUnicastInterface),
        (IPPROTO_TCP, TCP_MAXSEG) => Some(SocketIntegerOption::TcpMaxSegment),
        (IPPROTO_TCP, TCP_KEEPIDLE) => Some(SocketIntegerOption::TcpKeepIdle),
        (IPPROTO_TCP, TCP_KEEPINTVL) => Some(SocketIntegerOption::TcpKeepInterval),
        (IPPROTO_TCP, TCP_KEEPCNT) => Some(SocketIntegerOption::TcpKeepCount),
        (IPPROTO_TCP, TCP_SYNCNT) => Some(SocketIntegerOption::TcpSynCount),
        (IPPROTO_TCP, TCP_LINGER2) => Some(SocketIntegerOption::TcpLinger2),
        (IPPROTO_TCP, TCP_DEFER_ACCEPT) => Some(SocketIntegerOption::TcpDeferAccept),
        (IPPROTO_TCP, TCP_WINDOW_CLAMP) => Some(SocketIntegerOption::TcpWindowClamp),
        (IPPROTO_TCP, TCP_USER_TIMEOUT) => Some(SocketIntegerOption::TcpUserTimeout),
        (IPPROTO_TCP, TCP_NOTSENT_LOWAT) => Some(SocketIntegerOption::TcpNotSentLowWater),
        (IPPROTO_TCP, TCP_TX_DELAY) => Some(SocketIntegerOption::TcpTransmitDelay),
        _ => None,
    }
}

// socket_integer_option_for_get 是 系统调用兼容层 的辅助函数，负责 socket integer option for get 相关的状态更新或结果计算。
const fn socket_integer_option_for_get(level: usize, option: usize) -> Option<SocketIntegerOption> {
    match (level, option) {
        (SOL_SOCKET, SO_RCVBUF) => Some(SocketIntegerOption::ReceiveBuffer),
        (SOL_SOCKET, SO_SNDBUF) => Some(SocketIntegerOption::SendBuffer),
        (SOL_SOCKET, SO_RCVLOWAT) => Some(SocketIntegerOption::ReceiveLowWater),
        (SOL_SOCKET, SO_SNDLOWAT) => Some(SocketIntegerOption::SendLowWater),
        (SOL_SOCKET, SO_PRIORITY) => Some(SocketIntegerOption::Priority),
        (SOL_SOCKET, SO_MARK) => Some(SocketIntegerOption::Mark),
        (SOL_SOCKET, SO_BUSY_POLL) => Some(SocketIntegerOption::BusyPoll),
        (IPPROTO_IP, IP_TOS) => Some(SocketIntegerOption::IpTypeOfService),
        (IPPROTO_IP, IP_TTL) => Some(SocketIntegerOption::IpTimeToLive),
        (IPPROTO_IP, IP_MTU_DISCOVER) => Some(SocketIntegerOption::IpMtuDiscover),
        (IPPROTO_IP, IP_MINTTL) => Some(SocketIntegerOption::IpMinimumTimeToLive),
        (IPPROTO_IP, IP_MULTICAST_TTL) => Some(SocketIntegerOption::IpMulticastTimeToLive),
        (IPPROTO_IP, IP_MULTICAST_IF) => Some(SocketIntegerOption::IpMulticastInterface),
        (IPPROTO_IP, IP_UNICAST_IF) => Some(SocketIntegerOption::IpUnicastInterface),
        (IPPROTO_IP, IP_MTU) => Some(SocketIntegerOption::IpMaximumTransmissionUnit),
        (IPPROTO_TCP, TCP_MAXSEG) => Some(SocketIntegerOption::TcpMaxSegment),
        (IPPROTO_TCP, TCP_KEEPIDLE) => Some(SocketIntegerOption::TcpKeepIdle),
        (IPPROTO_TCP, TCP_KEEPINTVL) => Some(SocketIntegerOption::TcpKeepInterval),
        (IPPROTO_TCP, TCP_KEEPCNT) => Some(SocketIntegerOption::TcpKeepCount),
        (IPPROTO_TCP, TCP_SYNCNT) => Some(SocketIntegerOption::TcpSynCount),
        (IPPROTO_TCP, TCP_LINGER2) => Some(SocketIntegerOption::TcpLinger2),
        (IPPROTO_TCP, TCP_DEFER_ACCEPT) => Some(SocketIntegerOption::TcpDeferAccept),
        (IPPROTO_TCP, TCP_WINDOW_CLAMP) => Some(SocketIntegerOption::TcpWindowClamp),
        (IPPROTO_TCP, TCP_USER_TIMEOUT) => Some(SocketIntegerOption::TcpUserTimeout),
        (IPPROTO_TCP, TCP_NOTSENT_LOWAT) => Some(SocketIntegerOption::TcpNotSentLowWater),
        (IPPROTO_TCP, TCP_TX_DELAY) => Some(SocketIntegerOption::TcpTransmitDelay),
        _ => None,
    }
}

// socket_effective_protocol 是 系统调用兼容层 的辅助函数，负责 socket effective protocol 相关的状态更新或结果计算。
const fn socket_effective_protocol(
    domain: SocketDomain,
    socket_type: SocketType,
    protocol: usize,
) -> usize {
    if protocol != 0 {
        return protocol;
    }
    match (domain, socket_type) {
        (SocketDomain::Unix, _) => 0,
        (SocketDomain::Inet, SocketType::Stream) => IPPROTO_TCP,
        (SocketDomain::Inet, SocketType::Datagram) => IPPROTO_UDP,
        (SocketDomain::Inet, SocketType::SeqPacket) => 0,
    }
}

// socket_ip_control_options 是 系统调用兼容层 的辅助函数，负责 socket ip control options 相关的状态更新或结果计算。
fn socket_ip_control_options<V: SyscallVfs>(
    vfs: &V,
    fd: usize,
    domain: SocketDomain,
) -> Result<SocketIpControlOptions, SyscallError> {
    if domain != SocketDomain::Inet {
        return Ok(SocketIpControlOptions::disabled());
    }
    let packet_info = vfs
        .socket_boolean_option(fd, SocketBooleanOption::IpReceivePacketInfo)
        .map_err(map_vfs_runtime_error)?;
    let receive_ttl = vfs
        .socket_boolean_option(fd, SocketBooleanOption::IpReceiveTimeToLive)
        .map_err(map_vfs_runtime_error)?;
    let receive_tos = vfs
        .socket_boolean_option(fd, SocketBooleanOption::IpReceiveTypeOfService)
        .map_err(map_vfs_runtime_error)?;
    let ttl = if receive_ttl {
        vfs.socket_integer_option(fd, SocketIntegerOption::IpTimeToLive)
            .map_err(map_vfs_runtime_error)?
    } else {
        0
    };
    let tos = if receive_tos {
        vfs.socket_integer_option(fd, SocketIntegerOption::IpTypeOfService)
            .map_err(map_vfs_runtime_error)?
    } else {
        0
    };
    Ok(SocketIpControlOptions {
        packet_info,
        receive_ttl,
        receive_tos,
        ttl,
        tos,
    })
}

// 读取 socket bool option value，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_socket_bool_option_value<R: UserMemoryReader>(
    memory: &R,
    ptr: usize,
    len: usize,
    byte_value: bool,
) -> Result<bool, SyscallError> {
    if byte_value && len == 1 {
        if ptr == 0 {
            return Err(SyscallError::Fault);
        }
        let mut raw = [0u8; 1];
        copy_from_user(memory, ptr, &mut raw).map_err(|_| SyscallError::Fault)?;
        return Ok(raw[0] != 0);
    }
    if len < SOCKET_INT_OPTION_BYTES {
        return Err(SyscallError::Invalid);
    }
    if ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let mut raw = [0u8; SOCKET_INT_OPTION_BYTES];
    copy_from_user(memory, ptr, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok(i32::from_le_bytes(raw) != 0)
}

// 读取 socket int option value，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_socket_int_option_value<R: UserMemoryReader>(
    memory: &R,
    ptr: usize,
    len: usize,
    byte_value: bool,
) -> Result<i32, SyscallError> {
    if byte_value && len == 1 {
        if ptr == 0 {
            return Err(SyscallError::Fault);
        }
        let mut raw = [0u8; 1];
        copy_from_user(memory, ptr, &mut raw).map_err(|_| SyscallError::Fault)?;
        return Ok(raw[0] as i32);
    }
    if len < SOCKET_INT_OPTION_BYTES {
        return Err(SyscallError::Invalid);
    }
    if ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let mut raw = [0u8; SOCKET_INT_OPTION_BYTES];
    copy_from_user(memory, ptr, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok(i32::from_le_bytes(raw))
}

// 读取 socket bind device，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_socket_bind_device<R: UserMemoryReader>(
    memory: &R,
    ptr: usize,
    len: usize,
) -> Result<[u8; SOCKET_BIND_DEVICE_BYTES], SyscallError> {
    if len > SOCKET_BIND_DEVICE_BYTES {
        return Err(SyscallError::Invalid);
    }
    if len != 0 && ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let mut raw = [0u8; SOCKET_BIND_DEVICE_BYTES];
    if len != 0 {
        copy_from_user(memory, ptr, &mut raw[..len]).map_err(|_| SyscallError::Fault)?;
    }
    Ok(raw)
}

// 读取 socket linger，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_socket_linger<R: UserMemoryReader>(
    memory: &R,
    ptr: usize,
    len: usize,
) -> Result<SocketLinger, SyscallError> {
    if len < SOCKET_LINGER_BYTES {
        return Err(SyscallError::Invalid);
    }
    if ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let mut raw = [0u8; SOCKET_LINGER_BYTES];
    copy_from_user(memory, ptr, &mut raw).map_err(|_| SyscallError::Fault)?;
    let enabled = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != 0;
    let seconds = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if seconds < 0 {
        return Err(SyscallError::Invalid);
    }
    Ok(SocketLinger::new(enabled, seconds))
}

// probe_stream_waitall 是 系统调用兼容层 的辅助函数，负责 probe stream waitall 相关的状态更新或结果计算。
fn probe_stream_waitall<V: SyscallVfs>(
    vfs: &V,
    fd: usize,
    socket_type: SocketType,
    flags: usize,
    len: usize,
) -> Result<(), SyscallError> {
    if !matches!(socket_type, SocketType::Stream) || flags & MSG_WAITALL == 0 || len == 0 {
        return Ok(());
    }
    let mut probe = [0u8; SOCKET_PACKET_BYTES];
    let result = vfs
        .socket_recv_from(fd, &mut probe[..len], SocketReceiveMode::Peek)
        .map_err(map_vfs_runtime_error)?;
    if result.copied() >= len {
        return Ok(());
    }
    match vfs.fd_read_hangup(fd) {
        Ok(true) => Ok(()),
        Ok(false) => Err(SyscallError::WouldBlock),
        Err(error) => Err(map_vfs_runtime_error(error)),
    }
}

// 读取 socket timeval，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_socket_timeval<R: UserMemoryReader>(
    memory: &R,
    ptr: usize,
    len: usize,
) -> Result<[u8; SOCKET_TIMEVAL_BYTES], SyscallError> {
    if len < SOCKET_TIMEVAL_BYTES {
        return Err(SyscallError::Invalid);
    }
    if ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let mut value = [0u8; SOCKET_TIMEVAL_BYTES];
    copy_from_user(memory, ptr, &mut value).map_err(|_| SyscallError::Fault)?;
    let _ = socket_timeval_micros(&value)?;
    Ok(value)
}

// socket_timeout_wake_micros 是 系统调用兼容层 的辅助函数，负责 socket timeout wake micros 相关的状态更新或结果计算。
fn socket_timeout_wake_micros<V: SyscallVfs>(
    vfs: &V,
    fd: usize,
    receive: bool,
) -> Result<usize, SyscallError> {
    let raw = vfs
        .socket_timeout(fd, receive)
        .map_err(map_vfs_runtime_error)?;
    let timeout_micros = socket_timeval_micros(&raw)?;
    if timeout_micros == 0 {
        return Ok(0);
    }
    current_monotonic_micros()
        .checked_add(timeout_micros)
        .ok_or(SyscallError::Invalid)
}

// socket_timeval_micros 是 系统调用兼容层 的辅助函数，负责 socket timeval micros 相关的状态更新或结果计算。
fn socket_timeval_micros(raw: &[u8; SOCKET_TIMEVAL_BYTES]) -> Result<usize, SyscallError> {
    let seconds = i64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let micros = i64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    if seconds < 0 || !(0..1_000_000).contains(&micros) {
        return Err(SyscallError::Invalid);
    }
    let seconds = usize::try_from(seconds).map_err(|_| SyscallError::Invalid)?;
    seconds
        .checked_mul(1_000_000)
        .and_then(|value| value.checked_add(micros as usize))
        .ok_or(SyscallError::Invalid)
}

// LinuxMsgHdr 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct LinuxMsgHdr {
    name: usize,
    namelen: usize,
    iov: usize,
    iovlen: usize,
    control: usize,
    controllen: usize,
}

// 读取 msghdr，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_msghdr<R: UserMemoryReader>(memory: &R, ptr: usize) -> Result<LinuxMsgHdr, SyscallError> {
    if ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let mut raw = [0u8; LINUX_MSGHDR_SIZE];
    copy_from_user(memory, ptr, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok(LinuxMsgHdr {
        name: read_msghdr_usize(&raw, LINUX_MSGHDR_NAME_OFFSET),
        namelen: read_msghdr_u32(&raw, LINUX_MSGHDR_NAMELEN_OFFSET) as usize,
        iov: read_msghdr_usize(&raw, LINUX_MSGHDR_IOV_OFFSET),
        iovlen: read_msghdr_usize(&raw, LINUX_MSGHDR_IOVLEN_OFFSET),
        control: read_msghdr_usize(&raw, LINUX_MSGHDR_CONTROL_OFFSET),
        controllen: read_msghdr_usize(&raw, LINUX_MSGHDR_CONTROLLEN_OFFSET),
    })
}

// 校验 sendmsg control，提前拒绝越界、空指针或不受支持的组合。
fn validate_sendmsg_control<R: UserMemoryReader>(
    memory: &R,
    message: LinuxMsgHdr,
    current_pid: Pid,
) -> Result<(), SyscallError> {
    if message.controllen == 0 {
        return Ok(());
    }
    if message.control == 0 {
        return Err(SyscallError::Fault);
    }
    if message.controllen < LINUX_CMSG_UCRED_LEN || message.controllen > LINUX_CMSG_UCRED_SPACE {
        return Err(SyscallError::Invalid);
    }

    let mut raw = [0u8; LINUX_CMSG_UCRED_SPACE];
    copy_from_user(memory, message.control, &mut raw[..message.controllen])
        .map_err(|_| SyscallError::Fault)?;
    let cmsg_len = read_cmsg_usize(&raw, 0);
    let level = read_cmsg_i32(&raw, LINUX_CMSGHDR_LEVEL_OFFSET);
    let kind = read_cmsg_i32(&raw, LINUX_CMSGHDR_TYPE_OFFSET);
    if cmsg_len != LINUX_CMSG_UCRED_LEN
        || level != SOL_SOCKET as i32
        || kind != SCM_CREDENTIALS as i32
    {
        return Err(SyscallError::NotSupported);
    }
    validate_sent_credentials(&raw[LINUX_CMSGHDR_DATA_OFFSET..], current_pid)
}

// 校验 sent credentials，提前拒绝越界、空指针或不受支持的组合。
fn validate_sent_credentials(raw: &[u8], current_pid: Pid) -> Result<(), SyscallError> {
    let pid = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if pid < 0 || pid as usize != current_pid.value() {
        return Err(SyscallError::OperationNotPermitted);
    }
    let uid = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let gid = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let credentials = credentials_for_process(current_pid.value());
    if uid != credentials.real_uid()
        && uid != credentials.effective_uid()
        && uid != credentials.saved_uid()
    {
        return Err(SyscallError::OperationNotPermitted);
    }
    if gid != credentials.real_gid()
        && gid != credentials.effective_gid()
        && gid != credentials.saved_gid()
    {
        return Err(SyscallError::OperationNotPermitted);
    }
    Ok(())
}

// 读取 cmsg usize，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_cmsg_usize(raw: &[u8; LINUX_CMSG_UCRED_SPACE], offset: usize) -> usize {
    usize::from_le_bytes([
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

// 读取 cmsg i32，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_cmsg_i32(raw: &[u8; LINUX_CMSG_UCRED_SPACE], offset: usize) -> i32 {
    i32::from_le_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
    ])
}

// recvmsg_control 是 系统调用兼容层 的辅助函数，负责 recvmsg control 相关的状态更新或结果计算。
fn recvmsg_control<W: UserMemoryWriter>(
    memory: &W,
    message: LinuxMsgHdr,
    credentials: Option<SocketPeerCredentials>,
    passcred: bool,
    timestamp: bool,
    timestamp_ns: bool,
    ip_control: SocketIpControlOptions,
    local_endpoint: Option<SocketEndpoint>,
    has_payload: bool,
) -> Result<(usize, u32), SyscallError> {
    let mut used = 0usize;
    let mut flags = 0u32;
    if passcred {
        if let Some(credentials) = credentials {
            match write_recvmsg_credentials_control(memory, message, used, credentials)? {
                Some(written) => used += written,
                None => flags |= MSG_CTRUNC as u32,
            }
        }
    }
    if has_payload && timestamp {
        match write_recvmsg_timestamp_control(memory, message, used, SCM_TIMESTAMP, false)? {
            Some(written) => used += written,
            None => flags |= MSG_CTRUNC as u32,
        }
    }
    if has_payload && timestamp_ns {
        match write_recvmsg_timestamp_control(memory, message, used, SCM_TIMESTAMPNS, true)? {
            Some(written) => used += written,
            None => flags |= MSG_CTRUNC as u32,
        }
    }
    if has_payload && ip_control.packet_info {
        match write_recvmsg_ipv4_packet_info_control(memory, message, used, local_endpoint)? {
            Some(written) => used += written,
            None => flags |= MSG_CTRUNC as u32,
        }
    }
    if has_payload && ip_control.receive_ttl {
        match write_recvmsg_ipv4_int_control(memory, message, used, IP_TTL, ip_control.ttl)? {
            Some(written) => used += written,
            None => flags |= MSG_CTRUNC as u32,
        }
    }
    if has_payload && ip_control.receive_tos {
        match write_recvmsg_ipv4_int_control(memory, message, used, IP_TOS, ip_control.tos)? {
            Some(written) => used += written,
            None => flags |= MSG_CTRUNC as u32,
        }
    }
    Ok((used, flags))
}

// 写入 recvmsg credentials control，同时集中处理短写、地址错误或输出失败。
fn write_recvmsg_credentials_control<W: UserMemoryWriter>(
    memory: &W,
    message: LinuxMsgHdr,
    offset: usize,
    credentials: SocketPeerCredentials,
) -> Result<Option<usize>, SyscallError> {
    let Some(ptr) = recvmsg_control_ptr(message, offset, LINUX_CMSG_UCRED_SPACE)? else {
        return Ok(None);
    };
    let mut raw = [0u8; LINUX_CMSG_UCRED_SPACE];
    write_cmsg_header(&mut raw, LINUX_CMSG_UCRED_LEN, SOL_SOCKET, SCM_CREDENTIALS);
    let data = LINUX_CMSGHDR_DATA_OFFSET;
    let pid = core::cmp::min(credentials.pid(), i32::MAX as usize) as i32;
    raw[data..data + 4].copy_from_slice(&pid.to_le_bytes());
    raw[data + 4..data + 8].copy_from_slice(&credentials.uid().to_le_bytes());
    raw[data + 8..data + 12].copy_from_slice(&credentials.gid().to_le_bytes());
    copy_to_user(memory, ptr, &raw).map_err(|_| SyscallError::Fault)?;
    Ok(Some(LINUX_CMSG_UCRED_SPACE))
}

// 写入 recvmsg timestamp control，同时集中处理短写、地址错误或输出失败。
fn write_recvmsg_timestamp_control<W: UserMemoryWriter>(
    memory: &W,
    message: LinuxMsgHdr,
    offset: usize,
    kind: usize,
    nanos: bool,
) -> Result<Option<usize>, SyscallError> {
    let Some(ptr) = recvmsg_control_ptr(message, offset, LINUX_CMSG_TIME_SPACE)? else {
        return Ok(None);
    };
    let time = current_time_value();
    let mut raw = [0u8; LINUX_CMSG_TIME_SPACE];
    write_cmsg_header(&mut raw, LINUX_CMSG_TIME_LEN, SOL_SOCKET, kind);
    let data = LINUX_CMSGHDR_DATA_OFFSET;
    let seconds = core::cmp::min(time.seconds(), i64::MAX as usize) as i64;
    let subsecond = if nanos {
        core::cmp::min(time.subsecond_nanos(), i64::MAX as usize) as i64
    } else {
        core::cmp::min(time.subsecond_micros(), i64::MAX as usize) as i64
    };
    raw[data..data + 8].copy_from_slice(&seconds.to_le_bytes());
    raw[data + 8..data + 16].copy_from_slice(&subsecond.to_le_bytes());
    copy_to_user(memory, ptr, &raw).map_err(|_| SyscallError::Fault)?;
    Ok(Some(LINUX_CMSG_TIME_SPACE))
}

// 写入 recvmsg ipv4 packet info control，同时集中处理短写、地址错误或输出失败。
fn write_recvmsg_ipv4_packet_info_control<W: UserMemoryWriter>(
    memory: &W,
    message: LinuxMsgHdr,
    offset: usize,
    local_endpoint: Option<SocketEndpoint>,
) -> Result<Option<usize>, SyscallError> {
    let Some(ptr) = recvmsg_control_ptr(message, offset, LINUX_CMSG_IP_PKTINFO_SPACE)? else {
        return Ok(None);
    };
    let address = match local_endpoint {
        Some(SocketEndpoint::Inet(address)) if address.address() != [0, 0, 0, 0] => {
            address.address()
        }
        Some(SocketEndpoint::Inet(_)) => [127, 0, 0, 1],
        _ => [127, 0, 0, 1],
    };
    let mut raw = [0u8; LINUX_CMSG_IP_PKTINFO_SPACE];
    write_cmsg_header(&mut raw, LINUX_CMSG_IP_PKTINFO_LEN, IPPROTO_IP, IP_PKTINFO);
    let data = LINUX_CMSGHDR_DATA_OFFSET;
    raw[data..data + 4].copy_from_slice(&1i32.to_le_bytes());
    raw[data + 4..data + 8].copy_from_slice(&address);
    raw[data + 8..data + 12].copy_from_slice(&address);
    copy_to_user(memory, ptr, &raw).map_err(|_| SyscallError::Fault)?;
    Ok(Some(LINUX_CMSG_IP_PKTINFO_SPACE))
}

// 写入 recvmsg ipv4 int control，同时集中处理短写、地址错误或输出失败。
fn write_recvmsg_ipv4_int_control<W: UserMemoryWriter>(
    memory: &W,
    message: LinuxMsgHdr,
    offset: usize,
    kind: usize,
    value: usize,
) -> Result<Option<usize>, SyscallError> {
    let Some(ptr) = recvmsg_control_ptr(message, offset, LINUX_CMSG_IP_INT_SPACE)? else {
        return Ok(None);
    };
    let value = core::cmp::min(value, i32::MAX as usize) as i32;
    let mut raw = [0u8; LINUX_CMSG_IP_INT_SPACE];
    write_cmsg_header(&mut raw, LINUX_CMSG_IP_INT_LEN, IPPROTO_IP, kind);
    raw[LINUX_CMSGHDR_DATA_OFFSET..LINUX_CMSGHDR_DATA_OFFSET + 4]
        .copy_from_slice(&value.to_le_bytes());
    copy_to_user(memory, ptr, &raw).map_err(|_| SyscallError::Fault)?;
    Ok(Some(LINUX_CMSG_IP_INT_SPACE))
}

// recvmsg_control_ptr 是 系统调用兼容层 的辅助函数，负责 recvmsg control ptr 相关的状态更新或结果计算。
fn recvmsg_control_ptr(
    message: LinuxMsgHdr,
    offset: usize,
    space: usize,
) -> Result<Option<usize>, SyscallError> {
    if message.control == 0 {
        return Ok(None);
    }
    let end = offset.checked_add(space).ok_or(SyscallError::Fault)?;
    if message.controllen < end {
        return Ok(None);
    }
    message
        .control
        .checked_add(offset)
        .ok_or(SyscallError::Fault)
        .map(Some)
}

// 写入 cmsg header，同时集中处理短写、地址错误或输出失败。
fn write_cmsg_header<const N: usize>(raw: &mut [u8; N], len: usize, level: usize, kind: usize) {
    raw[..8].copy_from_slice(&len.to_le_bytes());
    raw[LINUX_CMSGHDR_LEVEL_OFFSET..LINUX_CMSGHDR_TYPE_OFFSET]
        .copy_from_slice(&(level as i32).to_le_bytes());
    raw[LINUX_CMSGHDR_TYPE_OFFSET..LINUX_CMSGHDR_DATA_OFFSET]
        .copy_from_slice(&(kind as i32).to_le_bytes());
}

// 写入 socket endpoint to buffer，同时集中处理短写、地址错误或输出失败。
fn write_socket_endpoint_to_buffer<W: UserMemoryWriter>(
    memory: &W,
    ptr: usize,
    len: usize,
    endpoint: SocketEndpoint,
) -> Result<usize, SyscallError> {
    if ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let mut raw = [0u8; SOCKADDR_UNIX_SIZE];
    let raw_len = encode_socket_endpoint(endpoint, &mut raw);
    if len < raw_len {
        return Err(SyscallError::Invalid);
    }
    copy_to_user(memory, ptr, &raw[..raw_len]).map_err(|_| SyscallError::Fault)?;
    Ok(raw_len)
}

// 写入 msghdr usize，同时集中处理短写、地址错误或输出失败。
fn write_msghdr_usize<W: UserMemoryWriter>(
    memory: &W,
    ptr: usize,
    offset: usize,
    value: usize,
) -> Result<(), SyscallError> {
    let target = ptr.checked_add(offset).ok_or(SyscallError::Fault)?;
    copy_to_user(memory, target, &value.to_le_bytes()).map_err(|_| SyscallError::Fault)
}

// 写入 msghdr u32，同时集中处理短写、地址错误或输出失败。
fn write_msghdr_u32<W: UserMemoryWriter>(
    memory: &W,
    ptr: usize,
    offset: usize,
    value: u32,
) -> Result<(), SyscallError> {
    let target = ptr.checked_add(offset).ok_or(SyscallError::Fault)?;
    copy_to_user(memory, target, &value.to_le_bytes()).map_err(|_| SyscallError::Fault)
}

// 写入 mmsghdr len，同时集中处理短写、地址错误或输出失败。
fn write_mmsghdr_len<W: UserMemoryWriter>(
    memory: &W,
    message_ptr: usize,
    len: usize,
) -> Result<(), SyscallError> {
    let value = u32::try_from(len).map_err(|_| SyscallError::Invalid)?;
    write_msghdr_u32(memory, message_ptr, LINUX_MMSGHDR_LEN_OFFSET, value)
}

// socket_relative_timeout_wake_micros 是 系统调用兼容层 的辅助函数，负责 socket relative timeout wake micros 相关的状态更新或结果计算。
fn socket_relative_timeout_wake_micros(
    timeout: Option<SleepDuration>,
) -> Result<usize, SyscallError> {
    let Some(duration) = timeout else {
        return Ok(0);
    };
    if duration.is_zero() {
        return Ok(current_monotonic_micros());
    }
    let micros = duration.ceil_micros().map_err(|_| SyscallError::Invalid)?;
    current_monotonic_micros()
        .checked_add(micros)
        .ok_or(SyscallError::Invalid)
}

// min_nonzero_micros 是 系统调用兼容层 的辅助函数，负责 min nonzero micros 相关的状态更新或结果计算。
const fn min_nonzero_micros(left: usize, right: usize) -> usize {
    if left == 0 {
        right
    } else if right == 0 || left <= right {
        left
    } else {
        right
    }
}

// 把 mmsg partial or error 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
const fn mmsg_partial_or_error(completed: usize, error: isize) -> isize {
    if completed == 0 {
        error
    } else {
        completed as isize
    }
}

// 读取 msghdr usize，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_msghdr_usize(raw: &[u8; LINUX_MSGHDR_SIZE], offset: usize) -> usize {
    let mut value = [0u8; core::mem::size_of::<usize>()];
    value.copy_from_slice(&raw[offset..offset + core::mem::size_of::<usize>()]);
    usize::from_le_bytes(value)
}

// 读取 msghdr u32，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_msghdr_u32(raw: &[u8; LINUX_MSGHDR_SIZE], offset: usize) -> u32 {
    u32::from_le_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
    ])
}

// socket_protocol_supported 是 系统调用兼容层 的辅助函数，负责 socket protocol supported 相关的状态更新或结果计算。
fn socket_protocol_supported(
    domain: SocketDomain,
    socket_type: SocketType,
    protocol: usize,
) -> bool {
    match domain {
        SocketDomain::Unix => protocol == 0,
        SocketDomain::Inet => match socket_type {
            SocketType::Stream => protocol == 0 || protocol == IPPROTO_TCP,
            SocketType::Datagram => protocol == 0 || protocol == IPPROTO_UDP,
            SocketType::SeqPacket => false,
        },
    }
}

// 读取 socket endpoint，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_socket_endpoint<R: UserMemoryReader>(
    memory: &R,
    ptr: usize,
    len: usize,
) -> Result<SocketEndpoint, SyscallError> {
    if ptr == 0 {
        return Err(SyscallError::Fault);
    }
    if len < SOCKADDR_UNIX_UNNAMED_SIZE {
        return Err(SyscallError::Invalid);
    }
    let mut family_raw = [0u8; SOCKADDR_UNIX_UNNAMED_SIZE];
    copy_from_user(memory, ptr, &mut family_raw).map_err(|_| SyscallError::Fault)?;
    let family = u16::from_le_bytes(family_raw) as usize;
    match family {
        AF_INET => read_sockaddr_in(memory, ptr, len).map(SocketEndpoint::Inet),
        AF_UNIX => read_sockaddr_unix(memory, ptr, len),
        _ => Err(SyscallError::NotSupported),
    }
}

// 读取 sockaddr in，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_sockaddr_in<R: UserMemoryReader>(
    memory: &R,
    ptr: usize,
    len: usize,
) -> Result<SocketAddress, SyscallError> {
    if len < SOCKADDR_IN_SIZE {
        return Err(SyscallError::Invalid);
    }
    let mut raw = [0u8; SOCKADDR_IN_SIZE];
    copy_from_user(memory, ptr, &mut raw).map_err(|_| SyscallError::Fault)?;
    let family = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    if family != AF_INET {
        return Err(SyscallError::NotSupported);
    }
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    Ok(SocketAddress::new([raw[4], raw[5], raw[6], raw[7]], port))
}

// 读取 sockaddr unix，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_sockaddr_unix<R: UserMemoryReader>(
    memory: &R,
    ptr: usize,
    len: usize,
) -> Result<SocketEndpoint, SyscallError> {
    let copy_len = min_usize(len, SOCKADDR_UNIX_SIZE);
    let mut raw = [0u8; SOCKADDR_UNIX_SIZE];
    copy_from_user(memory, ptr, &mut raw[..copy_len]).map_err(|_| SyscallError::Fault)?;
    if u16::from_le_bytes([raw[0], raw[1]]) as usize != AF_UNIX {
        return Err(SyscallError::NotSupported);
    }
    if copy_len <= SOCKADDR_UNIX_UNNAMED_SIZE {
        return Ok(SocketEndpoint::UnixUnnamed);
    }
    let supplied_len = copy_len - SOCKADDR_UNIX_UNNAMED_SIZE;
    let abstract_namespace = raw[SOCKADDR_UNIX_UNNAMED_SIZE] == 0;
    let mut effective_len = supplied_len;
    if !abstract_namespace {
        let mut index = 0usize;
        while index < supplied_len {
            if raw[SOCKADDR_UNIX_UNNAMED_SIZE + index] == 0 {
                effective_len = index;
                break;
            }
            index += 1;
        }
    }
    if effective_len == 0 {
        return Ok(SocketEndpoint::UnixUnnamed);
    }
    let mut path = [0u8; SOCKET_UNIX_PATH_BYTES];
    path[..effective_len].copy_from_slice(
        &raw[SOCKADDR_UNIX_UNNAMED_SIZE..SOCKADDR_UNIX_UNNAMED_SIZE + effective_len],
    );
    Ok(SocketEndpoint::UnixPath(SocketUnixAddress::new(
        path,
        effective_len,
        abstract_namespace,
    )))
}

// 写入 socket endpoint，同时集中处理短写、地址错误或输出失败。
fn write_socket_endpoint<W: UserMemoryReader + UserMemoryWriter>(
    memory: &W,
    ptr: usize,
    len_ptr: usize,
    endpoint: SocketEndpoint,
) -> Result<(), SyscallError> {
    let mut raw = [0u8; SOCKADDR_UNIX_SIZE];
    let raw_len = encode_socket_endpoint(endpoint, &mut raw);
    write_socket_name_with_len_ptr(memory, ptr, len_ptr, &raw[..raw_len])
}

// 把内部状态编码为 socket endpoint 的 ABI 布局，保证写回格式稳定。
fn encode_socket_endpoint(endpoint: SocketEndpoint, raw: &mut [u8; SOCKADDR_UNIX_SIZE]) -> usize {
    match endpoint {
        SocketEndpoint::Inet(address) => {
            raw[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
            raw[2..4].copy_from_slice(&address.port().to_be_bytes());
            raw[4..8].copy_from_slice(&address.address());
            SOCKADDR_IN_SIZE
        }
        SocketEndpoint::UnixUnnamed => {
            raw[0..2].copy_from_slice(&(AF_UNIX as u16).to_le_bytes());
            SOCKADDR_UNIX_UNNAMED_SIZE
        }
        SocketEndpoint::UnixPath(address) => {
            raw[0..2].copy_from_slice(&(AF_UNIX as u16).to_le_bytes());
            let path = address.path();
            let path_len = min_usize(address.len(), SOCKET_UNIX_PATH_BYTES);
            raw[SOCKADDR_UNIX_UNNAMED_SIZE..SOCKADDR_UNIX_UNNAMED_SIZE + path_len]
                .copy_from_slice(&path[..path_len]);
            let trailing_nul = if address.abstract_namespace() { 0 } else { 1 };
            min_usize(
                SOCKADDR_UNIX_UNNAMED_SIZE + path_len + trailing_nul,
                SOCKADDR_UNIX_SIZE,
            )
        }
    }
}

// 写入 socket name with len ptr，同时集中处理短写、地址错误或输出失败。
fn write_socket_name_with_len_ptr<W: UserMemoryReader + UserMemoryWriter>(
    memory: &W,
    ptr: usize,
    len_ptr: usize,
    raw: &[u8],
) -> Result<(), SyscallError> {
    if ptr == 0 || len_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let len = read_user_u32(memory, len_ptr)? as usize;
    let copy_len = min_usize(len, raw.len());
    if copy_len != 0 {
        copy_to_user(memory, ptr, &raw[..copy_len]).map_err(|_| SyscallError::Fault)?;
    }
    write_user_u32(memory, len_ptr, raw.len() as u32)
}
