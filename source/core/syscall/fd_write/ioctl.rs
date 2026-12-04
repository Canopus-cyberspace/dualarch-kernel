use super::*;

// IFNAMSIZ 是文件写入系统调用依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IFNAMSIZ: usize = 16;
// IFREQ_UNION_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const IFREQ_UNION_OFFSET: usize = IFNAMSIZ;
// IFREQ_MIN_BYTES 固定长度或数量边界，相关检查统一引用这个约束。
const IFREQ_MIN_BYTES: usize = 40;
// IFCONF_LEN_OFFSET 固定长度或数量边界，相关检查统一引用这个约束。
const IFCONF_LEN_OFFSET: usize = 0;
// IFCONF_BUF_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const IFCONF_BUF_OFFSET: usize = 8;
// IFCONF_BYTES 是文件写入系统调用依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IFCONF_BYTES: usize = IFCONF_BUF_OFFSET + core::mem::size_of::<usize>();
// AF_INET_FAMILY 是文件写入系统调用依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const AF_INET_FAMILY: u16 = 2;
// ARPHRD_LOOPBACK 是文件写入系统调用依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ARPHRD_LOOPBACK: u16 = 772;
// LOOPBACK_IFINDEX 是文件写入系统调用依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LOOPBACK_IFINDEX: i32 = 1;
// LOOPBACK_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const LOOPBACK_FLAGS: u16 = 0x1 | 0x8 | 0x40;
// LOOPBACK_PRIVATE_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const LOOPBACK_PRIVATE_FLAGS: u16 = 0;
// LOOPBACK_MTU 是文件写入系统调用依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LOOPBACK_MTU: i32 = 65_536;
// LOOPBACK_TX_QUEUE_LEN 固定长度或数量边界，相关检查统一引用这个约束。
const LOOPBACK_TX_QUEUE_LEN: i32 = 1_000;
// LOOPBACK_NAME 是文件写入系统调用依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LOOPBACK_NAME: &[u8] = b"lo";
// LOOPBACK_ADDR 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LOOPBACK_ADDR: [u8; 4] = [127, 0, 0, 1];
// LOOPBACK_BROADCAST 是文件写入系统调用依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LOOPBACK_BROADCAST: [u8; 4] = [127, 255, 255, 255];
// LOOPBACK_NETMASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const LOOPBACK_NETMASK: [u8; 4] = [255, 0, 0, 0];

// sys_ioctl 负责把控制命令分派给终端、块设备或普通 fd 处理器。
pub(in crate::core::syscall) fn sys_ioctl<W: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &W,
    vfs: &V,
) -> isize {
    let fd = frame.arg(0);
    let request = frame.arg(1);
    if is_stdio_fd(fd) && !vfs.owns_stdio_fds() && request == TIOCGWINSZ_REQUEST {
        write_terminal_window_size(memory, frame.arg(2))
    } else if request == FIONBIO_REQUEST {
        set_fd_nonblocking_from_ioctl(memory, vfs, fd, frame.arg(2))
    } else {
        match vfs.ioctl_fd(fd, request) {
            Ok(VfsIoctl::RtcReadTime) => write_rtc_time(memory, frame.arg(2)),
            Ok(VfsIoctl::SocketBytesAvailable(bytes)) => write_ioctl_i32(
                memory,
                frame.arg(2),
                core::cmp::min(bytes, i32::MAX as usize) as i32,
            ),
            Ok(VfsIoctl::SocketBytesPending(bytes)) => write_ioctl_i32(
                memory,
                frame.arg(2),
                core::cmp::min(bytes, i32::MAX as usize) as i32,
            ),
            Ok(VfsIoctl::SocketLoopbackInterfaceAddress) => {
                write_ifreq_ipv4_address(memory, frame.arg(2), LOOPBACK_ADDR)
            }
            Ok(VfsIoctl::SocketLoopbackInterfaceBroadcast) => {
                write_ifreq_ipv4_address(memory, frame.arg(2), LOOPBACK_BROADCAST)
            }
            Ok(VfsIoctl::SocketLoopbackInterfaceConfig) => {
                write_ifconf_loopback(memory, frame.arg(2))
            }
            Ok(VfsIoctl::SocketLoopbackInterfaceDestination) => {
                write_ifreq_ipv4_address(memory, frame.arg(2), LOOPBACK_ADDR)
            }
            Ok(VfsIoctl::SocketLoopbackInterfaceFlags) => {
                write_ifreq_flags(memory, frame.arg(2), LOOPBACK_FLAGS)
            }
            Ok(VfsIoctl::SocketLoopbackInterfaceHardwareAddress) => {
                write_ifreq_hardware_address(memory, frame.arg(2))
            }
            Ok(VfsIoctl::SocketLoopbackInterfaceIndex) => {
                write_ifreq_i32(memory, frame.arg(2), LOOPBACK_IFINDEX)
            }
            Ok(VfsIoctl::SocketLoopbackInterfaceMap) => {
                write_ifreq_interface_map(memory, frame.arg(2))
            }
            Ok(VfsIoctl::SocketLoopbackInterfaceMtu) => {
                write_ifreq_i32(memory, frame.arg(2), LOOPBACK_MTU)
            }
            Ok(VfsIoctl::SocketLoopbackInterfaceName) => write_ifreq_name(memory, frame.arg(2)),
            Ok(VfsIoctl::SocketLoopbackInterfaceNetmask) => {
                write_ifreq_ipv4_address(memory, frame.arg(2), LOOPBACK_NETMASK)
            }
            Ok(VfsIoctl::SocketLoopbackInterfacePrivateFlags) => {
                write_ifreq_flags(memory, frame.arg(2), LOOPBACK_PRIVATE_FLAGS)
            }
            Ok(VfsIoctl::SocketLoopbackInterfaceTransmitQueueLength) => {
                write_ifreq_i32(memory, frame.arg(2), LOOPBACK_TX_QUEUE_LEN)
            }
            Ok(VfsIoctl::TerminalWindowSize) => write_terminal_window_size(memory, frame.arg(2)),
            Err(error) => map_vfs_runtime_error(error).errno(),
        }
    }
}

// 处理 set fd nonblocking from ioctl 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn set_fd_nonblocking_from_ioctl<W: UserMemoryReader, V: SyscallVfs>(
    memory: &W,
    vfs: &V,
    fd: usize,
    address: usize,
) -> isize {
    let value = match read_ioctl_i32(memory, address) {
        Ok(value) => value,
        Err(error) => return error.errno(),
    };
    let flags = match vfs.fd_status_flags(fd) {
        Ok(flags) => flags,
        Err(error) => return map_fd_error(error).errno(),
    };
    let updated = if value != 0 {
        flags | OPEN_FLAG_NONBLOCK
    } else {
        flags & !OPEN_FLAG_NONBLOCK
    };
    match vfs.set_fd_status_flags(fd, updated) {
        Ok(()) => 0,
        Err(error) => map_fd_error(error).errno(),
    }
}

// 读取 ioctl i32，并在结果进入文件写入系统调用前完成边界和格式检查。
fn read_ioctl_i32<R: UserMemoryReader>(memory: &R, address: usize) -> Result<i32, SyscallError> {
    if address == 0 {
        return Err(SyscallError::Fault);
    }
    let mut raw = [0u8; 4];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok(i32::from_le_bytes(raw))
}

// 写入 ioctl i32，同时集中处理短写、地址错误或输出失败。
fn write_ioctl_i32<W: UserMemoryWriter>(memory: &W, address: usize, value: i32) -> isize {
    if address == 0 {
        return SyscallError::Fault.errno();
    }
    let mut raw = [0u8; 4];
    put_i32(&mut raw, 0, value);
    if copy_to_user(memory, address, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// 读取 ifreq name or empty，并在结果进入文件写入系统调用前完成边界和格式检查。
fn read_ifreq_name_or_empty<R: UserMemoryReader>(
    memory: &R,
    address: usize,
) -> Result<bool, isize> {
    if address == 0 {
        return Err(SyscallError::Fault.errno());
    }
    let mut raw = [0u8; IFREQ_MIN_BYTES];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault.errno())?;
    let mut nonzero = false;
    let mut index = 0usize;
    while index < IFNAMSIZ {
        let byte = raw[index];
        if byte == 0 {
            break;
        }
        nonzero = true;
        if index >= LOOPBACK_NAME.len() || byte != LOOPBACK_NAME[index] {
            return Err(SyscallError::NoDevice.errno());
        }
        index += 1;
    }
    if nonzero && index != LOOPBACK_NAME.len() {
        return Err(SyscallError::NoDevice.errno());
    }
    Ok(nonzero)
}

// 写入 ifconf loopback，同时集中处理短写、地址错误或输出失败。
fn write_ifconf_loopback<W: UserMemoryReader + UserMemoryWriter>(
    memory: &W,
    address: usize,
) -> isize {
    let Ok(ifconf) = read_ifconf(memory, address) else {
        return SyscallError::Fault.errno();
    };
    if ifconf.buffer == 0 {
        return write_ifconf_len(memory, address, IFREQ_MIN_BYTES as i32);
    }

    let requested_len = if ifconf.len <= 0 {
        0
    } else {
        ifconf.len as usize
    };
    if requested_len < IFREQ_MIN_BYTES {
        return write_ifconf_len(memory, address, 0);
    }
    if ifconf.buffer.checked_add(IFREQ_MIN_BYTES).is_none() {
        return SyscallError::Fault.errno();
    }

    let entry = loopback_ifreq_ipv4_address(LOOPBACK_ADDR);
    if copy_to_user(memory, ifconf.buffer, &entry).is_err() {
        return SyscallError::Fault.errno();
    }
    write_ifconf_len(memory, address, IFREQ_MIN_BYTES as i32)
}

// IfConf 是 文件写入系统调用 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct IfConf {
    len: i32,
    buffer: usize,
}

// 读取 ifconf，并在结果进入文件写入系统调用前完成边界和格式检查。
fn read_ifconf<R: UserMemoryReader>(memory: &R, address: usize) -> Result<IfConf, SyscallError> {
    if address == 0 {
        return Err(SyscallError::Fault);
    }
    let mut raw = [0u8; IFCONF_BYTES];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok(IfConf {
        len: i32::from_le_bytes([
            raw[IFCONF_LEN_OFFSET],
            raw[IFCONF_LEN_OFFSET + 1],
            raw[IFCONF_LEN_OFFSET + 2],
            raw[IFCONF_LEN_OFFSET + 3],
        ]),
        buffer: usize_from_le_bytes(&raw[IFCONF_BUF_OFFSET..IFCONF_BYTES]),
    })
}

// 写入 ifconf len，同时集中处理短写、地址错误或输出失败。
fn write_ifconf_len<W: UserMemoryWriter>(memory: &W, address: usize, len: i32) -> isize {
    if address == 0 {
        return SyscallError::Fault.errno();
    }
    let mut raw = [0u8; 4];
    put_i32(&mut raw, 0, len);
    if copy_to_user(memory, address, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// 计算或更新 loopback ifreq ipv4 address，保持页对齐、权限位和地址边界一致。
fn loopback_ifreq_ipv4_address(ipv4: [u8; 4]) -> [u8; IFREQ_MIN_BYTES] {
    let mut raw = [0u8; IFREQ_MIN_BYTES];
    raw[..LOOPBACK_NAME.len()].copy_from_slice(LOOPBACK_NAME);
    encode_sockaddr_in_ipv4(&mut raw[IFREQ_UNION_OFFSET..IFREQ_UNION_OFFSET + 16], ipv4);
    raw
}

// 写入 ifreq name，同时集中处理短写、地址错误或输出失败。
fn write_ifreq_name<W: UserMemoryReader + UserMemoryWriter>(memory: &W, address: usize) -> isize {
    if address == 0 {
        return SyscallError::Fault.errno();
    }
    let mut raw = [0u8; IFREQ_MIN_BYTES];
    if copy_from_user(memory, address, &mut raw).is_err() {
        return SyscallError::Fault.errno();
    }
    let ifindex = i32::from_le_bytes([
        raw[IFREQ_UNION_OFFSET],
        raw[IFREQ_UNION_OFFSET + 1],
        raw[IFREQ_UNION_OFFSET + 2],
        raw[IFREQ_UNION_OFFSET + 3],
    ]);
    if ifindex != LOOPBACK_IFINDEX {
        return SyscallError::NoDevice.errno();
    }
    raw[..IFNAMSIZ].fill(0);
    raw[..LOOPBACK_NAME.len()].copy_from_slice(LOOPBACK_NAME);
    if copy_to_user(memory, address, &raw[..IFNAMSIZ]).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// 写入 ifreq i32，同时集中处理短写、地址错误或输出失败。
fn write_ifreq_i32<W: UserMemoryReader + UserMemoryWriter>(
    memory: &W,
    address: usize,
    value: i32,
) -> isize {
    if let Err(errno) = read_ifreq_name_or_empty(memory, address) {
        return errno;
    }
    let mut raw = [0u8; 4];
    put_i32(&mut raw, 0, value);
    let Some(out) = ifreq_union_address(address) else {
        return SyscallError::Fault.errno();
    };
    if copy_to_user(memory, out, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// 写入 ifreq interface map，同时集中处理短写、地址错误或输出失败。
fn write_ifreq_interface_map<W: UserMemoryReader + UserMemoryWriter>(
    memory: &W,
    address: usize,
) -> isize {
    if let Err(errno) = read_ifreq_name_or_empty(memory, address) {
        return errno;
    }
    let raw = [0u8; IFREQ_MIN_BYTES - IFREQ_UNION_OFFSET];
    let Some(out) = ifreq_union_address(address) else {
        return SyscallError::Fault.errno();
    };
    if copy_to_user(memory, out, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// 写入 ifreq flags，同时集中处理短写、地址错误或输出失败。
fn write_ifreq_flags<W: UserMemoryReader + UserMemoryWriter>(
    memory: &W,
    address: usize,
    flags: u16,
) -> isize {
    if let Err(errno) = read_ifreq_name_or_empty(memory, address) {
        return errno;
    }
    let mut raw = [0u8; 2];
    put_u16(&mut raw, 0, flags);
    let Some(out) = ifreq_union_address(address) else {
        return SyscallError::Fault.errno();
    };
    if copy_to_user(memory, out, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// 写入 ifreq ipv4 address，同时集中处理短写、地址错误或输出失败。
fn write_ifreq_ipv4_address<W: UserMemoryReader + UserMemoryWriter>(
    memory: &W,
    address: usize,
    ipv4: [u8; 4],
) -> isize {
    if let Err(errno) = read_ifreq_name_or_empty(memory, address) {
        return errno;
    }
    let mut raw = [0u8; 16];
    encode_sockaddr_in_ipv4(&mut raw, ipv4);
    let Some(out) = ifreq_union_address(address) else {
        return SyscallError::Fault.errno();
    };
    if copy_to_user(memory, out, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// 写入 ifreq hardware address，同时集中处理短写、地址错误或输出失败。
fn write_ifreq_hardware_address<W: UserMemoryReader + UserMemoryWriter>(
    memory: &W,
    address: usize,
) -> isize {
    if let Err(errno) = read_ifreq_name_or_empty(memory, address) {
        return errno;
    }
    let mut raw = [0u8; 16];
    put_u16(&mut raw, 0, ARPHRD_LOOPBACK);
    let Some(out) = ifreq_union_address(address) else {
        return SyscallError::Fault.errno();
    };
    if copy_to_user(memory, out, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// 把内部状态编码为 sockaddr in ipv4 的 ABI 布局，保证写回格式稳定。
fn encode_sockaddr_in_ipv4(out: &mut [u8], ipv4: [u8; 4]) {
    put_u16(out, 0, AF_INET_FAMILY);
    out[4..8].copy_from_slice(&ipv4);
}

// 计算或更新 ifreq union address，保持页对齐、权限位和地址边界一致。
fn ifreq_union_address(address: usize) -> Option<usize> {
    address.checked_add(IFREQ_UNION_OFFSET)
}

// usize_from_le_bytes 是 文件写入系统调用 的辅助函数，负责 usize from le bytes 相关的状态更新或结果计算。
fn usize_from_le_bytes(raw: &[u8]) -> usize {
    let mut value = [0u8; core::mem::size_of::<usize>()];
    value.copy_from_slice(raw);
    usize::from_le_bytes(value)
}

// 写入 terminal window size，同时集中处理短写、地址错误或输出失败。
pub(in crate::core::syscall) fn write_terminal_window_size<W: UserMemoryWriter>(
    memory: &W,
    address: usize,
) -> isize {
    if address == 0 {
        return SyscallError::Fault.errno();
    }
    let mut raw = [0u8; 8];
    put_u16(&mut raw, 0, 24);
    put_u16(&mut raw, 2, 80);
    if copy_to_user(memory, address, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// 写入 rtc time，同时集中处理短写、地址错误或输出失败。
pub(in crate::core::syscall) fn write_rtc_time<W: UserMemoryWriter>(
    memory: &W,
    address: usize,
) -> isize {
    if address == 0 {
        return SyscallError::Fault.errno();
    }
    let mut raw = [0u8; 36];
    put_i32(&mut raw, 0, 0);
    put_i32(&mut raw, 4, 0);
    put_i32(&mut raw, 8, 0);
    put_i32(&mut raw, 12, 1);
    put_i32(&mut raw, 16, 0);
    put_i32(&mut raw, 20, 70);
    put_i32(&mut raw, 24, 4);
    put_i32(&mut raw, 28, 0);
    put_i32(&mut raw, 32, 0);
    if copy_to_user(memory, address, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}
