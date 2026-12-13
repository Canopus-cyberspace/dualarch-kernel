use super::*;
use crate::core::klog::{Error as LogError, Log, Read, LOG};

pub(super) fn sys_syslog<W: UserMemoryWriter>(frame: SyscallFrame, memory: &W, pid: usize) -> isize {
    const CAP_SYSLOG: usize = 34;
    let privileged = credentials_for_process(pid).has_effective_capability(CAP_SYSLOG);
    log_action(frame, memory, privileged, &LOG)
}

fn log_action<W: UserMemoryWriter, const N: usize>(
    frame: SyscallFrame,
    memory: &W,
    privileged: bool,
    log: &Log<N>,
) -> isize {
    let action = frame.arg(0);
    if !privileged && !matches!(action, SYSLOG_ACTION_READ_ALL | SYSLOG_ACTION_SIZE_BUFFER) {
        return SyscallError::OperationNotPermitted.errno();
    }
    let mode = match action {
        SYSLOG_ACTION_SIZE_BUFFER => return N as isize,
        SYSLOG_ACTION_SIZE_UNREAD => return log.unread() as isize,
        SYSLOG_ACTION_CLEAR => return log.clear().map_or(SyscallError::WouldBlock.errno(), |_| 0),
        SYSLOG_ACTION_READ => Read::Consume,
        SYSLOG_ACTION_READ_ALL => Read::Tail,
        SYSLOG_ACTION_READ_CLEAR => Read::TailAndClear,
        _ => return SyscallError::Invalid.errno(),
    };
    let len = frame.arg(2) as i32;
    if len < 0 {
        return SyscallError::Invalid.errno();
    }
    if len == 0 {
        return 0;
    }
    let user = frame.arg(1);
    if user == 0 {
        return SyscallError::Fault.errno();
    }
    match log.read(mode, len as usize, |offset, bytes| {
        let address = user.checked_add(offset).ok_or(LogError::Fault)?;
        address.checked_add(bytes.len() - 1).ok_or(LogError::Fault)?;
        copy_to_user(memory, address, bytes).map_err(|_| LogError::Fault)
    }) {
        Ok(0) if matches!(mode, Read::Consume) => SyscallError::WouldBlock.errno(),
        Ok(n) => n as isize,
        Err(LogError::Fault) => SyscallError::Fault.errno(),
        Err(LogError::Busy) => SyscallError::WouldBlock.errno(),
    }
}

// sys_getrandom 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getrandom<W: UserMemoryWriter>(frame: SyscallFrame, memory: &W) -> isize {
    // GRND_NONBLOCK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    const GRND_NONBLOCK: usize = 0x0001;
    // GRND_RANDOM 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    const GRND_RANDOM: usize = 0x0002;
    // GRND_INSECURE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    const GRND_INSECURE: usize = 0x0004;
    // SUPPORTED_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
    const SUPPORTED_FLAGS: usize = GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE;

    let user_ptr = frame.arg(0);
    let len = frame.arg(1);
    let flags = frame.arg(2);
    if flags & !SUPPORTED_FLAGS != 0 {
        return SyscallError::Invalid.errno();
    }
    if len == 0 {
        return 0;
    }
    if user_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if len > isize::MAX as usize {
        return SyscallError::Invalid.errno();
    }

    let mut total = 0usize;
    let mut buffer = [0u8; READ_CHUNK];
    while total < len {
        let chunk_len = min_usize(READ_CHUNK, len - total);
        let target = match user_ptr.checked_add(total) {
            Some(target) => target,
            None => return SyscallError::Fault.errno(),
        };
        fill_pseudorandom(
            target as u64 ^ ((len as u64) << 32),
            &mut buffer[..chunk_len],
        );
        if copy_to_user(memory, target, &buffer[..chunk_len]).is_err() {
            return SyscallError::Fault.errno();
        }
        total += chunk_len;
    }
    total as isize
}

// sys_membarrier 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_membarrier(frame: SyscallFrame) -> isize {
    // MEMBARRIER_CMD_QUERY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    const MEMBARRIER_CMD_QUERY: usize = 0;
    // MEMBARRIER_CMD_GLOBAL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    const MEMBARRIER_CMD_GLOBAL: usize = 1 << 0;
    // SUPPORTED_COMMANDS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    const SUPPORTED_COMMANDS: usize = MEMBARRIER_CMD_GLOBAL;

    let command = frame.arg(0);
    let flags = frame.arg(1);
    if flags != 0 {
        return SyscallError::Invalid.errno();
    }
    match command {
        MEMBARRIER_CMD_QUERY => SUPPORTED_COMMANDS as isize,
        MEMBARRIER_CMD_GLOBAL => {
            core::sync::atomic::fence(Ordering::SeqCst);
            0
        }
        _ => SyscallError::Invalid.errno(),
    }
}

// UNAME_FIELD_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const UNAME_FIELD_SIZE: usize = 65;
// UNAME_STRUCT_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const UNAME_STRUCT_SIZE: usize = 6 * UNAME_FIELD_SIZE;
// SYSTEM_NAME_UNSET 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SYSTEM_NAME_UNSET: usize = usize::MAX;
// HOSTNAME_SET 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static HOSTNAME_SET: AtomicBool = AtomicBool::new(false);
// HOSTNAME_LEN 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static HOSTNAME_LEN: AtomicUsize = AtomicUsize::new(SYSTEM_NAME_UNSET);
// HOSTNAME_BYTES 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static HOSTNAME_BYTES: [AtomicUsize; UNAME_FIELD_SIZE] =
    [const { AtomicUsize::new(0) }; UNAME_FIELD_SIZE];
// DOMAINNAME_SET 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static DOMAINNAME_SET: AtomicBool = AtomicBool::new(false);
// DOMAINNAME_LEN 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static DOMAINNAME_LEN: AtomicUsize = AtomicUsize::new(SYSTEM_NAME_UNSET);
// DOMAINNAME_BYTES 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static DOMAINNAME_BYTES: [AtomicUsize; UNAME_FIELD_SIZE] =
    [const { AtomicUsize::new(0) }; UNAME_FIELD_SIZE];

// sys_sethostname 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sethostname<R: UserMemoryReader>(frame: SyscallFrame, memory: &R) -> isize {
    set_system_name(
        memory,
        frame.arg(0),
        frame.arg(1),
        &HOSTNAME_SET,
        &HOSTNAME_LEN,
        &HOSTNAME_BYTES,
    )
}

// sys_setdomainname 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setdomainname<R: UserMemoryReader>(frame: SyscallFrame, memory: &R) -> isize {
    set_system_name(
        memory,
        frame.arg(0),
        frame.arg(1),
        &DOMAINNAME_SET,
        &DOMAINNAME_LEN,
        &DOMAINNAME_BYTES,
    )
}

// sys_uname 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_uname<W: UserMemoryWriter>(frame: SyscallFrame, memory: &W) -> isize {
    let buf = frame.arg(0);
    if buf == 0 {
        return SyscallError::Fault.errno();
    }
    let mut utsname = [0u8; UNAME_STRUCT_SIZE];
    write_utsname_field(&mut utsname, 0 * UNAME_FIELD_SIZE, b"Linux");
    write_system_name_field(
        &mut utsname,
        1 * UNAME_FIELD_SIZE,
        b"localhost",
        &HOSTNAME_SET,
        &HOSTNAME_LEN,
        &HOSTNAME_BYTES,
    );
    write_utsname_field(&mut utsname, 2 * UNAME_FIELD_SIZE, b"6.6.0");
    write_utsname_field(&mut utsname, 3 * UNAME_FIELD_SIZE, b"#1 SMP");
    write_utsname_field(&mut utsname, 4 * UNAME_FIELD_SIZE, uname_machine());
    write_system_name_field(
        &mut utsname,
        5 * UNAME_FIELD_SIZE,
        b"(none)",
        &DOMAINNAME_SET,
        &DOMAINNAME_LEN,
        &DOMAINNAME_BYTES,
    );
    if copy_to_user(memory, buf, &utsname).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// uname_machine 是 系统调用兼容层 的辅助函数，负责 uname machine 相关的状态更新或结果计算。
fn uname_machine() -> &'static [u8] {
    #[cfg(target_arch = "riscv64")]
    {
        b"riscv64"
    }
    #[cfg(target_arch = "loongarch64")]
    {
        b"loongarch64"
    }
    #[cfg(not(any(target_arch = "riscv64", target_arch = "loongarch64")))]
    {
        b"unknown"
    }
}

// set_system_name 是 系统调用兼容层 的辅助函数，负责 set system name 相关的状态更新或结果计算。
fn set_system_name<R: UserMemoryReader>(
    memory: &R,
    user_ptr: usize,
    len: usize,
    is_set: &AtomicBool,
    stored_len: &AtomicUsize,
    stored_bytes: &[AtomicUsize; UNAME_FIELD_SIZE],
) -> isize {
    if len >= UNAME_FIELD_SIZE {
        return SyscallError::Invalid.errno();
    }
    if len != 0 && user_ptr == 0 {
        return SyscallError::Fault.errno();
    }

    let mut bytes = [0u8; UNAME_FIELD_SIZE];
    if len != 0 && copy_from_user(memory, user_ptr, &mut bytes[..len]).is_err() {
        return SyscallError::Fault.errno();
    }
    let mut index = 0usize;
    while index < UNAME_FIELD_SIZE {
        let value = if index < len {
            bytes[index] as usize
        } else {
            0
        };
        stored_bytes[index].store(value, Ordering::Release);
        index += 1;
    }
    stored_len.store(len, Ordering::Release);
    is_set.store(true, Ordering::Release);
    0
}

// 写入 system name field，同时集中处理短写、地址错误或输出失败。
fn write_system_name_field(
    buf: &mut [u8],
    offset: usize,
    default: &[u8],
    is_set: &AtomicBool,
    stored_len: &AtomicUsize,
    stored_bytes: &[AtomicUsize; UNAME_FIELD_SIZE],
) {
    if !is_set.load(Ordering::Acquire) {
        write_utsname_field(buf, offset, default);
        return;
    }

    let len = min_usize(
        stored_len.load(Ordering::Acquire),
        UNAME_FIELD_SIZE.saturating_sub(1),
    );
    let mut index = 0usize;
    while index < len {
        buf[offset + index] = stored_bytes[index].load(Ordering::Acquire) as u8;
        index += 1;
    }
}

// 写入 utsname field，同时集中处理短写、地址错误或输出失败。
fn write_utsname_field(buf: &mut [u8], offset: usize, value: &[u8]) {
    let limit = min_usize(value.len(), UNAME_FIELD_SIZE - 1);
    buf[offset..offset + limit].copy_from_slice(&value[..limit]);
}

// sys_getcwd 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getcwd<W: UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &W,
    vfs: &V,
) -> isize {
    let buf = frame.arg(0);
    let size = frame.arg(1);
    if buf == 0 {
        return SyscallError::Fault.errno();
    }
    if size == 0 {
        return SyscallError::Invalid.errno();
    }

    let mut path = [0u8; SYSCALL_PATH_MAX];
    let len = match vfs.getcwd(&mut path[..min_usize(size, SYSCALL_PATH_MAX)]) {
        Ok(len) => len,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if len > size {
        return SyscallError::Invalid.errno();
    }
    if copy_to_user(memory, buf, &path[..len]).is_err() {
        return SyscallError::Fault.errno();
    }
    len as isize
}

#[cfg(test)]
mod log_tests {
    use super::*;
    use crate::core::mm::UserCopyError;

    struct Sink;
    impl UserMemoryWriter for Sink {
        fn write_user(&self, _: usize, _: &[u8]) -> Result<(), UserCopyError> {
            Ok(())
        }
    }

    fn frame(action: usize, ptr: usize, len: usize) -> SyscallFrame {
        SyscallFrame::new(SYS_SYSLOG, [action, ptr, len, 0, 0, 0])
    }

    #[test]
    fn unprivileged_reads_cannot_consume_or_clear_the_log() {
        let log = Log::<32>::new();
        log.append(b"boot");
        for action in [SYSLOG_ACTION_READ, SYSLOG_ACTION_READ_CLEAR, SYSLOG_ACTION_CLEAR,
                       SYSLOG_ACTION_SIZE_UNREAD] {
            assert_eq!(
                log_action(frame(action, 1, 4), &Sink, false, &log),
                SyscallError::OperationNotPermitted.errno()
            );
        }
        assert_eq!(log_action(frame(SYSLOG_ACTION_READ_ALL, 1, 8), &Sink, false, &log), 4);
        assert_eq!(log_action(frame(SYSLOG_ACTION_SIZE_BUFFER, 0, 0), &Sink, false, &log), 32);
        assert_eq!(log.unread(), 4);
    }

    #[test]
    fn bad_user_ranges_do_not_commit_log_cursors() {
        let log = Log::<32>::new();
        log.append(b"boot");
        let read = |ptr, len| log_action(frame(SYSLOG_ACTION_READ, ptr, len), &Sink, true, &log);
        assert_eq!(read(0, 0), 0);
        assert_eq!(read(0, 1), SyscallError::Fault.errno());
        assert_eq!(read(usize::MAX, 4), SyscallError::Fault.errno());
        assert_eq!(read(1, usize::MAX), SyscallError::Invalid.errno());
        assert_eq!(log_action(frame(SYSLOG_ACTION_READ_CLEAR, 1, 4), &NoUserMemory, true, &log),
                   SyscallError::Fault.errno());
        assert_eq!(log_action(frame(SYSLOG_ACTION_READ_ALL, 1, 4), &Sink, true, &log), 4);
        assert_eq!(read(1, 4), 4);
        assert_eq!(read(1, 4), SyscallError::WouldBlock.errno());
    }
}
