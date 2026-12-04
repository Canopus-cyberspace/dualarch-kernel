use super::*;

// MQ_O_ACCMODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const MQ_O_ACCMODE: usize = 0x3;
// MQ_O_EXCL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MQ_O_EXCL: usize = 0x80;
// MQ_OPEN_SUPPORTED_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const MQ_OPEN_SUPPORTED_FLAGS: usize =
    MQ_O_ACCMODE | O_CREAT | MQ_O_EXCL | OPEN_FLAG_NONBLOCK | O_CLOEXEC;
// MQ_ATTR_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const MQ_ATTR_SIZE: usize = 32;
// SIGEVENT_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const SIGEVENT_SIZE: usize = 64;
// SIGEV_SIGNAL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SIGEV_SIGNAL: usize = 0;
// SIGEV_NONE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SIGEV_NONE: usize = 1;
// SIGEV_THREAD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SIGEV_THREAD: usize = 2;

// sys_mq_open 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_mq_open<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
    nofile_limit: usize,
) -> isize {
    let name_ptr = frame.arg(0);
    let flags = frame.arg(1);
    let mode = frame.arg(2);
    let attr_ptr = frame.arg(3);
    if flags & !MQ_OPEN_SUPPORTED_FLAGS != 0 {
        return SyscallError::Invalid.errno();
    }
    let options = match OpenOptions::from_linux_flags(flags) {
        Ok(options) => options,
        Err(error) => return map_open_options_error(error).errno(),
    };
    let mut name = [0u8; SYSCALL_PATH_MAX];
    let name_len = match read_mq_name(memory, name_ptr, &mut name) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    let attr = if options.create() && attr_ptr != 0 {
        match read_mq_attr(memory, attr_ptr) {
            Ok(attr) => attr,
            Err(error) => return error.errno(),
        }
    } else {
        MessageQueueCreateAttr::default()
    };
    if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 1) {
        return error.errno();
    }
    let credentials = credentials_for_process(current_pid.value());
    match vfs.message_queue_open(&name[..name_len], options, mode as u16, attr, credentials) {
        Ok(fd) => limit_new_fd(vfs, fd, nofile_limit),
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_mq_unlink 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_mq_unlink<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let mut name = [0u8; SYSCALL_PATH_MAX];
    let name_len = match read_mq_name(memory, frame.arg(0), &mut name) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    match vfs.message_queue_unlink(&name[..name_len]) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_mq_timedsend 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_mq_timedsend<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> SyscallOutcome {
    let msg_ptr = frame.arg(1);
    let msg_len = frame.arg(2);
    let priority = frame.arg(3);
    if msg_ptr == 0 {
        return SyscallOutcome::Return(SyscallError::Fault.errno());
    }
    if priority > u32::MAX as usize {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    if let Err(error) = validate_optional_abs_timeout(memory, frame.arg(4)) {
        return SyscallOutcome::Return(error.errno());
    }
    let mut message = [0u8; MQ_MESSAGE_SIZE_MAX];
    if msg_len > message.len() {
        return SyscallOutcome::Return(SyscallError::MessageSize.errno());
    }
    if msg_len != 0 && copy_from_user(memory, msg_ptr, &mut message[..msg_len]).is_err() {
        return SyscallOutcome::Return(SyscallError::Fault.errno());
    }
    match vfs.message_queue_send(frame.arg(0), &message[..msg_len], priority as u32) {
        Ok(result) => {
            if let Some(notification) = result.notification() {
                deliver_mq_notification(notification, current_pid);
            }
            SyscallOutcome::Return(0)
        }
        Err(VfsRuntimeError::Fd(FdError::WouldBlock)) => mq_fd_wait_or_errno(
            frame,
            memory,
            vfs,
            current_pid,
            MessageQueueWaitDirection::Writable,
        ),
        Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
}

// sys_mq_timedreceive 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_mq_timedreceive<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> SyscallOutcome {
    let msg_ptr = frame.arg(1);
    let msg_len = frame.arg(2);
    let priority_ptr = frame.arg(3);
    if msg_ptr == 0 {
        return SyscallOutcome::Return(SyscallError::Fault.errno());
    }
    if let Err(error) = validate_optional_abs_timeout(memory, frame.arg(4)) {
        return SyscallOutcome::Return(error.errno());
    }
    let mut message = [0u8; MQ_MESSAGE_SIZE_MAX];
    if msg_len > message.len() {
        return SyscallOutcome::Return(SyscallError::MessageSize.errno());
    }
    match vfs.message_queue_receive(frame.arg(0), &mut message[..msg_len]) {
        Ok(result) => {
            if result.len() != 0 && copy_to_user(memory, msg_ptr, &message[..result.len()]).is_err()
            {
                return SyscallOutcome::Return(SyscallError::Fault.errno());
            }
            if priority_ptr != 0 {
                let raw = result.priority().to_le_bytes();
                if copy_to_user(memory, priority_ptr, &raw).is_err() {
                    return SyscallOutcome::Return(SyscallError::Fault.errno());
                }
            }
            SyscallOutcome::Return(result.len() as isize)
        }
        Err(VfsRuntimeError::Fd(FdError::WouldBlock)) => mq_fd_wait_or_errno(
            frame,
            memory,
            vfs,
            current_pid,
            MessageQueueWaitDirection::Readable,
        ),
        Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
}

// sys_mq_getsetattr 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_mq_getsetattr<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let new_attr_ptr = frame.arg(1);
    let old_attr_ptr = frame.arg(2);
    let set_nonblocking = if new_attr_ptr == 0 {
        None
    } else {
        match read_mq_attr_flags(memory, new_attr_ptr) {
            Ok(flags) if flags & !OPEN_FLAG_NONBLOCK == 0 => Some(flags & OPEN_FLAG_NONBLOCK != 0),
            Ok(_) => return SyscallError::Invalid.errno(),
            Err(error) => return error.errno(),
        }
    };
    let old_attr = match vfs.message_queue_getsetattr(frame.arg(0), set_nonblocking) {
        Ok(attr) => attr,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if old_attr_ptr != 0 {
        write_mq_attr(memory, old_attr_ptr, old_attr)
    } else {
        0
    }
}

// sys_mq_notify 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_mq_notify<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> isize {
    let notification = if frame.arg(1) == 0 {
        None
    } else {
        match read_mq_notification(memory, frame.arg(1), current_pid) {
            Ok(notification) => Some(notification),
            Err(error) => return error.errno(),
        }
    };
    match vfs.message_queue_notify(frame.arg(0), notification) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// MessageQueueWaitDirection 列出系统调用兼容层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MessageQueueWaitDirection {
    Readable,
    Writable,
}

// 处理 mq fd wait or errno 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn mq_fd_wait_or_errno<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
    direction: MessageQueueWaitDirection,
) -> SyscallOutcome {
    let wake_micros = match mq_abs_timeout_wake_micros(memory, frame.arg(4)) {
        Ok(wake_micros) => wake_micros,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let queue_id = match vfs.fd_message_queue_id(frame.arg(0)) {
        Ok(Some(queue_id)) => queue_id,
        Ok(None) => return SyscallOutcome::Return(SyscallError::WouldBlock.errno()),
        Err(error) => return SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    };
    let channel = match direction {
        MessageQueueWaitDirection::Readable => {
            scheduler::WaitChannel::message_queue_readable(queue_id)
        }
        MessageQueueWaitDirection::Writable => {
            scheduler::WaitChannel::message_queue_writable(queue_id)
        }
    };
    fd_wait_or_errno(current_pid, frame, vfs, channel, wake_micros)
}

// 读取 mq name，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_mq_name<R: UserMemoryReader>(
    memory: &R,
    name_ptr: usize,
    out: &mut [u8; SYSCALL_PATH_MAX],
) -> Result<usize, SyscallError> {
    if name_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let len = copy_user_c_string(memory, name_ptr, out)?;
    if len == 0 || out[0] != b'/' {
        return Err(SyscallError::Invalid);
    }
    if len == 1 || out[1..len].contains(&b'/') {
        return Err(SyscallError::Invalid);
    }
    if len > VFS_NAME_MAX {
        return Err(SyscallError::NameTooLong);
    }
    Ok(len)
}

// 读取 mq attr，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_mq_attr<R: UserMemoryReader>(
    memory: &R,
    attr_ptr: usize,
) -> Result<MessageQueueCreateAttr, SyscallError> {
    let mut raw = [0u8; MQ_ATTR_SIZE];
    copy_from_user(memory, attr_ptr, &mut raw).map_err(|_| SyscallError::Fault)?;
    let max_messages = read_i64(&raw, 8);
    let message_size = read_i64(&raw, 16);
    if max_messages <= 0 || message_size <= 0 {
        return Err(SyscallError::Invalid);
    }
    Ok(MessageQueueCreateAttr::new(
        max_messages as usize,
        message_size as usize,
    ))
}

// 读取 mq attr flags，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_mq_attr_flags<R: UserMemoryReader>(
    memory: &R,
    attr_ptr: usize,
) -> Result<usize, SyscallError> {
    let mut raw = [0u8; MQ_ATTR_SIZE];
    copy_from_user(memory, attr_ptr, &mut raw).map_err(|_| SyscallError::Fault)?;
    let flags = read_i64(&raw, 0);
    if flags < 0 {
        Err(SyscallError::Invalid)
    } else {
        Ok(flags as usize)
    }
}

// 写入 mq attr，同时集中处理短写、地址错误或输出失败。
fn write_mq_attr<W: UserMemoryWriter>(
    memory: &W,
    attr_ptr: usize,
    attr: crate::core::fs::MessageQueueAttributes,
) -> isize {
    let mut raw = [0u8; MQ_ATTR_SIZE];
    put_i64(&mut raw, 0, attr.flags() as i64);
    put_i64(&mut raw, 8, attr.max_messages() as i64);
    put_i64(&mut raw, 16, attr.message_size() as i64);
    put_i64(&mut raw, 24, attr.current_messages() as i64);
    if copy_to_user(memory, attr_ptr, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// 读取 mq notification，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_mq_notification<R: UserMemoryReader>(
    memory: &R,
    address: usize,
    current_pid: Pid,
) -> Result<MessageQueueNotification, SyscallError> {
    let mut raw = [0u8; SIGEVENT_SIZE];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault)?;
    let value = read_usize(&raw, 0);
    let signal = read_i32(&raw, 8);
    let notify = read_i32(&raw, 12);
    let uid = credentials_for_process(current_pid.value()).effective_uid();
    match notify as usize {
        SIGEV_NONE | SIGEV_THREAD => Ok(MessageQueueNotification::none(
            current_pid.value(),
            uid,
            value,
        )),
        SIGEV_SIGNAL => {
            if signal <= 0 || !signal_is_valid(signal as usize) {
                return Err(SyscallError::Invalid);
            }
            Ok(MessageQueueNotification::with_signal(
                current_pid.value(),
                uid,
                signal as usize,
                value,
            ))
        }
        _ => Err(SyscallError::Invalid),
    }
}

// deliver_mq_notification 是 系统调用兼容层 的辅助函数，负责 deliver mq notification 相关的状态更新或结果计算。
fn deliver_mq_notification(notification: MessageQueueNotification, fallback_pid: Pid) {
    let sender_uid = credentials_for_process(fallback_pid.value()).real_uid();
    if let Some(info) = mq_notification_signal_info(notification, fallback_pid, sender_uid) {
        let target = Pid::new(notification.pid());
        let _ = single_apply_signal_info_to_pid(target, info)
            .or_else(|| single_apply_signal_info_to_pid(fallback_pid, info));
    }
}

// 维护 mq notification signal info 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn mq_notification_signal_info(
    notification: MessageQueueNotification,
    sender: Pid,
    sender_uid: u32,
) -> Option<QueuedSignalInfo> {
    let signal = notification.signal_number()?;
    Some(QueuedSignalInfo::queued(
        signal,
        SI_MESGQ,
        sender.value(),
        sender_uid as usize,
        notification.value(),
    ))
}

// 校验 optional abs timeout，提前拒绝越界、空指针或不受支持的组合。
fn validate_optional_abs_timeout<R: UserMemoryReader>(
    memory: &R,
    timeout_ptr: usize,
) -> Result<(), SyscallError> {
    read_mq_abs_timeout_micros(memory, timeout_ptr).map(|_| ())
}

// mq_abs_timeout_wake_micros 是 系统调用兼容层 的辅助函数，负责 mq abs timeout wake micros 相关的状态更新或结果计算。
fn mq_abs_timeout_wake_micros<R: UserMemoryReader>(
    memory: &R,
    timeout_ptr: usize,
) -> Result<usize, SyscallError> {
    let Some(deadline_micros) = read_mq_abs_timeout_micros(memory, timeout_ptr)? else {
        return Ok(0);
    };
    let now_realtime = current_time_value()
        .total_micros()
        .ok_or(SyscallError::Invalid)?;
    if deadline_micros <= now_realtime {
        return Err(SyscallError::TimedOut);
    }
    let duration_micros = deadline_micros - now_realtime;
    current_monotonic_micros()
        .checked_add(duration_micros)
        .ok_or(SyscallError::Invalid)
}

// 读取 mq abs timeout micros，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_mq_abs_timeout_micros<R: UserMemoryReader>(
    memory: &R,
    timeout_ptr: usize,
) -> Result<Option<usize>, SyscallError> {
    if timeout_ptr == 0 {
        return Ok(None);
    }
    let mut raw = [0u8; 16];
    copy_from_user(memory, timeout_ptr, &mut raw).map_err(|_| SyscallError::Fault)?;
    let seconds = read_i64(&raw, 0);
    let nanos = read_i64(&raw, 8);
    if seconds < 0 || !(0..1_000_000_000).contains(&nanos) {
        return Err(SyscallError::Invalid);
    }
    let second_micros = (seconds as usize)
        .checked_mul(1_000_000)
        .ok_or(SyscallError::Invalid)?;
    let nano_micros = ((nanos as usize) + 999) / 1_000;
    second_micros
        .checked_add(nano_micros)
        .map(Some)
        .ok_or(SyscallError::Invalid)
}

// 读取 i64，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_i64(raw: &[u8], offset: usize) -> i64 {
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

// 读取 i32，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_i32(raw: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
    ])
}

// 读取 usize，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_usize(raw: &[u8], offset: usize) -> usize {
    let mut value = [0u8; core::mem::size_of::<usize>()];
    value.copy_from_slice(&raw[offset..offset + core::mem::size_of::<usize>()]);
    usize::from_le_bytes(value)
}

// 引入 tests 子模块，将tests 相关逻辑从当前入口拆开。
#[cfg(test)]
mod tests {
    use super::*;

    // mq_notification_builds_mesgq_siginfo_from_sender 是 系统调用兼容层 的辅助函数，负责 mq notification builds mesgq siginfo from sender 相关的状态更新或结果计算。
    #[test]
    fn mq_notification_builds_mesgq_siginfo_from_sender() {
        let signal = 10;
        let notification = MessageQueueNotification::with_signal(17, 1000, signal, 0x55aa);
        let info = mq_notification_signal_info(notification, Pid::new(23), 2000).unwrap();

        assert_eq!(
            info,
            QueuedSignalInfo::queued(signal, SI_MESGQ, 23, 2000, 0x55aa)
        );
    }

    // 维护 mq none notification has no signal info 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    #[test]
    fn mq_none_notification_has_no_signal_info() {
        let notification = MessageQueueNotification::none(17, 1000, 0x55aa);
        assert_eq!(
            mq_notification_signal_info(notification, Pid::new(23), 2000),
            None
        );
    }
}
