use super::*;

// sys_timerfd_create 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_timerfd_create<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    nofile_limit: usize,
) -> isize {
    let clock_id = frame.arg(0);
    if !is_supported_timerfd_clock(clock_id) {
        return SyscallError::Invalid.errno();
    }
    let flags = frame.arg(1);
    if flags & !(TFD_CLOEXEC | TFD_NONBLOCK) != 0 {
        return SyscallError::Invalid.errno();
    }
    if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 1) {
        return error.errno();
    }
    match vfs.timerfd(
        clock_id,
        flags & TFD_CLOEXEC != 0,
        flags & TFD_NONBLOCK != 0,
    ) {
        Ok(fd) => limit_new_fd(vfs, fd, nofile_limit),
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_timerfd_settime 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_timerfd_settime<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let fd = frame.arg(0);
    let flags = frame.arg(1);
    let new_value = frame.arg(2);
    let old_value = frame.arg(3);
    if flags & !(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET) != 0 {
        return SyscallError::Invalid.errno();
    }
    if new_value == 0 {
        return SyscallError::Fault.errno();
    }
    let (interval_micros, initial_micros) = match read_itimerspec(memory, new_value) {
        Ok(spec) => spec,
        Err(error) => return error.errno(),
    };
    let now = current_monotonic_micros();
    let previous = match vfs.set_timerfd_time(
        fd,
        now,
        flags,
        initial_micros,
        interval_micros,
        TFD_TIMER_ABSTIME,
    ) {
        Ok(previous) => previous,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if old_value == 0 {
        0
    } else {
        write_itimerspec(memory, old_value, previous)
    }
}

// sys_timerfd_gettime 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_timerfd_gettime<W: UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &W,
    vfs: &V,
) -> isize {
    let curr_value = frame.arg(1);
    if curr_value == 0 {
        return SyscallError::Fault.errno();
    }
    let now = current_monotonic_micros();
    match vfs.timerfd_time(frame.arg(0), now) {
        Ok(spec) => write_itimerspec(memory, curr_value, spec),
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// 判断 is supported timerfd clock 是否成立，让调用方在产生副作用前先做条件分支。
const fn is_supported_timerfd_clock(clock_id: usize) -> bool {
    matches!(clock_id, CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME)
}

// 读取 itimerspec，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_itimerspec<R: UserMemoryReader>(
    memory: &R,
    address: usize,
) -> Result<(usize, usize), SyscallError> {
    let mut raw = [0u8; LINUX_ITIMERSPEC_SIZE];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok((timespec_micros(&raw, 0)?, timespec_micros(&raw, 16)?))
}

// timespec_micros 是 系统调用兼容层 的辅助函数，负责 timespec micros 相关的状态更新或结果计算。
fn timespec_micros(
    raw: &[u8; LINUX_ITIMERSPEC_SIZE],
    offset: usize,
) -> Result<usize, SyscallError> {
    let seconds = i64::from_le_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
        raw[offset + 4],
        raw[offset + 5],
        raw[offset + 6],
        raw[offset + 7],
    ]);
    let nanos = i64::from_le_bytes([
        raw[offset + 8],
        raw[offset + 9],
        raw[offset + 10],
        raw[offset + 11],
        raw[offset + 12],
        raw[offset + 13],
        raw[offset + 14],
        raw[offset + 15],
    ]);
    if seconds < 0 || !(0..1_000_000_000).contains(&nanos) {
        return Err(SyscallError::Invalid);
    }
    let seconds = usize::try_from(seconds).map_err(|_| SyscallError::Invalid)?;
    seconds
        .checked_mul(1_000_000)
        .and_then(|value| value.checked_add((nanos as usize).div_ceil(1000)))
        .ok_or(SyscallError::Invalid)
}

// 写入 itimerspec，同时集中处理短写、地址错误或输出失败。
fn write_itimerspec<W: UserMemoryWriter>(memory: &W, address: usize, spec: TimerFdSpec) -> isize {
    let mut raw = [0u8; LINUX_ITIMERSPEC_SIZE];
    put_timespec_micros(&mut raw, 0, spec.interval_micros());
    put_timespec_micros(&mut raw, 16, spec.remaining_micros());
    if copy_to_user(memory, address, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// put_timespec_micros 是 系统调用兼容层 的辅助函数，负责 put timespec micros 相关的状态更新或结果计算。
fn put_timespec_micros(raw: &mut [u8; LINUX_ITIMERSPEC_SIZE], offset: usize, micros: usize) {
    put_i64(raw, offset, (micros / 1_000_000) as i64);
    put_i64(raw, offset + 8, ((micros % 1_000_000) * 1000) as i64);
}
