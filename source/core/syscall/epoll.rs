use super::poll::{min_nonzero_wake, poll_fd_revents, poll_wait_channel, PollWaitChannel};
use super::*;

// EpollScan 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EpollScan {
    ready: usize,
    wait_channel: Option<PollWaitChannel>,
}

// sys_epoll_create1 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_epoll_create1<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    nofile_limit: usize,
) -> isize {
    let flags = frame.arg(0);
    if flags & !EPOLL_CLOEXEC != 0 {
        return SyscallError::Invalid.errno();
    }
    if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 1) {
        return error.errno();
    }

    match vfs.epoll(flags & EPOLL_CLOEXEC != 0) {
        Ok(fd) => limit_new_fd(vfs, fd, nofile_limit),
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_epoll_ctl 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_epoll_ctl<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let epfd = frame.arg(0);
    let op = frame.arg(1);
    let fd = frame.arg(2);
    let event_ptr = frame.arg(3);

    match op {
        EPOLL_CTL_ADD | EPOLL_CTL_MOD => {
            let event = match read_epoll_event(memory, event_ptr) {
                Ok(event) => event,
                Err(error) => return error.errno(),
            };
            if event.events() as usize & !EPOLL_SUPPORTED_EVENTS != 0 {
                return SyscallError::Invalid.errno();
            }
            let result = if op == EPOLL_CTL_ADD {
                vfs.epoll_add(epfd, fd, event)
            } else {
                vfs.epoll_modify(epfd, fd, event)
            };
            match result {
                Ok(()) => 0,
                Err(error) => map_vfs_runtime_error(error).errno(),
            }
        }
        EPOLL_CTL_DEL => match vfs.epoll_delete(epfd, fd) {
            Ok(()) => 0,
            Err(error) => map_vfs_runtime_error(error).errno(),
        },
        _ => SyscallError::Invalid.errno(),
    }
}

// sys_epoll_pwait 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_epoll_pwait<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
    current_signal_mask: usize,
) -> SyscallOutcome {
    let epfd = frame.arg(0);
    let events = frame.arg(1);
    let maxevents = frame.arg(2);
    let timeout = match epoll_timeout_micros_from_millis(frame.arg(3)) {
        Ok(timeout) => timeout,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let sigmask = match read_optional_signal_mask_with_size(memory, frame.arg(4), frame.arg(5)) {
        Ok(mask) => mask,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    epoll_wait_outcome(
        epfd,
        events,
        maxevents,
        timeout,
        memory,
        vfs,
        current_pid,
        sigmask,
        current_signal_mask,
    )
}

// sys_epoll_pwait2 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_epoll_pwait2<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
    current_signal_mask: usize,
) -> SyscallOutcome {
    let epfd = frame.arg(0);
    let events = frame.arg(1);
    let maxevents = frame.arg(2);
    let timeout = match epoll_timeout_micros_from_timespec(memory, frame.arg(3)) {
        Ok(timeout) => timeout,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let sigmask = match read_optional_signal_mask_with_size(memory, frame.arg(4), frame.arg(5)) {
        Ok(mask) => mask,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    epoll_wait_outcome(
        epfd,
        events,
        maxevents,
        timeout,
        memory,
        vfs,
        current_pid,
        sigmask,
        current_signal_mask,
    )
}

// complete_epoll_after_wait 是 系统调用兼容层 的辅助函数，负责 complete epoll after wait 相关的状态更新或结果计算。
pub fn complete_epoll_after_wait<W: UserMemoryWriter, V: SyscallVfs>(
    pid: Pid,
    epfd: usize,
    events: usize,
    maxevents: usize,
    memory: &W,
    vfs: &V,
) -> isize {
    let value = match validate_epoll_wait_args(events, maxevents) {
        Ok(limit) => match scan_epoll(memory, vfs, epfd, events, limit, None) {
            Ok(scan) => scan.ready as isize,
            Err(error) => error.errno(),
        },
        Err(error) => error.errno(),
    };
    complete_interruptible_wait(pid, value)
}

// epoll_wait_outcome 是 系统调用兼容层 的辅助函数，负责 epoll wait outcome 相关的状态更新或结果计算。
fn epoll_wait_outcome<R: UserMemoryWriter, V: SyscallVfs>(
    epfd: usize,
    events: usize,
    maxevents: usize,
    timeout_micros: Option<usize>,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
    requested_signal_mask: Option<usize>,
    current_signal_mask: usize,
) -> SyscallOutcome {
    let limit = match validate_epoll_wait_args(events, maxevents) {
        Ok(limit) => limit,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let scan = match scan_epoll(memory, vfs, epfd, events, limit, Some(current_pid)) {
        Ok(scan) => scan,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    if scan.ready != 0 {
        return SyscallOutcome::Return(scan.ready as isize);
    }

    match timeout_micros {
        Some(0) => SyscallOutcome::Return(0),
        Some(duration_micros) => {
            let now = current_monotonic_micros();
            let wake_micros = match now.checked_add(duration_micros) {
                Some(value) => value,
                None => return SyscallOutcome::Return(SyscallError::Invalid.errno()),
            };
            if let Some(channel) = scan.wait_channel {
                return block_with_interruptible_signal_mask(
                    epoll_wait_block(current_pid, epfd, events, maxevents, channel, wake_micros),
                    requested_signal_mask,
                    current_signal_mask,
                );
            }
            match scheduler::prepare_sleep(current_pid, now, duration_micros) {
                Ok(request) => block_with_interruptible_signal_mask(
                    SyscallOutcome::Blocked(SyscallBlock::sleep_until(
                        request.pid(),
                        request.wake_micros(),
                        0,
                    )),
                    requested_signal_mask,
                    current_signal_mask,
                ),
                Err(error) => SyscallOutcome::Return(map_scheduler_error(error).errno()),
            }
        }
        None => {
            if let Some(channel) = scan.wait_channel {
                return block_with_interruptible_signal_mask(
                    epoll_wait_block(current_pid, epfd, events, maxevents, channel, 0),
                    requested_signal_mask,
                    current_signal_mask,
                );
            }
            block_with_interruptible_signal_mask(
                epoll_wait_block(
                    current_pid,
                    epfd,
                    events,
                    maxevents,
                    PollWaitChannel::Readable {
                        channel: scheduler::WaitChannel::signal(current_pid),
                        wake_micros: 0,
                    },
                    0,
                ),
                requested_signal_mask,
                current_signal_mask,
            )
        }
    }
}

// epoll_wait_block 是 系统调用兼容层 的辅助函数，负责 epoll wait block 相关的状态更新或结果计算。
fn epoll_wait_block(
    current_pid: Pid,
    epfd: usize,
    events: usize,
    maxevents: usize,
    channel: PollWaitChannel,
    timeout_wake_micros: usize,
) -> SyscallOutcome {
    match channel {
        PollWaitChannel::Readable {
            channel,
            wake_micros,
        }
        | PollWaitChannel::Writable {
            channel,
            wake_micros,
        } => SyscallOutcome::Blocked(SyscallBlock::epoll_wait(
            current_pid,
            epfd,
            events,
            maxevents,
            channel,
            min_nonzero_wake(timeout_wake_micros, wake_micros),
        )),
    }
}

// scan_epoll 是 系统调用兼容层 的辅助函数，负责 scan epoll 相关的状态更新或结果计算。
fn scan_epoll<W: UserMemoryWriter, V: SyscallVfs>(
    memory: &W,
    vfs: &V,
    epfd: usize,
    events: usize,
    maxevents: usize,
    wait_pid: Option<Pid>,
) -> Result<EpollScan, SyscallError> {
    let mut ready = 0usize;
    let mut wait_channel = None;
    let mut index = 0usize;
    while index < EPOLL_INTEREST_CAPACITY && ready < maxevents {
        let Some(interest) = vfs
            .epoll_interest_at(epfd, index)
            .map_err(map_vfs_runtime_error)?
        else {
            index += 1;
            continue;
        };
        if interest.disabled() {
            index += 1;
            continue;
        }
        match epoll_ready_event(vfs, interest) {
            Ok(Some(event)) => {
                write_epoll_event(memory, events, ready, event)?;
                ready += 1;
                if interest.event().events() as usize & EPOLLONESHOT != 0 {
                    vfs.epoll_disable_interest_at(epfd, index)
                        .map_err(map_vfs_runtime_error)?;
                }
            }
            Ok(None) => {
                if let Some(current_pid) = wait_pid.filter(|_| wait_channel.is_none()) {
                    wait_channel = match poll_wait_channel(
                        vfs,
                        interest.fd(),
                        interest.event().events() as usize,
                        current_pid,
                    ) {
                        Ok(channel) => channel,
                        Err(SyscallError::BadFileDescriptor) => None,
                        Err(error) => return Err(error),
                    };
                }
            }
            Err(SyscallError::BadFileDescriptor) => {}
            Err(error) => return Err(error),
        }
        index += 1;
    }

    Ok(EpollScan {
        ready,
        wait_channel,
    })
}

// epoll_ready_event 是 系统调用兼容层 的辅助函数，负责 epoll ready event 相关的状态更新或结果计算。
fn epoll_ready_event<V: SyscallVfs>(
    vfs: &V,
    interest: EpollInterest,
) -> Result<Option<EpollEvent>, SyscallError> {
    let revents = poll_fd_revents(vfs, interest.fd(), interest.event().events() as usize)?;
    if revents == 0 {
        Ok(None)
    } else {
        Ok(Some(interest.event().with_events(revents as u32)))
    }
}

// 读取 epoll event，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_epoll_event<R: UserMemoryReader>(
    memory: &R,
    event_ptr: usize,
) -> Result<EpollEvent, SyscallError> {
    if event_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let mut raw = [0u8; EPOLL_EVENT_SIZE];
    if copy_from_user(memory, event_ptr, &mut raw).is_err() {
        return Err(SyscallError::Fault);
    }
    let events = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let data = u64::from_le_bytes([
        raw[4], raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11],
    ]);
    Ok(EpollEvent::new(events, data))
}

// 写入 epoll event，同时集中处理短写、地址错误或输出失败。
fn write_epoll_event<W: UserMemoryWriter>(
    memory: &W,
    events: usize,
    index: usize,
    event: EpollEvent,
) -> Result<(), SyscallError> {
    let address = events
        .checked_add(
            index
                .checked_mul(EPOLL_EVENT_SIZE)
                .ok_or(SyscallError::Fault)?,
        )
        .ok_or(SyscallError::Fault)?;
    let mut raw = [0u8; EPOLL_EVENT_SIZE];
    raw[..4].copy_from_slice(&event.events().to_le_bytes());
    raw[4..].copy_from_slice(&event.data().to_le_bytes());
    copy_to_user(memory, address, &raw).map_err(|_| SyscallError::Fault)
}

// 校验 epoll wait args，提前拒绝越界、空指针或不受支持的组合。
fn validate_epoll_wait_args(events: usize, maxevents: usize) -> Result<usize, SyscallError> {
    if events == 0 || maxevents == 0 || maxevents > i32::MAX as usize {
        return Err(SyscallError::Invalid);
    }
    Ok(core::cmp::min(maxevents, EPOLL_INTEREST_CAPACITY))
}

// epoll_timeout_micros_from_millis 是 系统调用兼容层 的辅助函数，负责 epoll timeout micros from millis 相关的状态更新或结果计算。
fn epoll_timeout_micros_from_millis(raw_timeout: usize) -> Result<Option<usize>, SyscallError> {
    let timeout = raw_timeout as isize;
    if timeout < -1 {
        return Err(SyscallError::Invalid);
    }
    if timeout == -1 {
        return Ok(None);
    }
    (timeout as usize)
        .checked_mul(1000)
        .map(Some)
        .ok_or(SyscallError::Invalid)
}

// epoll_timeout_micros_from_timespec 是 系统调用兼容层 的辅助函数，负责 epoll timeout micros from timespec 相关的状态更新或结果计算。
fn epoll_timeout_micros_from_timespec<R: UserMemoryReader>(
    memory: &R,
    timeout_ptr: usize,
) -> Result<Option<usize>, SyscallError> {
    let Some(duration) = read_optional_sleep_duration(memory, timeout_ptr)? else {
        return Ok(None);
    };
    duration
        .ceil_micros()
        .map(Some)
        .map_err(|_| SyscallError::Invalid)
}
