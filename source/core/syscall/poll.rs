use super::*;

// PollScan 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PollScan {
    ready: usize,
    wait_channel: Option<PollWaitChannel>,
}

// SelectScan 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SelectScan {
    ready: usize,
    any_requested: bool,
    wait_channel: Option<PollWaitChannel>,
}

// 集中实现 SelectScan 的方法，确保字段不变量只在类型内部被维护。
impl SelectScan {
    // 构造 系统调用兼容层 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            ready: 0,
            any_requested: false,
            wait_channel: None,
        }
    }

    // merge 是 系统调用兼容层 的辅助函数，负责 merge 相关的状态更新或结果计算。
    fn merge(&mut self, other: Self) -> Result<(), SyscallError> {
        self.ready = self
            .ready
            .checked_add(other.ready)
            .ok_or(SyscallError::Invalid)?;
        self.any_requested |= other.any_requested;
        if self.wait_channel.is_none() {
            self.wait_channel = other.wait_channel;
        }
        Ok(())
    }
}

// SelectSetKind 列出系统调用兼容层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SelectSetKind {
    Read,
    Write,
    Except,
}

// PollWaitChannel 列出系统调用兼容层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PollWaitChannel {
    Readable {
        channel: scheduler::WaitChannel,
        wake_micros: usize,
    },
    Writable {
        channel: scheduler::WaitChannel,
        wake_micros: usize,
    },
}

// sys_pselect6 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_pselect6<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
    current_signal_mask: usize,
) -> SyscallOutcome {
    let nfds = frame.arg(0);
    let readfds = frame.arg(1);
    let writefds = frame.arg(2);
    let exceptfds = frame.arg(3);
    let timeout = frame.arg(4);
    let sigmask = frame.arg(5);
    if nfds > PSELECT_FD_MAX {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    let requested_signal_mask = match read_pselect6_signal_mask(memory, sigmask) {
        Ok(mask) => mask,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };

    let timeout_duration = match read_optional_sleep_duration(memory, timeout) {
        Ok(duration) => duration,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };

    let scan = match scan_select_sets(
        memory,
        vfs,
        nfds,
        readfds,
        writefds,
        exceptfds,
        false,
        Some(current_pid),
    ) {
        Ok(scan) => scan,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    if scan.ready != 0 || matches!(timeout_duration, Some(duration) if duration.is_zero()) {
        return complete_pselect6(memory, vfs, nfds, readfds, writefds, exceptfds);
    }
    if nfds == 0 || !scan.any_requested {
        let outcome = if timeout_duration.is_none() {
            SyscallOutcome::Blocked(SyscallBlock::select_readable(
                current_pid,
                nfds,
                readfds,
                writefds,
                exceptfds,
                scheduler::WaitChannel::signal(current_pid),
                0,
            ))
        } else {
            select_empty_timeout_outcome(timeout_duration, current_pid)
        };
        return block_with_interruptible_signal_mask(
            outcome,
            requested_signal_mask,
            current_signal_mask,
        );
    }
    if let Some(channel) = scan.wait_channel {
        let wake_micros = match select_timeout_wake_micros(timeout_duration, current_pid) {
            Ok(wake_micros) => wake_micros,
            Err(error) => return SyscallOutcome::Return(error.errno()),
        };
        let outcome = match channel {
            PollWaitChannel::Readable {
                channel,
                wake_micros: channel_wake_micros,
            } => {
                let wake_micros = min_nonzero_wake(wake_micros, channel_wake_micros);
                SyscallOutcome::Blocked(SyscallBlock::select_readable(
                    current_pid,
                    nfds,
                    readfds,
                    writefds,
                    exceptfds,
                    channel,
                    wake_micros,
                ))
            }
            PollWaitChannel::Writable {
                channel,
                wake_micros: channel_wake_micros,
            } => {
                let wake_micros = min_nonzero_wake(wake_micros, channel_wake_micros);
                SyscallOutcome::Blocked(SyscallBlock::select_writable(
                    current_pid,
                    nfds,
                    readfds,
                    writefds,
                    exceptfds,
                    channel,
                    wake_micros,
                ))
            }
        };
        return block_with_interruptible_signal_mask(
            outcome,
            requested_signal_mask,
            current_signal_mask,
        );
    }

    SyscallOutcome::Return(SyscallError::NotSupported.errno())
}

// complete_pselect6 是 系统调用兼容层 的辅助函数，负责 complete pselect6 相关的状态更新或结果计算。
fn complete_pselect6<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    memory: &R,
    vfs: &V,
    nfds: usize,
    readfds: usize,
    writefds: usize,
    exceptfds: usize,
) -> SyscallOutcome {
    match scan_select_sets(memory, vfs, nfds, readfds, writefds, exceptfds, true, None) {
        Ok(scan) => SyscallOutcome::Return(scan.ready as isize),
        Err(error) => SyscallOutcome::Return(error.errno()),
    }
}

// complete_pselect6_after_wait 是 系统调用兼容层 的辅助函数，负责 complete pselect6 after wait 相关的状态更新或结果计算。
pub fn complete_pselect6_after_wait<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    pid: Pid,
    nfds: usize,
    readfds: usize,
    writefds: usize,
    exceptfds: usize,
    memory: &R,
    vfs: &V,
) -> isize {
    let value = match complete_pselect6(memory, vfs, nfds, readfds, writefds, exceptfds) {
        SyscallOutcome::Return(value) => value,
        SyscallOutcome::Exit(_)
        | SyscallOutcome::RemoteExit { .. }
        | SyscallOutcome::ReapedChild { .. }
        | SyscallOutcome::Fork(_)
        | SyscallOutcome::Exec(_)
        | SyscallOutcome::Blocked(_)
        | SyscallOutcome::Yield(_)
        | SyscallOutcome::Reschedule { .. }
        | SyscallOutcome::SignalReturn => SyscallError::NotSupported.errno(),
    };
    complete_interruptible_wait(pid, value)
}

// select_empty_timeout_outcome 是 系统调用兼容层 的辅助函数，负责 select empty timeout outcome 相关的状态更新或结果计算。
fn select_empty_timeout_outcome(
    timeout: Option<SleepDuration>,
    current_pid: Pid,
) -> SyscallOutcome {
    match timeout {
        Some(duration) if duration.is_zero() => SyscallOutcome::Return(0),
        Some(duration) => {
            let duration_micros = match duration.ceil_micros() {
                Ok(micros) => micros,
                Err(_) => return SyscallOutcome::Return(SyscallError::Invalid.errno()),
            };
            let now = current_monotonic_micros();
            match scheduler::prepare_sleep(current_pid, now, duration_micros) {
                Ok(request) => SyscallOutcome::Blocked(SyscallBlock::sleep_until(
                    request.pid(),
                    request.wake_micros(),
                    0,
                )),
                Err(error) => SyscallOutcome::Return(map_scheduler_error(error).errno()),
            }
        }
        None => SyscallOutcome::Return(SyscallError::NotSupported.errno()),
    }
}

// select_timeout_wake_micros 是 系统调用兼容层 的辅助函数，负责 select timeout wake micros 相关的状态更新或结果计算。
fn select_timeout_wake_micros(
    timeout: Option<SleepDuration>,
    current_pid: Pid,
) -> Result<usize, SyscallError> {
    let Some(duration) = timeout else {
        return Ok(0);
    };
    let duration_micros = duration.ceil_micros().map_err(|_| SyscallError::Invalid)?;
    let now = current_monotonic_micros();
    scheduler::prepare_sleep(current_pid, now, duration_micros)
        .map(|request| request.wake_micros())
        .map_err(map_scheduler_error)
}

// scan_select_sets 是 系统调用兼容层 的辅助函数，负责 scan select sets 相关的状态更新或结果计算。
fn scan_select_sets<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    memory: &R,
    vfs: &V,
    nfds: usize,
    readfds: usize,
    writefds: usize,
    exceptfds: usize,
    write_back: bool,
    wait_pid: Option<Pid>,
) -> Result<SelectScan, SyscallError> {
    if nfds > PSELECT_FD_MAX {
        return Err(SyscallError::Invalid);
    }

    let mut scan = SelectScan::empty();
    scan.merge(scan_select_set(
        memory,
        vfs,
        nfds,
        readfds,
        SelectSetKind::Read,
        write_back,
        wait_pid,
    )?)?;
    scan.merge(scan_select_set(
        memory,
        vfs,
        nfds,
        writefds,
        SelectSetKind::Write,
        write_back,
        wait_pid,
    )?)?;
    scan.merge(scan_select_set(
        memory,
        vfs,
        nfds,
        exceptfds,
        SelectSetKind::Except,
        write_back,
        None,
    )?)?;
    Ok(scan)
}

// scan_select_set 是 系统调用兼容层 的辅助函数，负责 scan select set 相关的状态更新或结果计算。
fn scan_select_set<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    memory: &R,
    vfs: &V,
    nfds: usize,
    fdset: usize,
    kind: SelectSetKind,
    write_back: bool,
    wait_pid: Option<Pid>,
) -> Result<SelectScan, SyscallError> {
    if fdset == 0 || nfds == 0 {
        return Ok(SelectScan::empty());
    }

    let mut scan = SelectScan::empty();
    let word_count = fd_set_word_count(nfds);
    let mut word_index = 0usize;
    while word_index < word_count {
        let word_fd_base = word_index * FD_SET_WORD_BITS;
        let bit_limit = min_usize(FD_SET_WORD_BITS, nfds - word_fd_base);
        let address = fdset
            .checked_add(word_index * FD_SET_WORD_BYTES)
            .ok_or(SyscallError::Fault)?;
        let mut input = read_user_usize(memory, address)? & fd_set_word_mask(bit_limit);
        if input != 0 {
            scan.any_requested = true;
        }
        let mut output = 0usize;
        while input != 0 {
            let bit = input.trailing_zeros() as usize;
            let mask = 1usize << bit;
            let fd = word_fd_base + bit;
            if select_fd_ready(vfs, fd, kind)? {
                output |= mask;
                scan.ready += 1;
            } else if let Some(current_pid) = wait_pid {
                if scan.wait_channel.is_none() {
                    scan.wait_channel = select_wait_channel(vfs, fd, kind, current_pid)?;
                }
            }
            input &= !mask;
        }
        if write_back {
            write_fdset_usize(memory, address, output)?;
        }
        word_index += 1;
    }

    Ok(scan)
}

// 处理 select fd ready 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn select_fd_ready<V: SyscallVfs>(
    vfs: &V,
    fd: usize,
    kind: SelectSetKind,
) -> Result<bool, SyscallError> {
    match kind {
        SelectSetKind::Read => {
            let revents = poll_fd_revents(vfs, fd, POLLIN)?;
            Ok(revents & (POLL_READ_MASK | POLLHUP | POLLERR) != 0)
        }
        SelectSetKind::Write => {
            let revents = poll_fd_revents(vfs, fd, POLLOUT)?;
            Ok(revents & (POLL_WRITE_MASK | POLLERR) != 0)
        }
        SelectSetKind::Except => {
            vfs.fstat_fd(fd).map_err(map_vfs_runtime_error)?;
            Ok(false)
        }
    }
}

// select_wait_channel 是 系统调用兼容层 的辅助函数，负责 select wait channel 相关的状态更新或结果计算。
fn select_wait_channel<V: SyscallVfs>(
    vfs: &V,
    fd: usize,
    kind: SelectSetKind,
    current_pid: Pid,
) -> Result<Option<PollWaitChannel>, SyscallError> {
    match kind {
        SelectSetKind::Read => match vfs.fd_readable(fd) {
            Ok(false) => fd_read_wait_channel(vfs, fd, current_pid).map(|channel| {
                channel.map(|(channel, wake_micros)| PollWaitChannel::Readable {
                    channel,
                    wake_micros,
                })
            }),
            Ok(true) => Ok(None),
            Err(error) => Err(map_vfs_runtime_error(error)),
        },
        SelectSetKind::Write => match vfs.fd_writable(fd) {
            Ok(false) => fd_write_wait_channel(vfs, fd).map(|channel| {
                channel.map(|(channel, wake_micros)| PollWaitChannel::Writable {
                    channel,
                    wake_micros,
                })
            }),
            Ok(true) => Ok(None),
            Err(error) => Err(map_vfs_runtime_error(error)),
        },
        SelectSetKind::Except => Ok(None),
    }
}

// 写入 fdset usize，同时集中处理短写、地址错误或输出失败。
fn write_fdset_usize<W: UserMemoryWriter>(
    memory: &W,
    address: usize,
    value: usize,
) -> Result<(), SyscallError> {
    copy_to_user(memory, address, &value.to_le_bytes()).map_err(|_| SyscallError::Fault)
}

// 处理 fd set word count 的文件资源，统一 fd 所有权、权限检查和错误返回。
const fn fd_set_word_count(nfds: usize) -> usize {
    (nfds + FD_SET_WORD_BITS - 1) / FD_SET_WORD_BITS
}

// 维护 fd set word mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
const fn fd_set_word_mask(bit_count: usize) -> usize {
    if bit_count == 0 {
        0
    } else if bit_count >= FD_SET_WORD_BITS {
        usize::MAX
    } else {
        (1usize << bit_count) - 1
    }
}

// sys_ppoll 负责在临时信号屏蔽语义下执行 poll 等待。
pub(super) fn sys_ppoll<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
    current_signal_mask: usize,
) -> SyscallOutcome {
    let fds = frame.arg(0);
    let nfds = frame.arg(1);
    let timeout = frame.arg(2);
    let sigmask = frame.arg(3);
    if nfds > POLLFD_MAX {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    let requested_signal_mask =
        match read_optional_signal_mask_with_size(memory, sigmask, frame.arg(4)) {
            Ok(mask) => mask,
            Err(error) => return SyscallOutcome::Return(error.errno()),
        };
    let timeout_duration = match read_optional_sleep_duration(memory, timeout) {
        Ok(duration) => duration,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    if nfds == 0 {
        return poll_result_or_timeout_block(
            0,
            timeout_duration,
            current_pid,
            None,
            0,
            0,
            requested_signal_mask,
            current_signal_mask,
        );
    }
    if fds == 0 {
        return SyscallOutcome::Return(SyscallError::Fault.errno());
    }

    let scan = match scan_pollfds(memory, vfs, fds, nfds, Some(current_pid)) {
        Ok(scan) => scan,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };

    poll_result_or_timeout_block(
        scan.ready,
        timeout_duration,
        current_pid,
        scan.wait_channel,
        fds,
        nfds,
        requested_signal_mask,
        current_signal_mask,
    )
}

// complete_ppoll_after_wait 是 系统调用兼容层 的辅助函数，负责 complete ppoll after wait 相关的状态更新或结果计算。
pub fn complete_ppoll_after_wait<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    pid: Pid,
    fds: usize,
    nfds: usize,
    memory: &R,
    vfs: &V,
) -> isize {
    let value = if nfds > POLLFD_MAX {
        SyscallError::Invalid.errno()
    } else if nfds == 0 {
        0
    } else if fds == 0 {
        SyscallError::Fault.errno()
    } else {
        match scan_pollfds(memory, vfs, fds, nfds, None) {
            Ok(scan) => scan.ready as isize,
            Err(error) => error.errno(),
        }
    };
    complete_interruptible_wait(pid, value)
}

// 处理 scan pollfds 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn scan_pollfds<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    memory: &R,
    vfs: &V,
    fds: usize,
    nfds: usize,
    wait_pid: Option<Pid>,
) -> Result<PollScan, SyscallError> {
    let mut ready = 0usize;
    let mut wait_channel = None;
    let mut index = 0usize;
    while index < nfds {
        let entry = match fds.checked_add(index * POLLFD_SIZE) {
            Some(value) => value,
            None => return Err(SyscallError::Fault),
        };
        let mut raw = [0u8; POLLFD_SIZE];
        if copy_from_user(memory, entry, &mut raw).is_err() {
            return Err(SyscallError::Fault);
        }
        let fd = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let events = u16::from_le_bytes([raw[4], raw[5]]) as usize;
        let revents = if fd < 0 {
            Ok(0)
        } else {
            poll_fd_revents(vfs, fd as usize, events)
        };
        let revents = match revents {
            Ok(value) => value,
            Err(SyscallError::BadFileDescriptor) => POLLNVAL,
            Err(error) => return Err(error),
        };
        if revents != 0 {
            ready += 1;
        } else if let Some(current_pid) = wait_pid {
            if wait_channel.is_none() && fd >= 0 {
                wait_channel = poll_wait_channel(vfs, fd as usize, events, current_pid)?;
            }
        }
        let raw_revents = (revents as u16).to_le_bytes();
        if copy_to_user(memory, entry + 6, &raw_revents).is_err() {
            return Err(SyscallError::Fault);
        }
        index += 1;
    }

    Ok(PollScan {
        ready,
        wait_channel,
    })
}

// poll_result_or_timeout_block 是 系统调用兼容层 的辅助函数，负责 poll result or timeout block 相关的状态更新或结果计算。
fn poll_result_or_timeout_block(
    ready: usize,
    timeout: Option<SleepDuration>,
    current_pid: Pid,
    wait_channel: Option<PollWaitChannel>,
    fds: usize,
    nfds: usize,
    requested_signal_mask: Option<usize>,
    current_signal_mask: usize,
) -> SyscallOutcome {
    if ready != 0 {
        return SyscallOutcome::Return(ready as isize);
    }
    match timeout {
        Some(duration) if duration.is_zero() => SyscallOutcome::Return(0),
        Some(duration) => {
            let duration_micros = match duration.ceil_micros() {
                Ok(micros) => micros,
                Err(_) => return SyscallOutcome::Return(SyscallError::Invalid.errno()),
            };
            let now = current_monotonic_micros();
            let wake_micros = match now.checked_add(duration_micros) {
                Some(value) => value,
                None => return SyscallOutcome::Return(SyscallError::Invalid.errno()),
            };
            if let Some(channel) = wait_channel {
                let outcome = match channel {
                    PollWaitChannel::Readable {
                        channel,
                        wake_micros: channel_wake_micros,
                    } => SyscallOutcome::Blocked(SyscallBlock::poll_readable(
                        current_pid,
                        fds,
                        nfds,
                        channel,
                        min_nonzero_wake(wake_micros, channel_wake_micros),
                    )),
                    PollWaitChannel::Writable {
                        channel,
                        wake_micros: channel_wake_micros,
                    } => SyscallOutcome::Blocked(SyscallBlock::poll_writable(
                        current_pid,
                        fds,
                        nfds,
                        channel,
                        min_nonzero_wake(wake_micros, channel_wake_micros),
                    )),
                };
                return block_with_interruptible_signal_mask(
                    outcome,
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
            if let Some(channel) = wait_channel {
                let outcome = match channel {
                    PollWaitChannel::Readable {
                        channel,
                        wake_micros,
                    } => SyscallOutcome::Blocked(SyscallBlock::poll_readable(
                        current_pid,
                        fds,
                        nfds,
                        channel,
                        wake_micros,
                    )),
                    PollWaitChannel::Writable {
                        channel,
                        wake_micros,
                    } => SyscallOutcome::Blocked(SyscallBlock::poll_writable(
                        current_pid,
                        fds,
                        nfds,
                        channel,
                        wake_micros,
                    )),
                };
                return block_with_interruptible_signal_mask(
                    outcome,
                    requested_signal_mask,
                    current_signal_mask,
                );
            }
            block_with_interruptible_signal_mask(
                SyscallOutcome::Blocked(SyscallBlock::poll_readable(
                    current_pid,
                    fds,
                    nfds,
                    scheduler::WaitChannel::signal(current_pid),
                    0,
                )),
                requested_signal_mask,
                current_signal_mask,
            )
        }
    }
}

// 处理 poll fd revents 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn poll_fd_revents<V: SyscallVfs>(
    vfs: &V,
    fd: usize,
    events: usize,
) -> Result<usize, SyscallError> {
    let mut revents = 0usize;
    let read_hangup = match vfs.fd_read_hangup(fd) {
        Ok(value) => value,
        Err(error) => return Err(map_vfs_runtime_error(error)),
    };
    if read_hangup {
        revents |= POLLHUP;
        if events & POLLRDHUP != 0 {
            revents |= POLLRDHUP;
        }
    }
    match vfs.fd_write_error(fd) {
        Ok(true) => revents |= POLLERR,
        Ok(false) => {}
        Err(error) => return Err(map_vfs_runtime_error(error)),
    }
    if events & POLL_READ_MASK != 0 {
        match vfs.fd_readable(fd) {
            Ok(true) => revents |= events & POLL_READ_MASK,
            Ok(false) => {}
            Err(error) => return Err(map_vfs_runtime_error(error)),
        }
    }
    if events & POLL_WRITE_MASK != 0 {
        match vfs.fd_writable(fd) {
            Ok(true) => revents |= events & POLL_WRITE_MASK,
            Ok(false) => {}
            Err(error) => return Err(map_vfs_runtime_error(error)),
        }
    }
    if events & !(POLL_READ_MASK | POLL_WRITE_MASK | POLLRDHUP) != 0 && revents == 0 {
        if let Err(error) = vfs.fstat_fd(fd) {
            return Err(map_vfs_runtime_error(error));
        }
    }
    Ok(revents)
}

// poll_wait_channel 是 系统调用兼容层 的辅助函数，负责 poll wait channel 相关的状态更新或结果计算。
pub(super) fn poll_wait_channel<V: SyscallVfs>(
    vfs: &V,
    fd: usize,
    events: usize,
    current_pid: Pid,
) -> Result<Option<PollWaitChannel>, SyscallError> {
    if events & (POLL_READ_MASK | POLLRDHUP) != 0 {
        match vfs.fd_readable(fd) {
            Ok(false) => {
                if let Some((channel, wake_micros)) = fd_read_wait_channel(vfs, fd, current_pid)? {
                    return Ok(Some(PollWaitChannel::Readable {
                        channel,
                        wake_micros,
                    }));
                }
            }
            Ok(true) => {}
            Err(error) => return Err(map_vfs_runtime_error(error)),
        }
    }
    if events & POLL_WRITE_MASK != 0 {
        match vfs.fd_writable(fd) {
            Ok(false) => {
                if let Some((channel, wake_micros)) = fd_write_wait_channel(vfs, fd)? {
                    return Ok(Some(PollWaitChannel::Writable {
                        channel,
                        wake_micros,
                    }));
                }
            }
            Ok(true) => {}
            Err(error) => return Err(map_vfs_runtime_error(error)),
        }
    }
    Ok(None)
}

// 处理 fd read wait channel 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn fd_read_wait_channel<V: SyscallVfs>(
    vfs: &V,
    fd: usize,
    current_pid: Pid,
) -> Result<Option<(scheduler::WaitChannel, usize)>, SyscallError> {
    match vfs.fd_pipe_id(fd) {
        Ok(Some(pipe_id)) => {
            return Ok(Some((scheduler::WaitChannel::pipe_readable(pipe_id), 0)));
        }
        Ok(None) => {}
        Err(error) => return Err(map_vfs_runtime_error(error)),
    }
    match vfs.fd_eventfd_id(fd) {
        Ok(Some(eventfd_id)) => {
            return Ok(Some((
                scheduler::WaitChannel::eventfd_readable(eventfd_id),
                0,
            )));
        }
        Ok(None) => {}
        Err(error) => return Err(map_vfs_runtime_error(error)),
    }
    match vfs.fd_timerfd_id(fd) {
        Ok(Some(timerfd_id)) => {
            let wake_micros = match vfs.fd_timerfd_wake_micros(fd, current_monotonic_micros()) {
                Ok(Some(wake_micros)) => wake_micros,
                Ok(None) => 0,
                Err(error) => return Err(map_vfs_runtime_error(error)),
            };
            Ok(Some((
                scheduler::WaitChannel::timerfd_readable(timerfd_id),
                wake_micros,
            )))
        }
        Ok(None) => match vfs.fd_pidfd_pid(fd) {
            Ok(Some(target)) if single_has_child(ChildWaitSelector::pid(target)) => Ok(Some((
                scheduler::WaitChannel::child_exit(current_pid, target.value()),
                0,
            ))),
            Ok(Some(_)) | Ok(None) => match vfs.fd_signalfd_id(fd) {
                Ok(Some(_)) => Ok(Some((scheduler::WaitChannel::signal(current_pid), 0))),
                Ok(None) => match vfs.fd_inotify_id(fd) {
                    Ok(Some(inotify_id)) => Ok(Some((
                        scheduler::WaitChannel::inotify_readable(inotify_id),
                        0,
                    ))),
                    Ok(None) => match vfs.fd_message_queue_id(fd) {
                        Ok(Some(queue_id)) => Ok(Some((
                            scheduler::WaitChannel::message_queue_readable(queue_id),
                            0,
                        ))),
                        Ok(None) => match vfs.fd_socket_id(fd) {
                            Ok(Some(socket_id)) => Ok(Some((
                                scheduler::WaitChannel::socket_readable(socket_id),
                                0,
                            ))),
                            Ok(None) => Ok(None),
                            Err(error) => Err(map_vfs_runtime_error(error)),
                        },
                        Err(error) => Err(map_vfs_runtime_error(error)),
                    },
                    Err(error) => Err(map_vfs_runtime_error(error)),
                },
                Err(error) => Err(map_vfs_runtime_error(error)),
            },
            Err(error) => Err(map_vfs_runtime_error(error)),
        },
        Err(error) => Err(map_vfs_runtime_error(error)),
    }
}

// 处理 fd write wait channel 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn fd_write_wait_channel<V: SyscallVfs>(
    vfs: &V,
    fd: usize,
) -> Result<Option<(scheduler::WaitChannel, usize)>, SyscallError> {
    match vfs.fd_pipe_id(fd) {
        Ok(Some(pipe_id)) => {
            return Ok(Some((scheduler::WaitChannel::pipe_writable(pipe_id), 0)));
        }
        Ok(None) => {}
        Err(error) => return Err(map_vfs_runtime_error(error)),
    }
    match vfs.fd_eventfd_id(fd) {
        Ok(Some(eventfd_id)) => Ok(Some((
            scheduler::WaitChannel::eventfd_writable(eventfd_id),
            0,
        ))),
        Ok(None) => match vfs.fd_message_queue_id(fd) {
            Ok(Some(queue_id)) => Ok(Some((
                scheduler::WaitChannel::message_queue_writable(queue_id),
                0,
            ))),
            Ok(None) => match vfs.fd_socket_id(fd) {
                Ok(Some(socket_id)) => Ok(Some((
                    scheduler::WaitChannel::socket_writable(socket_id),
                    0,
                ))),
                Ok(None) => Ok(None),
                Err(error) => Err(map_vfs_runtime_error(error)),
            },
            Err(error) => Err(map_vfs_runtime_error(error)),
        },
        Err(error) => Err(map_vfs_runtime_error(error)),
    }
}

// min_nonzero_wake 是 系统调用兼容层 的辅助函数，负责 min nonzero wake 相关的状态更新或结果计算。
pub(super) const fn min_nonzero_wake(left: usize, right: usize) -> usize {
    if left == 0 {
        right
    } else if right == 0 || left <= right {
        left
    } else {
        right
    }
}
