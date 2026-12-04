use super::codec::*;
use super::*;

// SignalWaitRequest 是 信号系统调用 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SignalWaitRequest {
    signal_set: usize,
    info_ptr: usize,
    timeout: Option<SleepDuration>,
}

// sys_rt_sigsuspend_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_rt_sigsuspend_process<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    process: &mut Process,
) -> SyscallOutcome {
    let replacement_mask = match read_signal_suspend_mask(frame, memory) {
        Ok(mask) => mask,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let previous_mask = process.signal_mask();
    if let Err(error) = process.replace_signal_mask(SIG_SETMASK, replacement_mask) {
        return SyscallOutcome::Return(map_signal_mask_error(error).errno());
    }
    let signal_set = !replacement_mask;
    if process.take_pending_signal(signal_set).is_some() {
        if let Err(error) = process.replace_signal_mask(SIG_SETMASK, previous_mask) {
            return SyscallOutcome::Return(map_signal_mask_error(error).errno());
        }
        return SyscallOutcome::Return(SyscallError::Interrupted.errno());
    }
    SyscallOutcome::Blocked(SyscallBlock::signal_suspend(
        process.pid(),
        signal_set,
        previous_mask,
    ))
}

// sys_rt_sigsuspend_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_rt_sigsuspend_single<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
) -> SyscallOutcome {
    let replacement_mask = match read_signal_suspend_mask(frame, memory) {
        Ok(mask) => mask,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let previous_mask = single_signal_mask();
    if let Err(error) = single_replace_signal_mask(SIG_SETMASK, replacement_mask) {
        return SyscallOutcome::Return(map_signal_mask_error(error).errno());
    }
    let signal_set = !replacement_mask;
    if single_take_pending_signal(signal_set).is_some() {
        return SyscallOutcome::Return(restore_sigsuspend_mask_and_interrupt(previous_mask));
    }
    SyscallOutcome::Blocked(SyscallBlock::signal_suspend(
        single_pid(),
        signal_set,
        previous_mask,
    ))
}

// 读取 signal suspend mask，并在结果进入信号系统调用前完成边界和格式检查。
fn read_signal_suspend_mask<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
) -> Result<usize, SyscallError> {
    if frame.arg(1) != LINUX_RT_SIGSET_SIZE {
        return Err(SyscallError::Invalid);
    }
    let mask_ptr = frame.arg(0);
    if mask_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    read_signal_mask(memory, mask_ptr)
}

// sys_rt_sigtimedwait_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_rt_sigtimedwait_process<
    R: UserMemoryReader + UserMemoryWriter,
>(
    frame: SyscallFrame,
    memory: &R,
    process: &mut Process,
) -> SyscallOutcome {
    let request = match read_signal_wait_request(frame, memory) {
        Ok(request) => request,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    if let Some(info) = process.take_pending_signal_info(request.signal_set) {
        return SyscallOutcome::Return(complete_signal_wait_signal_info(
            memory,
            request.info_ptr,
            info,
        ));
    }
    signal_wait_block_or_timeout(request, process.pid())
}

// sys_rt_sigtimedwait_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_rt_sigtimedwait_single<
    R: UserMemoryReader + UserMemoryWriter,
>(
    frame: SyscallFrame,
    memory: &R,
) -> SyscallOutcome {
    let request = match read_signal_wait_request(frame, memory) {
        Ok(request) => request,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    if let Some(info) = single_take_pending_signal_info(request.signal_set) {
        return SyscallOutcome::Return(complete_signal_wait_signal_info(
            memory,
            request.info_ptr,
            info,
        ));
    }
    signal_wait_block_or_timeout(request, single_pid())
}

// 读取 signal wait request，并在结果进入信号系统调用前完成边界和格式检查。
fn read_signal_wait_request<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
) -> Result<SignalWaitRequest, SyscallError> {
    if frame.arg(3) != LINUX_RT_SIGSET_SIZE {
        return Err(SyscallError::Invalid);
    }
    let set_ptr = frame.arg(0);
    if set_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    Ok(SignalWaitRequest {
        signal_set: read_signal_mask(memory, set_ptr)?,
        info_ptr: frame.arg(1),
        timeout: read_optional_sleep_duration(memory, frame.arg(2))?,
    })
}

// 维护 signal wait block or timeout 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn signal_wait_block_or_timeout(request: SignalWaitRequest, current_pid: Pid) -> SyscallOutcome {
    let wake_micros = match signal_wait_wake_micros(request.timeout) {
        Ok(Some(wake_micros)) => wake_micros,
        Ok(None) => return SyscallOutcome::Return(SyscallError::WouldBlock.errno()),
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    SyscallOutcome::Blocked(SyscallBlock::signal_wait(
        current_pid,
        request.signal_set,
        request.info_ptr,
        wake_micros,
    ))
}

// 维护 signal wait wake micros 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn signal_wait_wake_micros(timeout: Option<SleepDuration>) -> Result<Option<usize>, SyscallError> {
    let Some(duration) = timeout else {
        return Ok(Some(0));
    };
    if duration.is_zero() {
        return Ok(None);
    }
    let duration_micros = duration.ceil_micros().map_err(|_| SyscallError::Invalid)?;
    current_monotonic_micros()
        .checked_add(duration_micros)
        .map(Some)
        .ok_or(SyscallError::Invalid)
}

// complete_rt_sigtimedwait_after_wait 是 信号系统调用 的辅助函数，负责 complete rt sigtimedwait after wait 相关的状态更新或结果计算。
pub fn complete_rt_sigtimedwait_after_wait<W: UserMemoryWriter>(
    pid: Pid,
    signal_set: usize,
    info_ptr: usize,
    wake_micros: usize,
    memory: &W,
) -> isize {
    let reason = match scheduler::take_task_wake_reason(pid) {
        Ok(reason) => reason,
        Err(error) => return map_scheduler_error(error).errno(),
    };
    if let Some(info) = single_take_pending_signal_info(signal_set) {
        return complete_signal_wait_signal_info(memory, info_ptr, info);
    }
    let timed_out = wake_micros != 0
        && (matches!(reason, scheduler::SchedulerWakeReason::Timeout)
            || (matches!(reason, scheduler::SchedulerWakeReason::None)
                && current_monotonic_micros() >= wake_micros));
    if timed_out {
        SyscallError::WouldBlock.errno()
    } else {
        SyscallError::WouldBlock.errno()
    }
}

// complete_rt_sigsuspend_after_wait 是 信号系统调用 的辅助函数，负责 complete rt sigsuspend after wait 相关的状态更新或结果计算。
pub fn complete_rt_sigsuspend_after_wait(
    pid: Pid,
    signal_set: usize,
    previous_mask: usize,
) -> isize {
    let _ = scheduler::take_task_wake_reason(pid);
    let _ = single_take_pending_signal(signal_set);
    restore_sigsuspend_mask_and_interrupt(previous_mask)
}

// 维护 restore sigsuspend mask and interrupt 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn restore_sigsuspend_mask_and_interrupt(previous_mask: usize) -> isize {
    match single_replace_signal_mask(SIG_SETMASK, previous_mask) {
        Ok(_) => SyscallError::Interrupted.errno(),
        Err(error) => map_signal_mask_error(error).errno(),
    }
}

// 维护 complete signal wait signal info 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn complete_signal_wait_signal_info<W: UserMemoryWriter>(
    memory: &W,
    info_ptr: usize,
    info: QueuedSignalInfo,
) -> isize {
    match write_signal_wait_siginfo(memory, info_ptr, info) {
        Ok(()) => info.signal_number() as isize,
        Err(error) => error.errno(),
    }
}

// 写入 signal wait siginfo，同时集中处理短写、地址错误或输出失败。
fn write_signal_wait_siginfo<W: UserMemoryWriter>(
    memory: &W,
    info_ptr: usize,
    info: QueuedSignalInfo,
) -> Result<(), SyscallError> {
    if info_ptr == 0 {
        return Ok(());
    }
    let mut raw = [0u8; LINUX_SIGINFO_SIZE];
    info.write_linux_siginfo(&mut raw);
    if info.signal_number() == SIGCHLD && !info.has_payload() {
        if let Some(exit) = single_peek_exited_child(ChildWaitSelector::any()) {
            let code = if exit.code().signaled() {
                CLD_KILLED
            } else {
                CLD_EXITED
            };
            let status = if exit.code().signaled() {
                exit.code().wait_status()
            } else {
                exit.code().value() & 0xff
            };
            put_i32(&mut raw, LINUX_SIGINFO_CODE_OFFSET, code);
            put_i32(
                &mut raw,
                LINUX_SIGINFO_PID_OFFSET,
                exit.pid().value() as i32,
            );
            put_i32(&mut raw, LINUX_SIGINFO_UID_OFFSET, 0);
            put_i32(&mut raw, LINUX_SIGINFO_STATUS_OFFSET, status);
        }
    }
    copy_to_user(memory, info_ptr, &raw).map_err(|_| SyscallError::Fault)
}
