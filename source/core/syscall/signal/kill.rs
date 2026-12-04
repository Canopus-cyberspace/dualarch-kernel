use super::codec::map_signal_action_error;
use super::*;

// sys_kill_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_kill_process<M: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &M,
    process: &mut Process,
) -> SyscallOutcome {
    let pid = frame.arg(0) as isize;
    let signal = frame.arg(1);
    match validate_kill_target(pid, signal, process.pid()) {
        Ok(KillTarget::Process(target)) => {
            signal_process_outcome_process(target, signal, memory, process)
        }
        Ok(KillTarget::ProcessGroup(group)) => {
            signal_group_outcome_process(group, signal, memory, process)
        }
        Ok(KillTarget::AllPermitted) => signal_all_outcome_process(signal, process.pid()),
        Err(error) => SyscallOutcome::Return(error.errno()),
    }
}

// sys_tkill_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_tkill_process<M: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &M,
    process: &mut Process,
) -> SyscallOutcome {
    let tid = frame.arg(0) as isize;
    let signal = frame.arg(1);
    let target = match validate_thread_signal_target(tid, signal) {
        Ok(target) => target,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    thread_signal_outcome_process(target, signal, process.pid(), memory, process)
}

// sys_tgkill_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_tgkill_process<M: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &M,
    process: &mut Process,
) -> SyscallOutcome {
    let tgid = frame.arg(0) as isize;
    let tid = frame.arg(1) as isize;
    let signal = frame.arg(2);
    let target = match validate_thread_group_signal_target(tgid, tid, signal) {
        Ok(target) => target,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    thread_signal_outcome_process(target, signal, process.pid(), memory, process)
}

// sys_kill_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_kill_single<M: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &M,
) -> SyscallOutcome {
    let pid = frame.arg(0) as isize;
    let signal = frame.arg(1);
    match validate_kill_target(pid, signal, single_pid()) {
        Ok(KillTarget::Process(target)) => signal_process_outcome_single(target, signal, memory),
        Ok(KillTarget::ProcessGroup(group)) => signal_group_outcome_single(group, signal, memory),
        Ok(KillTarget::AllPermitted) => signal_all_outcome_single(signal),
        Err(error) => SyscallOutcome::Return(error.errno()),
    }
}

// sys_tkill_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_tkill_single<M: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &M,
) -> SyscallOutcome {
    let tid = frame.arg(0) as isize;
    let signal = frame.arg(1);
    let target = match validate_thread_signal_target(tid, signal) {
        Ok(target) => target,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    thread_signal_outcome_single(target, signal, single_pid(), memory)
}

// sys_tgkill_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_tgkill_single<M: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &M,
) -> SyscallOutcome {
    let tgid = frame.arg(0) as isize;
    let tid = frame.arg(1) as isize;
    let signal = frame.arg(2);
    let target = match validate_thread_group_signal_target(tgid, tid, signal) {
        Ok(target) => target,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    thread_signal_outcome_single(target, signal, single_pid(), memory)
}

// KillTarget 列出信号系统调用的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KillTarget {
    Process(Pid),
    ProcessGroup(Pid),
    AllPermitted,
}

// 校验 kill target，提前拒绝越界、空指针或不受支持的组合。
fn validate_kill_target(
    pid: isize,
    signal: usize,
    current: Pid,
) -> Result<KillTarget, SyscallError> {
    if signal != 0 && !signal_is_valid(signal) {
        return Err(SyscallError::Invalid);
    }
    if pid > 0 {
        return Ok(KillTarget::Process(Pid::new(pid as usize)));
    }
    if pid == 0 {
        let group = single_process_group(current).map_err(map_process_control_error)?;
        return Ok(KillTarget::ProcessGroup(group));
    }
    if pid == -1 {
        return Ok(KillTarget::AllPermitted);
    }
    let group = pid
        .checked_neg()
        .and_then(|value| usize::try_from(value).ok())
        .map(Pid::new)
        .ok_or(SyscallError::Invalid)?;
    Ok(KillTarget::ProcessGroup(group))
}

// 维护 signal process outcome process 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn signal_process_outcome_process<M: UserMemoryReader + UserMemoryWriter>(
    target: Pid,
    signal: usize,
    memory: &M,
    process: &mut Process,
) -> SyscallOutcome {
    if signal == 0 {
        return if target.value() == process.pid().value()
            || single_apply_signal_to_pid(target, signal).is_some()
        {
            SyscallOutcome::Return(0)
        } else {
            SyscallOutcome::Return(SyscallError::NoProcess.errno())
        };
    }

    if target.value() == process.pid().value() {
        match process.apply_signal(signal) {
            Ok(effect) => signal_effect_outcome_process(effect, signal, memory, process),
            Err(error) => SyscallOutcome::Return(map_signal_action_error(error).errno()),
        }
    } else {
        let target_live = single_proc_snapshot(target)
            .map(|snapshot| !snapshot.exited())
            .unwrap_or(false);
        match single_apply_signal_to_pid(target, signal) {
            Some(effect) => signal_effect_outcome_remote(
                process.pid(),
                target,
                signal,
                target_live,
                effect,
                memory,
            ),
            None => SyscallOutcome::Return(SyscallError::NoProcess.errno()),
        }
    }
}

// 维护 signal process outcome single 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn signal_process_outcome_single<M: UserMemoryReader + UserMemoryWriter>(
    target: Pid,
    signal: usize,
    memory: &M,
) -> SyscallOutcome {
    if signal == 0 {
        return if single_apply_signal_to_pid(target, signal).is_some() {
            SyscallOutcome::Return(0)
        } else {
            SyscallOutcome::Return(SyscallError::NoProcess.errno())
        };
    }

    let target_live = single_proc_snapshot(target)
        .map(|snapshot| !snapshot.exited())
        .unwrap_or(false);
    match single_apply_signal_to_pid(target, signal) {
        Some(effect) if target.value() == single_pid().value() => {
            signal_effect_outcome_single(effect, signal, memory)
        }
        Some(effect) => {
            signal_effect_outcome_remote(single_pid(), target, signal, target_live, effect, memory)
        }
        None => SyscallOutcome::Return(SyscallError::NoProcess.errno()),
    }
}

// 维护 signal group outcome process 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn signal_group_outcome_process<M: UserMemoryReader + UserMemoryWriter>(
    group: Pid,
    signal: usize,
    memory: &M,
    process: &mut Process,
) -> SyscallOutcome {
    let remote = single_apply_signal_to_process_group(group, signal, Some(process.pid()));
    let current_matches = single_process_in_group(process.pid(), group);
    if !current_matches {
        return signal_fanout_outcome(remote);
    }
    if signal == 0 {
        return SyscallOutcome::Return(0);
    }
    if remote.unsupported() {
        return SyscallOutcome::Return(SyscallError::NotSupported.errno());
    }
    match process.apply_signal(signal) {
        Ok(effect) => signal_effect_outcome_process(effect, signal, memory, process),
        Err(error) => SyscallOutcome::Return(map_signal_action_error(error).errno()),
    }
}

// 维护 signal group outcome single 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn signal_group_outcome_single<M: UserMemoryReader + UserMemoryWriter>(
    group: Pid,
    signal: usize,
    memory: &M,
) -> SyscallOutcome {
    let current = single_pid();
    let remote = single_apply_signal_to_process_group(group, signal, Some(current));
    let current_matches = single_process_in_group(current, group);
    if !current_matches {
        return signal_fanout_outcome(remote);
    }
    if signal == 0 {
        return SyscallOutcome::Return(0);
    }
    if remote.unsupported() {
        return SyscallOutcome::Return(SyscallError::NotSupported.errno());
    }
    signal_process_outcome_single(current, signal, memory)
}

// 维护 signal all outcome process 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn signal_all_outcome_process(signal: usize, current: Pid) -> SyscallOutcome {
    signal_fanout_outcome(single_apply_signal_to_all_permitted(signal, Some(current)))
}

// 维护 signal all outcome single 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn signal_all_outcome_single(signal: usize) -> SyscallOutcome {
    signal_fanout_outcome(single_apply_signal_to_all_permitted(
        signal,
        Some(single_pid()),
    ))
}

// 维护 signal fanout outcome 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn signal_fanout_outcome(summary: SignalFanoutSummary) -> SyscallOutcome {
    if summary.matched() == 0 {
        return SyscallOutcome::Return(SyscallError::NoProcess.errno());
    }
    if summary.unsupported() {
        return SyscallOutcome::Return(SyscallError::NotSupported.errno());
    }
    SyscallOutcome::Return(0)
}

// 校验 thread signal target，提前拒绝越界、空指针或不受支持的组合。
fn validate_thread_signal_target(tid: isize, signal: usize) -> Result<Pid, SyscallError> {
    if tid <= 0 {
        return Err(SyscallError::Invalid);
    }
    if signal != 0 && !signal_is_valid(signal) {
        return Err(SyscallError::Invalid);
    }
    Ok(Pid::new(tid as usize))
}

// 校验 thread group signal target，提前拒绝越界、空指针或不受支持的组合。
fn validate_thread_group_signal_target(
    tgid: isize,
    tid: isize,
    signal: usize,
) -> Result<Pid, SyscallError> {
    let target = validate_thread_signal_target(tid, signal)?;
    if tgid <= 0 {
        return Err(SyscallError::Invalid);
    }
    let leader = Pid::new(tgid as usize);
    match single_thread_group(target) {
        Some(group) if group == leader => Ok(target),
        _ => Err(SyscallError::NoProcess),
    }
}

// 维护 thread signal outcome process 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn thread_signal_outcome_process<M: UserMemoryReader + UserMemoryWriter>(
    target: Pid,
    signal: usize,
    sender: Pid,
    memory: &M,
    process: &mut Process,
) -> SyscallOutcome {
    if signal == 0 {
        return if target.value() == process.pid().value()
            || single_apply_signal_to_pid(target, signal).is_some()
        {
            SyscallOutcome::Return(0)
        } else {
            SyscallOutcome::Return(SyscallError::NoProcess.errno())
        };
    }

    if target.value() == process.pid().value() {
        match process.apply_signal_info(thread_signal_info(signal, sender)) {
            Ok(effect) => signal_effect_outcome_process(effect, signal, memory, process),
            Err(error) => SyscallOutcome::Return(map_signal_action_error(error).errno()),
        }
    } else {
        let target_live = single_proc_snapshot(target)
            .map(|snapshot| !snapshot.exited())
            .unwrap_or(false);
        match single_apply_signal_info_to_pid(target, thread_signal_info(signal, sender)) {
            Some(effect) => {
                signal_effect_outcome_remote(sender, target, signal, target_live, effect, memory)
            }
            None => SyscallOutcome::Return(SyscallError::NoProcess.errno()),
        }
    }
}

// 维护 thread signal outcome single 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn thread_signal_outcome_single<M: UserMemoryReader + UserMemoryWriter>(
    target: Pid,
    signal: usize,
    sender: Pid,
    memory: &M,
) -> SyscallOutcome {
    if signal == 0 {
        return if single_apply_signal_to_pid(target, signal).is_some() {
            SyscallOutcome::Return(0)
        } else {
            SyscallOutcome::Return(SyscallError::NoProcess.errno())
        };
    }

    let target_live = single_proc_snapshot(target)
        .map(|snapshot| !snapshot.exited())
        .unwrap_or(false);
    match single_apply_signal_info_to_pid(target, thread_signal_info(signal, sender)) {
        Some(effect) if target.value() == single_pid().value() => {
            signal_effect_outcome_single(effect, signal, memory)
        }
        Some(effect) => {
            signal_effect_outcome_remote(sender, target, signal, target_live, effect, memory)
        }
        None => SyscallOutcome::Return(SyscallError::NoProcess.errno()),
    }
}

// 维护 thread signal info 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn thread_signal_info(signal: usize, sender: Pid) -> QueuedSignalInfo {
    let credentials = credentials_for_process(sender.value());
    QueuedSignalInfo::queued(
        signal,
        SI_TKILL,
        sender.value(),
        credentials.real_uid() as usize,
        0,
    )
}

// 维护 signal effect outcome process 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn signal_effect_outcome_process<M: UserMemoryReader + UserMemoryWriter>(
    effect: SignalEffect,
    signal: usize,
    memory: &M,
    process: &mut Process,
) -> SyscallOutcome {
    match effect {
        SignalEffect::Terminate => {
            cleanup_process_exit_futexes(memory, process);
            let state = process.exit(ExitCode::from_signal(signal));
            SyscallOutcome::Exit(state)
        }
        SignalEffect::Stop | SignalEffect::Continue => {
            SyscallOutcome::Return(SyscallError::NotSupported.errno())
        }
        SignalEffect::Pending | SignalEffect::Handle => {
            let _ = scheduler::wake_signal_waiters(process.pid());
            SyscallOutcome::Return(0)
        }
        SignalEffect::Ignore => SyscallOutcome::Return(0),
    }
}

// 维护 signal effect outcome single 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn signal_effect_outcome_single<M: UserMemoryReader + UserMemoryWriter>(
    effect: SignalEffect,
    signal: usize,
    memory: &M,
) -> SyscallOutcome {
    match effect {
        SignalEffect::Terminate => {
            cleanup_single_exit_futexes(memory);
            let state = ExitState::new(single_pid(), ExitCode::from_signal(signal));
            single_record_exit(state);
            SyscallOutcome::Exit(state)
        }
        SignalEffect::Stop | SignalEffect::Continue => {
            SyscallOutcome::Return(SyscallError::NotSupported.errno())
        }
        SignalEffect::Ignore | SignalEffect::Pending | SignalEffect::Handle => {
            SyscallOutcome::Return(0)
        }
    }
}

// 维护 signal effect outcome remote 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn signal_effect_outcome_remote<M: UserMemoryReader + UserMemoryWriter>(
    sender: Pid,
    target: Pid,
    signal: usize,
    target_was_live: bool,
    effect: SignalEffect,
    memory: &M,
) -> SyscallOutcome {
    match effect {
        SignalEffect::Stop | SignalEffect::Continue => {
            SyscallOutcome::Return(SyscallError::NotSupported.errno())
        }
        SignalEffect::Terminate if target_was_live => {
            cleanup_remote_thread_exit_resources(memory, target);
            SyscallOutcome::RemoteExit {
                exit: ExitState::new(target, ExitCode::from_signal(signal)),
                value: 0,
            }
        }
        SignalEffect::Pending | SignalEffect::Handle if target_was_live => {
            SyscallOutcome::Reschedule {
                pid: sender,
                value: 0,
            }
        }
        SignalEffect::Ignore
        | SignalEffect::Pending
        | SignalEffect::Handle
        | SignalEffect::Terminate => SyscallOutcome::Return(0),
    }
}

// cleanup_remote_thread_exit_resources 是 信号系统调用 的辅助函数，负责 cleanup remote thread exit resources 相关的状态更新或结果计算。
fn cleanup_remote_thread_exit_resources<M: UserMemoryReader + UserMemoryWriter>(
    memory: &M,
    target: Pid,
) {
    cleanup_sysv_sem_undo(target);
    if let Some((clear_child_tid, robust_head, robust_len)) = single_thread_exit_futex_state(target)
    {
        cleanup_thread_exit_futexes(memory, target, clear_child_tid, robust_head, robust_len);
    }
}
