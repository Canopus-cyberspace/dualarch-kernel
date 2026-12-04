use super::*;

// apply_sleep_context_switch 是 LoongArch64 trap 处理 的辅助函数，负责 apply sleep context switch 相关的状态更新或结果计算。
pub(super) fn apply_sleep_context_switch(
    trap: &mut LoongArchTrapFrame,
    request: scheduler::SchedulerSleepRequest,
    next: scheduler::EdfTask,
    remaining_ptr: usize,
) -> Result<(), SyscallError> {
    let (plan, runtime_switch) = prepare_blocked_switch(request.pid(), next.pid())?;
    scheduler::commit_sleep_context_switch(request, next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;
    enter_blocked_switch(runtime_switch, next.pid());
    match super::super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_blocked_switch(runtime_switch, request.pid());
            complete_sleep_syscall(trap, request.pid(), request.wake_micros(), remaining_ptr);
            Ok(())
        }
        ContextSwitchState::NotReady(blocker) => {
            let _ = scheduler::rollback_sleep_context_switch(
                request,
                next.pid(),
                current_monotonic_micros(),
            );
            restore_blocked_switch(runtime_switch, request.pid());
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            let _ = scheduler::rollback_sleep_context_switch(
                request,
                next.pid(),
                current_monotonic_micros(),
            );
            restore_blocked_switch(runtime_switch, request.pid());
            Err(SyscallError::NotSupported)
        }
    }
}

// apply_committed_sleep_context_switch 是 LoongArch64 trap 处理 的辅助函数，负责 apply committed sleep context switch 相关的状态更新或结果计算。
pub(super) fn apply_committed_sleep_context_switch(
    trap: &mut LoongArchTrapFrame,
    request: scheduler::SchedulerSleepRequest,
    next: scheduler::EdfTask,
    remaining_ptr: usize,
) -> Result<(), SyscallError> {
    let (plan, runtime_switch) = prepare_blocked_switch(request.pid(), next.pid())?;
    scheduler::mark_task_running(next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;
    enter_blocked_switch(runtime_switch, next.pid());
    match super::super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_blocked_switch(runtime_switch, request.pid());
            complete_sleep_syscall(trap, request.pid(), request.wake_micros(), remaining_ptr);
            Ok(())
        }
        ContextSwitchState::NotReady(blocker) => {
            rollback_committed_blocked_switch(request.pid(), next.pid(), runtime_switch);
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            rollback_committed_blocked_switch(request.pid(), next.pid(), runtime_switch);
            Err(SyscallError::NotSupported)
        }
    }
}

// apply_wait_child_context_switch 是 LoongArch64 trap 处理 的辅助函数，负责 apply wait child context switch 相关的状态更新或结果计算。
pub(super) fn apply_wait_child_context_switch(
    trap: &mut LoongArchTrapFrame,
    request: scheduler::SchedulerWaitChildRequest,
    next: scheduler::EdfTask,
    status_ptr: usize,
    rusage_ptr: usize,
) -> Result<(), SyscallError> {
    let (plan, runtime_switch) = prepare_blocked_switch(request.pid(), next.pid())?;
    scheduler::commit_wait_child_context_switch(request, next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;
    enter_blocked_switch(runtime_switch, next.pid());
    match super::super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_blocked_switch(runtime_switch, request.pid());
            complete_wait_child_syscall(trap, request.selector(), status_ptr, rusage_ptr)
        }
        ContextSwitchState::NotReady(blocker) => {
            let _ = scheduler::rollback_wait_child_context_switch(
                request,
                next.pid(),
                current_monotonic_micros(),
            );
            restore_blocked_switch(runtime_switch, request.pid());
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            let _ = scheduler::rollback_wait_child_context_switch(
                request,
                next.pid(),
                current_monotonic_micros(),
            );
            restore_blocked_switch(runtime_switch, request.pid());
            Err(SyscallError::NotSupported)
        }
    }
}

// apply_committed_wait_child_context_switch 是 LoongArch64 trap 处理 的辅助函数，负责 apply committed wait child context switch 相关的状态更新或结果计算。
pub(super) fn apply_committed_wait_child_context_switch(
    trap: &mut LoongArchTrapFrame,
    request: scheduler::SchedulerWaitChildRequest,
    next: scheduler::EdfTask,
    status_ptr: usize,
    rusage_ptr: usize,
) -> Result<(), SyscallError> {
    let (plan, runtime_switch) = prepare_blocked_switch(request.pid(), next.pid())?;
    scheduler::mark_task_running(next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;
    enter_blocked_switch(runtime_switch, next.pid());
    match super::super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_blocked_switch(runtime_switch, request.pid());
            complete_wait_child_syscall(trap, request.selector(), status_ptr, rusage_ptr)
        }
        ContextSwitchState::NotReady(blocker) => {
            rollback_committed_blocked_switch(request.pid(), next.pid(), runtime_switch);
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            rollback_committed_blocked_switch(request.pid(), next.pid(), runtime_switch);
            Err(SyscallError::NotSupported)
        }
    }
}

// apply_waitid_child_context_switch 是 LoongArch64 trap 处理 的辅助函数，负责 apply waitid child context switch 相关的状态更新或结果计算。
pub(super) fn apply_waitid_child_context_switch(
    trap: &mut LoongArchTrapFrame,
    request: scheduler::SchedulerWaitChildRequest,
    next: scheduler::EdfTask,
    info_ptr: usize,
    rusage_ptr: usize,
    no_reap: bool,
) -> Result<(), SyscallError> {
    let (plan, runtime_switch) = prepare_blocked_switch(request.pid(), next.pid())?;
    scheduler::commit_wait_child_context_switch(request, next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;
    enter_blocked_switch(runtime_switch, next.pid());
    match super::super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_blocked_switch(runtime_switch, request.pid());
            complete_waitid_child_syscall(trap, request.selector(), info_ptr, rusage_ptr, no_reap);
            Ok(())
        }
        ContextSwitchState::NotReady(blocker) => {
            let _ = scheduler::rollback_wait_child_context_switch(
                request,
                next.pid(),
                current_monotonic_micros(),
            );
            restore_blocked_switch(runtime_switch, request.pid());
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            let _ = scheduler::rollback_wait_child_context_switch(
                request,
                next.pid(),
                current_monotonic_micros(),
            );
            restore_blocked_switch(runtime_switch, request.pid());
            Err(SyscallError::NotSupported)
        }
    }
}

// apply_committed_waitid_child_context_switch 是 LoongArch64 trap 处理 的辅助函数，负责 apply committed waitid child context switch 相关的状态更新或结果计算。
pub(super) fn apply_committed_waitid_child_context_switch(
    trap: &mut LoongArchTrapFrame,
    request: scheduler::SchedulerWaitChildRequest,
    next: scheduler::EdfTask,
    info_ptr: usize,
    rusage_ptr: usize,
    no_reap: bool,
) -> Result<(), SyscallError> {
    let (plan, runtime_switch) = prepare_blocked_switch(request.pid(), next.pid())?;
    scheduler::mark_task_running(next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;
    enter_blocked_switch(runtime_switch, next.pid());
    match super::super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_blocked_switch(runtime_switch, request.pid());
            complete_waitid_child_syscall(trap, request.selector(), info_ptr, rusage_ptr, no_reap);
            Ok(())
        }
        ContextSwitchState::NotReady(blocker) => {
            rollback_committed_blocked_switch(request.pid(), next.pid(), runtime_switch);
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            rollback_committed_blocked_switch(request.pid(), next.pid(), runtime_switch);
            Err(SyscallError::NotSupported)
        }
    }
}

// WaitCompletion 列出LoongArch64 trap 处理的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy)]
pub(super) enum WaitCompletion {
    Syscall(SyscallFrame),
    Poll {
        fds: usize,
        nfds: usize,
    },
    Select {
        nfds: usize,
        readfds: usize,
        writefds: usize,
        exceptfds: usize,
    },
    Epoll {
        epfd: usize,
        events: usize,
        maxevents: usize,
    },
    Signal {
        signal_set: usize,
        info_ptr: usize,
    },
    SignalSuspend {
        signal_set: usize,
        previous_mask: usize,
    },
    Futex,
}

// apply_wait_channel_context_switch 是 LoongArch64 trap 处理 的辅助函数，负责 apply wait channel context switch 相关的状态更新或结果计算。
pub(super) fn apply_wait_channel_context_switch(
    trap: &mut LoongArchTrapFrame,
    request: scheduler::SchedulerWaitChannelRequest,
    next: scheduler::EdfTask,
    completion: WaitCompletion,
) -> Result<(), SyscallError> {
    let (plan, runtime_switch) = prepare_blocked_switch(request.pid(), next.pid())?;
    scheduler::commit_wait_channel_context_switch(request, next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;
    enter_blocked_switch(runtime_switch, next.pid());
    match super::super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_blocked_switch(runtime_switch, request.pid());
            complete_wait_channel_syscall(trap, request, completion)?;
            Ok(())
        }
        ContextSwitchState::NotReady(blocker) => {
            rollback_wait_channel_switch(request, next.pid(), runtime_switch);
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            rollback_wait_channel_switch(request, next.pid(), runtime_switch);
            Err(SyscallError::NotSupported)
        }
    }
}

// apply_committed_wait_channel_context_switch 是 LoongArch64 trap 处理 的辅助函数，负责 apply committed wait channel context switch 相关的状态更新或结果计算。
pub(super) fn apply_committed_wait_channel_context_switch(
    trap: &mut LoongArchTrapFrame,
    request: scheduler::SchedulerWaitChannelRequest,
    next: scheduler::EdfTask,
    completion: WaitCompletion,
) -> Result<(), SyscallError> {
    let (plan, runtime_switch) = prepare_blocked_switch(request.pid(), next.pid())?;
    scheduler::mark_task_running(next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;
    enter_blocked_switch(runtime_switch, next.pid());
    match super::super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_blocked_switch(runtime_switch, request.pid());
            complete_wait_channel_syscall(trap, request, completion)?;
            Ok(())
        }
        ContextSwitchState::NotReady(blocker) => {
            rollback_committed_blocked_switch(request.pid(), next.pid(), runtime_switch);
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            rollback_committed_blocked_switch(request.pid(), next.pid(), runtime_switch);
            Err(SyscallError::NotSupported)
        }
    }
}

// complete_wait_channel_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 complete wait channel syscall 相关的状态更新或结果计算。
pub(super) fn complete_wait_channel_syscall(
    trap: &mut LoongArchTrapFrame,
    request: scheduler::SchedulerWaitChannelRequest,
    completion: WaitCompletion,
) -> Result<(), SyscallError> {
    match completion {
        WaitCompletion::Syscall(frame) => {
            let wait_value =
                complete_fd_wait_after_wait(request.pid(), frame, request.wake_micros());
            if wait_value != 0 {
                return_syscall(trap, wait_value);
                return Ok(());
            }
            retry_blocked_fd_syscall(trap, frame);
        }
        WaitCompletion::Poll { fds, nfds } => {
            complete_ppoll_wait_syscall(trap, request.pid(), fds, nfds)
        }
        WaitCompletion::Select {
            nfds,
            readfds,
            writefds,
            exceptfds,
        } => {
            complete_pselect6_wait_syscall(trap, request.pid(), nfds, readfds, writefds, exceptfds)
        }
        WaitCompletion::Epoll {
            epfd,
            events,
            maxevents,
        } => complete_epoll_wait_syscall(trap, request.pid(), epfd, events, maxevents),
        WaitCompletion::Signal {
            signal_set,
            info_ptr,
        } => complete_rt_sigtimedwait_wait_syscall(
            trap,
            request.pid(),
            signal_set,
            info_ptr,
            request.wake_micros(),
        ),
        WaitCompletion::SignalSuspend {
            signal_set,
            previous_mask,
        } => complete_rt_sigsuspend_wait_syscall(trap, request.pid(), signal_set, previous_mask),
        WaitCompletion::Futex => {
            complete_futex_wait_syscall(trap, request.pid(), request.wake_micros())?
        }
    }
    Ok(())
}

// prepare_blocked_switch 是 LoongArch64 trap 处理 的辅助函数，负责 prepare blocked switch 相关的状态更新或结果计算。
fn prepare_blocked_switch(
    current_pid: Pid,
    next_pid: Pid,
) -> Result<
    (
        crate::kernel::scheduler::BlockedContextSwitchPlan,
        TaskRuntimeSwitch,
    ),
    SyscallError,
> {
    let plan = crate::kernel::scheduler::prepare_blocked_context_switch(current_pid, next_pid)
        .map_err(map_blocked_context_switch_blocker)?;
    match super::super::context::switch_context(plan.request(), BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => {}
        ContextSwitchState::NotReady(blocker) => return Err(map_context_switch_blocker(blocker)),
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => return Err(SyscallError::NotSupported),
    }
    let runtime_switch =
        prepare_task_runtime_switch(current_pid, next_pid).map_err(map_task_runtime_error)?;
    Ok((plan, runtime_switch))
}

// enter_blocked_switch 是 LoongArch64 trap 处理 的辅助函数，负责 enter blocked switch 相关的状态更新或结果计算。
fn enter_blocked_switch(runtime_switch: TaskRuntimeSwitch, next_pid: Pid) {
    enter_next_task_runtime(runtime_switch);
    single_enter_pid(next_pid);
}

// restore_blocked_switch 是 LoongArch64 trap 处理 的辅助函数，负责 restore blocked switch 相关的状态更新或结果计算。
fn restore_blocked_switch(runtime_switch: TaskRuntimeSwitch, current_pid: Pid) {
    restore_current_task_runtime(runtime_switch);
    single_enter_pid(current_pid);
}

// rollback_wait_channel_switch 是 LoongArch64 trap 处理 的辅助函数，负责 rollback wait channel switch 相关的状态更新或结果计算。
fn rollback_wait_channel_switch(
    request: scheduler::SchedulerWaitChannelRequest,
    next_pid: Pid,
    runtime_switch: TaskRuntimeSwitch,
) {
    let _ = scheduler::rollback_wait_channel_context_switch(
        request,
        next_pid,
        current_monotonic_micros(),
    );
    restore_blocked_switch(runtime_switch, request.pid());
}

// rollback_committed_blocked_switch 是 LoongArch64 trap 处理 的辅助函数，负责 rollback committed blocked switch 相关的状态更新或结果计算。
fn rollback_committed_blocked_switch(
    blocked_pid: Pid,
    next_pid: Pid,
    runtime_switch: TaskRuntimeSwitch,
) {
    let _ = scheduler::mark_task_runnable(next_pid);
    restore_blocked_switch(runtime_switch, blocked_pid);
}
