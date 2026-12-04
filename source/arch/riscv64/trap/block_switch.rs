use super::*;

// apply_yield_context_switch 是 RISC-V trap 处理 的辅助函数，负责 apply yield context switch 相关的状态更新或结果计算。
pub(super) fn apply_yield_context_switch(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    next: scheduler::EdfTask,
    return_value: isize,
) -> Result<(), SyscallError> {
    let plan = crate::kernel::scheduler::prepare_task_context_switch(pid, next.pid())
        .map_err(map_blocked_context_switch_blocker)?;
    match super::context::switch_context(plan.request(), BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => Ok(()),
        ContextSwitchState::NotReady(blocker) => Err(map_context_switch_blocker(blocker)),
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => Err(SyscallError::NotSupported),
    }?;

    let runtime_switch = prepare_runtime_switch(pid, next.pid())?;
    scheduler::commit_yield_context_switch(pid, next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;

    enter_next_task_runtime(runtime_switch);
    single_enter_pid(next.pid());
    match super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(pid);
            trap.advance_after_ecall();
            trap.write_return(return_value);
            Ok(())
        }
        ContextSwitchState::NotReady(blocker) => {
            let _ = scheduler::rollback_yield_context_switch(
                pid,
                next.pid(),
                current_monotonic_micros(),
            );
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(pid);
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            let _ = scheduler::rollback_yield_context_switch(
                pid,
                next.pid(),
                current_monotonic_micros(),
            );
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(pid);
            Err(SyscallError::NotSupported)
        }
    }
}

// apply_wake_reschedule_context_switch 是 RISC-V trap 处理 的辅助函数，负责 apply wake reschedule context switch 相关的状态更新或结果计算。
pub(super) fn apply_wake_reschedule_context_switch(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    next: scheduler::EdfTask,
    return_value: isize,
) -> Result<(), SyscallError> {
    let plan = crate::kernel::scheduler::prepare_task_context_switch(pid, next.pid())
        .map_err(map_blocked_context_switch_blocker)?;
    match super::context::switch_context(plan.request(), BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => Ok(()),
        ContextSwitchState::NotReady(blocker) => Err(map_context_switch_blocker(blocker)),
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => Err(SyscallError::NotSupported),
    }?;

    let runtime_switch = prepare_runtime_switch(pid, next.pid())?;
    scheduler::commit_wake_reschedule_context_switch(pid, next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;

    enter_next_task_runtime(runtime_switch);
    single_enter_pid(next.pid());
    match super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(pid);
            trap.advance_after_ecall();
            trap.write_return(return_value);
            Ok(())
        }
        ContextSwitchState::NotReady(blocker) => {
            let _ = scheduler::rollback_wake_reschedule_context_switch(
                pid,
                next.pid(),
                current_monotonic_micros(),
            );
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(pid);
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            let _ = scheduler::rollback_wake_reschedule_context_switch(
                pid,
                next.pid(),
                current_monotonic_micros(),
            );
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(pid);
            Err(SyscallError::NotSupported)
        }
    }
}

// apply_sleep_context_switch 是 RISC-V trap 处理 的辅助函数，负责 apply sleep context switch 相关的状态更新或结果计算。
pub(super) fn apply_sleep_context_switch(
    trap: &mut RiscvUserTrapFrame,
    request: scheduler::SchedulerSleepRequest,
    next: scheduler::EdfTask,
    remaining_ptr: usize,
) -> Result<(), SyscallError> {
    let plan = crate::kernel::scheduler::prepare_blocked_context_switch(request.pid(), next.pid())
        .map_err(map_blocked_context_switch_blocker)?;
    match super::context::switch_context(plan.request(), BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => Ok(()),
        ContextSwitchState::NotReady(blocker) => Err(map_context_switch_blocker(blocker)),
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => Err(SyscallError::NotSupported),
    }?;

    let runtime_switch = prepare_runtime_switch(request.pid(), next.pid())?;
    scheduler::commit_sleep_context_switch(request, next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;

    enter_next_task_runtime(runtime_switch);
    single_enter_pid(next.pid());
    match super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            complete_sleep_syscall(trap, request.pid(), request.wake_micros(), remaining_ptr);
            Ok(())
        }
        ContextSwitchState::NotReady(blocker) => {
            let _ = scheduler::rollback_sleep_context_switch(
                request,
                next.pid(),
                current_monotonic_micros(),
            );
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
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
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            Err(SyscallError::NotSupported)
        }
    }
}

// apply_committed_sleep_context_switch 是 RISC-V trap 处理 的辅助函数，负责 apply committed sleep context switch 相关的状态更新或结果计算。
pub(super) fn apply_committed_sleep_context_switch(
    trap: &mut RiscvUserTrapFrame,
    request: scheduler::SchedulerSleepRequest,
    next: scheduler::EdfTask,
    remaining_ptr: usize,
) -> Result<(), SyscallError> {
    let plan = crate::kernel::scheduler::prepare_blocked_context_switch(request.pid(), next.pid())
        .map_err(map_blocked_context_switch_blocker)?;
    match super::context::switch_context(plan.request(), BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => Ok(()),
        ContextSwitchState::NotReady(blocker) => Err(map_context_switch_blocker(blocker)),
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => Err(SyscallError::NotSupported),
    }?;

    let runtime_switch = prepare_runtime_switch(request.pid(), next.pid())?;
    scheduler::mark_task_running(next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;

    enter_next_task_runtime(runtime_switch);
    single_enter_pid(next.pid());
    match super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            complete_sleep_syscall(trap, request.pid(), request.wake_micros(), remaining_ptr);
            Ok(())
        }
        ContextSwitchState::NotReady(blocker) => {
            let _ = scheduler::mark_task_runnable(next.pid());
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            let _ = scheduler::mark_task_runnable(next.pid());
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            Err(SyscallError::NotSupported)
        }
    }
}

// complete_sleep_syscall 是 RISC-V trap 处理 的辅助函数，负责 complete sleep syscall 相关的状态更新或结果计算。
pub(super) fn complete_sleep_syscall(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    wake_micros: usize,
    remaining_ptr: usize,
) {
    let memory = super::mmu::ActiveUserMemory;
    let value = complete_sleep_after_wait(pid, wake_micros, remaining_ptr, &memory);
    trap.advance_after_ecall();
    trap.write_return(value);
}

// apply_wait_child_context_switch 是 RISC-V trap 处理 的辅助函数，负责 apply wait child context switch 相关的状态更新或结果计算。
pub(super) fn apply_wait_child_context_switch(
    trap: &mut RiscvUserTrapFrame,
    request: scheduler::SchedulerWaitChildRequest,
    next: scheduler::EdfTask,
    status_ptr: usize,
    rusage_ptr: usize,
) -> Result<(), SyscallError> {
    let plan = crate::kernel::scheduler::prepare_blocked_context_switch(request.pid(), next.pid())
        .map_err(map_blocked_context_switch_blocker)?;
    match super::context::switch_context(plan.request(), BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => Ok(()),
        ContextSwitchState::NotReady(blocker) => Err(map_context_switch_blocker(blocker)),
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => Err(SyscallError::NotSupported),
    }?;

    let runtime_switch = prepare_runtime_switch(request.pid(), next.pid())?;
    if let Err(error) =
        scheduler::commit_wait_child_context_switch(request, next.pid(), current_monotonic_micros())
    {
        return Err(map_scheduler_error(error));
    }

    enter_next_task_runtime(runtime_switch);
    single_enter_pid(next.pid());
    match super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            complete_wait_child_syscall(trap, request.selector(), status_ptr, rusage_ptr)
        }
        ContextSwitchState::NotReady(blocker) => {
            let _ = scheduler::rollback_wait_child_context_switch(
                request,
                next.pid(),
                current_monotonic_micros(),
            );
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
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
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            Err(SyscallError::NotSupported)
        }
    }
}

// apply_committed_wait_child_context_switch 是 RISC-V trap 处理 的辅助函数，负责 apply committed wait child context switch 相关的状态更新或结果计算。
pub(super) fn apply_committed_wait_child_context_switch(
    trap: &mut RiscvUserTrapFrame,
    request: scheduler::SchedulerWaitChildRequest,
    next: scheduler::EdfTask,
    status_ptr: usize,
    rusage_ptr: usize,
) -> Result<RiscvTrapAction, SyscallError> {
    let plan = crate::kernel::scheduler::prepare_blocked_context_switch(request.pid(), next.pid())
        .map_err(map_blocked_context_switch_blocker)?;
    match super::context::switch_context(plan.request(), BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => Ok(()),
        ContextSwitchState::NotReady(blocker) => Err(map_context_switch_blocker(blocker)),
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => Err(SyscallError::NotSupported),
    }?;

    let runtime_switch = prepare_runtime_switch(request.pid(), next.pid())?;
    scheduler::mark_task_running(next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;

    enter_next_task_runtime(runtime_switch);
    single_enter_pid(next.pid());
    match super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            match complete_wait_child_syscall(trap, request.selector(), status_ptr, rusage_ptr) {
                Ok(()) => Ok(RiscvTrapAction::ReturnToUser),
                Err(error) => Err(error),
            }
        }
        ContextSwitchState::NotReady(blocker) => {
            let _ = scheduler::mark_task_runnable(next.pid());
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            let _ = scheduler::mark_task_runnable(next.pid());
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            Err(SyscallError::NotSupported)
        }
    }
}

// apply_waitid_child_context_switch 是 RISC-V trap 处理 的辅助函数，负责 apply waitid child context switch 相关的状态更新或结果计算。
pub(super) fn apply_waitid_child_context_switch(
    trap: &mut RiscvUserTrapFrame,
    request: scheduler::SchedulerWaitChildRequest,
    next: scheduler::EdfTask,
    info_ptr: usize,
    rusage_ptr: usize,
    no_reap: bool,
) -> Result<(), SyscallError> {
    let plan = crate::kernel::scheduler::prepare_blocked_context_switch(request.pid(), next.pid())
        .map_err(map_blocked_context_switch_blocker)?;
    match super::context::switch_context(plan.request(), BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => Ok(()),
        ContextSwitchState::NotReady(blocker) => Err(map_context_switch_blocker(blocker)),
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => Err(SyscallError::NotSupported),
    }?;

    let runtime_switch = prepare_runtime_switch(request.pid(), next.pid())?;
    if let Err(error) =
        scheduler::commit_wait_child_context_switch(request, next.pid(), current_monotonic_micros())
    {
        return Err(map_scheduler_error(error));
    }

    enter_next_task_runtime(runtime_switch);
    single_enter_pid(next.pid());
    match super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            complete_waitid_child_syscall(trap, request.selector(), info_ptr, rusage_ptr, no_reap);
            Ok(())
        }
        ContextSwitchState::NotReady(blocker) => {
            let _ = scheduler::rollback_wait_child_context_switch(
                request,
                next.pid(),
                current_monotonic_micros(),
            );
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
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
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            Err(SyscallError::NotSupported)
        }
    }
}

// apply_committed_waitid_child_context_switch 是 RISC-V trap 处理 的辅助函数，负责 apply committed waitid child context switch 相关的状态更新或结果计算。
pub(super) fn apply_committed_waitid_child_context_switch(
    trap: &mut RiscvUserTrapFrame,
    request: scheduler::SchedulerWaitChildRequest,
    next: scheduler::EdfTask,
    info_ptr: usize,
    rusage_ptr: usize,
    no_reap: bool,
) -> Result<RiscvTrapAction, SyscallError> {
    let plan = crate::kernel::scheduler::prepare_blocked_context_switch(request.pid(), next.pid())
        .map_err(map_blocked_context_switch_blocker)?;
    match super::context::switch_context(plan.request(), BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => Ok(()),
        ContextSwitchState::NotReady(blocker) => Err(map_context_switch_blocker(blocker)),
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => Err(SyscallError::NotSupported),
    }?;

    let runtime_switch = prepare_runtime_switch(request.pid(), next.pid())?;
    scheduler::mark_task_running(next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;

    enter_next_task_runtime(runtime_switch);
    single_enter_pid(next.pid());
    match super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            complete_waitid_child_syscall(trap, request.selector(), info_ptr, rusage_ptr, no_reap);
            Ok(RiscvTrapAction::ReturnToUser)
        }
        ContextSwitchState::NotReady(blocker) => {
            let _ = scheduler::mark_task_runnable(next.pid());
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            let _ = scheduler::mark_task_runnable(next.pid());
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            Err(SyscallError::NotSupported)
        }
    }
}

// WaitCompletion 列出RISC-V trap 处理的互斥结果分支，match 时可以显式覆盖每种情况。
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

// apply_wait_channel_context_switch 是 RISC-V trap 处理 的辅助函数，负责 apply wait channel context switch 相关的状态更新或结果计算。
pub(super) fn apply_wait_channel_context_switch(
    trap: &mut RiscvUserTrapFrame,
    request: scheduler::SchedulerWaitChannelRequest,
    next: scheduler::EdfTask,
    completion: WaitCompletion,
) -> Result<RiscvTrapAction, SyscallError> {
    let plan = crate::kernel::scheduler::prepare_blocked_context_switch(request.pid(), next.pid())
        .map_err(map_blocked_context_switch_blocker)?;
    match super::context::switch_context(plan.request(), BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => Ok(()),
        ContextSwitchState::NotReady(blocker) => Err(map_context_switch_blocker(blocker)),
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => Err(SyscallError::NotSupported),
    }?;

    let runtime_switch = prepare_runtime_switch(request.pid(), next.pid())?;
    scheduler::commit_wait_channel_context_switch(request, next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;

    enter_next_task_runtime(runtime_switch);
    single_enter_pid(next.pid());
    match super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            complete_wait_channel_syscall(trap, request, completion)
        }
        ContextSwitchState::NotReady(blocker) => {
            let _ = scheduler::rollback_wait_channel_context_switch(
                request,
                next.pid(),
                current_monotonic_micros(),
            );
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            let _ = scheduler::rollback_wait_channel_context_switch(
                request,
                next.pid(),
                current_monotonic_micros(),
            );
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            Err(SyscallError::NotSupported)
        }
    }
}

// apply_committed_wait_channel_context_switch 是 RISC-V trap 处理 的辅助函数，负责 apply committed wait channel context switch 相关的状态更新或结果计算。
pub(super) fn apply_committed_wait_channel_context_switch(
    trap: &mut RiscvUserTrapFrame,
    request: scheduler::SchedulerWaitChannelRequest,
    next: scheduler::EdfTask,
    completion: WaitCompletion,
) -> Result<RiscvTrapAction, SyscallError> {
    let plan = crate::kernel::scheduler::prepare_blocked_context_switch(request.pid(), next.pid())
        .map_err(map_blocked_context_switch_blocker)?;
    match super::context::switch_context(plan.request(), BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => Ok(()),
        ContextSwitchState::NotReady(blocker) => Err(map_context_switch_blocker(blocker)),
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => Err(SyscallError::NotSupported),
    }?;

    let runtime_switch = prepare_runtime_switch(request.pid(), next.pid())?;
    scheduler::mark_task_running(next.pid(), current_monotonic_micros())
        .map_err(map_scheduler_error)?;

    enter_next_task_runtime(runtime_switch);
    single_enter_pid(next.pid());
    match super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            complete_wait_channel_syscall(trap, request, completion)
        }
        ContextSwitchState::NotReady(blocker) => {
            let _ = scheduler::mark_task_runnable(next.pid());
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            let _ = scheduler::mark_task_runnable(next.pid());
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(request.pid());
            Err(SyscallError::NotSupported)
        }
    }
}

// complete_wait_channel_syscall 是 RISC-V trap 处理 的辅助函数，负责 complete wait channel syscall 相关的状态更新或结果计算。
pub(super) fn complete_wait_channel_syscall(
    trap: &mut RiscvUserTrapFrame,
    request: scheduler::SchedulerWaitChannelRequest,
    completion: WaitCompletion,
) -> Result<RiscvTrapAction, SyscallError> {
    match completion {
        WaitCompletion::Syscall(frame) => {
            let wait_value =
                complete_fd_wait_after_wait(request.pid(), frame, request.wake_micros());
            if wait_value != 0 {
                trap.advance_after_ecall();
                trap.write_return(wait_value);
                return Ok(RiscvTrapAction::ReturnToUser);
            }
            Ok(retry_blocked_fd_syscall(trap, frame))
        }
        WaitCompletion::Poll { fds, nfds } => {
            Ok(complete_ppoll_wait_syscall(trap, request.pid(), fds, nfds))
        }
        WaitCompletion::Select {
            nfds,
            readfds,
            writefds,
            exceptfds,
        } => Ok(complete_pselect6_wait_syscall(
            trap,
            request.pid(),
            nfds,
            readfds,
            writefds,
            exceptfds,
        )),
        WaitCompletion::Epoll {
            epfd,
            events,
            maxevents,
        } => Ok(complete_epoll_wait_syscall(
            trap,
            request.pid(),
            epfd,
            events,
            maxevents,
        )),
        WaitCompletion::Signal {
            signal_set,
            info_ptr,
        } => Ok(complete_rt_sigtimedwait_wait_syscall(
            trap,
            request.pid(),
            signal_set,
            info_ptr,
            request.wake_micros(),
        )),
        WaitCompletion::SignalSuspend {
            signal_set,
            previous_mask,
        } => Ok(complete_rt_sigsuspend_wait_syscall(
            trap,
            request.pid(),
            signal_set,
            previous_mask,
        )),
        WaitCompletion::Futex => {
            complete_futex_wait_syscall(trap, request.pid(), request.wake_micros())?;
            Ok(RiscvTrapAction::ReturnToUser)
        }
    }
}

// 处理 retry blocked fd syscall 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn retry_blocked_fd_syscall(
    trap: &mut RiscvUserTrapFrame,
    frame: SyscallFrame,
) -> RiscvTrapAction {
    let memory = super::mmu::ActiveUserMemory;
    match dispatch_single_with_memory(frame, &memory) {
        SyscallOutcome::Return(value) => {
            trap.advance_after_ecall();
            trap.write_return(value);
            RiscvTrapAction::ReturnToUser
        }
        SyscallOutcome::Blocked(block) => consume_blocked_syscall(trap, block),
        SyscallOutcome::Exit(_)
        | SyscallOutcome::RemoteExit { .. }
        | SyscallOutcome::ReapedChild { .. }
        | SyscallOutcome::Fork(_)
        | SyscallOutcome::Exec(_)
        | SyscallOutcome::Yield(_)
        | SyscallOutcome::Reschedule { .. }
        | SyscallOutcome::SignalReturn => {
            reject_blocked_syscall(trap, SyscallError::NotSupported.errno())
        }
    }
}

// complete_ppoll_wait_syscall 是 RISC-V trap 处理 的辅助函数，负责 complete ppoll wait syscall 相关的状态更新或结果计算。
pub(super) fn complete_ppoll_wait_syscall(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    fds: usize,
    nfds: usize,
) -> RiscvTrapAction {
    let memory = super::mmu::ActiveUserMemory;
    let value = complete_ppoll_after_wait(pid, fds, nfds, &memory);
    trap.advance_after_ecall();
    trap.write_return(value);
    RiscvTrapAction::ReturnToUser
}

// complete_pselect6_wait_syscall 是 RISC-V trap 处理 的辅助函数，负责 complete pselect6 wait syscall 相关的状态更新或结果计算。
pub(super) fn complete_pselect6_wait_syscall(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    nfds: usize,
    readfds: usize,
    writefds: usize,
    exceptfds: usize,
) -> RiscvTrapAction {
    let memory = super::mmu::ActiveUserMemory;
    let value = complete_pselect6_after_wait(pid, nfds, readfds, writefds, exceptfds, &memory);
    trap.advance_after_ecall();
    trap.write_return(value);
    RiscvTrapAction::ReturnToUser
}

// complete_epoll_wait_syscall 是 RISC-V trap 处理 的辅助函数，负责 complete epoll wait syscall 相关的状态更新或结果计算。
pub(super) fn complete_epoll_wait_syscall(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    epfd: usize,
    events: usize,
    maxevents: usize,
) -> RiscvTrapAction {
    let memory = super::mmu::ActiveUserMemory;
    let value = complete_epoll_after_wait(pid, epfd, events, maxevents, &memory);
    trap.advance_after_ecall();
    trap.write_return(value);
    RiscvTrapAction::ReturnToUser
}

// complete_rt_sigtimedwait_wait_syscall 是 RISC-V trap 处理 的辅助函数，负责 complete rt sigtimedwait wait syscall 相关的状态更新或结果计算。
pub(super) fn complete_rt_sigtimedwait_wait_syscall(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    signal_set: usize,
    info_ptr: usize,
    wake_micros: usize,
) -> RiscvTrapAction {
    let memory = super::mmu::ActiveUserMemory;
    let value =
        complete_rt_sigtimedwait_after_wait(pid, signal_set, info_ptr, wake_micros, &memory);
    trap.advance_after_ecall();
    trap.write_return(value);
    RiscvTrapAction::ReturnToUser
}

// complete_rt_sigsuspend_wait_syscall 是 RISC-V trap 处理 的辅助函数，负责 complete rt sigsuspend wait syscall 相关的状态更新或结果计算。
pub(super) fn complete_rt_sigsuspend_wait_syscall(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    signal_set: usize,
    previous_mask: usize,
) -> RiscvTrapAction {
    let value = complete_rt_sigsuspend_after_wait(pid, signal_set, previous_mask);
    trap.advance_after_ecall();
    trap.write_return(value);
    RiscvTrapAction::ReturnToUser
}

// complete_futex_wait_syscall 是 RISC-V trap 处理 的辅助函数，负责 complete futex wait syscall 相关的状态更新或结果计算。
pub(super) fn complete_futex_wait_syscall(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    wake_micros: usize,
) -> Result<(), SyscallError> {
    let value = complete_futex_wait_after_wait(pid, wake_micros)?;
    trap.advance_after_ecall();
    trap.write_return(value);
    Ok(())
}

// complete_wait_child_syscall 是 RISC-V trap 处理 的辅助函数，负责 complete wait child syscall 相关的状态更新或结果计算。
pub(super) fn complete_wait_child_syscall(
    trap: &mut RiscvUserTrapFrame,
    selector: ChildWaitSelector,
    status_ptr: usize,
    rusage_ptr: usize,
) -> Result<(), SyscallError> {
    let memory = super::mmu::ActiveUserMemory;
    let reaped_pid = single_peek_exited_child(selector).map(|exit| exit.pid());
    let value = complete_wait4_after_wait(selector, status_ptr, rusage_ptr, &memory);
    if value > 0 {
        if let Some(pid) = reaped_pid {
            release_reaped_child_resources(pid);
        }
    }
    trap.advance_after_ecall();
    trap.write_return(value);
    Ok(())
}

// complete_waitid_child_syscall 是 RISC-V trap 处理 的辅助函数，负责 complete waitid child syscall 相关的状态更新或结果计算。
pub(super) fn complete_waitid_child_syscall(
    trap: &mut RiscvUserTrapFrame,
    selector: ChildWaitSelector,
    info_ptr: usize,
    rusage_ptr: usize,
    no_reap: bool,
) {
    let memory = super::mmu::ActiveUserMemory;
    let reaped_pid = if no_reap {
        None
    } else {
        single_peek_exited_child(selector).map(|exit| exit.pid())
    };
    let value = complete_waitid_after_wait(selector, info_ptr, rusage_ptr, no_reap, &memory);
    if value == 0 && !no_reap {
        if let Some(pid) = reaped_pid {
            release_reaped_child_resources(pid);
        }
    }
    trap.advance_after_ecall();
    trap.write_return(value);
}

// IdleWaitOutcome 列出RISC-V trap 处理的互斥结果分支，match 时可以显式覆盖每种情况。
pub(super) enum IdleWaitOutcome {
    CurrentRunnable,
    SwitchTo(scheduler::EdfTask),
}

// wait_for_task_runnable_or_next 是 RISC-V trap 处理 的辅助函数，负责 wait for task runnable or next 相关的状态更新或结果计算。
pub(super) fn wait_for_task_runnable_or_next(
    pid: crate::core::task::Pid,
) -> Result<IdleWaitOutcome, RiscvTrapBlocker> {
    loop {
        if scheduler::is_task_runnable(pid).map_err(|_| RiscvTrapBlocker::SchedulerStateLost)? {
            return Ok(IdleWaitOutcome::CurrentRunnable);
        }
        if let Some(next) = scheduler::peek_next_runnable_task() {
            return Ok(IdleWaitOutcome::SwitchTo(next));
        }
        match super::timer::poll_timer_interrupt() {
            Ok(_) => {}
            Err(_) => return Err(RiscvTrapBlocker::TimerRearmFailed),
        }
        if scheduler::is_task_runnable(pid).map_err(|_| RiscvTrapBlocker::SchedulerStateLost)? {
            return Ok(IdleWaitOutcome::CurrentRunnable);
        }
        if let Some(next) = scheduler::peek_next_runnable_task() {
            return Ok(IdleWaitOutcome::SwitchTo(next));
        }
        wait_for_interrupt();
    }
}

// reject_blocked_syscall 是 RISC-V trap 处理 的辅助函数，负责 reject blocked syscall 相关的状态更新或结果计算。
pub(super) fn reject_blocked_syscall(
    trap: &mut RiscvUserTrapFrame,
    errno: isize,
) -> RiscvTrapAction {
    trap.advance_after_ecall();
    trap.write_return(errno);
    RiscvTrapAction::ReturnToUser
}

// prepare_runtime_switch 是 RISC-V trap 处理 的辅助函数，负责 prepare runtime switch 相关的状态更新或结果计算。
pub(super) fn prepare_runtime_switch(
    current_pid: Pid,
    next_pid: Pid,
) -> Result<TaskRuntimeSwitch, SyscallError> {
    prepare_task_runtime_switch(current_pid, next_pid).map_err(map_task_runtime_error)
}

// 将 task runtime error 映射为调用方需要的错误码或状态。
pub(super) const fn map_task_runtime_error(error: TaskRuntimeError) -> SyscallError {
    match error {
        TaskRuntimeError::FileDescriptor(_) => SyscallError::Invalid,
        TaskRuntimeError::InvalidPid | TaskRuntimeError::NotRegistered => SyscallError::NoProcess,
        TaskRuntimeError::SlotFull => SyscallError::NoMemory,
    }
}

// 将 scheduler error 映射为调用方需要的错误码或状态。
pub(super) const fn map_scheduler_error(error: SchedulerError) -> SyscallError {
    match error {
        SchedulerError::AddressSpaceRootInvalid
        | SchedulerError::DeadlineOverflow
        | SchedulerError::InvalidDeadline
        | SchedulerError::KernelStackMissing
        | SchedulerError::KernelStackUnaligned
        | SchedulerError::SavedStackPointerSlotMissing
        | SchedulerError::SavedStackPointerSlotUnaligned => SyscallError::Invalid,
        SchedulerError::InvalidPid | SchedulerError::NotRegistered => SyscallError::NoProcess,
        SchedulerError::QueueFull => SyscallError::NoMemory,
        SchedulerError::NotRunning
        | SchedulerError::SameKernelStack
        | SchedulerError::SameSavedStackPointerSlot
        | SchedulerError::SameTask
        | SchedulerError::TaskContextMissing
        | SchedulerError::TaskExists
        | SchedulerError::TaskNotPrepared
        | SchedulerError::TaskPrepared
        | SchedulerError::TaskSleeping
        | SchedulerError::TaskWaiting => SyscallError::NotSupported,
    }
}

// 将 blocked context switch blocker 映射为调用方需要的错误码或状态。
pub(super) fn map_blocked_context_switch_blocker(
    blocker: crate::kernel::scheduler::BlockedContextSwitchBlocker,
) -> SyscallError {
    match blocker {
        crate::kernel::scheduler::BlockedContextSwitchBlocker::Scheduler(error) => {
            map_scheduler_error(error)
        }
        crate::kernel::scheduler::BlockedContextSwitchBlocker::Context(error) => {
            map_context_switch_blocker(error)
        }
    }
}

// 将 context switch blocker 映射为调用方需要的错误码或状态。
pub(super) const fn map_context_switch_blocker(blocker: ContextSwitchBlocker) -> SyscallError {
    match blocker {
        ContextSwitchBlocker::SavedStackPointerSlotMissing
        | ContextSwitchBlocker::SavedStackPointerSlotUnaligned
        | ContextSwitchBlocker::KernelStackMissing
        | ContextSwitchBlocker::KernelStackUnaligned => SyscallError::Invalid,
        ContextSwitchBlocker::SameSavedStackPointerSlot | ContextSwitchBlocker::SameKernelStack => {
            SyscallError::NotSupported
        }
    }
}

// wait_for_interrupt 是 RISC-V trap 处理 的辅助函数，负责 wait for interrupt 相关的状态更新或结果计算。
pub(super) fn wait_for_interrupt() {
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("wfi", options(nomem, nostack, preserves_flags));
    }

    #[cfg(not(target_arch = "riscv64"))]
    core::hint::spin_loop();
}
