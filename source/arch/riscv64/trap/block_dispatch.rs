use super::*;

// consume_blocked_syscall 是 RISC-V trap 处理 的辅助函数，负责 consume blocked syscall 相关的状态更新或结果计算。
pub(super) fn consume_blocked_syscall(
    trap: &mut RiscvUserTrapFrame,
    block: SyscallBlock,
) -> RiscvTrapAction {
    let previous_signal_mask = block.previous_single_signal_mask();
    let action = match block.reason() {
        SyscallBlockReason::SleepUntil {
            wake_micros,
            remaining_ptr,
        } => consume_sleep_block(trap, block.pid(), wake_micros, remaining_ptr),
        SyscallBlockReason::WaitChild {
            selector,
            status_ptr,
            rusage_ptr,
        } => consume_wait_child_block(trap, block.pid(), selector, status_ptr, rusage_ptr),
        SyscallBlockReason::WaitIdChild {
            selector,
            info_ptr,
            rusage_ptr,
            no_reap,
        } => consume_waitid_child_block(trap, block.pid(), selector, info_ptr, rusage_ptr, no_reap),
        SyscallBlockReason::FdWait {
            frame,
            channel,
            wake_micros,
        } => consume_fd_wait_block(trap, block.pid(), frame, channel, wake_micros),
        SyscallBlockReason::PollReadable {
            fds,
            nfds,
            channel,
            wake_micros,
        } => consume_poll_wait_block(trap, block.pid(), channel, fds, nfds, wake_micros),
        SyscallBlockReason::PollWritable {
            fds,
            nfds,
            channel,
            wake_micros,
        } => consume_poll_wait_block(trap, block.pid(), channel, fds, nfds, wake_micros),
        SyscallBlockReason::SelectReadable {
            nfds,
            readfds,
            writefds,
            exceptfds,
            channel,
            wake_micros,
        } => consume_select_wait_block(
            trap,
            block.pid(),
            channel,
            nfds,
            readfds,
            writefds,
            exceptfds,
            wake_micros,
        ),
        SyscallBlockReason::SelectWritable {
            nfds,
            readfds,
            writefds,
            exceptfds,
            channel,
            wake_micros,
        } => consume_select_wait_block(
            trap,
            block.pid(),
            channel,
            nfds,
            readfds,
            writefds,
            exceptfds,
            wake_micros,
        ),
        SyscallBlockReason::EpollWait {
            epfd,
            events,
            maxevents,
            channel,
            wake_micros,
        } => consume_epoll_wait_block(
            trap,
            block.pid(),
            channel,
            epfd,
            events,
            maxevents,
            wake_micros,
        ),
        SyscallBlockReason::FutexWait {
            futex_key,
            futex_bitset,
            wake_micros,
        } => consume_futex_wait_block(trap, block.pid(), futex_key, futex_bitset, wake_micros),
        SyscallBlockReason::SignalWait {
            signal_set,
            info_ptr,
            wake_micros,
        } => consume_signal_wait_block(trap, block.pid(), signal_set, info_ptr, wake_micros),
        SyscallBlockReason::SignalSuspend {
            signal_set,
            previous_mask,
        } => consume_signal_suspend_block(trap, block.pid(), signal_set, previous_mask),
    };
    if let Err(error) = restore_single_temporary_signal_mask(previous_signal_mask) {
        trap.write_return(error.errno());
    }
    action
}

// consume_sleep_block 是 RISC-V trap 处理 的辅助函数，负责 consume sleep block 相关的状态更新或结果计算。
fn consume_sleep_block(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    wake_micros: usize,
    remaining_ptr: usize,
) -> RiscvTrapAction {
    let request = scheduler::SchedulerSleepRequest::new(pid, wake_micros);
    let plan = match scheduler::plan_sleep_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return reject_blocked_syscall(trap, map_scheduler_error(error).errno()),
    };

    match plan {
        SleepBlockPlan::IdleUntilWake(request) => {
            if let Err(error) = scheduler::commit_sleep_block(request) {
                return reject_blocked_syscall(trap, map_scheduler_error(error).errno());
            }
            match wait_for_task_runnable_or_next(pid) {
                Ok(IdleWaitOutcome::CurrentRunnable) => {
                    let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                    complete_sleep_syscall(trap, pid, wake_micros, remaining_ptr);
                    RiscvTrapAction::ReturnToUser
                }
                Ok(IdleWaitOutcome::SwitchTo(next)) => {
                    match apply_committed_sleep_context_switch(trap, request, next, remaining_ptr) {
                        Ok(()) => RiscvTrapAction::ReturnToUser,
                        Err(error) => {
                            let _ = scheduler::wake_task(pid);
                            let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                            reject_blocked_syscall(trap, error.errno())
                        }
                    }
                }
                Err(_) => {
                    let _ = scheduler::wake_task(pid);
                    let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                    reject_blocked_syscall(trap, SyscallError::NotSupported.errno())
                }
            }
        }
        SleepBlockPlan::ContextSwitchRequired { request, next } => {
            match apply_sleep_context_switch(trap, request, next, remaining_ptr) {
                Ok(()) => RiscvTrapAction::ReturnToUser,
                Err(error) => reject_blocked_syscall(trap, error.errno()),
            }
        }
    }
}

// consume_wait_child_block 是 RISC-V trap 处理 的辅助函数，负责 consume wait child block 相关的状态更新或结果计算。
fn consume_wait_child_block(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    selector: ChildWaitSelector,
    status_ptr: usize,
    rusage_ptr: usize,
) -> RiscvTrapAction {
    let request = scheduler::SchedulerWaitChildRequest::new(pid, selector);
    let plan = match scheduler::plan_wait_child_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return reject_blocked_syscall(trap, map_scheduler_error(error).errno()),
    };

    match plan {
        scheduler::WaitChildBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_child_block(request) {
                return reject_blocked_syscall(trap, map_scheduler_error(error).errno());
            }
            match wait_for_task_runnable_or_next(pid) {
                Ok(IdleWaitOutcome::CurrentRunnable) => {
                    let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                    match complete_wait_child_syscall(trap, selector, status_ptr, rusage_ptr) {
                        Ok(()) => RiscvTrapAction::ReturnToUser,
                        Err(error) => reject_blocked_syscall(trap, error.errno()),
                    }
                }
                Ok(IdleWaitOutcome::SwitchTo(next)) => {
                    match apply_committed_wait_child_context_switch(
                        trap, request, next, status_ptr, rusage_ptr,
                    ) {
                        Ok(action) => action,
                        Err(error) => {
                            let _ = scheduler::wake_task(pid);
                            let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                            reject_blocked_syscall(trap, error.errno())
                        }
                    }
                }
                Err(_) => {
                    let _ = scheduler::wake_task(pid);
                    let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                    reject_blocked_syscall(trap, SyscallError::NotSupported.errno())
                }
            }
        }
        scheduler::WaitChildBlockPlan::ContextSwitchRequired { request, next } => {
            match apply_wait_child_context_switch(trap, request, next, status_ptr, rusage_ptr) {
                Ok(()) => RiscvTrapAction::ReturnToUser,
                Err(error) => reject_blocked_syscall(trap, error.errno()),
            }
        }
    }
}

// consume_waitid_child_block 是 RISC-V trap 处理 的辅助函数，负责 consume waitid child block 相关的状态更新或结果计算。
fn consume_waitid_child_block(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    selector: ChildWaitSelector,
    info_ptr: usize,
    rusage_ptr: usize,
    no_reap: bool,
) -> RiscvTrapAction {
    let request = scheduler::SchedulerWaitChildRequest::new(pid, selector);
    let plan = match scheduler::plan_wait_child_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return reject_blocked_syscall(trap, map_scheduler_error(error).errno()),
    };

    match plan {
        scheduler::WaitChildBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_child_block(request) {
                return reject_blocked_syscall(trap, map_scheduler_error(error).errno());
            }
            match wait_for_task_runnable_or_next(pid) {
                Ok(IdleWaitOutcome::CurrentRunnable) => {
                    let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                    complete_waitid_child_syscall(trap, selector, info_ptr, rusage_ptr, no_reap);
                    RiscvTrapAction::ReturnToUser
                }
                Ok(IdleWaitOutcome::SwitchTo(next)) => {
                    match apply_committed_waitid_child_context_switch(
                        trap, request, next, info_ptr, rusage_ptr, no_reap,
                    ) {
                        Ok(action) => action,
                        Err(error) => {
                            let _ = scheduler::wake_task(pid);
                            let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                            reject_blocked_syscall(trap, error.errno())
                        }
                    }
                }
                Err(_) => {
                    let _ = scheduler::wake_task(pid);
                    let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                    reject_blocked_syscall(trap, SyscallError::NotSupported.errno())
                }
            }
        }
        scheduler::WaitChildBlockPlan::ContextSwitchRequired { request, next } => {
            match apply_waitid_child_context_switch(
                trap, request, next, info_ptr, rusage_ptr, no_reap,
            ) {
                Ok(()) => RiscvTrapAction::ReturnToUser,
                Err(error) => reject_blocked_syscall(trap, error.errno()),
            }
        }
    }
}

// complete_committed_wait_channel_idle 是 RISC-V trap 处理 的辅助函数，负责 complete committed wait channel idle 相关的状态更新或结果计算。
fn complete_committed_wait_channel_idle(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    request: scheduler::SchedulerWaitChannelRequest,
    completion: WaitCompletion,
) -> RiscvTrapAction {
    match wait_for_task_runnable_or_next(pid) {
        Ok(IdleWaitOutcome::CurrentRunnable) => {
            let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
            match complete_wait_channel_syscall(trap, request, completion) {
                Ok(action) => action,
                Err(error) => reject_blocked_syscall(trap, error.errno()),
            }
        }
        Ok(IdleWaitOutcome::SwitchTo(next)) => {
            match apply_committed_wait_channel_context_switch(trap, request, next, completion) {
                Ok(action) => action,
                Err(error) => {
                    let _ = scheduler::wake_task(pid);
                    let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                    reject_blocked_syscall(trap, error.errno())
                }
            }
        }
        Err(_) => {
            let _ = scheduler::wake_task(pid);
            let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
            reject_blocked_syscall(trap, SyscallError::NotSupported.errno())
        }
    }
}

// 处理 consume fd wait block 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn consume_fd_wait_block(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    frame: SyscallFrame,
    channel: scheduler::WaitChannel,
    wake_micros: usize,
) -> RiscvTrapAction {
    let request = if wake_micros == 0 {
        scheduler::SchedulerWaitChannelRequest::new(pid, channel)
    } else {
        scheduler::SchedulerWaitChannelRequest::until(pid, channel, wake_micros)
    };
    let plan = match scheduler::plan_wait_channel_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return reject_blocked_syscall(trap, map_scheduler_error(error).errno()),
    };

    match plan {
        scheduler::WaitChannelBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_channel_block(request) {
                return reject_blocked_syscall(trap, map_scheduler_error(error).errno());
            }
            complete_committed_wait_channel_idle(trap, pid, request, WaitCompletion::Syscall(frame))
        }
        scheduler::WaitChannelBlockPlan::ContextSwitchRequired { request, next } => {
            match apply_wait_channel_context_switch(
                trap,
                request,
                next,
                WaitCompletion::Syscall(frame),
            ) {
                Ok(action) => action,
                Err(error) => reject_blocked_syscall(trap, error.errno()),
            }
        }
    }
}

// consume_poll_wait_block 是 RISC-V trap 处理 的辅助函数，负责 consume poll wait block 相关的状态更新或结果计算。
fn consume_poll_wait_block(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    channel: scheduler::WaitChannel,
    fds: usize,
    nfds: usize,
    wake_micros: usize,
) -> RiscvTrapAction {
    let request = if wake_micros == 0 {
        scheduler::SchedulerWaitChannelRequest::new(pid, channel)
    } else {
        scheduler::SchedulerWaitChannelRequest::until(pid, channel, wake_micros)
    };
    let plan = match scheduler::plan_wait_channel_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return reject_blocked_syscall(trap, map_scheduler_error(error).errno()),
    };

    match plan {
        scheduler::WaitChannelBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_channel_block(request) {
                return reject_blocked_syscall(trap, map_scheduler_error(error).errno());
            }
            complete_committed_wait_channel_idle(
                trap,
                pid,
                request,
                WaitCompletion::Poll { fds, nfds },
            )
        }
        scheduler::WaitChannelBlockPlan::ContextSwitchRequired { request, next } => {
            match apply_wait_channel_context_switch(
                trap,
                request,
                next,
                WaitCompletion::Poll { fds, nfds },
            ) {
                Ok(action) => action,
                Err(error) => reject_blocked_syscall(trap, error.errno()),
            }
        }
    }
}

// consume_select_wait_block 是 RISC-V trap 处理 的辅助函数，负责 consume select wait block 相关的状态更新或结果计算。
fn consume_select_wait_block(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    channel: scheduler::WaitChannel,
    nfds: usize,
    readfds: usize,
    writefds: usize,
    exceptfds: usize,
    wake_micros: usize,
) -> RiscvTrapAction {
    let request = if wake_micros == 0 {
        scheduler::SchedulerWaitChannelRequest::new(pid, channel)
    } else {
        scheduler::SchedulerWaitChannelRequest::until(pid, channel, wake_micros)
    };
    let plan = match scheduler::plan_wait_channel_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return reject_blocked_syscall(trap, map_scheduler_error(error).errno()),
    };

    match plan {
        scheduler::WaitChannelBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_channel_block(request) {
                return reject_blocked_syscall(trap, map_scheduler_error(error).errno());
            }
            complete_committed_wait_channel_idle(
                trap,
                pid,
                request,
                WaitCompletion::Select {
                    nfds,
                    readfds,
                    writefds,
                    exceptfds,
                },
            )
        }
        scheduler::WaitChannelBlockPlan::ContextSwitchRequired { request, next } => {
            match apply_wait_channel_context_switch(
                trap,
                request,
                next,
                WaitCompletion::Select {
                    nfds,
                    readfds,
                    writefds,
                    exceptfds,
                },
            ) {
                Ok(action) => action,
                Err(error) => reject_blocked_syscall(trap, error.errno()),
            }
        }
    }
}

// consume_epoll_wait_block 是 RISC-V trap 处理 的辅助函数，负责 consume epoll wait block 相关的状态更新或结果计算。
fn consume_epoll_wait_block(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    channel: scheduler::WaitChannel,
    epfd: usize,
    events: usize,
    maxevents: usize,
    wake_micros: usize,
) -> RiscvTrapAction {
    let request = if wake_micros == 0 {
        scheduler::SchedulerWaitChannelRequest::new(pid, channel)
    } else {
        scheduler::SchedulerWaitChannelRequest::until(pid, channel, wake_micros)
    };
    let plan = match scheduler::plan_wait_channel_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return reject_blocked_syscall(trap, map_scheduler_error(error).errno()),
    };

    match plan {
        scheduler::WaitChannelBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_channel_block(request) {
                return reject_blocked_syscall(trap, map_scheduler_error(error).errno());
            }
            complete_committed_wait_channel_idle(
                trap,
                pid,
                request,
                WaitCompletion::Epoll {
                    epfd,
                    events,
                    maxevents,
                },
            )
        }
        scheduler::WaitChannelBlockPlan::ContextSwitchRequired { request, next } => {
            match apply_wait_channel_context_switch(
                trap,
                request,
                next,
                WaitCompletion::Epoll {
                    epfd,
                    events,
                    maxevents,
                },
            ) {
                Ok(action) => action,
                Err(error) => reject_blocked_syscall(trap, error.errno()),
            }
        }
    }
}

// 维护 consume signal wait block 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn consume_signal_wait_block(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    signal_set: usize,
    info_ptr: usize,
    wake_micros: usize,
) -> RiscvTrapAction {
    let channel = scheduler::WaitChannel::signal(pid);
    let request = if wake_micros == 0 {
        scheduler::SchedulerWaitChannelRequest::new(pid, channel)
    } else {
        scheduler::SchedulerWaitChannelRequest::until(pid, channel, wake_micros)
    };
    let plan = match scheduler::plan_wait_channel_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return reject_blocked_syscall(trap, map_scheduler_error(error).errno()),
    };

    match plan {
        scheduler::WaitChannelBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_channel_block(request) {
                return reject_blocked_syscall(trap, map_scheduler_error(error).errno());
            }
            complete_committed_wait_channel_idle(
                trap,
                pid,
                request,
                WaitCompletion::Signal {
                    signal_set,
                    info_ptr,
                },
            )
        }
        scheduler::WaitChannelBlockPlan::ContextSwitchRequired { request, next } => {
            match apply_wait_channel_context_switch(
                trap,
                request,
                next,
                WaitCompletion::Signal {
                    signal_set,
                    info_ptr,
                },
            ) {
                Ok(action) => action,
                Err(error) => reject_blocked_syscall(trap, error.errno()),
            }
        }
    }
}

// 维护 consume signal suspend block 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn consume_signal_suspend_block(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    signal_set: usize,
    previous_mask: usize,
) -> RiscvTrapAction {
    let channel = scheduler::WaitChannel::signal(pid);
    let request = scheduler::SchedulerWaitChannelRequest::new(pid, channel);
    let plan = match scheduler::plan_wait_channel_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return reject_blocked_syscall(trap, map_scheduler_error(error).errno()),
    };

    match plan {
        scheduler::WaitChannelBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_channel_block(request) {
                return reject_blocked_syscall(trap, map_scheduler_error(error).errno());
            }
            complete_committed_wait_channel_idle(
                trap,
                pid,
                request,
                WaitCompletion::SignalSuspend {
                    signal_set,
                    previous_mask,
                },
            )
        }
        scheduler::WaitChannelBlockPlan::ContextSwitchRequired { request, next } => {
            match apply_wait_channel_context_switch(
                trap,
                request,
                next,
                WaitCompletion::SignalSuspend {
                    signal_set,
                    previous_mask,
                },
            ) {
                Ok(action) => action,
                Err(error) => reject_blocked_syscall(trap, error.errno()),
            }
        }
    }
}

// consume_futex_wait_block 是 RISC-V trap 处理 的辅助函数，负责 consume futex wait block 相关的状态更新或结果计算。
fn consume_futex_wait_block(
    trap: &mut RiscvUserTrapFrame,
    pid: crate::core::task::Pid,
    futex_key: usize,
    futex_bitset: usize,
    wake_micros: usize,
) -> RiscvTrapAction {
    let channel = scheduler::WaitChannel::futex_bitset(futex_key, futex_bitset);
    let request = if wake_micros == 0 {
        scheduler::SchedulerWaitChannelRequest::new(pid, channel)
    } else {
        scheduler::SchedulerWaitChannelRequest::until(pid, channel, wake_micros)
    };
    let plan = match scheduler::plan_wait_channel_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return reject_blocked_syscall(trap, map_scheduler_error(error).errno()),
    };

    match plan {
        scheduler::WaitChannelBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_channel_block(request) {
                return reject_blocked_syscall(trap, map_scheduler_error(error).errno());
            }
            complete_committed_wait_channel_idle(trap, pid, request, WaitCompletion::Futex)
        }
        scheduler::WaitChannelBlockPlan::ContextSwitchRequired { request, next } => {
            match apply_wait_channel_context_switch(trap, request, next, WaitCompletion::Futex) {
                Ok(action) => action,
                Err(error) => reject_blocked_syscall(trap, error.errno()),
            }
        }
    }
}
