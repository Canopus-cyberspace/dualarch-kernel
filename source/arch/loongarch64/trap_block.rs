//! LoongArch blocked-syscall scheduling and retry slow path.

use crate::arch::contract::{BoundaryMode, ContextSwitchBlocker, ContextSwitchState};
use crate::core::scheduler::{self, SchedulerError, SleepBlockPlan};
use crate::core::syscall::{
    complete_fd_wait_after_wait, complete_futex_wait_after_wait, complete_sleep_after_wait,
    complete_wait4_after_wait, complete_waitid_after_wait, restore_single_temporary_signal_mask,
    SyscallBlock, SyscallBlockReason, SyscallError, SyscallFrame, SyscallOutcome,
};
use crate::core::task::{single_enter_pid, single_peek_exited_child, ChildWaitSelector, Pid};
use crate::core::time::current_monotonic_micros;
use crate::kernel::syscall_runtime::{
    complete_epoll_after_wait, complete_ppoll_after_wait, complete_pselect6_after_wait,
    complete_rt_sigsuspend_after_wait, complete_rt_sigtimedwait_after_wait,
    dispatch_single_with_memory, enter_next_task_runtime, prepare_task_runtime_switch,
    restore_current_task_runtime, TaskRuntimeError, TaskRuntimeSwitch,
};

use super::trap::{release_reaped_child_resources, LoongArchTrapFrame};

// 引入 switch 子模块，将switch 相关逻辑从当前入口拆开。
mod switch;

use self::switch::{
    apply_committed_sleep_context_switch, apply_committed_wait_channel_context_switch,
    apply_committed_wait_child_context_switch, apply_committed_waitid_child_context_switch,
    apply_sleep_context_switch, apply_wait_channel_context_switch, apply_wait_child_context_switch,
    apply_waitid_child_context_switch, complete_wait_channel_syscall, WaitCompletion,
};

// consume_blocked_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 consume blocked syscall 相关的状态更新或结果计算。
pub(super) fn consume_blocked_syscall(trap: &mut LoongArchTrapFrame, block: SyscallBlock) {
    let previous_signal_mask = block.previous_single_signal_mask();
    match block.reason() {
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
    }
    if let Err(error) = restore_single_temporary_signal_mask(previous_signal_mask) {
        trap.write_return(error.errno());
    }
}

// consume_sleep_block 是 LoongArch64 trap 处理 的辅助函数，负责 consume sleep block 相关的状态更新或结果计算。
fn consume_sleep_block(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    wake_micros: usize,
    remaining_ptr: usize,
) {
    let request = scheduler::SchedulerSleepRequest::new(pid, wake_micros);
    let plan = match scheduler::plan_sleep_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return return_syscall(trap, map_scheduler_error(error).errno()),
    };
    match plan {
        SleepBlockPlan::IdleUntilWake(request) => {
            if let Err(error) = scheduler::commit_sleep_block(request) {
                return return_syscall(trap, map_scheduler_error(error).errno());
            }
            match wait_for_task_runnable_or_next(pid) {
                Ok(IdleWaitOutcome::CurrentRunnable) => {
                    let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                    complete_sleep_syscall(trap, pid, wake_micros, remaining_ptr);
                }
                Ok(IdleWaitOutcome::SwitchTo(next)) => {
                    if let Err(error) =
                        apply_committed_sleep_context_switch(trap, request, next, remaining_ptr)
                    {
                        let _ = scheduler::wake_task(pid);
                        let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                        return_syscall(trap, error.errno());
                    }
                }
                Err(_) => {
                    let _ = scheduler::wake_task(pid);
                    let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                    return_syscall(trap, SyscallError::NotSupported.errno());
                }
            }
        }
        SleepBlockPlan::ContextSwitchRequired { request, next } => {
            if let Err(error) = apply_sleep_context_switch(trap, request, next, remaining_ptr) {
                return_syscall(trap, error.errno());
            }
        }
    }
}

// complete_sleep_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 complete sleep syscall 相关的状态更新或结果计算。
fn complete_sleep_syscall(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    wake_micros: usize,
    remaining_ptr: usize,
) {
    let memory = super::mmu::ActiveUserMemory;
    let value = complete_sleep_after_wait(pid, wake_micros, remaining_ptr, &memory);
    return_syscall(trap, value);
}

// consume_wait_child_block 是 LoongArch64 trap 处理 的辅助函数，负责 consume wait child block 相关的状态更新或结果计算。
fn consume_wait_child_block(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    selector: ChildWaitSelector,
    status_ptr: usize,
    rusage_ptr: usize,
) {
    let request = scheduler::SchedulerWaitChildRequest::new(pid, selector);
    let plan = match scheduler::plan_wait_child_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return return_syscall(trap, map_scheduler_error(error).errno()),
    };
    match plan {
        scheduler::WaitChildBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_child_block(request) {
                return return_syscall(trap, map_scheduler_error(error).errno());
            }
            match wait_for_task_runnable_or_next(pid) {
                Ok(IdleWaitOutcome::CurrentRunnable) => {
                    let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                    if let Err(error) =
                        complete_wait_child_syscall(trap, selector, status_ptr, rusage_ptr)
                    {
                        return_syscall(trap, error.errno());
                    }
                }
                Ok(IdleWaitOutcome::SwitchTo(next)) => {
                    if let Err(error) = apply_committed_wait_child_context_switch(
                        trap, request, next, status_ptr, rusage_ptr,
                    ) {
                        let _ = scheduler::wake_task(pid);
                        let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                        return_syscall(trap, error.errno());
                    }
                }
                Err(_) => {
                    let _ = scheduler::wake_task(pid);
                    let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                    return_syscall(trap, SyscallError::NotSupported.errno());
                }
            }
        }
        scheduler::WaitChildBlockPlan::ContextSwitchRequired { request, next } => {
            if let Err(error) =
                apply_wait_child_context_switch(trap, request, next, status_ptr, rusage_ptr)
            {
                return_syscall(trap, error.errno());
            }
        }
    }
}

// consume_waitid_child_block 是 LoongArch64 trap 处理 的辅助函数，负责 consume waitid child block 相关的状态更新或结果计算。
fn consume_waitid_child_block(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    selector: ChildWaitSelector,
    info_ptr: usize,
    rusage_ptr: usize,
    no_reap: bool,
) {
    let request = scheduler::SchedulerWaitChildRequest::new(pid, selector);
    let plan = match scheduler::plan_wait_child_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return return_syscall(trap, map_scheduler_error(error).errno()),
    };
    match plan {
        scheduler::WaitChildBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_child_block(request) {
                return return_syscall(trap, map_scheduler_error(error).errno());
            }
            match wait_for_task_runnable_or_next(pid) {
                Ok(IdleWaitOutcome::CurrentRunnable) => {
                    let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                    complete_waitid_child_syscall(trap, selector, info_ptr, rusage_ptr, no_reap);
                }
                Ok(IdleWaitOutcome::SwitchTo(next)) => {
                    if let Err(error) = apply_committed_waitid_child_context_switch(
                        trap, request, next, info_ptr, rusage_ptr, no_reap,
                    ) {
                        let _ = scheduler::wake_task(pid);
                        let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                        return_syscall(trap, error.errno());
                    }
                }
                Err(_) => {
                    let _ = scheduler::wake_task(pid);
                    let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                    return_syscall(trap, SyscallError::NotSupported.errno());
                }
            }
        }
        scheduler::WaitChildBlockPlan::ContextSwitchRequired { request, next } => {
            if let Err(error) = apply_waitid_child_context_switch(
                trap, request, next, info_ptr, rusage_ptr, no_reap,
            ) {
                return_syscall(trap, error.errno());
            }
        }
    }
}

// complete_committed_wait_channel_idle 是 LoongArch64 trap 处理 的辅助函数，负责 complete committed wait channel idle 相关的状态更新或结果计算。
fn complete_committed_wait_channel_idle(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    request: scheduler::SchedulerWaitChannelRequest,
    completion: WaitCompletion,
) {
    match wait_for_task_runnable_or_next(pid) {
        Ok(IdleWaitOutcome::CurrentRunnable) => {
            let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
            if let Err(error) = complete_wait_channel_syscall(trap, request, completion) {
                return_syscall(trap, error.errno());
            }
        }
        Ok(IdleWaitOutcome::SwitchTo(next)) => {
            if let Err(error) =
                apply_committed_wait_channel_context_switch(trap, request, next, completion)
            {
                let _ = scheduler::wake_task(pid);
                let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
                return_syscall(trap, error.errno());
            }
        }
        Err(_) => {
            let _ = scheduler::wake_task(pid);
            let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
            return_syscall(trap, SyscallError::NotSupported.errno());
        }
    }
}

// 处理 consume fd wait block 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn consume_fd_wait_block(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    frame: SyscallFrame,
    channel: scheduler::WaitChannel,
    wake_micros: usize,
) {
    let request = if wake_micros == 0 {
        scheduler::SchedulerWaitChannelRequest::new(pid, channel)
    } else {
        scheduler::SchedulerWaitChannelRequest::until(pid, channel, wake_micros)
    };
    let plan = match scheduler::plan_wait_channel_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return return_syscall(trap, map_scheduler_error(error).errno()),
    };
    match plan {
        scheduler::WaitChannelBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_channel_block(request) {
                return return_syscall(trap, map_scheduler_error(error).errno());
            }
            complete_committed_wait_channel_idle(
                trap,
                pid,
                request,
                WaitCompletion::Syscall(frame),
            );
        }
        scheduler::WaitChannelBlockPlan::ContextSwitchRequired { request, next } => {
            let completion = WaitCompletion::Syscall(frame);
            if let Err(error) = apply_wait_channel_context_switch(trap, request, next, completion) {
                return_syscall(trap, error.errno());
            }
        }
    }
}

// consume_poll_wait_block 是 LoongArch64 trap 处理 的辅助函数，负责 consume poll wait block 相关的状态更新或结果计算。
fn consume_poll_wait_block(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    channel: scheduler::WaitChannel,
    fds: usize,
    nfds: usize,
    wake_micros: usize,
) {
    let request = if wake_micros == 0 {
        scheduler::SchedulerWaitChannelRequest::new(pid, channel)
    } else {
        scheduler::SchedulerWaitChannelRequest::until(pid, channel, wake_micros)
    };
    let plan = match scheduler::plan_wait_channel_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return return_syscall(trap, map_scheduler_error(error).errno()),
    };
    match plan {
        scheduler::WaitChannelBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_channel_block(request) {
                return return_syscall(trap, map_scheduler_error(error).errno());
            }
            complete_committed_wait_channel_idle(
                trap,
                pid,
                request,
                WaitCompletion::Poll { fds, nfds },
            );
        }
        scheduler::WaitChannelBlockPlan::ContextSwitchRequired { request, next } => {
            if let Err(error) = apply_wait_channel_context_switch(
                trap,
                request,
                next,
                WaitCompletion::Poll { fds, nfds },
            ) {
                return_syscall(trap, error.errno());
            }
        }
    }
}

// consume_select_wait_block 是 LoongArch64 trap 处理 的辅助函数，负责 consume select wait block 相关的状态更新或结果计算。
fn consume_select_wait_block(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    channel: scheduler::WaitChannel,
    nfds: usize,
    readfds: usize,
    writefds: usize,
    exceptfds: usize,
    wake_micros: usize,
) {
    let request = if wake_micros == 0 {
        scheduler::SchedulerWaitChannelRequest::new(pid, channel)
    } else {
        scheduler::SchedulerWaitChannelRequest::until(pid, channel, wake_micros)
    };
    let plan = match scheduler::plan_wait_channel_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return return_syscall(trap, map_scheduler_error(error).errno()),
    };
    match plan {
        scheduler::WaitChannelBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_channel_block(request) {
                return return_syscall(trap, map_scheduler_error(error).errno());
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
            );
        }
        scheduler::WaitChannelBlockPlan::ContextSwitchRequired { request, next } => {
            if let Err(error) = apply_wait_channel_context_switch(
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
                return_syscall(trap, error.errno());
            }
        }
    }
}

// consume_epoll_wait_block 是 LoongArch64 trap 处理 的辅助函数，负责 consume epoll wait block 相关的状态更新或结果计算。
fn consume_epoll_wait_block(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    channel: scheduler::WaitChannel,
    epfd: usize,
    events: usize,
    maxevents: usize,
    wake_micros: usize,
) {
    let request = if wake_micros == 0 {
        scheduler::SchedulerWaitChannelRequest::new(pid, channel)
    } else {
        scheduler::SchedulerWaitChannelRequest::until(pid, channel, wake_micros)
    };
    let plan = match scheduler::plan_wait_channel_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return return_syscall(trap, map_scheduler_error(error).errno()),
    };
    match plan {
        scheduler::WaitChannelBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_channel_block(request) {
                return return_syscall(trap, map_scheduler_error(error).errno());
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
            );
        }
        scheduler::WaitChannelBlockPlan::ContextSwitchRequired { request, next } => {
            if let Err(error) = apply_wait_channel_context_switch(
                trap,
                request,
                next,
                WaitCompletion::Epoll {
                    epfd,
                    events,
                    maxevents,
                },
            ) {
                return_syscall(trap, error.errno());
            }
        }
    }
}

// 维护 consume signal wait block 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn consume_signal_wait_block(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    signal_set: usize,
    info_ptr: usize,
    wake_micros: usize,
) {
    let channel = scheduler::WaitChannel::signal(pid);
    let request = if wake_micros == 0 {
        scheduler::SchedulerWaitChannelRequest::new(pid, channel)
    } else {
        scheduler::SchedulerWaitChannelRequest::until(pid, channel, wake_micros)
    };
    let plan = match scheduler::plan_wait_channel_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return return_syscall(trap, map_scheduler_error(error).errno()),
    };
    match plan {
        scheduler::WaitChannelBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_channel_block(request) {
                return return_syscall(trap, map_scheduler_error(error).errno());
            }
            complete_committed_wait_channel_idle(
                trap,
                pid,
                request,
                WaitCompletion::Signal {
                    signal_set,
                    info_ptr,
                },
            );
        }
        scheduler::WaitChannelBlockPlan::ContextSwitchRequired { request, next } => {
            if let Err(error) = apply_wait_channel_context_switch(
                trap,
                request,
                next,
                WaitCompletion::Signal {
                    signal_set,
                    info_ptr,
                },
            ) {
                return_syscall(trap, error.errno());
            }
        }
    }
}

// 维护 consume signal suspend block 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn consume_signal_suspend_block(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    signal_set: usize,
    previous_mask: usize,
) {
    let channel = scheduler::WaitChannel::signal(pid);
    let request = scheduler::SchedulerWaitChannelRequest::new(pid, channel);
    let plan = match scheduler::plan_wait_channel_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return return_syscall(trap, map_scheduler_error(error).errno()),
    };
    match plan {
        scheduler::WaitChannelBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_channel_block(request) {
                return return_syscall(trap, map_scheduler_error(error).errno());
            }
            complete_committed_wait_channel_idle(
                trap,
                pid,
                request,
                WaitCompletion::SignalSuspend {
                    signal_set,
                    previous_mask,
                },
            );
        }
        scheduler::WaitChannelBlockPlan::ContextSwitchRequired { request, next } => {
            if let Err(error) = apply_wait_channel_context_switch(
                trap,
                request,
                next,
                WaitCompletion::SignalSuspend {
                    signal_set,
                    previous_mask,
                },
            ) {
                return_syscall(trap, error.errno());
            }
        }
    }
}

// consume_futex_wait_block 是 LoongArch64 trap 处理 的辅助函数，负责 consume futex wait block 相关的状态更新或结果计算。
fn consume_futex_wait_block(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    futex_key: usize,
    futex_bitset: usize,
    wake_micros: usize,
) {
    let channel = scheduler::WaitChannel::futex_bitset(futex_key, futex_bitset);
    let request = if wake_micros == 0 {
        scheduler::SchedulerWaitChannelRequest::new(pid, channel)
    } else {
        scheduler::SchedulerWaitChannelRequest::until(pid, channel, wake_micros)
    };
    let plan = match scheduler::plan_wait_channel_block(request, current_monotonic_micros()) {
        Ok(plan) => plan,
        Err(error) => return return_syscall(trap, map_scheduler_error(error).errno()),
    };
    match plan {
        scheduler::WaitChannelBlockPlan::NoRunnable(request) => {
            if let Err(error) = scheduler::commit_wait_channel_block(request) {
                return return_syscall(trap, map_scheduler_error(error).errno());
            }
            complete_committed_wait_channel_idle(trap, pid, request, WaitCompletion::Futex);
        }
        scheduler::WaitChannelBlockPlan::ContextSwitchRequired { request, next } => {
            if let Err(error) =
                apply_wait_channel_context_switch(trap, request, next, WaitCompletion::Futex)
            {
                return_syscall(trap, error.errno());
            }
        }
    }
}

// 处理 retry blocked fd syscall 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn retry_blocked_fd_syscall(trap: &mut LoongArchTrapFrame, frame: SyscallFrame) {
    let memory = super::mmu::ActiveUserMemory;
    match dispatch_single_with_memory(frame, &memory) {
        SyscallOutcome::Return(value) => return_syscall(trap, value),
        SyscallOutcome::Blocked(block) => consume_blocked_syscall(trap, block),
        SyscallOutcome::Exit(_)
        | SyscallOutcome::RemoteExit { .. }
        | SyscallOutcome::ReapedChild { .. }
        | SyscallOutcome::Fork(_)
        | SyscallOutcome::Exec(_)
        | SyscallOutcome::Yield(_)
        | SyscallOutcome::Reschedule { .. }
        | SyscallOutcome::SignalReturn => return_syscall(trap, SyscallError::NotSupported.errno()),
    }
}

// complete_ppoll_wait_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 complete ppoll wait syscall 相关的状态更新或结果计算。
fn complete_ppoll_wait_syscall(trap: &mut LoongArchTrapFrame, pid: Pid, fds: usize, nfds: usize) {
    let memory = super::mmu::ActiveUserMemory;
    return_syscall(trap, complete_ppoll_after_wait(pid, fds, nfds, &memory));
}

// complete_pselect6_wait_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 complete pselect6 wait syscall 相关的状态更新或结果计算。
fn complete_pselect6_wait_syscall(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    nfds: usize,
    readfds: usize,
    writefds: usize,
    exceptfds: usize,
) {
    let memory = super::mmu::ActiveUserMemory;
    return_syscall(
        trap,
        complete_pselect6_after_wait(pid, nfds, readfds, writefds, exceptfds, &memory),
    );
}

// complete_epoll_wait_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 complete epoll wait syscall 相关的状态更新或结果计算。
fn complete_epoll_wait_syscall(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    epfd: usize,
    events: usize,
    maxevents: usize,
) {
    let memory = super::mmu::ActiveUserMemory;
    return_syscall(
        trap,
        complete_epoll_after_wait(pid, epfd, events, maxevents, &memory),
    );
}

// complete_rt_sigtimedwait_wait_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 complete rt sigtimedwait wait syscall 相关的状态更新或结果计算。
fn complete_rt_sigtimedwait_wait_syscall(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    signal_set: usize,
    info_ptr: usize,
    wake_micros: usize,
) {
    let memory = super::mmu::ActiveUserMemory;
    return_syscall(
        trap,
        complete_rt_sigtimedwait_after_wait(pid, signal_set, info_ptr, wake_micros, &memory),
    );
}

// complete_rt_sigsuspend_wait_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 complete rt sigsuspend wait syscall 相关的状态更新或结果计算。
fn complete_rt_sigsuspend_wait_syscall(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    signal_set: usize,
    previous_mask: usize,
) {
    return_syscall(
        trap,
        complete_rt_sigsuspend_after_wait(pid, signal_set, previous_mask),
    );
}

// complete_futex_wait_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 complete futex wait syscall 相关的状态更新或结果计算。
fn complete_futex_wait_syscall(
    trap: &mut LoongArchTrapFrame,
    pid: Pid,
    wake_micros: usize,
) -> Result<(), SyscallError> {
    let value = complete_futex_wait_after_wait(pid, wake_micros)?;
    return_syscall(trap, value);
    Ok(())
}

// complete_wait_child_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 complete wait child syscall 相关的状态更新或结果计算。
fn complete_wait_child_syscall(
    trap: &mut LoongArchTrapFrame,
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
    return_syscall(trap, value);
    Ok(())
}

// complete_waitid_child_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 complete waitid child syscall 相关的状态更新或结果计算。
fn complete_waitid_child_syscall(
    trap: &mut LoongArchTrapFrame,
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
    return_syscall(trap, value);
}

// IdleWaitOutcome 列出LoongArch64 trap 处理的互斥结果分支，match 时可以显式覆盖每种情况。
enum IdleWaitOutcome {
    CurrentRunnable,
    SwitchTo(scheduler::EdfTask),
}

// wait_for_task_runnable_or_next 是 LoongArch64 trap 处理 的辅助函数，负责 wait for task runnable or next 相关的状态更新或结果计算。
fn wait_for_task_runnable_or_next(pid: Pid) -> Result<IdleWaitOutcome, ()> {
    loop {
        if scheduler::is_task_runnable(pid).map_err(|_| ())? {
            return Ok(IdleWaitOutcome::CurrentRunnable);
        }
        if let Some(next) = scheduler::peek_next_runnable_task() {
            return Ok(IdleWaitOutcome::SwitchTo(next));
        }
        super::timer::poll_timer_interrupt().map_err(|_| ())?;
        if scheduler::is_task_runnable(pid).map_err(|_| ())? {
            return Ok(IdleWaitOutcome::CurrentRunnable);
        }
        if let Some(next) = scheduler::peek_next_runnable_task() {
            return Ok(IdleWaitOutcome::SwitchTo(next));
        }
        wait_for_interrupt();
    }
}

// wait_for_interrupt 是 LoongArch64 trap 处理 的辅助函数，负责 wait for interrupt 相关的状态更新或结果计算。
fn wait_for_interrupt() {
    #[cfg(target_arch = "loongarch64")]
    unsafe {
        core::arch::asm!("idle 0", options(nomem, nostack));
    }
    #[cfg(not(target_arch = "loongarch64"))]
    core::hint::spin_loop();
}

// return_syscall 是 LoongArch64 trap 处理 的辅助函数，负责 return syscall 相关的状态更新或结果计算。
fn return_syscall(trap: &mut LoongArchTrapFrame, value: isize) {
    trap.advance_after_syscall();
    trap.write_return(value);
}

// 将 task runtime error 映射为调用方需要的错误码或状态。
const fn map_task_runtime_error(error: TaskRuntimeError) -> SyscallError {
    match error {
        TaskRuntimeError::FileDescriptor(_) => SyscallError::Invalid,
        TaskRuntimeError::InvalidPid | TaskRuntimeError::NotRegistered => SyscallError::NoProcess,
        TaskRuntimeError::SlotFull => SyscallError::NoMemory,
    }
}

// 将 scheduler error 映射为调用方需要的错误码或状态。
const fn map_scheduler_error(error: SchedulerError) -> SyscallError {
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
fn map_blocked_context_switch_blocker(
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
const fn map_context_switch_blocker(blocker: ContextSwitchBlocker) -> SyscallError {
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
