use super::codec::*;
use super::*;

// sys_sigaltstack_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_sigaltstack_process<R: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &R,
    process: &mut Process,
) -> isize {
    let replacement = match read_signal_stack_update(frame, memory) {
        Ok(stack) => stack,
        Err(error) => return error.errno(),
    };
    let old_stack = process.signal_stack();
    if let Err(error) = write_old_signal_stack(frame, memory, old_stack) {
        return error.errno();
    }
    if let Some(stack) = replacement {
        process.replace_signal_stack(stack);
    }
    0
}

// sys_sigaltstack_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_sigaltstack_single<R: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &R,
) -> isize {
    let replacement = match read_signal_stack_update(frame, memory) {
        Ok(stack) => stack,
        Err(error) => return error.errno(),
    };
    if let Err(error) = write_old_signal_stack(frame, memory, single_signal_stack()) {
        return error.errno();
    }
    if let Some(stack) = replacement {
        single_replace_signal_stack(stack);
    }
    0
}

// sys_rt_sigaction_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_rt_sigaction_process<R: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &R,
    process: &mut Process,
) -> isize {
    let signal = frame.arg(0);
    let current = match process.signal_action(signal) {
        Ok(action) => action,
        Err(error) => return map_signal_action_error(error).errno(),
    };
    let replacement = match read_signal_action_update(frame, memory) {
        Ok(action) => action,
        Err(error) => return error.errno(),
    };
    if replacement.is_some() {
        if let Err(error) = validate_mutable_signal(signal) {
            return map_signal_action_error(error).errno();
        }
    }
    if let Err(error) = write_old_signal_action(frame, memory, current) {
        return error.errno();
    }
    if let Some(action) = replacement {
        if let Err(error) = process.replace_signal_action(signal, action) {
            return map_signal_action_error(error).errno();
        }
    }
    0
}

// sys_rt_sigaction_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_rt_sigaction_single<R: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &R,
) -> isize {
    let signal = frame.arg(0);
    let current = match single_signal_action(signal) {
        Ok(action) => action,
        Err(error) => return map_signal_action_error(error).errno(),
    };
    let replacement = match read_signal_action_update(frame, memory) {
        Ok(action) => action,
        Err(error) => return error.errno(),
    };
    if replacement.is_some() {
        if let Err(error) = validate_mutable_signal(signal) {
            return map_signal_action_error(error).errno();
        }
    }
    if let Err(error) = write_old_signal_action(frame, memory, current) {
        return error.errno();
    }
    if let Some(action) = replacement {
        if let Err(error) = single_replace_signal_action(signal, action) {
            return map_signal_action_error(error).errno();
        }
    }
    0
}

// sys_rt_sigprocmask_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_rt_sigprocmask_process<
    R: UserMemoryReader + UserMemoryWriter,
>(
    frame: SyscallFrame,
    memory: &R,
    process: &mut Process,
) -> isize {
    let update = match read_signal_mask_update(frame, memory) {
        Ok(mask) => mask,
        Err(error) => return error.errno(),
    };
    let current = process.signal_mask();
    if let Err(error) = write_old_signal_mask(frame, memory, current) {
        return error.errno();
    }
    if let Some(mask) = update {
        if let Err(error) = process.replace_signal_mask(frame.arg(0), mask) {
            return map_signal_mask_error(error).errno();
        }
    }
    0
}

// sys_rt_sigprocmask_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_rt_sigprocmask_single<
    R: UserMemoryReader + UserMemoryWriter,
>(
    frame: SyscallFrame,
    memory: &R,
) -> isize {
    let update = match read_signal_mask_update(frame, memory) {
        Ok(mask) => mask,
        Err(error) => return error.errno(),
    };
    let current = single_signal_mask();
    if let Err(error) = write_old_signal_mask(frame, memory, current) {
        return error.errno();
    }
    if let Some(mask) = update {
        if let Err(error) = single_replace_signal_mask(frame.arg(0), mask) {
            return map_signal_mask_error(error).errno();
        }
    }
    0
}

// sys_rt_sigpending_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_rt_sigpending_process<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    process: &Process,
) -> isize {
    write_rt_sigpending(frame, memory, process.signal_pending_mask())
}

// sys_rt_sigpending_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_rt_sigpending_single<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
) -> isize {
    write_rt_sigpending(frame, memory, single_signal_pending_mask())
}
