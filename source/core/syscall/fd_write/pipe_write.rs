use super::*;

// 处理 fd write block or errno 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(in crate::core::syscall) fn fd_write_block_or_errno<V: SyscallVfs>(
    current_pid: Pid,
    syscall_number: usize,
    fd: usize,
    user_ptr: usize,
    len: usize,
    vfs: &V,
) -> SyscallOutcome {
    match vfs.fd_pipe_id(fd) {
        Ok(Some(pipe_id)) => fd_wait_or_errno(
            current_pid,
            SyscallFrame::new(syscall_number, [fd, user_ptr, len, 0, 0, 0]),
            vfs,
            scheduler::WaitChannel::pipe_writable(pipe_id),
            0,
        ),
        Ok(None) => {
            eventfd_write_block_or_errno(current_pid, syscall_number, fd, user_ptr, len, vfs)
        }
        Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
}

// 处理 eventfd write block or errno 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn eventfd_write_block_or_errno<V: SyscallVfs>(
    current_pid: Pid,
    syscall_number: usize,
    fd: usize,
    user_ptr: usize,
    len: usize,
    vfs: &V,
) -> SyscallOutcome {
    match vfs.fd_eventfd_id(fd) {
        Ok(Some(eventfd_id)) => fd_wait_or_errno(
            current_pid,
            SyscallFrame::new(syscall_number, [fd, user_ptr, len, 0, 0, 0]),
            vfs,
            scheduler::WaitChannel::eventfd_writable(eventfd_id),
            0,
        ),
        Ok(None) => {
            socket_write_block_or_errno(current_pid, syscall_number, fd, user_ptr, len, vfs)
        }
        Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
}

// socket_write_block_or_errno 是 文件写入系统调用 的辅助函数，负责 socket write block or errno 相关的状态更新或结果计算。
fn socket_write_block_or_errno<V: SyscallVfs>(
    current_pid: Pid,
    syscall_number: usize,
    fd: usize,
    user_ptr: usize,
    len: usize,
    vfs: &V,
) -> SyscallOutcome {
    match vfs.fd_socket_id(fd) {
        Ok(Some(socket_id)) => fd_wait_or_errno(
            current_pid,
            SyscallFrame::new(syscall_number, [fd, user_ptr, len, 0, 0, 0]),
            vfs,
            scheduler::WaitChannel::socket_writable(socket_id),
            0,
        ),
        Ok(None) => SyscallOutcome::Return(SyscallError::WouldBlock.errno()),
        Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
}

// 维护 pipe broken signal outcome 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub(in crate::core::syscall) fn pipe_broken_signal_outcome<
    M: UserMemoryReader + UserMemoryWriter,
>(
    memory: &M,
    process: Option<&mut Process>,
) -> SyscallOutcome {
    let effect = match process {
        Some(process) => match process.apply_signal(SIGPIPE) {
            Ok(effect) => return pipe_broken_process_outcome(effect, memory, process),
            Err(error) => return SyscallOutcome::Return(map_signal_action_error(error).errno()),
        },
        None => match single_apply_signal(SIGPIPE) {
            Ok(effect) => effect,
            Err(error) => return SyscallOutcome::Return(map_signal_action_error(error).errno()),
        },
    };

    pipe_broken_single_outcome(effect, memory)
}

// pipe_broken_process_outcome 是 文件写入系统调用 的辅助函数，负责 pipe broken process outcome 相关的状态更新或结果计算。
pub(in crate::core::syscall) fn pipe_broken_process_outcome<
    M: UserMemoryReader + UserMemoryWriter,
>(
    effect: SignalEffect,
    memory: &M,
    process: &mut Process,
) -> SyscallOutcome {
    match effect {
        SignalEffect::Terminate => {
            cleanup_process_exit_futexes(memory, process);
            let state = process.exit(ExitCode::from_signal(SIGPIPE));
            SyscallOutcome::Exit(state)
        }
        SignalEffect::Stop | SignalEffect::Continue => {
            SyscallOutcome::Return(SyscallError::NotSupported.errno())
        }
        SignalEffect::Ignore | SignalEffect::Pending | SignalEffect::Handle => {
            SyscallOutcome::Return(SyscallError::BrokenPipe.errno())
        }
    }
}

// pipe_broken_single_outcome 是 文件写入系统调用 的辅助函数，负责 pipe broken single outcome 相关的状态更新或结果计算。
pub(in crate::core::syscall) fn pipe_broken_single_outcome<
    M: UserMemoryReader + UserMemoryWriter,
>(
    effect: SignalEffect,
    memory: &M,
) -> SyscallOutcome {
    match effect {
        SignalEffect::Terminate => {
            cleanup_single_exit_futexes(memory);
            let state = ExitState::new(single_pid(), ExitCode::from_signal(SIGPIPE));
            single_record_exit(state);
            SyscallOutcome::Exit(state)
        }
        SignalEffect::Stop | SignalEffect::Continue => {
            SyscallOutcome::Return(SyscallError::NotSupported.errno())
        }
        SignalEffect::Ignore | SignalEffect::Pending | SignalEffect::Handle => {
            SyscallOutcome::Return(SyscallError::BrokenPipe.errno())
        }
    }
}

// 确认 pipe buf atomic write 的前置条件已经满足，失败时保持现有状态不变。
pub(in crate::core::syscall) fn ensure_pipe_buf_atomic_write<V: SyscallVfs>(
    fd: usize,
    len: usize,
    vfs: &V,
) -> Result<(), SyscallError> {
    if len == 0 || len > PIPE_ATOMIC_WRITE_BYTES || (is_stdio_fd(fd) && !vfs.owns_stdio_fds()) {
        return Ok(());
    }
    match vfs.fd_pipe_write_capacity(fd) {
        Ok(Some(capacity)) if capacity < len => Err(SyscallError::WouldBlock),
        Ok(_) => Ok(()),
        Err(error) => Err(map_vfs_runtime_error(error)),
    }
}
