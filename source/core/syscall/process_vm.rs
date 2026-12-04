use super::*;

// PROCESS_VM_COPY_CHUNK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROCESS_VM_COPY_CHUNK: usize = 512;

// sys_process_vm_readv 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_process_vm_readv<R: UserMemoryReader + UserMemoryWriter + ProcessMemoryAccess>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> isize {
    process_vm_transfer(frame, memory, current_pid, ProcessVmDirection::Read)
}

// sys_process_vm_writev 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_process_vm_writev<
    R: UserMemoryReader + UserMemoryWriter + ProcessMemoryAccess,
>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> isize {
    process_vm_transfer(frame, memory, current_pid, ProcessVmDirection::Write)
}

// ProcessVmDirection 列出系统调用兼容层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy)]
enum ProcessVmDirection {
    Read,
    Write,
}

// 处理 vm transfer 请求，协调 系统调用兼容层 的状态更新和错误回收。
fn process_vm_transfer<R: UserMemoryReader + UserMemoryWriter + ProcessMemoryAccess>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
    direction: ProcessVmDirection,
) -> isize {
    if frame.arg(5) != 0 {
        return SyscallError::Invalid.errno();
    }

    let local = match copy_user_iovecs(memory, frame.arg(1), frame.arg(2)) {
        Ok(vectors) => vectors,
        Err(error) => return error.errno(),
    };
    let remote = match copy_user_iovecs(memory, frame.arg(3), frame.arg(4)) {
        Ok(vectors) => vectors,
        Err(error) => return error.errno(),
    };
    let requested_pid = frame.arg(0);
    if requested_pid == 0 {
        return SyscallError::NoProcess.errno();
    }
    let target_pid = Pid::new(requested_pid);
    if single_proc_snapshot(target_pid).is_none_or(|snapshot| snapshot.exited()) {
        return SyscallError::NoProcess.errno();
    }
    if !process_vm_access_permitted(current_pid, target_pid) {
        return SyscallError::PermissionDenied.errno();
    }

    let transfer_len = local.total_len.min(remote.total_len);
    if transfer_len == 0 {
        return 0;
    }
    match transfer_process_memory(
        memory,
        local,
        remote,
        transfer_len,
        direction,
        requested_pid,
    ) {
        Ok(copied) => copied as isize,
        Err(error) => error.errno(),
    }
}

// 在用户空间和内核缓冲之间复制 process memory，所有访问都经过地址边界校验。
fn transfer_process_memory<R: UserMemoryReader + UserMemoryWriter + ProcessMemoryAccess>(
    memory: &R,
    local: UserIoVecs,
    remote: UserIoVecs,
    transfer_len: usize,
    direction: ProcessVmDirection,
    remote_pid: usize,
) -> Result<usize, SyscallError> {
    let mut local_cursor = UserIoVecCursor::new(local);
    let mut remote_cursor = UserIoVecCursor::new(remote);
    let mut buffer = [0u8; PROCESS_VM_COPY_CHUNK];
    let mut copied = 0usize;

    while copied < transfer_len {
        let (local_address, local_len) = local_cursor.next_span(memory)?;
        let (remote_address, remote_len) = remote_cursor.next_span(memory)?;
        let chunk_len = (transfer_len - copied)
            .min(local_len)
            .min(remote_len)
            .min(buffer.len());
        let (source, destination) = match direction {
            ProcessVmDirection::Read => (remote_address, local_address),
            ProcessVmDirection::Write => (local_address, remote_address),
        };

        let transfer = match direction {
            ProcessVmDirection::Read => memory
                .read_process_user(remote_pid, source, &mut buffer[..chunk_len])
                .and_then(|()| copy_to_user(memory, destination, &buffer[..chunk_len])),
            ProcessVmDirection::Write => copy_from_user(memory, source, &mut buffer[..chunk_len])
                .and_then(|()| {
                    memory.write_process_user(remote_pid, destination, &buffer[..chunk_len])
                }),
        };
        if transfer.is_err() {
            return if copied == 0 {
                Err(SyscallError::Fault)
            } else {
                Ok(copied)
            };
        }
        copied += chunk_len;
        local_cursor.advance(chunk_len);
        remote_cursor.advance(chunk_len);
    }

    Ok(copied)
}

// 处理 vm access permitted 请求，协调 系统调用兼容层 的状态更新和错误回收。
fn process_vm_access_permitted(current_pid: Pid, target_pid: Pid) -> bool {
    ptrace_access_permitted(current_pid, target_pid)
}
