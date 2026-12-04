use super::*;

// sys_getppid 负责返回当前进程记录的父进程号。
pub(super) fn sys_getppid(process: &Process) -> isize {
    match process.parent_pid() {
        Some(pid) => pid.value() as isize,
        None => 0,
    }
}

// sys_single_getppid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_single_getppid() -> isize {
    let current = single_pid();
    let leader = single_thread_group(current).unwrap_or(current);
    match single_parent_pid_of(leader) {
        Some(pid) => pid.value() as isize,
        None => 0,
    }
}

// sys_single_getpid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_single_getpid() -> isize {
    let current = single_pid();
    single_thread_group(current).unwrap_or(current).value() as isize
}

// sys_set_robust_list_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_set_robust_list_process(frame: SyscallFrame, process: &mut Process) -> isize {
    let (head, len) = match validate_robust_list(frame) {
        Ok(values) => values,
        Err(error) => return error.errno(),
    };
    process.set_robust_list(head, len);
    0
}

// sys_set_robust_list_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_set_robust_list_single(frame: SyscallFrame) -> isize {
    let (head, len) = match validate_robust_list(frame) {
        Ok(values) => values,
        Err(error) => return error.errno(),
    };
    single_set_robust_list(head, len);
    0
}

// sys_get_robust_list_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_get_robust_list_process<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    process: &Process,
) -> isize {
    let requested_pid = frame.arg(0);
    if requested_pid != 0 && requested_pid != process.pid().value() {
        return SyscallError::NoProcess.errno();
    }
    write_robust_list(
        memory,
        frame.arg(1),
        frame.arg(2),
        process.robust_list_head(),
        process.robust_list_len(),
    )
}

// sys_get_robust_list_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_get_robust_list_single<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
) -> isize {
    let current_pid = single_pid();
    let requested_pid = frame.arg(0);
    if requested_pid != 0 && requested_pid != current_pid.value() {
        return SyscallError::NoProcess.errno();
    }
    let (head, len) = single_robust_list();
    write_robust_list(memory, frame.arg(1), frame.arg(2), head, len)
}

// 写入 robust list，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_robust_list<W: UserMemoryWriter>(
    memory: &W,
    head_ptr: usize,
    len_ptr: usize,
    head: usize,
    len: usize,
) -> isize {
    if head_ptr == 0 || len_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if copy_to_user(memory, head_ptr, &head.to_le_bytes()).is_err() {
        return SyscallError::Fault.errno();
    }
    if copy_to_user(memory, len_ptr, &len.to_le_bytes()).is_err() {
        return SyscallError::Fault.errno();
    }
    0
}

// 校验 robust list，提前拒绝越界、空指针或不受支持的组合。
pub(super) fn validate_robust_list(frame: SyscallFrame) -> Result<(usize, usize), SyscallError> {
    let head = frame.arg(0);
    let len = frame.arg(1);
    if len != ROBUST_LIST_HEAD_SIZE {
        return Err(SyscallError::Invalid);
    }
    Ok((head, len))
}

// sys_rseq_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_rseq_process<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    process: &mut Process,
) -> isize {
    let action = match validate_rseq(frame, process.rseq_registration()) {
        Ok(action) => action,
        Err(error) => return error.errno(),
    };
    match action {
        RseqAction::Register(registration) => {
            if write_rseq_registration(memory, registration.user_ptr()).is_err() {
                return SyscallError::Fault.errno();
            }
            process.set_rseq_registration(Some(registration));
        }
        RseqAction::Unregister(registration) => {
            if write_rseq_unregistered(memory, registration.user_ptr()).is_err() {
                return SyscallError::Fault.errno();
            }
            process.set_rseq_registration(None);
        }
    }
    0
}

// sys_rseq_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_rseq_single<W: UserMemoryWriter>(frame: SyscallFrame, memory: &W) -> isize {
    let action = match validate_rseq(frame, single_rseq_registration()) {
        Ok(action) => action,
        Err(error) => return error.errno(),
    };
    match action {
        RseqAction::Register(registration) => {
            if write_rseq_registration(memory, registration.user_ptr()).is_err() {
                return SyscallError::Fault.errno();
            }
            single_set_rseq_registration(Some(registration));
        }
        RseqAction::Unregister(registration) => {
            if write_rseq_unregistered(memory, registration.user_ptr()).is_err() {
                return SyscallError::Fault.errno();
            }
            single_set_rseq_registration(None);
        }
    }
    0
}

// RseqAction 列出系统调用兼容层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RseqAction {
    Register(RseqRegistration),
    Unregister(RseqRegistration),
}

// 校验 rseq，提前拒绝越界、空指针或不受支持的组合。
fn validate_rseq(
    frame: SyscallFrame,
    current: Option<RseqRegistration>,
) -> Result<RseqAction, SyscallError> {
    let user_ptr = frame.arg(0);
    let len = frame.arg(1);
    let flags = frame.arg(2);
    let signature = frame.arg(3) as u32;
    if flags & !RSEQ_SUPPORTED_FLAGS != 0 {
        return Err(SyscallError::Invalid);
    }

    if flags & RSEQ_FLAG_UNREGISTER != 0 {
        if user_ptr == 0 || len != LINUX_RSEQ_SIZE {
            return Err(SyscallError::Invalid);
        }
        let Some(registration) = current else {
            return Err(SyscallError::Invalid);
        };
        if registration.user_ptr() != user_ptr
            || registration.len() != len
            || registration.signature() != signature
        {
            return Err(SyscallError::Invalid);
        }
        return Ok(RseqAction::Unregister(registration));
    }

    if user_ptr == 0 || len != LINUX_RSEQ_SIZE {
        return Err(SyscallError::Invalid);
    }
    if user_ptr % LINUX_RSEQ_ALIGN != 0 {
        return Err(SyscallError::Invalid);
    }
    if current.is_some() {
        return Err(SyscallError::Busy);
    }

    Ok(RseqAction::Register(RseqRegistration::new(
        user_ptr, len, signature,
    )))
}

// 写入 rseq registration，同时集中处理短写、地址错误或输出失败。
fn write_rseq_registration<W: UserMemoryWriter>(
    memory: &W,
    user_ptr: usize,
) -> Result<(), SyscallError> {
    write_rseq_u32(memory, user_ptr, LINUX_RSEQ_CPU_ID_START_OFFSET, 0)?;
    write_rseq_u32(memory, user_ptr, LINUX_RSEQ_CPU_ID_OFFSET, 0)?;
    write_rseq_u32(memory, user_ptr, LINUX_RSEQ_NODE_ID_OFFSET, 0)?;
    write_rseq_u32(memory, user_ptr, LINUX_RSEQ_MM_CID_OFFSET, 0)?;
    Ok(())
}

// 写入 rseq unregistered，同时集中处理短写、地址错误或输出失败。
fn write_rseq_unregistered<W: UserMemoryWriter>(
    memory: &W,
    user_ptr: usize,
) -> Result<(), SyscallError> {
    write_rseq_u32(
        memory,
        user_ptr,
        LINUX_RSEQ_CPU_ID_START_OFFSET,
        LINUX_RSEQ_CPU_ID_UNINITIALIZED,
    )?;
    write_rseq_u32(
        memory,
        user_ptr,
        LINUX_RSEQ_CPU_ID_OFFSET,
        LINUX_RSEQ_CPU_ID_UNINITIALIZED,
    )
}

// 写入 rseq u32，同时集中处理短写、地址错误或输出失败。
fn write_rseq_u32<W: UserMemoryWriter>(
    memory: &W,
    user_ptr: usize,
    offset: usize,
    value: u32,
) -> Result<(), SyscallError> {
    let target = user_ptr.checked_add(offset).ok_or(SyscallError::Fault)?;
    copy_to_user(memory, target, &value.to_le_bytes()).map_err(|_| SyscallError::Fault)
}

// cleanup_process_exit_futexes 是 系统调用兼容层 的辅助函数，负责 cleanup process exit futexes 相关的状态更新或结果计算。
pub(super) fn cleanup_process_exit_futexes<M: UserMemoryReader + UserMemoryWriter>(
    memory: &M,
    process: &Process,
) {
    cleanup_sysv_sem_undo(process.pid());
    cleanup_thread_exit_futexes(
        memory,
        process.pid(),
        process.clear_child_tid(),
        process.robust_list_head(),
        process.robust_list_len(),
    );
}

// cleanup_single_exit_futexes 是 系统调用兼容层 的辅助函数，负责 cleanup single exit futexes 相关的状态更新或结果计算。
pub(super) fn cleanup_single_exit_futexes<M: UserMemoryReader + UserMemoryWriter>(memory: &M) {
    let (robust_head, robust_len) = single_robust_list();
    cleanup_sysv_sem_undo(single_pid());
    cleanup_thread_exit_futexes(
        memory,
        single_pid(),
        single_clear_child_tid(),
        robust_head,
        robust_len,
    );
}
