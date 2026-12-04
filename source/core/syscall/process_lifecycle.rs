use super::*;
use crate::core::task::single_live_proc_count;

// sys_clone 负责把 Linux clone 标志、子栈和 TID 指针转换成内核 fork 请求。
pub(super) fn sys_clone(frame: SyscallFrame, process_count_limit: u64) -> SyscallOutcome {
    let request = match ForkRequest::from_linux_clone(
        frame.arg(0),
        frame.arg(1),
        frame.arg(2),
        frame.arg(3),
        frame.arg(4),
    ) {
        Ok(request) => request,
        Err(error) => return SyscallOutcome::Return(map_clone_error(error, false).errno()),
    };
    admit_fork_request(request, process_count_limit)
}

// clone3 参数块的最小长度，短于这个值说明用户缓冲缺少基础字段。
const CLONE3_ARGS_MIN_SIZE: usize = 64;
// 当前实现认识的 clone_args 字节数，超过部分必须为零以保持 ABI 向前兼容。
const CLONE3_ARGS_KNOWN_SIZE: usize = 88;
// clone3 的 pidfd 标志位，置位时需要向用户地址写回子进程 fd。
const CLONE3_PIDFD: usize = 0x0000_1000;

// sys_clone3 负责读取 clone_args、校验扩展字段并处理 pidfd 回写。
pub(super) fn sys_clone3<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    process_count_limit: u64,
    nofile_limit: usize,
) -> SyscallOutcome {
    let args = match read_clone3_args(memory, frame.arg(0), frame.arg(1)) {
        Ok(args) => args,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let wants_pidfd = args.flags & CLONE3_PIDFD != 0;
    if args.exit_signal != 0 && !signal_is_valid(args.exit_signal) {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    if args.flags & 0xff != 0 {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    if args.set_tid != 0 || args.set_tid_size != 0 {
        return SyscallOutcome::Return(SyscallError::NotSupported.errno());
    }
    if wants_pidfd {
        if args.pidfd == 0 || copy_to_user(memory, args.pidfd, &0i32.to_le_bytes()).is_err() {
            return SyscallOutcome::Return(SyscallError::Fault.errno());
        }
        if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 1) {
            return SyscallOutcome::Return(error.errno());
        }
    }

    let child_stack = match (args.stack, args.stack_size) {
        (0, 0) => 0,
        (0, _) | (_, 0) => return SyscallOutcome::Return(SyscallError::Invalid.errno()),
        (stack, size) => match stack.checked_add(size) {
            Some(top) => top,
            None => return SyscallOutcome::Return(SyscallError::Invalid.errno()),
        },
    };
    let clone_flags = (args.flags & !CLONE3_PIDFD) | args.exit_signal;
    let mut request = match ForkRequest::from_linux_clone(
        clone_flags,
        child_stack,
        args.parent_tid,
        args.tls,
        args.child_tid,
    ) {
        Ok(request) => request,
        Err(error) => return SyscallOutcome::Return(map_clone_error(error, true).errno()),
    };
    if wants_pidfd {
        request = request.with_pidfd(args.pidfd);
    }
    admit_fork_request(request, process_count_limit)
}

// 在真正创建子任务前检查进程数量限制，通过后把 fork 请求交给系统调用返回路径。
fn admit_fork_request(request: ForkRequest, process_count_limit: u64) -> SyscallOutcome {
    if !process_count_limit_allows_child(process_count_limit) {
        return SyscallOutcome::Return(SyscallError::WouldBlock.errno());
    }
    SyscallOutcome::Fork(request)
}

// 将 clone error 映射为调用方需要的错误码或状态。
const fn map_clone_error(error: ForkRequestError, clone3: bool) -> SyscallError {
    match error {
        ForkRequestError::InvalidSignal => SyscallError::Invalid,
        ForkRequestError::MissingChildTid | ForkRequestError::MissingParentTid => {
            SyscallError::Fault
        }
        ForkRequestError::UnsupportedFlags if clone3 => SyscallError::Invalid,
        ForkRequestError::UnsupportedFlags => SyscallError::NotSupported,
    }
}

// LinuxClone3Args 保存 ABI 参数展开后的字段，后续逻辑可以按语义读取而不必重复解析偏移。
#[derive(Clone, Copy)]
struct LinuxClone3Args {
    flags: usize,
    pidfd: usize,
    child_tid: usize,
    parent_tid: usize,
    exit_signal: usize,
    stack: usize,
    stack_size: usize,
    tls: usize,
    set_tid: usize,
    set_tid_size: usize,
}

// 读取 clone3 args，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_clone3_args<R: UserMemoryReader>(
    memory: &R,
    address: usize,
    size: usize,
) -> Result<LinuxClone3Args, SyscallError> {
    if size < CLONE3_ARGS_MIN_SIZE || size > PAGE_SIZE {
        return Err(SyscallError::Invalid);
    }
    if address == 0 {
        return Err(SyscallError::Fault);
    }
    let mut raw = [0u8; CLONE3_ARGS_KNOWN_SIZE];
    let known_len = size.min(raw.len());
    copy_from_user(memory, address, &mut raw[..known_len]).map_err(|_| SyscallError::Fault)?;
    if size > raw.len() {
        reject_nonzero_clone3_tail(memory, address + raw.len(), size - raw.len())?;
    }
    Ok(LinuxClone3Args {
        flags: clone3_word(&raw, 0)?,
        pidfd: clone3_word(&raw, 8)?,
        child_tid: clone3_word(&raw, 16)?,
        parent_tid: clone3_word(&raw, 24)?,
        exit_signal: clone3_word(&raw, 32)?,
        stack: clone3_word(&raw, 40)?,
        stack_size: clone3_word(&raw, 48)?,
        tls: clone3_word(&raw, 56)?,
        set_tid: clone3_word(&raw, 64)?,
        set_tid_size: clone3_word(&raw, 72)?,
    })
}

// 按 clone3 ABI 的 8 字节小端字段读取 usize，顺带处理位宽溢出。
fn clone3_word(raw: &[u8; CLONE3_ARGS_KNOWN_SIZE], offset: usize) -> Result<usize, SyscallError> {
    let value = u64::from_le_bytes(
        raw[offset..offset + 8]
            .try_into()
            .map_err(|_| SyscallError::Invalid)?,
    );
    usize::try_from(value).map_err(|_| SyscallError::Overflow)
}

// 检查 clone3 未识别的尾部扩展字段，非零内容会被视为不兼容请求。
fn reject_nonzero_clone3_tail<R: UserMemoryReader>(
    memory: &R,
    mut address: usize,
    mut len: usize,
) -> Result<(), SyscallError> {
    let mut chunk = [0u8; 64];
    while len != 0 {
        let read_len = len.min(chunk.len());
        copy_from_user(memory, address, &mut chunk[..read_len]).map_err(|_| SyscallError::Fault)?;
        if chunk[..read_len].iter().any(|byte| *byte != 0) {
            return Err(SyscallError::MessageTooLong);
        }
        address = address.checked_add(read_len).ok_or(SyscallError::Fault)?;
        len -= read_len;
    }
    Ok(())
}

// sys_waitid 负责等待指定子任务并按 siginfo 布局写回用户空间。
pub(super) fn sys_waitid<W: UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &W,
    vfs: &V,
    current_pid: Pid,
) -> SyscallOutcome {
    let target = match waitid_target(frame.arg(0), frame.arg(1), current_pid, vfs) {
        Ok(target) => target,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let info_ptr = frame.arg(2);
    let options = frame.arg(3);
    let rusage_ptr = frame.arg(4);
    if info_ptr == 0 {
        return SyscallOutcome::Return(SyscallError::Fault.errno());
    }
    if options & !SUPPORTED_WAITID_OPTIONS != 0 {
        return SyscallOutcome::Return(SyscallError::NotSupported.errno());
    }
    if options & (WEXITED | WUNTRACED | WCONTINUED) == 0 {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    if options & WEXITED == 0 {
        return SyscallOutcome::Return(SyscallError::NotSupported.errno());
    }

    let exit = match single_peek_exited_child(target.selector) {
        Some(exit) => exit,
        None => {
            if !single_has_child(target.selector) {
                return SyscallOutcome::Return(SyscallError::Child.errno());
            }
            if target.nonblocking && options & WNOHANG == 0 {
                return SyscallOutcome::Return(SyscallError::WouldBlock.errno());
            }
            if options & WNOHANG == 0 {
                return SyscallOutcome::Blocked(SyscallBlock::waitid_child(
                    current_pid,
                    target.selector,
                    info_ptr,
                    rusage_ptr,
                    options & WNOWAIT != 0,
                ));
            }
            if write_zeroed_siginfo(memory, info_ptr).is_err()
                || write_zeroed_rusage(memory, rusage_ptr).is_err()
            {
                return SyscallOutcome::Return(SyscallError::Fault.errno());
            }
            return SyscallOutcome::Return(0);
        }
    };

    let no_reap = options & WNOWAIT != 0;
    let value = complete_waitid_exit(memory, exit, info_ptr, rusage_ptr, no_reap);
    if value == 0 && !no_reap {
        SyscallOutcome::ReapedChild {
            pid: exit.pid(),
            value,
        }
    } else {
        SyscallOutcome::Return(value)
    }
}

// sys_wait4 负责等待子进程状态变化并返回 Linux wait 状态码。
pub(super) fn sys_wait4<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    current_pid: Pid,
) -> SyscallOutcome {
    let target = match wait4_target(frame.arg(0), current_pid) {
        Ok(target) => target,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let status_ptr = frame.arg(1);
    let options = frame.arg(2);
    let rusage_ptr = frame.arg(3);
    if options & !SUPPORTED_WAIT_OPTIONS != 0 {
        return SyscallOutcome::Return(SyscallError::NotSupported.errno());
    }

    let exit = match single_peek_exited_child(target) {
        Some(exit) => exit,
        None => {
            if !single_has_child(target) {
                return SyscallOutcome::Return(SyscallError::Child.errno());
            }
            if options & WNOHANG != 0 {
                return SyscallOutcome::Return(0);
            }
            return SyscallOutcome::Blocked(SyscallBlock::wait_child(
                current_pid,
                target,
                status_ptr,
                rusage_ptr,
            ));
        }
    };
    let value = complete_wait4_exit(memory, exit, status_ptr, rusage_ptr);
    if value > 0 {
        SyscallOutcome::ReapedChild {
            pid: Pid::new(value as usize),
            value,
        }
    } else {
        SyscallOutcome::Return(value)
    }
}

// WaitIdTarget 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct WaitIdTarget {
    selector: ChildWaitSelector,
    nonblocking: bool,
}

// waitid_target 是 系统调用兼容层 的辅助函数，负责 waitid target 相关的状态更新或结果计算。
pub(super) fn waitid_target<V: SyscallVfs>(
    idtype: usize,
    id: usize,
    current_pid: Pid,
    vfs: &V,
) -> Result<WaitIdTarget, SyscallError> {
    match idtype {
        WAITID_P_ALL => Ok(WaitIdTarget {
            selector: ChildWaitSelector::any(),
            nonblocking: false,
        }),
        WAITID_P_PID => {
            if id == 0 || id > isize::MAX as usize {
                Err(SyscallError::Invalid)
            } else {
                Ok(WaitIdTarget {
                    selector: ChildWaitSelector::pid(Pid::new(id)),
                    nonblocking: false,
                })
            }
        }
        WAITID_P_PGID => {
            let group = if id == 0 {
                single_process_group(current_pid).map_err(map_process_control_error)?
            } else if id > isize::MAX as usize {
                return Err(SyscallError::Invalid);
            } else {
                Pid::new(id)
            };
            Ok(WaitIdTarget {
                selector: ChildWaitSelector::process_group(group),
                nonblocking: false,
            })
        }
        WAITID_P_PIDFD => {
            let pid = match vfs.fd_pidfd_pid(id) {
                Ok(Some(pid)) => pid,
                Ok(None) => return Err(SyscallError::BadFileDescriptor),
                Err(error) => return Err(map_vfs_runtime_error(error)),
            };
            let flags = vfs.fd_status_flags(id).map_err(map_fd_error)?;
            Ok(WaitIdTarget {
                selector: ChildWaitSelector::pid(pid),
                nonblocking: flags & O_NONBLOCK != 0,
            })
        }
        _ => Err(SyscallError::Invalid),
    }
}

// 写入 waitid siginfo，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_waitid_siginfo<W: UserMemoryWriter>(
    memory: &W,
    info_ptr: usize,
    exit: ExitState,
) -> Result<(), SyscallError> {
    let mut raw = [0u8; LINUX_SIGINFO_SIZE];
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
    put_i32(&mut raw, LINUX_SIGINFO_SIGNO_OFFSET, SIGCHLD as i32);
    put_i32(&mut raw, LINUX_SIGINFO_ERRNO_OFFSET, 0);
    put_i32(&mut raw, LINUX_SIGINFO_CODE_OFFSET, code);
    put_i32(
        &mut raw,
        LINUX_SIGINFO_PID_OFFSET,
        exit.pid().value() as i32,
    );
    put_i32(&mut raw, LINUX_SIGINFO_UID_OFFSET, 0);
    put_i32(&mut raw, LINUX_SIGINFO_STATUS_OFFSET, status);
    copy_to_user(memory, info_ptr, &raw).map_err(|_| SyscallError::Fault)
}

// complete_waitid_after_wait 是 系统调用兼容层 的辅助函数，负责 complete waitid after wait 相关的状态更新或结果计算。
pub fn complete_waitid_after_wait<W: UserMemoryWriter>(
    selector: ChildWaitSelector,
    info_ptr: usize,
    rusage_ptr: usize,
    no_reap: bool,
    memory: &W,
) -> isize {
    match single_peek_exited_child(selector) {
        Some(exit) => complete_waitid_exit(memory, exit, info_ptr, rusage_ptr, no_reap),
        None => SyscallError::Child.errno(),
    }
}

// complete_wait4_after_wait 是 系统调用兼容层 的辅助函数，负责 complete wait4 after wait 相关的状态更新或结果计算。
pub fn complete_wait4_after_wait<W: UserMemoryWriter>(
    selector: ChildWaitSelector,
    status_ptr: usize,
    rusage_ptr: usize,
    memory: &W,
) -> isize {
    match single_peek_exited_child(selector) {
        Some(exit) => complete_wait4_exit(memory, exit, status_ptr, rusage_ptr),
        None => SyscallError::Child.errno(),
    }
}

// complete_wait4_exit 是 系统调用兼容层 的辅助函数，负责 complete wait4 exit 相关的状态更新或结果计算。
pub(super) fn complete_wait4_exit<W: UserMemoryWriter>(
    memory: &W,
    exit: ExitState,
    status_ptr: usize,
    rusage_ptr: usize,
) -> isize {
    if status_ptr != 0 {
        let status = exit.code().wait_status().to_le_bytes();
        if copy_to_user(memory, status_ptr, &status).is_err() {
            return SyscallError::Fault.errno();
        }
    }
    if write_zeroed_rusage(memory, rusage_ptr).is_err() {
        return SyscallError::Fault.errno();
    }
    let _ = single_wait_for_child(ChildWaitSelector::pid(exit.pid()));
    exit.pid().value() as isize
}

// complete_waitid_exit 是 系统调用兼容层 的辅助函数，负责 complete waitid exit 相关的状态更新或结果计算。
pub(super) fn complete_waitid_exit<W: UserMemoryWriter>(
    memory: &W,
    exit: ExitState,
    info_ptr: usize,
    rusage_ptr: usize,
    no_reap: bool,
) -> isize {
    if write_waitid_siginfo(memory, info_ptr, exit).is_err()
        || write_zeroed_rusage(memory, rusage_ptr).is_err()
    {
        return SyscallError::Fault.errno();
    }
    if !no_reap {
        let _ = single_wait_for_child(ChildWaitSelector::pid(exit.pid()));
    }
    0
}

// 写入 zeroed siginfo，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_zeroed_siginfo<W: UserMemoryWriter>(
    memory: &W,
    info_ptr: usize,
) -> Result<(), SyscallError> {
    let raw = [0u8; LINUX_SIGINFO_SIZE];
    copy_to_user(memory, info_ptr, &raw).map_err(|_| SyscallError::Fault)
}

// 写入 zeroed rusage，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_zeroed_rusage<W: UserMemoryWriter>(
    memory: &W,
    rusage_ptr: usize,
) -> Result<(), SyscallError> {
    if rusage_ptr == 0 {
        return Ok(());
    }
    let raw = [0u8; LINUX_RUSAGE_SIZE];
    copy_to_user(memory, rusage_ptr, &raw).map_err(|_| SyscallError::Fault)
}

// wait4_target 是 系统调用兼容层 的辅助函数，负责 wait4 target 相关的状态更新或结果计算。
fn wait4_target(raw: usize, current_pid: Pid) -> Result<ChildWaitSelector, SyscallError> {
    let target = raw as isize;
    if target > 0 {
        Ok(ChildWaitSelector::pid(Pid::new(target as usize)))
    } else if target == -1 {
        Ok(ChildWaitSelector::any())
    } else if target == 0 {
        single_process_group(current_pid)
            .map(ChildWaitSelector::process_group)
            .map_err(map_process_control_error)
    } else {
        let group = target.checked_neg().ok_or(SyscallError::Invalid)? as usize;
        if group == 0 {
            Err(SyscallError::Invalid)
        } else {
            Ok(ChildWaitSelector::process_group(Pid::new(group)))
        }
    }
}

// sys_prlimit64_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_prlimit64_process<M: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &M,
    process: &mut Process,
) -> isize {
    let target_pid = frame.arg(0);
    let resource = frame.arg(1);
    let new_limit = frame.arg(2);
    let old_limit = frame.arg(3);

    let kind = match linux_resource_limit_kind(resource) {
        Some(kind) => kind,
        None => return SyscallError::Invalid.errno(),
    };
    if target_pid != 0 && target_pid != process.pid().value() {
        return SyscallError::NoProcess.errno();
    }

    let next_limit = if new_limit == 0 {
        None
    } else {
        match read_resource_limit(memory, new_limit) {
            Ok(limit) => Some(limit),
            Err(error) => return error.errno(),
        }
    };
    let previous = process.resource_limit(kind);
    if old_limit != 0 {
        let result = write_resource_limit(memory, old_limit, previous);
        if result != 0 {
            return result;
        }
    }
    if let Some(limit) = next_limit {
        return set_resource_limit_process(process, kind, limit);
    }

    0
}

// sys_prlimit64_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_prlimit64_single<M: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &M,
    current_pid: Pid,
) -> isize {
    let target_pid = frame.arg(0);
    let resource = frame.arg(1);
    let new_limit = frame.arg(2);
    let old_limit = frame.arg(3);

    let kind = match linux_resource_limit_kind(resource) {
        Some(kind) => kind,
        None => return SyscallError::Invalid.errno(),
    };
    if target_pid != 0 && target_pid != current_pid.value() {
        return SyscallError::NoProcess.errno();
    }

    let next_limit = if new_limit == 0 {
        None
    } else {
        match read_resource_limit(memory, new_limit) {
            Ok(limit) => Some(limit),
            Err(error) => return error.errno(),
        }
    };
    let previous = single_resource_limit(kind);
    if old_limit != 0 {
        let result = write_resource_limit(memory, old_limit, previous);
        if result != 0 {
            return result;
        }
    }
    if let Some(limit) = next_limit {
        return set_resource_limit_single(kind, limit);
    }

    0
}

// set_resource_limit_process 是 系统调用兼容层 的辅助函数，负责 set resource limit process 相关的状态更新或结果计算。
pub(super) fn set_resource_limit_process(
    process: &mut Process,
    kind: ResourceLimitKind,
    limit: ResourceLimit,
) -> isize {
    if limit.current() > limit.maximum() {
        return SyscallError::Invalid.errno();
    }
    process.replace_resource_limit(kind, limit);
    0
}

// set_resource_limit_single 是 系统调用兼容层 的辅助函数，负责 set resource limit single 相关的状态更新或结果计算。
pub(super) fn set_resource_limit_single(kind: ResourceLimitKind, limit: ResourceLimit) -> isize {
    if limit.current() > limit.maximum() {
        return SyscallError::Invalid.errno();
    }
    single_replace_resource_limit(kind, limit);
    0
}

// 处理 open file limit 请求，协调 系统调用兼容层 的状态更新和错误回收。
pub(super) fn process_open_file_limit(process: &Process) -> usize {
    open_file_limit_from_resource(process.resource_limit(ResourceLimitKind::OpenFiles))
}

// 处理 single open file limit 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn single_open_file_limit() -> usize {
    open_file_limit_from_resource(single_resource_limit(ResourceLimitKind::OpenFiles))
}

// 处理 file size limit 请求，协调 系统调用兼容层 的状态更新和错误回收。
pub(super) fn process_file_size_limit(process: &Process) -> u64 {
    process
        .resource_limit(ResourceLimitKind::FileSize)
        .current()
}

// 处理 single file size limit 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn single_file_size_limit() -> u64 {
    single_resource_limit(ResourceLimitKind::FileSize).current()
}

// 处理 address space limit 请求，协调 系统调用兼容层 的状态更新和错误回收。
pub(super) fn process_address_space_limit(process: &Process) -> u64 {
    process
        .resource_limit(ResourceLimitKind::AddressSpace)
        .current()
}

// 计算或更新 single address space limit，保持页对齐、权限位和地址边界一致。
pub(super) fn single_address_space_limit() -> u64 {
    single_resource_limit(ResourceLimitKind::AddressSpace).current()
}

// 处理 data size limit 请求，协调 系统调用兼容层 的状态更新和错误回收。
pub(super) fn process_data_size_limit(process: &Process) -> u64 {
    process
        .resource_limit(ResourceLimitKind::DataSize)
        .current()
}

// single_data_size_limit 是 系统调用兼容层 的辅助函数，负责 single data size limit 相关的状态更新或结果计算。
pub(super) fn single_data_size_limit() -> u64 {
    single_resource_limit(ResourceLimitKind::DataSize).current()
}

// 处理 process count limit 请求，协调 系统调用兼容层 的状态更新和错误回收。
pub(super) fn process_process_count_limit(process: &Process) -> u64 {
    process
        .resource_limit(ResourceLimitKind::ProcessCount)
        .current()
}

// single_process_count_limit 是 系统调用兼容层 的辅助函数，负责 single process count limit 相关的状态更新或结果计算。
pub(super) fn single_process_count_limit() -> u64 {
    single_resource_limit(ResourceLimitKind::ProcessCount).current()
}

// 处理 count limit allows child 请求，协调 系统调用兼容层 的状态更新和错误回收。
pub(super) fn process_count_limit_allows_child(limit: u64) -> bool {
    (single_live_proc_count() as u64) < limit
}

// 处理 memory lock limit 请求，协调 系统调用兼容层 的状态更新和错误回收。
pub(super) fn process_memory_lock_limit(process: &Process) -> u64 {
    process
        .resource_limit(ResourceLimitKind::MemoryLock)
        .current()
}

// single_memory_lock_limit 是 系统调用兼容层 的辅助函数，负责 single memory lock limit 相关的状态更新或结果计算。
pub(super) fn single_memory_lock_limit() -> u64 {
    single_resource_limit(ResourceLimitKind::MemoryLock).current()
}

// memory_lock_limit_allows 是 系统调用兼容层 的辅助函数，负责 memory lock limit allows 相关的状态更新或结果计算。
pub(super) fn memory_lock_limit_allows(bytes: usize, limit: u64) -> bool {
    (bytes as u64) <= limit
}

// data_size_limit_allows_break 是 系统调用兼容层 的辅助函数，负责 data size limit allows break 相关的状态更新或结果计算。
pub(super) fn data_size_limit_allows_break(
    heap_base: usize,
    requested_break: usize,
    limit: u64,
) -> bool {
    let bytes = match requested_break.checked_sub(heap_base) {
        Some(bytes) => bytes,
        None => return false,
    };
    bytes as u64 <= limit
}

// 计算或更新 address space limit allows，保持页对齐、权限位和地址边界一致。
pub(super) fn address_space_limit_allows(projected_bytes: Option<usize>, limit: u64) -> bool {
    matches!(projected_bytes, Some(bytes) if bytes as u64 <= limit)
}

// 确认 address space limit 的前置条件已经满足，失败时保持现有状态不变。
pub(super) fn ensure_address_space_limit(
    projected_bytes: Option<usize>,
    limit: u64,
) -> Result<(), SyscallError> {
    if address_space_limit_allows(projected_bytes, limit) {
        Ok(())
    } else {
        Err(SyscallError::NoMemory)
    }
}

// 处理 open file limit from resource 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn open_file_limit_from_resource(limit: ResourceLimit) -> usize {
    if limit.current() > usize::MAX as u64 {
        usize::MAX
    } else {
        limit.current() as usize
    }
}

// 读取 resource limit，并在结果进入系统调用兼容层前完成边界和格式检查。
pub(super) fn read_resource_limit<R: UserMemoryReader>(
    memory: &R,
    address: usize,
) -> Result<ResourceLimit, SyscallError> {
    if address == 0 {
        return Err(SyscallError::Fault);
    }
    let mut raw = [0u8; LINUX_RLIMIT64_SIZE];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault)?;
    let mut current = [0u8; 8];
    current.copy_from_slice(&raw[..8]);
    let mut maximum = [0u8; 8];
    maximum.copy_from_slice(&raw[8..]);
    Ok(ResourceLimit::new(
        u64::from_le_bytes(current),
        u64::from_le_bytes(maximum),
    ))
}

// 写入 resource limit，同时集中处理短写、地址错误或输出失败。
pub(super) fn write_resource_limit<W: UserMemoryWriter>(
    memory: &W,
    address: usize,
    limit: ResourceLimit,
) -> isize {
    if address == 0 {
        return SyscallError::Fault.errno();
    }
    let mut raw = [0u8; LINUX_RLIMIT64_SIZE];
    raw[..8].copy_from_slice(&limit.current().to_le_bytes());
    raw[8..].copy_from_slice(&limit.maximum().to_le_bytes());
    if copy_to_user(memory, address, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// linux_resource_limit_kind 是 系统调用兼容层 的辅助函数，负责 linux resource limit kind 相关的状态更新或结果计算。
pub(super) const fn linux_resource_limit_kind(resource: usize) -> Option<ResourceLimitKind> {
    match resource {
        RLIMIT_CPU => Some(ResourceLimitKind::CpuTime),
        RLIMIT_FSIZE => Some(ResourceLimitKind::FileSize),
        RLIMIT_DATA => Some(ResourceLimitKind::DataSize),
        RLIMIT_STACK => Some(ResourceLimitKind::Stack),
        RLIMIT_CORE => Some(ResourceLimitKind::CoreFile),
        RLIMIT_RSS => Some(ResourceLimitKind::ResidentSet),
        RLIMIT_NPROC => Some(ResourceLimitKind::ProcessCount),
        RLIMIT_NOFILE => Some(ResourceLimitKind::OpenFiles),
        RLIMIT_MEMLOCK => Some(ResourceLimitKind::MemoryLock),
        RLIMIT_AS => Some(ResourceLimitKind::AddressSpace),
        RLIMIT_LOCKS => Some(ResourceLimitKind::Locks),
        RLIMIT_SIGPENDING => Some(ResourceLimitKind::PendingSignals),
        RLIMIT_MSGQUEUE => Some(ResourceLimitKind::MessageQueueBytes),
        RLIMIT_NICE => Some(ResourceLimitKind::Nice),
        RLIMIT_RTPRIO => Some(ResourceLimitKind::RealtimePriority),
        RLIMIT_RTTIME => Some(ResourceLimitKind::RealtimeTimeout),
        _ => None,
    }
}

// EXECVEAT_KNOWN_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const EXECVEAT_KNOWN_FLAGS: usize = AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW;

// sys_execve 负责替换当前任务的用户镜像并重建 argv、envp 与 auxv 栈。
pub(super) fn sys_execve<R: UserMemoryReader>(frame: SyscallFrame, memory: &R) -> SyscallOutcome {
    exec_request_outcome(memory, -100, frame.arg(0), frame.arg(1), frame.arg(2))
}

// sys_execveat 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_execveat<R: UserMemoryReader>(frame: SyscallFrame, memory: &R) -> SyscallOutcome {
    let flags = frame.arg(4);
    if flags & !EXECVEAT_KNOWN_FLAGS != 0 {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    if flags != 0 {
        return SyscallOutcome::Return(SyscallError::NotSupported.errno());
    }
    exec_request_outcome(
        memory,
        frame.arg(0) as isize,
        frame.arg(1),
        frame.arg(2),
        frame.arg(3),
    )
}

// exec_request_outcome 是 系统调用兼容层 的辅助函数，负责 exec request outcome 相关的状态更新或结果计算。
fn exec_request_outcome<R: UserMemoryReader>(
    memory: &R,
    dirfd: isize,
    path_ptr: usize,
    argv_ptr: usize,
    envp_ptr: usize,
) -> SyscallOutcome {
    if path_ptr == 0 {
        return SyscallOutcome::Return(SyscallError::Fault.errno());
    }

    let mut request = ExecRequest {
        dirfd,
        path: [0; SYSCALL_PATH_MAX],
        path_len: 0,
        args: [[0; EXEC_ARG_MAX]; EXEC_ARG_COUNT],
        arg_lens: [0; EXEC_ARG_COUNT],
        arg_count: 0,
        envs: [[0; EXEC_ARG_MAX]; EXEC_ENV_COUNT],
        env_lens: [0; EXEC_ENV_COUNT],
        env_count: 0,
    };
    request.path_len = match copy_user_c_string(memory, path_ptr, &mut request.path) {
        Ok(len) => len,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    if request.path_len == 0 {
        return SyscallOutcome::Return(SyscallError::NoEntry.errno());
    }

    if argv_ptr != 0 {
        request.arg_count = match copy_exec_string_vector(
            memory,
            argv_ptr,
            &mut request.args,
            &mut request.arg_lens,
        ) {
            Ok(count) => count,
            Err(error) => return SyscallOutcome::Return(error.errno()),
        };
    }

    if envp_ptr != 0 {
        request.env_count = match copy_exec_string_vector(
            memory,
            envp_ptr,
            &mut request.envs,
            &mut request.env_lens,
        ) {
            Ok(count) => count,
            Err(error) => return SyscallOutcome::Return(error.errno()),
        };
    }

    if request.arg_count == 0 {
        let copy_len = min_usize(request.path_len, EXEC_ARG_MAX);
        request.args[0][..copy_len].copy_from_slice(&request.path[..copy_len]);
        request.arg_lens[0] = copy_len;
        request.arg_count = 1;
    }

    SyscallOutcome::Exec(request)
}

// 在用户空间和内核缓冲之间复制 exec string vector，所有访问都经过地址边界校验。
pub(super) fn copy_exec_string_vector<R: UserMemoryReader, const COUNT: usize>(
    memory: &R,
    vector_ptr: usize,
    entries: &mut [[u8; EXEC_ARG_MAX]; COUNT],
    lengths: &mut [usize; COUNT],
) -> Result<usize, SyscallError> {
    let mut count = 0usize;
    while count < COUNT {
        let entry_ptr = vector_ptr
            .checked_add(count * core::mem::size_of::<usize>())
            .ok_or(SyscallError::Fault)?;
        let string_ptr = read_user_usize(memory, entry_ptr)?;
        if string_ptr == 0 {
            break;
        }
        lengths[count] = copy_user_c_string(memory, string_ptr, &mut entries[count])
            .map_err(map_exec_string_error)?;
        count += 1;
    }
    if count == COUNT {
        let next_ptr = vector_ptr
            .checked_add(COUNT * core::mem::size_of::<usize>())
            .ok_or(SyscallError::Fault)?;
        if read_user_usize(memory, next_ptr)? != 0 {
            return Err(SyscallError::MessageTooLong);
        }
    }
    Ok(count)
}

// 将 exec string error 映射为调用方需要的错误码或状态。
const fn map_exec_string_error(error: SyscallError) -> SyscallError {
    match error {
        SyscallError::NameTooLong => SyscallError::MessageTooLong,
        other => other,
    }
}
