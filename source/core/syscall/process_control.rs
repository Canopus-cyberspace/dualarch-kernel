use super::*;

// IOPRIO_WHO_PROCESS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IOPRIO_WHO_PROCESS: usize = 1;
// IOPRIO_WHO_PGRP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IOPRIO_WHO_PGRP: usize = 2;
// IOPRIO_WHO_USER 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IOPRIO_WHO_USER: usize = 3;
// IOPRIO_CLASS_NONE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IOPRIO_CLASS_NONE: usize = 0;
// IOPRIO_CLASS_RT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IOPRIO_CLASS_RT: usize = 1;
// IOPRIO_CLASS_BE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IOPRIO_CLASS_BE: usize = 2;
// IOPRIO_CLASS_IDLE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IOPRIO_CLASS_IDLE: usize = 3;
// IOPRIO_CLASS_SHIFT 表示地址或页布局参数，底层地址计算必须和它保持一致。
const IOPRIO_CLASS_SHIFT: usize = 13;
// IOPRIO_PRIO_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const IOPRIO_PRIO_MASK: usize = (1 << IOPRIO_CLASS_SHIFT) - 1;
// IOPRIO_PRIO_NUM 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IOPRIO_PRIO_NUM: usize = 8;
// KCMP_FILE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KCMP_FILE: usize = 0;
// KCMP_VM 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KCMP_VM: usize = 1;
// KCMP_FILES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KCMP_FILES: usize = 2;
// KCMP_FS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KCMP_FS: usize = 3;
// KCMP_SIGHAND 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KCMP_SIGHAND: usize = 4;
// KCMP_IO 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KCMP_IO: usize = 5;
// KCMP_SYSVSEM 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KCMP_SYSVSEM: usize = 6;
// KCMP_EPOLL_TFD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KCMP_EPOLL_TFD: usize = 7;
// KCMP_TYPES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KCMP_TYPES: usize = 8;

// sys_setpgid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setpgid(frame: SyscallFrame, current_pid: Pid) -> isize {
    let target = match pid_arg_or_current(frame.arg(0), current_pid) {
        Ok(pid) => pid,
        Err(error) => return error.errno(),
    };
    let group = match process_group_arg_or_target(frame.arg(1), target) {
        Ok(pid) => pid,
        Err(error) => return error.errno(),
    };

    match single_set_process_group(target, group) {
        Ok(()) => 0,
        Err(error) => map_process_control_error(error).errno(),
    }
}

// sys_getpgid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getpgid(frame: SyscallFrame, current_pid: Pid) -> isize {
    let pid = match pid_arg_or_current(frame.arg(0), current_pid) {
        Ok(pid) => pid,
        Err(error) => return error.errno(),
    };

    match single_process_group(pid) {
        Ok(group) => pid_to_syscall_return(group),
        Err(error) => map_process_control_error(error).errno(),
    }
}

// sys_getsid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getsid(frame: SyscallFrame, current_pid: Pid) -> isize {
    let pid = match pid_arg_or_current(frame.arg(0), current_pid) {
        Ok(pid) => pid,
        Err(error) => return error.errno(),
    };

    match single_session(pid) {
        Ok(session) => pid_to_syscall_return(session),
        Err(error) => map_process_control_error(error).errno(),
    }
}

// sys_setsid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setsid(current_pid: Pid) -> isize {
    match single_create_session(current_pid) {
        Ok(session) => pid_to_syscall_return(session),
        Err(error) => map_process_control_error(error).errno(),
    }
}

// sys_umask 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_umask(frame: SyscallFrame) -> isize {
    single_replace_file_creation_mask(frame.arg(0) & FILE_CREATION_MASK_BITS) as isize
}

// sys_getuid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getuid(current_pid: Pid) -> isize {
    credentials_for_process(current_pid.value()).real_uid() as isize
}

// sys_geteuid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_geteuid(current_pid: Pid) -> isize {
    credentials_for_process(current_pid.value()).effective_uid() as isize
}

// sys_getgid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getgid(current_pid: Pid) -> isize {
    credentials_for_process(current_pid.value()).real_gid() as isize
}

// sys_getegid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getegid(current_pid: Pid) -> isize {
    credentials_for_process(current_pid.value()).effective_gid() as isize
}

// sys_setuid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setuid(frame: SyscallFrame, current_pid: Pid) -> isize {
    let uid = match required_credential_id(frame.arg(0)) {
        Ok(uid) => uid,
        Err(error) => return error.errno(),
    };
    let current = credentials_for_process(current_pid.value());
    commit_credentials(current_pid, current.set_uid(uid))
}

// sys_setgid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setgid(frame: SyscallFrame, current_pid: Pid) -> isize {
    let gid = match required_credential_id(frame.arg(0)) {
        Ok(gid) => gid,
        Err(error) => return error.errno(),
    };
    let current = credentials_for_process(current_pid.value());
    commit_credentials(current_pid, current.set_gid(gid))
}

// sys_setreuid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setreuid(frame: SyscallFrame, current_pid: Pid) -> isize {
    let (real, effective) = match optional_credential_pair(frame) {
        Ok(ids) => ids,
        Err(error) => return error.errno(),
    };
    let current = credentials_for_process(current_pid.value());
    commit_credentials(current_pid, current.set_reuid(real, effective))
}

// sys_setregid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setregid(frame: SyscallFrame, current_pid: Pid) -> isize {
    let (real, effective) = match optional_credential_pair(frame) {
        Ok(ids) => ids,
        Err(error) => return error.errno(),
    };
    let current = credentials_for_process(current_pid.value());
    commit_credentials(current_pid, current.set_regid(real, effective))
}

// sys_setresuid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setresuid(frame: SyscallFrame, current_pid: Pid) -> isize {
    let (real, effective, saved) = match optional_credential_triplet(frame) {
        Ok(ids) => ids,
        Err(error) => return error.errno(),
    };
    let current = credentials_for_process(current_pid.value());
    commit_credentials(current_pid, current.set_resuid(real, effective, saved))
}

// sys_setresgid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setresgid(frame: SyscallFrame, current_pid: Pid) -> isize {
    let (real, effective, saved) = match optional_credential_triplet(frame) {
        Ok(ids) => ids,
        Err(error) => return error.errno(),
    };
    let current = credentials_for_process(current_pid.value());
    commit_credentials(current_pid, current.set_resgid(real, effective, saved))
}

// sys_getresuid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getresuid<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    current_pid: Pid,
) -> isize {
    let credentials = credentials_for_process(current_pid.value());
    write_credential_triplet(
        memory,
        [frame.arg(0), frame.arg(1), frame.arg(2)],
        [
            credentials.real_uid(),
            credentials.effective_uid(),
            credentials.saved_uid(),
        ],
    )
}

// sys_getresgid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getresgid<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    current_pid: Pid,
) -> isize {
    let credentials = credentials_for_process(current_pid.value());
    write_credential_triplet(
        memory,
        [frame.arg(0), frame.arg(1), frame.arg(2)],
        [
            credentials.real_gid(),
            credentials.effective_gid(),
            credentials.saved_gid(),
        ],
    )
}

// sys_setfsuid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setfsuid(frame: SyscallFrame, current_pid: Pid) -> isize {
    let current = credentials_for_process(current_pid.value());
    let previous = current.filesystem_uid();
    let next = optional_credential_id(frame.arg(0))
        .ok()
        .flatten()
        .map(|uid| current.set_fsuid(uid))
        .unwrap_or(current);
    let _ = replace_process_credentials(current_pid.value(), next);
    previous as isize
}

// sys_setfsgid 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setfsgid(frame: SyscallFrame, current_pid: Pid) -> isize {
    let current = credentials_for_process(current_pid.value());
    let previous = current.filesystem_gid();
    let next = optional_credential_id(frame.arg(0))
        .ok()
        .flatten()
        .map(|gid| current.set_fsgid(gid))
        .unwrap_or(current);
    let _ = replace_process_credentials(current_pid.value(), next);
    previous as isize
}

// sys_capget 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_capget<R: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> isize {
    let header_ptr = frame.arg(0);
    let data_ptr = frame.arg(1);
    let header = match read_capability_header(memory, header_ptr) {
        Ok(header) => header,
        Err(error) => return error.errno(),
    };
    let words = match capability_words(header.version) {
        Some(words) => words,
        None => {
            let _ = write_capability_version(memory, header_ptr, LINUX_CAPABILITY_VERSION_3);
            return SyscallError::Invalid.errno();
        }
    };
    let target_pid = match capability_target_pid(header.pid, current_pid) {
        Ok(pid) => pid,
        Err(error) => return error.errno(),
    };
    if data_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    let credentials = credentials_for_process(target_pid.value());
    match write_capability_data(memory, data_ptr, words, credentials) {
        Ok(()) => 0,
        Err(error) => error.errno(),
    }
}

// sys_capset 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_capset<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> isize {
    let header_ptr = frame.arg(0);
    let data_ptr = frame.arg(1);
    let header = match read_capability_header(memory, header_ptr) {
        Ok(header) => header,
        Err(error) => return error.errno(),
    };
    let words = match capability_words(header.version) {
        Some(words) => words,
        None => {
            return SyscallError::Invalid.errno();
        }
    };
    let target_pid = match capability_target_pid(header.pid, current_pid) {
        Ok(pid) => pid,
        Err(error) => return error.errno(),
    };
    if data_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    let (effective, permitted, inheritable) = match read_capability_data(memory, data_ptr, words) {
        Ok(sets) => sets,
        Err(error) => return error.errno(),
    };
    if (effective | permitted | inheritable) & !PROCESS_CAPABILITY_MASK != 0 {
        return SyscallError::Invalid.errno();
    }
    let current = credentials_for_process(target_pid.value());
    commit_credentials(
        target_pid,
        current.set_capability_sets(effective, permitted, inheritable),
    )
}

// commit_credentials 是 系统调用兼容层 的辅助函数，负责 commit credentials 相关的状态更新或结果计算。
fn commit_credentials(
    current_pid: Pid,
    next: Result<ProcessCredentials, CredentialChangeError>,
) -> isize {
    let next = match next {
        Ok(credentials) => credentials,
        Err(CredentialChangeError::PermissionDenied) => {
            return SyscallError::OperationNotPermitted.errno()
        }
    };
    if replace_process_credentials(current_pid.value(), next) {
        0
    } else {
        SyscallError::NoMemory.errno()
    }
}

// optional_credential_id 是 系统调用兼容层 的辅助函数，负责 optional credential id 相关的状态更新或结果计算。
pub(super) fn optional_credential_id(raw: usize) -> Result<Option<u32>, SyscallError> {
    if raw == usize::MAX || raw == u32::MAX as usize {
        return Ok(None);
    }
    if raw > u32::MAX as usize {
        Err(SyscallError::Invalid)
    } else {
        Ok(Some(raw as u32))
    }
}

// optional_credential_pair 是 系统调用兼容层 的辅助函数，负责 optional credential pair 相关的状态更新或结果计算。
fn optional_credential_pair(
    frame: SyscallFrame,
) -> Result<(Option<u32>, Option<u32>), SyscallError> {
    Ok((
        optional_credential_id(frame.arg(0))?,
        optional_credential_id(frame.arg(1))?,
    ))
}

// optional_credential_triplet 是 系统调用兼容层 的辅助函数，负责 optional credential triplet 相关的状态更新或结果计算。
fn optional_credential_triplet(
    frame: SyscallFrame,
) -> Result<(Option<u32>, Option<u32>, Option<u32>), SyscallError> {
    Ok((
        optional_credential_id(frame.arg(0))?,
        optional_credential_id(frame.arg(1))?,
        optional_credential_id(frame.arg(2))?,
    ))
}

// required_credential_id 是 系统调用兼容层 的辅助函数，负责 required credential id 相关的状态更新或结果计算。
fn required_credential_id(raw: usize) -> Result<u32, SyscallError> {
    optional_credential_id(raw)?.ok_or(SyscallError::Invalid)
}

// 写入 credential triplet，同时集中处理短写、地址错误或输出失败。
fn write_credential_triplet<W: UserMemoryWriter>(
    memory: &W,
    addresses: [usize; 3],
    values: [u32; 3],
) -> isize {
    if addresses.into_iter().any(|address| address == 0) {
        return SyscallError::Fault.errno();
    }
    let mut index = 0usize;
    while index < addresses.len() {
        if copy_to_user(memory, addresses[index], &values[index].to_le_bytes()).is_err() {
            return SyscallError::Fault.errno();
        }
        index += 1;
    }
    0
}

// CapabilityHeader 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CapabilityHeader {
    version: u32,
    pid: i32,
}

// 读取 capability header，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_capability_header<R: UserMemoryReader>(
    memory: &R,
    header_ptr: usize,
) -> Result<CapabilityHeader, SyscallError> {
    if header_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let mut raw = [0u8; LINUX_CAPABILITY_HEADER_SIZE];
    copy_from_user(memory, header_ptr, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok(CapabilityHeader {
        version: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        pid: i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
    })
}

// 写入 capability version，同时集中处理短写、地址错误或输出失败。
fn write_capability_version<W: UserMemoryWriter>(
    memory: &W,
    header_ptr: usize,
    version: u32,
) -> Result<(), SyscallError> {
    copy_to_user(memory, header_ptr, &version.to_le_bytes()).map_err(|_| SyscallError::Fault)
}

// capability_words 是 系统调用兼容层 的辅助函数，负责 capability words 相关的状态更新或结果计算。
const fn capability_words(version: u32) -> Option<usize> {
    match version {
        LINUX_CAPABILITY_VERSION_1 => Some(LINUX_CAPABILITY_U32S_1),
        LINUX_CAPABILITY_VERSION_2 => Some(LINUX_CAPABILITY_U32S_2),
        LINUX_CAPABILITY_VERSION_3 => Some(LINUX_CAPABILITY_U32S_3),
        _ => None,
    }
}

// capability_target_pid 是 系统调用兼容层 的辅助函数，负责 capability target pid 相关的状态更新或结果计算。
fn capability_target_pid(raw_pid: i32, current_pid: Pid) -> Result<Pid, SyscallError> {
    if raw_pid < 0 {
        return Err(SyscallError::Invalid);
    }
    if raw_pid == 0 || raw_pid as usize == current_pid.value() {
        return Ok(current_pid);
    }
    Err(SyscallError::NoProcess)
}

// 写入 capability data，同时集中处理短写、地址错误或输出失败。
fn write_capability_data<W: UserMemoryWriter>(
    memory: &W,
    data_ptr: usize,
    words: usize,
    credentials: ProcessCredentials,
) -> Result<(), SyscallError> {
    write_capability_mask(
        memory,
        data_ptr,
        words,
        0,
        credentials.effective_capabilities(),
    )?;
    write_capability_mask(
        memory,
        data_ptr,
        words,
        4,
        credentials.permitted_capabilities(),
    )?;
    write_capability_mask(
        memory,
        data_ptr,
        words,
        8,
        credentials.inheritable_capabilities(),
    )
}

// 写入 capability mask，同时集中处理短写、地址错误或输出失败。
fn write_capability_mask<W: UserMemoryWriter>(
    memory: &W,
    data_ptr: usize,
    words: usize,
    field_offset: usize,
    mask: u64,
) -> Result<(), SyscallError> {
    let mut word = 0usize;
    while word < words {
        let value = if word == 0 {
            mask as u32
        } else {
            (mask >> 32) as u32
        };
        let target = match data_ptr
            .checked_add(word * LINUX_CAPABILITY_DATA_SIZE)
            .and_then(|base| base.checked_add(field_offset))
        {
            Some(target) => target,
            None => return Err(SyscallError::Fault),
        };
        if copy_to_user(memory, target, &value.to_le_bytes()).is_err() {
            return Err(SyscallError::Fault);
        }
        word += 1;
    }
    Ok(())
}

// 读取 capability data，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_capability_data<R: UserMemoryReader>(
    memory: &R,
    data_ptr: usize,
    words: usize,
) -> Result<(u64, u64, u64), SyscallError> {
    let mut effective = 0u64;
    let mut permitted = 0u64;
    let mut inheritable = 0u64;
    let mut word = 0usize;
    while word < words {
        let base = data_ptr
            .checked_add(word * LINUX_CAPABILITY_DATA_SIZE)
            .ok_or(SyscallError::Fault)?;
        let shift = if word == 0 { 0 } else { 32 };
        effective |= (read_capability_u32(memory, base)? as u64) << shift;
        permitted |= (read_capability_u32(memory, base.checked_add(4).ok_or(SyscallError::Fault)?)?
            as u64)
            << shift;
        inheritable |=
            (read_capability_u32(memory, base.checked_add(8).ok_or(SyscallError::Fault)?)? as u64)
                << shift;
        word += 1;
    }
    Ok((effective, permitted, inheritable))
}

// 读取 capability u32，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_capability_u32<R: UserMemoryReader>(
    memory: &R,
    address: usize,
) -> Result<u32, SyscallError> {
    let mut raw = [0u8; 4];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok(u32::from_le_bytes(raw))
}

// sys_getpriority 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getpriority(frame: SyscallFrame, current_pid: Pid) -> isize {
    match priority_target(frame.arg(0), frame.arg(1), current_pid) {
        Ok(pid) => match single_priority(pid) {
            Ok(nice) => LINUX_NICE_BIAS - nice as isize,
            Err(error) => map_process_control_error(error).errno(),
        },
        Err(error) => error.errno(),
    }
}

// sys_setpriority 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setpriority(frame: SyscallFrame, current_pid: Pid) -> isize {
    let target = match priority_target(frame.arg(0), frame.arg(1), current_pid) {
        Ok(pid) => pid,
        Err(error) => return error.errno(),
    };
    let nice = clamp_nice(frame.arg(2) as isize);
    match single_set_priority(target, nice) {
        Ok(()) => 0,
        Err(error) => map_process_control_error(error).errno(),
    }
}

// sys_ioprio_get 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_ioprio_get(frame: SyscallFrame, current_pid: Pid) -> isize {
    match ioprio_target(frame.arg(0), frame.arg(1), current_pid) {
        Ok(pid) => match single_io_priority(pid) {
            Ok(priority) => priority as isize,
            Err(error) => map_process_control_error(error).errno(),
        },
        Err(error) => error.errno(),
    }
}

// sys_ioprio_set 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_ioprio_set(frame: SyscallFrame, current_pid: Pid) -> isize {
    let priority = match validate_ioprio_value(frame.arg(2)) {
        Ok(priority) => priority,
        Err(error) => return error.errno(),
    };
    let target = match ioprio_target(frame.arg(0), frame.arg(1), current_pid) {
        Ok(pid) => pid,
        Err(error) => return error.errno(),
    };
    match single_set_io_priority(target, priority) {
        Ok(()) => 0,
        Err(error) => map_process_control_error(error).errno(),
    }
}

// priority_target 是 系统调用兼容层 的辅助函数，负责 priority target 相关的状态更新或结果计算。
fn priority_target(which: usize, who: usize, current_pid: Pid) -> Result<Pid, SyscallError> {
    match which {
        PRIO_PROCESS => pid_arg_or_current(who, current_pid),
        PRIO_PGRP => {
            let current_group = single_process_group(current_pid)
                .map_err(map_process_control_error)?
                .value();
            if who == 0 || who == current_group {
                Ok(current_pid)
            } else {
                Err(SyscallError::NoProcess)
            }
        }
        PRIO_USER => {
            if who == 0 {
                Ok(current_pid)
            } else {
                Err(SyscallError::NoProcess)
            }
        }
        _ => Err(SyscallError::Invalid),
    }
}

// ioprio_target 是 系统调用兼容层 的辅助函数，负责 ioprio target 相关的状态更新或结果计算。
fn ioprio_target(which: usize, who: usize, current_pid: Pid) -> Result<Pid, SyscallError> {
    match which {
        IOPRIO_WHO_PROCESS => pid_arg_or_current(who, current_pid),
        IOPRIO_WHO_PGRP => {
            let current_group = single_process_group(current_pid)
                .map_err(map_process_control_error)?
                .value();
            if who == 0 || who == current_group {
                Ok(current_pid)
            } else {
                Err(SyscallError::NoProcess)
            }
        }
        IOPRIO_WHO_USER => {
            if who == 0 {
                Ok(current_pid)
            } else {
                Err(SyscallError::NoProcess)
            }
        }
        _ => Err(SyscallError::Invalid),
    }
}

// 校验 ioprio value，提前拒绝越界、空指针或不受支持的组合。
fn validate_ioprio_value(value: usize) -> Result<usize, SyscallError> {
    let class = value >> IOPRIO_CLASS_SHIFT;
    let priority = value & IOPRIO_PRIO_MASK;
    match class {
        IOPRIO_CLASS_NONE if priority == 0 => Ok(value),
        IOPRIO_CLASS_RT | IOPRIO_CLASS_BE | IOPRIO_CLASS_IDLE if priority < IOPRIO_PRIO_NUM => {
            Ok(value)
        }
        _ => Err(SyscallError::Invalid),
    }
}

// sys_personality_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_personality_process(frame: SyscallFrame, process: &mut Process) -> isize {
    let requested = frame.arg(0);
    let previous = process.personality();
    if requested == PERSONALITY_QUERY {
        return previous as isize;
    }
    match validate_personality_value(requested) {
        Ok(next) => {
            let _ = process.replace_personality(next);
            previous as isize
        }
        Err(error) => error.errno(),
    }
}

// sys_personality_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_personality_single(frame: SyscallFrame) -> isize {
    let requested = frame.arg(0);
    let previous = single_personality();
    if requested == PERSONALITY_QUERY {
        return previous as isize;
    }
    match validate_personality_value(requested) {
        Ok(next) => {
            let _ = single_replace_personality(next);
            previous as isize
        }
        Err(error) => error.errno(),
    }
}

// 校验 personality value，提前拒绝越界、空指针或不受支持的组合。
fn validate_personality_value(value: usize) -> Result<usize, SyscallError> {
    if value > u32::MAX as usize {
        return Err(SyscallError::Invalid);
    }
    if value & !(PERSONALITY_PER_MASK | PERSONALITY_SUPPORTED_FLAGS) != 0 {
        return Err(SyscallError::Invalid);
    }
    if value & PERSONALITY_PER_MASK > PERSONALITY_MAX_DOMAIN {
        return Err(SyscallError::Invalid);
    }
    Ok(value)
}

// sys_pidfd_open 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_pidfd_open<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    nofile_limit: usize,
) -> isize {
    let pid = match pidfd_open_pid(frame.arg(0)) {
        Ok(pid) => pid,
        Err(error) => return error.errno(),
    };
    let flags = frame.arg(1);
    if flags & !PIDFD_NONBLOCK != 0 {
        return SyscallError::Invalid.errno();
    }
    if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 1) {
        return error.errno();
    }

    match vfs.pidfd_open(pid, flags & PIDFD_NONBLOCK != 0) {
        Ok(fd) => limit_new_fd(vfs, fd, nofile_limit),
        Err(VfsRuntimeError::Vfs(VfsError::PathNotFound)) => SyscallError::NoProcess.errno(),
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_pidfd_send_signal 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_pidfd_send_signal<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> SyscallOutcome {
    let signal = frame.arg(1);
    if frame.arg(3) != 0 {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    if signal != 0 && !signal_is_valid(signal) {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    let info = match read_pidfd_siginfo(memory, frame.arg(2), signal) {
        Ok(Some(info)) => info,
        Ok(None) => QueuedSignalInfo::signal(signal),
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };

    let target = match vfs.fd_process_id(frame.arg(0)) {
        Ok(Some(pid)) => pid,
        Ok(None) => return SyscallOutcome::Return(SyscallError::BadFileDescriptor.errno()),
        Err(error) => return SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    };
    let Some(target_snapshot) = single_proc_snapshot(target) else {
        return SyscallOutcome::Return(SyscallError::NoProcess.errno());
    };
    if target_snapshot.exited() {
        return SyscallOutcome::Return(SyscallError::NoProcess.errno());
    }
    if !pidfd_signal_permitted(current_pid, target) {
        return SyscallOutcome::Return(SyscallError::OperationNotPermitted.errno());
    }
    if signal == 0 {
        return SyscallOutcome::Return(0);
    }
    match single_apply_signal_info_to_pid(target, info) {
        Some(SignalEffect::Terminate) if target.value() != current_pid.value() => {
            SyscallOutcome::RemoteExit {
                exit: ExitState::new(target, ExitCode::from_signal(signal)),
                value: 0,
            }
        }
        Some(_) => SyscallOutcome::Return(0),
        None => SyscallOutcome::Return(SyscallError::NoProcess.errno()),
    }
}

// sys_pidfd_getfd 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_pidfd_getfd<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    current_pid: Pid,
    nofile_limit: usize,
) -> isize {
    if frame.arg(2) != 0 {
        return SyscallError::Invalid.errno();
    }
    let target = match vfs.fd_pidfd_pid(frame.arg(0)) {
        Ok(Some(pid)) => pid,
        Ok(None) => return SyscallError::BadFileDescriptor.errno(),
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    let Some(target_snapshot) = single_proc_snapshot(target) else {
        return SyscallError::NoProcess.errno();
    };
    if target_snapshot.exited() {
        return SyscallError::NoProcess.errno();
    }
    if !pidfd_getfd_permitted(current_pid, target) {
        return SyscallError::OperationNotPermitted.errno();
    }
    if let Err(error) = ensure_new_fd_capacity(vfs, nofile_limit, 1) {
        return error.errno();
    }
    match vfs.duplicate_process_fd(current_pid, target, frame.arg(1), true) {
        Ok(fd) => limit_new_fd(vfs, fd, nofile_limit),
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_kcmp 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_kcmp<V: SyscallVfs>(frame: SyscallFrame, vfs: &V, current_pid: Pid) -> isize {
    let pid1 = match kcmp_pid_arg(frame.arg(0)) {
        Ok(pid) => pid,
        Err(error) => return error.errno(),
    };
    let pid2 = match kcmp_pid_arg(frame.arg(1)) {
        Ok(pid) => pid,
        Err(error) => return error.errno(),
    };
    let compare_type = frame.arg(2);
    if compare_type >= KCMP_TYPES {
        return SyscallError::Invalid.errno();
    }
    if !kcmp_process_live(pid1) || !kcmp_process_live(pid2) {
        return SyscallError::NoProcess.errno();
    }
    if !kcmp_compare_permitted(current_pid, pid1) || !kcmp_compare_permitted(current_pid, pid2) {
        return SyscallError::OperationNotPermitted.errno();
    }

    match compare_type {
        KCMP_FILE => match vfs.kcmp_file(pid1, pid2, frame.arg(3), frame.arg(4)) {
            Ok(value) => value as isize,
            Err(error) => kcmp_vfs_error(error).errno(),
        },
        KCMP_VM | KCMP_SIGHAND => {
            kcmp_compare_ids(kcmp_thread_group_id(pid1), kcmp_thread_group_id(pid2))
        }
        KCMP_FILES => match vfs.kcmp_files(pid1, pid2) {
            Ok(value) => value as isize,
            Err(error) => kcmp_vfs_error(error).errno(),
        },
        KCMP_FS | KCMP_IO => kcmp_compare_ids(pid1.value(), pid2.value()),
        KCMP_SYSVSEM => kcmp_compare_ids(kcmp_sysvsem_group_id(pid1), kcmp_sysvsem_group_id(pid2)),
        KCMP_EPOLL_TFD => SyscallError::NotSupported.errno(),
        _ => SyscallError::Invalid.errno(),
    }
}

// 处理 pidfd open pid 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn pidfd_open_pid(raw: usize) -> Result<Pid, SyscallError> {
    if raw == 0 || raw > i32::MAX as usize {
        return Err(SyscallError::Invalid);
    }
    if raw > PIDFD_MAX_PID {
        return Err(SyscallError::Invalid);
    }
    Ok(Pid::new(raw))
}

// 读取 pidfd siginfo，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_pidfd_siginfo<R: UserMemoryReader>(
    memory: &R,
    info_ptr: usize,
    signal: usize,
) -> Result<Option<QueuedSignalInfo>, SyscallError> {
    if info_ptr == 0 {
        return Ok(None);
    }
    let mut raw = [0u8; LINUX_SIGINFO_SIZE];
    copy_from_user(memory, info_ptr, &mut raw).map_err(|_| SyscallError::Fault)?;
    let signo = read_siginfo_i32(&raw, LINUX_SIGINFO_SIGNO_OFFSET);
    let code = read_siginfo_i32(&raw, LINUX_SIGINFO_CODE_OFFSET);
    if signo < 0 || signo as usize != signal || code != SI_QUEUE {
        return Err(SyscallError::Invalid);
    }
    Ok(Some(QueuedSignalInfo::queued(
        signal,
        code,
        read_siginfo_i32(&raw, LINUX_SIGINFO_PID_OFFSET).max(0) as usize,
        read_siginfo_i32(&raw, LINUX_SIGINFO_UID_OFFSET).max(0) as usize,
        read_siginfo_usize(&raw, LINUX_SIGINFO_STATUS_OFFSET),
    )))
}

// 读取 siginfo i32，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_siginfo_i32(raw: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
    ])
}

// 读取 siginfo usize，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_siginfo_usize(raw: &[u8], offset: usize) -> usize {
    let mut value = [0u8; core::mem::size_of::<usize>()];
    value.copy_from_slice(&raw[offset..offset + core::mem::size_of::<usize>()]);
    usize::from_le_bytes(value)
}

// 维护 pidfd signal permitted 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn pidfd_signal_permitted(current_pid: Pid, target_pid: Pid) -> bool {
    pidfd_same_user_or_capability(current_pid, target_pid, CAP_KILL)
}

// 处理 pidfd getfd permitted 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn pidfd_getfd_permitted(current_pid: Pid, target_pid: Pid) -> bool {
    pidfd_same_user_or_capability(current_pid, target_pid, CAP_SYS_PTRACE)
}

// 处理 pidfd same user or capability 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn pidfd_same_user_or_capability(current_pid: Pid, target_pid: Pid, capability: usize) -> bool {
    if current_pid == target_pid {
        return true;
    }
    let current = credentials_for_process(current_pid.value());
    if current.has_effective_capability(capability) {
        return true;
    }
    let target = credentials_for_process(target_pid.value());
    current.real_uid() == target.real_uid()
        || current.real_uid() == target.saved_uid()
        || current.effective_uid() == target.real_uid()
        || current.effective_uid() == target.saved_uid()
}

// kcmp_pid_arg 是 系统调用兼容层 的辅助函数，负责 kcmp pid arg 相关的状态更新或结果计算。
fn kcmp_pid_arg(raw: usize) -> Result<Pid, SyscallError> {
    if raw == 0 || raw > i32::MAX as usize || raw > PIDFD_MAX_PID {
        Err(SyscallError::NoProcess)
    } else {
        Ok(Pid::new(raw))
    }
}

// kcmp_process_live 是 系统调用兼容层 的辅助函数，负责 kcmp process live 相关的状态更新或结果计算。
fn kcmp_process_live(pid: Pid) -> bool {
    single_proc_snapshot(pid).is_some_and(|snapshot| !snapshot.exited())
}

// kcmp_compare_permitted 是 系统调用兼容层 的辅助函数，负责 kcmp compare permitted 相关的状态更新或结果计算。
fn kcmp_compare_permitted(current_pid: Pid, target_pid: Pid) -> bool {
    ptrace_access_permitted(current_pid, target_pid)
}

// kcmp_thread_group_id 是 系统调用兼容层 的辅助函数，负责 kcmp thread group id 相关的状态更新或结果计算。
fn kcmp_thread_group_id(pid: Pid) -> usize {
    single_thread_group(pid).unwrap_or(pid).value()
}

// kcmp_sysvsem_group_id 是 系统调用兼容层 的辅助函数，负责 kcmp sysvsem group id 相关的状态更新或结果计算。
fn kcmp_sysvsem_group_id(pid: Pid) -> usize {
    single_sysvsem_group(pid).unwrap_or(pid.value())
}

// kcmp_compare_ids 是 系统调用兼容层 的辅助函数，负责 kcmp compare ids 相关的状态更新或结果计算。
const fn kcmp_compare_ids(left: usize, right: usize) -> isize {
    if left == right {
        0
    } else if left < right {
        1
    } else {
        2
    }
}

// 把 kcmp vfs error 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
const fn kcmp_vfs_error(error: VfsRuntimeError) -> SyscallError {
    match error {
        VfsRuntimeError::Vfs(VfsError::PathNotFound) => SyscallError::NoProcess,
        other => map_vfs_runtime_error(other),
    }
}

// clamp_nice 是 系统调用兼容层 的辅助函数，负责 clamp nice 相关的状态更新或结果计算。
const fn clamp_nice(value: isize) -> i32 {
    if value < NICE_MIN {
        NICE_MIN as i32
    } else if value > NICE_MAX {
        NICE_MAX as i32
    } else {
        value as i32
    }
}

// 引入 tests 子模块，将tests 相关逻辑从当前入口拆开。
#[cfg(test)]
mod tests {
    use super::*;

    // ioprio_value_validation_matches_linux_classes 是 系统调用兼容层 的辅助函数，负责 ioprio value validation matches linux classes 相关的状态更新或结果计算。
    #[test]
    fn ioprio_value_validation_matches_linux_classes() {
        assert_eq!(validate_ioprio_value(0), Ok(0));
        assert_eq!(
            validate_ioprio_value((IOPRIO_CLASS_BE << IOPRIO_CLASS_SHIFT) | 7),
            Ok((IOPRIO_CLASS_BE << IOPRIO_CLASS_SHIFT) | 7)
        );
        assert_eq!(
            validate_ioprio_value((IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT) | 8),
            Err(SyscallError::Invalid)
        );
        assert_eq!(
            validate_ioprio_value((IOPRIO_CLASS_NONE << IOPRIO_CLASS_SHIFT) | 1),
            Err(SyscallError::Invalid)
        );
        assert_eq!(
            validate_ioprio_value((4 << IOPRIO_CLASS_SHIFT) | 0),
            Err(SyscallError::Invalid)
        );
    }

    // personality_value_validation_accepts_linux_uapi_domains 是 系统调用兼容层 的辅助函数，负责 personality value validation accepts linux uapi domains 相关的状态更新或结果计算。
    #[test]
    fn personality_value_validation_accepts_linux_uapi_domains() {
        assert_eq!(validate_personality_value(0), Ok(0));
        assert_eq!(
            validate_personality_value(
                0x0001 | PERSONALITY_FLAG_STICKY_TIMEOUTS | PERSONALITY_FLAG_MMAP_PAGE_ZERO
            ),
            Ok(0x0001 | PERSONALITY_FLAG_STICKY_TIMEOUTS | PERSONALITY_FLAG_MMAP_PAGE_ZERO)
        );
        assert_eq!(
            validate_personality_value(0x000f | PERSONALITY_FLAG_ADDR_LIMIT_32BIT),
            Ok(0x000f | PERSONALITY_FLAG_ADDR_LIMIT_32BIT)
        );
        assert_eq!(
            validate_personality_value(PERSONALITY_MAX_DOMAIN + 1),
            Err(SyscallError::Invalid)
        );
        assert_eq!(
            validate_personality_value(1usize << 32),
            Err(SyscallError::Invalid)
        );
    }

    // personality_set_returns_previous_and_preserves_state_on_invalid 是 系统调用兼容层 的辅助函数，负责 personality set returns previous and preserves state on invalid 相关的状态更新或结果计算。
    #[test]
    fn personality_set_returns_previous_and_preserves_state_on_invalid() {
        let mut process = Process::new(Pid::new(42));
        let linux_svr4 =
            0x0001 | PERSONALITY_FLAG_STICKY_TIMEOUTS | PERSONALITY_FLAG_MMAP_PAGE_ZERO;
        assert_eq!(
            sys_personality_process(
                SyscallFrame::new(SYS_PERSONALITY, [linux_svr4, 0, 0, 0, 0, 0]),
                &mut process
            ),
            0
        );
        assert_eq!(process.personality(), linux_svr4);
        assert_eq!(
            sys_personality_process(
                SyscallFrame::new(SYS_PERSONALITY, [PERSONALITY_QUERY, 0, 0, 0, 0, 0]),
                &mut process
            ),
            linux_svr4 as isize
        );
        assert_eq!(
            sys_personality_process(
                SyscallFrame::new(SYS_PERSONALITY, [PERSONALITY_MAX_DOMAIN + 1, 0, 0, 0, 0, 0]),
                &mut process
            ),
            SyscallError::Invalid.errno()
        );
        assert_eq!(process.personality(), linux_svr4);
    }

    // 处理 pidfd open pid validation rejects invalid pid t values 的文件资源，统一 fd 所有权、权限检查和错误返回。
    #[test]
    fn pidfd_open_pid_validation_rejects_invalid_pid_t_values() {
        assert_eq!(pidfd_open_pid(1), Ok(Pid::new(1)));
        assert_eq!(pidfd_open_pid(0), Err(SyscallError::Invalid));
        assert_eq!(
            pidfd_open_pid(PIDFD_MAX_PID + 1),
            Err(SyscallError::Invalid)
        );
        assert_eq!(pidfd_open_pid(usize::MAX), Err(SyscallError::Invalid));
    }

    // 维护 pidfd siginfo validation accepts queued matching signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    #[test]
    fn pidfd_siginfo_validation_accepts_queued_matching_signal() {
        let memory = StaticUserMemory::with_siginfo(SIGCHLD, SI_QUEUE);
        assert_eq!(
            read_pidfd_siginfo(&memory, 0x1000, SIGCHLD),
            Ok(Some(QueuedSignalInfo::queued(SIGCHLD, SI_QUEUE, 0, 0, 0)))
        );
        assert_eq!(read_pidfd_siginfo(&memory, 0, SIGCHLD), Ok(None));
    }

    // 维护 pidfd siginfo validation rejects mismatched signal or code 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    #[test]
    fn pidfd_siginfo_validation_rejects_mismatched_signal_or_code() {
        let signal_mismatch = StaticUserMemory::with_siginfo(SIGCHLD, SI_QUEUE);
        assert_eq!(
            read_pidfd_siginfo(&signal_mismatch, 0x1000, SIGPIPE),
            Err(SyscallError::Invalid)
        );
        let code_mismatch = StaticUserMemory::with_siginfo(SIGCHLD, 0);
        assert_eq!(
            read_pidfd_siginfo(&code_mismatch, 0x1000, SIGCHLD),
            Err(SyscallError::Invalid)
        );
    }

    // StaticUserMemory 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
    struct StaticUserMemory {
        bytes: [u8; LINUX_SIGINFO_SIZE],
    }

    // 集中实现 StaticUserMemory 的方法，确保字段不变量只在类型内部被维护。
    impl StaticUserMemory {
        // 构造 with siginfo 对应值，并在入口处建立字段之间的不变量。
        fn with_siginfo(signal: usize, code: i32) -> Self {
            let mut bytes = [0u8; LINUX_SIGINFO_SIZE];
            put_i32(&mut bytes, LINUX_SIGINFO_SIGNO_OFFSET, signal as i32);
            put_i32(&mut bytes, LINUX_SIGINFO_CODE_OFFSET, code);
            Self { bytes }
        }
    }

    // 为 StaticUserMemory 实现 UserMemoryReader，让该类型满足上层抽象接口。
    impl UserMemoryReader for StaticUserMemory {
        // 读取 user，并在结果进入系统调用兼容层前完成边界和格式检查。
        fn read_user(
            &self,
            address: usize,
            out: &mut [u8],
        ) -> Result<(), crate::core::mm::UserCopyError> {
            if address != 0x1000 || out.len() > self.bytes.len() {
                return Err(crate::core::mm::UserCopyError::NotMapped);
            }
            out.copy_from_slice(&self.bytes[..out.len()]);
            Ok(())
        }
    }
}

// sys_getgroups 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getgroups<W: UserMemoryWriter>(frame: SyscallFrame, memory: &W) -> isize {
    let size = frame.arg(0);
    let list = frame.arg(1);
    let count = single_supplementary_group_count();
    if size == 0 {
        return count as isize;
    }
    if size < count {
        return SyscallError::Invalid.errno();
    }
    if list == 0 {
        return SyscallError::Fault.errno();
    }

    let mut index = 0usize;
    while index < count {
        let group = single_supplementary_group_at(index).unwrap_or(0) as u32;
        if write_user_u32_at(memory, list, index, group).is_err() {
            return SyscallError::Fault.errno();
        }
        index += 1;
    }

    count as isize
}

// sys_setgroups 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setgroups<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> isize {
    if credentials_for_process(current_pid.value()).effective_uid() != 0 {
        return SyscallError::OperationNotPermitted.errno();
    }
    let size = frame.arg(0);
    let list = frame.arg(1);
    if size > SUPPLEMENTARY_GROUP_MAX {
        return SyscallError::Invalid.errno();
    }
    if size != 0 && list == 0 {
        return SyscallError::Fault.errno();
    }

    let mut groups = [0usize; SUPPLEMENTARY_GROUP_MAX];
    let mut index = 0usize;
    while index < size {
        groups[index] = match read_user_u32_at(memory, list, index) {
            Ok(group) => group as usize,
            Err(error) => return error.errno(),
        };
        index += 1;
    }

    if single_replace_supplementary_groups(&groups[..size]) {
        0
    } else {
        SyscallError::Invalid.errno()
    }
}

// sys_getrlimit_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getrlimit_process<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    process: &Process,
) -> isize {
    let kind = match linux_resource_limit_kind(frame.arg(0)) {
        Some(kind) => kind,
        None => return SyscallError::Invalid.errno(),
    };
    write_resource_limit(memory, frame.arg(1), process.resource_limit(kind))
}

// sys_setrlimit_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setrlimit_process<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    process: &mut Process,
) -> isize {
    let kind = match linux_resource_limit_kind(frame.arg(0)) {
        Some(kind) => kind,
        None => return SyscallError::Invalid.errno(),
    };
    let limit = match read_resource_limit(memory, frame.arg(1)) {
        Ok(limit) => limit,
        Err(error) => return error.errno(),
    };
    set_resource_limit_process(process, kind, limit)
}

// sys_getrlimit_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getrlimit_single<W: UserMemoryWriter>(frame: SyscallFrame, memory: &W) -> isize {
    let kind = match linux_resource_limit_kind(frame.arg(0)) {
        Some(kind) => kind,
        None => return SyscallError::Invalid.errno(),
    };
    write_resource_limit(memory, frame.arg(1), single_resource_limit(kind))
}

// sys_setrlimit_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setrlimit_single<R: UserMemoryReader>(frame: SyscallFrame, memory: &R) -> isize {
    let kind = match linux_resource_limit_kind(frame.arg(0)) {
        Some(kind) => kind,
        None => return SyscallError::Invalid.errno(),
    };
    let limit = match read_resource_limit(memory, frame.arg(1)) {
        Ok(limit) => limit,
        Err(error) => return error.errno(),
    };
    set_resource_limit_single(kind, limit)
}

// sys_getrusage 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getrusage<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    current_pid: Pid,
) -> isize {
    let who = frame.arg(0) as isize;
    if !matches!(who, -1 | 0 | 1) {
        return SyscallError::Invalid.errno();
    }
    let usage = frame.arg(1);
    if usage == 0 {
        return SyscallError::Fault.errno();
    }

    let mut raw = [0u8; LINUX_RUSAGE_SIZE];
    if who == 0 || who == 1 {
        let cpu_time = process_cpu_time_value(current_pid.value());
        put_u64(&mut raw, 0, cpu_time.seconds() as u64);
        put_u64(&mut raw, 8, cpu_time.subsecond_micros() as u64);
    }
    if copy_to_user(memory, usage, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// sys_sysinfo 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sysinfo<W: UserMemoryWriter>(frame: SyscallFrame, memory: &W) -> isize {
    let info = frame.arg(0);
    if info == 0 {
        return SyscallError::Fault.errno();
    }

    let mut raw = [0u8; LINUX_SYSINFO_SIZE];
    put_u64(&mut raw, 0, (current_monotonic_micros() / 1_000_000) as u64);
    let frames = crate::core::mm::buddy::snapshot();
    put_u64(&mut raw, 32, (frames.total * PAGE_SIZE) as u64);
    put_u64(&mut raw, 40, (frames.free * PAGE_SIZE) as u64);
    put_u64(&mut raw, 48, SYSINFO_SHARED_RAM);
    put_u64(&mut raw, 56, SYSINFO_BUFFER_RAM);
    put_u64(&mut raw, 64, SYSINFO_TOTAL_SWAP);
    put_u64(&mut raw, 72, SYSINFO_FREE_SWAP);
    put_u16(&mut raw, 80, sysinfo_process_count());
    put_u64(&mut raw, 88, SYSINFO_TOTAL_HIGH);
    put_u64(&mut raw, 96, SYSINFO_FREE_HIGH);
    put_u32(&mut raw, 104, SYSINFO_MEM_UNIT);
    if copy_to_user(memory, info, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// sys_prctl_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_prctl_process<R: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &R,
    process: &mut Process,
) -> isize {
    match frame.arg(0) {
        PR_SET_PDEATHSIG => {
            if !prctl_unused_args_zero(frame, 2) {
                return SyscallError::Invalid.errno();
            }
            let signal = frame.arg(1);
            if signal != 0 && !signal_is_valid(signal) {
                return SyscallError::Invalid.errno();
            }
            process.set_parent_death_signal(signal);
            0
        }
        PR_GET_PDEATHSIG => {
            if !prctl_unused_args_zero(frame, 2) {
                return SyscallError::Invalid.errno();
            }
            write_prctl_u32(memory, frame.arg(1), process.parent_death_signal())
        }
        PR_GET_DUMPABLE => {
            if !prctl_unused_args_zero(frame, 1) {
                return SyscallError::Invalid.errno();
            }
            process.dumpable() as isize
        }
        PR_SET_DUMPABLE => {
            if !prctl_unused_args_zero(frame, 2) || frame.arg(1) > 1 {
                return SyscallError::Invalid.errno();
            }
            process.set_dumpable(frame.arg(1));
            0
        }
        PR_SET_NAME => {
            if !prctl_unused_args_zero(frame, 2) {
                return SyscallError::Invalid.errno();
            }
            match read_prctl_comm(memory, frame.arg(1)) {
                Ok(comm) => {
                    process.replace_comm(comm);
                    0
                }
                Err(error) => error.errno(),
            }
        }
        PR_GET_NAME => {
            if !prctl_unused_args_zero(frame, 2) {
                return SyscallError::Invalid.errno();
            }
            write_prctl_comm(memory, frame.arg(1), process.comm())
        }
        PR_SET_TIMERSLACK => {
            if !prctl_unused_args_zero(frame, 2) {
                return SyscallError::Invalid.errno();
            }
            process.set_timer_slack_ns(frame.arg(1));
            0
        }
        PR_GET_TIMERSLACK => {
            if !prctl_unused_args_zero(frame, 1) {
                return SyscallError::Invalid.errno();
            }
            process.timer_slack_ns() as isize
        }
        PR_SET_NO_NEW_PRIVS => {
            if frame.arg(1) != 1 || !prctl_unused_args_zero(frame, 2) {
                return SyscallError::Invalid.errno();
            }
            process.set_no_new_privs();
            0
        }
        PR_GET_NO_NEW_PRIVS => {
            if !prctl_unused_args_zero(frame, 1) {
                return SyscallError::Invalid.errno();
            }
            process.no_new_privs() as isize
        }
        _ => SyscallError::Invalid.errno(),
    }
}

// sys_prctl_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_prctl_single<R: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &R,
) -> isize {
    match frame.arg(0) {
        PR_SET_PDEATHSIG => {
            if !prctl_unused_args_zero(frame, 2) {
                return SyscallError::Invalid.errno();
            }
            let signal = frame.arg(1);
            if signal != 0 && !signal_is_valid(signal) {
                return SyscallError::Invalid.errno();
            }
            single_set_parent_death_signal(signal);
            0
        }
        PR_GET_PDEATHSIG => {
            if !prctl_unused_args_zero(frame, 2) {
                return SyscallError::Invalid.errno();
            }
            write_prctl_u32(memory, frame.arg(1), single_parent_death_signal())
        }
        PR_GET_DUMPABLE => {
            if !prctl_unused_args_zero(frame, 1) {
                return SyscallError::Invalid.errno();
            }
            single_dumpable() as isize
        }
        PR_SET_DUMPABLE => {
            if !prctl_unused_args_zero(frame, 2) || frame.arg(1) > 1 {
                return SyscallError::Invalid.errno();
            }
            single_set_dumpable(frame.arg(1));
            0
        }
        PR_SET_NAME => {
            if !prctl_unused_args_zero(frame, 2) {
                return SyscallError::Invalid.errno();
            }
            match read_prctl_comm(memory, frame.arg(1)) {
                Ok(comm) => {
                    single_replace_process_comm(comm);
                    0
                }
                Err(error) => error.errno(),
            }
        }
        PR_GET_NAME => {
            if !prctl_unused_args_zero(frame, 2) {
                return SyscallError::Invalid.errno();
            }
            write_prctl_comm(memory, frame.arg(1), single_process_comm())
        }
        PR_SET_TIMERSLACK => {
            if !prctl_unused_args_zero(frame, 2) {
                return SyscallError::Invalid.errno();
            }
            single_set_timer_slack_ns(frame.arg(1));
            0
        }
        PR_GET_TIMERSLACK => {
            if !prctl_unused_args_zero(frame, 1) {
                return SyscallError::Invalid.errno();
            }
            single_timer_slack_ns() as isize
        }
        PR_SET_NO_NEW_PRIVS => {
            if frame.arg(1) != 1 || !prctl_unused_args_zero(frame, 2) {
                return SyscallError::Invalid.errno();
            }
            single_set_no_new_privs();
            0
        }
        PR_GET_NO_NEW_PRIVS => {
            if !prctl_unused_args_zero(frame, 1) {
                return SyscallError::Invalid.errno();
            }
            single_no_new_privs() as isize
        }
        _ => SyscallError::Invalid.errno(),
    }
}

// 读取 prctl comm，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_prctl_comm<R: UserMemoryReader>(
    memory: &R,
    user_ptr: usize,
) -> Result<[u8; TASK_COMM_LEN], SyscallError> {
    if user_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let mut comm = [0u8; TASK_COMM_LEN];
    let mut index = 0usize;
    while index + 1 < TASK_COMM_LEN {
        let source = user_ptr.checked_add(index).ok_or(SyscallError::Fault)?;
        let mut byte = [0u8; 1];
        if copy_from_user(memory, source, &mut byte).is_err() {
            return Err(SyscallError::Fault);
        }
        if byte[0] == 0 {
            break;
        }
        comm[index] = byte[0];
        index += 1;
    }
    Ok(comm)
}

// 写入 prctl comm，同时集中处理短写、地址错误或输出失败。
fn write_prctl_comm<W: UserMemoryWriter>(
    memory: &W,
    user_ptr: usize,
    comm: [u8; TASK_COMM_LEN],
) -> isize {
    if user_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if copy_to_user(memory, user_ptr, &comm).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// 写入 prctl u32，同时集中处理短写、地址错误或输出失败。
fn write_prctl_u32<W: UserMemoryWriter>(memory: &W, user_ptr: usize, value: usize) -> isize {
    if user_ptr == 0 || value > u32::MAX as usize {
        return SyscallError::Fault.errno();
    }
    if copy_to_user(memory, user_ptr, &(value as u32).to_le_bytes()).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// prctl_unused_args_zero 是 系统调用兼容层 的辅助函数，负责 prctl unused args zero 相关的状态更新或结果计算。
fn prctl_unused_args_zero(frame: SyscallFrame, first_unused: usize) -> bool {
    let mut index = first_unused;
    while index <= 4 {
        if frame.arg(index) != 0 {
            return false;
        }
        index += 1;
    }
    true
}

// sysinfo_process_count 是 系统调用兼容层 的辅助函数，负责 sysinfo process count 相关的状态更新或结果计算。
fn sysinfo_process_count() -> u16 {
    let count = single_proc_count();
    if count > u16::MAX as usize {
        u16::MAX
    } else {
        count as u16
    }
}

// pid_arg_or_current 是 系统调用兼容层 的辅助函数，负责 pid arg or current 相关的状态更新或结果计算。
pub(super) fn pid_arg_or_current(raw: usize, current_pid: Pid) -> Result<Pid, SyscallError> {
    if raw == 0 {
        Ok(current_pid)
    } else {
        positive_pid_arg(raw)
    }
}

// 处理 group arg or target 请求，协调 系统调用兼容层 的状态更新和错误回收。
fn process_group_arg_or_target(raw: usize, target_pid: Pid) -> Result<Pid, SyscallError> {
    if raw == 0 {
        Ok(target_pid)
    } else {
        positive_pid_arg(raw)
    }
}

// positive_pid_arg 是 系统调用兼容层 的辅助函数，负责 positive pid arg 相关的状态更新或结果计算。
fn positive_pid_arg(raw: usize) -> Result<Pid, SyscallError> {
    if raw == 0 || raw > isize::MAX as usize {
        Err(SyscallError::Invalid)
    } else {
        Ok(Pid::new(raw))
    }
}

// pid_to_syscall_return 是 系统调用兼容层 的辅助函数，负责 pid to syscall return 相关的状态更新或结果计算。
fn pid_to_syscall_return(pid: Pid) -> isize {
    if pid.value() > isize::MAX as usize {
        isize::MAX
    } else {
        pid.value() as isize
    }
}

// 将 process control error 映射为调用方需要的错误码或状态。
pub(super) const fn map_process_control_error(error: ProcessControlError) -> SyscallError {
    match error {
        ProcessControlError::InvalidGroup => SyscallError::Invalid,
        ProcessControlError::InvalidPid => SyscallError::NoProcess,
        ProcessControlError::PermissionDenied => SyscallError::OperationNotPermitted,
    }
}
