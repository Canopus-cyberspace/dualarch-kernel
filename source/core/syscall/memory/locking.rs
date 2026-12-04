use super::*;

// sys_mlock 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_mlock(frame: SyscallFrame, memory_lock_limit: u64) -> isize {
    let start = frame.arg(0);
    let byte_len = frame.arg(1);
    let (page_start, mapped_len) = match rounded_user_page_range(start, byte_len) {
        Some(range) => range,
        None => return 0,
    };
    if !single_user_vma_covers(page_start, mapped_len) {
        return SyscallError::NoMemory.errno();
    }
    if !memory_lock_limit_allows(mapped_len, memory_lock_limit) {
        return SyscallError::NoMemory.errno();
    }
    0
}

// sys_mlock2 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_mlock2(frame: SyscallFrame, memory_lock_limit: u64) -> isize {
    // MLOCK_ONFAULT 是内存类系统调用依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    const MLOCK_ONFAULT: usize = 0x01;

    if frame.arg(2) & !MLOCK_ONFAULT != 0 {
        return SyscallError::Invalid.errno();
    }
    sys_mlock(frame, memory_lock_limit)
}

// sys_munlock 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_munlock(frame: SyscallFrame) -> isize {
    let start = frame.arg(0);
    let byte_len = frame.arg(1);
    let (page_start, mapped_len) = match rounded_user_page_range(start, byte_len) {
        Some(range) => range,
        None => return 0,
    };
    if !single_user_vma_covers(page_start, mapped_len) {
        return SyscallError::NoMemory.errno();
    }
    0
}

// sys_mlockall 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_mlockall(frame: SyscallFrame, memory_lock_limit: u64) -> isize {
    let flags = frame.arg(0);
    if flags == 0 || flags & !(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT) != 0 {
        return SyscallError::Invalid.errno();
    }
    if flags == MCL_ONFAULT {
        return SyscallError::Invalid.errno();
    }
    if flags & (MCL_FUTURE | MCL_ONFAULT) != 0 {
        return SyscallError::NotSupported.errno();
    }
    if flags & MCL_CURRENT != 0 {
        let mapped_bytes = match single_user_vma_mapped_bytes() {
            Some(bytes) => bytes,
            None => return SyscallError::NoMemory.errno(),
        };
        if !memory_lock_limit_allows(mapped_bytes, memory_lock_limit) {
            return SyscallError::NoMemory.errno();
        }
    }
    0
}
