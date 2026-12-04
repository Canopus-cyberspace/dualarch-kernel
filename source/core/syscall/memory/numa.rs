use super::*;

// SINGLE_NUMA_NODE_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const SINGLE_NUMA_NODE_MASK: usize = 1;
// NODEMASK_WORD_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const NODEMASK_WORD_LIMIT: usize = 16;
// MOVE_PAGES_MAX 固定长度或数量边界，相关检查统一引用这个约束。
const MOVE_PAGES_MAX: usize = 1024;

// sys_set_mempolicy_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_set_mempolicy_process<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    process: &mut Process,
) -> isize {
    let policy = match read_memory_policy(memory, frame.arg(0), frame.arg(1), frame.arg(2)) {
        Ok(policy) => policy,
        Err(error) => return error.errno(),
    };
    process.replace_memory_policy(policy);
    0
}

// sys_set_mempolicy_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_set_mempolicy_single<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
) -> isize {
    let policy = match read_memory_policy(memory, frame.arg(0), frame.arg(1), frame.arg(2)) {
        Ok(policy) => policy,
        Err(error) => return error.errno(),
    };
    single_replace_memory_policy(policy);
    0
}

// sys_get_mempolicy_process 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_get_mempolicy_process<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    process: &Process,
) -> isize {
    sys_get_mempolicy_common(frame, memory, process.memory_policy())
}

// sys_get_mempolicy_single 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_get_mempolicy_single<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
) -> isize {
    sys_get_mempolicy_common(frame, memory, single_memory_policy())
}

// sys_mbind 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_mbind<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
) -> isize {
    let start = frame.arg(0);
    let byte_len = frame.arg(1);
    let flags = frame.arg(5);
    if flags & !MPOL_MF_VALID != 0 {
        return SyscallError::Invalid.errno();
    }
    let (page_start, mapped_len) = match rounded_user_page_range(start, byte_len) {
        Some(range) => range,
        None => return SyscallError::Invalid.errno(),
    };
    if !single_user_vma_covers(page_start, mapped_len) {
        return SyscallError::NoMemory.errno();
    }
    match read_memory_policy(memory, frame.arg(2), frame.arg(3), frame.arg(4)) {
        Ok(_) => 0,
        Err(error) => error.errno(),
    }
}

// sys_migrate_pages 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_migrate_pages<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> isize {
    if let Err(error) = validate_memory_policy_target_pid(frame.arg(0), current_pid) {
        return error.errno();
    }
    let maxnode = frame.arg(1);
    let old_mask = match read_single_node_mask(memory, frame.arg(2), maxnode) {
        Ok(mask) => mask,
        Err(error) => return error.errno(),
    };
    let new_mask = match read_single_node_mask(memory, frame.arg(3), maxnode) {
        Ok(mask) => mask,
        Err(error) => return error.errno(),
    };
    if old_mask & SINGLE_NUMA_NODE_MASK != 0 && new_mask & SINGLE_NUMA_NODE_MASK == 0 {
        return SyscallError::NoDevice.errno();
    }
    0
}

// sys_move_pages 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_move_pages<M: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &M,
    current_pid: Pid,
) -> isize {
    if let Err(error) = validate_memory_policy_target_pid(frame.arg(0), current_pid) {
        return error.errno();
    }
    let count = frame.arg(1);
    let pages = frame.arg(2);
    let nodes = frame.arg(3);
    let status = frame.arg(4);
    let flags = frame.arg(5);
    if flags & !(MPOL_MF_MOVE | MPOL_MF_MOVE_ALL) != 0 {
        return SyscallError::Invalid.errno();
    }
    if count == 0 {
        return 0;
    }
    if count > MOVE_PAGES_MAX || pages == 0 || status == 0 {
        return SyscallError::Invalid.errno();
    }

    let mut index = 0usize;
    while index < count {
        let page_ptr = match read_user_usize_at(memory, pages, index) {
            Ok(page) => page,
            Err(error) => return error.errno(),
        };
        let status_value = if page_ptr == 0 {
            SyscallError::Fault.errno() as i32
        } else if nodes == 0 {
            0
        } else {
            match read_user_i32_at(memory, nodes, index) {
                Ok(0) => 0,
                Ok(_) => SyscallError::NoDevice.errno() as i32,
                Err(error) => return error.errno(),
            }
        };
        if let Err(error) = write_user_i32_at(memory, status, index, status_value) {
            return error.errno();
        }
        index += 1;
    }
    0
}

// sys_set_mempolicy_home_node 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_set_mempolicy_home_node(frame: SyscallFrame) -> isize {
    let start = frame.arg(0);
    let byte_len = frame.arg(1);
    let home_node = frame.arg(2);
    let flags = frame.arg(3);
    if flags != 0 {
        return SyscallError::Invalid.errno();
    }
    if home_node != 0 {
        return SyscallError::NoDevice.errno();
    }
    let (page_start, mapped_len) = match rounded_user_page_range(start, byte_len) {
        Some(range) => range,
        None => return SyscallError::Invalid.errno(),
    };
    if !single_user_vma_covers(page_start, mapped_len) {
        return SyscallError::NoMemory.errno();
    }
    0
}

// sys_get_mempolicy_common 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_get_mempolicy_common<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    policy: MemoryPolicy,
) -> isize {
    let mode_ptr = frame.arg(0);
    let nodemask_ptr = frame.arg(1);
    let maxnode = frame.arg(2);
    let addr = frame.arg(3);
    let flags = frame.arg(4);
    if flags & !MPOL_GET_FLAGS != 0 {
        return SyscallError::Invalid.errno();
    }
    if flags & MPOL_F_MEMS_ALLOWED != 0 && flags != MPOL_F_MEMS_ALLOWED {
        return SyscallError::Invalid.errno();
    }
    if flags & MPOL_F_ADDR != 0 {
        let (page_start, mapped_len) = match rounded_user_page_range(addr, 1) {
            Some(range) => range,
            None => return SyscallError::Fault.errno(),
        };
        if !single_user_vma_covers(page_start, mapped_len) {
            return SyscallError::Fault.errno();
        }
    }

    let mode_value = if flags & (MPOL_F_NODE | MPOL_F_MEMS_ALLOWED) != 0 {
        0
    } else {
        policy.mode()
    };
    if mode_ptr != 0 && write_user_i32(memory, mode_ptr, mode_value as i32).is_err() {
        return SyscallError::Fault.errno();
    }

    let mask = if flags & MPOL_F_MEMS_ALLOWED != 0 {
        SINGLE_NUMA_NODE_MASK
    } else {
        policy.nodemask()
    };
    if let Err(error) = write_single_node_mask(memory, nodemask_ptr, maxnode, mask) {
        return error.errno();
    }
    0
}

// 读取 memory policy，并在结果进入内存类系统调用前完成边界和格式检查。
fn read_memory_policy<R: UserMemoryReader>(
    memory: &R,
    mode_arg: usize,
    nodemask_ptr: usize,
    maxnode: usize,
) -> Result<MemoryPolicy, SyscallError> {
    let mode = mode_arg & !MPOL_MODE_FLAGS;
    let mode_flags = mode_arg & MPOL_MODE_FLAGS;
    if mode >= MPOL_MAX {
        return Err(SyscallError::Invalid);
    }
    if mode_flags & MPOL_F_STATIC_NODES != 0 && mode_flags & MPOL_F_RELATIVE_NODES != 0 {
        return Err(SyscallError::Invalid);
    }
    if mode_flags & MPOL_F_NUMA_BALANCING != 0 && mode != MPOL_BIND {
        return Err(SyscallError::Invalid);
    }

    let mask = read_single_node_mask(memory, nodemask_ptr, maxnode)?;
    let normalized_mask = match mode {
        MPOL_DEFAULT | MPOL_LOCAL => {
            if mask != 0 {
                return Err(SyscallError::Invalid);
            }
            0
        }
        MPOL_PREFERRED => {
            if mask & !SINGLE_NUMA_NODE_MASK != 0 {
                return Err(SyscallError::NoDevice);
            }
            mask & SINGLE_NUMA_NODE_MASK
        }
        MPOL_BIND | MPOL_INTERLEAVE | MPOL_PREFERRED_MANY => {
            if mask & SINGLE_NUMA_NODE_MASK == 0 {
                return Err(SyscallError::Invalid);
            }
            SINGLE_NUMA_NODE_MASK
        }
        _ => return Err(SyscallError::Invalid),
    };

    Ok(MemoryPolicy::new(mode, normalized_mask))
}

// 读取 single node mask，并在结果进入内存类系统调用前完成边界和格式检查。
fn read_single_node_mask<R: UserMemoryReader>(
    memory: &R,
    nodemask_ptr: usize,
    maxnode: usize,
) -> Result<usize, SyscallError> {
    if nodemask_ptr == 0 {
        return Ok(0);
    }
    let words = nodemask_word_count(maxnode)?;
    let mut mask = 0usize;
    let mut index = 0usize;
    while index < words {
        let word = read_user_usize_at(memory, nodemask_ptr, index)?;
        let allowed = if index == 0 { SINGLE_NUMA_NODE_MASK } else { 0 };
        if word & !allowed != 0 {
            return Err(SyscallError::NoDevice);
        }
        if index == 0 {
            mask = word & SINGLE_NUMA_NODE_MASK;
        }
        index += 1;
    }
    Ok(mask)
}

// 写入 single node mask，同时集中处理短写、地址错误或输出失败。
fn write_single_node_mask<W: UserMemoryWriter>(
    memory: &W,
    nodemask_ptr: usize,
    maxnode: usize,
    mask: usize,
) -> Result<(), SyscallError> {
    if nodemask_ptr == 0 {
        return Ok(());
    }
    let words = nodemask_word_count(maxnode)?;
    let mut index = 0usize;
    while index < words {
        let value = if index == 0 {
            mask & SINGLE_NUMA_NODE_MASK
        } else {
            0
        };
        write_user_usize_at(memory, nodemask_ptr, index, value)?;
        index += 1;
    }
    Ok(())
}

// 维护 nodemask word count 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn nodemask_word_count(maxnode: usize) -> Result<usize, SyscallError> {
    if maxnode == 0 {
        return Err(SyscallError::Invalid);
    }
    let bits = core::mem::size_of::<usize>() * 8;
    let words = maxnode.checked_add(bits - 1).ok_or(SyscallError::Invalid)? / bits;
    if words == 0 || words > NODEMASK_WORD_LIMIT {
        Err(SyscallError::Invalid)
    } else {
        Ok(words)
    }
}

// 校验 memory policy target pid，提前拒绝越界、空指针或不受支持的组合。
fn validate_memory_policy_target_pid(
    requested_pid: usize,
    current_pid: Pid,
) -> Result<(), SyscallError> {
    if requested_pid == 0 || requested_pid == current_pid.value() {
        Ok(())
    } else {
        Err(SyscallError::NoProcess)
    }
}
