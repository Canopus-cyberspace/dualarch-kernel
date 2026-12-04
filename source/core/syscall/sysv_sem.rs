use core::sync::atomic::AtomicIsize;

use super::*;

// SEM_SET_CAPACITY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SEM_SET_CAPACITY: usize = 16;
// SEM_PER_SET 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SEM_PER_SET: usize = 16;
// SEM_OPS_MAX 固定长度或数量边界，相关检查统一引用这个约束。
const SEM_OPS_MAX: usize = 64;
// SEM_VALUE_MAX 固定长度或数量边界，相关检查统一引用这个约束。
const SEM_VALUE_MAX: usize = 32767;
// SEM_UNDO_ENTRY_CAPACITY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SEM_UNDO_ENTRY_CAPACITY: usize = 128;
// IPC_PRIVATE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IPC_PRIVATE: usize = 0;
// SEM_FIRST_ID 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SEM_FIRST_ID: usize = 1;
// SEM_ID_SEQUENCE_MULTIPLIER 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SEM_ID_SEQUENCE_MULTIPLIER: usize = SEM_SET_CAPACITY;
// IPC_SEQUENCE_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const IPC_SEQUENCE_MASK: usize = 0xffff;

// IPC_CREAT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IPC_CREAT: usize = 0o1000;
// IPC_EXCL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IPC_EXCL: usize = 0o2000;
// IPC_NOWAIT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IPC_NOWAIT: usize = 0o4000;
// SEM_UNDO 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SEM_UNDO: usize = 0o10000;
// SEM_SUPPORTED_OP_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const SEM_SUPPORTED_OP_FLAGS: usize = IPC_NOWAIT | SEM_UNDO;

// IPC_RMID 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IPC_RMID: usize = 0;
// IPC_SET 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IPC_SET: usize = 1;
// IPC_STAT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IPC_STAT: usize = 2;
// IPC_INFO 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const IPC_INFO: usize = 3;
// GETPID 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const GETPID: usize = 11;
// GETVAL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const GETVAL: usize = 12;
// GETALL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const GETALL: usize = 13;
// GETNCNT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const GETNCNT: usize = 14;
// GETZCNT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const GETZCNT: usize = 15;
// SETVAL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SETVAL: usize = 16;
// SETALL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SETALL: usize = 17;
// SEM_STAT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SEM_STAT: usize = 18;
// SEM_INFO 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SEM_INFO: usize = 19;
// SEM_STAT_ANY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SEM_STAT_ANY: usize = 20;

// SEMBUF_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const SEMBUF_SIZE: usize = 6;
// IPC_PERM_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const IPC_PERM_SIZE: usize = 48;
// SEMID_DS_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const SEMID_DS_SIZE: usize = 104;
// SEMINFO_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const SEMINFO_SIZE: usize = 40;

// SEM_SETS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static SEM_SETS: [SemSetSlot; SEM_SET_CAPACITY] = [const { SemSetSlot::empty() }; SEM_SET_CAPACITY];
// SEM_UNDO_ENTRIES 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static SEM_UNDO_ENTRIES: [SemUndoSlot; SEM_UNDO_ENTRY_CAPACITY] =
    [const { SemUndoSlot::empty() }; SEM_UNDO_ENTRY_CAPACITY];

// cleanup_sysv_sem_undo 是 系统调用兼容层 的辅助函数，负责 cleanup sysv sem undo 相关的状态更新或结果计算。
pub(super) fn cleanup_sysv_sem_undo(pid: Pid) {
    let owner = sem_undo_owner_for_pid(pid);
    if single_sysvsem_group_has_live_peer(owner, pid) {
        return;
    }
    apply_sem_undo_for_owner(owner, pid.value());
}

// sem_undo_owner_for_pid 是 系统调用兼容层 的辅助函数，负责 sem undo owner for pid 相关的状态更新或结果计算。
fn sem_undo_owner_for_pid(pid: Pid) -> usize {
    single_sysvsem_group(pid).unwrap_or(pid.value())
}

// sys_semget 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_semget(frame: SyscallFrame, current_pid: Pid) -> isize {
    let key = frame.arg(0);
    let nsems = frame.arg(1);
    let flags = frame.arg(2);
    let credentials = credentials_for_process(current_pid.value());
    if nsems > SEM_PER_SET {
        return SyscallError::Invalid.errno();
    }

    if key != IPC_PRIVATE {
        if let Some(index) = find_set_by_key(key) {
            if flags & (IPC_CREAT | IPC_EXCL) == (IPC_CREAT | IPC_EXCL) {
                return SyscallError::Exists.errno();
            }
            let set = &SEM_SETS[index];
            if nsems != 0 && nsems > set.nsems.load(Ordering::Acquire) {
                return SyscallError::Invalid.errno();
            }
            if !set.can_access(credentials, flags & FILE_MODE_BITS) {
                return SyscallError::PermissionDenied.errno();
            }
            return sem_id(index) as isize;
        }
        if flags & IPC_CREAT == 0 {
            return SyscallError::NoEntry.errno();
        }
    }
    if nsems == 0 {
        return SyscallError::Invalid.errno();
    }

    let index = match free_set_slot() {
        Some(index) => index,
        None => return SyscallError::NoSpace.errno(),
    };
    SEM_SETS[index].activate(key, nsems, flags & FILE_MODE_BITS, credentials);
    sem_id(index) as isize
}

// sys_semctl 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_semctl<W: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    current_pid: Pid,
) -> isize {
    let id = frame.arg(0);
    let semnum = frame.arg(1);
    let command = frame.arg(2);
    let arg = frame.arg(3);
    let credentials = credentials_for_process(current_pid.value());

    match command {
        IPC_INFO | SEM_INFO => write_seminfo(memory, arg),
        SEM_STAT | SEM_STAT_ANY => sys_sem_stat(memory, id, arg, command, credentials),
        IPC_RMID => {
            let index = match sem_index(id) {
                Some(index) => index,
                None => return SyscallError::Invalid.errno(),
            };
            if !SEM_SETS[index].can_change_metadata(credentials) {
                return SyscallError::OperationNotPermitted.errno();
            }
            clear_sem_undo_for_set(index);
            SEM_SETS[index].clear();
            let _ = scheduler::wake_sysv_semaphore_waiters(index);
            0
        }
        IPC_STAT => {
            let index = match sem_index(id) {
                Some(index) => index,
                None => return SyscallError::Invalid.errno(),
            };
            if !SEM_SETS[index].can_access(credentials, 0o400) {
                return SyscallError::PermissionDenied.errno();
            }
            write_semid_ds(memory, arg, index)
        }
        IPC_SET => {
            let index = match sem_index(id) {
                Some(index) => index,
                None => return SyscallError::Invalid.errno(),
            };
            if !SEM_SETS[index].can_change_metadata(credentials) {
                return SyscallError::OperationNotPermitted.errno();
            }
            let mode = match read_sem_perm_mode(memory, arg) {
                Ok(mode) => mode,
                Err(error) => return error.errno(),
            };
            SEM_SETS[index]
                .mode
                .store(mode & FILE_MODE_BITS, Ordering::Release);
            SEM_SETS[index]
                .change_time
                .store(current_monotonic_micros(), Ordering::Release);
            0
        }
        GETALL => {
            let index = match sem_index(id) {
                Some(index) => index,
                None => return SyscallError::Invalid.errno(),
            };
            if !SEM_SETS[index].can_access(credentials, 0o400) {
                return SyscallError::PermissionDenied.errno();
            }
            write_sem_values(memory, arg, index)
        }
        SETALL => {
            let index = match sem_index(id) {
                Some(index) => index,
                None => return SyscallError::Invalid.errno(),
            };
            if !SEM_SETS[index].can_access(credentials, 0o200) {
                return SyscallError::PermissionDenied.errno();
            }
            set_all_values(memory, arg, index, current_pid.value())
        }
        GETVAL | GETPID | GETNCNT | GETZCNT | SETVAL => {
            let index = match sem_index(id) {
                Some(index) => index,
                None => return SyscallError::Invalid.errno(),
            };
            if semnum >= SEM_SETS[index].nsems.load(Ordering::Acquire) {
                return SyscallError::Invalid.errno();
            }
            sys_semctl_one(
                index,
                semnum,
                command,
                arg,
                credentials,
                current_pid.value(),
            )
        }
        _ => SyscallError::Invalid.errno(),
    }
}

// sys_semop 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_semop<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> SyscallOutcome {
    semop_common(frame, memory, current_pid, SemBlockMode::Untimed)
}

// sys_semtimedop 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_semtimedop<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> SyscallOutcome {
    let block_mode = match semtimedop_block_mode(memory, current_pid, frame.arg(3)) {
        Ok(mode) => mode,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    semop_common(frame, memory, current_pid, block_mode)
}

// sys_sem_stat 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_sem_stat<W: UserMemoryWriter>(
    memory: &W,
    index: usize,
    arg: usize,
    command: usize,
    credentials: ProcessCredentials,
) -> isize {
    if index >= SEM_SET_CAPACITY || SEM_SETS[index].active.load(Ordering::Acquire) != 1 {
        return SyscallError::Invalid.errno();
    }
    if command == SEM_STAT && !SEM_SETS[index].can_access(credentials, 0o400) {
        return SyscallError::PermissionDenied.errno();
    }
    let write = write_semid_ds(memory, arg, index);
    if write == 0 {
        sem_id(index) as isize
    } else {
        write
    }
}

// sys_semctl_one 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_semctl_one(
    index: usize,
    semnum: usize,
    command: usize,
    arg: usize,
    credentials: ProcessCredentials,
    pid: usize,
) -> isize {
    let set = &SEM_SETS[index];
    match command {
        GETVAL => {
            if !set.can_access(credentials, 0o400) {
                return SyscallError::PermissionDenied.errno();
            }
            set.semval[semnum].load(Ordering::Acquire) as isize
        }
        GETPID => {
            if !set.can_access(credentials, 0o400) {
                return SyscallError::PermissionDenied.errno();
            }
            set.sempid[semnum].load(Ordering::Acquire) as isize
        }
        GETNCNT => {
            if !set.can_access(credentials, 0o400) {
                return SyscallError::PermissionDenied.errno();
            }
            scheduler::count_sysv_semaphore_waiters(index, semnum, false) as isize
        }
        GETZCNT => {
            if !set.can_access(credentials, 0o400) {
                return SyscallError::PermissionDenied.errno();
            }
            scheduler::count_sysv_semaphore_waiters(index, semnum, true) as isize
        }
        SETVAL => {
            if !set.can_access(credentials, 0o200) {
                return SyscallError::PermissionDenied.errno();
            }
            let value = union_arg_i32(arg);
            if !(0..=SEM_VALUE_MAX as i32).contains(&value) {
                return SyscallError::Range.errno();
            }
            clear_sem_undo_for_sem(index, semnum);
            set.semval[semnum].store(value as usize, Ordering::Release);
            set.sempid[semnum].store(pid, Ordering::Release);
            set.change_time
                .store(current_monotonic_micros(), Ordering::Release);
            let _ = scheduler::wake_sysv_semaphore_waiters(index);
            0
        }
        _ => SyscallError::Invalid.errno(),
    }
}

// semop_common 是 系统调用兼容层 的辅助函数，负责 semop common 相关的状态更新或结果计算。
fn semop_common<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
    block_mode: SemBlockMode,
) -> SyscallOutcome {
    let index = match sem_index(frame.arg(0)) {
        Some(index) => index,
        None => return SyscallOutcome::Return(SyscallError::Invalid.errno()),
    };
    let operations_ptr = frame.arg(1);
    let operation_count = frame.arg(2);
    if operations_ptr == 0 || operation_count == 0 || operation_count > SEM_OPS_MAX {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }

    let mut operations = [SemOperation::empty(); SEM_OPS_MAX];
    let mut op_index = 0usize;
    while op_index < operation_count {
        let address = match operations_ptr.checked_add(op_index * SEMBUF_SIZE) {
            Some(address) => address,
            None => return SyscallOutcome::Return(SyscallError::Fault.errno()),
        };
        operations[op_index] = match read_sem_operation(memory, address) {
            Ok(operation) => operation,
            Err(error) => return SyscallOutcome::Return(error.errno()),
        };
        op_index += 1;
    }

    match apply_sem_operations(index, &operations[..operation_count], current_pid) {
        SemApplyResult::Applied => {
            let _ = scheduler::wake_sysv_semaphore_waiters(index);
            SyscallOutcome::Return(0)
        }
        SemApplyResult::WouldBlock { nowait, .. } if nowait || !block_mode.can_block() => {
            SyscallOutcome::Return(SyscallError::WouldBlock.errno())
        }
        SemApplyResult::WouldBlock {
            sem_num, zero_wait, ..
        } => SyscallOutcome::Blocked(SyscallBlock::fd_wait(
            current_pid,
            frame,
            scheduler::WaitChannel::sysv_semaphore_wait(index, sem_num, zero_wait),
            block_mode.wake_micros(),
        )),
        SemApplyResult::Error(error) => SyscallOutcome::Return(error.errno()),
    }
}

// SemBlockMode 列出系统调用兼容层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SemBlockMode {
    Untimed,
    Timed { wake_micros: usize },
    Expired,
}

// 集中实现 SemBlockMode 的方法，确保字段不变量只在类型内部被维护。
impl SemBlockMode {
    // 返回 wake micros 字段或派生状态，让调用方无需直接访问内部结构。
    const fn wake_micros(self) -> usize {
        match self {
            Self::Untimed | Self::Expired => 0,
            Self::Timed { wake_micros } => wake_micros,
        }
    }

    // 返回 can block 字段或派生状态，让调用方无需直接访问内部结构。
    const fn can_block(self) -> bool {
        !matches!(self, Self::Expired)
    }
}

// apply_sem_operations 是 系统调用兼容层 的辅助函数，负责 apply sem operations 相关的状态更新或结果计算。
fn apply_sem_operations(
    index: usize,
    operations: &[SemOperation],
    current_pid: Pid,
) -> SemApplyResult {
    let set = &SEM_SETS[index];
    let credentials = credentials_for_process(current_pid.value());
    let nsems = set.nsems.load(Ordering::Acquire);
    let mut values = [0i32; SEM_PER_SET];
    let mut undo_deltas = [0isize; SEM_PER_SET];
    let mut has_undo = false;
    let mut sem = 0usize;
    while sem < nsems {
        values[sem] = set.semval[sem].load(Ordering::Acquire) as i32;
        sem += 1;
    }

    for operation in operations {
        if operation.sem_num >= nsems {
            return SemApplyResult::Error(SyscallError::FileTooLarge);
        }
        if operation.flags & !SEM_SUPPORTED_OP_FLAGS != 0 {
            return SemApplyResult::Error(SyscallError::Invalid);
        }
        if operation.sem_op == 0 {
            if !set.can_access(credentials, 0o400) {
                return SemApplyResult::Error(SyscallError::PermissionDenied);
            }
            if values[operation.sem_num] != 0 {
                return SemApplyResult::WouldBlock {
                    nowait: operation.flags & IPC_NOWAIT != 0,
                    sem_num: operation.sem_num,
                    zero_wait: true,
                };
            }
            continue;
        }
        if !set.can_access(credentials, 0o200) {
            return SemApplyResult::Error(SyscallError::PermissionDenied);
        }
        let next = values[operation.sem_num] + operation.sem_op as i32;
        if next < 0 {
            return SemApplyResult::WouldBlock {
                nowait: operation.flags & IPC_NOWAIT != 0,
                sem_num: operation.sem_num,
                zero_wait: false,
            };
        }
        if next > SEM_VALUE_MAX as i32 {
            return SemApplyResult::Error(SyscallError::Range);
        }
        values[operation.sem_num] = next;
        if operation.flags & SEM_UNDO != 0 {
            undo_deltas[operation.sem_num] -= operation.sem_op as isize;
            has_undo = true;
        }
    }

    if has_undo {
        let owner = sem_undo_owner_for_pid(current_pid);
        if let Err(error) = ensure_sem_undo_capacity(owner, index, &undo_deltas) {
            return SemApplyResult::Error(error);
        }
        if let Err(error) = record_sem_undo_deltas(owner, index, &undo_deltas) {
            return SemApplyResult::Error(error);
        }
    }

    let mut touched = [false; SEM_PER_SET];
    for operation in operations {
        touched[operation.sem_num] = true;
    }
    sem = 0;
    while sem < nsems {
        if touched[sem] {
            set.semval[sem].store(values[sem] as usize, Ordering::Release);
            set.sempid[sem].store(current_pid.value(), Ordering::Release);
        }
        sem += 1;
    }
    set.operation_time
        .store(current_monotonic_micros(), Ordering::Release);
    SemApplyResult::Applied
}

// SemApplyResult 列出系统调用兼容层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SemApplyResult {
    Applied,
    WouldBlock {
        nowait: bool,
        sem_num: usize,
        zero_wait: bool,
    },
    Error(SyscallError),
}

// SemOperation 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct SemOperation {
    sem_num: usize,
    sem_op: i16,
    flags: usize,
}

// 集中实现 SemOperation 的方法，确保字段不变量只在类型内部被维护。
impl SemOperation {
    // 构造 系统调用兼容层 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            sem_num: 0,
            sem_op: 0,
            flags: 0,
        }
    }
}

// SemSetSlot 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
struct SemSetSlot {
    active: AtomicUsize,
    sequence: AtomicUsize,
    key: AtomicUsize,
    nsems: AtomicUsize,
    mode: AtomicUsize,
    uid: AtomicUsize,
    gid: AtomicUsize,
    cuid: AtomicUsize,
    cgid: AtomicUsize,
    operation_time: AtomicUsize,
    change_time: AtomicUsize,
    semval: [AtomicUsize; SEM_PER_SET],
    sempid: [AtomicUsize; SEM_PER_SET],
}

// 集中实现 SemSetSlot 的方法，确保字段不变量只在类型内部被维护。
impl SemSetSlot {
    // 构造 系统调用兼容层 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            active: AtomicUsize::new(0),
            sequence: AtomicUsize::new(0),
            key: AtomicUsize::new(0),
            nsems: AtomicUsize::new(0),
            mode: AtomicUsize::new(0),
            uid: AtomicUsize::new(0),
            gid: AtomicUsize::new(0),
            cuid: AtomicUsize::new(0),
            cgid: AtomicUsize::new(0),
            operation_time: AtomicUsize::new(0),
            change_time: AtomicUsize::new(0),
            semval: [const { AtomicUsize::new(0) }; SEM_PER_SET],
            sempid: [const { AtomicUsize::new(0) }; SEM_PER_SET],
        }
    }

    // activate 是 系统调用兼容层 的辅助函数，负责 activate 相关的状态更新或结果计算。
    fn activate(&self, key: usize, nsems: usize, mode: usize, credentials: ProcessCredentials) {
        self.key.store(key, Ordering::Release);
        self.nsems.store(nsems, Ordering::Release);
        self.mode.store(mode, Ordering::Release);
        self.uid
            .store(credentials.effective_uid() as usize, Ordering::Release);
        self.gid
            .store(credentials.effective_gid() as usize, Ordering::Release);
        self.cuid
            .store(credentials.effective_uid() as usize, Ordering::Release);
        self.cgid
            .store(credentials.effective_gid() as usize, Ordering::Release);
        self.operation_time.store(0, Ordering::Release);
        self.change_time
            .store(current_monotonic_micros(), Ordering::Release);
        let mut sem = 0usize;
        while sem < SEM_PER_SET {
            self.semval[sem].store(0, Ordering::Release);
            self.sempid[sem].store(0, Ordering::Release);
            sem += 1;
        }
        self.active.store(1, Ordering::Release);
    }

    // clear 是 系统调用兼容层 的辅助函数，负责 clear 相关的状态更新或结果计算。
    fn clear(&self) {
        self.advance_sequence();
        self.nsems.store(0, Ordering::Release);
        let mut sem = 0usize;
        while sem < SEM_PER_SET {
            self.semval[sem].store(0, Ordering::Release);
            self.sempid[sem].store(0, Ordering::Release);
            sem += 1;
        }
        self.active.store(0, Ordering::Release);
    }

    // 返回 sequence 字段或派生状态，让调用方无需直接访问内部结构。
    fn sequence(&self) -> usize {
        self.sequence.load(Ordering::Acquire)
    }

    // advance_sequence 是 系统调用兼容层 的辅助函数，负责 advance sequence 相关的状态更新或结果计算。
    fn advance_sequence(&self) {
        let next = (self.sequence.load(Ordering::Acquire) + 1) & IPC_SEQUENCE_MASK;
        self.sequence.store(next, Ordering::Release);
    }

    // 判断 can change metadata 是否成立，让调用方在产生副作用前先做条件分支。
    fn can_change_metadata(&self, credentials: ProcessCredentials) -> bool {
        credentials.effective_uid() == 0
            || credentials.effective_uid() as usize == self.uid.load(Ordering::Acquire)
            || credentials.effective_uid() as usize == self.cuid.load(Ordering::Acquire)
    }

    // 判断 can access 是否成立，让调用方在产生副作用前先做条件分支。
    fn can_access(&self, credentials: ProcessCredentials, requested_mode: usize) -> bool {
        if requested_mode == 0 || credentials.effective_uid() == 0 {
            return true;
        }
        let requested = permission_bits(requested_mode);
        let mode = self.mode.load(Ordering::Acquire);
        let mut allowed = mode & 0o7;
        if credentials.effective_gid() as usize == self.gid.load(Ordering::Acquire)
            || credentials.effective_gid() as usize == self.cgid.load(Ordering::Acquire)
        {
            allowed |= (mode >> 3) & 0o7;
        }
        if credentials.effective_uid() as usize == self.uid.load(Ordering::Acquire)
            || credentials.effective_uid() as usize == self.cuid.load(Ordering::Acquire)
        {
            allowed |= (mode >> 6) & 0o7;
        }
        allowed & requested == requested
    }
}

// SemUndoSlot 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
struct SemUndoSlot {
    active: AtomicUsize,
    owner: AtomicUsize,
    set_id: AtomicUsize,
    sem_num: AtomicUsize,
    adjustment: AtomicIsize,
}

// 集中实现 SemUndoSlot 的方法，确保字段不变量只在类型内部被维护。
impl SemUndoSlot {
    // 构造 系统调用兼容层 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            active: AtomicUsize::new(0),
            owner: AtomicUsize::new(0),
            set_id: AtomicUsize::new(0),
            sem_num: AtomicUsize::new(0),
            adjustment: AtomicIsize::new(0),
        }
    }

    // clear 是 系统调用兼容层 的辅助函数，负责 clear 相关的状态更新或结果计算。
    fn clear(&self) {
        self.active.store(0, Ordering::Release);
        self.adjustment.store(0, Ordering::Release);
        self.owner.store(0, Ordering::Release);
        self.set_id.store(0, Ordering::Release);
        self.sem_num.store(0, Ordering::Release);
    }

    // activate 是 系统调用兼容层 的辅助函数，负责 activate 相关的状态更新或结果计算。
    fn activate(&self, owner: usize, set_id: usize, sem_num: usize, adjustment: isize) {
        self.owner.store(owner, Ordering::Release);
        self.set_id.store(set_id, Ordering::Release);
        self.sem_num.store(sem_num, Ordering::Release);
        self.adjustment.store(adjustment, Ordering::Release);
        self.active.store(1, Ordering::Release);
    }
}

// 确认 sem undo capacity 的前置条件已经满足，失败时保持现有状态不变。
fn ensure_sem_undo_capacity(
    owner: usize,
    set_id: usize,
    deltas: &[isize; SEM_PER_SET],
) -> Result<(), SyscallError> {
    let mut missing = 0usize;
    let mut sem = 0usize;
    while sem < SEM_PER_SET {
        if deltas[sem] != 0 && find_sem_undo_slot(owner, set_id, sem).is_none() {
            missing += 1;
        }
        sem += 1;
    }
    if missing == 0 {
        return Ok(());
    }

    let mut free = 0usize;
    let mut slot = 0usize;
    while slot < SEM_UNDO_ENTRY_CAPACITY {
        if SEM_UNDO_ENTRIES[slot].active.load(Ordering::Acquire) == 0 {
            free += 1;
            if free >= missing {
                return Ok(());
            }
        }
        slot += 1;
    }
    Err(SyscallError::NoSpace)
}

// record_sem_undo_deltas 是 系统调用兼容层 的辅助函数，负责 record sem undo deltas 相关的状态更新或结果计算。
fn record_sem_undo_deltas(
    owner: usize,
    set_id: usize,
    deltas: &[isize; SEM_PER_SET],
) -> Result<(), SyscallError> {
    let mut sem = 0usize;
    while sem < SEM_PER_SET {
        if deltas[sem] != 0 {
            record_sem_undo_delta(owner, set_id, sem, deltas[sem])?;
        }
        sem += 1;
    }
    Ok(())
}

// record_sem_undo_delta 是 系统调用兼容层 的辅助函数，负责 record sem undo delta 相关的状态更新或结果计算。
fn record_sem_undo_delta(
    owner: usize,
    set_id: usize,
    sem_num: usize,
    delta: isize,
) -> Result<(), SyscallError> {
    if let Some(slot) = find_sem_undo_slot(owner, set_id, sem_num) {
        let next = SEM_UNDO_ENTRIES[slot]
            .adjustment
            .load(Ordering::Acquire)
            .saturating_add(delta);
        if next == 0 {
            SEM_UNDO_ENTRIES[slot].clear();
        } else {
            SEM_UNDO_ENTRIES[slot]
                .adjustment
                .store(next, Ordering::Release);
        }
        return Ok(());
    }
    let slot = match reserve_sem_undo_slot() {
        Some(slot) => slot,
        None => return Err(SyscallError::NoSpace),
    };
    SEM_UNDO_ENTRIES[slot].activate(owner, set_id, sem_num, delta);
    Ok(())
}

// apply_sem_undo_for_owner 是 系统调用兼容层 的辅助函数，负责 apply sem undo for owner 相关的状态更新或结果计算。
fn apply_sem_undo_for_owner(owner: usize, exit_pid: usize) {
    let mut changed_sets = [false; SEM_SET_CAPACITY];
    let mut slot = 0usize;
    while slot < SEM_UNDO_ENTRY_CAPACITY {
        if SEM_UNDO_ENTRIES[slot].active.load(Ordering::Acquire) == 1
            && SEM_UNDO_ENTRIES[slot].owner.load(Ordering::Acquire) == owner
        {
            let set_id = SEM_UNDO_ENTRIES[slot].set_id.load(Ordering::Acquire);
            let sem_num = SEM_UNDO_ENTRIES[slot].sem_num.load(Ordering::Acquire);
            let adjustment = SEM_UNDO_ENTRIES[slot].adjustment.load(Ordering::Acquire);
            SEM_UNDO_ENTRIES[slot].clear();
            if adjustment != 0
                && set_id < SEM_SET_CAPACITY
                && SEM_SETS[set_id].active.load(Ordering::Acquire) == 1
                && sem_num < SEM_SETS[set_id].nsems.load(Ordering::Acquire)
            {
                let set = &SEM_SETS[set_id];
                let current = set.semval[sem_num].load(Ordering::Acquire) as isize;
                let next = clamp_sem_value(current.saturating_add(adjustment));
                if next != current as usize {
                    set.semval[sem_num].store(next, Ordering::Release);
                    set.sempid[sem_num].store(exit_pid, Ordering::Release);
                    changed_sets[set_id] = true;
                }
            }
        }
        slot += 1;
    }

    let mut set_id = 0usize;
    while set_id < SEM_SET_CAPACITY {
        if changed_sets[set_id] {
            SEM_SETS[set_id]
                .operation_time
                .store(current_monotonic_micros(), Ordering::Release);
            let _ = scheduler::wake_sysv_semaphore_waiters(set_id);
        }
        set_id += 1;
    }
}

// clear_sem_undo_for_set 是 系统调用兼容层 的辅助函数，负责 clear sem undo for set 相关的状态更新或结果计算。
fn clear_sem_undo_for_set(set_id: usize) {
    let mut slot = 0usize;
    while slot < SEM_UNDO_ENTRY_CAPACITY {
        if SEM_UNDO_ENTRIES[slot].active.load(Ordering::Acquire) == 1
            && SEM_UNDO_ENTRIES[slot].set_id.load(Ordering::Acquire) == set_id
        {
            SEM_UNDO_ENTRIES[slot].clear();
        }
        slot += 1;
    }
}

// clear_sem_undo_for_sem 是 系统调用兼容层 的辅助函数，负责 clear sem undo for sem 相关的状态更新或结果计算。
fn clear_sem_undo_for_sem(set_id: usize, sem_num: usize) {
    let mut slot = 0usize;
    while slot < SEM_UNDO_ENTRY_CAPACITY {
        if SEM_UNDO_ENTRIES[slot].active.load(Ordering::Acquire) == 1
            && SEM_UNDO_ENTRIES[slot].set_id.load(Ordering::Acquire) == set_id
            && SEM_UNDO_ENTRIES[slot].sem_num.load(Ordering::Acquire) == sem_num
        {
            SEM_UNDO_ENTRIES[slot].clear();
        }
        slot += 1;
    }
}

// 把 sem undo slot 中的外部标识解析成 系统调用兼容层 可以操作的内部对象。
fn find_sem_undo_slot(owner: usize, set_id: usize, sem_num: usize) -> Option<usize> {
    let mut slot = 0usize;
    while slot < SEM_UNDO_ENTRY_CAPACITY {
        if SEM_UNDO_ENTRIES[slot].active.load(Ordering::Acquire) == 1
            && SEM_UNDO_ENTRIES[slot].owner.load(Ordering::Acquire) == owner
            && SEM_UNDO_ENTRIES[slot].set_id.load(Ordering::Acquire) == set_id
            && SEM_UNDO_ENTRIES[slot].sem_num.load(Ordering::Acquire) == sem_num
        {
            return Some(slot);
        }
        slot += 1;
    }
    None
}

// 为 sem undo slot 预留资源，容量不足时不修改已有状态。
fn reserve_sem_undo_slot() -> Option<usize> {
    let mut slot = 0usize;
    while slot < SEM_UNDO_ENTRY_CAPACITY {
        if SEM_UNDO_ENTRIES[slot]
            .active
            .compare_exchange(0, usize::MAX, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Some(slot);
        }
        slot += 1;
    }
    None
}

// clamp_sem_value 是 系统调用兼容层 的辅助函数，负责 clamp sem value 相关的状态更新或结果计算。
fn clamp_sem_value(value: isize) -> usize {
    if value <= 0 {
        0
    } else if value > SEM_VALUE_MAX as isize {
        SEM_VALUE_MAX
    } else {
        value as usize
    }
}

// 把 set by key 中的外部标识解析成 系统调用兼容层 可以操作的内部对象。
fn find_set_by_key(key: usize) -> Option<usize> {
    let mut index = 0usize;
    while index < SEM_SET_CAPACITY {
        if SEM_SETS[index].active.load(Ordering::Acquire) == 1
            && SEM_SETS[index].key.load(Ordering::Acquire) == key
        {
            return Some(index);
        }
        index += 1;
    }
    None
}

// 释放 set slot 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn free_set_slot() -> Option<usize> {
    let mut index = 0usize;
    while index < SEM_SET_CAPACITY {
        if SEM_SETS[index]
            .active
            .compare_exchange(0, usize::MAX, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Some(index);
        }
        index += 1;
    }
    None
}

// sem_index 是 系统调用兼容层 的辅助函数，负责 sem index 相关的状态更新或结果计算。
fn sem_index(id: usize) -> Option<usize> {
    if id < SEM_FIRST_ID {
        return None;
    }
    let raw = id - SEM_FIRST_ID;
    let index = raw % SEM_ID_SEQUENCE_MULTIPLIER;
    let sequence = raw / SEM_ID_SEQUENCE_MULTIPLIER;
    if index < SEM_SET_CAPACITY
        && SEM_SETS[index].active.load(Ordering::Acquire) == 1
        && SEM_SETS[index].sequence() == sequence
    {
        Some(index)
    } else {
        None
    }
}

// sem_id 是 系统调用兼容层 的辅助函数，负责 sem id 相关的状态更新或结果计算。
fn sem_id(index: usize) -> usize {
    sem_id_from_parts(index, SEM_SETS[index].sequence())
}

// sem_id_from_parts 是 系统调用兼容层 的辅助函数，负责 sem id from parts 相关的状态更新或结果计算。
const fn sem_id_from_parts(index: usize, sequence: usize) -> usize {
    sequence * SEM_ID_SEQUENCE_MULTIPLIER + index + SEM_FIRST_ID
}

// permission_bits 是 系统调用兼容层 的辅助函数，负责 permission bits 相关的状态更新或结果计算。
const fn permission_bits(mode: usize) -> usize {
    ((mode >> 6) | (mode >> 3) | mode) & 0o7
}

// union_arg_i32 是 系统调用兼容层 的辅助函数，负责 union arg i32 相关的状态更新或结果计算。
fn union_arg_i32(value: usize) -> i32 {
    value as u32 as i32
}

// 写入 semid ds，同时集中处理短写、地址错误或输出失败。
fn write_semid_ds<W: UserMemoryWriter>(memory: &W, address: usize, index: usize) -> isize {
    if address == 0 {
        return SyscallError::Fault.errno();
    }
    let set = &SEM_SETS[index];
    let mut raw = [0u8; SEMID_DS_SIZE];
    put_u32(&mut raw, 0, set.key.load(Ordering::Acquire) as u32);
    put_u32(&mut raw, 4, set.uid.load(Ordering::Acquire) as u32);
    put_u32(&mut raw, 8, set.gid.load(Ordering::Acquire) as u32);
    put_u32(&mut raw, 12, set.cuid.load(Ordering::Acquire) as u32);
    put_u32(&mut raw, 16, set.cgid.load(Ordering::Acquire) as u32);
    put_u32(&mut raw, 20, set.mode.load(Ordering::Acquire) as u32);
    put_u32(&mut raw, 24, set.sequence() as u32);
    put_u64(
        &mut raw,
        48,
        set.operation_time.load(Ordering::Acquire) as u64 / 1_000_000,
    );
    put_u64(
        &mut raw,
        56,
        set.change_time.load(Ordering::Acquire) as u64 / 1_000_000,
    );
    put_u64(&mut raw, 64, set.nsems.load(Ordering::Acquire) as u64);
    if copy_to_user(memory, address, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// 读取 sem perm mode，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_sem_perm_mode<R: UserMemoryReader>(
    memory: &R,
    address: usize,
) -> Result<usize, SyscallError> {
    if address == 0 {
        return Err(SyscallError::Fault);
    }
    let mut raw = [0u8; IPC_PERM_SIZE];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok(read_u32(&raw, 20) as usize)
}

// 写入 sem values，同时集中处理短写、地址错误或输出失败。
fn write_sem_values<W: UserMemoryWriter>(memory: &W, address: usize, index: usize) -> isize {
    if address == 0 {
        return SyscallError::Fault.errno();
    }
    let set = &SEM_SETS[index];
    let nsems = set.nsems.load(Ordering::Acquire);
    let mut raw = [0u8; SEM_PER_SET * 2];
    let mut sem = 0usize;
    while sem < nsems {
        put_u16(
            &mut raw,
            sem * 2,
            set.semval[sem].load(Ordering::Acquire) as u16,
        );
        sem += 1;
    }
    if copy_to_user(memory, address, &raw[..nsems * 2]).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// set_all_values 是 系统调用兼容层 的辅助函数，负责 set all values 相关的状态更新或结果计算。
fn set_all_values<R: UserMemoryReader>(
    memory: &R,
    address: usize,
    index: usize,
    pid: usize,
) -> isize {
    if address == 0 {
        return SyscallError::Fault.errno();
    }
    let set = &SEM_SETS[index];
    let nsems = set.nsems.load(Ordering::Acquire);
    let mut raw = [0u8; SEM_PER_SET * 2];
    if copy_from_user(memory, address, &mut raw[..nsems * 2]).is_err() {
        return SyscallError::Fault.errno();
    }
    let mut sem = 0usize;
    while sem < nsems {
        if read_u16(&raw, sem * 2) as usize > SEM_VALUE_MAX {
            return SyscallError::Range.errno();
        }
        sem += 1;
    }
    clear_sem_undo_for_set(index);
    sem = 0;
    while sem < nsems {
        set.semval[sem].store(read_u16(&raw, sem * 2) as usize, Ordering::Release);
        set.sempid[sem].store(pid, Ordering::Release);
        sem += 1;
    }
    set.change_time
        .store(current_monotonic_micros(), Ordering::Release);
    let _ = scheduler::wake_sysv_semaphore_waiters(index);
    0
}

// semtimedop_block_mode 是 系统调用兼容层 的辅助函数，负责 semtimedop block mode 相关的状态更新或结果计算。
fn semtimedop_block_mode<R: UserMemoryReader>(
    memory: &R,
    current_pid: Pid,
    timeout_ptr: usize,
) -> Result<SemBlockMode, SyscallError> {
    let Some(duration) = read_optional_sleep_duration(memory, timeout_ptr)? else {
        return Ok(SemBlockMode::Untimed);
    };
    if duration.is_zero() {
        return Ok(SemBlockMode::Expired);
    }
    let duration_micros = duration.ceil_micros().map_err(|_| SyscallError::Invalid)?;
    scheduler::prepare_sleep(current_pid, current_monotonic_micros(), duration_micros)
        .map(|request| SemBlockMode::Timed {
            wake_micros: request.wake_micros(),
        })
        .map_err(map_scheduler_error)
}

// 写入 seminfo，同时集中处理短写、地址错误或输出失败。
fn write_seminfo<W: UserMemoryWriter>(memory: &W, address: usize) -> isize {
    if address == 0 {
        return SyscallError::Fault.errno();
    }
    let used_sets = used_set_count();
    let used_sems = used_semaphore_count();
    let mut raw = [0u8; SEMINFO_SIZE];
    put_u32(&mut raw, 0, SEM_SET_CAPACITY as u32);
    put_u32(&mut raw, 4, SEM_SET_CAPACITY as u32);
    put_u32(&mut raw, 8, (SEM_SET_CAPACITY * SEM_PER_SET) as u32);
    put_u32(&mut raw, 12, SEM_SET_CAPACITY as u32);
    put_u32(&mut raw, 16, SEM_PER_SET as u32);
    put_u32(&mut raw, 20, SEM_OPS_MAX as u32);
    put_u32(&mut raw, 24, SEM_OPS_MAX as u32);
    put_u32(&mut raw, 28, used_sets as u32);
    put_u32(&mut raw, 32, SEM_VALUE_MAX as u32);
    put_u32(&mut raw, 36, used_sems as u32);
    if copy_to_user(memory, address, &raw).is_err() {
        return SyscallError::Fault.errno();
    }
    highest_active_index().unwrap_or(0) as isize
}

// used_set_count 是 系统调用兼容层 的辅助函数，负责 used set count 相关的状态更新或结果计算。
fn used_set_count() -> usize {
    let mut count = 0usize;
    let mut index = 0usize;
    while index < SEM_SET_CAPACITY {
        if SEM_SETS[index].active.load(Ordering::Acquire) == 1 {
            count += 1;
        }
        index += 1;
    }
    count
}

// used_semaphore_count 是 系统调用兼容层 的辅助函数，负责 used semaphore count 相关的状态更新或结果计算。
fn used_semaphore_count() -> usize {
    let mut count = 0usize;
    let mut index = 0usize;
    while index < SEM_SET_CAPACITY {
        if SEM_SETS[index].active.load(Ordering::Acquire) == 1 {
            count += SEM_SETS[index].nsems.load(Ordering::Acquire);
        }
        index += 1;
    }
    count
}

// highest_active_index 是 系统调用兼容层 的辅助函数，负责 highest active index 相关的状态更新或结果计算。
fn highest_active_index() -> Option<usize> {
    let mut highest = None;
    let mut index = 0usize;
    while index < SEM_SET_CAPACITY {
        if SEM_SETS[index].active.load(Ordering::Acquire) == 1 {
            highest = Some(index);
        }
        index += 1;
    }
    highest
}

// 读取 sem operation，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_sem_operation<R: UserMemoryReader>(
    memory: &R,
    address: usize,
) -> Result<SemOperation, SyscallError> {
    let mut raw = [0u8; SEMBUF_SIZE];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok(SemOperation {
        sem_num: read_u16(&raw, 0) as usize,
        sem_op: i16::from_le_bytes([raw[2], raw[3]]),
        flags: read_u16(&raw, 4) as usize,
    })
}

// 读取 u16，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_u16(raw: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([raw[offset], raw[offset + 1]])
}

// 读取 u32，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_u32(raw: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
    ])
}

// put_u16 是 系统调用兼容层 的辅助函数，负责 put u16 相关的状态更新或结果计算。
fn put_u16(raw: &mut [u8], offset: usize, value: u16) {
    raw[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

// put_u32 是 系统调用兼容层 的辅助函数，负责 put u32 相关的状态更新或结果计算。
fn put_u32(raw: &mut [u8], offset: usize, value: u32) {
    raw[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

// put_u64 是 系统调用兼容层 的辅助函数，负责 put u64 相关的状态更新或结果计算。
fn put_u64(raw: &mut [u8], offset: usize, value: u64) {
    raw[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

// 引入 tests 子模块，将tests 相关逻辑从当前入口拆开。
#[cfg(test)]
mod tests {
    use super::*;

    // semaphore_operations_are_atomic_over_a_set 是 系统调用兼容层 的辅助函数，负责 semaphore operations are atomic over a set 相关的状态更新或结果计算。
    #[test]
    fn semaphore_operations_are_atomic_over_a_set() {
        let set = &SEM_SETS[0];
        set.activate(IPC_PRIVATE, 3, 0o600, ProcessCredentials::root());
        set.semval[0].store(2, Ordering::Release);
        set.semval[1].store(1, Ordering::Release);
        let operations = [
            SemOperation {
                sem_num: 0,
                sem_op: -2,
                flags: SEM_UNDO,
            },
            SemOperation {
                sem_num: 1,
                sem_op: 3,
                flags: 0,
            },
        ];

        assert_eq!(
            apply_sem_operations(0, &operations, Pid::new(1)),
            SemApplyResult::Applied
        );
        assert_eq!(set.semval[0].load(Ordering::Acquire), 0);
        assert_eq!(set.semval[1].load(Ordering::Acquire), 4);
        set.clear();
    }
}
