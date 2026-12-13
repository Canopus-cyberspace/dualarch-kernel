use super::*;

// TRACE_CAPACITY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TRACE_CAPACITY: usize = 32;
// TRACE_STATUS_HANDLED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TRACE_STATUS_HANDLED: usize = 1;
// TRACE_STATUS_ENOSYS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TRACE_STATUS_ENOSYS: usize = 2;
// TRACE_STATUS_EXIT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TRACE_STATUS_EXIT: usize = 3;
// TRACE_STATUS_ERRNO 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TRACE_STATUS_ERRNO: usize = 4;
// TRACE_STATUS_BLOCKED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TRACE_STATUS_BLOCKED: usize = 5;
// SYSCALL_TRACE_ENABLED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SYSCALL_TRACE_ENABLED: bool = false;

macro_rules! syscall_trace_slots {
    () => {
        [
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        ]
    };
}

// SYSCALL_TRACE_COUNT 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static SYSCALL_TRACE_COUNT: AtomicUsize = AtomicUsize::new(0);

// SYSCALL_TRACE_BUF 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static SYSCALL_TRACE_BUF: [AtomicUsize; TRACE_CAPACITY] = syscall_trace_slots!();

// SYSCALL_TRACE_ARG0 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static SYSCALL_TRACE_ARG0: [AtomicUsize; TRACE_CAPACITY] = syscall_trace_slots!();

// SYSCALL_TRACE_ARG1 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static SYSCALL_TRACE_ARG1: [AtomicUsize; TRACE_CAPACITY] = syscall_trace_slots!();

// SYSCALL_TRACE_ARG2 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static SYSCALL_TRACE_ARG2: [AtomicUsize; TRACE_CAPACITY] = syscall_trace_slots!();

// SYSCALL_TRACE_ARG3 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static SYSCALL_TRACE_ARG3: [AtomicUsize; TRACE_CAPACITY] = syscall_trace_slots!();

// SYSCALL_TRACE_ARG4 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static SYSCALL_TRACE_ARG4: [AtomicUsize; TRACE_CAPACITY] = syscall_trace_slots!();

// SYSCALL_TRACE_ARG5 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static SYSCALL_TRACE_ARG5: [AtomicUsize; TRACE_CAPACITY] = syscall_trace_slots!();

// SYSCALL_TRACE_RET 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static SYSCALL_TRACE_RET: [AtomicUsize; TRACE_CAPACITY] = syscall_trace_slots!();

// SYSCALL_TRACE_STATUS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static SYSCALL_TRACE_STATUS: [AtomicUsize; TRACE_CAPACITY] = syscall_trace_slots!();

// LAST_EXIT_CODE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static LAST_EXIT_CODE: AtomicUsize = AtomicUsize::new(0);

// NEWFSTATAT_PATH_LEN 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static NEWFSTATAT_PATH_LEN: AtomicUsize = AtomicUsize::new(0);

// NEWFSTATAT_PATH_BYTES 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static NEWFSTATAT_PATH_BYTES: [AtomicUsize; 32] = syscall_trace_slots!();

// NEWFSTATAT_STAT_INODE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static NEWFSTATAT_STAT_INODE: AtomicUsize = AtomicUsize::new(0);

// NEWFSTATAT_STAT_MODE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static NEWFSTATAT_STAT_MODE: AtomicUsize = AtomicUsize::new(0);

// NEWFSTATAT_STAT_SIZE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static NEWFSTATAT_STAT_SIZE: AtomicUsize = AtomicUsize::new(0);

// NEWFSTATAT_STAT_BLOCKS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static NEWFSTATAT_STAT_BLOCKS: AtomicUsize = AtomicUsize::new(0);

// record_syscall 是 系统调用兼容层 的辅助函数，负责 record syscall 相关的状态更新或结果计算。
pub(super) fn record_syscall(frame: SyscallFrame) -> usize {
    if !SYSCALL_TRACE_ENABLED {
        return usize::MAX;
    }

    let index = SYSCALL_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
    if index < TRACE_CAPACITY {
        SYSCALL_TRACE_BUF[index].store(frame.number(), Ordering::Relaxed);
        SYSCALL_TRACE_ARG0[index].store(frame.arg(0), Ordering::Relaxed);
        SYSCALL_TRACE_ARG1[index].store(frame.arg(1), Ordering::Relaxed);
        SYSCALL_TRACE_ARG2[index].store(frame.arg(2), Ordering::Relaxed);
        SYSCALL_TRACE_ARG3[index].store(frame.arg(3), Ordering::Relaxed);
        SYSCALL_TRACE_ARG4[index].store(frame.arg(4), Ordering::Relaxed);
        SYSCALL_TRACE_ARG5[index].store(frame.arg(5), Ordering::Relaxed);
    }

    index
}

// record_syscall_outcome 是 系统调用兼容层 的辅助函数，负责 record syscall outcome 相关的状态更新或结果计算。
pub(super) fn record_syscall_outcome(index: usize, outcome: &SyscallOutcome) {
    crate::core::metrics::SYSCALLS.record(outcome);
    if !SYSCALL_TRACE_ENABLED {
        return;
    }

    if index >= TRACE_CAPACITY {
        return;
    }

    match *outcome {
        SyscallOutcome::Return(value) => {
            SYSCALL_TRACE_RET[index].store(value as usize, Ordering::Relaxed);
            let status = if value == SyscallError::Unsupported.errno() {
                TRACE_STATUS_ENOSYS
            } else if value < 0 {
                TRACE_STATUS_ERRNO
            } else {
                TRACE_STATUS_HANDLED
            };
            SYSCALL_TRACE_STATUS[index].store(status, Ordering::Relaxed);
        }
        SyscallOutcome::Exit(exit) => {
            SYSCALL_TRACE_RET[index].store(exit.code().value() as usize, Ordering::Relaxed);
            SYSCALL_TRACE_STATUS[index].store(TRACE_STATUS_EXIT, Ordering::Relaxed);
        }
        SyscallOutcome::RemoteExit { value, .. } => {
            SYSCALL_TRACE_RET[index].store(value as usize, Ordering::Relaxed);
            SYSCALL_TRACE_STATUS[index].store(TRACE_STATUS_HANDLED, Ordering::Relaxed);
        }
        SyscallOutcome::ReapedChild { value, .. } => {
            SYSCALL_TRACE_RET[index].store(value as usize, Ordering::Relaxed);
            SYSCALL_TRACE_STATUS[index].store(TRACE_STATUS_HANDLED, Ordering::Relaxed);
        }
        SyscallOutcome::Fork(_) => {
            SYSCALL_TRACE_STATUS[index].store(TRACE_STATUS_HANDLED, Ordering::Relaxed);
        }
        SyscallOutcome::Exec(_) => {
            SYSCALL_TRACE_STATUS[index].store(TRACE_STATUS_HANDLED, Ordering::Relaxed);
        }
        SyscallOutcome::Blocked(block) => {
            SYSCALL_TRACE_RET[index].store(block.wake_micros(), Ordering::Relaxed);
            SYSCALL_TRACE_STATUS[index].store(TRACE_STATUS_BLOCKED, Ordering::Relaxed);
        }
        SyscallOutcome::Yield(_) => {
            SYSCALL_TRACE_RET[index].store(0, Ordering::Relaxed);
            SYSCALL_TRACE_STATUS[index].store(TRACE_STATUS_HANDLED, Ordering::Relaxed);
        }
        SyscallOutcome::Reschedule { value, .. } => {
            SYSCALL_TRACE_RET[index].store(value as usize, Ordering::Relaxed);
            SYSCALL_TRACE_STATUS[index].store(TRACE_STATUS_HANDLED, Ordering::Relaxed);
        }
        SyscallOutcome::SignalReturn => {
            SYSCALL_TRACE_RET[index].store(0, Ordering::Relaxed);
            SYSCALL_TRACE_STATUS[index].store(TRACE_STATUS_HANDLED, Ordering::Relaxed);
        }
    }
}

// 把 record exit code 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
pub(super) fn record_exit_code(raw_code: usize) {
    LAST_EXIT_CODE.store(raw_code, Ordering::Relaxed);
}

// 处理 record newfstatat path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn record_newfstatat_path(bytes: &[u8]) {
    NEWFSTATAT_PATH_LEN.store(bytes.len(), Ordering::Relaxed);
    let mut word = 0usize;
    while word < NEWFSTATAT_PATH_BYTES.len() {
        NEWFSTATAT_PATH_BYTES[word].store(0, Ordering::Relaxed);
        word += 1;
    }

    let mut index = 0usize;
    while index < bytes.len() && index < NEWFSTATAT_PATH_BYTES.len() * core::mem::size_of::<usize>()
    {
        store_packed_trace_byte(&NEWFSTATAT_PATH_BYTES, index, bytes[index]);
        index += 1;
    }
}

// record_newfstatat_stat 是 系统调用兼容层 的辅助函数，负责 record newfstatat stat 相关的状态更新或结果计算。
pub(super) fn record_newfstatat_stat(stat: VfsStat) {
    NEWFSTATAT_STAT_INODE.store(stat.inode() as usize, Ordering::Relaxed);
    NEWFSTATAT_STAT_MODE.store(stat.mode() as usize, Ordering::Relaxed);
    NEWFSTATAT_STAT_SIZE.store(stat.byte_len() as usize, Ordering::Relaxed);
    NEWFSTATAT_STAT_BLOCKS.store(stat.blocks() as usize, Ordering::Relaxed);
}
