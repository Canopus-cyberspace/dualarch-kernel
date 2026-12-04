use super::*;

// sys_clock_gettime 负责读取内核时钟并按 timespec 写回用户态。
pub(super) fn sys_clock_gettime<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    current_pid: Pid,
) -> isize {
    if !is_supported_read_clock(frame.arg(0)) {
        return SyscallError::Invalid.errno();
    }
    let timespec = frame.arg(1);
    if timespec == 0 {
        return SyscallError::Fault.errno();
    }

    let now = clock_time_value(frame.arg(0), current_pid);
    let mut raw = [0u8; 16];
    raw[..8].copy_from_slice(&now.seconds().to_le_bytes());
    raw[8..].copy_from_slice(&now.subsecond_nanos().to_le_bytes());
    if copy_to_user(memory, timespec, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// sys_clock_getres 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_clock_getres<W: UserMemoryWriter>(frame: SyscallFrame, memory: &W) -> isize {
    if !is_supported_read_clock(frame.arg(0)) {
        return SyscallError::Invalid.errno();
    }
    let timespec = frame.arg(1);
    if timespec == 0 {
        return 0;
    }

    let resolution = clock_resolution();
    let mut raw = [0u8; 16];
    raw[..8].copy_from_slice(&resolution.seconds().to_le_bytes());
    raw[8..].copy_from_slice(&resolution.subsecond_nanos().to_le_bytes());
    if copy_to_user(memory, timespec, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// 判断 is supported read clock 是否成立，让调用方在产生副作用前先做条件分支。
const fn is_supported_read_clock(clock_id: usize) -> bool {
    matches!(
        clock_id,
        CLOCK_REALTIME
            | CLOCK_MONOTONIC
            | CLOCK_PROCESS_CPUTIME_ID
            | CLOCK_THREAD_CPUTIME_ID
            | CLOCK_MONOTONIC_RAW
            | CLOCK_REALTIME_COARSE
            | CLOCK_MONOTONIC_COARSE
            | CLOCK_BOOTTIME
            | CLOCK_TAI
    )
}

// clock_time_value 是 系统调用兼容层 的辅助函数，负责 clock time value 相关的状态更新或结果计算。
fn clock_time_value(clock_id: usize, current_pid: Pid) -> TimeValue {
    match clock_id {
        CLOCK_PROCESS_CPUTIME_ID | CLOCK_THREAD_CPUTIME_ID => {
            process_cpu_time_value(current_pid.value())
        }
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE | CLOCK_BOOTTIME => {
            let micros = current_monotonic_micros();
            TimeValue::new(micros / 1_000_000, micros % 1_000_000)
        }
        _ => current_time_value(),
    }
}

// clock_sleep_now_micros 是 系统调用兼容层 的辅助函数，负责 clock sleep now micros 相关的状态更新或结果计算。
fn clock_sleep_now_micros(clock_id: usize) -> Option<usize> {
    match clock_id {
        CLOCK_REALTIME => current_time_value().total_micros(),
        CLOCK_MONOTONIC | CLOCK_BOOTTIME => Some(current_monotonic_micros()),
        _ => None,
    }
}

// sys_gettimeofday 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_gettimeofday<W: UserMemoryWriter>(frame: SyscallFrame, memory: &W) -> isize {
    let timeval = frame.arg(0);
    let timezone = frame.arg(1);
    if timeval != 0 {
        let now = current_time_value();
        let mut raw = [0u8; 16];
        raw[..8].copy_from_slice(&now.seconds().to_le_bytes());
        raw[8..].copy_from_slice(&now.subsecond_micros().to_le_bytes());
        if copy_to_user(memory, timeval, &raw).is_err() {
            return SyscallError::Fault.errno();
        }
    }
    if timezone != 0 {
        let zeros = [0u8; 8];
        if copy_to_user(memory, timezone, &zeros).is_err() {
            return SyscallError::Fault.errno();
        }
    }

    0
}

// LINUX_TIMEVAL_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_TIMEVAL_SIZE: usize = 16;
// LINUX_TIMEZONE_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_TIMEZONE_SIZE: usize = 8;

// sys_settimeofday 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_settimeofday<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> isize {
    let timeval = frame.arg(0);
    let timezone = frame.arg(1);
    let requested = if timeval == 0 {
        None
    } else {
        match read_timeval_time_value(memory, timeval) {
            Ok(value) => Some(value),
            Err(error) => return error.errno(),
        }
    };
    if timezone != 0 {
        let mut raw = [0u8; LINUX_TIMEZONE_SIZE];
        if copy_from_user(memory, timezone, &mut raw).is_err() {
            return SyscallError::Fault.errno();
        }
    }
    if timeval == 0 && timezone == 0 {
        return 0;
    }
    if !credentials_for_process(current_pid.value()).has_effective_capability(CAP_SYS_TIME) {
        return SyscallError::OperationNotPermitted.errno();
    }
    if let Some(value) = requested {
        if let Err(error) = set_realtime_time_value(value) {
            return map_time_set_error(error).errno();
        }
    }
    0
}

// 读取 timeval time value，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_timeval_time_value<R: UserMemoryReader>(
    memory: &R,
    address: usize,
) -> Result<TimeValue, SyscallError> {
    let mut raw = [0u8; LINUX_TIMEVAL_SIZE];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault)?;
    timeval_parts_to_time_value(read_i64_at(&raw, 0), read_i64_at(&raw, 8))
}

// timeval_parts_to_time_value 是 系统调用兼容层 的辅助函数，负责 timeval parts to time value 相关的状态更新或结果计算。
fn timeval_parts_to_time_value(seconds: i64, micros: i64) -> Result<TimeValue, SyscallError> {
    if seconds < 0 || !(0..1_000_000).contains(&micros) {
        return Err(SyscallError::Invalid);
    }
    Ok(TimeValue::new(seconds as usize, micros as usize))
}

// 将 time set error 映射为调用方需要的错误码或状态。
const fn map_time_set_error(error: TimeSetError) -> SyscallError {
    match error {
        TimeSetError::Overflow => SyscallError::Invalid,
    }
}

// sys_times 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_times<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    current_pid: Pid,
) -> isize {
    let elapsed_ticks = ticks_to_abi(current_clock_ticks());
    let cpu_ticks = ticks_to_abi(process_cpu_clock_ticks(current_pid.value()));
    let tms = frame.arg(0);
    if tms != 0 {
        let mut raw = [0u8; 32];
        raw[..8].copy_from_slice(&cpu_ticks.to_le_bytes());
        if copy_to_user(memory, tms, &raw).is_err() {
            return SyscallError::Fault.errno();
        }
    }
    elapsed_ticks
}

// LINUX_TIMEX_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_TIMEX_SIZE: usize = 208;
// LINUX_TIMEX_MODES_OFFSET 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const LINUX_TIMEX_MODES_OFFSET: usize = 0;
// LINUX_TIMEX_OFFSET_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_TIMEX_OFFSET_OFFSET: usize = 8;
// LINUX_TIMEX_FREQ_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_TIMEX_FREQ_OFFSET: usize = 16;
// LINUX_TIMEX_MAXERROR_OFFSET 固定长度或数量边界，相关检查统一引用这个约束。
const LINUX_TIMEX_MAXERROR_OFFSET: usize = 24;
// LINUX_TIMEX_ESTERROR_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_TIMEX_ESTERROR_OFFSET: usize = 32;
// LINUX_TIMEX_STATUS_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_TIMEX_STATUS_OFFSET: usize = 40;
// LINUX_TIMEX_CONSTANT_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_TIMEX_CONSTANT_OFFSET: usize = 48;
// LINUX_TIMEX_PRECISION_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_TIMEX_PRECISION_OFFSET: usize = 56;
// LINUX_TIMEX_TOLERANCE_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_TIMEX_TOLERANCE_OFFSET: usize = 64;
// LINUX_TIMEX_TIME_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_TIMEX_TIME_OFFSET: usize = 72;
// LINUX_TIMEX_TICK_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_TIMEX_TICK_OFFSET: usize = 88;
// LINUX_TIMEX_TAI_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_TIMEX_TAI_OFFSET: usize = 160;
// ADJ_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const ADJ_OFFSET: u32 = 0x0001;
// ADJ_FREQUENCY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ADJ_FREQUENCY: u32 = 0x0002;
// ADJ_MAXERROR 固定长度或数量边界，相关检查统一引用这个约束。
const ADJ_MAXERROR: u32 = 0x0004;
// ADJ_ESTERROR 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ADJ_ESTERROR: u32 = 0x0008;
// ADJ_STATUS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ADJ_STATUS: u32 = 0x0010;
// ADJ_TIMECONST 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ADJ_TIMECONST: u32 = 0x0020;
// ADJ_TAI 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ADJ_TAI: u32 = 0x0080;
// ADJ_SETOFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const ADJ_SETOFFSET: u32 = 0x0100;
// ADJ_MICRO 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ADJ_MICRO: u32 = 0x1000;
// ADJ_NANO 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ADJ_NANO: u32 = 0x2000;
// ADJ_TICK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ADJ_TICK: u32 = 0x4000;
// ADJ_OFFSET_SINGLESHOT 表示地址或页布局参数，底层地址计算必须和它保持一致。
const ADJ_OFFSET_SINGLESHOT: u32 = 0x8001;
// ADJ_OFFSET_SS_READ 表示地址或页布局参数，底层地址计算必须和它保持一致。
const ADJ_OFFSET_SS_READ: u32 = 0xa001;
// ADJ_VALID_MODES 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const ADJ_VALID_MODES: u32 = ADJ_OFFSET
    | ADJ_FREQUENCY
    | ADJ_MAXERROR
    | ADJ_ESTERROR
    | ADJ_STATUS
    | ADJ_TIMECONST
    | ADJ_TAI
    | ADJ_SETOFFSET
    | ADJ_MICRO
    | ADJ_NANO
    | ADJ_TICK;
// TIME_OK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TIME_OK: isize = 0;
// DEFAULT_TIMEX_TICK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const DEFAULT_TIMEX_TICK: usize = 1_000_000 / crate::core::time::LINUX_CLOCK_TICKS_PER_SECOND;
// MIN_TIMEX_TICK 固定长度或数量边界，相关检查统一引用这个约束。
const MIN_TIMEX_TICK: i64 = 900_000 / crate::core::time::LINUX_CLOCK_TICKS_PER_SECOND as i64;
// MAX_TIMEX_TICK 固定长度或数量边界，相关检查统一引用这个约束。
const MAX_TIMEX_TICK: i64 = 1_100_000 / crate::core::time::LINUX_CLOCK_TICKS_PER_SECOND as i64;

// TIMEX_OFFSET 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TIMEX_OFFSET: AtomicUsize = AtomicUsize::new(0);
// TIMEX_FREQ 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TIMEX_FREQ: AtomicUsize = AtomicUsize::new(0);
// TIMEX_MAXERROR 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TIMEX_MAXERROR: AtomicUsize = AtomicUsize::new(0);
// TIMEX_ESTERROR 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TIMEX_ESTERROR: AtomicUsize = AtomicUsize::new(0);
// TIMEX_STATUS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TIMEX_STATUS: AtomicUsize = AtomicUsize::new(0);
// TIMEX_CONSTANT 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TIMEX_CONSTANT: AtomicUsize = AtomicUsize::new(0);
// TIMEX_TICK 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TIMEX_TICK: AtomicUsize = AtomicUsize::new(DEFAULT_TIMEX_TICK);
// TIMEX_TAI 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TIMEX_TAI: AtomicUsize = AtomicUsize::new(0);

// sys_adjtimex 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_adjtimex<R: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> isize {
    adjtimex_with_clock(CLOCK_REALTIME, frame.arg(0), memory, current_pid)
}

// sys_clock_adjtime 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_clock_adjtime<R: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> isize {
    adjtimex_with_clock(frame.arg(0), frame.arg(1), memory, current_pid)
}

// adjtimex_with_clock 是 系统调用兼容层 的辅助函数，负责 adjtimex with clock 相关的状态更新或结果计算。
fn adjtimex_with_clock<R: UserMemoryReader + UserMemoryWriter>(
    clock_id: usize,
    timex: usize,
    memory: &R,
    current_pid: Pid,
) -> isize {
    if !matches!(clock_id, CLOCK_REALTIME) {
        return SyscallError::Invalid.errno();
    }
    if timex == 0 {
        return SyscallError::Fault.errno();
    }

    let mut mode_raw = [0u8; 4];
    if copy_from_user(memory, timex + LINUX_TIMEX_MODES_OFFSET, &mut mode_raw).is_err() {
        return SyscallError::Fault.errno();
    }
    let modes = u32::from_le_bytes(mode_raw);
    if !is_valid_adjtimex_modes(modes) {
        return SyscallError::Invalid.errno();
    }

    let mut raw = [0u8; LINUX_TIMEX_SIZE];
    if copy_from_user(memory, timex, &mut raw).is_err() {
        return SyscallError::Fault.errno();
    }

    if modes_requires_time_capability(modes)
        && credentials_for_process(current_pid.value()).effective_uid() != 0
    {
        return SyscallError::OperationNotPermitted.errno();
    }

    if let Err(error) = validate_timex_values(modes, &raw) {
        return error.errno();
    }
    apply_timex_modes(modes, &raw);
    write_timex_snapshot(memory, timex)
}

// 判断 is valid adjtimex modes 是否成立，让调用方在产生副作用前先做条件分支。
const fn is_valid_adjtimex_modes(modes: u32) -> bool {
    if modes == ADJ_OFFSET_SINGLESHOT || modes == ADJ_OFFSET_SS_READ {
        return true;
    }
    if modes & !ADJ_VALID_MODES != 0 {
        return false;
    }
    if modes & ADJ_MICRO != 0 && modes & ADJ_NANO != 0 {
        return false;
    }
    true
}

// modes_requires_time_capability 是 系统调用兼容层 的辅助函数，负责 modes requires time capability 相关的状态更新或结果计算。
const fn modes_requires_time_capability(modes: u32) -> bool {
    modes != 0 && modes != ADJ_OFFSET_SS_READ
}

// 校验 timex values，提前拒绝越界、空指针或不受支持的组合。
fn validate_timex_values(modes: u32, raw: &[u8; LINUX_TIMEX_SIZE]) -> Result<(), SyscallError> {
    if modes & ADJ_MICRO != 0 && modes & ADJ_NANO != 0 {
        return Err(SyscallError::Invalid);
    }
    if modes & ADJ_TICK != 0 {
        let tick = read_i64_at(raw, LINUX_TIMEX_TICK_OFFSET);
        if !(MIN_TIMEX_TICK..=MAX_TIMEX_TICK).contains(&tick) {
            return Err(SyscallError::Invalid);
        }
    }
    Ok(())
}

// apply_timex_modes 是 系统调用兼容层 的辅助函数，负责 apply timex modes 相关的状态更新或结果计算。
fn apply_timex_modes(modes: u32, raw: &[u8; LINUX_TIMEX_SIZE]) {
    if modes == 0 || modes == ADJ_OFFSET_SS_READ {
        return;
    }
    if modes == ADJ_OFFSET_SINGLESHOT || modes & ADJ_OFFSET != 0 || modes & ADJ_SETOFFSET != 0 {
        store_timex_i64(&TIMEX_OFFSET, read_i64_at(raw, LINUX_TIMEX_OFFSET_OFFSET));
    }
    if modes & ADJ_FREQUENCY != 0 {
        store_timex_i64(&TIMEX_FREQ, read_i64_at(raw, LINUX_TIMEX_FREQ_OFFSET));
    }
    if modes & ADJ_MAXERROR != 0 {
        store_timex_i64(
            &TIMEX_MAXERROR,
            read_i64_at(raw, LINUX_TIMEX_MAXERROR_OFFSET),
        );
    }
    if modes & ADJ_ESTERROR != 0 {
        store_timex_i64(
            &TIMEX_ESTERROR,
            read_i64_at(raw, LINUX_TIMEX_ESTERROR_OFFSET),
        );
    }
    if modes & ADJ_STATUS != 0 {
        TIMEX_STATUS.store(
            read_i32_at(raw, LINUX_TIMEX_STATUS_OFFSET) as usize,
            Ordering::Release,
        );
    }
    if modes & ADJ_TIMECONST != 0 {
        store_timex_i64(
            &TIMEX_CONSTANT,
            read_i64_at(raw, LINUX_TIMEX_CONSTANT_OFFSET),
        );
    }
    if modes & ADJ_TICK != 0 {
        store_timex_i64(&TIMEX_TICK, read_i64_at(raw, LINUX_TIMEX_TICK_OFFSET));
    }
    if modes & ADJ_TAI != 0 {
        TIMEX_TAI.store(
            read_i32_at(raw, LINUX_TIMEX_TAI_OFFSET) as usize,
            Ordering::Release,
        );
    }
}

// 写入 timex snapshot，同时集中处理短写、地址错误或输出失败。
fn write_timex_snapshot<W: UserMemoryWriter>(memory: &W, timex: usize) -> isize {
    let mut raw = [0u8; LINUX_TIMEX_SIZE];
    put_u32(&mut raw, LINUX_TIMEX_MODES_OFFSET, 0);
    put_i64(
        &mut raw,
        LINUX_TIMEX_OFFSET_OFFSET,
        load_timex_i64(&TIMEX_OFFSET),
    );
    put_i64(
        &mut raw,
        LINUX_TIMEX_FREQ_OFFSET,
        load_timex_i64(&TIMEX_FREQ),
    );
    put_i64(
        &mut raw,
        LINUX_TIMEX_MAXERROR_OFFSET,
        load_timex_i64(&TIMEX_MAXERROR),
    );
    put_i64(
        &mut raw,
        LINUX_TIMEX_ESTERROR_OFFSET,
        load_timex_i64(&TIMEX_ESTERROR),
    );
    put_i32(
        &mut raw,
        LINUX_TIMEX_STATUS_OFFSET,
        TIMEX_STATUS.load(Ordering::Acquire) as i32,
    );
    put_i64(
        &mut raw,
        LINUX_TIMEX_CONSTANT_OFFSET,
        load_timex_i64(&TIMEX_CONSTANT),
    );
    put_i64(
        &mut raw,
        LINUX_TIMEX_PRECISION_OFFSET,
        clock_resolution().subsecond_micros() as i64,
    );
    put_i64(&mut raw, LINUX_TIMEX_TOLERANCE_OFFSET, 0);
    let now = current_time_value();
    put_i64(&mut raw, LINUX_TIMEX_TIME_OFFSET, now.seconds() as i64);
    put_i64(
        &mut raw,
        LINUX_TIMEX_TIME_OFFSET + 8,
        now.subsecond_micros() as i64,
    );
    put_i64(
        &mut raw,
        LINUX_TIMEX_TICK_OFFSET,
        load_timex_i64(&TIMEX_TICK),
    );
    put_i32(
        &mut raw,
        LINUX_TIMEX_TAI_OFFSET,
        TIMEX_TAI.load(Ordering::Acquire) as i32,
    );
    if copy_to_user(memory, timex, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        TIME_OK
    }
}

// 写入 timex i64，同时集中处理短写、地址错误或输出失败。
fn store_timex_i64(storage: &AtomicUsize, value: i64) {
    storage.store(value as u64 as usize, Ordering::Release);
}

// 读取 timex i64，并在结果进入系统调用兼容层前完成边界和格式检查。
fn load_timex_i64(storage: &AtomicUsize) -> i64 {
    storage.load(Ordering::Acquire) as u64 as i64
}

// ticks_to_abi 是 系统调用兼容层 的辅助函数，负责 ticks to abi 相关的状态更新或结果计算。
fn ticks_to_abi(ticks: usize) -> isize {
    if ticks > isize::MAX as usize {
        isize::MAX
    } else {
        ticks as isize
    }
}

// sys_nanosleep 负责按相对时间阻塞任务并处理信号打断语义。
pub(super) fn sys_nanosleep<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> SyscallOutcome {
    let request = frame.arg(0);
    if request == 0 {
        return SyscallOutcome::Return(SyscallError::Fault.errno());
    }

    let duration = match read_sleep_duration(memory, request) {
        Ok(duration) => duration,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    if duration.is_zero() {
        return SyscallOutcome::Return(0);
    }

    let duration_micros = match duration.ceil_micros() {
        Ok(micros) => micros,
        Err(_) => return SyscallOutcome::Return(SyscallError::Invalid.errno()),
    };
    let now = current_monotonic_micros();
    match scheduler::prepare_sleep(current_pid, now, duration_micros) {
        Ok(request) => SyscallOutcome::Blocked(SyscallBlock::sleep_until(
            request.pid(),
            request.wake_micros(),
            frame.arg(1),
        )),
        Err(error) => SyscallOutcome::Return(map_scheduler_error(error).errno()),
    }
}

// sys_getitimer 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getitimer<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    current_pid: Pid,
) -> isize {
    let kind = match interval_timer_kind(frame.arg(0)) {
        Ok(kind) => kind,
        Err(error) => return error.errno(),
    };
    let current = frame.arg(1);
    if current == 0 {
        return SyscallError::Fault.errno();
    }
    let timer = process_interval_timer(kind, current_pid.value(), current_monotonic_micros());
    write_interval_timer(memory, current, timer)
}

// sys_setitimer 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_setitimer<R: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> isize {
    let kind = match interval_timer_kind(frame.arg(0)) {
        Ok(kind) => kind,
        Err(error) => return error.errno(),
    };
    let requested = if frame.arg(1) == 0 {
        ProcessIntervalTimer::new(0, 0)
    } else {
        match read_interval_timer(memory, frame.arg(1)) {
            Ok(timer) => timer,
            Err(error) => return error.errno(),
        }
    };
    let previous = match replace_process_interval_timer(
        kind,
        current_pid.value(),
        current_monotonic_micros(),
        requested.remaining_micros(),
        requested.interval_micros(),
    ) {
        Ok(previous) => previous,
        Err(error) => return map_interval_timer_error(error).errno(),
    };
    if frame.arg(2) == 0 {
        0
    } else {
        write_interval_timer(memory, frame.arg(2), previous)
    }
}

// 处理 interval timer kind 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
fn interval_timer_kind(which: usize) -> Result<ProcessIntervalTimerKind, SyscallError> {
    match which {
        ITIMER_REAL => Ok(ProcessIntervalTimerKind::Real),
        ITIMER_VIRTUAL => Ok(ProcessIntervalTimerKind::Virtual),
        ITIMER_PROF => Ok(ProcessIntervalTimerKind::Profiling),
        _ => Err(SyscallError::Invalid),
    }
}

// 读取 interval timer，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_interval_timer<R: UserMemoryReader>(
    memory: &R,
    address: usize,
) -> Result<ProcessIntervalTimer, SyscallError> {
    let mut raw = [0u8; LINUX_ITIMERVAL_SIZE];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok(ProcessIntervalTimer::new(
        timeval_micros(&raw, 0)?,
        timeval_micros(&raw, 16)?,
    ))
}

// timeval_micros 是 系统调用兼容层 的辅助函数，负责 timeval micros 相关的状态更新或结果计算。
fn timeval_micros(raw: &[u8; LINUX_ITIMERVAL_SIZE], offset: usize) -> Result<usize, SyscallError> {
    let seconds = read_i64_at(raw, offset);
    let micros = read_i64_at(raw, offset + 8);
    if seconds < 0 || !(0..1_000_000).contains(&micros) {
        return Err(SyscallError::Invalid);
    }
    let seconds = usize::try_from(seconds).map_err(|_| SyscallError::Invalid)?;
    seconds
        .checked_mul(1_000_000)
        .and_then(|value| value.checked_add(micros as usize))
        .ok_or(SyscallError::Invalid)
}

// 写入 interval timer，同时集中处理短写、地址错误或输出失败。
fn write_interval_timer<W: UserMemoryWriter>(
    memory: &W,
    address: usize,
    timer: ProcessIntervalTimer,
) -> isize {
    let mut raw = [0u8; LINUX_ITIMERVAL_SIZE];
    put_timeval_micros(&mut raw, 0, timer.interval_micros());
    put_timeval_micros(&mut raw, 16, timer.remaining_micros());
    if copy_to_user(memory, address, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// put_timeval_micros 是 系统调用兼容层 的辅助函数，负责 put timeval micros 相关的状态更新或结果计算。
fn put_timeval_micros(raw: &mut [u8; LINUX_ITIMERVAL_SIZE], offset: usize, micros: usize) {
    put_i64(raw, offset, (micros / 1_000_000) as i64);
    put_i64(raw, offset + 8, (micros % 1_000_000) as i64);
}

// 读取 i64 at，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_i64_at(raw: &[u8], offset: usize) -> i64 {
    i64::from_le_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
        raw[offset + 4],
        raw[offset + 5],
        raw[offset + 6],
        raw[offset + 7],
    ])
}

// 读取 i32 at，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_i32_at(raw: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
    ])
}

// 将 interval timer error 映射为调用方需要的错误码或状态。
const fn map_interval_timer_error(error: ProcessIntervalTimerError) -> SyscallError {
    match error {
        ProcessIntervalTimerError::CapacityExhausted => SyscallError::NoMemory,
        ProcessIntervalTimerError::DeadlineOverflow => SyscallError::Invalid,
        ProcessIntervalTimerError::InvalidPid => SyscallError::NoProcess,
    }
}

// 引入 tests 子模块，将tests 相关逻辑从当前入口拆开。
#[cfg(test)]
mod tests {
    use super::*;

    // clock_gettime_accepts_monotonic_raw 是 系统调用兼容层 的辅助函数，负责 clock gettime accepts monotonic raw 相关的状态更新或结果计算。
    #[test]
    fn clock_gettime_accepts_monotonic_raw() {
        assert!(is_supported_read_clock(CLOCK_MONOTONIC_RAW));
    }

    // clock_gettime_accepts_cpu_and_tai_clocks 是 系统调用兼容层 的辅助函数，负责 clock gettime accepts cpu and tai clocks 相关的状态更新或结果计算。
    #[test]
    fn clock_gettime_accepts_cpu_and_tai_clocks() {
        assert!(is_supported_read_clock(CLOCK_PROCESS_CPUTIME_ID));
        assert!(is_supported_read_clock(CLOCK_THREAD_CPUTIME_ID));
        assert!(is_supported_read_clock(CLOCK_TAI));
    }

    // adjtimex_modes_match_linux_edge_cases 是 系统调用兼容层 的辅助函数，负责 adjtimex modes match linux edge cases 相关的状态更新或结果计算。
    #[test]
    fn adjtimex_modes_match_linux_edge_cases() {
        assert!(is_valid_adjtimex_modes(0));
        assert!(is_valid_adjtimex_modes(
            ADJ_OFFSET | ADJ_FREQUENCY | ADJ_MAXERROR | ADJ_ESTERROR | ADJ_STATUS | ADJ_TICK
        ));
        assert!(is_valid_adjtimex_modes(ADJ_OFFSET_SINGLESHOT));
        assert!(!is_valid_adjtimex_modes(0x8000));
        assert!(!is_valid_adjtimex_modes(ADJ_MICRO | ADJ_NANO));
    }

    // adjtimex_tick_limits_match_ltp_window 是 系统调用兼容层 的辅助函数，负责 adjtimex tick limits match ltp window 相关的状态更新或结果计算。
    #[test]
    fn adjtimex_tick_limits_match_ltp_window() {
        let mut raw = [0u8; LINUX_TIMEX_SIZE];
        put_i64(&mut raw, LINUX_TIMEX_TICK_OFFSET, MIN_TIMEX_TICK);
        assert_eq!(validate_timex_values(ADJ_TICK, &raw), Ok(()));
        put_i64(&mut raw, LINUX_TIMEX_TICK_OFFSET, MAX_TIMEX_TICK);
        assert_eq!(validate_timex_values(ADJ_TICK, &raw), Ok(()));
        put_i64(&mut raw, LINUX_TIMEX_TICK_OFFSET, MIN_TIMEX_TICK - 1);
        assert_eq!(
            validate_timex_values(ADJ_TICK, &raw),
            Err(SyscallError::Invalid)
        );
        put_i64(&mut raw, LINUX_TIMEX_TICK_OFFSET, MAX_TIMEX_TICK + 1);
        assert_eq!(
            validate_timex_values(ADJ_TICK, &raw),
            Err(SyscallError::Invalid)
        );
    }

    // 把 settimeofday timeval validation matches ltp errors 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
    #[test]
    fn settimeofday_timeval_validation_matches_ltp_errors() {
        assert_eq!(
            timeval_parts_to_time_value(100, 100),
            Ok(TimeValue::new(100, 100))
        );
        assert_eq!(
            timeval_parts_to_time_value(-1, 0),
            Err(SyscallError::Invalid)
        );
        assert_eq!(
            timeval_parts_to_time_value(0, -1),
            Err(SyscallError::Invalid)
        );
        assert_eq!(
            timeval_parts_to_time_value(0, 1_000_000),
            Err(SyscallError::Invalid)
        );
    }

    // 计算或更新 interrupted sleep remaining time is saturating，保持页对齐、权限位和地址边界一致。
    #[test]
    fn interrupted_sleep_remaining_time_is_saturating() {
        assert_eq!(sleep_remaining_micros(2_000_000, 750_000), 1_250_000);
        assert_eq!(sleep_remaining_micros(2_000_000, 2_000_000), 0);
        assert_eq!(sleep_remaining_micros(2_000_000, 2_500_000), 0);
    }
}

// sys_clock_nanosleep 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_clock_nanosleep<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> SyscallOutcome {
    let clock_id = frame.arg(0);
    if !matches!(clock_id, CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME) {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    let flags = frame.arg(1);
    if flags & !TIMER_ABSTIME != 0 {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    let request = frame.arg(2);
    if request == 0 {
        return SyscallOutcome::Return(SyscallError::Fault.errno());
    }

    let requested = match read_sleep_duration(memory, request) {
        Ok(duration) => duration,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let requested_micros = match requested.ceil_micros() {
        Ok(micros) => micros,
        Err(_) => return SyscallOutcome::Return(SyscallError::Invalid.errno()),
    };
    let duration_micros = if flags == TIMER_ABSTIME {
        let Some(clock_now_micros) = clock_sleep_now_micros(clock_id) else {
            return SyscallOutcome::Return(SyscallError::Invalid.errno());
        };
        if requested_micros <= clock_now_micros {
            return SyscallOutcome::Return(0);
        }
        requested_micros - clock_now_micros
    } else {
        if requested.is_zero() {
            return SyscallOutcome::Return(0);
        }
        requested_micros
    };

    let now = current_monotonic_micros();
    match scheduler::prepare_sleep(current_pid, now, duration_micros) {
        Ok(request) => SyscallOutcome::Blocked(SyscallBlock::sleep_until(
            request.pid(),
            request.wake_micros(),
            if flags == TIMER_ABSTIME {
                0
            } else {
                frame.arg(3)
            },
        )),
        Err(error) => SyscallOutcome::Return(map_scheduler_error(error).errno()),
    }
}

// complete_sleep_after_wait 是 系统调用兼容层 的辅助函数，负责 complete sleep after wait 相关的状态更新或结果计算。
pub fn complete_sleep_after_wait<W: UserMemoryWriter>(
    pid: Pid,
    wake_micros: usize,
    remaining_ptr: usize,
    memory: &W,
) -> isize {
    let reason = match scheduler::take_task_wake_reason(pid) {
        Ok(reason) => reason,
        Err(error) => return map_scheduler_error(error).errno(),
    };
    if !matches!(reason, scheduler::SchedulerWakeReason::Signal) {
        return 0;
    }
    if remaining_ptr != 0 {
        let remaining_micros = sleep_remaining_micros(wake_micros, current_monotonic_micros());
        if write_remaining_timespec(memory, remaining_ptr, remaining_micros).is_err() {
            return SyscallError::Fault.errno();
        }
    }
    SyscallError::Interrupted.errno()
}

// sleep_remaining_micros 是 系统调用兼容层 的辅助函数，负责 sleep remaining micros 相关的状态更新或结果计算。
const fn sleep_remaining_micros(wake_micros: usize, now_micros: usize) -> usize {
    wake_micros.saturating_sub(now_micros)
}

// 写入 remaining timespec，同时集中处理短写、地址错误或输出失败。
fn write_remaining_timespec<W: UserMemoryWriter>(
    memory: &W,
    address: usize,
    micros: usize,
) -> Result<(), SyscallError> {
    let mut raw = [0u8; 16];
    let seconds = (micros / 1_000_000) as u64;
    let nanos = ((micros % 1_000_000) * 1000) as u64;
    raw[..8].copy_from_slice(&seconds.to_le_bytes());
    raw[8..].copy_from_slice(&nanos.to_le_bytes());
    copy_to_user(memory, address, &raw).map_err(|_| SyscallError::Fault)
}
