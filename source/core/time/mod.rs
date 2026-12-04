//! Shared time state for syscall-facing clocks.

use core::sync::atomic::{AtomicUsize, Ordering};

// MONOTONIC_MICROS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static MONOTONIC_MICROS: AtomicUsize = AtomicUsize::new(0);
// REALTIME_OFFSET_MICROS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static REALTIME_OFFSET_MICROS: AtomicUsize = AtomicUsize::new(0);
// TIMER_INTERRUPT_COUNT 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TIMER_INTERRUPT_COUNT: AtomicUsize = AtomicUsize::new(0);
// TIMER_INTERVAL_MICROS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static TIMER_INTERVAL_MICROS: AtomicUsize = AtomicUsize::new(0);
// PROCESS_INTERVAL_TIMER_CAPACITY 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROCESS_INTERVAL_TIMER_CAPACITY: usize = 64;
// PROCESS_CPU_TIME_CAPACITY 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROCESS_CPU_TIME_CAPACITY: usize = 64;
// PROCESS_TIMER_KIND_REAL 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROCESS_TIMER_KIND_REAL: usize = 0;
// PROCESS_TIMER_KIND_VIRTUAL 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROCESS_TIMER_KIND_VIRTUAL: usize = 1;
// PROCESS_TIMER_KIND_PROFILING 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROCESS_TIMER_KIND_PROFILING: usize = 2;
// PROCESS_TIMER_PID 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static PROCESS_TIMER_PID: [AtomicUsize; PROCESS_INTERVAL_TIMER_CAPACITY] =
    [const { AtomicUsize::new(0) }; PROCESS_INTERVAL_TIMER_CAPACITY];
// PROCESS_TIMER_KIND 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static PROCESS_TIMER_KIND: [AtomicUsize; PROCESS_INTERVAL_TIMER_CAPACITY] =
    [const { AtomicUsize::new(0) }; PROCESS_INTERVAL_TIMER_CAPACITY];
// PROCESS_TIMER_DEADLINE_MICROS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static PROCESS_TIMER_DEADLINE_MICROS: [AtomicUsize; PROCESS_INTERVAL_TIMER_CAPACITY] =
    [const { AtomicUsize::new(0) }; PROCESS_INTERVAL_TIMER_CAPACITY];
// PROCESS_TIMER_INTERVAL_MICROS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static PROCESS_TIMER_INTERVAL_MICROS: [AtomicUsize; PROCESS_INTERVAL_TIMER_CAPACITY] =
    [const { AtomicUsize::new(0) }; PROCESS_INTERVAL_TIMER_CAPACITY];
// PROCESS_CPU_PID 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static PROCESS_CPU_PID: [AtomicUsize; PROCESS_CPU_TIME_CAPACITY] =
    [const { AtomicUsize::new(0) }; PROCESS_CPU_TIME_CAPACITY];
// PROCESS_CPU_MICROS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static PROCESS_CPU_MICROS: [AtomicUsize; PROCESS_CPU_TIME_CAPACITY] =
    [const { AtomicUsize::new(0) }; PROCESS_CPU_TIME_CAPACITY];
// LINUX_CLOCK_TICKS_PER_SECOND 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const LINUX_CLOCK_TICKS_PER_SECOND: usize = 100;
// MICROS_PER_CLOCK_TICK 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const MICROS_PER_CLOCK_TICK: usize = 1_000_000 / LINUX_CLOCK_TICKS_PER_SECOND;

// TimeValue 是 内核核心代码 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeValue {
    seconds: usize,
    subsecond_micros: usize,
}

// 集中实现 TimeValue 的方法，确保字段不变量只在类型内部被维护。
impl TimeValue {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(seconds: usize, subsecond_micros: usize) -> Self {
        Self {
            seconds,
            subsecond_micros,
        }
    }

    // 返回 seconds 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn seconds(self) -> usize {
        self.seconds
    }

    // 返回 subsecond micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn subsecond_micros(self) -> usize {
        self.subsecond_micros
    }

    // 返回 subsecond nanos 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn subsecond_nanos(self) -> usize {
        self.subsecond_micros * 1000
    }

    // 返回 total micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn total_micros(self) -> Option<usize> {
        self.seconds
            .checked_mul(1_000_000)
            .and_then(|seconds| seconds.checked_add(self.subsecond_micros))
    }
}

// SleepDuration 是 内核核心代码 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SleepDuration {
    seconds: u64,
    nanos: u32,
}

// 集中实现 SleepDuration 的方法，确保字段不变量只在类型内部被维护。
impl SleepDuration {
    // 构造 from linux timespec bytes 对应值，并在入口处建立字段之间的不变量。
    pub fn from_linux_timespec_bytes(raw: &[u8; 16]) -> Result<Self, SleepDurationError> {
        let seconds = i64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let nanos = i64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        if seconds < 0 {
            return Err(SleepDurationError::InvalidTimespec);
        }
        if !(0..1_000_000_000).contains(&nanos) {
            return Err(SleepDurationError::InvalidTimespec);
        }

        Ok(Self {
            seconds: seconds as u64,
            nanos: nanos as u32,
        })
    }

    // 返回 is zero 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_zero(self) -> bool {
        self.seconds == 0 && self.nanos == 0
    }

    // 返回 ceil micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn ceil_micros(self) -> Result<usize, SleepDurationError> {
        let seconds = if self.seconds > usize::MAX as u64 / 1_000_000 {
            return Err(SleepDurationError::DurationOverflow);
        } else {
            self.seconds as usize
        };
        let second_micros = seconds
            .checked_mul(1_000_000)
            .ok_or(SleepDurationError::DurationOverflow)?;
        let nano_micros = (self.nanos as usize).div_ceil(1000);
        second_micros
            .checked_add(nano_micros)
            .ok_or(SleepDurationError::DurationOverflow)
    }
}

// SleepDurationError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SleepDurationError {
    DurationOverflow,
    InvalidTimespec,
}

// ProcessIntervalTimer 是 内核核心代码 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessIntervalTimer {
    interval_micros: usize,
    remaining_micros: usize,
}

// 集中实现 ProcessIntervalTimer 的方法，确保字段不变量只在类型内部被维护。
impl ProcessIntervalTimer {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(interval_micros: usize, remaining_micros: usize) -> Self {
        Self {
            interval_micros,
            remaining_micros,
        }
    }

    // 返回 interval micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn interval_micros(self) -> usize {
        self.interval_micros
    }

    // 返回 remaining micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn remaining_micros(self) -> usize {
        self.remaining_micros
    }
}

// ProcessIntervalTimerKind 列出内核核心代码的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessIntervalTimerKind {
    Real,
    Virtual,
    Profiling,
}

// 集中实现 ProcessIntervalTimerKind 的方法，确保字段不变量只在类型内部被维护。
impl ProcessIntervalTimerKind {
    // 返回 raw 字段或派生状态，让调用方无需直接访问内部结构。
    const fn raw(self) -> usize {
        match self {
            Self::Real => PROCESS_TIMER_KIND_REAL,
            Self::Virtual => PROCESS_TIMER_KIND_VIRTUAL,
            Self::Profiling => PROCESS_TIMER_KIND_PROFILING,
        }
    }
}

// ProcessIntervalTimerError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessIntervalTimerError {
    CapacityExhausted,
    DeadlineOverflow,
    InvalidPid,
}

// TimeSetError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimeSetError {
    Overflow,
}

// TimerRuntimeSnapshot 是 内核核心代码 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimerRuntimeSnapshot {
    interrupts: usize,
    interval_micros: usize,
    monotonic_micros: usize,
}

// 集中实现 TimerRuntimeSnapshot 的方法，确保字段不变量只在类型内部被维护。
impl TimerRuntimeSnapshot {
    // 返回 interrupts 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn interrupts(self) -> usize {
        self.interrupts
    }

    // 返回 interval micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn interval_micros(self) -> usize {
        self.interval_micros
    }

    // 返回 monotonic micros 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn monotonic_micros(self) -> usize {
        self.monotonic_micros
    }
}

// sync_monotonic_micros 是 内核核心代码 的辅助函数，负责 sync monotonic micros 相关的状态更新或结果计算。
pub fn sync_monotonic_micros(micros: usize) {
    MONOTONIC_MICROS.fetch_max(micros, Ordering::AcqRel);
}

// 处理 record timer interrupt 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
pub fn record_timer_interrupt(monotonic_micros: usize, interval_micros: usize) {
    sync_monotonic_micros(monotonic_micros);
    TIMER_INTERVAL_MICROS.store(interval_micros, Ordering::Release);
    TIMER_INTERRUPT_COUNT.fetch_add(1, Ordering::AcqRel);
    expire_process_real_timers(monotonic_micros);
    crate::core::scheduler::on_timer_tick(monotonic_micros);
}

// 处理 interval timer 请求，协调 内核核心代码 的状态更新和错误回收。
pub fn process_interval_timer(
    kind: ProcessIntervalTimerKind,
    pid: usize,
    now_micros: usize,
) -> ProcessIntervalTimer {
    let Some(slot) = process_timer_slot(kind, pid) else {
        return ProcessIntervalTimer::new(0, 0);
    };
    let stored = PROCESS_TIMER_DEADLINE_MICROS[slot].load(Ordering::Acquire);
    let remaining = match kind {
        ProcessIntervalTimerKind::Real => stored.saturating_sub(now_micros),
        ProcessIntervalTimerKind::Virtual | ProcessIntervalTimerKind::Profiling => stored,
    };
    ProcessIntervalTimer::new(
        PROCESS_TIMER_INTERVAL_MICROS[slot].load(Ordering::Acquire),
        remaining,
    )
}

// 处理 replace process interval timer 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
pub fn replace_process_interval_timer(
    kind: ProcessIntervalTimerKind,
    pid: usize,
    now_micros: usize,
    initial_micros: usize,
    interval_micros: usize,
) -> Result<ProcessIntervalTimer, ProcessIntervalTimerError> {
    if pid == 0 {
        return Err(ProcessIntervalTimerError::InvalidPid);
    }
    let previous = process_interval_timer(kind, pid, now_micros);
    let deadline = match kind {
        ProcessIntervalTimerKind::Real if initial_micros != 0 => now_micros
            .checked_add(initial_micros)
            .ok_or(ProcessIntervalTimerError::DeadlineOverflow)?,
        ProcessIntervalTimerKind::Real => 0,
        ProcessIntervalTimerKind::Virtual | ProcessIntervalTimerKind::Profiling => initial_micros,
    };

    let slot = match process_timer_slot(kind, pid) {
        Some(slot) => slot,
        None => free_process_timer_slot().ok_or(ProcessIntervalTimerError::CapacityExhausted)?,
    };
    PROCESS_TIMER_KIND[slot].store(kind.raw(), Ordering::Release);
    PROCESS_TIMER_INTERVAL_MICROS[slot].store(interval_micros, Ordering::Release);
    PROCESS_TIMER_DEADLINE_MICROS[slot].store(deadline, Ordering::Release);
    PROCESS_TIMER_PID[slot].store(pid, Ordering::Release);
    if deadline == 0 && interval_micros == 0 {
        clear_process_timer_slot(slot);
    }
    Ok(previous)
}

// 处理 clear process interval timer 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
pub fn clear_process_interval_timer(pid: usize) {
    if pid == 0 {
        return;
    }
    let mut slot = 0usize;
    while slot < PROCESS_INTERVAL_TIMER_CAPACITY {
        if PROCESS_TIMER_PID[slot].load(Ordering::Acquire) == pid {
            clear_process_timer_slot(slot);
        }
        slot += 1;
    }
}

// clear_process_time_state 是 内核核心代码 的辅助函数，负责 clear process time state 相关的状态更新或结果计算。
pub fn clear_process_time_state(pid: usize) {
    clear_process_interval_timer(pid);
    clear_process_cpu_time(pid);
}

// 处理 timer runtime snapshot 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
pub fn timer_runtime_snapshot() -> TimerRuntimeSnapshot {
    TimerRuntimeSnapshot {
        interrupts: TIMER_INTERRUPT_COUNT.load(Ordering::Acquire),
        interval_micros: TIMER_INTERVAL_MICROS.load(Ordering::Acquire),
        monotonic_micros: MONOTONIC_MICROS.load(Ordering::Acquire),
    }
}

// current_time_value 是 内核核心代码 的辅助函数，负责 current time value 相关的状态更新或结果计算。
pub fn current_time_value() -> TimeValue {
    let micros = current_realtime_micros();
    TimeValue::new(micros / 1_000_000, micros % 1_000_000)
}

// set_realtime_time_value 是 内核核心代码 的辅助函数，负责 set realtime time value 相关的状态更新或结果计算。
pub fn set_realtime_time_value(value: TimeValue) -> Result<(), TimeSetError> {
    let target = value.total_micros().ok_or(TimeSetError::Overflow)?;
    let monotonic = MONOTONIC_MICROS.load(Ordering::Acquire);
    let offset = target as i128 - monotonic as i128;
    if offset < i64::MIN as i128 || offset > i64::MAX as i128 {
        return Err(TimeSetError::Overflow);
    }
    REALTIME_OFFSET_MICROS.store(offset as i64 as u64 as usize, Ordering::Release);
    Ok(())
}

// current_realtime_micros 是 内核核心代码 的辅助函数，负责 current realtime micros 相关的状态更新或结果计算。
fn current_realtime_micros() -> usize {
    let monotonic = MONOTONIC_MICROS.load(Ordering::Acquire);
    let offset = REALTIME_OFFSET_MICROS.load(Ordering::Acquire) as u64 as i64;
    if offset >= 0 {
        monotonic.saturating_add(offset as usize)
    } else {
        let delta = if offset == i64::MIN {
            usize::MAX
        } else {
            (-offset) as usize
        };
        monotonic.saturating_sub(delta)
    }
}

// current_monotonic_micros 是 内核核心代码 的辅助函数，负责 current monotonic micros 相关的状态更新或结果计算。
pub fn current_monotonic_micros() -> usize {
    MONOTONIC_MICROS.load(Ordering::Acquire)
}

// clock_resolution 是 内核核心代码 的辅助函数，负责 clock resolution 相关的状态更新或结果计算。
pub const fn clock_resolution() -> TimeValue {
    TimeValue::new(0, MICROS_PER_CLOCK_TICK)
}

// current_clock_ticks 是 内核核心代码 的辅助函数，负责 current clock ticks 相关的状态更新或结果计算。
pub fn current_clock_ticks() -> usize {
    MONOTONIC_MICROS.load(Ordering::Acquire) / MICROS_PER_CLOCK_TICK
}

// 处理 cpu time value 请求，协调 内核核心代码 的状态更新和错误回收。
pub fn process_cpu_time_value(pid: usize) -> TimeValue {
    let micros = process_cpu_micros(pid);
    TimeValue::new(micros / 1_000_000, micros % 1_000_000)
}

// 处理 cpu clock ticks 请求，协调 内核核心代码 的状态更新和错误回收。
pub fn process_cpu_clock_ticks(pid: usize) -> usize {
    process_cpu_micros(pid) / MICROS_PER_CLOCK_TICK
}

// 处理 charge process cpu interval timers 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
pub fn charge_process_cpu_interval_timers(pid: usize, elapsed_micros: usize) -> usize {
    if pid == 0 || elapsed_micros == 0 {
        return 0;
    }

    record_process_cpu_time(pid, elapsed_micros);

    let mut delivered = 0usize;
    if charge_process_cpu_interval_timer(
        ProcessIntervalTimerKind::Virtual,
        pid,
        elapsed_micros,
        crate::core::task::signal::SIGVTALRM,
    ) {
        delivered += 1;
    }
    if charge_process_cpu_interval_timer(
        ProcessIntervalTimerKind::Profiling,
        pid,
        elapsed_micros,
        crate::core::task::signal::SIGPROF,
    ) {
        delivered += 1;
    }
    delivered
}

// 处理 expire process real timers 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
fn expire_process_real_timers(now_micros: usize) {
    let mut slot = 0usize;
    while slot < PROCESS_INTERVAL_TIMER_CAPACITY {
        let pid = PROCESS_TIMER_PID[slot].load(Ordering::Acquire);
        let kind = PROCESS_TIMER_KIND[slot].load(Ordering::Acquire);
        let deadline = PROCESS_TIMER_DEADLINE_MICROS[slot].load(Ordering::Acquire);
        if pid == 0 || kind != PROCESS_TIMER_KIND_REAL || deadline == 0 || deadline > now_micros {
            slot += 1;
            continue;
        }

        let interval = PROCESS_TIMER_INTERVAL_MICROS[slot].load(Ordering::Acquire);
        if interval == 0 {
            clear_process_timer_slot(slot);
        } else {
            let elapsed = now_micros.saturating_sub(deadline);
            let periods = elapsed / interval + 1;
            let next = periods
                .checked_mul(interval)
                .and_then(|advance| deadline.checked_add(advance))
                .unwrap_or(usize::MAX);
            PROCESS_TIMER_DEADLINE_MICROS[slot].store(next, Ordering::Release);
        }
        if !crate::core::task::single_queue_signal_to_pid(
            crate::core::task::Pid::new(pid),
            crate::core::task::SIGALRM,
        ) {
            clear_process_timer_slot(slot);
        }
        slot += 1;
    }
}

// 处理 charge process cpu interval timer 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
fn charge_process_cpu_interval_timer(
    kind: ProcessIntervalTimerKind,
    pid: usize,
    elapsed_micros: usize,
    signal: usize,
) -> bool {
    let Some(slot) = process_timer_slot(kind, pid) else {
        return false;
    };
    let remaining = PROCESS_TIMER_DEADLINE_MICROS[slot].load(Ordering::Acquire);
    if remaining == 0 {
        return false;
    }

    if remaining > elapsed_micros {
        PROCESS_TIMER_DEADLINE_MICROS[slot].store(remaining - elapsed_micros, Ordering::Release);
        return false;
    }

    let interval = PROCESS_TIMER_INTERVAL_MICROS[slot].load(Ordering::Acquire);
    if interval == 0 {
        clear_process_timer_slot(slot);
    } else {
        let overrun = elapsed_micros.saturating_sub(remaining);
        let residual = overrun % interval;
        let next_remaining = if residual == 0 {
            interval
        } else {
            interval - residual
        };
        PROCESS_TIMER_DEADLINE_MICROS[slot].store(next_remaining, Ordering::Release);
    }

    if crate::core::task::single_queue_signal_to_pid(crate::core::task::Pid::new(pid), signal) {
        true
    } else {
        clear_process_timer_slot(slot);
        false
    }
}

// record_process_cpu_time 是 内核核心代码 的辅助函数，负责 record process cpu time 相关的状态更新或结果计算。
fn record_process_cpu_time(pid: usize, elapsed_micros: usize) {
    let slot = match process_cpu_time_slot(pid) {
        Some(slot) => slot,
        None => match free_process_cpu_time_slot() {
            Some(slot) => {
                PROCESS_CPU_PID[slot].store(pid, Ordering::Release);
                slot
            }
            None => return,
        },
    };
    let current = PROCESS_CPU_MICROS[slot].load(Ordering::Acquire);
    PROCESS_CPU_MICROS[slot].store(current.saturating_add(elapsed_micros), Ordering::Release);
}

// 处理 cpu micros 请求，协调 内核核心代码 的状态更新和错误回收。
fn process_cpu_micros(pid: usize) -> usize {
    let Some(slot) = process_cpu_time_slot(pid) else {
        return 0;
    };
    PROCESS_CPU_MICROS[slot].load(Ordering::Acquire)
}

// clear_process_cpu_time 是 内核核心代码 的辅助函数，负责 clear process cpu time 相关的状态更新或结果计算。
fn clear_process_cpu_time(pid: usize) {
    if let Some(slot) = process_cpu_time_slot(pid) {
        PROCESS_CPU_MICROS[slot].store(0, Ordering::Release);
        PROCESS_CPU_PID[slot].store(0, Ordering::Release);
    }
}

// 处理 cpu time slot 请求，协调 内核核心代码 的状态更新和错误回收。
fn process_cpu_time_slot(pid: usize) -> Option<usize> {
    if pid == 0 {
        return None;
    }
    let mut slot = 0usize;
    while slot < PROCESS_CPU_TIME_CAPACITY {
        if PROCESS_CPU_PID[slot].load(Ordering::Acquire) == pid {
            return Some(slot);
        }
        slot += 1;
    }
    None
}

// 释放 process cpu time slot 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn free_process_cpu_time_slot() -> Option<usize> {
    let mut slot = 0usize;
    while slot < PROCESS_CPU_TIME_CAPACITY {
        if PROCESS_CPU_PID[slot].load(Ordering::Acquire) == 0 {
            return Some(slot);
        }
        slot += 1;
    }
    None
}

// 处理 timer slot 请求，协调 内核核心代码 的状态更新和错误回收。
fn process_timer_slot(kind: ProcessIntervalTimerKind, pid: usize) -> Option<usize> {
    if pid == 0 {
        return None;
    }
    let raw_kind = kind.raw();
    let mut slot = 0usize;
    while slot < PROCESS_INTERVAL_TIMER_CAPACITY {
        if PROCESS_TIMER_PID[slot].load(Ordering::Acquire) == pid
            && PROCESS_TIMER_KIND[slot].load(Ordering::Acquire) == raw_kind
        {
            return Some(slot);
        }
        slot += 1;
    }
    None
}

// 释放 process timer slot 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn free_process_timer_slot() -> Option<usize> {
    let mut slot = 0usize;
    while slot < PROCESS_INTERVAL_TIMER_CAPACITY {
        if PROCESS_TIMER_PID[slot].load(Ordering::Acquire) == 0 {
            return Some(slot);
        }
        slot += 1;
    }
    None
}

// 处理 clear process timer slot 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
fn clear_process_timer_slot(slot: usize) {
    PROCESS_TIMER_DEADLINE_MICROS[slot].store(0, Ordering::Release);
    PROCESS_TIMER_INTERVAL_MICROS[slot].store(0, Ordering::Release);
    PROCESS_TIMER_KIND[slot].store(PROCESS_TIMER_KIND_REAL, Ordering::Release);
    PROCESS_TIMER_PID[slot].store(0, Ordering::Release);
}
