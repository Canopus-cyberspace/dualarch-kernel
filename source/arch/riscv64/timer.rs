//! RISC-V QEMU virt supervisor timer binding.

#[cfg(target_arch = "riscv64")]
use core::sync::atomic::{AtomicUsize, Ordering};

#[cfg(not(target_arch = "riscv64"))]
use crate::arch::contract::TimerUnsupported;
use crate::arch::contract::{
    BoundaryMode, HardwareReadiness, ReadinessReason, TimerConfig, TimerStartBlocker,
    TimerStartState,
};

// QEMU_VIRT_TIMEBASE_HZ 表示地址或页布局参数，底层地址计算必须和它保持一致。
const QEMU_VIRT_TIMEBASE_HZ: usize = 10_000_000;
// TIMER_TICKS_PER_SECOND 是架构定时器相关常量，用来配置周期中断或清除计时器状态。
const TIMER_TICKS_PER_SECOND: usize = 100;
// TIMER_INTERVAL_TICKS 是架构定时器相关常量，用来配置周期中断或清除计时器状态。
const TIMER_INTERVAL_TICKS: usize = QEMU_VIRT_TIMEBASE_HZ / TIMER_TICKS_PER_SECOND;
// TIMER_INTERVAL_MICROS 是架构定时器相关常量，用来配置周期中断或清除计时器状态。
const TIMER_INTERVAL_MICROS: usize = 1_000_000 / TIMER_TICKS_PER_SECOND;
// SBI_EXT_TIME 是RISC-V 定时器适配依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "riscv64")]
const SBI_EXT_TIME: usize = 0x5449_4d45;
// SBI_TIME_SET_TIMER 是RISC-V 定时器适配依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "riscv64")]
const SBI_TIME_SET_TIMER: usize = 0;
// SBI_SUCCESS 是RISC-V 定时器适配依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "riscv64")]
const SBI_SUCCESS: isize = 0;
// SIE_STIE 是RISC-V 定时器适配依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "riscv64")]
const SIE_STIE: usize = 1 << 5;
// TIMER_BASE_TICKS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[cfg(target_arch = "riscv64")]
static TIMER_BASE_TICKS: AtomicUsize = AtomicUsize::new(0);
// TIMER_NEXT_TICKS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[cfg(target_arch = "riscv64")]
static TIMER_NEXT_TICKS: AtomicUsize = AtomicUsize::new(0);

// 汇总 RISC-V 定时器适配 当前是否可用以及阻塞原因，启动流程据此决定是否启用该能力。
pub const fn readiness() -> HardwareReadiness {
    HardwareReadiness::NotReady(ReadinessReason::TimerSourceNotBound)
}

// 初始化 timer 相关硬件或运行时状态，为 RISC-V 定时器适配 后续工作做准备。
pub fn start_timer(mode: BoundaryMode) -> TimerStartState {
    let config = match TimerConfig::new(TIMER_INTERVAL_TICKS, TIMER_INTERVAL_MICROS) {
        Ok(config) => config,
        Err(blocker) => return TimerStartState::NotReady(blocker),
    };

    match mode {
        BoundaryMode::Inspect => TimerStartState::Planned(config),
        BoundaryMode::Prepare => TimerStartState::Prepared(config),
        BoundaryMode::ApplyUnsafe => apply_timer(config),
    }
}

// 处理 timer interrupt 请求，协调 RISC-V 定时器适配 的状态更新和错误回收。
pub fn handle_timer_interrupt() -> Result<(), TimerStartBlocker> {
    let config = TimerConfig::new(TIMER_INTERVAL_TICKS, TIMER_INTERVAL_MICROS)?;
    handle_timer_interrupt_with_config(config)
}

// 处理 poll timer interrupt 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
pub fn poll_timer_interrupt() -> Result<bool, TimerStartBlocker> {
    poll_timer_interrupt_target()
}

// 处理 apply timer 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
#[cfg(target_arch = "riscv64")]
fn apply_timer(config: TimerConfig) -> TimerStartState {
    let now = read_time();
    TIMER_BASE_TICKS.store(now, Ordering::Release);
    if let Err(blocker) = arm_next_from(now, config) {
        return TimerStartState::NotReady(blocker);
    }
    sync_core_clock_from(now);
    unsafe {
        enable_supervisor_timer_interrupt();
    }
    TimerStartState::Applied(config)
}

// 处理 apply timer 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
#[cfg(not(target_arch = "riscv64"))]
fn apply_timer(_config: TimerConfig) -> TimerStartState {
    TimerStartState::Unsupported(TimerUnsupported::HardwareExecutionNotVerified)
}

// 处理 timer interrupt with config 请求，协调 RISC-V 定时器适配 的状态更新和错误回收。
#[cfg(target_arch = "riscv64")]
fn handle_timer_interrupt_with_config(config: TimerConfig) -> Result<(), TimerStartBlocker> {
    let now = read_time();
    let monotonic_micros = elapsed_counter_to_micros(now);
    crate::core::time::record_timer_interrupt(monotonic_micros, config.interval_micros());
    arm_next_from(now, config)
}

// 处理 timer interrupt with config 请求，协调 RISC-V 定时器适配 的状态更新和错误回收。
#[cfg(not(target_arch = "riscv64"))]
fn handle_timer_interrupt_with_config(_config: TimerConfig) -> Result<(), TimerStartBlocker> {
    Err(TimerStartBlocker::FirmwareRejected)
}

// arm_next_from 是 RISC-V 定时器适配 的辅助函数，负责 arm next from 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
fn arm_next_from(now: usize, config: TimerConfig) -> Result<(), TimerStartBlocker> {
    let deadline = now
        .checked_add(config.interval_ticks())
        .ok_or(TimerStartBlocker::DeadlineOverflow)?;
    let error = unsafe { sbi_set_timer(deadline) };
    if error == SBI_SUCCESS {
        TIMER_NEXT_TICKS.store(deadline, Ordering::Release);
        Ok(())
    } else {
        Err(TimerStartBlocker::FirmwareRejected)
    }
}

// 处理 poll timer interrupt target 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
#[cfg(target_arch = "riscv64")]
fn poll_timer_interrupt_target() -> Result<bool, TimerStartBlocker> {
    let now = read_time();
    sync_core_clock_from(now);
    let deadline = TIMER_NEXT_TICKS.load(Ordering::Acquire);
    if deadline == 0 {
        return Err(TimerStartBlocker::FirmwareRejected);
    }
    if now >= deadline {
        let config = TimerConfig::new(TIMER_INTERVAL_TICKS, TIMER_INTERVAL_MICROS)?;
        handle_timer_interrupt_with_config(config)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

// 处理 poll timer interrupt target 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
#[cfg(not(target_arch = "riscv64"))]
fn poll_timer_interrupt_target() -> Result<bool, TimerStartBlocker> {
    Err(TimerStartBlocker::FirmwareRejected)
}

// sync_core_clock_from 是 RISC-V 定时器适配 的辅助函数，负责 sync core clock from 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
fn sync_core_clock_from(ticks: usize) {
    crate::core::time::sync_monotonic_micros(elapsed_counter_to_micros(ticks));
}

// elapsed_counter_to_micros 是 RISC-V 定时器适配 的辅助函数，负责 elapsed counter to micros 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
fn elapsed_counter_to_micros(ticks: usize) -> usize {
    let base = TIMER_BASE_TICKS.load(Ordering::Acquire);
    let elapsed = ticks.saturating_sub(base);
    counter_to_micros(elapsed)
}

// counter_to_micros 是 RISC-V 定时器适配 的辅助函数，负责 counter to micros 相关的状态更新或结果计算。
#[cfg(target_arch = "riscv64")]
fn counter_to_micros(elapsed_ticks: usize) -> usize {
    let seconds = elapsed_ticks / QEMU_VIRT_TIMEBASE_HZ;
    let remaining_ticks = elapsed_ticks % QEMU_VIRT_TIMEBASE_HZ;
    seconds
        .saturating_mul(1_000_000)
        .saturating_add(remaining_ticks.saturating_mul(1_000_000) / QEMU_VIRT_TIMEBASE_HZ)
}

// 读取 time，并在结果进入RISC-V 定时器适配前完成边界和格式检查。
#[cfg(target_arch = "riscv64")]
fn read_time() -> usize {
    let value;
    unsafe {
        core::arch::asm!("rdtime {0}", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

// 处理 enable supervisor timer interrupt 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
#[cfg(target_arch = "riscv64")]
unsafe fn enable_supervisor_timer_interrupt() {
    core::arch::asm!("csrs sie, {0}", in(reg) SIE_STIE, options(nostack, preserves_flags));
}

// 处理 sbi set timer 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
#[cfg(target_arch = "riscv64")]
unsafe fn sbi_set_timer(deadline: usize) -> isize {
    let mut error = deadline;
    core::arch::asm!(
        "ecall",
        inlateout("a0") error,
        lateout("a1") _,
        in("a6") SBI_TIME_SET_TIMER,
        in("a7") SBI_EXT_TIME,
        options(nostack)
    );
    error as isize
}
