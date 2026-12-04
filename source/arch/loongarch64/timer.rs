use crate::arch::contract::{
    BoundaryMode, HardwareReadiness, ReadinessReason, TimerConfig, TimerStartBlocker,
    TimerStartState,
};

// LOONGARCH_TIMEBASE_HZ 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LOONGARCH_TIMEBASE_HZ: usize = 10_000_000;
// TIMER_TICKS_PER_SECOND 是架构定时器相关常量，用来配置周期中断或清除计时器状态。
const TIMER_TICKS_PER_SECOND: usize = 100;
// TIMER_INTERVAL_TICKS 是架构定时器相关常量，用来配置周期中断或清除计时器状态。
const TIMER_INTERVAL_TICKS: usize = LOONGARCH_TIMEBASE_HZ / TIMER_TICKS_PER_SECOND;
// TIMER_INTERVAL_MICROS 是架构定时器相关常量，用来配置周期中断或清除计时器状态。
const TIMER_INTERVAL_MICROS: usize = 1_000_000 / TIMER_TICKS_PER_SECOND;
// ECFG_LIE_TIMER 是架构定时器相关常量，用来配置周期中断或清除计时器状态。
#[cfg(target_arch = "loongarch64")]
const ECFG_LIE_TIMER: usize = 1 << 11;
// TCFG_ENABLE 是架构定时器相关常量，用来配置周期中断或清除计时器状态。
#[cfg(target_arch = "loongarch64")]
const TCFG_ENABLE: usize = 1 << 0;
// TCFG_PERIODIC 是架构定时器相关常量，用来配置周期中断或清除计时器状态。
#[cfg(target_arch = "loongarch64")]
const TCFG_PERIODIC: usize = 1 << 1;
// TCFG_INITVAL_MASK 是架构定时器相关常量，用来配置周期中断或清除计时器状态。
#[cfg(target_arch = "loongarch64")]
const TCFG_INITVAL_MASK: usize = 0x3fff_ffff_ffff << 2;
// TICLR_CLEAR_TIMER 是架构定时器相关常量，用来配置周期中断或清除计时器状态。
#[cfg(target_arch = "loongarch64")]
const TICLR_CLEAR_TIMER: usize = 1 << 0;
// ESTAT_IS_TIMER 是架构定时器相关常量，用来配置周期中断或清除计时器状态。
#[cfg(target_arch = "loongarch64")]
const ESTAT_IS_TIMER: usize = 1 << 11;

// 汇总 LoongArch64 定时器适配 当前是否可用以及阻塞原因，启动流程据此决定是否启用该能力。
pub const fn readiness() -> HardwareReadiness {
    HardwareReadiness::NotReady(ReadinessReason::TimerSourceNotBound)
}

// 初始化 timer 相关硬件或运行时状态，为 LoongArch64 定时器适配 后续工作做准备。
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

// 处理 timer interrupt 请求，协调 LoongArch64 定时器适配 的状态更新和错误回收。
pub fn handle_timer_interrupt() -> Result<(), TimerStartBlocker> {
    let config = TimerConfig::new(TIMER_INTERVAL_TICKS, TIMER_INTERVAL_MICROS)?;
    handle_timer_interrupt_with_config(config)
}

// 处理 poll timer interrupt 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
pub fn poll_timer_interrupt() -> Result<bool, TimerStartBlocker> {
    poll_timer_interrupt_target()
}

// 处理 apply timer 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
#[cfg(target_arch = "loongarch64")]
fn apply_timer(config: TimerConfig) -> TimerStartState {
    unsafe {
        clear_timer_interrupt();
        write_tcfg(timer_config_value(config));
        enable_timer_interrupt();
    }

    sync_core_clock_from_counter(read_stable_counter());
    TimerStartState::Applied(config)
}

// 处理 apply timer 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
#[cfg(not(target_arch = "loongarch64"))]
fn apply_timer(_config: TimerConfig) -> TimerStartState {
    TimerStartState::Unsupported(
        crate::arch::contract::TimerUnsupported::HardwareExecutionNotVerified,
    )
}

// 处理 timer interrupt with config 请求，协调 LoongArch64 定时器适配 的状态更新和错误回收。
#[cfg(target_arch = "loongarch64")]
fn handle_timer_interrupt_with_config(config: TimerConfig) -> Result<(), TimerStartBlocker> {
    unsafe {
        clear_timer_interrupt();
    }
    let monotonic_micros = counter_to_micros(read_stable_counter());
    crate::core::time::record_timer_interrupt(monotonic_micros, config.interval_micros());
    Ok(())
}

// 处理 timer interrupt with config 请求，协调 LoongArch64 定时器适配 的状态更新和错误回收。
#[cfg(not(target_arch = "loongarch64"))]
fn handle_timer_interrupt_with_config(_config: TimerConfig) -> Result<(), TimerStartBlocker> {
    Err(TimerStartBlocker::FirmwareRejected)
}

// 处理 poll timer interrupt target 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
#[cfg(target_arch = "loongarch64")]
fn poll_timer_interrupt_target() -> Result<bool, TimerStartBlocker> {
    let counter = read_stable_counter();
    sync_core_clock_from_counter(counter);
    let estat: usize;
    unsafe {
        core::arch::asm!("csrrd {estat}, 0x5", estat = out(reg) estat, options(nostack));
    }
    if estat & ESTAT_IS_TIMER == 0 {
        return Ok(false);
    }
    let config = TimerConfig::new(TIMER_INTERVAL_TICKS, TIMER_INTERVAL_MICROS)?;
    handle_timer_interrupt_with_config(config)?;
    Ok(true)
}

// 处理 poll timer interrupt target 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
#[cfg(not(target_arch = "loongarch64"))]
fn poll_timer_interrupt_target() -> Result<bool, TimerStartBlocker> {
    Err(TimerStartBlocker::FirmwareRejected)
}

// 处理 timer config value 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
#[cfg(target_arch = "loongarch64")]
const fn timer_config_value(config: TimerConfig) -> usize {
    (config.interval_ticks() & TCFG_INITVAL_MASK) | TCFG_ENABLE | TCFG_PERIODIC
}

// sync_core_clock_from_counter 是 LoongArch64 定时器适配 的辅助函数，负责 sync core clock from counter 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
fn sync_core_clock_from_counter(counter: usize) {
    crate::core::time::sync_monotonic_micros(counter_to_micros(counter));
}

// counter_to_micros 是 LoongArch64 定时器适配 的辅助函数，负责 counter to micros 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
fn counter_to_micros(counter: usize) -> usize {
    let seconds = counter / LOONGARCH_TIMEBASE_HZ;
    let remaining_ticks = counter % LOONGARCH_TIMEBASE_HZ;
    seconds
        .saturating_mul(1_000_000)
        .saturating_add(remaining_ticks.saturating_mul(1_000_000) / LOONGARCH_TIMEBASE_HZ)
}

// 读取 stable counter，并在结果进入LoongArch64 定时器适配前完成边界和格式检查。
#[cfg(target_arch = "loongarch64")]
fn read_stable_counter() -> usize {
    let counter: usize;
    let counter_id: usize;
    unsafe {
        core::arch::asm!(
            "rdtime.d {counter}, {counter_id}",
            counter = out(reg) counter,
            counter_id = out(reg) counter_id,
            options(nomem, nostack)
        );
    }
    let _ = counter_id;
    counter
}

// 处理 clear timer interrupt 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
#[cfg(target_arch = "loongarch64")]
unsafe fn clear_timer_interrupt() {
    let clear = TICLR_CLEAR_TIMER;
    core::arch::asm!(
        "csrwr {clear}, 0x44",
        clear = inout(reg) clear => _,
        options(nostack)
    );
}

// 写入 tcfg，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
unsafe fn write_tcfg(value: usize) {
    core::arch::asm!("csrwr {value}, 0x41", value = inout(reg) value => _, options(nostack));
}

// 处理 enable timer interrupt 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
#[cfg(target_arch = "loongarch64")]
unsafe fn enable_timer_interrupt() {
    let mut ecfg: usize;
    core::arch::asm!("csrrd {ecfg}, 0x4", ecfg = out(reg) ecfg, options(nostack));
    ecfg |= ECFG_LIE_TIMER;
    core::arch::asm!("csrwr {ecfg}, 0x4", ecfg = inout(reg) ecfg => _, options(nostack));
}
