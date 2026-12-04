//! Architecture-neutral BSP contracts.

// 引入 block 子模块，将块设备抽象从当前入口拆开。
pub mod block;
// 引入 boot 子模块，将启动流程从当前入口拆开。
pub mod boot;
// 引入 boundary 子模块，将boundary 相关逻辑从当前入口拆开。
pub mod boundary;
// 引入 console 子模块，将console 相关逻辑从当前入口拆开。
pub mod console;
// 引入 context 子模块，将context 相关逻辑从当前入口拆开。
pub mod context;
// 引入 fdt 子模块，将fdt 相关逻辑从当前入口拆开。
pub mod fdt;
// 引入 halt 子模块，将halt 相关逻辑从当前入口拆开。
pub mod halt;
// 引入 mmu 子模块，将mmu 相关逻辑从当前入口拆开。
pub mod mmu;
// 引入 readiness 子模块，将readiness 相关逻辑从当前入口拆开。
pub mod readiness;
// 引入 timer 子模块，将timer 相关逻辑从当前入口拆开。
pub mod timer;
// 引入 trap 子模块，将trap 相关逻辑从当前入口拆开。
pub mod trap;
// 引入 user_entry 子模块，将user_entry 相关逻辑从当前入口拆开。
pub mod user_entry;

pub use block::BlockServices;
pub use boot::{
    Architecture, BootInitBlocker, BootInitPath, BspServices, BspSnapshot, EarlyBootInfo,
    BOOT_INIT_ARG_COUNT,
};
pub use boundary::BoundaryMode;
pub use console::FatalConsole;
pub use context::{
    ContextFirstRunBlocker, ContextFirstRunFrame, ContextFirstRunRequest, ContextFirstRunState,
    ContextSwitchBlocker, ContextSwitchFrame, ContextSwitchRequest, ContextSwitchServices,
    ContextSwitchState, ContextSwitchUnsupported,
};
pub use halt::{FatalReason, HaltReason};
pub use mmu::{
    KernelMmuBlocker, KernelMmuRequest, KernelMmuState, KernelMmuUnsupported, MmuServices,
    UserMmuBlocker, UserMmuState, UserMmuUnsupported,
};
pub use readiness::{HardwareReadiness, ReadinessReason};
pub use timer::{TimerConfig, TimerServices, TimerStartBlocker, TimerStartState, TimerUnsupported};
pub use trap::{
    TrapInstallState, TrapServices, TrapVector, TrapVectorBlocker, TrapVectorUnsupported,
};
pub use user_entry::{
    UserEntryServices, UserEntryState, UserEntryTrapStackBlocker, UserEntryTrapStackRequest,
    UserEntryTrapStackState, UserEntryUnsupported,
};
