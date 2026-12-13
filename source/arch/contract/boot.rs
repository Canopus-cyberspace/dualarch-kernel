use super::block::BlockServices;
use super::console::FatalConsole;
use super::context::{ContextFirstRunState, ContextSwitchServices, ContextSwitchState};
use super::halt::{FatalReason, HaltReason};
use super::mmu::{KernelMmuRequest, KernelMmuState, MmuServices};
use super::readiness::HardwareReadiness;
use super::timer::{TimerServices, TimerStartState};
use super::trap::{TrapInstallState, TrapServices};
use super::user_entry::{UserEntryServices, UserEntryState, UserEntryTrapStackRequest};
use super::BoundaryMode;
use crate::core::block::BlockProvider;
use crate::core::mm::{BootFrameAllocator, BootMemory, KernelLayout, UserAddressSpaceLoadPlan};
use crate::core::task::PendingUserEntry;

// BOOT_INIT_PATH_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub const BOOT_INIT_PATH_MAX: usize = 256;
// BOOT_INIT_ARG_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub const BOOT_INIT_ARG_MAX: usize = 2048;
// BOOT_INIT_ARG_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
pub const BOOT_INIT_ARG_COUNT: usize = 7;

// Architecture 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Architecture {
    Riscv64,
    LoongArch64,
}

// BootInitPath 是 跨架构契约 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootInitPath {
    bytes: [u8; BOOT_INIT_PATH_MAX],
    len: usize,
    arg_bytes: [[u8; BOOT_INIT_ARG_MAX]; BOOT_INIT_ARG_COUNT],
    arg_lens: [usize; BOOT_INIT_ARG_COUNT],
    arg_count: usize,
}

// 集中实现 BootInitPath 的方法，确保字段不变量只在类型内部被维护。
impl BootInitPath {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub fn new(path: &[u8]) -> Result<Self, BootInitBlocker> {
        if path.is_empty() {
            return Err(BootInitBlocker::VfsPathMissing);
        }
        if path[0] != b'/' {
            return Err(BootInitBlocker::InitPathNotAbsolute);
        }
        if path.len() > BOOT_INIT_PATH_MAX {
            return Err(BootInitBlocker::InitPathTooLong);
        }

        let mut bytes = [0u8; BOOT_INIT_PATH_MAX];
        let mut index = 0usize;
        while index < path.len() {
            if path[index] == 0 {
                return Err(BootInitBlocker::VfsPathMissing);
            }
            bytes[index] = path[index];
            index += 1;
        }

        Ok(Self {
            bytes,
            len: path.len(),
            arg_bytes: [[0u8; BOOT_INIT_ARG_MAX]; BOOT_INIT_ARG_COUNT],
            arg_lens: [0; BOOT_INIT_ARG_COUNT],
            arg_count: 0,
        })
    }

    // 返回 bytes 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    // 把 arg 加入当前状态集合，并同步维护长度、索引或等待关系。
    pub fn push_arg(&mut self, arg: &[u8]) -> Result<(), BootInitBlocker> {
        if arg.is_empty() {
            return Err(BootInitBlocker::UnsupportedBootInput);
        }
        if self.arg_count >= BOOT_INIT_ARG_COUNT {
            return Err(BootInitBlocker::TooManyInitArgs);
        }
        if arg.len() > BOOT_INIT_ARG_MAX {
            return Err(BootInitBlocker::InitArgTooLong);
        }

        let slot = self.arg_count;
        let mut index = 0usize;
        while index < arg.len() {
            if arg[index] == 0 {
                return Err(BootInitBlocker::UnsupportedBootInput);
            }
            self.arg_bytes[slot][index] = arg[index];
            index += 1;
        }
        self.arg_lens[slot] = arg.len();
        self.arg_count += 1;
        Ok(())
    }

    // 返回 arg count 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn arg_count(&self) -> usize {
        self.arg_count
    }

    // arg 是 跨架构契约 的辅助函数，负责 arg 相关的状态更新或结果计算。
    pub fn arg(&self, index: usize) -> Option<&[u8]> {
        if index < self.arg_count {
            Some(&self.arg_bytes[index][..self.arg_lens[index]])
        } else {
            None
        }
    }
}

// BootInitBlocker 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootInitBlocker {
    FirmwareTableMalformed,
    InitArgTooLong,
    InitPathNotAbsolute,
    InitPathTooLong,
    NoBootInitPath,
    TooManyInitArgs,
    UnsupportedBootInput,
    VfsPathMissing,
}

// EarlyBootInfo 是 跨架构契约 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EarlyBootInfo {
    architecture: Architecture,
    primary_cpu_id: usize,
    firmware_arg0: usize,
    firmware_arg1: usize,
}

// 集中实现 EarlyBootInfo 的方法，确保字段不变量只在类型内部被维护。
impl EarlyBootInfo {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        architecture: Architecture,
        primary_cpu_id: usize,
        firmware_arg0: usize,
        firmware_arg1: usize,
    ) -> Self {
        Self {
            architecture,
            primary_cpu_id,
            firmware_arg0,
            firmware_arg1,
        }
    }

    // 返回 architecture 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn architecture(self) -> Architecture {
        self.architecture
    }

    // 返回 primary cpu id 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn primary_cpu_id(self) -> usize {
        self.primary_cpu_id
    }

    // 返回 firmware arg0 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn firmware_arg0(self) -> usize {
        self.firmware_arg0
    }

    // 返回 firmware arg1 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn firmware_arg1(self) -> usize {
        self.firmware_arg1
    }
}

// BspSnapshot 是 跨架构契约 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BspSnapshot {
    boot: EarlyBootInfo,
    console: HardwareReadiness,
    trap: HardwareReadiness,
    timer: HardwareReadiness,
    mmu: HardwareReadiness,
    user_entry: HardwareReadiness,
    context_switch: HardwareReadiness,
    block: HardwareReadiness,
}

// 集中实现 BspSnapshot 的方法，确保字段不变量只在类型内部被维护。
impl BspSnapshot {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        boot: EarlyBootInfo,
        console: HardwareReadiness,
        trap: HardwareReadiness,
        timer: HardwareReadiness,
        mmu: HardwareReadiness,
        user_entry: HardwareReadiness,
        context_switch: HardwareReadiness,
        block: HardwareReadiness,
    ) -> Self {
        Self {
            boot,
            console,
            trap,
            timer,
            mmu,
            user_entry,
            context_switch,
            block,
        }
    }

    // 返回 boot 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn boot(self) -> EarlyBootInfo {
        self.boot
    }

    // 返回 console 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn console(self) -> HardwareReadiness {
        self.console
    }

    // 返回 trap 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn trap(self) -> HardwareReadiness {
        self.trap
    }

    // 返回 timer 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn timer(self) -> HardwareReadiness {
        self.timer
    }

    // 返回 mmu 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn mmu(self) -> HardwareReadiness {
        self.mmu
    }

    // 返回 user entry 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn user_entry(self) -> HardwareReadiness {
        self.user_entry
    }

    // 返回 context switch 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn context_switch(self) -> HardwareReadiness {
        self.context_switch
    }

    // 返回 block 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn block(self) -> HardwareReadiness {
        self.block
    }
}

// BspServices 是 跨架构契约 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
pub struct BspServices {
    snapshot: BspSnapshot,
    fatal_console: FatalConsole,
    trap: TrapServices,
    timer: TimerServices,
    mmu: MmuServices,
    user_entry: UserEntryServices,
    context_switch: ContextSwitchServices,
    block: BlockServices,
    boot_memory: fn(EarlyBootInfo, KernelLayout) -> BootMemory,
    boot_init_path: fn(EarlyBootInfo) -> Result<BootInitPath, BootInitBlocker>,
    halt: fn(HaltReason) -> !,
}

// 集中实现 BspServices 的方法，确保字段不变量只在类型内部被维护。
impl BspServices {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        snapshot: BspSnapshot,
        fatal_console: FatalConsole,
        trap: TrapServices,
        timer: TimerServices,
        mmu: MmuServices,
        user_entry: UserEntryServices,
        context_switch: ContextSwitchServices,
        block: BlockServices,
        boot_memory: fn(EarlyBootInfo, KernelLayout) -> BootMemory,
        boot_init_path: fn(EarlyBootInfo) -> Result<BootInitPath, BootInitBlocker>,
        halt: fn(HaltReason) -> !,
    ) -> Self {
        Self {
            snapshot,
            fatal_console,
            trap,
            timer,
            mmu,
            user_entry,
            context_switch,
            block,
            boot_memory,
            boot_init_path,
            halt,
        }
    }

    // 返回 snapshot 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn snapshot(self) -> BspSnapshot {
        self.snapshot
    }

    // 写入 fatal，同时集中处理短写、地址错误或输出失败。
    pub fn write_fatal(self, bytes: &[u8]) -> usize {
        self.fatal_console.write(bytes)
    }

    // 返回 console writer 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn console_writer(self) -> fn(&[u8]) -> usize {
        self.fatal_console.writer()
    }

    // install_trap_vector 是 跨架构契约 的辅助函数，负责 install trap vector 相关的状态更新或结果计算。
    pub fn install_trap_vector(self, mode: BoundaryMode) -> TrapInstallState {
        self.trap.install(mode)
    }

    // 初始化 timer 相关硬件或运行时状态，为 跨架构契约 后续工作做准备。
    pub fn start_timer(self, mode: BoundaryMode) -> TimerStartState {
        self.timer.start(mode)
    }

    // activate_kernel_mmu 是 跨架构契约 的辅助函数，负责 activate kernel mmu 相关的状态更新或结果计算。
    pub fn activate_kernel_mmu(
        self,
        request: KernelMmuRequest,
        mode: BoundaryMode,
    ) -> KernelMmuState {
        self.mmu.activate_kernel(request, mode)
    }

    // prepare_user_mmu 是 跨架构契约 的辅助函数，负责 prepare user mmu 相关的状态更新或结果计算。
    pub fn prepare_user_mmu(
        self,
        frames: &mut BootFrameAllocator,
        load: UserAddressSpaceLoadPlan<'_>,
        mode: BoundaryMode,
    ) -> super::mmu::UserMmuState {
        self.mmu.prepare_user(frames, load, mode)
    }

    // enter_user 是 跨架构契约 的辅助函数，负责 enter user 相关的状态更新或结果计算。
    pub fn enter_user(self, pending: PendingUserEntry, mode: BoundaryMode) -> UserEntryState {
        self.user_entry.enter(pending, mode)
    }

    // enter_user_with_trap_stack 是 跨架构契约 的辅助函数，负责 enter user with trap stack 相关的状态更新或结果计算。
    pub fn enter_user_with_trap_stack(
        self,
        request: UserEntryTrapStackRequest,
        mode: BoundaryMode,
    ) -> super::user_entry::UserEntryTrapStackState {
        self.user_entry.enter_with_trap_stack(request, mode)
    }

    // context_switch 是 跨架构契约 的辅助函数，负责 context switch 相关的状态更新或结果计算。
    pub fn context_switch(
        self,
        request: super::context::ContextSwitchRequest,
        mode: BoundaryMode,
    ) -> ContextSwitchState {
        self.context_switch.switch(request, mode)
    }

    // prepare_context_first_run 是 跨架构契约 的辅助函数，负责 prepare context first run 相关的状态更新或结果计算。
    pub fn prepare_context_first_run(
        self,
        request: super::context::ContextFirstRunRequest,
        mode: BoundaryMode,
    ) -> ContextFirstRunState {
        self.context_switch.first_run(request, mode)
    }

    // 返回 block provider 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn block_provider(self) -> BlockProvider {
        crate::core::ramdisk::root_provider(self.block.provider())
    }

    // discover_boot_memory 是 跨架构契约 的辅助函数，负责 discover boot memory 相关的状态更新或结果计算。
    pub fn discover_boot_memory(self, layout: KernelLayout) -> BootMemory {
        (self.boot_memory)(self.snapshot.boot(), layout)
    }

    // 返回 discover boot init path 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn discover_boot_init_path(self) -> Result<BootInitPath, BootInitBlocker> {
        (self.boot_init_path)(self.snapshot.boot())
    }

    // halt 是 跨架构契约 的辅助函数，负责 halt 相关的状态更新或结果计算。
    pub fn halt(self, reason: HaltReason) -> ! {
        (self.halt)(reason)
    }

    // fatal 是 跨架构契约 的辅助函数，负责 fatal 相关的状态更新或结果计算。
    pub fn fatal(self, reason: FatalReason) -> ! {
        self.halt(HaltReason::Fatal(reason))
    }
}
