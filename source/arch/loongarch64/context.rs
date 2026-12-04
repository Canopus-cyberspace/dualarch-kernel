use crate::arch::contract::{
    BoundaryMode, ContextFirstRunRequest, ContextFirstRunState, ContextSwitchRequest,
    ContextSwitchState, HardwareReadiness, ReadinessReason,
};

// LOONGARCH_CONTEXT_FRAME_WORDS 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const LOONGARCH_CONTEXT_FRAME_WORDS: usize = 12;
// LOONGARCH_CONTEXT_FRAME_BYTES 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const LOONGARCH_CONTEXT_FRAME_BYTES: usize =
    LOONGARCH_CONTEXT_FRAME_WORDS * core::mem::size_of::<usize>();
// LOONGARCH_CONTEXT_RA_SLOT 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const LOONGARCH_CONTEXT_RA_SLOT: usize = 0;
// LOONGARCH_CONTEXT_S0_SLOT 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const LOONGARCH_CONTEXT_S0_SLOT: usize = 2;
// LOONGARCH_CONTEXT_S1_SLOT 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const LOONGARCH_CONTEXT_S1_SLOT: usize = 3;
// LOONGARCH_CONTEXT_S2_SLOT 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const LOONGARCH_CONTEXT_S2_SLOT: usize = 4;
// LOONGARCH_CONTEXT_TRAP_STACK_SLOT 是内核核心代码依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const LOONGARCH_CONTEXT_TRAP_STACK_SLOT: usize = 11;

#[cfg(target_arch = "loongarch64")]
core::arch::global_asm!(
    r#"
    .section .text.context_switch, "ax"
    .align 2
    .globl __loongarch64_context_switch
__loongarch64_context_switch:
    addi.d $sp, $sp, -96
    st.d $ra, $sp, 0
    st.d $fp, $sp, 8
    st.d $s0, $sp, 16
    st.d $s1, $sp, 24
    st.d $s2, $sp, 32
    st.d $s3, $sp, 40
    st.d $s4, $sp, 48
    st.d $s5, $sp, 56
    st.d $s6, $sp, 64
    st.d $s7, $sp, 72
    st.d $s8, $sp, 80
    csrrd $t0, 0x30
    st.d $t0, $sp, 88
    st.d $sp, $a0, 0

    csrwr $a2, 0x19
    invtlb 0x0, $zero, $zero
    move $sp, $a1

    ld.d $ra, $sp, 0
    ld.d $fp, $sp, 8
    ld.d $s0, $sp, 16
    ld.d $s1, $sp, 24
    ld.d $s2, $sp, 32
    ld.d $s3, $sp, 40
    ld.d $s4, $sp, 48
    ld.d $s5, $sp, 56
    ld.d $s6, $sp, 64
    ld.d $s7, $sp, 72
    ld.d $s8, $sp, 80
    ld.d $t0, $sp, 88
    csrwr $t0, 0x30
    addi.d $sp, $sp, 96
    jr $ra

    .align 2
    .globl __loongarch64_context_first_run_trampoline
__loongarch64_context_first_run_trampoline:
    move $a0, $s0
    move $a1, $s1
    la.local $ra, __loongarch64_context_first_run_return
    jr $s2
__loongarch64_context_first_run_return:
1:
    idle 0
    b 1b
"#
);

#[cfg(target_arch = "loongarch64")]
unsafe extern "C" {
    // __loongarch64_context_switch 是 内核核心代码 的辅助函数，负责 loongarch64 context switch 相关的状态更新或结果计算。
    fn __loongarch64_context_switch(
        current_stack_pointer_slot: *mut usize,
        next_stack_pointer: usize,
        next_pgdl: usize,
    );
    // __loongarch64_context_first_run_trampoline 是 内核核心代码 的辅助函数，负责 loongarch64 context first run trampoline 相关的状态更新或结果计算。
    fn __loongarch64_context_first_run_trampoline();
}

// 汇总 内核核心代码 当前是否可用以及阻塞原因，启动流程据此决定是否启用该能力。
pub const fn readiness() -> HardwareReadiness {
    HardwareReadiness::NotReady(ReadinessReason::ContextSwitchNotBound)
}

// switch_context 是 内核核心代码 的辅助函数，负责 switch context 相关的状态更新或结果计算。
pub fn switch_context(request: ContextSwitchRequest, mode: BoundaryMode) -> ContextSwitchState {
    match mode {
        BoundaryMode::Inspect => ContextSwitchState::Planned(request),
        BoundaryMode::Prepare => ContextSwitchState::Prepared(request),
        BoundaryMode::ApplyUnsafe => apply_context_switch(request),
    }
}

// prepare_first_run_context 是 内核核心代码 的辅助函数，负责 prepare first run context 相关的状态更新或结果计算。
pub fn prepare_first_run_context(
    request: ContextFirstRunRequest,
    mode: BoundaryMode,
) -> ContextFirstRunState {
    match mode {
        BoundaryMode::Inspect => ContextFirstRunState::Planned(request),
        BoundaryMode::Prepare => prepare_first_run_frame(request, false),
        BoundaryMode::ApplyUnsafe => prepare_first_run_frame(request, true),
    }
}

// apply_context_switch 是 内核核心代码 的辅助函数，负责 apply context switch 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
fn apply_context_switch(request: ContextSwitchRequest) -> ContextSwitchState {
    let current = request.current();
    let next = request.next();
    unsafe {
        __loongarch64_context_switch(
            current.saved_stack_pointer_slot() as *mut usize,
            next.kernel_stack_pointer(),
            next.address_space_root().frame().start(),
        );
    }
    ContextSwitchState::Applied(request)
}

// apply_context_switch 是 内核核心代码 的辅助函数，负责 apply context switch 相关的状态更新或结果计算。
#[cfg(not(target_arch = "loongarch64"))]
fn apply_context_switch(_request: ContextSwitchRequest) -> ContextSwitchState {
    ContextSwitchState::Unsupported(
        crate::arch::contract::ContextSwitchUnsupported::HardwareExecutionNotVerified,
    )
}

// prepare_first_run_frame 是 内核核心代码 的辅助函数，负责 prepare first run frame 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
fn prepare_first_run_frame(request: ContextFirstRunRequest, applied: bool) -> ContextFirstRunState {
    let frame_pointer = match first_run_frame_pointer(request) {
        Ok(frame_pointer) => frame_pointer,
        Err(blocker) => return ContextFirstRunState::NotReady(blocker),
    };

    unsafe {
        let frame = frame_pointer as *mut usize;
        let mut index = 0usize;
        while index < LOONGARCH_CONTEXT_FRAME_WORDS {
            frame.add(index).write_volatile(0);
            index += 1;
        }
        frame
            .add(LOONGARCH_CONTEXT_RA_SLOT)
            .write_volatile(__loongarch64_context_first_run_trampoline as *const () as usize);
        frame
            .add(LOONGARCH_CONTEXT_S0_SLOT)
            .write_volatile(request.arg0());
        frame
            .add(LOONGARCH_CONTEXT_S1_SLOT)
            .write_volatile(request.arg1());
        frame
            .add(LOONGARCH_CONTEXT_S2_SLOT)
            .write_volatile(request.entry());
        frame
            .add(LOONGARCH_CONTEXT_TRAP_STACK_SLOT)
            .write_volatile(request.stack_end());
    }

    match crate::arch::contract::ContextFirstRunFrame::new(frame_pointer) {
        Ok(frame) if applied => ContextFirstRunState::Applied(frame),
        Ok(frame) => ContextFirstRunState::Prepared(frame),
        Err(blocker) => ContextFirstRunState::NotReady(blocker),
    }
}

// prepare_first_run_frame 是 内核核心代码 的辅助函数，负责 prepare first run frame 相关的状态更新或结果计算。
#[cfg(not(target_arch = "loongarch64"))]
fn prepare_first_run_frame(
    _request: ContextFirstRunRequest,
    _applied: bool,
) -> ContextFirstRunState {
    ContextFirstRunState::Unsupported(
        crate::arch::contract::ContextSwitchUnsupported::HardwareExecutionNotVerified,
    )
}

// first_run_frame_pointer 是 内核核心代码 的辅助函数，负责 first run frame pointer 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
fn first_run_frame_pointer(
    request: ContextFirstRunRequest,
) -> Result<usize, crate::arch::contract::ContextFirstRunBlocker> {
    let frame_pointer = request
        .stack_end()
        .checked_sub(LOONGARCH_CONTEXT_FRAME_BYTES)
        .ok_or(crate::arch::contract::ContextFirstRunBlocker::StackTooSmall)?;
    if frame_pointer < request.stack_start() {
        Err(crate::arch::contract::ContextFirstRunBlocker::StackTooSmall)
    } else if frame_pointer % crate::arch::contract::context::CONTEXT_STACK_ALIGN != 0 {
        Err(crate::arch::contract::ContextFirstRunBlocker::KernelStackUnaligned)
    } else {
        Ok(frame_pointer)
    }
}
