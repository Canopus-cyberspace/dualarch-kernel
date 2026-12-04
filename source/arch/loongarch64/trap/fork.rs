use super::*;

// FORK_CHILD_SLOT_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
const FORK_CHILD_SLOT_COUNT: usize = scheduler::EDF_TASK_CAPACITY - 1;
// FORK_CHILD_SLOT_RESERVED 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const FORK_CHILD_SLOT_RESERVED: usize = usize::MAX;
// FORK_CHILD_FLAG_CLEAR_TID 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const FORK_CHILD_FLAG_CLEAR_TID: usize = 1;
// FORK_CHILD_FLAG_SET_TID 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const FORK_CHILD_FLAG_SET_TID: usize = 2;

// FORK_CHILD_OWNER 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static FORK_CHILD_OWNER: [AtomicUsize; FORK_CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; FORK_CHILD_SLOT_COUNT];
// FORK_CHILD_TRAP_FRAMES 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut FORK_CHILD_TRAP_FRAMES: [LoongArchTrapFrame; FORK_CHILD_SLOT_COUNT] =
    [LoongArchTrapFrame::empty(); FORK_CHILD_SLOT_COUNT];
// FORK_CHILD_ROOT_FRAMES 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static FORK_CHILD_ROOT_FRAMES: [AtomicUsize; FORK_CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; FORK_CHILD_SLOT_COUNT];
// FORK_CHILD_TID_ADDRS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static FORK_CHILD_TID_ADDRS: [AtomicUsize; FORK_CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; FORK_CHILD_SLOT_COUNT];
// FORK_CHILD_FLAGS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static FORK_CHILD_FLAGS: [AtomicUsize; FORK_CHILD_SLOT_COUNT] =
    [const { AtomicUsize::new(0) }; FORK_CHILD_SLOT_COUNT];

// ForkChildFirstRunPayload 是 LoongArch64 trap 处理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct ForkChildFirstRunPayload {
    pid: Pid,
    root: PageTableRoot,
    frame: LoongArchTrapFrame,
    child_tid: usize,
    flags: usize,
}

// 集中实现 ForkChildFirstRunPayload 的方法，确保字段不变量只在类型内部被维护。
impl ForkChildFirstRunPayload {
    // 返回 clear child tid 字段或派生状态，让调用方无需直接访问内部结构。
    const fn clear_child_tid(self) -> bool {
        self.flags & FORK_CHILD_FLAG_CLEAR_TID != 0
    }

    // 返回 set child tid 字段或派生状态，让调用方无需直接访问内部结构。
    const fn set_child_tid(self) -> bool {
        self.flags & FORK_CHILD_FLAG_SET_TID != 0
    }
}

// 初始化 child after fork 相关硬件或运行时状态，为 LoongArch64 trap 处理 后续工作做准备。
pub(super) fn start_child_after_fork(trap: &mut LoongArchTrapFrame, request: ForkRequest) -> usize {
    let child_root = match fork_child_root(request) {
        Ok(root) => root,
        Err(error) => return reject_syscall(trap, map_user_map_error(error)),
    };
    let child_pid = match single_begin_child() {
        Some(pid) => pid,
        None => {
            release_fork_root_on_failure(request, child_root);
            return reject_syscall(trap, SyscallError::NoMemory.errno());
        }
    };
    if request.share_vm() && !request.vfork() {
        let leader = single_thread_group(single_pid()).unwrap_or(single_pid());
        let _ = single_mark_child_thread_group(child_pid, leader);
    }
    if request.share_sysvsem() {
        let _ = single_mark_child_sysvsem_group(child_pid, single_pid());
    }
    let _ = single_set_child_exit_signal(child_pid, request.exit_signal());
    let child_slot = match reserve_fork_child_slot() {
        Some(slot) => slot,
        None => {
            release_fork_root_on_failure(request, child_root);
            let _ = single_abort_child(child_pid);
            return reject_syscall(trap, SyscallError::NoMemory.errno());
        }
    };

    let mut child_frame = *trap;
    child_frame.advance_after_syscall();
    child_frame.write_return(0);
    if request.child_stack() != 0 {
        child_frame.write_stack_pointer(request.child_stack());
    }
    if request.set_tls() {
        child_frame.write_thread_pointer(request.tls());
    }
    let mut flags = 0usize;
    if request.clear_child_tid() {
        flags |= FORK_CHILD_FLAG_CLEAR_TID;
    }
    if request.set_child_tid() {
        flags |= FORK_CHILD_FLAG_SET_TID;
    }
    commit_fork_child_payload(
        child_slot,
        ForkChildFirstRunPayload {
            pid: child_pid,
            root: child_root,
            frame: child_frame,
            child_tid: request.child_tid(),
            flags,
        },
    );

    let child_runtime = active_runtime_snapshot();
    match crate::kernel::scheduler::prepare_first_run_task_stack_context_with_provider(
        super::context::prepare_first_run_context,
        child_pid,
        child_root,
        first_fork_child_entry as *const () as usize,
        child_slot,
        0,
        BoundaryMode::ApplyUnsafe,
    ) {
        crate::kernel::scheduler::FirstRunTaskContextState::Registered(_) => {
            match register_fork_task_runtime(child_pid, child_runtime, request.share_files()) {
                Ok(()) => {
                    let clone_pidfd_fd = match commit_clone_parent_notifications(request, child_pid)
                    {
                        Ok(fd) => fd,
                        Err(error) => {
                            cleanup_failed_registered_child(
                                child_pid,
                                child_root,
                                child_slot,
                                request.share_vm(),
                            );
                            return reject_syscall(trap, error.errno());
                        }
                    };
                    if let Err(error) = activate_fork_child(child_pid) {
                        close_optional_clone_pidfd(clone_pidfd_fd);
                        cleanup_failed_registered_child(
                            child_pid,
                            child_root,
                            child_slot,
                            request.share_vm(),
                        );
                        return reject_syscall(trap, error.errno());
                    }
                    if request.share_vm() {
                        record_vfork_shared_root_child(child_pid, single_pid());
                    }
                    if request.vfork() {
                        match apply_vfork_child_context_switch(trap, child_pid) {
                            Ok(()) => LOONGARCH_TRAP_ACTION_RETURN,
                            Err(error) => {
                                close_optional_clone_pidfd(clone_pidfd_fd);
                                cleanup_failed_registered_child(
                                    child_pid, child_root, child_slot, true,
                                );
                                reject_syscall(trap, error.errno())
                            }
                        }
                    } else {
                        reject_syscall(trap, child_pid.value() as isize)
                    }
                }
                Err(_) => {
                    cleanup_failed_fork(
                        child_pid,
                        child_root,
                        child_slot,
                        true,
                        request.share_vm(),
                    );
                    reject_syscall(trap, SyscallError::NoMemory.errno())
                }
            }
        }
        crate::kernel::scheduler::FirstRunTaskContextState::Unsupported(_)
        | crate::kernel::scheduler::FirstRunTaskContextState::Planned(_) => {
            cleanup_failed_fork(child_pid, child_root, child_slot, false, request.share_vm());
            reject_syscall(trap, SyscallError::NotSupported.errno())
        }
        crate::kernel::scheduler::FirstRunTaskContextState::NotReady(_) => {
            cleanup_failed_fork(child_pid, child_root, child_slot, false, request.share_vm());
            reject_syscall(trap, SyscallError::NoMemory.errno())
        }
    }
}

// fork_child_root 是 LoongArch64 trap 处理 的辅助函数，负责 fork child root 相关的状态更新或结果计算。
fn fork_child_root(request: ForkRequest) -> Result<PageTableRoot, UserMapError> {
    if request.share_vm() {
        super::mmu::active_user_root()
    } else {
        super::mmu::clone_active_user_root()
    }
}

// 释放 fork root on failure 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn release_fork_root_on_failure(request: ForkRequest, root: PageTableRoot) {
    if !request.share_vm() {
        super::mmu::release_user_root_cow_refs(root);
    }
}

// apply_vfork_child_context_switch 是 LoongArch64 trap 处理 的辅助函数，负责 apply vfork child context switch 相关的状态更新或结果计算。
fn apply_vfork_child_context_switch(
    trap: &mut LoongArchTrapFrame,
    child_pid: Pid,
) -> Result<(), SyscallError> {
    let parent_pid = single_pid();
    let request = scheduler::SchedulerWaitChannelRequest::new(
        parent_pid,
        scheduler::WaitChannel::vfork_exec(parent_pid, child_pid.value()),
    );
    let plan = crate::kernel::scheduler::prepare_blocked_context_switch(parent_pid, child_pid)
        .map_err(map_blocked_context_switch_blocker)?;
    match super::context::switch_context(plan.request(), BoundaryMode::Prepare) {
        ContextSwitchState::Prepared(_) => Ok(()),
        ContextSwitchState::NotReady(blocker) => Err(map_context_switch_blocker(blocker)),
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Applied(_)
        | ContextSwitchState::Unsupported(_) => Err(SyscallError::NotSupported),
    }?;
    let runtime_switch = prepare_runtime_switch(parent_pid, child_pid)?;
    scheduler::commit_wait_channel_context_switch(request, child_pid, current_monotonic_micros())
        .map_err(map_scheduler_error)?;

    enter_next_task_runtime(runtime_switch);
    single_enter_pid(child_pid);
    match super::context::switch_context(plan.request(), BoundaryMode::ApplyUnsafe) {
        ContextSwitchState::Applied(_) => {
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(parent_pid);
            trap.advance_after_syscall();
            trap.write_return(child_pid.value() as isize);
            Ok(())
        }
        ContextSwitchState::NotReady(blocker) => {
            let _ = scheduler::rollback_wait_channel_context_switch(
                request,
                child_pid,
                current_monotonic_micros(),
            );
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(parent_pid);
            Err(map_context_switch_blocker(blocker))
        }
        ContextSwitchState::Planned(_)
        | ContextSwitchState::Prepared(_)
        | ContextSwitchState::Unsupported(_) => {
            let _ = scheduler::rollback_wait_channel_context_switch(
                request,
                child_pid,
                current_monotonic_micros(),
            );
            restore_current_task_runtime(runtime_switch);
            single_enter_pid(parent_pid);
            Err(SyscallError::NotSupported)
        }
    }
}

// cleanup_failed_registered_child 是 LoongArch64 trap 处理 的辅助函数，负责 cleanup failed registered child 相关的状态更新或结果计算。
fn cleanup_failed_registered_child(
    pid: Pid,
    root: PageTableRoot,
    slot: usize,
    shared_vfork_root: bool,
) {
    if shared_vfork_root {
        let _ = take_vfork_shared_root_child(pid);
    } else {
        super::mmu::release_user_root_cow_refs(root);
    }
    release_fork_child_slot(slot);
    let _ = crate::kernel::scheduler::release_pending_user_task_context(pid);
    let _ = crate::kernel::scheduler::release_kernel_task_stack(pid);
    let _ = crate::kernel::syscall_runtime::release_task_runtime(pid);
    let _ = single_abort_child(pid);
}

// commit_clone_parent_notifications 是 LoongArch64 trap 处理 的辅助函数，负责 commit clone parent notifications 相关的状态更新或结果计算。
fn commit_clone_parent_notifications(
    request: ForkRequest,
    child_pid: Pid,
) -> Result<Option<usize>, SyscallError> {
    let pidfd = write_clone_pidfd(request, child_pid)?;
    if let Err(error) = write_clone_parent_tid(request, child_pid) {
        close_optional_clone_pidfd(pidfd);
        return Err(error);
    }
    Ok(pidfd)
}

// 写入 clone pidfd，同时集中处理短写、地址错误或输出失败。
fn write_clone_pidfd(request: ForkRequest, child_pid: Pid) -> Result<Option<usize>, SyscallError> {
    if request.pidfd() == 0 {
        return Ok(None);
    }
    let fd = crate::kernel::syscall_runtime::open_pidfd_for_fork_child(child_pid)?;
    let memory = super::mmu::ActiveUserMemory;
    if copy_to_user(&memory, request.pidfd(), &(fd as i32).to_le_bytes()).is_err() {
        crate::kernel::syscall_runtime::close_active_runtime_fd(fd);
        return Err(SyscallError::Fault);
    }
    Ok(Some(fd))
}

// 处理 close optional clone pidfd 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn close_optional_clone_pidfd(fd: Option<usize>) {
    if let Some(fd) = fd {
        crate::kernel::syscall_runtime::close_active_runtime_fd(fd);
    }
}

// activate_fork_child 是 LoongArch64 trap 处理 的辅助函数，负责 activate fork child 相关的状态更新或结果计算。
fn activate_fork_child(child_pid: Pid) -> Result<(), SyscallError> {
    scheduler::activate_prepared_task(child_pid)
        .map(|_| ())
        .map_err(map_scheduler_error)
}

// 写入 clone parent tid，同时集中处理短写、地址错误或输出失败。
fn write_clone_parent_tid(request: ForkRequest, child_pid: Pid) -> Result<(), SyscallError> {
    if !request.set_parent_tid() {
        return Ok(());
    }
    let memory = super::mmu::ActiveUserMemory;
    copy_to_user(
        &memory,
        request.parent_tid(),
        &(child_pid.value() as u32).to_le_bytes(),
    )
    .map_err(|_| SyscallError::Fault)
}

// cleanup_failed_fork 是 LoongArch64 trap 处理 的辅助函数，负责 cleanup failed fork 相关的状态更新或结果计算。
fn cleanup_failed_fork(
    pid: Pid,
    root: PageTableRoot,
    slot: usize,
    release_stack: bool,
    shared_vfork_root: bool,
) {
    if shared_vfork_root {
        let _ = take_vfork_shared_root_child(pid);
    } else {
        super::mmu::release_user_root_cow_refs(root);
    }
    release_fork_child_slot(slot);
    if release_stack {
        let _ = crate::kernel::scheduler::release_kernel_task_stack(pid);
    }
    let _ = single_abort_child(pid);
}

// 为 fork child slot 预留资源，容量不足时不修改已有状态。
fn reserve_fork_child_slot() -> Option<usize> {
    let mut slot = 0usize;
    while slot < FORK_CHILD_SLOT_COUNT {
        if FORK_CHILD_OWNER[slot]
            .compare_exchange(
                0,
                FORK_CHILD_SLOT_RESERVED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            return Some(slot);
        }
        slot += 1;
    }
    None
}

// commit_fork_child_payload 是 LoongArch64 trap 处理 的辅助函数，负责 commit fork child payload 相关的状态更新或结果计算。
fn commit_fork_child_payload(slot: usize, payload: ForkChildFirstRunPayload) {
    unsafe {
        core::ptr::addr_of_mut!(FORK_CHILD_TRAP_FRAMES)
            .cast::<LoongArchTrapFrame>()
            .add(slot)
            .write(payload.frame);
    }
    FORK_CHILD_ROOT_FRAMES[slot].store(payload.root.frame().start(), Ordering::Release);
    FORK_CHILD_TID_ADDRS[slot].store(payload.child_tid, Ordering::Release);
    FORK_CHILD_FLAGS[slot].store(payload.flags, Ordering::Release);
    FORK_CHILD_OWNER[slot].store(payload.pid.value(), Ordering::Release);
}

// 释放 fork child slot 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn release_fork_child_slot(slot: usize) {
    if slot >= FORK_CHILD_SLOT_COUNT {
        return;
    }
    FORK_CHILD_FLAGS[slot].store(0, Ordering::Release);
    FORK_CHILD_TID_ADDRS[slot].store(0, Ordering::Release);
    FORK_CHILD_ROOT_FRAMES[slot].store(0, Ordering::Release);
    FORK_CHILD_OWNER[slot].store(0, Ordering::Release);
}

// fork_child_entry_payload 是 LoongArch64 trap 处理 的辅助函数，负责 fork child entry payload 相关的状态更新或结果计算。
fn fork_child_entry_payload(slot: usize) -> Option<ForkChildFirstRunPayload> {
    if slot >= FORK_CHILD_SLOT_COUNT {
        return None;
    }
    let pid_value = FORK_CHILD_OWNER[slot].load(Ordering::Acquire);
    if pid_value == 0 || pid_value == FORK_CHILD_SLOT_RESERVED {
        return None;
    }
    let root_start = FORK_CHILD_ROOT_FRAMES[slot].swap(0, Ordering::AcqRel);
    let root = match PhysFrame::new(root_start) {
        Ok(frame) => PageTableRoot::new(frame),
        Err(_) => {
            release_fork_child_slot(slot);
            return None;
        }
    };
    let frame = unsafe {
        core::ptr::addr_of!(FORK_CHILD_TRAP_FRAMES)
            .cast::<LoongArchTrapFrame>()
            .add(slot)
            .read()
    };
    let child_tid = FORK_CHILD_TID_ADDRS[slot].swap(0, Ordering::AcqRel);
    let flags = FORK_CHILD_FLAGS[slot].swap(0, Ordering::AcqRel);
    FORK_CHILD_OWNER[slot].store(0, Ordering::Release);
    Some(ForkChildFirstRunPayload {
        pid: Pid::new(pid_value),
        root,
        frame,
        child_tid,
        flags,
    })
}

// first_fork_child_entry 是 LoongArch64 trap 处理 的辅助函数，负责 first fork child entry 相关的状态更新或结果计算。
extern "C" fn first_fork_child_entry(slot: usize, _unused: usize) -> ! {
    match fork_child_entry_payload(slot) {
        Some(payload) => enter_fork_child_payload(payload),
        None => super::halt::halt(HaltReason::Fatal(FatalReason::Trap)),
    }
}

// enter_fork_child_payload 是 LoongArch64 trap 处理 的辅助函数，负责 enter fork child payload 相关的状态更新或结果计算。
fn enter_fork_child_payload(payload: ForkChildFirstRunPayload) -> ! {
    single_enter_pid(payload.pid);
    if restore_task_runtime(payload.pid).is_err() {
        super::halt::halt(HaltReason::Fatal(FatalReason::Trap));
    }
    let stack = match crate::kernel::scheduler::kernel_task_stack(payload.pid) {
        Ok(stack) => stack,
        Err(_) => super::halt::halt(HaltReason::Fatal(FatalReason::Trap)),
    };
    unsafe {
        write_ks0(stack.stack_end());
    }
    super::mmu::switch_to_user_root(payload.root);
    if payload.clear_child_tid() {
        single_set_tid_address(payload.child_tid);
    }
    if payload.set_child_tid() {
        let tid = (payload.pid.value() as u32).to_le_bytes();
        let memory = super::mmu::ActiveUserMemory;
        let _ = copy_to_user(&memory, payload.child_tid, &tid);
    }
    restore_user_trap_frame(&payload.frame)
}

// 写入 ks0，同时集中处理短写、地址错误或输出失败。
#[cfg(target_arch = "loongarch64")]
unsafe fn write_ks0(value: usize) {
    core::arch::asm!("csrwr {value}, 0x30", value = inout(reg) value => _, options(nostack));
}

// 写入 ks0，同时集中处理短写、地址错误或输出失败。
#[cfg(not(target_arch = "loongarch64"))]
unsafe fn write_ks0(_value: usize) {}

// restore_user_trap_frame 是 LoongArch64 trap 处理 的辅助函数，负责 restore user trap frame 相关的状态更新或结果计算。
fn restore_user_trap_frame(_frame: &LoongArchTrapFrame) -> ! {
    #[cfg(target_arch = "loongarch64")]
    unsafe {
        __loongarch64_restore_user_trap_frame(_frame as *const LoongArchTrapFrame)
    }
    #[cfg(not(target_arch = "loongarch64"))]
    loop {
        core::hint::spin_loop();
    }
}
