use super::*;

// GROUP_EXIT_RESOURCE_PID 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static GROUP_EXIT_RESOURCE_PID: [AtomicUsize; scheduler::EDF_TASK_CAPACITY] =
    [const { AtomicUsize::new(0) }; scheduler::EDF_TASK_CAPACITY];

// single_pid 是 单任务运行时 的辅助函数，负责 single pid 相关的状态更新或结果计算。
pub fn single_pid() -> Pid {
    Pid::new(CURRENT_PID.load(Ordering::Relaxed))
}

// single_parent_pid 是 单任务运行时 的辅助函数，负责 single parent pid 相关的状态更新或结果计算。
pub fn single_parent_pid() -> Option<Pid> {
    single_parent_pid_of(single_pid())
}

// single_parent_pid_of 是 单任务运行时 的辅助函数，负责 single parent pid of 相关的状态更新或结果计算。
pub fn single_parent_pid_of(pid: Pid) -> Option<Pid> {
    let slot = child_slot_by_pid(pid.value())?;
    let parent = CHILD_PARENT_PID[slot].load(Ordering::Acquire);
    if parent == 0 {
        None
    } else {
        Some(Pid::new(parent))
    }
}

// single_thread_group 是 单任务运行时 的辅助函数，负责 single thread group 相关的状态更新或结果计算。
pub fn single_thread_group(pid: Pid) -> Option<Pid> {
    thread_group_value(pid.value()).map(Pid::new)
}

// single_sysvsem_group 是 单任务运行时 的辅助函数，负责 single sysvsem group 相关的状态更新或结果计算。
pub fn single_sysvsem_group(pid: Pid) -> Option<usize> {
    sysvsem_group_value(pid.value())
}

// single_sysvsem_group_has_live_peer 是 单任务运行时 的辅助函数，负责 single sysvsem group has live peer 相关的状态更新或结果计算。
pub fn single_sysvsem_group_has_live_peer(group: usize, skip: Pid) -> bool {
    sysvsem_group_has_live_member_except(group, skip.value())
}

// SingleExecIdentitySnapshot 是 单任务运行时 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SingleExecIdentitySnapshot {
    pid: Pid,
    child_slot: usize,
    parent_pid: usize,
    thread_group: usize,
    process_group: usize,
    session: usize,
    file_creation_mask: usize,
    nice: i32,
    io_priority: usize,
    personality: usize,
}

// 集中实现 SingleExecIdentitySnapshot 的方法，确保字段不变量只在类型内部被维护。
impl SingleExecIdentitySnapshot {
    // NONE_SLOT 是单任务运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    const NONE_SLOT: usize = usize::MAX;

    // none 是 单任务运行时 的辅助函数，负责 none 相关的状态更新或结果计算。
    const fn none(pid: Pid) -> Self {
        Self {
            pid,
            child_slot: Self::NONE_SLOT,
            parent_pid: 0,
            thread_group: pid.value(),
            process_group: 0,
            session: 0,
            file_creation_mask: DEFAULT_FILE_CREATION_MASK,
            nice: DEFAULT_NICE,
            io_priority: DEFAULT_IO_PRIORITY,
            personality: DEFAULT_PERSONALITY,
        }
    }

    // 返回 is child 字段或派生状态，让调用方无需直接访问内部结构。
    const fn is_child(self) -> bool {
        self.child_slot != Self::NONE_SLOT
    }
}

// single_exec_identity_snapshot 是 单任务运行时 的辅助函数，负责 single exec identity snapshot 相关的状态更新或结果计算。
pub fn single_exec_identity_snapshot() -> SingleExecIdentitySnapshot {
    let pid = Pid::new(CURRENT_PID.load(Ordering::Acquire));
    if pid.value() == INIT_PID {
        return SingleExecIdentitySnapshot::none(pid);
    }

    let Some(slot) = child_slot_by_pid(pid.value()) else {
        return SingleExecIdentitySnapshot::none(pid);
    };

    SingleExecIdentitySnapshot {
        pid,
        child_slot: slot,
        parent_pid: CHILD_PARENT_PID[slot].load(Ordering::Acquire),
        thread_group: CHILD_THREAD_GROUP[slot].load(Ordering::Acquire),
        process_group: CHILD_PROCESS_GROUP[slot].load(Ordering::Acquire),
        session: CHILD_SESSION[slot].load(Ordering::Acquire),
        file_creation_mask: CHILD_FILE_CREATION_MASK[slot].load(Ordering::Acquire),
        nice: CHILD_NICE[slot].load(Ordering::Acquire),
        io_priority: CHILD_IO_PRIORITY[slot].load(Ordering::Acquire),
        personality: CHILD_PERSONALITY[slot].load(Ordering::Acquire),
    }
}

// single_restore_exec_identity 是 单任务运行时 的辅助函数，负责 single restore exec identity 相关的状态更新或结果计算。
pub fn single_restore_exec_identity(snapshot: SingleExecIdentitySnapshot) {
    let pid = snapshot.pid.value();
    if pid == INIT_PID || !snapshot.is_child() {
        return;
    }

    let slot = match child_slot_by_pid(pid) {
        Some(slot) => slot,
        None if snapshot.child_slot < CHILD_SLOT_COUNT => {
            let stored = CHILD_PID[snapshot.child_slot].load(Ordering::Acquire);
            if stored != 0 && stored != pid {
                return;
            }
            CHILD_PID[snapshot.child_slot].store(pid, Ordering::Release);
            cache_child_pid_slot(pid, snapshot.child_slot);
            snapshot.child_slot
        }
        None => return,
    };
    cache_child_pid_slot(pid, slot);

    CHILD_PARENT_PID[slot].store(snapshot.parent_pid, Ordering::Release);
    CHILD_THREAD_GROUP[slot].store(snapshot.thread_group, Ordering::Release);
    CHILD_PROCESS_GROUP[slot].store(snapshot.process_group, Ordering::Release);
    CHILD_SESSION[slot].store(snapshot.session, Ordering::Release);
    CHILD_FILE_CREATION_MASK[slot].store(snapshot.file_creation_mask, Ordering::Release);
    CHILD_NICE[slot].store(snapshot.nice, Ordering::Release);
    CHILD_IO_PRIORITY[slot].store(snapshot.io_priority, Ordering::Release);
    CHILD_PERSONALITY[slot].store(snapshot.personality, Ordering::Release);
    CHILD_EXITED[slot].store(false, Ordering::Release);
    CHILD_EXIT_CODE[slot].store(0, Ordering::Release);
    CHILD_EXIT_SIGNALED[slot].store(false, Ordering::Release);
}

// 维护 single reset signal state for exec 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_reset_signal_state_for_exec() {
    active_signal_state_slot().reset_for_exec();
}

// single_process_group 是 单任务运行时 的辅助函数，负责 single process group 相关的状态更新或结果计算。
pub fn single_process_group(pid: Pid) -> Result<Pid, ProcessControlError> {
    process_group_value(pid.value())
        .map(Pid::new)
        .ok_or(ProcessControlError::InvalidPid)
}

// single_process_in_group 是 单任务运行时 的辅助函数，负责 single process in group 相关的状态更新或结果计算。
pub fn single_process_in_group(pid: Pid, group: Pid) -> bool {
    process_group_value(pid.value()) == Some(group.value())
}

// single_session 是 单任务运行时 的辅助函数，负责 single session 相关的状态更新或结果计算。
pub fn single_session(pid: Pid) -> Result<Pid, ProcessControlError> {
    session_value(pid.value())
        .map(Pid::new)
        .ok_or(ProcessControlError::InvalidPid)
}

// single_set_process_group 是 单任务运行时 的辅助函数，负责 single set process group 相关的状态更新或结果计算。
pub fn single_set_process_group(target: Pid, group: Pid) -> Result<(), ProcessControlError> {
    let target_pid = target.value();
    let group_pid = group.value();
    if target_pid == 0 {
        return Err(ProcessControlError::InvalidPid);
    }
    if group_pid == 0 {
        return Err(ProcessControlError::InvalidGroup);
    }

    let current_pid = CURRENT_PID.load(Ordering::Acquire);
    let target_session = session_value(target_pid).ok_or(ProcessControlError::InvalidPid)?;
    let current_session = session_value(current_pid).ok_or(ProcessControlError::InvalidPid)?;
    if target_session != current_session {
        return Err(ProcessControlError::PermissionDenied);
    }
    if !is_current_or_child_process(current_pid, target_pid) {
        return Err(ProcessControlError::PermissionDenied);
    }
    if target_session == target_pid {
        return Err(ProcessControlError::PermissionDenied);
    }
    if group_pid != target_pid && !process_group_exists_in_session(group_pid, target_session) {
        return Err(ProcessControlError::PermissionDenied);
    }
    if !store_process_group_value(target_pid, group_pid) {
        return Err(ProcessControlError::InvalidPid);
    }

    Ok(())
}

// single_create_session 是 单任务运行时 的辅助函数，负责 single create session 相关的状态更新或结果计算。
pub fn single_create_session(pid: Pid) -> Result<Pid, ProcessControlError> {
    let pid_value = pid.value();
    if pid_value == 0 {
        return Err(ProcessControlError::InvalidPid);
    }

    let group = process_group_value(pid_value).ok_or(ProcessControlError::InvalidPid)?;
    if group == pid_value {
        return Err(ProcessControlError::PermissionDenied);
    }
    if !store_session_value(pid_value, pid_value)
        || !store_process_group_value(pid_value, pid_value)
    {
        return Err(ProcessControlError::InvalidPid);
    }

    Ok(pid)
}

// 维护 single file creation mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_file_creation_mask() -> usize {
    let pid = CURRENT_PID.load(Ordering::Acquire);
    file_creation_mask_value(pid).unwrap_or(DEFAULT_FILE_CREATION_MASK)
}

// 维护 single replace file creation mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_replace_file_creation_mask(mask: usize) -> usize {
    let next = mask & FILE_CREATION_MASK_BITS;
    let pid = CURRENT_PID.load(Ordering::Acquire);
    if pid == INIT_PID {
        INIT_FILE_CREATION_MASK.swap(next, Ordering::AcqRel)
    } else if let Some(slot) = child_slot_by_pid(pid) {
        CHILD_FILE_CREATION_MASK[slot].swap(next, Ordering::AcqRel)
    } else {
        DEFAULT_FILE_CREATION_MASK
    }
}

// single_priority 是 单任务运行时 的辅助函数，负责 single priority 相关的状态更新或结果计算。
pub fn single_priority(pid: Pid) -> Result<i32, ProcessControlError> {
    priority_value(pid.value()).ok_or(ProcessControlError::InvalidPid)
}

// single_set_priority 是 单任务运行时 的辅助函数，负责 single set priority 相关的状态更新或结果计算。
pub fn single_set_priority(pid: Pid, nice: i32) -> Result<(), ProcessControlError> {
    if store_priority_value(pid.value(), nice) {
        Ok(())
    } else {
        Err(ProcessControlError::InvalidPid)
    }
}

// single_io_priority 是 单任务运行时 的辅助函数，负责 single io priority 相关的状态更新或结果计算。
pub fn single_io_priority(pid: Pid) -> Result<usize, ProcessControlError> {
    io_priority_value(pid.value()).ok_or(ProcessControlError::InvalidPid)
}

// single_set_io_priority 是 单任务运行时 的辅助函数，负责 single set io priority 相关的状态更新或结果计算。
pub fn single_set_io_priority(pid: Pid, priority: usize) -> Result<(), ProcessControlError> {
    if store_io_priority_value(pid.value(), priority) {
        Ok(())
    } else {
        Err(ProcessControlError::InvalidPid)
    }
}

// single_personality 是 单任务运行时 的辅助函数，负责 single personality 相关的状态更新或结果计算。
pub fn single_personality() -> usize {
    let pid = CURRENT_PID.load(Ordering::Acquire);
    personality_value(pid).unwrap_or(DEFAULT_PERSONALITY)
}

// single_replace_personality 是 单任务运行时 的辅助函数，负责 single replace personality 相关的状态更新或结果计算。
pub fn single_replace_personality(value: usize) -> usize {
    let pid = CURRENT_PID.load(Ordering::Acquire);
    let previous = personality_value(pid).unwrap_or(DEFAULT_PERSONALITY);
    let _ = store_personality_value(pid, value);
    previous
}

// single_memory_policy 是 单任务运行时 的辅助函数，负责 single memory policy 相关的状态更新或结果计算。
pub fn single_memory_policy() -> MemoryPolicy {
    let pid = CURRENT_PID.load(Ordering::Acquire);
    memory_policy_value(pid).unwrap_or(DEFAULT_MEMORY_POLICY)
}

// single_replace_memory_policy 是 单任务运行时 的辅助函数，负责 single replace memory policy 相关的状态更新或结果计算。
pub fn single_replace_memory_policy(policy: MemoryPolicy) -> MemoryPolicy {
    let pid = CURRENT_PID.load(Ordering::Acquire);
    let previous = memory_policy_value(pid).unwrap_or(DEFAULT_MEMORY_POLICY);
    let _ = store_memory_policy_value(pid, policy);
    previous
}

// single_resource_limit 是 单任务运行时 的辅助函数，负责 single resource limit 相关的状态更新或结果计算。
pub fn single_resource_limit(kind: ResourceLimitKind) -> ResourceLimit {
    active_resource_limit_slot().load(kind)
}

// single_replace_resource_limit 是 单任务运行时 的辅助函数，负责 single replace resource limit 相关的状态更新或结果计算。
pub fn single_replace_resource_limit(
    kind: ResourceLimitKind,
    limit: ResourceLimit,
) -> ResourceLimit {
    let slot = active_resource_limit_slot();
    let previous = slot.load(kind);
    slot.store(kind, limit);
    previous
}

// single_supplementary_group_count 是 单任务运行时 的辅助函数，负责 single supplementary group count 相关的状态更新或结果计算。
pub fn single_supplementary_group_count() -> usize {
    active_group_state_slot().count.load(Ordering::Acquire)
}

// single_supplementary_group_at 是 单任务运行时 的辅助函数，负责 single supplementary group at 相关的状态更新或结果计算。
pub fn single_supplementary_group_at(index: usize) -> Option<usize> {
    if index >= single_supplementary_group_count() || index >= SUPPLEMENTARY_GROUP_SLOT_COUNT {
        None
    } else {
        Some(active_group_state_slot().groups[index].load(Ordering::Acquire))
    }
}

// single_replace_supplementary_groups 是 单任务运行时 的辅助函数，负责 single replace supplementary groups 相关的状态更新或结果计算。
pub fn single_replace_supplementary_groups(groups: &[usize]) -> bool {
    if groups.len() > SUPPLEMENTARY_GROUP_SLOT_COUNT {
        return false;
    }

    let slot = active_group_state_slot();
    let mut index = 0usize;
    while index < SUPPLEMENTARY_GROUP_SLOT_COUNT {
        let value = if index < groups.len() {
            groups[index]
        } else {
            0
        };
        slot.groups[index].store(value, Ordering::Release);
        index += 1;
    }
    slot.count.store(groups.len(), Ordering::Release);
    true
}

// single_proc_pid_at 是 单任务运行时 的辅助函数，负责 single proc pid at 相关的状态更新或结果计算。
pub fn single_proc_pid_at(index: usize) -> Option<Pid> {
    if index == 0 {
        return Some(Pid::new(INIT_PID));
    }

    let mut ordinal = 1usize;
    let mut slot = 0usize;
    while slot < CHILD_SLOT_COUNT {
        let pid = CHILD_PID[slot].load(Ordering::Acquire);
        if pid != 0 {
            if ordinal == index {
                return Some(Pid::new(pid));
            }
            ordinal += 1;
        }
        slot += 1;
    }

    None
}

// single_proc_count 是 单任务运行时 的辅助函数，负责 single proc count 相关的状态更新或结果计算。
pub fn single_proc_count() -> usize {
    let mut count = 1usize;
    let mut slot = 0usize;
    while slot < CHILD_SLOT_COUNT {
        if CHILD_PID[slot].load(Ordering::Acquire) != 0 {
            count += 1;
        }
        slot += 1;
    }
    count
}

// single_live_proc_count 是 单任务运行时 的辅助函数，负责 single live proc count 相关的状态更新或结果计算。
pub fn single_live_proc_count() -> usize {
    let mut count = 1usize;
    let mut slot = 0usize;
    while slot < CHILD_SLOT_COUNT {
        if CHILD_PID[slot].load(Ordering::Acquire) != 0
            && !CHILD_EXITED[slot].load(Ordering::Acquire)
        {
            count += 1;
        }
        slot += 1;
    }
    count
}

// single_proc_snapshot 是 单任务运行时 的辅助函数，负责 single proc snapshot 相关的状态更新或结果计算。
pub fn single_proc_snapshot(pid: Pid) -> Option<SingleProcSnapshot> {
    let pid_value = pid.value();
    if pid_value == INIT_PID {
        return Some(SingleProcSnapshot::new(
            pid,
            None,
            EXITED.load(Ordering::Acquire),
        ));
    }

    let slot = child_slot_by_pid(pid_value)?;
    let parent = CHILD_PARENT_PID[slot].load(Ordering::Acquire);
    let parent_pid = if parent == 0 {
        None
    } else {
        Some(Pid::new(parent))
    };
    Some(SingleProcSnapshot::new(
        pid,
        parent_pid,
        CHILD_EXITED[slot].load(Ordering::Acquire),
    ))
}

// single_record_exit 是 单任务运行时 的辅助函数，负责 single record exit 相关的状态更新或结果计算。
pub fn single_record_exit(exit: ExitState) {
    let pid = exit.pid().value();
    clear_process_credentials(pid);
    clear_process_time_state(pid);
    let _ = scheduler::remove_task(exit.pid());
    if let Some(slot) = child_slot_by_pid(pid) {
        let parent_pid = CHILD_PARENT_PID[slot].load(Ordering::Acquire);
        let thread_group = CHILD_THREAD_GROUP[slot].load(Ordering::Acquire);
        CHILD_EXIT_CODE[slot].store(exit.code().value(), Ordering::Release);
        CHILD_EXIT_SIGNALED[slot].store(exit.code().signaled(), Ordering::Release);
        CHILD_EXITED[slot].store(true, Ordering::Release);
        if parent_pid != 0 && thread_group == pid {
            let parent = Pid::new(parent_pid);
            let _ = single_apply_child_exit_signal_to_pid(parent, slot, exit);
            let _ = scheduler::wake_child_exit_waiters(parent, exit.pid());
            let _ = scheduler::wake_vfork_exec_waiters(parent, exit.pid());
        }
        return;
    }

    EXIT_CODE.store(exit.code().value(), Ordering::Release);
    EXIT_SIGNALED.store(exit.code().signaled(), Ordering::Release);
    EXIT_PID.store(pid, Ordering::Release);
    EXITED.store(true, Ordering::Release);
}

// single_record_exit_group 是 单任务运行时 的辅助函数，负责 single record exit group 相关的状态更新或结果计算。
pub fn single_record_exit_group(exit: ExitState) {
    let group = thread_group_value(exit.pid().value()).unwrap_or(exit.pid().value());
    single_record_exit(exit);
    record_thread_group_peer_exits(group, exit.pid(), exit.code());
}

// single_take_group_exit_resource_pid 是 单任务运行时 的辅助函数，负责 single take group exit resource pid 相关的状态更新或结果计算。
pub fn single_take_group_exit_resource_pid() -> Option<Pid> {
    let mut slot = 0usize;
    while slot < GROUP_EXIT_RESOURCE_PID.len() {
        let pid = GROUP_EXIT_RESOURCE_PID[slot].swap(0, Ordering::AcqRel);
        if pid != 0 {
            return Some(Pid::new(pid));
        }
        slot += 1;
    }
    None
}

// record_thread_group_peer_exits 是 单任务运行时 的辅助函数，负责 record thread group peer exits 相关的状态更新或结果计算。
fn record_thread_group_peer_exits(group: usize, current: Pid, code: ExitCode) {
    if group == 0 {
        return;
    }

    let current_pid = current.value();
    let mut slot = 0usize;
    while slot < CHILD_SLOT_COUNT {
        let pid = CHILD_PID[slot].load(Ordering::Acquire);
        if pid != 0
            && pid != current_pid
            && CHILD_THREAD_GROUP[slot].load(Ordering::Acquire) == group
            && !CHILD_EXITED[slot].load(Ordering::Acquire)
        {
            let peer = Pid::new(pid);
            clear_process_credentials(pid);
            clear_process_time_state(pid);
            CHILD_EXIT_CODE[slot].store(code.value(), Ordering::Release);
            CHILD_EXIT_SIGNALED[slot].store(code.signaled(), Ordering::Release);
            CHILD_EXITED[slot].store(true, Ordering::Release);
            let _ = scheduler::remove_task(peer);
            record_group_exit_resource_pid(peer);

            let parent_pid = CHILD_PARENT_PID[slot].load(Ordering::Acquire);
            if parent_pid != 0 && CHILD_THREAD_GROUP[slot].load(Ordering::Acquire) == pid {
                let parent = Pid::new(parent_pid);
                let _ = single_apply_child_exit_signal_to_pid(parent, slot, child_exit_state(slot));
                let _ = scheduler::wake_child_exit_waiters(parent, peer);
                let _ = scheduler::wake_vfork_exec_waiters(parent, peer);
            }
        }
        slot += 1;
    }
}

// record_group_exit_resource_pid 是 单任务运行时 的辅助函数，负责 record group exit resource pid 相关的状态更新或结果计算。
fn record_group_exit_resource_pid(pid: Pid) {
    let pid_value = pid.value();
    if pid_value == 0 {
        return;
    }

    let mut slot = 0usize;
    while slot < GROUP_EXIT_RESOURCE_PID.len() {
        if GROUP_EXIT_RESOURCE_PID[slot].load(Ordering::Acquire) == pid_value {
            return;
        }
        slot += 1;
    }

    slot = 0;
    while slot < GROUP_EXIT_RESOURCE_PID.len() {
        if GROUP_EXIT_RESOURCE_PID[slot]
            .compare_exchange(0, pid_value, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return;
        }
        slot += 1;
    }
}

// single_process_exited 是 单任务运行时 的辅助函数，负责 single process exited 相关的状态更新或结果计算。
pub fn single_process_exited() -> bool {
    EXITED.load(Ordering::Acquire)
}

// single_exit_state 是 单任务运行时 的辅助函数，负责 single exit state 相关的状态更新或结果计算。
pub fn single_exit_state() -> Option<ExitState> {
    if single_process_exited() {
        Some(ExitState::new(
            Pid::new(EXIT_PID.load(Ordering::Acquire)),
            ExitCode::from_stored(
                EXIT_CODE.load(Ordering::Acquire),
                EXIT_SIGNALED.load(Ordering::Acquire),
            ),
        ))
    } else {
        None
    }
}

// single_begin_child 是 单任务运行时 的辅助函数，负责 single begin child 相关的状态更新或结果计算。
pub fn single_begin_child() -> Option<Pid> {
    let slot = free_child_slot()?;
    let user_memory_slot = child_user_memory_slot(slot);
    let parent_pid = CURRENT_PID.load(Ordering::Acquire);
    let parent_process_group = process_group_value(parent_pid).unwrap_or(parent_pid);
    let parent_session = session_value(parent_pid).unwrap_or(parent_process_group);
    let parent_file_creation_mask =
        file_creation_mask_value(parent_pid).unwrap_or(DEFAULT_FILE_CREATION_MASK);
    let parent_nice = priority_value(parent_pid).unwrap_or(DEFAULT_NICE);
    let parent_io_priority = io_priority_value(parent_pid).unwrap_or(DEFAULT_IO_PRIORITY);
    let parent_personality = personality_value(parent_pid).unwrap_or(DEFAULT_PERSONALITY);
    let parent_memory_policy = memory_policy_value(parent_pid).unwrap_or(DEFAULT_MEMORY_POLICY);
    let parent_resource_limits = active_resource_limit_slot();

    let pid = NEXT_PID.fetch_add(1, Ordering::AcqRel);
    if !inherit_process_credentials(parent_pid, pid) {
        return None;
    }
    CHILD_PARENT_PID[slot].store(parent_pid, Ordering::Release);
    CHILD_THREAD_GROUP[slot].store(pid, Ordering::Release);
    CHILD_PROCESS_GROUP[slot].store(parent_process_group, Ordering::Release);
    CHILD_SESSION[slot].store(parent_session, Ordering::Release);
    CHILD_SYSVSEM_GROUP[slot].store(pid, Ordering::Release);
    CHILD_FILE_CREATION_MASK[slot].store(parent_file_creation_mask, Ordering::Release);
    CHILD_NICE[slot].store(parent_nice, Ordering::Release);
    CHILD_IO_PRIORITY[slot].store(parent_io_priority, Ordering::Release);
    CHILD_PERSONALITY[slot].store(parent_personality, Ordering::Release);
    CHILD_MEMORY_POLICY_MODE[slot].store(parent_memory_policy.mode(), Ordering::Release);
    CHILD_MEMORY_POLICY_MASK[slot].store(parent_memory_policy.nodemask(), Ordering::Release);
    CHILD_RESOURCE_LIMITS[slot].copy_from(parent_resource_limits);
    CHILD_EXIT_CODE[slot].store(0, Ordering::Release);
    CHILD_EXIT_SIGNALED[slot].store(false, Ordering::Release);
    CHILD_EXIT_SIGNAL[slot].store(SIGCHLD, Ordering::Release);
    CHILD_EXITED[slot].store(false, Ordering::Release);
    CHILD_CLEAR_CHILD_TID[slot].store(0, Ordering::Release);
    CHILD_ROBUST_LIST_HEAD[slot].store(0, Ordering::Release);
    CHILD_ROBUST_LIST_LEN[slot].store(0, Ordering::Release);
    CHILD_RSEQ_USER_PTR[slot].store(0, Ordering::Release);
    CHILD_RSEQ_LEN[slot].store(0, Ordering::Release);
    CHILD_RSEQ_SIGNATURE[slot].store(0, Ordering::Release);
    USER_MEMORY_SLOTS[user_memory_slot].copy_from(active_user_memory_slot());
    SIGNAL_STATE_SLOTS[user_memory_slot].copy_for_fork(active_signal_state_slot());
    GROUP_STATE_SLOTS[user_memory_slot].copy_from(active_group_state_slot());
    PRCTL_STATE_SLOTS[user_memory_slot].copy_for_fork(active_prctl_state_slot());
    if scheduler::register_prepared_task(Pid::new(pid), current_monotonic_micros()).is_err() {
        clear_process_credentials(pid);
        clear_child_slot(slot);
        return None;
    }
    CHILD_PID[slot].store(pid, Ordering::Release);
    cache_child_pid_slot(pid, slot);
    Some(Pid::new(pid))
}

// single_mark_child_thread_group 是 单任务运行时 的辅助函数，负责 single mark child thread group 相关的状态更新或结果计算。
pub fn single_mark_child_thread_group(pid: Pid, leader: Pid) -> bool {
    let pid_value = pid.value();
    if pid_value == INIT_PID {
        return false;
    }
    let Some(slot) = child_slot_by_pid(pid_value) else {
        return false;
    };
    let Some(group) = thread_group_value(leader.value()) else {
        return false;
    };
    CHILD_THREAD_GROUP[slot].store(group, Ordering::Release);
    true
}

// single_mark_child_sysvsem_group 是 单任务运行时 的辅助函数，负责 single mark child sysvsem group 相关的状态更新或结果计算。
pub fn single_mark_child_sysvsem_group(pid: Pid, owner: Pid) -> bool {
    let pid_value = pid.value();
    if pid_value == INIT_PID {
        return false;
    }
    let Some(slot) = child_slot_by_pid(pid_value) else {
        return false;
    };
    let Some(group) = sysvsem_group_value(owner.value()) else {
        return false;
    };
    CHILD_SYSVSEM_GROUP[slot].store(group, Ordering::Release);
    true
}

// 维护 single set child exit signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_set_child_exit_signal(pid: Pid, signal: usize) -> bool {
    if signal != 0 && !signal_is_valid(signal) {
        return false;
    }
    let pid_value = pid.value();
    if pid_value == INIT_PID {
        return false;
    }
    let Some(slot) = child_slot_by_pid(pid_value) else {
        return false;
    };
    CHILD_EXIT_SIGNAL[slot].store(signal, Ordering::Release);
    true
}

// single_abort_child 是 单任务运行时 的辅助函数，负责 single abort child 相关的状态更新或结果计算。
pub fn single_abort_child(pid: Pid) -> bool {
    let pid_value = pid.value();
    if pid_value == INIT_PID {
        return false;
    }
    let slot = match child_slot_by_pid(pid_value) {
        Some(slot) => slot,
        None => return false,
    };

    clear_process_time_state(pid_value);
    clear_process_credentials(pid_value);
    clear_child_slot(slot);
    let _ = scheduler::remove_task(pid);
    true
}

// clear_child_slot 是 单任务运行时 的辅助函数，负责 clear child slot 相关的状态更新或结果计算。
fn clear_child_slot(slot: usize) {
    let pid = CHILD_PID[slot].load(Ordering::Acquire);
    clear_child_pid_slot_hint(pid, slot);
    CHILD_PID[slot].store(0, Ordering::Release);
    CHILD_PARENT_PID[slot].store(0, Ordering::Release);
    CHILD_THREAD_GROUP[slot].store(0, Ordering::Release);
    CHILD_PROCESS_GROUP[slot].store(0, Ordering::Release);
    CHILD_SESSION[slot].store(0, Ordering::Release);
    CHILD_SYSVSEM_GROUP[slot].store(0, Ordering::Release);
    CHILD_FILE_CREATION_MASK[slot].store(0, Ordering::Release);
    CHILD_NICE[slot].store(DEFAULT_NICE, Ordering::Release);
    CHILD_IO_PRIORITY[slot].store(DEFAULT_IO_PRIORITY, Ordering::Release);
    CHILD_PERSONALITY[slot].store(DEFAULT_PERSONALITY, Ordering::Release);
    CHILD_MEMORY_POLICY_MODE[slot].store(DEFAULT_MEMORY_POLICY.mode(), Ordering::Release);
    CHILD_MEMORY_POLICY_MASK[slot].store(DEFAULT_MEMORY_POLICY.nodemask(), Ordering::Release);
    CHILD_RESOURCE_LIMITS[slot].clear();
    CHILD_EXITED[slot].store(false, Ordering::Release);
    CHILD_EXIT_CODE[slot].store(0, Ordering::Release);
    CHILD_EXIT_SIGNALED[slot].store(false, Ordering::Release);
    CHILD_EXIT_SIGNAL[slot].store(SIGCHLD, Ordering::Release);
    CHILD_CLEAR_CHILD_TID[slot].store(0, Ordering::Release);
    CHILD_ROBUST_LIST_HEAD[slot].store(0, Ordering::Release);
    CHILD_ROBUST_LIST_LEN[slot].store(0, Ordering::Release);
    CHILD_RSEQ_USER_PTR[slot].store(0, Ordering::Release);
    CHILD_RSEQ_LEN[slot].store(0, Ordering::Release);
    CHILD_RSEQ_SIGNATURE[slot].store(0, Ordering::Release);
    USER_MEMORY_SLOTS[child_user_memory_slot(slot)].clear();
    SIGNAL_STATE_SLOTS[child_user_memory_slot(slot)].clear();
    GROUP_STATE_SLOTS[child_user_memory_slot(slot)].clear();
    PRCTL_STATE_SLOTS[child_user_memory_slot(slot)].clear();
}

// single_enter_child 是 单任务运行时 的辅助函数，负责 single enter child 相关的状态更新或结果计算。
pub fn single_enter_child(pid: Pid) {
    single_enter_pid(pid);
}

// single_enter_parent 是 单任务运行时 的辅助函数，负责 single enter parent 相关的状态更新或结果计算。
pub fn single_enter_parent() {
    single_enter_pid(Pid::new(INIT_PID));
}

// single_enter_pid 是 单任务运行时 的辅助函数，负责 single enter pid 相关的状态更新或结果计算。
pub fn single_enter_pid(pid: Pid) {
    let Some(user_memory_slot) = user_memory_slot_for_pid(pid.value()) else {
        return;
    };
    ACTIVE_USER_MEMORY_SLOT.store(user_memory_slot, Ordering::Release);
    CURRENT_PID.store(pid.value(), Ordering::Release);
    let _ = scheduler::mark_task_running(pid, current_monotonic_micros());
}

// single_is_active_child 是 单任务运行时 的辅助函数，负责 single is active child 相关的状态更新或结果计算。
pub fn single_is_active_child(pid: Pid) -> bool {
    child_slot_by_pid(pid.value()).is_some() && pid.value() != INIT_PID
}

// 维护 single signal process 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_signal_process(pid: Pid, signal: usize) -> bool {
    single_apply_signal_to_pid(pid, signal).is_some()
}

// 维护 single apply signal to pid 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_apply_signal_to_pid(pid: Pid, signal: usize) -> Option<SignalEffect> {
    single_apply_signal_info_to_pid(pid, QueuedSignalInfo::signal(signal))
}

// 维护 single apply signal info to pid 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_apply_signal_info_to_pid(pid: Pid, info: QueuedSignalInfo) -> Option<SignalEffect> {
    let signal = info.signal_number();
    if !signal_is_valid(signal) && signal != 0 {
        return None;
    }
    if signal == 0 {
        return user_memory_slot_for_pid(pid.value()).map(|_| SignalEffect::Ignore);
    }

    let user_memory_slot = user_memory_slot_for_pid(pid.value())?;
    let effect = SIGNAL_STATE_SLOTS[user_memory_slot]
        .apply_signal_info(info)
        .ok()?;
    if matches!(effect, SignalEffect::Pending | SignalEffect::Handle) {
        let _ = scheduler::wake_signal_waiters(pid);
        let _ = scheduler::wake_interruptible_task_for_signal(pid);
    }
    if let Some(slot) = child_slot_by_pid(pid.value()) {
        if pid.value() != single_pid().value()
            && !CHILD_EXITED[slot].load(Ordering::Acquire)
            && matches!(effect, SignalEffect::Terminate)
        {
            record_child_signal_exit(slot, pid, signal);
        }
    }
    Some(effect)
}

// 维护 single apply signal to process group 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_apply_signal_to_process_group(
    group: Pid,
    signal: usize,
    skip: Option<Pid>,
) -> SignalFanoutSummary {
    if group.value() == 0 || (!signal_is_valid(signal) && signal != 0) {
        return SignalFanoutSummary::empty();
    }

    let mut summary = SignalFanoutSummary::empty();
    if INIT_PROCESS_GROUP.load(Ordering::Acquire) == group.value()
        && skip.map(|pid| pid.value()) != Some(INIT_PID)
    {
        if let Some(effect) = single_apply_signal_to_pid(Pid::new(INIT_PID), signal) {
            summary.record(effect);
        }
    }

    let mut index = 0usize;
    while index < CHILD_SLOT_COUNT {
        let pid = CHILD_PID[index].load(Ordering::Acquire);
        if pid != 0
            && CHILD_PROCESS_GROUP[index].load(Ordering::Acquire) == group.value()
            && skip.map(|skip_pid| skip_pid.value()) != Some(pid)
        {
            if let Some(effect) = single_apply_signal_to_pid(Pid::new(pid), signal) {
                summary.record(effect);
            }
        }
        index += 1;
    }

    summary
}

// 维护 single apply signal to all permitted 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_apply_signal_to_all_permitted(
    signal: usize,
    skip: Option<Pid>,
) -> SignalFanoutSummary {
    if !signal_is_valid(signal) && signal != 0 {
        return SignalFanoutSummary::empty();
    }

    let mut summary = SignalFanoutSummary::empty();
    let mut index = 0usize;
    while index < CHILD_SLOT_COUNT {
        let pid = CHILD_PID[index].load(Ordering::Acquire);
        if pid != 0 && skip.map(|skip_pid| skip_pid.value()) != Some(pid) {
            if let Some(effect) = single_apply_signal_to_pid(Pid::new(pid), signal) {
                summary.record(effect);
            }
        }
        index += 1;
    }

    summary
}

// 维护 single queue signal to pid 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_queue_signal_to_pid(pid: Pid, signal: usize) -> bool {
    let Some(user_memory_slot) = user_memory_slot_for_pid(pid.value()) else {
        return false;
    };
    let queued = SIGNAL_STATE_SLOTS[user_memory_slot]
        .queue_signal(signal)
        .is_ok();
    if queued {
        let _ = scheduler::wake_signal_waiters(pid);
    }
    queued
}

// 维护 single apply child exit signal to pid 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub(super) fn single_apply_child_exit_signal_to_pid(
    pid: Pid,
    child_slot: usize,
    exit: ExitState,
) -> Option<SignalEffect> {
    let info = child_exit_signal_info(child_slot, exit)?;
    let user_memory_slot = user_memory_slot_for_pid(pid.value())?;
    let effect = SIGNAL_STATE_SLOTS[user_memory_slot]
        .apply_signal_info(info)
        .ok()?;
    if matches!(effect, SignalEffect::Pending | SignalEffect::Handle) {
        let _ = scheduler::wake_signal_waiters(pid);
    }
    Some(effect)
}

// 维护 single signal action 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_signal_action(signal: usize) -> Result<SignalAction, SignalActionError> {
    active_signal_state_slot().action(signal)
}

// 维护 single replace signal action 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_replace_signal_action(
    signal: usize,
    action: SignalAction,
) -> Result<SignalAction, SignalActionError> {
    let previous = active_signal_state_slot().replace_action(signal, action)?;
    propagate_signal_action_to_thread_group(signal, action);
    Ok(previous)
}

// 维护 propagate signal action to thread group 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn propagate_signal_action_to_thread_group(signal: usize, action: SignalAction) {
    let current = CURRENT_PID.load(Ordering::Acquire);
    let Some(group) = thread_group_value(current) else {
        return;
    };

    if current != INIT_PID && group == INIT_PID {
        let _ = SIGNAL_STATE_SLOTS[INIT_USER_MEMORY_SLOT].replace_action(signal, action);
    }

    let mut slot = 0usize;
    while slot < CHILD_SLOT_COUNT {
        let pid = CHILD_PID[slot].load(Ordering::Acquire);
        if pid != 0 && pid != current && CHILD_THREAD_GROUP[slot].load(Ordering::Acquire) == group {
            let user_memory_slot = child_user_memory_slot(slot);
            let _ = SIGNAL_STATE_SLOTS[user_memory_slot].replace_action(signal, action);
        }
        slot += 1;
    }
}

// 维护 single signal stack 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_signal_stack() -> SignalStack {
    active_signal_state_slot().stack()
}

// 维护 single replace signal stack 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_replace_signal_stack(stack: SignalStack) -> SignalStack {
    active_signal_state_slot().replace_stack(stack)
}

// 维护 single signal mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_signal_mask() -> usize {
    active_signal_state_slot().blocked_mask()
}

// 维护 single signal pending mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_signal_pending_mask() -> usize {
    active_signal_state_slot().pending_mask()
}

// 维护 single take pending signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_take_pending_signal(mask: usize) -> Option<usize> {
    active_signal_state_slot().take_pending_signal(mask)
}

// 维护 single take pending signal info 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_take_pending_signal_info(mask: usize) -> Option<QueuedSignalInfo> {
    active_signal_state_slot().take_pending_signal_info(mask)
}

// 维护 single replace signal mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_replace_signal_mask(how: usize, mask: usize) -> Result<usize, SignalMaskError> {
    active_signal_state_slot().replace_blocked_mask(how, mask)
}

// 维护 single apply signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_apply_signal(signal: usize) -> Result<SignalEffect, SignalActionError> {
    active_signal_state_slot().apply_signal(signal)
}

// 维护 single begin signal delivery 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_begin_signal_delivery(
    require_restorer: bool,
) -> Result<Option<SignalDelivery>, SignalDeliveryError> {
    let delivery = active_signal_state_slot().begin_delivery(require_restorer)?;
    if let Some(delivery) = delivery {
        if matches!(delivery.effect(), SignalEffect::Handle)
            && delivery.action().flags() & SA_RESETHAND != 0
        {
            propagate_signal_action_to_thread_group(
                delivery.signal(),
                SignalAction::default_action(),
            );
        }
        Ok(Some(delivery))
    } else {
        Ok(None)
    }
}

// 维护 single complete signal delivery 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_complete_signal_delivery(previous_mask: usize) {
    active_signal_state_slot().complete_delivery(previous_mask);
}

// 维护 single abort signal delivery 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_abort_signal_delivery(delivery: SignalDelivery) {
    active_signal_state_slot().abort_delivery(delivery);
}

// single_wait_for_child 是 单任务运行时 的辅助函数，负责 single wait for child 相关的状态更新或结果计算。
pub fn single_wait_for_child(selector: ChildWaitSelector) -> Option<ExitState> {
    let parent_pid = CURRENT_PID.load(Ordering::Acquire);
    let slot = exited_child_slot(parent_pid, selector)?;
    let exit = child_exit_state(slot);

    clear_child_slot(slot);
    Some(exit)
}

// single_should_reap_exited_thread 是 单任务运行时 的辅助函数，负责 single should reap exited thread 相关的状态更新或结果计算。
pub fn single_should_reap_exited_thread(pid: Pid) -> bool {
    let Some(slot) = child_slot_by_pid(pid.value()) else {
        return false;
    };
    CHILD_EXITED[slot].load(Ordering::Acquire)
        && CHILD_THREAD_GROUP[slot].load(Ordering::Acquire) != pid.value()
}

// single_reap_exited_thread 是 单任务运行时 的辅助函数，负责 single reap exited thread 相关的状态更新或结果计算。
pub fn single_reap_exited_thread(pid: Pid) -> bool {
    if !single_should_reap_exited_thread(pid) {
        return false;
    }
    let Some(slot) = child_slot_by_pid(pid.value()) else {
        return false;
    };
    clear_child_slot(slot);
    true
}

// single_peek_exited_child 是 单任务运行时 的辅助函数，负责 single peek exited child 相关的状态更新或结果计算。
pub fn single_peek_exited_child(selector: ChildWaitSelector) -> Option<ExitState> {
    let parent_pid = CURRENT_PID.load(Ordering::Acquire);
    exited_child_slot(parent_pid, selector).map(child_exit_state)
}

// single_has_child 是 单任务运行时 的辅助函数，负责 single has child 相关的状态更新或结果计算。
pub fn single_has_child(selector: ChildWaitSelector) -> bool {
    let parent_pid = CURRENT_PID.load(Ordering::Acquire);
    child_slot_for_parent(parent_pid, selector).is_some()
}

// 计算或更新 single set tid address，保持页对齐、权限位和地址边界一致。
pub fn single_set_tid_address(tidptr: usize) {
    match active_child_slot() {
        Some(slot) => CHILD_CLEAR_CHILD_TID[slot].store(tidptr, Ordering::Release),
        None => CLEAR_CHILD_TID.store(tidptr, Ordering::Release),
    }
}

// single_clear_child_tid 是 单任务运行时 的辅助函数，负责 single clear child tid 相关的状态更新或结果计算。
pub fn single_clear_child_tid() -> usize {
    match active_child_slot() {
        Some(slot) => CHILD_CLEAR_CHILD_TID[slot].load(Ordering::Acquire),
        None => CLEAR_CHILD_TID.load(Ordering::Acquire),
    }
}

// single_thread_exit_futex_state 是 单任务运行时 的辅助函数，负责 single thread exit futex state 相关的状态更新或结果计算。
pub fn single_thread_exit_futex_state(pid: Pid) -> Option<(usize, usize, usize)> {
    if pid.value() == INIT_PID {
        return Some((
            CLEAR_CHILD_TID.load(Ordering::Acquire),
            ROBUST_LIST_HEAD.load(Ordering::Acquire),
            ROBUST_LIST_LEN.load(Ordering::Acquire),
        ));
    }

    let slot = child_slot_by_pid(pid.value())?;
    Some((
        CHILD_CLEAR_CHILD_TID[slot].load(Ordering::Acquire),
        CHILD_ROBUST_LIST_HEAD[slot].load(Ordering::Acquire),
        CHILD_ROBUST_LIST_LEN[slot].load(Ordering::Acquire),
    ))
}

// single_set_robust_list 是 单任务运行时 的辅助函数，负责 single set robust list 相关的状态更新或结果计算。
pub fn single_set_robust_list(head: usize, len: usize) {
    match active_child_slot() {
        Some(slot) => {
            CHILD_ROBUST_LIST_HEAD[slot].store(head, Ordering::Release);
            CHILD_ROBUST_LIST_LEN[slot].store(len, Ordering::Release);
        }
        None => {
            ROBUST_LIST_HEAD.store(head, Ordering::Release);
            ROBUST_LIST_LEN.store(len, Ordering::Release);
        }
    }
}

// single_robust_list 是 单任务运行时 的辅助函数，负责 single robust list 相关的状态更新或结果计算。
pub fn single_robust_list() -> (usize, usize) {
    match active_child_slot() {
        Some(slot) => (
            CHILD_ROBUST_LIST_HEAD[slot].load(Ordering::Acquire),
            CHILD_ROBUST_LIST_LEN[slot].load(Ordering::Acquire),
        ),
        None => (
            ROBUST_LIST_HEAD.load(Ordering::Acquire),
            ROBUST_LIST_LEN.load(Ordering::Acquire),
        ),
    }
}

// single_rseq_registration 是 单任务运行时 的辅助函数，负责 single rseq registration 相关的状态更新或结果计算。
pub fn single_rseq_registration() -> Option<RseqRegistration> {
    let (user_ptr, len, signature) = match active_child_slot() {
        Some(slot) => (
            CHILD_RSEQ_USER_PTR[slot].load(Ordering::Acquire),
            CHILD_RSEQ_LEN[slot].load(Ordering::Acquire),
            CHILD_RSEQ_SIGNATURE[slot].load(Ordering::Acquire),
        ),
        None => (
            RSEQ_USER_PTR.load(Ordering::Acquire),
            RSEQ_LEN.load(Ordering::Acquire),
            RSEQ_SIGNATURE.load(Ordering::Acquire),
        ),
    };
    if user_ptr == 0 || len == 0 {
        None
    } else {
        Some(RseqRegistration::new(user_ptr, len, signature as u32))
    }
}

// single_set_rseq_registration 是 单任务运行时 的辅助函数，负责 single set rseq registration 相关的状态更新或结果计算。
pub fn single_set_rseq_registration(registration: Option<RseqRegistration>) {
    let (user_ptr, len, signature) = match registration {
        Some(registration) => (
            registration.user_ptr(),
            registration.len(),
            registration.signature() as usize,
        ),
        None => (0, 0, 0),
    };
    match active_child_slot() {
        Some(slot) => {
            CHILD_RSEQ_USER_PTR[slot].store(user_ptr, Ordering::Release);
            CHILD_RSEQ_LEN[slot].store(len, Ordering::Release);
            CHILD_RSEQ_SIGNATURE[slot].store(signature, Ordering::Release);
        }
        None => {
            RSEQ_USER_PTR.store(user_ptr, Ordering::Release);
            RSEQ_LEN.store(len, Ordering::Release);
            RSEQ_SIGNATURE.store(signature, Ordering::Release);
        }
    }
}

// single_process_comm 是 单任务运行时 的辅助函数，负责 single process comm 相关的状态更新或结果计算。
pub fn single_process_comm() -> [u8; TASK_COMM_LEN] {
    active_prctl_state_slot().comm()
}

// single_replace_process_comm 是 单任务运行时 的辅助函数，负责 single replace process comm 相关的状态更新或结果计算。
pub fn single_replace_process_comm(comm: [u8; TASK_COMM_LEN]) {
    active_prctl_state_slot().replace_comm(comm);
}

// 维护 single parent death signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_parent_death_signal() -> usize {
    active_prctl_state_slot()
        .parent_death_signal
        .load(Ordering::Acquire)
}

// 维护 single set parent death signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn single_set_parent_death_signal(signal: usize) {
    active_prctl_state_slot()
        .parent_death_signal
        .store(signal, Ordering::Release);
}

// single_dumpable 是 单任务运行时 的辅助函数，负责 single dumpable 相关的状态更新或结果计算。
pub fn single_dumpable() -> usize {
    active_prctl_state_slot().dumpable.load(Ordering::Acquire)
}

// single_set_dumpable 是 单任务运行时 的辅助函数，负责 single set dumpable 相关的状态更新或结果计算。
pub fn single_set_dumpable(value: usize) {
    active_prctl_state_slot()
        .dumpable
        .store(value, Ordering::Release);
}

// single_no_new_privs 是 单任务运行时 的辅助函数，负责 single no new privs 相关的状态更新或结果计算。
pub fn single_no_new_privs() -> bool {
    active_prctl_state_slot()
        .no_new_privs
        .load(Ordering::Acquire)
}

// single_set_no_new_privs 是 单任务运行时 的辅助函数，负责 single set no new privs 相关的状态更新或结果计算。
pub fn single_set_no_new_privs() {
    active_prctl_state_slot()
        .no_new_privs
        .store(true, Ordering::Release);
}

// 处理 single timer slack ns 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
pub fn single_timer_slack_ns() -> usize {
    active_prctl_state_slot()
        .timer_slack_ns
        .load(Ordering::Acquire)
}

// 处理 single set timer slack ns 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
pub fn single_set_timer_slack_ns(value: usize) {
    active_prctl_state_slot().timer_slack_ns.store(
        if value == 0 {
            DEFAULT_TIMER_SLACK_NS
        } else {
            value
        },
        Ordering::Release,
    );
}
