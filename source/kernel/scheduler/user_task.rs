use super::*;

// USER_TASK_OWNER 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static USER_TASK_OWNER: [AtomicUsize; KERNEL_TASK_STACK_CAPACITY] =
    [const { AtomicUsize::new(0) }; KERNEL_TASK_STACK_CAPACITY];
// USER_TASK_PENDING 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut USER_TASK_PENDING: [Option<PendingUserEntry>; KERNEL_TASK_STACK_CAPACITY] =
    [None; KERNEL_TASK_STACK_CAPACITY];

// UserTaskSlotError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserTaskSlotError {
    InvalidPid,
    PoolFull,
    SlotNotOwned,
}

// prepare_pending_user_task_context 是 用户任务调度桥接 的辅助函数，负责 prepare pending user task context 相关的状态更新或结果计算。
pub fn prepare_pending_user_task_context(
    bsp: BspServices,
    pid: Pid,
    pending: PendingUserEntry,
    mode: BoundaryMode,
) -> UserTaskContextState {
    let slot = match match mode {
        BoundaryMode::Inspect => plan_user_task_slot(pid),
        BoundaryMode::Prepare | BoundaryMode::ApplyUnsafe => reserve_user_task_slot(pid),
    } {
        Ok(slot) => slot,
        Err(error) => {
            return UserTaskContextState::NotReady(UserTaskContextBlocker::Slot(error));
        }
    };

    let state = prepare_first_run_task_stack_context(
        bsp,
        pid,
        pending.address_space().hardware_root(),
        first_user_task_entry as *const () as usize,
        slot.index(),
        0,
        mode,
    );
    match state {
        FirstRunTaskContextState::Planned(request) => {
            release_user_task_slot_if_new(slot);
            UserTaskContextState::Planned(request)
        }
        FirstRunTaskContextState::Registered(context) => {
            commit_user_task_slot(slot, bsp, pending);
            UserTaskContextState::Registered(context)
        }
        FirstRunTaskContextState::NotReady(blocker) => {
            release_user_task_slot_if_new(slot);
            UserTaskContextState::NotReady(UserTaskContextBlocker::FirstRun(blocker))
        }
        FirstRunTaskContextState::Unsupported(unsupported) => {
            release_user_task_slot_if_new(slot);
            UserTaskContextState::Unsupported(unsupported)
        }
    }
}

// 释放 pending user task context 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
pub fn release_pending_user_task_context(pid: Pid) -> Result<(), UserTaskSlotError> {
    let slot = release_user_task_slot(pid)?;
    clear_user_task_slot_payload(slot);
    let _ = release_kernel_task_stack(pid);
    Ok(())
}

// UserTaskSlotReservation 是 用户任务调度桥接 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct UserTaskSlotReservation {
    index: usize,
    pid: Pid,
    allocated_now: bool,
}

// 集中实现 UserTaskSlotReservation 的方法，确保字段不变量只在类型内部被维护。
impl UserTaskSlotReservation {
    // 返回 index 字段或派生状态，让调用方无需直接访问内部结构。
    const fn index(self) -> usize {
        self.index
    }
}

// 校验 user task pid，提前拒绝越界、空指针或不受支持的组合。
fn validate_user_task_pid(pid: Pid) -> Result<usize, UserTaskSlotError> {
    let pid_value = pid.value();
    if pid_value == EMPTY_STACK_OWNER {
        Err(UserTaskSlotError::InvalidPid)
    } else {
        Ok(pid_value)
    }
}

// 为 user task slot 预留资源，容量不足时不修改已有状态。
fn reserve_user_task_slot(pid: Pid) -> Result<UserTaskSlotReservation, UserTaskSlotError> {
    let pid_value = validate_user_task_pid(pid)?;
    if let Some(index) = find_user_task_slot_for_pid(pid_value) {
        return Ok(UserTaskSlotReservation {
            index,
            pid,
            allocated_now: false,
        });
    }

    let mut index = 0usize;
    while index < KERNEL_TASK_STACK_CAPACITY {
        match USER_TASK_OWNER[index].compare_exchange(
            EMPTY_STACK_OWNER,
            pid_value,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                clear_user_task_slot_payload(index);
                return Ok(UserTaskSlotReservation {
                    index,
                    pid,
                    allocated_now: true,
                });
            }
            Err(owner) if owner == pid_value => {
                return Ok(UserTaskSlotReservation {
                    index,
                    pid,
                    allocated_now: false,
                });
            }
            Err(_) => {}
        }
        index += 1;
    }
    Err(UserTaskSlotError::PoolFull)
}

// plan_user_task_slot 是 用户任务调度桥接 的辅助函数，负责 plan user task slot 相关的状态更新或结果计算。
fn plan_user_task_slot(pid: Pid) -> Result<UserTaskSlotReservation, UserTaskSlotError> {
    let pid_value = validate_user_task_pid(pid)?;
    if let Some(index) = find_user_task_slot_for_pid(pid_value) {
        return Ok(UserTaskSlotReservation {
            index,
            pid,
            allocated_now: false,
        });
    }

    let mut index = 0usize;
    while index < KERNEL_TASK_STACK_CAPACITY {
        if USER_TASK_OWNER[index].load(Ordering::Acquire) == EMPTY_STACK_OWNER {
            return Ok(UserTaskSlotReservation {
                index,
                pid,
                allocated_now: false,
            });
        }
        index += 1;
    }
    Err(UserTaskSlotError::PoolFull)
}

// commit_user_task_slot 是 用户任务调度桥接 的辅助函数，负责 commit user task slot 相关的状态更新或结果计算。
fn commit_user_task_slot(
    slot: UserTaskSlotReservation,
    bsp: BspServices,
    pending: PendingUserEntry,
) {
    if slot.allocated_now {
        USER_TASK_OWNER[slot.index()].store(slot.pid.value(), Ordering::Release);
    }
    unsafe {
        core::ptr::addr_of_mut!(USER_TASK_BSP)
            .cast::<Option<BspServices>>()
            .add(slot.index())
            .write(Some(bsp));
        core::ptr::addr_of_mut!(USER_TASK_PENDING)
            .cast::<Option<PendingUserEntry>>()
            .add(slot.index())
            .write(Some(pending));
    }
}

// 释放 user task slot 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn release_user_task_slot(pid: Pid) -> Result<usize, UserTaskSlotError> {
    let pid_value = validate_user_task_pid(pid)?;
    let index = find_user_task_slot_for_pid(pid_value).ok_or(UserTaskSlotError::SlotNotOwned)?;
    USER_TASK_OWNER[index]
        .compare_exchange(
            pid_value,
            EMPTY_STACK_OWNER,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .map_err(|_| UserTaskSlotError::SlotNotOwned)?;
    Ok(index)
}

// 释放 user task slot if new 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn release_user_task_slot_if_new(slot: UserTaskSlotReservation) {
    if slot.allocated_now {
        let _ = release_user_task_slot(slot.pid);
        clear_user_task_slot_payload(slot.index());
    }
}

// clear_user_task_slot_payload 是 用户任务调度桥接 的辅助函数，负责 clear user task slot payload 相关的状态更新或结果计算。
fn clear_user_task_slot_payload(index: usize) {
    unsafe {
        core::ptr::addr_of_mut!(USER_TASK_BSP)
            .cast::<Option<BspServices>>()
            .add(index)
            .write(None);
        core::ptr::addr_of_mut!(USER_TASK_PENDING)
            .cast::<Option<PendingUserEntry>>()
            .add(index)
            .write(None);
    }
}

// 把 user task slot for pid 中的外部标识解析成 用户任务调度桥接 可以操作的内部对象。
fn find_user_task_slot_for_pid(pid_value: usize) -> Option<usize> {
    let mut index = 0usize;
    while index < KERNEL_TASK_STACK_CAPACITY {
        if USER_TASK_OWNER[index].load(Ordering::Acquire) == pid_value {
            return Some(index);
        }
        index += 1;
    }
    None
}

// UserTaskEntryPayload 是 用户任务调度桥接 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct UserTaskEntryPayload {
    bsp: BspServices,
    pending: PendingUserEntry,
    pid: Pid,
}

// first_user_task_entry 是 用户任务调度桥接 的辅助函数，负责 first user task entry 相关的状态更新或结果计算。
extern "C" fn first_user_task_entry(slot: usize, _unused: usize) -> ! {
    match user_task_entry_payload(slot) {
        Some(payload) => {
            let stack = match kernel_task_stack(payload.pid) {
                Ok(stack) => stack,
                Err(_) => payload.bsp.fatal(FatalReason::Trap),
            };
            let request = match UserEntryTrapStackRequest::new(payload.pending, stack.stack_end()) {
                Ok(request) => request,
                Err(_) => payload.bsp.fatal(FatalReason::Trap),
            };
            match payload
                .bsp
                .enter_user_with_trap_stack(request, BoundaryMode::ApplyUnsafe)
            {
                UserEntryTrapStackState::Planned(_) | UserEntryTrapStackState::Prepared(_) => {
                    payload.bsp.fatal(FatalReason::Trap)
                }
                UserEntryTrapStackState::Unsupported(_) => payload.bsp.fatal(FatalReason::Trap),
            }
        }
        None => loop {
            core::hint::spin_loop();
        },
    }
}

// user_task_entry_payload 是 用户任务调度桥接 的辅助函数，负责 user task entry payload 相关的状态更新或结果计算。
fn user_task_entry_payload(slot: usize) -> Option<UserTaskEntryPayload> {
    if slot >= KERNEL_TASK_STACK_CAPACITY {
        return None;
    }
    let owner = USER_TASK_OWNER[slot].load(Ordering::Acquire);
    if owner == EMPTY_STACK_OWNER {
        return None;
    }
    let bsp = unsafe {
        core::ptr::addr_of!(USER_TASK_BSP)
            .cast::<Option<BspServices>>()
            .add(slot)
            .read()
    }?;
    let pending = unsafe {
        core::ptr::addr_of!(USER_TASK_PENDING)
            .cast::<Option<PendingUserEntry>>()
            .add(slot)
            .read()
    }?;
    Some(UserTaskEntryPayload {
        bsp,
        pending,
        pid: Pid::new(owner),
    })
}
