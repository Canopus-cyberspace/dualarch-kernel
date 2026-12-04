use super::*;

// sys_sched_yield 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sched_yield(current_pid: Pid) -> SyscallOutcome {
    SyscallOutcome::Yield(current_pid)
}

// sys_futex 负责把用户地址上的同步值接入等待或唤醒路径。
pub(super) fn sys_futex<R: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> SyscallOutcome {
    let user_addr = frame.arg(0);
    if !is_valid_futex_user_addr(user_addr) {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    let command = frame.arg(1) & FUTEX_CMD_MASK;
    let realtime_clock = frame.arg(1) & FUTEX_CLOCK_REALTIME != 0;
    if realtime_clock && !matches!(command, FUTEX_WAIT | FUTEX_WAIT_BITSET) {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }

    match command {
        FUTEX_WAIT => sys_futex_wait(
            frame,
            memory,
            current_pid,
            user_addr,
            FUTEX_BITSET_MATCH_ANY,
            false,
            realtime_clock,
        ),
        FUTEX_WAKE => sys_futex_wake_bitset(frame, current_pid, user_addr, FUTEX_BITSET_MATCH_ANY),
        FUTEX_REQUEUE => sys_futex_requeue(frame, memory, current_pid, user_addr, false),
        FUTEX_CMP_REQUEUE => sys_futex_requeue(frame, memory, current_pid, user_addr, true),
        FUTEX_WAKE_OP => sys_futex_wake_op(frame, memory, current_pid, user_addr),
        FUTEX_WAIT_BITSET => match futex_bitset_arg(frame) {
            Ok(bitset) => sys_futex_wait(
                frame,
                memory,
                current_pid,
                user_addr,
                bitset,
                true,
                realtime_clock,
            ),
            Err(error) => SyscallOutcome::Return(error.errno()),
        },
        FUTEX_WAKE_BITSET => match futex_bitset_arg(frame) {
            Ok(bitset) => sys_futex_wake_bitset(frame, current_pid, user_addr, bitset),
            Err(error) => SyscallOutcome::Return(error.errno()),
        },
        _ => SyscallOutcome::Return(SyscallError::Unsupported.errno()),
    }
}

// sys_futex_wait 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_futex_wait<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
    user_addr: usize,
    futex_bitset: usize,
    absolute_timeout: bool,
    realtime_clock: bool,
) -> SyscallOutcome {
    let observed = match read_user_u32(memory, user_addr) {
        Ok(value) => value,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    if observed != frame.arg(2) as u32 {
        return SyscallOutcome::Return(SyscallError::WouldBlock.errno());
    }

    let wake_micros = match futex_wait_timeout_wake_micros(
        memory,
        current_pid,
        frame.arg(3),
        absolute_timeout,
        realtime_clock,
    ) {
        Ok(wake_micros) => wake_micros,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };

    SyscallOutcome::Blocked(SyscallBlock::futex_wait(
        current_pid,
        user_addr,
        futex_bitset,
        wake_micros,
    ))
}

// complete_futex_wait_after_wait 是 系统调用兼容层 的辅助函数，负责 complete futex wait after wait 相关的状态更新或结果计算。
pub fn complete_futex_wait_after_wait(pid: Pid, wake_micros: usize) -> Result<isize, SyscallError> {
    let reason = scheduler::take_task_wake_reason(pid).map_err(map_scheduler_error)?;
    let timed_out = wake_micros != 0
        && (matches!(reason, scheduler::SchedulerWakeReason::Timeout)
            || (matches!(reason, scheduler::SchedulerWakeReason::None)
                && current_monotonic_micros() >= wake_micros));
    if matches!(reason, scheduler::SchedulerWakeReason::Signal) {
        Ok(SyscallError::Interrupted.errno())
    } else if timed_out {
        Ok(SyscallError::TimedOut.errno())
    } else {
        Ok(0)
    }
}

// sys_futex_wake_bitset 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_futex_wake_bitset(
    frame: SyscallFrame,
    current_pid: Pid,
    user_addr: usize,
    bitset: usize,
) -> SyscallOutcome {
    let max_wake = frame.arg(2);
    if max_wake == 0 {
        return SyscallOutcome::Return(0);
    }
    let woken = scheduler::wake_futex_waiters_bitset(user_addr, max_wake, bitset).woken() as isize;
    if woken > 0 {
        SyscallOutcome::Reschedule {
            pid: current_pid,
            value: woken,
        }
    } else {
        SyscallOutcome::Return(0)
    }
}

// sys_futex_wake_op 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_futex_wake_op<M: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &M,
    current_pid: Pid,
    user_addr: usize,
) -> SyscallOutcome {
    let op_addr = frame.arg(4);
    if !is_valid_futex_user_addr(op_addr) {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }

    let max_wake = frame.arg(2);
    let max_wake_op = frame.arg(3);
    let op = match FutexWakeOp::decode(frame.arg(5)) {
        Ok(op) => op,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let old_value = match read_user_u32(memory, op_addr) {
        Ok(value) => value,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    let next_value = match op.apply(old_value) {
        Ok(value) => value,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    if write_user_u32(memory, op_addr, next_value).is_err() {
        return SyscallOutcome::Return(SyscallError::Fault.errno());
    }

    let mut woken =
        scheduler::wake_futex_waiters_bitset(user_addr, max_wake, FUTEX_BITSET_MATCH_ANY).woken();
    if op.compare(old_value) {
        woken += scheduler::wake_futex_waiters_bitset(op_addr, max_wake_op, FUTEX_BITSET_MATCH_ANY)
            .woken();
    }

    if woken > 0 {
        SyscallOutcome::Reschedule {
            pid: current_pid,
            value: woken as isize,
        }
    } else {
        SyscallOutcome::Return(0)
    }
}

// sys_futex_requeue 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_futex_requeue<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
    user_addr: usize,
    compare: bool,
) -> SyscallOutcome {
    let requeue_addr = frame.arg(4);
    if !is_valid_futex_user_addr(requeue_addr) || requeue_addr == user_addr {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }

    if compare {
        let observed = match read_user_u32(memory, user_addr) {
            Ok(value) => value,
            Err(error) => return SyscallOutcome::Return(error.errno()),
        };
        if observed != frame.arg(5) as u32 {
            return SyscallOutcome::Return(SyscallError::WouldBlock.errno());
        }
    }

    let max_wake = frame.arg(2);
    let max_requeue = frame.arg(3);
    let summary = scheduler::requeue_futex_waiters(user_addr, requeue_addr, max_wake, max_requeue);
    let affected = summary.affected() as isize;
    if summary.woken() > 0 {
        SyscallOutcome::Reschedule {
            pid: current_pid,
            value: affected,
        }
    } else {
        SyscallOutcome::Return(affected)
    }
}

// futex_bitset_arg 是 系统调用兼容层 的辅助函数，负责 futex bitset arg 相关的状态更新或结果计算。
fn futex_bitset_arg(frame: SyscallFrame) -> Result<usize, SyscallError> {
    let bitset = frame.arg(5) as u32 as usize;
    if bitset == 0 {
        Err(SyscallError::Invalid)
    } else {
        Ok(bitset)
    }
}

// FutexWakeOp 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FutexWakeOp {
    op: usize,
    shift_oparg: bool,
    oparg: i32,
    cmp: usize,
    cmparg: i32,
}

// 集中实现 FutexWakeOp 的方法，确保字段不变量只在类型内部被维护。
impl FutexWakeOp {
    // 把 decode 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
    fn decode(encoded: usize) -> Result<Self, SyscallError> {
        let raw_op = (encoded >> 28) & 0xf;
        let op = raw_op & !FUTEX_OP_OPARG_SHIFT;
        if !matches!(
            op,
            FUTEX_OP_SET | FUTEX_OP_ADD | FUTEX_OP_OR | FUTEX_OP_ANDN | FUTEX_OP_XOR
        ) {
            return Err(SyscallError::Invalid);
        }

        let cmp = (encoded >> 24) & 0xf;
        if !matches!(
            cmp,
            FUTEX_OP_CMP_EQ
                | FUTEX_OP_CMP_NE
                | FUTEX_OP_CMP_LT
                | FUTEX_OP_CMP_LE
                | FUTEX_OP_CMP_GT
                | FUTEX_OP_CMP_GE
        ) {
            return Err(SyscallError::Invalid);
        }

        Ok(Self {
            op,
            shift_oparg: raw_op & FUTEX_OP_OPARG_SHIFT != 0,
            oparg: sign_extend_12((encoded >> 12) & 0xfff),
            cmp,
            cmparg: sign_extend_12(encoded & 0xfff),
        })
    }

    // apply 是 系统调用兼容层 的辅助函数，负责 apply 相关的状态更新或结果计算。
    fn apply(self, old_value: u32) -> Result<u32, SyscallError> {
        let oparg = if self.shift_oparg {
            if self.oparg < 0 || self.oparg >= u32::BITS as i32 {
                return Err(SyscallError::Invalid);
            }
            1u32 << (self.oparg as u32)
        } else {
            self.oparg as u32
        };

        Ok(match self.op {
            FUTEX_OP_SET => oparg,
            FUTEX_OP_ADD => old_value.wrapping_add(oparg),
            FUTEX_OP_OR => old_value | oparg,
            FUTEX_OP_ANDN => old_value & !oparg,
            FUTEX_OP_XOR => old_value ^ oparg,
            _ => return Err(SyscallError::Invalid),
        })
    }

    // compare 是 系统调用兼容层 的辅助函数，负责 compare 相关的状态更新或结果计算。
    fn compare(self, old_value: u32) -> bool {
        let old = old_value as i32;
        match self.cmp {
            FUTEX_OP_CMP_EQ => old == self.cmparg,
            FUTEX_OP_CMP_NE => old != self.cmparg,
            FUTEX_OP_CMP_LT => old < self.cmparg,
            FUTEX_OP_CMP_LE => old <= self.cmparg,
            FUTEX_OP_CMP_GT => old > self.cmparg,
            FUTEX_OP_CMP_GE => old >= self.cmparg,
            _ => false,
        }
    }
}

// sign_extend_12 是 系统调用兼容层 的辅助函数，负责 sign extend 12 相关的状态更新或结果计算。
const fn sign_extend_12(value: usize) -> i32 {
    let raw = (value & 0xfff) as i32;
    if raw & 0x800 != 0 {
        raw | !0xfff
    } else {
        raw
    }
}

// futex_wait_timeout_wake_micros 是 系统调用兼容层 的辅助函数，负责 futex wait timeout wake micros 相关的状态更新或结果计算。
fn futex_wait_timeout_wake_micros<R: UserMemoryReader>(
    memory: &R,
    current_pid: Pid,
    timeout: usize,
    absolute_timeout: bool,
    realtime_clock: bool,
) -> Result<usize, SyscallError> {
    if timeout == 0 {
        return Ok(0);
    }

    let duration = read_sleep_duration(memory, timeout)?;
    let now = current_monotonic_micros();
    let duration_micros = duration.ceil_micros().map_err(|_| SyscallError::Invalid)?;
    if absolute_timeout {
        let now_clock = if realtime_clock {
            current_time_value()
                .total_micros()
                .ok_or(SyscallError::Invalid)?
        } else {
            now
        };
        if duration_micros <= now_clock {
            return Err(SyscallError::TimedOut);
        }
        return scheduler::prepare_sleep(current_pid, now, duration_micros - now_clock)
            .map(|request| request.wake_micros())
            .map_err(map_scheduler_error);
    }
    if duration.is_zero() {
        return Err(SyscallError::TimedOut);
    }
    scheduler::prepare_sleep(current_pid, now, duration_micros)
        .map(|request| request.wake_micros())
        .map_err(map_scheduler_error)
}

// 判断 is valid futex user addr 是否成立，让调用方在产生副作用前先做条件分支。
const fn is_valid_futex_user_addr(user_addr: usize) -> bool {
    user_addr != 0 && user_addr % FUTEX_WORD_SIZE == 0
}

// 将 scheduler error 映射为调用方需要的错误码或状态。
pub(super) const fn map_scheduler_error(error: SchedulerError) -> SyscallError {
    match error {
        SchedulerError::AddressSpaceRootInvalid
        | SchedulerError::DeadlineOverflow
        | SchedulerError::InvalidDeadline
        | SchedulerError::KernelStackMissing
        | SchedulerError::KernelStackUnaligned
        | SchedulerError::SavedStackPointerSlotMissing
        | SchedulerError::SavedStackPointerSlotUnaligned => SyscallError::Invalid,
        SchedulerError::InvalidPid | SchedulerError::NotRegistered => SyscallError::NoProcess,
        SchedulerError::QueueFull => SyscallError::NoMemory,
        SchedulerError::NotRunning
        | SchedulerError::SameKernelStack
        | SchedulerError::SameSavedStackPointerSlot
        | SchedulerError::SameTask
        | SchedulerError::TaskContextMissing
        | SchedulerError::TaskExists
        | SchedulerError::TaskNotPrepared
        | SchedulerError::TaskPrepared
        | SchedulerError::TaskSleeping
        | SchedulerError::TaskWaiting => SyscallError::NotSupported,
    }
}

// sys_sched_setaffinity 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sched_setaffinity<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> isize {
    let target_pid = frame.arg(0);
    let mask_len = frame.arg(1);
    let user_mask = frame.arg(2);
    if target_pid != 0 && target_pid != current_pid.value() {
        return SyscallError::NoProcess.errno();
    }
    if user_mask == 0 {
        return SyscallError::Fault.errno();
    }
    if mask_len < CPU_AFFINITY_MASK_BYTES {
        return SyscallError::Invalid.errno();
    }

    let mut raw = [0u8; CPU_AFFINITY_MASK_BYTES];
    if copy_from_user(memory, user_mask, &mut raw).is_err() {
        return SyscallError::Fault.errno();
    }
    let mask = usize::from_le_bytes(raw);
    if mask & SINGLE_CPU_AFFINITY_MASK == 0 {
        return SyscallError::Invalid.errno();
    }

    0
}

// sys_sched_getaffinity 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sched_getaffinity<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    current_pid: Pid,
) -> isize {
    let target_pid = frame.arg(0);
    let mask_len = frame.arg(1);
    let user_mask = frame.arg(2);
    if target_pid != 0 && target_pid != current_pid.value() {
        return SyscallError::NoProcess.errno();
    }
    if user_mask == 0 {
        return SyscallError::Fault.errno();
    }
    if mask_len < CPU_AFFINITY_MASK_BYTES {
        return SyscallError::Invalid.errno();
    }

    let raw = SINGLE_CPU_AFFINITY_MASK.to_le_bytes();
    if copy_to_user(memory, user_mask, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        CPU_AFFINITY_MASK_BYTES as isize
    }
}

// sys_sched_setparam 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sched_setparam<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> isize {
    if let Err(error) = scheduler_target(frame.arg(0), current_pid) {
        return error.errno();
    }
    match read_user_i32(memory, frame.arg(1)) {
        Ok(0) => 0,
        Ok(_) => SyscallError::Invalid.errno(),
        Err(error) => error.errno(),
    }
}

// sys_sched_setscheduler 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sched_setscheduler<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> isize {
    if let Err(error) = scheduler_target(frame.arg(0), current_pid) {
        return error.errno();
    }
    let policy = frame.arg(1) & !SCHED_RESET_ON_FORK;
    if !is_known_sched_policy(policy) {
        return SyscallError::Invalid.errno();
    }
    if policy != SCHED_OTHER {
        return SyscallError::NotSupported.errno();
    }
    match read_user_i32(memory, frame.arg(2)) {
        Ok(0) => 0,
        Ok(_) => SyscallError::Invalid.errno(),
        Err(error) => error.errno(),
    }
}

// sys_sched_getscheduler 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sched_getscheduler(frame: SyscallFrame, current_pid: Pid) -> isize {
    match scheduler_target(frame.arg(0), current_pid) {
        Ok(_) => SCHED_OTHER as isize,
        Err(error) => error.errno(),
    }
}

// sys_sched_getparam 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sched_getparam<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    current_pid: Pid,
) -> isize {
    if let Err(error) = scheduler_target(frame.arg(0), current_pid) {
        return error.errno();
    }
    if write_user_i32(memory, frame.arg(1), 0).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// sys_sched_get_priority_limit 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sched_get_priority_limit(frame: SyscallFrame, maximum: bool) -> isize {
    match frame.arg(0) {
        SCHED_OTHER | SCHED_BATCH | SCHED_IDLE | SCHED_DEADLINE => 0,
        SCHED_FIFO | SCHED_RR if maximum => 99,
        SCHED_FIFO | SCHED_RR => 1,
        _ => SyscallError::Invalid.errno(),
    }
}

// 判断 is known sched policy 是否成立，让调用方在产生副作用前先做条件分支。
const fn is_known_sched_policy(policy: usize) -> bool {
    matches!(
        policy,
        SCHED_OTHER | SCHED_FIFO | SCHED_RR | SCHED_BATCH | SCHED_IDLE | SCHED_DEADLINE
    )
}

// sys_sched_rr_get_interval 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sched_rr_get_interval<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    current_pid: Pid,
) -> isize {
    if let Err(error) = scheduler_target(frame.arg(0), current_pid) {
        return error.errno();
    }
    let interval = frame.arg(1);
    if interval == 0 {
        return SyscallError::Fault.errno();
    }
    let period_micros = scheduler::DEFAULT_TASK_PERIOD_MICROS;
    let seconds = period_micros / 1_000_000;
    let nanos = (period_micros % 1_000_000) * 1000;
    let mut raw = [0u8; 16];
    raw[..8].copy_from_slice(&seconds.to_le_bytes());
    raw[8..].copy_from_slice(&nanos.to_le_bytes());
    if copy_to_user(memory, interval, &raw).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// SCHED_ATTR_SIZE_VER0 固定长度或数量边界，相关检查统一引用这个约束。
const SCHED_ATTR_SIZE_VER0: usize = 48;
// SCHED_ATTR_SIZE_VER1 固定长度或数量边界，相关检查统一引用这个约束。
const SCHED_ATTR_SIZE_VER1: usize = 56;
// SCHED_ATTR_UTIL_MIN_OFFSET 固定长度或数量边界，相关检查统一引用这个约束。
const SCHED_ATTR_UTIL_MIN_OFFSET: usize = 48;
// SCHED_ATTR_UTIL_MAX_OFFSET 固定长度或数量边界，相关检查统一引用这个约束。
const SCHED_ATTR_UTIL_MAX_OFFSET: usize = 52;
// SCHED_CAPACITY_SCALE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SCHED_CAPACITY_SCALE: u32 = 1024;

// sys_sched_setattr 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sched_setattr<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
    current_pid: Pid,
) -> isize {
    if frame.arg(2) != 0 {
        return SyscallError::Invalid.errno();
    }
    let target = match scheduler_target(frame.arg(0), current_pid) {
        Ok(target) => target,
        Err(error) => return error.errno(),
    };
    let attr_ptr = frame.arg(1);
    if attr_ptr == 0 {
        return SyscallError::Invalid.errno();
    }

    let attr = match read_sched_attr(memory, attr_ptr) {
        Ok(attr) => attr,
        Err(error) => return error.errno(),
    };
    if !is_known_sched_policy(attr.policy as usize)
        || attr.flags != 0
        || attr.priority != 0
        || attr.nice < -20
        || attr.nice > 19
    {
        return SyscallError::Invalid.errno();
    }
    if attr.size >= SCHED_ATTR_SIZE_VER1
        && (attr.util_min != 0 || (attr.util_max != 0 && attr.util_max != SCHED_CAPACITY_SCALE))
    {
        return SyscallError::Invalid.errno();
    }

    let now = current_monotonic_micros();
    let scheduler_result = match attr.policy as usize {
        SCHED_OTHER => {
            if attr.runtime != 0 || attr.deadline != 0 || attr.period != 0 {
                return SyscallError::Invalid.errno();
            }
            if let Err(error) = single_set_priority(target, attr.nice) {
                return map_process_control_error(error).errno();
            }
            scheduler::configure_normal_task(target, now)
        }
        SCHED_DEADLINE => {
            if credentials_for_process(current_pid.value()).effective_uid() != 0 || attr.nice != 0 {
                return SyscallError::OperationNotPermitted.errno();
            }
            let runtime = match nanos_to_scheduler_micros(attr.runtime) {
                Ok(value) => value,
                Err(error) => return error.errno(),
            };
            let deadline = match nanos_to_scheduler_micros(attr.deadline) {
                Ok(value) => value,
                Err(error) => return error.errno(),
            };
            let period = match nanos_to_scheduler_micros(attr.period) {
                Ok(value) => value,
                Err(error) => return error.errno(),
            };
            let result = scheduler::configure_deadline_task(target, now, runtime, deadline, period);
            if result.is_ok() {
                let _ = single_set_priority(target, 0);
            }
            result
        }
        _ => return SyscallError::NotSupported.errno(),
    };
    match scheduler_result {
        Ok(()) => 0,
        Err(error) => map_scheduler_error(error).errno(),
    }
}

// sys_sched_getattr 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sched_getattr<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    current_pid: Pid,
) -> isize {
    if frame.arg(3) != 0 || frame.arg(2) < SCHED_ATTR_SIZE_VER0 {
        return SyscallError::Invalid.errno();
    }
    let target = match scheduler_target(frame.arg(0), current_pid) {
        Ok(target) => target,
        Err(error) => return error.errno(),
    };
    let attr_ptr = frame.arg(1);
    if attr_ptr == 0 {
        return SyscallError::Invalid.errno();
    }
    let nice = match single_priority(target) {
        Ok(nice) => nice,
        Err(error) => return map_process_control_error(error).errno(),
    };
    let parameters = match scheduler::task_scheduling_parameters(target) {
        Ok(parameters) => parameters,
        Err(error) => return map_scheduler_error(error).errno(),
    };

    let mut raw = [0u8; SCHED_ATTR_SIZE_VER1];
    raw[..4].copy_from_slice(&(SCHED_ATTR_SIZE_VER1 as u32).to_le_bytes());
    let policy = match parameters.policy() {
        scheduler::SchedulerPolicy::Normal => SCHED_OTHER as u32,
        scheduler::SchedulerPolicy::Deadline => SCHED_DEADLINE as u32,
    };
    raw[4..8].copy_from_slice(&policy.to_le_bytes());
    raw[16..20].copy_from_slice(&nice.to_le_bytes());
    if parameters.policy() == scheduler::SchedulerPolicy::Deadline {
        raw[24..32]
            .copy_from_slice(&scheduler_micros_to_nanos(parameters.runtime_micros()).to_le_bytes());
        raw[32..40].copy_from_slice(
            &scheduler_micros_to_nanos(parameters.relative_deadline_micros()).to_le_bytes(),
        );
        raw[40..48]
            .copy_from_slice(&scheduler_micros_to_nanos(parameters.period_micros()).to_le_bytes());
    }
    raw[SCHED_ATTR_UTIL_MAX_OFFSET..SCHED_ATTR_SIZE_VER1]
        .copy_from_slice(&SCHED_CAPACITY_SCALE.to_le_bytes());
    let copy_len = frame.arg(2).min(raw.len());
    if copy_to_user(memory, attr_ptr, &raw[..copy_len]).is_err() {
        SyscallError::Fault.errno()
    } else {
        0
    }
}

// nanos_to_scheduler_micros 是 系统调用兼容层 的辅助函数，负责 nanos to scheduler micros 相关的状态更新或结果计算。
fn nanos_to_scheduler_micros(nanos: u64) -> Result<usize, SyscallError> {
    if nanos == 0 {
        return Err(SyscallError::Invalid);
    }
    let rounded = nanos.checked_add(999).ok_or(SyscallError::Overflow)? / 1000;
    usize::try_from(rounded).map_err(|_| SyscallError::Overflow)
}

// scheduler_micros_to_nanos 是 系统调用兼容层 的辅助函数，负责 scheduler micros to nanos 相关的状态更新或结果计算。
fn scheduler_micros_to_nanos(micros: usize) -> u64 {
    (micros as u64).saturating_mul(1000)
}

// LinuxSchedAttr 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct LinuxSchedAttr {
    size: usize,
    policy: u32,
    flags: u64,
    nice: i32,
    priority: u32,
    runtime: u64,
    deadline: u64,
    period: u64,
    util_min: u32,
    util_max: u32,
}

// 读取 sched attr，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_sched_attr<R: UserMemoryReader>(
    memory: &R,
    attr_ptr: usize,
) -> Result<LinuxSchedAttr, SyscallError> {
    let size = read_user_u32(memory, attr_ptr)? as usize;
    if size < SCHED_ATTR_SIZE_VER0 || size > PAGE_SIZE {
        return Err(SyscallError::MessageTooLong);
    }

    let mut raw = [0u8; SCHED_ATTR_SIZE_VER1];
    let known_len = size.min(raw.len());
    copy_from_user(memory, attr_ptr, &mut raw[..known_len]).map_err(|_| SyscallError::Fault)?;
    if size > raw.len() {
        reject_nonzero_sched_attr_tail(memory, attr_ptr + raw.len(), size - raw.len())?;
    }

    Ok(LinuxSchedAttr {
        size,
        policy: u32::from_le_bytes(raw[4..8].try_into().unwrap_or([0; 4])),
        flags: u64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8])),
        nice: i32::from_le_bytes(raw[16..20].try_into().unwrap_or([0; 4])),
        priority: u32::from_le_bytes(raw[20..24].try_into().unwrap_or([0; 4])),
        runtime: u64::from_le_bytes(raw[24..32].try_into().unwrap_or([0; 8])),
        deadline: u64::from_le_bytes(raw[32..40].try_into().unwrap_or([0; 8])),
        period: u64::from_le_bytes(raw[40..48].try_into().unwrap_or([0; 8])),
        util_min: if size >= SCHED_ATTR_SIZE_VER1 {
            u32::from_le_bytes(
                raw[SCHED_ATTR_UTIL_MIN_OFFSET..SCHED_ATTR_UTIL_MAX_OFFSET]
                    .try_into()
                    .unwrap_or([0; 4]),
            )
        } else {
            0
        },
        util_max: if size >= SCHED_ATTR_SIZE_VER1 {
            u32::from_le_bytes(
                raw[SCHED_ATTR_UTIL_MAX_OFFSET..SCHED_ATTR_SIZE_VER1]
                    .try_into()
                    .unwrap_or([0; 4]),
            )
        } else {
            0
        },
    })
}

// reject_nonzero_sched_attr_tail 是 系统调用兼容层 的辅助函数，负责 reject nonzero sched attr tail 相关的状态更新或结果计算。
fn reject_nonzero_sched_attr_tail<R: UserMemoryReader>(
    memory: &R,
    mut address: usize,
    mut len: usize,
) -> Result<(), SyscallError> {
    let mut chunk = [0u8; 64];
    while len != 0 {
        let read_len = len.min(chunk.len());
        copy_from_user(memory, address, &mut chunk[..read_len]).map_err(|_| SyscallError::Fault)?;
        if chunk[..read_len].iter().any(|byte| *byte != 0) {
            return Err(SyscallError::MessageTooLong);
        }
        address = address.checked_add(read_len).ok_or(SyscallError::Fault)?;
        len -= read_len;
    }
    Ok(())
}

// scheduler_target 是 系统调用兼容层 的辅助函数，负责 scheduler target 相关的状态更新或结果计算。
fn scheduler_target(raw_pid: usize, current_pid: Pid) -> Result<Pid, SyscallError> {
    let target = pid_arg_or_current(raw_pid, current_pid)?;
    single_priority(target)
        .map(|_| target)
        .map_err(map_process_control_error)
}

// sys_getcpu 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getcpu<W: UserMemoryWriter>(frame: SyscallFrame, memory: &W) -> isize {
    let cpu = frame.arg(0);
    let node = frame.arg(1);
    if cpu != 0 && write_user_u32(memory, cpu, 0).is_err() {
        return SyscallError::Fault.errno();
    }
    if node != 0 && write_user_u32(memory, node, 0).is_err() {
        return SyscallError::Fault.errno();
    }
    0
}
