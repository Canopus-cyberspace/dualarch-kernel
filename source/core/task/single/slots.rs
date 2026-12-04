use super::*;
use crate::core::mm::PAGE_SIZE;
use crate::core::task::process::process_resource_limit;
use crate::core::task::signal::{first_signal_in_mask, sanitize_signal_mask, SA_RESETHAND};

macro_rules! default_resource_limit_current_slots {
    () => {
        [
            AtomicUsize::new(process_resource_limit(ResourceLimitKind::CpuTime).current() as usize),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::FileSize).current() as usize,
            ),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::DataSize).current() as usize,
            ),
            AtomicUsize::new(process_resource_limit(ResourceLimitKind::Stack).current() as usize),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::CoreFile).current() as usize,
            ),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::ResidentSet).current() as usize,
            ),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::ProcessCount).current() as usize,
            ),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::OpenFiles).current() as usize,
            ),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::MemoryLock).current() as usize,
            ),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::AddressSpace).current() as usize,
            ),
            AtomicUsize::new(process_resource_limit(ResourceLimitKind::Locks).current() as usize),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::PendingSignals).current() as usize,
            ),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::MessageQueueBytes).current() as usize,
            ),
            AtomicUsize::new(process_resource_limit(ResourceLimitKind::Nice).current() as usize),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::RealtimePriority).current() as usize,
            ),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::RealtimeTimeout).current() as usize,
            ),
        ]
    };
}

macro_rules! default_resource_limit_maximum_slots {
    () => {
        [
            AtomicUsize::new(process_resource_limit(ResourceLimitKind::CpuTime).maximum() as usize),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::FileSize).maximum() as usize,
            ),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::DataSize).maximum() as usize,
            ),
            AtomicUsize::new(process_resource_limit(ResourceLimitKind::Stack).maximum() as usize),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::CoreFile).maximum() as usize,
            ),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::ResidentSet).maximum() as usize,
            ),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::ProcessCount).maximum() as usize,
            ),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::OpenFiles).maximum() as usize,
            ),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::MemoryLock).maximum() as usize,
            ),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::AddressSpace).maximum() as usize,
            ),
            AtomicUsize::new(process_resource_limit(ResourceLimitKind::Locks).maximum() as usize),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::PendingSignals).maximum() as usize,
            ),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::MessageQueueBytes).maximum() as usize,
            ),
            AtomicUsize::new(process_resource_limit(ResourceLimitKind::Nice).maximum() as usize),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::RealtimePriority).maximum() as usize,
            ),
            AtomicUsize::new(
                process_resource_limit(ResourceLimitKind::RealtimeTimeout).maximum() as usize,
            ),
        ]
    };
}

// UserMemorySlot 是 单任务运行时 的状态载体，字段组合表达需要一起维护的不变量。
pub(super) struct UserMemorySlot {
    pub(super) heap_base: AtomicUsize,
    pub(super) program_break: AtomicUsize,
    pub(super) mmap_cursor: AtomicUsize,
    pub(super) vma_lookup_hint: AtomicU8,
    pub(super) vma_start: [AtomicUsize; VMA_SLOT_COUNT],
    pub(super) vma_end: [AtomicUsize; VMA_SLOT_COUNT],
    pub(super) vma_flags: [AtomicU8; VMA_SLOT_COUNT],
    pub(super) vma_backing: [AtomicU8; VMA_SLOT_COUNT],
    pub(super) vma_file_inode: [AtomicU32; VMA_SLOT_COUNT],
    pub(super) vma_file_page_offset: [AtomicUsize; VMA_SLOT_COUNT],
    pub(super) vma_file_byte_len: [AtomicUsize; VMA_SLOT_COUNT],
    pub(super) shared_file_dirty_page: [AtomicUsize; SHARED_FILE_DIRTY_SLOT_COUNT],
}

// SignalStateSlot 是 单任务运行时 的状态载体，字段组合表达需要一起维护的不变量。
pub(super) struct SignalStateSlot {
    pub(super) action_handler: [AtomicUsize; SIGNAL_ACTION_SLOT_COUNT],
    pub(super) action_flags: [AtomicUsize; SIGNAL_ACTION_SLOT_COUNT],
    pub(super) action_restorer: [AtomicUsize; SIGNAL_ACTION_SLOT_COUNT],
    pub(super) action_mask: [AtomicUsize; SIGNAL_ACTION_SLOT_COUNT],
    pub(super) stack_sp: AtomicUsize,
    pub(super) stack_flags: AtomicUsize,
    pub(super) stack_size: AtomicUsize,
    pub(super) blocked_mask: AtomicUsize,
    pub(super) pending_mask: AtomicUsize,
    pub(super) pending_code: [AtomicUsize; SIGNAL_ACTION_SLOT_COUNT],
    pub(super) pending_pid: [AtomicUsize; SIGNAL_ACTION_SLOT_COUNT],
    pub(super) pending_uid: [AtomicUsize; SIGNAL_ACTION_SLOT_COUNT],
    pub(super) pending_status: [AtomicUsize; SIGNAL_ACTION_SLOT_COUNT],
    pub(super) pending_value: [AtomicUsize; SIGNAL_ACTION_SLOT_COUNT],
}

// GroupStateSlot 是 单任务运行时 的状态载体，字段组合表达需要一起维护的不变量。
pub(super) struct GroupStateSlot {
    pub(super) count: AtomicUsize,
    pub(super) groups: [AtomicUsize; SUPPLEMENTARY_GROUP_SLOT_COUNT],
}

// ResourceLimitSlot 是 单任务运行时 的状态载体，字段组合表达需要一起维护的不变量。
pub(super) struct ResourceLimitSlot {
    pub(super) current: [AtomicUsize; RESOURCE_LIMIT_KIND_COUNT],
    pub(super) maximum: [AtomicUsize; RESOURCE_LIMIT_KIND_COUNT],
}

// PrctlStateSlot 是 单任务运行时 的状态载体，字段组合表达需要一起维护的不变量。
pub(super) struct PrctlStateSlot {
    pub(super) comm_set: AtomicBool,
    pub(super) comm: [AtomicUsize; TASK_COMM_LEN],
    pub(super) parent_death_signal: AtomicUsize,
    pub(super) dumpable: AtomicUsize,
    pub(super) no_new_privs: AtomicBool,
    pub(super) timer_slack_ns: AtomicUsize,
}

// 集中实现 ResourceLimitSlot 的方法，确保字段不变量只在类型内部被维护。
impl ResourceLimitSlot {
    // 构造 单任务运行时 的初始空状态，后续写入会从这个稳定基线开始。
    pub(super) const fn empty() -> Self {
        Self {
            current: [const { AtomicUsize::new(0) }; RESOURCE_LIMIT_KIND_COUNT],
            maximum: [const { AtomicUsize::new(0) }; RESOURCE_LIMIT_KIND_COUNT],
        }
    }

    // defaults 是 单任务运行时 的辅助函数，负责 defaults 相关的状态更新或结果计算。
    pub(super) const fn defaults() -> Self {
        Self {
            current: default_resource_limit_current_slots!(),
            maximum: default_resource_limit_maximum_slots!(),
        }
    }

    // clear 是 单任务运行时 的辅助函数，负责 clear 相关的状态更新或结果计算。
    pub(super) fn clear(&self) {
        let mut index = 0usize;
        while index < RESOURCE_LIMIT_KIND_COUNT {
            self.current[index].store(0, Ordering::Release);
            self.maximum[index].store(0, Ordering::Release);
            index += 1;
        }
    }

    // 在用户空间和内核缓冲之间复制 from，所有访问都经过地址边界校验。
    pub(super) fn copy_from(&self, source: &Self) {
        let mut index = 0usize;
        while index < RESOURCE_LIMIT_KIND_COUNT {
            self.current[index].store(
                source.current[index].load(Ordering::Acquire),
                Ordering::Release,
            );
            self.maximum[index].store(
                source.maximum[index].load(Ordering::Acquire),
                Ordering::Release,
            );
            index += 1;
        }
    }

    // load 是 单任务运行时 的辅助函数，负责 load 相关的状态更新或结果计算。
    pub(super) fn load(&self, kind: ResourceLimitKind) -> ResourceLimit {
        let index = kind.index();
        ResourceLimit::new(
            self.current[index].load(Ordering::Acquire) as u64,
            self.maximum[index].load(Ordering::Acquire) as u64,
        )
    }

    // store 是 单任务运行时 的辅助函数，负责 store 相关的状态更新或结果计算。
    pub(super) fn store(&self, kind: ResourceLimitKind, limit: ResourceLimit) {
        let index = kind.index();
        self.current[index].store(limit.current() as usize, Ordering::Release);
        self.maximum[index].store(limit.maximum() as usize, Ordering::Release);
    }
}

// 集中实现 PrctlStateSlot 的方法，确保字段不变量只在类型内部被维护。
impl PrctlStateSlot {
    // 构造 单任务运行时 的初始空状态，后续写入会从这个稳定基线开始。
    pub(super) const fn empty() -> Self {
        Self {
            comm_set: AtomicBool::new(false),
            comm: [const { AtomicUsize::new(0) }; TASK_COMM_LEN],
            parent_death_signal: AtomicUsize::new(0),
            dumpable: AtomicUsize::new(1),
            no_new_privs: AtomicBool::new(false),
            timer_slack_ns: AtomicUsize::new(DEFAULT_TIMER_SLACK_NS),
        }
    }

    // clear 是 单任务运行时 的辅助函数，负责 clear 相关的状态更新或结果计算。
    pub(super) fn clear(&self) {
        self.comm_set.store(false, Ordering::Release);
        let mut index = 0usize;
        while index < TASK_COMM_LEN {
            self.comm[index].store(0, Ordering::Release);
            index += 1;
        }
        self.parent_death_signal.store(0, Ordering::Release);
        self.dumpable.store(1, Ordering::Release);
        self.no_new_privs.store(false, Ordering::Release);
        self.timer_slack_ns
            .store(DEFAULT_TIMER_SLACK_NS, Ordering::Release);
    }

    // 在用户空间和内核缓冲之间复制 for fork，所有访问都经过地址边界校验。
    pub(super) fn copy_for_fork(&self, source: &Self) {
        let comm_set = source.comm_set.load(Ordering::Acquire);
        let mut index = 0usize;
        while index < TASK_COMM_LEN {
            self.comm[index].store(
                source.comm[index].load(Ordering::Acquire),
                Ordering::Release,
            );
            index += 1;
        }
        self.comm_set.store(comm_set, Ordering::Release);
        self.parent_death_signal.store(0, Ordering::Release);
        self.dumpable
            .store(source.dumpable.load(Ordering::Acquire), Ordering::Release);
        self.no_new_privs.store(
            source.no_new_privs.load(Ordering::Acquire),
            Ordering::Release,
        );
        self.timer_slack_ns.store(
            source.timer_slack_ns.load(Ordering::Acquire),
            Ordering::Release,
        );
    }

    // comm 是 单任务运行时 的辅助函数，负责 comm 相关的状态更新或结果计算。
    pub(super) fn comm(&self) -> [u8; TASK_COMM_LEN] {
        if !self.comm_set.load(Ordering::Acquire) {
            return DEFAULT_PROCESS_COMM;
        }
        let mut comm = [0u8; TASK_COMM_LEN];
        let mut index = 0usize;
        while index < TASK_COMM_LEN {
            comm[index] = self.comm[index].load(Ordering::Acquire) as u8;
            index += 1;
        }
        comm
    }

    // replace_comm 是 单任务运行时 的辅助函数，负责 replace comm 相关的状态更新或结果计算。
    pub(super) fn replace_comm(&self, comm: [u8; TASK_COMM_LEN]) {
        let mut index = 0usize;
        while index < TASK_COMM_LEN {
            self.comm[index].store(comm[index] as usize, Ordering::Release);
            index += 1;
        }
        self.comm_set.store(true, Ordering::Release);
    }
}

// 集中实现 GroupStateSlot 的方法，确保字段不变量只在类型内部被维护。
impl GroupStateSlot {
    // 构造 单任务运行时 的初始空状态，后续写入会从这个稳定基线开始。
    pub(super) const fn empty() -> Self {
        Self {
            count: AtomicUsize::new(0),
            groups: [const { AtomicUsize::new(0) }; SUPPLEMENTARY_GROUP_SLOT_COUNT],
        }
    }

    // clear 是 单任务运行时 的辅助函数，负责 clear 相关的状态更新或结果计算。
    pub(super) fn clear(&self) {
        self.count.store(0, Ordering::Release);
        let mut index = 0usize;
        while index < SUPPLEMENTARY_GROUP_SLOT_COUNT {
            self.groups[index].store(0, Ordering::Release);
            index += 1;
        }
    }

    // 在用户空间和内核缓冲之间复制 from，所有访问都经过地址边界校验。
    pub(super) fn copy_from(&self, source: &Self) {
        let count = source.count.load(Ordering::Acquire);
        let mut index = 0usize;
        while index < SUPPLEMENTARY_GROUP_SLOT_COUNT {
            self.groups[index].store(
                source.groups[index].load(Ordering::Acquire),
                Ordering::Release,
            );
            index += 1;
        }
        self.count.store(count, Ordering::Release);
    }
}

// 集中实现 SignalStateSlot 的方法，确保字段不变量只在类型内部被维护。
impl SignalStateSlot {
    // 构造 单任务运行时 的初始空状态，后续写入会从这个稳定基线开始。
    pub(super) const fn empty() -> Self {
        Self {
            action_handler: [const { AtomicUsize::new(SIG_DFL) }; SIGNAL_ACTION_SLOT_COUNT],
            action_flags: [const { AtomicUsize::new(0) }; SIGNAL_ACTION_SLOT_COUNT],
            action_restorer: [const { AtomicUsize::new(0) }; SIGNAL_ACTION_SLOT_COUNT],
            action_mask: [const { AtomicUsize::new(0) }; SIGNAL_ACTION_SLOT_COUNT],
            stack_sp: AtomicUsize::new(0),
            stack_flags: AtomicUsize::new(SS_DISABLE),
            stack_size: AtomicUsize::new(0),
            blocked_mask: AtomicUsize::new(0),
            pending_mask: AtomicUsize::new(0),
            pending_code: [const { AtomicUsize::new(0) }; SIGNAL_ACTION_SLOT_COUNT],
            pending_pid: [const { AtomicUsize::new(0) }; SIGNAL_ACTION_SLOT_COUNT],
            pending_uid: [const { AtomicUsize::new(0) }; SIGNAL_ACTION_SLOT_COUNT],
            pending_status: [const { AtomicUsize::new(0) }; SIGNAL_ACTION_SLOT_COUNT],
            pending_value: [const { AtomicUsize::new(0) }; SIGNAL_ACTION_SLOT_COUNT],
        }
    }

    // clear 是 单任务运行时 的辅助函数，负责 clear 相关的状态更新或结果计算。
    pub(super) fn clear(&self) {
        let mut signal = 0usize;
        while signal < SIGNAL_ACTION_SLOT_COUNT {
            self.action_handler[signal].store(SIG_DFL, Ordering::Release);
            self.action_flags[signal].store(0, Ordering::Release);
            self.action_restorer[signal].store(0, Ordering::Release);
            self.action_mask[signal].store(0, Ordering::Release);
            self.clear_pending_info(signal);
            signal += 1;
        }
        self.stack_sp.store(0, Ordering::Release);
        self.stack_flags.store(SS_DISABLE, Ordering::Release);
        self.stack_size.store(0, Ordering::Release);
        self.blocked_mask.store(0, Ordering::Release);
        self.pending_mask.store(0, Ordering::Release);
    }

    // 在用户空间和内核缓冲之间复制 for fork，所有访问都经过地址边界校验。
    pub(super) fn copy_for_fork(&self, source: &Self) {
        let mut signal = 0usize;
        while signal < SIGNAL_ACTION_SLOT_COUNT {
            self.action_handler[signal].store(
                source.action_handler[signal].load(Ordering::Acquire),
                Ordering::Release,
            );
            self.action_flags[signal].store(
                source.action_flags[signal].load(Ordering::Acquire),
                Ordering::Release,
            );
            self.action_restorer[signal].store(
                source.action_restorer[signal].load(Ordering::Acquire),
                Ordering::Release,
            );
            self.action_mask[signal].store(
                source.action_mask[signal].load(Ordering::Acquire),
                Ordering::Release,
            );
            self.clear_pending_info(signal);
            signal += 1;
        }
        self.stack_sp
            .store(source.stack_sp.load(Ordering::Acquire), Ordering::Release);
        self.stack_flags.store(
            source.stack_flags.load(Ordering::Acquire),
            Ordering::Release,
        );
        self.stack_size
            .store(source.stack_size.load(Ordering::Acquire), Ordering::Release);
        self.blocked_mask.store(
            source.blocked_mask.load(Ordering::Acquire),
            Ordering::Release,
        );
        self.pending_mask.store(0, Ordering::Release);
    }

    // reset_for_exec 是 单任务运行时 的辅助函数，负责 reset for exec 相关的状态更新或结果计算。
    pub(super) fn reset_for_exec(&self) {
        let mut signal = 0usize;
        while signal < SIGNAL_ACTION_SLOT_COUNT {
            if self.action_handler[signal].load(Ordering::Acquire) != SIG_IGN {
                self.action_handler[signal].store(SIG_DFL, Ordering::Release);
                self.action_flags[signal].store(0, Ordering::Release);
                self.action_restorer[signal].store(0, Ordering::Release);
                self.action_mask[signal].store(0, Ordering::Release);
            }
            signal += 1;
        }
        self.stack_sp.store(0, Ordering::Release);
        self.stack_flags.store(SS_DISABLE, Ordering::Release);
        self.stack_size.store(0, Ordering::Release);
    }

    // action 是 单任务运行时 的辅助函数，负责 action 相关的状态更新或结果计算。
    pub(super) fn action(&self, signal: usize) -> Result<SignalAction, SignalActionError> {
        if !signal_is_valid(signal) {
            return Err(SignalActionError::InvalidSignal);
        }
        Ok(SignalAction::new(
            self.action_handler[signal].load(Ordering::Acquire),
            self.action_flags[signal].load(Ordering::Acquire),
            self.action_restorer[signal].load(Ordering::Acquire),
            self.action_mask[signal].load(Ordering::Acquire),
        ))
    }

    // replace_action 是 单任务运行时 的辅助函数，负责 replace action 相关的状态更新或结果计算。
    pub(super) fn replace_action(
        &self,
        signal: usize,
        action: SignalAction,
    ) -> Result<SignalAction, SignalActionError> {
        validate_mutable_signal(signal)?;
        let previous = self.action(signal)?;
        self.action_handler[signal].store(action.handler(), Ordering::Release);
        self.action_flags[signal].store(action.flags(), Ordering::Release);
        self.action_restorer[signal].store(action.restorer(), Ordering::Release);
        self.action_mask[signal].store(action.mask(), Ordering::Release);
        Ok(previous)
    }

    // stack 是 单任务运行时 的辅助函数，负责 stack 相关的状态更新或结果计算。
    pub(super) fn stack(&self) -> SignalStack {
        SignalStack::new(
            self.stack_sp.load(Ordering::Acquire),
            self.stack_flags.load(Ordering::Acquire),
            self.stack_size.load(Ordering::Acquire),
        )
        .unwrap_or_else(|_| SignalStack::disabled())
    }

    // replace_stack 是 单任务运行时 的辅助函数，负责 replace stack 相关的状态更新或结果计算。
    pub(super) fn replace_stack(&self, stack: SignalStack) -> SignalStack {
        let previous = self.stack();
        self.stack_sp.store(stack.sp(), Ordering::Release);
        self.stack_flags.store(stack.flags(), Ordering::Release);
        self.stack_size.store(stack.size(), Ordering::Release);
        previous
    }

    // 维护 blocked mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub(super) fn blocked_mask(&self) -> usize {
        self.blocked_mask.load(Ordering::Acquire)
    }

    // 维护 pending mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub(super) fn pending_mask(&self) -> usize {
        self.pending_mask.load(Ordering::Acquire)
    }

    // 维护 replace blocked mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub(super) fn replace_blocked_mask(
        &self,
        how: usize,
        mask: usize,
    ) -> Result<usize, SignalMaskError> {
        let previous = self.blocked_mask();
        let next = apply_signal_mask(previous, how, mask)?;
        self.blocked_mask.store(next, Ordering::Release);
        Ok(previous)
    }

    // 维护 apply signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub(super) fn apply_signal(&self, signal: usize) -> Result<SignalEffect, SignalActionError> {
        self.apply_signal_info(QueuedSignalInfo::signal(signal))
    }

    // 维护 apply signal info 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub(super) fn apply_signal_info(
        &self,
        info: QueuedSignalInfo,
    ) -> Result<SignalEffect, SignalActionError> {
        let signal = info.signal_number();
        let action = self.action(signal)?;
        let effect = signal_effect(signal, action, self.blocked_mask())?;
        match effect {
            SignalEffect::Pending | SignalEffect::Handle => {
                self.store_pending_info(info);
                self.pending_mask
                    .fetch_or(signal_bit(signal), Ordering::AcqRel);
            }
            SignalEffect::Ignore
            | SignalEffect::Terminate
            | SignalEffect::Stop
            | SignalEffect::Continue => {}
        }
        Ok(effect)
    }

    // 维护 queue signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub(super) fn queue_signal(&self, signal: usize) -> Result<(), SignalActionError> {
        if !signal_is_valid(signal) {
            return Err(SignalActionError::InvalidSignal);
        }
        self.store_pending_info(QueuedSignalInfo::signal(signal));
        self.pending_mask
            .fetch_or(signal_bit(signal), Ordering::AcqRel);
        Ok(())
    }

    // 从当前状态中取出 pending signal，并恢复缓冲区或队列的不变量。
    pub(super) fn take_pending_signal(&self, mask: usize) -> Option<usize> {
        self.take_pending_signal_info(mask)
            .map(|info| info.signal_number())
    }

    // 从当前状态中取出 pending signal info，并恢复缓冲区或队列的不变量。
    pub(super) fn take_pending_signal_info(&self, mask: usize) -> Option<QueuedSignalInfo> {
        let selectable = sanitize_signal_mask(mask);
        loop {
            let pending = self.pending_mask.load(Ordering::Acquire);
            let matched = pending & selectable;
            let signal = first_signal_in_mask(matched)?;
            let bit = signal_bit(signal);
            let next_pending = pending & !bit;
            if self
                .pending_mask
                .compare_exchange(pending, next_pending, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let info = self.load_pending_info(signal);
                self.clear_pending_info(signal);
                return Some(info);
            }
        }
    }

    // begin_delivery 是 单任务运行时 的辅助函数，负责 begin delivery 相关的状态更新或结果计算。
    pub(super) fn begin_delivery(
        &self,
        require_restorer: bool,
    ) -> Result<Option<SignalDelivery>, SignalDeliveryError> {
        loop {
            let pending = self.pending_mask.load(Ordering::Acquire);
            let blocked = self.blocked_mask.load(Ordering::Acquire);
            let signal = match first_signal_in_mask(pending & !sanitize_signal_mask(blocked)) {
                Some(signal) => signal,
                None => return Ok(None),
            };

            let action = self.action(signal)?;
            let effect = signal_effect(signal, action, blocked)?;
            if matches!(effect, SignalEffect::Handle) && require_restorer && action.restorer() == 0
            {
                return Err(SignalDeliveryError::RestorerMissing);
            }

            let next_pending = pending & !signal_bit(signal);
            if self
                .pending_mask
                .compare_exchange(pending, next_pending, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }

            let info = self.load_pending_info(signal);
            self.clear_pending_info(signal);
            if matches!(effect, SignalEffect::Handle) {
                self.blocked_mask.store(
                    delivery_blocked_mask(blocked, signal, action),
                    Ordering::Release,
                );
                if action.flags() & SA_RESETHAND != 0 {
                    let _ = self.replace_action(signal, SignalAction::default_action());
                }
            }

            return Ok(Some(SignalDelivery::new(
                signal, action, effect, blocked, info,
            )));
        }
    }

    // complete_delivery 是 单任务运行时 的辅助函数，负责 complete delivery 相关的状态更新或结果计算。
    pub(super) fn complete_delivery(&self, previous_mask: usize) {
        self.blocked_mask
            .store(sanitize_signal_mask(previous_mask), Ordering::Release);
    }

    // abort_delivery 是 单任务运行时 的辅助函数，负责 abort delivery 相关的状态更新或结果计算。
    pub(super) fn abort_delivery(&self, delivery: SignalDelivery) {
        self.complete_delivery(delivery.previous_mask());
        if matches!(
            delivery.effect(),
            SignalEffect::Pending | SignalEffect::Handle
        ) {
            self.store_pending_info(delivery.info());
            self.pending_mask
                .fetch_or(signal_bit(delivery.signal()), Ordering::AcqRel);
        }
    }

    // 写入 pending info，同时集中处理短写、地址错误或输出失败。
    fn store_pending_info(&self, info: QueuedSignalInfo) {
        let signal = info.signal_number();
        if signal >= SIGNAL_ACTION_SLOT_COUNT {
            return;
        }
        self.pending_code[signal].store(i32_to_slot(info.code()), Ordering::Release);
        self.pending_pid[signal].store(info.pid(), Ordering::Release);
        self.pending_uid[signal].store(info.uid(), Ordering::Release);
        self.pending_status[signal].store(i32_to_slot(info.status()), Ordering::Release);
        self.pending_value[signal].store(info.value(), Ordering::Release);
    }

    // 读取 pending info，并在结果进入单任务运行时前完成边界和格式检查。
    fn load_pending_info(&self, signal: usize) -> QueuedSignalInfo {
        if signal >= SIGNAL_ACTION_SLOT_COUNT {
            return QueuedSignalInfo::signal(signal);
        }
        QueuedSignalInfo::child(
            signal,
            slot_to_i32(self.pending_code[signal].load(Ordering::Acquire)),
            self.pending_pid[signal].load(Ordering::Acquire),
            self.pending_uid[signal].load(Ordering::Acquire),
            slot_to_i32(self.pending_status[signal].load(Ordering::Acquire)),
        )
        .with_value(self.pending_value[signal].load(Ordering::Acquire))
    }

    // clear_pending_info 是 单任务运行时 的辅助函数，负责 clear pending info 相关的状态更新或结果计算。
    fn clear_pending_info(&self, signal: usize) {
        if signal >= SIGNAL_ACTION_SLOT_COUNT {
            return;
        }
        self.pending_code[signal].store(0, Ordering::Release);
        self.pending_pid[signal].store(0, Ordering::Release);
        self.pending_uid[signal].store(0, Ordering::Release);
        self.pending_status[signal].store(0, Ordering::Release);
        self.pending_value[signal].store(0, Ordering::Release);
    }
}

// 集中实现 UserMemorySlot 的方法，确保字段不变量只在类型内部被维护。
impl UserMemorySlot {
    // 构造 单任务运行时 的初始空状态，后续写入会从这个稳定基线开始。
    pub(super) const fn empty() -> Self {
        Self {
            heap_base: AtomicUsize::new(0),
            program_break: AtomicUsize::new(0),
            mmap_cursor: AtomicUsize::new(0),
            vma_lookup_hint: AtomicU8::new(0),
            vma_start: [const { AtomicUsize::new(0) }; VMA_SLOT_COUNT],
            vma_end: [const { AtomicUsize::new(0) }; VMA_SLOT_COUNT],
            vma_flags: [const { AtomicU8::new(0) }; VMA_SLOT_COUNT],
            vma_backing: [const { AtomicU8::new(0) }; VMA_SLOT_COUNT],
            vma_file_inode: [const { AtomicU32::new(0) }; VMA_SLOT_COUNT],
            vma_file_page_offset: [const { AtomicUsize::new(0) }; VMA_SLOT_COUNT],
            vma_file_byte_len: [const { AtomicUsize::new(0) }; VMA_SLOT_COUNT],
            shared_file_dirty_page: [const { AtomicUsize::new(0) }; SHARED_FILE_DIRTY_SLOT_COUNT],
        }
    }

    // clear 是 单任务运行时 的辅助函数，负责 clear 相关的状态更新或结果计算。
    pub(super) fn clear(&self) {
        self.heap_base.store(0, Ordering::Release);
        self.program_break.store(0, Ordering::Release);
        self.mmap_cursor.store(0, Ordering::Release);
        VmaSnapshot::empty().store_to(self);
        self.clear_shared_file_dirty_pages();
    }

    // 在用户空间和内核缓冲之间复制 from，所有访问都经过地址边界校验。
    pub(super) fn copy_from(&self, source: &Self) {
        self.heap_base
            .store(source.heap_base.load(Ordering::Acquire), Ordering::Release);
        self.program_break.store(
            source.program_break.load(Ordering::Acquire),
            Ordering::Release,
        );
        self.mmap_cursor.store(
            source.mmap_cursor.load(Ordering::Acquire),
            Ordering::Release,
        );
        VmaSnapshot::load_from(source).store_to(self);
        let mut index = 0usize;
        while index < SHARED_FILE_DIRTY_SLOT_COUNT {
            self.shared_file_dirty_page[index].store(
                source.shared_file_dirty_page[index].load(Ordering::Acquire),
                Ordering::Release,
            );
            index += 1;
        }
    }

    // 把 vma 中的外部标识解析成 单任务运行时 可以操作的内部对象。
    pub(super) fn find_vma(&self, address: usize) -> Option<VmaEntry> {
        let hint = self.vma_lookup_hint.load(Ordering::Acquire) as usize;
        if hint != 0 {
            let index = hint - 1;
            if let Some(vma) = self.vma_entry_at(index, address) {
                return Some(vma);
            }
        }

        let mut index = 0usize;
        while index < VMA_SLOT_COUNT {
            if let Some(vma) = self.vma_entry_at(index, address) {
                self.vma_lookup_hint
                    .store((index + 1) as u8, Ordering::Release);
                return Some(vma);
            }
            index += 1;
        }

        None
    }

    // vma_entry_at 是 单任务运行时 的辅助函数，负责 vma entry at 相关的状态更新或结果计算。
    fn vma_entry_at(&self, index: usize, address: usize) -> Option<VmaEntry> {
        if index >= VMA_SLOT_COUNT {
            return None;
        }
        let start = self.vma_start[index].load(Ordering::Acquire);
        let end = self.vma_end[index].load(Ordering::Acquire);
        if address < start || address >= end {
            return None;
        }
        Some(VmaEntry {
            start,
            end,
            flags: MappingFlags::from_bits(self.vma_flags[index].load(Ordering::Acquire)),
            backing: backing_from_bits(self.vma_backing[index].load(Ordering::Acquire) as usize),
            file_inode: self.vma_file_inode[index].load(Ordering::Acquire) as usize,
            file_page_offset: self.vma_file_page_offset[index].load(Ordering::Acquire),
            file_byte_len: self.vma_file_byte_len[index].load(Ordering::Acquire),
        })
    }

    // overlaps_vma_range 是 单任务运行时 的辅助函数，负责 overlaps vma range 相关的状态更新或结果计算。
    pub(super) fn overlaps_vma_range(&self, start: usize, end: usize) -> bool {
        let mut index = 0usize;
        while index < VMA_SLOT_COUNT {
            let vma_start = self.vma_start[index].load(Ordering::Acquire);
            let vma_end = self.vma_end[index].load(Ordering::Acquire);
            if vma_start < end && start < vma_end {
                return true;
            }
            index += 1;
        }
        false
    }

    // covers_vma_range 是 单任务运行时 的辅助函数，负责 covers vma range 相关的状态更新或结果计算。
    pub(super) fn covers_vma_range(&self, start: usize, end: usize) -> bool {
        if start >= end {
            return false;
        }
        let mut cursor = start;
        while cursor < end {
            let Some(next) = self.covering_vma_end(cursor, end) else {
                return false;
            };
            cursor = next;
        }
        true
    }

    // covering_vma_end 是 单任务运行时 的辅助函数，负责 covering vma end 相关的状态更新或结果计算。
    fn covering_vma_end(&self, address: usize, limit: usize) -> Option<usize> {
        let mut index = 0usize;
        while index < VMA_SLOT_COUNT {
            let start = self.vma_start[index].load(Ordering::Acquire);
            let end = self.vma_end[index].load(Ordering::Acquire);
            if start <= address && address < end {
                return Some(if end < limit { end } else { limit });
            }
            index += 1;
        }
        None
    }

    // 计算或更新 mark shared file page dirty，保持页对齐、权限位和地址边界一致。
    pub(super) fn mark_shared_file_page_dirty(&self, page_start: usize) -> bool {
        let stored = dirty_page_slot_value(page_start);
        let mut first_tombstone = None;
        let start = dirty_page_probe_start(page_start);
        let mut probe = 0usize;
        while probe < SHARED_FILE_DIRTY_SLOT_COUNT {
            let index = dirty_page_probe_index(start, probe);
            let value = self.shared_file_dirty_page[index].load(Ordering::Acquire);
            if value == stored {
                return true;
            }
            if value == DIRTY_PAGE_EMPTY {
                let slot = match first_tombstone {
                    Some(slot) => slot,
                    None => index,
                };
                self.shared_file_dirty_page[slot].store(stored, Ordering::Release);
                return true;
            }
            if value == DIRTY_PAGE_TOMBSTONE && first_tombstone.is_none() {
                first_tombstone = Some(index);
            }
            probe += 1;
        }
        if let Some(slot) = first_tombstone {
            self.shared_file_dirty_page[slot].store(stored, Ordering::Release);
            true
        } else {
            false
        }
    }

    // 计算或更新 shared file page dirty，保持页对齐、权限位和地址边界一致。
    pub(super) fn shared_file_page_dirty(&self, page_start: usize) -> bool {
        let stored = dirty_page_slot_value(page_start);
        let start = dirty_page_probe_start(page_start);
        let mut probe = 0usize;
        while probe < SHARED_FILE_DIRTY_SLOT_COUNT {
            let index = dirty_page_probe_index(start, probe);
            let value = self.shared_file_dirty_page[index].load(Ordering::Acquire);
            if value == stored {
                return true;
            }
            if value == DIRTY_PAGE_EMPTY {
                return false;
            }
            probe += 1;
        }
        false
    }

    // 计算或更新 clear shared file page dirty，保持页对齐、权限位和地址边界一致。
    pub(super) fn clear_shared_file_page_dirty(&self, page_start: usize) {
        let stored = dirty_page_slot_value(page_start);
        let start = dirty_page_probe_start(page_start);
        let mut probe = 0usize;
        while probe < SHARED_FILE_DIRTY_SLOT_COUNT {
            let index = dirty_page_probe_index(start, probe);
            let value = self.shared_file_dirty_page[index].load(Ordering::Acquire);
            if value == stored {
                self.shared_file_dirty_page[index].store(DIRTY_PAGE_TOMBSTONE, Ordering::Release);
                return;
            }
            if value == DIRTY_PAGE_EMPTY {
                return;
            }
            probe += 1;
        }
    }

    // 处理 clear shared file dirty range 的文件资源，统一 fd 所有权、权限检查和错误返回。
    pub(super) fn clear_shared_file_dirty_range(&self, start: usize, end: usize) {
        let mut index = 0usize;
        while index < SHARED_FILE_DIRTY_SLOT_COUNT {
            let value = self.shared_file_dirty_page[index].load(Ordering::Acquire);
            if value != DIRTY_PAGE_EMPTY && value != DIRTY_PAGE_TOMBSTONE {
                let page_start = dirty_page_from_slot_value(value);
                if start <= page_start && page_start < end {
                    self.shared_file_dirty_page[index]
                        .store(DIRTY_PAGE_TOMBSTONE, Ordering::Release);
                }
            }
            index += 1;
        }
    }

    // 计算或更新 clear shared file dirty pages，保持页对齐、权限位和地址边界一致。
    fn clear_shared_file_dirty_pages(&self) {
        let mut index = 0usize;
        while index < SHARED_FILE_DIRTY_SLOT_COUNT {
            self.shared_file_dirty_page[index].store(DIRTY_PAGE_EMPTY, Ordering::Release);
            index += 1;
        }
    }
}

// DIRTY_PAGE_EMPTY 表示地址或页布局参数，底层地址计算必须和它保持一致。
const DIRTY_PAGE_EMPTY: usize = 0;
// DIRTY_PAGE_TOMBSTONE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const DIRTY_PAGE_TOMBSTONE: usize = usize::MAX;

// VmaEntry 是 单任务运行时 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct VmaEntry {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) flags: MappingFlags,
    pub(super) backing: UserFaultBacking,
    pub(super) file_inode: usize,
    pub(super) file_page_offset: usize,
    pub(super) file_byte_len: usize,
}

// i32_to_slot 是 单任务运行时 的辅助函数，负责 i32 to slot 相关的状态更新或结果计算。
fn i32_to_slot(value: i32) -> usize {
    value as u32 as usize
}

// slot_to_i32 是 单任务运行时 的辅助函数，负责 slot to i32 相关的状态更新或结果计算。
fn slot_to_i32(value: usize) -> i32 {
    (value as u32) as i32
}

// 计算或更新 dirty page slot value，保持页对齐、权限位和地址边界一致。
const fn dirty_page_slot_value(page_start: usize) -> usize {
    page_start + 1
}

// 计算或更新 dirty page from slot value，保持页对齐、权限位和地址边界一致。
const fn dirty_page_from_slot_value(value: usize) -> usize {
    value - 1
}

// 计算或更新 dirty page probe start，保持页对齐、权限位和地址边界一致。
fn dirty_page_probe_start(page_start: usize) -> usize {
    (page_start / PAGE_SIZE).wrapping_mul(2_654_435_761usize) % SHARED_FILE_DIRTY_SLOT_COUNT
}

// 计算或更新 dirty page probe index，保持页对齐、权限位和地址边界一致。
const fn dirty_page_probe_index(start: usize, probe: usize) -> usize {
    let index = start + probe;
    if index >= SHARED_FILE_DIRTY_SLOT_COUNT {
        index - SHARED_FILE_DIRTY_SLOT_COUNT
    } else {
        index
    }
}
