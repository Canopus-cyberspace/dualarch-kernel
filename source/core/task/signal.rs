// SIGNAL_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
pub const SIGNAL_COUNT: usize = 64;
// SIGNAL_ACTION_SLOT_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
pub const SIGNAL_ACTION_SLOT_COUNT: usize = SIGNAL_COUNT + 1;
// SIG_DFL 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIG_DFL: usize = 0;
// SIG_IGN 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIG_IGN: usize = 1;
// SIGHUP 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGHUP: usize = 1;
// SIGINT 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGINT: usize = 2;
// SIGQUIT 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGQUIT: usize = 3;
// SIGILL 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGILL: usize = 4;
// SIGTRAP 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGTRAP: usize = 5;
// SIGABRT 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGABRT: usize = 6;
// SIGBUS 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGBUS: usize = 7;
// SIGFPE 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGFPE: usize = 8;
// SIGKILL 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGKILL: usize = 9;
// SIGUSR1 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGUSR1: usize = 10;
// SIGSEGV 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGSEGV: usize = 11;
// SIGUSR2 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGUSR2: usize = 12;
// SIGPIPE 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGPIPE: usize = 13;
// SIGALRM 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGALRM: usize = 14;
// SIGTERM 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGTERM: usize = 15;
// SIGCHLD 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGCHLD: usize = 17;
// SIGCONT 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGCONT: usize = 18;
// SIGSTOP 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGSTOP: usize = 19;
// SIGTSTP 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGTSTP: usize = 20;
// SIGTTIN 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGTTIN: usize = 21;
// SIGTTOU 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGTTOU: usize = 22;
// SIGURG 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGURG: usize = 23;
// SIGXCPU 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGXCPU: usize = 24;
// SIGXFSZ 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGXFSZ: usize = 25;
// SIGVTALRM 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGVTALRM: usize = 26;
// SIGPROF 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGPROF: usize = 27;
// SIGWINCH 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGWINCH: usize = 28;
// SIGIO 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGIO: usize = 29;
// SIGPWR 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGPWR: usize = 30;
// SIGSYS 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIGSYS: usize = 31;
// SIG_BLOCK 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIG_BLOCK: usize = 0;
// SIG_UNBLOCK 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIG_UNBLOCK: usize = 1;
// SIG_SETMASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub const SIG_SETMASK: usize = 2;
// SS_ONSTACK 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SS_ONSTACK: usize = 1;
// SS_DISABLE 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SS_DISABLE: usize = 2;
// MINSIGSTKSZ 固定长度或数量边界，相关检查统一引用这个约束。
pub const MINSIGSTKSZ: usize = 2048;
// QUEUED_SIGNAL_INFO_BYTES 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const QUEUED_SIGNAL_INFO_BYTES: usize = 128;
// QUEUED_SIGNAL_INFO_SIGNO_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const QUEUED_SIGNAL_INFO_SIGNO_OFFSET: usize = 0;
// QUEUED_SIGNAL_INFO_ERRNO_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const QUEUED_SIGNAL_INFO_ERRNO_OFFSET: usize = 4;
// QUEUED_SIGNAL_INFO_CODE_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const QUEUED_SIGNAL_INFO_CODE_OFFSET: usize = 8;
// QUEUED_SIGNAL_INFO_PID_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const QUEUED_SIGNAL_INFO_PID_OFFSET: usize = 16;
// QUEUED_SIGNAL_INFO_UID_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const QUEUED_SIGNAL_INFO_UID_OFFSET: usize = 20;
// QUEUED_SIGNAL_INFO_VALUE_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const QUEUED_SIGNAL_INFO_VALUE_OFFSET: usize = 24;
// QUEUED_SIGNAL_INFO_STATUS_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const QUEUED_SIGNAL_INFO_STATUS_OFFSET: usize = 24;
// SA_ONSTACK 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SA_ONSTACK: usize = 0x0800_0000;
// SA_NODEFER 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SA_NODEFER: usize = 0x4000_0000;
// SA_RESETHAND 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SA_RESETHAND: usize = 0x8000_0000;

// IMMUTABLE_SIGNAL_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const IMMUTABLE_SIGNAL_MASK: usize = signal_bit(SIGKILL) | signal_bit(SIGSTOP);

// SignalAction 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignalAction {
    handler: usize,
    flags: usize,
    restorer: usize,
    mask: usize,
}

// 集中实现 SignalAction 的方法，确保字段不变量只在类型内部被维护。
impl SignalAction {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(handler: usize, flags: usize, restorer: usize, mask: usize) -> Self {
        Self {
            handler,
            flags,
            restorer,
            mask: sanitize_signal_mask(mask),
        }
    }

    // default_action 是 任务模型 的辅助函数，负责 default action 相关的状态更新或结果计算。
    pub const fn default_action() -> Self {
        Self::new(SIG_DFL, 0, 0, 0)
    }

    // 返回 handler 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn handler(self) -> usize {
        self.handler
    }

    // 返回 flags 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn flags(self) -> usize {
        self.flags
    }

    // 返回 restorer 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn restorer(self) -> usize {
        self.restorer
    }

    // 返回 mask 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn mask(self) -> usize {
        self.mask
    }

    // 返回 is ignored 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_ignored(self) -> bool {
        self.handler == SIG_IGN
    }
}

// SignalStack 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignalStack {
    sp: usize,
    flags: usize,
    size: usize,
}

// 集中实现 SignalStack 的方法，确保字段不变量只在类型内部被维护。
impl SignalStack {
    // disabled 是 任务模型 的辅助函数，负责 disabled 相关的状态更新或结果计算。
    pub const fn disabled() -> Self {
        Self {
            sp: 0,
            flags: SS_DISABLE,
            size: 0,
        }
    }

    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(sp: usize, flags: usize, size: usize) -> Result<Self, SignalStackError> {
        if flags & !(SS_ONSTACK | SS_DISABLE) != 0
            || flags & (SS_ONSTACK | SS_DISABLE) == SS_ONSTACK | SS_DISABLE
        {
            return Err(SignalStackError::InvalidFlags);
        }
        if flags & SS_ONSTACK != 0 {
            return Err(SignalStackError::CurrentlyOnStack);
        }
        if flags & SS_DISABLE == 0 && size < MINSIGSTKSZ {
            return Err(SignalStackError::StackTooSmall);
        }

        Ok(Self { sp, flags, size })
    }

    // 返回 sp 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn sp(self) -> usize {
        self.sp
    }

    // 返回 flags 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn flags(self) -> usize {
        self.flags
    }

    // 返回 size 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn size(self) -> usize {
        self.size
    }
}

// QueuedSignalInfo 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueuedSignalInfo {
    signal: usize,
    code: i32,
    pid: usize,
    uid: usize,
    status: i32,
    value: usize,
}

// 集中实现 QueuedSignalInfo 的方法，确保字段不变量只在类型内部被维护。
impl QueuedSignalInfo {
    // 维护 signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub const fn signal(signal: usize) -> Self {
        Self {
            signal,
            code: 0,
            pid: 0,
            uid: 0,
            status: 0,
            value: 0,
        }
    }

    // queued 是 任务模型 的辅助函数，负责 queued 相关的状态更新或结果计算。
    pub const fn queued(signal: usize, code: i32, pid: usize, uid: usize, value: usize) -> Self {
        Self {
            signal,
            code,
            pid,
            uid,
            status: 0,
            value,
        }
    }

    // child 是 任务模型 的辅助函数，负责 child 相关的状态更新或结果计算。
    pub const fn child(signal: usize, code: i32, pid: usize, uid: usize, status: i32) -> Self {
        Self {
            signal,
            code,
            pid,
            uid,
            status,
            value: 0,
        }
    }

    // 返回 signal number 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn signal_number(self) -> usize {
        self.signal
    }

    // 返回 code 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn code(self) -> i32 {
        self.code
    }

    // 返回 pid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pid(self) -> usize {
        self.pid
    }

    // 返回 uid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn uid(self) -> usize {
        self.uid
    }

    // 返回 status 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn status(self) -> i32 {
        self.status
    }

    // 返回 value 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn value(self) -> usize {
        self.value
    }

    // 构造 with value 对应值，并在入口处建立字段之间的不变量。
    pub const fn with_value(mut self, value: usize) -> Self {
        self.value = value;
        self
    }

    // 返回 has payload 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn has_payload(self) -> bool {
        self.code != 0 || self.pid != 0 || self.uid != 0 || self.status != 0 || self.value != 0
    }

    // 写入 linux siginfo，同时集中处理短写、地址错误或输出失败。
    pub fn write_linux_siginfo(self, raw: &mut [u8]) {
        raw.fill(0);
        write_i32(raw, QUEUED_SIGNAL_INFO_SIGNO_OFFSET, self.signal as i32);
        write_i32(raw, QUEUED_SIGNAL_INFO_ERRNO_OFFSET, 0);
        write_i32(raw, QUEUED_SIGNAL_INFO_CODE_OFFSET, self.code);
        write_i32(raw, QUEUED_SIGNAL_INFO_PID_OFFSET, self.pid as i32);
        write_i32(raw, QUEUED_SIGNAL_INFO_UID_OFFSET, self.uid as i32);
        if self.status != 0 {
            write_i32(raw, QUEUED_SIGNAL_INFO_STATUS_OFFSET, self.status);
        } else {
            write_usize(raw, QUEUED_SIGNAL_INFO_VALUE_OFFSET, self.value);
        }
    }
}

// SignalState 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignalState {
    actions: [SignalAction; SIGNAL_ACTION_SLOT_COUNT],
    stack: SignalStack,
    blocked_mask: usize,
    pending_mask: usize,
    pending_info: [QueuedSignalInfo; SIGNAL_ACTION_SLOT_COUNT],
}

// 集中实现 SignalState 的方法，确保字段不变量只在类型内部被维护。
impl SignalState {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new() -> Self {
        Self {
            actions: [SignalAction::default_action(); SIGNAL_ACTION_SLOT_COUNT],
            stack: SignalStack::disabled(),
            blocked_mask: 0,
            pending_mask: 0,
            pending_info: [QueuedSignalInfo::signal(0); SIGNAL_ACTION_SLOT_COUNT],
        }
    }

    // action 是 任务模型 的辅助函数，负责 action 相关的状态更新或结果计算。
    pub fn action(self, signal: usize) -> Result<SignalAction, SignalActionError> {
        validate_signal(signal)?;
        Ok(self.actions[signal])
    }

    // replace_action 是 任务模型 的辅助函数，负责 replace action 相关的状态更新或结果计算。
    pub fn replace_action(
        &mut self,
        signal: usize,
        action: SignalAction,
    ) -> Result<SignalAction, SignalActionError> {
        validate_mutable_signal(signal)?;
        let previous = self.actions[signal];
        self.actions[signal] = action;
        Ok(previous)
    }

    // 返回 stack 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn stack(self) -> SignalStack {
        self.stack
    }

    // replace_stack 是 任务模型 的辅助函数，负责 replace stack 相关的状态更新或结果计算。
    pub fn replace_stack(&mut self, stack: SignalStack) -> SignalStack {
        let previous = self.stack;
        self.stack = stack;
        previous
    }

    // 返回 blocked mask 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn blocked_mask(self) -> usize {
        self.blocked_mask
    }

    // 返回 pending mask 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pending_mask(self) -> usize {
        self.pending_mask
    }

    // 从当前状态中取出 pending signal，并恢复缓冲区或队列的不变量。
    pub fn take_pending_signal(&mut self, mask: usize) -> Option<usize> {
        self.take_pending_signal_info(mask)
            .map(|info| info.signal_number())
    }

    // 从当前状态中取出 pending signal info，并恢复缓冲区或队列的不变量。
    pub fn take_pending_signal_info(&mut self, mask: usize) -> Option<QueuedSignalInfo> {
        let signal = first_signal_in_mask(self.pending_mask & sanitize_signal_mask(mask))?;
        self.pending_mask &= !signal_bit(signal);
        let info = self.pending_info[signal];
        self.pending_info[signal] = QueuedSignalInfo::signal(0);
        if info.signal_number() == signal {
            Some(info)
        } else {
            Some(QueuedSignalInfo::signal(signal))
        }
    }

    // 维护 replace blocked mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub fn replace_blocked_mask(
        &mut self,
        how: usize,
        mask: usize,
    ) -> Result<usize, SignalMaskError> {
        let previous = self.blocked_mask;
        self.blocked_mask = apply_signal_mask(previous, how, mask)?;
        Ok(previous)
    }

    // 维护 apply signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub fn apply_signal(&mut self, signal: usize) -> Result<SignalEffect, SignalActionError> {
        self.apply_signal_info(QueuedSignalInfo::signal(signal))
    }

    // 维护 apply signal info 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub fn apply_signal_info(
        &mut self,
        info: QueuedSignalInfo,
    ) -> Result<SignalEffect, SignalActionError> {
        let signal = info.signal_number();
        validate_signal(signal)?;
        let effect = signal_effect(signal, self.actions[signal], self.blocked_mask)?;
        match effect {
            SignalEffect::Pending | SignalEffect::Handle => {
                self.pending_info[signal] = info;
                self.pending_mask |= signal_bit(signal);
            }
            SignalEffect::Ignore
            | SignalEffect::Terminate
            | SignalEffect::Stop
            | SignalEffect::Continue => {}
        }
        Ok(effect)
    }

    // begin_delivery 是 任务模型 的辅助函数，负责 begin delivery 相关的状态更新或结果计算。
    pub fn begin_delivery(
        &mut self,
        require_restorer: bool,
    ) -> Result<Option<SignalDelivery>, SignalDeliveryError> {
        let signal = match first_signal_in_mask(
            self.pending_mask & !sanitize_signal_mask(self.blocked_mask),
        ) {
            Some(signal) => signal,
            None => return Ok(None),
        };
        let action = self.actions[signal];
        let effect = signal_effect(signal, action, self.blocked_mask)?;
        if matches!(effect, SignalEffect::Handle) && require_restorer && action.restorer() == 0 {
            return Err(SignalDeliveryError::RestorerMissing);
        }

        self.pending_mask &= !signal_bit(signal);
        let info = self.pending_info[signal];
        self.pending_info[signal] = QueuedSignalInfo::signal(0);
        let previous_mask = self.blocked_mask;
        if matches!(effect, SignalEffect::Handle) {
            self.blocked_mask = delivery_blocked_mask(previous_mask, signal, action);
            if action.flags() & SA_RESETHAND != 0 {
                self.actions[signal] = SignalAction::default_action();
            }
        }

        Ok(Some(SignalDelivery::new(
            signal,
            action,
            effect,
            previous_mask,
            if info.signal_number() == signal {
                info
            } else {
                QueuedSignalInfo::signal(signal)
            },
        )))
    }

    // complete_delivery 是 任务模型 的辅助函数，负责 complete delivery 相关的状态更新或结果计算。
    pub fn complete_delivery(&mut self, previous_mask: usize) {
        self.blocked_mask = sanitize_signal_mask(previous_mask);
    }

    // abort_delivery 是 任务模型 的辅助函数，负责 abort delivery 相关的状态更新或结果计算。
    pub fn abort_delivery(&mut self, delivery: SignalDelivery) {
        self.blocked_mask = sanitize_signal_mask(delivery.previous_mask());
        if matches!(
            delivery.effect(),
            SignalEffect::Pending | SignalEffect::Handle
        ) {
            self.pending_info[delivery.signal()] = delivery.info();
            self.pending_mask |= signal_bit(delivery.signal());
        }
    }

    // 维护 clear pending signal 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    pub fn clear_pending_signal(&mut self, signal: usize) -> Result<(), SignalActionError> {
        validate_signal(signal)?;
        self.pending_mask &= !signal_bit(signal);
        Ok(())
    }
}

// SignalActionError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignalActionError {
    ImmutableSignal,
    InvalidSignal,
}

// SignalStackError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignalStackError {
    CurrentlyOnStack,
    InvalidFlags,
    StackTooSmall,
}

// SignalMaskError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignalMaskError {
    InvalidHow,
}

// SignalDeliveryError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignalDeliveryError {
    Action(SignalActionError),
    RestorerMissing,
}

// 为 SignalDeliveryError 实现 From<SignalActionError>，让该类型满足上层抽象接口。
impl From<SignalActionError> for SignalDeliveryError {
    // from 是 任务模型 的辅助函数，负责 from 相关的状态更新或结果计算。
    fn from(error: SignalActionError) -> Self {
        Self::Action(error)
    }
}

// SignalEffect 列出任务模型的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignalEffect {
    Ignore,
    Pending,
    Handle,
    Terminate,
    Stop,
    Continue,
}

// SignalDelivery 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignalDelivery {
    signal: usize,
    action: SignalAction,
    effect: SignalEffect,
    previous_mask: usize,
    info: QueuedSignalInfo,
}

// 集中实现 SignalDelivery 的方法，确保字段不变量只在类型内部被维护。
impl SignalDelivery {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        signal: usize,
        action: SignalAction,
        effect: SignalEffect,
        previous_mask: usize,
        info: QueuedSignalInfo,
    ) -> Self {
        Self {
            signal,
            action,
            effect,
            previous_mask,
            info,
        }
    }

    // 返回 signal 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn signal(self) -> usize {
        self.signal
    }

    // 返回 action 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn action(self) -> SignalAction {
        self.action
    }

    // 返回 effect 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn effect(self) -> SignalEffect {
        self.effect
    }

    // 返回 previous mask 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn previous_mask(self) -> usize {
        self.previous_mask
    }

    // 返回 info 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn info(self) -> QueuedSignalInfo {
        self.info
    }

    // 返回 uses signal stack 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn uses_signal_stack(self) -> bool {
        self.action.flags() & SA_ONSTACK != 0
    }
}

// 维护 signal is valid 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub const fn signal_is_valid(signal: usize) -> bool {
    signal > 0 && signal <= SIGNAL_COUNT
}

// 维护 signal bit 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub const fn signal_bit(signal: usize) -> usize {
    if signal_is_valid(signal) {
        1usize << (signal - 1)
    } else {
        0
    }
}

// 维护 first signal in mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub fn first_signal_in_mask(mask: usize) -> Option<usize> {
    if mask == 0 {
        None
    } else {
        Some(mask.trailing_zeros() as usize + 1)
    }
}

// 维护 sanitize signal mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub const fn sanitize_signal_mask(mask: usize) -> usize {
    mask & !IMMUTABLE_SIGNAL_MASK
}

// 维护 signal is blocked 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub const fn signal_is_blocked(signal: usize, blocked_mask: usize) -> bool {
    !signal_is_immutable(signal) && (blocked_mask & signal_bit(signal)) != 0
}

// 维护 signal default effect 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub const fn signal_default_effect(signal: usize) -> Result<SignalEffect, SignalActionError> {
    if !signal_is_valid(signal) {
        return Err(SignalActionError::InvalidSignal);
    }
    match signal {
        SIGCHLD | SIGURG | SIGWINCH => Ok(SignalEffect::Ignore),
        SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU => Ok(SignalEffect::Stop),
        SIGCONT => Ok(SignalEffect::Continue),
        _ => Ok(SignalEffect::Terminate),
    }
}

// 维护 signal effect 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub const fn signal_effect(
    signal: usize,
    action: SignalAction,
    blocked_mask: usize,
) -> Result<SignalEffect, SignalActionError> {
    if !signal_is_valid(signal) {
        return Err(SignalActionError::InvalidSignal);
    }
    if action.handler() == SIG_IGN {
        return Ok(SignalEffect::Ignore);
    }
    if action.handler() != SIG_DFL {
        if signal_is_blocked(signal, blocked_mask) {
            return Ok(SignalEffect::Pending);
        }
        return Ok(SignalEffect::Handle);
    }
    let effect = match signal_default_effect(signal) {
        Ok(effect) => effect,
        Err(error) => return Err(error),
    };
    if matches!(effect, SignalEffect::Ignore) {
        Ok(effect)
    } else if signal_is_blocked(signal, blocked_mask) {
        Ok(SignalEffect::Pending)
    } else {
        Ok(effect)
    }
}

// 维护 apply signal mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub const fn apply_signal_mask(
    current: usize,
    how: usize,
    mask: usize,
) -> Result<usize, SignalMaskError> {
    let current = sanitize_signal_mask(current);
    let mask = sanitize_signal_mask(mask);
    match how {
        SIG_BLOCK => Ok(current | mask),
        SIG_UNBLOCK => Ok(current & !mask),
        SIG_SETMASK => Ok(mask),
        _ => Err(SignalMaskError::InvalidHow),
    }
}

// 维护 delivery blocked mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub const fn delivery_blocked_mask(current: usize, signal: usize, action: SignalAction) -> usize {
    let mut next = sanitize_signal_mask(current | action.mask());
    if action.flags() & SA_NODEFER == 0 {
        next = sanitize_signal_mask(next | signal_bit(signal));
    }
    next
}

// 维护 signal is immutable 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub const fn signal_is_immutable(signal: usize) -> bool {
    signal == SIGKILL || signal == SIGSTOP
}

// 维护 signal exit code 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
pub const fn signal_exit_code(signal: usize) -> i32 {
    (128 + signal) as i32
}

// 校验 signal，提前拒绝越界、空指针或不受支持的组合。
pub fn validate_signal(signal: usize) -> Result<(), SignalActionError> {
    if signal_is_valid(signal) {
        Ok(())
    } else {
        Err(SignalActionError::InvalidSignal)
    }
}

// 校验 mutable signal，提前拒绝越界、空指针或不受支持的组合。
pub fn validate_mutable_signal(signal: usize) -> Result<(), SignalActionError> {
    validate_signal(signal)?;
    if signal_is_immutable(signal) {
        Err(SignalActionError::ImmutableSignal)
    } else {
        Ok(())
    }
}

// 写入 i32，同时集中处理短写、地址错误或输出失败。
fn write_i32(raw: &mut [u8], offset: usize, value: i32) {
    raw[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

// 写入 usize，同时集中处理短写、地址错误或输出失败。
fn write_usize(raw: &mut [u8], offset: usize, value: usize) {
    raw[offset..offset + core::mem::size_of::<usize>()].copy_from_slice(&value.to_le_bytes());
}

// 引入 tests 子模块，将tests 相关逻辑从当前入口拆开。
#[cfg(test)]
mod tests {
    use super::*;

    // 维护 queued signal info survives pending take 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    #[test]
    fn queued_signal_info_survives_pending_take() {
        let mut state = SignalState::new();
        let signal = SIGUSR1;
        let info = QueuedSignalInfo::queued(signal, -1, 7, 8, 0x1234);

        assert_eq!(
            state.replace_blocked_mask(SIG_BLOCK, signal_bit(signal)),
            Ok(0)
        );
        assert_eq!(state.apply_signal_info(info), Ok(SignalEffect::Pending));
        assert_eq!(
            state.take_pending_signal_info(signal_bit(signal)),
            Some(info)
        );
        assert_eq!(state.take_pending_signal_info(signal_bit(signal)), None);
    }

    // 维护 queued signal info reaches delivery frame plan 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    #[test]
    fn queued_signal_info_reaches_delivery_frame_plan() {
        let mut state = SignalState::new();
        let signal = SIGUSR2;
        let action = SignalAction::new(0x4000, 0, 0, 0);
        let info = QueuedSignalInfo::queued(signal, -1, 9, 10, 0x5566);

        assert_eq!(
            state.replace_action(signal, action),
            Ok(SignalAction::default_action())
        );
        assert_eq!(state.apply_signal_info(info), Ok(SignalEffect::Handle));
        let delivery = state.begin_delivery(false).unwrap().unwrap();
        assert_eq!(delivery.signal(), signal);
        assert_eq!(delivery.effect(), SignalEffect::Handle);
        assert_eq!(delivery.info(), info);
    }
}
