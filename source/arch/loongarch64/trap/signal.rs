use crate::core::mm::{copy_from_user, copy_to_user, MappingFlags, UserMemoryMapper, PAGE_SIZE};
use crate::core::task::{
    cleanup_thread_exit_futexes, single_abort_signal_delivery, single_begin_signal_delivery,
    single_clear_child_tid, single_complete_signal_delivery, single_pid, single_record_exit,
    single_robust_list, single_signal_stack, ExitCode, ExitState, SignalDelivery,
    SignalDeliveryError, SignalEffect, QUEUED_SIGNAL_INFO_BYTES, SS_DISABLE,
};

use super::{
    consume_process_exit, LoongArchTrapFrame, LOONGARCH_TRAP_ACTION_FATAL,
    LOONGARCH_TRAP_ACTION_RETURN, LOONGARCH_TRAP_ACTION_RETURN_NO_SIGNAL_CHECK,
};

// SIGNAL_RESTORER_REQUIRED 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SIGNAL_RESTORER_REQUIRED: bool = false;
// SIGNAL_STACK_ALIGN 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SIGNAL_STACK_ALIGN: usize = 16;
// SIGNAL_FRAME_MAGIC 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SIGNAL_FRAME_MAGIC: usize = 0x4c41_5349_4746_524d;
// SIGNAL_FRAME_HEADER_WORDS 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SIGNAL_FRAME_HEADER_WORDS: usize = 4;
// TRAP_FRAME_WORDS 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const TRAP_FRAME_WORDS: usize = 36;
// SIGNAL_SIGINFO_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const SIGNAL_SIGINFO_OFFSET: usize = SIGNAL_FRAME_HEADER_WORDS * core::mem::size_of::<usize>();
// LINUX_SIGSET_BYTES 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LINUX_SIGSET_BYTES: usize = 128;
// LINUX_STACK_T_BYTES 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LINUX_STACK_T_BYTES: usize = 24;
// LINUX_UCONTEXT_STACK_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_UCONTEXT_STACK_OFFSET: usize = 16;
// LINUX_UCONTEXT_SIGMASK_OFFSET 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const LINUX_UCONTEXT_SIGMASK_OFFSET: usize = LINUX_UCONTEXT_STACK_OFFSET + LINUX_STACK_T_BYTES;
// LINUX_UCONTEXT_MCONTEXT_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_UCONTEXT_MCONTEXT_OFFSET: usize =
    (LINUX_UCONTEXT_SIGMASK_OFFSET + LINUX_SIGSET_BYTES + 15) & !15;
// LINUX_LOONGARCH_SIGCONTEXT_PC_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_LOONGARCH_SIGCONTEXT_PC_OFFSET: usize = 0;
// LINUX_LOONGARCH_SIGCONTEXT_REGS_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_LOONGARCH_SIGCONTEXT_REGS_OFFSET: usize = core::mem::size_of::<usize>();
// LINUX_LOONGARCH_SIGCONTEXT_FLAGS_OFFSET 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const LINUX_LOONGARCH_SIGCONTEXT_FLAGS_OFFSET: usize =
    LINUX_LOONGARCH_SIGCONTEXT_REGS_OFFSET + 32 * core::mem::size_of::<usize>();
// LINUX_LOONGARCH_SIGCONTEXT_EXT_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const LINUX_LOONGARCH_SIGCONTEXT_EXT_OFFSET: usize = 272;
// SIGNAL_UCONTEXT_BYTES 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SIGNAL_UCONTEXT_BYTES: usize =
    LINUX_UCONTEXT_MCONTEXT_OFFSET + LINUX_LOONGARCH_SIGCONTEXT_EXT_OFFSET;
// SIGNAL_UCONTEXT_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const SIGNAL_UCONTEXT_OFFSET: usize = SIGNAL_SIGINFO_OFFSET + QUEUED_SIGNAL_INFO_BYTES;
// SIGNAL_EXTCONTEXT_END_BYTES 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SIGNAL_EXTCONTEXT_END_BYTES: usize = 16;
// SIGNAL_EXTCONTEXT_END_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const SIGNAL_EXTCONTEXT_END_OFFSET: usize = SIGNAL_UCONTEXT_OFFSET + SIGNAL_UCONTEXT_BYTES;
// SIGNAL_TRAP_FRAME_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const SIGNAL_TRAP_FRAME_OFFSET: usize = SIGNAL_EXTCONTEXT_END_OFFSET + SIGNAL_EXTCONTEXT_END_BYTES;
// SIGNAL_TRAP_FRAME_WORD_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const SIGNAL_TRAP_FRAME_WORD_OFFSET: usize =
    SIGNAL_TRAP_FRAME_OFFSET / core::mem::size_of::<usize>();
// RT_SIGRETURN_TRAMPOLINE 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const RT_SIGRETURN_TRAMPOLINE: [u8; 8] = [
    0x0b, 0x2c, 0xc2, 0x02, // addi.d $a7, $zero, 139
    0x00, 0x00, 0x2b, 0x00, // syscall 0
];
// SIGNAL_TRAMPOLINE_WORDS 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SIGNAL_TRAMPOLINE_WORDS: usize = 1;
// SIGNAL_FRAME_TRAMPOLINE_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const SIGNAL_FRAME_TRAMPOLINE_OFFSET: usize =
    SIGNAL_TRAP_FRAME_OFFSET + TRAP_FRAME_WORDS * core::mem::size_of::<usize>();
// SIGNAL_FRAME_BYTES 是LoongArch64 trap 处理依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SIGNAL_FRAME_BYTES: usize =
    SIGNAL_FRAME_TRAMPOLINE_OFFSET + SIGNAL_TRAMPOLINE_WORDS * core::mem::size_of::<usize>();

// apply_pending_before_user_return 是 LoongArch64 trap 处理 的辅助函数，负责 apply pending before user return 相关的状态更新或结果计算。
pub(super) fn apply_pending_before_user_return(trap: &mut LoongArchTrapFrame) -> usize {
    let delivery = match single_begin_signal_delivery(SIGNAL_RESTORER_REQUIRED) {
        Ok(Some(delivery)) => delivery,
        Ok(None) | Err(SignalDeliveryError::RestorerMissing) => {
            return LOONGARCH_TRAP_ACTION_RETURN
        }
        Err(SignalDeliveryError::Action(_)) => return LOONGARCH_TRAP_ACTION_FATAL,
    };

    match delivery.effect() {
        SignalEffect::Ignore | SignalEffect::Continue => LOONGARCH_TRAP_ACTION_RETURN,
        SignalEffect::Pending => {
            single_abort_signal_delivery(delivery);
            LOONGARCH_TRAP_ACTION_RETURN
        }
        SignalEffect::Stop => LOONGARCH_TRAP_ACTION_FATAL,
        SignalEffect::Terminate => terminate_current(delivery.signal()),
        SignalEffect::Handle => match write_delivery_frame(trap, delivery) {
            Ok(frame_address) => {
                trap.install_signal_handler(delivery, frame_address);
                LOONGARCH_TRAP_ACTION_RETURN
            }
            Err(()) => {
                single_abort_signal_delivery(delivery);
                terminate_current(crate::core::task::SIGSEGV)
            }
        },
    }
}

// consume_rt_sigreturn 是 LoongArch64 trap 处理 的辅助函数，负责 consume rt sigreturn 相关的状态更新或结果计算。
pub(super) fn consume_rt_sigreturn(trap: &mut LoongArchTrapFrame) -> usize {
    match read_delivery_frame(trap.stack_pointer()) {
        Ok((saved, previous_mask)) => {
            single_complete_signal_delivery(previous_mask);
            *trap = saved;
            LOONGARCH_TRAP_ACTION_RETURN_NO_SIGNAL_CHECK
        }
        Err(()) => terminate_current(crate::core::task::SIGSEGV),
    }
}

// terminate_current 是 LoongArch64 trap 处理 的辅助函数，负责 terminate current 相关的状态更新或结果计算。
fn terminate_current(signal: usize) -> usize {
    cleanup_current_thread_exit_futexes();
    let exit = ExitState::new(single_pid(), ExitCode::from_signal(signal));
    single_record_exit(exit);
    consume_process_exit(exit)
}

// cleanup_current_thread_exit_futexes 是 LoongArch64 trap 处理 的辅助函数，负责 cleanup current thread exit futexes 相关的状态更新或结果计算。
fn cleanup_current_thread_exit_futexes() {
    let memory = super::super::mmu::ActiveUserMemory;
    let (robust_head, robust_len) = single_robust_list();
    cleanup_thread_exit_futexes(
        &memory,
        single_pid(),
        single_clear_child_tid(),
        robust_head,
        robust_len,
    );
}

// 写入 delivery frame，同时集中处理短写、地址错误或输出失败。
fn write_delivery_frame(trap: &LoongArchTrapFrame, delivery: SignalDelivery) -> Result<usize, ()> {
    let top = signal_stack_top(trap, delivery);
    let frame_address = top.checked_sub(SIGNAL_FRAME_BYTES).ok_or(())? & !(SIGNAL_STACK_ALIGN - 1);
    if frame_address == 0 {
        return Err(());
    }

    let mut raw = [0u8; SIGNAL_FRAME_BYTES];
    let restorer = restorer_address(frame_address, delivery);
    write_frame_word(&mut raw, 0, SIGNAL_FRAME_MAGIC);
    write_frame_word(&mut raw, 1, delivery.signal());
    write_frame_word(&mut raw, 2, delivery.previous_mask());
    write_frame_word(&mut raw, 3, restorer);
    delivery.info().write_linux_siginfo(
        &mut raw[SIGNAL_SIGINFO_OFFSET..SIGNAL_SIGINFO_OFFSET + QUEUED_SIGNAL_INFO_BYTES],
    );
    trap.write_linux_ucontext(&mut raw, SIGNAL_UCONTEXT_OFFSET, delivery.previous_mask());
    trap.write_signal_frame_words(&mut raw, SIGNAL_TRAP_FRAME_WORD_OFFSET);
    write_rt_sigreturn_trampoline(&mut raw);

    let memory = super::super::mmu::ActiveUserMemory;
    copy_to_user(&memory, frame_address, &raw).map_err(|_| ())?;
    if delivery.action().restorer() == 0 {
        make_trampoline_executable(&memory, restorer)?;
        sync_trampoline();
    }
    Ok(frame_address)
}

// 读取 delivery frame，并在结果进入LoongArch64 trap 处理前完成边界和格式检查。
fn read_delivery_frame(frame_address: usize) -> Result<(LoongArchTrapFrame, usize), ()> {
    if frame_address == 0 {
        return Err(());
    }
    let memory = super::super::mmu::ActiveUserMemory;
    let mut raw = [0u8; SIGNAL_FRAME_BYTES];
    copy_from_user(&memory, frame_address, &mut raw).map_err(|_| ())?;
    if read_frame_word(&raw, 0) != SIGNAL_FRAME_MAGIC {
        return Err(());
    }
    let previous_mask =
        read_frame_word_at(&raw, SIGNAL_UCONTEXT_OFFSET + LINUX_UCONTEXT_SIGMASK_OFFSET);
    let mut trap = LoongArchTrapFrame::from_signal_frame_words(&raw, SIGNAL_TRAP_FRAME_WORD_OFFSET);
    trap.apply_linux_ucontext(&raw, SIGNAL_UCONTEXT_OFFSET);
    Ok((trap, previous_mask))
}

// 维护 signal stack top 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn signal_stack_top(trap: &LoongArchTrapFrame, delivery: SignalDelivery) -> usize {
    if delivery.uses_signal_stack() {
        let stack = single_signal_stack();
        if stack.flags() & SS_DISABLE == 0 && stack.sp() != 0 && stack.size() >= SIGNAL_FRAME_BYTES
        {
            return stack.sp().saturating_add(stack.size());
        }
    }
    trap.stack_pointer()
}

// 计算或更新 restorer address，保持页对齐、权限位和地址边界一致。
fn restorer_address(frame_address: usize, delivery: SignalDelivery) -> usize {
    let restorer = delivery.action().restorer();
    if restorer != 0 {
        restorer
    } else {
        frame_address + SIGNAL_FRAME_TRAMPOLINE_OFFSET
    }
}

// 写入 rt sigreturn trampoline，同时集中处理短写、地址错误或输出失败。
fn write_rt_sigreturn_trampoline(raw: &mut [u8]) {
    let start = SIGNAL_FRAME_TRAMPOLINE_OFFSET;
    let end = start + RT_SIGRETURN_TRAMPOLINE.len();
    raw[start..end].copy_from_slice(&RT_SIGRETURN_TRAMPOLINE);
}

// make_trampoline_executable 是 LoongArch64 trap 处理 的辅助函数，负责 make trampoline executable 相关的状态更新或结果计算。
fn make_trampoline_executable(
    memory: &super::super::mmu::ActiveUserMemory,
    restorer: usize,
) -> Result<(), ()> {
    let page_start = restorer & !(PAGE_SIZE - 1);
    memory
        .protect_user_pages_with_flags(page_start, PAGE_SIZE, MappingFlags::user(true, true, true))
        .map_err(|_| ())
}

// sync_trampoline 是 LoongArch64 trap 处理 的辅助函数，负责 sync trampoline 相关的状态更新或结果计算。
#[cfg(target_arch = "loongarch64")]
fn sync_trampoline() {
    unsafe {
        core::arch::asm!("ibar 0", options(nostack));
    }
}

// sync_trampoline 是 LoongArch64 trap 处理 的辅助函数，负责 sync trampoline 相关的状态更新或结果计算。
#[cfg(not(target_arch = "loongarch64"))]
fn sync_trampoline() {}

// 写入 frame word，同时集中处理短写、地址错误或输出失败。
fn write_frame_word(raw: &mut [u8], slot: usize, value: usize) {
    write_frame_word_at(raw, slot * core::mem::size_of::<usize>(), value);
}

// 写入 frame word at，同时集中处理短写、地址错误或输出失败。
fn write_frame_word_at(raw: &mut [u8], offset: usize, value: usize) {
    let width = core::mem::size_of::<usize>();
    raw[offset..offset + width].copy_from_slice(&value.to_le_bytes());
}

// 读取 frame word，并在结果进入LoongArch64 trap 处理前完成边界和格式检查。
fn read_frame_word(raw: &[u8], slot: usize) -> usize {
    read_frame_word_at(raw, slot * core::mem::size_of::<usize>())
}

// 读取 frame word at，并在结果进入LoongArch64 trap 处理前完成边界和格式检查。
fn read_frame_word_at(raw: &[u8], offset: usize) -> usize {
    let width = core::mem::size_of::<usize>();
    let mut word = [0u8; core::mem::size_of::<usize>()];
    word.copy_from_slice(&raw[offset..offset + width]);
    usize::from_le_bytes(word)
}

// 集中实现 LoongArchTrapFrame 的方法，确保字段不变量只在类型内部被维护。
impl LoongArchTrapFrame {
    // 维护 install signal handler 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    fn install_signal_handler(&mut self, delivery: SignalDelivery, frame_address: usize) {
        self.era = delivery.action().handler();
        self.regs[1] = restorer_address(frame_address, delivery);
        self.regs[3] = frame_address;
        self.regs[4] = delivery.signal();
        self.regs[5] = frame_address + SIGNAL_SIGINFO_OFFSET;
        self.regs[6] = frame_address + SIGNAL_UCONTEXT_OFFSET;
    }

    // 写入 linux ucontext，同时集中处理短写、地址错误或输出失败。
    fn write_linux_ucontext(&self, raw: &mut [u8], base: usize, previous_mask: usize) {
        write_frame_word_at(raw, base, 0);
        write_frame_word_at(raw, base + core::mem::size_of::<usize>(), 0);
        write_signal_stack_snapshot(raw, base + LINUX_UCONTEXT_STACK_OFFSET);
        write_frame_word_at(raw, base + LINUX_UCONTEXT_SIGMASK_OFFSET, previous_mask);

        let mcontext = base + LINUX_UCONTEXT_MCONTEXT_OFFSET;
        write_frame_word_at(
            raw,
            mcontext + LINUX_LOONGARCH_SIGCONTEXT_PC_OFFSET,
            self.era,
        );
        let mut index = 0usize;
        while index < 32 {
            write_frame_word_at(
                raw,
                mcontext
                    + LINUX_LOONGARCH_SIGCONTEXT_REGS_OFFSET
                    + index * core::mem::size_of::<usize>(),
                self.regs[index],
            );
            index += 1;
        }
        write_frame_word_at(raw, mcontext + LINUX_LOONGARCH_SIGCONTEXT_FLAGS_OFFSET, 0);
        write_frame_word_at(raw, SIGNAL_EXTCONTEXT_END_OFFSET, 0);
        write_frame_word_at(
            raw,
            SIGNAL_EXTCONTEXT_END_OFFSET + core::mem::size_of::<usize>(),
            0,
        );
    }

    // apply_linux_ucontext 是 LoongArch64 trap 处理 的辅助函数，负责 apply linux ucontext 相关的状态更新或结果计算。
    fn apply_linux_ucontext(&mut self, raw: &[u8], base: usize) {
        let mcontext = base + LINUX_UCONTEXT_MCONTEXT_OFFSET;
        self.era = read_frame_word_at(raw, mcontext + LINUX_LOONGARCH_SIGCONTEXT_PC_OFFSET);
        let mut index = 1usize;
        while index < 32 {
            self.regs[index] = read_frame_word_at(
                raw,
                mcontext
                    + LINUX_LOONGARCH_SIGCONTEXT_REGS_OFFSET
                    + index * core::mem::size_of::<usize>(),
            );
            index += 1;
        }
        self.regs[0] = 0;
    }

    // 写入 signal frame words，同时集中处理短写、地址错误或输出失败。
    fn write_signal_frame_words(&self, raw: &mut [u8], base_slot: usize) {
        let mut index = 0usize;
        while index < 32 {
            write_frame_word(raw, base_slot + index, self.regs[index]);
            index += 1;
        }
        write_frame_word(raw, base_slot + 32, self.era);
        write_frame_word(raw, base_slot + 33, self.estat);
        write_frame_word(raw, base_slot + 34, self.badv);
        write_frame_word(raw, base_slot + 35, self.prmd);
    }

    // 构造 from signal frame words 对应值，并在入口处建立字段之间的不变量。
    fn from_signal_frame_words(raw: &[u8], base_slot: usize) -> Self {
        let mut regs = [0usize; 32];
        let mut index = 0usize;
        while index < 32 {
            regs[index] = read_frame_word(raw, base_slot + index);
            index += 1;
        }
        Self {
            regs,
            era: read_frame_word(raw, base_slot + 32),
            estat: read_frame_word(raw, base_slot + 33),
            badv: read_frame_word(raw, base_slot + 34),
            prmd: read_frame_word(raw, base_slot + 35),
        }
    }
}

// 写入 signal stack snapshot，同时集中处理短写、地址错误或输出失败。
fn write_signal_stack_snapshot(raw: &mut [u8], base: usize) {
    let stack = single_signal_stack();
    write_frame_word_at(raw, base, stack.sp());
    write_frame_word_at(raw, base + core::mem::size_of::<usize>(), stack.flags());
    write_frame_word_at(raw, base + 2 * core::mem::size_of::<usize>(), stack.size());
}
