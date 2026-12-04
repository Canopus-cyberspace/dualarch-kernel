use super::*;

// 写入 rt sigpending，同时集中处理短写、地址错误或输出失败。
pub(in crate::core::syscall) fn write_rt_sigpending<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    pending_mask: usize,
) -> isize {
    if frame.arg(1) != LINUX_RT_SIGSET_SIZE {
        return SyscallError::Invalid.errno();
    }
    let mask_ptr = frame.arg(0);
    if mask_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    match write_signal_mask(memory, mask_ptr, pending_mask) {
        Ok(()) => 0,
        Err(error) => error.errno(),
    }
}

// 读取 signal stack update，并在结果进入信号系统调用前完成边界和格式检查。
pub(in crate::core::syscall) fn read_signal_stack_update<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
) -> Result<Option<SignalStack>, SyscallError> {
    let stack_ptr = frame.arg(0);
    if stack_ptr == 0 {
        return Ok(None);
    }
    read_signal_stack(memory, stack_ptr).map(Some)
}

// 写入 old signal stack，同时集中处理短写、地址错误或输出失败。
pub(in crate::core::syscall) fn write_old_signal_stack<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    stack: SignalStack,
) -> Result<(), SyscallError> {
    let old_stack_ptr = frame.arg(1);
    if old_stack_ptr == 0 {
        return Ok(());
    }
    write_signal_stack(memory, old_stack_ptr, stack)
}

// 读取 signal action update，并在结果进入信号系统调用前完成边界和格式检查。
pub(in crate::core::syscall) fn read_signal_action_update<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
) -> Result<Option<SignalAction>, SyscallError> {
    if frame.arg(3) != LINUX_RT_SIGSET_SIZE {
        return Err(SyscallError::Invalid);
    }
    let action_ptr = frame.arg(1);
    if action_ptr == 0 {
        return Ok(None);
    }
    read_signal_action(memory, action_ptr).map(Some)
}

// 读取 signal mask update，并在结果进入信号系统调用前完成边界和格式检查。
pub(in crate::core::syscall) fn read_signal_mask_update<R: UserMemoryReader>(
    frame: SyscallFrame,
    memory: &R,
) -> Result<Option<usize>, SyscallError> {
    if frame.arg(3) != LINUX_RT_SIGSET_SIZE {
        return Err(SyscallError::Invalid);
    }
    let mask_ptr = frame.arg(1);
    if mask_ptr == 0 {
        return Ok(None);
    }
    read_signal_mask(memory, mask_ptr).map(Some)
}

// 写入 old signal mask，同时集中处理短写、地址错误或输出失败。
pub(in crate::core::syscall) fn write_old_signal_mask<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    mask: usize,
) -> Result<(), SyscallError> {
    let old_mask_ptr = frame.arg(2);
    if old_mask_ptr == 0 {
        return Ok(());
    }
    write_signal_mask(memory, old_mask_ptr, mask)
}

// 写入 old signal action，同时集中处理短写、地址错误或输出失败。
pub(in crate::core::syscall) fn write_old_signal_action<W: UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &W,
    action: SignalAction,
) -> Result<(), SyscallError> {
    let old_action_ptr = frame.arg(2);
    if old_action_ptr == 0 {
        return Ok(());
    }
    write_signal_action(memory, old_action_ptr, action)
}

// 读取 signal mask，并在结果进入信号系统调用前完成边界和格式检查。
pub(in crate::core::syscall) fn read_signal_mask<R: UserMemoryReader>(
    memory: &R,
    address: usize,
) -> Result<usize, SyscallError> {
    let mut raw = [0u8; LINUX_RT_SIGSET_SIZE];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok(usize::from_le_bytes(raw))
}

// 读取 optional signal mask with size，并在结果进入信号系统调用前完成边界和格式检查。
pub(in crate::core::syscall) fn read_optional_signal_mask_with_size<R: UserMemoryReader>(
    memory: &R,
    mask_ptr: usize,
    sigset_size: usize,
) -> Result<Option<usize>, SyscallError> {
    if mask_ptr == 0 {
        return Ok(None);
    }
    if sigset_size != LINUX_RT_SIGSET_SIZE {
        return Err(SyscallError::Invalid);
    }
    read_signal_mask(memory, mask_ptr).map(Some)
}

// 读取 pselect6 signal mask，并在结果进入信号系统调用前完成边界和格式检查。
pub(in crate::core::syscall) fn read_pselect6_signal_mask<R: UserMemoryReader>(
    memory: &R,
    argument_ptr: usize,
) -> Result<Option<usize>, SyscallError> {
    if argument_ptr == 0 {
        return Ok(None);
    }
    let mut raw = [0u8; core::mem::size_of::<usize>() * 2];
    copy_from_user(memory, argument_ptr, &mut raw).map_err(|_| SyscallError::Fault)?;
    let mask_ptr = read_usize_field(&raw, 0);
    let sigset_size = read_usize_field(&raw, core::mem::size_of::<usize>());
    read_optional_signal_mask_with_size(memory, mask_ptr, sigset_size)
}

// 写入 signal mask，同时集中处理短写、地址错误或输出失败。
pub(in crate::core::syscall) fn write_signal_mask<W: UserMemoryWriter>(
    memory: &W,
    address: usize,
    mask: usize,
) -> Result<(), SyscallError> {
    copy_to_user(memory, address, &mask.to_le_bytes()).map_err(|_| SyscallError::Fault)
}

// 读取 signal stack，并在结果进入信号系统调用前完成边界和格式检查。
pub(in crate::core::syscall) fn read_signal_stack<R: UserMemoryReader>(
    memory: &R,
    address: usize,
) -> Result<SignalStack, SyscallError> {
    let mut raw = [0u8; LINUX_STACK_T_SIZE];
    copy_from_user(memory, address, &mut raw).map_err(|_| SyscallError::Fault)?;
    let sp = read_usize_field(&raw, LINUX_STACK_SP_OFFSET);
    let flags = read_u32_field(&raw, LINUX_STACK_FLAGS_OFFSET);
    let size = read_usize_field(&raw, LINUX_STACK_SIZE_OFFSET);
    SignalStack::new(sp, flags, size).map_err(map_signal_stack_error)
}

// 写入 signal stack，同时集中处理短写、地址错误或输出失败。
pub(in crate::core::syscall) fn write_signal_stack<W: UserMemoryWriter>(
    memory: &W,
    address: usize,
    stack: SignalStack,
) -> Result<(), SyscallError> {
    let mut raw = [0u8; LINUX_STACK_T_SIZE];
    write_usize_field(&mut raw, LINUX_STACK_SP_OFFSET, stack.sp());
    write_u32_field(&mut raw, LINUX_STACK_FLAGS_OFFSET, stack.flags());
    write_usize_field(&mut raw, LINUX_STACK_SIZE_OFFSET, stack.size());
    copy_to_user(memory, address, &raw).map_err(|_| SyscallError::Fault)
}

// 读取 signal action，并在结果进入信号系统调用前完成边界和格式检查。
pub(in crate::core::syscall) fn read_signal_action<R: UserMemoryReader>(
    memory: &R,
    address: usize,
) -> Result<SignalAction, SyscallError> {
    let mut raw = [0u8; LINUX_SIGACTION_RESTORER_SIZE];
    copy_from_user(
        memory,
        address,
        &mut raw[..LINUX_SIGACTION_NO_RESTORER_SIZE],
    )
    .map_err(|_| SyscallError::Fault)?;
    let flags = read_usize_field(&raw, LINUX_SIGACTION_FLAGS_OFFSET);
    if flags & SA_RESTORER != 0 {
        let tail_address = address
            .checked_add(LINUX_SIGACTION_NO_RESTORER_SIZE)
            .ok_or(SyscallError::Fault)?;
        copy_from_user(
            memory,
            tail_address,
            &mut raw[LINUX_SIGACTION_NO_RESTORER_SIZE..LINUX_SIGACTION_RESTORER_SIZE],
        )
        .map_err(|_| SyscallError::Fault)?;
        return Ok(SignalAction::new(
            read_usize_field(&raw, LINUX_SIGACTION_HANDLER_OFFSET),
            flags,
            read_usize_field(&raw, LINUX_SIGACTION_RESTORER_OFFSET),
            read_usize_field(&raw, LINUX_SIGACTION_RESTORER_MASK_OFFSET),
        ));
    }
    Ok(SignalAction::new(
        read_usize_field(&raw, LINUX_SIGACTION_HANDLER_OFFSET),
        flags,
        0,
        read_usize_field(&raw, LINUX_SIGACTION_NO_RESTORER_MASK_OFFSET),
    ))
}

// 写入 signal action，同时集中处理短写、地址错误或输出失败。
pub(in crate::core::syscall) fn write_signal_action<W: UserMemoryWriter>(
    memory: &W,
    address: usize,
    action: SignalAction,
) -> Result<(), SyscallError> {
    let mut raw = [0u8; LINUX_SIGACTION_RESTORER_SIZE];
    write_usize_field(&mut raw, LINUX_SIGACTION_HANDLER_OFFSET, action.handler());
    write_usize_field(&mut raw, LINUX_SIGACTION_FLAGS_OFFSET, action.flags());
    if action.flags() & SA_RESTORER != 0 {
        write_usize_field(&mut raw, LINUX_SIGACTION_RESTORER_OFFSET, action.restorer());
        write_usize_field(
            &mut raw,
            LINUX_SIGACTION_RESTORER_MASK_OFFSET,
            action.mask(),
        );
        copy_to_user(memory, address, &raw).map_err(|_| SyscallError::Fault)
    } else {
        write_usize_field(
            &mut raw,
            LINUX_SIGACTION_NO_RESTORER_MASK_OFFSET,
            action.mask(),
        );
        copy_to_user(memory, address, &raw[..LINUX_SIGACTION_NO_RESTORER_SIZE])
            .map_err(|_| SyscallError::Fault)
    }
}

// 读取 usize field，并在结果进入信号系统调用前完成边界和格式检查。
pub(in crate::core::syscall) fn read_usize_field(bytes: &[u8], offset: usize) -> usize {
    let mut raw = [0u8; core::mem::size_of::<usize>()];
    raw.copy_from_slice(&bytes[offset..offset + core::mem::size_of::<usize>()]);
    usize::from_le_bytes(raw)
}

// 读取 u32 field，并在结果进入信号系统调用前完成边界和格式检查。
pub(in crate::core::syscall) fn read_u32_field(bytes: &[u8], offset: usize) -> usize {
    let mut raw = [0u8; core::mem::size_of::<u32>()];
    raw.copy_from_slice(&bytes[offset..offset + core::mem::size_of::<u32>()]);
    u32::from_le_bytes(raw) as usize
}

// 写入 usize field，同时集中处理短写、地址错误或输出失败。
pub(in crate::core::syscall) fn write_usize_field(bytes: &mut [u8], offset: usize, value: usize) {
    bytes[offset..offset + core::mem::size_of::<usize>()].copy_from_slice(&value.to_le_bytes());
}

// 写入 u32 field，同时集中处理短写、地址错误或输出失败。
pub(in crate::core::syscall) fn write_u32_field(bytes: &mut [u8], offset: usize, value: usize) {
    bytes[offset..offset + core::mem::size_of::<u32>()]
        .copy_from_slice(&(value as u32).to_le_bytes());
}

// 将 signal action error 映射为调用方需要的错误码或状态。
pub(in crate::core::syscall) fn map_signal_action_error(error: SignalActionError) -> SyscallError {
    match error {
        SignalActionError::ImmutableSignal | SignalActionError::InvalidSignal => {
            SyscallError::Invalid
        }
    }
}

// 将 signal stack error 映射为调用方需要的错误码或状态。
pub(in crate::core::syscall) fn map_signal_stack_error(error: SignalStackError) -> SyscallError {
    match error {
        SignalStackError::CurrentlyOnStack | SignalStackError::InvalidFlags => {
            SyscallError::Invalid
        }
        SignalStackError::StackTooSmall => SyscallError::NoMemory,
    }
}

// 将 signal mask error 映射为调用方需要的错误码或状态。
pub(in crate::core::syscall) fn map_signal_mask_error(error: SignalMaskError) -> SyscallError {
    match error {
        SignalMaskError::InvalidHow => SyscallError::Invalid,
    }
}
