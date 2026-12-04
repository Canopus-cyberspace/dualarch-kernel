use super::*;

// UserIoVecs 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
pub(super) struct UserIoVecs {
    pub(super) table: usize,
    pub(super) count: usize,
    pub(super) total_len: usize,
}

// UserIoVecCursor 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
pub(super) struct UserIoVecCursor {
    vectors: UserIoVecs,
    index: usize,
    offset: usize,
}

// 集中实现 UserIoVecCursor 的方法，确保字段不变量只在类型内部被维护。
impl UserIoVecCursor {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub(super) const fn new(vectors: UserIoVecs) -> Self {
        Self {
            vectors,
            index: 0,
            offset: 0,
        }
    }

    // next_span 是 系统调用兼容层 的辅助函数，负责 next span 相关的状态更新或结果计算。
    pub(super) fn next_span<R: UserMemoryReader>(
        &mut self,
        memory: &R,
    ) -> Result<(usize, usize), SyscallError> {
        self.try_next_span(memory)?.ok_or(SyscallError::Fault)
    }

    // try_next_span 是 系统调用兼容层 的辅助函数，负责 try next span 相关的状态更新或结果计算。
    pub(super) fn try_next_span<R: UserMemoryReader>(
        &mut self,
        memory: &R,
    ) -> Result<Option<(usize, usize)>, SyscallError> {
        while self.index < self.vectors.count {
            let (base, len) = copy_user_iovec_at(memory, self.vectors.table, self.index)?;
            if self.offset < len {
                let address = base.checked_add(self.offset).ok_or(SyscallError::Fault)?;
                return Ok(Some((address, len - self.offset)));
            }
            self.index += 1;
            self.offset = 0;
        }
        Ok(None)
    }

    // advance 是 系统调用兼容层 的辅助函数，负责 advance 相关的状态更新或结果计算。
    pub(super) fn advance(&mut self, len: usize) {
        self.offset += len;
    }
}

// 在用户空间和内核缓冲之间复制 user iovecs，所有访问都经过地址边界校验。
pub(super) fn copy_user_iovecs<R: UserMemoryReader>(
    memory: &R,
    iov: usize,
    iovcnt: usize,
) -> Result<UserIoVecs, SyscallError> {
    if iovcnt > IOV_MAX {
        return Err(SyscallError::Invalid);
    }
    if iovcnt != 0 && iov == 0 {
        return Err(SyscallError::Fault);
    }

    let mut total_len = 0usize;
    let mut index = 0usize;
    while index < iovcnt {
        let (_, len) = copy_user_iovec_at(memory, iov, index)?;
        total_len = total_len.checked_add(len).ok_or(SyscallError::Invalid)?;
        if total_len > isize::MAX as usize {
            return Err(SyscallError::Invalid);
        }
        index += 1;
    }
    Ok(UserIoVecs {
        table: iov,
        count: iovcnt,
        total_len,
    })
}

// 在用户空间和内核缓冲之间复制 user iovec at，所有访问都经过地址边界校验。
pub(super) fn copy_user_iovec_at<R: UserMemoryReader>(
    memory: &R,
    iov: usize,
    index: usize,
) -> Result<(usize, usize), SyscallError> {
    let offset = index.checked_mul(IOVEC_SIZE).ok_or(SyscallError::Fault)?;
    let entry_ptr = iov.checked_add(offset).ok_or(SyscallError::Fault)?;
    let mut raw = [0u8; IOVEC_SIZE];
    copy_from_user(memory, entry_ptr, &mut raw).map_err(|_| SyscallError::Fault)?;
    Ok((read_iovec_usize_le(&raw, 0), read_iovec_usize_le(&raw, 8)))
}

// checked_partial_io_total 是 系统调用兼容层 的辅助函数，负责 checked partial io total 相关的状态更新或结果计算。
pub(super) fn checked_partial_io_total(
    total: usize,
    delta: usize,
) -> Result<Option<usize>, SyscallError> {
    match total.checked_add(delta) {
        Some(value) if value <= isize::MAX as usize => Ok(Some(value)),
        _ if total != 0 => Ok(None),
        _ => Err(SyscallError::Invalid),
    }
}

// 在用户空间和内核缓冲之间复制 user iovecs to kernel buffer，所有访问都经过地址边界校验。
pub(super) fn copy_user_iovecs_to_kernel_buffer<R: UserMemoryReader>(
    memory: &R,
    vectors: UserIoVecs,
    max_len: usize,
    out: &mut [u8],
) -> Result<usize, SyscallError> {
    let limit = core::cmp::min(max_len, out.len());
    let mut cursor = UserIoVecCursor::new(vectors);
    let mut copied = 0usize;
    while copied < limit {
        let (base, len) = match cursor.try_next_span(memory)? {
            Some(span) => span,
            None => break,
        };
        let copy_len = core::cmp::min(len, limit - copied);
        let end = copied.checked_add(copy_len).ok_or(SyscallError::Invalid)?;
        copy_from_user(memory, base, &mut out[copied..end]).map_err(|_| SyscallError::Fault)?;
        copied = end;
        cursor.advance(copy_len);
    }
    Ok(copied)
}

// 在用户空间和内核缓冲之间复制 kernel buffer to user iovecs，所有访问都经过地址边界校验。
pub(super) fn copy_kernel_buffer_to_user_iovecs<W: UserMemoryReader + UserMemoryWriter>(
    memory: &W,
    vectors: UserIoVecs,
    bytes: &[u8],
) -> Result<(), SyscallError> {
    let mut cursor = UserIoVecCursor::new(vectors);
    let mut copied = 0usize;
    while copied < bytes.len() {
        let (base, len) = cursor.next_span(memory)?;
        let copy_len = core::cmp::min(len, bytes.len() - copied);
        let end = copied.checked_add(copy_len).ok_or(SyscallError::Invalid)?;
        copy_to_user(memory, base, &bytes[copied..end]).map_err(|_| SyscallError::Fault)?;
        copied = end;
        cursor.advance(copy_len);
    }
    Ok(())
}

// 读取 iovec usize le，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_iovec_usize_le(bytes: &[u8; IOVEC_SIZE], offset: usize) -> usize {
    let mut raw = [0u8; core::mem::size_of::<usize>()];
    raw.copy_from_slice(&bytes[offset..offset + core::mem::size_of::<usize>()]);
    usize::from_le_bytes(raw)
}
