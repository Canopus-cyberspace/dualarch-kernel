use super::*;

// FileSizeLimitCursor 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::core::syscall) struct FileSizeLimitCursor {
    active: bool,
    next_offset: u64,
    limit: u64,
}

// 集中实现 FileSizeLimitCursor 的方法，确保字段不变量只在类型内部被维护。
impl FileSizeLimitCursor {
    // disabled 是 文件写入系统调用 的辅助函数，负责 disabled 相关的状态更新或结果计算。
    pub(in crate::core::syscall) const fn disabled() -> Self {
        Self {
            active: false,
            next_offset: 0,
            limit: u64::MAX,
        }
    }

    // active 是 文件写入系统调用 的辅助函数，负责 active 相关的状态更新或结果计算。
    pub(in crate::core::syscall) const fn active(next_offset: u64, limit: u64) -> Self {
        Self {
            active: true,
            next_offset,
            limit,
        }
    }

    // allowed_len 是 文件写入系统调用 的辅助函数，负责 allowed len 相关的状态更新或结果计算。
    pub(in crate::core::syscall) fn allowed_len(
        self,
        requested: usize,
    ) -> Result<usize, SyscallError> {
        if requested == 0 || !self.active {
            return Ok(requested);
        }
        if self.next_offset >= self.limit {
            return Err(SyscallError::FileTooLarge);
        }
        let remaining = self.limit - self.next_offset;
        if remaining > usize::MAX as u64 {
            Ok(requested)
        } else {
            Ok(min_usize(requested, remaining as usize))
        }
    }

    // advance 是 文件写入系统调用 的辅助函数，负责 advance 相关的状态更新或结果计算。
    pub(in crate::core::syscall) fn advance(&mut self, bytes: usize) -> Result<(), SyscallError> {
        if self.active {
            self.next_offset = self
                .next_offset
                .checked_add(bytes as u64)
                .ok_or(SyscallError::Invalid)?;
        }
        Ok(())
    }
}

// 处理 current file size limit cursor 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(in crate::core::syscall) fn current_file_size_limit_cursor<V: SyscallVfs>(
    fd: usize,
    file_size_limit: u64,
    vfs: &V,
) -> Result<FileSizeLimitCursor, SyscallError> {
    if is_stdio_fd(fd) && !vfs.owns_stdio_fds() {
        return Ok(FileSizeLimitCursor::disabled());
    }
    let stat = vfs.fstat_fd(fd).map_err(map_vfs_runtime_error)?;
    if !stat.kind().is_regular() {
        return Ok(FileSizeLimitCursor::disabled());
    }
    let flags = vfs.fd_status_flags(fd).map_err(map_fd_error)?;
    let offset = if flags & O_APPEND != 0 {
        stat.byte_len()
    } else {
        vfs.lseek_fd(fd, 0, 1).map_err(map_vfs_runtime_error)?
    };
    Ok(FileSizeLimitCursor::active(offset, file_size_limit))
}

// 处理 positioned file size limit cursor 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(in crate::core::syscall) fn positioned_file_size_limit_cursor<V: SyscallVfs>(
    fd: usize,
    offset: u64,
    file_size_limit: u64,
    vfs: &V,
) -> Result<FileSizeLimitCursor, SyscallError> {
    let stat = vfs.fstat_fd(fd).map_err(map_vfs_runtime_error)?;
    if stat.kind().is_regular() {
        Ok(FileSizeLimitCursor::active(offset, file_size_limit))
    } else {
        Ok(FileSizeLimitCursor::disabled())
    }
}
