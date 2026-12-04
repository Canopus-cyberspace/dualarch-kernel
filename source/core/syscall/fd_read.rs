use super::*;

// sys_getdents64 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_getdents64<R: UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let fd = frame.arg(0);
    let dirp = frame.arg(1);
    let count = frame.arg(2);
    if count == 0 {
        return 0;
    }
    if dirp == 0 {
        return SyscallError::Fault.errno();
    }
    if count > isize::MAX as usize {
        return SyscallError::Invalid.errno();
    }

    let mut written = 0usize;
    while written < count {
        let entry = match vfs.dir_entry_at_fd(fd) {
            Ok(Some(entry)) => entry,
            Ok(None) => return written as isize,
            Err(error) => return map_vfs_runtime_error(error).errno(),
        };
        let record_len = linux_dirent64_record_len(entry.name().len());
        if record_len > count - written {
            if written == 0 {
                return SyscallError::Invalid.errno();
            }
            return written as isize;
        }

        let mut record = [0u8; LINUX_DIRENT64_MAX_SIZE];
        let encoded = match encode_linux_dirent64(entry, &mut record) {
            Ok(len) => len,
            Err(error) => return error.errno(),
        };
        let target = match dirp.checked_add(written) {
            Some(address) => address,
            None => return SyscallError::Fault.errno(),
        };
        if copy_to_user(memory, target, &record[..encoded]).is_err() {
            return SyscallError::Fault.errno();
        }
        if let Err(error) = vfs.set_fd_offset(fd, entry.next_offset()) {
            return map_fd_error(error).errno();
        }
        written += encoded;
    }

    written as isize
}

// sys_close 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_close<V: SyscallVfs>(frame: SyscallFrame, vfs: &V) -> isize {
    match vfs.close_fd(frame.arg(0)) {
        Ok(()) => 0,
        Err(error) => map_fd_error(error).errno(),
    }
}

// sys_close_range 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_close_range<V: SyscallVfs>(frame: SyscallFrame, vfs: &V) -> isize {
    let first = frame.arg(0);
    let last = frame.arg(1);
    let flags = frame.arg(2);
    if first > last {
        return SyscallError::Invalid.errno();
    }
    if flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) != 0 {
        return SyscallError::Invalid.errno();
    }
    if flags & CLOSE_RANGE_UNSHARE != 0 {
        if let Err(error) = vfs.unshare_fd_table() {
            return map_fd_error(error).errno();
        }
    }
    if first >= FD_TABLE_CAPACITY {
        return 0;
    }

    let end = min_usize(last, FD_TABLE_CAPACITY - 1);
    let mut fd = first;
    while fd <= end {
        let result = if flags & CLOSE_RANGE_CLOEXEC != 0 {
            vfs.set_fd_close_on_exec(fd, true)
        } else {
            vfs.close_fd(fd)
        };
        match result {
            Ok(()) | Err(FdError::BadFileDescriptor) => {}
            Err(error) => return map_fd_error(error).errno(),
        }
        fd += 1;
    }
    0
}

// sys_ftruncate 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_ftruncate<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    file_size_limit: u64,
) -> isize {
    if frame.arg(1) > isize::MAX as usize {
        return SyscallError::Invalid.errno();
    }
    if frame.arg(1) as u64 > file_size_limit {
        return SyscallError::FileTooLarge.errno();
    }
    match vfs.truncate_fd(frame.arg(0), frame.arg(1) as u64) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_fallocate 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_fallocate<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    file_size_limit: u64,
) -> isize {
    // FALLOC_FL_KEEP_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
    const FALLOC_FL_KEEP_SIZE: usize = 0x01;
    // FALLOC_FL_PUNCH_HOLE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    const FALLOC_FL_PUNCH_HOLE: usize = 0x02;
    // FALLOC_FL_ZERO_RANGE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    const FALLOC_FL_ZERO_RANGE: usize = 0x10;
    // FALLOC_SUPPORTED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
    const FALLOC_SUPPORTED: usize =
        FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE;

    let fd = frame.arg(0);
    let mode = frame.arg(1);
    let offset = frame.arg(2);
    let len = frame.arg(3);
    if mode & !FALLOC_SUPPORTED != 0 {
        return SyscallError::NotSupported.errno();
    }
    let keep_size = mode & FALLOC_FL_KEEP_SIZE != 0;
    let punch_hole = mode & FALLOC_FL_PUNCH_HOLE != 0;
    let zero_range = mode & FALLOC_FL_ZERO_RANGE != 0;
    if punch_hole && (!keep_size || zero_range) {
        return SyscallError::Invalid.errno();
    }
    if len == 0 || offset > isize::MAX as usize || len > isize::MAX as usize {
        return SyscallError::Invalid.errno();
    }
    let end = match offset.checked_add(len) {
        Some(value) if value <= isize::MAX as usize => value,
        _ => return SyscallError::Invalid.errno(),
    };
    let stat = match vfs.fstat_fd(fd) {
        Ok(stat) => stat,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if !stat.kind().is_regular() {
        return SyscallError::Invalid.errno();
    }
    match vfs.fd_writable(fd) {
        Ok(true) => {}
        Ok(false) => return SyscallError::BadFileDescriptor.errno(),
        Err(error) => return map_vfs_runtime_error(error).errno(),
    }

    if punch_hole || zero_range {
        return fallocate_zero_range(
            vfs,
            fd,
            offset as u64,
            end as u64,
            stat.byte_len(),
            keep_size,
            zero_range,
            file_size_limit,
        );
    }

    if keep_size {
        return 0;
    }
    if stat.byte_len() >= end as u64 {
        return 0;
    }
    if end as u64 > file_size_limit {
        return SyscallError::FileTooLarge.errno();
    }
    match vfs.truncate_fd(fd, end as u64) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// fallocate_zero_range 是 系统调用兼容层 的辅助函数，负责 fallocate zero range 相关的状态更新或结果计算。
fn fallocate_zero_range<V: SyscallVfs>(
    vfs: &V,
    fd: usize,
    offset: u64,
    end: u64,
    current_len: u64,
    keep_size: bool,
    grow_for_zero_range: bool,
    file_size_limit: u64,
) -> isize {
    if !keep_size && end > file_size_limit {
        return SyscallError::FileTooLarge.errno();
    }
    if grow_for_zero_range && !keep_size && end > current_len {
        match vfs.truncate_fd(fd, end) {
            Ok(()) => {}
            Err(error) => return map_vfs_runtime_error(error).errno(),
        }
    }

    let zero_end = if keep_size {
        core::cmp::min(end, current_len)
    } else {
        end
    };
    if offset >= zero_end {
        return 0;
    }

    match vfs.zero_fd_range(fd, offset, zero_end) {
        Ok(()) => return 0,
        Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath | VfsError::UnsupportedRootfs)) => {}
        Err(error) => return map_vfs_runtime_error(error).errno(),
    }

    let zeros = [0u8; READ_CHUNK];
    let mut cursor = offset;
    while cursor < zero_end {
        let remaining = (zero_end - cursor) as usize;
        let chunk_len = min_usize(READ_CHUNK, remaining);
        match vfs.write_fd_at(fd, cursor, &zeros[..chunk_len]) {
            Ok(written) if written == chunk_len => {
                cursor += written as u64;
            }
            Ok(_) => return SyscallError::NoSpace.errno(),
            Err(error) => return map_vfs_runtime_error(error).errno(),
        }
    }
    0
}

// sys_fsync 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_fsync<V: SyscallVfs>(frame: SyscallFrame, vfs: &V) -> isize {
    match vfs.sync_fd(frame.arg(0)) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_sync 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sync<V: SyscallVfs>(vfs: &V) -> isize {
    match vfs.sync_all() {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_syncfs 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_syncfs<V: SyscallVfs>(frame: SyscallFrame, vfs: &V) -> isize {
    match vfs.fstat_fd(frame.arg(0)) {
        Ok(_) => sys_sync(vfs),
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_sync_file_range 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_sync_file_range<V: SyscallVfs>(frame: SyscallFrame, vfs: &V) -> isize {
    let fd = frame.arg(0);
    let offset = frame.arg(1);
    let nbytes = frame.arg(2);
    let flags = frame.arg(3);
    if flags & !SYNC_FILE_RANGE_SUPPORTED != 0 {
        return SyscallError::Invalid.errno();
    }
    if offset > isize::MAX as usize || nbytes > isize::MAX as usize {
        return SyscallError::Invalid.errno();
    }
    let stat = match vfs.fstat_fd(fd) {
        Ok(stat) => stat,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if !stat.kind().is_regular() {
        return SyscallError::Invalid.errno();
    }
    match vfs.sync_fd(fd) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_readahead 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_readahead<V: SyscallVfs>(frame: SyscallFrame, vfs: &V) -> isize {
    let fd = frame.arg(0);
    let offset = frame.arg(1);
    let count = frame.arg(2);
    if offset > isize::MAX as usize || count > isize::MAX as usize {
        return SyscallError::Invalid.errno();
    }
    let stat = match vfs.fstat_fd(fd) {
        Ok(stat) => stat,
        Err(error) => return map_vfs_runtime_error(error).errno(),
    };
    if !stat.kind().is_regular() {
        return SyscallError::Invalid.errno();
    }
    match vfs.fd_readable(fd) {
        Ok(true) => 0,
        Ok(false) => SyscallError::BadFileDescriptor.errno(),
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_fcntl 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_fcntl<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    nofile_limit: usize,
    current_pid: Pid,
) -> SyscallOutcome {
    if frame.arg(1) == F_SETLKW {
        return sys_fcntl_setlkw(frame, memory, vfs, current_pid);
    }
    SyscallOutcome::Return(sys_fcntl_immediate(
        frame,
        memory,
        vfs,
        nofile_limit,
        current_pid,
    ))
}

// sys_fcntl_immediate 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_fcntl_immediate<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    nofile_limit: usize,
    current_pid: Pid,
) -> isize {
    let fd = frame.arg(0);
    let command = frame.arg(1);
    let value = frame.arg(2);
    match command {
        F_DUPFD => {
            if value >= nofile_limit {
                return SyscallError::Invalid.errno();
            }
            match vfs.duplicate_fd_min(fd, value, false) {
                Ok(new_fd) => limit_new_fd(vfs, new_fd, nofile_limit),
                Err(error) => map_fd_error(error).errno(),
            }
        }
        F_GETFD => {
            if is_stdio_fd(fd) && !vfs.owns_stdio_fds() {
                return 0;
            }
            match vfs.fd_close_on_exec(fd) {
                Ok(true) => FD_CLOEXEC as isize,
                Ok(false) => 0,
                Err(error) => map_fd_error(error).errno(),
            }
        }
        F_SETFD => {
            if value & !FD_CLOEXEC != 0 {
                return SyscallError::Invalid.errno();
            }
            if is_stdio_fd(fd) && !vfs.owns_stdio_fds() {
                return 0;
            }
            match vfs.set_fd_close_on_exec(fd, value & FD_CLOEXEC != 0) {
                Ok(()) => 0,
                Err(error) => map_fd_error(error).errno(),
            }
        }
        F_GETFL => {
            if is_stdio_fd(fd) && !vfs.owns_stdio_fds() {
                return 0x1;
            }
            match vfs.fd_status_flags(fd) {
                Ok(flags) => flags as isize,
                Err(error) => map_fd_error(error).errno(),
            }
        }
        F_SETFL => {
            if value & !F_SETFL_SUPPORTED != 0 {
                return SyscallError::Invalid.errno();
            }
            if is_stdio_fd(fd) && !vfs.owns_stdio_fds() {
                return 0;
            }
            match vfs.set_fd_status_flags(fd, value) {
                Ok(()) => 0,
                Err(error) => map_fd_error(error).errno(),
            }
        }
        F_DUPFD_CLOEXEC => {
            if value >= nofile_limit {
                return SyscallError::Invalid.errno();
            }
            match vfs.duplicate_fd_min(fd, value, true) {
                Ok(new_fd) => limit_new_fd(vfs, new_fd, nofile_limit),
                Err(error) => map_fd_error(error).errno(),
            }
        }
        F_ADD_SEALS => {
            if value > u32::MAX as usize || (value as u32) & !F_SEAL_SUPPORTED_MASK != 0 {
                return SyscallError::Invalid.errno();
            }
            match vfs.fd_add_seals(fd, value as u32) {
                Ok(()) => 0,
                Err(error) => map_vfs_runtime_error(error).errno(),
            }
        }
        F_GET_SEALS => match vfs.fd_get_seals(fd) {
            Ok(seals) => seals as isize,
            Err(error) => map_vfs_runtime_error(error).errno(),
        },
        F_GETLK => sys_fcntl_getlk(memory, vfs, fd, value, current_pid),
        F_SETLK => sys_fcntl_setlk(memory, vfs, fd, value, current_pid, false),
        _ => SyscallError::Unsupported.errno(),
    }
}

// sys_fcntl_getlk 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_fcntl_getlk<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    memory: &R,
    vfs: &V,
    fd: usize,
    user_lock: usize,
    current_pid: Pid,
) -> isize {
    let request = match read_linux_flock(memory, user_lock) {
        Ok(request) => request,
        Err(error) => return error.errno(),
    };
    let result = match vfs.get_record_lock_fd(fd, request, current_pid.value()) {
        Ok(result) => result,
        Err(error) => return map_fd_error(error).errno(),
    };
    let write_result = match result {
        Some(lock) => write_linux_flock(memory, user_lock, lock),
        None => write_linux_flock_unlocked(memory, user_lock, request),
    };
    match write_result {
        Ok(()) => 0,
        Err(error) => error.errno(),
    }
}

// sys_fcntl_setlk 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_fcntl_setlk<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    memory: &R,
    vfs: &V,
    fd: usize,
    user_lock: usize,
    current_pid: Pid,
    wait: bool,
) -> isize {
    let request = match read_linux_flock(memory, user_lock) {
        Ok(request) => request,
        Err(error) => return error.errno(),
    };
    match vfs.set_record_lock_fd(fd, request, current_pid.value(), wait) {
        Ok(()) => 0,
        Err(error) => map_fd_error(error).errno(),
    }
}

// sys_fcntl_setlkw 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_fcntl_setlkw<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> SyscallOutcome {
    let fd = frame.arg(0);
    let user_lock = frame.arg(2);
    let request = match read_linux_flock(memory, user_lock) {
        Ok(request) => request,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };
    match vfs.set_record_lock_fd(fd, request, current_pid.value(), true) {
        Ok(()) => SyscallOutcome::Return(0),
        Err(FdError::WouldBlock) => {
            match vfs.record_lock_wait_key_fd(fd, request, current_pid.value()) {
                Ok(key) => SyscallOutcome::Blocked(SyscallBlock::fd_wait(
                    current_pid,
                    frame,
                    scheduler::WaitChannel::record_lock(key.inode(), key.kind()),
                    0,
                )),
                Err(error) => SyscallOutcome::Return(map_fd_error(error).errno()),
            }
        }
        Err(error) => SyscallOutcome::Return(map_fd_error(error).errno()),
    }
}

// 读取 linux flock，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_linux_flock<R: UserMemoryReader>(
    memory: &R,
    user_lock: usize,
) -> Result<FileRecordLockRequest, SyscallError> {
    if user_lock == 0 {
        return Err(SyscallError::Fault);
    }
    let mut raw = [0u8; LINUX_FLOCK_STRUCT_SIZE];
    copy_from_user(memory, user_lock, &mut raw).map_err(|_| SyscallError::Fault)?;
    let lock_type = match read_i16_field(&raw, LINUX_FLOCK_TYPE_OFFSET) {
        F_RDLCK => FileRecordLockType::Read,
        F_WRLCK => FileRecordLockType::Write,
        F_UNLCK => FileRecordLockType::Unlock,
        _ => return Err(SyscallError::Invalid),
    };
    let whence = read_i16_field(&raw, LINUX_FLOCK_WHENCE_OFFSET);
    if whence < 0 {
        return Err(SyscallError::Invalid);
    }
    Ok(FileRecordLockRequest::new(
        lock_type,
        whence as usize,
        read_i64_field(&raw, LINUX_FLOCK_START_OFFSET),
        read_i64_field(&raw, LINUX_FLOCK_LEN_OFFSET),
    ))
}

// 写入 linux flock，同时集中处理短写、地址错误或输出失败。
fn write_linux_flock<W: UserMemoryWriter>(
    memory: &W,
    user_lock: usize,
    lock: FileRecordLock,
) -> Result<(), SyscallError> {
    let mut raw = [0u8; LINUX_FLOCK_STRUCT_SIZE];
    write_i16_field(
        &mut raw,
        LINUX_FLOCK_TYPE_OFFSET,
        linux_record_lock_type(lock.lock_type()),
    );
    write_i16_field(&mut raw, LINUX_FLOCK_WHENCE_OFFSET, 0);
    write_i64_field(
        &mut raw,
        LINUX_FLOCK_START_OFFSET,
        i64::try_from(lock.start()).map_err(|_| SyscallError::Overflow)?,
    );
    write_i64_field(
        &mut raw,
        LINUX_FLOCK_LEN_OFFSET,
        i64::try_from(lock.len()).map_err(|_| SyscallError::Overflow)?,
    );
    write_i32_field(
        &mut raw,
        LINUX_FLOCK_PID_OFFSET,
        i32::try_from(lock.owner_pid()).unwrap_or(i32::MAX),
    );
    copy_to_user(memory, user_lock, &raw).map_err(|_| SyscallError::Fault)
}

// 写入 linux flock unlocked，同时集中处理短写、地址错误或输出失败。
fn write_linux_flock_unlocked<W: UserMemoryWriter>(
    memory: &W,
    user_lock: usize,
    request: FileRecordLockRequest,
) -> Result<(), SyscallError> {
    let mut raw = [0u8; LINUX_FLOCK_STRUCT_SIZE];
    write_i16_field(&mut raw, LINUX_FLOCK_TYPE_OFFSET, F_UNLCK);
    write_i16_field(
        &mut raw,
        LINUX_FLOCK_WHENCE_OFFSET,
        i16::try_from(request.whence()).map_err(|_| SyscallError::Invalid)?,
    );
    write_i64_field(&mut raw, LINUX_FLOCK_START_OFFSET, request.start());
    write_i64_field(&mut raw, LINUX_FLOCK_LEN_OFFSET, request.len());
    copy_to_user(memory, user_lock, &raw).map_err(|_| SyscallError::Fault)
}

// linux_record_lock_type 是 系统调用兼容层 的辅助函数，负责 linux record lock type 相关的状态更新或结果计算。
const fn linux_record_lock_type(lock_type: FileRecordLockType) -> i16 {
    match lock_type {
        FileRecordLockType::Read => F_RDLCK,
        FileRecordLockType::Write => F_WRLCK,
        FileRecordLockType::Unlock => F_UNLCK,
    }
}

// 读取 i16 field，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_i16_field(raw: &[u8], offset: usize) -> i16 {
    i16::from_le_bytes([raw[offset], raw[offset + 1]])
}

// 读取 i64 field，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_i64_field(raw: &[u8], offset: usize) -> i64 {
    i64::from_le_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
        raw[offset + 4],
        raw[offset + 5],
        raw[offset + 6],
        raw[offset + 7],
    ])
}

// 写入 i16 field，同时集中处理短写、地址错误或输出失败。
fn write_i16_field(raw: &mut [u8], offset: usize, value: i16) {
    raw[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

// 写入 i32 field，同时集中处理短写、地址错误或输出失败。
fn write_i32_field(raw: &mut [u8], offset: usize, value: i32) {
    raw[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

// 写入 i64 field，同时集中处理短写、地址错误或输出失败。
fn write_i64_field(raw: &mut [u8], offset: usize, value: i64) {
    raw[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

// sys_flock 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_flock<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
    current_pid: Pid,
) -> SyscallOutcome {
    let fd = frame.arg(0);
    let flags = frame.arg(1);
    if flags & !(LOCK_SH | LOCK_EX | LOCK_NB | LOCK_UN) != 0 {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }
    let operation = match flags & !LOCK_NB {
        LOCK_SH => FlockOperation::Shared,
        LOCK_EX => FlockOperation::Exclusive,
        LOCK_UN => FlockOperation::Unlock,
        _ => return SyscallOutcome::Return(SyscallError::Invalid.errno()),
    };
    match vfs.flock_fd(fd, operation, flags & LOCK_NB != 0) {
        Ok(()) => SyscallOutcome::Return(0),
        Err(FdError::WouldBlock) if flags & LOCK_NB == 0 => match vfs.flock_wait_key_fd(fd) {
            Ok(key) => SyscallOutcome::Blocked(SyscallBlock::fd_wait(
                current_pid,
                frame,
                scheduler::WaitChannel::flock(key.inode(), key.kind()),
                0,
            )),
            Err(error) => SyscallOutcome::Return(map_fd_error(error).errno()),
        },
        Err(error) => SyscallOutcome::Return(map_fd_error(error).errno()),
    }
}

// sys_fstat 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_fstat<W: UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &W,
    vfs: &V,
) -> isize {
    let statbuf = frame.arg(1);
    if statbuf == 0 {
        return SyscallError::Fault.errno();
    }
    match vfs.fstat_fd(frame.arg(0)) {
        Ok(stat) => write_stat_to_user(memory, statbuf, stat),
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_utimensat 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_utimensat<R: UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let dirfd = frame.arg(0) as isize;
    let path_ptr = frame.arg(1);
    let times = frame.arg(2);
    let flags = frame.arg(3);
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return SyscallError::Invalid.errno();
    }
    let now = current_vfs_timestamp();
    let (access_time, modification_time) = match read_utimensat_times(memory, times, now) {
        Ok(times) => times,
        Err(error) => return error.errno(),
    };

    if path_ptr == 0 {
        if dirfd < 0 {
            return SyscallError::BadFileDescriptor.errno();
        }
        return match vfs.set_times_fd(dirfd as usize, access_time, modification_time, now) {
            Ok(()) => 0,
            Err(error) => map_vfs_runtime_error(error).errno(),
        };
    }

    let mut path = [0u8; SYSCALL_PATH_MAX];
    let path_len = match copy_user_c_string(memory, path_ptr, &mut path) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    if path_len == 0 {
        if flags & AT_EMPTY_PATH == 0 {
            return SyscallError::NoEntry.errno();
        }
        if dirfd == AT_FDCWD {
            return match vfs.set_times_path_at(
                dirfd,
                b".",
                flags & AT_SYMLINK_NOFOLLOW == 0,
                access_time,
                modification_time,
                now,
            ) {
                Ok(()) => 0,
                Err(error) => map_vfs_runtime_error(error).errno(),
            };
        }
        if dirfd < 0 {
            return SyscallError::BadFileDescriptor.errno();
        }
        return match vfs.set_times_fd(dirfd as usize, access_time, modification_time, now) {
            Ok(()) => 0,
            Err(error) => map_vfs_runtime_error(error).errno(),
        };
    }

    match vfs.set_times_path_at(
        dirfd,
        &path[..path_len],
        flags & AT_SYMLINK_NOFOLLOW == 0,
        access_time,
        modification_time,
        now,
    ) {
        Ok(()) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// current_vfs_timestamp 是 系统调用兼容层 的辅助函数，负责 current vfs timestamp 相关的状态更新或结果计算。
fn current_vfs_timestamp() -> VfsTimestamp {
    let time = current_time_value();
    VfsTimestamp::new(time.seconds() as i64, time.subsecond_nanos() as u32)
}

// 读取 utimensat times，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_utimensat_times<R: UserMemoryReader>(
    memory: &R,
    times: usize,
    now: VfsTimestamp,
) -> Result<(Option<VfsTimestamp>, Option<VfsTimestamp>), SyscallError> {
    if times == 0 {
        return Ok((Some(now), Some(now)));
    }
    let mut raw_times = [0u8; 32];
    if copy_from_user(memory, times, &mut raw_times).is_err() {
        return Err(SyscallError::Fault);
    }
    Ok((
        read_utimensat_time(&raw_times, 0, now)?,
        read_utimensat_time(&raw_times, 16, now)?,
    ))
}

// 读取 utimensat time，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_utimensat_time(
    raw_times: &[u8; 32],
    offset: usize,
    now: VfsTimestamp,
) -> Result<Option<VfsTimestamp>, SyscallError> {
    let seconds = read_i64_field(raw_times, offset);
    let nanos = read_i64_field(raw_times, offset + 8);
    match nanos {
        UTIME_NOW => Ok(Some(now)),
        UTIME_OMIT => Ok(None),
        0..=999_999_999 => Ok(Some(VfsTimestamp::new(seconds, nanos as u32))),
        _ => Err(SyscallError::Invalid),
    }
}

// sys_lseek 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_lseek<V: SyscallVfs>(frame: SyscallFrame, vfs: &V) -> isize {
    let offset = frame.arg(1) as i64;
    match vfs.lseek_fd(frame.arg(0), offset, frame.arg(2)) {
        Ok(offset) if offset <= isize::MAX as u64 => offset as isize,
        Ok(_) => SyscallError::Invalid.errno(),
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// sys_read 负责从文件描述符读取数据并写入用户缓冲区。
pub(super) fn sys_read<W: UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &W,
    vfs: &V,
    current_pid: Pid,
) -> SyscallOutcome {
    let fd = frame.arg(0);
    let user_ptr = frame.arg(1);
    let len = frame.arg(2);
    if len == 0 {
        return SyscallOutcome::Return(0);
    }
    if user_ptr == 0 {
        return SyscallOutcome::Return(SyscallError::Fault.errno());
    }
    if len > isize::MAX as usize {
        return SyscallOutcome::Return(SyscallError::Invalid.errno());
    }

    match read_to_user_buffer(fd, user_ptr, len, memory, vfs) {
        Ok(read) => SyscallOutcome::Return(read as isize),
        Err(SyscallError::WouldBlock) => {
            fd_read_block_or_errno(current_pid, SYS_READ, fd, user_ptr, len, vfs)
        }
        Err(error) => SyscallOutcome::Return(error.errno()),
    }
}

// 处理 fd read block or errno 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn fd_read_block_or_errno<V: SyscallVfs>(
    current_pid: Pid,
    syscall_number: usize,
    fd: usize,
    user_ptr: usize,
    len: usize,
    vfs: &V,
) -> SyscallOutcome {
    match vfs.fd_pipe_id(fd) {
        Ok(Some(pipe_id)) => fd_wait_or_errno(
            current_pid,
            SyscallFrame::new(syscall_number, [fd, user_ptr, len, 0, 0, 0]),
            vfs,
            scheduler::WaitChannel::pipe_readable(pipe_id),
            0,
        ),
        Ok(None) => {
            eventfd_read_block_or_errno(current_pid, syscall_number, fd, user_ptr, len, vfs)
        }
        Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
}

// 处理 eventfd read block or errno 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn eventfd_read_block_or_errno<V: SyscallVfs>(
    current_pid: Pid,
    syscall_number: usize,
    fd: usize,
    user_ptr: usize,
    len: usize,
    vfs: &V,
) -> SyscallOutcome {
    match vfs.fd_eventfd_id(fd) {
        Ok(Some(eventfd_id)) => fd_wait_or_errno(
            current_pid,
            SyscallFrame::new(syscall_number, [fd, user_ptr, len, 0, 0, 0]),
            vfs,
            scheduler::WaitChannel::eventfd_readable(eventfd_id),
            0,
        ),
        Ok(None) => {
            timerfd_read_block_or_errno(current_pid, syscall_number, fd, user_ptr, len, vfs)
        }
        Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
}

// 处理 timerfd read block or errno 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
fn timerfd_read_block_or_errno<V: SyscallVfs>(
    current_pid: Pid,
    syscall_number: usize,
    fd: usize,
    user_ptr: usize,
    len: usize,
    vfs: &V,
) -> SyscallOutcome {
    match vfs.fd_timerfd_id(fd) {
        Ok(Some(timerfd_id)) => {
            let wake_micros = match vfs.fd_timerfd_wake_micros(fd, current_monotonic_micros()) {
                Ok(Some(wake_micros)) => wake_micros,
                Ok(None) => 0,
                Err(error) => return SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
            };
            fd_wait_or_errno(
                current_pid,
                SyscallFrame::new(syscall_number, [fd, user_ptr, len, 0, 0, 0]),
                vfs,
                scheduler::WaitChannel::timerfd_readable(timerfd_id),
                wake_micros,
            )
        }
        Ok(None) => {
            signalfd_read_block_or_errno(current_pid, syscall_number, fd, user_ptr, len, vfs)
        }
        Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
}

// 维护 signalfd read block or errno 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn signalfd_read_block_or_errno<V: SyscallVfs>(
    current_pid: Pid,
    syscall_number: usize,
    fd: usize,
    user_ptr: usize,
    len: usize,
    vfs: &V,
) -> SyscallOutcome {
    match vfs.fd_signalfd_id(fd) {
        Ok(Some(_)) => fd_wait_or_errno(
            current_pid,
            SyscallFrame::new(syscall_number, [fd, user_ptr, len, 0, 0, 0]),
            vfs,
            scheduler::WaitChannel::signal(current_pid),
            0,
        ),
        Ok(None) => {
            inotify_read_block_or_errno(current_pid, syscall_number, fd, user_ptr, len, vfs)
        }
        Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
}

// inotify_read_block_or_errno 是 系统调用兼容层 的辅助函数，负责 inotify read block or errno 相关的状态更新或结果计算。
fn inotify_read_block_or_errno<V: SyscallVfs>(
    current_pid: Pid,
    syscall_number: usize,
    fd: usize,
    user_ptr: usize,
    len: usize,
    vfs: &V,
) -> SyscallOutcome {
    match vfs.fd_inotify_id(fd) {
        Ok(Some(inotify_id)) => fd_wait_or_errno(
            current_pid,
            SyscallFrame::new(syscall_number, [fd, user_ptr, len, 0, 0, 0]),
            vfs,
            scheduler::WaitChannel::inotify_readable(inotify_id),
            0,
        ),
        Ok(None) => socket_read_block_or_errno(current_pid, syscall_number, fd, user_ptr, len, vfs),
        Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
}

// socket_read_block_or_errno 是 系统调用兼容层 的辅助函数，负责 socket read block or errno 相关的状态更新或结果计算。
fn socket_read_block_or_errno<V: SyscallVfs>(
    current_pid: Pid,
    syscall_number: usize,
    fd: usize,
    user_ptr: usize,
    len: usize,
    vfs: &V,
) -> SyscallOutcome {
    match vfs.fd_socket_id(fd) {
        Ok(Some(socket_id)) => fd_wait_or_errno(
            current_pid,
            SyscallFrame::new(syscall_number, [fd, user_ptr, len, 0, 0, 0]),
            vfs,
            scheduler::WaitChannel::socket_readable(socket_id),
            0,
        ),
        Ok(None) => SyscallOutcome::Return(SyscallError::WouldBlock.errno()),
        Err(error) => SyscallOutcome::Return(map_vfs_runtime_error(error).errno()),
    }
}

// sys_readv 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_readv<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    current_pid: Pid,
) -> SyscallOutcome {
    let fd = frame.arg(0);
    let iov = frame.arg(1);
    let iovcnt = frame.arg(2);
    let vectors = match copy_user_iovecs(memory, iov, iovcnt) {
        Ok(vectors) => vectors,
        Err(error) => return SyscallOutcome::Return(error.errno()),
    };

    match readv_to_user_buffers(fd, vectors, memory, vfs) {
        Ok(read) => SyscallOutcome::Return(read as isize),
        Err(SyscallError::WouldBlock) => {
            fd_read_block_or_errno(current_pid, SYS_READV, fd, iov, iovcnt, vfs)
        }
        Err(error) => SyscallOutcome::Return(error.errno()),
    }
}

// readv_to_user_buffers 是 系统调用兼容层 的辅助函数，负责 readv to user buffers 相关的状态更新或结果计算。
fn readv_to_user_buffers<W: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    fd: usize,
    vectors: UserIoVecs,
    memory: &W,
    vfs: &V,
) -> Result<usize, SyscallError> {
    let mut total = 0usize;
    let mut index = 0usize;
    while index < vectors.count {
        let (base, len) = match copy_user_iovec_at(memory, vectors.table, index) {
            Ok(entry) => entry,
            Err(_) if total != 0 => break,
            Err(error) => return Err(error),
        };
        let read = match read_to_user_buffer(fd, base, len, memory, vfs) {
            Ok(read) => read,
            Err(_) if total != 0 => break,
            Err(error) => return Err(error),
        };
        match checked_partial_io_total(total, read)? {
            Some(value) => total = value,
            None => break,
        }
        if read < len {
            break;
        }
        index += 1;
    }

    Ok(total)
}

// sys_preadv 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_preadv<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
    offset: usize,
    flags: usize,
) -> isize {
    if let Err(error) = validate_preadv2_flags(flags) {
        return error.errno();
    }
    if offset > isize::MAX as usize {
        return SyscallError::Invalid.errno();
    }
    let vectors = match copy_user_iovecs(memory, frame.arg(1), frame.arg(2)) {
        Ok(vectors) => vectors,
        Err(error) => return error.errno(),
    };
    match readv_at_to_user_buffers(frame.arg(0), vectors, offset as u64, memory, vfs) {
        Ok(read) => read as isize,
        Err(error) => error.errno(),
    }
}

// sys_preadv2 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_preadv2<R: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> isize {
    let flags = frame.arg(5);
    let offset = match preadwritev2_offset(frame.arg(3), frame.arg(4)) {
        Ok(offset) => offset,
        Err(error) => return error.errno(),
    };
    sys_preadv(frame, memory, vfs, offset, flags)
}

// preadwritev2_offset 是 系统调用兼容层 的辅助函数，负责 preadwritev2 offset 相关的状态更新或结果计算。
pub(super) fn preadwritev2_offset(pos_l: usize, pos_h: usize) -> Result<usize, SyscallError> {
    if pos_h == 0 {
        return Ok(pos_l);
    }
    if pos_h > u32::MAX as usize {
        return Err(SyscallError::Invalid);
    }
    let low = (pos_l as u64) & u32::MAX as u64;
    let offset = ((pos_h as u64) << 32) | low;
    if offset > usize::MAX as u64 {
        return Err(SyscallError::Invalid);
    }
    Ok(offset as usize)
}

// readv_at_to_user_buffers 是 系统调用兼容层 的辅助函数，负责 readv at to user buffers 相关的状态更新或结果计算。
pub(super) fn readv_at_to_user_buffers<W: UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    fd: usize,
    vectors: UserIoVecs,
    offset: u64,
    memory: &W,
    vfs: &V,
) -> Result<usize, SyscallError> {
    let mut total = 0usize;
    let mut index = 0usize;
    while index < vectors.count {
        let (base, len) = match copy_user_iovec_at(memory, vectors.table, index) {
            Ok(entry) => entry,
            Err(_) if total != 0 => break,
            Err(error) => return Err(error),
        };
        let read_offset = offset
            .checked_add(total as u64)
            .ok_or(SyscallError::Invalid)?;
        let read = match read_at_to_user_buffer(fd, read_offset, base, len, memory, vfs) {
            Ok(read) => read,
            Err(_) if total != 0 => break,
            Err(error) => return Err(error),
        };
        match checked_partial_io_total(total, read)? {
            Some(value) => total = value,
            None => break,
        }
        if read < len {
            break;
        }
        index += 1;
    }

    Ok(total)
}

// 读取 at to user buffer，并在结果进入系统调用兼容层前完成边界和格式检查。
pub(super) fn read_at_to_user_buffer<W: UserMemoryWriter, V: SyscallVfs>(
    fd: usize,
    offset: u64,
    user_ptr: usize,
    len: usize,
    memory: &W,
    vfs: &V,
) -> Result<usize, SyscallError> {
    if len == 0 {
        return Ok(0);
    }
    if user_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    if len > isize::MAX as usize {
        return Err(SyscallError::Invalid);
    }

    let mut total = 0usize;
    let mut buffer = [0u8; READ_CHUNK];
    while total < len {
        let chunk_len = min_usize(READ_CHUNK, len - total);
        let read_offset = offset
            .checked_add(total as u64)
            .ok_or(SyscallError::Invalid)?;
        let read = match vfs.read_fd_at(fd, read_offset, &mut buffer[..chunk_len]) {
            Ok(read) => read,
            Err(error) => {
                let syscall_error = map_vfs_runtime_error(error);
                if syscall_error == SyscallError::WouldBlock && total != 0 {
                    break;
                }
                return Err(syscall_error);
            }
        };
        if read == 0 {
            break;
        }
        let target = user_ptr.checked_add(total).ok_or(SyscallError::Fault)?;
        if copy_to_user(memory, target, &buffer[..read]).is_err() {
            return Err(SyscallError::Fault);
        }
        total += read;
        if read < chunk_len {
            break;
        }
    }

    Ok(total)
}

// 读取 to user buffer，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_to_user_buffer<W: UserMemoryWriter, V: SyscallVfs>(
    fd: usize,
    user_ptr: usize,
    len: usize,
    memory: &W,
    vfs: &V,
) -> Result<usize, SyscallError> {
    if len == 0 {
        return Ok(0);
    }
    if user_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    if len > isize::MAX as usize {
        return Err(SyscallError::Invalid);
    }

    let mut total = 0usize;
    let mut buffer = [0u8; READ_CHUNK];
    while total < len {
        let chunk_len = min_usize(READ_CHUNK, len - total);
        let bytes = match vfs.read_fd(fd, &mut buffer[..chunk_len]) {
            Ok(bytes) => bytes,
            Err(error) => {
                let syscall_error = map_vfs_runtime_error(error);
                if syscall_error == SyscallError::WouldBlock && total != 0 {
                    break;
                }
                return Err(syscall_error);
            }
        };
        if bytes == 0 {
            break;
        }
        let target = user_ptr.checked_add(total).ok_or(SyscallError::Fault)?;
        if copy_to_user(memory, target, &buffer[..bytes]).is_err() {
            return Err(SyscallError::Fault);
        }
        total += bytes;
        if bytes < chunk_len {
            break;
        }
    }

    Ok(total)
}

// sys_pread64 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_pread64<W: UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &W,
    vfs: &V,
) -> isize {
    let fd = frame.arg(0);
    let user_ptr = frame.arg(1);
    let len = frame.arg(2);
    let offset = frame.arg(3) as u64;
    if len == 0 {
        return 0;
    }
    if user_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if len > isize::MAX as usize {
        return SyscallError::Invalid.errno();
    }

    let mut total = 0usize;
    let mut buffer = [0u8; READ_CHUNK];
    while total < len {
        let chunk_len = min_usize(READ_CHUNK, len - total);
        let read = match vfs.read_fd_at(fd, offset + total as u64, &mut buffer[..chunk_len]) {
            Ok(read) => read,
            Err(error) => return map_vfs_runtime_error(error).errno(),
        };
        if read == 0 {
            break;
        }
        let target = match user_ptr.checked_add(total) {
            Some(address) => address,
            None => return SyscallError::Fault.errno(),
        };
        if copy_to_user(memory, target, &buffer[..read]).is_err() {
            return SyscallError::Fault.errno();
        }
        total += read;
        if read < chunk_len {
            break;
        }
    }

    total as isize
}
