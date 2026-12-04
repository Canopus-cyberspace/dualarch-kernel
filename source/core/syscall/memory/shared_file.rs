use super::*;

// 处理 sync shared file range 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn sync_shared_file_range<R: UserMemoryMapper + UserMemoryReader, V: SyscallVfs>(
    memory: &R,
    vfs: &V,
    start: usize,
    byte_len: usize,
) -> Result<(), SyscallError> {
    let end = start.checked_add(byte_len).ok_or(SyscallError::Invalid)?;
    let mut cursor = start;
    let mut buffer = [0u8; READ_CHUNK];
    while cursor < end {
        let Some(vma_end) = single_user_vma_end_at(cursor) else {
            let next = cursor.checked_add(PAGE_SIZE).ok_or(SyscallError::Invalid)?;
            cursor = min_usize(next, end);
            continue;
        };
        if let Some(shared) = single_user_shared_file_vma_at(cursor) {
            let segment_end = min_usize(vma_end, end);
            while cursor < segment_end {
                let page_start = cursor / PAGE_SIZE * PAGE_SIZE;
                let page_end = min_usize(
                    page_start
                        .checked_add(PAGE_SIZE)
                        .ok_or(SyscallError::Invalid)?,
                    segment_end,
                );
                if !single_shared_file_page_dirty(page_start) {
                    cursor = page_end;
                    continue;
                }
                while cursor < page_end {
                    let chunk_len = min_usize(READ_CHUNK, page_end - cursor);
                    copy_from_user(memory, cursor, &mut buffer[..chunk_len])
                        .map_err(|_| SyscallError::Fault)?;
                    let mut written_total = 0usize;
                    while written_total < chunk_len {
                        let source_offset = cursor
                            .checked_add(written_total)
                            .ok_or(SyscallError::Fault)?;
                        let file_offset = shared
                            .file_offset_for(source_offset)
                            .ok_or(SyscallError::Invalid)?;
                        let written = vfs
                            .write_mapped_file(
                                shared.inode(),
                                file_offset,
                                &buffer[written_total..chunk_len],
                            )
                            .map_err(map_vfs_runtime_error)?;
                        if written == 0 {
                            return Err(SyscallError::NoSpace);
                        }
                        if written > chunk_len - written_total {
                            return Err(SyscallError::Invalid);
                        }
                        written_total = written_total
                            .checked_add(written)
                            .ok_or(SyscallError::Invalid)?;
                    }
                    cursor = cursor.checked_add(chunk_len).ok_or(SyscallError::Invalid)?;
                }
                let (flags, _) = single_user_vma_uniform_mapping(page_start, PAGE_SIZE)
                    .ok_or(SyscallError::Invalid)?;
                let resident_flags =
                    MappingFlags::user(flags.is_readable(), false, flags.is_executable());
                memory
                    .protect_user_pages_with_flags(page_start, PAGE_SIZE, resident_flags)
                    .map_err(user_map_error_to_syscall_error)?;
                single_clear_shared_file_page_dirty(page_start);
            }
        } else {
            cursor = min_usize(vma_end, end);
        }
    }
    Ok(())
}

// 计算或更新 pin mapped file pages，保持页对齐、权限位和地址边界一致。
pub(super) fn pin_mapped_file_pages<V: SyscallVfs>(
    vfs: &V,
    inode: u32,
    byte_len: usize,
) -> Result<(), SyscallError> {
    let pages = byte_len / PAGE_SIZE;
    vfs.pin_mapped_file_pages(inode, pages)
        .map_err(map_vfs_runtime_error)
}

// 计算或更新 unpin mapped file pages，保持页对齐、权限位和地址边界一致。
pub(super) fn unpin_mapped_file_pages<V: SyscallVfs>(vfs: &V, inode: u32, byte_len: usize) {
    vfs.unpin_mapped_file_pages(inode, byte_len / PAGE_SIZE);
}

// 处理 unpin shared file range 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub(super) fn unpin_shared_file_range<V: SyscallVfs>(vfs: &V, start: usize, byte_len: usize) {
    let end = match start.checked_add(byte_len) {
        Some(end) => end,
        None => return,
    };
    let mut page = start;
    while page < end {
        if let Some(shared) = single_user_shared_file_vma_at(page) {
            let segment_end = min_usize(shared.end(), end);
            vfs.unpin_mapped_file_pages(shared.inode(), (segment_end - page) / PAGE_SIZE);
            page = segment_end;
            continue;
        }
        page = match page.checked_add(PAGE_SIZE) {
            Some(next) => next,
            None => return,
        };
    }
}
