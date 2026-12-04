use super::*;

// 引入 advice 子模块，将advice 相关逻辑从当前入口拆开。
mod advice;
// 引入 locking 子模块，将locking 相关逻辑从当前入口拆开。
mod locking;
// 引入 numa 子模块，将numa 相关逻辑从当前入口拆开。
mod numa;
// 引入 shared_file 子模块，将shared_file 相关逻辑从当前入口拆开。
mod shared_file;

pub(super) use advice::{sys_fadvise64, sys_madvise, sys_mincore};
pub(super) use locking::{sys_mlock, sys_mlock2, sys_mlockall, sys_munlock};
pub(super) use numa::{
    sys_get_mempolicy_process, sys_get_mempolicy_single, sys_mbind, sys_migrate_pages,
    sys_move_pages, sys_set_mempolicy_home_node, sys_set_mempolicy_process,
    sys_set_mempolicy_single,
};

use shared_file::{
    pin_mapped_file_pages, sync_shared_file_range, unpin_mapped_file_pages, unpin_shared_file_range,
};

// sys_brk 负责调整进程堆边界并维护堆映射范围。
pub(super) fn sys_brk<M: UserMemoryMapper>(
    frame: SyscallFrame,
    memory: &M,
    address_space_limit: u64,
    data_size_limit: u64,
) -> isize {
    let requested = frame.arg(0);
    let current = single_program_break();
    if current == 0 {
        return SyscallError::NoMemory.errno();
    }
    if requested == 0 {
        return current as isize;
    }

    let heap_base = single_heap_base();
    if requested < heap_base || requested >= USER_MMAP_LIMIT {
        return current as isize;
    }
    if !data_size_limit_allows_break(heap_base, requested, data_size_limit) {
        return current as isize;
    }

    let old_page_end = match align_up(current, PAGE_SIZE) {
        Some(value) => value,
        None => return current as isize,
    };
    let new_page_end = match align_up(requested, PAGE_SIZE) {
        Some(value) => value,
        None => return current as isize,
    };
    if new_page_end > old_page_end {
        let byte_len = new_page_end - old_page_end;
        if !address_space_limit_allows(
            single_user_vma_projected_bytes_after_register(
                old_page_end,
                byte_len,
                MappingFlags::USER_DATA,
                UserFaultBacking::DemandZero,
            ),
            address_space_limit,
        ) {
            return current as isize;
        }
        if !single_register_user_vma(old_page_end, byte_len, MappingFlags::USER_DATA) {
            return current as isize;
        }
    } else if new_page_end < old_page_end {
        let byte_len = old_page_end - new_page_end;
        if !single_can_remove_user_vma(new_page_end, byte_len) {
            return current as isize;
        }
        if memory.unmap_user_pages(new_page_end, byte_len).is_err() {
            return current as isize;
        }
        let _ = single_remove_user_vma(new_page_end, byte_len);
    }

    single_set_program_break(requested);
    requested as isize
}

// sys_mmap 负责建立用户虚拟内存映射并记录权限与映射来源。
pub(super) fn sys_mmap<M: UserMemoryMapper + UserMemoryReader + UserMemoryWriter, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &M,
    vfs: &V,
    address_space_limit: u64,
) -> isize {
    let requested = frame.arg(0);
    let byte_len = frame.arg(1);
    let prot = frame.arg(2);
    let flags = frame.arg(3);
    let fd = frame.arg(4);
    let offset = frame.arg(5);

    if byte_len == 0 || offset % PAGE_SIZE != 0 {
        return SyscallError::Invalid.errno();
    }
    let noreplace = flags & MAP_FIXED_NOREPLACE != 0;
    let fixed = flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0;
    let fixed_replace = fixed && !noreplace;
    if fixed && requested == 0 {
        return SyscallError::Invalid.errno();
    }
    if requested != 0 && requested % PAGE_SIZE != 0 {
        return SyscallError::Invalid.errno();
    }
    if flags
        & !(MAP_PRIVATE
            | MAP_SHARED
            | MAP_FIXED
            | MAP_FIXED_NOREPLACE
            | MAP_ANONYMOUS
            | MAP_DENYWRITE
            | MAP_EXECUTABLE
            | MAP_NORESERVE
            | MAP_POPULATE
            | MAP_NONBLOCK
            | MAP_STACK)
        != 0
    {
        return SyscallError::Unsupported.errno();
    }
    let mapping_type = flags & (MAP_PRIVATE | MAP_SHARED);
    if mapping_type == 0 || mapping_type == (MAP_PRIVATE | MAP_SHARED) {
        return SyscallError::Invalid.errno();
    }
    let anonymous = flags & MAP_ANONYMOUS != 0;
    let file_backed = !anonymous;
    let shared_mapping = flags & MAP_SHARED != 0;
    let populate_anonymous = anonymous && flags & MAP_POPULATE != 0 && flags & MAP_NONBLOCK == 0;
    if anonymous && fd != usize::MAX {
        return SyscallError::BadFileDescriptor.errno();
    }
    if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
        return SyscallError::Invalid.errno();
    }

    let mapped_len = match align_up(byte_len, PAGE_SIZE) {
        Some(value) => value,
        None => return SyscallError::NoMemory.errno(),
    };
    let start = if fixed {
        requested
    } else {
        let cursor = match align_up(single_mmap_cursor(), PAGE_SIZE) {
            Some(value) => value,
            None => return SyscallError::NoMemory.errno(),
        };
        match single_find_free_user_vma(cursor, mapped_len, USER_MMAP_LIMIT, PAGE_SIZE) {
            Some(value) => value,
            None => return SyscallError::NoMemory.errno(),
        }
    };
    let end = match start.checked_add(mapped_len) {
        Some(value) => value,
        None => return SyscallError::NoMemory.errno(),
    };
    if end > USER_MMAP_LIMIT {
        return SyscallError::NoMemory.errno();
    }

    let final_mapping_flags = user_mapping_flags(prot, prot & PROT_WRITE != 0);
    let load_mapping_flags = if file_backed {
        user_mapping_flags(prot, true)
    } else {
        final_mapping_flags
    };
    let vma_backing = if anonymous {
        UserFaultBacking::DemandZero
    } else {
        UserFaultBacking::Resident
    };
    let shared_file_mapping = file_backed && shared_mapping;
    let shared_writable_file = file_backed && shared_mapping && final_mapping_flags.is_writable();
    let populate_file =
        file_backed && (!shared_mapping || flags & MAP_POPULATE != 0) && flags & MAP_NONBLOCK == 0;
    let resident_mapping_flags = if shared_writable_file {
        MappingFlags::user(
            final_mapping_flags.is_readable(),
            false,
            final_mapping_flags.is_executable(),
        )
    } else {
        final_mapping_flags
    };
    let file_backing = if file_backed {
        match vfs.mmap_file_backing(fd, shared_mapping, final_mapping_flags.is_writable()) {
            Ok(backing) => Some(backing),
            Err(error) => return map_vfs_runtime_error(error).errno(),
        }
    } else {
        None
    };
    let file_identity = file_backing.map(|backing| backing.identity());
    if noreplace && single_user_vma_overlaps(start, mapped_len) {
        return SyscallError::Exists.errno();
    }

    let projected_bytes = if fixed_replace {
        if shared_file_mapping {
            let identity = match file_identity {
                Some(identity) => identity,
                None => return SyscallError::Invalid.errno(),
            };
            single_user_vma_projected_bytes_after_replace_shared_file(
                start,
                mapped_len,
                final_mapping_flags,
                vma_backing,
                identity.inode(),
                offset as u64,
                identity.byte_len(),
            )
        } else {
            single_user_vma_projected_bytes_after_replace(
                start,
                mapped_len,
                final_mapping_flags,
                vma_backing,
            )
        }
    } else {
        if shared_file_mapping {
            let identity = match file_identity {
                Some(identity) => identity,
                None => return SyscallError::Invalid.errno(),
            };
            single_user_vma_projected_bytes_after_register_shared_file(
                start,
                mapped_len,
                final_mapping_flags,
                vma_backing,
                identity.inode(),
                offset as u64,
                identity.byte_len(),
            )
        } else {
            single_user_vma_projected_bytes_after_register(
                start,
                mapped_len,
                final_mapping_flags,
                vma_backing,
            )
        }
    };
    if let Err(error) = ensure_address_space_limit(projected_bytes, address_space_limit) {
        return error.errno();
    }

    if fixed_replace {
        if let Err(error) = sync_shared_file_range(memory, vfs, start, mapped_len) {
            return error.errno();
        }
        single_clear_shared_file_dirty_range(start, mapped_len);
    }
    let pinned_file_inode = if shared_file_mapping {
        let identity = match file_identity {
            Some(identity) => identity,
            None => return SyscallError::Invalid.errno(),
        };
        if let Err(error) = pin_mapped_file_pages(vfs, identity.inode(), mapped_len) {
            return error.errno();
        }
        Some(identity.inode())
    } else {
        None
    };
    if file_backed && populate_file {
        let map_result = if fixed_replace {
            memory.replace_zeroed_user_pages_with_flags(start, mapped_len, load_mapping_flags)
        } else {
            memory.map_zeroed_user_pages_with_flags(start, mapped_len, load_mapping_flags)
        };
        if let Err(error) = map_result {
            if let Some(inode) = pinned_file_inode {
                unpin_mapped_file_pages(vfs, inode, mapped_len);
            }
            return map_user_map_error(error);
        }
    } else if populate_anonymous {
        let map_result = if fixed_replace {
            memory.replace_zeroed_user_pages_with_flags(start, mapped_len, final_mapping_flags)
        } else {
            memory.map_zeroed_user_pages_with_flags(start, mapped_len, final_mapping_flags)
        };
        if let Err(error) = map_result {
            if let Some(inode) = pinned_file_inode {
                unpin_mapped_file_pages(vfs, inode, mapped_len);
            }
            return map_user_map_error(error);
        }
    } else if fixed_replace {
        if let Err(error) = memory.unmap_user_pages(start, mapped_len) {
            if let Some(inode) = pinned_file_inode {
                unpin_mapped_file_pages(vfs, inode, mapped_len);
            }
            return map_user_map_error(error);
        }
    }
    if file_backed && populate_file {
        let copied =
            match copy_file_mapping_to_user(memory, vfs, fd, offset as u64, start, byte_len) {
                Ok(bytes) => bytes,
                Err(error) => {
                    let _ = memory.unmap_user_pages(start, mapped_len);
                    if let Some(inode) = pinned_file_inode {
                        unpin_mapped_file_pages(vfs, inode, mapped_len);
                    }
                    if fixed_replace {
                        let _ = single_remove_user_vma(start, mapped_len);
                    }
                    return error.errno();
                }
            };
        if copied == 0 && byte_len != 0 {
            let _ = memory.unmap_user_pages(start, mapped_len);
            if let Some(inode) = pinned_file_inode {
                unpin_mapped_file_pages(vfs, inode, mapped_len);
            }
            if fixed_replace {
                let _ = single_remove_user_vma(start, mapped_len);
            }
            return SyscallError::Invalid.errno();
        }
        if resident_mapping_flags != load_mapping_flags {
            if let Err(error) =
                memory.protect_user_pages_with_flags(start, mapped_len, resident_mapping_flags)
            {
                let _ = memory.unmap_user_pages(start, mapped_len);
                if let Some(inode) = pinned_file_inode {
                    unpin_mapped_file_pages(vfs, inode, mapped_len);
                }
                if fixed_replace {
                    let _ = single_remove_user_vma(start, mapped_len);
                }
                return map_user_map_error(error);
            }
        }
    }

    if fixed_replace {
        unpin_shared_file_range(vfs, start, mapped_len);
    }
    let registered = if fixed_replace {
        if shared_file_mapping {
            let identity = match file_identity {
                Some(identity) => identity,
                None => return SyscallError::Invalid.errno(),
            };
            single_replace_user_shared_file_vma(
                start,
                mapped_len,
                final_mapping_flags,
                vma_backing,
                identity.inode(),
                offset as u64,
                identity.byte_len(),
            )
        } else {
            single_replace_user_vma_with_backing(
                start,
                mapped_len,
                final_mapping_flags,
                vma_backing,
            )
        }
    } else {
        if shared_file_mapping {
            let identity = match file_identity {
                Some(identity) => identity,
                None => return SyscallError::Invalid.errno(),
            };
            single_register_user_shared_file_vma(
                start,
                mapped_len,
                final_mapping_flags,
                vma_backing,
                identity.inode(),
                offset as u64,
                identity.byte_len(),
            )
        } else {
            single_register_user_vma_with_backing(
                start,
                mapped_len,
                final_mapping_flags,
                vma_backing,
            )
        }
    };
    if !registered {
        let _ = memory.unmap_user_pages(start, mapped_len);
        if let Some(inode) = pinned_file_inode {
            unpin_mapped_file_pages(vfs, inode, mapped_len);
        }
        return SyscallError::NoMemory.errno();
    }
    if !fixed {
        single_set_mmap_cursor(end);
    }
    start as isize
}

// sys_munmap 负责移除用户虚拟地址区间并回收对应映射记录。
pub(super) fn sys_munmap<M: UserMemoryMapper + UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &M,
    vfs: &V,
) -> isize {
    let start = frame.arg(0);
    let byte_len = frame.arg(1);
    if start % PAGE_SIZE != 0 || byte_len == 0 {
        return SyscallError::Invalid.errno();
    }
    let mapped_len = match align_up(byte_len, PAGE_SIZE) {
        Some(value) => value,
        None => return SyscallError::Invalid.errno(),
    };
    if !single_can_remove_user_vma(start, mapped_len) {
        return SyscallError::NoMemory.errno();
    }
    if let Err(error) = sync_shared_file_range(memory, vfs, start, mapped_len) {
        return error.errno();
    }
    match memory.unmap_user_pages(start, mapped_len) {
        Ok(()) => {
            unpin_shared_file_range(vfs, start, mapped_len);
            let _ = single_remove_user_vma(start, mapped_len);
            single_clear_shared_file_dirty_range(start, mapped_len);
            0
        }
        Err(error) => map_user_map_error(error),
    }
}

// sys_mprotect 负责修改已有映射的访问权限并同步页表属性。
pub(super) fn sys_mprotect<M: UserMemoryMapper>(frame: SyscallFrame, memory: &M) -> isize {
    let start = frame.arg(0);
    let byte_len = frame.arg(1);
    let prot = frame.arg(2);
    if start % PAGE_SIZE != 0 || byte_len == 0 || prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0
    {
        return SyscallError::Invalid.errno();
    }
    let mapped_len = match align_up(byte_len, PAGE_SIZE) {
        Some(value) => value,
        None => return SyscallError::Invalid.errno(),
    };
    let flags = user_mapping_flags(prot, prot & PROT_WRITE != 0);
    if !single_can_protect_user_vma(start, mapped_len, flags) {
        return SyscallError::NoMemory.errno();
    }
    let shared_writable_file =
        flags.is_writable() && single_user_shared_file_vma_covers(start, mapped_len);
    let resident_flags = if shared_writable_file {
        MappingFlags::user(flags.is_readable(), false, flags.is_executable())
    } else {
        flags
    };
    match memory.protect_user_pages_with_flags(start, mapped_len, resident_flags) {
        Ok(()) => {
            let _ = single_protect_user_vma(start, mapped_len, flags);
            0
        }
        Err(error) => map_user_map_error(error),
    }
}

// sys_mremap 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_mremap<M: UserMemoryMapper>(
    frame: SyscallFrame,
    memory: &M,
    address_space_limit: u64,
) -> isize {
    let old_start = frame.arg(0);
    let old_len = frame.arg(1);
    let new_len = frame.arg(2);
    let flags = frame.arg(3);
    let new_start = frame.arg(4);

    if old_start % PAGE_SIZE != 0 || old_len == 0 || new_len == 0 {
        return SyscallError::Invalid.errno();
    }
    if flags & !(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP) != 0 {
        return SyscallError::Invalid.errno();
    }
    if flags & MREMAP_FIXED != 0 && (flags & MREMAP_MAYMOVE == 0 || new_start % PAGE_SIZE != 0) {
        return SyscallError::Invalid.errno();
    }
    if flags & MREMAP_DONTUNMAP != 0 {
        return SyscallError::Unsupported.errno();
    }

    let old_mapped_len = match align_up(old_len, PAGE_SIZE) {
        Some(value) => value,
        None => return SyscallError::Invalid.errno(),
    };
    let new_mapped_len = match align_up(new_len, PAGE_SIZE) {
        Some(value) => value,
        None => return SyscallError::Invalid.errno(),
    };
    if !single_user_vma_covers(old_start, old_mapped_len) {
        return SyscallError::NoMemory.errno();
    }
    if flags & MREMAP_FIXED != 0 {
        if ranges_overlap(old_start, old_mapped_len, new_start, new_mapped_len) {
            return SyscallError::Invalid.errno();
        }
        return sys_mremap_move_nonresident(
            old_start,
            old_mapped_len,
            new_start,
            new_mapped_len,
            memory,
            address_space_limit,
        );
    }
    if new_mapped_len == old_mapped_len {
        return old_start as isize;
    }

    if new_mapped_len > old_mapped_len {
        return sys_mremap_expand(
            old_start,
            old_mapped_len,
            new_mapped_len,
            flags,
            memory,
            address_space_limit,
        );
    }

    let tail_start = match old_start.checked_add(new_mapped_len) {
        Some(value) => value,
        None => return SyscallError::Invalid.errno(),
    };
    let tail_len = old_mapped_len - new_mapped_len;
    if let Err(error) = memory.unmap_user_pages(tail_start, tail_len) {
        return map_user_map_error(error);
    }
    let _ = single_remove_user_vma(tail_start, tail_len);
    old_start as isize
}

// sys_mremap_expand 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_mremap_expand<M: UserMemoryMapper>(
    old_start: usize,
    old_mapped_len: usize,
    new_mapped_len: usize,
    flags: usize,
    memory: &M,
    address_space_limit: u64,
) -> isize {
    let new_end = match old_start.checked_add(new_mapped_len) {
        Some(value) => value,
        None => return SyscallError::Invalid.errno(),
    };

    let (mapping_flags, backing) = match single_user_vma_uniform_mapping(old_start, old_mapped_len)
    {
        Some(mapping) => mapping,
        None => return SyscallError::NoMemory.errno(),
    };
    if new_end <= USER_MMAP_LIMIT {
        if let Some((new_flags, new_backing)) =
            single_user_vma_uniform_mapping(old_start, new_mapped_len)
        {
            if new_flags == mapping_flags && new_backing == backing {
                return old_start as isize;
            }
        }
    }
    if !backing.can_zero_fill() {
        return SyscallError::Unsupported.errno();
    }

    let tail_start = match old_start.checked_add(old_mapped_len) {
        Some(value) => value,
        None => return SyscallError::Invalid.errno(),
    };
    let tail_len = new_mapped_len - old_mapped_len;
    let projected_in_place = single_user_vma_projected_bytes_after_register(
        tail_start,
        tail_len,
        mapping_flags,
        backing,
    );
    if new_end <= USER_MMAP_LIMIT
        && address_space_limit_allows(projected_in_place, address_space_limit)
        && single_register_user_vma_with_backing(tail_start, tail_len, mapping_flags, backing)
    {
        return old_start as isize;
    }

    if flags & MREMAP_MAYMOVE == 0 {
        return SyscallError::NoMemory.errno();
    }
    match user_pages_all_nonresident(memory, old_start, old_mapped_len) {
        Ok(true) => {}
        Ok(false) => return SyscallError::Unsupported.errno(),
        Err(error) => return map_user_map_error(error),
    }

    let cursor = match align_up(single_mmap_cursor(), PAGE_SIZE) {
        Some(value) => value,
        None => return SyscallError::NoMemory.errno(),
    };
    let new_start =
        match single_find_free_user_vma(cursor, new_mapped_len, USER_MMAP_LIMIT, PAGE_SIZE) {
            Some(value) => value,
            None => return SyscallError::NoMemory.errno(),
        };
    sys_mremap_move_nonresident(
        old_start,
        old_mapped_len,
        new_start,
        new_mapped_len,
        memory,
        address_space_limit,
    )
}

// sys_mremap_move_nonresident 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_mremap_move_nonresident<M: UserMemoryMapper>(
    old_start: usize,
    old_mapped_len: usize,
    new_start: usize,
    new_mapped_len: usize,
    memory: &M,
    address_space_limit: u64,
) -> isize {
    let new_end = match new_start.checked_add(new_mapped_len) {
        Some(value) => value,
        None => return SyscallError::Invalid.errno(),
    };
    if new_start % PAGE_SIZE != 0 || new_end > USER_MMAP_LIMIT {
        return SyscallError::Invalid.errno();
    }
    let (_, backing) = match single_user_vma_uniform_mapping(old_start, old_mapped_len) {
        Some(mapping) => mapping,
        None => return SyscallError::NoMemory.errno(),
    };
    if !backing.can_zero_fill() {
        return SyscallError::Unsupported.errno();
    }
    if let Err(error) = ensure_address_space_limit(
        single_user_vma_projected_bytes_after_move(
            old_start,
            old_mapped_len,
            new_start,
            new_mapped_len,
        ),
        address_space_limit,
    ) {
        return error.errno();
    }
    match user_pages_all_nonresident(memory, old_start, old_mapped_len) {
        Ok(true) => {}
        Ok(false) => return SyscallError::Unsupported.errno(),
        Err(error) => return map_user_map_error(error),
    }
    if let Err(error) = memory.unmap_user_pages(old_start, old_mapped_len) {
        return map_user_map_error(error);
    }
    if !single_move_user_vma_range(old_start, old_mapped_len, new_start, new_mapped_len) {
        return SyscallError::NoMemory.errno();
    }
    if let Some(end) = new_start.checked_add(new_mapped_len) {
        single_set_mmap_cursor(end);
    }
    new_start as isize
}

// ranges_overlap 是 内存类系统调用 的辅助函数，负责 ranges overlap 相关的状态更新或结果计算。
fn ranges_overlap(
    left_start: usize,
    left_len: usize,
    right_start: usize,
    right_len: usize,
) -> bool {
    let left_end = match left_start.checked_add(left_len) {
        Some(value) => value,
        None => return true,
    };
    let right_end = match right_start.checked_add(right_len) {
        Some(value) => value,
        None => return true,
    };
    left_start < right_end && right_start < left_end
}

// 计算或更新 user pages all nonresident，保持页对齐、权限位和地址边界一致。
fn user_pages_all_nonresident<M: UserMemoryMapper>(
    memory: &M,
    start: usize,
    byte_len: usize,
) -> Result<bool, UserMapError> {
    let page_count = byte_len / PAGE_SIZE;
    let mut done = 0usize;
    let mut chunk = [0u8; MINCORE_CHUNK_PAGES];
    while done < page_count {
        let chunk_pages = min_usize(MINCORE_CHUNK_PAGES, page_count - done);
        let chunk_start = start + done * PAGE_SIZE;
        memory.query_user_pages_resident(
            chunk_start,
            chunk_pages * PAGE_SIZE,
            &mut chunk[..chunk_pages],
        )?;
        let mut index = 0usize;
        while index < chunk_pages {
            if chunk[index] != 0 {
                return Ok(false);
            }
            index += 1;
        }
        done += chunk_pages;
    }

    Ok(true)
}

// sys_msync 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_msync<M: UserMemoryMapper + UserMemoryReader, V: SyscallVfs>(
    frame: SyscallFrame,
    memory: &M,
    vfs: &V,
) -> isize {
    let start = frame.arg(0);
    let byte_len = frame.arg(1);
    let flags = frame.arg(2);
    if start % PAGE_SIZE != 0
        || flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0
        || flags & (MS_ASYNC | MS_SYNC) == (MS_ASYNC | MS_SYNC)
    {
        return SyscallError::Invalid.errno();
    }
    if byte_len == 0 {
        return 0;
    }
    let mapped_len = match align_up(byte_len, PAGE_SIZE) {
        Some(value) => value,
        None => return SyscallError::Invalid.errno(),
    };
    if !single_user_vma_covers(start, mapped_len) {
        return SyscallError::NoMemory.errno();
    }
    match sync_shared_file_range(memory, vfs, start, mapped_len) {
        Ok(()) => 0,
        Err(error) => error.errno(),
    }
}

// 把 user map error to syscall error 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
const fn user_map_error_to_syscall_error(error: UserMapError) -> SyscallError {
    match error {
        UserMapError::FrameExhausted => SyscallError::NoMemory,
        UserMapError::AddressOverflow
        | UserMapError::AlreadyMapped
        | UserMapError::InvalidRange
        | UserMapError::PermissionDenied => SyscallError::Invalid,
        UserMapError::NotReady => SyscallError::NoDevice,
        UserMapError::Unsupported => SyscallError::Unsupported,
    }
}

// user_mapping_flags 是 内存类系统调用 的辅助函数，负责 user mapping flags 相关的状态更新或结果计算。
fn user_mapping_flags(prot: usize, writable: bool) -> MappingFlags {
    MappingFlags::user(
        prot & PROT_READ != 0 || writable,
        writable,
        prot & PROT_EXEC != 0,
    )
}

// 在用户空间和内核缓冲之间复制 file mapping to user，所有访问都经过地址边界校验。
fn copy_file_mapping_to_user<W: UserMemoryWriter, V: SyscallVfs>(
    memory: &W,
    vfs: &V,
    fd: usize,
    file_offset: u64,
    user_start: usize,
    byte_len: usize,
) -> Result<usize, SyscallError> {
    let mut copied = 0usize;
    let mut buffer = [0u8; READ_CHUNK];
    while copied < byte_len {
        let chunk_len = min_usize(READ_CHUNK, byte_len - copied);
        let read = vfs
            .read_fd_at(fd, file_offset + copied as u64, &mut buffer[..chunk_len])
            .map_err(map_vfs_runtime_error)?;
        if read == 0 {
            break;
        }
        let target = user_start.checked_add(copied).ok_or(SyscallError::Fault)?;
        if copy_to_user(memory, target, &buffer[..read]).is_err() {
            return Err(SyscallError::Fault);
        }
        copied += read;
        if read < chunk_len {
            break;
        }
    }
    Ok(copied)
}
