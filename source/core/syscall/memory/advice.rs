use super::*;

// sys_mincore 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_mincore<M: UserMemoryMapper + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &M,
) -> isize {
    let start = frame.arg(0);
    let byte_len = frame.arg(1);
    let vec = frame.arg(2);
    if start % PAGE_SIZE != 0 {
        return SyscallError::Invalid.errno();
    }
    if byte_len == 0 {
        return 0;
    }
    if vec == 0 {
        return SyscallError::Fault.errno();
    }
    let mapped_len = match align_up(byte_len, PAGE_SIZE) {
        Some(value) => value,
        None => return SyscallError::Invalid.errno(),
    };
    if !single_user_vma_covers(start, mapped_len) {
        return SyscallError::NoMemory.errno();
    }

    let page_count = mapped_len / PAGE_SIZE;
    let mut done = 0usize;
    let mut chunk = [0u8; MINCORE_CHUNK_PAGES];
    while done < page_count {
        let chunk_pages = min_usize(MINCORE_CHUNK_PAGES, page_count - done);
        let chunk_start = match start.checked_add(done * PAGE_SIZE) {
            Some(value) => value,
            None => return SyscallError::Invalid.errno(),
        };
        let chunk_len = chunk_pages * PAGE_SIZE;
        if let Err(error) =
            memory.query_user_pages_resident(chunk_start, chunk_len, &mut chunk[..chunk_pages])
        {
            return map_user_map_error(error);
        }
        let user_vec = match vec.checked_add(done) {
            Some(value) => value,
            None => return SyscallError::Fault.errno(),
        };
        if copy_to_user(memory, user_vec, &chunk[..chunk_pages]).is_err() {
            return SyscallError::Fault.errno();
        }
        done += chunk_pages;
    }
    0
}

// sys_madvise 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(in crate::core::syscall) fn sys_madvise<M: UserMemoryMapper>(
    frame: SyscallFrame,
    memory: &M,
) -> isize {
    let start = frame.arg(0);
    let byte_len = frame.arg(1);
    let advice = frame.arg(2);
    if !madvise_supported(advice) {
        return SyscallError::Invalid.errno();
    }
    if start % PAGE_SIZE != 0 {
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

    match advice {
        MADV_POPULATE_READ | MADV_POPULATE_WRITE => {
            return populate_range(memory, start, mapped_len, advice == MADV_POPULATE_WRITE);
        }
        MADV_DONTNEED | MADV_FREE if single_user_vma_allows_zero_fill(start, mapped_len) => {
            if let Err(error) = memory.unmap_user_pages(start, mapped_len) {
                return map_user_map_error(error);
            }
        }
        _ => {}
    }
    0
}

// Linux allows a successfully populated prefix to remain resident on error.
fn populate_range<M: UserMemoryMapper>(memory: &M, start: usize, len: usize, write: bool) -> isize {
    let Some(end) = start.checked_add(len) else {
        return SyscallError::NoMemory.errno();
    };
    for page in (start..end).step_by(PAGE_SIZE) {
        match memory.prefault_user_page(page, write) {
            Ok(()) => {}
            Err(UserMapError::FrameExhausted | UserMapError::InvalidRange) => {
                return SyscallError::NoMemory.errno();
            }
            Err(UserMapError::PermissionDenied | UserMapError::Unsupported) => {
                return SyscallError::Invalid.errno();
            }
            Err(_) => return SyscallError::Fault.errno(),
        }
    }
    0
}

pub(in crate::core::syscall) fn sys_fadvise64<V: SyscallVfs>(
    frame: SyscallFrame,
    vfs: &V,
) -> isize {
    if frame.arg(1) > isize::MAX as usize || frame.arg(2) > isize::MAX as usize {
        return SyscallError::Invalid.errno();
    }
    let advice = frame.arg(3);
    if !(POSIX_FADV_NORMAL..=POSIX_FADV_NOREUSE).contains(&advice) {
        return SyscallError::Invalid.errno();
    }
    match vfs.fstat_fd(frame.arg(0)) {
        Ok(_) => 0,
        Err(error) => map_vfs_runtime_error(error).errno(),
    }
}

// madvise_supported 是 内存类系统调用 的辅助函数，负责 madvise supported 相关的状态更新或结果计算。
const fn madvise_supported(advice: usize) -> bool {
    matches!(
        advice,
        MADV_NORMAL
            | MADV_RANDOM
            | MADV_SEQUENTIAL
            | MADV_WILLNEED
            | MADV_DONTNEED
            | MADV_FREE
            | MADV_DONTFORK
            | MADV_DOFORK
            | MADV_MERGEABLE
            | MADV_UNMERGEABLE
            | MADV_HUGEPAGE
            | MADV_NOHUGEPAGE
            | MADV_DONTDUMP
            | MADV_DODUMP
            | MADV_WIPEONFORK
            | MADV_KEEPONFORK
            | MADV_COLD
            | MADV_PAGEOUT
            | MADV_POPULATE_READ
            | MADV_POPULATE_WRITE
    )
}

#[cfg(test)]
mod prefault_tests {
    use super::*;
    use core::cell::Cell;

    struct Probe {
        calls: Cell<usize>,
        write: bool,
        failure: Option<UserMapError>,
    }

    impl UserMemoryMapper for Probe {
        fn map_zeroed_user_pages(&self, _: usize, _: usize) -> Result<(), UserMapError> {
            panic!("populating must go through a permission-aware translation");
        }

        fn prefault_user_page(&self, page: usize, write: bool) -> Result<(), UserMapError> {
            let n = self.calls.get();
            assert_eq!(write, self.write);
            assert_eq!(page, (n + 3) * PAGE_SIZE);
            self.calls.set(n + 1);
            if n == 1 {
                if let Some(error) = self.failure {
                    return Err(error);
                }
            }
            Ok(())
        }
    }

    #[test]
    fn populate_visits_each_page_once_in_access_mode() {
        for write in [false, true] {
            let memory = Probe {
                calls: Cell::new(0),
                write,
                failure: None,
            };
            assert_eq!(
                populate_range(&memory, 3 * PAGE_SIZE, PAGE_SIZE * 9, write),
                0
            );
            assert_eq!(memory.calls.get(), 9);
        }
    }

    #[test]
    fn first_error_preserves_the_populated_prefix() {
        for (failure, errno) in [
            (UserMapError::FrameExhausted, SyscallError::NoMemory),
            (UserMapError::InvalidRange, SyscallError::NoMemory),
            (UserMapError::PermissionDenied, SyscallError::Invalid),
            (UserMapError::Unsupported, SyscallError::Invalid),
            (UserMapError::NotReady, SyscallError::Fault),
        ] {
            let memory = Probe {
                calls: Cell::new(0),
                write: true,
                failure: Some(failure),
            };
            assert_eq!(
                populate_range(&memory, 3 * PAGE_SIZE, 5 * PAGE_SIZE, true),
                errno.errno()
            );
            assert_eq!(memory.calls.get(), 2);
        }
    }

    #[test]
    fn empty_or_overflowing_ranges_never_probe_a_pte() {
        let memory = Probe {
            calls: Cell::new(0),
            write: false,
            failure: None,
        };
        let top = usize::MAX - PAGE_SIZE + 1;
        assert_eq!(populate_range(&memory, top, 0, false), 0);
        assert_eq!(
            populate_range(&memory, top, PAGE_SIZE, false),
            SyscallError::NoMemory.errno()
        );
        assert_eq!(memory.calls.get(), 0);
    }
}
