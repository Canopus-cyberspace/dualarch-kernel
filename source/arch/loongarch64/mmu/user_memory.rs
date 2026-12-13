use super::*;

// ActiveUserMemory 是 LoongArch64 页表管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveUserMemory;

// 为 ActiveUserMemory 实现 UserMemoryReader，让该类型满足上层抽象接口。
impl UserMemoryReader for ActiveUserMemory {
    // 读取 user，并在结果进入LoongArch64 页表管理前完成边界和格式检查。
    fn read_user(&self, address: usize, out: &mut [u8]) -> Result<(), UserCopyError> {
        unsafe { read_active_user(address, out) }
    }
}

// 为 ActiveUserMemory 实现 UserMemoryWriter，让该类型满足上层抽象接口。
impl UserMemoryWriter for ActiveUserMemory {
    // 写入 user，同时集中处理短写、地址错误或输出失败。
    fn write_user(&self, address: usize, input: &[u8]) -> Result<(), UserCopyError> {
        unsafe { write_active_user(address, input) }
    }
}

// 为 ActiveUserMemory 实现 ProcessMemoryAccess，让该类型满足上层抽象接口。
impl ProcessMemoryAccess for ActiveUserMemory {
    // 读取 process user，并在结果进入LoongArch64 页表管理前完成边界和格式检查。
    fn read_process_user(
        &self,
        pid: usize,
        address: usize,
        out: &mut [u8],
    ) -> Result<(), UserCopyError> {
        let root = crate::core::scheduler::task_context(Pid::new(pid))
            .map_err(|_| UserCopyError::Unsupported)?
            .address_space_root()
            .frame()
            .start();
        unsafe { read_user_from_root(root, address, out) }
    }

    // 写入 process user，同时集中处理短写、地址错误或输出失败。
    fn write_process_user(
        &self,
        pid: usize,
        address: usize,
        input: &[u8],
    ) -> Result<(), UserCopyError> {
        let root = crate::core::scheduler::task_context(Pid::new(pid))
            .map_err(|_| UserCopyError::Unsupported)?
            .address_space_root()
            .frame()
            .start();
        unsafe { write_user_from_root(root, address, input) }
    }
}

// 为 ActiveUserMemory 实现 UserMemoryMapper，让该类型满足上层抽象接口。
impl UserMemoryMapper for ActiveUserMemory {
    // 将 zeroed user pages 映射为调用方需要的错误码或状态。
    fn map_zeroed_user_pages(&self, start: usize, byte_len: usize) -> Result<(), UserMapError> {
        unsafe { map_active_zeroed_user_pages_with_flags(start, byte_len, MappingFlags::USER_DATA) }
    }

    // 将 zeroed user pages with flags 映射为调用方需要的错误码或状态。
    fn map_zeroed_user_pages_with_flags(
        &self,
        start: usize,
        byte_len: usize,
        flags: MappingFlags,
    ) -> Result<(), UserMapError> {
        unsafe { map_active_zeroed_user_pages_with_flags(start, byte_len, flags) }
    }

    // 将 user page with bytes 映射为调用方需要的错误码或状态。
    fn map_user_page_with_bytes(
        &self,
        start: usize,
        flags: MappingFlags,
        bytes: &[u8; PAGE_SIZE],
    ) -> Result<(), UserMapError> {
        unsafe { map_active_user_page_with_bytes(start, flags, bytes) }
    }

    // 计算或更新 replace zeroed user pages with flags，保持页对齐、权限位和地址边界一致。
    fn replace_zeroed_user_pages_with_flags(
        &self,
        start: usize,
        byte_len: usize,
        flags: MappingFlags,
    ) -> Result<(), UserMapError> {
        unsafe { replace_active_zeroed_user_pages_with_flags(start, byte_len, flags) }
    }

    // 计算或更新 protect user pages with flags，保持页对齐、权限位和地址边界一致。
    fn protect_user_pages_with_flags(
        &self,
        start: usize,
        byte_len: usize,
        flags: MappingFlags,
    ) -> Result<(), UserMapError> {
        unsafe { protect_active_user_pages_with_flags(start, byte_len, flags) }
    }

    // 计算或更新 unmap user pages，保持页对齐、权限位和地址边界一致。
    fn unmap_user_pages(&self, start: usize, byte_len: usize) -> Result<(), UserMapError> {
        unsafe { unmap_active_user_pages(start, byte_len) }
    }

    // 计算或更新 query user pages resident，保持页对齐、权限位和地址边界一致。
    fn query_user_pages_resident(
        &self,
        start: usize,
        byte_len: usize,
        out: &mut [u8],
    ) -> Result<(), UserMapError> {
        unsafe { query_active_user_pages_resident(start, byte_len, out) }
    }

    // 把 cow user page 中的外部标识解析成 LoongArch64 页表管理 可以操作的内部对象。
    fn resolve_cow_user_page(
        &self,
        address: usize,
        flags: MappingFlags,
    ) -> Result<(), UserMapError> {
        unsafe { resolve_active_cow_user_page(address, flags) }
    }

    // 把 shared file write user page 中的外部标识解析成 LoongArch64 页表管理 可以操作的内部对象。
    fn resolve_shared_file_write_user_page(
        &self,
        address: usize,
        flags: MappingFlags,
    ) -> Result<(), UserMapError> {
        unsafe { resolve_active_shared_file_write_user_page(address, flags) }
    }
}

// 读取 active user，并在结果进入LoongArch64 页表管理前完成边界和格式检查。
unsafe fn read_active_user(address: usize, out: &mut [u8]) -> Result<(), UserCopyError> {
    if out.is_empty() {
        return Ok(());
    }
    validate_user_copy_range(address, out.len())?;
    let root = active_user_root_start_for_copy()?;
    let mut copied = 0usize;
    while copied < out.len() {
        let virtual_address = address + copied;
        let physical_address = translate_user_access_or_resolve(root, virtual_address, false)?;
        let amount = min_usize(PAGE_SIZE - virtual_address % PAGE_SIZE, out.len() - copied);
        let source = physical_address as *const u8;
        let mut index = 0usize;
        while index < amount {
            out[copied + index] = source.add(index).read_volatile();
            index += 1;
        }
        copied += amount;
    }
    Ok(())
}

// 写入 active user，同时集中处理短写、地址错误或输出失败。
unsafe fn write_active_user(address: usize, input: &[u8]) -> Result<(), UserCopyError> {
    if input.is_empty() {
        return Ok(());
    }
    validate_user_copy_range(address, input.len())?;
    let root = active_user_root_start_for_copy()?;
    let mut copied = 0usize;
    while copied < input.len() {
        let virtual_address = address + copied;
        let physical_address = translate_user_access_or_resolve(root, virtual_address, true)?;
        let amount = min_usize(
            PAGE_SIZE - virtual_address % PAGE_SIZE,
            input.len() - copied,
        );
        let target = physical_address as *mut u8;
        let mut index = 0usize;
        while index < amount {
            target.add(index).write_volatile(input[copied + index]);
            index += 1;
        }
        copied += amount;
    }
    Ok(())
}

// 读取 user from root，并在结果进入LoongArch64 页表管理前完成边界和格式检查。
unsafe fn read_user_from_root(
    root_start: usize,
    address: usize,
    out: &mut [u8],
) -> Result<(), UserCopyError> {
    if out.is_empty() {
        return Ok(());
    }
    validate_user_copy_range(address, out.len())?;
    let mut copied = 0usize;
    while copied < out.len() {
        let virtual_address = address + copied;
        let physical_address = translate_user_access(root_start, virtual_address, false)?;
        let amount = min_usize(PAGE_SIZE - virtual_address % PAGE_SIZE, out.len() - copied);
        let source = physical_address as *const u8;
        let mut index = 0usize;
        while index < amount {
            out[copied + index] = source.add(index).read_volatile();
            index += 1;
        }
        copied += amount;
    }
    Ok(())
}

// 写入 user from root，同时集中处理短写、地址错误或输出失败。
unsafe fn write_user_from_root(
    root_start: usize,
    address: usize,
    input: &[u8],
) -> Result<(), UserCopyError> {
    if input.is_empty() {
        return Ok(());
    }
    validate_user_copy_range(address, input.len())?;
    let mut copied = 0usize;
    while copied < input.len() {
        let virtual_address = address + copied;
        let physical_address = translate_user_access(root_start, virtual_address, true)?;
        let amount = min_usize(
            PAGE_SIZE - virtual_address % PAGE_SIZE,
            input.len() - copied,
        );
        let target = physical_address as *mut u8;
        let mut index = 0usize;
        while index < amount {
            target.add(index).write_volatile(input[copied + index]);
            index += 1;
        }
        copied += amount;
    }
    Ok(())
}

// 校验 user copy range，提前拒绝越界、空指针或不受支持的组合。
fn validate_user_copy_range(address: usize, byte_len: usize) -> Result<(), UserCopyError> {
    if byte_len == 0 {
        return Ok(());
    }
    let end = address
        .checked_add(byte_len)
        .ok_or(UserCopyError::AddressOverflow)?;
    if address >= USER_TOP || end > USER_TOP {
        Err(UserCopyError::InvalidUserRange)
    } else {
        Ok(())
    }
}

// 将 user access 映射为调用方需要的错误码或状态。
unsafe fn translate_user_access(
    root_start: usize,
    address: usize,
    write: bool,
) -> Result<usize, UserCopyError> {
    let mut table = root_start as *const usize;
    let mut level = USER_ROOT_LEVEL;
    loop {
        let raw = table.add(level_index(address, level)).read_volatile();
        if raw == 0 {
            return Err(UserCopyError::NotMapped);
        }
        if pte_is_leaf(raw) {
            if level != 0 || raw & PTE_VALID == 0 || raw & PTE_PLV_MASK != PTE_PLV_USER {
                return Err(UserCopyError::PermissionDenied);
            }
            if write {
                if raw & PTE_WRITE == 0 {
                    return Err(UserCopyError::PermissionDenied);
                }
            } else if raw & PTE_NO_READ != 0 {
                return Err(UserCopyError::PermissionDenied);
            }
            return Ok(pte_phys(raw) + address % PAGE_SIZE);
        }
        if level == 0 {
            return Err(UserCopyError::NotMapped);
        }
        table = pte_phys(raw) as *const usize;
        level -= 1;
    }
}

// 将 user access or resolve 映射为调用方需要的错误码或状态。
unsafe fn translate_user_access_or_resolve(
    root_start: usize,
    address: usize,
    write: bool,
) -> Result<usize, UserCopyError> {
    match translate_user_access(root_start, address, write) {
        Ok(physical_address) => Ok(physical_address),
        Err(UserCopyError::NotMapped) | Err(UserCopyError::PermissionDenied) => {
            resolve_active_user_copy_fault(address, write)?;
            translate_user_access(root_start, address, write)
        }
        Err(error) => Err(error),
    }
}

// 把 active user copy fault 中的外部标识解析成 LoongArch64 页表管理 可以操作的内部对象。
unsafe fn resolve_active_user_copy_fault(address: usize, write: bool) -> Result<(), UserCopyError> {
    let access = if write {
        UserFaultAccess::Write
    } else {
        UserFaultAccess::Read
    };
    match single_classify_user_page_fault(address, access) {
        UserFaultDisposition::MappedRegion {
            page_start,
            flags,
            backing,
        } => {
            if access == UserFaultAccess::Write {
                match resolve_active_cow_user_page(page_start, flags) {
                    Ok(()) => return Ok(()),
                    Err(UserMapError::PermissionDenied) | Err(UserMapError::Unsupported) => {}
                    Err(error) => return Err(user_map_error_to_copy(error)),
                }
                match resolve_active_shared_file_write_user_page(page_start, flags) {
                    Ok(()) => return Ok(()),
                    Err(UserMapError::PermissionDenied) | Err(UserMapError::Unsupported) => {}
                    Err(error) => return Err(user_map_error_to_copy(error)),
                }
            }
            match resolve_shared_file_user_page_fault(&ActiveUserMemory, page_start, access, flags)
            {
                Ok(()) => return Ok(()),
                Err(SyscallError::Unsupported) => {}
                Err(_) => return Err(UserCopyError::NotMapped),
            }
            if !backing.can_zero_fill() {
                return Err(UserCopyError::NotMapped);
            }
            match map_active_zeroed_user_pages_with_flags(page_start, PAGE_SIZE, flags) {
                Ok(()) | Err(UserMapError::AlreadyMapped) => Ok(()),
                Err(error) => Err(user_map_error_to_copy(error)),
            }
        }
        UserFaultDisposition::PermissionDenied { .. } => Err(UserCopyError::PermissionDenied),
        UserFaultDisposition::InvalidAddress => Err(UserCopyError::NotMapped),
    }
}

// 把 user map error to copy 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
const fn user_map_error_to_copy(error: UserMapError) -> UserCopyError {
    match error {
        UserMapError::AddressOverflow => UserCopyError::AddressOverflow,
        UserMapError::InvalidRange => UserCopyError::InvalidUserRange,
        UserMapError::PermissionDenied => UserCopyError::PermissionDenied,
        UserMapError::AlreadyMapped
        | UserMapError::FrameExhausted
        | UserMapError::NotReady
        | UserMapError::Unsupported => UserCopyError::NotMapped,
    }
}

// 将 active user page with bytes 映射为调用方需要的错误码或状态。
unsafe fn map_active_user_page_with_bytes(
    start: usize,
    flags: MappingFlags,
    bytes: &[u8; PAGE_SIZE],
) -> Result<(), UserMapError> {
    if start % PAGE_SIZE != 0 || start >= USER_TOP || !flags.is_user_accessible() {
        return Err(UserMapError::InvalidRange);
    }
    let root = active_user_root()?;
    if active_user_page_mapped(root.frame(), start)? {
        return Err(UserMapError::AlreadyMapped);
    }

    let frames = &mut BootFrameAllocator::Managed;
    let mut pending = Reservation::default();
    let data_frame = pending.front(frames, 1).map_err(frame_alloc_error_to_map)?;
    copy_page_bytes(data_frame, bytes);
    let region = UserMemoryRegion::new(start, start + PAGE_SIZE, flags)
        .map_err(|_| UserMapError::InvalidRange)?;
    map_user_page_allocating(frames, root.frame(), region, data_frame)
        .map_err(user_mmu_blocker_to_map)?;
    pending.commit();
    flush_tlb_after_user_mapping();
    Ok(())
}

// 把 active cow user page 中的外部标识解析成 LoongArch64 页表管理 可以操作的内部对象。
unsafe fn resolve_active_cow_user_page(
    address: usize,
    flags: MappingFlags,
) -> Result<(), UserMapError> {
    if !flags.is_user_accessible() || !flags.is_writable() || address >= USER_TOP {
        return Err(UserMapError::PermissionDenied);
    }
    let page_start = address / PAGE_SIZE * PAGE_SIZE;
    let root = active_user_root()?;
    let entry =
        active_user_leaf_entry(root.frame(), page_start)?.ok_or(UserMapError::Unsupported)?;
    let raw = entry.read_volatile();
    if !pte_is_cow(raw) {
        return Err(UserMapError::Unsupported);
    }

    let old_frame = PhysFrame::new(pte_phys(raw)).map_err(|_| UserMapError::NotReady)?;
    let writable_flags = user_pte_flags(flags);
    if COW_FRAME_REFS.try_unshare(old_frame.start()) {
        entry.write_volatile(leaf_pte(old_frame.start(), writable_flags));
        flush_tlb_after_user_mapping();
        return Ok(());
    }

    let frames = &mut BootFrameAllocator::Managed;
    let new_frame = frames.allocate().map_err(frame_alloc_error_to_map)?;
    copy_frame_bytes(new_frame, old_frame.start());
    entry.write_volatile(leaf_pte(new_frame.start(), writable_flags));
    flush_tlb_after_user_mapping();
    cow_release_frame(old_frame.start());
    Ok(())
}

// 把 active shared file write user page 中的外部标识解析成 LoongArch64 页表管理 可以操作的内部对象。
unsafe fn resolve_active_shared_file_write_user_page(
    address: usize,
    flags: MappingFlags,
) -> Result<(), UserMapError> {
    if !flags.is_user_accessible() || !flags.is_writable() || address >= USER_TOP {
        return Err(UserMapError::PermissionDenied);
    }
    let page_start = address / PAGE_SIZE * PAGE_SIZE;
    if single_user_shared_file_vma_at(page_start).is_none() {
        return Err(UserMapError::Unsupported);
    }

    let root = active_user_root()?;
    let entry =
        active_user_leaf_entry(root.frame(), page_start)?.ok_or(UserMapError::Unsupported)?;
    let raw = entry.read_volatile();
    if pte_is_cow(raw) {
        return Err(UserMapError::Unsupported);
    }

    if !single_mark_shared_file_page_dirty(page_start) {
        return Err(UserMapError::NotReady);
    }
    entry.write_volatile(leaf_pte(pte_phys(raw), user_pte_flags(flags)));
    flush_tlb_after_user_mapping();
    Ok(())
}

// 将 active zeroed user pages with flags 映射为调用方需要的错误码或状态。
unsafe fn map_active_zeroed_user_pages_with_flags(
    start: usize,
    byte_len: usize,
    flags: MappingFlags,
) -> Result<(), UserMapError> {
    let end = validate_user_map_range(start, byte_len, flags)?;
    let root = active_user_root()?;
    let frames = &mut BootFrameAllocator::Managed;

    let mut page = start;
    while page < end {
        if active_user_page_mapped(root.frame(), page)? {
            return Err(UserMapError::AlreadyMapped);
        }
        page += PAGE_SIZE;
    }

    let mut pending = Reservation::default();
    page = start;
    while page < end {
        let result = (|| {
            let region = UserMemoryRegion::new(page, page + PAGE_SIZE, flags)
                .map_err(|_| UserMapError::InvalidRange)?;
            let frame = pending.front(frames, (end - page) / PAGE_SIZE)
                .map_err(frame_alloc_error_to_map)?;
            zero_frame(frame);
            map_user_page_allocating(frames, root.frame(), region, frame)
                .map_err(user_mmu_blocker_to_map)?;
            pending.commit();
            Ok(())
        })();
        if let Err(error) = result {
            if page > start {
                unmap_active_user_pages(start, page - start)?;
            }
            return Err(error);
        }
        page += PAGE_SIZE;
    }
    flush_tlb_after_user_mapping();
    Ok(())
}

// 计算或更新 replace active zeroed user pages with flags，保持页对齐、权限位和地址边界一致。
unsafe fn replace_active_zeroed_user_pages_with_flags(
    start: usize,
    byte_len: usize,
    flags: MappingFlags,
) -> Result<(), UserMapError> {
    let end = validate_user_map_range(start, byte_len, flags)?;
    let root = active_user_root()?;
    let frames = &mut BootFrameAllocator::Managed;
    let root_frame = root.frame();
    let mut pending = Reservation::default();
    let result = (|| {
        let mut page = start;
        while page < end {
            let data = pending.front(frames, (end - page) / PAGE_SIZE)
                .map_err(frame_alloc_error_to_map)?;
            zero_frame(data);
            match active_user_leaf_entry(root_frame, page)? {
                Some(entry) => {
                    // Acquire the replacement before giving up ownership of
                    // the old frame. A failed allocation must not leave a
                    // live PTE pointing at a free page.
                    let old = entry.read_volatile();
                    entry.write_volatile(leaf_pte(data.start(), user_pte_flags(flags)));
                    release_user_leaf_mapping(old);
                }
                None => {
                    let region = UserMemoryRegion::new(page, page + PAGE_SIZE, flags)
                        .map_err(|_| UserMapError::InvalidRange)?;
                    map_user_page_allocating(frames, root_frame, region, data)
                        .map_err(user_mmu_blocker_to_map)?;
                }
            }
            pending.commit();
            page += PAGE_SIZE;
        }
        Ok(())
    })();
    flush_tlb_after_user_mapping();
    result
}

// 计算或更新 protect active user pages with flags，保持页对齐、权限位和地址边界一致。
unsafe fn protect_active_user_pages_with_flags(
    start: usize,
    byte_len: usize,
    flags: MappingFlags,
) -> Result<(), UserMapError> {
    let end = validate_user_map_range(start, byte_len, flags)?;
    let root = active_user_root()?;
    let mut page = start;
    while page < end {
        if let Some(entry) = active_user_leaf_entry(root.frame(), page)? {
            let raw = entry.read_volatile();
            entry.write_volatile(leaf_pte(
                pte_phys(raw),
                protected_user_pte_flags(raw, flags),
            ));
        }
        page += PAGE_SIZE;
    }
    flush_tlb_after_user_mapping();
    Ok(())
}

// 计算或更新 unmap active user pages，保持页对齐、权限位和地址边界一致。
unsafe fn unmap_active_user_pages(start: usize, byte_len: usize) -> Result<(), UserMapError> {
    let end = validate_aligned_user_range(start, byte_len)?;
    let root = active_user_root()?;
    let mut page = start;
    while page < end {
        if let Some(entry) = active_user_leaf_entry(root.frame(), page)? {
            release_user_leaf_mapping(entry.read_volatile());
            entry.write_volatile(0);
        }
        page += PAGE_SIZE;
    }
    flush_tlb_after_user_mapping();
    Ok(())
}

// 计算或更新 query active user pages resident，保持页对齐、权限位和地址边界一致。
unsafe fn query_active_user_pages_resident(
    start: usize,
    byte_len: usize,
    out: &mut [u8],
) -> Result<(), UserMapError> {
    let end = validate_aligned_user_range(start, byte_len)?;
    let page_count = byte_len / PAGE_SIZE;
    if out.len() < page_count {
        return Err(UserMapError::InvalidRange);
    }
    let root = active_user_root()?;
    let mut page = start;
    let mut index = 0usize;
    while page < end {
        out[index] = u8::from(active_user_page_mapped(root.frame(), page)?);
        page += PAGE_SIZE;
        index += 1;
    }
    Ok(())
}

// 校验 user map range，提前拒绝越界、空指针或不受支持的组合。
fn validate_user_map_range(
    start: usize,
    byte_len: usize,
    flags: MappingFlags,
) -> Result<usize, UserMapError> {
    if !flags.is_user_accessible() {
        return Err(UserMapError::PermissionDenied);
    }
    validate_aligned_user_range(start, byte_len)
}

// 校验 aligned user range，提前拒绝越界、空指针或不受支持的组合。
fn validate_aligned_user_range(start: usize, byte_len: usize) -> Result<usize, UserMapError> {
    if byte_len == 0 || start % PAGE_SIZE != 0 || byte_len % PAGE_SIZE != 0 {
        return Err(UserMapError::InvalidRange);
    }
    let end = start
        .checked_add(byte_len)
        .ok_or(UserMapError::AddressOverflow)?;
    if start >= USER_TOP || end > USER_TOP {
        Err(UserMapError::InvalidRange)
    } else {
        Ok(end)
    }
}

// 计算或更新 active user page mapped，保持页对齐、权限位和地址边界一致。
unsafe fn active_user_page_mapped(root: PhysFrame, address: usize) -> Result<bool, UserMapError> {
    Ok(active_user_leaf_entry(root, address)?
        .map(|entry| entry.read_volatile())
        .unwrap_or(0)
        != 0)
}

// active_user_leaf_entry 是 LoongArch64 页表管理 的辅助函数，负责 active user leaf entry 相关的状态更新或结果计算。
unsafe fn active_user_leaf_entry(
    root: PhysFrame,
    address: usize,
) -> Result<Option<*mut usize>, UserMapError> {
    let mut table = root.start() as *mut usize;
    let mut level = USER_ROOT_LEVEL;
    loop {
        let entry = table.add(level_index(address, level));
        let raw = entry.read_volatile();
        if raw == 0 {
            return Ok(None);
        }
        if pte_is_leaf(raw) {
            if level == 0 && raw & PTE_PLV_MASK == PTE_PLV_USER {
                return Ok(Some(entry));
            }
            return Err(UserMapError::Unsupported);
        }
        if level == 0 {
            return Ok(None);
        }
        table = pte_phys(raw) as *mut usize;
        level -= 1;
    }
}

// active_user_root 是 LoongArch64 页表管理 的辅助函数，负责 active user root 相关的状态更新或结果计算。
pub fn active_user_root() -> Result<PageTableRoot, UserMapError> {
    let root = active_user_root_start_for_map()?;
    PhysFrame::new(root)
        .map(PageTableRoot::new)
        .map_err(|_| UserMapError::NotReady)
}

// switch_to_user_root 是 LoongArch64 页表管理 的辅助函数，负责 switch to user root 相关的状态更新或结果计算。
pub fn switch_to_user_root(root: PageTableRoot) {
    unsafe {
        let _ = apply_user_root(root);
    }
}

// clone_active_user_root 是 LoongArch64 页表管理 的辅助函数，负责 clone active user root 相关的状态更新或结果计算。
pub fn clone_active_user_root() -> Result<PageTableRoot, UserMapError> {
    let source_root = active_user_root()?;
    let frames = &mut BootFrameAllocator::Managed;
    let cloned_root = frames.allocate().map_err(frame_alloc_error_to_map)?;
    unsafe {
        zero_frame(cloned_root);
        if let Err(error) = clone_user_table(
            frames,
            source_root.frame().start() as *mut usize,
            cloned_root,
            USER_ROOT_LEVEL,
            0,
        ) {
            release_user_root_cow_refs(PageTableRoot::new(cloned_root));
            return Err(error);
        }
        flush_tlb_after_user_mapping();
    }
    Ok(PageTableRoot::new(cloned_root))
}

// 释放 user root cow refs 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
pub fn release_user_root_cow_refs(root: PageTableRoot) {
    unsafe {
        release_user_table_cow_refs(root.frame().start() as *mut usize, USER_ROOT_LEVEL);
        flush_tlb_after_user_mapping();
    }
    recycle_user_frame(root.frame());
}
