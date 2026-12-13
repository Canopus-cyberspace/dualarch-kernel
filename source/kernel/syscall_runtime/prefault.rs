//! Resolve a missing or write-protected translation for a kernel copy or
//! MADV_POPULATE. The architecture supplies the PTE probe, never a dummy store.
use super::resolve_shared_file_user_page_fault;
use crate::core::mm::{
    UserCopyError, UserFaultAccess, UserFaultDisposition, UserMapError, UserMemoryMapper, PAGE_SIZE,
};
use crate::core::syscall::SyscallError;
use crate::core::task::single_classify_user_page_fault;

pub(crate) fn access(write: bool) -> UserFaultAccess {
    if write {
        UserFaultAccess::Write
    } else {
        UserFaultAccess::Read
    }
}

pub(crate) fn populate(
    memory: &impl UserMemoryMapper,
    page: usize,
    write: bool,
    probe: impl Fn() -> Result<usize, UserCopyError>,
) -> Result<(), UserMapError> {
    let access = access(write);
    // Check the VMA even for a present PTE. Some hardware encodes write
    // permission using a readable PTE even for a write-only mapping.
    let disposition = single_classify_user_page_fault(page, access);
    if matches!(disposition, UserFaultDisposition::PermissionDenied { .. }) {
        return Err(UserMapError::PermissionDenied);
    }
    if disposition == UserFaultDisposition::InvalidAddress {
        return Err(UserMapError::InvalidRange);
    }
    match probe() {
        Ok(_) => return Ok(()),
        Err(UserCopyError::NotMapped | UserCopyError::PermissionDenied) => {}
        Err(_) => return Err(UserMapError::NotReady),
    }
    resolve(memory, access, disposition)?;
    probe().map(|_| ()).map_err(|_| UserMapError::NotReady)
}

pub(crate) fn copy_fault(
    memory: &impl UserMemoryMapper,
    address: usize,
    access: UserFaultAccess,
) -> Result<(), UserCopyError> {
    resolve(
        memory,
        access,
        single_classify_user_page_fault(address, access),
    )
    .map_err(|error| match error {
        UserMapError::AddressOverflow => UserCopyError::AddressOverflow,
        UserMapError::PermissionDenied => UserCopyError::PermissionDenied,
        _ => UserCopyError::NotMapped,
    })
}

fn resolve(
    memory: &impl UserMemoryMapper,
    access: UserFaultAccess,
    disposition: UserFaultDisposition,
) -> Result<(), UserMapError> {
    let (page, flags, backing) = match disposition {
        UserFaultDisposition::MappedRegion {
            page_start,
            flags,
            backing,
        } => (page_start, flags, backing),
        UserFaultDisposition::PermissionDenied { .. } => {
            return Err(UserMapError::PermissionDenied)
        }
        UserFaultDisposition::InvalidAddress => return Err(UserMapError::InvalidRange),
    };
    if access == UserFaultAccess::Write {
        match memory.resolve_cow_user_page(page, flags) {
            Err(UserMapError::PermissionDenied | UserMapError::Unsupported) => {}
            result => return result,
        }
        match memory.resolve_shared_file_write_user_page(page, flags) {
            Err(UserMapError::PermissionDenied | UserMapError::Unsupported) => {}
            result => return result,
        }
    }
    match resolve_shared_file_user_page_fault(memory, page, access, flags) {
        Ok(()) => return Ok(()),
        Err(SyscallError::Unsupported) => {}
        Err(SyscallError::NoMemory) => return Err(UserMapError::FrameExhausted),
        Err(_) => return Err(UserMapError::NotReady),
    }
    if !backing.can_zero_fill() {
        return Err(UserMapError::NotReady);
    }
    match memory.map_zeroed_user_pages_with_flags(page, PAGE_SIZE, flags) {
        Err(UserMapError::AlreadyMapped) => Ok(()),
        result => result,
    }
}
