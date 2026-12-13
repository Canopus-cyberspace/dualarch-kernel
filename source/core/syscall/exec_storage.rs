//! One in-flight exec for the single-CPU synchronous syscall runtime.
//! The caller keeps a single owned handle until image loading finishes.
//! A nested request fails with EBUSY instead of overwriting the snapshot.
use super::{EXEC_ARG_COUNT, EXEC_ARG_MAX, EXEC_ENV_COUNT, SYSCALL_PATH_MAX};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

pub(super) struct Snapshot {
    pub(super) dirfd: isize,
    pub(super) path: [u8; SYSCALL_PATH_MAX],
    pub(super) path_len: usize,
    pub(super) args: [[u8; EXEC_ARG_MAX]; EXEC_ARG_COUNT],
    pub(super) arg_lens: [usize; EXEC_ARG_COUNT],
    pub(super) arg_count: usize,
    pub(super) envs: [[u8; EXEC_ARG_MAX]; EXEC_ENV_COUNT],
    pub(super) env_lens: [usize; EXEC_ENV_COUNT],
    pub(super) env_count: usize,
}

struct Slot {
    busy: AtomicBool,
    snapshot: UnsafeCell<Snapshot>,
}

// SAFETY: only the unique, non-cloneable handle can access the contents.
// The release on drop publishes the cleared storage to the next acquire.
unsafe impl Sync for Slot {}

impl Slot {
    const fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
            snapshot: UnsafeCell::new(Snapshot {
                dirfd: 0,
                path: [0; SYSCALL_PATH_MAX],
                path_len: 0,
                args: [[0; EXEC_ARG_MAX]; EXEC_ARG_COUNT],
                arg_lens: [0; EXEC_ARG_COUNT],
                arg_count: 0,
                envs: [[0; EXEC_ARG_MAX]; EXEC_ENV_COUNT],
                env_lens: [0; EXEC_ENV_COUNT],
                env_count: 0,
            }),
        }
    }

    fn acquire(&'static self) -> Option<ExecRequest> {
        self.busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| ExecRequest { slot: self })
    }
}

pub struct ExecRequest {
    slot: &'static Slot,
}

impl ExecRequest {
    pub(super) fn acquire() -> Option<Self> {
        static SLOT: Slot = Slot::new();
        SLOT.acquire()
    }

    pub(super) fn snapshot_mut(&mut self) -> &mut Snapshot {
        // SAFETY: the returned borrow cannot outlive exclusive handle access.
        unsafe { &mut *self.slot.snapshot.get() }
    }

    fn snapshot(&self) -> &Snapshot {
        // SAFETY: a shared borrow prevents mutation and release of the handle.
        unsafe { &*self.slot.snapshot.get() }
    }

    pub fn dirfd(&self) -> isize {
        self.snapshot().dirfd
    }

    pub fn path(&self) -> &[u8] {
        let s = self.snapshot();
        &s.path[..s.path_len]
    }

    pub fn arg_count(&self) -> usize {
        self.snapshot().arg_count
    }

    pub fn arg(&self, index: usize) -> Option<&[u8]> {
        let s = self.snapshot();
        (index < s.arg_count).then(|| &s.args[index][..s.arg_lens[index]])
    }

    pub fn env_count(&self) -> usize {
        self.snapshot().env_count
    }

    pub fn env(&self, index: usize) -> Option<&[u8]> {
        let s = self.snapshot();
        (index < s.env_count).then(|| &s.envs[index][..s.env_lens[index]])
    }
}

impl core::fmt::Debug for ExecRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExecRequest")
            .field("dirfd", &self.dirfd())
            .field("argc", &self.arg_count())
            .field("envc", &self.env_count())
            .finish_non_exhaustive()
    }
}

impl PartialEq for ExecRequest {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.slot, other.slot)
    }
}

impl Eq for ExecRequest {}

impl Drop for ExecRequest {
    fn drop(&mut self) {
        // Clear even partially copied arguments on an EFAULT or E2BIG path.
        // SAFETY: all fields accept a zero bit pattern. No other handle exists.
        unsafe { self.slot.snapshot.get().write_bytes(0, 1) };
        self.slot.busy.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_is_exclusive_until_the_outcome_is_dropped() {
        static SLOT: Slot = Slot::new();
        let mut lease = SLOT.acquire().unwrap();
        lease.snapshot_mut().path[..4].copy_from_slice(b"init");
        lease.snapshot_mut().path_len = 4;
        let outcome = crate::core::syscall::SyscallOutcome::Exec(lease);
        assert!(SLOT.acquire().is_none());
        drop(outcome);
        let next = SLOT.acquire().unwrap();
        assert!(next.path().is_empty());
        assert_eq!(&next.snapshot().path[..4], &[0; 4]);
    }

    #[test]
    fn partially_copied_strings_do_not_survive_a_failed_request() {
        static SLOT: Slot = Slot::new();
        let mut first = SLOT.acquire().unwrap();
        first.snapshot_mut().envs[EXEC_ENV_COUNT - 1].fill(0x5a);
        first.snapshot_mut().arg_count = 1;
        first.snapshot_mut().arg_lens[0] = 3;
        first.snapshot_mut().args[0][..3].copy_from_slice(b"old");
        assert_eq!(first.arg(0), Some(&b"old"[..]));
        drop(first);
        let second = SLOT.acquire().unwrap();
        assert!(second.arg(0).is_none());
        assert!(second.env(usize::MAX).is_none());
        assert!(second.snapshot().envs.iter().flatten().all(|&b| b == 0));
    }
}
