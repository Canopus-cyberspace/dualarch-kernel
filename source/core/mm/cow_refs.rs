//! Physical frame references shared by both architecture-specific COW paths.

use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

struct Slot {
    address: AtomicUsize,
    refs: AtomicUsize,
}

impl Slot {
    const fn empty() -> Self {
        Self {
            address: AtomicUsize::new(0),
            refs: AtomicUsize::new(0),
        }
    }

    fn clear(&self) {
        self.refs.store(0, Ordering::Relaxed);
        self.address.store(0, Ordering::Relaxed);
    }
}

struct Guard<'a>(&'a AtomicBool);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(crate) struct CowFrameRefs<const N: usize> {
    held: AtomicBool,
    slots: [Slot; N],
}

impl<const N: usize> CowFrameRefs<N> {
    pub(crate) const fn new() -> Self {
        Self {
            held: AtomicBool::new(false),
            slots: [const { Slot::empty() }; N],
        }
    }

    fn lock(&self) -> Guard<'_> {
        while self
            .held
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spin_loop();
        }
        Guard(&self.held)
    }

    /// The first fork records the original mapping and its new child together.
    pub(crate) fn retain_for_fork(&self, address: usize) -> bool {
        if address == 0 {
            return false;
        }
        let _guard = self.lock();
        let mut vacant = None;
        for slot in &self.slots {
            let current = slot.address.load(Ordering::Relaxed);
            if current == address {
                let Some(refs) = slot.refs.load(Ordering::Relaxed).checked_add(1) else {
                    return false;
                };
                slot.refs.store(refs, Ordering::Relaxed);
                return true;
            }
            if current == 0 && vacant.is_none() {
                vacant = Some(slot);
            }
        }
        // A hole earlier in the table cannot shadow an address already present.
        let Some(slot) = vacant else {
            return false;
        };
        slot.address.store(address, Ordering::Relaxed);
        slot.refs.store(2, Ordering::Relaxed);
        true
    }

    /// Returns true once, when the last tracked mapping relinquishes the frame.
    pub(crate) fn release(&self, address: usize) -> bool {
        let _guard = self.lock();
        let Some(slot) = self.find(address) else {
            return false;
        };
        let remaining = slot.refs.load(Ordering::Relaxed) - 1;
        if remaining == 0 {
            slot.clear();
            true
        } else {
            slot.refs.store(remaining, Ordering::Relaxed);
            false
        }
    }

    /// A sole owner can write again without copying or recycling its frame.
    pub(crate) fn try_unshare(&self, address: usize) -> bool {
        let _guard = self.lock();
        let Some(slot) = self.find(address) else {
            return true;
        };
        if slot.refs.load(Ordering::Relaxed) != 1 {
            return false;
        }
        slot.clear();
        true
    }

    // The caller owns the table lock while using the returned slot.
    fn find(&self, address: usize) -> Option<&Slot> {
        if address == 0 {
            return None;
        }
        self.slots
            .iter()
            .find(|slot| slot.address.load(Ordering::Relaxed) == address)
    }
}

#[cfg(test)]
mod tests {
    use super::CowFrameRefs;

    #[test]
    fn retaining_an_existing_frame_skips_an_earlier_vacant_slot() {
        let refs = CowFrameRefs::<2>::new();
        assert!(refs.retain_for_fork(0x1000));
        assert!(refs.retain_for_fork(0x2000));
        assert!(!refs.release(0x1000));
        assert!(refs.release(0x1000));
        assert!(refs.retain_for_fork(0x2000));
        assert!(!refs.release(0x2000));
        assert!(!refs.release(0x2000));
        assert!(refs.release(0x2000));
        assert!(!refs.release(0x2000));
    }

    #[test]
    fn promoted_owner_keeps_its_frame_and_frees_the_tracking_slot() {
        let refs = CowFrameRefs::<1>::new();
        assert!(refs.retain_for_fork(0x1000));
        assert!(!refs.retain_for_fork(0x2000));
        assert!(!refs.try_unshare(0x1000));
        assert!(!refs.release(0x1000));
        assert!(refs.try_unshare(0x1000));
        assert!(!refs.release(0x1000));
        assert!(refs.retain_for_fork(0x2000));
    }
}
