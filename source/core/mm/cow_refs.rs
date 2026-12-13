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
        let Some(index) = self.locate(address) else {
            return false;
        };
        let slot = &self.slots[index];
        if slot.address.load(Ordering::Relaxed) == 0 {
            slot.address.store(address, Ordering::Relaxed);
            slot.refs.store(2, Ordering::Relaxed);
        } else {
            let Some(refs) = slot.refs.load(Ordering::Relaxed).checked_add(1) else {
                return false;
            };
            slot.refs.store(refs, Ordering::Relaxed);
        }
        true
    }

    /// Returns true once, when the last tracked mapping relinquishes the frame.
    pub(crate) fn release(&self, address: usize) -> bool {
        let _guard = self.lock();
        let Some(index) = self.find(address) else {
            return false;
        };
        let slot = &self.slots[index];
        let remaining = slot.refs.load(Ordering::Relaxed) - 1;
        if remaining == 0 {
            self.erase(index);
            true
        } else {
            slot.refs.store(remaining, Ordering::Relaxed);
            false
        }
    }

    /// A sole owner can write again without copying or recycling its frame.
    pub(crate) fn try_unshare(&self, address: usize) -> bool {
        let _guard = self.lock();
        let Some(index) = self.find(address) else {
            return true;
        };
        if self.slots[index].refs.load(Ordering::Relaxed) != 1 {
            return false;
        }
        self.erase(index);
        true
    }

    // All probes and relocations are protected by the table lock. Hash the
    // 4 KiB frame number, but compare the full address for identity.
    fn home(address: usize) -> usize {
        let frame = address >> 12;
        // Spread adjacent frames across the table to keep deletion scans short.
        (frame ^ (frame >> 13)).wrapping_mul(0x9e37_79b1) % N
    }

    // Return the matching slot or the first vacancy. A full table still
    // allows an existing mapping to be retained.
    fn locate(&self, address: usize) -> Option<usize> {
        if N == 0 || address == 0 {
            return None;
        }
        let start = Self::home(address);
        (start..N).chain(0..start).find(|&index| {
            let key = self.slots[index].address.load(Ordering::Relaxed);
            key == 0 || key == address
        })
    }

    fn find(&self, address: usize) -> Option<usize> {
        self.locate(address)
            .filter(|&i| self.slots[i].address.load(Ordering::Relaxed) == address)
    }

    // Backward-shift deletion keeps each key reachable before the first
    // empty slot. Move a key iff the hole lies on its circular probe path.
    fn erase(&self, mut hole: usize) {
        let start = hole;
        for offset in 1..N {
            let index = (start + offset) % N;
            let src = &self.slots[index];
            let address = src.address.load(Ordering::Relaxed);
            if address == 0 {
                break;
            }
            let home = Self::home(address);
            if (hole + N - home) % N < (index + N - home) % N {
                let dst = &self.slots[hole];
                dst.address.store(address, Ordering::Relaxed);
                dst.refs
                    .store(src.refs.load(Ordering::Relaxed), Ordering::Relaxed);
                hole = index;
            }
        }
        self.slots[hole].clear();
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

    #[test]
    fn shifting_a_full_wrapped_cluster_preserves_counts() {
        let refs = CowFrameRefs::<4>::new();
        for frame in [3, 7, 1, 11, 11] {
            assert!(refs.retain_for_fork(frame << 12));
        }
        assert!(!refs.retain_for_fork(15 << 12));
        assert!(!refs.release(3 << 12));
        assert!(refs.try_unshare(3 << 12));
        assert!(refs.retain_for_fork(15 << 12));
        for frame in [7, 1, 11, 15] {
            if frame == 11 {
                assert!(!refs.release(frame << 12));
            }
            assert!(!refs.release(frame << 12));
            assert!(refs.release(frame << 12));
        }
    }

    #[test]
    fn invalid_and_overflowing_retains_leave_counts_intact() {
        assert!(!CowFrameRefs::<0>::new().retain_for_fork(4096));
        let refs = CowFrameRefs::<1>::new();
        assert!(!refs.retain_for_fork(0));
        assert!(refs.retain_for_fork(4096));
        let count = &refs.slots[0].refs;
        count.store(usize::MAX, super::Ordering::Relaxed);
        assert!(!refs.retain_for_fork(4096));
        assert_eq!(count.load(super::Ordering::Relaxed), usize::MAX);
    }

    #[test]
    fn mixed_operations_match_a_bounded_reference_model() {
        let table = CowFrameRefs::<7>::new();
        let mut counts = [0usize; 23];
        let mut seed = 73u32;
        for _ in 0..50_000 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let key = (seed >> 8) as usize % counts.len();
            let address = (key + 1) << 12;
            let count = counts[key];
            match seed % 5 {
                0 | 1 => {
                    let fits = count > 0 || counts.iter().filter(|&&n| n > 0).count() < 7;
                    assert_eq!(table.retain_for_fork(address), fits);
                    if fits {
                        counts[key] = count.max(1) + 1;
                    }
                }
                2 | 3 => {
                    assert_eq!(table.release(address), count == 1);
                    counts[key] = count.saturating_sub(1);
                }
                _ => {
                    assert_eq!(table.try_unshare(address), count <= 1);
                    if count <= 1 {
                        counts[key] = 0;
                    }
                }
            }
        }
    }
}
