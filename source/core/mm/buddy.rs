//! Buddy blocks are aligned in physical frame numbers, not arena-relative
//! indices. Metadata lives before the managed pages, outside all user mappings.
use super::{BootFrameAllocator, FrameAllocError, PhysFrame, PAGE_SIZE};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

const ORDERS: usize = 19; // 4 KiB .. 1 GiB, with multiple top-order blocks.
const NONE: u32 = u32::MAX;
const TAIL: u8 = 0;
const IN_USE: u8 = u8::MAX;
const BATCH_PAGES: usize = 32;

// Only free heads carry list links. Tags 1..=ORDERS encode order + 1.
// Every leased page has its own IN_USE tag so partial unmaps work in any order.
#[derive(Clone, Copy, Default)]
struct Page {
    prev: u32,
    next: u32,
    // The two bytes fit the padding beside the tag. Each allocation starts
    // with one owner, including page tables and pending loader reservations.
    refs: u16,
    tag: u8,
}

const _: () = assert!(core::mem::size_of::<Page>() == 12);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Stats {
    pub total: usize,
    pub free: usize,
    pub splits: usize,
    pub merges: usize,
    pub batches: usize,
    pub rejected: usize,
    pub failures: usize,
    pub released: usize,
    pub shared: usize,
    pub retains: usize,
    pub copies: usize,
    pub largest: usize,
    pub blocks: [usize; ORDERS],
}

struct Buddy<'a> {
    base: usize,
    pages: &'a mut [Page],
    heads: [u32; ORDERS],
    populated: u32,
    stats: Stats,
}

impl<'a> Buddy<'a> {
    fn new(base: usize, pages: &'a mut [Page]) -> Self {
        let total = pages.len();
        assert!(total > 0 && total < NONE as usize);
        assert!(base <= usize::MAX / PAGE_SIZE - total);
        let mut pool = Self {
            base,
            pages,
            heads: [NONE; ORDERS],
            populated: 0,
            stats: Stats {
                total,
                free: total,
                ..Stats::default()
            },
        };
        // Tile an arbitrary range without rounding it up or losing the fringes.
        let mut i = 0;
        while i < total {
            let order = (ORDERS - 1)
                .min((base + i).trailing_zeros() as usize)
                .min((total - i).ilog2() as usize);
            pool.insert(i, order);
            i += 1 << order;
        }
        pool
    }

    fn insert(&mut self, index: usize, order: usize) {
        let next = self.heads[order];
        if next != NONE {
            self.pages[next as usize].prev = index as u32;
        }
        self.pages[index] = Page {
            prev: NONE,
            next,
            refs: 0,
            tag: order as u8 + 1,
        };
        self.heads[order] = index as u32;
        self.populated |= 1 << order;
        self.stats.blocks[order] += 1;
    }

    fn unlink(&mut self, index: usize, order: usize) {
        let Page { prev, next, tag, .. } = self.pages[index];
        debug_assert_eq!(tag, order as u8 + 1);
        if prev == NONE {
            self.heads[order] = next;
        } else {
            self.pages[prev as usize].next = next;
        }
        if next != NONE {
            self.pages[next as usize].prev = prev;
        }
        if self.heads[order] == NONE {
            self.populated &= !(1 << order);
        }
        self.pages[index].tag = TAIL;
        self.stats.blocks[order] -= 1;
    }

    // Return up to the requested number of pages. Fragmentation may shorten
    // a run, but it cannot turn a usable single page into an allocation failure.
    fn take(&mut self, limit: usize) -> Result<(usize, usize), FrameAllocError> {
        if limit == 0 {
            return Err(FrameAllocError::EmptyRange);
        }
        if self.populated == 0 {
            self.stats.failures += 1;
            return Err(FrameAllocError::Exhausted);
        }
        let wanted = limit.min(BATCH_PAGES).ilog2() as usize;
        let order = wanted.min(self.populated.ilog2() as usize);
        let mut found = order + (self.populated >> order).trailing_zeros() as usize;
        let index = self.heads[found] as usize;
        self.unlink(index, found);
        while found > order {
            found -= 1;
            self.insert(index + (1 << found), found);
            self.stats.splits += 1;
        }
        let count = 1 << order;
        for page in &mut self.pages[index..index + count] {
            page.tag = IN_USE;
            page.refs = 1;
        }
        self.stats.free -= count;
        if count > 1 {
            self.stats.batches += 1;
        }
        Ok(((self.base + index) * PAGE_SIZE, count))
    }

    fn live_index(&self, address: usize) -> Option<usize> {
        if address % PAGE_SIZE != 0 {
            return None;
        }
        let index = (address / PAGE_SIZE).checked_sub(self.base)?;
        (self.pages.get(index)?.tag == IN_USE).then_some(index)
    }

    fn retain(&mut self, address: usize) -> bool {
        let Some(index) = self.live_index(address) else {
            return false;
        };
        let page = &mut self.pages[index];
        let Some(refs) = page.refs.checked_add(1) else {
            return false;
        };
        page.refs = refs;
        self.stats.shared += usize::from(refs == 2);
        self.stats.retains += 1;
        true
    }

    fn unique(&self, address: usize) -> Option<bool> {
        self.live_index(address)
            .map(|index| self.pages[index].refs == 1)
    }

    // Returns true for every valid release. Only the last one recycles RAM.
    fn release(&mut self, address: usize) -> bool {
        let Some(mut index) = self.live_index(address) else {
            self.stats.rejected += 1;
            return false;
        };
        let page = &mut self.pages[index];
        page.refs -= 1;
        if page.refs != 0 {
            self.stats.shared -= usize::from(page.refs == 1);
            return true;
        }
        self.pages[index].tag = TAIL;
        let mut order = 0;
        while order + 1 < ORDERS {
            let other = (self.base + index) ^ (1 << order);
            let Some(peer) = other.checked_sub(self.base) else {
                break;
            };
            if !matches!(self.pages.get(peer), Some(page) if page.tag == order as u8 + 1) {
                break;
            }
            self.unlink(peer, order);
            index = index.min(peer);
            self.stats.merges += 1;
            order += 1;
        }
        self.insert(index, order);
        self.stats.free += 1;
        self.stats.released += 1;
        true
    }

    fn snapshot(&self) -> Stats {
        let mut stats = self.stats;
        stats.largest = self.populated.checked_ilog2().map_or(0, |n| 1 << n);
        stats
    }
}

struct Global {
    held: AtomicBool,
    pool: UnsafeCell<Option<Buddy<'static>>>,
}

// SAFETY: with() serializes all access. No reference can escape the callback.
// Only used by boot and synchronous MMU paths, never by timer interrupts.
unsafe impl Sync for Global {}

static GLOBAL: Global = Global {
    held: AtomicBool::new(false),
    pool: UnsafeCell::new(None),
};

impl Global {
    fn with<R>(&self, f: impl FnOnce(&mut Option<Buddy<'static>>) -> R) -> R {
        struct Guard<'a>(&'a AtomicBool);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        while self
            .held
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let _guard = Guard(&self.held);
        // SAFETY: the guard provides exclusive access for the callback.
        unsafe { f(&mut *self.pool.get()) }
    }
}

// [start, first_data) stores page descriptors. Only whole trailing frames
// are exposed. The multiplication by PAGE_SIZE is bounded by end - start.
fn layout(start: usize, end: usize) -> Option<(usize, usize)> {
    if start == 0 || start % PAGE_SIZE != 0 || end % PAGE_SIZE != 0 {
        return None;
    }
    let count = end.checked_sub(start)? / (PAGE_SIZE + core::mem::size_of::<Page>());
    if count == 0 || count >= NONE as usize {
        return None;
    }
    Some((end - count * PAGE_SIZE, count))
}

/// # Safety
/// Called once after the kernel direct map is live. The boot allocator's
/// remaining range must be exclusive RAM mapped at its physical address.
pub(crate) unsafe fn install(frames: &mut BootFrameAllocator) {
    let BootFrameAllocator::Ready { next, end } = *frames else {
        return;
    };
    let Some((first, count)) = layout(next, end) else {
        return;
    };
    GLOBAL.with(|slot| {
        assert!(slot.is_none());
        let ptr = next as *mut Page;
        // SAFETY: layout reserved enough aligned bytes below first. All
        // fields are integer types, so a zero bit pattern is a valid Page.
        unsafe {
            ptr.write_bytes(0, count);
        }
        let metadata = unsafe { core::slice::from_raw_parts_mut(ptr, count) };
        *slot = Some(Buddy::new(first / PAGE_SIZE, metadata));
        *frames = BootFrameAllocator::Managed;
    });
}

pub(crate) fn snapshot() -> Stats {
    GLOBAL.with(|pool| pool.as_ref().map_or_else(Stats::default, Buddy::snapshot))
}

fn take(limit: usize) -> Result<(usize, usize), FrameAllocError> {
    GLOBAL.with(|pool| pool.as_mut().ok_or(FrameAllocError::Exhausted)?.take(limit))
}

pub(crate) fn allocate() -> Result<PhysFrame, FrameAllocError> {
    PhysFrame::new(take(1)?.0)
}

pub(crate) fn retain_for_fork(frame: PhysFrame) -> bool {
    GLOBAL.with(|pool| pool.as_mut().is_some_and(|p| p.retain(frame.start())))
}

/// The single CPU owns the current address space through the PTE update.
/// An unknown frame is an error, never permission to make a page writable.
pub(crate) fn is_unique(frame: PhysFrame) -> Option<bool> {
    GLOBAL.with(|pool| pool.as_ref()?.unique(frame.start()))
}

pub(crate) fn release_after_copy(frame: PhysFrame) {
    GLOBAL.with(|pool| {
        if let Some(pool) = pool {
            if pool.release(frame.start()) {
                pool.stats.copies += 1;
            }
        }
    });
}

pub(crate) fn recycle_user_frame_start(address: usize) {
    GLOBAL.with(|pool| {
        if let Some(pool) = pool {
            pool.release(address);
        }
    });
}

pub(crate) fn recycle_user_frame(frame: PhysFrame) {
    recycle_user_frame_start(frame.start());
}

/// A loader reservation. Each successful page-table insertion transfers
/// one page to the mapping. A failed load releases the uncommitted suffix.
#[derive(Default)]
pub(crate) struct Reservation {
    next: usize,
    remaining: usize,
}

impl Reservation {
    pub(crate) fn front(
        &mut self,
        frames: &mut BootFrameAllocator,
        limit: usize,
    ) -> Result<PhysFrame, FrameAllocError> {
        if self.remaining == 0 {
            (self.next, self.remaining) = match frames {
                BootFrameAllocator::Managed => take(limit)?,
                _ => (frames.allocate()?.start(), 1),
            };
        }
        PhysFrame::new(self.next)
    }

    pub(crate) fn commit(&mut self) {
        self.remaining -= 1;
        self.next += PAGE_SIZE;
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        while self.remaining != 0 {
            recycle_user_frame_start(self.next);
            self.commit();
        }
    }
}

#[cfg(test)]
mod cow_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn verify<const N: usize>(pool: &Buddy<'_>, live: &[bool; N]) {
        let mut seen = *live;
        let mut free = 0;
        let mut largest = 0;
        for order in 0..ORDERS {
            let size = 1 << order;
            let mut link = pool.heads[order];
            assert_eq!(link != NONE, pool.populated & (1 << order) != 0);
            let mut blocks = 0;
            let mut prev = NONE;
            while link != NONE {
                let index = link as usize;
                let pfn = pool.base + index;
                assert_eq!(pfn % size, 0);
                assert_eq!(pool.pages[index].tag, order as u8 + 1);
                assert_eq!(pool.pages[index].prev, prev);
                if order + 1 < ORDERS {
                    if let Some(peer) = (pfn ^ size).checked_sub(pool.base) {
                        if peer < N {
                            assert_ne!(pool.pages[peer].tag, order as u8 + 1);
                        }
                    }
                }
                for used in &mut seen[index..index + size] {
                    assert!(!*used, "overlapping allocation or cyclic list");
                    *used = true;
                }
                blocks += 1;
                largest = size;
                free += size;
                prev = link;
                link = pool.pages[index].next;
            }
            assert_eq!(pool.snapshot().blocks[order], blocks);
        }
        assert!(seen.iter().all(|v| *v));
        assert_eq!(pool.snapshot().free, free);
        assert_eq!(pool.snapshot().largest, largest);
        for (index, &leased) in live.iter().enumerate() {
            assert_eq!(pool.pages[index].tag == IN_USE, leased);
            assert_eq!(pool.pages[index].refs != 0, leased);
        }
    }

    #[test]
    fn metadata_and_data_never_overlap() {
        for pages in [2, 3, 341, 342, 343, 8193, 262144] {
            let start = 5 * PAGE_SIZE;
            let end = start + pages * PAGE_SIZE;
            let (data, count) = layout(start, end).unwrap();
            assert_eq!(data + count * PAGE_SIZE, end);
            assert!(start + count * core::mem::size_of::<Page>() <= data);
            assert!(start + (count + 1) * core::mem::size_of::<Page>() > data - PAGE_SIZE);
        }
        assert_eq!(layout(0, 4096), None);
        assert_eq!(layout(4097, 8192), None);
        assert_eq!(layout(4096, 8192), None);
        assert_eq!(layout(8192, 4096), None);
    }

    #[test]
    fn fragmented_runs_shrink_and_rejoin_in_arbitrary_order() {
        let mut pages = [Page::default(); 32];
        let mut pool = Buddy::new(64, &mut pages);
        let (start, len) = pool.take(32).unwrap();
        assert_eq!(len, 32);
        assert_eq!(pool.take(1), Err(FrameAllocError::Exhausted));
        for i in (0..32).step_by(2) {
            assert!(pool.release(start + i * PAGE_SIZE));
        }
        let (single, len) = pool.take(32).unwrap();
        assert_eq!(len, 1);
        assert!(pool.release(single));
        for i in (1..32).step_by(2) {
            assert!(pool.release(start + i * PAGE_SIZE));
        }
        verify(&pool, &[false; 32]);
        assert_eq!(pool.snapshot().largest, 32);
        assert_eq!(pool.snapshot().merges, 31);
    }

    #[test]
    fn invalid_releases_cannot_inject_free_memory() {
        let mut pages = [Page::default(); 17];
        let mut pool = Buddy::new(3, &mut pages);
        assert_eq!(pool.take(0), Err(FrameAllocError::EmptyRange));
        let (start, _) = pool.take(1).unwrap();
        for address in [0, 2 * PAGE_SIZE, 20 * PAGE_SIZE, start + 1, usize::MAX] {
            assert!(!pool.release(address));
        }
        assert!(pool.release(start));
        assert!(!pool.release(start));
        assert_eq!(pool.snapshot().rejected, 6);
        verify(&pool, &[false; 17]);
    }

    #[test]
    fn random_allocations_match_an_independent_page_bitmap() {
        const COUNT: usize = 257;
        let mut pages = [Page::default(); COUNT];
        let mut live = [false; COUNT];
        let mut pool = Buddy::new(107, &mut pages);
        let initial = pool.snapshot();
        let mut seed = 123u32;
        for step in 0..50_000 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            if seed % 3 == 0 {
                let limit = (seed as usize >> 8) % 64 + 1;
                match pool.take(limit) {
                    Ok((start, n)) => {
                        assert!(n.is_power_of_two() && n <= limit);
                        assert_eq!(start % (n * PAGE_SIZE), 0);
                        let index = start / PAGE_SIZE - pool.base;
                        for used in &mut live[index..index + n] {
                            assert!(!*used);
                            *used = true;
                        }
                    }
                    Err(FrameAllocError::Exhausted) => assert!(live.iter().all(|v| *v)),
                    other => panic!("unexpected allocation result: {other:?}"),
                }
            } else {
                let index = (seed as usize >> 9) % COUNT;
                assert_eq!(pool.release((pool.base + index) * PAGE_SIZE), live[index]);
                live[index] = false;
            }
            if step % 19 == 0 {
                verify(&pool, &live);
            }
        }
        for (index, leased) in live.into_iter().enumerate() {
            if leased {
                assert!(pool.release((pool.base + index) * PAGE_SIZE));
            }
        }
        verify(&pool, &[false; COUNT]);
        assert_eq!(pool.snapshot().largest, initial.largest);
    }

    #[test]
    fn recycle_more_than_the_old_slot_limit() {
        let mut pages = [Page::default(); 16384];
        let mut pool = Buddy::new(16384, &mut pages);
        for _ in 0..16384 {
            pool.take(1).unwrap();
        }
        assert_eq!(pool.take(1), Err(FrameAllocError::Exhausted));
        for i in 0..16384 {
            assert!(pool.release((16384 + (i * 7919) % 16384) * PAGE_SIZE));
        }
        assert_eq!(pool.snapshot().largest, 16384);
        assert_eq!(pool.snapshot().free, 16384);
    }
}
