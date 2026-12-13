//! Shared three-level, 4 KiB page-table traversal. Each architecture owns its
//! PTE format and COW policy. A table belongs exclusively to its address space.
use super::{PhysFrame, UserMapError, PAGE_SIZE};

const ROOT: usize = 2;
const BITS: usize = 9;
const ENTRIES: usize = 1 << BITS;
const _: () = assert!(ENTRIES * core::mem::size_of::<usize>() == PAGE_SIZE);

pub(crate) enum Entry {
    Absent,
    Leaf,
    Table(usize),
}

type Decode = fn(usize, usize) -> Result<Entry, UserMapError>;

fn index(address: usize, level: usize) -> usize {
    (address / PAGE_SIZE >> (level * BITS)) & (ENTRIES - 1)
}

/// # Safety
/// The caller owns the active tree, validates the address and guarantees
/// decoded table addresses are direct-mapped. The pointer expires on unmap.
pub(crate) unsafe fn leaf_entry(
    root: PhysFrame,
    address: usize,
    decode: Decode,
) -> Result<Option<*mut usize>, UserMapError> {
    let mut table = root.start() as *mut usize;
    for level in (0..=ROOT).rev() {
        let slot = table.add(index(address, level));
        match decode(slot.read_volatile(), level)? {
            Entry::Absent => return Ok(None),
            Entry::Leaf if level == 0 => return Ok(Some(slot)),
            Entry::Table(child) if level > 0 => table = child as *mut usize,
            _ => return Err(UserMapError::Unsupported),
        }
    }
    Err(UserMapError::Unsupported)
}

struct Walker<L, T> {
    decode: Decode,
    release_leaf: L,
    release_table: T,
}

impl<L: FnMut(usize), T: FnMut(usize)> Walker<L, T> {
    // Each branch is visited once per pass, including a hole up to 1 GiB.
    // A nonzero entry outside the requested range always pins its table.
    unsafe fn visit<const APPLY: bool>(
        &mut self,
        table: *mut usize,
        level: usize,
        mut start: usize,
        end: usize,
    ) -> Result<(), UserMapError> {
        let span = PAGE_SIZE << (BITS * level);
        while start < end {
            let next = ((start | (span - 1)) + 1).min(end);
            let slot = table.add(index(start, level));
            let raw = slot.read_volatile();
            match (self.decode)(raw, level)? {
                Entry::Absent => {}
                Entry::Leaf if level == 0 => {
                    if APPLY {
                        slot.write_volatile(0);
                        (self.release_leaf)(raw);
                    }
                }
                Entry::Table(child) if level > 0 => {
                    let ptr = child as *mut usize;
                    self.visit::<APPLY>(ptr, level - 1, start, next)?;
                    if APPLY && (0..ENTRIES).all(|i| ptr.add(i).read_volatile() == 0) {
                        slot.write_volatile(0);
                        (self.release_table)(child);
                    }
                }
                _ => return Err(UserMapError::Unsupported),
            }
            start = next;
        }
        Ok(())
    }
}

/// Validate the entire range before clearing anything. In particular, a
/// kernel mapping late in a range must leave all earlier user pages intact.
///
/// # Safety
/// The range is page aligned and in bounds. The current CPU exclusively
/// owns the direct-mapped tree throughout both passes. Decode is stable,
/// callbacks only release detached frames and the caller invalidates the
/// local TLB before any released frame can be reused or userspace resumes.
pub(crate) unsafe fn unmap(
    root: PhysFrame,
    start: usize,
    end: usize,
    decode: Decode,
    release_leaf: impl FnMut(usize),
    release_table: impl FnMut(usize),
) -> Result<(), UserMapError> {
    let mut walker = Walker {
        decode,
        release_leaf,
        release_table,
    };
    let table = root.start() as *mut usize;
    walker.visit::<false>(table, ROOT, start, end)?;
    walker.visit::<true>(table, ROOT, start, end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(4096))]
    struct Table([usize; ENTRIES]);

    impl Table {
        fn empty() -> Self {
            Self([0; ENTRIES])
        }

        fn address(&mut self) -> usize {
            self.0.as_mut_ptr() as usize
        }
    }

    fn decode(raw: usize, level: usize) -> Result<Entry, UserMapError> {
        match raw {
            0 => Ok(Entry::Absent),
            1 if level == 0 => Ok(Entry::Leaf),
            addr if addr % PAGE_SIZE == 0 && level > 0 => Ok(Entry::Table(addr)),
            _ => Err(UserMapError::Unsupported),
        }
    }

    #[test]
    fn rejected_range_leaves_earlier_pages_untouched() {
        let mut top = Table::empty();
        let mut middle = Table::empty();
        let mut leaves = Table::empty();
        leaves.0[1] = 1;
        middle.0[0] = leaves.address();
        top.0[0] = middle.address();
        top.0[99] = 2; // A supervisor mapping after a large hole.
        let root = PhysFrame::new(top.address()).unwrap();
        unsafe {
            let result = unmap(root, 0, 100 << 30, decode, |_| panic!(), |_| panic!());
            assert_eq!(result, Err(UserMapError::Unsupported));
            let leaf = leaf_entry(root, PAGE_SIZE, decode).unwrap().unwrap();
            assert_eq!(leaf.read_volatile(), 1);
            assert!(leaf_entry(root, 2 << 30, decode).unwrap().is_none());
        }
    }

    #[test]
    fn empty_branches_are_detached_bottom_up_and_only_once() {
        let mut top = Table::empty();
        let mut middle = Table::empty();
        let mut left = Table::empty();
        let mut right = Table::empty();
        left.0[0] = 1;
        left.0[511] = 1;
        right.0[0] = 1;
        let first = left.address();
        let second = right.address();
        middle.0[0] = first;
        middle.0[1] = second;
        let parent = middle.address();
        top.0[0] = parent;
        let root = PhysFrame::new(top.address()).unwrap();
        let mut released = 0;
        let mut detached = [0; 3];
        let mut count = 0;
        let mut clear = |from, to| unsafe {
            unmap(
                root,
                from,
                to,
                decode,
                |_| released += 1,
                |table| {
                    detached[count] = table;
                    count += 1;
                },
            )
            .unwrap();
        };
        clear(PAGE_SIZE, 1 << 30);
        assert_eq!(top.0[0], parent);
        assert_eq!(middle.0[0], first);
        assert_eq!(middle.0[1], 0);
        assert_eq!(left.0[0], 1);
        clear(0, PAGE_SIZE);
        clear(0, 1 << 30);
        assert_eq!(top.0[0], 0);
        assert_eq!(released, 3);
        assert_eq!(detached, [second, first, parent]);
    }

    #[test]
    fn rollback_prunes_a_table_even_if_first_leaf_allocation_failed() {
        let mut top = Table::empty();
        let mut middle = Table::empty();
        let parent = middle.address();
        top.0[0] = parent;
        let root = PhysFrame::new(top.address()).unwrap();
        let mut freed = None;
        unsafe {
            unmap(
                root,
                0,
                PAGE_SIZE,
                decode,
                |_| panic!(),
                |p| freed = Some(p),
            )
            .unwrap();
        }
        assert_eq!(freed, Some(parent));
        assert_eq!(top.0[0], 0);
    }
}
