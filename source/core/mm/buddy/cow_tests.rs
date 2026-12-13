use super::*;

#[test]
fn only_final_owner_releases_a_shared_frame() {
    let mut pages = [Page::default(); 2];
    let mut pool = Buddy::new(16, &mut pages);
    let (addr, _) = pool.take(1).unwrap();
    assert!(pool.retain(addr));
    assert!(pool.retain(addr));
    assert_eq!(pool.snapshot().shared, 1);
    assert!(pool.release(addr));
    assert_eq!(pool.unique(addr), Some(false));
    assert!(pool.release(addr));
    assert_eq!(pool.unique(addr), Some(true));
    assert_eq!(pool.snapshot().shared, 0);
    assert_eq!(pool.snapshot().released, 0);
    assert!(pool.release(addr));
    assert_eq!(pool.snapshot().released, 1);
    assert_eq!(pool.snapshot().largest, 2);
}

#[test]
fn invalid_and_overflowing_retains_preserve_the_last_owner() {
    let mut pages = [Page::default(); 1];
    let mut pool = Buddy::new(1, &mut pages);
    let (addr, _) = pool.take(1).unwrap();
    for bad in [0, addr + 1, addr + PAGE_SIZE, usize::MAX] {
        assert!(!pool.retain(bad));
        assert_eq!(pool.unique(bad), None);
    }
    for _ in 1..u16::MAX {
        assert!(pool.retain(addr));
    }
    assert!(!pool.retain(addr));
    assert_eq!(pool.pages[0].refs, u16::MAX);
    for _ in 1..u16::MAX {
        assert!(pool.release(addr));
    }
    assert_eq!(pool.unique(addr), Some(true));
    assert!(pool.release(addr));
    assert!(!pool.retain(addr));
    assert_eq!(pool.unique(addr), None);
}

#[test]
fn sharing_scales_past_the_old_8192_slot_limit() {
    const COUNT: usize = 16384;
    let mut pages = [Page::default(); COUNT];
    let mut pool = Buddy::new(COUNT, &mut pages);
    for _ in 0..COUNT / BATCH_PAGES {
        let (base, len) = pool.take(BATCH_PAGES).unwrap();
        for offset in 0..len {
            assert!(pool.retain(base + offset * PAGE_SIZE));
        }
    }
    assert_eq!(pool.snapshot().shared, COUNT);
    for i in 0..COUNT {
        let addr = (COUNT + (i * 7919) % COUNT) * PAGE_SIZE;
        assert!(pool.release(addr));
        assert!(pool.release(addr));
    }
    assert_eq!(pool.snapshot().shared, 0);
    assert_eq!(pool.snapshot().largest, COUNT);
}

#[test]
fn reused_frame_starts_with_one_owner() {
    let mut pages = [Page::default(); 1];
    let mut pool = Buddy::new(3, &mut pages);
    for _ in 0..500 {
        let (addr, _) = pool.take(1).unwrap();
        assert_eq!(pool.unique(addr), Some(true));
        assert!(pool.retain(addr));
        assert!(pool.release(addr));
        assert!(pool.release(addr));
        assert!(!pool.release(addr));
    }
    assert_eq!(pool.snapshot().released, 500);
    assert_eq!(pool.snapshot().rejected, 500);
}

#[test]
fn random_fork_and_exit_match_mapping_counts() {
    let mut pages = [Page::default(); 64];
    let mut pool = Buddy::new(64, &mut pages);
    let mut refs = [0usize; 64];
    let mut seed = 42u32;
    for _ in 0..50_000 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let index = (seed >> 26) as usize;
        let addr = (64 + index) * PAGE_SIZE;
        if refs[index] == 0 {
            let (allocated, _) = pool.take(1).unwrap();
            let actual = allocated / PAGE_SIZE - 64;
            assert_eq!(refs[actual], 0);
            refs[actual] = 1;
        } else if seed & 0x100 != 0 {
            assert!(pool.retain(addr));
            refs[index] += 1;
        } else {
            assert!(pool.release(addr));
            refs[index] -= 1;
        }
        assert_eq!(
            pool.unique(addr),
            (refs[index] != 0).then_some(refs[index] == 1)
        );
        assert_eq!(
            pool.snapshot().shared,
            refs.iter().filter(|&&n| n > 1).count()
        );
        assert_eq!(
            pool.snapshot().free,
            refs.iter().filter(|&&n| n == 0).count()
        );
    }
}
