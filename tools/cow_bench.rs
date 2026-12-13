//! Standalone host microbenchmark. Compile with rustc -O --edition=2021.
#![allow(dead_code)]
#[path = "../source/core/mm/buddy.rs"]
mod buddy;
#[path = "../source/core/mm/frame.rs"]
mod frame;

use frame::{BootFrameAllocator, FrameAllocError, PhysFrame, PAGE_SIZE};
use std::{hint::black_box, time::Instant};

fn main() {
    // Keep the aligned arena alive for the global allocator until process exit.
    #[repr(align(4096))]
    #[derive(Clone)]
    struct Page([u8; PAGE_SIZE]);
    let arena = vec![Page([0; PAGE_SIZE]); 16512].leak();
    let next = arena.as_mut_ptr() as usize;
    let mut frames = BootFrameAllocator::Ready {
        next,
        end: next + arena.len() * PAGE_SIZE,
    };
    unsafe { buddy::install(&mut frames) };
    let mut allocated: Vec<_> = (0..16384).map(|_| frames.allocate().unwrap()).collect();
    allocated.sort_by_key(|page| page.start());
    for pages in [256, 2048, 6144, 16384] {
        let mut samples = [0; 11];
        let batch = &allocated[..pages];
        for sample in &mut samples {
            let start = Instant::now();
            for &page in batch {
                assert!(buddy::retain_for_fork(black_box(page)));
            }
            for &page in batch {
                buddy::recycle_user_frame(black_box(page));
                assert_eq!(buddy::is_unique(black_box(page)), Some(true));
            }
            *sample = start.elapsed().as_nanos();
            assert_eq!(buddy::snapshot().shared, 0);
        }
        samples.sort_unstable();
        println!("{pages} pages: median {} ns/batch (11 batches)", samples[5]);
    }
    for page in allocated {
        buddy::recycle_user_frame(page);
    }
    let stats = buddy::snapshot();
    assert_eq!(stats.free, stats.total);
    assert_eq!(stats.rejected, 0);
}
