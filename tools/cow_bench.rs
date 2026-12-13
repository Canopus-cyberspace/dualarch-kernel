//! Standalone host microbenchmark. Compile with rustc -O --edition=2021.
#[path = "../source/core/mm/cow_refs.rs"]
mod cow_refs;

use cow_refs::CowFrameRefs;
use std::{hint::black_box, time::Instant};

fn main() {
    for pages in [256, 2048, 6144] {
        let mut samples = [0; 11];
        let table = CowFrameRefs::<8192>::new();
        for sample in &mut samples {
            let start = Instant::now();
            for page in 1..=pages {
                assert!(table.retain_for_fork(black_box(page << 12)));
            }
            for page in 1..=pages {
                assert!(!table.release(black_box(page << 12)));
                assert!(table.try_unshare(black_box(page << 12)));
            }
            *sample = start.elapsed().as_nanos();
        }
        samples.sort_unstable();
        println!("{pages} pages: median {} ns/batch (11 batches)", samples[5]);
    }
}
