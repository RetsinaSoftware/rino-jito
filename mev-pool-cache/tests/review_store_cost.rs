//! Check: a store allocates nothing that grows with what the file holds.
//! Alone in its file, because it counts every allocation of the process.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use {
    mev_pool_cache::file::*,
    std::{
        alloc::{GlobalAlloc, Layout, System},
        fs,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering::SeqCst},
    },
};
struct Count;
static BIGGEST: AtomicUsize = AtomicUsize::new(0);
// SAFETY: hands every call on to `System`.
unsafe impl GlobalAlloc for Count {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        BIGGEST.fetch_max(l.size(), SeqCst);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static A: Count = Count;

struct Dir(PathBuf);
impl Dir {
    fn new(n: &str) -> Self {
        let p = PathBuf::from("/dev/shm").join(format!("reviewer-pca-{}-{n}", std::process::id()));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn key(n: u64) -> Pubkey {
    let mut k = [0x5A; 32];
    k[..8].copy_from_slice(&n.to_le_bytes());
    k
}

/// Entries come and go under new keys, with the number held unchanged.
#[test]
fn a_store_allocates_nothing_that_grows_with_what_is_held() {
    let d = Dir::new("churn");
    let (cap, held) = (70_000u64, 60_000u64);
    let mut c = open(&Options::new(d.0.join("c"), cap, cap * 64))
        .cache
        .unwrap();
    for n in 0..held {
        c.put(&key(n), &[1; 32], 1, &[2; 64]).unwrap();
    }
    BIGGEST.store(0, SeqCst);
    for n in 0..1_000_000 {
        c.remove(&key(n));
        c.put(&key(held + n), &[1; 32], 1, &[2; 64]).unwrap();
        let biggest = BIGGEST.load(SeqCst);
        assert!(
            biggest <= 4096,
            "one allocation of {biggest} bytes at replacement {n}"
        );
    }
}

/// Measurement, not a check: a million replacements at three
/// sizes. The longest single store, the largest allocation while they
/// ran, and the longest run of the table of keys with every index slot in
/// use and after the replacements.
#[test]
#[ignore = "measurement"]
fn measure_a_million_replacements() {
    for (cap, held) in [
        (70_000u64, 60_000u64),
        (900_000, 890_000),
        (1_800_000, 1_750_000),
    ] {
        let d = Dir::new(&format!("measure-{cap}"));
        let mut c = open(&Options::new(d.0.join("c"), cap, cap * 64))
            .cache
            .unwrap();
        for n in 0..cap {
            c.put(&key(n), &[1; 32], 1, &[2; 64]).unwrap();
        }
        let full = c.index_shape();
        for n in held..cap {
            assert!(c.remove(&key(n)));
        }
        BIGGEST.store(0, SeqCst);
        let before = c.work();
        let mut longest = std::time::Duration::ZERO;
        let mut total = std::time::Duration::ZERO;
        for n in 0..1_000_000 {
            assert!(c.remove(&key(n)));
            let start = std::time::Instant::now();
            c.put(&key(held + n), &[1; 32], 1, &[2; 64]).unwrap();
            let took = start.elapsed();
            longest = longest.max(took);
            total += took;
        }
        let biggest = BIGGEST.load(SeqCst);
        let after = c.index_shape();
        let work = c.work();
        println!(
            "capacity {cap} held {held}: table {} cells, {} bytes ({} per index slot); longest \
             run with every slot in use {}, after 1,000,000 replacements {}; longest put {:?}, \
             mean {:?}; largest allocation {biggest} bytes; cells looked at per call {:.2}, most \
             by one call {}",
            full.cells,
            full.bytes,
            full.bytes / cap,
            full.longest_run,
            after.longest_run,
            longest,
            total / 1_000_000,
            (work.index_cells - before.index_cells) as f64 / 2_000_000.0,
            work.longest_index_walk,
        );
    }
}
