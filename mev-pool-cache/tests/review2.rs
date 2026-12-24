//! Checks (the ledger of a cache file, and kills
//! while a file is made again). Taken in with the fix of its finding
//! P2-1; see the comments for what was adapted.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]
use {
    mev_pool_cache::file::{Ledger, Options, State, open, open_ending_after},
    std::{
        collections::BTreeMap,
        fs,
        path::{Path, PathBuf},
        process::Command,
        time::{Duration, Instant},
    },
};
const OWNER: [u8; 32] = [9; 32];
/// The shred version of the files of the first two tests. (Adapted: the
/// patch opened them without one, under which a cache now keeps no L.)
const SHRED: u32 = 7;
fn path(name: &str) -> PathBuf {
    let dir = PathBuf::from("/dev/shm").join(format!("review2-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).unwrap();
    dir.join("cache")
}
fn opts(p: &Path, n: u64, bytes: u64) -> Options {
    Options {
        max_entry_bytes: 4096,
        ledger: Ledger::ShredVersion(SHRED),
        ..Options::new(p, n, bytes)
    }
}
#[test]
fn child() {
    let Ok(p) = std::env::var("R2_PATH") else {
        return;
    };
    let n: u64 = std::env::var("R2_N").unwrap().parse().unwrap();
    let b: u64 = std::env::var("R2_B").unwrap().parse().unwrap();
    let o = opts(Path::new(&p), n, b);
    match std::env::var("R2_POINTS") {
        Ok(points) => {
            open_ending_after(&o, points.parse().unwrap());
            std::process::exit(88)
        }
        Err(_) => loop {
            // Alternate sizes so that every open makes the file again.
            let c = open(&o).cache;
            assert!(c.is_some());
            drop(c);
            let c = open(&opts(Path::new(&p), n + 1, b)).cache;
            assert!(c.is_some());
            drop(c);
        },
    }
}
fn spawn(p: &Path, n: u64, b: u64, points: Option<u64>) -> std::process::Child {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args(["child", "--exact", "--test-threads=1"])
        .env("R2_PATH", p)
        .env("R2_N", n.to_string())
        .env("R2_B", b.to_string())
        .stdout(std::process::Stdio::null());
    if let Some(x) = points {
        c.env("R2_POINTS", x.to_string());
    }
    c.spawn().unwrap()
}
/// Remaking an existing, filled file under other sizes, ended at each
/// point; the next start asks for a third size.
#[test]
fn ended_while_an_old_file_is_remade() {
    let p = path("points");
    let mut states: BTreeMap<String, u32> = BTreeMap::new();
    for points in 0.. {
        let _ = fs::remove_file(&p);
        {
            let mut c = open(&opts(&p, 9, 8192)).cache.unwrap();
            c.put(&[1; 32], &OWNER, 5, &[7; 300]).unwrap();
            assert!(c.set_last_complete_slot(5));
        }
        let code = spawn(&p, 20, 65536, Some(points)).wait().unwrap().code();
        let o = open(&opts(&p, 33, 16384));
        *states.entry(format!("{:?}", o.report.state)).or_default() += 1;
        let c = o
            .cache
            .unwrap_or_else(|| panic!("point {points}: {:?}", o.report.state));
        assert_eq!((c.len(), c.last_complete_slot()), (0, None));
        if code == Some(88) {
            break;
        }
        assert_eq!(code, Some(0));
    }
    println!("REMADE {states:?}");
    fs::remove_dir_all(p.parent().unwrap()).unwrap();
}
/// SIGKILL at any time, not only at the named points.
#[test]
fn killed_at_any_time() {
    let p = path("kill");
    let mut states: BTreeMap<String, u32> = BTreeMap::new();
    let mut lens: BTreeMap<String, u32> = BTreeMap::new();
    let mut x = 0x1234_5678_9ABCu64;
    for round in 0..1500u32 {
        let mut c = spawn(&p, 4000, 8 << 20, None);
        let start = Instant::now();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let wait = Duration::from_micros(3000 + x % 20_000);
        while start.elapsed() < wait {
            std::hint::spin_loop();
        }
        c.kill().unwrap();
        c.wait().unwrap();
        let Ok(bytes) = fs::read(&p) else { continue };
        let kind = if bytes.is_empty() {
            "empty"
        } else if bytes[..8] == *b"MEVPCACH" {
            "magic"
        } else if bytes.len() == 128 {
            "header only"
        } else {
            "header, length"
        };
        *lens.entry(kind.into()).or_default() += 1;
        let o = open(&opts(&p, 50, 16384));
        *states.entry(format!("{:?}", o.report.state)).or_default() += 1;
        assert!(
            o.cache.is_some(),
            "round {round} {kind}: {:?}",
            o.report.state
        );
    }
    println!("KILLED {lens:?} -> {states:?}");
    fs::remove_dir_all(p.parent().unwrap()).unwrap();
}
/// A file made under shred version 7 is fed while the validator states
/// none (it may be of any ledger), and gets an L from it. Then a validator
/// that states 7 opens it.
///
/// Adapted to the fix: the session without a shred version cannot store
/// its L (the call says so), and the last open finds the file kept with
/// its entries and without an L, which is more than the patch asked for
/// ("not 900").
#[test]
fn an_l_stored_while_nothing_was_stated_is_not_trusted_later() {
    let p = path("ledger");
    let with = |ledger| Options {
        ledger,
        ..opts(&p, 9, 8192)
    };
    {
        let mut c = open(&with(Ledger::ShredVersion(7))).cache.unwrap();
        c.put(&[1; 32], &OWNER, 5, &[7; 300]).unwrap();
        assert!(c.set_last_complete_slot(5));
    }
    {
        let o = open(&with(Ledger::stated(0)));
        assert_eq!(o.report.dropped_last_slot, Some(5));
        let mut c = o.cache.unwrap();
        c.put(&[2; 32], &OWNER, 900, &[8; 300]).unwrap();
        assert!(!c.set_last_complete_slot(900));
    }
    let o = open(&with(Ledger::ShredVersion(7)));
    let c = o.cache.unwrap();
    println!(
        "LEDGER {:?} L={:?} entries={}",
        o.report.state,
        c.last_complete_slot(),
        c.len()
    );
    assert_ne!(c.last_complete_slot(), Some(900), "{:?}", o.report.state);
    assert_eq!(c.last_complete_slot(), None);
    assert_eq!((o.report.state, c.len()), (State::Kept, 2));
    fs::remove_dir_all(p.parent().unwrap()).unwrap();
}
