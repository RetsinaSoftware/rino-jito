//! Check: random sessions over one file, stated
//! (7 or 8) and not stated, each ended at a random point of the open or of
//! its stores, or closed. An L that an open gives must be one that was
//! stored under the same stated version with no other session in between
//! that got as far as changing the file. The mark may only be clear if a
//! stated session cleared it or it was never set.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]
use {
    mev_pool_cache::file::{Ledger, Options, State, open, open_ending_after},
    std::{fs, io::Write, path::Path, process::Command},
};
fn opts(p: &Path, v: u32) -> Options {
    Options {
        max_entry_bytes: 4096,
        ledger: Ledger::stated(v),
        ..Options::new(p, 9, 8192)
    }
}
struct R(u64);
impl R {
    fn n(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 9) % n
    }
}
/// Writes a log line before (`?`) and after (`!`) each store of L.
#[test]
fn child() {
    let Ok(p) = std::env::var("R3_PATH") else {
        return;
    };
    let get = |k: &str| std::env::var(k).unwrap().parse::<u64>().unwrap();
    let (v, seed, at_open, points) = (
        get("R3_V") as u32,
        get("R3_SEED"),
        get("R3_OPEN"),
        get("R3_POINTS"),
    );
    let p = Path::new(&p);
    let mut log = fs::OpenOptions::new()
        .append(true)
        .open(p.with_extension("log"))
        .unwrap();
    let o = if at_open == 1 {
        open_ending_after(&opts(p, v), points)
    } else {
        open(&opts(p, v))
    };
    let mut c = o.cache.unwrap();
    writeln!(log, "opened 0").unwrap();
    if at_open == 0 {
        c.end_process_after(points);
    }
    let mut r = R(seed | 1);
    for i in 0..30u64 {
        let k = [r.n(12) as u8 + 1; 32];
        match r.n(8) {
            0 => {
                c.remove(&k);
            }
            1 | 2 => {
                let l = seed % 1_000_000 * 100 + i;
                writeln!(log, "try {l}").unwrap();
                if c.set_last_complete_slot(l) {
                    writeln!(log, "set {l}").unwrap();
                }
            }
            3 => {
                let before = c.entries_missing();
                let did = c.clear_entries_missing();
                if v == 0 {
                    assert!(!did);
                    assert_eq!(c.entries_missing(), before);
                }
            }
            _ => {
                let _ = c.put(&k, &[v as u8; 32], i, &vec![v as u8; r.n(2500) as usize]);
            }
        }
    }
    std::process::exit(88);
}
#[test]
fn no_sequence_of_sessions_gives_an_l_of_an_unnamed_ledger() {
    let dir = std::path::PathBuf::from("/dev/shm").join(format!("review3-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).unwrap();
    let p = dir.join("cache");
    let logp = p.with_extension("log");
    let mut r = R(0xD1CE_5EED_1234);
    // L that may be in the file, and the version it is of.
    let mut may: Vec<(u32, u64)> = Vec::new();
    let (mut with_l, mut none_l, mut kept_after_none, mut ended) = (0, 0, 0, 0);
    let mut last_none = false;
    for round in 0..6000u32 {
        let v = [7, 7, 8, 0, 0][r.n(5) as usize];
        fs::write(&logp, b"").unwrap();
        let at_open = u64::from(r.n(4) == 0);
        let code = Command::new(std::env::current_exe().unwrap())
            .args(["child", "--exact", "--test-threads=1"])
            .env("R3_PATH", &p)
            .env("R3_V", v.to_string())
            .env("R3_SEED", r.n(1 << 40).to_string())
            .env("R3_OPEN", at_open.to_string())
            .env(
                "R3_POINTS",
                r.n(if at_open == 1 { 14 } else { 160 }).to_string(),
            )
            .output()
            .unwrap();
        match code.status.code() {
            Some(88) => {}
            Some(0) => ended += 1,
            o => panic!("{o:?} {}", String::from_utf8_lossy(&code.stdout)),
        }
        let log = fs::read_to_string(&logp).unwrap();
        let opened = log.contains("opened");
        if opened {
            // Past the open, only what this version had or sets can be there.
            may.retain(|(of, _)| v != 0 && *of == v);
        }
        for line in log.lines() {
            let (what, l) = line.split_once(' ').unwrap();
            let l: u64 = l.parse().unwrap();
            if v == 0 {
                assert_ne!(what, "set", "round {round}");
                continue;
            }
            match what {
                "try" => may.push((v, l)),
                "set" => may = vec![(v, l)],
                _ => {}
            }
        }
        last_none |= opened && v == 0;
        // Look at a copy, as a later start of 7 would see it.
        for look in [7, 8] {
            let copy = p.with_extension("copy");
            let _ = fs::remove_file(&copy);
            if !p.exists() {
                continue;
            }
            fs::copy(&p, &copy).unwrap();
            let o = open(&opts(&copy, look));
            match o.report.last_complete_slot {
                Some(l) => {
                    with_l += 1;
                    assert!(
                        may.contains(&(look, l)),
                        "round {round}: L {l} for {look}, may {may:?}"
                    );
                    last_none = false;
                }
                None => {
                    none_l += 1;
                    if last_none && o.report.state == State::Kept && o.report.entries > 0 {
                        kept_after_none += 1
                    }
                }
            }
        }
    }
    println!(
        "SESSIONS ended {ended}, looks with L {with_l}, without {none_l}, kept with entries and \
         no L after an unnamed ledger {kept_after_none}"
    );
    assert!(with_l > 500 && kept_after_none > 500);
    fs::remove_dir_all(&dir).unwrap();
}
