//! A test of the module's side of part D. Changed since: the
//! result has the number of the request, and the new form of the archives.
#![allow(clippy::arithmetic_side_effects)]
use {
    mev_pool_cache::{fill::*, intake::*},
    std::{
        path::PathBuf,
        thread::sleep,
        time::{Duration, Instant},
    },
};

fn f() -> Filter {
    Filter {
        terms: vec![Term::owner([1; 32])],
    }
}
fn h(slot: u64) -> [u8; 32] {
    let mut x = [7; 32];
    x[..8].copy_from_slice(&slot.to_le_bytes());
    x
}
fn dir(n: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rev-{}-{n}", std::process::id()));
    std::fs::create_dir(&d).unwrap();
    d
}
fn head(slot: u64, since: Option<u64>) -> Header {
    Header {
        number: 0,
        shred_version: 9,
        filter: f(),
        slot,
        since,
        bank_hash: h(slot),
        slot_hashes: (slot - 512..slot).rev().map(|s| (s, h(s))).collect(),
        hard_forks: vec![],
        genesis_creation_time: 1,
        archives: vec![],
    }
}
fn result(d: &std::path::Path, header: &Header) {
    let mut o = ResultWriter::new(&d.join(RESULT_NAME), header).unwrap();
    o.entry(&[3; 32], &[1; 32], header.slot, 1, b"x").unwrap();
    o.finish().unwrap();
}
fn hashes(root: u64) -> Vec<u8> {
    let mut o = 512u64.to_le_bytes().to_vec();
    for s in (root - 512..root).rev() {
        o.extend(s.to_le_bytes());
        o.extend(h(s));
    }
    o
}

/// What was stored came from an incremental archive alone, because the
/// module had everything up to its base. Then the module loses L.
#[test]
fn a_fill_of_the_changes_alone_does_not_stay_when_l_is_gone() {
    let d = dir("since");
    let mut i = Intake::start(&d, f(), 9, Duration::from_millis(5)).unwrap();
    i.need(1000, Some(950));
    assert!(i.on_slot_hashes(990, &hashes(990)));
    result(
        &d,
        &Header {
            number: i.number(),
            ..head(1005, Some(900))
        },
    );
    let t = Instant::now();
    while i.stored().is_none() {
        assert!(t.elapsed().as_secs() < 10);
        i.poll(1005);
        sleep(Duration::from_millis(1));
    }
    i.need(1000, None);
    println!("stored {:?} waiting {}", i.stored(), i.is_waiting());
    assert_eq!(
        i.stored(),
        None,
        "everything of before slot 900 is not here"
    );
}
