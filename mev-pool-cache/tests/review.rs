//! Checks of the cache file (pool cache design, part A).
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use {
    mev_pool_cache::file::*,
    std::{
        fs,
        os::unix::fs::{FileExt, MetadataExt, PermissionsExt},
        path::PathBuf,
    },
};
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

#[test]
fn foreign_mode_is_left_alone() {
    let d = Dir::new("mode");
    let p = d.0.join("script");
    fs::write(&p, b"#!/bin/sh\necho hi\n").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    let o = open(&Options::new(&p, 64, 65536));
    assert!(o.cache.is_none());
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o7777,
        0o755
    );
}
#[test]
fn overlap_behind_an_empty_entry_is_found() {
    let d = Dir::new("overlap");
    let opt = Options::new(d.0.join("c"), 64, 65536);
    drop(open(&opt));
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&opt.path)
        .unwrap();
    let data_start = HEADER_BYTES + 64 * SLOT_BYTES;
    let slot = |i: u64, k: u64, off: u64, len: u32| {
        let mut x = [0u8; 96];
        x[..8].copy_from_slice(&(i + 1).to_le_bytes());
        x[8..40].copy_from_slice(&key(k));
        x[80..88].copy_from_slice(&off.to_le_bytes());
        x[88..92].copy_from_slice(&len.to_le_bytes());
        let mut data = vec![0u8; len as usize];
        f.read_exact_at(&mut data, data_start + off).unwrap();
        let s = sum(sum(0, &x), &data);
        let at = HEADER_BYTES + i * SLOT_BYTES;
        f.write_all_at(&x, at + 8).unwrap();
        f.write_all_at(&s.to_le_bytes(), at + 104).unwrap();
        f.write_all_at(&VALID.to_le_bytes(), at).unwrap();
    };
    slot(0, 1, 0, 1024);
    slot(1, 2, 64, 0);
    slot(2, 3, 128, 64);
    let o = open(&opt);
    let mut c = o.cache.unwrap();
    // Key 1 goes, its range is reused, and key 3 must keep its bytes.
    if c.contains(&key(1)) && c.contains(&key(3)) {
        c.remove(&key(1));
        c.put(&key(9), &[0; 32], 1, &[0xEE; 1024]).unwrap();
        assert_eq!(
            c.get(&key(3)).unwrap().data,
            &[0u8; 64],
            "bytes of a live entry overwritten"
        );
    }
}
/// A copy of the file can be sparse. A store into a page that is not
/// allocated ends the process (SIGBUS) when the file system is full.
#[test]
fn kept_file_has_its_pages() {
    let d = Dir::new("sparse");
    let opt = Options::new(d.0.join("c"), 64, 1 << 20);
    drop(open(&opt));
    let copy = d.0.join("copy");
    let cp = std::process::Command::new("cp")
        .arg("--sparse=always")
        .arg(&opt.path)
        .arg(&copy)
        .status();
    assert!(cp.unwrap().success());
    let o = open(&Options {
        path: copy.clone(),
        ..opt
    });
    assert_eq!(o.report.state, State::Kept);
    let m = fs::metadata(&copy).unwrap();
    assert!(
        m.blocks() * 512 >= m.len(),
        "{} of {} bytes allocated",
        m.blocks() * 512,
        m.len()
    );
}
