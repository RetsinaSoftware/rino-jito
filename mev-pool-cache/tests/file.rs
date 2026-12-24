//! The cache file (pool cache design, part A): what it keeps, what it
//! reports for a file it cannot use, what a writer that is ended at any
//! point leaves behind, and what a store costs.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use {
    mev_pool_cache::{
        file::{
            Cache, Counters, DATA_STEP, Emptied, FORMAT, HEADER_BYTES, INDEX_BYTES_PER_SLOT,
            Ledger, MAGIC, MAX_PUT_MAP_OPERATIONS, MAX_PUT_WORDS, Options, Pubkey, Put, PutError,
            Report, SLOT_BYTES, State, Step, Unavailable, VALID, open, open_ending_after, sum,
        },
        start::{Gap, Incomplete, Start},
    },
    std::{
        collections::BTreeMap,
        fs,
        io::{Read, Seek, SeekFrom, Write},
        os::unix::fs::{FileExt, PermissionsExt},
        path::{Path, PathBuf},
        process::Command,
        sync::atomic::{AtomicU64, Ordering},
        time::{Duration, Instant},
    },
};

/// A directory of this test, removed with it.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        Self::under(&std::env::temp_dir())
    }

    fn under(parent: &Path) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = parent.join(format!(
            "mev-pool-cache-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn file(&self) -> PathBuf {
        self.0.join("cache")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The shred version the tests' validator states.
const SHRED: u32 = 0x4D56;

fn options(path: &Path) -> Options {
    Options {
        label: "test-cluster".to_owned(),
        ledger: Ledger::ShredVersion(SHRED),
        ..Options::new(path, 64, 64 * 1024)
    }
}

fn ready(options: &Options) -> (Cache, Report) {
    let opened = open(options);
    let cache = opened
        .cache
        .unwrap_or_else(|| panic!("no cache: {:?}", opened.report));
    (cache, opened.report)
}

fn key(n: u64) -> Pubkey {
    let mut key = [0x5A; 32];
    key[..8].copy_from_slice(&n.to_le_bytes());
    key
}

const OWNER: Pubkey = [0x0E; 32];

/// `len` bytes that differ with `seed`.
fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

type Held = BTreeMap<Pubkey, (Pubkey, u64, Vec<u8>)>;

/// Everything the file says: its entries, L and the mark.
fn contents(cache: &Cache) -> (Held, Option<u64>, bool) {
    let entries: Held = cache
        .entries()
        .map(|entry| (entry.key, (entry.owner, entry.slot, entry.data.to_vec())))
        .collect();
    assert_eq!(entries.len() as u64, cache.len());
    for (key, (owner, slot, data)) in &entries {
        let entry = cache.get(key).unwrap();
        assert_eq!(
            (entry.owner, entry.slot, entry.data),
            (*owner, *slot, &data[..])
        );
    }
    (entries, cache.last_complete_slot(), cache.entries_missing())
}

#[test]
fn a_new_file_is_private_and_keeps_what_was_put() {
    let dir = Dir::new();
    let options = options(&dir.file());
    let (mut cache, report) = ready(&options);
    assert_eq!(report.state, State::Created);
    assert_eq!(
        (
            report.entries,
            report.entries_missing,
            report.last_complete_slot
        ),
        (0, false, None)
    );
    assert_eq!((report.was_clean, report.interrupted), (None, None));
    let meta = fs::metadata(dir.file()).unwrap();
    assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
    assert_eq!(meta.len(), HEADER_BYTES + 64 * SLOT_BYTES + 64 * 1024);

    let first = bytes(1, 1000);
    assert_eq!(cache.put(&key(1), &OWNER, 10, &first), Ok(Put::Added));
    assert_eq!(cache.put(&key(2), &OWNER, 11, &[]), Ok(Put::Added));
    assert_eq!(
        cache.put(&key(3), &[7; 32], 12, &bytes(3, 64)),
        Ok(Put::Added)
    );
    let entry = cache.get(&key(1)).unwrap();
    assert_eq!((entry.key, entry.owner, entry.slot), (key(1), OWNER, 10));
    assert_eq!(entry.data, &first[..]);
    assert_eq!(cache.get(&key(2)).unwrap().data, &[] as &[u8]);
    assert!(cache.get(&key(9)).is_none());

    // An update replaces the bytes; a removal takes the entry out.
    let second = bytes(2, 3000);
    assert_eq!(cache.put(&key(1), &OWNER, 20, &second), Ok(Put::Updated));
    assert_eq!(cache.get(&key(1)).unwrap().data, &second[..]);
    assert_eq!(cache.get(&key(1)).unwrap().slot, 20);
    assert!(cache.remove(&key(3)));
    assert!(!cache.remove(&key(3)));
    assert_eq!(cache.len(), 2);
    assert_eq!(
        cache.counters(),
        Counters {
            added: 3,
            updated: 1,
            removed: 1,
            ..Counters::default()
        }
    );
    let (total, free) = cache.data_bytes();
    assert_eq!((total, free), (64 * 1024, 64 * 1024 - 3008));
    assert!(cache.set_last_complete_slot(19));
    let before = contents(&cache);
    drop(cache);

    // The next writer finds all of it, and that the file was closed.
    let (cache, report) = ready(&options);
    assert_eq!(report.state, State::Kept);
    assert_eq!((report.entries, report.last_complete_slot), (2, Some(19)));
    assert_eq!((report.was_clean, report.interrupted), (Some(true), None));
    assert_eq!((report.dropped_damaged, report.retired_older), (0, 0));
    assert_eq!(report.previous_writer.0, u64::from(std::process::id()));
    assert_eq!(contents(&cache), before);
    assert_eq!(cache.data_bytes().1, 64 * 1024 - 3008);
}

/// Any difference in the fixed part of the header starts the file empty,
/// and says why. A file of another format is not read at all.
#[test]
fn a_header_that_does_not_match_starts_the_file_empty() {
    let dir = Dir::new();
    let base = options(&dir.file());
    let fill = |options: &Options| {
        let (mut cache, _) = ready(options);
        cache.put(&key(1), &OWNER, 5, &bytes(1, 100)).unwrap();
        cache.put(&key(2), &OWNER, 5, &bytes(2, 9000)).unwrap();
        // Refused: sets the mark.
        cache
            .put(&key(3), &OWNER, 5, &bytes(3, 70_000))
            .unwrap_err();
        assert!(cache.set_last_complete_slot(5));
    };
    let emptied = |options: &Options, why: Emptied| {
        let (cache, report) = ready(options);
        assert_eq!(report.state, State::Emptied(why), "{why:?}");
        assert_eq!(
            (
                report.entries,
                report.entries_missing,
                report.last_complete_slot
            ),
            (0, false, None)
        );
        assert_eq!(report.was_clean, None);
        assert!(cache.is_empty());
        drop(cache);
        // And is a good file from then on.
        let again = Options {
            start_empty: false,
            ..options.clone()
        };
        let (_, report) = ready(&again);
        assert_eq!(report.state, State::Kept);
    };
    let patch = |offset: u64, bytes: &[u8]| {
        let file = fs::OpenOptions::new().write(true).open(dir.file()).unwrap();
        file.write_all_at(bytes, offset).unwrap();
    };

    fill(&base);
    let (cache, report) = ready(&base);
    assert_eq!(report.state, State::Kept);
    assert_eq!(
        (
            report.entries,
            report.entries_missing,
            report.last_complete_slot
        ),
        (2, true, Some(5))
    );
    drop(cache);

    // On request.
    emptied(
        &Options {
            start_empty: true,
            ..base.clone()
        },
        Emptied::Requested,
    );
    // Another cluster label.
    fill(&base);
    let other = Options {
        label: "other-cluster".to_owned(),
        ..base.clone()
    };
    emptied(&other, Emptied::Label);
    // Another capacity, of entries or of bytes.
    fill(&other);
    let larger = Options {
        entry_capacity: 65,
        ..other.clone()
    };
    emptied(
        &larger,
        Emptied::Capacity {
            entries: 64,
            data_bytes: 64 * 1024,
        },
    );
    fill(&larger);
    emptied(
        &Options {
            data_bytes: 128 * 1024,
            ..larger.clone()
        },
        Emptied::Capacity {
            entries: 65,
            data_bytes: 64 * 1024,
        },
    );
    // An older and a newer format: neither is read.
    for format in [FORMAT - 1, FORMAT + 1, u32::MAX] {
        fill(&base);
        patch(8, &format.to_le_bytes());
        emptied(&base, Emptied::Format { found: format });
    }
    // A damaged header: one byte of the label, and the sum itself.
    for offset in [45, 104, 16] {
        fill(&base);
        patch(offset, &[0xEE]);
        emptied(&base, Emptied::HeaderDamaged);
    }
    // A file that was cut, and one that grew.
    fill(&base);
    let full = fs::metadata(dir.file()).unwrap().len();
    for len in [full - 1, full + 4096, HEADER_BYTES] {
        fill(&base);
        fs::OpenOptions::new()
            .write(true)
            .open(dir.file())
            .unwrap()
            .set_len(len)
            .unwrap();
        emptied(&base, Emptied::Length { found: len });
    }
    // Shorter than a header, with the magic still there.
    fill(&base);
    fs::OpenOptions::new()
        .write(true)
        .open(dir.file())
        .unwrap()
        .set_len(64)
        .unwrap();
    emptied(&base, Emptied::HeaderDamaged);
    // A file whose making was ended before its magic was written.
    fill(&base);
    patch(0, &[0; 8]);
    emptied(&base, Emptied::HeaderDamaged);
}

/// A file made under another shred version than the validator states now
/// is of another cluster, or of this one before a hard fork: it starts
/// empty, with a reason of its own. So does a file made under none.
#[test]
fn a_file_of_another_shred_version_is_started_empty() {
    let dir = Dir::new();
    let with = |ledger: Ledger| Options {
        ledger,
        ..options(&dir.file())
    };
    let fill = |options: &Options| {
        let (mut cache, report) = ready(options);
        cache.put(&key(1), &OWNER, 5, &bytes(1, 100)).unwrap();
        // Stored only under a stated shred version.
        assert_eq!(
            cache.set_last_complete_slot(5),
            options.ledger != Ledger::NotStated
        );
        report
    };
    let report = fill(&with(Ledger::ShredVersion(7)));
    assert_eq!((report.state, report.shred_version), (State::Created, 7));
    // The same shred version: kept, with its L.
    let (cache, report) = ready(&with(Ledger::ShredVersion(7)));
    assert_eq!((report.state, report.shred_version), (State::Kept, 7));
    assert_eq!((cache.len(), cache.last_complete_slot()), (1, Some(5)));
    assert_eq!(report.dropped_last_slot, None);
    drop(cache);
    // Another one: empty, and the file is of the new one from here on.
    let (cache, report) = ready(&with(Ledger::ShredVersion(8)));
    assert_eq!(
        report.state,
        State::Emptied(Emptied::ShredVersion { found: 7 })
    );
    assert_eq!(report.shred_version, 8);
    assert_eq!((cache.len(), cache.last_complete_slot()), (0, None));
    assert_eq!(cache.get(&key(1)), None);
    drop(cache);
    let (_, report) = ready(&with(Ledger::ShredVersion(8)));
    assert_eq!(report.state, State::Kept);

    // A file made while the validator stated none says nothing about its
    // ledger: empty as well, once a shred version is stated.
    fs::remove_file(dir.file()).unwrap();
    let report = fill(&with(Ledger::stated(0)));
    assert_eq!((report.state, report.shred_version), (State::Created, 0));
    let (cache, report) = ready(&with(Ledger::stated(8)));
    assert_eq!(
        report.state,
        State::Emptied(Emptied::ShredVersion { found: 0 })
    );
    assert_eq!((cache.len(), cache.last_complete_slot()), (0, None));
}

/// A validator that states no shred version (0 in its Welcome, one before
/// protocol 1.3): the file is kept, but the cache has no L and cannot get
/// one. The open drops the L of the file and says so, and a store of L
/// stores nothing and says so. So no later start closes a gap from the
/// file, also not one whose validator states the shred version the file
/// was made under, and whatever the session without one did (regression
/// test).
#[test]
fn without_a_shred_version_a_cache_has_no_last_slot_and_gets_none() {
    assert_eq!(Ledger::stated(0), Ledger::NotStated);
    assert_eq!(Ledger::stated(9), Ledger::ShredVersion(9));
    assert_eq!(Options::new("x", 1, 64).ledger, Ledger::NotStated);
    let dir = Dir::new();
    let with = |ledger: Ledger| Options {
        ledger,
        ..options(&dir.file())
    };
    {
        let (mut cache, _) = ready(&with(Ledger::ShredVersion(7)));
        assert!(cache.ledger_stated());
        cache.put(&key(1), &OWNER, 5, &bytes(1, 100)).unwrap();
        assert!(cache.set_last_complete_slot(5));
    }
    // Not stated: the entries stay, L goes.
    let (mut cache, report) = ready(&with(Ledger::NotStated));
    assert!(!cache.ledger_stated());
    assert_eq!(report.state, State::Kept);
    assert_eq!(report.shred_version, 7);
    assert_eq!(report.dropped_last_slot, Some(5));
    assert_eq!(report.last_complete_slot, None);
    assert_eq!(cache.last_complete_slot(), None);
    assert_eq!(cache.get(&key(1)).unwrap().data, &bytes(1, 100)[..]);
    // The session stores entries like any other, from whatever ledger it
    // is fed, but no L: nothing is written, and the result says so.
    cache.put(&key(2), &OWNER, 900, &bytes(2, 100)).unwrap();
    assert!(!cache.set_last_complete_slot(900));
    assert_eq!(cache.last_complete_slot(), None);
    drop(cache);
    // A later start has no L, whether its validator states the shred
    // version the file was made under, or none again.
    for later in [Ledger::ShredVersion(7), Ledger::NotStated] {
        let (cache, report) = ready(&with(later));
        assert_eq!(report.state, State::Kept, "{later:?}");
        assert_eq!(report.last_complete_slot, None, "{later:?}");
        assert_eq!(cache.last_complete_slot(), None, "{later:?}");
        assert_eq!(report.dropped_last_slot, None, "{later:?}");
        assert_eq!(cache.len(), 2);
    }
    // Under the stated version L can be set again (after a fill).
    let (mut cache, _) = ready(&with(Ledger::ShredVersion(7)));
    assert!(cache.set_last_complete_slot(6));
    assert_eq!(cache.last_complete_slot(), Some(6));
    drop(cache);

    // A file made while nothing was stated: no L from the first moment.
    let _ = fs::remove_file(dir.file());
    let (mut cache, report) = ready(&with(Ledger::NotStated));
    assert_eq!(report.state, State::Created);
    assert!(!cache.set_last_complete_slot(5));
    assert_eq!(cache.last_complete_slot(), None);
    drop(cache);
    let (_, report) = ready(&with(Ledger::NotStated));
    assert_eq!(
        (report.state, report.dropped_last_slot),
        (State::Kept, None)
    );
}

/// The mark "entries missing" is the other word of the file that speaks
/// of completeness. Without a stated shred version it can be set, never
/// cleared: `clear_entries_missing` stores nothing and says so. A later
/// start under the stated version finds the mark as the stated sessions
/// left it, or set.
#[test]
fn without_a_shred_version_the_mark_is_not_cleared() {
    let dir = Dir::new();
    let with = |ledger: Ledger| Options {
        ledger,
        ..options(&dir.file())
    };
    {
        let (mut cache, _) = ready(&with(Ledger::ShredVersion(7)));
        cache.note_entry_missing();
        assert!(cache.set_last_complete_slot(5));
    }
    {
        let (mut cache, report) = ready(&with(Ledger::NotStated));
        assert!(report.entries_missing);
        assert!(!cache.clear_entries_missing());
        assert!(cache.entries_missing());
    }
    let (mut cache, report) = ready(&with(Ledger::ShredVersion(7)));
    assert!(report.entries_missing);
    assert_eq!(report.last_complete_slot, None);
    assert!(cache.clear_entries_missing());
    drop(cache);
    // Set while nothing was stated: it stays set for the next start.
    {
        let (mut cache, report) = ready(&with(Ledger::NotStated));
        assert!(!report.entries_missing);
        cache.note_entry_missing();
        assert!(!cache.clear_entries_missing());
    }
    let (_, report) = ready(&with(Ledger::ShredVersion(7)));
    assert!(report.entries_missing);
}

/// A cache file whose making was ended before its magic is recognized in
/// its two states and started empty: an empty file, and the header written
/// but for the magic, whatever sizes the opener asks for. Zero bytes alone
/// are not ours, of any length.
#[test]
fn a_file_whose_making_was_ended_is_started_empty() {
    let dir = Dir::new();
    let options = options(&dir.file());
    let total = 4096 + 64 * 128 + 64 * 1024;
    // Ended before anything was written: an empty file.
    fs::write(dir.file(), b"").unwrap();
    let (cache, report) = ready(&options);
    assert_eq!(report.state, State::Created);
    assert_eq!(cache.len(), 0);
    drop(cache);
    // Ended after the header, before the file got its length: the first
    // 128 bytes of a file, without the magic. Also for an opener that
    // asks for other sizes.
    let mut head = fs::read(dir.file()).unwrap()[..128].to_vec();
    head[..8].fill(0);
    let other = Options::new(dir.file(), 20, 16 * 1024);
    for options in [&options, &other] {
        fs::write(dir.file(), &head).unwrap();
        let (cache, report) = ready(options);
        assert_eq!(report.state, State::Emptied(Emptied::HeaderDamaged));
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.entry_capacity(), options.entry_capacity);
        drop(cache);
        // Ended while the pages were taken: the same with its length.
        let mut long = head.clone();
        long.resize(total, 0);
        fs::write(dir.file(), &long).unwrap();
        let (cache, report) = ready(options);
        assert_eq!(report.state, State::Emptied(Emptied::HeaderDamaged));
        assert_eq!(cache.len(), 0);
    }
    // Zero bytes of exactly the file's length say nothing about whose
    // they are.
    let zeros = vec![0u8; total];
    fs::write(dir.file(), &zeros).unwrap();
    let opened = open(&options);
    assert!(opened.cache.is_none());
    assert_eq!(
        opened.report.state,
        State::Unavailable(Unavailable::Foreign)
    );
    assert_eq!(fs::read(dir.file()).unwrap(), zeros);
    fs::remove_file(dir.file()).unwrap();

    // A whole file with an entry, then its magic taken away.
    {
        let (mut cache, _) = ready(&options);
        cache.put(&key(1), &OWNER, 5, &bytes(1, 100)).unwrap();
        assert!(cache.set_last_complete_slot(5));
    }
    let mut file = fs::read(dir.file()).unwrap();
    file[..8].fill(0);
    fs::write(dir.file(), &file).unwrap();
    let (cache, report) = ready(&options);
    assert_eq!(report.state, State::Emptied(Emptied::HeaderDamaged));
    assert_eq!((cache.len(), cache.last_complete_slot()), (0, None));
    drop(cache);

    // The same with one byte of the header changed: not ours.
    let mut damaged = file.clone();
    damaged[20] ^= 1;
    fs::write(dir.file(), &damaged).unwrap();
    let opened = open(&options);
    assert!(opened.cache.is_none());
    assert_eq!(
        opened.report.state,
        State::Unavailable(Unavailable::Foreign)
    );
    assert_eq!(fs::read(dir.file()).unwrap(), damaged);
}

/// What cannot be used leads to a report and no cache, never to a failure
/// of the caller, and a file that is not a cache file is left alone.
#[test]
fn a_file_that_cannot_be_used_is_reported_and_left_alone() {
    let dir = Dir::new();
    let options = options(&dir.file());
    let unavailable = |options: &Options| {
        let opened = open(options);
        assert!(opened.cache.is_none());
        match opened.report.state {
            State::Unavailable(why) => why,
            other => panic!("{other:?}"),
        }
    };

    // Somebody else's file.
    let foreign = b"#!/bin/sh\necho this is not a cache file\n".to_vec();
    fs::write(dir.file(), &foreign).unwrap();
    assert_eq!(unavailable(&options), Unavailable::Foreign);
    assert_eq!(fs::read(dir.file()).unwrap(), foreign);
    // Also a long one, and with a request to start empty.
    let mut long = bytes(7, 1 << 20);
    long[..8].copy_from_slice(b"MEVPCACh");
    fs::write(dir.file(), &long).unwrap();
    let empty = Options {
        start_empty: true,
        ..options.clone()
    };
    assert_eq!(unavailable(&empty), Unavailable::Foreign);
    assert_eq!(fs::read(dir.file()).unwrap(), long);
    // One that starts with zero bytes, as many files do: of any length,
    // also the length of a cache file, and with a request to start empty.
    let total = 4096 + 64 * 128 + 64 * 1024;
    for len in [8 + 20, 4096, total, total + 1] {
        let mut zeros = vec![0u8; len];
        zeros[8..28].copy_from_slice(b"somebody else's data");
        fs::write(dir.file(), &zeros).unwrap();
        assert_eq!(unavailable(&options), Unavailable::Foreign, "{len}");
        assert_eq!(unavailable(&empty), Unavailable::Foreign, "{len}");
        assert_eq!(fs::read(dir.file()).unwrap(), zeros, "{len}");
    }
    // Zero bytes only, of any length, also the length of this cache file.
    for len in [8, 4096, total - 1, total, total + 4096] {
        let zeros = vec![0u8; len];
        fs::write(dir.file(), &zeros).unwrap();
        assert_eq!(unavailable(&options), Unavailable::Foreign, "{len}");
        assert_eq!(fs::read(dir.file()).unwrap(), zeros, "{len}");
    }
    fs::remove_file(dir.file()).unwrap();

    // Not a file.
    fs::create_dir(dir.file()).unwrap();
    assert_eq!(unavailable(&options), Unavailable::NotAFile);
    fs::remove_dir(dir.file()).unwrap();
    let target = dir.0.join("target");
    fs::write(&target, b"").unwrap();
    std::os::unix::fs::symlink(&target, dir.file()).unwrap();
    assert_eq!(unavailable(&options), Unavailable::NotAFile);
    assert_eq!(fs::metadata(&target).unwrap().len(), 0, "not followed");
    fs::remove_file(dir.file()).unwrap();

    // No such directory; a directory that cannot be written.
    let nowhere = Options {
        path: dir.0.join("missing").join("cache"),
        ..options.clone()
    };
    assert_eq!(
        unavailable(&nowhere),
        Unavailable::Os {
            call: "open",
            errno: libc::ENOENT
        }
    );

    // Options that cannot be used.
    for bad in [
        Options {
            entry_capacity: 0,
            ..options.clone()
        },
        Options {
            data_bytes: 0,
            ..options.clone()
        },
        Options {
            data_bytes: u64::MAX - 5,
            ..options.clone()
        },
        Options {
            entry_capacity: u64::MAX / 64,
            ..options.clone()
        },
        Options {
            label: "x".repeat(65),
            ..options.clone()
        },
        Options {
            path: PathBuf::from("/tmp/a\0b"),
            ..options.clone()
        },
    ] {
        assert_eq!(unavailable(&bad), Unavailable::Options);
    }
    assert!(!dir.file().exists());

    // An empty file is a new one, and a wider mode is narrowed.
    fs::write(dir.file(), b"").unwrap();
    fs::set_permissions(dir.file(), fs::Permissions::from_mode(0o644)).unwrap();
    let (_, report) = ready(&options);
    assert_eq!(report.state, State::Created);
    let mode = fs::metadata(dir.file()).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o600);
}

/// One writer. A second one waits a short time, then runs without the
/// cache and is told why; it gets the file once the first is gone.
#[test]
fn a_second_writer_gets_no_cache_while_the_first_has_it() {
    let dir = Dir::new();
    let options = Options {
        lock_wait: Duration::from_millis(100),
        ..options(&dir.file())
    };
    let (mut first, _) = ready(&options);
    first.put(&key(1), &OWNER, 1, &bytes(1, 10)).unwrap();

    let start = Instant::now();
    let second = open(&options);
    let waited = start.elapsed();
    assert!(second.cache.is_none());
    assert_eq!(second.report.state, State::Unavailable(Unavailable::Locked));
    assert!(waited >= Duration::from_millis(100), "{waited:?}");
    assert!(waited < Duration::from_secs(5), "{waited:?}");
    // Not even a request to start empty touches a file that is held.
    let second = open(&Options {
        start_empty: true,
        ..options.clone()
    });
    assert_eq!(second.report.state, State::Unavailable(Unavailable::Locked));
    assert_eq!(first.len(), 1);
    assert_eq!(first.get(&key(1)).unwrap().data, &bytes(1, 10)[..]);

    // The old instance finishes its callback during a replacement: the
    // new one gets the file if that happens within its wait.
    let patient = Options {
        lock_wait: Duration::from_secs(20),
        ..options.clone()
    };
    let waiter = std::thread::spawn(move || {
        let opened = open(&patient);
        (opened.report, opened.cache.map(|cache| cache.len()))
    });
    std::thread::sleep(Duration::from_millis(150));
    drop(first);
    let (report, entries) = waiter.join().unwrap();
    assert_eq!(report.state, State::Kept);
    assert_eq!((entries, report.was_clean), (Some(1), Some(true)));
}

/// Full is counted, reported and remembered across a restart; it never
/// stops stores silently. Entries can be removed to make room.
#[test]
fn a_full_file_is_counted_marked_and_still_full_after_a_restart() {
    let dir = Dir::new();
    let options = Options {
        max_entry_bytes: 4096,
        ledger: Ledger::ShredVersion(SHRED),
        ..Options::new(dir.file(), 4, 8 * 1024)
    };
    let (mut cache, _) = ready(&options);
    for n in 0..4 {
        assert_eq!(
            cache.put(&key(n), &OWNER, 1, &bytes(n, 1024)),
            Ok(Put::Added)
        );
    }
    assert!(!cache.entries_missing());

    // An update with no free slot keeps the older copy: no entry is
    // missing, so no mark.
    assert_eq!(
        cache.put(&key(0), &OWNER, 2, &bytes(100, 512)),
        Err(PutError::Full)
    );
    assert_eq!(cache.get(&key(0)).unwrap().data, &bytes(0, 1024)[..]);
    assert_eq!(cache.get(&key(0)).unwrap().slot, 1);
    assert!(!cache.entries_missing());
    let counters = cache.counters();
    assert_eq!((counters.full, counters.kept_older), (1, 1));

    // A new key with no free slot: refused, counted, marked.
    assert_eq!(
        cache.put(&key(4), &OWNER, 2, &bytes(4, 16)),
        Err(PutError::Full)
    );
    assert!(cache.entries_missing());
    assert_eq!(cache.counters().full, 2);
    assert_eq!(cache.len(), 4);
    let before = contents(&cache);
    drop(cache);

    // A full file followed by a restart: the mark is still there.
    let (mut cache, report) = ready(&options);
    assert_eq!(report.state, State::Kept);
    assert_eq!((report.entries, report.entries_missing), (4, true));
    assert_eq!(report.dropped_damaged, 0);
    assert_eq!(contents(&cache), before);

    // Removing makes room, in slots and in bytes; the mark stays until a
    // complete fill clears it.
    assert!(cache.remove(&key(1)));
    assert!(cache.remove(&key(2)));
    assert_eq!(
        cache.put(&key(4), &OWNER, 2, &bytes(4, 2048)),
        Ok(Put::Added)
    );
    assert!(cache.entries_missing());
    // The bytes are full now (1,024 + 2,048 + 1,024 of 8,192, and the
    // next needs 4,096 in one piece).
    assert_eq!(cache.data_bytes().1, 4096);
    assert_eq!(
        cache.put(&key(5), &OWNER, 2, &bytes(5, 4096)),
        Ok(Put::Added)
    );
    assert_eq!(
        cache.put(&key(6), &OWNER, 2, &bytes(6, 1)),
        Err(PutError::Full),
        "no slot"
    );
    assert!(cache.remove(&key(0)));
    assert_eq!(
        cache.put(&key(6), &OWNER, 2, &bytes(6, 2048)),
        Err(PutError::Full),
        "no range of that length"
    );
    assert_eq!(
        cache.put(&key(6), &OWNER, 2, &bytes(6, 1024)),
        Ok(Put::Added)
    );
    // Longer than the module allows.
    assert!(cache.remove(&key(6)));
    assert_eq!(
        cache.put(&key(7), &OWNER, 2, &bytes(7, 4097)),
        Err(PutError::TooLarge)
    );
    assert_eq!(cache.counters().too_large, 1);
    assert!(cache.clear_entries_missing());
    assert!(!cache.entries_missing());
    assert_eq!(
        cache.put(&key(7), &OWNER, 2, &bytes(7, 4097)),
        Err(PutError::TooLarge)
    );
    assert!(cache.entries_missing(), "a refused store sets it again");
    assert!(cache.clear_entries_missing());
    cache.note_entry_missing();
    assert!(cache.entries_missing());
    drop(cache);
    let (_, report) = ready(&Options {
        start_empty: true,
        ..options
    });
    assert!(!report.entries_missing, "an empty start clears it");
}

/// Free ranges are joined again, also after a restart, so that a file
/// with enough free bytes takes an entry of that length.
#[test]
fn freed_ranges_are_joined_and_found_again_after_a_restart() {
    let dir = Dir::new();
    let options = Options {
        ledger: Ledger::ShredVersion(SHRED),
        ..Options::new(dir.file(), 64, 16 * 1024)
    };
    let (mut cache, _) = ready(&options);
    for n in 0..16 {
        cache.put(&key(n), &OWNER, 1, &bytes(n, 1024)).unwrap();
    }
    assert_eq!(cache.data_bytes().1, 0);
    assert_eq!(
        cache.put(&key(99), &OWNER, 1, &bytes(99, 1)),
        Err(PutError::Full)
    );
    assert!(cache.clear_entries_missing());
    // Free every second one, then the ones between three of them.
    for n in (0..16).step_by(2) {
        assert!(cache.remove(&key(n)));
    }
    assert_eq!(cache.data_bytes().1, 8 * 1024);
    assert_eq!(
        cache.put(&key(50), &OWNER, 1, &bytes(50, 2048)),
        Err(PutError::Full),
        "eight free ranges of 1,024, none of 2,048"
    );
    assert!(cache.clear_entries_missing());
    assert!(cache.remove(&key(3)));
    assert!(cache.remove(&key(5)));
    // 2 to 6 are one range of 5,120 now.
    assert_eq!(
        cache.put(&key(50), &OWNER, 1, &bytes(50, 5000)),
        Ok(Put::Added)
    );
    let before = contents(&cache);
    let free = cache.data_bytes().1;
    drop(cache);

    let (mut cache, report) = ready(&options);
    assert_eq!((report.dropped_damaged, report.entries_missing), (0, false));
    assert_eq!(contents(&cache), before);
    assert_eq!(cache.data_bytes().1, free);
    assert!(cache.remove(&key(50)));
    assert_eq!(
        cache.put(&key(51), &OWNER, 1, &bytes(51, 5120)),
        Ok(Put::Added)
    );
    // Entries whose length is no multiple of the step, and an empty one.
    for (n, len) in [(60u64, 1usize), (61, 63), (62, 65), (63, 0), (64, 64)] {
        assert_eq!(
            cache.put(&key(n), &OWNER, 1, &bytes(n, len)),
            Ok(Put::Added)
        );
        assert_eq!(cache.get(&key(n)).unwrap().data, &bytes(n, len)[..]);
    }
    assert_eq!(DATA_STEP, 64);
}

/// The offset of slot `index` in a file with `capacity` slots.
fn slot_at(index: u64) -> u64 {
    HEADER_BYTES + index * SLOT_BYTES
}

/// The slot index of `wanted`, read from the file.
fn find_slot(path: &Path, capacity: u64, wanted: &Pubkey) -> u64 {
    let file = fs::File::open(path).unwrap();
    (0..capacity)
        .find(|index| {
            let mut slot = [0u8; 128];
            file.read_exact_at(&mut slot, slot_at(*index)).unwrap();
            u64::from_le_bytes(slot[..8].try_into().unwrap()) == VALID && slot[16..48] == wanted[..]
        })
        .unwrap()
}

/// An entry that is damaged is dropped, not trusted, the others stay, and
/// the mark says that an entry is missing.
#[test]
fn a_damaged_entry_is_dropped_and_marked() {
    let dir = Dir::new();
    let options = options(&dir.file());
    let data_start = HEADER_BYTES + 64 * SLOT_BYTES;
    let fill = || {
        let (mut cache, _) = ready(&Options {
            start_empty: true,
            ..options.clone()
        });
        for n in 0..5 {
            cache.put(&key(n), &OWNER, 1, &bytes(n, 1000)).unwrap();
        }
    };
    let patch = |offset: u64, bytes: &[u8]| {
        let file = fs::OpenOptions::new().write(true).open(dir.file()).unwrap();
        file.write_all_at(bytes, offset).unwrap();
    };
    let read = |offset: u64, len: usize| {
        let mut out = vec![0u8; len];
        let file = fs::File::open(dir.file()).unwrap();
        file.read_exact_at(&mut out, offset).unwrap();
        out
    };
    // After the damage: `dropped` entries are gone, the rest is whole.
    let check = |gone: &[u64], dropped: u64| {
        let (cache, report) = ready(&options);
        assert_eq!(report.state, State::Kept);
        assert_eq!(report.dropped_damaged, dropped);
        assert!(report.entries_missing && cache.entries_missing());
        assert_eq!(report.entries, 5 - gone.len() as u64);
        for n in 0..5 {
            match cache.get(&key(n)) {
                Some(entry) => {
                    assert!(!gone.contains(&n));
                    assert_eq!(entry.data, &bytes(n, 1000)[..]);
                }
                None => assert!(gone.contains(&n), "{n}"),
            }
        }
        drop(cache);
        // Dropped for good: the next open finds nothing wrong.
        let (_, report) = ready(&options);
        assert_eq!((report.dropped_damaged, report.entries_missing), (0, true));
    };

    // One byte of an entry's data.
    fill();
    let slot = find_slot(&dir.file(), 64, &key(2));
    let offset = u64::from_le_bytes(read(slot_at(slot) + 88, 8).try_into().unwrap());
    patch(data_start + offset + 500, &[0xFF ^ bytes(2, 1000)[500]]);
    check(&[2], 1);
    // One byte of its key, of its owner, of its slot, of its length.
    for field in [16, 48, 80, 96, 8] {
        fill();
        let slot = find_slot(&dir.file(), 64, &key(3));
        let at = slot_at(slot) + field;
        let byte = read(at, 1)[0];
        patch(at, &[byte ^ 1]);
        check(&[3], 1);
    }
    // A state that is neither free nor valid.
    fill();
    let slot = find_slot(&dir.file(), 64, &key(4));
    patch(slot_at(slot), &7u64.to_le_bytes());
    check(&[4], 1);
    // A valid-looking slot whose bytes lie outside the data area, with a
    // sum that fits: made by hand in a free slot.
    fill();
    let free = (0..64)
        .find(|index| read(slot_at(*index), 8) == [0u8; 8])
        .unwrap();
    let mut fields = [0u8; 96];
    fields[..8].copy_from_slice(&999u64.to_le_bytes());
    fields[8..40].copy_from_slice(&key(77));
    fields[40..72].copy_from_slice(&OWNER);
    fields[80..88].copy_from_slice(&(64u64 * 1024).to_le_bytes());
    fields[88..92].copy_from_slice(&64u32.to_le_bytes());
    let made = sum(sum(0, &fields), &[0u8; 64]);
    patch(slot_at(free) + 8, &fields);
    patch(slot_at(free) + 104, &made.to_le_bytes());
    patch(slot_at(free), &VALID.to_le_bytes());
    check(&[], 1);
    // Two entries that name the same bytes: the one stored later stays.
    fill();
    let slot = find_slot(&dir.file(), 64, &key(1));
    let mut fields: [u8; 96] = read(slot_at(slot) + 8, 96).try_into().unwrap();
    fields[..8].copy_from_slice(&1000u64.to_le_bytes());
    fields[8..40].copy_from_slice(&key(78));
    let made = sum(sum(0, &fields), &bytes(1, 1000));
    let free = (0..64)
        .find(|index| read(slot_at(*index), 8) == [0u8; 8])
        .unwrap();
    patch(slot_at(free) + 8, &fields);
    patch(slot_at(free) + 104, &made.to_le_bytes());
    patch(slot_at(free), &VALID.to_le_bytes());
    let (cache, report) = ready(&options);
    assert_eq!((report.dropped_damaged, report.entries_missing), (1, true));
    assert!(cache.get(&key(1)).is_none());
    assert_eq!(cache.get(&key(78)).unwrap().data, &bytes(1, 1000)[..]);
    assert_eq!(cache.len(), 5);
}

/// Stated bound of a store: one copy and one sum of the entry's bytes, one
/// slot, at most `MAX_PUT_WORDS` single words and `MAX_PUT_MAP_OPERATIONS`
/// map operations, whatever the file holds.
#[test]
fn a_store_costs_its_own_bytes_whatever_the_file_holds() {
    let dir = Dir::new();
    let mut seen = Vec::new();
    for held in [8u64, 60_000] {
        let options = Options {
            ledger: Ledger::ShredVersion(SHRED),
            ..Options::new(
                dir.file().with_extension(held.to_string()),
                70_000,
                32 << 20,
            )
        };
        let (mut cache, _) = ready(&options);
        for n in 0..held {
            // Different lengths, so that the free ranges are many.
            cache
                .put(&key(n), &OWNER, 1, &bytes(n, 64 + (n % 5) as usize * 64))
                .unwrap();
        }
        for n in (0..held).step_by(3) {
            cache.remove(&key(n));
        }
        let mut costs: Vec<(u64, u64, u64, u64)> = Vec::new();
        fn cost(cache: &mut Cache, run: &mut dyn FnMut(&mut Cache)) -> (u64, u64, u64, u64) {
            let before = cache.work();
            run(cache);
            let after = cache.work();
            (
                after.bytes_copied - before.bytes_copied,
                after.bytes_summed - before.bytes_summed,
                after.words_stored - before.words_stored,
                after.map_operations - before.map_operations,
            )
        }
        let new = key(1_000_000);
        for len in [0usize, 100, 4096, 1 << 20] {
            let data = bytes(len as u64, len);
            let one = cost(&mut cache, &mut |cache| {
                cache.put(&new, &OWNER, 2, &data).unwrap();
            });
            costs.push(one);
            let (copied, summed, words, maps) = one;
            // The bytes once, and the slot's 96 bytes of fields and 8 of
            // sum.
            assert_eq!((copied, summed), (len as u64 + 104, len as u64 + 96));
            assert!(words <= MAX_PUT_WORDS, "{words}");
            assert!(maps <= MAX_PUT_MAP_OPERATIONS, "{maps}");
        }
        let one = cost(&mut cache, &mut |cache| {
            assert!(cache.remove(&new));
        });
        costs.push(one);
        let (copied, summed, words, maps) = one;
        assert_eq!((copied, summed), (0, 0));
        assert!(words <= 3 && maps <= MAX_PUT_MAP_OPERATIONS);
        let one = cost(&mut cache, &mut |cache| {
            assert!(cache.set_last_complete_slot(9))
        });
        costs.push(one);
        assert_eq!(one, (0, 0, 1, 0));
        // A refused store copies nothing.
        let one = cost(&mut cache, &mut |cache| {
            cache
                .put(&new, &OWNER, 2, &vec![0u8; 11 << 20])
                .unwrap_err();
        });
        costs.push(one);
        let (copied, summed, words, _) = one;
        assert_eq!((copied, summed), (0, 0));
        assert!(words <= 1);
        seen.push(
            costs
                .iter()
                .map(|(copied, summed, _, _)| (*copied, *summed))
                .collect::<Vec<_>>(),
        );
    }
    // Byte for byte the same with a few entries held and with tens of
    // thousands.
    assert_eq!(seen[0], seen[1]);
    // The table of keys has a fixed size, known from the options.
    let (cache, _) = ready(&Options::new(dir.file(), 70_000, 32 << 20));
    let shape = cache.index_shape();
    assert!(shape.cells >= 2 * 70_000, "at least half of it stays empty");
    assert!(shape.bytes <= INDEX_BYTES_PER_SLOT * 70_000);
}

#[test]
fn the_sum_changes_with_every_byte_and_with_the_length() {
    let data = bytes(1, 300);
    let base = sum(0, &data);
    assert_eq!(base, sum(0, &data));
    assert_ne!(base, sum(1, &data));
    for at in 0..data.len() {
        for bit in [1u8, 0x80] {
            let mut changed = data.clone();
            changed[at] ^= bit;
            assert_ne!(sum(0, &changed), base, "byte {at}");
        }
    }
    // Zero bytes at the end count.
    let mut sums: Vec<u64> = (0..200).map(|len| sum(0, &vec![0u8; len])).collect();
    sums.sort_unstable();
    sums.dedup();
    assert_eq!(sums.len(), 200);
    assert_eq!(MAGIC.len(), 8);
}

#[test]
fn a_file_on_tmpfs_says_so() {
    let shm = Path::new("/dev/shm");
    if !shm.is_dir() {
        eprintln!("no /dev/shm: skipped");
        return;
    }
    let dir = Dir::under(shm);
    let (mut cache, report) = ready(&Options::new(dir.file(), 16, 64 * 1024));
    assert!(report.on_tmpfs);
    cache.put(&key(1), &OWNER, 1, &bytes(1, 60_000)).unwrap();
    drop(cache);
    let (cache, report) = ready(&Options::new(dir.file(), 16, 64 * 1024));
    assert!(report.on_tmpfs);
    assert_eq!(cache.get(&key(1)).unwrap().data, &bytes(1, 60_000)[..]);

    let dir = Dir::new();
    let (_, report) = ready(&options(&dir.file()));
    let expected = fs::read_to_string("/proc/mounts")
        .unwrap()
        .lines()
        .any(|line| {
            let mut fields = line.split(' ');
            let (mount, kind) = (fields.nth(1).unwrap(), fields.next().unwrap());
            kind == "tmpfs" && dir.0.starts_with(mount) && mount != "/"
        });
    if !expected {
        assert!(!report.on_tmpfs);
    }
}

// ---- A writer that is ended ------------------------------------------

const ROLE: &str = "MEV_POOL_CACHE_TEST_ROLE";
const ROLE_PATH: &str = "MEV_POOL_CACHE_TEST_PATH";
const ROLE_SEED: &str = "MEV_POOL_CACHE_TEST_SEED";
const ROLE_POINTS: &str = "MEV_POOL_CACHE_TEST_POINTS";
/// Exit code of a child that ran its whole script.
const RAN_ALL: i32 = 3;
/// Exit code of a child that got no cache.
const NO_CACHE: i32 = 4;

#[derive(Clone, Debug)]
enum Op {
    Put { key: u64, slot: u64, len: usize },
    Remove { key: u64 },
    SetL(u64),
    ClearMark,
}

/// A script of stores on few keys in a small file, so that updates,
/// removals, reuse of slots and ranges and refusals all happen.
fn script(seed: u64, ops: usize) -> Vec<Op> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut r = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 11) % n
    };
    (0..ops)
        .map(|index| match r(10) {
            0 | 1 => Op::Remove { key: r(10) },
            2 => Op::SetL(seed * 1000 + index as u64),
            3 if r(4) == 0 => Op::ClearMark,
            _ => Op::Put {
                key: r(10),
                slot: seed * 1000 + index as u64,
                len: match r(6) {
                    0 => 0,
                    1 => r(64) as usize,
                    5 => 2000 + r(3000) as usize,
                    _ => r(1500) as usize,
                },
            },
        })
        .collect()
}

fn crash_options(path: &Path) -> Options {
    Options {
        max_entry_bytes: 4096,
        label: "crash".to_owned(),
        ledger: Ledger::ShredVersion(SHRED),
        ..Options::new(path, 9, 8 * 1024)
    }
}

fn apply(cache: &mut Cache, op: &Op) {
    match op {
        Op::Put { key: n, slot, len } => {
            let _ = cache.put(&key(*n), &OWNER, *slot, &bytes(*slot, *len));
        }
        Op::Remove { key: n } => {
            cache.remove(&key(*n));
        }
        Op::SetL(slot) => assert!(cache.set_last_complete_slot(*slot)),
        Op::ClearMark => assert!(cache.clear_entries_missing()),
    }
}

const SCRIPT_OPS: usize = 40;

/// Not a test of its own: the body of the child processes that the tests
/// below start from this same binary. Does nothing when run as a test.
#[test]
fn child_role() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    let path = PathBuf::from(std::env::var(ROLE_PATH).unwrap());
    match role.as_str() {
        // Runs a script and is ended at a point of it.
        "crash" => {
            let seed: u64 = std::env::var(ROLE_SEED).unwrap().parse().unwrap();
            let points: u64 = std::env::var(ROLE_POINTS).unwrap().parse().unwrap();
            let Some(mut cache) = open(&crash_options(&path)).cache else {
                std::process::exit(NO_CACHE);
            };
            cache.end_process_after(points);
            for op in script(seed, SCRIPT_OPS) {
                apply(&mut cache, &op);
            }
            drop(cache);
            std::process::exit(RAN_ALL);
        }
        // Opens the file and is ended at a point of the open.
        "crash-open" => {
            let points: u64 = std::env::var(ROLE_POINTS).unwrap().parse().unwrap();
            let options = open_options(&path, &std::env::var(ROLE_SEED).unwrap());
            if open_ending_after(&options, points).cache.is_none() {
                std::process::exit(NO_CACHE);
            }
            std::process::exit(RAN_ALL);
        }
        // Holds the file until it is killed.
        "hold" => {
            let Some(mut cache) = open(&options(&path)).cache else {
                std::process::exit(NO_CACHE);
            };
            cache.put(&key(1), &OWNER, 1, &bytes(1, 100)).unwrap();
            fs::write(path.with_extension("held"), b"").unwrap();
            std::thread::sleep(Duration::from_secs(600));
            std::process::exit(RAN_ALL);
        }
        // A full file system: the first write of a new file finds no room.
        "nospace-write" => {
            fs::write(&path, b"").unwrap();
            let filler = path.with_extension("filler");
            let mut file = fs::File::create(&filler).unwrap();
            while file.write_all(&[0x55; 4096]).is_ok() {}
            drop(file);
            let options = Options::new(&path, 16, 16 * 1024);
            let opened = open(&options);
            assert!(opened.cache.is_none());
            assert_eq!(
                opened.report.state,
                State::Unavailable(Unavailable::NoSpace)
            );
            // No half-made file is left behind.
            assert_eq!(fs::metadata(&path).unwrap().len(), 0);
            // With room the same file is made.
            fs::remove_file(&filler).unwrap();
            let opened = open(&options);
            assert_eq!(opened.report.state, State::Created);
            assert!(opened.cache.is_some());
            std::process::exit(RAN_ALL);
        }
        // A file system that refuses the file's size.
        "nospace" => {
            // SAFETY: plain system calls on this process.
            unsafe {
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                let limit = libc::rlimit {
                    rlim_cur: 64 * 1024,
                    rlim_max: 64 * 1024,
                };
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &raw const limit), 0);
            }
            let opened = open(&Options::new(&path, 1024, 4 << 20));
            assert!(opened.cache.is_none());
            assert_eq!(
                opened.report.state,
                State::Unavailable(Unavailable::NoSpace)
            );
            // And one that fits is made.
            let opened = open(&Options::new(&path, 16, 16 * 1024));
            assert_eq!(opened.report.state, State::Created);
            std::process::exit(RAN_ALL);
        }
        other => panic!("unknown role {other}"),
    }
}

fn child(role: &str, path: &Path) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["child_role", "--exact", "--nocapture", "--test-threads=1"])
        .env(ROLE, role)
        .env(ROLE_PATH, path);
    command
}

/// The states the file may be in after each operation of a script, from
/// the file as it is now: the script run on a copy that nobody ends.
fn states_of(path: &Path, seed: u64) -> Vec<(Held, Option<u64>, bool)> {
    let copy = path.with_extension("model");
    let _ = fs::remove_file(&copy);
    if path.exists() {
        fs::copy(path, &copy).unwrap();
    }
    let (mut cache, _) = ready(&crash_options(&copy));
    let mut states = vec![contents(&cache)];
    for op in script(seed, SCRIPT_OPS) {
        apply(&mut cache, &op);
        states.push(contents(&cache));
    }
    drop(cache);
    fs::remove_file(&copy).unwrap();
    states
}

/// Starts a child that runs script `seed` on the file and is ended at
/// `points`, then opens the file as the next start would and checks it:
/// nothing damaged, and exactly the state after some whole number of the
/// script's operations. Returns whether the child ran its whole script,
/// and what the report says the writer was in the middle of.
fn end_and_restart(path: &Path, seed: u64, points: u64) -> (bool, Option<Step>, u64) {
    let states = states_of(path, seed);
    let status = child("crash", path)
        .env(ROLE_SEED, seed.to_string())
        .env(ROLE_POINTS, points.to_string())
        .output()
        .unwrap();
    let ran_all = match status.status.code() {
        Some(0) => false,
        Some(RAN_ALL) => true,
        other => panic!(
            "child ended with {other:?}: {}",
            String::from_utf8_lossy(&status.stderr)
        ),
    };
    let (cache, report) = ready(&crash_options(path));
    assert!(
        matches!(report.state, State::Kept),
        "seed {seed} points {points}: {report:?}"
    );
    assert_eq!(
        report.dropped_damaged, 0,
        "seed {seed} points {points}: an ended writer left a damaged entry"
    );
    assert!(report.retired_older <= 1, "{report:?}");
    assert_eq!(report.was_clean, Some(ran_all));
    if ran_all {
        assert_eq!(report.interrupted, None);
    }
    let found = contents(&cache);
    let at = states.iter().position(|state| *state == found);
    assert!(
        at.is_some(),
        "seed {seed} points {points}: the file is in no state of the script; interrupted {:?}, {} \
         entries",
        report.interrupted,
        found.0.len()
    );
    if ran_all {
        assert_eq!(found, *states.last().unwrap());
    }
    (ran_all, report.interrupted, report.retired_older)
}

/// "Kill at every point of a cache write": one script, the writer ended at
/// each of its points in turn, each time from the same file.
#[test]
fn a_writer_ended_at_any_point_of_a_script_leaves_a_whole_file() {
    let dir = Dir::new();
    let start = dir.0.join("start");
    // A file with some history to start from.
    {
        let (mut cache, _) = ready(&crash_options(&start));
        for op in script(1, SCRIPT_OPS) {
            apply(&mut cache, &op);
        }
    }
    let mut by_step: BTreeMap<Option<Step>, u64> = BTreeMap::new();
    let mut retired = 0;
    let mut kills = 0u64;
    for points in 0.. {
        fs::copy(&start, dir.file()).unwrap();
        let (ran_all, interrupted, older) = end_and_restart(&dir.file(), 2, points);
        if ran_all {
            break;
        }
        kills += 1;
        retired += older;
        *by_step.entry(interrupted).or_default() += 1;
        assert!(points < 2000, "the script has no end");
    }
    println!(
        "kill at every point: {kills} kills of one script of {SCRIPT_OPS} operations; by step \
         {by_step:?}; older copies retired at the restart {retired}"
    );
    assert!(kills >= 100, "{kills}");
    // Every step of a store was hit, and an update was ended between its
    // two state words at least once.
    for step in [Step::Copy, Step::Publish, Step::Retire, Step::Remove] {
        assert!(by_step.contains_key(&Some(step)), "{step:?} {by_step:?}");
    }
    assert!(retired >= 1);
}

/// The writer is ended at a random point, the next one starts on what is
/// left and is ended again, many times, on one file.
#[test]
fn a_file_survives_many_writers_ended_at_random_points() {
    let dir = Dir::new();
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    let mut kills = 0u64;
    let mut completed = 0u64;
    let mut by_step: BTreeMap<Option<Step>, u64> = BTreeMap::new();
    for round in 0..400u64 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let points = (x >> 20) % 150;
        let (ran_all, interrupted, _) = end_and_restart(&dir.file(), round + 10, points);
        if ran_all {
            completed += 1;
        } else {
            kills += 1;
            *by_step.entry(interrupted).or_default() += 1;
        }
    }
    println!(
        "random kills: {kills} kills and {completed} whole runs in 400 rounds on one file; by \
         step {by_step:?}"
    );
    assert!(kills >= 200, "{kills}");
}

/// The options of an open that is ended: as the file was written
/// (`keep`), on request empty (`empty`), or with another label (`label`).
fn open_options(path: &Path, how: &str) -> Options {
    let options = crash_options(path);
    match how {
        "keep" => options,
        "empty" => Options {
            start_empty: true,
            ..options
        },
        "label" => Options {
            label: "another".to_owned(),
            ..options
        },
        other => panic!("unknown way {other}"),
    }
}

/// Ends `open` at each of its points in turn, each time from the same
/// file `start` (no file if `None`), and opens what is left as the next
/// start would. Returns the kills and the states the next start reported.
fn end_every_open(
    dir: &Dir,
    start: Option<&Path>,
    how: &str,
    check: &dyn Fn(u64, &Cache, &Report),
) -> (u64, BTreeMap<String, u64>) {
    let mut states: BTreeMap<String, u64> = BTreeMap::new();
    for points in 0.. {
        let _ = fs::remove_file(dir.file());
        if let Some(start) = start {
            fs::copy(start, dir.file()).unwrap();
        }
        let output = child("crash-open", &dir.file())
            .env(ROLE_SEED, how)
            .env(ROLE_POINTS, points.to_string())
            .output()
            .unwrap();
        let ran_all = match output.status.code() {
            Some(0) => false,
            Some(RAN_ALL) => true,
            other => panic!(
                "{how} points {points}: child ended with {other:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            ),
        };
        // The next start, with the same options, and then one more.
        for again in 0..2 {
            let opened = open(&open_options(&dir.file(), how));
            let cache = opened.cache.unwrap_or_else(|| {
                panic!(
                    "{how} points {points}: no cache after an ended open: {:?}",
                    opened.report
                )
            });
            if again == 0 && !ran_all {
                *states
                    .entry(format!("{:?}", opened.report.state))
                    .or_default() += 1;
            }
            check(points, &cache, &opened.report);
        }
        if ran_all {
            return (points, states);
        }
        assert!(points < 500, "the open has no end");
    }
    unreachable!()
}

/// "Kill at every point of an open": while a file is made, while one is
/// scanned and its older and damaged entries are cleared, and while one is
/// emptied. The next start always gets a cache; a kept file holds exactly
/// what an open that nobody ends finds in it.
#[test]
fn an_open_ended_at_any_point_leaves_a_file_the_next_start_can_use() {
    let dir = Dir::new();
    let empty = |points: u64, cache: &Cache, report: &Report| {
        assert_eq!(cache.len(), 0, "points {points}: {report:?}");
        assert_eq!(cache.last_complete_slot(), None, "points {points}");
        assert!(!cache.entries_missing(), "points {points}");
    };

    // No file: every point of the making.
    let (made, made_states) = end_every_open(&dir, None, "keep", &empty);

    // A file that writers ended in the middle of stores left behind, so
    // that the scan has older copies to retire, with one entry damaged.
    let start = dir.0.join("start");
    let mut found = false;
    for seed in 1..200u64 {
        let _ = fs::remove_file(dir.file());
        let status = child("crash", &dir.file())
            .env(ROLE_SEED, seed.to_string())
            .env(ROLE_POINTS, (40 + seed * 3).to_string())
            .output()
            .unwrap();
        assert_eq!(status.status.code(), Some(0));
        // What the ended writer left, looked at in a copy.
        fs::copy(dir.file(), &start).unwrap();
        let copy = dir.0.join("copy");
        fs::copy(dir.file(), &copy).unwrap();
        let (cache, report) = ready(&crash_options(&copy));
        if report.retired_older >= 1 && cache.len() >= 3 {
            found = true;
            break;
        }
    }
    assert!(found, "no ended writer left an older copy");
    // Damage one entry that has no older copy.
    let model = dir.0.join("model");
    let file = fs::OpenOptions::new()
        .write(true)
        .read(true)
        .open(&start)
        .unwrap();
    let slots: Vec<(u64, [u8; SLOT_BYTES as usize])> = (0..9u64)
        .map(|index| {
            let at = HEADER_BYTES + index * SLOT_BYTES;
            let mut slot = [0u8; SLOT_BYTES as usize];
            file.read_exact_at(&mut slot, at).unwrap();
            (at, slot)
        })
        .filter(|(_, slot)| slot[..8] == VALID.to_le_bytes())
        .collect();
    // The key of a slot follows its state and its sequence number.
    let (at, mut slot) = *slots
        .iter()
        .find(|(_, slot)| {
            slots
                .iter()
                .filter(|(_, other)| other[16..48] == slot[16..48])
                .count()
                == 1
        })
        .unwrap();
    slot[48] ^= 0xFF;
    file.write_all_at(&slot, at).unwrap();
    drop(file);
    fs::copy(&start, &model).unwrap();
    let (expected, model_report) = {
        let (cache, report) = ready(&crash_options(&model));
        (contents(&cache), report)
    };
    assert!(model_report.retired_older >= 1, "{model_report:?}");
    assert!(model_report.dropped_damaged >= 1, "{model_report:?}");
    assert!(expected.2, "a damaged entry sets the mark");
    assert!(!expected.0.is_empty());
    let same = |points: u64, cache: &Cache, report: &Report| {
        assert_eq!(report.state, State::Kept, "points {points}");
        assert_eq!(contents(cache), expected, "points {points}: {report:?}");
    };
    let (kept, kept_states) = end_every_open(&dir, Some(&start), "keep", &same);

    // The same file emptied, on request and for another label.
    let (requested, requested_states) = end_every_open(&dir, Some(&start), "empty", &empty);
    let (label, label_states) = end_every_open(&dir, Some(&start), "label", &empty);

    println!(
        "kill at every point of an open: making a file {made} kills, next start {made_states:?}; \
         scan of a kept file ({} older copies, {} damaged) {kept} kills, next start \
         {kept_states:?}; emptied on request {requested} kills, next start {requested_states:?}; \
         emptied for another label {label} kills, next start {label_states:?}",
        model_report.retired_older, model_report.dropped_damaged
    );
    assert!(made >= 8, "{made}");
    assert!(kept >= 6, "{kept}");
    assert!(made_states.contains_key("Emptied(HeaderDamaged)"));
    assert!(made_states.contains_key("Created"));
    assert!(made_states.contains_key("Kept"));
}

/// An open that makes a file is ended at each of its points, and the next
/// start asks for other sizes. It gets a cache at every point: what is
/// left is an empty file or a header with a matching sum, and neither is
/// tied to the sizes it was made with.
#[test]
fn a_file_whose_making_was_ended_is_ours_under_other_sizes() {
    let dir = Dir::new();
    let other = Options {
        max_entry_bytes: 4096,
        label: "crash".to_owned(),
        ..Options::new(dir.file(), 20, 16 * 1024)
    };
    let mut states: BTreeMap<String, u64> = BTreeMap::new();
    let mut refused = Vec::new();
    let mut kills = 0u64;
    for points in 0.. {
        let _ = fs::remove_file(dir.file());
        let output = child("crash-open", &dir.file())
            .env(ROLE_SEED, "keep")
            .env(ROLE_POINTS, points.to_string())
            .output()
            .unwrap();
        let ran_all = match output.status.code() {
            Some(0) => false,
            Some(RAN_ALL) => true,
            other => panic!("points {points}: child ended with {other:?}"),
        };
        let opened = open(&other);
        *states
            .entry(format!("{:?}", opened.report.state))
            .or_default() += 1;
        match opened.cache {
            Some(cache) => {
                assert_eq!(cache.len(), 0, "points {points}");
                assert_eq!(cache.last_complete_slot(), None, "points {points}");
                assert_eq!(cache.entry_capacity(), 20, "points {points}");
            }
            None => refused.push((points, opened.report.state)),
        }
        if ran_all {
            break;
        }
        kills += 1;
        assert!(points < 500, "the open has no end");
    }
    println!("making of a file ended at {kills} points, next start under other sizes: {states:?}");
    assert!(kills >= 8, "{kills}");
    assert!(
        refused.is_empty(),
        "no cache under other sizes after a kill at {refused:?}"
    );
}

/// Two processes: the second gets no cache while the first lives, and the
/// file, marked as not closed, once the first was killed.
#[test]
fn a_second_process_waits_for_the_first_to_die() {
    let dir = Dir::new();
    let mut holder = child("hold", &dir.file()).spawn().unwrap();
    let held = dir.file().with_extension("held");
    let start = Instant::now();
    while !held.exists() {
        assert!(start.elapsed() < Duration::from_secs(30));
        std::thread::sleep(Duration::from_millis(10));
    }
    let options = Options {
        lock_wait: Duration::from_millis(50),
        ..options(&dir.file())
    };
    let opened = open(&options);
    assert_eq!(opened.report.state, State::Unavailable(Unavailable::Locked));
    holder.kill().unwrap();
    holder.wait().unwrap();
    let (cache, report) = ready(&options);
    assert_eq!(report.state, State::Kept);
    assert_eq!(report.was_clean, Some(false));
    assert_eq!(report.previous_writer.0, u64::from(holder.id()));
    assert_eq!(cache.get(&key(1)).unwrap().data, &bytes(1, 100)[..]);
}

/// No room for the file: reported, and the module runs without a cache.
#[test]
fn a_file_system_without_room_is_reported() {
    let dir = Dir::new();
    let output = child("nospace", &dir.file()).output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(RAN_ALL),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// No room for the first write of a new file, the header: reported as no
/// room, and the file stays empty. Needs a file system that is full, so
/// the child runs in a mount namespace of its own with a small tmpfs;
/// where that is not allowed the test says so and checks nothing.
#[test]
fn a_first_write_without_room_is_reported() {
    let dir = Dir::new();
    let mount = dir.0.join("full");
    fs::create_dir(&mount).unwrap();
    let script = format!(
        "mount -t tmpfs -o size=64k tmpfs '{}' || exit 77; exec '{}' child_role --exact \
         --nocapture --test-threads=1",
        mount.display(),
        std::env::current_exe().unwrap().display()
    );
    let output = Command::new("unshare")
        .args(["-r", "-m", "sh", "-c", &script])
        .env(ROLE, "nospace-write")
        .env(ROLE_PATH, mount.join("cache"))
        .output();
    let output = match output {
        Ok(output) => output,
        Err(error) => {
            println!("no room for the first write: skipped, no unshare: {error}");
            return;
        }
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    match output.status.code() {
        Some(RAN_ALL) => println!("no room for the first write: checked on a full tmpfs"),
        Some(77) => println!("no room for the first write: skipped, no mount: {stderr}"),
        Some(1) if stderr.contains("unshare") => {
            println!("no room for the first write: skipped, no namespace: {stderr}");
        }
        other => panic!("child ended with {other:?}: {stderr}"),
    }
}

/// Measurement, not a check: what a store and an open cost in time.
#[test]
#[ignore = "measurement"]
fn measure_store_and_open() {
    let dir = Dir::under(Path::new("/dev/shm"));
    let options = Options::new(dir.file(), 200_000, 1 << 30);
    let (mut cache, _) = ready(&options);
    for len in [256usize, 4096, 65_536, 1 << 20, 10 << 20] {
        let data = bytes(len as u64, len);
        let rounds = ((64usize << 20) / len.max(4096)).clamp(4, 2000) as u64;
        let mut worst = Duration::ZERO;
        let start = Instant::now();
        for n in 0..rounds {
            let one = Instant::now();
            cache.put(&key(n % 8), &OWNER, n, &data).unwrap();
            worst = worst.max(one.elapsed());
        }
        let each = start.elapsed() / rounds as u32;
        println!("put {len} bytes: mean {each:?}, worst {worst:?} over {rounds} updates");
    }
    for n in 0..8 {
        cache.remove(&key(n));
    }
    let data = bytes(5, 1500);
    let start = Instant::now();
    for n in 0..150_000u64 {
        cache.put(&key(n), &OWNER, n, &data).unwrap();
    }
    println!("150,000 new entries of 1,500 bytes: {:?}", start.elapsed());
    drop(cache);
    let start = Instant::now();
    let (cache, report) = ready(&options);
    println!(
        "open with {} entries, {} bytes used: {:?}",
        report.entries,
        cache.data_bytes().0 - cache.data_bytes().1,
        start.elapsed()
    );
    let mut file = fs::File::open(dir.file()).unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic).unwrap();
    assert_eq!(magic, MAGIC);
    let _ = std::io::stdout().flush();
}

/// A fill stores L first and clears the mark last. A process that ends
/// between the two leaves a file whose next start is incomplete: the mark
/// counts, whatever L says.
#[test]
fn a_stop_between_l_and_the_mark_leaves_the_next_start_incomplete() {
    let dir = Dir::new();
    let options = options(&dir.file());
    {
        let (mut cache, _) = ready(&options);
        cache.note_entry_missing();
        assert!(cache.set_last_complete_slot(5));
    }
    let next = |cache: &Cache| Start::new(cache.last_complete_slot(), cache.entries_missing());
    {
        let (mut cache, report) = ready(&options);
        assert_eq!(report.last_complete_slot, Some(5));
        assert_eq!(
            next(&cache).gap(),
            Gap::Incomplete(Incomplete::EntriesMissing)
        );
        assert!(cache.clear_entries_missing());
    }
    let (cache, _) = ready(&options);
    assert_eq!(next(&cache).gap(), Gap::Pending, "both were stored");
}
