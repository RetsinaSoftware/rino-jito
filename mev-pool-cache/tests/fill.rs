//! The request and the result file of a fill, and the module's side of it.
#![allow(clippy::arithmetic_side_effects)]

use {
    mev_pool_cache::{
        fill::{
            ArchiveRead, Error, Filter, Header, Mismatch, Next, REQUEST_NAME, RESULT_NAME, Refused,
            Request, ResultWriter, Results, Same, SlotHashKeeper, Term, Why, read_request,
            write_request,
        },
        intake::{BATCH_BYTES, BATCH_ENTRIES, Batch, Intake, Step},
    },
    std::{
        collections::BTreeMap,
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        path::{Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
        thread::sleep,
        time::{Duration, Instant},
    },
};

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mev-fill-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn filter() -> Filter {
    Filter {
        terms: vec![
            Term::owner([1; 32]),
            Term {
                owner: [2; 32],
                data_len: Some((0, 637)),
                bytes_at: vec![(0, vec![1, 2, 3]), (200, vec![9])],
            },
        ],
    }
}

fn request(least_slot: u64) -> Request {
    Request {
        number: 1,
        refused: None,
        shred_version: 50_093,
        least_slot,
        has_through: None,
        filter: filter(),
    }
}

/// Of `slot`, with the bank hashes of the 512 slots before.
fn header(slot: u64) -> Header {
    Header {
        number: 1,
        shred_version: 50_093,
        filter: filter(),
        slot,
        since: None,
        bank_hash: hash(slot),
        slot_hashes: pairs(slot),
        hard_forks: vec![(5, 1), (9, 2)],
        genesis_creation_time: -3,
        archives: vec![
            ArchiveRead {
                name: "snapshot-1-x.tar.zst".to_owned(),
                sum_matched: true,
            },
            ArchiveRead {
                name: "incremental-snapshot-1-2-x.tar.zst".to_owned(),
                sum_matched: false,
            },
        ],
    }
}

fn hash(slot: u64) -> [u8; 32] {
    [(slot % 251) as u8; 32]
}

fn pairs(slot: u64) -> Vec<(u64, [u8; 32])> {
    (slot.saturating_sub(512)..slot)
        .rev()
        .map(|slot| (slot, hash(slot)))
        .collect()
}

fn sysvar(pairs: &[(u64, [u8; 32])]) -> Vec<u8> {
    let mut data = (pairs.len() as u64).to_le_bytes().to_vec();
    for (slot, hash) in pairs {
        data.extend_from_slice(&slot.to_le_bytes());
        data.extend_from_slice(hash);
    }
    data
}

fn key(i: u64) -> [u8; 32] {
    let mut key = [0; 32];
    key[..8].copy_from_slice(&i.to_le_bytes());
    key
}

fn data(i: u64) -> Vec<u8> {
    vec![i as u8; (i % 90) as usize]
}

fn write_result(path: &Path, header: &Header, entries: u64) {
    let mut out = ResultWriter::new(path, header).unwrap();
    for i in 0..entries {
        out.entry(&key(i), &[1; 32], header.slot - i % 7, 1 + i, &data(i))
            .unwrap();
    }
    let end = out.finish().unwrap();
    assert_eq!(end.entries, entries);
}

#[test]
fn a_request_comes_back_as_it_was_written() {
    let dir = Dir::new();
    let path = dir.file(REQUEST_NAME);
    let refused = |why| Some(Refused { number: 8, why });
    for (has_through, refused) in [
        (None, None),
        (Some(77), refused(Why::Ledger)),
        (Some(0), refused(Why::Result)),
    ] {
        let request = Request {
            number: 9,
            refused,
            has_through,
            ..request(100)
        };
        write_request(&path, &request).unwrap();
        assert_eq!(read_request(&path).unwrap(), request);
    }
    let whole = fs::read(&path).unwrap();
    for len in 0..whole.len() {
        fs::write(&path, &whole[..len]).unwrap();
        assert!(read_request(&path).is_err(), "{len}");
    }
    for at in 0..whole.len() {
        let mut bytes = whole.clone();
        bytes[at] ^= 0x10;
        fs::write(&path, &bytes).unwrap();
        assert!(read_request(&path).is_err(), "{at}");
    }
}

#[test]
fn a_result_is_whole_or_it_has_no_end() {
    let dir = Dir::new();
    let path = dir.file(RESULT_NAME);
    write_result(&path, &header(1000), 20);
    let mut results = Results::open(&path).unwrap();
    assert_eq!(*results.header(), header(1000));
    for i in 0..20 {
        let Next::Entry(entry) = results.next().unwrap() else {
            panic!("{i}");
        };
        assert_eq!((entry.key, entry.data), (key(i), data(i)));
        assert_eq!((entry.slot, entry.lamports), (1000 - i % 7, 1 + i));
    }
    let Next::End(end) = results.next().unwrap() else {
        panic!("no end");
    };
    assert_eq!(end.entries, 20);

    let whole = fs::read(&path).unwrap();
    let check = |bytes: &[u8]| {
        fs::write(&path, bytes).unwrap();
        Results::open(&path).and_then(Results::check)
    };
    assert_eq!(check(&whole).unwrap(), end);
    for len in 0..whole.len() {
        assert!(check(&whole[..len]).is_err(), "cut to {len}");
    }
    for at in 0..whole.len() {
        let mut bytes = whole.clone();
        bytes[at] ^= 1;
        assert!(check(&bytes).is_err(), "changed at {at}");
    }
    let mut longer = whole.clone();
    longer.push(0);
    assert!(matches!(check(&longer), Err(Error::Damaged(_))));
    // Two entries missing and the counts as they were.
    let entry = 96;
    let end_at = whole.len() - 32;
    let last = end_at - entry - data(19).len();
    let without = [&whole[..last], &whole[end_at..]].concat();
    assert!(matches!(check(&without), Err(Error::Damaged(_))));
}

#[test]
fn only_a_file_of_our_own_is_opened() {
    let dir = Dir::new();
    let path = dir.file(RESULT_NAME);
    let failed = || Results::open(&path).err();
    assert!(matches!(failed(), Some(Error::Missing)));
    write_result(&path, &header(1000), 1);
    assert!(failed().is_none());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o620)).unwrap();
    assert!(matches!(failed(), Some(Error::NotOurs)));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(failed().is_none());
    let moved = dir.file("moved");
    fs::rename(&path, &moved).unwrap();
    symlink(&moved, &path).unwrap();
    assert!(matches!(failed(), Some(Error::NotAFile)));
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(matches!(failed(), Some(Error::NotAFile)));
    fs::remove_dir(&path).unwrap();
    // A pipe does not hold the caller.
    let name = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert!(matches!(failed(), Some(Error::NotAFile)));
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"something else, long enough").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(failed(), Some(Error::Foreign)));
    // A file of another user, if there is one that we can read.
    let others = Path::new("/etc/passwd");
    assert!(matches!(Results::open(others).err(), Some(Error::NotOurs)));
}

#[test]
fn a_writer_shows_nothing_until_it_has_finished_and_there_is_one_at_a_time() {
    let dir = Dir::new();
    let path = dir.file(RESULT_NAME);
    let temporary = dir.file("fill.result.tmp");
    write_result(&path, &header(900), 3);
    let before = fs::read(&path).unwrap();
    let mut out = ResultWriter::new(&path, &header(1000)).unwrap();
    out.entry(&key(1), &[1; 32], 1000, 1, b"abc").unwrap();
    assert!(matches!(
        ResultWriter::new(&path, &header(1001)).err(),
        Some(Error::Busy)
    ));
    assert_eq!(fs::read(&path).unwrap(), before);
    drop(out);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(!temporary.exists());
    // What a writer that was killed has left is written over.
    fs::write(&temporary, vec![7; 100_000]).unwrap();
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600)).unwrap();
    write_result(&path, &header(1000), 2);
    assert_eq!(Results::open(&path).unwrap().check().unwrap().entries, 2);
    assert!(!temporary.exists());
    // A link in its place is not followed.
    let other = dir.file("other");
    fs::write(&other, b"keep").unwrap();
    symlink(&other, &temporary).unwrap();
    assert!(matches!(
        ResultWriter::new(&path, &header(1000)).err(),
        Some(Error::NotAFile)
    ));
    assert_eq!(fs::read(&other).unwrap(), b"keep");
}

#[test]
fn a_result_answers_only_what_was_asked() {
    let header = header(1000);
    assert_eq!(header.answers(&request(1000)), Ok(()));
    assert_eq!(
        header.answers(&request(1001)),
        Err(Mismatch::BelowSlot {
            slot: 1000,
            least: 1001
        })
    );
    let other = Request {
        number: 1,
        refused: None,
        shred_version: 1,
        ..request(1000)
    };
    assert_eq!(header.answers(&other), Err(Mismatch::ShredVersion));
    let mut other = request(1000);
    other.filter.terms.pop();
    assert_eq!(header.answers(&other), Err(Mismatch::Filter));
    let late = Header {
        since: Some(500),
        ..header
    };
    for (has_through, answer) in [
        (None, Err(Mismatch::Since(500))),
        (Some(499), Err(Mismatch::Since(500))),
        (Some(500), Ok(())),
    ] {
        let request = Request {
            has_through,
            ..request(1000)
        };
        assert_eq!(late.answers(&request), answer);
    }
}

#[test]
fn the_terms_of_a_filter() {
    let term = &filter().terms[1];
    let mut good = vec![0; 300];
    good[..3].copy_from_slice(&[1, 2, 3]);
    good[200] = 9;
    assert!(term.passes(&[2; 32], &good));
    assert!(!term.passes(&[1; 32], &good));
    assert!(!term.passes(&[2; 32], &good[..200]));
    good[200] = 8;
    assert!(!term.passes(&[2; 32], &good));
    assert!(!term.may_pass(&[2; 32], 638));
}

#[test]
fn bank_hashes_tell_the_ledger() {
    let header = header(10_000);
    // Read every 256 slots, from far before the archive to behind it.
    let mut keeper = SlotHashKeeper::default();
    let mut reads = 0;
    for root in 8_000..10_300 {
        if keeper.is_due(root) {
            assert!(keeper.keep(root, &sysvar(&pairs(root))));
            reads += 1;
        }
    }
    assert_eq!((reads, keeper.len()), (9, 9));
    assert_eq!(keeper.compare(&header, 9_999), Same::Wait);
    assert_eq!(keeper.compare(&header, 10_000), Same::Yes);

    // One pair that differs is enough, with others equal.
    let mut other = header.clone();
    let shared = other
        .slot_hashes
        .iter_mut()
        .filter(|(slot, _)| (*slot + 1 - 8_000) % 256 == 0)
        .collect::<Vec<_>>();
    assert_eq!(shared.len(), 2);
    for (slot, hash) in shared.into_iter().take(1) {
        *hash = [255; 32];
        assert!(*slot > 9_000);
    }
    assert!(matches!(
        keeper.compare(&other, 10_000),
        Same::No { slot } if slot > 9_000
    ));
    // No slot in both.
    let mut late = SlotHashKeeper::default();
    assert_eq!(late.compare(&header, 10_000), Same::Unknown);
    assert!(late.keep(10_200, &sysvar(&pairs(10_200))));
    assert_eq!(late.compare(&header, 10_200), Same::Unknown);

    // Not the sysvar: kept is nothing, and it is due again.
    let mut keeper = SlotHashKeeper::default();
    for bad in [&b""[..], b"abc", &[1, 0, 0, 0, 0, 0, 0, 0, 5], &[0; 8]] {
        assert!(!keeper.keep(50, bad));
    }
    assert!(!keeper.keep(50, &sysvar(&pairs(60))));
    assert!(keeper.is_due(50));
}

#[test]
fn the_number_of_bank_hashes_kept_is_bounded() {
    let mut keeper = SlotHashKeeper::default();
    let reads = SlotHashKeeper::MAX_PAIRS as u64 + 100;
    for read in 1..=reads {
        let root = read * SlotHashKeeper::EVERY_SLOTS;
        assert!(keeper.keep(root, &sysvar(&[(root - 1, hash(root - 1))])));
    }
    assert_eq!(keeper.len(), SlotHashKeeper::MAX_PAIRS);
    // The oldest went.
    let of = |slot: u64| Header {
        slot_hashes: vec![(slot, hash(slot))],
        ..header(slot + 1)
    };
    let root = reads * SlotHashKeeper::EVERY_SLOTS;
    assert_eq!(keeper.compare(&of(root - 1), root), Same::Yes);
    let first = SlotHashKeeper::EVERY_SLOTS - 1;
    assert_eq!(keeper.compare(&of(first), root), Same::Unknown);
}

/// A module with nothing but an intake and what it stored.
struct Module {
    intake: Intake,
    root: u64,
    stored: BTreeMap<[u8; 32], (u64, Vec<u8>)>,
    log: Vec<String>,
    batches: Vec<(usize, usize)>,
}

impl Module {
    fn new(dir: &Dir, root: u64) -> Self {
        let intake = Intake::start(&dir.0, filter(), 50_093, Duration::from_millis(5)).unwrap();
        Self {
            intake,
            root,
            stored: BTreeMap::new(),
            log: Vec::new(),
            batches: Vec::new(),
        }
    }

    /// A result for what the module asks now.
    fn answer(&self, path: &Path, header: Header, entries: u64) {
        let number = self.intake.number();
        write_result(path, &Header { number, ..header }, entries);
    }

    fn read_hashes(&mut self) {
        if self.intake.wants_slot_hashes(self.root) {
            assert!(
                self.intake
                    .on_slot_hashes(self.root, &sysvar(&pairs(self.root)))
            );
        }
    }

    fn keep(&mut self, batch: &Batch) {
        let mut bytes = 0;
        for (key, _, slot, data) in batch.iter() {
            bytes += data.len();
            self.stored.insert(*key, (slot, data.to_vec()));
        }
        self.batches.push((batch.len(), bytes));
    }

    /// Polls until a line of the log has `text`, or the archive is stored.
    fn until(&mut self, text: &str) {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            match self.intake.poll(self.root) {
                Step::Idle => sleep(Duration::from_millis(1)),
                Step::Store(batch) => self.keep(&batch),
                Step::Stored { slot, end } => {
                    let line = format!("stored {slot} {}", end.entries);
                    self.log.push(line.clone());
                    if line.contains(text) {
                        return;
                    }
                }
                Step::Log(line) => {
                    let found = line.contains(text);
                    self.log.push(line);
                    if found {
                        return;
                    }
                }
            }
        }
        panic!("no {text:?} in {:#?}", self.log);
    }

    /// Polls for a while; nothing may be stored.
    fn quiet(&mut self) {
        for _ in 0..60 {
            match self.intake.poll(self.root) {
                Step::Idle => {}
                Step::Log(line) => self.log.push(line),
                other => panic!("{other:?}"),
            }
            sleep(Duration::from_millis(1));
        }
    }
}

#[test]
fn a_module_asks_and_gets_every_entry_in_small_batches() {
    let dir = Dir::new();
    let mut module = Module::new(&dir, 990);
    assert!(module.intake.wants_slot_hashes(990));
    module.intake.need(1000, None);
    module.until("request written");
    assert_eq!(
        read_request(&dir.file(REQUEST_NAME)).unwrap(),
        Request {
            number: module.intake.number(),
            ..request(1000)
        }
    );
    module.read_hashes();

    // A result that reaches S, before the root does.
    let result = dir.file(RESULT_NAME);
    let mut out = ResultWriter::new(
        &result,
        &Header {
            number: module.intake.number(),
            ..header(1005)
        },
    )
    .unwrap();
    for i in 0..1000 {
        out.entry(&key(i), &[1; 32], 1000, 1, &data(i)).unwrap();
    }
    out.entry(&key(1000), &[1; 32], 1000, 1, &vec![3; BATCH_BYTES * 3])
        .unwrap();
    out.finish().unwrap();
    module.until("found");
    module.quiet();
    assert_eq!(module.intake.stored(), None);
    assert!(module.stored.is_empty());

    module.root = 1005;
    module.until("stored 1005 1001");
    assert_eq!(module.intake.stored(), Some(1005));
    assert_eq!(module.stored.len(), 1001);
    for i in 0..1000 {
        assert_eq!(module.stored[&key(i)], (1000, data(i)), "{i}");
    }
    assert_eq!(module.stored[&key(1000)].1.len(), BATCH_BYTES * 3);
    let small = module.batches.len() - 1;
    for (entries, bytes) in &module.batches[..small] {
        assert!(*entries <= BATCH_ENTRIES && *bytes < BATCH_BYTES + 90);
    }
    assert!(!module.intake.wants_slot_hashes(99_999));

    // Done: both files go.
    module.intake.complete();
    let start = Instant::now();
    while result.exists() || dir.file(REQUEST_NAME).exists() {
        assert!(start.elapsed() < Duration::from_secs(20));
        sleep(Duration::from_millis(1));
    }
    assert_eq!(module.intake.poll(2000), Step::Idle);
}

#[test]
fn a_result_of_another_ledger_is_refused_and_a_good_one_taken_after_it() {
    let dir = Dir::new();
    let result = dir.file(RESULT_NAME);
    let mut module = Module::new(&dir, 1000);
    module.intake.need(1000, None);
    module.read_hashes();
    module.root = 1010;
    let mut other = header(1005);
    for (_, hash) in &mut other.slot_hashes {
        *hash = [254; 32];
    }
    module.answer(&result, other, 5);
    module.until("refused: it is of another ledger: the bank hash of slot 999");
    let number = module.intake.number() - 1;
    module.until("request written");
    let asked = read_request(&dir.file(REQUEST_NAME)).unwrap();
    let refused = Some(Refused {
        number,
        why: Why::Ledger,
    });
    assert_eq!((asked.number, asked.refused), (number + 1, refused));
    // Looked at once, not again and again.
    let lines = module.log.len();
    module.quiet();
    assert_eq!(module.log.len(), lines);

    let mut unknown = header(1005);
    unknown.slot_hashes.truncate(3);
    module.answer(&result, unknown, 5);
    module.until("refused: its ledger cannot be told");
    assert!(module.stored.is_empty());
    module.answer(&result, header(1006), 5);
    module.until("stored 1006 5");
}

#[test]
fn a_result_that_is_cut_damaged_or_too_old_is_refused() {
    let dir = Dir::new();
    let result = dir.file(RESULT_NAME);
    let mut module = Module::new(&dir, 1000);
    module.intake.need(1000, None);
    module.read_hashes();
    module.root = 1100;
    module.answer(&result, header(999), 5);
    module.until("refused: it is of slot 999, at least 1000 is needed");
    module.answer(&result, header(1001), 50);
    module.until("stored 1001 50");

    let dir = Dir::new();
    let result = dir.file(RESULT_NAME);
    let mut module = Module::new(&dir, 1100);
    module.read_hashes();
    module.intake.need(1000, None);
    module.until("request written");
    let number = module.intake.number();
    cut_result(&dir, &module, &result);
    module.until("refused: cut off or damaged");
    module.until("request written");
    // It asks for another one and says why, once.
    let asked = read_request(&dir.file(REQUEST_NAME)).unwrap();
    let refused = Some(Refused {
        number,
        why: Why::Result,
    });
    assert_eq!((asked.number, asked.refused), (number + 1, refused));
    module.quiet();
    // Not when S moves, either: the file is still the one refused.
    module.intake.need(1001, None);
    module.until("request written");
    module.quiet();
    let asked = read_request(&dir.file(REQUEST_NAME)).unwrap();
    assert_eq!((asked.number, asked.refused), (number + 1, refused));
    assert_eq!(asked.least_slot, 1001);
    assert!(module.stored.is_empty());
    // One that reaches the bank hash the module has read, of slot 1099.
    module.root = 1101;
    module.answer(&result, header(1101), 5);
    module.until("stored 1101 5");
}

#[test]
fn when_s_moves_up_an_older_result_no_longer_counts() {
    let dir = Dir::new();
    let result = dir.file(RESULT_NAME);
    let mut module = Module::new(&dir, 1000);
    module.intake.need(1000, None);
    module.read_hashes();
    module.answer(&result, header(1005), 2000);
    module.until("found");
    // Before the comparison, the entries, and after them.
    module.intake.need(1006, None);
    module.root = 1010;
    module.until("refused: it is of slot 1005, at least 1006 is needed");
    assert!(module.stored.is_empty());

    module.answer(&result, header(1007), 2000);
    module.until("accepted");
    module.intake.need(1008, None);
    module.until("no longer reaches");
    assert_eq!(module.intake.stored(), None);
    module.until("refused: it is of slot 1007, at least 1008 is needed");

    module.answer(&result, header(1009), 10);
    module.until("stored 1009 10");
    module.intake.need(1009, None);
    assert_eq!(module.intake.stored(), Some(1009));
    module.intake.need(1010, None);
    assert_eq!(module.intake.stored(), None);
    module.answer(&result, header(1010), 10);
    module.until("stored 1010 10");
}

#[test]
fn a_result_replaced_before_it_is_taken_is_judged_anew() {
    let dir = Dir::new();
    let result = dir.file(RESULT_NAME);
    let mut module = Module::new(&dir, 1000);
    module.intake.need(1000, None);
    module.read_hashes();
    module.answer(&result, header(1005), 5);
    module.until("found");
    // The thread sees another file before the module has accepted the
    // first one, and the module does not poll meanwhile.
    module.answer(&result, header(1006), 6);
    sleep(Duration::from_millis(100));
    module.root = 1010;
    module.until("stored");
    assert_eq!(module.log.last().unwrap(), "stored 1006 6");
}

#[test]
fn a_module_that_goes_does_not_wait_for_its_thread() {
    let dir = Dir::new();
    for polls in [0, 1, 20] {
        let mut module = Module::new(&dir, 1000);
        module.answer(&dir.file(RESULT_NAME), header(1000), 50_000);
        module.intake.need(1000, None);
        module.read_hashes();
        for _ in 0..polls {
            let _ = module.intake.poll(1000);
            sleep(Duration::from_millis(1));
        }
        let start = Instant::now();
        drop(module);
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}

/// A result for the module, with its end missing.
fn cut_result(dir: &Dir, module: &Module, result: &Path) {
    let whole = dir.file("whole");
    module.answer(&whole, header(1001), 50);
    let bytes = fs::read(&whole).unwrap();
    let cut = dir.file("cut");
    fs::write(&cut, &bytes[..bytes.len() - 40]).unwrap();
    fs::set_permissions(&cut, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&cut, result).unwrap();
}

#[test]
fn the_number_changes_only_when_a_result_is_refused() {
    let dir = Dir::new();
    let mut module = Module::new(&dir, 1000);
    let first = module.intake.number();
    for (least_slot, has_through) in [(1000, Some(900)), (1001, Some(900)), (1001, None)] {
        module.intake.need(least_slot, has_through);
        module.until("request written");
        let asked = read_request(&dir.file(REQUEST_NAME)).unwrap();
        assert_eq!((asked.number, asked.refused), (first, None));
        assert_eq!(
            (asked.least_slot, asked.has_through),
            (least_slot, has_through)
        );
    }
    drop(module);
    // One started later does not take a result made for the one before, and
    // its number is another: above all that one can have reached.
    let result = dir.file(RESULT_NAME);
    let mut module = Module::new(&dir, 1000);
    assert!(module.intake.number() > first + 1000);
    write_result(
        &result,
        &Header {
            number: first,
            ..header(1005)
        },
        5,
    );
    module.read_hashes();
    module.root = 1010;
    module.intake.need(1001, None);
    module.until("refused: it was made for an earlier request");
    module.quiet();
    let asked = read_request(&dir.file(REQUEST_NAME)).unwrap();
    assert_eq!(
        (asked.number, asked.refused),
        (module.intake.number(), None)
    );
    module.answer(&result, header(1005), 5);
    module.until("stored 1005 5");
}

/// A request that is gone, or could not be written, comes back with its
/// number as long as a result is waited for, and no longer.
#[test]
fn a_lost_request_is_written_again_while_there_is_a_need() {
    let dir = Dir::new();
    let (path, result) = (dir.file(REQUEST_NAME), dir.file(RESULT_NAME));
    let mut module = Module::new(&dir, 1005);
    module.intake.need(1000, None);
    module.until("request written");
    let written = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    module.until("request written");
    assert_eq!(fs::read(&path).unwrap(), written);

    // That it cannot be written is said once. What is written in the end is
    // the newest need.
    let allow = |mode| fs::set_permissions(&dir.0, fs::Permissions::from_mode(mode)).unwrap();
    allow(0o500);
    module.intake.need(1001, None);
    module.until("cannot write the request");
    module.intake.need(1002, None);
    let lines = module.log.len();
    module.quiet();
    assert_eq!(module.log.len(), lines, "{:#?}", module.log);
    assert_eq!(fs::read(&path).unwrap(), written);
    allow(0o700);
    module.until("request written");
    assert_eq!(
        read_request(&path).unwrap(),
        Request {
            number: module.intake.number(),
            ..request(1002)
        }
    );

    // Every entry is here: nothing is asked for any more.
    module.read_hashes();
    module.answer(&result, header(1005), 3);
    module.until("stored 1005 3");
    fs::remove_file(&path).unwrap();
    module.quiet();
    assert!(!path.exists());
    // Until there is a need again.
    module.intake.need(1006, None);
    module.until("request written");
    module.intake.complete();
    let start = Instant::now();
    while path.exists() || result.exists() {
        assert!(start.elapsed() < Duration::from_secs(20));
        sleep(Duration::from_millis(1));
    }
    module.quiet();
    assert!(!path.exists());
}

/// What an earlier run left goes at a start that needs no fill.
#[test]
fn a_start_with_a_complete_cache_takes_the_old_files_away() {
    let dir = Dir::new();
    let (path, result) = (dir.file(REQUEST_NAME), dir.file(RESULT_NAME));
    write_request(&path, &request(1000)).unwrap();
    write_result(&result, &header(1005), 3);
    let mut module = Module::new(&dir, 2000);
    module.intake.complete();
    // It waits for its thread.
    drop(module);
    assert!(!path.exists() && !result.exists());
}

/// Calling `complete()` while the worker is blocked pushing batches into a
/// full queue (for instance after `NotKept` mid-fill) still unblocks the
/// worker and removes both files promptly.
#[test]
fn complete_mid_stream_unblocks_full_queue_and_removes_files() {
    let dir = Dir::new();
    let (path, result) = (dir.file(REQUEST_NAME), dir.file(RESULT_NAME));
    let mut module = Module::new(&dir, 1005);
    module.intake.need(1000, None);
    module.until("request written");
    module.read_hashes();
    // Many more batches than `QUEUE` so `Worker::give` fills the bounded
    // channel and blocks waiting for the module to drain.
    let entries = (BATCH_ENTRIES as u64) * 32;
    module.answer(&result, header(1005), entries);
    // Receive the first batch only, then withdraw without draining the rest.
    let start = Instant::now();
    loop {
        assert!(start.elapsed() < Duration::from_secs(20));
        if matches!(module.intake.poll(module.root), Step::Store(_)) {
            break;
        }
        sleep(Duration::from_millis(1));
    }
    module.intake.complete();
    assert!(module.intake.is_done());
    // Wait for the worker to remove both files without dropping `Intake`.
    let start = Instant::now();
    while path.exists() || result.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "files still exist while Intake is alive: req={} res={}",
            path.exists(),
            result.exists()
        );
        sleep(Duration::from_millis(1));
    }
}
