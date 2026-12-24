#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use {
    super::*,
    crate::settings::{MIN_BUFFER_BYTES, MIN_SEGMENT_BYTES},
    mev_api::{
        abi::{FEED_VERSION, HostBackend, HostTable, Refused, monotonic_ns},
        wire::{
            BankEntry, BankEvent, BankEventKind, BanksReply, BanksReplyEncoder, FeedPrefix,
            Framing, KIND_ACCOUNT_WRITE, KIND_BANK_EVENT, KIND_BANKS_REPLY, KIND_CAUGHT_UP,
            KIND_LOSS, KIND_QUERY_REPLY, KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT, Loss,
            LossCauseCode, QueryReply, QueryReplyEncoder, QueryRequest, REPLY_ABORTED,
            REPLY_FROZEN, REPLY_MORE, SubscribeView, SubscriptionActive,
        },
    },
    mev_feed_file::{
        END_MAX_BYTES, END_MAX_SECS, END_MIN_FREE, END_SESSION, ENTRY_END, ENTRY_GAP, ENTRY_MARK,
        ENTRY_RECORD, End, Gap, Mark, NO_SEQ,
        read::{Reader, Tail, recordings},
    },
    std::{
        io,
        sync::{
            Mutex,
            atomic::{AtomicBool, AtomicU64},
        },
        time::Instant,
    },
    tempfile::TempDir,
};

// ------------------------------------------------------------------- host

/// What the module asked for and said.
#[derive(Default)]
struct Calls {
    subscriptions: Vec<Vec<u8>>,
    /// Kind, query id and keys.
    queries: Vec<(u16, u64, Vec<[u8; 32]>)>,
    log: Vec<String>,
}

#[derive(Clone, Default)]
struct Backend(Arc<Mutex<Calls>>);

impl HostBackend for Backend {
    fn inject(&self, _request: &[u8]) -> Result<(), Refused> {
        panic!("a recorder never injects");
    }

    fn subscribe(&self, body: &[u8]) -> Result<(), Refused> {
        self.0.lock().unwrap().subscriptions.push(body.to_vec());
        Ok(())
    }

    fn query(&self, kind: u16, request: &[u8]) -> Result<(), Refused> {
        let keys = match QueryRequest::parse(kind, request, Framing::Exact).unwrap() {
            QueryRequest::GetAccounts(view) => {
                assert_eq!((view.fixed.bank_slot, view.fixed.bank_id), (0, 0));
                view.keys.iter().copied().collect()
            }
            _ => Vec::new(),
        };
        let id = QueryRequest::parse(kind, request, Framing::Exact)
            .unwrap()
            .query_id();
        self.0.lock().unwrap().queries.push((kind, id, keys));
        Ok(())
    }

    fn log(&self, _level: u32, message: &[u8]) {
        let line = String::from_utf8(message.to_vec()).unwrap();
        self.0.lock().unwrap().log.push(line);
    }
}

fn host() -> (Host, Backend) {
    let backend = Backend::default();
    let table = HostTable::leak(backend.clone(), 7, [0x1D; 32], FEED_VERSION, 0x1234);
    // SAFETY: the table is complete and lives as long as the process.
    (unsafe { Host::from_raw(table.as_ptr()) }.unwrap(), backend)
}

// ------------------------------------------------------------------- disk

/// A disk that can hang, fail and fill up.
#[derive(Default)]
struct Faults {
    hang: AtomicBool,
    fail: AtomicBool,
    /// Writes that failed.
    failed: AtomicU64,
    /// Free bytes it states, unless 0.
    free: AtomicU64,
}

struct FaultyDisk(Files, Arc<Faults>);

impl Disk for FaultyDisk {
    fn create(&mut self, path: &Path) -> io::Result<()> {
        self.0.create(path)
    }

    fn write_at(&mut self, bytes: &[u8], offset: u64) -> io::Result<()> {
        while self.1.hang.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        if self.1.fail.load(Ordering::SeqCst) {
            // Half of it arrives.
            self.0.write_at(&bytes[..bytes.len() / 2], offset)?;
            self.1.failed.fetch_add(1, Ordering::SeqCst);
            return Err(io::ErrorKind::StorageFull.into());
        }
        self.0.write_at(bytes, offset)
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.0.set_len(len)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.0.sync()
    }

    fn free(&mut self, dir: &Path) -> io::Result<u64> {
        match self.1.free.load(Ordering::SeqCst) {
            0 => self.0.free(dir),
            free => Ok(free),
        }
    }
}

// ---------------------------------------------------------------- records

/// Feeds a recorder and keeps what it was fed.
struct Feed {
    recorder: Recorder,
    backend: Backend,
    faults: Arc<Faults>,
    next_seq: [u64; 8],
    /// `(ring, seq, kind, payload)` in order.
    sent: Vec<(u32, u64, u16, Vec<u8>)>,
    /// The longest callback.
    longest: Duration,
}

fn settings(dir: &TempDir) -> Settings {
    Settings {
        buffer_bytes: MIN_BUFFER_BYTES,
        stats_secs: 0,
        ..Settings::parse(&format!(
            "owners={}\ndir={}\nmax_bytes=1000000000\nmin_free_bytes=1",
            "0e".repeat(32),
            dir.path().display()
        ))
        .unwrap()
    }
}

impl Feed {
    fn new(settings: &Settings) -> Self {
        let (host, backend) = host();
        let faults = Arc::new(Faults::default());
        let disk = FaultyDisk(Files::default(), Arc::clone(&faults));
        let recorder = Recorder::with_disk(host, settings, disk).unwrap();
        wait("the buffer", || {
            recorder.shared.blocks.load(Ordering::Relaxed) == 16
        });
        Self {
            recorder,
            backend,
            faults,
            next_seq: [0; 8],
            sent: Vec::new(),
            longest: Duration::ZERO,
        }
    }

    fn send(&mut self, ring: u32, kind: u16, payload: Vec<u8>) {
        let seq = if matches!(kind, KIND_LOSS | KIND_CAUGHT_UP) {
            0
        } else {
            let next = &mut self.next_seq[ring as usize];
            *next += 1;
            *next - 1
        };
        let record = Record {
            kind,
            flags: 0x8000,
            seq,
            ring_id: ring,
            payload: &payload,
        };
        let start = Instant::now();
        self.recorder.on_record(record);
        self.longest = self.longest.max(start.elapsed());
        self.sent.push((ring, seq, kind, payload));
    }

    /// A commit of `len` bytes with content of its own.
    fn commit(&mut self, ring: u32, len: usize) {
        let fill = (self.sent.len() % 251) as u8;
        self.send(ring, KIND_TX_COMMIT, vec![fill; len]);
    }

    fn bank(&mut self, event: BankEventKind, slot: u64) {
        let event = BankEvent {
            prefix: FeedPrefix {
                slot,
                bank_id: slot,
                ..FeedPrefix::ZERO
            },
            event: event.to_wire(),
            ..BankEvent::ZERO
        };
        self.send(
            3,
            KIND_BANK_EVENT,
            encoded(|out| event.encode(out).unwrap()),
        );
    }

    fn active(&mut self, sub_version: u64) {
        let active = SubscriptionActive {
            sub_version,
            ..SubscriptionActive::ZERO
        };
        self.send(
            3,
            KIND_SUBSCRIPTION_ACTIVE,
            encoded(|out| active.encode(out).unwrap()),
        );
    }

    fn loss(&mut self, ring: u32, lost: u64) {
        let loss = Loss::synthesised(1, ring, LossCauseCode::RingFullOrGap, lost);
        self.send(ring, KIND_LOSS, encoded(|out| loss.encode(out).unwrap()));
    }

    fn banks_reply(&mut self, query_id: u64, root_slot: u64, banks: &[u64], flags: u8) {
        let fixed = BanksReply {
            query_id,
            root_slot,
            reply_flags: flags,
            ..BanksReply::ZERO
        };
        let payload = encoded(|out| {
            let mut encoder = BanksReplyEncoder::new(out, &fixed).unwrap();
            for slot in banks {
                let bank = BankEntry {
                    slot: *slot,
                    ..BankEntry::ZERO
                };
                encoder.bank(&bank).unwrap();
            }
            encoder.finish().unwrap()
        });
        self.send(6, KIND_BANKS_REPLY, payload);
    }

    fn accounts_reply(&mut self, query_id: u64, flags: u8) {
        let fixed = QueryReply {
            query_id,
            reply_flags: flags,
            ..QueryReply::ZERO
        };
        let payload = encoded(|out| {
            QueryReplyEncoder::new(out, &fixed)
                .unwrap()
                .finish()
                .unwrap()
        });
        self.send(6, KIND_QUERY_REPLY, payload);
    }

    /// A record that says nothing, for the recorder's clock.
    fn tick(&mut self) {
        self.send(0, KIND_ACCOUNT_WRITE, vec![0; 16]);
    }

    /// Ticks until the recorder has asked `count` questions, and returns
    /// the last one.
    fn question(&mut self, count: usize) -> (u16, u64, Vec<[u8; 32]>) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let queries = self.backend.0.lock().unwrap().queries.clone();
            assert!(queries.len() <= count, "{queries:?}");
            if queries.len() == count {
                return queries[count - 1].clone();
            }
            assert!(Instant::now() < deadline, "question {count}");
            self.tick();
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn count(&self, word: impl Fn(&Shared) -> &AtomicU64) -> u64 {
        word(&self.recorder.shared).load(Ordering::Relaxed)
    }

    /// Ends the session and reads the recording.
    fn finish(self, dir: &TempDir) -> Recorded {
        drop(self.recorder);
        let mut recorded = read(dir);
        recorded.sent = self.sent;
        recorded
    }
}

fn encoded(fill: impl FnOnce(&mut [u8]) -> usize) -> Vec<u8> {
    let mut out = vec![0; 4096];
    let len = fill(&mut out);
    out.truncate(len.next_multiple_of(16));
    out
}

fn wait(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[derive(Default)]
struct Recorded {
    sent: Vec<(u32, u64, u16, Vec<u8>)>,
    records: Vec<(u32, u64, u16, Vec<u8>)>,
    /// Ring, and the number of entries before it.
    gaps: Vec<(u32, Gap)>,
    marks: Vec<Mark>,
    end: Option<End>,
    tail: Option<Tail>,
    segments: u32,
}

fn read(dir: &TempDir) -> Recorded {
    let all = recordings(dir.path()).unwrap();
    assert_eq!(all.len(), 1);
    let (id, segments) = all.into_iter().next().unwrap();
    let mut reader = Reader::open(dir.path(), id).unwrap();
    let header = reader.header();
    assert_eq!((header.generation, header.shred_version), (7, 0x1234));
    assert_eq!(header.identity, [0x1D; 32]);
    SubscribeView::parse(&header.subscription).unwrap();
    let mut out = Recorded {
        segments,
        ..Recorded::default()
    };
    let mut next = std::collections::BTreeMap::new();
    let mut last_time = 0;
    while let Some(entry) = reader.next_entry().unwrap() {
        assert_eq!(out.end, None, "the end is last");
        let head = entry.head;
        assert!(head.recv_ns >= last_time);
        last_time = head.recv_ns;
        match head.entry_type {
            ENTRY_RECORD => {
                assert_eq!(head.flags, 0x8000);
                if !matches!(head.kind, KIND_LOSS | KIND_CAUGHT_UP) {
                    // Without a gap entry nothing is missing.
                    let expected = next.entry(head.ring).or_insert(0);
                    assert_eq!(head.seq, *expected, "ring {}", head.ring);
                    *expected += 1;
                }
                out.records
                    .push((head.ring, head.seq, head.kind, entry.payload.to_vec()));
            }
            ENTRY_GAP => {
                let gap = Gap::parse(entry.payload).unwrap();
                if gap.first_seq != NO_SEQ {
                    let expected = next.entry(head.ring).or_insert(0);
                    assert_eq!(gap.first_seq, *expected, "ring {}", head.ring);
                    *expected = gap.last_seq + 1;
                }
                out.gaps.push((head.ring, gap));
            }
            ENTRY_MARK => out.marks.push(Mark::parse(entry.payload).unwrap()),
            ENTRY_END => out.end = End::parse(entry.payload),
            other => panic!("entry type {other}"),
        }
    }
    out.tail = reader.tail();
    if let Some(end) = out.end {
        assert_eq!(end.records, out.records.len() as u64);
    }
    out
}

// ------------------------------------------------------------------ tests

#[test]
fn every_record_is_written_unchanged_and_in_order() {
    let dir = TempDir::new().unwrap();
    let settings = Settings {
        segment_bytes: MIN_SEGMENT_BYTES,
        ..settings(&dir)
    };
    let mut feed = Feed::new(&settings);
    for round in 0..4000usize {
        feed.commit(4 + (round % 2) as u32, 16 * (1 + round % 500));
        if round % 100 == 0 {
            feed.bank(BankEventKind::Created, round as u64);
            feed.loss(5, 3);
            feed.send(u32::MAX, KIND_CAUGHT_UP, vec![1; 32]);
            // The largest there is, and an empty one.
            feed.commit(2, 1 << 20);
            feed.commit(2, 0);
            // Not faster than any disk.
            wait("the writer", || feed.count(|shared| &shared.queued) == 0);
        }
    }
    let recorded = feed.finish(&dir);
    assert!(recorded.records == recorded.sent);
    assert_eq!((recorded.gaps.len(), recorded.tail), (0, Some(Tail::Whole)));
    let end = recorded.end.unwrap();
    assert_eq!(
        (end.reason, end.dropped, end.unwritten),
        (END_SESSION, 0, 0)
    );
    assert!(recorded.segments > 5, "{}", recorded.segments);
}

/// Records that come while the writer still makes the buffer are taken.
#[test]
fn nothing_is_dropped_while_the_buffer_is_made() {
    let dir = TempDir::new().unwrap();
    let settings = Settings {
        buffer_bytes: settings::DEFAULT_BUFFER_BYTES,
        ..settings(&dir)
    };
    let (host, _) = host();
    let mut recorder = Recorder::with_disk(host, &settings, Files::default()).unwrap();
    let payload = [1; 2000];
    for seq in 0..1200 {
        recorder.on_record(Record {
            kind: KIND_TX_COMMIT,
            flags: 0x8000,
            seq,
            ring_id: 4,
            payload: &payload,
        });
    }
    let blocks = recorder.shared.blocks.load(Ordering::Relaxed);
    assert!(blocks < 511, "too late to say anything");
    drop(recorder);
    let recorded = read(&dir);
    assert_eq!((recorded.records.len(), recorded.gaps.len()), (1200, 0));
}

/// The header carries the subscription as the host got it.
#[test]
fn the_subscription_is_the_one_of_the_settings() {
    let dir = TempDir::new().unwrap();
    let settings = Settings {
        accounts: vec![[3; 32]],
        sub_flags: 3,
        max_account_bytes: 1000,
        ..settings(&dir)
    };
    let feed = Feed::new(&settings);
    let sent = feed.backend.0.lock().unwrap().subscriptions.clone();
    drop(feed);
    let (id, _) = recordings(dir.path()).unwrap().pop_first().unwrap();
    let reader = Reader::open(dir.path(), id).unwrap();
    assert_eq!(sent, [reader.header().subscription.clone()]);
    let view = SubscribeView::parse(&sent[0]).unwrap();
    assert_eq!(view.header.sub_version, SUB_VERSION);
    assert_eq!(
        (view.header.flags, view.header.max_account_bytes),
        (3, 1000)
    );
    assert_eq!(view.owner_programs.get(0), Some(&[0x0E; 32]));
    assert_eq!(view.accounts.get(0), Some(&[3; 32]));
}

/// The disk hangs: the callback goes on, what does not fit is counted
/// exactly and named in the file, and bank events are kept.
#[test]
fn a_disk_that_hangs_makes_a_gap_and_holds_nobody_up() {
    let dir = TempDir::new().unwrap();
    let mut feed = Feed::new(&settings(&dir));
    feed.commit(4, 100);
    feed.faults.hang.store(true, Ordering::SeqCst);
    // 32 MB in a buffer of 16.
    for round in 0..16_000usize {
        feed.commit(4 + (round % 2) as u32, 2000);
        if round % 160 == 0 {
            feed.bank(BankEventKind::Created, round as u64);
        }
        if round == 15_000 {
            feed.loss(5, 9);
        }
    }
    let dropped = feed.count(|shared| &shared.dropped);
    assert!((7_000..9_500).contains(&dropped), "{dropped}");
    assert_eq!(feed.count(|shared| &shared.episodes), 1);
    // It never waits for the disk, which hangs all the time. The bound is
    // wide for a busy test machine.
    assert!(
        feed.longest < Duration::from_millis(100),
        "{:?}",
        feed.longest
    );

    feed.faults.hang.store(false, Ordering::SeqCst);
    wait("the writer", || feed.count(|shared| &shared.queued) == 0);
    for _ in 0..1000 {
        feed.commit(4, 2000);
    }
    assert_eq!(feed.count(|shared| &shared.dropped), dropped);
    let recorded = feed.finish(&dir);

    let end = recorded.end.unwrap();
    assert_eq!((end.dropped, end.unwritten), (dropped, 0));
    // One gap on ring 4. Two on ring 5: the LOSS was kept and stands between
    // them, and the second is at the very end, as no record followed.
    let mut rings: Vec<u32> = recorded.gaps.iter().map(|(ring, _)| *ring).collect();
    rings.sort_unstable();
    assert_eq!(rings, [4, 5, 5]);
    let missing: u64 = recorded.gaps.iter().map(|(_, gap)| gap.records).sum();
    assert_eq!(missing, dropped);
    for (ring, gap) in &recorded.gaps {
        assert_eq!(gap.last_seq - gap.first_seq + 1, gap.records, "ring {ring}");
    }
    // What is not in a gap is there unchanged (`read` checked that every
    // ring is without a hole).
    let mut expected = recorded.sent.clone();
    expected.retain(|(ring, seq, kind, _)| {
        *kind == KIND_LOSS
            || !recorded
                .gaps
                .iter()
                .any(|(of, gap)| of == ring && (gap.first_seq..=gap.last_seq).contains(seq))
    });
    assert!(expected == recorded.records);
    let banks = |records: &[(u32, u64, u16, Vec<u8>)]| {
        records.iter().filter(|r| r.2 == KIND_BANK_EVENT).count()
    };
    assert_eq!(banks(&recorded.records), 100);
}

/// Even the part that is kept for bank events runs out: those are counted
/// and named too, and so is what a dropped LOSS said.
#[test]
fn a_buffer_without_any_room_names_losses_and_events_too() {
    let dir = TempDir::new().unwrap();
    let mut feed = Feed::new(&settings(&dir));
    feed.faults.hang.store(true, Ordering::SeqCst);
    for slot in 0..250_000 {
        feed.bank(BankEventKind::Frozen, slot);
    }
    feed.loss(3, 5);
    feed.loss(3, 6);
    feed.loss(4, u64::MAX);
    let dropped = feed.count(|shared| &shared.dropped);
    assert!(dropped > 1000, "{dropped}");
    feed.faults.hang.store(false, Ordering::SeqCst);
    // So that a slow test machine gets it all to the disk in time.
    wait("the writer", || feed.count(|shared| &shared.queued) == 0);
    let recorded = feed.finish(&dir);
    assert_eq!(recorded.end.unwrap().dropped, dropped);
    let gap = |ring: u32| recorded.gaps.iter().find(|(of, _)| *of == ring).unwrap().1;
    assert_eq!((gap(3).records, gap(3).reported), (dropped - 1, 11));
    assert_eq!(gap(3).last_seq, 249_999);
    assert_eq!(
        gap(4),
        Gap {
            records: 1,
            first_seq: NO_SEQ,
            last_seq: NO_SEQ,
            reported: u64::MAX
        }
    );
}

/// The session ends while the buffer is completely full: the gaps wait for
/// the first block that comes back, and not for long.
#[test]
fn the_last_gaps_wait_for_room_but_not_for_ever() {
    for returned in [true, false] {
        let (full_in, full_out) = sync_channel(1);
        let (empty_in, empty_out) = sync_channel(1);
        let shared = Arc::new(Shared::default());
        shared.give_back(&empty_in, Block::new());
        let mut tape = Tape::new(Arc::clone(&shared), 1, empty_out, full_in);
        let payload = [0; 1000];
        let mut record = Record {
            kind: KIND_BANK_EVENT,
            flags: 0,
            seq: 0,
            ring_id: 3,
            payload: &payload,
        };
        while tape.record(&record, 1) {
            record.seq += 1;
        }
        let writer = std::thread::spawn(move || {
            let mut block: Block = full_out.recv().unwrap();
            std::thread::sleep(Duration::from_millis(50));
            block.clear();
            if returned {
                shared.give_back(&empty_in, block);
            }
            full_out.recv().ok().map(|block| block.entries())
        });
        let start = Instant::now();
        tape.finish(2, Duration::from_millis(500));
        assert!(start.elapsed() < Duration::from_millis(1500));
        assert_eq!(writer.join().unwrap(), returned.then_some(1));
    }
}

/// Writes fail for a while, each after half of its bytes: the file has no
/// trace of it.
#[test]
fn a_failed_write_is_done_again() {
    let dir = TempDir::new().unwrap();
    let settings = Settings {
        segment_bytes: MIN_SEGMENT_BYTES,
        ..settings(&dir)
    };
    let mut feed = Feed::new(&settings);
    let round = |feed: &mut Feed| {
        for _ in 0..1500 {
            feed.commit(4, 2000);
        }
        feed.faults.fail.store(true, Ordering::SeqCst);
        for _ in 0..1500 {
            feed.commit(4, 2000);
        }
        let before = feed.faults.failed.load(Ordering::SeqCst);
        wait("two failures", || {
            feed.faults.failed.load(Ordering::SeqCst) >= before + 2
        });
        feed.faults.fail.store(false, Ordering::SeqCst);
        wait("the writer", || feed.count(|shared| &shared.queued) == 0);
    };
    // Twice, so that the header of a new segment meets it as well.
    round(&mut feed);
    round(&mut feed);
    let log = feed.backend.0.lock().unwrap().log.join("\n");
    assert!(log.contains("trying again every second"), "{log}");
    let recorded = feed.finish(&dir);
    assert!(recorded.records == recorded.sent);
    assert_eq!((recorded.gaps.len(), recorded.tail), (0, Some(Tail::Whole)));
    assert!(recorded.segments >= 3);
}

/// The session ends while the disk refuses everything: the end comes in
/// time and the file can be read.
#[test]
fn the_end_does_not_wait_for_a_disk_that_fails() {
    let dir = TempDir::new().unwrap();
    let mut feed = Feed::new(&settings(&dir));
    for _ in 0..1000 {
        feed.commit(4, 2000);
    }
    wait("the writer", || feed.count(|shared| &shared.queued) == 0);
    feed.faults.fail.store(true, Ordering::SeqCst);
    for _ in 0..3000 {
        feed.commit(4, 2000);
    }
    let start = Instant::now();
    let recorded = feed.finish(&dir);
    let took = start.elapsed();
    assert!(took < Duration::from_millis(1900), "{took:?}");
    assert_eq!(recorded.end, None);
    assert!(matches!(recorded.tail, Some(Tail::Cut { .. })));
    assert!(!recorded.records.is_empty());
    let count = recorded.records.len();
    assert!(recorded.records[..] == recorded.sent[..count]);
}

/// The disk is slow at the end: the file says how much did not make it.
#[test]
fn what_is_left_in_the_buffer_is_counted() {
    let dir = TempDir::new().unwrap();
    let mut feed = Feed::new(&settings(&dir));
    feed.faults.hang.store(true, Ordering::SeqCst);
    for _ in 0..4000 {
        feed.commit(4, 2000);
    }
    let faults = Arc::clone(&feed.faults);
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1300));
        faults.hang.store(false, Ordering::SeqCst);
    });
    let recorded = feed.finish(&dir);
    release.join().unwrap();
    let end = recorded.end.unwrap();
    assert!(end.unwritten > 0);
    assert_eq!(end.records + end.unwritten, 4000);
    assert_eq!((end.dropped, recorded.tail), (0, Some(Tail::Whole)));
}

/// `max_bytes` counts every recording in the directory and is never
/// exceeded; the module stays and records nothing more.
#[test]
fn max_bytes_ends_the_recording() {
    let dir = TempDir::new().unwrap();
    std::fs::write(
        dir.path().join("feed-0000000000000001-000000.mevfeed"),
        vec![0; 2_000_000],
    )
    .unwrap();
    std::fs::write(dir.path().join("other"), vec![0; 2_000_000]).unwrap();
    let settings = Settings {
        max_bytes: Some(10_000_000),
        ..settings(&dir)
    };
    let mut feed = Feed::new(&settings);
    for _ in 0..8000 {
        feed.commit(4, 2000);
        std::thread::sleep(Duration::from_micros(20));
    }
    wait("the end", || {
        feed.recorder.shared.stopped.load(Ordering::Relaxed)
    });
    let written = feed.count(|shared| &shared.written_bytes);
    assert!((6_000_000..=8_000_000).contains(&written), "{written}");
    let taken = feed.count(|shared| &shared.taken);
    feed.commit(4, 2000);
    assert_eq!(feed.count(|shared| &shared.taken), taken);
    wait("the log", || {
        let log = feed.backend.0.lock().unwrap().log.join("\n");
        log.contains("ended, max_bytes is reached")
    });
    drop(feed.recorder);
    // Still within the limit, and the next start is refused.
    let (host, _) = host();
    let full = Settings {
        max_bytes: Some(2_000_000 + written),
        ..settings.clone()
    };
    let refused = Recorder::with_disk(host, &full, Files::default())
        .err()
        .unwrap();
    assert!(refused.to_string().contains("max_bytes is reached already"));

    std::fs::remove_file(dir.path().join("feed-0000000000000001-000000.mevfeed")).unwrap();
    let recorded = read(&dir);
    assert!(recorded.records[..] == feed.sent[..recorded.records.len()]);
    assert_eq!(recorded.end.unwrap().reason, END_MAX_BYTES);
    assert_eq!(recorded.tail, Some(Tail::Whole));
}

#[test]
fn min_free_bytes_ends_the_recording_before_it_is_passed() {
    let dir = TempDir::new().unwrap();
    let settings = Settings {
        min_free_bytes: 1_000_000_000,
        ..settings(&dir)
    };
    let mut feed = Feed::new(&settings);
    feed.faults.free.store(1_000_100_000, Ordering::SeqCst);
    // Fits the 100,000 bytes above the limit, with its margin.
    feed.commit(4, 20_000);
    std::thread::sleep(Duration::from_millis(260));
    feed.commit(4, 100);
    wait("the first block", || {
        feed.count(|shared| &shared.written_records) == 2
    });
    for _ in 0..600 {
        feed.commit(4, 2000);
    }
    wait("the end", || {
        feed.recorder.shared.stopped.load(Ordering::Relaxed)
    });
    let recorded = feed.finish(&dir);
    assert_eq!(recorded.records.len(), 2);
    assert_eq!(recorded.end.unwrap().reason, END_MIN_FREE);

    let (host, _) = host();
    let disk = FaultyDisk(Files::default(), Arc::default());
    disk.1.free.store(1_000_000_000, Ordering::SeqCst);
    let refused = Recorder::with_disk(host, &settings, disk).err().unwrap();
    assert!(
        refused
            .to_string()
            .contains("min_free_bytes is reached already")
    );
}

#[test]
fn max_secs_ends_the_recording_with_and_without_a_feed() {
    for busy in [true, false] {
        let dir = TempDir::new().unwrap();
        let settings = Settings {
            max_secs: Some(1),
            max_bytes: None,
            ..settings(&dir)
        };
        let mut feed = Feed::new(&settings);
        let start = Instant::now();
        feed.commit(4, 100);
        while !feed.recorder.shared.stopped.load(Ordering::Relaxed) {
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(1));
            if busy {
                feed.commit(4, 100);
            }
        }
        assert!(start.elapsed() > Duration::from_millis(900));
        let recorded = feed.finish(&dir);
        assert_eq!(recorded.end.unwrap().reason, END_MAX_SECS);
        assert_eq!(recorded.records.len() > 1, busy);
    }
}

/// The order of the questions, and the mark at the end.
#[test]
fn banks_and_keys_are_read_and_marked() {
    let dir = TempDir::new().unwrap();
    let keys: Vec<[u8; 32]> = (0..150u8).map(|n| [n; 32]).collect();
    let settings = Settings {
        keys: keys.clone(),
        ..settings(&dir)
    };
    let mut feed = Feed::new(&settings);
    // Nothing before the subscription is active, nor for another one.
    feed.active(SUB_VERSION + 1);
    feed.tick();
    assert!(feed.backend.0.lock().unwrap().queries.is_empty());
    feed.active(SUB_VERSION);
    let (kind, id, _) = feed.question(1);
    assert_eq!(kind, mev_api::layout::KIND_GET_BANKS);
    // The runner's own question is none of ours.
    feed.banks_reply(0, 900, &[901], 0);
    feed.banks_reply(id, 90, &[90, 95], REPLY_MORE);
    feed.banks_reply(id, 90, &[91, 93], 0);
    // The keys are read once the root is at 95.
    feed.bank(BankEventKind::Rooted, 94);
    feed.tick();
    assert_eq!(feed.backend.0.lock().unwrap().queries.len(), 1);
    feed.bank(BankEventKind::Rooted, 96);
    let (kind, id, asked) = feed.question(2);
    assert_eq!(kind, mev_api::layout::KIND_GET_ACCOUNTS);
    assert_eq!(asked, keys[..100]);
    feed.accounts_reply(id, REPLY_FROZEN | REPLY_MORE);
    feed.tick();
    assert_eq!(feed.backend.0.lock().unwrap().queries.len(), 2);
    feed.accounts_reply(id, REPLY_FROZEN);
    // An answer that was broken off is asked for again.
    let (_, id, asked) = feed.question(3);
    assert_eq!(asked, keys[100..]);
    feed.accounts_reply(id, REPLY_ABORTED);
    let (_, id, asked) = feed.question(4);
    assert_eq!(asked, keys[100..]);
    assert_eq!(feed.count(|shared| &shared.marks), 0);
    feed.accounts_reply(id, REPLY_FROZEN);
    assert_eq!(feed.count(|shared| &shared.marks), 1);

    // After a loss all of it again.
    feed.loss(4, 1);
    let (kind, id, _) = feed.question(5);
    assert_eq!(kind, mev_api::layout::KIND_GET_BANKS);
    feed.banks_reply(id, 100, &[100], 0);
    let (_, id, asked) = feed.question(6);
    assert_eq!(asked, keys[..100]);
    feed.accounts_reply(id, REPLY_FROZEN);
    let (_, id, _) = feed.question(7);
    feed.accounts_reply(id, REPLY_FROZEN);
    let recorded = feed.finish(&dir);
    let mark = |root_slot, from_slot| Mark {
        root_slot,
        from_slot,
        keys: 150,
    };
    assert_eq!(recorded.marks, [mark(96, 95), mark(100, 100)]);
    assert!(recorded.records == recorded.sent);
}

/// Records the recorder dropped itself make it read again, too, and no
/// mark stands inside a gap.
#[test]
fn own_drops_start_the_reading_again() {
    let dir = TempDir::new().unwrap();
    let mut feed = Feed::new(&settings(&dir));
    feed.active(SUB_VERSION);
    let (_, id, _) = feed.question(1);
    feed.banks_reply(id, 90, &[90], 0);
    feed.tick();
    assert_eq!(feed.count(|shared| &shared.marks), 1);
    feed.faults.hang.store(true, Ordering::SeqCst);
    while feed.count(|shared| &shared.dropped) == 0 {
        feed.commit(4, 2000);
    }
    feed.faults.hang.store(false, Ordering::SeqCst);
    wait("the writer", || feed.count(|shared| &shared.queued) == 0);
    let (_, id, _) = feed.question(2);
    feed.banks_reply(id, 91, &[91], 0);
    feed.tick();
    assert_eq!(feed.count(|shared| &shared.marks), 2);
    assert_eq!(feed.finish(&dir).marks.len(), 2);
}

#[test]
fn a_module_argument_that_is_not_the_settings_file_is_refused() {
    let dir = TempDir::new().unwrap();
    let create = |config: &str| {
        let (host, backend) = host();
        let created = Recorder::create(host, Config::parse(config.as_bytes()).unwrap());
        let log = backend.0.lock().unwrap().log.join("\n");
        assert_eq!(created.is_some(), !log.contains("not started"), "{log}");
        (created.is_some(), log)
    };
    let refused = |config: &str, why: &str| {
        let (created, log) = create(config);
        assert!(!created && log.contains(why), "{config}: {log}");
    };
    refused("", "the one module argument is settings=PATH");
    refused("owners=00", "the one module argument is settings=PATH");
    refused("settings=/none\nowners=", "the one module argument");
    refused("settings=/does/not/exist", "/does/not/exist");
    let path = dir.path().join("settings");
    let config = format!("settings={}", path.display());
    let write = |text: &str| std::fs::write(&path, text).unwrap();
    write("dir=/does/not/exist\nfull_write_set=1\nmax_secs=1\nmin_free_bytes=1");
    refused(&config, "/does/not/exist");
    write(&format!(
        "dir={}\nfull_write_set=1\nmax_secs=1\nmin_free_bytes=18446744073709551615",
        dir.path().display()
    ));
    refused(&config, "min_free_bytes is reached already");
    assert!(recordings(dir.path()).unwrap().is_empty());
    write(&format!(
        "dir={}\nfull_write_set=1\nmax_secs=1\nmin_free_bytes=1\nbuffer_bytes={MIN_BUFFER_BYTES}",
        dir.path().display()
    ));
    assert!(create(&config).0);
    assert_eq!(recordings(dir.path()).unwrap().len(), 1);
    assert!(monotonic_ns() > 0);
}

#[test]
fn settings_files() {
    let dir = TempDir::new().unwrap();
    let (a, b, c) = ("01".repeat(32), "aB".repeat(32), "0c".repeat(32));
    let keys_file = dir.path().join("keys");
    std::fs::write(&keys_file, format!("# pools\n\n{c}\n  {a}  \n")).unwrap();
    let parsed = Settings::parse(&format!(
        r"# a comment
            owners = {a}, {b}
            owners={a}
            accounts={b}
            accounts=
            full_write_set=1
            want_deshred=0
            max_account_bytes=5
            dir=/d
            max_bytes=7
            min_free_bytes=8
            keys_file={}
            stats_secs=0
        ",
        keys_file.display()
    ))
    .unwrap();
    assert_eq!(
        parsed,
        Settings {
            owners: vec![[1; 32], [0xAB; 32]],
            accounts: vec![[0xAB; 32]],
            sub_flags: 1,
            max_account_bytes: 5,
            dir: "/d".into(),
            max_bytes: Some(7),
            max_secs: None,
            min_free_bytes: 8,
            keys: vec![[0xAB; 32], [0x0C; 32], [1; 32]],
            buffer_bytes: settings::DEFAULT_BUFFER_BYTES,
            segment_bytes: settings::DEFAULT_SEGMENT_BYTES,
            stats_secs: 0,
        }
    );

    let good = format!("owners={a}\ndir=/d\nmax_secs=1\nmin_free_bytes=1\n");
    assert!(Settings::parse(&good).is_ok());
    let refused = |text: String, why: &str| {
        let error = Settings::parse(&text).unwrap_err().to_string();
        assert!(error.contains(why), "{text}: {error}");
    };
    refused(good.replace("owners", "#"), "nothing is subscribed");
    refused(good.replace("dir", "#"), "dir must be given");
    refused(good.replace("max_secs", "#"), "max_bytes or max_secs");
    refused(good.replace("min_free", "#"), "min_free_bytes must");
    refused(good.replace("=1\n", "=0\n"), "above 0");
    refused(format!("{good}max_secs=2"), "max_secs is given twice");
    refused(format!("{good}owner={a}"), "unknown key \"owner\"");
    refused(format!("{good}owners={a}0"), "64 hexadecimal digits");
    refused(format!("{good}owners=+{}", &a[1..]), "64 hexadecimal");
    refused(format!("{good}full_write_set=yes"), "not 0 or 1");
    refused(format!("{good}deshred_all=1"), "want_deshred=1");
    let with_deshred_all =
        Settings::parse(&format!("{good}want_deshred=1\ndeshred_all=1\n")).unwrap();
    assert_eq!(
        with_deshred_all.sub_flags,
        mev_api::wire::SUB_WANT_DESHRED | mev_api::wire::SUB_DESHRED_ALL
    );
    refused(format!("{good}buffer_bytes=1"), "16842752");
    refused(format!("{good}segment_bytes=1"), "4210688");
    refused(format!("{good}max_bytes=+5"), "max_bytes");
    refused(format!("{good}max_account_bytes=4294967296"), "2^32");
    refused(format!("{good}word"), "line 5 is not key=value");
    std::fs::write(&keys_file, "zz").unwrap();
    refused(
        format!("{good}keys_file={}", keys_file.display()),
        "line 1 is not a key",
    );
    assert_eq!(MIN_BUFFER_BYTES, 16_842_752);
    assert_eq!(MIN_SEGMENT_BYTES, 4_210_688);
}

/// Types of the entries, and how reading ended.
fn entry_types(dir: &TempDir) -> (Vec<(u8, u32)>, Option<Tail>) {
    let (id, _) = recordings(dir.path()).unwrap().into_iter().next().unwrap();
    let mut reader = Reader::open(dir.path(), id).unwrap();
    let mut found = Vec::new();
    while let Some(entry) = reader.next_entry().unwrap() {
        found.push((entry.head.entry_type, entry.head.ring));
    }
    (found, reader.tail())
}

fn bytes_in(dir: &TempDir) -> u64 {
    std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap().len())
        .sum()
}

/// Records up to the point where the next block needs a new segment, with a
/// header that is longer than that block. `max_bytes` follows from the
/// bytes so far, those of the block and those of the header.
fn limit_at_a_new_segment(max_bytes: impl Fn(u64, u64, u64) -> u64) -> (TempDir, u64) {
    let dir = TempDir::new().unwrap();
    let mut settings = settings(&dir);
    settings.accounts = (0..300u32)
        .map(|n| {
            let mut key = [0; 32];
            key[..4].copy_from_slice(&n.to_le_bytes());
            key
        })
        .collect();
    settings.segment_bytes = MIN_SEGMENT_BYTES;
    let header = Header {
        file_kind: FILE_RECORDING,
        recording_id: 1,
        segment: 0,
        feed_version: 0,
        shred_version: 0,
        generation: 7,
        mono_ns: 0,
        real_ns: 0,
        identity: [0; 32],
        subscription: subscription(&settings).unwrap(),
    };
    let header = header.encode().unwrap().len() as u64;
    let (so_far, block) = (header + 4 * (64 + (1 << 20)), 64 + 8000);
    assert!(so_far <= MIN_SEGMENT_BYTES && so_far + block > MIN_SEGMENT_BYTES);
    assert!(header > block);
    let max_bytes = max_bytes(so_far, block, header);
    settings.max_bytes = Some(max_bytes);
    let mut feed = Feed::new(&settings);
    for _ in 0..4 {
        feed.commit(4, 1 << 20);
    }
    feed.commit(4, 8000);
    std::thread::sleep(Duration::from_millis(300));
    // Hands over the block before it, which is old enough now.
    feed.commit(4, 8);
    std::thread::sleep(Duration::from_millis(400));
    drop(feed.recorder);
    (dir, max_bytes)
}

/// The next block would fit, the header of its new file not: no such file
/// is made, and the recording has its end.
#[test]
fn a_limit_at_a_new_segment_has_a_readable_end() {
    let (dir, max_bytes) =
        limit_at_a_new_segment(|so_far, block, header| so_far + (block + header) / 2 + 136);
    let (found, tail) = entry_types(&dir);
    assert_eq!(found.last(), Some(&(ENTRY_END, 0)));
    assert_eq!((found.len(), tail), (5, Some(Tail::Whole)));
    assert_eq!(recordings(dir.path()).unwrap().into_values().max(), Some(1));
    assert!(bytes_in(&dir) <= max_bytes);
}

#[test]
fn max_bytes_holds_at_a_new_segment() {
    let (dir, max_bytes) =
        limit_at_a_new_segment(|so_far, block, header| so_far + block + header / 2 + 2096);
    let total = bytes_in(&dir);
    assert!(total <= max_bytes, "{} bytes over", total - max_bytes);
    assert_eq!(entry_types(&dir).0.last(), Some(&(ENTRY_END, 0)));
}

/// A new file is made, the disk refuses its header, and then its space is
/// used up: nothing is written where the header belongs.
#[test]
fn the_end_is_never_written_in_place_of_a_header() {
    let dir = TempDir::new().unwrap();
    let mut feed = Feed::new(&Settings {
        segment_bytes: MIN_SEGMENT_BYTES,
        ..settings(&dir)
    });
    for _ in 0..4 {
        feed.commit(4, 1 << 20);
    }
    std::thread::sleep(Duration::from_millis(300));
    feed.tick();
    wait("four blocks", || {
        feed.count(|shared| &shared.written_records) == 5
    });
    feed.faults.fail.store(true, Ordering::SeqCst);
    feed.commit(4, 1 << 20);
    std::thread::sleep(Duration::from_millis(300));
    feed.tick();
    wait("a failure", || {
        feed.faults.failed.load(Ordering::SeqCst) > 0
    });
    feed.faults.free.store(1, Ordering::SeqCst);
    feed.faults.fail.store(false, Ordering::SeqCst);
    wait("the end", || {
        feed.recorder.shared.stopped.load(Ordering::Relaxed)
    });
    drop(feed.recorder);
    assert_eq!(recordings(dir.path()).unwrap().into_values().max(), Some(2));
    let (found, tail) = entry_types(&dir);
    assert_eq!((found.len(), tail), (5, Some(Tail::Whole)));
    let log = feed.backend.0.lock().unwrap().log.join("\n");
    assert!(log.contains("the end: no room for the header"), "{log}");
}

/// The rings that lost records are quiet when the mark comes.
#[test]
fn no_gap_from_before_a_mark_stands_behind_it() {
    let dir = TempDir::new().unwrap();
    let mut feed = Feed::new(&settings(&dir));
    feed.active(SUB_VERSION);
    let (_, id, _) = feed.question(1);
    feed.banks_reply(id, 90, &[90], 0);
    feed.tick();
    feed.faults.hang.store(true, Ordering::SeqCst);
    while feed.count(|shared| &shared.dropped) == 0 {
        feed.commit(4, 2000);
    }
    feed.commit(5, 2000);
    feed.faults.hang.store(false, Ordering::SeqCst);
    wait("the writer", || feed.count(|shared| &shared.queued) == 0);
    let (_, id, _) = feed.question(2);
    feed.banks_reply(id, 91, &[91], 0);
    feed.tick();
    assert_eq!(feed.count(|shared| &shared.marks), 2);
    feed.commit(4, 10);
    feed.commit(5, 10);
    drop(feed.recorder);
    let (found, _) = entry_types(&dir);
    let places =
        |of: u8| -> Vec<usize> { (0..found.len()).filter(|at| found[*at].0 == of).collect() };
    let (marks, gaps) = (places(ENTRY_MARK), places(ENTRY_GAP));
    assert_eq!((marks.len(), gaps.len()), (2, 2));
    assert!(gaps.iter().all(|gap| *gap < marks[1]), "{gaps:?} {marks:?}");
}

/// No room for a gap: no mark either, until there is.
#[test]
fn a_mark_waits_for_the_gaps_before_it() {
    let (full_in, full_out) = sync_channel(1);
    let (empty_in, empty_out) = sync_channel(1);
    let shared = Arc::new(Shared::default());
    shared.give_back(&empty_in, Block::new());
    let mut tape = Tape::new(Arc::clone(&shared), 1, empty_out, full_in);
    let payload = [0; 1000];
    let mut record = Record {
        kind: KIND_BANK_EVENT,
        flags: 0,
        seq: 0,
        ring_id: 3,
        payload: &payload,
    };
    while tape.record(&record, 1) {
        record.seq += 1;
    }
    let mark = Mark::default();
    assert!(!tape.mark(&mark, 2));
    let mut block = full_out.try_recv().unwrap();
    block.clear();
    shared.give_back(&empty_in, block);
    assert!(tape.mark(&mark, 3));
    tape.finish(4, Duration::ZERO);
    let block = full_out.try_recv().unwrap();
    assert_eq!((block.entries(), block.records()), (2, 0));
}

/// The feed thread leaves a block alone that the writer has not counted
/// yet: it may still be on its way into the channel.
#[test]
fn only_a_counted_block_is_received() {
    let (full_in, _full_out) = sync_channel(2);
    let (empty_in, empty_out) = sync_channel(2);
    let shared = Arc::new(Shared::default());
    let mut tape = Tape::new(Arc::clone(&shared), 2, empty_out, full_in);
    let record = Record {
        kind: KIND_BANK_EVENT,
        flags: 0,
        seq: 0,
        ring_id: 3,
        payload: &[0; 16],
    };
    empty_in.try_send(Block::new()).unwrap();
    assert!(!tape.record(&record, 1));
    shared.give_back(&empty_in, Block::new());
    assert!(tape.record(&record, 2));
}

/// Hangs, failures, limits and losses in any order: every record that was
/// sent is in the file as it was or named by a gap, and no limit is passed.
/// `R_WORLDS` sets the number of random sequences.
#[test]
fn random_sequences_lose_nothing_silently() {
    let worlds: u64 = std::env::var("R_WORLDS").map_or(10, |n| n.parse().unwrap());
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut random = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 9) % n
    };
    let (mut dropped, mut gaps, mut segments, mut marks, mut records) = (0, 0, 0, 0, 0);
    for world in 0..worlds {
        let dir = TempDir::new().unwrap();
        let mut settings = settings(&dir);
        settings.segment_bytes = MIN_SEGMENT_BYTES + random(3_000_000);
        if random(4) == 0 {
            settings.max_bytes = Some(5_000_000 + random(40_000_000));
        }
        let mut feed = Feed::new(&settings);
        feed.active(SUB_VERSION);
        let mut answered = 0;
        for _ in 0..random(12) + 3 {
            match random(6) {
                0 | 1 => feed.faults.hang.store(true, Ordering::SeqCst),
                2 => feed.faults.fail.store(true, Ordering::SeqCst),
                3 => std::thread::sleep(Duration::from_millis(random(300))),
                _ => {
                    feed.faults.hang.store(false, Ordering::SeqCst);
                    feed.faults.fail.store(false, Ordering::SeqCst);
                }
            }
            let size = [16, 200, 2000, 30_000, 900_000][random(5) as usize];
            for _ in 0..random(if size > 100_000 { 30 } else { 2500 }) {
                let ring = 3 + random(5) as u32;
                match random(40) {
                    0 => {
                        let slot = random(1000);
                        feed.bank(BankEventKind::Rooted, slot);
                    }
                    1 => feed.loss(ring, 5),
                    2 => feed.send(0, KIND_CAUGHT_UP, vec![0; 32]),
                    _ => feed.commit(ring, 16 + random(size) as usize),
                }
                if random(200) == 0 {
                    std::thread::sleep(Duration::from_micros(random(3000)));
                }
            }
            let queries = feed.backend.0.lock().unwrap().queries.clone();
            if queries.len() > answered {
                answered = queries.len();
                feed.banks_reply(queries[answered - 1].1, 90, &[90], 0);
                feed.tick();
            }
        }
        feed.faults.hang.store(false, Ordering::SeqCst);
        if random(3) > 0 {
            feed.faults.fail.store(false, Ordering::SeqCst);
        }
        let before = feed.count(|shared| &shared.dropped);
        // `read` checks that every missing sequence is named by a gap.
        let recorded = feed.finish(&dir);
        let mut sent = recorded.sent.iter();
        for record in &recorded.records {
            assert!(sent.any(|of| of == record), "world {world}");
        }
        if let Some(end) = recorded.end
            && end.reason == END_SESSION
        {
            assert!(end.dropped >= before, "world {world}");
            if end.unwritten == 0 {
                let named: u64 = recorded.gaps.iter().map(|gap| gap.1.records).sum();
                assert_eq!(named, end.dropped, "world {world}");
                let count = recorded.sent.len() as u64;
                assert_eq!(end.records + end.dropped, count, "world {world}");
            }
        }
        assert!(
            bytes_in(&dir) <= settings.max_bytes.unwrap(),
            "world {world}"
        );
        dropped += before;
        gaps += recorded.gaps.len();
        segments += recorded.segments;
        marks += recorded.marks.len();
        records += recorded.records.len();
    }
    println!(
        "{worlds} sequences: {records} records, {dropped} dropped, {gaps} gaps, {segments} \
         segments, {marks} marks"
    );
}
