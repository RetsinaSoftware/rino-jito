//! Host acceptance regressions through the normal entry points: a real
//! runner over the control socket with `RunnerRegions` and the WP1
//! consumers, and real publishing threads.
//!
//! Every record a test publishes carries its own oracle. On the pool rings
//! it is a typed `TX_COMMIT` (body omitted) with one stored account: the
//! account's pubkey is the test key and its `lamports` the publishing
//! thread's counter, both repeated in the signature, and `commit_seq` is
//! the reserved position. On ring 2 it is a typed `ACCOUNT_WRITE` with the
//! same key, counter and `commit_seq`.
#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use {
    common::*,
    mev_api::{
        access::{Load32, Load64},
        control::{DetachReason, Frame, RejectCode},
        layout::{FIRST_POOL_RING, LayoutConfig, RING_EVENTS, RING_STANDALONE_STORES},
        shm::RunnerRing,
        wire::{
            AccountWrite, DirectError, ERR_IX_NONE, FeedPrefix, FeedRecord, KIND_ACCOUNT_WRITE,
            KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT, TX_INDEX_UNKNOWN, TxCommit, TxCommitEncoder,
            encode_account_write_direct,
        },
    },
    mev_host::{FeedReservation, Host, Publish, Publisher, StandaloneOutcome},
    std::{
        collections::HashSet,
        io::Write as _,
        net::Shutdown,
        path::Path,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
            mpsc,
        },
        thread,
        time::{Duration, Instant},
    },
};

/// Exact body of a data-less `ACCOUNT_WRITE` (ring 2).
const WRITE: usize = FeedPrefix::SIZE + AccountWrite::SIZE;
/// Exact body of a `TX_COMMIT` with no body and one data-less account.
const COMMIT: usize = TxCommit::SIZE + AccountWrite::SIZE;

fn key(tag: u8) -> [u8; 32] {
    [tag; 32]
}

fn prefix(seq: u64) -> FeedPrefix {
    FeedPrefix {
        publish_ns: 0,
        slot: 1,
        bank_id: 1,
        commit_seq: seq,
    }
}

fn account(key: [u8; 32], n: u64) -> AccountWrite {
    AccountWrite {
        pubkey: key,
        lamports: n,
        ..AccountWrite::ZERO
    }
}

/// The signature of the oracle commit: the key, then the counter.
fn signature(key: [u8; 32], n: u64) -> [u8; 64] {
    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&key);
    signature[32..40].copy_from_slice(&n.to_le_bytes());
    signature
}

/// A typed `TX_COMMIT` for a pool ring: one stored account `key` with the
/// publishing thread's counter `n`, at `commit_seq` `seq`.
fn tx_commit(out: &mut [u8], seq: u64, key: [u8; 32], n: u64) -> Option<usize> {
    let fixed = TxCommit {
        prefix: prefix(seq),
        signature: signature(key, n),
        tx_index: TX_INDEX_UNKNOWN,
        err_ix: ERR_IX_NONE,
        ..TxCommit::ZERO
    };
    let mut encoder = TxCommitEncoder::new(out, &fixed).ok()?;
    encoder.write(&account(key, n), &[]).ok()?;
    encoder.finish().ok()
}

/// A typed `ACCOUNT_WRITE` for ring 2, encoded straight into its record.
fn account_write(
    record: &mut FeedReservation<'_>,
    seq: u64,
    key: [u8; 32],
    n: u64,
) -> Result<(), DirectError> {
    encode_account_write_direct(record, &prefix(seq), &account(key, n), &[]).map(|_| ())
}

/// What an oracle record says: `key` published at `seq` as counter `n`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Write {
    key: [u8; 32],
    seq: u64,
    n: u64,
}

fn parse_commit(payload: &[u8]) -> Write {
    let Ok(FeedRecord::TxCommit(commit)) = FeedRecord::parse_exact(KIND_TX_COMMIT, payload) else {
        panic!("not a TX_COMMIT")
    };
    let fixed = commit.fixed;
    assert!(fixed.body_omitted() && fixed.is_ok() && !fixed.writes_truncated());
    let mut writes = commit.writes();
    let write = writes.next().expect("one stored account").fixed;
    assert!(writes.next().is_none(), "exactly one stored account");
    assert_eq!(fixed.signature, signature(write.pubkey, write.lamports));
    Write {
        key: write.pubkey,
        seq: fixed.prefix.commit_seq,
        n: write.lamports,
    }
}

fn parse_write(payload: &[u8]) -> Write {
    let Ok(FeedRecord::AccountWrite(record)) = FeedRecord::parse_exact(KIND_ACCOUNT_WRITE, payload)
    else {
        panic!("not an ACCOUNT_WRITE")
    };
    Write {
        key: record.write.fixed.pubkey,
        seq: record.prefix.commit_seq,
        n: record.write.fixed.lamports,
    }
}

/// Every `TX_COMMIT` now on pool ring `ring`; a loss fails the test.
fn take_commits(ring: &mut RunnerRing, into: &mut Vec<Write>) {
    for item in drain(ring) {
        match item {
            Item::Record {
                kind: KIND_TX_COMMIT,
                payload,
                ..
            } => into.push(parse_commit(&payload)),
            Item::Record { kind, .. } => panic!("unexpected kind {kind}"),
            Item::Loss { lost } => panic!("{lost} records lost"),
        }
    }
}

/// The `SUBSCRIPTION_ACTIVE` watermarks on ring 3, by version.
fn take_actives(events: &mut RunnerRing, into: &mut Vec<(u64, u64)>) {
    for item in drain(events) {
        if let Item::Record {
            kind: KIND_SUBSCRIPTION_ACTIVE,
            payload,
            ..
        } = item
        {
            let Ok(FeedRecord::SubscriptionActive(active)) =
                FeedRecord::parse_exact(KIND_SUBSCRIPTION_ACTIVE, &payload)
            else {
                panic!("not a SUBSCRIPTION_ACTIVE")
            };
            into.push((active.sub_version, active.prefix.commit_seq));
        }
    }
}

/// Records of one thread appear in publication order: `commit_seq` and the
/// thread's counter both strictly increase, with no gap in the counter.
fn assert_in_order(writes: &[Write]) {
    for pair in writes.windows(2) {
        assert!(pair[1].seq > pair[0].seq, "{pair:?}");
        assert_eq!(pair[1].n, pair[0].n + 1, "{pair:?}");
    }
}

/// Asks the host to stop if a test fails before its own shutdown.
struct StopOnDrop(Arc<Host>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.request_shutdown();
    }
}

/// A real publishing thread: every 200 µs one tap, which publishes one
/// `TX_COMMIT` for each key of `keys` its pinned filter selects.
struct Streamer {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<Streamed>>,
}

#[derive(Debug, Default)]
struct Streamed {
    published: u64,
    not_published: u64,
}

fn stream(host: &Arc<Host>, keys: &[[u8; 32]]) -> Streamer {
    let (host, keys) = (Arc::clone(host), keys.to_vec());
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let thread = thread::spawn(move || {
        let mut publisher = host.publisher();
        let mut out = Streamed::default();
        let mut n = 0;
        while !flag.load(Relaxed) {
            if let Some(mut tap) = publisher.tap() {
                for &key in &keys {
                    if !tap.filter().is_account(&key) {
                        continue;
                    }
                    let seq = tap.reserve_seq(1);
                    n += 1;
                    match tap.publish(KIND_TX_COMMIT, COMMIT, |body, _| {
                        tx_commit(body, seq, key, n)
                    }) {
                        Publish::Published { .. } => out.published += 1,
                        _ => out.not_published += 1,
                    }
                }
            }
            thread::sleep(Duration::from_micros(200));
        }
        out
    });
    Streamer {
        stop,
        thread: Some(thread),
    }
}

impl Streamer {
    fn finish(mut self) -> Streamed {
        self.stop.store(true, Relaxed);
        self.thread.take().unwrap().join().unwrap()
    }
}

impl Drop for Streamer {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A tap held on its own thread until released, for at most [`DEADLINE`]
/// (also when the test fails and never releases it). Returns the
/// generation it pinned.
fn hold_tap(host: &Arc<Host>) -> (mpsc::Sender<()>, thread::JoinHandle<()>, u64) {
    let host = Arc::clone(host);
    let (release, released) = mpsc::channel::<()>();
    let (pinned, is_pinned) = mpsc::channel();
    let holder = thread::spawn(move || {
        let mut publisher = host.publisher();
        let tap = publisher.tap().unwrap();
        pinned.send(tap.generation()).unwrap();
        let _ = released.recv_timeout(DEADLINE);
        drop(tap);
    });
    let generation = is_pinned.recv_timeout(DEADLINE).unwrap();
    (release, holder, generation)
}

/// CPU time (clock ticks) of every `mevSession` thread of this process, by
/// thread id.
fn session_cpu_ticks() -> Vec<(u32, u64)> {
    std::fs::read_dir("/proc/self/task")
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let comm = std::fs::read_to_string(entry.path().join("comm")).ok()?;
            if comm.trim_end() != "mevSession" {
                return None;
            }
            let tid = entry.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(entry.path().join("stat")).ok()?;
            // Fields after the command: state is the first, utime the 12th
            // and stime the 13th.
            let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
            let utime: u64 = fields.get(11)?.parse().ok()?;
            let stime: u64 = fields.get(12)?.parse().ok()?;
            Some((tid, utime + stime))
        })
        .collect()
}

/// The most CPU any one `mevSession` thread used over `window`, in clock
/// ticks, while `during` runs every 10 ms.
fn busiest_session_thread(window: Duration, mut during: impl FnMut()) -> u64 {
    let before = session_cpu_ticks();
    let started = Instant::now();
    while started.elapsed() < window {
        during();
        thread::sleep(Duration::from_millis(10));
    }
    session_cpu_ticks()
        .into_iter()
        .filter_map(|(tid, after)| {
            let (_, start) = before.iter().find(|(old, _)| *old == tid)?;
            Some(after.saturating_sub(*start))
        })
        .max()
        .unwrap_or(0)
}

// ----- liveness under live publication -----

/// A connection that sent only part of its Hello, and a runner that got
/// its Welcome but never announces ready, while the live session is
/// subscribed and fed by a real publisher: the live session keeps its
/// heartbeat through more than five heartbeat timeouts and keeps receiving
/// every record in order; the partial Hello is refused at its deadline and
/// the unready runner is detached with `WATCHDOG_TIMEOUT` at its own.
#[test]
fn stalled_handshakes_never_starve_the_live_subscriber() {
    let dir = TestDir::new();
    let mut config = config(&dir);
    config.timing.hello_deadline_ns = 1_000_000_000;
    config.timing.ready_deadline_ns = 1_000_000_000;
    config.timing.heartbeat_timeout_ns = 250_000_000;
    let host = start(config);
    let _stop = StopOnDrop(Arc::clone(&host));
    let mut live = attach(&host, &dir.socket());
    let mut events = live.ring(RING_EVENTS);
    let mut pool = live.ring(POOL_RING);
    let k = key(1);
    live.subscribe(1, 0, &[k]);
    wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
    let streamer = stream(&host, &[k]);

    // Part of a Hello, then nothing.
    let mut partial = connect(&dir.socket());
    partial.write_all(&hello_frame()[..4]).unwrap();
    // A Welcome, never followed by ready.
    let mut unready = greet(&dir.socket()).runner();
    assert_eq!(unready.generation, 2);

    let mut writes = Vec::new();
    let stalled = Instant::now();
    while stalled.elapsed() < Duration::from_millis(1_500) {
        live.beat();
        take_commits(&mut pool, &mut writes);
        let status = host.status();
        assert!(status.attached);
        assert_eq!(status.generation, 1, "the live session was kept");
        thread::sleep(Duration::from_millis(10));
    }
    let during = writes.len();
    assert!(during > 100, "only {during} records during the stall");

    let frame = read_frame(&mut partial).expect("a Reject for the partial Hello");
    match Frame::parse(&frame).unwrap() {
        Frame::Reject(reject) => {
            assert_eq!(reject.reject_code(), Some(RejectCode::ProtocolOrVersion))
        }
        other => panic!("expected Reject, got {other:?}"),
    }
    assert_eq!(unready.detach_reason(), Some(DetachReason::WatchdogTimeout));
    assert!(live.quiet_for(Duration::ZERO), "no Detach for the live one");

    let streamed = streamer.finish();
    take_commits(&mut pool, &mut writes);
    assert_eq!(streamed.not_published, 0);
    assert_eq!(writes.len() as u64, streamed.published);
    assert!(writes.iter().all(|write| write.key == k));
    assert_in_order(&writes);
    let totals = host.status().totals;
    assert_eq!(totals.detaches.iter().sum::<u64>(), 0);
    assert_eq!(totals.attaches, 1);
    host.shutdown();
}

/// Heartbeats keep a session through six heartbeat timeouts; once they
/// stop, the watchdog detaches it with `WATCHDOG_TIMEOUT`, no earlier than
/// one timeout after the last heartbeat.
#[test]
fn heartbeats_hold_the_session_and_silence_ends_it_at_the_watchdog() {
    const TIMEOUT: Duration = Duration::from_millis(200);
    let dir = TestDir::new();
    let mut config = config(&dir);
    config.timing.heartbeat_timeout_ns = 200_000_000;
    let host = start(config);
    let _stop = StopOnDrop(Arc::clone(&host));
    let mut runner = attach(&host, &dir.socket());

    let beating = Instant::now();
    let mut last_beat = Instant::now();
    while beating.elapsed() < TIMEOUT * 6 {
        runner.beat();
        last_beat = Instant::now();
        thread::sleep(Duration::from_millis(20));
        assert!(host.status().attached, "detached while beating");
    }
    assert!(runner.quiet_for(Duration::ZERO));

    assert_eq!(runner.detach_reason(), Some(DetachReason::WatchdogTimeout));
    let silent = last_beat.elapsed();
    assert!(silent >= TIMEOUT, "detached after {silent:?}");
    wait_until("the detach", || !host.status().attached);
    let totals = host.status().totals;
    assert_eq!(
        totals.detaches[DetachReason::WatchdogTimeout.to_wire() as usize],
        1
    );
    assert_eq!(totals.detaches.iter().sum::<u64>(), 1);
    host.shutdown();
}

// ----- attach back-off -----

/// Greets until a Welcome, counting `RateLimit` refusals. Returns the
/// promoted runner, the refusals, and when the successful greet started
/// (no later than the host's Welcome) and returned (no earlier).
fn admitted(host: &Host, path: &Path) -> (Runner, u32, Instant, Instant) {
    let deadline = Instant::now() + DEADLINE;
    let mut refused = 0;
    loop {
        assert!(Instant::now() < deadline, "never admitted");
        let started = Instant::now();
        match greet(path) {
            Greeting::Welcome(runner) => {
                let returned = Instant::now();
                runner.control.announce_ready();
                wait_until("promotion", || {
                    let status = host.status();
                    status.attached && status.generation == runner.generation
                });
                return (*runner, refused, started, returned);
            }
            Greeting::Reject(Some(RejectCode::RateLimit)) => {
                refused += 1;
                thread::sleep(Duration::from_millis(5));
            }
            Greeting::Reject(code) => panic!("rejected with {code:?}"),
            Greeting::Closed => panic!("closed"),
        }
    }
}

/// The attach rate limit (3.3 step 3) with small equivalents of the
/// defaults: interval 50 ms, cap 400 ms, short session 300 ms. Each short
/// session doubles the wait (100, 200, 400) up to the cap (400 again); a
/// session longer than the short-session time resets it, so the next
/// attach is admitted at once and the next short one waits 100 ms again,
/// not the capped 400.
#[test]
fn short_sessions_back_off_exponentially_to_the_cap_and_recover() {
    const MS: u64 = 1_000_000;
    let dir = TestDir::new();
    let mut config = config(&dir);
    config.timing.attach_interval_ns = 50 * MS;
    config.timing.attach_backoff_max_ns = 400 * MS;
    config.timing.short_session_ns = 300 * MS;
    let host = start(config);
    let _stop = StopOnDrop(Arc::clone(&host));
    let slack = Duration::from_millis(300);

    let (mut runner, _, mut previous_start, _) = admitted(&host, &dir.socket());
    for wait_ms in [100, 200, 400, 400] {
        let wait = Duration::from_millis(wait_ms);
        drop(runner);
        wait_until("the detach", || !host.status().attached);
        let (next, refused, started, returned) = admitted(&host, &dir.socket());
        let gap = returned - previous_start;
        assert!(refused > 0, "wait {wait_ms} ms: admitted at once");
        assert!(gap >= wait, "wait {wait_ms} ms: admitted after {gap:?}");
        assert!(
            gap < wait + slack,
            "wait {wait_ms} ms: admitted after {gap:?}"
        );
        (runner, previous_start) = (next, started);
    }

    // A long session resets the wait.
    thread::sleep(Duration::from_millis(500));
    drop(runner);
    wait_until("the detach", || !host.status().attached);
    let (runner, refused, started, _) = admitted(&host, &dir.socket());
    assert_eq!(refused, 0, "admitted at once after a long session");
    drop(runner);
    wait_until("the detach", || !host.status().attached);
    let (runner, refused, _, returned) = admitted(&host, &dir.socket());
    let gap = returned - started;
    assert!(refused > 0);
    assert!(
        gap >= Duration::from_millis(100) && gap < Duration::from_millis(400),
        "after recovery the wait restarts at 100 ms: {gap:?}"
    );
    let totals = host.status().totals;
    assert_eq!(totals.attaches, 7);
    assert_eq!(totals.detaches[0], 6, "every end was a disconnect");
    drop(runner);
    host.shutdown();
}

// ----- pool ownership -----

fn layout_with(feed_ring_count: u32, query_ring_bytes: u64) -> LayoutConfig {
    LayoutConfig {
        feed_ring_count,
        query_ring_bytes,
        ..layout()
    }
}

/// With K = 4 there is no pool ring: every tap publish is `NoRing`,
/// counted exactly and mirrored into V for the runner, whatever the query
/// ring size; nothing is claimed and the watermark stays at the fixed
/// rings. The session itself is unaffected: a standalone store still
/// reaches ring 2 with its typed key and `commit_seq`.
#[test]
fn no_ring_at_four_feed_rings_is_counted_exactly_for_any_query_ring() {
    for query_ring_bytes in [4_096, 65_536] {
        let dir = TestDir::new();
        let mut config = config(&dir);
        config.layout = layout_with(4, query_ring_bytes);
        let host = start(config);
        let _stop = StopOnDrop(Arc::clone(&host));
        let runner = attach(&host, &dir.socket());
        let mut ring2 = runner.ring(RING_STANDALONE_STORES);
        let mut publisher = host.publisher();
        for n in 1..=3 {
            let mut tap = publisher.tap().unwrap();
            let seq = tap.reserve_seq(1);
            let outcome = tap.publish(KIND_TX_COMMIT, COMMIT, |body, _| {
                tx_commit(body, seq, key(9), n)
            });
            assert_eq!(outcome, Publish::NoRing, "query ring {query_ring_bytes}");
        }
        assert_eq!(publisher.ring_id(), None);
        let status = host.status();
        assert_eq!(status.feed_rings, 4);
        assert_eq!(status.pool_rings_claimed, 0);
        assert_eq!(status.totals.dropped_no_ring, 3);
        wait_until("the mirrored no-ring count", || {
            runner.control.dropped_no_ring.load_seq_cst() == 3
        });
        assert_eq!(
            runner.control.rings_high_watermark.load_seq_cst(),
            FIRST_POOL_RING
        );

        let standalone = publisher.standalone().unwrap();
        let outcome = standalone.publish(1, |batch| {
            let seq = batch.first_seq();
            let published = batch.publish(KIND_ACCOUNT_WRITE, WRITE, |body, _| {
                account_write(body, seq, key(9), 4)
            });
            assert!(matches!(published, Publish::Published { .. }));
        });
        let StandaloneOutcome::Locked { first_seq } = outcome else {
            panic!("{outcome:?}")
        };
        let write = parse_write(&wait_record(&mut ring2, KIND_ACCOUNT_WRITE));
        assert_eq!((write.key, write.seq, write.n), (key(9), first_seq, 4));
        assert_eq!(host.status().totals.dropped_no_ring, 3);
        drop(publisher);
        drop(runner);
        host.shutdown();
    }
}

/// Two pool rings: two publishers own them outright, a third gets `NoRing`
/// (counted once per refused publish); when an owner is dropped its ring
/// returns to the pool and the waiting thread takes that ring at its next
/// publish. The consumer of the returned ring sees the first owner's
/// records and then the new owner's, with continuous ring sequence (no
/// loss, no duplicate), each thread's records in its own order.
#[test]
fn pool_rings_are_owned_exhausted_and_returned_without_loss() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let _stop = StopOnDrop(Arc::clone(&host));
    let runner = attach(&host, &dir.socket());
    let publish = |publisher: &mut Publisher, tag: u8, n: u64| {
        let mut tap = publisher.tap().unwrap();
        let seq = tap.reserve_seq(1);
        tap.publish(KIND_TX_COMMIT, COMMIT, |body, _| {
            tx_commit(body, seq, key(tag), n)
        })
    };
    let (mut a, mut b, mut c) = (host.publisher(), host.publisher(), host.publisher());
    for n in 1..=3 {
        assert!(matches!(publish(&mut a, 1, n), Publish::Published { .. }));
        assert!(matches!(publish(&mut b, 2, n), Publish::Published { .. }));
    }
    let (ring_a, ring_b) = (a.ring_id().unwrap(), b.ring_id().unwrap());
    assert_eq!((ring_a, ring_b), (POOL_RING, POOL_RING + 1));
    assert_eq!(publish(&mut c, 3, 1), Publish::NoRing);
    assert_eq!(publish(&mut c, 3, 1), Publish::NoRing);
    let status = host.status();
    assert_eq!(status.pool_rings_claimed, 2);
    assert_eq!(status.totals.dropped_no_ring, 2);
    assert_eq!(status.rings_high_watermark, layout().feed_ring_count);

    drop(a);
    assert_eq!(host.status().pool_rings_claimed, 1);
    for n in 1..=3 {
        assert!(matches!(publish(&mut c, 3, n), Publish::Published { .. }));
    }
    assert_eq!(c.ring_id(), Some(ring_a), "the returned ring is reused");
    assert_eq!(host.status().pool_rings_claimed, 2);

    let mut ring = runner.ring(ring_a);
    let mut items = Vec::new();
    wait_until("six records on the reused ring", || {
        items.extend(drain(&mut ring));
        items.len() >= 6
    });
    let mut previous_seq = None;
    let mut writes = Vec::new();
    for item in items {
        let Item::Record { kind, seq, payload } = item else {
            panic!("loss on a returned ring")
        };
        assert_eq!(kind, KIND_TX_COMMIT);
        if let Some(previous) = previous_seq {
            assert_eq!(seq, previous + 1, "ring sequence continues");
        }
        previous_seq = Some(seq);
        writes.push(parse_commit(&payload));
    }
    let owners: Vec<_> = writes.iter().map(|write| (write.key[0], write.n)).collect();
    assert_eq!(owners, [(1, 1), (1, 2), (1, 3), (3, 1), (3, 2), (3, 3)]);
    assert!(writes.windows(2).all(|pair| pair[1].seq > pair[0].seq));
    drop((b, c));
    assert_eq!(host.status().pool_rings_claimed, 0);
    drop(runner);
    host.shutdown();
}

/// Sixteen threads repeatedly create a publisher, publish one record and
/// drop it (returning its ring) over four pool rings, while the status and
/// the raw free-ring count are read throughout. The raw count never
/// exceeds the pool (a free count incremented only after the claim word is
/// cleared could be decremented first by the next claimant and wrap; the
/// public count saturates and would hide that); at the end every ring is
/// back; every outcome is accounted for by its counter, every published
/// record is read once (no duplicate) and the whole pool can be claimed
/// again, and no more. Each thread keeps its first publisher until the
/// status has shown a claim: every later claim is so short that all samples
/// can miss it.
#[test]
fn pool_churn_keeps_exact_accounting_under_contention() {
    const THREADS: u8 = 16;
    const ROUNDS: u64 = 300;
    const POOL: u32 = 4;
    let dir = TestDir::new();
    let mut config = config(&dir);
    config.layout.feed_ring_count = FIRST_POOL_RING + POOL;
    // Every record of the churn fits one pool ring before anything is read
    // (16 * 300 aligned records of under 256 bytes: about 1.2 MiB), so the
    // oracle is exact receipt with no Full and no loss; full rings and
    // their loss records are covered in `session.rs`.
    config.layout.feed_ring_bytes = 2 << 20;
    // A record is its 16-byte header and the body, aligned to 8.
    const { assert!(COMMIT + 16 <= 256 && COMMIT.is_multiple_of(8)) };
    const { assert!((THREADS as usize) * (ROUNDS as usize) * 256 <= 2 << 20) };
    let host = start(config);
    let _stop = StopOnDrop(Arc::clone(&host));
    let runner = attach(&host, &dir.socket());
    let mut rings: Vec<_> = (FIRST_POOL_RING..FIRST_POOL_RING + POOL)
        .map(|id| runner.ring(id))
        .collect();
    let (published, no_ring, full, other) = (
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    );
    let mut seen = Vec::new();
    let drain_rings = |rings: &mut Vec<RunnerRing>, seen: &mut Vec<Write>| {
        for ring in rings.iter_mut() {
            take_commits(ring, seen);
        }
    };
    let (mut max_claimed, mut samples) = (0, 0u64);
    let claim_seen = AtomicBool::new(false);
    let deadline = Instant::now() + DEADLINE;
    thread::scope(|scope| {
        let workers: Vec<_> = (0..THREADS)
            .map(|tag| {
                let (host, published, no_ring, full, other, claim_seen) =
                    (&host, &published, &no_ring, &full, &other, &claim_seen);
                scope.spawn(move || {
                    for n in 1..=ROUNDS {
                        let mut publisher = host.publisher();
                        let mut tap = publisher.tap().unwrap();
                        let seq = tap.reserve_seq(1);
                        let outcome = tap.publish(KIND_TX_COMMIT, COMMIT, |body, _| {
                            tx_commit(body, seq, key(tag), n)
                        });
                        drop(tap);
                        match outcome {
                            Publish::Published { .. } => published.fetch_add(1, Relaxed),
                            Publish::NoRing => no_ring.fetch_add(1, Relaxed),
                            Publish::RingFull => full.fetch_add(1, Relaxed),
                            _ => other.fetch_add(1, Relaxed),
                        };
                        while n == 1 && !claim_seen.load(Relaxed) {
                            assert!(Instant::now() < deadline, "no claim was seen");
                            thread::yield_now();
                        }
                    }
                })
            })
            .collect();
        while !workers.iter().all(|worker| worker.is_finished()) {
            assert!(Instant::now() < deadline, "churn did not finish");
            for _ in 0..64 {
                let free = host.pool_free_raw();
                assert!(free <= POOL, "raw free count {free} of a pool of {POOL}");
                samples += 1;
            }
            let claimed = host.status().pool_rings_claimed;
            assert!(claimed <= POOL, "{claimed} pool rings claimed of {POOL}");
            max_claimed = max_claimed.max(claimed);
            claim_seen.store(max_claimed > 0, Relaxed);
            drain_rings(&mut rings, &mut seen);
        }
    });
    drain_rings(&mut rings, &mut seen);
    assert!(samples > 0);

    let status = host.status();
    assert_eq!(status.pool_rings_claimed, 0, "every ring returned");
    assert_eq!(host.pool_free_raw(), POOL);
    let published = published.load(Relaxed);
    assert_eq!(full.load(Relaxed), 0, "a pool ring was full");
    assert_eq!(
        published + no_ring.load(Relaxed),
        u64::from(THREADS) * ROUNDS
    );
    assert_eq!(other.load(Relaxed), 0);
    assert!(published > 0 && max_claimed > 0);
    assert_eq!(status.totals.dropped_no_ring, no_ring.load(Relaxed));
    assert_eq!(status.totals.dropped_ring_full, full.load(Relaxed));
    // (`totals.published` also counts the fixed rings' records, so the
    // consumer's count is the exact check of the pool's.)
    assert_eq!(seen.len() as u64, published, "every published record read");
    let unique: HashSet<_> = seen.iter().map(|write| (write.key, write.n)).collect();
    assert_eq!(unique.len(), seen.len(), "no duplicate");
    let seqs: HashSet<_> = seen.iter().map(|write| write.seq).collect();
    assert_eq!(seqs.len(), seen.len(), "distinct commit_seq");

    // The whole pool is claimable again, and no more.
    let mut held: Vec<_> = (0..POOL).map(|_| host.publisher()).collect();
    let mut owned = HashSet::new();
    for (index, publisher) in held.iter_mut().enumerate() {
        let mut tap = publisher.tap().unwrap();
        let seq = tap.reserve_seq(1);
        let outcome = tap.publish(KIND_TX_COMMIT, COMMIT, |body, _| {
            tx_commit(body, seq, key(200), index as u64)
        });
        drop(tap);
        assert!(matches!(outcome, Publish::Published { .. }), "{outcome:?}");
        owned.insert(publisher.ring_id().unwrap());
    }
    assert_eq!(owned.len(), POOL as usize);
    assert_eq!(host.pool_free_raw(), 0);
    let mut extra = host.publisher();
    let before = host.status().totals;
    assert_eq!(
        extra
            .tap()
            .unwrap()
            .publish(KIND_TX_COMMIT, COMMIT, |_, _| panic!("filled")),
        Publish::NoRing
    );
    // No ring, so no offer: counted as that and as nothing else.
    let after = host.status().totals;
    assert_eq!(after.dropped_no_ring, before.dropped_no_ring + 1);
    assert_eq!(
        (after.post_offer_cancelled, after.post_offer_failed),
        (before.post_offer_cancelled, before.post_offer_failed)
    );
    assert_eq!(
        (after.dropped_ring_full, after.stale, after.published),
        (before.dropped_ring_full, before.stale, before.published)
    );
    assert_eq!(host.status().pool_rings_claimed, POOL);
    drop(extra);
    drop(held);
    assert_eq!(host.status().pool_rings_claimed, 0);
    assert_eq!(host.pool_free_raw(), POOL);
    drop(runner);
    host.shutdown();
}

// ----- filter swaps and the activation barrier -----

/// Four filter swaps (each version selects one key of its own) while a
/// real publisher keeps publishing whatever its pinned filter selects.
/// Every `SUBSCRIPTION_ACTIVE` carries its version, and its watermark
/// bounds the old filter's work: no record of the key of version `v` has a
/// `commit_seq` at or above the watermark of version `v + 1`. Each new key
/// is seen at or above its own watermark, and the stream has no loss, gap
/// or reordering.
#[test]
fn filter_swaps_under_streaming_publication_respect_each_watermark() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let _stop = StopOnDrop(Arc::clone(&host));
    let mut runner = attach(&host, &dir.socket());
    let mut events = runner.ring(RING_EVENTS);
    let mut pool = runner.ring(POOL_RING);
    let keys = [key(11), key(12), key(13), key(14)];
    let streamer = stream(&host, &keys);
    let mut writes = Vec::new();
    let mut actives = Vec::new();
    let mut watermarks = Vec::new();
    for (index, key) in keys.iter().enumerate() {
        let version = index as u64 + 1;
        runner.subscribe(version, 0, &[*key]);
        wait_until("the acknowledgement", || {
            take_commits(&mut pool, &mut writes);
            take_actives(&mut events, &mut actives);
            actives.iter().any(|(got, _)| *got == version)
        });
        let watermark = actives.iter().find(|(got, _)| *got == version).unwrap().1;
        watermarks.push(watermark);
        wait_until("a record of the new key above its watermark", || {
            take_commits(&mut pool, &mut writes);
            writes
                .iter()
                .any(|write| write.key == *key && write.seq >= watermark)
        });
    }
    let streamed = streamer.finish();
    take_commits(&mut pool, &mut writes);
    assert_eq!(streamed.not_published, 0);
    assert_eq!(writes.len() as u64, streamed.published);
    assert_in_order(&writes);
    assert!(watermarks.windows(2).all(|pair| pair[1] > pair[0]));
    assert_eq!(
        actives
            .iter()
            .map(|(version, _)| *version)
            .collect::<Vec<_>>(),
        [1, 2, 3, 4]
    );
    for write in &writes {
        let version = keys.iter().position(|key| *key == write.key).unwrap();
        if let Some(next) = watermarks.get(version + 1) {
            assert!(
                write.seq < *next,
                "key of version {} at {} not below the next watermark {next}",
                version + 1,
                write.seq
            );
        }
    }
    assert_eq!(host.status().sub_version, Some(4));
    assert_eq!(host.status().totals.subscriptions, 4);
    drop(runner);
    host.shutdown();
}

/// The barrier covers a standalone store that matched nothing under the
/// old filter (design 19): its guard, taken before the store, holds the
/// acknowledgement of a swap that selects a new key until the store has
/// finished, even though it publishes nothing and never takes ring 2's
/// lock. Meanwhile another worker keeps publishing under the new filter.
/// Once the old store is done, `SUBSCRIPTION_ACTIVE` arrives with a
/// watermark at or above the old store's position, and the next store
/// under the new filter publishes its matching key at or above it.
#[test]
fn a_nonmatching_old_filter_store_holds_the_activation_until_it_finishes() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let _stop = StopOnDrop(Arc::clone(&host));
    let mut runner = attach(&host, &dir.socket());
    let mut events = runner.ring(RING_EVENTS);
    let mut pool = runner.ring(POOL_RING);
    let mut ring2 = runner.ring(RING_STANDALONE_STORES);
    let (old_key, new_key) = (key(21), key(22));
    runner.subscribe(1, 0, &[old_key]);
    wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
    let streamer = stream(&host, &[old_key, new_key]);

    // The old-filter store: guard taken, matching ended, the store "runs"
    // until released (at most `DEADLINE`, also if the test fails).
    let (release, released) = mpsc::channel::<()>();
    let (held, is_held) = mpsc::channel();
    let store = {
        let host = Arc::clone(&host);
        thread::spawn(move || {
            let mut publisher = host.publisher();
            let mut standalone = publisher.standalone().unwrap();
            assert!(standalone.filter().is_account(&old_key));
            assert!(
                !standalone.filter().is_account(&new_key),
                "the store's key is not selected by the old filter"
            );
            standalone.end_matching();
            held.send(()).unwrap();
            // (the stock bank store would run here, outside every mev lock)
            let _ = released.recv_timeout(DEADLINE);
            standalone.publish(0, |_| panic!("nothing matched"))
        })
    };
    is_held.recv_timeout(DEADLINE).unwrap();

    runner.subscribe(2, 0, &[new_key]);
    wait_until("the swap", || host.status().totals.subscriptions == 2);
    let mut writes = Vec::new();
    let mut actives = Vec::new();
    let held_since = Instant::now();
    while held_since.elapsed() < Duration::from_millis(200) {
        take_commits(&mut pool, &mut writes);
        take_actives(&mut events, &mut actives);
        assert!(actives.is_empty(), "acknowledged during the old store");
        thread::sleep(Duration::from_millis(2));
    }
    wait_until("the other worker under the new filter", || {
        take_commits(&mut pool, &mut writes);
        writes.iter().any(|write| write.key == new_key)
    });
    take_actives(&mut events, &mut actives);
    assert!(actives.is_empty(), "acknowledged during the old store");

    release.send(()).unwrap();
    let old_outcome = store.join().unwrap();
    let StandaloneOutcome::Locked {
        first_seq: old_position,
    } = old_outcome
    else {
        panic!("{old_outcome:?}")
    };
    wait_until("the acknowledgement", || {
        take_commits(&mut pool, &mut writes);
        take_actives(&mut events, &mut actives);
        !actives.is_empty()
    });
    let (version, watermark) = actives[0];
    assert_eq!(version, 2);
    assert!(watermark >= old_position, "{watermark} < {old_position}");

    // The next store under the new filter.
    let mut publisher = host.publisher();
    let standalone = publisher.standalone().unwrap();
    assert!(standalone.filter().is_account(&new_key));
    let outcome = standalone.publish(1, |batch| {
        let seq = batch.first_seq();
        let published = batch.publish(KIND_ACCOUNT_WRITE, WRITE, |body, _| {
            account_write(body, seq, new_key, 1)
        });
        assert!(matches!(published, Publish::Published { .. }));
    });
    let StandaloneOutcome::Locked { first_seq } = outcome else {
        panic!("{outcome:?}")
    };
    let write = parse_write(&wait_record(&mut ring2, KIND_ACCOUNT_WRITE));
    assert_eq!((write.key, write.seq, write.n), (new_key, first_seq, 1));
    assert!(write.seq >= watermark);

    let streamed = streamer.finish();
    take_commits(&mut pool, &mut writes);
    assert_eq!(writes.len() as u64, streamed.published);
    assert_in_order(&writes);
    assert!(
        writes
            .iter()
            .filter(|write| write.key == old_key)
            .all(|write| write.seq < watermark),
        "old-filter work at or above the watermark"
    );
    drop(publisher);
    drop(runner);
    host.shutdown();
}

// ----- the end of the runner's input behind the barrier (3.4) -----

/// Session `generation` with a swap pending behind a tap that holds its
/// previous filter: the Subscribe was consumed and counted, and the socket
/// is no longer read until the acknowledgement.
fn pending_activation(
    host: &Arc<Host>,
    runner: &mut Runner,
    subscriptions: u64,
) -> (mpsc::Sender<()>, thread::JoinHandle<()>) {
    let (release, holder, generation) = hold_tap(host);
    assert_eq!(generation, runner.generation);
    runner.subscribe(1, 0, &[key(30)]);
    wait_until("the swap", || {
        host.status().totals.subscriptions == subscriptions
    });
    (release, holder)
}

/// Waits for the session to end and checks it was booked as exactly one
/// more disconnect, within `prompt` of `since`.
fn assert_prompt_disconnect(host: &Host, since: Instant, prompt: Duration, disconnects: u64) {
    wait_until("the disconnect", || !host.status().attached);
    let detected = since.elapsed();
    assert!(detected < prompt, "seen after {detected:?}");
    wait_until("the booked detach", || {
        host.status().totals.detaches[0] == disconnects
    });
    let totals = host.status().totals;
    assert_eq!(totals.detaches.iter().sum::<u64>(), disconnects);
}

/// A swap whose acknowledgement is pending (a tap holds the old filter)
/// defers reading the socket; the runner's hang-up is still seen at once
/// (3.4) and classified as a disconnect, long before the 60 s heartbeat
/// watchdog. Then a second session with its own pending activation is
/// replaced. Both pending old filters retire with their sessions, are
/// released by their holders, and the host keeps serving: the third
/// session's swap is acknowledged and shutdown drains everything.
#[test]
fn a_hang_up_during_a_pending_activation_detaches_at_once() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let _stop = StopOnDrop(Arc::clone(&host));
    assert!(host.config().timing.heartbeat_timeout_ns >= 60_000_000_000);

    // Session 1: pending activation, then the runner goes away.
    let mut first = attach(&host, &dir.socket());
    let (release_1, holder_1) = pending_activation(&host, &mut first, 1);
    let hung_up = Instant::now();
    drop(first);
    assert_prompt_disconnect(&host, hung_up, Duration::from_secs(1), 1);
    wait_until("the retired session", || {
        host.status().retired_sessions == 1
    });

    // Session 2: pending activation, then replaced by session 3.
    let mut second = attach(&host, &dir.socket());
    assert_eq!(second.generation, 2);
    let (release_2, holder_2) = pending_activation(&host, &mut second, 2);
    let mut third = attach(&host, &dir.socket());
    assert_eq!(third.generation, 3);
    assert_eq!(second.detach_reason(), Some(DetachReason::Replaced));
    wait_until("both retired", || host.status().retired_sessions == 2);

    release_1.send(()).unwrap();
    release_2.send(()).unwrap();
    holder_1.join().unwrap();
    holder_2.join().unwrap();
    wait_until("retirement", || host.status().retired_sessions == 0);

    let mut events = third.ring(RING_EVENTS);
    third.subscribe(7, 0, &[key(33)]);
    let payload = wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
    let Ok(FeedRecord::SubscriptionActive(active)) =
        FeedRecord::parse_exact(KIND_SUBSCRIPTION_ACTIVE, &payload)
    else {
        panic!("not a SUBSCRIPTION_ACTIVE")
    };
    assert_eq!(active.sub_version, 7);
    assert!(host.status().attached);
    drop(second);
    drop(third);
    host.shutdown();
    assert_eq!(host.status().retired_sessions, 0);
}

/// A runner that shuts down only its sending side (a clean half-close: it
/// can still read) while the old filter is held has no further input:
/// the session ends at once as a disconnect, not at the held guard's
/// release or the heartbeat watchdog. The old filter retires with it.
#[test]
fn a_half_close_behind_a_held_old_filter_detaches_at_once() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let _stop = StopOnDrop(Arc::clone(&host));
    let mut runner = attach(&host, &dir.socket());
    let (release, holder) = pending_activation(&host, &mut runner, 1);

    let half_closed = Instant::now();
    runner.stream.shutdown(Shutdown::Write).unwrap();
    assert_prompt_disconnect(&host, half_closed, Duration::from_secs(1), 1);
    assert_eq!(read_frame(&mut runner.stream), None, "closed, no Detach");
    wait_until("the retired session", || {
        host.status().retired_sessions == 1
    });

    release.send(()).unwrap();
    holder.join().unwrap();
    wait_until("retirement", || host.status().retired_sessions == 0);
    host.shutdown();
}

/// A runner that queues a valid Subscribe behind the barrier and then
/// closes its socket: the queued frame can never be acted on in order, and
/// the close is not hidden behind it; the session ends at once as a
/// disconnect, and the queued Subscribe is never applied.
#[test]
fn a_close_with_a_queued_subscribe_behind_the_barrier_detaches_at_once() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let _stop = StopOnDrop(Arc::clone(&host));
    let mut runner = attach(&host, &dir.socket());
    let (release, holder) = pending_activation(&host, &mut runner, 1);

    runner.subscribe(2, 0, &[key(34)]);
    let closed = Instant::now();
    drop(runner);
    assert_prompt_disconnect(&host, closed, Duration::from_secs(1), 1);
    assert_eq!(host.status().totals.subscriptions, 1, "never applied");

    release.send(()).unwrap();
    holder.join().unwrap();
    wait_until("retirement", || host.status().retired_sessions == 0);
    host.shutdown();
}

/// Normal input queued on a live connection behind the barrier waits for
/// it: for a second no frame is read, no acknowledgement is sent and the
/// session thread does not spin on the readable socket (no `mevSession`
/// thread of this process uses even a third of a CPU). Once the old filter
/// is released the first swap is acknowledged, then the queued Subscribe is
/// applied and acknowledged in order, and a Goodbye is still classified as
/// a Goodbye.
#[test]
fn queued_input_on_a_live_connection_waits_for_the_barrier_without_spinning() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let _stop = StopOnDrop(Arc::clone(&host));
    let mut runner = attach(&host, &dir.socket());
    let mut events = runner.ring(RING_EVENTS);
    let (release, holder) = pending_activation(&host, &mut runner, 1);
    runner.subscribe(2, 0, &[key(35)]);

    let mut actives = Vec::new();
    let window = Duration::from_secs(1);
    let busiest = busiest_session_thread(window, || {
        runner.beat();
        let status = host.status();
        assert!(status.attached);
        assert_eq!(status.totals.subscriptions, 1, "read behind the barrier");
        take_actives(&mut events, &mut actives);
        assert!(actives.is_empty(), "acknowledged behind the barrier");
    });
    // `USER_HZ` is 100 on Linux: a spinning thread would use about 100.
    assert!(
        busiest < 33,
        "a session thread used {busiest} ticks in {window:?}"
    );

    release.send(()).unwrap();
    holder.join().unwrap();
    wait_until("both acknowledgements", || {
        take_actives(&mut events, &mut actives);
        actives.len() >= 2
    });
    assert_eq!(
        actives
            .iter()
            .map(|(version, _)| *version)
            .collect::<Vec<_>>(),
        [1, 2]
    );
    assert!(actives[1].1 >= actives[0].1);
    assert_eq!(host.status().sub_version, Some(2));

    runner.goodbye();
    wait_until("the Goodbye", || !host.status().attached);
    wait_until("the booked Goodbye", || {
        host.status().totals.detaches[7] == 1
    });
    assert_eq!(host.status().totals.detaches.iter().sum::<u64>(), 1);
    host.shutdown();
}

/// Dedicated deshred ring (`reserve_deshred_ring: true`):
/// - Welcome advertises `deshred_ring_id == FIRST_POOL_RING` (4);
/// - commit threads (`Tap::publish`) only ever claim general pool rings (5..),
///   never ring 4;
/// - `Tap::publish_deshred_direct` claims ring 4 exclusively, writes
///   `KIND_DESHRED_WIRE_TX` without touching `commit_seq`, and a second
///   contender returns `Publish::NoRing` without incrementing `dropped_no_ring`;
/// - `host.deshred_wanted()` tracks `SUB_WANT_DESHRED` on filter swap/detach;
/// - `SUB_DESHRED_ALL` without `SUB_WANT_DESHRED` is rejected as a protocol fault.
#[test]
fn dedicated_deshred_ring_is_isolated_advertised_and_tracks_deshred_wanted() {
    use mev_api::{
        control::{DetachReason, Frame, FrameKind},
        wire::{
            DESHRED_ENTRY_FRAMED, DeshredWireTx, DeshredWireTxView, FeedPrefix, Framing,
            KIND_DESHRED_WIRE_TX, SUB_DESHRED_ALL, SUB_WANT_DESHRED, SubscribeHeader,
            encode_deshred_wire_tx_direct,
        },
    };

    let dir = TestDir::new();
    let mut cfg = config(&dir);
    cfg.reserve_deshred_ring = true;
    // 6 feed rings total: 0..4 fixed, 4 dedicated deshred, 5 single commit pool ring.
    cfg.layout.feed_ring_count = 6;
    let host = start(cfg);
    let _stop = StopOnDrop(Arc::clone(&host));
    assert_eq!(host.deshred_ring_id(), Some(POOL_RING));
    assert!(!host.deshred_wanted());

    let mut runner = attach(&host, &dir.socket());
    assert_eq!(runner.deshred_ring_id, POOL_RING);
    assert!(!host.deshred_wanted());

    // General commit publishers claim ring 5, never ring 4.
    let mut commit_a = host.publisher();
    let mut commit_b = host.publisher();
    let res_a = {
        let mut tap = commit_a.tap().unwrap();
        assert!(tap.has_deshred_ring());
        let seq = tap.reserve_seq(1);
        tap.publish(KIND_TX_COMMIT, COMMIT, |body, _| {
            tx_commit(body, seq, key(1), 1)
        })
    };
    assert!(matches!(res_a, Publish::Published { .. }));
    assert_eq!(commit_a.ring_id(), Some(POOL_RING + 1));
    assert_eq!(commit_a.deshred_ring_id(), None);
    let res_b = {
        let mut tap = commit_b.tap().unwrap();
        let seq = tap.reserve_seq(1);
        tap.publish(KIND_TX_COMMIT, COMMIT, |body, _| {
            tx_commit(body, seq, key(2), 2)
        })
    };
    assert_eq!(res_b, Publish::NoRing);
    assert_eq!(host.status().totals.dropped_no_ring, 1);
    let seq_before_deshred = host.status().commit_seq;

    // Subscribe with SUB_WANT_DESHRED flips deshred_wanted() true; clearing flips false.
    let mut events = runner.ring(RING_EVENTS);
    runner.subscribe_with(1, SUB_WANT_DESHRED, u32::MAX, &[], &[key(7)]);
    wait_until("sub 1 active", || {
        let mut actives = Vec::new();
        take_actives(&mut events, &mut actives);
        actives.iter().any(|(v, _)| *v == 1)
    });
    assert!(host.deshred_wanted());

    // Deshred publisher claims ring 4 exclusively, writes directly without touching commit_seq.
    let wire_tx = [0x5Au8; 19];
    let body_len = DeshredWireTx::SIZE + wire_tx.len().next_multiple_of(8);
    let mut deshred_pub = host.publisher();
    let outcome = {
        let mut tap = deshred_pub.tap().unwrap();
        tap.note_deshred_oversize();
        tap.publish_deshred_direct(KIND_DESHRED_WIRE_TX, body_len, |reservation, publish_ns| {
            let fixed = DeshredWireTx {
                prefix: FeedPrefix {
                    publish_ns,
                    slot: 42,
                    bank_id: 0,
                    commit_seq: 0,
                },
                shred_start: 10,
                shred_end_exclusive: 15,
                signature: [0x99; 64],
                wire_len: wire_tx.len() as u32,
                deshred_flags: DESHRED_ENTRY_FRAMED,
            };
            encode_deshred_wire_tx_direct(reservation, &fixed, &wire_tx).map(|_| ())
        })
    };
    assert!(matches!(outcome, Publish::Published { .. }));
    assert_eq!(deshred_pub.deshred_ring_id(), Some(POOL_RING));
    assert_eq!(deshred_pub.ring_id(), None);
    assert_eq!(host.status().commit_seq, seq_before_deshred);
    assert_eq!(host.status().totals.deshred_oversize, 1);

    // Second publisher attempting deshred while ring 4 is held gets NoRing
    // WITHOUT incrementing dropped_no_ring.
    let second_outcome = {
        let mut tap = commit_b.tap().unwrap();
        tap.publish_deshred_direct(KIND_DESHRED_WIRE_TX, body_len, |reservation, publish_ns| {
            let fixed = DeshredWireTx {
                prefix: FeedPrefix {
                    publish_ns,
                    slot: 42,
                    bank_id: 0,
                    commit_seq: 0,
                },
                shred_start: 10,
                shred_end_exclusive: 15,
                signature: [0x88; 64],
                wire_len: wire_tx.len() as u32,
                deshred_flags: DESHRED_ENTRY_FRAMED,
            };
            encode_deshred_wire_tx_direct(reservation, &fixed, &wire_tx).map(|_| ())
        })
    };
    assert_eq!(second_outcome, Publish::NoRing);
    assert_eq!(
        host.status().totals.dropped_no_ring,
        1,
        "deshred NoRing must never increment dropped_no_ring"
    );

    // Verify consumer receives exact KIND_DESHRED_WIRE_TX on ring 4.
    let mut deshred_ring = runner.ring(POOL_RING);
    let mut items = Vec::new();
    wait_until("deshred record on ring 4", || {
        items.extend(drain(&mut deshred_ring));
        !items.is_empty()
    });
    let Item::Record { kind, payload, .. } = &items[0] else {
        panic!("expected deshred record, got {:?}", items[0]);
    };
    assert_eq!(*kind, KIND_DESHRED_WIRE_TX);
    let view = DeshredWireTxView::parse(payload, Framing::RingPayload).unwrap();
    assert_eq!(view.fixed.prefix.slot, 42);
    assert_eq!(view.fixed.prefix.commit_seq, 0);
    assert_eq!(
        (view.fixed.shred_start, view.fixed.shred_end_exclusive),
        (10, 15)
    );
    assert!(view.fixed.entry_framed());
    assert_eq!(view.wire(), &wire_tx);

    // Subscribe with SUB_WANT_DESHRED | SUB_DESHRED_ALL stays true; flags=0 clears it.
    runner.subscribe_with(2, SUB_WANT_DESHRED | SUB_DESHRED_ALL, u32::MAX, &[], &[]);
    wait_until("sub 2 active", || {
        let mut actives = Vec::new();
        take_actives(&mut events, &mut actives);
        actives.iter().any(|(v, _)| *v == 2)
    });
    assert!(host.deshred_wanted());

    runner.subscribe_with(3, 0, u32::MAX, &[], &[key(7)]);
    wait_until("sub 3 active", || {
        let mut actives = Vec::new();
        take_actives(&mut events, &mut actives);
        actives.iter().any(|(v, _)| *v == 3)
    });
    assert!(!host.deshred_wanted());

    // Raw Subscribe frame with SUB_DESHRED_ALL but without SUB_WANT_DESHRED
    // is rejected cleanly as a protocol fault.
    let mut bad_frame = Vec::with_capacity(8 + 8 + SubscribeHeader::SIZE);
    let total = (8 + 8 + SubscribeHeader::SIZE) as u32;
    bad_frame.extend_from_slice(&total.to_le_bytes());
    bad_frame.extend_from_slice(&FrameKind::Subscribe.to_wire().to_le_bytes());
    bad_frame.extend_from_slice(&runner.generation.to_le_bytes());
    bad_frame.extend_from_slice(&4u64.to_le_bytes()); // sub_version
    bad_frame.extend_from_slice(&SUB_DESHRED_ALL.to_le_bytes()); // invalid without SUB_WANT_DESHRED
    bad_frame.extend_from_slice(&u32::MAX.to_le_bytes());
    bad_frame.extend_from_slice(&0u32.to_le_bytes());
    bad_frame.extend_from_slice(&0u32.to_le_bytes());
    std::io::Write::write_all(&mut runner.stream, &bad_frame).unwrap();
    let reply = read_frame(&mut runner.stream).unwrap();
    let Frame::Detach(detach) = Frame::parse(&reply).unwrap() else {
        panic!("expected Detach, got {reply:?}");
    };
    assert_eq!(detach.reason(), Some(DetachReason::ProtocolFault));
    wait_until("detached after bad flags", || !host.status().attached);
    assert!(!host.deshred_wanted());

    drop((commit_a, commit_b, deshred_pub, runner));
    host.shutdown();
}
