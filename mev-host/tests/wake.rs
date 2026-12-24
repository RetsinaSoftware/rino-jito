//! Section 20.5 through the normal service: a real runner attaches over the
//! control socket, the real `mevStatus` loop samples the real session with
//! its `FeedWakeMonitor`, and the zero-waiter wakes are produced by WP1's
//! `wake_after_publish` against the real session's `DeferredWake` with a
//! scripted wake word and chosen publication timestamps, or by real
//! publishes on a pool ring. The status clock is moved by hand; tests wait
//! for status rounds, never for wall time, and a gated `StatusSource` can
//! hold `mevStatus` inside one round. Every wait is bounded.
//!
//! The pure rules are WP1's own unit tests in `mev_api::park` (rate
//! windows, latch, late stamps, run length and duration, unpark, hit and
//! replacement); these check the same rules through the attached service.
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
        access::{Load32, Store32},
        control::DetachReason,
        park::{
            DIRECT_ZERO_WAKE_LIMIT, DeferredWake, ParkOutcome, TokenBucket, WaitOutcome, WaitWord,
            WakeAction, WakeWord, park, wake_after_publish,
        },
        wire::{
            BankStatus, ERR_IX_NONE, FeedPrefix, FeedRecord, KIND_TX_COMMIT, TX_BODY_OMITTED,
            TX_INDEX_UNKNOWN, TX_WRITES_TRUNCATED, TxCommit, TxCommitEncoder,
        },
    },
    mev_host::{Host, Publish, Publisher, StatusSource},
    std::{
        sync::{
            Arc, Condvar, Mutex,
            atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
            mpsc,
        },
        thread,
        time::{Duration, Instant},
    },
};

const MS: u64 = 1_000_000;
const SEC: u64 = 1_000_000_000;

/// A wake word whose `FUTEX_WAKE` reports a fixed number of waiters.
struct Scripted(u32);

impl WakeWord for Scripted {
    fn bump(&self) {}

    fn wake(&self, _count: u32) -> Result<u32, i32> {
        Ok(self.0)
    }
}

/// A `parked` word that reads set, as the producer sees a parked consumer.
struct Parked;

impl Load32 for Parked {
    fn load_seq_cst(&self) -> u32 {
        1
    }
}

fn direct(wake: &DeferredWake, woken: u32, now_ns: u64) {
    let mut bucket = TokenBucket::new(now_ns);
    assert_eq!(
        wake_after_publish(&Scripted(woken), &Parked, &mut bucket, wake, now_ns),
        WakeAction::Direct { woken }
    );
}

/// `count` direct wakes that woke nobody, published at `at(i)`, on the
/// session attached now. Returns its generation.
fn zeros(host: &Host, count: u64, at: impl Fn(u64) -> u64) -> u64 {
    host.with_live_feed_wake(|generation, wake| {
        for i in 0..count {
            direct(wake, 0, at(i));
        }
        generation
    })
    .expect("a live session")
}

/// One direct wake that woke a waiter.
fn hit(host: &Host, now_ns: u64) {
    host.with_live_feed_wake(|_, wake| direct(wake, 1, now_ns))
        .expect("a live session");
}

/// Waits for `rounds` more complete `mevStatus` rounds.
fn rounds(host: &Host, rounds: u64) {
    let base = host.status().status_ticks;
    wait_until("status rounds", || {
        host.status().status_ticks >= base + rounds
    });
}

/// Not detached after the status loop has seen the current state.
fn assert_attached(host: &Host, runner: &mut Runner, what: &str) {
    rounds(host, 3);
    assert!(runner.quiet_for(Duration::from_millis(20)), "{what}");
    assert!(host.is_active(), "{what}");
}

fn assert_budget_detach(host: &Host, runner: &mut Runner) {
    assert_eq!(runner.detach_reason(), Some(DetachReason::Budget));
    wait_until("detach", || !host.is_active());
    // Counted before the runner was told, as what it is.
    let totals = host.status().totals;
    assert_eq!(
        [
            totals.detaches[DetachReason::Budget.to_wire() as usize],
            totals.detach_budget_wake_limits,
            totals.detach_budget_tap_share,
            totals.detach_budget_subscription_keys,
        ],
        [1, 1, 0, 0]
    );
}

/// A host with a hand-moved status clock and a runner that looks parked to
/// the status loop, whose cut is settled before any zero is produced.
fn parked_session() -> (TestDir, Arc<Host>, Runner, Arc<AtomicU64>) {
    let dir = TestDir::new();
    let mut config = config(&dir);
    let clock = manual_clock(&mut config);
    let host = start(config);
    let runner = attach(&host, &dir.socket());
    runner.set_parked(true);
    rounds(&host, 2);
    (dir, host, runner, clock)
}

fn advance(clock: &AtomicU64, ns: u64) {
    clock.fetch_add(ns, Relaxed);
}

/// Sleeps on the real feed word until a wake arrives (`woken`) or a 2 s
/// wait times out, for at most [`DEADLINE`] overall; sets `done` either way.
fn sleep_until_woken<W: WaitWord, P: Store32>(
    word: &W,
    parked: &P,
    woken: &AtomicBool,
    done: &AtomicBool,
) {
    let deadline = Instant::now() + DEADLINE;
    while Instant::now() < deadline {
        match park(word, parked, 2 * SEC, || false) {
            ParkOutcome::Waited(WaitOutcome::Woken) => {
                woken.store(true, Relaxed);
                break;
            }
            ParkOutcome::Waited(WaitOutcome::TimedOut) => break,
            _ => {}
        }
    }
    done.store(true, Relaxed);
}

/// A `parked` word nobody reads: a sleeper on the feed futex that leaves
/// the runner's real `feed_parked` (set by the test) untouched, so the
/// status loop never samples an unpark from it.
struct Unobserved;

impl Store32 for Unobserved {
    fn store_seq_cst(&self, _value: u32) {}
}

/// One producer wake the producer could not afford, left to `mevStatus`
/// (a real deferral on the live session, through WP1).
fn defer_one(host: &Host) {
    let action = host
        .with_live_feed_wake(|_, wake| {
            let mut empty = TokenBucket::exhausted(0);
            wake_after_publish(&Scripted(0), &Parked, &mut empty, wake, 0)
        })
        .expect("a live session");
    assert_eq!(action, WakeAction::Deferred);
}

/// Deferred wakes of the live session so far (WP1's own count).
fn deferred(host: &Host) -> u64 {
    host.with_live_feed_wake(|_, wake| wake.deferred())
        .expect("a live session")
}

/// A valid fixed `TX_COMMIT` summary at `commit_seq` `seq`, encoded with
/// WP1's typed encoder: body omitted, no writes (marked truncated), a
/// successful transaction.
fn summary(out: &mut [u8], seq: u64) -> Option<usize> {
    let fixed = TxCommit {
        prefix: FeedPrefix {
            publish_ns: 0,
            slot: 1,
            bank_id: 1,
            commit_seq: seq,
        },
        signature: [7; 64],
        tx_index: TX_INDEX_UNKNOWN,
        err_ix: ERR_IX_NONE,
        ..TxCommit::ZERO
    };
    let mut encoder = TxCommitEncoder::new(out, &fixed).ok()?;
    encoder.mark_writes_truncated();
    encoder.finish().ok()
}

/// One real publish of a valid summary on this thread's pool ring, at a
/// freshly reserved (nonzero) `commit_seq`; returns that `commit_seq`.
fn publish(publisher: &mut Publisher) -> u64 {
    let mut tap = publisher.tap().unwrap();
    let seq = tap.reserve_seq(1);
    assert_ne!(seq, 0);
    let outcome = tap.publish(KIND_TX_COMMIT, TxCommit::SIZE, |body, _| summary(body, seq));
    assert!(matches!(outcome, Publish::Published { .. }), "{outcome:?}");
    seq
}

/// Checks a consumed payload is exactly the summary of [`publish`] at `seq`.
fn assert_summary(payload: &[u8], seq: u64) {
    let Ok(FeedRecord::TxCommit(commit)) = FeedRecord::parse_exact(KIND_TX_COMMIT, payload) else {
        panic!("not a valid TX_COMMIT")
    };
    let fixed = commit.fixed;
    assert_eq!(payload.len(), TxCommit::SIZE);
    assert_eq!(fixed.prefix.commit_seq, seq);
    assert!(fixed.body_omitted() && fixed.writes_truncated() && fixed.is_ok());
    assert_eq!(fixed.tx_flags, TX_BODY_OMITTED | TX_WRITES_TRUNCATED);
    assert_eq!((fixed.num_writes, fixed.body_len, fixed.ext_len), (0, 0, 0));
    assert_eq!(
        (fixed.err_ix, fixed.tx_index),
        (ERR_IX_NONE, TX_INDEX_UNKNOWN)
    );
    assert_eq!(fixed.signature, [7; 64]);
    assert_eq!(commit.writes().count(), 0);
}

/// [`parked_session`] with pool ring 4 already claimed by `publisher` and
/// its high watermark mirrored to V while the runner was unparked: that
/// mirror's own wake is an ordinary producer wake, and would count as a
/// direct zero if it found the runner parked. Nothing is counted yet.
fn primed_parked_session() -> (TestDir, Arc<Host>, Runner, Arc<AtomicU64>, Publisher) {
    let dir = TestDir::new();
    let mut config = config(&dir);
    let clock = manual_clock(&mut config);
    let host = start(config);
    let runner = attach(&host, &dir.socket());
    let mut publisher = host.publisher();
    let seq = publish(&mut publisher);
    assert_eq!(publisher.ring_id(), Some(POOL_RING));
    // The priming record reaches the runner's typed consumer intact.
    let mut ring = runner.ring(POOL_RING);
    assert_summary(&wait_record(&mut ring, KIND_TX_COMMIT), seq);
    drop(ring);
    wait_until("the mirrored watermark", || {
        runner.control.rings_high_watermark.load_seq_cst() == POOL_RING + 1
    });
    rounds(&host, 2);
    runner.set_parked(true);
    rounds(&host, 2);
    let status = host.status();
    assert_eq!(status.direct_zero_wakes, 0);
    assert_eq!(status.totals.wakes, 0);
    (dir, host, runner, clock, publisher)
}

/// A `StatusSource` that can hold `mevStatus` inside a round: between the
/// round's wake sampling (and detach decision) and its detach posting.
/// Every hold is bounded by [`DEADLINE`], after which the gate opens.
#[derive(Default)]
struct Gate {
    state: Mutex<GateState>,
    changed: Condvar,
}

#[derive(Default)]
struct GateState {
    closed: bool,
    permits: u64,
    /// Rounds that reached the gate.
    arrivals: u64,
    waiting: bool,
}

impl StatusSource for Gate {
    fn bank_status(&self) -> Option<BankStatus> {
        let deadline = Instant::now() + DEADLINE;
        let mut state = self.state.lock().unwrap();
        state.arrivals += 1;
        while state.closed && state.permits == 0 {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                state.closed = false;
                break;
            };
            state.waiting = true;
            self.changed.notify_all();
            state = self.changed.wait_timeout(state, left).unwrap().0;
        }
        if state.closed {
            state.permits -= 1;
        }
        state.waiting = false;
        self.changed.notify_all();
        // No status record: nothing is published or woken from here.
        None
    }
}

impl Gate {
    fn install(host: &Host) -> Arc<Self> {
        let gate = Arc::new(Self::default());
        host.set_status_source(Some(Arc::clone(&gate) as Arc<dyn StatusSource>));
        gate
    }

    /// Holds the next round to reach the gate; returns once one is held,
    /// with the number of rounds that had arrived by then.
    fn close(&self) -> u64 {
        self.state.lock().unwrap().closed = true;
        self.held_after(0)
    }

    /// Waits until a round that arrived after the first `arrivals` is held.
    fn held_after(&self, arrivals: u64) -> u64 {
        let deadline = Instant::now() + DEADLINE;
        let mut state = self.state.lock().unwrap();
        while !(state.waiting && state.arrivals > arrivals) {
            let left = deadline
                .checked_duration_since(Instant::now())
                .expect("no status round reached the gate");
            state = self.changed.wait_timeout(state, left).unwrap().0;
        }
        state.arrivals
    }

    /// Lets the held round go and holds the next one; returns its arrival.
    fn step(&self) -> u64 {
        let arrivals = {
            let mut state = self.state.lock().unwrap();
            state.permits += 1;
            self.changed.notify_all();
            state.arrivals
        };
        self.held_after(arrivals)
    }

    fn open(&self) {
        let mut state = self.state.lock().unwrap();
        state.closed = false;
        self.changed.notify_all();
    }
}

/// Opens the gate when a test ends, failed or not, so shutdown is never
/// held.
struct OpenOnDrop(Arc<Gate>);

impl Drop for OpenOnDrop {
    fn drop(&mut self) {
        self.0.open();
    }
}

#[test]
fn rate_counts_per_aligned_second_and_detaches_above_ten_thousand() {
    // Frozen status clock: the duration rule cannot fire.
    let (_dir, host, mut runner, _clock) = parked_session();
    zeros(&host, 10_000, |i| 5 * SEC + i);
    // The next second starts a new count.
    zeros(&host, 1, |_| 6 * SEC);
    assert_attached(&host, &mut runner, "10,000 in one second detached");
    zeros(&host, 9_999, |i| 6 * SEC + 1 + i);
    assert_attached(&host, &mut runner, "10,000 in the next second detached");
    zeros(&host, 1, |_| 6 * SEC + 999 * MS);
    assert_budget_detach(&host, &mut runner);
    host.shutdown();
}

#[test]
fn rate_overrun_is_latched_across_a_later_second() {
    let (_dir, host, mut runner, _clock) = parked_session();
    // 10,001 in one second, then a later second before the status loop may
    // have looked: the overrun stays.
    zeros(&host, 10_001, |i| 5 * SEC + i);
    zeros(&host, 1, |_| 9 * SEC);
    assert_budget_detach(&host, &mut runner);
    host.shutdown();
}

#[test]
fn rate_is_not_reset_by_a_sampled_unpark() {
    let (_dir, host, mut runner, _clock) = parked_session();
    zeros(&host, 10_000, |i| 5 * SEC + i);
    runner.set_parked(false);
    rounds(&host, 2);
    runner.set_parked(true);
    rounds(&host, 2);
    assert!(host.is_active());
    zeros(&host, 1, |_| 5 * SEC + 10_000);
    assert_budget_detach(&host, &mut runner);
    host.shutdown();
}

#[test]
fn run_needs_sixty_four_zeros() {
    let (_dir, host, mut runner, clock) = parked_session();
    zeros(&host, 63, |_| SEC);
    rounds(&host, 2);
    advance(&clock, 200 * MS);
    assert_attached(&host, &mut runner, "63 zeros detached");
    // The 64th extends the same run, whose clock started at its first
    // observation 200 ms ago.
    zeros(&host, 1, |_| SEC);
    assert_budget_detach(&host, &mut runner);
    host.shutdown();
}

#[test]
fn run_needs_one_hundred_milliseconds() {
    let (_dir, host, mut runner, clock) = parked_session();
    zeros(&host, 64, |_| SEC);
    rounds(&host, 2);
    advance(&clock, 99 * MS);
    assert_attached(&host, &mut runner, "detached at 99 ms");
    advance(&clock, MS);
    assert_budget_detach(&host, &mut runner);
    host.shutdown();
}

#[test]
fn sampled_unpark_restarts_the_run_count_and_clock() {
    let (_dir, host, mut runner, clock) = parked_session();
    zeros(&host, 64, |_| SEC);
    rounds(&host, 2);
    runner.set_parked(false);
    rounds(&host, 2);
    runner.set_parked(true);
    rounds(&host, 2);
    advance(&clock, 200 * MS);
    assert_attached(&host, &mut runner, "run survived a sampled unpark");
    // A fresh run: its own 64 zeros and its own 100 ms. Had the old zeros or
    // the old clock survived, 128 zeros seen 200 ms ago would detach now.
    zeros(&host, 64, |_| SEC);
    rounds(&host, 2);
    advance(&clock, 99 * MS);
    assert_attached(&host, &mut runner, "new run clock not restarted");
    advance(&clock, MS);
    assert_budget_detach(&host, &mut runner);
    host.shutdown();
}

#[test]
fn a_direct_wake_that_woke_someone_restarts_the_run() {
    let (_dir, host, mut runner, clock) = parked_session();
    zeros(&host, 64, |_| SEC);
    rounds(&host, 2);
    hit(&host, SEC);
    rounds(&host, 2);
    advance(&clock, 200 * MS);
    assert_attached(&host, &mut runner, "run survived a successful wake");
    zeros(&host, 64, |_| SEC);
    rounds(&host, 2);
    advance(&clock, 99 * MS);
    assert_attached(&host, &mut runner, "new run clock not restarted");
    advance(&clock, MS);
    assert_budget_detach(&host, &mut runner);
    host.shutdown();
}

#[test]
fn zeros_of_a_replaced_session_cannot_detach_its_successor() {
    let (dir, host, mut first, clock) = parked_session();
    let old = zeros(&host, 64, |_| SEC);
    rounds(&host, 2);
    let mut second = attach(&host, &dir.socket());
    assert_eq!(first.detach_reason(), Some(DetachReason::Replaced));
    assert_eq!(second.generation, old + 1);
    second.set_parked(true);
    advance(&clock, 500 * MS);
    assert_attached(&host, &mut second, "successor detached by old zeros");
    assert_eq!(host.status().generation, old + 1);
    assert_eq!(host.status().direct_zero_wakes, 0);
    host.shutdown();
}

#[test]
fn real_kernel_wakes_reach_a_parked_runner_directly_and_through_the_helper() {
    let dir = TestDir::new();
    let mut config = config(&dir);
    let _clock = manual_clock(&mut config);
    let host = start(config);
    let runner = attach(&host, &dir.socket());
    let control = &runner.control;
    let parker = |woken: &AtomicBool, done: &AtomicBool| {
        sleep_until_woken(&control.feed_wake, &control.feed_parked, woken, done)
    };

    // A real publish on a pool ring wakes the sleeper through FUTEX_WAKE.
    let (woken, done) = (AtomicBool::new(false), AtomicBool::new(false));
    let mut publisher = host.publisher();
    thread::scope(|scope| {
        scope.spawn(|| parker(&woken, &done));
        let deadline = Instant::now() + DEADLINE;
        while !done.load(Relaxed) {
            assert!(Instant::now() < deadline, "the sleeper never returned");
            publish(&mut publisher);
            thread::sleep(Duration::from_millis(5));
        }
    });
    assert!(
        woken.load(Relaxed),
        "the direct wake never reached the sleeper"
    );
    assert!(host.status().totals.wakes >= 1);

    // A wake the producer could not afford is performed by `mevStatus`.
    let (woken, done) = (AtomicBool::new(false), AtomicBool::new(false));
    thread::scope(|scope| {
        scope.spawn(|| parker(&woken, &done));
        let deadline = Instant::now() + DEADLINE;
        while !done.load(Relaxed) {
            assert!(Instant::now() < deadline, "the sleeper never returned");
            let action = host
                .with_live_feed_wake(|_, wake| {
                    let mut empty = TokenBucket::exhausted(0);
                    wake_after_publish(&Scripted(0), &Parked, &mut empty, wake, 0)
                })
                .unwrap();
            assert_eq!(action, WakeAction::Deferred);
            thread::sleep(Duration::from_millis(5));
        }
    });
    assert!(
        woken.load(Relaxed),
        "the deferred wake never reached the sleeper"
    );
    assert!(host.status().totals.deferred_wakes_served >= 1);
    drop(publisher);
    host.shutdown();
}

#[test]
fn retired_regions_are_unmapped_on_the_session_thread_once_released() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let _first = attach(&host, &dir.socket());
    let base = host.status().reclaimed_sessions;

    // Pins the session attached now on its own thread until told to let go.
    let pin = || {
        let host = Arc::clone(&host);
        let (pinned, is_pinned) = mpsc::channel::<u64>();
        let (release, released) = mpsc::channel::<()>();
        let holder = thread::spawn(move || {
            let mut publisher = host.publisher();
            let tap = publisher.tap().unwrap();
            pinned.send(tap.generation()).unwrap();
            // Bounded, also if the test fails before releasing it.
            let _ = released.recv_timeout(DEADLINE);
            drop(tap);
        });
        let generation = is_pinned.recv_timeout(DEADLINE).unwrap();
        (generation, release, holder)
    };

    // Held through an administrative detach.
    let (g1, release1, holder1) = pin();
    assert!(host.request_detach());
    wait_until("detach", || !host.is_active());
    // Held through a replacement.
    let second = attach(&host, &dir.socket());
    let (g2, release2, holder2) = pin();
    assert_eq!(g2, g1 + 1);
    let _third = attach(&host, &dir.socket());
    drop(second);
    wait_until("two retired", || host.status().retired_sessions == 2);
    thread::sleep(Duration::from_millis(50));
    assert_eq!(
        host.status().reclaimed_sessions,
        base,
        "unmapped while held"
    );

    release1.send(()).unwrap();
    holder1.join().unwrap();
    wait_until("the first unmap", || {
        host.status().reclaimed_sessions == base + 1
    });
    assert_eq!(host.status().retired_sessions, 1);
    release2.send(()).unwrap();
    holder2.join().unwrap();
    wait_until("the second unmap", || {
        host.status().reclaimed_sessions == base + 2
    });
    assert_eq!(host.status().retired_sessions, 0);
    host.shutdown();
}

// ----- through real publishes, with the service's status clock -----

/// 63 real publishes to a parked runner that is never asleep are 63 direct
/// wakes that woke nobody: no detach even 200 ms after the run was first
/// seen. The 64th real publish completes a run whose clock started at that
/// first observation, so the next round detaches.
#[test]
fn real_publishes_need_sixty_four_zero_wakes_for_a_run() {
    let (_dir, host, mut runner, clock, mut publisher) = primed_parked_session();
    for _ in 0..63 {
        publish(&mut publisher);
    }
    let status = host.status();
    assert_eq!(status.direct_zero_wakes, 63);
    assert_eq!(status.totals.wakes, 63);
    assert_eq!(status.totals.wakes_deferred, 0);
    rounds(&host, 2);
    advance(&clock, 200 * MS);
    assert_attached(&host, &mut runner, "63 real zero wakes detached");
    publish(&mut publisher);
    assert_eq!(host.status().direct_zero_wakes, 64);
    assert_budget_detach(&host, &mut runner);
    drop(publisher);
    host.shutdown();
}

/// 64 real publishes form a run; with the service's status clock it is
/// kept at 99 ms after its first observation and detached at 100 ms.
#[test]
fn real_publishes_detach_a_run_at_one_hundred_milliseconds() {
    let (_dir, host, mut runner, clock, mut publisher) = primed_parked_session();
    for _ in 0..64 {
        publish(&mut publisher);
    }
    assert_eq!(host.status().direct_zero_wakes, 64);
    rounds(&host, 2);
    advance(&clock, 99 * MS);
    assert_attached(&host, &mut runner, "detached at 99 ms");
    advance(&clock, MS);
    assert_budget_detach(&host, &mut runner);
    drop(publisher);
    host.shutdown();
}

// ----- the helper's wakes -----

/// A helper wake that woke nobody is neither a direct zero nor a hit: 63
/// direct zeros and a served helper zero are not a run of 64 even 200 ms
/// later, and the run's clock is not restarted by it, so the next direct
/// zero detaches at once. The deferral is counted apart (WP1's deferred
/// count, the served count), never as a direct wake.
#[test]
fn a_helper_wake_that_woke_nobody_neither_counts_nor_ends_a_run() {
    let (_dir, host, mut runner, clock) = parked_session();
    zeros(&host, 63, |_| SEC);
    rounds(&host, 2);
    let served = host.status().totals.deferred_wakes_served;
    defer_one(&host);
    wait_until("the helper wake", || {
        host.status().totals.deferred_wakes_served == served + 1
    });
    rounds(&host, 2);
    let status = host.status();
    assert_eq!(status.direct_zero_wakes, 63, "the helper's zero counted");
    assert_eq!(deferred(&host), 1);
    assert_eq!(status.totals.wakes, 0, "a helper wake is not a direct wake");
    advance(&clock, 200 * MS);
    assert_attached(&host, &mut runner, "a helper zero completed the run");
    // The run's clock still dates from its first observation.
    zeros(&host, 1, |_| SEC);
    assert_budget_detach(&host, &mut runner);
    host.shutdown();
}

/// A helper wake that woke a real sleeper ends the run that was already
/// being timed, also when new zeros arrive before the next sample: those
/// form a new run timed from the sample that first sees them.
#[test]
fn a_helper_wake_that_woke_someone_ends_an_existing_run() {
    let (_dir, host, mut runner, clock) = parked_session();
    // A run of 64, first seen at T0.
    zeros(&host, 64, |_| SEC);
    rounds(&host, 2);
    advance(&clock, 60 * MS);
    assert_attached(&host, &mut runner, "detached at 60 ms");

    // A real sleeper on the feed word, woken only by the helper. Its own
    // `parked` store goes nowhere, so `feed_parked` stays set throughout
    // and no unpark is ever sampled.
    let served = host.status().totals.deferred_wakes_served;
    let (woken, done) = (AtomicBool::new(false), AtomicBool::new(false));
    let control = &runner.control;
    thread::scope(|scope| {
        scope.spawn(|| sleep_until_woken(&control.feed_wake, &Unobserved, &woken, &done));
        let deadline = Instant::now() + DEADLINE;
        // Until the sleeper is reached: helper wakes before it sleeps wake
        // nobody, which (as above) changes nothing.
        while !done.load(Relaxed) {
            assert!(Instant::now() < deadline, "the sleeper never returned");
            defer_one(&host);
            thread::sleep(Duration::from_millis(5));
        }
    });
    assert!(woken.load(Relaxed), "the helper never woke the sleeper");
    assert!(host.status().totals.deferred_wakes_served > served);
    // New zeros right behind the hit, before or after the sample that sees
    // it: a new run, first seen at T0 + 60 ms.
    zeros(&host, 64, |_| SEC);
    rounds(&host, 2);
    assert_eq!(host.status().direct_zero_wakes, 128);
    assert_eq!(host.status().totals.wakes, 0);

    // T0 + 110 ms: the old run would be over its 100 ms.
    advance(&clock, 50 * MS);
    assert_attached(&host, &mut runner, "the hit did not end the old run");
    // T0 + 160 ms: the new run's 100 ms.
    advance(&clock, 50 * MS);
    assert_budget_detach(&host, &mut runner);
    host.shutdown();
}

// ----- rate windows -----

/// A producer timestamp older than the stored second counts into the
/// stored second and does not take the window back: 5,000 zeros in second
/// 6, one stamped in second 5, 5,000 more in second 6 are 10,001 in one
/// second. (Had the stale stamp rolled the window back, second 6 would
/// have restarted at 1 and never crossed.) The status clock stays frozen,
/// so the duration rule cannot fire.
#[test]
fn a_stale_publication_stamp_does_not_roll_the_rate_window_back() {
    let (_dir, host, mut runner, _clock) = parked_session();
    zeros(&host, 5_000, |i| 6 * SEC + i);
    zeros(&host, 1, |_| 5 * SEC);
    zeros(&host, 4_999, |i| 6 * SEC + 5_000 + i);
    assert_attached(&host, &mut runner, "10,000 in second 6 detached");
    zeros(&host, 1, |_| 6 * SEC + 10_000);
    assert_budget_detach(&host, &mut runner);
    host.shutdown();
}

/// The rate overrun is latched by the producers: with `mevStatus` held
/// inside a round, a replacement is installed and, before its first
/// sample, crosses 10,000 zeros in second 5 and then publishes in second
/// 9. The first sample of the replacement, taken only after the later
/// second began, detaches it. Its duration rule cannot fire (its first
/// observation is that sample), so the latch is the only cause.
#[test]
fn a_rate_overrun_before_the_first_sample_survives_a_later_second() {
    let dir = TestDir::new();
    let mut config = config(&dir);
    let _clock = manual_clock(&mut config);
    let host = start(config);
    let gate = Gate::install(&host);
    let _open = OpenOnDrop(Arc::clone(&gate));
    let mut first = attach(&host, &dir.socket());
    rounds(&host, 2);

    gate.close();
    let ticks = host.status().status_ticks;
    let mut second = attach(&host, &dir.socket());
    assert_eq!(first.detach_reason(), Some(DetachReason::Replaced));
    let generation = zeros(&host, DIRECT_ZERO_WAKE_LIMIT + 1, |i| 5 * SEC + i);
    assert_eq!(generation, second.generation);
    zeros(&host, 1, |_| 9 * SEC);
    assert_eq!(host.status().status_ticks, ticks, "sampled while held");
    gate.open();
    assert_budget_detach(&host, &mut second);
    host.shutdown();
}

/// A detach decision of `mevStatus` for generation g that is still in
/// flight when g + 1 is installed is dropped: g's run crosses 100 ms in a
/// round that is held between its decision and its posting, g + 1 is
/// promoted meanwhile, and once the round goes on, g + 1 stays attached
/// and g's runner was told only that it was replaced.
#[test]
fn a_detach_decided_for_a_replaced_generation_never_reaches_its_successor() {
    let (dir, host, mut first, clock) = parked_session();
    let gate = Gate::install(&host);
    let _open = OpenOnDrop(Arc::clone(&gate));
    let old = zeros(&host, 64, |_| SEC);
    // The run is first seen at T0.
    rounds(&host, 2);

    // Round A is held having sampled at T0; the clock moves on; round B
    // samples at T0 + 100 ms, decides to detach g and is held before
    // posting it.
    gate.close();
    advance(&clock, 100 * MS);
    gate.step();
    let mut second = attach(&host, &dir.socket());
    assert_eq!(second.generation, old + 1);
    assert_eq!(first.detach_reason(), Some(DetachReason::Replaced));
    gate.open();

    assert_attached(&host, &mut second, "g's decision detached g + 1");
    assert_eq!(host.status().generation, old + 1);
    assert_eq!(
        host.status().totals.detaches[DetachReason::Budget.to_wire() as usize],
        0
    );
    host.shutdown();
}
