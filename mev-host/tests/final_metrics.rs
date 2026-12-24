//! The last `mev-feed` interval (design 23.11), on the real service threads.
//!
//! `mevStatus` emits the periodic datapoints and the join the final one;
//! `mevSession` books the end of the session at shutdown (`Detach {
//! shutdown }`) on its own thread. The tests read what each datapoint carried
//! when it was emitted (`Host::feed_samples`): the interval that ends with the
//! shutdown must be emitted too, after the session thread has accounted for
//! the teardown, so that the datapoints add up to the totals. The rule is about the stream:
//! every count, the shutdown detach and the last drops included, appears
//! exactly once across the periodic datapoints and the final one, and the
//! final one is always emitted. Which of them carries the shutdown detach
//! depends on what `mevStatus` was doing: the final one when no round was
//! due, a periodic one when a due round was in progress at shutdown, and
//! then the final one carries zero for it. Both are tested. Shutdown runs
//! on a helper thread with a deadline, so a join that never returns fails
//! the test instead of hanging it.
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
        control::DetachReason,
        wire::{BankEventKind, BankStatus, KIND_TX_COMMIT},
    },
    mev_host::{
        EventOutcome, FeedSample, Host, HostError, Publish, Publisher, StatusSource, monotonic_ns,
    },
    std::{
        sync::{
            Arc, Condvar, Mutex, MutexGuard, PoisonError,
            atomic::{AtomicBool, Ordering::Relaxed},
            mpsc,
        },
        thread,
        time::{Duration, Instant},
    },
};

/// Index of `detach_shutdown` in a sample's detaches.
const SHUTDOWN: usize = 6;

/// `Host::shutdown` (request and join), which must return.
fn shutdown(host: &Arc<Host>) {
    let (done, joined) = mpsc::channel();
    let stopping = Arc::clone(host);
    thread::spawn(move || {
        stopping.shutdown();
        let _ = done.send(());
    });
    joined
        .recv_timeout(DEADLINE)
        .expect("shutdown joins both service threads");
}

fn sum(samples: &[FeedSample], field: impl Fn(&FeedSample) -> i64) -> i64 {
    samples.iter().map(field).sum()
}

fn publish(publisher: &mut Publisher, count: usize) {
    for _ in 0..count {
        let outcome = publisher
            .tap()
            .unwrap()
            .publish(KIND_TX_COMMIT, 64, |_, _| Some(64));
        assert!(matches!(outcome, Publish::Published { .. }), "{outcome:?}");
    }
}

/// A `StatusSource` that can hold `mevStatus` inside a round: after the
/// round has read its clock and pinned the session, before it decides
/// whether a datapoint is due. Nothing is published from it. Every hold is
/// bounded by [`DEADLINE`], after which the source lets every round pass.
#[derive(Default)]
struct Rounds {
    state: Mutex<RoundsState>,
    changed: Condvar,
}

#[derive(Default)]
struct RoundsState {
    closed: bool,
    permits: u64,
    /// Rounds that reached the source so far.
    arrivals: u64,
    /// The arrival held right now; 0 when none is.
    held: u64,
}

impl Rounds {
    fn state(&self) -> MutexGuard<'_, RoundsState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until a round that arrived after `arrival` is held. Returns
    /// its arrival.
    fn held_after(&self, arrival: u64) -> u64 {
        let deadline = Instant::now() + DEADLINE;
        let mut state = self.state();
        while state.held <= arrival {
            let left = deadline
                .checked_duration_since(Instant::now())
                .expect("no status round reached the source");
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        state.held
    }

    /// Holds the next round to arrive. Returns its arrival.
    fn close(&self) -> u64 {
        self.state().closed = true;
        self.held_after(0)
    }

    /// Lets the round held as `arrival` go and holds the one after it.
    fn step(&self, arrival: u64) -> u64 {
        self.state().permits += 1;
        self.changed.notify_all();
        self.held_after(arrival)
    }
}

impl StatusSource for Rounds {
    fn bank_status(&self) -> Option<BankStatus> {
        let deadline = Instant::now() + DEADLINE;
        let mut state = self.state();
        state.arrivals += 1;
        let arrival = state.arrivals;
        while state.closed && state.permits == 0 {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                state.closed = false;
                break;
            };
            state.held = arrival;
            self.changed.notify_all();
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        if state.closed {
            state.permits -= 1;
        }
        state.held = 0;
        self.changed.notify_all();
        None
    }
}

/// Lets every round pass from when it is dropped, also when the test
/// fails while a round is held.
struct Open(Arc<Rounds>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.state().closed = false;
        self.0.changed.notify_all();
    }
}

/// A due round is in progress when the host shuts down (design 23.11, the
/// re-check): `mevStatus` is held inside a round that will emit a periodic
/// datapoint, shutdown is requested, and the round is let go only once the
/// session thread has counted the shutdown detach. That periodic datapoint
/// then carries the detach, and with it the last records, the last ring
/// drop and the last missed event, all made while the round was held. The
/// final datapoint is emitted all the same and carries zero for each of
/// them: every count is in the stream exactly once.
///
/// The round is known to be due without racing the clock: an earlier round
/// is held while the status clock is moved one period forward, so that one
/// had read the old time; the round held next is the first to start after
/// the move. With the sleeping and with the spinning cadence.
#[test]
fn a_due_round_in_progress_at_shutdown_carries_the_detach_and_the_final_interval_zero() {
    const PERIOD_NS: u64 = 1_000_000_000;
    const BODY: usize = 2_000;
    for spin in [false, true] {
        let dir = TestDir::new();
        let mut config = config(&dir);
        config.status_spin = spin;
        config.timing.metrics_period_ns = PERIOD_NS;
        let clock = manual_clock(&mut config);
        let host = start(config);
        host.capture_feed_samples();
        let rounds = Arc::new(Rounds::default());
        host.set_status_source(Some(Arc::clone(&rounds) as Arc<dyn StatusSource>));
        let runner = attach(&host, &dir.socket());
        let open = Open(Arc::clone(&rounds));

        let earlier = rounds.close();
        clock.fetch_add(PERIOD_NS, Relaxed);
        let due = rounds.step(earlier);
        assert_eq!(due, earlier + 1, "spin {spin}: the very next round");
        assert!(
            host.feed_samples().is_empty(),
            "spin {spin}: the earlier round had read the old time"
        );

        // The last records and the one drop of a ring filled to the brim,
        // and the one event that missed ring 3's lock.
        let mut publisher = host.publisher();
        // A ring of the fixture holds fewer records than its bytes divided
        // by one body, so a fill that never meets a full ring fails.
        let cap = layout().feed_ring_bytes / BODY as u64;
        let mut published = 0i64;
        let mut full = false;
        for _ in 0..=cap {
            let outcome = publisher
                .tap()
                .unwrap()
                .publish(KIND_TX_COMMIT, BODY, |_, _| Some(BODY));
            match outcome {
                Publish::Published { .. } => published += 1,
                Publish::RingFull => {
                    full = true;
                    break;
                }
                other => panic!("spin {spin}: {other:?}"),
            }
        }
        assert!(full, "spin {spin}: {published} records without filling");
        assert!(published > 0);
        let hold = host.hold_events_ring();
        let missed = publisher.bank_event(BankEventKind::Frozen, 10, 11, 9, 8);
        assert_eq!(missed, EventOutcome::Contended, "spin {spin}");
        drop(hold);
        drop(publisher);

        host.request_shutdown();
        wait_until("the shutdown detach to be counted", || {
            host.status().totals.detaches[SHUTDOWN] == 1
        });
        assert!(
            host.feed_samples().is_empty(),
            "spin {spin}: the due round is still held"
        );
        // Released before the join: the round still pins the session the
        // session thread is waiting to retire.
        drop(open);
        shutdown(&host);

        let samples = host.feed_samples();
        assert_eq!(samples.len(), 2, "spin {spin}: {samples:?}");
        let (periodic, last) = (&samples[0], &samples[1]);
        assert!(periodic.attached, "spin {spin}: it had pinned the session");
        assert_eq!(periodic.detaches[SHUTDOWN], 1, "spin {spin}: {periodic:?}");
        assert_eq!(
            (
                periodic.published,
                periodic.dropped_ring_full,
                periodic.ring3_try_lock_misses,
                periodic.attaches,
            ),
            (published, 1, 1, 1),
            "spin {spin}: {periodic:?}"
        );
        assert!(!last.attached, "spin {spin}: {last:?}");
        assert_eq!(last.detaches, [0; 8], "spin {spin}: {last:?}");
        assert_eq!(
            (
                last.published,
                last.dropped_ring_full,
                last.ring3_try_lock_misses,
                last.attaches,
            ),
            (0, 0, 0, 0),
            "spin {spin}: {last:?}"
        );

        // The stream against the totals, none of which is zero.
        let totals = host.status().totals;
        assert_eq!(
            (
                totals.published,
                totals.dropped_ring_full,
                totals.ring3_try_lock_misses,
                totals.events_contention,
                totals.attaches,
                totals.detaches[SHUTDOWN],
            ),
            (published as u64, 1, 1, 1, 1, 1),
            "spin {spin}"
        );
        assert_eq!(sum(&samples, |sample| sample.published), published);
        assert_eq!(sum(&samples, |sample| sample.dropped_ring_full), 1);
        assert_eq!(sum(&samples, |sample| sample.ring3_try_lock_misses), 1);
        assert_eq!(sum(&samples, |sample| sample.attaches), 1);
        assert_eq!(sum(&samples, |sample| sample.detaches[SHUTDOWN]), 1);
        assert_eq!(
            sum(&samples, |sample| sample.detaches.iter().sum()),
            1,
            "spin {spin}: and no other detach"
        );
        drop(runner);
    }
}

/// A thread suspended inside one `bank_event`, after the event is published
/// or lost and before its tap is recorded.
struct Held {
    release: mpsc::Sender<()>,
    returned: mpsc::Receiver<EventOutcome>,
    thread: thread::JoinHandle<()>,
}

impl Held {
    /// Returns once the thread is suspended. It resumes when released, when
    /// this is dropped by a failing test, or after [`DEADLINE`].
    fn bank_event(host: &Arc<Host>) -> Self {
        let (reached, arrived) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let (done, returned) = mpsc::channel();
        let released = Mutex::new(released);
        let host = Arc::clone(host);
        let thread = thread::spawn(move || {
            let mut publisher = host.publisher();
            publisher.set_charge_hook(move || {
                let _ = reached.send(());
                let _ = released
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .recv_timeout(DEADLINE);
            });
            let outcome = publisher.bank_event(BankEventKind::Frozen, 20, 21, 19, 18);
            drop(publisher);
            let _ = done.send(outcome);
        });
        arrived
            .recv_timeout(DEADLINE)
            .expect("the bank event reached its charge");
        Self {
            release,
            returned,
            thread,
        }
    }

    /// Lets the thread record its tap and waits until it has finished.
    fn release(self) -> EventOutcome {
        self.release.send(()).unwrap();
        let outcome = self
            .returned
            .recv_timeout(DEADLINE)
            .expect("the held bank event returns");
        self.thread.join().unwrap();
        outcome
    }
}

/// One pool-ring tap that publishes and one bank event that misses ring 3's
/// lock: two taps, one publication, one miss.
fn controls(host: &Arc<Host>) {
    let mut publisher = host.publisher();
    publish(&mut publisher, 1);
    let hold = host.hold_events_ring();
    let missed = publisher.bank_event(BankEventKind::Frozen, 10, 11, 9, 8);
    assert_eq!(missed, EventOutcome::Contended);
    drop(hold);
}

/// Taps, publications, ring 3 misses and shutdown detaches of a sample.
fn counts(sample: &FeedSample) -> [i64; 4] {
    [
        sample.taps,
        sample.published,
        sample.ring3_try_lock_misses,
        sample.detaches[SHUTDOWN],
    ]
}

/// The samples add up to the host's totals, tap time included, and the
/// totals are `expected` ([`counts`]' order).
fn assert_stream_is_the_totals(host: &Host, expected: [u64; 4]) {
    let samples = host.feed_samples();
    let totals = host.status().totals;
    assert_eq!(
        [
            totals.taps,
            totals.published,
            totals.ring3_try_lock_misses,
            totals.detaches[SHUTDOWN],
        ],
        expected
    );
    let streamed = [0, 1, 2, 3].map(|field| sum(&samples, |sample| counts(sample)[field]) as u64);
    assert_eq!(streamed, expected, "{samples:?}");
    assert_eq!(
        sum(&samples, |sample| sample.tap_ns) as u64,
        totals.tap_ns,
        "{samples:?}"
    );
}

/// Design 25.6, a probe: a bank event is suspended between its
/// publication and the recording of its tap, and the validator's shared exit
/// flag is raised. The session thread's drain finds the session still pinned
/// and the final datapoint waits; once the tap is recorded it carries it.
/// With the sleeping and with the spinning cadence.
#[test]
fn the_final_interval_waits_for_a_bank_event_that_has_not_recorded_its_tap() {
    const PERIOD_NS: u64 = 1_000_000_000;
    for spin in [false, true] {
        let dir = TestDir::new();
        let mut config = config(&dir);
        config.status_spin = spin;
        config.timing.metrics_period_ns = PERIOD_NS;
        let exit = Arc::new(AtomicBool::new(false));
        config.exit = Some(Arc::clone(&exit));
        let clock = manual_clock(&mut config);
        let host = start(config);
        host.capture_feed_samples();
        let runner = attach(&host, &dir.socket());
        controls(&host);
        clock.fetch_add(PERIOD_NS, Relaxed);
        wait_until("the periodic datapoint", || !host.feed_samples().is_empty());

        let held = Held::bank_event(&host);
        exit.store(true, Relaxed);
        wait_until("the drain to find the session pinned", || {
            let status = host.status();
            status.totals.detaches[SHUTDOWN] == 1 && status.retired_sessions == 1
        });
        assert_eq!(host.feed_samples().len(), 1, "spin {spin}: not final yet");

        let outcome = held.release();
        assert!(
            matches!(outcome, EventOutcome::Published { .. }),
            "spin {spin}: {outcome:?}"
        );
        shutdown(&host);

        let samples = host.feed_samples();
        assert_eq!(samples.len(), 2, "spin {spin}: {samples:?}");
        assert_eq!(counts(&samples[0]), [2, 1, 1, 0], "spin {spin}");
        assert_eq!(counts(&samples[1]), [1, 1, 0, 1], "spin {spin}");
        assert!(!samples[1].attached, "spin {spin}");
        assert_stream_is_the_totals(&host, [3, 2, 1, 1]);
        drop(runner);
    }
}

/// The same with two generations pinned: one event is suspended on the first
/// session, which a second runner then replaces, and another on the second,
/// having missed ring 3's lock. Shutdown waits for both, whichever is
/// released first. A periodic datapoint taken while both are suspended has
/// neither tap, and the final one has both.
#[test]
fn the_final_interval_waits_for_the_pins_of_a_replaced_and_the_live_session() {
    const PERIOD_NS: u64 = 1_000_000_000;
    for (spin, old_first) in [(false, true), (false, false), (true, true), (true, false)] {
        let case = format!("spin {spin}, old first {old_first}");
        let dir = TestDir::new();
        let mut config = config(&dir);
        config.status_spin = spin;
        config.timing.metrics_period_ns = PERIOD_NS;
        let exit = Arc::new(AtomicBool::new(false));
        config.exit = Some(Arc::clone(&exit));
        let clock = manual_clock(&mut config);
        let host = start(config);
        host.capture_feed_samples();
        let first = attach(&host, &dir.socket());
        controls(&host);

        let old = Held::bank_event(&host);
        let second = attach(&host, &dir.socket());
        assert_eq!(second.generation, 2, "{case}");
        wait_until("the replaced session to be kept", || {
            host.status().retired_sessions == 1
        });
        let hold = host.hold_events_ring();
        let live = Held::bank_event(&host);
        drop(hold);

        clock.fetch_add(PERIOD_NS, Relaxed);
        wait_until("the periodic datapoint", || !host.feed_samples().is_empty());
        exit.store(true, Relaxed);
        wait_until("the drain to find both sessions pinned", || {
            let status = host.status();
            status.totals.detaches[SHUTDOWN] == 1 && status.retired_sessions == 2
        });
        assert_eq!(host.feed_samples().len(), 1, "{case}: not final yet");

        let (sooner, later) = if old_first { (old, live) } else { (live, old) };
        let sooner = sooner.release();
        wait_until("one session to be drained", || {
            host.status().retired_sessions == 1
        });
        assert_eq!(host.feed_samples().len(), 1, "{case}: one pin is left");
        let later = later.release();
        shutdown(&host);

        let (old, live) = if old_first {
            (sooner, later)
        } else {
            (later, sooner)
        };
        assert!(
            matches!(old, EventOutcome::Published { .. }),
            "{case}: {old:?}"
        );
        assert_eq!(live, EventOutcome::Contended, "{case}");
        let samples = host.feed_samples();
        assert_eq!(samples.len(), 2, "{case}: {samples:?}");
        assert_eq!(counts(&samples[0]), [2, 2, 2, 0], "{case}");
        assert_eq!(counts(&samples[1]), [2, 0, 0, 1], "{case}");
        assert_stream_is_the_totals(&host, [4, 2, 2, 1]);
        drop((first, second));
    }
}

/// A periodic round already due when the host shuts down takes its snapshot
/// after the suspended event has recorded its tap: that datapoint carries
/// the tap and the final one carries none, so it is in the stream once. A
/// bank event after the shutdown adds nothing.
#[test]
fn a_due_round_in_progress_at_shutdown_carries_a_late_tap_once() {
    const PERIOD_NS: u64 = 1_000_000_000;
    for spin in [false, true] {
        let dir = TestDir::new();
        let mut config = config(&dir);
        config.status_spin = spin;
        config.timing.metrics_period_ns = PERIOD_NS;
        let clock = manual_clock(&mut config);
        let host = start(config);
        host.capture_feed_samples();
        let rounds = Arc::new(Rounds::default());
        host.set_status_source(Some(Arc::clone(&rounds) as Arc<dyn StatusSource>));
        let runner = attach(&host, &dir.socket());
        let open = Open(Arc::clone(&rounds));
        controls(&host);
        let held = Held::bank_event(&host);

        let earlier = rounds.close();
        clock.fetch_add(PERIOD_NS, Relaxed);
        rounds.step(earlier);
        host.request_shutdown();
        wait_until("the drain to find the session pinned", || {
            let status = host.status();
            status.totals.detaches[SHUTDOWN] == 1 && status.retired_sessions == 1
        });
        held.release();
        assert!(host.feed_samples().is_empty(), "spin {spin}: still held");
        // Released before the join: the round pins the session too.
        drop(open);
        shutdown(&host);

        let mut publisher = host.publisher();
        let after = publisher.bank_event(BankEventKind::Frozen, 30, 31, 29, 28);
        assert_eq!(after, EventOutcome::Inactive, "spin {spin}");

        let samples = host.feed_samples();
        assert_eq!(samples.len(), 2, "spin {spin}: {samples:?}");
        assert_eq!(counts(&samples[0]), [3, 2, 1, 1], "spin {spin}");
        assert_eq!(counts(&samples[1]), [0; 4], "spin {spin}");
        assert_eq!(samples[1].tap_ns, 0, "spin {spin}");
        assert_stream_is_the_totals(&host, [3, 2, 1, 1]);
        drop(runner);
    }
}

/// The complementary case: no round is due when the host shuts down, so
/// the final interval is the one that carries the shutdown detach.
///
/// A session is attached and publishes; one periodic datapoint reports
/// that; more is published and the host shuts down. The periodic datapoint
/// is due by the status clock, which the test moves one metrics period
/// forward once and then leaves alone: no periodic datapoint can follow,
/// so the second and last one is the final interval and nothing else can
/// stand in for it. It is detached and carries the shutdown detach and the
/// records since the first; together the two carry every record and the
/// one attach. With the sleeping and with the spinning cadence.
#[test]
fn the_final_interval_carries_the_shutdown_detach_exactly_once() {
    const PERIOD_NS: u64 = 1_000_000_000;
    for spin in [false, true] {
        let dir = TestDir::new();
        let mut config = config(&dir);
        config.status_spin = spin;
        config.timing.metrics_period_ns = PERIOD_NS;
        let clock = manual_clock(&mut config);
        let host = start(config);
        host.capture_feed_samples();
        let runner = attach(&host, &dir.socket());
        let mut publisher = host.publisher();
        publish(&mut publisher, 3);
        clock.fetch_add(PERIOD_NS, Relaxed);
        wait_until("the periodic datapoint", || !host.feed_samples().is_empty());
        let periodic = host.feed_samples();
        assert_eq!(periodic.len(), 1);
        assert!(periodic[0].attached, "spin {spin}: {periodic:?}");
        assert_eq!(
            (periodic[0].attaches, periodic[0].published),
            (1, 3),
            "spin {spin}: {periodic:?}"
        );
        assert_eq!(periodic[0].detaches, [0; 8]);
        publish(&mut publisher, 2);
        drop(publisher);

        shutdown(&host);
        let samples = host.feed_samples();
        assert_eq!(samples.len(), 2, "spin {spin}: {samples:?}");
        assert_eq!(samples[0], periodic[0]);
        let last = samples.last().unwrap();
        assert_eq!(
            (last.attaches, last.published),
            (0, 2),
            "spin {spin}: counted from the periodic datapoint: {last:?}"
        );
        assert!(!last.attached, "spin {spin}: {last:?}");
        assert_eq!(last.detaches[SHUTDOWN], 1, "spin {spin}: {last:?}");
        assert_eq!(
            sum(&samples, |sample| sample.detaches[SHUTDOWN]),
            1,
            "spin {spin}: once"
        );
        assert_eq!(
            sum(&samples, |sample| sample.detaches.iter().sum()),
            1,
            "spin {spin}: and no other detach"
        );
        assert_eq!(sum(&samples, |sample| sample.attaches), 1, "spin {spin}");
        let totals = host.status().totals;
        assert_eq!(totals.published, 5);
        assert_eq!(sum(&samples, |sample| sample.published), 5, "spin {spin}");
        assert_eq!(totals.detaches[SHUTDOWN], 1);
        drop(runner);
    }
}

/// Two sessions end for their tap share, one before the periodic datapoint
/// and one after it: each is in one interval, with its cause, and the causes
/// add up to `detach_budget` in both. The status clock is moved once, so the
/// second datapoint is the final one.
#[test]
fn every_budget_end_is_in_one_interval_with_its_cause() {
    /// Index of `detach_budget` in a sample's detaches.
    const BUDGET: usize = 5;
    const PERIOD_NS: u64 = 1_000_000_000;
    const WINDOW_NS: u64 = 1_000_000_000;
    let dir = TestDir::new();
    let mut config = config(&dir);
    config.timing.metrics_period_ns = PERIOD_NS;
    config.timing.tap_share_window_ns = WINDOW_NS;
    config.timing.tap_share_ppm = 20_000;
    // The second runner is not refused for coming too soon.
    config.timing.attach_interval_ns = 1;
    config.timing.attach_backoff_max_ns = 1;
    let clock = manual_clock(&mut config);
    let host = start(config);
    host.capture_feed_samples();
    let end_for_its_tap_share = || {
        let mut runner = attach(&host, &dir.socket());
        let mut publisher = host.publisher();
        let tap = publisher.tap().unwrap();
        // Over 2% of five windows, also if a window boundary splits it.
        thread::sleep(Duration::from_millis(150));
        drop(tap);
        // A tap in a later window closes it.
        let window = monotonic_ns() / WINDOW_NS;
        wait_until("the next window", || monotonic_ns() / WINDOW_NS > window);
        drop(publisher.tap());
        assert_eq!(runner.detach_reason(), Some(DetachReason::Budget));
    };
    let causes = |sample: &FeedSample| {
        [
            sample.detaches[BUDGET],
            sample.detach_budget_tap_share,
            sample.detach_budget_wake_limits,
            sample.detach_budget_subscription_keys,
        ]
    };

    end_for_its_tap_share();
    clock.fetch_add(PERIOD_NS, Relaxed);
    wait_until("the periodic datapoint", || !host.feed_samples().is_empty());
    end_for_its_tap_share();
    shutdown(&host);

    let samples = host.feed_samples();
    assert_eq!(samples.len(), 2, "{samples:?}");
    for sample in &samples {
        assert_eq!(causes(sample), [1, 1, 0, 0], "{sample:?}");
        assert_eq!(sample.detaches.iter().sum::<i64>(), 1, "{sample:?}");
        // A gauge beside the counts: the share of the latest such end.
        assert!(sample.last_tap_share_detach_ppm >= 20_000, "{sample:?}");
    }
    let totals = host.status().totals;
    assert_eq!(
        u64::try_from(samples[1].last_tap_share_detach_ppm).unwrap(),
        totals.last_tap_share_detach_ppm
    );
    assert_eq!(
        [
            totals.detaches[BUDGET],
            totals.detach_budget_tap_share,
            totals.detach_budget_wake_limits,
            totals.detach_budget_subscription_keys,
        ],
        [2, 2, 0, 0]
    );
}

/// With service windows a session over its tap share is suspected, checked
/// and then ended (design 26.5.3), on the real service threads: each step is
/// counted in one interval, and while the session lives the datapoints give
/// the share it was last judged at and whether that was exact. What the end
/// is booked with is the exact share.
#[test]
fn a_suspicion_and_its_confirmation_are_in_the_datapoints() {
    const PERIOD_NS: u64 = 1_000_000_000;
    /// 5 ms of five windows.
    const PPM: u64 = 1_000;
    let dir = TestDir::new();
    let mut config = config(&dir);
    config.timing.metrics_period_ns = PERIOD_NS;
    config.timing.tap_share_window_ns = PERIOD_NS;
    config.timing.tap_share_ppm = PPM;
    config.timing.heartbeat_timeout_ns = 1_000 * PERIOD_NS;
    let clock = manual_clock(&mut config);
    let host = match Host::new_with_service_windows(config) {
        Ok(host) => host,
        Err(error) => {
            eprintln!("skipped: {error:?}");
            return;
        }
    };
    host.enable_service_assessment_log(16).unwrap();
    host.capture_feed_samples();
    host.start_service().unwrap();
    host.start_accepting().unwrap();
    let mut runner = attach(&host, &dir.socket());
    let mut publisher = host.publisher();
    // Generic taps are timed as a whole in every epoch.
    let mut epoch = |spend_ms: u64| {
        let open = host.service_epoch().0;
        let tap = publisher.tap().unwrap();
        thread::sleep(Duration::from_millis(spend_ms));
        drop(tap);
        let samples = host.feed_samples().len();
        clock.fetch_add(PERIOD_NS, Relaxed);
        wait_until("the close and a datapoint", || {
            host.service_epoch().0 > open && host.feed_samples().len() > samples
        });
    };
    epoch(10);
    epoch(0);
    // Judged exactly, and visible as a share, but within the limit.
    epoch(1);
    epoch(0);
    assert_eq!(host.status().totals.detaches, [0; 8]);
    epoch(10);
    assert_eq!(runner.detach_reason(), Some(DetachReason::Budget));
    shutdown(&host);

    let judged: Vec<_> = host
        .service_assessments()
        .iter()
        .filter(|one| !one.released)
        .map(|one| (one.epoch, one.suspected, one.exact, one.detach_posted))
        .collect();
    assert_eq!(
        judged[..5],
        [
            (1, true, false, false),
            (2, false, false, false),
            (3, false, true, false),
            (4, false, true, false),
            (5, false, true, true),
        ]
    );
    let samples = host.feed_samples();
    let sum = |of: fn(&FeedSample) -> i64| samples.iter().map(of).sum::<i64>();
    assert_eq!(sum(|sample| sample.tap_share_suspicions), 1, "{samples:?}");
    assert_eq!(sum(|sample| sample.tap_share_confirmed), 1, "{samples:?}");
    assert_eq!(sum(|sample| sample.detach_budget_tap_share), 1);
    let totals = host.status().totals;
    assert_eq!(
        (totals.tap_share_suspicions, totals.tap_share_confirmed),
        (1, 1)
    );
    let live = |exact: bool| {
        let mut live = samples
            .iter()
            .filter(|sample| sample.live_tap_share_exact == exact)
            .map(|sample| sample.live_tap_share_ppm);
        live.find(|ppm| *ppm > 0)
    };
    assert!(live(false).is_some_and(|ppm| ppm >= 2_000), "{samples:?}");
    assert!(live(true).is_some(), "{samples:?}");
    let last = samples.last().unwrap();
    assert_eq!(
        (last.live_tap_share_ppm, last.live_tap_share_exact),
        (0, false),
        "no session"
    );
    let ended = host.service_assessments()[4].judged_share_ppm;
    assert!(ended >= 2_000);
    assert_eq!(totals.last_tap_share_detach_ppm, ended);
}

/// With `mevStatus` alone (no socket, no session thread) the final interval
/// is still emitted, and the stop does not wait for a thread that never
/// existed.
#[test]
fn a_host_without_a_session_thread_emits_its_final_interval() {
    let dir = TestDir::new();
    let host = Host::new(config(&dir)).unwrap();
    host.capture_feed_samples();
    host.start_service().unwrap();
    shutdown(&host);
    let samples = host.feed_samples();
    assert_eq!(samples.len(), 1, "the final datapoint only: {samples:?}");
    assert!(!samples[0].attached);
    assert_eq!(samples[0].detaches, [0; 8]);
}

/// Once the final interval is out with no session thread, none is started:
/// the start is refused before the socket is bound, so no session can
/// follow the interval that was the last.
#[test]
fn a_start_after_the_final_interval_is_refused_and_binds_nothing() {
    let dir = TestDir::new();
    let host = Host::new(config(&dir)).unwrap();
    host.capture_feed_samples();
    host.start_service().unwrap();
    shutdown(&host);
    assert_eq!(host.feed_samples().len(), 1);

    assert_eq!(host.start_accepting(), Err(HostError::Stopped));
    assert!(!dir.socket().exists(), "nothing was bound");
    assert!(!host.status().accepting);
    shutdown(&host);
    assert_eq!(host.feed_samples().len(), 1, "still the one final interval");
}

/// The join emits the final interval, not `mevStatus`: threads that have
/// stopped and exited leave it out until then. Concurrent and repeated joins
/// emit it once. With the sleeping and with the spinning cadence.
#[test]
fn the_final_interval_comes_with_a_join_and_only_once() {
    for spin in [false, true] {
        let dir = TestDir::new();
        let mut config = config(&dir);
        config.status_spin = spin;
        let host = start(config);
        host.capture_feed_samples();
        host.request_shutdown();
        wait_until("both threads to exit", || Arc::strong_count(&host) == 1);
        assert!(host.feed_samples().is_empty(), "spin {spin}: no join yet");

        let joins: Vec<_> = (0..4)
            .map(|_| {
                let host = Arc::clone(&host);
                thread::spawn(move || {
                    host.join();
                    assert_eq!(host.feed_samples().len(), 1, "out when it returns");
                })
            })
            .collect();
        for join in joins {
            join.join().unwrap();
        }
        shutdown(&host);
        let samples = host.feed_samples();
        assert_eq!(samples.len(), 1, "spin {spin}: {samples:?}");
        let last = &samples[0];
        assert_eq!(
            (
                last.shutdown_incomplete,
                last.shutdown_outstanding_pins,
                last.shutdown_detached_threads
            ),
            (false, 0, 0),
            "spin {spin}"
        );
    }
}

/// A join racing the start of both threads. The service is started either
/// way, the session thread unless a join got there first, and there is one
/// final interval once the service has been joined.
#[test]
fn a_join_racing_the_starts_leaves_one_final_interval() {
    for round in 0..50 {
        let dir = TestDir::new();
        let host = Host::new(config(&dir)).unwrap();
        host.capture_feed_samples();
        let starting = Arc::clone(&host);
        let starter = thread::spawn(move || {
            let service = starting.start_service();
            (service, starting.start_accepting())
        });
        shutdown(&host);
        let (service, accepting) = starter.join().unwrap();
        assert_eq!(service, Ok(()), "round {round}");
        assert!(
            matches!(accepting, Ok(()) | Err(HostError::Stopped)),
            "round {round}: {accepting:?}"
        );
        // For a start the first join came before.
        shutdown(&host);
        assert_eq!(host.feed_samples().len(), 1, "round {round}");
        assert!(!dir.socket().exists(), "round {round}");
    }
}

/// A join before anything was started, and a start that failed, leave
/// nothing behind: the service started afterwards has its one final
/// interval.
#[test]
fn an_early_join_or_a_failed_start_does_not_use_up_the_final_interval() {
    let dir = TestDir::new();
    let host = Host::new(config(&dir)).unwrap();
    host.capture_feed_samples();
    host.join();
    host.fail_next_spawns(1);
    assert!(matches!(host.start_service(), Err(HostError::Thread)));
    host.join();
    assert!(host.feed_samples().is_empty());
    host.start_service().unwrap();
    host.start_accepting().unwrap();
    shutdown(&host);
    assert_eq!(host.feed_samples().len(), 1);
}

/// The datapoints are kept only by a host a test asked to keep them.
#[test]
fn a_host_keeps_no_datapoints_unless_asked() {
    let dir = TestDir::new();
    let host = Host::new(config(&dir)).unwrap();
    host.start_service().unwrap();
    shutdown(&host);
    assert!(host.feed_samples().is_empty());
}

/// The same when the session thread failed to start: the final interval
/// is emitted and the stop returns.
#[test]
fn a_session_thread_that_failed_to_start_does_not_hold_the_final_interval() {
    let dir = TestDir::new();
    let host = Host::new(config(&dir)).unwrap();
    host.capture_feed_samples();
    host.start_service().unwrap();
    host.fail_next_spawns(1);
    assert!(matches!(host.start_accepting(), Err(HostError::Thread)));
    shutdown(&host);
    let samples = host.feed_samples();
    assert_eq!(samples.len(), 1, "the final datapoint only: {samples:?}");
    assert!(!samples[0].attached);
}

/// Stops that have no `mevStatus` to report anything still return: a
/// service that failed to start, and a host with the session thread alone.
#[test]
fn a_stop_without_the_status_thread_returns_and_reports_nothing() {
    let dir = TestDir::new();
    let host = Host::new(config(&dir)).unwrap();
    host.capture_feed_samples();
    host.fail_next_spawns(1);
    assert!(matches!(host.start_service(), Err(HostError::Thread)));
    shutdown(&host);
    assert!(host.feed_samples().is_empty());

    let dir = TestDir::new();
    let host = Host::new(config(&dir)).unwrap();
    host.capture_feed_samples();
    host.start_accepting().unwrap();
    shutdown(&host);
    assert!(host.feed_samples().is_empty());
}
