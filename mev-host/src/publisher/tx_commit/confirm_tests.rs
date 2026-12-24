//! What a sampled estimate can end (design 26.5.3, item 9): nothing. Whole
//! loads on real sessions and real windowed `TX_COMMIT` taps, on simulated
//! time: each call costs what its test says, read from the counting clock,
//! and the service closes once per simulated second. Nothing sleeps.
//!
//! Every verdict here is the detach the session gets, so these tests say the
//! same of any budget behind the taps.

use {
    super::*,
    crate::{HostConfig, epoch::Capability},
    mev_api::{
        control::DetachReason,
        layout::{LayoutConfig, Limits},
    },
    std::{
        path::PathBuf,
        sync::atomic::{AtomicBool, Ordering::SeqCst},
        thread,
    },
};

const S: u64 = 1_000_000_000;
const MS: u64 = 1_000_000;
const US: u64 = 1_000;
const T0: u64 = 10 * S;
/// 2%.
const PPM: u64 = 20_000;
const COUNTED: u8 = Publisher::TX_TAP_WINDOWED_COUNTED;
const SEED: u64 = 0x5EED_0F26_0503_0001;
/// Calls per second and thread.
const CALLS: u64 = 2_000;

struct Rig {
    host: Arc<Host>,
    clock: Arc<AtomicU64>,
    due: u64,
    epoch: u64,
    generation: u64,
}

impl Rig {
    fn new(slots: usize) -> Option<Self> {
        if Capability::detect().lock_free().is_err() {
            eprintln!("skipped: no lock-free 128-bit compare-and-swap");
            return None;
        }
        let clock = Arc::new(AtomicU64::new(T0));
        let mut config = HostConfig::new(PathBuf::from("/nonexistent/mev.sock"));
        config.layout = LayoutConfig {
            feed_ring_count: 6,
            feed_ring_bytes: 65_536,
            inject_ring_bytes: 32_768,
            query_ring_bytes: 65_536,
        };
        config.limits = Limits {
            max_record_bytes: 4096,
            ..Limits::default()
        };
        config.timing.tap_share_window_ns = S;
        config.timing.tap_share_ppm = PPM;
        config.stat_slots = slots;
        let reading = Arc::clone(&clock);
        config.status_clock = Some(Arc::new(move || reading.load(SeqCst)));
        let host = Host::new_with_service_windows(config).unwrap();
        let mut rig = Self {
            due: host.window_due_ns(),
            host,
            clock,
            epoch: 1,
            generation: 0,
        };
        rig.attach();
        Some(rig)
    }

    /// A new session, in place of the last.
    fn attach(&mut self) {
        self.generation += 1;
        let session = self.host.session_for_tests(self.generation).unwrap();
        drop(self.host.install_session(Arc::new(session)));
    }

    fn publisher(&self, seed: u64) -> Publisher {
        let mut publisher = self.host.publisher();
        publisher.set_tx_sample_seed(SEED ^ seed.wrapping_mul(GAMMA));
        publisher
    }

    /// Closes the open window after its one second.
    fn close(&mut self) -> Option<DetachReason> {
        let now = self.clock.fetch_add(S, SeqCst) + S;
        self.host.close_windows(now, &mut self.due);
        self.epoch += 1;
        assert_eq!(self.host.service_epoch().0, self.epoch);
        self.host.take_detach(self.generation)
    }

    fn suspicions(&self) -> u64 {
        self.host.stats.totals().tap_share_suspicions
    }
}

/// What one call costs: `prefix` ns to its decision and, if it is a hit,
/// `suffix` after it.
#[derive(Clone, Copy, Debug)]
struct Cost {
    prefix: u64,
    suffix: Option<u64>,
}

impl Cost {
    const fn miss(prefix: u64) -> Self {
        Self {
            prefix,
            suffix: None,
        }
    }
}

fn begin(publisher: &mut Publisher) -> TxTap<'_, COUNTED> {
    Publisher::set_tx_counting_clock(0, 0);
    publisher.sampled_tx_tap::<COUNTED>().unwrap()
}

fn finish(mut tap: TxTap<'_, COUNTED>, cost: Cost) {
    Publisher::set_tx_counting_clock(cost.prefix, cost.suffix.unwrap_or(0));
    let hit = u64::from(cost.suffix.is_some());
    let _ = tap.decide(hit, 1 - hit);
}

fn call(publisher: &mut Publisher, cost: Cost) {
    finish(begin(publisher), cost);
}

/// [`CALLS`] calls, each `cost`, but for one of weight `weight`, `stall`
/// longer, if one of that weight came in the second half of the window.
/// Whether it did.
fn second_with(publisher: &mut Publisher, cost: Cost, weight: u8, stall: u64) -> bool {
    let mut stalled = false;
    for n in 0..CALLS {
        let tap = begin(publisher);
        let late = weight == 1 && n == 10 || n >= CALLS / 2;
        if !stalled && late && tap.window_weight() == weight {
            stalled = true;
            let prefix = cost.prefix + stall;
            finish(tap, Cost { prefix, ..cost });
        } else {
            finish(tap, cost);
        }
    }
    stalled
}

/// `ppm` of a second in [`CALLS`] even calls: all misses, or all hits with
/// half of the cost on each side of the decision.
fn even(ppm: u64) -> [Cost; 2] {
    let each = ppm * 1_000 / CALLS;
    assert_eq!(each * CALLS, ppm * 1_000, "no rounding");
    let half = each / 2;
    assert_eq!(half * 2, each);
    [
        Cost::miss(each),
        Cost {
            prefix: half,
            suffix: Some(half),
        },
    ]
}

/// At a true 1.7%: 200 µs or 4 ms more in a call of weight 64, or 15 ms in an
/// exactly timed call, whichever window of twelve it is in. 15 ms makes
/// exactly 2% of five windows. Then the same with a suspicion in window 2,
/// so that the interruption can be in any window of the check.
#[test]
fn no_single_interruption_detaches() {
    let mut suspected = 0;
    for (weight, stall) in [(64, 200 * US), (64, 4 * MS), (1, 15 * MS), (1, 4 * MS)] {
        for checked in [false, true] {
            for at in 1..=12 {
                for cost in even(17_000) {
                    let Some(mut rig) = Rig::new(2) else {
                        return;
                    };
                    let mut publisher = rig.publisher(at);
                    for window in 1..=20 {
                        let hit = if window == at {
                            // Under exact timing every call has weight 1.
                            second_with(&mut publisher, cost, weight, stall)
                                || second_with_one(&mut publisher, stall)
                        } else if checked && window == 2 {
                            second_with(&mut publisher, cost, 64, 4 * MS)
                        } else {
                            second_with(&mut publisher, cost, 1, 0)
                        };
                        assert!(hit);
                        assert_eq!(
                            rig.close(),
                            None,
                            "{stall} ns at weight {weight} in window {at}, {cost:?}: detached at \
                             close {window}"
                        );
                    }
                    suspected += rig.suspicions();
                }
            }
        }
    }
    assert!(suspected > 100, "{suspected}");
}

/// The interruption alone, on the next call, whatever its weight is.
fn second_with_one(publisher: &mut Publisher, stall: u64) -> bool {
    call(publisher, Cost::miss(stall));
    true
}

/// A call of weight 64 begins before or after the suspicion, stalls for 4 ms
/// and ends in any of the ten windows after it, while another thread spends a
/// true 1.7%. The suspicion is raised by an earlier such call.
#[test]
fn no_weighted_charge_carried_into_the_check_detaches() {
    for entry in [1, 2] {
        for landing in entry..=entry + 10 {
            for cost in even(17_000) {
                let Some(mut rig) = Rig::new(2) else {
                    return;
                };
                let mut steady = rig.publisher(1);
                let mut holder = rig.publisher(2);
                let mut held = None;
                let mut rest = Some(&mut holder);
                for window in 1..=20 {
                    if window == 1 {
                        assert!(second_with(&mut steady, cost, 64, 4 * MS));
                    } else {
                        second_with(&mut steady, cost, 1, 0);
                    }
                    if window == entry {
                        let holder = rest.take().unwrap();
                        loop {
                            call(holder, Cost::miss(0));
                            let (weight, ..) = holder.tx_window_plan();
                            if weight == 64 {
                                break;
                            }
                        }
                        held = Some(begin(holder));
                    }
                    if window == landing {
                        finish(held.take().unwrap(), Cost::miss(4 * MS));
                    }
                    assert_eq!(
                        rig.close(),
                        None,
                        "held from {entry} to {landing}, {cost:?}: detached at close {window}"
                    );
                }
                assert!(rig.suspicions() >= 1);
            }
        }
    }
}

/// The close, from 1, at which an even load of `ppm` is detached, if it is in
/// `windows` windows. It begins `late` calls into window 1.
fn detached_at(ppm: u64, cost: usize, late: u64, windows: u64) -> Option<u64> {
    let mut rig = Rig::new(2).unwrap();
    let cost = even(ppm)[cost];
    let mut publisher = rig.publisher(late);
    (1..=windows).find(|window| {
        for _ in if *window == 1 { late } else { 0 }..CALLS {
            call(&mut publisher, cost);
        }
        match rig.close() {
            None => false,
            Some(reason) => {
                assert_eq!(reason, DetachReason::Budget);
                true
            }
        }
    })
}

/// Thousands of evenly costly calls per second: a true 2.5% is detached
/// within twelve windows of its start and 12% within four, whether it starts
/// with a window or in the middle of one; exactly 2% never is.
#[test]
fn an_even_load_is_detached_in_time() {
    if Capability::detect().lock_free().is_err() {
        eprintln!("skipped: no lock-free 128-bit compare-and-swap");
        return;
    }
    for cost in [0, 1] {
        for late in [0, 1, CALLS / 2, CALLS - 1] {
            let at = detached_at(25_000, cost, late, 30);
            assert!(at.is_some_and(|at| at <= 12), "2.5%: {at:?}");
            let at = detached_at(120_000, cost, late, 30);
            assert!(at.is_some_and(|at| at <= 4), "12%: {at:?}");
            assert_eq!(detached_at(20_000, cost, late, 60), None, "2%");
        }
        // From the first window on: suspected at the first close, confirmed
        // by the first exactly timed window.
        assert_eq!(detached_at(120_000, cost, 0, 30), Some(3));
    }
}

/// Exactly 10% in one exactly timed window is exactly 2% over five: it does
/// not detach, one nanosecond more does, in that window's close.
#[test]
fn ten_percent_in_one_exact_window_is_the_limit() {
    for (spend, detached) in [(100 * MS, None), (100 * MS + 1, Some(DetachReason::Budget))] {
        let Some(mut rig) = Rig::new(2) else {
            return;
        };
        let mut publisher = rig.publisher(0);
        call(&mut publisher, Cost::miss(S));
        assert_eq!(rig.close(), None);
        assert_eq!(rig.close(), None);
        for _ in 0..4 {
            call(&mut publisher, Cost::miss(spend / 4));
        }
        call(&mut publisher, Cost::miss(spend % 4));
        assert_eq!(rig.close(), detached, "{spend}");
        for _ in 0..10 {
            assert_eq!(rig.close(), None);
        }
    }
}

/// A suspicion, at any stage of its check, says nothing of the session that
/// follows: it has the same calls detached at the same close of its own as a
/// session without predecessor, and a true 1.7% never.
#[test]
fn a_suspicion_has_no_effect_on_the_successor() {
    for before in 1..=8 {
        let Some(mut rig) = Rig::new(2) else {
            return;
        };
        let mut publisher = rig.publisher(before);
        let [cost, _] = even(17_000);
        assert!(second_with(&mut publisher, cost, 64, 4 * MS));
        assert_eq!(rig.close(), None);
        for _ in 1..before {
            second_with(&mut publisher, cost, 1, 0);
            assert_eq!(rig.close(), None);
        }
        assert_eq!(rig.suspicions(), 1);
        // Half of a window of the old session, half of one of the new.
        call(&mut publisher, Cost::miss(8 * MS));
        rig.attach();
        for _ in 0..20 {
            second_with(&mut publisher, cost, 1, 0);
            assert_eq!(rig.close(), None, "replaced after {before} windows");
        }
        rig.attach();
        let [cost, _] = even(120_000);
        let at = (1..=4).find(|_| {
            second_with(&mut publisher, cost, 1, 0);
            rig.close().is_some()
        });
        assert_eq!(at, Some(3), "after {before} windows");
    }
}

/// Eight threads for one simulated hour, each at a true 1.7% in even calls
/// and interrupted 12 times per second for 150 µs on top of it, in calls drawn
/// at random, one of which is held over each close: no detach. All of it is
/// 1.88% or less, but the estimate is over 2% again and again.
///
/// A debug build runs two simulated minutes of it.
#[test]
fn an_hour_of_interruptions_does_not_detach() {
    const THREADS: u64 = 8;
    const SECONDS: u64 = if cfg!(debug_assertions) { 120 } else { 3_600 };
    const INTERRUPTIONS: usize = 12;
    const INTERRUPTION: u64 = 150 * US;
    let Some(mut rig) = Rig::new(8) else {
        return;
    };
    let mut publishers: Vec<_> = (0..THREADS).map(|n| rig.publisher(n)).collect();
    let mut random = SEED;
    let mut next = move || {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        random
    };
    // One thread in four has only hits.
    let costs = even(17_000);
    let mut detached = None;
    for second in 1..=SECONDS {
        let mut held = Vec::new();
        for (thread, publisher) in publishers.iter_mut().enumerate() {
            let cost = costs[usize::from(thread % 4 == 3)];
            let interrupted = Cost {
                prefix: cost.prefix + INTERRUPTION,
                ..cost
            };
            // Distinct calls; the last of the second is always one.
            let mut calls = [CALLS - 1; INTERRUPTIONS];
            for n in 1..INTERRUPTIONS {
                calls[n] = loop {
                    let call = next() % CALLS;
                    if !calls[..n].contains(&call) {
                        break call;
                    }
                };
            }
            calls.sort_unstable();
            let mut due = calls.iter().copied().peekable();
            for n in 0..CALLS - 1 {
                let cost = match due.next_if_eq(&n) {
                    Some(_) => interrupted,
                    None => cost,
                };
                call(publisher, cost);
            }
            held.push((begin(publisher), interrupted));
        }
        if let Some(reason) = rig.close() {
            detached = detached.or(Some((second, reason)));
        }
        for (tap, cost) in held {
            finish(tap, cost);
        }
        assert_eq!(detached, None, "(second, reason)");
    }
    let suspicions = rig.suspicions();
    eprintln!("{suspicions} suspicions in {SECONDS} simulated seconds");
    assert!(suspicions > SECONDS / 60, "{suspicions}");
}

/// Publishing threads against a service that closes as fast as it can. Every
/// call of weight 64 takes a second and every other one a nanosecond, so the
/// ledger is suspected again and again, and one weighted charge in one
/// exactly timed window, by whatever race, would detach the session.
#[test]
fn no_race_lets_a_weighted_charge_into_the_check() {
    const THREADS: usize = 4;
    let Some(mut rig) = Rig::new(2) else {
        return;
    };
    let done = AtomicBool::new(false);
    let closes = if cfg!(debug_assertions) {
        20_000
    } else {
        200_000
    };
    let weighted: u64 = thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS)
            .map(|n| {
                let (rig, done) = (&rig, &done);
                let mut publisher = rig.publisher(n as u64);
                scope.spawn(move || {
                    let mut weighted = 0;
                    while !done.load(SeqCst) {
                        let tap = begin(&mut publisher);
                        let sampled = tap.window_weight() == 64;
                        weighted += u64::from(sampled);
                        finish(tap, Cost::miss(if sampled { S } else { 1 }));
                    }
                    weighted
                })
            })
            .collect();
        let mut due = rig.due;
        for close in 1..=closes {
            let now = rig.clock.fetch_add(S, SeqCst) + S;
            rig.host.close_windows(now, &mut due);
            if close % 64 == 0 {
                // Let sampled phases get past their first 64 calls.
                thread::yield_now();
                for _ in 0..20_000 {
                    std::hint::spin_loop();
                }
            }
        }
        done.store(true, SeqCst);
        threads.into_iter().map(|one| one.join().unwrap()).sum()
    });
    rig.epoch += closes;
    assert_eq!(rig.host.take_detach(1), None);
    assert!(weighted > 100, "{weighted}");
    assert!(rig.suspicions() > 100, "{}", rig.suspicions());
}
