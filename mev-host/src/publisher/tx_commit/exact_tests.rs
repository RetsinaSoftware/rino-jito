//! Exact timing (design 26.5.3) at the windowed `TX_COMMIT` tap: which calls
//! reach an exactly timed window, at which weight, and what the sampler does
//! meanwhile. Real sessions and publishers; the service clock is injected,
//! the taps' clock is the counting one, and every close is the service's own
//! ([`Host::close_windows`]), also where a test runs it, or a call, in the
//! middle of the other.
//!
//! Epoch 1 always raises the suspicion, so epoch 2 is still sampled, epochs
//! 3 to 7 are exactly timed and epoch 8 is sampled again.

use {
    super::*,
    crate::{
        HostConfig,
        epoch::{Capability, before_exchange},
    },
    mev_api::layout::{LayoutConfig, Limits},
    std::{
        cell::RefCell,
        path::PathBuf,
        sync::{Mutex, atomic::Ordering::SeqCst},
    },
};

const S: u64 = 1_000_000_000;
const MS: u64 = 1_000_000;
const T0: u64 = 10 * S;
const PPM: u64 = 20_000;
const COUNTED: u8 = Publisher::TX_TAP_WINDOWED_COUNTED;
const SEED: u64 = 0x91E1_0DA5_C79E_7B1D;
/// The counting clock's usual step.
const STEP: u64 = 10;
/// The prefix of a held call: at weight 64, 256 ms.
const STALL: u64 = 4 * MS;
const SLOTS: usize = 2;
const EXACT: std::ops::RangeInclusive<u64> = 3..=7;

/// Runs at the reading this many after the next.
type AtReading = Option<(usize, Box<dyn FnOnce()>)>;

thread_local! {
    /// Run by the service clock at its reading number `.0` from now on.
    static AT_READING: RefCell<AtReading> = const { RefCell::new(None) };
}

fn service_reading() {
    let due = AT_READING.with(|slot| {
        let mut slot = slot.borrow_mut();
        match slot.as_mut() {
            Some((0, _)) => slot.take().map(|(_, hook)| hook),
            Some((left, _)) => {
                *left -= 1;
                None
            }
            None => None,
        }
    });
    if let Some(hook) = due {
        hook();
    }
}

#[derive(Clone)]
struct Rig {
    host: Arc<Host>,
    clock: Arc<AtomicU64>,
}

impl Rig {
    /// Closes the open epoch, one window long.
    fn close(&self) {
        let now = self.clock.fetch_add(S, SeqCst) + S;
        let mut due = self.host.window_due_ns();
        let epoch = self.epoch();
        self.host.close_windows(now, &mut due);
        assert_eq!(self.epoch(), epoch + 1);
    }

    /// [`Self::close`] with `between` run after the last cell of the one
    /// ledger was swapped and before the new epoch is published.
    fn close_around(&self, between: impl FnOnce() + 'static) {
        // One reading before the first swap, one after each.
        let last = SLOTS + 1;
        AT_READING.with(|slot| *slot.borrow_mut() = Some((last, Box::new(between))));
        self.close();
        AT_READING.with(|slot| assert!(slot.borrow().is_none(), "it ran"));
    }

    fn epoch(&self) -> u64 {
        self.host.service_epoch().0
    }

    fn install(&self, generation: u64) {
        drop(
            self.host
                .install_session(Arc::new(self.host.session_for_tests(generation).unwrap())),
        );
    }
}

fn rig() -> Option<Rig> {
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
    config.stat_slots = SLOTS;
    let reading = Arc::clone(&clock);
    config.status_clock = Some(Arc::new(move || {
        service_reading();
        reading.load(SeqCst)
    }));
    let host = Host::new_with_service_windows(config).unwrap();
    host.enable_service_assessment_log(256).unwrap();
    let rig = Rig { host, clock };
    rig.install(1);
    Some(rig)
}

fn publisher(rig: &Rig) -> Publisher {
    let mut publisher = rig.host.publisher();
    publisher.set_tx_sample_seed(SEED);
    publisher.reserve_tx_window_log(64).unwrap();
    Publisher::set_tx_counting_clock(1_000, STEP);
    publisher
}

/// One miss or hit, every stamped interval `step` long.
fn call(publisher: &mut Publisher, hit: bool, step: u64) -> TxWindowCharge {
    Publisher::set_tx_counting_clock(1_000, step);
    let mut tap = publisher.sampled_tx_tap::<COUNTED>().unwrap();
    let _ = tap.decide(u64::from(hit), u64::from(!hit));
    drop(tap);
    let charge = Publisher::take_tx_window_charge().unwrap();
    let reads = match (charge.weight, hit) {
        (0, false) => 0,
        (0, true) | (_, false) => 2,
        (_, true) => 3,
    };
    assert_eq!(Publisher::tx_counting_clock_reads(), reads, "{charge:?}");
    charge
}

/// Calls that cost nothing until the next one is past the exact calls and
/// has weight `weight`.
fn until_next_has(publisher: &mut Publisher, weight: u8) {
    for _ in 0..256 {
        if publisher.sampler.window.exact_used == EXACT_CALLS {
            let next = publisher.tx_window_plan().0;
            if next == weight {
                return;
            }
        }
        assert_eq!(call(publisher, false, 0).amount, 0);
    }
    panic!("no call of weight {weight}");
}

/// A rig in epoch 2, which epoch 1 left under suspicion, and its publisher.
fn suspected() -> Option<(Rig, Publisher)> {
    let rig = rig()?;
    let mut publisher = publisher(&rig);
    assert_eq!(call(&mut publisher, false, 101 * MS).receipt_epoch, 1);
    rig.close();
    Some((rig, publisher))
}

/// A call of weight 64 that stalls in epoch 1 or 2 and completes in any later
/// one. It counts in full in a sampled window, as ever, and not at all in an
/// exactly timed one, in an owned slot and in the overflow slot.
#[test]
fn a_weighted_call_counts_nowhere_in_the_exact_windows() {
    for entry in [1, 2] {
        for landing in entry..=9 {
            for overflow in [false, true] {
                let Some(rig) = rig() else {
                    return;
                };
                let mut owners: Vec<_> = (0..SLOTS).map(|_| publisher(&rig)).collect();
                let mut shared = publisher(&rig);
                assert!(!shared.has_own_stats());
                // Raises the suspicion, in a cell of its own.
                call(&mut owners[1], false, 101 * MS);
                if entry == 2 {
                    rig.close();
                }
                let publisher = if overflow {
                    &mut shared
                } else {
                    &mut owners[0]
                };
                until_next_has(publisher, 64);
                Publisher::set_tx_counting_clock(1_000, STALL);
                let mut tap = publisher.sampled_tx_tap::<COUNTED>().unwrap();
                assert_eq!((tap.window_weight(), tap.entry_epoch()), (64, entry));
                for _ in entry..landing {
                    rig.close();
                }
                let _ = tap.decide(1, 0);
                drop(tap);
                let charge = Publisher::take_tx_window_charge().unwrap();
                assert_eq!(charge.receipt_epoch, landing);
                let exact = EXACT.contains(&landing);
                let counted = if exact { 0 } else { 65 * STALL };
                assert_eq!(charge.cumulative, counted, "{charge:?}");
                assert_eq!(publisher.windows.unwrap().state(), (1, landing, counted));
                rig.close();
                let last = *rig.host.service_assessments().last().unwrap();
                assert_eq!((last.epoch, last.peak_ns), (landing, counted));
                // From there on the publisher follows the epochs again.
                let next = call(publisher, false, STEP);
                assert_eq!((next.weight, next.entry_epoch), (1, landing + 1));
                assert_eq!(next.cumulative, STEP);
            }
        }
    }
}

/// An unsampled hit and the last exact call of a sampled phase were admitted
/// to that phase too: left out. The other exact calls carry at weight 1.
#[test]
fn carries_of_the_other_calls_of_a_sampled_phase() {
    for (used, weight, counted) in [
        (0, 1, 2 * STALL),
        (62, 1, 2 * STALL),
        (63, 1, 0),
        (64, 0, 0),
    ] {
        let Some((rig, mut publisher)) = suspected() else {
            return;
        };
        if used == 64 {
            until_next_has(&mut publisher, 0);
        } else {
            for _ in 0..used {
                call(&mut publisher, false, 0);
            }
        }
        Publisher::set_tx_counting_clock(1_000, STALL);
        let mut tap = publisher.sampled_tx_tap::<COUNTED>().unwrap();
        assert_eq!((tap.window_weight(), tap.entry_epoch()), (weight, 2));
        rig.close();
        let _ = tap.decide(1, 0);
        drop(tap);
        let charge = Publisher::take_tx_window_charge().unwrap();
        assert_eq!((charge.receipt_epoch, charge.cumulative), (3, counted));
    }
}

/// The cells are open for epoch 3 before epoch 3 is published. A weighted
/// call that completes there counts as nothing, and the next one, which
/// still reads epoch 2, is exact already: epoch 3 has its running sum.
#[test]
fn a_swap_before_the_publication_is_followed() {
    let Some((rig, mut publisher)) = suspected() else {
        return;
    };
    until_next_has(&mut publisher, 64);
    let shared = Arc::new(Mutex::new(publisher));
    let (inside, host) = (Arc::clone(&shared), Arc::clone(&rig.host));
    rig.close_around(move || {
        let mut publisher = inside.lock().unwrap();
        assert_eq!(host.entry_epoch(), 2, "not published");
        let late = call(&mut publisher, false, STALL);
        assert_eq!((late.weight, late.entry_epoch), (64, 2));
        assert_eq!((late.receipt_epoch, late.cumulative), (3, 0));
        for n in 1..=100 {
            let next = call(&mut publisher, true, STEP);
            assert_eq!((next.weight, next.entry_epoch), (1, 2));
            assert_eq!((next.receipt_epoch, next.cumulative), (3, n * 2 * STEP));
        }
    });
    let mut publisher = shared.lock().unwrap();
    let next = call(&mut publisher, false, STEP);
    assert_eq!((next.weight, next.entry_epoch), (1, 3));
    assert_eq!(next.cumulative, 201 * STEP);
    let phases: Vec<_> = publisher
        .tx_window_log()
        .iter()
        .map(|phase| (phase.epoch, phase.exact))
        .collect();
    assert_eq!(phases, [(1, false), (2, false), (2, true), (3, true)]);
}

/// The same for a charge of another kind: it counts in epoch 3, and it sends
/// the sampler there too.
#[test]
fn a_generic_charge_before_the_publication_takes_the_sampler_along() {
    let Some((rig, mut publisher)) = suspected() else {
        return;
    };
    until_next_has(&mut publisher, 64);
    let shared = Arc::new(Mutex::new(publisher));
    let inside = Arc::clone(&shared);
    rig.close_around(move || {
        let mut publisher = inside.lock().unwrap();
        drop(publisher.tap().unwrap());
        let generic = publisher.take_window_receipts()[0];
        assert_eq!((generic.entry_epoch, generic.epoch), (2, 3));
        assert!(generic.exact && generic.cumulative > 0);
        let next = call(&mut publisher, false, STEP);
        assert_eq!((next.weight, next.entry_epoch), (1, 2));
        assert_eq!(next.cumulative, generic.cumulative + STEP);
    });
}

/// A close between a charge's load of its cell and its exchange: the kind of
/// the window is decided again, from the whole amount. First with a running
/// sum in epoch 2, then with none.
#[test]
fn the_window_is_decided_again_after_a_failed_exchange() {
    for running in [true, false] {
        for (weight, counted) in [(64, 0), (1, STALL)] {
            let Some((rig, mut publisher)) = suspected() else {
                return;
            };
            if weight == 64 {
                until_next_has(&mut publisher, 64);
            }
            if running {
                // A charge of another kind leaves the sampler alone.
                drop(publisher.tap().unwrap());
            }
            let epoch = publisher.windows.unwrap().state().1;
            assert_eq!(epoch, if running { 2 } else { 1 });
            let closing = rig.clone();
            before_exchange::set(move || closing.close());
            let charge = call(&mut publisher, false, STALL);
            assert_eq!((charge.weight, charge.entry_epoch), (weight, 2));
            assert_eq!((charge.receipt_epoch, charge.cumulative), (3, counted));
        }
    }
}

/// Every call of the five windows is exact, however many there are, hit or
/// miss; each window is one phase in the log, and the window after the last
/// is an ordinary one.
#[test]
fn every_call_of_the_exact_windows_is_exact() {
    const CALLS: u64 = 1_000;
    let Some((rig, mut publisher)) = suspected() else {
        return;
    };
    call(&mut publisher, false, STEP);
    for epoch in EXACT {
        rig.close();
        let mut sum = 0;
        for n in 0..CALLS {
            let charge = call(&mut publisher, n % 3 == 0, STEP);
            sum += if n % 3 == 0 { 2 * STEP } else { STEP };
            assert_eq!((charge.weight, charge.entry_epoch), (1, epoch));
            assert_eq!((charge.receipt_epoch, charge.cumulative), (epoch, sum));
        }
        let checkpoint = publisher.tx_window_checkpoint();
        assert!(checkpoint.exact_phase);
        assert_eq!((checkpoint.epoch, checkpoint.position), (epoch, None));
    }
    rig.close();
    // The first call still follows the running sum of epoch 7.
    let attached = publisher.tx_attached_calls();
    let weights: Vec<_> = (0..130)
        .map(|_| call(&mut publisher, false, STEP).weight)
        .collect();
    assert!(weights[..65].iter().all(|&weight| weight == 1));
    assert_eq!(
        weights[65..129]
            .iter()
            .filter(|&&weight| weight == 64)
            .count(),
        1
    );
    assert_eq!(
        weights[65..129]
            .iter()
            .filter(|&&weight| weight == 0)
            .count(),
        63
    );
    let phases: Vec<_> = publisher
        .tx_window_log()
        .iter()
        .map(|phase| (phase.epoch, phase.attached_at, phase.exact))
        .collect();
    let mut expected = vec![(1, 0, false), (2, 1, false)];
    expected.extend(EXACT.map(|epoch| (epoch, 2 + (epoch - 3) * CALLS, true)));
    expected.extend([(8, attached, true), (8, attached + 1, false)]);
    assert_eq!(phases, expected, "one entry per phase");
}

/// A session under exact timing is replaced within an epoch, with or without
/// anything charged since: the successor is sampled from its first call.
#[test]
fn a_successor_is_sampled_whatever_its_predecessor_was() {
    for step in [0, STEP] {
        let Some((rig, mut publisher)) = suspected() else {
            return;
        };
        rig.close();
        for _ in 0..100 {
            assert_eq!(call(&mut publisher, true, step).weight, 1);
        }
        let logged = publisher.tx_window_log().len();
        rig.install(2);
        let weights: Vec<_> = (0..64 + 64)
            .map(|_| {
                let charge = call(&mut publisher, false, STEP);
                assert_eq!((charge.generation, charge.entry_epoch), (2, 3));
                charge.weight
            })
            .collect();
        assert!(weights[..64].iter().all(|&weight| weight == 1));
        assert_eq!(
            weights[64..].iter().filter(|&&weight| weight == 64).count(),
            1
        );
        let phases = &publisher.tx_window_log()[logged..];
        assert_eq!(phases.len(), 1, "{phases:?}");
        assert!(!phases[0].exact);
        assert_eq!(phases[0].epoch, 3);
        // Its own ledger was never suspected.
        for _ in 0..5 {
            rig.close();
            until_next_has(&mut publisher, 0);
        }
    }
}

/// A weighted call keeps its pin while the session is replaced and its ledger
/// goes into exact timing: nothing of it counts there, and the successor is
/// sampled as if it had not been.
#[test]
fn a_stale_pin_reaches_neither_the_exact_window_nor_the_successor() {
    let Some((rig, mut publisher)) = suspected() else {
        return;
    };
    until_next_has(&mut publisher, 64);
    Publisher::set_tx_counting_clock(1_000, STALL);
    let mut tap = publisher.sampled_tx_tap::<COUNTED>().unwrap();
    rig.install(2);
    rig.close();
    rig.close();
    let _ = tap.decide(0, 1);
    drop(tap);
    let late = Publisher::take_tx_window_charge().unwrap();
    assert_eq!(
        (late.generation, late.weight, late.receipt_epoch),
        (1, 64, 4)
    );
    assert_eq!(late.cumulative, 0);
    let next = call(&mut publisher, false, STEP);
    assert_eq!(
        (next.generation, next.weight, next.cumulative),
        (2, 1, STEP)
    );
    assert!(!publisher.tx_window_checkpoint().exact_phase);
    until_next_has(&mut publisher, 64);
    assert_eq!(call(&mut publisher, false, STEP).cumulative, 65 * STEP);
}

/// An entry that finds no session in an exactly timed epoch begins an
/// ordinary phase; a session found later in the epoch does not inherit more
/// than it should: its own ledger decides, and a weighted call of that phase
/// does not count in an exact window.
#[test]
fn an_entry_without_a_session_is_an_ordinary_one() {
    let Some((rig, mut publisher)) = suspected() else {
        return;
    };
    rig.close();
    let live = rig.host.session.swap(None).unwrap();
    assert!(publisher.sampled_tx_tap::<COUNTED>().is_none());
    assert!(!publisher.tx_window_checkpoint().exact_phase);
    rig.host.session.store(Some(live));
    until_next_has(&mut publisher, 64);
    let late = call(&mut publisher, false, STALL);
    assert_eq!((late.weight, late.receipt_epoch), (64, 3));
    assert_eq!(late.cumulative, 0);
    assert_eq!(call(&mut publisher, false, STEP).cumulative, STEP);
    assert!(publisher.tx_window_checkpoint().exact_phase);
}
