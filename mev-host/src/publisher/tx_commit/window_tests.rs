//! The windowed `TX_COMMIT` tap on a real host with service windows, real
//! sessions with their ledgers and real publishers; the service clock
//! injected and each close made by the service's own due check
//! ([`Host::close_windows`]). The counting clock of
//! [`Publisher::TX_TAP_WINDOWED_COUNTED`] makes every stamp and charge
//! exact. Low-level linearization and cell races are `crate::epoch`'s
//! tests; these prove the route, the sampler and the generation-specific
//! budget end to end.
//!
//! A host without a lock-free 128-bit compare-and-swap cannot have service
//! windows: each test then prints why and returns.

use {
    super::*,
    crate::{HostConfig, epoch::Capability, host::ServiceAssessment},
    mev_api::{
        control::DetachReason,
        layout::{LayoutConfig, Limits},
        wire::BankEventKind,
    },
    std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering::SeqCst},
        time::Duration,
    },
};

const S: u64 = 1_000_000_000;
const T0: u64 = 10 * S;
/// The counting clock's step: every stamped interval is this long.
const STEP: u64 = 10;
const COUNTED: u8 = Publisher::TX_TAP_WINDOWED_COUNTED;
const LOGGED: u8 = Publisher::TX_TAP_WINDOWED_LOGGED;
const REFERENCE: u8 = Publisher::TX_TAP_WINDOWED_REFERENCE;
const NATIVE: u8 = Publisher::TX_TAP_WINDOWED;
/// A predeclared seed.
const SEED: u64 = 0x91E1_0DA5_C79E_7B1D;
/// Nothing crosses.
const LOOSE: u64 = 1_000_000;
/// 5 µs of the five windows of 1 s a cell is judged by.
const TIGHT: u64 = 1;

struct Rig {
    host: Arc<Host>,
    clock: Arc<AtomicU64>,
}

impl Rig {
    /// Closes the open epoch at service time `now_ns`, if due.
    fn close_at(&self, now_ns: u64) {
        self.clock.store(now_ns, SeqCst);
        let mut due = self.host.window_due_ns();
        self.host.close_windows(now_ns, &mut due);
    }

    fn assessments(&self) -> Vec<ServiceAssessment> {
        self.host.service_assessments()
    }
}

fn config(slots: usize, ppm: u64, clock: &Arc<AtomicU64>) -> HostConfig {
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
    config.timing.tap_share_ppm = ppm;
    config.stat_slots = slots;
    let reading = Arc::clone(clock);
    config.status_clock = Some(Arc::new(move || reading.load(SeqCst)));
    config
}

/// A host with service windows and session 1 attached, epoch 1 open at
/// [`T0`], every assessment kept.
fn rig(slots: usize, ppm: u64) -> Option<Rig> {
    if Capability::detect().lock_free().is_err() {
        eprintln!("skipped: no lock-free 128-bit compare-and-swap");
        return None;
    }
    let clock = Arc::new(AtomicU64::new(T0));
    let host = Host::new_with_service_windows(config(slots, ppm, &clock)).unwrap();
    host.enable_service_assessment_log(256).unwrap();
    assert!(install(&host, 1).is_none());
    Some(Rig { host, clock })
}

fn install(host: &Host, generation: u64) -> Option<Arc<Session>> {
    host.install_session(Arc::new(host.session_for_tests(generation).unwrap()))
}

/// A seeded publisher with a transition log, on a fresh counting clock.
fn publisher(host: &Arc<Host>) -> Publisher {
    let mut publisher = host.publisher();
    publisher.set_tx_sample_seed(SEED);
    publisher.reserve_tx_window_log(64).unwrap();
    Publisher::set_tx_counting_clock(1_000, STEP);
    publisher
}

/// One attached windowed call of mode `MODE`, a hit or a miss: its charge
/// record and the counting-clock reads it made.
fn call<const MODE: u8>(publisher: &mut Publisher, hit: bool) -> (TxWindowCharge, u64) {
    let before = Publisher::tx_counting_clock_reads();
    let mut tap = publisher
        .sampled_tx_tap::<MODE>()
        .expect("an attached windowed call");
    let _ = tap.decide(u64::from(hit), u64::from(!hit));
    drop(tap);
    let reads = Publisher::tx_counting_clock_reads() - before;
    (
        Publisher::take_tx_window_charge().expect("a diagnostic mode records"),
        reads,
    )
}

/// The weight of ordinal `ordinal` replayed from the seed and the
/// transition log alone (the bench's reconstruction).
fn replay(seed: u64, log: &[TxWindowTransition], ordinal: u64) -> u8 {
    let record = log
        .iter()
        .rev()
        .find(|record| record.attached_at <= ordinal)
        .expect("a transition before every call");
    let relative = ordinal - record.attached_at;
    if relative < 64 {
        return 1;
    }
    let block = (relative - 64) / 64;
    let offset = (relative - 64) % 64;
    let position = Publisher::tx_sample_position(seed, record.draws_at + block);
    if offset == u64::from(position) { 64 } else { 0 }
}

/// Calls 1, 64 and 65 of an epoch, and one weighted call in each later
/// block, at the drawn position of the publisher's lifetime draw.
#[test]
fn first_64_exact_then_one_weighted_call_per_block() {
    let Some(rig) = rig(4, LOOSE) else {
        return;
    };
    let mut publisher = publisher(&rig.host);
    let blocks = 3;
    let mut weights = Vec::new();
    for ordinal in 0..64 + 64 * blocks {
        let (charge, _) = call::<COUNTED>(&mut publisher, false);
        assert_eq!(charge.ordinal, ordinal);
        assert_eq!((charge.generation, charge.entry_epoch), (1, 1));
        weights.push(charge.weight);
    }
    assert_eq!(weights[0], 1, "call 1");
    assert_eq!(weights[63], 1, "call 64");
    let first_draw = Publisher::tx_sample_position(SEED, 0);
    assert_eq!(weights[64], if first_draw == 0 { 64 } else { 0 }, "call 65");
    assert!(weights[..64].iter().all(|&weight| weight == 1));
    for block in 0..blocks {
        let start = usize::try_from(64 + 64 * block).unwrap();
        let in_block = &weights[start..start + 64];
        let drawn = usize::from(Publisher::tx_sample_position(SEED, block));
        for (offset, &weight) in in_block.iter().enumerate() {
            assert_eq!(
                weight,
                if offset == drawn { 64 } else { 0 },
                "block {block}"
            );
        }
    }
    let log = publisher.tx_window_log().to_vec();
    assert_eq!(
        log,
        [TxWindowTransition {
            epoch: 1,
            attached_at: 0,
            draws_at: 0,
            exact: false,
        }]
    );
    for (ordinal, &weight) in weights.iter().enumerate() {
        assert_eq!(replay(SEED, &log, u64::try_from(ordinal).unwrap()), weight);
    }
    let checkpoint = publisher.tx_window_checkpoint();
    assert_eq!(
        checkpoint,
        TxWindowCheckpoint {
            seed: Some(SEED),
            explicit: true,
            attached: 64 + 64 * blocks,
            epoch: 1,
            exact_phase: false,
            epoch_first_ordinal: 0,
            exact_used: 64,
            draws: blocks,
            position: Some(Publisher::tx_sample_position(SEED, blocks - 1)),
            block_first_ordinal: 64 + 64 * (blocks - 1),
        }
    );
    assert_eq!(publisher.tx_window_log_overflow(), 0);
}

/// Every combination of exact, weighted and unsampled with a hit or a
/// miss: its counting-clock reads and its charge, and the whole epoch's
/// mass equal to the service's assessed peak.
#[test]
fn six_combinations_read_and_charge_exactly() {
    let Some(rig) = rig(4, LOOSE) else {
        return;
    };
    let mut publisher = publisher(&rig.host);
    let mut total = 0;
    let mut check = |publisher: &mut Publisher, hit: bool, weight: u8, reads: u64, amount: u64| {
        let (charge, read) = call::<COUNTED>(publisher, hit);
        assert_eq!(charge.weight, weight, "{charge:?}");
        assert_eq!(read, reads, "clock reads of {charge:?}");
        assert_eq!(charge.amount, amount, "{charge:?}");
        assert_eq!(charge.selected, hit);
        total += amount;
        if amount == 0 {
            assert_eq!((charge.receipt_epoch, charge.cumulative), (1, 0));
        } else {
            assert_eq!((charge.receipt_epoch, charge.cumulative), (1, total));
        }
        charge
    };
    // Exact: miss 2 reads, prefix only; hit 3, prefix and suffix.
    let charge = check(&mut publisher, false, 1, 2, STEP);
    assert_eq!((charge.prefix_ns, charge.suffix_ns), (STEP, 0));
    let charge = check(&mut publisher, true, 1, 3, 2 * STEP);
    assert_eq!((charge.prefix_ns, charge.suffix_ns), (STEP, STEP));
    for _ in 2..64 {
        check(&mut publisher, false, 1, 2, STEP);
    }
    // Two blocks: the drawn call a weighted miss in the first and a
    // weighted hit in the second; an unsampled hit and misses elsewhere.
    for block in 0..2u64 {
        let drawn = Publisher::tx_sample_position(SEED, block);
        let unsampled_hit = if drawn == 0 { 1 } else { 0 };
        for offset in 0..64u8 {
            if offset == drawn && block == 0 {
                let charge = check(&mut publisher, false, 64, 2, 64 * STEP);
                assert_eq!((charge.prefix_ns, charge.suffix_ns), (STEP, 0));
            } else if offset == drawn {
                let charge = check(&mut publisher, true, 64, 3, 64 * STEP + STEP);
                assert_eq!((charge.prefix_ns, charge.suffix_ns), (STEP, STEP));
            } else if offset == unsampled_hit {
                let charge = check(&mut publisher, true, 0, 2, STEP);
                assert_eq!((charge.prefix_ns, charge.suffix_ns), (0, STEP));
            } else {
                let charge = check(&mut publisher, false, 0, 0, 0);
                assert_eq!((charge.prefix_ns, charge.suffix_ns), (0, 0));
                assert_eq!(charge.true_prefix_ns, None);
            }
        }
    }
    // Every attached call counted once, its amount once.
    let taps = rig.host.stats.totals();
    assert_eq!(taps.taps, 64 + 128);
    assert_eq!(taps.tap_ns, total);
    rig.close_at(T0 + S);
    let assessments = rig.assessments();
    assert_eq!(assessments.len(), 1);
    assert_eq!(assessments[0].peak_ns, total, "the sole publisher's mass");
}

/// The diagnostic modes charge exactly what the native mode charges; only
/// the reference mode stamps (and reports) every prefix.
#[test]
fn reference_and_logged_charge_as_native() {
    let Some(rig) = rig(4, LOOSE) else {
        return;
    };
    for mode in [LOGGED, REFERENCE] {
        let mut publisher = publisher(&rig.host);
        for _ in 0..64 + 128 {
            let (charge, reads) = if mode == LOGGED {
                call::<LOGGED>(&mut publisher, false)
            } else {
                call::<REFERENCE>(&mut publisher, false)
            };
            assert_eq!(reads, 0, "the monotonic clock: no counting reads");
            assert_eq!(charge.amount, charge.prefix_ns * u64::from(charge.weight));
            if charge.weight == 0 {
                assert_eq!(charge.prefix_ns, 0);
            }
            if mode == REFERENCE {
                let true_prefix = charge.true_prefix_ns.expect("every reference call");
                if charge.weight != 0 {
                    assert_eq!(charge.prefix_ns, true_prefix);
                }
            } else {
                assert_eq!(charge.true_prefix_ns, None);
            }
        }
    }
    // The native mode records nothing and is the same sampler.
    let mut native = publisher(&rig.host);
    for ordinal in 0..64 + 128 {
        let mut tap = native.sampled_tx_tap::<NATIVE>().unwrap();
        assert_eq!(tap.window_weight(), replay(SEED, native_log(&tap), ordinal));
        let _ = tap.decide(0, 1);
        drop(tap);
        assert_eq!(Publisher::take_tx_window_charge(), None);
    }
}

/// The transition log of the publisher a tap belongs to.
fn native_log<'a, const MODE: u8>(tap: &'a TxTap<'_, MODE>) -> &'a [TxWindowTransition] {
    tap.publisher.tx_window_log()
}

/// A service close restarts the exact calls at the publisher's next entry
/// and cuts the current block, whose draw stays counted; the next epoch's
/// blocks continue the lifetime draws.
#[test]
fn a_close_restarts_exact_calls_and_cuts_the_block() {
    let Some(rig) = rig(4, LOOSE) else {
        return;
    };
    let mut publisher = publisher(&rig.host);
    for _ in 0..74 {
        call::<COUNTED>(&mut publisher, false);
    }
    assert_eq!(publisher.tx_window_checkpoint().draws, 1);
    rig.close_at(T0 + S);
    let mut weights = Vec::new();
    for ordinal in 74..74 + 64 + 64 {
        let (charge, _) = call::<COUNTED>(&mut publisher, false);
        assert_eq!((charge.ordinal, charge.entry_epoch), (ordinal, 2));
        weights.push(charge.weight);
    }
    assert!(
        weights[..64].iter().all(|&weight| weight == 1),
        "exact again"
    );
    let drawn = usize::from(Publisher::tx_sample_position(SEED, 1));
    for (offset, &weight) in weights[64..].iter().enumerate() {
        assert_eq!(weight, if offset == drawn { 64 } else { 0 });
    }
    let log = publisher.tx_window_log().to_vec();
    assert_eq!(
        log,
        [
            TxWindowTransition {
                epoch: 1,
                attached_at: 0,
                draws_at: 0,
                exact: false,
            },
            TxWindowTransition {
                epoch: 2,
                attached_at: 74,
                draws_at: 1,
                exact: false,
            },
        ]
    );
    for (index, &weight) in weights.iter().enumerate() {
        let ordinal = 74 + u64::try_from(index).unwrap();
        assert_eq!(replay(SEED, &log, ordinal), weight);
    }
    let checkpoint = publisher.tx_window_checkpoint();
    assert_eq!(
        (
            checkpoint.epoch,
            checkpoint.epoch_first_ordinal,
            checkpoint.draws
        ),
        (2, 74, 2)
    );
}

/// An entry that finds no session commits nothing: not its ordinal, not
/// a draw it computed, not an exact call; an epoch transition it saw stays
/// recorded with the unchanged ordinal and draws. A detached host's entry
/// returns before the sampler.
#[test]
fn unattached_entries_consume_nothing() {
    let Some(rig) = rig(4, LOOSE) else {
        return;
    };
    let mut publisher = publisher(&rig.host);
    for _ in 0..64 {
        call::<COUNTED>(&mut publisher, false);
    }
    // Active, but the session is gone when the pins are loaded (the race
    // of a detach): at the first call of a new block, after its draw.
    let live = rig.host.session.swap(None).unwrap();
    let before = publisher.tx_window_checkpoint();
    assert!(publisher.sampled_tx_tap::<COUNTED>().is_none());
    assert!(publisher.sampled_tx_tap::<NATIVE>().is_none());
    assert_eq!(publisher.tx_window_checkpoint(), before);
    assert_eq!(before.draws, 0);
    // A close seen only by unattached entries: recorded, nothing consumed.
    rig.close_at(T0 + S);
    assert!(publisher.sampled_tx_tap::<COUNTED>().is_none());
    let after = publisher.tx_window_checkpoint();
    assert_eq!((after.attached, after.draws, after.exact_used), (64, 0, 0));
    assert_eq!(
        publisher.tx_window_log().last(),
        Some(&TxWindowTransition {
            epoch: 2,
            attached_at: 64,
            draws_at: 0,
            exact: false,
        })
    );
    rig.host.session.store(Some(live));
    let (charge, _) = call::<COUNTED>(&mut publisher, false);
    assert_eq!(
        (charge.ordinal, charge.entry_epoch, charge.weight),
        (64, 2, 1)
    );

    // Detached: the gate refuses before the sampler.
    assert!(rig.host.clear_session(1));
    let before = publisher.tx_window_checkpoint();
    let log = publisher.tx_window_log().len();
    rig.close_at(T0 + 2 * S);
    assert!(publisher.sampled_tx_tap::<COUNTED>().is_none());
    assert_eq!(publisher.tx_window_checkpoint(), before);
    assert_eq!(publisher.tx_window_log().len(), log);
}

/// A session replaced within an epoch: the publisher's phase goes on (no
/// transition, the exact count continues); a call that pinned the old
/// session charges the old generation's ledger, which is assessed but never
/// detaches its successor.
#[test]
fn replacement_keeps_phase_and_charges_the_pinned_generation() {
    let Some(rig) = rig(4, TIGHT) else {
        return;
    };
    let mut publisher = publisher(&rig.host);
    // Intervals of 2 µs: generation 2's three are above the 5 µs allowance
    // together.
    Publisher::set_tx_counting_clock(1_000, 2_000);
    for _ in 0..10 {
        call::<COUNTED>(&mut publisher, false);
    }
    let first = install(&rig.host, 2).unwrap();
    drop(first);
    let (charge, _) = call::<COUNTED>(&mut publisher, false);
    assert_eq!(
        (charge.generation, charge.ordinal, charge.weight),
        (2, 10, 1)
    );
    assert_eq!(publisher.tx_window_checkpoint().exact_used, 11);
    assert_eq!(publisher.tx_window_log().len(), 1, "no transition");

    // A call pinned on generation 2 completes after generation 3 is live.
    let mut tap = publisher.sampled_tx_tap::<COUNTED>().unwrap();
    let second = install(&rig.host, 3).unwrap();
    let _ = tap.decide(1, 0);
    drop(tap);
    let late = Publisher::take_tx_window_charge().unwrap();
    assert_eq!(
        (late.generation, late.receipt_epoch),
        (2, 1),
        "a stale call charges the generation it pinned, in its entry epoch"
    );
    drop(second);
    rig.close_at(T0 + S);
    let assessments = rig.assessments();
    let of = |generation| {
        assessments
            .iter()
            .find(|assessment| assessment.generation == generation)
            .copied()
            .unwrap()
    };
    let two = of(2);
    assert_eq!(two.peak_ns, late.cumulative);
    assert!(two.suspected && !two.detach_posted, "{two:?}");
    let three = of(3);
    assert!(three.peak_ns == 0 && !three.suspected, "{three:?}");
    assert_eq!(
        rig.host.take_detach(3),
        None,
        "generation 3 detached for generation 2's spend"
    );
}

/// A call entered in epoch 1 and completed after the close: its whole
/// charge carries once into epoch 2, assessed there with the publisher
/// idle; never in epoch 1, never again in epoch 3.
#[test]
fn a_call_across_a_close_carries_once() {
    let Some(rig) = rig(4, TIGHT) else {
        return;
    };
    let mut publisher = publisher(&rig.host);
    // Intervals of 6 µs: one alone is over the 5 µs allowance (exactly 5 µs
    // would be equality, not a crossing).
    Publisher::set_tx_counting_clock(1_000, 6_000);
    let (before, _) = call::<COUNTED>(&mut publisher, false);
    assert_eq!(before.amount, 6_000);
    let mut tap = publisher.sampled_tx_tap::<COUNTED>().unwrap();
    rig.close_at(T0 + S);
    let _ = tap.decide(1, 0);
    drop(tap);
    let carried = Publisher::take_tx_window_charge().unwrap();
    assert_eq!((carried.entry_epoch, carried.receipt_epoch), (1, 2));
    assert_eq!(carried.cumulative, carried.amount, "a fresh epoch's spend");
    // Idle from here on.
    rig.close_at(T0 + 2 * S);
    rig.close_at(T0 + 3 * S);
    let peaks: Vec<_> = rig
        .assessments()
        .iter()
        .map(|assessment| (assessment.epoch, assessment.peak_ns))
        .collect();
    assert_eq!(
        peaks,
        [(1, before.amount), (2, carried.amount), (3, 0)],
        "each charge in exactly one epoch"
    );
    // Suspected in epoch 1, and no exactly timed window had any spend.
    assert!(rig.assessments()[0].suspected);
    assert_eq!(rig.host.take_detach(1), None);
}

/// Producers are independent: each has its own exact calls, ordinals and
/// draws; two sharing the overflow slot share its cell, which holds the
/// larger of their own sums, never the total.
#[test]
fn producers_are_independent_and_overflow_cells_hold_the_larger() {
    let Some(rig) = rig(1, LOOSE) else {
        return;
    };
    let mut owner = publisher(&rig.host);
    let mut left = publisher(&rig.host);
    let mut right = publisher(&rig.host);
    assert!(owner.has_own_stats());
    assert!(!left.has_own_stats() && !right.has_own_stats());
    let mut sums = [0u64; 3];
    for round in 0..5 {
        for (index, publisher) in [&mut owner, &mut left, &mut right].into_iter().enumerate() {
            // The owner calls once, the left 5 times, the right 3 times.
            if (index == 0 && round > 0) || (index == 2 && round > 2) {
                continue;
            }
            let (charge, _) = call::<COUNTED>(publisher, false);
            assert_eq!(charge.weight, 1, "each its own first 64");
            sums[index] += charge.amount;
            assert_eq!(charge.cumulative, sums[index], "its own running sum");
        }
    }
    assert_eq!(owner.tx_attached_calls(), 1);
    assert_eq!(left.tx_attached_calls(), 5);
    assert_eq!(right.tx_attached_calls(), 3);
    rig.close_at(T0 + S);
    let assessment = rig.assessments()[0];
    assert_eq!(
        assessment.peak_ns,
        5 * STEP,
        "the larger overflow sum, not their total"
    );
}

/// Generic taps, a bank event, both standalone phases and the windowed
/// `TX_COMMIT` of one publisher charge one budget: one running sum in one
/// cell, crossing only together.
#[test]
fn every_kind_and_tx_charge_one_budget() {
    let Some(rig) = rig(4, LOOSE) else {
        return;
    };
    let mut publisher = publisher(&rig.host);
    publisher.set_charge_hook(|| std::thread::sleep(Duration::from_micros(50)));
    drop(publisher.tap().unwrap());
    let _ = publisher.bank_event(BankEventKind::Created, 1, 1, 0, 0);
    let mut standalone = publisher.standalone().unwrap();
    standalone.end_matching();
    drop(standalone.after_store());
    let receipts = publisher.take_window_receipts();
    assert_eq!(receipts.len(), 4, "{receipts:?}");
    let generic: u64 = receipts.iter().map(|receipt| receipt.amount).sum();
    assert_eq!(receipts[3].cumulative, generic);
    let (charge, _) = call::<COUNTED>(&mut publisher, false);
    assert_eq!(charge.amount, STEP);
    assert_eq!(charge.cumulative, generic + STEP, "one running sum");
    drop(publisher.tap().unwrap());
    let last = publisher.take_window_receipts()[0];
    assert_eq!(last.cumulative, generic + STEP + last.amount);
    rig.close_at(T0 + S);
    assert_eq!(rig.assessments()[0].peak_ns, last.cumulative);
}

/// Two publishers with one seed and one sequence of calls sample the same
/// calls: the schedule is a function of the seed, the log and the
/// ordinal, never of hits, misses or sizes.
#[test]
fn seeded_control_is_deterministic_whatever_the_calls_are() {
    let Some(rig) = rig(4, LOOSE) else {
        return;
    };
    let mut a = publisher(&rig.host);
    let mut b = publisher(&rig.host);
    for ordinal in 0..64 + 64 * 4 {
        let (left, _) = call::<COUNTED>(&mut a, ordinal % 3 == 0);
        // The other one sees other outcomes: a call of 300 filtered
        // transactions (an oversized one decides the same way, but would
        // add to the process-wide fallback total this binary leaves
        // alone), an empty one, one dropped before its decision, a hit.
        let mut tap = b.sampled_tx_tap::<COUNTED>().unwrap();
        match ordinal % 4 {
            0 => {
                let _ = tap.decide(0, 300);
            }
            1 => {
                let _ = tap.decide(0, 0);
            }
            2 => {}
            _ => {
                let _ = tap.decide(2, 0);
            }
        }
        drop(tap);
        let right = Publisher::take_tx_window_charge().unwrap();
        assert_eq!((left.ordinal, left.weight), (right.ordinal, right.weight));
        assert_eq!(left.weight, replay(SEED, a.tx_window_log(), ordinal));
    }
    assert_eq!(
        a.tx_window_checkpoint().draws,
        b.tx_window_checkpoint().draws
    );
}

/// A weighted or exact call that returns before its decision is a miss
/// decided at the drop: its prefix (2 reads), no suffix; an unsampled one
/// reads nothing.
#[test]
fn early_return_is_a_miss_decided_at_the_drop() {
    let Some(rig) = rig(4, LOOSE) else {
        return;
    };
    let mut publisher = publisher(&rig.host);
    let before = Publisher::tx_counting_clock_reads();
    drop(publisher.sampled_tx_tap::<COUNTED>().unwrap());
    let charge = Publisher::take_tx_window_charge().unwrap();
    assert_eq!(Publisher::tx_counting_clock_reads() - before, 2);
    assert_eq!(
        (charge.weight, charge.amount, charge.selected),
        (1, STEP, false)
    );
    for _ in 1..64 {
        call::<COUNTED>(&mut publisher, false);
    }
    let drawn = Publisher::tx_sample_position(SEED, 0);
    for offset in 0..64 {
        let before = Publisher::tx_counting_clock_reads();
        drop(publisher.sampled_tx_tap::<COUNTED>().unwrap());
        let charge = Publisher::take_tx_window_charge().unwrap();
        let reads = Publisher::tx_counting_clock_reads() - before;
        if offset == drawn {
            assert_eq!((charge.weight, reads, charge.amount), (64, 2, 64 * STEP));
        } else {
            assert_eq!((charge.weight, reads, charge.amount), (0, 0, 0));
        }
    }
}

/// One exact miss charged `amount` ns to epoch `epoch`.
fn charge(publisher: &mut Publisher, amount: u64, epoch: u64) {
    Publisher::set_tx_counting_clock(1_000, amount);
    let (charge, reads) = call::<COUNTED>(publisher, false);
    assert_eq!(
        (reads, charge.weight, charge.amount, charge.receipt_epoch),
        (2, 1, amount, epoch),
        "{charge:?}"
    );
}

/// Epoch 1 with `amounts` charged at 0.5 s and 1.5 s and its cells swapped
/// at 2 s. `contended`: the service's round read its clock at 1 s, then
/// waited for the registry's lock until 2 s. Returns the rig, its publisher
/// and the next due deadline.
fn two_second_epoch(amounts: [u64; 2], contended: bool) -> Option<(Rig, Publisher, u64)> {
    let rig = rig(4, 20_000)?;
    let mut publisher = publisher(&rig.host);
    let mut due = rig.host.window_due_ns();
    rig.clock.store(T0 + S / 2, SeqCst);
    charge(&mut publisher, amounts[0], 1);
    if contended {
        let (sender, receiver) = std::sync::mpsc::channel();
        let registry = rig.host.service_windows().unwrap();
        let (host, due) = (&rig.host, &mut due);
        std::thread::scope(|scope| {
            let mut service = Some(move || {
                let reading = host.status_now();
                sender.send(reading).unwrap();
                host.close_windows(reading, due);
            });
            // Calls back once, for the one ledger, under the registry's lock.
            registry.observe_open(T0 + S, |_, _, _, _| {
                rig.clock.store(T0 + S, SeqCst);
                scope.spawn(service.take().expect("one ledger"));
                assert_eq!(receiver.recv().unwrap(), T0 + S);
                rig.clock.store(T0 + S + S / 2, SeqCst);
                charge(&mut publisher, amounts[1], 1);
                assert_eq!(registry.epoch(), 1, "the close waits");
                rig.clock.store(T0 + 2 * S, SeqCst);
            });
        });
    } else {
        rig.clock.store(T0 + S + S / 2, SeqCst);
        charge(&mut publisher, amounts[1], 1);
        rig.clock.store(T0 + 2 * S, SeqCst);
        rig.host.close_windows(rig.host.status_now(), &mut due);
    }
    Some((rig, publisher, due))
}

/// A close that waited for the registry's lock judges the charges that
/// landed meanwhile against the time that passed meanwhile: 110 ms are
/// within 2 % of this window of 2 s and the four before the session,
/// contended or not, and would not be with a window of 1 s.
#[test]
fn a_close_delayed_by_the_registry_lock_counts_the_delay() {
    for contended in [false, true] {
        let Some((rig, mut publisher, mut due)) =
            two_second_epoch([55_000_000, 55_000_000], contended)
        else {
            return;
        };
        let assessments = rig.assessments();
        assert_eq!(assessments.len(), 1);
        let one = assessments[0];
        assert_eq!(
            (one.epoch, one.start_ns, one.length_ns),
            (1, T0, 2 * S),
            "contended={contended}"
        );
        assert_eq!((one.peak_ns, one.share_ppm), (110_000_000, 55_000));
        assert_eq!(
            (one.judged_spend_ns, one.judged_length_ns),
            (110_000_000, u128::from(6 * S))
        );
        assert!(!one.suspected && !one.detach_posted);
        assert_eq!(rig.host.take_detach(1), None);
        assert_eq!(due, T0 + 3 * S);

        // The next epoch starts where this one ended: 120 ms of 6 s.
        rig.clock.store(T0 + 2 * S + S / 2, SeqCst);
        charge(&mut publisher, 10_000_000, 2);
        rig.clock.store(T0 + 3 * S, SeqCst);
        rig.host.close_windows(T0 + 3 * S, &mut due);
        let two = rig.assessments()[1];
        assert_eq!((two.epoch, two.start_ns, two.length_ns), (2, T0 + 2 * S, S));
        assert_eq!((two.peak_ns, two.share_ppm), (10_000_000, 10_000));
        assert_eq!((two.judged_share_ppm, two.suspected), (20_000, false));
        assert_eq!(rig.host.take_detach(1), None);
    }
}

/// Strict at the delayed boundary too: exactly 2 % of the 2 s and the four
/// seconds before passes, one nanosecond more is a suspicion.
#[test]
fn a_delayed_close_is_strict_at_its_actual_length() {
    for contended in [false, true] {
        for (second, over) in [(60_000_000, false), (60_000_001, true)] {
            let Some((rig, _publisher, _)) = two_second_epoch([60_000_000, second], contended)
            else {
                return;
            };
            let one = rig.assessments()[0];
            assert_eq!((one.length_ns, one.peak_ns), (2 * S, 60_000_000 + second));
            assert_eq!((one.suspected, one.detach_posted), (over, false));
            assert_eq!(rig.host.take_detach(1), None);
        }
    }
}

/// The control with no delay: 2 % of five seconds, strictly, for the
/// suspicion and again for the decision. An exactly timed window counts with
/// four empty ones before it, whatever epoch 2 held.
#[test]
fn a_prompt_close_detaches_over_two_percent_only() {
    for (amount, crossed) in [(100_000_000, false), (100_000_001, true)] {
        let Some(rig) = rig(4, 20_000) else {
            return;
        };
        let mut publisher = publisher(&rig.host);
        charge(&mut publisher, amount, 1);
        rig.close_at(T0 + S);
        let one = rig.assessments()[0];
        assert_eq!((one.length_ns, one.peak_ns), (S, amount));
        assert_eq!(one.suspected, crossed);
        assert_eq!(rig.host.take_detach(1), None);
        if !crossed {
            continue;
        }
        charge(&mut publisher, u64::from(u32::MAX), 2);
        rig.close_at(T0 + 2 * S);
        for (epoch, amount, crossed) in [(3, 100_000_000, false), (4, 1, true)] {
            charge(&mut publisher, amount, epoch);
            rig.close_at(T0 + epoch * S);
            let one = *rig.assessments().last().unwrap();
            assert_eq!((one.epoch, one.exact, one.crossed), (epoch, true, crossed));
            assert_eq!(one.judged_length_ns, u128::from(5 * S));
            assert_eq!(
                rig.host.take_detach(1),
                crossed.then_some(DetachReason::Budget)
            );
        }
    }
}

/// A windowed mode on a stock host, and a stock mode on a host with
/// service windows, are refused, counted, and take no ordinal.
#[test]
fn modes_and_hosts_must_match() {
    let clock = Arc::new(AtomicU64::new(T0));
    let stock = Host::new(config(4, LOOSE, &clock)).unwrap();
    assert!(
        stock
            .install_session(Arc::new(Session::create(&stock.region, 1).unwrap()))
            .is_none()
    );
    let mut publisher = stock.publisher();
    assert!(publisher.sampled_tx_tap::<NATIVE>().is_none());
    assert!(publisher.sampled_tx_tap::<COUNTED>().is_none());
    assert_eq!(stock.service_window_mode_refusals(), 2);
    assert_eq!(publisher.tx_attached_calls(), 0);
    assert!(publisher.tx_window_log().is_empty());
    // The stock mode still works there.
    assert!(publisher.sampled_tx_tap::<SAMPLED>().is_some());

    let Some(rig) = rig(4, LOOSE) else {
        return;
    };
    let mut publisher = rig.host.publisher();
    assert!(publisher.sampled_tx_tap::<SAMPLED>().is_none());
    assert_eq!(rig.host.service_window_mode_refusals(), 1);
    assert_eq!(publisher.tx_attached_calls(), 0);
}
