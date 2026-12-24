//! Unit tests of the service-epoch budget core. No wall clock: every
//! service reading is a value the test passes to [`Registry::close`].

use {
    super::*,
    std::{
        collections::BTreeMap,
        sync::{
            Barrier,
            atomic::{AtomicBool, Ordering::SeqCst},
        },
        thread,
    },
};

const S: u64 = 1_000_000_000;
/// 2%.
const SHARE: u64 = 20_000;
/// 2% of one second.
const LIMIT: u64 = 20_000_000;
/// 2% of the five one-second windows a cell is judged by.
const FIVE: u64 = 5 * LIMIT;
const SLOTS: usize = 4;
/// The shared slot's index.
const OVERFLOW: usize = usize::MAX;
const MS: u64 = 1_000_000;

fn proof() -> LockFree {
    Capability::detect()
        .lock_free()
        .expect("the test host has a lock-free 128-bit compare-and-swap")
}

fn registry(start_ns: u64) -> Registry {
    Registry::new(proof(), SLOTS, S, SHARE, start_ns).unwrap()
}

/// Closes at `now_ns`, the service clock reading `now_ns` throughout, and
/// returns the close and every assessment.
fn close(registry: &Registry, now_ns: u64) -> (Option<Closed>, Vec<Assessment>) {
    close_with(registry, now_ns, || now_ns)
}

/// Closes on the due reading `due_ns` with the service clock `clock`.
fn close_with(
    registry: &Registry,
    due_ns: u64,
    clock: impl FnMut() -> u64,
) -> (Option<Closed>, Vec<Assessment>) {
    let mut assessed = Vec::new();
    let closed = registry.close(due_ns, clock, |assessment| assessed.push(*assessment));
    for one in &assessed {
        let exact = matches!(one.phase, Phase::Exact { .. });
        assert_eq!(one.crossed, exact && one.judged.over, "{one:?}");
        assert!(!one.first_crossing || one.crossed, "{one:?}");
        let sampled = one.phase == Phase::Sampled;
        assert!(!one.suspected || (sampled && one.judged.over), "{one:?}");
        assert!(one.phase != Phase::Pending || !one.judged.over, "{one:?}");
    }
    (closed, assessed)
}

/// Makes `ledger` one that has crossed: sampled, judged over its last five
/// windows at every close and never suspected, whatever they hold. For tests
/// of the judgement alone.
fn settle(ledger: &Ledger) {
    ledger.crossed_epoch.store(1, SeqCst);
}

/// The tag of cell `index` of `ledger`.
fn tag(ledger: &Ledger, index: usize) -> u64 {
    unpack(ledger.cells[index].0.load(SeqCst)).0
}

/// The start of each cell's open window, in the registry's ledger `index`.
fn starts(registry: &Registry, index: usize) -> Vec<u64> {
    lock(&registry.state).ledgers[index]
        .tracks
        .iter()
        .map(|track| track.start_ns)
        .collect()
}

fn only(assessed: &[Assessment]) -> Assessment {
    assert_eq!(assessed.len(), 1, "{assessed:?}");
    assessed[0]
}

fn of(assessed: &[Assessment], generation: u64) -> Assessment {
    *assessed
        .iter()
        .find(|assessment| assessment.generation == generation)
        .unwrap()
}

// ---- capability and construction ----

#[test]
fn the_capability_gates_the_registry() {
    let detected = Capability::detect();
    // Only a compile-time guarantee implies support: a generic x86_64
    // build may run on a CPU without a 128-bit compare-and-swap, and then
    // refuses a candidate host.
    if detected.always_lock_free {
        assert!(detected.lock_free, "{}", detected.backend());
    }
    if detected.lock_free {
        assert!(!detected.backend().starts_with("unsupported"));
        // The proof keeps exactly the capability it was decided from.
        assert_eq!(detected.lock_free().unwrap().capability(), detected);
    }
    let missing = Capability {
        lock_free: false,
        always_lock_free: false,
    };
    assert!(missing.backend().starts_with("unsupported"));
    assert!(matches!(missing.lock_free(), Err(EpochError::Unsupported)));
}

#[test]
fn a_zero_window_or_too_many_slots_is_refused() {
    assert!(matches!(
        Registry::new(proof(), SLOTS, 0, SHARE, 0),
        Err(EpochError::Config)
    ));
    assert!(matches!(
        Registry::new(proof(), usize::MAX, S, SHARE, 0),
        Err(EpochError::Config)
    ));
    let registry = registry(5);
    assert_eq!(registry.epoch(), FIRST_EPOCH);
    assert_eq!(registry.open(), (FIRST_EPOCH, 5));
    assert_eq!((registry.window_ns(), registry.ppm()), (S, SHARE));
    let ledger = registry.register(9).unwrap();
    assert_eq!(ledger.generation(), 9);
    assert_eq!(ledger.cells.len(), SLOTS + 1);
}

// ---- exact arithmetic ----

#[test]
fn cells_keep_both_halves_whole() {
    for (epoch, spend) in [
        (0, 0),
        (u64::MAX, u64::MAX),
        (u64::MAX, 0),
        (0, u64::MAX),
        (1 << 24, (1 << 40) + 1),
        ((1 << 24) + 1, 1 << 40),
    ] {
        assert_eq!(unpack(pack(epoch, spend)), (epoch, spend));
    }
}

/// The spend of one cell in one window that takes a fresh ledger over: the
/// comparison of [`Share::over`], through a close.
fn crosses(spend: u64, ppm: u64, length_ns: u64) -> bool {
    let registry = Registry::new(proof(), SLOTS, S, ppm, 0).unwrap();
    let ledger = registry.register(1).unwrap();
    Private::default().charge(&ledger, 0, 1, spend).unwrap();
    only(&close(&registry, length_ns).1).judged.over
}

#[test]
fn the_comparison_is_strict_and_exact() {
    // One window of a second and four before the session: 2% of five.
    assert!(!crosses(FIVE, SHARE, S));
    assert!(crosses(FIVE + 1, SHARE, S));
    // A service 0.5 s late: the allowance is 2% of 5.5 s.
    assert!(!crosses(110_000_000, SHARE, 3 * S / 2));
    assert!(crosses(110_000_001, SHARE, 3 * S / 2));
    // A weighted sample: 1 562 500 ns at 64 is the allowance, one more not.
    assert!(!crosses(1_562_500 * 64, SHARE, S));
    assert!(crosses(1_562_501 * 64, SHARE, S));
    // 100%, and nothing.
    assert!(!crosses(5 * S, 1_000_000, S));
    assert!(crosses(5 * S + 1, 1_000_000, S));
    assert!(crosses(1, 0, u64::MAX));
    assert!(!crosses(0, 0, u64::MAX));
    // Beyond 64 bits in either product.
    assert!(!crosses(u64::MAX, u64::MAX, u64::MAX));
    assert!(crosses(u64::MAX, 999_999, u64::MAX - 5 * S));

    assert_eq!(share_ppm(LIMIT, S), SHARE);
    assert_eq!(share_ppm(LIMIT, 3 * S / 2), 13_333);
    assert_eq!(share_ppm(LIMIT + 1, S), SHARE);
    assert_eq!(share_ppm(7, 0), 0);
    assert_eq!(share_ppm(u64::MAX, 1), u64::MAX);
}

// ---- the service's windows ----

#[test]
fn an_epoch_closes_after_a_full_window_and_epochs_tile_time() {
    let start = 10 * S;
    let registry = registry(start);
    assert_eq!(close(&registry, start + S - 1).0, None);
    // A reading before the start (a clock that went back) closes nothing.
    assert_eq!(close(&registry, start - 5).0, None);
    assert_eq!(registry.epoch(), 1);
    let (closed, assessed) = close(&registry, start + S);
    assert_eq!(
        closed,
        Some(Closed {
            epoch: 1,
            start_ns: start,
            end_ns: start + S,
            length_ns: S,
            assessed: 0,
            released: 0,
        })
    );
    assert!(assessed.is_empty());
    assert_eq!(registry.epoch(), 2);
    assert_eq!(registry.open(), (2, start + S));
    // A late service: the next epoch is as long as it actually was.
    let late = start + S + 3 * S / 2;
    let closed = close(&registry, late).0.unwrap();
    assert_eq!((closed.epoch, closed.start_ns), (2, start + S));
    assert_eq!(closed.length_ns, 3 * S / 2);
    assert_eq!(registry.open(), (3, late));
}

#[test]
fn the_last_epoch_number_is_never_wrapped() {
    let registry = Registry::starting_at(u64::MAX - 1, SLOTS, S, SHARE, 0).unwrap();
    let ledger = registry.register(1).unwrap();
    let mut publisher = Private::default();
    let receipt = publisher.charge(&ledger, 0, registry.epoch(), 5).unwrap();
    assert_eq!(receipt.epoch, u64::MAX - 1);
    let (closed, assessed) = close(&registry, S);
    assert_eq!(closed.unwrap().epoch, u64::MAX - 1);
    assert_eq!(only(&assessed).peak_ns, 5);
    assert_eq!(registry.epoch(), u64::MAX);
    let receipt = publisher.charge(&ledger, 0, registry.epoch(), 6).unwrap();
    assert_eq!((receipt.epoch, receipt.cumulative), (u64::MAX, 6));
    // No epoch after the last: nothing closes, nothing is lost.
    assert_eq!(close(&registry, 5 * S).0, None);
    assert_eq!(registry.open(), (u64::MAX, S));
    assert_eq!(registry.stray_cells(), 0);
}

// ---- full width ----

/// A 40-bit spend field would have wrapped or capped here.
#[test]
fn spend_is_full_width_and_saturates_only_at_the_top() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    settle(&ledger);
    let mut publisher = Private::default();
    let first = (1u64 << 40) - 1;
    publisher.charge(&ledger, 0, 1, first).unwrap();
    let receipt = publisher.charge(&ledger, 0, 1, 2).unwrap();
    assert_eq!(receipt.cumulative, (1 << 40) + 1);
    let assessed = only(&close(&registry, S).1);
    assert_eq!(assessed.peak_ns, (1 << 40) + 1);
    assert!(assessed.judged.over);

    publisher.charge(&ledger, 0, 2, u64::MAX - 1).unwrap();
    let receipt = publisher.charge(&ledger, 0, 2, 5).unwrap();
    assert_eq!(receipt.cumulative, u64::MAX);
    let receipt = publisher.charge(&ledger, 0, 2, u64::MAX).unwrap();
    assert_eq!((receipt.cumulative, receipt.wrote), (u64::MAX, false));
    let assessed = only(&close(&registry, 2 * S).1);
    assert_eq!(assessed.peak_ns, u64::MAX);
    assert!(assessed.judged.over);
    assert_eq!(assessed.share_ppm, u64::MAX / 1_000);
}

/// A 24-bit epoch tag would have matched an epoch 2²⁴ later and summed a
/// publisher's old spend into it.
#[test]
fn an_idle_publisher_never_aliases_a_later_epoch() {
    let generation = 3;
    let entry = 1_000;
    let late = entry + (1 << 24);
    // The rule itself: another epoch starts from 0.
    let idle = Private {
        generation,
        epoch: entry,
        spend: 15 * MS,
    };
    let (epoch, cumulative, raise) = plan(idle, generation, pack(late, 0), 6 * MS);
    assert_eq!((epoch, cumulative), (late, 6 * MS));
    assert_eq!(raise, Some(pack(late, 6 * MS)));
    // The same epoch keeps the sum.
    let (_, cumulative, _) = plan(idle, generation, pack(entry, 15 * MS), 6 * MS);
    assert_eq!(cumulative, 21 * MS);

    // Through a real cell: the publisher spent 15 ms in `entry`, then was
    // idle while the cell went on to `late`, where another occupant of the
    // overflow slot spent 15 ms.
    let registry = Registry::starting_at(entry, SLOTS, S, SHARE, 0).unwrap();
    let ledger = registry.register(generation).unwrap();
    let mut publisher = Private::default();
    publisher.charge(&ledger, OVERFLOW, entry, 15 * MS).unwrap();
    ledger
        .cell(OVERFLOW)
        .unwrap()
        .0
        .store(pack(late, 15 * MS), Relaxed);
    let receipt = publisher.charge(&ledger, OVERFLOW, late, 6 * MS).unwrap();
    assert_eq!(receipt.epoch, late);
    assert_eq!(receipt.cumulative, 6 * MS, "not 21 ms");
    assert!(!receipt.wrote);
    assert_eq!(
        unpack(ledger.cell(OVERFLOW).unwrap().0.load(Relaxed)),
        (late, 15 * MS)
    );
}

// ---- where a charge lands ----

#[test]
fn a_charge_before_the_first_close_lands_in_the_first_epoch() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    let mut publisher = Private::default();
    let receipt = publisher.charge(&ledger, 0, registry.epoch(), 7).unwrap();
    assert_eq!(
        receipt,
        Receipt {
            generation: 1,
            entry_epoch: FIRST_EPOCH,
            epoch: FIRST_EPOCH,
            amount: 7,
            cumulative: 7,
            wrote: true,
            regressed: false,
            exact: false,
        }
    );
    assert!(!receipt.carried());
    assert_eq!(publisher.state(), (1, FIRST_EPOCH, 7));
}

/// A tap that read epoch 1 and completes after epoch 1 was assessed: its
/// whole charge goes to epoch 2, once, even if the publisher then idles.
#[test]
fn a_charge_completed_after_the_close_carries_whole_into_the_next() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    settle(&ledger);
    let mut publisher = Private::default();
    let entry = registry.epoch();
    publisher.charge(&ledger, 0, entry, 10 * MS).unwrap();
    // The held tap entered epoch 1; the service closes it meanwhile.
    let held_entry = registry.epoch();
    let assessed = only(&close(&registry, S).1);
    assert_eq!((assessed.epoch, assessed.peak_ns), (1, 10 * MS));
    let held = FIVE - 10 * MS + 1;
    let receipt = publisher.charge(&ledger, 0, held_entry, held).unwrap();
    assert_eq!((receipt.entry_epoch, receipt.epoch), (1, 2));
    assert!(receipt.carried());
    assert_eq!(receipt.cumulative, held, "whole, not split");
    // Idle from here: the next close still assesses it.
    let assessed = only(&close(&registry, 2 * S).1);
    assert_eq!((assessed.epoch, assessed.peak_ns), (2, held));
    assert!(assessed.judged.over);
    assert_eq!(assessed.judged.share.spend_ns, u128::from(FIVE + 1));
    // Counted once: the epoch after holds nothing, and the five windows
    // hold it no more than once.
    let assessed = only(&close(&registry, 3 * S).1);
    assert_eq!(assessed.peak_ns, 0);
    assert_eq!(assessed.judged.share.spend_ns, u128::from(FIVE + 1));
}

/// Completed before the close: counted in its own epoch.
#[test]
fn a_charge_completed_before_the_close_stays_in_its_epoch() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    let mut publisher = Private::default();
    let receipt = publisher
        .charge(&ledger, 0, registry.epoch(), FIVE + 1)
        .unwrap();
    assert_eq!(receipt.epoch, 1);
    let assessed = only(&close(&registry, S).1);
    assert_eq!((assessed.epoch, assessed.peak_ns), (1, FIVE + 1));
    assert!(assessed.judged.over);
}

#[test]
fn a_tap_entering_after_publication_charges_the_new_epoch() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    close(&registry, S);
    let mut publisher = Private::default();
    let receipt = publisher.charge(&ledger, 0, registry.epoch(), 3).unwrap();
    assert_eq!((receipt.entry_epoch, receipt.epoch), (2, 2));
    assert!(!receipt.carried());
}

#[test]
fn a_long_preemption_across_several_closes_lands_once_in_the_open_epoch() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    let mut publisher = Private::default();
    publisher.charge(&ledger, 0, 1, 4 * MS).unwrap();
    let entry = registry.epoch();
    for k in 1..=3 {
        close(&registry, k * S);
    }
    let receipt = publisher.charge(&ledger, 0, entry, 9 * MS).unwrap();
    assert_eq!((receipt.entry_epoch, receipt.epoch), (1, 4));
    assert_eq!(receipt.cumulative, 9 * MS);
    let assessed = only(&close(&registry, 4 * S).1);
    assert_eq!((assessed.epoch, assessed.peak_ns), (4, 9 * MS));
}

#[test]
fn a_ledger_registered_later_opens_in_the_current_epoch() {
    let registry = registry(0);
    close(&registry, S);
    close(&registry, 2 * S);
    let ledger = registry.register(5).unwrap();
    for cell in &ledger.cells {
        assert_eq!(unpack(cell.0.load(Relaxed)), (3, 0));
    }
    let mut publisher = Private::default();
    let receipt = publisher.charge(&ledger, 1, registry.epoch(), 8).unwrap();
    assert_eq!(receipt.epoch, 3);
    let assessed = only(&close(&registry, 3 * S).1);
    assert_eq!((assessed.epoch, assessed.peak_ns), (3, 8));
    assert_eq!(registry.stray_cells(), 0);
}

// ---- one budget per publisher ----

#[test]
fn overflow_publishers_keep_their_own_budgets() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    // Every index past the owned slots is the overflow cell.
    assert!(std::ptr::eq(
        ledger.cell(SLOTS).unwrap(),
        ledger.cell(OVERFLOW).unwrap()
    ));
    assert!(!std::ptr::eq(
        ledger.cell(SLOTS - 1).unwrap(),
        ledger.cell(OVERFLOW).unwrap()
    ));
    let (mut a, mut b) = (Private::default(), Private::default());
    assert!(a.charge(&ledger, OVERFLOW, 1, 60 * MS).unwrap().wrote);
    // B's own 60 ms: the cell already holds as much.
    let receipt = b.charge(&ledger, OVERFLOW, 1, 60 * MS).unwrap();
    assert_eq!((receipt.cumulative, receipt.wrote), (60 * MS, false));
    let receipt = b.charge(&ledger, OVERFLOW, 1, 1).unwrap();
    assert_eq!((receipt.cumulative, receipt.wrote), (60 * MS + 1, true));
    // Together 120 ms, but no publisher over the 100 ms of five windows.
    let assessed = only(&close(&registry, S).1);
    assert_eq!(assessed.peak_ns, 60 * MS + 1);
    assert!(!assessed.judged.over);
    // One of them alone over it.
    a.charge(&ledger, OVERFLOW, 2, 30 * MS).unwrap();
    a.charge(&ledger, SLOTS, 2, 10 * MS + 1).unwrap();
    b.charge(&ledger, OVERFLOW, 2, 3 * MS).unwrap();
    let assessed = only(&close(&registry, 2 * S).1);
    assert_eq!(assessed.peak_ns, 40 * MS + 1);
    assert!(assessed.judged.over);
}

#[test]
fn successive_occupants_of_a_slot_are_never_summed_in_one_window() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    let mut first = Private::default();
    first.charge(&ledger, 0, 1, 60 * MS).unwrap();
    // The first occupant leaves the slot; its running sum goes with it.
    let mut second = Private::default();
    let receipt = second.charge(&ledger, 0, 1, 60 * MS).unwrap();
    assert_eq!(receipt.cumulative, 60 * MS);
    let assessed = only(&close(&registry, S).1);
    assert_eq!((assessed.peak_ns, assessed.judged.over), (60 * MS, false));
}

/// The documented limit of a history kept per cell: each window counts its
/// largest publisher, whoever that is. Two publishers of one cell, the
/// overflow slot's at once or one slot's in turn, each within its own share
/// of five windows, are judged as one that is busy in all of them. In slots
/// of their own the same two never cross.
#[test]
fn the_five_windows_of_a_shared_cell_can_be_of_different_publishers() {
    let run = |slot_of: [usize; 2]| -> Option<(u64, u128)> {
        let registry = registry(0);
        let ledger = registry.register(1).unwrap();
        let mut publishers = [Private::default(), Private::default()];
        let mut own = [Vec::new(), Vec::new()];
        (1..=10).find_map(|epoch| {
            // 30 ms, in alternate windows.
            let turn = (epoch % 2) as usize;
            for (index, publisher) in publishers.iter_mut().enumerate() {
                let amount = if index == turn { 30 * MS } else { 0 };
                publisher
                    .charge(&ledger, slot_of[index], epoch, amount)
                    .unwrap();
                own[index].push(amount);
                let last_five: u64 = own[index].iter().rev().take(5).sum();
                assert!(last_five <= 90 * MS, "within its own share");
            }
            let one = only(&close(&registry, epoch * S).1);
            one.judged
                .over
                .then_some((epoch, one.judged.share.spend_ns))
        })
    };
    let crossed = Some((4, u128::from(120 * MS)));
    assert_eq!(run([OVERFLOW, OVERFLOW]), crossed);
    assert_eq!(run([2, 2]), crossed, "a reused slot");
    assert_eq!(run([0, 1]), None);
}

/// Generic, standalone matching, standalone after the store, `TX_COMMIT`:
/// one publisher's charges of every kind are one budget.
#[test]
fn every_kind_of_charge_of_one_publisher_is_one_budget() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    let mut publisher = Private::default();
    for amount in [25 * MS, 25 * MS, 25 * MS] {
        publisher.charge(&ledger, 2, 1, amount).unwrap();
    }
    let receipt = publisher.charge(&ledger, 2, 1, 25 * MS + 1).unwrap();
    assert_eq!(receipt.cumulative, FIVE + 1);
    let assessed = only(&close(&registry, S).1);
    assert!(assessed.judged.over);
}

// ---- generations ----

/// Two generations in one epoch, each against the epoch's whole measured
/// length (a late service: 1.5 s); the old one crosses on a late charge of
/// a publisher that still pins it, the replacement does not.
#[test]
fn generations_are_isolated_and_assessed_against_one_length() {
    let registry = registry(0);
    let old = registry.register(1).unwrap();
    let mut pinned = Private::default();
    pinned.charge(&old, 0, 1, 10 * MS).unwrap();
    let new = registry.register(2).unwrap();
    let mut publisher = Private::default();
    // 2% of 1.5 s and four seconds.
    publisher.charge(&new, 1, 1, 110_000_000).unwrap();
    // The late charge of the old generation, from its own publisher.
    let receipt = pinned.charge(&old, 0, 1, 100_000_001).unwrap();
    assert_eq!((receipt.generation, receipt.cumulative), (1, 110_000_001));
    let (closed, assessed) = close(&registry, 3 * S / 2);
    assert_eq!(closed.unwrap().assessed, 2);
    let old_assessed = of(&assessed, 1);
    let new_assessed = of(&assessed, 2);
    assert_eq!(old_assessed.length_ns, 3 * S / 2);
    assert_eq!(new_assessed.length_ns, 3 * S / 2);
    assert!(old_assessed.judged.over && old_assessed.suspected);
    assert_eq!(new_assessed.peak_ns, 110_000_000);
    assert!(!new_assessed.judged.over);
}

/// A publisher moving to a newer generation starts it from 0.
#[test]
fn a_publisher_starts_each_generation_afresh() {
    let registry = registry(0);
    let old = registry.register(1).unwrap();
    let new = registry.register(2).unwrap();
    let mut publisher = Private::default();
    publisher.charge(&old, 0, 1, 60 * MS).unwrap();
    let receipt = publisher.charge(&new, 0, 1, 60 * MS).unwrap();
    assert_eq!(receipt.cumulative, 60 * MS);
    let (_, assessed) = close(&registry, S);
    assert!(!of(&assessed, 1).judged.over);
    assert!(!of(&assessed, 2).judged.over);
}

/// Not expected (a thread's taps are sequential); charged, flagged, and the
/// newer running sum kept.
#[test]
fn a_regressed_generation_is_charged_and_flagged() {
    let registry = registry(0);
    let old = registry.register(1).unwrap();
    let new = registry.register(2).unwrap();
    let mut publisher = Private::default();
    publisher.charge(&new, 0, 1, 60 * MS).unwrap();
    let receipt = publisher.charge(&old, 0, 1, 4 * MS).unwrap();
    assert!(receipt.regressed);
    assert_eq!((receipt.generation, receipt.cumulative), (1, 4 * MS));
    assert_eq!(publisher.state(), (2, 1, 60 * MS));
    let receipt = publisher.charge(&new, 0, 1, 41 * MS).unwrap();
    assert_eq!(receipt.cumulative, FIVE + MS);
    let (_, assessed) = close(&registry, S);
    assert_eq!(of(&assessed, 1).peak_ns, 4 * MS);
    assert!(of(&assessed, 2).judged.over);
}

/// A replaced session's ledger stays assessed while anything holds it,
/// takes a late charge into the next close, is released only after the
/// close that captures what remained, and never again.
#[test]
fn a_replaced_ledger_is_assessed_until_released() {
    let registry = registry(0);
    let session = registry.register(1).unwrap();
    let mut pinned = Private::default();
    pinned.charge(&session, 0, 1, MS).unwrap();
    let assessed = only(&close(&registry, S).1);
    assert!(!assessed.released);
    assert_eq!(registry.retained(), 1);
    // The successor, and a late charge on the old generation after the close.
    let successor = registry.register(2).unwrap();
    let receipt = pinned.charge(&session, 0, 1, FIVE).unwrap();
    assert_eq!((receipt.epoch, receipt.generation), (2, 1));
    // The session is destroyed; every publisher idles.
    drop(session);
    let (closed, assessed) = close(&registry, 2 * S);
    assert_eq!(closed.unwrap().released, 1);
    let old = of(&assessed, 1);
    assert_eq!((old.epoch, old.peak_ns), (2, FIVE));
    // Over by the millisecond of the epoch before.
    assert!(old.judged.over && old.suspected && old.released);
    let new = of(&assessed, 2);
    assert!(!new.judged.over && !new.released);
    // None of it is the successor's.
    assert_eq!(new.judged.share.spend_ns, 0);
    assert_eq!(registry.retained(), 1);
    let assessed = only(&close(&registry, 3 * S).1);
    assert_eq!(assessed.generation, 2);
    drop(successor);
}

/// Attached and detached between two closes: still assessed, once.
#[test]
fn a_session_that_lived_between_two_closes_is_assessed() {
    let registry = registry(0);
    let ledger = registry.register(4).unwrap();
    let mut publisher = Private::default();
    publisher.charge(&ledger, 3, 1, FIVE + 1).unwrap();
    drop(ledger);
    let assessed = only(&close(&registry, S).1);
    assert_eq!(assessed.generation, 4);
    assert!(assessed.judged.over && assessed.released);
    assert_eq!(registry.retained(), 0);
    assert!(close(&registry, 2 * S).1.is_empty());
}

// ---- five windows ----

/// A window counts in its own close and the next four, whatever the
/// publisher does meanwhile; the sixth has nothing of it.
#[test]
fn a_window_is_judged_at_five_closes() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    settle(&ledger);
    let mut publisher = Private::default();
    publisher.charge(&ledger, 0, 1, FIVE + 1).unwrap();
    for epoch in 1..=8 {
        let one = only(&close(&registry, epoch * S).1);
        let counted = epoch <= 5;
        assert_eq!(one.judged.over, counted, "epoch {epoch}");
        let expected = Share {
            spend_ns: if counted { u128::from(FIVE + 1) } else { 0 },
            length_ns: u128::from(5 * S),
        };
        assert_eq!(one.judged.share, expected, "epoch {epoch}");
        // The observation is of the closed window alone.
        let alone = if epoch == 1 { 100_000 } else { 0 };
        assert_eq!(one.share_ppm, alone, "epoch {epoch}");
    }
    assert_eq!(registry.take_report().share_ppm, 100_000);
}

/// The allowance is 2% of the five windows as long as they really were,
/// and the oldest takes its length with it.
#[test]
fn the_five_windows_count_at_their_own_lengths() {
    for (spend, crossed) in [(160 * MS, false), (160 * MS + 1, true)] {
        let registry = registry(0);
        let ledger = registry.register(1).unwrap();
        settle(&ledger);
        let mut publisher = Private::default();
        let mut now = 0;
        // Judged lengths: the windows before the ledger are a second each.
        let epochs = [(1, 5), (2, 6), (1, 6), (3, 8), (1, 8), (1, 8), (1, 7)];
        for (epoch, (seconds, judged)) in (1..).zip(epochs) {
            now += seconds * S;
            if epoch == 5 {
                publisher.charge(&ledger, 0, epoch, spend).unwrap();
            }
            let one = only(&close(&registry, now).1);
            let length_ns = one.judged.share.length_ns;
            assert_eq!(length_ns, u128::from(judged * S), "epoch {epoch}");
            match epoch {
                1..=4 => assert!(!one.judged.over),
                5 => assert_eq!(one.judged.over, crossed),
                6 => assert_eq!(one.judged.over, crossed, "eight seconds still"),
                _ => assert!(one.judged.over, "a long window has left"),
            }
        }
    }
}

/// A ledger registered into a service of long epochs is judged with the
/// nominal length for the windows it was not there for.
#[test]
fn windows_before_the_session_are_empty_and_nominal() {
    let registry = registry(0);
    let old = registry.register(1).unwrap();
    let mut publisher = Private::default();
    publisher.charge(&old, 0, 1, 90 * MS).unwrap();
    close(&registry, 10 * S);
    let new = registry.register(2).unwrap();
    publisher.charge(&new, 0, 2, 90 * MS).unwrap();
    let (_, assessed) = close(&registry, 11 * S);
    let expected = Share {
        spend_ns: u128::from(90 * MS),
        length_ns: u128::from(5 * S),
    };
    let new = of(&assessed, 2);
    assert_eq!((new.judged.share, new.judged.over), (expected, false));
    assert_eq!(new.judged.share_ppm, 18_000);
    // The replaced one's own: 10 s, 1 s and three before it.
    let old = of(&assessed, 1).judged.share;
    assert_eq!(old.length_ns, u128::from(14 * S));
}

/// Cells are judged apart and never summed, and the ledger is reported by
/// the one that decides: a crossing one before one that is not over at the
/// same rounded share, then the larger share, then the lower cell. None of
/// this is the cell of the closed window's largest share or spend.
#[test]
fn the_cell_that_decides_is_over_first_then_the_largest_share() {
    let judge = |spends: [u64; 4]| {
        let registry = registry(0);
        let ledger = registry.register(1).unwrap();
        for (slot, spend) in spends.into_iter().enumerate() {
            let mut publisher = Private::default();
            publisher.charge(&ledger, slot, 1, spend).unwrap();
        }
        let one = only(&close(&registry, S).1);
        (one.judged.cell, one.judged.share_ppm, one.judged.over)
    };
    // 320 ms in all, no cell over.
    assert_eq!(judge([80 * MS; 4]), (0, 16_000, false));
    assert_eq!(judge([0; 4]), (0, 0, false));
    assert_eq!(judge([MS, 3 * MS, 3 * MS, 2 * MS]), (1, 600, false));
    // All three 20 000 ppm rounded: only the last is over.
    assert_eq!(judge([FIVE, FIVE, FIVE + 1, 0]), (2, SHARE, true));
    assert_eq!(judge([FIVE, FIVE + 1, FIVE + 2, 0]), (1, SHARE, true));
    assert_eq!(judge([FIVE + 1, 2 * FIVE, 0, FIVE]), (1, 2 * SHARE, true));

    // Cell 0 spent before; the closed window's largest spend is cell 1's.
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    let mut publishers = [Private::default(), Private::default()];
    publishers[0].charge(&ledger, 0, 1, FIVE).unwrap();
    close(&registry, S);
    publishers[0].charge(&ledger, 0, 2, 1).unwrap();
    publishers[1].charge(&ledger, 1, 2, 30 * MS).unwrap();
    let one = only(&close(&registry, 2 * S).1);
    assert_eq!((one.judged.cell, one.judged.share_ppm), (0, SHARE));
    assert!(one.judged.over && one.suspected);
    assert_eq!((one.worst.cell, one.peak_cell), (1, 1));
    assert_eq!((one.share_ppm, one.peak_ns), (30_000, 30 * MS));
}

/// Sums of five `u64` exceed one: nothing wraps or saturates.
#[test]
fn the_largest_windows_are_summed_exactly() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    settle(&ledger);
    let mut publisher = Private::default();
    for epoch in 1..=5 {
        publisher.charge(&ledger, 0, epoch, u64::MAX).unwrap();
        let one = only(&close(&registry, epoch * S).1);
        let spend_ns = u128::from(epoch) * u128::from(u64::MAX);
        assert_eq!(one.judged.share.spend_ns, spend_ns);
        let ppm = u64::try_from(spend_ns / 5_000).unwrap();
        assert_eq!(one.judged.share_ppm, ppm);
    }
}

// ---- each cell's own window ----

/// The service is preempted for a second between a cell's swap and the
/// reading after it, while a publisher of that cell goes on at a steady
/// rate into the next epoch. That second counts in the next window too, so
/// a rate under (or exactly) 2% never crosses, with the four windows before
/// full of it. Only a nanosecond more than 2% of all five with that second
/// counted twice does. For the first cell of the close, a ledger's last
/// (overflow) cell, and the first cell of the next ledger.
#[test]
fn a_pause_between_a_swap_and_its_reading_never_looks_over_budget() {
    /// Where the first epoch begins, and the fifth, whose close pauses.
    const START: u64 = 10 * S;
    const T0: u64 = START + 4 * S;
    let mut wrong = Vec::new();
    let mut measured = Vec::new();
    for (index, cell) in [(0, 0), (0, SLOTS), (1, 0)] {
        // Ten charges per second, 100 ms apart, and one more at the end. The
        // windows of epochs 2 to 6 last 1, 1, 1, 2 and 2 s: 140 ms, of which
        // the rate of 2% spends 120.
        for (amount, last, crossed) in [
            (1_900_000, 0, false),
            (2_000_000, 0, false),
            (2_000_000, 20_000_000, false),
            (2_000_000, 20_000_001, true),
        ] {
            let registry = registry(START);
            let ledgers = [registry.register(1).unwrap(), registry.register(2).unwrap()];
            let target = &ledgers[index];
            let mut publisher = Private::default();
            for epoch in 1..=4 {
                publisher.charge(target, cell, epoch, 10 * amount).unwrap();
                let (_, assessed) = close(&registry, START + epoch * S);
                assert!(!of(&assessed, target.generation()).judged.over);
            }
            publisher.charge(target, cell, 5, 10 * amount).unwrap();

            let mut now = T0 + S;
            let mut paused = false;
            let (_, first) = close_with(&registry, T0 + S, || {
                // The target is swapped and its reading not yet taken.
                if !paused && tag(target, cell) == 6 {
                    paused = true;
                    for _ in 0..10 {
                        now += 100 * MS;
                        let entry = registry.epoch();
                        let receipt = publisher.charge(target, cell, entry, amount).unwrap();
                        assert_eq!((receipt.entry_epoch, receipt.epoch), (5, 6));
                    }
                }
                now
            });
            assert!(paused);
            assert_eq!(now, T0 + 2 * S);
            assert!(!of(&first, target.generation()).judged.over);

            for _ in 0..10 {
                now += 100 * MS;
                publisher.charge(target, cell, 6, amount).unwrap();
            }
            publisher.charge(target, cell, 6, last).unwrap();
            let (_, second) = close(&registry, now);
            let second = of(&second, target.generation());
            let spend = 20 * amount + last;
            if second.judged.over != crossed {
                wrong.push(format!(
                    "ledger {index} cell {cell}: {spend} ns spent in the 2 s since the swap: \
                     crossed={} (expected {crossed}), judged={:?}, length={} ns, spend={} ns",
                    second.judged.over,
                    second.judged,
                    second.worst.length_ns(),
                    second.worst.spend_ns,
                ));
            }
            measured.push((
                second.worst,
                Window {
                    cell,
                    start_ns: T0 + S,
                    end_ns: T0 + 3 * S,
                    spend_ns: spend,
                },
            ));
        }
    }
    assert!(wrong.is_empty(), "wrong verdicts:\n{}", wrong.join("\n"));
    for (worst, expected) in measured {
        assert_eq!(worst, expected);
    }
}

/// The control with no gap: where the clock does not move during a close,
/// the windows meet exactly, and five of them are strict at 2% of their
/// five seconds: one nanosecond more in each crosses once all five have it.
#[test]
fn a_close_without_a_gap_is_strict_at_two_percent() {
    const T0: u64 = 10 * S;
    for cell in [0, SLOTS] {
        for (spend, over) in [(LIMIT, false), (LIMIT + 1, true)] {
            let registry = registry(T0);
            let ledger = registry.register(1).unwrap();
            settle(&ledger);
            let mut publisher = Private::default();
            for epoch in 1..=8 {
                let crossed = over && epoch >= 5;
                publisher.charge(&ledger, cell, epoch, spend).unwrap();
                let one = only(&close(&registry, T0 + epoch * S).1);
                assert_eq!(
                    one.worst,
                    Window {
                        cell,
                        start_ns: T0 + (epoch - 1) * S,
                        end_ns: T0 + epoch * S,
                        spend_ns: spend,
                    }
                );
                assert_eq!(one.judged.over, crossed, "cell {cell} epoch {epoch}");
            }
        }
    }
}

/// The service stalls for a second between the swaps of A and B, both
/// charged before and during the stall; C is swapped after it. Over two
/// epochs each cell's window is observed at its own length: the largest
/// spend is A's and the largest share C's, with the smallest spend. The
/// budget is decided by neither, but by B, over its own five windows; a
/// share above 2% of C's one window is no crossing.
#[test]
fn a_stall_between_two_cells_shortens_neither_allowance() {
    const T0: u64 = 10 * S;
    const A: usize = 0;
    const B: usize = 1;
    const C: usize = 2;
    for (c_spend, share) in [(19 * MS, 19_000), (21 * MS, 21_000)] {
        let registry = registry(T0);
        let ledger = registry.register(1).unwrap();
        let (mut a, mut b, mut c) = (Private::default(), Private::default(), Private::default());
        a.charge(&ledger, A, 1, 10 * MS).unwrap();
        b.charge(&ledger, B, 1, 10 * MS).unwrap();

        let mut stalls = 0;
        let (closed, assessed) = close_with(&registry, T0 + S, || {
            match (tag(&ledger, A), tag(&ledger, B)) {
                // Before the first swap.
                (1, 1) => T0 + S,
                // A is swapped and read, B not yet swapped; then a second
                // passes.
                (2, 1) => {
                    stalls += 1;
                    let receipt = a.charge(&ledger, A, registry.epoch(), 15 * MS).unwrap();
                    assert_eq!((receipt.entry_epoch, receipt.epoch), (1, 2));
                    let receipt = b.charge(&ledger, B, registry.epoch(), 20 * MS).unwrap();
                    assert_eq!((receipt.epoch, receipt.cumulative), (1, 30 * MS));
                    T0 + S
                }
                _ => T0 + 2 * S,
            }
        });
        assert_eq!(stalls, 1);
        let closed = closed.unwrap();
        assert_eq!((closed.start_ns, closed.end_ns), (T0, T0 + 2 * S));
        let one = only(&assessed);
        // 30 ms in B's 2 s; in A's 1 s it would be twice the share.
        assert_eq!((one.peak_ns, one.peak_cell), (30 * MS, B));
        assert_eq!(
            one.worst,
            Window {
                cell: B,
                start_ns: T0,
                end_ns: T0 + 2 * S,
                spend_ns: 30 * MS,
            }
        );
        assert_eq!((one.share_ppm, one.judged.over), (15_000, false));

        // Each window began at the reading before its cell's swap: B's
        // before the stall, C's after it.
        assert_eq!(
            starts(&registry, 0),
            [T0 + S, T0 + S, T0 + 2 * S, T0 + 2 * S, T0 + 2 * S]
        );
        a.charge(&ledger, A, 2, 20 * MS).unwrap();
        b.charge(&ledger, B, 2, 30 * MS).unwrap();
        c.charge(&ledger, C, 2, c_spend).unwrap();
        let (closed, assessed) = close(&registry, T0 + 3 * S);
        assert_eq!(closed.unwrap().length_ns, S);
        let two = only(&assessed);
        // A's 35 ms are 1.75% of its 2 s; of the epoch's 1 s, 3.5%.
        assert_eq!((two.peak_ns, two.peak_cell), (35 * MS, A));
        assert_eq!(
            two.worst,
            Window {
                cell: C,
                start_ns: T0 + 2 * S,
                end_ns: T0 + 3 * S,
                spend_ns: c_spend,
            }
        );
        assert_eq!((two.share_ppm, two.judged.over), (share, false));
        // B's two windows of 2 s and three before the session; A's are 45 ms
        // of 6 s, C's at most 21 ms of 6 s.
        let of_b = Share {
            spend_ns: u128::from(60 * MS),
            length_ns: u128::from(7 * S),
        };
        assert_eq!(two.judged, Judged::new(B, of_b, SHARE));
        // The two maxima of the report are of different cells too.
        assert_eq!(
            registry.take_report(),
            Report {
                peak_ns: 35 * MS,
                share_ppm: share,
                epochs: 2,
            }
        );
    }
}

/// The clock is read once before the first swap, right after each cell's
/// swap (before the next one's, across ledgers too), and once more before
/// the epoch is published; never when not due. Each next window starts at
/// the reading before its cell's swap.
#[test]
fn the_clock_is_read_around_each_swap_and_before_the_publication() {
    let registry = registry(0);
    let ledgers = [registry.register(1).unwrap(), registry.register(2).unwrap()];
    let tags = || -> Vec<u64> {
        ledgers
            .iter()
            .flat_map(|ledger| (0..ledger.cells.len()).map(|index| tag(ledger, index)))
            .collect()
    };
    let cells = tags().len();
    let not_due = close_with(&registry, S - 1, || panic!("not due"));
    assert!(not_due.0.is_none());

    let mut reads = 0;
    let (closed, _) = close_with(&registry, S, || {
        reads += 1;
        let swapped = (reads - 1).min(cells);
        let expected: Vec<u64> = (0..cells)
            .map(|index| if index < swapped { 2 } else { 1 })
            .collect();
        assert_eq!(tags(), expected, "read {reads}");
        assert_eq!(registry.epoch(), 1, "not yet published");
        S + reads as u64
    });
    assert_eq!(reads, cells + 2);
    assert_eq!(closed.unwrap().end_ns, S + reads as u64, "the last read");
    assert_eq!(registry.epoch(), 2);
    let next: Vec<u64> = (0..ledgers.len())
        .flat_map(|index| starts(&registry, index))
        .collect();
    let before: Vec<u64> = (1..=cells as u64).map(|read| S + read).collect();
    assert_eq!(next, before);
}

/// Readings that go back inside a close: a window ends no earlier than the
/// reading before its swap and starts no earlier than its last start, and
/// neither bound of one cell reaches the next, which uses the raw reading.
#[test]
fn a_clock_that_goes_back_inside_a_close_keeps_each_window_ordered() {
    const T0: u64 = 10 * S;
    // Before the first swap, after each of the five, and the last.
    let readings = [
        12 * S,
        11 * S,
        11 * S + 5,
        3,
        11 * S + 7,
        11 * S + 7,
        11 * S + 7,
    ];
    let ends = [12 * S, 11 * S + 5, 11 * S + 5, 11 * S + 7, 11 * S + 7];
    let next = [12 * S, 11 * S, 11 * S + 5, T0, 11 * S + 7];
    for (cell, &end_ns) in ends.iter().enumerate() {
        let registry = registry(T0);
        let ledger = registry.register(1).unwrap();
        let mut publisher = Private::default();
        // The only spend: the worst window is this cell's.
        publisher.charge(&ledger, cell, 1, 1).unwrap();
        let mut clock = readings.into_iter();
        let (closed, assessed) = close_with(&registry, 11 * S, || clock.next().unwrap());
        assert_eq!(clock.next(), None);
        assert_eq!(closed.unwrap().end_ns, 12 * S, "the latest of all");
        assert_eq!(
            only(&assessed).worst,
            Window {
                cell,
                start_ns: T0,
                end_ns,
                spend_ns: 1,
            }
        );
        assert_eq!(starts(&registry, 0), next);
    }
}

/// With no ledger the one reading still ends the epoch, and a ledger
/// registered afterwards starts there.
#[test]
fn an_epoch_without_ledgers_ends_at_the_clock_not_the_due_reading() {
    let registry = registry(0);
    let mut reads = 0;
    let (closed, _) = close_with(&registry, S, || {
        reads += 1;
        3 * S
    });
    assert_eq!(reads, 1);
    assert_eq!(closed.unwrap().length_ns, 3 * S);
    assert_eq!(registry.open(), (2, 3 * S));
    let _ledger = registry.register(1).unwrap();
    let worst = only(&close(&registry, 4 * S).1).worst;
    assert_eq!((worst.start_ns, worst.end_ns), (3 * S, 4 * S));
}

/// An injected clock behind the due reading: the window is as short as
/// measured, not raised to the nominal one, and the next starts at the same
/// reading, not at the epoch's end.
#[test]
fn a_window_shorter_than_nominal_is_assessed_as_measured() {
    let registry = registry(10 * S);
    let ledger = registry.register(1).unwrap();
    let mut publisher = Private::default();
    // 2% of five full seconds, but more than 2% of 5 ns less.
    publisher.charge(&ledger, 0, 1, FIVE).unwrap();
    let (closed, assessed) = close_with(&registry, 11 * S, || 11 * S - 5);
    let closed = closed.unwrap();
    assert_eq!((closed.end_ns, closed.length_ns), (11 * S, S));
    let one = only(&assessed);
    assert_eq!(one.worst.length_ns(), S - 5);
    assert!(one.judged.over);
    let two = only(&close(&registry, 12 * S).1);
    assert_eq!(
        (two.worst.start_ns, two.worst.length_ns()),
        (11 * S - 5, S + 5)
    );
}

/// A clock that stalled at, or went back before, a window's start: the
/// window is empty. Observed alone its share is without limit if anything
/// was spent in it. The budget has the other four windows' length for it.
/// The time is in the next window.
#[test]
fn an_empty_window_adds_its_spend_and_no_length() {
    let cases = [(1, false), (4 * LIMIT, false), (4 * LIMIT + 1, true)];
    for (reading, (spend, crossed)) in [10 * S, 3]
        .into_iter()
        .flat_map(|reading| cases.map(|case| (reading, case)))
    {
        let registry = registry(10 * S);
        let spent = registry.register(1).unwrap();
        let _idle = registry.register(2).unwrap();
        let mut publisher = Private::default();
        publisher.charge(&spent, 0, 1, spend).unwrap();
        let (closed, assessed) = close_with(&registry, 11 * S, || reading);
        assert_eq!(closed.unwrap().end_ns, 11 * S, "never before the due one");
        let (spent, idle) = (of(&assessed, 1), of(&assessed, 2));
        assert_eq!((spent.worst.length_ns(), idle.worst.length_ns()), (0, 0));
        assert_eq!((spent.judged.over, spent.share_ppm), (crossed, u64::MAX));
        assert_eq!(spent.judged.share.length_ns, u128::from(4 * S));
        assert_eq!((idle.judged.over, idle.share_ppm), (false, 0));
        let next = of(&close(&registry, 12 * S).1, 1).worst;
        assert_eq!((next.start_ns, next.length_ns()), (10 * S, 2 * S));
    }
}

#[test]
fn the_worst_window_is_chosen_exactly() {
    let window = |spend_ns, length_ns| Window {
        cell: 0,
        start_ns: 0,
        end_ns: length_ns,
        spend_ns,
    };
    // Each strictly heavier than the one before it.
    let ascending = [
        window(0, 0),
        window(1, u64::MAX),
        // Adjacent shares no rounded figure tells apart.
        window(u64::MAX - 2, u64::MAX - 1),
        window(u64::MAX - 1, u64::MAX),
        // Equal shares: the larger spend.
        window(1, 1),
        window(u64::MAX, u64::MAX),
        window(u64::MAX, 1),
        window(1, 0),
        window(u64::MAX, 0),
    ];
    for (i, a) in ascending.iter().enumerate() {
        for (j, b) in ascending.iter().enumerate() {
            assert_eq!(a.heavier(b), i > j, "{a:?} against {b:?}");
        }
    }
    // No spend is equal over any window: the first cell is kept.
    assert!(!window(0, 5).heavier(&window(0, 0)));
    assert!(!window(0, 0).heavier(&window(0, 5)));
}

/// A clock stalled inside a close holds the registry's lock: the closed
/// epochs' report is taken all the same, without the one being closed.
#[test]
fn the_report_is_taken_while_the_clock_stalls_in_a_close() {
    let registry = Arc::new(registry(0));
    let ledger = registry.register(1).unwrap();
    let mut publisher = Private::default();
    publisher.charge(&ledger, 0, 1, 18 * MS).unwrap();
    close(&registry, S);
    publisher.charge(&ledger, 0, 2, 19 * MS).unwrap();

    let mut taken = None;
    close_with(&registry, 2 * S, || {
        if taken.is_none() {
            assert!(registry.state.try_lock().is_err(), "the close holds it");
            let (sender, receiver) = std::sync::mpsc::channel();
            let reporter = Arc::clone(&registry);
            thread::spawn(move || sender.send(reporter.take_report()));
            // Bounded: a take that waited for the lock fails below.
            taken = Some(receiver.recv_timeout(std::time::Duration::from_secs(10)));
        }
        2 * S
    });
    let report = taken.unwrap().expect("the take waited for the close");
    assert_eq!((report.peak_ns, report.epochs), (18 * MS, 1));
    let report = registry.take_report();
    assert_eq!((report.peak_ns, report.epochs), (19 * MS, 1));
}

// ---- reporting ----

#[test]
fn the_report_takes_closed_epochs_only_and_maxima_from_any() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    let mut publisher = Private::default();
    assert_eq!(registry.take_report(), Report::default());
    // Epoch 1: 1 s, 18 ms: 18 000 ppm.
    publisher.charge(&ledger, 0, 1, 18 * MS).unwrap();
    close(&registry, S);
    // Epoch 2: 2 s (late), 30 ms: the larger peak, the smaller share.
    publisher.charge(&ledger, 0, 2, 30 * MS).unwrap();
    close(&registry, 3 * S);
    // Open epoch 3: excluded.
    publisher.charge(&ledger, 0, 3, 90 * MS).unwrap();
    assert_eq!(
        registry.take_report(),
        Report {
            peak_ns: 30 * MS,
            share_ppm: 18_000,
            epochs: 2,
        }
    );
    // Taken once.
    assert_eq!(registry.take_report(), Report::default());
    close(&registry, 4 * S);
    assert_eq!(
        registry.take_report(),
        Report {
            peak_ns: 90 * MS,
            share_ppm: 90_000,
            epochs: 1,
        }
    );
}

/// The report is taken without the registry's lock: with that lock held
/// (as by a registration or a close stalled inside it at shutdown), a take
/// returns the closed epochs' report at once, whole, and exactly once.
#[test]
fn the_report_is_taken_while_the_registry_lock_is_held() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    let mut publisher = Private::default();
    publisher.charge(&ledger, 0, 1, 18 * MS).unwrap();
    close(&registry, S);
    publisher.charge(&ledger, 0, 2, 30 * MS).unwrap();
    close(&registry, 3 * S);

    let held = lock(&registry.state);
    let (sender, receiver) = std::sync::mpsc::channel();
    let taken = thread::scope(|scope| {
        scope.spawn(|| {
            let first = registry.take_report();
            let second = registry.take_report();
            let _ = sender.send((first, second));
        });
        // Bounded: a take that waited for the lock fails here instead of
        // hanging the test (the lock is released below either way).
        let taken = receiver.recv_timeout(std::time::Duration::from_secs(10));
        drop(held);
        taken
    });
    let (first, second) = taken.expect("the take waited for the registry's lock");
    assert_eq!(
        first,
        Report {
            peak_ns: 30 * MS,
            share_ppm: 18_000,
            epochs: 2,
        }
    );
    assert_eq!(second, Report::default(), "taken once");
}

/// Takes between closes: each closed epoch is in exactly one report, with
/// the maxima and count of exactly the epochs closed since the last take.
#[test]
fn each_closed_epoch_is_in_exactly_one_report() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    let mut publisher = Private::default();
    publisher.charge(&ledger, 0, 1, 40 * MS).unwrap();
    close(&registry, S);
    assert_eq!(
        registry.take_report(),
        Report {
            peak_ns: 40 * MS,
            share_ppm: 40_000,
            epochs: 1,
        }
    );
    // Two epochs, both smaller than the one already taken.
    publisher.charge(&ledger, 0, 2, 5 * MS).unwrap();
    close(&registry, 2 * S);
    publisher.charge(&ledger, 0, 3, 7 * MS).unwrap();
    close(&registry, 3 * S);
    assert_eq!(
        registry.take_report(),
        Report {
            peak_ns: 7 * MS,
            share_ppm: 7_000,
            epochs: 2,
        }
    );
    assert_eq!(registry.take_report(), Report::default());
    // A close that is not due adds nothing.
    assert!(close(&registry, 3 * S + 1).0.is_none());
    assert_eq!(registry.take_report(), Report::default());
}

#[cfg(feature = "dev-context-only-utils")]
#[test]
fn the_open_epoch_can_be_observed_without_closing_it() {
    let registry = registry(0);
    let ledger = registry.register(6).unwrap();
    let mut publisher = Private::default();
    publisher.charge(&ledger, 0, 1, 12 * MS).unwrap();
    let mut seen = Vec::new();
    registry.observe_open(S / 2, |generation, epoch, peak, length| {
        seen.push((generation, epoch, peak, length));
    });
    assert_eq!(seen, vec![(6, 1, 12 * MS, S / 2)]);
    assert_eq!(registry.epoch(), 1);
    assert_eq!(registry.take_report(), Report::default());
    assert_eq!(only(&close(&registry, S).1).peak_ns, 12 * MS);
}

// ---- every interleaving of a close with charges on one cell ----

/// A publisher of the model: its script of charges, where it is in the
/// current one, and the receipts so far `(entry, epoch, amount, cumulative,
/// wrote)`.
#[derive(Clone, Debug)]
struct Actor {
    script: Vec<u64>,
    next: usize,
    phase: Progress,
    private: Private,
    landed: Vec<(u64, u64, u64, u64, bool)>,
}

#[derive(Clone, Copy, Debug)]
enum Progress {
    /// Reads the published epoch.
    Entry,
    /// Loads the cell.
    Load { entry: u64 },
    /// Tries to install what `plan` says for `current`.
    Cas { entry: u64, current: u128 },
}

#[derive(Clone, Debug)]
struct World {
    /// The cell's value.
    cell: u128,
    /// The published epoch.
    published: u64,
    actors: Vec<Actor>,
    /// Service steps taken: even ones swap, odd ones publish.
    service: usize,
    service_steps: usize,
    /// What each swap captured, by epoch.
    captured: Vec<(u64, u64)>,
}

const GENERATION: u64 = 7;

/// Runs one atomic step of `actor` with the cell's real operations.
fn step_actor(world: &mut World, index: usize) {
    let published = world.published;
    let cell = Cell(AtomicU128::new(world.cell));
    let actor = &mut world.actors[index];
    let amount = actor.script[actor.next];
    match actor.phase {
        Progress::Entry => actor.phase = Progress::Load { entry: published },
        Progress::Load { entry } => {
            let current = cell.0.load(Relaxed);
            actor.phase = Progress::Cas { entry, current };
        }
        Progress::Cas { entry, current } => {
            let (epoch, cumulative, raise) = plan(actor.private, GENERATION, current, amount);
            if let Some(raised) = raise
                && let Err(actual) = cell.0.compare_exchange(current, raised, Relaxed, Relaxed)
            {
                actor.phase = Progress::Cas {
                    entry,
                    current: actual,
                };
                return;
            }
            actor.private = Private {
                generation: GENERATION,
                epoch,
                spend: cumulative,
            };
            actor
                .landed
                .push((entry, epoch, amount, cumulative, raise.is_some()));
            actor.next += 1;
            actor.phase = Progress::Entry;
        }
    }
    world.cell = cell.0.load(Relaxed);
}

/// One service step: a swap of the cell (all of a close's swaps precede its
/// publication), then the publication.
fn step_service(world: &mut World) {
    let closing = world.published;
    if world.service.is_multiple_of(2) {
        let cell = Cell(AtomicU128::new(world.cell));
        let (spend, stray) = rotate(&cell, closing, closing + 1);
        assert!(!stray);
        world.captured.push((closing, spend));
        world.cell = cell.0.load(Relaxed);
    } else {
        world.published = closing + 1;
    }
    world.service += 1;
}

#[derive(Default)]
struct Coverage {
    outcomes: u64,
    carried: u64,
    skipped: u64,
    retried: u64,
}

fn check(world: &World, coverage: &mut Coverage) {
    // The service closes the last open epoch.
    let mut world = world.clone();
    let last = world.published;
    let cell = Cell(AtomicU128::new(world.cell));
    let (spend, stray) = rotate(&cell, last, last + 1);
    assert!(!stray);
    world.captured.push((last, spend));
    let mut sums: BTreeMap<(usize, u64), u64> = BTreeMap::new();
    for (index, actor) in world.actors.iter().enumerate() {
        assert_eq!(
            actor.landed.len(),
            actor.script.len(),
            "each charge lands once"
        );
        for (entry, epoch, amount, cumulative, wrote) in &actor.landed {
            assert!(epoch >= entry, "never before its entry: {actor:?}");
            coverage.carried += u64::from(epoch > entry);
            coverage.skipped += u64::from(!wrote);
            let sum = sums.entry((index, *epoch)).or_default();
            *sum += amount;
            assert_eq!(*cumulative, *sum, "its own running sum: {actor:?}");
        }
    }
    for (epoch, captured) in &world.captured {
        let expected = (0..world.actors.len())
            .map(|index| sums.get(&(index, *epoch)).copied().unwrap_or(0))
            .max()
            .unwrap_or(0);
        assert_eq!(
            *captured, expected,
            "epoch {epoch}: the largest publisher's spend, exactly; {world:?}"
        );
    }
    // Every landing epoch was captured.
    for (_, epoch) in sums.keys() {
        assert!(world.captured.iter().any(|(closed, _)| closed == epoch));
    }
    coverage.outcomes += 1;
}

fn explore(world: &World, coverage: &mut Coverage) {
    let mut progressed = false;
    for index in 0..world.actors.len() {
        let actor = &world.actors[index];
        if actor.next < actor.script.len() {
            progressed = true;
            let mut next = world.clone();
            let retry = matches!(actor.phase, Progress::Cas { .. });
            step_actor(&mut next, index);
            if retry && matches!(next.actors[index].phase, Progress::Cas { .. }) {
                coverage.retried += 1;
            }
            explore(&next, coverage);
        }
    }
    if world.service < world.service_steps {
        progressed = true;
        let mut next = world.clone();
        step_service(&mut next);
        explore(&next, coverage);
    }
    if !progressed {
        check(world, coverage);
    }
}

fn world(scripts: &[&[u64]], closes: usize, private: Private) -> World {
    World {
        cell: pack(1, 0),
        published: 1,
        actors: scripts
            .iter()
            .map(|script| Actor {
                script: script.to_vec(),
                next: 0,
                phase: Progress::Entry,
                private,
                landed: Vec::new(),
            })
            .collect(),
        service: 0,
        service_steps: 2 * closes,
        captured: Vec::new(),
    }
}

/// Every interleaving of each atomic step of two publishers sharing one
/// cell (the overflow slot, or one slot's successive occupants) with a
/// close's swap and its publication: each charge lands exactly once, never
/// before its entry epoch, and each swap captures exactly the largest
/// publisher's spend in its epoch. The model runs the production `plan`
/// and `rotate` on a real cell, one operation per step (sequentially
/// consistent; weaker orders are argued in the module docs).
#[test]
fn every_interleaving_of_charges_and_closes_counts_each_charge_once() {
    for (scripts, closes) in [
        (&[&[3u64, 4][..], &[5][..]][..], 2),
        (&[&[3, 4][..], &[5, 1][..]][..], 1),
        (&[&[2][..], &[2][..], &[2][..]][..], 1),
    ] {
        let mut coverage = Coverage::default();
        explore(&world(scripts, closes, Private::default()), &mut coverage);
        assert!(coverage.outcomes > 1_000, "{}", coverage.outcomes);
        assert!(coverage.carried > 0, "a carry is among them");
        assert!(coverage.skipped > 0, "a covered charge is among them");
        assert!(coverage.retried > 0, "a failed exchange is among them");
    }
    // A publisher whose running sum is of an epoch the cell has left.
    let stale = Private {
        generation: GENERATION,
        epoch: 0,
        spend: 50,
    };
    let mut coverage = Coverage::default();
    explore(&world(&[&[3, 4][..], &[5][..]], 1, stale), &mut coverage);
    assert!(coverage.outcomes > 1_000);
}

// ---- a suspicion and its check ----

/// The whole course of a suspicion, twice: the close that raises it, one
/// window that is not judged, five that are judged without anything from
/// before, and sampling again without anything from those.
#[test]
fn a_suspicion_is_checked_over_five_windows_and_forgotten() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    assert_eq!(ledger.last_judged(), LastJudged::default());
    let mut publisher = Private::default();
    // Never over in a window or five, once the suspicion's own is gone.
    let steady = LIMIT;
    for cycle in 0..3 {
        let first = 1 + 7 * cycle;
        for epoch in first..first + 7 {
            let spend = if epoch == first { FIVE + 1 } else { steady };
            publisher.charge(&ledger, 0, epoch, spend).unwrap();
            let one = only(&close(&registry, epoch * S).1);
            let window = epoch - first;
            let expected = match window {
                0 => Phase::Sampled,
                1 => Phase::Pending,
                _ => Phase::Exact { last: window == 6 },
            };
            assert_eq!(one.phase, expected, "epoch {epoch}");
            assert_eq!(one.suspected, window == 0, "epoch {epoch}");
            assert!(!one.crossed && !one.first_crossing, "epoch {epoch}");
            // A suspicion never moves a range that is pending or active.
            assert_eq!(ledger.exact_from.load(Relaxed), first + 2);
            let judged = match window {
                0 => FIVE + 1,
                1 => 0,
                counted => (counted - 1) * steady,
            };
            assert_eq!(one.judged.share.spend_ns, u128::from(judged));
            let last = LastJudged {
                share_ppm: if window == 1 {
                    SHARE
                } else {
                    one.judged.share_ppm
                },
                exact: window >= 2,
            };
            assert_eq!(ledger.last_judged(), last, "epoch {epoch}");
        }
    }
    assert_eq!(ledger.crossed_epoch.load(Relaxed), 0);
    // No history after the last: the next five are the first five.
    for window in 1..=5 {
        let epoch = 21 + window;
        publisher.charge(&ledger, 0, epoch, steady).unwrap();
        let one = only(&close(&registry, epoch * S).1);
        assert_eq!(one.phase, Phase::Sampled);
        assert_eq!(one.judged.share.spend_ns, u128::from(window * steady));
        assert_eq!(one.judged.share.length_ns, u128::from(5 * S));
    }
}

/// Over the limit in every window: suspected once, crossed first in the
/// first exactly timed one, and never suspected again.
#[test]
fn a_ledger_crosses_first_once_and_is_not_suspected_again() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    let mut publisher = Private::default();
    for epoch in 1..=20 {
        publisher.charge(&ledger, 0, epoch, FIVE + 1).unwrap();
        let one = only(&close(&registry, epoch * S).1);
        assert_eq!(one.suspected, epoch == 1, "epoch {epoch}");
        assert_eq!(one.crossed, (3..=7).contains(&epoch), "epoch {epoch}");
        assert_eq!(one.first_crossing, epoch == 3, "epoch {epoch}");
        assert_eq!(one.judged.over, epoch != 2, "epoch {epoch}");
    }
    assert_eq!(ledger.crossed_epoch.load(Relaxed), 3);
    assert_eq!(ledger.exact_from.load(Relaxed), 3);
}

/// A late service: the windows of the check count at their own lengths, the
/// ones before it at the nominal one, however long those were.
#[test]
fn the_check_counts_its_own_lengths_and_nominal_ones() {
    let registry = registry(0);
    let ledger = registry.register(1).unwrap();
    let mut publisher = Private::default();
    publisher.charge(&ledger, 0, 1, S).unwrap();
    // 10 s, 20 s, then two windows of 3 s and 1 s.
    for (now, length) in [(10, 14), (30, 0), (33, 7), (34, 7)] {
        let one = only(&close(&registry, now * S).1);
        assert_eq!(one.judged.share.length_ns, u128::from(length * S));
    }
}

/// Where two epochs ahead there is none, nothing is suspected.
#[test]
fn the_end_of_the_epoch_numbers_is_never_armed() {
    for (start, armed) in [(u64::MAX - 2, true), (u64::MAX - 1, false)] {
        let registry = Registry::starting_at(start, SLOTS, S, SHARE, 0).unwrap();
        let ledger = registry.register(1).unwrap();
        let mut publisher = Private::default();
        publisher.charge(&ledger, 0, start, FIVE + 1).unwrap();
        let one = only(&close(&registry, S).1);
        assert!(one.judged.over);
        assert_eq!(one.suspected, armed);
        let from = if armed { u64::MAX } else { 0 };
        assert_eq!(ledger.exact_from.load(Relaxed), from);
    }
}

#[test]
fn the_last_judged_share_is_one_word() {
    let word = JudgedWord(AtomicU64::new(0));
    for (share_ppm, kept) in [(0, 0), (19_999, 19_999), (u64::MAX, u64::MAX / 2)] {
        for exact in [false, true] {
            word.store(LastJudged { share_ppm, exact });
            let expected = LastJudged {
                share_ppm: kept,
                exact,
            };
            assert_eq!(word.load(), expected);
        }
    }
    // No tap reads the line it is on.
    assert_eq!(align_of::<JudgedWord>(), 128);
}

// ---- which calls reach an exactly timed window, exhaustively ----

/// The charge of a call admitted as sampled; a timed one's is 1.
const WEIGHTED: u64 = 1 << 32;
/// Calls of a sampled phase that are timed (64 in production); the last of
/// them is admitted as sampled already, as there.
const TIMED: usize = 2;

/// A publisher with the windowed sampler, or one that times every call.
#[derive(Clone, Debug)]
struct Caller {
    calls: usize,
    sampler: bool,
    /// The sampler's: the epoch of the sampled phase, or 0 for the cold
    /// step, and the timed calls used in it.
    window: u64,
    used: usize,
    step: Step,
    private: Private,
    /// `(entry, epoch, ingress, amount, counted)`.
    landed: Vec<(u64, u64, Ingress, u64, u64)>,
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Entry,
    Load {
        entry: u64,
        ingress: Ingress,
        amount: u64,
    },
    Exchange {
        entry: u64,
        ingress: Ingress,
        amount: u64,
        current: u128,
    },
}

#[derive(Clone, Debug)]
struct Check {
    cell: u128,
    published: u64,
    callers: Vec<Caller>,
    service: usize,
    service_steps: usize,
    captured: Vec<(u64, u64)>,
}

/// One atomic step of a caller, by the production rules: the cold entry step
/// of the sampler, and `plan` where its running sum is in the cell's epoch
/// (the steady charge), otherwise `land`.
fn step_caller(world: &mut Check, ledger: &Ledger, index: usize) {
    let published = world.published;
    let cell = Cell(AtomicU128::new(world.cell));
    let caller = &mut world.callers[index];
    match caller.step {
        Step::Entry => {
            let mut ingress = Ingress::Timed;
            let mut amount = 1;
            if caller.sampler {
                if caller.window != published {
                    let exact = caller.private.enters_exactly(ledger, published);
                    caller.window = if exact { 0 } else { published };
                    caller.used = 0;
                }
                if caller.used < TIMED {
                    caller.used += 1;
                } else {
                    amount = WEIGHTED;
                }
                if caller.window != 0 && caller.used == TIMED {
                    ingress = Ingress::Sampled;
                }
            }
            assert!(amount == 1 || ingress == Ingress::Sampled);
            caller.step = Step::Load {
                entry: published,
                ingress,
                amount,
            };
        }
        Step::Load {
            entry,
            ingress,
            amount,
        } => {
            let current = cell.0.load(Relaxed);
            caller.step = Step::Exchange {
                entry,
                ingress,
                amount,
                current,
            };
        }
        Step::Exchange {
            entry,
            ingress,
            amount,
            current,
        } => {
            let steady = caller.private.generation == GENERATION
                && caller.private.epoch == unpack(current).0;
            let landing = if steady {
                let (epoch, cumulative, raise) = plan(caller.private, GENERATION, current, amount);
                Landing {
                    exact: false,
                    counted: amount,
                    epoch,
                    cumulative,
                    raise,
                }
            } else {
                land(caller.private, false, ledger, current, amount, ingress)
            };
            if let Some(raised) = landing.raise
                && let Err(actual) = cell.0.compare_exchange(current, raised, Relaxed, Relaxed)
            {
                caller.step = Step::Exchange {
                    entry,
                    ingress,
                    amount,
                    current: actual,
                };
                return;
            }
            caller.private = Private {
                generation: GENERATION,
                epoch: landing.epoch,
                spend: landing.cumulative,
            };
            if landing.exact {
                caller.window = 0;
            }
            caller
                .landed
                .push((entry, landing.epoch, ingress, amount, landing.counted));
            caller.calls -= 1;
            caller.step = Step::Entry;
        }
    }
    world.cell = cell.0.load(Relaxed);
}

/// Every outcome of `world`; returns how many, and how many had a weighted
/// call land in an exactly timed epoch, counted as nothing.
fn explore_check(world: &Check, ledger: &Ledger) -> (u64, u64) {
    let mut found = (0, 0);
    let mut add = |(outcomes, left_out): (u64, u64)| {
        found.0 += outcomes;
        found.1 += left_out;
    };
    let mut progressed = false;
    for index in 0..world.callers.len() {
        if world.callers[index].calls > 0 {
            progressed = true;
            let mut next = world.clone();
            step_caller(&mut next, ledger, index);
            add(explore_check(&next, ledger));
        }
    }
    if world.service < world.service_steps {
        progressed = true;
        let mut next = world.clone();
        let closing = next.published;
        if next.service.is_multiple_of(2) {
            let cell = Cell(AtomicU128::new(next.cell));
            let (spend, _) = rotate(&cell, closing, closing + 1);
            next.captured.push((closing, spend));
            next.cell = cell.0.load(Relaxed);
        } else {
            next.published = closing + 1;
        }
        next.service += 1;
        add(explore_check(&next, ledger));
    }
    if progressed {
        return found;
    }
    let mut captured = world.captured.clone();
    captured.push(unpack(world.cell));
    let mut left_out = false;
    for caller in &world.callers {
        for &(entry, epoch, ingress, amount, counted) in &caller.landed {
            let exact = ledger.times_exactly(epoch);
            let expected = if exact && ingress == Ingress::Sampled {
                left_out |= amount == WEIGHTED;
                0
            } else {
                amount
            };
            assert_eq!(counted, expected, "{caller:?}");
            // Nobody who entered an exactly timed epoch is sampled there.
            assert!(!ledger.times_exactly(entry) || ingress == Ingress::Timed);
        }
    }
    for (epoch, spend) in captured {
        let sum = |caller: &Caller| -> u64 {
            let landed = caller.landed.iter().filter(|call| call.1 == epoch);
            landed.map(|call| call.4).sum()
        };
        let largest = world.callers.iter().map(sum).max().unwrap_or(0);
        assert_eq!(spend, largest, "epoch {epoch}: {world:?}");
        assert!(!ledger.times_exactly(epoch) || spend < WEIGHTED);
    }
    (1, u64::from(left_out))
}

/// Every interleaving of the entries, loads and exchanges of sampled calls
/// and a timed one with the swaps and publications around the first and
/// around the last exactly timed epoch: no weighted charge is ever in such
/// an epoch, every charge is counted in full in the others, and every call
/// that began in an exactly timed epoch is timed.
#[test]
fn every_interleaving_keeps_weighted_charges_out_of_the_check() {
    let caller = |calls, sampler, used| Caller {
        calls,
        sampler,
        window: if used > 0 { 10 } else { 0 },
        used,
        step: Step::Entry,
        private: Private::default(),
        landed: Vec::new(),
    };
    // The open epoch is 10: the one before the range, or its last.
    for (from, entered) in [(11, TIMED), (6, 0)] {
        for (callers, closes) in [
            (vec![caller(5, true, entered)], 3),
            (vec![caller(4, true, 0)], 4),
            (vec![caller(2, true, entered), caller(1, false, 0)], 2),
            (vec![caller(2, true, entered), caller(1, true, entered)], 2),
        ] {
            let registry = registry(0);
            let ledger = registry.register(GENERATION).unwrap();
            ledger.exact_from.store(from, Relaxed);
            let world = Check {
                cell: pack(10, 0),
                published: 10,
                callers,
                service: 0,
                service_steps: 2 * closes,
                captured: Vec::new(),
            };
            let (outcomes, left_out) = explore_check(&world, &ledger);
            assert!(outcomes > 1_000, "{outcomes}");
            assert_eq!(left_out > 0, from == 11, "{outcomes} {left_out}");
        }
    }
}

// ---- threads ----

/// Publishers on their own slots and two sharing the overflow slot charge
/// while the service closes as fast as it can. Every receipt's running sum
/// is its publisher's own, and every epoch's assessed peak is exactly the
/// largest single publisher's spend landed in it.
#[test]
fn closes_under_concurrent_charges_capture_every_publisher_exactly() {
    const CHARGES: usize = 20_000;
    let registry = Arc::new(Registry::new(proof(), 2, S, SHARE, 0).unwrap());
    let ledger = registry.register(1).unwrap();
    let slots = [0usize, 1, OVERFLOW, OVERFLOW];
    let start = Arc::new(Barrier::new(slots.len() + 1));
    let done = Arc::new(AtomicBool::new(false));
    let service = {
        let (registry, start, done) =
            (Arc::clone(&registry), Arc::clone(&start), Arc::clone(&done));
        thread::spawn(move || {
            start.wait();
            let mut peaks = BTreeMap::new();
            let mut now = 0;
            loop {
                let finished = done.load(SeqCst);
                now += S;
                let (closed, assessed) = close(&registry, now);
                let closed = closed.unwrap();
                assert_eq!(closed.length_ns, S);
                assert!(
                    peaks
                        .insert(closed.epoch, only(&assessed).peak_ns)
                        .is_none()
                );
                if finished {
                    return peaks;
                }
                thread::yield_now();
            }
        })
    };
    let publishers: Vec<_> = slots
        .iter()
        .enumerate()
        .map(|(index, &slot)| {
            let (registry, ledger, start) = (
                Arc::clone(&registry),
                Arc::clone(&ledger),
                Arc::clone(&start),
            );
            thread::spawn(move || {
                let mut seed = 0x9E37_79B9_7F4A_7C15u64 ^ (index as u64 + 1);
                let mut publisher = Private::default();
                let mut receipts = Vec::with_capacity(CHARGES);
                start.wait();
                for _ in 0..CHARGES {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    let entry = registry.epoch();
                    let amount = 1 + seed % 1_000;
                    receipts.push(publisher.charge(&ledger, slot, entry, amount).unwrap());
                }
                receipts
            })
        })
        .collect();
    let receipts: Vec<Vec<Receipt>> = publishers
        .into_iter()
        .map(|publisher| publisher.join().unwrap())
        .collect();
    done.store(true, SeqCst);
    let peaks = service.join().unwrap();
    assert_eq!(registry.stray_cells(), 0);
    let mut sums: BTreeMap<(usize, u64), u64> = BTreeMap::new();
    for (index, receipts) in receipts.iter().enumerate() {
        let mut last_epoch = 0;
        for receipt in receipts {
            assert!(receipt.epoch >= receipt.entry_epoch);
            assert!(
                receipt.epoch >= last_epoch,
                "a thread's epochs never go back"
            );
            last_epoch = receipt.epoch;
            let sum = sums.entry((index, receipt.epoch)).or_default();
            *sum += receipt.amount;
            assert_eq!(receipt.cumulative, *sum);
        }
    }
    // Epochs are consecutive from 1, each assessed once.
    assert_eq!(peaks.keys().next(), Some(&1));
    assert_eq!(peaks.keys().next_back(), Some(&(peaks.len() as u64)));
    for (epoch, peak) in &peaks {
        let expected = (0..slots.len())
            .map(|index| sums.get(&(index, *epoch)).copied().unwrap_or(0))
            .max()
            .unwrap_or(0);
        assert_eq!(*peak, expected, "epoch {epoch}");
    }
    for (_, epoch) in sums.keys() {
        assert!(peaks.contains_key(epoch), "epoch {epoch} was assessed");
    }
}
