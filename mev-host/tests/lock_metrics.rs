//! The lock fields of design 25.2 in the `mev-feed` datapoints, on the real
//! service threads: the try-lock misses and the holds above 1 µs of a
//! period are that period's, the hold maxima are the period's own, and the
//! host's totals keep the lifetime values.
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
    mev_api::wire::{BankEventKind, DirectError, KIND_ACCOUNT_WRITE},
    mev_host::{EventOutcome, Publish, StandaloneOutcome},
    std::sync::atomic::Ordering::Relaxed,
};

/// Position of ring 2 held by a validator thread in a sample's hold
/// arrays, then ring 2 by a service thread, ring 3 by a validator thread
/// and ring 3 by a service thread.
const RING_2_VALIDATOR: usize = 0;
const RING_2_SERVICE: usize = 1;
const RING_3_VALIDATOR: usize = 2;
const RING_3_SERVICE: usize = 3;

/// One period with three missed accounts on ring 2, one missed event on
/// ring 3 and one hold of each lock by a validator thread, then shutdown.
/// The periodic datapoint carries the misses and the holds; the final one
/// carries none, and a hold maximum of zero, while the totals still hold
/// the lifetime maxima. The status clock is moved one period forward once,
/// so the two datapoints are the only ones.
#[test]
fn the_feed_datapoints_carry_the_lock_fields_of_their_interval() {
    const PERIOD_NS: u64 = 1_000_000_000;
    const BODY: usize = 64;
    let dir = TestDir::new();
    let mut config = config(&dir);
    config.timing.metrics_period_ns = PERIOD_NS;
    let clock = manual_clock(&mut config);
    let host = start(config);
    host.capture_feed_samples();
    let runner = attach(&host, &dir.socket());
    let mut publisher = host.publisher();

    let hold = host.hold_standalone_ring();
    // Noted as too large for a match index (design 25.5): counted although
    // its lock is then missed.
    let post = publisher.standalone().unwrap().after_store();
    post.note_match_index_overflow();
    let outcome = post.publish(3, |_| panic!("published while contended"));
    assert_eq!(outcome, StandaloneOutcome::Contended);
    drop(hold);
    let hold = host.hold_events_ring();
    let outcome = publisher.bank_event(BankEventKind::Frozen, 10, 11, 9, 8);
    assert_eq!(outcome, EventOutcome::Contended);
    drop(hold);

    let outcome = publisher.standalone().unwrap().publish(1, |batch| {
        let record = batch.publish(KIND_ACCOUNT_WRITE, BODY, |record, _| {
            record.append_zeros(BODY).map_err(DirectError::Ring)
        });
        assert!(matches!(record, Publish::Published { .. }), "{record:?}");
    });
    assert!(matches!(outcome, StandaloneOutcome::Locked { .. }));
    let outcome = publisher.bank_event(BankEventKind::Frozen, 10, 11, 9, 8);
    assert!(matches!(outcome, EventOutcome::Published { .. }));
    drop(publisher);

    clock.fetch_add(PERIOD_NS, Relaxed);
    wait_until("the periodic datapoint", || !host.feed_samples().is_empty());
    let periodic = host.feed_samples()[0].clone();
    let totals = host.status().totals;
    assert_eq!(
        (
            periodic.ring2_try_lock_misses,
            periodic.ring3_try_lock_misses
        ),
        (3, 1)
    );
    assert_eq!(
        (totals.ring2_try_lock_misses, totals.ring3_try_lock_misses),
        (3, 1)
    );
    assert_eq!(totals.events_contention, 4);
    assert_eq!(
        (
            periodic.ring2_match_index_overflow_stores,
            totals.ring2_match_index_overflow_stores
        ),
        (1, 1),
        "one store, whatever it matched"
    );
    // The first interval's maxima are the lifetime's so far.
    assert!(periodic.hold_max_ns[RING_2_VALIDATOR] > 0, "{periodic:?}");
    assert!(periodic.hold_max_ns[RING_3_VALIDATOR] > 0, "{periodic:?}");
    assert_eq!(
        periodic.hold_max_ns.map(|max_ns| max_ns as u64),
        [
            totals.ring2_validator_hold_max_ns,
            totals.ring2_service_hold_max_ns,
            totals.ring3_validator_hold_max_ns,
            totals.ring3_service_hold_max_ns,
        ]
    );
    assert_eq!(
        periodic.hold_over_1us.map(|count| count as u64),
        [
            totals.ring2_validator_hold_over_1us,
            totals.ring2_service_hold_over_1us,
            totals.ring3_validator_hold_over_1us,
            totals.ring3_service_hold_over_1us,
        ]
    );
    // Nothing subscribed and no service thread takes ring 2's lock.
    assert_eq!(
        (
            periodic.hold_max_ns[RING_2_SERVICE],
            periodic.hold_over_1us[RING_2_SERVICE],
            periodic.hold_max_ns[RING_3_SERVICE],
        ),
        (0, 0, 0)
    );
    // The denominators (design 25.4): one hold of each lock by a validator
    // thread, none for the two tries that missed, none by the service.
    assert_eq!(periodic.hold_count, [1, 0, 1, 0], "{periodic:?}");
    assert_eq!(
        [
            totals.ring2_validator_hold_count,
            totals.ring2_service_hold_count,
            totals.ring3_validator_hold_count,
            totals.ring3_service_hold_count,
        ],
        [1, 0, 1, 0]
    );

    host.shutdown();
    let samples = host.feed_samples();
    assert_eq!(samples.len(), 2, "{samples:?}");
    assert_eq!(samples[0], periodic);
    let last = &samples[1];
    assert_eq!(
        (last.ring2_try_lock_misses, last.ring3_try_lock_misses),
        (0, 0)
    );
    assert_eq!(last.hold_max_ns, [0; 4], "nothing was held in it");
    assert_eq!(last.hold_over_1us, [0; 4]);
    assert_eq!(last.hold_count, [0; 4]);
    assert_eq!(last.ring2_match_index_overflow_stores, 0);
    // The lifetime values are untouched by the intervals taken.
    let after = host.status().totals;
    assert_eq!(after.ring2_match_index_overflow_stores, 1);
    assert_eq!(
        (
            after.ring2_validator_hold_count,
            after.ring3_validator_hold_count
        ),
        (1, 1)
    );
    assert_eq!(
        (
            after.ring2_validator_hold_max_ns,
            after.ring3_validator_hold_max_ns,
            after.ring2_try_lock_misses,
            after.ring3_try_lock_misses,
        ),
        (
            totals.ring2_validator_hold_max_ns,
            totals.ring3_validator_hold_max_ns,
            3,
            1,
        )
    );
    drop(runner);
}
