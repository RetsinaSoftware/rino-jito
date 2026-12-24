//! `tx_commit_plan_fallback_calls` (design 26.4): one process-wide count,
//! never reset, carried across host replacement, and exported as an
//! absolute total by the one common emitter, in the periodic datapoint and
//! in the final one alike.
//!
//! A binary of its own: the count is process-wide, so a test here is the
//! only thing in its process that adds to it, and nothing elsewhere can be
//! disturbed by it. One test function, so nothing runs beside it.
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
    mev_host::{Host, Publisher},
    std::{
        sync::{Arc, atomic::Ordering::Relaxed, mpsc},
        thread,
    },
};

const SAMPLED: u8 = Publisher::TX_TAP_SAMPLED;
const PERIOD_NS: u64 = 1_000_000_000;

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

fn total(host: &Host) -> u64 {
    host.status().totals.tx_commit_plan_fallback_calls
}

/// `count` attached commit calls beyond the one-pass plan, each deciding
/// twice (only the first decision counts), and one call within the plan,
/// which does not count.
fn calls(publisher: &mut Publisher, count: u64) {
    for call in 0..count {
        let mut tap = publisher.sampled_tx_tap::<SAMPLED>().expect("attached");
        let matching = call % 2;
        assert_eq!(tap.decide_oversized(matching, 1).is_some(), matching == 1);
        assert_eq!(tap.decide_oversized(1, 0), None);
    }
    let mut tap = publisher.sampled_tx_tap::<SAMPLED>().expect("attached");
    assert!(tap.decide(1, 0).is_some());
}

#[test]
fn the_fallback_total_is_absolute_in_every_datapoint_and_outlives_its_host() {
    const N: u64 = 5;
    assert_eq!(
        total(&Host::new(config(&TestDir::new())).unwrap()),
        0,
        "nothing in this process has counted yet"
    );

    // The first host: N calls, a periodic datapoint, then the final one.
    let dir = TestDir::new();
    let mut config_a = config(&dir);
    config_a.timing.metrics_period_ns = PERIOD_NS;
    let clock = manual_clock(&mut config_a);
    let first = start(config_a);
    first.capture_feed_samples();
    let mut publisher = first.publisher();
    // Not attached: no tap, no count.
    assert!(publisher.sampled_tx_tap::<SAMPLED>().is_none());
    let runner = attach(&first, &dir.socket());
    calls(&mut publisher, N);
    assert_eq!(total(&first), N);

    clock.fetch_add(PERIOD_NS, Relaxed);
    wait_until("the periodic datapoint", || {
        !first.feed_samples().is_empty()
    });
    let periodic = first.feed_samples();
    assert_eq!(periodic.len(), 1, "{periodic:?}");
    assert_eq!(periodic[0].tx_commit_plan_fallback_calls_total, N as i64);
    drop(publisher);
    shutdown(&first);
    let samples = first.feed_samples();
    assert_eq!(samples.len(), 2, "{samples:?}");
    assert_eq!(
        samples[1].tx_commit_plan_fallback_calls_total, N as i64,
        "the final datapoint carries the total, not what is new since the periodic one"
    );
    drop(runner);

    // Its replacement in the same process continues from N.
    let dir = TestDir::new();
    let second = start(config(&dir));
    second.capture_feed_samples();
    assert_eq!(total(&second), N, "carried across host replacement");
    let runner = attach(&second, &dir.socket());
    let mut publisher = second.publisher();
    calls(&mut publisher, 1);
    drop(publisher);
    assert_eq!(total(&second), N + 1);
    // Process-wide: the stopped host reads it as well.
    assert_eq!(total(&first), N + 1);
    shutdown(&second);
    let samples = second.feed_samples();
    assert_eq!(samples.len(), 1, "the final datapoint only: {samples:?}");
    assert_eq!(
        samples[0].tx_commit_plan_fallback_calls_total,
        (N + 1) as i64
    );
    drop(runner);
}
