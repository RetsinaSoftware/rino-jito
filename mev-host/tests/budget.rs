//! The per-thread tap-share budget, the only budget detach on the feed path,
//! and the 160-byte record floor every admitted host carries (design 21.3),
//! through the real control socket and a real runner. The exact boundaries
//! (equality, splitting at window boundaries, generations) are unit tests of
//! `quota`, `config` and `host`; these check the wiring with real threads.
//!
//! A thread is judged over its last five windows, when a later tap of its own
//! closes one (design 26.5.2): each thread here taps again in a later window.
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
        layout::{Limits, RING_EVENTS, RING_STANDALONE_STORES, RING_STATUS},
        wire::{
            BankStatus, FeedRecord, KIND_ACCOUNT_WRITE, KIND_BANK_STATUS, KIND_SUBSCRIPTION_ACTIVE,
            KIND_TX_COMMIT,
        },
    },
    mev_host::{
        Host, HostConfig, HostError, MIN_FEED_RECORD_BYTES, Publish, Publisher, StandaloneOutcome,
        StatusSource, monotonic_ns,
    },
    std::{sync::Arc, thread, time::Duration},
};

const SECOND: u64 = 1_000_000_000;
/// Well under the 2% (100 ms) of five one-second windows, even with
/// scheduling delays; two of them together are over it.
const HEALTHY: Duration = Duration::from_millis(60);
/// Over 2% of five windows, also if a window boundary splits it in two.
const EXPENSIVE: Duration = Duration::from_millis(150);
/// Index of `detach_budget` in the detach counters.
const DETACH_BUDGET: usize = 5;

/// A 2% budget over one-second windows, with `slots` statistics slots.
fn budget_config(dir: &TestDir, slots: usize) -> HostConfig {
    let mut config = config(dir);
    config.timing.tap_share_window_ns = SECOND;
    config.timing.tap_share_ppm = 20_000;
    config.stat_slots = slots;
    config
}

fn record_cap(dir: &TestDir, max_record_bytes: u32) -> HostConfig {
    let mut config = config(dir);
    config.limits = Limits {
        max_record_bytes,
        ..limits()
    };
    config
}

/// Waits for the next window of the budget.
fn next_window() {
    let current = monotonic_ns() / SECOND;
    wait_until("the next window", || monotonic_ns() / SECOND > current);
}

/// One tap on a thread of its own, held for `held`, and a short one in a
/// later window, at which the first is judged. Returns whether the thread
/// had a statistics slot of its own.
fn tap_for(host: &Arc<Host>, held: Duration) -> bool {
    let mut publisher = host.publisher();
    let own = publisher.has_own_stats();
    {
        let _tap = publisher.tap().expect("a live session");
        thread::sleep(held);
    }
    next_window();
    // `None` if the first tap itself closed a window over the share.
    drop(publisher.tap());
    own
}

fn assert_still_attached(host: &Host, runner: &mut Runner) {
    assert!(runner.quiet_for(Duration::from_millis(50)));
    assert!(host.is_active());
    assert_budget_ends(host, 0);
    assert_eq!(host.status().totals.last_tap_share_detach_ppm, 0);
}

/// One budget end, its measured share kept: above the 2% allowed.
fn assert_ended_for_its_tap_share(host: &Host) {
    assert_budget_ends(host, 1);
    let ppm = host.status().totals.last_tap_share_detach_ppm;
    assert!(ppm >= 20_000, "{ppm}");
}

/// `ends` budget ends so far, every one for the tap share.
fn assert_budget_ends(host: &Host, ends: u64) {
    let totals = host.status().totals;
    assert_eq!(
        [
            totals.detaches[DETACH_BUDGET],
            totals.detach_budget_tap_share,
            totals.detach_budget_wake_limits,
            totals.detach_budget_subscription_keys,
        ],
        [ends, ends, 0, 0]
    );
}

#[test]
fn successive_healthy_threads_in_one_slot_are_not_summed() {
    let dir = TestDir::new();
    let host = start(budget_config(&dir, 1));
    let mut runner = attach(&host, &dir.socket());
    for _ in 0..2 {
        let host = Arc::clone(&host);
        // Each thread takes the one slot after the previous one released it.
        let own = thread::spawn(move || tap_for(&host, HEALTHY))
            .join()
            .unwrap();
        assert!(own);
    }
    // The slot counted both threads: more than 2% of five seconds in all.
    assert!(host.status().totals.tap_ns >= 120_000_000);
    assert_still_attached(&host, &mut runner);
    host.shutdown();
}

#[test]
fn two_healthy_overflow_threads_are_not_summed() {
    let dir = TestDir::new();
    let host = start(budget_config(&dir, 1));
    let mut runner = attach(&host, &dir.socket());
    // The only slot is held: both workers share the overflow slot.
    let holder = host.publisher();
    assert!(holder.has_own_stats());
    let workers: Vec<_> = (0..2)
        .map(|_| {
            let host = Arc::clone(&host);
            thread::spawn(move || tap_for(&host, HEALTHY))
        })
        .collect();
    for worker in workers {
        assert!(!worker.join().unwrap());
    }
    assert!(host.status().totals.tap_ns >= 120_000_000);
    assert_still_attached(&host, &mut runner);
    drop(holder);
    host.shutdown();
}

#[test]
fn an_over_budget_overflow_thread_is_detached() {
    let dir = TestDir::new();
    let host = start(budget_config(&dir, 1));
    let mut runner = attach(&host, &dir.socket());
    let holder = host.publisher();
    let worker = {
        let host = Arc::clone(&host);
        thread::spawn(move || tap_for(&host, EXPENSIVE))
    };
    assert!(!worker.join().unwrap(), "an overflow publisher");
    assert_eq!(runner.detach_reason(), Some(DetachReason::Budget));
    wait_until("detach", || !host.is_active());
    assert_ended_for_its_tap_share(&host);
    assert_eq!(host.status().totals.dropped_ring_full, 0);
    drop(holder);
    host.shutdown();
}

#[test]
fn an_over_budget_thread_with_its_own_slot_is_detached() {
    let dir = TestDir::new();
    let host = start(budget_config(&dir, 4));
    let mut runner = attach(&host, &dir.socket());
    assert!(tap_for(&host, EXPENSIVE));
    assert_eq!(runner.detach_reason(), Some(DetachReason::Budget));
    wait_until("detach", || !host.is_active());
    assert_ended_for_its_tap_share(&host);
    host.shutdown();
}

/// The sampled `TX_COMMIT` tap of a stock host: of a block of 64 calls one
/// is charged, at weight 64, and 2 ms of it are over the share: 128 ms of
/// five seconds. It ends with its window, which closes it.
#[test]
fn an_over_budget_sampled_tap_is_detached() {
    let dir = TestDir::new();
    let host = start(budget_config(&dir, 4));
    let mut runner = attach(&host, &dir.socket());
    let mut publisher = host.publisher();
    Publisher::set_tx_counting_clock(10 * SECOND - 2_000_000, 2_000_000);
    for _ in 0..64 {
        // `None` once the host has detached the session.
        let Some(mut tap) = publisher.sampled_tx_tap::<{ Publisher::TX_TAP_COUNTED }>() else {
            break;
        };
        assert_eq!(tap.decide(0, 1), None);
    }
    assert_eq!(runner.detach_reason(), Some(DetachReason::Budget));
    wait_until("detach", || !host.is_active());
    assert_ended_for_its_tap_share(&host);
    assert_eq!(host.status().totals.last_tap_share_detach_ppm, 25_600);
    drop(publisher);
    host.shutdown();
}

/// A tap that pinned generation 1 and crosses the budget after generation 2
/// is live requests a detach of generation 1 only: generation 2 stays.
#[test]
fn a_stale_generation_crossing_never_detaches_its_successor() {
    let dir = TestDir::new();
    let host = start(budget_config(&dir, 4));
    let mut first = attach(&host, &dir.socket());
    let mut publisher = host.publisher();
    let tap = publisher.tap().unwrap();
    assert_eq!(tap.generation(), 1);
    let mut second = attach(&host, &dir.socket());
    assert_eq!(second.generation, 2);
    assert_eq!(first.detach_reason(), Some(DetachReason::Replaced));
    // Longer than a window: it closes one itself, and those it closes hold
    // at least `EXPENSIVE` of it.
    thread::sleep(Duration::from_secs(1) + EXPENSIVE);
    drop(tap);
    assert_still_attached(&host, &mut second);
    assert_eq!(host.status().generation, 2);
    drop(publisher);
    host.shutdown();
}

/// The public construction refuses a record cap below the 160-byte floor
/// before creating a region or a socket; 160 is admitted.
#[test]
fn a_record_cap_below_the_floor_is_refused_at_construction() {
    let dir = TestDir::new();
    let refused = Host::new(record_cap(&dir, MIN_FEED_RECORD_BYTES - 1));
    assert!(matches!(refused, Err(HostError::Config(_))));
    assert!(!dir.socket().exists());
    let host = start(record_cap(&dir, MIN_FEED_RECORD_BYTES));
    assert_eq!(host.max_feed_body(), 144);
    host.shutdown();
}

struct FixedStatus;

impl StatusSource for FixedStatus {
    fn bank_status(&self) -> Option<BankStatus> {
        Some(BankStatus::ZERO)
    }
}

/// At the smallest admitted cap (160) every fixed record reaches the
/// runner over the real control path: `BANK_STATUS` on ring 0,
/// `SUBSCRIPTION_ACTIVE` on ring 3, a typed data-less `ACCOUNT_WRITE` on
/// ring 2 (120 exact bytes, 144 in the ring: the reader's payload is 128,
/// the last 8 zero padding) and the typed 144-byte `TX_COMMIT` floor
/// summary on a pool ring, both encoded with the WP1 encoders and parsed
/// back by the consumer. An oversize offer is the ordinary `TooLarge`. No
/// loss is counted and the session stays.
#[test]
fn every_fixed_record_reaches_the_runner_at_the_floor_cap() {
    use mev_api::wire::{
        ACCT_DATA_TRUNCATED, AccountWrite, AccountWriteRecord, FeedPrefix, Framing,
        TX_BODY_OMITTED, TX_WRITES_TRUNCATED, TxCommit, TxCommitEncoder, TxCommitView,
        encode_account_write_direct, record_len,
    };
    let prefix = FeedPrefix {
        publish_ns: 0,
        slot: 7,
        bank_id: 9,
        commit_seq: 11,
    };
    let account = AccountWrite {
        pubkey: [5; 32],
        owner: [6; 32],
        lamports: 1_000,
        data_len: 300,
        acct_flags: ACCT_DATA_TRUNCATED,
        ..AccountWrite::ZERO
    };
    let summary = TxCommit {
        prefix: FeedPrefix {
            commit_seq: 12,
            ..prefix
        },
        signature: [8; 64],
        fee: 5_000,
        compute_units: 150,
        tx_index: 3,
        ..TxCommit::ZERO
    };
    let dir = TestDir::new();
    let host = start(record_cap(&dir, MIN_FEED_RECORD_BYTES));
    let mut runner = attach(&host, &dir.socket());
    let mut ring0 = runner.ring(RING_STATUS);
    let mut ring2 = runner.ring(RING_STANDALONE_STORES);
    let mut events = runner.ring(RING_EVENTS);

    host.set_status_source(Some(Arc::new(FixedStatus)));
    let status = wait_record(&mut ring0, KIND_BANK_STATUS);
    assert_eq!(status.len(), BankStatus::SIZE);
    runner.subscribe(1, 0, &[[5; 32]]);
    let active = wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
    assert!(matches!(
        FeedRecord::parse_exact(KIND_SUBSCRIPTION_ACTIVE, &active),
        Ok(FeedRecord::SubscriptionActive(_))
    ));

    let mut publisher = host.publisher();
    let standalone = publisher.standalone().unwrap();
    let exact = FeedPrefix::SIZE + AccountWrite::SIZE;
    assert_eq!(exact, 120);
    let outcome = standalone.publish(1, |batch| {
        assert_eq!(batch.max_body(), 144);
        let published = batch.publish(KIND_ACCOUNT_WRITE, exact, |record, _| {
            encode_account_write_direct(record, &prefix, &account, &[]).map(|_| ())
        });
        assert!(
            matches!(published, Publish::Published { .. }),
            "{published:?}"
        );
    });
    assert!(matches!(outcome, StandaloneOutcome::Locked { .. }));
    let payload = wait_record(&mut ring2, KIND_ACCOUNT_WRITE);
    // The ring record: the 16-byte header and the payload as read.
    let physical = record_len(exact).unwrap() as usize;
    assert_eq!(physical, 144);
    assert_eq!(payload.len(), physical - 16);
    assert!(
        payload[exact..].iter().all(|byte| *byte == 0),
        "zero padding"
    );
    let record = AccountWriteRecord::parse(&payload[..exact], Framing::Exact).unwrap();
    assert_eq!(record.prefix, prefix);
    assert_eq!(record.write.fixed.pubkey, account.pubkey);
    assert_eq!(record.write.fixed.owner, account.owner);
    assert_eq!(record.write.fixed.lamports, account.lamports);
    assert_eq!(record.write.fixed.data_len, 300);
    assert_eq!(record.write.fixed.copied_len, 0);
    assert_eq!(record.write.fixed.acct_flags, ACCT_DATA_TRUNCATED);
    assert!(record.write.data().is_empty());
    assert!(matches!(
        FeedRecord::parse_exact(KIND_ACCOUNT_WRITE, &payload),
        Ok(FeedRecord::AccountWrite(_))
    ));
    {
        let mut tap = publisher.tap().unwrap();
        let max_body = tap.max_body();
        assert_eq!(max_body, 144);
        let oversize = tap.publish(KIND_TX_COMMIT, max_body + 1, |_, _| Some(max_body + 1));
        assert_eq!(oversize, Publish::TooLarge);
        let published = tap.publish(KIND_TX_COMMIT, TxCommit::SIZE, |out, _| {
            let mut encoder = TxCommitEncoder::new(out, &summary).ok()?;
            encoder.mark_writes_truncated();
            encoder.finish().ok()
        });
        assert!(
            matches!(published, Publish::Published { .. }),
            "{published:?}"
        );
    }
    let mut ring = runner.ring(publisher.ring_id().unwrap());
    let payload = wait_record(&mut ring, KIND_TX_COMMIT);
    assert_eq!(record_len(TxCommit::SIZE), Some(160));
    assert_eq!(payload.len(), TxCommit::SIZE);
    let floor = TxCommitView::parse(&payload, Framing::Exact).unwrap();
    assert_eq!(floor.fixed.prefix, summary.prefix);
    assert_eq!(floor.fixed.signature, summary.signature);
    assert_eq!(
        (
            floor.fixed.fee,
            floor.fixed.compute_units,
            floor.fixed.tx_index
        ),
        (5_000, 150, 3)
    );
    assert_eq!(floor.fixed.tx_flags, TX_WRITES_TRUNCATED | TX_BODY_OMITTED);
    assert_eq!((floor.fixed.num_writes, floor.fixed.body_len), (0, 0));
    assert!(floor.body().is_none());
    assert_eq!(floor.writes().count(), 0);

    assert_still_attached(&host, &mut runner);
    let totals = host.status().totals;
    assert_eq!(totals.dropped_ring_full, 0);
    assert_eq!(totals.dropped_no_ring, 0);
    assert_eq!(totals.stale, 0);
    assert_eq!(totals.detaches.iter().sum::<u64>(), 0);
    drop(publisher);
    host.shutdown();
}
