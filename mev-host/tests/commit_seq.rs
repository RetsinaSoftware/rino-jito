//! The promise about `commit_seq` that a module can rely on: from the
//! watermark of `SUBSCRIPTION_ACTIVE` on, each number is in a record or
//! counted in a `LOSS` (design 5.6). Here for every way in which a record
//! can be lost after its number was reserved, on each route of the
//! validator's hooks, as a runner sees it. Calls of an earlier session are
//! in `session_change.rs`, and records over the maximum are a fault of the
//! caller ([`Tap::reserve_seq`](mev_host::Tap::reserve_seq)).
#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use {
    common::*,
    mev_api::{
        access::Load64,
        layout::{RING_EVENTS, RING_STANDALONE_STORES},
        ring::{KIND_PAD, ProducerError},
        shm::RunnerRing,
        wire::{
            DirectError, FeedRecord, KIND_ACCOUNT_WRITE, KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT,
            TxCommitDirectError, WireError,
        },
    },
    mev_host::{Host, Publish, Publisher, StandaloneOutcome},
    std::sync::Arc,
};

/// What happens to a record whose offer the ring accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    Published,
    /// The encoder gives up, or the wire refuses a value.
    Refused,
    /// The body is longer than what was offered.
    TooLong,
    /// The ring fails while the body is written.
    StoreError,
    /// The ring refuses the commit.
    CommitRefused,
}

const FATES: [Fate; 5] = [
    Fate::Published,
    Fate::Refused,
    Fate::TooLong,
    Fate::StoreError,
    Fate::CommitRefused,
];

/// How a validator hook publishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    /// `Tap`: the commit call on a host with the stock budget.
    Tap,
    /// `TxTap`: the commit call on a host with service windows.
    Windowed,
    /// `TxTap`, a commit call of more transactions than its plan holds.
    WindowedStaged,
    /// `StandaloneBatch`: a store outside a transaction, on ring 2.
    Standalone,
}

const ROUTES: [Route; 4] = [
    Route::Tap,
    Route::Windowed,
    Route::WindowedStaged,
    Route::Standalone,
];

/// A body that says its number where a record has it.
fn body(number: u64, len: usize) -> Vec<u8> {
    let mut body = vec![0x5A; len];
    body[24..32].copy_from_slice(&number.to_le_bytes());
    body
}

/// What a module is told of a number with this outcome: `None` when it has
/// the record, else the `LOSS` it is counted in. An outcome that is new has
/// to find its place here.
fn told(outcome: Publish) -> Option<&'static str> {
    match outcome {
        Publish::Published { .. } => None,
        Publish::RingFull | Publish::Cancelled | Publish::Failed => Some("ring"),
        Publish::NoRing => Some("no ring"),
        Publish::Stale => panic!("the number of an earlier session"),
        Publish::TooLarge => panic!("a record over the maximum"),
    }
}

/// One call of `route`: a block of numbers and one offer of `len` bytes for
/// each of `fates`. Returns the outcomes.
fn call(publisher: &mut Publisher, route: Route, len: usize, fates: &[Fate]) -> Vec<Publish> {
    let count = fates.len() as u64;
    let slice = |fate: Fate, number: u64, out: &mut [u8]| match fate {
        Fate::Published | Fate::CommitRefused => {
            out.copy_from_slice(&body(number, len));
            Some(len)
        }
        Fate::Refused => None,
        Fate::TooLong | Fate::StoreError => Some(len + 1),
    };
    match route {
        Route::Tap => {
            let mut tap = publisher.tap().unwrap();
            let first = tap.reserve_seq(count);
            (first..)
                .zip(fates)
                .map(|(number, fate)| {
                    let kind = match fate {
                        Fate::CommitRefused => KIND_PAD,
                        _ => KIND_TX_COMMIT,
                    };
                    tap.publish(kind, len, |out, _| slice(*fate, number, out))
                })
                .collect()
        }
        Route::Windowed => {
            let mut tap = publisher
                .sampled_tx_tap::<{ Publisher::TX_TAP_WINDOWED }>()
                .unwrap();
            let first = tap.decide(count, 0).unwrap();
            (first..)
                .zip(fates)
                .map(|(number, fate)| {
                    tap.publish(len, |_, _, record, _| {
                        let ring = TxCommitDirectError::Ring;
                        match fate {
                            Fate::Published => record.append(&body(number, len)).map_err(ring),
                            Fate::Refused => Err(TxCommitDirectError::Body(WireError::Flags)),
                            Fate::TooLong => record.append(&body(number, len + 16)).map_err(ring),
                            Fate::StoreError => Err(ring(ProducerError::Backing)),
                            Fate::CommitRefused => {
                                Err(TxCommitDirectError::Inconsistent(WireError::Length))
                            }
                        }
                    })
                })
                .collect()
        }
        Route::WindowedStaged => {
            let mut tap = publisher
                .sampled_tx_tap::<{ Publisher::TX_TAP_WINDOWED }>()
                .unwrap();
            let first = tap.decide_oversized(count, 0).unwrap();
            (first..)
                .zip(fates)
                .map(|(number, fate)| {
                    let fate = match fate {
                        // This route has no kind to choose.
                        Fate::CommitRefused => Fate::TooLong,
                        fate => *fate,
                    };
                    tap.publish_staged_cleared(len, |_, out, _| slice(fate, number, out))
                })
                .collect()
        }
        Route::Standalone => {
            let mut outcomes = Vec::new();
            let outcome = publisher.standalone().unwrap().publish(count, |batch| {
                for (number, fate) in (batch.first_seq()..).zip(fates) {
                    let kind = match fate {
                        Fate::CommitRefused => KIND_PAD,
                        _ => KIND_ACCOUNT_WRITE,
                    };
                    outcomes.push(batch.publish(kind, len, |record, _| {
                        let len = match fate {
                            Fate::Refused => return Err(DirectError::Wire(WireError::Flags)),
                            Fate::StoreError => {
                                return Err(DirectError::Ring(ProducerError::Backing));
                            }
                            Fate::TooLong => len + 16,
                            Fate::Published | Fate::CommitRefused => len,
                        };
                        record.append(&body(number, len)).map_err(DirectError::Ring)
                    }));
                }
            });
            assert!(matches!(outcome, StandaloneOutcome::Locked { .. }));
            outcomes
        }
    }
}

/// A module's account of the numbers of one ring that nothing else publishes
/// to: each number is in a record, or the `LOSS` that stands in its place
/// counts it.
struct Account {
    ring: RunnerRing,
    next: u64,
    records: u64,
    lost: u64,
    open: u64,
}

impl Account {
    fn new(ring: RunnerRing, watermark: u64) -> Self {
        Self {
            ring,
            next: watermark,
            records: 0,
            lost: 0,
            open: 0,
        }
    }

    fn read(&mut self) {
        for item in drain(&mut self.ring) {
            match item {
                Item::Record { payload, .. } => {
                    let number = u64::from_le_bytes(payload[24..32].try_into().unwrap());
                    assert_eq!(
                        number,
                        self.next + self.open,
                        "what the loss before it says"
                    );
                    (self.next, self.open) = (number + 1, 0);
                    self.records += 1;
                }
                Item::Loss { lost } => {
                    self.open += lost;
                    self.lost += lost;
                }
            }
        }
    }
}

/// A host with its runner subscribed; `windows` as the route needs it. The
/// watermark is what `SUBSCRIPTION_ACTIVE` says.
fn rig(route: Route) -> (TestDir, Arc<Host>, Runner, u64) {
    let dir = TestDir::new();
    let mut config = config(&dir);
    manual_clock(&mut config);
    let host = match route {
        Route::Tap | Route::Standalone => start(config),
        Route::Windowed | Route::WindowedStaged => {
            let host = Host::new_with_service_windows(config).unwrap();
            host.start_service().unwrap();
            host.start_accepting().unwrap();
            host
        }
    };
    let mut runner = attach(&host, &dir.socket());
    let mut events = runner.ring(RING_EVENTS);
    runner.subscribe(1, 0, &[[1; 32]]);
    let payload = wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
    let Ok(FeedRecord::SubscriptionActive(active)) =
        FeedRecord::parse_exact(KIND_SUBSCRIPTION_ACTIVE, &payload)
    else {
        panic!("{payload:?}");
    };
    (dir, host, runner, active.prefix.commit_seq)
}

/// After an accepted offer, and on a full ring: in each order of two, at
/// the start, in the middle and at the end of a call.
#[test]
fn a_number_whose_record_is_lost_is_counted_where_it_would_be() {
    for route in ROUTES {
        let (_dir, host, runner, watermark) = rig(route);
        let mut publisher = host.publisher();
        let ring_id = match route {
            Route::Standalone => RING_STANDALONE_STORES,
            _ => POOL_RING,
        };
        let mut account = Account::new(runner.ring(ring_id), watermark);
        let (mut records, mut lost) = (0, 0);
        let mut count = |outcomes: Vec<Publish>| {
            for outcome in outcomes {
                match told(outcome) {
                    None => records += 1,
                    Some("ring") => lost += 1,
                    Some(other) => panic!("{other}"),
                }
            }
        };
        for first in FATES {
            for second in FATES {
                let outcomes = call(&mut publisher, route, 64, &[first, second]);
                for (fate, outcome) in [first, second].iter().zip(&outcomes) {
                    let published = matches!(outcome, Publish::Published { .. });
                    assert_eq!(published, *fate == Fate::Published, "{route:?} {fate:?}");
                }
                count(outcomes);
                // Read in the middle of a run of losses, and behind one.
                if second != Fate::TooLong {
                    account.read();
                }
            }
        }
        // Full: nothing is read until the ring has refused some.
        let body = 2_000;
        for _ in 0..3 {
            let mut full = 0;
            while full < 3 {
                let outcomes = call(&mut publisher, route, body, &[Fate::Published; 2]);
                full += outcomes
                    .iter()
                    .filter(|outcome| **outcome == Publish::RingFull)
                    .count();
                count(outcomes);
            }
            // A short one that still fits, and then fails.
            count(call(&mut publisher, route, 64, &[Fate::Refused]));
            account.read();
            count(call(&mut publisher, route, 64, &[Fate::Published]));
            account.read();
        }
        assert_eq!(publisher.ring_id().is_some(), ring_id == POOL_RING);
        assert_eq!(
            (account.records, account.lost),
            (records, lost),
            "{route:?}"
        );
        assert_eq!(account.open, 0, "{route:?}");
        assert_eq!(account.next, watermark + records + lost, "{route:?}");
        assert!(lost > 20, "{route:?}");
        // No other number was given out.
        let next = host.publisher().tap().unwrap().reserve_seq(1);
        assert_eq!(next, account.next, "{route:?}");
        drop(publisher);
        host.shutdown();
    }
}

/// A call that finds every pool ring taken: its numbers are in no ring's
/// `LOSS` but in the count the runner makes the one without a ring from.
#[test]
fn a_number_without_a_ring_is_counted_as_one() {
    for route in [Route::Tap, Route::Windowed, Route::WindowedStaged] {
        let (_dir, host, runner, watermark) = rig(route);
        let mut owners = [host.publisher(), host.publisher()];
        for owner in &mut owners {
            let outcomes = call(owner, route, 64, &[Fate::Published]);
            assert!(matches!(outcomes[0], Publish::Published { .. }));
        }
        let mut late = host.publisher();
        let outcomes = call(&mut late, route, 64, &FATES);
        assert_eq!(outcomes, [Publish::NoRing; 5], "{route:?}");
        assert!(
            outcomes
                .iter()
                .all(|outcome| told(*outcome) == Some("no ring"))
        );
        wait_until("the count the runner reads", || {
            runner.control.dropped_no_ring.load_seq_cst() == 5
        });
        let next = late.tap().unwrap().reserve_seq(1);
        assert_eq!(next, watermark + 2 + 5, "{route:?}");
        drop((owners, late));
        host.shutdown();
    }
}

/// A store that does not get ring 2's lock takes no number: the `LOSS` for
/// it counts records, and there is no hole.
#[test]
fn a_store_that_misses_the_lock_takes_no_number() {
    let (_dir, host, runner, watermark) = rig(Route::Standalone);
    let mut publisher = host.publisher();
    let held = host.hold_standalone_ring();
    let outcome = publisher
        .standalone()
        .unwrap()
        .publish(3, |_| panic!("published without the lock"));
    assert_eq!(outcome, StandaloneOutcome::Contended);
    drop(held);
    let mut account = Account::new(runner.ring(RING_STANDALONE_STORES), watermark);
    let outcomes = call(&mut publisher, Route::Standalone, 64, &[Fate::Published]);
    assert!(matches!(outcomes[0], Publish::Published { .. }));
    account.read();
    assert_eq!((account.next, account.records), (watermark + 1, 1));
    assert_eq!(account.lost, 0);
    drop(publisher);
    host.shutdown();
}
