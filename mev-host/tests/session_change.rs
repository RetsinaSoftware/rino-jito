//! A new session gets its `SUBSCRIPTION_ACTIVE` only once no publisher uses
//! an earlier one any more, so that every `commit_seq` of a call that began
//! on an earlier session is below the watermark (design 5.5).
#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

mod common;

use {
    common::{
        Item, POOL_RING, Runner, TestDir, attach, config, drain, start, wait_record, wait_until,
    },
    mev_api::{
        layout::{RING_EVENTS, RING_STANDALONE_STORES},
        shm::RunnerRing,
        wire::{
            BankEventKind, DirectError, FeedPrefix, FeedRecord, KIND_ACCOUNT_WRITE,
            KIND_BANK_EVENT, KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT,
        },
    },
    mev_host::{
        EventOutcome, Host, Publish, Publisher, StandaloneBatch, StandaloneOutcome, Tap,
        monotonic_ns,
    },
    std::{
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicU64, Ordering::SeqCst},
        },
        thread,
        time::{Duration, Instant},
    },
};

/// Longer than an activation that nothing holds up takes by far.
const QUIET: Duration = Duration::from_millis(60);

struct Fixture {
    host: Arc<Host>,
    runners: Vec<Runner>,
    dir: TestDir,
}

/// What a runner gets on ring 3.
struct Events(RunnerRing);

impl Events {
    /// Nothing held up, so the test would see one by then.
    fn assert_not_active(&mut self) {
        thread::sleep(QUIET);
        let active = drain(&mut self.0).into_iter().any(|item| {
            matches!(
                item,
                Item::Record {
                    kind: KIND_SUBSCRIPTION_ACTIVE,
                    ..
                }
            )
        });
        assert!(!active, "active while an earlier session is in use");
    }

    fn active(&mut self) -> FeedPrefix {
        let payload = wait_record(&mut self.0, KIND_SUBSCRIPTION_ACTIVE);
        match FeedRecord::parse_exact(KIND_SUBSCRIPTION_ACTIVE, &payload) {
            Ok(FeedRecord::SubscriptionActive(active)) => active.prefix,
            other => panic!("{other:?}"),
        }
    }

    fn watermark(&mut self) -> u64 {
        self.active().commit_seq
    }
}

impl Fixture {
    fn new() -> Self {
        let dir = TestDir::new();
        let host = start(config(&dir));
        let mut fixture = Self {
            host,
            runners: Vec::new(),
            dir,
        };
        fixture.attach();
        fixture
    }

    fn attach(&mut self) {
        self.runners.push(attach(&self.host, &self.dir.socket()));
    }

    /// Ends the session, as the one before a reload does.
    fn detach(&mut self) {
        self.runners.last_mut().unwrap().goodbye();
        wait_until("the detach", || !self.host.status().attached);
    }

    fn subscribe(&mut self) -> Events {
        let runner = self.runners.last_mut().unwrap();
        let events = Events(runner.ring(RING_EVENTS));
        runner.subscribe(1, 0, &[[1; 32]]);
        events
    }

    /// The next call, on the new session: its number is at the watermark or
    /// above, and the new runner gets its record.
    fn assert_next_is_delivered(&self, publisher: &mut Publisher, watermark: u64) {
        let (number, outcome) = commit(&mut publisher.tap().unwrap());
        assert!(number >= watermark, "{number} {watermark}");
        assert!(matches!(outcome, Publish::Published { .. }), "{outcome:?}");
        let mut ring = self
            .runners
            .last()
            .unwrap()
            .ring(publisher.ring_id().unwrap());
        // A ring that had an owner before can hold its records still.
        let number = number.to_le_bytes();
        while wait_record(&mut ring, KIND_TX_COMMIT).get(24..32) != Some(&number[..]) {}
    }
}

/// One record that carries its number.
fn commit(tap: &mut Tap<'_>) -> (u64, Publish) {
    let number = tap.reserve_seq(1);
    let outcome = tap.publish(KIND_TX_COMMIT, 64, |body, _| {
        body.get_mut(24..32)?.copy_from_slice(&number.to_le_bytes());
        Some(body.len())
    });
    (number, outcome)
}

fn store(batch: &mut StandaloneBatch<'_>) -> Publish {
    batch.publish(KIND_ACCOUNT_WRITE, 64, |record, _| {
        record.append_zeros(64).map_err(DirectError::Ring)
    })
}

/// A commit call that is still in its tap while its session is replaced or
/// detached and the next one subscribes.
#[test]
fn a_call_of_an_earlier_session_is_below_the_watermark() {
    for (detached, owns_a_ring) in [(false, true), (true, true), (false, false), (true, false)] {
        let mut fixture = Fixture::new();
        let mut publisher = fixture.host.publisher();
        if owns_a_ring {
            commit(&mut publisher.tap().unwrap());
        }
        let mut tap = publisher.tap().unwrap();
        if detached {
            fixture.detach();
        }
        fixture.attach();
        let mut events = fixture.subscribe();
        events.assert_not_active();
        if !owns_a_ring {
            // A thread of the new session had the ring that the old call
            // will claim.
            let mut other = fixture.host.publisher();
            commit(&mut other.tap().unwrap());
            assert_eq!(other.ring_id(), Some(POOL_RING));
        }
        let calls: Vec<_> = (0..3).map(|_| commit(&mut tap)).collect();
        for (_, outcome) in &calls {
            if owns_a_ring {
                assert!(matches!(outcome, Publish::Published { .. }), "{outcome:?}");
            } else {
                assert_eq!(*outcome, Publish::Stale);
            }
        }
        events.assert_not_active();
        drop(tap);
        let watermark = events.watermark();
        for (number, _) in calls {
            assert!(number < watermark, "{number} {watermark}");
        }
        fixture.assert_next_is_delivered(&mut publisher, watermark);
        drop(publisher);
        fixture.host.shutdown();
    }
}

/// The time of `SUBSCRIPTION_ACTIVE` is read after the change of the
/// session. So a bank whose creation was published to the earlier session,
/// and which the new runner hears nothing of, is older than it, however long
/// a call held the earlier session: a module can tell by the times that it
/// does not know all of that bank.
#[test]
fn a_bank_of_an_earlier_session_is_older_than_the_activation() {
    for detached in [false, true] {
        let mut fixture = Fixture::new();
        let mut publisher = fixture.host.publisher();
        let mut replay = fixture.host.publisher();
        let outcome = replay.bank_event(BankEventKind::Created, 7, 70, 6, 60);
        assert!(matches!(outcome, EventOutcome::Published { .. }));
        let mut earlier = fixture.runners.last().unwrap().ring(RING_EVENTS);
        let payload = wait_record(&mut earlier, KIND_BANK_EVENT);
        let Ok(FeedRecord::BankEvent(created)) = FeedRecord::parse_exact(KIND_BANK_EVENT, &payload)
        else {
            panic!("{payload:?}");
        };
        assert_eq!(created.prefix.bank_id, 70);
        // A call for that bank.
        let mut tap = publisher.tap().unwrap();
        let before_change = monotonic_ns();
        if detached {
            fixture.detach();
        }
        fixture.attach();
        let after_change = monotonic_ns();
        let mut events = fixture.subscribe();
        events.assert_not_active();
        let (number, _) = commit(&mut tap);
        let released = monotonic_ns();
        drop(tap);
        let active = events.active();
        assert!(created.prefix.publish_ns < before_change);
        assert!(after_change < active.publish_ns);
        // With the watermark, not before it.
        assert!(released <= active.publish_ns);
        assert!(number < active.commit_seq);
        drop((publisher, replay));
        fixture.host.shutdown();
    }
}

/// A standalone store pins its session before the store and is not
/// published if that has been replaced by then. It completes before the
/// watermark is taken.
#[test]
fn a_store_of_an_earlier_session_completes_before_the_watermark() {
    for detached in [false, true] {
        let mut fixture = Fixture::new();
        let mut publisher = fixture.host.publisher();
        let standalone = publisher.standalone().unwrap();
        if detached {
            fixture.detach();
        }
        fixture.attach();
        let mut events = fixture.subscribe();
        // The store runs here.
        events.assert_not_active();
        let outcome = standalone.publish(1, |_| panic!("published to a replaced session"));
        assert_eq!(outcome, StandaloneOutcome::Stale);
        let watermark = events.watermark();
        fixture.assert_next_is_delivered(&mut publisher, watermark);
        drop(publisher);
        fixture.host.shutdown();
    }
}

/// The session is replaced after the store has found it current and before
/// it takes its number: ring 2's lock is held until then. That is a window
/// of 100 µs, so it is tried until it was hit.
#[test]
fn a_store_whose_session_is_replaced_before_its_number() {
    let mut fixture = Fixture::new();
    let (mut hits, mut tries) = (0, 0u32);
    while hits < 3 {
        tries += 1;
        assert!(tries < 5_000, "{hits} hits");
        let host = Arc::clone(&fixture.host);
        let generation = host.status().generation;
        let next = common::greet(&fixture.dir.socket()).runner();
        let replaced_before = AtomicU64::new(0);
        let taken = AtomicU64::new(0);
        let go_on = AtomicBool::new(false);
        let (outcome, mut events) = thread::scope(|scope| {
            let hold = host.hold_standalone_ring();
            let store = scope.spawn(|| {
                let mut publisher = host.publisher();
                // Tries again and again around the replacement.
                loop {
                    let Some(standalone) = publisher.standalone() else {
                        panic!("a replacement leaves the gate open");
                    };
                    if standalone.generation() != generation {
                        return None;
                    }
                    let outcome = standalone.publish(1, |batch| {
                        taken.store(batch.first_seq(), SeqCst);
                        replaced_before.store(host.status().generation, SeqCst);
                        // The new runner subscribes meanwhile.
                        let until = Instant::now() + Duration::from_secs(10);
                        while !go_on.load(SeqCst) && Instant::now() < until {
                            thread::yield_now();
                        }
                        store(batch);
                    });
                    if outcome != StandaloneOutcome::Contended {
                        return Some(outcome);
                    }
                }
            });
            next.control.announce_ready();
            while host.status().generation == generation {
                std::hint::spin_loop();
            }
            drop(hold);
            fixture.runners.push(next);
            let mut events = fixture.subscribe();
            while !store.is_finished() && taken.load(SeqCst) == 0 {
                thread::yield_now();
            }
            if taken.load(SeqCst) > 0 {
                events.assert_not_active();
            }
            go_on.store(true, SeqCst);
            (store.join().unwrap(), events)
        });
        let watermark = events.watermark();
        if let Some(StandaloneOutcome::Locked { first_seq }) = outcome {
            // The lock was let go after the replacement.
            assert!(replaced_before.load(SeqCst) > generation);
            assert!(first_seq < watermark, "{first_seq} {watermark}");
            hits += 1;
        }
        // The earlier runners are gone.
        let last = fixture.runners.pop().unwrap();
        fixture.runners = vec![last];
    }
    let mut ring = fixture.runners.last().unwrap().ring(RING_STANDALONE_STORES);
    assert!(
        drain(&mut ring).is_empty(),
        "nothing of it reached the new one"
    );
    println!("{hits} hits in {tries} tries");
    fixture.host.shutdown();
}

/// Two changes in a row, with a call on each of the sessions that went:
/// both are waited for, whichever ends first.
#[test]
fn two_changes_in_a_row_wait_for_both() {
    for first_ends_first in [true, false] {
        let mut fixture = Fixture::new();
        let (mut one, mut two) = (fixture.host.publisher(), fixture.host.publisher());
        let mut first = one.tap().unwrap();
        fixture.attach();
        let mut second = two.tap().unwrap();
        assert_eq!((first.generation(), second.generation()), (1, 2));
        fixture.attach();
        let mut events = fixture.subscribe();
        events.assert_not_active();
        let mut numbers = vec![commit(&mut first).0, commit(&mut second).0];
        let (ends_first, mut ends_last) = if first_ends_first {
            (first, second)
        } else {
            (second, first)
        };
        drop(ends_first);
        events.assert_not_active();
        numbers.push(commit(&mut ends_last).0);
        drop(ends_last);
        let watermark = events.watermark();
        assert!(numbers.iter().all(|number| *number < watermark));
        fixture.assert_next_is_delivered(&mut one, watermark);
        drop((one, two));
        fixture.host.shutdown();
    }
}
