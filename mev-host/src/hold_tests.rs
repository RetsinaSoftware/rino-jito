//! Design 25: what runs under the locks of rings 2 and 3, and what is
//! counted about them. Every case goes through a real entry point: a
//! standalone batch, a `BANK_EVENT` of a publisher, the session thread's
//! `SUBSCRIPTION_ACTIVE`. No service thread runs, so nothing but the test
//! publishes or wakes.
//!
//! The wake step is held where it starts, in the production wake path and
//! before its parked load ([`Host::stall_next_wake`]). While it is held,
//! both ring locks must be free, the record must already be visible to a
//! mapped consumer and a competitor must publish; a wake step moved back
//! under a lock fails here.

use {
    crate::{
        EventOutcome, Host, HostConfig, Publish, Publisher, StandaloneOutcome,
        host::FixedOutcome,
        publisher::{Counted, Tally},
        session::Session,
        stats::FeedTotals,
    },
    mev_api::{
        access::Store32,
        epoch::FeedPoll,
        layout::{LayoutConfig, Limits, RING_EVENTS, RING_STANDALONE_STORES},
        park::TokenBucket,
        ring::{HEADER_BYTES, KIND_PAD},
        shm::{RunnerRegions, RunnerRing},
        wire::{BankEventKind, DirectError, KIND_ACCOUNT_WRITE, WireError},
    },
    std::{
        path::PathBuf,
        sync::{Arc, Mutex, mpsc},
        thread,
        time::Duration,
    },
};

/// Longest a test waits for a wake step to arrive or a call to return.
const ARRIVAL: Duration = Duration::from_secs(30);
/// Body of the ring 2 records.
const BODY: usize = 2_000;
/// Bytes of each feed ring of the rig.
const RING_BYTES: u64 = 65_536;
/// More records than a ring of the rig can hold: the smallest record is
/// its 16-byte header. A fill that has not met a full ring by then fails.
const FILL_CAP: u64 = RING_BYTES / HEADER_BYTES + 1;

/// A host with session 1 attached and its consumer parked, so every wake
/// step owed is counted (`wakes` or `wakes_deferred`).
struct Rig {
    host: Arc<Host>,
    runner: RunnerRegions,
}

fn rig() -> Rig {
    let mut config = HostConfig::new(PathBuf::from("/nonexistent/mev.sock"));
    config.layout = LayoutConfig {
        feed_ring_count: 6,
        feed_ring_bytes: RING_BYTES,
        inject_ring_bytes: 32_768,
        query_ring_bytes: 65_536,
    };
    config.limits = Limits {
        max_record_bytes: 4096,
        ..Limits::default()
    };
    let host = Host::new(config).unwrap();
    assert!(install(&host, 1).is_none());
    let runner = {
        let guard = host.session.load();
        let session = guard.as_deref().unwrap();
        RunnerRegions::attach(
            host.region.fd().try_clone_to_owned().unwrap(),
            session.region.fd().try_clone_to_owned().unwrap(),
            &host.region.layout().welcome(),
            host.region.limits(),
            1,
        )
        .unwrap()
    };
    runner.control().unwrap().feed_parked.store_seq_cst(1);
    Rig { host, runner }
}

/// Makes a fresh session of `generation` current. Returns the one it
/// replaced, which the caller keeps alive.
fn install(host: &Host, generation: u64) -> Option<Arc<Session>> {
    let session = Session::create(&host.region, generation).unwrap();
    host.install_session(Arc::new(session))
}

fn totals(host: &Host) -> FeedTotals {
    host.status().totals
}

/// Wake steps that found a parked consumer so far.
fn wake_steps(host: &Host) -> u64 {
    let totals = totals(host);
    totals.wakes + totals.wakes_deferred
}

/// Holds so far (design 25.4) of ring 2 by a validator thread, ring 2 by a
/// service thread, ring 3 by a validator thread and ring 3 by a service
/// thread.
fn hold_counts(host: &Host) -> [u64; 4] {
    let totals = totals(host);
    [
        totals.ring2_validator_hold_count,
        totals.ring2_service_hold_count,
        totals.ring3_validator_hold_count,
        totals.ring3_service_hold_count,
    ]
}

/// `(records, records lost)` read from `ring` until it is empty; the tail
/// is mirrored afterwards.
fn read(ring: &mut RunnerRing) -> (u64, u64) {
    let (mut records, mut lost) = (0, 0);
    loop {
        match ring.poll().unwrap() {
            FeedPoll::Record(_) => records += 1,
            FeedPoll::Loss(loss) => lost += loss.lost,
            _ => break,
        }
    }
    ring.mirror_tail();
    (records, lost)
}

/// Runs `entry` on a thread of its own with its wake step held where it
/// starts. Once it is held, both ring locks must be free; `meanwhile` then
/// runs on this thread, the wake step is released and `entry` returns.
/// Returns the generation of the session the held wake step was for, and
/// what `entry` returned.
fn across_its_wake<R: Send>(
    host: &Host,
    entry: impl FnOnce() -> R + Send,
    meanwhile: impl FnOnce(),
) -> (u64, R) {
    host.stall_next_wake();
    thread::scope(|scope| {
        let running = scope.spawn(entry);
        let stalled = host.stalled_wake(ARRIVAL);
        let free = host.ring_locks_free();
        if stalled.is_none() || free != (true, true) {
            host.release_stalled_wake();
        }
        let generation = stalled.expect("no wake step was reached");
        assert_eq!(free, (true, true), "a ring lock is held across the wake");
        meanwhile();
        host.release_stalled_wake();
        (generation, running.join().unwrap())
    })
}

/// Runs `entry` here and requires that it reached no wake step at all.
fn without_a_wake<R>(host: &Host, entry: impl FnOnce() -> R) -> R {
    let before = wake_steps(host);
    host.stall_next_wake();
    let returned = entry();
    let stalled = host.stalled_wake(Duration::ZERO);
    host.release_stalled_wake();
    assert_eq!(stalled, None, "a wake step was reached");
    assert_eq!(wake_steps(host), before);
    returned
}

fn event(host: &Arc<Host>, slot: u64) -> EventOutcome {
    host.publisher()
        .bank_event(BankEventKind::Frozen, slot, slot, slot - 1, slot - 1)
}

/// `SUBSCRIPTION_ACTIVE` for the session attached now, as `mevSession`
/// publishes it.
fn subscription_active(host: &Host, sub_version: u64) -> FixedOutcome {
    let guard = host.session.load();
    let session = guard.as_deref().unwrap();
    let mut bucket = TokenBucket::new(crate::monotonic_ns());
    host.publish_subscription_active(session, &mut bucket, sub_version, 1)
}

/// What one record of a ring 2 batch is made to come to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Record {
    Published,
    /// The wire refuses the value after the offer was accepted.
    Cancelled,
    /// The ring refuses the commit after the offer was accepted.
    Failed,
    /// Larger than the ring carries: refused before any offer.
    TooLarge,
}

/// One standalone store whose matching accounts come to `records`, in
/// order. Returns the batch outcome, each record's outcome and each
/// `publish_ns` handed to a fill.
fn batch(host: &Arc<Host>, records: &[Record]) -> (StandaloneOutcome, Vec<Publish>, Vec<u64>) {
    let mut publisher = host.publisher();
    let standalone = publisher.standalone().unwrap();
    // Sized before the lock is taken: nothing allocates under it.
    let mut outcomes = Vec::with_capacity(records.len());
    let mut stamps = Vec::with_capacity(records.len());
    let outcome = standalone.publish(records.len() as u64, |ring_2| {
        for record in records {
            let (kind, max_body) = match record {
                Record::Failed => (KIND_PAD, BODY),
                Record::TooLarge => (KIND_ACCOUNT_WRITE, ring_2.max_body() + 1),
                Record::Published | Record::Cancelled => (KIND_ACCOUNT_WRITE, BODY),
            };
            outcomes.push(ring_2.publish(kind, max_body, |body, publish_ns| {
                stamps.push(publish_ns);
                if *record == Record::Cancelled {
                    return Err(DirectError::Wire(WireError::Flags));
                }
                body.append_zeros(BODY).map_err(DirectError::Ring)
            }));
        }
    });
    (outcome, outcomes, stamps)
}

/// Publishes on ring 2 until it is full. Returns the records published.
fn fill_ring_2(host: &Arc<Host>) -> u64 {
    for published in 0..FILL_CAP {
        match batch(host, &[Record::Published]).1[0] {
            Publish::Published { .. } => {}
            Publish::RingFull => return published,
            other => panic!("{other:?}"),
        }
    }
    panic!("ring 2 took {FILL_CAP} records without filling");
}

/// Publishes events on ring 3 until it is full. Returns the events
/// published.
fn fill_ring_3(host: &Arc<Host>) -> u64 {
    let mut publisher = host.publisher();
    for published in 0..FILL_CAP {
        match publisher.bank_event(BankEventKind::Frozen, 2, 2, 1, 1) {
            EventOutcome::Published { .. } => {}
            EventOutcome::RingFull => return published,
            other => panic!("{other:?}"),
        }
    }
    panic!("ring 3 took {FILL_CAP} events without filling");
}

/// A batch of several records on ring 2 runs one wake step, after the
/// lock: when it starts the records are already the consumer's to read,
/// both locks are free and another store publishes. The session is then
/// replaced; the held wake step is still the one of the session the batch
/// was published for. Every record carries the batch's one `publish_ns`.
#[test]
fn a_ring_2_batch_wakes_once_after_the_lock_for_the_session_it_pinned() {
    let Rig { host, runner } = rig();
    let mut ring = runner.take_ring(RING_STANDALONE_STORES).unwrap();
    let before = wake_steps(&host);
    let mut replaced = None;
    let (generation, (outcome, records, stamps)) = across_its_wake(
        &host,
        || batch(&host, &[Record::Published; 3]),
        || {
            // Measured before the wake, not after it.
            let interval = host.stats.take_hold_interval_max_ns();
            assert!(interval[0] > 0, "{interval:?}");
            assert_eq!(read(&mut ring), (3, 0), "published before the wake");
            // Counted after the lock and before the wake, the batch as one.
            let counted = totals(&host);
            let record = (BODY as u64 + 16).next_multiple_of(16);
            assert_eq!(
                (counted.published, counted.bytes, counted.max_record),
                (3, 3 * record, record)
            );
            let (_, competitor, _) = batch(&host, &[Record::Published]);
            assert!(matches!(competitor[0], Publish::Published { .. }));
            replaced = install(&host, 2);
        },
    );
    assert_eq!(generation, 1);
    assert!(matches!(outcome, StandaloneOutcome::Locked { .. }));
    assert!(
        records
            .iter()
            .all(|record| matches!(record, Publish::Published { .. })),
        "{records:?}"
    );
    assert_ne!(stamps[0], 0);
    assert_eq!(stamps, [stamps[0]; 3], "one stamp for the batch");
    // The batch's one wake step and the competitor's, both for session 1,
    // whose consumer is parked; session 2's is not.
    assert_eq!(wake_steps(&host), before + 2);
    assert_eq!(totals(&host).published, 4);
    // One hold for the batch of three records and one for the competitor.
    assert_eq!(hold_counts(&host), [2, 0, 0, 0]);
    assert_eq!(replaced.map(|session| session.generation), Some(1));
}

/// Whatever a batch's last record came to, the wake step it owes runs
/// once, after the lock: a record lost after its offer (cancelled or
/// failed) with no later record, alone or behind a published one, and a
/// full ring.
#[test]
fn a_ring_2_batch_that_ends_in_a_loss_still_wakes_after_the_lock() {
    let Rig { host, runner } = rig();
    let mut ring = runner.take_ring(RING_STANDALONE_STORES).unwrap();
    // With each batch: the ring's drops it adds, and the host's
    // `(post_offer_cancelled, post_offer_failed)` once it is counted.
    let cases: [(&[Record], u64, (u64, u64)); 4] = [
        (&[Record::Published, Record::Cancelled], 1, (1, 0)),
        (&[Record::Cancelled], 1, (2, 0)),
        (&[Record::Failed], 1, (2, 1)),
        (
            &[Record::Cancelled, Record::Failed, Record::TooLarge],
            2,
            (3, 2),
        ),
    ];
    for (records, lost, causes) in cases {
        let (wakes, dropped) = (wake_steps(&host), ring.dropped());
        let (generation, _) = across_its_wake(
            &host,
            || batch(&host, records),
            || {
                // Counted before the wake step, and only once the lock is
                // gone: the ring's drop and its cause agree here already.
                let counted = totals(&host);
                assert_eq!(
                    (counted.post_offer_cancelled, counted.post_offer_failed),
                    causes,
                    "{records:?}"
                );
                assert_eq!(counted.published, 1, "{records:?}");
            },
        );
        assert_eq!(generation, 1, "{records:?}");
        assert_eq!(wake_steps(&host), wakes + 1, "{records:?}");
        assert_eq!(ring.dropped(), dropped + lost, "{records:?}");
    }
    let lost = totals(&host);
    assert_eq!((lost.post_offer_cancelled, lost.post_offer_failed), (3, 2));

    let filled = fill_ring_2(&host);
    let (wakes, full) = (wake_steps(&host), totals(&host).dropped_ring_full);
    let (generation, (_, records, _)) = across_its_wake(
        &host,
        || batch(&host, &[Record::Published]),
        || assert_eq!(totals(&host).dropped_ring_full, full + 1),
    );
    assert_eq!(generation, 1);
    assert_eq!(records, [Publish::RingFull]);
    assert_eq!(wake_steps(&host), wakes + 1);
    assert_eq!(totals(&host).dropped_ring_full, full + 1);
    // What the mapped consumer ends with: the one record of the first
    // batch and those that filled the ring, and every loss exactly once:
    // five after an offer, the full ring that ended the filling and the
    // one of the last batch.
    assert_eq!(read(&mut ring), (1 + filled, 7));
    assert_eq!(ring.dropped(), 7);
}

/// What is refused before any offer owes no wake step: a record the ring
/// cannot carry, and a batch for a session that has been replaced, which
/// does not try the lock either.
#[test]
fn a_ring_2_batch_refused_before_its_offer_does_not_wake() {
    let Rig { host, runner } = rig();
    let ring = runner.take_ring(RING_STANDALONE_STORES).unwrap();
    let (_, records, stamps) = without_a_wake(&host, || batch(&host, &[Record::TooLarge]));
    assert_eq!(records, [Publish::TooLarge]);
    assert!(stamps.is_empty(), "not filled");

    let mut publisher = host.publisher();
    let standalone = publisher.standalone().unwrap();
    let _replaced = install(&host, 2);
    let outcome = without_a_wake(&host, || standalone.publish(1, |_| panic!("published")));
    assert_eq!(outcome, StandaloneOutcome::Stale);
    let totals = totals(&host);
    assert_eq!((totals.stale, totals.published), (1, 0));
    assert_eq!(
        (totals.ring2_try_lock_misses, totals.events_contention),
        (0, 0)
    );
    assert_eq!(ring.dropped(), 0);
    // The first batch held the lock although it published nothing; the
    // one refused for its session never tried it.
    assert_eq!(hold_counts(&host), [1, 0, 0, 0]);
}

/// A `BANK_EVENT` is committed under ring 3's lock and woken for after
/// it, for the session it was published for even when that session is
/// replaced meanwhile. On a full ring the loss is counted under the lock
/// and the wake step still follows it.
#[test]
fn a_ring_3_event_wakes_after_the_lock_for_the_session_it_pinned() {
    let Rig { host, runner } = rig();
    let mut ring = runner.take_ring(RING_EVENTS).unwrap();

    let filled = fill_ring_3(&host);
    let (wakes, full) = (wake_steps(&host), totals(&host).dropped_ring_full);
    let (generation, outcome) = across_its_wake(&host, || event(&host, 5), || {});
    assert_eq!((generation, outcome), (1, EventOutcome::RingFull));
    assert_eq!(wake_steps(&host), wakes + 1);
    assert_eq!(totals(&host).dropped_ring_full, full + 1);
    // The consumer makes room: every event that fit, and exactly the two
    // that did not (the one that ended the filling and the held one).
    assert_eq!(read(&mut ring), (filled, 2));

    let before = wake_steps(&host);
    let mut replaced = None;
    // The earlier holds are taken: the maximum below is this event's.
    assert!(host.stats.take_hold_interval_max_ns()[2] > 0);
    let (generation, outcome) = across_its_wake(
        &host,
        || event(&host, 10),
        || {
            // Measured before the wake, not after it.
            let interval = host.stats.take_hold_interval_max_ns();
            assert!(interval[2] > 0, "{interval:?}");
            assert_eq!(read(&mut ring), (1, 0), "published before the wake");
            assert_eq!(
                totals(&host).published,
                filled + 1,
                "counted before the wake"
            );
            let competitor = event(&host, 11);
            assert!(matches!(competitor, EventOutcome::Published { .. }));
            replaced = install(&host, 2);
        },
    );
    assert_eq!(generation, 1);
    assert!(matches!(outcome, EventOutcome::Published { .. }));
    assert_eq!(wake_steps(&host), before + 2);
    assert_eq!(replaced.map(|session| session.generation), Some(1));
}

/// `SUBSCRIPTION_ACTIVE` from the session thread: one try of ring 3's
/// lock. Published, its wake step follows the lock. On a full ring the
/// preflight offers nothing (no sequence, no drop) and still owes the wake
/// step, after the lock; once the consumer has read, the retry is
/// published. A replaced session is refused quietly.
#[test]
fn subscription_active_wakes_after_the_lock_and_retries_a_full_ring() {
    let Rig { host, runner } = rig();
    let mut ring = runner.take_ring(RING_EVENTS).unwrap();

    let before = wake_steps(&host);
    let (generation, outcome) = across_its_wake(
        &host,
        || subscription_active(&host, 1),
        || {
            // Measured before the wake, not after it.
            let interval = host.stats.take_hold_interval_max_ns();
            assert!(interval[3] > 0, "{interval:?}");
            assert_eq!(read(&mut ring), (1, 0), "published before the wake");
        },
    );
    assert_eq!(generation, 1);
    let FixedOutcome::Published(first_seq) = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(wake_steps(&host), before + 1);
    // The hold spans two clock samples around a lock and a publish, and is
    // the service's.
    let held = totals(&host);
    assert!(held.ring3_service_hold_max_ns > 0);
    assert_eq!(
        (
            held.ring3_validator_hold_max_ns,
            held.ring2_validator_hold_max_ns
        ),
        (0, 0),
        "the service's hold is not a validator thread's"
    );
    assert_eq!(hold_counts(&host), [0, 0, 0, 1]);

    // Filled with the record itself, so the ring has no room for one more.
    // Each record takes the next sequence.
    let mut filled = 0;
    let mut full = false;
    while !full {
        assert!(
            filled < FILL_CAP,
            "ring 3 took {filled} records without filling"
        );
        match subscription_active(&host, 2) {
            FixedOutcome::Published(seq) => {
                filled += 1;
                assert_eq!(seq, first_seq + filled);
            }
            FixedOutcome::NoRoom => full = true,
            other => panic!("{other:?}"),
        }
    }
    let full = totals(&host);
    let dropped = ring.dropped();
    assert_eq!((full.dropped_ring_full, dropped), (0, 0));
    for round in 1..=2 {
        let wakes = wake_steps(&host);
        let (generation, outcome) = across_its_wake(&host, || subscription_active(&host, 2), || {});
        assert_eq!((generation, outcome), (1, FixedOutcome::NoRoom), "{round}");
        assert_eq!(wake_steps(&host), wakes + 1, "{round}");
        let now = totals(&host);
        assert_eq!(
            (now.published, now.dropped_ring_full, ring.dropped()),
            (full.published, full.dropped_ring_full, dropped),
            "round {round}: nothing was offered"
        );
    }
    // Every acquisition is a hold, the three full preflights included.
    assert_eq!(hold_counts(&host), [0, 0, 0, 1 + filled + 3]);
    // The consumer reads everything published and no loss. The retry then
    // takes the very next sequence: the three refusals (the one that ended
    // the filling and the two held ones) charged none.
    assert_eq!(read(&mut ring), (filled, 0));
    assert_eq!(
        subscription_active(&host, 2),
        FixedOutcome::Published(first_seq + filled + 1)
    );
    assert_eq!(read(&mut ring), (1, 0));

    // A newer session cuts ring 3's producer over with its first record.
    let guard = host.session.load();
    let old = guard.as_deref().unwrap();
    let _replaced = install(&host, 2);
    let outcome = subscription_active(&host, 3);
    assert!(matches!(outcome, FixedOutcome::Published(_)), "{outcome:?}");
    let outcome = without_a_wake(&host, || {
        let mut bucket = TokenBucket::new(crate::monotonic_ns());
        host.publish_subscription_active(old, &mut bucket, 3, 1)
    });
    assert_eq!(outcome, FixedOutcome::Stale);
}

/// A service thread that finds ring 3's lock held does not wait and is
/// charged nothing: no miss, no contention loss, no hold and no wake.
///
/// The one service call on this host runs on a thread of its own and
/// answers over a channel while this thread holds the lock. The lock is
/// released before the caller is joined and before anything is asserted,
/// so a call that waited for the lock fails here instead of hanging.
#[test]
fn a_busy_lock_costs_the_service_thread_nothing() {
    let Rig {
        host,
        runner: _runner,
    } = rig();
    let wakes = wake_steps(&host);
    let hold = host.hold_events_ring();
    host.stall_next_wake();
    let (reply, replied) = mpsc::sync_channel(1);
    let (returned, stalled, busy) = thread::scope(|scope| {
        scope.spawn(|| {
            let _ = reply.send(subscription_active(&host, 1));
        });
        // Everything is observed while the lock is held.
        let returned = replied.recv_timeout(ARRIVAL);
        let stalled = host.stalled_wake(Duration::ZERO);
        let busy = totals(&host);
        host.release_stalled_wake();
        drop(hold);
        (returned, stalled, busy)
    });
    assert_eq!(returned, Ok(FixedOutcome::Busy), "while the lock was held");
    assert_eq!(stalled, None, "a wake step was reached");
    assert_eq!(busy.wakes + busy.wakes_deferred, wakes);
    assert_eq!((busy.ring3_try_lock_misses, busy.events_contention), (0, 0));
    assert_eq!(
        (
            busy.ring3_service_hold_max_ns,
            busy.ring3_service_hold_over_1us
        ),
        (0, 0)
    );
    assert_eq!(busy.ring3_service_hold_count, 0);
    assert_eq!(busy.published, 0);
}

/// A try-lock miss is counted on its own ring, in what was lost (matching
/// accounts on ring 2, one event on ring 3), and in the combined wire
/// counter. A miss is no hold and owes no wake step. Holds are counted per
/// ring for the validator threads, and never for a service thread on
/// ring 2.
#[test]
fn misses_and_holds_are_counted_per_ring() {
    let Rig {
        host,
        runner: _runner,
    } = rig();

    let hold = host.hold_standalone_ring();
    let outcome = without_a_wake(&host, || {
        let mut publisher = host.publisher();
        let standalone = publisher.standalone().unwrap();
        standalone.publish(3, |_| panic!("published while contended"))
    });
    assert_eq!(outcome, StandaloneOutcome::Contended);
    drop(hold);
    let hold = host.hold_events_ring();
    let outcome = without_a_wake(&host, || event(&host, 5));
    assert_eq!(outcome, EventOutcome::Contended);
    drop(hold);

    let missed = totals(&host);
    assert_eq!(
        (
            missed.ring2_try_lock_misses,
            missed.ring3_try_lock_misses,
            missed.events_contention
        ),
        (3, 1, 4)
    );
    assert_eq!(
        (
            missed.ring2_validator_hold_max_ns,
            missed.ring3_validator_hold_max_ns
        ),
        (0, 0),
        "a failed try is not a hold"
    );
    assert_eq!(hold_counts(&host), [0; 4], "nor counted as one");
    assert_eq!(host.stats.take_hold_interval_max_ns(), [0; 4]);

    let (_, records, _) = batch(&host, &[Record::Published]);
    assert!(matches!(records[0], Publish::Published { .. }));
    let after_ring_2 = totals(&host);
    assert!(after_ring_2.ring2_validator_hold_max_ns > 0);
    assert_eq!(after_ring_2.ring3_validator_hold_max_ns, 0);
    assert!(matches!(event(&host, 6), EventOutcome::Published { .. }));
    let published = totals(&host);
    assert!(published.ring3_validator_hold_max_ns > 0);
    assert_eq!(
        (
            published.ring2_service_hold_max_ns,
            published.ring2_service_hold_over_1us,
            published.ring3_service_hold_max_ns,
        ),
        (0, 0, 0)
    );
    assert_eq!(
        (
            published.ring2_try_lock_misses,
            published.ring3_try_lock_misses,
            published.events_contention
        ),
        (3, 1, 4),
        "an uncontended publish is no miss"
    );
    assert_eq!(hold_counts(&host), [1, 0, 1, 0]);
    // The interval's maxima are taken once; the lifetime's stay.
    let interval = host.stats.take_hold_interval_max_ns();
    assert!(interval[0] > 0 && interval[2] > 0, "{interval:?}");
    assert_eq!((interval[1], interval[3]), (0, 0));
    assert_eq!(host.stats.take_hold_interval_max_ns(), [0; 4]);
    assert_eq!(totals(&host), published);
}

/// A batch counted from its tally after the lock reaches exactly the
/// counters its records reach when each is counted on its own, as on a
/// pool ring: every outcome, in any mix. An empty batch writes nothing.
#[test]
fn a_batch_is_counted_as_its_records_one_by_one() {
    let (singly, batched) = (rig(), rig());
    let outcomes = [
        Counted::Published(48),
        Counted::Nothing,
        Counted::RingFull,
        Counted::Published(2_016),
        Counted::Stale,
        Counted::Cancelled,
        Counted::Failed,
        Counted::Published(64),
        Counted::RingFull,
        Counted::Failed,
    ];
    let mut tally = Tally::default();
    for counted in outcomes {
        counted.apply(&singly.host, singly.host.stats.shared());
        tally.note(counted);
    }
    assert_eq!(
        totals(&batched.host).published,
        0,
        "not before it is applied"
    );
    tally.apply(&batched.host, batched.host.stats.shared());
    let counted = totals(&batched.host);
    assert_eq!(counted, totals(&singly.host));
    assert_eq!(
        (
            counted.published,
            counted.bytes,
            counted.max_record,
            counted.dropped_ring_full,
            counted.stale,
            counted.post_offer_cancelled,
            counted.post_offer_failed,
        ),
        (3, 2_128, 2_016, 2, 1, 1, 2)
    );
    Tally::default().apply(&batched.host, batched.host.stats.shared());
    assert_eq!(totals(&batched.host), counted);
}

/// The handle of a store that has returned
/// ([`crate::Standalone::after_store`]): the time from it is charged
/// exactly once, when it publishes or when it is dropped unpublished. A
/// store with no match does not try the lock, one that publishes holds it
/// once and is counted as a batch, and one that misses counts its matching
/// accounts and no hold. The batch's `publish_ns` is still the sample
/// before the winning try, taken after the handle.
#[test]
fn the_post_store_handle_charges_once_and_publishes_like_the_store() {
    let Rig { host, runner } = rig();
    let mut ring = runner.take_ring(RING_STANDALONE_STORES).unwrap();
    let mut publisher = host.publisher();
    let taps = || totals(&host).taps;

    // Prepared, then dropped unpublished.
    let base = taps();
    let mut standalone = publisher.standalone().unwrap();
    standalone.end_matching();
    assert_eq!(taps(), base + 1, "the matching phase");
    let post = standalone.after_store();
    assert_eq!(post.max_body(), host.max_feed_body());
    assert_eq!(taps(), base + 1, "nothing is charged while it prepares");
    drop(post);
    assert_eq!(taps(), base + 2, "charged when dropped");
    assert_eq!(hold_counts(&host), [0; 4]);

    // No match: the lock is not tried.
    let base = taps();
    let outcome = publisher
        .standalone()
        .unwrap()
        .after_store()
        .publish(0, |_| panic!("published without a match"));
    assert_eq!(
        outcome,
        StandaloneOutcome::Locked {
            first_seq: host.seq_watermark()
        }
    );
    assert_eq!(
        taps(),
        base + 2,
        "the matching phase and the rest, once each"
    );
    assert_eq!(hold_counts(&host), [0; 4]);

    // Two records, one of them noted as truncated.
    let base = taps();
    let mut stamps = Vec::with_capacity(2);
    let post = publisher.standalone().unwrap().after_store();
    let prepared_ns = crate::monotonic_ns();
    let outcome = post.publish(2, |batch| {
        // The published batch is shared between threads and takes the
        // truncation note through a shared reference.
        fn shared<T: Send + Sync>(batch: &T) -> &T {
            batch
        }
        for _ in 0..2 {
            let record = batch.publish(KIND_ACCOUNT_WRITE, BODY, |body, publish_ns| {
                stamps.push(publish_ns);
                body.append_zeros(BODY).map_err(DirectError::Ring)
            });
            assert!(matches!(record, Publish::Published { .. }), "{record:?}");
        }
        let batch: &crate::StandaloneBatch<'_> = shared(&*batch);
        batch.note_truncated();
    });
    assert!(matches!(outcome, StandaloneOutcome::Locked { .. }));
    assert_eq!(stamps.len(), 2);
    assert_eq!(stamps[0], stamps[1]);
    assert!(
        stamps[0] >= prepared_ns,
        "sampled for the try, not the handle"
    );
    assert_eq!(taps(), base + 2);
    assert_eq!(hold_counts(&host), [1, 0, 0, 0]);
    let published = totals(&host);
    let record = (BODY as u64 + 16).next_multiple_of(16);
    assert_eq!(
        (
            published.published,
            published.bytes,
            published.max_record,
            published.truncated
        ),
        (2, 2 * record, record, 1)
    );
    assert_eq!(read(&mut ring), (2, 0));

    // A miss: the matching accounts are counted, no hold, charged once.
    let base = taps();
    let hold = host.hold_standalone_ring();
    let outcome = publisher
        .standalone()
        .unwrap()
        .after_store()
        .publish(2, |_| panic!("published while contended"));
    drop(hold);
    assert_eq!(outcome, StandaloneOutcome::Contended);
    assert_eq!(taps(), base + 2);
    let missed = totals(&host);
    assert_eq!(
        (
            missed.ring2_try_lock_misses,
            missed.events_contention,
            missed.published,
            missed.truncated
        ),
        (2, 2, 2, 1)
    );
    assert_eq!(hold_counts(&host), [1, 0, 0, 0]);
}

/// What the hook of [`watch_pin`] saw.
#[derive(Default)]
struct Pin {
    /// The session, taken out of the host at the first charge.
    retired: Option<Arc<Session>>,
    /// Its references at each charge: the one kept here and one per pin.
    at_charge: Vec<usize>,
}

/// Retires the current session at the next charge of `publisher`, as
/// `mevSession` would, and notes at that and every later charge how many
/// hold it.
fn watch_pin(host: &Arc<Host>, publisher: &mut Publisher) -> Arc<Mutex<Pin>> {
    let seen = Arc::new(Mutex::new(Pin::default()));
    let (host, record) = (Arc::clone(host), Arc::clone(&seen));
    publisher.set_charge_hook(move || {
        let mut pin = record.lock().unwrap();
        if pin.retired.is_none() {
            pin.retired = host.session.swap(None);
        }
        let holders = pin.retired.as_ref().map_or(0, Arc::strong_count);
        pin.at_charge.push(holders);
    });
    seen
}

fn frozen(publisher: &mut Publisher) -> EventOutcome {
    publisher.bank_event(BankEventKind::Frozen, 2, 2, 1, 1)
}

/// Design 25.6: every path that records a tap does so while it still pins
/// the session, once per charge, and releases the pin afterwards. So the
/// drain of a shutdown, which waits for the pin, also waits for the tap.
#[test]
fn every_tap_is_recorded_while_its_session_is_pinned() {
    type Case = (&'static str, usize, fn(&Host, &mut Publisher));
    let cases: [Case; 7] = [
        ("a published bank event", 1, |_, publisher| {
            let outcome = frozen(publisher);
            assert!(
                matches!(outcome, EventOutcome::Published { .. }),
                "{outcome:?}"
            );
        }),
        ("a missed bank event", 1, |host, publisher| {
            let _hold = host.hold_events_ring();
            assert_eq!(frozen(publisher), EventOutcome::Contended);
        }),
        ("a tap", 1, |_, publisher| {
            drop(publisher.tap().unwrap());
        }),
        ("a standalone store ended and dropped", 1, |_, publisher| {
            let mut standalone = publisher.standalone().unwrap();
            standalone.end_matching();
            drop(standalone);
        }),
        ("a standalone store only dropped", 1, |_, publisher| {
            drop(publisher.standalone().unwrap());
        }),
        ("a post-store handle dropped", 2, |_, publisher| {
            drop(publisher.standalone().unwrap().after_store());
        }),
        ("a standalone publication", 2, |_, publisher| {
            let standalone = publisher.standalone().unwrap();
            let _ = standalone.publish(0, |_| panic!("published without a match"));
        }),
    ];
    for (case, charges, run) in cases {
        let Rig {
            host,
            runner: _runner,
        } = rig();
        let mut publisher = host.publisher();
        let seen = watch_pin(&host, &mut publisher);

        run(&host, &mut publisher);

        let pin = seen.lock().unwrap();
        assert_eq!(pin.at_charge, vec![2; charges], "{case}");
        assert_eq!(
            pin.retired.as_ref().map(Arc::strong_count),
            Some(1),
            "{case}: unpinned afterwards"
        );
        assert_eq!(totals(&host).taps, charges as u64, "{case}");
    }
}

/// A bank event that passes the gate and then finds no session, a detach
/// having come between the two, records no tap: it holds no pin that a
/// shutdown would wait for.
#[test]
fn a_bank_event_that_finds_no_session_records_no_tap() {
    let Rig {
        host,
        runner: _runner,
    } = rig();
    let mut publisher = host.publisher();
    // The pointer emptied with the gate still open.
    let _retired = host.session.swap(None).unwrap();
    assert!(host.is_active());

    assert_eq!(frozen(&mut publisher), EventOutcome::Inactive);

    assert_eq!((totals(&host).taps, totals(&host).tap_ns), (0, 0));
}
