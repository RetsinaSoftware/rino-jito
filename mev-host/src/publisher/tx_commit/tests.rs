//! The sampled `TX_COMMIT` tap on a real host and session.
//!
//! Two groups. The completion of a record (owned and overflow slot alike):
//! every outcome counted once, through [`Offered::finish_by`] exactly as
//! the target's [`Offered::finish`] counts it; a loss after the offer is one
//! ring loss, one sequence and one cause; the owed wake step is decided by
//! the outcome and runs once, after the counters, whether or not it then
//! finds a parked consumer. And the sampled charge (stamps, the draw, the
//! quota), on the counting clock of mode 2.
//!
//! Nothing here adds to the process-wide plan fallback total: the one test
//! that does has a binary of its own (`tests/fallback_total.rs`), so the
//! whole-`FeedTotals` comparisons of this binary cannot be disturbed.

use {
    super::*,
    crate::{
        HostConfig,
        host::FixedOutcome,
        stats::{FeedTotals, SharedCount},
    },
    mev_api::{
        access::Store32,
        control::DetachReason,
        epoch::FeedPoll,
        layout::LayoutConfig,
        ring::KIND_PAD,
        shm::{RunnerRegions, RunnerRing},
        wire::{
            ACCT_MISSING, AccountWrite, FeedPrefix, Framing, SubscribeHeader, SubscribeView,
            TxCommit, TxCommitGrouping, TxCommitLayout, TxCommitView, WireError, encode_subscribe,
            encode_tx_commit_direct, encode_tx_commit_grouped, record_len,
        },
    },
    std::{path::PathBuf, sync::atomic::AtomicBool, thread, time::Duration},
};

const S: u64 = 1_000_000_000;
/// 2% of one second.
const LIMIT: u64 = 20_000_000;
const COUNTED_TAP: u8 = Publisher::TX_TAP_COUNTED;
const FIXED_TAP: u8 = Publisher::TX_TAP_FIXED_PHASE;
const SAMPLED_TAP: u8 = Publisher::TX_TAP_SAMPLED;
/// Ten seconds in.
const T0: u64 = 10 * S;
/// The predeclared seeds of design 26.5's controls.
const SEEDS: [u64; 3] = [0, 0x91E1_0DA5_C79E_7B1D, 0xD1B5_4A32_D192_ED03];
/// Bytes of each feed ring.
const RING_BYTES: u64 = 65_536;
/// The candidate's placement (policy 1): headers grouped, every non-empty
/// account image streamed.
const POLICY_1: TxCommitGrouping = TxCommitGrouping::streaming_data_from(1);

fn config(slots: usize) -> HostConfig {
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
    config.timing.tap_share_window_ns = S;
    config.timing.tap_share_ppm = 20_000;
    config.stat_slots = slots;
    config
}

fn host() -> Arc<Host> {
    Host::new(config(4)).unwrap()
}

fn install(host: &Host, generation: u64) -> Option<Arc<Session>> {
    let session = Session::create(&host.region, generation).unwrap();
    host.install_session(Arc::new(session))
}

/// Subscribes the current session to one owner and one account.
fn subscribe(host: &Host, sub_version: u64) {
    let mut bytes = vec![0u8; 24 + 64];
    let header = SubscribeHeader {
        sub_version,
        flags: 0,
        max_account_bytes: 1024,
        num_owner_programs: 0,
        num_accounts: 0,
    };
    encode_subscribe(&mut bytes, &header, &[[1; 32]], &[[2; 32]]).unwrap();
    let view = SubscribeView::parse(&bytes).unwrap();
    let filter = Filter::from_subscribe(&view, 65_536).unwrap();
    let guard = host.session.load();
    guard.as_deref().unwrap().filter.store(Arc::new(filter));
}

/// The host's totals with the process-wide fallback total left out.
fn totals(host: &Host) -> FeedTotals {
    FeedTotals {
        tx_commit_plan_fallback_calls: 0,
        ..host.stats.totals()
    }
}

/// Wake steps that found a parked consumer so far.
fn wake_steps(host: &Host) -> u64 {
    let totals = totals(host);
    totals.wakes + totals.wakes_deferred
}

// ----- Completion -----

/// A host with session 1 attached and subscribed, and the runner side of
/// its rings. With `parked` its consumer is parked, so every wake step
/// owed is counted (`wakes` or `wakes_deferred`).
struct Rig {
    host: Arc<Host>,
    runner: RunnerRegions,
}

fn rig(slots: usize, parked: bool) -> Rig {
    let host = Host::new(config(slots)).unwrap();
    assert!(install(&host, 1).is_none());
    subscribe(&host, 1);
    let runner = attach_current(&host, 1);
    runner
        .control()
        .unwrap()
        .feed_parked
        .store_seq_cst(u32::from(parked));
    Rig { host, runner }
}

/// The runner side of the current session, `generation`.
fn attach_current(host: &Host, generation: u64) -> RunnerRegions {
    let guard = host.session.load();
    let session = guard.as_deref().unwrap();
    assert_eq!(session.generation, generation);
    RunnerRegions::attach(
        host.region.fd().try_clone_to_owned().unwrap(),
        session.region.fd().try_clone_to_owned().unwrap(),
        &host.region.layout().welcome(),
        host.region.limits(),
        generation,
    )
    .unwrap()
}

/// The payload a consumer reads of a `good(byte)` record: 24 bytes of
/// `byte`, padded to 32 with zero bytes.
fn padded(byte: u8) -> Vec<u8> {
    let mut payload = vec![byte; 24];
    payload.resize(32, 0);
    payload
}

/// What a consumer read from a pool ring.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Item {
    Record { seq: u64, payload: Vec<u8> },
    Loss(u64),
}

fn drain(ring: &mut RunnerRing) -> Vec<Item> {
    let mut items = Vec::new();
    loop {
        match ring.poll().unwrap() {
            FeedPoll::Record(view) => {
                assert_eq!(view.header().kind, KIND_TX_COMMIT);
                items.push(Item::Record {
                    seq: view.header().seq,
                    payload: view.payload().to_vec(),
                });
            }
            FeedPoll::Loss(loss) => items.push(Item::Loss(loss.lost)),
            _ => break,
        }
    }
    ring.mirror_tail();
    items
}

/// One attached sampled call of the candidate's mode that selects one
/// transaction and offers one record.
fn tx_publish(
    publisher: &mut Publisher,
    max_body: usize,
    fill: impl FnOnce(&mut [u8], &mut FeedReservation<'_>) -> Result<(), TxCommitDirectError>,
) -> Publish {
    let mut tap = publisher.sampled_tx_tap::<SAMPLED_TAP>().expect("attached");
    assert!(tap.decide(1, 0).is_some());
    tap.publish(max_body, |_, scratch, reservation, _| {
        fill(scratch, reservation)
    })
}

/// A record of 24 body bytes of `byte`: 48 bytes in the ring.
fn good(
    byte: u8,
) -> impl FnOnce(&mut [u8], &mut FeedReservation<'_>) -> Result<(), TxCommitDirectError> {
    move |_, reservation| {
        reservation
            .append(&[byte; 24])
            .map_err(TxCommitDirectError::Ring)
    }
}

/// `(published, bytes, post_offer_cancelled, post_offer_failed,
/// dropped_ring_full, stale)` moved from `before` to `after`.
fn moved(before: &FeedTotals, after: &FeedTotals) -> [u64; 6] {
    [
        after.published - before.published,
        after.bytes - before.bytes,
        after.post_offer_cancelled - before.post_offer_cancelled,
        after.post_offer_failed - before.post_offer_failed,
        after.dropped_ring_full - before.dropped_ring_full,
        after.stale - before.stale,
    ]
}

/// Every `Offered` the target can return, finished by the target's
/// generic `finish` on one host and by `finish_by` on another, through a
/// shared count, an exclusive writer and an overflow writer: the same
/// outcome and the same totals after each, a published record's maximum
/// and every wake step included.
#[test]
fn finish_by_counts_what_finish_counts() {
    let cases = [
        (Publish::Published { seq: 7 }, Counted::Published(160), true),
        (
            Publish::Published { seq: 8 },
            Counted::Published(4096),
            true,
        ),
        (Publish::Published { seq: 9 }, Counted::Published(48), true),
        (Publish::RingFull, Counted::RingFull, true),
        (Publish::Stale, Counted::Stale, false),
        (Publish::Cancelled, Counted::Cancelled, true),
        (Publish::Failed, Counted::Failed, true),
        (Publish::TooLarge, Counted::Nothing, false),
        (Publish::Failed, Counted::Nothing, false),
        (Publish::Failed, Counted::Nothing, true),
    ];
    // The reference, then shared, exclusive and overflow `finish_by`.
    let rigs = [rig(4, true), rig(4, true), rig(4, true), rig(0, true)];
    let mut publishers: Vec<Publisher> = rigs.iter().map(|rig| rig.host.publisher()).collect();
    let now_ns = monotonic_ns();
    // Wakes are compared as wake steps: direct or deferred is the token
    // bucket's choice, and each publisher has its own.
    let normalized = |host: &Host| FeedTotals {
        wakes: wake_steps(host),
        wakes_deferred: 0,
        ..totals(host)
    };
    for (n, (outcome, counted, wake)) in cases.into_iter().enumerate() {
        let mut outcomes = Vec::new();
        for (way, (rig, publisher)) in rigs.iter().zip(&mut publishers).enumerate() {
            let guard = rig.host.session.load();
            let session = guard.as_deref().unwrap();
            let Publisher {
                host, bucket, stat, ..
            } = publisher;
            let host: &Host = host;
            let offered = Offered::new(outcome, counted, wake, now_ns);
            outcomes.push(match way {
                0 => offered.finish(host, session, bucket, host.stats.slot(stat.index())),
                1 => offered.finish_by(
                    host,
                    session,
                    bucket,
                    &SharedCount(host.stats.slot(stat.index())),
                ),
                _ => {
                    let writer = host.stats.writer(stat);
                    assert_eq!(writer.is_exclusive(), way == 2);
                    offered.finish_by(host, session, bucket, &writer)
                }
            });
        }
        assert_eq!(outcomes, [outcome; 4], "case {n}");
        let want = normalized(&rigs[0].host);
        for rig in &rigs[1..] {
            assert_eq!(normalized(&rig.host), want, "case {n}");
        }
    }
    let want = totals(&rigs[0].host);
    assert_eq!(
        (want.published, want.bytes, want.max_record),
        (3, 160 + 4096 + 48, 4096)
    );
    assert_eq!(
        (
            want.dropped_ring_full,
            want.stale,
            want.post_offer_cancelled,
            want.post_offer_failed
        ),
        (1, 1, 1, 1)
    );
    // Published three times, then a full ring, a cancellation, a failure
    // and the owed wake of a quiet failure.
    assert_eq!(wake_steps(&rigs[0].host), 7);
}

/// Every way a record is lost after its offer, on an owned and on the
/// overflow slot: the target's outcome, the cause counted once, one ring
/// loss and one sequence, the wake step once, nothing published. The
/// refused attempt's bytes are not published, and the next record has the
/// next sequence. A full ring is counted and woken for, too. One pool ring
/// is claimed for all of it.
#[test]
fn every_loss_after_the_offer_is_counted_once_and_woken_for_once() {
    type Fill =
        Box<dyn FnOnce(&mut [u8], &mut FeedReservation<'_>) -> Result<(), TxCommitDirectError>>;
    for slots in [4, 0] {
        let Rig { host, runner } = rig(slots, true);
        let mut publisher = host.publisher();
        assert!(matches!(
            tx_publish(&mut publisher, 24, good(1)),
            Publish::Published { .. }
        ));
        let ring_id = publisher.ring_id().unwrap();
        let mut ring = runner.take_ring(ring_id).unwrap();
        // Refused values after some bytes were appended: what the ring
        // holds of them is never published.
        let appended = |error: TxCommitDirectError| -> Fill {
            Box::new(move |_, reservation| {
                reservation.append(&[0xEE; 40]).unwrap();
                Err(error)
            })
        };
        let refused_store: Fill = Box::new(|_, reservation| {
            reservation
                .append(&[0xEE; 4096])
                .map_err(TxCommitDirectError::Ring)
        });
        let over_offer: Fill = Box::new(|_, reservation| {
            reservation
                .append(&[0xEE; 104])
                .map_err(TxCommitDirectError::Ring)
        });
        let cases: Vec<(&str, usize, Fill, Publish, [u64; 6])> = vec![
            (
                "a refused account",
                64,
                appended(TxCommitDirectError::Write {
                    written: 0,
                    len: 0,
                    error: WireError::Flags,
                }),
                Publish::Cancelled,
                [0, 0, 1, 0, 0, 0],
            ),
            (
                "a refused body",
                64,
                appended(TxCommitDirectError::Body(WireError::Index)),
                Publish::Cancelled,
                [0, 0, 1, 0, 0, 0],
            ),
            (
                "no space",
                64,
                appended(TxCommitDirectError::Write {
                    written: 0,
                    len: 0,
                    error: WireError::NoSpace,
                }),
                Publish::Failed,
                [0, 0, 0, 1, 0, 0],
            ),
            (
                "a body that is not what was announced",
                64,
                appended(TxCommitDirectError::Inconsistent(WireError::Length)),
                Publish::Failed,
                [0, 0, 0, 1, 0, 0],
            ),
            (
                "a store the reservation refuses",
                64,
                refused_store,
                Publish::Failed,
                [0, 0, 0, 1, 0, 0],
            ),
            (
                "an over-offer inside the 16-byte rounding",
                100,
                over_offer,
                Publish::Failed,
                [0, 0, 0, 1, 0, 0],
            ),
        ];
        let lost = cases.len() as u64;
        for (what, max_body, fill, outcome, counts) in cases {
            let (before, wakes, dropped) = (totals(&host), wake_steps(&host), ring.dropped());
            assert_eq!(
                tx_publish(&mut publisher, max_body, fill),
                outcome,
                "{slots}: {what}"
            );
            let after = totals(&host);
            assert_eq!(moved(&before, &after), counts, "{slots}: {what}");
            assert_eq!(wake_steps(&host), wakes + 1, "{slots}: {what}");
            assert_eq!(ring.dropped(), dropped + 1, "{slots}: {what}");
            assert_eq!(after.taps - before.taps, 1, "{slots}: {what}");
        }
        assert!(matches!(
            tx_publish(&mut publisher, 24, good(2)),
            Publish::Published { .. }
        ));
        let items = drain(&mut ring);
        let records: Vec<_> = items
            .iter()
            .filter_map(|item| match item {
                Item::Record { seq, payload } => Some((*seq, payload.clone())),
                Item::Loss(_) => None,
            })
            .collect();
        let losses: u64 = items
            .iter()
            .map(|item| match item {
                Item::Loss(lost) => *lost,
                Item::Record { .. } => 0,
            })
            .sum();
        assert_eq!(losses, lost, "{slots}: {items:?}");
        assert_eq!(records.len(), 2, "{slots}");
        assert_eq!(
            records[1].0,
            records[0].0 + lost + 1,
            "{slots}: one sequence each"
        );
        for (n, (_, payload)) in records.iter().enumerate() {
            let mut want = vec![1 + n as u8; 24];
            want.resize(32, 0);
            assert_eq!(payload, &want, "{slots}: only the committed bytes");
        }

        // A full ring: counted in `dropped_ring_full` and woken for.
        let mut full = None;
        for _ in 0..RING_BYTES / 48 + 1 {
            let (before, wakes) = (totals(&host), wake_steps(&host));
            match tx_publish(&mut publisher, 24, good(3)) {
                Publish::Published { .. } => {}
                Publish::RingFull => {
                    full = Some((before, wakes));
                    break;
                }
                other => panic!("{slots}: {other:?}"),
            }
        }
        let (before, wakes) = full.expect("the ring never filled");
        assert_eq!(
            moved(&before, &totals(&host)),
            [0, 0, 0, 0, 1, 0],
            "{slots}"
        );
        assert_eq!(wake_steps(&host), wakes + 1, "{slots}");
        // Warm calls: one pool ring for every call of the publisher.
        assert_eq!(publisher.ring_id(), Some(ring_id));
        assert_eq!(host.status().pool_rings_claimed, 1);
        let mut tap = publisher.sampled_tx_tap::<SAMPLED_TAP>().unwrap();
        assert_eq!(tap.has_exclusive_stats(), slots != 0);
    }
}

/// A replacement alone does not make a pinned offer stale: the pool ring
/// of the publisher still serves the session the tap pinned (the shared
/// producer cuts a ring over only when it is offered a newer session's
/// tail), so the record of the replaced session is published on it, counted
/// and woken for, for the pinned session, and its consumer reads it.
#[test]
fn a_replaced_session_still_publishes_on_its_own_ring() {
    let Rig { host, runner } = rig(4, true);
    let mut publisher = host.publisher();
    let Publish::Published { seq: first } = tx_publish(&mut publisher, 24, good(1)) else {
        panic!("not published");
    };
    let ring_id = publisher.ring_id().unwrap();
    let mut ring = runner.take_ring(ring_id).unwrap();
    let (before, wakes, dropped) = (totals(&host), wake_steps(&host), ring.dropped());

    let replaced;
    {
        let mut tap = publisher.sampled_tx_tap::<SAMPLED_TAP>().unwrap();
        assert!(tap.decide(1, 0).is_some());
        replaced = install(&host, 2);
        assert_eq!(tap.generation(), 1);
        assert_eq!(
            tap.publish(24, |_, _, reservation, _| {
                reservation
                    .append(&[2; 24])
                    .map_err(TxCommitDirectError::Ring)
            }),
            Publish::Published { seq: first + 1 }
        );
    }
    assert_eq!(replaced.map(|session| session.generation), Some(1));
    assert_eq!(moved(&before, &totals(&host)), [1, 48, 0, 0, 0, 0]);
    // The pinned session 1's consumer is parked: its owed step is counted.
    assert_eq!(wake_steps(&host), wakes + 1);
    assert_eq!(publisher.ring_id(), Some(ring_id));

    // Session 1's consumer reads both records, nothing lost.
    assert_eq!(
        drain(&mut ring),
        [
            Item::Record {
                seq: first,
                payload: padded(1),
            },
            Item::Record {
                seq: first + 1,
                payload: padded(2),
            },
        ]
    );
    assert_eq!(ring.dropped(), dropped);
    // The ring was not cut over: session 2's consumer is not served yet.
    let second = attach_current(&host, 2);
    let mut later = second.take_ring(ring_id).unwrap();
    assert!(matches!(later.poll().unwrap(), FeedPoll::Inactive));
}

/// Refused before any offer: a record longer than the ring carries, a
/// stale offer, and no free pool ring. No loss on the ring, no sequence, no
/// wake step; a stale offer counts `stale`, a missing ring
/// `dropped_no_ring`.
///
/// The stale offer is a real one through [`TxTap::publish`]: a tap pinned
/// session 1 on a publisher that holds no ring yet; meanwhile session 2 was
/// installed, and another publisher cut the lowest free pool ring over to
/// it with a record and released it. The tap's first offer claims that
/// ring, whose producer refuses session 1's tail before `fill` runs.
/// Installing a session alone makes no offer stale (see
/// `a_replaced_session_still_publishes_on_its_own_ring`).
#[test]
fn refused_before_the_offer_owes_no_wake() {
    let Rig {
        host,
        runner: _runner,
    } = rig(4, true);
    let mut publisher = host.publisher();
    assert!(matches!(
        tx_publish(&mut publisher, 24, good(1)),
        Publish::Published { .. }
    ));
    let (before, wakes) = (totals(&host), wake_steps(&host));
    let too_large = host.max_feed_body() + 16;
    assert_eq!(
        tx_publish(&mut publisher, too_large, |_, _| panic!("filled")),
        Publish::TooLarge
    );
    assert_eq!(moved(&before, &totals(&host)), [0; 6]);
    assert_eq!(wake_steps(&host), wakes);

    // A stale offer: `late` holds no ring when its tap pins session 1.
    let mut late = host.publisher();
    assert_eq!(late.ring_id(), None);
    // `_second`, session 2's runner, is kept attached to the end.
    let (replaced, ring_id, cut_over, _second, mut ring, dropped) = {
        let mut tap = late.sampled_tx_tap::<SAMPLED_TAP>().unwrap();
        assert!(tap.decide(1, 0).is_some());
        let replaced = install(&host, 2);
        // Another publisher's record of session 2 cuts the lowest free
        // pool ring over; dropping the publisher releases that ring.
        let (cut_over, ring_id) = {
            let mut other = host.publisher();
            let Publish::Published { seq } = tx_publish(&mut other, 24, good(6)) else {
                panic!("not published");
            };
            (seq, other.ring_id().unwrap())
        };
        let second = attach_current(&host, 2);
        let ring = second.take_ring(ring_id).unwrap();
        let (before, wakes, dropped) = (totals(&host), wake_steps(&host), ring.dropped());
        assert_eq!(tap.generation(), 1);
        assert_eq!(
            tap.publish(24, |_, _, _, _| panic!("filled")),
            Publish::Stale
        );
        assert_eq!(moved(&before, &totals(&host)), [0, 0, 0, 0, 0, 1]);
        // Not owed: the pinned session 1, whose consumer is parked, was
        // not woken for.
        assert_eq!(wake_steps(&host), wakes);
        assert_eq!(ring.dropped(), dropped);
        (replaced, ring_id, cut_over, second, ring, dropped)
    };
    assert_eq!(replaced.map(|session| session.generation), Some(1));
    // The tap claimed exactly the ring that was cut over.
    assert_eq!(late.ring_id(), Some(ring_id));
    // The refusal used no sequence: the next record of session 2 follows.
    assert_eq!(
        tx_publish(&mut late, 24, good(7)),
        Publish::Published { seq: cut_over + 1 }
    );
    assert_eq!(
        drain(&mut ring),
        [
            Item::Record {
                seq: cut_over,
                payload: padded(6),
            },
            Item::Record {
                seq: cut_over + 1,
                payload: padded(7),
            },
        ]
    );
    assert_eq!(ring.dropped(), dropped);

    // Every pool ring claimed by other publishers.
    let mut others = Vec::new();
    loop {
        let mut other = host.publisher();
        let outcome = tx_publish(&mut other, 24, good(4));
        others.push(other);
        match outcome {
            Publish::Published { .. } => {}
            Publish::NoRing => break,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(totals(&host).dropped_no_ring, 1);
}

/// A commit the ring refuses (a `PAD` kind, the one commit refusal a live
/// ring can be made to give) after an accepted offer, finished by
/// `finish_by`: `Failed`, one loss, `post_offer_failed` once and the wake
/// step owed.
#[test]
fn a_refused_commit_is_a_counted_loss() {
    for slots in [4, 0] {
        let Rig { host, runner } = rig(slots, true);
        let mut publisher = host.publisher();
        assert!(matches!(
            tx_publish(&mut publisher, 24, good(1)),
            Publish::Published { .. }
        ));
        let ring = runner.take_ring(publisher.ring_id().unwrap()).unwrap();
        let (before, wakes, dropped) = (totals(&host), wake_steps(&host), ring.dropped());
        let guard = host.session.load();
        let session = guard.as_deref().unwrap();
        let Publisher {
            host: owner,
            ring: claim,
            bucket,
            stat,
            ..
        } = &mut publisher;
        let owner: &Host = owner;
        let producer = &mut claim.as_mut().unwrap().ring.producer;
        let offered = publish_record(
            session.tail(producer.ring_id()),
            producer,
            KIND_PAD,
            24,
            monotonic_ns(),
            |reservation, _| reservation.append(&[7; 24]).map_err(|_| FillError::Failed),
        );
        assert!(offered.wake);
        let outcome = offered.finish_by(owner, session, bucket, &owner.stats.writer(stat));
        assert_eq!(outcome, Publish::Failed, "{slots}");
        assert_eq!(
            moved(&before, &totals(&host)),
            [0, 0, 0, 1, 0, 0],
            "{slots}"
        );
        assert_eq!(wake_steps(&host), wakes + 1, "{slots}");
        assert_eq!(ring.dropped(), dropped + 1, "{slots}");
    }
}

/// The owed wake step is the outcome's (published, full, lost after the
/// offer: owed; stale, too large: not), and it is only a step: with no
/// consumer parked it finds nobody and writes no counter.
#[test]
fn the_owed_wake_is_decided_by_the_outcome_and_only_counted_when_parked() {
    let Rig {
        host,
        runner: _runner,
    } = rig(4, false);
    let mut publisher = host.publisher();
    assert!(matches!(
        tx_publish(&mut publisher, 24, good(1)),
        Publish::Published { .. }
    ));
    let guard = host.session.load();
    let session = guard.as_deref().unwrap();
    let mut offer =
        |max_body: usize, fill: fn(&mut FeedReservation<'_>) -> Result<(), FillError>| {
            let claim = publisher.ring.as_mut().unwrap();
            let producer = &mut claim.ring.producer;
            let offered = publish_record(
                session.tail(producer.ring_id()),
                producer,
                KIND_TX_COMMIT,
                max_body,
                monotonic_ns(),
                |reservation, _| fill(reservation),
            );
            // Finished, so the ring and the counters stay consistent.
            let (outcome, wake) = (offered.outcome, offered.wake);
            let Publisher {
                host, bucket, stat, ..
            } = &mut publisher;
            let host: &Host = host;
            assert_eq!(
                offered.finish_by(host, session, bucket, &host.stats.writer(stat)),
                outcome
            );
            (outcome, wake)
        };
    let published = |r: &mut FeedReservation<'_>| r.append(&[1; 24]).map_err(|_| FillError::Failed);
    assert!(matches!(
        offer(24, published),
        (Publish::Published { .. }, true)
    ));
    assert_eq!(
        offer(24, |_| Err(FillError::Cancelled)),
        (Publish::Cancelled, true)
    );
    assert_eq!(
        offer(24, |_| Err(FillError::Failed)),
        (Publish::Failed, true)
    );
    assert_eq!(
        offer(host.max_feed_body() + 16, published),
        (Publish::TooLarge, false)
    );
    // Not parked: every owed step ran and found nobody.
    assert_eq!(wake_steps(&host), 0);
    assert_eq!(totals(&host).published, 2);
}

/// The wake step a loss owes runs after the counters, for the session the
/// tap pinned, with no ring lock held; and once only.
#[test]
fn a_loss_is_counted_before_its_wake_step_for_the_pinned_session() {
    let Rig {
        host,
        runner: _runner,
    } = rig(4, true);
    let mut publisher = host.publisher();
    assert!(matches!(
        tx_publish(&mut publisher, 24, good(1)),
        Publish::Published { .. }
    ));
    let before = totals(&host);
    let wakes = wake_steps(&host);
    host.stall_next_wake();
    let replaced = thread::scope(|scope| {
        let running = scope.spawn(|| {
            tx_publish(&mut publisher, 24, |_, _| {
                Err(TxCommitDirectError::Body(WireError::Index))
            })
        });
        let stalled = host.stalled_wake(Duration::from_secs(30));
        let counted = totals(&host);
        let free = host.ring_locks_free();
        let replaced = install(&host, 2);
        host.release_stalled_wake();
        assert_eq!(stalled, Some(1), "the pinned session's wake step");
        assert_eq!(free, (true, true));
        assert_eq!(
            moved(&before, &counted),
            [0, 0, 1, 0, 0, 0],
            "counted first"
        );
        assert_eq!(running.join().unwrap(), Publish::Cancelled);
        replaced
    });
    assert_eq!(wake_steps(&host), wakes + 1);
    assert_eq!(replaced.map(|session| session.generation), Some(1));
}

/// A `fill` that has a value refused, rolls the reservation back and
/// encodes again with the layout the refusal names: one record is
/// committed, counted at the retry's aligned length, with no loss and no
/// post-offer cause. Its bytes are those of the same record encoded once
/// on a clean reservation, padding included, though the ring's words held
/// the refused attempt.
#[test]
fn a_rolled_back_value_and_its_retry_publish_one_record() {
    for slots in [4, 0] {
        let Rig { host, runner } = rig(slots, true);
        let mut publisher = host.publisher();
        assert!(matches!(
            tx_publish(&mut publisher, 24, good(1)),
            Publish::Published { .. }
        ));
        let mut ring = runner.take_ring(publisher.ring_id().unwrap()).unwrap();
        let _ = drain(&mut ring);
        let prefix = FeedPrefix {
            publish_ns: 1,
            slot: 2,
            bank_id: 3,
            commit_seq: 4,
        };
        let fixed = TxCommit {
            prefix,
            tx_index: 5,
            ..TxCommit::ZERO
        };
        let kept = AccountWrite {
            pubkey: [1; 32],
            owner: [2; 32],
            lamports: 1,
            data_len: 8,
            ..AccountWrite::ZERO
        };
        let refused = AccountWrite {
            pubkey: [3; 32],
            acct_flags: ACCT_MISSING,
            ..AccountWrite::ZERO
        };
        let data = [0xAB; 8];
        let len = TxCommit::SIZE + AccountWrite::SIZE + 8;
        let whole = TxCommitLayout {
            body: None,
            num_writes: 2,
            writes_truncated: false,
            total: len + AccountWrite::SIZE,
        };
        let effective = TxCommitLayout {
            num_writes: 1,
            writes_truncated: true,
            total: len,
            ..whole
        };
        let (before, wakes, dropped) = (totals(&host), wake_steps(&host), ring.dropped());
        let outcome = tx_publish(&mut publisher, whole.total, |scratch, reservation| {
            let first = encode_tx_commit_grouped(
                reservation,
                scratch,
                POLICY_1,
                &prefix,
                &fixed,
                &whole,
                |e| {
                    e.write(&kept, &data)?;
                    e.write(&refused, &[])
                },
            );
            assert_eq!(
                first,
                Err(TxCommitDirectError::Write {
                    written: 1,
                    len,
                    error: WireError::Flags,
                })
            );
            assert_eq!(reservation.written(), 0, "rolled back");
            encode_tx_commit_grouped(
                reservation,
                scratch,
                POLICY_1,
                &prefix,
                &fixed,
                &effective,
                |e| e.write(&kept, &data),
            )
            .map(|_| ())
        });
        assert!(matches!(outcome, Publish::Published { .. }), "{outcome:?}");
        let charged = u64::from(record_len(len).unwrap());
        assert_eq!(
            moved(&before, &totals(&host)),
            [1, charged, 0, 0, 0, 0],
            "{slots}"
        );
        assert_eq!(wake_steps(&host), wakes + 1, "{slots}");
        assert_eq!(ring.dropped(), dropped, "{slots}");

        // The same record in one attempt, directly.
        let again = tx_publish(&mut publisher, len, |_, reservation| {
            encode_tx_commit_direct(reservation, &fixed, &effective, |e| e.write(&kept, &data))
                .map(|_| ())
        });
        assert!(matches!(again, Publish::Published { .. }));
        let items = drain(&mut ring);
        let [
            Item::Record {
                seq: first,
                payload: retried,
            },
            Item::Record {
                seq: second,
                payload: once,
            },
        ] = &items[..]
        else {
            panic!("{slots}: {items:?}");
        };
        assert_eq!(*second, first + 1);
        assert_eq!(retried, once, "{slots}");
        assert_eq!(retried.len() as u64, charged - 16);
        assert!(retried[len..].iter().all(|byte| *byte == 0), "padding");
        let view = TxCommitView::parse(retried, Framing::RingPayload).unwrap();
        assert_eq!(view.fixed.prefix, prefix);
        assert!(view.fixed.writes_truncated() && view.fixed.body_omitted());
        assert_eq!(view.writes().count(), 1);
    }
}

/// One owned slot handed from publisher to publisher while a status reader
/// watches: each holder writes it exclusively, continues from what the one
/// before stored, and the totals the reader sees never go back and end
/// exact. A second publisher at the same time counts into the overflow
/// slot with read-modify-writes.
#[test]
fn a_slot_passed_between_publishers_loses_nothing() {
    const HOLDERS: u64 = 8;
    const CALLS: u64 = 50;
    let Rig {
        host,
        runner: _runner,
    } = rig(1, false);
    let done = AtomicBool::new(false);
    let (published, last_seen) = thread::scope(|scope| {
        let reader = scope.spawn(|| {
            let mut last = 0u64;
            loop {
                let finished = done.load(Relaxed);
                let published = host.status().totals.published;
                assert!(published >= last, "{published} after {last}");
                last = published;
                if finished {
                    return last;
                }
            }
        });
        let mut published = 0u64;
        for holder in 0..HOLDERS {
            let mut owner = host.publisher();
            let mut overflow = host.publisher();
            {
                let mut tap = owner.sampled_tx_tap::<SAMPLED_TAP>().unwrap();
                assert!(tap.has_exclusive_stats(), "holder {holder}");
            }
            {
                let mut tap = overflow.sampled_tx_tap::<SAMPLED_TAP>().unwrap();
                assert!(!tap.has_exclusive_stats(), "holder {holder}");
            }
            for _ in 0..CALLS {
                for publisher in [&mut owner, &mut overflow] {
                    if matches!(
                        tx_publish(publisher, 24, good(5)),
                        Publish::Published { .. }
                    ) {
                        published += 1;
                    }
                }
            }
            drop(owner);
            drop(overflow);
            assert_eq!(host.stats.claims(0), holder + 1);
        }
        done.store(true, Relaxed);
        (published, reader.join().unwrap())
    });
    let totals = totals(&host);
    assert_eq!(totals.published, published);
    assert_eq!(last_seen, published);
    assert_eq!(totals.bytes, 48 * published);
    // Two taps a call of each publisher's: the activity check, then a hit.
    assert_eq!(totals.taps, 2 * HOLDERS * CALLS + 2 * HOLDERS);
    assert_eq!(
        host.stats.slot(0).published.load(Relaxed) + host.stats.shared().published.load(Relaxed),
        published
    );
    assert!(!host.stats.in_use(0));
}

/// The staged record of an oversized call: a cleared body, and the
/// outcomes, losses, causes and wakes of `publish_with_filter` on the same
/// host.
#[test]
fn the_cleared_staged_publish_has_the_outcomes_of_publish_with_filter() {
    let Rig { host, runner } = rig(4, true);
    let mut publisher = host.publisher();
    let too_large = host.max_feed_body() + 16;
    let before = totals(&host);
    let wakes = wake_steps(&host);
    {
        let mut tap = publisher.sampled_tx_tap::<SAMPLED_TAP>().unwrap();
        assert!(tap.decide(4, 0).is_some());
        let first = tap.publish_staged_cleared(144, |filter, body, _| {
            assert_eq!(filter.sub_version(), 1);
            body.fill(7);
            Some(144)
        });
        assert!(matches!(first, Publish::Published { .. }), "{first:?}");
        let second = tap.publish_staged_cleared(144, |_, body, _| {
            assert_eq!(body.len(), 144);
            assert!(body.iter().all(|byte| *byte == 0));
            Some(144)
        });
        assert!(matches!(second, Publish::Published { .. }), "{second:?}");
        assert_eq!(
            tap.publish_staged_cleared(144, |_, _, _| None),
            Publish::Cancelled
        );
        assert_eq!(
            tap.publish_staged_cleared(144, |_, _, _| Some(145)),
            Publish::Failed
        );
        assert_eq!(
            tap.publish_staged_cleared(too_large, |_, _, _| Some(144)),
            Publish::TooLarge
        );
    }
    let staged = totals(&host);
    assert_eq!(moved(&before, &staged), [2, 2 * 160, 1, 1, 0, 0]);
    assert_eq!(wake_steps(&host), wakes + 4);
    let ring = runner.take_ring(publisher.ring_id().unwrap()).unwrap();
    assert_eq!(ring.dropped(), 2);
    {
        let mut tap = publisher.tap().unwrap();
        assert_eq!(
            tap.publish_with_filter(KIND_TX_COMMIT, 144, |_, _, _| None),
            Publish::Cancelled
        );
        assert_eq!(
            tap.publish_with_filter(KIND_TX_COMMIT, 144, |_, _, _| Some(145)),
            Publish::Failed
        );
        assert_eq!(
            tap.publish_with_filter(KIND_TX_COMMIT, too_large, |_, _, _| Some(144)),
            Publish::TooLarge
        );
    }
    assert_eq!(moved(&staged, &totals(&host)), [0, 0, 1, 1, 0, 0]);
    assert_eq!(wake_steps(&host), wakes + 6);
    assert_eq!(ring.dropped(), 4);
}

/// The subscription activity record of the session thread is untouched:
/// a fixed ring still publishes and counts through the target's path.
#[test]
fn the_fixed_rings_are_untouched() {
    let Rig {
        host,
        runner: _runner,
    } = rig(4, true);
    let guard = host.session.load();
    let session = guard.as_deref().unwrap();
    let mut bucket = TokenBucket::new(monotonic_ns());
    let outcome = host.publish_subscription_active(session, &mut bucket, 1, 1);
    assert!(matches!(outcome, FixedOutcome::Published(_)), "{outcome:?}");
    assert_eq!(totals(&host).published, 1);
}

// ----- The sampled charge -----

/// An independent SplitMix64: the reference generator, a Weyl state
/// advanced by γ before each output.
struct Reference(u64);

impl Reference {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Sets an explicit seed under which the next tap (the publisher's
/// ordinal as it is) is `sampled` or not: the first such seed from 0,
/// found with the sampler's own draw.
fn steer(publisher: &mut Publisher, sampled: bool) {
    let ordinal = publisher.tx_attached_calls();
    let seed = (0u64..)
        .find(|seed| Publisher::tx_sample_is_sampled(*seed, ordinal) == sampled)
        .unwrap();
    publisher.set_tx_sample_seed(seed);
}

fn make_next_sampled(publisher: &mut Publisher) {
    steer(publisher, true);
}

fn make_next_unsampled(publisher: &mut Publisher) {
    steer(publisher, false);
}

type Charge = Option<(bool, bool, u64, u64)>;

/// One counted tap, decided with `(matching, filtered)` or dropped
/// undecided: the tap clock reads it took and its recorded charge.
fn counted(publisher: &mut Publisher, decision: Option<(u64, u64)>) -> (u64, Charge) {
    counted_as::<COUNTED_TAP>(publisher, decision)
}

fn counted_as<const MODE: u8>(
    publisher: &mut Publisher,
    decision: Option<(u64, u64)>,
) -> (u64, Charge) {
    let before = Publisher::tx_counting_clock_reads();
    {
        let mut tap = publisher.sampled_tx_tap::<MODE>().expect("attached");
        if let Some((matching, filtered)) = decision {
            let _ = tap.decide(matching, filtered);
        }
    }
    (
        Publisher::tx_counting_clock_reads() - before,
        Publisher::take_tx_charge(),
    )
}

#[test]
fn the_four_tap_shapes_read_the_clock_as_designed() {
    let host = host();
    let _ = install(&host, 1);
    subscribe(&host, 1);
    let mut publisher = host.publisher();
    Publisher::set_tx_counting_clock(T0, 1_000);
    let seq = host.seq_watermark();
    let before = totals(&host);

    make_next_unsampled(&mut publisher);
    let miss = (false, false, 0, 0);
    assert_eq!(counted(&mut publisher, Some((0, 3))), (0, Some(miss)));
    make_next_unsampled(&mut publisher);
    let hit = (false, true, 0, 1_000);
    assert_eq!(counted(&mut publisher, Some((2, 0))), (2, Some(hit)));
    make_next_sampled(&mut publisher);
    let sampled_miss = (true, false, 1_000, 0);
    assert_eq!(
        counted(&mut publisher, Some((0, 1))),
        (2, Some(sampled_miss))
    );
    make_next_sampled(&mut publisher);
    let sampled_hit = (true, true, 1_000, 1_000);
    assert_eq!(
        counted(&mut publisher, Some((1, 0))),
        (3, Some(sampled_hit))
    );
    // Dropped before a decision: a miss decided at the drop.
    make_next_unsampled(&mut publisher);
    assert_eq!(counted(&mut publisher, None), (0, Some(miss)));
    make_next_sampled(&mut publisher);
    assert_eq!(counted(&mut publisher, None), (2, Some(sampled_miss)));

    drop(publisher);
    let after = totals(&host);
    assert_eq!(after.taps - before.taps, 6);
    assert_eq!(after.filtered - before.filtered, 4);
    assert_eq!(
        after.tap_ns - before.tap_ns,
        1_000 + 64_000 + (64_000 + 1_000) + 64_000
    );
    assert_eq!(host.seq_watermark() - seq, 3);
    assert_eq!(after.published, before.published);
    assert_eq!(host.take_detach(1), None);
}

/// The draw is SplitMix64 itself: its published first outputs from seed
/// 0, and an independent stateful generator for every seed.
#[test]
fn the_draw_is_the_indexed_splitmix64_stream() {
    // SplitMix64 from 0: 0xE220A8397B1DCDAF, 0x6E789E6AA1B965F4.
    assert_eq!(splitmix64(0), 0xE220_A839_7B1D_CDAF);
    assert_eq!(Publisher::tx_sample_position(0, 0), 0x2F);
    assert_eq!(Publisher::tx_sample_position(0, 1), 0x34);
    for seed in SEEDS.into_iter().chain([u64::MAX, 0x1234_5678]) {
        let mut reference = Reference(seed);
        for block in 0..4_096u64 {
            let expected = u8::try_from(reference.next() & 63).unwrap();
            assert_eq!(Publisher::tx_sample_position(seed, block), expected);
        }
    }
    // 2⁶⁴ ordinals are 2⁵⁸ blocks: the last block's state, then block 0
    // again after the wrap.
    let last = (1u64 << 58) - 1;
    assert_eq!(
        Publisher::tx_sample_position(7, last),
        u8::try_from(splitmix64(7u64.wrapping_add(last.wrapping_mul(GAMMA))) & 63).unwrap()
    );
}

/// Records whether each of `calls` attached counted taps (alternately hits
/// and misses) was sampled, checking the charge record agrees.
fn schedule(publisher: &mut Publisher, calls: u64) -> Vec<bool> {
    (0..calls)
        .map(|call| {
            let matching = u64::from(call % 3 == 0);
            let mut tap = publisher.sampled_tx_tap::<COUNTED_TAP>().unwrap();
            // Known at entry, before any outcome.
            let at_entry = tap.sampled();
            let _ = tap.decide(matching, 1 - matching);
            drop(tap);
            let charge = Publisher::take_tx_charge().unwrap();
            assert_eq!((charge.0, charge.1), (at_entry, matching == 1));
            at_entry
        })
        .collect()
}

/// Exactly one ordinal of every block is sampled, at the reference
/// generator's position, from a mid-block start through partial first and
/// last blocks and a session replacement, whatever the calls select.
#[test]
fn the_fresh_schedule_samples_one_drawn_position_per_block() {
    let host = host();
    Publisher::set_tx_counting_clock(T0, 10);
    let mut retired = Vec::new();
    let mut generation = 0;
    for seed in SEEDS {
        generation += 1;
        retired.push(install(&host, generation));
        subscribe(&host, generation);
        let mut publisher = host.publisher();
        publisher.set_tx_sample_seed(seed);
        // Mid-block 5: 64·5 + 37.
        let start = 64 * 5 + 37;
        publisher.set_tx_attached_calls(start);
        let mut flags = schedule(&mut publisher, 100);
        // Block 7 (448..512) is unfinished: it carries over the
        // replacement.
        generation += 1;
        retired.push(install(&host, generation));
        subscribe(&host, generation);
        flags.extend(schedule(&mut publisher, 150));
        assert_eq!(publisher.tx_attached_calls(), start + 250);

        let mut reference = Reference(seed);
        let positions: Vec<u64> = (0..16).map(|_| reference.next() & 63).collect();
        let expected: Vec<bool> = (start..start + 250)
            .map(|ordinal| ordinal & 63 == positions[usize::try_from(ordinal >> 6).unwrap()])
            .collect();
        assert_eq!(flags, expected, "seed {seed:#x}");
        // Blocks 5 (partial) to 9 (partial): one per whole block.
        for block in 6..9u64 {
            let in_block = (block * 64..block * 64 + 64)
                .filter(|ordinal| flags[usize::try_from(ordinal - start).unwrap()])
                .count();
            assert_eq!(in_block, 1);
        }
        let (checkpoint_seed, explicit, attached, drawn, position) =
            publisher.tx_sampler_checkpoint();
        assert_eq!(
            (checkpoint_seed, explicit, attached),
            (Some(seed), true, start + 250)
        );
        assert_eq!(drawn, Some((start + 249) >> 6));
        assert_eq!(
            u64::from(position),
            positions[usize::try_from(drawn.unwrap()).unwrap()]
        );
    }
    drop(retired);
}

/// The ordinal wraps to block 0 and its draw.
#[test]
fn the_ordinal_wraps_to_block_0() {
    let host = host();
    let _ = install(&host, 1);
    Publisher::set_tx_counting_clock(T0, 10);
    let seed = SEEDS[1];
    let mut publisher = host.publisher();
    publisher.set_tx_sample_seed(seed);
    let start = u64::MAX - 2;
    publisher.set_tx_attached_calls(start);
    let flags = schedule(&mut publisher, 70);
    let expected: Vec<bool> = (0..70u64)
        .map(|call| Publisher::tx_sample_is_sampled(seed, start.wrapping_add(call)))
        .collect();
    assert_eq!(flags, expected);
    assert_eq!(publisher.tx_attached_calls(), 67);
    // Ordinals 0..64 are block 0: exactly one sampled.
    assert_eq!(flags[3..67].iter().filter(|flag| **flag).count(), 1);
    assert_eq!(publisher.tx_sampler_checkpoint().3, Some(1));
}

/// A publisher's own seed: mixed on its first draw only, from its
/// construction clock value and slot; never on an inactive host.
#[test]
fn the_derived_seed_is_mixed_on_the_first_draw() {
    let host = host();
    let mut first = host.publisher();
    let second = host.publisher();
    // Inactive: the sampler is not touched.
    assert!(first.sampled_tx_tap::<COUNTED_TAP>().is_none());
    assert_eq!(first.tx_sampler_checkpoint(), (None, false, 0, None, 0));
    let _ = install(&host, 1);
    Publisher::set_tx_counting_clock(T0, 10);
    drop(first.sampled_tx_tap::<COUNTED_TAP>().unwrap());
    let (seed, explicit, attached, drawn, position) = first.tx_sampler_checkpoint();
    let seed = seed.unwrap();
    assert!(!explicit);
    assert_eq!((attached, drawn), (1, Some(0)));
    assert_eq!(position, Publisher::tx_sample_position(seed, 0));
    let born = first.sampler.born_ns;
    let slot = u64::try_from(first.stat.index()).unwrap();
    assert_eq!(seed, sample_seed(born, slot));
    // Another slot, another seed.
    assert_ne!(second.stat.index(), first.stat.index());
    assert_eq!(second.tx_sampler_checkpoint().0, None);
    drop(first);
    // A new publisher counts from 0.
    assert_eq!(host.publisher().tx_attached_calls(), 0);
}

/// Active, but no session at the pin load: the block is drawn and kept, no
/// ordinal is taken, nothing is counted or charged; a sampled attempt
/// wastes its entry stamp. The retry takes the same ordinal at the same
/// position.
#[test]
fn a_failed_pin_takes_no_ordinal_and_keeps_the_draw() {
    let host = host();
    let session = install(&host, 1);
    assert!(session.is_none());
    let current = host.session.load_full().unwrap();
    let mut publisher = host.publisher();
    Publisher::set_tx_counting_clock(T0, 10);
    for sampled in [true, false] {
        publisher.set_tx_attached_calls(64 * 3 + 10);
        steer(&mut publisher, sampled);
        let before = totals(&host);
        // The session cleared between the activity check and the pins
        // (here without clearing the flag: the race, made still).
        host.session.store(None);
        assert!(host.is_active());
        let reads = Publisher::tx_counting_clock_reads();
        assert!(publisher.sampled_tx_tap::<COUNTED_TAP>().is_none());
        assert_eq!(
            Publisher::tx_counting_clock_reads() - reads,
            u64::from(sampled)
        );
        assert_eq!(Publisher::take_tx_charge(), None);
        let checkpoint = publisher.tx_sampler_checkpoint();
        assert_eq!((checkpoint.2, checkpoint.3), (64 * 3 + 10, Some(3)));
        assert_eq!(totals(&host), before);
        // Retried with the session back: the same ordinal, position and
        // outcome.
        host.session.store(Some(Arc::clone(&current)));
        let (_, charge) = counted(&mut publisher, Some((0, 1)));
        assert_eq!(charge.unwrap().0, sampled);
        assert_eq!(publisher.tx_sampler_checkpoint().4, checkpoint.4);
        assert_eq!(publisher.tx_attached_calls(), 64 * 3 + 11);
    }
}

/// The comparator of the archived permanent phase (mode 4): `ordinal mod
/// 64` equal to the phase, whatever the calls select; the seed is never
/// drawn.
#[test]
fn the_permanent_phase_comparator_samples_its_phase() {
    let host = host();
    let _ = install(&host, 1);
    subscribe(&host, 1);
    let mut publisher = host.publisher();
    publisher.set_tx_sample_phase(17);
    Publisher::set_tx_counting_clock(T0, 10);
    let mut sampled = Vec::new();
    for call in 0..256u64 {
        let matching = u64::from(call % 3 == 0);
        let mut tap = publisher.sampled_tx_tap::<FIXED_TAP>().unwrap();
        let at_entry = tap.sampled();
        let _ = tap.decide(matching, 1 - matching);
        drop(tap);
        let charge = Publisher::take_tx_charge().unwrap();
        assert_eq!((charge.0, charge.1), (at_entry, matching == 1));
        if at_entry {
            sampled.push(call);
        }
    }
    assert_eq!(sampled, [17, 81, 145, 209]);
    assert_eq!(publisher.tx_attached_calls(), 256);
    assert_eq!(publisher.tx_sampler_checkpoint().0, None);
}

/// The ordinary tap takes no ordinal, reads no counting clock and records
/// no charge.
#[test]
fn the_plain_tap_is_untouched_by_the_sampler() {
    let host = host();
    let _ = install(&host, 1);
    let mut publisher = host.publisher();
    Publisher::set_tx_counting_clock(T0, 10);
    let _ = Publisher::take_tx_charge();
    let before = totals(&host);
    {
        let tap = publisher.tap().unwrap();
        tap.note_filtered();
        tap.note_filtered();
    }
    assert_eq!(publisher.tx_attached_calls(), 0);
    assert_eq!(Publisher::tx_counting_clock_reads(), 0);
    assert_eq!(Publisher::take_tx_charge(), None);
    let after = totals(&host);
    assert_eq!(after.taps - before.taps, 1);
    assert_eq!(after.filtered - before.filtered, 2);
}

/// An unsampled miss is never measured, however long; a sampled prefix of
/// exactly the share of five windows (weighted) is within it; with 1 ns more
/// the first measured call of a later window posts the pinned generation's
/// detach, once.
#[test]
fn only_measured_time_over_the_share_detaches() {
    let host = host();
    let _ = install(&host, 1);
    subscribe(&host, 1);
    let mut publisher = host.publisher();
    Publisher::set_tx_counting_clock(T0, S);
    make_next_unsampled(&mut publisher);
    assert_eq!(counted(&mut publisher, Some((0, 1))).0, 0);
    assert_eq!(host.take_detach(1), None);

    let share = 5 * LIMIT;
    Publisher::set_tx_counting_clock(T0, share / 64);
    make_next_sampled(&mut publisher);
    let exact = (true, false, share / 64, 0);
    assert_eq!(counted(&mut publisher, Some((0, 1))), (2, Some(exact)));
    assert_eq!(host.take_detach(1), None);
    assert_eq!(host.stats.take_max_window_tap_ns(), share);

    Publisher::set_tx_counting_clock(T0 + S / 2, 1);
    make_next_unsampled(&mut publisher);
    let over = (false, true, 0, 1);
    assert_eq!(counted(&mut publisher, Some((1, 0))), (2, Some(over)));
    assert_eq!(host.take_detach(1), None, "the window is open");
    assert_eq!(host.stats.take_max_window_tap_ns(), share + 1);

    // An unsampled miss of the next window charges and closes nothing.
    Publisher::set_tx_counting_clock(T0 + S, 1);
    make_next_unsampled(&mut publisher);
    assert_eq!(counted(&mut publisher, Some((0, 1))).0, 0);
    assert_eq!(host.take_detach(1), None);
    make_next_unsampled(&mut publisher);
    assert_eq!(counted(&mut publisher, Some((1, 0))), (2, Some(over)));
    assert_eq!(host.take_detach(1), Some(DetachReason::Budget));
    // Latched: the next window is over with it and posts nothing.
    Publisher::set_tx_counting_clock(T0 + 2 * S, 1);
    make_next_unsampled(&mut publisher);
    let _ = counted(&mut publisher, Some((1, 0)));
    assert_eq!(host.take_detach(1), None);
}

/// The tap keeps the session and filter it pinned across a new
/// subscription and a new session; its charge belongs to that generation. A
/// charge that goes over the share asks for the end of that session while it
/// is installed, and of none once it was replaced. The charge hook runs while
/// the pin is still held.
#[test]
fn a_tap_keeps_its_pins_and_its_detach_names_their_generation() {
    // The same charge with its session left installed is the control: it does
    // go over the share.
    for replaced in [false, true] {
        let host = host();
        let _ = install(&host, 1);
        subscribe(&host, 1);
        let first = host.session.load_full().unwrap();
        let mut publisher = host.publisher();
        let installed = Arc::new(std::sync::Mutex::new(Vec::new()));
        {
            let (host, installed) = (Arc::clone(&host), Arc::clone(&installed));
            publisher.set_charge_hook(move || {
                let generation = host
                    .session
                    .load()
                    .as_deref()
                    .map_or(0, |session| session.generation);
                installed.lock().unwrap().push(generation);
            });
        }
        // 2 ms sampled, up to the end of a window: 128 ms weighted, over the
        // share, and the window is closed.
        Publisher::set_tx_counting_clock(T0 + S - 2_000_000, 2_000_000);
        make_next_sampled(&mut publisher);
        {
            let mut tap = publisher.sampled_tx_tap::<COUNTED_TAP>().unwrap();
            assert_eq!(tap.generation(), 1);
            subscribe(&host, 2);
            if replaced {
                let old = install(&host, 2);
                assert_eq!(old.map(|session| session.generation), Some(1));
                subscribe(&host, 3);
            }
            assert_eq!(tap.filter().sub_version(), 1);
            assert_eq!(tap.generation(), 1);
            assert_eq!(tap.decide(0, 1), None);
        }
        let live = if replaced { 2 } else { 1 };
        assert_eq!(*installed.lock().unwrap(), [live], "the hook ran once");
        assert_eq!(
            Publisher::take_tx_charge(),
            Some((true, false, 2_000_000, 0))
        );
        let posted = crate::detach::BudgetCause::TapShare {
            observed_ppm: 25_600,
        };
        // Once replaced, its own session is asked for nothing either.
        assert_eq!(first.budget.take(1), (!replaced).then_some(posted));
        if replaced {
            assert_eq!(host.take_detach(2), None);
            // The successor's own budget starts from nothing: the next
            // window closes without a crossing.
            for at in [T0 + S + 1_000_000, T0 + 2 * S] {
                Publisher::set_tx_counting_clock(at, 1_000);
                make_next_sampled(&mut publisher);
                assert_eq!(counted(&mut publisher, Some((0, 1))).0, 2);
                assert_eq!(host.take_detach(2), None);
            }
            assert!(host.status().attached);
        }
        drop(publisher);
        drop(first);
    }
}

#[test]
fn a_second_decision_stamps_counts_and_reserves_nothing() {
    let host = host();
    let _ = install(&host, 1);
    subscribe(&host, 1);
    let mut publisher = host.publisher();
    Publisher::set_tx_counting_clock(T0, 1_000);
    make_next_sampled(&mut publisher);
    let seq = host.seq_watermark();
    let before = totals(&host);
    {
        let mut tap = publisher.sampled_tx_tap::<COUNTED_TAP>().unwrap();
        assert_eq!(Publisher::tx_counting_clock_reads(), 1);
        // Nothing shared is written before the decision.
        assert_eq!(totals(&host), before);
        assert_eq!(host.seq_watermark(), seq);
        assert_eq!(tap.decide(2, 1), Some(seq));
        assert_eq!(Publisher::tx_counting_clock_reads(), 2);
        assert_eq!(tap.decide(5, 7), None);
        // Decided: returns before counting the fallback.
        assert_eq!(tap.decide_oversized(0, 9), None);
        assert_eq!(Publisher::tx_counting_clock_reads(), 2);
    }
    assert_eq!(Publisher::tx_counting_clock_reads(), 3);
    assert_eq!(host.seq_watermark(), seq + 2);
    let after = totals(&host);
    assert_eq!(after.filtered - before.filtered, 1);
    assert_eq!(after.taps - before.taps, 1);
    assert_eq!(
        Publisher::take_tx_charge(),
        Some((true, true, 1_000, 1_000))
    );
}

/// A sampled hit whose decision is a window boundary: one charge, the
/// weighted prefix in the earlier window, the suffix in the later one.
#[test]
fn one_charge_splits_at_the_boundary_before_weighting() {
    let host = host();
    let _ = install(&host, 1);
    subscribe(&host, 1);
    let mut publisher = host.publisher();
    let boundary = T0 + S;
    Publisher::set_tx_counting_clock(boundary - 1_000, 1_000);
    make_next_sampled(&mut publisher);
    let charge = (true, true, 1_000, 1_000);
    assert_eq!(counted(&mut publisher, Some((1, 0))), (3, Some(charge)));
    assert_eq!(host.stats.take_max_window_tap_ns(), 64_000);
    // The later window holds the suffix only. Both count: what is left to
    // exactly 2% of five windows is less by the prefix and the suffix.
    let share = 5 * LIMIT;
    Publisher::set_tx_counting_clock(boundary + S / 2, share - 64_000 - 1_000);
    make_next_unsampled(&mut publisher);
    let _ = counted(&mut publisher, Some((1, 0)));
    assert_eq!(host.stats.take_max_window_tap_ns(), share - 64_000);
    // Its close, by a hit of 1 ns, finds the share and not more.
    Publisher::set_tx_counting_clock(boundary + S, 1);
    make_next_unsampled(&mut publisher);
    let _ = counted(&mut publisher, Some((1, 0)));
    assert_eq!(host.take_detach(1), None);
    // The close of that one has the nanosecond with it.
    Publisher::set_tx_counting_clock(boundary + 2 * S, 1);
    make_next_unsampled(&mut publisher);
    let _ = counted(&mut publisher, Some((1, 0)));
    assert_eq!(host.take_detach(1), Some(DetachReason::Budget));
}

/// The event delta of `tap_ns` saturates; the cumulative counter wraps as
/// it always did, on an owned slot and on the overflow slot.
#[test]
fn weighted_tap_time_saturates_and_the_total_wraps() {
    for slots in [4, 0] {
        let host = Host::new(config(slots)).unwrap();
        let _ = install(&host, 1);
        let mut publisher = host.publisher();
        assert_eq!(totals(&host).tap_ns, 0);
        for round in 1..=2u64 {
            Publisher::set_tx_counting_clock(0, u64::MAX / 2);
            make_next_sampled(&mut publisher);
            let charge = (true, false, u64::MAX / 2, 0);
            assert_eq!(counted(&mut publisher, Some((0, 0))), (2, Some(charge)));
            let expected = (0..round).fold(0u64, |total, _| total.wrapping_add(u64::MAX));
            assert_eq!(totals(&host).tap_ns, expected, "{slots}");
        }
    }
}

/// The weighted prefix charge of 128 attached misses (2 blocks) whose
/// prefix is 100 µs at `ordinal mod 64 == 5` and 10 ns otherwise, on tap
/// mode `MODE` of a fresh publisher prepared by `prepare`.
fn periodic_trace<const MODE: u8>(host: &Arc<Host>, prepare: impl FnOnce(&mut Publisher)) -> u64 {
    let mut publisher = host.publisher();
    prepare(&mut publisher);
    let mut now = T0;
    let mut weighted = 0u64;
    for call in 0..128u64 {
        let step = if call % 64 == 5 { 100_000 } else { 10 };
        Publisher::set_tx_counting_clock(now, step);
        let (_, charge) = counted_as::<MODE>(&mut publisher, Some((0, 1)));
        let (_, _, prefix_ns, _) = charge.unwrap();
        weighted += prefix_ns * 64;
        now += 3 * step + 1_000;
    }
    weighted
}

/// A strictly periodic workload aliases with a permanent phase (mode 4, the
/// archived comparator): a call that is expensive every 64th time is
/// charged at 64 times its prefix at one phase, never at another.
#[test]
fn a_period_64_workload_aliases_with_a_permanent_phase() {
    let host = host();
    let _ = install(&host, 1);
    subscribe(&host, 1);
    let at_phase = |phase: u8| {
        periodic_trace::<FIXED_TAP>(&host, |publisher| publisher.set_tx_sample_phase(phase))
    };
    assert_eq!(at_phase(5), 2 * 64 * 100_000);
    assert_eq!(at_phase(6), 2 * 64 * 10);
}

/// The same trace on the fresh draw (mode 2): each block is charged at its
/// own drawn position, exactly as the draw function says.
#[test]
fn the_same_trace_on_the_fresh_draw_follows_each_block() {
    let host = host();
    let _ = install(&host, 1);
    subscribe(&host, 1);
    for seed in SEEDS {
        let weighted =
            periodic_trace::<COUNTED_TAP>(&host, |publisher| publisher.set_tx_sample_seed(seed));
        let expected: u64 = (0..2u64)
            .map(|block| {
                let expensive = Publisher::tx_sample_position(seed, block) == 5;
                64 * if expensive { 100_000 } else { 10 }
            })
            .sum();
        assert_eq!(weighted, expected, "seed {seed:#x}");
    }
}
