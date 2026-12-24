//! The host through its normal entry points: a real runner attaches over
//! the control socket, maps V and R with `RunnerRegions` and consumes the
//! rings with the WP1 consumers.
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
        access::{Load32, Load64},
        control::{DetachReason, RejectCode},
        layout::{RING_EVENTS, RING_STANDALONE_STORES, VALIDATOR_STATE_DETACHED},
        park::WaitWord,
        wire::{
            BankEventKind, DirectError, FeedRecord, KIND_ACCOUNT_WRITE, KIND_BANK_EVENT,
            KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT,
        },
    },
    mev_host::{EventOutcome, Host, HostError, Publish, StandaloneOutcome},
    std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering::Relaxed},
            mpsc,
        },
        thread,
        time::Duration,
    },
};

const BODY: usize = 64;

fn fill_zero(_: &mut [u8], _: u64) -> Option<usize> {
    Some(BODY)
}

#[test]
fn attach_hands_over_regions_and_is_promoted_when_ready() {
    let dir = TestDir::new();
    let mut config = config(&dir);
    config.identity = Arc::new(|| [7u8; 32]);
    let host = start(config);
    assert!(host.status().accepting);
    assert!(!host.is_active());

    let runner = greet(&dir.socket()).runner();
    assert_eq!(runner.generation, 1);
    assert_eq!(runner.identity, [7u8; 32]);
    // Not promoted before runner_ready.
    thread::sleep(Duration::from_millis(20));
    assert!(!host.status().attached);
    runner.control.announce_ready();
    wait_until("promotion", || host.is_active());
    assert_eq!(runner.control.generation.load_seq_cst(), 1);
    assert_eq!(host.status().totals.attaches, 1);
    host.shutdown();
    assert!(!dir.socket().exists());
}

#[test]
fn tap_publishes_on_a_pool_ring() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let runner = attach(&host, &dir.socket());
    let mut publisher = host.publisher();
    let seq = {
        let tap = publisher.tap().unwrap();
        assert_eq!(tap.generation(), 1);
        tap.reserve_seq(1)
    };
    let outcome = publisher
        .tap()
        .unwrap()
        .publish(KIND_TX_COMMIT, BODY, fill_zero);
    assert!(matches!(outcome, Publish::Published { .. }), "{outcome:?}");
    assert_eq!(publisher.ring_id(), Some(POOL_RING));
    let mut ring = runner.ring(POOL_RING);
    let payload = wait_record(&mut ring, KIND_TX_COMMIT);
    assert_eq!(payload.len(), BODY);
    assert!(host.status().commit_seq > seq);
    let totals = host.status().totals;
    assert_eq!(totals.published, 1);
    assert_eq!(totals.max_record, (BODY + 16) as u64);
    drop(publisher);
    host.shutdown();
}

#[test]
fn subscription_is_acknowledged_after_old_filter_is_released() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let mut runner = attach(&host, &dir.socket());
    let mut events = runner.ring(RING_EVENTS);
    let mut publisher = host.publisher();
    let tap = publisher.tap().unwrap();
    assert!(!tap.filter().is_subscribed());

    runner.subscribe(5, 0, &[[1u8; 32]]);
    thread::sleep(Duration::from_millis(50));
    assert!(
        drain(&mut events).iter().all(|item| !matches!(
            item,
            Item::Record {
                kind: KIND_SUBSCRIPTION_ACTIVE,
                ..
            }
        )),
        "acknowledged while a tap still held the old filter"
    );
    // A later seq block is above the watermark the acknowledgement carries.
    drop(tap);
    let payload = wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
    let Ok(FeedRecord::SubscriptionActive(active)) =
        FeedRecord::parse_exact(KIND_SUBSCRIPTION_ACTIVE, &payload)
    else {
        panic!("not a SUBSCRIPTION_ACTIVE")
    };
    assert_eq!(active.sub_version, 5);
    assert_eq!(host.status().sub_version, Some(5));
    let tap = publisher.tap().unwrap();
    assert!(tap.filter().is_account(&[1u8; 32]));
    assert!(tap.reserve_seq(1) >= active.prefix.commit_seq);
    drop(tap);
    drop(publisher);
    host.shutdown();
}

#[test]
fn replacement_detaches_the_old_runner_and_retires_its_session() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let mut first = attach(&host, &dir.socket());
    let mut publisher = host.publisher();
    let tap = publisher.tap().unwrap();
    assert_eq!(tap.generation(), 1);

    let second = attach(&host, &dir.socket());
    assert_eq!(second.generation, 2);
    assert_eq!(first.detach_reason(), Some(DetachReason::Replaced));
    // The pinned session stays mapped and listed until the tap ends.
    wait_until("the retire list", || host.status().retired_sessions == 1);
    thread::sleep(Duration::from_millis(20));
    assert_eq!(host.status().retired_sessions, 1);
    drop(tap);
    wait_until("retirement", || host.status().retired_sessions == 0);
    assert_eq!(publisher.tap().unwrap().generation(), 2);
    assert_eq!(
        host.status().totals.detaches[DetachReason::Replaced.to_wire() as usize],
        1
    );
    drop(publisher);
    host.shutdown();
}

#[test]
fn wrong_uid_is_rejected() {
    let dir = TestDir::new();
    let mut config = config(&dir);
    config.runner_uid = Some(nix::unistd::geteuid().as_raw().wrapping_add(1));
    let host = start(config);
    assert_eq!(
        greet(&dir.socket()).reject_code(),
        Some(RejectCode::Credentials)
    );
    assert!(!host.is_active());
    host.shutdown();
}

#[test]
fn malformed_hello_is_rejected_and_host_keeps_serving() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let mut bad_magic = hello_frame();
    bad_magic[8] ^= 0xFF;
    assert_eq!(
        greet_with(&dir.socket(), &bad_magic).reject_code(),
        Some(RejectCode::ProtocolOrVersion)
    );
    // Another protocol major (design 28.7): the major is the upper half of
    // the version word at payload offset 8. Another minor is not refused.
    let mut bad_version = hello_frame();
    bad_version[18] ^= 0xFF;
    assert_eq!(
        greet_with(&dir.socket(), &bad_version).reject_code(),
        Some(RejectCode::ProtocolOrVersion)
    );
    // A validator-only kind as the first frame.
    let mut wrong_kind = hello_frame();
    wrong_kind[4..8].copy_from_slice(&6u32.to_le_bytes());
    wrong_kind.truncate(16);
    wrong_kind[0..4].copy_from_slice(&16u32.to_le_bytes());
    assert_eq!(
        greet_with(&dir.socket(), &wrong_kind).reject_code(),
        Some(RejectCode::ProtocolOrVersion)
    );
    let runner = attach(&host, &dir.socket());
    assert_eq!(runner.generation, 1);
    host.shutdown();
}

#[test]
fn goodbye_and_disconnect_detach() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let mut runner = attach(&host, &dir.socket());
    runner.goodbye();
    wait_until("goodbye", || !host.status().attached);
    assert_eq!(host.status().totals.detaches[7], 1);

    let runner = attach(&host, &dir.socket());
    assert_eq!(runner.generation, 2);
    drop(runner);
    wait_until("disconnect", || !host.status().attached);
    assert_eq!(host.status().totals.detaches[0], 1);
    host.shutdown();
}

#[test]
fn administrative_detach_names_the_attached_generation() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    assert!(!host.request_detach(), "nothing attached");
    // No request was left behind for the first session.
    let mut runner = attach(&host, &dir.socket());
    assert!(runner.quiet_for(Duration::from_millis(50)));
    assert!(host.is_active());
    assert!(host.request_detach());
    assert_eq!(runner.detach_reason(), Some(DetachReason::Administrative));
    wait_until("detach", || !host.is_active());
    host.shutdown();
}

#[test]
fn standalone_contention_counts_every_matching_account() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let runner = attach(&host, &dir.socket());
    let mut ring2 = runner.ring(RING_STANDALONE_STORES);

    let hold = host.hold_standalone_ring();
    let outcome = thread::scope(|scope| {
        scope
            .spawn(|| {
                let mut publisher = host.publisher();
                let mut standalone = publisher.standalone().unwrap();
                standalone.end_matching();
                // (the bank store would run here, outside any mev lock)
                standalone.publish(3, |_| panic!("published while contended"))
            })
            .join()
            .unwrap()
    });
    assert_eq!(outcome, StandaloneOutcome::Contended);
    assert_eq!(host.status().totals.events_contention, 3);
    wait_until("the mirrored counter", || {
        runner.control.dropped_events_contention.load_seq_cst() == 3
    });
    drop(hold);

    let mut publisher = host.publisher();
    let standalone = publisher.standalone().unwrap();
    let outcome = standalone.publish(2, |batch| {
        for _ in 0..2 {
            // Ring 2 takes the body directly: the zero bytes are appended.
            let published = batch.publish(KIND_ACCOUNT_WRITE, BODY, |record, _| {
                record.append_zeros(BODY).map_err(DirectError::Ring)
            });
            assert!(matches!(published, Publish::Published { .. }));
        }
    });
    assert!(matches!(outcome, StandaloneOutcome::Locked { .. }));
    let mut seen = 0;
    wait_until("ring 2 records", || {
        seen += drain(&mut ring2)
            .iter()
            .filter(|item| {
                matches!(
                    item,
                    Item::Record {
                        kind: KIND_ACCOUNT_WRITE,
                        ..
                    }
                )
            })
            .count();
        seen == 2
    });
    drop(publisher);
    host.shutdown();
}

#[test]
fn bank_event_lock_is_bounded() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let runner = attach(&host, &dir.socket());
    let mut events = runner.ring(RING_EVENTS);

    let hold = host.hold_events_ring();
    let outcome = thread::scope(|scope| {
        scope
            .spawn(|| {
                host.publisher()
                    .bank_event(BankEventKind::Frozen, 10, 11, 9, 8)
            })
            .join()
            .unwrap()
    });
    assert_eq!(outcome, EventOutcome::Contended);
    wait_until("the mirrored counter", || {
        runner.control.dropped_events_contention.load_seq_cst() == 1
    });
    drop(hold);

    let outcome = host
        .publisher()
        .bank_event(BankEventKind::Frozen, 10, 11, 9, 8);
    assert!(matches!(outcome, EventOutcome::Published { .. }));
    let payload = wait_record(&mut events, KIND_BANK_EVENT);
    let Ok(FeedRecord::BankEvent(event)) = FeedRecord::parse_exact(KIND_BANK_EVENT, &payload)
    else {
        panic!("not a BANK_EVENT")
    };
    assert_eq!((event.prefix.slot, event.prefix.bank_id), (10, 11));
    assert_eq!((event.parent_slot, event.parent_bank_id), (9, 8));
    host.shutdown();
}

#[test]
fn full_ring_wakes_a_parked_consumer_and_reports_the_loss() {
    let dir = TestDir::new();
    let mut config = config(&dir);
    // Frozen status clock: no budget can fire while the consumer is parked
    // and never sleeps.
    let _clock = manual_clock(&mut config);
    let host = start(config);
    let runner = attach(&host, &dir.socket());
    let mut ring = runner.ring(POOL_RING);
    runner.set_parked(true);

    let mut publisher = host.publisher();
    let mut published = 0u64;
    loop {
        let outcome = publisher
            .tap()
            .unwrap()
            .publish(KIND_TX_COMMIT, BODY, fill_zero);
        match outcome {
            Publish::Published { .. } => published += 1,
            Publish::RingFull => break,
            other => panic!("{other:?}"),
        }
    }
    // The wake step ran on the full ring too: directly, or through the
    // helper once the thread's budget was spent.
    let before = runner.control.feed_wake.snapshot();
    assert_eq!(
        publisher
            .tap()
            .unwrap()
            .publish(KIND_TX_COMMIT, BODY, fill_zero),
        Publish::RingFull
    );
    wait_until("a wake after the full ring", || {
        runner.control.feed_wake.snapshot() != before
    });
    let items = drain(&mut ring);
    let records = items
        .iter()
        .filter(|item| matches!(item, Item::Record { .. }))
        .count() as u64;
    assert_eq!(records, published);
    assert!(
        matches!(items.last(), Some(Item::Loss { lost }) if *lost >= 2),
        "trailing loss missing: {:?}",
        items.last()
    );
    assert!(host.status().totals.dropped_ring_full >= 2);
    runner.set_parked(false);
    drop(publisher);
    host.shutdown();
}

#[test]
fn replay_exit_flag_stops_the_host_and_detaches_v() {
    let dir = TestDir::new();
    let mut config = config(&dir);
    let exit = Arc::new(AtomicBool::new(false));
    config.exit = Some(Arc::clone(&exit));
    let host = start(config);
    let mut runner = attach(&host, &dir.socket());
    exit.store(true, Relaxed);
    assert_eq!(runner.detach_reason(), Some(DetachReason::Shutdown));
    host.join();
    assert_eq!(
        runner.control.validator_state.load_seq_cst(),
        VALIDATOR_STATE_DETACHED
    );
    assert!(!host.is_active());
    assert!(!dir.socket().exists());
}

#[test]
fn shutdown_drains_a_pinned_session_on_the_session_thread() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let runner = attach(&host, &dir.socket());
    let (release, released) = mpsc::channel::<()>();
    let (pinned, is_pinned) = mpsc::channel::<()>();
    let holder = {
        let host = Arc::clone(&host);
        thread::spawn(move || {
            let mut publisher = host.publisher();
            let tap = publisher.tap().unwrap();
            pinned.send(()).unwrap();
            released.recv().unwrap();
            drop(tap);
        })
    };
    is_pinned.recv().unwrap();
    drop(runner);
    host.request_shutdown();
    let joiner = {
        let host = Arc::clone(&host);
        thread::spawn(move || host.join())
    };
    thread::sleep(Duration::from_millis(100));
    assert!(!joiner.is_finished(), "joined while a tap pinned R");
    assert!(!dir.socket().exists(), "still accepting during the drain");
    release.send(()).unwrap();
    holder.join().unwrap();
    joiner.join().unwrap();
    assert_eq!(host.status().retired_sessions, 0);
}

/// Two retired sessions, each pinned by a tap, and a live one: a further
/// attach is refused with `RetireBacklog` and the live session is kept.
/// Once one holder releases, an attach is admitted (replacing the live
/// session); once the other does, everything drains and every retired R is
/// unmapped, all on `mevSession`.
#[test]
fn retire_backlog_refuses_while_full_and_recovers() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let mut first = attach(&host, &dir.socket());
    let mut publisher_1 = host.publisher();
    let tap_1 = publisher_1.tap().unwrap();
    assert_eq!(tap_1.generation(), 1);

    let mut second = attach(&host, &dir.socket());
    assert_eq!(first.detach_reason(), Some(DetachReason::Replaced));
    let mut publisher_2 = host.publisher();
    let tap_2 = publisher_2.tap().unwrap();
    assert_eq!(tap_2.generation(), 2);

    let mut third = attach(&host, &dir.socket());
    assert_eq!(second.detach_reason(), Some(DetachReason::Replaced));
    wait_until("two pinned retirements", || {
        host.status().retired_sessions == 2
    });
    let reclaimed = host.status().reclaimed_sessions;

    // Full: refused, and the live session is untouched.
    assert_eq!(
        greet(&dir.socket()).reject_code(),
        Some(RejectCode::RetireBacklog)
    );
    third.beat();
    assert!(third.quiet_for(Duration::from_millis(50)), "no Detach");
    let status = host.status();
    assert!(status.attached);
    assert_eq!(status.generation, 3);
    assert_eq!(status.retired_sessions, 2);
    assert_eq!(status.reclaimed_sessions, reclaimed, "nothing unmapped yet");

    // One holder releases: its session is dropped and unmapped by the
    // session thread, and an attach is admitted again.
    drop(tap_1);
    wait_until("one retirement released", || {
        let status = host.status();
        status.retired_sessions == 1 && status.reclaimed_sessions > reclaimed
    });
    let fourth = attach(&host, &dir.socket());
    assert_eq!(
        fourth.generation, 4,
        "a refused attach consumes no generation"
    );
    assert_eq!(third.detach_reason(), Some(DetachReason::Replaced));

    // The other releases: sessions 2 and 3 drain too.
    drop(tap_2);
    wait_until("every retirement released", || {
        let status = host.status();
        status.retired_sessions == 0 && status.reclaimed_sessions >= reclaimed + 3
    });
    assert!(host.status().attached);
    drop(publisher_1);
    drop(publisher_2);
    drop(fourth);
    host.shutdown();
}

/// A thread start that fails (here the spawn, as an OS refusal would)
/// leaves nothing running and nothing on disk, and the same host can be
/// started again.
#[test]
fn failed_thread_starts_can_be_retried_on_the_same_host() {
    let dir = TestDir::new();
    let host = Host::new(config(&dir)).unwrap();

    host.fail_next_spawns(1);
    assert_eq!(host.start_service(), Err(HostError::Thread));
    host.start_service().unwrap();
    assert_eq!(host.start_service(), Err(HostError::AlreadyStarted));

    host.fail_next_spawns(1);
    assert_eq!(host.start_accepting(), Err(HostError::Thread));
    assert!(!host.status().accepting);
    assert!(!dir.socket().exists(), "the bound path was removed again");
    host.start_accepting().unwrap();
    assert!(host.status().accepting);
    assert_eq!(host.start_accepting(), Err(HostError::AlreadyStarted));

    let runner = attach(&host, &dir.socket());
    assert_eq!(runner.generation, 1);
    drop(runner);
    host.shutdown();
    assert!(!dir.socket().exists());
}

#[test]
fn socket_path_ownership() {
    // A live listener is preserved.
    let dir = TestDir::new();
    let live = std::os::unix::net::UnixListener::bind(dir.socket()).unwrap();
    let host = Host::new(config(&dir)).unwrap();
    assert_eq!(host.start_accepting(), Err(HostError::SocketInUse));
    std::os::unix::net::UnixStream::connect(dir.socket()).unwrap();
    drop(live);

    // The same path is now a stale socket: reclaimed.
    let host = start(config(&dir));
    let runner = attach(&host, &dir.socket());
    drop(runner);
    host.shutdown();
    assert!(!dir.socket().exists());

    // Not a socket: refused and left alone.
    std::fs::write(dir.socket(), b"x").unwrap();
    let host = Host::new(config(&dir)).unwrap();
    assert_eq!(host.start_accepting(), Err(HostError::SocketPathNotSocket));
    assert_eq!(std::fs::read(dir.socket()).unwrap(), b"x");
}
