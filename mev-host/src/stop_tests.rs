//! A stop closes a host's gate for good, and nothing is admitted past a gate
//! that has closed, even between a publisher's first look at it and its pin.
//!
//! The hosts here have no threads, so their sessions are this test's own and
//! stay mapped whatever closes the gate. Where a wrong admission would go on
//! to publish, the test holds the ring's lock, so that nothing is written.

#![allow(clippy::unwrap_used)]

use {
    super::{EventOutcome, Host, lock, tests::host},
    crate::{
        publisher::{Publish, Publisher, StandaloneOutcome},
        session::Session,
    },
    mev_api::wire::{BankEventKind, KIND_TX_COMMIT},
    std::sync::Arc,
};

/// How the gate closes under a publisher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Closing {
    Stop,
    /// An ordinary end of the session.
    Detach,
}

const CLOSINGS: [Closing; 2] = [Closing::Stop, Closing::Detach];

impl Closing {
    fn close(self, host: &Host) {
        match self {
            Self::Stop => host.request_shutdown(),
            Self::Detach => assert!(host.clear_session(1)),
        }
    }
}

/// Attaches session `generation` to `host`.
fn attach(host: &Host, generation: u64) {
    let session = Session::create(&host.region, generation).unwrap();
    drop(host.install_session(Arc::new(session)));
}

/// A host with session 1 attached.
fn attached() -> Arc<Host> {
    let host = host();
    attach(&host, 1);
    host
}

/// A publisher whose next admission finds the gate open and has it closed by
/// `closing` right after its pin.
fn closing_after_the_pin(closing: Closing) -> (Arc<Host>, Publisher) {
    let host = attached();
    let mut publisher = host.publisher();
    let closer = Arc::clone(&host);
    publisher.set_pin_hook(move || closing.close(&closer));
    (host, publisher)
}

/// Sequences reserved since the watermark read `before`. A new host's
/// watermark is not zero.
fn reserved_since(host: &Host, before: u64) -> u64 {
    host.seq_watermark().saturating_sub(before)
}

/// What an admission can leave behind: `[taps charged, contention losses,
/// ring 3 lock misses, sequences reserved since `before`]`.
fn traces(host: &Host, before: u64) -> [u64; 4] {
    let totals = host.stats.totals();
    [
        totals.taps,
        totals.events_contention,
        totals.ring3_try_lock_misses,
        reserved_since(host, before),
    ]
}

#[test]
fn no_tap_is_admitted_if_the_gate_closes_after_its_pin() {
    let seen = CLOSINGS.map(|closing| {
        let (host, mut publisher) = closing_after_the_pin(closing);
        let before = host.seq_watermark();
        let admitted = publisher.tap().is_some();
        (closing, admitted, traces(&host, before))
    });
    assert_eq!(seen, CLOSINGS.map(|closing| (closing, false, [0; 4])));
}

#[test]
fn no_standalone_store_is_admitted_if_the_gate_closes_after_its_pin() {
    let seen = CLOSINGS.map(|closing| {
        let (host, mut publisher) = closing_after_the_pin(closing);
        let before = host.seq_watermark();
        let admitted = publisher.standalone().is_some();
        (closing, admitted, traces(&host, before))
    });
    assert_eq!(seen, CLOSINGS.map(|closing| (closing, false, [0; 4])));
}

#[test]
fn no_bank_event_is_admitted_if_the_gate_closes_after_its_pin() {
    let seen = CLOSINGS.map(|closing| {
        let (host, mut publisher) = closing_after_the_pin(closing);
        let before = host.seq_watermark();
        // An event that is admitted misses this lock and writes nothing.
        let held = lock(&host.events_ring);
        let outcome = publisher.bank_event(BankEventKind::Frozen, 2, 2, 1, 1);
        drop(held);
        (closing, outcome, traces(&host, before))
    });
    assert_eq!(
        seen,
        CLOSINGS.map(|closing| (closing, EventOutcome::Inactive, [0; 4]))
    );
}

/// A standalone store admitted while the gate was open, whose gate has closed
/// by the time the store returns: its matches are stale, counted as such
/// before ring 2's lock is tried, and the tap is charged as any other.
#[test]
fn an_admitted_standalone_store_is_stale_once_the_gate_has_closed() {
    const MATCHING: u64 = 3;
    let seen = CLOSINGS.map(|closing| {
        let host = attached();
        let mut publisher = host.publisher();
        let before = host.seq_watermark();
        let stored = publisher.standalone().unwrap().after_store();
        closing.close(&host);
        // A store that goes on to publish misses this lock and writes
        // nothing.
        let held = lock(&host.standalone_ring);
        let outcome = stored.publish(MATCHING, |_| {});
        drop(held);
        let totals = host.stats.totals();
        let counts = [
            totals.stale,
            totals.ring2_try_lock_misses,
            totals.taps,
            reserved_since(&host, before),
        ];
        (closing, outcome, counts)
    });
    // Two charges: the matching phase and what follows the store.
    let stale = |closing| (closing, StandaloneOutcome::Stale, [MATCHING, 0, 2, 0]);
    assert_eq!(seen, CLOSINGS.map(stale));
}

#[test]
fn a_stop_closes_the_gate_at_once() {
    let host = attached();
    let mut publisher = host.publisher();
    let before = host.seq_watermark();

    host.request_shutdown();

    assert_eq!((host.is_active(), host.status().attached), (false, false));
    assert!(publisher.tap().is_none());
    assert!(publisher.standalone().is_none());
    let held = lock(&host.events_ring);
    let outcome = publisher.bank_event(BankEventKind::Frozen, 2, 2, 1, 1);
    drop(held);
    assert_eq!(outcome, EventOutcome::Inactive);
    assert_eq!(traces(&host, before), [0; 4]);
}

#[test]
fn nothing_reopens_a_stopped_host() {
    let host = attached();
    host.request_shutdown();

    // A replacement, then a detach and a fresh attach.
    attach(&host, 2);
    let after_replacement = host.is_active();
    assert!(host.clear_session(2));
    attach(&host, 3);

    assert_eq!(
        (after_replacement, host.is_active(), host.status().attached),
        (false, false, false)
    );
    assert!(host.publisher().tap().is_none());
}

/// A control: a tap admitted before the stop keeps its lease. It publishes,
/// and is charged once.
#[test]
fn a_tap_admitted_before_a_stop_publishes_and_is_charged_once() {
    let host = attached();
    let mut publisher = host.publisher();
    let mut tap = publisher.tap().unwrap();

    host.request_shutdown();
    let outcome = tap.publish(KIND_TX_COMMIT, 64, |_, _| Some(64));
    drop(tap);

    assert!(matches!(outcome, Publish::Published { .. }), "{outcome:?}");
    let totals = host.stats.totals();
    assert_eq!((totals.taps, totals.published, totals.stale), (1, 1, 0));
}

/// A control: `mevDetach` names the installed session, a stopping host's
/// included.
#[test]
fn a_detach_can_still_be_requested_during_a_stop() {
    let host = attached();
    host.request_shutdown();
    assert_eq!(host.request_detach_generation(), Some(1));
}
