//! A host with service windows, on a real host and real sessions, with the
//! service's clock injected: what a close assesses, posts, retires and
//! reports, for every kind of tap. `mevStatus` is not running; each test
//! calls its due check ([`Host::close_windows`]) itself.
//!
//! A test that needs a host with service windows says so and returns early
//! on a host without a lock-free 128-bit compare-and-swap (the refusal has
//! its own test).

use {
    super::*,
    crate::{
        detach::{BudgetCause, End},
        epoch::Receipt,
        publisher::Publisher,
    },
    mev_api::{
        control::DetachReason,
        layout::{LayoutConfig, Limits},
        wire::BankEventKind,
    },
    std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering::SeqCst},
        time::Instant,
    },
};

const S: u64 = 1_000_000_000;
/// Ten seconds in on the service clock.
const T0: u64 = 10 * S;
/// Allowance 5 µs of five windows: any tap of the charge hook's millisecond
/// is over it at the next close.
const TIGHT: u64 = 1;
/// The whole epoch: nothing crosses.
const LOOSE: u64 = 1_000_000;

fn config(ppm: u64, clock: &Arc<AtomicU64>) -> HostConfig {
    let mut config = HostConfig::new(PathBuf::from("/nonexistent/mev.sock"));
    config.layout = LayoutConfig {
        feed_ring_count: 6,
        feed_ring_bytes: 65_536,
        inject_ring_bytes: 32_768,
        query_ring_bytes: 65_536,
    };
    config.limits = Limits {
        max_record_bytes: 4096,
        ..Limits::default()
    };
    config.timing.tap_share_window_ns = S;
    config.timing.tap_share_ppm = ppm;
    config.stat_slots = 4;
    let clock = Arc::clone(clock);
    config.status_clock = Some(Arc::new(move || clock.load(SeqCst)));
    config
}

/// A host with service windows, epoch 1 open at [`T0`], every assessment
/// kept; `None` (and the reason printed) where this host cannot have one.
fn windowed(ppm: u64) -> Option<(Arc<Host>, Arc<AtomicU64>)> {
    if Capability::detect().lock_free().is_err() {
        eprintln!("skipped: {UNSUPPORTED}");
        return None;
    }
    let clock = Arc::new(AtomicU64::new(T0));
    let host = Host::new_with_service_windows(config(ppm, &clock)).unwrap();
    host.enable_service_assessment_log(64).unwrap();
    Some((host, clock))
}

/// Installs a session of `generation` admitted as the session thread
/// admits it (with its ledger); the one it replaces.
fn install(host: &Host, generation: u64) -> Option<Arc<Session>> {
    host.install_session(Arc::new(host.session_for_tests(generation).unwrap()))
}

/// A publisher whose every charge spends at least a millisecond.
fn publisher(host: &Arc<Host>) -> Publisher {
    let mut publisher = host.publisher();
    publisher.set_charge_hook(|| std::thread::sleep(Duration::from_millis(1)));
    publisher
}

/// Closes on the service clock set to `now_ns`, through the due check.
fn close_at(host: &Host, clock: &AtomicU64, now_ns: u64, due_ns: &mut u64) {
    clock.store(now_ns, SeqCst);
    host.close_windows(now_ns, due_ns);
}

/// The assessment of `generation` in `epoch`.
fn assessment(host: &Host, generation: u64, epoch: u64) -> ServiceAssessment {
    let assessments = host.service_assessments();
    let of: Vec<_> = assessments
        .iter()
        .filter(|a| (a.generation, a.epoch) == (generation, epoch))
        .collect();
    assert_eq!(of.len(), 1, "{assessments:?}");
    *of[0]
}

/// `(tap_share_suspicions, tap_share_confirmed)`.
fn counted(host: &Host) -> (u64, u64) {
    let totals = host.stats.totals();
    (totals.tap_share_suspicions, totals.tap_share_confirmed)
}

/// One tap in epoch 1 puts the live session under suspicion, with nothing
/// posted; returns with epoch 3, the first exactly timed one, open.
fn suspect(host: &Host, clock: &AtomicU64, publisher: &mut Publisher, due_ns: &mut u64) {
    let generation = host.session.load_full().unwrap().generation;
    let before = counted(host);
    drop(publisher.tap().unwrap());
    let receipt = only(publisher.take_window_receipts());
    assert_eq!((receipt.generation, receipt.epoch), (generation, 1));
    for k in 1..=2 {
        close_at(host, clock, T0 + k * S, due_ns);
        let a = assessment(host, generation, k);
        assert_eq!((a.suspected, a.exact), (k == 1, false), "{a:?}");
        assert!(!a.crossed && !a.first_crossing && !a.detach_posted);
        assert_eq!(counted(host), (before.0 + 1, before.1));
    }
    let session = host.session.load_full().unwrap();
    assert_eq!(host.requested_end(&session), None);
}

fn only(receipts: Vec<Receipt>) -> Receipt {
    assert_eq!(receipts.len(), 1, "{receipts:?}");
    receipts[0]
}

#[test]
fn stock_host_has_no_windows() {
    let clock = Arc::new(AtomicU64::new(T0));
    let host = Host::new(config(TIGHT, &clock)).unwrap();
    assert!(!host.service_window_capability().windows);
    assert!(host.service_windows().is_none());
    assert_eq!(host.service_epoch(), (0, 0));
    assert_eq!(host.entry_epoch(), 0);
    let mut due = host.window_due_ns();
    assert_eq!(due, u64::MAX);
    host.close_windows(u64::MAX, &mut due);
    assert_eq!(due, u64::MAX);
    assert!(host.take_window_report().is_none());
    // A stock session has no ledger and a stock publisher no windows.
    assert!(install(&host, 1).is_none());
    assert!(host.session.load().as_deref().unwrap().ledger().is_none());
    let mut publisher = publisher(&host);
    drop(publisher.tap().unwrap());
    assert!(publisher.take_window_receipts().is_empty());
    assert!(host.service_assessments().is_empty());
}

/// `Host::new_validator` has service windows exactly where the detected
/// capability is lock-free, and reports that capability; its stock
/// publisher, where it falls back, has no windows.
#[test]
fn validator_host_has_windows_where_lock_free() {
    let clock = Arc::new(AtomicU64::new(T0));
    let host = Host::new_validator(config(LOOSE, &clock)).unwrap();
    let detected = Capability::detect();
    let capability = host.service_window_capability();
    assert_eq!(capability.windows, detected.lock_free);
    assert_eq!(capability.lock_free, detected.lock_free);
    assert_eq!(capability.always_lock_free, detected.always_lock_free);
    assert_eq!(host.has_service_windows(), detected.lock_free);
    assert_eq!(host.service_windows().is_some(), detected.lock_free);
    assert_eq!(publisher(&host).has_service_windows(), detected.lock_free);
    if detected.lock_free {
        assert_eq!(
            host.service_epoch().0,
            1,
            "epoch 1 opens as the host is built"
        );
    }
}

/// Forced to a CPU without a lock-free 128-bit CAS, `Host::new_validator`
/// is the stock host, not an error: no windows, a stock session and
/// publisher. (Its stock budget detach through the bank's call is tested
/// in the runtime's `validator_route`.)
#[test]
fn validator_host_falls_back_to_stock_without_lock_free() {
    let clock = Arc::new(AtomicU64::new(T0));
    let host = Host::new_validator_without_lock_free_for_tests(config(TIGHT, &clock)).unwrap();
    let capability = host.service_window_capability();
    assert!(!capability.windows && !capability.lock_free);
    assert!(!host.has_service_windows());
    assert!(host.service_windows().is_none());
    assert_eq!(host.entry_epoch(), 0);
    assert_eq!(host.window_due_ns(), u64::MAX);
    assert!(install(&host, 1).is_none());
    assert!(host.session.load().as_deref().unwrap().ledger().is_none());
    let mut publisher = publisher(&host);
    assert!(!publisher.has_service_windows());
    drop(publisher.tap().unwrap());
    assert!(publisher.take_window_receipts().is_empty());
}

/// Every construction error but the missing capability is the host's,
/// whichever way `Host::new_validator` would have gone.
#[test]
fn validator_host_returns_other_errors() {
    let clock = Arc::new(AtomicU64::new(T0));
    let mut bad = config(LOOSE, &clock);
    bad.timing.tap_share_window_ns = S - 1;
    match Host::new_validator(bad) {
        Err(error) => assert_eq!(error, HostError::Config("tap_share_window_ns")),
        Ok(_) => panic!("a host with a sub-second window was built"),
    }
    let mut bad = config(LOOSE, &clock);
    bad.timing.tap_share_window_ns = S - 1;
    match Host::new_validator_without_lock_free_for_tests(bad) {
        Err(error) => assert_eq!(error, HostError::Config("tap_share_window_ns")),
        Ok(_) => panic!("a stock fallback with a sub-second window was built"),
    }
}

#[test]
fn unsupported_host_is_refused() {
    let clock = Arc::new(AtomicU64::new(T0));
    match Host::service_windows_unsupported_for_tests(config(TIGHT, &clock)) {
        Err(error) => assert_eq!(error, HostError::Config(UNSUPPORTED)),
        Ok(_) => panic!("a host without a lock-free 128-bit CAS was built"),
    }
}

/// A candidate host reports the capability its proof was decided from,
/// not a second query: injected with the compile-time flag flipped from
/// the detected one, it reports the injected flag and backend. Safe only
/// because the cells really are lock-free here (checked first); only the
/// report depends on `always_lock_free`. The stock host reports one query
/// of its own.
#[test]
fn candidate_reports_the_capability_that_admitted_it() {
    let detected = Capability::detect();
    if detected.lock_free().is_err() {
        eprintln!("skipped: {UNSUPPORTED}");
        return;
    }
    let injected = Capability {
        lock_free: true,
        always_lock_free: !detected.always_lock_free,
    };
    let clock = Arc::new(AtomicU64::new(T0));
    let host = Host::service_windows_with(config(LOOSE, &clock), injected).unwrap();
    let reported = host.service_window_capability();
    assert_eq!(
        reported,
        ServiceWindowCapability {
            windows: true,
            lock_free: true,
            always_lock_free: injected.always_lock_free,
            backend: injected.backend(),
        },
        "the report must be the proof's capability, not a fresh detection"
    );
    assert_ne!(reported.backend, detected.backend());

    let stock = Host::new(config(LOOSE, &clock)).unwrap();
    assert_eq!(
        stock.service_window_capability(),
        ServiceWindowCapability {
            windows: false,
            lock_free: detected.lock_free,
            always_lock_free: detected.always_lock_free,
            backend: detected.backend(),
        }
    );
}

#[test]
fn capability_and_first_epoch() {
    let Some((host, _clock)) = windowed(TIGHT) else {
        return;
    };
    let capability = host.service_window_capability();
    assert!(capability.windows);
    assert!(capability.lock_free);
    assert!(!capability.backend.is_empty());
    assert_eq!(host.service_epoch(), (1, T0));
    assert_eq!(host.entry_epoch(), 1);
    assert_eq!(host.window_due_ns(), T0 + S);
}

/// A live generation over the limit is suspected, and detached by the close
/// of the first exactly timed window it is over it in, with nobody tapping
/// any more; the epoch is not touched by attaching.
#[test]
fn live_generation_detached_after_close_while_idle() {
    let Some((host, clock)) = windowed(TIGHT) else {
        return;
    };
    let mut due = host.window_due_ns();
    assert!(install(&host, 1).is_none());
    assert_eq!(host.service_epoch(), (1, T0));
    let mut publisher = publisher(&host);
    drop(publisher.tap().unwrap());
    let receipt = only(publisher.take_window_receipts());
    assert_eq!(
        (receipt.generation, receipt.entry_epoch, receipt.epoch),
        (1, 1, 1)
    );
    assert!(receipt.wrote && !receipt.carried() && !receipt.regressed);
    assert!(receipt.amount >= 1_000_000);

    // Not due: nothing.
    close_at(&host, &clock, T0 + S - 1, &mut due);
    assert_eq!(due, T0 + S);
    assert!(host.service_assessments().is_empty());
    assert_eq!(host.take_detach(1), None);

    close_at(&host, &clock, T0 + S, &mut due);
    assert_eq!(due, T0 + 2 * S);
    assert_eq!(host.service_epoch(), (2, T0 + S));
    let assessments = host.service_assessments();
    assert_eq!(assessments.len(), 1);
    let a = assessments[0];
    assert_eq!(
        (a.generation, a.epoch, a.start_ns, a.end_ns, a.length_ns),
        (1, 1, T0, T0 + S, S)
    );
    assert_eq!(a.peak_ns, receipt.cumulative);
    // One publisher: the worst cell is the peak's.
    assert_eq!(a.worst_cell, a.peak_cell);
    assert_eq!(
        (a.worst_start_ns, a.worst_end_ns, a.worst_length_ns),
        (T0, T0 + S, S)
    );
    assert_eq!(a.worst_spend_ns, receipt.cumulative);
    assert!(a.suspected && !a.exact && !a.crossed && !a.detach_posted && !a.released);
    // The judged cell is the publisher's, with the four windows before the
    // session.
    assert_eq!(a.judged_cell, a.peak_cell);
    assert_eq!(
        (a.judged_spend_ns, a.judged_length_ns),
        (u128::from(receipt.cumulative), u128::from(5 * S))
    );
    let sampled = LastJudged {
        share_ppm: a.judged_share_ppm,
        exact: false,
    };
    assert_eq!(host.live_tap_share(), sampled);
    assert_eq!(host.take_detach(1), None);
    assert_eq!(counted(&host), (1, 0));

    // Sampled still, and not judged: what was last judged stays.
    close_at(&host, &clock, T0 + 2 * S, &mut due);
    let a = *host.service_assessments().last().unwrap();
    assert_eq!((a.epoch, a.judged_spend_ns, a.judged_length_ns), (2, 0, 0));
    assert!(!a.suspected && !a.exact && !a.crossed);
    assert_eq!(host.live_tap_share(), sampled);
    assert_eq!(host.take_detach(1), None);

    // Timed exactly: the spend of epoch 1 is not in it.
    drop(publisher.tap().unwrap());
    let receipt = only(publisher.take_window_receipts());
    assert_eq!((receipt.epoch, receipt.exact), (3, true));
    close_at(&host, &clock, T0 + 3 * S, &mut due);
    let a = *host.service_assessments().last().unwrap();
    assert!(a.exact && a.crossed && a.first_crossing && a.detach_posted);
    assert!(!a.suspected);
    assert_eq!(
        (a.judged_spend_ns, a.judged_length_ns),
        (u128::from(receipt.cumulative), u128::from(5 * S))
    );
    // The cause carries the share that decided: at least a millisecond of
    // five seconds, and not the five times larger one of this window.
    assert!(a.judged_share_ppm >= 200 && a.share_ppm >= 1_000);
    assert_eq!(a.judged_share_ppm, a.share_ppm / 5);
    let exact = LastJudged {
        share_ppm: a.judged_share_ppm,
        exact: true,
    };
    assert_eq!(host.live_tap_share(), exact);
    assert_eq!(counted(&host), (1, 1));
    let session = host.session.load_full().unwrap();
    assert_eq!(
        host.take_requested_end(&session),
        Some(End::Budget(BudgetCause::TapShare {
            observed_ppm: a.judged_share_ppm
        }))
    );

    // A further crossing of the same ledger posts nothing more, nor do the
    // idle windows that are judged with those two, nor a suspicion.
    drop(publisher.tap().unwrap());
    let second = only(publisher.take_window_receipts());
    let both = u128::from(receipt.cumulative) + u128::from(second.cumulative);
    for k in 4..=7 {
        close_at(&host, &clock, T0 + k * S, &mut due);
        let a = *host.service_assessments().last().unwrap();
        assert_eq!((a.epoch, a.judged_spend_ns), (k, both));
        assert!(a.crossed && !a.first_crossing && !a.detach_posted);
        assert_eq!(host.take_detach(1), None);
    }
    for k in 8..=12 {
        drop(publisher.tap().unwrap());
        close_at(&host, &clock, T0 + k * S, &mut due);
        let a = *host.service_assessments().last().unwrap();
        assert!(a.judged_spend_ns > 0 && !a.exact && !a.suspected && !a.crossed);
        assert_eq!(host.take_detach(1), None);
    }
    assert_eq!(counted(&host), (1, 1));
}

/// A live ledger's first crossing is posted, and reported so, also with a
/// wake request pending; the session then ends for the tap share.
#[test]
fn a_crossing_with_a_wake_request_pending_is_posted_and_comes_first() {
    let Some((host, clock)) = windowed(TIGHT) else {
        return;
    };
    let mut due = host.window_due_ns();
    assert!(install(&host, 1).is_none());
    let session = host.session.load_full().unwrap();
    let mut publisher = publisher(&host);
    suspect(&host, &clock, &mut publisher, &mut due);
    drop(publisher.tap().unwrap());
    session.budget.post_wake_limits(1);
    assert_eq!(
        host.requested_end(&session),
        Some(End::Budget(BudgetCause::WakeLimits))
    );

    close_at(&host, &clock, T0 + 3 * S, &mut due);
    let a = assessment(&host, 1, 3);
    assert!(a.crossed && a.first_crossing && a.detach_posted && !a.released);
    assert_eq!(
        host.requested_end(&session),
        Some(End::Budget(BudgetCause::TapShare {
            observed_ppm: a.judged_share_ppm
        }))
    );
}

/// A tap that still pins a replaced generation charges that generation's
/// ledger: assessed, never posted, the successor untouched; retired once
/// the last pin is gone, and never assessed again. Here its exactly timed
/// window crosses; the suspicion before it counted, the crossing does not.
#[test]
fn replaced_generation_is_assessed_never_posted_then_retired() {
    let Some((host, clock)) = windowed(TIGHT) else {
        return;
    };
    let mut due = host.window_due_ns();
    assert!(install(&host, 1).is_none());
    let mut publisher = publisher(&host);
    suspect(&host, &clock, &mut publisher, &mut due);
    let tap = publisher.tap().unwrap();
    let old = install(&host, 2).unwrap();
    assert_eq!(old.generation, 1);
    assert_eq!(host.live_tap_share(), LastJudged::default());
    drop(tap);
    let receipt = only(publisher.take_window_receipts());
    assert_eq!((receipt.generation, receipt.epoch), (1, 3));

    close_at(&host, &clock, T0 + 3 * S, &mut due);
    assert_eq!(host.service_assessments().len(), 4);
    let one = assessment(&host, 1, 3);
    let two = assessment(&host, 2, 3);
    assert_eq!(counted(&host), (1, 0));
    assert_eq!(host.live_tap_share(), LastJudged::default());
    assert!(one.crossed && one.first_crossing && !one.detach_posted && !one.released);
    assert_eq!(one.peak_ns, receipt.cumulative);
    assert!(!two.exact && !two.detach_posted && two.peak_ns == 0);
    assert_eq!(host.take_detach(2), None);

    // The last holder of generation 1 lets go: one released assessment.
    drop(old);
    close_at(&host, &clock, T0 + 4 * S, &mut due);
    let one = assessment(&host, 1, 4);
    assert!(one.released && one.peak_ns == 0 && !one.detach_posted);
    // Still over, by its own window before this one; the successor has no
    // part of it.
    assert!(one.crossed && !one.first_crossing);
    assert_eq!(one.judged_spend_ns, u128::from(receipt.cumulative));
    let two = assessment(&host, 2, 4);
    assert!(!two.exact && !two.suspected && two.judged_spend_ns == 0);

    close_at(&host, &clock, T0 + 5 * S, &mut due);
    let last: Vec<_> = host
        .service_assessments()
        .into_iter()
        .filter(|a| a.epoch == 5)
        .collect();
    assert_eq!(last.len(), 1);
    assert_eq!(last[0].generation, 2);
    assert_eq!(host.service_windows().unwrap().retained(), 1);
}

/// A session that was replaced before the close that finds it over the limit:
/// the close begins the check of its ledger, and counts no suspicion.
#[test]
fn a_replaced_generation_is_suspected_and_not_counted() {
    let Some((host, clock)) = windowed(TIGHT) else {
        return;
    };
    let mut due = host.window_due_ns();
    assert!(install(&host, 1).is_none());
    let mut publisher = publisher(&host);
    drop(publisher.tap().unwrap());
    let receipt = only(publisher.take_window_receipts());
    assert_eq!((receipt.generation, receipt.epoch), (1, 1));
    let old = install(&host, 2).unwrap();
    assert_eq!(old.generation, 1);

    close_at(&host, &clock, T0 + S, &mut due);
    let one = assessment(&host, 1, 1);
    assert!(one.suspected && !one.released && !one.detach_posted);
    assert!(!assessment(&host, 2, 1).suspected);
    assert_eq!(counted(&host), (0, 0));
    assert_eq!(host.live_tap_share(), LastJudged::default());
}

/// A failed admission's ledger (registered, never installed) is assessed
/// once, released with a zero peak, and neither posts nor counts, even when
/// the same generation is admitted again and is suspected.
#[test]
fn orphan_ledger_is_released_and_never_detaches() {
    let Some((host, clock)) = windowed(TIGHT) else {
        return;
    };
    let mut due = host.window_due_ns();
    let orphan = host.session_for_tests(3).unwrap();
    let orphan_serial = orphan.ledger().unwrap().serial();
    drop(orphan);
    assert!(install(&host, 3).is_none());
    let live_serial = host
        .session
        .load()
        .as_deref()
        .unwrap()
        .ledger()
        .unwrap()
        .serial();
    assert_ne!(orphan_serial, live_serial);
    let mut publisher = publisher(&host);
    drop(publisher.tap().unwrap());
    let receipt = only(publisher.take_window_receipts());

    close_at(&host, &clock, T0 + S, &mut due);
    let assessments = host.service_assessments();
    assert_eq!(assessments.len(), 2);
    let orphan = assessments
        .iter()
        .find(|a| a.ledger == orphan_serial)
        .unwrap();
    let live = assessments
        .iter()
        .find(|a| a.ledger == live_serial)
        .unwrap();
    assert_eq!((orphan.generation, live.generation), (3, 3));
    assert!(orphan.released && orphan.peak_ns == 0 && !orphan.suspected && !orphan.detach_posted);
    assert!(live.suspected && !live.released);
    assert_eq!(live.peak_ns, receipt.cumulative);
    assert_eq!(counted(&host), (1, 0));
    // Aggregated by maximum: the orphan's zero changes nothing.
    let report = host.take_window_report().unwrap();
    assert_eq!(report.peak_ns, live.peak_ns);

    close_at(&host, &clock, T0 + 2 * S, &mut due);
    assert!(
        host.service_assessments()
            .iter()
            .filter(|a| a.epoch == 2)
            .all(|a| a.ledger == live_serial)
    );
    drop(publisher.tap().unwrap());
    close_at(&host, &clock, T0 + 3 * S, &mut due);
    let last = *host.service_assessments().last().unwrap();
    assert!(last.ledger == live_serial && last.detach_posted);
    assert_eq!(host.take_detach(3), Some(DetachReason::Budget));
}

/// The report has the closed epochs only, each maximum its own, and is
/// taken once.
#[test]
fn report_has_closed_epochs_only_and_is_taken_once() {
    let Some((host, clock)) = windowed(LOOSE) else {
        return;
    };
    let mut due = host.window_due_ns();
    assert!(install(&host, 1).is_none());
    let mut publisher = publisher(&host);
    drop(publisher.tap().unwrap());
    let first = only(publisher.take_window_receipts());
    // Nothing closed yet: the open epoch is in no report.
    assert_eq!(host.take_window_report().unwrap(), Report::default());

    // Epoch 1 three windows long, epoch 2 one: the shares differ.
    close_at(&host, &clock, T0 + 3 * S, &mut due);
    drop(publisher.tap().unwrap());
    let second = only(publisher.take_window_receipts());
    // Still open: not reported.
    let report = host.take_window_report().unwrap();
    assert_eq!(report.epochs, 1);
    assert_eq!(report.peak_ns, first.cumulative);
    assert_eq!(
        report.share_ppm,
        crate::epoch::share_ppm(first.cumulative, 3 * S)
    );
    assert_eq!(host.take_window_report().unwrap(), Report::default());

    close_at(&host, &clock, T0 + 4 * S, &mut due);
    let report = host.take_window_report().unwrap();
    assert_eq!(report.epochs, 1);
    assert_eq!(report.peak_ns, second.cumulative);
    assert_eq!(
        report.share_ppm,
        crate::epoch::share_ppm(second.cumulative, S)
    );
    assert!(host.service_assessments().iter().all(|a| !a.crossed));
}

/// Every kind charges the one budget: a tap and a bank event in epoch 1;
/// a standalone matching that entered epoch 1 and ends after its close
/// carries whole into epoch 2, and its post-store enters epoch 2.
#[test]
fn every_kind_charges_the_one_budget() {
    let Some((host, clock)) = windowed(LOOSE) else {
        return;
    };
    let mut due = host.window_due_ns();
    assert!(install(&host, 1).is_none());
    let mut publisher = publisher(&host);

    drop(publisher.tap().unwrap());
    let _ = publisher.bank_event(BankEventKind::Created, 1, 1, 0, 0);
    let receipts = publisher.take_window_receipts();
    assert_eq!(receipts.len(), 2);
    assert!(
        receipts
            .iter()
            .all(|r| (r.generation, r.entry_epoch, r.epoch) == (1, 1, 1))
    );
    // One running sum across kinds.
    assert_eq!(
        receipts[1].cumulative,
        receipts[0].amount + receipts[1].amount
    );
    let epoch_1 = receipts[1].cumulative;

    let mut standalone = publisher.standalone().unwrap();
    close_at(&host, &clock, T0 + S, &mut due);
    standalone.end_matching();
    let post_store = standalone.after_store();
    drop(post_store);
    let receipts = publisher.take_window_receipts();
    assert_eq!(receipts.len(), 2, "{receipts:?}");
    let (matching, stored) = (receipts[0], receipts[1]);
    assert_eq!((matching.entry_epoch, matching.epoch), (1, 2));
    assert!(matching.carried());
    assert_eq!(matching.cumulative, matching.amount);
    assert_eq!((stored.entry_epoch, stored.epoch), (2, 2));
    assert!(!stored.carried());
    assert_eq!(stored.cumulative, matching.amount + stored.amount);

    let one = host.service_assessments()[0];
    assert_eq!((one.epoch, one.peak_ns), (1, epoch_1));
    close_at(&host, &clock, T0 + 2 * S, &mut due);
    let two = host.service_assessments()[1];
    assert_eq!((two.epoch, two.peak_ns), (2, stored.cumulative));
}

/// The dev delay really lengthens the next due close, once per epoch; a
/// round that is not due neither waits nor uses one up.
#[test]
fn close_delay_lengthens_due_closes_once_each() {
    if Capability::detect().lock_free().is_err() {
        eprintln!("skipped: {UNSUPPORTED}");
        return;
    }
    // The service clock follows real time from T0, plus a jump.
    let born = Instant::now();
    let jump = Arc::new(AtomicU64::new(0));
    let mut config = config(LOOSE, &Arc::new(AtomicU64::new(0)));
    let clock_jump = Arc::clone(&jump);
    config.status_clock = Some(Arc::new(move || {
        T0 + clock_jump.load(SeqCst) + u64::try_from(born.elapsed().as_nanos()).unwrap()
    }));
    let host = Host::new_with_service_windows(config).unwrap();
    host.enable_service_assessment_log(8).unwrap();
    let mut due = host.window_due_ns();
    let delay = Duration::from_millis(20);
    host.set_service_close_delay_for_tests(delay, 2);
    let (epoch, start_1) = host.service_epoch();
    assert_eq!(epoch, 1);

    // Not due: no wait, nothing used up.
    host.close_windows(host.status_now(), &mut due);
    assert_eq!(host.service_epoch(), (1, start_1));
    assert_eq!(host.service_close_delay_state_for_tests(), (2, 0));

    // Due: the round reads the clock, waits, and reads it again.
    jump.store(S, SeqCst);
    let before = Instant::now();
    host.close_windows(host.status_now(), &mut due);
    assert!(before.elapsed() >= delay);
    let (epoch, start_2) = host.service_epoch();
    assert_eq!(epoch, 2);
    assert!(start_2 - start_1 >= S + u64::try_from(delay.as_nanos()).unwrap());
    assert_eq!(due, start_2 + S);
    assert_eq!(host.service_close_delay_state_for_tests(), (1, 1));

    jump.store(2 * S, SeqCst);
    let before = Instant::now();
    host.close_windows(host.status_now(), &mut due);
    assert!(before.elapsed() >= delay);
    let (epoch, start_3) = host.service_epoch();
    assert_eq!(epoch, 3);
    assert!(start_3 - start_2 >= S + u64::try_from(delay.as_nanos()).unwrap());
    assert_eq!(host.service_close_delay_state_for_tests(), (0, 2));

    // Both used: the third close is not delayed. Decided from the state
    // (none remaining, the last delayed epoch still 2), not from a wall
    // time bound, which a preempted test thread could break.
    jump.store(3 * S, SeqCst);
    host.close_windows(host.status_now(), &mut due);
    assert_eq!(host.service_epoch().0, 4);
    assert_eq!(host.service_close_delay_state_for_tests(), (0, 2));

    // No session ever attached: the epochs closed all the same, with no
    // ledger to assess.
    assert!(host.service_assessments().is_empty());
    assert_eq!(host.take_window_report().unwrap().epochs, 3);
}

/// The old sampled `TX_COMMIT` modes are stock-budget only: refused, and
/// counted, on a host with service windows.
#[test]
fn stock_tx_modes_refused_on_windowed_host() {
    let Some((host, _clock)) = windowed(LOOSE) else {
        return;
    };
    assert!(install(&host, 1).is_none());
    assert_eq!(host.service_window_mode_refusals(), 0);
    let mut publisher = publisher(&host);
    assert!(
        publisher
            .sampled_tx_tap::<{ Publisher::TX_TAP_SAMPLED }>()
            .is_none()
    );
    assert!(
        publisher
            .sampled_tx_tap::<{ Publisher::TX_TAP_COUNTED }>()
            .is_none()
    );
    assert!(
        publisher
            .sampled_tx_tap::<{ Publisher::TX_TAP_LOGGED }>()
            .is_none()
    );
    assert!(
        publisher
            .sampled_tx_tap::<{ Publisher::TX_TAP_FIXED_PHASE }>()
            .is_none()
    );
    assert_eq!(host.service_window_mode_refusals(), 4);
    assert!(publisher.take_window_receipts().is_empty());
}
