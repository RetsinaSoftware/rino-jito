//! A host with service windows on the real `mevStatus` round and the one
//! `mev-feed` emitter: each closed epoch is reported once, periodic or
//! final; the open epoch at the final datapoint is never reported; the two
//! maxima are each their own.
//!
//! The spend comes from real windowed `TX_COMMIT` taps on the counting
//! clock ([`Publisher::TX_TAP_WINDOWED_COUNTED`]): each is an exact miss
//! charged exactly its step to the session's ledger, so every epoch's spend
//! is a known amount and no wall-clock sleep orders one against another.
//! The generic tap's charges are covered by the ledger's own tests.

use {
    super::*,
    crate::{epoch::Capability, publisher::Publisher},
    mev_api::layout::{LayoutConfig, Limits},
    std::sync::atomic::{AtomicU64, Ordering::SeqCst},
};

const S: u64 = 1_000_000_000;
const T0: u64 = 10 * S;
const MS: u64 = 1_000_000;

/// The windowed tap on the counting clock, its charges recorded.
const COUNTED: u8 = Publisher::TX_TAP_WINDOWED_COUNTED;

/// An attached periodic datapoint with no lateness.
const PERIODIC: Interval = Interval::Periodic {
    lateness: (0, 0),
    attached: true,
};

/// A host with service windows on an injected service clock, its emitter
/// armed as `mevStatus` arms it, capturing datapoints; `None` where this
/// host cannot have service windows.
fn windowed() -> Option<(Arc<Host>, Arc<AtomicU64>)> {
    if Capability::detect().lock_free().is_err() {
        eprintln!("skipped: no lock-free 128-bit compare-and-swap");
        return None;
    }
    let clock = Arc::new(AtomicU64::new(T0));
    let mut config = HostConfig::new(std::path::PathBuf::from("/nonexistent/mev.sock"));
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
    // Nothing crosses: the test is about reporting.
    config.timing.tap_share_ppm = 1_000_000;
    // Datapoints only when the test asks.
    config.timing.metrics_period_ns = u64::MAX;
    config.stat_slots = 4;
    let reading = Arc::clone(&clock);
    config.status_clock = Some(Arc::new(move || reading.load(SeqCst)));
    let host = Host::new_with_service_windows(config).unwrap();
    host.capture_feed_samples();
    {
        let Window(base) = Window::new(host.stats.slot_count()).unwrap();
        let mut reporter = lock(&host.reporter);
        reporter.slot_tap_base = base;
        reporter.armed = true;
    }
    Some((host, clock))
}

/// One attached windowed `TX_COMMIT` call on the counting clock that
/// misses: an exact call of the open epoch, its prefix exactly `step_ns`
/// (two clock reads, no suffix), charged once at weight 1 in the epoch it
/// entered. Its receipt's cumulative: this publisher's spend in that epoch.
fn tx_miss(publisher: &mut Publisher, step_ns: u64) -> u64 {
    let open = publisher.host().service_epoch().0;
    Publisher::set_tx_counting_clock(1_000, step_ns);
    let mut tap = publisher.sampled_tx_tap::<COUNTED>().unwrap();
    assert_eq!(tap.decide(0, 1), None);
    drop(tap);
    assert_eq!(Publisher::tx_counting_clock_reads(), 2);
    let Some(charge) = Publisher::take_tx_window_charge() else {
        panic!("a diagnostic mode records")
    };
    assert_eq!(charge.entry_epoch, open, "{charge:?}");
    assert_eq!(charge.receipt_epoch, charge.entry_epoch, "{charge:?}");
    assert_eq!(charge.weight, 1, "{charge:?}");
    assert!(!charge.selected, "{charge:?}");
    assert_eq!(charge.prefix_ns, step_ns, "{charge:?}");
    assert_eq!(charge.suffix_ns, 0, "{charge:?}");
    assert_eq!(charge.amount, step_ns, "{charge:?}");
    charge.cumulative
}

#[test]
fn periodic_and_final_report_closed_epochs_once_and_never_the_open_one() {
    let Some((host, clock)) = windowed() else {
        return;
    };
    drop(host.install_session(Arc::new(host.session_for_tests(1).unwrap())));
    let mut publisher = host.publisher();
    let mut state = State::new(&host, T0);

    // Epoch 1: one miss of 1 ms; closed after one window.
    let epoch_1 = tx_miss(&mut publisher, MS);
    assert_eq!(epoch_1, MS);
    clock.store(T0 + S, SeqCst);
    assert!(tick(&host, &mut state, T0 + S));
    // Epoch 2 is open: its spend is in no datapoint yet.
    assert_eq!(tx_miss(&mut publisher, 3 * MS), 3 * MS);
    let epoch_2 = tx_miss(&mut publisher, 3 * MS);
    assert_eq!(epoch_2, 6 * MS);

    report(&host, PERIODIC);
    let samples = host.feed_samples();
    assert_eq!(samples.len(), 1);
    assert_eq!(samples[0].max_thread_window_tap_ns, as_i64(MS));
    assert_eq!(crate::epoch::share_ppm(epoch_1, S), 1_000);
    assert_eq!(samples[0].max_thread_tap_share_ppm, 1_000);

    // A periodic datapoint with nothing closed since: zero, not epoch 2's
    // running spend.
    report(&host, PERIODIC);
    let samples = host.feed_samples();
    assert_eq!(samples.len(), 2);
    assert_eq!(samples[1].max_thread_window_tap_ns, 0);
    assert_eq!(samples[1].max_thread_tap_share_ppm, 0);

    // Epoch 2 closes late (two windows long); epoch 3 opens and is spent
    // in, more than epoch 2, then the publisher is gone before the final
    // datapoint.
    clock.store(T0 + 3 * S, SeqCst);
    assert!(tick(&host, &mut state, T0 + 3 * S));
    let mut epoch_3 = 0;
    for _ in 0..3 {
        epoch_3 = tx_miss(&mut publisher, 5 * MS);
    }
    assert_eq!(epoch_3, 15 * MS);
    drop(publisher);

    report(
        &host,
        Interval::Final {
            detached_threads: 0,
        },
    );
    let samples = host.feed_samples();
    assert_eq!(samples.len(), 3);
    // Epoch 2 alone: its peak raw, its share of its actual length; the
    // open terminal epoch 3, larger in both, in neither.
    assert_eq!(samples[2].max_thread_window_tap_ns, as_i64(6 * MS));
    assert_eq!(crate::epoch::share_ppm(epoch_2, 2 * S), 3_000);
    assert_eq!(samples[2].max_thread_tap_share_ppm, 3_000);
    // Nothing after the final datapoint.
    report(&host, PERIODIC);
    assert_eq!(host.feed_samples().len(), 3);
}

/// The two maxima are independent: the largest peak and the largest share
/// come from different epochs of one period.
#[test]
fn peak_and_share_maxima_are_separate() {
    let Some((host, clock)) = windowed() else {
        return;
    };
    drop(host.install_session(Arc::new(host.session_for_tests(1).unwrap())));
    let mut publisher = host.publisher();
    let mut state = State::new(&host, T0);

    // Epoch 1: one miss of 1 ms, one window long: the larger share.
    let small = tx_miss(&mut publisher, MS);
    assert_eq!(small, MS);
    clock.store(T0 + S, SeqCst);
    assert!(tick(&host, &mut state, T0 + S));
    // Epoch 2: four misses of 1 ms, but a hundred windows long: the larger
    // peak, the smaller share.
    let mut large = 0;
    for _ in 0..4 {
        large = tx_miss(&mut publisher, MS);
    }
    assert_eq!(large, 4 * MS);
    clock.store(T0 + 101 * S, SeqCst);
    assert!(tick(&host, &mut state, T0 + 101 * S));

    report(&host, PERIODIC);
    let sample = host.feed_samples().pop().unwrap();
    assert_eq!(sample.max_thread_window_tap_ns, as_i64(4 * MS));
    let share_1 = crate::epoch::share_ppm(small, S);
    let share_2 = crate::epoch::share_ppm(large, 100 * S);
    assert_eq!((share_1, share_2), (1_000, 40));
    assert_eq!(sample.max_thread_tap_share_ppm, 1_000);
}
