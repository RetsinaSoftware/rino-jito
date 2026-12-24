//! The admission of both `TX_COMMIT` entries ([`Publisher::sampled_tx_tap`]
//! in the stock sampled mode and the windowed mode) through
//! `Publisher::pin_admitted`: a gate that closes between the entry's first
//! look and its pin refuses the entry, and the refused entry leaves the
//! sampler, the counters and the budget exactly as they were. The gate is
//! closed by the publisher's one-shot pin hook, by a stop or a detach.
//!
//! A refused entry is only observed: `None`, then snapshots. Nothing is
//! published and nothing a refused entry returned is dereferenced.

use {
    super::*,
    crate::{HostConfig, epoch::Capability, stats::FeedTotals},
    mev_api::layout::LayoutConfig,
    std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering::SeqCst},
    },
};

const S: u64 = 1_000_000_000;
const T0: u64 = 10 * S;
const SAMPLED: u8 = Publisher::TX_TAP_SAMPLED;
const WINDOWED: u8 = Publisher::TX_TAP_WINDOWED;

/// How the gate closes under the entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Closing {
    Stop,
    /// An ordinary end of session 1.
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

fn config(clock: &Arc<AtomicU64>) -> HostConfig {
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
    config.timing.tap_share_ppm = 1_000_000;
    config.stat_slots = 4;
    let reading = Arc::clone(clock);
    config.status_clock = Some(Arc::new(move || reading.load(SeqCst)));
    config
}

fn install(host: &Host, generation: u64) {
    let session = host.session_for_tests(generation).unwrap();
    drop(host.install_session(Arc::new(session)));
}

/// A stock host with session 1 attached.
fn stock() -> Arc<Host> {
    let clock = Arc::new(AtomicU64::new(T0));
    let host = Host::new(config(&clock)).unwrap();
    install(&host, 1);
    host
}

/// A host with service windows (epoch 1 open at [`T0`], every assessment
/// kept) and session 1 attached, and its service clock; `None` where
/// 128-bit compare-and-swap is not lock-free.
fn windowed() -> Option<(Arc<Host>, Arc<AtomicU64>)> {
    if Capability::detect().lock_free().is_err() {
        eprintln!("skipped: no lock-free 128-bit compare-and-swap");
        return None;
    }
    let clock = Arc::new(AtomicU64::new(T0));
    let host = Host::new_with_service_windows(config(&clock)).unwrap();
    host.enable_service_assessment_log(64).unwrap();
    install(&host, 1);
    Some((host, clock))
}

/// The host's totals with the process-wide fallback total left out, and
/// the sequences reserved so far.
fn counters(host: &Host) -> (FeedTotals, u64) {
    let totals = FeedTotals {
        tx_commit_plan_fallback_calls: 0,
        ..host.stats.totals()
    };
    (totals, host.seq_watermark())
}

/// Everything an entry can commit to the stock sampler: `(attached,
/// drawn_block, position, seeded, seed)`.
fn stock_sampler(publisher: &Publisher) -> (u64, u64, u8, bool, u64) {
    let sampler = &publisher.sampler;
    (
        sampler.attached,
        sampler.drawn_block,
        sampler.position,
        sampler.seeded,
        sampler.seed,
    )
}

/// Everything an entry can commit to the windowed sampler: its checkpoint
/// (phase, ordinal, exact use, draws, position, seed), the seeded flag and
/// the transition log.
fn window_sampler(publisher: &Publisher) -> (TxWindowCheckpoint, bool, usize, u64) {
    (
        publisher.tx_window_checkpoint(),
        publisher.sampler.seeded,
        publisher.tx_window_log().len(),
        publisher.tx_window_log_overflow(),
    )
}

/// One admitted call that selects nothing, dropped at once.
fn admitted_miss<const MODE: u8>(publisher: &mut Publisher) {
    let mut tap = publisher
        .sampled_tx_tap::<MODE>()
        .expect("an admitted entry");
    let _ = tap.decide(0, 1);
}

/// The stock sampled entry, refused after its pin at a fresh publisher's
/// first call (a new block's draw, the seed's mix and the ordinal all
/// pending): nothing is kept or counted.
#[test]
fn a_sampled_entry_refused_after_its_pin_commits_nothing() {
    for closing in CLOSINGS {
        let host = stock();
        let mut publisher = host.publisher();
        let sampler = stock_sampler(&publisher);
        let before = counters(&host);
        let closer = Arc::clone(&host);
        publisher.set_pin_hook(move || closing.close(&closer));

        let admitted = publisher.sampled_tx_tap::<SAMPLED>().is_some();

        assert!(!admitted, "{closing:?}");
        assert_eq!(stock_sampler(&publisher), sampler, "{closing:?}");
        assert_eq!(counters(&host), before, "{closing:?}");
    }
}

/// The same refusal at a block boundary of a publisher that has already
/// attached: the next block's draw is not kept, and the next admitted call
/// commits exactly what the refused one would have.
#[test]
fn a_sampled_entry_refused_at_a_block_boundary_keeps_its_ordinal_and_draw() {
    let host = stock();
    let mut publisher = host.publisher();
    for _ in 0..SAMPLE_PERIOD {
        admitted_miss::<SAMPLED>(&mut publisher);
    }
    let sampler = stock_sampler(&publisher);
    assert_eq!((sampler.0, sampler.1), (SAMPLE_PERIOD, 0), "block 0 drawn");
    let before = counters(&host);
    let closer = Arc::clone(&host);
    publisher.set_pin_hook(move || Closing::Detach.close(&closer));

    assert!(publisher.sampled_tx_tap::<SAMPLED>().is_none());
    assert_eq!(stock_sampler(&publisher), sampler);
    assert_eq!(counters(&host), before);

    // A fresh session: the next call is ordinal 64, block 1's first.
    install(&host, 2);
    admitted_miss::<SAMPLED>(&mut publisher);
    let (attached, drawn_block, position, seeded, seed) = stock_sampler(&publisher);
    assert_eq!(
        (attached, drawn_block, seeded),
        (SAMPLE_PERIOD + 1, 1, true)
    );
    assert_eq!((position, seed), (sample_position(sampler.4, 1), sampler.4));
    assert_eq!(counters(&host).0.taps, before.0.taps + 1);
}

/// The windowed entry, refused after its pin at a fresh publisher's first
/// call (an epoch transition pending): no phase, transition, ordinal or
/// exact use is kept, nothing is counted and the ledger is charged
/// nothing.
#[test]
fn a_windowed_entry_refused_after_its_pin_commits_nothing() {
    for closing in CLOSINGS {
        let Some((host, clock)) = windowed() else {
            return;
        };
        let mut publisher = host.publisher();
        publisher.reserve_tx_window_log(8).unwrap();
        let sampler = window_sampler(&publisher);
        assert_eq!(sampler.0.epoch, 0, "a transition is pending");
        let before = counters(&host);
        let closer = Arc::clone(&host);
        publisher.set_pin_hook(move || closing.close(&closer));

        let admitted = publisher.sampled_tx_tap::<WINDOWED>().is_some();

        assert!(!admitted, "{closing:?}");
        assert_eq!(window_sampler(&publisher), sampler, "{closing:?}");
        assert_eq!(counters(&host), before, "{closing:?}");
        // The service's own figure for generation 1's epoch.
        clock.store(T0 + S, SeqCst);
        let mut due = host.window_due_ns();
        host.close_windows(T0 + S, &mut due);
        let peaks = host
            .service_assessments()
            .iter()
            .filter(|assessment| assessment.generation == 1)
            .map(|assessment| assessment.peak_ns)
            .collect::<Vec<_>>();
        assert_eq!(peaks, [0], "{closing:?}");
    }
}

/// The windowed refusal at the first weighted block of an epoch (64 exact
/// calls used, a new draw pending), then the epoch's first call after a
/// close: neither the draw nor the transition is kept, and the next
/// admitted calls commit them once.
#[test]
fn a_windowed_entry_refused_at_a_boundary_keeps_its_draw_and_phase() {
    let Some((host, clock)) = windowed() else {
        return;
    };
    let mut publisher = host.publisher();
    publisher.reserve_tx_window_log(8).unwrap();
    for _ in 0..EXACT_CALLS {
        admitted_miss::<WINDOWED>(&mut publisher);
    }
    let sampler = window_sampler(&publisher);
    assert_eq!(
        (
            sampler.0.epoch,
            sampler.0.exact_used,
            sampler.0.draws,
            sampler.2
        ),
        (1, EXACT_CALLS, 0, 1),
        "epoch 1, its exact calls used, no draw yet"
    );
    let before = counters(&host);
    let closer = Arc::clone(&host);
    publisher.set_pin_hook(move || Closing::Detach.close(&closer));

    assert!(publisher.sampled_tx_tap::<WINDOWED>().is_none());
    assert_eq!(window_sampler(&publisher), sampler, "the draw is not kept");
    assert_eq!(counters(&host), before);

    // A fresh session takes the pending draw once.
    install(&host, 2);
    admitted_miss::<WINDOWED>(&mut publisher);
    let (checkpoint, seeded, log, _) = window_sampler(&publisher);
    assert_eq!(
        (checkpoint.attached, checkpoint.draws, seeded, log),
        (65, 1, true, 1)
    );

    // Epoch 2 opens; an entry refused there keeps epoch 1's phase.
    clock.store(T0 + S, SeqCst);
    let mut due = host.window_due_ns();
    host.close_windows(T0 + S, &mut due);
    assert_eq!(host.entry_epoch(), 2);
    let sampler = window_sampler(&publisher);
    let before = counters(&host);
    let closer = Arc::clone(&host);
    publisher.set_pin_hook(move || assert!(closer.clear_session(2)));

    assert!(publisher.sampled_tx_tap::<WINDOWED>().is_none());
    assert_eq!(window_sampler(&publisher), sampler, "no transition is kept");
    assert_eq!(counters(&host), before);

    install(&host, 3);
    admitted_miss::<WINDOWED>(&mut publisher);
    let (checkpoint, _, log, _) = window_sampler(&publisher);
    assert_eq!(
        (
            checkpoint.epoch,
            checkpoint.epoch_first_ordinal,
            checkpoint.exact_used,
            log
        ),
        (2, 65, 1, 2),
        "one transition, its first exact call"
    );
    assert_eq!(
        publisher.tx_window_log()[1],
        TxWindowTransition {
            epoch: 2,
            attached_at: 65,
            draws_at: 1,
            exact: false,
        }
    );
}

/// A control: on a fresh host whose gate stays open, both entries are
/// admitted, take their ordinal and are charged once.
#[test]
fn an_entry_on_a_fresh_current_host_is_admitted() {
    let host = stock();
    let mut publisher = host.publisher();
    admitted_miss::<SAMPLED>(&mut publisher);
    assert_eq!(publisher.tx_attached_calls(), 1);
    assert_eq!(counters(&host).0.taps, 1);

    let Some((host, _clock)) = windowed() else {
        return;
    };
    let mut publisher = host.publisher();
    admitted_miss::<WINDOWED>(&mut publisher);
    let checkpoint = publisher.tx_window_checkpoint();
    assert_eq!(
        (checkpoint.attached, checkpoint.epoch, checkpoint.exact_used),
        (1, 1, 1)
    );
    assert_eq!(counters(&host).0.taps, 1);
}
