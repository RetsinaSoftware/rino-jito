// `--variant adjacent-windowed`: the adjacent-owner candidate on the host's
// service-window tap (`Publisher::TX_TAP_WINDOWED`), on a host built with
// `Host::new_with_service_windows`. Included into `imp` of
// `../mev_tx_commit.rs`; shares its helpers.
//
// The same fixture, anchor, replay, pacing, consumer and checks as the
// staged and `sampled-mixed` routes; only the host constructor and the tap
// mode differ. Nothing is added to the timed loop: the windowed schedule is
// reconstructed after the run from
//
// - the explicit seed (`--sample-seed`, set with `set_tx_sample_seed`
//   before the publisher's first windowed call);
// - the publisher's cold transition log (`reserve_tx_window_log`,
//   `WINDOW_LOG_CAP` entries reserved before the anchor; the host writes an
//   entry only when a tap entry observes a new service epoch);
// - three checkpoints (`tx_window_checkpoint`): after seeding, before the
//   first and after the last timed call, each with the log length at that
//   moment;
// - `Publisher::tx_sample_position(seed, d)`, the position of lifetime
//   draw `d`.
//
// The schedule (option B of the service-window design): within an epoch
// whose transition is `(epoch, attached_at, draws_at, exact)`, every call is
// timed exactly if `exact` (the check after a suspicion, design 26.5.3: no
// draw is taken). Otherwise the phase is sampled, and the attached call
// of lifetime ordinal `o` has relative index `r = o - attached_at`. `r < 64`
// is timed exactly. Otherwise it is in relative block `j = (r - 64) / 64`,
// whose position is that of draw `draws_at + j`, and it is sampled (weight
// 64) when `(r - 64) % 64` equals that position. A call's governing
// transition is the last one logged with `attached_at <= o`: an entry that
// observed a change and did not attach logs the ordinal it would have
// taken, so a later attached call is governed by it. The rule and the log's
// own checks are in `replay.rs`.

/// Entries of the producer's transition log, reserved before its first
/// windowed call.
const WINDOW_LOG_CAP: usize = 4096;
/// Entries of the host's assessment log, enabled before the attach.
const ASSESSMENT_LOG_CAP: usize = 4096;
/// The windowed schedule's version: in the JSON and in the schedule file.
const WINDOW_SCHEDULE_VERSION: &str = "service-window-first64-v2";
/// The schedule file's magic and version (see [`write_window_schedule`]).
const WINDOW_SCHEDULE_MAGIC: [u8; 8] = *b"MEVWSCH\0";
const WINDOW_SCHEDULE_FILE_VERSION: u32 = 2;
/// `--window-phase`: where the timed loop starts relative to the service's
/// epochs. Declared, never inferred.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WindowPhase {
    /// Right after the drained warm-up, wherever the epoch is.
    Natural,
    /// After the drained warm-up, wait (polling `Host::service_epoch` every
    /// ~100 µs with a short sleep between reads, no tap) until the service
    /// publishes a new epoch; the first timed call is then the producer's
    /// first tap of that epoch.
    FreshEpoch,
}

impl WindowPhase {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "natural" => Ok(Self::Natural),
            "fresh-epoch" => Ok(Self::FreshEpoch),
            other => Err(format!(
                "--window-phase: {other} is not natural or fresh-epoch"
            )),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Natural => "natural",
            Self::FreshEpoch => "fresh-epoch",
        }
    }
}

/// The publisher's windowed sampler (`Publisher::tx_window_checkpoint`),
/// copied field by field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WindowState {
    seed: Option<u64>,
    explicit: bool,
    /// Attached windowed taps so far: the next one's ordinal.
    attached: u64,
    epoch: u64,
    /// The phase begun there is an exact one.
    exact_phase: bool,
    epoch_first_ordinal: u64,
    exact_used: u8,
    /// Draws taken so far: the next draw's index.
    draws: u64,
    position: Option<u8>,
    block_first_ordinal: u64,
}

impl WindowState {
    fn json(&self) -> Value {
        json!({
            "seed": self.seed.filter(|_| self.explicit).map(|seed| format!("{seed:#018x}")),
            "explicit_seed": self.explicit,
            "attached": self.attached,
            "epoch": self.epoch,
            "exact_phase": self.exact_phase,
            "epoch_first_ordinal": self.epoch_first_ordinal,
            "exact_used": self.exact_used,
            "draws": self.draws,
            "position": self.position,
            "block_first_ordinal": self.block_first_ordinal,
        })
    }
}

/// One cold read of the windowed state: the checkpoint, the transition
/// log's length and overflow at that moment, and the host's published
/// epoch.
#[derive(Clone, Copy, Debug)]
struct WindowRead {
    state: WindowState,
    log_len: usize,
    log_overflow: u64,
    /// `Host::service_epoch`: `(published epoch, its start_ns)`.
    service_epoch: (u64, u64),
    /// `now_ns` right after the read.
    at_ns: u64,
}

impl WindowRead {
    fn json(&self) -> Value {
        json!({
            "checkpoint": self.state.json(),
            "log_len": self.log_len,
            "log_overflow": self.log_overflow,
            "service_epoch": self.service_epoch.0,
            "service_epoch_start_ns": self.service_epoch.1,
            "at_ns": self.at_ns,
        })
    }
}

/// Reads the windowed state of this thread's publisher. Cold: outside the
/// warm-up and timed loops.
fn read_window(host: &Host) -> Option<WindowRead> {
    let (state, log_len, log_overflow) = mev_host::with_publisher(|publisher| {
        let checkpoint = publisher.tx_window_checkpoint();
        (
            WindowState {
                seed: checkpoint.seed,
                explicit: checkpoint.explicit,
                attached: checkpoint.attached,
                epoch: checkpoint.epoch,
                exact_phase: checkpoint.exact_phase,
                epoch_first_ordinal: checkpoint.epoch_first_ordinal,
                exact_used: checkpoint.exact_used,
                draws: checkpoint.draws,
                position: checkpoint.position,
                block_first_ordinal: checkpoint.block_first_ordinal,
            },
            publisher.tx_window_log().len(),
            publisher.tx_window_log_overflow(),
        )
    })?;
    let service_epoch = host.service_epoch();
    Some(WindowRead {
        state,
        log_len,
        log_overflow,
        service_epoch,
        at_ns: now_ns(),
    })
}

/// The candidate on the service-window tap: the once-per-key
/// decision and placement policy 1, both fixed at compile time, charged
/// under service-defined epochs.
struct Windowed;

impl Route for Windowed {
    const LABEL: &'static str = "adjacent-windowed";
    const PATH: &'static str =
        "mev::enabled() + tx_bench::publish_commits_windowed \
         (Publisher::sampled_tx_tap::<TX_TAP_WINDOWED>: one relaxed load of the service epoch at \
         entry; the first 64 attached calls of each epoch have their prefix timed exactly, then \
         one fresh draw per epoch-relative block of 64, prefix x64; the same selection-only \
         decision scan, demand walk and closed-form plan as sampled-mixed) -> TxTap::publish \
         (policy 1) -> TxTap drop (one charge into the generation's service ledger, landing in \
         the entry epoch or, if it has closed, the next)";

    #[inline(always)]
    fn publish(
        &self,
        slot: solana_clock::Slot,
        bank_id: solana_accounts_db::bank_id::BankId,
        feature_set: &agave_feature_set::FeatureSet,
        txs: &Txs,
        results: &[TransactionProcessingResult],
        indexes: TransactionIndexes<'_>,
    ) {
        tx_bench::publish_commits_windowed(slot, bank_id, feature_set, txs, results, indexes);
    }

    fn fixed(
        &self,
        slot: solana_clock::Slot,
        bank_id: solana_accounts_db::bank_id::BankId,
        feature_set: &agave_feature_set::FeatureSet,
        txs: &Txs,
        results: &[TransactionProcessingResult],
        indexes: TransactionIndexes<'_>,
    ) -> Result<FixedOffer, String> {
        let offers = tx_bench::publish_sampled_fixed_prefix::<
            { mev_host::Publisher::TX_TAP_WINDOWED },
            _,
        >(slot, bank_id, feature_set, txs, results, indexes);
        match offers.as_slice() {
            [offer] => Ok(FixedOffer {
                outcome: offer.outcome,
                encoded: offer.encoded,
                real_call: true,
                plan: Some(offer.plan),
            }),
            other => Err(format!(
                "the windowed fixed-prefix call made {} offers: {other:?}",
                other.len()
            )),
        }
    }

    fn seed_sampler(&self, seed: u64) -> Result<(), String> {
        mev_host::with_publisher(|publisher| publisher.set_tx_sample_seed(seed))
            .ok_or_else(|| "no publisher on the producer thread to seed".to_string())
    }

    fn host_mode(&self) -> HostMode {
        HostMode::ServiceWindows
    }

    fn prepare_window(&self, host: &Host) -> Result<Option<WindowRead>, String> {
        mev_host::with_publisher(|publisher| publisher.reserve_tx_window_log(WINDOW_LOG_CAP))
            .ok_or("no publisher on the producer thread")?
            .map_err(|error| format!("reserve_tx_window_log({WINDOW_LOG_CAP}): {error}"))?;
        read_window(host)
            .map(Some)
            .ok_or_else(|| "no publisher to read the window state from".to_string())
    }

    fn window_read(&self, host: &Host) -> Option<WindowRead> {
        read_window(host)
    }

    fn window_log(&self) -> Option<Vec<Transition>> {
        copy_log()
    }
}

/// The validator's own route (section 4.5): the bank's call as wired, the
/// gate then `publish_commits`, which dispatches on the producer's
/// publisher, on the host the validator builds (`Host::new_validator`).
/// Measured where that host has service windows, so the dispatch takes the
/// windowed route; the run is refused otherwise (the stock fallback is the
/// `staged` row). The same seed, phase, schedule reconstruction and
/// assessments as [`Windowed`].
struct ValidatorAsWired;

impl Route for ValidatorAsWired {
    const LABEL: &'static str = "validator-as-wired";
    const PATH: &'static str = "mev::enabled() + runtime::mev::publish_commits (the validator's \
                                dispatch: Publisher::has_service_windows -> the windowed route of \
                                feed::tx_commit, Publisher::sampled_tx_tap::<TX_TAP_WINDOWED>, \
                                the same decision, plan, placement and charge as \
                                adjacent-windowed) on Host::new_validator";

    #[inline(always)]
    fn publish(
        &self,
        slot: solana_clock::Slot,
        bank_id: solana_accounts_db::bank_id::BankId,
        feature_set: &agave_feature_set::FeatureSet,
        txs: &Txs,
        results: &[TransactionProcessingResult],
        indexes: TransactionIndexes<'_>,
    ) {
        tx_bench::publish_commits_as_wired(slot, bank_id, feature_set, txs, results, indexes);
    }

    fn fixed(
        &self,
        slot: solana_clock::Slot,
        bank_id: solana_accounts_db::bank_id::BankId,
        feature_set: &agave_feature_set::FeatureSet,
        txs: &Txs,
        results: &[TransactionProcessingResult],
        indexes: TransactionIndexes<'_>,
    ) -> Result<FixedOffer, String> {
        Windowed.fixed(slot, bank_id, feature_set, txs, results, indexes)
    }

    fn seed_sampler(&self, seed: u64) -> Result<(), String> {
        Windowed.seed_sampler(seed)
    }

    fn host_mode(&self) -> HostMode {
        HostMode::Validator
    }

    fn prepare_window(&self, host: &Host) -> Result<Option<WindowRead>, String> {
        Windowed.prepare_window(host)
    }

    fn window_read(&self, host: &Host) -> Option<WindowRead> {
        read_window(host)
    }

    fn window_log(&self) -> Option<Vec<Transition>> {
        copy_log()
    }
}

/// Which constructor a route's host comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostMode {
    /// `Host::new`: the stock per-publisher quota on fixed windows.
    Stock,
    /// `Host::new_with_service_windows`: the service-window ledger; refused
    /// (an error, never a stock fallback) without a lock-free 128-bit
    /// compare-and-swap.
    ServiceWindows,
    /// `Host::new_validator`, the validator's constructor; the run is
    /// refused unless it built service windows.
    Validator,
}

impl HostMode {
    fn name(self) -> &'static str {
        match self {
            Self::Stock => "Host::new (stock quota)",
            Self::ServiceWindows => "Host::new_with_service_windows (service-window ledger)",
            Self::Validator => "Host::new_validator (service-window ledger where lock-free)",
        }
    }

    /// The host has, and must report, service windows.
    fn windowed(self) -> bool {
        matches!(self, Self::ServiceWindows | Self::Validator)
    }
}

/// The host of `mode`, started (service, then accepting) but not attached.
/// The service-window host gets its assessment log before anything can
/// attach.
fn start_host(mode: HostMode, config: mev_host::HostConfig) -> Result<Arc<Host>, String> {
    let host = match mode {
        HostMode::Stock => Host::new(config).map_err(|error| format!("Host::new: {error:?}"))?,
        HostMode::ServiceWindows => {
            let host = Host::new_with_service_windows(config)
                .map_err(|error| format!("Host::new_with_service_windows: {error:?}"))?;
            // Reserved before anything can attach; a refused reservation
            // is the run's error, never a run without the log.
            host.enable_service_assessment_log(ASSESSMENT_LOG_CAP)
                .map_err(|error| {
                    format!("enable_service_assessment_log({ASSESSMENT_LOG_CAP}): {error}")
                })?;
            host
        }
        HostMode::Validator => {
            let host = Host::new_validator(config)
                .map_err(|error| format!("Host::new_validator: {error:?}"))?;
            let capability = host.service_window_capability();
            if !capability.windows {
                return Err(format!(
                    "Host::new_validator built the stock fallback here ({}): measure it with \
                     --variant staged",
                    capability.backend
                ));
            }
            host.enable_service_assessment_log(ASSESSMENT_LOG_CAP)
                .map_err(|error| {
                    format!("enable_service_assessment_log({ASSESSMENT_LOG_CAP}): {error}")
                })?;
            host
        }
    };
    host.start_service()
        .map_err(|error| format!("start_service: {error:?}"))?;
    host.start_accepting()
        .map_err(|error| format!("start_accepting: {error:?}"))?;
    Ok(host)
}

/// The host's mode and capability, for the receipt. A route whose host
/// does not report the mode it asked for fails the run.
fn host_receipt(mode: HostMode, host: &Host, failures: &mut Vec<String>) -> Value {
    let capability = host.service_window_capability();
    let windows = capability.windows;
    if windows != mode.windowed() {
        failures.push(format!(
            "the host reports service windows {windows}, the route asked for {}",
            mode.name()
        ));
    }
    if mode.windowed() && !capability.lock_free {
        failures.push("a service-window host without a lock-free backend".to_string());
    }
    json!({
        "constructor": mode.name(),
        // The feed memory policy's outcome (design 29.1) as `mevStatus`
        // reports it: part of the run's identity for a paired comparison.
        "feed_numa_policy": format!("{:?}", host.status().feed_numa_policy),
        "service_windows": windows,
        "lock_free": capability.lock_free,
        "always_lock_free": capability.always_lock_free,
        "backend": capability.backend,
    })
}

/// The fresh-epoch poll's sleep between two reads of `Host::service_epoch`
/// (which takes the service registry's lock: a cold status read, not to be
/// spun on).
const FRESH_EPOCH_POLL: Duration = Duration::from_micros(100);

/// `--window-phase fresh-epoch`: on the producer, after the drained
/// warm-up, polls `Host::service_epoch` every [`FRESH_EPOCH_POLL`] (a short
/// sleep between reads) until the host publishes an epoch later than the
/// one it reads first; returns as soon as it sees it, so the first timed
/// call follows the observed change directly. No tap, no ordinal, no draw.
/// Returns `(epoch waited from, epoch started, its start_ns, ns waited,
/// polls)`.
fn wait_fresh_epoch(host: &Host, shared: &Shared) -> Result<(u64, u64, u64, u64, u64), String> {
    let start = now_ns();
    let (from, _) = host.service_epoch();
    let mut polls = 0u64;
    loop {
        let (epoch, start_ns) = host.service_epoch();
        polls = polls.wrapping_add(1);
        if epoch != from {
            return Ok((from, epoch, start_ns, now_ns().wrapping_sub(start), polls));
        }
        if shared.abort.0.load(Relaxed) {
            return Err("aborted while waiting for a fresh epoch".to_string());
        }
        if now_ns().wrapping_sub(start) > STALL_NS {
            return Err(format!("no new service epoch after epoch {from} in 30 s"));
        }
        thread::sleep(FRESH_EPOCH_POLL);
    }
}

/// The producer's phase choice after the drained warm-up (both run
/// shapes): nothing for `natural` or a stock route, the fresh-epoch wait
/// otherwise. Never inside the timed loop.
fn window_phase<R: Route>(
    route: &R,
    host: &Host,
    options: &Options,
    shared: &Shared,
    phases: &mut Vec<(&'static str, u64)>,
) -> Result<Value, String> {
    if !route.host_mode().windowed() {
        return Ok(Value::Null);
    }
    let Some(phase) = options.window_phase else {
        return Err("a windowed route without --window-phase".to_string());
    };
    match phase {
        WindowPhase::Natural => Ok(json!({ "phase": phase.name() })),
        WindowPhase::FreshEpoch => {
            let (from, epoch, start_ns, waited, polls) = wait_fresh_epoch(host, shared)?;
            phases.push(("fresh_epoch_observed", now_ns()));
            Ok(json!({
                "phase": phase.name(),
                "waited_from_epoch": from,
                "epoch": epoch,
                "epoch_start_ns": start_ns,
                "waited_ns": waited,
                "polls": polls,
                "poll_sleep_ns": FRESH_EPOCH_POLL.as_nanos() as u64,
                "how": "on the producer thread, Host::service_epoch (a cold read under the \
                        service registry's lock) every ~100 us with a sleep between reads; \
                        no tap. The timed loop starts right after the change is seen",
            }))
        }
    }
}

/// Checks a checkpoint against the log as it stood at the read.
fn check_window_read(
    what: &str,
    seed: u64,
    read: &WindowRead,
    log: &[Transition],
    failures: &mut Vec<String>,
) {
    let Some(transition) = read.log_len.checked_sub(1).and_then(|last| log.get(last)) else {
        // Before the first windowed call: nothing attached, nothing drawn.
        if read.state.attached != 0 || read.state.draws != 0 || read.state.exact_used != 0 {
            failures.push(format!(
                "window checkpoint '{what}': windowed calls but no transition logged: {:?}",
                read.state
            ));
        }
        return;
    };
    let state = &read.state;
    let Some(r) = state.attached.checked_sub(transition.attached_at) else {
        failures.push(format!(
            "window checkpoint '{what}': attached {} before its transition at {}",
            state.attached, transition.attached_at
        ));
        return;
    };
    let (exact, draws, block) = transition.state_after(seed, r);
    let mut wrong = Vec::new();
    if state.epoch != transition.epoch {
        wrong.push(format!("epoch {} (log {})", state.epoch, transition.epoch));
    }
    if state.exact_phase != transition.exact {
        wrong.push(format!(
            "exact phase {} (log {})",
            state.exact_phase, transition.exact
        ));
    }
    if transition.exact && state.position.is_some() {
        wrong.push(format!("position {:?} in an exact phase", state.position));
    }
    if state.epoch_first_ordinal != transition.attached_at {
        wrong.push(format!(
            "epoch_first_ordinal {} (log {})",
            state.epoch_first_ordinal, transition.attached_at
        ));
    }
    if state.exact_used != exact {
        wrong.push(format!("exact_used {} (replay {exact})", state.exact_used));
    }
    if state.draws != draws {
        wrong.push(format!("draws {} (replay {draws})", state.draws));
    }
    if let Some(Block {
        position,
        first_ordinal: first,
        ..
    }) = block
    {
        if state.position != Some(position) {
            wrong.push(format!("position {:?} (replay {position})", state.position));
        }
        if state.block_first_ordinal != first {
            wrong.push(format!(
                "block_first_ordinal {} (replay {first})",
                state.block_first_ordinal
            ));
        }
    }
    if !wrong.is_empty() {
        failures.push(format!(
            "window checkpoint '{what}' disagrees with the replay: {}",
            wrong.join(", ")
        ));
    }
}

/// Latency quantiles of one cohort's samples (sorted here).
fn cohort_latency(mut samples: Vec<u32>) -> Value {
    if samples.is_empty() {
        return json!({ "count": 0 });
    }
    samples.sort_unstable();
    let sum: u64 = samples.iter().map(|sample| u64::from(*sample)).sum();
    json!({
        "count": samples.len(),
        "min": samples[0],
        "p50": rank(&samples, 1, 2),
        "p90": rank(&samples, 9, 10),
        "p99": rank(&samples, 99, 100),
        "p99_9": rank(&samples, 999, 1000),
        "max": samples[samples.len() - 1],
        "mean": sum as f64 / samples.len() as f64,
    })
}

/// One draw a timed call's block used.
struct DrawUse {
    index: u64,
    position: u8,
    epoch: u64,
    block_first_ordinal: u64,
}

/// The windowed schedule of the timed calls, reconstructed from the seed,
/// the transition log and the checkpoints (see the file's head), with each
/// cohort's latency from the chronological `samples`; written to
/// `schedule_out` if given. Failures go to `failures`. Never in the
/// bracket.
#[allow(clippy::too_many_arguments)]
fn window_schedule_json(
    expected_seed: Option<u64>,
    seeded: Option<WindowRead>,
    before: Option<WindowRead>,
    after: Option<WindowRead>,
    log: Option<Vec<Transition>>,
    window_ns: u64,
    samples: &[u32],
    phase: Value,
    schedule_out: Option<&str>,
    failures: &mut Vec<String>,
) -> Value {
    let (Some(seeded), Some(before), Some(after), Some(log)) = (seeded, before, after, log) else {
        failures.push("a windowed route without its checkpoints or log".to_string());
        return Value::Null;
    };
    let timed = samples.len() as u64;
    let Some(expected) = expected_seed else {
        failures.push("a windowed route without --sample-seed".to_string());
        return Value::Null;
    };
    for (what, read) in [("seeded", &seeded), ("before", &before), ("after", &after)] {
        if !(read.state.explicit && read.state.seed == Some(expected)) {
            failures.push(format!(
                "the window checkpoint '{what}' is not on the explicit seed {expected:#x}: {:?}",
                read.state
            ));
        }
    }
    let seed = expected;

    // The sidecar's own integrity: no overflow, room left, monotone.
    let overflow = after.log_overflow;
    if overflow != 0 {
        failures.push(format!("the transition log overflowed {overflow} times"));
    }
    if log.len() != after.log_len || log.len() > WINDOW_LOG_CAP {
        failures.push(format!(
            "the transition log has {} entries, {} at the last read, capacity {WINDOW_LOG_CAP}",
            log.len(),
            after.log_len
        ));
    }
    let span_ns = after.at_ns.wrapping_sub(seeded.at_ns);
    let bound = span_ns
        .checked_div(window_ns)
        .unwrap_or(u64::MAX)
        .saturating_add(2);
    if bound > WINDOW_LOG_CAP as u64 {
        failures.push(format!(
            "the run spans up to {bound} epochs, more than the log's {WINDOW_LOG_CAP} entries"
        ));
    }
    failures.extend(check_log(&log));
    check_window_read("seeded", seed, &seeded, &log, failures);
    check_window_read("before", seed, &before, &log, failures);
    check_window_read("after", seed, &after, &log, failures);
    let attached_timed = after.state.attached.wrapping_sub(before.state.attached);
    if attached_timed != timed {
        failures.push(format!(
            "{attached_timed} attached windowed taps over {timed} timed calls"
        ));
    }
    if timed == 0 {
        return json!({ "error": "no timed calls" });
    }

    // Every timed call's kind, in call order.
    let first = before.state.attached;
    let Some(mut governing) = log.iter().rposition(|entry| entry.attached_at <= first) else {
        failures.push(format!(
            "no logged transition governs the first timed ordinal {first}"
        ));
        return Value::Null;
    };
    let mut kinds = Vec::with_capacity(samples.len());
    let mut draws: Vec<DrawUse> = Vec::new();
    let mut epochs: Vec<Value> = Vec::new();
    let mut cohort: [Vec<u32>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut epoch_counts = [0u64; 3];
    let mut epoch_first_index = 0u64;
    let mut sampled_histogram = [0u64; 64];
    // One timed epoch's summary: its transition, the timed calls `from..=to`
    // it governed and their kinds.
    let close_epoch =
        |epochs: &mut Vec<Value>, transition: &Transition, counts: [u64; 3], from: u64, to: u64| {
            epochs.push(json!({
                "epoch": transition.epoch,
                "attached_at": transition.attached_at,
                "draws_at": transition.draws_at,
                "exact_phase": transition.exact,
                "first_timed_index": from,
                "last_timed_index": to,
                "first_timed_relative": (first + from).wrapping_sub(transition.attached_at),
                "unsampled": counts[0],
                "exact": counts[1],
                "weighted": counts[2],
            }));
        };
    for (index, sample) in (0u64..).zip(samples) {
        let ordinal = first.wrapping_add(index);
        while governing + 1 < log.len() && log[governing + 1].attached_at <= ordinal {
            if index > epoch_first_index || epoch_counts.iter().any(|count| *count > 0) {
                close_epoch(
                    &mut epochs,
                    &log[governing],
                    epoch_counts,
                    epoch_first_index,
                    index.saturating_sub(1),
                );
            }
            epoch_counts = [0; 3];
            epoch_first_index = index;
            governing += 1;
        }
        let transition = &log[governing];
        let (kind, block) = transition.kind(seed, ordinal);
        if let Some(block) = block {
            if draws.last().is_none_or(|last| last.index != block.draw) {
                draws.push(DrawUse {
                    index: block.draw,
                    position: block.position,
                    epoch: transition.epoch,
                    block_first_ordinal: block.first_ordinal,
                });
            }
            if kind == CallKind::Weighted {
                sampled_histogram[usize::from(block.position)] += 1;
            }
        }
        kinds.push(kind as u8);
        epoch_counts[kind as usize] += 1;
        cohort[kind as usize].push(*sample);
    }
    close_epoch(
        &mut epochs,
        &log[governing],
        epoch_counts,
        epoch_first_index,
        timed - 1,
    );
    let counts = [
        cohort[0].len() as u64,
        cohort[1].len() as u64,
        cohort[2].len() as u64,
    ];
    if after.service_epoch.0 < before.service_epoch.0 {
        failures.push("the host's published epoch went backwards".to_string());
    }
    let new_epochs_in_timed = log
        .iter()
        .filter(|entry| entry.attached_at > first && entry.attached_at - first < timed)
        .count();

    let mut written = Value::Null;
    if let Some(path) = schedule_out {
        match write_window_schedule(
            path, seed, first, &seeded, &before, &after, &log, &draws, &kinds,
        ) {
            Ok(bytes) => written = json!({ "path": path, "bytes": bytes }),
            Err(error) => failures.push(format!("--window-schedule-out {path}: {error}")),
        }
    }
    let [unsampled, exact, weighted] = cohort;
    json!({
        "schedule_version": WINDOW_SCHEDULE_VERSION,
        "rule": "per phase of a service epoch (transition (epoch, attached_at, draws_at, \
                 exact)): attached ordinal o, r = o - attached_at; in an exact phase every \
                 call exact (prefix timed, weight 1) and no draw; else r < 64 exact; \
                 otherwise block j = (r - 64) / 64 uses lifetime draw draws_at + j, \
                 position = Publisher::tx_sample_position(seed, draws_at + j), sampled \
                 (weight 64) when (r - 64) % 64 == position; a call is governed by the last \
                 transition with attached_at <= o",
        "seed": format!("{seed:#018x}"),
        "phase": phase,
        "checkpoints": {
            "seeded": seeded.json(),
            "before": before.json(),
            "after": after.json(),
        },
        "timed_first_ordinal": first,
        "timed_calls": timed,
        "attached_timed": attached_timed,
        "cohorts": {
            "exact": counts[1],
            "weighted": counts[2],
            "unsampled": counts[0],
        },
        "cohort_latency_ns": {
            "exact": cohort_latency(exact),
            "weighted": cohort_latency(weighted),
            "unsampled": cohort_latency(unsampled),
            "note": "chronological samples split by the reconstructed kind of each call; \
                     each includes one clock read pair",
        },
        "epochs_touched": epochs,
        "new_epochs_in_timed": new_epochs_in_timed,
        "draws_touched": draws.len(),
        "draws": draws.iter().map(|draw| json!({
            "index": draw.index,
            "position": draw.position,
            "epoch": draw.epoch,
            "block_first_ordinal": draw.block_first_ordinal,
        })).collect::<Vec<_>>(),
        "sampled_position_histogram": sampled_histogram.to_vec(),
        "transition_log": {
            "capacity": WINDOW_LOG_CAP,
            "entries": log.len(),
            "overflow": overflow,
            "epoch_bound_for_run": bound,
            "records": log.iter().map(|entry| json!([entry.epoch, entry.attached_at, entry.draws_at, u64::from(entry.exact)])).collect::<Vec<_>>(),
            "record_fields": ["epoch", "attached_at", "draws_at", "exact"],
        },
        "schedule_out": written,
        "instrumentation": "cold sidecar only: the host appends to the producer's \
                            pre-reserved transition log when a tap entry observes a new \
                            service epoch; the bench reads the checkpoint, the log and \
                            Host::service_epoch after seeding, before the first and after \
                            the last timed call, never in the loops",
    })
}

/// [`window_schedule_json`] of a finished producer (both run shapes), with
/// its samples still in call order; `Null` for a stock route. Takes the
/// copied transition log out of the report.
fn window_schedule_for(
    mode: HostMode,
    options: &Options,
    produced: &mut ProducerReport,
    window_ns: u64,
    failures: &mut Vec<String>,
) -> Value {
    if !mode.windowed() {
        return Value::Null;
    }
    window_schedule_json(
        options.sample_seed,
        produced.window_seeded,
        produced.window_before,
        produced.window_after,
        produced.window_log.take(),
        window_ns,
        &produced.samples,
        produced.window_phase.clone(),
        options.window_schedule_out.as_deref(),
        failures,
    )
}

/// Writes the schedule file; returns its length. Layout, all little-endian:
///
/// - `magic` 8 bytes `MEVWSCH\0`, `version` u32 (2), `header_bytes` u32;
/// - u64: `seed`, `timed_first_ordinal`, `timed_calls`, `transitions` (N,
///   the whole log), `draws` (D), and the log length at each of the three
///   reads (seeded, before, after);
/// - three checkpoints (seeded, before, after), nine u64 each: `flags`
///   (bit 0 seed present, bit 1 explicit, bit 2 position present, bit 3
///   exact phase), `seed`,
///   `attached`, `epoch`, `epoch_first_ordinal`, `exact_used`, `draws`,
///   `position`, `block_first_ordinal`;
/// - N transitions, four u64 each: `epoch`, `attached_at`, `draws_at`,
///   `exact` (0 or 1; version 1 had the first three);
/// - D draws the timed calls used, two u64 each: `index`, `position`;
/// - `timed_calls` bytes, the kind of each timed call in call order (0
///   unsampled, 1 exact, 2 weighted), aligned with `--samples-out`.
///
/// The kinds are derived; everything they are derived from is in the file.
#[allow(clippy::too_many_arguments)]
fn write_window_schedule(
    path: &str,
    seed: u64,
    first: u64,
    seeded: &WindowRead,
    before: &WindowRead,
    after: &WindowRead,
    log: &[Transition],
    draws: &[DrawUse],
    kinds: &[u8],
) -> std::io::Result<usize> {
    let header_bytes = 16 + 8 * 8;
    let mut out =
        Vec::with_capacity(header_bytes + 3 * 72 + log.len() * 32 + draws.len() * 16 + kinds.len());
    out.extend_from_slice(&WINDOW_SCHEDULE_MAGIC);
    out.extend_from_slice(&WINDOW_SCHEDULE_FILE_VERSION.to_le_bytes());
    out.extend_from_slice(&(header_bytes as u32).to_le_bytes());
    for word in [
        seed,
        first,
        kinds.len() as u64,
        log.len() as u64,
        draws.len() as u64,
        seeded.log_len as u64,
        before.log_len as u64,
        after.log_len as u64,
    ] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    for read in [seeded, before, after] {
        let state = &read.state;
        let flags = u64::from(state.seed.is_some())
            | u64::from(state.explicit) << 1
            | u64::from(state.position.is_some()) << 2
            | u64::from(state.exact_phase) << 3;
        for word in [
            flags,
            state.seed.unwrap_or(0),
            state.attached,
            state.epoch,
            state.epoch_first_ordinal,
            u64::from(state.exact_used),
            state.draws,
            state.position.map_or(0, u64::from),
            state.block_first_ordinal,
        ] {
            out.extend_from_slice(&word.to_le_bytes());
        }
    }
    for entry in log {
        for word in [
            entry.epoch,
            entry.attached_at,
            entry.draws_at,
            u64::from(entry.exact),
        ] {
            out.extend_from_slice(&word.to_le_bytes());
        }
    }
    for draw in draws {
        out.extend_from_slice(&draw.index.to_le_bytes());
        out.extend_from_slice(&u64::from(draw.position).to_le_bytes());
    }
    out.extend_from_slice(kinds);
    std::fs::write(path, &out)?;
    Ok(out.len())
}

/// The service's own assessments of this run's generation, read after the
/// run (`Host::service_assessments`), with the log's overflow; `Null` on a
/// stock host. The verdict is the service's: a crossing of this
/// generation fails the run.
fn assessments_json(
    mode: HostMode,
    host: &Host,
    generation: u64,
    timed: (u64, u64),
    failures: &mut Vec<String>,
) -> Value {
    if !mode.windowed() {
        return Value::Null;
    }
    let overflow = host.service_assessment_log_overflow();
    if overflow != 0 {
        failures.push(format!(
            "the service assessment log overflowed {overflow} times"
        ));
    }
    let all = host.service_assessments();
    let mut records = Vec::new();
    for assessment in all.iter().filter(|a| a.generation == generation) {
        if assessment.crossed {
            failures.push(format!(
                "the service assessed a crossing of generation {generation} in epoch {}",
                assessment.epoch
            ));
        }
        records.push(json!({
            "epoch": assessment.epoch,
            "start_ns": assessment.start_ns,
            "end_ns": assessment.end_ns,
            "length_ns": assessment.length_ns,
            "ppm": assessment.ppm,
            "peak_ns": assessment.peak_ns,
            "share_ppm": assessment.share_ppm,
            "judged_cell": assessment.judged_cell,
            "judged_spend_ns": wide(assessment.judged_spend_ns),
            "judged_length_ns": wide(assessment.judged_length_ns),
            "judged_share_ppm": assessment.judged_share_ppm,
            "exact": assessment.exact,
            "suspected": assessment.suspected,
            "crossed": assessment.crossed,
            "first_crossing": assessment.first_crossing,
            "released": assessment.released,
            "ledger": assessment.ledger,
            "detach_posted": assessment.detach_posted,
            "overlaps_timed": assessment.start_ns < timed.1 && assessment.end_ns > timed.0,
        }));
    }
    json!({
        "generation": generation,
        "capacity": ASSESSMENT_LOG_CAP,
        "overflow": overflow,
        "records_all_generations": all.len(),
        "records": records,
        "clock": "CLOCK_MONOTONIC, the clock of timed_start_ns and the samples",
        "note": "the service's closes of this generation's ledger: peak_ns is the largest \
                 single publisher's charged spend in the epoch and share_ppm the largest \
                 share of one window, both observations; suspected (from sampled windows) and \
                 crossed (from exactly timed ones only) compare judged_spend_ns with ppm of \
                 judged_length_ns, the sums of one cell's last five closed windows. After a \
                 suspicion every call of five epochs is timed, the log's exact phases: such \
                 a run's latencies are not those of a sampled one",
    })
}

/// `value` as a JSON number, or as a decimal string if it exceeds a `u64`,
/// which `serde_json` refuses as a number.
fn wide(value: u128) -> Value {
    u64::try_from(value).map_or_else(|_| Value::from(value.to_string()), Value::from)
}

/// The host's service threads as the kernel sees them (`/proc/self/task`):
/// name, tid, the CPU each last ran on, its allowed CPUs and its context
/// switches. Read after the timed loop, before shutdown.
fn service_threads_json() -> Value {
    let Ok(tasks) = std::fs::read_dir("/proc/self/task") else {
        return Value::Null;
    };
    let mut threads = Vec::new();
    for task in tasks.flatten() {
        let dir = task.path();
        let Ok(comm) = std::fs::read_to_string(dir.join("comm")) else {
            continue;
        };
        let comm = comm.trim();
        if !comm.starts_with("mev") {
            continue;
        }
        // Field 39 of stat, `processor`: the 37th after the `)` that ends
        // the command name.
        let cpu = std::fs::read_to_string(dir.join("stat"))
            .ok()
            .and_then(|stat| {
                let rest = stat.rsplit_once(')')?.1;
                rest.split_whitespace().nth(36)?.parse::<i64>().ok()
            });
        let status = std::fs::read_to_string(dir.join("status")).unwrap_or_default();
        let field = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .map(|value| value.trim().to_string())
        };
        threads.push(json!({
            "name": comm,
            "tid": task.file_name().to_string_lossy(),
            "last_cpu": cpu,
            "cpus_allowed_list": field("Cpus_allowed_list:"),
            "voluntary_ctxt_switches": field("voluntary_ctxt_switches:"),
            "nonvoluntary_ctxt_switches": field("nonvoluntary_ctxt_switches:"),
        }));
    }
    json!(threads)
}
