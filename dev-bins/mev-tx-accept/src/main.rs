//! Native acceptance driver of the `TX_COMMIT` tap (section 4.5, design
//! 26.5): the validator's own route, measured on a production build of
//! `mev-host` and `mev-api` (neither has `dev-context-only-utils` here).
//!
//! One producer thread calls the bank's entry (`mev::enabled()` then
//! `mev::publish_commits`, through `tx_bench::publish_commits_as_wired`)
//! with one real executed transaction per call, against a real host with an
//! attached session; the runner side of the control socket verifies every
//! record byte for byte (selected) or that nothing at all is published
//! (miss). The fixture, the clocks, the pinning, the pacing, the consumer
//! and the statistics are the diagnostic bench's own
//! (`runtime/benches/mev_tx_commit/lean.rs`), so a row here is comparable
//! with the bench's matched `staged` and `--unselected` rows: the same
//! bank, keys, blockhash, data pattern, record length, warm-up count,
//! window and bracket.
//!
//! Variants (`--variant`):
//! - `staged`: the explicit legacy host (`Host::new`), whose dispatch takes
//!   the staged loop: the reference.
//! - `validator-as-wired`: the host the validator builds
//!   (`Host::new_validator`): service windows and the windowed route where
//!   128-bit CAS is lock-free, else the stock fallback and the staged
//!   route (reported under `host_mode.route`).
//!
//! Workloads (`--workload`): `selected` (one 2 KiB record per call at the
//! default `--record-bytes 2048`) and `miss` (the bench's unselected
//! subscription: one owner and one account the transfer does not touch).
//!
//! What it cannot do without the host's dev hooks, and so does not: seed
//! or read the windowed sampler, reconstruct the windowed schedule, or log
//! the service's assessments. The sampler seeds itself from its clock, as
//! in the validator. Those diagnostics stay in the bench.
//!
//! Build and run (node 1):
//!
//! ```text
//! cargo build --release --manifest-path dev-bins/Cargo.toml -p agave-mev-tx-accept
//! dev-bins/target/release/agave-mev-tx-accept --variant validator-as-wired \
//!     --workload selected --fixture distinct-boundary --count 10000000
//! ```
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_arguments
)]

#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
#[path = "../../../mev-host/tests/common/mod.rs"]
mod common;

#[cfg(not(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
)))]
fn main() {
    eprintln!("agave-mev-tx-accept: the MEV feed is not built for this target");
}

#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
fn main() {
    imp::main();
}

#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
// The shared file carries helpers only the bench's diagnostics use.
#[allow(dead_code)]
mod imp {
    use {
        super::common::{Runner, TestDir, attach, config, wait_record, wait_until},
        mev_api::{
            epoch::FeedPoll,
            layout::{FIRST_POOL_RING, RING_EVENTS},
            shm::RunnerRing,
            wire::{KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT, record_len},
        },
        mev_host::{FeedTotals, Host},
        serde_json::{Map, Value, json},
        solana_account::{AccountSharedData, WritableAccount as _},
        solana_hash::Hash,
        solana_instruction::AccountMeta,
        solana_keypair::keypair_from_seed,
        solana_pubkey::Pubkey,
        solana_runtime::{
            bank::Bank,
            genesis_utils::create_genesis_config,
            mev::{self, TransactionIndexes, tx_bench},
        },
        solana_runtime_transaction::runtime_transaction::RuntimeTransaction,
        solana_signer::Signer,
        solana_svm::{
            transaction_error_metrics::TransactionErrorMetrics,
            transaction_processing_result::{
                TransactionProcessingResult, TransactionProcessingResultExtensions,
            },
            transaction_processor::{ExecutionRecordingConfig, TransactionProcessingConfig},
        },
        solana_svm_timings::ExecuteTimings,
        solana_system_interface::instruction as system_instruction,
        solana_system_transaction as system_transaction,
        solana_transaction::{Transaction, sanitized::SanitizedTransaction},
        std::{
            io::Write,
            sync::{
                Arc,
                atomic::{
                    AtomicBool, AtomicU64,
                    Ordering::{Acquire, Relaxed, Release},
                },
                mpsc::{Receiver, Sender, channel},
            },
            thread,
            time::Duration,
        },
    };

    include!("../../../runtime/benches/mev_tx_commit/lean.rs");

    const USAGE: &str = "\
agave-mev-tx-accept: native acceptance of the TX_COMMIT tap (production mev-host)

  --variant V        staged (Host::new, the staged reference) or
                     validator-as-wired (Host::new_validator, the
                     validator's route); required
  --workload W       selected (default): one verified record per call;
                     miss: a subscription the transaction does not match,
                     nothing may be published
  --fixture F        distinct-boundary (default) or primary
  --record-bytes N   record length, header included (default 2048); the
                     destination holds N - H data bytes
  --data-len N       destination data bytes instead
  --count N          timed calls (default 10000000)
  --warmup N         warm-up calls beyond two ring laps + 1024
  --window N         most unverified records before a call (default
                     min(8, ring/4/record))
  --ring-bytes N     feed ring capacity (default 16777216)
  --producer-cpu N   (default 6)
  --consumer-cpu N   (default 7)
  --helper-cpu N     host threads and setup (default 8)
  --status-cpu N     the host's mevStatus CPU (default: inherits helper)
  --no-pin           leave affinity alone
  --tap-share-ppm N  the host's tap share (default 1000000, the bench's:
                     a closed-loop producer is never detached)
  --samples-out P    every timed sample, raw little-endian u32 ns
  --label S          copied into the result

One JSON object per line on stdout; the last has \"event\":\"result\" or
\"event\":\"error\". Exit status 0 only for a fully verified run.
";

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Variant {
        Staged,
        ValidatorAsWired,
    }

    impl Variant {
        fn name(self) -> &'static str {
            match self {
                Self::Staged => "staged",
                Self::ValidatorAsWired => "validator-as-wired",
            }
        }

        fn constructor(self) -> &'static str {
            match self {
                Self::Staged => "Host::new (legacy stock host)",
                Self::ValidatorAsWired => "Host::new_validator (the validator's host)",
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Workload {
        Selected,
        Miss,
    }

    impl Workload {
        fn name(self) -> &'static str {
            match self {
                Self::Selected => "selected",
                Self::Miss => "miss",
            }
        }
    }

    #[derive(Clone, Debug)]
    struct Options {
        variant: Variant,
        workload: Workload,
        fixture: FixtureKind,
        record_bytes: u32,
        data_len: Option<usize>,
        count: usize,
        warmup_extra: u64,
        window: Option<u64>,
        ring_bytes: u64,
        producer_cpu: usize,
        consumer_cpu: usize,
        helper_cpu: usize,
        status_cpu: Option<usize>,
        pin: bool,
        tap_share_ppm: u64,
        samples_out: Option<String>,
        label: String,
    }

    fn parse(args: &[String]) -> Result<Option<Options>, String> {
        let mut variant = None;
        let mut options = Options {
            variant: Variant::Staged,
            workload: Workload::Selected,
            fixture: FixtureKind::DistinctBoundary,
            record_bytes: 2048,
            data_len: None,
            count: 10_000_000,
            warmup_extra: 0,
            window: None,
            ring_bytes: 16 << 20,
            producer_cpu: 6,
            consumer_cpu: 7,
            helper_cpu: 8,
            status_cpu: None,
            pin: true,
            tap_share_ppm: 1_000_000,
            samples_out: None,
            label: String::new(),
        };
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let mut value = || {
                args.next()
                    .cloned()
                    .ok_or_else(|| format!("{arg} needs a value"))
            };
            let number = |text: String| -> Result<u64, String> {
                text.parse::<u64>()
                    .map_err(|error| format!("{arg} {text}: {error}"))
            };
            match arg.as_str() {
                "--help" | "-h" => return Ok(None),
                "--variant" => {
                    variant = Some(match value()?.as_str() {
                        "staged" => Variant::Staged,
                        "validator-as-wired" => Variant::ValidatorAsWired,
                        other => return Err(format!("--variant: unknown {other}")),
                    })
                }
                "--workload" => {
                    options.workload = match value()?.as_str() {
                        "selected" => Workload::Selected,
                        "miss" => Workload::Miss,
                        other => return Err(format!("--workload: unknown {other}")),
                    }
                }
                "--fixture" => options.fixture = FixtureKind::parse(&value()?)?,
                "--record-bytes" => {
                    let bytes = number(value()?)?;
                    options.record_bytes = u32::try_from(bytes)
                        .map_err(|_| format!("--record-bytes {bytes}: more than 2^32 - 1"))?;
                }
                "--data-len" => {
                    let len = number(value()?)?;
                    options.data_len = Some(
                        usize::try_from(len).map_err(|_| format!("--data-len {len}: too large"))?,
                    );
                }
                "--count" => {
                    let count = number(value()?)?;
                    options.count = usize::try_from(count)
                        .map_err(|_| format!("--count {count}: too large"))?;
                }
                "--warmup" => options.warmup_extra = number(value()?)?,
                "--window" => options.window = Some(number(value()?)?),
                "--ring-bytes" => options.ring_bytes = number(value()?)?,
                "--producer-cpu" => options.producer_cpu = number(value()?)? as usize,
                "--consumer-cpu" => options.consumer_cpu = number(value()?)? as usize,
                "--helper-cpu" => options.helper_cpu = number(value()?)? as usize,
                "--status-cpu" => options.status_cpu = Some(number(value()?)? as usize),
                "--no-pin" => options.pin = false,
                "--tap-share-ppm" => options.tap_share_ppm = number(value()?)?,
                "--samples-out" => options.samples_out = Some(value()?),
                "--label" => options.label = value()?,
                other => return Err(format!("unknown argument {other}\n\n{USAGE}")),
            }
        }
        options.variant = variant.ok_or("--variant is required")?;
        let overhead = options.fixture.record_overhead();
        if !options.record_bytes.is_multiple_of(16) || options.record_bytes < overhead {
            return Err(format!(
                "--record-bytes must be a multiple of 16 and at least {overhead}"
            ));
        }
        if options.count == 0 || u32::try_from(options.count).is_err() {
            return Err("--count must be between 1 and 2^32 - 1".to_string());
        }
        if options.window == Some(0) {
            return Err("--window must be at least 1".to_string());
        }
        data_len(&options)?;
        // The run's shape at the requested record length, checked before any
        // host is built (a selected run checks it again at the oracle's).
        checked_run_shape(&options, options.record_bytes)?;
        Ok(Some(options))
    }

    /// The bench's run shape for `record_bytes` and the options' ring:
    /// `(warm, window, mirror_every)`, every step checked, so that invalid
    /// input is an error and never a row with wrapped counts. The warm-up
    /// is two ring laps, 1024 calls and `--warmup`; the producer's and the
    /// consumer's call indexes run to `warm + count`, and the byte checks
    /// compute `count · record_bytes`.
    fn checked_run_shape(options: &Options, record_bytes: u32) -> Result<(u64, u64, u64), String> {
        let overflow = || {
            format!(
                "--ring-bytes {}, --record-bytes {record_bytes}, --warmup {} and --count {} \
                 overflow the run's call or byte counts",
                options.ring_bytes, options.warmup_extra, options.count
            )
        };
        let record_bytes = u64::from(record_bytes);
        if record_bytes == 0 || options.ring_bytes == 0 {
            return Err("--ring-bytes and the record length must be positive".to_string());
        }
        let count = u64::try_from(options.count).map_err(|_| overflow())?;
        let quarter = (options.ring_bytes / 4 / record_bytes).max(1);
        let window = options.window.unwrap_or(8).min(quarter);
        let mirror_every = quarter.min(64);
        let laps = options
            .ring_bytes
            .checked_mul(2)
            .ok_or_else(overflow)?
            .div_ceil(record_bytes);
        let warm = laps
            .checked_add(1024)
            .and_then(|warm| warm.checked_add(options.warmup_extra))
            .ok_or_else(overflow)?;
        warm.checked_add(count).ok_or_else(overflow)?;
        count.checked_mul(record_bytes).ok_or_else(overflow)?;
        Ok((warm, window, mirror_every))
    }

    fn data_len(options: &Options) -> Result<usize, String> {
        let len = match options.data_len {
            Some(len) => len,
            None => options
                .record_bytes
                .checked_sub(options.fixture.record_overhead())
                .and_then(|len| usize::try_from(len).ok())
                .ok_or("--record-bytes is below the fixture's record overhead")?,
        };
        if len > 1 << 20 {
            return Err("the destination data exceeds the 1 MiB account cap".to_string());
        }
        Ok(len)
    }

    /// A setup record against the oracle, `publish_ns` and `commit_seq`
    /// aside (the consumer's comparison).
    fn check_static(what: &str, payload: &[u8], template: &[u8]) -> Result<(), String> {
        if payload.len() != template.len() || payload.len() < 32 {
            return Err(format!(
                "{what}: {} payload bytes, the oracle has {}",
                payload.len(),
                template.len()
            ));
        }
        if payload[8..24] != template[8..24] || payload[32..] != template[32..] {
            return Err(format!("{what} differs from the oracle"));
        }
        Ok(())
    }

    /// The bank's own call: the gate, then `publish_commits` and its
    /// dispatch on this thread's publisher. The one call of the bracket.
    #[inline(always)]
    fn publish(fixture: &Fixture, results: &[TransactionProcessingResult]) {
        let bank = &fixture.bank;
        tx_bench::publish_commits_as_wired(
            bank.slot(),
            bank.bank_id(),
            &bank.feature_set,
            &fixture.txs,
            results,
            TransactionIndexes::CommittedFrom(0),
        );
    }

    enum FromProducer {
        Oracle(Box<tx_bench::StagedOracle>),
        AnchorCommitted,
        Replayed,
    }

    enum ToProducer {
        Replay,
        Run { warm: u64, window: u64 },
    }

    struct ProducerReport {
        cpu: i64,
        samples: Vec<u32>,
        sample_overflows: u64,
        sum_ns: u64,
        max_ns: u64,
        timed_start_ns: u64,
        timed_end_ns: u64,
        clock_pair_ns: u64,
        before: FeedTotals,
        after: FeedTotals,
        usage_before: Usage,
        usage_after: Usage,
        has_service_windows: bool,
    }

    /// The producer: the fixture's oracle, the anchor, one replay, the
    /// warm-up and the timed loop, as the bench's producer (the selected
    /// workload paced by the consumer, the miss unpaced).
    fn producer(
        fixture: &Fixture,
        host: &Host,
        options: &Options,
        shared: &Shared,
        to_main: &Sender<FromProducer>,
        from_main: &Receiver<ToProducer>,
    ) -> Result<ProducerReport, String> {
        let bank = &fixture.bank;
        let wait = Duration::from_secs(120);
        let results = execute(fixture)?;
        let oracle = tx_bench::staged_oracle(
            bank.slot(),
            bank.bank_id(),
            &bank.feature_set,
            &fixture.txs[0],
            &results[0],
            TransactionIndexes::CommittedFrom(0),
        )
        .ok_or("no oracle: no attached session")?;
        to_main
            .send(FromProducer::Oracle(Box::new(oracle)))
            .map_err(|_| "main is gone")?;
        commit_anchor(fixture)?;
        to_main
            .send(FromProducer::AnchorCommitted)
            .map_err(|_| "main is gone")?;
        match from_main.recv_timeout(wait) {
            Ok(ToProducer::Replay) => {}
            _ => return Err("expected the replay command".to_string()),
        }
        publish(fixture, &results);
        to_main
            .send(FromProducer::Replayed)
            .map_err(|_| "main is gone")?;
        let has_service_windows =
            mev_host::with_publisher(|publisher| publisher.has_service_windows())
                .ok_or("no publisher on the producer thread")?;

        let Ok(ToProducer::Run { warm, window }) = from_main.recv_timeout(wait) else {
            return Err("expected the run command".to_string());
        };
        if options.pin {
            pin(options.producer_cpu)?;
        }
        let selected = options.workload == Workload::Selected;
        let mut samples = vec![u32::MAX; options.count];
        let clock_pair_ns = clock_pair_ns();
        for index in 0..warm {
            if selected {
                pace(shared, index, window)?;
            }
            publish(fixture, &results);
        }
        if selected {
            pace(shared, warm.saturating_sub(1), 1)?;
        }
        let before = host.status().totals;
        let usage_before = thread_usage();
        let (mut sample_overflows, mut sum_ns, mut max_ns) = (0u64, 0u64, 0u64);
        let timed_start_ns = now_ns();
        for (index, sample) in (warm..).zip(samples.iter_mut()) {
            if selected {
                pace(shared, index, window)?;
            }
            let t0 = now_ns();
            publish(fixture, &results);
            let t1 = now_ns();
            let elapsed = t1.wrapping_sub(t0);
            sum_ns = sum_ns.wrapping_add(elapsed);
            max_ns = max_ns.max(elapsed);
            *sample = match u32::try_from(elapsed) {
                Ok(elapsed) => elapsed,
                Err(_) => {
                    sample_overflows = sample_overflows.wrapping_add(1);
                    u32::MAX
                }
            };
        }
        let timed_end_ns = now_ns();
        let usage_after = thread_usage();
        let after = host.status().totals;
        shared.finished.0.store(true, Release);
        Ok(ProducerReport {
            cpu: current_cpu(),
            samples,
            sample_overflows,
            sum_ns,
            max_ns,
            timed_start_ns,
            timed_end_ns,
            clock_pair_ns,
            before,
            after,
            usage_before,
            usage_after,
            has_service_windows,
        })
    }

    /// The host of the variant, started (service, then accepting); shut
    /// down again if either start fails.
    ///
    /// `mevStatus` checks `--status-cpu` against the affinity it inherits
    /// from this (setup) thread. When pinning, with a status CPU other than
    /// the helper's, this thread is pinned to the status CPU for the
    /// service's start only, then back to the helper CPU before the session
    /// thread is started and any other setup runs. Without pinning, or
    /// with no separate status CPU, nothing changes.
    fn start_host(options: &Options, config: mev_host::HostConfig) -> Result<Arc<Host>, String> {
        let variant = options.variant;
        let host = match variant {
            Variant::Staged => Host::new(config),
            Variant::ValidatorAsWired => Host::new_validator(config),
        }
        .map_err(|error| format!("{}: {error:?}", variant.constructor()))?;
        let status_caller = match options.status_cpu {
            Some(cpu) if options.pin && cpu != options.helper_cpu => Some(cpu),
            _ => None,
        };
        let started = (|| -> Result<(), String> {
            if let Some(cpu) = status_caller {
                pin(cpu).map_err(|error| format!("status-cpu setup pin: {error}"))?;
            }
            let service = host
                .start_service()
                .map_err(|error| format!("start_service: {error:?}"));
            // Back to the helper CPU whatever the start did.
            let restored = match status_caller {
                Some(_) => pin(options.helper_cpu)
                    .map_err(|error| format!("helper-cpu restore pin: {error}")),
                None => Ok(()),
            };
            service?;
            restored?;
            host.start_accepting()
                .map_err(|error| format!("start_accepting: {error:?}"))
        })();
        if let Err(error) = started {
            host.shutdown();
            return Err(error);
        }
        Ok(host)
    }

    /// What the consumer side found.
    enum Consumed {
        Selected {
            report: ConsumerReport,
            record_bytes: u64,
            static_sum: u64,
        },
        Miss(WatchReport),
    }

    fn run(options: &Options) -> Result<Value, String> {
        if options.pin {
            pin(options.helper_cpu)?;
        }
        let fixture = fixture(options.fixture, data_len(options)?);
        let dir = TestDir::new();
        let mut host_config = config(&dir);
        host_config.layout.feed_ring_count = FIRST_POOL_RING + 1;
        host_config.layout.feed_ring_bytes = options.ring_bytes;
        host_config.limits = mev_api::layout::Limits {
            max_account_bytes: 1 << 20,
            ..mev_api::layout::Limits::default()
        };
        host_config.timing.tap_share_ppm = options.tap_share_ppm;
        host_config.status_cpu = options.status_cpu;
        let tap_share_window_ns = host_config.timing.tap_share_window_ns;
        let host = start_host(options, host_config)?;
        mev_host::install(&host);
        let mut runner = attach(&host, &dir.socket());
        let generation = runner.generation;
        let pool = runner.ring(FIRST_POOL_RING);
        let mut events = runner.ring(RING_EVENTS);
        match options.workload {
            Workload::Selected => {
                runner.subscribe_with(1, 0, u32::MAX, &[fixture.owner.to_bytes()], &[])
            }
            Workload::Miss => {
                runner.subscribe_with(1, 0, u32::MAX, &[UNSELECTED_OWNER], &[UNSELECTED_ACCOUNT])
            }
        }
        wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
        wait_until("the hook gate", mev::enabled);
        let mut feed = Feed {
            runner,
            pool,
            events,
        };
        let at_start = host.status();
        let shared = Shared {
            verified: Line(AtomicU64::new(0)),
            abort: Line(AtomicBool::new(false)),
            finished: Line(AtomicBool::new(false)),
        };
        let (to_main, from_producer) = channel::<FromProducer>();
        let (to_producer, from_main) = channel::<ToProducer>();
        let wait = Duration::from_secs(120);
        let fixture = &fixture;
        let shared = &shared;
        let producer_host: &Host = &host;
        let mut run_shape = Value::Null;

        let (consumed, produced) = thread::scope(|scope| {
            let producer_thread = scope.spawn(move || {
                let report = producer(
                    fixture,
                    producer_host,
                    options,
                    shared,
                    &to_main,
                    &from_main,
                );
                if report.is_err() {
                    shared.abort.0.store(true, Release);
                }
                report
            });
            let consumed = (|| -> Result<Consumed, String> {
                let Ok(FromProducer::Oracle(oracle)) = from_producer.recv_timeout(wait) else {
                    return Err("no oracle from the producer".to_string());
                };
                let selected = options.workload == Workload::Selected;
                if oracle.selected != selected || oracle.simple_vote {
                    return Err(format!(
                        "the oracle selects the transaction: {}, simple vote {}, the workload is \
                         {}",
                        oracle.selected,
                        oracle.simple_vote,
                        options.workload.name()
                    ));
                }
                if !selected && (oracle.filter_owner_programs, oracle.filter_accounts) != (1, 1) {
                    return Err("the subscription is not one owner and one account".to_string());
                }
                // A miss has no record: its shape (warm-up count) is that of
                // a selected run of the same `--record-bytes`, as the bench's.
                let record_bytes = if selected {
                    record_len(oracle.total).ok_or("the plan has no record length")?
                } else {
                    options.record_bytes
                };
                if selected
                    && (oracle.floor
                        || oracle.truncated
                        || oracle.encoded_len != oracle.total
                        || oracle.body.len() != oracle.total
                        || (options.data_len.is_none() && record_bytes != options.record_bytes))
                {
                    return Err(format!(
                        "the plan is not the whole {}-byte record: floor {}, truncated {}, {} of \
                         {} bytes encoded, record {record_bytes}",
                        options.record_bytes,
                        oracle.floor,
                        oracle.truncated,
                        oracle.encoded_len,
                        oracle.total
                    ));
                }
                let mut template = oracle.body.clone();
                if selected {
                    let payload = usize::try_from(record_bytes)
                        .ok()
                        .and_then(|bytes| bytes.checked_sub(16))
                        .ok_or("the record is shorter than its header")?;
                    template.resize(payload, 0);
                }
                match from_producer.recv_timeout(wait) {
                    Ok(FromProducer::AnchorCommitted) => {}
                    _ => return Err("the anchor was not committed".to_string()),
                }
                let (mut last_seq, mut last_commit_seq, mut last_ns) = (0, 0, 0);
                if selected {
                    let (seq, anchor) = feed.take_one()?;
                    check_static("the anchor record", &anchor, &template)?;
                    if le_u64(&anchor[0..8]) == 0 {
                        return Err("the anchor record has no publish_ns".to_string());
                    }
                    (last_seq, last_commit_seq, last_ns) =
                        (seq, le_u64(&anchor[24..32]), le_u64(&anchor[0..8]));
                }
                to_producer
                    .send(ToProducer::Replay)
                    .map_err(|_| "the producer is gone")?;
                match from_producer.recv_timeout(wait) {
                    Ok(FromProducer::Replayed) => {}
                    _ => return Err("the replay was not published".to_string()),
                }
                if selected {
                    let (seq, replay) = feed.take_one()?;
                    check_static("the replayed record", &replay, &template)?;
                    let commit_seq = le_u64(&replay[24..32]);
                    if seq != last_seq + 1
                        || commit_seq != last_commit_seq + 1
                        || le_u64(&replay[0..8]) < last_ns
                    {
                        return Err("the replay does not follow the anchor".to_string());
                    }
                    (last_seq, last_commit_seq, last_ns) = (seq, commit_seq, le_u64(&replay[0..8]));
                }
                // The bench's run shape for this record length and ring,
                // checked again at the oracle's length (`--data-len`).
                let (warm, window, mirror_every) = checked_run_shape(options, record_bytes)?;
                run_shape = if selected {
                    json!({
                        "warm_calls": warm,
                        "timed_calls": options.count,
                        "paced": true,
                        "window": window,
                        "mirror_every": mirror_every,
                        "record_bytes": record_bytes,
                        "oracle_static_checksum": static_sum(&template),
                    })
                } else {
                    json!({
                        "warm_calls": warm,
                        "timed_calls": options.count,
                        "paced": false,
                        "filter": {
                            "owner": hex(&UNSELECTED_OWNER),
                            "account": hex(&UNSELECTED_ACCOUNT),
                            "selected_by": "nothing: neither key is touched by the transfer",
                        },
                    })
                };
                emit(&json!({ "event": "verified_setup", "run": run_shape }));
                to_producer
                    .send(ToProducer::Run { warm, window })
                    .map_err(|_| "the producer is gone")?;
                if options.pin {
                    pin(options.consumer_cpu)?;
                }
                if selected {
                    let report = consume(
                        &mut feed,
                        shared,
                        &template,
                        record_bytes,
                        last_seq,
                        last_commit_seq,
                        last_ns,
                        warm,
                        options.count as u64,
                        mirror_every,
                    )?;
                    Ok(Consumed::Selected {
                        report,
                        record_bytes: u64::from(record_bytes),
                        static_sum: static_sum(&template),
                    })
                } else {
                    Ok(Consumed::Miss(watch(&mut feed, shared)?))
                }
            })();
            if consumed.is_err() {
                shared.abort.0.store(true, Release);
            }
            drop(to_producer);
            let produced = producer_thread
                .join()
                .unwrap_or_else(|_| Err("the producer panicked".to_string()));
            (consumed, produced)
        });
        let (consumed, mut produced) = match (consumed, produced) {
            (Ok(consumed), Ok(produced)) => (consumed, produced),
            (Err(consumer), Err(producer)) => {
                return Err(format!("producer: {producer}; consumer: {consumer}"));
            }
            (Err(consumer), Ok(_)) => return Err(format!("consumer: {consumer}")),
            (Ok(_), Err(producer)) => return Err(format!("producer: {producer}")),
        };
        thread::sleep(Duration::from_millis(20));
        let extra = !matches!(feed.pool.poll(), Ok(FeedPoll::Empty | FeedPoll::Inactive));
        let at_end = host.status();
        let capability = host.service_window_capability();

        let count = options.count as u64;
        let (before, after) = (produced.before, produced.after);
        let moved = |field: fn(&FeedTotals) -> u64| field(&after).wrapping_sub(field(&before));
        let mut failures = Vec::new();
        let mut check = |ok: bool, what: &str| {
            if !ok {
                failures.push(what.to_string());
            }
        };
        check(!extra, "no record after the last expected one");
        check(moved(|t| t.taps) == count, "one tap per call");
        check(
            moved(|t| t.tx_commit_plan_fallback_calls) == 0,
            "no commit call took the plan fallback",
        );
        check(
            moved(|t| t.dropped_ring_full) + moved(|t| t.dropped_no_ring) + moved(|t| t.stale) == 0,
            "no ring-full, no-ring or stale drop",
        );
        check(
            at_end.attached && at_end.generation == generation,
            "the session stayed attached",
        );
        check(
            produced.sample_overflows == 0,
            "no sample exceeded u32 nanoseconds",
        );
        check(
            produced.has_service_windows == capability.windows,
            "the producer's publisher has the host's budget",
        );
        let consumer_json = match &consumed {
            Consumed::Selected {
                report,
                record_bytes,
                static_sum,
            } => {
                let bytes = count * record_bytes;
                check(moved(|t| t.published) == count, "one record per call");
                check(
                    report.measured_records == count,
                    "every timed record verified",
                );
                check(
                    report.measured_bytes == bytes,
                    "consumed bytes equal offered",
                );
                check(
                    report.measured_checksum == count.wrapping_mul(*static_sum),
                    "consumed checksum equals offered",
                );
                check(moved(|t| t.bytes) == bytes, "host byte counter");
                check(
                    moved(|t| t.call_bytes) == bytes,
                    "bytes charged to the call caps",
                );
                check(
                    moved(|t| t.filtered) + moved(|t| t.truncated) + moved(|t| t.floor_summaries)
                        == 0,
                    "nothing filtered, truncated or floored",
                );
                json!({
                    "cpu": report.cpu,
                    "records": report.records,
                    "measured_records": report.measured_records,
                    "measured_bytes": report.measured_bytes,
                    "first_seq": report.first_measured_seq,
                    "last_seq": report.last_seq,
                    "first_commit_seq": report.first_measured_commit_seq,
                    "last_commit_seq": report.last_commit_seq,
                    "timed": usage_delta(report.usage_before, report.usage_after),
                })
            }
            Consumed::Miss(report) => {
                let session = |field: fn(&FeedTotals) -> u64| {
                    field(&at_end.totals).wrapping_sub(field(&at_start.totals))
                };
                type Field = fn(&FeedTotals) -> u64;
                let zero: [(&str, Field); 8] = [
                    ("published", |t| t.published),
                    ("bytes", |t| t.bytes),
                    ("call_bytes", |t| t.call_bytes),
                    ("truncated", |t| t.truncated),
                    ("floor_summaries", |t| t.floor_summaries),
                    ("wakes", |t| t.wakes),
                    ("wakes_deferred", |t| t.wakes_deferred),
                    ("tx_commit_plan_fallback_calls", |t| {
                        t.tx_commit_plan_fallback_calls
                    }),
                ];
                for (name, field) in zero {
                    check(moved(field) == 0, &format!("timed {name} is zero"));
                    check(session(field) == 0, &format!("session {name} is zero"));
                }
                check(
                    moved(|t| t.filtered) == count,
                    "one filtered transaction per call",
                );
                // The anchor's commit and the replay are filtered as well.
                let warm = run_shape["warm_calls"].as_u64().unwrap_or(0);
                check(
                    session(|t| t.filtered) == warm + count + 2,
                    "every call of the session filtered its transaction",
                );
                check(
                    at_end.commit_seq == at_start.commit_seq,
                    "no commit_seq was reserved",
                );
                check(
                    at_start.pool_rings_claimed == 0 && at_end.pool_rings_claimed == 0,
                    "no pool ring was claimed",
                );
                json!({
                    "cpu": report.cpu,
                    "polls": report.polls,
                    "empty": report.empty,
                    "inactive": report.inactive,
                    "timed": usage_delta(report.usage_before, report.usage_after),
                })
            }
        };

        if let Some(path) = &options.samples_out {
            let mut bytes = Vec::with_capacity(produced.samples.len() * 4);
            for sample in &produced.samples {
                bytes.extend_from_slice(&sample.to_le_bytes());
            }
            std::fs::write(path, bytes).map_err(|error| format!("{path}: {error}"))?;
        }
        let latency = latency_json(
            &mut produced.samples,
            produced.max_ns,
            produced.sum_ns,
            produced.sample_overflows,
            produced.clock_pair_ns,
        );
        let (p50_target, p99_target) = targets(options.record_bytes);
        let elapsed_ns = produced.timed_end_ns.wrapping_sub(produced.timed_start_ns);
        let route = if capability.windows {
            "windowed (feed::tx_commit, Publisher::TX_TAP_WINDOWED)"
        } else {
            "staged (Publisher::tap, stock per-thread budget)"
        };

        mev_host::uninstall();
        host.shutdown();

        let ok = failures.is_empty();
        Ok(json!({
            "event": if ok { "result" } else { "error" },
            "ok": ok,
            "failures": failures,
            "label": options.label,
            "driver": "agave-mev-tx-accept",
            "variant": options.variant.name(),
            "workload": options.workload.name(),
            "fixture": options.fixture.name(),
            "path": "mev::enabled() + runtime::mev::publish_commits (dispatch on \
                     Publisher::has_service_windows) on the variant's host",
            "expected_outcome": match options.workload {
                Workload::Selected => "one verified record per call",
                Workload::Miss => "no-match: no record, reserve, claim or record bytes",
            },
            "bracket": "t0 = CLOCK_MONOTONIC; gate + publish_commits for one commit call of \
                        one executed transaction; t1. Pacing, sample storage and \
                        verification are outside.",
            "host_mode": {
                "constructor": options.variant.constructor(),
                "route": route,
                "feed_numa_policy": format!("{:?}", at_end.feed_numa_policy),
                "service_windows": capability.windows,
                "lock_free": capability.lock_free,
                "always_lock_free": capability.always_lock_free,
                "backend": capability.backend,
            },
            "build": {
                "debug_assertions": cfg!(debug_assertions),
                "cmpxchg16b_target_feature": cfg!(target_feature = "cmpxchg16b"),
                "mev_host_dev_context_only_utils": false,
                "note": "mev-host and mev-api without dev-context-only-utils; solana-runtime \
                         with dev-context-only-utils (test bank) and mev-tx-bench (entry shim)",
            },
            "run": run_shape,
            "consumer": consumer_json,
            "latency_ns": latency,
            "section_10": {
                "p50": margin(p50_target, latency["p50"].as_u64().unwrap_or(0) as u32),
                "p99": margin(p99_target, latency["p99"].as_u64().unwrap_or(0) as u32),
            },
            "timed_start_ns": produced.timed_start_ns,
            "timed_end_ns": produced.timed_end_ns,
            "throughput": {
                "elapsed_ns": elapsed_ns,
                "calls_per_s_paced": if elapsed_ns == 0 { 0.0 } else {
                    count as f64 * 1e9 / elapsed_ns as f64
                },
            },
            "host": {
                "timed_delta": totals_delta(&before, &after),
                "session_delta": totals_delta(&at_start.totals, &at_end.totals),
                "tap_ns_per_call": moved(|t| t.tap_ns) as f64 / count as f64,
                "tap_share_ppm": options.tap_share_ppm,
                "tap_share_window_ns": tap_share_window_ns,
                "huge_pages": at_end.huge_pages,
                "mlocked": at_end.mlocked,
            },
            "threads": {
                "pinned": options.pin,
                "producer_cpu": produced.cpu,
                "consumer_cpu_requested": options.consumer_cpu,
                "helper_cpu": options.helper_cpu,
                "status_cpu_requested": options.status_cpu,
                "producer_timed": usage_delta(produced.usage_before, produced.usage_after),
            },
            "machine": machine_json(),
        }))
    }

    pub fn main() {
        let args = std::env::args().skip(1).collect::<Vec<_>>();
        let options = match parse(&args) {
            Ok(Some(options)) => options,
            Ok(None) => {
                print!("{USAGE}");
                return;
            }
            Err(error) => {
                emit(&json!({ "event": "error", "ok": false, "error": error }));
                std::process::exit(2);
            }
        };
        emit(&json!({
            "event": "start",
            "driver": "agave-mev-tx-accept",
            "variant": options.variant.name(),
            "workload": options.workload.name(),
            "fixture": options.fixture.name(),
            "record_bytes": options.record_bytes,
            "data_len": options.data_len,
            "count": options.count,
            "ring_bytes": options.ring_bytes,
            "pin": options.pin,
            "producer_cpu": options.producer_cpu,
            "consumer_cpu": options.consumer_cpu,
            "helper_cpu": options.helper_cpu,
            "status_cpu": options.status_cpu,
            "tap_share_ppm": options.tap_share_ppm,
            "label": options.label,
        }));
        match run(&options) {
            Ok(result) => {
                let ok = result["ok"].as_bool().unwrap_or(false);
                emit(&result);
                if !ok {
                    std::process::exit(1);
                }
            }
            Err(error) => {
                emit(&json!({ "event": "error", "ok": false, "error": error }));
                std::process::exit(1);
            }
        }
    }
}
