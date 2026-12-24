//! `TX_COMMIT` tap cost as wired (design 10 T1, 26.1, 26.5, section 4.5): one
//! producer thread calls the bank's own tap (`mev::enabled()` then
//! `mev::publish_commits`, through the `mev-tx-bench` shim) with one real
//! executed transaction per call, against a real `mev-host` with an attached
//! session, and a consumer on the runner side of the control socket verifies
//! every published record byte for byte.
//!
//! A diagnostic and archival harness: it links `mev-host` with
//! `dev-context-only-utils` (through the runtime's dev-dependencies), so its
//! rows are not the native acceptance measurement, which belongs to a
//! driver that links neither `mev-host` nor `mev-api` with that feature.
//!
//! The default variant (`staged`) is the staged publisher on a stock host
//! (`Host::new`), the validator's route where its host is the stock
//! fallback. `--variant validator-as-wired` is the validator's own route on
//! `Host::new_validator` with service windows: the same bank call, which
//! dispatches to the windowed route.
//!
//! - Fixture (before any timing): a real `Bank`, a system transfer from a
//!   data-free payer to a destination that already holds `data_len` bytes
//!   under a subscribed owner program, so the transfer touches it and the
//!   store carries its post-image. Keys, blockhash and data are fixed, so the
//!   transaction, its signature and the record are the same in every run.
//!   The transaction is executed for real twice from the same bank state:
//!   the first result is kept and replayed, the second is committed by the
//!   bank itself (the anchor). The default fixture (`distinct-boundary`) adds
//!   one never-stored read-only account `[0xEE; 32]` to the instruction,
//!   ordered after System: four message keys `[payer, 0xD5.., System,
//!   0xEE..]`, a 216-byte body, and for a 2048-byte record 1496 bytes of
//!   destination data. `--fixture primary` is the plain transfer. The
//!   fixture's keys, header, stored accounts, body length and the sampled
//!   decision's lookups by role are checked before timing.
//! - Oracle: `Plan::new` / `Plan::encode` for the same inputs
//!   (`tx_bench::staged_oracle`). The anchor record the bank's commit
//!   published, one replayed record and every later record must equal it in
//!   every byte except `publish_ns` and `commit_seq`, which are checked on
//!   their own (non-decreasing, consecutive).
//! - Bracket: `t0`, gate + `publish_commits`, `t1`. Pacing, sample storage
//!   and every check are outside it.
//! - Lossless pacing: before `t0` the producer waits until fewer than
//!   `window` records are unverified, so the ring cannot outrun the
//!   verifying consumer. Any loss, drop or mismatch fails the run.
//!
//! The candidate (`--variant sampled-mixed --sample-seed S`, see `USAGE`)
//! runs in the same bracket with the same checks: the sampled call of
//! design 26.5 with the route's decision (each distinct key looked up once
//! per transaction; runs archived before that rule skipped only adjacent
//! repeats of an owner, under the same labels) and placement policy 1
//! (`tx_bench::STREAM_DATA_FROM`), on mode 1 of the host's sampled tap, the
//! seed set before the first sampled call, the sampler's state read outside
//! the loops and its schedule over the timed calls replayed and reported.
//! `--variant adjacent-windowed` is the same call on the service-window tap
//! of a host built with `Host::new_with_service_windows` (the staged route
//! keeps `Host::new`): first 64 exact calls per service epoch, then one fresh
//! draw per epoch-relative block (every call exact in an epoch the log marks
//! as timed exactly), reconstructed after the run from a cold
//! transition log (`mev_tx_commit/windowed.rs`, `mev_tx_commit/replay.rs`);
//! `sampled-mixed` and its fixed-block positions file are kept for the
//! archived comparisons.
//! `--unselected` runs any publisher variant under a subscription that
//! does not select the fixture's transaction, where the verified outcome is
//! that nothing is published at all (`mev_tx_commit/unselected.rs`). The
//! controls of `mev_tx_commit/controls.rs` (the private-copy floor among
//! them) run on the body a staged run exported.
//!
//! Build (node 1), then run the binary directly:
//!
//! ```text
//! cargo bench -p solana-runtime --features mev-tx-bench --bench mev_tx_commit --no-run
//! target/release/deps/mev_tx_commit-<hash> --record-bytes 2048 --count 10000000
//! ```
// The result is one large `json!` object.
#![recursion_limit = "1024"]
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
#[path = "../../mev-host/tests/common/mod.rs"]
mod common;

#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
#[path = "mev_tx_commit/replay.rs"]
mod replay;

#[cfg(not(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
)))]
fn main() {
    eprintln!("mev_tx_commit: the MEV feed is not built for this target");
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
mod imp {
    // `data_as_mut_slice`.
    #[allow(unused_imports)]
    use solana_account::WritableAccount as _;
    use {
        super::{
            common::{Runner, TestDir, attach, config, start, wait_record, wait_until},
            replay::{Block, CallKind, Transition, check_log, copy_log},
        },
        mev_api::{
            epoch::FeedPoll,
            layout::{FIRST_POOL_RING, RING_EVENTS},
            shm::RunnerRing,
            wire::{
                ACCT_DATA_OMITTED, ERR_IX_NONE, FeedRecord, KIND_SUBSCRIPTION_ACTIVE,
                KIND_TX_COMMIT, TxVersion, record_len,
            },
        },
        mev_host::{FeedTotals, Host},
        serde_json::{Map, Value, json},
        solana_account::{AccountSharedData, ReadableAccount},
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

    const USAGE: &str = "\
mev_tx_commit: TX_COMMIT tap cost as wired (staged publisher) and the sampled
candidate of design 26.5

  --record-bytes N   ring record length, header included; a multiple of 16,
                     at least the fixture's overhead H (default 2048). The
                     destination account holds N - H data bytes; H is 552
                     for distinct-boundary (1496 data bytes at 2048), 512 for
                     the primary fixture
  --data-len N       destination data bytes instead of N - H (the record
                     length is then whatever the plan gives; reported)
  --fixture F        distinct-boundary (default): a payer -> destination
                     transfer with one more read-only, non-signer account
                     [0xEE; 32] on the instruction (never stored, never
                     subscribed, sorted after System), message keys [payer,
                     destination, System, 0xEE..], 216-byte body.
                     primary: the plain transfer, message keys [payer,
                     destination, System], 176-byte body. Built once, before
                     timing; every call runs the same one transaction
  --count N          timed calls (default 10000000)
  --warmup N         warm-up calls beyond the automatic two ring laps + 1024
  --window N         most unverified records before a call (default
                     min(8, ring/4/record), at least 1)
  --ring-bytes N     feed ring capacity (default 16777216)
  --producer-cpu N   (default 6)
  --consumer-cpu N   (default 7)
  --helper-cpu N     host threads and all setup (default 8)
  --no-pin           leave affinity alone (functional checks only)
  --samples-out P    write every timed sample, in call order, as raw
                     little-endian u32 nanoseconds
  --label S          copied into the result
  --variant V        staged (default): the as-wired publisher.
                     sampled-mixed: the sampled candidate of design 26.5, same
                     fixture, anchor, pacing and checks; the bracket runs the
                     selection-only decision scan (a stored owner skipped
                     only after an equal previous owner), the per-selected
                     demand walk after the decision, one emission pass and
                     the host's sampled TxTap (one attached call per block of
                     64, at a position drawn afresh for every block, has its
                     prefix measured, at weight 64), with the fixed parts and
                     small fields grouped in the ring's private buffer and
                     every account's copied data appended straight from the
                     account (placement policy 1, fixed at compile time).
                     --sample-seed S required. The sampler's state (seed,
                     ordinal, drawn block) is read through the publisher
                     before and after the timed loop, never inside it; the
                     timed calls' schedule is replayed from it and reported
                     adjacent-windowed: the same candidate call on the
                     service-window tap (Publisher::TX_TAP_WINDOWED) of a
                     host built with Host::new_with_service_windows (an
                     error, never a stock fallback, without a lock-free
                     128-bit compare-and-swap): the first 64 attached calls
                     of each service epoch timed exactly, then one fresh
                     draw per epoch-relative block of 64. Needs --fixture,
                     --sample-seed and --window-phase; the schedule is
                     reconstructed after the run from the publisher's cold
                     transition log (4096 entries reserved before its first
                     call) and three checkpoints, and reported under
                     \"window_schedule\" (version service-window-first64-v2)
                     validator-as-wired: the validator's own route, the
                     gate then runtime::mev::publish_commits (its dispatch
                     on the publisher's service windows) on a host built
                     with Host::new_validator; refused where that host is
                     the stock fallback (measure that with staged). Every
                     option and output of adjacent-windowed applies
                     Controls on the exported body (need --body):
                       plain-append  offer + append + commit on a bare ring
                       append-only   the append alone, same ring
                       private-copy  memcpy into a rotating private buffer
                       clear-only    the publisher's zero-fill
                     Controls on the real fixture and session:
                       encode-only   Plan::encode into private scratch
                       plan-encode   Plan::new + Plan::encode
  --sample-seed S    sampled-mixed and adjacent-windowed (required): the
                     sampler's seed (decimal or 0x hex), set on the
                     producer's publisher before its first sampled call
  --sample-positions-out P
                     sampled-mixed only: the drawn position of every block
                     the timed calls touched, one byte per block in order
                     (fixed lifetime blocks; refused on adjacent-windowed)
  --window-phase W   adjacent-windowed (required): natural (the timed loop
                     starts right after the drained warm-up) or fresh-epoch
                     (after the drained warm-up the producer polls
                     Host::service_epoch every ~100 us, sleeping between
                     reads, no tap, until the service publishes
                     a new epoch; the first timed call then opens its exact
                     span)
  --window-schedule-out P
                     adjacent-windowed: the reconstructed schedule as a
                     versioned binary file (magic MEVWSCH\\0, version 2: seed,
                     checkpoints, transition log, draws used, one kind byte
                     per timed call aligned with --samples-out)
  --status-cpu N     the host's --mev-status-cpu (mevStatus pins itself to
                     N); default: mevStatus inherits the helper CPU. Every
                     run reports where the host's threads last ran
  --unselected       publisher variants: subscribe to an owner and an account
                     the fixture does not touch. Every call is the real gate,
                     tap and lookup of a transaction nothing selects; the run
                     verifies that nothing at all is published (no record,
                     reserve, claim, charge or wake) while the consumer polls
                     the pool ring throughout. No pacing, same warm-up
                     count, same bracket and latency output
  --export-body P    staged: write the verified oracle body (publish_ns and
                     commit_seq zero) for the controls
  --export-record P  publisher variants: write the replayed record's payload
                     as the consumer received it (this variant's own bytes,
                     live publish_ns and commit_seq, record padding)
  --export-fixed P   sampled-mixed: publish the record once more with
                     publish_ns and commit_seq zero through a real sampled
                     call (the plan compared with the oracle's, one
                     commit_seq reserved, the host's charges checked), verify
                     it whole against the oracle and write it as received to
                     P, the oracle to P.oracle
  --body P           controls: the exported body
  --mlock-private    private-copy: mlock the private buffer; the result shows
                     the errno, smaps Locked, RLIMIT_MEMLOCK and the mapping
                     (maps, smaps, numa_maps, mincore) before the warm-up and
                     after the timed loop
  --markers          one failing write(-1, \"MEV_TX_COMMIT_TIMED_BEGIN\" /
                     \"..._END\") on the producer thread around the timed
                     window, for a separate strace run; off by default

The same-byte private floor is --variant private-copy --body P --mlock-private
with P the body a staged run of the same fixture wrote with --export-body.

Every line on stdout is one JSON object; the last has \"event\":\"result\" or
\"event\":\"error\". The exit status is 0 only for a fully verified run.
";

    // The fixture, clocks, pinning, pacing, ring consumer and statistics,
    // shared with the native acceptance driver of `dev-bins`.
    include!("mev_tx_commit/lean.rs");

    #[derive(Clone, Debug)]
    struct Options {
        record_bytes: u32,
        data_len: Option<usize>,
        /// `--fixture`: the transaction every call runs.
        fixture: FixtureKind,
        count: usize,
        warmup_extra: u64,
        window: Option<u64>,
        ring_bytes: u64,
        producer_cpu: usize,
        consumer_cpu: usize,
        helper_cpu: usize,
        pin: bool,
        samples_out: Option<String>,
        label: String,
        /// `staged` (the as-wired publisher), `sampled-mixed` or a control
        /// of `controls.rs`.
        variant: String,
        /// Controls: the body file a staged run exported.
        body: Option<String>,
        /// Staged: write the verified oracle body here.
        export_body: Option<String>,
        /// Publisher variants: write the replayed record as received.
        export_record: Option<String>,
        /// The candidate: write the fixed-prefix record as received, and the
        /// oracle next to it.
        export_fixed: Option<String>,
        /// Marker system calls around the timed window, for `strace`.
        markers: bool,
        /// The candidate's streaming threshold, reported in the result: its
        /// compile-time placement (`tx_bench::STREAM_DATA_FROM`), never
        /// given on the command line. `None` for every other variant.
        stream_at: Option<usize>,
        /// Subscribe to an owner and an account the fixture does not touch:
        /// every call is the real gate, tap and lookup of a transaction
        /// nothing selects, and the expected outcome is no record at all.
        unselected: bool,
        /// private-copy: `mlock` the private buffer, and report the mapping
        /// before the warm-up as well as after timing.
        mlock_private: bool,
        /// The candidate (required there, refused elsewhere): the seed set
        /// on the producer's publisher before its first sampled call.
        sample_seed: Option<u64>,
        /// The candidate: write the drawn position of every block the timed
        /// calls touched, one byte per block in block order.
        sample_positions_out: Option<String>,
        /// `--fixture` was given (required on `adjacent-windowed`).
        fixture_explicit: bool,
        /// `adjacent-windowed` (required there, refused elsewhere): where the
        /// timed loop starts relative to the service's epochs.
        window_phase: Option<WindowPhase>,
        /// `adjacent-windowed`: the reconstructed schedule file.
        window_schedule_out: Option<String>,
        /// The host's `status_cpu`.
        status_cpu: Option<usize>,
    }

    /// `--sample-seed`: decimal, or hexadecimal after `0x`.
    fn seed_arg(value: Option<&String>) -> Result<u64, String> {
        let value = value.ok_or("--sample-seed needs a value")?;
        let parsed = match value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
        {
            Some(hex) => u64::from_str_radix(&hex.replace('_', ""), 16),
            None => value.replace('_', "").parse::<u64>(),
        };
        parsed.map_err(|_| format!("--sample-seed: not a u64: {value}"))
    }

    include!("mev_tx_commit/controls.rs");
    include!("mev_tx_commit/unselected.rs");
    include!("mev_tx_commit/windowed.rs");

    fn parse(args: &[String]) -> Result<Option<Options>, String> {
        let mut options = Options {
            record_bytes: 2048,
            data_len: None,
            fixture: FixtureKind::DistinctBoundary,
            count: 10_000_000,
            warmup_extra: 0,
            window: None,
            ring_bytes: 16 << 20,
            producer_cpu: 6,
            consumer_cpu: 7,
            helper_cpu: 8,
            pin: true,
            samples_out: None,
            label: String::new(),
            variant: "staged".to_string(),
            body: None,
            export_body: None,
            export_record: None,
            export_fixed: None,
            markers: false,
            stream_at: None,
            unselected: false,
            mlock_private: false,
            sample_seed: None,
            sample_positions_out: None,
            fixture_explicit: false,
            window_phase: None,
            window_schedule_out: None,
            status_cpu: None,
        };
        let mut given = false;
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            fn number<T: std::str::FromStr>(
                name: &str,
                value: Option<&String>,
            ) -> Result<T, String> {
                value
                    .ok_or_else(|| format!("{name} needs a value"))?
                    .parse::<T>()
                    .map_err(|_| format!("{name}: not a number"))
            }
            match arg.as_str() {
                // What `cargo bench` passes to every bench binary.
                "--bench" => continue,
                "--help" | "-h" => return Ok(None),
                "--record-bytes" => options.record_bytes = number(arg, iter.next())?,
                "--data-len" => options.data_len = Some(number(arg, iter.next())?),
                "--fixture" => {
                    options.fixture =
                        FixtureKind::parse(iter.next().ok_or("--fixture needs a value")?)?;
                    options.fixture_explicit = true;
                }
                "--count" => options.count = number(arg, iter.next())?,
                "--warmup" => options.warmup_extra = number(arg, iter.next())?,
                "--window" => options.window = Some(number(arg, iter.next())?),
                "--ring-bytes" => options.ring_bytes = number(arg, iter.next())?,
                "--producer-cpu" => options.producer_cpu = number(arg, iter.next())?,
                "--consumer-cpu" => options.consumer_cpu = number(arg, iter.next())?,
                "--helper-cpu" => options.helper_cpu = number(arg, iter.next())?,
                "--no-pin" => options.pin = false,
                "--samples-out" => {
                    options.samples_out =
                        Some(iter.next().ok_or("--samples-out needs a path")?.clone())
                }
                "--label" => options.label = iter.next().ok_or("--label needs a value")?.clone(),
                "--variant" => {
                    options.variant = iter.next().ok_or("--variant needs a value")?.clone()
                }
                "--body" => options.body = Some(iter.next().ok_or("--body needs a path")?.clone()),
                "--export-body" => {
                    options.export_body =
                        Some(iter.next().ok_or("--export-body needs a path")?.clone())
                }
                "--export-record" => {
                    options.export_record =
                        Some(iter.next().ok_or("--export-record needs a path")?.clone())
                }
                "--export-fixed" => {
                    options.export_fixed =
                        Some(iter.next().ok_or("--export-fixed needs a path")?.clone())
                }
                "--markers" => options.markers = true,
                "--stream-at" => {
                    return Err(format!(
                        "--stream-at is not an option: the candidate's placement is fixed at \
                         compile time (policy 1, account data streams from {} byte)",
                        tx_bench::STREAM_DATA_FROM
                    ));
                }
                "--unselected" => options.unselected = true,
                "--mlock-private" => options.mlock_private = true,
                "--sample-seed" => options.sample_seed = Some(seed_arg(iter.next())?),
                "--sample-positions-out" => {
                    options.sample_positions_out = Some(
                        iter.next()
                            .ok_or("--sample-positions-out needs a path")?
                            .clone(),
                    )
                }
                "--window-phase" => {
                    options.window_phase = Some(WindowPhase::parse(
                        iter.next().ok_or("--window-phase needs a value")?,
                    )?)
                }
                "--window-schedule-out" => {
                    options.window_schedule_out = Some(
                        iter.next()
                            .ok_or("--window-schedule-out needs a path")?
                            .clone(),
                    )
                }
                "--status-cpu" => options.status_cpu = Some(number(arg, iter.next())?),
                other => return Err(format!("unknown argument {other}")),
            }
            given = true;
        }
        if !given {
            return Ok(None);
        }
        let overhead = options.fixture.record_overhead();
        if !options.record_bytes.is_multiple_of(16) || options.record_bytes < overhead {
            return Err(format!(
                "--record-bytes must be a multiple of 16 and at least {overhead} (--fixture {})",
                options.fixture.name()
            ));
        }
        if options.count == 0 || u32::try_from(options.count).is_err() {
            return Err("--count must be between 1 and 2^32 - 1".to_string());
        }
        // `validator-as-wired` is the windowed route reached through the
        // validator's own dispatch: every windowed rule applies to it.
        let windowed =
            options.variant == Windowed::LABEL || options.variant == ValidatorAsWired::LABEL;
        // The publisher variants with a sampler: `sampled` below means
        // either, for every rule they share.
        let sampled = options.variant == "sampled-mixed" || windowed;
        if sampled {
            options.stream_at = Some(tx_bench::STREAM_DATA_FROM);
        }
        if sampled != options.sample_seed.is_some() {
            return Err(
                "--variant sampled-mixed and adjacent-windowed need --sample-seed S, and only \
                 they take one"
                    .to_string(),
            );
        }
        if options.sample_positions_out.is_some() && options.variant != "sampled-mixed" {
            return Err(
                "--sample-positions-out is for --variant sampled-mixed only (fixed lifetime \
                 blocks); adjacent-windowed writes --window-schedule-out"
                    .to_string(),
            );
        }
        if windowed != options.window_phase.is_some() {
            return Err(
                "--variant adjacent-windowed needs --window-phase natural|fresh-epoch, and only \
                 it takes one"
                    .to_string(),
            );
        }
        if options.window_schedule_out.is_some() && !windowed {
            return Err(
                "--window-schedule-out is for --variant adjacent-windowed only".to_string(),
            );
        }
        if windowed && !options.fixture_explicit {
            return Err(
                "--variant adjacent-windowed needs --fixture primary|distinct-boundary".to_string(),
            );
        }
        if options.mlock_private && options.variant != "private-copy" {
            return Err("--mlock-private is for --variant private-copy only".to_string());
        }
        if options.unselected && !sampled && options.variant != "staged" {
            return Err("--unselected needs a publisher variant".to_string());
        }
        if options.unselected
            && (options.export_fixed.is_some()
                || options.export_record.is_some()
                || options.export_body.is_some())
        {
            return Err("--unselected publishes no record to export".to_string());
        }
        if options.export_fixed.is_some() && !sampled {
            return Err("--export-fixed needs --variant sampled-mixed".to_string());
        }
        if options.export_record.is_some() && !sampled && options.variant != "staged" {
            return Err("--export-record needs a publisher variant".to_string());
        }
        if options.window == Some(0) {
            return Err("--window must be at least 1".to_string());
        }
        Ok(Some(options))
    }

    /// The destination's data length: `--data-len`, or what fills a record
    /// of `--record-bytes` for the chosen fixture.
    fn fixture_data_len(options: &Options) -> Result<usize, String> {
        let data_len = match options.data_len {
            Some(len) => len,
            None => (options.record_bytes - options.fixture.record_overhead()) as usize,
        };
        if data_len > 1 << 20 {
            return Err("the destination data exceeds the 1 MiB account cap".to_string());
        }
        Ok(data_len)
    }

    enum FromProducer {
        Oracle(Box<tx_bench::StagedOracle>),
        AnchorCommitted,
        Replayed,
        /// `--export-fixed`: the fixed-prefix record was published.
        Fixed {
            offer: FixedOffer,
            /// The host's counters around it: taps, filtered, published,
            /// bytes, call bytes, truncated, floor summaries, and the
            /// `commit_seq` values reserved.
            charges: [u64; 8],
        },
    }

    /// What `--export-fixed` published through a route.
    struct FixedOffer {
        outcome: mev_host::Publish,
        /// The length the encoder returned.
        encoded: usize,
        /// A real commit call: it reserved a `commit_seq` and charged the
        /// call. Always true: the one route with a fixed-prefix export is the
        /// sampled call itself.
        real_call: bool,
        /// The call's plan, for comparison with the oracle's.
        plan: Option<tx_bench::PlanFacts>,
    }

    fn host_charges(before: &mev_host::HostStatus, after: &mev_host::HostStatus) -> [u64; 8] {
        let (b, a) = (&before.totals, &after.totals);
        [
            a.taps.wrapping_sub(b.taps),
            a.filtered.wrapping_sub(b.filtered),
            a.published.wrapping_sub(b.published),
            a.bytes.wrapping_sub(b.bytes),
            a.call_bytes.wrapping_sub(b.call_bytes),
            a.truncated.wrapping_sub(b.truncated),
            a.floor_summaries.wrapping_sub(b.floor_summaries),
            after.commit_seq.wrapping_sub(before.commit_seq),
        ]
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
        zero_wakes_before: u64,
        zero_wakes_after: u64,
        usage_before: Usage,
        usage_after: Usage,
        /// `Route::sampler_state` after seeding, before the first and after
        /// the last timed call.
        sampler_seeded: Option<SamplerState>,
        sampler_before: Option<SamplerState>,
        sampler_after: Option<SamplerState>,
        /// The service-window route: the windowed state after seeding (and
        /// the log's reservation), before the first and after the last
        /// timed call, and the whole transition log copied after the timed
        /// loop. `None` elsewhere.
        window_seeded: Option<WindowRead>,
        window_before: Option<WindowRead>,
        window_after: Option<WindowRead>,
        window_log: Option<Vec<Transition>>,
        /// The declared phase and what it waited for; `Null` elsewhere.
        window_phase: Value,
        /// `now_ns` at the producer's phase boundaries, in order.
        phases: Vec<(&'static str, u64)>,
    }

    /// The sampled route's publisher sampler, from
    /// `Publisher::tx_sampler_checkpoint`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct SamplerState {
        /// `None` before a draw of a publisher with no explicit seed.
        seed: Option<u64>,
        explicit: bool,
        /// The next attached call's ordinal.
        attached: u64,
        drawn_block: Option<u64>,
        position: u8,
    }

    impl SamplerState {
        fn read() -> Option<Self> {
            mev_host::with_publisher(|publisher| {
                let (seed, explicit, attached, drawn_block, position) =
                    publisher.tx_sampler_checkpoint();
                Self {
                    seed,
                    explicit,
                    attached,
                    drawn_block,
                    position,
                }
            })
        }

        /// As JSON; the seed only if it was set explicitly (a derived seed
        /// is never published).
        fn json(&self) -> Value {
            let seed = self
                .seed
                .filter(|_| self.explicit)
                .map(|seed| format!("{seed:#018x}"));
            json!({
                "seed": seed,
                "explicit_seed": self.explicit,
                "attached": self.attached,
                "drawn_block": self.drawn_block,
                "position": self.drawn_block.map(|_| self.position),
            })
        }
    }

    /// The phase boundaries as JSON, on the clock of the samples.
    fn phases_json(phases: &[(&'static str, u64)]) -> Value {
        let points: Map<String, Value> = phases
            .iter()
            .map(|(name, ns)| ((*name).to_string(), json!(ns)))
            .collect();
        json!({
            "clock": "CLOCK_MONOTONIC via clock_gettime on the producer thread, ns: the clock of \
                      timed_start_ns, timed_end_ns and every sample",
            "points": points,
        })
    }

    // ----- Producer -----

    type Txs = [RuntimeTransaction<SanitizedTransaction>];

    /// What one call of the bracket runs. Chosen by `--variant` in `main`
    /// and compiled into its own `run` and `producer`: the timed loop holds
    /// a direct call and no branch on the variant.
    trait Route: Sync {
        const LABEL: &'static str;
        const PATH: &'static str;

        fn publish(
            &self,
            slot: solana_clock::Slot,
            bank_id: solana_accounts_db::bank_id::BankId,
            feature_set: &agave_feature_set::FeatureSet,
            txs: &Txs,
            results: &[TransactionProcessingResult],
            indexes: TransactionIndexes<'_>,
        );

        /// `--export-fixed`: the fixture's record once more, `publish_ns`
        /// and `commit_seq` zero. An error for the as-wired publisher.
        fn fixed(
            &self,
            slot: solana_clock::Slot,
            bank_id: solana_accounts_db::bank_id::BankId,
            feature_set: &agave_feature_set::FeatureSet,
            txs: &Txs,
            results: &[TransactionProcessingResult],
            indexes: TransactionIndexes<'_>,
        ) -> Result<FixedOffer, String>;

        /// The sampled route: this thread's publisher's sampler, read
        /// through its accessor. Called only outside the warm-up and timed
        /// loops. `None` for every other route.
        fn sampler_state(&self) -> Option<SamplerState> {
            None
        }

        /// The sampled route: sets `seed` on this thread's publisher, first
        /// thing on the producer thread (before the oracle, the anchor and
        /// any sampled call). Nothing for every other route.
        fn seed_sampler(&self, _seed: u64) -> Result<(), String> {
            Ok(())
        }

        /// The constructor of this route's host: `Host::new` except for
        /// the service-window route.
        fn host_mode(&self) -> HostMode {
            HostMode::Stock
        }

        /// The service-window route: reserves the producer's transition log
        /// and reads the state right after seeding. Nothing elsewhere.
        fn prepare_window(&self, _host: &Host) -> Result<Option<WindowRead>, String> {
            Ok(None)
        }

        /// The service-window route: the producer's windowed state, read
        /// only outside the warm-up and timed loops. `None` elsewhere.
        fn window_read(&self, _host: &Host) -> Option<WindowRead> {
            None
        }

        /// The service-window route: the producer's whole transition log,
        /// copied after the timed loop. `None` elsewhere.
        fn window_log(&self) -> Option<Vec<Transition>> {
            None
        }
    }

    /// The producer's sampler preparation: the explicit seed, set before
    /// anything else this thread does; the state right after.
    fn prepare_sampler<R: Route>(
        route: &R,
        options: &Options,
    ) -> Result<Option<SamplerState>, String> {
        if let Some(seed) = options.sample_seed {
            route.seed_sampler(seed)?;
        }
        Ok(route.sampler_state())
    }

    /// The bank's call on a stock host (`Host::new`): the gate, then
    /// `publish_commits`, whose dispatch takes the staged loop there.
    struct AsWired;

    impl Route for AsWired {
        const LABEL: &'static str = "staged-as-wired";
        const PATH: &'static str = "mev::enabled() + runtime::mev::publish_commits (stock host: \
                                    the staged loop) -> Tap::publish_with_filter (zero-fill \
                                    plan.total, Plan::encode, Reservation::append, commit, wake \
                                    step) -> Tap drop (charge)";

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
            _slot: solana_clock::Slot,
            _bank_id: solana_accounts_db::bank_id::BankId,
            _feature_set: &agave_feature_set::FeatureSet,
            _txs: &Txs,
            _results: &[TransactionProcessingResult],
            _indexes: TransactionIndexes<'_>,
        ) -> Result<FixedOffer, String> {
            Err("--export-fixed needs --variant sampled-mixed".to_string())
        }
    }

    /// The sampled candidate of design 26.5: the once-per-key
    /// decision and placement policy 1, both fixed at compile time.
    struct Sampled;

    impl Route for Sampled {
        const LABEL: &'static str = "sampled-mixed";
        const PATH: &'static str =
            "mev::enabled() + tx_bench sampled publish_commits (Publisher::sampled_tx_tap: block \
             draw once per 64 attached calls, entry stamp on the sampled call only; \
             selection-only decision scan, message keys through the filter's union or both sets, \
             stored owners with adjacent repeats skipped; TxTap::decide: decision stamp on a \
             sampled call or a hit, filtered counted, one reserve_seq; per selected transaction \
             the demand walk, then the closed-form plan) -> TxTap::publish \
             (encode_tx_commit_grouped, policy 1: fixed parts and small fields grouped in the \
             ring's private buffer, the copied data of every account that has any appended \
             straight from the account, commit, wake step) -> TxTap drop (end stamp on a hit; one \
             weighted charge: prefix x64 if sampled, suffix x1 if a hit; counters through the \
             claimed slot's writer)";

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
            tx_bench::publish_commits_sampled(slot, bank_id, feature_set, txs, results, indexes);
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
                { mev_host::Publisher::TX_TAP_SAMPLED },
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
                    "the sampled fixed-prefix call made {} offers: {other:?}",
                    other.len()
                )),
            }
        }

        fn sampler_state(&self) -> Option<SamplerState> {
            SamplerState::read()
        }

        fn seed_sampler(&self, seed: u64) -> Result<(), String> {
            mev_host::with_publisher(|publisher| publisher.set_tx_sample_seed(seed))
                .ok_or_else(|| "no publisher on the producer thread to seed".to_string())
        }
    }

    /// What the sampler did over the timed calls, replayed from its state
    /// read after seeding, before the first and after the last timed call
    /// (`Route::sampler_state`), with the sampler's own draw function
    /// (`Publisher::tx_sample_position`): every block the timed calls
    /// touched, partial first and last blocks included. `Null` for a route
    /// without a sampler. Writes the touched blocks' positions to
    /// `positions_out` (one byte per block, in block order). Never inside
    /// the bracket.
    fn sampler_json(
        expected_seed: Option<u64>,
        seeded: Option<SamplerState>,
        before: Option<SamplerState>,
        after: Option<SamplerState>,
        timed_calls: u64,
        positions_out: Option<&str>,
        failures: &mut Vec<String>,
    ) -> Value {
        let (Some(before), Some(after)) = (before, after) else {
            return Value::Null;
        };
        let period = mev_host::Publisher::TX_SAMPLE_PERIOD;
        let (Some(seed), Some(expected)) = (before.seed, expected_seed) else {
            failures.push("a sampled route without its explicit seed".to_string());
            return Value::Null;
        };
        for (what, state) in [
            ("seeded", seeded),
            ("before", Some(before)),
            ("after", Some(after)),
        ] {
            match state {
                Some(state) if state.explicit && state.seed == Some(expected) => {}
                other => failures.push(format!(
                    "the sampler state '{what}' is not on the explicit seed {expected:#x}: \
                     {other:?}"
                )),
            }
        }
        let attached_timed = after.attached.wrapping_sub(before.attached);
        if attached_timed != timed_calls {
            failures.push(format!(
                "{attached_timed} attached sampled taps over {timed_calls} timed calls"
            ));
        }
        if timed_calls == 0 {
            return json!({ "error": "no timed calls" });
        }
        // Timed call `k` (from 0) is attached ordinal `before.attached + k`;
        // the block of ordinal `o` is `o / 64`, its sampled ordinal
        // `64·block + position(seed, block)`.
        let first_ordinal = before.attached;
        let last_ordinal = first_ordinal.wrapping_add(timed_calls - 1);
        let first_block = first_ordinal / period;
        let blocks = (last_ordinal / period)
            .wrapping_sub(first_block)
            .wrapping_add(1);
        let mut positions = Vec::with_capacity(usize::try_from(blocks).unwrap_or(0));
        let mut block_histogram = [0u64; 64];
        let mut sampled_histogram = [0u64; 64];
        let (mut sampled, mut first_index, mut last_index) = (0u64, None, None);
        let mut fnv = 0xCBF2_9CE4_8422_2325u64;
        for step in 0..blocks {
            let block = first_block.wrapping_add(step);
            let position = mev_host::Publisher::tx_sample_position(seed, block);
            positions.push(position);
            block_histogram[usize::from(position)] += 1;
            fnv = (fnv ^ u64::from(position)).wrapping_mul(0x0000_0100_0000_01B3);
            let index = block
                .wrapping_mul(period)
                .wrapping_add(u64::from(position))
                .wrapping_sub(first_ordinal);
            if index < timed_calls {
                sampled += 1;
                sampled_histogram[usize::from(position)] += 1;
                first_index.get_or_insert(index);
                last_index = Some(index);
            }
        }
        // The state after the last timed call: its block drawn, at the
        // replayed position.
        let last_block = last_ordinal / period;
        let expected_after = (
            Some(last_block),
            mev_host::Publisher::tx_sample_position(seed, last_block),
        );
        if (after.drawn_block, after.position) != expected_after {
            failures.push(format!(
                "the sampler after the timed calls drew {:?} at {}, the replay {expected_after:?}",
                after.drawn_block, after.position
            ));
        }
        let head = first_ordinal % period;
        let tail = (last_ordinal % period) + 1;
        let first_block_calls = (period - head).min(timed_calls);
        let last_block_calls = if blocks > 1 { tail } else { timed_calls };
        let aligned = head == 0 && tail == period;
        let mut written = Value::Null;
        if let Some(path) = positions_out {
            match std::fs::write(path, &positions) {
                Ok(()) => written = json!(path),
                Err(error) => failures.push(format!("--sample-positions-out {path}: {error}")),
            }
        }
        json!({
            "draw": "per block of 64 attached ordinals: position = low 6 bits of SplitMix64 \
                     output `block` from the seed (Weyl state seed + (block + 1)·0x9E3779B97F4A7C15), \
                     Publisher::tx_sample_position",
            "period": period,
            "prefix_weight": mev_host::Publisher::TX_SAMPLE_WEIGHT,
            "seed": format!("{seed:#018x}"),
            "seed_source": "--sample-seed, set on the producer's publisher before its first \
                            sampled call",
            "seeded": seeded.map(|state| state.json()),
            "before": before.json(),
            "after": after.json(),
            "attached_timed": attached_timed,
            "timed_calls": timed_calls,
            "first_block": first_block,
            "blocks_touched": blocks,
            "first_block_offset": head,
            "first_block_timed_calls": first_block_calls,
            "last_block_timed_calls": last_block_calls,
            "aligned": aligned,
            "sampled_timed_calls": sampled,
            "first_sampled_timed_index": first_index,
            "last_sampled_timed_index": last_index,
            "block_position_histogram": block_histogram.to_vec(),
            "sampled_position_histogram": sampled_histogram.to_vec(),
            "positions_fnv1a64": format!("{fnv:#018x}"),
            "positions_out": written,
            "read": "after seeding, before the first and after the last timed call, outside \
                     the bracket; replayed after the run",
        })
    }

    fn producer<R: Route>(
        route: &R,
        fixture: &Fixture,
        host: &Host,
        options: &Options,
        shared: &Shared,
        to_main: &Sender<FromProducer>,
        from_main: &Receiver<ToProducer>,
    ) -> Result<ProducerReport, String> {
        let bank = &fixture.bank;
        let slot = bank.slot();
        let bank_id = bank.bank_id();
        let feature_set = &*bank.feature_set;
        let txs = fixture.txs.as_slice();
        let indexes = TransactionIndexes::CommittedFrom(0);
        let wait = Duration::from_secs(120);
        let mut phases = vec![("producer_start", now_ns())];

        // The sampled route: the explicit seed before anything else (the
        // anchor's staged tap does not touch the sampler; the replay below
        // is the first sampled call).
        let sampler_seeded = prepare_sampler(route, options)?;
        // The service-window route: its transition log, reserved before the
        // first windowed call (the replay), and the state right after.
        let window_seeded = route.prepare_window(host)?;

        // Real execution, kept and replayed; then the oracle for exactly
        // these inputs on this thread's publisher.
        let results = execute(fixture)?;
        let oracle =
            tx_bench::staged_oracle(slot, bank_id, feature_set, &txs[0], &results[0], indexes)
                .ok_or("no oracle: no attached session, or the plan did not encode")?;
        to_main
            .send(FromProducer::Oracle(Box::new(oracle)))
            .map_err(|_| "main is gone")?;
        phases.push(("executed", now_ns()));

        // The anchor: the bank executes the same transaction again from the
        // same state and commits it; its tap publishes on this thread's ring.
        commit_anchor(fixture)?;
        to_main
            .send(FromProducer::AnchorCommitted)
            .map_err(|_| "main is gone")?;
        phases.push(("anchor_committed", now_ns()));

        match from_main.recv_timeout(wait) {
            Ok(ToProducer::Replay) => {}
            _ => return Err("expected the replay command".to_string()),
        }
        route.publish(slot, bank_id, feature_set, txs, &results, indexes);
        to_main
            .send(FromProducer::Replayed)
            .map_err(|_| "main is gone")?;
        phases.push(("replayed", now_ns()));

        // `--export-fixed`: the same record once more through this route,
        // with `publish_ns` and `commit_seq` zero.
        if options.export_fixed.is_some() {
            let before = host.status();
            let offer = route.fixed(slot, bank_id, feature_set, txs, &results, indexes)?;
            let charges = host_charges(&before, &host.status());
            if !matches!(offer.outcome, mev_host::Publish::Published { .. }) {
                return Err(format!("the fixed-prefix record: {:?}", offer.outcome));
            }
            to_main
                .send(FromProducer::Fixed { offer, charges })
                .map_err(|_| "main is gone")?;
            phases.push(("fixed_exported", now_ns()));
        }

        let Ok(ToProducer::Run { warm, window }) = from_main.recv_timeout(wait) else {
            return Err("expected the run command".to_string());
        };
        phases.push(("run_received", now_ns()));
        if options.pin {
            pin(options.producer_cpu)?;
        }
        // Every page written here, on the producer's CPU, before timing.
        let mut samples = vec![u32::MAX; options.count];
        let clock_pair_ns = clock_pair_ns();

        // Warm-up: the same calls, verified by the consumer, not sampled.
        // At least two laps of the ring, so every ring page has been written
        // by this thread and read by the consumer.
        phases.push(("warmup_start", now_ns()));
        for index in 0..warm {
            pace(shared, index, window)?;
            route.publish(slot, bank_id, feature_set, txs, &results, indexes);
        }
        phases.push(("warmup_calls_end", now_ns()));
        // The timed phase starts from a drained ring.
        pace(shared, warm.saturating_sub(1), 1)?;
        phases.push(("warmup_drained", now_ns()));
        // The declared phase (the service-window route only).
        let window_phase = window_phase(route, host, options, shared, &mut phases)?;

        let status = host.status();
        let before = status.totals;
        let zero_wakes_before = status.direct_zero_wakes;
        let usage_before = thread_usage();
        let mut sample_overflows = 0u64;
        let mut sum_ns = 0u64;
        let mut max_ns = 0u64;
        let sampler_before = route.sampler_state();
        let window_before = route.window_read(host);
        marker(options, b"MEV_TX_COMMIT_TIMED_BEGIN");
        let timed_start_ns = now_ns();
        for (index, sample) in (warm..).zip(samples.iter_mut()) {
            pace(shared, index, window)?;
            let t0 = now_ns();
            route.publish(slot, bank_id, feature_set, txs, &results, indexes);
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
        marker(options, b"MEV_TX_COMMIT_TIMED_END");
        let sampler_after = route.sampler_state();
        let window_after = route.window_read(host);
        let usage_after = thread_usage();
        let status = host.status();
        let window_log = route.window_log();
        phases.push(("timed_start", timed_start_ns));
        phases.push(("timed_end", timed_end_ns));
        phases.push(("producer_end", now_ns()));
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
            after: status.totals,
            zero_wakes_before,
            zero_wakes_after: status.direct_zero_wakes,
            usage_before,
            usage_after,
            sampler_seeded,
            sampler_before,
            sampler_after,
            window_seeded,
            window_before,
            window_after,
            window_log,
            window_phase,
            phases,
        })
    }

    // ----- Checks of the oracle against the bank -----

    /// The oracle body, parsed with the typed views, against the fixture and
    /// the bank's state after the anchor commit: independent of the plan.
    fn check_template(fixture: &Fixture, template: &[u8]) -> Result<Value, String> {
        // The ring payload exactly: the body and its zero record padding.
        let record = match FeedRecord::parse_exact(KIND_TX_COMMIT, template) {
            Ok(FeedRecord::TxCommit(view)) => view,
            Ok(_) => return Err("the oracle is not a TX_COMMIT".to_string()),
            Err(error) => return Err(format!("the oracle does not parse: {error:?}")),
        };
        let bank = &fixture.bank;
        let signature = fixture.transaction.signatures[0];
        let signature_bytes: &[u8] = signature.as_ref();
        let payer_after = bank.get_balance(&fixture.payer);
        let destination_after = bank
            .get_account(&fixture.destination)
            .ok_or("the destination is gone")?;
        let system = solana_system_interface::program::id();
        let fixed = &record.fixed;
        let mut failures = Vec::new();
        let mut check = |ok: bool, what: &str| {
            if !ok {
                failures.push(what.to_string());
            }
        };

        check(
            bank.get_signature_status(&signature) == Some(Ok(())),
            "the bank has the committed status Ok",
        );
        check(fixed.prefix.slot == bank.slot(), "slot");
        check(fixed.prefix.bank_id == u64::from(bank.bank_id()), "bank_id");
        check(fixed.signature.as_slice() == signature_bytes, "signature");
        check(
            fixture.payer_before.checked_sub(payer_after)
                == TRANSFER_LAMPORTS.checked_add(fixed.fee),
            "fee is what the payer actually paid",
        );
        // The bank's own fee for this message (its fee structure, not the
        // rate registered with the blockhash).
        let expected_fee = bank.get_fee_for_message(
            SanitizedTransaction::from_transaction_for_tests(fixture.transaction.clone()).message(),
        );
        check(
            expected_fee == Some(fixed.fee),
            "fee is the bank's fee for the message",
        );
        check(fixed.tx_index == 0, "tx_index");
        check(fixed.err_code == 0 && fixed.err_ix == ERR_IX_NONE, "status");
        check(
            fixed.err_custom == 0 && fixed.ext_len == 0,
            "err_custom, ext_len",
        );
        check(
            fixed.tx_flags == 0,
            "tx_flags (replay origin, nothing omitted)",
        );
        check(fixed.num_writes == 2, "num_writes");

        match record.body() {
            None => check(false, "body present"),
            Some(body) => {
                // The kind's keys: payer, destination, System, then (the
                // distinct-boundary fixture) the ignored read-only key.
                let keys = body.keys().iter().copied().collect::<Vec<_>>();
                let want_keys = fixture
                    .keys
                    .iter()
                    .map(|key| key.to_bytes())
                    .collect::<Vec<_>>();
                check(
                    want_keys.len() == fixture.kind.num_keys() as usize
                        && want_keys[..3]
                            == [
                                fixture.payer.to_bytes(),
                                fixture.destination.to_bytes(),
                                system.to_bytes(),
                            ]
                        && keys == want_keys,
                    "keys",
                );
                check(
                    u32::from(body.fixed.num_static_keys) == fixture.kind.num_keys()
                        && body.fixed.num_loaded_writable == 0
                        && body.fixed.num_loaded_readonly == 0,
                    "key counts",
                );
                // Payer and destination writable, every later key read-only,
                // nothing past the last key.
                let num_keys = want_keys.len();
                check(
                    (0..=num_keys)
                        .map(|index| body.is_writable(index))
                        .collect::<Vec<_>>()
                        == (0..=num_keys)
                            .map(|index| (index < num_keys).then_some(index < 2))
                            .collect::<Vec<_>>(),
                    "writable bitmap",
                );
                check(
                    body.fixed.version == TxVersion::Legacy.to_wire()
                        && body.fixed.num_signers == 1
                        && body.fixed.num_lookup_tables == 0
                        && body.fixed.recent_blockhash == fixture.blockhash.to_bytes(),
                    "body fixed part",
                );
                let instructions = body.instructions().collect::<Vec<_>>();
                let want = &fixture.transaction.message.instructions[0];
                check(
                    instructions.len() == 1
                        && instructions[0].program_index == u16::from(want.program_id_index)
                        && instructions[0].accounts.iter().collect::<Vec<_>>()
                            == want
                                .accounts
                                .iter()
                                .map(|index| u16::from(*index))
                                .collect::<Vec<_>>()
                        && instructions[0].data == want.data.as_slice(),
                    "instruction",
                );
            }
        }

        let writes = record.writes().collect::<Vec<_>>();
        if writes.len() == 2 {
            let payer = &writes[0];
            check(
                payer.fixed.pubkey == fixture.payer.to_bytes()
                    && payer.fixed.owner == system.to_bytes()
                    && payer.fixed.lamports == payer_after
                    && payer.fixed.data_len == 0
                    && payer.data().is_empty()
                    && payer.fixed.acct_flags == ACCT_DATA_OMITTED,
                "payer entry is the stored payer (not selected: DATA_OMITTED)",
            );
            let destination = &writes[1];
            check(
                destination.fixed.pubkey == fixture.destination.to_bytes()
                    && destination.fixed.owner == fixture.owner.to_bytes()
                    && destination.fixed.lamports == destination_after.lamports()
                    && destination.fixed.lamports
                        == fixture.destination_before.saturating_add(TRANSFER_LAMPORTS)
                    && destination.fixed.acct_flags == 0,
                "destination entry is the stored, credited destination",
            );
            check(
                destination.fixed.data_len as usize == fixture.data.len()
                    && destination.data() == fixture.data.as_slice()
                    && destination_after.data() == fixture.data.as_slice(),
                "destination post-image is copied whole",
            );
        } else {
            check(false, "two write entries");
        }

        if !failures.is_empty() {
            return Err(format!(
                "the oracle disagrees with the bank: {}",
                failures.join("; ")
            ));
        }
        Ok(json!({
            "signature": hex(signature_bytes),
            "fee": fixed.fee,
            "bank_fee_for_message": expected_fee,
            "payer_paid": fixture.payer_before.saturating_sub(payer_after),
            "compute_units": fixed.compute_units,
            "compute_unit_price": fixed.compute_unit_price,
            "tx_index": fixed.tx_index,
            "tx_flags": fixed.tx_flags,
            "num_writes": fixed.num_writes,
            "body_len": fixed.body_len,
            "payer_lamports_after": payer_after,
            "destination_lamports_after": destination_after.lamports(),
            "destination_data_len": fixture.data.len(),
        }))
    }

    /// The fixture's geometry against its kind, before any timing, for a
    /// selected (`selected`) or an unselected run: the signed message's keys,
    /// header and instruction; the executed, stored transaction as the
    /// oracle saw it (two stored accounts, not a vote); the sampled
    /// decision's lookups by role under the run's pinned filter, against
    /// [`FixtureKind::expected_visits`]; and, selected, the body length
    /// against [`FixtureKind::body_len`].
    fn check_geometry(
        fixture: &Fixture,
        oracle: &tx_bench::StagedOracle,
        selected: bool,
    ) -> Result<Value, String> {
        let kind = fixture.kind;
        let message = &fixture.transaction.message;
        let ignored = Pubkey::new_from_array(IGNORED_KEY);
        let want_visits = kind.expected_visits(selected);
        let mut failures = Vec::new();
        let mut check = |ok: bool, what: &str| {
            if !ok {
                failures.push(what.to_string());
            }
        };
        check(
            fixture.keys.len() == kind.num_keys() as usize,
            "the fixture's key list has the kind's length",
        );
        check(message.account_keys == fixture.keys, "message keys");
        check(
            message.header.num_required_signatures == 1
                && message.header.num_readonly_signed_accounts == 0
                && usize::from(message.header.num_readonly_unsigned_accounts)
                    == fixture.keys.len() - 2,
            "message header: one signer, payer and destination writable, the rest read-only",
        );
        check(
            message.instructions.len() == 1
                && usize::from(message.instructions[0].program_id_index) == 2
                && message.instructions[0]
                    .accounts
                    .iter()
                    .map(|index| u16::from(*index))
                    .eq(kind.instruction_accounts().iter().copied()),
            "one System instruction with the kind's account indexes",
        );
        check(
            kind == FixtureKind::Primary || fixture.bank.get_account(&ignored).is_none(),
            "the ignored account is not stored",
        );
        check(!oracle.simple_vote, "not a simple vote");
        check(oracle.selected == selected, "the pinned filter's selection");
        check(oracle.stored_accounts == 2, "two stored accounts");
        // Selected: the destination's owner alone; unselected: one owner and
        // one account, neither touched.
        check(
            (oracle.filter_owner_programs, oracle.filter_accounts)
                == if selected { (1, 0) } else { (1, 1) },
            "filter sets",
        );
        check(oracle.visits == want_visits, "once-per-key decision visits");
        let distinct = oracle.visits.message_keys + oracle.visits.owner_lookups
            - oracle.visits.owner_lookups_of_message_keys;
        check(
            distinct == u64::from(kind.distinct_keys()),
            "distinct keys looked up",
        );
        if selected {
            check(
                oracle.has_body && oracle.body_len == kind.body_len() as usize,
                "body length",
            );
        }
        if !failures.is_empty() {
            return Err(format!(
                "the {} fixture's geometry: {} (visits {:?})",
                kind.name(),
                failures.join("; "),
                oracle.visits,
            ));
        }
        Ok(json!({
            "kind": kind.name(),
            "message_keys": fixture.keys.iter().map(|key| hex(key.as_ref())).collect::<Vec<_>>(),
            "num_message_keys": fixture.keys.len(),
            "writable": fixture.keys.iter().enumerate().map(|(index, _)| index < 2).collect::<Vec<_>>(),
            "instruction_accounts": kind.instruction_accounts(),
            "ignored_key": (kind == FixtureKind::DistinctBoundary).then(|| hex(&IGNORED_KEY)),
            "ignored_account_stored": false,
            "stored_owners_in_order": [
                hex(solana_system_interface::program::id().as_ref()),
                hex(fixture.owner.as_ref()),
            ],
            "last_message_key_equals_first_stored_owner": kind == FixtureKind::Primary,
            "body_len": kind.body_len(),
            "record_overhead": kind.record_overhead(),
            "destination_data_len": fixture.data.len(),
            "lookups": format!(
                "{}+{}",
                want_visits.message_keys, want_visits.owner_lookups
            ),
            "distinct_keys_looked_up": kind.distinct_keys(),
            "expected_visits": visits_json(&want_visits),
            "oracle_visits": visits_json(&oracle.visits),
        }))
    }

    /// A published payload against the template, outside the dynamic fields.
    fn check_static(what: &str, payload: &[u8], template: &[u8]) -> Result<(), String> {
        if payload.len() != template.len() {
            return Err(format!(
                "{what}: {} payload bytes, the oracle has {}",
                payload.len(),
                template.len()
            ));
        }
        let at = payload
            .iter()
            .zip(template)
            .enumerate()
            .position(|(index, (got, want))| {
                !(index < 8 || (24..32).contains(&index)) && got != want
            });
        match at {
            None => Ok(()),
            Some(at) => Err(format!(
                "{what} differs from the oracle at payload byte {at}"
            )),
        }
    }

    // ----- The run -----

    fn run<R: Route>(route: &R, options: &Options) -> Result<Value, String> {
        if options.unselected {
            return run_unselected(route, options);
        }
        // Everything spawned from here on (the bank's and the host's
        // threads) inherits the helper CPU; the producer and the consumer
        // move to their own CPUs when the run phase starts.
        if options.pin {
            pin(options.helper_cpu)?;
        }
        let data_len = fixture_data_len(options)?;

        // The bank and its stores first: no host is installed yet, so none
        // of this reaches a tap.
        let fixture = fixture(options.fixture, data_len);

        let dir = TestDir::new();
        let mut host_config = config(&dir);
        host_config.layout.feed_ring_count = FIRST_POOL_RING + 1;
        host_config.layout.feed_ring_bytes = options.ring_bytes;
        // The design defaults for the record and the call; the account
        // budget at its cap, so that one post-image can fill a record.
        host_config.limits = mev_api::layout::Limits {
            max_account_bytes: 1 << 20,
            ..mev_api::layout::Limits::default()
        };
        let max_account_bytes = host_config.limits.max_account_bytes;
        let max_record_bytes = host_config.limits.max_record_bytes;
        let max_commit_call_bytes = host_config.limits.max_commit_call_bytes;
        let tap_share_ppm = host_config.timing.tap_share_ppm;
        let tap_share_window_ns = host_config.timing.tap_share_window_ns;
        host_config.status_cpu = options.status_cpu;
        let host_mode = route.host_mode();
        let host: Arc<Host> = start_host(host_mode, host_config)?;
        mev_host::install(&host);
        let mut runner = attach(&host, &dir.socket());
        let generation = runner.generation;
        let pool = runner.ring(FIRST_POOL_RING);
        let mut events = runner.ring(RING_EVENTS);
        runner.subscribe_with(1, 0, u32::MAX, &[fixture.owner.to_bytes()], &[]);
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
        let outcome = thread::scope(|scope| {
            // The channel ends move into the producer; the rest is borrowed.
            let producer_thread = scope.spawn(move || {
                let report = producer::<R>(
                    route,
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
            let consumed = (|| -> Result<(Value, ConsumerReport), String> {
                let Ok(FromProducer::Oracle(oracle)) = from_producer.recv_timeout(wait) else {
                    return Err("no oracle from the producer".to_string());
                };
                let record_bytes =
                    record_len(oracle.total).ok_or("the plan has no record length")?;
                if !oracle.selected || oracle.floor || oracle.truncated {
                    return Err(format!(
                        "the plan is not the whole selected record: selected {}, floor {}, \
                         truncated {}",
                        oracle.selected, oracle.floor, oracle.truncated
                    ));
                }
                if oracle.encoded_len != oracle.total || oracle.body.len() != oracle.total {
                    return Err(format!(
                        "the plan offers {} bytes but encodes {}",
                        oracle.total, oracle.encoded_len
                    ));
                }
                if options.data_len.is_none() && record_bytes != options.record_bytes {
                    return Err(format!(
                        "the plan gives a {record_bytes}-byte record, not the {} asked for",
                        options.record_bytes
                    ));
                }
                if u64::from(record_bytes) * 4 > options.ring_bytes {
                    return Err("the record exceeds a quarter of the ring".to_string());
                }
                let mut template = oracle.body.clone();
                template.resize(record_bytes as usize - 16, 0);

                // The anchor: published by the bank's own commit.
                match from_producer.recv_timeout(wait) {
                    Ok(FromProducer::AnchorCommitted) => {}
                    _ => return Err("the anchor was not committed".to_string()),
                }
                let geometry = check_geometry(fixture, &oracle, true)?;
                let (anchor_seq, anchor) = feed.take_one()?;
                check_static("the anchor record", &anchor, &template)?;
                let facts = check_template(fixture, &template)?;
                let anchor_ns = le_u64(&anchor[0..8]);
                let anchor_commit_seq = le_u64(&anchor[24..32]);
                if anchor_ns == 0 {
                    return Err("the anchor record has no publish_ns".to_string());
                }

                // One replay of the kept result through the shim.
                to_producer
                    .send(ToProducer::Replay)
                    .map_err(|_| "the producer is gone")?;
                match from_producer.recv_timeout(wait) {
                    Ok(FromProducer::Replayed) => {}
                    _ => return Err("the replay was not published".to_string()),
                }
                let (replay_seq, replay) = feed.take_one()?;
                check_static("the replayed record", &replay, &template)?;
                let replay_ns = le_u64(&replay[0..8]);
                let replay_commit_seq = le_u64(&replay[24..32]);
                if replay_seq != anchor_seq.wrapping_add(1)
                    || replay_commit_seq != anchor_commit_seq.wrapping_add(1)
                    || replay_ns < anchor_ns
                {
                    return Err(format!(
                        "the replay does not follow the anchor: seq {anchor_seq} -> {replay_seq}, \
                         commit_seq {anchor_commit_seq} -> {replay_commit_seq}, publish_ns \
                         {anchor_ns} -> {replay_ns}"
                    ));
                }
                // The replay as the consumer received it: this variant's
                // own record, with its live `publish_ns` and `commit_seq`
                // and its record padding.
                if let Some(path) = &options.export_record {
                    std::fs::write(path, &replay).map_err(|error| format!("{path}: {error}"))?;
                    emit(&json!({
                        "event": "exported_record",
                        "variant": R::LABEL,
                        "path": path,
                        "bytes": replay.len(),
                        "seq": replay_seq,
                        "commit_seq": replay_commit_seq,
                        "publish_ns": replay_ns,
                        "note": "the replayed record's payload as copied out of the ring, \
                                 record padding included; live publish_ns at [0,8) and \
                                 commit_seq at [24,32)",
                    }));
                }

                // The fixed-prefix record of this variant: every byte of the
                // payload is the oracle's, the record padding (zeros up to
                // the 16-byte record) included.
                let mut last_seq = replay_seq;
                let mut last_commit_seq = replay_commit_seq;
                if let Some(path) = &options.export_fixed {
                    let Ok(FromProducer::Fixed { offer, charges }) =
                        from_producer.recv_timeout(wait)
                    else {
                        return Err("the fixed-prefix record was not published".to_string());
                    };
                    let encoded = offer.encoded;
                    let ring_len = u64::from(record_bytes);
                    // taps, filtered, published, bytes, call bytes,
                    // truncated, floors, commit_seq values reserved.
                    let want = if offer.real_call {
                        [1, 0, 1, ring_len, ring_len, 0, 0, 1]
                    } else {
                        [1, 0, 1, ring_len, 0, 0, 0, 0]
                    };
                    if charges != want {
                        return Err(format!(
                            "the fixed-prefix call moved the host's counters by {charges:?}, \
                             expected {want:?}"
                        ));
                    }
                    if let Some(plan) = offer.plan {
                        let oracle_plan = tx_bench::PlanFacts {
                            writes: oracle.writes,
                            writes_truncated: oracle.writes_truncated,
                            has_body: oracle.has_body,
                            body_len: oracle.body_len,
                            data_budget: oracle.data_budget,
                            total: oracle.total,
                            truncated: oracle.truncated,
                            floor: oracle.floor,
                        };
                        if plan != oracle_plan {
                            return Err(format!(
                                "the sampled call's plan {plan:?} is not the oracle's \
                                 {oracle_plan:?}"
                            ));
                        }
                    }
                    if offer.real_call {
                        // The real call reserved one `commit_seq`; its
                        // record carries 0.
                        last_commit_seq = last_commit_seq.wrapping_add(1);
                    }
                    let (fixed_seq, fixed) = feed.take_one()?;
                    if fixed_seq != replay_seq.wrapping_add(1) || encoded != oracle.total {
                        return Err(format!(
                            "the fixed-prefix record: seq {fixed_seq} after {replay_seq}, \
                             {encoded} bytes encoded, the oracle has {}",
                            oracle.total
                        ));
                    }
                    if fixed != template {
                        let at = fixed
                            .iter()
                            .zip(&template)
                            .position(|(got, want)| got != want);
                        return Err(format!(
                            "the fixed-prefix record ({} payload bytes) differs from the oracle \
                             ({}) at payload byte {at:?}",
                            fixed.len(),
                            template.len()
                        ));
                    }
                    if fixed[oracle.total..].iter().any(|byte| *byte != 0) {
                        return Err("the fixed-prefix record's padding is not zero".to_string());
                    }
                    let oracle_path = format!("{path}.oracle");
                    std::fs::write(path, &fixed).map_err(|error| format!("{path}: {error}"))?;
                    std::fs::write(&oracle_path, &template)
                        .map_err(|error| format!("{oracle_path}: {error}"))?;
                    emit(&json!({
                        "event": "exported_fixed",
                        "variant": R::LABEL,
                        "path": path,
                        "oracle_path": oracle_path,
                        "bytes": fixed.len(),
                        "body_bytes": oracle.total,
                        "seq": fixed_seq,
                        "identical": true,
                        "real_call": offer.real_call,
                        "plan_equals_oracle": offer.plan.is_some(),
                        "host_charges": {
                            "taps": charges[0],
                            "filtered": charges[1],
                            "published": charges[2],
                            "bytes": charges[3],
                            "call_bytes": charges[4],
                            "truncated": charges[5],
                            "floor_summaries": charges[6],
                            "commit_seq_reserved": charges[7],
                        },
                        "note": "path: the payload this variant committed with publish_ns and \
                                 commit_seq zero, as copied out of the ring; oracle_path: \
                                 Plan::encode into private memory, zero-padded to the record. \
                                 Compare the two files whole.",
                    }));
                    last_seq = fixed_seq;
                }
                let tail_before = host
                    .session_ring_tail(generation, FIRST_POOL_RING)
                    .ok_or("no mirrored tail")?;

                // Records in a quarter of the ring bound both the window and
                // the unmirrored tail, so at most half the ring is in use.
                let quarter = (options.ring_bytes / 4 / u64::from(record_bytes)).max(1);
                let window = options.window.unwrap_or(8).min(quarter);
                let mirror_every = quarter.min(64);
                let laps = (2 * options.ring_bytes).div_ceil(u64::from(record_bytes));
                let warm = laps + 1024 + options.warmup_extra;
                let count = options.count as u64;

                let shapes = oracle
                    .shapes
                    .iter()
                    .map(|shape| {
                        json!({
                            "pubkey": hex(&shape.pubkey),
                            "owner": hex(&shape.owner),
                            "lamports": shape.lamports,
                            "data_len": shape.data_len,
                            "copied": shape.copied,
                            "cost": shape.cost,
                            "acct_flags": shape.acct_flags,
                            "truncated": shape.truncated,
                        })
                    })
                    .collect::<Vec<_>>();
                let setup = json!({
                    "event": "verified_setup",
                    "record_bytes": record_bytes,
                    "plan": {
                        "selected": oracle.selected,
                        "simple_vote": oracle.simple_vote,
                        "floor": oracle.floor,
                        "stored_accounts": oracle.stored_accounts,
                        "writes": oracle.writes,
                        "writes_truncated": oracle.writes_truncated,
                        "has_body": oracle.has_body,
                        "body_len": oracle.body_len,
                        "data_budget": oracle.data_budget,
                        "data_bytes": oracle.data_bytes,
                        "total": oracle.total,
                        "encoded_len": oracle.encoded_len,
                        "truncated": oracle.truncated,
                        "zero_filled_bytes": oracle.total,
                        "appended_bytes": oracle.encoded_len,
                        "shapes": shapes,
                    },
                    "budgets": {
                        "max_account_bytes": max_account_bytes,
                        "max_record_bytes": max_record_bytes,
                        "max_commit_call_bytes": max_commit_call_bytes,
                        "max_feed_body": oracle.max_body,
                        "ring_record": oracle.ring_record,
                        "call_cap": oracle.call_cap,
                        "plan_max_body": oracle.plan_max_body,
                        "charged_per_call": record_bytes,
                    },
                    "filter": {
                        "sub_version": oracle.filter_sub_version,
                        "full_write_set": oracle.filter_full_write_set,
                        "max_account_bytes": oracle.filter_max_account_bytes,
                        "owner_programs": oracle.filter_owner_programs,
                        "accounts": oracle.filter_accounts,
                        "selected_by": "owner of the stored destination",
                    },
                    "fixture": geometry,
                    "oracle": {
                        "static_checksum": static_sum(&template),
                        "dirty_scratch_identical": oracle.dirty_scratch_identical,
                        "facts": facts,
                    },
                    "anchor": {
                        "seq": anchor_seq,
                        "commit_seq": anchor_commit_seq,
                        "publish_ns": anchor_ns,
                        "equals_oracle_outside_publish_ns_and_commit_seq": true,
                    },
                    "replay": {
                        "seq": replay_seq,
                        "commit_seq": replay_commit_seq,
                        "publish_ns": replay_ns,
                        "equals_oracle_outside_publish_ns_and_commit_seq": true,
                    },
                    "run": {
                        "warm_calls": warm,
                        "timed_calls": count,
                        "window": window,
                        "mirror_every": mirror_every,
                    },
                });
                emit(&setup);
                if let Some(path) = &options.export_body {
                    std::fs::write(path, &oracle.body)
                        .map_err(|error| format!("{path}: {error}"))?;
                    emit(&json!({
                        "event": "exported_body",
                        "path": path,
                        "fixture": options.fixture.name(),
                        "bytes": oracle.body.len(),
                        "note": "the oracle body; publish_ns and commit_seq are zero",
                    }));
                }

                to_producer
                    .send(ToProducer::Run { warm, window })
                    .map_err(|_| "the producer is gone")?;
                if options.pin {
                    pin(options.consumer_cpu)?;
                }
                let report = consume(
                    &mut feed,
                    shared,
                    &template,
                    record_bytes,
                    last_seq,
                    last_commit_seq,
                    replay_ns,
                    warm,
                    count,
                    mirror_every,
                )?;
                let mut setup = setup;
                setup["tail_before"] = json!(tail_before);
                setup["static_sum"] = json!(static_sum(&template));
                Ok((setup, report))
            })();
            if consumed.is_err() {
                shared.abort.0.store(true, Release);
            }
            // Unblocks a producer that is waiting for a command.
            drop(to_producer);
            let produced = producer_thread
                .join()
                .unwrap_or_else(|_| Err("the producer panicked".to_string()));
            (consumed, produced)
        });

        let (consumed, produced) = outcome;
        let (mut produced, (setup, consumed)) = match (produced, consumed) {
            (Ok(produced), Ok(consumed)) => (produced, consumed),
            (Err(producer), Err(consumer)) => {
                return Err(format!("producer: {producer}; consumer: {consumer}"));
            }
            (Err(producer), Ok(_)) => return Err(format!("producer: {producer}")),
            (Ok(_), Err(consumer)) => return Err(format!("consumer: {consumer}")),
        };

        // Nothing more may arrive, and the consumer's tail accounts for
        // every byte.
        thread::sleep(Duration::from_millis(20));
        let extra = !matches!(feed.pool.poll(), Ok(FeedPoll::Empty));
        feed.pool.mirror_tail();
        let tail_after = host
            .session_ring_tail(generation, FIRST_POOL_RING)
            .ok_or("no mirrored tail at the end")?;
        let at_end = host.status();
        let ring_dropped = feed.pool.dropped();

        let record_bytes = setup["record_bytes"].as_u64().unwrap_or(0);
        let static_sum = setup["static_sum"].as_u64().unwrap_or(0);
        let tail_before = setup["tail_before"].as_u64().unwrap_or(0);
        let count = options.count as u64;
        let run_records = consumed.records;
        let ring_bytes = tail_after.wrapping_sub(tail_before);
        let pad_bytes = ring_bytes.wrapping_sub(run_records.wrapping_mul(record_bytes));
        let wraps =
            (tail_after / options.ring_bytes).wrapping_sub(tail_before / options.ring_bytes);

        let offered_bytes = count.wrapping_mul(record_bytes);
        let offered_checksum = count.wrapping_mul(static_sum);
        let before = produced.before;
        let after = produced.after;
        let accepted = after.published.wrapping_sub(before.published);
        let dropped = after
            .dropped_ring_full
            .wrapping_sub(before.dropped_ring_full)
            .wrapping_add(after.dropped_no_ring.wrapping_sub(before.dropped_no_ring))
            .wrapping_add(after.stale.wrapping_sub(before.stale));

        let mut failures = Vec::new();
        let mut check = |ok: bool, what: &str| {
            if !ok {
                failures.push(what.to_string());
            }
        };
        check(!extra, "no record after the last expected one");
        check(accepted == count, "the host published every timed call");
        check(dropped == 0, "no ring-full, no-ring or stale drop");
        check(ring_dropped == 0, "the ring's own drop counter is zero");
        check(
            consumed.measured_records == count,
            "the consumer verified every timed record",
        );
        check(
            consumed.measured_bytes == offered_bytes,
            "consumed bytes equal offered bytes",
        );
        check(
            consumed.measured_checksum == offered_checksum,
            "consumed checksum equals the offered checksum",
        );
        check(
            after.bytes.wrapping_sub(before.bytes) == offered_bytes,
            "host byte counter",
        );
        check(
            after.call_bytes.wrapping_sub(before.call_bytes) == offered_bytes,
            "bytes charged to the call caps",
        );
        check(
            after.taps.wrapping_sub(before.taps) == count,
            "one tap per call",
        );
        check(
            after.filtered == before.filtered
                && after.truncated == before.truncated
                && after.floor_summaries == before.floor_summaries,
            "nothing filtered, truncated or floored",
        );
        check(
            after.tx_commit_plan_fallback_calls == before.tx_commit_plan_fallback_calls,
            "no commit call took the plan fallback",
        );
        check(
            consumed.last_seq.wrapping_sub(consumed.first_measured_seq) == count - 1
                && consumed
                    .last_commit_seq
                    .wrapping_sub(consumed.first_measured_commit_seq)
                    == count - 1,
            "ring and commit sequences are consecutive over the timed records",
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
            pad_bytes % 16 == 0 && pad_bytes < (wraps + 1) * record_bytes,
            "ring bytes are the records plus at most one PAD per wrap",
        );

        // Raw samples in call order first, then the exact quantiles.
        if let Some(path) = &options.samples_out {
            let mut bytes = Vec::with_capacity(produced.samples.len() * 4);
            for sample in &produced.samples {
                bytes.extend_from_slice(&sample.to_le_bytes());
            }
            std::fs::write(path, bytes).map_err(|error| format!("{path}: {error}"))?;
        }
        // The windowed schedule needs the samples in call order.
        let window_schedule = window_schedule_for(
            host_mode,
            options,
            &mut produced,
            tap_share_window_ns,
            &mut failures,
        );
        let samples = &mut produced.samples;
        samples.sort_unstable();
        let p50 = rank(samples, 1, 2);
        let p99 = rank(samples, 99, 100);
        let (p50_target, p99_target) = targets(record_bytes as u32);
        let elapsed_ns = produced.timed_end_ns.wrapping_sub(produced.timed_start_ns);
        let per_second = |amount: u64, ns: u64| {
            if ns == 0 {
                0.0
            } else {
                amount as f64 * 1e9 / ns as f64
            }
        };

        let sampler = sampler_json(
            options.sample_seed,
            produced.sampler_seeded,
            produced.sampler_before,
            produced.sampler_after,
            count,
            options.sample_positions_out.as_deref(),
            &mut failures,
        );
        let host_receipt = host_receipt(host_mode, &host, &mut failures);
        let assessments = assessments_json(
            host_mode,
            &host,
            generation,
            (produced.timed_start_ns, produced.timed_end_ns),
            &mut failures,
        );
        let service_threads = service_threads_json();

        mev_host::uninstall();
        host.shutdown();

        let ok = failures.is_empty();
        let result = json!({
            "event": if ok { "result" } else { "error" },
            "ok": ok,
            "failures": failures,
            "label": options.label,
            "variant": R::LABEL,
            "path": R::PATH,
            "stream_at": options.stream_at,
            "fixture": options.fixture.name(),
            "fixture_explicit": options.fixture_explicit,
            "host_mode": host_receipt,
            "window_schedule": window_schedule,
            "service_assessments": assessments,
            "sample_seed": options.sample_seed.map(|seed| format!("{seed:#018x}")),
            "clock_phases": phases_json(&produced.phases),
            "expected_outcome": "one verified record per call",
            "bracket": "t0 = CLOCK_MONOTONIC; gate + this variant's publish_commits for one \
                        commit call of one matching transaction; t1. Pacing, sample storage \
                        and verification are outside. The anchor record is always the \
                        bank's own commit through the unmodified publisher.",
            "setup": setup,
            "counts": {
                "offered": count,
                "accepted": accepted,
                "completed": consumed.measured_records,
                "dropped": dropped,
                "ring_dropped": ring_dropped,
                "offered_bytes": offered_bytes,
                "completed_bytes": consumed.measured_bytes,
                "offered_checksum": offered_checksum,
                "completed_checksum": consumed.measured_checksum,
                "run_records_verified": run_records,
            },
            "ring": {
                "capacity_bytes": options.ring_bytes,
                "tail_before": tail_before,
                "tail_after": tail_after,
                "bytes": ring_bytes,
                "pad_bytes": pad_bytes,
                "wraps": wraps,
                "note": "run phase (warm-up and timed); PAD bytes are the consumer's \
                         mirrored tail advance less the records it verified",
            },
            "sequence": {
                "first_seq": consumed.first_measured_seq,
                "last_seq": consumed.last_seq,
                "first_commit_seq": consumed.first_measured_commit_seq,
                "last_commit_seq": consumed.last_commit_seq,
                "first_publish_ns": consumed.first_publish_ns,
                "last_publish_ns": consumed.last_publish_ns,
                "publish_ns_non_decreasing": true,
            },
            "latency_ns": latency_json(
                samples,
                produced.max_ns,
                produced.sum_ns,
                produced.sample_overflows,
                produced.clock_pair_ns,
            ),
            "section_10": {
                "p50": margin(p50_target, p50),
                "p99": margin(p99_target, p99),
            },
            "sampler": sampler,
            // CLOCK_MONOTONIC around the timed loop, for joining rows of an
            // external /proc observer; nothing is read inside the loop for it.
            "timed_start_ns": produced.timed_start_ns,
            "timed_end_ns": produced.timed_end_ns,
            "throughput": {
                "elapsed_ns": elapsed_ns,
                "records_per_s_paced": per_second(count, elapsed_ns),
                "bytes_per_s_paced": per_second(offered_bytes, elapsed_ns),
                "records_per_s_in_bracket": per_second(count, produced.sum_ns),
                "bytes_per_s_in_bracket": per_second(offered_bytes, produced.sum_ns),
            },
            "host": {
                "timed_delta": totals_delta(&before, &after),
                "session_delta": totals_delta(&at_start.totals, &at_end.totals),
                "direct_zero_wakes_timed": produced
                    .zero_wakes_after
                    .wrapping_sub(produced.zero_wakes_before),
                "tap_ns_per_call": after.tap_ns.wrapping_sub(before.tap_ns) as f64
                    / count as f64,
                "huge_pages": at_end.huge_pages,
                "mlocked": at_end.mlocked,
                "tap_share_ppm": tap_share_ppm,
                "tap_share_window_ns": tap_share_window_ns,
                "tap_share_note": "1,000,000 ppm on both host modes: the tap-share budget \
                                   cannot detach a closed-loop producer; the quota code of \
                                   the host mode runs as wired",
                "consumer_parked": false,
            },
            "threads": {
                "pinned": options.pin,
                "producer_cpu": produced.cpu,
                "consumer_cpu": consumed.cpu,
                "helper_cpu": options.helper_cpu,
                "status_cpu_requested": options.status_cpu,
                "service_threads": service_threads,
                "producer_timed": usage_delta(produced.usage_before, produced.usage_after),
                "consumer_timed": usage_delta(consumed.usage_before, consumed.usage_after),
            },
            "machine": machine_json(),
        });
        Ok(result)
    }

    pub fn main() {
        let args = std::env::args().skip(1).collect::<Vec<_>>();
        let options = match parse(&args) {
            Ok(Some(options)) => options,
            Ok(None) => {
                eprint!("{USAGE}");
                return;
            }
            Err(error) => {
                eprintln!("mev_tx_commit: {error}\n\n{USAGE}");
                std::process::exit(2);
            }
        };
        emit(&json!({
            "event": "start",
            "record_bytes": options.record_bytes,
            "data_len": options.data_len,
            "fixture": options.fixture.name(),
            "count": options.count,
            "ring_bytes": options.ring_bytes,
            "pin": options.pin,
            "producer_cpu": options.producer_cpu,
            "consumer_cpu": options.consumer_cpu,
            "helper_cpu": options.helper_cpu,
            "samples_out": options.samples_out,
            "label": options.label,
            "variant": options.variant,
            "body": options.body,
            "markers": options.markers,
            "stream_at": options.stream_at,
            "unselected": options.unselected,
            "mlock_private": options.mlock_private,
            "sample_seed": options.sample_seed.map(|seed| format!("{seed:#018x}")),
            "sample_positions_out": options.sample_positions_out,
            "fixture_explicit": options.fixture_explicit,
            "window_phase": options.window_phase.map(WindowPhase::name),
            "window_schedule_out": options.window_schedule_out,
            "status_cpu": options.status_cpu,
        }));
        // The route is chosen here, once: each arm is its own compiled run.
        let outcome = match options.variant.as_str() {
            "staged" => run(&AsWired, &options),
            "sampled-mixed" => run(&Sampled, &options),
            "adjacent-windowed" => run(&Windowed, &options),
            "validator-as-wired" => run(&ValidatorAsWired, &options),
            _ => run_control(&options),
        };
        match outcome {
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
