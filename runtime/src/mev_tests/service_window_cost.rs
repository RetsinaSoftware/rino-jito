//! The real all-miss cost of the service-window route against the 2%
//! tap-share allowance: one opt-in, physically
//! timed test, parameterized from the environment, never part of the
//! ordinary test run (it is `#[ignore]`d, and its body runs only in a child
//! process started with `--include-ignored`).
//!
//! # Workload
//!
//! A real bank executes `TXS` system transfers once, before anything is
//! timed; nothing is committed. Each transfer carries the same 16 extra
//! read-only keys (19 message keys, two stored accounts owned by System).
//! Keys are fixed (seeded payers, constant destinations and extra keys), so
//! every fresh process runs the same transactions. The subscription is one
//! owner program and one account none of them touches, so the filter has
//! its union and every call is a miss: one commit call of `TXS`
//! transactions per call, `CALLS` calls.
//!
//! # Modes (the host's tap modes; `MEV_WINDOW_COST_MODE`)
//!
//! - `native`: `tx_bench::publish_commits_windowed` (`TX_TAP_WINDOWED`), the
//!   candidate as measured. No per-call receipt and no clock read in the
//!   call loop beyond pacing (none at `PACE_NS=0`); the call classes are
//!   reconstructed from the publisher's cold transition log and checkpoints.
//!   The verdict mode.
//! - `logged`: `TX_TAP_WINDOWED_LOGGED`, the candidate's own clocks plus the
//!   per-call `TxWindowCharge` receipt, taken after each call; an outer
//!   `CLOCK_MONOTONIC` bracket around each call.
//! - `reference`: `TX_TAP_WINDOWED_REFERENCE`, every call's prefix timed at
//!   the candidate's start and decision points and returned as
//!   `true_prefix_ns`, never fed to the estimator; the same receipts and
//!   outer bracket.
//!
//! # Arms (`MEV_WINDOW_COST_ARM`)
//!
//! - `calibrate`: no verdict; per-call statistics and, as guidance only,
//!   the counts the other arms would need (nothing reads them at run time).
//! - `over`: the declared count is expected to charge more than 2% of the
//!   measured length of the epoch's window and the four before it (design
//!   26.5.2; those hold the warm-up at most). In the first epoch E, sampled,
//!   that is a suspicion and nothing more: no crossing, no detach. The same
//!   count runs again in E + 2, the first epoch timed exactly (design
//!   26.5.3), and there the service assesses a first crossing of the
//!   generation and the runner receives a `Budget` detach.
//! - `under`: expected to charge less: no suspicion and no crossing, still
//!   attached after the epoch and the next one close with the publisher idle.
//!   A sampled epoch never crosses, so the suspicion is what this arm (and
//!   `calibrate` and `delayed`) can fail on. Every arm also fails unless E
//!   was judged, as a sampled epoch, with no suspicion before it.
//! - `delayed`: the close of the run's epoch is physically delayed on
//!   `mevStatus` (`Host::set_service_close_delay_for_tests`, armed for one
//!   close right after the epoch starts); the spend of the five windows is
//!   expected to exceed the nominal 100 ms but not 2% of their measured
//!   length: no suspicion, no crossing, no detach.
//!
//! The nominal allowance is five times that of the single-window budget
//! before design 26.5.2, so counts declared for that one do not carry over:
//! calibrate again.
//!
//! The counts are fixed in advance by the caller; nothing in the run
//! depends on a ledger reading.
//!
//! # Sequence
//!
//! Execute, start the windowed host (`Feed::start_windowed`, 1 s window,
//! 20,000 ppm, `mevStatus` on `STATUS_CPU`; the feed makes the one
//! reservation of each log: the host's assessment log before the attach and
//! this thread's transition log, 4096 entries each), pin the calling
//! thread, seed the sampler, calibrate the clock pair on the pinned thread,
//! warm up (`WARM` calls of the same mode, far below the allowance), then
//! wait for a new epoch E, reading only `Host::service_epoch` (a cold read
//! under the service registry's lock) every ~100 us with a sleep between
//! reads (no tap, no quota). The delayed arm arms its delay here. The
//! runner's pool and events rings are emptied, then the `CALLS` calls run,
//! back to back or paced, and the rings are drained again right after. The
//! publisher is idle afterwards while the main thread waits for the
//! service's assessments of E and E + 1, beating the runner's heartbeat. The
//! over arm then runs its `CALLS` again in E + 2 and waits for that epoch's
//! assessment.
//!
//! # Checks beyond the arm's verdict
//!
//! - Peak against the host's tap time: when every call is governed by E
//!   (replayed from the transition log; with receipts, every receipt in
//!   E) and the loop ended before E closed, E's `peak_ns` must equal the
//!   `tap_ns` delta over the loop, in every mode, native included. The
//!   diagnostic modes also check the receipts' per-event sum against the
//!   last `cumulative` and against the peak.
//! - The over arm's second loop, in E + 2: every call exact, by the log's
//!   exact phase (and by its receipt), no draw taken, and E + 2's `peak_ns`
//!   the `tap_ns` delta over it.
//! - Over the loop: `taps` equals `CALLS`, `filtered` `CALLS * TXS`;
//!   nothing published, dropped, staled or woken, no `commit_seq`, no ring
//!   item. The warm-up's and the idle's counter deltas are reported apart.
//! - After a crossing, each a separate `CLOCK_MONOTONIC` stamp of this
//!   thread: when `Host::status` first shows the session detached, when a
//!   whole control frame header is waiting (peeked without blocking), and
//!   when the reason was read (the read under a socket timeout of what is
//!   left of the deadline). Without one: when the control stream was found
//!   quiet and when the final attached reading was taken. The service's
//!   own `end_ns` and the moment each assessment was seen are reported
//!   beside them, with the elapsed times between.
//!
//! # Output
//!
//! A new directory per attempt under `MEV_WINDOW_COST_OUT`
//! (`<attempt>-<arm>-<mode>-n<calls>-k<txs>-pid<pid>-t<ns>`), written
//! before any verdict is asserted: `params.json` first, then
//! `transition_log.csv`, `receipts.csv` (diagnostic modes) or
//! `schedule.csv` (native), `warm_receipts.csv`, `confirm_receipts.csv`
//! (over arm, diagnostic modes), and `result.json` with
//! every check, the service's assessments and the host's receipts. Failed
//! checks are listed in `result.json` and then fail the test.
//!
//! # Invocation
//!
//! ```text
//! MEV_WINDOW_COST_MODE=native|logged|reference \
//! MEV_WINDOW_COST_ARM=calibrate|over|under|delayed \
//! MEV_WINDOW_COST_ATTEMPT=tuning|scored \
//! MEV_WINDOW_COST_CALLS=2000 MEV_WINDOW_COST_TXS=8 \
//! MEV_WINDOW_COST_SEED=0xD1B54A32D192ED03 MEV_WINDOW_COST_PACE_NS=0 \
//! MEV_WINDOW_COST_OUT=/path/to/evidence \
//! [MEV_WINDOW_COST_CPU=6] [MEV_WINDOW_COST_STATUS_CPU=8] \
//! [MEV_WINDOW_COST_WARM=256] [MEV_WINDOW_COST_DELAY_MS=300] \
//! [MEV_WINDOW_COST_LABEL=text] \
//! cargo test --release -p solana-runtime --lib -- \
//!   --include-ignored --exact \
//!   mev_tests::service_window_cost::real_all_miss_window_cost \
//!   --nocapture --test-threads=1
//! ```

use {
    super::*,
    crate::{mev::tx_bench, transaction_batch::TransactionBatch},
    mev_api::control::DetachReason,
    serde_json::{Value, json},
    solana_instruction::AccountMeta,
    solana_keypair::keypair_from_seed,
    solana_runtime_transaction::runtime_transaction::RuntimeTransaction,
    solana_svm::{
        transaction_error_metrics::TransactionErrorMetrics,
        transaction_processing_result::{
            TransactionProcessingResult, TransactionProcessingResultExtensions,
        },
        transaction_processor::TransactionProcessingConfig,
    },
    solana_system_interface::instruction as system_instruction,
    solana_transaction::sanitized::SanitizedTransaction,
    std::{fmt::Write as _, path::PathBuf},
};

/// The sampler's schedule replayed from its log, as the benchmark does.
#[path = "../../benches/mev_tx_commit/replay.rs"]
mod replay;

use replay::Transition;

type Tx = RuntimeTransaction<SanitizedTransaction>;

const VAR: &str = "MEV_WINDOW_COST_";
/// The host's defaults, set explicitly: a one-second service window and a
/// 2% share.
const WINDOW_NS: u64 = 1_000_000_000;
const PPM: u64 = 20_000;
/// 2% of five nominal windows, which are judged together.
const NOMINAL_ALLOWANCE_NS: u64 = 5 * WINDOW_NS / 1_000_000 * PPM;
/// Extra read-only keys per transfer: 19 message keys in all.
const EXTRA_KEYS: usize = 16;
const MESSAGE_KEYS: usize = 3 + EXTRA_KEYS;
/// The calling thread's transition log and the host's assessment log: the
/// one reservation each that `Feed::start_windowed` makes (the assessment
/// log before the attach, the transition log once the gate is open, both
/// before any measured call).
const LOG_CAP: usize = super::TX_WINDOW_LOG;
const ASSESSMENT_CAP: usize = super::SERVICE_ASSESSMENT_LOG;
/// Back-to-back clock pairs of the calibration.
const CLOCK_PAIRS: usize = 100_001;
/// Waiting longer than this for the service is a failure of the attempt.
const SERVICE_DEADLINE: Duration = Duration::from_secs(10);
/// An owner program and an account no transfer touches.
const MISS_OWNER: [u8; 32] = [0x0F; 32];
const MISS_ACCOUNT: [u8; 32] = [0xF0; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Native,
    Logged,
    Reference,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arm {
    Calibrate,
    Over,
    Under,
    Delayed,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Logged => "logged",
            Self::Reference => "reference",
        }
    }
}

impl Arm {
    fn name(self) -> &'static str {
        match self {
            Self::Calibrate => "calibrate",
            Self::Over => "over",
            Self::Under => "under",
            Self::Delayed => "delayed",
        }
    }
}

/// The attempt's declared parameters, all from the environment.
#[derive(Clone, Debug)]
struct Params {
    mode: Mode,
    arm: Arm,
    /// `tuning` or `scored`.
    attempt: String,
    calls: usize,
    txs: usize,
    seed: u64,
    pace_ns: u64,
    warm: usize,
    cpu: usize,
    status_cpu: Option<usize>,
    delay_ms: u64,
    out: PathBuf,
    label: String,
}

fn var(name: &str) -> Option<String> {
    std::env::var(format!("{VAR}{name}")).ok()
}

fn required(name: &str) -> String {
    var(name).unwrap_or_else(|| {
        panic!("{VAR}{name} is required (see the module docs of mev_tests::service_window_cost)")
    })
}

fn number(name: &str, value: &str) -> u64 {
    let parsed = match value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(&hex.replace('_', ""), 16),
        None => value.replace('_', "").parse::<u64>(),
    };
    parsed.unwrap_or_else(|_| panic!("{VAR}{name}: not a u64: {value}"))
}

impl Params {
    fn from_env() -> Self {
        let mode = match required("MODE").as_str() {
            "native" => Mode::Native,
            "logged" => Mode::Logged,
            "reference" => Mode::Reference,
            other => panic!("{VAR}MODE: {other} is not native, logged or reference"),
        };
        let arm = match required("ARM").as_str() {
            "calibrate" => Arm::Calibrate,
            "over" => Arm::Over,
            "under" => Arm::Under,
            "delayed" => Arm::Delayed,
            other => panic!("{VAR}ARM: {other} is not calibrate, over, under or delayed"),
        };
        let attempt = required("ATTEMPT");
        assert!(
            attempt == "tuning" || attempt == "scored",
            "{VAR}ATTEMPT: {attempt} is not tuning or scored"
        );
        let calls = number("CALLS", &required("CALLS")) as usize;
        let txs = number("TXS", &required("TXS")) as usize;
        assert!((1..=1_000_000).contains(&calls), "{VAR}CALLS: 1..=1000000");
        assert!((1..=64).contains(&txs), "{VAR}TXS: 1..=64");
        let delay_ms = var("DELAY_MS").map_or(300, |value| number("DELAY_MS", &value));
        assert!(
            arm != Arm::Delayed || (1..1_000).contains(&delay_ms),
            "{VAR}DELAY_MS: 1..1000"
        );
        Self {
            mode,
            arm,
            attempt,
            calls,
            txs,
            seed: number("SEED", &required("SEED")),
            pace_ns: number("PACE_NS", &required("PACE_NS")),
            warm: var("WARM").map_or(256, |value| number("WARM", &value) as usize),
            cpu: var("CPU").map_or(6, |value| number("CPU", &value) as usize),
            status_cpu: var("STATUS_CPU").map(|value| number("STATUS_CPU", &value) as usize),
            delay_ms,
            out: PathBuf::from(required("OUT")),
            label: var("LABEL").unwrap_or_default(),
        }
    }

    fn json(&self) -> Value {
        json!({
            "mode": self.mode.name(),
            "arm": self.arm.name(),
            "attempt": self.attempt,
            "calls": self.calls,
            "txs_per_call": self.txs,
            "message_keys_per_tx": MESSAGE_KEYS,
            "seed": format!("{:#018x}", self.seed),
            "pace_ns": self.pace_ns,
            "warm_calls": self.warm,
            "cpu": self.cpu,
            "status_cpu": self.status_cpu,
            "delay_ms": (self.arm == Arm::Delayed).then_some(self.delay_ms),
            "window_ns": WINDOW_NS,
            "ppm": PPM,
            "nominal_allowance_ns": NOMINAL_ALLOWANCE_NS,
            "label": self.label,
        })
    }
}

/// Runs `body` in a child process that runs only the ignored test `name`
/// (as [`isolated`], with `--include-ignored`); in the parent, checks that
/// the child succeeded.
fn isolated_opt_in(name: &str, body: impl FnOnce()) {
    match std::env::var(super::CHILD) {
        Ok(child) if child == name => body(),
        Ok(_) => {}
        Err(_) => {
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--include-ignored",
                    "--exact",
                    &format!("mev_tests::{name}"),
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(super::CHILD, name)
                .status()
                .unwrap();
            assert!(status.success(), "{name} failed in its child: {status}");
        }
    }
}

/// `CLOCK_MONOTONIC` in nanoseconds: the clock of the host's stamps and of
/// its service epochs.
#[inline(always)]
fn now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) };
    (ts.tv_sec as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(ts.tv_nsec as u64)
}

fn pin(cpu: usize) {
    assert!(cpu < libc::CPU_SETSIZE as usize, "cpu {cpu} out of range");
    // SAFETY: an all-zero `cpu_set_t` is a valid empty set; `cpu` is within
    // it; 0 names the calling thread.
    let rc = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw const set)
    };
    assert_eq!(rc, 0, "sched_setaffinity({cpu})");
}

fn current_cpu() -> i64 {
    // SAFETY: no preconditions.
    i64::from(unsafe { libc::sched_getcpu() })
}

fn file_text(path: &str) -> Value {
    std::fs::read_to_string(path)
        .map(|text| json!(text.trim()))
        .unwrap_or(Value::Null)
}

/// The host's service threads as the kernel sees them: name, tid, the CPU
/// each last ran on, allowed CPUs, context switches.
fn service_threads() -> Value {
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
        // Field 39 of stat, `processor`: the 37th after the command's `)`.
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

/// The workload's transfers: `txs` seeded payers, constant destinations,
/// the same 16 extra read-only keys on each.
fn workload(bank: &Bank, txs: usize) -> Vec<Transaction> {
    let blockhash = bank.last_blockhash();
    let system = solana_system_interface::program::id();
    let extra = (0..EXTRA_KEYS)
        .map(|i| Pubkey::new_from_array([0xA0 + i as u8; 32]))
        .collect::<Vec<_>>();
    (0..txs)
        .map(|i| {
            let payer = keypair_from_seed(&[0x40 + i as u8; 32]).unwrap();
            bank.store_account(
                &payer.pubkey(),
                &AccountSharedData::new(10 * LAMPORTS_PER_SOL, 0, &system),
            );
            let mut destination = [0xD0u8; 32];
            destination[0] = i as u8;
            let mut ix = system_instruction::transfer(
                &payer.pubkey(),
                &Pubkey::new_from_array(destination),
                LAMPORTS_PER_SOL,
            );
            ix.accounts.extend(
                extra
                    .iter()
                    .map(|key| AccountMeta::new_readonly(*key, false)),
            );
            Transaction::new_signed_with_payer(&[ix], Some(&payer.pubkey()), &[&payer], blockhash)
        })
        .collect()
}

/// Loads and executes the batch, committing nothing.
fn execute(bank: &Bank, batch: &TransactionBatch<'_, '_, Tx>) -> Vec<TransactionProcessingResult> {
    bank.load_and_execute_transactions(
        batch,
        bank.max_processing_age(),
        &mut ExecuteTimings::default(),
        &mut TransactionErrorMetrics::default(),
        TransactionProcessingConfig {
            account_overrides: None,
            log_messages_bytes_limit: None,
            limit_to_load_programs: false,
            recording_config: ExecutionRecordingConfig::new_single_setting(false),
            drop_on_failure: false,
            all_or_nothing: false,
            strict_nonce_size_check: false,
            drop_noop_transactions: false,
            drop_bail_out_transactions: false,
        },
    )
    .processing_results
}

/// One diagnostic receipt (`TxWindowCharge`), copied.
#[derive(Clone, Copy, Debug)]
struct Charge {
    generation: u64,
    entry_epoch: u64,
    receipt_epoch: u64,
    ordinal: u64,
    weight: u8,
    selected: bool,
    prefix_ns: u64,
    suffix_ns: u64,
    true_prefix_ns: Option<u64>,
    cumulative: u64,
}

fn take_charge() -> Option<Charge> {
    mev_host::Publisher::take_tx_window_charge().map(|charge| Charge {
        generation: charge.generation,
        entry_epoch: charge.entry_epoch,
        receipt_epoch: charge.receipt_epoch,
        ordinal: charge.ordinal,
        weight: charge.weight,
        selected: charge.selected,
        prefix_ns: charge.prefix_ns,
        suffix_ns: charge.suffix_ns,
        true_prefix_ns: charge.true_prefix_ns,
        cumulative: charge.cumulative,
    })
}

/// One call of a diagnostic loop: the outer bracket's offsets from the
/// loop's start, and the receipt taken after `t1`.
#[derive(Clone, Copy, Debug, Default)]
struct CallRecord {
    t0: u64,
    t1: u64,
    charge: Option<Charge>,
}

/// `calls` calls of `call`, back to back or every `pace_ns` from the start
/// (a spin before the call, outside any bracket). A diagnostic loop
/// brackets each call and takes its receipt into the preallocated
/// `records`; a native loop reads no clock but for pacing. Returns the
/// loop's start and end.
fn run_loop<F: Fn()>(
    call: F,
    diagnostic: bool,
    calls: usize,
    pace_ns: u64,
    records: &mut [CallRecord],
) -> (u64, u64) {
    let start = now_ns();
    for index in 0..calls {
        if pace_ns > 0 {
            let due = start.wrapping_add((index as u64).wrapping_mul(pace_ns));
            while now_ns() < due {
                std::hint::spin_loop();
            }
        }
        if diagnostic {
            let t0 = now_ns();
            call();
            let t1 = now_ns();
            let charge = take_charge();
            if let Some(record) = records.get_mut(index) {
                *record = CallRecord {
                    t0: t0.wrapping_sub(start),
                    t1: t1.wrapping_sub(start),
                    charge,
                };
            }
        } else {
            call();
        }
    }
    (start, now_ns())
}

/// The publisher's windowed checkpoint, the log's length and overflow.
#[derive(Clone, Copy, Debug)]
struct WindowRead {
    seed: Option<u64>,
    explicit: bool,
    attached: u64,
    epoch: u64,
    exact_phase: bool,
    epoch_first_ordinal: u64,
    exact_used: u8,
    draws: u64,
    position: Option<u8>,
    block_first_ordinal: u64,
    log_len: usize,
    log_overflow: u64,
}

impl WindowRead {
    fn read() -> Self {
        mev_host::with_publisher(|publisher| {
            let checkpoint = publisher.tx_window_checkpoint();
            Self {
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
                log_len: publisher.tx_window_log().len(),
                log_overflow: publisher.tx_window_log_overflow(),
            }
        })
        .unwrap()
    }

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
            "log_len": self.log_len,
            "log_overflow": self.log_overflow,
        })
    }
}

/// What a call was charged as, by the replay of the log.
use replay::CallKind as Class;

impl Class {
    fn name(self) -> &'static str {
        match self {
            Self::Unsampled => "unsampled",
            Self::Exact => "exact",
            Self::Weighted => "weighted",
        }
    }

    /// The weight a receipt of this class carries.
    fn weight(self) -> u8 {
        match self {
            Self::Unsampled => 0,
            Self::Exact => 1,
            Self::Weighted => 64,
        }
    }
}

/// The class and governing epoch of each ordinal in `first..first + n`,
/// from the transition log (see [`replay`]). `None` for an ordinal no logged
/// transition governs.
fn classes_of(seed: u64, log: &[Transition], first: u64, n: usize) -> Vec<Option<(u64, Class)>> {
    (0..n as u64)
        .map(|index| {
            let ordinal = first + index;
            log.iter()
                .rev()
                .find(|entry| entry.attached_at <= ordinal)
                .map(|entry| (entry.epoch, entry.kind(seed, ordinal).0))
        })
        .collect()
}

fn write_log(dir: &std::path::Path, log: &[Transition]) {
    let mut text = String::from("epoch,attached_at,draws_at,exact\n");
    for entry in log {
        let _ = writeln!(
            text,
            "{},{},{},{}",
            entry.epoch,
            entry.attached_at,
            entry.draws_at,
            u8::from(entry.exact)
        );
    }
    write(dir, "transition_log.csv", text.as_bytes());
}

/// One service assessment, copied.
#[derive(Clone, Copy, Debug)]
struct Assessed {
    generation: u64,
    epoch: u64,
    start_ns: u64,
    end_ns: u64,
    length_ns: u64,
    ppm: u64,
    peak_ns: u64,
    /// Timed exactly: only such an epoch can cross.
    exact: bool,
    /// Over the limit by the estimate: what a sampled epoch can be.
    suspected: bool,
    crossed: bool,
    first_crossing: bool,
    /// The five windows `suspected` and `crossed` are decided by.
    judged_cell: usize,
    judged_spend_ns: u128,
    judged_length_ns: u128,
    judged_share_ppm: u64,
    /// Of the epoch's own window alone.
    share_ppm: u64,
    released: bool,
    ledger: u64,
    detach_posted: bool,
}

/// `value` as a JSON number, or as a decimal string if it exceeds a `u64`,
/// which `serde_json` refuses as a number.
fn wide(value: u128) -> Value {
    u64::try_from(value).map_or_else(|_| Value::from(value.to_string()), Value::from)
}

/// [`wide`] for a difference: a number if it fits an `i64`.
fn wide_signed(value: i128) -> Value {
    i64::try_from(value).map_or_else(|_| Value::from(value.to_string()), Value::from)
}

/// Both keep every value: as a number to the bounds, as a string beyond.
#[test]
fn wide_figures_are_never_cut() {
    assert_eq!(wide(u128::from(u64::MAX)), json!(u64::MAX));
    let over = u128::from(u64::MAX) + 1;
    assert_eq!(wide(over), json!("18446744073709551616"));
    for bound in [i64::MIN, i64::MAX] {
        assert_eq!(wide_signed(i128::from(bound)), json!(bound));
    }
    assert_eq!(
        wide_signed(i128::from(i64::MAX) + 1),
        json!("9223372036854775808")
    );
    assert_eq!(
        wide_signed(i128::from(i64::MIN) - 1),
        json!("-9223372036854775809")
    );
}

impl Assessed {
    /// The limit's share of this one epoch's own length: an observation, as
    /// in output from before the five windows. It decides nothing.
    fn allowance_ns(&self) -> u128 {
        u128::from(self.ppm) * u128::from(self.length_ns) / 1_000_000
    }

    /// The spend the five windows allow: the allowance used for the decision.
    fn judged_allowance_ns(&self) -> u128 {
        u128::from(self.ppm).saturating_mul(self.judged_length_ns) / 1_000_000
    }

    fn json(&self) -> Value {
        json!({
            "generation": self.generation,
            "epoch": self.epoch,
            "start_ns": self.start_ns,
            "end_ns": self.end_ns,
            "length_ns": self.length_ns,
            "ppm": self.ppm,
            "peak_ns": self.peak_ns,
            // Of this epoch alone; the decision is by the judged figures.
            "allowance_ns": wide(self.allowance_ns()),
            "judged_cell": self.judged_cell,
            "judged_spend_ns": wide(self.judged_spend_ns),
            "judged_length_ns": wide(self.judged_length_ns),
            "judged_allowance_ns": wide(self.judged_allowance_ns()),
            "judged_share_ppm": self.judged_share_ppm,
            "exact": self.exact,
            "suspected": self.suspected,
            "crossed": self.crossed,
            "first_crossing": self.first_crossing,
            "share_ppm": self.share_ppm,
            "released": self.released,
            "ledger": self.ledger,
            "detach_posted": self.detach_posted,
        })
    }
}

fn assessments(host: &Host) -> Vec<Assessed> {
    host.service_assessments()
        .iter()
        .map(|a| Assessed {
            generation: a.generation,
            epoch: a.epoch,
            start_ns: a.start_ns,
            end_ns: a.end_ns,
            length_ns: a.length_ns,
            ppm: a.ppm,
            peak_ns: a.peak_ns,
            exact: a.exact,
            suspected: a.suspected,
            crossed: a.crossed,
            first_crossing: a.first_crossing,
            judged_cell: a.judged_cell,
            judged_spend_ns: a.judged_spend_ns,
            judged_length_ns: a.judged_length_ns,
            judged_share_ppm: a.judged_share_ppm,
            share_ppm: a.share_ppm,
            released: a.released,
            ledger: a.ledger,
            detach_posted: a.detach_posted,
        })
        .collect()
}

/// Waits, beating the runner's heartbeat, until the service has assessed
/// `epoch` for `generation`; `None` after [`SERVICE_DEADLINE`].
fn wait_assessment(feed: &mut Feed, generation: u64, epoch: u64) -> Option<(Assessed, u64)> {
    let deadline = Instant::now() + SERVICE_DEADLINE;
    loop {
        if let Some(found) = assessments(&feed.host)
            .into_iter()
            .find(|a| a.generation == generation && a.epoch == epoch)
        {
            return Some((found, now_ns()));
        }
        if Instant::now() >= deadline {
            return None;
        }
        feed.runner.beat();
        thread::sleep(Duration::from_millis(1));
    }
}

/// The fresh-epoch poll's sleep between reads of `Host::service_epoch`, a
/// cold read under the service registry's lock.
const FRESH_EPOCH_POLL: Duration = Duration::from_micros(100);

/// Waits, beating the heartbeat and reading only `Host::service_epoch`
/// every [`FRESH_EPOCH_POLL`], for an epoch after the current one; returns
/// as soon as it sees it: `(from, epoch, start_ns, waited)`.
fn wait_fresh_epoch(feed: &mut Feed) -> Option<(u64, u64, u64, u64)> {
    let start = now_ns();
    let (from, _) = feed.host.service_epoch();
    let deadline = Instant::now() + SERVICE_DEADLINE;
    loop {
        let (epoch, start_ns) = feed.host.service_epoch();
        if epoch != from {
            return Some((from, epoch, start_ns, now_ns().wrapping_sub(start)));
        }
        if Instant::now() >= deadline {
            return None;
        }
        feed.runner.beat();
        thread::sleep(FRESH_EPOCH_POLL);
    }
}

/// Back-to-back `CLOCK_MONOTONIC` pairs on the pinned calling thread: the
/// cost of one stamp of the mechanism the candidate and the reference use.
fn clock_calibration() -> Value {
    let mut pairs = vec![0u64; CLOCK_PAIRS];
    for pair in pairs.iter_mut() {
        let t0 = now_ns();
        let t1 = now_ns();
        *pair = t1.wrapping_sub(t0);
    }
    let sum: u64 = pairs.iter().sum();
    pairs.sort_unstable();
    json!({
        "pairs": CLOCK_PAIRS,
        "min": pairs[0],
        "p50": pairs[pairs.len() / 2],
        "p99": pairs[pairs.len() * 99 / 100],
        "max": pairs[pairs.len() - 1],
        "mean": sum as f64 / CLOCK_PAIRS as f64,
        "cpu": current_cpu(),
        "clock": "clock_gettime(CLOCK_MONOTONIC) twice, back to back",
    })
}

fn csv_charge(out: &mut String, index: usize, record: &CallRecord, class: Option<Class>) {
    let replayed = class.map_or("", Class::name);
    match record.charge {
        Some(c) => {
            let _ = writeln!(
                out,
                "{index},{},{},1,{},{},{},{},{},{},{},{},{},{},{},{},{replayed}",
                record.t0,
                record.t1,
                c.ordinal,
                c.generation,
                c.entry_epoch,
                c.receipt_epoch,
                c.weight,
                Class::from_weight(c.weight).map_or("?", Class::name),
                c.selected,
                c.prefix_ns,
                c.prefix_ns.saturating_mul(u64::from(c.weight)),
                c.suffix_ns,
                c.true_prefix_ns.map_or(String::new(), |ns| ns.to_string()),
                c.cumulative,
            );
        }
        None => {
            let _ = writeln!(
                out,
                "{index},{},{},0,,,,,,,,,,,,,{replayed}",
                record.t0, record.t1
            );
        }
    }
}

const RECEIPT_HEADER: &str = "index,t0_offset_ns,t1_offset_ns,has_receipt,ordinal,generation,\
                              entry_epoch,receipt_epoch,weight,class,selected,prefix_ns,\
                              weighted_prefix_ns,suffix_ns,true_prefix_ns,cumulative,\
                              replayed_class";

impl Class {
    fn from_weight(weight: u8) -> Option<Self> {
        match weight {
            0 => Some(Self::Unsampled),
            1 => Some(Self::Exact),
            64 => Some(Self::Weighted),
            _ => None,
        }
    }
}

fn write(dir: &std::path::Path, name: &str, bytes: &[u8]) {
    std::fs::write(dir.join(name), bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
}

/// Per-call charge statistics of a diagnostic loop.
fn charge_stats(records: &[CallRecord]) -> Value {
    let charges = records.iter().filter_map(|r| r.charge).collect::<Vec<_>>();
    let by = |class: Class| {
        let prefixes = charges
            .iter()
            .filter(|c| c.weight == class.weight())
            .map(|c| c.prefix_ns)
            .collect::<Vec<_>>();
        let sum: u64 = prefixes.iter().sum();
        json!({
            "calls": prefixes.len(),
            "raw_prefix_sum_ns": sum,
            "weighted_sum_ns": sum.saturating_mul(u64::from(class.weight())),
            "max_raw_prefix_ns": prefixes.iter().max(),
        })
    };
    let true_prefixes = charges
        .iter()
        .filter_map(|c| c.true_prefix_ns)
        .collect::<Vec<_>>();
    let true_sum: u64 = true_prefixes.iter().sum();
    let charged: u64 = charges
        .iter()
        .map(|c| c.prefix_ns.saturating_mul(u64::from(c.weight)) + c.suffix_ns)
        .sum();
    let bracket: u64 = records.iter().map(|r| r.t1.wrapping_sub(r.t0)).sum();
    let n = charges.len().max(1) as f64;
    json!({
        "receipts": charges.len(),
        "exact": by(Class::Exact),
        "weighted": by(Class::Weighted),
        "unsampled": by(Class::Unsampled),
        "suffix_sum_ns": charges.iter().map(|c| c.suffix_ns).sum::<u64>(),
        "charged_sum_ns": charged,
        "charged_mean_per_call_ns": charged as f64 / n,
        "true_prefix_calls": true_prefixes.len(),
        "true_prefix_sum_ns": (!true_prefixes.is_empty()).then_some(true_sum),
        "true_prefix_mean_ns": (!true_prefixes.is_empty())
            .then(|| true_sum as f64 / true_prefixes.len() as f64),
        "outer_bracket_sum_ns": bracket,
        "outer_bracket_mean_ns": bracket as f64 / records.len().max(1) as f64,
        "note": "the outer bracket includes one clock pair and, in reference mode, the \
                 reference stamps; it is reported, never used as the true cost",
    })
}

/// Counters that must not move over the all-miss loop.
const STILL: [&str; 12] = [
    "published",
    "bytes",
    "call_bytes",
    "truncated",
    "floor_summaries",
    "dropped_ring_full",
    "dropped_no_ring",
    "post_offer_cancelled",
    "post_offer_failed",
    "stale",
    "wakes",
    "wakes_deferred",
];

/// The host's counters from `from` to `to`, wrapping (never a panic after
/// the loop): the [`STILL`] set plus the taps, filters, tap time, deferred
/// wakes served and the detaches by reason.
fn counter_deltas(from: &mev_host::FeedTotals, to: &mev_host::FeedTotals) -> Value {
    let d = |a: u64, b: u64| b.wrapping_sub(a);
    json!({
        "published": d(from.published, to.published),
        "bytes": d(from.bytes, to.bytes),
        "call_bytes": d(from.call_bytes, to.call_bytes),
        "truncated": d(from.truncated, to.truncated),
        "floor_summaries": d(from.floor_summaries, to.floor_summaries),
        "dropped_ring_full": d(from.dropped_ring_full, to.dropped_ring_full),
        "dropped_no_ring": d(from.dropped_no_ring, to.dropped_no_ring),
        "post_offer_cancelled": d(from.post_offer_cancelled, to.post_offer_cancelled),
        "post_offer_failed": d(from.post_offer_failed, to.post_offer_failed),
        "stale": d(from.stale, to.stale),
        "wakes": d(from.wakes, to.wakes),
        "wakes_deferred": d(from.wakes_deferred, to.wakes_deferred),
        "deferred_wakes_served": d(from.deferred_wakes_served, to.deferred_wakes_served),
        "taps": d(from.taps, to.taps),
        "filtered": d(from.filtered, to.filtered),
        "tap_ns": d(from.tap_ns, to.tap_ns),
        "detaches": from
            .detaches
            .iter()
            .zip(to.detaches.iter())
            .map(|(a, b)| d(*a, *b))
            .collect::<Vec<_>>(),
    })
}

/// Drains the runner's pool rings and events ring: `(pool items, event
/// items)`. Cold, outside every timed span.
fn ring_items(feed: &mut Feed) -> (usize, usize) {
    let mut pools = 0usize;
    for ring in feed.pools.iter_mut() {
        pools += drain(ring).len();
    }
    (pools, drain(&mut feed.events).len())
}

/// Whether a whole control frame header (8 bytes) is waiting on the
/// runner's control stream, peeked without blocking or consuming it.
fn control_header_ready(runner: &Runner) -> bool {
    use std::os::fd::AsRawFd as _;
    let mut header = [0u8; 8];
    matches!(
        nix::sys::socket::recv(
            runner.stream.as_raw_fd(),
            &mut header,
            nix::sys::socket::MsgFlags::MSG_PEEK | nix::sys::socket::MsgFlags::MSG_DONTWAIT,
        ),
        Ok(8)
    )
}

/// When the loop's calls are known to be wholly in the run's epoch E, so
/// that E's peak and the loop's `tap_ns` cover the same calls.
#[derive(Clone, Copy)]
struct SingleEpoch {
    /// Every call is governed by a logged transition, and all by E.
    replayed_in_epoch: bool,
    /// The loop's last stamp precedes the service's close of E.
    loop_ended_before_close: Option<bool>,
    /// Diagnostic modes: every receipt was charged in E.
    receipts_in_epoch: Option<bool>,
}

impl SingleEpoch {
    fn holds(&self) -> bool {
        self.replayed_in_epoch
            && self.loop_ended_before_close == Some(true)
            && self.receipts_in_epoch != Some(false)
    }

    fn json(&self) -> Value {
        json!({
            "holds": self.holds(),
            "replayed_in_epoch": self.replayed_in_epoch,
            "loop_ended_before_close": self.loop_ended_before_close,
            "receipts_in_epoch": self.receipts_in_epoch,
        })
    }
}

/// The replay's rules, and what it refuses.
mod replay_tests {
    use super::replay::{CallKind, Transition, check_log};

    const SEED: u64 = 0xD1B5_4A32_D192_ED03;

    fn at(epoch: u64, attached_at: u64, draws_at: u64, exact: bool) -> Transition {
        Transition {
            epoch,
            attached_at,
            draws_at,
            exact,
        }
    }

    /// A check as the sampler logs it: 1,000 calls in each epoch, suspected
    /// at the close of epoch 2, exact in 4 to 8, and one exact entry into 9
    /// before it is sampled again.
    fn checked() -> Vec<Transition> {
        vec![
            at(2, 0, 0, false),
            at(3, 1_000, 15, false),
            at(4, 2_000, 30, true),
            at(5, 3_000, 30, true),
            at(6, 4_000, 30, true),
            at(7, 5_000, 30, true),
            at(8, 6_000, 30, true),
            at(9, 7_000, 30, true),
            at(9, 7_001, 30, false),
            at(10, 8_000, 45, false),
        ]
    }

    #[test]
    fn an_exact_epoch_replays_where_the_log_shows_the_mode_change() {
        let log = checked();
        assert_eq!(check_log(&log), Vec::<String>::new());
        // Every call of an exact phase is exact, with no draw.
        for ordinal in 2_000..3_000 {
            assert_eq!(log[2].kind(SEED, ordinal), (CallKind::Exact, None));
        }
        assert_eq!(log[2].state_after(SEED, 0), (0, 30, None));
        assert_eq!(log[2].state_after(SEED, 1_000), (1, 30, None));
        // Sampling resumes with a fresh exact span and the next draw.
        assert_eq!(log[8].kind(SEED, 7_064), (CallKind::Exact, None));
        let (_, block) = log[8].kind(SEED, 7_065);
        assert_eq!(block.map(|block| block.draw), Some(30));
        // A successor sampled in the epoch its predecessor was checked in.
        let replaced = [at(4, 0, 0, true), at(4, 100, 0, false)];
        assert_eq!(check_log(&replaced), Vec::<String>::new());
    }

    /// The same calls without the mark are judged as sampled ones, and fail.
    #[test]
    fn an_exact_epoch_without_its_mark_is_refused() {
        let mut log = checked();
        log[3].exact = false;
        let wrong = check_log(&log);
        assert_eq!(wrong.len(), 1, "{wrong:?}");
        assert!(wrong[0].contains("draws_at 30 where epoch 5 (sampled) entered blocks up to 45"));
    }

    #[test]
    fn a_log_that_is_not_monotone_is_refused() {
        let refused = |log: &[Transition]| {
            let wrong = check_log(log);
            assert_eq!(wrong.len(), 1, "{wrong:?}");
            assert!(wrong[0].contains("not monotone"), "{wrong:?}");
        };
        // Back to an earlier epoch, whatever the modes.
        for (a, b) in [(false, false), (false, true), (true, false), (true, true)] {
            refused(&[at(5, 0, 0, a), at(4, 10, 0, b)]);
        }
        // The same epoch again in the same mode.
        refused(&[at(5, 0, 0, false), at(5, 10, 0, false)]);
        refused(&[at(5, 0, 0, true), at(5, 10, 0, true)]);
        // Back to an earlier ordinal, even with a mode change.
        refused(&[at(5, 10, 0, true), at(5, 9, 0, false)]);
    }

    #[test]
    fn a_wrong_draw_count_is_refused() {
        // A sampled epoch one draw short, and one draw over.
        for draws_at in [14, 16] {
            let wrong = check_log(&[at(2, 0, 0, false), at(3, 1_000, draws_at, false)]);
            assert_eq!(wrong.len(), 1, "{wrong:?}");
            assert!(wrong[0].contains("entered blocks up to 15"), "{wrong:?}");
        }
        // An exact epoch that drew.
        let wrong = check_log(&[at(4, 0, 7, true), at(5, 1_000, 8, false)]);
        assert_eq!(wrong.len(), 1, "{wrong:?}");
        assert!(wrong[0].contains("entered blocks up to 7"), "{wrong:?}");
    }
}

/// The real all-miss cost of the service-window candidate against its 2%
/// allowance: see the module docs. Opt-in and physically timed.
#[test]
#[ignore = "physically timed; run explicitly under the timing locks, see the module docs"]
fn real_all_miss_window_cost() {
    isolated_opt_in("service_window_cost::real_all_miss_window_cost", || {
        let params = Params::from_env();
        let mut failures: Vec<String> = Vec::new();

        // The attempt's own directory, the parameters written first.
        let dir = params.out.join(format!(
            "{}-{}-{}-n{}-k{}-pid{}-t{}",
            params.attempt,
            params.arm.name(),
            params.mode.name(),
            params.calls,
            params.txs,
            std::process::id(),
            now_ns()
        ));
        std::fs::create_dir_all(&params.out).unwrap();
        std::fs::create_dir(&dir).unwrap();
        let build = json!({
            "debug_assertions": cfg!(debug_assertions),
            "executable": std::env::current_exe().ok().map(|path| path.display().to_string()),
            "clocksource": file_text("/sys/devices/system/clocksource/clocksource0/current_clocksource"),
            "loadavg_at_start": file_text("/proc/loadavg"),
        });
        write(
            &dir,
            "params.json",
            serde_json::to_vec_pretty(&json!({ "params": params.json(), "build": build }))
                .unwrap()
                .as_slice(),
        );

        // ----- The workload, executed before anything is timed -----
        let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let transactions = workload(&bank, params.txs);
        let mut feed = Feed::start_windowed(
            |config| {
                config.timing.tap_share_window_ns = WINDOW_NS;
                config.timing.tap_share_ppm = PPM;
                config.status_cpu = params.status_cpu;
            },
            0,
            u32::MAX,
            &[Pubkey::new_from_array(MISS_OWNER)],
            &[Pubkey::new_from_array(MISS_ACCOUNT)],
        );
        // `Feed::start_windowed` enabled the assessment log (before the
        // attach) and reserved this thread's transition log: one
        // reservation each, nothing more here.
        let batch = bank.prepare_batch_for_tests(transactions);
        let results = execute(&bank, &batch);
        for (i, result) in results.iter().enumerate() {
            assert!(result.was_processed_with_successful_result(), "tx {i}");
        }
        let txs = batch.sanitized_transactions();
        assert!(txs.iter().all(|tx| tx.account_keys().len() == MESSAGE_KEYS));
        let generation = feed.runner.generation;
        let capability = feed.host.service_window_capability();
        let host_receipt = json!({
            "constructor": "Feed::start_windowed -> Host::new_with_service_windows",
            "service_windows": capability.windows,
            "lock_free": capability.lock_free,
            "always_lock_free": capability.always_lock_free,
            "backend": capability.backend,
        });
        if !capability.windows || !capability.lock_free {
            failures.push(format!(
                "not a lock-free service-window host: {host_receipt}"
            ));
        }

        // ----- The calling thread: pinned and seeded -----
        // Pinned after the host's threads were spawned, so `mevStatus`
        // keeps its own affinity. Its transition log is the one
        // `Feed::start_windowed` reserved on this thread.
        pin(params.cpu);
        let cpu_before = current_cpu();
        mev_host::with_publisher(|publisher| publisher.set_tx_sample_seed(params.seed)).unwrap();
        let _ = take_charge();
        let seeded = WindowRead::read();
        let clock = clock_calibration();

        let (slot, bank_id, features) = (bank.slot(), bank.bank_id(), &*bank.feature_set);
        let indexes = || TransactionIndexes::CommittedFrom(0);
        let native = || {
            tx_bench::publish_commits_windowed(slot, bank_id, features, txs, &results, indexes())
        };
        let logged = || {
            tx_bench::publish_commits_sampled_as::<
                { mev_host::Publisher::TX_TAP_WINDOWED_LOGGED },
                Tx,
            >(slot, bank_id, features, txs, &results, indexes())
        };
        let reference = || {
            tx_bench::publish_commits_sampled_as::<
                { mev_host::Publisher::TX_TAP_WINDOWED_REFERENCE },
                Tx,
            >(slot, bank_id, features, txs, &results, indexes())
        };
        let diagnostic = params.mode != Mode::Native;
        let run = |calls: usize, pace_ns: u64, records: &mut [CallRecord]| match params.mode {
            Mode::Native => run_loop(native, false, calls, pace_ns, records),
            Mode::Logged => run_loop(logged, true, calls, pace_ns, records),
            Mode::Reference => run_loop(reference, true, calls, pace_ns, records),
        };

        // ----- Warm-up, in an earlier epoch, far below the allowance -----
        let mut warm_records = vec![CallRecord::default(); params.warm];
        let session_start = feed.host.status();
        let warm_span = run(params.warm, 0, warm_records.as_mut_slice());

        // ----- A fresh, empty epoch, found without a tap -----
        let Some((waited_from, epoch, epoch_start_ns, waited_ns)) = wait_fresh_epoch(&mut feed)
        else {
            failures.push("no new service epoch after the warm-up".to_string());
            let status = feed.host.status();
            let result = json!({
                "ok": false,
                "failures": failures,
                "params": params.json(),
                "build": build,
                "host": host_receipt,
                "generation": generation,
                "clock_calibration": clock,
                "checkpoints": { "seeded": seeded.json(), "now": WindowRead::read().json() },
                "warm": {
                    "calls": params.warm,
                    "start_ns": warm_span.0,
                    "end_ns": warm_span.1,
                    "stats": diagnostic.then(|| charge_stats(&warm_records)),
                },
                "counters_over_warm": counter_deltas(&session_start.totals, &status.totals),
                "attached": status.attached,
                "assessments_all": assessments(&feed.host).iter().map(Assessed::json).collect::<Vec<_>>(),
            });
            write(
                &dir,
                "result.json",
                serde_json::to_vec_pretty(&result).unwrap().as_slice(),
            );
            panic!("attempt {}: {}", dir.display(), result["failures"]);
        };
        if params.arm == Arm::Delayed {
            feed.host
                .set_service_close_delay_for_tests(Duration::from_millis(params.delay_ms), 1);
        }
        let delay_armed_ns = now_ns();

        // ----- The declared calls -----
        let mut records = vec![CallRecord::default(); if diagnostic { params.calls } else { 0 }];
        // A direct observation of the rings, separating whatever the
        // warm-up (or anything before it) left from what the loop makes:
        // emptied here, cold, then drained again right after the loop.
        let pre_loop_items = ring_items(&mut feed);
        let before = WindowRead::read();
        let status_before = feed.host.status();
        let (loop_start, loop_end) = run(params.calls, params.pace_ns, records.as_mut_slice());
        let status_after = feed.host.status();
        let after = WindowRead::read();
        let cpu_after = current_cpu();
        let log = replay::copy_log().unwrap();
        let loop_items = ring_items(&mut feed);

        // ----- Raw outputs, before any verdict -----
        let first = before.attached;
        let classes = classes_of(params.seed, &log, first, params.calls);
        write_log(&dir, &log);
        if diagnostic {
            let mut text = format!("{RECEIPT_HEADER}\n");
            for (index, record) in records.iter().enumerate() {
                csv_charge(&mut text, index, record, classes[index].map(|(_, c)| c));
            }
            write(&dir, "receipts.csv", text.as_bytes());
            let mut text = format!("{RECEIPT_HEADER}\n");
            for (index, record) in warm_records.iter().enumerate() {
                csv_charge(&mut text, index, record, None);
            }
            write(&dir, "warm_receipts.csv", text.as_bytes());
        } else {
            let mut text = String::from("index,ordinal,epoch,class\n");
            for (index, class) in classes.iter().enumerate() {
                let (e, c) = class.map_or((String::new(), ""), |(e, c)| (e.to_string(), c.name()));
                let _ = writeln!(text, "{index},{},{e},{c}", first + index as u64);
            }
            write(&dir, "schedule.csv", text.as_bytes());
        }

        // ----- The calls against the schedule -----
        if after.log_overflow != 0 || log.len() >= LOG_CAP {
            failures.push(format!(
                "transition log: {} entries, overflow {}, capacity {LOG_CAP}",
                log.len(),
                after.log_overflow
            ));
        }
        failures.extend(replay::check_log(&log));
        if !(seeded.explicit && seeded.seed == Some(params.seed)) {
            failures.push("the sampler is not on the explicit seed".to_string());
        }
        let attached_calls = after.attached.wrapping_sub(before.attached);
        if attached_calls != params.calls as u64 {
            failures.push(format!(
                "{attached_calls} attached calls for {} declared",
                params.calls
            ));
        }
        let mut epochs_seen = classes
            .iter()
            .filter_map(|class| class.map(|(e, _)| e))
            .collect::<Vec<_>>();
        epochs_seen.dedup();
        if classes.iter().any(Option::is_none) {
            failures.push("a call no logged transition governs".to_string());
        }
        if epochs_seen != [epoch] {
            failures.push(format!(
                "the calls ran in epochs {epochs_seen:?}, not only in epoch {epoch}"
            ));
        }
        let mut counts = [0u64; 3];
        for (_, class) in classes.iter().flatten() {
            counts[*class as usize] += 1;
        }
        let mut epoch_charges: Vec<(u64, u64, u64)> = Vec::new();
        if diagnostic {
            for (index, record) in records.iter().enumerate() {
                let Some(c) = record.charge else {
                    failures.push(format!("call {index}: no receipt"));
                    continue;
                };
                let replayed = classes[index].map(|(_, class)| class.weight());
                let mut wrong = Vec::new();
                if c.ordinal != first + index as u64 {
                    wrong.push(format!("ordinal {}", c.ordinal));
                }
                if c.generation != generation {
                    wrong.push(format!("generation {}", c.generation));
                }
                if Some(c.weight) != replayed {
                    wrong.push(format!("weight {} (replay {replayed:?})", c.weight));
                }
                if c.selected || c.suffix_ns != 0 {
                    wrong.push("selected or suffix".to_string());
                }
                if (c.weight == 0) != (c.prefix_ns == 0) {
                    wrong.push(format!("prefix {} at weight {}", c.prefix_ns, c.weight));
                }
                if c.entry_epoch != epoch || c.receipt_epoch < c.entry_epoch {
                    wrong.push(format!(
                        "entry epoch {} receipt epoch {}",
                        c.entry_epoch, c.receipt_epoch
                    ));
                }
                if (params.mode == Mode::Reference) != c.true_prefix_ns.is_some() {
                    wrong.push(format!("true prefix {:?}", c.true_prefix_ns));
                }
                if !wrong.is_empty() {
                    failures.push(format!("call {index}: {}", wrong.join(", ")));
                }
                // (epoch, charged sum, last cumulative) per receipt epoch.
                let amount = c.prefix_ns.saturating_mul(u64::from(c.weight)) + c.suffix_ns;
                match epoch_charges
                    .iter_mut()
                    .find(|(e, ..)| *e == c.receipt_epoch)
                {
                    Some(entry) => {
                        entry.1 += amount;
                        if amount > 0 {
                            entry.2 = c.cumulative;
                        }
                    }
                    None => epoch_charges.push((
                        c.receipt_epoch,
                        amount,
                        if amount > 0 { c.cumulative } else { 0 },
                    )),
                }
            }
            for (e, sum, cumulative) in &epoch_charges {
                if sum != cumulative {
                    failures.push(format!(
                        "epoch {e}: receipts charge {sum} ns, the last cumulative is {cumulative}"
                    ));
                }
            }
        }

        // ----- The publisher idle: the service's assessments -----
        let assessed = wait_assessment(&mut feed, generation, epoch);
        if assessed.is_none() {
            failures.push(format!(
                "epoch {epoch} was not assessed within {SERVICE_DEADLINE:?}"
            ));
        }
        // ----- The over arm's check: the same calls in an exact epoch -----
        let mut confirmation = None;
        let mut decided = assessed;
        let mut last_loop_end = loop_end;
        let mut status_idle = status_after.clone();
        if params.arm == Arm::Over && assessed.is_some_and(|(a, _)| a.suspected) {
            let exact_epoch = epoch + 2;
            // E + 1 is sampled and not judged; its close publishes E + 2.
            let pending = wait_assessment(&mut feed, generation, epoch + 1);
            if !pending.is_some_and(|(a, _)| !(a.exact || a.suspected || a.crossed)) {
                failures.push(format!(
                    "epoch {} was judged, or not assessed: {pending:?}",
                    epoch + 1
                ));
            }
            let mut records =
                vec![CallRecord::default(); if diagnostic { params.calls } else { 0 }];
            let read_before = WindowRead::read();
            let status_before = feed.host.status();
            if !status_before.attached {
                failures.push("detached by the suspicion".to_string());
            }
            let (start, end) = run(params.calls, params.pace_ns, records.as_mut_slice());
            let status = feed.host.status();
            let read_after = WindowRead::read();
            let log = replay::copy_log().unwrap();
            write_log(&dir, &log);
            let classes = classes_of(params.seed, &log, read_before.attached, params.calls);
            if diagnostic {
                let mut text = format!("{RECEIPT_HEADER}\n");
                for (index, record) in records.iter().enumerate() {
                    csv_charge(&mut text, index, record, classes[index].map(|(_, c)| c));
                }
                write(&dir, "confirm_receipts.csv", text.as_bytes());
            }
            failures.extend(replay::check_log(&log));
            if read_after.log_overflow != 0 {
                failures.push("the transition log overflowed".to_string());
            }
            let not_exact = classes
                .iter()
                .filter(|class| **class != Some((exact_epoch, Class::Exact)))
                .count();
            if not_exact != 0 || !read_after.exact_phase || read_after.draws != read_before.draws {
                failures.push(format!(
                    "epoch {exact_epoch}: {not_exact} calls not exact there by the log, then \
                     {read_after:?}"
                ));
            }
            let wrong_receipts = records
                .iter()
                .filter(|r| {
                    !r.charge.is_some_and(|c| {
                        c.weight == 1
                            && c.generation == generation
                            && c.entry_epoch == exact_epoch
                            && c.receipt_epoch == exact_epoch
                    })
                })
                .count();
            if wrong_receipts != 0 {
                failures.push(format!(
                    "epoch {exact_epoch}: {wrong_receipts} receipts not of weight 1 there"
                ));
            }
            let deltas = counter_deltas(&status_before.totals, &status.totals);
            let taps = deltas["taps"].as_u64();
            let attached = read_after.attached.wrapping_sub(read_before.attached);
            if taps != Some(params.calls as u64) || attached != params.calls as u64 {
                failures.push(format!(
                    "epoch {exact_epoch}: {taps:?} taps, {attached} attached, for {} calls",
                    params.calls
                ));
            }
            if STILL.iter().any(|name| deltas[name].as_u64() != Some(0)) {
                failures.push(format!("epoch {exact_epoch}: counters moved: {deltas}"));
            }
            decided = wait_assessment(&mut feed, generation, exact_epoch);
            match decided {
                None => failures.push(format!("epoch {exact_epoch} was not assessed")),
                Some((a, _)) => {
                    let tap_ns = deltas["tap_ns"].as_u64();
                    if end >= a.end_ns || Some(a.peak_ns) != tap_ns {
                        failures.push(format!(
                            "epoch {exact_epoch}: peak {} ns, {tap_ns:?} ns over the loop, which \
                             ended {} ns before the close",
                            a.peak_ns,
                            a.end_ns as i128 - end as i128
                        ));
                    }
                }
            }
            confirmation = Some(json!({
                "epoch": exact_epoch,
                "loop": {
                    "start_ns": start,
                    "end_ns": end,
                    "wall_ns": end.wrapping_sub(start),
                },
                "checkpoints": { "before": read_before.json(), "after": read_after.json() },
                "receipts": diagnostic.then(|| charge_stats(&records)),
                "counters_over_loop": deltas,
                "pending_assessment": pending.map(|(a, _)| a.json()),
                "assessment": decided.map(|(a, seen)| json!({
                    "record": a.json(),
                    "observed_ns": seen,
                })),
            }));
            last_loop_end = end;
            status_idle = status;
        }
        let crossed = decided.is_some_and(|(a, _)| a.crossed);
        // Every stamp below is this thread's `CLOCK_MONOTONIC` at the moment
        // it observed the event; the service's own stamps (`end_ns`) and the
        // moment the assessment was seen (`observed_ns`) are reported apart.
        let (after_idle, next) = if crossed {
            let deadline = Instant::now() + SERVICE_DEADLINE;
            // 1. active -> detached, as `Host::status` reports it.
            let mut status_polls = 0u64;
            let detached_observed_ns = loop {
                status_polls = status_polls.wrapping_add(1);
                if !feed.host.status().attached {
                    break Some(now_ns());
                }
                if Instant::now() >= deadline {
                    break None;
                }
                feed.runner.beat();
                thread::sleep(Duration::from_millis(1));
            };
            // 2. A whole frame header waiting on the control stream, peeked
            // without blocking, so the read below never waits on a frame
            // that is not coming.
            let header_ready_ns = detached_observed_ns.and_then(|_| {
                loop {
                    if control_header_ready(&feed.runner) {
                        break Some(now_ns());
                    }
                    if Instant::now() >= deadline {
                        break None;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
            });
            // 3. The reason, read with the remaining time as the socket's
            // read timeout (a backstop for a partial frame); the fixture's
            // panic on a short or foreign frame is caught and reported.
            let (reason, reason_error) = match header_ready_ns {
                None => (
                    None,
                    Some("no control frame before the deadline".to_string()),
                ),
                Some(_) => {
                    let remaining = deadline
                        .saturating_duration_since(Instant::now())
                        .max(Duration::from_millis(1));
                    feed.runner
                        .stream
                        .set_read_timeout(Some(remaining))
                        .unwrap();
                    let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        feed.runner.detach_reason()
                    }));
                    feed.runner.stream.set_read_timeout(None).unwrap();
                    match read {
                        Ok(reason) => (reason, None),
                        Err(panic) => (
                            None,
                            Some(
                                panic
                                    .downcast_ref::<String>()
                                    .cloned()
                                    .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                                    .unwrap_or_else(|| "the Detach read panicked".to_string()),
                            ),
                        ),
                    }
                }
            };
            let reason_read_ns = header_ready_ns.map(|_| now_ns());
            let status = feed.host.status();
            let assessed_at = decided.map(|(a, seen)| (a.end_ns, seen));
            let after_idle = json!({
                "outcome": "crossed",
                "attached": status.attached,
                "generation": status.generation,
                "reason": format!("{reason:?}"),
                "reason_error": reason_error,
                "status_polls": status_polls,
                "detached_observed_ns": detached_observed_ns,
                "control_header_ready_ns": header_ready_ns,
                "reason_read_ns": reason_read_ns,
                "elapsed": {
                    "loop_end_to_assessment_end_ns":
                        assessed_at.map(|(end, _)| end as i128 - last_loop_end as i128),
                    "assessment_end_to_observed_ns":
                        assessed_at.map(|(end, seen)| seen as i128 - end as i128),
                    "assessment_end_to_detached_observed_ns": assessed_at
                        .zip(detached_observed_ns)
                        .map(|((end, _), seen)| seen as i128 - end as i128),
                    "detached_observed_to_reason_read_ns": detached_observed_ns
                        .zip(reason_read_ns)
                        .map(|(seen, read)| read as i128 - seen as i128),
                },
            });
            if detached_observed_ns.is_none() {
                failures.push(format!(
                    "a crossing, still attached {SERVICE_DEADLINE:?} later"
                ));
            }
            if reason != Some(DetachReason::Budget) {
                failures.push(format!(
                    "a crossing without a budget detach: {reason:?} ({reason_error:?})"
                ));
            }
            (after_idle, None)
        } else {
            let next = wait_assessment(&mut feed, generation, epoch + 1);
            if next.is_none() {
                failures.push(format!("epoch {} was not assessed", epoch + 1));
            }
            // The still-attached endpoint after the idle: the control
            // stream quiet for 50 ms, then the final attached reading.
            let quiet = feed.runner.quiet_for(Duration::from_millis(50));
            let quiet_checked_ns = now_ns();
            let status = feed.host.status();
            let final_attached_observed_ns = now_ns();
            let after_idle = json!({
                "outcome": "not crossed",
                "attached": status.attached,
                "generation": status.generation,
                "control_stream_quiet_50ms": quiet,
                "quiet_checked_ns": quiet_checked_ns,
                "final_attached_observed_ns": final_attached_observed_ns,
                "elapsed": {
                    "loop_end_to_assessment_end_ns":
                        assessed.map(|(a, _)| a.end_ns as i128 - loop_end as i128),
                    "loop_end_to_next_assessment_end_ns":
                        next.map(|(a, _)| a.end_ns as i128 - loop_end as i128),
                    "next_assessment_end_to_observed_ns":
                        next.map(|(a, seen)| seen as i128 - a.end_ns as i128),
                    "loop_end_to_final_attached_observed_ns":
                        final_attached_observed_ns as i128 - loop_end as i128,
                },
            });
            if !(quiet && status.attached && status.generation == generation) {
                failures.push("detached or replaced without a crossing".to_string());
            }
            (after_idle, next)
        };
        let status_end = feed.host.status();
        let idle_items = ring_items(&mut feed);

        // ----- Nothing published, claimed, sequenced or woken -----
        let (b, a) = (&status_before.totals, &status_after.totals);
        let budget = DetachReason::Budget.to_wire() as usize;
        let over_loop = counter_deltas(b, a);
        // Counters that must not move over the loop.
        for name in STILL {
            let value = over_loop[name].as_u64().unwrap_or(u64::MAX);
            if value != 0 {
                failures.push(format!("{name} moved by {value} over the loop"));
            }
        }
        let taps = a.taps.wrapping_sub(b.taps);
        let filtered = a.filtered.wrapping_sub(b.filtered);
        let tap_ns = a.tap_ns.wrapping_sub(b.tap_ns);
        let commit_seq = status_after
            .commit_seq
            .wrapping_sub(status_before.commit_seq);
        let calls = params.calls as u64;
        if taps != calls || filtered != calls * params.txs as u64 {
            failures.push(format!(
                "{taps} taps and {filtered} filtered over the loop, for {calls} calls of {} txs",
                params.txs
            ));
        }
        if commit_seq != 0 {
            failures.push(format!("{commit_seq} commit_seq reserved over the loop"));
        }
        if loop_items != (0, 0) {
            failures.push(format!(
                "pool ring and events ring items right after the loop: {loop_items:?}"
            ));
        }
        if idle_items.0 != 0 {
            failures.push(format!("{} pool ring items after the idle", idle_items.0));
        }
        let counters = json!({
            "deltas": over_loop,
            "taps": taps,
            "filtered": filtered,
            "tap_ns": tap_ns,
            "commit_seq": commit_seq,
            "pool_rings_claimed_after": status_after.pool_rings_claimed,
            "ring_items_before_loop": { "pools": pre_loop_items.0, "events": pre_loop_items.1 },
            "ring_items_after_loop": { "pools": loop_items.0, "events": loop_items.1 },
            "ring_items_after_idle": { "pools": idle_items.0, "events": idle_items.1 },
            "note": "the rings were emptied right before the loop and drained right after \
                     it, so the loop's items are its own; warm and idle deltas are below",
        });
        let warm_counters = counter_deltas(&session_start.totals, b);
        let idle_counters = counter_deltas(&status_idle.totals, &status_end.totals);
        let budget_detaches =
            status_end.totals.detaches[budget].wrapping_sub(session_start.totals.detaches[budget]);
        if budget_detaches != u64::from(crossed) {
            failures.push(format!(
                "{budget_detaches} budget detaches, crossed {crossed}"
            ));
        }

        // ----- The arm's verdict -----
        let assessed_e = assessed.map(|(a, _)| a);
        let charged_e = epoch_charges
            .iter()
            .find(|(e, ..)| *e == epoch)
            .map(|e| e.1);
        if let (Some(a), Some(charged)) = (assessed_e, charged_e) {
            // The calling thread is the only tapping publisher: its charge
            // is the peak (diagnostic modes: per-event reconstruction).
            if a.peak_ns != charged {
                failures.push(format!(
                    "epoch {epoch}: peak {} ns, this publisher charged {charged} ns",
                    a.peak_ns
                ));
            }
        }
        // Every mode, native included: when every call of the loop entered
        // (and, with receipts, was charged in) epoch E and the loop ended
        // before E closed, the service's peak for E is exactly the tap time
        // the host counted over the loop, for the same calls.
        let single_epoch = SingleEpoch {
            replayed_in_epoch: !classes.iter().any(Option::is_none) && epochs_seen == [epoch],
            loop_ended_before_close: assessed_e.map(|a| loop_end < a.end_ns),
            receipts_in_epoch: diagnostic.then(|| {
                records
                    .iter()
                    .all(|r| r.charge.is_some_and(|c| c.receipt_epoch == epoch))
            }),
        };
        let peak_vs_tap_ns = assessed_e.map(|a| {
            let checked = single_epoch.holds();
            if checked && a.peak_ns != tap_ns {
                failures.push(format!(
                    "epoch {epoch}: peak {} ns, the host's tap_ns over the loop {tap_ns} ns",
                    a.peak_ns
                ));
            }
            json!({
                "peak_ns": a.peak_ns,
                "tap_ns_over_loop": tap_ns,
                "equal": a.peak_ns == tap_ns,
                "checked": checked,
                "condition": single_epoch.json(),
            })
        });
        if assessed_e.is_some() && !single_epoch.holds() {
            failures.push(format!(
                "the loop was not wholly in epoch {epoch}: {}",
                single_epoch.json()
            ));
        }
        let max_sample = records
            .iter()
            .filter_map(|r| r.charge)
            .filter(|c| c.weight == 64)
            .map(|c| c.prefix_ns)
            .max();
        let verdict = assessed_e.map(|a| {
            let allowance = a.judged_allowance_ns();
            let margin = allowance as i128 - a.judged_spend_ns as i128;
            let over_nominal = a.judged_spend_ns > u128::from(NOMINAL_ALLOWANCE_NS);
            let quantum = max_sample.map(|ns| ns * 64);
            // The verdict is by the estimate of E: judged, sampled, and with
            // no check already running from the warm-up.
            let earlier = assessments(&feed.host)
                .iter()
                .any(|b| b.generation == generation && b.epoch < epoch && b.suspected);
            if a.exact || a.judged_length_ns == 0 || after.exact_phase || earlier {
                failures.push(format!(
                    "epoch {epoch} is not a judged, sampled one: exact {}, {} ns judged, \
                     suspected before {earlier}",
                    a.exact, a.judged_length_ns
                ));
            }
            match params.arm {
                Arm::Calibrate => {
                    if a.suspected || a.crossed {
                        failures.push("the calibration was over the limit".to_string());
                    }
                }
                Arm::Over => {
                    if !a.suspected || a.exact || a.crossed {
                        failures.push("over: no suspicion from the sampled epoch".to_string());
                    }
                    if !decided.is_some_and(|(d, _)| {
                        d.exact && d.crossed && d.first_crossing && d.detach_posted
                    }) {
                        failures.push("over: no first crossing in an exact epoch".to_string());
                    }
                }
                Arm::Under => {
                    if a.suspected || a.crossed {
                        failures.push(format!(
                            "under: {} ns charged of {allowance} ns allowed, suspected {}, \
                             crossed {}",
                            a.judged_spend_ns, a.suspected, a.crossed
                        ));
                    }
                }
                Arm::Delayed => {
                    let late = params.delay_ms * 1_000_000;
                    if a.length_ns < WINDOW_NS + late / 2 {
                        failures.push(format!(
                            "delayed: the epoch lasted {} ns, not about {} ns",
                            a.length_ns,
                            WINDOW_NS + late
                        ));
                    }
                    if !over_nominal {
                        failures.push(format!(
                            "delayed: the spend {} ns does not exceed the nominal {} ns",
                            a.judged_spend_ns, NOMINAL_ALLOWANCE_NS
                        ));
                    }
                    if a.suspected || a.crossed {
                        failures.push("delayed: over the measured allowance".to_string());
                    }
                }
            }
            json!({
                // Of the epoch alone, then the one the verdict is by.
                "allowance_ns": wide(a.allowance_ns()),
                "judged_allowance_ns": wide(allowance),
                "nominal_allowance_ns": NOMINAL_ALLOWANCE_NS,
                "judged_spend_ns": wide(a.judged_spend_ns),
                "judged_length_ns": wide(a.judged_length_ns),
                "peak_ns": a.peak_ns,
                "margin_ns": wide_signed(margin),
                "over_nominal": over_nominal,
                "largest_weighted_sample_ns": quantum,
                "margin_in_largest_samples": quantum.map(|q| margin as f64 / q.max(1) as f64),
                "suspected": a.suspected,
                "crossed": crossed,
                "first_crossing": decided.is_some_and(|(d, _)| d.first_crossing),
            })
        });

        // Guidance for later declared counts, from this run only.
        let guidance = (params.arm == Arm::Calibrate).then(|| {
            let per_call = assessed_e.map(|a| a.peak_ns as f64 / calls as f64);
            // Halfway between the nominal allowance and that of five windows
            // of which one closes `delay_ms` late.
            // `DELAY_MS` is unchecked in this arm: any `u64` must do.
            let late_allowance_ns = u128::from(params.delay_ms) * u128::from(PPM);
            let delayed_ns = NOMINAL_ALLOWANCE_NS as f64 + late_allowance_ns as f64 / 2.0;
            per_call.map(|ns| {
                json!({
                    "charged_per_call_ns": ns,
                    "calls_for_130pct_nominal": (1.3 * NOMINAL_ALLOWANCE_NS as f64 / ns).ceil(),
                    "calls_for_85pct_nominal": (0.85 * NOMINAL_ALLOWANCE_NS as f64 / ns).floor(),
                    "delayed_target_ns": delayed_ns,
                    "calls_for_delayed_target": (delayed_ns / ns).round(),
                    "note": "guidance for the next declared counts; no run reads it",
                })
            })
        });

        let all = assessments(&feed.host);
        let assessment_overflow = feed.host.service_assessment_log_overflow();
        if assessment_overflow != 0 {
            failures.push(format!("assessment log overflow {assessment_overflow}"));
        }
        let threads = service_threads();
        let ok = failures.is_empty();
        let result = json!({
            "test": "service_window_cost::real_all_miss_window_cost",
            "params": params.json(),
            "build": build,
            "class": if diagnostic { "diagnostic (per-call receipts)" } else { "native (verdict)" },
            "ok": ok,
            "budget_detaches_session": budget_detaches,
            "failures": failures,
            "host": host_receipt,
            "generation": generation,
            "threads": {
                "calling_cpu_before": cpu_before,
                "calling_cpu_after": cpu_after,
                "service_threads": threads,
            },
            "clock_calibration": clock,
            "fresh_epoch": {
                "waited_from_epoch": waited_from,
                "epoch": epoch,
                "epoch_start_ns": epoch_start_ns,
                "waited_ns": waited_ns,
                "how": "Host::service_epoch (a cold read under the service registry's lock) \
                        every ~100 us with a sleep between reads, beating the heartbeat; no \
                        tap; the loop starts right after the change is seen",
            },
            "delay": (params.arm == Arm::Delayed).then(|| json!({
                "ms": params.delay_ms,
                "closes": 1,
                "armed_ns": delay_armed_ns,
            })),
            "warm": {
                "calls": params.warm,
                "start_ns": warm_span.0,
                "end_ns": warm_span.1,
                "stats": diagnostic.then(|| charge_stats(&warm_records)),
            },
            "loop": {
                "start_ns": loop_start,
                "end_ns": loop_end,
                "start_after_epoch_start_ns": loop_start as i128 - epoch_start_ns as i128,
                "wall_ns": loop_end.wrapping_sub(loop_start),
                "attached_calls": attached_calls,
                "note": "wall time is reported, never taken as the true cost",
            },
            "checkpoints": {
                "seeded": seeded.json(),
                "before": before.json(),
                "after": after.json(),
            },
            "classes": {
                "exact": counts[Class::Exact as usize],
                "weighted": counts[Class::Weighted as usize],
                "unsampled": counts[Class::Unsampled as usize],
                "epochs": epochs_seen,
            },
            "receipts": diagnostic.then(|| charge_stats(&records)),
            "receipt_epochs": epoch_charges
                .iter()
                .map(|(e, sum, cumulative)| json!({ "epoch": e, "charged_ns": sum, "last_cumulative": cumulative }))
                .collect::<Vec<_>>(),
            "assessment": assessed.map(|(a, seen)| json!({
                "record": a.json(),
                "observed_ns": seen,
                "idle_before_close_ns": a.end_ns as i128 - loop_end as i128,
            })),
            "next_assessment": next.map(|(a, seen)| json!({
                "record": a.json(),
                "observed_ns": seen,
            })),
            "confirmation": confirmation,
            "after_idle": after_idle,
            "peak_vs_tap_ns": peak_vs_tap_ns,
            "verdict": verdict,
            "guidance": guidance,
            "counters_over_loop": counters,
            "counters_over_warm": warm_counters,
            "counters_over_idle": idle_counters,
            "assessments_all": all.iter().map(Assessed::json).collect::<Vec<_>>(),
            "assessment_log_overflow": assessment_overflow,
            "log_capacities": {
                "transition_log": LOG_CAP,
                "assessment_log": ASSESSMENT_CAP,
                "reserved_by": "Feed::start_windowed (one reservation each)",
            },
        });
        write(
            &dir,
            "result.json",
            serde_json::to_vec_pretty(&result).unwrap().as_slice(),
        );
        println!("MEV_WINDOW_COST {result}");
        drop(batch);
        feed.finish();
        assert!(ok, "attempt {}: {}", dir.display(), result["failures"]);
    });
}
