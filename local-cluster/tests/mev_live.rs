//! Opt-in live test of the MEV feed (WP2 + WP3 together): one real
//! `LocalCluster` validator (`Validator::new_with_exit`) with a feed-only
//! `MevConfig`, and two generations of the real external `mev-runner`
//! loading the unchanged stock placeholder module.
//!
//! Ignored by default. Run it alone, in its own process:
//!
//! ```text
//! MEV_LIVE_RUNNER=/abs/target/debug/mev-runner \
//!   MEV_LIVE_MODULE=/abs/target/debug/libmev_placeholder_module.so \
//!   MEV_LIVE_EVIDENCE_DIR=/abs/evidence \
//!   cargo test -p solana-local-cluster --test mev_live -- \
//!   --ignored --exact mev_live_two_generations --nocapture
//! ```
//!
//! `MEV_LIVE_EVIDENCE_DIR` may be left out; the evidence then goes to a new
//! directory under `TMPDIR`, which is kept.
//!
//! Lock metrics capture (section 25.3): add `MEV_LIVE_LOCK_METRICS=1` and
//! `RUST_LOG=error,mev_host::service=info,solana_metrics::metrics=info`,
//! leave `SOLANA_METRICS_CONFIG` unset, and send stdout and stderr to one
//! file. The test then installs the logger before the validator starts
//! (`mev_host::service` gates the `mev-feed` datapoint, the
//! `solana_metrics::metrics` agent logs it), keeps each attachment live
//! 7.5 s after its witnesses, and logs `ADMIN-SNAPSHOT` lines around both
//! attachments. Report offline with the sibling stdlib script:
//!
//! ```text
//! env -u SOLANA_METRICS_CONFIG MEV_LIVE_LOCK_METRICS=1 \
//!   RUST_LOG=error,mev_host::service=info,solana_metrics::metrics=info \
//!   MEV_LIVE_RUNNER=... MEV_LIVE_MODULE=... MEV_LIVE_EVIDENCE_DIR=/abs/evidence \
//!   cargo test --release -p solana-local-cluster --test mev_live -- \
//!   --ignored --exact mev_live_two_generations --nocapture > /abs/evidence/run.log 2>&1
//! python3 -I -B local-cluster/tests/mev_live/section25_report.py \
//!   --run-log /abs/evidence/run.log --harness-log /abs/evidence/harness.log \
//!   /abs/evidence/runner-*.log > /abs/evidence/section25.json
//! python3 -I -B local-cluster/tests/mev_live/test_section25_report.py
//! ```
//!
//! Phases: generation 1 attached (signed transfer that creates a
//! rent-exempt recipient), admin detach (runner exits 2), detached (a
//! signed transfer, progress without a consumer), generation 2 attached
//! after the default back-off (a third transfer), SIGTERM (runner exits 0),
//! validator shutdown. Ledger and sockets live under `FARF_DIR` and `TMPDIR`.
//!
//! The stock placeholder logs counters, not individual records. Per-record
//! evidence comes from a passive, read-only observer: the test reads its
//! own validator's region V (`/proc/self/fd`, `memfd:mev-v`) and the current
//! session's region R (`memfd:mev-r`), both identified by device and inode
//! through the runner's `/proc/<pid>/maps`, and copies only what the runner
//! has already consumed: from the ring's epoch start head (or the last
//! copied tail) up to the runner's tail, snapped before the copy. Records
//! are parsed with the WP1 wire parser. The observer never writes and is
//! not a second consumer.
//!
//! Capture window, deliberately conservative for this low-volume test: a
//! producer may write into a reservation (at most a quarter of the ring,
//! plus the suffix it closes with `PAD`) before it advances the head, so a
//! head re-read after each copy must show `head - from <= capacity / 2`.
//! Then nothing the producer may be writing reaches the copied segment.
//! The test samples every 20 ms, far within that bound; a slower observer
//! fails as "window overwritten" instead of reading torn data.
//!
//! First-write evidence, per generation: a bank whose `Created` (ring 3)
//! was published after the generation's `SUBSCRIPTION_ACTIVE`, whose first
//! observed Clock write (ring 2) decodes its slot, and whose `Created`
//! publish time is no later than the earliest consumed write of the bank
//! (Clock `ACCOUNT_WRITE` or pool-ring `TX_COMMIT`).
//!
//! Limitation, by design: the copies show what the runner consumed and the
//! producer's `publish_ns`; they do not show the order in which the module's
//! callbacks ran across rings. Equal bank ids and ordered publish times do
//! not by themselves prove an observed callback order, and none is asserted.
#![cfg(all(target_os = "linux", target_env = "gnu", target_arch = "x86_64"))]
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use {
    mev_api::{
        layout::{
            FIRST_POOL_RING, HDR_EPOCH_GEN, HDR_EPOCH_START_HEAD, HDR_HEAD, Layout, MAGIC,
            RING_EVENTS, RING_STANDALONE_STORES, SLOT_TAIL, V_GENERATION, V_MAGIC,
        },
        ring::{HEADER_BYTES, KIND_PAD, RecordHeader},
        wire::{
            BankEventKind, BankStatus, FeedRecord, KIND_ACCOUNT_WRITE, KIND_BANK_EVENT,
            KIND_BANK_STATUS, KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT,
        },
    },
    solana_account::ReadableAccount,
    solana_commitment_config::CommitmentConfig,
    solana_core::{
        mev::{self, MevConfig},
        validator::ValidatorConfig,
    },
    solana_gossip::contact_info::Protocol,
    solana_keypair::Keypair,
    solana_local_cluster::{
        cluster::Cluster,
        cluster_tests::TpuSender,
        local_cluster::{ClusterConfig, LocalCluster},
        validator_configs::make_identical_validator_configs,
    },
    solana_message::{Message, compiled_instruction::CompiledInstruction},
    solana_net_utils::SocketAddrSpace,
    solana_pubkey::Pubkey,
    solana_rpc_client::rpc_client::RpcClient,
    solana_signer::Signer,
    solana_system_transaction as system_transaction,
    solana_transaction::Transaction,
    std::{
        collections::{BTreeMap, BTreeSet},
        fs::{self, File},
        io::{BufWriter, Write},
        net::SocketAddr,
        os::unix::fs::{FileExt, MetadataExt, PermissionsExt},
        path::{Path, PathBuf},
        process::{Child, Command, ExitStatus, Stdio},
        sync::{Mutex, OnceLock},
        thread,
        time::{Duration, Instant},
    },
};

const ENV_RUNNER: &str = "MEV_LIVE_RUNNER";
const ENV_MODULE: &str = "MEV_LIVE_MODULE";
const ENV_EVIDENCE: &str = "MEV_LIVE_EVIDENCE_DIR";

/// `1` turns on the lock metrics capture (see the crate docs).
const ENV_LOCK_METRICS: &str = "MEV_LIVE_LOCK_METRICS";
/// Live time per attachment after its witnesses, in capture mode: more
/// than three `mev-feed` periods of 2 s.
const LOCK_METRICS_HOLD: Duration = Duration::from_millis(7_500);

const STEP: Duration = Duration::from_secs(120);
const REATTACH_LIMIT: Duration = Duration::from_secs(180);
const RUNNER_EXIT_LIMIT: Duration = Duration::from_secs(15);
const NODE_STAKE: u64 = 10 * 1_000_000_000;
/// 16 rings (12 pool rings) of 2 MiB: seconds of this test's traffic.
const FEED_RINGS: u32 = 16;
const FEED_RING_BYTES: u64 = 2 << 20;

/// The four record kinds every attached generation must carry.
const WANTED: [(u16, &str); 4] = [
    (KIND_BANK_STATUS, "bank_status"),
    (KIND_BANK_EVENT, "bank_event"),
    (KIND_ACCOUNT_WRITE, "account_write"),
    (KIND_TX_COMMIT, "tx_commit"),
];

// ------------------------------------------------------------------ logging

static START: OnceLock<Instant> = OnceLock::new();
static HARNESS_LOG: OnceLock<Mutex<File>> = OnceLock::new();
static PHASE: Mutex<String> = Mutex::new(String::new());

fn log(line: impl AsRef<str>) {
    let elapsed = START.get_or_init(Instant::now).elapsed().as_secs_f64();
    let phase = PHASE.lock().unwrap().clone();
    let line = format!("[mev-live {elapsed:9.3}s {phase}] {}", line.as_ref());
    println!("{line}");
    if let Some(file) = HARNESS_LOG.get() {
        let _ = writeln!(file.lock().unwrap(), "{line}");
    }
}

fn phase(name: &str) {
    *PHASE.lock().unwrap() = name.to_string();
    log(format!("PHASE {name}"));
}

fn lock_metrics() -> bool {
    std::env::var(ENV_LOCK_METRICS).is_ok_and(|value| value == "1")
}

/// Logs `ADMIN-SNAPSHOT label=<label> <Debug of mevStatus>` for the
/// offline report, and returns the snapshot.
fn admin_snapshot(label: &str) -> mev::MevAdminStatus {
    let status = mev::admin_status();
    log(format!("ADMIN-SNAPSHOT label={label} {status:?}"));
    status
}

/// Calls `step` (which samples and then checks) until it returns `true`,
/// at most `limit`.
fn wait(what: &str, limit: Duration, mut step: impl FnMut() -> bool) {
    let deadline = Instant::now() + limit;
    loop {
        if step() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out after {limit:?}: {what}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// -------------------------------------------------------------- environment

/// An absolute, existing file named by `var`, canonicalized.
fn artifact(var: &str) -> PathBuf {
    let path = PathBuf::from(
        std::env::var_os(var).unwrap_or_else(|| panic!("set {var} to an absolute file path")),
    );
    assert!(path.is_absolute(), "{var}={path:?} is not absolute");
    let path = fs::canonicalize(&path).unwrap_or_else(|error| panic!("{var}={path:?}: {error}"));
    assert!(path.is_file(), "{var}={path:?} is not a file");
    path
}

/// The CPUs this process may run on (`Cpus_allowed_list`).
fn allowed_cpus() -> Vec<usize> {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let list = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        .expect("Cpus_allowed_list in /proc/self/status")
        .trim();
    let mut cpus = Vec::new();
    for part in list.split(',').filter(|part| !part.is_empty()) {
        match part.split_once('-') {
            Some((low, high)) => cpus.extend(low.parse::<usize>().unwrap()..=high.parse().unwrap()),
            None => cpus.push(part.parse().unwrap()),
        }
    }
    cpus
}

struct Ctx {
    runner: PathBuf,
    module: PathBuf,
    socket: PathBuf,
    evidence: PathBuf,
    runner_cpu: usize,
    layout: Layout,
    /// `accounts=<Clock>,<recipient>` for the placeholder.
    accounts: String,
    recipient: Pubkey,
    funder: Pubkey,
    /// The module's `--set` values. Empty: the ones of the two-generation
    /// test, with `accounts`.
    sets: Vec<String>,
}

// ---------------------------------------------------------- runner process

/// One `mev-runner` process. Its stdout and stderr go straight to its own
/// evidence file (one per attempt), which is read back on demand; it is
/// killed and reaped if dropped while running.
struct RunnerProc {
    label: String,
    child: Child,
    output: PathBuf,
    status: Option<ExitStatus>,
}

impl RunnerProc {
    fn spawn(ctx: &Ctx, label: &str) -> Self {
        let mut args = vec![
            "--socket".to_string(),
            ctx.socket.to_str().unwrap().to_string(),
            "--module".to_string(),
            ctx.module.to_str().unwrap().to_string(),
            "--cpu".to_string(),
            ctx.runner_cpu.to_string(),
            "--idle".to_string(),
            "park:100".to_string(),
            "--stats-secs".to_string(),
            "1".to_string(),
        ];
        let sets = if ctx.sets.is_empty() {
            vec![
                "stats_secs=1".to_string(),
                "echo_inject=0".to_string(),
                "full_write_set=1".to_string(),
                // The module asks what the banks above this many slots
                // below its root stored, once per attachment.
                "changed_back=4".to_string(),
                ctx.accounts.clone(),
            ]
        } else {
            ctx.sets.clone()
        };
        for set in sets {
            args.push("--set".to_string());
            args.push(set);
        }
        let output = ctx.evidence.join(format!("runner-{label}.log"));
        // One open file description for both streams: a shared offset, so
        // lines of the two streams never overwrite each other.
        let stdout = File::create(&output).unwrap();
        let stderr = stdout.try_clone().unwrap();
        log(format!(
            "spawn runner {label}: {} {} (output {})",
            ctx.runner.display(),
            args.join(" "),
            output.display()
        ));
        let child = Command::new(&ctx.runner)
            .args(args)
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .unwrap();
        log(format!("runner {label}: pid {}", child.id()));
        Self {
            label: label.to_string(),
            child,
            output,
            status: None,
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The complete lines written so far; a line still being written is
    /// left out.
    fn lines(&self) -> Vec<String> {
        let text = fs::read_to_string(&self.output).unwrap();
        let complete = text.rfind('\n').map_or("", |end| &text[..end]);
        complete.lines().map(str::to_string).collect()
    }

    fn line_count(&self) -> usize {
        self.lines().len()
    }

    fn has_line(&self, prefix: &str) -> bool {
        self.lines().iter().any(|line| line.starts_with(prefix))
    }

    fn reaped(&mut self, status: ExitStatus) -> ExitStatus {
        self.status = Some(status);
        log(format!(
            "runner {}: exited {status}; output {}",
            self.label,
            self.output.display()
        ));
        status
    }

    fn try_exit(&mut self) -> Option<ExitStatus> {
        let status = self.child.try_wait().unwrap()?;
        Some(self.reaped(status))
    }

    fn wait_exit(&mut self, limit: Duration) -> ExitStatus {
        let deadline = Instant::now() + limit;
        loop {
            if let Some(status) = self.try_exit() {
                return status;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let status = self.child.wait();
                self.status = status.as_ref().ok().copied();
                panic!(
                    "runner {} did not exit within {limit:?}; killed ({status:?})",
                    self.label
                );
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn sigterm(&self) {
        let status = Command::new("kill")
            .args(["-s", "TERM", &self.pid().to_string()])
            .status()
            .unwrap();
        assert!(status.success(), "kill -s TERM {}: {status}", self.pid());
    }

    /// The runner's final stats line, after its module's final summary has
    /// been checked ([`final_evidence`]). Call it once the runner is reaped.
    fn final_stats(&self, code: i32) -> String {
        let lines = self.lines();
        let (summary, stats) = final_evidence(&lines, code)
            .unwrap_or_else(|error| panic!("runner {}: {error}", self.label));
        log(format!("runner {} module summary: {summary}", self.label));
        stats.to_string()
    }
}

/// The feed-reading counters of the module's final summary; each must be
/// in it exactly once and 0 on the same version.
const SUMMARY_ZEROS: [&str; 3] = ["unknown", "ignored_trailing", "parse_errors"];

/// The evidence of one reaped runner's orderly exit with `code`, as
/// `(module summary, final runner stats)`: exactly one `exiting with` line,
/// and it is `exiting with {code}`; exactly one module summary written by
/// `mev_destroy` (unprefixed, so a periodic report logged through the host
/// never counts); after it the last stats line before the exit. The
/// summary holds each of [`SUMMARY_ZEROS`] once, as 0.
fn final_evidence(lines: &[String], code: i32) -> Result<(&str, &str), String> {
    let exits: Vec<usize> = (0..lines.len())
        .filter(|&at| lines[at].starts_with("mev-runner: exiting with "))
        .collect();
    let &[exiting] = exits.as_slice() else {
        return Err(format!("{} 'exiting with' lines, not one", exits.len()));
    };
    if lines[exiting] != format!("mev-runner: exiting with {code}") {
        return Err(format!("{:?}, not exit code {code}", lines[exiting]));
    }
    let summaries: Vec<usize> = (0..lines.len())
        .filter(|&at| lines[at].starts_with("placeholder: final "))
        .collect();
    let &[summary] = summaries.as_slice() else {
        return Err(format!(
            "{} module summaries (mev_destroy), not one",
            summaries.len()
        ));
    };
    let stats = lines[..exiting]
        .iter()
        .rposition(|line| line.starts_with("mev-runner stats: "))
        .ok_or("no final stats line: the runner did not exit in order")?;
    if stats < summary {
        return Err(
            "the last stats line precedes mev_destroy, so it is not the final one".to_string(),
        );
    }
    let line = lines[summary].as_str();
    for key in SUMMARY_ZEROS {
        let values: Vec<&str> = line
            .split_whitespace()
            .filter_map(|word| word.strip_prefix(key)?.strip_prefix('='))
            .collect();
        match values.as_slice() {
            ["0"] => {}
            [value] => return Err(format!("module summary {key}={value}, not 0: {line:?}")),
            _ => {
                return Err(format!(
                    "module summary has {key}= {} times, not once: {line:?}",
                    values.len()
                ));
            }
        }
    }
    Ok((line, lines[stats].as_str()))
}

/// [`final_evidence`] on synthetic logs; these run without the opt-in.
mod final_evidence_checks {
    use super::final_evidence;

    const FINAL_STATS: &str = "mev-runner stats: accepted=9 completed_records=9 final";
    /// The valid end of a final summary, written out here rather than
    /// derived from the checker's own key list.
    const CLEAN: &str = " unknown=0 ignored_trailing=0 parse_errors=0";
    /// The keys under test, listed apart from the checker's own list.
    const KEYS: [&str; 3] = ["unknown", "ignored_trailing", "parse_errors"];

    /// [`CLEAN`] with ` {key}=0` replaced by `with`.
    fn clean_but(key: &str, with: &str) -> String {
        CLEAN.replace(&format!(" {key}=0"), with)
    }

    /// A module summary with `fields` appended to the fields before the
    /// counters.
    fn summary(fields: &str) -> String {
        format!(
            "placeholder: final records=10 loss_events=0 commit_seq_regressions=0 duplicate_seq=0 \
             seq_regressions=0 injected=0 queries_unavailable=0{fields}"
        )
    }

    /// A runner log with a clean periodic report (through the host log,
    /// so prefixed), the given summaries, the final stats and the exit.
    fn runner_log(summaries: &[String], code: i32) -> Vec<String> {
        let mut lines = vec![
            "mev-runner: attached generation 1, K=16; startup GetBanks -> 0".to_string(),
            "mev-runner: module[2]: placeholder: up=1s records unknown=0 tx_commit=3 \
             ignored_trailing=0 parse_errors=0"
                .to_string(),
            "mev-runner stats: accepted=3 completed_records=3 periodic".to_string(),
        ];
        lines.extend_from_slice(summaries);
        lines.push(FINAL_STATS.to_string());
        lines.push(format!("mev-runner: exiting with {code}"));
        lines
    }

    fn rejection(lines: &[String], code: i32) -> String {
        final_evidence(lines, code).expect_err("accepted bad evidence")
    }

    #[test]
    fn orderly_exits_2_and_0_give_the_summary_and_the_final_stats() {
        let clean = summary(CLEAN);
        for code in [2, 0] {
            let lines = runner_log(std::slice::from_ref(&clean), code);
            let (found, stats) = final_evidence(&lines, code).unwrap();
            assert_eq!(found, clean);
            assert_eq!(stats, FINAL_STATS);
        }
        let error = rejection(&runner_log(&[clean], 2), 0);
        assert!(error.contains("not exit code 0"), "{error}");
    }

    #[test]
    fn each_nonzero_or_malformed_counter_is_rejected() {
        for value in ["1", "00", "+0", "x", ""] {
            for key in KEYS {
                let fields = clean_but(key, &format!(" {key}={value}"));
                let error = rejection(&runner_log(&[summary(&fields)], 2), 2);
                assert!(
                    error.contains(&format!("{key}={value}, not 0")),
                    "{key}={value}: {error}"
                );
            }
        }
    }

    #[test]
    fn each_missing_or_repeated_counter_is_rejected() {
        for key in KEYS {
            let missing = clean_but(key, "");
            let error = rejection(&runner_log(&[summary(&missing)], 0), 0);
            assert!(error.contains(&format!("{key}= 0 times")), "{error}");

            let repeated = clean_but(key, &format!(" {key}=0 {key}=0"));
            let error = rejection(&runner_log(&[summary(&repeated)], 0), 0);
            assert!(error.contains(&format!("{key}= 2 times")), "{error}");
        }
        // A key that only ends like one of them is not that key.
        let suffixed = clean_but("unknown", " xunknown=0");
        let error = rejection(&runner_log(&[summary(&suffixed)], 2), 2);
        assert!(error.contains("unknown= 0 times"), "{error}");
    }

    #[test]
    fn a_missing_or_duplicate_final_summary_is_rejected() {
        // A clean summary logged through the host is not the final one.
        let clean = summary(CLEAN);
        let prefixed = format!("mev-runner: module[2]: {clean}");
        let error = rejection(&runner_log(&[prefixed], 2), 2);
        assert!(error.contains("0 module summaries"), "{error}");

        let error = rejection(&runner_log(&[clean.clone(), clean.clone()], 0), 0);
        assert!(error.contains("2 module summaries"), "{error}");

        // The summary must precede the final stats line.
        let mut late = runner_log(&[], 2);
        late.insert(late.len() - 1, clean);
        let error = rejection(&late, 2);
        assert!(error.contains("precedes mev_destroy"), "{error}");
    }
}

impl Drop for RunnerProc {
    fn drop(&mut self) {
        if self.status.is_none() {
            let _ = self.child.kill();
            let status = self.child.wait();
            log(format!(
                "runner {}: killed and reaped on drop ({status:?}); output {}",
                self.label,
                self.output.display()
            ));
        }
    }
}

/// Spawns runners until one is attached with a generation above `after`.
/// Only an explicit RateLimit reject (exit 2 with that diagnostic) is
/// retried; any other end before attaching fails.
fn attach_runner(ctx: &Ctx, label: &str, after: u64) -> (RunnerProc, u64) {
    let deadline = Instant::now() + REATTACH_LIMIT;
    let mut tries = 0u32;
    loop {
        tries += 1;
        let mut runner = RunnerProc::spawn(ctx, &format!("{label}-try{tries}"));
        loop {
            if let Some(status) = runner.try_exit() {
                let lines = runner.lines();
                let rate_limited = status.code() == Some(2)
                    && lines.iter().any(|line| {
                        line.starts_with("mev-runner: attach rejected with code")
                            && line.contains("RateLimit")
                    });
                assert!(
                    rate_limited,
                    "runner {label} try {tries} ended before attaching ({status}):\n{}",
                    lines.join("\n")
                );
                log(format!(
                    "runner {label} try {tries}: rejected by RateLimit, retrying"
                ));
                break;
            }
            let status = mev::admin_status();
            if status.attached
                && status.generation > after
                && runner.has_line(&format!(
                    "mev-runner: attached generation {}, ",
                    status.generation
                ))
            {
                log(format!(
                    "runner {label}: attached generation {} after {tries} tries",
                    status.generation
                ));
                return (runner, status.generation);
            }
            assert!(
                Instant::now() < deadline,
                "runner {label}: no attach within {REATTACH_LIMIT:?}"
            );
            thread::sleep(Duration::from_millis(50));
        }
        assert!(
            Instant::now() < deadline,
            "runner {label}: no attach within {REATTACH_LIMIT:?}"
        );
        thread::sleep(Duration::from_secs(1));
    }
}

// ------------------------------------------------------------ region identity

/// Device (major, minor) and inode of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FileKey {
    major: u64,
    minor: u64,
    ino: u64,
}

impl FileKey {
    fn of(meta: &fs::Metadata) -> Self {
        let dev = meta.dev();
        Self {
            major: ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff),
            minor: (dev & 0xff) | ((dev >> 12) & !0xff),
            ino: meta.ino(),
        }
    }
}

struct ChildMaps {
    exe: PathBuf,
    v: FileKey,
    r: FileKey,
    v_perms: BTreeSet<String>,
    r_perms: BTreeSet<String>,
}

/// The runner's executable, the module mapping and its single V and R.
fn child_maps(pid: u32, module: &Path) -> ChildMaps {
    let exe = fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    let maps = fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let module = module.to_str().unwrap();
    let (mut v, mut r) = (BTreeSet::new(), BTreeSet::new());
    let (mut v_perms, mut r_perms) = (BTreeSet::new(), BTreeSet::new());
    let mut module_mapped = false;
    for line in maps.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let path = fields[5..].join(" ");
        if path == module {
            module_mapped = true;
            continue;
        }
        let (keys, perms) = if path.starts_with("/memfd:mev-v") {
            (&mut v, &mut v_perms)
        } else if path.starts_with("/memfd:mev-r") {
            (&mut r, &mut r_perms)
        } else {
            continue;
        };
        let (major, minor) = fields[3].split_once(':').unwrap();
        keys.insert(FileKey {
            major: u64::from_str_radix(major, 16).unwrap(),
            minor: u64::from_str_radix(minor, 16).unwrap(),
            ino: fields[4].parse().unwrap(),
        });
        perms.insert(fields[1].to_string());
    }
    assert!(module_mapped, "runner {pid} does not map {module}:\n{maps}");
    assert_eq!(v.len(), 1, "runner {pid}: one V, got {v:?}");
    assert_eq!(r.len(), 1, "runner {pid}: one R, got {r:?}");
    ChildMaps {
        exe,
        v: v.pop_first().unwrap(),
        r: r.pop_first().unwrap(),
        v_perms,
        r_perms,
    }
}

/// This process's (the validator's) descriptor of the memfd `key`, opened
/// read-only.
fn own_memfd(name: &str, key: FileKey) -> (File, String) {
    for entry in fs::read_dir("/proc/self/fd").unwrap() {
        let path = entry.unwrap().path();
        let Ok(target) = fs::read_link(&path) else {
            continue;
        };
        if !target.to_string_lossy().starts_with(name) {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if FileKey::of(&meta) != key {
            continue;
        }
        let file = File::open(&path).unwrap();
        assert_eq!(
            FileKey::of(&file.metadata().unwrap()),
            key,
            "{path:?} changed"
        );
        return (file, format!("{} -> {}", path.display(), target.display()));
    }
    panic!("the validator holds no {name} with {key:?}");
}

fn read_u64(file: &File, offset: u64) -> u64 {
    let mut word = [0u8; 8];
    file.read_exact_at(&mut word, offset)
        .unwrap_or_else(|error| panic!("read at {offset}: {error}"));
    u64::from_le_bytes(word)
}

// ----------------------------------------------------------------- observer

/// A record the runner consumed, copied out of V.
struct Rec {
    ring: u32,
    cursor: u64,
    kind: u16,
    payload: Vec<u8>,
}

impl Rec {
    fn parse(&self) -> FeedRecord<'_> {
        FeedRecord::parse_exact(self.kind, &self.payload).unwrap()
    }
}

/// A consumed write of a bank: a standalone Clock `ACCOUNT_WRITE` (with
/// the slot its data decodes to) or a `TX_COMMIT`.
#[derive(Clone, Copy, Debug)]
struct BankWrite {
    clock_slot: Option<u64>,
    commit_seq: u64,
    publish_ns: u64,
    ring: u32,
    cursor: u64,
}

/// A consumed `Created` event.
#[derive(Clone, Copy, Debug)]
struct Created {
    publish_ns: u64,
    ring: u32,
    cursor: u64,
}

enum StatusCheck {
    Equal,
    NotFrozenYet,
    Skip,
}

/// Compares a `BANK_STATUS` with the matching bank: same bank id at its
/// slot and, for a status taken at the bank's last tick of a frozen bank,
/// the same parent, height, ticks and blockhash, and a root no later than
/// the forks' root.
fn check_status(cluster: &LocalCluster, status: &BankStatus) -> StatusCheck {
    let forks = cluster.bank_forks();
    let forks = forks.read().unwrap();
    let Some(bank) = forks.get(status.prefix.slot) else {
        return StatusCheck::Skip;
    };
    assert_eq!(status.prefix.bank_id, u64::from(bank.bank_id()));
    if status.tick_height != bank.max_tick_height() {
        return StatusCheck::Skip;
    }
    if !bank.is_frozen() {
        return StatusCheck::NotFrozenYet;
    }
    assert_eq!(status.parent_slot, bank.parent_slot());
    assert_eq!(status.block_height, bank.block_height());
    assert_eq!(status.max_tick_height, bank.max_tick_height());
    assert_eq!(status.last_blockhash, bank.last_blockhash().to_bytes());
    assert!(status.root_slot <= forks.root());
    StatusCheck::Equal
}

#[derive(Clone, Copy, Default)]
struct RingCopy {
    /// Cursor copied up to (a runner tail); `None` before the first copy.
    next: Option<u64>,
    epoch_start: u64,
    bytes: u64,
    chunks: u64,
}

/// Passive reader of one generation's consumed records.
struct Observer {
    label: String,
    generation: u64,
    layout: Layout,
    v: File,
    r: File,
    clock: [u8; 32],
    rings: Vec<RingCopy>,
    records: Vec<Rec>,
    counts: BTreeMap<u16, u64>,
    samples: u64,
    /// Raw copied chunks: per chunk five little-endian `u64` (ring id, from,
    /// tail, head after the copy, len), then `len` bytes as copied from V.
    raw: BufWriter<File>,
    index: BufWriter<File>,
    pending_statuses: Vec<BankStatus>,
    status_matches: Vec<(u64, u64)>,
    /// By (slot, bank id).
    created: BTreeMap<(u64, u64), Created>,
    bank_writes: BTreeMap<(u64, u64), Vec<BankWrite>>,
    /// `SUBSCRIPTION_ACTIVE`: (sub_version, publish_ns).
    activations: Vec<(u64, u64)>,
}

impl Observer {
    fn new(ctx: &Ctx, label: &str, generation: u64, v: File, r: File) -> Self {
        let layout = ctx.layout;
        assert_eq!(v.metadata().unwrap().len(), layout.v_bytes(), "V size");
        assert_eq!(r.metadata().unwrap().len(), layout.r_bytes(), "R size");
        assert_eq!(read_u64(&v, V_MAGIC), MAGIC, "V magic");
        assert_eq!(read_u64(&v, V_GENERATION), generation, "V generation");
        let mut index = BufWriter::new(
            File::create(ctx.evidence.join(format!("{label}-records.txt"))).unwrap(),
        );
        writeln!(
            index,
            "# copy lines: sample, time, ring, from, tail, head_after; record lines: ring, \
             cursor, kind, flags, seq, len, prefix words (publish_ns slot bank_id commit_seq)"
        )
        .unwrap();
        Self {
            label: label.to_string(),
            generation,
            layout,
            v,
            r,
            clock: solana_sdk_ids::sysvar::clock::id().to_bytes(),
            rings: vec![RingCopy::default(); layout.query_rsp_ring_id() as usize + 1],
            records: Vec::new(),
            counts: BTreeMap::new(),
            samples: 0,
            raw: BufWriter::new(
                File::create(ctx.evidence.join(format!("{label}-rings.bin"))).unwrap(),
            ),
            index,
            pending_statuses: Vec::new(),
            status_matches: Vec::new(),
            created: BTreeMap::new(),
            bank_writes: BTreeMap::new(),
            activations: Vec::new(),
        }
    }

    /// One look at every ring, then the `BANK_STATUS` comparisons.
    fn sample(&mut self, cluster: &LocalCluster) {
        self.samples += 1;
        for ring_id in 0..=self.layout.query_rsp_ring_id() {
            self.sample_ring(ring_id);
        }
        let pending = std::mem::take(&mut self.pending_statuses);
        for status in pending {
            match check_status(cluster, &status) {
                StatusCheck::Equal => self
                    .status_matches
                    .push((status.prefix.slot, status.prefix.bank_id)),
                StatusCheck::NotFrozenYet => self.pending_statuses.push(status),
                StatusCheck::Skip => {}
            }
        }
    }

    fn epoch(&self, header: u64) -> (u64, u64, u64) {
        (
            read_u64(&self.v, header + HDR_EPOCH_GEN),
            read_u64(&self.v, header + HDR_EPOCH_START_HEAD),
            read_u64(&self.v, header + HDR_HEAD),
        )
    }

    fn sample_ring(&mut self, ring_id: u32) {
        let index = ring_id as usize;
        let header = self.layout.ring_header_offset(ring_id).unwrap();
        let (data, capacity) = self.layout.ring_data(ring_id).unwrap();
        let tail_offset = self.layout.ring_tail_offset(ring_id).unwrap() + SLOT_TAIL;

        let generation = read_u64(&self.v, header + HDR_EPOCH_GEN);
        if generation != self.generation {
            assert!(
                self.rings[index].next.is_none(),
                "{}: ring {ring_id} left generation {} for {generation}",
                self.label,
                self.generation
            );
            return; // Not activated for this session (yet).
        }
        let start = read_u64(&self.v, header + HDR_EPOCH_START_HEAD);
        // The tail first, then the head: the head only grows, so tail <= head.
        let tail = read_u64(&self.r, tail_offset);
        let head = read_u64(&self.v, header + HDR_HEAD);
        if tail < start {
            return; // Active, but the runner has not mirrored its tail yet.
        }
        let from = self.rings[index].next.unwrap_or(start);
        assert!(
            start <= from && from <= tail && tail <= head,
            "{} ring {ring_id}: epoch start {start}, copied to {from}, tail {tail}, head {head}",
            self.label
        );
        if tail > from {
            let len = tail - from;
            assert!(len <= capacity, "ring {ring_id}: {len} bytes behind");
            let mut bytes = vec![0u8; len as usize];
            let offset = from & (capacity - 1);
            let first = len.min(capacity - offset) as usize;
            self.v
                .read_exact_at(&mut bytes[..first], data + offset)
                .unwrap();
            if first < bytes.len() {
                self.v.read_exact_at(&mut bytes[first..], data).unwrap();
            }
            let (generation_after, start_after, head_after) = self.epoch(header);
            assert_eq!(
                (generation_after, start_after),
                (generation, start),
                "{} ring {ring_id}: epoch changed during a copy",
                self.label
            );
            // A reservation (at most capacity / 4, plus a closing PAD) may
            // be written before the head moves: keep half a ring clear.
            assert!(
                head_after - from <= capacity / 2,
                "{} ring {ring_id}: window possibly overwritten: copied [{from}, {tail}) but the \
                 head reached {head_after} (capacity {capacity}, bound capacity / 2)",
                self.label
            );
            for word in [u64::from(ring_id), from, tail, head_after, len] {
                self.raw.write_all(&word.to_le_bytes()).unwrap();
            }
            self.raw.write_all(&bytes).unwrap();
            writeln!(
                self.index,
                "copy sample={} t={:.3} ring={ring_id} from={from} tail={tail} \
                 head_after={head_after}",
                self.samples,
                START.get().unwrap().elapsed().as_secs_f64()
            )
            .unwrap();
            self.parse_chunk(ring_id, from, capacity, &bytes);
            let ring = &mut self.rings[index];
            ring.bytes += len;
            ring.chunks += 1;
        }
        let ring = &mut self.rings[index];
        ring.next = Some(tail);
        ring.epoch_start = start;
    }

    /// Frames a copied, consumed range: 16-byte aligned records that never
    /// cross the end of the ring, `PAD` skipped, each payload parsed.
    fn parse_chunk(&mut self, ring_id: u32, from: u64, capacity: u64, bytes: &[u8]) {
        let mut pos = 0usize;
        while pos < bytes.len() {
            let cursor = from + pos as u64;
            assert!(
                pos + 16 <= bytes.len(),
                "ring {ring_id} @{cursor}: partial header"
            );
            let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
            let header = RecordHeader::from_words([word(pos), word(pos + 8)]);
            let len = u64::from(header.len);
            let offset = cursor & (capacity - 1);
            assert!(
                len >= HEADER_BYTES
                    && len.is_multiple_of(16)
                    && offset + len <= capacity
                    && pos as u64 + len <= bytes.len() as u64,
                "ring {ring_id} @{cursor}: bad record framing {header:?}"
            );
            let end = pos + len as usize;
            if header.kind != KIND_PAD {
                assert!(
                    len <= capacity / 4,
                    "ring {ring_id} @{cursor}: oversized {header:?}"
                );
                let payload = bytes[pos + 16..end].to_vec();
                let prefix: Vec<u64> = (0..4)
                    .filter(|i| payload.len() >= 8 * (i + 1))
                    .map(|i| u64::from_le_bytes(payload[8 * i..8 * i + 8].try_into().unwrap()))
                    .collect();
                writeln!(
                    self.index,
                    "rec ring={ring_id} cursor={cursor} kind={} flags={} seq={} len={len} \
                     prefix={prefix:?}",
                    header.kind, header.flags, header.seq
                )
                .unwrap();
                let rec = Rec {
                    ring: ring_id,
                    cursor,
                    kind: header.kind,
                    payload,
                };
                self.note(&rec);
                self.records.push(rec);
            }
            pos = end;
        }
    }

    /// Parses `rec` (a parse error fails the test) and keeps what the
    /// witnesses need.
    fn note(&mut self, rec: &Rec) {
        let parsed = FeedRecord::parse_exact(rec.kind, &rec.payload).unwrap_or_else(|error| {
            panic!(
                "{} ring {} @{}: kind {} does not parse: {error:?}",
                self.label, rec.ring, rec.cursor, rec.kind
            )
        });
        *self.counts.entry(rec.kind).or_default() += 1;
        let at = format!("{} ring {} @{}", self.label, rec.ring, rec.cursor);
        match parsed {
            FeedRecord::BankStatus(status) => self.pending_statuses.push(status),
            FeedRecord::BankEvent(event)
                if matches!(event.kind(), Some(BankEventKind::Created)) =>
            {
                assert_eq!(rec.ring, RING_EVENTS, "{at}: Created off the events ring");
                self.created.insert(
                    (event.prefix.slot, event.prefix.bank_id),
                    Created {
                        publish_ns: event.prefix.publish_ns,
                        ring: rec.ring,
                        cursor: rec.cursor,
                    },
                );
            }
            FeedRecord::AccountWrite(write) if write.write.fixed.pubkey == self.clock => {
                assert_eq!(
                    rec.ring, RING_STANDALONE_STORES,
                    "{at}: Clock write off the standalone-store ring"
                );
                let data = write.write.data();
                assert!(
                    data.len() >= 8,
                    "{at}: Clock write without its slot: {data:?}"
                );
                self.bank_writes
                    .entry((write.prefix.slot, write.prefix.bank_id))
                    .or_default()
                    .push(BankWrite {
                        clock_slot: Some(u64::from_le_bytes(data[..8].try_into().unwrap())),
                        commit_seq: write.prefix.commit_seq,
                        publish_ns: write.prefix.publish_ns,
                        ring: rec.ring,
                        cursor: rec.cursor,
                    });
            }
            FeedRecord::TxCommit(tx) => {
                assert!(
                    (FIRST_POOL_RING..self.layout.query_rsp_ring_id()).contains(&rec.ring),
                    "{at}: TX_COMMIT off the pool rings"
                );
                self.bank_writes
                    .entry((tx.fixed.prefix.slot, tx.fixed.prefix.bank_id))
                    .or_default()
                    .push(BankWrite {
                        clock_slot: None,
                        commit_seq: tx.fixed.prefix.commit_seq,
                        publish_ns: tx.fixed.prefix.publish_ns,
                        ring: rec.ring,
                        cursor: rec.cursor,
                    });
            }
            FeedRecord::SubscriptionActive(active) => self
                .activations
                .push((active.sub_version, active.prefix.publish_ns)),
            _ => {}
        }
    }

    fn count(&self, kind: u16) -> u64 {
        self.counts.get(&kind).copied().unwrap_or(0)
    }

    /// The consumed `TX_COMMIT` of `signature`, checked: executed, the
    /// recipient's post-transfer lamports, the funder among the writes.
    fn find_tx(&self, signature: &[u8], ctx: &Ctx, lamports: u64) -> Option<String> {
        let mut found = Vec::new();
        for rec in self.records.iter().filter(|rec| rec.kind == KIND_TX_COMMIT) {
            let FeedRecord::TxCommit(tx) = rec.parse() else {
                unreachable!()
            };
            if tx.fixed.signature[..] != *signature {
                continue;
            }
            assert_eq!(tx.fixed.err_code, 0, "the transfer failed: {:?}", tx.fixed);
            let writes: Vec<_> = tx.writes().collect();
            let recipient = writes
                .iter()
                .find(|write| write.fixed.pubkey == ctx.recipient.to_bytes())
                .expect("the recipient among the TX_COMMIT writes");
            assert_eq!(
                recipient.fixed.lamports, lamports,
                "recipient lamports after the transfer"
            );
            let funder = writes
                .iter()
                .find(|write| write.fixed.pubkey == ctx.funder.to_bytes())
                .expect("the funder among the TX_COMMIT writes");
            found.push(format!(
                "ring {} @{} slot {} bank_id {} commit_seq {} publish_ns {} fee {} writes {} \
                 recipient lamports {} funder lamports {}",
                rec.ring,
                rec.cursor,
                tx.fixed.prefix.slot,
                tx.fixed.prefix.bank_id,
                tx.fixed.prefix.commit_seq,
                tx.fixed.prefix.publish_ns,
                tx.fixed.fee,
                writes.len(),
                recipient.fixed.lamports,
                funder.fixed.lamports
            ));
        }
        assert!(found.len() <= 1, "the signature committed twice: {found:?}");
        found.pop()
    }

    /// Banks born after the subscription became active (`Created` published
    /// after `activation_ns`, so the new filter applied to the whole bank)
    /// with a consumed `Created` and at least one consumed Clock write. For
    /// each: the first observed Clock write (lowest `commit_seq`) decodes
    /// the bank's slot, and `Created` was published no later than the
    /// earliest consumed write of the bank, Clock `ACCOUNT_WRITE` or
    /// `TX_COMMIT`. Publish times only: no callback order across rings.
    fn first_writes(&self, activation_ns: u64) -> Vec<String> {
        let mut banks = Vec::new();
        for (&(slot, bank_id), created) in &self.created {
            if created.publish_ns <= activation_ns {
                continue;
            }
            let Some(writes) = self.bank_writes.get(&(slot, bank_id)) else {
                continue;
            };
            let Some(clock) = writes
                .iter()
                .filter(|write| write.clock_slot.is_some())
                .min_by_key(|write| write.commit_seq)
            else {
                continue;
            };
            assert_eq!(
                clock.clock_slot,
                Some(slot),
                "Clock of bank {slot}/{bank_id} decodes another slot"
            );
            let earliest = writes.iter().min_by_key(|write| write.publish_ns).unwrap();
            assert!(
                created.publish_ns <= earliest.publish_ns,
                "bank {slot}/{bank_id}: Created published at {} after a write of the bank \
                 published at {} ({earliest:?})",
                created.publish_ns,
                earliest.publish_ns
            );
            let what = |write: &BankWrite| {
                if write.clock_slot.is_some() {
                    "Clock ACCOUNT_WRITE"
                } else {
                    "TX_COMMIT"
                }
            };
            let later: Vec<String> = writes
                .iter()
                .filter(|write| write.commit_seq != clock.commit_seq)
                .map(|write| format!("{}@ring{}:{}", what(write), write.ring, write.publish_ns))
                .collect();
            banks.push(format!(
                "slot {slot} bank_id {bank_id}: Created (ring {} @{}) publish_ns {} > activation \
                 {activation_ns}; first observed Clock write commit_seq {} (ring {} @{}, \
                 clock.slot {slot}) publish_ns {}; earliest consumed write of the bank {} (ring \
                 {} @{}) publish_ns {}, gap +{} ns; other writes (observation only): {later:?}",
                created.ring,
                created.cursor,
                created.publish_ns,
                clock.commit_seq,
                clock.ring,
                clock.cursor,
                clock.publish_ns,
                what(earliest),
                earliest.ring,
                earliest.cursor,
                earliest.publish_ns,
                earliest.publish_ns - created.publish_ns,
            ));
        }
        banks
    }

    fn inbound_heads(&self) -> (u64, u64) {
        (
            read_u64(&self.r, self.layout.inject_header_offset() + HDR_HEAD),
            read_u64(&self.r, self.layout.query_req_header_offset() + HDR_HEAD),
        )
    }

    fn report(&mut self) {
        self.raw.flush().unwrap();
        self.index.flush().unwrap();
        let rings: Vec<String> = self
            .rings
            .iter()
            .enumerate()
            .filter(|(_, ring)| ring.next.is_some())
            .map(|(id, ring)| {
                format!(
                    "{id}:start={},copied_to={},bytes={},chunks={}",
                    ring.epoch_start,
                    ring.next.unwrap(),
                    ring.bytes,
                    ring.chunks
                )
            })
            .collect();
        log(format!(
            "{} generation {}: {} samples, {} records consumed and copied, kinds {:?}, active \
             rings [{}], frozen-bank status matches {}, sub_versions activated {:?}",
            self.label,
            self.generation,
            self.samples,
            self.records.len(),
            self.counts,
            rings.join(" "),
            self.status_matches.len(),
            self.activations
        ));
    }
}

// ------------------------------------------------------- module and runner

fn field(line: &str, key: &str) -> u64 {
    line.split_whitespace()
        .find_map(|word| word.strip_prefix(key)?.strip_prefix('='))
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("no {key}= in {line:?}"))
}

struct ModuleReport {
    records: String,
    state: String,
    changed: String,
    echo: String,
}

/// The second complete placeholder report that starts after line `from`:
/// the first may have been computed before the last ring sample.
fn module_report(runner: &RunnerProc, from: usize) -> ModuleReport {
    let mut report = None;
    wait(
        "a module report computed after the last ring sample",
        Duration::from_secs(15),
        || {
            let lines = runner.lines();
            let starts: Vec<usize> = (from..lines.len())
                .filter(|&at| lines[at].contains("placeholder: up="))
                .collect();
            let Some(&start) = starts.get(1) else {
                return false;
            };
            let find = |tag: &str| {
                lines[start..]
                    .iter()
                    .find(|line| line.contains(tag))
                    .cloned()
            };
            if let (Some(records), Some(state), Some(changed), Some(echo)) = (
                find("placeholder: up="),
                find("placeholder: state "),
                find("placeholder: changed "),
                find("placeholder: echo "),
            ) {
                report = Some(ModuleReport {
                    records,
                    state,
                    changed,
                    echo,
                });
                return true;
            }
            false
        },
    );
    report.unwrap()
}

/// Module counters against the consumed records: every wanted kind was
/// consumed and called back at least as often as copied, the activation
/// barrier counted, no parse error, nothing injected.
fn check_module(observer: &Observer, report: &ModuleReport) {
    for (kind, name) in WANTED {
        let copied = observer.count(kind);
        let called = field(&report.records, name);
        log(format!(
            "{name}: copied {copied}, module callbacks {called}"
        ));
        assert!(copied > 0, "no consumed {name}");
        assert!(
            called >= copied,
            "{name}: {called} callbacks < {copied} consumed records"
        );
    }
    assert!(
        observer.count(KIND_SUBSCRIPTION_ACTIVE) > 0,
        "no SUBSCRIPTION_ACTIVE consumed"
    );
    // Same version: every kind known, every body exact (design 28.2
    // item 5).
    assert_eq!(field(&report.records, "unknown"), 0);
    assert_eq!(field(&report.records, "ignored_trailing"), 0);
    assert_eq!(field(&report.records, "parse_errors"), 0);
    assert!(
        field(&report.state, "barriers") >= 1,
        "no activation barrier"
    );
    assert_eq!(field(&report.echo, "injected"), 0);
    log(format!("module report: {}", report.records));
    log(format!("module report: {}", report.state));
    // `GetChangedAccounts` (protocol 1.2) against the real bank forks and
    // write cache: the session has the request, and the one from below
    // the root was answered, completely or as not available (the root
    // that far back may already be flushed).
    let changed = |name: &str| field(&report.changed, name);
    assert_eq!(changed("unavailable"), 0, "{}", report.changed);
    assert_eq!(changed("timeouts"), 0, "{}", report.changed);
    assert!(changed("asked") >= 1, "{}", report.changed);
    assert!(
        changed("complete") + changed("not_available") + changed("aborted") >= 1,
        "{}",
        report.changed
    );
    assert_eq!(changed("aborted"), 0, "{}", report.changed);
    log(format!("module report: {}", report.changed));
    log(format!("module report: {}", report.echo));
}

/// The runner's final counters against the consumed records.
fn check_runner(observer: &Observer, line: &str) {
    let kinds: BTreeMap<u16, u64> = line
        .split_once("kinds=[")
        .and_then(|(_, rest)| rest.split_once(']'))
        .unwrap()
        .0
        .split_whitespace()
        .filter_map(|word| {
            let (kind, count) = word.split_once(':')?;
            Some((kind.parse().ok()?, count.parse().ok()?))
        })
        .collect();
    let copied = observer.records.len() as u64;
    let accepted = field(line, "accepted");
    let completed = field(line, "completed_records");
    log(format!(
        "runner final: accepted {accepted} completed_records {completed} undelivered {} dropped \
         {} loss_unknown {} completed_losses {} kinds {kinds:?}; copied {copied}",
        field(line, "undelivered"),
        field(line, "dropped"),
        field(line, "loss_unknown"),
        field(line, "completed_losses"),
    ));
    assert!(accepted >= copied, "accepted {accepted} < copied {copied}");
    assert!(
        completed >= copied,
        "completed {completed} < copied {copied}"
    );
    for (kind, name) in WANTED {
        let delivered = kinds.get(&kind).copied().unwrap_or(0);
        assert!(
            delivered >= observer.count(kind),
            "{name}: runner delivered {delivered} < {} consumed",
            observer.count(kind)
        );
    }
}

// ------------------------------------------------------------ chain oracle

#[derive(Clone, Copy, Debug)]
struct Progress {
    root: u64,
    tick_height: u64,
}

fn progress(cluster: &LocalCluster) -> Progress {
    let forks = cluster.bank_forks();
    let forks = forks.read().unwrap();
    Progress {
        root: forks.root(),
        tick_height: forks.working_bank().tick_height(),
    }
}

fn rooted_balance(cluster: &LocalCluster, who: &Pubkey) -> u64 {
    cluster
        .bank_forks()
        .read()
        .unwrap()
        .root_bank()
        .get_balance(who)
}

/// Sends a signed transfer to the validator's own QUIC TPU and waits until
/// it is processed; returns the transaction as finally signed.
fn send_transfer(
    rpc: &RpcClient,
    tpu: SocketAddr,
    funder: &Keypair,
    to: &Pubkey,
    lamports: u64,
) -> Transaction {
    let (blockhash, _) = rpc
        .get_latest_blockhash_with_commitment(CommitmentConfig::processed())
        .unwrap();
    let mut tx = system_transaction::transfer(funder, to, lamports, blockhash);
    TpuSender::new()
        .send_transaction_with_retries(tpu, rpc, &[funder], &mut tx, 10)
        .unwrap();
    tx
}

/// After a transfer: the signature succeeded, the RPC and the rooted bank
/// show `expected`, and the root and tick height moved past `base`, taken
/// by the caller at the start of the phase under test. `sample` runs every
/// round.
fn confirm(
    cluster: &LocalCluster,
    rpc: &RpcClient,
    ctx: &Ctx,
    tx: &Transaction,
    expected: u64,
    base: Progress,
    mut sample: impl FnMut(),
) {
    let signature = tx.signatures[0];
    let status = rpc
        .get_signature_status_with_commitment(&signature, CommitmentConfig::processed())
        .unwrap();
    assert!(
        matches!(status, Some(Ok(()))),
        "signature {signature}: {status:?}"
    );
    let processed = rpc
        .get_balance_with_commitment(&ctx.recipient, CommitmentConfig::processed())
        .unwrap()
        .value;
    assert_eq!(processed, expected, "RPC processed balance");
    wait("the transfer to be rooted", STEP, || {
        sample();
        rooted_balance(cluster, &ctx.recipient) == expected
    });
    let mut now = progress(cluster);
    wait("root and tick height to advance", STEP, || {
        sample();
        now = progress(cluster);
        now.root > base.root && now.tick_height > base.tick_height
    });
    let root = cluster.bank_forks().read().unwrap().root_bank();
    log(format!(
        "signature {signature}: ok; recipient {} balance {expected} (RPC processed and rooted \
         bank {}); root bank signature status (slot, result): {:?}; progress {base:?} -> {now:?}",
        ctx.recipient,
        root.slot(),
        root.get_signature_status_slot(&signature)
    ));
}

// ------------------------------------------------------------ attached phase

struct Attached {
    runner: RunnerProc,
    generation: u64,
    observer: Observer,
    v: FileKey,
    r: FileKey,
}

fn attach(ctx: &Ctx, label: &str, after: u64) -> Attached {
    let (runner, generation) = attach_runner(ctx, label, after);
    let maps = child_maps(runner.pid(), &ctx.module);
    assert_eq!(maps.exe, ctx.runner, "the runner executable");
    let (v, v_fd) = own_memfd("/memfd:mev-v", maps.v);
    let (r, r_fd) = own_memfd("/memfd:mev-r", maps.r);
    log(format!(
        "{label}: runner pid {} exe {} maps {}; V {:?} perms {:?} = validator {v_fd}; R {:?} \
         perms {:?} = validator {r_fd}",
        runner.pid(),
        maps.exe.display(),
        ctx.module.display(),
        maps.v,
        maps.v_perms,
        maps.r,
        maps.r_perms
    ));
    let observer = Observer::new(ctx, label, generation, v, r);
    Attached {
        runner,
        generation,
        observer,
        v: maps.v,
        r: maps.r,
    }
}

/// Activation, one signed transfer, and every per-record witness of the
/// generation; ends with a final sample and a module report computed after
/// it.
#[allow(clippy::too_many_arguments)]
fn witness(
    cluster: &LocalCluster,
    ctx: &Ctx,
    attached: &mut Attached,
    rpc: &RpcClient,
    tpu: SocketAddr,
    funder: &Keypair,
    amount: u64,
    expected: u64,
) {
    let observer = &mut attached.observer;
    let mut activation = None;
    wait("the activation barrier (SUBSCRIPTION_ACTIVE)", STEP, || {
        observer.sample(cluster);
        let sub_version = mev::admin_status().sub_version;
        activation = observer
            .activations
            .iter()
            .find(|(version, _)| Some(*version) == sub_version)
            .copied();
        activation.is_some()
    });
    let (sub_version, activation_ns) = activation.unwrap();
    // Progress is measured from here: entirely within this attachment.
    let base = progress(cluster);
    log(format!(
        "generation {} activated sub_version {sub_version} (SUBSCRIPTION_ACTIVE publish_ns \
         {activation_ns}); progress base {base:?}",
        attached.generation
    ));

    let tx = thread::scope(|scope| {
        let sender = scope.spawn(|| send_transfer(rpc, tpu, funder, &ctx.recipient, amount));
        while !sender.is_finished() {
            observer.sample(cluster);
            thread::sleep(Duration::from_millis(20));
        }
        sender
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    });
    let signature = tx.signatures[0];
    log(format!(
        "transfer {amount} lamports {} -> {}: signature {signature}",
        ctx.funder, ctx.recipient
    ));

    let mut found = None;
    wait("the transfer's TX_COMMIT to be consumed", STEP, || {
        observer.sample(cluster);
        found = observer.find_tx(signature.as_ref(), ctx, expected);
        found.is_some()
    });
    log(format!("TX_COMMIT of {signature}: {}", found.unwrap()));
    confirm(cluster, rpc, ctx, &tx, expected, base, || {
        observer.sample(cluster)
    });
    wait(
        "a frozen-bank BANK_STATUS and a bank created after activation with its Clock write",
        STEP,
        || {
            observer.sample(cluster);
            !observer.status_matches.is_empty() && !observer.first_writes(activation_ns).is_empty()
        },
    );

    if lock_metrics() {
        // Keep the session live long enough for at least two `mev-feed`
        // periods (2 s) with this generation at both ends, still sampling.
        let generation = attached.generation;
        log(format!(
            "LOCK-METRICS-HOLD start generation={generation} secs={}",
            LOCK_METRICS_HOLD.as_secs_f64()
        ));
        let until = Instant::now() + LOCK_METRICS_HOLD;
        while Instant::now() < until {
            observer.sample(cluster);
            let status = mev::admin_status();
            assert!(
                status.attached && status.generation == generation,
                "generation {generation} left during the hold: {status:?}"
            );
            assert!(
                attached.runner.try_exit().is_none(),
                "the runner of generation {generation} exited during the hold"
            );
            thread::sleep(Duration::from_millis(20));
        }
        log(format!("LOCK-METRICS-HOLD end generation={generation}"));
    }

    observer.sample(cluster);
    let from = attached.runner.line_count();
    let (inject_head, query_head) = observer.inbound_heads();
    log(format!(
        "last ring sample {}; inbound heads in R: inject {inject_head} query-request {query_head}",
        observer.samples
    ));
    assert_eq!(inject_head, 0, "nothing was injected");
    let report = module_report(&attached.runner, from);
    check_module(observer, &report);
    for bank in observer.first_writes(activation_ns) {
        log(bank);
    }
    log(format!(
        "BANK_STATUS equal to frozen banks (slot, bank_id): {:?}",
        observer.status_matches
    ));
    observer.report();
}

// --------------------------------------------------------------------- test

#[test]
#[ignore = "opt-in: needs MEV_LIVE_RUNNER and MEV_LIVE_MODULE"]
fn mev_live_two_generations() {
    START.get_or_init(Instant::now);
    let runner = artifact(ENV_RUNNER);
    let module = artifact(ENV_MODULE);
    let evidence = match std::env::var_os(ENV_EVIDENCE) {
        Some(dir) => PathBuf::from(dir),
        None => std::env::temp_dir().join(format!("mev-live-evidence-{}", std::process::id())),
    };
    fs::create_dir_all(&evidence).unwrap();
    HARNESS_LOG
        .set(Mutex::new(
            File::create(evidence.join("harness.log")).unwrap(),
        ))
        .unwrap();
    phase("setup");
    log(format!(
        "runner {}, module {}, evidence {}",
        runner.display(),
        module.display(),
        evidence.display()
    ));

    let cpus = allowed_cpus();
    assert!(cpus.len() >= 2, "need two allowed CPUs, have {cpus:?}");
    let (poh_cpu, runner_cpu) = (cpus[0], cpus[1]);
    log(format!(
        "allowed CPUs {cpus:?}: PoH on {poh_cpu}, runner on {runner_cpu}"
    ));

    // Created private: the host refuses a socket directory that group or
    // other can write to, which a umask of 0002 would otherwise leave.
    let socket_dir = tempfile::Builder::new()
        .prefix("mevl")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let socket_dir_mode = fs::metadata(socket_dir.path()).unwrap().mode() & 0o777;
    assert_eq!(socket_dir_mode, 0o700, "{socket_dir_mode:o}");
    let socket = socket_dir.path().join("s");
    assert!(
        socket.as_os_str().len() < 100,
        "socket path too long: {socket:?}"
    );
    if lock_metrics() {
        // Before startup: `mev-feed` datapoints are logged locally by the
        // metrics agent (`RUST_LOG`, see the crate docs).
        agave_logger::setup();
        log(format!(
            "{ENV_LOCK_METRICS}=1: logger installed, RUST_LOG={:?}, SOLANA_METRICS_CONFIG set: {}",
            std::env::var("RUST_LOG").ok(),
            std::env::var_os("SOLANA_METRICS_CONFIG").is_some()
        ));
    }
    let mev_config = MevConfig {
        feed_rings: Some(FEED_RINGS),
        feed_ring_bytes: FEED_RING_BYTES,
        ..MevConfig::new(socket.clone())
    };
    let layout = Layout::new(&mev_config.layout()).unwrap();

    let config = ValidatorConfig {
        poh_pinned_cpu_core: Some(poh_cpu),
        mev: Some(mev_config),
        ..ValidatorConfig::default_for_test()
    };
    let mut cluster_config = ClusterConfig {
        node_stakes: vec![NODE_STAKE],
        validator_configs: make_identical_validator_configs(&config, 1),
        ..ClusterConfig::default()
    };
    let mut cluster = LocalCluster::new(&mut cluster_config, SocketAddrSpace::Unspecified);
    let identity = *cluster.entry_point_info.pubkey();
    let ledger = cluster.validators[&identity].info.ledger_path.clone();
    let socket_ino = fs::metadata(&socket).unwrap().ino();
    let status = admin_snapshot("setup");
    assert!(status.configured && !status.attached, "{status:?}");
    log(format!(
        "validator {identity}, ledger {}, socket {} inode {socket_ino}",
        ledger.display(),
        socket.display()
    ));

    let rpc = cluster.build_rpc_client(&identity).unwrap();
    let tpu = cluster
        .get_contact_info(&identity)
        .unwrap()
        .tpu(Protocol::QUIC)
        .expect("the validator's QUIC TPU");
    let funder = &cluster.funding_keypair;
    let recipient = Keypair::new().pubkey();
    let rent = rpc.get_minimum_balance_for_rent_exemption(0).unwrap();
    let amounts = [rent + 1_111, 2_222, 3_333];
    let expected = [
        amounts[0],
        amounts[0] + amounts[1],
        amounts[0] + amounts[1] + amounts[2],
    ];
    let ctx = Ctx {
        runner,
        module,
        socket: socket.clone(),
        evidence: evidence.clone(),
        runner_cpu,
        layout,
        accounts: format!(
            "accounts={},{}",
            hex(&solana_sdk_ids::sysvar::clock::id().to_bytes()),
            hex(&recipient.to_bytes())
        ),
        recipient,
        funder: funder.pubkey(),
        sets: Vec::new(),
    };
    log(format!(
        "recipient {recipient} (rent-exempt minimum {rent}); amounts {amounts:?}, expected \
         balances {expected:?}; {}",
        ctx.accounts
    ));
    let start = progress(&cluster);
    let mut now = start;
    wait("the validator to root slots", STEP, || {
        now = progress(&cluster);
        now.root > start.root && now.tick_height > start.tick_height
    });
    log(format!("progress at start {start:?} -> {now:?}"));

    // The pre-generation-1 bracket of the lock metrics report.
    let pre = admin_snapshot("pre-gen1-attach");
    assert!(!pre.attached, "{pre:?}");

    // Generation 1, ended by an administrative detach.
    phase("gen1-attached");
    let mut first = attach(&ctx, "gen1", 0);
    witness(
        &cluster,
        &ctx,
        &mut first,
        &rpc,
        tpu,
        funder,
        amounts[0],
        expected[0],
    );
    let before = admin_snapshot("before-detach");
    assert!(before.attached && before.generation == first.generation);
    phase("gen1-detach");
    let detach = mev::admin_detach();
    log(format!("admin detach: {detach:?}"));
    assert!(detach.configured && detach.requested);
    assert_eq!(detach.generation, first.generation);
    let status = first.runner.wait_exit(RUNNER_EXIT_LIMIT);
    assert_eq!(
        status.code(),
        Some(2),
        "admin detach ends the runner with 2"
    );
    check_runner(&first.observer, &first.runner.final_stats(2));
    // Protocol 1.3: the validator's shred version, as gossip shows it, is
    // what the runner read from the Welcome and what the module found in
    // its host table.
    let shred_version = rpc
        .get_cluster_nodes()
        .unwrap()
        .into_iter()
        .find(|node| node.pubkey == identity.to_string())
        .and_then(|node| node.shred_version)
        .expect("the validator's shred version in gossip");
    assert_ne!(shred_version, 0);
    let lines = first.runner.lines();
    let minor = mev_api::control::PROTOCOL_MINOR;
    let expected_prefix =
        format!("mev-runner: generation 1 runs protocol 1.{minor} (validator 1.{minor})");
    let stated = format!(", shred version {shred_version}");
    assert!(
        lines
            .iter()
            .any(|line| { line.starts_with(&expected_prefix) && line.ends_with(&stated) }),
        "no line of the runner states shred version {shred_version}"
    );
    let handed = format!(" shred_version={shred_version}");
    assert!(
        lines
            .iter()
            .any(|line| line.contains("placeholder: generation=1 ") && line.ends_with(&handed)),
        "the module did not get shred version {shred_version}"
    );
    log(format!(
        "shred version {shred_version}: in gossip, in the Welcome and in the module's host table"
    ));
    wait("the host to drop session 1", STEP, || {
        !mev::admin_status().attached
    });
    admin_snapshot("after-gen1-detach");

    // Detached: the validator keeps working without a consumer.
    phase("detached");
    let status = mev::admin_status();
    assert!(!status.attached, "{status:?}");
    // Progress is measured from here: entirely within the detached window.
    let base = progress(&cluster);
    log(format!(
        "admin while detached: {status:?}; progress base {base:?}"
    ));
    let tx = send_transfer(&rpc, tpu, funder, &recipient, amounts[1]);
    log(format!(
        "transfer {} lamports while detached: signature {}",
        amounts[1], tx.signatures[0]
    ));
    confirm(&cluster, &rpc, &ctx, &tx, expected[1], base, || {});
    let status = mev::admin_status();
    assert!(!status.attached, "still detached: {status:?}");
    assert_eq!(
        fs::metadata(&socket).unwrap().ino(),
        socket_ino,
        "same socket"
    );
    assert_eq!(*cluster.entry_point_info.pubkey(), identity);
    // The pre-generation-2 bracket of the lock metrics report.
    admin_snapshot("detached-end");

    // Generation 2, after the default back-off, ended by SIGTERM.
    phase("gen2-attached");
    let mut second = attach(&ctx, "gen2", first.generation);
    assert!(second.generation > first.generation);
    assert_eq!(second.v, first.v, "one V for the validator's life");
    assert_ne!(second.r, first.r, "a fresh R per session");
    assert_eq!(
        fs::metadata(&socket).unwrap().ino(),
        socket_ino,
        "same socket"
    );
    drop(first);
    witness(
        &cluster,
        &ctx,
        &mut second,
        &rpc,
        tpu,
        funder,
        amounts[2],
        expected[2],
    );
    admin_snapshot("before-sigterm");
    phase("gen2-sigterm");
    second.runner.sigterm();
    let status = second.runner.wait_exit(RUNNER_EXIT_LIMIT);
    assert_eq!(status.code(), Some(0), "SIGTERM ends the runner with 0");
    check_runner(&second.observer, &second.runner.final_stats(0));
    wait("the host to drop session 2", STEP, || {
        !mev::admin_status().attached
    });
    admin_snapshot("after-gen2-sigterm");
    log(format!("progress {:?}", progress(&cluster)));
    drop(second);

    phase("shutdown");
    drop(rpc);
    cluster.close_preserve_ledgers();
    assert!(!socket.exists(), "the socket is removed on shutdown");
    assert!(!mev::admin_status().configured);
    fs::remove_dir_all(&ledger).unwrap();
    log(format!(
        "validator closed, socket removed, ledger {} removed",
        ledger.display()
    ));
    log("PASS");
}

// ------------------------------------------------------------ pool cache

/// The SPL Token program, deployed in the local cluster's genesis.
/// `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`.
const TOKEN_PROGRAM: Pubkey = Pubkey::new_from_array([
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237,
    95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
]);
const MINT_BYTES: u64 = 82;
const TOKEN_ACCOUNT_BYTES: u64 = 165;
/// A session at least this long lets the next runner attach at once.
const LONG_SESSION: Duration = Duration::from_secs(11);

/// One instruction: program, accounts as (key, signer, writable), data.
type PlainInstruction = (Pubkey, Vec<(Pubkey, bool, bool)>, Vec<u8>);

/// A transaction of `instructions`, paid by `payer`, signed by `signers`
/// (the payer first), sent to the validator's TPU and processed.
fn send_instructions(
    rpc: &RpcClient,
    tpu: SocketAddr,
    signers: &[&Keypair],
    instructions: &[PlainInstruction],
) -> Transaction {
    // Keys in the order a message wants them: writable signers, read-only
    // signers, writable others, read-only others; the payer first.
    let mut metas: Vec<(Pubkey, bool, bool)> = vec![(signers[0].pubkey(), true, true)];
    let mut note = |key: Pubkey, signer: bool, writable: bool| match metas
        .iter_mut()
        .find(|(known, ..)| *known == key)
    {
        Some(meta) => {
            meta.1 |= signer;
            meta.2 |= writable;
        }
        None => metas.push((key, signer, writable)),
    };
    for (program, accounts, _) in instructions {
        for (key, signer, writable) in accounts {
            note(*key, *signer, *writable);
        }
        note(*program, false, false);
    }
    let payer = metas.remove(0);
    metas.sort_by_key(|(_, signer, writable)| (!*signer, !*writable));
    metas.insert(0, payer);
    let keys: Vec<Pubkey> = metas.iter().map(|(key, ..)| *key).collect();
    let index = |key: &Pubkey| keys.iter().position(|known| known == key).unwrap() as u8;
    let compiled = instructions
        .iter()
        .map(|(program, accounts, data)| CompiledInstruction {
            program_id_index: index(program),
            accounts: accounts.iter().map(|(key, ..)| index(key)).collect(),
            data: data.clone(),
        })
        .collect();
    let count = |signer: bool, writable: bool| {
        metas
            .iter()
            .filter(|(_, s, w)| *s == signer && *w == writable)
            .count() as u8
    };
    let (blockhash, _) = rpc
        .get_latest_blockhash_with_commitment(CommitmentConfig::processed())
        .unwrap();
    let message = Message::new_with_compiled_instructions(
        count(true, true) + count(true, false),
        count(true, false),
        count(false, false),
        keys,
        blockhash,
        compiled,
    );
    assert_eq!(
        usize::from(message.header.num_required_signatures),
        signers.len()
    );
    let mut tx = Transaction::new_unsigned(message);
    tx.sign(signers, blockhash);
    TpuSender::new()
        .send_transaction_with_retries(tpu, rpc, signers, &mut tx, 10)
        .unwrap();
    let status = rpc
        .get_signature_status_with_commitment(&tx.signatures[0], CommitmentConfig::processed())
        .unwrap();
    assert!(
        matches!(status, Some(Ok(()))),
        "signature {}: {status:?}",
        tx.signatures[0]
    );
    tx
}

/// The system program's `CreateAccount`: `space` bytes owned by `owner`.
fn create_account_ix(
    payer: &Pubkey,
    new: &Pubkey,
    lamports: u64,
    space: u64,
    owner: &Pubkey,
) -> (Pubkey, Vec<(Pubkey, bool, bool)>, Vec<u8>) {
    let mut data = 0u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    data.extend_from_slice(&space.to_le_bytes());
    data.extend_from_slice(owner.as_ref());
    (
        solana_sdk_ids::system_program::id(),
        vec![(*payer, true, true), (*new, true, true)],
        data,
    )
}

/// What the test does with the token program, each in one transaction.
struct Tokens<'a> {
    rpc: &'a RpcClient,
    tpu: SocketAddr,
    funder: &'a Keypair,
    mint: Keypair,
}

impl Tokens<'_> {
    fn rent(&self, bytes: u64) -> u64 {
        self.rpc
            .get_minimum_balance_for_rent_exemption(bytes as usize)
            .unwrap()
    }

    /// `InitializeMint2`: the funder is the mint authority.
    fn create_mint(&self) {
        let mut data = vec![20u8, 0];
        data.extend_from_slice(self.funder.pubkey().as_ref());
        data.push(0);
        let tx = send_instructions(
            self.rpc,
            self.tpu,
            &[self.funder, &self.mint],
            &[
                create_account_ix(
                    &self.funder.pubkey(),
                    &self.mint.pubkey(),
                    self.rent(MINT_BYTES),
                    MINT_BYTES,
                    &TOKEN_PROGRAM,
                ),
                (TOKEN_PROGRAM, vec![(self.mint.pubkey(), false, true)], data),
            ],
        );
        log(format!(
            "token: mint {} created ({})",
            self.mint.pubkey(),
            tx.signatures[0]
        ));
    }

    /// `InitializeAccount3`: a token account of the funder.
    fn create(&self, what: &str) -> Pubkey {
        let account = Keypair::new();
        let mut data = vec![18u8];
        data.extend_from_slice(self.funder.pubkey().as_ref());
        let tx = send_instructions(
            self.rpc,
            self.tpu,
            &[self.funder, &account],
            &[
                create_account_ix(
                    &self.funder.pubkey(),
                    &account.pubkey(),
                    self.rent(TOKEN_ACCOUNT_BYTES),
                    TOKEN_ACCOUNT_BYTES,
                    &TOKEN_PROGRAM,
                ),
                (
                    TOKEN_PROGRAM,
                    vec![
                        (account.pubkey(), false, true),
                        (self.mint.pubkey(), false, false),
                    ],
                    data,
                ),
            ],
        );
        log(format!(
            "token: account {} created, {what} ({})",
            account.pubkey(),
            tx.signatures[0]
        ));
        account.pubkey()
    }

    /// `MintTo`: changes the account and the mint.
    fn mint_to(&self, account: &Pubkey, amount: u64, what: &str) {
        let mut data = vec![7u8];
        data.extend_from_slice(&amount.to_le_bytes());
        let tx = send_instructions(
            self.rpc,
            self.tpu,
            &[self.funder],
            &[(
                TOKEN_PROGRAM,
                vec![
                    (self.mint.pubkey(), false, true),
                    (*account, false, true),
                    (self.funder.pubkey(), true, false),
                ],
                data,
            )],
        );
        log(format!(
            "token: {amount} minted to {account}, {what} ({})",
            tx.signatures[0]
        ));
    }

    /// `CloseAccount` of an empty token account: its lamports go to the
    /// funder and the account is gone.
    fn close(&self, account: &Pubkey, what: &str) {
        let tx = send_instructions(
            self.rpc,
            self.tpu,
            &[self.funder],
            &[(
                TOKEN_PROGRAM,
                vec![
                    (*account, false, true),
                    (self.funder.pubkey(), false, true),
                    (self.funder.pubkey(), true, false),
                ],
                vec![9u8],
            )],
        );
        log(format!(
            "token: account {account} closed, {what} ({})",
            tx.signatures[0]
        ));
    }
}

/// The module's dump of its set (`pool_dump`): its root, its gap, and one
/// line for each account of the set and each entry of the file.
#[derive(Debug, Default)]
struct PoolDump {
    root_slot: Option<u64>,
    settled: bool,
    l: Option<u64>,
    gap: String,
    held: u64,
    accounts: BTreeMap<String, String>,
    entries: BTreeSet<String>,
}

fn pool_dump(path: &Path) -> Option<PoolDump> {
    let text = fs::read_to_string(path).ok()?;
    let mut dump = PoolDump::default();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        match words.next()? {
            "root" => dump.root_slot = words.next()?.parse().ok(),
            "settled" => dump.settled = words.next()? == "1",
            "l" => dump.l = words.next()?.parse().ok(),
            "gap" => dump.gap = words.collect::<Vec<_>>().join(" "),
            "held" => dump.held = words.next()?.parse().ok()?,
            "account" => {
                let key = words.next()?.to_owned();
                dump.accounts
                    .insert(key, words.collect::<Vec<_>>().join(" "));
            }
            "entry" => {
                dump.entries.insert(words.next()?.to_owned());
            }
            _ => {}
        }
    }
    Some(dump)
}

/// The set of the validator at its root: of `keys`, those that exist and
/// belong to the token program, as (lamports, data).
fn rooted_set(cluster: &LocalCluster, keys: &[Pubkey]) -> (u64, BTreeMap<String, (u64, Vec<u8>)>) {
    let root = cluster.bank_forks().read().unwrap().root_bank();
    let set = keys
        .iter()
        .filter_map(|key| {
            let account = root.get_account(key)?;
            (account.owner() == &TOKEN_PROGRAM && account.lamports() != 0).then(|| {
                (
                    hex(&key.to_bytes()),
                    (account.lamports(), account.data().to_vec()),
                )
            })
        })
        .collect();
    (root.slot(), set)
}

/// Waits until the module's gap is closed with nothing held and its set
/// equals the validator's at a root at or above `from_root`, account by
/// account: key, owner, lamports, length and data.
/// Nothing may write the accounts meanwhile. Fails if the module reports
/// an incomplete set; on a new file (`first`) it does so for want of a start
/// until it has settled, which is waited for.
fn wait_equal(
    cluster: &LocalCluster,
    runner: &mut RunnerProc,
    dump_path: &Path,
    keys: &[Pubkey],
    from_root: u64,
    first: bool,
    what: &str,
) -> PoolDump {
    // What kept the last look from passing, logged when it changes.
    let mut last = String::new();
    let mut note = |text: String| {
        if text != last {
            log(format!("{what}: not yet: {text}"));
            last = text;
        }
    };
    let mut found = None;
    wait(what, STEP, || {
        assert!(
            runner.try_exit().is_none(),
            "runner {} ended:\n{}",
            runner.label,
            runner.lines().join("\n")
        );
        let Some(dump) = pool_dump(dump_path) else {
            return false;
        };
        if first && dump.gap == "Incomplete(NoStart)" {
            note("no start yet".to_string());
            return false;
        }
        assert!(
            !dump.gap.starts_with("Incomplete"),
            "{what}: the module reports {}:\n{}",
            dump.gap,
            runner.lines().join("\n")
        );
        if !(dump.settled && dump.gap == "Complete" && dump.held == 0 && dump.l.is_some()) {
            note(format!(
                "settled {} gap {} held {} l {:?}",
                dump.settled, dump.gap, dump.held, dump.l
            ));
            return false;
        }
        let (before, set) = rooted_set(cluster, keys);
        if dump.root_slot.is_none_or(|root| root < from_root) {
            note(format!("the module's root is below {from_root}"));
            return false;
        }
        let expected: BTreeMap<String, String> = set
            .iter()
            .map(|(key, (lamports, data))| {
                (
                    key.clone(),
                    format!(
                        "owner={} lamports={lamports} len={} data={} trusted=1",
                        hex(&TOKEN_PROGRAM.to_bytes()),
                        data.len(),
                        hex(data)
                    ),
                )
            })
            .collect();
        // The validator's set must not have moved while it was compared.
        let (after, again) = rooted_set(cluster, keys);
        if set != again {
            note("the validator's set moved during the comparison".to_string());
            return false;
        }
        if dump.accounts != expected {
            note(format!(
                "module at root {:?}: {:#?}\nvalidator at root {before}: {expected:#?}",
                dump.root_slot, dump.accounts
            ));
            return false;
        }
        for key in expected.keys() {
            if !dump.entries.contains(key) {
                note(format!("{key} is in the set and not in the file"));
                return false;
            }
        }
        log(format!(
            "{what}: module root {:?} l {:?}, validator root {before}..{after}: {} accounts \
             equal, {} entries in the file",
            dump.root_slot,
            dump.l,
            expected.len(),
            dump.entries.len()
        ));
        found = Some(dump);
        true
    });
    found.unwrap()
}

/// The pool cache on a real validator (design 36, 37): the stock
/// placeholder with a cache file tracks the accounts of the SPL Token
/// program. While one module is replaced by the next, token accounts are
/// created, changed and closed. The second module has the first one's set
/// back from the file, closes the gap through `GetChangedAccounts` and the
/// read by key, and then holds what the validator holds at its root.
///
/// `MEV_LIVE_MODULE` must be a test build of the placeholder here
/// (`cargo build -p mev-placeholder-module --features test-args`): there is
/// no fill tool yet, and only that build has the argument that stands in
/// for it. The normal build refuses the argument and the runner exits.
///
/// ```text
/// MEV_LIVE_RUNNER=... MEV_LIVE_MODULE=... MEV_LIVE_EVIDENCE_DIR=... \
///   cargo test --release -p solana-local-cluster --test mev_live -- \
///   --ignored --exact mev_live_pool_cache --nocapture
/// ```
#[test]
#[ignore = "opt-in: needs MEV_LIVE_RUNNER and MEV_LIVE_MODULE"]
fn mev_live_pool_cache() {
    START.get_or_init(Instant::now);
    let runner = artifact(ENV_RUNNER);
    let module = artifact(ENV_MODULE);
    let evidence = match std::env::var_os(ENV_EVIDENCE) {
        Some(dir) => PathBuf::from(dir),
        None => std::env::temp_dir().join(format!("mev-live-cache-{}", std::process::id())),
    };
    fs::create_dir_all(&evidence).unwrap();
    HARNESS_LOG
        .set(Mutex::new(
            File::create(evidence.join("harness.log")).unwrap(),
        ))
        .unwrap();
    phase("setup");
    let cpus = allowed_cpus();
    assert!(cpus.len() >= 2, "need two allowed CPUs, have {cpus:?}");
    let (poh_cpu, runner_cpu) = (cpus[0], cpus[1]);
    let socket_dir = tempfile::Builder::new()
        .prefix("mevc")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let socket = socket_dir.path().join("s");
    let mev_config = MevConfig {
        feed_rings: Some(FEED_RINGS),
        feed_ring_bytes: FEED_RING_BYTES,
        ..MevConfig::new(socket.clone())
    };
    let layout = Layout::new(&mev_config.layout()).unwrap();
    let config = ValidatorConfig {
        poh_pinned_cpu_core: Some(poh_cpu),
        mev: Some(mev_config),
        ..ValidatorConfig::default_for_test()
    };
    let mut cluster_config = ClusterConfig {
        node_stakes: vec![NODE_STAKE],
        validator_configs: make_identical_validator_configs(&config, 1),
        ..ClusterConfig::default()
    };
    let mut cluster = LocalCluster::new(&mut cluster_config, SocketAddrSpace::Unspecified);
    let identity = *cluster.entry_point_info.pubkey();
    let ledger = cluster.validators[&identity].info.ledger_path.clone();
    let rpc = cluster.build_rpc_client(&identity).unwrap();
    let tpu = cluster
        .get_contact_info(&identity)
        .unwrap()
        .tpu(Protocol::QUIC)
        .expect("the validator's QUIC TPU");
    let cache = evidence.join("pools.cache");
    let _ = fs::remove_file(&cache);
    let base_sets = vec![
        "stats_secs=1".to_string(),
        format!("owners={}", hex(&TOKEN_PROGRAM.to_bytes())),
        format!("cache={}", cache.display()),
        "cache_label=mev-live".to_string(),
    ];
    let dump_1 = evidence.join("pools-gen1.dump");
    let dump_2 = evidence.join("pools-gen2.dump");
    let mut ctx = Ctx {
        runner,
        module,
        socket: socket.clone(),
        evidence: evidence.clone(),
        runner_cpu,
        layout,
        accounts: String::new(),
        recipient: Pubkey::default(),
        funder: cluster.funding_keypair.pubkey(),
        sets: Vec::new(),
    };
    let tokens = Tokens {
        rpc: &rpc,
        tpu,
        funder: &cluster.funding_keypair,
        mint: Keypair::new(),
    };
    let start = progress(&cluster);
    wait("the validator to root slots", STEP, || {
        progress(&cluster).root > start.root
    });
    // The accounts of the token program that the test ledger starts with
    // (the native mint) are named to both modules in `accounts`, which
    // the module reads by key. Beyond them the program has no account
    // yet. There is no fill tool (part D), so the first module is told so
    // (`cache_assume_empty`, an argument of the test build only): that
    // stands for a complete fill of a file that holds nothing.
    let existing: Vec<Pubkey> = rpc
        .get_program_accounts(&TOKEN_PROGRAM)
        .unwrap()
        .into_iter()
        .map(|(key, _)| key)
        .collect();
    assert!(existing.len() <= 8, "{existing:?}");
    log(format!(
        "accounts of the token program at the start: {existing:?}"
    ));
    let mut base_sets = base_sets;
    if !existing.is_empty() {
        base_sets.push(format!(
            "accounts={}",
            existing
                .iter()
                .map(|key| hex(&key.to_bytes()))
                .collect::<Vec<_>>()
                .join(",")
        ));
    }

    phase("gen1-attached");
    ctx.sets = base_sets.clone();
    ctx.sets.push("cache_assume_empty=1".to_string());
    ctx.sets.push(format!("pool_dump={}", dump_1.display()));
    let (mut first, generation_1) = attach_runner(&ctx, "cache-gen1", 0);
    let attached_at = Instant::now();
    let mut keys: Vec<Pubkey> = existing.clone();
    wait_equal(
        &cluster,
        &mut first,
        &dump_1,
        &keys,
        0,
        true,
        "gen1: the set of the start, gap closed",
    );
    tokens.create_mint();
    keys.push(tokens.mint.pubkey());
    let stays = tokens.create("stays as it is");
    let changes = tokens.create("changed in the gap");
    let closes = tokens.create("closed in the gap");
    tokens.mint_to(&stays, 1_000, "before the gap");
    keys.extend([stays, changes, closes]);
    let root = progress(&cluster).root;
    let before = wait_equal(
        &cluster,
        &mut first,
        &dump_1,
        &keys,
        root + 1,
        false,
        "gen1: the set with the mint and three accounts",
    );
    assert_eq!(before.accounts.len(), existing.len() + 4, "{before:?}");
    // A session of at least 10 s, so that the next runner may attach at
    // once.
    thread::sleep(LONG_SESSION.saturating_sub(attached_at.elapsed()));
    fs::copy(&dump_1, evidence.join("pools-gen1-before-gap.dump")).unwrap();

    phase("replacement");
    first.sigterm();
    let status = first.wait_exit(RUNNER_EXIT_LIMIT);
    assert_eq!(status.code(), Some(0), "SIGTERM ends the runner with 0");
    wait("the host to drop session 1", STEP, || {
        !mev::admin_status().attached
    });
    let gap_from = progress(&cluster);
    let gap_started = Instant::now();
    // The gap: no module. Created, changed, closed, and one account both
    // created and closed in it.
    let created = tokens.create("created in the gap");
    tokens.mint_to(&changes, 777, "in the gap");
    tokens.close(&closes, "in the gap");
    let passing = tokens.create("created and closed in the gap");
    tokens.close(&passing, "created in the gap as well");
    keys.extend([created, passing]);
    let gap_to = progress(&cluster);
    log(format!(
        "gap: {:?} without a module, roots {} -> {}",
        gap_started.elapsed(),
        gap_from.root,
        gap_to.root
    ));

    phase("gen2-attached");
    ctx.sets = base_sets.clone();
    ctx.sets.push(format!("pool_dump={}", dump_2.display()));
    let (mut second, generation_2) = attach_runner(&ctx, "cache-gen2", generation_1);
    assert!(generation_2 > generation_1);
    log(format!(
        "gap: {:?} from the end of generation {generation_1} to generation {generation_2} \
         attached; root now {}",
        gap_started.elapsed(),
        progress(&cluster).root
    ));
    let root = progress(&cluster).root;
    let after = wait_equal(
        &cluster,
        &mut second,
        &dump_2,
        &keys,
        root + 1,
        false,
        "gen2: the set after the gap",
    );
    // The mint, the unchanged account, the changed one and the new one.
    assert_eq!(after.accounts.len(), existing.len() + 4, "{after:?}");
    let key = |key: &Pubkey| hex(&key.to_bytes());
    assert!(after.accounts.contains_key(&key(&created)), "{after:?}");
    assert!(!after.accounts.contains_key(&key(&closes)), "{after:?}");
    assert!(!after.accounts.contains_key(&key(&passing)), "{after:?}");
    assert_ne!(
        after.accounts[&key(&changes)],
        before.accounts[&key(&changes)]
    );
    assert_eq!(after.accounts[&key(&stays)], before.accounts[&key(&stays)]);
    // The second module started from the first one's file.
    let lines = second.lines();
    let kept = lines
        .iter()
        .find(|line| line.contains("placeholder: cache kept entries="))
        .unwrap_or_else(|| panic!("no kept cache:\n{}", lines.join("\n")));
    log(format!("gen2 start: {kept}"));
    assert!(field(kept, "entries") >= 4, "{kept}");
    let closed = lines
        .iter()
        .find(|line| line.contains("placeholder: pool set: gap closed"))
        .unwrap_or_else(|| panic!("no closed gap:\n{}", lines.join("\n")));
    log(format!("gen2 gap: {closed}"));
    // The entry of the closed account leaves the file once its close is
    // rooted.
    wait("the closed account to leave the file", STEP, || {
        pool_dump(&dump_2).is_some_and(|dump| {
            !dump.entries.contains(&key(&closes)) && !dump.entries.contains(&key(&passing))
        })
    });
    fs::copy(&dump_2, evidence.join("pools-gen2-after-gap.dump")).unwrap();
    for line in second.lines() {
        if line.contains("placeholder: pools ") {
            log(format!("gen2 stats: {line}"));
        }
    }

    phase("gen2-sigterm");
    second.sigterm();
    let status = second.wait_exit(RUNNER_EXIT_LIMIT);
    assert_eq!(status.code(), Some(0), "SIGTERM ends the runner with 0");
    wait("the host to drop session 2", STEP, || {
        !mev::admin_status().attached
    });
    drop(first);
    drop(second);

    phase("shutdown");
    drop(tokens);
    drop(rpc);
    cluster.close_preserve_ledgers();
    fs::remove_dir_all(&ledger).unwrap();
    log("PASS");
}

/// End-to-end live test of the Part-D archive fill: one real `LocalCluster`
/// validator producing full and incremental snapshot archives, one running
/// `mev-snapshot-fill` service (`stay::Service`), and the real `mev-runner`
/// loading the normal (non-`test-args`) placeholder module with
/// `cache_fill_dir` and NO `cache_assume_empty`.
///
/// Accounts are created BEFORE the first module attaches, then modified/closed
/// and created while the fill is in progress. Verifies that the archive fill
/// completes via `SLOT_HASHES` verification, sets `L`, clears the missing mark,
/// removes `fill.request` and `fill.result`, matches the validator's rooted
/// state account-by-account, and that a second generation restarts from the
/// filled cache file without needing another fill.
///
/// ```text
/// MEV_LIVE_RUNNER=/abs/target/release/mev-runner \
///   MEV_LIVE_MODULE=/abs/target/release/libmev_placeholder_module.so \
///   MEV_LIVE_EVIDENCE_DIR=/abs/evidence \
///   cargo test --release -p solana-local-cluster --test mev_live -- \
///   --ignored --exact mev_live_pool_fill --nocapture
/// ```
#[test]
#[ignore = "opt-in: needs MEV_LIVE_RUNNER and MEV_LIVE_MODULE"]
fn mev_live_pool_fill() {
    use {
        agave_snapshots::SnapshotInterval,
        mev_pool_cache::fill::{REQUEST_NAME, RESULT_NAME},
        mev_snapshot_fill::{
            fill::Source,
            stay::{Service, Timing},
        },
        solana_local_cluster::integration_tests::SnapshotValidatorConfig,
        std::{
            num::NonZeroU64,
            sync::atomic::{AtomicBool, Ordering},
        },
    };

    START.get_or_init(Instant::now);
    let runner = artifact(ENV_RUNNER);
    let module = artifact(ENV_MODULE);
    let evidence = match std::env::var_os(ENV_EVIDENCE) {
        Some(dir) => PathBuf::from(dir),
        None => std::env::temp_dir().join(format!("mev-live-fill-{}", std::process::id())),
    };
    fs::create_dir_all(&evidence).unwrap();
    HARNESS_LOG
        .set(Mutex::new(
            File::create(evidence.join("harness.log")).unwrap(),
        ))
        .unwrap();

    phase("setup");
    let cpus = allowed_cpus();
    assert!(cpus.len() >= 2, "need two allowed CPUs, have {cpus:?}");
    let (poh_cpu, runner_cpu) = (cpus[0], cpus[1]);
    let socket_dir = tempfile::Builder::new()
        .prefix("mevf")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let socket = socket_dir.path().join("s");
    let mev_config = MevConfig {
        feed_rings: Some(FEED_RINGS),
        feed_ring_bytes: FEED_RING_BYTES,
        ..MevConfig::new(socket.clone())
    };
    let layout = Layout::new(&mev_config.layout()).unwrap();
    let interval = |slots| SnapshotInterval::Slots(NonZeroU64::new(slots).unwrap());
    let mut snapshots = SnapshotValidatorConfig::new(interval(100), interval(10), 2);
    snapshots.validator_config.poh_pinned_cpu_core = Some(poh_cpu);
    snapshots.validator_config.mev = Some(mev_config);
    let mut cluster_config = ClusterConfig {
        node_stakes: vec![NODE_STAKE],
        validator_configs: make_identical_validator_configs(&snapshots.validator_config, 1),
        ..ClusterConfig::default()
    };
    let mut cluster = LocalCluster::new(&mut cluster_config, SocketAddrSpace::Unspecified);
    let identity = *cluster.entry_point_info.pubkey();
    let ledger = cluster.validators[&identity].info.ledger_path.clone();
    let rpc = cluster.build_rpc_client(&identity).unwrap();
    let tpu = cluster
        .get_contact_info(&identity)
        .unwrap()
        .tpu(Protocol::QUIC)
        .expect("the validator's QUIC TPU");

    let start = progress(&cluster);
    wait("the validator to root slots", STEP, || {
        progress(&cluster).root > start.root
    });

    // Accounts that exist BEFORE the module ever starts: only the archive fill
    // can give the module `stays` (never touched again after attach!).
    let existing: Vec<Pubkey> = rpc
        .get_program_accounts(&TOKEN_PROGRAM)
        .unwrap()
        .into_iter()
        .map(|(key, _)| key)
        .collect();
    let tokens = Tokens {
        rpc: &rpc,
        tpu,
        funder: &cluster.funding_keypair,
        mint: Keypair::new(),
    };
    tokens.create_mint();
    let stays = tokens.create("created before attach, never written again");
    let changes = tokens.create("created before attach, changed after attach");
    let closes = tokens.create("created before attach, closed after attach");
    tokens.mint_to(&stays, 1_234, "before attach");
    let mut keys = existing.clone();
    keys.extend([tokens.mint.pubkey(), stays, changes, closes]);
    let pre_root = progress(&cluster).root;
    wait("pre-attach accounts to root", STEP, || {
        progress(&cluster).root > pre_root + 1
    });

    // Start the real `mev-snapshot-fill` service pointing at the validator's
    // snapshot archive directories.
    let fill_dir = evidence.join("fill");
    let _ = fs::remove_dir_all(&fill_dir);
    fs::create_dir_all(&fill_dir).unwrap();
    fs::set_permissions(&fill_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let full_dir = snapshots.full_snapshot_archives_dir.path().to_path_buf();
    let inc_dir = snapshots
        .incremental_snapshot_archives_dir
        .path()
        .to_path_buf();
    let stop_fill: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
    let fill_dir_svc = fill_dir.clone();
    let fill_thread = thread::spawn(move || {
        let mut service = Service::new(
            fill_dir_svc,
            Source::Directories(vec![full_dir, inc_dir]),
            stop_fill,
            Box::new(|line| log(format!("fill-tool: {line}"))),
        );
        service.timing = Timing {
            look: Duration::from_millis(200),
            wait: Duration::from_millis(200),
        };
        service.run();
    });

    let cache = evidence.join("pools.cache");
    let _ = fs::remove_file(&cache);
    let dump_1 = evidence.join("pools-fill-gen1.dump");
    let dump_2 = evidence.join("pools-fill-gen2.dump");
    let base_sets = vec![
        "stats_secs=1".to_string(),
        format!("owners={}", hex(&TOKEN_PROGRAM.to_bytes())),
        format!("cache={}", cache.display()),
        "cache_label=mev-fill".to_string(),
        format!("cache_fill_dir={}", fill_dir.display()),
    ];
    let mut ctx = Ctx {
        runner,
        module,
        socket: socket.clone(),
        evidence: evidence.clone(),
        runner_cpu,
        layout,
        accounts: String::new(),
        recipient: Pubkey::default(),
        funder: cluster.funding_keypair.pubkey(),
        sets: Vec::new(),
    };

    phase("gen1-attached-no-cache");
    ctx.sets = base_sets.clone();
    ctx.sets.push(format!("pool_dump={}", dump_1.display()));
    let (mut first, generation_1) = attach_runner(&ctx, "fill-gen1", 0);
    let attached_at = Instant::now();
    wait("provisional slot to begin", STEP, || {
        assert!(
            first.try_exit().is_none(),
            "runner ended early:\n{}",
            first.lines().join("\n")
        );
        first
            .lines()
            .iter()
            .any(|line| line.contains("provisional slot begins"))
    });

    // Live mutations while waiting for an archive >= S: `stays` is never
    // written again so it can ONLY come from the archive fill!
    tokens.mint_to(&changes, 777, "after attach");
    tokens.close(&closes, "after attach");
    let after_attach = tokens.create("created after attach");
    keys.push(after_attach);

    phase("wait-archive-fill");
    wait(
        "archive fill to complete and close gap",
        Duration::from_secs(240),
        || {
            assert!(
                first.try_exit().is_none(),
                "runner ended during fill:\n{}",
                first.lines().join("\n")
            );
            pool_dump(&dump_1).is_some_and(|dump| dump.gap == "Complete" && dump.l.is_some())
        },
    );
    let root = progress(&cluster).root;
    let filled = wait_equal(
        &cluster,
        &mut first,
        &dump_1,
        &keys,
        root + 1,
        false,
        "gen1: pool set after archive fill",
    );
    let key_hex = |key: &Pubkey| hex(&key.to_bytes());
    assert!(
        filled.accounts.contains_key(&key_hex(&stays)),
        "pre-attach untouched account must arrive from archive fill: {filled:?}"
    );
    assert!(filled.accounts.contains_key(&key_hex(&changes)));
    assert!(filled.accounts.contains_key(&key_hex(&after_attach)));
    assert!(!filled.accounts.contains_key(&key_hex(&closes)));
    wait("fill request and result files to be removed", STEP, || {
        !fill_dir.join(REQUEST_NAME).exists() && !fill_dir.join(RESULT_NAME).exists()
    });
    wait("closed account to leave cache file", STEP, || {
        pool_dump(&dump_1).is_some_and(|dump| !dump.entries.contains(&key_hex(&closes)))
    });
    assert!(
        first
            .lines()
            .iter()
            .any(|line| line.contains("placeholder: fill: pool set complete from archive of slot")),
        "expected fill completion log:\n{}",
        first.lines().join("\n")
    );
    fs::copy(&dump_1, evidence.join("pools-fill-gen1-complete.dump")).unwrap();

    // Restart gen2 on the filled cache file: must keep L and close gap via
    // GetChangedAccounts without needing another fill.
    thread::sleep(LONG_SESSION.saturating_sub(attached_at.elapsed()));
    phase("gen2-restart-from-filled-cache");
    first.sigterm();
    assert_eq!(first.wait_exit(RUNNER_EXIT_LIMIT).code(), Some(0));
    wait("the host to drop session 1", STEP, || {
        !mev::admin_status().attached
    });
    ctx.sets = base_sets.clone();
    ctx.sets.push(format!("pool_dump={}", dump_2.display()));
    let (mut second, generation_2) = attach_runner(&ctx, "fill-gen2", generation_1);
    assert!(generation_2 > generation_1);
    let root = progress(&cluster).root;
    let after_restart = wait_equal(
        &cluster,
        &mut second,
        &dump_2,
        &keys,
        root + 1,
        false,
        "gen2: restarted from filled cache",
    );
    assert_eq!(after_restart.accounts, filled.accounts);
    assert!(
        second
            .lines()
            .iter()
            .any(|line| line.contains("placeholder: cache kept entries=")),
        "gen2 must keep the filled cache:\n{}",
        second.lines().join("\n")
    );

    phase("shutdown");
    second.sigterm();
    assert_eq!(second.wait_exit(RUNNER_EXIT_LIMIT).code(), Some(0));
    wait("the host to drop session 2", STEP, || {
        !mev::admin_status().attached
    });
    stop_fill.store(true, Ordering::Relaxed);
    fill_thread.join().unwrap();
    drop(first);
    drop(second);
    drop(tokens);
    drop(rpc);
    cluster.close_preserve_ledgers();
    fs::remove_dir_all(&ledger).unwrap();
    log("PASS");
}
