//! Validator side of the out-of-process MEV module (design 8): the
//! `--mev-*` configuration, the host's startup and lifetime, the
//! `BANK_STATUS` source read by `mevStatus`, the per-thread transaction
//! origin and the admin RPC views. The host itself is `mev-host`.
//!
//! Without `--mev-socket` nothing here runs: no region, socket, thread or
//! installation exists, and every hook stays one relaxed load.
//!
//! Startup (section 8, 18): [`MevService::prepare`] validates the flags,
//! creates V, installs the host process-wide and starts `mevStatus` early in
//! `Validator::new`, so a resource failure stops startup before any service
//! that publishes. [`MevService::start_accepting`] opens the control socket
//! only after startup ledger replay (`ProcessBlockStore::process`) has
//! succeeded. Dropping the guard (an error during the remaining startup, or
//! `Validator::join`) uninstalls the host if it is still the installed one,
//! requests its shutdown and joins its threads, outside every validator
//! lock. The host also observes the validator's shared exit flag, the one
//! the replay Finalizer raises, and starts its own shutdown when it is set.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

#[cfg(all(target_pointer_width = "64", target_endian = "little"))]
use mev_api::layout::{LayoutConfig, Limits};
use {
    serde::{Deserialize, Serialize},
    std::{
        fmt,
        path::PathBuf,
        sync::{
            Arc, Mutex, PoisonError,
            atomic::{AtomicBool, Ordering},
        },
    },
    tokio_util::sync::CancellationToken,
};

pub(crate) mod deshred;
pub mod gate;

pub use gate::{
    DEFAULT_MEV_GATE_BATCH_SPLIT, DEFAULT_MEV_GATE_DECISION_WAIT_US, DEFAULT_MEV_GATE_DRY_RUN,
    DEFAULT_MEV_GATE_MIN_SLOT_REMAINING_MS, DEFAULT_MEV_GATE_SLOT_BUDGET_US,
    DEFAULT_MEV_GATE_WAIT_US, GateDecisionSignal, MAX_MEV_GATE_SLOT_BUDGET_US,
    MAX_MEV_GATE_WAIT_US, MIN_MEV_GATE_MIN_SLOT_REMAINING_MS, MevGate, MevGateConfig,
    MevGateMetricsSnapshot, MevGateStatus, MevGateUpdate, global_gate,
};

#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
mod imp;
#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
mod inject;
#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
pub use {
    imp::{BankStatusSource, MevService},
    inject::{ValidatorInjectDeps, ValidatorInjectSource},
};

/// The host's real Unix runner fixture (WP1 consumers over the control
/// socket), loaded once for every test of this crate that attaches one.
/// A borrowed test harness: it carries its own lint allowances.
#[cfg(all(
    test,
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
#[path = "../../../mev-host/tests/common/mod.rs"]
pub(crate) mod test_fixture;

#[cfg(all(
    test,
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
pub(crate) mod e2e_tests;

#[cfg(all(
    test,
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
mod inject_tests;

#[cfg(not(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
)))]
mod unsupported;
#[cfg(not(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
)))]
pub use unsupported::MevService;

/// Transaction origins of `TX_COMMIT::tx_flags` (design 5.1).
pub const ORIGIN_REPLAY: u8 = 0;
pub const ORIGIN_BANKING: u8 = 1;
pub const ORIGIN_BUNDLE: u8 = 2;
pub const ORIGIN_MEV_INJECT: u8 = 3;

/// Default of `--mev-max-injects-per-slot` (design 6.2).
pub const DEFAULT_MAX_INJECTS_PER_SLOT: u32 = 64;

/// The `--mev-*` flags as `ValidatorConfig` carries them. Present exactly
/// when `--mev-socket` was given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MevConfig {
    /// `--mev-socket`.
    pub socket_path: PathBuf,
    /// `--mev-runner-uid`; `None` is the validator's effective uid.
    pub runner_uid: Option<u32>,
    /// `--mev-inject` (design 6, 28.5). Off by default.
    pub inject: bool,
    /// `--mev-feed-rings`: the total feed ring count (4 fixed plus the
    /// pool) when given explicitly, whatever its value; `None` derives it
    /// from the thread configuration at startup (design 24.2,
    /// [`MevConfig::feed_ring_plan`]).
    pub feed_rings: Option<u32>,
    /// `--mev-feed-ring-bytes`.
    pub feed_ring_bytes: u64,
    /// `--mev-max-account-bytes`.
    pub max_account_bytes: u32,
    /// `--mev-max-record-bytes`.
    pub max_record_bytes: u32,
    /// `--mev-max-commit-call-bytes`.
    pub max_commit_call_bytes: u32,
    /// `--mev-max-injects-per-slot`.
    pub max_injects_per_slot: u32,
    /// `--mev-status-cpu`: the CPU the `mevStatus` thread pins itself to;
    /// it must be in the validator's inherited affinity. `None`: unpinned.
    pub status_cpu: Option<usize>,
    /// `--mev-status-spin`: `mevStatus` spins to its attached deadlines
    /// instead of sleeping.
    pub status_spin: bool,
    /// `--mev-max-unreleased-sessions`: retired sessions whose memory the
    /// kernel refused to release before no further runner is admitted; at
    /// least 1.
    pub max_unreleased_sessions: u32,
    /// `--mev-track-leader-tx-index` (design 24.3): the PoH recorder tracks
    /// transaction indexes also without a transaction status sender, so
    /// banking-stage commits in this validator's leader slots carry their
    /// block position. Off: upstream's choice, and those commits carry
    /// `tx_index = u32::MAX` unless a status sender is configured.
    pub track_leader_tx_index: bool,
    /// The feed memory policy (design 29.1) on V and every R; on unless
    /// `--mev-disable-feed-numa-policy`.
    pub feed_numa_policy: bool,
    /// WP7 bounded market gate / intrabatch split configuration. All flags
    /// default off and require `--mev-inject` + BAM mutual exclusion.
    pub gate: MevGateConfig,
}

/// Whether the PoH recorder tracks transaction indexes (design 24.3): as
/// upstream, when a transaction status sender exists, or when the operator
/// opted in with `--mev-track-leader-tx-index`. The whole decision of
/// `Validator::new`, which passes it to `record_channels`.
pub(crate) fn track_transaction_indexes(
    has_transaction_status_sender: bool,
    config: &crate::validator::ValidatorConfig,
) -> bool {
    has_transaction_status_sender
        || config
            .mev
            .as_ref()
            .is_some_and(|mev| mev.track_leader_tx_index)
}

/// The documented defaults of the layout and budget flags, as the `mev-api`
/// types define them (pinned by a test where `mev-api` builds).
///
/// `DEFAULT_FEED_RINGS` is the smallest derived total (design 24.2): the
/// fixed rings plus [`MIN_DERIVED_POOL_RINGS`].
pub const DEFAULT_FEED_RINGS: u32 = 64;
/// Feed rings 0..=3, which no publishing thread claims (design 4.4).
pub const FIXED_FEED_RINGS: u32 = 4;
/// Fewest pool rings a derived count has.
pub const MIN_DERIVED_POOL_RINGS: u32 = 60;
/// Most feed rings in total, the runner's default limit; the most pool
/// rings is this less the fixed rings.
pub const MAX_FEED_RINGS: u32 = 1024;
/// Pool rings a derived count adds to the publishing threads it counted.
pub const SPARE_POOL_RINGS: u32 = 8;
/// Unified schedulers whose handler threads a derived count covers: idle
/// handler threads keep their ring until they exit.
pub const COVERED_SCHEDULERS: u32 = 3;

/// The startup thread configuration a derived pool ring count covers
/// (design 24.2): every thread that commits transactions and so claims a
/// pool ring for as long as it lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublisherThreads {
    /// `--block-production-num-workers`, as configured.
    pub block_production_workers: usize,
    /// The external scheduler bindings are enabled: the workers are
    /// negotiated after startup, and there are no BAM threads.
    pub scheduler_bindings: bool,
    /// Handler threads of one unified scheduler, as its pool resolves them.
    pub scheduler_handler_threads: usize,
}

impl PublisherThreads {
    /// The counts `config` starts the validator with.
    pub fn from_validator_config(config: &crate::validator::ValidatorConfig) -> Self {
        use {
            crate::validator::BlockVerificationMethod,
            solana_unified_scheduler_pool::DefaultSchedulerPool,
        };
        // Exhaustive: another replay method needs its own thread count.
        let scheduler_handler_threads = match config.block_verification_method {
            BlockVerificationMethod::UnifiedScheduler => config
                .unified_scheduler_handler_threads
                .unwrap_or_else(DefaultSchedulerPool::default_handler_count),
        };
        Self {
            block_production_workers: config.block_production_num_workers.get(),
            scheduler_bindings: config.enable_scheduler_bindings,
            scheduler_handler_threads,
        }
    }

    /// Block production threads that commit, bundle stage aside.
    ///
    /// Internal scheduler: the configured workers, the vote worker, the BAM
    /// workers and the BAM scheduler (it commits its own tip transactions);
    /// `Tpu` creates the BAM threads whenever the bindings are off, whether
    /// or not a BAM URL is set. With the bindings, the startup cohort (the
    /// configured workers and the vote worker) is joined before the
    /// negotiated workers start, so the larger of it and the most workers a
    /// session may bring is reserved.
    fn banking_threads(&self) -> u64 {
        use crate::banking_stage::BankingStage;
        let count = |threads: usize| u64::try_from(threads).unwrap_or(u64::MAX);
        let startup = count(self.block_production_workers).saturating_add(1);
        if self.scheduler_bindings {
            startup.max(count(BankingStage::max_num_workers().get()))
        } else {
            startup
                .saturating_add(count(BankingStage::num_bam_workers()))
                .saturating_add(1)
        }
    }

    /// Pool rings these threads need, the dedicated deshred ring and spare
    /// included; not clamped.
    pub fn pool_ring_estimate(&self) -> u64 {
        let handlers = u64::try_from(self.scheduler_handler_threads)
            .unwrap_or(u64::MAX)
            .saturating_mul(u64::from(COVERED_SCHEDULERS));
        self.banking_threads()
            // The bundle stage thread.
            .saturating_add(1)
            // The dedicated deshred ring for `solComplDataSet`.
            .saturating_add(1)
            .saturating_add(handlers)
            .saturating_add(u64::from(SPARE_POOL_RINGS))
    }
}

/// The feed ring count a host is created with (design 24.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeedRingPlan {
    /// [`PublisherThreads::pool_ring_estimate`]: not clamped.
    pub estimated_pool: u64,
    /// The total in effect: the explicit `--mev-feed-rings`, else the
    /// estimate within 60..=1020 pool rings plus the fixed rings.
    pub total: u32,
    /// `total` was given with `--mev-feed-rings`.
    pub explicit: bool,
}

impl FeedRingPlan {
    /// Pool rings in effect.
    pub fn pool(&self) -> u32 {
        self.total.saturating_sub(FIXED_FEED_RINGS)
    }

    /// An explicit count with fewer pool rings than the estimate, also at
    /// the largest count when the estimate is above it: threads beyond the
    /// pool lose their records (`dropped_no_ring`).
    pub fn undersized(&self) -> bool {
        self.explicit && u64::from(self.pool()) < self.estimated_pool
    }
}
pub const DEFAULT_FEED_RING_BYTES: u64 = 16 << 20;
pub const DEFAULT_MAX_ACCOUNT_BYTES: u32 = 65_536;
pub const DEFAULT_MAX_RECORD_BYTES: u32 = 262_144;
pub const DEFAULT_MAX_COMMIT_CALL_BYTES: u32 = 1 << 20;
/// Smallest `--mev-max-record-bytes` (design 21.3): one `TX_COMMIT`
/// summary, its 144-byte fixed part and the 16-byte record header. The
/// same value as `mev_host::MIN_FEED_RECORD_BYTES` (pinned by a test).
pub const MIN_MAX_RECORD_BYTES: u32 = 160;
/// Default of `--mev-max-unreleased-sessions` (design 23.2). The same value
/// as `mev_host::DEFAULT_MAX_UNRELEASED_SESSIONS` (pinned by a test).
pub const DEFAULT_MAX_UNRELEASED_SESSIONS: u32 = 2;

impl MevConfig {
    /// The documented defaults for `socket_path`.
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            runner_uid: None,
            inject: false,
            feed_rings: None,
            feed_ring_bytes: DEFAULT_FEED_RING_BYTES,
            max_account_bytes: DEFAULT_MAX_ACCOUNT_BYTES,
            max_record_bytes: DEFAULT_MAX_RECORD_BYTES,
            max_commit_call_bytes: DEFAULT_MAX_COMMIT_CALL_BYTES,
            max_injects_per_slot: DEFAULT_MAX_INJECTS_PER_SLOT,
            status_cpu: None,
            status_spin: false,
            max_unreleased_sessions: DEFAULT_MAX_UNRELEASED_SESSIONS,
            track_leader_tx_index: false,
            feed_numa_policy: true,
            gate: MevGateConfig::default(),
        }
    }

    /// The feed ring count for `threads`: an explicit `--mev-feed-rings` as
    /// given (also when it equals a derived value), else the estimate with
    /// at least 60 and at most 1020 pool rings, plus the fixed rings. By
    /// count only: the size of V follows from it and `--mev-feed-ring-bytes`,
    /// and a startup lowers a derived count whose V a runner would not
    /// accept by default (`MevService::prepare`).
    pub fn feed_ring_plan(&self, threads: &PublisherThreads) -> FeedRingPlan {
        let estimated_pool = threads.pool_ring_estimate();
        let max_pool = MAX_FEED_RINGS.saturating_sub(FIXED_FEED_RINGS);
        let derived_pool = u32::try_from(estimated_pool)
            .unwrap_or(u32::MAX)
            .clamp(MIN_DERIVED_POOL_RINGS, max_pool);
        FeedRingPlan {
            estimated_pool,
            total: self
                .feed_rings
                .unwrap_or_else(|| derived_pool.saturating_add(FIXED_FEED_RINGS)),
            explicit: self.feed_rings.is_some(),
        }
    }

    /// Checks every value. Without a host on this target, `--mev-socket`
    /// itself is refused.
    #[cfg(not(all(target_pointer_width = "64", target_endian = "little")))]
    pub fn validate(&self, bam_configured: bool) -> Result<(), MevError> {
        // Design 30: the conflict first, as on every target.
        if bam_configured {
            return Err(MevError::WithBam {
                inject: self.inject,
            });
        }
        Err(MevError::Unsupported)
    }
}

#[cfg(all(target_pointer_width = "64", target_endian = "little"))]
impl MevConfig {
    /// The region layout the flags ask for without a thread configuration:
    /// the explicit ring count, else the smallest derived one. The inject
    /// and query rings keep their defaults.
    pub fn layout(&self) -> LayoutConfig {
        self.layout_with(self.feed_rings.unwrap_or(DEFAULT_FEED_RINGS))
    }

    /// The region layout with `feed_rings` feed rings in total (the
    /// [`FeedRingPlan::total`] of a startup).
    pub fn layout_with(&self, feed_rings: u32) -> LayoutConfig {
        LayoutConfig {
            feed_ring_count: feed_rings,
            feed_ring_bytes: self.feed_ring_bytes,
            ..LayoutConfig::default()
        }
    }

    pub fn limits(&self) -> Limits {
        Limits {
            max_account_bytes: self.max_account_bytes,
            max_record_bytes: self.max_record_bytes,
            max_commit_call_bytes: self.max_commit_call_bytes,
        }
    }

    /// Checks every value with the `mev-api` validators. `bam_configured`:
    /// a BAM URL is set at startup, which any MEV configuration refuses
    /// first (design 30).
    pub fn validate(&self, bam_configured: bool) -> Result<(), MevError> {
        if bam_configured {
            return Err(MevError::WithBam {
                inject: self.inject,
            });
        }
        if self.socket_path.as_os_str().is_empty() {
            return Err(MevError::Config("--mev-socket is empty"));
        }
        if !self.inject && self.gate.is_armed() {
            return Err(MevError::GateWithoutInject);
        }
        if self.max_unreleased_sessions == 0 {
            return Err(MevError::Config(
                "--mev-max-unreleased-sessions must be at least 1",
            ));
        }
        // An explicit count is the total, 4..=1024 (the lower bound is the
        // layout's); a derived one is within that by construction, and its
        // layout is checked again at `MevService::prepare`.
        if self.feed_rings.is_some_and(|rings| rings > MAX_FEED_RINGS) {
            return Err(MevError::Config("--mev-feed-rings is above 1024"));
        }
        mev_api::layout::Layout::new(&self.layout())
            .map_err(|_| MevError::Config("--mev-feed-rings / --mev-feed-ring-bytes"))?;
        self.limits()
            .validate()
            .map_err(|_| MevError::Config("a --mev-max-*-bytes budget is above its cap"))?;
        // Design 21.3: every feed ring must carry the 160-byte TX_COMMIT
        // summary, by the flag itself and by the ring's effective maximum
        // (a quarter of `--mev-feed-ring-bytes`, which a valid layout keeps
        // at 1024 or more). Feed rings only; the call cap may be 0.
        let effective = self.limits().ring_max_record(self.feed_ring_bytes);
        if self.max_record_bytes < MIN_MAX_RECORD_BYTES || effective < MIN_MAX_RECORD_BYTES {
            return Err(MevError::Config(
                "--mev-max-record-bytes is below 160, the size of one TX_COMMIT summary",
            ));
        }
        Ok(())
    }
}

/// Why the MEV host could not be configured or started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MevError {
    /// `--mev-inject`: injection is not available in this build.
    InjectUnsupported,
    /// `--mev-socket` or `--mev-inject` (`inject`) together with a BAM URL,
    /// a node's or a registry's (design 30).
    WithBam { inject: bool },
    /// `--mev-inject` without `--mev-socket`.
    InjectWithoutSocket,
    /// `--mev-gate-*` without `--mev-inject`.
    GateWithoutInject,
    /// The validator's BAM URL was set by the time the host was to be
    /// installed or to start accepting (design 30).
    BamUrlSet,
    /// A flag value is not usable.
    Config(&'static str),
    /// A host is already installed in this process (a second validator
    /// instance with `--mev-socket`). One left by a service whose shutdown
    /// was incomplete does not count: it is replaced.
    AlreadyInstalled,
    /// This target cannot run the host.
    Unsupported,
    /// The host failed: its own error, rendered.
    Host(String),
}

impl fmt::Display for MevError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InjectUnsupported => {
                write!(f, "--mev-inject is not supported by this build (feed only)")
            }
            Self::WithBam { inject } => write!(
                f,
                "{} and --bam-url cannot be used together: the MEV feature and BAM exclude each \
                 other, choose one",
                if *inject {
                    "--mev-inject"
                } else {
                    "--mev-socket"
                }
            ),
            Self::InjectWithoutSocket => write!(f, "--mev-inject requires --mev-socket"),
            Self::GateWithoutInject => write!(f, "--mev-gate-* flags require --mev-inject"),
            Self::BamUrlSet => write!(
                f,
                "a BAM URL is set: the MEV feature and BAM exclude each other, choose one (clear \
                 the BAM URL or run without --mev-socket)"
            ),
            Self::Config(what) => write!(f, "invalid MEV configuration: {what}"),
            Self::AlreadyInstalled => write!(f, "an MEV host is already running in this process"),
            Self::Unsupported => write!(f, "--mev-socket is not supported on this target"),
            Self::Host(error) => write!(f, "MEV host: {error}"),
        }
    }
}

impl std::error::Error for MevError {}

/// A PubSub cancellation shared by the registered exit callback and a
/// [`StartupGuard`]: whichever runs first takes and runs it.
type SharedCancel = Arc<Mutex<Option<Box<dyn FnOnce() + Send + Sync>>>>;

/// Rollback of one `--mev-socket` startup attempt of
/// `Validator::new_with_exit` (created only when MEV is configured,
/// immediately before `MevService::prepare`).
///
/// Dropped while armed (any error or panic of the remaining startup), it
/// signals only this attempt's own resources: its `exit` flag (as the
/// stock registered callback does; services started with it stop), its
/// cancellation token and, if full PubSub was started, its PubSub trigger.
/// It never calls `Exit::exit`, so other validators sharing
/// `config.validator_exit` are untouched. A caller of `new_with_exit` that
/// supplied its own `exit` flag gets it set, as the stock callback would.
/// Threads are signalled, not joined. `disarm` on success leaves the stock
/// callbacks as the only shutdown path, behaving as before.
pub struct StartupGuard {
    exit: Arc<AtomicBool>,
    cancel: CancellationToken,
    pubsub: SharedCancel,
    armed: bool,
}

impl StartupGuard {
    pub fn new(exit: &Arc<AtomicBool>, cancel: &CancellationToken) -> Self {
        Self {
            exit: Arc::clone(exit),
            cancel: cancel.clone(),
            pubsub: Arc::default(),
            armed: true,
        }
    }

    /// Takes this attempt's PubSub cancellation and returns the callback to
    /// register in `config.validator_exit` in its place; the callback and
    /// the guard share it, so it runs at most once.
    pub fn share_pubsub_cancel(
        &self,
        cancel: impl FnOnce() + Send + Sync + 'static,
    ) -> Box<dyn FnOnce() + Send + Sync> {
        *self.pubsub.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(cancel));
        let shared = Arc::clone(&self.pubsub);
        Box::new(move || take_and_run(&shared))
    }

    /// Startup succeeded: the guard does nothing more.
    pub fn disarm(mut self) {
        self.armed = false;
    }
}

fn take_and_run(shared: &SharedCancel) {
    let cancel = shared.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(cancel) = cancel {
        cancel();
    }
}

impl Drop for StartupGuard {
    fn drop(&mut self) {
        if self.armed {
            self.exit.store(true, Ordering::Relaxed);
            self.cancel.cancel();
            take_and_run(&self.pubsub);
        }
    }
}

/// Sets this thread's transaction origin at the entry of a committing
/// worker, and creates its publisher, only when `--mev-socket` is
/// configured. Replay threads keep the default origin 0.
pub fn thread_start(origin: u8) {
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    ))]
    if mev_host::configured() {
        mev_host::thread_start(origin);
    }
    #[cfg(not(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    )))]
    let _ = origin;
}

/// Whether an attached MEV session currently wants deshredded transactions.
/// One relaxed load when MEV is configured; `false` otherwise.
#[inline(always)]
pub fn deshred_wanted() -> bool {
    deshred::deshred_wanted()
}

/// The admin RPC `mevStatus` result. Sane when nothing is configured.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MevAdminStatus {
    /// `--mev-socket` is configured and a host is installed. A host whose
    /// shutdown was incomplete stays installed until a new service replaces
    /// it.
    pub configured: bool,
    pub accepting: bool,
    /// Publishers can tap a session, and the validator's hooks are on.
    /// `false` once the host is stopping.
    pub attached: bool,
    /// Generation of the attached session, or of the last one detached.
    pub generation: u64,
    pub sub_version: Option<u64>,
    pub feed_rings: u32,
    pub pool_rings_claimed: u32,
    pub rings_high_watermark: u32,
    pub huge_pages: bool,
    pub mlocked: bool,
    pub commit_seq: u64,
    pub retired_sessions: u32,
    pub reclaimed_sessions: u64,
    /// Retired sessions whose memory was released (design 23.2). This and
    /// the three fields below were added after the first `mevStatus`
    /// shape, and output without them still deserializes: the three
    /// counts read as zero by their explicit default, and the errno, an
    /// `Option`, as none without one.
    #[serde(default)]
    pub released_sessions: u64,
    /// Retired sessions whose memory the kernel refused to release; at
    /// `max_unreleased_sessions` no further runner is admitted.
    #[serde(default)]
    pub unreleased_sessions: u64,
    /// errno of the latest refused release.
    pub release_errno: Option<i32>,
    /// `--mev-max-unreleased-sessions`.
    #[serde(default)]
    pub max_unreleased_sessions: u32,
    /// errno of the `mlock` of the session `generation` names, if it failed.
    pub session_mlock_errno: Option<i32>,
    pub published: u64,
    pub filtered: u64,
    pub dropped_ring_full: u64,
    pub dropped_no_ring: u64,
    pub events_contention: u64,
    /// Largest lateness of an elapsed deadline of the attached `mevStatus`
    /// cadence (design 21.6, 23.10): the one a wakeup was for, or one that
    /// passed during a wait or while a round overran.
    pub status_late_max_ns: u64,
    /// Those elapsed deadlines that were strictly more than 200 µs late.
    pub status_late_ticks: u64,
    /// Timer slack `mevStatus` read back at its start.
    pub status_timer_slack_ns: u64,
    /// Matching accounts not published because ring 2's try-lock missed,
    /// and events not published because ring 3's did (design 25.2), since
    /// the host started. Both are part of `events_contention`. These and
    /// the lock fields below read as zero from output without them.
    #[serde(default)]
    pub ring2_try_lock_misses: u64,
    #[serde(default)]
    pub ring3_try_lock_misses: u64,
    /// Per ring lock and holder kind (a validator thread or a mev service
    /// thread), since the host started: the longest hold in nanoseconds,
    /// and the holds strictly above 1 µs. Estimates from above, taken
    /// around the acquisition and the release. No service thread takes
    /// ring 2's lock, so that pair is zero.
    #[serde(default)]
    pub ring2_validator_hold_max_ns: u64,
    #[serde(default)]
    pub ring2_validator_hold_over_1us: u64,
    #[serde(default)]
    pub ring2_service_hold_max_ns: u64,
    #[serde(default)]
    pub ring2_service_hold_over_1us: u64,
    #[serde(default)]
    pub ring3_validator_hold_max_ns: u64,
    #[serde(default)]
    pub ring3_validator_hold_over_1us: u64,
    #[serde(default)]
    pub ring3_service_hold_max_ns: u64,
    #[serde(default)]
    pub ring3_service_hold_over_1us: u64,
    /// Holds of each lock by each holder kind since the host started
    /// (design 25.4): one per acquisition, the denominator of the count
    /// above 1 µs. Zero from output without them.
    #[serde(default)]
    pub ring2_validator_hold_count: u64,
    #[serde(default)]
    pub ring2_service_hold_count: u64,
    #[serde(default)]
    pub ring3_validator_hold_count: u64,
    #[serde(default)]
    pub ring3_service_hold_count: u64,
    /// Standalone stores with too many matching accounts for their positions
    /// to be noted before ring 2's lock (design 25.5), since the host
    /// started. Stores, not accounts. Zero from output without it.
    #[serde(default)]
    pub ring2_match_index_overflow_stores: u64,
    /// The feed memory policy (design 29.1): the outcome on the first
    /// region, V or an R, on which it did not take effect, kept from then
    /// on; else V's. `None` when no host is installed, and in output from
    /// before the field.
    #[serde(default)]
    pub feed_numa_policy: Option<MevFeedNumaPolicy>,
    /// errno of that outcome: the refused call's for `refused`, `ENOSYS`
    /// for `notSupported`; `None` otherwise.
    #[serde(default)]
    pub feed_numa_policy_errno: Option<i32>,
    /// A BAM URL is refused (design 30); clearing one is always allowed.
    /// In this snapshot ([`admin_status`]): an MEV host is installed in
    /// the process, the same as `configured`. The admin RPC `mevStatus`
    /// also sets it while its validator was started with MEV, before the
    /// host is installed and after it is removed, so there it can be `true`
    /// with `configured` `false`. `false` in output from before the field.
    #[serde(default)]
    pub bam_excluded: bool,
    /// Sessions the host ended for a budget (detach reason index 5) since it
    /// started: the sum of the three causes below, read once. Zero, as are
    /// the causes, in output from before these fields.
    #[serde(default)]
    pub detach_budget: u64,
    /// Those in which a budget went over the tap share of its last five
    /// windows together (design 26.5.2). On a host with service windows the
    /// budget is one cell's, and the five are exactly timed (design 26.5.3):
    /// publishers that share or reuse a cell can take it over while each of
    /// them is below. On a stock host it is one publisher's own.
    #[serde(default)]
    pub detach_budget_tap_share: u64,
    /// Those that went over a wake limit: too many deferred wakes, or direct
    /// wakes that woke nobody, in a second, or too long a run of the latter.
    #[serde(default)]
    pub detach_budget_wake_limits: u64,
    /// Those whose subscription keys the host could not index.
    #[serde(default)]
    pub detach_budget_subscription_keys: u64,
    /// The measured share, in parts per million of the five windows, of the
    /// last session ended for its tap share. A gauge: 0 until there is one,
    /// then kept, also by later sessions and ends of other causes. 0 in
    /// output from before the field.
    #[serde(default)]
    pub last_tap_share_detach_ppm: u64,
    /// The control protocol version the attached session runs at, as
    /// `major.minor`: the lower of the runner's minor and the validator's
    /// (design 28.7). `None` with no session attached, and in output from
    /// before the field.
    #[serde(default)]
    pub protocol_version: Option<String>,
    /// What the attached runner said its module calls itself, and that
    /// module's own version text: each at most 64 bytes of printable ASCII
    /// as the validator cut and sanitised them, and nothing it verified.
    /// `None` with no session attached, for a runner that did not say (one
    /// older than protocol 1.1, or a module without `mev_module_info`), and
    /// in output from before the fields.
    #[serde(default)]
    pub module_name: Option<String>,
    #[serde(default)]
    pub module_version: Option<String>,
    /// Requests of each kind that `mevQuery` took from the query-request
    /// ring, since the host started (design 5.7). These and the other
    /// `query` fields read as zero from output without them.
    #[serde(default)]
    pub query_get_accounts: u64,
    #[serde(default)]
    pub query_get_banks: u64,
    #[serde(default)]
    pub query_get_changed_accounts: u64,
    /// Reply records published on the query-response ring.
    #[serde(default)]
    pub query_records: u64,
    /// Replies that ended as `ABORTED`: a full response ring, the read
    /// budget, the hold time of a `GetChangedAccounts`, or no source.
    #[serde(default)]
    pub query_aborted: u64,
    /// `GetAccounts` replies that were `BANK_NOT_FOUND`, and `BANK_PASSED`.
    #[serde(default)]
    pub query_bank_not_found: u64,
    #[serde(default)]
    pub query_bank_passed: u64,
    /// `GetChangedAccounts` replies that were `NOT_AVAILABLE`.
    #[serde(default)]
    pub query_not_available: u64,
    /// Bytes of account data read for `GetAccounts`.
    #[serde(default)]
    pub query_read_bytes: u64,
    /// Accounts listed in `GetChangedAccounts` replies.
    #[serde(default)]
    pub query_changed_accounts: u64,
    /// Times the query-request ring reported requests lost before they
    /// were read.
    #[serde(default)]
    pub query_request_losses: u64,
    /// Sessions ended for what was found on the query-request ring.
    #[serde(default)]
    pub query_faults: u64,
    /// Whether `--mev-inject` is enabled on this host (design 6).
    #[serde(default)]
    pub inject_enabled: bool,
    /// Inject requests taken from the inject ring since the host started.
    #[serde(default)]
    pub inject_received: u64,
    /// Inject requests whose final status was `0 EXECUTED`.
    #[serde(default)]
    pub inject_executed: u64,
    /// Inject requests rejected or stopped with a non-zero status.
    #[serde(default)]
    pub inject_rejected: u64,
    /// Total `AccountInUse` retries performed on the inject path.
    #[serde(default)]
    pub inject_retries: u64,
    /// Sessions ended for a ring-level protocol fault on the inject ring.
    #[serde(default)]
    pub inject_protocol_faults: u64,
    /// Sessions ended for > 64 rejects with codes 1, 2 or 10 within 1 s.
    #[serde(default)]
    pub inject_bad_request_detaches: u64,
}

/// Outcome of the feed memory policy in `mevStatus` (design 29.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MevFeedNumaPolicy {
    /// Turned off by `--mev-disable-feed-numa-policy`: no call was made.
    Off,
    /// V and every R so far are bound to the allowed nodes.
    Applied,
    /// The validator runs under a memory policy of its own (design 29.2),
    /// which V or an R kept: nothing bound. Not an error. Added after the
    /// other names; a client built before it cannot read this value.
    Inherited,
    /// A policy call failed; `feedNumaPolicyErrno` says how.
    Refused,
    /// The kernel has no memory policy calls (`ENOSYS`).
    NotSupported,
}

#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
impl From<mev_api::shm::NumaPolicy> for MevFeedNumaPolicy {
    fn from(policy: mev_api::shm::NumaPolicy) -> Self {
        use mev_api::shm::NumaPolicy;
        match policy {
            NumaPolicy::Off => Self::Off,
            NumaPolicy::Applied => Self::Applied,
            NumaPolicy::Inherited => Self::Inherited,
            NumaPolicy::Refused { .. } => Self::Refused,
            NumaPolicy::Unsupported => Self::NotSupported,
        }
    }
}

/// `mevStatus` of an installed host. Every field is named here and none is
/// defaulted, so a field added to [`MevAdminStatus`] does not compile until
/// it is mapped.
#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
fn installed_status(status: &mev_host::HostStatus) -> MevAdminStatus {
    let totals = &status.totals;
    let [_, _, _, _, _, detach_budget, _, _] = totals.detaches;
    MevAdminStatus {
        configured: true,
        accepting: status.accepting,
        attached: status.attached,
        generation: status.generation,
        sub_version: status.sub_version,
        feed_rings: status.feed_rings,
        pool_rings_claimed: status.pool_rings_claimed,
        rings_high_watermark: status.rings_high_watermark,
        huge_pages: status.huge_pages,
        mlocked: status.mlocked,
        commit_seq: status.commit_seq,
        retired_sessions: status.retired_sessions,
        reclaimed_sessions: status.reclaimed_sessions,
        released_sessions: status.released_sessions,
        unreleased_sessions: status.unreleased_sessions,
        release_errno: status.release_errno,
        max_unreleased_sessions: status.max_unreleased_sessions,
        session_mlock_errno: status.session_mlock_errno,
        published: totals.published,
        filtered: totals.filtered,
        dropped_ring_full: totals.dropped_ring_full,
        dropped_no_ring: totals.dropped_no_ring,
        events_contention: totals.events_contention,
        status_late_max_ns: status.status_late_max_ns,
        status_late_ticks: status.status_late_ticks,
        status_timer_slack_ns: status.status_timer_slack_ns,
        ring2_try_lock_misses: totals.ring2_try_lock_misses,
        ring3_try_lock_misses: totals.ring3_try_lock_misses,
        ring2_validator_hold_max_ns: totals.ring2_validator_hold_max_ns,
        ring2_validator_hold_over_1us: totals.ring2_validator_hold_over_1us,
        ring2_service_hold_max_ns: totals.ring2_service_hold_max_ns,
        ring2_service_hold_over_1us: totals.ring2_service_hold_over_1us,
        ring3_validator_hold_max_ns: totals.ring3_validator_hold_max_ns,
        ring3_validator_hold_over_1us: totals.ring3_validator_hold_over_1us,
        ring3_service_hold_max_ns: totals.ring3_service_hold_max_ns,
        ring3_service_hold_over_1us: totals.ring3_service_hold_over_1us,
        ring2_validator_hold_count: totals.ring2_validator_hold_count,
        ring2_service_hold_count: totals.ring2_service_hold_count,
        ring3_validator_hold_count: totals.ring3_validator_hold_count,
        ring3_service_hold_count: totals.ring3_service_hold_count,
        ring2_match_index_overflow_stores: totals.ring2_match_index_overflow_stores,
        feed_numa_policy: Some(status.feed_numa_policy.into()),
        feed_numa_policy_errno: status.feed_numa_policy.errno(),
        bam_excluded: true,
        detach_budget,
        detach_budget_tap_share: totals.detach_budget_tap_share,
        detach_budget_wake_limits: totals.detach_budget_wake_limits,
        detach_budget_subscription_keys: totals.detach_budget_subscription_keys,
        last_tap_share_detach_ppm: totals.last_tap_share_detach_ppm,
        protocol_version: status
            .protocol_version
            .map(|version| mev_api::abi::DottedVersion(version).to_string()),
        module_name: status.module_name.clone(),
        module_version: status.module_version.clone(),
        query_get_accounts: status.query.get_accounts,
        query_get_banks: status.query.get_banks,
        query_get_changed_accounts: status.query.get_changed_accounts,
        query_records: status.query.records,
        query_aborted: status.query.aborted,
        query_bank_not_found: status.query.bank_not_found,
        query_bank_passed: status.query.bank_passed,
        query_not_available: status.query.not_available,
        query_read_bytes: status.query.read_bytes,
        query_changed_accounts: status.query.changed_accounts,
        query_request_losses: status.query.request_losses,
        query_faults: status.query.faults,
        inject_enabled: status.inject_enabled,
        inject_received: status.inject.received,
        inject_executed: status.inject.executed(),
        inject_rejected: status.inject.rejected(),
        inject_retries: status.inject.retries,
        inject_protocol_faults: status.inject.protocol_faults,
        inject_bad_request_detaches: status.inject.bad_request_detaches,
    }
}

/// The admin RPC `mevDetach` result.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MevAdminDetach {
    pub configured: bool,
    /// A session was installed and its detach was requested. It may be one
    /// `mevStatus` does not report attached, because it is not yet or because
    /// the host is stopping, which ends it as a shutdown.
    pub requested: bool,
    /// Its generation, 0 when none.
    pub generation: u64,
}

/// `mevStatus` of the installed host, if any.
pub fn admin_status() -> MevAdminStatus {
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    ))]
    if mev_host::configured()
        && let Some(host) = mev_host::global_host()
    {
        return installed_status(&host.status());
    }
    MevAdminStatus::default()
}

/// The startup check of design 30, on every target, before any other MEV
/// check: `socket` (`--mev-socket` given) or `inject` (`--mev-inject`
/// given) together with `bam_configured` (a BAM URL, a node's or a
/// registry's, is set) is [`MevError::WithBam`], naming `--mev-inject` when
/// it is given; otherwise `--mev-inject` without `--mev-socket` is
/// [`MevError::InjectWithoutSocket`]. Everything else is left to
/// [`MevConfig::validate`].
pub fn check_startup(socket: bool, inject: bool, bam_configured: bool) -> Result<(), MevError> {
    if (socket || inject) && bam_configured {
        return Err(MevError::WithBam { inject });
    }
    if inject && !socket {
        return Err(MevError::InjectWithoutSocket);
    }
    Ok(())
}

/// Whether an MEV host is installed in this process, a stopped one whose
/// shutdown was incomplete included (design 30). Lock-free; cold.
pub fn host_installed() -> bool {
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    ))]
    {
        mev_host::configured()
    }
    #[cfg(not(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    )))]
    {
        false
    }
}

/// Stores a BAM URL in `slot` (design 30): the URL a validator connects to
/// (`setBamUrl`) or the node BAM discovery selected. `None` is always
/// stored. A URL is stored only while no MEV host is installed in this
/// process, checked and stored under the host's gate lock, against which a
/// starting MEV service reads its own BAM URL; `false`, with nothing
/// stored, otherwise. No lock is held on return, and nothing slow runs
/// under it; the caller may hold a lock of its own that no installation
/// takes. Without a host on this target a URL is always stored.
pub fn store_bam_url<T>(slot: &arc_swap::ArcSwap<Option<T>>, url: Option<T>) -> bool {
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    ))]
    {
        mev_host::store_url_unless_installed(slot, url)
    }
    #[cfg(not(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    )))]
    {
        slot.store(Arc::new(url));
        true
    }
}

/// `mevDetach`: requests detach of the session installed now, if any,
/// whether or not it is reported attached yet.
pub fn admin_detach() -> MevAdminDetach {
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    ))]
    if mev_host::configured()
        && let Some(host) = mev_host::global_host()
    {
        // One sample: the generation queued is the one reported.
        let generation = host.request_detach_generation();
        return MevAdminDetach {
            configured: true,
            requested: generation.is_some(),
            generation: generation.unwrap_or(0),
        };
    }
    MevAdminDetach::default()
}

#[cfg(all(test, target_pointer_width = "64", target_endian = "little"))]
mod tests {
    use {
        super::*,
        mev_api::layout::{MAX_ACCOUNT_BYTES_CAP, MAX_COMMIT_CALL_BYTES_CAP, MAX_RECORD_BYTES_CAP},
    };

    #[test]
    fn defaults_are_the_api_defaults_and_valid() {
        let config = MevConfig::new(PathBuf::from("/tmp/mev.sock"));
        // No explicit count: the layout without a thread configuration is
        // the smallest derived one, which is the API default.
        assert_eq!(config.feed_rings, None);
        assert_eq!(DEFAULT_FEED_RINGS, LayoutConfig::default().feed_ring_count);
        assert_eq!(
            FIXED_FEED_RINGS.checked_add(MIN_DERIVED_POOL_RINGS),
            Some(DEFAULT_FEED_RINGS)
        );
        assert_eq!(FIXED_FEED_RINGS, mev_api::layout::MIN_FEED_RINGS);
        assert_eq!(
            MAX_FEED_RINGS,
            mev_api::layout::RunnerLayoutLimits::default().max_feed_rings
        );
        assert_eq!(config.layout(), LayoutConfig::default());
        assert_eq!(config.limits(), Limits::default());
        assert_eq!(config.validate(false), Ok(()));
    }

    /// `mevStatus` output from before the 23.2 fields still deserializes,
    /// the added fields reading as zero or none; a field of the original
    /// shape is still required; the current shape round-trips.
    #[test]
    fn admin_status_reads_the_shape_without_the_release_fields()
    -> Result<(), Box<dyn std::error::Error>> {
        let current = MevAdminStatus {
            configured: true,
            attached: true,
            generation: 7,
            sub_version: Some(3),
            released_sessions: 5,
            unreleased_sessions: 1,
            release_errno: Some(95),
            max_unreleased_sessions: 2,
            ..MevAdminStatus::default()
        };
        let json = serde_json::to_value(&current)?;
        assert_eq!(
            serde_json::from_value::<MevAdminStatus>(json.clone())?,
            current
        );

        let mut legacy = json.clone();
        let fields = legacy
            .as_object_mut()
            .ok_or("the admin status serializes as a JSON object")?;
        for added in [
            "releasedSessions",
            "unreleasedSessions",
            "releaseErrno",
            "maxUnreleasedSessions",
        ] {
            assert!(fields.remove(added).is_some(), "{added}");
        }
        assert_eq!(
            serde_json::from_value::<MevAdminStatus>(legacy)?,
            MevAdminStatus {
                released_sessions: 0,
                unreleased_sessions: 0,
                release_errno: None,
                max_unreleased_sessions: 0,
                ..current
            }
        );

        let mut short = json;
        assert!(
            short
                .as_object_mut()
                .ok_or("the admin status serializes as a JSON object")?
                .remove("generation")
                .is_some()
        );
        assert!(serde_json::from_value::<MevAdminStatus>(short).is_err());
        Ok(())
    }

    /// The four hold counts of design 25.4 are in `mevStatus` under these
    /// names, zero ones included, round-trip, and read as zero from output
    /// that predates them while the older lock fields keep their values.
    #[test]
    fn admin_status_carries_the_hold_counts_and_reads_the_shape_without_them()
    -> Result<(), Box<dyn std::error::Error>> {
        let current = MevAdminStatus {
            configured: true,
            generation: 7,
            ring2_validator_hold_over_1us: 12,
            ring3_validator_hold_over_1us: 16,
            ring2_validator_hold_count: 21,
            ring2_service_hold_count: 0,
            ring3_validator_hold_count: 23,
            ring3_service_hold_count: 24,
            ..MevAdminStatus::default()
        };
        let mut json = serde_json::to_value(&current)?;
        assert_eq!(
            serde_json::from_value::<MevAdminStatus>(json.clone())?,
            current
        );
        let fields = json
            .as_object_mut()
            .ok_or("the admin status serializes as a JSON object")?;
        for (name, value) in [
            ("ring2ValidatorHoldCount", 21),
            ("ring2ServiceHoldCount", 0),
            ("ring3ValidatorHoldCount", 23),
            ("ring3ServiceHoldCount", 24),
        ] {
            let removed = fields.remove(name).ok_or(name)?;
            assert_eq!(removed.as_u64(), Some(value), "{name}");
        }
        assert_eq!(
            serde_json::from_value::<MevAdminStatus>(json)?,
            MevAdminStatus {
                ring2_validator_hold_count: 0,
                ring3_validator_hold_count: 0,
                ring3_service_hold_count: 0,
                ..current
            }
        );
        Ok(())
    }

    /// The status of an installed host maps field by field: every admin
    /// field is the host value of the same name, each one distinct here,
    /// and `configured` is set.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn an_installed_host_status_maps_every_field_by_name() {
        let status = mev_host::HostStatus {
            accepting: true,
            attached: true,
            generation: 1,
            sub_version: Some(2),
            protocol_version: Some(0x0001_0000),
            module_name: Some("name".to_string()),
            module_version: Some("0.1".to_string()),
            feed_rings: 3,
            pool_rings_claimed: 4,
            rings_high_watermark: 5,
            huge_pages: true,
            mlocked: true,
            commit_seq: 6,
            retired_sessions: 7,
            reclaimed_sessions: 8,
            released_sessions: 9,
            unreleased_sessions: 10,
            release_errno: Some(11),
            max_unreleased_sessions: 12,
            session_mlock_errno: Some(13),
            feed_numa_policy: mev_api::shm::NumaPolicy::Refused { errno: 39 },
            direct_zero_wakes: 14,
            status_ticks: 15,
            status_late_max_ns: 16,
            status_late_ticks: 17,
            status_timer_slack_ns: 18,
            totals: mev_host::FeedTotals {
                published: 19,
                filtered: 20,
                dropped_ring_full: 21,
                dropped_no_ring: 22,
                events_contention: 23,
                ring2_try_lock_misses: 24,
                ring3_try_lock_misses: 25,
                ring2_validator_hold_max_ns: 26,
                ring2_validator_hold_over_1us: 27,
                ring2_service_hold_max_ns: 28,
                ring2_service_hold_over_1us: 29,
                ring3_validator_hold_max_ns: 30,
                ring3_validator_hold_over_1us: 31,
                ring3_service_hold_max_ns: 32,
                ring3_service_hold_over_1us: 33,
                ring2_validator_hold_count: 34,
                ring2_service_hold_count: 35,
                ring3_validator_hold_count: 36,
                ring3_service_hold_count: 37,
                ring2_match_index_overflow_stores: 38,
                // Each its own value, so that a swap of two shows.
                detaches: [40, 41, 42, 43, 44, 45, 46, 47],
                detach_budget_tap_share: 48,
                detach_budget_wake_limits: 49,
                detach_budget_subscription_keys: 50,
                last_tap_share_detach_ppm: 51,
                ..mev_host::FeedTotals::default()
            },
            query: mev_host::QueryTotals {
                get_accounts: 60,
                get_banks: 61,
                get_changed_accounts: 62,
                records: 63,
                aborted: 64,
                bank_not_found: 65,
                bank_passed: 66,
                not_available: 67,
                read_bytes: 68,
                changed_accounts: 69,
                request_losses: 70,
                faults: 71,
            },
            inject_enabled: true,
            inject: mev_host::InjectTotals {
                received: 80,
                by_status: [72, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                retries: 81,
                request_losses: 82,
                protocol_faults: 83,
                bad_request_detaches: 84,
                result_drops: 85,
            },
        };
        assert_eq!(
            installed_status(&status),
            MevAdminStatus {
                configured: true,
                accepting: true,
                attached: true,
                generation: 1,
                sub_version: Some(2),
                feed_rings: 3,
                pool_rings_claimed: 4,
                rings_high_watermark: 5,
                huge_pages: true,
                mlocked: true,
                commit_seq: 6,
                retired_sessions: 7,
                reclaimed_sessions: 8,
                released_sessions: 9,
                unreleased_sessions: 10,
                release_errno: Some(11),
                max_unreleased_sessions: 12,
                session_mlock_errno: Some(13),
                published: 19,
                filtered: 20,
                dropped_ring_full: 21,
                dropped_no_ring: 22,
                events_contention: 23,
                status_late_max_ns: 16,
                status_late_ticks: 17,
                status_timer_slack_ns: 18,
                ring2_try_lock_misses: 24,
                ring3_try_lock_misses: 25,
                ring2_validator_hold_max_ns: 26,
                ring2_validator_hold_over_1us: 27,
                ring2_service_hold_max_ns: 28,
                ring2_service_hold_over_1us: 29,
                ring3_validator_hold_max_ns: 30,
                ring3_validator_hold_over_1us: 31,
                ring3_service_hold_max_ns: 32,
                ring3_service_hold_over_1us: 33,
                ring2_validator_hold_count: 34,
                ring2_service_hold_count: 35,
                ring3_validator_hold_count: 36,
                ring3_service_hold_count: 37,
                ring2_match_index_overflow_stores: 38,
                feed_numa_policy: Some(MevFeedNumaPolicy::Refused),
                feed_numa_policy_errno: Some(39),
                bam_excluded: true,
                detach_budget: 45,
                detach_budget_tap_share: 48,
                detach_budget_wake_limits: 49,
                detach_budget_subscription_keys: 50,
                last_tap_share_detach_ppm: 51,
                protocol_version: Some("1.0".to_string()),
                module_name: Some("name".to_string()),
                module_version: Some("0.1".to_string()),
                query_get_accounts: 60,
                query_get_banks: 61,
                query_get_changed_accounts: 62,
                query_records: 63,
                query_aborted: 64,
                query_bank_not_found: 65,
                query_bank_passed: 66,
                query_not_available: 67,
                query_read_bytes: 68,
                query_changed_accounts: 69,
                query_request_losses: 70,
                query_faults: 71,
                inject_enabled: true,
                inject_received: 80,
                inject_executed: 72,
                inject_rejected: 8,
                inject_retries: 81,
                inject_protocol_faults: 83,
                inject_bad_request_detaches: 84,
            }
        );
    }

    /// The session's protocol version and the module's identity (design
    /// 28.7) are in `mevStatus` under these names, round-trip, and read as
    /// none from output that predates them.
    #[test]
    fn admin_status_carries_the_protocol_and_module_and_reads_the_shape_without_them()
    -> Result<(), Box<dyn std::error::Error>> {
        let current = MevAdminStatus {
            configured: true,
            attached: true,
            generation: 7,
            protocol_version: Some("1.1".to_string()),
            module_name: Some("mev-placeholder-module".to_string()),
            module_version: Some("4.5.0".to_string()),
            ..MevAdminStatus::default()
        };
        let mut json = serde_json::to_value(&current)?;
        assert_eq!(
            serde_json::from_value::<MevAdminStatus>(json.clone())?,
            current
        );
        let fields = json
            .as_object_mut()
            .ok_or("the admin status serializes as a JSON object")?;
        for (name, value) in [
            ("protocolVersion", "1.1"),
            ("moduleName", "mev-placeholder-module"),
            ("moduleVersion", "4.5.0"),
        ] {
            let removed = fields.remove(name).ok_or(name)?;
            assert_eq!(removed.as_str(), Some(value), "{name}");
        }
        assert_eq!(
            serde_json::from_value::<MevAdminStatus>(json)?,
            MevAdminStatus {
                protocol_version: None,
                module_name: None,
                module_version: None,
                ..current
            }
        );
        // With nothing attached all three are null.
        let idle = serde_json::to_value(MevAdminStatus::default())?;
        for name in ["protocolVersion", "moduleName", "moduleVersion"] {
            assert_eq!(idle.get(name), Some(&serde_json::Value::Null), "{name}");
        }
        Ok(())
    }

    /// The budget ends, their causes and the last measured tap share are in
    /// `mevStatus` under these names, zero ones included, round-trip, and
    /// read as zero from output that predates them.
    #[test]
    fn admin_status_carries_the_budget_ends_and_reads_the_shape_without_them()
    -> Result<(), Box<dyn std::error::Error>> {
        let current = MevAdminStatus {
            configured: true,
            generation: 7,
            detach_budget: 5,
            detach_budget_tap_share: 3,
            detach_budget_wake_limits: 2,
            detach_budget_subscription_keys: 0,
            last_tap_share_detach_ppm: 25_600,
            ..MevAdminStatus::default()
        };
        let mut json = serde_json::to_value(&current)?;
        assert_eq!(
            serde_json::from_value::<MevAdminStatus>(json.clone())?,
            current
        );
        let fields = json
            .as_object_mut()
            .ok_or("the admin status serializes as a JSON object")?;
        for (name, value) in [
            ("detachBudget", 5),
            ("detachBudgetTapShare", 3),
            ("detachBudgetWakeLimits", 2),
            ("detachBudgetSubscriptionKeys", 0),
            ("lastTapShareDetachPpm", 25_600),
        ] {
            let removed = fields.remove(name).ok_or(name)?;
            assert_eq!(removed.as_u64(), Some(value), "{name}");
        }
        assert_eq!(
            serde_json::from_value::<MevAdminStatus>(json)?,
            MevAdminStatus {
                detach_budget: 0,
                detach_budget_tap_share: 0,
                detach_budget_wake_limits: 0,
                last_tap_share_detach_ppm: 0,
                ..current
            }
        );
        Ok(())
    }

    /// Design 30: `bamExcluded` is in `mevStatus` under that name, false
    /// without a host, and reads as false from output that predates it.
    #[test]
    fn admin_status_carries_the_bam_exclusion_and_reads_the_shape_without_it()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(!MevAdminStatus::default().bam_excluded);
        let current = MevAdminStatus {
            configured: true,
            generation: 7,
            bam_excluded: true,
            ..MevAdminStatus::default()
        };
        let mut json = serde_json::to_value(&current)?;
        assert_eq!(
            serde_json::from_value::<MevAdminStatus>(json.clone())?,
            current
        );
        let removed = json
            .as_object_mut()
            .ok_or("the admin status serializes as a JSON object")?
            .remove("bamExcluded")
            .ok_or("bamExcluded")?;
        assert_eq!(removed, serde_json::Value::Bool(true));
        assert_eq!(
            serde_json::from_value::<MevAdminStatus>(json)?,
            MevAdminStatus {
                bam_excluded: false,
                ..current
            }
        );
        Ok(())
    }

    /// Design 30: the startup order. A BAM URL with `--mev-socket` or
    /// `--mev-inject` is the conflict, naming the inject flag when given;
    /// without one, `--mev-inject` alone needs the socket; neither flag, or
    /// the socket alone, passes.
    #[test]
    fn startup_conflict_order() {
        for bam in [false, true] {
            assert_eq!(check_startup(false, false, bam), Ok(()));
        }
        assert_eq!(check_startup(true, false, false), Ok(()));
        let with_bam = |inject| Err(MevError::WithBam { inject });
        assert_eq!(check_startup(true, false, true), with_bam(false));
        for socket in [false, true] {
            assert_eq!(check_startup(socket, true, true), with_bam(true));
        }
        let without_socket = Err(MevError::InjectWithoutSocket);
        assert_eq!(check_startup(false, true, false), without_socket);
        // Inject with the socket and no BAM: left to `validate`.
        assert_eq!(check_startup(true, true, false), Ok(()));
        for inject in [false, true] {
            let text = MevError::WithBam { inject }.to_string();
            let flag = if inject {
                "--mev-inject"
            } else {
                "--mev-socket"
            };
            for part in [flag, "--bam-url", "choose one"] {
                assert!(text.contains(part), "{part:?} is not in {text:?}");
            }
        }
    }

    /// Design 29.1, 29.2: every outcome of the feed memory policy maps to
    /// its `mevStatus` name and errno, and reads back.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn the_feed_numa_policy_maps_to_its_admin_name_and_errno()
    -> Result<(), Box<dyn std::error::Error>> {
        use mev_api::shm::NumaPolicy;
        for (policy, name, errno) in [
            (NumaPolicy::Off, "off", None),
            (NumaPolicy::Applied, "applied", None),
            (NumaPolicy::Inherited, "inherited", None),
            (NumaPolicy::Refused { errno: 1 }, "refused", Some(1)),
            (NumaPolicy::Unsupported, "notSupported", Some(libc::ENOSYS)),
        ] {
            let status = MevAdminStatus {
                feed_numa_policy: Some(policy.into()),
                feed_numa_policy_errno: policy.errno(),
                ..MevAdminStatus::default()
            };
            let json = serde_json::to_value(&status)?;
            let expected_name = serde_json::Value::from(name);
            assert_eq!(
                json.get("feedNumaPolicy"),
                Some(&expected_name),
                "{policy:?}"
            );
            // Present in every case: the signed errno, or JSON null.
            let expected_errno = errno.map_or(serde_json::Value::Null, |errno| {
                serde_json::Value::from(i64::from(errno))
            });
            assert_eq!(
                json.get("feedNumaPolicyErrno"),
                Some(&expected_errno),
                "{policy:?}"
            );
            assert_eq!(serde_json::from_value::<MevAdminStatus>(json)?, status);
        }
        Ok(())
    }

    /// The two feed memory policy fields are additive: output without them
    /// reads as unknown (`None`), and an unconfigured status carries none.
    #[test]
    fn admin_status_reads_the_shape_without_the_feed_numa_policy()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(MevAdminStatus::default().feed_numa_policy, None);
        assert_eq!(MevAdminStatus::default().feed_numa_policy_errno, None);
        let current = MevAdminStatus {
            configured: true,
            generation: 7,
            feed_numa_policy: Some(MevFeedNumaPolicy::Refused),
            feed_numa_policy_errno: Some(1),
            ..MevAdminStatus::default()
        };
        let mut json = serde_json::to_value(&current)?;
        let fields = json
            .as_object_mut()
            .ok_or("the admin status serializes as a JSON object")?;
        for name in ["feedNumaPolicy", "feedNumaPolicyErrno"] {
            assert!(fields.remove(name).is_some(), "{name}");
        }
        assert_eq!(
            serde_json::from_value::<MevAdminStatus>(json)?,
            MevAdminStatus {
                feed_numa_policy: None,
                feed_numa_policy_errno: None,
                ..current
            }
        );
        Ok(())
    }

    /// The match index overflow count of design 25.5 is in `mevStatus` under
    /// this name, round-trips, and reads as zero from output that predates
    /// it.
    #[test]
    fn admin_status_carries_the_overflow_count_and_reads_the_shape_without_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let current = MevAdminStatus {
            configured: true,
            generation: 7,
            ring2_try_lock_misses: 3,
            ring2_match_index_overflow_stores: 5,
            ..MevAdminStatus::default()
        };
        let mut json = serde_json::to_value(&current)?;
        assert_eq!(
            serde_json::from_value::<MevAdminStatus>(json.clone())?,
            current
        );
        let removed = json
            .as_object_mut()
            .ok_or("the admin status serializes as a JSON object")?
            .remove("ring2MatchIndexOverflowStores")
            .ok_or("ring2MatchIndexOverflowStores")?;
        assert_eq!(removed.as_u64(), Some(5));
        assert_eq!(
            serde_json::from_value::<MevAdminStatus>(json)?,
            MevAdminStatus {
                ring2_match_index_overflow_stores: 0,
                ..current
            }
        );
        Ok(())
    }

    /// The ten lock fields of design 25.2 are in `mevStatus` under these
    /// names, round-trip, and read as zero from output that predates them.
    #[test]
    fn admin_status_carries_the_lock_fields_and_reads_the_shape_without_them()
    -> Result<(), Box<dyn std::error::Error>> {
        let current = MevAdminStatus {
            configured: true,
            generation: 7,
            events_contention: 5,
            ring2_try_lock_misses: 3,
            ring3_try_lock_misses: 1,
            ring2_validator_hold_max_ns: 11,
            ring2_validator_hold_over_1us: 12,
            ring2_service_hold_max_ns: 13,
            ring2_service_hold_over_1us: 14,
            ring3_validator_hold_max_ns: 15,
            ring3_validator_hold_over_1us: 16,
            ring3_service_hold_max_ns: 17,
            ring3_service_hold_over_1us: 18,
            ..MevAdminStatus::default()
        };
        let mut json = serde_json::to_value(&current)?;
        assert_eq!(
            serde_json::from_value::<MevAdminStatus>(json.clone())?,
            current
        );
        let fields = json
            .as_object_mut()
            .ok_or("the admin status serializes as a JSON object")?;
        for (name, value) in [
            ("ring2TryLockMisses", 3),
            ("ring3TryLockMisses", 1),
            ("ring2ValidatorHoldMaxNs", 11),
            ("ring2ValidatorHoldOver1us", 12),
            ("ring2ServiceHoldMaxNs", 13),
            ("ring2ServiceHoldOver1us", 14),
            ("ring3ValidatorHoldMaxNs", 15),
            ("ring3ValidatorHoldOver1us", 16),
            ("ring3ServiceHoldMaxNs", 17),
            ("ring3ServiceHoldOver1us", 18),
        ] {
            let removed = fields.remove(name).ok_or(name)?;
            assert_eq!(removed.as_u64(), Some(value), "{name}");
        }
        assert_eq!(
            serde_json::from_value::<MevAdminStatus>(json)?,
            MevAdminStatus {
                configured: true,
                generation: 7,
                events_contention: 5,
                ..MevAdminStatus::default()
            }
        );
        Ok(())
    }

    #[test]
    fn invalid_values_and_inject_are_refused() {
        let base = MevConfig::new(PathBuf::from("/tmp/mev.sock"));
        let check = |change: fn(&mut MevConfig)| {
            let mut config = base.clone();
            change(&mut config);
            config.validate(false)
        };
        assert!(check(|c| c.feed_rings = Some(3)).is_err());
        assert!(check(|c| c.feed_rings = Some(0)).is_err());
        assert_eq!(check(|c| c.feed_rings = Some(4)), Ok(()));
        assert_eq!(check(|c| c.feed_rings = Some(MAX_FEED_RINGS)), Ok(()));
        assert_eq!(
            check(|c| c.feed_rings = Some(MAX_FEED_RINGS.saturating_add(1))),
            Err(MevError::Config("--mev-feed-rings is above 1024"))
        );
        assert!(check(|c| c.feed_ring_bytes = 3 << 20).is_err());
        assert!(check(|c| c.max_account_bytes = MAX_ACCOUNT_BYTES_CAP + 1).is_err());
        assert!(check(|c| c.max_record_bytes = MAX_RECORD_BYTES_CAP + 1).is_err());
        assert!(check(|c| c.max_commit_call_bytes = MAX_COMMIT_CALL_BYTES_CAP + 1).is_err());
        assert_eq!(check(|c| c.max_injects_per_slot = u32::MAX), Ok(()));
        assert_eq!(
            check(|c| c.max_account_bytes = MAX_ACCOUNT_BYTES_CAP),
            Ok(())
        );
        // Design 23.2: a positive limit, 2 by default.
        assert_eq!(base.max_unreleased_sessions, 2);
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        assert_eq!(
            DEFAULT_MAX_UNRELEASED_SESSIONS,
            mev_host::DEFAULT_MAX_UNRELEASED_SESSIONS
        );
        assert!(matches!(
            check(|c| c.max_unreleased_sessions = 0),
            Err(MevError::Config(_))
        ));
        assert_eq!(check(|c| c.max_unreleased_sessions = 1), Ok(()));
        assert_eq!(check(|c| c.max_unreleased_sessions = u32::MAX), Ok(()));
        assert_eq!(check(|c| c.inject = true), Ok(()));
        // Design 30: with BAM the conflict is reported first, naming the
        // option given.
        let mut config = base.clone();
        config.inject = true;
        let with_bam = |inject| Err(MevError::WithBam { inject });
        assert_eq!(config.validate(true), with_bam(true));
        assert_eq!(base.validate(true), with_bam(false));
    }

    /// Design 21.3 admission: a record cap of 159 is refused and 160 (or
    /// 175, which is 160 once aligned) admitted, with the default rings, the
    /// smallest feed ring, and four rings (no pool); the commit-call cap may
    /// be 0. The query and inject rings are not configurable here and take
    /// no part.
    #[test]
    fn the_record_floor_is_160_bytes_on_every_feed_layout() {
        use mev_api::wire::{TxCommit, record_len};
        assert_eq!(record_len(TxCommit::SIZE), Some(MIN_MAX_RECORD_BYTES));
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        assert_eq!(MIN_MAX_RECORD_BYTES, mev_host::MIN_FEED_RECORD_BYTES);
        let base = MevConfig::new(PathBuf::from("/tmp/mev.sock"));
        for (feed_rings, feed_ring_bytes) in [(64, 16 << 20), (64, 4096), (4, 4096)] {
            let with = |max_record_bytes, max_commit_call_bytes| {
                MevConfig {
                    feed_rings: Some(feed_rings),
                    feed_ring_bytes,
                    max_record_bytes,
                    max_commit_call_bytes,
                    ..base.clone()
                }
                .validate(false)
            };
            for refused in [0, 144, 159] {
                assert!(
                    matches!(with(refused, 1 << 20), Err(MevError::Config(_))),
                    "{refused} with {feed_rings} x {feed_ring_bytes}"
                );
            }
            for admitted in [160, 175] {
                assert_eq!(with(admitted, 1 << 20), Ok(()));
            }
            assert_eq!(with(160, 0), Ok(()), "a zero call cap is valid");
        }
    }

    fn threads(workers: usize, bindings: bool, handlers: usize) -> PublisherThreads {
        PublisherThreads {
            block_production_workers: workers,
            scheduler_bindings: bindings,
            scheduler_handler_threads: handlers,
        }
    }

    /// Design 24.2, the threads counted. Internal scheduler: the configured
    /// workers, the vote worker, the 8 BAM workers and the BAM scheduler,
    /// then the bundle thread, three schedulers of handlers and 8 spare.
    /// Scheduler bindings: the larger of the startup cohort and the 64
    /// workers a session may bring, no BAM threads.
    #[test]
    fn the_estimate_counts_the_configured_threads() {
        use crate::banking_stage::BankingStage;
        assert_eq!(BankingStage::num_bam_workers(), 8);
        assert_eq!(BankingStage::max_num_workers().get(), 64);
        // 4 + 1 + 8 + 1, + 1 (bundle), + 1 (deshred), + 3 x 24, + 8.
        assert_eq!(threads(4, false, 24).pool_ring_estimate(), 96);
        // The configured count as given, also below the fallback's 4.
        assert_eq!(threads(1, false, 1).pool_ring_estimate(), 24);
        assert_eq!(threads(64, false, 4).pool_ring_estimate(), 96);
        // Bindings: max(4 + 1, 64), + 1 (bundle), + 1 (deshred), + 3 x 24, + 8.
        assert_eq!(threads(4, true, 24).pool_ring_estimate(), 146);
        assert_eq!(threads(63, true, 24).pool_ring_estimate(), 146);
        assert_eq!(threads(64, true, 24).pool_ring_estimate(), 147);
        assert_eq!(
            threads(usize::MAX, false, usize::MAX).pool_ring_estimate(),
            u64::MAX
        );
    }

    /// The counts of a real `ValidatorConfig`: its workers and bindings, and
    /// the handler count its unified scheduler pool resolves (explicit, or
    /// the pool's own default).
    #[test]
    fn the_estimate_reads_the_validator_configuration() {
        use {
            crate::{banking_stage::BankingStage, validator::ValidatorConfig},
            solana_unified_scheduler_pool::DefaultSchedulerPool,
        };
        let mut config = ValidatorConfig::default_for_test();
        let default = PublisherThreads::from_validator_config(&config);
        assert_eq!(
            default,
            threads(
                BankingStage::default_num_workers().get(),
                false,
                DefaultSchedulerPool::default_handler_count()
            )
        );
        config.block_production_num_workers = BankingStage::max_num_workers();
        config.unified_scheduler_handler_threads = Some(7);
        config.enable_scheduler_bindings = true;
        assert_eq!(
            PublisherThreads::from_validator_config(&config),
            threads(64, true, 7)
        );
    }

    /// Design 24.2, the count in effect: derived within 60..=1020 pool rings
    /// (64..=1024 in total), an explicit total as given. Every plan is a
    /// layout `mev-api` admits with that many rings.
    #[test]
    fn the_feed_ring_plan_is_derived_or_explicit() {
        let base = MevConfig {
            feed_ring_bytes: 4096,
            ..MevConfig::new(PathBuf::from("/tmp/mev.sock"))
        };
        let plan = |feed_rings: Option<u32>, threads: &PublisherThreads| {
            let config = MevConfig {
                feed_rings,
                ..base.clone()
            };
            assert_eq!(config.validate(false), Ok(()));
            let plan = config.feed_ring_plan(threads);
            let layout = mev_api::layout::Layout::new(&config.layout_with(plan.total));
            assert_eq!(
                layout.map(|layout| layout.feed_ring_count()),
                Ok(plan.total)
            );
            assert_eq!(plan.explicit, feed_rings.is_some());
            assert_eq!(plan.estimated_pool, threads.pool_ring_estimate());
            (plan.total, plan.pool(), plan.undersized())
        };
        // Derived: the floor, the estimate, the top.
        assert_eq!(plan(None, &threads(4, false, 2)), (64, 60, false));
        assert_eq!(plan(None, &threads(4, false, 24)), (100, 96, false));
        assert_eq!(plan(None, &threads(4, true, 24)), (150, 146, false));
        // 63 + 1 + 8 + 1, + 1 (bundle), + 1 (deshred), + 3 x 312, + 8 = 1019;
        // 64 workers: 1020; one handler more: 1023.
        assert_eq!(plan(None, &threads(63, false, 312)), (1023, 1019, false));
        assert_eq!(plan(None, &threads(64, false, 312)), (1024, 1020, false));
        assert_eq!(plan(None, &threads(64, false, 313)), (1024, 1020, false));
        assert_eq!(
            plan(None, &threads(usize::MAX, true, usize::MAX)),
            (1024, 1020, false)
        );
        // Explicit: as given, also when it equals a derived value; a warning
        // only when its pool is below the estimate.
        let large = threads(4, false, 24);
        assert_eq!(plan(Some(64), &threads(4, false, 2)), (64, 60, false));
        assert_eq!(plan(Some(64), &large), (64, 60, true));
        assert_eq!(plan(Some(100), &large), (100, 96, false));
        assert_eq!(plan(Some(99), &large), (99, 95, true));
        assert_eq!(plan(Some(4), &large), (4, 0, true));
        assert_eq!(plan(Some(1024), &large), (1024, 1020, false));
        // An estimate above 1020 is not covered by any count: the explicit
        // top is undersized too (a derived count is never reported so).
        assert_eq!(
            plan(Some(1024), &threads(64, false, 1000)),
            (1024, 1020, true)
        );
        assert_eq!(
            plan(Some(1024), &threads(64, false, 313)),
            (1024, 1020, true)
        );
        assert_eq!(
            plan(Some(1024), &threads(64, false, 312)),
            (1024, 1020, false)
        );
        assert_eq!(
            plan(Some(1023), &threads(64, false, 1000)),
            (1023, 1019, true)
        );

        // Count-only, at any ring size: the default 16 MiB rings and
        // 256 MiB rings ask for the same count, and V grows with it. The
        // region budget is applied at startup (`imp::select_feed_rings`).
        for feed_ring_bytes in [16u64 << 20, 256 << 20] {
            let config = MevConfig {
                feed_ring_bytes,
                ..MevConfig::new(PathBuf::from("/tmp/mev.sock"))
            };
            let total = config.feed_ring_plan(&large).total;
            assert_eq!(total, 100);
            let v_bytes = mev_api::layout::Layout::new(&config.layout_with(total))
                .map(|layout| layout.v_bytes())
                .unwrap_or(0);
            assert!(v_bytes >= u64::from(total).saturating_mul(feed_ring_bytes));
        }
    }

    /// The startup guard with a registry shared by another validator: armed,
    /// it fires exactly this attempt's flag, token and PubSub cancellation
    /// once and nothing of the registry; the registered PubSub callback
    /// then does nothing more. Disarmed, it fires nothing, and the stock
    /// registry exit still cancels PubSub exactly once.
    #[test]
    fn startup_guard_fires_only_its_own_attempt() {
        use {
            solana_validator_exit::Exit,
            std::sync::atomic::{AtomicU32, Ordering::Relaxed},
        };
        let counter = || Arc::new(AtomicU32::new(0));
        let count = |counter: &Arc<AtomicU32>| {
            let counter = Arc::clone(counter);
            move || {
                counter.fetch_add(1, Relaxed);
            }
        };

        for disarm in [false, true] {
            let mut shared = Exit::default();
            let other = counter();
            shared.register_exit(Box::new(count(&other)));
            let exit = Arc::new(AtomicBool::new(false));
            let cancel = CancellationToken::new();
            let pubsub = counter();
            let guard = StartupGuard::new(&exit, &cancel);
            shared.register_exit(guard.share_pubsub_cancel(count(&pubsub)));
            if disarm {
                guard.disarm();
                assert!(!exit.load(Relaxed) && !cancel.is_cancelled());
                assert_eq!(pubsub.load(Relaxed), 0);
            } else {
                drop(guard);
                assert!(exit.load(Relaxed) && cancel.is_cancelled());
                assert_eq!(pubsub.load(Relaxed), 1);
            }
            assert_eq!(other.load(Relaxed), 0, "the shared registry is not fired");
            shared.exit();
            assert_eq!(pubsub.load(Relaxed), 1, "PubSub is cancelled exactly once");
            assert_eq!(other.load(Relaxed), 1);
        }

        // Without PubSub, an armed guard still signals flag and token.
        let exit = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        drop(StartupGuard::new(&exit, &cancel));
        assert!(exit.load(Relaxed) && cancel.is_cancelled());
    }

    #[test]
    fn admin_views_are_sane_without_a_host() {
        if admin_status().configured {
            // Another test of this process installed a host.
            return;
        }
        assert_eq!(admin_status(), MevAdminStatus::default());
        assert_eq!(admin_detach(), MevAdminDetach::default());
    }
}
