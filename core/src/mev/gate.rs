//! Bounded market gate, intrabatch split, and inline triggered injection
//! (WP7, strategy-agnostic).
//!
//! When disabled (`wait_us == 0 && !batch_split`, the default) or when no MEV
//! module is attached, [`is_fast_active`] returns `false` after a single
//! relaxed atomic load, adding zero locks, zero allocations, and zero waits to
//! banking-stage `Consumer`.
//!
//! When armed:
//! - **Pre-batch**: vote transactions are never matched, split, or deferred.
//!   Non-vote transactions whose writable, non-signer, non-reserved,
//!   non-invoked, non-program accounts overlap an active market-gate entry for
//!   the current slot are deferred (`Err(TransactionError::AccountInUse)`),
//!   unless `dry_run` is set. When `batch_split` is enabled (and not
//!   `dry_run`, and not an atomic `revert_on_error` bundle), after admitting a
//!   trigger transaction (one touching any module-subscribed non-utility
//!   program), later transactions in the same batch sharing any writable gated
//!   account with it are also deferred into the next batch.
//! - **Pre-commit / Post-commit**: before `execute_and_commit_transactions_locked`
//!   runs, [`GateClearGuard`] reserves per-trigger inboxes so ultra-fast
//!   `GateDecision` or `InjectRequest` messages arriving right after `TX_COMMIT`
//!   never race. Immediately before `drop(batch)` releases bank account locks,
//!   succeeded triggers are promoted into the active market-gate map
//!   (zero-gap handoff; lock order is strictly `bank locks -> MevGate::inner`).
//! - **Inline drain**: after `drop(batch)` and cost settlement, the holding
//!   banking worker waits up to `decision_wait_us` (extended to `wait_us` on
//!   `PendingBuild` or arriving matching `InjectRequest`), draining matching
//!   `require_trigger` injections inline on its held `Bank` at `idx + 1` via
//!   `Consumer::process_and_record_aged_transactions_no_handover` with
//!   `ORIGIN_MEV_INJECT`.
//! - **Bounded safety**: hard clamps (`wait_us <= 10_000`, `decision_wait_us <=
//!   wait_us`, `slot_budget_us <= 50_000`, `min_slot_remaining_ms >= 20`),
//!   atomic per-slot wait budget, end-of-slot guard, instant wake on module
//!   detach or admin disable (`wait_us == 0`), and RAII [`GateClearGuard`]
//!   cleanup on panic or early return.

use {
    crate::{
        banking_stage::{consumer::Consumer, scheduler_messages::MaxAge},
        bundle_stage::bundle_account_locker::BundleAccountLocker,
    },
    arc_swap::ArcSwap,
    serde::{Deserialize, Serialize},
    smallvec::SmallVec,
    solana_metrics::create_datapoint,
    solana_pubkey::Pubkey,
    solana_runtime::{bank::Bank, transaction_batch::TransactionBatch},
    solana_runtime_transaction::transaction_with_meta::TransactionWithMeta,
    solana_signature::Signature,
    solana_transaction_error::TransactionError,
    std::{
        collections::{HashMap, HashSet, VecDeque},
        sync::{
            Arc, Condvar, Mutex, OnceLock, PoisonError,
            atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    },
};
#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
use {
    agave_transaction_view::resolved_transaction_view::ResolvedTransactionView,
    mev_host::InjectExecutionResult,
    solana_runtime_transaction::runtime_transaction::RuntimeTransaction,
    std::sync::mpsc::{Receiver, SyncSender},
};

/// Default of `--mev-gate-wait-us` (off).
pub const DEFAULT_MEV_GATE_WAIT_US: u64 = 0;
/// Default of `--mev-gate-decision-wait-us` (0 = use `wait_us`).
pub const DEFAULT_MEV_GATE_DECISION_WAIT_US: u64 = 0;
/// Default of `--mev-gate-batch-split` (off).
pub const DEFAULT_MEV_GATE_BATCH_SPLIT: bool = false;
/// Default of `--mev-gate-slot-budget-us` (25 ms).
pub const DEFAULT_MEV_GATE_SLOT_BUDGET_US: u64 = 25_000;
/// Default of `--mev-gate-min-slot-remaining-ms` (50 ms).
pub const DEFAULT_MEV_GATE_MIN_SLOT_REMAINING_MS: u64 = 50;
/// Default of `--mev-gate-dry-run` (off).
pub const DEFAULT_MEV_GATE_DRY_RUN: bool = false;

/// Hard upper bound on `wait_us` (10 ms).
pub const MAX_MEV_GATE_WAIT_US: u64 = 10_000;
/// Hard upper bound on `slot_budget_us` (50 ms).
pub const MAX_MEV_GATE_SLOT_BUDGET_US: u64 = 50_000;
/// Hard lower bound on `min_slot_remaining_ms` (20 ms).
pub const MIN_MEV_GATE_MIN_SLOT_REMAINING_MS: u64 = 20;

/// Maximum buffered early `GateDecision` notices kept for race absorption.
const MAX_EARLY_DECISIONS: usize = 128;
/// Maximum wait-latency samples kept per metrics reporting interval.
const WAIT_LATENCY_SAMPLE_CAP: usize = 2048;

/// Process-global fast-path flag: `true` iff `wait_us > 0 || batch_split`.
static GATE_ACTIVE_FAST: AtomicBool = AtomicBool::new(false);

/// Process-global singleton [`MevGate`] shared by `Consumer`, `mevInject`,
/// `MevService`, and `admin-rpc`.
static GLOBAL_GATE: OnceLock<Arc<MevGate>> = OnceLock::new();

/// Returns the process-global [`MevGate`] instance.
#[inline(never)]
pub fn global_gate() -> &'static Arc<MevGate> {
    GLOBAL_GATE.get_or_init(|| Arc::new(MevGate::new(MevGateConfig::default())))
}

/// Fast check executed by `Consumer` before touching any gate state.
/// When disabled or no module is attached, executes at most two relaxed
/// atomic loads and zero branches into gate code.
#[inline(always)]
pub fn is_fast_active() -> bool {
    if !GATE_ACTIVE_FAST.load(Ordering::Relaxed) {
        return false;
    }
    #[cfg(test)]
    if TEST_PROGRAM_OVERRIDE_ACTIVE.load(Ordering::Relaxed) {
        return true;
    }
    host_enabled_fast()
}

#[inline(always)]
fn host_enabled_fast() -> bool {
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    ))]
    {
        mev_host::enabled()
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

fn host_gate_capable() -> bool {
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    ))]
    {
        mev_host::active_session_gate_capable()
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

/// Strategy-agnostic gate decision signal received from the module over the
/// inject ring (`GateDecision`, ABI 1.2 / protocol 1.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateDecisionSignal {
    DoneNoArb,
    PendingBuild,
}

#[cfg(all(target_pointer_width = "64", target_endian = "little"))]
impl From<mev_api::wire::GateDecisionKind> for GateDecisionSignal {
    fn from(kind: mev_api::wire::GateDecisionKind) -> Self {
        match kind {
            mev_api::wire::GateDecisionKind::DoneNoArb => Self::DoneNoArb,
            mev_api::wire::GateDecisionKind::PendingBuild => Self::PendingBuild,
        }
    }
}

/// Live configuration for [`MevGate`], swapped lock-free via [`ArcSwap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MevGateConfig {
    /// Hard maximum wait per gated batch in microseconds (`0` disables wait;
    /// clamped to `<= 10_000`).
    pub wait_us: u64,
    /// Initial wait before requiring `PendingBuild` or an arriving
    /// `InjectRequest` (`0` means `wait_us`; clamped to `<= wait_us`).
    pub decision_wait_us: u64,
    /// Defer later transactions in the same batch that share writable gated
    /// accounts with an admitted trigger transaction.
    pub batch_split: bool,
    /// Cumulative maximum gate wait per slot in microseconds (default
    /// `25_000`, clamped to `<= 50_000`).
    pub slot_budget_us: u64,
    /// Minimum remaining slot time in milliseconds below which the gate
    /// immediately bypasses (default `50`, clamped to `>= 20`).
    pub min_slot_remaining_ms: u64,
    /// Observe triggers and split/gate counters without deferring transactions
    /// or waiting.
    pub dry_run: bool,
}

impl Default for MevGateConfig {
    fn default() -> Self {
        Self {
            wait_us: DEFAULT_MEV_GATE_WAIT_US,
            decision_wait_us: DEFAULT_MEV_GATE_DECISION_WAIT_US,
            batch_split: DEFAULT_MEV_GATE_BATCH_SPLIT,
            slot_budget_us: DEFAULT_MEV_GATE_SLOT_BUDGET_US,
            min_slot_remaining_ms: DEFAULT_MEV_GATE_MIN_SLOT_REMAINING_MS,
            dry_run: DEFAULT_MEV_GATE_DRY_RUN,
        }
    }
}

impl MevGateConfig {
    /// Applies the mandatory hard safety clamps identically across startup CLI
    /// parsing and runtime `setMevGate` admin-RPC updates.
    #[must_use]
    pub const fn clamped(self) -> Self {
        let wait_us = if self.wait_us > MAX_MEV_GATE_WAIT_US {
            MAX_MEV_GATE_WAIT_US
        } else {
            self.wait_us
        };
        let decision_wait_us = if self.decision_wait_us == 0 {
            0
        } else if self.decision_wait_us > wait_us {
            wait_us
        } else {
            self.decision_wait_us
        };
        let slot_budget_us = if self.slot_budget_us > MAX_MEV_GATE_SLOT_BUDGET_US {
            MAX_MEV_GATE_SLOT_BUDGET_US
        } else {
            self.slot_budget_us
        };
        let min_slot_remaining_ms =
            if self.min_slot_remaining_ms < MIN_MEV_GATE_MIN_SLOT_REMAINING_MS {
                MIN_MEV_GATE_MIN_SLOT_REMAINING_MS
            } else {
                self.min_slot_remaining_ms
            };
        Self {
            wait_us,
            decision_wait_us,
            batch_split: self.batch_split,
            slot_budget_us,
            min_slot_remaining_ms,
            dry_run: self.dry_run,
        }
    }

    /// Returns `true` if applying hard clamps changed any field.
    pub fn was_clamped(&self) -> bool {
        self.clamped() != *self
    }

    /// Effective initial decision wait in microseconds (`0` maps to `wait_us`).
    pub const fn effective_decision_wait_us(&self) -> u64 {
        if self.decision_wait_us == 0 || self.decision_wait_us > self.wait_us {
            self.wait_us
        } else {
            self.decision_wait_us
        }
    }

    /// Whether the gate has any active behavior enabled (`wait_us > 0` or
    /// `batch_split == true`).
    pub const fn is_armed(&self) -> bool {
        self.wait_us > 0 || self.batch_split
    }

    /// Applies an incremental runtime update and enforces hard clamps.
    #[must_use]
    pub fn apply_update(&self, update: &MevGateUpdate) -> Self {
        let next = Self {
            wait_us: update.wait_us.unwrap_or(self.wait_us),
            decision_wait_us: update.decision_wait_us.unwrap_or(self.decision_wait_us),
            batch_split: update.batch_split.unwrap_or(self.batch_split),
            slot_budget_us: update.slot_budget_us.unwrap_or(self.slot_budget_us),
            min_slot_remaining_ms: update
                .min_slot_remaining_ms
                .unwrap_or(self.min_slot_remaining_ms),
            dry_run: update.dry_run.unwrap_or(self.dry_run),
        };
        next.clamped()
    }
}

/// Partial runtime update payload for admin-RPC `setMevGate`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MevGateUpdate {
    #[serde(alias = "wait_us")]
    pub wait_us: Option<u64>,
    #[serde(alias = "decision_wait_us")]
    pub decision_wait_us: Option<u64>,
    #[serde(alias = "batch_split")]
    pub batch_split: Option<bool>,
    #[serde(alias = "slot_budget_us")]
    pub slot_budget_us: Option<u64>,
    #[serde(alias = "min_slot_remaining_ms")]
    pub min_slot_remaining_ms: Option<u64>,
    #[serde(alias = "dry_run")]
    pub dry_run: Option<bool>,
}

/// Snapshot returned by admin-RPC `getMevGate` and `setMevGate`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MevGateStatus {
    pub wait_us: u64,
    pub decision_wait_us: u64,
    pub effective_decision_wait_us: u64,
    pub batch_split: bool,
    pub slot_budget_us: u64,
    pub min_slot_remaining_ms: u64,
    pub dry_run: bool,
    #[serde(default)]
    pub inject_configured: bool,
    #[serde(default)]
    pub bam_active: bool,
    #[serde(default)]
    pub module_attached: bool,
    #[serde(default)]
    pub module_gate_capable: bool,
    #[serde(default)]
    pub active_triggers: u64,
    #[serde(default)]
    pub active_accounts: u64,
}

/// Cumulative counter snapshot of `MevGate` telemetry (matching `mev-gate`
/// datapoint fields).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MevGateMetricsSnapshot {
    pub triggers_seen: u64,
    pub batches_split: u64,
    pub txs_deferred_split: u64,
    pub txs_deferred_market_gate: u64,
    pub done_no_arb: u64,
    pub pending_build: u64,
    pub inline_injected: u64,
    pub inline_executed: u64,
    pub timeouts_decision: u64,
    pub timeouts_hard: u64,
    pub budget_bypasses: u64,
    pub end_of_slot_bypasses: u64,
    pub detach_bypasses: u64,
}

/// Inline triggered injection request handed from `mevInject` to the banking
/// worker holding the trigger's market gate.
#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
pub(crate) struct InlineInjectJob {
    pub(crate) bank_key: (u64, u64),
    pub(crate) txs: Vec<RuntimeTransaction<ResolvedTransactionView<Vec<u8>>>>,
    pub(crate) max_ages: Vec<MaxAge>,
    pub(crate) account_in_use_retries: u8,
    pub(crate) account_in_use_retry_delay_ns: u64,
    pub(crate) detach_epoch: u64,
    pub(crate) reply_tx: SyncSender<InlineInjectOutcome>,
}

#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
pub(crate) enum InlineInjectOutcome {
    Executed(InjectExecutionResult),
    Fallback {
        txs: Vec<RuntimeTransaction<ResolvedTransactionView<Vec<u8>>>>,
        max_ages: Vec<MaxAge>,
    },
}

/// Candidate trigger transaction identified during pre-batch inspection.
pub(crate) struct PreBatchTrigger {
    tx_index: usize,
    signature: Signature,
    accounts: SmallVec<[Pubkey; 8]>,
}

/// Output of [`MevGate::plan_pre_batch`].
pub(crate) struct PreBatchPlan {
    /// Transaction indices to turn into `Err(TransactionError::AccountInUse)`.
    deferred: SmallVec<[usize; 8]>,
    /// Indices already counted against `txs_deferred_market_gate` in `dry_run`
    /// mode (prevents double-counting during `recheck_locked_batch`).
    dry_run_market_gate_counted: SmallVec<[usize; 4]>,
    /// Admitted trigger transactions eligible for post-commit gating (empty in
    /// `dry_run` mode, when `wait_us == 0`, or when budget/end-of-slot bypassed).
    triggers: SmallVec<[PreBatchTrigger; 4]>,
    /// Snapshot of config at pre-batch time.
    config: MevGateConfig,
}

impl PreBatchPlan {
    #[inline(never)]
    pub(crate) fn is_deferred(&self, index: usize) -> bool {
        self.deferred.contains(&index)
    }

    #[inline]
    fn was_dry_run_market_gate_counted(&self, index: usize) -> bool {
        self.dry_run_market_gate_counted.contains(&index)
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn has_triggers(&self) -> bool {
        !self.triggers.is_empty()
    }
}

#[allow(clippy::large_enum_variant)]
enum TriggerPhase {
    PreCommit,
    Active { accounts: SmallVec<[Pubkey; 8]> },
}

struct TriggerEntry {
    guard_id: u64,
    phase: TriggerPhase,
    decision: Option<GateDecisionSignal>,
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    ))]
    inline_jobs: VecDeque<InlineInjectJob>,
}

#[derive(Default)]
struct GateState {
    next_guard_id: u64,
    /// Refcounted writable gated accounts currently held by active triggers in
    /// a slot.
    active_accounts: HashMap<(u64, Pubkey), u32>,
    /// Registered trigger entries (PreCommit or Active).
    triggers: HashMap<(u64, Signature), TriggerEntry>,
    /// Bounded FIFO cache of early `GateDecision`s that arrived before
    /// registration.
    early_decisions: VecDeque<(u64, Signature, GateDecisionSignal)>,
}

impl GateState {
    fn alloc_guard_id(&mut self) -> u64 {
        self.next_guard_id = self.next_guard_id.wrapping_add(1).max(1);
        self.next_guard_id
    }

    fn insert_active_accounts(
        &mut self,
        slot: u64,
        accounts: &[Pubkey],
        active_account_count: &AtomicUsize,
    ) {
        for key in accounts {
            let count = self.active_accounts.entry((slot, *key)).or_insert(0);
            *count = count.saturating_add(1);
        }
        active_account_count.store(self.active_accounts.len(), Ordering::Release);
    }

    fn remove_active_accounts(&mut self, slot: u64, accounts: &[Pubkey]) {
        for key in accounts {
            let entry_key = (slot, *key);
            let remove = if let Some(count) = self.active_accounts.get_mut(&entry_key) {
                *count = count.saturating_sub(1);
                *count == 0
            } else {
                false
            };
            if remove {
                self.active_accounts.remove(&entry_key);
            }
        }
    }

    fn take_early_decision(&mut self, slot: u64, sig: &Signature) -> Option<GateDecisionSignal> {
        let pos = self
            .early_decisions
            .iter()
            .position(|(s, entry_sig, _)| *s == slot && entry_sig == sig)?;
        self.early_decisions.remove(pos).map(|(_, _, d)| d)
    }

    fn push_early_decision(&mut self, slot: u64, sig: Signature, decision: GateDecisionSignal) {
        if let Some((_, _, existing)) = self
            .early_decisions
            .iter_mut()
            .find(|(s, entry_sig, _)| *s == slot && *entry_sig == sig)
        {
            // DoneNoArb supersedes PendingBuild.
            if matches!(decision, GateDecisionSignal::DoneNoArb) {
                *existing = decision;
            }
            return;
        }
        if self.early_decisions.len() >= MAX_EARLY_DECISIONS {
            let _ = self.early_decisions.pop_front();
        }
        self.early_decisions.push_back((slot, sig, decision));
    }

    fn remove_trigger(&mut self, slot: u64, sig: &Signature, active_account_count: &AtomicUsize) {
        if let Some(entry) = self.triggers.remove(&(slot, *sig)) {
            if let TriggerPhase::Active { accounts } = &entry.phase {
                self.remove_active_accounts(slot, accounts);
                active_account_count.store(self.active_accounts.len(), Ordering::Release);
            }
            #[cfg(all(
                target_os = "linux",
                target_env = "gnu",
                target_pointer_width = "64",
                target_endian = "little"
            ))]
            for job in entry.inline_jobs {
                let _ = job.reply_tx.send(InlineInjectOutcome::Fallback {
                    txs: job.txs,
                    max_ages: job.max_ages,
                });
            }
        }
    }

    fn clear_all(&mut self, active_account_count: &AtomicUsize) {
        self.active_accounts.clear();
        active_account_count.store(0, Ordering::Release);
        let drained: Vec<_> = self.triggers.drain().collect();
        #[cfg(all(
            target_os = "linux",
            target_env = "gnu",
            target_pointer_width = "64",
            target_endian = "little"
        ))]
        for (_, entry) in drained {
            for job in entry.inline_jobs {
                let _ = job.reply_tx.send(InlineInjectOutcome::Fallback {
                    txs: job.txs,
                    max_ages: job.max_ages,
                });
            }
        }
        #[cfg(not(all(
            target_os = "linux",
            target_env = "gnu",
            target_pointer_width = "64",
            target_endian = "little"
        )))]
        let _ = drained;
        self.early_decisions.clear();
    }
}

#[derive(Default)]
struct WaitLatencySamples {
    samples_us: Vec<u64>,
}

impl WaitLatencySamples {
    fn record(&mut self, us: u64) {
        if self.samples_us.len() < WAIT_LATENCY_SAMPLE_CAP {
            self.samples_us.push(us);
        }
    }

    fn drain_percentiles(&mut self) -> (u64, u64, u64) {
        if self.samples_us.is_empty() {
            return (0, 0, 0);
        }
        self.samples_us.sort_unstable();
        let len = self.samples_us.len();
        let at = |num: usize, den: usize| -> u64 {
            let idx = len
                .saturating_sub(1)
                .saturating_mul(num)
                .checked_div(den)
                .unwrap_or(0);
            self.samples_us.get(idx).copied().unwrap_or(0)
        };
        let p50 = at(50, 100);
        let p99 = at(99, 100);
        let max = self.samples_us.last().copied().unwrap_or(0);
        self.samples_us.clear();
        (p50, p99, max)
    }
}

#[derive(Default)]
struct GateMetrics {
    triggers_seen: AtomicU64,
    batches_split: AtomicU64,
    txs_deferred_split: AtomicU64,
    txs_deferred_market_gate: AtomicU64,
    done_no_arb: AtomicU64,
    pending_build: AtomicU64,
    inline_injected: AtomicU64,
    inline_executed: AtomicU64,
    timeouts_decision: AtomicU64,
    timeouts_hard: AtomicU64,
    budget_bypasses: AtomicU64,
    end_of_slot_bypasses: AtomicU64,
    detach_bypasses: AtomicU64,
    slot_wait_max_us: AtomicU64,
    latencies: Mutex<WaitLatencySamples>,
    last_reported: Mutex<MevGateMetricsSnapshot>,
}

impl GateMetrics {
    fn snapshot(&self) -> MevGateMetricsSnapshot {
        MevGateMetricsSnapshot {
            triggers_seen: self.triggers_seen.load(Ordering::Relaxed),
            batches_split: self.batches_split.load(Ordering::Relaxed),
            txs_deferred_split: self.txs_deferred_split.load(Ordering::Relaxed),
            txs_deferred_market_gate: self.txs_deferred_market_gate.load(Ordering::Relaxed),
            done_no_arb: self.done_no_arb.load(Ordering::Relaxed),
            pending_build: self.pending_build.load(Ordering::Relaxed),
            inline_injected: self.inline_injected.load(Ordering::Relaxed),
            inline_executed: self.inline_executed.load(Ordering::Relaxed),
            timeouts_decision: self.timeouts_decision.load(Ordering::Relaxed),
            timeouts_hard: self.timeouts_hard.load(Ordering::Relaxed),
            budget_bypasses: self.budget_bypasses.load(Ordering::Relaxed),
            end_of_slot_bypasses: self.end_of_slot_bypasses.load(Ordering::Relaxed),
            detach_bypasses: self.detach_bypasses.load(Ordering::Relaxed),
        }
    }

    fn reset(&self) {
        self.triggers_seen.store(0, Ordering::Relaxed);
        self.batches_split.store(0, Ordering::Relaxed);
        self.txs_deferred_split.store(0, Ordering::Relaxed);
        self.txs_deferred_market_gate.store(0, Ordering::Relaxed);
        self.done_no_arb.store(0, Ordering::Relaxed);
        self.pending_build.store(0, Ordering::Relaxed);
        self.inline_injected.store(0, Ordering::Relaxed);
        self.inline_executed.store(0, Ordering::Relaxed);
        self.timeouts_decision.store(0, Ordering::Relaxed);
        self.timeouts_hard.store(0, Ordering::Relaxed);
        self.budget_bypasses.store(0, Ordering::Relaxed);
        self.end_of_slot_bypasses.store(0, Ordering::Relaxed);
        self.detach_bypasses.store(0, Ordering::Relaxed);
        self.slot_wait_max_us.store(0, Ordering::Relaxed);
        self.latencies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .samples_us
            .clear();
        *self
            .last_reported
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = MevGateMetricsSnapshot::default();
    }
}

/// Strategy-agnostic bounded market gate and intrabatch splitter.
pub struct MevGate {
    config: ArcSwap<MevGateConfig>,
    detach_epoch: AtomicU64,
    admin_epoch: AtomicU64,
    latest_slot: AtomicU64,
    /// Packed `(slot_low32 << 32) | used_us_u32` for race-free per-slot wait
    /// budget accounting across concurrent banking workers.
    slot_wait_packed: AtomicU64,
    /// Lock-free mirror of `inner.active_accounts.len()` (`Release` on every
    /// mutation under `inner`, `Acquire` on pre-batch and post-lock checks) so
    /// empty-gate batches take zero locks.
    active_account_count: AtomicUsize,
    inner: Mutex<GateState>,
    changed: Condvar,
    metrics: GateMetrics,
}

impl MevGate {
    pub fn new(config: MevGateConfig) -> Self {
        let clamped = config.clamped();
        Self {
            config: ArcSwap::from_pointee(clamped),
            detach_epoch: AtomicU64::new(0),
            admin_epoch: AtomicU64::new(0),
            latest_slot: AtomicU64::new(0),
            slot_wait_packed: AtomicU64::new(0),
            active_account_count: AtomicUsize::new(0),
            inner: Mutex::new(GateState::default()),
            changed: Condvar::new(),
            metrics: GateMetrics::default(),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, GateState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the live configuration lock-free.
    #[inline]
    pub fn config(&self) -> MevGateConfig {
        **self.config.load()
    }

    /// Atomically replaces the live configuration (enforcing hard clamps).
    /// Setting `wait_us == 0` immediately wakes and clears any active waiters
    /// (`admin_disabled`).
    pub fn set_config(&self, config: MevGateConfig) -> MevGateConfig {
        let clamped = config.clamped();
        self.config.store(Arc::new(clamped));
        self.sync_fast_flag(clamped);
        if clamped.wait_us == 0 {
            self.admin_epoch.fetch_add(1, Ordering::SeqCst);
            let mut state = self.lock_state();
            state.clear_all(&self.active_account_count);
            self.changed.notify_all();
        }
        clamped
    }

    /// Applies a partial runtime update and returns the resulting clamped
    /// configuration.
    pub fn apply_update(&self, update: &MevGateUpdate) -> MevGateConfig {
        let current = self.config();
        let next = current.apply_update(update);
        self.set_config(next)
    }

    fn sync_fast_flag(&self, cfg: MevGateConfig) {
        if std::ptr::eq(self, Arc::as_ptr(global_gate())) {
            GATE_ACTIVE_FAST.store(cfg.is_armed(), Ordering::SeqCst);
        }
    }

    /// Initializes the global gate for a validator startup with `config` and
    /// resets per-slot/metrics state cleanly.
    pub fn initialize_global(config: MevGateConfig) -> MevGateConfig {
        let gate = global_gate();
        gate.reset_state();
        gate.set_config(config)
    }

    /// Disarms and resets the global gate (used on `MevService::drop`).
    pub fn reset_global() {
        let gate = global_gate();
        gate.set_config(MevGateConfig::default());
        gate.reset_state();
    }

    fn reset_state(&self) {
        self.latest_slot.store(0, Ordering::Relaxed);
        self.slot_wait_packed.store(0, Ordering::Relaxed);
        self.metrics.reset();
        let mut state = self.lock_state();
        state.clear_all(&self.active_account_count);
        self.changed.notify_all();
    }

    /// Immediately wakes and clears all active waiters and stale early
    /// decisions when the MEV module detaches, disconnects, is replaced, or the
    /// host stops.
    pub fn on_detach(&self) {
        self.detach_epoch.fetch_add(1, Ordering::SeqCst);
        let mut state = self.lock_state();
        state.clear_all(&self.active_account_count);
        self.changed.notify_all();
    }

    /// Delivers a `GateDecision` (`DoneNoArb` or `PendingBuild`) from
    /// `mevInject` directly into the market gate, waking waiting banking
    /// workers immediately.
    pub fn on_gate_decision(
        &self,
        slot: u64,
        trigger_signature: [u8; 64],
        decision: GateDecisionSignal,
    ) {
        let sig = Signature::from(trigger_signature);
        let mut state = self.lock_state();
        if let Some(entry) = state.triggers.get_mut(&(slot, sig)) {
            let apply = !matches!(
                (entry.decision, decision),
                (Some(GateDecisionSignal::DoneNoArb), _)
                    | (
                        Some(GateDecisionSignal::PendingBuild),
                        GateDecisionSignal::PendingBuild,
                    )
            );
            if apply {
                entry.decision = Some(decision);
                match decision {
                    GateDecisionSignal::DoneNoArb => {
                        self.metrics.done_no_arb.fetch_add(1, Ordering::Relaxed);
                    }
                    GateDecisionSignal::PendingBuild => {
                        self.metrics.pending_build.fetch_add(1, Ordering::Relaxed);
                    }
                }
                self.changed.notify_all();
            }
            return;
        }
        let latest = self.latest_slot.load(Ordering::Relaxed);
        if latest == 0 || slot >= latest.saturating_sub(1) {
            state.push_early_decision(slot, sig, decision);
        }
    }

    /// Returns a live status snapshot for `getMevGate` / `setMevGate`.
    pub fn status(&self, inject_configured: bool, bam_active: bool) -> MevGateStatus {
        let cfg = self.config();
        let (active_triggers, active_accounts) = {
            let state = self.lock_state();
            (
                u64::try_from(state.triggers.len()).unwrap_or(u64::MAX),
                u64::try_from(state.active_accounts.len()).unwrap_or(u64::MAX),
            )
        };
        MevGateStatus {
            wait_us: cfg.wait_us,
            decision_wait_us: cfg.decision_wait_us,
            effective_decision_wait_us: cfg.effective_decision_wait_us(),
            batch_split: cfg.batch_split,
            slot_budget_us: cfg.slot_budget_us,
            min_slot_remaining_ms: cfg.min_slot_remaining_ms,
            dry_run: cfg.dry_run,
            inject_configured,
            bam_active,
            module_attached: host_enabled_fast(),
            module_gate_capable: host_gate_capable(),
            active_triggers,
            active_accounts,
        }
    }

    /// Returns cumulative metrics counters (useful for unit and E2E tests).
    pub fn metrics_snapshot(&self) -> MevGateMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Emits one interval `mev-gate` datapoint from `mevStatus`.
    pub fn report_metrics_interval(&self) {
        let cfg = self.config();
        let now = self.metrics.snapshot();
        let mut last = self
            .metrics
            .last_reported
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let prev = *last;
        let has_activity = now != prev;
        if !cfg.is_armed() && !has_activity {
            return;
        }
        *last = now;
        drop(last);

        let (wait_p50_us, wait_p99_us, wait_max_us) = self
            .metrics
            .latencies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain_percentiles();
        let slot_wait_max_us = self.metrics.slot_wait_max_us.swap(0, Ordering::Relaxed);
        let delta = |a: u64, b: u64| as_i64(a.saturating_sub(b));

        let point = create_datapoint!(
            @point "mev-gate",
            ("triggers_seen", delta(now.triggers_seen, prev.triggers_seen), i64),
            ("batches_split", delta(now.batches_split, prev.batches_split), i64),
            (
                "txs_deferred_split",
                delta(now.txs_deferred_split, prev.txs_deferred_split),
                i64
            ),
            (
                "txs_deferred_market_gate",
                delta(now.txs_deferred_market_gate, prev.txs_deferred_market_gate),
                i64
            ),
            ("done_no_arb", delta(now.done_no_arb, prev.done_no_arb), i64),
            ("pending_build", delta(now.pending_build, prev.pending_build), i64),
            (
                "inline_injected",
                delta(now.inline_injected, prev.inline_injected),
                i64
            ),
            (
                "inline_executed",
                delta(now.inline_executed, prev.inline_executed),
                i64
            ),
            (
                "timeouts_decision",
                delta(now.timeouts_decision, prev.timeouts_decision),
                i64
            ),
            ("timeouts_hard", delta(now.timeouts_hard, prev.timeouts_hard), i64),
            (
                "budget_bypasses",
                delta(now.budget_bypasses, prev.budget_bypasses),
                i64
            ),
            (
                "end_of_slot_bypasses",
                delta(now.end_of_slot_bypasses, prev.end_of_slot_bypasses),
                i64
            ),
            (
                "detach_bypasses",
                delta(now.detach_bypasses, prev.detach_bypasses),
                i64
            ),
            ("wait_p50_us", as_i64(wait_p50_us), i64),
            ("wait_p99_us", as_i64(wait_p99_us), i64),
            ("wait_max_us", as_i64(wait_max_us), i64),
            ("slot_wait_max_us", as_i64(slot_wait_max_us), i64),
        );
        solana_metrics::submit(point, log::Level::Info);
    }

    /// Returns whether the per-slot cumulative wait budget is already exhausted
    /// for `slot`.
    pub fn slot_budget_exhausted(&self, slot: u64, budget_us: u64) -> bool {
        if budget_us == 0 {
            return true;
        }
        let packed = self.slot_wait_packed.load(Ordering::Relaxed);
        let stored_slot_lo = (packed >> 32) as u32;
        let used_us = packed & 0xFFFF_FFFF;
        stored_slot_lo == (slot as u32) && used_us >= budget_us
    }

    /// Adds `delta_us` to `slot`'s cumulative wait counter atomically,
    /// resetting cleanly on slot advance while ignoring late completions from
    /// older slots so a newer slot's budget is never wiped out.
    pub fn account_slot_wait(&self, slot: u64, delta_us: u64) -> u64 {
        let slot_lo = slot as u32;
        let delta_u32 = u32::try_from(delta_us).unwrap_or(u32::MAX);
        let prev_latest = self.latest_slot.fetch_max(slot, Ordering::Relaxed);
        if slot < prev_latest {
            let used = u64::from(delta_u32);
            self.metrics
                .slot_wait_max_us
                .fetch_max(used, Ordering::Relaxed);
            return used;
        }
        let mut current = self.slot_wait_packed.load(Ordering::Relaxed);
        loop {
            let cur_slot_lo = (current >> 32) as u32;
            let cur_used = (current & 0xFFFF_FFFF) as u32;
            if current != 0
                && cur_slot_lo != slot_lo
                && (slot_lo.wrapping_sub(cur_slot_lo) as i32) < 0
            {
                let used = u64::from(delta_u32);
                self.metrics
                    .slot_wait_max_us
                    .fetch_max(used, Ordering::Relaxed);
                return used;
            }
            let next_used = if cur_slot_lo == slot_lo {
                cur_used.saturating_add(delta_u32)
            } else {
                delta_u32
            };
            let next = (u64::from(slot_lo) << 32) | u64::from(next_used);
            match self.slot_wait_packed.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    let used = u64::from(next_used);
                    self.metrics
                        .slot_wait_max_us
                        .fetch_max(used, Ordering::Relaxed);
                    return used;
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// Pre-batch cross-batch market gate check + intrabatch split planning.
    ///
    /// - Vote transactions are NEVER matched, split, or deferred.
    /// - Returns `None` if the gate is disabled, no module has subscribed
    ///   programs, or nothing in the batch triggered or was deferred/counted
    ///   (zero heap allocation on idle batches).
    /// - In `dry_run` mode, records counters without adding any index to
    ///   `deferred` or registering any trigger for waiting.
    #[inline(never)]
    pub(crate) fn plan_pre_batch(
        &self,
        bank: &Bank,
        txs: &[impl TransactionWithMeta],
        is_admitted: impl Fn(usize) -> bool,
        revert_on_error: bool,
    ) -> Option<Box<PreBatchPlan>> {
        let cfg = self.config();
        if !cfg.is_armed() {
            return None;
        }
        let slot = bank.slot();
        self.latest_slot.fetch_max(slot, Ordering::Relaxed);

        with_subscribed_program_matcher(|matcher| {
            let mut deferred = SmallVec::<[usize; 8]>::new();
            let mut dry_run_market_gate_counted = SmallVec::<[usize; 4]>::new();
            let mut triggers = SmallVec::<[PreBatchTrigger; 4]>::new();
            let mut split_accounts = SmallVec::<[Pubkey; 16]>::new();

            let remaining_ms = estimated_slot_remaining_ms(bank);
            let end_of_slot = remaining_ms < cfg.min_slot_remaining_ms;
            let budget_exhausted =
                cfg.wait_us > 0 && self.slot_budget_exhausted(slot, cfg.slot_budget_us);
            let can_wait = !cfg.dry_run && cfg.wait_us > 0 && !end_of_slot && !budget_exhausted;
            let allow_split =
                cfg.batch_split && !revert_on_error && !end_of_slot && !budget_exhausted;

            // Lock-free fast check: skip `MevGate::inner` completely when no
            // active cross-batch market-gate accounts exist. Otherwise take one
            // short snapshot of active accounts for `slot` for the whole batch.
            let mut active_for_slot = SmallVec::<[Pubkey; 16]>::new();
            if self.active_account_count.load(Ordering::Acquire) > 0 {
                let state = self.lock_state();
                for &(acc_slot, key) in state.active_accounts.keys() {
                    if acc_slot == slot {
                        active_for_slot.push(key);
                    }
                }
            }

            let reserved = bank.get_reserved_account_keys();
            let mut deferred_market_gate_count = 0u64;
            let mut deferred_split_count = 0u64;
            let mut triggers_seen_count = 0u64;
            let mut bypassed_end_of_slot = false;
            let mut bypassed_budget = false;

            for (idx, tx) in txs.iter().enumerate() {
                if !is_admitted(idx) {
                    continue;
                }
                // Vote transactions are strictly immune.
                if is_vote_tx(tx) {
                    continue;
                }

                let is_trigger = tx
                    .account_keys()
                    .iter()
                    .any(|key| matcher(key) && !is_non_market_utility_program(key));
                if !is_trigger && active_for_slot.is_empty() && split_accounts.is_empty() {
                    continue;
                }

                let gated = collect_gated_accounts(reserved, tx, &matcher);

                // 1. Cross-batch market gate overlap check (zero locking inside loop).
                if !active_for_slot.is_empty()
                    && !gated.is_empty()
                    && gated.iter().any(|acc| active_for_slot.contains(acc))
                {
                    deferred_market_gate_count = deferred_market_gate_count.saturating_add(1);
                    if cfg.dry_run {
                        dry_run_market_gate_counted.push(idx);
                    } else {
                        deferred.push(idx);
                        continue;
                    }
                }

                // 2. Intrabatch split overlap check against earlier admitted triggers.
                if allow_split
                    && !split_accounts.is_empty()
                    && gated.iter().any(|acc| split_accounts.contains(acc))
                {
                    deferred_split_count = deferred_split_count.saturating_add(1);
                    if !cfg.dry_run {
                        deferred.push(idx);
                        continue;
                    }
                }

                // 3. Admitted trigger handling.
                if is_trigger {
                    triggers_seen_count = triggers_seen_count.saturating_add(1);
                    if !cfg.dry_run && cfg.wait_us > 0 {
                        if end_of_slot {
                            bypassed_end_of_slot = true;
                        } else if budget_exhausted {
                            bypassed_budget = true;
                        }
                    }
                    if allow_split {
                        for acc in &gated {
                            if !split_accounts.contains(acc) {
                                split_accounts.push(*acc);
                            }
                        }
                    }
                    if can_wait && !gated.is_empty() {
                        triggers.push(PreBatchTrigger {
                            tx_index: idx,
                            signature: *tx.signature(),
                            accounts: gated,
                        });
                    }
                }
            }

            if triggers_seen_count > 0 {
                self.metrics
                    .triggers_seen
                    .fetch_add(triggers_seen_count, Ordering::Relaxed);
            }
            if deferred_market_gate_count > 0 {
                self.metrics
                    .txs_deferred_market_gate
                    .fetch_add(deferred_market_gate_count, Ordering::Relaxed);
            }
            if deferred_split_count > 0 {
                self.metrics.batches_split.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .txs_deferred_split
                    .fetch_add(deferred_split_count, Ordering::Relaxed);
            }
            if bypassed_end_of_slot {
                self.metrics
                    .end_of_slot_bypasses
                    .fetch_add(1, Ordering::Relaxed);
            }
            if bypassed_budget {
                self.metrics.budget_bypasses.fetch_add(1, Ordering::Relaxed);
            }

            if deferred.is_empty() && dry_run_market_gate_counted.is_empty() && triggers.is_empty()
            {
                return None;
            }

            Some(Box::new(PreBatchPlan {
                deferred,
                dry_run_market_gate_counted,
                triggers,
                config: cfg,
            }))
        })
        .flatten()
    }

    /// Post-lock cross-batch market-gate check closing the TOCTOU window
    /// between [`Self::plan_pre_batch`] and `Bank::prepare_sanitized_batch_with_results`.
    ///
    /// Because [`GateClearGuard::activate_after_commit`] populates
    /// `active_accounts` and stores `active_account_count` (`Ordering::Release`)
    /// **before** `drop(batch)` releases `bank` account locks, any competing
    /// worker that acquires conflicting `bank` locks after `drop(batch)` is
    /// guaranteed to observe `active_account_count > 0` (`Ordering::Acquire`)
    /// here. Any `Ok(())` non-vote transaction overlapping an active account
    /// for `bank.slot()` is turned into `Err(TransactionError::AccountInUse)`
    /// and unlocked immediately via [`TransactionBatch::unlock_failures`] after
    /// releasing `MevGate::inner` (preserving leaf-lock ordering and leaving
    /// `PreAdmission` cost-reservation settlement untouched).
    #[inline(never)]
    pub(crate) fn recheck_locked_batch<Tx: TransactionWithMeta>(
        &self,
        bank: &Bank,
        batch: &mut TransactionBatch<'_, '_, Tx>,
        plan: Option<&PreBatchPlan>,
    ) {
        if self.active_account_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let cfg = self.config();
        if !cfg.is_armed() {
            return;
        }

        let slot = bank.slot();
        let reserved = bank.get_reserved_account_keys();
        let mut newly_deferred = SmallVec::<[usize; 8]>::new();

        {
            let state = self.lock_state();
            if state.active_accounts.is_empty() {
                return;
            }
            for (idx, (tx, lock_res)) in batch
                .sanitized_transactions()
                .iter()
                .zip(batch.lock_results().iter())
                .enumerate()
            {
                if lock_res.is_err() || is_vote_tx(tx) {
                    continue;
                }
                if cfg.dry_run && plan.is_some_and(|p| p.was_dry_run_market_gate_counted(idx)) {
                    continue;
                }
                let overlaps = tx.account_keys().iter().enumerate().any(|(k_idx, key)| {
                    tx.is_writable(k_idx)
                        && !tx.is_signer(k_idx)
                        && !tx.is_invoked(k_idx)
                        && !reserved.contains(key)
                        && state.active_accounts.contains_key(&(slot, *key))
                });
                if overlaps {
                    newly_deferred.push(idx);
                }
            }
        }

        if newly_deferred.is_empty() {
            return;
        }

        self.metrics.txs_deferred_market_gate.fetch_add(
            u64::try_from(newly_deferred.len()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );

        if cfg.dry_run {
            return;
        }

        let mut updated_results = batch.lock_results().clone();
        for idx in newly_deferred {
            if let Some(slot_res) = updated_results.get_mut(idx) {
                *slot_res = Err(TransactionError::AccountInUse);
            }
        }
        batch.unlock_failures(updated_results);
    }

    /// Registers pre-commit trigger inboxes for the locked trigger transactions
    /// in `plan` BEFORE `execute_and_commit_transactions_locked` runs,
    /// returning an RAII [`GateClearGuard`] that guarantees cleanup on drop.
    #[inline(never)]
    pub(crate) fn register_pre_commit<'a>(
        &'a self,
        slot: u64,
        plan: Box<PreBatchPlan>,
        is_locked: impl Fn(usize) -> bool,
    ) -> Option<Box<GateClearGuard<'a>>> {
        let plan = *plan;
        if plan.triggers.is_empty() || plan.config.dry_run || plan.config.wait_us == 0 {
            return None;
        }
        let detach_epoch = self.detach_epoch.load(Ordering::Acquire);
        let admin_epoch = self.admin_epoch.load(Ordering::Acquire);
        let mut registered = SmallVec::<[RegisteredTrigger; 4]>::new();

        {
            let mut state = self.lock_state();
            let guard_id = state.alloc_guard_id();
            for trig in plan.triggers {
                if !is_locked(trig.tx_index) {
                    continue;
                }
                let key = (slot, trig.signature);
                if state.triggers.contains_key(&key) {
                    continue;
                }
                let early = state.take_early_decision(slot, &trig.signature);
                if let Some(dec) = early {
                    match dec {
                        GateDecisionSignal::DoneNoArb => {
                            self.metrics.done_no_arb.fetch_add(1, Ordering::Relaxed);
                        }
                        GateDecisionSignal::PendingBuild => {
                            self.metrics.pending_build.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                state.triggers.insert(
                    key,
                    TriggerEntry {
                        guard_id,
                        phase: TriggerPhase::PreCommit,
                        decision: early,
                        #[cfg(all(
                            target_os = "linux",
                            target_env = "gnu",
                            target_pointer_width = "64",
                            target_endian = "little"
                        ))]
                        inline_jobs: VecDeque::new(),
                    },
                );
                registered.push(RegisteredTrigger {
                    tx_index: trig.tx_index,
                    signature: trig.signature,
                    accounts: trig.accounts,
                });
            }
            if registered.is_empty() {
                return None;
            }
            Some(Box::new(GateClearGuard {
                gate: self,
                slot,
                guard_id,
                detach_epoch,
                admin_epoch,
                config: plan.config,
                triggers: registered,
            }))
        }
    }

    /// Attempts to hand off a validated `require_trigger` injection directly
    /// to the banking worker holding `(slot, trigger_signature)` in the market
    /// gate. Returns `Ok(rx)` if enqueued for inline execution, or
    /// `Err((txs, max_ages))` if the trigger is not actively gated.
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    ))]
    #[allow(clippy::type_complexity)]
    pub(crate) fn try_enqueue_inline(
        &self,
        slot: u64,
        trigger_signature: Signature,
        bank_key: (u64, u64),
        txs: Vec<RuntimeTransaction<ResolvedTransactionView<Vec<u8>>>>,
        max_ages: Vec<MaxAge>,
        account_in_use_retries: u8,
        account_in_use_retry_delay_ns: u64,
    ) -> Result<
        Receiver<InlineInjectOutcome>,
        (
            Vec<RuntimeTransaction<ResolvedTransactionView<Vec<u8>>>>,
            Vec<MaxAge>,
        ),
    > {
        let detach_epoch = self.detach_epoch.load(Ordering::Acquire);
        let mut state = self.lock_state();
        let Some(entry) = state.triggers.get_mut(&(slot, trigger_signature)) else {
            return Err((txs, max_ages));
        };
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        entry.inline_jobs.push_back(InlineInjectJob {
            bank_key,
            txs,
            max_ages,
            account_in_use_retries,
            account_in_use_retry_delay_ns,
            detach_epoch,
            reply_tx,
        });
        self.changed.notify_all();
        Ok(reply_rx)
    }

    /// Checks whether `detach_epoch` is still current and host is still enabled.
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    ))]
    pub(crate) fn is_detach_epoch_live(&self, epoch: u64) -> bool {
        if self.detach_epoch.load(Ordering::Acquire) != epoch {
            return false;
        }
        #[cfg(test)]
        if TEST_PROGRAM_OVERRIDE_ACTIVE.load(Ordering::Relaxed) {
            return true;
        }
        host_enabled_fast()
    }
}

struct RegisteredTrigger {
    tx_index: usize,
    signature: Signature,
    accounts: SmallVec<[Pubkey; 8]>,
}

/// RAII guard owning one banking worker batch's registered triggers and active
/// market-gate accounts. Dropping the guard ALWAYS clears its triggers and
/// accounts and returns `Fallback` to any unpopped inline jobs, even on panic
/// or early return.
pub(crate) struct GateClearGuard<'a> {
    gate: &'a MevGate,
    slot: u64,
    guard_id: u64,
    detach_epoch: u64,
    admin_epoch: u64,
    config: MevGateConfig,
    triggers: SmallVec<[RegisteredTrigger; 4]>,
}

impl GateClearGuard<'_> {
    /// Promotes succeeded triggers from `PreCommit` -> `Active` and inserts
    /// their gated accounts into `MevGate::active_accounts` **BEFORE
    /// `drop(batch)` releases bank account locks** (zero-gap handoff). Failed
    /// or already-`DoneNoArb` triggers are cleared immediately.
    #[inline(never)]
    pub(crate) fn activate_after_commit(&mut self, is_committed_ok: impl Fn(usize) -> bool) {
        let mut state = self.gate.lock_state();
        let mut kept = SmallVec::<[RegisteredTrigger; 4]>::new();
        for trig in self.triggers.drain(..) {
            let key = (self.slot, trig.signature);
            if !is_committed_ok(trig.tx_index) {
                if state
                    .triggers
                    .get(&key)
                    .is_some_and(|e| e.guard_id == self.guard_id)
                {
                    state.remove_trigger(
                        self.slot,
                        &trig.signature,
                        &self.gate.active_account_count,
                    );
                }
                continue;
            }
            let already_done = match state.triggers.get(&key) {
                Some(entry) if entry.guard_id == self.guard_id => {
                    matches!(entry.decision, Some(GateDecisionSignal::DoneNoArb)) && {
                        #[cfg(all(
                            target_os = "linux",
                            target_env = "gnu",
                            target_pointer_width = "64",
                            target_endian = "little"
                        ))]
                        {
                            entry.inline_jobs.is_empty()
                        }
                        #[cfg(not(all(
                            target_os = "linux",
                            target_env = "gnu",
                            target_pointer_width = "64",
                            target_endian = "little"
                        )))]
                        {
                            true
                        }
                    }
                }
                _ => true,
            };
            if already_done {
                if state
                    .triggers
                    .get(&key)
                    .is_some_and(|e| e.guard_id == self.guard_id)
                {
                    state.remove_trigger(
                        self.slot,
                        &trig.signature,
                        &self.gate.active_account_count,
                    );
                }
                continue;
            }
            state.insert_active_accounts(
                self.slot,
                &trig.accounts,
                &self.gate.active_account_count,
            );
            if let Some(entry) = state.triggers.get_mut(&key) {
                entry.phase = TriggerPhase::Active {
                    accounts: trig.accounts.clone(),
                };
            }
            kept.push(trig);
        }
        self.triggers = kept;
    }

    /// Waits boundedly for `GateDecision` or matching `InjectRequest` after
    /// `drop(batch)` and cost settlement, executing arriving inline injections
    /// on `&bank` at `idx + 1` before clearing the market gate.
    #[inline(never)]
    pub(crate) fn wait_and_drain(
        &mut self,
        bank: &Bank,
        consumer: &Consumer,
        bundle_account_locker: Option<&BundleAccountLocker>,
    ) {
        #[cfg(not(all(
            target_os = "linux",
            target_env = "gnu",
            target_pointer_width = "64",
            target_endian = "little"
        )))]
        let _ = (consumer, bundle_account_locker);

        if self.triggers.is_empty() {
            return;
        }
        let cfg = self.config;
        if cfg.wait_us == 0 || cfg.dry_run {
            return;
        }

        let start = Instant::now();
        let decision_wait = Duration::from_micros(cfg.effective_decision_wait_us());
        let hard_wait = Duration::from_micros(cfg.wait_us);
        let Some(decision_deadline) = start.checked_add(decision_wait) else {
            return;
        };
        let Some(hard_deadline) = start.checked_add(hard_wait) else {
            return;
        };

        let mut state = self.gate.lock_state();
        loop {
            // 1. Fast exits: detach / admin disarm / end-of-slot / slot budget.
            if self.gate.detach_epoch.load(Ordering::Acquire) != self.detach_epoch {
                self.gate
                    .metrics
                    .detach_bypasses
                    .fetch_add(1, Ordering::Relaxed);
                break;
            }
            if self.gate.admin_epoch.load(Ordering::Acquire) != self.admin_epoch
                || self.gate.config().wait_us == 0
            {
                break;
            }
            if bank.is_complete()
                || bank.is_frozen()
                || estimated_slot_remaining_ms(bank) < cfg.min_slot_remaining_ms
            {
                self.gate
                    .metrics
                    .end_of_slot_bypasses
                    .fetch_add(1, Ordering::Relaxed);
                break;
            }
            if self
                .gate
                .slot_budget_exhausted(self.slot, cfg.slot_budget_us)
            {
                self.gate
                    .metrics
                    .budget_bypasses
                    .fetch_add(1, Ordering::Relaxed);
                break;
            }

            // 2. Pop any queued inline injection job for one of our triggers.
            #[cfg(all(
                target_os = "linux",
                target_env = "gnu",
                target_pointer_width = "64",
                target_endian = "little"
            ))]
            let next_job = {
                let mut found: Option<(Signature, InlineInjectJob)> = None;
                for trig in &self.triggers {
                    let key = (self.slot, trig.signature);
                    if let Some(entry) = state.triggers.get_mut(&key)
                        && entry.guard_id == self.guard_id
                        && let Some(job) = entry.inline_jobs.pop_front()
                    {
                        found = Some((trig.signature, job));
                        break;
                    }
                }
                found
            };

            #[cfg(all(
                target_os = "linux",
                target_env = "gnu",
                target_pointer_width = "64",
                target_endian = "little"
            ))]
            if let Some((trig_sig, job)) = next_job {
                // Release leaf lock BEFORE executing on Bank!
                drop(state);

                self.gate
                    .metrics
                    .inline_injected
                    .fetch_add(1, Ordering::Relaxed);
                let res =
                    execute_inline_job(self.gate, bank, consumer, bundle_account_locker, &job);
                if res.status == mev_api::wire::RequestStatus::Executed {
                    self.gate
                        .metrics
                        .inline_executed
                        .fetch_add(1, Ordering::Relaxed);
                }
                let _ = job.reply_tx.send(InlineInjectOutcome::Executed(res));

                state = self.gate.lock_state();
                // Release this trigger's market gate once its queued inline
                // injections have drained.
                let still_queued = state
                    .triggers
                    .get(&(self.slot, trig_sig))
                    .is_some_and(|e| e.guard_id == self.guard_id && !e.inline_jobs.is_empty());
                if !still_queued {
                    if state
                        .triggers
                        .get(&(self.slot, trig_sig))
                        .is_some_and(|e| e.guard_id == self.guard_id)
                    {
                        state.remove_trigger(self.slot, &trig_sig, &self.gate.active_account_count);
                    }
                    self.triggers.retain(|t| t.signature != trig_sig);
                }
                if self.triggers.is_empty() {
                    break;
                }
                continue;
            }

            // 3. Reap triggers resolved via DoneNoArb or cleared externally.
            let mut any_pending_build = false;
            let mut idx = 0usize;
            while idx < self.triggers.len() {
                let Some(sig) = self.triggers.get(idx).map(|t| t.signature) else {
                    break;
                };
                let key = (self.slot, sig);
                let status = state
                    .triggers
                    .get(&key)
                    .filter(|e| e.guard_id == self.guard_id)
                    .map(|e| e.decision);
                match status {
                    None => {
                        let _ = self.triggers.swap_remove(idx);
                    }
                    Some(Some(GateDecisionSignal::DoneNoArb)) => {
                        state.remove_trigger(self.slot, &sig, &self.gate.active_account_count);
                        let _ = self.triggers.swap_remove(idx);
                    }
                    Some(Some(GateDecisionSignal::PendingBuild)) => {
                        any_pending_build = true;
                        idx = idx.saturating_add(1);
                    }
                    Some(None) => {
                        idx = idx.saturating_add(1);
                    }
                }
            }
            if self.triggers.is_empty() {
                break;
            }

            // 4. Two-phase deadline check.
            let active_deadline = if any_pending_build {
                hard_deadline
            } else {
                decision_deadline
            };
            let now = Instant::now();
            if now >= active_deadline {
                if !any_pending_build && decision_deadline < hard_deadline {
                    self.gate
                        .metrics
                        .timeouts_decision
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.gate
                        .metrics
                        .timeouts_hard
                        .fetch_add(1, Ordering::Relaxed);
                }
                break;
            }

            let remaining = active_deadline.saturating_duration_since(now);
            let (guard, _timeout) = self
                .gate
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            state = guard;
        }
        drop(state);

        let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.gate
            .metrics
            .latencies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(elapsed_us);
        self.gate.account_slot_wait(self.slot, elapsed_us);
    }
}

impl Drop for GateClearGuard<'_> {
    #[inline(never)]
    fn drop(&mut self) {
        if self.triggers.is_empty() {
            return;
        }
        let mut state = self.gate.lock_state();
        for trig in self.triggers.drain(..) {
            let key = (self.slot, trig.signature);
            if state
                .triggers
                .get(&key)
                .is_some_and(|e| e.guard_id == self.guard_id)
            {
                state.remove_trigger(self.slot, &trig.signature, &self.gate.active_account_count);
            }
        }
        self.gate.changed.notify_all();
    }
}

/// Temporarily sets thread-local MEV origin to `ORIGIN_MEV_INJECT` for inline
/// execution on a banking worker and restores the previous origin on drop.
#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
struct OriginGuard {
    previous: u8,
}

#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
impl OriginGuard {
    fn enter(origin: u8) -> Self {
        let previous = mev_host::origin();
        mev_host::set_origin(origin);
        Self { previous }
    }
}

#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
impl Drop for OriginGuard {
    fn drop(&mut self) {
        mev_host::set_origin(self.previous);
    }
}

#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
fn execute_inline_job(
    gate: &MevGate,
    bank: &Bank,
    consumer: &Consumer,
    bundle_account_locker: Option<&BundleAccountLocker>,
    job: &InlineInjectJob,
) -> InjectExecutionResult {
    let _origin = OriginGuard::enter(crate::mev::ORIGIN_MEV_INJECT);
    crate::mev::inject::execute_resolved_prefix(
        consumer,
        bank,
        job.bank_key,
        &job.txs,
        &job.max_ages,
        bundle_account_locker,
        job.account_in_use_retries,
        job.account_in_use_retry_delay_ns,
        &|| gate.is_detach_epoch_live(job.detach_epoch),
        &|| {
            bank.slot() == job.bank_key.0
                && u64::from(bank.bank_id()) == job.bank_key.1
                && !bank.is_complete()
                && !bank.is_frozen()
        },
    )
}

/// Estimates remaining time in `bank`'s slot in milliseconds from its tick
/// height and slot duration. Returns `0` once complete or frozen.
pub fn estimated_slot_remaining_ms(bank: &Bank) -> u64 {
    if bank.is_complete() || bank.is_frozen() {
        return 0;
    }
    let ticks_per_slot = bank.ticks_per_slot();
    if ticks_per_slot == 0 {
        return 0;
    }
    let remaining_ticks = bank.max_tick_height().saturating_sub(bank.tick_height());
    let slot_ns = bank.ns_per_slot_at_slot(bank.slot());
    let rem_ns = slot_ns
        .saturating_mul(u128::from(remaining_ticks))
        .checked_div(u128::from(ticks_per_slot))
        .unwrap_or(0);
    let rem_ms = rem_ns.checked_div(1_000_000).unwrap_or(0);
    u64::try_from(rem_ms).unwrap_or(u64::MAX)
}

const SPL_TOKEN_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
const SPL_TOKEN_2022_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
const SPL_ASSOCIATED_TOKEN_ACCOUNT_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
const SPL_MEMO_V1_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo");
const SPL_MEMO_V3_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");

/// Standard Solana runtime and SPL core utility program IDs that must never
/// trigger `MevGate` by themselves, even when subscribed in the feed's
/// `owner_programs` filter for account-state updates.
const NON_MARKET_UTILITY_PROGRAMS: [Pubkey; 16] = [
    SPL_TOKEN_2022_PROGRAM_ID,
    SPL_TOKEN_PROGRAM_ID,
    SPL_ASSOCIATED_TOKEN_ACCOUNT_PROGRAM_ID,
    solana_sdk_ids::system_program::ID,
    solana_sdk_ids::compute_budget::ID,
    solana_sdk_ids::vote::ID,
    solana_sdk_ids::stake::ID,
    solana_sdk_ids::config::ID,
    solana_sdk_ids::address_lookup_table::ID,
    solana_sdk_ids::sysvar::ID,
    solana_sdk_ids::bpf_loader::ID,
    solana_sdk_ids::bpf_loader_deprecated::ID,
    solana_sdk_ids::bpf_loader_upgradeable::ID,
    solana_sdk_ids::loader_v4::ID,
    SPL_MEMO_V1_PROGRAM_ID,
    SPL_MEMO_V3_PROGRAM_ID,
];

/// Returns `true` for standard Solana runtime / SPL core utility programs that
/// should never trigger `MevGate` on their own.
#[inline]
pub fn is_non_market_utility_program(key: &Pubkey) -> bool {
    NON_MARKET_UTILITY_PROGRAMS.contains(key)
}

#[inline]
fn is_vote_tx(tx: &impl TransactionWithMeta) -> bool {
    tx.is_simple_vote_transaction()
        || tx
            .program_instructions_iter()
            .any(|(program_id, _)| solana_sdk_ids::vote::check_id(program_id))
}

/// Collects writable, non-signer, non-reserved (sysvar/builtin), non-invoked,
/// non-subscribed-program, non-utility-program accounts touched by `tx` into a
/// stack-allocated [`SmallVec`].
fn collect_gated_accounts(
    reserved: &HashSet<Pubkey>,
    tx: &impl TransactionWithMeta,
    is_subscribed_program: &impl Fn(&Pubkey) -> bool,
) -> SmallVec<[Pubkey; 8]> {
    let mut out = SmallVec::<[Pubkey; 8]>::new();
    for (idx, key) in tx.account_keys().iter().enumerate() {
        if !tx.is_writable(idx)
            || tx.is_signer(idx)
            || tx.is_invoked(idx)
            || reserved.contains(key)
            || is_subscribed_program(key)
            || is_non_market_utility_program(key)
        {
            continue;
        }
        if !out.contains(key) {
            out.push(*key);
        }
    }
    out
}

fn as_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

#[cfg(test)]
static TEST_PROGRAM_OVERRIDE_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(test)]
static TEST_SUBSCRIBED_PROGRAMS: OnceLock<Mutex<Vec<Pubkey>>> = OnceLock::new();

/// Test-only helper allowing unit tests in `solana-core` to exercise `MevGate`
/// and `Consumer` without spawning a Unix-socket runner.
#[cfg(test)]
pub(crate) struct TestSubscribedProgramsGuard;

#[cfg(test)]
impl TestSubscribedProgramsGuard {
    pub(crate) fn set(programs: Vec<Pubkey>) -> Self {
        let store = TEST_SUBSCRIBED_PROGRAMS.get_or_init(|| Mutex::new(Vec::new()));
        *store.lock().unwrap_or_else(PoisonError::into_inner) = programs;
        TEST_PROGRAM_OVERRIDE_ACTIVE.store(true, Ordering::SeqCst);
        Self
    }
}

#[cfg(test)]
impl Drop for TestSubscribedProgramsGuard {
    fn drop(&mut self) {
        TEST_PROGRAM_OVERRIDE_ACTIVE.store(false, Ordering::SeqCst);
        if let Some(store) = TEST_SUBSCRIBED_PROGRAMS.get() {
            store.lock().unwrap_or_else(PoisonError::into_inner).clear();
        }
    }
}

/// Runs `f` with a lock-free predicate checking membership in the currently
/// attached module's subscribed `owner_programs` set. Returns `None` when no
/// module is attached or no owner programs are subscribed.
fn with_subscribed_program_matcher<R>(f: impl FnOnce(&dyn Fn(&Pubkey) -> bool) -> R) -> Option<R> {
    #[cfg(test)]
    if TEST_PROGRAM_OVERRIDE_ACTIVE.load(Ordering::Acquire) {
        let programs = TEST_SUBSCRIBED_PROGRAMS
            .get_or_init(|| Mutex::new(Vec::new()))
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if programs.is_empty() {
            return None;
        }
        let matcher = |key: &Pubkey| programs.contains(key);
        return Some(f(&matcher));
    }

    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    ))]
    {
        mev_host::with_active_filter(|filter| {
            if !filter.is_subscribed() || filter.len().0 == 0 {
                return None;
            }
            let matcher = |key: &Pubkey| filter.is_owner_program(key.as_array());
            Some(f(&matcher))
        })
        .flatten()
    }
    #[cfg(not(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    )))]
    {
        let _ = f;
        None
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod tests {
    use {
        super::*,
        crate::banking_stage::committer::Committer,
        crossbeam_channel::unbounded,
        serial_test::serial,
        solana_instruction::{AccountMeta, Instruction},
        solana_keypair::Keypair,
        solana_ledger::genesis_utils::create_genesis_config,
        solana_message::Message,
        solana_poh::{record_channels::record_channels, transaction_recorder::TransactionRecorder},
        solana_runtime_transaction::runtime_transaction::RuntimeTransaction,
        solana_signer::Signer,
        solana_transaction::{Transaction, sanitized::SanitizedTransaction},
        solana_vote::vote_transaction::new_compact_vote_state_update_transaction,
        solana_vote_program::vote_state::VoteStateUpdate,
    };

    fn test_bank() -> Arc<Bank> {
        let genesis = create_genesis_config(10_000_000_000);
        Arc::new(Bank::new_for_tests(&genesis.genesis_config))
    }

    fn make_tx(
        payer: &Keypair,
        program_id: Pubkey,
        accounts: Vec<AccountMeta>,
        blockhash: solana_hash::Hash,
    ) -> RuntimeTransaction<SanitizedTransaction> {
        let ix = Instruction::new_with_bytes(program_id, &[1, 2, 3], accounts);
        let msg = Message::new(&[ix], Some(&payer.pubkey()));
        let tx = Transaction::new(&[payer], msg, blockhash);
        RuntimeTransaction::from_transaction_for_tests(tx)
    }

    fn dummy_consumer() -> Consumer {
        let (record_sender, _record_rx) = record_channels(false);
        let (vote_tx, _vote_rx) = unbounded();
        Consumer::new(
            Committer::new(None, vote_tx, None),
            TransactionRecorder::new(record_sender),
            None,
        )
    }

    #[test]
    fn config_defaults_and_hard_clamps() {
        let def = MevGateConfig::default();
        assert_eq!(def.wait_us, 0);
        assert_eq!(def.decision_wait_us, 0);
        assert!(!def.batch_split);
        assert_eq!(def.slot_budget_us, 25_000);
        assert_eq!(def.min_slot_remaining_ms, 50);
        assert!(!def.dry_run);
        assert!(!def.is_armed());
        assert!(!def.was_clamped());

        let over = MevGateConfig {
            wait_us: 99_999,
            decision_wait_us: 20_000,
            batch_split: true,
            slot_budget_us: 200_000,
            min_slot_remaining_ms: 5,
            dry_run: false,
        };
        assert!(over.was_clamped());
        let clamped = over.clamped();
        assert_eq!(clamped.wait_us, MAX_MEV_GATE_WAIT_US);
        assert_eq!(clamped.decision_wait_us, MAX_MEV_GATE_WAIT_US);
        assert_eq!(clamped.slot_budget_us, MAX_MEV_GATE_SLOT_BUDGET_US);
        assert_eq!(
            clamped.min_slot_remaining_ms,
            MIN_MEV_GATE_MIN_SLOT_REMAINING_MS
        );
        assert_eq!(clamped.effective_decision_wait_us(), MAX_MEV_GATE_WAIT_US);

        // decision_wait_us == 0 resolves to wait_us.
        let zero_dec = MevGateConfig {
            wait_us: 3_000,
            decision_wait_us: 0,
            ..Default::default()
        }
        .clamped();
        assert_eq!(zero_dec.decision_wait_us, 0);
        assert_eq!(zero_dec.effective_decision_wait_us(), 3_000);

        // decision_wait_us > wait_us clamps down to wait_us.
        let high_dec = MevGateConfig {
            wait_us: 1_500,
            decision_wait_us: 4_000,
            ..Default::default()
        }
        .clamped();
        assert_eq!(high_dec.decision_wait_us, 1_500);
        assert_eq!(high_dec.effective_decision_wait_us(), 1_500);
    }

    #[test]
    fn slot_budget_accounts_and_resets_across_slots() {
        let gate = MevGate::new(MevGateConfig::default());
        assert!(!gate.slot_budget_exhausted(10, 5_000));
        assert_eq!(gate.account_slot_wait(10, 3_000), 3_000);
        assert!(!gate.slot_budget_exhausted(10, 5_000));
        assert_eq!(gate.account_slot_wait(10, 2_500), 5_500);
        assert!(gate.slot_budget_exhausted(10, 5_000));
        // Advancing slot resets budget immediately.
        assert!(!gate.slot_budget_exhausted(11, 5_000));
        assert_eq!(gate.account_slot_wait(11, 400), 400);
        assert!(!gate.slot_budget_exhausted(11, 5_000));
    }

    #[test]
    #[serial]
    fn intrabatch_split_defers_competitor_and_spares_votes_and_unrelated() {
        let bank = test_bank();
        let prog = Pubkey::new_unique();
        let other_prog = Pubkey::new_unique();
        let pool = Pubkey::new_unique();
        let unrelated = Pubkey::new_unique();
        let _sub = TestSubscribedProgramsGuard::set(vec![prog]);

        let gate = MevGate::new(MevGateConfig {
            wait_us: 2_000,
            batch_split: true,
            ..Default::default()
        });

        let payer1 = Keypair::new();
        let payer2 = Keypair::new();
        let payer3 = Keypair::new();
        let vote_key = Keypair::new();
        let auth_key = Keypair::new();

        let trig_tx = make_tx(
            &payer1,
            prog,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );
        let competitor_tx = make_tx(
            &payer2,
            other_prog,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );
        let unrelated_tx = make_tx(
            &payer3,
            other_prog,
            vec![AccountMeta::new(unrelated, false)],
            bank.last_blockhash(),
        );
        let vote_tx = RuntimeTransaction::from_transaction_for_tests(
            new_compact_vote_state_update_transaction(
                VoteStateUpdate::default(),
                bank.last_blockhash(),
                &payer3,
                &vote_key,
                &auth_key,
                None,
            ),
        );

        let batch = vec![trig_tx, competitor_tx, unrelated_tx, vote_tx];
        let plan = gate
            .plan_pre_batch(&bank, &batch, |_| true, false)
            .expect("gate plan");
        assert!(!plan.is_deferred(0));
        assert!(
            plan.is_deferred(1),
            "competitor sharing writable pool must defer"
        );
        assert!(!plan.is_deferred(2), "unrelated tx must not defer");
        assert!(!plan.is_deferred(3), "vote tx must never defer");
        assert!(plan.has_triggers());
        let m = gate.metrics_snapshot();
        assert_eq!(m.triggers_seen, 1);
        assert_eq!(m.batches_split, 1);
        assert_eq!(m.txs_deferred_split, 1);
    }

    #[test]
    #[serial]
    fn dry_run_records_metrics_without_deferring_or_gating() {
        let bank = test_bank();
        let prog = Pubkey::new_unique();
        let pool = Pubkey::new_unique();
        let _sub = TestSubscribedProgramsGuard::set(vec![prog]);

        let gate = MevGate::new(MevGateConfig {
            wait_us: 2_000,
            batch_split: true,
            dry_run: true,
            ..Default::default()
        });
        let p1 = Keypair::new();
        let p2 = Keypair::new();
        let t1 = make_tx(
            &p1,
            prog,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );
        let t2 = make_tx(
            &p2,
            prog,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );
        let batch = vec![t1, t2];

        let plan = gate.plan_pre_batch(&bank, &batch, |_| true, false);
        assert!(
            plan.is_none(),
            "dry-run without active market-gate hits must never defer, register wait guard, or \
             allocate PreBatchPlan"
        );
        let m = gate.metrics_snapshot();
        assert_eq!(m.triggers_seen, 2);
        assert_eq!(m.batches_split, 1);
        assert_eq!(m.txs_deferred_split, 1);
    }

    #[test]
    #[serial]
    fn done_no_arb_fast_wakes_and_raii_guard_clears_on_panic() {
        let bank = test_bank();
        let prog = Pubkey::new_unique();
        let pool = Pubkey::new_unique();
        let _sub = TestSubscribedProgramsGuard::set(vec![prog]);

        let gate = Arc::new(MevGate::new(MevGateConfig {
            wait_us: 10_000,
            decision_wait_us: 10_000,
            batch_split: true,
            ..Default::default()
        }));
        let p1 = Keypair::new();
        let t1 = make_tx(
            &p1,
            prog,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );
        let sig1 = *t1.signature();
        let batch = vec![t1];

        let plan = gate.plan_pre_batch(&bank, &batch, |_| true, false).unwrap();
        let mut guard = gate
            .register_pre_commit(bank.slot(), plan, |_| true)
            .unwrap();
        guard.activate_after_commit(|_| true);

        // Cross-batch tx touching `pool` is deferred while guard is active.
        let p2 = Keypair::new();
        let t2 = make_tx(
            &p2,
            Pubkey::new_unique(),
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );
        let cross_plan = gate.plan_pre_batch(&bank, &[t2], |_| true, false).unwrap();
        assert!(cross_plan.is_deferred(0));

        // Deliver DoneNoArb from another thread after 500 us -> wakes well before 10 ms.
        let gate_bg = Arc::clone(&gate);
        let slot = bank.slot();
        let h = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_micros(500));
            gate_bg.on_gate_decision(slot, sig1.into(), GateDecisionSignal::DoneNoArb);
        });
        let consumer = dummy_consumer();
        let started = Instant::now();
        guard.wait_and_drain(&bank, &consumer, None);
        let elapsed = started.elapsed();
        h.join().unwrap();
        drop(guard);

        assert!(
            elapsed < Duration::from_millis(6),
            "DoneNoArb must wake well before 10ms wait_us (took {elapsed:?})"
        );
        let st = gate.status(true, false);
        assert_eq!(st.active_triggers, 0);
        assert_eq!(st.active_accounts, 0);
        assert_eq!(gate.metrics_snapshot().done_no_arb, 1);

        // RAII cleanup on panic leaves zero leaked gates.
        let p3 = Keypair::new();
        let t3 = make_tx(
            &p3,
            prog,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );
        let gate_panic = Arc::clone(&gate);
        let bank_panic = Arc::clone(&bank);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let plan = gate_panic
                .plan_pre_batch(&bank_panic, &[t3], |_| true, false)
                .unwrap();
            let mut guard = gate_panic
                .register_pre_commit(bank_panic.slot(), plan, |_| true)
                .unwrap();
            guard.activate_after_commit(|_| true);
            assert_eq!(gate_panic.status(true, false).active_accounts, 1);
            panic!("simulated worker panic");
        }));
        assert!(res.is_err());
        let st = gate.status(true, false);
        assert_eq!(st.active_triggers, 0);
        assert_eq!(st.active_accounts, 0);
    }

    #[test]
    #[serial]
    fn detach_and_admin_disable_immediately_wake_waiter() {
        let bank = test_bank();
        let prog = Pubkey::new_unique();
        let pool = Pubkey::new_unique();
        let _sub = TestSubscribedProgramsGuard::set(vec![prog]);

        for mode in ["detach", "admin_disable"] {
            let gate = Arc::new(MevGate::new(MevGateConfig {
                wait_us: 10_000,
                decision_wait_us: 10_000,
                batch_split: false,
                ..Default::default()
            }));
            let p1 = Keypair::new();
            let t1 = make_tx(
                &p1,
                prog,
                vec![AccountMeta::new(pool, false)],
                bank.last_blockhash(),
            );
            let plan = gate.plan_pre_batch(&bank, &[t1], |_| true, false).unwrap();
            let mut guard = gate
                .register_pre_commit(bank.slot(), plan, |_| true)
                .unwrap();
            guard.activate_after_commit(|_| true);

            let gate_bg = Arc::clone(&gate);
            let h = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_micros(500));
                if mode == "detach" {
                    gate_bg.on_detach();
                } else {
                    gate_bg.set_config(MevGateConfig {
                        wait_us: 0,
                        ..Default::default()
                    });
                }
            });
            let consumer = dummy_consumer();
            let started = Instant::now();
            guard.wait_and_drain(&bank, &consumer, None);
            let elapsed = started.elapsed();
            h.join().unwrap();
            drop(guard);

            assert!(
                elapsed < Duration::from_millis(6),
                "{mode} must wake immediately (took {elapsed:?})"
            );
            let st = gate.status(true, false);
            assert_eq!(st.active_triggers, 0);
            assert_eq!(st.active_accounts, 0);
            if mode == "detach" {
                assert_eq!(gate.metrics_snapshot().detach_bypasses, 1);
            }
        }
    }

    #[test]
    #[serial]
    fn pending_build_extends_decision_deadline_to_hard_wait() {
        let bank = test_bank();
        let prog = Pubkey::new_unique();
        let pool = Pubkey::new_unique();
        let _sub = TestSubscribedProgramsGuard::set(vec![prog]);

        // Case 1: no PendingBuild -> hits decision timeout (~1.5 ms), well below 8 ms hard wait.
        let gate = Arc::new(MevGate::new(MevGateConfig {
            wait_us: 8_000,
            decision_wait_us: 1_500,
            ..Default::default()
        }));
        let p1 = Keypair::new();
        let t1 = make_tx(
            &p1,
            prog,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );
        let plan = gate.plan_pre_batch(&bank, &[t1], |_| true, false).unwrap();
        let mut guard = gate
            .register_pre_commit(bank.slot(), plan, |_| true)
            .unwrap();
        guard.activate_after_commit(|_| true);
        let consumer = dummy_consumer();
        let started = Instant::now();
        guard.wait_and_drain(&bank, &consumer, None);
        let d_elapsed = started.elapsed();
        drop(guard);
        assert!(
            d_elapsed < Duration::from_millis(6),
            "decision timeout took {d_elapsed:?}"
        );
        assert_eq!(gate.metrics_snapshot().timeouts_decision, 1);
        assert_eq!(gate.metrics_snapshot().timeouts_hard, 0);

        // Case 2: PendingBuild extends deadline to hard wait (8 ms).
        let p2 = Keypair::new();
        let t2 = make_tx(
            &p2,
            prog,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );
        let sig2 = *t2.signature();
        let plan = gate.plan_pre_batch(&bank, &[t2], |_| true, false).unwrap();
        let mut guard = gate
            .register_pre_commit(bank.slot(), plan, |_| true)
            .unwrap();
        guard.activate_after_commit(|_| true);
        gate.on_gate_decision(bank.slot(), sig2.into(), GateDecisionSignal::PendingBuild);
        let started = Instant::now();
        guard.wait_and_drain(&bank, &consumer, None);
        let h_elapsed = started.elapsed();
        drop(guard);
        assert!(
            h_elapsed >= Duration::from_millis(7),
            "PendingBuild must extend wait to 8ms hard wait (took {h_elapsed:?})"
        );
        assert_eq!(gate.metrics_snapshot().pending_build, 1);
        assert_eq!(gate.metrics_snapshot().timeouts_hard, 1);
    }

    #[test]
    #[serial]
    fn post_lock_recheck_closes_toctou_race_unlocks_accounts_and_respects_dry_run() {
        let bank = test_bank();
        let prog = Pubkey::new_unique();
        let other_prog = Pubkey::new_unique();
        let pool = Pubkey::new_unique();
        let unrelated = Pubkey::new_unique();
        let _sub = TestSubscribedProgramsGuard::set(vec![prog]);

        let gate = MevGate::new(MevGateConfig {
            wait_us: 10_000,
            decision_wait_us: 10_000,
            batch_split: true,
            ..Default::default()
        });

        let payer_a = Keypair::new();
        let payer_b1 = Keypair::new();
        let payer_b2 = Keypair::new();
        let payer_arb = Keypair::new();
        let vote_key = Keypair::new();
        let auth_key = Keypair::new();

        let trig_tx = make_tx(
            &payer_a,
            prog,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );
        let competitor_tx = make_tx(
            &payer_b1,
            other_prog,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );
        let unrelated_tx = make_tx(
            &payer_b2,
            other_prog,
            vec![AccountMeta::new(unrelated, false)],
            bank.last_blockhash(),
        );
        let vote_tx = RuntimeTransaction::from_transaction_for_tests(
            new_compact_vote_state_update_transaction(
                VoteStateUpdate::default(),
                bank.last_blockhash(),
                &payer_b2,
                &vote_key,
                &auth_key,
                None,
            ),
        );
        let arb_tx = make_tx(
            &payer_arb,
            other_prog,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );

        // Step 1: Worker A locks `pool` and registers pre-commit (active_accounts still empty).
        let batch_a_txs = vec![trig_tx];
        let plan_a = gate
            .plan_pre_batch(&bank, &batch_a_txs, |_| true, false)
            .unwrap();
        let batch_a = bank.prepare_sanitized_batch(&batch_a_txs);
        assert!(batch_a.lock_results()[0].is_ok());
        let mut guard_a = gate
            .register_pre_commit(bank.slot(), plan_a, |_| true)
            .unwrap();
        assert_eq!(gate.active_account_count.load(Ordering::Acquire), 0);

        // Step 2: Worker B runs `plan_pre_batch` while Worker A is still executing
        // (TOCTOU window: active_accounts is empty, so `competitor_tx` is NOT deferred yet
        // and idle batch returns `None` with zero allocation).
        let batch_b_txs = vec![competitor_tx, unrelated_tx, vote_tx];
        let plan_b = gate.plan_pre_batch(&bank, &batch_b_txs, |_| true, false);
        assert!(plan_b.is_none());

        // Step 3: Worker A commits, activates `pool` in MevGate BEFORE dropping `batch_a`,
        // then drops `batch_a` (releasing bank account lock on `pool`).
        guard_a.activate_after_commit(|_| true);
        assert_eq!(gate.active_account_count.load(Ordering::Acquire), 1);
        drop(batch_a);

        // Step 4: Worker B acquires bank account locks using stale `plan_b` -> locks `pool`!
        let mut batch_b = bank.prepare_sanitized_batch_with_results(
            &batch_b_txs,
            (0..batch_b_txs.len()).map(|i| {
                if plan_b.as_ref().is_some_and(|p| p.is_deferred(i)) {
                    Err(TransactionError::AccountInUse)
                } else {
                    Ok(())
                }
            }),
        );
        assert!(batch_b.lock_results().iter().all(Result::is_ok));

        // Step 5: Post-lock `recheck_locked_batch` catches `competitor_tx`, unlocks `pool`
        // immediately via `batch_b.unlock_failures`, and spares `unrelated_tx` + `vote_tx`.
        gate.recheck_locked_batch(&bank, &mut batch_b, plan_b.as_deref());
        assert_eq!(
            batch_b.lock_results()[0],
            Err(TransactionError::AccountInUse)
        );
        assert!(batch_b.lock_results()[1].is_ok());
        assert!(batch_b.lock_results()[2].is_ok());
        assert_eq!(gate.metrics_snapshot().txs_deferred_market_gate, 1);

        // While `batch_b` is still alive, `pool` MUST already be unlocked so Worker A's
        // inline injection (`arb_tx`) can acquire it immediately without AccountInUse!
        let arb_batch = bank.prepare_sanitized_batch(std::slice::from_ref(&arb_tx));
        assert!(
            arb_batch.lock_results()[0].is_ok(),
            "recheck_locked_batch must unlock deferred tx accounts immediately"
        );
        drop(arb_batch);
        drop(batch_b);

        // Dry-run mode: `recheck_locked_batch` records telemetry without unlocking.
        gate.set_config(MevGateConfig {
            wait_us: 10_000,
            decision_wait_us: 10_000,
            batch_split: true,
            dry_run: true,
            ..Default::default()
        });
        let dry_txs = vec![make_tx(
            &Keypair::new(),
            other_prog,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        )];
        let mut dry_batch = bank.prepare_sanitized_batch(&dry_txs);
        gate.recheck_locked_batch(&bank, &mut dry_batch, None);
        assert!(dry_batch.lock_results()[0].is_ok());
        assert_eq!(gate.metrics_snapshot().txs_deferred_market_gate, 2);
        // Pool remains locked by `dry_batch` until dropped.
        let blocked = bank.prepare_sanitized_batch(std::slice::from_ref(&arb_tx));
        assert_eq!(
            blocked.lock_results()[0],
            Err(TransactionError::AccountInUse)
        );
        drop(blocked);
        drop(dry_batch);

        // Dropping `guard_a` clears active_accounts and resets `active_account_count` to 0.
        drop(guard_a);
        assert_eq!(gate.active_account_count.load(Ordering::Acquire), 0);
        assert_eq!(gate.status(true, false).active_accounts, 0);
    }

    #[test]
    fn account_slot_wait_ignores_stale_older_slot_after_advance() {
        let gate = MevGate::new(MevGateConfig::default());
        assert_eq!(gate.account_slot_wait(100, 3_000), 3_000);
        assert_eq!(gate.account_slot_wait(101, 5_000), 5_000);
        assert!(gate.slot_budget_exhausted(101, 5_000));

        // Late completion from older slot 100 must NOT overwrite slot 101's wait budget.
        let _ = gate.account_slot_wait(100, 1_000);
        assert!(gate.slot_budget_exhausted(101, 5_000));
        assert_eq!(gate.account_slot_wait(101, 2_000), 7_000);
        assert!(gate.slot_budget_exhausted(101, 7_000));

        // Also exercise the CAS-loop `wrapping_sub` guard directly when `latest_slot`
        // has not yet been bumped ahead of the older slot.
        gate.latest_slot.store(100, Ordering::Relaxed);
        let _ = gate.account_slot_wait(100, 500);
        assert!(gate.slot_budget_exhausted(101, 7_000));
        assert_eq!(gate.account_slot_wait(101, 1_000), 8_000);
    }

    #[test]
    #[serial]
    fn on_detach_and_admin_disable_clear_early_decisions_when_idle() {
        let bank = test_bank();
        let prog = Pubkey::new_unique();
        let pool = Pubkey::new_unique();
        let _sub = TestSubscribedProgramsGuard::set(vec![prog]);

        let gate = MevGate::new(MevGateConfig {
            wait_us: 10_000,
            decision_wait_us: 10_000,
            ..Default::default()
        });

        // Push an early DoneNoArb while `triggers` and `active_accounts` are empty,
        // then detach -> stale decision must be cleared!
        let t1 = make_tx(
            &Keypair::new(),
            prog,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );
        let sig1 = *t1.signature();
        gate.on_gate_decision(bank.slot(), sig1.into(), GateDecisionSignal::DoneNoArb);
        gate.on_detach();

        let plan1 = gate.plan_pre_batch(&bank, &[t1], |_| true, false).unwrap();
        let mut guard1 = gate
            .register_pre_commit(bank.slot(), plan1, |_| true)
            .unwrap();
        guard1.activate_after_commit(|_| true);
        assert_eq!(gate.metrics_snapshot().done_no_arb, 0);
        assert_eq!(gate.status(true, false).active_accounts, 1);
        drop(guard1);
        assert_eq!(gate.status(true, false).active_accounts, 0);

        // Same check for `set_config(wait_us == 0)` while idle.
        let t2 = make_tx(
            &Keypair::new(),
            prog,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );
        let sig2 = *t2.signature();
        gate.on_gate_decision(bank.slot(), sig2.into(), GateDecisionSignal::DoneNoArb);
        gate.set_config(MevGateConfig {
            wait_us: 0,
            ..Default::default()
        });
        gate.set_config(MevGateConfig {
            wait_us: 10_000,
            decision_wait_us: 10_000,
            ..Default::default()
        });

        let plan2 = gate.plan_pre_batch(&bank, &[t2], |_| true, false).unwrap();
        let mut guard2 = gate
            .register_pre_commit(bank.slot(), plan2, |_| true)
            .unwrap();
        guard2.activate_after_commit(|_| true);
        assert_eq!(gate.metrics_snapshot().done_no_arb, 0);
        assert_eq!(gate.status(true, false).active_accounts, 1);
        drop(guard2);
    }

    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    ))]
    #[test]
    #[serial]
    fn inline_drain_completion_breaks_immediately_without_spurious_bypasses() {
        use {
            crate::banking_stage::transaction_scheduler::receive_and_buffer::translate_sanitized_to_runtime_view,
            agave_transaction_view::transaction_view::SanitizedTransactionView,
            solana_account::AccountSharedData, solana_system_transaction as system_transaction,
            solana_transaction::versioned::VersionedTransaction,
        };

        let bank = test_bank();
        let system_prog = solana_sdk_ids::system_program::id();
        let market_prog = Pubkey::new_unique();
        let pool = Pubkey::new_unique();
        let payer = Keypair::new();
        let arb_payer = Keypair::new();
        bank.store_account(
            &payer.pubkey(),
            &AccountSharedData::new(10_000_000, 0, &system_prog),
        );
        bank.store_account(
            &arb_payer.pubkey(),
            &AccountSharedData::new(10_000_000, 0, &system_prog),
        );
        let _sub = TestSubscribedProgramsGuard::set(vec![system_prog, market_prog]);

        let gate = Arc::new(MevGate::new(MevGateConfig {
            wait_us: 10_000,
            decision_wait_us: 10_000,
            slot_budget_us: 25_000,
            ..Default::default()
        }));

        let trig_tx = make_tx(
            &payer,
            market_prog,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );
        let trig_sig = *trig_tx.signature();
        let plan = gate
            .plan_pre_batch(&bank, &[trig_tx], |_| true, false)
            .unwrap();
        let mut guard = gate
            .register_pre_commit(bank.slot(), plan, |_| true)
            .unwrap();
        guard.activate_after_commit(|_| true);

        let arb_vtx = VersionedTransaction::from(system_transaction::transfer(
            &arb_payer,
            &pool,
            250,
            bank.last_blockhash(),
        ));
        let wire = bincode::serialize(&arb_vtx).unwrap();
        let sanitized = SanitizedTransactionView::try_new_sanitized(wire).unwrap();
        let (resolved, _) = translate_sanitized_to_runtime_view(
            sanitized,
            &bank,
            false,
            bank.get_transaction_account_lock_limits(),
            None,
            false,
        )
        .unwrap();

        let reply_rx = gate
            .try_enqueue_inline(
                bank.slot(),
                trig_sig,
                (bank.slot(), u64::from(bank.bank_id())),
                vec![resolved],
                vec![MaxAge::MAX],
                0,
                0,
            )
            .expect("trigger is active and accepts inline job");

        let (record_sender, mut record_rx) = record_channels(false);
        record_rx.restart(bank.bank_id());
        let (vote_tx, _vote_rx) = unbounded();
        let consumer = Consumer::new(
            Committer::new(None, vote_tx, None),
            TransactionRecorder::new(record_sender),
            None,
        );
        let gate_bg = Arc::clone(&gate);
        let slot = bank.slot();
        let reply_handle = std::thread::spawn(move || {
            let outcome = reply_rx.recv().unwrap();
            // Immediately exhaust the slot budget as soon as inline job finishes;
            // `wait_and_drain` must break cleanly when `self.triggers` becomes empty
            // without looping back into `budget_bypasses`.
            gate_bg.account_slot_wait(slot, 50_000);
            outcome
        });

        guard.wait_and_drain(&bank, &consumer, None);
        drop(guard);
        let outcome = reply_handle.join().unwrap();

        match outcome {
            InlineInjectOutcome::Executed(res) => {
                assert_eq!(res.status, mev_api::wire::RequestStatus::Executed);
            }
            InlineInjectOutcome::Fallback { .. } => {
                panic!("expected inline execution, got fallback");
            }
        }
        let m = gate.metrics_snapshot();
        assert_eq!(m.inline_injected, 1);
        assert_eq!(m.inline_executed, 1);
        assert_eq!(m.budget_bypasses, 0);
        assert_eq!(m.end_of_slot_bypasses, 0);
        assert_eq!(m.detach_bypasses, 0);
        assert_eq!(m.timeouts_decision, 0);
        assert_eq!(m.timeouts_hard, 0);
        assert_eq!(gate.active_account_count.load(Ordering::Acquire), 0);
        assert_eq!(bank.get_balance(&pool), 250);
    }

    #[test]
    fn non_market_utility_program_ids_match_canonical_base58() {
        let expected: [(Pubkey, &str); 16] = [
            (
                SPL_TOKEN_PROGRAM_ID,
                "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
            ),
            (
                SPL_TOKEN_2022_PROGRAM_ID,
                "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
            ),
            (
                SPL_ASSOCIATED_TOKEN_ACCOUNT_PROGRAM_ID,
                "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
            ),
            (
                solana_sdk_ids::system_program::ID,
                "11111111111111111111111111111111",
            ),
            (
                solana_sdk_ids::compute_budget::ID,
                "ComputeBudget111111111111111111111111111111",
            ),
            (
                solana_sdk_ids::vote::ID,
                "Vote111111111111111111111111111111111111111",
            ),
            (
                solana_sdk_ids::stake::ID,
                "Stake11111111111111111111111111111111111111",
            ),
            (
                solana_sdk_ids::config::ID,
                "Config1111111111111111111111111111111111111",
            ),
            (
                solana_sdk_ids::address_lookup_table::ID,
                "AddressLookupTab1e1111111111111111111111111",
            ),
            (
                solana_sdk_ids::sysvar::ID,
                "Sysvar1111111111111111111111111111111111111",
            ),
            (
                solana_sdk_ids::bpf_loader::ID,
                "BPFLoader2111111111111111111111111111111111",
            ),
            (
                solana_sdk_ids::bpf_loader_deprecated::ID,
                "BPFLoader1111111111111111111111111111111111",
            ),
            (
                solana_sdk_ids::bpf_loader_upgradeable::ID,
                "BPFLoaderUpgradeab1e11111111111111111111111",
            ),
            (
                solana_sdk_ids::loader_v4::ID,
                "LoaderV411111111111111111111111111111111111",
            ),
            (
                SPL_MEMO_V1_PROGRAM_ID,
                "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo",
            ),
            (
                SPL_MEMO_V3_PROGRAM_ID,
                "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
            ),
        ];

        assert_eq!(expected.len(), NON_MARKET_UTILITY_PROGRAMS.len());
        for (id, canonical_b58) in expected {
            assert_eq!(id.to_string(), canonical_b58);
            assert!(
                is_non_market_utility_program(&id),
                "{canonical_b58} must be classified as a non-market utility program"
            );
            assert!(
                NON_MARKET_UTILITY_PROGRAMS.contains(&id),
                "{canonical_b58} missing from NON_MARKET_UTILITY_PROGRAMS"
            );
        }
        assert!(
            !is_non_market_utility_program(&Pubkey::new_unique()),
            "custom program must not be classified as a non-market utility program"
        );
    }

    #[test]
    #[serial]
    fn utility_programs_alone_do_not_trigger_gate_and_return_none_when_idle() {
        let bank = test_bank();
        let _sub = TestSubscribedProgramsGuard::set(NON_MARKET_UTILITY_PROGRAMS.to_vec());

        let gate = MevGate::new(MevGateConfig {
            wait_us: 2_500,
            decision_wait_us: 800,
            batch_split: true,
            ..Default::default()
        });

        // One transaction per utility program (each touching a writable account,
        // using a valid ComputeBudget instruction so `RuntimeTransaction` parses it).
        let mut batch = Vec::with_capacity(NON_MARKET_UTILITY_PROGRAMS.len() + 1);
        for utility_prog in NON_MARKET_UTILITY_PROGRAMS {
            let payer = Keypair::new();
            let acct = Pubkey::new_unique();
            let tx = if utility_prog == solana_sdk_ids::compute_budget::ID {
                let ix = solana_compute_budget_interface::ComputeBudgetInstruction::set_compute_unit_limit(200_000);
                let msg = Message::new(&[ix], Some(&payer.pubkey()));
                RuntimeTransaction::from_transaction_for_tests(Transaction::new(
                    &[&payer],
                    msg,
                    bank.last_blockhash(),
                ))
            } else {
                make_tx(
                    &payer,
                    utility_prog,
                    vec![AccountMeta::new(acct, false)],
                    bank.last_blockhash(),
                )
            };
            // Individual single-tx check also returns None when idle.
            assert!(
                gate.plan_pre_batch(&bank, std::slice::from_ref(&tx), |_| true, false)
                    .is_none(),
                "utility program {utility_prog} alone must not trigger MevGate"
            );
            batch.push(tx);
        }

        // Combined multi-instruction utility transaction (ComputeBudget + System + AToken +
        // Token-2022 + Memo v3) with zero custom market programs.
        let combo_payer = Keypair::new();
        let shared_acct = Pubkey::new_unique();
        let combo_ixs = vec![
            solana_compute_budget_interface::ComputeBudgetInstruction::set_compute_unit_limit(
                200_000,
            ),
            Instruction::new_with_bytes(
                solana_sdk_ids::system_program::ID,
                &[2],
                vec![AccountMeta::new(shared_acct, false)],
            ),
            Instruction::new_with_bytes(
                SPL_ASSOCIATED_TOKEN_ACCOUNT_PROGRAM_ID,
                &[3],
                vec![AccountMeta::new(shared_acct, false)],
            ),
            Instruction::new_with_bytes(
                SPL_TOKEN_2022_PROGRAM_ID,
                &[4],
                vec![AccountMeta::new(shared_acct, false)],
            ),
            Instruction::new_with_bytes(SPL_MEMO_V3_PROGRAM_ID, b"memo", vec![]),
        ];
        let combo_msg = Message::new(&combo_ixs, Some(&combo_payer.pubkey()));
        let combo_tx = RuntimeTransaction::from_transaction_for_tests(Transaction::new(
            &[&combo_payer],
            combo_msg,
            bank.last_blockhash(),
        ));
        batch.push(combo_tx);

        assert!(
            gate.plan_pre_batch(&bank, &batch, |_| true, false)
                .is_none(),
            "batch of utility-only transactions must return None when idle"
        );
        let m = gate.metrics_snapshot();
        assert_eq!(m.triggers_seen, 0);
        assert_eq!(m.batches_split, 0);
        assert_eq!(m.txs_deferred_split, 0);
        assert_eq!(m.txs_deferred_market_gate, 0);
        assert_eq!(gate.status(true, false).active_triggers, 0);
        assert_eq!(gate.status(true, false).active_accounts, 0);
    }

    #[test]
    #[serial]
    fn transaction_with_token_2022_and_subscribed_custom_program_triggers_gate() {
        let bank = test_bank();
        let market_prog = Pubkey::new_unique();
        let pool = Pubkey::new_unique();
        let vault = Pubkey::new_unique();
        let _sub = TestSubscribedProgramsGuard::set(vec![
            SPL_TOKEN_2022_PROGRAM_ID,
            SPL_TOKEN_PROGRAM_ID,
            solana_sdk_ids::system_program::ID,
            market_prog,
        ]);

        let gate = MevGate::new(MevGateConfig {
            wait_us: 2_500,
            decision_wait_us: 800,
            batch_split: true,
            ..Default::default()
        });

        // 1. Multi-instruction tx referencing both Token-2022 and the subscribed custom program.
        let p1 = Keypair::new();
        let ixs = vec![
            Instruction::new_with_bytes(
                SPL_TOKEN_2022_PROGRAM_ID,
                &[1],
                vec![AccountMeta::new(vault, false)],
            ),
            Instruction::new_with_bytes(market_prog, &[2], vec![AccountMeta::new(pool, false)]),
        ];
        let msg = Message::new(&ixs, Some(&p1.pubkey()));
        let tx1 = RuntimeTransaction::from_transaction_for_tests(Transaction::new(
            &[&p1],
            msg,
            bank.last_blockhash(),
        ));
        let plan1 = gate
            .plan_pre_batch(&bank, &[tx1], |_| true, false)
            .expect("tx referencing Token-2022 + subscribed custom program must trigger");
        assert!(!plan1.is_deferred(0));
        assert!(plan1.has_triggers());
        let mut guard1 = gate
            .register_pre_commit(bank.slot(), plan1, |_| true)
            .expect("trigger must register guard");
        guard1.activate_after_commit(|_| true);
        assert_eq!(gate.status(true, false).active_triggers, 1);
        assert_eq!(gate.status(true, false).active_accounts, 2); // vault + pool (never programs)
        drop(guard1);

        // 2. Single-instruction tx invoking custom program and passing Token-2022 as account meta.
        let p2 = Keypair::new();
        let tx2 = make_tx(
            &p2,
            market_prog,
            vec![
                AccountMeta::new(pool, false),
                AccountMeta::new_readonly(SPL_TOKEN_2022_PROGRAM_ID, false),
            ],
            bank.last_blockhash(),
        );
        let plan2 = gate
            .plan_pre_batch(&bank, &[tx2], |_| true, false)
            .expect("custom program tx referencing Token-2022 CPI target must trigger");
        assert!(plan2.has_triggers());

        // 3. Plain Token-2022-only tx in an idle batch must NOT trigger.
        let p3 = Keypair::new();
        let tx3 = make_tx(
            &p3,
            SPL_TOKEN_2022_PROGRAM_ID,
            vec![AccountMeta::new(vault, false)],
            bank.last_blockhash(),
        );
        assert!(
            gate.plan_pre_batch(&bank, &[tx3], |_| true, false)
                .is_none(),
            "plain Token-2022 tx alone must not trigger"
        );
        assert_eq!(gate.metrics_snapshot().triggers_seen, 2);
    }

    #[test]
    #[serial]
    fn fast_path_preserves_cross_batch_and_intrabatch_split_deferral_for_non_triggers() {
        let bank = test_bank();
        let market_prog = Pubkey::new_unique();
        let pool = Pubkey::new_unique();
        let unrelated = Pubkey::new_unique();
        let _sub = TestSubscribedProgramsGuard::set(vec![SPL_TOKEN_2022_PROGRAM_ID, market_prog]);

        let gate = MevGate::new(MevGateConfig {
            wait_us: 10_000,
            decision_wait_us: 10_000,
            batch_split: true,
            ..Default::default()
        });

        // Part A: Intrabatch split (`split_accounts` non-empty) must still defer a later
        // non-trigger Token-2022-only tx touching the trigger's writable gated account.
        let p_trig = Keypair::new();
        let p_split_comp = Keypair::new();
        let p_unrelated = Keypair::new();
        let trigger_tx = make_tx(
            &p_trig,
            market_prog,
            vec![
                AccountMeta::new(pool, false),
                AccountMeta::new_readonly(SPL_TOKEN_2022_PROGRAM_ID, false),
            ],
            bank.last_blockhash(),
        );
        let split_token2022_tx = make_tx(
            &p_split_comp,
            SPL_TOKEN_2022_PROGRAM_ID,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );
        let unrelated_token2022_tx = make_tx(
            &p_unrelated,
            SPL_TOKEN_2022_PROGRAM_ID,
            vec![AccountMeta::new(unrelated, false)],
            bank.last_blockhash(),
        );

        let batch_a = vec![trigger_tx, split_token2022_tx, unrelated_token2022_tx];
        let plan_a = gate
            .plan_pre_batch(&bank, &batch_a, |_| true, false)
            .expect("trigger + intrabatch split plan");
        assert!(!plan_a.is_deferred(0));
        assert!(
            plan_a.is_deferred(1),
            "non-trigger Token-2022 tx sharing writable pool must defer via intrabatch split"
        );
        assert!(
            !plan_a.is_deferred(2),
            "unrelated Token-2022 tx must not defer"
        );
        assert!(plan_a.has_triggers());
        let m_a = gate.metrics_snapshot();
        assert_eq!(m_a.triggers_seen, 1);
        assert_eq!(m_a.batches_split, 1);
        assert_eq!(m_a.txs_deferred_split, 1);

        // Part B: Cross-batch market gate (`active_for_slot` non-empty) must still defer
        // a non-trigger Token-2022-only tx in a 0-trigger batch when it touches `pool`.
        let mut guard_a = gate
            .register_pre_commit(bank.slot(), plan_a, |_| true)
            .expect("active trigger guard");
        guard_a.activate_after_commit(|_| true);
        assert_eq!(gate.status(true, false).active_accounts, 1);

        let p_cross_comp = Keypair::new();
        let p_cross_unrel = Keypair::new();
        let cross_token2022_tx = make_tx(
            &p_cross_comp,
            SPL_TOKEN_2022_PROGRAM_ID,
            vec![AccountMeta::new(pool, false)],
            bank.last_blockhash(),
        );
        let cross_unrelated_tx = make_tx(
            &p_cross_unrel,
            SPL_TOKEN_2022_PROGRAM_ID,
            vec![AccountMeta::new(unrelated, false)],
            bank.last_blockhash(),
        );
        let batch_b = vec![cross_token2022_tx, cross_unrelated_tx];
        let plan_b = gate
            .plan_pre_batch(&bank, &batch_b, |_| true, false)
            .expect("cross-batch market gate must defer non-trigger Token-2022 tx");
        assert!(
            plan_b.is_deferred(0),
            "non-trigger Token-2022 tx sharing active gated pool must defer cross-batch"
        );
        assert!(!plan_b.is_deferred(1));
        assert!(!plan_b.has_triggers());
        let m_b = gate.metrics_snapshot();
        assert_eq!(
            m_b.triggers_seen, 1,
            "non-trigger batch must not add triggers"
        );
        assert_eq!(m_b.txs_deferred_market_gate, 1);

        // Part C: Once guard releases (`active_for_slot` empty again), the same non-trigger
        // Token-2022 batch takes the idle fast-path and returns None (zero allocation).
        drop(guard_a);
        assert_eq!(gate.status(true, false).active_accounts, 0);
        assert!(
            gate.plan_pre_batch(&bank, &batch_b, |_| true, false)
                .is_none(),
            "after gate release, Token-2022-only batch must return None on idle fast path"
        );
        assert_eq!(gate.metrics_snapshot().triggers_seen, 1);
    }
}
