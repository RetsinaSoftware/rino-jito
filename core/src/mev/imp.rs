//! The host's startup, lifetime and `BANK_STATUS` source on supported
//! targets.

use {
    super::{
        DEFAULT_FEED_RINGS, FeedRingPlan, MevConfig, MevError, PublisherThreads,
        ValidatorInjectDeps, ValidatorInjectSource,
    },
    arc_swap::ArcSwap,
    mev_api::{
        layout::{Layout, RunnerLayoutLimits},
        wire::{BankStatus, ChangedScope, FeedPrefix, LeaderState as WireLeaderState},
    },
    mev_host::{
        AccountsAnswer, AccountsRead, BankList, BankListEntry, ChangedAccount, ChangedAnswer,
        ChangedBank, ChangedRead, ChangedState, Host, HostConfig, HostError, IdentitySource,
        InjectLimits, InjectSource, QueriedAccount, QuerySource, ServiceRefusal, StatusSource,
    },
    solana_account::{AccountSharedData, ReadableAccount},
    solana_poh::poh_recorder::SharedLeaderState,
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank_forks::{BankForks, SharableBanks},
        mev::query::{self, QueryReader},
    },
    std::sync::{Arc, RwLock, atomic::AtomicBool},
};

fn host_error(error: HostError) -> MevError {
    MevError::Host(format!("{error:?}"))
}

/// The version string of the Welcome: at most 32 bytes, no NUL.
fn validator_version() -> String {
    let mut version = format!("agave {}", env!("CARGO_PKG_VERSION"));
    while version.len() > 32 {
        version.pop();
    }
    version
}

/// Why [`select_feed_rings`] selected nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FeedRingRefusal {
    /// The layout is not valid or not representable, whatever the budget:
    /// what `MevConfig::validate` refuses.
    Layout,
    /// A derived count, and V with the smallest one (this many bytes) is
    /// above the budget.
    FloorOverBudget(u64),
}

/// The startup error of [`FeedRingRefusal::FloorOverBudget`].
const FEED_RINGS_OVER_BUDGET: &str = "the feed region with the smallest automatic ring count (64) \
                                      is larger than a runner accepts by default; use a smaller \
                                      --mev-feed-ring-bytes, or set --mev-feed-rings explicitly \
                                      and raise the runner's --max-region-bytes";

/// The feed ring total a startup creates for the validated `config` and the
/// count `requested` for it, with the size of region V (design 24.2). By
/// arithmetic only: every size is the `v_bytes` of the layout `mev-api`
/// computes, alignment and the query-response ring included.
///
/// An explicit count is selected as given, whatever the size of V. A
/// derived count is the largest total from [`DEFAULT_FEED_RINGS`] up to the
/// requested one whose V is within `budget_bytes`; if V is above the budget
/// even with [`DEFAULT_FEED_RINGS`], nothing is selected.
fn select_feed_rings(
    config: &MevConfig,
    requested: &FeedRingPlan,
    budget_bytes: u64,
) -> Result<(u32, u64), FeedRingRefusal> {
    let v_bytes = |total: u32| Layout::new(&config.layout_with(total)).map(|l| l.v_bytes());
    if requested.explicit {
        return match v_bytes(requested.total) {
            Ok(v_bytes) => Ok((requested.total, v_bytes)),
            Err(_) => Err(FeedRingRefusal::Layout),
        };
    }
    let floor_v_bytes = v_bytes(DEFAULT_FEED_RINGS).map_err(|_| FeedRingRefusal::Layout)?;
    if floor_v_bytes > budget_bytes {
        return Err(FeedRingRefusal::FloorOverBudget(floor_v_bytes));
    }
    // A larger count that has no layout does not fit either.
    let fitting = |total: u32| {
        v_bytes(total)
            .ok()
            .filter(|v_bytes| *v_bytes <= budget_bytes)
    };
    if let Some(v_bytes) = fitting(requested.total) {
        return Ok((requested.total, v_bytes));
    }
    // V grows with the count: `low` fits and nothing above `high` does.
    let (mut low, mut low_v_bytes) = (DEFAULT_FEED_RINGS, floor_v_bytes);
    let mut high = requested.total.saturating_sub(1);
    while low < high {
        // In `low + 1 ..= high`.
        let middle = low.saturating_add(high.saturating_sub(low).div_ceil(2));
        match fitting(middle) {
            Some(v_bytes) => (low, low_v_bytes) = (middle, v_bytes),
            None => high = middle.saturating_sub(1),
        }
    }
    Ok((low, low_v_bytes))
}

/// Owns the configured host from its creation in `Validator::new` to
/// `Validator::join`. Dropping it, on any path, asks the host to stop, joins
/// its threads and uninstalls it (if it is still the installed one), unless
/// the shutdown was incomplete (see the `Drop` impl).
/// MEV's own waits share a budget of 2 s from the first request to stop;
/// destructors of caller-supplied code are outside it (see the `Drop` impl).
/// The owner drops it outside every validator lock.
pub struct MevService {
    host: Arc<Host>,
}

impl MevService {
    /// Validates the flags, creates region V, installs the host for the
    /// hooks and starts `mevStatus`. No socket is opened yet.
    ///
    /// [`MevError::AlreadyInstalled`] while another host is installed, unless
    /// it is that of a service whose shutdown was incomplete, which this one
    /// replaces. The replaced host may be destroyed on this thread. If this
    /// service then fails to start, the old one is not put back.
    ///
    /// `identity` is read at every Welcome (the validator identity can
    /// change at runtime); `exit` is the validator's shared exit flag, the
    /// one the replay Finalizer raises.
    ///
    /// Neither a call to `identity` nor its destructor may block
    /// ([`HostConfig`], "Caller-supplied code"). If this fails before the
    /// host is installed, this call's reference to `identity` is released on
    /// the calling thread. Once the host is installed, `identity` goes with
    /// the last reference to the host, whichever thread holds it, also if
    /// startup then fails. The validator's identity reader captures a cloned
    /// `Arc<ClusterInfo>`, which can be the last one by the time the service
    /// is dropped. `ClusterInfo` has no `Drop` impl of its own.
    ///
    /// `threads` is the startup thread configuration the pool ring count is
    /// derived from when `--mev-feed-rings` is not given (design 24.2). A
    /// derived count is lowered, with a warning, to keep region V within the
    /// size a runner accepts by default; if V does not fit even with the
    /// smallest derived count, this fails before anything is created.
    ///
    /// `bam_url` is the validator's live BAM URL (design 30). A URL in it
    /// refuses the configuration ([`MevError::WithBam`]); the host keeps it
    /// as its excluded URL, which the installation reads again under the
    /// gate lock ([`MevError::BamUrlSet`]), and `mevSession` reads before
    /// promoting a ready runner.
    pub fn prepare(
        config: &MevConfig,
        threads: &PublisherThreads,
        bam_url: Arc<ArcSwap<Option<crate::bam_discovery::BamUrl>>>,
        identity: IdentitySource,
        shred_version: u16,
        exit: Arc<AtomicBool>,
    ) -> Result<Self, MevError> {
        config.validate(bam_url.load().is_some())?;
        // Cheap early refusal; the authoritative check is the conditional
        // installation below.
        if !mev_host::service_installable() {
            return Err(MevError::AlreadyInstalled);
        }
        // Design 24.2, by arithmetic only: a refusal comes before any
        // region, host or installation exists. The budget is the runner's
        // default itself, not this process's `RunnerLayoutLimits::current`,
        // which the validator side never reads.
        let requested = config.feed_ring_plan(threads);
        let budget_bytes = RunnerLayoutLimits::default().max_region_bytes;
        let (total, v_bytes) = match select_feed_rings(config, &requested, budget_bytes) {
            Ok(selected) => selected,
            Err(FeedRingRefusal::Layout) => {
                return Err(MevError::Config("--mev-feed-rings / --mev-feed-ring-bytes"));
            }
            Err(FeedRingRefusal::FloorOverBudget(floor_v_bytes)) => {
                log::error!(
                    "mev: automatic feed ring sizing refused: {} feed rings in total wanted for \
                     the configured threads, but region V with the minimum of {} feed rings of {} \
                     bytes is {} bytes, above the runner's default region limit of {} bytes",
                    requested.total,
                    DEFAULT_FEED_RINGS,
                    config.feed_ring_bytes,
                    floor_v_bytes,
                    budget_bytes,
                );
                return Err(MevError::Config(FEED_RINGS_OVER_BUDGET));
            }
        };
        let plan = FeedRingPlan { total, ..requested };
        let layout = config.layout_with(total);
        log::info!(
            "mev: feed rings: {} pool rings estimated for the configured threads (not clamped), \
             {} pool rings in effect ({}), {} feed rings in total, region V {} bytes",
            plan.estimated_pool,
            plan.pool(),
            if plan.explicit {
                "--mev-feed-rings"
            } else {
                "derived"
            },
            plan.total,
            v_bytes,
        );
        if total < requested.total {
            // Only a derived count is lowered, and its pool is then below
            // the estimate.
            log::warn!(
                "mev: derived feed ring count lowered to fit region V: {} feed rings in total \
                 wanted for the configured threads ({} pool rings estimated), {} in effect with \
                 {} pool rings, fewer than estimated; region V is {} bytes within the runner's \
                 default region limit of {} bytes. A publishing thread without a ring loses its \
                 records (dropped_no_ring); use a smaller --mev-feed-ring-bytes, or set \
                 --mev-feed-rings explicitly and raise the runner's --max-region-bytes",
                requested.total,
                plan.estimated_pool,
                total,
                plan.pool(),
                v_bytes,
                budget_bytes,
            );
        }
        if plan.undersized() {
            log::warn!(
                "mev: --mev-feed-rings {} leaves {} pool rings, fewer than the {} estimated for \
                 the configured threads; a publishing thread without a ring loses its records \
                 (dropped_no_ring)",
                plan.total,
                plan.pool(),
                plan.estimated_pool,
            );
        }
        let mut host_config = HostConfig::new(config.socket_path.clone());
        host_config.runner_uid = config.runner_uid;
        host_config.layout = layout;
        host_config.limits = config.limits();
        host_config.reserve_deshred_ring = true;
        host_config.validator_version = validator_version();
        host_config.identity = identity;
        host_config.shred_version = shred_version;
        host_config.exit = Some(exit);
        // Design 21.6: checked by `mevStatus` itself against its inherited
        // affinity; a refused CPU fails `start_service` below.
        host_config.status_cpu = config.status_cpu;
        host_config.status_spin = config.status_spin;
        // Design 23.2.
        host_config.max_unreleased_sessions = config.max_unreleased_sessions;
        // Design 29.1.
        host_config.feed_numa_policy = config.feed_numa_policy;
        // Design 30.
        host_config.excluded_url = Some(bam_url);
        // Design 6: inject path is off unless `--mev-inject` is explicitly set.
        host_config.inject_enabled = config.inject;
        host_config.inject = InjectLimits::from_max_injects_per_slot(config.max_injects_per_slot);
        // Section 4.5: service windows and the windowed `TX_COMMIT` route
        // wherever 128-bit CAS is lock-free, else the stock budget and the
        // staged route (logged once); the same configured share either
        // way. Every other error is the host's, as before.
        let host = Host::new_validator(host_config).map_err(host_error)?;
        // Checked and installed under the host's one gate lock: of two
        // concurrent configured startups exactly one installs. The loser's
        // host has no thread or socket yet; dropping it here releases its
        // region V and leaves the winner untouched. The BAM URL is read
        // again under the same lock, against which a BAM URL is stored
        // (`store_bam_url`): either the URL came first and this refuses, or
        // this did and the URL is refused.
        match mev_host::install_service_checked(&host) {
            Ok(()) => {}
            Err(ServiceRefusal::Occupied) => return Err(MevError::AlreadyInstalled),
            Err(ServiceRefusal::Excluded) => return Err(MevError::BamUrlSet),
        }
        // From here on the guard undoes its own installation on every error.
        let service = Self { host };
        if config.gate.was_clamped() {
            let clamped = config.gate.clamped();
            log::warn!(
                "mev: gate config clamped to safe bounds: wait_us={} decision_wait_us={} \
                 batch_split={} slot_budget_us={} min_slot_remaining_ms={} dry_run={}",
                clamped.wait_us,
                clamped.decision_wait_us,
                clamped.batch_split,
                clamped.slot_budget_us,
                clamped.min_slot_remaining_ms,
                clamped.dry_run,
            );
        }
        let applied_gate = crate::mev::gate::MevGate::initialize_global(config.gate);
        let gate_for_detach = Arc::clone(crate::mev::gate::global_gate());
        service
            .host
            .set_detach_listener(Some(Arc::new(move || gate_for_detach.on_detach())));
        let gate_for_metrics = Arc::clone(crate::mev::gate::global_gate());
        service
            .host
            .set_gate_metrics_reporter(Some(Arc::new(move || {
                gate_for_metrics.report_metrics_interval();
            })));
        service.host.start_service().map_err(host_error)?;
        log::info!(
            "mev: host prepared on {}, accepting after startup replay (gate wait_us={} \
             decision_wait_us={} batch_split={} slot_budget_us={} min_slot_remaining_ms={} \
             dry_run={})",
            config.socket_path.display(),
            applied_gate.wait_us,
            applied_gate.decision_wait_us,
            applied_gate.batch_split,
            applied_gate.slot_budget_us,
            applied_gate.min_slot_remaining_ms,
            applied_gate.dry_run,
        );
        Ok(service)
    }

    /// Gives `mevStatus` the leader state and the shared banks.
    pub fn set_status_source(&self, leader: SharedLeaderState, banks: SharableBanks) {
        self.host
            .set_status_source(Some(Arc::new(BankStatusSource::new(leader, banks))));
    }

    /// Gives the query channel (design 5.7) the bank forks and starts the
    /// `mevQuery` thread, which serves `GetAccounts` and `GetBanks` from
    /// them. Called once, before [`Self::start_accepting`]. Without this
    /// call no request is ever read.
    pub fn start_queries(&self, bank_forks: Arc<RwLock<BankForks>>) -> Result<(), MevError> {
        self.host
            .set_query_source(Some(Arc::new(BankQuerySource::new(bank_forks))));
        self.host.start_query().map_err(host_error)
    }

    /// Starts the `mevInject` thread (design 6). When `deps` is `Some`,
    /// `--mev-inject` is active and accepted requests execute against the
    /// active leader bank. When `deps` is `None` (`--mev-inject` off), the
    /// thread stays parked and cleanly rejects any inject request without
    /// touching banking or leader threads.
    pub fn start_inject(&self, deps: Option<ValidatorInjectDeps>) -> Result<(), MevError> {
        let source =
            deps.map(|deps| Arc::new(ValidatorInjectSource::new(deps)) as Arc<dyn InjectSource>);
        self.host.set_inject_source(source);
        self.host.start_inject().map_err(host_error)
    }

    /// Opens the control socket. Called once startup ledger replay has
    /// succeeded and before live replay starts.
    ///
    /// A socket path that a live listener holds is refused at once, by name,
    /// and left as it is; the call may be repeated. That listener can be the
    /// one of an earlier service in this process whose `mevSession` is stuck
    /// before its shutdown.
    ///
    /// Refused with [`MevError::BamUrlSet`], with nothing opened, while the
    /// validator's BAM URL is set (design 30).
    pub fn start_accepting(&self) -> Result<(), MevError> {
        if self.host.attach_excluded() {
            return Err(MevError::BamUrlSet);
        }
        self.host.start_accepting().map_err(|error| match error {
            HostError::SocketInUse => MevError::Host(format!(
                "socket path {} is in use",
                self.host.config().socket_path.display()
            )),
            error => host_error(error),
        })?;
        log::info!("mev: accepting runners");
        Ok(())
    }

    pub fn host(&self) -> &Arc<Host> {
        &self.host
    }
}

/// The body of this drop returns within 2 s of the first request to stop,
/// this drop or an earlier one, whatever the host's threads or the publishers
/// are doing (design 25.7). The logger is outside that bound. It writes the
/// final `mev-feed` datapoint, which describes the teardown as it is then
/// (`Host::join`). The metrics queue is not flushed.
///
/// So is what follows the body: the guard's reference to the host is
/// released, and if it is the last one the host is destroyed on this thread,
/// with the destructors of its caller-supplied callbacks and of a status
/// source still installed ([`HostConfig`], "Caller-supplied code").
///
/// The host admits no publisher from the start of the drop, but stays
/// installed until it has been joined: until then `mevStatus` and `mevDetach`
/// reach it, and another service is refused with `AlreadyInstalled`. Other
/// code can still replace it with a raw `mev_host::install`, while it drains
/// or later; this drop then leaves that installation alone.
///
/// If the shutdown was incomplete (the final datapoint's
/// `shutdown_incomplete`: a pin still held or a thread detached), the host
/// stays installed after the drop too, configured and detached, even if
/// everything is let go later. From the time that final datapoint is out, a
/// new service can replace it. A `mevSession` stuck before its shutdown still
/// has its listener, so the new service cannot use that socket path until the
/// thread gets there. No lock on the socket's directory is held meanwhile.
///
/// The host's callbacks and what they capture can therefore live well past
/// this drop: as long as the host stays installed, which can be until the
/// process exits, and after that as long as anything else refers to it, such
/// as a detached thread or a worker's thread-local publisher.
impl Drop for MevService {
    fn drop(&mut self) {
        // First, and without blocking: closes the host's gate for good and
        // starts the one deadline of the whole teardown, which runs through
        // the cleanup below.
        self.host.request_shutdown();
        crate::mev::gate::global_gate().on_detach();
        self.host.set_detach_listener(None);
        self.host.set_gate_metrics_reporter(None);
        // `mevStatus` drops the source, and with it the banks it keeps
        // reachable, as it ends: that destructor does not run on this
        // thread.
        self.host.close_status_source();
        // Likewise `mevQuery` and the query source, which keeps the bank
        // forks reachable.
        self.host.close_query_source();
        // Likewise `mevInject` and the inject executor.
        self.host.close_inject_source();
        // Only this guard's own host.
        self.host.join();
        // Last, so the host stays installed while it drains, and for good if
        // that was incomplete. Compared and removed under the gate lock:
        // never a successor.
        if mev_host::uninstall_service(&self.host) {
            crate::mev::gate::MevGate::reset_global();
        }
    }
}

/// `BANK_STATUS` from the PoH recorder's leader state and the bank forks'
/// shared banks, read by `mevStatus` only (design 5.3; it polls at most
/// every 200 µs while attached). The prefix names the bank the status
/// describes: the leader's working bank while one is set, else the bank
/// forks' working bank; a same-slot replacement has another `BankId` and so
/// is a change.
pub struct BankStatusSource {
    leader: SharedLeaderState,
    banks: SharableBanks,
}

impl BankStatusSource {
    pub fn new(leader: SharedLeaderState, banks: SharableBanks) -> Self {
        Self { leader, banks }
    }
}

impl StatusSource for BankStatusSource {
    fn bank_status(&self) -> Option<BankStatus> {
        let leader = self.leader.load();
        let (bank, leader_state) = match leader.working_bank() {
            Some(bank) => (Arc::clone(bank), WireLeaderState::LeaderBankActive),
            None => (self.banks.working(), WireLeaderState::NotLeader),
        };
        // 0: no leader slot is known.
        let (next_leader_slot, leader_range_end) =
            leader.next_leader_slot_range().unwrap_or((0, 0));
        // Does not wait for the blockhash queue (the boundary tick holds it
        // across a sysvar store): an unavailable queue skips this sample, and
        // `mevStatus` publishes nothing stale for it.
        let last_blockhash = bank.try_last_blockhash()?;
        let root_slot = self.banks.root().slot();
        Some(BankStatus {
            prefix: FeedPrefix {
                slot: bank.slot(),
                bank_id: u64::from(bank.bank_id()),
                ..FeedPrefix::ZERO
            },
            leader_state: leader_state.to_wire(),
            parent_slot: bank.parent_slot(),
            block_height: bank.block_height(),
            last_blockhash: last_blockhash.to_bytes(),
            root_slot,
            next_leader_slot,
            leader_range_end,
            tick_height: bank.tick_height(),
            max_tick_height: bank.max_tick_height(),
            ..BankStatus::ZERO
        })
    }
}

/// `GetAccounts`, `GetBanks` and `GetChangedAccounts` from the bank forks
/// and the write cache, called by `mevQuery` only (design 5.7). Everything
/// about how the accounts are read, and the checks that make a read
/// reportable, is in [`solana_runtime::mev::query`].
pub struct BankQuerySource {
    reader: QueryReader,
}

impl BankQuerySource {
    pub fn new(bank_forks: Arc<RwLock<BankForks>>) -> Self {
        Self {
            reader: QueryReader::new(bank_forks),
        }
    }
}

impl QuerySource for BankQuerySource {
    fn banks(&self) -> BankList {
        let banks = self.reader.banks();
        BankList {
            root_slot: banks.root.0,
            root_bank_id: banks.root.1,
            banks: banks
                .banks
                .iter()
                .map(|bank| BankListEntry {
                    slot: bank.slot,
                    bank_id: bank.bank_id,
                    parent_slot: bank.parent_slot,
                    parent_bank_id: bank.parent_bank_id,
                    frozen: bank.frozen,
                })
                .collect(),
        }
    }

    fn accounts(
        &self,
        bank: Option<(u64, u64)>,
        keys: &[[u8; 32]],
        max_data_bytes: usize,
    ) -> AccountsAnswer {
        // At most 100 keys a request.
        let keys: Vec<Pubkey> = keys.iter().copied().map(Pubkey::new_from_array).collect();
        match self.reader.accounts(bank, &keys, max_data_bytes) {
            query::AccountsRead::BankNotFound => AccountsAnswer::BankNotFound,
            query::AccountsRead::BankPassed {
                slot,
                bank_id,
                data_bytes,
            } => AccountsAnswer::BankPassed {
                slot,
                bank_id,
                read_bytes: u64::try_from(data_bytes).unwrap_or(u64::MAX),
            },
            query::AccountsRead::Accounts(accounts) => {
                AccountsAnswer::Read(Box::new(BankRead(accounts)))
            }
        }
    }

    fn changed(&self, scope: ChangedScope, owners: &[[u8; 32]]) -> ChangedAnswer {
        // At most 120 owner programs a request.
        let owners: Vec<Pubkey> = owners.iter().copied().map(Pubkey::new_from_array).collect();
        let scope = match scope {
            ChangedScope::FromSlot(slot) => query::ChangedScope::FromSlot(slot),
            ChangedScope::Bank { slot, bank_id } => query::ChangedScope::Bank { slot, bank_id },
        };
        match self.reader.changed(scope, &owners) {
            query::ChangedRead::NotAvailable { root } => ChangedAnswer::NotAvailable { root },
            query::ChangedRead::Changed(changed) => {
                ChangedAnswer::Read(Box::new(BankChanges::new(changed)))
            }
        }
    }
}

/// The banks of one `GetChangedAccounts` and their slot caches.
struct BankChanges {
    changed: query::Changed,
    banks: Vec<ChangedBank>,
}

impl BankChanges {
    fn new(changed: query::Changed) -> Self {
        let banks = changed
            .banks()
            .iter()
            .map(|bank| ChangedBank {
                slot: bank.slot,
                bank_id: bank.bank_id,
                rooted: bank.rooted,
                state: match bank.state {
                    query::ChangedState::Frozen => ChangedState::Frozen,
                    query::ChangedState::NotFrozen => ChangedState::NotFrozen,
                    query::ChangedState::Discarded => ChangedState::Discarded,
                    query::ChangedState::Gone => ChangedState::Gone,
                },
            })
            .collect();
        Self { changed, banks }
    }
}

impl ChangedRead for BankChanges {
    fn root(&self) -> (u64, u64) {
        self.changed.root
    }

    fn banks(&self) -> &[ChangedBank] {
        &self.banks
    }

    fn accounts(&self, index: usize, out: &mut Vec<ChangedAccount>) {
        out.clear();
        let mut accounts = Vec::new();
        self.changed.accounts(index, &mut accounts);
        out.extend(accounts.iter().map(|account| ChangedAccount {
            key: account.key.to_bytes(),
            owner: account.owner.to_bytes(),
            lamports: account.lamports,
            data_len: u64::try_from(account.data_len).unwrap_or(u64::MAX),
        }));
    }
}

/// What one `GetAccounts` read from a bank.
struct BankRead(query::Accounts);

impl AccountsRead for BankRead {
    fn bank(&self) -> (u64, u64) {
        (self.0.slot, self.0.bank_id)
    }

    fn frozen(&self) -> bool {
        self.0.frozen
    }

    fn len(&self) -> usize {
        self.0.accounts.len()
    }

    fn account(&self, index: usize) -> Option<QueriedAccount<'_>> {
        let account: &AccountSharedData = self.0.accounts.get(index)?.as_ref()?;
        Some(QueriedAccount {
            owner: account.owner().to_bytes(),
            lamports: account.lamports(),
            executable: account.executable(),
            data: account.data(),
        })
    }
}

#[cfg(test)]
#[path = "service_tests.rs"]
mod service_tests;

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_leader_schedule::SlotLeader,
        solana_poh::poh_recorder::LeaderState,
        solana_runtime::{bank::Bank, bank_forks::BankForks, genesis_utils::create_genesis_config},
    };

    fn status(source: &BankStatusSource) -> BankStatus {
        source.bank_status().unwrap_or(BankStatus::ZERO)
    }

    /// Real banks: the fork's working bank when no leader bank is set, the
    /// leader's working bank (by its own id, also at the same slot) when one
    /// is, the root of the forks, and the leader range and ticks as they
    /// change.
    #[test]
    fn status_follows_the_real_banks() {
        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Bank::new_for_tests(&genesis.genesis_config);
        let forks = BankForks::new_rw_arc(bank0);
        let bank0 = forks.read().unwrap_or_else(|e| e.into_inner()).root_bank();
        let bank1 = Bank::new_from_parent(Arc::clone(&bank0), SlotLeader::default(), 1);
        let bank1 = forks
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(bank1)
            .clone_without_scheduler();
        let banks = forks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .sharable_banks();
        let mut leader = SharedLeaderState::new(0, None, Some((4, 7)));
        let source = BankStatusSource::new(leader.clone(), banks);

        let not_leader = status(&source);
        assert_eq!(not_leader.leader(), Some(WireLeaderState::NotLeader));
        assert_eq!(not_leader.prefix.slot, 1);
        assert_eq!(not_leader.prefix.bank_id, u64::from(bank1.bank_id()));
        assert_eq!(not_leader.parent_slot, 0);
        assert_eq!(not_leader.root_slot, 0);
        assert_eq!(not_leader.block_height, bank1.block_height());
        assert_eq!(not_leader.last_blockhash, bank1.last_blockhash().to_bytes());
        assert_eq!(
            (not_leader.next_leader_slot, not_leader.leader_range_end),
            (4, 7)
        );
        assert_eq!(not_leader.tick_height, bank1.tick_height());
        assert_eq!(not_leader.max_tick_height, bank1.max_tick_height());

        // A leader bank at slot 2, then a replacement at the same slot.
        let leader_bank = Arc::new(Bank::new_from_parent(
            Arc::clone(&bank1),
            SlotLeader::default(),
            2,
        ));
        leader.store(Arc::new(LeaderState::new(
            Some(Arc::clone(&leader_bank)),
            0,
            None,
            Some((2, 5)),
        )));
        let first = status(&source);
        assert_eq!(first.leader(), Some(WireLeaderState::LeaderBankActive));
        assert_eq!(first.prefix.slot, 2);
        assert_eq!(first.prefix.bank_id, u64::from(leader_bank.bank_id()));
        assert_eq!(first.parent_slot, 1);
        assert_eq!((first.next_leader_slot, first.leader_range_end), (2, 5));
        leader_bank.register_unique_recent_blockhash_for_test();
        leader_bank.register_default_tick_for_test();
        let ticked = status(&source);
        assert_eq!(ticked.tick_height, leader_bank.tick_height());
        assert_ne!(ticked, first, "a tick is a change");

        let replacement = Arc::new(Bank::new_from_parent(
            Arc::clone(&bank1),
            SlotLeader::default(),
            2,
        ));
        assert_ne!(replacement.bank_id(), leader_bank.bank_id());
        leader.store(Arc::new(LeaderState::new(
            Some(Arc::clone(&replacement)),
            0,
            None,
            Some((2, 5)),
        )));
        let replaced = status(&source);
        assert_eq!(replaced.prefix.slot, 2);
        assert_eq!(replaced.prefix.bank_id, u64::from(replacement.bank_id()));
        assert_ne!(replaced.prefix.bank_id, first.prefix.bank_id);

        // The root advances.
        bank1.freeze();
        let _removed = forks
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .set_root(1, None, None);
        assert_eq!(status(&source).root_slot, 1);
    }

    /// While the working bank's blockhash queue is write-locked (as a tick
    /// holds it across its sysvar store), a sample returns at once with
    /// nothing, so `mevStatus` neither waits nor publishes a stale value;
    /// once released, samples carry the actual hash and tick again,
    /// including after a further tick.
    #[test]
    fn busy_blockhash_skips_the_sample_and_recovers() {
        let genesis = create_genesis_config(1_000_000_000);
        let forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis.genesis_config));
        let bank0 = forks.read().unwrap_or_else(|e| e.into_inner()).root_bank();
        let bank1 = Bank::new_from_parent(Arc::clone(&bank0), SlotLeader::default(), 1);
        let bank1 = forks
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(bank1)
            .clone_without_scheduler();
        let banks = forks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .sharable_banks();
        let source = BankStatusSource::new(SharedLeaderState::new(0, None, None), banks);
        assert!(source.bank_status().is_some());

        let held = bank1.hold_blockhash_queue_for_test();
        assert_eq!(source.bank_status(), None, "a busy sample is skipped");
        drop(held);

        let recovered = status(&source);
        assert_eq!(recovered.prefix.bank_id, u64::from(bank1.bank_id()));
        assert_eq!(recovered.last_blockhash, bank1.last_blockhash().to_bytes());
        assert_eq!(recovered.tick_height, bank1.tick_height());
        bank1.register_unique_recent_blockhash_for_test();
        bank1.register_default_tick_for_test();
        let next = status(&source);
        assert_eq!(next.last_blockhash, bank1.last_blockhash().to_bytes());
        assert_ne!(next.last_blockhash, recovered.last_blockhash);
        assert_eq!(next.tick_height, bank1.tick_height());
    }
}
