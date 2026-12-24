//! Validator backend for `mevInject` (design sections 5.4, 6, 28.5, 30).
//!
//! Runs exclusively on the `mevInject` thread via [`mev_host::InjectSource`]:
//! - Never holds keys or signs for a module (design 28.5).
//! - Validates in the exact reject-code order of design 6.2:
//!   `1 BAD_ENCODING` (decoded here), `6 BAM_ACTIVE`, `7 NOT_LEADER`,
//!   `8 STALE_BANK`, `9 DUPLICATE_TX`, `10 SIG_VERIFY`, `11 SANITIZE`,
//!   `12 BLACKLISTED`, `13 ALREADY_PROCESSED`, `17 TRIGGER_NOT_COMMITTED`.
//! - Executes accepted requests as an ordered prefix, one transaction per call
//!   to [`Consumer::process_and_record_aged_transactions_no_handover`] with
//!   `drop_on_failure`, the shared [`BundleAccountLocker`], and PoH handover
//!   rescheduling disabled.

use {
    crate::{
        bam_dependencies::BamConnectionState,
        banking_stage::{
            committer::{CommitTransactionDetails, Committer},
            consumer::{Consumer, ExecutionFlags},
            scheduler_messages::MaxAge,
            transaction_scheduler::receive_and_buffer::{
                contains_blacklisted_account, translate_sanitized_to_runtime_view,
            },
        },
        bundle_stage::bundle_account_locker::BundleAccountLocker,
        mev::gate::InlineInjectOutcome,
    },
    agave_transaction_view::{
        resolved_transaction_view::ResolvedTransactionView,
        transaction_view::SanitizedTransactionView,
    },
    ahash::HashSet as AHashSet,
    arc_swap::ArcSwap,
    mev_api::wire::{GateDecisionKind, RequestStatus, TxStatus},
    mev_host::{
        DecodedInjectBatch, DecodedTxSummary, InjectExecuteArgs, InjectExecutionResult,
        InjectSource,
    },
    solana_perf::sigverify::verify_transaction_view_signatures,
    solana_poh::{poh_recorder::SharedLeaderState, transaction_recorder::TransactionRecorder},
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank::Bank, bank_forks::SharableBanks, prioritization_fee_cache::PrioritizationFeeCache,
        transaction_execution::TransactionStatusSender, vote_sender_types::ReplayVoteSender,
    },
    solana_runtime_transaction::{
        runtime_transaction::RuntimeTransaction, transaction_meta::TransactionMeta,
    },
    solana_signature::Signature,
    solana_svm_transaction::svm_message::{SVMMessage, SVMStaticMessage},
    solana_transaction_error::TransactionError,
    std::{
        sync::{
            Arc, Mutex, PoisonError,
            atomic::{AtomicU8, Ordering},
        },
        time::Duration,
    },
};

/// Leader-slot proximity window within which `mevInject` spins instead of
/// parking (design 6.2 step 1).
const SPIN_LOOKAHEAD_SLOTS: u64 = 2;

/// Dependencies needed to run the validator inject executor when `--mev-inject`
/// is enabled.
pub struct ValidatorInjectDeps {
    pub leader_state: SharedLeaderState,
    pub sharable_banks: SharableBanks,
    pub transaction_recorder: TransactionRecorder,
    pub transaction_status_sender: Option<TransactionStatusSender>,
    pub replay_vote_sender: ReplayVoteSender,
    pub prioritization_fee_cache: Option<Arc<PrioritizationFeeCache>>,
    pub log_messages_bytes_limit: Option<usize>,
    pub bundle_account_locker: BundleAccountLocker,
    pub bam_enabled: Arc<AtomicU8>,
    pub bam_url: Arc<ArcSwap<Option<crate::bam_discovery::BamUrl>>>,
    pub blacklisted_accounts: Arc<AHashSet<Pubkey>>,
}

struct DecodedViews(Vec<SanitizedTransactionView<Vec<u8>>>);

/// Validator-side [`InjectSource`] wired into `MevService::start_inject`.
pub struct ValidatorInjectSource {
    leader_state: SharedLeaderState,
    sharable_banks: SharableBanks,
    consumer: Mutex<Consumer>,
    bundle_account_locker: BundleAccountLocker,
    bam_enabled: Arc<AtomicU8>,
    bam_url: Arc<ArcSwap<Option<crate::bam_discovery::BamUrl>>>,
    blacklisted_accounts: Arc<AHashSet<Pubkey>>,
}

impl ValidatorInjectSource {
    pub fn new(deps: ValidatorInjectDeps) -> Self {
        let committer = Committer::new(
            deps.transaction_status_sender,
            deps.replay_vote_sender,
            deps.prioritization_fee_cache,
        );
        let consumer = Consumer::new(
            committer,
            deps.transaction_recorder,
            deps.log_messages_bytes_limit,
        );
        Self {
            leader_state: deps.leader_state,
            sharable_banks: deps.sharable_banks,
            consumer: Mutex::new(consumer),
            bundle_account_locker: deps.bundle_account_locker,
            bam_enabled: deps.bam_enabled,
            bam_url: deps.bam_url,
            blacklisted_accounts: deps.blacklisted_accounts,
        }
    }

    fn is_target_bank_active(&self, target_slot: u64, target_bank_id: u64) -> bool {
        let leader = self.leader_state.load();
        leader.working_bank().is_some_and(|bank| {
            bank.slot() == target_slot
                && u64::from(bank.bank_id()) == target_bank_id
                && !bank.is_complete()
                && !bank.is_frozen()
        })
    }
}

fn has_duplicate_message(views: &[SanitizedTransactionView<Vec<u8>>]) -> bool {
    for (i, left) in views.iter().enumerate() {
        for right in views.get(i.saturating_add(1)..).unwrap_or(&[]) {
            if left.message_data() == right.message_data() {
                return true;
            }
        }
    }
    false
}

impl InjectSource for ValidatorInjectSource {
    fn should_spin(&self) -> bool {
        let leader = self.leader_state.load();
        if leader.working_bank().is_some() {
            return true;
        }
        let current_slot = self.sharable_banks.working().slot();
        leader
            .next_leader_slot_range()
            .is_some_and(|(next_slot, range_end)| {
                next_slot <= current_slot.saturating_add(SPIN_LOOKAHEAD_SLOTS)
                    && current_slot <= range_end
            })
    }

    fn current_slot(&self) -> Option<u64> {
        let leader = self.leader_state.load();
        Some(
            leader
                .working_bank()
                .map_or_else(|| self.sharable_banks.working().slot(), |bank| bank.slot()),
        )
    }

    fn decode_txs(&self, txs: &[&[u8]]) -> Option<(DecodedInjectBatch, DecodedTxSummary)> {
        if txs.is_empty() {
            return None;
        }
        let mut views = Vec::with_capacity(txs.len());
        let mut num_signatures = 0u32;
        let mut decoded_bytes = 0u64;
        for tx_bytes in txs {
            let owned = tx_bytes.to_vec();
            let view = SanitizedTransactionView::try_new_sanitized(owned).ok()?;
            num_signatures = num_signatures.saturating_add(u32::from(view.num_signatures()));
            decoded_bytes =
                decoded_bytes.saturating_add(u64::try_from(tx_bytes.len()).unwrap_or(u64::MAX));
            views.push(view);
        }
        Some((
            Box::new(DecodedViews(views)),
            DecodedTxSummary {
                num_signatures,
                decoded_bytes,
            },
        ))
    }

    fn execute(
        &self,
        batch: DecodedInjectBatch,
        args: &InjectExecuteArgs<'_>,
    ) -> InjectExecutionResult {
        let Ok(decoded) = batch.downcast::<DecodedViews>() else {
            return InjectExecutionResult::rejected((0, 0), RequestStatus::BadEncoding);
        };
        let DecodedViews(views) = *decoded;

        // Check 6: BAM_ACTIVE (defense in depth: must be Disconnected and no BAM URL).
        let bam_state = BamConnectionState::from_u8(self.bam_enabled.load(Ordering::Acquire));
        if bam_state != BamConnectionState::Disconnected || self.bam_url.load().is_some() {
            return InjectExecutionResult::rejected((0, 0), RequestStatus::BamActive);
        }

        // Check 7: NOT_LEADER.
        let leader = self.leader_state.load();
        let Some(bank) = leader.working_bank().map(Arc::clone) else {
            return InjectExecutionResult::rejected((0, 0), RequestStatus::NotLeader);
        };

        // Check 8: STALE_BANK (target slot/bank_id mismatch or bank complete/frozen).
        let bank_slot = bank.slot();
        let bank_id = u64::from(bank.bank_id());
        if bank_slot != args.request.target_slot
            || bank_id != args.request.target_bank_id
            || bank.is_complete()
            || bank.is_frozen()
        {
            return InjectExecutionResult::rejected((0, 0), RequestStatus::StaleBank);
        }
        let bank_key = (bank_slot, bank_id);

        // Check 9: DUPLICATE_TX (same message twice in the request).
        if has_duplicate_message(&views) {
            return InjectExecutionResult::rejected(bank_key, RequestStatus::DuplicateTx);
        }

        // Check 10: SIG_VERIFY (mandatory ed25519 signature verification).
        for view in &views {
            if !verify_transaction_view_signatures(view) {
                return InjectExecutionResult::rejected(bank_key, RequestStatus::SigVerify);
            }
        }

        // Check 11: SANITIZE (ALT resolution against target bank, reserved keys,
        // lock limits, precompile check, max-age derivation).
        let transaction_account_lock_limits = bank.get_transaction_account_lock_limits();
        let enable_implicit_read_locks = !self
            .sharable_banks
            .root()
            .feature_set
            .snapshot()
            .loaderv3_programdata_size_floor;
        let mut resolved = Vec::with_capacity(views.len());
        let mut max_ages = Vec::with_capacity(views.len());
        for view in views {
            let Ok((tx, deactivation_slot)) = translate_sanitized_to_runtime_view(
                view,
                &bank,
                bank.vote_only_bank(),
                transaction_account_lock_limits,
                None,
                enable_implicit_read_locks,
            ) else {
                return InjectExecutionResult::rejected(bank_key, RequestStatus::Sanitize);
            };
            resolved.push(tx);
            max_ages.push(MaxAge {
                sanitized_epoch: bank.epoch(),
                alt_invalidation_slot: deactivation_slot,
            });
        }

        // Check 12: BLACKLISTED (same tip-program / filter_keys blacklist as consume_worker).
        for tx in &resolved {
            if contains_blacklisted_account(tx.account_keys().iter(), &self.blacklisted_accounts) {
                return InjectExecutionResult::rejected(bank_key, RequestStatus::Blacklisted);
            }
        }

        // Checks 13 (ALREADY_PROCESSED) and 17 (TRIGGER_NOT_COMMITTED) under one read lock.
        {
            let status_cache = bank
                .status_cache
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            for tx in &resolved {
                if status_cache
                    .get_status(tx.message_hash(), tx.recent_blockhash(), &bank.ancestors)
                    .is_some()
                {
                    return InjectExecutionResult::rejected(
                        bank_key,
                        RequestStatus::AlreadyProcessed,
                    );
                }
            }
            if args.request.require_trigger() {
                let trigger_sig = Signature::from(args.request.trigger_signature);
                if status_cache
                    .get_status_any_blockhash(trigger_sig, &bank.ancestors)
                    .is_none()
                {
                    return InjectExecutionResult::rejected(
                        bank_key,
                        RequestStatus::TriggerNotCommitted,
                    );
                }
            }
        }

        // Fast-path inline drain (WP7): when `require_trigger` is set and the
        // trigger is actively held in `MevGate`, hand off to the holding
        // banking worker so the injection executes inline at `idx + 1` before
        // releasing the market gate. Falls back seamlessly to async execution
        // if the trigger is not gated or the gate exited before popping.
        let (resolved, max_ages) = if args.request.require_trigger() {
            let trigger_sig = Signature::from(args.request.trigger_signature);
            match crate::mev::gate::global_gate().try_enqueue_inline(
                bank_slot,
                trigger_sig,
                bank_key,
                resolved,
                max_ages,
                args.account_in_use_retries,
                args.account_in_use_retry_delay_ns,
            ) {
                Ok(reply_rx) => match reply_rx.recv() {
                    Ok(InlineInjectOutcome::Executed(res)) => return res,
                    Ok(InlineInjectOutcome::Fallback { txs, max_ages }) => (txs, max_ages),
                    Err(_) => {
                        return InjectExecutionResult::rejected(bank_key, RequestStatus::StaleBank);
                    }
                },
                Err((resolved, max_ages)) => (resolved, max_ages),
            }
        } else {
            (resolved, max_ages)
        };

        // Steps 5–6: Execute as an ordered prefix, one tx per Consumer call,
        // with drop_on_failure, shared BundleAccountLocker, and handover
        // rescheduling disabled.
        let consumer = self.consumer.lock().unwrap_or_else(PoisonError::into_inner);
        execute_resolved_prefix(
            &consumer,
            &bank,
            bank_key,
            &resolved,
            &max_ages,
            Some(&self.bundle_account_locker),
            args.account_in_use_retries,
            args.account_in_use_retry_delay_ns,
            args.session_live,
            &|| self.is_target_bank_active(bank_slot, bank_id),
        )
    }

    fn on_gate_decision(&self, slot: u64, trigger_signature: [u8; 64], decision: GateDecisionKind) {
        crate::mev::gate::global_gate().on_gate_decision(slot, trigger_signature, decision.into());
    }
}

/// Ordered-prefix execution loop shared by async `mevInject` and WP7 inline
/// market-gate drain. Executes one transaction per call to
/// [`Consumer::process_and_record_aged_transactions_no_handover`] with
/// `drop_on_failure = true` and bounded `AccountInUse` retries.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_resolved_prefix(
    consumer: &Consumer,
    bank: &Bank,
    bank_key: (u64, u64),
    resolved: &[RuntimeTransaction<ResolvedTransactionView<Vec<u8>>>],
    max_ages: &[MaxAge],
    bundle_account_locker: Option<&BundleAccountLocker>,
    account_in_use_retries: u8,
    account_in_use_retry_delay_ns: u64,
    session_live: &dyn Fn() -> bool,
    bank_active: &dyn Fn() -> bool,
) -> InjectExecutionResult {
    let exec_start_ns = mev_host::monotonic_ns();
    let mut tx_status = [TxStatus::NotAttempted.to_wire(); 4];
    let mut retries = 0u8;
    let mut final_status = RequestStatus::Executed;
    let retry_delay = Duration::from_nanos(account_in_use_retry_delay_ns);
    let flags = ExecutionFlags {
        simulate: false,
        drop_on_failure: true,
        all_or_nothing: false,
    };

    'tx_loop: for (idx, (tx, max_age)) in resolved.iter().zip(max_ages.iter()).enumerate() {
        if !session_live() {
            final_status = RequestStatus::StaleGeneration;
            break;
        }
        if !bank_active() {
            final_status = RequestStatus::StaleBank;
            break;
        }

        for attempt in 0..=account_in_use_retries {
            if attempt > 0 {
                if !retry_delay.is_zero() {
                    std::thread::sleep(retry_delay);
                }
                if !session_live() {
                    if let Some(entry) = tx_status.get_mut(idx) {
                        *entry = TxStatus::NotIncluded.to_wire();
                    }
                    final_status = RequestStatus::StaleGeneration;
                    break 'tx_loop;
                }
                if !bank_active() {
                    if let Some(entry) = tx_status.get_mut(idx) {
                        *entry = TxStatus::NotIncluded.to_wire();
                    }
                    final_status = RequestStatus::StaleBank;
                    break 'tx_loop;
                }
            }

            let output = consumer.process_and_record_aged_transactions_no_handover(
                bank,
                std::slice::from_ref(tx),
                std::slice::from_ref(max_age),
                &flags,
                bundle_account_locker,
                false,
                None,
            );
            match output
                .execute_and_commit_transactions_output
                .commit_transactions_result
            {
                Err(_) => {
                    if let Some(entry) = tx_status.get_mut(idx) {
                        *entry = TxStatus::NotIncluded.to_wire();
                    }
                    final_status = RequestStatus::RecordFailed;
                    break 'tx_loop;
                }
                Ok(details) => match details.first() {
                    Some(CommitTransactionDetails::Committed { result: Ok(()), .. }) => {
                        if let Some(entry) = tx_status.get_mut(idx) {
                            *entry = TxStatus::CommittedOk.to_wire();
                        }
                        break;
                    }
                    Some(CommitTransactionDetails::Committed { result: Err(_), .. }) => {
                        if let Some(entry) = tx_status.get_mut(idx) {
                            *entry = TxStatus::CommittedFailed.to_wire();
                        }
                        final_status = RequestStatus::Executed;
                        break 'tx_loop;
                    }
                    Some(CommitTransactionDetails::NotCommitted(
                        TransactionError::AccountInUse,
                    )) => {
                        if attempt < account_in_use_retries {
                            retries = retries.saturating_add(1);
                            continue;
                        }
                        if let Some(entry) = tx_status.get_mut(idx) {
                            *entry = TxStatus::NotIncluded.to_wire();
                        }
                        final_status = RequestStatus::AccountInUse;
                        break 'tx_loop;
                    }
                    Some(CommitTransactionDetails::NotCommitted(
                        TransactionError::WouldExceedMaxBlockCostLimit
                        | TransactionError::WouldExceedMaxVoteCostLimit
                        | TransactionError::WouldExceedMaxAccountCostLimit
                        | TransactionError::WouldExceedAccountDataBlockLimit,
                    )) => {
                        if let Some(entry) = tx_status.get_mut(idx) {
                            *entry = TxStatus::NotIncluded.to_wire();
                        }
                        final_status = RequestStatus::CostLimit;
                        break 'tx_loop;
                    }
                    Some(CommitTransactionDetails::NotCommitted(
                        TransactionError::AlreadyProcessed,
                    )) => {
                        if let Some(entry) = tx_status.get_mut(idx) {
                            *entry = TxStatus::NotIncluded.to_wire();
                        }
                        final_status = RequestStatus::AlreadyProcessed;
                        break 'tx_loop;
                    }
                    Some(CommitTransactionDetails::NotCommitted(_)) | None => {
                        if let Some(entry) = tx_status.get_mut(idx) {
                            *entry = TxStatus::NotIncluded.to_wire();
                        }
                        final_status = RequestStatus::Executed;
                        break 'tx_loop;
                    }
                },
            }
        }
    }

    InjectExecutionResult {
        bank: bank_key,
        status: final_status,
        exec_start_ns,
        retries,
        tx_status,
    }
}
