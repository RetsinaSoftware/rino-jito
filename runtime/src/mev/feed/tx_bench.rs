//! Bench and test access to the `TX_COMMIT` tap (feature `mev-tx-bench`, and
//! the runtime's own tests; design 26.1, 26.5, section 4.5). Nothing here is
//! compiled into a normal build and nothing here changes what the tap does:
//! [`publish_commits_as_wired`] is the bank's own call
//! (`Bank::commit_transactions_with_transaction_refs_and_indexes`: the gate,
//! then `publish_commits`, which dispatches on the thread's publisher: the
//! windowed route of `feed::tx_commit` with service windows, the staged loop
//! on a stock host), and [`staged_oracle`] repeats, for one transaction that
//! is alone in its commit call, the decisions the staged loop takes and
//! encodes them with the same `Plan::encode` into private memory.
//!
//! The validator's windowed route lives in `feed::tx_commit` and is part of
//! every supported build; what is re-exported here from it are the archived
//! controls and verification aids ([`publish_commits_sampled`], mode 1 on
//! the stock budget; on the host's instrumented tap modes
//! [`publish_commits_sampled_as`] and [`publish_sampled_fixed_prefix`];
//! [`decision_visits`] for the decision's lookups by role) and
//! [`publish_commits_windowed`], the windowed call without the dispatch. A
//! call of more than [`MAX_PLANNED`] transactions takes the staged loop on
//! the same sampled tap, counted once as a plan fallback.
//!
//! Used by `benches/mev_tx_commit.rs`, the acceptance driver of `dev-bins`
//! and the runtime's differential tests.

#[cfg(test)]
pub use super::tx_commit::{ClosedForm, closed_form_differential};
pub use super::tx_commit::{
    CombinedFixed, DecisionVisits, MAX_PLANNED, PlanFacts, STREAM_DATA_FROM, decision_visits,
    publish_commits_sampled, publish_commits_sampled_as, publish_commits_windowed,
    publish_sampled_fixed_prefix,
};
use {
    super::{
        FLOOR_RECORD, Plan, RECORD_HEADER, body_layout, call_record_cap, error_fields, selects,
        shape, status,
    },
    crate::{account_saver::visit_stored_accounts, bank::BankId, mev::TransactionIndexes},
    agave_feature_set::FeatureSet,
    mev_api::wire::{FeedPrefix, TX_INDEX_UNKNOWN, TX_ORIGIN_MASK, TxCommit},
    solana_clock::Slot,
    solana_runtime_transaction::transaction_with_meta::TransactionWithMeta,
    solana_svm::transaction_processing_result::{
        TransactionProcessingResult, TransactionProcessingResultExtensions,
    },
};

/// The tap exactly as the bank calls it after a commit call's store: one
/// relaxed load and a branch, then `publish_commits`, the validator's route
/// (windowed on a publisher with service windows, staged otherwise).
#[inline]
pub fn publish_commits_as_wired<Tx: TransactionWithMeta>(
    slot: Slot,
    bank_id: BankId,
    feature_set: &FeatureSet,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    indexes: TransactionIndexes<'_>,
) {
    if super::enabled() {
        super::publish_commits(slot, bank_id, feature_set, txs, results, indexes);
    }
}

/// The gate, then the staged loop `publish_commits` takes on a stock host,
/// its dispatch bypassed: on any host, the staged route on an ordinary
/// `Tap` (charged as that host charges a generic tap). The oracle the
/// windowed route is compared with on one host.
#[inline]
pub fn publish_commits_staged<Tx: TransactionWithMeta>(
    slot: Slot,
    bank_id: BankId,
    feature_set: &FeatureSet,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    indexes: TransactionIndexes<'_>,
) {
    if super::enabled() {
        let _ = mev_host::with_publisher(|publisher| {
            super::publish_staged(publisher, slot, bank_id, feature_set, txs, results, indexes);
        });
    }
}

/// One stored account as the plan shapes it, in store order.
#[derive(Clone, Debug)]
pub struct WriteShape {
    pub pubkey: [u8; 32],
    pub owner: [u8; 32],
    pub lamports: u64,
    /// Real length of the account data.
    pub data_len: usize,
    /// Data bytes copied into the record.
    pub copied: usize,
    /// Bytes the copy occupies (padded to 8).
    pub cost: usize,
    pub acct_flags: u32,
    pub truncated: bool,
}

/// What `publish_commits` decides for one transaction that is the only one
/// of its commit call, and the record body it then encodes.
#[derive(Clone, Debug)]
pub struct StagedOracle {
    /// The transaction is a simple vote (never published).
    pub simple_vote: bool,
    /// The pinned filter is subscribed, not empty and selects it.
    pub selected: bool,
    pub filter_sub_version: u64,
    pub filter_full_write_set: bool,
    pub filter_max_account_bytes: u32,
    pub filter_owner_programs: usize,
    pub filter_accounts: usize,
    /// `Tap::max_body`: the largest body a pool ring carries.
    pub max_body: usize,
    /// `max_body` plus the record header.
    pub ring_record: usize,
    pub max_commit_call_bytes: usize,
    /// `call_record_cap(max_commit_call_bytes, 0)`.
    pub call_cap: usize,
    /// The body limit the plan was made under.
    pub plan_max_body: usize,
    pub floor: bool,
    /// Stored accounts of the transaction.
    pub stored_accounts: usize,
    /// Entries the record keeps.
    pub writes: u16,
    pub writes_truncated: bool,
    pub has_body: bool,
    /// Exact `TxBody` length, 0 without a body.
    pub body_len: usize,
    pub data_budget: usize,
    /// Padded data bytes the kept entries use.
    pub data_bytes: usize,
    /// `Plan::total`: the length offered to the ring and zero-filled.
    pub total: usize,
    pub truncated: bool,
    pub shapes: Vec<WriteShape>,
    /// What `Plan::encode` returned.
    pub encoded_len: usize,
    /// The encoded body into zeroed memory, `total` bytes, with
    /// `publish_ns` and `commit_seq` both 0.
    pub body: Vec<u8>,
    /// The same encode into memory pre-filled with `0xA5` produced the same
    /// bytes.
    pub dirty_scratch_identical: bool,
    /// The sampled decision's lookups by role under the same pinned filter
    /// ([`decision_visits`]). Diagnostics, computed outside any measurement.
    pub visits: DecisionVisits,
}

/// The staged encoding of `tx` as the only transaction of a commit call
/// with `indexes`, under the calling thread's publisher, session, filter
/// and limits. `None` when no session is attached, the thread's publisher
/// is in use, the transaction was not processed or `Plan::encode` refuses.
///
/// It pins a tap (one `taps` count and its time) and reads the thread's
/// origin: call it on the thread that publishes, outside any measurement.
/// It reserves no sequence and publishes nothing.
pub fn staged_oracle<Tx: TransactionWithMeta>(
    slot: Slot,
    bank_id: BankId,
    feature_set: &FeatureSet,
    tx: &Tx,
    result: &TransactionProcessingResult,
    indexes: TransactionIndexes<'_>,
) -> Option<StagedOracle> {
    let processed = result.processed_transaction()?;
    mev_host::with_publisher(|publisher| {
        let tap = publisher.tap()?;
        let filter = tap.filter();
        let simple_vote = tx.is_simple_vote_transaction();
        let selected = filter.is_subscribed()
            && !filter.is_empty()
            && !simple_vote
            && selects(filter, tx, processed);
        let (filter_owner_programs, filter_accounts) = filter.len();

        // As `publish_commits` with one matching transaction: nothing later.
        let max_body = tap.max_body();
        let ring_record = max_body.saturating_add(RECORD_HEADER);
        let max_commit_call_bytes =
            usize::try_from(tap.limits().max_commit_call_bytes).unwrap_or(usize::MAX);
        let call_cap = call_record_cap(max_commit_call_bytes, 0);
        let plan_max_body = call_cap.min(ring_record).saturating_sub(RECORD_HEADER);
        let plan = if call_cap <= FLOOR_RECORD {
            Plan::floor()
        } else {
            Plan::new(filter, tx, processed, plan_max_body)
        };

        let (err_code, err_ix, err_custom) = error_fields(status(processed));
        let fixed = TxCommit {
            prefix: FeedPrefix {
                publish_ns: 0,
                slot,
                bank_id: u64::from(bank_id),
                commit_seq: 0,
            },
            signature: *tx.signature().as_array(),
            fee: processed.fee_details().total_fee(),
            compute_units: processed.executed_units(),
            compute_unit_price: tx
                .transaction_configuration(feature_set)
                .map(|config| config.compute_unit_price_in_microlamports())
                .unwrap_or(0),
            tx_index: indexes
                .index(0, 0)
                .and_then(|index| u32::try_from(index).ok())
                .unwrap_or(TX_INDEX_UNKNOWN),
            err_code,
            err_ix,
            tx_flags: mev_host::origin() & TX_ORIGIN_MASK,
            err_custom,
            ..TxCommit::ZERO
        };

        let mut stored_accounts = 0usize;
        let mut shapes = Vec::new();
        let mut avail = plan.data_budget;
        let mut data_bytes = 0usize;
        visit_stored_accounts(tx, processed, |pubkey, account| {
            stored_accounts = stored_accounts.saturating_add(1);
            if shapes.len() >= usize::from(plan.writes) {
                return;
            }
            let shaped = shape(filter, pubkey, account, avail);
            avail = avail.saturating_sub(shaped.cost);
            data_bytes = data_bytes.saturating_add(shaped.cost);
            shapes.push(WriteShape {
                pubkey: shaped.fixed.pubkey,
                owner: shaped.fixed.owner,
                lamports: shaped.fixed.lamports,
                data_len: usize::try_from(shaped.fixed.data_len).unwrap_or(usize::MAX),
                copied: shaped.data.len(),
                cost: shaped.cost,
                acct_flags: shaped.fixed.acct_flags,
                truncated: shaped.truncated,
            });
        });

        let mut body = vec![0u8; plan.total];
        let encoded_len = plan.encode(filter, tx, processed, &fixed, &mut body)?;
        let mut dirty = vec![0xA5u8; plan.total];
        let dirty_len = plan.encode(filter, tx, processed, &fixed, &mut dirty);
        let dirty_scratch_identical = dirty_len == Some(encoded_len) && dirty == body;
        let visits = decision_visits(filter, tx, processed);

        Some(StagedOracle {
            simple_vote,
            selected,
            filter_sub_version: filter.sub_version(),
            filter_full_write_set: filter.full_write_set(),
            filter_max_account_bytes: filter.max_account_bytes(),
            filter_owner_programs,
            filter_accounts,
            max_body,
            ring_record,
            max_commit_call_bytes,
            call_cap,
            plan_max_body,
            floor: plan.floor,
            stored_accounts,
            writes: plan.writes,
            writes_truncated: plan.writes_truncated,
            has_body: plan.body.is_some(),
            body_len: if plan.body.is_some() {
                body_layout(tx).map_or(0, |(_, len)| len)
            } else {
                0
            },
            data_budget: plan.data_budget,
            data_bytes,
            total: plan.total,
            truncated: plan.truncated,
            shapes,
            encoded_len,
            body,
            dirty_scratch_identical,
            visits,
        })
    })
    .flatten()
}

/// One transaction's staged encode without the publisher (the encode-only
/// control): the plan and fixed fields `publish_commits` computes before it
/// offers a record, borrowed from a pinned tap.
pub struct StagedEncode<'a, Tx> {
    plan: Plan,
    plan_max_body: usize,
    filter: &'a mev_host::Filter,
    tx: &'a Tx,
    processed: &'a solana_svm::transaction_processing_result::ProcessedTransaction,
    fixed: TxCommit,
}

impl<Tx: TransactionWithMeta> StagedEncode<'_, Tx> {
    /// `Plan::total`: the body length offered, zero-filled and encoded.
    pub fn total(&self) -> usize {
        self.plan.total
    }

    #[inline(always)]
    fn fixed(&self, publish_ns: u64, commit_seq: u64) -> TxCommit {
        TxCommit {
            prefix: FeedPrefix {
                publish_ns,
                commit_seq,
                ..self.fixed.prefix
            },
            ..self.fixed
        }
    }

    /// The body of `publish_commits`' fill closure: the prefix of this
    /// record, then `Plan::encode` into `out`.
    #[inline]
    pub fn encode(&self, publish_ns: u64, commit_seq: u64, out: &mut [u8]) -> Option<usize> {
        let fixed = self.fixed(publish_ns, commit_seq);
        self.plan
            .encode(self.filter, self.tx, self.processed, &fixed, out)
    }

    /// `Plan::new` (or the floor) as the caller makes it, then
    /// [`StagedEncode::encode`] with that plan.
    #[inline]
    pub fn plan_and_encode(
        &self,
        publish_ns: u64,
        commit_seq: u64,
        out: &mut [u8],
    ) -> Option<usize> {
        let plan = if self.plan.floor {
            Plan::floor()
        } else {
            Plan::new(self.filter, self.tx, self.processed, self.plan_max_body)
        };
        let fixed = self.fixed(publish_ns, commit_seq);
        plan.encode(self.filter, self.tx, self.processed, &fixed, out)
    }
}

/// Runs `f` with the staged encode of `tx` (alone in its commit call, as
/// [`staged_oracle`]) while this thread's tap stays pinned. Publishes
/// nothing and reserves no sequence; the whole of `f` is counted as one tap.
/// `None` as [`staged_oracle`].
pub fn with_staged_encode<Tx: TransactionWithMeta, R>(
    slot: Slot,
    bank_id: BankId,
    feature_set: &FeatureSet,
    tx: &Tx,
    result: &TransactionProcessingResult,
    indexes: TransactionIndexes<'_>,
    f: impl FnOnce(&StagedEncode<'_, Tx>) -> R,
) -> Option<R> {
    let processed = result.processed_transaction()?;
    mev_host::with_publisher(|publisher| {
        let tap = publisher.tap()?;
        let filter = tap.filter();
        let ring_record = tap.max_body().saturating_add(RECORD_HEADER);
        let call_left = usize::try_from(tap.limits().max_commit_call_bytes).unwrap_or(usize::MAX);
        let call_cap = call_record_cap(call_left, 0);
        let plan_max_body = call_cap.min(ring_record).saturating_sub(RECORD_HEADER);
        let plan = if call_cap <= FLOOR_RECORD {
            Plan::floor()
        } else {
            Plan::new(filter, tx, processed, plan_max_body)
        };
        let (err_code, err_ix, err_custom) = error_fields(status(processed));
        let fixed = TxCommit {
            prefix: FeedPrefix {
                publish_ns: 0,
                slot,
                bank_id: u64::from(bank_id),
                commit_seq: 0,
            },
            signature: *tx.signature().as_array(),
            fee: processed.fee_details().total_fee(),
            compute_units: processed.executed_units(),
            compute_unit_price: tx
                .transaction_configuration(feature_set)
                .map(|config| config.compute_unit_price_in_microlamports())
                .unwrap_or(0),
            tx_index: indexes
                .index(0, 0)
                .and_then(|index| u32::try_from(index).ok())
                .unwrap_or(TX_INDEX_UNKNOWN),
            err_code,
            err_ix,
            tx_flags: mev_host::origin() & TX_ORIGIN_MASK,
            err_custom,
            ..TxCommit::ZERO
        };
        Some(f(&StagedEncode {
            plan,
            plan_max_body,
            filter,
            tx,
            processed,
            fixed,
        }))
    })
    .flatten()
}
