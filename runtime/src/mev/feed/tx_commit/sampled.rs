//! The sampled `TX_COMMIT` route of design 26.5: one commit call on the
//! host's sampled `TxTap` (`Publisher::sampled_tx_tap`), with the call's
//! decision made before any per-transaction plan work, and the plan and
//! grouped encoding of [`super`]. Its windowed mode ([`publish_windowed`])
//! is what the validator's `publish_commits` takes on a publisher that
//! charges service windows; the other modes (the archived mode 1 control
//! and the host's instrumented modes) are reached only from tests and the
//! `mev-tx-bench` feature.
//!
//! # A call of at most [`MAX_PLANNED`] transactions
//!
//! 1. **Decision** under the one pinned filter, per processed non-vote
//!    transaction ([`decides`]): a message key (static or loaded) that is a
//!    subscribed owner program or account, one probe sequence per key
//!    through the filter's membership union where it has one
//!    (`Filter::matches_message_key`); otherwise the stored accounts'
//!    owners, each distinct one looked up once, in the owner set only, and
//!    not at all if it is a message key (already known to be neither a
//!    subscribed owner nor a subscribed account). An owner subscribed only
//!    as an account selects nothing. Nothing else is read: no stored key, no
//!    lamports, no data. The call keeps only its match bitmap (one bit per
//!    input position) and the committed ordinal of each position, on the
//!    stack (32 + 512 bytes, fixed whatever the call), and the count of
//!    unselected transactions. `filtered` is what the staged loop counts:
//!    nothing for an unsubscribed or empty filter, nothing for a vote, an
//!    unprocessed transaction or a position beyond the shorter of the two
//!    slices.
//! 2. `TxTap::decide`: the decision stamp (a sampled call or a hit), then
//!    `filtered`, then, on a hit, one `reserve_seq` for the bitmap's set
//!    bits. A call nothing selects ends here.
//! 3. Emission over the set positions, ascending: the call cap from what
//!    the earlier records were actually charged and what the call keeps
//!    back for the later matches (`Reserve`, design 35: their lists of
//!    writes when these fit the cap, else a floor record each); a floor
//!    record when the cap is exhausted; otherwise the transaction's
//!    [`Demand`], walked now ([`demand_of`]), and the closed-form plan
//!    ([`plan_of`]), then the record through `TxTap::publish`, grouped by
//!    placement policy 1. A floor record walks no demand.
//! 4. The counters, summed and added once each; the tap's drop charges
//!    the call (the weighted prefix if sampled, the suffix of every hit,
//!    its early exits included).
//!
//! # A larger call
//!
//! The same sampled tap and the same decision predicate: a first pass
//! counts matches and unselected transactions (a call nothing selects
//! makes no second pass), `TxTap::decide_oversized` stamps, counts
//! `filtered` and the plan fallback once (an unsubscribed or empty filter
//! included) and reserves; then the staged loop of `publish_commits`,
//! record for record (`Plan::new`, `Plan::encode` into the cleared private
//! buffer, `TxTap::publish_staged_cleared`), its call cap from what was
//! actually charged, its offsets those of the reserved block whatever an
//! earlier offer's outcome.

use {
    super::{
        super::{RECORD_HEADER, Reserve, list_record, padded},
        *,
    },
    crate::bank::BankId,
    mev_api::wire::{TX_ORIGIN_MASK, record_len},
    mev_host::{Publisher, TxTap},
    solana_clock::Slot,
    solana_svm::transaction_processing_result::{
        TransactionProcessingResult, TransactionProcessingResultExtensions,
    },
};

/// The lookups of one decision, by role, for diagnostics
/// (`decision_visits`); the validator's route counts nothing ([`NoVisits`]
/// compiles to nothing).
trait Visits {
    /// A message key looked up (one union probe sequence, or the owner and
    /// then the account set).
    fn message_key(&mut self);
    /// A stored account's owner looked up in the owner set.
    fn owner_lookup(&mut self, owner: &[u8; 32]);
    /// An owner passed over because it is the previous stored account's.
    fn adjacent_skip(&mut self);
}

/// The validator's [`Visits`]: nothing.
struct NoVisits;

impl Visits for NoVisits {
    #[inline(always)]
    fn message_key(&mut self) {}
    #[inline(always)]
    fn owner_lookup(&mut self, _: &[u8; 32]) {}
    #[inline(always)]
    fn adjacent_skip(&mut self) {}
}

/// The lookups [`decides`] made for one transaction, by role
/// ([`decision_visits`]).
#[cfg(any(test, feature = "mev-tx-bench"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecisionVisits {
    pub selected: bool,
    /// Message keys looked up (through the union where the filter has one,
    /// otherwise in the owner and then the account set).
    pub message_keys: u64,
    /// Stored accounts' owners looked up in the owner set.
    pub owner_lookups: u64,
    /// Of those, owners equal to one of the transaction's message keys, all
    /// of which had already been found absent: lookups whose answer was
    /// known. The decision makes none.
    pub owner_lookups_of_message_keys: u64,
    /// Of those, owners already looked up for this transaction. The
    /// decision makes none.
    pub repeated_owner_lookups: u64,
    /// Owners passed over as equal to the previous stored account's owner.
    pub adjacent_skips: u64,
}

/// [`DecisionVisits`] with the transaction's message keys and the owners
/// looked up so far, to classify owner lookups independently of what
/// [`decides`] remembers. Diagnostics only: it allocates.
#[cfg(any(test, feature = "mev-tx-bench"))]
struct Counting {
    keys: Vec<[u8; 32]>,
    owners: Vec<[u8; 32]>,
    visits: DecisionVisits,
}

#[cfg(any(test, feature = "mev-tx-bench"))]
impl Visits for Counting {
    fn message_key(&mut self) {
        self.visits.message_keys = self.visits.message_keys.saturating_add(1);
    }

    fn owner_lookup(&mut self, owner: &[u8; 32]) {
        self.visits.owner_lookups = self.visits.owner_lookups.saturating_add(1);
        if self.keys.contains(owner) {
            self.visits.owner_lookups_of_message_keys =
                self.visits.owner_lookups_of_message_keys.saturating_add(1);
        }
        if self.owners.contains(owner) {
            self.visits.repeated_owner_lookups =
                self.visits.repeated_owner_lookups.saturating_add(1);
        } else {
            self.owners.push(*owner);
        }
    }

    fn adjacent_skip(&mut self) {
        self.visits.adjacent_skips = self.visits.adjacent_skips.saturating_add(1);
    }
}

/// Most message keys of a transaction whose owners are decided inline, by
/// comparing each with the message keys. Not a measured threshold.
const SMALL_KEYS: usize = 16;

/// Message keys, and stored owners, [`owner_decides_large`] can sort: an
/// account index is one byte, so a transaction has no more of either.
const LARGE_KEYS: usize = 256;

/// Fills the unused part of the key scratch; never compared.
const NO_KEY: &[u8; 32] = &[0; 32];

/// Whether `filter` selects a processed non-vote transaction: the answer
/// of `selects`, as a decision only (see the [module docs](self)). Nothing
/// is carried from one transaction to the next.
///
/// Every distinct key is looked up at most once. The message keys, static
/// and loaded, are distinct: the runtime refuses a transaction that repeats
/// one before it is processed. Once all of them are found absent, an owner
/// that is one of them is no subscribed owner either.
#[inline(always)]
fn decides<Tx: SVMMessage, V: Visits>(
    filter: &Filter,
    tx: &Tx,
    processed: &ProcessedTransaction,
    visits: &mut V,
) -> bool {
    let keys = tx.account_keys();
    if keys.iter().any(|key| {
        visits.message_key();
        filter.matches_message_key(key.as_array())
    }) {
        return true;
    }
    if keys.len() > SMALL_KEYS {
        return owner_decides_large(filter, tx, processed, visits);
    }
    let mut owner = false;
    let mut previous: Option<&[u8; 32]> = None;
    // The owners looked up so far. The stored accounts are among the
    // message's, so they fit; one that did not could be looked up again.
    let mut resolved = [NO_KEY; SMALL_KEYS];
    let mut num_resolved = 0usize;
    visit_stored_accounts(tx, processed, |_, account| {
        if owner {
            return;
        }
        let current = account.owner().as_array();
        if previous == Some(current) {
            visits.adjacent_skip();
            return;
        }
        previous = Some(current);
        if resolved
            .iter()
            .take(num_resolved)
            .any(|known| *known == current)
            || keys.iter().any(|key| key.as_array() == current)
        {
            return;
        }
        if let Some(entry) = resolved.get_mut(num_resolved) {
            *entry = current;
            num_resolved = num_resolved.saturating_add(1);
        }
        visits.owner_lookup(current);
        owner = filter.is_owner_program(current);
    });
    owner
}

/// The stored owners' part of [`decides`] for a transaction of more than
/// [`SMALL_KEYS`] message keys, all of them already found absent: the same
/// answer, by sorting references to the message keys and to the owners, so
/// that no owner walks the message keys. The owners are looked up in key
/// order. Out of line, so that its 4 KiB of scratch is in no other frame.
///
/// Inputs beyond [`LARGE_KEYS`], which no real transaction has, cost lookups
/// and never an answer: an owner that does not fit is looked up at once, and
/// so is, in its turn, one equal to a message key that does not fit.
#[cold]
#[inline(never)]
fn owner_decides_large<Tx: SVMMessage, V: Visits>(
    filter: &Filter,
    tx: &Tx,
    processed: &ProcessedTransaction,
    visits: &mut V,
) -> bool {
    let mut owners = [NO_KEY; LARGE_KEYS];
    let mut num_owners = 0usize;
    let mut previous: Option<&[u8; 32]> = None;
    let mut selected = false;
    visit_stored_accounts(tx, processed, |_, account| {
        if selected {
            return;
        }
        let current = account.owner().as_array();
        if previous == Some(current) {
            visits.adjacent_skip();
            return;
        }
        previous = Some(current);
        if let Some(entry) = owners.get_mut(num_owners) {
            *entry = current;
            num_owners = num_owners.saturating_add(1);
        } else {
            visits.owner_lookup(current);
            selected = filter.is_owner_program(current);
        }
    });
    if selected {
        return true;
    }
    let mut keys = [NO_KEY; LARGE_KEYS];
    let mut num_keys = 0usize;
    for (entry, key) in keys.iter_mut().zip(tx.account_keys().iter()) {
        *entry = key.as_array();
        num_keys = num_keys.saturating_add(1);
    }
    let owners = owners.get_mut(..num_owners).unwrap_or_default();
    let keys = keys.get_mut(..num_keys).unwrap_or_default();
    owners.sort_unstable();
    keys.sort_unstable();
    let mut previous: Option<&[u8; 32]> = None;
    owners.iter().any(|&owner| {
        if previous == Some(owner) {
            return false;
        }
        previous = Some(owner);
        if keys.binary_search(&owner).is_ok() {
            return false;
        }
        visits.owner_lookup(owner);
        filter.is_owner_program(owner)
    })
}

/// The decision of one processed non-vote transaction under `filter`, with
/// the lookups it made by role. Diagnostics and tests only, never timed:
/// it allocates.
#[cfg(any(test, feature = "mev-tx-bench"))]
pub fn decision_visits<Tx: SVMMessage>(
    filter: &Filter,
    tx: &Tx,
    processed: &ProcessedTransaction,
) -> DecisionVisits {
    let mut counting = Counting {
        keys: tx
            .account_keys()
            .iter()
            .map(|key| *key.as_array())
            .collect(),
        owners: Vec::new(),
        visits: DecisionVisits::default(),
    };
    let selected = decides(filter, tx, processed, &mut counting);
    DecisionVisits {
        selected,
        ..counting.visits
    }
}

/// The [`Demand`] of a selected transaction: one walk over its stored
/// accounts, after the decision.
#[inline(always)]
pub(super) fn demand_of<Tx: SVMMessage>(
    filter: &Filter,
    scope: Scope,
    tx: &Tx,
    processed: &ProcessedTransaction,
) -> Demand {
    let mut demand = Demand {
        entries: 0,
        wants: [0; WANT_WORDS],
        demand: 0,
        intrinsic: false,
    };
    visit_stored_accounts(tx, processed, |pubkey, account| {
        let index = demand.entries;
        demand.entries = demand.entries.saturating_add(1);
        // `Filter::wants_data`.
        if !(scope.full_write_set
            || filter.is_owner_program(account.owner().as_array())
            || filter.is_account(pubkey.as_array()))
        {
            return;
        }
        if let Some(word) = usize::try_from(index / 64)
            .ok()
            .and_then(|word| demand.wants.get_mut(word))
        {
            *word |= 1u64.wrapping_shl(index % 64);
        }
        let data = account.data();
        if account.lamports() == 0 {
            demand.intrinsic |= !data.is_empty();
        } else {
            let want = data.len().min(scope.limit);
            demand.intrinsic |= want < data.len();
            demand.demand = demand
                .demand
                .saturating_add(padded(want).unwrap_or(usize::MAX));
        }
    });
    demand
}

/// The list records of the matches at `positions` of a planned call,
/// summed; saturating. Walked only when the call's cap is tight
/// (`Reserve`).
#[cold]
#[inline(never)]
fn planned_lists<Tx: SVMMessage>(
    positions: impl Iterator<Item = usize>,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
) -> usize {
    let mut lists = 0usize;
    for position in positions {
        if let (Some(tx), Some(result)) = (txs.get(position), results.get(position))
            && let Some(processed) = result.processed_transaction()
        {
            lists = lists.saturating_add(list_record(tx, processed));
        }
    }
    lists
}

/// The list records of the first `matches` transactions of an oversized
/// call that `filter` selects ([`decides`]), summed; saturating. Walked
/// only when the call's cap is tight (`Reserve`).
#[cold]
#[inline(never)]
fn oversized_lists<Tx: TransactionWithMeta>(
    filter: &Filter,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    matches: u64,
) -> usize {
    let mut found = 0u64;
    let mut lists = 0usize;
    for (tx, result) in txs.iter().zip(results) {
        if found >= matches {
            break;
        }
        let Some(processed) = result.processed_transaction() else {
            continue;
        };
        if tx.is_simple_vote_transaction() || !decides(filter, tx, processed, &mut NoVisits) {
            continue;
        }
        found = found.saturating_add(1);
        lists = lists.saturating_add(list_record(tx, processed));
    }
    lists
}

/// One commit call of at most [`MAX_PLANNED`] transactions on `tap`.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn publish_planned<Tx, K, const MODE: u8>(
    tap: &mut TxTap<'_, MODE>,
    stamp: &mut K,
    slot: Slot,
    bank_id: BankId,
    feature_set: &FeatureSet,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    indexes: TransactionIndexes<'_>,
) where
    Tx: TransactionWithMeta,
    K: Stamp,
{
    // Until the decision: the match bitmap and, by input position, the
    // committed ordinal of each selected transaction. Fixed size.
    let mut matched = [0u64; POSITION_WORDS];
    let mut ordinals = [0u16; MAX_PLANNED];
    let mut filtered = 0u64;
    {
        let filter = tap.filter();
        if filter.is_subscribed() && !filter.is_empty() {
            let mut committed = 0u16;
            for (position, (tx, result)) in txs.iter().zip(results).enumerate() {
                let Some(processed) = result.processed_transaction() else {
                    continue;
                };
                let ordinal = committed;
                committed = committed.saturating_add(1);
                if tx.is_simple_vote_transaction() {
                    continue;
                }
                if !decides(filter, tx, processed, &mut NoVisits) {
                    filtered = filtered.saturating_add(1);
                } else if mark(&mut matched, position)
                    && let Some(entry) = ordinals.get_mut(position)
                {
                    *entry = ordinal;
                }
            }
        }
    }
    let matching = matched.iter().fold(0u64, |count, word| {
        count.saturating_add(u64::from(word.count_ones()))
    });
    let Some(first_seq) = tap.decide(matching, filtered) else {
        return;
    };
    let scope = Scope::of(tap.filter());
    let ring_record = tap.max_body().saturating_add(RECORD_HEADER);
    let mut call_left = usize::try_from(tap.limits().max_commit_call_bytes).unwrap_or(usize::MAX);
    let origin = mev_host::origin() & TX_ORIGIN_MASK;
    let mut reserve = Reserve::of(call_left, matching, || {
        planned_lists(Positions::of(matched), txs, results)
    });
    let (mut call_bytes, mut truncated, mut floors) = (0u64, 0u64, 0u64);
    for (offset, position) in (0u64..).zip(Positions::of(matched)) {
        let (Some(tx), Some(result)) = (txs.get(position), results.get(position)) else {
            continue;
        };
        let Some(processed) = result.processed_transaction() else {
            continue;
        };
        let committed = ordinals.get(position).copied().unwrap_or(0);
        let commit_seq = first_seq.saturating_add(offset);
        let later = matching.saturating_sub(offset.saturating_add(1));
        let call_cap = reserve.cap(call_left, later, || list_record(tx, processed));
        // The demand is walked for a selected transaction only, after the
        // decision; a floor record does not use it.
        let (plan, wants) = if let Some(max_body) = reserve.body(call_cap, ring_record) {
            let demand = demand_of(tap.filter(), scope, tx, processed);
            let mut plan = plan_of(&demand, tx, max_body);
            // Cut for room under the constant bound (an unrepresentable
            // body counts, to keep the test short): the later lists exactly.
            if reserve.is_loose(call_cap, ring_record)
                && (plan.writes_truncated
                    || plan.body.is_none()
                    || demand.demand > plan.data_budget)
            {
                let rest = Positions::of(matched).filter(|later| *later > position);
                let lists = planned_lists(rest, txs, results);
                let list = list_record(tx, processed);
                let call_cap = reserve.tighten(call_left, later, list, lists);
                plan = match reserve.body(call_cap, ring_record) {
                    Some(max_body) => plan_of(&demand, tx, max_body),
                    None => Plan::floor(),
                };
            }
            (plan, demand.wants)
        } else {
            (Plan::floor(), [0u64; WANT_WORDS])
        };
        let fixed = fixed_fields(
            tx,
            processed,
            feature_set,
            indexes,
            position,
            usize::from(committed),
            origin,
        );
        let mut encoded = 0usize;
        let outcome = tap.publish(plan.total, |filter, scratch, reservation, now_ns| {
            let (publish_ns, commit_seq) = stamp.prefix(now_ns, commit_seq);
            let prefix = FeedPrefix {
                publish_ns,
                slot,
                bank_id: u64::from(bank_id),
                commit_seq,
            };
            let frozen = Frozen {
                filter,
                wants: &wants,
                limit: scope.limit,
            };
            encoded = encode_record(
                reservation,
                scratch,
                &prefix,
                &fixed,
                &plan,
                tx,
                processed,
                &frozen,
            )?;
            Ok(())
        });
        // Counted nowhere, and the number is taken (`Tap::reserve_seq`).
        debug_assert_ne!(outcome, Publish::TooLarge, "commit_seq {commit_seq}");
        stamp.observe(&plan, outcome, encoded);
        // Full, no ring, stale or cancelled: nothing was written and
        // nothing is charged.
        if !matches!(outcome, Publish::Published { .. }) {
            continue;
        }
        let charged = record_len(encoded)
            .and_then(|len| usize::try_from(len).ok())
            .unwrap_or(usize::MAX);
        call_left = call_left.saturating_sub(charged);
        call_bytes = call_bytes.saturating_add(u64::try_from(charged).unwrap_or(u64::MAX));
        truncated = truncated.saturating_add(u64::from(plan.truncated));
        floors = floors.saturating_add(u64::from(plan.floor));
    }
    tap.note_call_bytes(call_bytes);
    tap.note_truncated(truncated);
    tap.note_floor_summaries(floors);
}

/// One commit call of more than [`MAX_PLANNED`] transactions on `tap`:
/// the staged loop of `publish_commits` after a sampled decision (see the
/// [module docs](self)).
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn publish_oversized<Tx, K, const MODE: u8>(
    tap: &mut TxTap<'_, MODE>,
    stamp: &mut K,
    slot: Slot,
    bank_id: BankId,
    feature_set: &FeatureSet,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    indexes: TransactionIndexes<'_>,
) where
    Tx: TransactionWithMeta,
    K: Stamp,
{
    let (mut matching, mut filtered) = (0u64, 0u64);
    {
        let filter = tap.filter();
        if filter.is_subscribed() && !filter.is_empty() {
            for (tx, result) in txs.iter().zip(results) {
                let Some(processed) = result.processed_transaction() else {
                    continue;
                };
                if tx.is_simple_vote_transaction() {
                    continue;
                }
                if decides(filter, tx, processed, &mut NoVisits) {
                    matching = matching.saturating_add(1);
                } else {
                    filtered = filtered.saturating_add(1);
                }
            }
        }
    }
    let Some(first_seq) = tap.decide_oversized(matching, filtered) else {
        return;
    };
    let ring_record = tap.max_body().saturating_add(RECORD_HEADER);
    let mut call_left = usize::try_from(tap.limits().max_commit_call_bytes).unwrap_or(usize::MAX);
    let origin = mev_host::origin() & TX_ORIGIN_MASK;
    let mut reserve = Reserve::of(call_left, matching, || {
        oversized_lists(tap.filter(), txs, results, matching)
    });
    let (mut call_bytes, mut truncated, mut floors) = (0u64, 0u64, 0u64);
    let mut offset = 0u64;
    let mut committed_before = 0usize;
    for (position, (tx, result)) in txs.iter().zip(results).enumerate() {
        let Some(processed) = result.processed_transaction() else {
            continue;
        };
        let committed = committed_before;
        committed_before = committed_before.saturating_add(1);
        if offset >= matching {
            break;
        }
        if tx.is_simple_vote_transaction() || !decides(tap.filter(), tx, processed, &mut NoVisits) {
            continue;
        }
        let commit_seq = first_seq.saturating_add(offset);
        offset = offset.saturating_add(1);
        let later = matching.saturating_sub(offset);
        let call_cap = reserve.cap(call_left, later, || list_record(tx, processed));
        let mut plan = match reserve.body(call_cap, ring_record) {
            Some(max_body) => Plan::new(tap.filter(), tx, processed, max_body),
            None => Plan::floor(),
        };
        // Cut under the constant bound: the later lists exactly.
        if reserve.is_loose(call_cap, ring_record) && plan.truncated {
            let rest = txs.get(position.saturating_add(1)..).unwrap_or_default();
            let rest_results = results
                .get(position.saturating_add(1)..)
                .unwrap_or_default();
            let lists = oversized_lists(tap.filter(), rest, rest_results, later);
            let list = list_record(tx, processed);
            let call_cap = reserve.tighten(call_left, later, list, lists);
            plan = match reserve.body(call_cap, ring_record) {
                Some(max_body) => Plan::new(tap.filter(), tx, processed, max_body),
                None => Plan::floor(),
            };
        }
        let fixed = fixed_fields(
            tx,
            processed,
            feature_set,
            indexes,
            position,
            committed,
            origin,
        );
        let mut encoded = 0usize;
        let outcome = tap.publish_staged_cleared(plan.total, |filter, out, now_ns| {
            let (publish_ns, commit_seq) = stamp.prefix(now_ns, commit_seq);
            let fixed = TxCommit {
                prefix: FeedPrefix {
                    publish_ns,
                    slot,
                    bank_id: u64::from(bank_id),
                    commit_seq,
                },
                ..fixed
            };
            let len = plan.encode(filter, tx, processed, &fixed, out)?;
            encoded = len;
            Some(len)
        });
        // Counted nowhere, and the number is taken (`Tap::reserve_seq`).
        debug_assert_ne!(outcome, Publish::TooLarge, "commit_seq {commit_seq}");
        stamp.observe(&plan, outcome, encoded);
        if !matches!(outcome, Publish::Published { .. }) {
            continue;
        }
        let charged = record_len(encoded)
            .and_then(|len| usize::try_from(len).ok())
            .unwrap_or(usize::MAX);
        call_left = call_left.saturating_sub(charged);
        call_bytes = call_bytes.saturating_add(u64::try_from(charged).unwrap_or(u64::MAX));
        truncated = truncated.saturating_add(u64::from(plan.truncated));
        floors = floors.saturating_add(u64::from(plan.floor));
    }
    tap.note_call_bytes(call_bytes);
    tap.note_truncated(truncated);
    tap.note_floor_summaries(floors);
}

/// One commit call on `publisher`'s sampled tap of `MODE`: the planned
/// call, or the oversized one beyond [`MAX_PLANNED`] transactions. Nothing
/// when the tap does not attach.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn publish_on<Tx, K, const MODE: u8>(
    publisher: &mut Publisher,
    stamp: &mut K,
    slot: Slot,
    bank_id: BankId,
    feature_set: &FeatureSet,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    indexes: TransactionIndexes<'_>,
) where
    Tx: TransactionWithMeta,
    K: Stamp,
{
    let Some(mut tap) = publisher.sampled_tx_tap::<MODE>() else {
        return;
    };
    if txs.len() > MAX_PLANNED {
        publish_oversized::<Tx, K, MODE>(
            &mut tap,
            stamp,
            slot,
            bank_id,
            feature_set,
            txs,
            results,
            indexes,
        );
    } else {
        publish_planned::<Tx, K, MODE>(
            &mut tap,
            stamp,
            slot,
            bank_id,
            feature_set,
            txs,
            results,
            indexes,
        );
    }
}

/// The validator's `TX_COMMIT` call on a publisher that charges service
/// windows (`publish_commits` dispatches here on
/// `Publisher::has_service_windows`): the windowed tap
/// (`Publisher::TX_TAP_WINDOWED`), the decision of [`decides`], the
/// closed-form plan and placement policy 1, charged under the
/// service-defined epochs (the first 64 attached calls of each epoch timed
/// exactly, then one fresh draw per epoch-relative block of 64 at weight
/// 64; a selected suffix always exactly). More than [`MAX_PLANNED`]
/// transactions take the staged loop on the same tap, counted once in
/// `tx_commit_plan_fallback_calls_total`.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
pub(in super::super) fn publish_windowed<Tx: TransactionWithMeta>(
    publisher: &mut Publisher,
    slot: Slot,
    bank_id: BankId,
    feature_set: &FeatureSet,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    indexes: TransactionIndexes<'_>,
) {
    // The dispatch asked the publisher: the tap's refusal of a stock host
    // is never reached from here.
    debug_assert!(publisher.has_service_windows());
    publish_on::<Tx, Live, { Publisher::TX_TAP_WINDOWED }>(
        publisher,
        &mut Live,
        slot,
        bank_id,
        feature_set,
        txs,
        results,
        indexes,
    );
}

/// One attached commit call on this thread's sampled tap of `MODE`.
#[cfg(any(test, feature = "mev-tx-bench"))]
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn publish_call<Tx, K, const MODE: u8>(
    stamp: &mut K,
    slot: Slot,
    bank_id: BankId,
    feature_set: &FeatureSet,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    indexes: TransactionIndexes<'_>,
) where
    Tx: TransactionWithMeta,
    K: Stamp,
{
    let _ = mev_host::with_publisher(|publisher| {
        publish_on::<Tx, K, MODE>(
            publisher,
            stamp,
            slot,
            bank_id,
            feature_set,
            txs,
            results,
            indexes,
        );
    });
}

/// The gate, then the sampled call (mode 1, the monotonic clock, the stock
/// per-thread budget): the archived control of the benches, never a
/// validator route. Same decision, plan and placement as the windowed
/// route.
#[cfg(any(test, feature = "mev-tx-bench"))]
#[inline]
pub fn publish_commits_sampled<Tx: TransactionWithMeta>(
    slot: Slot,
    bank_id: BankId,
    feature_set: &FeatureSet,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    indexes: TransactionIndexes<'_>,
) {
    publish_commits_sampled_as::<{ Publisher::TX_TAP_SAMPLED }, Tx>(
        slot,
        bank_id,
        feature_set,
        txs,
        results,
        indexes,
    );
}

/// [`publish_commits_sampled`] on the sampled tap of `MODE`: mode 1 is
/// that control; the instrumented modes of the host's
/// `dev-context-only-utils` (`Publisher::TX_TAP_COUNTED`, `TX_TAP_LOGGED`,
/// `TX_TAP_FIXED_PHASE`, the windowed diagnostics) are for tests and
/// diagnostic runs, never the measured row.
#[cfg(any(test, feature = "mev-tx-bench"))]
#[inline]
pub fn publish_commits_sampled_as<const MODE: u8, Tx: TransactionWithMeta>(
    slot: Slot,
    bank_id: BankId,
    feature_set: &FeatureSet,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    indexes: TransactionIndexes<'_>,
) {
    if super::super::enabled() {
        publish_call::<Tx, Live, MODE>(
            &mut Live,
            slot,
            bank_id,
            feature_set,
            txs,
            results,
            indexes,
        );
    }
}

/// The gate, then the windowed call directly, bypassing `publish_commits`'
/// dispatch: what the validator's route does on a publisher with service
/// windows, minus the dispatch branch. A stock host returns no tap and the
/// call does nothing. Kept for the archived bench rows; the validator's
/// measured route is `publish_commits` itself (`tx_bench::publish_commits_as_wired`).
#[cfg(any(test, feature = "mev-tx-bench"))]
#[inline]
pub fn publish_commits_windowed<Tx: TransactionWithMeta>(
    slot: Slot,
    bank_id: BankId,
    feature_set: &FeatureSet,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    indexes: TransactionIndexes<'_>,
) {
    publish_commits_sampled_as::<{ Publisher::TX_TAP_WINDOWED }, Tx>(
        slot,
        bank_id,
        feature_set,
        txs,
        results,
        indexes,
    );
}

/// The sampled call of `MODE`, ungated and unchanged but for the prefix:
/// every record with `publish_ns` and `commit_seq` zero. It is a real call
/// (one attached sampled tap, its ordinal, reservation, counters and
/// charge). Returns each offer in order. A verification aid, never timed;
/// it allocates.
#[cfg(any(test, feature = "mev-tx-bench"))]
pub fn publish_sampled_fixed_prefix<const MODE: u8, Tx: TransactionWithMeta>(
    slot: Slot,
    bank_id: BankId,
    feature_set: &FeatureSet,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    indexes: TransactionIndexes<'_>,
) -> Vec<CombinedFixed> {
    let mut stamp = Fixed(Vec::new());
    publish_call::<Tx, Fixed, MODE>(
        &mut stamp,
        slot,
        bank_id,
        feature_set,
        txs,
        results,
        indexes,
    );
    stamp.0
}
