//! The validator's `TX_COMMIT` route on a host with service windows
//! (design 26.4, 26.5, section 4.5): [`publish_windowed`], which
//! `publish_commits` takes whenever the thread's publisher charges service
//! windows (`Publisher::has_service_windows`). On a stock host
//! `publish_commits` keeps its staged loop on an ordinary `Tap`.
//!
//! This module holds what the sampled route (`sampled`) shares with the
//! one-pass plan of design 26.4: the per-call match bitmap, the frozen
//! demand of a selected transaction and its closed-form plan, the grouped
//! encoding of a record with placement policy 1, and (tests and the
//! `mev-tx-bench` feature only) the verification aids.
//!
//! # The closed-form plan
//!
//! The demand of a selected transaction ([`Demand`]) is one walk over its
//! stored accounts: the number of entries, whether each of the first 256
//! accounts' data is wanted (`Filter::wants_data`, a 256-bit mask), the
//! padded length of the data every wanted live account would copy whole up
//! to `max_account_bytes`, and whether a wanted account is short of its
//! data whatever the budget (closed and not empty, or longer than
//! `max_account_bytes`). From it [`plan_of`] gives `Plan::new`'s plan:
//! `body_layout`, `Stages::within`, and the data in closed form. The greedy
//! copy of `Plan::new` takes every wanted account whole while the demand
//! fits the data budget `B`; the first one that does not fit takes the
//! budget's remaining whole 8-byte units and every later one nothing, so
//! the data is the demand if it is at most `B`, else `B & !7`, and the
//! record is truncated exactly when the demand exceeds `B`, an account is
//! short of its data anyway, the body is left out or entries are.
//!
//! # Placement of the bytes
//!
//! One placement, fixed at compile time: policy 1 ([`STREAM_DATA_FROM`]),
//! `encode_tx_commit_grouped` with the fixed parts, the message body, each
//! account's fixed part and every padding byte grouped in the ring's
//! private buffer, and the copied data of every account that has any
//! appended straight from the account. There is no other placement and no
//! threshold to choose.

use {
    super::{Plan, Stages, body_layout, error_fields, shape_selected, status},
    crate::{account_saver::visit_stored_accounts, mev::TransactionIndexes},
    agave_feature_set::FeatureSet,
    mev_api::{
        access::{Store64, WordWrite},
        ring::Reservation,
        wire::{
            AccountWrite, FeedPrefix, TX_INDEX_UNKNOWN, TxCommit, TxCommitDirect,
            TxCommitDirectError, TxCommitGrouped, TxCommitGrouping, TxCommitLayout,
            encode_tx_commit_grouped,
        },
    },
    mev_host::{Filter, Publish},
    solana_account::ReadableAccount,
    solana_pubkey::Pubkey,
    solana_runtime_transaction::transaction_with_meta::TransactionWithMeta,
    solana_svm::transaction_processing_result::ProcessedTransaction,
    solana_svm_transaction::svm_message::SVMMessage,
};

// The sampled route of design 26.5: a child, so that it reuses this
// module's plan, encoding and verification aids as they are.
mod sampled;
pub(super) use sampled::publish_windowed;
#[cfg(any(test, feature = "mev-tx-bench"))]
pub use sampled::{
    DecisionVisits, decision_visits, publish_commits_sampled, publish_commits_sampled_as,
    publish_commits_windowed, publish_sampled_fixed_prefix,
};

/// Most transactions of a commit call the one-pass plan takes; a longer
/// slice (by `txs.len()`, whatever the results) is published by the staged
/// loop.
pub const MAX_PLANNED: usize = 256;

/// Placement policy 1: the copied data of a stored account streams straight
/// from the account when it is at least this many bytes long, that is
/// whenever there is any. The route's one placement, never chosen at run
/// time.
pub const STREAM_DATA_FROM: usize = 1;

/// [`STREAM_DATA_FROM`] as the encoder takes it.
const POLICY: TxCommitGrouping = TxCommitGrouping::streaming_data_from(STREAM_DATA_FROM);

/// Words of the per-transaction `wants_data` mask: the first 256 stored
/// accounts.
const WANT_WORDS: usize = 4;

/// Words of the per-call match bitmap: one bit per input position, for
/// the [`MAX_PLANNED`] positions of a planned call.
const POSITION_WORDS: usize = MAX_PLANNED / 64;

/// Sets the bit of input `position` in a match bitmap. `false` (and nothing
/// set) for a position beyond it, which a planned call does not have.
#[inline(always)]
fn mark(matched: &mut [u64; POSITION_WORDS], position: usize) -> bool {
    let Some(word) = matched.get_mut(position / 64) else {
        return false;
    };
    let bit = u32::try_from(position % 64).unwrap_or(0);
    *word |= 1u64.wrapping_shl(bit);
    true
}

/// The set positions of a match bitmap, ascending: per word, the lowest set
/// bit (`trailing_zeros`), then that bit cleared.
struct Positions {
    words: [u64; POSITION_WORDS],
    word: usize,
}

impl Positions {
    #[inline(always)]
    fn of(matched: [u64; POSITION_WORDS]) -> Self {
        Self {
            words: matched,
            word: 0,
        }
    }
}

impl Iterator for Positions {
    type Item = usize;

    #[inline(always)]
    fn next(&mut self) -> Option<usize> {
        loop {
            let bits = self.words.get_mut(self.word)?;
            if *bits != 0 {
                let bit = usize::try_from(bits.trailing_zeros()).unwrap_or(0);
                *bits &= bits.wrapping_sub(1);
                // `bit < 64` and the word's base is a multiple of 64.
                return Some(self.word.saturating_mul(64) | bit);
            }
            self.word = self.word.saturating_add(1);
        }
    }
}

// ----- The demand -----

/// What the plan of one selected transaction needs from its stored
/// accounts, frozen by one walk.
struct Demand {
    /// Stored accounts, in store order.
    entries: u32,
    /// Account `i < 256` has its data wanted: bit `i % 64` of word `i / 64`.
    wants: [u64; WANT_WORDS],
    /// Padded bytes of the data every wanted live account copies whole up
    /// to `max_account_bytes`; saturating.
    demand: usize,
    /// A wanted account is `DATA_TRUNCATED` whatever the budget: closed with
    /// data, or longer than `max_account_bytes`.
    intrinsic: bool,
}

/// The pinned filter's answers that do not depend on an account.
#[derive(Clone, Copy)]
struct Scope {
    full_write_set: bool,
    /// `max_account_bytes` as a length.
    limit: usize,
}

impl Scope {
    fn of(filter: &Filter) -> Self {
        Self {
            full_write_set: filter.full_write_set(),
            limit: usize::try_from(filter.max_account_bytes()).unwrap_or(usize::MAX),
        }
    }
}

/// The plan `Plan::new` makes for this transaction within `max_body`, from
/// its frozen [`Demand`] (see the module docs for the closed form).
#[inline(always)]
fn plan_of<Tx: SVMMessage>(demand: &Demand, tx: &Tx, max_body: usize) -> Plan {
    let entries = usize::try_from(demand.entries).unwrap_or(usize::MAX);
    let body = body_layout(tx);
    let stages = Stages::within(max_body, entries, body.map(|(_, len)| len));
    let body = body.filter(|_| stages.body);
    let body_len = body.map_or(0, |(_, len)| len);
    let budget = stages.data_budget;
    let over = demand.demand > budget;
    let data = if over { budget & !7 } else { demand.demand };
    let meta = TxCommit::SIZE
        .saturating_add(usize::from(stages.writes).saturating_mul(AccountWrite::SIZE));
    Plan {
        writes: stages.writes,
        writes_truncated: stages.writes_truncated,
        body: body.map(|(fixed, _)| fixed),
        data_budget: budget,
        total: meta.saturating_add(body_len).saturating_add(data),
        truncated: stages.writes_truncated || body.is_none() || demand.intrinsic || over,
        floor: false,
        body_len,
    }
}

// ----- Emission -----

/// The body of a planned record into the adjacent-owner encoder: the keys,
/// the lookup table keys, the writable bits in a second pass over the keys,
/// the instructions. What `fill_body` supplies, in wire order. The same for
/// both ways of placing the bytes (`G`: grouped).
#[inline(always)]
fn fill_body_direct<Tx: SVMMessage, W: WordWrite, S: Store64, const G: bool>(
    tx: &Tx,
    encoder: &mut TxCommitDirect<'_, '_, W, S, G>,
) -> Result<(), TxCommitDirectError> {
    let keys = tx.account_keys();
    for key in keys.iter() {
        encoder.key(key.as_array())?;
    }
    for lookup in tx.message_address_table_lookups() {
        encoder.lookup_table_key(lookup.account_key.as_array())?;
    }
    for index in 0..keys.len() {
        encoder.writable(tx.is_writable(index))?;
    }
    for instruction in tx.instructions_iter() {
        encoder.instruction(
            u16::from(instruction.program_id_index),
            instruction.accounts.iter().map(|index| u16::from(*index)),
            instruction.data,
        )?;
    }
    Ok(())
}

/// The frozen answers for the accounts of one record.
struct Frozen<'f> {
    filter: &'f Filter,
    wants: &'f [u64; WANT_WORDS],
    /// The subscription's per-account copy limit.
    limit: usize,
}

impl Frozen<'_> {
    /// Whether stored account `index` has its data wanted: the demand's bit,
    /// or past the 256th the filter's answer.
    #[inline(always)]
    fn wanted(&self, index: u16, pubkey: &Pubkey, account: &impl ReadableAccount) -> bool {
        match self.wants.get(usize::from(index / 64)) {
            Some(word) => word & 1u64.wrapping_shl(u32::from(index % 64)) != 0,
            None => self
                .filter
                .wants_data(pubkey.as_array(), account.owner().as_array()),
        }
    }
}

/// The body and the accounts `layout` announces, shaped as `Plan::encode`
/// shapes them, with the plan's data budget whether or not the body is kept.
#[inline(always)]
fn fill_record<Tx: SVMMessage, W: WordWrite, S: Store64>(
    encoder: &mut TxCommitGrouped<'_, '_, W, S>,
    tx: &Tx,
    processed: &ProcessedTransaction,
    layout: &TxCommitLayout,
    data_budget: usize,
    frozen: &Frozen<'_>,
) -> Result<(), TxCommitDirectError> {
    if layout.body.is_some() {
        fill_body_direct(tx, encoder)?;
    }
    let mut avail = data_budget;
    let mut seen = 0u16;
    let mut refused = None;
    visit_stored_accounts(tx, processed, |pubkey, account| {
        if seen >= layout.num_writes || refused.is_some() {
            return;
        }
        let selected = frozen.wanted(seen, pubkey, account);
        seen = seen.saturating_add(1);
        let shaped = shape_selected(selected, frozen.limit, pubkey, account, avail);
        avail = avail.saturating_sub(shaped.cost);
        if let Err(error) = encoder.write(&shaped.fixed, shaped.data) {
            refused = Some(error);
        }
    });
    refused.map_or(Ok(()), Err)
}

/// `plan` into the reservation, grouped by placement policy 1, in at most
/// three attempts on the same reservation as `Plan::encode` falls back: a
/// body the wire refuses is left out, the accounts end before the first
/// one it refuses. Each refused attempt is rolled back whole.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn encode_record<Tx: SVMMessage, W: WordWrite, S: Store64>(
    reservation: &mut Reservation<'_, W, S>,
    scratch: &mut [u8],
    prefix: &FeedPrefix,
    fixed: &TxCommit,
    plan: &Plan,
    tx: &Tx,
    processed: &ProcessedTransaction,
    frozen: &Frozen<'_>,
) -> Result<usize, TxCommitDirectError> {
    let mut layout = TxCommitLayout {
        body: plan.body.map(|body| (body, plan.body_len)),
        num_writes: plan.writes,
        writes_truncated: plan.writes_truncated,
        total: plan.total,
    };
    let mut attempts = 0u8;
    loop {
        let result = encode_tx_commit_grouped(
            reservation,
            &mut *scratch,
            POLICY,
            prefix,
            fixed,
            &layout,
            |encoder| fill_record(encoder, tx, processed, &layout, plan.data_budget, frozen),
        );
        attempts = attempts.saturating_add(1);
        match (result, layout.body) {
            (Err(TxCommitDirectError::Body(_)), Some((_, body_len))) if attempts < 3 => {
                layout.body = None;
                layout.total = layout.total.saturating_sub(body_len);
            }
            (Err(TxCommitDirectError::Write { written, len, .. }), _) if attempts < 3 => {
                layout.num_writes = written;
                layout.writes_truncated = true;
                layout.total = len;
            }
            (result, _) => return result,
        }
    }
}

/// The record's `publish_ns` and `commit_seq`, and what is seen of each
/// offer. The validator's route is [`Live`]; `Fixed` (tests and benches) is
/// a verification aid.
trait Stamp {
    fn prefix(&self, now_ns: u64, commit_seq: u64) -> (u64, u64);

    #[inline(always)]
    fn observe(&mut self, _plan: &Plan, _outcome: Publish, _encoded: usize) {}
}

/// The host's clock and the reserved sequence.
struct Live;

impl Stamp for Live {
    #[inline(always)]
    fn prefix(&self, now_ns: u64, commit_seq: u64) -> (u64, u64) {
        (now_ns, commit_seq)
    }
}

/// `publish_ns` and `commit_seq` zero; every offer recorded.
#[cfg(any(test, feature = "mev-tx-bench"))]
struct Fixed(Vec<CombinedFixed>);

#[cfg(any(test, feature = "mev-tx-bench"))]
impl Stamp for Fixed {
    fn prefix(&self, _now_ns: u64, _commit_seq: u64) -> (u64, u64) {
        (0, 0)
    }

    fn observe(&mut self, plan: &Plan, outcome: Publish, encoded: usize) {
        self.0.push(CombinedFixed {
            outcome,
            encoded,
            plan: PlanFacts::of(plan),
        });
    }
}

/// The fixed fields `publish_commits` gives the record of `tx`.
#[inline(always)]
fn fixed_fields<Tx: TransactionWithMeta>(
    tx: &Tx,
    processed: &ProcessedTransaction,
    feature_set: &FeatureSet,
    indexes: TransactionIndexes<'_>,
    position: usize,
    committed: usize,
    origin: u8,
) -> TxCommit {
    let (err_code, err_ix, err_custom) = error_fields(status(processed));
    TxCommit {
        signature: *tx.signature().as_array(),
        fee: processed.fee_details().total_fee(),
        compute_units: processed.executed_units(),
        compute_unit_price: tx
            .transaction_configuration(feature_set)
            .map(|config| config.compute_unit_price_in_microlamports())
            .unwrap_or(0),
        tx_index: indexes
            .index(position, committed)
            .and_then(|index| u32::try_from(index).ok())
            .unwrap_or(TX_INDEX_UNKNOWN),
        err_code,
        err_ix,
        tx_flags: origin,
        err_custom,
        ..TxCommit::ZERO
    }
}

// ----- Verification aids (tests and the `mev-tx-bench` feature) -----

/// The layers and lengths of a plan.
#[cfg(any(test, feature = "mev-tx-bench"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanFacts {
    pub writes: u16,
    pub writes_truncated: bool,
    pub has_body: bool,
    /// Exact body length, 0 without a body.
    pub body_len: usize,
    pub data_budget: usize,
    pub total: usize,
    pub truncated: bool,
    pub floor: bool,
}

#[cfg(any(test, feature = "mev-tx-bench"))]
impl PlanFacts {
    fn of(plan: &Plan) -> Self {
        Self {
            writes: plan.writes,
            writes_truncated: plan.writes_truncated,
            has_body: plan.body.is_some(),
            body_len: plan.body_len,
            data_budget: plan.data_budget,
            total: plan.total,
            truncated: plan.truncated,
            floor: plan.floor,
        }
    }
}

/// One offer of [`publish_sampled_fixed_prefix`].
#[cfg(any(test, feature = "mev-tx-bench"))]
#[derive(Clone, Copy, Debug)]
pub struct CombinedFixed {
    pub outcome: Publish,
    /// The length the encoder returned (0 when not encoded).
    pub encoded: usize,
    /// The plan the record was offered with.
    pub plan: PlanFacts,
}

/// [`closed_form_differential`] for one transaction.
#[cfg(test)]
#[derive(Clone, Debug)]
pub struct ClosedForm {
    /// The sampled decision selects it.
    pub selected: bool,
    /// `selects` agrees.
    pub selects: bool,
    /// Limits compared.
    pub compared: usize,
    /// `(max_body, Plan::new, the closed form)` where they differ.
    pub mismatches: Vec<(usize, PlanFacts, PlanFacts)>,
}

/// The sampled decision of `tx` against `selects`, and for a selected
/// transaction `Plan::new` against [`plan_of`] of its walked demand at
/// every limit of `max_bodies`, under this thread's pinned filter. Test
/// aid: takes a tap, publishes nothing. `None` without a session or for a
/// transaction that was not processed.
#[cfg(test)]
pub fn closed_form_differential<Tx: TransactionWithMeta>(
    tx: &Tx,
    result: &solana_svm::transaction_processing_result::TransactionProcessingResult,
    max_bodies: &[usize],
) -> Option<ClosedForm> {
    use solana_svm::transaction_processing_result::TransactionProcessingResultExtensions;
    let processed = result.processed_transaction()?;
    mev_host::with_publisher(|publisher| {
        let tap = publisher.tap()?;
        let filter = tap.filter();
        let live = filter.is_subscribed() && !filter.is_empty() && !tx.is_simple_vote_transaction();
        let selected = live && decision_visits(filter, tx, processed).selected;
        let demand = selected.then(|| sampled::demand_of(filter, Scope::of(filter), tx, processed));
        let selects = live && super::selects(filter, tx, processed);
        let mut mismatches = Vec::new();
        let mut compared = 0usize;
        if let Some(demand) = &demand {
            for &max_body in max_bodies {
                let staged = PlanFacts::of(&Plan::new(filter, tx, processed, max_body));
                let closed = PlanFacts::of(&plan_of(demand, tx, max_body));
                compared = compared.saturating_add(1);
                if staged != closed {
                    mismatches.push((max_body, staged, closed));
                }
            }
        }
        Some(ClosedForm {
            selected,
            selects,
            compared,
            mismatches,
        })
    })
    .flatten()
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// The positions at the edges of the bitmap's words.
    const EDGES: [usize; 8] = [0, 63, 64, 127, 128, 191, 192, 255];

    fn walk(positions: &[usize]) -> Vec<usize> {
        let mut matched = [0u64; POSITION_WORDS];
        for &position in positions {
            assert!(mark(&mut matched, position), "{position}");
        }
        let ones: u32 = matched.iter().map(|word| word.count_ones()).sum();
        let walked = Positions::of(matched).collect::<Vec<_>>();
        assert_eq!(walked.len(), ones as usize);
        walked
    }

    /// Every set position comes back once, ascending, at every word edge,
    /// alone, together, from a set given out of order, and all 256.
    #[test]
    fn set_positions_come_back_once_in_order() {
        assert_eq!(POSITION_WORDS * 64, MAX_PLANNED);
        assert!(walk(&[]).is_empty());
        for position in EDGES {
            assert_eq!(walk(&[position]), [position]);
        }
        assert_eq!(walk(&EDGES), EDGES);
        let mut reversed = EDGES;
        reversed.reverse();
        assert_eq!(walk(&reversed), EDGES);
        // A position marked twice is one match.
        assert_eq!(walk(&[64, 64, 63]), [63, 64]);
        let all = (0..MAX_PLANNED).collect::<Vec<_>>();
        assert_eq!(walk(&all), all);
        // Every other position, and one word full beside an empty one.
        let odd = (1..MAX_PLANNED).step_by(2).collect::<Vec<_>>();
        assert_eq!(walk(&odd), odd);
        let third = (128..192).collect::<Vec<_>>();
        assert_eq!(walk(&third), third);
    }

    /// No position beyond the plan is marked.
    #[test]
    fn positions_beyond_the_plan_are_not_marked() {
        let mut matched = [0u64; POSITION_WORDS];
        assert!(!mark(&mut matched, MAX_PLANNED));
        assert!(!mark(&mut matched, usize::MAX));
        assert_eq!(matched, [0; POSITION_WORDS]);
    }

    /// Policy 1 is the one placement: every non-empty copy streams, an
    /// empty one does not.
    #[test]
    fn the_placement_is_policy_1() {
        assert_eq!(STREAM_DATA_FROM, 1);
        assert_eq!(POLICY, TxCommitGrouping::streaming_data_from(1));
        assert!(!POLICY.streams(0));
        assert!(POLICY.streams(1));
        assert!(POLICY.streams(1496));
    }
}
