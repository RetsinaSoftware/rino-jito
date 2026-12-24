//! `AccountVersions`: a fork-aware account mirror with the trust rule of
//! design 5.6.
//!
//! Per account it keeps, for every bank that wrote it, the write with the
//! highest `commit_seq` (records of one bank may arrive in any order across
//! rings), and below the root one compacted *base*. [`AccountVersions::resolve`]
//! walks a target bank's ancestors, by bank id, to the nearest version.
//!
//! # Trust
//!
//! A resolved view is trusted only if the walk reaches a *baseline*, every
//! bank it passed before that has a complete feed, and the owner condition
//! holds.
//!
//! There are two kinds of baseline:
//!
//! - An *exact read*: an account of a complete, unaborted `QUERY_REPLY`
//!   flagged `FROZEN`, to a query announced with
//!   [`AccountVersions::begin_query`] after the current
//!   `SUBSCRIPTION_ACTIVE`. A frozen bank does not change, so an exact read
//!   stays exact through any later loss of a ring; a new subscription
//!   barrier or a cause-3 loss retires it.
//! - A *full write of the feed*: the write of an account in a `TX_COMMIT`
//!   record that carries all of its data (neither `DATA_TRUNCATED` nor
//!   `DATA_OMITTED`, and the record has its body), if the owner in the
//!   record is a subscribed owner program and the bank's feed is complete.
//!   It holds from the record's `commit_seq` on: what was short before it
//!   in that bank does not matter, a short write after it ends it. A
//!   standalone store (`ACCOUNT_WRITE`) and a close are not baselines.
//!
//! The owner condition, for every baseline alike: an account is trusted
//! beyond the bank it was read from only while a subscribed owner program
//! owns it. Then every later write of it matches the filter, a close or a
//! change of owner included, because the owner's program is in the message
//! of the transaction. With another owner the feed need not have the next
//! write, so such an account is trusted only from an exact read at the
//! target bank itself. That covers system-owned accounts (the fee payer of
//! a simple vote is written without a record), vote accounts, sysvars and
//! accounts that the subscription names only by key. A module with state in
//! such an account needs a rule of its own.
//!
//! An account that is closed or missing has no owner. Beyond an exact read
//! at the target bank it is trusted only if the module states, with
//! [`AccountVersions::resolve_with`] and [`Absent::SubscribedCreates`], that
//! nothing but a subscribed owner program can make that address into an
//! account it would use, as with an address derived from the program.
//!
//! The rest of the rule:
//!
//! - A bank's feed is complete if the bank was created after the latest
//!   barrier and after the latest account loss, by the `publish_ns` of its
//!   `created` event, no record of it had `WRITES_TRUNCATED` and no write
//!   of it was kept out by a bound. Arrival order is never used: rings are
//!   drained independently. A bank whose creation time is unknown is
//!   incomplete. This relies on the validator publishing `created` before
//!   the bank's first write.
//! - In a complete bank an account is still untrusted if its retained write,
//!   or any write of it seen in that bank, was `DATA_TRUNCATED`, was in a
//!   `BODY_OMITTED` record, or omitted the data of a non-empty account,
//!   unless a later full write of the feed in that bank is a baseline.
//! - Below the root the chain is carried by the base: a baseline folded
//!   through complete banks stays trusted until the next account loss (the
//!   base then needs a re-read), and so does a full write of the feed that
//!   the root passed; an exact read of the root itself survives losses.
//! - The tree must be trusted and a subscription active.
//! - Every bank the walk relies on, from the target to the baseline or the
//!   root, must have known ancestry: a `created` event or a complete
//!   `GetBanks` (design 18.2). A `frozen` or `rooted` event, a status or a
//!   write alone never supplies it; beyond a baseline nothing needs to be
//!   known (5.6).
//! - A `LOSS` with cause 3 (events contention, design 19.3), whatever its
//!   `ring_id`, is one loss of both events and account writes: the tree is
//!   distrusted, pending queries of both kinds are void, and a new fault
//!   epoch retires every exact read and anchor taken before, the root's
//!   included. Trust returns only with a complete `GetBanks` *and*
//!   baselines from after the fault.
//! - [`SYSVAR_RECENT_BLOCKHASHES`] is never in the feed (18.3): it is
//!   trusted only from a current exact read at the target bank itself.
//! - Writes, events and replies are classified by bank id *and* slot
//!   ([`BankTree::state_at`]): anything other than the root at or below the
//!   root's slot is gone, and its versions are dropped.
//! - A reply flagged `BANK_PASSED` carries no account and is no baseline:
//!   the validator's root left the bank's chain while it read. Ask again
//!   with a newer bank.
//!
//! This is stricter than the design in two places, both on the safe side:
//! a loss distrusts every bank created before it, also one that was frozen
//! by then, unless it holds an exact read; and an omitted non-empty account
//! counts like a truncated one.
//!
//! # How a module drives it
//!
//! [`AccountVersions::apply`] takes every feed record. Around it:
//!
//! - when the module sends a `Subscribe`:
//!   [`AccountVersions::on_subscribe_sent`] with its `sub_version`, a new
//!   one per send, and its owner programs. Only the `SUBSCRIPTION_ACTIVE` with the version sent
//!   last is a barrier; any other is ignored;
//! - to read baselines: [`AccountVersions::begin_query`], then the host
//!   call; if the host refuses it (closed, full), [`AccountVersions::abort_query`].
//!   Nothing changes until a complete reply arrives, so a query that is
//!   never answered costs nothing but its slot. An account that a complete
//!   reply carries only in part replaces what was held for that bank with
//!   an untrusted view;
//! - likewise [`BankTree::begin_banks_query`] and
//!   [`BankTree::abort_banks_query`] for `GetBanks`;
//! - query ids must increase, per kind of query: a barrier or a loss voids
//!   pending queries, and their late replies must not match a newer one.
//!
//! Late records are expected: a write, a truncation or a removal can arrive
//! after the bank was rooted and compacted. An incomplete write of a bank
//! at or below the root takes the trust of every base that was not read
//! from that bank or a later one; a removed bank takes its subtree and
//! their versions with it at once.
//!
//! Every bound degrades trust instead of growing or failing.
//!
//! # Cost
//!
//! No call looks at every account or every bank held (design 31.2). A root
//! costs the versions of the banks it folds or drops, a removal those of the
//! removed banks, a late damage nothing per account. A change of the tree
//! that this mirror was not told of, or another tree, adds at most one look
//! at each bank the tree remembers as gone and at each one it tracks.

mod anchors;
mod buffers;
mod marks;
mod places;
mod slab;
mod steps;
mod store;
mod versions;

pub use crate::wire::AccountWriteView;
use {
    self::{
        anchors::{Anchor, Anchors, extend},
        buffers::Buffers,
        places::Places,
        store::Store,
    },
    crate::{
        bank_tree::{BankState, BankTree, BanksOutcome, RootAdvance, TreeStamp, TreeUpdate},
        layout::{
            FIRST_POOL_RING, RING_EVENTS, RING_INJECT_RESULTS, RING_STANDALONE_STORES, RING_STATUS,
        },
        wire::{
            AccountWriteRecord, FeedPrefix, FeedRecord, LOSS_FLAG_DESHRED, Loss, LossCauseCode,
            MAX_QUERY_KEYS, QueryReplyView, SubscriptionActive, TxCommitView,
        },
    },
    std::collections::{BTreeMap, HashSet},
};

pub type Pubkey = [u8; 32];

/// `LOSS::ring_id` of drops for want of a ring.
pub const RING_NONE: u32 = u32::MAX;

/// `SysvarRecentB1ockHashes11111111111111111111`. The validator never
/// publishes a write of it (design 18.3), so no feed path can keep it
/// current: [`AccountVersions::resolve`] trusts it only from an exact read
/// at the target bank itself.
///
/// The bytes are `06a7d517192c568ee08a845f73d29788cf035c3145b21ab344d8062ea9400000`;
/// a test checks them against the name.
pub const SYSVAR_RECENT_BLOCKHASHES: Pubkey = [
    0x06, 0xa7, 0xd5, 0x17, 0x19, 0x2c, 0x56, 0x8e, 0xe0, 0x8a, 0x84, 0x5f, 0x73, 0xd2, 0x97, 0x88,
    0xcf, 0x03, 0x5c, 0x31, 0x45, 0xb2, 0x1a, 0xb3, 0x44, 0xd8, 0x06, 0x2e, 0xa9, 0x40, 0x00, 0x00,
];

/// Bound on banks remembered for `WRITES_TRUNCATED`.
const MAX_TRUNCATED_BANKS: usize = 4096;

/// Bounds of an [`AccountVersions`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionLimits {
    pub max_accounts: usize,
    /// Banks with a version of one account, above the root.
    pub max_versions_per_account: usize,
    pub max_pending_queries: usize,
}

impl Default for VersionLimits {
    fn default() -> Self {
        Self {
            max_accounts: 262_144,
            max_versions_per_account: 64,
            max_pending_queries: 64,
        }
    }
}

/// What a version says about the account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountState {
    Present {
        lamports: u64,
        owner: Pubkey,
        executable: bool,
        data_len: u32,
        /// `None` if the record did not carry all of the data.
        data: Option<Vec<u8>>,
    },
    /// Stored with zero lamports.
    Closed,
    /// A baseline found no such account.
    Missing,
}

/// The latest known state of an account in one bank.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub bank_id: u64,
    pub slot: u64,
    pub commit_seq: u64,
    pub state: AccountState,
    damaged: bool,
    /// Under what this was read as a baseline.
    exact: Option<Provenance>,
    /// The retained write came in a `TX_COMMIT` record with all of the
    /// account's data: a baseline of the feed if the bank is complete and
    /// the owner is a subscribed owner program.
    full: bool,
}

/// When an exact read was taken: under which subscription barrier, and in
/// which fault epoch. A cause-3 loss starts a new epoch, which retires every
/// exact read of the old one (root, frozen, compacted and carried alike)
/// without touching the subscription state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Provenance {
    barrier: u64,
    epoch: u64,
}

impl Version {
    /// Whether this came from a `GetAccounts` reply of a frozen bank.
    pub fn is_baseline(&self) -> bool {
        self.exact.is_some()
    }

    /// Whether a write of this account in this bank was incomplete.
    pub fn is_damaged(&self) -> bool {
        self.damaged
    }
}

/// What a module knows of who can create the account it asks for; see
/// [`AccountVersions::resolve_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Absent {
    /// Anyone may create the account, or the module does not know. An
    /// account that is closed or missing is trusted only from an exact
    /// read at the target bank itself.
    AnyoneCreates,
    /// Only a subscribed owner program can turn this address into an
    /// account the module would use, as with an address derived from that
    /// program. The feed then carries the creation, so "closed" and
    /// "missing" are trusted along a complete path like any other state.
    SubscribedCreates,
}

/// Result of [`AccountVersions::resolve`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolved<'a> {
    /// The nearest version on the target's ancestry, if any is known.
    pub version: Option<&'a Version>,
    /// Whether the module may act on it (design 5.6).
    pub trusted: bool,
}

/// What a `LOSS` can have taken, by the ring it is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LossScope {
    /// Rings 0 and 3: the bank tree.
    Topology,
    /// Ring 1: inject results; state is unaffected.
    Metrics,
    /// Ring 2, a pool ring, or no ring: account writes of any bank.
    Accounts,
    /// The query-response ring: replies in flight.
    Replies,
    /// A ring that may be a pool ring or the query-response ring.
    AccountsAndReplies,
    /// Cause 3, events contention (design 19.3): publishes lost on ring 2
    /// or ring 3, whatever `ring_id` says. The bank tree must be rebuilt
    /// and every account baseline, exact ones included, re-read.
    TopologyAndAccounts,
    /// Dedicated deshred ring (`deshred_ring_id` / [`LOSS_FLAG_DESHRED`]):
    /// early deshredded transactions were dropped; committed account
    /// baselines and the bank tree are unaffected.
    Deshred,
}

impl LossScope {
    /// The scope of a `LOSS` record: cause 3 means topology and accounts
    /// whatever its `ring_id`; any other cause is decided by the ring
    /// ([`LossScope::of`]).
    pub fn of_loss(loss: &Loss, reply_ring: Option<u32>) -> Self {
        Self::of_loss_with_flags(loss, 0, reply_ring, None)
    }

    /// The scope of a `LOSS` record, taking into account the record's
    /// `flags` ([`LOSS_FLAG_DESHRED`]) and an optional known `deshred_ring`
    /// id. Cause 3 (`EventsContention`) always stays [`Self::TopologyAndAccounts`];
    /// fixed rings (`0..4`, `RING_NONE`) and `reply_ring` are never classified
    /// as [`Self::Deshred`].
    pub fn of_loss_with_flags(
        loss: &Loss,
        record_flags: u16,
        reply_ring: Option<u32>,
        deshred_ring: Option<u32>,
    ) -> Self {
        if loss.cause_code() == Some(LossCauseCode::EventsContention) {
            Self::TopologyAndAccounts
        } else if record_flags & LOSS_FLAG_DESHRED != 0
            && loss.ring_id >= FIRST_POOL_RING
            && loss.ring_id != RING_NONE
            && reply_ring != Some(loss.ring_id)
        {
            Self::Deshred
        } else {
            Self::of_with_deshred(loss.ring_id, reply_ring, deshred_ring)
        }
    }

    /// The scope of a loss on `ring_id` by the ring alone. `reply_ring` is
    /// the id of the query-response ring (K), if the caller knows it.
    pub fn of(ring_id: u32, reply_ring: Option<u32>) -> Self {
        Self::of_with_deshred(ring_id, reply_ring, None)
    }

    /// [`Self::of`], also recognizing the dedicated `deshred_ring` id
    /// (`>= FIRST_POOL_RING`, distinct from `reply_ring`) as
    /// [`Self::Deshred`].
    pub fn of_with_deshred(
        ring_id: u32,
        reply_ring: Option<u32>,
        deshred_ring: Option<u32>,
    ) -> Self {
        match ring_id {
            RING_STATUS | RING_EVENTS => Self::Topology,
            RING_INJECT_RESULTS => Self::Metrics,
            RING_STANDALONE_STORES | RING_NONE => Self::Accounts,
            ring if reply_ring == Some(ring) => Self::Replies,
            ring if deshred_ring == Some(ring) => Self::Deshred,
            _ if reply_ring.is_some() => Self::Accounts,
            _ => Self::AccountsAndReplies,
        }
    }
}

/// Why [`AccountVersions::begin_query`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryError {
    /// No `SUBSCRIPTION_ACTIVE` since the last `Subscribe`: a reply could
    /// not be a baseline.
    Inactive,
    TooManyPending,
    /// The id is not above every id announced before.
    StaleId,
    /// No key, or more than a `GetAccounts` request carries.
    Keys,
}

/// Why a reply produced no baseline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryReject {
    Aborted,
    BankNotFound,
    /// The bank was not frozen (`LIVE`): diagnostics only.
    NotFrozen,
    /// Another bank or other keys than were asked for.
    Mismatch,
    /// The reply ended before every key was answered.
    Incomplete,
    /// `BANK_PASSED`: the validator's root left the bank's chain during
    /// the read. Ask again with a newer bank.
    BankPassed,
    /// The bank was removed or left behind by the root meanwhile.
    BankGone,
}

/// Result of [`AccountVersions::on_query_reply`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryOutcome {
    /// No such pending query (never begun, aborted, or voided by a loss or
    /// a barrier); nothing changed.
    Unknown,
    /// More records follow.
    Pending,
    /// The query is over and nothing changed.
    Rejected(QueryReject),
    /// The query is over; `baselines` accounts are exact in `bank`
    /// (`(slot, bank_id)`). Accounts that came back truncated are not:
    /// they are held as untrusted views until an exact re-read.
    Complete { bank: (u64, u64), baselines: usize },
}

/// Result of [`AccountVersions::apply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Applied {
    /// A kind that carries no state (`BANK_STATUS`, `INJECT_RESULT`,
    /// `DESHRED_TX`), or a `SUBSCRIPTION_ACTIVE` that is not the answer to
    /// the last `Subscribe` sent.
    Ignored,
    /// Writes, a bank event or a barrier were applied.
    State,
    Loss(LossScope),
    Query(QueryOutcome),
    Banks(BanksOutcome),
}

/// Counters; none of them is an error by itself except `duplicate_seq`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VersionStats {
    /// A write with the `commit_seq` of the retained write of the same
    /// account and bank: the per-bank order is violated.
    pub duplicate_seq: u64,
    /// Writes that arrived after a later write of the same account and
    /// bank. Legal: rings are drained independently.
    pub reordered: u64,
    /// Writes for a removed bank or below the root, not applied.
    pub stale_writes: u64,
    /// Writes or baselines that a bound kept out.
    pub overflows: u64,
}

struct PendingQuery {
    /// `(slot, bank_id)`; `None` until the reply names the root it read.
    bank: Option<(u64, u64)>,
    keys: Vec<Pubkey>,
    /// One per answered key; damaged instead of exact if the reply did not
    /// carry the whole account.
    staged: Vec<Version>,
}

/// Fork-aware account mirror. See the [module docs](self).
pub struct AccountVersions {
    store: Store,
    /// Data of replaced bases and purged versions, for the next writes.
    buffers: Buffers,
    anchors: Anchors,
    /// The state of the tree in which nothing held, of `store` and of
    /// `truncated`, is of a bank that is gone. `None` if that is not known.
    synced: Option<TreeStamp>,
    /// Banks with a `WRITES_TRUNCATED` record or a write a bound kept out.
    /// Bank id to slot.
    truncated: BTreeMap<u64, u64>,
    /// The entries of `truncated`, to find those of banks that are gone.
    truncated_places: Places<()>,
    /// Highest bank id forced out of `truncated`.
    truncated_floor: Option<u64>,
    pending: BTreeMap<u64, PendingQuery>,
    last_query_id: Option<u64>,
    /// Banks created at or before this are incomplete.
    horizon_ns: u64,
    barrier: u64,
    /// Fault epoch: raised by every cause-3 loss.
    epoch: u64,
    losses: u64,
    /// `sub_version` of the last `Subscribe` sent.
    expected_sub: Option<u64>,
    /// The owner programs of that `Subscribe`, sorted.
    owners: Vec<Pubkey>,
    active: bool,
    /// Optional dedicated deshred ring id (`Welcome::deshred_ring_id`), so
    /// losses on that ring classify as [`LossScope::Deshred`] even without
    /// record flags.
    deshred_ring: Option<u32>,
    limits: VersionLimits,
    stats: VersionStats,
}

impl Default for AccountVersions {
    fn default() -> Self {
        Self::with_limits(VersionLimits::default())
    }
}

/// The state a record gives an account, and whether it is short of data.
fn state_of(buffers: &mut Buffers, write: &AccountWriteView<'_>) -> (AccountState, bool) {
    let fixed = &write.fixed;
    if fixed.missing() {
        (AccountState::Missing, false)
    } else if fixed.closed() || fixed.lamports == 0 {
        (AccountState::Closed, false)
    } else {
        let complete = fixed.data_complete();
        let state = AccountState::Present {
            lamports: fixed.lamports,
            owner: fixed.owner,
            executable: fixed.executable(),
            data_len: fixed.data_len,
            data: complete.then(|| buffers.copy(write.data())),
        };
        (state, !complete)
    }
}

/// Whether the account of `version` is owned by one of `owners`, the
/// subscribed owner programs (sorted). Then every later write of it matches
/// the filter, a close or a change of owner included: the owner's program
/// is in the message of any transaction that does that.
fn subscribed_owner(owners: &[Pubkey], version: &Version) -> bool {
    match &version.state {
        AccountState::Present { owner, .. } => owners.binary_search(owner).is_ok(),
        AccountState::Closed | AccountState::Missing => false,
    }
}

/// Whether `version` is a baseline of the feed in a complete bank: its
/// retained write carried the whole account and the owner is subscribed.
fn feed_baseline(owners: &[Pubkey], version: &Version) -> bool {
    version.full && subscribed_owner(owners, version)
}

/// Keeps the write with the highest `commit_seq`; damage is sticky. Whether
/// the version is a full write follows the retained write alone: a full
/// write stands from its `commit_seq` on, whatever came before it.
fn merge(old: &mut Version, new: Version, stats: &mut VersionStats) {
    if old.exact.is_some() {
        // A baseline of a frozen bank already contains every write of it.
        return;
    }
    match new.commit_seq.cmp(&old.commit_seq) {
        core::cmp::Ordering::Greater => {
            let damaged = old.damaged || new.damaged;
            *old = new;
            old.damaged = damaged;
        }
        core::cmp::Ordering::Less => {
            stats.reordered = stats.reordered.saturating_add(1);
            old.damaged |= new.damaged;
        }
        core::cmp::Ordering::Equal => {
            stats.duplicate_seq = stats.duplicate_seq.saturating_add(1);
        }
    }
}

impl AccountVersions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_limits(limits: VersionLimits) -> Self {
        Self {
            store: Store::new(limits.max_accounts),
            buffers: Buffers::new(limits.max_accounts),
            anchors: Anchors::new(),
            synced: None,
            truncated: BTreeMap::new(),
            truncated_places: Places::new(),
            truncated_floor: None,
            pending: BTreeMap::new(),
            last_query_id: None,
            horizon_ns: 0,
            barrier: 0,
            epoch: 0,
            losses: 0,
            expected_sub: None,
            owners: Vec::new(),
            active: false,
            deshred_ring: None,
            limits,
            stats: VersionStats::default(),
        }
    }

    /// Records the dedicated deshred ring id advertised in Welcome (if any),
    /// so losses on that ring classify as [`LossScope::Deshred`] and never
    /// invalidate committed account baselines.
    pub fn set_deshred_ring(&mut self, ring_id: Option<u32>) {
        self.deshred_ring = ring_id.filter(|id| *id >= FIRST_POOL_RING && *id != RING_NONE);
    }

    pub fn deshred_ring(&self) -> Option<u32> {
        self.deshred_ring
    }

    pub fn stats(&self) -> &VersionStats {
        &self.stats
    }

    /// Accounts with any state.
    pub fn len(&self) -> usize {
        self.store.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn pending_queries(&self) -> usize {
        self.pending.len()
    }

    /// Whether a subscription is active, so that baselines can be read.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Applies one feed record to the tree and to this mirror. `reply_ring`
    /// is the id of the query-response ring if the caller knows it; it only
    /// decides what a `LOSS` on a ring above 3 is taken to mean.
    pub fn apply(
        &mut self,
        tree: &mut BankTree,
        record: &FeedRecord<'_>,
        reply_ring: Option<u32>,
    ) -> Applied {
        self.apply_with_flags(tree, record, 0, reply_ring)
    }

    /// [`Self::apply`], also passing the ring record's `flags` word so a
    /// `LOSS` marked with [`LOSS_FLAG_DESHRED`] classifies as
    /// [`LossScope::Deshred`] without invalidating committed account
    /// baselines.
    pub fn apply_with_flags(
        &mut self,
        tree: &mut BankTree,
        record: &FeedRecord<'_>,
        record_flags: u16,
        reply_ring: Option<u32>,
    ) -> Applied {
        self.apply_with_filter(tree, record, record_flags, reply_ring, |_, _, _| true)
    }

    /// [`Self::apply_with_flags`], storing only feed writes for which
    /// `keep_write(pubkey, write, is_existing)` returns `true`.
    ///
    /// A write skipped by `keep_write` is silently ignored without
    /// incrementing [`VersionStats::overflows`] and without marking the bank
    /// truncated.
    pub fn apply_with_filter<F>(
        &mut self,
        tree: &mut BankTree,
        record: &FeedRecord<'_>,
        record_flags: u16,
        reply_ring: Option<u32>,
        keep_write: F,
    ) -> Applied
    where
        F: FnMut(&Pubkey, &AccountWriteView<'_>, bool) -> bool,
    {
        match record {
            FeedRecord::TxCommit(commit) => {
                self.on_tx_commit_filtered(tree, commit, keep_write);
                Applied::State
            }
            FeedRecord::AccountWrite(write) => {
                self.on_account_write_filtered(tree, write, keep_write);
                Applied::State
            }
            FeedRecord::BankEvent(event) => {
                match tree.on_event(event) {
                    TreeUpdate::Rooted(advance) => self.on_root(tree, &advance),
                    TreeUpdate::Removed(_) => self.purge(tree),
                    TreeUpdate::Unchanged | TreeUpdate::Changed => {}
                }
                Applied::State
            }
            FeedRecord::SubscriptionActive(active) => {
                if self.on_subscription_active(active) {
                    Applied::State
                } else {
                    Applied::Ignored
                }
            }
            FeedRecord::Loss(loss) => {
                let scope = LossScope::of_loss_with_flags(
                    loss,
                    record_flags,
                    reply_ring,
                    self.deshred_ring,
                );
                let ns = loss.prefix.publish_ns;
                match scope {
                    LossScope::Topology => tree.on_loss(),
                    LossScope::Metrics | LossScope::Deshred => {}
                    LossScope::Accounts => self.on_account_loss(ns),
                    LossScope::Replies => self.on_reply_loss(tree),
                    LossScope::AccountsAndReplies => {
                        self.on_account_loss(ns);
                        self.on_reply_loss(tree);
                    }
                    LossScope::TopologyAndAccounts => self.on_contention_loss(tree, ns),
                }
                Applied::Loss(scope)
            }
            FeedRecord::QueryReply(reply) => Applied::Query(self.on_query_reply(tree, reply)),
            FeedRecord::BanksReply(reply) => {
                let outcome = tree.on_banks_reply(reply);
                match &outcome {
                    BanksOutcome::Complete(Some(advance)) => self.on_root(tree, advance),
                    BanksOutcome::Complete(None) => self.purge(tree),
                    _ => {}
                }
                Applied::Banks(outcome)
            }
            // A `CHANGED_REPLY` names accounts without their data: nothing
            // of it is a version.
            FeedRecord::BankStatus(_)
            | FeedRecord::InjectResult(_)
            | FeedRecord::DeshredTx(_)
            | FeedRecord::DeshredWireTx(_)
            | FeedRecord::ChangedReply(_)
            | FeedRecord::CaughtUp(_) => Applied::Ignored,
        }
    }

    /// A `TX_COMMIT`: every listed write, at the record's `commit_seq`.
    pub fn on_tx_commit(&mut self, tree: &BankTree, commit: &TxCommitView<'_>) {
        self.on_tx_commit_filtered(tree, commit, |_, _, _| true);
    }

    /// A `TX_COMMIT`: every listed write accepted by
    /// `keep_write(pubkey, write, is_existing)`, at the record's `commit_seq`.
    ///
    /// Writes rejected by `keep_write` are skipped without incrementing
    /// [`VersionStats::overflows`] and without marking the bank truncated.
    pub fn on_tx_commit_filtered<F>(
        &mut self,
        tree: &BankTree,
        commit: &TxCommitView<'_>,
        mut keep_write: F,
    ) where
        F: FnMut(&Pubkey, &AccountWriteView<'_>, bool) -> bool,
    {
        let prefix = commit.fixed.prefix;
        if commit.fixed.writes_truncated() {
            // An unlisted write can be of any account of this bank.
            self.damage_bank(tree, prefix.bank_id, prefix.slot);
        }
        let ambiguous = commit.fixed.body_omitted();
        for write in commit.writes() {
            self.write(tree, &prefix, &write, ambiguous, true, &mut keep_write);
        }
    }

    /// An `ACCOUNT_WRITE` (a standalone store).
    pub fn on_account_write(&mut self, tree: &BankTree, record: &AccountWriteRecord<'_>) {
        self.on_account_write_filtered(tree, record, |_, _, _| true);
    }

    /// An `ACCOUNT_WRITE` (a standalone store), stored only if
    /// `keep_write(pubkey, write, is_existing)` returns `true`.
    ///
    /// A write rejected by `keep_write` is skipped without incrementing
    /// [`VersionStats::overflows`] and without marking the bank truncated.
    pub fn on_account_write_filtered<F>(
        &mut self,
        tree: &BankTree,
        record: &AccountWriteRecord<'_>,
        mut keep_write: F,
    ) where
        F: FnMut(&Pubkey, &AccountWriteView<'_>, bool) -> bool,
    {
        self.write(
            tree,
            &record.prefix,
            &record.write,
            false,
            false,
            &mut keep_write,
        );
    }

    /// Safely evicts one account from the mirror, returning `true` if it was
    /// removed.
    ///
    /// Eviction recycles allocated data buffers back into the mirror's buffer
    /// pool, cleans up per-account anchor and place index entries, never marks
    /// any bank truncated, and never evicts a key referenced by an active
    /// pending query. Subsequent [`Self::resolve`] calls for an evicted key
    /// return `Resolved { version: None, trusted: false }`.
    pub fn forget(&mut self, key: &Pubkey) -> bool {
        if self.is_pending_key(key) {
            return false;
        }
        let Some(handle) = self.store.find(key) else {
            return false;
        };
        self.evict_handle(handle)
    }

    /// Retains only accounts for which
    /// `keep(pubkey, newest_slot, latest_state)` returns `true`, returning the
    /// number of evicted accounts.
    ///
    /// Keys referenced by an active pending query are always retained
    /// regardless of `keep`. Eviction recycles allocated data buffers, cleans
    /// up per-account anchor and place index entries, and never marks any bank
    /// truncated.
    pub fn retain_accounts<F>(&mut self, mut keep: F) -> usize
    where
        F: FnMut(&Pubkey, Option<u64>, Option<&AccountState>) -> bool,
    {
        if self.store.len() == 0 {
            return 0;
        }
        let pending_keys: Option<HashSet<Pubkey>> = (!self.pending.is_empty()).then(|| {
            self.pending
                .values()
                .flat_map(|pending| pending.keys.iter().copied())
                .collect()
        });
        let mut evicted = 0usize;
        let entries = self.store.entries();
        for handle in 0..entries {
            let should_keep = {
                let Some(account) = self.store.get(handle) else {
                    continue;
                };
                let key = account.key();
                if pending_keys.as_ref().is_some_and(|keys| keys.contains(key)) {
                    continue;
                }
                let (newest_slot, latest_state) = account.latest_summary();
                keep(key, newest_slot, latest_state)
            };
            if !should_keep && self.evict_handle(handle) {
                evicted = evicted.saturating_add(1);
            }
        }
        evicted
    }

    fn is_pending_key(&self, key: &Pubkey) -> bool {
        self.pending
            .values()
            .any(|pending| pending.keys.contains(key))
    }

    fn evict_handle(&mut self, handle: usize) -> bool {
        self.store
            .evict(handle, &mut self.anchors, &mut self.buffers)
    }

    /// The module sent a `Subscribe` with this `sub_version` and these
    /// owner programs; use a new version for every send. Until the
    /// `SUBSCRIPTION_ACTIVE` with the same version arrives the filter in
    /// force is unknown: nothing is trusted, no baseline can be read and
    /// pending queries are void.
    ///
    /// `owner_programs` must be the owner programs of that `Subscribe` and
    /// nothing else: an account is trusted beyond the bank it was read
    /// from only while one of them owns it. Accounts that the subscription
    /// names by key are not to be listed here.
    pub fn on_subscribe_sent(&mut self, sub_version: u64, owner_programs: &[Pubkey]) {
        self.owners.clear();
        self.owners.extend_from_slice(owner_programs);
        self.owners.sort_unstable();
        self.owners.dedup();
        self.expected_sub = Some(sub_version);
        self.active = false;
        self.pending.clear();
    }

    /// A `SUBSCRIPTION_ACTIVE`. Unless it carries the `sub_version` of the
    /// last `Subscribe` sent it is ignored and `false` is returned.
    /// Otherwise it is the barrier of the current subscription: baselines
    /// read before it are retired, pending queries are void and banks
    /// created before it are incomplete.
    pub fn on_subscription_active(&mut self, record: &SubscriptionActive) -> bool {
        if self.expected_sub != Some(record.sub_version) {
            return false;
        }
        self.active = true;
        self.barrier = self.barrier.saturating_add(1);
        self.raise_horizon(record.prefix.publish_ns);
        self.pending.clear();
        true
    }

    /// Account writes were lost at `loss_ns` (the `LOSS` record's
    /// `publish_ns`; 0 is taken as "time unknown" and distrusts every bank
    /// from then on).
    pub fn on_account_loss(&mut self, loss_ns: u64) {
        self.losses = self.losses.saturating_add(1);
        self.raise_horizon(loss_ns);
    }

    /// Reply records were lost: every pending query is void.
    pub fn on_reply_loss(&mut self, tree: &mut BankTree) {
        self.pending.clear();
        tree.abort_banks_query();
    }

    /// A cause-3 loss at `loss_ns` (design 19.3): one loss of events and of
    /// account writes together. The tree is distrusted, and one account
    /// loss is counted with the time horizon raised as for any account
    /// loss. A new fault epoch retires every exact read and anchor taken
    /// before, also at the root and below it, and every pending query of
    /// both kinds is void at once. Trust needs both a complete `GetBanks`
    /// and exact reads issued after this; neither alone, and no write or
    /// `created` event, restores it.
    pub fn on_contention_loss(&mut self, tree: &mut BankTree, loss_ns: u64) {
        tree.on_loss();
        self.on_account_loss(loss_ns);
        self.epoch = self.epoch.saturating_add(1);
        self.pending.clear();
    }

    /// Under what an exact read taken now counts.
    fn provenance(&self) -> Provenance {
        Provenance {
            barrier: self.barrier,
            epoch: self.epoch,
        }
    }

    fn raise_horizon(&mut self, ns: u64) {
        let ns = if ns == 0 { u64::MAX } else { ns };
        self.horizon_ns = self.horizon_ns.max(ns);
    }

    /// A write of `bank_id` is not in the mirror: its feed is incomplete
    /// for every account.
    ///
    /// Above the root the bank is remembered; the set is bounded and ids
    /// forced out of it fall under a floor below which every bank counts as
    /// incomplete. At or below the root the write may be missing from any
    /// base, so every anchor goes except a baseline read from that bank or
    /// a later one, which contains the write.
    ///
    /// The bank is classified by id and `slot`: a bank provably gone (at or
    /// below the root's slot and not the root) takes no marker and cannot
    /// move the floor. A marker keeps the slot, so that it is dropped as
    /// soon as the root passes it.
    fn damage_bank(&mut self, tree: &BankTree, bank_id: u64, slot: u64) {
        match tree.state_at(bank_id, slot) {
            BankState::Removed => {}
            BankState::Root | BankState::Compacted | BankState::Stale => {
                self.anchors.damage(bank_id);
            }
            BankState::Live | BankState::Frozen | BankState::Unknown => {
                self.holds_for(tree);
                if let Some(old_slot) = self.truncated.insert(bank_id, slot)
                    && old_slot != slot
                {
                    self.truncated_places.remove((bank_id, old_slot));
                }
                self.truncated_places.insert((bank_id, slot), ());
                while self.truncated.len() > MAX_TRUNCATED_BANKS {
                    let Some((evicted, evicted_slot)) = self.truncated.pop_first() else {
                        break;
                    };
                    self.truncated_places.remove((evicted, evicted_slot));
                    self.truncated_floor = self.truncated_floor.max(Some(evicted));
                }
            }
        }
    }

    /// Something is about to be held because its bank is not gone in `tree`
    /// as it is now. In the state that everything else was last judged by it
    /// may be.
    fn holds_for(&mut self, tree: &BankTree) {
        if self.synced != Some(tree.stamp()) {
            self.synced = None;
        }
    }

    fn complete(&self, bank_id: u64, created_ns: u64) -> bool {
        created_ns > self.horizon_ns
            && self.truncated_floor.is_none_or(|floor| bank_id > floor)
            && !self.truncated.contains_key(&bank_id)
    }

    fn write<F>(
        &mut self,
        tree: &BankTree,
        prefix: &FeedPrefix,
        write: &AccountWriteView<'_>,
        ambiguous: bool,
        commit: bool,
        keep_write: &mut F,
    ) where
        F: FnMut(&Pubkey, &AccountWriteView<'_>, bool) -> bool,
    {
        let key = write.fixed.pubkey;
        let known = self.store.find(&key);
        if !keep_write(&key, write, known.is_some()) {
            return;
        }
        let bank = prefix.bank_id;
        // By id and slot: a late write of a bank at or below the root's slot
        // that is not the root is of a bank gone for good.
        let bank_state = tree.state_at(bank, prefix.slot);
        let stale = bank_state == BankState::Stale;
        if bank_state == BankState::Removed || stale {
            self.stats.stale_writes = self.stats.stale_writes.saturating_add(1);
        }
        if bank_state == BankState::Removed || (stale && known.is_none()) {
            return;
        }
        let (state, short) = state_of(&mut self.buffers, write);
        let new = Version {
            bank_id: bank,
            slot: prefix.slot,
            commit_seq: prefix.commit_seq,
            state,
            damaged: short || ambiguous,
            exact: None,
            full: commit && !short && !ambiguous,
        };
        let kept = match known.or_else(|| self.open(key)) {
            None => false,
            Some(handle) => match bank_state {
                BankState::Root | BankState::Compacted | BankState::Stale => {
                    self.write_base(handle, new, stale);
                    true
                }
                _ => self.write_version(tree, handle, new),
            },
        };
        if !kept {
            // A write that is not kept is an unlisted write of its bank.
            self.stats.overflows = self.stats.overflows.saturating_add(1);
            self.damage_bank(tree, bank, prefix.slot);
        }
    }

    /// Starts an account that is not held, if there is room for it.
    fn open(&mut self, key: Pubkey) -> Option<usize> {
        (self.store.len() < self.limits.max_accounts).then(|| self.store.open(key))
    }

    /// A write of a bank at or below the root. Ancestors of the root are
    /// ordered by their ids; a bank that is not known to be one (`stale`)
    /// cannot be ordered against the base at all.
    fn write_base(&mut self, handle: usize, new: Version, stale: bool) {
        let (current, losses) = (self.provenance(), self.losses);
        let bank = new.bank_id;
        let Some(account) = self.store.get_mut(handle) else {
            return;
        };
        let mut anchor = self.anchors.effective(account.anchor);
        // A baseline read from this bank or a later one already contains
        // the write.
        let covered = anchor.is_some_and(|anchor| anchor.bank >= bank);
        match account.base.as_mut() {
            None if !stale => account.base = Some(new),
            Some(base) if !stale && bank == base.bank_id => {
                merge(base, new, &mut self.stats);
                if base.damaged {
                    anchor = None;
                }
            }
            Some(base) if !stale && bank > base.bank_id => {
                anchor = extend(anchor, !new.damaged, current, losses);
                *base = new;
            }
            // An older bank than the base's: the value stands, but an
            // incomplete write of the account there is not repaired by the
            // later one.
            _ => {
                if !covered && (stale || new.damaged) {
                    anchor = None;
                }
            }
        }
        self.anchors.set(&mut account.anchor, anchor);
        self.store.check_empty(handle);
    }

    /// A write of a bank above the root. Returns whether there was room.
    fn write_version(&mut self, tree: &BankTree, handle: usize, new: Version) -> bool {
        self.holds_for(tree);
        let bank = new.bank_id;
        if self.store.has_version(handle, bank) {
            self.store
                .change_version(handle, bank, |old| merge(old, new, &mut self.stats));
        } else if self.store.version_count(handle) < self.limits.max_versions_per_account {
            self.store.add_version(handle, new);
        } else {
            self.store.check_empty(handle);
            return false;
        }
        true
    }

    /// Drops the versions of banks that are gone (removed, or at or below
    /// the root) and accounts with nothing left. [`Self::apply`] calls this
    /// when the tree removes banks.
    ///
    /// Banks are judged by id and slot: the versions of a bank known only
    /// from writes go once the root passes its slot, even if its `discarded`
    /// event was lost.
    pub fn purge(&mut self, tree: &BankTree) {
        self.store.purge(tree, self.synced, &mut self.buffers);
        for ((bank, _), ()) in self.truncated_places.take_gone(tree, self.synced) {
            self.truncated.remove(&bank);
        }
        self.synced = Some(tree.stamp());
    }

    /// The root moved: folds the versions of the banks on the path into the
    /// base and drops versions of banks that are gone. [`Self::apply`]
    /// calls this.
    pub fn on_root(&mut self, tree: &BankTree, advance: &RootAdvance) {
        let (current, losses) = (self.provenance(), self.losses);
        let path: Vec<(u64, bool)> = advance
            .path
            .iter()
            .map(|(bank, created_ns)| (*bank, self.complete(*bank, *created_ns)))
            .collect();
        if !advance.connected {
            self.anchors.break_all();
        }
        for (bank, complete) in path {
            // This extends the anchors of all accounts that the bank did not
            // write. Those that it wrote follow one by one.
            let before = self.anchors.fold(complete, current, losses);
            for handle in self.store.take_bank(bank) {
                let Some(account) = self.store.get_mut(handle) else {
                    continue;
                };
                let Some(version) = account.take(bank) else {
                    continue;
                };
                let anchor = if version.exact == Some(current) {
                    Some(Anchor {
                        read: current,
                        bank,
                        carried: None,
                    })
                } else if complete && feed_baseline(&self.owners, &version) {
                    // A baseline of the feed holds from its `commit_seq`
                    // on, not for the whole bank: it contains every write
                    // of the bank's ancestors, so it is anchored one bank
                    // below, and a late damage of this bank still ends it.
                    // Like a carried anchor it lasts until the next loss.
                    bank.checked_sub(1).map(|below| Anchor {
                        read: current,
                        bank: below,
                        carried: Some(losses),
                    })
                } else {
                    let anchor = self.anchors.effective_before(&before, account.anchor);
                    extend(anchor, complete && !version.damaged, current, losses)
                };
                self.anchors.set(&mut account.anchor, anchor);
                self.buffers.keep_data(account.base.replace(version));
            }
        }
        self.purge(tree);
    }

    /// Announces a `GetAccounts` query for `keys` in `bank`
    /// (`(slot, bank_id)`), or in the current root with `None`. Call it
    /// before the host call and [`Self::abort_query`] if the host refuses.
    /// `query_id` must be above every id announced before, so that a late
    /// reply to a query that a barrier or a loss voided cannot pass for a
    /// newer one.
    pub fn begin_query(
        &mut self,
        query_id: u64,
        bank: Option<(u64, u64)>,
        keys: &[Pubkey],
    ) -> Result<(), QueryError> {
        if !self.active {
            return Err(QueryError::Inactive);
        }
        if keys.is_empty() || keys.len() > usize::from(MAX_QUERY_KEYS) {
            return Err(QueryError::Keys);
        }
        if self.last_query_id.is_some_and(|last| query_id <= last) {
            return Err(QueryError::StaleId);
        }
        if self.pending.len() >= self.limits.max_pending_queries {
            return Err(QueryError::TooManyPending);
        }
        self.last_query_id = Some(query_id);
        self.pending.insert(
            query_id,
            PendingQuery {
                bank,
                keys: keys.to_vec(),
                staged: Vec::new(),
            },
        );
        Ok(())
    }

    /// Forgets a query: the host refused it or the module gave up on it. A
    /// reply that still arrives is ignored.
    pub fn abort_query(&mut self, query_id: u64) {
        self.pending.remove(&query_id);
    }

    /// Applies one `QUERY_REPLY` record. Baselines are installed only when
    /// the last record of a complete reply arrives, all at once.
    pub fn on_query_reply(&mut self, tree: &BankTree, reply: &QueryReplyView<'_>) -> QueryOutcome {
        let fixed = &reply.fixed;
        // A pending query was announced after the last barrier and the last
        // fault (both void every pending query), so its reply counts as of
        // now.
        let current = self.provenance();
        let Some(pending) = self.pending.get_mut(&fixed.query_id) else {
            return QueryOutcome::Unknown;
        };
        let named = (fixed.prefix.slot, fixed.prefix.bank_id);
        let mut reject = if fixed.aborted() {
            Some(QueryReject::Aborted)
        } else if fixed.bank_not_found() {
            Some(QueryReject::BankNotFound)
        } else if fixed.bank_passed() {
            Some(QueryReject::BankPassed)
        } else if !fixed.frozen() || fixed.live() {
            Some(QueryReject::NotFrozen)
        } else if *pending.bank.get_or_insert(named) != named {
            Some(QueryReject::Mismatch)
        } else {
            None
        };
        if reject.is_none() {
            for account in reply.accounts() {
                if pending.keys.get(pending.staged.len()) != Some(&account.fixed.pubkey) {
                    reject = Some(QueryReject::Mismatch);
                    break;
                }
                let (state, short) = state_of(&mut self.buffers, &account);
                pending.staged.push(Version {
                    bank_id: named.1,
                    slot: named.0,
                    commit_seq: fixed.prefix.commit_seq,
                    state,
                    damaged: short,
                    exact: (!short).then_some(current),
                    full: false,
                });
            }
        }
        if reject.is_none() && !fixed.more() && pending.staged.len() != pending.keys.len() {
            reject = Some(QueryReject::Incomplete);
        }
        if reject.is_none() && fixed.more() {
            return QueryOutcome::Pending;
        }
        let Some(done) = self.pending.remove(&fixed.query_id) else {
            return QueryOutcome::Unknown;
        };
        if let Some(reject) = reject {
            return QueryOutcome::Rejected(reject);
        }
        let bank_state = tree.state_at(named.1, named.0);
        if matches!(
            bank_state,
            BankState::Removed | BankState::Compacted | BankState::Stale
        ) {
            return QueryOutcome::Rejected(QueryReject::BankGone);
        }
        // An account that came back incomplete is installed too, as a
        // damaged version: what the module held for it in this bank is
        // superseded by a view that is explicitly not trusted.
        let mut baselines = 0usize;
        let mut unplaced = false;
        for (key, version) in done.keys.into_iter().zip(done.staged) {
            let exact = version.exact.is_some();
            let Some(handle) = self.store.find(&key).or_else(|| self.open(key)) else {
                // An account that is not held is not trusted anywhere.
                self.stats.overflows = self.stats.overflows.saturating_add(1);
                continue;
            };
            if bank_state == BankState::Root {
                if let Some(account) = self.store.get_mut(handle) {
                    let anchor = exact.then_some(Anchor {
                        read: current,
                        bank: named.1,
                        carried: None,
                    });
                    self.anchors.set(&mut account.anchor, anchor);
                    account.base = Some(version);
                    self.store.check_empty(handle);
                }
            } else if self.store.has_version(handle, named.1) {
                self.holds_for(tree);
                self.store
                    .change_version(handle, named.1, |old| *old = version);
            } else if self.store.version_count(handle) < self.limits.max_versions_per_account {
                self.holds_for(tree);
                self.store.add_version(handle, version);
            } else {
                self.store.check_empty(handle);
                self.stats.overflows = self.stats.overflows.saturating_add(1);
                unplaced |= !exact;
                continue;
            }
            if exact {
                baselines = baselines.saturating_add(1);
            }
        }
        if unplaced {
            // The marker did not fit: distrust the bank as a whole.
            self.damage_bank(tree, named.1, named.0);
        }
        QueryOutcome::Complete {
            bank: named,
            baselines,
        }
    }

    /// The state of `account` as of `target_bank`: the nearest version on
    /// the bank's ancestry, and whether it is trusted. No version is
    /// returned for a bank that is unknown, removed or below the root.
    ///
    /// Every bank from the target down to the one that supplies trust (an
    /// exact read of the current provenance, a baseline of the feed, or the
    /// root's anchor) must have known ancestry
    /// ([`BankTree::ancestry_known`], design 18.2); what lies beyond a
    /// baseline need not be known. For [`SYSVAR_RECENT_BLOCKHASHES`], which
    /// the feed never carries, only an exact read at the target bank itself
    /// is trusted.
    ///
    /// The owner condition applies on top: unless the version is an exact
    /// read at the target bank itself, it is trusted only if a subscribed
    /// owner program owns the account. A closed or missing account is taken
    /// as [`Absent::AnyoneCreates`]; see [`Self::resolve_with`].
    pub fn resolve(&self, tree: &BankTree, key: &Pubkey, target_bank: u64) -> Resolved<'_> {
        self.resolve_with(tree, key, target_bank, Absent::AnyoneCreates)
    }

    /// [`Self::resolve`], with what the module knows of an account that
    /// turns out closed or missing. With [`Absent::SubscribedCreates`] such
    /// a view is trusted along a complete path; say so only for an address
    /// that nothing but a subscribed owner program can make into an account
    /// the module would use.
    pub fn resolve_with(
        &self,
        tree: &BankTree,
        key: &Pubkey,
        target_bank: u64,
        absent: Absent,
    ) -> Resolved<'_> {
        let only_at_target = *key == SYSVAR_RECENT_BLOCKHASHES;
        let resolved = self.resolve_path(tree, key, target_bank, only_at_target);
        let Some(version) = resolved.version else {
            return resolved;
        };
        let read_here = version.exact == Some(self.provenance()) && version.bank_id == target_bank;
        let owner_holds = match version.state {
            AccountState::Present { .. } => subscribed_owner(&self.owners, version),
            AccountState::Closed | AccountState::Missing => absent == Absent::SubscribedCreates,
        };
        Resolved {
            version: resolved.version,
            trusted: resolved.trusted && (read_here || owner_holds),
        }
    }

    /// What is known of `account` as of `target_bank`: the nearest version,
    /// with `trusted` saying that the mirror holds the whole path from a
    /// baseline to the target. Unlike [`Self::resolve`] this does not ask
    /// who owns the account, so it is for a module's books: whether an
    /// account has to be read again, and whether an account that an owner
    /// program may own was there at the root. The state of an account of
    /// another owner may have changed since; nothing is to be computed
    /// from it.
    pub fn known_at(&self, tree: &BankTree, key: &Pubkey, target_bank: u64) -> Resolved<'_> {
        self.resolve_path(tree, key, target_bank, false)
    }

    /// The versions of `account` in the banks above the root that are not
    /// gone, by ascending bank id: what the records of those banks said of
    /// it so far, on every fork. A module that drops what it keeps about an
    /// account that is gone at the root looks here first: a bank above may
    /// have made it again.
    pub fn versions_above<'a>(
        &'a self,
        tree: &'a BankTree,
        key: &Pubkey,
    ) -> impl Iterator<Item = &'a Version> {
        self.store
            .account(key)
            .into_iter()
            .flat_map(|account| account.versions())
            .filter(|version| {
                matches!(
                    tree.state_at(version.bank_id, version.slot),
                    BankState::Live | BankState::Frozen | BankState::Unknown
                )
            })
    }

    /// The path rule alone, without the owner condition: the nearest
    /// version, and whether a baseline is reached through complete banks.
    /// `only_at_target`: only an exact read at the target bank counts.
    fn resolve_path(
        &self,
        tree: &BankTree,
        key: &Pubkey,
        target_bank: u64,
        only_at_target: bool,
    ) -> Resolved<'_> {
        let current = self.provenance();
        let account = self.store.account(key);
        let mut found: Option<&Version> = None;
        let mut trusted = self.active && tree.is_trusted();
        let mut bank = target_bank;
        for _ in 0..=tree.len() {
            let at_target = bank == target_bank;
            match tree.state(bank) {
                BankState::Root => {
                    let base = account.and_then(|account| account.base.as_ref());
                    let anchored = if only_at_target {
                        at_target
                            && base.is_some_and(|base| {
                                base.bank_id == bank && base.exact == Some(current)
                            })
                    } else {
                        account
                            .and_then(|account| self.anchors.effective(account.anchor))
                            .is_some_and(|anchor| anchor.valid(current, self.losses))
                    };
                    found = found.or(base);
                    return Resolved {
                        version: found,
                        trusted: trusted && anchored && tree.ancestry_known(bank),
                    };
                }
                BankState::Live | BankState::Frozen => {
                    let version = account.and_then(|account| account.version(bank));
                    found = found.or(version);
                    trusted &= tree.ancestry_known(bank);
                    if version.is_some_and(|version| version.exact == Some(current)) {
                        return Resolved {
                            version: found,
                            trusted: trusted && (at_target || !only_at_target),
                        };
                    }
                    let Some(info) = tree.get(bank) else {
                        break;
                    };
                    let complete = self.complete(bank, info.created_ns);
                    if complete
                        && !only_at_target
                        && version.is_some_and(|version| feed_baseline(&self.owners, version))
                    {
                        // A baseline of the feed: the retained write holds
                        // from its `commit_seq` on, whatever was short
                        // before it in this bank.
                        return Resolved {
                            version: found,
                            trusted,
                        };
                    }
                    trusted &= !only_at_target
                        && complete
                        && version.is_none_or(|version| !version.damaged);
                    match info.parent {
                        Some(parent) => bank = parent,
                        None => break,
                    }
                }
                BankState::Compacted
                | BankState::Removed
                | BankState::Stale
                | BankState::Unknown => break,
            }
        }
        Resolved {
            version: found,
            trusted: false,
        }
    }

    /// Checks all that is indexed, counted or held twice.
    #[cfg(all(test, not(loom)))]
    fn audit(&self) {
        self.store.audit();
        self.buffers.audit();
        self.anchors.audit(self.store.anchors());
        self.truncated_places.audit();
        let places = self.truncated_places.iter().map(|(place, ())| place);
        assert!(
            places.eq(self.truncated.iter().map(|(bank, slot)| (*bank, *slot))),
            "damage markers"
        );
    }

    /// What was looked at one by one since the last call.
    #[cfg(all(test, not(loom)))]
    fn take_steps(&self) -> u64 {
        self.store
            .take_steps()
            .saturating_add(self.anchors.take_steps())
            .saturating_add(self.truncated_places.take_steps())
    }
}

#[cfg(all(test, not(loom)))]
mod cost_tests;
#[cfg(all(test, not(loom)))]
mod differential;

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
        crate::{
            bank_tree::tests::{Listed, banks_reply, created, lifecycle},
            wire::{
                ACCT_CLOSED, ACCT_DATA_OMITTED, ACCT_DATA_TRUNCATED, ACCT_MISSING, AccountWrite,
                BankEventKind, BanksReplyView, Framing, KIND_BANK_EVENT, KIND_QUERY_REPLY, Loss,
                LossCauseCode, QueryReply, QueryReplyEncoder, REPLY_ABORTED, REPLY_BANK_NOT_FOUND,
                REPLY_BANK_PASSED, REPLY_FROZEN, REPLY_LIVE, REPLY_MORE, TX_WRITES_TRUNCATED,
                TxBody, TxCommit, TxCommitEncoder, WireError, encode_account_write,
            },
        },
    };

    const OWNER: Pubkey = [0xAA; 32];
    /// A program that no test subscribes to.
    const OTHER_OWNER: Pubkey = [0xBB; 32];
    const A: Pubkey = [1; 32];
    const B: Pubkey = [2; 32];
    const C: Pubkey = [3; 32];
    /// The query-response ring in these tests.
    const K: u32 = 8;

    /// One account of a record: key, lamports, the copied data, flags and
    /// the real data length.
    #[derive(Clone, Copy)]
    struct Acct {
        key: Pubkey,
        owner: Pubkey,
        lamports: u64,
        data: &'static [u8],
        flags: u32,
        data_len: u32,
    }

    fn full(key: Pubkey, lamports: u64, data: &'static [u8]) -> Acct {
        Acct {
            key,
            owner: OWNER,
            lamports,
            data,
            flags: 0,
            data_len: data.len() as u32,
        }
    }

    /// [`full`], owned by a program that is not subscribed.
    fn foreign(key: Pubkey, lamports: u64, data: &'static [u8]) -> Acct {
        Acct {
            owner: OTHER_OWNER,
            ..full(key, lamports, data)
        }
    }

    fn flagged(key: Pubkey, flags: u32, data_len: u32) -> Acct {
        Acct {
            key,
            owner: OWNER,
            lamports: if flags & (ACCT_CLOSED | ACCT_MISSING) != 0 {
                0
            } else {
                5
            },
            data: b"",
            flags,
            data_len,
        }
    }

    fn fixed(acct: &Acct) -> AccountWrite {
        AccountWrite {
            pubkey: acct.key,
            owner: acct.owner,
            lamports: acct.lamports,
            data_len: acct.data_len,
            acct_flags: acct.flags,
            ..AccountWrite::ZERO
        }
    }

    fn prefix((slot, bank_id): (u64, u64), commit_seq: u64, publish_ns: u64) -> FeedPrefix {
        FeedPrefix {
            publish_ns,
            slot,
            bank_id,
            commit_seq,
        }
    }

    struct Rig {
        tree: BankTree,
        versions: AccountVersions,
    }

    impl Rig {
        /// Root `(100, 10)`, known from a complete `GetBanks` reply (an
        /// authoritative root, design 18.2), and a subscription active
        /// since 500 ns.
        ///
        /// It subscribes to no owner program, and [`Rig::resolve`] asks for
        /// the path rule alone: the tests of that rule are about exact
        /// reads and complete paths, whoever owns the account. The owner
        /// condition and the baselines of the feed have a rig of their
        /// own, [`Rig::subscribed`].
        fn new() -> Self {
            Self::with_limits(VersionLimits::default())
        }

        fn with_limits(limits: VersionLimits) -> Self {
            Self::with(limits, &[])
        }

        /// The same with [`OWNER`] as the one subscribed owner program. Use
        /// [`Rig::view`] with it.
        fn subscribed() -> Self {
            Self::with(VersionLimits::default(), &[OWNER])
        }

        fn with(limits: VersionLimits, owners: &[Pubkey]) -> Self {
            let mut rig = Self {
                tree: BankTree::new(),
                versions: AccountVersions::with_limits(limits),
            };
            rig.seed_root(1, ROOT, &[]);
            rig.versions.on_subscribe_sent(1, owners);
            assert_eq!(rig.active(1, 500), Applied::State);
            rig
        }

        /// What a module gets: `(lamports, trusted)` by
        /// [`AccountVersions::resolve`]; no lamports for an account that is
        /// closed or missing.
        fn view(&self, key: Pubkey, bank: u64) -> (Option<u64>, bool) {
            Self::summary(self.versions.resolve(&self.tree, &key, bank))
        }

        /// [`Rig::view`] for an address that only a subscribed program can
        /// create.
        fn view_derived(&self, key: Pubkey, bank: u64) -> (Option<u64>, bool) {
            let absent = Absent::SubscribedCreates;
            Self::summary(self.versions.resolve_with(&self.tree, &key, bank, absent))
        }

        fn summary(resolved: Resolved<'_>) -> (Option<u64>, bool) {
            let lamports = match &resolved.version.expect("no version").state {
                AccountState::Present { lamports, .. } => Some(*lamports),
                AccountState::Closed | AccountState::Missing => None,
            };
            (lamports, resolved.trusted)
        }

        /// A complete `GetBanks` reply naming `root` and listing it and
        /// `banks`, to a query announced just before.
        fn seed_root(&mut self, query_id: u64, root: (u64, u64), banks: &[Listed]) -> Applied {
            assert!(self.tree.begin_banks_query(query_id, 0));
            let mut listed = vec![(root.0, root.1, root.0 - 1, root.1 - 1, true)];
            listed.extend_from_slice(banks);
            let bytes = banks_reply(query_id, root, 0, &listed);
            let view = BanksReplyView::parse(&bytes, Framing::Exact).unwrap();
            let applied = self.apply(&FeedRecord::BanksReply(view));
            assert!(
                matches!(applied, Applied::Banks(BanksOutcome::Complete(_))),
                "{applied:?}"
            );
            assert!(self.tree.ancestry_known(root.1));
            applied
        }

        fn apply(&mut self, record: &FeedRecord<'_>) -> Applied {
            self.versions.apply(&mut self.tree, record, Some(K))
        }

        fn event(&mut self, event: crate::wire::BankEvent) {
            // Through the encoded record, as a module receives it.
            let mut buf = [0u8; 64];
            let len = event.encode(&mut buf).unwrap();
            let record =
                FeedRecord::parse_framed(KIND_BANK_EVENT, &buf[..len], Framing::Exact).unwrap();
            assert_eq!(self.apply(&record), Applied::State);
        }

        fn create(&mut self, bank: (u64, u64), parent: (u64, u64), ns: u64) {
            self.event(created(bank, parent, ns));
        }

        fn active(&mut self, sub_version: u64, ns: u64) -> Applied {
            let record = SubscriptionActive {
                prefix: prefix((0, 0), 0, ns),
                sub_version,
            };
            self.apply(&FeedRecord::SubscriptionActive(record))
        }

        fn loss(&mut self, ring_id: u32, ns: u64) -> Applied {
            let loss = Loss::synthesised(ns, ring_id, LossCauseCode::RingFullOrGap, 1);
            self.apply(&FeedRecord::Loss(loss))
        }

        /// A `TX_COMMIT` with a body, unless `tx_flags` says otherwise.
        fn commit_flags(
            &mut self,
            bank: (u64, u64),
            seq: u64,
            tx_flags: u8,
            body: bool,
            accts: &[Acct],
        ) {
            let mut buf = vec![0u8; 4096];
            let fixed_part = TxCommit {
                prefix: prefix(bank, seq, 1),
                ..TxCommit::ZERO
            };
            let mut encoder = TxCommitEncoder::new(&mut buf, &fixed_part).unwrap();
            if body {
                encoder.body(&TxBody::ZERO, |_| Ok(())).unwrap();
            }
            for acct in accts {
                encoder.write(&fixed(acct), acct.data).unwrap();
            }
            if tx_flags & TX_WRITES_TRUNCATED != 0 {
                encoder.mark_writes_truncated();
            }
            let len = encoder.finish().unwrap();
            let view = TxCommitView::parse(&buf[..len], Framing::Exact).unwrap();
            assert_eq!(self.apply(&FeedRecord::TxCommit(view)), Applied::State);
        }

        fn commit(&mut self, bank: (u64, u64), seq: u64, accts: &[Acct]) {
            self.commit_flags(bank, seq, 0, true, accts);
        }

        fn store(&mut self, bank: (u64, u64), seq: u64, acct: Acct) {
            let mut buf = vec![0u8; 1024];
            let len =
                encode_account_write(&mut buf, &prefix(bank, seq, 1), &fixed(&acct), acct.data)
                    .unwrap();
            let record = AccountWriteRecord::parse(&buf[..len], Framing::Exact).unwrap();
            self.apply(&FeedRecord::AccountWrite(record));
        }

        fn reply(
            &mut self,
            query_id: u64,
            bank: (u64, u64),
            flags: u8,
            accts: &[Acct],
        ) -> QueryOutcome {
            let mut buf = vec![0u8; 4096];
            let fixed_part = QueryReply {
                prefix: prefix(bank, 1_000, 1),
                query_id,
                reply_flags: flags,
                ..QueryReply::ZERO
            };
            let mut encoder = QueryReplyEncoder::new(&mut buf, &fixed_part).unwrap();
            for acct in accts {
                encoder.account(&fixed(acct), acct.data).unwrap();
            }
            let len = encoder.finish().unwrap();
            let view = QueryReplyView::parse(&buf[..len], Framing::Exact).unwrap();
            match self.apply(&FeedRecord::QueryReply(view)) {
                Applied::Query(outcome) => outcome,
                other => panic!("unexpected {other:?}"),
            }
        }

        /// Reads `accts` as baselines from the frozen `bank`.
        fn baseline(&mut self, query_id: u64, bank: (u64, u64), accts: &[Acct]) {
            let keys: Vec<Pubkey> = accts.iter().map(|acct| acct.key).collect();
            self.versions
                .begin_query(query_id, Some(bank), &keys)
                .unwrap();
            assert_eq!(
                self.reply(query_id, bank, REPLY_FROZEN, accts),
                QueryOutcome::Complete {
                    bank,
                    baselines: accts.len(),
                }
            );
        }

        /// The path rule alone; see [`Rig::new`].
        fn resolve(&self, key: Pubkey, bank: u64) -> Resolved<'_> {
            self.versions
                .resolve_path(&self.tree, &key, bank, key == SYSVAR_RECENT_BLOCKHASHES)
        }

        /// `(lamports, trusted)` of a present account.
        fn lamports(&self, key: Pubkey, bank: u64) -> (u64, bool) {
            let resolved = self.resolve(key, bank);
            match &resolved.version.expect("no version").state {
                AccountState::Present { lamports, .. } => (*lamports, resolved.trusted),
                other => panic!("not present: {other:?}"),
            }
        }

        fn trusted(&self, key: Pubkey, bank: u64) -> bool {
            self.resolve(key, bank).trusted
        }
    }

    const ROOT: (u64, u64) = (100, 10);

    #[test]
    fn highest_commit_seq_wins_in_any_arrival_order() {
        let mut rig = Rig::new();
        rig.create((101, 11), ROOT, 1_000);
        // One batch: the same key written three times, delivered in order.
        rig.commit((101, 11), 5, &[full(A, 50, b"five")]);
        rig.commit((101, 11), 6, &[full(A, 60, b"six")]);
        rig.commit((101, 11), 7, &[full(A, 70, b"seven")]);
        assert_eq!(rig.lamports(A, 11).0, 70);
        assert_eq!(rig.versions.stats().reordered, 0);

        // Another key, delivered newest first across rings.
        rig.commit((101, 11), 9, &[full(B, 90, b"")]);
        rig.store((101, 11), 8, full(B, 80, b""));
        rig.commit((101, 11), 3, &[full(B, 30, b"")]);
        let resolved = rig.resolve(B, 11);
        assert_eq!(resolved.version.unwrap().commit_seq, 9);
        assert_eq!(rig.lamports(B, 11).0, 90);
        assert_eq!(rig.versions.stats().reordered, 2);
        assert_eq!(rig.versions.stats().duplicate_seq, 0);

        // The same sequence twice for one key and bank is a violation; the
        // same sequence in another bank is not.
        rig.commit((101, 11), 9, &[full(B, 91, b"")]);
        assert_eq!(rig.versions.stats().duplicate_seq, 1);
        assert_eq!(rig.lamports(B, 11).0, 90);
        rig.create((102, 12), ROOT, 1_100);
        rig.commit((102, 12), 9, &[full(B, 92, b"")]);
        assert_eq!(rig.versions.stats().duplicate_seq, 1);
        assert_eq!(rig.lamports(B, 12).0, 92);

        // The data of the retained write is kept.
        match &rig.resolve(A, 11).version.unwrap().state {
            AccountState::Present {
                data,
                owner,
                data_len,
                ..
            } => {
                assert_eq!(data.as_deref(), Some(&b"seven"[..]));
                assert_eq!(*owner, OWNER);
                assert_eq!(*data_len, 5);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn resolve_follows_bank_ids_through_duplicate_slots() {
        let mut rig = Rig::new();
        rig.commit((101, 11), 1, &[full(A, 1, b"")]); // before its `created`
        rig.create((101, 11), ROOT, 1_000);
        // Two banks for slot 102 on the same parent.
        rig.create((102, 12), (101, 11), 1_100);
        rig.create((102, 13), (101, 11), 1_200);
        rig.commit((102, 12), 2, &[full(A, 12, b"")]);
        rig.commit((102, 13), 3, &[full(A, 13, b"")]);
        rig.create((103, 14), (102, 13), 1_300);

        assert_eq!(rig.lamports(A, 11).0, 1);
        assert_eq!(rig.lamports(A, 12).0, 12);
        assert_eq!(rig.lamports(A, 13).0, 13);
        assert_eq!(rig.lamports(A, 14).0, 13);
        assert_eq!(rig.resolve(A, 14).version.unwrap().bank_id, 13);
        assert_eq!(rig.resolve(A, 14).version.unwrap().slot, 102);
        // Nothing is known about a bank that does not exist.
        assert_eq!(rig.resolve(A, 99).version, None);
        assert!(!rig.trusted(A, 99));

        // The first bank of the slot is discarded: gone at once, and a late
        // write cannot bring it back.
        rig.event(lifecycle(BankEventKind::Discarded, (102, 12)));
        assert_eq!(rig.resolve(A, 12).version, None);
        rig.commit((102, 12), 4, &[full(A, 99, b"")]);
        assert_eq!(rig.resolve(A, 12).version, None);
        assert_eq!(rig.versions.stats().stale_writes, 1);
        assert_eq!(rig.lamports(A, 14).0, 13);
    }

    #[test]
    fn trust_needs_an_exact_baseline_and_a_complete_path() {
        let mut rig = Rig::new();
        rig.create((101, 11), ROOT, 1_000);
        rig.commit((101, 11), 1, &[full(A, 11, b"")]);
        // A feed write alone is never trusted.
        assert_eq!(rig.lamports(A, 11), (11, false));

        // Baseline in the root: the root and what descends from it.
        rig.baseline(1, ROOT, &[full(A, 10, b"base"), full(B, 20, b"")]);
        assert_eq!(rig.lamports(A, 10), (10, true));
        assert!(rig.resolve(A, 10).version.unwrap().is_baseline());
        assert_eq!(rig.lamports(A, 11), (11, true));
        assert_eq!(rig.lamports(B, 11), (20, true));
        rig.create((102, 12), (101, 11), 1_100);
        rig.commit((102, 12), 2, &[full(B, 22, b"")]);
        assert_eq!(rig.lamports(A, 12), (11, true));
        assert_eq!(rig.lamports(B, 12), (22, true));
        // An account without a baseline stays untrusted.
        rig.commit((102, 12), 3, &[full(C, 33, b"")]);
        assert_eq!(rig.lamports(C, 12), (33, false));

        // A bank whose creation was not seen has an incomplete feed, and
        // unknown ancestry (design 18.2).
        rig.event(lifecycle(BankEventKind::Frozen, (103, 20)));
        assert!(!rig.tree.ancestry_known(20));
        rig.commit((103, 20), 4, &[full(A, 44, b"")]);
        assert_eq!(rig.lamports(A, 20), (44, false));
        // A baseline taken from it is exact for diagnostics, but neither it
        // nor a child created from it is trusted while its place in the tree
        // is unknown.
        rig.baseline(2, (103, 20), &[full(A, 45, b"")]);
        assert!(rig.resolve(A, 20).version.unwrap().is_baseline());
        assert_eq!(rig.lamports(A, 20), (45, false));
        rig.create((104, 21), (103, 20), 1_400);
        assert!(rig.tree.ancestry_known(21));
        assert_eq!(rig.lamports(A, 21), (45, false));
        // A complete `GetBanks` listing it supplies the ancestry: the
        // baseline now makes it, and its children, exact. What lies beyond
        // the baseline needs no feed.
        rig.seed_root(2, ROOT, &[(103, 20, 100, 10, true)]);
        assert!(rig.tree.ancestry_known(20));
        assert_eq!(rig.lamports(A, 20), (45, true));
        assert_eq!(rig.lamports(A, 21), (45, true));
        // A baseline of a frozen bank is final: a late write of that bank
        // is older than the baseline.
        rig.commit((103, 20), 5, &[full(A, 46, b"")]);
        assert_eq!(rig.lamports(A, 20), (45, true));
    }

    #[test]
    fn baselines_need_the_current_barrier() {
        let mut rig = Rig {
            tree: BankTree::new(),
            versions: AccountVersions::new(),
        };
        rig.seed_root(1, ROOT, &[]);
        // No subscription yet: no query, no trust.
        assert_eq!(
            rig.versions.begin_query(1, Some(ROOT), &[A]),
            Err(QueryError::Inactive)
        );
        // An activation nobody asked for is not a barrier.
        assert_eq!(rig.active(1, 400), Applied::Ignored);
        assert!(!rig.versions.is_active());
        rig.versions.on_subscribe_sent(1, &[]);
        assert_eq!(rig.active(1, 500), Applied::State);
        assert!(rig.versions.is_active());
        rig.baseline(1, ROOT, &[full(A, 10, b"")]);
        assert!(rig.trusted(A, 10));

        // A query that spans a new barrier is void, and the barrier retires
        // the baselines read before it.
        rig.versions.begin_query(2, Some(ROOT), &[A]).unwrap();
        rig.versions.on_subscribe_sent(2, &[]);
        assert!(!rig.trusted(A, 10));
        assert_eq!(
            rig.versions.begin_query(3, Some(ROOT), &[A]),
            Err(QueryError::Inactive)
        );
        assert_eq!(rig.active(2, 2_000), Applied::State);
        assert_eq!(
            rig.reply(2, ROOT, REPLY_FROZEN, &[full(A, 10, b"")]),
            QueryOutcome::Unknown
        );
        assert_eq!(rig.lamports(A, 10), (10, false));
        // Its id cannot be announced again, so the old reply cannot be
        // taken for the answer to a query under the new barrier.
        assert_eq!(
            rig.versions.begin_query(2, Some(ROOT), &[A]),
            Err(QueryError::StaleId)
        );
        assert_eq!(
            rig.reply(2, ROOT, REPLY_FROZEN, &[full(A, 10, b"")]),
            QueryOutcome::Unknown
        );

        // Banks created before the barrier were filtered by the old filter.
        rig.create((101, 11), ROOT, 1_900);
        rig.create((102, 12), ROOT, 2_100);
        rig.baseline(4, ROOT, &[full(A, 10, b"")]);
        assert!(rig.trusted(A, 10));
        assert!(!rig.trusted(A, 11));
        assert!(rig.trusted(A, 12));
    }

    #[test]
    fn activations_are_matched_to_the_subscription_by_version() {
        let mut rig = Rig::new();
        rig.baseline(1, ROOT, &[full(A, 10, b"")]);
        // Two subscriptions in quick succession, versions 7 then 3: the
        // versions are ids, not an order.
        rig.versions.on_subscribe_sent(7, &[]);
        rig.versions.on_subscribe_sent(3, &[]);
        // The first one's activation is not the current barrier.
        assert_eq!(rig.active(7, 2_000), Applied::Ignored);
        assert!(!rig.versions.is_active());
        assert_eq!(
            rig.versions.begin_query(2, Some(ROOT), &[A]),
            Err(QueryError::Inactive)
        );
        assert!(!rig.trusted(A, 10));
        // Neither is the one from before both.
        assert_eq!(rig.active(1, 2_100), Applied::Ignored);
        // The second one's is. What was read before it is retired.
        assert_eq!(rig.active(3, 3_000), Applied::State);
        assert!(rig.versions.is_active());
        assert_eq!(rig.lamports(A, 10), (10, false));
        rig.create((101, 11), ROOT, 2_500);
        rig.create((102, 12), ROOT, 3_500);
        rig.baseline(2, ROOT, &[full(A, 10, b"")]);
        assert!(!rig.trusted(A, 11));
        assert!(rig.trusted(A, 12));
        // A late activation of the superseded subscription changes nothing.
        assert_eq!(rig.active(7, 4_000), Applied::Ignored);
        assert!(rig.trusted(A, 12));
    }

    #[test]
    fn only_complete_frozen_matching_replies_are_baselines() {
        let mut rig = Rig::new();
        rig.create((101, 11), ROOT, 1_000);
        let accts = [full(A, 10, b""), full(B, 20, b"")];
        let keys = [A, B];
        let next_id = core::cell::Cell::new(0u64);
        let next = || {
            next_id.set(next_id.get() + 1);
            next_id.get()
        };
        let rejected = |rig: &mut Rig, bank: (u64, u64), flags: u8, accts: &[Acct]| {
            let query_id = next();
            rig.versions
                .begin_query(query_id, Some(ROOT), &keys)
                .unwrap();
            let outcome = rig.reply(query_id, bank, flags, accts);
            assert_eq!(rig.versions.pending_queries(), 0);
            assert_eq!(rig.resolve(A, 10).version, None);
            assert!(!rig.trusted(A, 10));
            outcome
        };
        use QueryReject::*;
        // A well-formed LIVE reply is diagnostics, never a baseline.
        assert_eq!(
            rejected(&mut rig, ROOT, REPLY_LIVE, &accts),
            QueryOutcome::Rejected(NotFrozen)
        );
        // FROZEN together with LIVE contradicts itself (design 17.2): the
        // WP1 codec refuses it on both sides, so no such record can reach
        // `apply`. The query it would have answered stays pending and gains
        // nothing.
        let query_id = next();
        rig.versions
            .begin_query(query_id, Some(ROOT), &keys)
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let frozen = QueryReply {
            prefix: FeedPrefix {
                publish_ns: 1,
                slot: ROOT.0,
                bank_id: ROOT.1,
                commit_seq: 1,
            },
            query_id,
            reply_flags: REPLY_FROZEN,
            ..QueryReply::ZERO
        };
        let contradictory = QueryReply {
            reply_flags: REPLY_FROZEN | REPLY_LIVE,
            ..frozen
        };
        let encoder = QueryReplyEncoder::new(&mut buf, &contradictory).unwrap();
        assert_eq!(encoder.finish(), Err(WireError::Flags));
        let mut encoder = QueryReplyEncoder::new(&mut buf, &frozen).unwrap();
        for acct in &accts {
            encoder.account(&fixed(acct), acct.data).unwrap();
        }
        let len = encoder.finish().unwrap();
        // The same bytes with LIVE added after encoding, as a faulty peer
        // would send them (`reply_flags` is byte 42).
        buf[42] |= REPLY_LIVE;
        assert_eq!(
            QueryReplyView::parse(&buf[..len], Framing::Exact).err(),
            Some(WireError::Flags)
        );
        assert_eq!(
            FeedRecord::parse_framed(KIND_QUERY_REPLY, &buf[..len], Framing::Exact).err(),
            Some(WireError::Flags)
        );
        assert_eq!(rig.versions.pending_queries(), 1);
        assert_eq!(rig.resolve(A, 10).version, None);
        assert!(!rig.trusted(A, 10));
        // The well-formed LIVE answer to that query still forms nothing.
        assert_eq!(
            rig.reply(query_id, ROOT, REPLY_LIVE, &accts),
            QueryOutcome::Rejected(NotFrozen)
        );
        assert_eq!(rig.versions.pending_queries(), 0);
        assert!(!rig.trusted(A, 10));
        assert_eq!(
            rejected(&mut rig, ROOT, REPLY_FROZEN | REPLY_ABORTED, &accts),
            QueryOutcome::Rejected(Aborted)
        );
        assert_eq!(
            rejected(&mut rig, ROOT, REPLY_BANK_NOT_FOUND, &[]),
            QueryOutcome::Rejected(BankNotFound)
        );
        // Another bank, other keys, too few or too many keys.
        assert_eq!(
            rejected(&mut rig, (101, 11), REPLY_FROZEN, &accts),
            QueryOutcome::Rejected(Mismatch)
        );
        assert_eq!(
            rejected(&mut rig, ROOT, REPLY_FROZEN, &[accts[1], accts[0]]),
            QueryOutcome::Rejected(Mismatch)
        );
        assert_eq!(
            rejected(&mut rig, ROOT, REPLY_FROZEN, &accts[..1]),
            QueryOutcome::Rejected(Incomplete)
        );
        assert_eq!(
            rejected(
                &mut rig,
                ROOT,
                REPLY_FROZEN,
                &[accts[0], accts[1], accts[1]]
            ),
            QueryOutcome::Rejected(Mismatch)
        );

        // A chunked reply installs nothing until its last record, and an
        // abort in the middle discards the first chunk.
        rig.versions.begin_query(21, Some(ROOT), &keys).unwrap();
        assert_eq!(
            rig.reply(21, ROOT, REPLY_FROZEN | REPLY_MORE, &accts[..1]),
            QueryOutcome::Pending
        );
        assert_eq!(rig.resolve(A, 10).version, None);
        assert_eq!(
            rig.reply(21, ROOT, REPLY_ABORTED, &[]),
            QueryOutcome::Rejected(Aborted)
        );
        assert_eq!(rig.resolve(A, 10).version, None);

        rig.versions.begin_query(22, Some(ROOT), &keys).unwrap();
        rig.reply(22, ROOT, REPLY_FROZEN | REPLY_MORE, &accts[..1]);
        assert_eq!(
            rig.reply(22, ROOT, REPLY_FROZEN, &accts[1..]),
            QueryOutcome::Complete {
                bank: ROOT,
                baselines: 2,
            }
        );
        assert_eq!(rig.lamports(B, 11), (20, true));
        // The reply is consumed; a repeat is not applied.
        assert_eq!(
            rig.reply(22, ROOT, REPLY_FROZEN, &accts[1..]),
            QueryOutcome::Unknown
        );
    }

    #[test]
    fn refused_and_unanswered_queries_change_nothing() {
        let limits = VersionLimits {
            max_pending_queries: 2,
            ..VersionLimits::default()
        };
        let mut rig = Rig::with_limits(limits);
        rig.baseline(1, ROOT, &[full(A, 10, b"")]);

        // The host answers `closed`: the module withdraws the query. A
        // reply under that id is then nobody's.
        rig.versions.begin_query(2, Some(ROOT), &[A]).unwrap();
        rig.versions.abort_query(2);
        assert_eq!(rig.versions.pending_queries(), 0);
        assert_eq!(
            rig.reply(2, ROOT, REPLY_FROZEN, &[full(A, 99, b"")]),
            QueryOutcome::Unknown
        );
        assert_eq!(rig.lamports(A, 10), (10, true));

        // Bounds and argument checks.
        assert_eq!(
            rig.versions.begin_query(3, None, &[]),
            Err(QueryError::Keys)
        );
        assert_eq!(
            rig.versions.begin_query(3, None, &[A; 101]),
            Err(QueryError::Keys)
        );
        rig.versions.begin_query(3, None, &[A; 100]).unwrap();
        assert_eq!(
            rig.versions.begin_query(3, None, &[A]),
            Err(QueryError::StaleId)
        );
        rig.versions.begin_query(4, None, &[A]).unwrap();
        assert_eq!(
            rig.versions.begin_query(5, None, &[A]),
            Err(QueryError::TooManyPending)
        );
        // Unanswered queries leave the state as it was.
        assert_eq!(rig.lamports(A, 10), (10, true));

        // A loss on the reply ring voids what is pending; the accounts are
        // untouched.
        assert_eq!(rig.loss(K, 3_000), Applied::Loss(LossScope::Replies));
        assert_eq!(rig.versions.pending_queries(), 0);
        assert_eq!(rig.lamports(A, 10), (10, true));

        // A root query takes the bank the reply names.
        rig.versions.begin_query(6, None, &[A]).unwrap();
        assert_eq!(
            rig.reply(6, ROOT, REPLY_FROZEN, &[full(A, 11, b"")]),
            QueryOutcome::Complete {
                bank: ROOT,
                baselines: 1,
            }
        );
        assert_eq!(rig.lamports(A, 10), (11, true));
    }

    #[test]
    fn loss_distrusts_by_creation_time_and_recovers_by_reread() {
        let mut rig = Rig::new();
        rig.baseline(1, ROOT, &[full(A, 10, b"")]);
        rig.create((101, 11), ROOT, 1_000);
        rig.event(lifecycle(BankEventKind::Frozen, (101, 11)));
        rig.create((102, 12), (101, 11), 1_100);
        rig.commit((102, 12), 1, &[full(A, 12, b"")]);
        assert_eq!(rig.lamports(A, 12), (12, true));

        // A pool ring loses records at 2,000 ns. Rings are drained
        // independently, so the `created` event of a bank that already
        // existed arrives only now, and so does that of a later bank.
        assert_eq!(rig.loss(5, 2_000), Applied::Loss(LossScope::Accounts));
        rig.create((103, 13), (102, 12), 1_900);
        rig.create((103, 14), (101, 11), 2_100);
        rig.create((104, 15), ROOT, 2_200);

        // The exact baseline of the root is immutable.
        assert_eq!(rig.lamports(A, 10), (10, true));
        // Every bank created before the loss is incomplete, the frozen one
        // included: when its last write was published is not known.
        assert!(!rig.trusted(A, 11));
        assert_eq!(rig.lamports(A, 12), (12, false));
        assert!(!rig.trusted(A, 13));
        // A later bank is complete, but not if its parent is not.
        assert!(!rig.trusted(A, 14));
        assert_eq!(rig.lamports(A, 15), (10, true));

        // Writes do not repair an incomplete bank.
        rig.commit((102, 12), 2, &[full(A, 13, b"")]);
        assert_eq!(rig.lamports(A, 12), (13, false));
        // Re-reading it once it is frozen does, for it and its children
        // that came after the loss.
        rig.event(lifecycle(BankEventKind::Frozen, (102, 12)));
        rig.baseline(2, (102, 12), &[full(A, 13, b"")]);
        assert_eq!(rig.lamports(A, 12), (13, true));
        assert!(!rig.trusted(A, 13));
        rig.create((105, 16), (102, 12), 2_300);
        assert_eq!(rig.lamports(A, 16), (13, true));

        // Ring 2, no-ring drops and unidentified rings count the same;
        // ring 1 does not.
        for (ring, scope) in [
            (2, LossScope::Accounts),
            (RING_NONE, LossScope::Accounts),
            (1, LossScope::Metrics),
        ] {
            assert_eq!(LossScope::of(ring, Some(K)), scope);
        }
        assert_eq!(LossScope::of(5, None), LossScope::AccountsAndReplies);
        assert_eq!(LossScope::of(K, None), LossScope::AccountsAndReplies);
        assert_eq!(rig.loss(1, 9_000), Applied::Loss(LossScope::Metrics));
        assert_eq!(rig.lamports(A, 16), (13, true));

        // A loss whose time is unknown distrusts every later bank too.
        rig.versions.begin_query(3, None, &[A]).unwrap();
        assert_eq!(
            rig.versions.apply(
                &mut rig.tree,
                &FeedRecord::Loss(Loss::synthesised(0, 6, LossCauseCode::Overrun, 0)),
                None
            ),
            Applied::Loss(LossScope::AccountsAndReplies)
        );
        assert_eq!(rig.versions.pending_queries(), 0);
        rig.create((106, 17), (105, 16), 50_000);
        assert!(!rig.trusted(A, 17));
        assert!(rig.trusted(A, 12));
    }

    #[test]
    fn truncation_and_omission_scope() {
        let mut rig = Rig::new();
        rig.baseline(
            1,
            ROOT,
            &[full(A, 10, b"a"), full(B, 20, b"b"), full(C, 30, b"c")],
        );
        rig.create((101, 11), ROOT, 1_000);
        rig.create((102, 12), ROOT, 1_100);
        rig.create((103, 13), (101, 11), 1_200);

        // DATA_TRUNCATED: that account, in that bank and below it.
        rig.commit(
            (101, 11),
            1,
            &[flagged(A, ACCT_DATA_TRUNCATED, 9), full(B, 21, b"")],
        );
        assert_eq!(rig.lamports(A, 11), (5, false));
        assert!(rig.resolve(A, 11).version.unwrap().is_damaged());
        assert!(!rig.trusted(A, 13));
        assert_eq!(rig.lamports(B, 13), (21, true));
        assert!(rig.trusted(A, 12));
        // A later complete write does not undo it without a re-read...
        rig.commit((101, 11), 2, &[full(A, 11, b"whole")]);
        assert_eq!(rig.lamports(A, 11), (11, false));
        // ...and neither does an older one that arrives late.
        rig.commit((101, 11), 0, &[full(A, 9, b"")]);
        assert_eq!(rig.lamports(A, 11), (11, false));

        // DATA_OMITTED of a non-empty account: metadata only.
        rig.commit((102, 12), 3, &[flagged(B, ACCT_DATA_OMITTED, 4)]);
        let resolved = rig.resolve(B, 12);
        assert!(!resolved.trusted);
        assert_eq!(
            resolved.version.unwrap().state,
            AccountState::Present {
                lamports: 5,
                owner: OWNER,
                executable: false,
                data_len: 4,
                data: None,
            }
        );
        // An omitted close is exact: there is no data to know.
        rig.commit(
            (102, 12),
            4,
            &[flagged(C, ACCT_CLOSED | ACCT_DATA_OMITTED, 0)],
        );
        let resolved = rig.resolve(C, 12);
        assert_eq!(resolved.version.unwrap().state, AccountState::Closed);
        assert!(resolved.trusted);
        // A close does not heal an earlier fault of the account.
        rig.commit((102, 12), 5, &[flagged(B, ACCT_CLOSED, 0)]);
        let resolved = rig.resolve(B, 12);
        assert_eq!(resolved.version.unwrap().state, AccountState::Closed);
        assert!(!resolved.trusted);

        // BODY_OMITTED: the listed keys of that record.
        rig.create((104, 14), ROOT, 1_300);
        rig.commit_flags((104, 14), 6, 0, false, &[full(A, 14, b"")]);
        assert_eq!(rig.lamports(A, 14), (14, false));
        assert!(rig.trusted(B, 14));

        // WRITES_TRUNCATED: every account of that bank and below, listed or
        // not; other forks are unaffected.
        rig.create((105, 15), ROOT, 1_400);
        rig.create((106, 16), (105, 15), 1_500);
        rig.commit_flags((105, 15), 7, TX_WRITES_TRUNCATED, true, &[full(A, 15, b"")]);
        assert_eq!(rig.lamports(A, 15), (15, false));
        assert!(!rig.trusted(B, 15));
        assert!(!rig.trusted(C, 16));
        assert!(rig.trusted(C, 14));
        // Re-reading the frozen bank restores the accounts that were read.
        rig.baseline(2, (105, 15), &[full(A, 15, b""), full(B, 20, b"b")]);
        assert_eq!(rig.lamports(A, 16), (15, true));
        assert!(rig.trusted(B, 16));
        assert!(!rig.trusted(C, 16));
    }

    /// Design 21.3 and 21.4: the 160-byte floor record (`BODY_OMITTED |
    /// WRITES_TRUNCATED`, no writes), published through a real feed ring
    /// and parsed from the consumer's copy, distrusts every tracked account
    /// of its bank and below until each one is re-read from the frozen bank.
    #[test]
    #[cfg(not(loom))] // Heap ring cells are loom atomics under `--cfg loom`.
    fn byte_floor_tx_commit_through_a_ring_distrusts_its_bank_until_reread() {
        use crate::{
            access::{heap_cell64, heap_words},
            ring::{
                Consumer, ConsumerCells, MIN_CAPACITY_BYTES, Mode, PlainTail, Poll, Producer,
                ProducerCells, UniformLimit,
            },
            wire::{ERR_IX_NONE, KIND_TX_COMMIT, TX_BODY_OMITTED},
        };
        const BANK: (u64, u64) = (101, 11);
        const SIBLING: (u64, u64) = (101, 12);
        const CHILD: (u64, u64) = (102, 13);
        // (commit_seq, signature byte, tx_index, fee) of each floor.
        const FLOORS: [(u64, u8, u32, u64); 3] = [
            (1, 0x11, 3, 5_000),
            (2, 0x22, 7, 5_100),
            (4, 0x33, 9, 5_200),
        ];

        // A ring of the smallest capacity whose largest record is the floor.
        let (raw, peek) = heap_words((MIN_CAPACITY_BYTES / 8) as usize);
        let (head_store, head_load) = heap_cell64(0);
        let (next_seq_store, next_seq_load) = heap_cell64(0);
        let (dropped_store, _) = heap_cell64(0);
        let (_, tail_load) = heap_cell64(0);
        let tail = PlainTail(tail_load);
        let cells = ProducerCells {
            head: head_store,
            next_seq: next_seq_store,
            dropped: dropped_store,
        };
        let mut producer = Producer::new(raw, cells, MIN_CAPACITY_BYTES, 160).unwrap();
        let cells = ConsumerCells {
            head: head_load,
            next_seq: next_seq_load,
        };
        let mut consumer = Consumer::new(
            peek,
            cells,
            UniformLimit(160),
            Mode::Feed,
            MIN_CAPACITY_BYTES,
        )
        .unwrap();

        // Encodes floor `i` with the public codec and publishes it.
        let mut publish = |i: usize| {
            let (seq, sig, tx_index, fee) = FLOORS[i];
            let mut buf = [0u8; TxCommit::SIZE];
            let summary = TxCommit {
                prefix: prefix(BANK, seq, 2_000),
                signature: [sig; 64],
                fee,
                compute_units: 1_400,
                tx_index,
                err_ix: ERR_IX_NONE,
                ..TxCommit::ZERO
            };
            let mut encoder = TxCommitEncoder::new(&mut buf, &summary).unwrap();
            encoder.mark_writes_truncated();
            let len = encoder.finish().unwrap();
            assert_eq!(len, 144);
            let ring_seq = producer.publish(&tail, KIND_TX_COMMIT, 0, &buf[..len]);
            assert_eq!(ring_seq, Ok(i as u64));
        };
        // Takes floor `i` off the ring, parses the consumer's copy with the
        // module's decoder, checks it and applies it.
        let mut consume = |rig: &mut Rig, i: usize| {
            let (seq, sig, tx_index, fee) = FLOORS[i];
            let Poll::Record(view) = consumer.poll().unwrap() else {
                panic!("floor {i}: no record");
            };
            let header = view.header();
            assert_eq!((header.len, header.kind), (160, KIND_TX_COMMIT));
            assert_eq!((header.seq, header.flags), (i as u64, 0));
            assert_eq!(view.payload().len(), 144);
            let record = FeedRecord::parse_exact(KIND_TX_COMMIT, view.payload()).unwrap();
            let FeedRecord::TxCommit(commit) = &record else {
                panic!("floor {i}: {record:?}");
            };
            let fixed = commit.fixed;
            assert_eq!(fixed.tx_flags, TX_BODY_OMITTED | TX_WRITES_TRUNCATED);
            assert_eq!((fixed.num_writes, fixed.body_len, fixed.ext_len), (0, 0, 0));
            assert!(commit.body().is_none());
            assert_eq!(commit.writes().count(), 0);
            assert_eq!(fixed.prefix, prefix(BANK, seq, 2_000));
            assert_eq!(
                (fixed.signature, fixed.tx_index, fixed.fee),
                ([sig; 64], tx_index, fee)
            );
            assert_eq!(rig.apply(&record), Applied::State);
        };

        let mut rig = Rig::new();
        rig.baseline(1, ROOT, &[full(A, 10, b"a"), full(B, 20, b"b")]);
        rig.create(BANK, ROOT, 1_000);
        rig.create(SIBLING, ROOT, 1_100);
        rig.create(CHILD, BANK, 1_200);
        for bank in [ROOT.1, BANK.1, SIBLING.1, CHILD.1] {
            assert_eq!(rig.lamports(A, bank), (10, true), "bank {bank}");
            assert_eq!(rig.lamports(B, bank), (20, true), "bank {bank}");
        }

        // Each floor, the second under another `commit_seq`: both keys of the
        // bank and its child, unlisted as they are; the root and the sibling
        // of the same slot keep their trust.
        for i in [0, 1] {
            publish(i);
            consume(&mut rig, i);
            for bank in [BANK.1, CHILD.1] {
                assert_eq!(rig.lamports(A, bank), (10, false), "floor {i}, bank {bank}");
                assert_eq!(rig.lamports(B, bank), (20, false), "floor {i}, bank {bank}");
            }
            for bank in [ROOT.1, SIBLING.1] {
                assert_eq!(rig.lamports(A, bank), (10, true), "floor {i}, bank {bank}");
                assert_eq!(rig.lamports(B, bank), (20, true), "floor {i}, bank {bank}");
            }
        }

        // A later complete delta of both keys is not a re-read.
        rig.commit(BANK, 3, &[full(A, 11, b"a1"), full(B, 21, b"b1")]);
        for bank in [BANK.1, CHILD.1] {
            assert_eq!(rig.lamports(A, bank), (11, false), "bank {bank}");
            assert_eq!(rig.lamports(B, bank), (21, false), "bank {bank}");
        }

        // A third floor is published before the bank freezes, and is still
        // on the ring when A is re-read from the frozen bank.
        publish(2);
        rig.event(lifecycle(BankEventKind::Frozen, BANK));
        rig.baseline(2, BANK, &[full(A, 11, b"a1")]);
        for bank in [BANK.1, CHILD.1] {
            assert_eq!(rig.lamports(A, bank), (11, true), "bank {bank}");
            assert_eq!(rig.lamports(B, bank), (21, false), "bank {bank}");
        }
        // It predates that snapshot: A keeps its trust, B is still inherited
        // through the damaged bank.
        consume(&mut rig, 2);
        for bank in [BANK.1, CHILD.1] {
            assert_eq!(rig.lamports(A, bank), (11, true), "bank {bank}");
            assert_eq!(rig.lamports(B, bank), (21, false), "bank {bank}");
        }
        assert_eq!(rig.lamports(B, SIBLING.1), (20, true));

        // B's own re-read restores it.
        rig.baseline(3, BANK, &[full(B, 21, b"b1")]);
        for bank in [BANK.1, CHILD.1] {
            assert_eq!(rig.lamports(B, bank), (21, true), "bank {bank}");
        }
        assert!(matches!(consumer.poll(), Ok(Poll::Empty)));
    }

    #[test]
    fn missing_closed_and_truncated_baselines() {
        let mut rig = Rig::new();
        rig.versions.begin_query(1, Some(ROOT), &[A, B, C]).unwrap();
        assert_eq!(
            rig.reply(
                1,
                ROOT,
                REPLY_FROZEN,
                &[
                    flagged(A, ACCT_MISSING, 0),
                    flagged(B, ACCT_DATA_TRUNCATED, 1 << 20),
                    full(C, 30, b"c"),
                ]
            ),
            // The truncated account is not a baseline (5.6 limits).
            QueryOutcome::Complete {
                bank: ROOT,
                baselines: 2,
            }
        );
        let resolved = rig.resolve(A, 10);
        assert_eq!(resolved.version.unwrap().state, AccountState::Missing);
        assert!(resolved.trusted);
        // What the reply did carry is kept as an untrusted view.
        let resolved = rig.resolve(B, 10);
        assert!(!resolved.trusted);
        assert!(resolved.version.unwrap().is_damaged());
        assert!(!resolved.version.unwrap().is_baseline());

        // Creation after an exact "missing", then a close: both trusted,
        // and the tombstone holds across the ancestry.
        rig.create((101, 11), ROOT, 1_000);
        rig.commit((101, 11), 1, &[full(A, 7, b"new")]);
        assert_eq!(rig.lamports(A, 11), (7, true));
        rig.create((102, 12), (101, 11), 1_100);
        rig.commit((102, 12), 2, &[flagged(A, ACCT_CLOSED, 0)]);
        rig.create((103, 13), (102, 12), 1_200);
        let resolved = rig.resolve(A, 13);
        assert_eq!(resolved.version.unwrap().state, AccountState::Closed);
        assert_eq!(resolved.version.unwrap().bank_id, 12);
        assert!(resolved.trusted);
        assert_eq!(rig.lamports(A, 11), (7, true));
    }

    #[test]
    fn root_compaction_keeps_descendants_and_invents_no_trust() {
        let mut rig = Rig::new();
        rig.baseline(1, ROOT, &[full(A, 10, b""), full(B, 20, b"")]);
        rig.create((101, 11), ROOT, 1_000);
        rig.create((102, 12), ROOT, 1_100); // the losing fork
        rig.create((103, 13), (101, 11), 1_200);
        rig.create((104, 14), (103, 13), 1_300);
        rig.commit((101, 11), 1, &[full(A, 11, b"")]);
        rig.commit((102, 12), 2, &[full(A, 12, b"")]);
        rig.commit((104, 14), 3, &[full(B, 24, b"")]);
        // C has no baseline anywhere.
        rig.commit((103, 13), 4, &[full(C, 33, b"")]);

        rig.event(lifecycle(BankEventKind::Rooted, (103, 13)));
        // The effective inherited versions are the base of the new root.
        assert_eq!(rig.lamports(A, 13), (11, true));
        assert_eq!(rig.resolve(A, 13).version.unwrap().bank_id, 11);
        assert_eq!(rig.lamports(B, 13), (20, true));
        assert_eq!(rig.lamports(C, 13), (33, false));
        // The live descendant is kept.
        assert_eq!(rig.lamports(B, 14), (24, true));
        assert_eq!(rig.lamports(A, 14), (11, true));
        // The fork and the compacted ancestors are gone, for good.
        assert_eq!(rig.resolve(A, 12).version, None);
        assert_eq!(rig.resolve(A, 11).version, None);
        rig.commit((102, 12), 9, &[full(A, 99, b"")]);
        assert_eq!(rig.resolve(A, 12).version, None);
        assert_eq!(rig.lamports(A, 14), (11, true));

        // Late writes of compacted ancestors are ordered by bank: one of
        // the bank the base came from competes by sequence, one of an
        // older ancestor is superseded, one of a younger ancestor wins.
        rig.commit((101, 11), 5, &[full(A, 15, b"")]);
        assert_eq!(rig.lamports(A, 13), (15, true));
        rig.commit(ROOT, 6, &[full(A, 16, b"")]);
        assert_eq!(rig.lamports(A, 13), (15, true));
        rig.commit((103, 13), 7, &[full(A, 17, b"")]);
        assert_eq!(rig.lamports(A, 14), (17, true));
        assert_eq!(rig.resolve(A, 14).version.unwrap().bank_id, 13);
        // A damaged late write costs the trust of that account only.
        rig.commit((103, 13), 8, &[flagged(A, ACCT_DATA_TRUNCATED, 9)]);
        assert!(!rig.trusted(A, 14));
        assert!(rig.trusted(B, 14));

        // A loss retires bases that were carried through the feed; an
        // exact baseline of the root restores them.
        rig.loss(2, 5_000);
        assert_eq!(rig.lamports(B, 13), (20, false));
        rig.baseline(2, (103, 13), &[full(A, 17, b""), full(B, 20, b"")]);
        assert_eq!(rig.lamports(A, 13), (17, true));
        assert_eq!(rig.lamports(B, 13), (20, true));
        // Its descendant existed during the loss and stays untrusted.
        assert_eq!(rig.lamports(B, 14), (24, false));
        // An exact root baseline survives the next loss.
        rig.loss(2, 6_000);
        assert_eq!(rig.lamports(B, 13), (20, true));
    }

    #[test]
    fn compaction_carries_damage_and_unknown_paths_drop_anchors() {
        let mut rig = Rig::new();
        rig.baseline(1, ROOT, &[full(A, 10, b""), full(B, 20, b"")]);
        rig.create((101, 11), ROOT, 1_000);
        rig.create((102, 12), (101, 11), 1_100);
        rig.commit_flags((101, 11), 1, TX_WRITES_TRUNCATED, true, &[full(A, 11, b"")]);
        assert!(!rig.trusted(B, 12));
        // Rooting the truncated bank does not make it complete.
        rig.event(lifecycle(BankEventKind::Rooted, (101, 11)));
        assert_eq!(rig.lamports(A, 11), (11, false));
        assert_eq!(rig.lamports(B, 12), (20, false));
        rig.baseline(2, (101, 11), &[full(A, 11, b""), full(B, 20, b"")]);
        assert!(rig.trusted(B, 12));

        // A baseline in a bank above the root is carried down when that
        // bank is rooted.
        rig.event(lifecycle(BankEventKind::Frozen, (102, 12)));
        rig.loss(2, 1_500);
        assert!(!rig.trusted(A, 12));
        rig.baseline(3, (102, 12), &[full(A, 12, b"")]);
        rig.event(lifecycle(BankEventKind::Rooted, (102, 12)));
        assert_eq!(rig.lamports(A, 12), (12, true));
        assert!(!rig.trusted(B, 12));
        // A reply for a bank the root has left behind is refused.
        rig.versions.begin_query(4, Some((101, 11)), &[B]).unwrap();
        assert_eq!(
            rig.reply(4, (101, 11), REPLY_FROZEN, &[full(B, 20, b"")]),
            QueryOutcome::Rejected(QueryReject::BankGone)
        );

        // A root whose path to the old root is unknown: the base may miss
        // writes of the banks in between.
        rig.create((130, 30), (129, 29), 9_000);
        rig.event(lifecycle(BankEventKind::Rooted, (130, 30)));
        assert_eq!(rig.lamports(A, 30), (12, false));
        // A write for an id below the root that is neither an ancestor nor
        // a known fork is never applied. A baseline read from a later bank
        // contains it whatever it was...
        rig.baseline(5, (130, 30), &[full(A, 12, b"")]);
        rig.commit((120, 20), 9, &[full(A, 99, b"")]);
        assert_eq!(rig.lamports(A, 30), (12, true));
        assert_eq!(rig.versions.stats().stale_writes, 1);
        // ...a baseline read from an earlier bank may not.
        rig.create((131, 40), (130, 30), 9_100);
        rig.event(lifecycle(BankEventKind::Rooted, (131, 40)));
        assert_eq!(rig.lamports(A, 40), (12, true));
        rig.commit((130, 35), 10, &[full(A, 98, b"")]);
        assert_eq!(rig.lamports(A, 40), (12, false));
        assert_eq!(rig.versions.stats().stale_writes, 2);
    }

    #[test]
    fn removing_a_bank_drops_its_subtree_at_once() {
        let mut rig = Rig::new();
        rig.baseline(1, ROOT, &[full(A, 10, b"")]);
        rig.create((101, 11), ROOT, 1_000);
        rig.create((102, 12), (101, 11), 1_100);
        rig.event(lifecycle(BankEventKind::Frozen, (102, 12)));
        rig.commit((101, 11), 1, &[full(B, 21, b"")]);
        // The frozen child has an exact baseline of its own.
        rig.baseline(2, (102, 12), &[full(A, 12, b"")]);
        assert_eq!(rig.lamports(A, 12), (12, true));
        assert_eq!(rig.versions.len(), 2);

        // Its parent dies: the child is on a dead fork.
        rig.event(lifecycle(BankEventKind::Dead, (101, 11)));
        let resolved = rig.resolve(A, 12);
        assert_eq!(resolved.version, None);
        assert!(!resolved.trusted);
        // The versions of both banks are gone now, not at the next root.
        assert_eq!(rig.versions.len(), 1);
        assert_eq!(rig.lamports(A, 10), (10, true));
        // Late data and late replies do not bring the fork back.
        rig.commit((102, 12), 2, &[full(A, 13, b"")]);
        rig.event(created((102, 12), (101, 11), 1_100));
        rig.versions.begin_query(3, Some((102, 12)), &[A]).unwrap();
        assert_eq!(
            rig.reply(3, (102, 12), REPLY_FROZEN, &[full(A, 12, b"")]),
            QueryOutcome::Rejected(QueryReject::BankGone)
        );
        assert_eq!(rig.resolve(A, 12).version, None);
        assert_eq!(rig.versions.len(), 1);
    }

    /// One mirror used with two trees. What it took because the bank is not
    /// gone in one tree goes with the next purge for the other, in which it
    /// is, even though that tree is as it was when last purged for.
    #[test]
    fn what_one_tree_let_in_is_judged_again_by_the_other() {
        const BANK: (u64, u64) = (101, 11);
        type Take = fn(&mut Rig);
        let takes: [(&str, Take); 3] = [
            ("write", |rig| rig.commit(BANK, 1, &[full(A, 11, b"")])),
            ("read", |rig| rig.baseline(1, BANK, &[full(A, 11, b"")])),
            ("truncation", |rig| {
                rig.commit_flags(BANK, 1, TX_WRITES_TRUNCATED, true, &[]);
            }),
        ];
        for (what, take) in takes {
            let held = |rig: &Rig| rig.versions.len() + rig.versions.truncated.len();
            let mut rig = Rig::new();
            rig.event(lifecycle(BankEventKind::Discarded, BANK));
            assert_eq!(rig.tree.state_at(BANK.1, BANK.0), BankState::Removed);

            let mut other = BankTree::new();
            core::mem::swap(&mut rig.tree, &mut other);
            take(&mut rig);
            assert_eq!(held(&rig), 1, "{what}: not gone in the second");

            core::mem::swap(&mut rig.tree, &mut other);
            rig.versions.purge(&rig.tree);
            assert_eq!(held(&rig), 0, "{what}: kept for a bank that is gone");
        }
    }

    #[test]
    fn late_truncation_of_a_compacted_bank_reaches_the_carried_bases() {
        let mut rig = Rig::new();
        rig.baseline(1, ROOT, &[full(A, 10, b""), full(B, 20, b"")]);
        rig.create((101, 11), ROOT, 1_000);
        rig.create((102, 12), (101, 11), 1_100);
        rig.create((103, 13), (102, 12), 1_200);
        // The write of the descendant arrives first, then the root moves.
        rig.commit((102, 12), 2, &[full(A, 12, b"")]);
        rig.event(lifecycle(BankEventKind::Rooted, (102, 12)));
        assert_eq!(rig.lamports(A, 13), (12, true));
        assert_eq!(rig.lamports(B, 13), (20, true));

        // Only now, from another ring, an incomplete write of the ancestor.
        // The later complete write does not repair it; the value stands.
        rig.commit((101, 11), 1, &[flagged(A, ACCT_DATA_TRUNCATED, 9)]);
        assert_eq!(rig.lamports(A, 13), (12, false));
        assert_eq!(rig.lamports(B, 13), (20, true));
        // Re-reading the root restores it.
        rig.baseline(2, (102, 12), &[full(A, 12, b"")]);
        assert_eq!(rig.lamports(A, 13), (12, true));

        // A late WRITES_TRUNCATED of the ancestor that lists neither
        // account: what was carried through that bank loses trust, what
        // was read from a later bank keeps it.
        rig.commit_flags((101, 11), 3, TX_WRITES_TRUNCATED, true, &[full(C, 30, b"")]);
        assert_eq!(rig.lamports(B, 13), (20, false));
        assert_eq!(rig.lamports(A, 13), (12, true));
        assert_eq!(rig.lamports(C, 13), (30, false));
        // The same for the root itself, and for a record without a body.
        rig.baseline(3, (102, 12), &[full(B, 20, b"")]);
        rig.commit_flags((102, 12), 4, TX_WRITES_TRUNCATED, true, &[]);
        rig.commit_flags((101, 11), 5, 0, false, &[full(B, 19, b"")]);
        assert_eq!(rig.lamports(B, 13), (20, true));
        assert_eq!(rig.lamports(A, 13), (12, true));

        // The other order: truncated first, rooted afterwards.
        rig.commit_flags((103, 13), 6, TX_WRITES_TRUNCATED, true, &[]);
        rig.create((104, 14), (103, 13), 1_300);
        assert!(!rig.trusted(A, 14));
        rig.event(lifecycle(BankEventKind::Rooted, (103, 13)));
        assert_eq!(rig.lamports(A, 14), (12, false));
        rig.baseline(4, (103, 13), &[full(A, 12, b"")]);
        assert_eq!(rig.lamports(A, 14), (12, true));
        assert!(!rig.trusted(B, 14));
    }

    #[test]
    fn incomplete_answer_replaces_an_inherited_trusted_view() {
        let mut rig = Rig::new();
        rig.baseline(1, ROOT, &[full(A, 10, b"old"), full(B, 20, b"")]);
        rig.create((101, 11), ROOT, 1_000);
        rig.event(lifecycle(BankEventKind::Frozen, (101, 11)));
        rig.create((102, 12), (101, 11), 1_100);
        assert_eq!(rig.lamports(A, 12), (10, true));

        // The frozen bank answers, but A is too large for the reply.
        rig.versions
            .begin_query(2, Some((101, 11)), &[A, B])
            .unwrap();
        assert_eq!(
            rig.reply(
                2,
                (101, 11),
                REPLY_FROZEN,
                &[flagged(A, ACCT_DATA_TRUNCATED, 1 << 20), full(B, 21, b"")]
            ),
            QueryOutcome::Complete {
                bank: (101, 11),
                baselines: 1,
            }
        );
        // The inherited value is no longer what resolves, and what does is
        // not trusted, here and below.
        for bank in [11, 12] {
            let resolved = rig.resolve(A, bank);
            let version = resolved.version.unwrap();
            assert!(!resolved.trusted);
            assert_eq!((version.bank_id, version.is_damaged()), (11, true));
            assert_eq!(
                version.state,
                AccountState::Present {
                    lamports: 5,
                    owner: OWNER,
                    executable: false,
                    data_len: 1 << 20,
                    data: None,
                }
            );
        }
        assert_eq!(rig.lamports(B, 12), (21, true));
        assert_eq!(rig.lamports(A, 10), (10, true));
        // An exact re-read replaces it.
        rig.baseline(3, (101, 11), &[full(A, 11, b"new")]);
        assert_eq!(rig.lamports(A, 12), (11, true));

        // The same at the root.
        rig.versions.begin_query(4, None, &[A]).unwrap();
        rig.reply(
            4,
            ROOT,
            REPLY_FROZEN,
            &[flagged(A, ACCT_DATA_TRUNCATED, 99)],
        );
        let resolved = rig.resolve(A, 10);
        assert!(!resolved.trusted);
        assert!(resolved.version.unwrap().is_damaged());
        assert_eq!(rig.lamports(A, 12), (11, true));
    }

    #[test]
    fn topology_loss_blocks_trust_until_a_correlated_banks_reply() {
        let mut rig = Rig::new();
        rig.baseline(1, ROOT, &[full(A, 10, b"")]);
        rig.create((101, 11), ROOT, 1_000);
        assert!(rig.trusted(A, 11));

        for ring in [0, 3] {
            assert_eq!(rig.loss(ring, 2_000), Applied::Loss(LossScope::Topology));
        }
        assert!(!rig.trusted(A, 11));
        assert!(!rig.trusted(A, 10));
        // The lost events: 12 was created on 11, and 11 was rooted.
        rig.tree.begin_banks_query(7, 3_000);
        let bytes = banks_reply(
            7,
            (101, 11),
            0,
            &[(101, 11, 100, 10, true), (102, 12, 101, 11, false)],
        );
        let view = BanksReplyView::parse(&bytes, Framing::Exact).unwrap();
        let applied = rig.apply(&FeedRecord::BanksReply(view));
        assert!(matches!(
            applied,
            Applied::Banks(BanksOutcome::Complete(Some(_)))
        ));
        // The root advance was folded: the baseline was carried to 11.
        assert_eq!(rig.tree.root(), Some(11));
        assert_eq!(rig.lamports(A, 11), (10, true));
        // The bank learned from the reply has no creation time: its feed
        // may be incomplete until it is frozen and re-read.
        assert_eq!(rig.lamports(A, 12), (10, false));

        // A banks query that the reply ring loses must be issued again.
        rig.loss(3, 4_000);
        rig.tree.begin_banks_query(8, 5_000);
        rig.loss(K, 5_500);
        let bytes = banks_reply(8, (101, 11), 0, &[(101, 11, 100, 10, true)]);
        let view = BanksReplyView::parse(&bytes, Framing::Exact).unwrap();
        assert_eq!(
            rig.apply(&FeedRecord::BanksReply(view)),
            Applied::Banks(BanksOutcome::Unknown)
        );
        assert!(!rig.trusted(A, 11));
    }

    #[test]
    fn bounds_degrade_trust() {
        let limits = VersionLimits {
            max_accounts: 2,
            max_versions_per_account: 2,
            max_pending_queries: 4,
        };
        let mut rig = Rig::with_limits(limits);
        rig.baseline(1, ROOT, &[full(A, 10, b""), full(B, 20, b"")]);
        rig.create((101, 11), ROOT, 1_000);
        assert!(rig.trusted(A, 11));
        // A third account does not fit: its bank has an unlisted write.
        rig.commit((101, 11), 1, &[full(C, 30, b"")]);
        assert_eq!(rig.versions.len(), 2);
        assert_eq!(rig.versions.stats().overflows, 1);
        assert_eq!(rig.resolve(C, 11).version, None);
        assert!(!rig.trusted(A, 11));
        assert!(rig.trusted(A, 10));

        // Versions per account are bounded the same way.
        rig.create((102, 12), ROOT, 1_100);
        rig.create((103, 13), ROOT, 1_200);
        rig.commit((101, 11), 2, &[full(A, 11, b"")]);
        rig.commit((102, 12), 3, &[full(A, 12, b"")]);
        rig.commit((103, 13), 4, &[full(A, 13, b"")]);
        assert_eq!(rig.versions.stats().overflows, 2);
        assert_eq!(rig.lamports(A, 13), (10, false));

        // Rooting the damaged bank carries the damage into the base, and
        // versions of the pruned fork go.
        rig.event(lifecycle(BankEventKind::Rooted, (101, 11)));
        assert_eq!(rig.versions.len(), 2);
        assert_eq!(rig.lamports(A, 11), (11, false));
        assert_eq!(rig.resolve(A, 12).version, None);
        // An account that has only versions of pruned banks is dropped.
        let mut rig = Rig::new();
        rig.create((101, 11), ROOT, 1_000);
        rig.create((102, 12), ROOT, 1_100);
        rig.commit((102, 12), 1, &[full(C, 30, b"")]);
        assert_eq!(rig.versions.len(), 1);
        rig.event(lifecycle(BankEventKind::Rooted, (101, 11)));
        assert!(rig.versions.is_empty());
    }

    impl Rig {
        /// A synthesised `LOSS` with cause 3, on ring 3 as the runner sends
        /// it.
        fn contention(&mut self, ns: u64) -> Applied {
            let loss = Loss::synthesised(ns, RING_EVENTS, LossCauseCode::EventsContention, 4);
            self.apply(&FeedRecord::Loss(loss))
        }
    }

    /// Root 11 (exact read of A there), compacted 10 (B carried from it),
    /// frozen 12 above the root with an exact read of C.
    fn trusted_three_ways() -> Rig {
        let mut rig = Rig::new();
        rig.baseline(1, ROOT, &[full(B, 20, b"")]);
        rig.create((101, 11), ROOT, 1_000);
        rig.create((102, 12), (101, 11), 1_100);
        rig.event(lifecycle(BankEventKind::Frozen, (101, 11)));
        rig.baseline(2, (101, 11), &[full(A, 11, b"")]);
        rig.event(lifecycle(BankEventKind::Frozen, (102, 12)));
        rig.baseline(3, (102, 12), &[full(C, 12, b"")]);
        rig.event(lifecycle(BankEventKind::Rooted, (101, 11)));
        assert_eq!(rig.tree.root(), Some(11));
        assert_eq!(rig.tree.state(10), BankState::Compacted);
        assert_eq!(rig.lamports(A, 11), (11, true));
        assert_eq!(rig.lamports(B, 11), (20, true));
        assert_eq!(rig.lamports(C, 12), (12, true));
        rig
    }

    #[test]
    fn a_contention_loss_is_one_joint_loss_that_retires_every_exact_read() {
        let mut rig = trusted_three_ways();
        // Queries of both kinds outstanding before the fault.
        rig.versions.begin_query(4, Some((102, 12)), &[A]).unwrap();
        assert!(rig.tree.begin_banks_query(2, 1_500));

        assert_eq!(
            LossScope::of_loss(
                &Loss::synthesised(2_000, RING_EVENTS, LossCauseCode::EventsContention, 4),
                Some(K)
            ),
            LossScope::TopologyAndAccounts
        );
        assert_eq!(
            rig.contention(2_000),
            Applied::Loss(LossScope::TopologyAndAccounts)
        );
        // Both capabilities, at once: the tree, every exact read (root,
        // carried and frozen alike), and both pending queries.
        assert!(!rig.tree.is_trusted());
        assert_eq!(rig.versions.pending_queries(), 0);
        for (key, bank) in [(A, 11), (B, 11), (C, 12)] {
            assert!(!rig.trusted(key, bank), "{key:?} in {bank}");
        }
        assert_eq!(
            rig.reply(4, (102, 12), REPLY_FROZEN, &[full(A, 11, b"")]),
            QueryOutcome::Unknown
        );
        let late = banks_reply(2, (101, 11), 0, &[(101, 11, 100, 10, true)]);
        let view = BanksReplyView::parse(&late, Framing::Exact).unwrap();
        assert_eq!(
            rig.apply(&FeedRecord::BanksReply(view)),
            Applied::Banks(BanksOutcome::Unknown)
        );

        // Topology repaired alone: no account trust comes back, nor from a
        // write or a `created` event.
        rig.seed_root(5, (101, 11), &[(102, 12, 101, 11, true)]);
        assert!(rig.tree.is_trusted());
        for (key, bank) in [(A, 11), (B, 11), (C, 12)] {
            assert!(!rig.trusted(key, bank), "{key:?} in {bank}");
        }
        rig.commit((102, 12), 9, &[full(C, 13, b"")]);
        rig.create((103, 13), (102, 12), 3_000);
        assert!(!rig.trusted(C, 13));
        assert!(!rig.trusted(C, 12));

        // Fresh exact reads restore exactly what they read.
        rig.baseline(6, (101, 11), &[full(A, 11, b""), full(B, 20, b"")]);
        assert_eq!(rig.lamports(A, 11), (11, true));
        assert_eq!(rig.lamports(B, 11), (20, true));
        assert!(!rig.trusted(C, 12));
        rig.baseline(7, (102, 12), &[full(C, 12, b"")]);
        assert_eq!(rig.lamports(C, 12), (12, true));
        // A bank created after the fault on top of it is complete.
        assert_eq!(rig.lamports(C, 13), (12, true));
    }

    #[test]
    fn after_a_contention_loss_reads_alone_do_not_restore_trust_either() {
        let mut rig = trusted_three_ways();
        rig.contention(2_000);
        // The other order: exact reads first, the tree afterwards.
        rig.baseline(4, (101, 11), &[full(A, 11, b"")]);
        assert!(!rig.trusted(A, 11), "the tree is not rebuilt yet");
        rig.seed_root(2, (101, 11), &[(102, 12, 101, 11, true)]);
        assert!(rig.trusted(A, 11));
        assert!(!rig.trusted(B, 11), "not re-read");
        // A second fault retires the new reads as well.
        rig.contention(3_000);
        rig.seed_root(3, (101, 11), &[(102, 12, 101, 11, true)]);
        assert!(!rig.trusted(A, 11));
    }

    #[test]
    fn other_causes_keep_the_meaning_of_their_ring() {
        let loss = |ring, cause| Loss::synthesised(1, ring, cause, 1);
        for (ring, cause, scope) in [
            (
                RING_EVENTS,
                LossCauseCode::RingFullOrGap,
                LossScope::Topology,
            ),
            (RING_STATUS, LossCauseCode::Overrun, LossScope::Topology),
            (RING_NONE, LossCauseCode::NoRing, LossScope::Accounts),
            (
                RING_STANDALONE_STORES,
                LossCauseCode::RingFullOrGap,
                LossScope::Accounts,
            ),
            (5, LossCauseCode::Overrun, LossScope::Accounts),
            (K, LossCauseCode::RingFullOrGap, LossScope::Replies),
            (
                RING_INJECT_RESULTS,
                LossCauseCode::RingFullOrGap,
                LossScope::Metrics,
            ),
            // Cause 3 overrides any ring id.
            (
                RING_NONE,
                LossCauseCode::EventsContention,
                LossScope::TopologyAndAccounts,
            ),
            (
                RING_STANDALONE_STORES,
                LossCauseCode::EventsContention,
                LossScope::TopologyAndAccounts,
            ),
        ] {
            assert_eq!(
                LossScope::of_loss(&loss(ring, cause), Some(K)),
                scope,
                "{ring} {cause:?}"
            );
        }
        // A topology loss leaves the exact reads: the rebuilt tree alone
        // restores them.
        let mut rig = trusted_three_ways();
        assert_eq!(
            rig.loss(RING_EVENTS, 2_000),
            Applied::Loss(LossScope::Topology)
        );
        assert!(!rig.trusted(A, 11));
        rig.seed_root(2, (101, 11), &[(102, 12, 101, 11, true)]);
        assert_eq!(rig.lamports(A, 11), (11, true));
        assert_eq!(rig.lamports(C, 12), (12, true));
    }

    /// Design 18.2: a bank with no `created` event is unknown for trust
    /// until a complete `GetBanks`, whatever `frozen` or `rooted` event,
    /// status or write is seen for it.
    #[test]
    fn banks_without_evidence_of_ancestry_give_no_trust_until_get_banks() {
        let mut rig = Rig::new();
        rig.baseline(1, ROOT, &[full(A, 10, b"")]);
        // 11 is seen frozen, then rooted, never created.
        rig.commit((101, 11), 1, &[full(A, 11, b"")]); // before any event
        rig.event(lifecycle(BankEventKind::Frozen, (101, 11)));
        rig.event(lifecycle(BankEventKind::Rooted, (101, 11)));
        assert_eq!(rig.tree.root(), Some(11));
        assert!(!rig.tree.ancestry_known(11));
        assert!(!rig.trusted(A, 11));
        // An exact read at the root is diagnostically exact, not trusted.
        rig.baseline(2, (101, 11), &[full(A, 11, b"")]);
        assert!(rig.resolve(A, 11).version.unwrap().is_baseline());
        assert!(!rig.trusted(A, 11));
        // A child created on it knows its own place, not its parent's.
        rig.create((102, 12), (101, 11), 2_000);
        assert!(rig.tree.ancestry_known(12));
        assert!(!rig.trusted(A, 12));
        // The complete `GetBanks` that names it as root supplies it.
        rig.seed_root(2, (101, 11), &[(102, 12, 101, 11, false)]);
        assert_eq!(rig.lamports(A, 11), (11, true));
        assert_eq!(rig.lamports(A, 12), (11, true));
    }

    /// A write may arrive before its bank's `created` event; the bank's
    /// creation time decides, strictly after the barrier and the loss.
    #[test]
    fn creation_times_equal_to_a_barrier_or_a_loss_are_incomplete() {
        let mut rig = Rig::new(); // barrier at 500 ns
        rig.baseline(1, ROOT, &[full(A, 10, b"")]);
        rig.commit((101, 11), 1, &[full(B, 11, b"")]); // before `created`
        rig.create((101, 11), ROOT, 500);
        rig.create((101, 12), ROOT, 501);
        assert!(!rig.trusted(A, 11), "created at the barrier");
        assert!(rig.trusted(A, 12));
        rig.loss(RING_STANDALONE_STORES, 2_000);
        rig.create((102, 13), (101, 12), 2_000);
        rig.create((102, 14), (101, 12), 2_001);
        assert!(!rig.trusted(A, 13), "created at the loss");
        // 12 existed during the loss: incomplete, and so is 14 below it.
        assert!(!rig.trusted(A, 14));
        rig.event(lifecycle(BankEventKind::Frozen, (101, 12)));
        rig.baseline(2, (101, 12), &[full(A, 10, b"")]);
        assert!(rig.trusted(A, 14));
        assert!(!rig.trusted(A, 13));
        // The early write is kept, and a feed write is never a baseline.
        assert_eq!(rig.lamports(B, 11), (11, false));
    }

    #[test]
    fn the_recent_blockhashes_sysvar_is_trusted_only_by_an_exact_read_at_the_target() {
        const S: Pubkey = SYSVAR_RECENT_BLOCKHASHES;
        let mut rig = Rig::new();
        rig.baseline(1, ROOT, &[full(S, 10, b"r"), full(A, 10, b"")]);
        assert_eq!(rig.lamports(S, 10), (10, true));
        // A complete child: A inherits trust, the sysvar does not.
        rig.create((101, 11), ROOT, 1_000);
        assert_eq!(rig.lamports(A, 11), (10, true));
        assert_eq!(rig.lamports(S, 11), (10, false));
        // An exact read at 11 is trusted at 11 only.
        rig.event(lifecycle(BankEventKind::Frozen, (101, 11)));
        rig.baseline(2, (101, 11), &[full(S, 11, b"s")]);
        assert_eq!(rig.lamports(S, 11), (11, true));
        rig.create((102, 12), (101, 11), 1_100);
        assert_eq!(rig.lamports(S, 12), (11, false));
        // Rooted, the read at 11 is the root's own: still trusted there.
        rig.event(lifecycle(BankEventKind::Rooted, (101, 11)));
        assert_eq!(rig.lamports(S, 11), (11, true));
        // After compaction past it, the base from 11 does not serve 12.
        rig.event(lifecycle(BankEventKind::Frozen, (102, 12)));
        rig.event(lifecycle(BankEventKind::Rooted, (102, 12)));
        assert_eq!(rig.lamports(S, 12), (11, false));
        assert_eq!(rig.lamports(A, 12), (10, true));
        rig.baseline(3, (102, 12), &[full(S, 12, b"t")]);
        assert_eq!(rig.lamports(S, 12), (12, true));
    }

    const BASE58_ALPHABET: &[u8; 58] =
        b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    /// `WRITES_TRUNCATED` records of banks that are provably gone (never
    /// created, a higher id than the root's, a slot at or below it) leave
    /// no damage marker and cannot raise the floor below which every bank
    /// counts as incomplete: the surviving lineage keeps its trust.
    #[test]
    fn truncations_of_dead_banks_do_not_damage_the_surviving_lineage() {
        let mut rig = Rig::new();
        rig.baseline(1, ROOT, &[full(A, 10, b"")]);
        rig.create((101, 11), ROOT, 1_000);
        rig.event(lifecycle(BankEventKind::Rooted, (101, 11)));
        rig.create((102, 12), (101, 11), 1_100);
        assert!(rig.trusted(A, 12));
        // More dead banks than the marker set holds.
        for id in 100..(100 + MAX_TRUNCATED_BANKS as u64 + 50) {
            rig.commit_flags((101, id), id, TX_WRITES_TRUNCATED, true, &[]);
        }
        assert!(rig.trusted(A, 12));
        assert!(rig.versions.truncated.is_empty());
        assert_eq!(rig.versions.truncated_floor, None);
        // A live unknown bank above the root's slot does take a marker,
        // with its slot, and loses it when the root passes that slot.
        rig.commit_flags((103, 60), 9_000, TX_WRITES_TRUNCATED, true, &[]);
        assert_eq!(rig.versions.truncated.get(&60), Some(&103));
        assert!(rig.trusted(A, 12));
        rig.event(lifecycle(BankEventKind::Frozen, (102, 12)));
        rig.event(lifecycle(BankEventKind::Rooted, (102, 12)));
        rig.create((104, 61), (102, 12), 1_200);
        rig.event(lifecycle(BankEventKind::Rooted, (104, 61)));
        assert!(rig.versions.truncated.is_empty());
    }

    /// Test-only decoder of a 32-byte key: big-endian base 58 into 32
    /// bytes, which also gives each leading `1` its zero byte.
    fn base58_pubkey(text: &[u8]) -> Pubkey {
        let mut out = [0u8; 32];
        for character in text {
            let digit = BASE58_ALPHABET
                .iter()
                .position(|c| c == character)
                .expect("a base58 character");
            let mut carry = digit as u32;
            for byte in out.iter_mut().rev() {
                carry += u32::from(*byte) * 58;
                *byte = (carry & 0xff) as u8;
                carry >>= 8;
            }
            assert_eq!(carry, 0, "more than 32 bytes");
        }
        out
    }

    /// Test-only encoder, to check the decoder both ways.
    fn base58(bytes: &[u8; 32]) -> String {
        let mut digits: Vec<u8> = Vec::new(); // little-endian base 58
        for byte in bytes {
            let mut carry = u32::from(*byte);
            for digit in &mut digits {
                carry += u32::from(*digit) << 8;
                *digit = (carry % 58) as u8;
                carry /= 58;
            }
            while carry > 0 {
                digits.push((carry % 58) as u8);
                carry /= 58;
            }
        }
        let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
        let mut text = "1".repeat(zeros);
        text.extend(
            digits
                .iter()
                .rev()
                .map(|digit| BASE58_ALPHABET[*digit as usize] as char),
        );
        text
    }

    #[test]
    fn the_sysvar_key_is_the_canonical_base58_value() {
        assert_eq!(
            base58(&SYSVAR_RECENT_BLOCKHASHES),
            "SysvarRecentB1ockHashes11111111111111111111"
        );
        assert_eq!(
            base58_pubkey(b"SysvarRecentB1ockHashes11111111111111111111"),
            SYSVAR_RECENT_BLOCKHASHES
        );
        assert_eq!(base58_pubkey(b"11111111111111111111111111111111"), [0; 32]);
        // The clock sysvar, a well-known value.
        assert_eq!(
            base58_pubkey(b"SysvarC1ock11111111111111111111111111111111"),
            [
                6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94,
                184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0
            ]
        );
        for key in [[0xFF; 32], [7; 32], A] {
            assert_eq!(base58_pubkey(base58(&key).as_bytes()), key);
        }
    }

    /// Design 5.6 by id *and* slot: when the root passes a slot, every
    /// other bank of that slot or below goes with its versions, also one
    /// known only from a write whose `discarded` event was lost, and late
    /// records of them change nothing; the root's lineage is kept.
    #[test]
    fn banks_at_or_below_the_root_slot_go_whatever_their_id() {
        let mut rig = Rig::new();
        rig.baseline(
            1,
            ROOT,
            &[full(A, 10, b""), full(B, 20, b""), full(C, 30, b"")],
        );
        rig.create((101, 11), ROOT, 1_000);
        // A private bank of the same slot with a preparation write, and a
        // child of it.
        rig.create((101, 12), ROOT, 1_050);
        rig.commit((101, 12), 1, &[full(A, 12, b"")]);
        rig.create((102, 14), (101, 12), 1_100);
        rig.commit((102, 14), 2, &[full(A, 14, b"")]);
        // A bank known only from its write; its `discarded` is lost.
        rig.commit((101, 13), 3, &[full(B, 13, b"")]);
        // The true lineage.
        rig.create((102, 15), (101, 11), 1_200);
        rig.commit((102, 15), 4, &[full(C, 35, b"")]);

        rig.event(lifecycle(BankEventKind::Rooted, (101, 11)));
        for id in [12, 13, 14] {
            assert_eq!(rig.resolve(A, id).version, None, "bank {id}");
            assert_eq!(rig.resolve(B, id).version, None, "bank {id}");
        }
        assert_eq!(rig.tree.state_at(13, 101), BankState::Removed);
        assert_eq!(rig.tree.state(12), BankState::Removed);
        assert_eq!(rig.tree.state(14), BankState::Removed);
        // No stored version of a gone bank is left behind.
        let stale = rig.versions.stats().stale_writes;
        rig.commit((101, 13), 5, &[full(B, 99, b"")]);
        rig.commit((101, 12), 6, &[full(A, 99, b"")]);
        assert_eq!(rig.versions.stats().stale_writes, stale + 2);
        assert_eq!(rig.resolve(B, 13).version, None);
        // Late events do not bring them back.
        rig.create((101, 13), ROOT, 1_060);
        rig.create((103, 16), (101, 13), 1_300);
        rig.event(lifecycle(BankEventKind::Frozen, (101, 13)));
        assert_eq!(rig.tree.state(16), BankState::Removed);
        assert_eq!(rig.tree.state_at(13, 101), BankState::Removed);
        // The root and its descendant are kept, with their trust.
        assert_eq!(rig.lamports(A, 11), (10, true));
        assert_eq!(rig.lamports(B, 15), (20, true));
        assert_eq!(rig.lamports(C, 15), (35, true));
        assert!(rig.tree.is_trusted());
    }

    /// The widened rule of the pool cache design: a `TX_COMMIT` write with
    /// all of the data of an account that a subscribed program owns is a
    /// baseline in its bank from its `commit_seq` on, and for descendants.
    #[test]
    fn a_full_commit_of_a_subscribed_owners_account_is_a_baseline() {
        let mut rig = Rig::subscribed();
        rig.create((101, 11), ROOT, 1_000);
        rig.create((102, 12), (101, 11), 1_100);
        // Nothing was ever read with a query.
        rig.commit((101, 11), 1, &[full(A, 11, b"a"), foreign(B, 21, b"b")]);
        assert_eq!(rig.view(A, 11), (Some(11), true));
        assert_eq!(rig.view(A, 12), (Some(11), true));
        assert!(
            !rig.versions
                .resolve(&rig.tree, &A, 11)
                .version
                .unwrap()
                .is_baseline()
        );
        // Another owner: a later write of it need not be in the feed.
        assert_eq!(rig.view(B, 11), (Some(21), false));
        assert_eq!(rig.view(B, 12), (Some(21), false));
        // A standalone store is not a `TX_COMMIT`.
        rig.store((101, 11), 2, full(C, 31, b"c"));
        assert_eq!(rig.view(C, 11), (Some(31), false));

        // A short write is no baseline, and ends the one inherited.
        rig.commit((102, 12), 3, &[flagged(A, ACCT_DATA_TRUNCATED, 9)]);
        assert_eq!(rig.view(A, 12), (Some(5), false));
        assert_eq!(rig.view(A, 11), (Some(11), true));
        // A later full write is one from its `commit_seq` on, whatever was
        // short before it, also when that arrives afterwards.
        rig.commit((102, 12), 5, &[full(A, 12, b"whole")]);
        assert_eq!(rig.view(A, 12), (Some(12), true));
        rig.commit((102, 12), 4, &[flagged(A, ACCT_DATA_OMITTED, 4)]);
        assert_eq!(rig.view(A, 12), (Some(12), true));
        // A short write after it ends it.
        rig.commit((102, 12), 6, &[flagged(A, ACCT_DATA_OMITTED, 4)]);
        assert_eq!(rig.view(A, 12), (Some(5), false));

        // A record without its body does not say which write is the last.
        rig.create((103, 13), (101, 11), 1_200);
        rig.commit_flags((103, 13), 7, 0, false, &[full(A, 13, b"")]);
        assert_eq!(rig.view(A, 13), (Some(13), false));
    }

    /// The bank of a feed baseline must be complete, in whatever order the
    /// records that say otherwise arrive.
    #[test]
    fn a_feed_baseline_needs_a_complete_bank_in_any_arrival_order() {
        let mut rig = Rig::subscribed();
        // Created before the barrier at 500 ns: writes may be missing.
        rig.create((101, 11), ROOT, 400);
        rig.commit((101, 11), 1, &[full(A, 11, b"")]);
        assert_eq!(rig.view(A, 11), (Some(11), false));

        rig.create((102, 12), ROOT, 1_000);
        rig.create((103, 13), (102, 12), 1_100);
        rig.commit((102, 12), 2, &[full(A, 12, b"")]);
        assert_eq!(rig.view(A, 12), (Some(12), true));
        assert_eq!(rig.view(A, 13), (Some(12), true));
        // `WRITES_TRUNCATED` in that bank, seen only now: an unlisted write
        // may be later than the full one.
        rig.commit_flags((102, 12), 3, TX_WRITES_TRUNCATED, true, &[full(B, 22, b"")]);
        assert_eq!(rig.view(A, 12), (Some(12), false));
        assert_eq!(rig.view(A, 13), (Some(12), false));
        assert_eq!(rig.view(B, 12), (Some(22), false));
        // A full write in the complete child is a baseline again.
        rig.commit((103, 13), 4, &[full(A, 13, b"")]);
        assert_eq!(rig.view(A, 13), (Some(13), true));

        // A loss on a commit ring: every bank created before it.
        assert_eq!(rig.loss(4, 2_000), Applied::Loss(LossScope::Accounts));
        assert_eq!(rig.view(A, 13), (Some(13), false));
        rig.create((104, 14), (103, 13), 2_100);
        assert_eq!(rig.view(A, 14), (Some(13), false));
        rig.commit((104, 14), 5, &[full(A, 14, b"")]);
        assert_eq!(rig.view(A, 14), (Some(14), true));

        // A cause-3 loss, on whatever ring it is reported.
        let loss = Loss::synthesised(3_000, RING_EVENTS, LossCauseCode::EventsContention, 1);
        assert_eq!(
            rig.apply(&FeedRecord::Loss(loss)),
            Applied::Loss(LossScope::TopologyAndAccounts)
        );
        assert_eq!(rig.view(A, 14), (Some(14), false));
    }

    /// The owner condition holds for every source of a baseline, a
    /// `GetAccounts` reply included.
    #[test]
    fn beyond_the_bank_it_was_read_from_an_account_needs_a_subscribed_owner() {
        let mut rig = Rig::subscribed();
        rig.baseline(
            1,
            ROOT,
            &[
                full(A, 10, b"a"),
                foreign(B, 20, b"b"),
                flagged(C, ACCT_MISSING, 0),
            ],
        );
        rig.create((101, 11), ROOT, 1_000);
        rig.create((102, 12), (101, 11), 1_100);
        rig.create((103, 13), (102, 12), 1_200);
        // In the bank that was read, everything is as it was read.
        assert_eq!(rig.view(A, 10), (Some(10), true));
        assert_eq!(rig.view(B, 10), (Some(20), true));
        assert_eq!(rig.view(C, 10), (None, true));
        // After it, only what a subscribed program owns.
        assert_eq!(rig.view(A, 11), (Some(10), true));
        assert_eq!(rig.view(B, 11), (Some(20), false));
        // A missing account only if the module says that a subscribed
        // program alone creates it. That says nothing of another owner.
        assert_eq!(rig.view(C, 11), (None, false));
        assert_eq!(rig.view_derived(C, 11), (None, true));
        assert_eq!(rig.view_derived(B, 11), (Some(20), false));

        // The owner changes to another program. The feed has that write,
        // but not what follows it.
        rig.commit((101, 11), 1, &[foreign(A, 11, b"a")]);
        assert_eq!(rig.view(A, 11), (Some(11), false));
        assert_eq!(rig.view(A, 12), (Some(11), false));
        // Back under a subscribed program, with all of its data.
        rig.commit((102, 12), 2, &[full(A, 12, b"a")]);
        assert_eq!(rig.view(A, 12), (Some(12), true));
        assert_eq!(rig.view(A, 13), (Some(12), true));

        // Created by the subscribed program, then closed.
        rig.commit((101, 11), 3, &[full(C, 7, b"new")]);
        assert_eq!(rig.view(C, 11), (Some(7), true));
        rig.commit((102, 12), 4, &[flagged(C, ACCT_CLOSED, 0)]);
        assert_eq!(rig.view(C, 13), (None, false));
        assert_eq!(rig.view_derived(C, 13), (None, true));

        // An exact read of a later bank is trusted there, and only there.
        rig.baseline(2, (102, 12), &[foreign(B, 22, b"b")]);
        assert_eq!(rig.view(B, 12), (Some(22), true));
        assert_eq!(rig.view(B, 13), (Some(22), false));
        // The same at the root, once that bank is rooted.
        rig.event(lifecycle(BankEventKind::Rooted, (102, 12)));
        assert_eq!(rig.view(B, 12), (Some(22), true));
        assert_eq!(rig.view(B, 13), (Some(22), false));
        assert_eq!(rig.view(A, 13), (Some(12), true));
    }

    /// A feed baseline that the root passes is carried by the base like a
    /// read that was folded: until the next loss, and until a late record
    /// shows its bank to be incomplete.
    #[test]
    fn a_feed_baseline_is_carried_below_the_root() {
        let mut rig = Rig::subscribed();
        rig.create((101, 11), ROOT, 1_000);
        rig.create((102, 12), (101, 11), 1_100);
        rig.create((103, 13), (102, 12), 1_200);
        rig.commit((101, 11), 1, &[full(A, 11, b""), foreign(B, 21, b"")]);
        rig.commit((102, 12), 2, &[full(C, 32, b"")]);
        rig.event(lifecycle(BankEventKind::Rooted, (102, 12)));
        assert_eq!(rig.view(A, 12), (Some(11), true));
        assert_eq!(rig.view(A, 13), (Some(11), true));
        assert_eq!(rig.view(B, 13), (Some(21), false));
        assert_eq!(rig.view(C, 13), (Some(32), true));

        // A short write of an older bank that arrives late: the full write
        // came after it.
        rig.commit(ROOT, 0, &[flagged(A, ACCT_DATA_TRUNCATED, 9)]);
        assert_eq!(rig.view(A, 13), (Some(11), true));
        // A late `WRITES_TRUNCATED` of the bank of A's write ends it. C was
        // written in full in a later bank.
        rig.commit_flags((101, 11), 3, TX_WRITES_TRUNCATED, true, &[]);
        assert_eq!(rig.view(A, 13), (Some(11), false));
        assert_eq!(rig.view(C, 13), (Some(32), true));
        // The same of C's own bank ends that too.
        rig.commit_flags((102, 12), 4, TX_WRITES_TRUNCATED, true, &[]);
        assert_eq!(rig.view(C, 13), (Some(32), false));

        // A loss retires what was carried; a read of the root restores it.
        let mut rig = Rig::subscribed();
        rig.create((101, 11), ROOT, 1_000);
        rig.commit((101, 11), 1, &[full(A, 11, b"")]);
        rig.event(lifecycle(BankEventKind::Rooted, (101, 11)));
        assert_eq!(rig.view(A, 11), (Some(11), true));
        assert_eq!(rig.loss(4, 5_000), Applied::Loss(LossScope::Accounts));
        assert_eq!(rig.view(A, 11), (Some(11), false));
        rig.baseline(1, (101, 11), &[full(A, 11, b"")]);
        assert_eq!(rig.view(A, 11), (Some(11), true));
    }

    #[test]
    fn a_reply_that_the_root_passed_is_no_baseline() {
        let mut rig = Rig::subscribed();
        rig.versions.begin_query(1, Some(ROOT), &[A]).unwrap();
        assert_eq!(
            rig.reply(1, ROOT, REPLY_BANK_PASSED, &[]),
            QueryOutcome::Rejected(QueryReject::BankPassed)
        );
        assert_eq!(rig.versions.pending_queries(), 0);
        assert_eq!(rig.versions.resolve(&rig.tree, &A, 10).version, None);
    }

    /// Random histories with damage, loss and reordering. Whatever
    /// is called trusted once everything has arrived is the true state.
    #[test]
    fn whatever_is_trusted_in_a_random_history_is_the_true_state() {
        use std::collections::{BTreeMap, VecDeque};
        type State = Option<(Pubkey, u64)>;
        #[derive(Clone)]
        struct SimBank {
            id: (u64, u64),
            parent: u64,
            state: BTreeMap<Pubkey, State>,
            frozen: bool,
        }
        enum Rec {
            Commit((u64, u64), u64, u8, bool, Vec<Acct>),
            Store((u64, u64), u64, Acct),
            Loss(u64),
            Reply(u64, (u64, u64), u8, Vec<Acct>),
        }
        let acct = |key: Pubkey, state: &State, missing: bool| match state {
            Some((owner, lamports)) => Acct {
                owner: *owner,
                ..full(key, *lamports, b"data")
            },
            None => flagged(key, if missing { ACCT_MISSING } else { ACCT_CLOSED }, 0),
        };
        let mut seen = [0u64; 8];
        // 6,000 histories take about 2 s in a debug build and give each
        // kind of trusted answer several times the 1,000 required below.
        for seed in 1..=6_000u64 {
            let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut r = move |n: u64| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 11) % n
            };
            let lossy = r(3);
            let mut rig = Rig::subscribed();
            let keys = [A, B, C];
            let mut uniq = 1_000u64;
            let mut first = BTreeMap::new();
            first.insert(A, Some((OWNER, 1)));
            first.insert(
                B,
                if r(2) == 0 {
                    None
                } else {
                    Some((OTHER_OWNER, 2))
                },
            );
            first.insert(C, if r(2) == 0 { None } else { Some((OWNER, 3)) });
            let mut banks: BTreeMap<u64, SimBank> = BTreeMap::new();
            banks.insert(
                10,
                SimBank {
                    id: ROOT,
                    parent: 0,
                    state: first,
                    frozen: true,
                },
            );
            let (mut root, mut next_id, mut seq, mut ns, mut query) =
                (10u64, 11u64, 0u64, 1_000u64, 10u64);
            let mut events: VecDeque<crate::wire::BankEvent> = VecDeque::new();
            let mut feed: Vec<Rec> = Vec::new();
            for _ in 0..(5 + r(45)) {
                ns += 10;
                let ids: Vec<u64> = banks.keys().copied().collect();
                let pick = ids[r(ids.len() as u64) as usize];
                match r(12) {
                    0 | 1 => {
                        let parent = banks[&pick].clone();
                        if parent.frozen {
                            let id = (parent.id.0 + 1 + r(2), next_id);
                            next_id += 1;
                            events.push_back(created(id, parent.id, ns));
                            banks.insert(
                                id.1,
                                SimBank {
                                    id,
                                    parent: parent.id.1,
                                    state: parent.state,
                                    frozen: false,
                                },
                            );
                        }
                    }
                    2..=6 => {
                        let Some(bank) = banks.values_mut().filter(|b| !b.frozen).last() else {
                            continue;
                        };
                        seq += 1;
                        let mut writes = Vec::new();
                        for key in keys {
                            if r(2) == 0 {
                                continue;
                            }
                            let before = bank.state[&key];
                            uniq += 1;
                            let after = match r(4) {
                                0 => None,
                                1 if key != C => Some((OTHER_OWNER, uniq)),
                                _ => Some((OWNER, uniq)),
                            };
                            bank.state.insert(key, after);
                            let ours = |s: &State| s.is_some_and(|s| s.0 == OWNER);
                            if ours(&before) || ours(&after) {
                                writes.push(acct(key, &after, false));
                            }
                        }
                        if writes.is_empty() {
                            continue;
                        }
                        let store = writes.len() == 1 && r(3) == 0;
                        let mode = if lossy == 0 {
                            9
                        } else {
                            r(if lossy == 1 { 30 } else { 8 })
                        };
                        if mode == 0 {
                            feed.push(Rec::Loss(ns));
                            continue;
                        }
                        if store {
                            feed.push(Rec::Store(bank.id, seq, writes[0]));
                            continue;
                        }
                        let (mut flags, mut body) = (0, true);
                        match mode {
                            1 => {
                                writes.pop();
                                flags = TX_WRITES_TRUNCATED
                            }
                            2 => body = false,
                            3 => {
                                for w in &mut writes {
                                    if w.flags == 0 {
                                        w.flags = ACCT_DATA_OMITTED;
                                        w.data = b""
                                    }
                                }
                            }
                            _ => {}
                        }
                        feed.push(Rec::Commit(bank.id, seq, flags, body, writes));
                    }
                    7 | 8 => {
                        let bank = banks.get_mut(&pick).unwrap();
                        if !bank.frozen {
                            bank.frozen = true;
                            events.push_back(lifecycle(BankEventKind::Frozen, bank.id));
                        }
                    }
                    9 => {
                        if pick == root || !banks[&pick].frozen {
                            continue;
                        }
                        root = pick;
                        events.push_back(lifecycle(BankEventKind::Rooted, banks[&pick].id));
                        let mut keep = vec![root];
                        for (id, bank) in &banks {
                            if keep.contains(&bank.parent) {
                                keep.push(*id)
                            }
                        }
                        banks.retain(|id, bank| {
                            let kept = keep.contains(id);
                            if !kept && bank.id.1 > 0 && bank.frozen && r(2) == 0 {
                                events.push_back(lifecycle(BankEventKind::Discarded, bank.id));
                            }
                            kept
                        });
                    }
                    _ => {
                        let bank = &banks[&pick];
                        if !bank.frozen {
                            continue;
                        }
                        query += 1;
                        if rig
                            .versions
                            .begin_query(query, Some(bank.id), &keys)
                            .is_err()
                        {
                            continue;
                        }
                        let accts = keys
                            .iter()
                            .map(|k| acct(*k, &bank.state[k], true))
                            .collect();
                        feed.push(Rec::Reply(query, bank.id, REPLY_FROZEN, accts));
                    }
                }
                // Deliver some, in any order; now and then everything.
                let all = r(4) == 0;
                while !(feed.is_empty() && events.is_empty()) && (all || r(2) == 0) {
                    if !events.is_empty() && (feed.is_empty() || r(2) == 0) {
                        let event = events.pop_front().unwrap();
                        let _ = rig.apply(&FeedRecord::BankEvent(event));
                        continue;
                    }
                    let at = r(feed.len() as u64) as usize;
                    match feed.swap_remove(at) {
                        Rec::Commit(bank, seq, flags, body, writes) => {
                            rig.commit_flags(bank, seq, flags, body, &writes)
                        }
                        Rec::Store(bank, seq, write) => rig.store(bank, seq, write),
                        Rec::Loss(ns) => {
                            let _ = rig.loss(4, ns);
                        }
                        Rec::Reply(id, bank, flags, accts) => {
                            let _ = rig.reply(id, bank, flags, &accts);
                        }
                    }
                }
                if !(feed.is_empty() && events.is_empty()) {
                    continue;
                }
                for bank in banks.values() {
                    for key in keys {
                        for absent in [Absent::AnyoneCreates, Absent::SubscribedCreates] {
                            if key != C && absent == Absent::SubscribedCreates {
                                continue;
                            }
                            let got = rig
                                .versions
                                .resolve_with(&rig.tree, &key, bank.id.1, absent);
                            seen[0] += 1;
                            if !got.trusted {
                                continue;
                            }
                            let Some(version) = got.version else { continue };
                            let truth = bank.state[&key];
                            match &version.state {
                                AccountState::Present {
                                    owner,
                                    lamports,
                                    data,
                                    ..
                                } => {
                                    seen[1 + usize::from(bank.id.1 == root)] += 1;
                                    seen[3] += u64::from(!version.is_baseline());
                                    assert_eq!(
                                        Some((*owner, *lamports)),
                                        truth,
                                        "seed {seed} bank {:?} key {} root {root}",
                                        bank.id,
                                        key[0]
                                    );
                                    assert!(data.is_some(), "seed {seed}: trusted without data");
                                }
                                _ => {
                                    seen[4 + usize::from(version.is_baseline())] += 1;
                                    assert_eq!(
                                        None, truth,
                                        "seed {seed} bank {:?} key {} root {root}",
                                        bank.id, key[0]
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        println!(
            "asked {} trusted-present above-root {} at-root {} (from the feed {}), absent feed {} \
             read {}",
            seen[0], seen[1], seen[2], seen[3], seen[4], seen[5]
        );
        assert!(seen[1..6].iter().all(|n| *n > 1_000), "{seen:?}");
    }

    #[test]
    fn deshred_ring_loss_never_invalidates_committed_account_baselines() {
        const DESHRED_RING: u32 = 4;
        // Scope classification helpers keep `LossScope::of` intact and classify
        // the dedicated deshred ring (or `LOSS_FLAG_DESHRED`) as `Deshred`.
        assert_eq!(LossScope::of(DESHRED_RING, Some(K)), LossScope::Accounts);
        assert_eq!(
            LossScope::of_with_deshred(DESHRED_RING, Some(K), Some(DESHRED_RING)),
            LossScope::Deshred
        );
        // Even before reply_ring is known, a deshred ring loss is `Deshred`.
        assert_eq!(
            LossScope::of_with_deshred(DESHRED_RING, None, Some(DESHRED_RING)),
            LossScope::Deshred
        );
        // Other pool rings remain Accounts / AccountsAndReplies.
        assert_eq!(
            LossScope::of_with_deshred(5, Some(K), Some(DESHRED_RING)),
            LossScope::Accounts
        );
        assert_eq!(
            LossScope::of_with_deshred(5, None, Some(DESHRED_RING)),
            LossScope::AccountsAndReplies
        );
        // Fixed rings, RING_NONE, reply_ring, and cause-3 contention are never Deshred.
        for (ring, cause, expected) in [
            (RING_STATUS, LossCauseCode::Overrun, LossScope::Topology),
            (RING_EVENTS, LossCauseCode::Overrun, LossScope::Topology),
            (
                RING_INJECT_RESULTS,
                LossCauseCode::Overrun,
                LossScope::Metrics,
            ),
            (
                RING_STANDALONE_STORES,
                LossCauseCode::Overrun,
                LossScope::Accounts,
            ),
            (RING_NONE, LossCauseCode::NoRing, LossScope::Accounts),
            (K, LossCauseCode::Overrun, LossScope::Replies),
            (
                DESHRED_RING,
                LossCauseCode::EventsContention,
                LossScope::TopologyAndAccounts,
            ),
        ] {
            let loss = Loss::synthesised(1_000, ring, cause, 1);
            assert_eq!(
                LossScope::of_loss_with_flags(
                    &loss,
                    LOSS_FLAG_DESHRED,
                    Some(K),
                    Some(DESHRED_RING)
                ),
                expected
            );
        }

        // End-to-end mirror baseline survival: establish a trusted baseline
        // folded through complete banks, then inject deshred ring overruns via
        // both `LOSS_FLAG_DESHRED` and `set_deshred_ring`.
        let mut rig = Rig::subscribed();
        rig.baseline(1, ROOT, &[full(A, 100, b"v1")]);
        let b1 = (ROOT.0 + 1, ROOT.1 + 1);
        let b2 = (ROOT.0 + 2, ROOT.1 + 2);
        let b3 = (ROOT.0 + 3, ROOT.1 + 3);
        rig.create(b1, ROOT, 1_000);
        rig.commit(b1, 1, &[full(A, 110, b"v2")]);
        rig.event(lifecycle(BankEventKind::Rooted, b1));
        rig.create(b2, b1, 2_000);

        assert_eq!(rig.view(A, b2.1), (Some(110), true));

        // Overrun on deshred ring tagged with `LOSS_FLAG_DESHRED` (even without
        // `set_deshred_ring` and with `reply_ring = None`).
        let overrun = FeedRecord::Loss(Loss::synthesised(
            2_500,
            DESHRED_RING,
            LossCauseCode::Overrun,
            0,
        ));
        assert_eq!(
            rig.versions
                .apply_with_flags(&mut rig.tree, &overrun, LOSS_FLAG_DESHRED, None),
            Applied::Loss(LossScope::Deshred)
        );
        assert_eq!(rig.view(A, b2.1), (Some(110), true));

        // Overrun on deshred ring identified via `set_deshred_ring` with flags = 0.
        rig.versions.set_deshred_ring(Some(DESHRED_RING));
        assert_eq!(rig.versions.deshred_ring(), Some(DESHRED_RING));
        assert_eq!(
            rig.versions.apply(&mut rig.tree, &overrun, Some(K)),
            Applied::Loss(LossScope::Deshred)
        );
        assert_eq!(rig.view(A, b2.1), (Some(110), true));

        // A subsequent bank created after the deshred overrun stays trusted.
        rig.create(b3, b2, 3_000);
        rig.commit(b3, 2, &[full(A, 120, b"v3")]);
        assert_eq!(rig.view(A, b3.1), (Some(120), true));

        // Contrast: a real account pool ring overrun DOES invalidate the baseline.
        let acct_loss = FeedRecord::Loss(Loss::synthesised(3_500, 5, LossCauseCode::Overrun, 0));
        assert_eq!(
            rig.versions.apply(&mut rig.tree, &acct_loss, Some(K)),
            Applied::Loss(LossScope::Accounts)
        );
        assert_eq!(rig.view(A, b3.1), (Some(120), false));
    }

    #[test]
    fn filtered_writes_skip_without_overflow_or_bank_truncation() {
        const D: Pubkey = [4; 32];
        const E: Pubkey = [5; 32];

        let limits = VersionLimits {
            max_accounts: 2,
            max_versions_per_account: 2,
            max_pending_queries: 4,
        };
        let mut rig = Rig::with(limits, &[OWNER]);
        rig.baseline(1, ROOT, &[full(A, 10, b"a0"), full(B, 20, b"b0")]);
        let b1 = (101, 11);
        let b2 = (102, 12);
        rig.create(b1, ROOT, 1_000);
        rig.create(b2, b1, 1_100);
        assert_eq!(rig.view(A, b1.1), (Some(10), true));
        assert_eq!(rig.view(B, b1.1), (Some(20), true));

        // Build a TX_COMMIT touching existing A and new transient C, D.
        let mut buf = vec![0u8; 4096];
        let fixed_part = TxCommit {
            prefix: prefix(b1, 1, 1_050),
            ..TxCommit::ZERO
        };
        let mut encoder = TxCommitEncoder::new(&mut buf, &fixed_part).unwrap();
        encoder.body(&TxBody::ZERO, |_| Ok(())).unwrap();
        for acct in [full(A, 11, b"a1"), full(C, 30, b"c1"), full(D, 40, b"d1")] {
            encoder.write(&fixed(&acct), acct.data).unwrap();
        }
        let len = encoder.finish().unwrap();
        let view = TxCommitView::parse(&buf[..len], Framing::Exact).unwrap();

        let mut seen = Vec::new();
        let applied = rig.versions.apply_with_filter(
            &mut rig.tree,
            &FeedRecord::TxCommit(view),
            0,
            Some(K),
            |key, write: &AccountWriteView<'_>, is_existing| {
                seen.push((*key, write.fixed.lamports, is_existing));
                is_existing
            },
        );
        assert_eq!(applied, Applied::State);
        assert_eq!(seen, vec![(A, 11, true), (C, 30, false), (D, 40, false)]);
        assert_eq!(rig.versions.len(), 2);
        assert_eq!(rig.versions.stats().overflows, 0);
        assert!(rig.versions.truncated.is_empty());
        assert_eq!(rig.view(A, b1.1), (Some(11), true));
        assert_eq!(rig.view(A, b2.1), (Some(11), true));
        assert_eq!(rig.view(B, b2.1), (Some(20), true));
        assert_eq!(
            rig.versions.resolve(&rig.tree, &C, b1.1),
            Resolved {
                version: None,
                trusted: false,
            }
        );
        assert_eq!(
            rig.versions.resolve(&rig.tree, &D, b1.1),
            Resolved {
                version: None,
                trusted: false,
            }
        );

        // Standalone ACCOUNT_WRITE filtered out via both apply_with_filter and
        // on_account_write_filtered never increments overflows or truncates.
        let mut store_buf = vec![0u8; 1024];
        let acct_e = full(E, 50, b"e1");
        let store_len = encode_account_write(
            &mut store_buf,
            &prefix(b1, 2, 1_060),
            &fixed(&acct_e),
            acct_e.data,
        )
        .unwrap();
        let record = AccountWriteRecord::parse(&store_buf[..store_len], Framing::Exact).unwrap();
        assert_eq!(
            rig.versions.apply_with_filter(
                &mut rig.tree,
                &FeedRecord::AccountWrite(record),
                0,
                Some(K),
                |key, _, is_existing| {
                    assert_eq!(*key, E);
                    assert!(!is_existing);
                    false
                },
            ),
            Applied::State
        );
        let record = AccountWriteRecord::parse(&store_buf[..store_len], Framing::Exact).unwrap();
        rig.versions
            .on_account_write_filtered(&rig.tree, &record, |_, _, _| false);
        assert_eq!(rig.versions.len(), 2);
        assert_eq!(rig.versions.stats().overflows, 0);
        assert!(rig.versions.truncated.is_empty());
        assert_eq!(rig.view(B, b2.1), (Some(20), true));

        // apply_with_filter preserves record_flags handling (e.g. LOSS_FLAG_DESHRED).
        let deshred_loss = FeedRecord::Loss(Loss::synthesised(1_200, 4, LossCauseCode::Overrun, 0));
        assert_eq!(
            rig.versions.apply_with_filter(
                &mut rig.tree,
                &deshred_loss,
                LOSS_FLAG_DESHRED,
                Some(K),
                |_, _, _| false,
            ),
            Applied::Loss(LossScope::Deshred)
        );
        assert_eq!(rig.view(A, b2.1), (Some(11), true));

        // Wire-level TX_WRITES_TRUNCATED still damages the bank even when
        // individual writes in the commit are filtered out.
        let mut trunc_buf = vec![0u8; 4096];
        let mut trunc_enc = TxCommitEncoder::new(
            &mut trunc_buf,
            &TxCommit {
                prefix: prefix(b2, 3, 1_150),
                ..TxCommit::ZERO
            },
        )
        .unwrap();
        trunc_enc.body(&TxBody::ZERO, |_| Ok(())).unwrap();
        trunc_enc.write(&fixed(&acct_e), acct_e.data).unwrap();
        trunc_enc.mark_writes_truncated();
        let trunc_len = trunc_enc.finish().unwrap();
        let trunc_view = TxCommitView::parse(&trunc_buf[..trunc_len], Framing::Exact).unwrap();
        rig.versions
            .on_tx_commit_filtered(&rig.tree, &trunc_view, |_, _, _| false);
        assert_eq!(rig.versions.stats().overflows, 0);
        assert!(rig.versions.truncated.contains_key(&b2.1));
        assert_eq!(rig.view(A, b2.1), (Some(11), false));
        assert_eq!(rig.view(A, b1.1), (Some(11), true));

        // Unfiltered apply / apply_with_flags preserves exact legacy overflow
        // and bank-truncation semantics at max_accounts = 2.
        rig.commit(b1, 4, &[full(C, 31, b"c2")]);
        assert_eq!(rig.versions.len(), 2);
        assert_eq!(rig.versions.stats().overflows, 1);
        assert!(rig.versions.truncated.contains_key(&b1.1));
        assert_eq!(rig.view(A, b1.1), (Some(11), false));
        assert_eq!(rig.view(A, ROOT.1), (Some(10), true));
        #[cfg(not(loom))]
        rig.versions.audit();
    }

    #[test]
    fn forget_evicts_cleanly_recycles_buffers_and_respects_pending_queries() {
        let mut rig = Rig::subscribed();
        let b1 = (101, 11);
        let b2 = (102, 12);
        let b3 = (103, 13);
        rig.baseline(
            1,
            ROOT,
            &[
                full(A, 10, b"alpha-base-0123456789"),
                full(B, 20, b"beta-base-01234567890"),
            ],
        );
        rig.create(b1, ROOT, 1_000);
        rig.create(b2, b1, 1_100);
        rig.commit(
            b1,
            1,
            &[
                full(A, 11, b"alpha-b1-012345678901"),
                full(B, 21, b"beta-b1-0123456789012"),
                full(C, 31, b"gamma-b1-012345678901"),
            ],
        );
        rig.commit(
            b2,
            2,
            &[
                full(A, 12, b"alpha-b2-012345678901"),
                full(C, 32, b"gamma-b2-012345678901"),
            ],
        );
        assert_eq!(rig.versions.len(), 3);
        #[cfg(not(loom))]
        assert_eq!(rig.versions.buffers.sizes().0, 0);

        // Start a pending query referencing B (with a partial chunk staged).
        rig.versions.begin_query(10, Some(b1), &[B]).unwrap();
        assert_eq!(
            rig.reply(10, b1, REPLY_FROZEN | REPLY_MORE, &[]),
            QueryOutcome::Pending
        );

        // Active pending query prevents eviction of B; unknown key returns false.
        assert!(!rig.versions.forget(&B));
        assert!(!rig.versions.forget(&[0xEE; 32]));
        assert_eq!(rig.versions.len(), 3);
        assert_eq!(rig.view(B, b2.1), (Some(21), true));

        // Evict A (which has a rooted base + anchor + 2 above-root versions,
        // sharing place b1 with B and C).
        assert!(rig.versions.forget(&A));
        assert!(!rig.versions.forget(&A));
        assert_eq!(rig.versions.len(), 2);
        assert!(rig.versions.truncated.is_empty());
        assert_eq!(rig.versions.stats().overflows, 0);

        // Subsequent resolve / known_at / versions_above return unknown.
        for bank in [ROOT.1, b1.1, b2.1] {
            assert_eq!(
                rig.versions.resolve(&rig.tree, &A, bank),
                Resolved {
                    version: None,
                    trusted: false,
                }
            );
            assert_eq!(
                rig.versions.known_at(&rig.tree, &A, bank),
                Resolved {
                    version: None,
                    trusted: false,
                }
            );
        }
        assert_eq!(rig.versions.versions_above(&rig.tree, &A).count(), 0);

        // All 3 data buffers of A (base + b1 + b2) were recycled into buffers.
        #[cfg(not(loom))]
        {
            assert_eq!(rig.versions.buffers.sizes().0, 3);
            rig.versions.audit();
        }

        // Remaining accounts B and C stay exact and trusted.
        assert_eq!(rig.view(B, b2.1), (Some(21), true));
        assert_eq!(rig.view(C, b2.1), (Some(32), true));

        // Root progression and purge after eviction stay clean.
        rig.event(lifecycle(BankEventKind::Rooted, b1));
        rig.create(b3, b2, 1_200);
        assert_eq!(rig.view(B, b3.1), (Some(21), true));
        assert_eq!(rig.view(C, b3.1), (Some(32), true));
        assert_eq!(
            rig.versions.resolve(&rig.tree, &A, b3.1),
            Resolved {
                version: None,
                trusted: false,
            }
        );

        // Once the pending query is aborted, B can be forgotten cleanly.
        rig.versions.abort_query(10);
        assert!(rig.versions.forget(&B));
        assert_eq!(
            rig.versions.resolve(&rig.tree, &B, b3.1),
            Resolved {
                version: None,
                trusted: false,
            }
        );
        assert_eq!(rig.view(C, b3.1), (Some(32), true));
        assert!(rig.versions.truncated.is_empty());

        // Re-ingesting A starts fresh (is_existing == false), no stale state.
        let mut saw_existing = true;
        let mut buf = vec![0u8; 1024];
        let acct_a = full(A, 99, b"alpha-fresh-012345678");
        let len = encode_account_write(
            &mut buf,
            &prefix(b3, 10, 1_250),
            &fixed(&acct_a),
            acct_a.data,
        )
        .unwrap();
        let rec = AccountWriteRecord::parse(&buf[..len], Framing::Exact).unwrap();
        rig.versions
            .on_account_write_filtered(&rig.tree, &rec, |_, _, is_existing| {
                saw_existing = is_existing;
                true
            });
        assert!(!saw_existing);
        assert_eq!(rig.view(A, b3.1), (Some(99), false));
        assert_eq!(
            rig.versions.resolve(&rig.tree, &A, b1.1),
            Resolved {
                version: None,
                trusted: false,
            }
        );
        #[cfg(not(loom))]
        rig.versions.audit();
    }

    #[test]
    fn retain_accounts_keeps_pinned_recent_and_pending_and_recycles_buffers() {
        const D: Pubkey = [4; 32];
        const E: Pubkey = [5; 32];
        const F: Pubkey = [6; 32];

        let mut rig = Rig::subscribed();
        let b1 = (101, 11);
        let b2 = (105, 12);
        let b3 = (103, 13); // higher bank_id than b2, lower slot (fork)
        rig.baseline(
            1,
            ROOT,
            &[
                full(A, 10, b"pinned-base-123456"),
                full(F, 60, b"pending-base-12345"),
            ],
        );
        rig.create(b1, ROOT, 1_000);
        rig.create(b2, b1, 1_100);
        rig.create(b3, b1, 1_200);
        rig.commit(
            b1,
            1,
            &[
                full(C, 31, b"transient-c-123456"),
                full(D, 41, b"transient-d-123456"),
                flagged(E, ACCT_CLOSED, 0),
            ],
        );
        // B written on both forks: b2 (slot 105) and b3 (slot 103); newest_slot
        // must report 105 with state lamports=22 even though bank 13 > bank 12.
        rig.commit(b2, 2, &[full(B, 22, b"recent-b-slot-105!")]);
        rig.commit(b3, 3, &[full(B, 23, b"fork-b-slot-103!!!")]);

        // Protect F via an active PendingQuery.
        rig.versions.begin_query(2, Some(ROOT), &[F]).unwrap();

        #[cfg(not(loom))]
        let buffers_before = rig.versions.buffers.sizes().0;
        let mut observed = BTreeMap::new();
        let evicted = rig
            .versions
            .retain_accounts(|key, newest_slot, latest_state| {
                let lamports = match latest_state {
                    Some(AccountState::Present { lamports, .. }) => Some(*lamports),
                    Some(AccountState::Closed | AccountState::Missing) | None => None,
                };
                observed.insert(*key, (newest_slot, lamports));
                *key == A || newest_slot.is_some_and(|slot| slot >= 104)
            });

        assert_eq!(evicted, 3);
        // F was protected by PendingQuery, so predicate was not asked to evict it.
        assert!(!observed.contains_key(&F));
        assert_eq!(observed.get(&A), Some(&(Some(ROOT.0), Some(10))));
        assert_eq!(observed.get(&B), Some(&(Some(105), Some(22))));
        assert_eq!(observed.get(&C), Some(&(Some(101), Some(31))));
        assert_eq!(observed.get(&D), Some(&(Some(101), Some(41))));
        assert_eq!(observed.get(&E), Some(&(Some(101), None)));

        assert_eq!(rig.versions.len(), 3);
        assert!(rig.versions.truncated.is_empty());
        assert_eq!(rig.versions.stats().overflows, 0);

        // Pinned A, recent B, and pending F stay exact and trusted.
        assert_eq!(rig.view(A, b2.1), (Some(10), true));
        assert_eq!(rig.view(B, b2.1), (Some(22), true));
        assert_eq!(rig.view(B, b3.1), (Some(23), true));
        assert_eq!(rig.view(F, b2.1), (Some(60), true));

        // Evicted keys resolve as unknown.
        for key in [C, D, E] {
            assert_eq!(
                rig.versions.resolve(&rig.tree, &key, b2.1),
                Resolved {
                    version: None,
                    trusted: false,
                }
            );
        }

        // Data buffers of C and D were recycled (E was Closed with no data).
        #[cfg(not(loom))]
        {
            assert_eq!(rig.versions.buffers.sizes().0, buffers_before + 2);
            rig.versions.audit();
        }

        // Retaining nothing still preserves pending key F.
        assert_eq!(rig.versions.retain_accounts(|_, _, _| false), 2);
        assert_eq!(rig.versions.len(), 1);
        assert_eq!(rig.view(F, b2.1), (Some(60), true));

        // Once query is aborted, F can be evicted too.
        rig.versions.abort_query(2);
        assert_eq!(rig.versions.retain_accounts(|_, _, _| false), 1);
        assert!(rig.versions.is_empty());
        assert_eq!(rig.versions.retain_accounts(|_, _, _| false), 0);
        assert!(rig.versions.truncated.is_empty());
        #[cfg(not(loom))]
        rig.versions.audit();

        // Empty-account edge case (`max_versions_per_account = 0`, entry in
        // `store.empty` before purge): both `forget` and `retain_accounts`
        // clean up `store.empty` cleanly.
        let mut empty_rig = Rig::with(
            VersionLimits {
                max_accounts: 4,
                max_versions_per_account: 0,
                max_pending_queries: 2,
            },
            &[OWNER],
        );
        empty_rig.create(b1, ROOT, 1_000);
        empty_rig.commit(b1, 1, &[full(A, 1, b""), full(B, 2, b"")]);
        assert_eq!(empty_rig.versions.len(), 2);
        assert!(empty_rig.versions.forget(&A));
        assert_eq!(
            empty_rig
                .versions
                .retain_accounts(|key, newest_slot, latest_state| {
                    assert_eq!(*key, B);
                    assert_eq!(newest_slot, None);
                    assert_eq!(latest_state, None);
                    false
                }),
            1
        );
        assert!(empty_rig.versions.is_empty());
        #[cfg(not(loom))]
        empty_rig.versions.audit();
    }

    #[test]
    fn sustained_transient_writes_keep_bounded_len_and_zero_overflows() {
        fn make_key(tag: u8, n: u64) -> Pubkey {
            let mut key = [0u8; 32];
            key[0] = tag;
            key[1..9].copy_from_slice(&n.to_le_bytes());
            key
        }

        // Phase 1: 2,500,000+ transient writes filtered at ingestion with a tiny
        // `max_accounts = 8` cap.
        const PINNED_COUNT: usize = 4;
        const WRITES_PER_COMMIT: usize = 100;
        const FILTERED_COMMITS: usize = 25_000; // 2,500,000 transient writes
        let pinned: Vec<Pubkey> = (0..PINNED_COUNT as u64)
            .map(|i| make_key(0x01, i))
            .collect();
        let mut rig = Rig::with(
            VersionLimits {
                max_accounts: 8,
                max_versions_per_account: 8,
                max_pending_queries: 4,
            },
            &[OWNER],
        );
        let pinned_accts: Vec<Acct> = pinned
            .iter()
            .enumerate()
            .map(|(i, k)| full(*k, 100 + i as u64, b"pinned-payload"))
            .collect();
        rig.baseline(1, ROOT, &pinned_accts);
        let b1 = (101, 11);
        rig.create(b1, ROOT, 1_000);

        // Pre-encode one 100-write TX_COMMIT payload and reuse it across
        // 25,000 batches (mutating commit_seq in place) for fast debug runtime
        // while exercising the full wire parse + filtered ingestion path
        // 2,500,000 times.
        let mut commit_buf = vec![0u8; 32 * 1024];
        let mut enc = TxCommitEncoder::new(
            &mut commit_buf,
            &TxCommit {
                prefix: prefix(b1, 1, 1_050),
                ..TxCommit::ZERO
            },
        )
        .unwrap();
        enc.body(&TxBody::ZERO, |_| Ok(())).unwrap();
        for i in 0..WRITES_PER_COMMIT as u64 {
            let transient = full(make_key(0xFE, i), 5, b"transient-data");
            enc.write(&fixed(&transient), transient.data).unwrap();
        }
        let commit_len = enc.finish().unwrap();
        let view = TxCommitView::parse(&commit_buf[..commit_len], Framing::Exact).unwrap();

        let mut total_transient_writes = 0usize;
        for _ in 0..FILTERED_COMMITS {
            rig.versions
                .on_tx_commit_filtered(&rig.tree, &view, |key, _, is_existing| {
                    total_transient_writes += 1;
                    is_existing || key[0] == 0x01
                });
        }
        assert_eq!(total_transient_writes, 2_500_000);
        assert_eq!(rig.versions.len(), PINNED_COUNT);
        assert_eq!(rig.versions.stats().overflows, 0);
        assert!(rig.versions.truncated.is_empty());
        for (i, key) in pinned.iter().enumerate() {
            assert_eq!(rig.view(*key, b1.1), (Some(100 + i as u64), true));
        }
        #[cfg(not(loom))]
        rig.versions.audit();

        // Phase 2: multi-batch ingested transient accounts evicted via
        // `retain_accounts` across advancing slots, verifying bounded `len()`,
        // bounded slab entries, buffer reuse, pinned + pending preservation,
        // and zero overflows/truncations.
        const MAX_ACCOUNTS: usize = 256;
        const BATCHES: u64 = 200;
        const PER_BATCH: u64 = 100; // 20,000 distinct ingested + evicted accounts
        let pending_key = make_key(0x02, 0);
        let mut evict_rig = Rig::with(
            VersionLimits {
                max_accounts: MAX_ACCOUNTS,
                max_versions_per_account: 8,
                max_pending_queries: 4,
            },
            &[OWNER],
        );
        let mut initial = pinned_accts;
        initial.push(full(pending_key, 777, b"pending-payload"));
        evict_rig.baseline(1, ROOT, &initial);
        evict_rig
            .versions
            .begin_query(2, Some(ROOT), &[pending_key])
            .unwrap();

        let mut parent = ROOT;
        let mut seq = 1u64;
        let mut total_evicted = 0usize;
        let mut batch_buf = vec![0u8; 32 * 1024];
        for batch in 0..BATCHES {
            let slot = ROOT.0 + 1 + batch;
            let bank = (slot, ROOT.1 + 1 + batch);
            evict_rig.create(bank, parent, 2_000 + batch * 10);
            seq += 1;
            let mut batch_enc = TxCommitEncoder::new(
                &mut batch_buf,
                &TxCommit {
                    prefix: prefix(bank, seq, 2_005 + batch * 10),
                    ..TxCommit::ZERO
                },
            )
            .unwrap();
            batch_enc.body(&TxBody::ZERO, |_| Ok(())).unwrap();
            for j in 0..PER_BATCH {
                let id = batch * PER_BATCH + j;
                let acct = full(make_key(0xFD, id), 50 + j, b"ephemeral-account-buf!!");
                batch_enc.write(&fixed(&acct), acct.data).unwrap();
            }
            let blen = batch_enc.finish().unwrap();
            let bview = TxCommitView::parse(&batch_buf[..blen], Framing::Exact).unwrap();
            evict_rig.versions.on_tx_commit(&evict_rig.tree, &bview);
            assert!(evict_rig.versions.len() <= MAX_ACCOUNTS);
            assert_eq!(evict_rig.versions.stats().overflows, 0);

            // Evict transient accounts from previous batches (keep pinned,
            // pending, and only current-slot transient accounts).
            let evicted = evict_rig.versions.retain_accounts(|key, newest_slot, _| {
                key[0] == 0x01 || newest_slot.is_some_and(|s| s >= slot)
            });
            total_evicted += evicted;
            assert_eq!(
                evict_rig.versions.len(),
                PINNED_COUNT + 1 + PER_BATCH as usize
            );

            // Periodically root to exercise compaction alongside eviction.
            if batch % 20 == 19 {
                evict_rig.event(lifecycle(BankEventKind::Rooted, bank));
            }
            parent = bank;
        }
        // Final eviction sweeps the last batch of transient accounts.
        total_evicted += evict_rig
            .versions
            .retain_accounts(|key, _, _| key[0] == 0x01);

        assert_eq!(total_evicted, (BATCHES * PER_BATCH) as usize);
        assert_eq!(evict_rig.versions.len(), PINNED_COUNT + 1);
        assert_eq!(evict_rig.versions.stats().overflows, 0);
        assert!(evict_rig.versions.truncated.is_empty());
        for (i, key) in pinned.iter().enumerate() {
            assert_eq!(evict_rig.view(*key, parent.1), (Some(100 + i as u64), true));
        }
        assert_eq!(evict_rig.view(pending_key, parent.1), (Some(777), true));
        assert_eq!(
            evict_rig
                .versions
                .resolve(&evict_rig.tree, &make_key(0xFD, 0), parent.1),
            Resolved {
                version: None,
                trusted: false,
            }
        );
        #[cfg(not(loom))]
        {
            // Slab entries stayed bounded by peak concurrent accounts (reused
            // via freelist), never growing toward total_evicted.
            let (slab_entries, _, _) = evict_rig.versions.store.sizes();
            assert!(
                slab_entries <= MAX_ACCOUNTS * 2,
                "slab grew to {slab_entries}"
            );
            assert!(evict_rig.versions.buffers.sizes().0 > 0);
            evict_rig.versions.audit();
        }
    }
}
