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
//! A resolved view is trusted only if the walk reaches an *exact baseline*
//! and every bank it passed before that has a complete feed:
//!
//! - An exact baseline is an account of a complete, unaborted `QUERY_REPLY`
//!   flagged `FROZEN`, to a query announced with
//!   [`AccountVersions::begin_query`] after the current
//!   `SUBSCRIPTION_ACTIVE`. A frozen bank does not change, so a baseline
//!   stays exact through any later loss of a ring; a new subscription
//!   barrier or a cause-3 loss retires it. Feed writes never create or
//!   repair trust, a close included.
//! - A bank's feed is complete if the bank was created after the latest
//!   barrier and after the latest account loss, by the `publish_ns` of its
//!   `created` event, no record of it had `WRITES_TRUNCATED` and no write
//!   of it was kept out by a bound. Arrival order is never used: rings are
//!   drained independently. A bank whose creation time is unknown is
//!   incomplete. This relies on the validator publishing `created` before
//!   the bank's first write.
//! - In a complete bank an account is still untrusted if its retained write,
//!   or any write of it seen in that bank, was `DATA_TRUNCATED`, was in a
//!   `BODY_OMITTED` record, or omitted the data of a non-empty account.
//! - Below the root the chain is carried by the base: a baseline folded
//!   through complete banks stays trusted until the next account loss (the
//!   base then needs a re-read); an exact baseline of the root itself
//!   survives losses.
//! - The tree must be trusted and a subscription active.
//! - Every bank the walk relies on, from the target to the exact read or
//!   the root, must have known ancestry: a `created` event or a complete
//!   `GetBanks` (design 18.2). A `frozen` or `rooted` event, a status or a
//!   write alone never supplies it; beyond an exact read nothing needs to
//!   be known (5.6).
//! - A `LOSS` with cause 3 (events contention, design 19.3), whatever its
//!   `ring_id`, is one loss of both events and account writes: the tree is
//!   distrusted, pending queries of both kinds are void, and a new fault
//!   epoch retires every exact read and anchor taken before, the root's
//!   included. Trust returns only with a complete `GetBanks` *and* exact
//!   reads issued after the fault.
//! - [`SYSVAR_RECENT_BLOCKHASHES`] is never in the feed (18.3): it is
//!   trusted only from a current exact read at the target bank itself.
//! - Writes, events and replies are classified by bank id *and* slot
//!   ([`BankTree::state_at`]): anything other than the root at or below the
//!   root's slot is gone, and its versions are dropped.
//!
//! This is stricter than 5.6 in three places, all on the safe side: a loss
//! also distrusts frozen banks that are not exact baselines, an omitted
//! non-empty account counts like a truncated one, and an account first seen
//! in the feed needs a baseline before it is trusted.
//!
//! # How a module drives it
//!
//! [`AccountVersions::apply`] takes every feed record. Around it:
//!
//! - when the module sends a `Subscribe`:
//!   [`AccountVersions::on_subscribe_sent`] with its `sub_version`, a new
//!   one per send. Only the `SUBSCRIPTION_ACTIVE` with the version sent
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

use {
    crate::{
        frozen::bank_tree::{BankState, BankTree, BanksOutcome, RootAdvance, TreeUpdate},
        layout::{RING_EVENTS, RING_INJECT_RESULTS, RING_STANDALONE_STORES, RING_STATUS},
        wire::{
            AccountWriteRecord, AccountWriteView, FeedPrefix, FeedRecord, Loss, LossCauseCode,
            MAX_QUERY_KEYS, QueryReplyView, SubscriptionActive, TxCommitView,
        },
    },
    std::collections::{BTreeMap, HashMap, btree_map::Entry},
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
}

impl LossScope {
    /// The scope of a `LOSS` record: cause 3 means topology and accounts
    /// whatever its `ring_id`; any other cause is decided by the ring
    /// ([`LossScope::of`]).
    pub fn of_loss(loss: &Loss, reply_ring: Option<u32>) -> Self {
        if loss.cause_code() == Some(LossCauseCode::EventsContention) {
            Self::TopologyAndAccounts
        } else {
            Self::of(loss.ring_id, reply_ring)
        }
    }

    /// The scope of a loss on `ring_id` by the ring alone. `reply_ring` is
    /// the id of the query-response ring (K), if the caller knows it.
    pub fn of(ring_id: u32, reply_ring: Option<u32>) -> Self {
        match ring_id {
            RING_STATUS | RING_EVENTS => Self::Topology,
            RING_INJECT_RESULTS => Self::Metrics,
            RING_STANDALONE_STORES | RING_NONE => Self::Accounts,
            ring if reply_ring == Some(ring) => Self::Replies,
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

/// What makes the base trustworthy: an exact baseline at or below it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Anchor {
    /// When the baseline was read.
    read: Provenance,
    /// The bank the baseline was read from. It contains every write of
    /// that bank and of its ancestors.
    bank: u64,
    /// `None`: the base is that baseline. Otherwise it was carried through
    /// complete banks since, under this loss count.
    carried: Option<u64>,
}

impl Anchor {
    fn valid(&self, current: Provenance, losses: u64) -> bool {
        self.read == current && self.carried.is_none_or(|seen| seen == losses)
    }
}

/// The anchor after one more bank was folded into the base.
fn extend(
    anchor: Option<Anchor>,
    complete: bool,
    current: Provenance,
    losses: u64,
) -> Option<Anchor> {
    anchor
        .filter(|anchor| complete && anchor.valid(current, losses))
        .map(|anchor| Anchor {
            carried: Some(losses),
            ..anchor
        })
}

#[derive(Default)]
struct Account {
    /// The value at the root, from the root or one of its ancestors.
    base: Option<Version>,
    anchor: Option<Anchor>,
    /// By bank id, banks above the root only.
    versions: BTreeMap<u64, Version>,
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
    accounts: HashMap<Pubkey, Account>,
    /// Banks with a `WRITES_TRUNCATED` record or a write a bound kept out.
    /// Bank id to slot.
    truncated: BTreeMap<u64, u64>,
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
    active: bool,
    limits: VersionLimits,
    stats: VersionStats,
}

impl Default for AccountVersions {
    fn default() -> Self {
        Self::with_limits(VersionLimits::default())
    }
}

/// The state a record gives an account, and whether it is short of data.
fn state_of(write: &AccountWriteView<'_>) -> (AccountState, bool) {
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
            data: complete.then(|| write.data().to_vec()),
        };
        (state, !complete)
    }
}

/// Keeps the write with the highest `commit_seq`; damage is sticky.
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
            accounts: HashMap::new(),
            truncated: BTreeMap::new(),
            truncated_floor: None,
            pending: BTreeMap::new(),
            last_query_id: None,
            horizon_ns: 0,
            barrier: 0,
            epoch: 0,
            losses: 0,
            expected_sub: None,
            active: false,
            limits,
            stats: VersionStats::default(),
        }
    }

    pub fn stats(&self) -> &VersionStats {
        &self.stats
    }

    /// Accounts with any state.
    pub fn len(&self) -> usize {
        self.accounts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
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
        match record {
            FeedRecord::TxCommit(commit) => {
                self.on_tx_commit(tree, commit);
                Applied::State
            }
            FeedRecord::AccountWrite(write) => {
                self.on_account_write(tree, write);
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
                let scope = LossScope::of_loss(loss, reply_ring);
                let ns = loss.prefix.publish_ns;
                match scope {
                    LossScope::Topology => tree.on_loss(),
                    LossScope::Metrics => {}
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
        let prefix = commit.fixed.prefix;
        if commit.fixed.writes_truncated() {
            // An unlisted write can be of any account of this bank.
            self.damage_bank(tree, prefix.bank_id, prefix.slot);
        }
        let ambiguous = commit.fixed.body_omitted();
        for write in commit.writes() {
            self.write(tree, &prefix, &write, ambiguous);
        }
    }

    /// An `ACCOUNT_WRITE` (a standalone store).
    pub fn on_account_write(&mut self, tree: &BankTree, record: &AccountWriteRecord<'_>) {
        self.write(tree, &record.prefix, &record.write, false);
    }

    /// The module sent a `Subscribe` with this `sub_version`; use a new
    /// value for every send. Until the `SUBSCRIPTION_ACTIVE` with the same
    /// version arrives the filter in force is unknown: nothing is trusted,
    /// no baseline can be read and pending queries are void.
    pub fn on_subscribe_sent(&mut self, sub_version: u64) {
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
                for account in self.accounts.values_mut() {
                    account.anchor = account.anchor.filter(|anchor| anchor.bank >= bank_id);
                }
            }
            BankState::Live | BankState::Frozen | BankState::Unknown => {
                self.truncated.insert(bank_id, slot);
                while self.truncated.len() > MAX_TRUNCATED_BANKS {
                    let Some((evicted, _)) = self.truncated.pop_first() else {
                        break;
                    };
                    self.truncated_floor = self.truncated_floor.max(Some(evicted));
                }
            }
        }
    }

    fn complete(&self, bank_id: u64, created_ns: u64) -> bool {
        created_ns > self.horizon_ns
            && self.truncated_floor.is_none_or(|floor| bank_id > floor)
            && !self.truncated.contains_key(&bank_id)
    }

    fn write(
        &mut self,
        tree: &BankTree,
        prefix: &FeedPrefix,
        write: &AccountWriteView<'_>,
        ambiguous: bool,
    ) {
        let (state, short) = state_of(write);
        let bank = prefix.bank_id;
        let new = Version {
            bank_id: bank,
            slot: prefix.slot,
            commit_seq: prefix.commit_seq,
            state,
            damaged: short || ambiguous,
            exact: None,
        };
        // By id and slot: a late write of a bank at or below the root's slot
        // that is not the root is of a bank gone for good.
        let bank_state = tree.state_at(bank, prefix.slot);
        let key = write.fixed.pubkey;
        let known = self.accounts.contains_key(&key);
        let stale = bank_state == BankState::Stale;
        if bank_state == BankState::Removed || stale {
            self.stats.stale_writes = self.stats.stale_writes.saturating_add(1);
        }
        if bank_state == BankState::Removed || (stale && !known) {
            return;
        }
        let (current, losses) = (self.provenance(), self.losses);
        let mut overflow = !known && self.accounts.len() >= self.limits.max_accounts;
        if !overflow {
            let account = self.accounts.entry(key).or_default();
            match bank_state {
                // At or below the root. Ancestors of the root are ordered
                // by their ids; a bank that is not known to be one (stale)
                // cannot be ordered against the base at all.
                BankState::Root | BankState::Compacted | BankState::Stale => {
                    // A baseline read from this bank or a later one
                    // already contains the write.
                    let covered = account.anchor.is_some_and(|anchor| anchor.bank >= bank);
                    match account.base.as_mut() {
                        None if !stale => account.base = Some(new),
                        Some(base) if !stale && bank == base.bank_id => {
                            merge(base, new, &mut self.stats);
                            if base.damaged {
                                account.anchor = None;
                            }
                        }
                        Some(base) if !stale && bank > base.bank_id => {
                            account.anchor = extend(account.anchor, !new.damaged, current, losses);
                            *base = new;
                        }
                        // An older bank than the base's: the value stands,
                        // but an incomplete write of the account there is
                        // not repaired by the later one.
                        _ => {
                            if !covered && (stale || new.damaged) {
                                account.anchor = None;
                            }
                        }
                    }
                }
                _ => {
                    let room = account.versions.len() < self.limits.max_versions_per_account;
                    match account.versions.entry(bank) {
                        Entry::Occupied(mut old) => merge(old.get_mut(), new, &mut self.stats),
                        Entry::Vacant(slot) if room => {
                            slot.insert(new);
                        }
                        Entry::Vacant(_) => overflow = true,
                    }
                }
            }
        }
        if overflow {
            // A write that is not kept is an unlisted write of its bank.
            self.stats.overflows = self.stats.overflows.saturating_add(1);
            self.damage_bank(tree, bank, prefix.slot);
        }
    }

    /// Drops the versions of banks that are gone (removed, or at or below
    /// the root) and accounts with nothing left. [`Self::apply`] calls this
    /// when the tree removes banks.
    pub fn purge(&mut self, tree: &BankTree) {
        let alive = |state: BankState| {
            matches!(
                state,
                BankState::Live | BankState::Frozen | BankState::Unknown
            )
        };
        for account in self.accounts.values_mut() {
            // By id and slot: the versions of a bank known only from writes
            // go once the root passes its slot, even if its `discarded`
            // event was lost.
            account
                .versions
                .retain(|bank, version| alive(tree.state_at(*bank, version.slot)));
        }
        self.accounts
            .retain(|_, account| account.base.is_some() || !account.versions.is_empty());
        self.truncated
            .retain(|bank, slot| alive(tree.state_at(*bank, *slot)));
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
        for account in self.accounts.values_mut() {
            if !advance.connected {
                account.anchor = None;
            }
            for (bank, complete) in path.iter().copied() {
                match account.versions.remove(&bank) {
                    Some(version) if version.exact == Some(current) => {
                        account.anchor = Some(Anchor {
                            read: current,
                            bank,
                            carried: None,
                        });
                        account.base = Some(version);
                    }
                    version => {
                        let intact = complete && version.as_ref().is_none_or(|v| !v.damaged);
                        account.anchor = extend(account.anchor, intact, current, losses);
                        if version.is_some() {
                            account.base = version;
                        }
                    }
                }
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
                let (state, short) = state_of(&account);
                pending.staged.push(Version {
                    bank_id: named.1,
                    slot: named.0,
                    commit_seq: fixed.prefix.commit_seq,
                    state,
                    damaged: short,
                    exact: (!short).then_some(current),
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
            if !self.accounts.contains_key(&key) && self.accounts.len() >= self.limits.max_accounts
            {
                // An account that is not held is not trusted anywhere.
                self.stats.overflows = self.stats.overflows.saturating_add(1);
                continue;
            }
            let account = self.accounts.entry(key).or_default();
            if bank_state == BankState::Root {
                account.anchor = exact.then_some(Anchor {
                    read: current,
                    bank: named.1,
                    carried: None,
                });
                account.base = Some(version);
            } else if account.versions.contains_key(&named.1)
                || account.versions.len() < self.limits.max_versions_per_account
            {
                account.versions.insert(named.1, version);
            } else {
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
    /// exact read of the current provenance, or the root's anchor) must
    /// have known ancestry ([`BankTree::ancestry_known`], design 18.2);
    /// what lies beyond an exact read need not be known. For
    /// [`SYSVAR_RECENT_BLOCKHASHES`], which the feed never carries, only an
    /// exact read at the target bank itself is trusted.
    pub fn resolve(&self, tree: &BankTree, key: &Pubkey, target_bank: u64) -> Resolved<'_> {
        let only_at_target = *key == SYSVAR_RECENT_BLOCKHASHES;
        let current = self.provenance();
        let account = self.accounts.get(key);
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
                            .and_then(|account| account.anchor)
                            .is_some_and(|anchor| anchor.valid(current, self.losses))
                    };
                    found = found.or(base);
                    return Resolved {
                        version: found,
                        trusted: trusted && anchored && tree.ancestry_known(bank),
                    };
                }
                BankState::Live | BankState::Frozen => {
                    let version = account.and_then(|account| account.versions.get(&bank));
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
                    trusted &= !only_at_target
                        && self.complete(bank, info.created_ns)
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
}

pub(crate) mod inspect;
