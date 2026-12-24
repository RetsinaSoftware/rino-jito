//! The fork-aware mirror and what keeps it trustworthy: the subscription and
//! its barrier, `GetBanks` after a topology loss, `GetAccounts` baselines
//! after a barrier, an account loss or an incomplete write, and the order
//! checks.
//!
//! [`BankTree`] and [`AccountVersions`] decide what is trusted; this type
//! decides when to ask the host for what. Its rules:
//!
//! - One `Subscribe` per `sub_version`, each announced to
//!   [`AccountVersions::on_subscribe_sent`] once the host took it. If its
//!   `SUBSCRIPTION_ACTIVE` does not come within [`ACTIVATION_TIMEOUT_NS`],
//!   or a topology loss may have taken it, the subscription is sent again
//!   with a new version (a fresh barrier).
//! - At most one `GetBanks` and one `GetAccounts` outstanding. A transient
//!   refusal (-1, -2) or a rejected reply delays the next attempt of that
//!   kind by a backoff from [`BACKOFF_MIN_NS`] doubling to
//!   [`BACKOFF_MAX_NS`]; a query unanswered for [`QUERY_TIMEOUT_NS`] is
//!   given up the same way. Retries happen in the feed callback.
//! - -3 (closed) is final for this instance: the first one a query gets
//!   stops all queries, the first one the subscription gets stops all subscriptions. It is
//!   reported once (log and a latched gauge); losses and records that
//!   follow cause no further call of that kind. The mirror then stays
//!   untrusted. Running out of ids (query ids, subscription versions) is
//!   final the same way; an id is never used twice.
//! - Accounts are read by key only after the barrier and while the tree is
//!   trusted, 100 keys at a time, and from a frozen bank that the request
//!   names by slot and bank id. The private module `reads` decides what is
//!   read and from which bank: every key after a barrier or a loss, and
//!   otherwise the keys that a record named without their data. A reply
//!   that says `BANK_PASSED` or `BANK_NOT_FOUND` (the validator's root left
//!   that bank's chain, or the bank is gone) installs nothing; the keys are
//!   asked for again as soon as the tree has another bank, and otherwise
//!   after the backoff.
//! - Trust is restored only by complete replies, and by a record with all
//!   of an account's data. Other writes, however many and however new, never
//!   clear a pending read.
//! - A bank is *short* if a write of it may not have come: it was created
//!   before the subscription became active or before a loss of account
//!   writes was reported, its creation was never seen, or a record of it
//!   had `WRITES_TRUNCATED`. A read below such a bank says nothing about
//!   what that bank did, and no record will, so every key is read from a
//!   frozen bank at or above the highest short one. A bank that becomes
//!   short during the read waits for the next one. Until the root has
//!   reached the bank that was read and every key is known there, the read
//!   is owed ([`Mirror::read_owed`]) and the mirror is not settled (design
//!   5.6). L waits only at a short bank that no finished read has made
//!   good ([`Mirror::short_at_root`]). Single accounts are trusted as soon as they are read
//!   ([`Mirror::trusted_at`]).
//!
//! Order checks: the ring `seq` must increase per ring (kept across a
//! loss), and per bank the `commit_seq` must strictly increase per ring and
//! kind: it is reserved once per record (design 5.6), so a repeat is a
//! violation for `TX_COMMIT` and `ACCOUNT_WRITE` alike, even for different
//! keys. A lower `commit_seq` than one seen on another ring is a legal
//! cross-ring reversal and is counted apart. See [`crate::stats::Stats`].

pub(crate) mod reads;

use {
    self::reads::{For, Reads},
    crate::{
        Pubkey,
        config::{Settings, hex_key},
        pools::{Pools, View, slot_text},
        stats::{LOG_INFO, LOG_WARN, Stats},
    },
    mev_api::{
        abi::{Host, HostError, Record},
        account_versions::{
            AccountState, AccountVersions, Applied, LossScope, QueryOutcome, QueryReject,
        },
        bank_tree::{BankState, BankTree, BanksOutcome},
        layout::RING_EVENTS,
        wire::{
            AccountWriteView, BANK_FROZEN, BankEventKind, ChangedReplyView, ChangedScope,
            FeedRecord, KIND_ACCOUNT_WRITE, KIND_CAUGHT_UP, KIND_LOSS, KIND_TX_COMMIT,
            MAX_CHANGED_OWNERS, MAX_QUERY_KEYS, SubscribeHeader,
        },
    },
    mev_pool_cache::start::{Gap, Reply},
    std::{
        collections::{BTreeMap, BTreeSet, HashSet, VecDeque, btree_map::Entry},
        fmt::Write,
    },
};

/// First retry delay after a refused or failed request.
pub const BACKOFF_MIN_NS: u64 = 100_000_000;
/// Longest retry delay.
pub const BACKOFF_MAX_NS: u64 = 10_000_000_000;
/// A query without a complete reply after this long is given up.
pub const QUERY_TIMEOUT_NS: u64 = 5_000_000_000;
/// A subscription not active after this long is sent again.
pub const ACTIVATION_TIMEOUT_NS: u64 = 10_000_000_000;
/// Accounts learned from owner programs that are re-read with the configured
/// ones.
pub const MAX_DISCOVERED: usize = 65_536;
/// Rings whose highest `seq` is kept.
const MAX_RINGS: usize = 1024;
/// Banks whose `commit_seq` order is checked; the lowest ids go first, and
/// banks below the root are dropped when it advances.
const MAX_ORDER_BANKS: usize = 4096;
/// `(ring, kind)` lanes checked per bank.
const MAX_LANES: usize = 64;
/// Banks that the `GetChangedAccounts` probe keeps to ask for by id. One
/// more makes the probe incomplete (`changed_incomplete`); the list does
/// not grow.
const MAX_CHANGED_PENDING: usize = 64;
/// Replies in a row that may end as `ABORTED` before the probe is
/// incomplete and stops asking for that request.
const MAX_CHANGED_ABORTED: u32 = 3;
/// The least time between two writes of the `pool_dump` file.
const DUMP_PERIOD_NS: u64 = 100_000_000;

/// The `commit_seq` order seen for one bank.
#[derive(Debug, Default)]
struct BankOrder {
    /// Highest `commit_seq` on any ring.
    max: u64,
    /// `(ring_id, kind, last commit_seq)`.
    lanes: Vec<(u32, u16, u64)>,
}

/// Exponential retry delay of one kind of request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Backoff {
    failures: u32,
    ready_at: u64,
}

impl Backoff {
    pub fn ready(&self, now: u64) -> bool {
        now >= self.ready_at
    }

    pub fn fail(&mut self, now: u64) {
        let delay = BACKOFF_MIN_NS
            .checked_shl(self.failures.min(16))
            .unwrap_or(BACKOFF_MAX_NS)
            .min(BACKOFF_MAX_NS);
        self.ready_at = now.saturating_add(delay);
        self.failures = self.failures.saturating_add(1);
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Failures since the last success.
    pub fn failures(&self) -> u32 {
        self.failures
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Outstanding {
    id: u64,
    at_ns: u64,
    /// `GetAccounts`: how many keys were asked for.
    keys: usize,
    /// `GetAccounts`: the bank that was named, `(slot, bank_id)`.
    bank: (u64, u64),
    /// `GetAccounts`: what the keys are read for.
    what: For,
}

/// What the thread that opens the cache file hands to the callbacks: the
/// open cache and the accounts to watch, with the keys of the file in them.
struct Opened {
    pools: Pools,
    watched: Vec<Pubkey>,
    watched_set: HashSet<Pubkey>,
    /// How long the open and the scan took.
    open_ns: u64,
}

pub struct Mirror {
    tree: BankTree,
    versions: AccountVersions,

    owners: Vec<Pubkey>,
    owner_set: HashSet<Pubkey>,
    /// The configured accounts, as subscribed.
    accounts: Vec<Pubkey>,
    sub_flags: u32,
    max_account_bytes: u32,
    /// Configured accounts, then accounts learned from owner programs.
    watched: Vec<Pubkey>,
    watched_set: HashSet<Pubkey>,

    /// The ring `QUERY_REPLY` and `BANKS_REPLY` come on (K), once seen.
    reply_ring: Option<u32>,
    /// Highest `seq` per ring. Kept across a loss: a consumer resumes
    /// above it.
    max_seq: BTreeMap<u32, u64>,
    /// Per bank id.
    order: BTreeMap<u64, BankOrder>,

    /// -3 from the subscription, or versions exhausted: no more sends.
    subscribe_off: bool,
    /// -3 from a query, or ids exhausted: no more queries.
    queries_off: bool,

    /// Last `sub_version` the host took.
    sub_version: Option<u64>,
    sub_sent_ns: u64,
    sub_active: bool,
    resubscribe: bool,
    sub_backoff: Backoff,

    last_query_id: u64,
    banks_query: Option<Outstanding>,
    accounts_query: Option<Outstanding>,
    /// The bank of the last `GetAccounts` if it came back `BANK_PASSED` or
    /// `BANK_NOT_FOUND`, until the next one is sent.
    passed_bank: Option<(u64, u64)>,
    banks_backoff: Backoff,
    accounts_backoff: Backoff,
    needs_banks: bool,
    /// What is read by key.
    reads: Reads,
    /// The time of the running callback.
    now: u64,

    /// `changed_back`: the `GetChangedAccounts` probe, if configured.
    changed_back: Option<u64>,
    /// The session has no such request: the probe is over.
    changed_off: bool,
    /// The `sub_version` the probe last asked from a slot for.
    changed_for: Option<u64>,
    /// The request that is out. `keys` counts the banks its reply has
    /// named so far and `bank` is the last of them.
    changed_query: Option<Outstanding>,
    /// What the request that is out asked for.
    changed_scope: Option<ChangedScope>,
    /// Banks a reply named as not frozen, by slot and id: asked for by id
    /// once this tree has them frozen.
    changed_pending: Vec<(u64, u64)>,
    changed_backoff: Backoff,
    /// Replies that ended as `ABORTED` since the last whole one.
    changed_aborted: u32,

    /// `cache`: the pool set's cache file and its start sequence.
    pools: Option<Pools>,
    /// The thread that opens the cache file, until its result is taken.
    opening: Option<std::thread::JoinHandle<Opened>>,
    /// `publish_ns` of the latest activation or loss of account writes or
    /// events. A bank not known to be created after it is short.
    short_ns: u64,
    /// The highest slot of any bank seen, and of a short one: every key is
    /// to be read from a bank at or above the second.
    highest_slot: u64,
    short_slot: u64,
    /// `pool_dump`: where the pool set is written for tests, and when it
    /// was written last.
    dump: Option<String>,
    dump_at_ns: u64,
}

impl Mirror {
    /// `shred_version`: what the validator of this session stated, for the
    /// cache file.
    ///
    /// With a cache file, the file is opened and scanned in a thread of
    /// its own, not here: this runs in `mev_create`, before the runner is
    /// ready, and the validator ends a session that is not ready within a
    /// second, while an open costs what the file holds. The module
    /// subscribes only once the open is done ([`Mirror::take_opened`]).
    /// The thread shares nothing with the callbacks, no lock either: its
    /// result is taken when the thread has ended.
    pub fn new(settings: &Settings, shred_version: Option<u32>) -> std::io::Result<Self> {
        // Accounts are discovered only through owner programs. Their room is
        // taken here: growing these in a callback would cost what is held.
        let room = if settings.owners.is_empty() {
            settings.accounts.len()
        } else {
            settings.accounts.len().saturating_add(MAX_DISCOVERED)
        };
        let watch = move |accounts: &[Pubkey]| {
            let mut watched = Vec::with_capacity(room);
            watched.extend_from_slice(accounts);
            let mut watched_set = HashSet::with_capacity(room);
            watched_set.extend(accounts.iter().copied());
            (watched, watched_set)
        };
        let (watched, watched_set) = watch(&settings.accounts);
        let opening = match settings.cache.clone() {
            None => None,
            Some(cache) => {
                let accounts = settings.accounts.clone();
                let owners = settings.owners.clone();
                let open = move || {
                    let started = std::time::Instant::now();
                    let mut pools = Pools::open(&cache, &owners, shred_version);
                    // The pool set of the cache file: every key of it is
                    // read by key with the configured accounts (design
                    // part C, step 4).
                    let (mut watched, mut watched_set) = watch(&accounts);
                    for key in pools.keys() {
                        if watched_set.contains(&key) {
                            continue;
                        }
                        if watched.len() >= room {
                            // More entries than this module tracks.
                            pools.note_missing();
                            break;
                        }
                        watched.push(key);
                        watched_set.insert(key);
                    }
                    Opened {
                        pools,
                        watched,
                        watched_set,
                        open_ns: u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX),
                    }
                };
                Some(
                    std::thread::Builder::new()
                        .name("mev-ph-cache".to_owned())
                        .spawn(open)?,
                )
            }
        };
        Ok(Self {
            tree: BankTree::new(),
            versions: AccountVersions::new(),
            owners: settings.owners.clone(),
            owner_set: settings.owners.iter().copied().collect(),
            accounts: settings.accounts.clone(),
            sub_flags: settings.sub_flags,
            max_account_bytes: settings.max_account_bytes,
            watched,
            watched_set,
            reply_ring: None,
            max_seq: BTreeMap::new(),
            order: BTreeMap::new(),
            subscribe_off: false,
            queries_off: false,
            sub_version: None,
            sub_sent_ns: 0,
            sub_active: false,
            resubscribe: false,
            sub_backoff: Backoff::default(),
            last_query_id: 0,
            banks_query: None,
            accounts_query: None,
            passed_bank: None,
            banks_backoff: Backoff::default(),
            accounts_backoff: Backoff::default(),
            // Attached mid-stream: the ancestry so far is unknown.
            needs_banks: true,
            reads: Reads::default(),
            now: 0,
            changed_back: settings.changed_back,
            changed_off: false,
            changed_for: None,
            changed_query: None,
            changed_scope: None,
            changed_pending: Vec::with_capacity(MAX_CHANGED_PENDING),
            changed_aborted: 0,
            changed_backoff: Backoff::default(),
            pools: None,
            opening,
            short_ns: 0,
            highest_slot: 0,
            short_slot: 0,
            dump: settings.pool_dump.clone(),
            dump_at_ns: 0,
        })
    }

    /// Whether the cache file is still being opened. Until it is, the
    /// module has not subscribed.
    pub fn is_opening(&self) -> bool {
        self.opening.is_some()
    }

    /// Takes the cache from the thread that opened it, once that thread
    /// has ended: the pool set and the watched accounts are swapped in,
    /// whatever the file holds, and the state of the file is logged. Costs
    /// one load while the thread runs. A callback never waits here.
    fn take_opened(&mut self, host: &Host) {
        if !self
            .opening
            .as_ref()
            .is_some_and(std::thread::JoinHandle::is_finished)
        {
            return;
        }
        let Some(opening) = self.opening.take() else {
            return;
        };
        // The thread has ended: this returns at once.
        match opening.join() {
            Ok(opened) => {
                host.log(
                    LOG_INFO,
                    &format!(
                        "{} open_ms={}",
                        opened.pools.describe(),
                        opened.open_ns / 1_000_000
                    ),
                );
                self.watched = opened.watched;
                self.watched_set = opened.watched_set;
                self.pools = Some(opened.pools);
            }
            Err(_) => host.log(
                LOG_WARN,
                "placeholder: the open of the cache file failed; running without",
            ),
        }
    }

    /// Test hook: waits for the thread that opens the cache file.
    #[cfg(test)]
    pub(crate) fn wait_opened(&self) {
        while self
            .opening
            .as_ref()
            .is_some_and(|opening| !opening.is_finished())
        {
            std::thread::yield_now();
        }
    }

    /// The pool set's cache and start sequence, with the argument `cache`.
    pub fn pools(&self) -> Option<&Pools> {
        self.pools.as_ref()
    }

    pub fn tree(&self) -> &BankTree {
        &self.tree
    }

    pub fn versions(&self) -> &AccountVersions {
        &self.versions
    }

    pub fn reply_ring(&self) -> Option<u32> {
        self.reply_ring
    }

    /// The last `sub_version` the host took, and whether it is active.
    pub fn subscription(&self) -> (Option<u64>, bool) {
        (self.sub_version, self.sub_active)
    }

    pub fn needs_banks(&self) -> bool {
        self.needs_banks
    }

    /// A read of every watched key is open.
    pub fn needs_baseline(&self) -> bool {
        self.reads.is_open()
    }

    /// Whether an account is of interest: configured, or owned by a
    /// configured program.
    pub fn matches(&self, key: &Pubkey, owner: &Pubkey) -> bool {
        self.watched_set.contains(key) || self.owner_set.contains(owner)
    }

    /// The mirror is whole, at the root too: nothing is outstanding and no
    /// read is owed ([`Mirror::read_owed`]).
    pub fn is_settled(&self) -> bool {
        self.is_idle() && !self.read_owed()
    }

    /// Whether some watched key was not read yet since the last short bank
    /// or loss, or was read from a bank that the root has not reached.
    /// Until that is over nothing is decided about a set of accounts as a
    /// whole. An account that was read is trusted from its bank on.
    pub fn read_owed(&self) -> bool {
        self.reads.owed()
    }

    /// Every watched key has been read since the last short bank or loss,
    /// no rebuild or barrier is outstanding and the tree is trusted.
    pub(crate) fn is_idle(&self) -> bool {
        self.sub_active
            && self.versions.is_active()
            && self.tree.is_trusted()
            && !self.needs_banks
            && !self.reads.is_open()
            && self.banks_query.is_none()
    }

    /// Whether every one of `keys` may be acted on as of `bank`. Each
    /// account says this for itself, so a read that is open or owed for
    /// others does not matter.
    pub fn trusted_at(&self, keys: &[Pubkey], bank: u64) -> bool {
        self.sub_active
            && !self.needs_banks
            && keys
                .iter()
                .all(|key| self.versions.resolve(&self.tree, key, bank).trusted)
    }

    /// Sends a new subscription at the next opportunity: a fresh barrier.
    pub fn request_rebarrier(&mut self) {
        self.resubscribe = true;
    }

    /// One record, already parsed.
    pub fn on_record(
        &mut self,
        stats: &Stats,
        record: &Record<'_>,
        parsed: &FeedRecord<'_>,
        now: u64,
    ) -> Applied {
        self.now = now;
        self.check_seq(stats, record);
        if matches!(
            parsed,
            FeedRecord::QueryReply(_) | FeedRecord::BanksReply(_) | FeedRecord::ChangedReply(_)
        ) {
            self.note_reply_ring(stats, record.ring_id);
        }
        self.before_apply(stats, record.ring_id, parsed);
        let applied =
            self.versions
                .apply_with_flags(&mut self.tree, parsed, record.flags, self.reply_ring);
        self.pools_after_apply(stats, parsed, &applied, now);
        self.after_apply(stats, parsed, &applied, now);
        applied
    }

    fn check_seq(&mut self, stats: &Stats, record: &Record<'_>) {
        // `LOSS` and "caught up" are made by the runner, with `seq` 0.
        if record.kind == KIND_LOSS || record.kind == KIND_CAUGHT_UP {
            return;
        }
        let rings = self.max_seq.len();
        match self.max_seq.entry(record.ring_id) {
            Entry::Occupied(mut max) => {
                if record.seq <= *max.get() {
                    stats.seq_regressions.inc();
                } else {
                    max.insert(record.seq);
                }
            }
            Entry::Vacant(slot) => {
                if rings < MAX_RINGS {
                    slot.insert(record.seq);
                }
            }
        }
    }

    /// The per-bank `commit_seq` order of a `TX_COMMIT` or `ACCOUNT_WRITE`.
    fn check_order(&mut self, stats: &Stats, ring_id: u32, kind: u16, bank: u64, seq: u64) {
        if !self.order.contains_key(&bank) && self.order.len() >= MAX_ORDER_BANKS {
            self.order.pop_first();
        }
        let order = self.order.entry(bank).or_default();
        let behind = seq < order.max;
        match order
            .lanes
            .iter_mut()
            .find(|(ring, lane_kind, _)| *ring == ring_id && *lane_kind == kind)
        {
            Some((_, _, last)) => {
                // `commit_seq` is reserved once per record (design 5.6):
                // a repeat is a violation for either kind.
                if seq <= *last {
                    stats.commit_seq_regressions.inc();
                } else {
                    if behind {
                        stats.cross_ring_reversals.inc();
                    }
                    *last = seq;
                }
            }
            None => {
                if behind {
                    stats.cross_ring_reversals.inc();
                }
                if order.lanes.len() < MAX_LANES {
                    order.lanes.push((ring_id, kind, seq));
                }
            }
        }
        order.max = order.max.max(seq);
    }

    fn note_reply_ring(&mut self, stats: &Stats, ring_id: u32) {
        if ring_id <= RING_EVENTS {
            stats.reply_ring_conflicts.inc();
            return;
        }
        match self.reply_ring {
            None => self.reply_ring = Some(ring_id),
            Some(ring) if ring != ring_id => stats.reply_ring_conflicts.inc(),
            Some(_) => {}
        }
    }

    fn before_apply(&mut self, stats: &Stats, ring_id: u32, parsed: &FeedRecord<'_>) {
        match parsed {
            FeedRecord::TxCommit(view) => {
                let prefix = &view.fixed.prefix;
                self.check_order(
                    stats,
                    ring_id,
                    KIND_TX_COMMIT,
                    prefix.bank_id,
                    prefix.commit_seq,
                );
                let ambiguous = view.fixed.body_omitted();
                let bank = (prefix.slot, prefix.bank_id);
                for write in view.writes() {
                    self.observe(stats, &write, ambiguous, bank);
                }
                if view.fixed.writes_truncated() {
                    // Any account of the bank may have changed.
                    self.highest_slot = self.highest_slot.max(prefix.slot);
                    self.take_back(prefix.slot);
                    self.note_short(prefix.slot, prefix.slot);
                    self.read_every_key("a bank without all of its writes", true);
                }
            }
            FeedRecord::AccountWrite(record) => {
                let prefix = &record.prefix;
                self.check_order(
                    stats,
                    ring_id,
                    KIND_ACCOUNT_WRITE,
                    prefix.bank_id,
                    prefix.commit_seq,
                );
                let bank = (prefix.slot, prefix.bank_id);
                self.observe(stats, &record.write, false, bank);
            }
            _ => {}
        }
    }

    /// Learns accounts of watched owners, and names a key to be read if it
    /// is new or the write is incomplete.
    fn observe(
        &mut self,
        stats: &Stats,
        write: &AccountWriteView<'_>,
        ambiguous: bool,
        bank: (u64, u64),
    ) {
        let fixed = &write.fixed;
        let pool = self.owner_set.contains(&fixed.owner);
        if let Some(pools) = self.pools.as_mut()
            && (pool
                || pools
                    .cache()
                    .is_some_and(|cache| cache.contains(&fixed.pubkey)))
        {
            let complete = !ambiguous && fixed.data_complete();
            pools.on_write(write, pool, complete, bank, self.tree.root_slot());
        }
        let watched = self.watched_set.contains(&fixed.pubkey);
        if !watched && !pool {
            return;
        }
        let empty = fixed.missing() || fixed.closed() || fixed.lamports == 0;
        if !watched
            && !self.discover(stats, fixed.pubkey)
            && !empty
            && let Some(pools) = self.pools.as_mut()
        {
            pools.not_tracked(&fixed.pubkey);
        }
        // A record that comes after its bank was rooted: the look at the
        // root may be over, so this account is looked at again.
        let late = self.tree.root_slot().is_some_and(|root| bank.0 <= root);
        if !watched || ambiguous || late || (!empty && !fixed.data_complete()) {
            self.name_key(fixed.pubkey, bank);
        }
    }

    /// Adds `key` to the accounts that are read by key. `false` if the
    /// list is full.
    fn discover(&mut self, stats: &Stats, key: Pubkey) -> bool {
        if self.watched.len() >= self.accounts.len().saturating_add(MAX_DISCOVERED) {
            stats.watch_overflows.inc();
            return false;
        }
        self.watched.push(key);
        self.watched_set.insert(key);
        true
    }

    /// Writes or events up to `publish_ns` may be missing: every bank seen
    /// so far is short, and so is one whose creation is dated up to it or
    /// not known ([`Mirror::note_bank`]). 0 is a time that is not known.
    /// `from`: the lowest slot of a bank that L has to stop at for it.
    fn banks_short(&mut self, publish_ns: u64, from: u64) {
        let ns = if publish_ns == 0 {
            u64::MAX
        } else {
            publish_ns
        };
        self.short_ns = self.short_ns.max(ns);
        self.note_short(from.min(self.highest_slot), self.highest_slot);
    }

    /// The lowest slot of a bank of which a loss can still be reported: one
    /// that is live, or was frozen after the last T of a "caught up" record.
    /// Every record of the banks below is here.
    fn lowest_open(&self) -> u64 {
        let live = self
            .tree
            .banks()
            .filter(|(id, bank)| !bank.frozen && Some(*id) != self.tree.root())
            .map(|(_, bank)| bank.slot)
            .min();
        let open = live.into_iter().chain(self.reads.lowest_unsealed()).min();
        open.unwrap_or(self.highest_slot)
    }

    fn note_short(&mut self, from: u64, to: u64) {
        self.short_slot = self.short_slot.max(to);
        self.reads.short(from, to);
    }

    /// The tree has `bank_id`, or has it changed. `new`: by its creation, or
    /// by a list of banks. Later events say nothing new about how it began.
    fn note_bank(&mut self, bank_id: u64, new: bool) {
        let Some(bank) = self.tree.get(bank_id) else {
            return;
        };
        let (slot, created_ns) = (bank.slot, bank.created_ns);
        let parent = bank.parent.zip(bank.parent_slot);
        self.highest_slot = self.highest_slot.max(slot);
        if created_ns == 0 || (new && created_ns <= self.short_ns) {
            self.note_short(slot, slot);
        }
        // A parent above the root that the tree does not have: a bank of
        // which nothing is known.
        if let Some((parent, parent_slot)) = parent
            && self.tree.get(parent).is_none()
            && self.tree.root_slot().is_some_and(|root| parent_slot > root)
        {
            self.note_short(parent_slot, parent_slot);
        }
    }

    fn after_apply(&mut self, stats: &Stats, parsed: &FeedRecord<'_>, applied: &Applied, now: u64) {
        if matches!(
            parsed,
            FeedRecord::SubscriptionActive(_)
                | FeedRecord::Loss(_)
                | FeedRecord::BanksReply(_)
                | FeedRecord::BankEvent(_)
        ) {
            self.reads.banks_changed();
        }
        if let FeedRecord::CaughtUp(record) = parsed {
            self.reads.caught_up(record.time_ns());
        }
        match (parsed, applied) {
            (FeedRecord::SubscriptionActive(active), Applied::State) => {
                stats.barriers.inc();
                self.banks_short(active.prefix.publish_ns, 0);
                self.sub_active = true;
                self.sub_backoff.reset();
                // The barrier voided every pending query.
                self.drop_accounts_query();
                self.read_all_anew("an activation");
            }
            (FeedRecord::SubscriptionActive(_), _) => stats.stale_activations.inc(),
            (FeedRecord::Loss(loss), Applied::Loss(scope)) => {
                stats.on_loss(loss, *scope);
                let ns = loss.prefix.publish_ns;
                match scope {
                    LossScope::Replies | LossScope::Metrics | LossScope::Deshred => {}
                    LossScope::Accounts | LossScope::AccountsAndReplies => {
                        self.banks_short(ns, self.lowest_open());
                    }
                    LossScope::Topology | LossScope::TopologyAndAccounts => self.banks_short(ns, 0),
                }
                self.on_loss(stats, *scope);
            }
            (FeedRecord::QueryReply(reply), Applied::Query(outcome)) => {
                self.on_query_outcome(stats, reply.fixed.query_id, *outcome, now);
            }
            (FeedRecord::BanksReply(reply), Applied::Banks(outcome)) => {
                self.on_banks_outcome(stats, reply.fixed.query_id, outcome, now);
                // One that is not the tree's says nothing new about its banks.
                let banks = (*outcome != BanksOutcome::Unknown).then(|| reply.banks());
                for entry in banks.into_iter().flatten() {
                    self.note_bank(entry.bank_id, true);
                    if entry.bank_flags & BANK_FROZEN != 0 {
                        self.reads.frozen(now, entry.slot);
                    }
                }
            }
            (FeedRecord::BankEvent(event), _) => {
                let kind = event.kind();
                let new = kind == Some(BankEventKind::Created);
                self.note_bank(event.prefix.bank_id, new);
                if kind == Some(BankEventKind::Frozen) {
                    self.reads
                        .frozen(event.prefix.publish_ns, event.prefix.slot);
                }
                // Unassigned event values count under index 0.
                if let Some(counter) = stats
                    .bank_events
                    .get(usize::from(event.event))
                    .or(stats.bank_events.first())
                {
                    counter.inc();
                }
                if event.kind() == Some(BankEventKind::Rooted) {
                    self.on_rooted();
                }
            }
            (FeedRecord::ChangedReply(reply), _) if self.pools.is_none() => {
                self.on_changed_reply(stats, reply, now);
            }
            _ => {}
        }
    }

    /// What a record means for the pool set's cache and its start
    /// sequence, with the argument `cache`.
    fn pools_after_apply(
        &mut self,
        stats: &Stats,
        parsed: &FeedRecord<'_>,
        applied: &Applied,
        now: u64,
    ) {
        if let (FeedRecord::BanksReply(reply), Applied::Banks(BanksOutcome::Unknown)) =
            (parsed, applied)
        {
            // Not the tree's: what the provisional slot waits for, or foreign.
            let id = reply.fixed.query_id;
            let awaited = self
                .pools
                .as_ref()
                .map(|pools| pools.start().awaits_banks(id));
            if awaited != Some(true) {
                stats.foreign_replies.inc();
            }
        }
        let Some(pools) = self.pools.as_mut() else {
            return;
        };
        match (parsed, applied) {
            (FeedRecord::SubscriptionActive(active), Applied::State) => {
                pools
                    .start_mut()
                    .on_subscription_active(active.sub_version, active.prefix.publish_ns);
            }
            (FeedRecord::Loss(loss), Applied::Loss(scope)) => {
                // A loss on the reply ring gives up the reply that is
                // open: it is incomplete whatever arrives of it later.
                pools.start_mut().on_loss(*scope, loss.prefix.publish_ns);
            }
            (FeedRecord::BankEvent(event), _) => {
                pools.start_mut().on_bank_event(event);
                if event.kind() == Some(BankEventKind::Rooted) {
                    pools.on_rooted();
                }
            }
            (FeedRecord::BanksReply(reply), _) => {
                pools.start_mut().on_banks_reply(reply);
                pools.note_progress();
            }
            (FeedRecord::TxCommit(view), _) => pools.start_mut().on_tx_commit(view),
            (FeedRecord::CaughtUp(record), _) => {
                pools.start_mut().on_caught_up(record.time_ns());
                pools.note_caught_up();
            }
            (FeedRecord::ChangedReply(reply), _) => self.pools_changed_reply(stats, reply, now),
            _ => {}
        }
    }

    /// One record of the reply to the start sequence's
    /// `GetChangedAccounts`. Every account it names for a frozen bank is
    /// held, and read by key, unless the file has it as named.
    fn pools_changed_reply(&mut self, stats: &Stats, reply: &ChangedReplyView<'_>, now: u64) {
        let Some(pools) = self.pools.as_mut() else {
            return;
        };
        let (slot, list, last) = match pools.start_mut().on_changed_reply(reply, now) {
            Reply::Foreign => {
                stats.foreign_replies.inc();
                return;
            }
            Reply::Record { slot, list } => (slot, list, false),
            Reply::Last { slot, list, .. } => (slot, list, true),
        };
        stats.changed_accounts.add(u64::from(reply.fixed.num));
        if last {
            pools.note_progress();
        }
        if !list {
            return;
        }
        for account in reply.accounts() {
            if !self.owner_set.contains(&account.owner) {
                continue;
            }
            let key = account.pubkey;
            let held = self
                .pools
                .as_mut()
                .is_some_and(|pools| pools.on_listed(&key, &account.owner, account.data_len, slot));
            if !held {
                continue;
            }
            if self.watched_set.contains(&key) || self.discover(stats, key) {
                self.name_key(key, (slot, reply.fixed.prefix.bank_id));
                self.reads.held_due();
            } else if let Some(pools) = self.pools.as_mut() {
                pools.cannot_read(&key);
            }
        }
    }

    /// A complete `GetAccounts` reply of ours: what its keys are in the
    /// frozen bank `bank` goes to the pool set's cache.
    fn pools_read(&mut self, keys: &[Pubkey], bank: (u64, u64)) {
        let Some(pools) = self.pools.as_mut() else {
            return;
        };
        let view = View {
            tree: &self.tree,
            versions: &self.versions,
            owners: &self.owner_set,
        };
        for key in keys {
            if let Some(version) = self.versions.resolve(&self.tree, key, bank.1).version {
                pools.on_read(view, key, version, bank.0);
            }
        }
    }

    /// Sends the `GetChangedAccounts` the start sequence asks for. `Err`
    /// says whether the session has no such request (`true`) or the call
    /// was refused for now.
    fn send_changed(
        &mut self,
        host: &Host,
        stats: &Stats,
        scope: ChangedScope,
    ) -> Result<u64, bool> {
        // More owner programs than one request names: the gap cannot be
        // asked for.
        if self.queries_off || self.owners.len() > usize::from(MAX_CHANGED_OWNERS) {
            return Err(true);
        }
        let Some(id) = self.next_query_id(host, stats) else {
            return Err(true);
        };
        match host.get_changed_accounts(id, scope, &self.owners) {
            Ok(()) => {
                match scope {
                    ChangedScope::FromSlot(_) => stats.changed_asked.inc(),
                    ChangedScope::Bank { .. } => stats.changed_by_id.inc(),
                }
                Ok(id)
            }
            Err(HostError::Unavailable | HostError::Invalid) => {
                stats.changed_unavailable.set(1);
                host.log(
                    LOG_WARN,
                    "placeholder: GetChangedAccounts is not available in this session",
                );
                Err(true)
            }
            Err(error) => {
                stats.queries_refused.inc();
                if error == HostError::Closed {
                    self.queries_closed(host, stats, "GetChangedAccounts");
                }
                Err(error == HostError::Closed)
            }
        }
    }

    /// Asks `GetBanks` for the beginning of the provisional slot. The tree is
    /// whole and is not told of it, so its accounts are not read again.
    fn ask_banks_for_pools(&mut self, host: &Host, stats: &Stats, now: u64) {
        let Some(id) = self.next_query_id(host, stats) else {
            return;
        };
        let sent = host.get_banks(id);
        if let Some(pools) = self.pools.as_mut() {
            match sent {
                Ok(()) => pools.start_mut().banks_sent(id, now),
                Err(_) => pools.start_mut().banks_not_sent(now),
            }
        }
        match sent {
            Ok(()) => stats.banks_queries.inc(),
            Err(error) => {
                stats.queries_refused.inc();
                if error == HostError::Closed {
                    self.queries_closed(host, stats, "GetBanks");
                }
            }
        }
    }

    /// The start sequence of a module with a cache: asks what it wants
    /// asked, moves L, and logs the state of the gap when it changes.
    fn poll_pools(&mut self, host: &Host, stats: &Stats, now: u64) {
        if self.pools.is_none() {
            return;
        }
        let (limit, short) = (self.l_limit(), self.short_at_root());
        #[cfg(feature = "test-args")]
        let (idle, root_slot) = (self.is_idle(), self.tree.root_slot());
        let scope = self
            .pools
            .as_mut()
            .and_then(|pools| pools.start_mut().poll(now));
        if let Some(scope) = scope {
            let sent = self.send_changed(host, stats, scope);
            if let Some(pools) = self.pools.as_mut() {
                match sent {
                    Ok(id) => pools.start_mut().sent(id, scope, now),
                    Err(unavailable) => pools.start_mut().not_sent(scope, unavailable, now),
                }
            }
        }
        // The tree's own query goes first; its answer does for both.
        if !self.needs_banks
            && !self.queries_off
            && self
                .pools
                .as_mut()
                .is_some_and(|pools| pools.needs_banks(now))
        {
            self.ask_banks_for_pools(host, stats, now);
        }
        let Some(pools) = self.pools.as_mut() else {
            return;
        };
        #[cfg(feature = "test-args")]
        if idle
            && let Some(root_slot) = root_slot
            && let Some(slot) = pools.test_only_assume_filled(root_slot)
        {
            host.log(
                LOG_INFO,
                &format!(
                    "placeholder: pool set taken as whole up to slot {slot} (cache_assume_empty)"
                ),
            );
        }
        if let Some(line) = pools.provisional_began(now) {
            host.log(LOG_INFO, &line);
        }
        pools.advance(limit, now);
        self.poll_fill(host, stats, now);
        let Some(pools) = self.pools.as_mut() else {
            return;
        };
        if let Some(line) = pools.state_change(short) {
            let level = match pools.gap(short) {
                Gap::Incomplete(_) => LOG_WARN,
                _ => LOG_INFO,
            };
            host.log(level, &line);
        }
    }

    /// Drives the part-D archive fill: starts or withdraws `Intake`, updates
    /// `need(S, has_through)` when `P` begins, stores one batch per callback,
    /// and calls `fill_complete(A)` after `CAUGHT_UP` / `Step::Stored`.
    fn poll_fill(&mut self, host: &Host, stats: &Stats, now: u64) {
        if let Some((level, line)) = self.pools.as_mut().and_then(Pools::ensure_intake) {
            host.log(level, &line);
        }
        if let Some(pools) = self.pools.as_mut() {
            pools.sync_fill_need();
        }
        let step = self
            .pools
            .as_mut()
            .and_then(|pools| pools.poll_intake(self.tree.root_slot()));
        if let Some(step) = step {
            match step {
                mev_pool_cache::intake::Step::Idle => {}
                mev_pool_cache::intake::Step::Log(line) => {
                    host.log(LOG_INFO, &format!("placeholder: {line}"));
                }
                mev_pool_cache::intake::Step::Store(batch) => {
                    self.apply_fill_batch(host, stats, &batch);
                }
                mev_pool_cache::intake::Step::Stored { slot, end } => {
                    host.log(
                        LOG_INFO,
                        &format!(
                            "placeholder: fill: stored {} entries ({} bytes) of slot {slot}",
                            end.entries, end.data_bytes
                        ),
                    );
                }
            }
        }
        if let Some((level, line)) = self
            .pools
            .as_mut()
            .and_then(|pools| pools.try_complete_fill(now))
        {
            host.log(level, &line);
        }
    }

    fn apply_fill_batch(
        &mut self,
        host: &Host,
        stats: &Stats,
        batch: &mev_pool_cache::intake::Batch,
    ) {
        for (key, owner, slot, data) in batch.iter() {
            if !self.apply_fill_entry(stats, (key, owner, slot, data)) {
                break;
            }
        }
        if self.pools.as_ref().is_some_and(Pools::is_not_kept)
            && let Some(line) = self.pools.as_mut().and_then(Pools::withdraw_fill)
        {
            host.log(LOG_WARN, &line);
        }
    }

    /// Applies one fill entry under the rule that the higher slot wins and the
    /// file wins on an equal slot. Routes a full watch list through
    /// `not_tracked` (`on_entry_missing` -> `NotKept`) rather than asserting.
    /// Returns `false` if `NotKept` was hit and no further entries should be
    /// stored.
    fn apply_fill_entry(
        &mut self,
        stats: &Stats,
        (key, owner, slot, data): (&Pubkey, &Pubkey, u64, &[u8]),
    ) -> bool {
        let should_store = self
            .pools
            .as_ref()
            .is_some_and(|pools| pools.would_store_fill(key, slot));
        if !should_store {
            return true;
        }
        if !self.watched_set.contains(key) && !self.discover(stats, *key) {
            if let Some(pools) = self.pools.as_mut() {
                pools.not_tracked(key);
            }
            return false;
        }
        let tip_slot = self.highest_slot;
        let view = View {
            tree: &self.tree,
            versions: &self.versions,
            owners: &self.owner_set,
        };
        let stored = self
            .pools
            .as_mut()
            .is_some_and(|pools| pools.store_fill_entry(view, (key, owner, slot, data), tip_slot));
        if !stored {
            return !self.pools.as_ref().is_some_and(Pools::is_not_kept);
        }
        self.note_fill_key(*key, tip_slot);
        true
    }

    /// Tests of this crate (`file_model`), driving the same fill entry and
    /// completion path directly without archive files.
    #[cfg(all(test, feature = "test-args"))]
    #[allow(clippy::expect_used)]
    pub(crate) fn fill(
        &mut self,
        stats: &Stats,
        slot: u64,
        entries: &[(Pubkey, Pubkey, u64, Vec<u8>)],
    ) -> mev_pool_cache::start::Fill {
        for (key, owner, at, data) in entries {
            if !self.apply_fill_entry(stats, (key, owner, *at, data)) {
                break;
            }
        }
        self.pools
            .as_mut()
            .expect("a module with a cache")
            .fill_end(slot, self.now)
    }

    /// `pool_dump`: the pool set as of the root, for comparisons in
    /// tests. Every account of an owner program that this module tracks
    /// and that exists at the root, then the entries of the cache file.
    fn dump_pools(&mut self, now: u64) {
        let Some(path) = self.dump.as_deref() else {
            return;
        };
        if now.saturating_sub(self.dump_at_ns) < DUMP_PERIOD_NS {
            return;
        }
        self.dump_at_ns = now;
        let mut out = String::new();
        let root = self.tree.root();
        let _ = writeln!(
            out,
            "root {} {}",
            slot_text(self.tree.root_slot()),
            slot_text(root)
        );
        let _ = writeln!(out, "settled {}", u8::from(self.is_settled()));
        let reordered = self.versions.stats().reordered;
        let _ = writeln!(out, "reordered {reordered}");
        if let Some(pools) = &self.pools {
            let _ = writeln!(out, "l {}", slot_text(pools.start().last_complete_slot()));
            let _ = writeln!(out, "gap {:?}", pools.gap(self.short_at_root()));
            let _ = writeln!(out, "held {}", pools.start().held());
        }
        let mut lines: Vec<(Pubkey, String)> = Vec::new();
        if let Some(root) = root {
            for key in &self.watched {
                let resolved = self.versions.resolve(&self.tree, key, root);
                let Some(AccountState::Present {
                    lamports,
                    owner,
                    data_len,
                    data,
                    ..
                }) = resolved.version.map(|version| &version.state)
                else {
                    continue;
                };
                if !self.owner_set.contains(owner) {
                    continue;
                }
                // The bytes themselves: a test compares them with what
                // its validator holds.
                let bytes = data.as_ref().map_or_else(
                    || "-".to_owned(),
                    |data| {
                        let mut text = String::with_capacity(data.len().saturating_mul(2));
                        for byte in data.iter() {
                            let _ = write!(text, "{byte:02x}");
                        }
                        text
                    },
                );
                lines.push((
                    *key,
                    format!(
                        "account {} owner={} lamports={lamports} len={data_len} data={bytes} \
                         trusted={}",
                        hex_key(key),
                        hex_key(owner),
                        u8::from(resolved.trusted),
                    ),
                ));
            }
        }
        lines.sort_unstable();
        for (_, line) in lines {
            out.push_str(&line);
            out.push('\n');
        }
        if let Some(pools) = &self.pools {
            pools.dump_entries(&mut out);
        }
        out.push_str("end\n");
        // Whole or not at all for a reader: written beside, then renamed.
        let beside = format!("{path}.tmp");
        if std::fs::write(&beside, out).is_ok() {
            let _ = std::fs::rename(&beside, path);
        }
    }

    fn on_loss(&mut self, stats: &Stats, scope: LossScope) {
        match scope {
            LossScope::Topology => self.topology_lost(),
            LossScope::Metrics | LossScope::Deshred => {}
            LossScope::Accounts => self.accounts_lost(),
            LossScope::Replies => self.replies_lost(stats),
            LossScope::AccountsAndReplies => {
                self.accounts_lost();
                self.replies_lost(stats);
            }
            // Cause 3 (design 19.3), whatever its ring id: the tree and
            // every baseline. `AccountVersions` voided both kinds of pending
            // query and retired every exact read; both must be read again.
            // One pass: drop both outstanding requests, then the topology
            // restart, which also starts the one re-read.
            LossScope::TopologyAndAccounts => {
                self.replies_lost(stats);
                self.topology_lost();
            }
        }
    }

    fn accounts_lost(&mut self) {
        self.take_back(0);
        self.read_every_key("a loss", true);
    }

    fn topology_lost(&mut self) {
        // The tree dropped its pending banks query.
        self.banks_query = None;
        self.needs_banks = true;
        self.accounts_lost();
        if !self.sub_active {
            // The activation may have been among the lost records.
            self.resubscribe = true;
        }
    }

    /// A loss on the reply ring. `AccountVersions` and the tree voided
    /// their pending queries. A `GetChangedAccounts` reply that is open is
    /// incomplete as well, whatever arrives of it later: its records carry
    /// no index, so the loss is the only sign that one is missing. It
    /// counts like a reply that ended as `ABORTED` and is asked for again.
    fn replies_lost(&mut self, stats: &Stats) {
        self.drop_accounts_query();
        self.banks_query = None;
        if self.changed_query.take().is_some() {
            stats.changed_aborted.inc();
            self.changed_again(stats);
        }
    }

    /// Keeps a bank that still needs an answer, to be asked for by id:
    /// once, however often it is named. Without room for it the probe is
    /// incomplete; the bank is not dropped without a word.
    fn changed_keep(&mut self, stats: &Stats, bank: (u64, u64)) {
        if self.changed_pending.contains(&bank) {
            return;
        }
        if self.changed_pending.len() >= MAX_CHANGED_PENDING {
            stats.changed_incomplete.set(1);
            return;
        }
        self.changed_pending.push(bank);
    }

    /// The request that was out got no whole reply: it is made again. A
    /// bank goes back to the list, a request from a slot is due again for
    /// this subscription.
    fn changed_again(&mut self, stats: &Stats) {
        match self.changed_scope.take() {
            Some(ChangedScope::Bank { slot, bank_id }) => self.changed_keep(stats, (slot, bank_id)),
            Some(ChangedScope::FromSlot(_)) => self.changed_for = None,
            None => {}
        }
    }

    /// Only the entries that go are visited, not the banks above the root.
    fn on_rooted(&mut self) {
        let Some(root) = self.tree.root() else {
            return;
        };
        // Banks below the root take no new records but late ones.
        while let Some(entry) = self.order.first_entry()
            && *entry.key() < root
        {
            entry.remove();
        }
        // The held keys of the banks that are rooted now.
        self.reads.held_due();
    }

    fn on_query_outcome(&mut self, stats: &Stats, id: u64, outcome: QueryOutcome, now: u64) {
        let ours = self.accounts_query.filter(|query| query.id == id);
        match outcome {
            // Not pending: another's query, or one given up or voided.
            QueryOutcome::Unknown => stats.foreign_replies.inc(),
            QueryOutcome::Pending => {}
            QueryOutcome::Rejected(reject) => {
                stats.query_rejects.inc();
                if let Some(query) = ours {
                    self.drop_accounts_query();
                    self.accounts_backoff.fail(now);
                    // The bank that was named is gone in the validator, or
                    // its root is past it or on another fork; this tree
                    // follows.
                    if matches!(
                        reject,
                        QueryReject::BankPassed | QueryReject::BankNotFound | QueryReject::BankGone
                    ) {
                        self.passed_bank = Some(query.bank);
                    }
                }
            }
            QueryOutcome::Complete { baselines, .. } => {
                stats
                    .baselines
                    .add(u64::try_from(baselines).unwrap_or(u64::MAX));
                if let Some(query) = ours {
                    self.accounts_query = None;
                    self.accounts_backoff.reset();
                    self.accounts_read(stats, query, now);
                }
            }
        }
    }

    fn on_banks_outcome(&mut self, stats: &Stats, id: u64, outcome: &BanksOutcome, now: u64) {
        let ours = self.banks_query.is_some_and(|query| query.id == id);
        match outcome {
            // Counted in `pools_after_apply`.
            BanksOutcome::Unknown => {}
            BanksOutcome::Pending => {}
            BanksOutcome::Rejected => {
                stats.query_rejects.inc();
                if ours {
                    self.banks_query = None;
                    self.banks_backoff.fail(now);
                }
            }
            BanksOutcome::Complete(_) => {
                stats.banks_rebuilds.inc();
                self.banks_query = None;
                if self.tree.is_trusted() {
                    self.needs_banks = false;
                    self.banks_backoff.reset();
                } else {
                    // A bound was hit: try again, but not at once.
                    self.banks_backoff.fail(now);
                }
                // Bases may have been carried over banks never seen.
                self.read_all_anew("a rebuilt tree");
                self.on_rooted();
            }
        }
    }

    /// Drives the subscription and the queries. Call after every record.
    pub fn poll(&mut self, host: &Host, stats: &Stats, now: u64) {
        if host.is_closed() {
            return;
        }
        self.now = now;
        self.attached(now);
        self.take_opened(host);
        if self.opening.is_some() {
            // No subscription before the pool set of the file is here:
            // its keys are subscribed and read with everything else.
            return;
        }
        self.poll_subscription(host, stats, now);
        self.poll_timeouts(stats, now);
        self.poll_banks(host, stats, now);
        self.poll_finished();
        self.poll_root();
        self.poll_held();
        self.poll_accounts(host, stats, now);
        // With nothing to read that has settled it.
        self.poll_finished();
        self.poll_root();
        self.say_read(host);
        self.poll_changed(host, stats, now);
        self.poll_pools(host, stats, now);
        self.poll_doubts(host, stats, now);
        self.poll_count(stats, now);
        self.dump_pools(now);
    }

    /// One record of a `GetChangedAccounts` reply: counted, and its banks
    /// that were not frozen remembered.
    fn on_changed_reply(&mut self, stats: &Stats, reply: &ChangedReplyView<'_>, now: u64) {
        let fixed = &reply.fixed;
        let Some(query) = self
            .changed_query
            .as_mut()
            .filter(|query| query.id == fixed.query_id)
        else {
            stats.foreign_replies.inc();
            return;
        };
        if let Some(bank) = fixed.bank() {
            // A bank's accounts may go on in the next record.
            if query.keys == 0 || query.bank != bank {
                query.keys = query.keys.saturating_add(1);
                query.bank = bank;
                stats.changed_banks.inc();
                if fixed.rooted() {
                    stats.changed_rooted.inc();
                }
                if fixed.discarded() {
                    stats.changed_discarded.inc();
                }
                if fixed.gone() {
                    stats.changed_gone.inc();
                }
                if fixed.not_frozen() {
                    stats.changed_not_frozen.inc();
                    self.changed_keep(stats, bank);
                }
            }
        }
        stats.changed_accounts.add(u64::from(fixed.num));
        if !fixed.more() {
            self.changed_query = None;
            if fixed.not_available() {
                // The validator can no longer list these banks: nothing
                // to ask again, and what was counted is not everything.
                stats.changed_not_available.inc();
                stats.changed_incomplete.set(1);
                self.changed_scope = None;
                self.changed_backoff.reset();
            } else if fixed.aborted() {
                stats.changed_aborted.inc();
                self.changed_aborted = self.changed_aborted.saturating_add(1);
                if self.changed_aborted >= MAX_CHANGED_ABORTED {
                    // Not asked a fourth time.
                    stats.changed_incomplete.set(1);
                    self.changed_scope = None;
                    self.changed_aborted = 0;
                    self.changed_backoff.reset();
                } else {
                    self.changed_backoff.fail(now);
                    self.changed_again(stats);
                }
            } else {
                stats.changed_complete.inc();
                self.changed_aborted = 0;
                self.changed_scope = None;
                self.changed_backoff.reset();
            }
        }
    }

    /// The `GetChangedAccounts` probe: one request at a time. A bank that
    /// a reply named as not frozen is asked for by id once this tree has
    /// it frozen (or no longer has it); otherwise, once per subscription
    /// and only with the mirror settled, every bank from `changed_back`
    /// slots below the root.
    fn poll_changed(&mut self, host: &Host, stats: &Stats, now: u64) {
        let Some(back) = self.changed_back else {
            return;
        };
        if self.queries_off || self.changed_off {
            // Nothing can be asked any more. A bank that is still kept
            // stays without its answer.
            if !self.changed_pending.is_empty() || self.changed_query.is_some() {
                stats.changed_incomplete.set(1);
            }
            return;
        }
        if let Some(query) = self.changed_query {
            if now.saturating_sub(query.at_ns) < QUERY_TIMEOUT_NS {
                return;
            }
            stats.changed_timeouts.inc();
            self.changed_query = None;
            self.changed_backoff.fail(now);
            self.changed_again(stats);
        }
        if !self.changed_backoff.ready(now) {
            return;
        }
        let waits = |state: BankState| matches!(state, BankState::Live | BankState::Unknown);
        let ready = self
            .changed_pending
            .iter()
            .position(|(_, bank_id)| !waits(self.tree.state(*bank_id)));
        let scope = if let Some(&(slot, bank_id)) =
            ready.and_then(|position| self.changed_pending.get(position))
        {
            ChangedScope::Bank { slot, bank_id }
        } else if self.is_idle() && self.changed_for != self.sub_version {
            let Some(root_slot) = self.tree.root_slot() else {
                return;
            };
            ChangedScope::FromSlot(root_slot.saturating_sub(back))
        } else {
            return;
        };
        let Some(id) = self.next_query_id(host, stats) else {
            // No id is left for this or any later request.
            stats.changed_incomplete.set(1);
            return;
        };
        // The bank leaves the list only now that its request is made; it
        // comes back unless the reply ends whole.
        if let Some(position) = ready {
            self.changed_pending.swap_remove(position);
        }
        let owners = self
            .owners
            .get(..usize::from(MAX_CHANGED_OWNERS))
            .unwrap_or(&self.owners);
        match host.get_changed_accounts(id, scope, owners) {
            Ok(()) => {
                match scope {
                    ChangedScope::FromSlot(_) => {
                        stats.changed_asked.inc();
                        self.changed_for = self.sub_version;
                    }
                    ChangedScope::Bank { .. } => stats.changed_by_id.inc(),
                }
                self.changed_query = Some(Outstanding {
                    id,
                    at_ns: now,
                    keys: 0,
                    bank: (0, 0),
                    what: For::Named,
                });
                self.changed_scope = Some(scope);
            }
            // -4, or -2 from a runner older than the request: this session
            // has none. What a module with a cache does then is what it
            // does after a reply that was not available.
            Err(HostError::Unavailable | HostError::Invalid) => {
                self.changed_off = true;
                stats.changed_unavailable.set(1);
                // A bank that was to be asked for stays kept, and the
                // probe says that it is without its answer.
                if let ChangedScope::Bank { slot, bank_id } = scope {
                    self.changed_keep(stats, (slot, bank_id));
                    stats.changed_incomplete.set(1);
                }
                host.log(
                    LOG_WARN,
                    "placeholder: GetChangedAccounts is not available in this session",
                );
            }
            Err(error) => {
                if let ChangedScope::Bank { slot, bank_id } = scope {
                    self.changed_keep(stats, (slot, bank_id));
                }
                stats.queries_refused.inc();
                if error == HostError::Closed {
                    self.queries_closed(host, stats, "GetChangedAccounts");
                } else {
                    self.changed_backoff.fail(now);
                    warn_once(host, &self.changed_backoff, "GetChangedAccounts", error);
                }
            }
        }
    }

    fn poll_subscription(&mut self, host: &Host, stats: &Stats, now: u64) {
        if self.sub_version.is_some()
            && !self.sub_active
            && !self.resubscribe
            && now.saturating_sub(self.sub_sent_ns) >= ACTIVATION_TIMEOUT_NS
        {
            stats.activation_timeouts.inc();
            self.resubscribe = true;
        }
        if self.subscribe_off
            || (self.sub_version.is_some() && !self.resubscribe)
            || !self.sub_backoff.ready(now)
        {
            return;
        }
        let Some(version) = self.sub_version.unwrap_or(0).checked_add(1) else {
            self.subscribe_off = true;
            stats.ids_exhausted.set(1);
            host.log(LOG_WARN, "placeholder: subscription versions exhausted");
            return;
        };
        let header = SubscribeHeader {
            sub_version: version,
            flags: self.sub_flags,
            max_account_bytes: self.max_account_bytes,
            ..SubscribeHeader::ZERO
        };
        match host.subscribe(&header, &self.owners, &self.accounts) {
            Ok(()) => {
                stats.subscribes_sent.inc();
                self.versions.on_subscribe_sent(version, &self.owners);
                if let Some(pools) = self.pools.as_mut() {
                    pools.start_mut().on_subscribe_sent(version);
                }
                self.sub_version = Some(version);
                self.sub_sent_ns = now;
                self.sub_active = false;
                self.resubscribe = false;
                // `on_subscribe_sent` voided the pending queries.
                self.drop_accounts_query();
                self.read_all_anew("a new subscription");
            }
            Err(HostError::Closed) => {
                stats.subscribes_refused.inc();
                self.subscribe_off = true;
                stats.subscribe_unavailable.set(1);
                host.log(
                    LOG_WARN,
                    "placeholder: subscribe closed (-3) by the host; no further subscription",
                );
            }
            Err(error) => {
                stats.subscribes_refused.inc();
                self.sub_backoff.fail(now);
                warn_once(host, &self.sub_backoff, "subscribe", error);
            }
        }
    }

    /// A query was answered -3: no further query from this instance.
    fn queries_closed(&mut self, host: &Host, stats: &Stats, what: &str) {
        self.queries_off = true;
        stats.queries_unavailable.set(1);
        host.log(
            LOG_WARN,
            &format!(
                "placeholder: {what} closed (-3) by the host; no further query, the mirror stays \
                 untrusted"
            ),
        );
    }

    /// The next query id, or `None` (once, and for good) when they ran out.
    fn next_query_id(&mut self, host: &Host, stats: &Stats) -> Option<u64> {
        // The runner's own startup `GetBanks` is id 0; ours start at 1.
        let next = self.last_query_id.checked_add(1);
        match next {
            Some(id) => self.last_query_id = id,
            None => {
                self.queries_off = true;
                stats.ids_exhausted.set(1);
                host.log(
                    LOG_WARN,
                    "placeholder: query ids exhausted; no further query",
                );
            }
        }
        next
    }

    #[cfg(all(test, feature = "test-args"))]
    pub(crate) fn pools_mut(&mut self) -> Option<&mut Pools> {
        self.pools.as_mut()
    }

    /// Test hook: the banks the probe keeps to ask for by id.
    #[cfg(test)]
    pub(crate) fn changed_pending(&self) -> &[(u64, u64)] {
        &self.changed_pending
    }

    /// Test hook: pretend `id` was the last query id used.
    #[cfg(test)]
    pub(crate) fn set_last_query_id(&mut self, id: u64) {
        self.last_query_id = id;
    }

    fn poll_timeouts(&mut self, stats: &Stats, now: u64) {
        let expired = |query: &Outstanding| now.saturating_sub(query.at_ns) >= QUERY_TIMEOUT_NS;
        if let Some(query) = self.accounts_query.filter(expired) {
            self.versions.abort_query(query.id);
            self.drop_accounts_query();
            stats.query_timeouts.inc();
            self.accounts_backoff.fail(now);
        }
        if self.banks_query.is_some_and(|query| expired(&query)) {
            self.tree.abort_banks_query();
            self.banks_query = None;
            stats.query_timeouts.inc();
            self.banks_backoff.fail(now);
        }
    }

    fn poll_banks(&mut self, host: &Host, stats: &Stats, now: u64) {
        // The tree also stops trusting itself without a loss: an event
        // contradicts what it holds. Only a whole reply repairs it.
        self.needs_banks |= !self.tree.is_trusted();
        if self.queries_off
            || !self.needs_banks
            || self.banks_query.is_some()
            || !self.banks_backoff.ready(now)
        {
            return;
        }
        let Some(id) = self.next_query_id(host, stats) else {
            return;
        };
        if !self.tree.begin_banks_query(id, now) {
            return;
        }
        match host.get_banks(id) {
            Ok(()) => {
                stats.banks_queries.inc();
                if let Some(pools) = self.pools.as_mut() {
                    pools.start_mut().banks_sent(id, now);
                }
                self.banks_query = Some(Outstanding {
                    id,
                    at_ns: now,
                    keys: 0,
                    bank: (0, 0),
                    what: For::Named,
                });
            }
            Err(error) => {
                self.tree.abort_banks_query();
                stats.queries_refused.inc();
                if error == HostError::Closed {
                    self.queries_closed(host, stats, "GetBanks");
                } else {
                    self.banks_backoff.fail(now);
                    warn_once(host, &self.banks_backoff, "GetBanks", error);
                }
            }
        }
    }

    /// Decides about the accounts in doubt at the root, and reads those
    /// by key that are not trusted there. A read of every key goes first:
    /// it will bring most of them.
    fn poll_doubts(&mut self, host: &Host, stats: &Stats, now: u64) {
        let Some(pools) = self.pools.as_mut() else {
            return;
        };
        pools.check_doubts(View {
            tree: &self.tree,
            versions: &self.versions,
            owners: &self.owner_set,
        });
        if self.queries_off
            || self.accounts_query.is_some()
            || !self.is_idle()
            || self.l_limit().is_none()
            || !self.accounts_backoff.ready(now)
        {
            return;
        }
        let (Some(root_slot), Some(root)) = (self.tree.root_slot(), self.tree.root()) else {
            return;
        };
        let keys = self
            .pools
            .as_mut()
            .map(|pools| pools.take_unsure())
            .unwrap_or_default();
        if !keys.is_empty()
            && self.send_accounts(host, stats, now, (root_slot, root), keys, For::Doubt)
        {
            stats.pools.doubt_reads.inc();
        }
    }

    /// Gauges for the report.
    pub fn publish(&self, stats: &Stats, now: u64) {
        let version_stats = self.versions.stats();
        stats.duplicate_seq.set(version_stats.duplicate_seq);
        stats.reordered.set(version_stats.reordered);
        stats.stale_writes.set(version_stats.stale_writes);
        stats.overflows.set(version_stats.overflows);
        stats.trusted.set(u64::from(self.is_settled()));
        stats.read_owed.set(u64::from(self.read_owed()));
        stats.tree_trusted.set(u64::from(self.tree.is_trusted()));
        stats.banks.set(count(self.tree.len()));
        stats.accounts.set(count(self.versions.len()));
        stats.watched.set(count(self.watched.len()));
        if let Some(pools) = &self.pools {
            pools.publish(stats, self.short_at_root(), self.tree.root_slot(), now);
        }
    }
}

fn count(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// Logs the first refusal of a streak only.
fn warn_once(host: &Host, backoff: &Backoff, what: &str, error: HostError) {
    if backoff.failures() == 1 {
        host.log(
            LOG_WARN,
            &format!("placeholder: {what} refused ({error:?}); retrying with backoff"),
        );
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_to_its_cap_and_resets() {
        let mut backoff = Backoff::default();
        assert!(backoff.ready(0));
        backoff.fail(1_000);
        assert!(!backoff.ready(1_000 + BACKOFF_MIN_NS - 1));
        assert!(backoff.ready(1_000 + BACKOFF_MIN_NS));
        backoff.fail(0);
        assert!(!backoff.ready(2 * BACKOFF_MIN_NS - 1));
        for _ in 0..40 {
            backoff.fail(0);
        }
        assert!(!backoff.ready(BACKOFF_MAX_NS - 1));
        assert!(backoff.ready(BACKOFF_MAX_NS));
        backoff.reset();
        assert!(backoff.ready(0));
        assert_eq!(backoff.failures(), 0);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod cost_tests {
    use {
        super::*,
        mev_api::wire::{BankEvent, FeedPrefix},
    };

    fn rooted_at(root: u64) -> Mirror {
        let mut mirror = Mirror::new(&Settings::default(), None).unwrap();
        mirror.tree.on_event(&BankEvent {
            prefix: FeedPrefix {
                publish_ns: 1,
                slot: 100,
                bank_id: root,
                commit_seq: 0,
            },
            event: BankEventKind::Rooted.to_wire(),
            ..BankEvent::ZERO
        });
        assert_eq!(mirror.tree.root(), Some(root));
        mirror
    }

    /// The banks kept are those `split_off` kept, at the ends of the id
    /// range too.
    #[test]
    fn rooting_drops_the_banks_below_the_root_only() {
        let ids = [0, 1, 4, 5, 6, 1_000, u64::MAX - 1, u64::MAX];
        for root in [0, 1, 3, 5, 6, 2_000, u64::MAX - 1, u64::MAX] {
            let mut mirror = rooted_at(root);
            mirror.order = ids.iter().map(|id| (*id, BankOrder::default())).collect();
            let order: Vec<u64> = BTreeSet::from(ids).split_off(&root).into_iter().collect();
            mirror.on_rooted();
            assert_eq!(mirror.order.keys().copied().collect::<Vec<_>>(), order);
        }
    }

    #[test]
    fn room_for_discovered_accounts_is_taken_only_with_owners() {
        let mut settings = Settings {
            accounts: vec![[1; 32], [2; 32]],
            ..Settings::default()
        };
        let mirror = Mirror::new(&settings, None).unwrap();
        assert_eq!(mirror.watched, settings.accounts);
        assert!(mirror.watched.capacity() < MAX_DISCOVERED);
        assert!(mirror.watched_set.capacity() < MAX_DISCOVERED);

        settings.owners = vec![[3; 32]];
        let mirror = Mirror::new(&settings, None).unwrap();
        assert_eq!(mirror.watched, settings.accounts);
        assert_eq!(mirror.watched_set.len(), 2);
        assert!(mirror.watched.capacity() >= 2 + MAX_DISCOVERED);
        assert!(mirror.watched_set.capacity() >= 2 + MAX_DISCOVERED);
    }
}

impl Drop for Mirror {
    fn drop(&mut self) {
        // The thread must not outlive the module's library. An open ends
        // by itself; its cache is dropped here, which lets the file go.
        if let Some(opening) = self.opening.take() {
            drop(opening.join());
        }
    }
}
