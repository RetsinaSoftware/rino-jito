//! `AccountVersions` and `BankTree` against their frozen reference
//! (`crate::frozen`), design 31.2: both get the same records and the same
//! direct calls, and after each one everything observable is compared, with
//! the held versions and the effective anchor of every account.
//!
//! A run is a *script*, which reaches a given situation and checks on the
//! reference that it did, followed by random steps from there. Scripts and
//! random steps take their decisions from the reference only.
//!
//! What a failure prints (script, profile, seed, step and operation) is
//! enough to repeat it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use {
    super::{
        AccountVersions, Pubkey, RING_NONE, SYSVAR_RECENT_BLOCKHASHES, Version, VersionLimits,
    },
    crate::{
        bank_tree::{
            BankTree, RootAdvance,
            tests::{Listed, banks_reply, event},
        },
        frozen::{
            account_versions as reference,
            account_versions::inspect,
            bank_tree as reference_tree,
            view::{AccountView, AnchorView, VersionView},
        },
        layout::{RING_EVENTS, RING_INJECT_RESULTS, RING_STANDALONE_STORES, RING_STATUS},
        wire::{
            ACCT_CLOSED, ACCT_DATA_OMITTED, ACCT_DATA_TRUNCATED, ACCT_MISSING, AccountWrite,
            AccountWriteRecord, BankEvent, BankEventKind, BanksReplyView, FeedPrefix, FeedRecord,
            Framing, Loss, LossCauseCode, QueryReply, QueryReplyEncoder, QueryReplyView,
            REPLY_ABORTED, REPLY_BANK_NOT_FOUND, REPLY_FROZEN, REPLY_LIVE, REPLY_MORE,
            SubscriptionActive, TX_WRITES_TRUNCATED, TxBody, TxCommit, TxCommitEncoder,
            TxCommitView, encode_account_write,
        },
    },
    std::collections::BTreeMap,
};

/// `(slot, bank_id)`.
type BankRef = (u64, u64);

const OWNER: Pubkey = [0xAA; 32];
const ROOT: BankRef = (100, 10);
const A: Pubkey = [1; 32];
const B: Pubkey = [2; 32];
const C: Pubkey = [3; 32];
const D: Pubkey = [4; 32];
const E: Pubkey = [5; 32];
const F: Pubkey = [6; 32];
const KEYS: [Pubkey; 9] = [
    A,
    B,
    C,
    D,
    E,
    F,
    [7; 32],
    [8; 32],
    SYSVAR_RECENT_BLOCKHASHES,
];
/// The query-response ring.
const K: u32 = 8;
/// A pool ring.
const POOL: u32 = 5;

// ------------------------------------------- the state of the code under test

fn version_view(version: &Version) -> VersionView {
    VersionView {
        bank_id: version.bank_id,
        slot: version.slot,
        commit_seq: version.commit_seq,
        state: version.state.clone(),
        damaged: version.damaged,
        exact: version.exact.map(|read| (read.barrier, read.epoch)),
    }
}

/// The one place that knows how accounts are stored: it follows the
/// implementation, what it returns does not change.
fn account_view(versions: &AccountVersions, key: &Pubkey) -> Option<AccountView> {
    let account = versions.store.account(key)?;
    let current = versions.provenance();
    Some(AccountView {
        base: account.base.as_ref().map(version_view),
        anchor: versions
            .anchors
            .effective(account.anchor)
            .filter(|anchor| anchor.valid(current, versions.losses))
            .map(|anchor| AnchorView {
                bank: anchor.bank,
                read: (anchor.read.barrier, anchor.read.epoch),
                carried: anchor.carried.is_some(),
            }),
        versions: account
            .versions()
            .map(|held| (held.bank_id, version_view(held)))
            .collect(),
    })
}

// ------------------------------------------------------------------- records

struct Acct {
    key: Pubkey,
    lamports: u64,
    data: Vec<u8>,
    flags: u32,
    data_len: u32,
}

fn full(key: Pubkey, lamports: u64) -> Acct {
    let data = vec![lamports as u8; (lamports % 4) as usize];
    Acct {
        key,
        lamports,
        data_len: data.len() as u32,
        data,
        flags: 0,
    }
}

fn flagged(key: Pubkey, flags: u32, data_len: u32) -> Acct {
    let absent = flags & (ACCT_CLOSED | ACCT_MISSING) != 0;
    Acct {
        key,
        lamports: if absent { 0 } else { 5 },
        data: Vec::new(),
        flags,
        data_len,
    }
}

impl Acct {
    fn fixed(&self) -> AccountWrite {
        AccountWrite {
            pubkey: self.key,
            owner: OWNER,
            lamports: self.lamports,
            data_len: self.data_len,
            acct_flags: self.flags,
            ..AccountWrite::ZERO
        }
    }
}

fn prefix((slot, bank_id): BankRef, commit_seq: u64, publish_ns: u64) -> FeedPrefix {
    FeedPrefix {
        publish_ns,
        slot,
        bank_id,
        commit_seq,
    }
}

// -------------------------------------------------------------------- driver

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) % bound.max(1)
    }

    /// True in `percent` of 100 cases.
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> Option<T> {
        items.get(self.below(items.len() as u64) as usize).copied()
    }
}

type Hits = BTreeMap<&'static str, u64>;

fn hit(hits: &mut Hits, name: &'static str) {
    *hits.entry(name).or_default() += 1;
}

macro_rules! bank_fields {
    ($bank:expr) => {
        (
            $bank.slot,
            $bank.parent,
            $bank.parent_slot,
            $bank.created_ns,
            $bank.frozen,
            $bank.ancestry_known,
        )
    };
}

macro_rules! stat_fields {
    ($stats:expr) => {
        (
            $stats.duplicate_seq,
            $stats.reordered,
            $stats.stale_writes,
            $stats.overflows,
        )
    };
}

macro_rules! same {
    ($ours:expr, $theirs:expr, $place:expr, $what:expr) => {
        assert_eq!($ours, $theirs, "{}: {}", $place, $what)
    };
}

struct Driver {
    /// Two trees, so that one mirror can be used with another tree. `.0` is
    /// under test, `.1` the reference.
    trees: [(BankTree, reference_tree::BankTree); 2],
    at: usize,
    new: AccountVersions,
    old: reference::AccountVersions,

    rng: Rng,
    clock: u64,
    seq: u64,
    last_id: u64,
    /// Every bank id ever named, with the slot it was last named with.
    seen: BTreeMap<u64, u64>,
    pending: Vec<(u64, Option<BankRef>, Vec<Pubkey>)>,
    last_query: u64,
    last_banks_query: u64,
    last_sub: u64,
    /// The last advance a tree made without the mirror being told.
    advance: Option<RootAdvance>,

    /// Compare only when asked to.
    quiet: bool,
    random: bool,
    run: String,
    step: usize,
    operation: String,
    hits: Hits,
}

impl Driver {
    fn new(run: String, seed: u64, limits: VersionLimits, max_banks: usize) -> Self {
        let trees = || {
            (
                BankTree::with_max_banks(max_banks),
                reference_tree::BankTree::with_max_banks(max_banks),
            )
        };
        Self {
            trees: [trees(), trees()],
            at: 0,
            new: AccountVersions::with_limits(limits),
            old: reference::AccountVersions::with_limits(reference::VersionLimits {
                max_accounts: limits.max_accounts,
                max_versions_per_account: limits.max_versions_per_account,
                max_pending_queries: limits.max_pending_queries,
            }),
            rng: Rng(seed),
            clock: 1_000,
            seq: 100,
            last_id: ROOT.1,
            seen: BTreeMap::new(),
            pending: Vec::new(),
            last_query: 0,
            last_banks_query: 0,
            last_sub: 0,
            advance: None,
            quiet: false,
            random: false,
            run,
            step: 0,
            operation: String::new(),
            hits: Hits::new(),
        }
    }

    fn place(&self) -> String {
        format!("{} step {}: {}", self.run, self.step, self.operation)
    }

    fn tree(&self) -> &reference_tree::BankTree {
        &self.trees[self.at].1
    }

    fn name(&mut self, bank: BankRef) {
        self.seen.insert(bank.1, bank.0);
        self.last_id = self.last_id.max(bank.1);
    }

    fn tick(&mut self) -> u64 {
        self.clock += 10;
        self.clock
    }

    // ------------------------------------------------------------- compare

    fn compare(&mut self) {
        if self.quiet {
            return;
        }
        self.compare_tree();
        self.compare_accounts();
        self.compare_resolved();
    }

    fn compare_tree(&mut self) {
        let place = self.place();
        let (ours, theirs) = &self.trees[self.at];
        same!(
            (
                ours.root(),
                ours.root_slot(),
                ours.len(),
                ours.is_empty(),
                ours.is_trusted()
            ),
            (
                theirs.root(),
                theirs.root_slot(),
                theirs.len(),
                theirs.is_empty(),
                theirs.is_trusted()
            ),
            place,
            "tree"
        );
        let our_banks: Vec<_> = ours
            .banks()
            .map(|(id, bank)| (id, bank_fields!(bank)))
            .collect();
        let their_banks: Vec<_> = theirs
            .banks()
            .map(|(id, bank)| (id, bank_fields!(bank)))
            .collect();
        same!(our_banks, their_banks, place, "banks");
        for (id, slot) in &self.seen {
            same!(
                ours.state(*id) as u8,
                theirs.state(*id) as u8,
                place,
                format!("state of {id}")
            );
            for slot in [*slot, *slot + 2] {
                same!(
                    ours.state_at(*id, slot) as u8,
                    theirs.state_at(*id, slot) as u8,
                    place,
                    format!("state of {id} at {slot}")
                );
            }
        }
        if !theirs.is_trusted() {
            hit(&mut self.hits, "tree_distrusted");
        }
    }

    fn compare_accounts(&mut self) {
        let place = self.place();
        let (ours, theirs) = (&self.new, &self.old);
        ours.audit();
        same!(
            (
                ours.len(),
                ours.is_empty(),
                ours.is_active(),
                ours.pending_queries(),
                stat_fields!(ours.stats())
            ),
            (
                theirs.len(),
                theirs.is_empty(),
                theirs.is_active(),
                theirs.pending_queries(),
                stat_fields!(theirs.stats())
            ),
            place,
            "counts"
        );
        let (truncated, floor) = inspect::damage(theirs);
        same!(&ours.truncated, truncated, place, "damage markers");
        same!(ours.truncated_floor, floor, place, "damage floor");
        let mut slots: BTreeMap<u64, u64> = BTreeMap::new();
        for key in &KEYS {
            let account = inspect::account(theirs, key);
            same!(
                account_view(ours, key),
                account,
                place,
                format!("account {}", key[0])
            );
            let Some(account) = account else {
                continue;
            };
            if account.base.is_none() && account.versions.is_empty() {
                hit(&mut self.hits, "empty_account");
            }
            match account.anchor {
                Some(anchor) if anchor.carried => hit(&mut self.hits, "carried_anchor"),
                Some(_) => hit(&mut self.hits, "exact_anchor"),
                None => {}
            }
            for (bank, version) in account.versions {
                if *slots.entry(bank).or_insert(version.slot) != version.slot {
                    hit(&mut self.hits, "mixed_slots");
                }
            }
        }
        let stats = theirs.stats();
        for (count, name) in [
            (stats.duplicate_seq, "duplicate_seq"),
            (stats.reordered, "reordered"),
            (stats.stale_writes, "stale_write"),
            (stats.overflows, "overflow"),
            (truncated.len() as u64, "damage_marker"),
        ] {
            if count != 0 {
                hit(&mut self.hits, name);
            }
        }
    }

    fn compare_resolved(&mut self) {
        let place = self.place();
        let (tree, reference_tree) = &self.trees[self.at];
        let mut targets: Vec<u64> = reference_tree.banks().map(|(id, _)| id).collect();
        // Compacted, removed and never seen ones.
        targets.extend(self.seen.keys().rev().step_by(5).take(4));
        targets.push(self.last_id + 1);
        for key in &KEYS {
            for bank in &targets {
                // Without the owner condition, which the reference lacks.
                let only_at_target = *key == super::SYSVAR_RECENT_BLOCKHASHES;
                let ours = self.new.resolve_path(tree, key, *bank, only_at_target);
                let theirs = self.old.resolve(reference_tree, key, *bank);
                same!(
                    (ours.version.map(version_view), ours.trusted),
                    (theirs.version.map(inspect::version), theirs.trusted),
                    place,
                    format!("account {} in bank {bank}", key[0])
                );
                if theirs.trusted {
                    hit(&mut self.hits, "trusted");
                    if self.random {
                        hit(&mut self.hits, "trusted_at_random");
                    }
                }
            }
        }
    }

    // ---------------------------------------------------------- operations

    /// Gives a record to both; returns what the reference made of it.
    fn apply(&mut self, record: &FeedRecord<'_>) -> String {
        let root = self.tree().root();
        let (tree, reference_tree) = &mut self.trees[self.at];
        let ours = format!("{:?}", self.new.apply(tree, record, Some(K)));
        let theirs = format!("{:?}", self.old.apply(reference_tree, record, Some(K)));
        same!(ours, theirs, self.place(), "applied");
        self.note_root(root);
        self.compare();
        theirs
    }

    fn note_root(&mut self, before: Option<u64>) {
        let after = self.tree().root();
        if after != before {
            hit(&mut self.hits, "root_moved");
        }
        if after < before {
            hit(&mut self.hits, "root_regressed");
        }
    }

    fn event(&mut self, event: &BankEvent) {
        self.operation = format!("{event:?}");
        self.apply(&FeedRecord::BankEvent(*event));
    }

    /// The tree alone sees the event.
    fn event_on_tree_only(&mut self, event: &BankEvent) {
        self.operation = format!("tree only {event:?}");
        hit(&mut self.hits, "tree_only");
        let root = self.tree().root();
        let (tree, reference_tree) = &mut self.trees[self.at];
        let ours = tree.on_event(event);
        let theirs = reference_tree.on_event(event);
        same!(
            format!("{ours:?}"),
            format!("{theirs:?}"),
            self.place(),
            "update"
        );
        if let reference_tree::TreeUpdate::Rooted(advance) = theirs {
            self.advance = Some(RootAdvance {
                path: advance.path,
                connected: advance.connected,
            });
        }
        self.note_root(root);
        self.compare();
    }

    fn created_event(&mut self, bank: BankRef, parent: BankRef) -> BankEvent {
        let ns = self.tick();
        self.name(bank);
        self.name_if_new(parent);
        event(BankEventKind::Created, bank, parent, ns)
    }

    fn name_if_new(&mut self, bank: BankRef) {
        if !self.seen.contains_key(&bank.1) {
            self.name(bank);
        }
    }

    fn lifecycle_event(&mut self, kind: BankEventKind, bank: BankRef) -> BankEvent {
        let ns = self.tick();
        self.name_if_new(bank);
        event(kind, bank, (0, 0), ns)
    }

    fn create(&mut self, bank: BankRef, parent: BankRef) {
        let event = self.created_event(bank, parent);
        self.event(&event);
    }

    fn lifecycle(&mut self, kind: BankEventKind, bank: BankRef) {
        let event = self.lifecycle_event(kind, bank);
        self.event(&event);
    }

    fn root(&mut self, bank: BankRef) {
        self.lifecycle(BankEventKind::Rooted, bank);
    }

    fn freeze(&mut self, bank: BankRef) {
        self.lifecycle(BankEventKind::Frozen, bank);
    }

    fn discard(&mut self, bank: BankRef) {
        self.lifecycle(BankEventKind::Discarded, bank);
    }

    fn commit_at(
        &mut self,
        bank: BankRef,
        seq: u64,
        accts: &[Acct],
        truncated: bool,
        with_body: bool,
    ) {
        self.name(bank);
        let ns = self.tick();
        self.operation = format!(
            "commit {bank:?} seq {seq} truncated {truncated} body {with_body} {:?}",
            accts
                .iter()
                .map(|acct| (acct.key[0], acct.flags, acct.lamports))
                .collect::<Vec<_>>()
        );
        if truncated
            && matches!(
                self.tree().state_at(bank.1, bank.0),
                reference_tree::BankState::Root | reference_tree::BankState::Compacted
            )
        {
            hit(&mut self.hits, "late_damage");
        }
        let mut buf = vec![0u8; 4096];
        let fixed = TxCommit {
            prefix: prefix(bank, seq, ns),
            tx_flags: if truncated { TX_WRITES_TRUNCATED } else { 0 },
            ..TxCommit::ZERO
        };
        let mut encoder = TxCommitEncoder::new(&mut buf, &fixed).unwrap();
        if with_body {
            encoder.body(&TxBody::ZERO, |_| Ok(())).unwrap();
        }
        for acct in accts {
            encoder.write(&acct.fixed(), &acct.data).unwrap();
        }
        let len = encoder.finish().unwrap();
        let view = TxCommitView::parse(&buf[..len], Framing::Exact).unwrap();
        self.apply(&FeedRecord::TxCommit(view));
    }

    /// Complete writes of `keys`; returns their `commit_seq`.
    fn commit(&mut self, bank: BankRef, keys: &[Pubkey]) -> u64 {
        self.seq += 1;
        let seq = self.seq;
        let accts: Vec<Acct> = keys.iter().map(|key| full(*key, seq)).collect();
        self.commit_at(bank, seq, &accts, false, true);
        seq
    }

    /// `WRITES_TRUNCATED` without a listed write.
    fn truncate(&mut self, bank: BankRef) {
        self.seq += 1;
        self.commit_at(bank, self.seq, &[], true, true);
    }

    fn store(&mut self, bank: BankRef, seq: u64, acct: &Acct) {
        self.name(bank);
        let ns = self.tick();
        self.operation = format!("store {bank:?} seq {seq} {}", acct.key[0]);
        let mut buf = vec![0u8; 1024];
        let prefix = prefix(bank, seq, ns);
        let len = encode_account_write(&mut buf, &prefix, &acct.fixed(), &acct.data).unwrap();
        let record = AccountWriteRecord::parse(&buf[..len], Framing::Exact).unwrap();
        self.apply(&FeedRecord::AccountWrite(record));
    }

    fn begin(&mut self, bank: Option<BankRef>, keys: &[Pubkey]) -> Option<u64> {
        self.last_query += 1;
        let id = self.last_query;
        self.operation = format!("begin query {id} {bank:?} of {}", keys.len());
        let ours = self.new.begin_query(id, bank, keys);
        let theirs = self.old.begin_query(id, bank, keys);
        same!(
            format!("{ours:?}"),
            format!("{theirs:?}"),
            self.place(),
            "begun"
        );
        self.compare();
        theirs.ok()?;
        self.pending.push((id, bank, keys.to_vec()));
        Some(id)
    }

    fn abort(&mut self, id: u64) {
        self.operation = format!("abort query {id}");
        self.pending.retain(|(pending, _, _)| *pending != id);
        self.new.abort_query(id);
        self.old.abort_query(id);
        self.compare();
    }

    fn reply(&mut self, id: u64, bank: BankRef, flags: u8, accts: &[Acct]) -> String {
        self.seq += 1;
        let ns = self.tick();
        self.name(bank);
        self.operation = format!("reply {id} {bank:?} flags {flags} of {}", accts.len());
        let mut buf = vec![0u8; 4096];
        let fixed = QueryReply {
            prefix: prefix(bank, self.seq, ns),
            query_id: id,
            reply_flags: flags,
            ..QueryReply::ZERO
        };
        let mut encoder = QueryReplyEncoder::new(&mut buf, &fixed).unwrap();
        for acct in accts {
            encoder.account(&acct.fixed(), &acct.data).unwrap();
        }
        let len = encoder.finish().unwrap();
        let view = QueryReplyView::parse(&buf[..len], Framing::Exact).unwrap();
        let outcome = self.apply(&FeedRecord::QueryReply(view));
        for (text, name) in [
            ("Complete", "query_complete"),
            ("Rejected", "query_rejected"),
            ("BankGone", "query_bank_gone"),
            ("Pending", "query_pending"),
        ] {
            if outcome.contains(text) {
                hit(&mut self.hits, name);
            }
        }
        if !outcome.contains("Pending") {
            self.pending.retain(|(pending, _, _)| *pending != id);
        }
        outcome
    }

    /// A query with its complete, exact answer.
    fn read(&mut self, bank: BankRef, keys: &[Pubkey]) {
        let id = self.begin(Some(bank), keys).unwrap();
        let accts: Vec<Acct> = keys.iter().map(|key| full(*key, self.seq)).collect();
        let outcome = self.reply(id, bank, REPLY_FROZEN, &accts);
        assert!(outcome.contains("Complete"), "{}: {outcome}", self.place());
    }

    /// A `GetBanks` query with its complete answer, in one record or two.
    fn sync(&mut self, root: BankRef, banks: &[Listed], split: bool) -> String {
        let ns = self.tick();
        self.last_banks_query += 1;
        let id = self.last_banks_query;
        self.operation = format!("banks query {id} root {root:?} {banks:?}");
        let (tree, reference_tree) = &mut self.trees[self.at];
        let ours = tree.begin_banks_query(id, ns);
        let theirs = reference_tree.begin_banks_query(id, ns);
        same!(ours, theirs, self.place(), "begun");
        self.tick();
        self.name_if_new(root);
        for (slot, bank, ..) in banks {
            self.name_if_new((*slot, *bank));
        }
        let parent = (root.0.saturating_sub(1), root.1.saturating_sub(1));
        let mut listed = vec![(root.0, root.1, parent.0, parent.1, true)];
        listed.extend_from_slice(banks);
        let at = if split { listed.len() / 2 } else { 0 };
        if at != 0 {
            let bytes = banks_reply(id, root, REPLY_MORE, &listed[..at]);
            let view = BanksReplyView::parse(&bytes, Framing::Exact).unwrap();
            self.apply(&FeedRecord::BanksReply(view));
        }
        let bytes = banks_reply(id, root, 0, &listed[at..]);
        let view = BanksReplyView::parse(&bytes, Framing::Exact).unwrap();
        let outcome = self.apply(&FeedRecord::BanksReply(view));
        for (text, name) in [
            ("Complete(Some", "banks_rooted"),
            ("Complete(None", "banks_merged"),
            ("Rejected", "banks_rejected"),
        ] {
            if outcome.contains(text) {
                hit(&mut self.hits, name);
            }
        }
        outcome
    }

    fn subscribe(&mut self) {
        self.last_sub += 1;
        let version = self.last_sub;
        self.operation = format!("subscribe {version}");
        // No owner programs: then no write of the feed is a baseline, and
        // the path rule is the reference's whole rule.
        self.new.on_subscribe_sent(version, &[]);
        self.old.on_subscribe_sent(version);
        self.pending.clear();
        self.compare();
    }

    fn activate(&mut self, sub_version: u64) {
        let ns = self.tick();
        self.operation = format!("activation {sub_version}");
        let record = SubscriptionActive {
            prefix: prefix((0, 0), 0, ns),
            sub_version,
        };
        self.apply(&FeedRecord::SubscriptionActive(record));
        if sub_version == self.last_sub {
            self.pending.clear();
        }
    }

    fn lose(&mut self, ring: u32, cause: LossCauseCode, ns: u64) {
        self.operation = format!("loss ring {ring} {cause:?} at {ns}");
        self.apply(&FeedRecord::Loss(Loss::synthesised(ns, ring, cause, 1)));
        if self.old.pending_queries() == 0 {
            self.pending.clear();
        }
    }

    fn lose_accounts(&mut self) {
        let ns = self.tick();
        self.lose(RING_STANDALONE_STORES, LossCauseCode::RingFullOrGap, ns);
    }

    fn purge(&mut self) {
        self.operation = "direct purge".to_owned();
        hit(&mut self.hits, "direct_purge");
        let (tree, reference_tree) = &self.trees[self.at];
        self.new.purge(tree);
        self.old.purge(reference_tree);
        self.compare();
    }

    fn fold(&mut self, path: &[(u64, u64)], connected: bool) {
        self.operation = format!("direct on_root {path:?} connected {connected}");
        hit(&mut self.hits, "direct_on_root");
        let (tree, reference_tree) = &self.trees[self.at];
        self.new.on_root(
            tree,
            &RootAdvance {
                path: path.to_vec(),
                connected,
            },
        );
        self.old.on_root(
            reference_tree,
            &reference_tree::RootAdvance {
                path: path.to_vec(),
                connected,
            },
        );
        self.compare();
    }

    /// From here on the mirror is used with the other tree.
    fn switch(&mut self, at: usize) {
        self.operation = format!("switch to tree {at}");
        hit(&mut self.hits, "tree_switched");
        self.at = at;
        self.compare();
    }

    /// Root [`ROOT`] from a complete reply, and an active subscription.
    fn settle(&mut self) {
        let outcome = self.sync(ROOT, &[], false);
        assert!(outcome.contains("Complete"), "{outcome}");
        self.subscribe();
        self.activate(self.last_sub);
    }

    // ------------------------------------------- checks on the reference

    #[track_caller]
    fn expect_trust(&self, key: Pubkey, bank: u64, trusted: bool) {
        let resolved = self.old.resolve(self.tree(), &key, bank);
        assert_eq!(resolved.trusted, trusted, "{}", self.place());
    }

    #[track_caller]
    fn expect_state(&self, bank: u64, state: reference_tree::BankState) {
        assert_eq!(self.tree().state(bank), state, "{}", self.place());
    }

    #[track_caller]
    fn expect_held(&self, accounts: usize) {
        assert_eq!(self.old.len(), accounts, "{}", self.place());
    }

    /// The slot of the version of `key` held for `bank`.
    fn held_slot(&self, key: Pubkey, bank: u64) -> Option<u64> {
        inspect::account(&self.old, &key)?
            .versions
            .into_iter()
            .find_map(|(id, version)| (id == bank).then_some(version.slot))
    }
}

// ------------------------------------------------------------------- scripts

struct Script {
    name: &'static str,
    limits: VersionLimits,
    max_banks: usize,
    run: fn(&mut Driver),
}

fn limits(max_accounts: usize, max_versions_per_account: usize) -> VersionLimits {
    VersionLimits {
        max_accounts,
        max_versions_per_account,
        max_pending_queries: 3,
    }
}

fn scripts() -> Vec<Script> {
    let script = |name, limits, max_banks, run| Script {
        name,
        limits,
        max_banks,
        run,
    };
    vec![
        script("anchors", limits(64, 64), 64, anchors),
        script("regression", limits(64, 64), 64, regression),
        script("mixed_slots", limits(64, 64), 64, mixed_slots),
        script("no_versions", limits(3, 0), 64, no_versions),
        script("few", limits(2, 2), 16, few),
        script("nothing", limits(0, 2), 1, nothing),
        script("eviction", limits(64, 64), 4, eviction),
        script("direct", limits(64, 64), 64, direct),
        script("late_parent", limits(64, 64), 64, late_parent),
    ]
}

/// An exact read in the middle of a path, late damage above one anchor and
/// below another, and a loss before and after the first carry.
fn anchors(d: &mut Driver) {
    d.settle();
    d.read(ROOT, &[A, B, C]);
    d.create((101, 11), ROOT);
    d.create((101, 12), ROOT);
    d.create((102, 13), (101, 11));
    d.create((103, 14), (102, 13));
    d.commit((101, 11), &[A]);
    d.commit((101, 12), &[B]);
    d.commit((102, 13), &[A]);
    let seq = d.commit((103, 14), &[B, C]);
    d.commit_at((103, 14), seq - 1, &[full(B, 1)], false, true);
    d.commit_at((103, 14), seq, &[full(B, 2)], false, true);
    d.freeze((102, 13));
    d.read((102, 13), &[A]);
    d.root((103, 14));
    for key in [A, B, C] {
        d.expect_trust(key, 14, true);
    }
    d.commit((101, 12), &[B]);
    assert_eq!(d.old.stats().stale_writes, 1);

    d.truncate((101, 11));
    d.expect_trust(A, 14, true);
    d.expect_trust(B, 14, false);
    d.read((103, 14), &[C]);
    d.lose_accounts();
    d.expect_trust(A, 14, false);
    d.expect_trust(C, 14, true);
    // The loss is older than the first carry, so the carry survives it...
    d.create((104, 15), (103, 14));
    d.root((104, 15));
    d.expect_trust(C, 15, true);
    // ...but not the next one.
    d.lose_accounts();
    d.expect_trust(C, 15, false);

    let id = d.begin(None, &[B]).unwrap();
    d.reply(id, (104, 15), REPLY_LIVE, &[full(B, 9)]);
    d.read((104, 15), &[C]);
    d.expect_trust(C, 15, true);
    let ns = d.tick();
    d.lose(RING_EVENTS, LossCauseCode::EventsContention, ns);
    d.sync((104, 15), &[], false);
    d.expect_trust(C, 15, false);
    d.read((104, 15), &[A, C]);
    d.expect_trust(C, 15, true);
    d.subscribe();
    d.activate(d.last_sub);
    d.expect_trust(C, 15, false);
    d.read((104, 15), &[A, C]);
}

/// A root reported for a removed bank takes the root to a lower id: anchors
/// of a lower bank than an earlier damage are then newer than it.
fn regression(d: &mut Driver) {
    use reference_tree::BankState;
    d.settle();
    d.create((101, 20), ROOT);
    d.discard((105, 15));
    d.read(ROOT, &[A]);
    d.commit((103, 25), &[B]);
    d.root((101, 20));
    d.expect_trust(A, 20, true);
    d.truncate((101, 20));
    d.expect_trust(A, 20, false);
    d.read((101, 20), &[A]);
    d.truncate((101, 20));
    d.expect_trust(A, 20, true);
    d.expect_held(2);

    d.root((105, 15));
    assert_eq!(d.tree().root(), Some(15));
    d.expect_state(20, BankState::Compacted);
    d.expect_held(1);
    d.sync((105, 15), &[], false);
    d.read((105, 15), &[A]);
    d.expect_trust(A, 15, true);
    d.commit((111, 18), &[C]);
    d.expect_held(2);
    d.truncate((101, 20));
    d.expect_trust(A, 15, false);
    d.read((105, 15), &[A]);
    d.truncate((105, 15));
    d.expect_trust(A, 15, true);
    d.create((106, 30), (105, 15));
    d.root((106, 30));
    d.expect_trust(A, 30, true);
}

/// Banks known from writes only, named with several slots.
fn mixed_slots(d: &mut Driver) {
    d.settle();
    d.commit((103, 30), &[A]);
    d.commit((104, 30), &[B]);
    d.commit((103, 31), &[C]);
    // A later write and a query reply each change the slot of a version.
    d.commit((105, 30), &[A]);
    assert_eq!(d.held_slot(A, 30), Some(105));
    d.read((104, 30), &[B]);
    d.read((106, 30), &[B]);
    assert_eq!(d.held_slot(B, 30), Some(106));
    d.create((103, 12), ROOT);
    d.root((103, 12));
    d.expect_held(2);
    d.create((105, 13), (103, 12));
    d.root((105, 13));
    d.expect_held(1);
    // Tracked from here on: its own slot decides, not the version's.
    d.freeze((107, 30));
    d.commit((101, 30), &[A]);
    d.create((106, 14), (105, 13));
    d.root((106, 14));
    assert_eq!(d.held_slot(A, 30), Some(101));
    d.expect_held(2);
    d.discard((107, 30));
    d.expect_held(0);
}

/// Accounts that can hold no version stay, empty, until the next purge.
fn no_versions(d: &mut Driver) {
    d.settle();
    d.create((101, 11), ROOT);
    d.commit((101, 11), &[A, B]);
    d.expect_held(2);
    d.discard((120, 40));
    d.expect_held(0);
    d.read(ROOT, &[A]);
    d.create((101, 12), ROOT);
    d.read((101, 12), &[B]);
    let id = d.begin(Some((101, 12)), &[C]).unwrap();
    d.reply(
        id,
        (101, 12),
        REPLY_FROZEN,
        &[flagged(C, ACCT_DATA_TRUNCATED, 9)],
    );
    d.expect_held(3);
    d.commit(ROOT, &[D]);
    d.expect_held(3);
    d.root((101, 12));
    d.expect_held(1);
}

fn few(d: &mut Driver) {
    d.settle();
    d.read(ROOT, &[A, B]);
    for id in 11..=13 {
        d.create((90 + id, id), ROOT);
    }
    d.commit((101, 11), &[C]);
    for id in 11..=13 {
        d.commit((90 + id, id), &[A]);
    }
    assert_eq!(d.old.stats().overflows, 2);
    d.expect_trust(B, 12, true);
    d.expect_trust(B, 11, false);
    d.root((101, 11));
    d.expect_held(2);
}

fn nothing(d: &mut Driver) {
    d.settle();
    d.create((101, 11), ROOT);
    assert!(!d.tree().is_trusted());
    d.commit((101, 11), &[A]);
    d.read(ROOT, &[A]);
    d.root((101, 11));
    d.expect_held(0);
}

/// A removal forces out the tombstone of its own first bank: a later child
/// of that bank then stays, and so do the bank's versions.
fn eviction(d: &mut Driver) {
    use reference_tree::BankState;
    d.settle();
    d.create((101, 11), ROOT);
    d.create((102, 12), (101, 11));
    d.create((103, 14), (101, 11));
    d.commit((101, 11), &[A]);
    d.commit((102, 12), &[B]);
    d.commit((103, 14), &[C]);
    for id in 20..23 {
        d.discard((100 + id, id));
    }
    assert!(d.tree().is_trusted());
    d.discard((101, 11));
    d.expect_state(11, BankState::Unknown);
    d.expect_state(12, BankState::Removed);
    d.expect_state(14, BankState::Live);
    d.expect_held(2);
    assert_eq!(d.held_slot(A, 11), Some(101));
    assert!(!d.tree().is_trusted());
}

/// Trees driven past the mirror, delayed, repeated and empty advances, and
/// a second tree.
fn direct(d: &mut Driver) {
    d.settle();
    d.create((101, 11), ROOT);
    d.commit((101, 11), &[A]);
    d.commit((102, 30), &[B]);
    let event = d.lifecycle_event(BankEventKind::Discarded, (101, 11));
    d.event_on_tree_only(&event);
    d.expect_held(2);
    d.purge();
    d.expect_held(1);

    d.read(ROOT, &[A]);
    d.create((101, 12), ROOT);
    d.create((103, 13), (101, 12));
    d.commit((101, 12), &[C]);
    d.commit((103, 13), &[A]);
    for bank in [(101, 12), (103, 13)] {
        let event = d.lifecycle_event(BankEventKind::Rooted, bank);
        d.event_on_tree_only(&event);
    }
    d.expect_held(3);
    let now = d.clock;
    let path = [(12, now), (13, now)];
    d.fold(&path, true);
    d.expect_held(2);
    d.expect_trust(A, 13, true);
    d.fold(&path, true);
    d.fold(&[], true);
    d.expect_trust(A, 13, true);
    d.fold(&[], false);
    d.expect_trust(A, 13, false);

    // A tree without a root: only its tombstones are gone.
    d.switch(1);
    d.commit((110, 40), &[D]);
    d.purge();
    d.expect_held(3);
    let event = d.lifecycle_event(BankEventKind::Discarded, (110, 40));
    d.event_on_tree_only(&event);
    d.purge();
    d.expect_held(2);
    let event = d.lifecycle_event(BankEventKind::Rooted, (200, 60));
    d.event_on_tree_only(&event);
    d.commit((201, 70), &[E]);
    d.switch(0);
    d.commit((105, 71), &[F]);
    d.expect_held(4);
    d.switch(1);
    d.purge();
    d.expect_held(3);
    d.switch(0);
}

/// A bank whose parent turns out to be gone stays until the next removal.
/// Then banks that only a `GetBanks` reply removes or roots.
fn late_parent(d: &mut Driver) {
    use reference_tree::BankState;
    d.settle();
    d.discard((101, 11));
    d.freeze((102, 12));
    d.commit((102, 12), &[A]);
    d.create((102, 12), (101, 11));
    d.expect_state(12, BankState::Frozen);
    d.expect_held(1);
    d.discard((120, 40));
    d.expect_state(12, BankState::Removed);
    d.expect_held(0);

    d.create((103, 50), ROOT);
    d.create((104, 51), (103, 50));
    d.create((103, 53), ROOT);
    d.commit((103, 50), &[A]);
    d.commit((104, 51), &[B]);
    d.commit((103, 53), &[C]);
    d.sync(ROOT, &[(103, 52, 100, 10, false)], true);
    for id in [50, 51, 53] {
        d.expect_state(id, BankState::Removed);
    }
    d.expect_held(0);
    d.create((104, 54), (103, 52));
    d.create((105, 55), (104, 54));
    d.create((104, 57), (103, 52));
    d.commit((104, 54), &[A]);
    d.commit((104, 57), &[B]);
    d.sync((105, 55), &[(106, 58, 105, 55, false)], true);
    assert_eq!(d.tree().root(), Some(55));
    d.expect_state(54, BankState::Compacted);
    d.expect_state(57, BankState::Removed);
    d.expect_held(1);
}

// -------------------------------------------------------------- random steps

#[derive(Clone, Copy)]
struct Profile {
    name: &'static str,
    /// Steps of 100 that lose something or contradict the tree.
    disruption: u64,
    /// Writes of 100 that are incomplete.
    flaws: u64,
    /// Whether the trees are also driven past the mirror.
    direct: bool,
}

const PROFILES: [Profile; 3] = [
    Profile {
        name: "steady",
        disruption: 1,
        flaws: 2,
        direct: false,
    },
    Profile {
        name: "lossy",
        disruption: 12,
        flaws: 15,
        direct: false,
    },
    Profile {
        name: "direct",
        disruption: 6,
        flaws: 8,
        direct: true,
    },
];

impl Driver {
    fn tracked(&self) -> Vec<BankRef> {
        self.tree()
            .banks()
            .map(|(id, bank)| (bank.slot, id))
            .collect()
    }

    fn root_ref(&self) -> Option<BankRef> {
        Some((self.tree().root_slot()?, self.tree().root()?))
    }

    fn fresh_id(&mut self) -> u64 {
        self.last_id + 1 + self.rng.below(3)
    }

    fn any_seen(&mut self) -> BankRef {
        let seen: Vec<BankRef> = self.seen.iter().map(|(id, slot)| (*slot, *id)).collect();
        // Mostly recent ones.
        let skip = if self.rng.chance(70) {
            seen.len().saturating_sub(12)
        } else {
            0
        };
        self.rng.pick(&seen[skip..]).unwrap_or(ROOT)
    }

    fn above_root(&mut self) -> u64 {
        self.root_ref().map_or(ROOT.0, |root| root.0) + 1 + self.rng.below(6)
    }

    fn random_step(&mut self, profile: Profile) {
        self.step += 1;
        if !self.tree().is_trusted() && self.rng.chance(30) {
            return self.random_sync();
        }
        if !self.old.is_active() && self.rng.chance(50) {
            self.subscribe();
            return self.activate(self.last_sub);
        }
        if self.tracked().len() > 12 {
            return self.random_root(profile);
        }
        if self.rng.chance(profile.disruption) {
            return self.random_disruption(profile);
        }
        if profile.direct && self.rng.chance(12) {
            return self.random_direct();
        }
        match self.rng.below(100) {
            0..22 => self.random_create(profile),
            22..28 => {
                let bank = if self.rng.chance(80) {
                    let tracked = self.tracked();
                    self.rng.pick(&tracked).unwrap_or(ROOT)
                } else {
                    (self.above_root(), self.fresh_id())
                };
                self.freeze(bank);
            }
            28..36 => self.random_root(profile),
            36..42 => {
                let tracked = self.tracked();
                let root = self.root_ref();
                let bank = match self.rng.pick(&tracked) {
                    Some(bank) if Some(bank) != root && self.rng.chance(75) => bank,
                    _ => (self.above_root(), self.fresh_id()),
                };
                let kind = if self.rng.chance(50) {
                    BankEventKind::Dead
                } else {
                    BankEventKind::Discarded
                };
                self.lifecycle(kind, bank);
            }
            42..78 => self.random_write(profile),
            78..95 => self.random_query(),
            _ => {
                if let Some((id, bank, keys)) = self.pending.first().cloned() {
                    self.random_reply(id, bank, &keys);
                }
            }
        }
    }

    fn random_create(&mut self, profile: Profile) {
        let tracked = self.tracked();
        let recent = &tracked[tracked.len().saturating_sub(3)..];
        let odd = self.rng.chance(4 + profile.disruption);
        let parent = if odd && self.rng.chance(50) {
            self.any_seen()
        } else if odd {
            (self.above_root(), self.fresh_id())
        } else if self.rng.chance(75) {
            self.rng.pick(recent).unwrap_or(ROOT)
        } else {
            self.rng.pick(&tracked).unwrap_or(ROOT)
        };
        // A bank first known without its `created` event, if there is one.
        let loose: Vec<BankRef> = self
            .tree()
            .banks()
            .filter(|(id, bank)| !bank.ancestry_known && *id > parent.1 && bank.slot > parent.0)
            .map(|(id, bank)| (bank.slot, id))
            .collect();
        let bank = match self.rng.pick(&loose) {
            Some(bank) if self.rng.chance(40) => bank,
            _ => {
                let id = self.fresh_id().max(parent.1 + 1);
                (parent.0 + 1 + self.rng.below(2), id)
            }
        };
        self.create(bank, parent);
    }

    fn random_root(&mut self, profile: Profile) {
        let root = self.root_ref();
        if self.rng.chance(profile.disruption) {
            let wanted = self.rng.chance(60);
            // A removed bank with a lower id and a higher slot.
            let lower = self.seen.iter().rev().find_map(|(id, slot)| {
                let root = root?;
                (*id < root.1
                    && *slot > root.0
                    && self.tree().state(*id) == reference_tree::BankState::Removed)
                    .then_some((*slot, *id))
            });
            let bank = match lower {
                Some(bank) if wanted => bank,
                _ if self.rng.chance(50) => self.any_seen(),
                _ => (self.above_root(), self.fresh_id()),
            };
            return self.root(bank);
        }
        let candidates: Vec<BankRef> = self
            .tracked()
            .into_iter()
            .filter(|bank| Some(*bank) != root)
            .collect();
        let Some(mut bank) = self.rng.pick(&candidates) else {
            return;
        };
        // Towards the root, so that the path is mostly short.
        while self.rng.chance(75) {
            let parent = self.tree().get(bank.1).and_then(|info| info.parent);
            let Some(parent) = parent.filter(|parent| Some(*parent) != root.map(|root| root.1))
            else {
                break;
            };
            let Some(info) = self.tree().get(parent) else {
                break;
            };
            bank = (info.slot, parent);
        }
        self.root(bank);
    }

    fn random_key(&mut self) -> Pubkey {
        self.rng.pick(&KEYS).unwrap()
    }

    fn random_acct(&mut self, seq: u64, flaws: u64) -> Acct {
        let key = self.random_key();
        if self.rng.chance(flaws) {
            match self.rng.below(2) {
                0 => flagged(key, ACCT_DATA_TRUNCATED, 9),
                _ => flagged(key, ACCT_DATA_OMITTED, 4),
            }
        } else if self.rng.chance(8) {
            flagged(key, ACCT_CLOSED, 0)
        } else {
            full(key, seq)
        }
    }

    fn random_write(&mut self, profile: Profile) {
        let tracked = self.tracked();
        let mut bank = match self.rng.below(100) {
            0..70 => self.rng.pick(&tracked).unwrap_or(ROOT),
            70..84 => self.any_seen(),
            _ => (self.above_root(), self.fresh_id()),
        };
        if !tracked.contains(&bank) && self.rng.chance(40)
            || self.rng.chance(profile.disruption / 3)
        {
            // The same id with another slot.
            bank.0 = self.above_root();
        }
        self.seq += 1;
        let seq = if self.rng.chance(85) {
            self.seq
        } else {
            self.seq.saturating_sub(self.rng.below(8)).max(1)
        };
        if self.rng.chance(12) {
            let acct = self.random_acct(seq, profile.flaws);
            return self.store(bank, seq, &acct);
        }
        let count = self.rng.below(5);
        let accts: Vec<Acct> = (0..count)
            .map(|_| self.random_acct(seq, profile.flaws))
            .collect();
        let truncated = self.rng.chance(profile.flaws);
        let with_body = !self.rng.chance(profile.flaws);
        self.commit_at(bank, seq, &accts, truncated, with_body);
    }

    fn random_query(&mut self) {
        let tracked = self.tracked();
        let bank = match self.rng.below(100) {
            0..30 => None,
            30..60 => self.root_ref(),
            60..88 => self.rng.pick(&tracked),
            88..94 => Some((self.above_root(), self.fresh_id())),
            _ => Some(self.any_seen()),
        };
        let keys: Vec<Pubkey> = (0..=self.rng.below(4)).map(|_| self.random_key()).collect();
        if let Some(id) = self.begin(bank, &keys)
            && self.rng.chance(80)
        {
            self.random_reply(id, bank, &keys);
        }
    }

    fn random_reply(&mut self, id: u64, bank: Option<BankRef>, keys: &[Pubkey]) {
        let Some(bank) = bank.or_else(|| self.root_ref()) else {
            return self.abort(id);
        };
        let seq = self.seq;
        let mut accts: Vec<Acct> = keys
            .iter()
            .map(|key| match self.rng.below(20) {
                0 => flagged(*key, ACCT_DATA_TRUNCATED, 9),
                1 => flagged(*key, ACCT_MISSING, 0),
                _ => full(*key, seq),
            })
            .collect();
        match self.rng.below(100) {
            0..4 => {
                self.reply(id, bank, REPLY_LIVE, &accts);
            }
            4..7 => {
                self.reply(id, bank, REPLY_ABORTED, &[]);
            }
            7..9 => {
                self.reply(id, bank, REPLY_BANK_NOT_FOUND, &[]);
            }
            9..12 => {
                accts.push(full(OWNER, seq));
                self.reply(id, bank, REPLY_FROZEN, &accts);
            }
            12..14 => self.abort(id),
            14..40 if accts.len() > 1 => {
                let rest = accts.split_off(accts.len() / 2);
                self.reply(id, bank, REPLY_FROZEN | REPLY_MORE, &accts);
                if self.rng.chance(20) {
                    // The root moves between the two records.
                    self.random_root(PROFILES[0]);
                }
                if !self.rng.chance(10) {
                    self.reply(id, bank, REPLY_FROZEN, &rest);
                } else {
                    self.reply(id, bank, REPLY_FROZEN, &rest[1..]);
                }
            }
            _ => {
                self.reply(id, bank, REPLY_FROZEN, &accts);
            }
        }
    }

    /// A reply made of what the tree tracks: sometimes with a newer root,
    /// without some banks and with a new one.
    fn random_sync(&mut self) {
        let mut root = self.root_ref().unwrap_or(ROOT);
        if self.rng.chance(35) {
            let below: Vec<BankRef> = self
                .tracked()
                .into_iter()
                .filter(|bank| self.tree().is_ancestor(root.1, bank.1))
                .collect();
            root = self.rng.pick(&below).unwrap_or(root);
        }
        let mut listed: Vec<Listed> = Vec::new();
        for (id, bank) in self
            .tree()
            .banks()
            .map(|(id, bank)| (id, *bank))
            .collect::<Vec<_>>()
        {
            let descends = self.tree().is_ancestor(root.1, id);
            let loose = bank.parent.is_none() && id > root.1 && bank.slot > root.0;
            if id == root.1 || !(descends || loose) || self.rng.chance(12) {
                continue;
            }
            let (parent_slot, parent) = match (bank.parent_slot, bank.parent) {
                (Some(slot), Some(parent)) => (slot, parent),
                _ => root,
            };
            listed.push((bank.slot, id, parent_slot, parent, bank.frozen));
        }
        if self.rng.chance(30) {
            let id = self.fresh_id();
            listed.push((root.0 + 1, id, root.0, root.1, false));
        }
        let split = self.rng.chance(30);
        self.sync(root, &listed, split);
    }

    fn random_disruption(&mut self, profile: Profile) {
        let ns = self.tick();
        match self.rng.below(100) {
            0..22 => self.lose_accounts(),
            22..30 => self.lose(POOL, LossCauseCode::Overrun, ns),
            30..36 => self.lose(RING_NONE, LossCauseCode::NoRing, ns),
            36..46 => self.lose(RING_EVENTS, LossCauseCode::RingFullOrGap, ns),
            46..50 => self.lose(RING_STATUS, LossCauseCode::RingFullOrGap, ns),
            50..54 => self.lose(RING_INJECT_RESULTS, LossCauseCode::RingFullOrGap, ns),
            54..60 => self.lose(K, LossCauseCode::RingFullOrGap, ns),
            60..70 => self.lose(RING_EVENTS, LossCauseCode::EventsContention, ns),
            70..80 => {
                self.subscribe();
                if self.rng.chance(50) {
                    self.activate(self.last_sub.saturating_sub(1));
                }
                self.activate(self.last_sub);
            }
            80..84 => {
                let mut event = event(BankEventKind::Frozen, self.any_seen(), (0, 0), ns);
                event.event = 9;
                self.event(&event);
            }
            84..88 => {
                let bank = self.root_ref().unwrap_or(ROOT);
                self.lifecycle(BankEventKind::Dead, bank);
            }
            88..92 => {
                // A known bank named with another parent, then another slot.
                let (bank, parent) = (self.any_seen(), self.any_seen());
                self.create(bank, parent);
                self.root((bank.0 + 1, bank.1));
            }
            92..94 if profile.direct => {
                // A loss without a time distrusts every later bank.
                self.lose(POOL, LossCauseCode::Overrun, 0);
            }
            _ => self.random_sync(),
        }
    }

    fn random_direct(&mut self) {
        match self.rng.below(100) {
            0..20 => self.purge(),
            20..35 => {
                if let Some(advance) = self.advance.clone() {
                    self.fold(&advance.path, advance.connected);
                }
            }
            35..45 => {
                // A path that no tree reported, repeated banks included.
                let now = self.clock;
                let path: Vec<(u64, u64)> = (0..self.rng.below(4))
                    .map(|_| {
                        let ns = if self.rng.chance(70) { now } else { 1 };
                        (self.any_seen().1, ns)
                    })
                    .collect();
                let connected = self.rng.chance(80);
                self.fold(&path, connected);
            }
            45..55 => self.switch(1 - self.at),
            _ => {
                let tracked = self.tracked();
                let bank = if self.rng.chance(70) {
                    self.rng.pick(&tracked).unwrap_or(ROOT)
                } else {
                    self.any_seen()
                };
                let event = match self.rng.below(4) {
                    0 => {
                        let id = self.fresh_id();
                        self.created_event((bank.0 + 1, id), bank)
                    }
                    1 => self.lifecycle_event(BankEventKind::Discarded, bank),
                    _ => self.lifecycle_event(BankEventKind::Rooted, bank),
                };
                self.event_on_tree_only(&event);
            }
        }
    }
}

// --------------------------------------------------------------------- tests

/// What the scripts and the random steps together must have met.
const REQUIRED: [&str; 28] = [
    "banks_merged",
    "banks_rooted",
    "carried_anchor",
    "damage_marker",
    "direct_on_root",
    "direct_purge",
    "duplicate_seq",
    "empty_account",
    "exact_anchor",
    "late_damage",
    "mixed_slots",
    "overflow",
    "query_bank_gone",
    "query_complete",
    "query_pending",
    "query_rejected",
    "random_steps",
    "reordered",
    "root_moved",
    "root_regressed",
    "scripts",
    "stale_write",
    "tree_distrusted",
    "tree_only",
    "tree_switched",
    "trusted",
    "trusted_at_random",
    "banks_rejected",
];

fn run_all(seeds: core::ops::Range<u64>, steps: usize) {
    let mut total = Hits::new();
    for script in scripts() {
        for profile in PROFILES {
            for seed in seeds.clone() {
                let run = format!("{} / {} / seed {seed}", script.name, profile.name);
                let mut driver = Driver::new(run, seed, script.limits, script.max_banks);
                (script.run)(&mut driver);
                hit(&mut driver.hits, "scripts");
                driver.random = true;
                for _ in 0..steps {
                    driver.random_step(profile);
                    hit(&mut driver.hits, "random_steps");
                }
                for (name, count) in driver.hits {
                    *total.entry(name).or_default() += count;
                }
            }
        }
    }
    println!("differential hits: {total:?}");
    for name in REQUIRED {
        assert!(total.contains_key(name), "never met: {name}");
    }
}

/// Each script alone: its own checks hold on the reference.
#[test]
fn every_script_reaches_its_situation() {
    for script in scripts() {
        let run = format!("{} alone", script.name);
        let mut driver = Driver::new(run, 1, script.limits, script.max_banks);
        (script.run)(&mut driver);
    }
}

#[test]
fn the_mirror_and_the_tree_match_the_reference() {
    run_all(0..6, 120);
}

/// The same with other seeds and longer runs; `MEV_DIFF_SEEDS` sets how
/// many seeds.
#[test]
#[ignore = "long"]
fn the_mirror_and_the_tree_match_the_reference_at_length() {
    let seeds = std::env::var("MEV_DIFF_SEEDS")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(200u64);
    run_all(1_000..1_000 + seeds, 600);
}

/// More damaged banks than the marker set holds: the floor rises, and the
/// markers go once the root passes their slots.
#[test]
fn the_damage_floor_matches_the_reference() {
    let mut d = Driver::new("floor".to_owned(), 1, limits(64, 64), 64);
    d.settle();
    d.read(ROOT, &[A]);
    d.create((101, 11), ROOT);
    d.create((102, 6_000), (101, 11));
    d.quiet = true;
    for id in 1_000..1_000 + super::MAX_TRUNCATED_BANKS as u64 + 20 {
        // Two slots in turn, so that the markers go in two steps.
        d.truncate((200 + id % 2, id));
    }
    d.quiet = false;
    d.compare();
    let (markers, floor) = inspect::damage(&d.old);
    assert_eq!(markers.len(), super::MAX_TRUNCATED_BANKS);
    assert_eq!(floor, Some(1_019));
    d.expect_trust(A, 11, false);
    d.expect_trust(A, 10, true);
    d.create((200, 6_001), (102, 6_000));
    d.root((200, 6_001));
    assert!(
        inspect::damage(&d.old).0.is_empty(),
        "lower ids than the root"
    );

    // The same slots with ids above the root.
    d.quiet = true;
    for id in 7_000..7_100 {
        d.truncate((210 + id % 2, id));
    }
    d.quiet = false;
    d.create((210, 6_500), (200, 6_001));
    d.root((210, 6_500));
    assert_eq!(inspect::damage(&d.old).0.len(), 50);
    d.create((211, 6_600), (210, 6_500));
    d.root((211, 6_600));
    assert!(inspect::damage(&d.old).0.is_empty());
}
