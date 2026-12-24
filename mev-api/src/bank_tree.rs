//! `BankTree`: fork ancestry from `BANK_EVENT` and `BANKS_REPLY` (design 5.3,
//! 5.6, 5.7).
//!
//! Everything is keyed by `bank_id`, never by slot: two banks can exist for
//! one slot. A child's id is always above its parent's (both come from one
//! counter), which is what bounds every walk here and what lets ids below
//! the root be classified without keeping them.
//!
//! # How a module drives it
//!
//! - every `BANK_EVENT`: [`BankTree::on_event`];
//! - a `LOSS` on ring 0 or 3: [`BankTree::on_loss`], then a `GetBanks` query
//!   announced with [`BankTree::begin_banks_query`] *before* the host call
//!   (and withdrawn with [`BankTree::abort_banks_query`] if the host refuses
//!   it), and every `BANKS_REPLY` to [`BankTree::on_banks_reply`];
//! - a `LOSS` on the reply ring: [`BankTree::abort_banks_query`].
//!
//! [`crate::account_versions::AccountVersions::apply`] does all of this.
//!
//! # What is kept
//!
//! The root and every bank that may descend from it. When the root advances,
//! its ancestors move to a bounded set of *compacted* ids and every bank
//! that does not descend from it is removed: one with a lower id, and one
//! other than the root at or below the root's slot whatever its id (a
//! same-slot sibling, a late fork, a bank whose `discarded` event was
//! lost), with its descendants. Removed banks (dead, discarded, pruned)
//! stay in a bounded set of tombstones so that a late record cannot bring
//! one back; [`BankTree::state_at`] classifies an untracked bank by its
//! slot as well, so a late record of a bank at or below the root's slot is
//! stale even without a tombstone. A bank whose parent is not known (it
//! existed before the attach, or its `created` event was lost) is kept as
//! long as its id and slot are above the root's; its ancestry simply ends
//! there.
//!
//! # Evidence of ancestry (design 18.2)
//!
//! A bank's place in the tree is known ([`BankTree::ancestry_known`]) only
//! from its `created` event or from a complete `BANKS_REPLY` that lists it
//! or names it as root. A bank seen only in a `frozen` or `rooted` event (or
//! in a status record or a write) is tracked for diagnostics but stays
//! unknown for trust until one of those arrives.
//!
//! The tree starts *untrusted* and waits for the reply to the runner's
//! startup `GetBanks` ([`STARTUP_QUERY_ID`]). It is *trusted* after a
//! complete `BANKS_REPLY` to that query until an event is lost or
//! contradicts it or a bound is hit, and again after a complete `BANKS_REPLY`
//! to a query issued after that point.
//!
//! # Cost
//!
//! An event costs what it changes, not what is tracked (design 31.4): the
//! banks on the path to a new root, the banks that go and their children. A
//! complete `BANKS_REPLY` costs that and the banks it lists, whatever was
//! created since its query.

mod tracked;

#[cfg(all(test, not(loom)))]
mod cost_tests;

use {
    crate::wire::{BankEntry, BankEvent, BankEventKind, BanksReplyView},
    core::{
        ops::Bound,
        sync::atomic::{AtomicU64, Ordering},
    },
    std::collections::{BTreeMap, BTreeSet},
    tracked::Tracked,
};

/// Default bound on tracked banks, and on each of the two id sets.
pub const DEFAULT_MAX_BANKS: usize = 4096;

/// Query id of the `GetBanks` that the runner sends after the attach. A new
/// [`BankTree`] waits for its reply, and [`BankTree::begin_banks_query`]
/// refuses it.
pub const STARTUP_QUERY_ID: u64 = 0;

/// One tracked bank.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bank {
    pub slot: u64,
    /// The parent's bank id; `None` if it is not known.
    pub parent: Option<u64>,
    /// The parent's slot, from the same evidence as `parent`. Kept so that
    /// a parent that is never seen can still be classified by id *and*
    /// slot ([`BankTree::state_at`]) when the root moves.
    pub parent_slot: Option<u64>,
    /// `publish_ns` of the `created` event; 0 if the bank was learned any
    /// other way, which means "creation time unknown".
    pub created_ns: u64,
    pub frozen: bool,
    /// Whether the bank's place in the tree is known from evidence: its
    /// `created` event, or a complete `BANKS_REPLY` that listed it or named
    /// it as root (design 18.2). A bank known only from a `frozen` or
    /// `rooted` event, a status or a write is in the tree for diagnostics
    /// but is unknown for trust. Independent of `created_ns`.
    pub ancestry_known: bool,
}

/// What the tree knows about a bank id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BankState {
    Live,
    Frozen,
    /// The current root.
    Root,
    /// An ancestor of the root.
    Compacted,
    /// Dead, discarded or pruned.
    Removed,
    /// Not known and below the root: an old ancestor or an old fork.
    Stale,
    /// Not known and above the root (or there is no root yet).
    Unknown,
}

/// The root moved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootAdvance {
    /// `(bank_id, created_ns)` of the banks from the old root (exclusive) to
    /// the new root (inclusive), oldest first.
    pub path: Vec<(u64, u64)>,
    /// Whether `path` starts at a child of the old root. If not, banks
    /// between the two roots are unknown.
    pub connected: bool,
}

/// Result of [`BankTree::on_event`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TreeUpdate {
    Unchanged,
    Changed,
    /// These banks are gone for good: the one the event names and every
    /// tracked bank that descends from it, by ascending id after the first.
    Removed(Vec<u64>),
    Rooted(RootAdvance),
}

/// Result of [`BankTree::on_banks_reply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BanksOutcome {
    /// Not the reply to the pending query; nothing changed.
    Unknown,
    /// More records follow.
    Pending,
    /// Aborted, `BANK_NOT_FOUND`, too large, incoherent in itself or in
    /// conflict with tracked banks; the query is over and no bank changed.
    Rejected,
    /// The tree was rebuilt. It is trusted again unless a bound was hit or
    /// the reply's root contradicts a removal (see [`BankTree::is_trusted`]).
    /// Banks may have been removed.
    Complete(Option<RootAdvance>),
}

struct PendingBanks {
    query_id: u64,
    issued_ns: u64,
    /// `(root_slot, root_bank_id)` of the first record.
    root: Option<(u64, u64)>,
    entries: Vec<BankEntry>,
}

/// A state of one [`BankTree`]: which tree, and how many operations have
/// moved its root or taken banks from it. See [`BankTree::gone_since`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TreeStamp {
    tree: u64,
    changes: u64,
}

/// Fork ancestry. See the [module docs](self).
pub struct BankTree {
    banks: Tracked,
    /// The root's id; the root is always tracked in `banks`, which holds
    /// its slot.
    root: Option<u64>,
    compacted: BTreeSet<u64>,
    /// Tombstones: bank id to slot.
    removed: BTreeMap<u64, u64>,
    /// Tracked banks that [`BankTree::prune`] has to judge: every one that
    /// may have lost its place since it last ran.
    suspects: BTreeSet<u64>,
    stamp: TreeStamp,
    /// The banks that the operation counted last in `stamp` took away.
    gone: Vec<u64>,
    /// Whether the current operation is counted in `stamp` already.
    counted: bool,
    trusted: bool,
    pending: Option<PendingBanks>,
    last_query_id: Option<u64>,
    max_banks: usize,
}

impl Default for BankTree {
    fn default() -> Self {
        Self::with_max_banks(DEFAULT_MAX_BANKS)
    }
}

impl BankTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// A tree that tracks at most `max_banks` banks and as many ids in each
    /// of its two id sets.
    pub fn with_max_banks(max_banks: usize) -> Self {
        static TREES: AtomicU64 = AtomicU64::new(0);
        Self {
            banks: Tracked::default(),
            root: None,
            compacted: BTreeSet::new(),
            removed: BTreeMap::new(),
            suspects: BTreeSet::new(),
            stamp: TreeStamp {
                tree: TREES.fetch_add(1, Ordering::Relaxed),
                changes: 0,
            },
            gone: Vec::new(),
            counted: false,
            trusted: false,
            pending: Some(PendingBanks {
                query_id: STARTUP_QUERY_ID,
                // Not timed on the module's clock: any bank created later is
                // kept, only unknown-time ones from before the reply can go.
                issued_ns: 0,
                root: None,
                entries: Vec::new(),
            }),
            last_query_id: Some(STARTUP_QUERY_ID),
            max_banks: max_banks.max(1),
        }
    }

    /// Whether no event is known to be missing.
    pub fn is_trusted(&self) -> bool {
        self.trusted
    }

    pub fn root(&self) -> Option<u64> {
        self.root
    }

    /// Tracked banks, the root included.
    pub fn len(&self) -> usize {
        self.banks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.banks.is_empty()
    }

    pub fn get(&self, bank_id: u64) -> Option<&Bank> {
        self.banks.get(bank_id)
    }

    /// Tracked banks by ascending id.
    pub fn banks(&self) -> impl Iterator<Item = (u64, &Bank)> {
        self.banks.iter()
    }

    pub fn state(&self, bank_id: u64) -> BankState {
        if self.root == Some(bank_id) {
            BankState::Root
        } else if let Some(bank) = self.banks.get(bank_id) {
            if bank.frozen {
                BankState::Frozen
            } else {
                BankState::Live
            }
        } else if self.compacted.contains(&bank_id) {
            BankState::Compacted
        } else if self.removed.contains_key(&bank_id) {
            BankState::Removed
        } else if self.root.is_some_and(|root| bank_id < root) {
            BankState::Stale
        } else {
            BankState::Unknown
        }
    }

    /// The root's slot: the slot of the root's tracked entry.
    pub fn root_slot(&self) -> Option<u64> {
        self.root
            .and_then(|root| self.banks.get(root))
            .map(|bank| bank.slot)
    }

    /// The current state, to be given to [`BankTree::gone_since`] later.
    pub(crate) fn stamp(&self) -> TreeStamp {
        self.stamp
    }

    /// The ids of the banks that were tombstoned or compacted since `seen`,
    /// if this tree still knows them all: `seen` is of this tree and at most
    /// one operation (one event, or one complete `BANKS_REPLY`) changed it
    /// since. `None`: look at [`BankTree::gone_above_root`] instead.
    ///
    /// An id is listed although its tombstone may have been forced out by
    /// the same operation, which makes the bank unknown again: judge each
    /// with [`BankTree::state_at`]. Not listed are banks that this tree did
    /// not track and the root left behind by id or slot.
    pub(crate) fn gone_since(&self, seen: TreeStamp) -> Option<&[u64]> {
        if seen == self.stamp {
            return Some(&[]);
        }
        let one_later = TreeStamp {
            changes: seen.changes.wrapping_add(1),
            ..seen
        };
        (one_later == self.stamp).then_some(self.gone.as_slice())
    }

    /// Every remembered tombstone and compacted id above the root's id (all
    /// of them without a root). At most two sets of `max_banks` ids. With
    /// the banks whose id or slot is not above the root's these are all that
    /// [`BankTree::state_at`] takes for gone. Compacted ids are above the
    /// root only after a root was reported for a removed bank of a lower id.
    pub(crate) fn gone_above_root(&self) -> impl Iterator<Item = u64> {
        let above = match self.root {
            Some(root) => (Bound::Excluded(root), Bound::Unbounded),
            None => (Bound::Unbounded, Bound::Unbounded),
        };
        self.removed
            .range(above)
            .map(|(id, _)| *id)
            .chain(self.compacted.range(above).copied())
    }

    /// [`BankTree::state`] for a bank whose slot is known too (from the
    /// record that names it). An untracked bank with an id above the root's
    /// but a slot at or below the root's slot is not the root and not one
    /// of its ancestors (those have lower ids), and nothing at that slot
    /// can descend from the root: it is [`BankState::Removed`], whatever
    /// event about it was lost.
    pub fn state_at(&self, bank_id: u64, slot: u64) -> BankState {
        let state = self.state(bank_id);
        let behind = self.root.is_some_and(|root| bank_id > root)
            && self.root_slot().is_some_and(|root_slot| slot <= root_slot);
        if state == BankState::Unknown && behind {
            BankState::Removed
        } else {
            state
        }
    }

    /// Whether `bank_id` is tracked with evidence of its place in the tree
    /// ([`Bank::ancestry_known`]).
    pub fn ancestry_known(&self, bank_id: u64) -> bool {
        self.banks
            .get(bank_id)
            .is_some_and(|bank| bank.ancestry_known)
    }

    /// Whether `ancestor` is `bank_id` or one of its known ancestors among
    /// the tracked banks.
    pub fn is_ancestor(&self, ancestor: u64, bank_id: u64) -> bool {
        let mut at = bank_id;
        for _ in 0..=self.banks.len() {
            if at == ancestor {
                return self.banks.contains(at);
            }
            match self.banks.get(at).and_then(|bank| bank.parent) {
                Some(parent) if Some(at) != self.root => at = parent,
                _ => return false,
            }
        }
        false
    }

    /// Applies one `BANK_EVENT`.
    pub fn on_event(&mut self, event: &BankEvent) -> TreeUpdate {
        self.counted = false;
        let (id, slot) = (event.prefix.bank_id, event.prefix.slot);
        match event.kind() {
            Some(BankEventKind::Created) => self.created(
                id,
                slot,
                event.parent_slot,
                event.parent_bank_id,
                event.prefix.publish_ns,
            ),
            Some(BankEventKind::Frozen) => self.frozen(id, slot),
            Some(BankEventKind::Rooted) => self.advance_root(id, slot),
            Some(BankEventKind::Dead | BankEventKind::Discarded) => self.remove(id, slot),
            None => {
                // An event this version cannot interpret is a missing event.
                self.distrust();
                TreeUpdate::Unchanged
            }
        }
    }

    /// Events were lost (a `LOSS` on ring 0 or 3). A pending banks query may
    /// predate the loss and is dropped.
    pub fn on_loss(&mut self) {
        self.distrust();
    }

    /// The tree is wrong or incomplete from here on. Only a banks query
    /// issued after this point can restore it.
    fn distrust(&mut self) {
        self.trusted = false;
        self.pending = None;
    }

    /// Announces a `GetBanks` query, replacing a pending one. Call it before
    /// the host call, with the host's `now_ns`, and withdraw it if the host
    /// refuses the query. `query_id` must be above every id announced
    /// before, so that a late reply to an old query cannot pass for this
    /// one; otherwise nothing changes and `false` is returned.
    pub fn begin_banks_query(&mut self, query_id: u64, now_ns: u64) -> bool {
        if self.last_query_id.is_some_and(|last| query_id <= last) {
            return false;
        }
        self.last_query_id = Some(query_id);
        self.pending = Some(PendingBanks {
            query_id,
            issued_ns: now_ns,
            root: None,
            entries: Vec::new(),
        });
        true
    }

    /// Forgets the pending banks query: the host refused it, or a reply
    /// record may have been lost.
    pub fn abort_banks_query(&mut self) {
        self.pending = None;
    }

    /// Applies one `BANKS_REPLY` record. Only a complete, unaborted reply to
    /// the pending query changes anything.
    pub fn on_banks_reply(&mut self, reply: &BanksReplyView<'_>) -> BanksOutcome {
        self.counted = false;
        let fixed = &reply.fixed;
        let max_banks = self.max_banks;
        let Some(pending) = self
            .pending
            .as_mut()
            .filter(|pending| pending.query_id == fixed.query_id)
        else {
            return BanksOutcome::Unknown;
        };
        let root = (fixed.root_slot, fixed.root_bank_id);
        let total = pending.entries.len().saturating_add(usize::from(fixed.num));
        if fixed.aborted()
            || fixed.bank_not_found()
            || total > max_banks
            || *pending.root.get_or_insert(root) != root
        {
            self.pending = None;
            return BanksOutcome::Rejected;
        }
        pending.entries.extend(reply.banks());
        if fixed.more() {
            return BanksOutcome::Pending;
        }
        let Some(done) = self.pending.take() else {
            return BanksOutcome::Unknown;
        };
        self.merge(done, root)
    }

    /// Whether a complete reply is consistent in itself and with what is
    /// tracked. Bank forks holds its root and the root's descendants, so
    /// every other entry has an older parent and an id above the root's.
    fn coherent(
        &self,
        entries: &[BankEntry],
        slots: &BTreeMap<u64, u64>,
        root: (u64, u64),
    ) -> bool {
        let (root_slot, root_id) = root;
        let slot_matches = |id: u64, slot: u64| self.banks.get(id).is_none_or(|b| b.slot == slot);
        // A reply never takes the root back: its root is the current one,
        // or a newer one by id and by slot. A reply whose root events have
        // overtaken is obsolete; the later events stand.
        let not_obsolete = match (self.root, self.root_slot()) {
            (Some(current), Some(current_slot)) => {
                root_id == current || (root_id > current && root_slot > current_slot)
            }
            _ => true,
        };
        not_obsolete
            && slots.len() == entries.len()
            && slot_matches(root_id, root_slot)
            && entries.iter().all(|entry| {
                let id = entry.bank_id;
                if !slot_matches(id, entry.slot) {
                    return false;
                }
                if id == root_id {
                    return entry.slot == root_slot;
                }
                let parent = entry.parent_bank_id;
                let known_parent = self.banks.get(id).and_then(|bank| bank.parent);
                // Every other bank descends from the root: a higher id and
                // a higher slot.
                id > root_id
                    && entry.slot > root_slot
                    && parent < id
                    && entry.parent_slot < entry.slot
                    && slots
                        .get(&parent)
                        .is_none_or(|slot| *slot == entry.parent_slot)
                    && (Some(id) == self.root || known_parent.is_none_or(|known| known == parent))
            })
    }

    /// Merges a complete reply. Events published after the validator read
    /// its bank forks may already have been applied, so the reply adds what
    /// is missing (banks, and the parents of banks first seen without their
    /// `created` event) and removes only banks that existed when the query
    /// was issued and are neither listed nor ancestors of the reply's root.
    fn merge(&mut self, mut done: PendingBanks, root: (u64, u64)) -> BanksOutcome {
        let (root_slot, root_id) = root;
        done.entries.sort_unstable_by_key(|entry| entry.bank_id);
        let slots: BTreeMap<u64, u64> = done
            .entries
            .iter()
            .map(|entry| (entry.bank_id, entry.slot))
            .collect();
        if !self.coherent(&done.entries, &slots, root) {
            self.distrust();
            return BanksOutcome::Rejected;
        }
        self.trusted = true;
        for entry in &done.entries {
            let id = entry.bank_id;
            let valid = entry.parent_bank_id < id && entry.parent_slot < entry.slot;
            let parent = valid.then_some(entry.parent_bank_id);
            let parent_slot = valid.then_some(entry.parent_slot);
            match self.state(id) {
                BankState::Unknown => {
                    let bank = Bank {
                        slot: entry.slot,
                        parent,
                        parent_slot,
                        created_ns: 0,
                        frozen: entry.frozen(),
                        ancestry_known: true,
                    };
                    self.insert(id, bank);
                    // The parent it names may be gone.
                    self.suspects.insert(id);
                }
                BankState::Live | BankState::Frozen => {
                    self.banks.update(id, |bank| {
                        if bank.parent.is_none() {
                            bank.parent = parent;
                            bank.parent_slot = parent_slot;
                        }
                        bank.frozen |= entry.frozen();
                        bank.ancestry_known = true;
                    });
                    self.suspects.insert(id);
                }
                // The root, below it, or removed by a later event.
                _ => {}
            }
        }
        // Bank forks does not list the ancestors of its root.
        let mut ancestors = BTreeSet::new();
        let mut at = root_id;
        for _ in 0..=self.banks.len() {
            if Some(at) == self.root || !ancestors.insert(at) {
                break;
            }
            match self.banks.get(at).and_then(|bank| bank.parent) {
                Some(parent) => at = parent,
                None => break,
            }
        }
        // Each bank this looks at is listed, on the way to the root, or goes.
        let mut gone: Vec<(u64, u64)> = self
            .banks
            .created_by(done.issued_ns)
            .filter(|(id, _)| {
                Some(*id) != self.root && !slots.contains_key(id) && !ancestors.contains(id)
            })
            .map(|(id, bank)| (id, bank.slot))
            .collect();
        // By id, not by creation: the order of the tombstones decides which
        // of them the bound forces out.
        gone.sort_unstable();
        for (id, slot) in gone {
            self.untrack(id);
            self.tombstone(id, slot);
        }
        let outcome = match self.advance_root(root_id, root_slot) {
            TreeUpdate::Rooted(advance) => Some(advance),
            _ => {
                self.prune();
                None
            }
        };
        // The reply names its root: that is evidence of the root's place.
        if self.root == Some(root_id) {
            self.banks
                .update(root_id, |bank| bank.ancestry_known = true);
        }
        BanksOutcome::Complete(outcome)
    }

    fn insert(&mut self, id: u64, bank: Bank) -> bool {
        if self.banks.len() >= self.max_banks {
            self.distrust();
            return false;
        }
        self.banks.insert(id, bank);
        true
    }

    /// Whether a tracked bank cannot descend from the root: one below the
    /// root by id, one other than the root at or below the root's slot
    /// (whatever its id: a sibling or a late fork), or one whose parent is
    /// known not to be tracked.
    fn displaced(&self, id: u64, bank: &Bank) -> bool {
        if Some(id) == self.root {
            return false;
        }
        let below = self.root.is_some_and(|root| id < root)
            || self
                .root_slot()
                .is_some_and(|root_slot| bank.slot <= root_slot);
        // An untracked parent is classified by id and, where the child's
        // evidence gave it, by slot: a parent never seen whose slot the root
        // has passed proves the child an orphan. A parent with no slot
        // evidence stays unknown (and untrusted).
        let orphaned = bank.parent.is_some_and(|parent| {
            !self.banks.contains(parent)
                && BankState::Unknown
                    != match bank.parent_slot {
                        Some(parent_slot) => self.state_at(parent, parent_slot),
                        None => self.state(parent),
                    }
        });
        below || orphaned
    }

    /// Removes every tracked bank that is [`BankTree::displaced`]. Returns
    /// what was removed.
    ///
    /// Only suspects are judged. A bank that kept its place in one run can
    /// lose it only if
    ///
    /// - its parent is untracked, tombstoned or compacted: every place that
    ///   does one of these calls [`BankTree::untrack`], which suspects the
    ///   children;
    /// - the root moves: [`Tracked::find_behind`];
    /// - its parent becomes known or is named with another slot: the two
    ///   places that do this suspect the bank.
    ///
    /// Forgetting a tombstone or a compacted id only gives places back.
    ///
    /// The lowest suspect is judged first and only its children, which have
    /// higher ids, join on the way. So a parent is decided before its
    /// children, whole subtrees go, and tombstones are made in the order of
    /// the ids. That order decides which of them the bound forces out, and
    /// a child judged after the tombstone of its parent was forced out
    /// stays.
    fn prune(&mut self) -> Vec<u64> {
        let mut gone = Vec::new();
        while let Some(id) = self.suspects.pop_first() {
            self.banks.visit();
            let Some(bank) = self.banks.get(id).copied() else {
                continue;
            };
            if self.displaced(id, &bank) {
                self.untrack(id);
                self.tombstone(id, bank.slot);
                gone.push(id);
            }
        }
        gone
    }

    /// Stops tracking `id`, if it is tracked, and suspects its children. For
    /// a bank about to be tombstoned or compacted.
    fn untrack(&mut self, id: u64) -> Option<Bank> {
        self.banks.find_children(id, &mut self.suspects);
        self.banks.remove(id)
    }

    /// Tombstones `id` and every tracked bank that descends from it.
    fn remove_subtree(&mut self, id: u64, slot: u64) -> TreeUpdate {
        let slot = self.untrack(id).map_or(slot, |bank| bank.slot);
        self.tombstone(id, slot);
        let mut gone = vec![id];
        gone.extend(self.prune());
        TreeUpdate::Removed(gone)
    }

    /// Counts the current operation in the stamp, once.
    fn count_change(&mut self) {
        if !self.counted {
            self.counted = true;
            self.stamp.changes = self.stamp.changes.wrapping_add(1);
            self.gone.clear();
        }
    }

    /// Remembers a removed bank. If the bound forces out a tombstone that
    /// could still come back (its id above the root's and its slot above
    /// the root's slot), the tree is untrusted. One at or below the root's
    /// slot cannot: [`BankTree::state_at`] classifies it without the
    /// tombstone.
    fn tombstone(&mut self, id: u64, slot: u64) {
        self.count_change();
        self.gone.push(id);
        self.removed.insert(id, slot);
        while self.removed.len() > self.max_banks {
            let Some((evicted, evicted_slot)) = self.removed.pop_first() else {
                break;
            };
            let above_root = self.root.is_none_or(|root| evicted > root);
            let after_root = self
                .root_slot()
                .is_none_or(|root_slot| evicted_slot > root_slot);
            if above_root && after_root {
                self.distrust();
            }
        }
    }

    fn created(
        &mut self,
        id: u64,
        slot: u64,
        parent_slot: u64,
        parent: u64,
        ns: u64,
    ) -> TreeUpdate {
        let valid = parent < id && parent_slot < slot;
        match self.state_at(id, slot) {
            BankState::Unknown => {}
            BankState::Live | BankState::Frozen => {
                // Known from a banks reply or a `frozen` event that overtook
                // this one: fill in what only this event carries.
                let Some(bank) = self.banks.get(id).copied() else {
                    return TreeUpdate::Unchanged;
                };
                if !valid || bank.slot != slot || bank.parent.is_some_and(|known| known != parent) {
                    self.distrust();
                    return TreeUpdate::Unchanged;
                }
                if bank.created_ns != 0 && bank.parent.is_some() && bank.ancestry_known {
                    return TreeUpdate::Unchanged;
                }
                let updated = self.banks.update(id, |bank| {
                    bank.parent = Some(parent);
                    bank.parent_slot = Some(parent_slot);
                    bank.ancestry_known = true;
                    if bank.created_ns == 0 {
                        bank.created_ns = ns;
                    }
                });
                // The parent may be gone already. The bank then goes with
                // the next removal or root, not now.
                if updated.is_some_and(|bank| self.displaced(id, &bank)) {
                    self.suspects.insert(id);
                }
                return TreeUpdate::Changed;
            }
            // Late: the bank is the root, below it (by id or by slot), or
            // already removed.
            _ => return TreeUpdate::Unchanged,
        }
        if !valid {
            self.distrust();
            return TreeUpdate::Unchanged;
        }
        match self.state_at(parent, parent_slot) {
            // A child of a removed bank or of a fork below the root does not
            // descend from the root, and neither do its own children.
            BankState::Removed | BankState::Compacted | BankState::Stale => {
                self.remove_subtree(id, slot)
            }
            _ => {
                let bank = Bank {
                    slot,
                    parent: Some(parent),
                    parent_slot: Some(parent_slot),
                    created_ns: ns,
                    frozen: false,
                    ancestry_known: true,
                };
                if self.insert(id, bank) {
                    TreeUpdate::Changed
                } else {
                    TreeUpdate::Unchanged
                }
            }
        }
    }

    fn frozen(&mut self, id: u64, slot: u64) -> TreeUpdate {
        match self.state_at(id, slot) {
            BankState::Live => {
                self.banks.update(id, |bank| bank.frozen = true);
                TreeUpdate::Changed
            }
            // Kept for diagnostics only: a `frozen` event is no evidence of
            // where the bank is in the tree.
            BankState::Unknown => {
                let bank = Bank {
                    slot,
                    parent: None,
                    parent_slot: None,
                    created_ns: 0,
                    frozen: true,
                    ancestry_known: false,
                };
                if self.insert(id, bank) {
                    TreeUpdate::Changed
                } else {
                    TreeUpdate::Unchanged
                }
            }
            _ => TreeUpdate::Unchanged,
        }
    }

    fn remove(&mut self, id: u64, slot: u64) -> TreeUpdate {
        match self.state_at(id, slot) {
            BankState::Live | BankState::Frozen | BankState::Unknown => {
                self.remove_subtree(id, slot)
            }
            BankState::Root => {
                self.distrust();
                TreeUpdate::Unchanged
            }
            _ => TreeUpdate::Unchanged,
        }
    }

    fn advance_root(&mut self, id: u64, slot: u64) -> TreeUpdate {
        // Classified against the current root, before anything moves.
        if let Some(bank) = self.banks.get(id)
            && bank.slot != slot
        {
            // A known bank named with another slot: the tree or the event is
            // wrong. The current root stays.
            self.distrust();
            return TreeUpdate::Unchanged;
        }
        let behind_root_slot = self.root.is_some_and(|root| id != root)
            && self.root_slot().is_some_and(|root_slot| slot <= root_slot);
        match self.state(id) {
            BankState::Root | BankState::Compacted | BankState::Stale => {
                return TreeUpdate::Unchanged;
            }
            // Never at or below the current root's slot, whatever the id and
            // whether or not a tombstone is still kept: a delayed or
            // inconsistent `rooted` event. The current root stays.
            _ if behind_root_slot => {
                self.distrust();
                return TreeUpdate::Unchanged;
            }
            BankState::Removed => {
                // The tree was wrong about this bank.
                self.distrust();
                self.removed.remove(&id);
            }
            _ => {}
        }
        self.count_change();
        // The root is always admitted; pruning below makes the room. A
        // root first known from this event has unknown ancestry.
        if !self.banks.contains(id) {
            let bank = Bank {
                slot,
                parent: None,
                parent_slot: None,
                created_ns: 0,
                frozen: true,
                ancestry_known: false,
            };
            self.banks.insert(id, bank);
        }

        let mut path = Vec::new();
        let mut connected = self.root.is_none();
        let mut at = id;
        for _ in 0..=self.banks.len() {
            if Some(at) == self.root {
                connected = true;
                break;
            }
            let Some(bank) = self.banks.update(at, |bank| bank.frozen = true) else {
                break;
            };
            path.push((at, bank.created_ns));
            match bank.parent {
                Some(parent) => at = parent,
                None => break,
            }
        }
        path.reverse();

        // Compact the ancestors.
        let ancestors = self
            .root
            .into_iter()
            .chain(path.iter().map(|(bank, _)| *bank))
            .filter(|bank| *bank != id);
        for bank in ancestors {
            self.untrack(bank);
            self.gone.push(bank);
            self.compacted.insert(bank);
        }
        while self.compacted.len() > self.max_banks {
            self.compacted.pop_first();
        }
        self.root = Some(id);

        self.banks.find_behind(id, slot, &mut self.suspects);
        self.prune();
        TreeUpdate::Rooted(RootAdvance { path, connected })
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
pub(crate) mod tests {
    use {
        super::*,
        crate::wire::{
            BANK_FROZEN, BanksReply, BanksReplyEncoder, FeedPrefix, Framing, Pad, REPLY_ABORTED,
            REPLY_BANK_NOT_FOUND, REPLY_MORE,
        },
    };

    pub(crate) fn event(
        kind: BankEventKind,
        (slot, id): (u64, u64),
        (parent_slot, parent): (u64, u64),
        ns: u64,
    ) -> BankEvent {
        BankEvent {
            prefix: FeedPrefix {
                publish_ns: ns,
                slot,
                bank_id: id,
                commit_seq: 0,
            },
            event: kind.to_wire(),
            _pad: Pad::ZERO,
            parent_slot,
            parent_bank_id: parent,
        }
    }

    pub(crate) fn created(bank: (u64, u64), parent: (u64, u64), ns: u64) -> BankEvent {
        event(BankEventKind::Created, bank, parent, ns)
    }

    pub(crate) fn lifecycle(kind: BankEventKind, bank: (u64, u64)) -> BankEvent {
        event(kind, bank, (0, 0), 0)
    }

    /// `(slot, id, parent_slot, parent_id, frozen)`.
    pub(crate) type Listed = (u64, u64, u64, u64, bool);

    pub(crate) fn banks_reply(
        query_id: u64,
        root: (u64, u64),
        flags: u8,
        banks: &[Listed],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        let fixed = BanksReply {
            query_id,
            root_slot: root.0,
            root_bank_id: root.1,
            reply_flags: flags,
            ..BanksReply::ZERO
        };
        let mut encoder = BanksReplyEncoder::new(&mut buf, &fixed).unwrap();
        for (slot, bank_id, parent_slot, parent_bank_id, frozen) in banks.iter().copied() {
            encoder
                .bank(&BankEntry {
                    slot,
                    bank_id,
                    parent_slot,
                    parent_bank_id,
                    bank_flags: if frozen { BANK_FROZEN } else { 0 },
                    _pad: Pad::ZERO,
                })
                .unwrap();
        }
        let len = encoder.finish().unwrap();
        buf.truncate(len);
        buf
    }

    fn reply(tree: &mut BankTree, bytes: &[u8]) -> BanksOutcome {
        tree.on_banks_reply(&BanksReplyView::parse(bytes, Framing::Exact).unwrap())
    }

    /// A trusted tree seeded with `root` via the runner's startup reply.
    pub(crate) fn seeded(max_banks: usize, root: (u64, u64)) -> BankTree {
        let mut tree = BankTree::with_max_banks(max_banks);
        let listed = [(root.0, root.1, 0, 0, true)];
        let bytes = banks_reply(STARTUP_QUERY_ID, root, 0, &listed);
        assert!(matches!(
            reply(&mut tree, &bytes),
            BanksOutcome::Complete(_)
        ));
        assert!(tree.is_trusted());
        tree
    }

    /// Root 10 with the forks 10 <- 11 <- 13 and 10 <- 12.
    fn forked() -> BankTree {
        let mut tree = seeded(DEFAULT_MAX_BANKS, (100, 10));
        tree.on_event(&created((101, 11), (100, 10), 1_000));
        tree.on_event(&created((102, 12), (100, 10), 1_100));
        tree.on_event(&created((103, 13), (101, 11), 1_200));
        tree
    }

    #[test]
    fn lifecycle_and_ancestry_by_bank_id() {
        let mut tree = forked();
        assert!(tree.is_trusted());
        assert_eq!(tree.root(), Some(10));
        assert_eq!(tree.state(10), BankState::Root);
        assert_eq!(tree.state(11), BankState::Live);
        assert_eq!(tree.get(13).unwrap().parent, Some(11));
        assert_eq!(tree.get(13).unwrap().created_ns, 1_200);
        assert!(tree.is_ancestor(10, 13));
        assert!(tree.is_ancestor(11, 13));
        assert!(tree.is_ancestor(13, 13));
        assert!(!tree.is_ancestor(12, 13));
        assert!(!tree.is_ancestor(13, 11));

        assert_eq!(
            tree.on_event(&lifecycle(BankEventKind::Frozen, (101, 11))),
            TreeUpdate::Changed
        );
        assert_eq!(tree.state(11), BankState::Frozen);
        // A repeated event changes nothing.
        assert_eq!(
            tree.on_event(&created((101, 11), (100, 10), 9_999)),
            TreeUpdate::Unchanged
        );
        assert_eq!(tree.get(11).unwrap().created_ns, 1_000);
        assert!(tree.is_trusted());
    }

    #[test]
    fn two_banks_of_one_slot_are_different_banks() {
        let mut tree = forked();
        // The leader bank of slot 104 is cleared and recreated.
        tree.on_event(&created((104, 14), (103, 13), 2_000));
        tree.on_event(&lifecycle(BankEventKind::Discarded, (104, 14)));
        tree.on_event(&created((104, 15), (103, 13), 2_100));
        assert_eq!(tree.state(14), BankState::Removed);
        assert_eq!(tree.state(15), BankState::Live);
        assert_eq!(tree.get(15).unwrap().slot, 104);
        assert!(tree.is_ancestor(13, 15));
        assert!(!tree.is_ancestor(14, 15));
        assert!(tree.is_trusted());
    }

    #[test]
    fn removed_banks_do_not_come_back() {
        let mut tree = forked();
        tree.on_event(&lifecycle(BankEventKind::Dead, (102, 12)));
        assert_eq!(tree.state(12), BankState::Removed);
        // Late events about it, and a child of it, are not admitted.
        assert_eq!(
            tree.on_event(&created((102, 12), (100, 10), 1_100)),
            TreeUpdate::Unchanged
        );
        tree.on_event(&lifecycle(BankEventKind::Frozen, (102, 12)));
        tree.on_event(&created((105, 16), (102, 12), 3_000));
        assert_eq!(tree.state(12), BankState::Removed);
        assert_eq!(tree.state(16), BankState::Removed);
        // A bank that is removed before it was ever seen stays removed.
        tree.on_event(&lifecycle(BankEventKind::Discarded, (106, 17)));
        tree.on_event(&created((106, 17), (103, 13), 3_100));
        assert_eq!(tree.state(17), BankState::Removed);
        assert!(tree.is_trusted());
    }

    #[test]
    fn removing_a_bank_removes_its_known_subtree() {
        let mut tree = forked();
        tree.on_event(&created((104, 14), (103, 13), 2_000));
        tree.on_event(&lifecycle(BankEventKind::Frozen, (103, 13)));
        assert_eq!(
            tree.on_event(&lifecycle(BankEventKind::Dead, (101, 11))),
            TreeUpdate::Removed(vec![11, 13, 14])
        );
        for id in [11, 13, 14] {
            assert_eq!(tree.state(id), BankState::Removed);
            assert!(!tree.is_ancestor(id, id));
        }
        assert_eq!(tree.state(12), BankState::Live);
        // Late events cannot restore any of them.
        assert_eq!(
            tree.on_event(&created((103, 13), (101, 11), 1_200)),
            TreeUpdate::Unchanged
        );
        tree.on_event(&lifecycle(BankEventKind::Frozen, (104, 14)));
        assert_eq!(tree.state(14), BankState::Removed);

        // A child that was known before its parent goes with the parent,
        // whether the parent is removed or turns out to hang off a removed
        // bank.
        tree.on_event(&created((106, 16), (105, 15), 3_000));
        assert_eq!(tree.state(16), BankState::Live);
        assert_eq!(
            tree.on_event(&lifecycle(BankEventKind::Discarded, (105, 15))),
            TreeUpdate::Removed(vec![15, 16])
        );
        tree.on_event(&created((108, 18), (107, 17), 3_100));
        assert_eq!(
            tree.on_event(&created((107, 17), (101, 11), 3_050)),
            TreeUpdate::Removed(vec![17, 18])
        );
        assert_eq!(tree.len(), 2);
        assert!(tree.is_trusted());
    }

    /// Same-slot siblings are kept apart by id: when the root takes a slot,
    /// every other bank of that slot or below goes, whatever its id, with
    /// its known descendants; late events about them change nothing; the
    /// root's lineage stays.
    #[test]
    fn the_root_slot_prunes_siblings_and_late_banks_by_id() {
        let mut tree = seeded(DEFAULT_MAX_BANKS, (100, 10));
        tree.on_event(&created((101, 11), (100, 10), 1_000));
        tree.on_event(&created((101, 12), (100, 10), 1_100)); // sibling
        tree.on_event(&created((102, 14), (101, 12), 1_200)); // its child
        tree.on_event(&lifecycle(BankEventKind::Frozen, (101, 13))); // parent unknown
        tree.on_event(&created((102, 15), (101, 11), 1_300)); // true lineage
        assert_eq!(tree.state(13), BankState::Frozen);

        assert!(matches!(
            tree.on_event(&lifecycle(BankEventKind::Rooted, (101, 11))),
            TreeUpdate::Rooted(_)
        ));
        assert_eq!(tree.root_slot(), Some(101));
        for id in [12, 13, 14] {
            assert_eq!(tree.state(id), BankState::Removed, "bank {id}");
        }
        assert_eq!(tree.state(15), BankState::Live);
        assert!(tree.is_ancestor(11, 15));
        // Never seen at all, above the root by id, at the root's slot.
        assert_eq!(tree.state(17), BankState::Unknown);
        assert_eq!(tree.state_at(17, 101), BankState::Removed);
        assert_eq!(tree.state_at(17, 102), BankState::Unknown);
        // Late events.
        assert_eq!(
            tree.on_event(&created((101, 17), (100, 10), 1_400)),
            TreeUpdate::Unchanged
        );
        assert!(matches!(
            tree.on_event(&created((103, 18), (101, 17), 1_500)),
            TreeUpdate::Removed(_)
        ));
        assert_eq!(
            tree.on_event(&lifecycle(BankEventKind::Frozen, (101, 19))),
            TreeUpdate::Unchanged
        );
        assert_eq!(
            tree.on_event(&lifecycle(BankEventKind::Discarded, (101, 20))),
            TreeUpdate::Unchanged
        );
        assert_eq!(tree.state(19), BankState::Unknown);
        assert_eq!(tree.len(), 2);
        assert!(tree.is_trusted());
    }

    /// A delayed or inconsistent `rooted` event is judged against the current
    /// root before anything moves: an unknown bank with a higher id at or
    /// below the root's slot (no tombstone kept), or a known bank named with
    /// another slot, never becomes root.
    #[test]
    fn a_rooted_event_at_or_below_the_root_slot_keeps_the_current_root() {
        let mut tree = forked(); // root 10 at slot 100; 11, 12, 13
        tree.on_event(&lifecycle(BankEventKind::Rooted, (101, 11)));
        assert_eq!((tree.root(), tree.root_slot()), (Some(11), Some(101)));
        for (slot, id) in [(101, 30), (100, 31), (95, 32)] {
            assert_eq!(
                tree.on_event(&lifecycle(BankEventKind::Rooted, (slot, id))),
                TreeUpdate::Unchanged,
                "({slot}, {id})"
            );
            assert_eq!((tree.root(), tree.root_slot()), (Some(11), Some(101)));
            assert!(!tree.is_trusted());
            assert!(!tree.banks().any(|(bank, _)| bank == id));
        }
        // A known bank with another slot.
        let mut tree = forked();
        assert_eq!(
            tree.on_event(&lifecycle(BankEventKind::Rooted, (109, 13))),
            TreeUpdate::Unchanged
        );
        assert_eq!((tree.root(), tree.root_slot()), (Some(10), Some(100)));
        assert_eq!(tree.state(13), BankState::Live);
        assert!(!tree.is_trusted());
        // A late `rooted` of a compacted ancestor is harmless.
        let mut tree = forked();
        tree.on_event(&lifecycle(BankEventKind::Rooted, (103, 13)));
        assert_eq!(
            tree.on_event(&lifecycle(BankEventKind::Rooted, (101, 11))),
            TreeUpdate::Unchanged
        );
        assert!(tree.is_trusted());
        assert_eq!(tree.root(), Some(13));
    }

    /// A banks reply whose root is older than the root the events have
    /// since reached is obsolete: refused, and the later events stand.
    #[test]
    fn an_obsolete_banks_reply_does_not_take_the_root_back() {
        let mut tree = forked();
        tree.on_loss();
        assert!(tree.begin_banks_query(1, 500));
        tree.on_event(&lifecycle(BankEventKind::Rooted, (101, 11)));
        tree.on_event(&created((104, 14), (103, 13), 2_000));
        let listed = [
            (100, 10, 99, 9, true),
            (101, 11, 100, 10, true),
            (103, 13, 101, 11, false),
        ];
        assert_eq!(
            reply(&mut tree, &banks_reply(1, (100, 10), 0, &listed)),
            BanksOutcome::Rejected
        );
        assert_eq!(tree.root(), Some(11));
        assert_eq!(tree.state(14), BankState::Live);
        assert!(!tree.is_trusted());
        // A reply at the current root or a newer one is taken.
        assert!(tree.begin_banks_query(2, 1_500));
        let listed = [(101, 11, 100, 10, true), (103, 13, 101, 11, true)];
        assert!(matches!(
            reply(&mut tree, &banks_reply(2, (101, 11), 0, &listed)),
            BanksOutcome::Complete(_)
        ));
        assert!(tree.is_trusted());
        assert_eq!(tree.state(14), BankState::Live, "newer than the query");
    }

    /// A child seen before the root moved names a parent that was never
    /// seen. Its `created` event gave the parent's id and slot: once the
    /// root passes that slot, the parent is provably gone and so is the
    /// child, though its own slot is above the root's. A parent with no
    /// slot evidence cannot be judged and the child stays (untrusted).
    #[test]
    fn a_child_of_a_parent_left_behind_by_slot_is_pruned() {
        let mut tree = seeded(DEFAULT_MAX_BANKS, (100, 10));
        tree.on_event(&created((101, 11), (100, 10), 1_000));
        tree.on_event(&created((102, 20), (101, 11), 1_100));
        // Parent 51 at slot 101 is never seen.
        tree.on_event(&created((103, 52), (101, 51), 1_200));
        // Parent 50 at slot 103 is never seen either, but is above the root.
        tree.on_event(&created((104, 53), (103, 50), 1_300));
        // A bank known only as frozen: no parent evidence at all.
        tree.on_event(&lifecycle(BankEventKind::Frozen, (104, 54)));
        assert_eq!(tree.state(52), BankState::Live);

        tree.on_event(&lifecycle(BankEventKind::Rooted, (102, 20)));
        assert_eq!(tree.state_at(51, 101), BankState::Removed);
        assert_eq!(tree.state(52), BankState::Removed);
        assert_eq!(tree.state(53), BankState::Live);
        assert_eq!(tree.state(54), BankState::Frozen);
        assert!(!tree.ancestry_known(54));
        assert!(tree.is_trusted());
    }

    /// Tombstones of banks the slot rule already classifies can be evicted
    /// without distrusting the tree; others cannot.
    #[test]
    fn evicting_a_tombstone_below_the_root_slot_is_harmless() {
        let mut tree = seeded(3, (100, 10));
        tree.on_event(&created((101, 11), (100, 10), 1_000));
        tree.on_event(&created((101, 12), (100, 10), 1_100));
        tree.on_event(&lifecycle(BankEventKind::Rooted, (101, 11)));
        assert_eq!(tree.state(12), BankState::Removed);
        // Two tombstones above the root's slot fill the set; a third one
        // evicts 12, which the slot rule still classifies.
        tree.on_event(&lifecycle(BankEventKind::Discarded, (102, 13)));
        tree.on_event(&lifecycle(BankEventKind::Discarded, (102, 14)));
        tree.on_event(&lifecycle(BankEventKind::Discarded, (102, 15)));
        assert!(tree.is_trusted());
        assert_eq!(tree.state_at(12, 101), BankState::Removed);
        // Evicting 13 (slot 102) loses a bank that could come back.
        tree.on_event(&lifecycle(BankEventKind::Discarded, (102, 16)));
        assert!(!tree.is_trusted());
    }

    /// Ancestry evidence (design 18.2) is separate from the lifecycle and
    /// from the creation time.
    #[test]
    fn ancestry_is_known_from_created_or_a_banks_reply_only() {
        let mut tree = BankTree::new();
        tree.on_event(&lifecycle(BankEventKind::Rooted, (100, 10)));
        assert!(!tree.ancestry_known(10), "a rooted event alone");
        tree.on_event(&lifecycle(BankEventKind::Frozen, (102, 12)));
        assert!(!tree.ancestry_known(12), "a frozen event alone");
        tree.on_event(&created((101, 11), (100, 10), 1_000));
        assert!(tree.ancestry_known(11));
        // The `created` event arrives after `frozen`: now known.
        tree.on_event(&created((102, 12), (101, 11), 1_100));
        assert!(tree.ancestry_known(12));
        // A reply supplies it for the root, with no creation time.
        tree.on_loss();
        assert!(tree.begin_banks_query(1, 5_000));
        let listed = [(100, 10, 99, 9, true), (101, 11, 100, 10, true)];
        reply(&mut tree, &banks_reply(1, (100, 10), 0, &listed));
        assert!(tree.ancestry_known(10));
        assert_eq!(tree.get(10).unwrap().created_ns, 0);
        assert!(!tree.ancestry_known(99), "untracked");
    }

    #[test]
    fn a_banks_reply_with_a_bank_at_or_below_its_root_slot_is_refused() {
        let mut tree = BankTree::new();
        tree.on_event(&lifecycle(BankEventKind::Rooted, (100, 10)));
        tree.on_loss();
        assert!(tree.begin_banks_query(1, 5_000));
        let listed = [(100, 10, 99, 9, true), (100, 11, 99, 9, false)];
        assert_eq!(
            reply(&mut tree, &banks_reply(1, (100, 10), 0, &listed)),
            BanksOutcome::Rejected
        );
        assert!(!tree.is_trusted());
    }

    #[test]
    fn bank_zero_is_a_root_like_any_other() {
        let mut tree = seeded(DEFAULT_MAX_BANKS, (0, 0));
        tree.on_event(&created((1, 1), (0, 0), 10));
        assert_eq!(tree.state(0), BankState::Root);
        assert!(tree.is_ancestor(0, 1));
        assert!(tree.is_trusted());
    }

    #[test]
    fn banks_reply_restores_the_ancestry_of_orphans() {
        let mut tree = BankTree::new();
        tree.on_event(&lifecycle(BankEventKind::Rooted, (100, 10)));
        // The `created` events of 11 and 12 were lost.
        tree.on_event(&lifecycle(BankEventKind::Frozen, (102, 12)));
        assert_eq!(tree.get(12).unwrap().parent, None);
        assert!(!tree.is_ancestor(10, 12));
        tree.on_loss();
        assert!(tree.begin_banks_query(1, 5_000));
        let listed = [
            (100, 10, 99, 9, true),
            (101, 11, 100, 10, true),
            (102, 12, 101, 11, true),
        ];
        assert_eq!(
            reply(&mut tree, &banks_reply(1, (100, 10), 0, &listed)),
            BanksOutcome::Complete(None)
        );
        assert!(tree.is_trusted());
        assert_eq!(tree.get(12).unwrap().parent, Some(11));
        assert!(tree.is_ancestor(10, 12));
        assert!(tree.is_ancestor(11, 12));

        // Bank forks does not list the ancestors of its root: the known
        // path to a newer root is kept and compacted, not removed.
        let mut tree = forked();
        tree.on_loss();
        tree.begin_banks_query(1, 5_000);
        let listed = [(103, 13, 101, 11, true), (104, 14, 103, 13, false)];
        assert_eq!(
            reply(&mut tree, &banks_reply(1, (103, 13), 0, &listed)),
            BanksOutcome::Complete(Some(RootAdvance {
                path: vec![(11, 1_000), (13, 1_200)],
                connected: true,
            }))
        );
        assert_eq!(tree.state(11), BankState::Compacted);
        assert_eq!(tree.state(12), BankState::Removed);
        assert_eq!(tree.state(14), BankState::Live);
        assert!(tree.is_trusted());
    }

    #[test]
    fn conflicting_or_obsolete_banks_replies_are_refused() {
        let rejected = |query_id: u64, chunks: &[Vec<u8>]| {
            let mut tree = forked();
            tree.on_loss();
            assert!(tree.begin_banks_query(query_id, 5_000));
            let outcome = chunks
                .iter()
                .map(|chunk| reply(&mut tree, chunk))
                .last()
                .unwrap();
            assert_eq!(outcome, BanksOutcome::Rejected);
            assert!(!tree.is_trusted());
            // Nothing was taken from the reply.
            assert_eq!(tree.root(), Some(10));
            assert_eq!(tree.get(13).unwrap().parent, Some(11));
            assert_eq!(tree.state(12), BankState::Live);
            assert_eq!(tree.state(14), BankState::Unknown);
        };
        let root = (100, 10);
        let one =
            |entry: Listed| vec![banks_reply(1, root, 0, &[entry, (104, 14, 103, 13, false)])];
        // Another parent, another slot for a tracked bank or for the root.
        rejected(1, &one((103, 13, 102, 12, false)));
        rejected(1, &one((113, 13, 101, 11, false)));
        rejected(1, &one((110, 10, 99, 9, true)));
        rejected(1, &[banks_reply(1, (110, 10), 0, &[])]);
        // Incoherent in itself: a parent that is not older, a parent slot
        // that contradicts the parent's entry, a bank twice, a bank below
        // the root.
        rejected(1, &one((105, 15, 105, 15, false)));
        rejected(1, &one((105, 15, 102, 14, false)));
        rejected(1, &one((104, 14, 103, 13, false)));
        rejected(1, &one((99, 9, 98, 8, true)));
        // Chunks that disagree about the root; `BANK_NOT_FOUND`.
        rejected(
            1,
            &[
                banks_reply(1, root, REPLY_MORE, &[(101, 11, 100, 10, true)]),
                banks_reply(1, (101, 11), 0, &[(103, 13, 101, 11, false)]),
            ],
        );
        rejected(1, &[banks_reply(1, root, REPLY_BANK_NOT_FOUND, &[])]);

        // A contradiction seen after the query was issued voids it.
        let mut tree = forked();
        tree.on_loss();
        tree.begin_banks_query(1, 5_000);
        tree.on_event(&created((103, 13), (102, 12), 6_000));
        let good = banks_reply(1, root, 0, &[(101, 11, 100, 10, false)]);
        assert_eq!(reply(&mut tree, &good), BanksOutcome::Unknown);
        assert!(!tree.is_trusted());
        // An id that was used before cannot be announced again, so the old
        // reply stays nobody's.
        assert!(!tree.begin_banks_query(1, 7_000));
        assert_eq!(reply(&mut tree, &good), BanksOutcome::Unknown);
        assert!(tree.begin_banks_query(2, 7_000));
    }

    #[test]
    fn rooting_compacts_ancestors_and_keeps_descendants() {
        let mut tree = forked();
        tree.on_event(&created((104, 14), (103, 13), 2_000));
        // A bank whose parent was never announced stays, unattached.
        tree.on_event(&lifecycle(BankEventKind::Frozen, (107, 20)));
        let update = tree.on_event(&lifecycle(BankEventKind::Rooted, (103, 13)));
        // The intermediate root 11 was never announced as rooted.
        assert_eq!(
            update,
            TreeUpdate::Rooted(RootAdvance {
                path: vec![(11, 1_000), (13, 1_200)],
                connected: true,
            })
        );
        assert_eq!(tree.root(), Some(13));
        assert_eq!(tree.state(10), BankState::Compacted);
        assert_eq!(tree.state(11), BankState::Compacted);
        assert_eq!(tree.state(12), BankState::Removed);
        assert_eq!(tree.state(14), BankState::Live);
        assert_eq!(tree.state(20), BankState::Frozen);
        assert_eq!(tree.state(9), BankState::Stale);
        assert_eq!(tree.len(), 3);
        // Late events below the root are ignored; a fork from an ancestor
        // of the root is not a descendant of the root.
        assert_eq!(
            tree.on_event(&lifecycle(BankEventKind::Rooted, (101, 11))),
            TreeUpdate::Unchanged
        );
        tree.on_event(&created((108, 21), (101, 11), 4_000));
        assert_eq!(tree.state(21), BankState::Removed);
        assert!(tree.is_trusted());
    }

    #[test]
    fn root_that_is_not_connected_says_so() {
        let mut tree = forked();
        // 30 was created from a bank this tree never heard of.
        tree.on_event(&created((130, 30), (129, 29), 5_000));
        let update = tree.on_event(&lifecycle(BankEventKind::Rooted, (130, 30)));
        assert_eq!(
            update,
            TreeUpdate::Rooted(RootAdvance {
                path: vec![(30, 5_000)],
                connected: false,
            })
        );
        assert_eq!(tree.state(13), BankState::Removed);
        assert_eq!(tree.len(), 1);
    }

    #[test]
    fn contradictions_and_unknown_events_cost_trust() {
        // A parent that is not older than its child.
        let mut tree = forked();
        tree.on_event(&created((104, 14), (104, 14), 1));
        assert!(!tree.is_trusted());
        assert_eq!(tree.state(14), BankState::Unknown);

        let mut tree = forked();
        tree.on_event(&created((104, 14), (105, 13), 1));
        assert!(!tree.is_trusted());

        // The same bank with another parent.
        let mut tree = forked();
        tree.on_event(&created((103, 13), (102, 12), 1));
        assert!(!tree.is_trusted());
        assert_eq!(tree.get(13).unwrap().parent, Some(11));

        // The root reported dead; a removed bank reported rooted.
        let mut tree = forked();
        tree.on_event(&lifecycle(BankEventKind::Dead, (100, 10)));
        assert!(!tree.is_trusted());
        assert_eq!(tree.root(), Some(10));

        let mut tree = forked();
        tree.on_event(&lifecycle(BankEventKind::Dead, (102, 12)));
        assert!(tree.is_trusted());
        tree.on_event(&lifecycle(BankEventKind::Rooted, (102, 12)));
        assert!(!tree.is_trusted());
        assert_eq!(tree.root(), Some(12));

        let mut tree = forked();
        let mut unknown = lifecycle(BankEventKind::Frozen, (101, 11));
        unknown.event = 9;
        assert_eq!(tree.on_event(&unknown), TreeUpdate::Unchanged);
        assert!(!tree.is_trusted());
    }

    #[test]
    fn bounds_degrade_trust_instead_of_growing() {
        let mut tree = seeded(3, (1, 1));
        tree.on_event(&created((2, 2), (1, 1), 10));
        tree.on_event(&created((3, 3), (2, 2), 20));
        assert!(tree.is_trusted());
        tree.on_event(&created((4, 4), (3, 3), 30));
        assert!(!tree.is_trusted());
        assert_eq!(tree.len(), 3);
        assert_eq!(tree.state(4), BankState::Unknown);
        // The root still advances and makes room.
        tree.on_event(&lifecycle(BankEventKind::Rooted, (3, 3)));
        assert_eq!(tree.root(), Some(3));
        assert_eq!(tree.len(), 1);

        // Tombstones are bounded too; losing one above the root is noticed.
        let mut tree = seeded(2, (1, 1));
        for id in 2..=3 {
            tree.on_event(&lifecycle(BankEventKind::Discarded, (id, id)));
        }
        assert!(tree.is_trusted());
        tree.on_event(&lifecycle(BankEventKind::Discarded, (4, 4)));
        assert!(!tree.is_trusted());
        assert_eq!(tree.state(2), BankState::Unknown);
    }

    #[test]
    fn banks_reply_rebuilds_after_a_loss() {
        let mut tree = forked();
        tree.on_loss();
        assert!(!tree.is_trusted());

        // Lost meanwhile: 12 died, 13 froze, 14 was created, 11 was rooted.
        // Applied before the reply arrives: a bank created after the read.
        tree.begin_banks_query(7, 5_000);
        tree.on_event(&created((105, 15), (104, 14), 6_000));
        let listed = [
            (101, 11, 100, 10, true),
            (103, 13, 101, 11, true),
            (104, 14, 103, 13, false),
        ];
        // A reply to another query changes nothing.
        let other = banks_reply(8, (101, 11), 0, &listed);
        assert_eq!(reply(&mut tree, &other), BanksOutcome::Unknown);
        assert!(!tree.is_trusted());

        let first = banks_reply(7, (101, 11), REPLY_MORE, &listed[..1]);
        assert_eq!(reply(&mut tree, &first), BanksOutcome::Pending);
        assert!(!tree.is_trusted());
        let last = banks_reply(7, (101, 11), 0, &listed[1..]);
        assert_eq!(
            reply(&mut tree, &last),
            BanksOutcome::Complete(Some(RootAdvance {
                path: vec![(11, 1_000)],
                connected: true,
            }))
        );
        assert!(tree.is_trusted());
        assert_eq!(tree.root(), Some(11));
        assert_eq!(tree.state(10), BankState::Compacted);
        assert_eq!(tree.state(12), BankState::Removed);
        assert_eq!(tree.state(13), BankState::Frozen);
        // Learned from the reply: creation time unknown.
        assert_eq!(
            tree.get(14),
            Some(&Bank {
                slot: 104,
                parent: Some(13),
                parent_slot: Some(103),
                created_ns: 0,
                frozen: false,
                ancestry_known: true,
            })
        );
        assert!(tree.ancestry_known(14));
        assert!(tree.ancestry_known(11), "the reply's root");
        // Newer than the query: kept although the reply does not list it.
        assert_eq!(tree.state(15), BankState::Live);
        // The `created` event of 14 arrives late and supplies its time.
        assert_eq!(
            tree.on_event(&created((104, 14), (103, 13), 4_500)),
            TreeUpdate::Changed
        );
        assert_eq!(tree.get(14).unwrap().created_ns, 4_500);
        // The reply is consumed.
        assert_eq!(reply(&mut tree, &last), BanksOutcome::Unknown);
    }

    #[test]
    fn incomplete_or_superseded_banks_replies_restore_nothing() {
        let listed = [(101, 11, 100, 10, true)];

        let mut tree = forked();
        tree.on_loss();
        tree.begin_banks_query(1, 5_000);
        let aborted = banks_reply(1, (100, 10), REPLY_ABORTED, &listed);
        assert_eq!(reply(&mut tree, &aborted), BanksOutcome::Rejected);
        assert!(!tree.is_trusted());
        assert_eq!(tree.state(12), BankState::Live);

        // A loss after the query was issued voids the query.
        tree.begin_banks_query(2, 6_000);
        tree.on_loss();
        let late = banks_reply(2, (100, 10), 0, &listed);
        assert_eq!(reply(&mut tree, &late), BanksOutcome::Unknown);
        assert!(!tree.is_trusted());

        // So does a refused host call.
        tree.begin_banks_query(3, 7_000);
        tree.abort_banks_query();
        assert_eq!(
            reply(&mut tree, &banks_reply(3, (100, 10), 0, &listed)),
            BanksOutcome::Unknown
        );

        // A reply larger than the bound is refused.
        let mut tree = BankTree::with_max_banks(1);
        tree.begin_banks_query(4, 1);
        let two = [(101, 11, 100, 10, true), (102, 12, 100, 10, true)];
        assert_eq!(
            reply(&mut tree, &banks_reply(4, (100, 10), 0, &two)),
            BanksOutcome::Rejected
        );
    }

    /// A new tree is untrusted while empty, waits for the runner's startup
    /// `GetBanks` reply ([`STARTUP_QUERY_ID`]), and refuses that id from
    /// `begin_banks_query`.
    #[test]
    fn a_new_tree_waits_for_the_runners_list_of_banks() {
        let mut tree = BankTree::new();
        assert!(!tree.is_trusted());
        assert!(!tree.begin_banks_query(STARTUP_QUERY_ID, 1_000));
        assert!(!tree.is_trusted());

        let listed = [(100, 10, 0, 0, true)];
        let bytes = banks_reply(STARTUP_QUERY_ID, (100, 10), 0, &listed);
        assert_eq!(
            reply(&mut tree, &bytes),
            BanksOutcome::Complete(Some(RootAdvance {
                path: vec![(10, 0)],
                connected: true,
            }))
        );
        assert!(tree.is_trusted());
        assert_eq!(tree.root(), Some(10));

        // Aborted startup reply leaves the tree untrusted.
        let mut aborted = BankTree::new();
        let bytes = banks_reply(STARTUP_QUERY_ID, (100, 10), REPLY_ABORTED, &[]);
        assert_eq!(reply(&mut aborted, &bytes), BanksOutcome::Rejected);
        assert!(!aborted.is_trusted());

        // Lost startup reply leaves the tree untrusted so the module asks.
        let mut lost = BankTree::new();
        lost.abort_banks_query();
        let bytes = banks_reply(STARTUP_QUERY_ID, (100, 10), 0, &listed);
        assert_eq!(reply(&mut lost, &bytes), BanksOutcome::Unknown);
        assert!(!lost.is_trusted());
        assert!(lost.begin_banks_query(1, 2_000));
    }
}
