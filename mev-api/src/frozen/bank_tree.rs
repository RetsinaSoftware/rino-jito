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
//! The tree is *trusted* until an event is lost or contradicts it or a bound
//! is hit, and again after a complete `BANKS_REPLY` to a query issued after
//! that point.

use {
    crate::wire::{BankEntry, BankEvent, BankEventKind, BanksReplyView},
    std::collections::{BTreeMap, BTreeSet},
};

/// Default bound on tracked banks, and on each of the two id sets.
pub const DEFAULT_MAX_BANKS: usize = 4096;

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

/// Fork ancestry. See the [module docs](self).
pub struct BankTree {
    banks: BTreeMap<u64, Bank>,
    /// The root's id; the root is always tracked in `banks`, which holds
    /// its slot.
    root: Option<u64>,
    compacted: BTreeSet<u64>,
    /// Tombstones: bank id to slot.
    removed: BTreeMap<u64, u64>,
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
        Self {
            banks: BTreeMap::new(),
            root: None,
            compacted: BTreeSet::new(),
            removed: BTreeMap::new(),
            trusted: false,
            pending: Some(PendingBanks {
                query_id: crate::bank_tree::STARTUP_QUERY_ID,
                issued_ns: 0,
                root: None,
                entries: Vec::new(),
            }),
            last_query_id: Some(crate::bank_tree::STARTUP_QUERY_ID),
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
        self.banks.get(&bank_id)
    }

    /// Tracked banks by ascending id.
    pub fn banks(&self) -> impl Iterator<Item = (u64, &Bank)> {
        self.banks.iter().map(|(id, bank)| (*id, bank))
    }

    pub fn state(&self, bank_id: u64) -> BankState {
        if self.root == Some(bank_id) {
            BankState::Root
        } else if let Some(bank) = self.banks.get(&bank_id) {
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
            .and_then(|root| self.banks.get(&root))
            .map(|bank| bank.slot)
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
            .get(&bank_id)
            .is_some_and(|bank| bank.ancestry_known)
    }

    /// Whether `ancestor` is `bank_id` or one of its known ancestors among
    /// the tracked banks.
    pub fn is_ancestor(&self, ancestor: u64, bank_id: u64) -> bool {
        let mut at = bank_id;
        for _ in 0..=self.banks.len() {
            if at == ancestor {
                return self.banks.contains_key(&at);
            }
            match self.banks.get(&at).and_then(|bank| bank.parent) {
                Some(parent) if Some(at) != self.root => at = parent,
                _ => return false,
            }
        }
        false
    }

    /// Applies one `BANK_EVENT`.
    pub fn on_event(&mut self, event: &BankEvent) -> TreeUpdate {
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
        let slot_matches = |id: u64, slot: u64| self.banks.get(&id).is_none_or(|b| b.slot == slot);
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
                let known_parent = self.banks.get(&id).and_then(|bank| bank.parent);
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
                }
                BankState::Live | BankState::Frozen => {
                    if let Some(bank) = self.banks.get_mut(&id) {
                        if bank.parent.is_none() {
                            bank.parent = parent;
                            bank.parent_slot = parent_slot;
                        }
                        bank.frozen |= entry.frozen();
                        bank.ancestry_known = true;
                    }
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
            match self.banks.get(&at).and_then(|bank| bank.parent) {
                Some(parent) => at = parent,
                None => break,
            }
        }
        let gone: Vec<u64> = self
            .banks
            .iter()
            .filter(|(id, bank)| {
                Some(**id) != self.root
                    && !slots.contains_key(*id)
                    && !ancestors.contains(*id)
                    && bank.created_ns <= done.issued_ns
            })
            .map(|(id, _)| *id)
            .collect();
        for id in gone {
            if let Some(bank) = self.banks.remove(&id) {
                self.tombstone(id, bank.slot);
            }
        }
        let outcome = match self.advance_root(root_id, root_slot) {
            TreeUpdate::Rooted(advance) => Some(advance),
            _ => {
                self.prune();
                None
            }
        };
        // The reply names its root: that is evidence of the root's place.
        if self.root == Some(root_id)
            && let Some(bank) = self.banks.get_mut(&root_id)
        {
            bank.ancestry_known = true;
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

    /// Removes every tracked bank that cannot descend from the root: one
    /// below the root by id, one other than the root at or below the root's
    /// slot (whatever its id: a sibling or a late fork), or one whose parent
    /// is known not to be tracked. Ids ascend from parent to child, so a
    /// parent is decided before its children and whole subtrees go. Returns
    /// what was removed.
    fn prune(&mut self) -> Vec<u64> {
        let ids: Vec<u64> = self.banks.keys().copied().collect();
        let mut gone = Vec::new();
        for id in ids {
            if Some(id) == self.root {
                continue;
            }
            let Some(bank) = self.banks.get(&id).copied() else {
                continue;
            };
            let below = self.root.is_some_and(|root| id < root)
                || self
                    .root_slot()
                    .is_some_and(|root_slot| bank.slot <= root_slot);
            // An untracked parent is classified by id and, where the
            // child's evidence gave it, by slot: a parent never seen whose
            // slot the root has passed proves the child an orphan. A parent
            // with no slot evidence stays unknown (and untrusted).
            let orphaned = bank.parent.is_some_and(|parent| {
                let state = match bank.parent_slot {
                    Some(parent_slot) => self.state_at(parent, parent_slot),
                    None => self.state(parent),
                };
                !self.banks.contains_key(&parent) && state != BankState::Unknown
            });
            if below || orphaned {
                self.banks.remove(&id);
                self.tombstone(id, bank.slot);
                gone.push(id);
            }
        }
        gone
    }

    /// Tombstones `id` and every tracked bank that descends from it.
    fn remove_subtree(&mut self, id: u64, slot: u64) -> TreeUpdate {
        let slot = self.banks.remove(&id).map_or(slot, |bank| bank.slot);
        self.tombstone(id, slot);
        let mut gone = vec![id];
        gone.extend(self.prune());
        TreeUpdate::Removed(gone)
    }

    /// Remembers a removed bank. If the bound forces out a tombstone that
    /// could still come back (its id above the root's and its slot above
    /// the root's slot), the tree is untrusted. One at or below the root's
    /// slot cannot: [`BankTree::state_at`] classifies it without the
    /// tombstone.
    fn tombstone(&mut self, id: u64, slot: u64) {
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
                let Some(bank) = self.banks.get_mut(&id) else {
                    return TreeUpdate::Unchanged;
                };
                if !valid || bank.slot != slot || bank.parent.is_some_and(|known| known != parent) {
                    self.distrust();
                    return TreeUpdate::Unchanged;
                }
                if bank.created_ns != 0 && bank.parent.is_some() && bank.ancestry_known {
                    return TreeUpdate::Unchanged;
                }
                bank.parent = Some(parent);
                bank.parent_slot = Some(parent_slot);
                bank.ancestry_known = true;
                if bank.created_ns == 0 {
                    bank.created_ns = ns;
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
                if let Some(bank) = self.banks.get_mut(&id) {
                    bank.frozen = true;
                }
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
        if let Some(bank) = self.banks.get(&id)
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
        // The root is always admitted; pruning below makes the room. A
        // root first known from this event has unknown ancestry.
        self.banks.entry(id).or_insert(Bank {
            slot,
            parent: None,
            parent_slot: None,
            created_ns: 0,
            frozen: true,
            ancestry_known: false,
        });

        let mut path = Vec::new();
        let mut connected = self.root.is_none();
        let mut at = id;
        for _ in 0..=self.banks.len() {
            if Some(at) == self.root {
                connected = true;
                break;
            }
            let Some(bank) = self.banks.get_mut(&at) else {
                break;
            };
            bank.frozen = true;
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
            self.banks.remove(&bank);
            self.compacted.insert(bank);
        }
        while self.compacted.len() > self.max_banks {
            self.compacted.pop_first();
        }
        self.root = Some(id);

        self.prune();
        TreeUpdate::Rooted(RootAdvance { path, connected })
    }
}
