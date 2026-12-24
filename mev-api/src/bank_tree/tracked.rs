//! The tracked banks of a [`BankTree`](super::BankTree) with the indexes
//! that find the ones an event concerns without a walk over the others
//! (design 31.4).

#[cfg(all(test, not(loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
use {
    super::Bank,
    core::ops::RangeInclusive,
    std::collections::{BTreeMap, BTreeSet},
};

/// Banks by id. Every index entry belongs to a tracked bank and goes with
/// it, so each index holds at most one entry per bank.
#[derive(Default)]
pub(super) struct Tracked {
    banks: BTreeMap<u64, Bank>,
    /// `(slot, id)`.
    slots: BTreeSet<(u64, u64)>,
    /// `(parent, id)` of the banks whose parent is known, tracked or not.
    children: BTreeSet<(u64, u64)>,
    /// `(parent's slot, id)` of the banks whose parent is known but *not
    /// tracked*. Only for them does the parent's slot decide anything. The
    /// children of a tracked bank must stay out: those of the root itself
    /// name the root's slot and live.
    orphans: BTreeSet<(u64, u64)>,
    /// `(created_ns, id)`; 0 if the creation time is not known.
    created: BTreeSet<(u64, u64)>,
    /// Index entries and banks looked at one by one.
    #[cfg(all(test, not(loom)))]
    visits: AtomicU64,
}

fn children_of(id: u64) -> RangeInclusive<(u64, u64)> {
    (id, 0)..=(id, u64::MAX)
}

impl Tracked {
    pub(super) fn len(&self) -> usize {
        self.banks.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.banks.is_empty()
    }

    pub(super) fn get(&self, id: u64) -> Option<&Bank> {
        self.banks.get(&id)
    }

    pub(super) fn contains(&self, id: u64) -> bool {
        self.banks.contains_key(&id)
    }

    /// By ascending id.
    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, &Bank)> {
        self.banks
            .iter()
            .inspect(move |_| self.visit())
            .map(|(id, bank)| (*id, bank))
    }

    /// The banks created at or before `ns`, or at an unknown time.
    pub(super) fn created_by(&self, ns: u64) -> impl Iterator<Item = (u64, &Bank)> {
        self.created
            .range(..=(ns, u64::MAX))
            .inspect(move |_| self.visit())
            .filter_map(move |(_, id)| Some((*id, self.banks.get(id)?)))
    }

    /// Tracks a bank that is not tracked yet.
    pub(super) fn insert(&mut self, id: u64, bank: Bank) {
        debug_assert!(!self.contains(id));
        self.banks.insert(id, bank);
        self.slots.insert((bank.slot, id));
        self.created.insert((bank.created_ns, id));
        self.link(id, &bank);
        // Its children, if any came first, have a tracked parent now.
        for (_, child) in self.children.range(children_of(id)) {
            self.visit();
            if let Some(slot) = self.banks.get(child).and_then(|bank| bank.parent_slot) {
                self.orphans.remove(&(slot, *child));
            }
        }
    }

    /// Forgets a bank. Its children stay, now without a tracked parent.
    pub(super) fn remove(&mut self, id: u64) -> Option<Bank> {
        let bank = self.banks.remove(&id)?;
        self.slots.remove(&(bank.slot, id));
        self.created.remove(&(bank.created_ns, id));
        self.unlink(id, &bank);
        for (_, child) in self.children.range(children_of(id)) {
            self.visit();
            if let Some(slot) = self.banks.get(child).and_then(|bank| bank.parent_slot) {
                self.orphans.insert((slot, *child));
            }
        }
        Some(bank)
    }

    /// Changes anything but the slot of a tracked bank; returns the result.
    pub(super) fn update(&mut self, id: u64, change: impl FnOnce(&mut Bank)) -> Option<Bank> {
        let bank = self.banks.get_mut(&id)?;
        let before = *bank;
        change(bank);
        let after = *bank;
        debug_assert_eq!(before.slot, after.slot);
        if (before.parent, before.parent_slot) != (after.parent, after.parent_slot) {
            self.unlink(id, &before);
            self.link(id, &after);
        }
        if before.created_ns != after.created_ns {
            self.created.remove(&(before.created_ns, id));
            self.created.insert((after.created_ns, id));
        }
        Some(after)
    }

    fn link(&mut self, id: u64, bank: &Bank) {
        let Some(parent) = bank.parent else {
            return;
        };
        self.children.insert((parent, id));
        if !self.banks.contains_key(&parent)
            && let Some(slot) = bank.parent_slot
        {
            self.orphans.insert((slot, id));
        }
    }

    fn unlink(&mut self, id: u64, bank: &Bank) {
        if let Some(parent) = bank.parent {
            self.children.remove(&(parent, id));
        }
        if let Some(slot) = bank.parent_slot {
            self.orphans.remove(&(slot, id));
        }
    }

    /// Adds the children of `id`, which need not be tracked, to `found`.
    pub(super) fn find_children(&self, id: u64, found: &mut BTreeSet<u64>) {
        for (_, child) in self.children.range(children_of(id)) {
            self.visit();
            found.insert(*child);
        }
    }

    /// Adds to `found` the banks that the root `root` at `root_slot` (itself
    /// tracked) leaves behind by an id or a slot: their own or their
    /// parent's.
    ///
    /// Each bank found, but for the root, is one that goes, so this costs
    /// what is removed:
    ///
    /// - a lower id than the root's, or a slot not above the root's;
    /// - a parent with a lower id than the root's. Such a parent is gone or
    ///   goes itself, and stays classified by its id even if its tombstone
    ///   is forced out;
    /// - an untracked parent at a slot not above the root's.
    pub(super) fn find_behind(&self, root: u64, root_slot: u64, found: &mut BTreeSet<u64>) {
        let by_id = self.banks.range(..root).map(|(id, _)| *id);
        let by_slot = self.slots.range(..=(root_slot, u64::MAX));
        let by_parent = self.children.range(..(root, 0));
        let by_parent_slot = self.orphans.range(..=(root_slot, u64::MAX));
        let by_index = by_slot.chain(by_parent).chain(by_parent_slot);
        for id in by_id.chain(by_index.map(|(_, id)| *id)) {
            self.visit();
            if id != root {
                found.insert(id);
            }
        }
    }

    /// Counts one step of a walk, for the tests of what a call costs.
    #[inline]
    pub(super) fn visit(&self) {
        #[cfg(all(test, not(loom)))]
        self.visits.fetch_add(1, Ordering::Relaxed);
    }

    /// Steps since the last call.
    #[cfg(all(test, not(loom)))]
    pub(super) fn take_visits(&self) -> u64 {
        self.visits.swap(0, Ordering::Relaxed)
    }

    /// Checks the indexes against the banks.
    #[cfg(all(test, not(loom)))]
    pub(super) fn audit(&self) {
        let slots = self.iter().map(|(id, bank)| (bank.slot, id)).collect();
        assert_eq!(self.slots, slots, "slots");
        let created = self
            .iter()
            .map(|(id, bank)| (bank.created_ns, id))
            .collect();
        assert_eq!(self.created, created, "creation times");
        let children = self
            .iter()
            .filter_map(|(id, bank)| Some((bank.parent?, id)))
            .collect();
        assert_eq!(self.children, children, "children");
        let orphans = self
            .iter()
            .filter(|(_, bank)| bank.parent.is_some_and(|parent| !self.contains(parent)))
            .filter_map(|(id, bank)| Some((bank.parent_slot?, id)))
            .collect();
        assert_eq!(self.orphans, orphans, "orphans");
    }
}
