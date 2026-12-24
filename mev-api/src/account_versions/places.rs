//! What is held per bank, with the indexes that find the banks a change of
//! the tree made go (design 31.2).

use {
    super::{steps::Steps, versions::trim},
    crate::bank_tree::{BankState, BankTree, TreeStamp},
    std::collections::{BTreeMap, BTreeSet, btree_map::Entry},
};

/// `(bank_id, slot)`. The two go together because the tree judges a bank it
/// does not track by both ([`BankTree::state_at`]), and records may name one
/// bank with different slots.
pub(super) type Place = (u64, u64);

/// One `T` for each of some places.
pub(super) struct Places<T> {
    held: BTreeMap<Place, T>,
    /// `(slot, bank_id)` of the places that are not in `aside`.
    by_slot: BTreeSet<(u64, u64)>,
    /// Places at or below the root's slot that stay because the tree tracks
    /// their bank, at another slot. They would be found by their slot with
    /// every root again. As long as the tree tracks the bank they stay, and
    /// when it no longer does, its change names the bank.
    aside: BTreeSet<Place>,
    steps: Steps,
}

/// Whether something of a bank in this state is kept above the root.
fn stays(state: BankState) -> bool {
    matches!(
        state,
        BankState::Live | BankState::Frozen | BankState::Unknown
    )
}

impl<T> Places<T> {
    pub(super) fn new() -> Self {
        Self {
            held: BTreeMap::new(),
            by_slot: BTreeSet::new(),
            aside: BTreeSet::new(),
            steps: Steps::default(),
        }
    }

    /// Holds `value` at a place, instead of what was there.
    pub(super) fn insert(&mut self, (bank, slot): Place, value: T) {
        if self.held.insert((bank, slot), value).is_none() {
            self.by_slot.insert((slot, bank));
        }
    }

    pub(super) fn remove(&mut self, (bank, slot): Place) -> Option<T> {
        let value = self.held.remove(&(bank, slot))?;
        if !self.by_slot.remove(&(slot, bank)) {
            self.aside.remove(&(bank, slot));
        }
        Some(value)
    }

    /// Removes what is held for a bank, whatever the slot.
    pub(super) fn take_bank(&mut self, bank: u64) -> Vec<T> {
        let mut found = BTreeSet::new();
        self.find_banks([bank].into_iter(), &mut found);
        found
            .into_iter()
            .filter_map(|place| self.remove(place))
            .collect()
    }

    /// Removes what is held for the banks that are gone in `tree`. `seen` is
    /// the state of a tree in which no held place was gone, if there is one.
    ///
    /// Only places that can be gone are judged, and each by
    /// [`BankTree::state_at`]. A bank is gone if
    ///
    /// - its id is at or below the root's;
    /// - the tree does not track it and its slot is at or below the root's;
    /// - it was removed or compacted. If `seen` is of this tree and one
    ///   change ago, or current, the tree names the banks of that change.
    ///   After anything else, all that it remembers as gone come into
    ///   question, and so do the banks set aside for another state of it.
    pub(super) fn take_gone(
        &mut self,
        tree: &BankTree,
        seen: Option<TreeStamp>,
    ) -> Vec<(Place, T)> {
        let mut found = BTreeSet::new();
        match seen.and_then(|seen| tree.gone_since(seen)) {
            Some(gone) => self.find_banks(gone.iter().copied(), &mut found),
            None => {
                self.take_back_untracked(tree);
                self.find_banks(tree.gone_above_root(), &mut found);
            }
        }
        if let Some((root, root_slot)) = tree.root().zip(tree.root_slot()) {
            let by_id = self
                .held
                .range(..=(root, u64::MAX))
                .map(|(place, _)| *place);
            let by_slot = self.by_slot.range(..=(root_slot, u64::MAX));
            for place in by_id.chain(by_slot.map(|(slot, bank)| (*bank, *slot))) {
                self.steps.count();
                found.insert(place);
            }
        }
        let mut gone = Vec::new();
        for (bank, slot) in found {
            self.steps.count();
            if !stays(tree.state_at(bank, slot)) {
                gone.extend(self.remove((bank, slot)).map(|value| ((bank, slot), value)));
            } else if tree.get(bank).is_some()
                && tree.root_slot().is_some_and(|root_slot| slot <= root_slot)
            {
                self.by_slot.remove(&(slot, bank));
                self.aside.insert((bank, slot));
            } else {
                self.take_back((bank, slot));
            }
        }
        gone
    }

    /// Adds the places of `banks` to `found`. However many banks are named,
    /// no more are looked up than places are held.
    fn find_banks(&self, banks: impl Iterator<Item = u64>, found: &mut BTreeSet<Place>) {
        // Banks in this range have no place that is not in `found`.
        let mut done = 0..0;
        for bank in banks {
            if done.contains(&bank) {
                continue;
            }
            self.steps.count();
            let mut places = self.held.range((bank, 0)..).map(|(place, _)| *place);
            let mut next = places.next();
            while let Some(place) = next.filter(|(id, _)| *id == bank) {
                self.steps.count();
                found.insert(place);
                next = places.next();
            }
            done = bank..next.map_or(u64::MAX, |(id, _)| id);
        }
    }

    /// Finds the places by their slot again whose bank `tree` does not track.
    /// Looks once at each bank set aside, which the tree they were set aside
    /// for tracked.
    fn take_back_untracked(&mut self, tree: &BankTree) {
        let mut from = Some(0);
        while let Some(first) = from
            && let Some((bank, _)) = self.aside.range((first, 0)..).next().copied()
        {
            self.steps.count();
            if tree.get(bank).is_none() {
                let places = self.aside.range((bank, 0)..=(bank, u64::MAX));
                for place in places.copied().collect::<Vec<_>>() {
                    self.steps.count();
                    self.take_back(place);
                }
            }
            from = bank.checked_add(1);
        }
    }

    fn take_back(&mut self, (bank, slot): Place) {
        if self.aside.remove(&(bank, slot)) {
            self.by_slot.insert((slot, bank));
        }
    }

    #[cfg(all(test, not(loom)))]
    pub(super) fn take_steps(&self) -> u64 {
        self.steps.take()
    }

    #[cfg(all(test, not(loom)))]
    pub(super) fn get(&self, place: Place) -> Option<&T> {
        self.held.get(&place)
    }

    #[cfg(all(test, not(loom)))]
    pub(super) fn iter(&self) -> impl Iterator<Item = (Place, &T)> {
        self.held.iter().map(|(place, value)| (*place, value))
    }

    /// Checks that each place is in exactly one of the two indexes.
    #[cfg(all(test, not(loom)))]
    pub(super) fn audit(&self) {
        let mut indexed = self.aside.clone();
        for (slot, bank) in &self.by_slot {
            assert!(indexed.insert((*bank, *slot)), "in both");
        }
        assert!(indexed.iter().eq(self.held.keys()), "indexes");
    }

    #[cfg(all(test, not(loom)))]
    pub(super) fn set_aside(&self) -> usize {
        self.aside.len()
    }
}

/// The handles of the accounts with a version of the bank at the slot.
impl Places<Vec<usize>> {
    /// Adds a member; returns its position.
    pub(super) fn join(&mut self, (bank, slot): Place, member: usize) -> usize {
        match self.held.entry((bank, slot)) {
            Entry::Occupied(mut members) => {
                let members = members.get_mut();
                members.push(member);
                members.len().saturating_sub(1)
            }
            Entry::Vacant(members) => {
                members.insert(vec![member]);
                self.by_slot.insert((slot, bank));
                0
            }
        }
    }

    /// Removes the member at `position`, and the place with its last one.
    /// Returns the member that is at this position now, if any.
    pub(super) fn leave(&mut self, place: Place, position: usize) -> Option<usize> {
        let members = self.held.get_mut(&place)?;
        if position < members.len() {
            members.swap_remove(position);
            // Accounts can move on through any number of slots of one bank,
            // each leaving a place that was large and now has one member.
            trim(members);
        }
        if members.is_empty() {
            self.remove(place);
            return None;
        }
        members.get(position).copied()
    }
}
