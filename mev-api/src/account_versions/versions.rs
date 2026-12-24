//! The versions of one account in the banks above the root.

use super::Version;

pub(super) struct HeldVersion {
    pub(super) version: Version,
    /// Where the account is among the members of the version's place.
    pub(super) position: usize,
}

/// By ascending bank id, each bank once. The lowest is held in place: most
/// accounts have one version at a time, and a root, which takes the lowest,
/// then neither follows a pointer to it nor frees anything for it.
#[derive(Default)]
pub(super) struct Versions {
    /// `None` only if there is no version at all.
    first: Option<HeldVersion>,
    rest: Vec<HeldVersion>,
}

/// Gives room back after a removal, geometrically, so that the copies cost no
/// more than the removals. With the doubling of a growing list this keeps
/// the capacity within four times the length.
pub(super) fn trim<T>(list: &mut Vec<T>) {
    let (len, capacity) = (list.len(), list.capacity());
    if len == 0 {
        *list = Vec::new();
    } else if capacity > 4 && len.saturating_mul(4) <= capacity {
        list.shrink_to(len.saturating_mul(2));
    }
}

impl Versions {
    pub(super) fn len(&self) -> usize {
        self.rest
            .len()
            .saturating_add(usize::from(self.first.is_some()))
    }

    pub(super) fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    fn is_first(&self, bank: u64) -> bool {
        self.first
            .as_ref()
            .is_some_and(|held| held.version.bank_id == bank)
    }

    fn find_rest(&self, bank: u64) -> Result<usize, usize> {
        self.rest
            .binary_search_by_key(&bank, |held| held.version.bank_id)
    }

    pub(super) fn get(&self, bank: u64) -> Option<&HeldVersion> {
        if self.is_first(bank) {
            return self.first.as_ref();
        }
        self.rest.get(self.find_rest(bank).ok()?)
    }

    pub(super) fn get_mut(&mut self, bank: u64) -> Option<&mut HeldVersion> {
        if self.is_first(bank) {
            return self.first.as_mut();
        }
        let at = self.find_rest(bank).ok()?;
        self.rest.get_mut(at)
    }

    /// Adds the version of a bank that there is none of.
    pub(super) fn add(&mut self, held: HeldVersion) {
        let bank = held.version.bank_id;
        let Some(first) = self.first.as_mut() else {
            self.first = Some(held);
            return;
        };
        if bank < first.version.bank_id {
            let second = core::mem::replace(first, held);
            self.add_rest(0, second);
        } else if bank > first.version.bank_id
            && let Err(at) = self.find_rest(bank)
        {
            self.add_rest(at, held);
        }
    }

    fn add_rest(&mut self, at: usize, held: HeldVersion) {
        if self.rest.capacity() == 0 {
            // Two versions are more common than three.
            self.rest.reserve_exact(1);
        }
        self.rest.insert(at, held);
    }

    pub(super) fn take(&mut self, bank: u64) -> Option<Version> {
        let held = if self.is_first(bank) {
            let next = (!self.rest.is_empty()).then(|| self.rest.remove(0));
            core::mem::replace(&mut self.first, next)?
        } else {
            let at = self.find_rest(bank).ok()?;
            self.rest.remove(at)
        };
        trim(&mut self.rest);
        Some(held.version)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &HeldVersion> {
        self.first.iter().chain(&self.rest)
    }

    pub(super) fn drain_all(self) -> impl Iterator<Item = HeldVersion> {
        self.first.into_iter().chain(self.rest)
    }

    /// Checks the order and the room taken.
    #[cfg(all(test, not(loom)))]
    #[allow(clippy::arithmetic_side_effects)]
    pub(super) fn audit(&self) {
        assert!(self.first.is_some() || self.rest.is_empty(), "no first");
        let banks: Vec<u64> = self.iter().map(|held| held.version.bank_id).collect();
        assert!(banks.is_sorted_by(|a, b| a < b), "order: {banks:?}");
        assert_eq!(self.len(), banks.len());
        assert!(self.rest.capacity() <= 4 * self.rest.len(), "capacity");
    }
}
