//! The accounts and, for every bank, which of them it wrote (design 31.2).

use {
    super::{
        AccountState, Pubkey, Version,
        anchors::{Anchors, HeldAnchor},
        buffers::Buffers,
        places::Places,
        slab::Slab,
        steps::Steps,
        versions::{HeldVersion, Versions},
    },
    crate::bank_tree::{BankTree, TreeStamp},
    std::{
        collections::{BTreeSet, HashMap},
        hash::{BuildHasher, RandomState},
    },
};

/// Accounts per shard of the directory when it is full, on average.
const SHARD_ACCOUNTS: usize = 256;
const MAX_SHARDS: usize = 16_384;

/// Keys to handles, in many small tables: one that grows moves its few
/// entries, not those of every account. The shard is chosen by a hash with
/// its own random key, so that nobody can aim keys at one.
struct Directory {
    hasher: RandomState,
    shards: Vec<HashMap<Pubkey, usize>>,
}

impl Directory {
    fn new(max_accounts: usize) -> Self {
        let shards = max_accounts
            .checked_div(SHARD_ACCOUNTS)
            .unwrap_or(1)
            .clamp(1, MAX_SHARDS)
            .next_power_of_two();
        Self {
            hasher: RandomState::new(),
            shards: (0..shards).map(|_| HashMap::new()).collect(),
        }
    }

    fn shard(&self, key: &Pubkey) -> usize {
        // The number of shards is a power of two.
        self.hasher.hash_one(key) as usize & self.shards.len().saturating_sub(1)
    }

    fn get(&self, key: &Pubkey) -> Option<usize> {
        self.shards.get(self.shard(key))?.get(key).copied()
    }

    fn insert(&mut self, key: Pubkey, handle: usize) {
        let shard = self.shard(&key);
        if let Some(shard) = self.shards.get_mut(shard) {
            shard.insert(key, handle);
        }
    }

    fn remove(&mut self, key: &Pubkey) {
        let shard = self.shard(key);
        if let Some(shard) = self.shards.get_mut(shard) {
            shard.remove(key);
        }
    }
}

pub(super) struct Account {
    key: Pubkey,
    /// The value at the root, from the root or one of its ancestors.
    pub(super) base: Option<Version>,
    /// Set only together with `base`.
    pub(super) anchor: Option<HeldAnchor>,
    /// Banks above the root only.
    versions: Versions,
}

impl Account {
    fn is_empty(&self) -> bool {
        self.base.is_none() && self.versions.is_empty()
    }

    pub(super) fn key(&self) -> &Pubkey {
        &self.key
    }

    /// The newest slot and state held across the base and all above-root
    /// versions of this account.
    pub(super) fn latest_summary(&self) -> (Option<u64>, Option<&AccountState>) {
        let newest = self
            .base
            .iter()
            .chain(self.versions())
            .max_by_key(|version| (version.slot, version.bank_id, version.commit_seq));
        match newest {
            Some(version) => (Some(version.slot), Some(&version.state)),
            None => (None, None),
        }
    }

    /// The version of the account in `bank`, above the root.
    pub(super) fn version(&self, bank: u64) -> Option<&Version> {
        Some(&self.versions.get(bank)?.version)
    }

    /// Takes the version out of the account alone: its place must be gone.
    pub(super) fn take(&mut self, bank: u64) -> Option<Version> {
        self.versions.take(bank)
    }

    /// By ascending bank id.
    pub(super) fn versions(&self) -> impl Iterator<Item = &Version> {
        self.versions.iter().map(|held| &held.version)
    }
}

pub(super) struct Store {
    directory: Directory,
    accounts: Slab<Account>,
    /// Every version once, as the handle of its account.
    places: Places<Vec<usize>>,
    /// Exactly the accounts that have nothing: their first write or read did
    /// not fit the limit on versions. They go with the next purge, but not
    /// if they were given something before it.
    empty: BTreeSet<usize>,
    steps: Steps,
}

impl Store {
    pub(super) fn new(max_accounts: usize) -> Self {
        Self {
            directory: Directory::new(max_accounts),
            accounts: Slab::new(),
            places: Places::new(),
            empty: BTreeSet::new(),
            steps: Steps::default(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.accounts.len()
    }

    pub(super) fn entries(&self) -> usize {
        self.accounts.entries()
    }

    pub(super) fn find(&self, key: &Pubkey) -> Option<usize> {
        self.directory.get(key)
    }

    pub(super) fn account(&self, key: &Pubkey) -> Option<&Account> {
        self.accounts.get(self.find(key)?)
    }

    pub(super) fn get(&self, handle: usize) -> Option<&Account> {
        self.accounts.get(handle)
    }

    pub(super) fn get_mut(&mut self, handle: usize) -> Option<&mut Account> {
        self.steps.count();
        self.accounts.get_mut(handle)
    }

    /// Starts an account that is not held. Unless it is given a version,
    /// [`Store::check_empty`] has to follow.
    pub(super) fn open(&mut self, key: Pubkey) -> usize {
        let handle = self.accounts.insert(Account {
            key,
            base: None,
            anchor: None,
            versions: Versions::default(),
        });
        self.directory.insert(key, handle);
        handle
    }

    /// Whether the account has a version in `bank`.
    pub(super) fn has_version(&self, handle: usize, bank: u64) -> bool {
        self.accounts
            .get(handle)
            .is_some_and(|account| account.version(bank).is_some())
    }

    /// The number of banks with a version of the account.
    pub(super) fn version_count(&self, handle: usize) -> usize {
        self.accounts
            .get(handle)
            .map_or(0, |account| account.versions.len())
    }

    /// Adds a version in a bank that the account has none in.
    pub(super) fn add_version(&mut self, handle: usize, version: Version) {
        if let Some(account) = self.accounts.get_mut(handle) {
            let place = (version.bank_id, version.slot);
            let position = self.places.join(place, handle);
            account.versions.add(HeldVersion { version, position });
            self.empty.remove(&handle);
        }
    }

    /// Changes the version in `bank`, which may get another slot by it.
    pub(super) fn change_version(
        &mut self,
        handle: usize,
        bank: u64,
        change: impl FnOnce(&mut Version),
    ) {
        let Some(held) = self
            .accounts
            .get_mut(handle)
            .and_then(|account| account.versions.get_mut(bank))
        else {
            return;
        };
        let (old_slot, position) = (held.version.slot, held.position);
        change(&mut held.version);
        let slot = held.version.slot;
        if slot == old_slot {
            return;
        }
        if let Some(moved) = self.places.leave((bank, old_slot), position) {
            self.set_position(moved, bank, position);
        }
        let position = self.places.join((bank, slot), handle);
        self.set_position(handle, bank, position);
    }

    fn set_position(&mut self, handle: usize, bank: u64, position: usize) {
        if let Some(held) = self
            .accounts
            .get_mut(handle)
            .and_then(|account| account.versions.get_mut(bank))
        {
            held.position = position;
        }
    }

    /// The accounts with a version in `bank`. They still have it, but not
    /// its place: [`Account::take`] it from each.
    pub(super) fn take_bank(&mut self, bank: u64) -> Vec<usize> {
        let mut places = self.places.take_bank(bank).into_iter();
        // All in one place, unless records disagreed about the slot.
        let mut members = places.next().unwrap_or_default();
        members.extend(places.flatten());
        members
    }

    /// Has to follow when an account was opened but given no version, and
    /// when its base was set.
    pub(super) fn check_empty(&mut self, handle: usize) {
        if self.accounts.get(handle).is_some_and(Account::is_empty) {
            self.empty.insert(handle);
        } else {
            self.empty.remove(&handle);
        }
    }

    /// Drops the versions of the banks that are gone in `tree`, and the
    /// accounts with nothing left. `seen`: see [`Places::take_gone`]. The
    /// data of the versions goes to `buffers`.
    pub(super) fn purge(
        &mut self,
        tree: &BankTree,
        seen: Option<TreeStamp>,
        buffers: &mut Buffers,
    ) {
        for ((bank, _), members) in self.places.take_gone(tree, seen) {
            for handle in members {
                let Some(account) = self.get_mut(handle) else {
                    continue;
                };
                buffers.keep_data(account.take(bank));
                if account.is_empty() {
                    self.close(handle);
                }
            }
        }
        for handle in core::mem::take(&mut self.empty) {
            self.steps.count();
            self.close(handle);
        }
    }

    /// Removes an account and all of its held versions immediately, returning
    /// its allocated data buffers to `buffers` and releasing its anchor and
    /// place index entries.
    pub(super) fn evict(
        &mut self,
        handle: usize,
        anchors: &mut Anchors,
        buffers: &mut Buffers,
    ) -> bool {
        let Some(mut account) = self.accounts.remove(handle) else {
            return false;
        };
        self.directory.remove(&account.key);
        self.empty.remove(&handle);
        anchors.set(&mut account.anchor, None);
        buffers.keep_data(account.base.take());
        for held in account.versions.drain_all() {
            let bank = held.version.bank_id;
            let place = (bank, held.version.slot);
            if let Some(moved) = self.places.leave(place, held.position) {
                self.set_position(moved, bank, held.position);
            }
            buffers.keep_data(Some(held.version));
        }
        true
    }

    /// Forgets an account that has nothing.
    fn close(&mut self, handle: usize) {
        if let Some(account) = self.accounts.remove(handle) {
            self.directory.remove(&account.key);
        }
    }

    #[cfg(all(test, not(loom)))]
    pub(super) fn take_steps(&self) -> u64 {
        self.steps.take().saturating_add(self.places.take_steps())
    }

    /// Account entries made so far, the places held and those set aside.
    #[cfg(all(test, not(loom)))]
    pub(super) fn sizes(&self) -> (usize, usize, usize) {
        (
            self.accounts.entries(),
            self.places.iter().count(),
            self.places.set_aside(),
        )
    }

    /// Accounts with nothing, and the room of all lists of members.
    #[cfg(all(test, not(loom)))]
    pub(super) fn slack(&self) -> (usize, usize) {
        let capacity = self.places.iter().map(|(_, members)| members.capacity());
        (self.empty.len(), capacity.sum())
    }

    #[cfg(all(test, not(loom)))]
    pub(super) fn anchors(&self) -> impl Iterator<Item = HeldAnchor> {
        self.accounts
            .iter()
            .filter_map(|(_, account)| account.anchor)
    }

    /// Checks everything that is held twice.
    #[cfg(all(test, not(loom)))]
    #[allow(clippy::expect_used, clippy::arithmetic_side_effects)]
    pub(super) fn audit(&self) {
        let mut versions = 0;
        let mut accounts = 0;
        for (handle, account) in self.accounts.iter() {
            accounts += 1;
            assert_eq!(self.find(&account.key), Some(handle), "directory");
            assert!(account.base.is_some() || account.anchor.is_none());
            assert_eq!(account.is_empty(), self.empty.contains(&handle), "empty");
            account.versions.audit();
            for held in account.versions.iter() {
                versions += 1;
                let place = (held.version.bank_id, held.version.slot);
                let members = self.places.get(place).expect("a place for each version");
                assert_eq!(members.get(held.position), Some(&handle), "position");
            }
        }
        assert_eq!(accounts, self.accounts.len());
        assert!(
            self.empty
                .iter()
                .all(|handle| self.accounts.get(*handle).is_some()),
            "empty"
        );
        let directory: usize = self.directory.shards.iter().map(HashMap::len).sum();
        assert_eq!(directory, accounts);
        let members: usize = self.places.iter().map(|(_, members)| members.len()).sum();
        assert_eq!(members, versions, "one membership for each version");
        for (place, members) in self.places.iter() {
            assert!(!members.is_empty(), "{place:?} without a member");
            assert!(members.capacity() <= 4 * members.len(), "room at {place:?}");
        }
        self.places.audit();
    }
}
