//! What the validator would answer: the banks there are, and for each
//! account the newest version that the start file or a recorded write gives
//! in a bank or its ancestors.
//!
//! It says [`Found::Unknown`] wherever the recording does not settle the
//! question, with the rules a module has to follow too (design 5.6):
//!
//! - A version holds beyond its own bank only while a later write would
//!   have been recorded ([`Watch`]). That an account does not exist holds
//!   beyond the bank it was read from only if its key is subscribed: any
//!   program can create it, in a transaction that was not selected.
//! - A bank of which a write may be missing is *damaged*: it was there
//!   before the recording, or records were lost before it was frozen.
//!   Nothing is known through it but what was read from it.
//!
//! Versions do not hold the data. [`Data`] says where it is in the files.

use {
    mev_api::wire::{
        AccountWriteView, BankEvent, BankEventKind, QueryReplyView, SubscribeView, TxCommitView,
    },
    std::collections::{HashMap, HashSet},
};

pub type Key = [u8; 32];
/// Slot and bank id.
pub type BankKey = (u64, u64);

/// Where the data of a version is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Data {
    /// Not recorded, or not all of it.
    Unknown,
    Empty,
    /// In a segment of the recording.
    Recording {
        segment: u32,
        offset: u64,
        len: u32,
    },
    /// In the start file, as `count` parts from `first` on.
    Start {
        first: u32,
        count: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    pub owner: Key,
    pub lamports: u64,
    pub executable: bool,
    pub data: Data,
    /// `commit_seq` of the write.
    seq: u64,
    /// What it was in its bank when that was frozen, and not only a write
    /// that was seen.
    read: bool,
}

impl Version {
    /// An account as it was read; `None` if it did not exist.
    pub fn read(account: Option<(Key, u64, bool, Data)>) -> Self {
        let (owner, lamports, executable, data) =
            account.unwrap_or(([0; 32], 0, false, Data::Empty));
        Self {
            owner,
            lamports,
            executable,
            data,
            seq: u64::MAX,
            read: true,
        }
    }

    /// The same, but it can have been written since without a record.
    pub fn stale(self) -> Self {
        Self {
            read: false,
            ..self
        }
    }
}

/// Which later writes of an account the recording has.
#[derive(Clone, Debug, Default)]
pub struct Watch {
    owners: HashSet<Key>,
    accounts: HashSet<Key>,
}

impl Watch {
    pub fn new(subscription: &SubscribeView<'_>) -> Self {
        Self {
            owners: subscription.owner_programs.iter().copied().collect(),
            accounts: subscription.accounts.iter().copied().collect(),
        }
    }

    /// The creation of an account that does not exist is there only if its
    /// key is subscribed.
    fn sees_creation(&self, key: &Key) -> bool {
        self.accounts.contains(key)
    }

    /// Every write of an account of a subscribed owner program is there, a
    /// close and a change of owner included. Of an account subscribed by
    /// its key that is so unless the validator writes such accounts
    /// without a record: fee payers of votes, vote accounts, sysvars.
    fn sees(&self, key: &Key, owner: &Key) -> bool {
        let silent = [
            solana_sdk_ids::system_program::ID,
            solana_sdk_ids::vote::ID,
            solana_sdk_ids::sysvar::ID,
        ];
        self.owners.contains(owner)
            || (self.accounts.contains(key) && !silent.iter().any(|id| id.as_array() == owner))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    Account(Version),
    Missing,
    Unknown,
}

/// The answer of [`Model::find`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub found: Found,
    /// Set if `found` is what the account was in this earlier slot and
    /// later writes would not have been recorded.
    pub stale: Option<u64>,
}

const UNKNOWN: Answer = Answer {
    found: Found::Unknown,
    stale: None,
};

#[derive(Clone, Debug, Default)]
pub struct Bank {
    pub parent: BankKey,
    pub frozen: bool,
    frozen_ns: u64,
    damaged: bool,
    versions: HashMap<Key, Version>,
}

#[derive(Clone, Debug)]
pub struct Model {
    pub watch: Watch,
    root: Option<BankKey>,
    /// The root and what descends from it; before there is a root, every
    /// bank heard of.
    banks: HashMap<BankKey, Bank>,
    /// As of the root, with the slot of each version.
    base: HashMap<Key, (Version, u64)>,
    /// A write of a slot up to this one may be missing in `base`.
    damaged_to: Option<u64>,
    /// Losses still to come, the next one last, and those going on: since
    /// and until when.
    losses: Vec<(u64, u64)>,
    open: Vec<(u64, u64)>,
}

impl Model {
    /// Knows nothing yet.
    pub fn new(watch: Watch) -> Self {
        Self {
            watch,
            root: None,
            banks: HashMap::new(),
            base: HashMap::new(),
            damaged_to: None,
            losses: Vec::new(),
            open: Vec::new(),
        }
    }

    /// With `root` as the root, and accounts still to be given with
    /// [`Self::give`].
    pub fn at(watch: Watch, root: BankKey, parent: BankKey) -> Self {
        let mut model = Self::new(watch);
        let bank = Bank {
            parent,
            frozen: true,
            ..Bank::default()
        };
        model.banks.insert(root, bank);
        model.root = Some(root);
        model
    }

    /// The losses of the recording, in order. A loss shows only with the
    /// next record of its ring. Known beforehand, it keeps the model from
    /// giving an account that was written in between.
    pub fn expect(&mut self, losses: &[(u64, u64)]) {
        self.losses = losses.iter().rev().copied().collect();
    }

    /// It is `now`. To be called before what happens then is taken in.
    pub fn pass(&mut self, now: u64) {
        while let Some(loss) = self.losses.pop_if(|(since, _)| *since <= now) {
            if loss.1 >= now {
                self.damage(loss.0);
                self.open.push(loss);
            }
        }
        self.open.retain(|(_, until)| *until >= now);
    }

    /// Starts over, as [`Self::new`], with the losses that are to come.
    pub fn forget(&mut self) {
        let fresh = Self::new(std::mem::take(&mut self.watch));
        let old = std::mem::replace(self, fresh);
        (self.losses, self.open) = (old.losses, old.open);
    }

    /// An account of the start file, known to be this in slot `as_of`.
    pub fn give(&mut self, key: Key, version: Version, as_of: u64) {
        self.base.insert(key, (version, as_of));
    }

    pub fn root(&self) -> Option<BankKey> {
        self.root
    }

    pub fn has(&self, bank: &BankKey) -> bool {
        self.banks.contains_key(bank)
    }

    pub fn bank(&self, bank: &BankKey) -> Option<&Bank> {
        self.banks.get(bank)
    }

    /// Every bank, in the order of slot and id.
    pub fn banks(&self) -> Vec<(BankKey, &Bank)> {
        let mut banks: Vec<_> = self.banks.iter().map(|(key, bank)| (*key, bank)).collect();
        banks.sort_unstable_by_key(|(key, _)| *key);
        banks
    }

    /// A bank that `GetBanks` listed. One that is not known was there
    /// before the recording.
    pub fn listed(&mut self, key: BankKey, parent: BankKey, frozen: bool) {
        self.banks.entry(key).or_insert_with(|| Bank {
            parent,
            frozen,
            damaged: true,
            ..Bank::default()
        });
    }

    /// The root that `GetBanks` named, if none is known yet.
    pub fn first_root(&mut self, root: BankKey) {
        if self.root.is_none() && self.banks.contains_key(&root) {
            self.advance(root);
        }
    }

    pub fn event(&mut self, event: &BankEvent) {
        let key = (event.prefix.slot, event.prefix.bank_id);
        let parent = (event.parent_slot, event.parent_bank_id);
        match event.kind() {
            Some(BankEventKind::Created) => {
                self.banks.insert(
                    key,
                    Bank {
                        parent,
                        damaged: !self.open.is_empty(),
                        ..Bank::default()
                    },
                );
            }
            Some(BankEventKind::Frozen) => {
                let bank = self.bank_or_unseen(key);
                bank.frozen = true;
                bank.frozen_ns = event.prefix.publish_ns;
            }
            Some(BankEventKind::Rooted) => self.advance(key),
            Some(BankEventKind::Discarded) if self.root != Some(key) => {
                self.banks.remove(&key);
            }
            // A dead bank stays until it is discarded or left behind.
            _ => {}
        }
    }

    /// One whose creation was not recorded may have earlier writes.
    fn bank_or_unseen(&mut self, key: BankKey) -> &mut Bank {
        self.banks.entry(key).or_insert_with(|| Bank {
            damaged: true,
            ..Bank::default()
        })
    }

    /// Records published after `since` are missing: every bank that was
    /// still written to then may lack a write.
    pub fn damage(&mut self, since: u64) {
        for bank in self.banks.values_mut() {
            if !bank.frozen || bank.frozen_ns > since {
                bank.damaged = true;
            }
        }
    }

    /// `offset_of` gives where in the recording some bytes of the record
    /// are.
    pub fn commit(&mut self, view: &TxCommitView<'_>, place: impl Fn(&[u8]) -> Data) {
        let prefix = view.fixed.prefix;
        let bank = self.bank_or_unseen((prefix.slot, prefix.bank_id));
        let mut written = HashSet::new();
        for write in view.writes() {
            written.insert(write.fixed.pubkey);
            store(bank, &write, prefix.commit_seq, &place);
        }
        if !view.fixed.writes_truncated() {
            return;
        }
        // Which writes are not in the record can be told from its message.
        let Some(body) = view.body() else {
            bank.damaged = true;
            return;
        };
        for (index, key) in body.keys().iter().enumerate() {
            if body.is_writable(index) == Some(true) && !written.contains(key) {
                let unknown = Version {
                    owner: [0; 32],
                    // Not closed, as far as is known.
                    lamports: 1,
                    executable: false,
                    data: Data::Unknown,
                    seq: prefix.commit_seq,
                    read: false,
                };
                put(bank, *key, unknown);
            }
        }
    }

    pub fn standalone(
        &mut self,
        bank: BankKey,
        seq: u64,
        write: &AccountWriteView<'_>,
        place: impl Fn(&[u8]) -> Data,
    ) {
        store(self.bank_or_unseen(bank), write, seq, &place);
    }

    /// The accounts of a recorded reply. Only what was read from a frozen
    /// bank is exact.
    pub fn reply(&mut self, view: &QueryReplyView<'_>, place: impl Fn(&[u8]) -> Data) {
        let fixed = &view.fixed;
        if !fixed.frozen() || fixed.bank_not_found() || fixed.bank_passed() {
            return;
        }
        let key = (fixed.prefix.slot, fixed.prefix.bank_id);
        let Some(root) = self.root else {
            return;
        };
        for account in view.accounts() {
            let write = &account.fixed;
            let version = if write.missing() {
                Version::read(None)
            } else {
                let data = data_of(&account, &place);
                Version::read(Some((
                    write.owner,
                    write.lamports,
                    write.executable(),
                    data,
                )))
            };
            if key.0 <= root.0 {
                // The recorder reads from the root, which can have moved on.
                let newer = self
                    .base
                    .get(&write.pubkey)
                    .is_some_and(|(_, slot)| *slot > key.0);
                if !newer {
                    self.base.insert(write.pubkey, (version, key.0));
                }
            } else if let Some(bank) = self.banks.get_mut(&key) {
                bank.versions.insert(write.pubkey, version);
            }
        }
    }

    /// `root` is the root now: its banks go into the base and everything
    /// that does not descend from it goes.
    fn advance(&mut self, root: BankKey) {
        self.bank_or_unseen(root).frozen = true;
        let mut chain = Vec::new();
        let mut at = root;
        while let Some(bank) = self.banks.get(&at)
            && !chain.contains(&at)
        {
            chain.push(at);
            if self.root == Some(at) {
                break;
            }
            at = bank.parent;
        }
        if self.root.is_none() || chain.last() != self.root.as_ref() {
            // What was between the old root and this chain is not known.
            self.damaged_to = self.damaged_to.max(Some(at.0));
        }
        for key in chain.iter().rev() {
            let Some(bank) = self.banks.get_mut(key) else {
                continue;
            };
            if std::mem::take(&mut bank.damaged) {
                self.damaged_to = self.damaged_to.max(Some(key.0));
            }
            for (account, version) in bank.versions.drain() {
                self.base.insert(account, (version, key.0));
            }
        }
        self.root = Some(root);
        let kept: HashSet<BankKey> = self
            .banks
            .keys()
            .copied()
            .filter(|key| self.descends(*key, root))
            .collect();
        self.banks.retain(|key, _| kept.contains(key));
    }

    /// Whether `bank` is `of` or descends from it.
    fn descends(&self, bank: BankKey, of: BankKey) -> bool {
        let mut at = bank;
        loop {
            if at == of {
                return true;
            }
            match self.banks.get(&at) {
                // Parents have lower slots, so this ends.
                Some(bank) if bank.parent.0 < at.0 => at = bank.parent,
                _ => return false,
            }
        }
    }

    /// The account `key` as of `bank`.
    pub fn find(&self, bank: BankKey, key: &Key) -> Answer {
        let mut at = bank;
        while let Some(current) = self.banks.get(&at) {
            if let Some(version) = current.versions.get(key) {
                if current.damaged && !version.read {
                    return UNKNOWN;
                }
                return self.judge(key, version, at.0, bank.0);
            }
            if current.damaged {
                return UNKNOWN;
            }
            if self.root == Some(at) {
                return match self.base.get(key) {
                    Some((version, slot)) => {
                        let whole = match self.damaged_to {
                            Some(to) => *slot > to || (*slot == to && version.read),
                            None => true,
                        };
                        if whole {
                            self.judge(key, version, *slot, bank.0)
                        } else {
                            UNKNOWN
                        }
                    }
                    None => UNKNOWN,
                };
            }
            if current.parent.0 >= at.0 {
                break;
            }
            at = current.parent;
        }
        UNKNOWN
    }

    fn judge(&self, key: &Key, version: &Version, slot: u64, asked: u64) -> Answer {
        let seen = if version.lamports == 0 {
            self.watch.sees_creation(key)
        } else {
            self.watch.sees(key, &version.owner)
        };
        let sure = seen || (version.read && slot == asked);
        let found = if version.lamports == 0 {
            Found::Missing
        } else if version.data == Data::Unknown {
            return UNKNOWN;
        } else {
            Found::Account(*version)
        };
        Answer {
            found,
            stale: (!sure).then_some(slot),
        }
    }

    /// Every account there is something to say about as of the root, in
    /// the order of their keys.
    pub fn known(&self) -> Vec<(Key, Answer)> {
        let Some(root) = self.root else {
            return Vec::new();
        };
        let mut known: Vec<_> = self
            .base
            .keys()
            .map(|key| (*key, self.find(root, key)))
            .collect();
        known.sort_unstable_by_key(|(key, _)| *key);
        known
    }
}

/// The whole data of an account, if the record has it.
fn data_of(account: &AccountWriteView<'_>, place: &impl Fn(&[u8]) -> Data) -> Data {
    let fixed = &account.fixed;
    if fixed.data_len == 0 {
        Data::Empty
    } else if fixed.data_omitted() || !fixed.data_complete() {
        Data::Unknown
    } else {
        place(account.data())
    }
}

fn store(bank: &mut Bank, write: &AccountWriteView<'_>, seq: u64, place: &impl Fn(&[u8]) -> Data) {
    let version = Version {
        owner: write.fixed.owner,
        lamports: write.fixed.lamports,
        executable: write.fixed.executable(),
        data: data_of(write, place),
        seq,
        read: false,
    };
    put(bank, write.fixed.pubkey, version);
}

/// Keeps the write with the higher `commit_seq`.
fn put(bank: &mut Bank, key: Key, version: Version) {
    let newest = bank.versions.entry(key).or_insert(version);
    if version.seq >= newest.seq {
        *newest = version;
    }
}
