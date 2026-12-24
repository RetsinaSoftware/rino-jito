//! Reads for the query channel of the out-of-process MEV module (design
//! 5.7): the banks in bank forks for `GetBanks`, accounts as of one bank
//! for `GetAccounts`, and the accounts that banks stored for
//! `GetChangedAccounts`.
//!
//! These run on the validator's `mevQuery` thread, never on a commit or
//! replay thread, and are built so that this thread cannot hold up those:
//!
//! - The bank forks lock is read-locked only to copy `Arc`s out. No account
//!   is read and nothing is waited for under it.
//! - Accounts are loaded with
//!   [`AccountsDb::load_without_caching`](solana_accounts_db::accounts_db::AccountsDb::load_without_caching):
//!   a bulk read fills neither the read cache nor the in-memory part of a
//!   disk-backed index, which transaction loading relies on.
//! - The current root is read from [`SharableBanks`], without a lock.
//!
//! # Why a read is checked against the root afterwards
//!
//! A load as of bank F finds a version only in F's own ancestors. Once the
//! root has left F's chain, by passing F or by moving to another fork, a
//! newer rooted version of an account can be flushed and the version that F
//! sees cleaned. The load from F then finds nothing, and an account that is
//! alive would be reported as missing.
//!
//! So after all keys are read, [`QueryReader::accounts`] checks that the
//! current root is F itself or one of F's ancestors, by slot and bank id.
//! The slot alone is not enough: the root can move to another fork at a
//! lower slot than F. Bank forks publishes a new root in [`SharableBanks`]
//! before it squashes it, and only a squashed root lets versions be
//! cleaned. A root that is still on F's chain after the read was therefore
//! on it during the whole read, and every version cleaned until then was
//! replaced by one that F sees as well.
//!
//! # Which accounts banks stored (`GetChangedAccounts`)
//!
//! [`QueryReader::changed`] lists the accounts that every bank above a slot
//! L stored, or that one bank stored, and that one of the request's owner
//! programs owns. It reads the write cache: each bank's `SlotCache` holds
//! exactly what that bank stored, and nothing else is read.
//!
//! A bank above L is either rooted, and then known to the write cache as
//! an unflushed root, or still in bank forks. The two are copied in a
//! fixed order:
//!
//! 1. bank forks: every `Arc<Bank>` and the root, in one read lock;
//! 2. the unflushed roots, under their own read lock;
//! 3. both locks released, the two are merged by bank id, and then the
//!    `Arc<SlotCache>` of every bank is taken.
//!
//! `set_root` squashes, which is what adds the new roots to the write
//! cache, and prunes, all under the write lock of bank forks. So a bank
//! that is rooted between the two copies is in the first as a bank and in
//! the second as a root. Copied the other way round, such a bank would be
//! in neither: not yet a root in the first copy, already pruned from bank
//! forks in the second.
//!
//! The answer never lists less than there is without saying so:
//!
//! - **The rooted part.** Roots are flushed in the order of their slots,
//!   lowest first. If L itself is among the copied roots, every root above
//!   it still was one as well. If L is at or above the root of the first
//!   copy, no rooted bank is above L. In every other case some root above
//!   L may have been flushed already, and the answer is
//!   [`ChangedRead::NotAvailable`]. The highest flushed root is not
//!   consulted: it is set only after a whole flush.
//! - **A slot cache that is gone when it is taken.** The bank was rooted
//!   and flushed in the meantime, so the answer is `NotAvailable`. The one
//!   exception is a bank of which the current root's own ancestors show
//!   that it can never be rooted; it is named as discarded.
//! - **A bank that is not frozen** still stores. It is named without
//!   accounts, to be asked for again by id once it is frozen. This is read
//!   from the slot cache, which is marked when the bank has stored its last
//!   account, and not from the bank, whose answer waits for a freeze in
//!   progress.
//!
//! A slot cache that was taken stays complete: a flush or a purge removes
//! it from the write cache's map and changes nothing in it. Holding it
//! keeps its memory, which counts toward the write cache's size, so
//! [`Changed`] is dropped by its user within a fixed time.

use {
    super::lifecycle::{BankIds, on_chain_of},
    crate::{
        bank::Bank,
        bank_forks::{BankForks, SharableBanks},
    },
    solana_account::{AccountSharedData, ReadableAccount},
    solana_accounts_db::{SlotCache, accounts_db::AccountsDb, bank_id::BankId},
    solana_clock::Slot,
    solana_pubkey::Pubkey,
    std::{
        collections::BTreeMap,
        sync::{Arc, PoisonError, RwLock},
    },
};

/// One bank in bank forks, as `GetBanks` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BankEntry {
    pub slot: Slot,
    pub bank_id: u64,
    /// The bank's own slot and id if it has no parent to name: the root a
    /// validator started from.
    pub parent_slot: Slot,
    pub parent_bank_id: u64,
    pub frozen: bool,
}

/// Bank forks at one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Banks {
    /// Slot and bank id of the root.
    pub root: (Slot, u64),
    /// Every bank in bank forks, the root included, in no order.
    pub banks: Vec<BankEntry>,
}

/// The answer to a read of accounts.
#[derive(Debug)]
pub enum AccountsRead {
    /// No such bank in bank forks, by slot and bank id.
    BankNotFound,
    /// The bank was read, but by the end the root was neither that bank nor
    /// one of its ancestors: what was read may lack accounts that exist,
    /// and none of it is reported. `data_bytes` is the account data that
    /// was read before that.
    BankPassed {
        slot: Slot,
        bank_id: u64,
        data_bytes: usize,
    },
    Accounts(Accounts),
}

/// Accounts as of one bank.
#[derive(Debug)]
pub struct Accounts {
    pub slot: Slot,
    pub bank_id: u64,
    /// Whether the bank was frozen before the first account was read. Then
    /// the accounts are one consistent state; otherwise each is merely no
    /// older than the start of the read.
    pub frozen: bool,
    /// One per key, in the order of the keys; `None` for an account that
    /// does not exist in the bank. Shorter than the keys if the byte budget
    /// ran out: see [`Accounts::is_complete`].
    pub accounts: Vec<Option<AccountSharedData>>,
    keys: usize,
}

impl Accounts {
    /// Whether every key was read. Otherwise the byte budget ended the read
    /// after `accounts.len()` keys.
    pub fn is_complete(&self) -> bool {
        self.accounts.len() == self.keys
    }
}

/// A point in a read at which a test changes the world.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Before the key with this index is loaded.
    BeforeKey(usize),
    /// After the last key, before the root is checked.
    BeforeRootCheck,
}

/// Which banks [`QueryReader::changed`] is asked about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangedScope {
    /// Every bank with a slot above this one, rooted or in bank forks.
    FromSlot(Slot),
    /// One bank, by slot and bank id.
    Bank { slot: Slot, bank_id: u64 },
}

/// What [`QueryReader::changed`] says of one bank.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangedState {
    /// The bank was frozen when its slot cache was taken: its accounts are
    /// all it ever stores.
    Frozen,
    /// The bank still stores: no account of it is listed.
    NotFrozen,
    /// The bank's slot cache is gone and the bank can never be rooted.
    Discarded,
    /// Asked for by id: no slot cache of this bank, at this slot.
    Gone,
}

/// One bank of a [`Changed`].
#[derive(Debug)]
pub struct ChangedBank {
    pub slot: Slot,
    pub bank_id: u64,
    /// Whether the bank was a root in either copy. Always `false` for a
    /// bank asked for by id.
    pub rooted: bool,
    pub state: ChangedState,
    /// Kept for a frozen bank only.
    cache: Option<Arc<SlotCache>>,
}

/// One account that a bank stored: as stored last, without its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChangedAccount {
    pub key: Pubkey,
    pub owner: Pubkey,
    /// 0 for an account that the bank closed: it is stored as an empty
    /// account of the system program, so it is only listed for that owner.
    pub lamports: u64,
    pub data_len: usize,
}

/// The banks of one `GetChangedAccounts` with their slot caches. Dropping
/// it lets go of the caches.
#[derive(Debug)]
pub struct Changed {
    /// Slot and bank id of the root: for [`ChangedScope::FromSlot`] the
    /// one of the bank forks copy, else the current one.
    pub root: (Slot, u64),
    /// By slot, then by bank id.
    banks: Vec<ChangedBank>,
    /// Sorted.
    owners: Vec<Pubkey>,
}

impl Changed {
    pub fn banks(&self) -> &[ChangedBank] {
        &self.banks
    }

    /// Replaces `out` with the accounts that bank `index` stored and that
    /// one of the owner programs owns now, by key. An account that the
    /// bank closed or gave to another owner is not among them. Nothing for
    /// a bank that is not [`ChangedState::Frozen`].
    ///
    /// Reads the slot cache taken by [`QueryReader::changed`] and nothing
    /// else, so a flush or a purge since then does not change the result.
    pub fn accounts(&self, index: usize, out: &mut Vec<ChangedAccount>) {
        out.clear();
        let Some(cache) = self.banks.get(index).and_then(|bank| bank.cache.as_ref()) else {
            return;
        };
        for entry in cache.iter() {
            let account = &entry.value().account;
            if self.owners.binary_search(account.owner()).is_ok() {
                out.push(ChangedAccount {
                    key: *entry.key(),
                    owner: *account.owner(),
                    lamports: account.lamports(),
                    data_len: account.data().len(),
                });
            }
        }
        out.sort_unstable_by_key(|account| account.key);
    }
}

/// The answer to [`QueryReader::changed`].
#[derive(Debug)]
pub enum ChangedRead {
    /// The banks above the slot cannot be listed completely: a rooted one
    /// may have left the write cache. Nothing is listed.
    NotAvailable {
        /// The root of the bank forks copy.
        root: (Slot, u64),
    },
    Changed(Changed),
}

/// A point in [`QueryReader::changed`] at which a test changes the world.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChangedStep {
    /// After bank forks was copied, before the unflushed roots are.
    BetweenCopies,
    /// After both copies, before the slot caches are taken.
    BeforeCaches,
}

/// Whether `bank`, whose slot cache is gone, can never be rooted, going by
/// the current `root` alone. `false` whenever that cannot be told: for the
/// root itself and its ancestors, which were flushed, for a bank above the
/// root, and for a bank below the lowest ancestor the root knows of.
fn discarded(bank: &Bank, root: &Bank) -> bool {
    let (slot, bank_id) = (bank.slot(), bank.bank_id());
    if root.bank_id() == bank_id || on_chain_of(root, slot, bank_id) {
        return false;
    }
    // The root's ancestors name every bank of its chain from their lowest
    // slot on, and `bank` is not one of them.
    root.slot() >= slot
        && root
            .ancestors
            .min_slot()
            .is_some_and(|lowest| lowest <= slot)
}

/// Serves the reads of the query channel. Cheap to clone.
#[derive(Clone)]
pub struct QueryReader {
    bank_forks: Arc<RwLock<BankForks>>,
    sharable_banks: SharableBanks,
    accounts_db: Arc<AccountsDb>,
}

impl QueryReader {
    pub fn new(bank_forks: Arc<RwLock<BankForks>>) -> Self {
        let sharable_banks = bank_forks
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .sharable_banks();
        // One database for every bank of the process.
        let accounts_db = Arc::clone(&sharable_banks.root().rc.accounts.accounts_db);
        Self {
            bank_forks,
            sharable_banks,
            accounts_db,
        }
    }

    /// The banks of `scope` with what each stored, for the accounts that
    /// one of `owners` owns. See the module documentation for the order of
    /// the copies and for when the answer is not available.
    ///
    /// No lock is held when this returns, and none while the accounts of
    /// the answer are read.
    pub fn changed(&self, scope: ChangedScope, owners: &[Pubkey]) -> ChangedRead {
        self.changed_with(scope, owners, |_| ())
    }

    pub(crate) fn changed_with(
        &self,
        scope: ChangedScope,
        owners: &[Pubkey],
        step: impl FnMut(ChangedStep),
    ) -> ChangedRead {
        let mut owners = owners.to_vec();
        owners.sort_unstable();
        owners.dedup();
        match scope {
            ChangedScope::FromSlot(from) => self.changed_from(from, owners, step),
            ChangedScope::Bank { slot, bank_id } => {
                let root = self.sharable_banks.root();
                let cache = self
                    .accounts_db
                    .accounts_cache
                    .bank_cache(BankId::new(bank_id))
                    .filter(|cache| cache.slot() == slot);
                // Before any account is read: a cache that is frozen now
                // does not change any more.
                let state = match &cache {
                    None => ChangedState::Gone,
                    Some(cache) if cache.is_frozen() => ChangedState::Frozen,
                    Some(_) => ChangedState::NotFrozen,
                };
                ChangedRead::Changed(Changed {
                    root: (root.slot(), u64::from(root.bank_id())),
                    banks: vec![ChangedBank {
                        slot,
                        bank_id,
                        rooted: false,
                        state,
                        cache: cache.filter(|_| state == ChangedState::Frozen),
                    }],
                    owners,
                })
            }
        }
    }

    fn changed_from(
        &self,
        from: Slot,
        owners: Vec<Pubkey>,
        mut step: impl FnMut(ChangedStep),
    ) -> ChangedRead {
        // First copy: bank forks, every bank and the root in one read.
        let (root, forks): (Arc<Bank>, Vec<Arc<Bank>>) = {
            let bank_forks = self
                .bank_forks
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            (
                bank_forks.root_bank(),
                bank_forks
                    .banks()
                    .values()
                    .map(|bank| bank.clone_without_scheduler())
                    .collect(),
            )
        };
        let root_ids = (root.slot(), u64::from(root.bank_id()));
        step(ChangedStep::BetweenCopies);
        // Second copy: the rooted banks that still have a slot cache.
        let roots = self.accounts_db.accounts_cache.unflushed_roots();
        step(ChangedStep::BeforeCaches);

        // The rooted part is complete if `from` is still an unflushed root
        // (roots are flushed lowest first), or if no root is above it.
        let rooted_complete =
            from >= root.slot() || roots.iter().any(|(_bank_id, slot)| *slot == from);
        if !rooted_complete {
            return ChangedRead::NotAvailable { root: root_ids };
        }

        // Merged by bank id: slot, whether rooted, and the bank if it was
        // in bank forks.
        let mut merged: BTreeMap<u64, (Slot, bool, Option<Arc<Bank>>)> = BTreeMap::new();
        for (bank_id, slot) in roots {
            if slot > from {
                merged.insert(u64::from(bank_id), (slot, true, None));
            }
        }
        for bank in forks {
            if bank.slot() > from {
                let is_root = bank.bank_id() == root.bank_id();
                let entry =
                    merged
                        .entry(u64::from(bank.bank_id()))
                        .or_insert((bank.slot(), is_root, None));
                entry.2 = Some(bank);
            }
        }

        // Every slot cache is taken before anything is read. The banks are
        // still held, so none of them is purged for being dropped here.
        let mut current_root = None;
        let mut banks = Vec::with_capacity(merged.len());
        for (bank_id, (slot, rooted, bank)) in &merged {
            let cache = self
                .accounts_db
                .accounts_cache
                .bank_cache(BankId::new(*bank_id))
                .filter(|cache| cache.slot() == *slot);
            let state = match &cache {
                Some(cache) if cache.is_frozen() => ChangedState::Frozen,
                Some(_) => ChangedState::NotFrozen,
                None => {
                    let is_discarded = !rooted
                        && bank.as_deref().is_some_and(|bank| {
                            let current =
                                current_root.get_or_insert_with(|| self.sharable_banks.root());
                            discarded(bank, current)
                        });
                    if !is_discarded {
                        // Rooted and flushed since it was copied.
                        return ChangedRead::NotAvailable { root: root_ids };
                    }
                    ChangedState::Discarded
                }
            };
            banks.push(ChangedBank {
                slot: *slot,
                bank_id: *bank_id,
                rooted: *rooted,
                state,
                cache: cache.filter(|_| state == ChangedState::Frozen),
            });
        }
        drop(merged);
        banks.sort_unstable_by_key(|bank| (bank.slot, bank.bank_id));
        ChangedRead::Changed(Changed {
            root: root_ids,
            banks,
            owners,
        })
    }

    /// The root and every bank in bank forks, from one read of it.
    pub fn banks(&self) -> Banks {
        let (root, banks): (Arc<Bank>, Vec<Arc<Bank>>) = {
            let bank_forks = self
                .bank_forks
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            (
                bank_forks.root_bank(),
                bank_forks
                    .banks()
                    .values()
                    .map(|bank| bank.clone_without_scheduler())
                    .collect(),
            )
        };
        // The lock is released: `is_frozen` waits for a freeze in progress.
        Banks {
            root: (root.slot(), u64::from(root.bank_id())),
            banks: banks.iter().map(|bank| entry_of(bank)).collect(),
        }
    }

    /// Reads `keys` as of `bank` (slot and bank id), or as of the current
    /// root with `None`.
    ///
    /// The read stops early once the data of the accounts read exceeds
    /// `max_data_bytes`; the account that crosses the limit is still
    /// included, so at least one key is always read.
    ///
    /// Nothing is reported unless, after the last key was read, the current
    /// root is the bank itself or one of its ancestors (see the module
    /// documentation). In particular no account is reported as missing
    /// before that check.
    pub fn accounts(
        &self,
        bank: Option<(Slot, u64)>,
        keys: &[Pubkey],
        max_data_bytes: usize,
    ) -> AccountsRead {
        self.accounts_with(bank, keys, max_data_bytes, |_| ())
    }

    pub(crate) fn accounts_with(
        &self,
        bank: Option<(Slot, u64)>,
        keys: &[Pubkey],
        max_data_bytes: usize,
        mut step: impl FnMut(Step),
    ) -> AccountsRead {
        let bank = match bank {
            None => self.sharable_banks.root(),
            Some((slot, bank_id)) => {
                // The guard is dropped at the end of this statement.
                let found = self
                    .bank_forks
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(slot);
                match found {
                    Some(bank) if u64::from(bank.bank_id()) == bank_id => bank,
                    _ => return AccountsRead::BankNotFound,
                }
            }
        };
        let (slot, bank_id) = (bank.slot(), u64::from(bank.bank_id()));
        // Before the first load: a bank that is frozen now does not change
        // while it is read.
        let frozen = bank.is_frozen();

        let accounts_db = &bank.rc.accounts.accounts_db;
        let mut accounts = Vec::with_capacity(keys.len());
        let mut data_bytes = 0usize;
        for (index, key) in keys.iter().enumerate() {
            if data_bytes > max_data_bytes {
                break;
            }
            step(Step::BeforeKey(index));
            let account = accounts_db
                .load_without_caching(&bank.ancestors, key)
                .map(|(account, _slot)| account);
            if let Some(account) = &account {
                data_bytes = data_bytes.saturating_add(account.data().len());
            }
            accounts.push(account);
        }

        step(Step::BeforeRootCheck);
        let root = self.sharable_banks.root();
        if !on_chain_of(&bank, root.slot(), root.bank_id()) {
            return AccountsRead::BankPassed {
                slot,
                bank_id,
                data_bytes,
            };
        }
        AccountsRead::Accounts(Accounts {
            slot,
            bank_id,
            frozen,
            accounts,
            keys: keys.len(),
        })
    }
}

fn entry_of(bank: &Bank) -> BankEntry {
    let (slot, bank_id) = (bank.slot(), u64::from(bank.bank_id()));
    let (parent_slot, parent_bank_id) = BankIds::of(bank)
        .map(|ids| (ids.parent_slot, ids.parent_bank_id))
        .unwrap_or((slot, bank_id));
    BankEntry {
        slot,
        bank_id,
        parent_slot,
        parent_bank_id,
        frozen: bank.is_frozen(),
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
mod tests {
    use {
        super::*, crate::genesis_utils::create_genesis_config, solana_leader_schedule::SlotLeader,
        solana_native_token::LAMPORTS_PER_SOL, std::collections::HashMap,
    };

    struct Fixture {
        forks: Arc<RwLock<BankForks>>,
        reader: QueryReader,
        owner: Pubkey,
    }

    impl Fixture {
        /// Bank forks with the root at slot 0, not yet frozen.
        fn new() -> Self {
            let genesis = create_genesis_config(LAMPORTS_PER_SOL);
            let forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis.genesis_config));
            let reader = QueryReader::new(Arc::clone(&forks));
            Self {
                forks,
                reader,
                owner: Pubkey::new_unique(),
            }
        }

        fn root(&self) -> Arc<Bank> {
            self.forks.read().unwrap().root_bank()
        }

        fn child(&self, parent: &Arc<Bank>, slot: Slot) -> Arc<Bank> {
            let bank = Bank::new_from_parent(Arc::clone(parent), SlotLeader::default(), slot);
            self.forks
                .write()
                .unwrap()
                .insert(bank)
                .clone_without_scheduler()
        }

        fn store(&self, bank: &Bank, key: &Pubkey, lamports: u64) {
            let account = AccountSharedData::new_with_data(lamports, vec![7; 4], &self.owner);
            bank.store_account(key, &account);
        }

        /// Makes `slot` the root, then flushes the write cache and cleans:
        /// what a running validator does in the background after a root.
        fn root_flush_and_clean(&self, slot: Slot) {
            let removed = self.forks.write().unwrap().set_root(slot, None, None);
            drop(removed);
            let accounts_db = &self.root().rc.accounts.accounts_db;
            accounts_db.flush_accounts_cache(true, Some(slot));
            accounts_db.clean_accounts_for_tests();
        }
    }

    fn ids(bank: &Bank) -> (Slot, u64) {
        (bank.slot(), u64::from(bank.bank_id()))
    }

    fn lamports(read: AccountsRead) -> Vec<Option<u64>> {
        match read {
            AccountsRead::Accounts(read) => read
                .accounts
                .iter()
                .map(|account| account.as_ref().map(|account| account.lamports()))
                .collect(),
            other => panic!("not read: {other:?}"),
        }
    }

    #[test]
    fn accounts_are_read_as_of_the_named_bank() {
        let fixture = Fixture::new();
        let bank0 = fixture.root();
        let (a, b, never) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        fixture.store(&bank0, &a, 10);
        bank0.freeze();
        let bank1 = fixture.child(&bank0, 1);
        fixture.store(&bank1, &a, 11);
        fixture.store(&bank1, &b, 21);
        bank1.freeze();
        // Another bank on another fork, and one that is still open.
        let bank2 = fixture.child(&bank0, 2);
        fixture.store(&bank2, &a, 12);
        let keys = [a, b, never];

        let read = |bank: &Bank| fixture.reader.accounts(Some(ids(bank)), &keys, usize::MAX);
        assert_eq!(lamports(read(&bank0)), [Some(10), None, None]);
        assert_eq!(lamports(read(&bank1)), [Some(11), Some(21), None]);
        assert_eq!(lamports(read(&bank2)), [Some(12), None, None]);
        // `None` is the root.
        let at_root = fixture.reader.accounts(None, &keys, usize::MAX);
        assert_eq!(lamports(at_root), [Some(10), None, None]);

        let AccountsRead::Accounts(frozen) = read(&bank1) else {
            panic!("not read");
        };
        assert_eq!((frozen.slot, frozen.bank_id), ids(&bank1));
        assert!(frozen.frozen && frozen.is_complete());
        let AccountsRead::Accounts(open) = read(&bank2) else {
            panic!("not read");
        };
        assert!(!open.frozen);

        // A bank is named by slot and id: another id at a known slot, or an
        // unknown slot, is not found.
        let (slot1, id1) = ids(&bank1);
        for bank in [(slot1, id1 + 100), (9, id1)] {
            assert!(matches!(
                fixture.reader.accounts(Some(bank), &keys, usize::MAX),
                AccountsRead::BankNotFound
            ));
        }
    }

    #[test]
    fn a_read_stops_after_the_account_that_crosses_the_byte_budget() {
        let fixture = Fixture::new();
        let bank0 = fixture.root();
        let keys: Vec<Pubkey> = (0..4).map(|_| Pubkey::new_unique()).collect();
        for key in &keys {
            // Four bytes of data each.
            fixture.store(&bank0, key, 1);
        }
        bank0.freeze();
        let read = |budget| match fixture.reader.accounts(None, &keys, budget) {
            AccountsRead::Accounts(read) => (read.accounts.len(), read.is_complete()),
            other => panic!("not read: {other:?}"),
        };
        assert_eq!(read(0), (1, false));
        assert_eq!(read(3), (1, false));
        assert_eq!(read(4), (2, false));
        assert_eq!(read(11), (3, false));
        assert_eq!(read(12), (4, true));
        assert_eq!(read(usize::MAX), (4, true));
    }

    #[test]
    fn banks_lists_bank_forks_with_parents_by_id() {
        let fixture = Fixture::new();
        let bank0 = fixture.root();
        bank0.freeze();
        let bank1 = fixture.child(&bank0, 1);
        bank1.freeze();
        let bank2 = fixture.child(&bank1, 2);
        let bank3 = fixture.child(&bank0, 3);

        let banks = fixture.reader.banks();
        assert_eq!(banks.root, ids(&bank0));
        let by_id: HashMap<u64, BankEntry> = banks
            .banks
            .iter()
            .map(|entry| (entry.bank_id, *entry))
            .collect();
        assert_eq!(by_id.len(), 4);
        let entry = |bank: &Bank, parent: &Bank, frozen| BankEntry {
            slot: bank.slot(),
            bank_id: u64::from(bank.bank_id()),
            parent_slot: parent.slot(),
            parent_bank_id: u64::from(parent.bank_id()),
            frozen,
        };
        // The startup root has no parent to name and names itself.
        assert_eq!(by_id[&ids(&bank0).1], entry(&bank0, &bank0, true));
        assert_eq!(by_id[&ids(&bank1).1], entry(&bank1, &bank0, true));
        assert_eq!(by_id[&ids(&bank2).1], entry(&bank2, &bank1, false));
        assert_eq!(by_id[&ids(&bank3).1], entry(&bank3, &bank0, false));

        // After a root advance: the new root, and what descends from it.
        let _removed = fixture.forks.write().unwrap().set_root(1, None, None);
        let banks = fixture.reader.banks();
        assert_eq!(banks.root, ids(&bank1));
        let mut listed: Vec<u64> = banks.banks.iter().map(|entry| entry.bank_id).collect();
        listed.sort_unstable();
        assert_eq!(listed, [ids(&bank1).1, ids(&bank2).1]);
        let root = banks
            .banks
            .iter()
            .find(|entry| entry.bank_id == ids(&bank1).1)
            .unwrap();
        assert_eq!(*root, entry(&bank1, &bank0, true));
    }

    /// Acceptance test 1 of the pool cache design, B1: a key rewritten and
    /// flushed while F is read.
    ///
    /// F is frozen and holds `key`. During the read, a child of F rewrites
    /// the key and becomes the root; the write cache is flushed and the
    /// version that F sees is cleaned. A load from F then finds nothing, so
    /// without the check the reply would call a live account missing.
    #[test]
    fn a_key_rewritten_and_flushed_during_the_read_is_not_reported_missing() {
        let fixture = Fixture::new();
        let bank0 = fixture.root();
        bank0.freeze();
        let f = fixture.child(&bank0, 1);
        let (first, key) = (Pubkey::new_unique(), Pubkey::new_unique());
        fixture.store(&f, &first, 5);
        fixture.store(&f, &key, 6);
        f.freeze();
        let child = fixture.child(&f, 2);

        let mut steps = Vec::new();
        let read = fixture
            .reader
            .accounts_with(Some(ids(&f)), &[first, key], usize::MAX, |step| {
                steps.push(step);
                if step == Step::BeforeKey(1) {
                    fixture.store(&child, &key, 7);
                    child.freeze();
                    fixture.root_flush_and_clean(2);
                    // The hazard is real: the account is alive, and F no
                    // longer finds it.
                    assert_eq!(child.get_account(&key).unwrap().lamports(), 7);
                    assert_eq!(f.get_account(&key), None);
                }
            });
        assert_eq!(
            steps,
            [
                Step::BeforeKey(0),
                Step::BeforeKey(1),
                Step::BeforeRootCheck
            ]
        );
        match read {
            AccountsRead::BankPassed { slot, bank_id, .. } => {
                assert_eq!((slot, bank_id), ids(&f))
            }
            other => panic!("a live account was reported as {:?}", lamports(other)),
        }

        // Asked again with the newer bank, the account is there.
        let again = fixture
            .reader
            .accounts(Some(ids(&child)), &[first, key], usize::MAX);
        assert_eq!(lamports(again), [Some(5), Some(7)]);
    }

    /// Acceptance test 2 of the pool cache design, B1: the root moving to
    /// another fork at a lower slot than F during a read.
    ///
    /// F is at slot 3 on one fork and sees `key` as stored in slot 0. During
    /// the read the root moves to slot 2 on another fork, where the key was
    /// rewritten; after the flush the version of slot 0 is cleaned. The new
    /// root's slot is below F's, so a check of the slot alone would pass.
    #[test]
    fn a_root_on_another_fork_at_a_lower_slot_is_not_taken_for_an_ancestor() {
        let fixture = Fixture::new();
        let bank0 = fixture.root();
        let key = Pubkey::new_unique();
        fixture.store(&bank0, &key, 5);
        bank0.freeze();
        let bank1 = fixture.child(&bank0, 1);
        bank1.freeze();
        let f = fixture.child(&bank1, 3);
        f.freeze();
        let other = fixture.child(&bank0, 2);
        fixture.store(&other, &key, 9);
        other.freeze();
        assert_eq!(f.get_account(&key).unwrap().lamports(), 5);

        let read = fixture
            .reader
            .accounts_with(Some(ids(&f)), &[key], usize::MAX, |step| {
                if step == Step::BeforeKey(0) {
                    fixture.root_flush_and_clean(2);
                    assert!(fixture.root().slot() < f.slot());
                    // The hazard is real: F no longer finds its version.
                    assert_eq!(f.get_account(&key), None);
                }
            });
        match read {
            AccountsRead::BankPassed { slot, bank_id, .. } => {
                assert_eq!((slot, bank_id), ids(&f))
            }
            other => panic!("a live account was reported as {:?}", lamports(other)),
        }
    }

    /// The root moving along F's own chain up to F does not fail the check,
    /// and neither does a read at the root; the root moving past F does.
    #[test]
    fn the_root_check_passes_up_to_the_bank_itself_only() {
        let fixture = Fixture::new();
        let bank0 = fixture.root();
        let key = Pubkey::new_unique();
        fixture.store(&bank0, &key, 5);
        bank0.freeze();
        let bank1 = fixture.child(&bank0, 1);
        bank1.freeze();
        let f = fixture.child(&bank1, 2);
        fixture.store(&f, &key, 6);
        f.freeze();
        let child = fixture.child(&f, 3);
        child.freeze();

        let read_while_rooting = |slot: Slot| {
            fixture
                .reader
                .accounts_with(Some(ids(&f)), &[key], usize::MAX, |step| {
                    if step == Step::BeforeRootCheck {
                        fixture.root_flush_and_clean(slot);
                    }
                })
        };
        // An ancestor of F becomes the root, then F itself.
        assert_eq!(lamports(read_while_rooting(1)), [Some(6)]);
        assert_eq!(lamports(read_while_rooting(2)), [Some(6)]);
        let at_root = fixture.reader.accounts(None, &[key], usize::MAX);
        assert_eq!(lamports(at_root), [Some(6)]);
        // A descendant of F becomes the root.
        assert!(matches!(
            read_while_rooting(3),
            AccountsRead::BankPassed { .. }
        ));
    }

    /// F and its parent are dumped while F is read, a bank at the
    /// parent's slot replaces it, rewrites the keys, and is rooted or not.
    #[test]
    fn a_chain_dumped_and_replaced_during_the_read_is_still_read_as_it_was() {
        for root_replacement in [false, true] {
            let fixture = Fixture::new();
            let bank0 = fixture.root();
            let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
            fixture.store(&bank0, &a, 1);
            bank0.freeze();
            let p = fixture.child(&bank0, 1);
            fixture.store(&p, &a, 5);
            fixture.store(&p, &b, 6);
            p.freeze();
            let f = fixture.child(&p, 2);
            f.freeze();
            let f_ids = ids(&f);
            let keep = std::cell::RefCell::new(Some((p, f)));
            let read = fixture
                .reader
                .accounts_with(Some(f_ids), &[a, b], usize::MAX, |step| {
                    if step == Step::BeforeKey(0) {
                        // Only the reader holds F from here on.
                        drop(keep.borrow_mut().take());
                        let (gone, removed) = fixture
                            .forks
                            .write()
                            .unwrap()
                            .dump_slots([2u64, 1].iter(), false);
                        bank0.mark_banks_removed(&gone);
                        drop(removed);
                        let p2 = fixture.child(&bank0, 1);
                        fixture.store(&p2, &a, 50);
                        fixture.store(&p2, &b, 60);
                        p2.freeze();
                        if root_replacement {
                            fixture.root_flush_and_clean(1);
                        }
                    }
                });
            if root_replacement {
                assert!(matches!(read, AccountsRead::BankPassed { .. }), "{read:?}");
            } else {
                assert_eq!(lamports(read), [Some(5), Some(6)]);
            }
            assert!(matches!(
                fixture.reader.accounts(Some(f_ids), &[a], usize::MAX),
                AccountsRead::BankNotFound
            ));
        }
    }

    // ---------------------------------------------------- GetChangedAccounts

    /// `(slot, bank id, rooted, state)` of every bank of a reply.
    fn named(read: &ChangedRead) -> Vec<(Slot, u64, bool, ChangedState)> {
        match read {
            ChangedRead::Changed(changed) => changed
                .banks()
                .iter()
                .map(|bank| (bank.slot, bank.bank_id, bank.rooted, bank.state))
                .collect(),
            other => panic!("not available: {other:?}"),
        }
    }

    /// `(key, lamports)` of what every bank of a reply lists.
    fn listed(read: &ChangedRead) -> Vec<Vec<(Pubkey, u64)>> {
        match read {
            ChangedRead::Changed(changed) => (0..changed.banks().len())
                .map(|index| {
                    let mut accounts = Vec::new();
                    changed.accounts(index, &mut accounts);
                    accounts
                        .iter()
                        .map(|account| (account.key, account.lamports))
                        .collect()
                })
                .collect(),
            other => panic!("not available: {other:?}"),
        }
    }

    fn sorted(mut accounts: Vec<(Pubkey, u64)>) -> Vec<(Pubkey, u64)> {
        accounts.sort_unstable();
        accounts
    }

    /// The chain 0-1-2-3, every bank frozen with one account of its own:
    /// the banks and their keys.
    fn chain(fixture: &Fixture) -> (Vec<Arc<Bank>>, Vec<Pubkey>) {
        let keys: Vec<Pubkey> = (0..4).map(|_| Pubkey::new_unique()).collect();
        let mut banks = vec![fixture.root()];
        fixture.store(&banks[0], &keys[0], 10);
        banks[0].freeze();
        for slot in 1..4u64 {
            let bank = fixture.child(&banks[slot as usize - 1], slot);
            fixture.store(&bank, &keys[slot as usize], 10 + slot);
            bank.freeze();
            banks.push(bank);
        }
        (banks, keys)
    }

    fn set_root(fixture: &Fixture, slot: Slot) {
        let removed = fixture.forks.write().unwrap().set_root(slot, None, None);
        drop(removed);
    }

    #[test]
    fn changed_lists_what_each_bank_stored_for_the_owners() {
        let fixture = Fixture::new();
        let bank0 = fixture.root();
        let (a, b, c, d) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        fixture.store(&bank0, &a, 1);
        fixture.store(&bank0, &b, 2);
        bank0.freeze();
        let bank1 = fixture.child(&bank0, 1);
        fixture.store(&bank1, &a, 5);
        // Of another owner; and one that this bank closes: whatever owner
        // it is stored with, it is kept as an empty account of the system
        // program.
        let other = Pubkey::new_unique();
        bank1.store_account(&c, &AccountSharedData::new(9, 0, &other));
        bank1.store_account(&b, &AccountSharedData::new(0, 0, &fixture.owner));
        bank1.freeze();
        let bank2 = fixture.child(&bank1, 2);
        fixture.store(&bank2, &d, 7);
        fixture.store(&bank2, &a, 6);
        bank2.freeze();

        let read = fixture
            .reader
            .changed(ChangedScope::FromSlot(0), &[fixture.owner]);
        assert_eq!(
            named(&read),
            [
                (1, ids(&bank1).1, false, ChangedState::Frozen),
                (2, ids(&bank2).1, false, ChangedState::Frozen),
            ]
        );
        let ChangedRead::Changed(changed) = &read else {
            unreachable!()
        };
        assert_eq!(changed.root, ids(&bank0));
        // The closed account is not listed for its former owner.
        assert_eq!(listed(&read), [vec![(a, 5)], sorted(vec![(a, 6), (d, 7)])]);
        let mut accounts = Vec::new();
        changed.accounts(0, &mut accounts);
        assert_eq!(
            accounts,
            [ChangedAccount {
                key: a,
                owner: fixture.owner,
                lamports: 5,
                data_len: 4,
            }]
        );
        // It is listed for the system program, empty.
        let system = Pubkey::default();
        let for_system = fixture.reader.changed(ChangedScope::FromSlot(0), &[system]);
        let ChangedRead::Changed(changed) = &for_system else {
            unreachable!()
        };
        changed.accounts(0, &mut accounts);
        assert!(accounts.contains(&ChangedAccount {
            key: b,
            owner: system,
            lamports: 0,
            data_len: 0,
        }));

        // Both owners, twice and unsorted: the other owner's account too.
        let read = fixture
            .reader
            .changed(ChangedScope::FromSlot(0), &[other, fixture.owner, other]);
        assert_eq!(listed(&read)[0], sorted(vec![(a, 5), (c, 9)]));
        // No owner: the banks are named and nothing is listed.
        let read = fixture.reader.changed(ChangedScope::FromSlot(0), &[]);
        assert_eq!(named(&read).len(), 2);
        assert_eq!(listed(&read), [vec![], vec![]]);
        // From the highest slot on: nothing, and that is an answer.
        let read = fixture
            .reader
            .changed(ChangedScope::FromSlot(2), &[fixture.owner]);
        assert!(named(&read).is_empty());
    }

    /// Acceptance (a): a root set between the two copies.
    #[test]
    fn a_root_set_between_the_copies_leaves_no_rooted_bank_out() {
        let fixture = Fixture::new();
        let (banks, keys) = chain(&fixture);
        set_root(&fixture, 1);
        let expected: Vec<_> = [2usize, 3]
            .iter()
            .map(|slot| {
                (
                    *slot as u64,
                    ids(&banks[*slot]).1,
                    true,
                    ChangedState::Frozen,
                )
            })
            .collect();
        let root1 = ids(&banks[1]);
        drop(banks);
        let read =
            fixture
                .reader
                .changed_with(ChangedScope::FromSlot(1), &[fixture.owner], |step| {
                    if step == ChangedStep::BetweenCopies {
                        // Bank 2 leaves bank forks here.
                        set_root(&fixture, 3);
                        assert_eq!(fixture.forks.read().unwrap().banks().len(), 1);
                    }
                });
        assert_eq!(named(&read), expected);
        assert_eq!(listed(&read), [vec![(keys[2], 12)], vec![(keys[3], 13)]]);
        let ChangedRead::Changed(changed) = &read else {
            unreachable!()
        };
        assert_eq!(changed.root, root1);
    }

    /// Acceptance (b): the slot asked from is below the root and no longer
    /// an unflushed root.
    #[test]
    fn a_slot_below_the_root_that_is_not_an_unflushed_root_is_not_available() {
        let fixture = Fixture::new();
        let (banks, keys) = chain(&fixture);
        set_root(&fixture, 3);
        let accounts_db = Arc::clone(&fixture.root().rc.accounts.accounts_db);
        let cache = &accounts_db.accounts_cache;
        // Every root is still unflushed: each slot is a good start.
        for from in 0..3u64 {
            let read = fixture
                .reader
                .changed(ChangedScope::FromSlot(from), &[fixture.owner]);
            let slots: Vec<Slot> = named(&read).iter().map(|bank| bank.0).collect();
            assert_eq!(slots, (from + 1..4).collect::<Vec<_>>());
            assert!(named(&read).iter().all(|bank| bank.2));
        }

        // A flush that has come to slot 2 and has not ended: the highest
        // flushed root is only set at its end.
        for slot in 0..3u64 {
            assert_eq!(ids(&banks[slot as usize]), (slot, slot));
            accounts_db.flush_accounts_cache_slot_for_tests(slot);
        }
        assert!(
            cache
                .fetch_max_flush_root()
                .is_none_or(|flushed| flushed < 1)
        );
        for from in [0, 1] {
            let read = fixture
                .reader
                .changed(ChangedScope::FromSlot(from), &[fixture.owner]);
            assert!(
                matches!(read, ChangedRead::NotAvailable { root } if root == ids(&banks[3])),
                "from {from}: {read:?}"
            );
        }
        // Slot 2 was flushed as well, so it is no start either, although
        // nothing above it has left the cache.
        let read = fixture
            .reader
            .changed(ChangedScope::FromSlot(2), &[fixture.owner]);
        assert!(matches!(read, ChangedRead::NotAvailable { .. }), "{read:?}");
        // The root and above: no rooted bank is asked for.
        let bank4 = fixture.child(&banks[3], 4);
        fixture.store(&bank4, &keys[0], 44);
        bank4.freeze();
        let read = fixture
            .reader
            .changed(ChangedScope::FromSlot(3), &[fixture.owner]);
        assert_eq!(
            named(&read),
            [(4, ids(&bank4).1, false, ChangedState::Frozen)]
        );
        assert_eq!(listed(&read), [vec![(keys[0], 44)]]);

        // And after a whole flush.
        accounts_db.flush_accounts_cache(true, Some(3));
        assert_eq!(cache.fetch_max_flush_root(), Some(3));
        let read = fixture
            .reader
            .changed(ChangedScope::FromSlot(2), &[fixture.owner]);
        assert!(matches!(read, ChangedRead::NotAvailable { .. }), "{read:?}");
        let read = fixture
            .reader
            .changed(ChangedScope::FromSlot(3), &[fixture.owner]);
        assert_eq!(named(&read).len(), 1);
    }

    /// Acceptance (c), first half: a slot cache that is gone when it is
    /// taken, of a bank that was or may be rooted.
    #[test]
    fn a_slot_cache_gone_when_it_is_taken_makes_the_reply_not_available() {
        // The bank was a root in the copy, and is flushed before its cache
        // is taken; or it was not, and is rooted and flushed.
        for rooted_in_copy in [true, false] {
            let fixture = Fixture::new();
            let (banks, _keys) = chain(&fixture);
            set_root(&fixture, if rooted_in_copy { 3 } else { 1 });
            let accounts_db = Arc::clone(&fixture.root().rc.accounts.accounts_db);
            let root = ids(&fixture.root());
            let mut steps = 0;
            let read =
                fixture
                    .reader
                    .changed_with(ChangedScope::FromSlot(1), &[fixture.owner], |step| {
                        if step == ChangedStep::BeforeCaches {
                            steps += 1;
                            if !rooted_in_copy {
                                set_root(&fixture, 3);
                            }
                            // Slot 1 stays: the rule of (b) alone would pass.
                            assert_eq!(ids(&banks[2]), (2, 2));
                            accounts_db.flush_accounts_cache_slot_for_tests(2);
                        }
                    });
            assert_eq!(steps, 1);
            assert!(
                accounts_db
                    .accounts_cache
                    .unflushed_roots()
                    .iter()
                    .any(|(_bank_id, slot)| *slot == 1)
            );
            assert!(
                matches!(read, ChangedRead::NotAvailable { root: named } if named == root),
                "rooted in the copy: {rooted_in_copy}: {read:?}"
            );
        }
    }

    /// Acceptance (c), second half: the bank whose slot cache is gone was
    /// discarded, so it is named as that and the rest is listed.
    #[test]
    fn a_slot_cache_gone_for_a_discarded_bank_does_not_end_the_reply() {
        let fixture = Fixture::new();
        let bank0 = fixture.root();
        let (a, b, c) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        bank0.freeze();
        let bank1 = fixture.child(&bank0, 1);
        fixture.store(&bank1, &a, 1);
        bank1.freeze();
        let lost = fixture.child(&bank1, 2);
        fixture.store(&lost, &b, 2);
        lost.freeze();
        let kept = fixture.child(&bank1, 3);
        fixture.store(&kept, &c, 3);
        kept.freeze();
        let (lost_ids, kept_ids) = (ids(&lost), ids(&kept));
        let accounts_db = Arc::clone(&bank0.rc.accounts.accounts_db);
        drop(lost);

        let read =
            fixture
                .reader
                .changed_with(ChangedScope::FromSlot(0), &[fixture.owner], |step| {
                    if step == ChangedStep::BeforeCaches {
                        // The other fork is rooted. The reader still holds the
                        // bank, so nothing drops it: its cache is purged by
                        // hand, as the drop of the bank would.
                        set_root(&fixture, 3);
                        accounts_db.purge_slot(BankId::new(lost_ids.1), false);
                    }
                });
        assert_eq!(
            named(&read),
            [
                (1, ids(&bank1).1, false, ChangedState::Frozen),
                (2, lost_ids.1, false, ChangedState::Discarded),
                (3, kept_ids.1, false, ChangedState::Frozen),
            ]
        );
        assert_eq!(listed(&read), [vec![(a, 1)], vec![], vec![(c, 3)]]);
        // By id it is gone, and so is a bank id at another slot.
        for (slot, bank_id) in [lost_ids, (kept_ids.0 + 1, kept_ids.1)] {
            let read = fixture
                .reader
                .changed(ChangedScope::Bank { slot, bank_id }, &[fixture.owner]);
            assert_eq!(named(&read), [(slot, bank_id, false, ChangedState::Gone)]);
            assert_eq!(listed(&read), [vec![]]);
        }
    }

    /// Acceptance (d): a bank that still stores.
    #[test]
    fn a_bank_that_is_not_frozen_is_named_alone_and_is_whole_by_id_later() {
        let fixture = Fixture::new();
        let bank0 = fixture.root();
        let (a, b, c) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        bank0.freeze();
        let bank1 = fixture.child(&bank0, 1);
        fixture.store(&bank1, &a, 1);
        bank1.freeze();
        let bank2 = fixture.child(&bank1, 2);
        fixture.store(&bank2, &b, 2);
        let (slot, bank_id) = ids(&bank2);

        let read = fixture
            .reader
            .changed(ChangedScope::FromSlot(0), &[fixture.owner]);
        assert_eq!(
            named(&read),
            [
                (1, ids(&bank1).1, false, ChangedState::Frozen),
                (slot, bank_id, false, ChangedState::NotFrozen),
            ]
        );
        assert_eq!(listed(&read), [vec![(a, 1)], vec![]]);
        let by_id = ChangedScope::Bank { slot, bank_id };
        let early = fixture.reader.changed(by_id, &[fixture.owner]);
        assert_eq!(
            named(&early),
            [(slot, bank_id, false, ChangedState::NotFrozen)]
        );
        assert_eq!(listed(&early), [vec![]]);

        // What it stores after it was named is in the answer by id.
        fixture.store(&bank2, &c, 3);
        bank2.freeze();
        // The earlier answers took no cache and still list nothing.
        assert_eq!(listed(&read), [vec![(a, 1)], vec![]]);
        assert_eq!(listed(&early), [vec![]]);
        let late = fixture.reader.changed(by_id, &[fixture.owner]);
        assert_eq!(named(&late), [(slot, bank_id, false, ChangedState::Frozen)]);
        assert_eq!(listed(&late), [sorted(vec![(b, 2), (c, 3)])]);
        let ChangedRead::Changed(changed) = &late else {
            unreachable!()
        };
        assert_eq!(changed.root, ids(&bank0));
    }

    /// Acceptance (e): a flush and a purge while the reply is read.
    #[test]
    fn a_flush_and_a_purge_during_the_read_do_not_change_the_reply() {
        let fixture = Fixture::new();
        let bank0 = fixture.root();
        let (a, b, c) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        bank0.freeze();
        let bank1 = fixture.child(&bank0, 1);
        fixture.store(&bank1, &a, 1);
        bank1.freeze();
        let bank2 = fixture.child(&bank1, 2);
        fixture.store(&bank2, &b, 2);
        bank2.freeze();
        let fork = fixture.child(&bank1, 3);
        fixture.store(&fork, &c, 3);
        fork.freeze();
        let all_ids = [ids(&bank1), ids(&bank2), ids(&fork)];
        let accounts_db = Arc::clone(&bank0.rc.accounts.accounts_db);

        let read = fixture
            .reader
            .changed(ChangedScope::FromSlot(0), &[fixture.owner]);
        let expected = [vec![(a, 1)], vec![(b, 2)], vec![(c, 3)]];
        // The first bank is read before, the others only after.
        let ChangedRead::Changed(changed) = &read else {
            panic!("{read:?}")
        };
        let mut first = Vec::new();
        changed.accounts(0, &mut first);
        assert_eq!(first.len(), 1);

        // Slots 1 and 2 are rooted, flushed and cleaned; the fork at slot
        // 3 is pruned and, with its last holder gone, purged.
        drop((bank1, bank2, fork));
        fixture.root_flush_and_clean(2);
        for (_slot, bank_id) in all_ids {
            assert!(
                accounts_db
                    .accounts_cache
                    .bank_cache(BankId::new(bank_id))
                    .is_none()
            );
        }
        // Rewritten after the flush, in a new bank.
        let bank4 = fixture.child(&fixture.root(), 4);
        fixture.store(&bank4, &a, 100);
        fixture.store(&bank4, &b, 200);
        bank4.freeze();

        assert_eq!(listed(&read), expected);
        assert_eq!(
            named(&read),
            all_ids.map(|(slot, bank_id)| (slot, bank_id, false, ChangedState::Frozen))
        );
        // A new request cannot be answered from slot 0 any more.
        let again = fixture
            .reader
            .changed(ChangedScope::FromSlot(0), &[fixture.owner]);
        assert!(
            matches!(again, ChangedRead::NotAvailable { .. }),
            "{again:?}"
        );
    }

    /// Review: changed() from another thread while banks are made, rooted,
    /// pruned and flushed. Every bank rooted before the request must be in
    /// a reply that is not NotAvailable, whole.
    #[test]
    fn review_changed_stress() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::*};
        const N: usize = 20_000;
        let fixture = Fixture::new();
        let bank0 = fixture.root();
        bank0.freeze();
        let rooted = AtomicU64::new(0);
        let stop = AtomicBool::new(false);
        // Bank id of the main chain by slot; 0 where the slot is skipped.
        let chain: Vec<AtomicU64> = (0..N + 1).map(|_| AtomicU64::new(0)).collect();
        let key = |slot: u64| {
            let mut k = [7u8; 32];
            k[..8].copy_from_slice(&slot.to_le_bytes());
            Pubkey::from(k)
        };
        let totals = std::thread::scope(|scope| {
            let reader = fixture.reader.clone();
            let owner = fixture.owner;
            let (rooted, stop, chain, key) = (&rooted, &stop, &chain, &key);
            let workers: Vec<_> = (0..3u64)
                .map(|seed| {
                    let reader = reader.clone();
                    scope.spawn(move || {
                        let mut x = 0x9E37_79B9_7F4A_7C15u64 ^ (seed + 1);
                        let (mut ok, mut no, mut banks_seen, mut live) = (0u64, 0u64, 0u64, 0u64);
                        while !stop.load(Relaxed) {
                            x ^= x << 13;
                            x ^= x >> 7;
                            x ^= x << 17;
                            let known = rooted.load(Acquire);
                            let mut from = known.saturating_sub((x >> 8) % 60);
                            while from > 0 && chain[from as usize].load(Acquire) == 0 {
                                from -= 1;
                            }
                            match reader.changed(ChangedScope::FromSlot(from), &[owner]) {
                                ChangedRead::NotAvailable { .. } => no += 1,
                                ChangedRead::Changed(read) => {
                                    ok += 1;
                                    let mut out = Vec::new();
                                    let mut found = HashMap::new();
                                    for (index, bank) in read.banks().iter().enumerate() {
                                        assert!(bank.slot > from);
                                        assert_ne!(bank.state, ChangedState::Discarded);
                                        read.accounts(index, &mut out);
                                        if bank.state == ChangedState::Frozen {
                                            assert_eq!(out.len(), 1, "{bank:?}");
                                            assert_eq!(
                                                (out[0].key, out[0].lamports),
                                                (key(bank.slot), bank.bank_id + 1)
                                            );
                                        } else {
                                            live += 1;
                                            assert!(out.is_empty());
                                        }
                                        found.insert(bank.bank_id, bank.state);
                                        banks_seen += 1;
                                    }
                                    // Up to the root the reply names: it may be newer than `known`.
                                    for slot in from + 1..=known.max(read.root.0) {
                                        let id = chain[slot as usize].load(Acquire);
                                        if id != 0 {
                                            assert_eq!(
                                                found.get(&id),
                                                Some(&ChangedState::Frozen),
                                                "from {from} known root {known}: slot {slot} \
                                                 missing, root {:?}",
                                                read.root
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        (ok, no, banks_seen, live)
                    })
                })
                .collect();
            let mut parent = Arc::clone(&bank0);
            let mut x = 88172645463325252u64;
            let mut slots = Vec::new();
            for slot in 1..=N as u64 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                if x.is_multiple_of(7) {
                    continue;
                }
                let bank = fixture.child(&parent, slot);
                fixture.store(&bank, &key(slot), ids(&bank).1 + 1);
                bank.freeze();
                if x.is_multiple_of(5) {
                    continue;
                } // a dead fork: pruned later
                chain[slot as usize].store(ids(&bank).1, Release);
                slots.push(slot);
                parent = bank;
                if x.is_multiple_of(3) && slots.len() > 5 {
                    let root = slots[slots.len() - 2 - (x as usize >> 9) % 3];
                    if root > rooted.load(Relaxed) {
                        let removed = fixture.forks.write().unwrap().set_root(root, None, None);
                        drop(removed);
                        rooted.store(root, Release);
                    }
                }
                if x.is_multiple_of(4) {
                    let root = rooted.load(Relaxed);
                    let db = &parent.rc.accounts.accounts_db;
                    db.flush_accounts_cache(true, Some(root.saturating_sub((x >> 20) % 50)));
                }
            }
            stop.store(true, Relaxed);
            workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .collect::<Vec<_>>()
        });
        println!("STRESS (answers, not available, banks, not frozen): {totals:?}");
        assert!(totals.iter().all(|t| t.0 > 100 && t.1 > 0));
    }
}
