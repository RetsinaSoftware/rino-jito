//! The accounts that pass a filter, each in its newest version across the
//! archives.
//!
//! # Which version counts
//!
//! A key can be in an archive more than once, and in both archives. The
//! record of the highest slot counts, whatever it says: if it has no
//! lamports, or an owner the filter does not name, the key is not an
//! account of the filter, and an older record that is does not bring it
//! back.
//!
//! Each archive is read once. Records do not come in the order of their
//! slots, and a closed account does not name its former owner, so a close
//! can be read before anything tells that its key matters. Remembering
//! every such key would need memory for the archive and not for what passes
//! the filter. So the result can hold an account that was closed or given
//! away; it never lacks one. The module reads every key of a fill by key
//! before it uses it, which takes such an entry out.
//!
//! The full archive goes first. Everything in the incremental one is newer
//! than everything in its base, so between the two the rule is exact: an
//! account of the full archive that the incremental one closes is gone.
//!
//! # What the result does not say
//!
//! That a key is not in an archive proves nothing about it: an account
//! made and closed after the base leaves no trace. The result names
//! accounts that exist, never ones to drop.

use {
    crate::{
        Error, Problem, Pubkey,
        archive::{Archive, Record, Scanned, Visit},
        pace::Pace,
    },
    mev_pool_cache::fill::Filter,
    std::collections::{HashMap, HashSet},
};

/// Which accounts are wanted: those that pass the filter of the module,
/// and those named by key whatever their owner.
#[derive(Clone, Debug, Default)]
pub struct Wanted {
    pub filter: Filter,
    pub keys: HashSet<Pubkey>,
}

impl Wanted {
    /// Whether the account may pass, by what stands before its data.
    fn may_pass(&self, record: &Record) -> bool {
        record.lamports != 0
            && (self.keys.contains(&record.key)
                || self
                    .filter
                    .terms
                    .iter()
                    .any(|term| term.may_pass(&record.owner, record.data_len)))
    }

    fn passes(&self, record: &Record, data: &[u8]) -> bool {
        self.keys.contains(&record.key)
            || self
                .filter
                .terms
                .iter()
                .any(|term| term.passes(&record.owner, data))
    }
}

/// How to read.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// The most memory for what passes the filter, as the data of every
    /// account and [`KEY_BYTES`] for every key. More is an error.
    pub max_bytes: u64,
    /// The archives must reach at least this slot.
    pub least_slot: u64,
}

/// What a key counts toward [`Options::max_bytes`] beside its data: the
/// most the table takes for it. That is while the table grows and holds its
/// old room and twice of it, with the new room not yet half full.
pub const KEY_BYTES: u64 = 448;

impl Default for Options {
    fn default() -> Self {
        Self {
            max_bytes: 8 << 30,
            least_slot: 0,
        }
    }
}

/// An account, as its newest record has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// The slot of the storage the record was in; see [`Record::slot`].
    pub slot: u64,
    /// Where in that storage it was.
    pub offset: u64,
    pub owner: Pubkey,
    pub lamports: u64,
    pub data: Vec<u8>,
}

/// The archives to read: a full one, an incremental one, or a full one and
/// an incremental one on top of it.
#[derive(Debug)]
pub struct Archives {
    full: Option<Archive>,
    incremental: Option<Archive>,
}

impl Archives {
    /// Takes archives that are open already, so that neither can be deleted
    /// between the two.
    pub fn new(full: Option<Archive>, incremental: Option<Archive>) -> Result<Self, Error> {
        if let Some(full) = full.as_ref().filter(|full| full.name().base.is_some()) {
            return Err(full.error(Problem::Kind));
        }
        if let Some(incremental) = &incremental {
            let Some(base) = incremental.name().base else {
                return Err(incremental.error(Problem::Kind));
            };
            if let Some(full) = &full
                && full.name().slot != base
            {
                return Err(incremental.error(Problem::Base {
                    full: full.name().slot,
                    base,
                }));
            }
        }
        Ok(Self { full, incremental })
    }

    /// The two are of different ledgers.
    pub(crate) fn unfit(&self) -> Option<Error> {
        let (full, incremental) = self.full.as_ref().zip(self.incremental.as_ref())?;
        Some(incremental.error(Problem::Ledger {
            full: full.path().to_path_buf(),
        }))
    }

    /// In the order they are read: the older one first.
    pub fn iter(&self) -> impl Iterator<Item = &Archive> {
        self.full.iter().chain(&self.incremental)
    }
}

/// What the archives hold.
#[derive(Debug)]
pub struct Collected {
    /// Everything up to this slot is in the archives.
    pub slot: u64,
    /// The result holds everything that passes the filter at `slot` only
    /// for accounts changed after this slot. `None`: for all accounts.
    pub since: Option<u64>,
    /// No account that passes the filter is missing. One that was closed or
    /// given away can be here; see the [module docs](self).
    pub accounts: HashMap<Pubkey, Account>,
    /// Keys that had a record which passes the filter and a newer one that
    /// does not.
    pub gone: u64,
    /// Records that a newer one of the same key replaced.
    pub replaced: u64,
    /// Of each archive, in the order they were read.
    pub scanned: Vec<Scanned>,
}

/// Reads the archives. `Ok` only if every one of them was whole.
pub fn collect(
    archives: &Archives,
    wanted: &Wanted,
    options: &Options,
    pace: &mut Pace,
) -> Result<Collected, Error> {
    let newest = archives.iter().last().ok_or_else(|| Error {
        path: std::path::PathBuf::new(),
        problem: Problem::Io(std::io::Error::other("no archive was given")),
    })?;
    let slot = newest.name().slot;
    if slot < options.least_slot {
        return Err(newest.error(Problem::BelowSlot {
            slot,
            least: options.least_slot,
        }));
    }
    // Before the full archive is read for nothing.
    if let (Some(full), Some(incremental)) = (&archives.full, &archives.incremental)
        && let Some(bank) = incremental.bank_in_front(pace)
        && let Some(base) = full.bank_in_front(pace)
        && !bank.can_follow(&base)
        && let Some(unfit) = archives.unfit()
    {
        return Err(unfit);
    }
    let mut table = Table {
        wanted,
        accounts: HashMap::new(),
        gone: HashMap::new(),
        bytes: 0,
        max_bytes: options.max_bytes,
        replaced: 0,
    };
    let mut scanned: Vec<Scanned> = Vec::new();
    for archive in archives.iter() {
        let found = archive.scan(pace, &mut table)?;
        if let Some(base) = scanned.last()
            && !found.bank.can_follow(&base.bank)
            && let Some(unfit) = archives.unfit()
        {
            return Err(unfit);
        }
        scanned.push(found);
    }
    Ok(Collected {
        slot,
        since: archives.iter().next().and_then(|oldest| oldest.name().base),
        gone: u64::try_from(table.gone.len()).unwrap_or(u64::MAX),
        replaced: table.replaced,
        accounts: table.accounts,
        scanned,
    })
}

struct Table<'a> {
    wanted: &'a Wanted,
    /// By key, the newest record so far, if it passes.
    accounts: HashMap<Pubkey, Account>,
    /// Keys that had a record which passes, and the slot and offset of the
    /// newest one so far, which does not. No key is in both.
    gone: HashMap<Pubkey, (u64, u64)>,
    bytes: u64,
    max_bytes: u64,
    replaced: u64,
}

impl Table<'_> {
    /// Slot and offset of the newest record so far of a key that had one
    /// which passes.
    fn newest(&self, key: &Pubkey) -> Option<(u64, u64)> {
        self.accounts
            .get(key)
            .map(|account| (account.slot, account.offset))
            .or_else(|| self.gone.get(key).copied())
    }

    /// The newest record so far does not pass. Matters only for a key that
    /// had one which does.
    fn gone(&mut self, record: &Record) {
        if let Some(account) = self.accounts.remove(&record.key) {
            self.bytes = self.bytes.saturating_sub(account.data.len() as u64);
        } else if !self.gone.contains_key(&record.key) {
            return;
        }
        self.replaced = self.replaced.saturating_add(1);
        self.gone.insert(record.key, (record.slot, record.offset));
    }
}

impl Visit for Table<'_> {
    fn record(&mut self, record: &Record) -> bool {
        if self
            .newest(&record.key)
            .is_some_and(|newest| (record.slot, record.offset) <= newest)
        {
            self.replaced = self.replaced.saturating_add(1);
            return false;
        }
        let may_pass = self.wanted.may_pass(record);
        if !may_pass {
            self.gone(record);
        }
        may_pass
    }

    fn data(&mut self, record: &Record, data: Vec<u8>) -> Result<(), Problem> {
        if !self.wanted.passes(record, &data) {
            self.gone(record);
            return Ok(());
        }
        self.bytes = self.bytes.saturating_add(data.len() as u64);
        let account = Account {
            slot: record.slot,
            offset: record.offset,
            owner: record.owner,
            lamports: record.lamports,
            data,
        };
        // What the key itself counts stays when it changes the table.
        let was_gone = self.gone.remove(&record.key).is_some();
        match self.accounts.insert(record.key, account) {
            Some(old) => {
                self.bytes = self.bytes.saturating_sub(old.data.len() as u64);
                self.replaced = self.replaced.saturating_add(1);
            }
            None if was_gone => self.replaced = self.replaced.saturating_add(1),
            None => self.bytes = self.bytes.saturating_add(KEY_BYTES),
        }
        if self.bytes > self.max_bytes {
            return Err(Problem::Limit {
                bytes: self.max_bytes,
            });
        }
        Ok(())
    }
}
