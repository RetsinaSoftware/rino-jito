//! The start file: what a replay knows before the first record, which is
//! the bank it starts above and accounts as of that bank.
//!
//! It is one file of [`FILE_START`], under any name, with the header and
//! the blocks of a recording. The header's recording id, shred version,
//! identity and subscription are those of the recording it was made for;
//! the recording id is 0 if it was made without one. The entries are
//!
//! - one [`ENTRY_START_BANK`], the first,
//! - [`ENTRY_START_ACCOUNT`] and [`ENTRY_START_MISSING`], any number,
//! - one [`ENTRY_START_END`], the last. A file without it is not complete.
//!
//! Nothing here depends on where the accounts come from. [`Bank::source`]
//! says it.

use {
    crate::{
        BLOCK_HEAD, BLOCK_MAX, Block, ENTRY_HEAD, EntryHead, FILE_START, Header, array, put, read,
        u32_at, u64_at,
    },
    std::{
        fs::{File, OpenOptions},
        io::{self, Write},
        path::{Path, PathBuf},
    },
};

/// Payload: [`Bank`].
pub const ENTRY_START_BANK: u8 = 10;
/// Payload: [`Account`], then `len` bytes of its data from `at` on. An
/// account whose data does not fit one entry has several, one behind the
/// other.
pub const ENTRY_START_ACCOUNT: u8 = 11;
/// Payload: [`Missing`].
pub const ENTRY_START_MISSING: u8 = 12;
/// Payload: [`Totals`].
pub const ENTRY_START_END: u8 = 13;

/// `Bank::bank_id`, if the source does not know bank ids.
pub const NO_BANK_ID: u64 = u64::MAX;

/// `Bank::source`: the replies to the recorder's questions and the writes
/// recorded since.
pub const SOURCE_RECORDING: u32 = 1;
/// `Bank::source`: a snapshot of the validator.
pub const SOURCE_SNAPSHOT: u32 = 2;

/// `Account::flags`.
pub const ACCOUNT_EXECUTABLE: u32 = 1;
/// `Account::flags` and `Missing::flags`: this is what is known of it last.
/// It can have been written since without a record, also in the bank of the
/// file itself. Without the flag it is exact as of that bank.
pub const ACCOUNT_STALE: u32 = 2;

/// The bank the state is of. It is frozen and was rooted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bank {
    pub slot: u64,
    /// Or [`NO_BANK_ID`].
    pub bank_id: u64,
    pub source: u32,
}

impl Bank {
    pub fn encode(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        put(&mut out, 0, &self.slot.to_le_bytes());
        put(&mut out, 8, &self.bank_id.to_le_bytes());
        put(&mut out, 16, &self.source.to_le_bytes());
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            slot: u64_at(bytes, 0)?,
            bank_id: u64_at(bytes, 8)?,
            source: u32_at(bytes, 16)?,
        })
    }
}

/// One account, or a part of one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Account {
    pub key: [u8; 32],
    pub owner: [u8; 32],
    pub lamports: u64,
    /// The slot the account is known to be this in. The bank's own, or with
    /// [`ACCOUNT_STALE`] that of the last write or reading.
    pub as_of: u64,
    /// All of the account's data.
    pub data_len: u64,
    /// Where the bytes of this entry begin in it.
    pub at: u64,
    pub flags: u32,
}

impl Account {
    pub const SIZE: usize = 104;

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        put(&mut out, 0, &self.key);
        put(&mut out, 32, &self.owner);
        put(&mut out, 64, &self.lamports.to_le_bytes());
        put(&mut out, 72, &self.as_of.to_le_bytes());
        put(&mut out, 80, &self.data_len.to_le_bytes());
        put(&mut out, 88, &self.at.to_le_bytes());
        put(&mut out, 96, &self.flags.to_le_bytes());
        out
    }

    /// The account and the bytes of its data that the entry holds.
    pub fn parse(bytes: &[u8]) -> Option<(Self, &[u8])> {
        let account = Self {
            key: array(bytes, 0)?,
            owner: array(bytes, 32)?,
            lamports: u64_at(bytes, 64)?,
            as_of: u64_at(bytes, 72)?,
            data_len: u64_at(bytes, 80)?,
            at: u64_at(bytes, 88)?,
            flags: u32_at(bytes, 96)?,
        };
        Some((account, bytes.get(Self::SIZE..)?))
    }
}

/// An account that does not exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Missing {
    pub key: [u8; 32],
    /// As [`Account::as_of`].
    pub as_of: u64,
    /// [`ACCOUNT_STALE`] or 0, also if the entry ends before it.
    pub flags: u32,
}

impl Missing {
    pub fn encode(&self) -> [u8; 48] {
        let mut out = [0u8; 48];
        put(&mut out, 0, &self.key);
        put(&mut out, 32, &self.as_of.to_le_bytes());
        put(&mut out, 40, &self.flags.to_le_bytes());
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            key: array(bytes, 0)?,
            as_of: u64_at(bytes, 32)?,
            flags: u32_at(bytes, 40).unwrap_or(0),
        })
    }
}

/// What the file holds, for the check that it is whole.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub accounts: u64,
    pub missing: u64,
}

impl Totals {
    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        put(&mut out, 0, &self.accounts.to_le_bytes());
        put(&mut out, 8, &self.missing.to_le_bytes());
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            accounts: u64_at(bytes, 0)?,
            missing: u64_at(bytes, 8)?,
        })
    }
}

/// Most bytes of data one entry takes.
const PART: usize = (BLOCK_MAX - BLOCK_HEAD - ENTRY_HEAD - Account::SIZE) & !7;

/// Writes a start file. It has its name only once it is complete.
pub struct Writer {
    file: File,
    path: PathBuf,
    partial: PathBuf,
    block: Block,
    index: u64,
    totals: Totals,
}

impl Writer {
    /// Begins the file `path`, which must not exist. Of `header` the file
    /// kind and the segment are set here.
    pub fn create(path: &Path, header: &Header, bank: &Bank) -> io::Result<Self> {
        if path.exists() {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        let header = Header {
            file_kind: FILE_START,
            segment: 0,
            ..header.clone()
        };
        let header = header
            .encode()
            .ok_or_else(|| io::Error::other("the header is too long"))?;
        let mut partial = path.as_os_str().to_owned();
        partial.push(".partial");
        let partial = PathBuf::from(partial);
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&partial)?;
        file.write_all(&header)?;
        let mut writer = Self {
            file,
            path: path.to_path_buf(),
            partial,
            block: Block::new(),
            index: 0,
            totals: Totals::default(),
        };
        writer.push(ENTRY_START_BANK, &bank.encode())?;
        Ok(writer)
    }

    fn push(&mut self, entry_type: u8, payload: &[u8]) -> io::Result<()> {
        let head = EntryHead {
            entry_type,
            ..EntryHead::default()
        };
        if self.block.push(&head, payload) {
            return Ok(());
        }
        self.write_block()?;
        if self.block.push(&head, payload) {
            Ok(())
        } else {
            Err(io::Error::other("an entry is longer than a block"))
        }
    }

    fn write_block(&mut self) -> io::Result<()> {
        if !self.block.is_empty() {
            self.file.write_all(self.block.seal(self.index))?;
            self.index = self.index.saturating_add(1);
            self.block.clear();
        }
        Ok(())
    }

    /// Adds an account with all of its data; `data_len` and `at` of
    /// `account` are set here.
    pub fn account(&mut self, account: &Account, data: &[u8]) -> io::Result<()> {
        let mut account = Account {
            data_len: data.len() as u64,
            at: 0,
            ..*account
        };
        let mut rest = data;
        loop {
            let (part, after) = rest.split_at(rest.len().min(PART));
            let mut payload = account.encode().to_vec();
            payload.extend_from_slice(part);
            self.push(ENTRY_START_ACCOUNT, &payload)?;
            account.at = account.at.saturating_add(part.len() as u64);
            rest = after;
            if rest.is_empty() {
                break;
            }
        }
        self.totals.accounts = self.totals.accounts.saturating_add(1);
        Ok(())
    }

    pub fn missing(&mut self, missing: &Missing) -> io::Result<()> {
        self.totals.missing = self.totals.missing.saturating_add(1);
        self.push(ENTRY_START_MISSING, &missing.encode())
    }

    /// Ends the file, brings it to the disk and gives it its name.
    pub fn finish(mut self) -> io::Result<Totals> {
        let totals = self.totals;
        self.push(ENTRY_START_END, &totals.encode())?;
        self.write_block()?;
        self.file.sync_all()?;
        std::fs::rename(&self.partial, &self.path)?;
        Ok(totals)
    }
}

/// One thing a start file says, as [`Reading::next_item`] returns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item<'a> {
    /// A whole account or a part of it. `offset` is where `data` is in the
    /// file.
    Account {
        account: Account,
        data: &'a [u8],
        offset: u64,
    },
    Missing(Missing),
    /// Of a later writer; to be passed over.
    Unknown,
}

/// Why a start file cannot be used.
#[derive(Debug)]
pub enum StartError {
    Read(read::ReadError),
    /// Not a start file, not complete, or not made by these rules.
    Content(&'static str),
}

impl core::fmt::Display for StartError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Read(error) => write!(f, "{error}"),
            Self::Content(what) => write!(f, "the start file {what}"),
        }
    }
}

impl std::error::Error for StartError {}

/// Reads a start file from its first entry to its last.
pub struct Reading {
    reader: read::Reader,
    bank: Bank,
    found: Totals,
    /// The account of which parts are still to come, and how far it is.
    open: Option<(Account, u64)>,
    ended: bool,
}

impl Reading {
    pub fn open(path: &Path) -> Result<Self, StartError> {
        let mut reader = read::Reader::open_file(path).map_err(StartError::Read)?;
        if reader.header().file_kind != FILE_START {
            return Err(StartError::Content("is a file of another kind"));
        }
        let bank = match reader.next_entry().map_err(StartError::Read)? {
            Some(entry) if entry.head.entry_type == ENTRY_START_BANK => Bank::parse(entry.payload),
            _ => None,
        }
        .ok_or(StartError::Content("does not begin with its bank"))?;
        Ok(Self {
            reader,
            bank,
            found: Totals::default(),
            open: None,
            ended: false,
        })
    }

    pub fn header(&self) -> &Header {
        self.reader.header()
    }

    pub fn bank(&self) -> Bank {
        self.bank
    }

    /// The next item; `None` at the end of a file that is complete.
    pub fn next_item(&mut self) -> Result<Option<Item<'_>>, StartError> {
        let bad = |what| Err(StartError::Content(what));
        if self.ended {
            return Ok(None);
        }
        let entry = self.reader.next_entry().map_err(StartError::Read)?;
        let Some(entry) = entry else {
            return bad("is not complete");
        };
        let offset = entry.location.offset;
        match entry.head.entry_type {
            ENTRY_START_ACCOUNT => {
                let Some((account, data)) = Account::parse(entry.payload) else {
                    return bad("has an account that is too short");
                };
                let expected = match self.open.take() {
                    Some((first, at)) => (
                        Account { at, ..first },
                        "has parts of an account that do not fit",
                    ),
                    None => (
                        Account { at: 0, ..account },
                        "begins an account in its middle",
                    ),
                };
                if expected.0 != account {
                    return bad(expected.1);
                }
                let end = account.at.saturating_add(data.len() as u64);
                if end > account.data_len || (data.is_empty() && account.data_len != 0) {
                    return bad("has parts of an account that do not fit");
                }
                if end < account.data_len {
                    self.open = Some((account, end));
                } else {
                    self.found.accounts = self.found.accounts.saturating_add(1);
                }
                Ok(Some(Item::Account {
                    account,
                    data,
                    offset: offset.saturating_add(Account::SIZE as u64),
                }))
            }
            ENTRY_START_MISSING if self.open.is_none() => {
                let Some(missing) = Missing::parse(entry.payload) else {
                    return bad("has a key that is too short");
                };
                self.found.missing = self.found.missing.saturating_add(1);
                Ok(Some(Item::Missing(missing)))
            }
            ENTRY_START_END if self.open.is_none() => {
                if Totals::parse(entry.payload) != Some(self.found) {
                    return bad("does not hold what it says");
                }
                self.ended = true;
                Ok(None)
            }
            ENTRY_START_MISSING | ENTRY_START_END => bad("has an account without its end"),
            _ => Ok(Some(Item::Unknown)),
        }
    }
}
