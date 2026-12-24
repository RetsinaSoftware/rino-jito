//! One snapshot archive: its name, its file, and a scan of its accounts.
//!
//! # Format
//!
//! A tar of `version`, `snapshots/status_cache`, `snapshots/SLOT/SLOT` (the
//! bank) and one `accounts/SLOT.ID` for each storage, compressed with zstd
//! or lz4. Those two are what the validator writes; every other compression
//! is refused. A storage is a row of records: a header of 136 bytes and the
//! account's data, filled up to 8 bytes.
//!
//! # What "whole" means
//!
//! [`Archive::scan`] returns `Ok` only if
//!
//! - the file had the same length and time of change at the end as when it
//!   was opened, and all of it was decompressed without an error;
//! - the tar ended with its two empty blocks and nothing after them. The
//!   decompressor alone does not show a cut: the validator writes many
//!   independent zstd frames, and a file cut between two of them
//!   decompresses without an error. The tar crate alone does not show it
//!   either: it takes the end of the input for the end of the archive;
//! - the version is the one known, and there was exactly one bank, whose
//!   slot is that of the file name;
//! - every storage lies in the slots the name states, no slot had two of
//!   them, and the records of each filled it exactly.
//!
//! An archive has no sum over its content: the validator sets no zstd
//! checksum, and tar sums its headers only. A byte changed inside a key or
//! the data of an account can therefore pass, unless the SHA-256 of the file
//! is known: with [`Archive::expect_sum`] the scan also compares that.

use {
    crate::{Error, Problem, Pubkey, pace::Pace, parse_key},
    solana_sha256_hasher::Hasher,
    std::{
        cell::Cell,
        collections::HashSet,
        fs::{File, Metadata},
        io::{self, BufRead, BufReader, Read},
        os::{
            fd::AsRawFd,
            unix::fs::{FileExt, MetadataExt},
        },
        path::{Path, PathBuf},
    },
};

/// Bytes of a record before the account's data.
pub const RECORD_HEADER_BYTES: usize = 136;
/// The most data an account has.
pub const MAX_DATA_BYTES: u64 = 10 << 20;
/// The content of `version` in an archive this reader knows.
pub const VERSION: &str = "1.2.0";

/// Bytes read from the file at once.
const READ_BYTES: usize = 1 << 20;
/// The most a bank file has: the limit the validator itself sets.
const MAX_BANK_BYTES: u64 = 32 << 30;
/// The most storages of an archive, one for each slot that still has an
/// account. Mainnet has about 500,000. Their slots are held in memory.
const MAX_STORAGES: usize = 4 << 20;
/// Hard forks of a bank; the result holds no more.
const MAX_HARD_FORKS: u64 = 4096;
/// Decompressed bytes held at once.
const UNPACKED_BYTES: usize = 256 << 10;
/// The page cache is given back in steps of this many bytes.
const FORGET_BYTES: u64 = 64 << 20;

/// The compressions read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    Zstd,
    Lz4,
}

/// What the name of a finished archive states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Name {
    /// The slot of the full archive an incremental one builds on; `None`
    /// for a full archive.
    pub base: Option<u64>,
    /// Everything up to this slot is in the archive (with its base).
    pub slot: u64,
    /// The sum of the accounts lattice hash at that slot.
    pub hash: [u8; 32],
    pub compression: Compression,
}

impl Name {
    /// Parses the file name of `path`.
    pub fn parse(path: &Path) -> Result<Self, Problem> {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(Problem::Name)?;
        let (incremental, rest) = if let Some(rest) = name.strip_prefix("incremental-snapshot-") {
            (true, rest)
        } else if let Some(rest) = name.strip_prefix("snapshot-") {
            (false, rest)
        } else {
            return Err(Problem::Name);
        };
        let (stem, extension) = rest.split_once('.').ok_or(Problem::Name)?;
        let mut parts = stem.split('-');
        let base = if incremental {
            Some(slot_number(parts.next()).ok_or(Problem::Name)?)
        } else {
            None
        };
        let slot = slot_number(parts.next()).ok_or(Problem::Name)?;
        let hash = parts.next().and_then(parse_key).ok_or(Problem::Name)?;
        if parts.next().is_some() || base.is_some_and(|base| base >= slot) {
            return Err(Problem::Name);
        }
        let compression = match extension {
            "tar.zst" => Compression::Zstd,
            "tar.lz4" => Compression::Lz4,
            "tar" | "tar.bz2" | "tar.gz" | "tar.xz" => {
                return Err(Problem::Compression(extension.to_owned()));
            }
            _ => return Err(Problem::Name),
        };
        Ok(Self {
            base,
            slot,
            hash,
            compression,
        })
    }
}

fn slot_number(text: Option<&str>) -> Option<u64> {
    text.filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()))?
        .parse()
        .ok()
}

/// What the bank in an archive states. These are the fields that tell one
/// ledger from another. The genesis hash is not in an archive, so the shred
/// version, which is made of it and the hard forks, cannot be computed from
/// an archive alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankInfo {
    pub slot: u64,
    pub parent_slot: u64,
    /// The bank hash.
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    /// Slot and count of every hard fork.
    pub hard_forks: Vec<(u64, u64)>,
    /// Unix time, in seconds.
    pub genesis_creation_time: i64,
}

impl BankInfo {
    /// Whether this can be a later bank of the ledger of `base`, by what
    /// the two state. `false`: it is of another one.
    pub fn can_follow(&self, base: &Self) -> bool {
        self.genesis_creation_time == base.genesis_creation_time
            && self.hard_forks.starts_with(&base.hard_forks)
            && (self.parent_slot != base.slot || self.parent_hash == base.hash)
    }
}

/// The header of one account record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    /// The slot of the storage the record is in. Of two records of a key
    /// the one of the higher slot is newer. That is the rule by which the
    /// validator builds its index, and the slot need not be the one in
    /// which the account was written.
    pub slot: u64,
    /// Where in its storage the record begins. Of two in one storage the
    /// later one is newer.
    pub offset: u64,
    pub key: Pubkey,
    pub owner: Pubkey,
    /// 0: closed. Such a record does not name the former owner.
    pub lamports: u64,
    pub data_len: u64,
}

/// What a [scan](Archive::scan) calls.
pub trait Visit {
    /// A record. Returns whether its data is wanted.
    fn record(&mut self, record: &Record) -> bool;
    /// The data of a record that was wanted, before the next record.
    fn data(&mut self, record: &Record, data: Vec<u8>) -> Result<(), Problem>;
}

/// What a whole scan counted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scanned {
    pub bank: BankInfo,
    pub storages: u64,
    pub records: u64,
    /// Bytes of the file.
    pub file_bytes: u64,
    /// Bytes of the tar.
    pub unpacked_bytes: u64,
    /// The file had the SHA-256 that was given for it. `false`: none was
    /// given.
    pub sum_matched: bool,
}

/// Which file it is, and whether it changed: device, inode, length and time
/// of change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileId(u64, u64, u64, i64, i64);

impl From<&Metadata> for FileId {
    fn from(of: &Metadata) -> Self {
        Self(of.dev(), of.ino(), of.len(), of.mtime(), of.mtime_nsec())
    }
}

impl FileId {
    /// Of the file that `path` names now.
    pub fn of(path: &Path) -> Option<Self> {
        path.metadata().ok().map(|of| Self::from(&of))
    }
}

/// An open archive. It stays readable when the file is deleted.
#[derive(Debug)]
pub struct Archive {
    path: PathBuf,
    name: Name,
    file: File,
    opened: Metadata,
    sum: Option<[u8; 32]>,
}

impl Archive {
    /// Opens the file and checks its name and its first bytes.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let open = || {
            let name = Name::parse(path)?;
            let file = File::open(path).map_err(Problem::Io)?;
            let opened = file.metadata().map_err(Problem::Io)?;
            if !opened.is_file() {
                return Err(Problem::NotAFile);
            }
            let mut magic = [0; 4];
            match file.read_exact_at(&mut magic, 0) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    return Err(Problem::Truncated("before any content"));
                }
                Err(error) => return Err(Problem::Io(error)),
            }
            let expected = match name.compression {
                Compression::Zstd => 0xfd2f_b528_u32,
                Compression::Lz4 => 0x184d_2204,
            };
            if u32::from_le_bytes(magic) != expected {
                return Err(Problem::Foreign);
            }
            Ok(Self {
                path: path.to_path_buf(),
                name,
                file,
                opened,
                sum: None,
            })
        };
        open().map_err(|problem| Error {
            path: path.to_path_buf(),
            problem,
        })
    }

    pub fn name(&self) -> &Name {
        &self.name
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The file as it was when it was opened.
    pub fn id(&self) -> FileId {
        FileId::from(&self.opened)
    }

    /// The file must have this SHA-256. A [scan](Self::scan) computes it of
    /// the bytes it reads.
    pub fn expect_sum(&mut self, sum: Option<[u8; 32]>) {
        self.sum = sum;
    }

    pub fn error(&self, problem: Problem) -> Error {
        Error {
            path: self.path.clone(),
            problem,
        }
    }

    /// The bank, if it stands before the accounts, as the validator writes
    /// it. Reads only up to there and says nothing about the rest.
    /// `None` also for an archive that cannot be read: why, a
    /// [scan](Self::scan) says.
    /// Keeps to `pace` as a scan does; `None` also if that ends it.
    pub fn bank_in_front(&self, pace: &mut Pace) -> Option<BankInfo> {
        // Far above what the validator writes before the bank.
        const MOST: u64 = 1 << 30;
        let source = BufReader::with_capacity(READ_BYTES, self.source(pace, None));
        match self.name.compression {
            Compression::Zstd => {
                let decoder = zstd::stream::read::Decoder::with_buffer(source).ok()?;
                bank_in_front(decoder.take(MOST))
            }
            Compression::Lz4 => bank_in_front(lz4::Decoder::new(source).ok()?.take(MOST)),
        }
    }

    fn source<'a>(&'a self, pace: &'a mut Pace, hasher: Option<Hasher>) -> Source<'a> {
        Source {
            file: &self.file,
            len: self.opened.len(),
            at: 0,
            forgotten: 0,
            pace,
            hasher,
        }
    }

    /// Reads the archive from its beginning to its end. `Ok` only if it
    /// was whole; see the [module docs](self). What `visit` got before an
    /// error counts for nothing.
    pub fn scan(&self, pace: &mut Pace, visit: &mut impl Visit) -> Result<Scanned, Error> {
        let found = self.scan_inner(pace, visit);
        // However the end of the reading showed.
        if found.is_err() && pace.is_ended() {
            return Err(self.error(Problem::Ended));
        }
        found.map_err(|problem| self.error(problem))
    }

    fn scan_inner(&self, pace: &mut Pace, visit: &mut impl Visit) -> Result<Scanned, Problem> {
        let mut file = self.source(pace, self.sum.map(|_| Hasher::default()));
        let source = BufReader::with_capacity(READ_BYTES, &mut file);
        let scanned = match self.name.compression {
            Compression::Zstd => {
                let decoder = zstd::stream::read::Decoder::with_buffer(source)?;
                self.scan_tar(decoder, visit)
            }
            Compression::Lz4 => {
                let decoder = lz4::Decoder::new(source)?;
                self.scan_tar(decoder, visit)
            }
        }?;
        if let Some(given) = self.sum {
            let found = file.finish_sum()?;
            if found != given {
                return Err(Problem::Sum { given, found });
            }
        }
        let now = self.file.metadata().map_err(Problem::Io)?;
        if FileId::from(&now) != self.id() {
            return Err(Problem::Changed);
        }
        Ok(scanned)
    }

    fn scan_tar(&self, input: impl Read, visit: &mut impl Visit) -> Result<Scanned, Problem> {
        let ended = Cell::new(false);
        let mut tar = tar::Archive::new(Counted {
            input,
            bytes: 0,
            ended: &ended,
        });
        let (bank, storages, records) =
            self.scan_entries(&mut tar, visit)
                .map_err(|problem| match problem {
                    // However it showed: the input was over before the tar.
                    Problem::Damaged(_) if ended.get() => Problem::Truncated("inside the tar"),
                    other => other,
                })?;
        let mut input = tar.into_inner();
        // The first empty block has been read if there was one, and the
        // second one is still there. If the tar crate stopped because the
        // input ended, nothing is.
        let mut rest = [0; 4096];
        let mut after = 0_usize;
        loop {
            let read = match input.read(&mut rest) {
                Ok(0) => break,
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            };
            if rest.iter().take(read).any(|byte| *byte != 0) {
                return Err(Problem::Damaged("content after the end".to_owned()));
            }
            after = after.saturating_add(read);
        }
        if after < 512 {
            return Err(Problem::Truncated("without the end mark of the tar"));
        }
        if storages == 0 {
            return Err(Problem::Damaged("no accounts".to_owned()));
        }
        Ok(Scanned {
            bank: bank.ok_or_else(|| Problem::Damaged("no bank".to_owned()))?,
            storages,
            records,
            file_bytes: self.opened.len(),
            unpacked_bytes: input.bytes,
            // Compared after this, and an error if it differs.
            sum_matched: self.sum.is_some(),
        })
    }

    /// The bank, the number of storages and that of the records.
    fn scan_entries(
        &self,
        tar: &mut tar::Archive<impl Read>,
        visit: &mut impl Visit,
    ) -> Result<(Option<BankInfo>, u64, u64), Problem> {
        let mut version = false;
        let mut bank = None;
        let mut slots = HashSet::new();
        let mut records = 0_u64;
        // Raw: without it the crate reads a long name or an extended header
        // whole into memory, whatever length it states, before this code
        // sees the entry. The validator writes neither.
        for entry in tar.entries()?.raw(true) {
            let mut entry = entry?;
            let path = entry
                .path()?
                .to_str()
                .map(str::to_owned)
                .ok_or_else(|| Problem::Damaged("a name that is not text".to_owned()))?;
            let parts: Vec<&str> = path.trim_end_matches('/').split('/').collect();
            let kind = entry.header().entry_type();
            let size = entry.size();
            let is_file = kind.is_file();
            if !is_file && !kind.is_dir() {
                return Err(Problem::Damaged(format!(
                    "{path:?} is neither a file nor a directory"
                )));
            }
            match parts.as_slice() {
                ["snapshots"] | ["accounts"] | ["snapshots", _] if kind.is_dir() => {}
                ["snapshots", "status_cache"] if is_file => {}
                ["version"] if is_file && size <= 64 => {
                    let mut text = String::new();
                    entry.read_to_string(&mut text)?;
                    if version || text.trim() != VERSION {
                        return Err(Problem::Damaged(format!(
                            "version {text:?}, only one of {VERSION:?} is known"
                        )));
                    }
                    version = true;
                }
                ["snapshots", directory, file]
                    if is_file && directory == file && size <= MAX_BANK_BYTES =>
                {
                    let found = read_bank(&mut BufReader::with_capacity(UNPACKED_BYTES, entry))?;
                    if bank.is_some()
                        || slot_number(Some(file)) != Some(self.name.slot)
                        || found.slot != self.name.slot
                    {
                        return Err(Problem::Damaged(format!(
                            "{path} holds the bank of slot {}, the file name states slot {}",
                            found.slot, self.name.slot
                        )));
                    }
                    bank = Some(found);
                }
                ["accounts", file] if is_file => {
                    let slot = file
                        .split_once('.')
                        .filter(|(_, id)| slot_number(Some(id)).is_some())
                        .and_then(|(slot, _)| slot_number(Some(slot)))
                        .ok_or_else(|| Problem::Damaged(format!("unexpected entry {path:?}")))?;
                    if slot > self.name.slot || self.name.base.is_some_and(|base| slot <= base) {
                        return Err(Problem::Damaged(format!(
                            "{path} is of a slot the file name does not cover"
                        )));
                    }
                    if !slots.insert(slot) {
                        return Err(Problem::Damaged(format!("slot {slot} has two storages")));
                    }
                    if slots.len() > MAX_STORAGES {
                        return Err(Problem::Damaged("too many storages".to_owned()));
                    }
                    let mut input = BufReader::with_capacity(UNPACKED_BYTES, entry);
                    let found =
                        read_storage(&mut input, slot, size, visit).map_err(
                            |problem| match problem {
                                Problem::Damaged(what) => {
                                    Problem::Damaged(format!("{path}: {what}"))
                                }
                                other => other,
                            },
                        )?;
                    records = records.saturating_add(found);
                }
                _ => return Err(Problem::Damaged(format!("unexpected entry {path:?}"))),
            }
        }
        if !version {
            return Err(Problem::Damaged("no version".to_owned()));
        }
        let storages = u64::try_from(slots.len()).unwrap_or(u64::MAX);
        Ok((bank, storages, records))
    }
}

fn bank_in_front(input: impl Read) -> Option<BankInfo> {
    let mut tar = tar::Archive::new(input);
    for entry in tar.entries().ok()?.raw(true) {
        let entry = entry.ok()?;
        let path = entry.path().ok()?.to_str()?.to_owned();
        let parts: Vec<&str> = path.trim_end_matches('/').split('/').collect();
        match parts.as_slice() {
            ["snapshots", directory, file] if directory == file => {
                return read_bank(&mut BufReader::with_capacity(UNPACKED_BYTES, entry)).ok();
            }
            ["accounts", _] => return None,
            _ => {}
        }
    }
    None
}

/// The records of one storage of `size` bytes. Returns how many.
fn read_storage(
    input: &mut impl BufRead,
    slot: u64,
    size: u64,
    visit: &mut impl Visit,
) -> Result<u64, Problem> {
    let damaged = |what: &str, at: u64| Problem::Damaged(format!("{what} at byte {at}"));
    let mut at = 0_u64;
    let mut records = 0_u64;
    while at < size {
        let left = size.saturating_sub(at);
        if left < RECORD_HEADER_BYTES as u64 {
            return Err(damaged("a record that does not fit", at));
        }
        let mut header = [0; RECORD_HEADER_BYTES];
        input.read_exact(&mut header).map_err(in_storage)?;
        let left = left.saturating_sub(RECORD_HEADER_BYTES as u64);
        let mut fields = Fields(&header[..]);
        let _write_version = fields.u64()?;
        let data_len = fields.u64()?;
        let key = fields.bytes()?;
        let lamports = fields.u64()?;
        let _rent_epoch = fields.u64()?;
        let owner = fields.bytes()?;
        let [executable, ..] = fields.bytes::<8>()?;
        if lamports == 0 && key == [0; 32] {
            // The validator ends a storage here: room that was never
            // written, and all of it is zero.
            if header.iter().any(|byte| *byte != 0) || skip(input, left)? {
                return Err(damaged("content after the last record", at));
            }
            break;
        }
        if data_len > MAX_DATA_BYTES || data_len > left || executable > 1 {
            return Err(damaged("a record that cannot be one", at));
        }
        let record = Record {
            slot,
            offset: at,
            key,
            owner,
            lamports,
            data_len,
        };
        records = records.saturating_add(1);
        if visit.record(&record) {
            let len = usize::try_from(data_len).unwrap_or(usize::MAX);
            let mut data = vec![0; len];
            input.read_exact(&mut data).map_err(in_storage)?;
            visit.data(&record, data)?;
        } else {
            skip(input, data_len)?;
        }
        // Filled up to 8 bytes, but for the last one of an old file.
        let left = left.saturating_sub(data_len);
        let padding = (data_len.wrapping_neg() & 7).min(left);
        if skip(input, padding)? {
            return Err(damaged("content between two records", at));
        }
        at = size.saturating_sub(left.saturating_sub(padding));
    }
    Ok(records)
}

fn in_storage(error: io::Error) -> Problem {
    match Problem::from(error) {
        Problem::Truncated(_) => Problem::Truncated("inside a storage"),
        other => other,
    }
}

/// Passes over `len` bytes. Returns whether any of them was not zero.
fn skip(input: &mut impl BufRead, mut len: u64) -> Result<bool, Problem> {
    let mut content = false;
    while len > 0 {
        let held = input.fill_buf().map_err(in_storage)?;
        if held.is_empty() {
            return Err(Problem::Truncated("inside a storage"));
        }
        let take = held.len().min(usize::try_from(len).unwrap_or(usize::MAX));
        content = content || held.iter().take(take).any(|byte| *byte != 0);
        input.consume(take);
        len = len.saturating_sub(take as u64);
    }
    Ok(content)
}

/// Little-endian fields in the order they are written.
struct Fields<R>(R);

impl<R: Read> Fields<R> {
    fn bytes<const N: usize>(&mut self) -> Result<[u8; N], Problem> {
        let mut bytes = [0; N];
        self.0
            .read_exact(&mut bytes)
            .map_err(|error| match Problem::from(error) {
                Problem::Truncated(_) => Problem::Damaged("the bank ends too early".to_owned()),
                other => other,
            })?;
        Ok(bytes)
    }

    fn u64(&mut self) -> Result<u64, Problem> {
        self.bytes().map(u64::from_le_bytes)
    }

    /// Whether an optional field is there.
    fn option(&mut self) -> Result<bool, Problem> {
        match self.bytes()? {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(Problem::Damaged("the bank does not parse".to_owned())),
        }
    }

    /// The length of a list. `most` is far above what a bank has.
    fn count(&mut self, most: u64) -> Result<u64, Problem> {
        self.u64().and_then(|count| {
            if count > most {
                return Err(Problem::Damaged("the bank does not parse".to_owned()));
            }
            Ok(count)
        })
    }
}

/// The first fields of the bank, in the order of `SerializableVersionedBank`
/// of the runtime. The rest of the file is not looked at.
fn read_bank(input: &mut impl Read) -> Result<BankInfo, Problem> {
    const MOST: u64 = 1 << 20;
    let mut fields = Fields(input);
    // The queue of recent blockhashes.
    fields.u64()?;
    if fields.option()? {
        fields.bytes::<32>()?;
    }
    for _ in 0..fields.count(MOST)? {
        fields.bytes::<56>()?;
    }
    fields.u64()?;
    // Ancestors.
    for _ in 0..fields.count(MOST)? {
        fields.bytes::<16>()?;
    }
    let hash = fields.bytes()?;
    let parent_hash = fields.bytes()?;
    let parent_slot = fields.u64()?;
    let mut hard_forks = Vec::new();
    for _ in 0..fields.count(MAX_HARD_FORKS)? {
        hard_forks.push((fields.u64()?, fields.u64()?));
    }
    // Transactions, ticks, signatures, capitalization, the last tick.
    fields.bytes::<40>()?;
    if fields.option()? {
        fields.u64()?;
    }
    // Ticks in a slot and nanoseconds of a slot.
    fields.bytes::<24>()?;
    let genesis_creation_time = i64::from_le_bytes(fields.bytes()?);
    // Slots in a year, bytes of account data.
    fields.bytes::<16>()?;
    let slot = fields.u64()?;
    Ok(BankInfo {
        slot,
        parent_slot,
        hash,
        parent_hash,
        hard_forks,
        genesis_creation_time,
    })
}

/// The file from its beginning, at the pace allowed. Reads by position, so
/// a file can be scanned more than once.
struct Source<'a> {
    file: &'a File,
    len: u64,
    at: u64,
    forgotten: u64,
    pace: &'a mut Pace,
    /// Of what was read so far, if a sum is to be compared.
    hasher: Option<Hasher>,
}

impl Source<'_> {
    /// The SHA-256 of the whole file. What the decompressor left unread, if
    /// it did, is read here.
    fn finish_sum(&mut self) -> Result<[u8; 32], Problem> {
        let mut rest = [0; 4096];
        while self.read(&mut rest)? != 0 {}
        let hasher = self.hasher.take().unwrap_or_default();
        Ok(hasher.result().to_bytes())
    }
}

impl Read for Source<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        // Never past the length the file had when it was opened.
        let left = usize::try_from(self.len.saturating_sub(self.at)).unwrap_or(usize::MAX);
        let most = left.min(out.len());
        let Some(out) = out.get_mut(..most).filter(|out| !out.is_empty()) else {
            return Ok(0);
        };
        if !self.pace.take(out.len()) {
            return Err(io::Error::other("ended"));
        }
        let read = self.file.read_at(out, self.at)?;
        if let (Some(hasher), Some(read)) = (&mut self.hasher, out.get(..read)) {
            hasher.hash(read);
        }
        if read == 0 {
            // Shorter than when it was opened.
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.at = self.at.saturating_add(read as u64);
        if self.at.saturating_sub(self.forgotten) >= FORGET_BYTES {
            // Give the pages back: a full archive would push everything
            // else out of the host's page cache. Advice only.
            // SAFETY: integer arguments, and the descriptor is open.
            unsafe {
                libc::posix_fadvise(
                    self.file.as_raw_fd(),
                    i64::try_from(self.forgotten).unwrap_or(0),
                    i64::try_from(self.at.saturating_sub(self.forgotten)).unwrap_or(0),
                    libc::POSIX_FADV_DONTNEED,
                );
            }
            self.forgotten = self.at;
        }
        Ok(read)
    }
}

struct Counted<'a, R> {
    input: R,
    bytes: u64,
    /// Set when the input has nothing more.
    ended: &'a Cell<bool>,
}

impl<R: Read> Read for Counted<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let read = self.input.read(out)?;
        if read == 0 && !out.is_empty() {
            self.ended.set(true);
        }
        self.bytes = self.bytes.saturating_add(read as u64);
        Ok(read)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn a_bank_can_follow_only_one_of_its_own_ledger() {
        let base = BankInfo {
            slot: 10,
            parent_slot: 9,
            hash: [10; 32],
            parent_hash: [9; 32],
            hard_forks: vec![(3, 1)],
            genesis_creation_time: 7,
        };
        let later = BankInfo {
            slot: 12,
            parent_slot: 11,
            hash: [12; 32],
            parent_hash: [11; 32],
            hard_forks: vec![(3, 1), (11, 1)],
            ..base.clone()
        };
        assert!(later.can_follow(&base));
        let wrong = [
            BankInfo {
                genesis_creation_time: 8,
                ..later.clone()
            },
            BankInfo {
                hard_forks: vec![],
                ..later.clone()
            },
            BankInfo {
                hard_forks: vec![(2, 1), (3, 1)],
                ..later.clone()
            },
            // The base is its parent, with another hash.
            BankInfo {
                parent_slot: 10,
                ..later
            },
        ];
        for bank in wrong {
            assert!(!bank.can_follow(&base), "{bank:?}");
        }
    }

    const HASH: &str = "FKKeHDxvHmoKiNwLZuCZUkjatFgB3YP9CF8fnQ2QLgdL";

    fn parse(name: &str) -> Result<Name, Problem> {
        Name::parse(&Path::new("/some/where").join(name))
    }

    #[test]
    fn only_the_names_of_finished_archives_are_taken() {
        let full = parse(&format!("snapshot-100-{HASH}.tar.zst")).unwrap();
        assert_eq!((full.base, full.slot), (None, 100));
        assert_eq!(full.compression, Compression::Zstd);
        let incremental = parse(&format!("incremental-snapshot-100-250-{HASH}.tar.lz4")).unwrap();
        assert_eq!((incremental.base, incremental.slot), (Some(100), 250));
        assert_eq!(incremental.compression, Compression::Lz4);
        for name in [
            format!("tmp-snapshot-archive-100-{HASH}.tar.zst"),
            "tmp-snapshot-archive-100.tar.zst".to_owned(),
            format!("snapshot-100-{HASH}.tar.zst.part"),
            format!("snapshot-100-{HASH}.tar.zst.aria2"),
            format!("snapshot-+100-{HASH}.tar.zst"),
            format!("snapshot-100-200-{HASH}.tar.zst"),
            format!("incremental-snapshot-100-{HASH}.tar.zst"),
            format!("incremental-snapshot-250-250-{HASH}.tar.zst"),
            "snapshot-100-short.tar.zst".to_owned(),
            "ledger.tar.zst".to_owned(),
        ] {
            assert!(matches!(parse(&name), Err(Problem::Name)), "{name}");
        }
        for extension in ["tar", "tar.bz2", "tar.gz"] {
            assert!(matches!(
                parse(&format!("snapshot-100-{HASH}.{extension}")),
                Err(Problem::Compression(found)) if found == extension
            ));
        }
    }

    struct Keep(Vec<(Record, Vec<u8>)>);

    impl Visit for Keep {
        fn record(&mut self, _record: &Record) -> bool {
            true
        }
        fn data(&mut self, record: &Record, data: Vec<u8>) -> Result<(), Problem> {
            self.0.push((*record, data));
            Ok(())
        }
    }

    fn raw(key: u8, lamports: u64, data: &[u8], padded: bool) -> Vec<u8> {
        let mut out = vec![0; RECORD_HEADER_BYTES];
        out[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
        out[16..48].fill(key);
        out[48..56].copy_from_slice(&lamports.to_le_bytes());
        out[64..96].fill(9);
        out.extend_from_slice(data);
        while padded && !out.len().is_multiple_of(8) {
            out.push(0);
        }
        out
    }

    fn storage(bytes: &[u8]) -> Result<Vec<(Record, Vec<u8>)>, Problem> {
        let mut keep = Keep(Vec::new());
        let size = bytes.len() as u64;
        let found = read_storage(&mut &bytes[..], 7, size, &mut keep)?;
        assert_eq!(found, keep.0.len() as u64);
        Ok(keep.0)
    }

    #[test]
    fn the_records_of_a_storage_fill_it_exactly() {
        let two = [raw(1, 5, b"abc", true), raw(2, 0, b"", true)].concat();
        let found = storage(&two).unwrap();
        assert_eq!(found[0].1, b"abc");
        assert_eq!((found[0].0.slot, found[0].0.offset), (7, 0));
        assert_eq!((found[1].0.offset, found[1].0.lamports), (144, 0));
        assert_eq!(found[1].0.owner, [9; 32]);

        // The last record of an old file is not filled up; room that was
        // never written may follow the last record.
        let old = [raw(1, 5, b"", true), raw(2, 5, b"abc", false)].concat();
        assert_eq!(storage(&old).unwrap().len(), 2);
        let room = [raw(1, 5, b"abc", true), vec![0; 4096]].concat();
        assert_eq!(storage(&room).unwrap().len(), 1);

        let damaged = |bytes: &[u8]| matches!(storage(bytes), Err(Problem::Damaged(_)));
        assert!(damaged(&two[..two.len() - 8]));
        let mut longer = two.clone();
        longer[8] = 200;
        assert!(damaged(&longer));
        let mut between = two.clone();
        between[RECORD_HEADER_BYTES + 5] = 1;
        assert!(damaged(&between));
        let mut behind = room;
        *behind.last_mut().unwrap() = 1;
        assert!(damaged(&behind));
    }
}
