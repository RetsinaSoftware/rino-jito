//! The two files by which a module and the fill tool speak (pool cache
//! design, part D).
//!
//! The module writes a *request*: which accounts it wants and the slot that
//! the archives must reach. The tool, a program of its own, reads a
//! snapshot archive and writes a *result*: those accounts and what the
//! archive says about its ledger. The module reads the result and stores
//! the entries itself, so it stays the only writer of its cache file.
//!
//! Both files lie in a directory the operator names, [`REQUEST_NAME`] and
//! [`RESULT_NAME`]. Each is written under a temporary name and renamed when
//! it is complete. The tool may run on another host: then the request is
//! copied there and the result back.
//!
//! # Format
//!
//! Little-endian. A file begins with a magic of 8 bytes, the format
//! version, and the length of its header, which follows with a sum of its
//! own. A request is only that. In a result the entries follow, each as
//! [`ENTRY`], key, owner, slot, lamports, data length and data, and then
//! the end: [`END`], the number of entries, the bytes of their data, and a
//! sum over everything before it. Nothing may follow.
//!
//! # What a result proves
//!
//! [`Results::next`] returns the [`End`] only if all of that is there and
//! right. A tool ended half way leaves no file of the final name, and a
//! file cut or damaged on its way has no valid end. The sum is
//! [`file::sum`](crate::file::sum): it finds damage, not someone who makes
//! up a file. Therefore [`open`] takes only a regular file, no link, that
//! belongs to the user of this process and that nobody else may write.
//!
//! The result says nothing about accounts that are not in it, and the
//! entries are no baseline: a module reads each one by key before it uses
//! it.

use {
    crate::{Pubkey, file::sum},
    std::{
        collections::HashMap,
        fmt,
        fs::{self, File, OpenOptions},
        io::{self, BufReader, BufWriter, Read, Seek, Write},
        os::{
            fd::AsRawFd,
            unix::fs::{MetadataExt, OpenOptionsExt},
        },
        path::{Path, PathBuf},
    },
};

/// The name of the request in the directory of the fill.
pub const REQUEST_NAME: &str = "fill.request";
/// The name of the result in the directory of the fill.
pub const RESULT_NAME: &str = "fill.result";
/// The version of both formats.
pub const FORMAT_VERSION: u32 = 3;

const REQUEST_MAGIC: [u8; 8] = *b"MEVFILRQ";
const RESULT_MAGIC: [u8; 8] = *b"MEVFILRS";
/// Begins an entry of a result.
pub const ENTRY: [u8; 8] = *b"account:";
/// Begins the end of a result.
pub const END: [u8; 8] = *b"complete";
/// Bytes of an entry before its data.
const ENTRY_BYTES: usize = 96;
/// Bytes of the end.
const END_BYTES: usize = 32;
/// The most data an account has.
pub const MAX_DATA_BYTES: u64 = 10 << 20;
/// Bounds of a header, so that a wrong length costs no memory.
const MAX_HEADER_BYTES: usize = 4 << 20;
/// Terms of a filter.
pub const MAX_TERMS: usize = 1024;
/// Conditions on the bytes of one term, and bytes of one condition.
pub const MAX_BYTES_AT: usize = 16;
pub const MAX_BYTES: usize = 128;
/// Pairs of slot and bank hash in a result: what the sysvar holds.
pub const MAX_SLOT_HASHES: usize = 512;
/// Hard forks and archive names in a result.
const MAX_HARD_FORKS: usize = 4096;
const MAX_ARCHIVES: usize = 2;
const MAX_NAME_BYTES: usize = 255;

/// The address of the sysvar that holds the bank hashes of the last slots,
/// `SysvarS1otHashes111111111111111111111111111`.
pub const SLOT_HASHES: Pubkey = [
    6, 167, 213, 23, 25, 47, 10, 175, 198, 242, 101, 227, 251, 119, 204, 122, 218, 130, 197, 41,
    208, 190, 59, 19, 110, 45, 0, 85, 32, 0, 0, 0,
];

/// Why a file was not read or not written.
#[derive(Debug)]
pub enum Error {
    /// There is no such file.
    Missing,
    /// Not a regular file, or a link.
    NotAFile,
    /// Of another user, or others may write it.
    NotOurs,
    /// Another file, or another version of the format.
    Foreign,
    /// The content contradicts itself, or its sum is wrong.
    Damaged(&'static str),
    /// More than the format holds.
    TooLarge(&'static str),
    /// Another tool writes to this place.
    Busy,
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => write!(f, "no such file"),
            Self::NotAFile => write!(f, "not a regular file"),
            Self::NotOurs => write!(
                f,
                "the file belongs to another user, or others may write it"
            ),
            Self::Foreign => write!(f, "not a file of this format and version"),
            Self::Damaged(what) => write!(f, "cut off or damaged: {what}"),
            Self::TooLarge(what) => write!(f, "too many or too long: {what}"),
            Self::Busy => write!(f, "another process writes this file"),
            Self::Io(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::UnexpectedEof => Self::Damaged("it ends too early"),
            io::ErrorKind::NotFound => Self::Missing,
            _ => Self::Io(error),
        }
    }
}

/// Accounts of one owner program, narrowed by what a module can state
/// without its own code. An account passes a term if it passes all of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Term {
    pub owner: Pubkey,
    /// The least and the most data length.
    pub data_len: Option<(u64, u64)>,
    /// At each offset the data has these bytes.
    pub bytes_at: Vec<(u64, Vec<u8>)>,
}

impl Term {
    /// All accounts of `owner`.
    pub fn owner(owner: Pubkey) -> Self {
        Self {
            owner,
            ..Self::default()
        }
    }

    /// Whether an account of this owner and length may pass.
    pub fn may_pass(&self, owner: &Pubkey, data_len: u64) -> bool {
        self.owner == *owner
            && self
                .data_len
                .is_none_or(|(least, most)| (least..=most).contains(&data_len))
    }

    pub fn passes(&self, owner: &Pubkey, data: &[u8]) -> bool {
        self.may_pass(owner, data.len() as u64)
            && self.bytes_at.iter().all(|(offset, bytes)| {
                usize::try_from(*offset)
                    .ok()
                    .and_then(|offset| data.get(offset..))
                    .is_some_and(|data| data.starts_with(bytes))
            })
    }
}

/// An account with lamports passes if it passes one of the terms.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub terms: Vec<Term>,
}

/// Why a module refused a result that answered its request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// It is of another ledger, or its ledger cannot be told. That speaks
    /// against the archive that gave the bank hashes, the newest one.
    Ledger,
    /// The file was cut off, changed, or not the module's own. That speaks
    /// against no archive.
    Result,
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ledger => write!(f, "another ledger, or one that cannot be told"),
            Self::Result => write!(f, "the result file was not whole or not the module's own"),
        }
    }
}

/// A result that the module refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    /// The number it had.
    pub number: u64,
    pub why: Why,
}

/// What a module asks of the tool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The result repeats it. It changes only when the module refuses a
    /// result, and the numbers of a module that was started again are not
    /// those of before. So another number alone says nothing about a
    /// result of before: `refused` does.
    pub number: u64,
    /// The result refused last. It stays here while S or the filter change.
    pub refused: Option<Refused>,
    /// The shred version the validator stated. Nothing in an archive can
    /// be compared with it; it is carried to the result.
    pub shred_version: u32,
    /// S: the archives must reach at least this slot.
    pub least_slot: u64,
    /// The module has everything up to this slot: an incremental archive
    /// with its base at or below it is enough. `None`: a full archive is
    /// needed. A module whose cache has the mark "entries missing" states
    /// none, since what it lacks can be older.
    pub has_through: Option<u64>,
    pub filter: Filter,
}

/// What the tool states about the archives it read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// Of the request, as the next two.
    pub number: u64,
    pub shred_version: u32,
    pub filter: Filter,
    /// Everything that passes the filter up to this slot is here, if it
    /// changed after `since`.
    pub slot: u64,
    /// The base of an incremental archive that was read alone; `None` if a
    /// full one was read.
    pub since: Option<u64>,
    /// The hash of the bank at `slot`.
    pub bank_hash: [u8; 32],
    /// Slot and bank hash of the last slots before `slot`, the newest
    /// first, as the archive has them.
    pub slot_hashes: Vec<(u64, [u8; 32])>,
    pub hard_forks: Vec<(u64, u64)>,
    /// Unix time, in seconds.
    pub genesis_creation_time: i64,
    /// The archives, in the order they were read.
    pub archives: Vec<ArchiveRead>,
}

/// An archive the tool read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveRead {
    /// Its file name, for the log.
    pub name: String,
    /// Its bytes had the SHA-256 that the operator gave. `false`: none was
    /// given, so damage inside an account would not have been noticed. One
    /// that differs gives no result.
    pub sum_matched: bool,
}

impl Header {
    /// Whether the result fits what `request` asks for now. A module may
    /// have started again since the result was asked for.
    pub fn answers(&self, request: &Request) -> Result<(), Mismatch> {
        if self.number != request.number {
            return Err(Mismatch::Number);
        }
        if self.shred_version != request.shred_version {
            return Err(Mismatch::ShredVersion);
        }
        if self.filter != request.filter {
            return Err(Mismatch::Filter);
        }
        if self.slot < request.least_slot {
            return Err(Mismatch::BelowSlot {
                slot: self.slot,
                least: request.least_slot,
            });
        }
        if let Some(since) = self.since
            && request.has_through.is_none_or(|through| through < since)
        {
            return Err(Mismatch::Since(since));
        }
        Ok(())
    }
}

/// Why a whole result is not the answer to a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mismatch {
    Number,
    ShredVersion,
    Filter,
    BelowSlot {
        slot: u64,
        least: u64,
    },
    /// It has only what changed after this slot, and the module does not
    /// have everything up to it.
    Since(u64),
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number => write!(f, "it was made for an earlier request"),
            Self::ShredVersion => write!(f, "it was made for another shred version"),
            Self::Filter => write!(f, "it was made for another filter"),
            Self::BelowSlot { slot, least } => {
                write!(f, "it is of slot {slot}, at least {least} is needed")
            }
            Self::Since(since) => write!(
                f,
                "it has only what changed after slot {since}, which is not enough"
            ),
        }
    }
}

/// An account of a result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub key: Pubkey,
    pub owner: Pubkey,
    /// The slot of the archive's storage the account was in: at most the
    /// slot of the result. See the docs of the tool's reader.
    pub slot: u64,
    pub lamports: u64,
    pub data: Vec<u8>,
}

/// The end of a whole result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct End {
    pub entries: u64,
    pub data_bytes: u64,
    /// Over all bytes before it.
    pub sum: u64,
}

#[derive(Default)]
struct Out(Vec<u8>);

impl Out {
    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    fn option(&mut self, value: Option<u64>) {
        self.u64(u64::from(value.is_some()));
        self.u64(value.unwrap_or(0));
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.u64(bytes.len() as u64);
        self.0.extend_from_slice(bytes);
    }

    fn filter(&mut self, filter: &Filter) -> Result<(), Error> {
        if filter.terms.len() > MAX_TERMS
            || filter.terms.iter().any(|term| {
                term.bytes_at.len() > MAX_BYTES_AT
                    || term
                        .bytes_at
                        .iter()
                        .any(|(_, bytes)| bytes.len() > MAX_BYTES)
            })
        {
            return Err(Error::TooLarge("filter"));
        }
        self.u64(filter.terms.len() as u64);
        for term in &filter.terms {
            self.0.extend_from_slice(&term.owner);
            self.option(term.data_len.map(|(least, _)| least));
            self.u64(term.data_len.map_or(0, |(_, most)| most));
            self.u64(term.bytes_at.len() as u64);
            for (offset, bytes) in &term.bytes_at {
                self.u64(*offset);
                self.bytes(bytes);
            }
        }
        Ok(())
    }
}

struct In<'a>(&'a [u8]);

impl<'a> In<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (taken, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(Error::Damaged("header"))?;
        self.0 = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let taken = self.take(N)?;
        taken.try_into().map_err(|_| Error::Damaged("header"))
    }

    fn u64(&mut self) -> Result<u64, Error> {
        self.array().map(u64::from_le_bytes)
    }

    fn u32(&mut self) -> Result<u32, Error> {
        u32::try_from(self.u64()?).map_err(|_| Error::Damaged("header"))
    }

    fn option(&mut self) -> Result<Option<u64>, Error> {
        match (self.u64()?, self.u64()?) {
            (0, _) => Ok(None),
            (1, value) => Ok(Some(value)),
            _ => Err(Error::Damaged("header")),
        }
    }

    fn count(&mut self, most: usize) -> Result<usize, Error> {
        usize::try_from(self.u64()?)
            .ok()
            .filter(|count| *count <= most)
            .ok_or(Error::Damaged("header"))
    }

    fn filter(&mut self) -> Result<Filter, Error> {
        let mut terms = Vec::new();
        for _ in 0..self.count(MAX_TERMS)? {
            let owner = self.array()?;
            let least = self.option()?;
            let most = self.u64()?;
            let mut bytes_at = Vec::new();
            for _ in 0..self.count(MAX_BYTES_AT)? {
                let offset = self.u64()?;
                let len = self.count(MAX_BYTES)?;
                bytes_at.push((offset, self.take(len)?.to_vec()));
            }
            terms.push(Term {
                owner,
                data_len: least.map(|least| (least, most)),
                bytes_at,
            });
        }
        Ok(Filter { terms })
    }

    fn end(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Damaged("header"))
        }
    }
}

/// Magic, version, length, header, and the sum of the header.
fn framed(magic: [u8; 8], header: &[u8]) -> Result<Vec<u8>, Error> {
    let len = u32::try_from(header.len())
        .ok()
        .filter(|_| header.len() <= MAX_HEADER_BYTES)
        .ok_or(Error::TooLarge("header"))?;
    let mut out = Vec::new();
    out.extend_from_slice(&magic);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(header);
    out.extend_from_slice(&sum(0, header).to_le_bytes());
    Ok(out)
}

/// The header of a file and all bytes read for it.
fn unframed(magic: [u8; 8], input: &mut impl Read) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut start = [0; 16];
    // Too short for any file of this format: not one.
    input.read_exact(&mut start).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Error::Foreign
        } else {
            Error::Io(error)
        }
    })?;
    let mut fields = In(&start);
    let found: [u8; 8] = fields.array()?;
    let version = u32::from_le_bytes(fields.array()?);
    if found != magic || version != FORMAT_VERSION {
        return Err(Error::Foreign);
    }
    let len = usize::try_from(u32::from_le_bytes(fields.array()?))
        .ok()
        .filter(|len| *len <= MAX_HEADER_BYTES)
        .ok_or(Error::Damaged("header"))?;
    let mut header = vec![0; len];
    input.read_exact(&mut header)?;
    let mut stated = [0; 8];
    input.read_exact(&mut stated)?;
    if u64::from_le_bytes(stated) != sum(0, &header) {
        return Err(Error::Damaged("sum of the header"));
    }
    let mut all = start.to_vec();
    all.extend_from_slice(&header);
    all.extend_from_slice(&stated);
    Ok((header, all))
}

/// Opens a request or a result: a regular file, not a link, of the user of
/// this process, that nobody else may write.
pub fn open(path: &Path) -> Result<File, Error> {
    let file = OpenOptions::new()
        .read(true)
        // Without `O_NONBLOCK` the open of a pipe would wait for a writer.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|error| match error.raw_os_error() {
            Some(libc::ELOOP) => Error::NotAFile,
            _ => Error::from(error),
        })?;
    let stat = file.metadata()?;
    if !stat.is_file() {
        return Err(Error::NotAFile);
    }
    // SAFETY: no argument; cannot fail.
    if stat.uid() != unsafe { libc::geteuid() } || stat.mode() & 0o022 != 0 {
        return Err(Error::NotOurs);
    }
    Ok(file)
}

/// A file under its temporary name, beside the final one. Held by one
/// process at a time; it goes when it is dropped without [`Temporary::publish`].
struct Temporary {
    file: File,
    temporary: PathBuf,
    path: PathBuf,
    published: bool,
}

impl Temporary {
    fn new(path: &Path) -> Result<Self, Error> {
        let mut name = path.file_name().ok_or(Error::NotAFile)?.to_os_string();
        name.push(".tmp");
        let temporary = path.with_file_name(name);
        loop {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
                .open(&temporary)
                .map_err(|error| match error.raw_os_error() {
                    Some(libc::ELOOP | libc::EISDIR | libc::ENXIO) => Error::NotAFile,
                    _ => Error::Io(error),
                })?;
            let stat = file.metadata()?;
            if !stat.is_file() {
                return Err(Error::NotAFile);
            }
            // SAFETY: no argument; cannot fail.
            if stat.uid() != unsafe { libc::geteuid() } || stat.mode() & 0o022 != 0 {
                return Err(Error::NotOurs);
            }
            // SAFETY: an open descriptor and flags.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                let error = io::Error::last_os_error();
                return Err(match error.raw_os_error() {
                    Some(libc::EWOULDBLOCK) => Error::Busy,
                    _ => Error::Io(error),
                });
            }
            // Another process may have renamed it between the open and the
            // lock: then it is a published file now, not ours to change.
            match fs::symlink_metadata(&temporary) {
                Ok(now) if (now.dev(), now.ino()) == (stat.dev(), stat.ino()) => {}
                Ok(_) => continue,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(Error::Io(error)),
            }
            // What a process that was ended has left.
            file.set_len(0)?;
            return Ok(Self {
                file,
                temporary,
                path: path.to_path_buf(),
                published: false,
            });
        }
    }

    fn publish(mut self) -> Result<(), Error> {
        fs::rename(&self.temporary, &self.path).map_err(Error::Io)?;
        self.published = true;
        Ok(())
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.temporary);
        }
    }
}

/// Takes away what a process that was killed has left of a file at `path`:
/// the temporary name only. [`Error::Busy`] if a process is writing it.
pub fn remove_unfinished(path: &Path) -> Result<(), Error> {
    Temporary::new(path).map(drop)
}

/// Writes the request to `path`, in place of an earlier one.
pub fn write_request(path: &Path, request: &Request) -> Result<(), Error> {
    let mut out = Out::default();
    out.u64(request.number);
    out.u64(match request.refused.map(|refused| refused.why) {
        None => 0,
        Some(Why::Ledger) => 1,
        Some(Why::Result) => 2,
    });
    out.u64(request.refused.map_or(0, |refused| refused.number));
    out.u64(u64::from(request.shred_version));
    out.u64(request.least_slot);
    out.option(request.has_through);
    out.filter(&request.filter)?;
    let mut temporary = Temporary::new(path)?;
    temporary.file.write_all(&framed(REQUEST_MAGIC, &out.0)?)?;
    temporary.publish()
}

/// Reads the request at `path`.
pub fn read_request(path: &Path) -> Result<Request, Error> {
    let mut file = open(path)?;
    let (header, _) = unframed(REQUEST_MAGIC, &mut file)?;
    if file.read(&mut [0])? != 0 {
        return Err(Error::Damaged("content after the end"));
    }
    let mut fields = In(&header);
    let number = fields.u64()?;
    let why = match fields.u64()? {
        0 => None,
        1 => Some(Why::Ledger),
        2 => Some(Why::Result),
        _ => return Err(Error::Damaged("header")),
    };
    let refused_number = fields.u64()?;
    let request = Request {
        number,
        refused: why.map(|why| Refused {
            number: refused_number,
            why,
        }),
        shred_version: fields.u32()?,
        least_slot: fields.u64()?,
        has_through: fields.option()?,
        filter: fields.filter()?,
    };
    fields.end()?;
    Ok(request)
}

fn header_bytes(header: &Header) -> Result<Vec<u8>, Error> {
    if header.slot_hashes.len() > MAX_SLOT_HASHES
        || header.hard_forks.len() > MAX_HARD_FORKS
        || header.archives.len() > MAX_ARCHIVES
        || header
            .archives
            .iter()
            .any(|read| read.name.len() > MAX_NAME_BYTES)
    {
        return Err(Error::TooLarge("header"));
    }
    let mut out = Out::default();
    out.u64(header.number);
    out.u64(u64::from(header.shred_version));
    out.filter(&header.filter)?;
    out.u64(header.slot);
    out.option(header.since);
    out.0.extend_from_slice(&header.bank_hash);
    out.u64(header.slot_hashes.len() as u64);
    for (slot, hash) in &header.slot_hashes {
        out.u64(*slot);
        out.0.extend_from_slice(hash);
    }
    out.u64(header.hard_forks.len() as u64);
    for (slot, count) in &header.hard_forks {
        out.u64(*slot);
        out.u64(*count);
    }
    out.0
        .extend_from_slice(&header.genesis_creation_time.to_le_bytes());
    out.u64(header.archives.len() as u64);
    for read in &header.archives {
        out.bytes(read.name.as_bytes());
        out.u64(u64::from(read.sum_matched));
    }
    framed(RESULT_MAGIC, &out.0)
}

fn parse_header(bytes: &[u8]) -> Result<Header, Error> {
    let mut fields = In(bytes);
    let number = fields.u64()?;
    let shred_version = fields.u32()?;
    let filter = fields.filter()?;
    let slot = fields.u64()?;
    let since = fields.option()?;
    let bank_hash = fields.array()?;
    let mut slot_hashes = Vec::new();
    for _ in 0..fields.count(MAX_SLOT_HASHES)? {
        slot_hashes.push((fields.u64()?, fields.array()?));
    }
    let mut hard_forks = Vec::new();
    for _ in 0..fields.count(MAX_HARD_FORKS)? {
        hard_forks.push((fields.u64()?, fields.u64()?));
    }
    let genesis_creation_time = i64::from_le_bytes(fields.array()?);
    let mut archives = Vec::new();
    for _ in 0..fields.count(MAX_ARCHIVES)? {
        let len = fields.count(MAX_NAME_BYTES)?;
        archives.push(ArchiveRead {
            name: String::from_utf8_lossy(fields.take(len)?).into_owned(),
            sum_matched: match fields.u64()? {
                0 => false,
                1 => true,
                _ => return Err(Error::Damaged("header")),
            },
        });
    }
    fields.end()?;
    Ok(Header {
        number,
        shred_version,
        filter,
        slot,
        since,
        bank_hash,
        slot_hashes,
        hard_forks,
        genesis_creation_time,
        archives,
    })
}

/// Writes a result. Dropped before [`ResultWriter::finish`] it leaves
/// nothing.
pub struct ResultWriter {
    temporary: Temporary,
    out: BufWriter<File>,
    end: End,
}

impl ResultWriter {
    pub fn new(path: &Path, header: &Header) -> Result<Self, Error> {
        let bytes = header_bytes(header)?;
        let temporary = Temporary::new(path)?;
        let mut out = BufWriter::with_capacity(1 << 20, temporary.file.try_clone()?);
        out.write_all(&bytes)?;
        Ok(Self {
            temporary,
            out,
            end: End {
                entries: 0,
                data_bytes: 0,
                sum: sum(0, &bytes),
            },
        })
    }

    pub fn entry(
        &mut self,
        key: &Pubkey,
        owner: &Pubkey,
        slot: u64,
        lamports: u64,
        data: &[u8],
    ) -> Result<(), Error> {
        let len = data.len() as u64;
        if len > MAX_DATA_BYTES {
            return Err(Error::TooLarge("account data"));
        }
        let mut head = Out::default();
        head.0.extend_from_slice(&ENTRY);
        head.0.extend_from_slice(key);
        head.0.extend_from_slice(owner);
        head.u64(slot);
        head.u64(lamports);
        head.u64(len);
        self.out.write_all(&head.0)?;
        self.out.write_all(data)?;
        self.end.sum = sum(sum(self.end.sum, &head.0), data);
        self.end.entries = self.end.entries.saturating_add(1);
        self.end.data_bytes = self.end.data_bytes.saturating_add(len);
        Ok(())
    }

    /// Writes the end, reads the whole file back once, and gives it its
    /// final name.
    pub fn finish(mut self) -> Result<End, Error> {
        let mut end = Out::default();
        end.0.extend_from_slice(&END);
        end.u64(self.end.entries);
        end.u64(self.end.data_bytes);
        end.u64(self.end.sum);
        self.out.write_all(&end.0)?;
        self.out.flush()?;
        let mut file = self.temporary.file.try_clone()?;
        file.rewind()?;
        let found = Results::from_file(file)?.check()?;
        if found != self.end {
            return Err(Error::Damaged("read back differently"));
        }
        self.temporary.publish()?;
        Ok(found)
    }
}

/// One step of reading a result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Next {
    Entry(Entry),
    /// The result was whole.
    End(End),
}

/// Reads a result from its beginning to its end. What it gave before the
/// [`Next::End`] counts for nothing unless that comes.
pub struct Results {
    input: BufReader<File>,
    header: Header,
    so_far: End,
    ended: bool,
}

impl Results {
    pub fn open(path: &Path) -> Result<Self, Error> {
        Self::from_file(open(path)?)
    }

    /// Reads `file` from where it is.
    pub fn from_file(file: File) -> Result<Self, Error> {
        let mut input = BufReader::with_capacity(1 << 20, file);
        let (header, all) = unframed(RESULT_MAGIC, &mut input)?;
        Ok(Self {
            input,
            header: parse_header(&header)?,
            so_far: End {
                entries: 0,
                data_bytes: 0,
                sum: sum(0, &all),
            },
            ended: false,
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The next entry, or the end if everything was there and right.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Next, Error> {
        if self.ended {
            return Ok(Next::End(self.so_far));
        }
        let mut tag = [0; 8];
        self.input.read_exact(&mut tag)?;
        if tag == END {
            let mut rest = [0; END_BYTES - 8];
            self.input.read_exact(&mut rest)?;
            let mut fields = In(&rest);
            let stated = End {
                entries: fields.u64()?,
                data_bytes: fields.u64()?,
                sum: fields.u64()?,
            };
            if stated != self.so_far {
                return Err(Error::Damaged("count or sum"));
            }
            if self.input.read(&mut [0])? != 0 {
                return Err(Error::Damaged("content after the end"));
            }
            self.ended = true;
            return Ok(Next::End(stated));
        }
        if tag != ENTRY {
            return Err(Error::Damaged("entry"));
        }
        let mut head = [0; ENTRY_BYTES];
        let (start, rest) = head.split_at_mut(tag.len());
        start.copy_from_slice(&tag);
        self.input.read_exact(rest)?;
        let mut fields = In(rest);
        let (key, owner) = (fields.array()?, fields.array()?);
        let (slot, lamports, len) = (fields.u64()?, fields.u64()?, fields.u64()?);
        let room = usize::try_from(len)
            .ok()
            .filter(|_| len <= MAX_DATA_BYTES)
            .ok_or(Error::Damaged("length of an entry"))?;
        let mut data = vec![0; room];
        self.input.read_exact(&mut data)?;
        self.so_far.sum = sum(sum(self.so_far.sum, &head), &data);
        self.so_far.entries = self.so_far.entries.saturating_add(1);
        self.so_far.data_bytes = self.so_far.data_bytes.saturating_add(len);
        if slot > self.header.slot || lamports == 0 {
            return Err(Error::Damaged("an entry that cannot be one"));
        }
        Ok(Next::Entry(Entry {
            key,
            owner,
            slot,
            lamports,
            data,
        }))
    }

    /// Reads everything that is left and returns the end.
    pub fn check(mut self) -> Result<End, Error> {
        loop {
            if let Next::End(end) = self.next()? {
                return Ok(end);
            }
        }
    }
}

/// The pairs of slot and bank hash in the data of the sysvar
/// [`SLOT_HASHES`], the newest first. `None` if it is not that.
pub fn parse_slot_hashes(data: &[u8]) -> Option<Vec<(u64, [u8; 32])>> {
    let mut fields = In(data);
    let count = fields.count(MAX_SLOT_HASHES).ok()?;
    let mut pairs: Vec<(u64, [u8; 32])> = Vec::with_capacity(count);
    for _ in 0..count {
        let pair = (fields.u64().ok()?, fields.array().ok()?);
        if pairs.last().is_some_and(|(newer, _)| *newer <= pair.0) {
            return None;
        }
        pairs.push(pair);
    }
    Some(pairs)
}

/// Bank hashes of the module's own validator, to tell whether an archive is
/// of the same ledger.
///
/// While a fill is awaited the module reads the sysvar [`SLOT_HASHES`] at
/// its root about every [`SlotHashKeeper::EVERY_SLOTS`] slots. One pair is
/// kept of each read. An archive holds the pairs of the 512 slots before
/// its own that had a bank, so at least one kept pair falls among them.
#[derive(Debug, Default)]
pub struct SlotHashKeeper {
    /// By slot. Bounded by [`SlotHashKeeper::MAX_PAIRS`]; the oldest goes.
    pairs: std::collections::BTreeMap<u64, [u8; 32]>,
    last_read: Option<u64>,
}

/// What the bank hashes say about the ledger of an archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Same {
    /// The module's root has not reached the archive's slot yet.
    Wait,
    /// The same ledger: a bank hash is equal and none differs.
    Yes,
    /// The bank hash of this slot differs.
    No { slot: u64 },
    /// No slot is in both.
    Unknown,
}

impl SlotHashKeeper {
    pub const EVERY_SLOTS: u64 = 256;
    pub const MAX_PAIRS: usize = 4096;

    /// Whether the sysvar should be read at a root of `root_slot`.
    pub fn is_due(&self, root_slot: u64) -> bool {
        self.last_read
            .is_none_or(|last| root_slot.saturating_sub(last) >= Self::EVERY_SLOTS)
    }

    /// The sysvar's data as read at the root of `root_slot`. Returns
    /// whether it was kept; a read that was not is due again.
    pub fn keep(&mut self, root_slot: u64, data: &[u8]) -> bool {
        let Some((slot, hash)) = parse_slot_hashes(data)
            .and_then(|pairs| pairs.first().copied())
            .filter(|(slot, _)| *slot < root_slot)
        else {
            return false;
        };
        self.last_read = Some(root_slot);
        self.pairs.insert(slot, hash);
        while self.pairs.len() > Self::MAX_PAIRS {
            self.pairs.pop_first();
        }
        true
    }

    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    /// Compares with the result of an archive.
    pub fn compare(&self, header: &Header, root_slot: u64) -> Same {
        if root_slot < header.slot {
            return Same::Wait;
        }
        let theirs: HashMap<u64, [u8; 32]> = header.slot_hashes.iter().copied().collect();
        let mut equal = false;
        for (slot, hash) in &self.pairs {
            match theirs.get(slot) {
                Some(other) if other == hash => equal = true,
                Some(_) => return Same::No { slot: *slot },
                None => {}
            }
        }
        if equal { Same::Yes } else { Same::Unknown }
    }
}
