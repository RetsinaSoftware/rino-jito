//! The cache file (pool cache design, part A).
//!
//! One file, on tmpfs in the shipped unit, mapped read/write by one writer
//! at a time. It holds raw account bytes by key and nothing of the module's
//! own types, so a later version of a module reads the file of an earlier
//! one. What it holds says which accounts to track and gives structure that
//! the module still confirms before use; it is never a trusted baseline.
//!
//! # Layout (format 1, little-endian)
//!
//! ```text
//! 0                   header, 4,096 bytes
//! 4,096               index: entry_capacity slots of 128 bytes
//! 4,096 + 128 * cap   data: data_bytes bytes, used in steps of 64
//! ```
//!
//! Header, fixed part (checked by `static_sum`; any difference from what
//! the opener asks for starts the file empty):
//!
//! | offset | field |
//! |---|---|
//! | 0 | magic `MEVPCACH` |
//! | 8 | `format u32`, `header_bytes u32` |
//! | 16 | `entry_capacity u64` |
//! | 24 | `data_bytes u64` |
//! | 32 | `label_len u32`, `shred_version u32` (0: made under none) |
//! | 40 | `label [64]`: the operator's cluster label |
//! | 104 | `static_sum u64` over bytes 0 to 104 |
//!
//! Header, words that change (each stored whole, in one store):
//!
//! | offset | field |
//! |---|---|
//! | 128 | `writer_pid u64` |
//! | 136 | `writer_started_ns u64` (wall clock): the writer's instance |
//! | 144 | `last_complete_slot u64`: L; `u64::MAX` is "none" |
//! | 152 | `clean u64`: 1 after a writer closed the file, 0 while one has it |
//! | 160 | `entries_missing u64`: the persistent mark, 0 or 1 |
//! | 168 | `step u64`: what the writer is in the middle of ([`Step`]) |
//!
//! Index slot:
//!
//! | offset | field |
//! |---|---|
//! | 0 | `state u64`: 0 free, [`VALID`] in use |
//! | 8 | `seq u64`: grows with every store; the higher of two copies wins |
//! | 16 | `key [32]` |
//! | 48 | `owner [32]` |
//! | 80 | `slot u64`: the slot of the bytes |
//! | 88 | `offset u64` into the data area |
//! | 96 | `len u32`, 4 zero bytes |
//! | 104 | `sum u64` over bytes 8 to 104 of the slot and the data |
//!
//! The data area holds account bytes only and is never searched: an entry
//! exists only through its index slot. Free slots and free data ranges are
//! not stored; they are what no valid slot names, worked out at every open.
//!
//! # Crash safety
//!
//! The writer can be ended at any instruction; nothing is synced, and a
//! reboot loses the file by design. Every store keeps to this order:
//!
//! 1. the bytes go to a free data range and the fields to a free slot,
//!    whose `state` stays 0;
//! 2. `state` becomes [`VALID`] in one store;
//! 3. for an update, the `state` of the old slot becomes 0.
//!
//! A slot is believed only if `state` is [`VALID`], its range lies in the
//! data area and `sum` matches. Ended in 1, the entry is not there and the
//! old copy is; ended between 2 and 3, both are, and the open keeps the
//! one with the higher `seq`. A removal is the single store of 3.
//! [`Cache::set_last_complete_slot`] is one store; the module calls it
//! after the entries up to that slot are stored, never before.
//!
//! # The ledger of a file
//!
//! L is the one statement in the file that nothing is missing, so it is
//! the one thing that must be of the ledger the module is fed from. A
//! file is opened with the shred version the validator states
//! ([`Ledger`]). Under another one it starts empty. With none stated the
//! cache has no L and cannot get one: the open drops the L of a kept file
//! and [`Cache::set_last_complete_slot`] stores nothing, so no later
//! start finds an L that was written while nobody knew the ledger.
//! Entries alone claim nothing: each is confirmed by key before use, and
//! one from another ledger comes back missing or with another owner and
//! leaves the file. The mark "entries missing" is not cleared either
//! while no shred version is stated; the clean flag and the step only say
//! how the last writer ended.
//!
//! # The mark "entries missing"
//!
//! Set, and kept in the file, when a new entry could not be stored (no
//! free slot, no free range, or larger than [`Options::max_entry_bytes`])
//! and when an open drops a slot as damaged. With the mark set the next
//! start must treat its gap as incomplete whatever else it learns. Only
//! [`Cache::clear_entries_missing`], which is for a complete fill, and an
//! empty start clear it. An *update* that finds no room keeps the old copy
//! and sets no mark: the key is still there, and its bytes are confirmed
//! before use in any case.
//!
//! # Cost
//!
//! Strict, for every [`Cache::put`]: it copies the entry's bytes once and
//! sums them once (at most [`Options::max_entry_bytes`]), writes one slot
//! of 128 bytes and at most six header and state words
//! ([`MAX_PUT_WORDS`]), and does at most [`MAX_PUT_MAP_OPERATIONS`]
//! operations on the two maps of free ranges, each logarithmic in the
//! number of free ranges. It makes no system call. [`Cache::remove`] and
//! [`Cache::set_last_complete_slot`] copy nothing.
//!
//! Strict as well: no call allocates, frees or rebuilds anything in
//! proportion to what the file holds. The table of keys (module `index`)
//! is made once by [`open`], from the number of index slots, and never
//! grows or is rebuilt; it takes at most [`INDEX_BYTES_PER_SLOT`] bytes of
//! memory for each index slot. The maps of free ranges are a `BTreeMap`
//! and a `BTreeSet`, which allocate and free single nodes of a few hundred
//! bytes.
//!
//! Expected, not strict: the cells of the table of keys that a call looks
//! at. At least half of the table is empty, its hash has a seed drawn at
//! every open, and a removal leaves no marker, so a call looks at a few
//! cells in the mean; the strict limit is the number of entries held.
//! [`Cache::work`] counts all of this, [`Cache::index_shape`] gives the
//! longest run. [`open`] is the one call that reads every slot and sums
//! every entry.
//!
//! The file's pages are allocated when it is created (`fallocate`), so a
//! store never finds the file system full; a file system without room is
//! reported by [`open`].
//!
//! Only Linux has the file; elsewhere [`open`] reports
//! [`Unavailable::Unsupported`].
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

pub use crate::index::{INDEX_BYTES_PER_SLOT, IndexShape, MAX_INDEX_SLOTS};
use {
    crate::index::{Held, Index},
    core::{
        ptr::NonNull,
        sync::atomic::{AtomicU64, Ordering::SeqCst, compiler_fence},
    },
    std::{
        collections::{BTreeMap, BTreeSet, HashMap},
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::ffi::OsStrExt,
        },
        path::{Path, PathBuf},
        time::{Duration, Instant},
    },
};

pub type Pubkey = [u8; 32];

/// First eight bytes of a cache file.
pub const MAGIC: [u8; 8] = *b"MEVPCACH";
/// The format this build writes and reads. A file of another format is
/// started empty.
pub const FORMAT: u32 = 1;
/// Bytes of the header.
pub const HEADER_BYTES: u64 = 4096;
/// Bytes of one index slot.
pub const SLOT_BYTES: u64 = 128;
/// Data ranges start and end at multiples of this.
pub const DATA_STEP: u64 = 64;
/// Longest cluster label, in bytes.
pub const MAX_LABEL_BYTES: usize = 64;
/// `state` of an index slot in use.
pub const VALID: u64 = 0x5641_4C49_445F_5631;
/// The most single words (header and slot states) one [`Cache::put`]
/// stores: three steps, two states, and the mark.
pub const MAX_PUT_WORDS: u64 = 6;
/// The most operations on the two maps of free ranges that one
/// [`Cache::put`] or [`Cache::remove`] does.
pub const MAX_PUT_MAP_OPERATIONS: u64 = 16;
/// `last_complete_slot` of a file without one.
const NO_SLOT: u64 = u64::MAX;
/// Default of [`Options::max_entry_bytes`]: the largest account.
pub const DEFAULT_MAX_ENTRY_BYTES: u32 = 10 << 20;
/// Default of [`Options::lock_wait`].
pub const DEFAULT_LOCK_WAIT: Duration = Duration::from_millis(250);

const OFF_FORMAT: u64 = 8;
const OFF_HEADER_BYTES: u64 = 12;
const OFF_CAPACITY: u64 = 16;
const OFF_DATA_BYTES: u64 = 24;
const OFF_LABEL_LEN: u64 = 32;
const OFF_SHRED_VERSION: u64 = 36;
const OFF_LABEL: u64 = 40;
const OFF_STATIC_SUM: u64 = 104;
const OFF_WRITER_PID: u64 = 128;
const OFF_WRITER_STARTED: u64 = 136;
const OFF_LAST_SLOT: u64 = 144;
const OFF_CLEAN: u64 = 152;
const OFF_MISSING: u64 = 160;
const OFF_STEP: u64 = 168;

const SLOT_STATE: u64 = 0;
const SLOT_SEQ: u64 = 8;
const SLOT_KEY: u64 = 16;
const SLOT_OWNER: u64 = 48;
const SLOT_SLOT: u64 = 80;
const SLOT_OFFSET: u64 = 88;
const SLOT_LEN: u64 = 96;
const SLOT_SUM: u64 = 104;

/// What a writer was in the middle of, or had just done, when it was
/// ended, as the next open finds it in the header. The file is consistent
/// after each of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Step {
    /// Copying an entry's bytes and fields; the slot is still free.
    Copy = 1,
    /// The copy is done; the slot is about to become valid.
    Publish = 2,
    /// The new copy is valid; the old one is about to be retired.
    Retire = 3,
    /// Removing an entry.
    Remove = 4,
}

impl Step {
    fn from_word(word: u64) -> Option<Self> {
        Some(match word {
            1 => Self::Copy,
            2 => Self::Publish,
            3 => Self::Retire,
            4 => Self::Remove,
            _ => return None,
        })
    }
}

/// How to open a cache file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub path: PathBuf,
    /// Index slots: the most entries the file holds, and one more is needed
    /// while an entry is updated.
    pub entry_capacity: u64,
    /// Bytes of the data area; rounded up to a multiple of [`DATA_STEP`].
    pub data_bytes: u64,
    /// The operator's cluster label, at most [`MAX_LABEL_BYTES`] bytes. A
    /// file with another label is started empty.
    pub label: String,
    /// Start empty whatever the file holds.
    pub start_empty: bool,
    /// How long to wait for the lock of another writer.
    pub lock_wait: Duration,
    /// The longest entry [`Cache::put`] stores.
    pub max_entry_bytes: u32,
    /// Which ledger the module is fed from, as far as it knows.
    pub ledger: Ledger,
}

/// Which ledger the caller is fed from: what tells a file of this ledger
/// from a file of another cluster or of the same cluster before a hard
/// fork.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Ledger {
    /// The validator states this shred version (never 0). A file made
    /// under another one, or under none, is started empty
    /// ([`Emptied::ShredVersion`]).
    ShredVersion(u32),
    /// The validator states no shred version (one before control protocol
    /// 1.3). A kept file is used, but the cache has no L and cannot get
    /// one: the open drops the L of the file
    /// ([`Report::dropped_last_slot`]), and
    /// [`Cache::set_last_complete_slot`] and
    /// [`Cache::clear_entries_missing`] store nothing and return `false`.
    /// So neither this start nor a later one closes its gap from the
    /// file, also not a later one whose validator states the shred
    /// version the file was made under. There is no way around this: a
    /// statement that nothing is missing must not come from a ledger
    /// nobody named.
    #[default]
    NotStated,
}

impl Ledger {
    /// What a validator stated: 0 is "not stated".
    pub fn stated(shred_version: u32) -> Self {
        match shred_version {
            0 => Self::NotStated,
            shred_version => Self::ShredVersion(shred_version),
        }
    }

    /// The shred version a file must have been made under, if one is
    /// required; also what a new file records (0: none).
    fn shred_version(self) -> Option<u32> {
        match self {
            Self::ShredVersion(shred_version) if shred_version != 0 => Some(shred_version),
            _ => None,
        }
    }

    /// Whether the L of a kept file is believed.
    fn trusts_last_slot(self) -> bool {
        self.shred_version().is_some()
    }
}

impl Options {
    pub fn new(path: impl Into<PathBuf>, entry_capacity: u64, data_bytes: u64) -> Self {
        Self {
            path: path.into(),
            entry_capacity,
            data_bytes,
            label: String::new(),
            start_empty: false,
            lock_wait: DEFAULT_LOCK_WAIT,
            max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
            ledger: Ledger::NotStated,
        }
    }
}

/// Why a file was started empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Emptied {
    /// [`Options::start_empty`].
    Requested,
    /// The file is of another format.
    Format { found: u32 },
    /// The fixed part of the header does not match its sum, or the file is
    /// shorter than a header.
    HeaderDamaged,
    /// The file was made for another capacity.
    Capacity { entries: u64, data_bytes: u64 },
    /// The file was made under another cluster label.
    Label,
    /// The file was made under another shred version than the validator
    /// states now (`found`; 0: under none): another cluster, or this one
    /// before a hard fork.
    ShredVersion { found: u32 },
    /// The file's length is not what its header says.
    Length { found: u64 },
}

/// Why there is no cache. The module runs on without one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unavailable {
    /// The options cannot be used: no capacity, sizes that do not fit, a
    /// label that is too long, or a path with a NUL byte.
    Options,
    /// Another writer held the lock for [`Options::lock_wait`].
    Locked,
    /// The file does not start with [`MAGIC`] and is not empty: it is not a
    /// cache file, and it is left as it is.
    Foreign,
    /// Not a regular file (a link, a directory, a device).
    NotAFile,
    /// The file belongs to another user.
    NotOurs,
    /// The file system has no room for the file.
    NoSpace,
    /// A system call failed; the value is `errno`.
    Os { call: &'static str, errno: i32 },
    /// This build has no cache file: not Linux.
    Unsupported,
}

/// What [`open`] found and did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// There was no file, or an empty one; a new one was made.
    Created,
    /// The file was used as it was.
    Kept,
    /// The file was there and was started empty.
    Emptied(Emptied),
    /// No cache.
    Unavailable(Unavailable),
}

/// The report of [`open`]. Everything a module needs to say what state its
/// cache is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub state: State,
    /// Entries in the file after the open.
    pub entries: u64,
    /// Slots dropped as damaged: a state that is neither free nor valid, a
    /// range outside the data area or over another entry's, or a wrong
    /// sum. Any of them sets the mark.
    pub dropped_damaged: u64,
    /// Older copies retired because a newer one of the same key was valid:
    /// the trace of a writer ended during an update. Not damage.
    pub retired_older: u64,
    /// The mark "entries missing" after the open.
    pub entries_missing: bool,
    /// L as the file has it after the open.
    pub last_complete_slot: Option<u64>,
    /// The L a kept file held and the open dropped, because the validator
    /// states no shred version ([`Ledger::NotStated`]): nothing says the
    /// file is of the ledger the module is fed from now.
    pub dropped_last_slot: Option<u64>,
    /// The shred version the file was made under; 0 for none.
    pub shred_version: u32,
    /// Whether the last writer closed the file. `None` for a new or
    /// emptied file.
    pub was_clean: Option<bool>,
    /// What the last writer was in the middle of, if it was ended there.
    pub interrupted: Option<Step>,
    /// Process id and start time of the last writer; 0 for a new file.
    pub previous_writer: (u64, u64),
    /// Whether the file is on tmpfs.
    pub on_tmpfs: bool,
}

impl Report {
    fn unavailable(why: Unavailable) -> Self {
        Self::new(State::Unavailable(why))
    }

    fn new(state: State) -> Self {
        Self {
            state,
            entries: 0,
            dropped_damaged: 0,
            retired_older: 0,
            entries_missing: false,
            last_complete_slot: None,
            dropped_last_slot: None,
            shred_version: 0,
            was_clean: None,
            interrupted: None,
            previous_writer: (0, 0),
            on_tmpfs: false,
        }
    }
}

/// The result of [`open`]: a cache or none, and the report either way.
pub struct Opened {
    pub cache: Option<Cache>,
    pub report: Report,
}

/// Why [`Cache::put`] stored nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PutError {
    /// No free slot or no free data range of that length. For a key that
    /// is not in the file the mark "entries missing" is now set; for one
    /// that is, its older copy stays.
    Full,
    /// Longer than [`Options::max_entry_bytes`]. As for `Full`.
    TooLarge,
}

/// What [`Cache::put`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Put {
    Added,
    Updated,
}

/// One entry, borrowed from the mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub key: Pubkey,
    pub owner: Pubkey,
    /// The slot of the bytes.
    pub slot: u64,
    pub data: &'a [u8],
}

/// Counters of a [`Cache`] since it was opened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub added: u64,
    pub updated: u64,
    pub removed: u64,
    /// Stores refused for want of a slot or a data range.
    pub full: u64,
    /// Stores refused for their length.
    pub too_large: u64,
    /// Of `full` and `too_large`: those of a key that was in the file, so
    /// its older copy stayed and no mark was set.
    pub kept_older: u64,
}

/// What the calls of a [`Cache`] have cost since it was opened. A test
/// states the bound of one call with it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Work {
    /// Bytes copied into the file, slots included.
    pub bytes_copied: u64,
    /// Bytes summed.
    pub bytes_summed: u64,
    /// Single words stored in the header or a slot's `state`.
    pub words_stored: u64,
    /// Operations on the two maps of free ranges.
    pub map_operations: u64,
    /// Cells of the table of keys that were looked at.
    pub index_cells: u64,
    /// The most cells of the table one call looked at.
    pub longest_index_walk: u64,
}

/// Where a test ends the process: at this many points from now. See
/// [`Cache::end_process_after`].
#[derive(Clone, Copy, Debug, Default)]
struct EndAfter {
    armed: bool,
    left: u64,
}

struct Mapping {
    base: NonNull<u8>,
    len: usize,
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: `base` and `len` are those of one live mapping made by
        // `mmap`; nothing borrows from it once its owner is dropped.
        #[cfg(target_os = "linux")]
        unsafe {
            libc::munmap(self.base.as_ptr().cast(), self.len);
        }
    }
}

/// An open cache file. See the [module docs](self).
pub struct Cache {
    map: Mapping,
    /// Keeps the lock; closed after the mapping is gone.
    _file: OwnedFd,
    entry_capacity: u64,
    data_bytes: u64,
    max_entry_bytes: u32,
    next_seq: u64,
    /// Which slot holds a key: a table of fixed size (module `index`).
    keys: Index,
    free_slots: Vec<u64>,
    /// Free data ranges by offset, and by length then offset.
    free_at: BTreeMap<u64, u64>,
    free_by_len: BTreeSet<(u64, u64)>,
    free_bytes: u64,
    counters: Counters,
    work: Work,
    end_after: EndAfter,
    /// The validator stated a shred version ([`Ledger::ShredVersion`]):
    /// only then does this cache keep an L.
    ledger_stated: bool,
}

// SAFETY: the mapping is owned by this value alone and is reached only
// through `&self` and `&mut self`.
unsafe impl Send for Cache {}

/// A sum over bytes that changes with any of them: four lanes of a folded
/// multiply over 32-byte blocks. It guards against half-written and damaged
/// entries, not against someone who chooses the bytes.
pub fn sum(seed: u64, bytes: &[u8]) -> u64 {
    const K: [u64; 4] = [
        0x9E37_79B9_7F4A_7C15,
        0xC2B2_AE3D_27D4_EB4F,
        0x1656_67B1_9E37_79F9,
        0x27D4_EB2F_1656_67C5,
    ];
    fn fold(a: u64, b: u64) -> u64 {
        let product = u128::from(a).wrapping_mul(u128::from(b));
        let low = u64::try_from(product & u128::from(u64::MAX)).unwrap_or(0);
        let high = u64::try_from(product >> 64).unwrap_or(0);
        low ^ high
    }
    fn word(bytes: &[u8]) -> u64 {
        let mut buf = [0u8; 8];
        for (to, from) in buf.iter_mut().zip(bytes) {
            *to = *from;
        }
        u64::from_le_bytes(buf)
    }
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let mut lanes = [seed ^ K[0], seed ^ K[1], seed ^ K[2], seed ^ K[3]];
    let (blocks, rest) = bytes.as_chunks::<32>();
    for block in blocks {
        let (words, _) = block.as_chunks::<8>();
        for ((lane, bytes), k) in lanes.iter_mut().zip(words).zip(K) {
            *lane = fold(*lane ^ u64::from_le_bytes(*bytes), k);
        }
    }
    for ((lane, bytes), k) in lanes.iter_mut().zip(rest.chunks(8)).zip(K) {
        *lane = fold(*lane ^ word(bytes), k);
    }
    let [a, b, c, d] = lanes;
    fold(fold(a ^ len, K[1]) ^ b, K[2]) ^ fold(fold(c, K[3]) ^ d, K[0])
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn os(call: &'static str) -> Unavailable {
    Unavailable::Os {
        call,
        errno: errno(),
    }
}

fn wall_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_nanos()).unwrap_or(u64::MAX)
        })
}

/// The sizes of a file for these options, checked: the data bytes rounded
/// up, the whole length, and the length as the system calls take it.
fn sizes(options: &Options) -> Option<(u64, u64, usize, libc::off_t)> {
    if options.entry_capacity == 0
        || options.entry_capacity > MAX_INDEX_SLOTS
        || options.label.len() > MAX_LABEL_BYTES
    {
        return None;
    }
    let data_bytes = options
        .data_bytes
        .checked_next_multiple_of(DATA_STEP)
        .filter(|bytes| *bytes > 0)?;
    let total = options
        .entry_capacity
        .checked_mul(SLOT_BYTES)?
        .checked_add(HEADER_BYTES)?
        .checked_add(data_bytes)?;
    let len = usize::try_from(total).ok()?;
    isize::try_from(total).ok()?;
    let off = libc::off_t::try_from(total).ok()?;
    // The maps of an open cache are sized by the capacity.
    usize::try_from(options.entry_capacity).ok()?;
    Some((data_bytes, total, len, off))
}

/// Opens the cache file of `options.path`, making or emptying it as needed.
///
/// Never fails the caller: whatever is wrong with the file leads to a
/// [`Report`] that says so, with or without a cache.
pub fn open(options: &Options) -> Opened {
    open_with(options, EndAfter::default())
}

/// For tests of what a kill inside [`open`] leaves: as [`open`], but the
/// process ends (`_exit`, no destructor) at the point `points` after the
/// first. A point is every change `open` makes to the file: its mode, its
/// length, its pages, the header, each word of the header and each slot
/// state the scan clears. If `open` has fewer points it returns as usual.
#[doc(hidden)]
pub fn open_ending_after(options: &Options, points: u64) -> Opened {
    open_with(
        options,
        EndAfter {
            armed: true,
            left: points,
        },
    )
}

fn open_with(options: &Options, end: EndAfter) -> Opened {
    match open_inner(options, end) {
        Ok(opened) => opened,
        Err(why) => Opened {
            cache: None,
            report: Report::unavailable(why),
        },
    }
}

/// One point at which a test may end the process.
fn end_point(end: &mut EndAfter) {
    if end.armed {
        if end.left == 0 {
            // SAFETY: ends the process at once, as a kill would: no
            // destructor runs, nothing is flushed.
            unsafe { libc::_exit(0) }
        }
        end.left = end.left.saturating_sub(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn open_inner(_options: &Options, _end: EndAfter) -> Result<Opened, Unavailable> {
    Err(Unavailable::Unsupported)
}

#[cfg(target_os = "linux")]
fn open_inner(options: &Options, mut end: EndAfter) -> Result<Opened, Unavailable> {
    let (data_bytes, total, len, off) = sizes(options).ok_or(Unavailable::Options)?;
    let file = open_file(&options.path)?;
    let fd = file.as_raw_fd();
    let stat = fstat(fd)?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(Unavailable::NotAFile);
    }
    // SAFETY: no argument; cannot fail.
    if stat.st_uid != unsafe { libc::geteuid() } {
        return Err(Unavailable::NotOurs);
    }
    lock(fd, options.lock_wait)?;
    // Under the lock: what another writer left is complete now.
    let found = u64::try_from(fstat(fd)?.st_size).unwrap_or(0);
    let mut head = [0u8; 4096];
    let head_len = read_head(fd, &mut head)?;
    let head = head.get(..head_len).unwrap_or_default();
    let magic = head.get(..8).unwrap_or_default();
    let state = if found == 0 {
        State::Created
    } else if head_len >= 8 && magic.iter().all(|byte| *byte == 0) {
        // No magic. Ours only if it is recognizably a cache file whose
        // making was ended; anything else that starts with zero bytes is
        // somebody's file and is left alone.
        if !unfinished(head) {
            return Err(Unavailable::Foreign);
        }
        State::Emptied(Emptied::HeaderDamaged)
    } else if magic != MAGIC {
        return Err(Unavailable::Foreign);
    } else if options.start_empty {
        State::Emptied(Emptied::Requested)
    } else {
        match check_head(head, options, data_bytes, total, found) {
            None => State::Kept,
            Some(why) => State::Emptied(why),
        }
    };
    // Ours, or new: only now is anything about the file changed. A
    // foreign file keeps its mode as well as its content.
    if stat.st_mode & 0o7777 != 0o600 {
        // SAFETY: `fd` is an open file of this user.
        if unsafe { libc::fchmod(fd, 0o600) } != 0 {
            return Err(os("fchmod"));
        }
        end_point(&mut end);
    }
    let on_tmpfs = on_tmpfs(fd);
    if state != State::Kept {
        // Give the old pages back and take new ones, zeroed.
        // SAFETY: `fd` is an open regular file of this user.
        if unsafe { libc::ftruncate(fd, 0) } != 0 {
            return Err(os("ftruncate"));
        }
        end_point(&mut end);
        // The header but for the magic goes in first, into the empty
        // file: from here on the file says by itself that it is ours.
        write_header(fd, options, data_bytes)?;
        end_point(&mut end);
        // SAFETY: as above; `off` is the checked length.
        if unsafe { libc::ftruncate(fd, off) } != 0 {
            let errno = errno();
            // Leave no half-made file behind.
            // SAFETY: as above.
            unsafe {
                libc::ftruncate(fd, 0);
            }
            return Err(match errno {
                libc::ENOSPC | libc::EDQUOT | libc::EFBIG => Unavailable::NoSpace,
                errno => Unavailable::Os {
                    call: "ftruncate",
                    errno,
                },
            });
        }
        end_point(&mut end);
        allocate(fd, off, false)?;
        end_point(&mut end);
    } else {
        // A kept file may have holes, as a sparse copy has. A store into
        // a page that is not there ends the process when the file system
        // is full, so the pages are taken now. Nothing of the file is
        // changed if they cannot be had.
        allocate(fd, off, true)?;
    }
    let map = map(fd, len)?;
    // The one allocation for the keys, sized by the file's index slots.
    let keys = Index::new(options.entry_capacity).ok_or(Unavailable::Options)?;
    let mut cache = Cache {
        map,
        _file: file,
        entry_capacity: options.entry_capacity,
        data_bytes,
        max_entry_bytes: options.max_entry_bytes,
        next_seq: 1,
        keys,
        free_slots: Vec::new(),
        free_at: BTreeMap::new(),
        free_by_len: BTreeSet::new(),
        free_bytes: 0,
        counters: Counters::default(),
        work: Work::default(),
        end_after: end,
        ledger_stated: options.ledger.trusts_last_slot(),
    };
    let mut report = Report {
        on_tmpfs,
        ..Report::new(state)
    };
    if state == State::Kept {
        report.was_clean = Some(cache.header_word(OFF_CLEAN).load(SeqCst) == 1);
        report.interrupted = Step::from_word(cache.header_word(OFF_STEP).load(SeqCst));
        report.previous_writer = (
            cache.header_word(OFF_WRITER_PID).load(SeqCst),
            cache.header_word(OFF_WRITER_STARTED).load(SeqCst),
        );
    } else {
        cache.finish_header();
    }
    cache.scan(&mut report);
    report.shred_version = cache
        .copy_out(OFF_SHRED_VERSION)
        .map_or(0, u32::from_le_bytes);
    if state == State::Kept && !options.ledger.trusts_last_slot() {
        // Nothing says this file is of the ledger the caller is fed from:
        // its entries are candidates like any other, its L is not a fact.
        report.dropped_last_slot = cache.last_complete_slot();
        if report.dropped_last_slot.is_some() {
            cache.header_word(OFF_LAST_SLOT).store(NO_SLOT, SeqCst);
            cache.end_point();
        }
    }
    cache.header_word(OFF_STEP).store(0, SeqCst);
    cache.end_point();
    cache.header_word(OFF_CLEAN).store(0, SeqCst);
    cache.end_point();
    cache
        .header_word(OFF_WRITER_PID)
        .store(u64::from(std::process::id()), SeqCst);
    cache.end_point();
    cache
        .header_word(OFF_WRITER_STARTED)
        .store(wall_ns(), SeqCst);
    cache.end_point();
    // The points of a test end with the open.
    cache.end_after = EndAfter::default();
    report.entries = cache.len();
    report.entries_missing = cache.entries_missing();
    report.last_complete_slot = cache.last_complete_slot();
    Ok(Opened {
        cache: Some(cache),
        report,
    })
}

#[cfg(target_os = "linux")]
fn open_file(path: &Path) -> Result<OwnedFd, Unavailable> {
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| Unavailable::Options)?;
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NOCTTY;
    let mode: libc::c_uint = 0o600;
    // SAFETY: `path` is a NUL-terminated string that lives through the
    // call.
    let fd = unsafe { libc::open(path.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(match errno() {
            // The last component is a link.
            libc::ELOOP => Unavailable::NotAFile,
            libc::EISDIR => Unavailable::NotAFile,
            libc::ENOSPC => Unavailable::NoSpace,
            errno => Unavailable::Os {
                call: "open",
                errno,
            },
        });
    }
    // SAFETY: `fd` was just opened and is owned by nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
fn fstat(fd: i32) -> Result<libc::stat, Unavailable> {
    // SAFETY: an all-zero `stat` is a valid value to overwrite.
    let mut stat: libc::stat = unsafe { core::mem::zeroed() };
    // SAFETY: `stat` is valid and writable for the call.
    if unsafe { libc::fstat(fd, &raw mut stat) } != 0 {
        return Err(os("fstat"));
    }
    Ok(stat)
}

#[cfg(target_os = "linux")]
/// The exclusive lock, tried for `wait`. It ends with the descriptor.
fn lock(fd: i32, wait: Duration) -> Result<(), Unavailable> {
    let start = Instant::now();
    loop {
        // SAFETY: `fd` is an open descriptor.
        if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        match errno() {
            libc::EWOULDBLOCK | libc::EINTR => {}
            errno => {
                return Err(Unavailable::Os {
                    call: "flock",
                    errno,
                });
            }
        }
        if start.elapsed() >= wait {
            return Err(Unavailable::Locked);
        }
        std::thread::sleep(Duration::from_millis(5).min(wait));
    }
}

#[cfg(target_os = "linux")]
/// Reads up to a header from the start of the file; the number of bytes.
fn read_head(fd: i32, head: &mut [u8; 4096]) -> Result<usize, Unavailable> {
    let mut done = 0usize;
    while let Some(rest) = head.get_mut(done..).filter(|rest| !rest.is_empty()) {
        let at = libc::off_t::try_from(done).map_err(|_| Unavailable::Options)?;
        // SAFETY: `rest` is writable for its length.
        let got = unsafe { libc::pread(fd, rest.as_mut_ptr().cast(), rest.len(), at) };
        match usize::try_from(got) {
            Ok(0) => break,
            Ok(got) => done = done.saturating_add(got),
            Err(_) if errno() == libc::EINTR => {}
            Err(_) => return Err(os("pread")),
        }
    }
    Ok(done)
}

fn field<const N: usize>(head: &[u8], offset: u64) -> Option<[u8; N]> {
    let start = usize::try_from(offset).ok()?;
    head.get(start..start.checked_add(N)?)?.try_into().ok()
}

/// Whether a file that starts with eight zero bytes is a cache file whose
/// making was ended before its magic, which goes in last: the header was
/// written but for the magic, so its static sum matches the fields with
/// the magic in its place. A file is made in the order length zero, this
/// header, length, pages, magic, so a writer that is ended leaves an empty
/// file or this state, whatever sizes it was making the file with. Zero
/// bytes alone, of any length, are not ours.
fn unfinished(head: &[u8]) -> bool {
    const FIXED: usize = OFF_STATIC_SUM as usize;
    let mut fixed = [0u8; FIXED];
    let (Some(fields), Some(stored)) = (head.get(..FIXED), field(head, OFF_STATIC_SUM)) else {
        return false;
    };
    fixed.copy_from_slice(fields);
    if let Some(magic) = fixed.get_mut(..MAGIC.len()) {
        magic.copy_from_slice(&MAGIC);
    }
    u64::from_le_bytes(stored) == sum(0, &fixed)
}

/// Why a file that starts with the magic cannot be kept, if it cannot.
fn check_head(
    head: &[u8],
    options: &Options,
    data_bytes: u64,
    total: u64,
    found: u64,
) -> Option<Emptied> {
    let fixed = usize::try_from(OFF_STATIC_SUM).unwrap_or(0);
    let read = || {
        let stored = u64::from_le_bytes(field(head, OFF_STATIC_SUM)?);
        (stored == sum(0, head.get(..fixed)?)).then_some(())?;
        Some((
            u32::from_le_bytes(field(head, OFF_FORMAT)?),
            u32::from_le_bytes(field(head, OFF_HEADER_BYTES)?),
            u64::from_le_bytes(field(head, OFF_CAPACITY)?),
            u64::from_le_bytes(field(head, OFF_DATA_BYTES)?),
            u32::from_le_bytes(field(head, OFF_LABEL_LEN)?),
            field::<MAX_LABEL_BYTES>(head, OFF_LABEL)?,
            u32::from_le_bytes(field(head, OFF_SHRED_VERSION)?),
        ))
    };
    // The format is read first and by itself: another format may keep its
    // sum elsewhere.
    let format = field(head, OFF_FORMAT).map(u32::from_le_bytes);
    if let Some(found) = format.filter(|format| *format != FORMAT) {
        return Some(Emptied::Format { found });
    }
    let Some((_, header_bytes, entries, file_data, label_len, label, shred_version)) = read()
    else {
        return Some(Emptied::HeaderDamaged);
    };
    if u64::from(header_bytes) != HEADER_BYTES {
        return Some(Emptied::HeaderDamaged);
    }
    if entries != options.entry_capacity || file_data != data_bytes {
        return Some(Emptied::Capacity {
            entries,
            data_bytes: file_data,
        });
    }
    let label_len = usize::try_from(label_len).unwrap_or(usize::MAX);
    if label.get(..label_len) != Some(options.label.as_bytes()) {
        return Some(Emptied::Label);
    }
    if options
        .ledger
        .shred_version()
        .is_some_and(|stated| stated != shred_version)
    {
        return Some(Emptied::ShredVersion {
            found: shred_version,
        });
    }
    if found != total {
        return Some(Emptied::Length { found });
    }
    None
}

#[cfg(target_os = "linux")]
// `f_type` is not the same integer type on every target.
#[allow(clippy::useless_conversion, clippy::unnecessary_fallible_conversions)]
fn on_tmpfs(fd: i32) -> bool {
    const TMPFS_MAGIC: i64 = 0x0102_1994;
    // SAFETY: an all-zero `statfs` is a valid value to overwrite.
    let mut stat: libc::statfs = unsafe { core::mem::zeroed() };
    // SAFETY: `stat` is valid and writable for the call.
    let rc = unsafe { libc::fstatfs(fd, &raw mut stat) };
    rc == 0 && i64::try_from(stat.f_type).is_ok_and(|kind| kind == TMPFS_MAGIC)
}

#[cfg(target_os = "linux")]
/// Writes the header of a file that is being made, all of it but the
/// magic, into the still empty file. One `pwrite` of 120 bytes inside one
/// page: Linux does not cut such a write in two when the process is
/// killed, as a kill could cut a copy through a mapping. That is how its
/// page cache works (a fatal signal is looked for between pages, not
/// inside one), not a guarantee of the interface. So a file without its
/// magic has none of the header or all of it. Without room for this first
/// write the file stays empty and the open reports no room.
fn write_header(fd: i32, options: &Options, data_bytes: u64) -> Result<(), Unavailable> {
    let mut head = [0u8; 128];
    let head = &mut head;
    set(head, OFF_FORMAT, &FORMAT.to_le_bytes());
    set(
        head,
        OFF_HEADER_BYTES,
        &u32::try_from(HEADER_BYTES).unwrap_or(0).to_le_bytes(),
    );
    set(head, OFF_CAPACITY, &options.entry_capacity.to_le_bytes());
    set(head, OFF_DATA_BYTES, &data_bytes.to_le_bytes());
    set(
        head,
        OFF_LABEL_LEN,
        &u32::try_from(options.label.len())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    set(head, OFF_LABEL, options.label.as_bytes());
    set(
        head,
        OFF_SHRED_VERSION,
        &options.ledger.shred_version().unwrap_or(0).to_le_bytes(),
    );
    // The sum is over the header with its magic, which goes in last.
    set(head, 0, &MAGIC);
    let fixed = usize::try_from(OFF_STATIC_SUM).unwrap_or(0);
    let static_sum = sum(0, head.get(..fixed).unwrap_or_default());
    set(head, OFF_STATIC_SUM, &static_sum.to_le_bytes());
    let rest = head.get(8..).unwrap_or_default();
    // SAFETY: `rest` is readable for its length; `fd` is an open file.
    let put = unsafe { libc::pwrite(fd, rest.as_ptr().cast(), rest.len(), 8) };
    if usize::try_from(put) == Ok(rest.len()) {
        return Ok(());
    }
    let why = if put < 0 {
        match errno() {
            libc::ENOSPC | libc::EDQUOT | libc::EFBIG => Unavailable::NoSpace,
            errno => Unavailable::Os {
                call: "pwrite",
                errno,
            },
        }
    } else {
        // Part of one small write: there was no room for the rest.
        Unavailable::NoSpace
    };
    // Leave no half-made file behind.
    // SAFETY: `fd` is an open regular file of this user.
    unsafe {
        libc::ftruncate(fd, 0);
    }
    Err(why)
}

#[cfg(target_os = "linux")]
/// Takes the pages of the whole file now, so that no store finds the file
/// system full. Without room a file that is being made is cut to nothing;
/// one that is kept (`keep`) is left as it is.
fn allocate(fd: i32, len: libc::off_t, keep: bool) -> Result<(), Unavailable> {
    loop {
        // SAFETY: `fd` is an open regular file; the range is its length.
        let rc = unsafe { libc::posix_fallocate(fd, 0, len) };
        match rc {
            0 => return Ok(()),
            libc::EINTR => {}
            libc::ENOSPC | libc::EDQUOT | libc::EFBIG => {
                if !keep {
                    // Leave no half-made file behind.
                    // SAFETY: as above.
                    unsafe {
                        libc::ftruncate(fd, 0);
                    }
                }
                return Err(Unavailable::NoSpace);
            }
            errno => {
                return Err(Unavailable::Os {
                    call: "posix_fallocate",
                    errno,
                });
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn map(fd: i32, len: usize) -> Result<Mapping, Unavailable> {
    // SAFETY: a new shared mapping of an open file over its whole checked
    // length; the kernel chooses the address.
    let base = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    if base == libc::MAP_FAILED {
        return Err(os("mmap"));
    }
    NonNull::new(base.cast::<u8>())
        .map(|base| Mapping { base, len })
        .ok_or(Unavailable::Os {
            call: "mmap",
            errno: 0,
        })
}

/// What a valid-looking slot says, copied out.
#[derive(Clone, Copy, Debug)]
struct SlotFields {
    seq: u64,
    key: Pubkey,
    owner: Pubkey,
    slot: u64,
    offset: u64,
    len: u32,
    sum: u64,
}

/// Copies `bytes` to `offset` of a private buffer, if they fit.
fn set(buf: &mut [u8], offset: u64, bytes: &[u8]) {
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    if let Some(to) = start
        .checked_add(bytes.len())
        .and_then(|end| buf.get_mut(start..end))
    {
        to.copy_from_slice(bytes);
    }
}

fn range_of(len: u32) -> u64 {
    u64::from(len)
        .checked_next_multiple_of(DATA_STEP)
        .unwrap_or(u64::MAX)
}

impl Cache {
    /// A pointer to `len` bytes at `offset` of the file, if they are in it.
    fn at(&self, offset: u64, len: u64) -> Option<*mut u8> {
        let end = offset.checked_add(len)?;
        let start = usize::try_from(offset).ok()?;
        (usize::try_from(end).ok()? <= self.map.len).then_some(())?;
        // SAFETY: `start` is inside the mapping, as just checked.
        Some(unsafe { self.map.base.as_ptr().add(start) })
    }

    /// One of the header's words. All offsets used are multiples of 8
    /// below the header's length, and the mapping starts at a page.
    fn header_word(&self, offset: u64) -> &AtomicU64 {
        static ZERO: AtomicU64 = AtomicU64::new(0);
        match self.at(offset, 8) {
            // SAFETY: eight bytes inside the mapping, aligned to 8, that
            // live as long as `self` and are only reached as an atomic or
            // through the copies below, never both at once.
            Some(word) => unsafe { &*word.cast::<AtomicU64>() },
            None => &ZERO,
        }
    }

    fn slot_offset(&self, index: u64) -> Option<u64> {
        (index < self.entry_capacity).then_some(())?;
        index.checked_mul(SLOT_BYTES)?.checked_add(HEADER_BYTES)
    }

    fn slot_state(&self, index: u64) -> Option<&AtomicU64> {
        let word = self.at(self.slot_offset(index)?.checked_add(SLOT_STATE)?, 8)?;
        // SAFETY: as in `header_word`; slots are 128 bytes from a page
        // start, so the state word is aligned.
        Some(unsafe { &*word.cast::<AtomicU64>() })
    }

    fn data_start(&self) -> u64 {
        self.entry_capacity
            .saturating_mul(SLOT_BYTES)
            .saturating_add(HEADER_BYTES)
    }

    /// The bytes of a data range, if it lies in the data area.
    fn data(&self, offset: u64, len: u32) -> Option<&[u8]> {
        let len = u64::from(len);
        (offset.checked_add(len)? <= self.data_bytes).then_some(())?;
        let start = self.at(self.data_start().checked_add(offset)?, len)?;
        // SAFETY: `len` readable bytes inside the mapping. The borrow is
        // tied to `&self`; every write needs `&mut self`.
        Some(unsafe { core::slice::from_raw_parts(start, usize::try_from(len).ok()?) })
    }

    /// Copies `bytes` to `offset` of the file.
    fn copy_in(&mut self, offset: u64, bytes: &[u8]) -> bool {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let Some(to) = self.at(offset, len) else {
            return false;
        };
        let count = if self.end_after.armed && self.end_after.left == 0 {
            // Ended in the middle of the copy.
            bytes.len() / 2
        } else {
            bytes.len()
        };
        // SAFETY: `to` is writable for `bytes.len()` bytes inside the
        // mapping, and `bytes` is private memory that cannot overlap it.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), to, count);
        }
        self.end_point();
        self.work.bytes_copied = self.work.bytes_copied.saturating_add(len);
        true
    }

    fn copy_out<const N: usize>(&self, offset: u64) -> Option<[u8; N]> {
        let from = self.at(offset, u64::try_from(N).ok()?)?;
        let mut out = [0u8; N];
        // SAFETY: `from` is readable for `N` bytes inside the mapping and
        // `out` is private.
        unsafe {
            core::ptr::copy_nonoverlapping(from, out.as_mut_ptr(), N);
        }
        Some(out)
    }

    /// One word of the header or one slot state, stored whole. With
    /// [`Cache::end_process_after`] armed, the process ends after the
    /// store that uses up the count.
    fn store(&mut self, word: &AtomicU64, value: u64) {
        // What was copied before must be in the file before this word is.
        compiler_fence(SeqCst);
        word.store(value, SeqCst);
        self.work.words_stored = self.work.words_stored.saturating_add(1);
        self.end_point();
    }

    /// One point at which a test may end the process.
    fn end_point(&mut self) {
        end_point(&mut self.end_after);
    }

    fn store_header(&mut self, offset: u64, value: u64) {
        if let Some(word) = self.at(offset, 8) {
            // SAFETY: as in `header_word`. The reference does not outlive
            // this call, so `self` can be borrowed again for the count.
            let word = unsafe { &*word.cast::<AtomicU64>() };
            self.store(word, value);
        }
    }

    fn store_state(&mut self, index: u64, value: u64) {
        let word = self
            .slot_offset(index)
            .and_then(|offset| self.at(offset.checked_add(SLOT_STATE)?, 8));
        if let Some(word) = word {
            // SAFETY: as in `slot_state`.
            let word = unsafe { &*word.cast::<AtomicU64>() };
            self.store(word, value);
        }
    }

    /// The words of a new file's header that the sum does not cover, then
    /// the magic, which makes the file a cache file and goes in last.
    fn finish_header(&mut self) {
        self.header_word(OFF_LAST_SLOT).store(NO_SLOT, SeqCst);
        self.end_point();
        self.header_word(OFF_MISSING).store(0, SeqCst);
        self.header_word(OFF_CLEAN).store(0, SeqCst);
        self.header_word(OFF_STEP).store(0, SeqCst);
        self.end_point();
        // A file without its magic is one whose making was ended.
        compiler_fence(SeqCst);
        self.header_word(0).store(u64::from_le_bytes(MAGIC), SeqCst);
        self.end_point();
    }

    fn slot_fields(&self, index: u64) -> Option<SlotFields> {
        let base = self.slot_offset(index)?;
        Some(SlotFields {
            seq: u64::from_le_bytes(self.copy_out(base.checked_add(SLOT_SEQ)?)?),
            key: self.copy_out(base.checked_add(SLOT_KEY)?)?,
            owner: self.copy_out(base.checked_add(SLOT_OWNER)?)?,
            slot: u64::from_le_bytes(self.copy_out(base.checked_add(SLOT_SLOT)?)?),
            offset: u64::from_le_bytes(self.copy_out(base.checked_add(SLOT_OFFSET)?)?),
            len: u32::from_le_bytes(self.copy_out(base.checked_add(SLOT_LEN)?)?),
            sum: u64::from_le_bytes(self.copy_out(base.checked_add(SLOT_SUM)?)?),
        })
    }

    /// The sum of a slot: its fields from `seq` to `len`, then the data.
    fn entry_sum(fields: &[u8], data: &[u8]) -> u64 {
        sum(sum(0, fields), data)
    }

    /// Reads every slot, keeps what is whole and builds the maps. The one
    /// place that looks at everything.
    fn scan(&mut self, report: &mut Report) {
        let capacity = usize::try_from(self.entry_capacity).unwrap_or(0);
        self.free_slots = Vec::with_capacity(capacity);
        // Whole entries by data offset: (offset, range, index, seq).
        let mut whole: Vec<(u64, u64, u64, u64)> = Vec::new();
        let mut damaged: Vec<u64> = Vec::new();
        let mut highest = 0u64;
        for index in 0..self.entry_capacity {
            let state = self.slot_state(index).map_or(0, |word| word.load(SeqCst));
            if state == 0 {
                continue;
            }
            let fields = (state == VALID)
                .then(|| self.slot_fields(index))
                .flatten()
                .filter(|fields| {
                    let base = self.slot_offset(index).unwrap_or(0);
                    let head: Option<[u8; 96]> = self.copy_out(base.saturating_add(SLOT_SEQ));
                    fields.offset.is_multiple_of(DATA_STEP)
                        && head
                            .zip(self.data(fields.offset, fields.len))
                            .is_some_and(|(head, data)| Self::entry_sum(&head, data) == fields.sum)
                });
            match fields {
                Some(fields) => {
                    highest = highest.max(fields.seq);
                    whole.push((fields.offset, range_of(fields.len), index, fields.seq));
                }
                None => damaged.push(index),
            }
        }
        // Two whole entries over the same bytes cannot both be right; the
        // older one goes. An entry without bytes is over nothing.
        whole.sort_unstable();
        let mut kept: Vec<(u64, u64, u64, u64)> = Vec::with_capacity(whole.len());
        // Where in `kept` the last entry with bytes is: the one an entry
        // is compared with, whatever entries without bytes lie between.
        let mut last_with_bytes: Option<usize> = None;
        for entry in whole {
            if entry.1 == 0 {
                kept.push(entry);
                continue;
            }
            let last = last_with_bytes.and_then(|at| Some((at, kept.get(at).copied()?)));
            match last {
                Some((at, last)) if entry.0 < last.0.saturating_add(last.1) => {
                    if entry.3 > last.3 {
                        damaged.push(last.2);
                        if let Some(place) = kept.get_mut(at) {
                            *place = entry;
                        }
                    } else {
                        damaged.push(entry.2);
                    }
                }
                _ => {
                    last_with_bytes = Some(kept.len());
                    kept.push(entry);
                }
            }
        }
        // Of two copies of a key the one stored later stays.
        let mut retired: Vec<u64> = Vec::new();
        let mut used: Vec<(u64, u64)> = Vec::with_capacity(kept.len());
        let mut seqs: HashMap<Pubkey, u64> = HashMap::with_capacity(kept.len());
        for (offset, range, index, seq) in kept {
            let Some(fields) = self.slot_fields(index) else {
                continue;
            };
            let held = Held {
                index,
                offset,
                range,
            };
            match seqs.get(&fields.key).copied() {
                Some(other) if other >= seq => retired.push(index),
                Some(_) => {
                    if let Some(old) = self.keys.insert(&fields.key, held) {
                        retired.push(old.index);
                    }
                    seqs.insert(fields.key, seq);
                }
                None => {
                    self.keys.insert(&fields.key, held);
                    seqs.insert(fields.key, seq);
                }
            }
        }
        for held in self.keys.iter() {
            if held.range > 0 {
                used.push((held.offset, held.range));
            }
        }
        if !damaged.is_empty() {
            self.header_word(OFF_MISSING).store(1, SeqCst);
            self.end_point();
        }
        for index in damaged.iter().chain(&retired) {
            if let Some(state) = self.slot_state(*index) {
                state.store(0, SeqCst);
            }
            self.end_point();
        }
        report.dropped_damaged = u64::try_from(damaged.len()).unwrap_or(u64::MAX);
        report.retired_older = u64::try_from(retired.len()).unwrap_or(u64::MAX);
        self.next_seq = highest.saturating_add(1);
        // What no kept entry names is free.
        let in_use: BTreeSet<u64> = self.keys.iter().map(|held| held.index).collect();
        for index in (0..self.entry_capacity).rev() {
            if !in_use.contains(&index) {
                self.free_slots.push(index);
            }
        }
        used.sort_unstable();
        let mut at = 0u64;
        for (offset, range) in used {
            if offset > at {
                self.add_free(at, offset.saturating_sub(at));
            }
            at = at.max(offset.saturating_add(range));
        }
        if self.data_bytes > at {
            self.add_free(at, self.data_bytes.saturating_sub(at));
        }
        self.work = Work::default();
        self.keys.reset_counters();
    }

    fn add_free(&mut self, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        self.free_at.insert(offset, len);
        self.free_by_len.insert((len, offset));
        self.free_bytes = self.free_bytes.saturating_add(len);
        self.work.map_operations = self.work.map_operations.saturating_add(2);
    }

    fn take_free(&mut self, offset: u64, len: u64) {
        self.free_at.remove(&offset);
        self.free_by_len.remove(&(len, offset));
        self.free_bytes = self.free_bytes.saturating_sub(len);
        self.work.map_operations = self.work.map_operations.saturating_add(2);
    }

    /// The smallest free range of at least `range` bytes, cut to it.
    fn take_range(&mut self, range: u64) -> Option<u64> {
        if range == 0 {
            return Some(0);
        }
        self.work.map_operations = self.work.map_operations.saturating_add(1);
        let (len, offset) = self.free_by_len.range((range, 0)..).next().copied()?;
        self.take_free(offset, len);
        self.add_free(offset.saturating_add(range), len.saturating_sub(range));
        Some(offset)
    }

    /// Gives a range back and joins it with its free neighbours.
    fn release(&mut self, offset: u64, range: u64) {
        if range == 0 {
            return;
        }
        let (mut offset, mut range) = (offset, range);
        self.work.map_operations = self.work.map_operations.saturating_add(2);
        let before = self
            .free_at
            .range(..offset)
            .next_back()
            .map(|(at, len)| (*at, *len));
        if let Some((at, len)) = before.filter(|(at, len)| at.saturating_add(*len) == offset) {
            self.take_free(at, len);
            offset = at;
            range = range.saturating_add(len);
        }
        let end = offset.saturating_add(range);
        if let Some(len) = self.free_at.get(&end).copied() {
            self.take_free(end, len);
            range = range.saturating_add(len);
        }
        self.add_free(offset, range);
    }

    /// Entries held.
    pub fn len(&self) -> u64 {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.len() == 0
    }

    /// Index slots of the file.
    pub fn entry_capacity(&self) -> u64 {
        self.entry_capacity
    }

    /// Bytes of the data area, and how many of them are free.
    pub fn data_bytes(&self) -> (u64, u64) {
        (self.data_bytes, self.free_bytes)
    }

    pub fn counters(&self) -> Counters {
        self.counters
    }

    pub fn work(&self) -> Work {
        let (index_cells, longest_index_walk) = self.keys.looked();
        Work {
            index_cells,
            longest_index_walk,
            ..self.work
        }
    }

    /// The size of the table of keys and its longest run. Looks at the
    /// whole table: for measurements, not for a callback.
    pub fn index_shape(&self) -> IndexShape {
        self.keys.shape()
    }

    pub fn contains(&self, key: &Pubkey) -> bool {
        self.keys.contains(key)
    }

    fn entry_at(&self, held: &Held) -> Option<Entry<'_>> {
        let fields = self.slot_fields(held.index)?;
        Some(Entry {
            key: fields.key,
            owner: fields.owner,
            slot: fields.slot,
            data: self.data(fields.offset, fields.len)?,
        })
    }

    /// The entry of `key`, as it was stored.
    pub fn get(&self, key: &Pubkey) -> Option<Entry<'_>> {
        self.entry_at(&self.keys.get(key)?)
    }

    /// Every entry, in no order.
    pub fn entries(&self) -> impl Iterator<Item = Entry<'_>> {
        self.keys.iter().filter_map(|held| self.entry_at(&held))
    }

    /// L: the last rooted slot up to which the file holds every entry the
    /// module knows of.
    pub fn last_complete_slot(&self) -> Option<u64> {
        Some(self.header_word(OFF_LAST_SLOT).load(SeqCst)).filter(|slot| *slot != NO_SLOT)
    }

    /// Whether the file was opened under a stated shred version
    /// ([`Ledger::ShredVersion`]). Without one this cache has no L and
    /// cannot get one.
    pub fn ledger_stated(&self) -> bool {
        self.ledger_stated
    }

    /// Moves L, in one store, and returns whether it did. To be called
    /// only after every entry up to `slot` is stored. Nothing is stored,
    /// and `false` is returned, for a file opened without a stated shred
    /// version ([`Ledger::NotStated`]): an L written then could be of any
    /// ledger, and a later start would believe it. `u64::MAX` is not a
    /// slot: nothing is stored for it either.
    #[must_use = "false: nothing was stored, the file has no L"]
    pub fn set_last_complete_slot(&mut self, slot: u64) -> bool {
        if !self.ledger_stated || slot == NO_SLOT {
            return false;
        }
        self.store_header(OFF_LAST_SLOT, slot);
        true
    }

    /// The persistent mark: an entry could not be stored or was dropped.
    pub fn entries_missing(&self) -> bool {
        self.header_word(OFF_MISSING).load(SeqCst) != 0
    }

    /// Clears the mark, and returns whether it did. Only for a complete
    /// fill of the file: after it, the file again holds every entry the
    /// module should know of. Nothing is stored, and `false` is returned,
    /// for a file opened without a stated shred version
    /// ([`Ledger::NotStated`]): a fill from a ledger nobody named makes no
    /// file complete. (A file without L is incomplete at its next start
    /// whatever the mark says, so this is not what keeps a later start
    /// from trusting it; the mark simply never says more than is known.)
    #[must_use = "false: nothing was stored, the mark is as it was"]
    pub fn clear_entries_missing(&mut self) -> bool {
        if !self.ledger_stated {
            return false;
        }
        self.store_header(OFF_MISSING, 0);
        true
    }

    fn mark_missing(&mut self) {
        if !self.entries_missing() {
            self.store_header(OFF_MISSING, 1);
        }
    }

    /// The refusal of a store: counted, and marked for a key that the file
    /// does not hold.
    fn refuse(&mut self, key: &Pubkey, error: PutError) -> PutError {
        match error {
            PutError::Full => self.counters.full = self.counters.full.saturating_add(1),
            PutError::TooLarge => {
                self.counters.too_large = self.counters.too_large.saturating_add(1);
            }
        }
        if self.keys.contains(key) {
            self.counters.kept_older = self.counters.kept_older.saturating_add(1);
        } else {
            self.mark_missing();
        }
        error
    }

    /// Stores the bytes of `key`, as a new entry or in place of its older
    /// copy, which is retired only after the new one is valid. See the
    /// [module docs](self) for the order of the stores and for the cost.
    pub fn put(
        &mut self,
        key: &Pubkey,
        owner: &Pubkey,
        slot: u64,
        data: &[u8],
    ) -> Result<Put, PutError> {
        let Some(len) = u32::try_from(data.len())
            .ok()
            .filter(|len| *len <= self.max_entry_bytes)
        else {
            return Err(self.refuse(key, PutError::TooLarge));
        };
        let range = range_of(len);
        let Some(index) = self.free_slots.last().copied() else {
            return Err(self.refuse(key, PutError::Full));
        };
        let Some(offset) = self.take_range(range) else {
            return Err(self.refuse(key, PutError::Full));
        };
        self.free_slots.pop();
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);

        // 1. Bytes and fields, in a range and a slot that nothing names.
        self.store_header(OFF_STEP, Step::Copy as u64);
        // Bytes 8 to 104 of the slot.
        let mut fields = [0u8; 96];
        let at = |field: u64| field.saturating_sub(SLOT_SEQ);
        set(&mut fields, at(SLOT_SEQ), &seq.to_le_bytes());
        set(&mut fields, at(SLOT_KEY), key);
        set(&mut fields, at(SLOT_OWNER), owner);
        set(&mut fields, at(SLOT_SLOT), &slot.to_le_bytes());
        set(&mut fields, at(SLOT_OFFSET), &offset.to_le_bytes());
        set(&mut fields, at(SLOT_LEN), &len.to_le_bytes());
        let entry_sum = Self::entry_sum(&fields, data);
        self.work.bytes_summed = self
            .work
            .bytes_summed
            .saturating_add(u64::from(len))
            .saturating_add(96);
        let base = self.slot_offset(index).unwrap_or(0);
        let data_at = self.data_start().saturating_add(offset);
        let written = self.copy_in(data_at, data)
            && self.copy_in(base.saturating_add(SLOT_SEQ), &fields)
            && self.copy_in(base.saturating_add(SLOT_SUM), &entry_sum.to_le_bytes());
        if !written {
            // Cannot happen with a range and a slot from the maps; nothing
            // was made valid.
            self.free_slots.push(index);
            self.release(offset, range);
            self.store_header(OFF_STEP, 0);
            return Err(self.refuse(key, PutError::Full));
        }
        // 2. One store makes it an entry.
        self.store_header(OFF_STEP, Step::Publish as u64);
        self.store_state(index, VALID);
        // 3. Only now does the older copy go.
        let old = self.keys.insert(
            key,
            Held {
                index,
                offset,
                range,
            },
        );
        let done = match old {
            Some(old) => {
                self.store_header(OFF_STEP, Step::Retire as u64);
                self.store_state(old.index, 0);
                self.free_slots.push(old.index);
                self.release(old.offset, old.range);
                self.counters.updated = self.counters.updated.saturating_add(1);
                Put::Updated
            }
            None => {
                self.counters.added = self.counters.added.saturating_add(1);
                Put::Added
            }
        };
        self.store_header(OFF_STEP, 0);
        Ok(done)
    }

    /// Removes the entry of `key`: one store. `false` if there was none.
    pub fn remove(&mut self, key: &Pubkey) -> bool {
        let Some(held) = self.keys.remove(key) else {
            return false;
        };
        self.store_header(OFF_STEP, Step::Remove as u64);
        self.store_state(held.index, 0);
        self.free_slots.push(held.index);
        self.release(held.offset, held.range);
        self.counters.removed = self.counters.removed.saturating_add(1);
        self.store_header(OFF_STEP, 0);
        true
    }

    /// The module knows of an entry that it did not hand to
    /// [`Cache::put`], for a bound of its own: sets the mark "entries
    /// missing", as a refused store does.
    pub fn note_entry_missing(&mut self) {
        self.mark_missing();
    }

    /// For tests of what a kill leaves: the process ends (`_exit`, no
    /// destructor) at the point `points` after the next one. A point is
    /// every single word stored and every copy into the file by
    /// [`Cache::put`], [`Cache::remove`] and the header setters. Ended at
    /// a word, the word is stored; ended at a copy, half of its bytes are
    /// in the file.
    #[doc(hidden)]
    pub fn end_process_after(&mut self, points: u64) {
        self.end_after = EndAfter {
            armed: true,
            left: points,
        };
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        // The writer closed the file itself. Then the mapping goes, then
        // the descriptor and with it the lock.
        self.header_word(OFF_STEP).store(0, SeqCst);
        self.header_word(OFF_CLEAN).store(1, SeqCst);
    }
}
