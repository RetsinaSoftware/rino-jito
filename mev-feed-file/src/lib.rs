//! The files a recording of the MEV feed consists of: the format, the
//! writer's side ([`Block`], [`Header`]) and the reader ([`read`]).
//!
//! A recording is one session of one recorder, in one or more segments
//! `feed-<recording id>-<segment>.mevfeed`. Everything is little-endian.
//!
//! ```text
//! segment:  header, then blocks
//! header:   [`Header`], with the subscription as it was sent
//! block:    32 bytes, then the entries
//!           magic u32, len u32 (of the entries), index u64, entries u32,
//!           crc u32, first_recv_ns u64
//! entry:    32 bytes, then the payload and zero bytes up to 8
//!           len u32 (of the payload), type u8, 0 u8, kind u16, flags u16,
//!           0 u16, ring u32, seq u64, recv_ns u64
//! ```
//!
//! - A block's index counts from 0 over all segments of the recording. Its
//!   CRC-32C covers its header, with the CRC as 0, and its entries. A
//!   writer that was ended at any point leaves whole blocks and then at
//!   most one that is cut or does not match its sum. A host that lost its
//!   power can leave more behind the last whole block: what the writer had
//!   not brought to the disk yet, see [`SYNC_BYTES`]. The reader tells
//!   these two apart ([`read::Tail`]) and takes everything else that does
//!   not fit for damage.
//! - An entry of type [`ENTRY_RECORD`] is one record as the module got it:
//!   kind, flags, ring, sequence and payload unchanged. The records the
//!   runner makes itself (`LOSS`, `CAUGHT_UP`) are among them.
//! - [`ENTRY_GAP`], see [`Gap`], stands where the recorder itself dropped
//!   records.
//! - [`ENTRY_MARK`] and [`ENTRY_END`]: see [`Mark`] and [`End`].
//!
//! # Versions
//!
//! A file of version 1 stays readable by every later version of this
//! crate. Within version 1 a writer may add entry types, fields behind the
//! known ones of a header or a payload, and file kinds. A reader skips an
//! entry type it does not know and ignores bytes behind what it knows.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

pub mod crc;
pub mod read;
pub mod start;
#[cfg(test)]
mod tests;

use crc::Crc;

pub const MAGIC: [u8; 8] = *b"MEVFEED\0";
pub const VERSION: u32 = 1;
/// `Header::file_kind`: a recording.
pub const FILE_RECORDING: u32 = 1;
/// `Header::file_kind`: the state a replay starts from, see [`start`]: one
/// file with the same header and blocks and entry types of its own.
pub const FILE_START: u32 = 2;

/// Fixed part of the header; the subscription follows, then zero bytes up
/// to 8.
pub const HEADER_FIXED: usize = 112;
/// Longest header a reader takes: the largest subscription and room for
/// later fields.
pub const HEADER_MAX: usize = 4 << 20;

pub const BLOCK_MAGIC: u32 = u32::from_le_bytes(*b"MFB1");
pub const BLOCK_HEAD: usize = 32;
/// Largest block, its header included: one of the largest feed records
/// (1 MiB) with its entry header fits.
pub const BLOCK_MAX: usize = (1 << 20) + 4096;
pub const ENTRY_HEAD: usize = 32;

/// A writer brings a file to the disk as soon as this many bytes of it are
/// not there yet, and before it begins the next one.
pub const SYNC_BYTES: u64 = 32 << 20;

pub const ENTRY_RECORD: u8 = 1;
/// Payload: [`Gap`]. `ring` is the ring the records are missing of; it
/// stands before the next record of that ring.
pub const ENTRY_GAP: u8 = 2;
/// Payload: [`Mark`].
pub const ENTRY_MARK: u8 = 3;
/// Payload: [`End`]. The last entry of a recording that was ended in order.
pub const ENTRY_END: u8 = 4;

/// What a segment says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub file_kind: u32,
    /// Names the recording; the same in all its segments.
    pub recording_id: u64,
    /// From 0.
    pub segment: u32,
    pub feed_version: u32,
    /// 0 if the validator did not state it.
    pub shred_version: u32,
    /// The session's generation.
    pub generation: u64,
    /// `CLOCK_MONOTONIC` and `CLOCK_REALTIME` when the segment was made.
    pub mono_ns: u64,
    pub real_ns: u64,
    pub identity: [u8; 32],
    /// The body of the subscription as the recorder sent it.
    pub subscription: Vec<u8>,
}

/// Why a header was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderError {
    /// Shorter than it says, or than a header is.
    Cut,
    /// Not a file of this format.
    Magic,
    /// Zeros where the header belongs: it was written and never reached the
    /// disk.
    Blank,
    /// Of a format version this build does not know.
    Version(u32),
    Length,
    Sum,
}

impl core::fmt::Display for HeaderError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cut => write!(f, "the header is cut off"),
            Self::Magic => write!(f, "not a file of the MEV feed"),
            Self::Blank => write!(f, "zeros where the header belongs"),
            Self::Version(version) => write!(
                f,
                "format version {version}, this program reads {VERSION} only"
            ),
            Self::Length => write!(f, "a length in the header is not possible"),
            Self::Sum => write!(f, "the header does not match its sum"),
        }
    }
}

fn put(out: &mut [u8], at: usize, bytes: &[u8]) {
    if let Some(slot) = at
        .checked_add(bytes.len())
        .and_then(|end| out.get_mut(at..end))
    {
        slot.copy_from_slice(bytes);
    }
}

fn array<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..)?.first_chunk::<N>().copied()
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    array(bytes, at).map(u16::from_le_bytes)
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    array(bytes, at).map(u32::from_le_bytes)
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    array(bytes, at).map(u64::from_le_bytes)
}

/// The CRC of `bytes` with the four bytes at `at` as 0.
fn sum_without(bytes: &[u8], at: usize) -> u32 {
    let mut crc = Crc::new();
    crc.add(bytes.get(..at).unwrap_or(bytes));
    crc.add(&[0; 4]);
    crc.add(bytes.get(at.saturating_add(4)..).unwrap_or(&[]));
    crc.finish()
}

const HEADER_CRC: usize = 20;
const BLOCK_CRC: usize = 20;

impl Header {
    pub fn encode(&self) -> Option<Vec<u8>> {
        let len = HEADER_FIXED
            .checked_add(self.subscription.len())?
            .checked_next_multiple_of(8)
            .filter(|len| *len <= HEADER_MAX)?;
        let mut out = vec![0u8; len];
        put(&mut out, 0, &MAGIC);
        put(&mut out, 8, &VERSION.to_le_bytes());
        put(&mut out, 12, &u32::try_from(len).ok()?.to_le_bytes());
        put(&mut out, 16, &self.file_kind.to_le_bytes());
        put(&mut out, 24, &self.recording_id.to_le_bytes());
        put(&mut out, 32, &self.segment.to_le_bytes());
        put(&mut out, 36, &self.feed_version.to_le_bytes());
        put(&mut out, 40, &self.shred_version.to_le_bytes());
        put(&mut out, 48, &self.generation.to_le_bytes());
        put(&mut out, 56, &self.mono_ns.to_le_bytes());
        put(&mut out, 64, &self.real_ns.to_le_bytes());
        put(&mut out, 72, &self.identity);
        let sub_len = u32::try_from(self.subscription.len()).ok()?;
        put(&mut out, 104, &sub_len.to_le_bytes());
        put(&mut out, HEADER_FIXED, &self.subscription);
        let crc = sum_without(&out, HEADER_CRC);
        put(&mut out, HEADER_CRC, &crc.to_le_bytes());
        Some(out)
    }

    /// The length a header says it has, from its first 16 bytes.
    pub fn announced_len(start: &[u8; 16]) -> Result<usize, HeaderError> {
        if start == &[0; 16] {
            return Err(HeaderError::Blank);
        }
        if !start.starts_with(&MAGIC) {
            return Err(HeaderError::Magic);
        }
        let version = u32_at(start, 8).ok_or(HeaderError::Cut)?;
        if version != VERSION {
            return Err(HeaderError::Version(version));
        }
        u32_at(start, 12)
            .and_then(|len| usize::try_from(len).ok())
            .filter(|len| (HEADER_FIXED..=HEADER_MAX).contains(len) && len.is_multiple_of(8))
            .ok_or(HeaderError::Length)
    }

    /// Reads a header from exactly the bytes it announces.
    pub fn parse(bytes: &[u8]) -> Result<Self, HeaderError> {
        let start = bytes.first_chunk::<16>().ok_or(HeaderError::Cut)?;
        let len = Self::announced_len(start)?;
        let bytes = bytes.get(..len).ok_or(HeaderError::Cut)?;
        if u32_at(bytes, HEADER_CRC) != Some(sum_without(bytes, HEADER_CRC)) {
            return Err(HeaderError::Sum);
        }
        let fields = || {
            let sub_len = usize::try_from(u32_at(bytes, 104)?).ok()?;
            let end = HEADER_FIXED.checked_add(sub_len)?;
            Some(Self {
                file_kind: u32_at(bytes, 16)?,
                recording_id: u64_at(bytes, 24)?,
                segment: u32_at(bytes, 32)?,
                feed_version: u32_at(bytes, 36)?,
                shred_version: u32_at(bytes, 40)?,
                generation: u64_at(bytes, 48)?,
                mono_ns: u64_at(bytes, 56)?,
                real_ns: u64_at(bytes, 64)?,
                identity: array(bytes, 72)?,
                subscription: bytes.get(HEADER_FIXED..end)?.to_vec(),
            })
        };
        fields().ok_or(HeaderError::Length)
    }
}

/// The fixed part of an entry, without its payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EntryHead {
    pub entry_type: u8,
    pub kind: u16,
    pub flags: u16,
    pub ring: u32,
    pub seq: u64,
    /// `CLOCK_MONOTONIC` when the recorder got it.
    pub recv_ns: u64,
}

/// `Gap::first_seq` and `last_seq`: none.
pub const NO_SEQ: u64 = u64::MAX;

/// [`ENTRY_GAP`]: what the recorder dropped of one ring for want of buffer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gap {
    /// Records dropped, those without a sequence included.
    pub records: u64,
    /// The first and the last sequence dropped; both [`NO_SEQ`] if only
    /// records without one were (the runner's own). Sequences between the two that
    /// `records` does not cover are missing because of a loss before the
    /// recorder.
    pub first_seq: u64,
    pub last_seq: u64,
    /// The sum of what dropped `LOSS` records of the ring reported;
    /// `u64::MAX` if one did not know.
    pub reported: u64,
}

impl Gap {
    pub fn encode(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        put(&mut out, 0, &self.records.to_le_bytes());
        put(&mut out, 8, &self.first_seq.to_le_bytes());
        put(&mut out, 16, &self.last_seq.to_le_bytes());
        put(&mut out, 24, &self.reported.to_le_bytes());
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            records: u64_at(bytes, 0)?,
            first_seq: u64_at(bytes, 8)?,
            last_seq: u64_at(bytes, 16)?,
            reported: u64_at(bytes, 24)?,
        })
    }
}

/// [`ENTRY_MARK`]: the recorder has the list of banks, and every key of
/// its key file was read at a root at or above `from_slot`. No bank above
/// `from_slot` was stored to before the subscription was active, and
/// nothing was lost since the reading began. A replay can start here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mark {
    /// The root when the last reply came.
    pub root_slot: u64,
    /// The highest bank that was there when the reading was decided on.
    pub from_slot: u64,
    /// Keys read.
    pub keys: u64,
}

impl Mark {
    pub fn encode(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        put(&mut out, 0, &self.root_slot.to_le_bytes());
        put(&mut out, 8, &self.from_slot.to_le_bytes());
        put(&mut out, 16, &self.keys.to_le_bytes());
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            root_slot: u64_at(bytes, 0)?,
            from_slot: u64_at(bytes, 8)?,
            keys: u64_at(bytes, 16)?,
        })
    }
}

/// Why a recording ended ([`End::reason`]).
pub const END_SESSION: u32 = 0;
pub const END_MAX_BYTES: u32 = 1;
pub const END_MAX_SECS: u32 = 2;
pub const END_MIN_FREE: u32 = 3;
/// The disk did not take what was written to it (a sync failed).
pub const END_DISK_ERROR: u32 = 4;

/// [`ENTRY_END`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct End {
    pub reason: u32,
    /// Records in the file.
    pub records: u64,
    /// Records dropped for want of buffer, which the gaps name.
    pub dropped: u64,
    /// With [`END_SESSION`]: entries that were in the buffer and did not
    /// reach the disk in time. They came after the last one of the file.
    pub unwritten: u64,
}

impl End {
    pub fn encode(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        put(&mut out, 0, &self.reason.to_le_bytes());
        put(&mut out, 8, &self.records.to_le_bytes());
        put(&mut out, 16, &self.dropped.to_le_bytes());
        put(&mut out, 24, &self.unwritten.to_le_bytes());
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            reason: u32_at(bytes, 0)?,
            records: u64_at(bytes, 8)?,
            dropped: u64_at(bytes, 16)?,
            unwritten: u64_at(bytes, 24)?,
        })
    }
}

/// One block while it is filled. Its memory is taken once, in [`Block::new`],
/// and kept when it is cleared.
#[derive(Debug)]
pub struct Block {
    bytes: Vec<u8>,
    entries: u32,
    records: u32,
    first_recv_ns: u64,
}

impl Block {
    /// Room for [`BLOCK_MAX`] bytes, every page written to, so that filling
    /// it later meets no page fault.
    pub fn new() -> Self {
        let mut bytes = vec![0xA5u8; BLOCK_MAX];
        bytes.truncate(BLOCK_HEAD);
        Self {
            bytes,
            entries: 0,
            records: 0,
            first_recv_ns: 0,
        }
    }

    pub fn clear(&mut self) {
        self.bytes.truncate(BLOCK_HEAD);
        self.entries = 0;
        self.records = 0;
    }

    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }

    /// Bytes of the block so far, its header included.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn entries(&self) -> u32 {
        self.entries
    }

    /// Entries of type [`ENTRY_RECORD`].
    pub fn records(&self) -> u32 {
        self.records
    }

    /// `recv_ns` of the first entry.
    pub fn first_recv_ns(&self) -> u64 {
        self.first_recv_ns
    }

    /// Bytes an entry with `payload` bytes takes.
    pub fn entry_len(payload: usize) -> Option<usize> {
        payload.checked_next_multiple_of(8)?.checked_add(ENTRY_HEAD)
    }

    pub fn fits(&self, payload: usize) -> bool {
        Self::entry_len(payload)
            .and_then(|len| len.checked_add(self.bytes.len()))
            .is_some_and(|len| len <= BLOCK_MAX)
    }

    /// Appends one entry. `false`, and nothing appended, if it does not
    /// fit. Never allocates.
    #[must_use]
    pub fn push(&mut self, head: &EntryHead, payload: &[u8]) -> bool {
        let (true, Ok(len)) = (self.fits(payload.len()), u32::try_from(payload.len())) else {
            return false;
        };
        let mut fixed = [0u8; ENTRY_HEAD];
        put(&mut fixed, 0, &len.to_le_bytes());
        put(&mut fixed, 4, &[head.entry_type]);
        put(&mut fixed, 6, &head.kind.to_le_bytes());
        put(&mut fixed, 8, &head.flags.to_le_bytes());
        put(&mut fixed, 12, &head.ring.to_le_bytes());
        put(&mut fixed, 16, &head.seq.to_le_bytes());
        put(&mut fixed, 24, &head.recv_ns.to_le_bytes());
        self.bytes.extend_from_slice(&fixed);
        self.bytes.extend_from_slice(payload);
        self.bytes.resize(self.bytes.len().next_multiple_of(8), 0);
        if self.entries == 0 {
            self.first_recv_ns = head.recv_ns;
        }
        self.entries = self.entries.saturating_add(1);
        if head.entry_type == ENTRY_RECORD {
            self.records = self.records.saturating_add(1);
        }
        true
    }

    /// Completes the block's header as block `index` of the recording and
    /// returns the bytes to write.
    pub fn seal(&mut self, index: u64) -> &[u8] {
        let len = u32::try_from(self.bytes.len().saturating_sub(BLOCK_HEAD)).unwrap_or(u32::MAX);
        put(&mut self.bytes, 0, &BLOCK_MAGIC.to_le_bytes());
        put(&mut self.bytes, 4, &len.to_le_bytes());
        put(&mut self.bytes, 8, &index.to_le_bytes());
        put(&mut self.bytes, 16, &self.entries.to_le_bytes());
        put(&mut self.bytes, 24, &self.first_recv_ns.to_le_bytes());
        let crc = sum_without(&self.bytes, BLOCK_CRC);
        put(&mut self.bytes, BLOCK_CRC, &crc.to_le_bytes());
        &self.bytes
    }
}

/// Suffix of every segment.
pub const SUFFIX: &str = ".mevfeed";

/// The file name of a segment of a recording.
pub fn segment_name(recording_id: u64, segment: u32) -> String {
    format!("feed-{recording_id:016x}-{segment:06}{SUFFIX}")
}

/// Recording and segment of a file name; `None` for any other name.
pub fn parse_segment_name(name: &str) -> Option<(u64, u32)> {
    let (id, segment) = name
        .strip_prefix("feed-")?
        .strip_suffix(SUFFIX)?
        .split_once('-')?;
    let recording_id = u64::from_str_radix(id, 16).ok()?;
    let segment = segment.parse().ok()?;
    (segment_name(recording_id, segment) == name).then_some((recording_id, segment))
}
