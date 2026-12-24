//! Single-producer single-consumer ring of variable-length records
//! (design 4.2, 3.2 and 15.3/15.4).
//!
//! - Records are 16-byte aligned and never wrap. The gap before the end of the
//!   buffer is closed with an explicit `PAD` record.
//! - The producer keeps head, cached tail, sequence and drop counters private
//!   and only mirrors them. A reservation is a write cursor: the payload goes
//!   straight into the unpublished ring words with relaxed atomic word
//!   stores, and nothing is read back. A commit writes the `PAD` chosen at
//!   reservation time, the record's last word, zero tail and header, and
//!   publishes it with one `SeqCst` head store, followed by the `next_seq`
//!   mirror.
//! - The consumer validates the peer's head against private state, snapshots
//!   the two header words once, validates the length, copies the record into
//!   private scratch, compares the copied header with the snapshot and only
//!   then parses the private copy.
//! - Loss is derived from sequences: a gap is reported before the record that
//!   follows it, and a trailing gap is reported when the ring is empty.
//! - A feed consumer that was lapped jumps to the head, reports one loss of
//!   unknown size and has no expected sequence (design 17.4). The next poll
//!   that finds a record, or the ring empty at a head that stands still,
//!   gives it one, and first reports a second loss of unknown size: records
//!   the producer dropped since the jump cannot be told from those before
//!   it. A `PAD` does not set the expectation.

use crate::{
    access::{Load64, Store64, WordRead, WordWrite},
    epoch::{EpochCells, publish_epoch},
    sync::{Ordering, fence},
};

/// Size of a [`RecordHeader`].
pub const HEADER_BYTES: u64 = 16;
/// Record kind of a padding record.
pub const KIND_PAD: u16 = 0xFFFF;
/// Smallest ring capacity.
pub const MIN_CAPACITY_BYTES: u64 = 4096;

const ALIGN_MASK: u64 = 15;
const HEADER_WORDS: usize = 2;
const POLL_PASSES: usize = 4;

/// Header of every ring record: little-endian, 16 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordHeader {
    /// Header plus payload, a multiple of 16.
    pub len: u32,
    pub kind: u16,
    pub flags: u16,
    pub seq: u64,
}

const _: () = assert!(core::mem::size_of::<RecordHeader>() == 16);
const _: () = assert!(core::mem::align_of::<RecordHeader>() == 8);
const _: () = assert!(core::mem::offset_of!(RecordHeader, len) == 0);
const _: () = assert!(core::mem::offset_of!(RecordHeader, kind) == 4);
const _: () = assert!(core::mem::offset_of!(RecordHeader, flags) == 6);
const _: () = assert!(core::mem::offset_of!(RecordHeader, seq) == 8);

impl RecordHeader {
    /// The two little-endian words of the header as they appear in the ring.
    pub fn to_words(&self) -> [u64; 2] {
        let [l0, l1, l2, l3] = self.len.to_le_bytes();
        let [k0, k1] = self.kind.to_le_bytes();
        let [f0, f1] = self.flags.to_le_bytes();
        [
            u64::from_le_bytes([l0, l1, l2, l3, k0, k1, f0, f1]),
            self.seq,
        ]
    }

    /// Decodes the two header words.
    pub fn from_words(words: [u64; 2]) -> Self {
        let [first, seq] = words;
        let [l0, l1, l2, l3, k0, k1, f0, f1] = first.to_le_bytes();
        Self {
            len: u32::from_le_bytes([l0, l1, l2, l3]),
            kind: u16::from_le_bytes([k0, k1]),
            flags: u16::from_le_bytes([f0, f1]),
            seq,
        }
    }
}

/// Invalid ring parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// Capacity is not a power of two of at least [`MIN_CAPACITY_BYTES`].
    Capacity,
    /// Maximum record length is not a multiple of 16 in
    /// `16..=capacity / 4`.
    MaxRecord,
    /// The data area does not hold exactly `capacity / 8` words.
    Backing,
}

#[derive(Clone, Copy, Debug)]
struct Geometry {
    capacity: u64,
    mask: u64,
    words: usize,
}

impl Geometry {
    fn new(capacity_bytes: u64) -> Result<Self, ConfigError> {
        if !capacity_bytes.is_power_of_two() || capacity_bytes < MIN_CAPACITY_BYTES {
            return Err(ConfigError::Capacity);
        }
        let words = word_index(capacity_bytes).ok_or(ConfigError::Capacity)?;
        Ok(Self {
            capacity: capacity_bytes,
            mask: capacity_bytes.wrapping_sub(1),
            words,
        })
    }

    fn check_max_record(&self, max_record_bytes: u32) -> Result<u64, ConfigError> {
        let max = u64::from(max_record_bytes);
        if max < HEADER_BYTES || max & ALIGN_MASK != 0 || max > self.capacity / 4 {
            return Err(ConfigError::MaxRecord);
        }
        Ok(max)
    }

    fn offset(&self, cursor: u64) -> u64 {
        cursor & self.mask
    }

    fn suffix(&self, offset: u64) -> u64 {
        self.capacity.saturating_sub(offset)
    }
}

fn word_index(bytes: u64) -> Option<usize> {
    usize::try_from(bytes / 8).ok()
}

fn round_up_16(bytes: u64) -> Option<u64> {
    Some(bytes.checked_add(ALIGN_MASK)? & !ALIGN_MASK)
}

/// The private bytes `bytes` (at most 8; any further ones are ignored) as
/// the low bytes of a little-endian word, the rest zero. Reads only the
/// slice's own bytes, one at a time.
#[inline(always)]
fn le_bytes(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .take(8)
        .enumerate()
        .fold(0, |word, (index, byte)| {
            word | shift_up(u64::from(*byte), index)
        })
}

/// `value` moved up by `bytes` byte positions; 0 from 8 positions on, where
/// a plain shift would be by 64 or more.
#[inline(always)]
fn shift_up(value: u64, bytes: usize) -> u64 {
    bytes
        .checked_mul(8)
        .and_then(|bits| u32::try_from(bits).ok())
        .and_then(|bits| value.checked_shl(bits))
        .unwrap_or(0)
}

/// `value` moved down by `bytes` byte positions; 0 from 8 positions on.
#[inline(always)]
fn shift_down(value: u64, bytes: usize) -> u64 {
    bytes
        .checked_mul(8)
        .and_then(|bits| u32::try_from(bits).ok())
        .and_then(|bits| value.checked_shr(bits))
        .unwrap_or(0)
}

/// Source of the consumer's tail as the producer sees it. `None` means "no
/// usable value" and is treated as no progress.
pub trait TailSource {
    fn load_tail(&self) -> Option<u64>;
}

impl<T: TailSource + ?Sized> TailSource for &T {
    fn load_tail(&self) -> Option<u64> {
        (**self).load_tail()
    }
}

/// An untagged tail slot (feed tails in the per-session region).
pub struct PlainTail<L>(pub L);

impl<L: Load64> TailSource for PlainTail<L> {
    fn load_tail(&self) -> Option<u64> {
        Some(self.0.load_relaxed())
    }
}

/// Producer-written mirror words of one ring.
pub struct ProducerCells<S> {
    pub head: S,
    pub next_seq: S,
    pub dropped: S,
}

/// Producer-side failure. Only `Full` changes counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProducerError {
    /// The length is below the header size, not a multiple of 16 where one is
    /// required, or above what was reserved.
    BadLength,
    /// The record exceeds the ring's maximum record length.
    TooLarge,
    /// No room, from [`Producer::offer`] or [`Producer::publish`]: the record
    /// was dropped, `dropped` and `next_seq` advanced and were mirrored.
    Full,
    /// No room, from [`Producer::reserve`]: nothing was counted or mirrored.
    NoRoom,
    /// `KIND_PAD` cannot be committed by a caller.
    BadKind,
    /// The sequence counter cannot advance.
    SequenceExhausted,
    /// The generation is zero or not above the current one.
    BadGeneration,
    /// The data area rejected an in-bounds access.
    Backing,
    /// A private invariant did not hold.
    Internal,
}

/// Producer endpoint. `&mut self` on every operation enforces one writer.
pub struct Producer<W, S> {
    data: W,
    cells: ProducerCells<S>,
    geometry: Geometry,
    max_record: u64,
    head: u64,
    cached_tail: u64,
    next_seq: u64,
    dropped: u64,
    generation: u64,
    invalid_tails: u64,
    /// Set by a cutover at a non-zero head until the new consumer's tail
    /// slot shows a valid tail: until then the slot may still be the zero
    /// it was created with, which is not a tail that went backwards.
    awaiting_initial_tail: bool,
}

impl<W: WordWrite, S: Store64> Producer<W, S> {
    /// Creates a producer over a zeroed ring. Cursors and sequences start at 0.
    pub fn new(
        data: W,
        cells: ProducerCells<S>,
        capacity_bytes: u64,
        max_record_bytes: u32,
    ) -> Result<Self, ConfigError> {
        let geometry = Geometry::new(capacity_bytes)?;
        let max_record = geometry.check_max_record(max_record_bytes)?;
        if data.word_len() != geometry.words {
            return Err(ConfigError::Backing);
        }
        Ok(Self {
            data,
            cells,
            geometry,
            max_record,
            head: 0,
            cached_tail: 0,
            next_seq: 0,
            dropped: 0,
            generation: 0,
            invalid_tails: 0,
            awaiting_initial_tail: false,
        })
    }

    /// Private head: total bytes published.
    pub fn head(&self) -> u64 {
        self.head
    }

    /// Sequence the next record or drop will take.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Records dropped because the ring was full, or counted lost after
    /// their offer was accepted.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Generation this ring currently serves; 0 before the first cutover.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Tail values rejected because they were ahead of the head, misaligned
    /// or behind a tail accepted earlier. Saturating. A rejected tail is no
    /// progress: the tail accepted last stays in force.
    ///
    /// Tails are only looked at when the room known so far does not
    /// suffice, so this counts what the producer saw, not every value the
    /// slot held. The zero of a new session's untouched slot after a cutover
    /// at a non-zero head is not counted, until that slot has shown a valid
    /// tail; a tail of another generation is not a tail at all.
    pub fn invalid_tails(&self) -> u64 {
        self.invalid_tails
    }

    /// Hands the ring to `generation` (design 4.6, 15.3): invalidates the
    /// epoch, publishes the start cursor and sequence, publishes the new
    /// generation last and forgets the previous consumer's tail.
    pub fn cutover<E: Store64>(
        &mut self,
        epoch: &EpochCells<E>,
        generation: u64,
    ) -> Result<(), ProducerError> {
        if generation == 0 || generation <= self.generation {
            return Err(ProducerError::BadGeneration);
        }
        publish_epoch(epoch, self.head, self.next_seq, generation);
        // Design 20.1. From here on the producer stops honouring the
        // previous consumer's tail and may store into words that consumer
        // is still copying. That consumer discards its copy when the epoch
        // word it loads after the copy is no longer its generation. The
        // data words are relaxed and take no part in the `SeqCst` order;
        // the fences do. If a relaxed word read of a copy observes a reuse
        // store, coherence orders this fence (before that store) before
        // the reader's post-copy `SeqCst` fence (after that read), hence
        // before its final `SeqCst` generation load. A load that returned
        // the old generation would have to precede the new generation's
        // store above, which precedes this fence: a contradiction. So a
        // copy that observed reuse is never accepted. Nothing is claimed
        // about when an obsolete reader ran: it may be concurrent with
        // reuse and see old or new words, which is why both sides must
        // keep to equal-width aligned atomic accesses of those words.
        fence(Ordering::SeqCst);
        self.generation = generation;
        self.cached_tail = self.head;
        // The new consumer starts at the head. Its tail slot is zero until
        // it mirrors a tail for the first time; with a head of zero that is
        // already a valid tail.
        self.awaiting_initial_tail = self.head != 0;
        Ok(())
    }

    /// Whether a record of up to `max_len` bytes (header included) would fit
    /// now. Publishes nothing, counts no record or drop and changes no
    /// shared state. If the room known so far does not suffice it loads the
    /// consumer's tail, as a reservation would: a valid one extends the
    /// room, an invalid one is counted in [`Producer::invalid_tails`].
    pub fn has_room<T: TailSource>(&mut self, tail: &T, max_len: u32) -> bool {
        let Ok(need) = self.need(max_len) else {
            return false;
        };
        let Some(place) = self.place(need) else {
            return false;
        };
        if self.fits(place.total) {
            return true;
        }
        self.refresh_tail(tail);
        self.fits(place.total)
    }

    /// Reserves room for a record of up to `max_len` bytes (header included).
    ///
    /// Changes no shared state and no counter, whatever the outcome: a ring
    /// without room returns [`ProducerError::NoRoom`]. The returned
    /// [`Reservation`] is a write cursor at the start of the payload; nothing
    /// is written until it is appended to, and nothing is published until it
    /// is committed. Dropping it uncommitted publishes nothing and changes no
    /// counter.
    ///
    /// A publisher of a real record uses [`Producer::offer`] instead, so that
    /// a record lost to a full ring is counted exactly once.
    ///
    /// `max_len` is rounded up to the 16-byte record alignment. Room is
    /// checked against that length, and a reservation that does not fit
    /// before the end of the buffer wraps even if the committed record is
    /// shorter, so callers should reserve tightly.
    #[inline]
    pub fn reserve<T: TailSource>(
        &mut self,
        tail: &T,
        max_len: u32,
    ) -> Result<Reservation<'_, W, S>, ProducerError> {
        self.reserve_inner(tail, max_len, false)
    }

    /// Reserves room for a record the caller is about to publish. Identical
    /// to [`Producer::reserve`], except that a ring without room counts the
    /// record as dropped: `dropped` and `next_seq` advance, both are mirrored
    /// and [`ProducerError::Full`] is returned. Call it once per record.
    #[inline]
    pub fn offer<T: TailSource>(
        &mut self,
        tail: &T,
        max_len: u32,
    ) -> Result<Reservation<'_, W, S>, ProducerError> {
        self.reserve_inner(tail, max_len, true)
    }

    /// The cursor of a fresh reservation: the slow credit, placement and
    /// limit work is [`Self::claim`]; this small constructor only adds the
    /// empty write state, so a caller that inlines it sees that nothing has
    /// been written yet (`written == 0`, `partial == 0`).
    #[inline(always)]
    fn reserve_inner<T: TailSource>(
        &mut self,
        tail: &T,
        max_len: u32,
        count_drop: bool,
    ) -> Result<Reservation<'_, W, S>, ProducerError> {
        let claim = self.claim(tail, max_len, count_drop)?;
        Ok(Reservation {
            producer: self,
            pad: claim.pad,
            need: claim.need,
            record: claim.record,
            limit: claim.limit,
            written: 0,
            partial: 0,
        })
    }

    /// Credit, placement and payload limit of a reservation of `max_len`
    /// bytes (rounded up to 16), with drop accounting when `count_drop`.
    fn claim<T: TailSource>(
        &mut self,
        tail: &T,
        max_len: u32,
        count_drop: bool,
    ) -> Result<Claim, ProducerError> {
        let need = self.need(max_len)?;
        let place = self.place(need).ok_or(ProducerError::Internal)?;
        if !self.fits(place.total) {
            self.refresh_tail(tail);
            if !self.fits(place.total) {
                if !count_drop {
                    return Err(ProducerError::NoRoom);
                }
                self.count_lost()?;
                return Err(ProducerError::Full);
            }
        }
        // Where the record goes is fixed here, with the wrap decision: after
        // the PAD the record starts at offset 0. The whole reserved record
        // lies inside the data area and inside the room `fits` established,
        // so every word the cursor can write is unpublished and released by
        // the consumer.
        let record_offset = if place.pad == 0 {
            self.geometry.offset(self.head)
        } else {
            0
        };
        let record = word_index(record_offset).ok_or(ProducerError::Internal)?;
        let need_words = word_index(need).ok_or(ProducerError::Internal)?;
        match record.checked_add(need_words) {
            Some(end) if end <= self.geometry.words => {}
            _ => return Err(ProducerError::Internal),
        }
        let limit = need
            .checked_sub(HEADER_BYTES)
            .and_then(|bytes| usize::try_from(bytes).ok())
            .ok_or(ProducerError::Internal)?;
        Ok(Claim {
            pad: place.pad,
            need,
            record,
            limit,
        })
    }

    /// Offers, appends `payload` and commits one record whose length is the
    /// header plus `payload`, rounded up to 16 with zero padding. A full ring
    /// counts the record as dropped. `payload` goes straight from the
    /// caller's memory into the ring's words; nothing is staged.
    pub fn publish<T: TailSource>(
        &mut self,
        tail: &T,
        kind: u16,
        flags: u16,
        payload: &[u8],
    ) -> Result<u64, ProducerError> {
        let payload_len = u64::try_from(payload.len()).map_err(|_| ProducerError::TooLarge)?;
        let total = payload_len
            .checked_add(HEADER_BYTES)
            .and_then(round_up_16)
            .ok_or(ProducerError::TooLarge)?;
        let len = u32::try_from(total).map_err(|_| ProducerError::TooLarge)?;
        let mut reservation = self.offer(tail, len)?;
        match reservation.append(payload) {
            Ok(()) => {}
            // The reservation was sized for exactly this payload.
            Err(ProducerError::BadLength) => return Err(ProducerError::Internal),
            Err(error) => return Err(error),
        }
        reservation.commit(kind, flags)
    }

    fn need(&self, max_len: u32) -> Result<u64, ProducerError> {
        if u64::from(max_len) < HEADER_BYTES {
            return Err(ProducerError::BadLength);
        }
        let need = round_up_16(u64::from(max_len)).ok_or(ProducerError::BadLength)?;
        if need > self.max_record {
            return Err(ProducerError::TooLarge);
        }
        Ok(need)
    }

    fn place(&self, need: u64) -> Option<Placement> {
        let suffix = self.geometry.suffix(self.geometry.offset(self.head));
        let pad = if need <= suffix { 0 } else { suffix };
        let total = pad.checked_add(need)?;
        Some(Placement { pad, total })
    }

    fn fits(&self, total: u64) -> bool {
        let Some(used) = self.head.checked_sub(self.cached_tail) else {
            return false;
        };
        match used.checked_add(total) {
            Some(after) => after <= self.geometry.capacity,
            None => false,
        }
    }

    fn refresh_tail<T: TailSource>(&mut self, tail: &T) {
        let Some(tail) = tail.load_tail() else {
            return;
        };
        if tail > self.head || tail & ALIGN_MASK != 0 {
            // Says nothing about whether the slot was ever written.
            self.invalid_tails = self.invalid_tails.saturating_add(1);
        } else if tail >= self.cached_tail {
            // A valid tail of this consumer; an equal one is no progress.
            self.awaiting_initial_tail = false;
            self.cached_tail = tail;
        } else if tail != 0 || !self.awaiting_initial_tail {
            // Behind a tail accepted earlier (design 4.1): no progress, the
            // cached value stays. Only the zero of a new session's slot that
            // has not shown a valid tail yet is not a tail going backwards.
            self.invalid_tails = self.invalid_tails.saturating_add(1);
        }
    }

    /// Counts one record as lost, to a full ring or after its offer was
    /// accepted: `dropped` and `next_seq` advance and are mirrored, the
    /// head does not move. Nothing changes on error.
    pub(crate) fn count_lost(&mut self) -> Result<(), ProducerError> {
        let next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or(ProducerError::SequenceExhausted)?;
        self.next_seq = next_seq;
        self.dropped = self.dropped.saturating_add(1);
        self.cells.next_seq.store_seq_cst(next_seq);
        self.cells.dropped.store_relaxed(self.dropped);
        Ok(())
    }

    /// Puts the producer `left` sequences before the end of the counter.
    #[cfg(test)]
    pub(crate) fn set_sequences_left(&mut self, left: u64) {
        self.next_seq = u64::MAX.wrapping_sub(left);
    }
}

#[derive(Clone, Copy)]
struct Placement {
    pad: u64,
    total: u64,
}

/// What [`Producer::claim`] established for one reservation.
#[derive(Clone, Copy)]
struct Claim {
    pad: u64,
    need: u64,
    record: usize,
    limit: usize,
}

/// A reserved, unpublished record: a bounded, sequential, write-only cursor
/// over the ring words the record will occupy.
///
/// The payload is written front to back with [`Reservation::append`] and
/// [`Reservation::append_zeros`] (and the scalar helpers), straight into the
/// ring: every whole word is stored as soon as it is complete, with one
/// aligned relaxed atomic 8-byte store, and the bytes of an incomplete word
/// are held privately until the word completes or the record is committed.
/// Nothing is ever read back from the ring, and no reference or slice over
/// ring memory is formed or handed out.
///
/// [`Reservation::commit`] derives the record length from what was written:
/// the 16-byte header plus the appended bytes, rounded up to 16. It writes
/// the `PAD` record chosen at reservation time (if any), the last incomplete
/// word and the zero bytes up to the record end, then the header, and
/// publishes everything with one `SeqCst` head store. Every published byte
/// was therefore written by this reservation; whatever an earlier, abandoned
/// or longer reservation left in the same words is either overwritten or lies
/// beyond the new head.
///
/// # What a mapped peer can see
///
/// Publication is the head store and nothing else, but it is not what makes
/// bytes readable. A word is in the shared mapping from the moment it is
/// stored: a runner that maps the ring can load every completed word of a
/// reservation before the head moves, and still after the reservation was
/// dropped, rolled back or committed shorter than what had been appended.
/// Nothing clears such words. A later record overwrites only the words it
/// covers itself, so the words of an abandoned attempt beyond a shorter
/// commit stay as they were until the ring comes round to them again. Only
/// the bytes of an incomplete last word are private, until that word
/// completes or the record is committed.
///
/// So nothing may be appended that the peer must not learn: filtering,
/// budgets and the choice of subscription all come before the first
/// append. Dropping or rolling back a reservation withdraws a record from
/// publication, not its bytes from the mapping.
///
/// Dropping a reservation uncommitted publishes nothing and changes no
/// counter, but the words it appended to may have been overwritten. They are
/// unpublished and released by the current consumer, so a consumer that
/// keeps to the protocol never reads them. After a cutover ([`Producer::cutover`] forgets the previous
/// consumer's tail), a consumer of the previous generation may still be
/// copying an older record out of the same words. Every word it loads is
/// defined, because the cursor only ever stores whole words atomically, but
/// the bytes may be the new ones; that reader learns its copy is stale from
/// the feed consumer's epoch check after the copy (the generation it serves
/// is no longer current), not from the bytes, and discards it, exactly as
/// for a record overwritten by a committed one.
///
/// # Migration from the scratch reservation
///
/// Earlier versions returned a reservation with a zeroed private payload
/// buffer (`payload_mut`) and took the record length at commit
/// (`commit(kind, flags, len)`). Both are gone:
///
/// - Write the payload with `append` instead of filling `payload_mut`; the
///   record is exactly as long as what was appended (rounded up to 16).
/// - Where the old code relied on the zeroed buffer to publish zero bytes,
///   append them explicitly with `append_zeros`; unwritten bytes are never
///   published.
/// - `commit(kind, flags)` takes no length.
/// - An encoder that needs random access to its output (backpatching a count
///   or length after the fact, as the slice-based encoders in
///   [`crate::wire`] do through their private `Writer`) still encodes into
///   caller-owned private memory; append only the initialized prefix it
///   returns. The sequential encoders, such as
///   [`crate::wire::encode_account_write_direct`], write into the
///   reservation directly.
pub struct Reservation<'a, W, S> {
    producer: &'a mut Producer<W, S>,
    pad: u64,
    /// Reserved record length, header included; a multiple of 16.
    need: u64,
    /// Word index of the record header in the data area.
    record: usize,
    /// Payload bytes the reservation can take: `need - HEADER_BYTES`.
    limit: usize,
    /// Payload bytes appended so far.
    written: usize,
    /// The appended bytes of the incomplete word at `written / 8`, in
    /// little-endian position, the rest zero. Zero when `written` is a
    /// multiple of 8.
    partial: u64,
}

impl<W: WordWrite, S: Store64> Reservation<'_, W, S> {
    /// Whether committing writes a `PAD` record first.
    pub fn wraps(&self) -> bool {
        self.pad != 0
    }

    /// Payload bytes appended so far (the header not included).
    pub fn written(&self) -> usize {
        self.written
    }

    /// Payload bytes that can still be appended.
    pub fn remaining(&self) -> usize {
        self.limit.saturating_sub(self.written)
    }

    /// Word index of payload byte `at`. Cannot overflow: `at <= limit` and
    /// `record + need / 8` was checked to be inside the data area when the
    /// reservation was made; the data area checks every span again.
    #[inline(always)]
    fn word_of(&self, at: usize) -> usize {
        self.record.wrapping_add(HEADER_WORDS).wrapping_add(at / 8)
    }

    /// Appends `src` to the payload. Whole words are stored in the ring at
    /// once; the bytes of a trailing incomplete word are kept privately.
    ///
    /// Returns [`ProducerError::BadLength`] before anything changes when
    /// `src` does not fit what is left of the reservation, and
    /// [`ProducerError::Backing`] if the data area rejects a store. On error
    /// the cursor is unchanged; unpublished ring words it covers may hold the
    /// old or the new bytes.
    #[inline(always)]
    pub fn append(&mut self, src: &[u8]) -> Result<(), ProducerError> {
        let end = match self.written.checked_add(src.len()) {
            Some(end) if end <= self.limit => end,
            _ => return Err(ProducerError::BadLength),
        };
        let data = &self.producer.data;
        let mut word = self.word_of(self.written);
        let mut partial = self.partial;
        let mut rest = src;
        let fill = self.written % 8;
        if fill != 0 && !rest.is_empty() {
            // Complete the pending word first: at most `8 - fill` bytes,
            // merged into the private word by shift and OR.
            let take = rest.len().min(8usize.wrapping_sub(fill));
            let (head, tail) = rest.split_at_checked(take).ok_or(ProducerError::Internal)?;
            partial |= shift_up(le_bytes(head), fill);
            rest = tail;
            if fill.wrapping_add(take) == 8 {
                if !data.store_word(word, partial) {
                    return Err(ProducerError::Backing);
                }
                word = word.wrapping_add(1);
                partial = 0;
            }
        }
        if !rest.is_empty() {
            // The cursor is now word-aligned: whole words go straight in.
            let (whole, tail) = rest.as_chunks::<8>();
            if !whole.is_empty() && !data.copy_in_bytes(word, whole.as_flattened()) {
                return Err(ProducerError::Backing);
            }
            if !tail.is_empty() {
                partial = le_bytes(tail);
            }
        }
        self.written = end;
        self.partial = partial;
        Ok(())
    }

    /// Appends the low `width` bytes (1 to 8) of `value`, little-endian,
    /// whose higher bytes are zero. The private word takes them by shift and
    /// OR; a completed word is stored with one relaxed atomic store and the
    /// bytes that did not fit carry into the next private word. Errors as
    /// [`Reservation::append`], with the cursor unchanged.
    #[inline(always)]
    fn append_scalar(&mut self, value: u64, width: usize) -> Result<(), ProducerError> {
        let end = match self.written.checked_add(width) {
            Some(end) if end <= self.limit => end,
            _ => return Err(ProducerError::BadLength),
        };
        let fill = self.written % 8;
        let merged = self.partial | shift_up(value, fill);
        let filled = fill.wrapping_add(width);
        if filled < 8 {
            self.written = end;
            self.partial = merged;
            return Ok(());
        }
        // `width <= 8`, so at most this one word completes.
        if !self
            .producer
            .data
            .store_word(self.word_of(self.written), merged)
        {
            return Err(ProducerError::Backing);
        }
        // The bytes of `value` above the `8 - fill` that completed the word.
        // With `fill == 0` the whole value went into the word: the shift
        // would be by 64, so it is not made.
        let carry = if fill == 0 {
            0
        } else {
            shift_down(value, 8usize.wrapping_sub(fill))
        };
        self.written = end;
        self.partial = carry;
        Ok(())
    }

    /// Appends `count` zero bytes: written zeros, published like any other
    /// appended bytes. Errors as [`Reservation::append`].
    #[inline(always)]
    pub fn append_zeros(&mut self, count: usize) -> Result<(), ProducerError> {
        let end = match self.written.checked_add(count) {
            Some(end) if end <= self.limit => end,
            _ => return Err(ProducerError::BadLength),
        };
        let data = &self.producer.data;
        let mut word = self.word_of(self.written);
        let mut partial = self.partial;
        let mut rest = count;
        let fill = self.written % 8;
        if fill != 0 {
            // Zero bytes are already zero in the pending word.
            let take = rest.min(8usize.wrapping_sub(fill));
            rest = rest.wrapping_sub(take);
            if fill.wrapping_add(take) == 8 {
                if !data.store_word(word, partial) {
                    return Err(ProducerError::Backing);
                }
                word = word.wrapping_add(1);
                partial = 0;
            }
        }
        let whole = rest / 8;
        if whole != 0 && !data.zero_words(word, whole) {
            return Err(ProducerError::Backing);
        }
        // A trailing incomplete word of zeros leaves `partial` at zero.
        self.written = end;
        self.partial = partial;
        Ok(())
    }

    /// Appends one little-endian `u8`.
    #[inline(always)]
    pub fn append_u8(&mut self, value: u8) -> Result<(), ProducerError> {
        self.append_scalar(u64::from(value), 1)
    }

    /// Appends one little-endian `u16`.
    #[inline(always)]
    pub fn append_u16(&mut self, value: u16) -> Result<(), ProducerError> {
        self.append_scalar(u64::from(value), 2)
    }

    /// Appends one little-endian `u32`.
    #[inline(always)]
    pub fn append_u32(&mut self, value: u32) -> Result<(), ProducerError> {
        self.append_scalar(u64::from(value), 4)
    }

    /// Appends one little-endian `u64`.
    #[inline(always)]
    pub fn append_u64(&mut self, value: u64) -> Result<(), ProducerError> {
        self.append_scalar(value, 8)
    }

    /// Runs `write` on this reservation and, if it returns an error, puts the
    /// cursor back where it was on entry: the appended length and the
    /// private bytes of its incomplete word, together. The reservation can
    /// then be appended to again or committed as if `write` had never run.
    ///
    /// Nothing is read back and no shared word is cleared. Unpublished words
    /// from the entry position on may hold bytes of the failed attempt,
    /// including the word the entry position lies in; its entry bytes are
    /// the restored private ones. A word the committed record covers is
    /// stored again by a later append or by [`Reservation::commit`] before
    /// it is published. A word beyond the committed record is not stored
    /// again and keeps the failed attempt's bytes, readable by a peer that
    /// maps the ring (see [`Reservation`]): the rollback is of the cursor,
    /// not of shared memory.
    ///
    /// Only an `Err` is rolled back: a panic in `write` unwinds past this.
    #[inline(always)]
    pub(crate) fn rollback_on_error<T, E>(
        &mut self,
        write: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, E> {
        let written = self.written;
        let partial = self.partial;
        let result = write(self);
        if result.is_err() {
            self.written = written;
            self.partial = partial;
        }
        result
    }

    /// Writes the `PAD` (if the reservation wrapped), the rest of the record
    /// (its last incomplete word and zero bytes up to the next multiple of
    /// 16) and its header, then publishes both records with one `SeqCst`
    /// head store. The record length is the header plus the appended bytes,
    /// rounded up to 16. Returns the record's sequence. On error nothing is
    /// published and no counter changes.
    pub fn commit(self, kind: u16, flags: u16) -> Result<u64, ProducerError> {
        let Reservation {
            producer,
            pad,
            need,
            record,
            limit: _,
            written,
            partial,
        } = self;
        if kind == KIND_PAD {
            return Err(ProducerError::BadKind);
        }
        let len_bytes = u64::try_from(written)
            .ok()
            .and_then(|body| body.checked_add(HEADER_BYTES))
            .and_then(round_up_16)
            .ok_or(ProducerError::Internal)?;
        if len_bytes > need {
            return Err(ProducerError::Internal);
        }
        let len = u32::try_from(len_bytes).map_err(|_| ProducerError::Internal)?;
        let seq = producer.next_seq;
        let next_seq = seq.checked_add(1).ok_or(ProducerError::SequenceExhausted)?;
        let offset = producer.geometry.offset(producer.head);
        let new_head = pad
            .checked_add(len_bytes)
            .and_then(|advance| producer.head.checked_add(advance))
            .ok_or(ProducerError::Internal)?;
        let len_words = word_index(len_bytes).ok_or(ProducerError::Internal)?;
        let header = RecordHeader {
            len,
            kind,
            flags,
            seq,
        };
        let header_words = header.to_words();
        // The record's words after what the appends stored: the incomplete
        // word (if any), then zero words up to the record end.
        let record_end = record
            .checked_add(len_words)
            .ok_or(ProducerError::Internal)?;
        let mut tail = record
            .checked_add(HEADER_WORDS)
            .and_then(|body| body.checked_add(written / 8))
            .ok_or(ProducerError::Internal)?;
        let pending = written % 8 != 0;
        let zero_from = if pending {
            tail.checked_add(1).ok_or(ProducerError::Internal)?
        } else {
            tail
        };
        let zero_words = record_end
            .checked_sub(zero_from)
            .ok_or(ProducerError::Internal)?;

        // All bounds are established above; shared words are written only
        // from here on, and only inside the unpublished range.
        if pad == 0 {
            if word_index(offset) != Some(record) {
                return Err(ProducerError::Internal);
            }
        } else {
            if record != 0 {
                return Err(ProducerError::Internal);
            }
            if pad != producer.geometry.suffix(offset) {
                return Err(ProducerError::Internal);
            }
            let pad_len = u32::try_from(pad).map_err(|_| ProducerError::Internal)?;
            let [pad_first, pad_second] = RecordHeader {
                len: pad_len,
                kind: KIND_PAD,
                flags: 0,
                seq: 0,
            }
            .to_words();
            let pad_index = word_index(offset).ok_or(ProducerError::Internal)?;
            let pad_words = word_index(pad).ok_or(ProducerError::Internal)?;
            let pad_end = pad_index
                .checked_add(pad_words)
                .ok_or(ProducerError::Internal)?;
            let body_start = pad_index
                .checked_add(HEADER_WORDS)
                .ok_or(ProducerError::Internal)?;
            if pad_end != producer.geometry.words || body_start > pad_end {
                return Err(ProducerError::Internal);
            }
            if !producer.data.copy_in(pad_index, &[pad_first, pad_second]) {
                return Err(ProducerError::Backing);
            }
            // Every PAD byte is defined: whatever an earlier lap left in the
            // suffix is zeroed before the head moves over it, as one checked
            // span of zero words.
            if !producer
                .data
                .zero_words(body_start, pad_end.wrapping_sub(body_start))
            {
                return Err(ProducerError::Backing);
            }
        }
        // Every byte of the record up to its end is defined: the appended
        // bytes, the rest of the last appended word as zero, zero words up to
        // the 16-byte record end, then the header.
        if pending {
            if !producer.data.store_word(tail, partial) {
                return Err(ProducerError::Backing);
            }
            tail = zero_from;
        }
        if !producer.data.zero_words(tail, zero_words) {
            return Err(ProducerError::Backing);
        }
        if !producer.data.copy_in(record, &header_words) {
            return Err(ProducerError::Backing);
        }

        producer.head = new_head;
        producer.next_seq = next_seq;
        // Head first: a `next_seq` mirrored ahead of the head would look like
        // a trailing loss to a consumer that finds the ring empty.
        producer.cells.head.store_seq_cst(new_head);
        producer.cells.next_seq.store_seq_cst(next_seq);
        Ok(seq)
    }
}

/// Per-kind length limits of a ring a consumer reads.
pub trait KindLimits {
    /// Maximum record length (header included) for `kind`; `None` if the kind
    /// is not valid on this ring.
    fn max_len(&self, kind: u16) -> Option<u32>;

    /// Largest value `max_len` can return; sizes the private scratch.
    fn max_any(&self) -> u32;
}

/// One limit for every kind (feed rings).
#[derive(Clone, Copy, Debug)]
pub struct UniformLimit(pub u32);

impl KindLimits for UniformLimit {
    fn max_len(&self, _kind: u16) -> Option<u32> {
        Some(self.0)
    }

    fn max_any(&self) -> u32 {
        self.0
    }
}

/// How a consumer treats a producer that breaks the protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Validator-written ring read by the runner. Being lapped by the
    /// producer is reported as an overrun `LOSS` and the consumer resyncs.
    Feed,
    /// Runner-written ring read by the validator. Every violation is a
    /// protocol fault that ends the session; record `flags` must be zero.
    Inbound,
}

/// Protocol violation seen by a consumer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Head went backwards, is misaligned or is behind the private tail.
    BadHead,
    /// Head is more than one capacity ahead of the private tail.
    Overrun,
    /// Record length fails one of the header checks.
    BadLength,
    /// Kind is not valid on this ring.
    UnknownKind,
    /// Reserved record flags are set.
    BadFlags,
    /// `PAD` does not fill the suffix exactly with `seq` and `flags` zero.
    BadPad,
    /// The header changed between the snapshot and the copy.
    HeaderChanged,
    /// A sequence repeated or went backwards.
    SeqRegressed,
    /// The sequence counter cannot advance.
    SeqOverflow,
    /// A start position is misaligned.
    BadStart,
    /// The data area rejected an in-bounds access.
    Backing,
}

/// Why records were lost (values of the `LOSS` record's `cause`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum LossCause {
    /// Ring full or sequence gap.
    SequenceGap = 1,
    /// The producer lapped the consumer.
    Overrun = 4,
}

/// Records lost on one ring. `lost` is `u64::MAX` when unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Loss {
    pub cause: LossCause,
    pub lost: u64,
}

/// Either loss of an overrun.
const OVERRUN: Loss = Loss {
    cause: LossCause::Overrun,
    lost: u64::MAX,
};

/// A record in the consumer's private scratch. It borrows the consumer, so no
/// further poll can overwrite it while it is alive, and nothing the producer
/// does can change it.
#[derive(Clone, Copy, Debug)]
pub struct RecordView<'a> {
    header: RecordHeader,
    payload: &'a [u8],
}

impl<'a> RecordView<'a> {
    pub fn header(&self) -> RecordHeader {
        self.header
    }

    /// Payload bytes after the header, including the record's zero padding.
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

/// Result of one poll.
#[derive(Debug)]
pub enum Poll<'a> {
    Empty,
    Loss(Loss),
    Record(RecordView<'a>),
}

/// Consumer-read mirror words of one ring.
pub struct ConsumerCells<L> {
    pub head: L,
    pub next_seq: L,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Step {
    Empty,
    Loss(Loss),
    Record(RecordHeader),
}

#[derive(Clone, Copy)]
struct Stash {
    header: RecordHeader,
    next_tail: u64,
    next_expected: u64,
}

/// Consumer endpoint. The tail is private; the owner of the tail slot mirrors
/// [`Consumer::tail`] once per batch.
pub struct Consumer<R, L, K> {
    data: R,
    cells: ConsumerCells<L>,
    limits: K,
    mode: Mode,
    geometry: Geometry,
    max_any: u64,
    tail: u64,
    prev_head: u64,
    /// Sequence the next record must carry; `None` after an overrun, until
    /// the second loss of the overrun is reported (design 17.4).
    expected_seq: Option<u64>,
    stash: Option<Stash>,
    scratch: Vec<u64>,
}

impl<R: WordRead, L: Load64, K: KindLimits> Consumer<R, L, K> {
    /// Creates a consumer positioned at cursor 0, sequence 0.
    pub fn new(
        data: R,
        cells: ConsumerCells<L>,
        limits: K,
        mode: Mode,
        capacity_bytes: u64,
    ) -> Result<Self, ConfigError> {
        let geometry = Geometry::new(capacity_bytes)?;
        let max_any = geometry.check_max_record(limits.max_any())?;
        if data.word_len() != geometry.words {
            return Err(ConfigError::Backing);
        }
        let scratch_words = word_index(max_any).ok_or(ConfigError::MaxRecord)?;
        Ok(Self {
            data,
            cells,
            limits,
            mode,
            geometry,
            max_any,
            tail: 0,
            prev_head: 0,
            expected_seq: Some(0),
            stash: None,
            scratch: vec![0; scratch_words],
        })
    }

    /// Private tail: total bytes consumed. Mirror it once per batch.
    pub fn tail(&self) -> u64 {
        self.tail
    }

    /// Sequence the next record is expected to carry. `None` after an
    /// overrun on a feed ring, until the first real record after the jump
    /// has been read or the ring was found empty (design 17.4).
    pub fn expected_seq(&self) -> Option<u64> {
        self.expected_seq
    }

    /// Repositions the consumer (epoch start, design 4.6).
    pub fn start_at(&mut self, tail: u64, expected_seq: u64) -> Result<(), Fault> {
        if tail & ALIGN_MASK != 0 {
            return Err(Fault::BadStart);
        }
        self.tail = tail;
        self.prev_head = tail;
        self.expected_seq = Some(expected_seq);
        self.stash = None;
        Ok(())
    }

    /// Whether nothing is pending: no stashed record, the head equals the
    /// private tail and the mirrored `next_seq` shows no trailing loss. Used
    /// as the park predicate. Any other head counts as work, and a `next_seq`
    /// that lags the expectation does not. Without an expectation (after an
    /// overrun) the second loss is still to be reported.
    pub fn is_idle(&self) -> bool {
        if self.stash.is_some() || self.cells.head.load_seq_cst() != self.tail {
            return false;
        }
        match self.expected_seq {
            Some(expected) => self.cells.next_seq.load_seq_cst() <= expected,
            None => false,
        }
    }

    /// Takes the next event. A returned record lives in private scratch.
    pub fn poll(&mut self) -> Result<Poll<'_>, Fault> {
        Ok(match self.step()? {
            Step::Empty => Poll::Empty,
            Step::Loss(loss) => Poll::Loss(loss),
            Step::Record(header) => Poll::Record(self.view(header)),
        })
    }

    pub(crate) fn view(&self, header: RecordHeader) -> RecordView<'_> {
        let words = word_index(u64::from(header.len)).unwrap_or(0);
        let payload = self
            .scratch
            .get(HEADER_WORDS..words)
            .map(bytemuck::cast_slice::<u64, u8>)
            .unwrap_or_default();
        RecordView { header, payload }
    }

    pub(crate) fn step(&mut self) -> Result<Step, Fault> {
        if let Some(stash) = self.stash.take() {
            self.tail = stash.next_tail;
            self.expected_seq = Some(stash.next_expected);
            return Ok(Step::Record(stash.header));
        }
        for _ in 0..POLL_PASSES {
            // (1) the peer's head against private state.
            let head = self.cells.head.load_seq_cst();
            if head < self.prev_head || head & ALIGN_MASK != 0 {
                return self.violation(Fault::BadHead);
            }
            let Some(avail) = head.checked_sub(self.tail) else {
                return self.violation(Fault::BadHead);
            };
            if avail > self.geometry.capacity {
                return match self.mode {
                    // The head that was just validated is the target.
                    Mode::Feed => Ok(self.resync(head)),
                    Mode::Inbound => Err(Fault::Overrun),
                };
            }
            self.prev_head = head;
            if avail == 0 {
                // Empty: a mirrored `next_seq` above the expectation is a
                // trailing loss, but only if the head did not move meanwhile.
                // A `next_seq` below the expectation is the mirror lagging the
                // head and is not an error.
                let next_seq = self.cells.next_seq.load_seq_cst();
                if self.cells.head.load_seq_cst() != head {
                    continue;
                }
                let Some(expected) = self.expected_seq else {
                    // After an overrun. The mirror was not read together
                    // with the head of the jump, so drops since then cannot
                    // be counted; from here on they can. The mirror may lag
                    // this head by the store of a publish in progress, which
                    // then shows as one lost record that was not lost: one
                    // too many, never one too few.
                    self.expected_seq = Some(next_seq);
                    return Ok(Step::Loss(OVERRUN));
                };
                if next_seq > expected {
                    let lost = next_seq.saturating_sub(expected);
                    self.expected_seq = Some(next_seq);
                    return Ok(Step::Loss(Loss {
                        cause: LossCause::SequenceGap,
                        lost,
                    }));
                }
                return Ok(Step::Empty);
            }
            // (2) room for a header inside the committed span.
            if avail < HEADER_BYTES {
                return self.violation(Fault::BadLength);
            }
            // (3) one snapshot of the two header words, then the length checks.
            let offset = self.geometry.offset(self.tail);
            let suffix = self.geometry.suffix(offset);
            let Some(index) = word_index(offset) else {
                return Err(Fault::Backing);
            };
            let Some(second_index) = index.checked_add(1) else {
                return Err(Fault::Backing);
            };
            let (Some(first), Some(second)) = (
                self.data.load_word(index),
                self.data.load_word(second_index),
            ) else {
                return Err(Fault::Backing);
            };
            let header = RecordHeader::from_words([first, second]);
            if let Err(fault) = self.check_header(&header, offset, avail, suffix) {
                return self.violation(fault);
            }
            let is_pad = header.kind == KIND_PAD;
            let len = u64::from(header.len);
            // (4) bounded copy of exactly `len` bytes into private scratch,
            // PAD included.
            let Some(copy_words) = word_index(len) else {
                return Err(Fault::Backing);
            };
            let Some(copy) = self.scratch.get_mut(..copy_words) else {
                return self.violation(Fault::BadLength);
            };
            if !self.data.copy_out(index, copy) {
                return Err(Fault::Backing);
            }
            // (5) the copied header must equal the snapshot.
            let unchanged = matches!(
                self.scratch.get(..HEADER_WORDS),
                Some([a, b]) if *a == first && *b == second
            );
            if !unchanged {
                return self.violation(Fault::HeaderChanged);
            }
            let Some(next_tail) = self.tail.checked_add(len) else {
                return Err(Fault::BadLength);
            };
            if is_pad {
                self.tail = next_tail;
                continue;
            }
            // Without an expectation (after an overrun) the first real
            // record sets it: whatever its sequence, it is neither a
            // regression nor a gap.
            if self
                .expected_seq
                .is_some_and(|expected| header.seq < expected)
            {
                return self.violation(Fault::SeqRegressed);
            }
            let Some(next_expected) = header.seq.checked_add(1) else {
                return Err(Fault::SeqOverflow);
            };
            let loss = match self.expected_seq {
                // Records dropped between the jump and this one.
                None => Some(OVERRUN),
                Some(expected) if header.seq > expected => Some(Loss {
                    cause: LossCause::SequenceGap,
                    lost: header.seq.saturating_sub(expected),
                }),
                Some(_) => None,
            };
            if let Some(loss) = loss {
                // The loss is delivered first; the record stays in scratch.
                self.stash = Some(Stash {
                    header,
                    next_tail,
                    next_expected,
                });
                return Ok(Step::Loss(loss));
            }
            self.tail = next_tail;
            self.expected_seq = Some(next_expected);
            return Ok(Step::Record(header));
        }
        Ok(Step::Empty)
    }

    fn check_header(
        &self,
        header: &RecordHeader,
        offset: u64,
        avail: u64,
        suffix: u64,
    ) -> Result<(), Fault> {
        let len = u64::from(header.len);
        if len < HEADER_BYTES || len & ALIGN_MASK != 0 || len > avail || len > suffix {
            return Err(Fault::BadLength);
        }
        if header.kind == KIND_PAD {
            // A PAD fills the suffix exactly, is never at offset 0 and, like
            // any record, is at most the maximum length.
            if offset == 0
                || len != suffix
                || len > self.max_any
                || header.seq != 0
                || header.flags != 0
            {
                return Err(Fault::BadPad);
            }
            return Ok(());
        }
        let Some(max) = self.limits.max_len(header.kind) else {
            return Err(Fault::UnknownKind);
        };
        if len > u64::from(max) || len > self.max_any {
            return Err(Fault::BadLength);
        }
        if self.mode == Mode::Inbound && header.flags != 0 {
            return Err(Fault::BadFlags);
        }
        Ok(())
    }

    /// On a feed ring an observation that breaks the protocol (a head that
    /// went backwards or is misaligned, an inconsistent record, a sequence
    /// that went backwards) can be the producer lapping the consumer between
    /// the head load and the read. One fresh head load decides: if it is a
    /// valid head (aligned, not behind the last accepted one) more than one
    /// capacity past the tail, the consumer was lapped and jumps there.
    /// Anything else, and everything on an inbound ring, is the original
    /// fault; an invalid fresh head is never a jump target and never a
    /// second fault.
    fn violation(&mut self, fault: Fault) -> Result<Step, Fault> {
        if self.mode == Mode::Feed {
            let head = self.cells.head.load_seq_cst();
            let valid = head >= self.prev_head && head & ALIGN_MASK == 0;
            let lapped = match head.checked_sub(self.tail) {
                Some(avail) => avail > self.geometry.capacity,
                None => false,
            };
            if valid && lapped {
                return Ok(self.resync(head));
            }
        }
        Err(fault)
    }

    /// Overrun (design 15.3 as amended by 17.4): jump to `head`, which the
    /// caller validated (aligned, not behind the last accepted head, more
    /// than one capacity past the tail), report one loss of unknown size and
    /// forget the expected sequence. The mirrored `next_seq` is not read: it
    /// is not stored together with the head, so no value of it is known to
    /// belong to this head. The next step sets the expectation and reports a
    /// second loss of unknown size: a record can be dropped after this loss
    /// was reported and before anything could count it.
    fn resync(&mut self, head: u64) -> Step {
        self.tail = head;
        self.prev_head = head;
        self.expected_seq = None;
        self.stash = None;
        Step::Loss(OVERRUN)
    }
}

#[cfg(all(test, not(loom)))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod tests {
    use {
        super::*,
        crate::access::{
            HeapLoad64, HeapStore64, HeapWordReader, HeapWordWriter, heap_cell64, heap_words,
        },
        proptest::prelude::*,
        std::{
            cell::{Cell, RefCell},
            collections::VecDeque,
            rc::Rc,
        },
    };

    const CAPACITY: u64 = 4096;
    const MAX_RECORD: u32 = 1024;

    struct Rig {
        producer: Producer<HeapWordWriter, HeapStore64>,
        consumer: Consumer<HeapWordReader, HeapLoad64, UniformLimit>,
        tail_store: HeapStore64,
        tail: PlainTail<HeapLoad64>,
        raw: HeapWordWriter,
        peek: HeapWordReader,
        head_store: HeapStore64,
        head_load: HeapLoad64,
        next_seq_store: HeapStore64,
        next_seq_load: HeapLoad64,
        dropped_load: HeapLoad64,
    }

    fn new_rig(mode: Mode) -> Rig {
        let (raw, peek) = heap_words(usize::try_from(CAPACITY / 8).unwrap());
        let (head_store, head_load) = heap_cell64(0);
        let (next_seq_store, next_seq_load) = heap_cell64(0);
        let (dropped_store, dropped_load) = heap_cell64(0);
        let (tail_store, tail_load) = heap_cell64(0);
        let producer = Producer::new(
            raw.clone(),
            ProducerCells {
                head: head_store.clone(),
                next_seq: next_seq_store.clone(),
                dropped: dropped_store,
            },
            CAPACITY,
            MAX_RECORD,
        )
        .unwrap();
        let consumer = Consumer::new(
            peek.clone(),
            ConsumerCells {
                head: head_load.clone(),
                next_seq: next_seq_load.clone(),
            },
            UniformLimit(MAX_RECORD),
            mode,
            CAPACITY,
        )
        .unwrap();
        Rig {
            producer,
            consumer,
            tail_store,
            tail: PlainTail(tail_load),
            raw,
            peek,
            head_store,
            head_load,
            next_seq_store,
            next_seq_load,
            dropped_load,
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Event {
        Record {
            seq: u64,
            kind: u16,
            payload: Vec<u8>,
        },
        Lost(u64),
    }

    fn next_event(rig: &mut Rig) -> Option<Event> {
        match rig.consumer.poll().unwrap() {
            Poll::Empty => None,
            Poll::Loss(loss) => {
                assert_eq!(loss.cause, LossCause::SequenceGap);
                Some(Event::Lost(loss.lost))
            }
            Poll::Record(view) => Some(Event::Record {
                seq: view.header().seq,
                kind: view.header().kind,
                payload: view.payload().to_vec(),
            }),
        }
    }

    fn drain(rig: &mut Rig) -> Vec<Event> {
        let mut events = Vec::new();
        while let Some(event) = next_event(rig) {
            events.push(event);
        }
        rig.tail_store.store_seq_cst(rig.consumer.tail());
        events
    }

    fn payload(seq: u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (seq as u8).wrapping_add(i as u8))
            .collect()
    }

    fn data_is_zero(rig: &Rig) -> bool {
        (0..rig.peek.word_len()).all(|i| rig.peek.load_word(i) == Some(0))
    }

    #[test]
    fn header_words_round_trip() {
        let header = RecordHeader {
            len: 0x0102_0310,
            kind: 0x0405,
            flags: 0x0607,
            seq: 0x1122_3344_5566_7788,
        };
        let words = header.to_words();
        assert_eq!(words[0], 0x0607_0405_0102_0310);
        assert_eq!(words[1], 0x1122_3344_5566_7788);
        assert_eq!(RecordHeader::from_words(words), header);
        let bytes = bytemuck::cast_slice::<u64, u8>(&words);
        assert_eq!(&bytes[0..4], &header.len.to_le_bytes());
        assert_eq!(&bytes[4..6], &header.kind.to_le_bytes());
        assert_eq!(&bytes[6..8], &header.flags.to_le_bytes());
        assert_eq!(&bytes[8..16], &header.seq.to_le_bytes());
    }

    #[test]
    fn config_is_validated() {
        let cells = || {
            let (head, _) = heap_cell64(0);
            let (next_seq, _) = heap_cell64(0);
            let (dropped, _) = heap_cell64(0);
            ProducerCells {
                head,
                next_seq,
                dropped,
            }
        };
        let words = |n: usize| heap_words(n).0;
        assert_eq!(
            Producer::new(words(256), cells(), 2048, 512).err(),
            Some(ConfigError::Capacity)
        );
        assert_eq!(
            Producer::new(words(750), cells(), 6000, 512).err(),
            Some(ConfigError::Capacity)
        );
        assert_eq!(
            Producer::new(words(512), cells(), 4096, 1040).err(),
            Some(ConfigError::MaxRecord)
        );
        assert_eq!(
            Producer::new(words(512), cells(), 4096, 24).err(),
            Some(ConfigError::MaxRecord)
        );
        assert_eq!(
            Producer::new(words(512), cells(), 4096, 0).err(),
            Some(ConfigError::MaxRecord)
        );
        assert_eq!(
            Producer::new(words(511), cells(), 4096, 1024).err(),
            Some(ConfigError::Backing)
        );
        assert!(Producer::new(words(512), cells(), 4096, 1024).is_ok());
    }

    #[test]
    fn publish_and_poll_round_trip_with_zero_padding() {
        let mut rig = new_rig(Mode::Feed);
        let body = payload(0, 13);
        assert_eq!(rig.producer.publish(&rig.tail, 3, 9, &body), Ok(0));
        assert_eq!(rig.head_load.load_seq_cst(), 32);
        assert_eq!(rig.next_seq_load.load_seq_cst(), 1);
        match rig.consumer.poll().unwrap() {
            Poll::Record(view) => {
                assert_eq!(
                    view.header(),
                    RecordHeader {
                        len: 32,
                        kind: 3,
                        flags: 9,
                        seq: 0
                    }
                );
                assert_eq!(view.payload().len(), 16);
                assert_eq!(&view.payload()[..13], &body[..]);
                assert_eq!(&view.payload()[13..], &[0, 0, 0]);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(rig.consumer.tail(), 32);
        assert!(matches!(rig.consumer.poll().unwrap(), Poll::Empty));
        assert!(rig.consumer.is_idle());
    }

    #[test]
    fn empty_payload_record() {
        let mut rig = new_rig(Mode::Feed);
        assert_eq!(rig.producer.publish(&rig.tail, 1, 0, &[]), Ok(0));
        assert_eq!(
            drain(&mut rig),
            vec![Event::Record {
                seq: 0,
                kind: 1,
                payload: vec![]
            }]
        );
    }

    #[test]
    fn reserve_touches_nothing_and_abandon_publishes_nothing() {
        let mut rig = new_rig(Mode::Feed);
        // A reservation by itself writes nothing.
        assert!(rig.producer.reserve(&rig.tail, 512).is_ok());
        assert!(data_is_zero(&rig));
        {
            let mut reservation = rig.producer.reserve(&rig.tail, 512).unwrap();
            assert_eq!(reservation.remaining(), 496);
            reservation.append(&[0xAB; 496]).unwrap();
            assert_eq!(reservation.remaining(), 0);
        }
        // The abandoned record's words were written, but nothing was
        // published and no counter moved.
        assert!(!data_is_zero(&rig));
        assert_eq!(rig.head_load.load_seq_cst(), 0);
        assert_eq!(rig.next_seq_load.load_seq_cst(), 0);
        assert_eq!(rig.dropped_load.load_seq_cst(), 0);
        assert_eq!(rig.producer.head(), 0);
        assert_eq!(rig.producer.next_seq(), 0);
        assert!(matches!(rig.consumer.poll().unwrap(), Poll::Empty));

        // A shorter record committed over the abandoned bytes publishes only
        // what it wrote: the 13 bytes, then written zeros to the record end.
        let mut reservation = rig.producer.reserve(&rig.tail, 64).unwrap();
        reservation.append(&payload(3, 13)).unwrap();
        assert_eq!(reservation.commit(2, 0), Ok(0));
        let mut expected = payload(3, 13);
        expected.resize(16, 0);
        // Zero bytes are published only when appended.
        let mut reservation = rig.producer.reserve(&rig.tail, 64).unwrap();
        reservation.append_zeros(48).unwrap();
        assert_eq!(reservation.commit(2, 0), Ok(1));
        // A reservation with nothing appended commits the header alone.
        let reservation = rig.producer.reserve(&rig.tail, 64).unwrap();
        assert_eq!(reservation.commit(2, 0), Ok(2));
        assert_eq!(rig.producer.head(), 32 + 64 + 16);
        assert_eq!(
            drain(&mut rig),
            vec![
                Event::Record {
                    seq: 0,
                    kind: 2,
                    payload: expected
                },
                Event::Record {
                    seq: 1,
                    kind: 2,
                    payload: vec![0; 48]
                },
                Event::Record {
                    seq: 2,
                    kind: 2,
                    payload: vec![]
                },
            ]
        );
    }

    /// Leaves the abandoned bytes `0xCC` in the first 1 KiB of the ring.
    fn dirty(rig: &mut Rig) {
        let mut reservation = rig.producer.reserve(&rig.tail, 1024).unwrap();
        reservation.append(&[0xCC; 1008]).unwrap();
    }

    #[test]
    fn fragmented_appends_publish_exactly_the_appended_bytes() {
        let body = payload(5, 203);
        let patterns: [&[usize]; 8] = [
            &[1],
            &[7],
            &[8],
            &[9],
            &[1, 7, 8, 9],
            &[9, 8, 7, 1],
            &[3, 5, 0, 16, 1],
            &[203],
        ];
        for pattern in patterns {
            let mut rig = new_rig(Mode::Feed);
            dirty(&mut rig);
            let mut reservation = rig.producer.reserve(&rig.tail, 256).unwrap();
            let (mut at, mut step) = (0, 0);
            while at < body.len() {
                let take = pattern[step % pattern.len()].min(body.len() - at);
                step += 1;
                reservation.append(&body[at..at + take]).unwrap();
                at += take;
                assert_eq!(reservation.written(), at);
            }
            assert_eq!(reservation.commit(1, 0), Ok(0), "{pattern:?}");
            assert_eq!(rig.producer.head(), 16 + 208);
            let mut expected = body.clone();
            expected.resize(208, 0);
            assert_eq!(
                drain(&mut rig),
                vec![Event::Record {
                    seq: 0,
                    kind: 1,
                    payload: expected
                }],
                "{pattern:?}"
            );
        }
    }

    #[test]
    fn appended_zeros_mix_with_bytes_at_every_alignment() {
        let mut rig = new_rig(Mode::Feed);
        dirty(&mut rig);
        let mut reservation = rig.producer.reserve(&rig.tail, 128).unwrap();
        let mut expected = Vec::new();
        for (bytes, zeros) in [(3, 9), (5, 0), (0, 1), (8, 7), (1, 16), (9, 2)] {
            let part = payload(expected.len() as u64, bytes);
            reservation.append(&part).unwrap();
            expected.extend_from_slice(&part);
            reservation.append_zeros(zeros).unwrap();
            expected.resize(expected.len() + zeros, 0);
            assert_eq!(reservation.written(), expected.len());
        }
        assert_eq!(expected.len(), 61);
        assert_eq!(reservation.commit(4, 2), Ok(0));
        expected.resize(64, 0);
        assert_eq!(
            drain(&mut rig),
            vec![Event::Record {
                seq: 0,
                kind: 4,
                payload: expected
            }]
        );
    }

    /// Every scalar width at every fill position of the private word, with
    /// values whose bytes all differ, followed by zeros and bytes: the
    /// published bytes are the little-endian values in place, including
    /// those that complete a word and carry into the next (and the `u64` at
    /// fill 0, which completes a word exactly and carries nothing).
    #[test]
    fn scalar_appends_at_every_fill_position() {
        let mut rig = new_rig(Mode::Feed);
        let mut seq = 0;
        for width in [1usize, 2, 4, 8] {
            for fill in 0..8usize {
                dirty(&mut rig);
                let value = 0x8877_6655_4433_2211u64;
                let lead = payload(fill as u64 + 0x30, fill);
                let mut reservation = rig.producer.reserve(&rig.tail, 64).unwrap();
                reservation.append(&lead).unwrap();
                let appended = match width {
                    1 => reservation.append_u8(value as u8),
                    2 => reservation.append_u16(value as u16),
                    4 => reservation.append_u32(value as u32),
                    _ => reservation.append_u64(value),
                };
                assert_eq!(appended, Ok(()), "width {width} fill {fill}");
                assert_eq!(reservation.written(), fill + width);
                // Two scalars back to back across the next boundary too.
                reservation.append_u16(0xA1B2).unwrap();
                reservation.append_zeros(3).unwrap();
                reservation.append(&[0xC3; 5]).unwrap();
                assert_eq!(reservation.commit(9, 0), Ok(seq));

                let mut expected = lead.clone();
                expected.extend_from_slice(&value.to_le_bytes()[..width]);
                expected.extend_from_slice(&0xA1B2u16.to_le_bytes());
                expected.extend_from_slice(&[0, 0, 0]);
                expected.extend_from_slice(&[0xC3; 5]);
                let record = (16 + expected.len()).next_multiple_of(16);
                expected.resize(record - 16, 0);
                assert_eq!(
                    drain(&mut rig),
                    vec![Event::Record {
                        seq,
                        kind: 9,
                        payload: expected
                    }],
                    "width {width} fill {fill}"
                );
                seq += 1;
            }
        }
    }

    /// A scalar that does not fit is refused with the cursor, its private
    /// word and the ring words untouched; the bytes already appended are
    /// still published intact.
    #[test]
    fn refused_scalar_keeps_the_cursor_and_its_private_word() {
        let mut rig = new_rig(Mode::Feed);
        let mut reservation = rig.producer.reserve(&rig.tail, 32).unwrap();
        reservation
            .append(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])
            .unwrap();
        assert_eq!(reservation.remaining(), 5);
        assert_eq!(
            reservation.append_u64(u64::MAX),
            Err(ProducerError::BadLength)
        );
        assert_eq!(
            reservation.append_u64(u64::MAX),
            Err(ProducerError::BadLength)
        );
        assert_eq!(reservation.written(), 11);
        reservation.append_u32(0x0F0E_0D0C).unwrap();
        assert_eq!(
            reservation.append_u16(0xFFFF),
            Err(ProducerError::BadLength)
        );
        reservation.append_u8(0x10).unwrap();
        assert_eq!(reservation.append_u8(0xFF), Err(ProducerError::BadLength));
        assert_eq!(reservation.remaining(), 0);
        assert_eq!(reservation.commit(1, 0), Ok(0));
        assert_eq!(
            drain(&mut rig),
            vec![Event::Record {
                seq: 0,
                kind: 1,
                payload: (1..=16).collect()
            }]
        );
    }

    #[test]
    fn rejected_append_keeps_the_cursor_and_the_record_stays_usable() {
        let mut rig = new_rig(Mode::Feed);
        let mut reservation = rig.producer.reserve(&rig.tail, 32).unwrap();
        assert_eq!(reservation.remaining(), 16);
        reservation.append(&[1, 2, 3]).unwrap();
        for _ in 0..2 {
            assert_eq!(reservation.append(&[9; 14]), Err(ProducerError::BadLength));
            assert_eq!(reservation.append_zeros(14), Err(ProducerError::BadLength));
            assert_eq!(reservation.written(), 3);
        }
        reservation.append(&[4; 13]).unwrap();
        assert_eq!(reservation.remaining(), 0);
        assert_eq!(reservation.append(&[]), Ok(()));
        assert_eq!(reservation.append_zeros(0), Ok(()));
        assert_eq!(reservation.append(&[5]), Err(ProducerError::BadLength));
        assert_eq!(reservation.commit(1, 0), Ok(0));
        let mut expected = vec![1, 2, 3];
        expected.extend_from_slice(&[4; 13]);
        assert_eq!(
            drain(&mut rig),
            vec![Event::Record {
                seq: 0,
                kind: 1,
                payload: expected
            }]
        );
        assert_eq!(rig.dropped_load.load_seq_cst(), 0);
        assert_eq!(rig.next_seq_load.load_seq_cst(), 1);
    }

    /// A ring with its epoch words, for feed consumers of a generation.
    struct EpochRing {
        producer: Producer<HeapWordWriter, HeapStore64>,
        epoch: crate::epoch::EpochCells<HeapStore64>,
        peek: HeapWordReader,
        head: HeapLoad64,
        next_seq: HeapLoad64,
        start_head: HeapLoad64,
        start_seq: HeapLoad64,
        generation: HeapLoad64,
    }

    type Feed = crate::epoch::FeedConsumer<HeapWordReader, HeapLoad64, UniformLimit>;

    fn epoch_ring() -> EpochRing {
        let (raw, peek) = heap_words(usize::try_from(CAPACITY / 8).unwrap());
        let (head_store, head) = heap_cell64(0);
        let (next_seq_store, next_seq) = heap_cell64(0);
        let (dropped_store, _dropped) = heap_cell64(0);
        let (start_head_store, start_head) = heap_cell64(0);
        let (start_seq_store, start_seq) = heap_cell64(0);
        let (generation_store, generation) = heap_cell64(0);
        EpochRing {
            producer: Producer::new(
                raw,
                ProducerCells {
                    head: head_store,
                    next_seq: next_seq_store,
                    dropped: dropped_store,
                },
                CAPACITY,
                MAX_RECORD,
            )
            .unwrap(),
            epoch: crate::epoch::EpochCells {
                start_head: start_head_store,
                start_seq: start_seq_store,
                generation: generation_store,
            },
            peek,
            head,
            next_seq,
            start_head,
            start_seq,
            generation,
        }
    }

    impl EpochRing {
        fn feed(&self, generation: u64) -> Feed {
            let ring = Consumer::new(
                self.peek.clone(),
                ConsumerCells {
                    head: self.head.clone(),
                    next_seq: self.next_seq.clone(),
                },
                UniformLimit(MAX_RECORD),
                Mode::Feed,
                CAPACITY,
            )
            .unwrap();
            let epoch = crate::epoch::EpochView {
                start_head: self.start_head.clone(),
                start_seq: self.start_seq.clone(),
                generation: self.generation.clone(),
            };
            crate::epoch::FeedConsumer::new(ring, epoch, generation).unwrap()
        }
    }

    /// The ring words of a kind-1 record of `len` bytes carrying `body`.
    fn record_words(len: u32, seq: u64, body: &[u8]) -> Vec<u64> {
        let mut words = RecordHeader {
            len,
            kind: 1,
            flags: 0,
            seq,
        }
        .to_words()
        .to_vec();
        let mut bytes = body.to_vec();
        bytes.resize(len as usize - 16, 0);
        words.extend(
            bytes
                .as_chunks::<8>()
                .0
                .iter()
                .map(|word| u64::from_le_bytes(*word)),
        );
        words
    }

    /// An old-generation reader is part-way through copying a record when
    /// the ring is cut over and the producer, no longer bound by that
    /// reader's tail, abandons a reservation over the same words and then
    /// commits a new record there. The old copy finishes with the new
    /// words (defined, but torn against what it started with); the old feed
    /// consumer learns from its post-copy epoch check that it is stale, and
    /// a consumer of the new generation reads the new records intact.
    #[test]
    fn old_reader_finishing_after_cutover_and_reuse_is_stale() {
        let mut ring = epoch_ring();
        let (_old_tail_store, old_tail) = heap_cell64(0);
        let old_tail = PlainTail(old_tail);
        ring.producer.cutover(&ring.epoch, 1).unwrap();
        let old_body = payload(0xA0, 1008);
        assert_eq!(ring.producer.publish(&old_tail, 1, 0, &old_body), Ok(0));
        let old_words = record_words(1024, 0, &old_body);

        // Stage 1: the generation-1 consumer is active and has the record
        // at words 0..128.
        let mut old = ring.feed(1);
        match old.poll().unwrap() {
            crate::epoch::FeedPoll::Record(view) => assert_eq!(view.payload(), &old_body[..]),
            other => panic!("unexpected {other:?}"),
        }

        // Stage 2: a copy of those words by the old reader is in flight; it
        // has taken the first half privately.
        let mut first = [0u64; 64];
        assert!(ring.peek.copy_out(0, &mut first));
        assert_eq!(first[..], old_words[..64]);

        // Stage 3: cutover. The producer forgets the old tail and laps over
        // the same storage: three records after it, an abandoned write over
        // it, then a record of its own exactly there.
        ring.producer.cutover(&ring.epoch, 2).unwrap();
        let (_new_tail_store, new_tail) = heap_cell64(0);
        let new_tail = PlainTail(new_tail);
        let mut bodies = Vec::new();
        for index in 0..4u64 {
            if index == 3 {
                assert_eq!(ring.producer.head() % CAPACITY, 0);
                let mut abandoned = ring.producer.reserve(&new_tail, 1024).unwrap();
                assert!(!abandoned.wraps());
                abandoned.append(&[0xEE; 700]).unwrap();
            }
            // 1008, 1005, 1002 and 999 bytes: every record is 1024 long.
            let body = payload(0x40 + index, 1008 - 3 * index as usize);
            assert_eq!(ring.producer.publish(&new_tail, 1, 0, &body), Ok(1 + index));
            bodies.push(body);
        }
        assert_eq!(ring.producer.head(), 5 * 1024);
        let reused = record_words(1024, 4, &bodies[3]);

        // Stage 4: the old copy finishes, over the republished storage.
        let mut rest = [0u64; 64];
        assert!(ring.peek.copy_out(64, &mut rest));
        assert_eq!(rest[..], reused[64..]);
        assert_ne!(rest[..], old_words[64..]);
        assert_ne!(reused[..64], old_words[..64]);

        // Stage 5: the old consumer's next copy is distrusted by the epoch
        // check after it, and stays stale.
        assert!(matches!(old.poll().unwrap(), crate::epoch::FeedPoll::Stale));
        assert!(matches!(old.poll().unwrap(), crate::epoch::FeedPoll::Stale));

        // Stage 6: the new generation reads its four records intact.
        let mut fresh = ring.feed(2);
        for (index, body) in bodies.iter().enumerate() {
            match fresh.poll().unwrap() {
                crate::epoch::FeedPoll::Record(view) => {
                    assert_eq!(view.header().seq, 1 + index as u64);
                    let mut expected = body.clone();
                    expected.resize(1008, 0);
                    assert_eq!(view.payload(), &expected[..]);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(matches!(
            fresh.poll().unwrap(),
            crate::epoch::FeedPoll::Empty
        ));
    }

    /// A bounded stress leg: an old reader keeps copying the whole data area
    /// while the producer abandons, appends at every alignment, commits and
    /// laps over it. The only coordination is the start barrier, so no
    /// conflicting ring-word access of the two threads is ordered by anything
    /// but its own atomicity; under Miri an ordinary access to a ring word,
    /// or a reference over them, would be reported as a data race.
    #[test]
    fn old_reader_overlapping_reuse_meets_only_atomic_word_stores() {
        let mut rig = new_rig(Mode::Feed);
        let reader = rig.peek.clone();
        let rounds: usize = if cfg!(miri) { 6 } else { 2000 };
        let start = std::sync::Barrier::new(2);
        let copies = std::thread::scope(|scope| {
            let old = scope.spawn(|| {
                start.wait();
                let mut copy = [0u64; 512];
                let mut copies = 0usize;
                for _ in 0..rounds {
                    assert!(reader.copy_out(0, &mut copy));
                    core::hint::black_box(&copy);
                    copies += 1;
                }
                copies
            });
            start.wait();
            for round in 0..rounds as u64 {
                {
                    let mut abandoned = rig.producer.reserve(&rig.tail, 1024).unwrap();
                    abandoned.append(&[round as u8; 101]).unwrap();
                    abandoned.append_u16(0xBEEF).unwrap();
                    abandoned.append_zeros(13).unwrap();
                }
                let body = payload(round, 1008 - (round % 9) as usize);
                assert_eq!(rig.producer.publish(&rig.tail, 1, 0, &body), Ok(round));
                // Released by the writer itself: no consumer, no ordering
                // between the threads beyond the barrier.
                rig.tail_store.store_relaxed(rig.producer.head());
            }
            old.join().unwrap()
        });
        assert_eq!(copies, rounds);
        assert!(rig.producer.head() > CAPACITY);
        assert_eq!(rig.producer.dropped(), 0);
    }

    #[test]
    fn commit_can_shrink_and_rejects_bad_arguments() {
        let mut rig = new_rig(Mode::Feed);
        let mut reservation = rig.producer.reserve(&rig.tail, 256).unwrap();
        reservation.append(&payload(7, 16)).unwrap();
        assert_eq!(reservation.commit(1, 0), Ok(0));
        assert_eq!(rig.producer.head(), 32);

        let reservation = rig.producer.reserve(&rig.tail, 256).unwrap();
        assert_eq!(reservation.commit(KIND_PAD, 0), Err(ProducerError::BadKind));
        // An append past the reservation is refused before the cursor moves.
        {
            let mut reservation = rig.producer.reserve(&rig.tail, 256).unwrap();
            reservation.append(&[1; 7]).unwrap();
            assert_eq!(reservation.append(&[2; 234]), Err(ProducerError::BadLength));
            assert_eq!(reservation.append_zeros(234), Err(ProducerError::BadLength));
            assert_eq!(
                reservation.append_zeros(usize::MAX),
                Err(ProducerError::BadLength)
            );
            assert_eq!(reservation.written(), 7);
            assert_eq!(reservation.remaining(), 233);
            // A scalar that fits is accepted; filled to fewer than eight
            // bytes remaining, a u64 is refused and the cursor stays put.
            assert_eq!(reservation.append_u64(1), Ok(()));
            reservation.append(&[3; 220]).unwrap();
            assert_eq!(reservation.written(), 235);
            assert_eq!(reservation.remaining(), 5);
            assert_eq!(reservation.append_u64(1), Err(ProducerError::BadLength));
            assert_eq!(reservation.written(), 235);
            assert_eq!(reservation.remaining(), 5);
        }
        assert_eq!(rig.producer.head(), 32);
        assert_eq!(rig.producer.next_seq(), 1);
        assert_eq!(rig.head_load.load_seq_cst(), 32);
        assert_eq!(rig.dropped_load.load_seq_cst(), 0);

        assert_eq!(
            rig.producer.reserve(&rig.tail, 1040).err(),
            Some(ProducerError::TooLarge)
        );
        // The requested length is checked before it is rounded up.
        for short in [0, 1, 8, 15] {
            assert_eq!(
                rig.producer.reserve(&rig.tail, short).err(),
                Some(ProducerError::BadLength)
            );
            assert_eq!(
                rig.producer.offer(&rig.tail, short).err(),
                Some(ProducerError::BadLength)
            );
            assert!(!rig.producer.has_room(&rig.tail, short));
        }
        assert!(rig.producer.reserve(&rig.tail, 17).is_ok());
        assert_eq!(
            rig.producer.publish(&rig.tail, 1, 0, &[0; 1009]),
            Err(ProducerError::TooLarge)
        );
        assert_eq!(rig.producer.dropped(), 0);

        // A separate reservation with deliberately fewer than eight bytes
        // left: the refused u64 leaves the committed prefix and position
        // exactly as they were.
        let mut reservation = rig.producer.reserve(&rig.tail, 32).unwrap();
        let prefix = payload(40, 11);
        reservation.append(&prefix).unwrap();
        assert_eq!(reservation.remaining(), 5);
        assert_eq!(
            reservation.append_u64(u64::MAX),
            Err(ProducerError::BadLength)
        );
        assert_eq!(reservation.written(), 11);
        assert_eq!(reservation.remaining(), 5);
        assert_eq!(reservation.commit(1, 0), Ok(1));
        assert_eq!(rig.producer.head(), 64);

        let mut expected = prefix;
        expected.resize(16, 0);
        assert_eq!(
            drain(&mut rig),
            vec![
                Event::Record {
                    seq: 0,
                    kind: 1,
                    payload: payload(7, 16)
                },
                Event::Record {
                    seq: 1,
                    kind: 1,
                    payload: expected
                }
            ]
        );
    }

    #[test]
    fn maximum_record_round_trips() {
        let mut rig = new_rig(Mode::Feed);
        let body = payload(1, 1008);
        assert_eq!(rig.producer.publish(&rig.tail, 1, 0, &body), Ok(0));
        assert_eq!(rig.producer.head(), 1024);
        assert_eq!(
            drain(&mut rig),
            vec![Event::Record {
                seq: 0,
                kind: 1,
                payload: body
            }]
        );
    }

    #[test]
    fn wrap_writes_an_explicit_pad() {
        let mut rig = new_rig(Mode::Feed);
        for seq in 0..3 {
            assert_eq!(
                rig.producer.publish(&rig.tail, 1, 0, &payload(seq, 1008)),
                Ok(seq)
            );
        }
        assert_eq!(rig.producer.publish(&rig.tail, 1, 0, &[1; 496]), Ok(3));
        assert_eq!(rig.producer.head(), 3584);
        assert_eq!(drain(&mut rig).len(), 4);

        // 512 bytes remain before the end; a 1024-byte record wraps.
        let body = payload(4, 1008);
        let mut reservation = rig.producer.reserve(&rig.tail, 1024).unwrap();
        assert!(reservation.wraps());
        reservation.append(&body).unwrap();
        assert_eq!(reservation.commit(1, 0), Ok(4));
        assert_eq!(rig.producer.head(), 3584 + 512 + 1024);
        let pad = RecordHeader::from_words([
            rig.peek.load_word(448).unwrap(),
            rig.peek.load_word(449).unwrap(),
        ]);
        assert_eq!(
            pad,
            RecordHeader {
                len: 512,
                kind: KIND_PAD,
                flags: 0,
                seq: 0
            }
        );
        assert_eq!(
            drain(&mut rig),
            vec![Event::Record {
                seq: 4,
                kind: 1,
                payload: body
            }]
        );
        assert_eq!(rig.consumer.tail(), 5120);
        assert_eq!(rig.consumer.expected_seq(), Some(5));
    }

    #[test]
    fn wrapped_reservation_keeps_its_pad_when_the_record_shrinks() {
        let mut rig = new_rig(Mode::Feed);
        for seq in 0..3 {
            rig.producer
                .publish(&rig.tail, 1, 0, &payload(seq, 1008))
                .unwrap();
        }
        rig.producer.publish(&rig.tail, 1, 0, &[1; 496]).unwrap();
        drain(&mut rig);

        let mut reservation = rig.producer.reserve(&rig.tail, 1024).unwrap();
        assert!(reservation.wraps());
        // The committed record would have fitted the 512-byte suffix. Its
        // 16 payload bytes are written zeros.
        reservation.append_zeros(16).unwrap();
        assert_eq!(reservation.commit(6, 0), Ok(4));
        assert_eq!(rig.producer.head(), 3584 + 512 + 32);
        assert_eq!(
            drain(&mut rig),
            vec![Event::Record {
                seq: 4,
                kind: 6,
                payload: vec![0; 16]
            }]
        );
        assert_eq!(rig.consumer.tail(), 4128);
    }

    #[test]
    fn record_ending_exactly_at_the_buffer_end_needs_no_pad() {
        let mut rig = new_rig(Mode::Feed);
        for seq in 0..4 {
            rig.producer
                .publish(&rig.tail, 1, 0, &payload(seq, 1008))
                .unwrap();
        }
        assert_eq!(rig.producer.head(), CAPACITY);
        assert_eq!(drain(&mut rig).len(), 4);
        let mut reservation = rig.producer.reserve(&rig.tail, 64).unwrap();
        assert!(!reservation.wraps());
        reservation.append_zeros(48).unwrap();
        assert_eq!(reservation.commit(1, 0), Ok(4));
        assert_eq!(drain(&mut rig).len(), 1);
    }

    #[test]
    fn full_ring_drops_and_reports_a_trailing_loss_once() {
        let mut rig = new_rig(Mode::Feed);
        for seq in 0..4 {
            assert_eq!(
                rig.producer.publish(&rig.tail, 1, 0, &payload(seq, 1008)),
                Ok(seq)
            );
        }
        // Occupancy equals capacity: nothing fits, not even a header.
        assert!(!rig.producer.has_room(&rig.tail, 16));
        // A standalone reservation on a full ring counts and mirrors nothing.
        for _ in 0..3 {
            assert_eq!(
                rig.producer.reserve(&rig.tail, 16).err(),
                Some(ProducerError::NoRoom)
            );
        }
        assert_eq!(rig.producer.dropped(), 0);
        assert_eq!(rig.producer.next_seq(), 4);
        assert_eq!(rig.dropped_load.load_seq_cst(), 0);
        assert_eq!(rig.next_seq_load.load_seq_cst(), 4);

        // An offered record is dropped and counted exactly once.
        assert_eq!(
            rig.producer.offer(&rig.tail, 16).err(),
            Some(ProducerError::Full)
        );
        assert_eq!(rig.producer.dropped(), 1);
        assert_eq!(rig.producer.next_seq(), 5);
        assert_eq!(rig.dropped_load.load_seq_cst(), 1);
        assert_eq!(rig.next_seq_load.load_seq_cst(), 5);
        assert_eq!(
            rig.producer.publish(&rig.tail, 1, 0, &[]),
            Err(ProducerError::Full)
        );
        assert_eq!(rig.producer.dropped(), 2);
        assert_eq!(rig.producer.next_seq(), 6);
        assert_eq!(rig.dropped_load.load_seq_cst(), 2);
        assert_eq!(rig.next_seq_load.load_seq_cst(), 6);
        assert_eq!(rig.head_load.load_seq_cst(), CAPACITY);

        let events = drain(&mut rig);
        assert_eq!(events.len(), 5);
        assert_eq!(events[4], Event::Lost(2));
        assert_eq!(drain(&mut rig), vec![]);

        assert_eq!(rig.producer.publish(&rig.tail, 1, 0, &[]), Ok(6));
        assert_eq!(
            drain(&mut rig),
            vec![Event::Record {
                seq: 6,
                kind: 1,
                payload: vec![]
            }]
        );
    }

    #[test]
    fn trailing_loss_keeps_the_consumer_from_parking() {
        let mut rig = new_rig(Mode::Feed);
        for seq in 0..4 {
            rig.producer
                .publish(&rig.tail, 1, 0, &payload(seq, 1008))
                .unwrap();
        }
        for seq in 0..4 {
            assert!(matches!(
                next_event(&mut rig),
                Some(Event::Record { seq: s, .. }) if s == seq
            ));
        }
        assert!(rig.consumer.is_idle());
        // The tail is not mirrored yet, so this offer is dropped: head stays
        // equal to the consumer's tail and only `next_seq` moves.
        assert_eq!(
            rig.producer.publish(&rig.tail, 1, 0, &[]),
            Err(ProducerError::Full)
        );
        assert_eq!(rig.head_load.load_seq_cst(), rig.consumer.tail());
        assert!(!rig.consumer.is_idle());
        assert_eq!(next_event(&mut rig), Some(Event::Lost(1)));
        assert!(rig.consumer.is_idle());

        // A `next_seq` mirror that lags the expectation is not work.
        rig.next_seq_store.store_seq_cst(2);
        assert!(rig.consumer.is_idle());
        // Any other head is.
        rig.head_store.store_seq_cst(CAPACITY + 16);
        assert!(!rig.consumer.is_idle());
    }

    #[test]
    fn full_ring_publish_counts_one_drop() {
        let mut rig = new_rig(Mode::Feed);
        for seq in 0..4 {
            rig.producer
                .publish(&rig.tail, 1, 0, &payload(seq, 1008))
                .unwrap();
        }
        assert_eq!(
            rig.producer.publish(&rig.tail, 1, 0, &[]),
            Err(ProducerError::Full)
        );
        assert_eq!(rig.producer.dropped(), 1);
        assert_eq!(rig.producer.next_seq(), 5);
        assert_eq!(rig.dropped_load.load_seq_cst(), 1);
        assert_eq!(rig.next_seq_load.load_seq_cst(), 5);
        assert_eq!(rig.head_load.load_seq_cst(), CAPACITY);

        let events = drain(&mut rig);
        assert_eq!(events.len(), 5);
        assert_eq!(events[4], Event::Lost(1));
        assert_eq!(drain(&mut rig), vec![]);

        assert_eq!(rig.producer.publish(&rig.tail, 1, 0, &[]), Ok(5));
        assert_eq!(
            drain(&mut rig),
            vec![Event::Record {
                seq: 5,
                kind: 1,
                payload: vec![]
            }]
        );
    }

    #[test]
    fn sequence_gap_is_reported_before_the_next_record() {
        let mut rig = new_rig(Mode::Feed);
        for seq in 0..4 {
            rig.producer
                .publish(&rig.tail, 1, 0, &payload(seq, 1008))
                .unwrap();
        }
        for _ in 0..2 {
            assert_eq!(
                rig.producer.publish(&rig.tail, 1, 0, &[]),
                Err(ProducerError::Full)
            );
        }
        // Consume the four records without ever observing the ring empty.
        for seq in 0..4 {
            assert!(matches!(
                next_event(&mut rig),
                Some(Event::Record { seq: s, .. }) if s == seq
            ));
        }
        rig.tail_store.store_seq_cst(rig.consumer.tail());
        assert_eq!(rig.producer.publish(&rig.tail, 2, 0, &[5; 16]), Ok(6));

        assert_eq!(next_event(&mut rig), Some(Event::Lost(2)));
        // The loss does not consume the record or move the tail.
        assert_eq!(rig.consumer.tail(), 4096);
        assert!(!rig.consumer.is_idle());
        assert_eq!(
            next_event(&mut rig),
            Some(Event::Record {
                seq: 6,
                kind: 2,
                payload: vec![5; 16]
            })
        );
        assert_eq!(next_event(&mut rig), None);
        assert_eq!(rig.consumer.expected_seq(), Some(7));
    }

    // ---- A data area that refuses a store ----

    type RefusingWords = crate::access::RefusingWords;
    type RefusingReservation<'a> = Reservation<'a, RefusingWords, HeapStore64>;

    /// One record as the consumer copied it: `len`, `kind`, `flags` and
    /// `seq` of its header, and its whole payload.
    type Taken = (u32, u16, u16, u64, Vec<u8>);

    /// Kind of the records the refusal tests commit.
    const REFUSAL_KIND: u16 = 7;

    /// A feed ring over a data area that can refuse a store. It has been in
    /// use: its words are dirty, and the head, the sequence and the drop
    /// count are not zero.
    struct RefusalRig {
        producer: Producer<RefusingWords, HeapStore64>,
        consumer: Consumer<HeapWordReader, HeapLoad64, UniformLimit>,
        words: RefusingWords,
        tail: PlainTail<HeapLoad64>,
        tail_store: HeapStore64,
        /// The mirrored head, `next_seq` and `dropped`.
        mirrors: [HeapLoad64; 3],
    }

    impl RefusalRig {
        /// Four records fill the ring, a fifth is dropped, and the consumer
        /// takes and releases everything: head 4096, sequence 5, one drop.
        /// With `near_end`, four more records leave the head 48 bytes
        /// before the end of the data area, so that a longer reservation
        /// wraps behind a `PAD` with a suffix to zero.
        fn in_use(near_end: bool) -> Self {
            let (raw, peek) = heap_words(usize::try_from(CAPACITY / 8).unwrap());
            let words = RefusingWords::new(raw);
            let (head_store, head_load) = heap_cell64(0);
            let (next_seq_store, next_seq_load) = heap_cell64(0);
            let (dropped_store, dropped_load) = heap_cell64(0);
            let (tail_store, tail_load) = heap_cell64(0);
            let producer = Producer::new(
                words.clone(),
                ProducerCells {
                    head: head_store,
                    next_seq: next_seq_store,
                    dropped: dropped_store,
                },
                CAPACITY,
                MAX_RECORD,
            )
            .unwrap();
            let consumer = Consumer::new(
                peek,
                ConsumerCells {
                    head: head_load.clone(),
                    next_seq: next_seq_load.clone(),
                },
                UniformLimit(MAX_RECORD),
                Mode::Feed,
                CAPACITY,
            )
            .unwrap();
            let mut rig = Self {
                producer,
                consumer,
                words,
                tail: PlainTail(tail_load),
                tail_store,
                mirrors: [head_load, next_seq_load, dropped_load],
            };
            for seq in 0..4 {
                rig.publish(&payload(seq, 1008));
            }
            assert_eq!(
                rig.producer.publish(&rig.tail, 1, 0, &[0; 1008]),
                Err(ProducerError::Full)
            );
            assert_eq!(rig.take().len(), 4);
            let mut expected = [4096, 5, 1, 4096, 5, 1];
            if near_end {
                for seq in 5..8 {
                    rig.publish(&payload(seq, 1008));
                }
                rig.publish(&payload(8, 960));
                assert_eq!(rig.take().len(), 4);
                expected = [8144, 9, 1, 8144, 9, 1];
            }
            assert_eq!(rig.accounting(), expected);
            rig
        }

        fn publish(&mut self, bytes: &[u8]) {
            self.producer.publish(&self.tail, 1, 0, bytes).unwrap();
        }

        /// The private head, `next_seq` and `dropped`, then their mirrors.
        fn accounting(&self) -> [u64; 6] {
            let [head, next_seq, dropped] = &self.mirrors;
            [
                self.producer.head(),
                self.producer.next_seq(),
                self.producer.dropped(),
                head.load_seq_cst(),
                next_seq.load_seq_cst(),
                dropped.load_seq_cst(),
            ]
        }

        /// Every record the consumer can take now, released afterwards. The
        /// loss the drop in [`RefusalRig::in_use`] left is skipped.
        fn take(&mut self) -> Vec<Taken> {
            let mut taken = Vec::new();
            loop {
                match self.consumer.poll().unwrap() {
                    Poll::Empty => break,
                    Poll::Loss(_) => {}
                    Poll::Record(view) => {
                        let header = view.header();
                        taken.push((
                            header.len,
                            header.kind,
                            header.flags,
                            header.seq,
                            view.payload().to_vec(),
                        ));
                    }
                }
            }
            self.tail_store.store_seq_cst(self.consumer.tail());
            taken
        }
    }

    /// `before` after one more record, published over `bytes` of the ring.
    fn one_record_later(before: [u64; 6], bytes: u64) -> [u64; 6] {
        let [head, next_seq, dropped, ..] = before;
        [
            head + bytes,
            next_seq + 1,
            dropped,
            head + bytes,
            next_seq + 1,
            dropped,
        ]
    }

    /// The one record of `payload` with sequence `seq`, as the consumer
    /// copies it: zero bytes up to the record end.
    fn one_record(seq: u64, payload: &[u8]) -> Vec<Taken> {
        let len = round_up_16(HEADER_BYTES + payload.len() as u64).unwrap();
        let mut padded = payload.to_vec();
        padded.resize((len - HEADER_BYTES) as usize, 0);
        vec![(len as u32, REFUSAL_KIND, 0, seq, padded)]
    }

    /// One cursor operation: the bytes the reservation holds before it, the
    /// bytes it appends and the word stores it makes.
    struct CursorOp {
        name: &'static str,
        held: usize,
        run: fn(&mut RefusingReservation<'_>) -> Result<(), ProducerError>,
        appended: Vec<u8>,
        stores: u64,
    }

    /// What happens to the reservation after the refused operation.
    #[derive(Clone, Copy, Debug)]
    enum Then {
        Drop,
        Commit,
        Retry,
    }

    /// Every word store of `append`, `append_zeros` and `append_u64` is
    /// refused in turn, from an aligned and from an unaligned cursor, with
    /// and without words already stored: the first store, one in the middle
    /// and the last. The operation reports the backing's refusal and the
    /// cursor is unchanged, whatever the stores before the refused one put
    /// in the ring: the bytes the reservation held are still its private
    /// ones. Dropped, it changes nothing; committed, it publishes exactly
    /// those bytes; with the operation repeated, exactly those and the
    /// operation's. Nothing is claimed about the unpublished words.
    #[test]
    fn a_refused_store_leaves_the_cursor_and_the_accounting_unchanged() {
        const WORD: u64 = 0x1122_3344_5566_7788;
        type Run = fn(&mut RefusingReservation<'_>) -> Result<(), ProducerError>;
        let op = |name, held, run: Run, appended: Vec<u8>, stores| CursorOp {
            name,
            held,
            run,
            appended,
            stores,
        };
        let ops = [
            // Three whole words, then five private bytes.
            op(
                "append at 0",
                0,
                |r| r.append(&payload(0xA0, 29)),
                payload(0xA0, 29),
                3,
            ),
            op(
                "append after two stored words",
                16,
                |r| r.append(&payload(0xA0, 29)),
                payload(0xA0, 29),
                3,
            ),
            // The pending word, three whole words, one private byte.
            op(
                "append at 3",
                3,
                |r| r.append(&payload(0xA0, 30)),
                payload(0xA0, 30),
                4,
            ),
            op(
                "append_zeros at 8",
                8,
                |r| r.append_zeros(27),
                vec![0; 27],
                3,
            ),
            // The pending word with its three zero bytes, then three words.
            op(
                "append_zeros at 5",
                5,
                |r| r.append_zeros(28),
                vec![0; 28],
                4,
            ),
            op(
                "append_u64 at 8",
                8,
                |r| r.append_u64(WORD),
                WORD.to_le_bytes().to_vec(),
                1,
            ),
            // The word completes with five bytes; three carry over.
            op(
                "append_u64 at 3",
                3,
                |r| r.append_u64(WORD),
                WORD.to_le_bytes().to_vec(),
                1,
            ),
        ];

        for op in &ops {
            let held = payload(0x51, op.held);
            for refused in 0..op.stores {
                for then in [Then::Drop, Then::Commit, Then::Retry] {
                    let what = format!("{}, store {refused}, {then:?}", op.name);
                    let mut rig = RefusalRig::in_use(false);
                    let before = rig.accounting();
                    let mut reservation = rig.producer.offer(&rig.tail, 96).unwrap();
                    reservation.append(&held).unwrap();
                    let cursor = (reservation.written(), reservation.remaining());
                    rig.words.refuse_after(refused);
                    assert_eq!(
                        (op.run)(&mut reservation),
                        Err(ProducerError::Backing),
                        "{what}"
                    );
                    assert!(!rig.words.disarm(), "{what}");
                    assert_eq!(
                        (reservation.written(), reservation.remaining()),
                        cursor,
                        "{what}"
                    );

                    let published = match then {
                        Then::Drop => {
                            // The reservation is not used again on this
                            // path: it is abandoned here.
                            assert_eq!(rig.accounting(), before, "{what}");
                            assert_eq!(rig.take(), vec![], "{what}");
                            continue;
                        }
                        Then::Commit => held.clone(),
                        Then::Retry => {
                            assert_eq!((op.run)(&mut reservation), Ok(()), "{what}");
                            [&held[..], &op.appended[..]].concat()
                        }
                    };
                    assert_eq!(reservation.commit(REFUSAL_KIND, 0), Ok(before[1]), "{what}");
                    let expected = one_record(before[1], &published);
                    assert_eq!(
                        rig.accounting(),
                        one_record_later(before, u64::from(expected[0].0)),
                        "{what}"
                    );
                    assert_eq!(rig.take(), expected, "{what}");
                }
            }

            // There is no further store: one more allowed is never used.
            let mut rig = RefusalRig::in_use(false);
            let mut reservation = rig.producer.offer(&rig.tail, 96).unwrap();
            reservation.append(&held).unwrap();
            rig.words.refuse_after(op.stores);
            assert_eq!((op.run)(&mut reservation), Ok(()), "{}", op.name);
            assert!(rig.words.disarm(), "{}", op.name);
        }
    }

    /// One commit: where the head stands, what is reserved and appended,
    /// the `PAD` the reservation wraps behind and the word stores of the
    /// commit, in the order it makes them.
    struct CommitCase {
        name: &'static str,
        near_end: bool,
        need: u32,
        payload: usize,
        pad: u64,
        stores: u64,
    }

    /// Every word store of `commit` is refused in turn: the `PAD` header
    /// and the zeros of its suffix, the last incomplete word, the zero words
    /// up to the record end and both header words. The commit reports the
    /// backing's refusal and consumes the reservation; the head, the
    /// sequence, the drop count and their mirrors are what they were and the
    /// consumer finds the ring empty. A fresh reservation then publishes its
    /// own record, the only one the consumer gets. Nothing is claimed about
    /// the words the refused commit had stored.
    #[test]
    fn a_refused_commit_publishes_nothing_and_a_fresh_reservation_works() {
        let case = |name, near_end, need, payload, pad, stores| CommitCase {
            name,
            near_end,
            need,
            payload,
            pad,
            stores,
        };
        let cases = [
            // Nothing after the payload: the two header words.
            case("whole words to the record end", false, 32, 16, 0, 2),
            // One zero word, then the header.
            case("whole words and a zero word", false, 48, 24, 0, 3),
            // The three pending bytes, one zero word, then the header.
            case("an incomplete word and a zero word", false, 48, 19, 0, 4),
            // The PAD header, four suffix words, then as the case above.
            case("the same behind a PAD", true, 64, 19, 48, 10),
        ];

        for case in &cases {
            let refused_bytes = payload(0x71, case.payload);
            let intended = payload(0x91, case.payload);
            for refused in 0..=case.stores {
                let what = format!("{}, store {refused}", case.name);
                let mut rig = RefusalRig::in_use(case.near_end);
                let before = rig.accounting();
                let mut reservation = rig.producer.offer(&rig.tail, case.need).unwrap();
                assert_eq!(reservation.wraps(), case.pad != 0, "{what}");
                reservation.append(&refused_bytes).unwrap();
                rig.words.refuse_after(refused);
                let committed = reservation.commit(REFUSAL_KIND, 0);
                if refused == case.stores {
                    // There is no further store: the commit goes through.
                    assert_eq!(committed, Ok(before[1]), "{what}");
                    assert!(rig.words.disarm(), "{what}");
                    assert_eq!(rig.take(), one_record(before[1], &refused_bytes), "{what}");
                    continue;
                }
                assert_eq!(committed, Err(ProducerError::Backing), "{what}");
                assert!(!rig.words.disarm(), "{what}");
                assert_eq!(rig.accounting(), before, "{what}");
                assert_eq!(rig.take(), vec![], "{what}");

                let mut reservation = rig.producer.offer(&rig.tail, case.need).unwrap();
                assert_eq!(reservation.wraps(), case.pad != 0, "{what}");
                reservation.append(&intended).unwrap();
                assert_eq!(reservation.commit(REFUSAL_KIND, 0), Ok(before[1]), "{what}");
                let expected = one_record(before[1], &intended);
                assert_eq!(
                    rig.accounting(),
                    one_record_later(before, case.pad + u64::from(expected[0].0)),
                    "{what}"
                );
                assert_eq!(rig.take(), expected, "{what}");
            }
        }
    }

    #[test]
    fn lagging_next_seq_mirror_is_not_a_loss_or_a_fault() {
        let mut rig = new_rig(Mode::Inbound);
        rig.producer.publish(&rig.tail, 1, 0, &[]).unwrap();
        // The window between the head store and the `next_seq` store.
        rig.next_seq_store.store_seq_cst(0);
        assert_eq!(drain(&mut rig).len(), 1);
        assert_eq!(drain(&mut rig), vec![]);
        rig.next_seq_store.store_seq_cst(1);
        assert_eq!(drain(&mut rig), vec![]);
    }

    #[test]
    fn producer_treats_invalid_tails_as_no_progress() {
        let mut rig = new_rig(Mode::Feed);
        for seq in 0..4 {
            rig.producer
                .publish(&rig.tail, 1, 0, &payload(seq, 1008))
                .unwrap();
        }
        let full = |rig: &mut Rig| rig.producer.publish(&rig.tail, 1, 0, &[0; 1008]);

        rig.tail_store.store_seq_cst(CAPACITY + 16); // ahead of the head
        assert_eq!(full(&mut rig), Err(ProducerError::Full));
        rig.tail_store.store_seq_cst(u64::MAX);
        assert_eq!(full(&mut rig), Err(ProducerError::Full));
        rig.tail_store.store_seq_cst(1028); // misaligned
        assert_eq!(full(&mut rig), Err(ProducerError::Full));
        assert_eq!(rig.producer.invalid_tails(), 3);
        assert_eq!(rig.producer.dropped(), 3);

        rig.tail_store.store_seq_cst(1024);
        assert_eq!(full(&mut rig), Ok(7));
        assert_eq!(rig.producer.head(), 5120);

        // A tail that goes backwards is counted and is no progress: the
        // cached value stays. This producer never cut over, so the zero is a
        // real tail behind the 1024 it accepted.
        rig.tail_store.store_seq_cst(0);
        assert_eq!(full(&mut rig), Err(ProducerError::Full));
        assert_eq!(rig.producer.invalid_tails(), 4);
        rig.tail_store.store_seq_cst(2048);
        assert_eq!(full(&mut rig), Ok(9));
    }

    /// After a cutover at a non-zero head the new consumer's slot is zero
    /// until it mirrors a tail. That zero is not counted; any other value
    /// behind the start is, and so is a zero once the slot has shown a valid
    /// tail, the start itself included. Invalid values in between do not
    /// stand for a first tail.
    #[test]
    fn a_new_sessions_untouched_zero_tail_is_not_a_backward_tail() {
        let mut ring = epoch_ring();
        // Each session has its own tail slot, zero when it is created.
        let (first_store, first) = heap_cell64(0);
        let (second_store, second) = heap_cell64(0);
        let (first, second) = (PlainTail(first), PlainTail(second));
        ring.producer.cutover(&ring.epoch, 1).unwrap();
        for _ in 0..2 {
            ring.producer.publish(&first, 1, 0, &[0; 1008]).unwrap();
        }
        first_store.store_seq_cst(2048);

        // The second session starts at 2048 on a slot that reads zero.
        ring.producer.cutover(&ring.epoch, 2).unwrap();
        for _ in 0..4 {
            ring.producer.publish(&second, 1, 0, &[0; 1008]).unwrap();
        }
        let head = ring.producer.head();
        assert_eq!(head, 2048 + CAPACITY);
        let check = |ring: &mut EpochRing, tail: u64, room: bool, invalid: u64| {
            second_store.store_seq_cst(tail);
            assert_eq!(ring.producer.has_room(&second, 1024), room, "tail {tail}");
            assert_eq!(ring.producer.invalid_tails(), invalid, "tail {tail}");
        };
        check(&mut ring, 0, false, 0);
        check(&mut ring, 0, false, 0);
        // Misaligned and ahead: counted, and the zero is still untouched.
        check(&mut ring, 2056, false, 1);
        check(&mut ring, head + 16, false, 2);
        check(&mut ring, 0, false, 2);
        // Not zero and behind the start: no new consumer mirrors that.
        check(&mut ring, 1024, false, 3);
        check(&mut ring, 0, false, 3);
        // The start itself is the consumer's first valid tail: no progress,
        // nothing counted, and from now on a zero went backwards.
        check(&mut ring, 2048, false, 3);
        check(&mut ring, 0, false, 4);
        check(&mut ring, 0, false, 5);
        // Forward, the same again, backwards, and recovery.
        check(&mut ring, 3072, true, 5);
        ring.producer.publish(&second, 1, 0, &[0; 1008]).unwrap();
        check(&mut ring, 3072, false, 5);
        check(&mut ring, 2048, false, 6);
        check(&mut ring, 4096, true, 6);
        assert_eq!(ring.producer.dropped(), 0);
    }

    /// A cutover at head zero has nothing to wait for: zero is the start,
    /// and a zero after a real tail went backwards.
    #[test]
    fn a_cutover_at_head_zero_does_not_wait_for_an_initial_tail() {
        let mut ring = epoch_ring();
        let (tail_store, tail) = heap_cell64(0);
        let tail = PlainTail(tail);
        ring.producer.cutover(&ring.epoch, 1).unwrap();
        for _ in 0..4 {
            ring.producer.publish(&tail, 1, 0, &[0; 1008]).unwrap();
        }
        assert!(!ring.producer.has_room(&tail, 1024));
        assert_eq!(ring.producer.invalid_tails(), 0);
        tail_store.store_seq_cst(1024);
        assert!(ring.producer.has_room(&tail, 1024));
        ring.producer.publish(&tail, 1, 0, &[0; 1008]).unwrap();
        tail_store.store_seq_cst(0);
        assert!(!ring.producer.has_room(&tail, 1024));
        assert_eq!(ring.producer.invalid_tails(), 1);
    }

    #[test]
    fn invalid_tails_saturates() {
        let mut rig = new_rig(Mode::Feed);
        for seq in 0..4 {
            rig.producer
                .publish(&rig.tail, 1, 0, &payload(seq, 1008))
                .unwrap();
        }
        rig.tail_store.store_seq_cst(1024);
        assert!(rig.producer.has_room(&rig.tail, 1024));
        rig.producer.publish(&rig.tail, 1, 0, &[0; 1008]).unwrap();
        rig.producer.invalid_tails = u64::MAX - 1;
        // Backwards, then misaligned, then backwards again.
        for tail in [0, 1028, 16] {
            rig.tail_store.store_seq_cst(tail);
            assert!(!rig.producer.has_room(&rig.tail, 1024));
            assert_eq!(rig.producer.invalid_tails(), u64::MAX);
        }
        assert_eq!(rig.producer.dropped(), 0);
    }

    fn inbound_with_record(len: u32, kind: u16, flags: u16, seq: u64) -> Rig {
        let rig = new_rig(Mode::Inbound);
        let words = RecordHeader {
            len,
            kind,
            flags,
            seq,
        }
        .to_words();
        assert!(rig.raw.copy_in(0, &words));
        rig
    }

    #[test]
    fn inbound_head_violations_are_faults() {
        let mut rig = inbound_with_record(32, 1, 0, 0);
        rig.head_store.store_seq_cst(8);
        assert_eq!(rig.consumer.poll().err(), Some(Fault::BadHead));
        rig.head_store.store_seq_cst(CAPACITY + 16);
        assert_eq!(rig.consumer.poll().err(), Some(Fault::Overrun));
        rig.head_store.store_seq_cst(u64::MAX - 15);
        assert_eq!(rig.consumer.poll().err(), Some(Fault::Overrun));

        rig.head_store.store_seq_cst(32);
        assert!(matches!(rig.consumer.poll().unwrap(), Poll::Record(_)));
        rig.head_store.store_seq_cst(16); // behind the previous head
        assert_eq!(rig.consumer.poll().err(), Some(Fault::BadHead));
    }

    #[test]
    fn inbound_length_violations_are_faults() {
        for (len, head) in [
            (0u32, 32u64),
            (8, 32),
            (24, 32),
            (48, 32),     // beyond the committed span
            (1040, 2048), // above the per-kind maximum
            (8192, 4096), // beyond the buffer
        ] {
            let mut rig = inbound_with_record(len, 1, 0, 0);
            rig.head_store.store_seq_cst(head);
            assert_eq!(
                rig.consumer.poll().err(),
                Some(Fault::BadLength),
                "len {len}"
            );
        }
    }

    struct OneKind;

    impl KindLimits for OneKind {
        fn max_len(&self, kind: u16) -> Option<u32> {
            (kind == 1).then_some(256)
        }

        fn max_any(&self) -> u32 {
            256
        }
    }

    #[test]
    fn inbound_kind_flags_and_sequence_violations_are_faults() {
        let (raw, peek) = heap_words(512);
        let (head_store, head_load) = heap_cell64(0);
        let (_next_seq_store, next_seq_load) = heap_cell64(0);
        let mut consumer = Consumer::new(
            peek,
            ConsumerCells {
                head: head_load,
                next_seq: next_seq_load,
            },
            OneKind,
            Mode::Inbound,
            CAPACITY,
        )
        .unwrap();
        let put = |at: usize, len: u32, kind: u16, flags: u16, seq: u64| {
            assert!(
                raw.copy_in(
                    at,
                    &RecordHeader {
                        len,
                        kind,
                        flags,
                        seq
                    }
                    .to_words()
                )
            );
        };

        put(0, 32, 2, 0, 0);
        head_store.store_seq_cst(32);
        assert_eq!(consumer.poll().err(), Some(Fault::UnknownKind));
        put(0, 272, 1, 0, 0);
        head_store.store_seq_cst(272);
        assert_eq!(consumer.poll().err(), Some(Fault::BadLength));
        put(0, 32, 1, 1, 0);
        assert_eq!(consumer.poll().err(), Some(Fault::BadFlags));

        // A forward gap is allowed and reported; a repeat is a fault.
        put(0, 32, 1, 0, 3);
        put(4, 32, 1, 0, 3);
        head_store.store_seq_cst(288);
        assert!(matches!(
            consumer.poll().unwrap(),
            Poll::Loss(Loss {
                cause: LossCause::SequenceGap,
                lost: 3
            })
        ));
        assert!(matches!(consumer.poll().unwrap(), Poll::Record(_)));
        assert_eq!(consumer.poll().err(), Some(Fault::SeqRegressed));

        put(4, 32, 1, 0, 2);
        assert_eq!(consumer.poll().err(), Some(Fault::SeqRegressed));
        put(4, 32, 1, 0, u64::MAX);
        assert_eq!(consumer.poll().err(), Some(Fault::SeqOverflow));
    }

    #[test]
    fn inbound_pad_must_fill_the_suffix_exactly() {
        // PAD at offset 0.
        let mut rig = inbound_with_record(32, KIND_PAD, 0, 0);
        rig.head_store.store_seq_cst(64);
        assert_eq!(rig.consumer.poll().err(), Some(Fault::BadPad));

        let at_3584 = |len: u32, flags: u16, seq: u64| {
            let mut rig = new_rig(Mode::Inbound);
            for s in 0..3 {
                rig.producer
                    .publish(&rig.tail, 1, 0, &payload(s, 1008))
                    .unwrap();
            }
            rig.producer.publish(&rig.tail, 1, 0, &[1; 496]).unwrap();
            assert_eq!(drain(&mut rig).len(), 4);
            assert!(
                rig.raw.copy_in(
                    448,
                    &RecordHeader {
                        len,
                        kind: KIND_PAD,
                        flags,
                        seq
                    }
                    .to_words()
                )
            );
            assert!(
                rig.raw.copy_in(
                    0,
                    &RecordHeader {
                        len: 16,
                        kind: 1,
                        flags: 0,
                        seq: 4
                    }
                    .to_words()
                )
            );
            rig.head_store.store_seq_cst(3584 + 512 + 16);
            rig
        };
        assert_eq!(
            at_3584(256, 0, 0).consumer.poll().err(),
            Some(Fault::BadPad)
        );
        assert_eq!(
            at_3584(512, 1, 0).consumer.poll().err(),
            Some(Fault::BadPad)
        );
        assert_eq!(
            at_3584(512, 0, 1).consumer.poll().err(),
            Some(Fault::BadPad)
        );
        let mut good = at_3584(512, 0, 0);
        assert!(matches!(good.consumer.poll().unwrap(), Poll::Record(_)));
        assert_eq!(good.consumer.tail(), 3584 + 512 + 16);
    }

    /// Reader that counts loads and can return a different value from the
    /// second load of one word on.
    struct ProbeReader {
        inner: HeapWordReader,
        loads: Cell<usize>,
        flip_index: Option<usize>,
        flip_hits: Cell<usize>,
    }

    impl WordRead for ProbeReader {
        fn word_len(&self) -> usize {
            self.inner.word_len()
        }

        fn load_word(&self, index: usize) -> Option<u64> {
            self.loads.set(self.loads.get() + 1);
            let word = self.inner.load_word(index)?;
            if self.flip_index == Some(index) {
                let hits = self.flip_hits.get();
                self.flip_hits.set(hits + 1);
                if hits > 0 {
                    return Some(word ^ (1 << 40));
                }
            }
            Some(word)
        }
    }

    type ProbeConsumer = Consumer<ProbeReader, HeapLoad64, UniformLimit>;

    fn probe(
        flip_index: Option<usize>,
        mode: Mode,
    ) -> (ProbeConsumer, HeapWordWriter, HeapStore64) {
        let (raw, peek) = heap_words(512);
        let (head_store, head_load) = heap_cell64(0);
        let (_next_seq_store, next_seq_load) = heap_cell64(0);
        let consumer = Consumer::new(
            ProbeReader {
                inner: peek,
                loads: Cell::new(0),
                flip_index,
                flip_hits: Cell::new(0),
            },
            ConsumerCells {
                head: head_load,
                next_seq: next_seq_load,
            },
            UniformLimit(MAX_RECORD),
            mode,
            CAPACITY,
        )
        .unwrap();
        (consumer, raw, head_store)
    }

    #[test]
    fn no_record_word_is_read_before_the_head_is_validated() {
        let (mut consumer, raw, head_store) = probe(None, Mode::Inbound);
        assert!(
            raw.copy_in(
                0,
                &RecordHeader {
                    len: 32,
                    kind: 1,
                    flags: 0,
                    seq: 0
                }
                .to_words()
            )
        );
        assert!(matches!(consumer.poll().unwrap(), Poll::Empty));
        head_store.store_seq_cst(24);
        assert_eq!(consumer.poll().err(), Some(Fault::BadHead));
        head_store.store_seq_cst(CAPACITY * 2);
        assert_eq!(consumer.poll().err(), Some(Fault::Overrun));
        assert_eq!(consumer.data.loads.get(), 0);

        // A bad length is rejected after the two header words, before any
        // payload word.
        head_store.store_seq_cst(16);
        assert_eq!(consumer.poll().err(), Some(Fault::BadLength));
        assert_eq!(consumer.data.loads.get(), 2);

        head_store.store_seq_cst(32);
        assert!(matches!(consumer.poll().unwrap(), Poll::Record(_)));
        // Two snapshot loads plus the four-word copy.
        assert_eq!(consumer.data.loads.get(), 2 + 2 + 4);
    }

    #[test]
    fn header_changed_during_the_copy_is_detected() {
        let header = RecordHeader {
            len: 32,
            kind: 1,
            flags: 0,
            seq: 0,
        }
        .to_words();
        let (mut consumer, raw, head_store) = probe(Some(0), Mode::Inbound);
        assert!(raw.copy_in(0, &header));
        head_store.store_seq_cst(32);
        assert_eq!(consumer.poll().err(), Some(Fault::HeaderChanged));
        assert_eq!(consumer.tail(), 0);

        // On a feed ring the same observation without an overrun is a fault
        // too; with an overrun it becomes a loss.
        let (mut consumer, raw, head_store) = probe(Some(0), Mode::Feed);
        assert!(raw.copy_in(0, &header));
        head_store.store_seq_cst(32);
        assert_eq!(consumer.poll().err(), Some(Fault::HeaderChanged));
    }

    fn put_header(raw: &HeapWordWriter, at: usize, len: u32, kind: u16, seq: u64) {
        assert!(
            raw.copy_in(
                at,
                &RecordHeader {
                    len,
                    kind,
                    flags: 0,
                    seq
                }
                .to_words()
            )
        );
    }

    #[test]
    fn pad_is_validated_copied_in_full_and_compared() {
        // A 512-byte PAD at offset 3584, then a 16-byte record at offset 0.
        let (mut consumer, raw, head_store) = probe(None, Mode::Inbound);
        consumer.start_at(3584, 0).unwrap();
        put_header(&raw, 448, 512, KIND_PAD, 0);
        put_header(&raw, 0, 16, 1, 0);
        head_store.store_seq_cst(3584 + 512 + 16);
        assert!(matches!(consumer.poll().unwrap(), Poll::Record(_)));
        assert_eq!(consumer.tail(), 3584 + 512 + 16);
        // PAD: two snapshot loads and all 64 words; record: two and two.
        assert_eq!(consumer.data.loads.get(), 2 + 64 + 2 + 2);

        // A PAD whose header changes between the snapshot and the copy is
        // rejected like any other record.
        let (mut consumer, raw, head_store) = probe(Some(448), Mode::Inbound);
        consumer.start_at(3584, 0).unwrap();
        put_header(&raw, 448, 512, KIND_PAD, 0);
        put_header(&raw, 0, 16, 1, 0);
        head_store.store_seq_cst(3584 + 512 + 16);
        assert_eq!(consumer.poll().err(), Some(Fault::HeaderChanged));
        assert_eq!(consumer.tail(), 3584);
    }

    #[test]
    fn pad_of_the_maximum_record_length_is_accepted() {
        let (mut consumer, raw, head_store) = probe(None, Mode::Inbound);
        consumer.start_at(3072, 0).unwrap();
        put_header(&raw, 384, MAX_RECORD, KIND_PAD, 0);
        put_header(&raw, 0, 16, 1, 0);
        head_store.store_seq_cst(3072 + 1024 + 16);
        assert!(matches!(consumer.poll().unwrap(), Poll::Record(_)));
        assert_eq!(consumer.tail(), 3072 + 1024 + 16);
        assert_eq!(consumer.data.loads.get(), 2 + 128 + 2 + 2);

        // One step longer than the maximum is not a valid PAD.
        let (mut consumer, raw, head_store) = probe(None, Mode::Inbound);
        consumer.start_at(3056, 0).unwrap();
        put_header(&raw, 382, MAX_RECORD + 16, KIND_PAD, 0);
        head_store.store_seq_cst(3056 + 1040 + 16);
        assert_eq!(consumer.poll().err(), Some(Fault::BadPad));
        assert_eq!(consumer.data.loads.get(), 2);
    }

    #[test]
    fn pad_zeroes_a_dirty_wrap_region() {
        let mut rig = new_rig(Mode::Feed);
        // First lap: the whole buffer holds non-zero payload.
        for _ in 0..4 {
            rig.producer
                .publish(&rig.tail, 1, 0, &[0xFF; 1008])
                .unwrap();
        }
        assert_eq!(drain(&mut rig).len(), 4);
        // Second lap up to offset 3584.
        for _ in 0..3 {
            rig.producer
                .publish(&rig.tail, 1, 0, &[0xEE; 1008])
                .unwrap();
        }
        rig.producer.publish(&rig.tail, 1, 0, &[0xEE; 496]).unwrap();
        assert_eq!(drain(&mut rig).len(), 4);
        assert_eq!(rig.producer.head(), CAPACITY + 3584);
        for index in 450..512 {
            assert_eq!(rig.peek.load_word(index), Some(u64::MAX));
        }

        // A cancelled wrapping reservation leaves the dirty suffix alone.
        assert!(rig.producer.reserve(&rig.tail, 1024).unwrap().wraps());
        assert_eq!(rig.peek.load_word(448), Some(u64::MAX));

        let mut reservation = rig.producer.offer(&rig.tail, 1024).unwrap();
        assert!(reservation.wraps());
        // The PAD is written only at commit.
        reservation.append_zeros(16).unwrap();
        assert_eq!(rig.peek.load_word(448), Some(u64::MAX));
        assert_eq!(reservation.commit(3, 0), Ok(8));
        let pad = RecordHeader::from_words([
            rig.peek.load_word(448).unwrap(),
            rig.peek.load_word(449).unwrap(),
        ]);
        assert_eq!(
            pad,
            RecordHeader {
                len: 512,
                kind: KIND_PAD,
                flags: 0,
                seq: 0
            }
        );
        for index in 450..512 {
            assert_eq!(rig.peek.load_word(index), Some(0), "word {index}");
        }
        assert_eq!(
            drain(&mut rig),
            vec![Event::Record {
                seq: 8,
                kind: 3,
                payload: vec![0; 16]
            }]
        );
        assert_eq!(rig.consumer.tail(), 2 * CAPACITY + 32);
    }

    /// What a consumer hands out, reduced to what the overrun tests compare.
    #[derive(Debug, PartialEq, Eq)]
    enum Observed {
        Overrun,
        Lost(u64),
        Record(u64),
    }

    /// One poll; `None` for an empty ring.
    fn one<R: WordRead, L: Load64>(
        consumer: &mut Consumer<R, L, UniformLimit>,
    ) -> Option<Observed> {
        match consumer.poll().unwrap() {
            Poll::Empty => None,
            Poll::Loss(loss) => Some(match loss.cause {
                LossCause::Overrun => {
                    assert_eq!(loss.lost, u64::MAX);
                    Observed::Overrun
                }
                LossCause::SequenceGap => Observed::Lost(loss.lost),
            }),
            Poll::Record(view) => Some(Observed::Record(view.header().seq)),
        }
    }

    /// Polls until the consumer has nothing more.
    fn observe<R: WordRead, L: Load64>(
        consumer: &mut Consumer<R, L, UniformLimit>,
    ) -> Vec<Observed> {
        core::iter::from_fn(|| one(consumer)).collect()
    }

    /// Design 17.4 on cells set by hand: one loss for the jump, and no
    /// expectation. The next poll reports the second loss and sets one: from
    /// the mirrored `next_seq` if the ring is empty, from the first real
    /// record, whatever its sequence, otherwise; never from a `PAD`. From
    /// then on gaps and trailing losses are derived as before.
    #[test]
    fn feed_overrun_reports_a_second_loss_with_its_new_expectation() {
        let mut rig = new_rig(Mode::Feed);
        rig.producer.publish(&rig.tail, 1, 0, &[]).unwrap();
        assert_eq!(drain(&mut rig).len(), 1);
        assert_eq!(rig.consumer.expected_seq(), Some(1));

        // Exactly one capacity ahead is a full ring, not an overrun: the
        // consumer reads what is at its tail (zero words here).
        rig.head_store.store_seq_cst(16 + CAPACITY);
        assert_eq!(rig.consumer.poll().err(), Some(Fault::BadLength));
        assert_eq!(rig.consumer.tail(), 16);

        // The producer moved on without honouring this consumer's tail, to
        // 512 bytes before the end of the buffer.
        let jump = CAPACITY + 3584;
        rig.head_store.store_seq_cst(jump);
        rig.next_seq_store.store_seq_cst(40);
        assert_eq!(one(&mut rig.consumer), Some(Observed::Overrun));
        assert_eq!(rig.consumer.tail(), jump);
        assert_eq!(rig.consumer.expected_seq(), None);
        assert!(!rig.consumer.is_idle(), "the second loss is owed");
        // Empty: the second loss, with the mirror as it is now.
        assert_eq!(observe(&mut rig.consumer), vec![Observed::Overrun]);
        assert_eq!(rig.consumer.expected_seq(), Some(40));
        assert!(rig.consumer.is_idle());
        // Drops without a record after them are counted again.
        rig.next_seq_store.store_seq_cst(43);
        assert!(!rig.consumer.is_idle());
        assert_eq!(observe(&mut rig.consumer), vec![Observed::Lost(3)]);

        // The producer laps again, to the same place of the buffer.
        let jump = jump + 2 * CAPACITY;
        rig.head_store.store_seq_cst(jump);
        assert_eq!(one(&mut rig.consumer), Some(Observed::Overrun));
        // A `PAD` moves the tail and sets no expectation; the record behind
        // it does. The mirror said 43 at the jump and the producer dropped
        // records since: an unknown number, and no gap.
        put_header(&rig.raw, 448, 512, KIND_PAD, 0);
        put_header(&rig.raw, 0, 32, 1, 57);
        rig.next_seq_store.store_seq_cst(58);
        rig.head_store.store_seq_cst(jump + 512 + 32);
        assert!(!rig.consumer.is_idle());
        assert_eq!(one(&mut rig.consumer), Some(Observed::Overrun));
        assert_eq!(rig.consumer.tail(), jump + 512);
        assert_eq!(rig.consumer.expected_seq(), None);
        assert!(!rig.consumer.is_idle(), "the record is stashed");
        assert_eq!(observe(&mut rig.consumer), vec![Observed::Record(57)]);
        assert_eq!(rig.consumer.expected_seq(), Some(58));
        assert!(rig.consumer.is_idle());

        // Ordinary gaps again: before a record, and trailing.
        put_header(&rig.raw, 4, 16, 1, 61);
        rig.next_seq_store.store_seq_cst(62);
        rig.head_store.store_seq_cst(jump + 512 + 48);
        assert_eq!(
            observe(&mut rig.consumer),
            vec![Observed::Lost(3), Observed::Record(61)]
        );
        rig.next_seq_store.store_seq_cst(65);
        assert!(!rig.consumer.is_idle());
        assert_eq!(observe(&mut rig.consumer), vec![Observed::Lost(3)]);
        assert_eq!(rig.consumer.expected_seq(), Some(65));

        // After a jump a sequence below everything seen so far is accepted.
        rig.head_store.store_seq_cst(6 * CAPACITY);
        assert_eq!(one(&mut rig.consumer), Some(Observed::Overrun));
        put_header(&rig.raw, 0, 16, 1, 2);
        rig.next_seq_store.store_seq_cst(3);
        rig.head_store.store_seq_cst(6 * CAPACITY + 16);
        assert_eq!(
            observe(&mut rig.consumer),
            vec![Observed::Overrun, Observed::Record(2)]
        );
        assert_eq!(rig.consumer.expected_seq(), Some(3));

        // A misaligned head is a fault, not a position, however far ahead.
        rig.head_store.store_seq_cst(10 * CAPACITY + 8);
        assert_eq!(rig.consumer.poll().err(), Some(Fault::BadHead));
        assert_eq!(rig.consumer.tail(), 6 * CAPACITY + 16);
    }

    /// The sequence counter cannot advance past `u64::MAX`, with or without
    /// an expectation; the record is not delivered and nothing moves.
    #[test]
    fn sequence_overflow_is_a_fault_without_an_expectation_too() {
        let mut rig = new_rig(Mode::Feed);
        rig.head_store.store_seq_cst(2 * CAPACITY);
        assert_eq!(one(&mut rig.consumer), Some(Observed::Overrun));
        put_header(&rig.raw, 0, 32, 1, u64::MAX);
        rig.head_store.store_seq_cst(2 * CAPACITY + 32);
        for _ in 0..2 {
            assert_eq!(rig.consumer.poll().err(), Some(Fault::SeqOverflow));
            assert_eq!(rig.consumer.tail(), 2 * CAPACITY);
            assert_eq!(rig.consumer.expected_seq(), None);
        }
        put_header(&rig.raw, 0, 32, 1, u64::MAX - 1);
        assert_eq!(
            observe(&mut rig.consumer),
            vec![Observed::Overrun, Observed::Record(u64::MAX - 1)]
        );
        assert_eq!(rig.consumer.expected_seq(), Some(u64::MAX));
    }

    type Pause = Rc<RefCell<Option<Box<dyn FnOnce()>>>>;

    /// A producer mirror word. The `next_seq` word runs a one-shot hook
    /// before it stores, which stops the real producer where the test wants
    /// it: between the head store and the `next_seq` store of a publish, or
    /// before the only store of a drop.
    struct PausedStore {
        inner: HeapStore64,
        pause: Option<Pause>,
    }

    impl Store64 for PausedStore {
        fn store_seq_cst(&self, value: u64) {
            let hook = self
                .pause
                .as_ref()
                .and_then(|pause| pause.borrow_mut().take());
            if let Some(hook) = hook {
                hook();
            }
            self.inner.store_seq_cst(value);
        }

        fn store_relaxed(&self, value: u64) {
            self.inner.store_relaxed(value);
        }
    }

    /// What the consumer did while the producer was paused.
    #[derive(Debug, PartialEq, Eq)]
    struct Paused {
        /// The `next_seq` mirror during the pause: not yet stored.
        mirror: u64,
        events: Vec<Observed>,
        tail: u64,
        expected: Option<u64>,
        idle: bool,
    }

    struct PausedRig {
        producer: Producer<HeapWordWriter, PausedStore>,
        consumer: Rc<RefCell<Consumer<HeapWordReader, HeapLoad64, UniformLimit>>>,
        tail_store: HeapStore64,
        tail: PlainTail<HeapLoad64>,
        next_seq: HeapLoad64,
        pause: Pause,
    }

    fn paused_rig() -> PausedRig {
        let (raw, peek) = heap_words(usize::try_from(CAPACITY / 8).unwrap());
        let (head_store, head_load) = heap_cell64(0);
        let (next_seq_store, next_seq_load) = heap_cell64(0);
        let (dropped_store, _dropped_load) = heap_cell64(0);
        let (tail_store, tail_load) = heap_cell64(0);
        let pause: Pause = Rc::new(RefCell::new(None));
        let plain = |inner| PausedStore { inner, pause: None };
        let producer = Producer::new(
            raw,
            ProducerCells {
                head: plain(head_store),
                next_seq: PausedStore {
                    inner: next_seq_store,
                    pause: Some(Rc::clone(&pause)),
                },
                dropped: plain(dropped_store),
            },
            CAPACITY,
            MAX_RECORD,
        )
        .unwrap();
        let consumer = Consumer::new(
            peek,
            ConsumerCells {
                head: head_load,
                next_seq: next_seq_load.clone(),
            },
            UniformLimit(MAX_RECORD),
            Mode::Feed,
            CAPACITY,
        )
        .unwrap();
        PausedRig {
            producer,
            consumer: Rc::new(RefCell::new(consumer)),
            tail_store,
            tail: PlainTail(tail_load),
            next_seq: next_seq_load,
            pause,
        }
    }

    impl PausedRig {
        /// One maximum-size record through the real `publish`.
        fn publish(&mut self) -> Result<u64, ProducerError> {
            self.producer.publish(&self.tail, 1, 0, &[0x5A; 1008])
        }

        fn observe(&self) -> Vec<Observed> {
            observe(&mut *self.consumer.borrow_mut())
        }

        /// The tail slot as a consumer that keeps up would leave it, which
        /// this consumer does not: the producer laps it.
        fn forge_tail(&self) {
            self.tail_store.store_seq_cst(self.producer.head());
        }

        fn mirror_tail(&self) {
            self.tail_store.store_seq_cst(self.consumer.borrow().tail());
        }

        /// Arms the pause: at the producer's next `next_seq` store the
        /// consumer polls until it has nothing more.
        fn arm(&self) -> Rc<RefCell<Option<Paused>>> {
            let seen = Rc::new(RefCell::new(None));
            let consumer = Rc::clone(&self.consumer);
            let next_seq = self.next_seq.clone();
            let out = Rc::clone(&seen);
            *self.pause.borrow_mut() = Some(Box::new(move || {
                let mut consumer = consumer.borrow_mut();
                let events = observe(&mut *consumer);
                *out.borrow_mut() = Some(Paused {
                    mirror: next_seq.load_seq_cst(),
                    events,
                    tail: consumer.tail(),
                    expected: consumer.expected_seq(),
                    idle: consumer.is_idle(),
                });
            }));
            seen
        }
    }

    /// The real producer, stopped between the head store and the `next_seq`
    /// store of the publish that laps the consumer. The consumer jumps to a
    /// head whose sequence mirror is one behind and, as the ring is empty,
    /// takes that mirror as its expectation: the completed store then counts
    /// as one lost record. One too many; the overrun itself lost some.
    #[test]
    fn overrun_between_the_head_and_next_seq_stores_of_a_publish() {
        let mut rig = paused_rig();
        assert_eq!(rig.publish(), Ok(0));
        assert_eq!(rig.observe(), vec![Observed::Record(0)]);
        for seq in 1..5 {
            rig.forge_tail();
            assert_eq!(rig.publish(), Ok(seq));
        }
        // Head 5120 against tail 1024: exactly one capacity, not yet lapped.
        assert_eq!(rig.producer.head(), 1024 + CAPACITY);
        rig.forge_tail();
        let seen = rig.arm();
        assert_eq!(rig.publish(), Ok(5));
        let paused = seen.borrow_mut().take().expect("the publish did not pause");
        assert_eq!(
            paused,
            Paused {
                mirror: 5,
                events: vec![Observed::Overrun, Observed::Overrun],
                tail: 2048 + CAPACITY,
                expected: Some(5),
                idle: true,
            }
        );

        // The store completed: `next_seq` moved with the head unchanged.
        assert_eq!(rig.next_seq.load_seq_cst(), 6);
        assert_eq!(rig.observe(), vec![Observed::Lost(1)]);
        assert!(rig.consumer.borrow().is_idle());
        assert_eq!(rig.consumer.borrow().expected_seq(), Some(6));

        // The first record after the jump is the expected one.
        rig.mirror_tail();
        assert_eq!(rig.publish(), Ok(6));
        assert!(!rig.consumer.borrow().is_idle());
        assert_eq!(rig.observe(), vec![Observed::Record(6)]);
        assert_eq!(rig.consumer.borrow().expected_seq(), Some(7));

        // And a later full ring is an ordinary trailing gap again.
        rig.mirror_tail();
        for seq in 7..11 {
            assert_eq!(rig.publish(), Ok(seq));
        }
        assert_eq!(rig.publish(), Err(ProducerError::Full));
        assert_eq!(
            rig.observe(),
            vec![
                Observed::Record(7),
                Observed::Record(8),
                Observed::Record(9),
                Observed::Record(10),
                Observed::Lost(1),
            ]
        );
        assert!(rig.consumer.borrow().is_idle());
    }

    /// The real producer, stopped inside a drop (which stores `next_seq`
    /// only) on a ring that has lapped the consumer. The drop completes after
    /// both losses of the overrun were reported, so it must be reported by
    /// itself, and without a record after it.
    #[test]
    fn overrun_before_the_next_seq_store_of_a_drop() {
        let mut rig = paused_rig();
        assert_eq!(rig.publish(), Ok(0));
        assert_eq!(rig.observe(), vec![Observed::Record(0)]);
        for seq in 1..6 {
            rig.forge_tail();
            assert_eq!(rig.publish(), Ok(seq));
        }
        // The forged tail stays where it is and the ring fills up.
        while rig.producer.has_room(&rig.tail, MAX_RECORD) {
            rig.publish().unwrap();
        }
        let head = rig.producer.head();
        let next_seq = rig.producer.next_seq();
        assert!(head > 1024 + CAPACITY);

        let seen = rig.arm();
        assert_eq!(rig.publish(), Err(ProducerError::Full));
        let paused = seen.borrow_mut().take().expect("the drop did not pause");
        assert_eq!(
            paused,
            Paused {
                mirror: next_seq,
                events: vec![Observed::Overrun, Observed::Overrun],
                tail: head,
                expected: Some(next_seq),
                idle: true,
            }
        );
        assert_eq!(rig.producer.dropped(), 1);
        assert_eq!(rig.next_seq.load_seq_cst(), next_seq + 1);
        assert!(!rig.consumer.borrow().is_idle());
        assert_eq!(rig.observe(), vec![Observed::Lost(1)]);
        assert!(rig.consumer.borrow().is_idle());

        rig.mirror_tail();
        assert_eq!(rig.publish(), Ok(next_seq + 1));
        assert_eq!(rig.observe(), vec![Observed::Record(next_seq + 1)]);
        assert_eq!(rig.consumer.borrow().expected_seq(), Some(next_seq + 2));
        assert!(rig.consumer.borrow().is_idle());
    }

    /// A record dropped after the loss of the jump was reported, with no
    /// record after it: the consumer still owes the second loss, so the drop
    /// is never passed over in silence.
    #[test]
    fn a_drop_between_the_jump_and_the_next_poll_is_reported() {
        let mut rig = paused_rig();
        for seq in 0..6 {
            rig.forge_tail();
            assert_eq!(rig.publish(), Ok(seq));
        }
        while rig.producer.has_room(&rig.tail, MAX_RECORD) {
            rig.publish().unwrap();
        }
        assert_eq!(
            one(&mut *rig.consumer.borrow_mut()),
            Some(Observed::Overrun)
        );
        assert_eq!(rig.publish(), Err(ProducerError::Full));
        assert!(!rig.consumer.borrow().is_idle());
        assert_eq!(rig.observe(), vec![Observed::Overrun]);
        let next_seq = rig.producer.next_seq();
        assert_eq!(rig.consumer.borrow().expected_seq(), Some(next_seq));
        assert!(rig.consumer.borrow().is_idle());
    }

    /// A head word whose successive loads return a script; the last value
    /// stays. Counts the loads.
    #[derive(Clone)]
    struct ScriptedHead {
        values: Rc<RefCell<VecDeque<u64>>>,
        loads: Rc<Cell<usize>>,
    }

    impl Load64 for ScriptedHead {
        fn load_seq_cst(&self) -> u64 {
            self.loads.set(self.loads.get() + 1);
            let mut values = self.values.borrow_mut();
            if values.len() > 1 {
                values.pop_front().unwrap()
            } else {
                values.front().copied().unwrap()
            }
        }

        fn load_relaxed(&self) -> u64 {
            self.load_seq_cst()
        }
    }

    /// One poll of a consumer started at `(tail, expected)`, over a ring
    /// that holds `record` (`len`, `seq`) at that tail, with the head loads
    /// scripted. Returns the outcome, the tail afterwards and the number of
    /// head loads.
    fn scripted_poll(
        mode: Mode,
        start: (u64, u64),
        record: Option<(u32, u64)>,
        heads: &[u64],
    ) -> (Result<Vec<Observed>, Fault>, u64, usize) {
        let (raw, peek) = heap_words(512);
        let head = ScriptedHead {
            values: Rc::new(RefCell::new(heads.iter().copied().collect())),
            loads: Rc::new(Cell::new(0)),
        };
        // A sequence mirror no outcome may depend on.
        let next_seq = ScriptedHead {
            values: Rc::new(RefCell::new(VecDeque::from([1 << 40]))),
            loads: Rc::new(Cell::new(0)),
        };
        let mut consumer = Consumer::new(
            peek,
            ConsumerCells {
                head: head.clone(),
                next_seq,
            },
            UniformLimit(MAX_RECORD),
            mode,
            CAPACITY,
        )
        .unwrap();
        consumer.start_at(start.0, start.1).unwrap();
        if let Some((len, seq)) = record {
            let index = usize::try_from((start.0 & (CAPACITY - 1)) / 8).unwrap();
            put_header(&raw, index, len, 1, seq);
        }
        let outcome = match consumer.poll() {
            Ok(Poll::Empty) => Ok(vec![]),
            Ok(Poll::Loss(loss)) => Ok(vec![match loss.cause {
                LossCause::Overrun => Observed::Overrun,
                LossCause::SequenceGap => Observed::Lost(loss.lost),
            }]),
            Ok(Poll::Record(view)) => Ok(vec![Observed::Record(view.header().seq)]),
            Err(fault) => Err(fault),
        };
        if outcome == Ok(vec![Observed::Overrun]) {
            assert_eq!(consumer.expected_seq(), None);
        } else {
            assert_ne!(consumer.expected_seq(), None);
        }
        (outcome, consumer.tail(), head.loads.get())
    }

    /// Design 20.10. On a feed ring a head that went backwards or is
    /// misaligned and a sequence that went backwards get one fresh head
    /// load, like the other header faults: lapped means a jump to that
    /// head. Not lapped, or a fresh head that is itself invalid, is the
    /// original fault. An inbound ring faults at once.
    #[test]
    fn feed_bad_head_and_regressed_sequence_take_the_lapped_check() {
        use Mode::{Feed, Inbound};
        let overrun = |tail| (Ok(vec![Observed::Overrun]), tail);
        let fault = |fault, tail| (Err(fault), tail);
        let lap = CAPACITY + 64;

        // A record with sequence 3 where 5 is expected, head at its end.
        let regressed = |mode, heads: &[u64]| {
            let (outcome, tail, loads) = scripted_poll(mode, (0, 5), Some((32, 3)), heads);
            ((outcome, tail), loads)
        };
        assert_eq!(regressed(Feed, &[32, lap]), (overrun(lap), 2));
        assert_eq!(
            regressed(Feed, &[32]),
            (fault(Fault::SeqRegressed, 0), 2),
            "not lapped"
        );
        assert_eq!(
            regressed(Feed, &[32, CAPACITY]),
            (fault(Fault::SeqRegressed, 0), 2),
            "one capacity ahead is full, not lapped"
        );
        assert_eq!(
            regressed(Feed, &[32, lap + 8]),
            (fault(Fault::SeqRegressed, 0), 2),
            "a misaligned fresh head is no target and no second fault"
        );
        assert_eq!(
            regressed(Feed, &[32, 16]),
            (fault(Fault::SeqRegressed, 0), 2),
            "nor is one behind the head just accepted"
        );
        assert_eq!(
            regressed(Inbound, &[32, lap]),
            (fault(Fault::SeqRegressed, 0), 1)
        );

        // A consumer at 64 whose head load is behind it, or misaligned.
        let bad_head = |mode, heads: &[u64]| {
            let (outcome, tail, loads) = scripted_poll(mode, (64, 0), None, heads);
            ((outcome, tail), loads)
        };
        let lap = 64 + CAPACITY + 16;
        for first in [48, 72] {
            assert_eq!(bad_head(Feed, &[first, lap]), (overrun(lap), 2));
            assert_eq!(
                bad_head(Feed, &[first]),
                (fault(Fault::BadHead, 64), 2),
                "the head stayed bad"
            );
            assert_eq!(
                bad_head(Feed, &[first, 96]),
                (fault(Fault::BadHead, 64), 2),
                "a good head that is not lapped does not excuse the bad one"
            );
            assert_eq!(
                bad_head(Feed, &[first, lap + 8]),
                (fault(Fault::BadHead, 64), 2),
                "a misaligned fresh head"
            );
            assert_eq!(
                bad_head(Inbound, &[first, lap]),
                (fault(Fault::BadHead, 64), 1)
            );
        }

        // The head the poll validated is the jump target: one load, and the
        // boundary is strictly more than one capacity.
        let plain = |mode, heads: &[u64]| {
            let (outcome, tail, loads) = scripted_poll(mode, (0, 0), Some((32, 0)), heads);
            ((outcome, tail), loads)
        };
        assert_eq!(
            plain(Feed, &[CAPACITY + 16, 3 * CAPACITY]),
            (overrun(CAPACITY + 16), 1)
        );
        assert_eq!(
            plain(Feed, &[CAPACITY]),
            ((Ok(vec![Observed::Record(0)]), 32), 1)
        );
        assert_eq!(
            plain(Inbound, &[CAPACITY + 16]),
            (fault(Fault::Overrun, 0), 1)
        );
    }

    #[test]
    fn start_at_requires_alignment_and_repositions() {
        let mut rig = new_rig(Mode::Feed);
        assert_eq!(rig.consumer.start_at(8, 0), Err(Fault::BadStart));
        for seq in 0..2 {
            rig.producer.publish(&rig.tail, 1, 0, &[seq; 16]).unwrap();
        }
        rig.consumer.start_at(32, 1).unwrap();
        assert_eq!(
            drain(&mut rig),
            vec![Event::Record {
                seq: 1,
                kind: 1,
                payload: vec![1; 16]
            }]
        );
    }

    #[test]
    fn sequence_exhaustion_is_an_error_not_a_wrap() {
        let mut rig = new_rig(Mode::Feed);
        rig.producer.next_seq = u64::MAX;
        assert_eq!(
            rig.producer.publish(&rig.tail, 1, 0, &[]),
            Err(ProducerError::SequenceExhausted)
        );
        assert_eq!(rig.producer.head(), 0);
        assert_eq!(rig.head_load.load_seq_cst(), 0);
    }

    #[derive(Clone, Debug)]
    enum Op {
        Publish {
            reserve_units: u32,
            commit_units: u32,
        },
        Cancel {
            reserve_units: u32,
        },
        Consume {
            count: u8,
        },
        MirrorTail,
    }

    fn op_strategy() -> impl Strategy<Value = Op> {
        prop_oneof![
            4 => (1u32..=64, 1u32..=64).prop_map(|(a, b)| Op::Publish {
                reserve_units: a.max(b),
                commit_units: a.min(b),
            }),
            1 => (1u32..=64).prop_map(|reserve_units| Op::Cancel { reserve_units }),
            3 => (0u8..12).prop_map(|count| Op::Consume { count }),
            2 => Just(Op::MirrorTail),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        #[cfg_attr(miri, ignore)]
        fn ring_matches_a_queue_model(ops in proptest::collection::vec(op_strategy(), 1..400)) {
            let mut rig = new_rig(Mode::Inbound);
            let mut model: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
            let mut dropped = 0u64;
            let mut lost = 0u64;
            let check = |event: Event, model: &mut VecDeque<(u64, Vec<u8>)>, lost: &mut u64| {
                match event {
                    Event::Lost(n) => *lost += n,
                    Event::Record { seq, kind, payload: got } => {
                        let (want_seq, want_payload) = model.pop_front().unwrap();
                        assert_eq!(seq, want_seq);
                        assert_eq!(kind, 1);
                        assert_eq!(got, want_payload);
                    }
                }
            };
            for op in ops {
                match op {
                    Op::Publish { reserve_units, commit_units } => {
                        let seq = rig.producer.next_seq();
                        let head = rig.producer.head();
                        match rig.producer.offer(&rig.tail, reserve_units * 16) {
                            Ok(mut reservation) => {
                                // Up to 8 bytes short of the record, so the
                                // cursor ends inside a word as often as not;
                                // the record length still comes out at
                                // `commit_units * 16` and the rest is zeros.
                                let full = (commit_units as usize - 1) * 16;
                                let trim = if full == 0 { 0 } else { (seq % 9) as usize };
                                let mut body = payload(seq, full - trim);
                                reservation.append(&body).unwrap();
                                assert_eq!(reservation.commit(1, 0), Ok(seq));
                                body.resize(full, 0);
                                model.push_back((seq, body));
                            }
                            Err(ProducerError::Full) => {
                                dropped += 1;
                                assert_eq!(rig.producer.head(), head);
                                assert_eq!(rig.producer.next_seq(), seq + 1);
                            }
                            Err(other) => panic!("unexpected {other:?}"),
                        }
                    }
                    Op::Cancel { reserve_units } => {
                        let head = rig.producer.head();
                        let had_room = rig.producer.has_room(&rig.tail, reserve_units * 16);
                        let seq = rig.producer.next_seq();
                        let mirrored_seq = rig.next_seq_load.load_seq_cst();
                        let mirrored_dropped = rig.dropped_load.load_seq_cst();
                        match rig.producer.reserve(&rig.tail, reserve_units * 16) {
                            Ok(mut reservation) => {
                                assert!(had_room);
                                // Abandoned after writing the whole reserved
                                // payload: later, shorter records over the
                                // same words must not carry these bytes.
                                let junk = vec![0xEE; reservation.remaining()];
                                reservation.append(&junk).unwrap();
                            }
                            Err(ProducerError::NoRoom) => assert!(!had_room),
                            Err(other) => panic!("unexpected {other:?}"),
                        }
                        assert_eq!(rig.producer.next_seq(), seq);
                        assert_eq!(rig.producer.dropped(), dropped);
                        assert_eq!(rig.next_seq_load.load_seq_cst(), mirrored_seq);
                        assert_eq!(rig.dropped_load.load_seq_cst(), mirrored_dropped);
                        assert_eq!(rig.producer.head(), head);
                        assert_eq!(rig.head_load.load_seq_cst(), head);
                    }
                    Op::Consume { count } => {
                        for _ in 0..count {
                            match next_event(&mut rig) {
                                Some(event) => check(event, &mut model, &mut lost),
                                None => break,
                            }
                        }
                    }
                    Op::MirrorTail => rig.tail_store.store_seq_cst(rig.consumer.tail()),
                }
                assert!(rig.producer.head() - rig.consumer.tail() <= CAPACITY);
            }
            while let Some(event) = next_event(&mut rig) {
                check(event, &mut model, &mut lost);
            }
            assert!(model.is_empty());
            assert_eq!(lost, dropped);
            assert_eq!(rig.producer.dropped(), dropped);
            assert_eq!(rig.consumer.tail(), rig.producer.head());
            assert_eq!(rig.consumer.expected_seq(), Some(rig.producer.next_seq()));
        }

        #[test]
        #[cfg_attr(miri, ignore)]
        fn hostile_ring_contents_never_escape_the_limits(
            words in proptest::collection::vec(
                prop_oneof![
                    any::<u64>(),
                    (0u64..80, prop_oneof![Just(1u64), Just(0xFFFF), 0u64..4], 0u64..2)
                        .prop_map(|(units, kind, flags)| {
                            (units * 16) | (kind << 32) | (flags << 48)
                        }),
                    0u64..8,
                ],
                512,
            ),
            heads in proptest::collection::vec(
                prop_oneof![any::<u64>(), (0u64..600).prop_map(|units| units * 16)],
                1..8,
            ),
            next_seq in prop_oneof![any::<u64>(), 0u64..8],
            feed in any::<bool>(),
        ) {
            let mode = if feed { Mode::Feed } else { Mode::Inbound };
            let mut rig = new_rig(mode);
            assert!(rig.raw.copy_in(0, &words));
            rig.next_seq_store.store_seq_cst(next_seq);
            for head in heads {
                rig.head_store.store_seq_cst(head);
                for _ in 0..64 {
                    let before = rig.consumer.tail();
                    match rig.consumer.poll() {
                        Ok(Poll::Record(view)) => {
                            let len = view.header().len;
                            assert!(len >= 16 && len.is_multiple_of(16) && len <= MAX_RECORD);
                            assert_ne!(view.header().kind, KIND_PAD);
                            assert_eq!(view.payload().len(), len as usize - 16);
                            if !feed {
                                assert_eq!(view.header().flags, 0);
                            }
                        }
                        Ok(Poll::Loss(_)) => {}
                        Ok(Poll::Empty) | Err(_) => break,
                    }
                    let after = rig.consumer.tail();
                    assert!(after >= before);
                    assert_eq!(after & 15, 0);
                }
            }
        }
    }
}
