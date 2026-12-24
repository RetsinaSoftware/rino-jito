//! `TX_COMMIT` straight into a ring reservation, in one pass (design 10,
//! 22.5, 26.1, 26.4). The validator's `TX_COMMIT` route on a host with
//! service windows uses [`encode_tx_commit_grouped`]; the slice encoder
//! [`TxCommitEncoder`](super::TxCommitEncoder) into private scratch stays
//! the route of the stock budget and of a call beyond the one-pass plan,
//! and the byte oracle of both.
//!
//! The slice encoder learns the counts, the lengths and two flag bits from
//! what it is given and patches them into the fixed part at the end. A
//! reservation only takes bytes at its end, so here the caller announces
//! them first ([`TxCommitLayout`]), the complete fixed part is written from
//! the announcement, and everything supplied afterwards is held to it. The
//! bytes are those of the slice encoder for the same record.
//!
//! # Where the bytes go on their way (design 26.4)
//!
//! One encoder, two ways of placing its bytes, chosen at compile time by the
//! entry point:
//!
//! - [`encode_tx_commit_direct`]: every field is appended to the
//!   reservation as it is produced.
//! - [`encode_tx_commit_grouped`]: the bytes are staged, front to back, in
//!   caller-owned private scratch and appended in one piece, so the fixed
//!   parts, keys, small fields and padding of a run reach the ring in one
//!   append. Account data at least as long as the [`TxCommitGrouping`]
//!   threshold is not staged: the staged run is appended first, then the
//!   data straight from the account. With [`TxCommitGrouping::ALL_PRIVATE`]
//!   nothing streams and the whole record is one append.
//!
//! The scratch is never cleared: only bytes this record writes into it are
//! appended, each exactly once and in order, and every reserved and padding
//! byte is one of them, written as zero. Nothing is read back or patched.
//! The announcement, the checks, the outcome and its error are the same for
//! both ways, and so are the bytes the reservation holds after a success.

use {
    super::{
        AccountContext, AccountWrite, InstructionHeader, TX_BODY_OMITTED, TX_HAS_EXT,
        TX_WRITES_TRUNCATED, TxBody, TxCommit,
    },
    crate::{
        access::{Store64, WordWrite},
        ring::{ProducerError, Reservation},
        wire::{Direct, FeedPrefix, Sink, WireError, Writer, align8, pad_to_8},
    },
};

#[cfg(all(test, not(loom)))]
mod tests;

/// What a `TX_COMMIT` record will hold, decided before its first byte is
/// written. Every part is exact: the encoder writes the fixed part from it
/// and refuses a record that turns out different.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxCommitLayout {
    /// The fixed part of the message body and the body's exact encoded
    /// length (fixed part, keys, lookup table keys, padded bitmap, padded
    /// instructions), or `None` for a record with `BODY_OMITTED`.
    pub body: Option<(TxBody, usize)>,
    /// Stored accounts in the record.
    pub num_writes: u16,
    /// Whether the record is `WRITES_TRUNCATED`.
    pub writes_truncated: bool,
    /// Exact length of the record body: 144 bytes, the message body and
    /// every account with its padded data. Not the reserved length, which
    /// the ring rounds up.
    pub total: usize,
}

/// Why [`encode_tx_commit_direct`] wrote nothing. In every case the
/// reservation's cursor is back where it was on entry.
///
/// The first two are refusals of a value, the ones after which the slice
/// encoder still finishes a record from its valid prefix. The caller gets
/// the same record by encoding again, on the same reservation, with the
/// layout the variant describes. The last two are not retried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxCommitDirectError {
    /// The message body cannot be encoded: a count, an index or a width it
    /// was given is not valid, or the parts did not come in order. Encode
    /// again with `body: None` and `total` less the body's length.
    Body(WireError),
    /// Stored account number `written` (from 0) is refused by the rules of
    /// [`AccountWrite::write_with_data`]. `len` is the record up to it.
    /// Encode again with `num_writes: written`, `writes_truncated: true` and
    /// `total: len`.
    Write {
        written: u16,
        len: usize,
        error: WireError,
    },
    /// The announcement cannot be a record ([`WireError::Length`]), or what
    /// was supplied is not what it announced: another length
    /// ([`WireError::Length`]), another number of accounts
    /// ([`WireError::Count`]) or a part out of place
    /// ([`WireError::Sequence`]). The lengths are compared exactly, also
    /// where the reservation has room to spare. Nothing can be salvaged:
    /// the fixed part already written says something else.
    Inconsistent(WireError),
    /// The reservation refused an append, or is shorter than `total`
    /// ([`ProducerError::BadLength`], before anything is written).
    Ring(ProducerError),
}

/// How [`encode_tx_commit_grouped`] places a record's bytes (design 26.4).
/// No value is a default: the caller chooses one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxCommitGrouping {
    /// The copied data of a stored account goes straight to the
    /// reservation when it is at least this many bytes long, and not empty;
    /// shorter data is staged with the fixed parts around it. Nothing else
    /// ever streams: the record's fixed part, the message body, each
    /// account's fixed part and every padding byte are always staged.
    pub stream_data_from: usize,
}

impl TxCommitGrouping {
    /// Everything staged: the record reaches the ring in one append.
    pub const ALL_PRIVATE: Self = Self {
        stream_data_from: usize::MAX,
    };

    /// Account data of `bytes` or more (and at least one) streams.
    pub const fn streaming_data_from(bytes: usize) -> Self {
        Self {
            stream_data_from: bytes,
        }
    }

    /// Whether copied data of `len` bytes streams.
    #[inline(always)]
    pub const fn streams(&self, len: usize) -> bool {
        len != 0 && len >= self.stream_data_from
    }
}

/// The private side of the grouped way: the caller's scratch and how much
/// of the record is staged in it. Unused (and empty) in the direct way.
struct Group<'r> {
    scratch: &'r mut [u8],
    /// Bytes of the record in `scratch[..pending]`, not yet appended.
    pending: usize,
    grouping: TxCommitGrouping,
}

impl Group<'_> {
    #[inline(always)]
    fn none() -> Self {
        Self {
            scratch: &mut [],
            pending: 0,
            grouping: TxCommitGrouping::ALL_PRIVATE,
        }
    }
}

/// A fixed-size part, written field by field on any sink.
trait Part {
    const SIZE: usize;
    fn put<K: Sink>(&self, w: &mut K) -> Result<(), WireError>;
}

impl Part for TxBody {
    const SIZE: usize = TxBody::SIZE;

    #[inline(always)]
    fn put<K: Sink>(&self, w: &mut K) -> Result<(), WireError> {
        self.write_to(w)
    }
}

impl Part for AccountWrite {
    const SIZE: usize = AccountWrite::SIZE;

    #[inline(always)]
    fn put<K: Sink>(&self, w: &mut K) -> Result<(), WireError> {
        self.write_to(w)
    }
}

impl Part for InstructionHeader {
    const SIZE: usize = InstructionHeader::SIZE;

    #[inline(always)]
    fn put<K: Sink>(&self, w: &mut K) -> Result<(), WireError> {
        self.write_to(w)
    }
}

/// The record's fixed part as announced, from the caller's values without
/// copying them: the prefix given, the scalar fields of `fixed`, and the
/// counts, length and flag bits the encoder derived. `ext_len` is 0.
struct Header<'f> {
    prefix: &'f FeedPrefix,
    fixed: &'f TxCommit,
    tx_flags: u8,
    num_writes: u16,
    body_len: u32,
}

impl Part for Header<'_> {
    const SIZE: usize = TxCommit::SIZE;

    /// The fields of [`TxCommit`] in wire order (its `write_to`), each from
    /// where it is known.
    #[inline(always)]
    fn put<K: Sink>(&self, w: &mut K) -> Result<(), WireError> {
        let fixed = self.fixed;
        self.prefix.write_to(w)?;
        w.bytes(&fixed.signature)?;
        w.u64(fixed.fee)?;
        w.u64(fixed.compute_units)?;
        w.u64(fixed.compute_unit_price)?;
        w.u32(fixed.tx_index)?;
        w.u32(fixed.err_code)?;
        w.u8(fixed.err_ix)?;
        w.u8(self.tx_flags)?;
        w.u16(self.num_writes)?;
        w.u32(self.body_len)?;
        w.u32(fixed.err_custom)?;
        w.u32(0)
    }
}

/// The record's sink held to a length: bytes past `end` are refused before
/// they reach the reservation or the scratch, whose own limit is the
/// rounded-up record.
///
/// Direct (`G` false): every byte is appended as it comes. Grouped: bytes
/// are staged in the scratch and appended in runs ([`Bounded::flush`]),
/// before account data that streams and at the end of the record. A part
/// that does not fit what is left of the scratch flushes the run first; one
/// longer than the whole scratch is appended as it comes. Positions always
/// count every byte of the record, staged or appended.
struct Bounded<'r, 'a, W, S, const G: bool> {
    direct: Direct<'r, 'a, W, S>,
    /// Position the part being written ends at.
    end: usize,
    /// An append was refused for passing `end`.
    over: bool,
    group: Group<'r>,
}

impl<W: WordWrite, S: Store64, const G: bool> Bounded<'_, '_, W, S, G> {
    #[inline(always)]
    fn room(&mut self, len: usize) -> Result<(), WireError> {
        match Sink::position(self).checked_add(len) {
            Some(end) if end <= self.end => Ok(()),
            _ => {
                self.over = true;
                Err(WireError::NoSpace)
            }
        }
    }

    /// An invariant of the staging did not hold: reported as a record that
    /// is not what was announced, never as a value or the ring's refusal.
    #[cold]
    fn broken(&mut self) -> WireError {
        self.over = true;
        WireError::Length
    }

    /// Appends the staged run to the reservation. On a refusal the run
    /// stays staged and the ring's error is kept for [`Bounded::refused`].
    #[inline(always)]
    fn flush(&mut self) -> Result<(), WireError> {
        let pending = self.group.pending;
        if pending == 0 {
            return Ok(());
        }
        let Some(staged) = self.group.scratch.get(..pending) else {
            return Err(self.broken());
        };
        Sink::bytes(&mut self.direct, staged)?;
        self.group.pending = 0;
        Ok(())
    }

    /// The scratch range the next `len` staged bytes go to: after the run,
    /// or, when the run leaves no room for them, at the start once it has
    /// been appended. `None`: longer than the scratch; nothing is staged.
    #[inline(always)]
    fn window(&mut self, len: usize) -> Result<Option<core::ops::Range<usize>>, WireError> {
        let at = self.group.pending;
        if let Some(end) = at.checked_add(len)
            && end <= self.group.scratch.len()
        {
            return Ok(Some(at..end));
        }
        self.flush()?;
        Ok((len <= self.group.scratch.len()).then_some(0..len))
    }

    /// Stages `src`; room was checked.
    #[inline(always)]
    fn stage(&mut self, src: &[u8]) -> Result<(), WireError> {
        let Some(range) = self.window(src.len())? else {
            return Sink::bytes(&mut self.direct, src);
        };
        let end = range.end;
        let Some(out) = self.group.scratch.get_mut(range) else {
            return Err(self.broken());
        };
        out.copy_from_slice(src);
        self.group.pending = end;
        Ok(())
    }

    /// Stages `len` written zero bytes; room was checked.
    #[inline(always)]
    fn stage_zeros(&mut self, len: usize) -> Result<(), WireError> {
        let Some(range) = self.window(len)? else {
            return Sink::zeros(&mut self.direct, len);
        };
        let end = range.end;
        let Some(out) = self.group.scratch.get_mut(range) else {
            return Err(self.broken());
        };
        out.fill(0);
        self.group.pending = end;
        Ok(())
    }

    /// A fixed-size part. Direct: field by field, each checked against
    /// `end`. Grouped: one check of its whole size, then its fields are
    /// written into the scratch range it takes.
    #[inline(always)]
    fn part<P: Part>(&mut self, part: &P) -> Result<(), WireError> {
        if !G {
            return part.put(self);
        }
        self.room(P::SIZE)?;
        let Some(range) = self.window(P::SIZE)? else {
            return part.put(&mut self.direct);
        };
        let end = range.end;
        let Some(out) = self.group.scratch.get_mut(range) else {
            return Err(self.broken());
        };
        let mut w = Writer::new(out);
        let written = part.put(&mut w).map(|()| w.finish());
        if written != Ok(P::SIZE) {
            return Err(self.broken());
        }
        self.group.pending = end;
        Ok(())
    }

    /// The copied data of one stored account: staged, or, grouped and
    /// long enough, appended straight after the staged run.
    #[inline(always)]
    fn data(&mut self, src: &[u8]) -> Result<(), WireError> {
        if G && self.group.grouping.streams(src.len()) {
            self.room(src.len())?;
            self.flush()?;
            return Sink::bytes(&mut self.direct, src);
        }
        Sink::bytes(self, src)
    }

    /// One stored account under the rules of
    /// [`AccountWrite::write_with_data`], in its steps: `copied_len` from
    /// `data`, the checks before any of its bytes, the fixed part, the data
    /// ([`Bounded::data`]) and the padding.
    #[inline(always)]
    fn account(&mut self, account: &AccountWrite, data: &[u8]) -> Result<(), WireError> {
        let mut fixed = *account;
        fixed.copied_len = u32::try_from(data.len()).map_err(|_| WireError::TooLong)?;
        fixed.check(AccountContext::Stored)?;
        self.part(&fixed)?;
        self.data(data)?;
        align8(self)
    }

    /// The error of a failed append: the ring's if it refused, a length
    /// that contradicts the announcement if the part ran past its end,
    /// otherwise `value` of the encoder's own refusal.
    #[inline(always)]
    fn refused(
        &self,
        error: WireError,
        value: impl FnOnce(WireError) -> TxCommitDirectError,
    ) -> TxCommitDirectError {
        match self.direct.ring {
            Some(ring) => TxCommitDirectError::Ring(ring),
            None if self.over => TxCommitDirectError::Inconsistent(WireError::Length),
            None => value(error),
        }
    }
}

impl<W: WordWrite, S: Store64, const G: bool> Sink for Bounded<'_, '_, W, S, G> {
    #[inline(always)]
    fn position(&self) -> usize {
        if G {
            self.direct.position().wrapping_add(self.group.pending)
        } else {
            self.direct.position()
        }
    }

    #[inline(always)]
    fn bytes(&mut self, src: &[u8]) -> Result<(), WireError> {
        self.room(src.len())?;
        if G {
            self.stage(src)
        } else {
            self.direct.bytes(src)
        }
    }

    #[inline(always)]
    fn zeros(&mut self, len: usize) -> Result<(), WireError> {
        self.room(len)?;
        if G {
            self.stage_zeros(len)
        } else {
            self.direct.zeros(len)
        }
    }

    #[inline(always)]
    fn u8(&mut self, value: u8) -> Result<(), WireError> {
        self.room(1)?;
        if G {
            self.stage(&value.to_le_bytes())
        } else {
            self.direct.u8(value)
        }
    }

    #[inline(always)]
    fn u16(&mut self, value: u16) -> Result<(), WireError> {
        self.room(2)?;
        if G {
            self.stage(&value.to_le_bytes())
        } else {
            self.direct.u16(value)
        }
    }

    #[inline(always)]
    fn u32(&mut self, value: u32) -> Result<(), WireError> {
        self.room(4)?;
        if G {
            self.stage(&value.to_le_bytes())
        } else {
            self.direct.u32(value)
        }
    }

    #[inline(always)]
    fn u64(&mut self, value: u64) -> Result<(), WireError> {
        self.room(8)?;
        if G {
            self.stage(&value.to_le_bytes())
        } else {
            self.direct.u64(value)
        }
    }
}

/// How far the message body has come. Its parts are in wire order: keys,
/// lookup table keys, writable bits, instructions.
struct Body {
    /// Positions the body starts and must end at.
    start: usize,
    end: usize,
    num_keys: u32,
    num_lookup_tables: u32,
    num_instructions: u16,
    keys: u32,
    lookups: u32,
    /// Writable bits taken, and those of the bitmap byte not yet written.
    bits: u32,
    bitmap: u8,
    instructions: u16,
    /// Complete and checked; the accounts follow.
    closed: bool,
}

impl Body {
    fn keys_done(&self) -> bool {
        self.keys == self.num_keys && self.lookups == self.num_lookup_tables
    }

    fn done(&self) -> bool {
        self.keys_done() && self.bits == self.num_keys && self.instructions == self.num_instructions
    }
}

/// The record being written by [`encode_tx_commit_direct`]: the fixed part
/// is in the reservation, the announced parts are supplied in wire order.
///
/// With a body announced: every key ([`Self::key`]), every lookup table key
/// ([`Self::lookup_table_key`]), one writable bit per key in the same order
/// ([`Self::writable`]), every instruction ([`Self::instruction`]). Then
/// the accounts ([`Self::write`]). After an error every further call
/// returns that error, so one that is ignored still fails the record.
///
/// `GROUPED` is the way the bytes are placed (see the module docs): `false`
/// for [`encode_tx_commit_direct`], `true` for [`encode_tx_commit_grouped`]
/// ([`TxCommitGrouped`]). The parts, their order and every check are the
/// same in both.
pub struct TxCommitDirect<'r, 'a, W, S, const GROUPED: bool = false> {
    w: Bounded<'r, 'a, W, S, GROUPED>,
    total: usize,
    num_writes: u16,
    written: u16,
    body: Option<Body>,
    failed: Option<TxCommitDirectError>,
}

/// The record being written by [`encode_tx_commit_grouped`]: the same parts
/// as [`TxCommitDirect`], supplied the same way.
pub type TxCommitGrouped<'r, 'a, W, S> = TxCommitDirect<'r, 'a, W, S, true>;

impl<'r, 'a, W: WordWrite, S: Store64, const G: bool> TxCommitDirect<'r, 'a, W, S, G> {
    /// Checks the announcement and writes the fixed parts of the record and
    /// of the body. The prefix is `prefix`; the rest of the fixed part comes
    /// from `fixed` and the announcement, and is written from there without
    /// first being assembled into a copy.
    #[inline(always)]
    fn begin(
        reservation: &'r mut Reservation<'a, W, S>,
        group: Group<'r>,
        prefix: &FeedPrefix,
        fixed: &TxCommit,
        layout: &TxCommitLayout,
    ) -> Result<Self, TxCommitDirectError> {
        // The parts whose size is known now must fit the announced total;
        // every part is 8-aligned, and a body has its fixed part.
        let body_len = layout.body.map_or(0, |(_, len)| len);
        let least = usize::from(layout.num_writes)
            .checked_mul(AccountWrite::SIZE)
            .and_then(|writes| writes.checked_add(body_len))
            .and_then(|parts| parts.checked_add(TxCommit::SIZE));
        let body_end = match least {
            Some(least)
                if least <= layout.total
                    && layout.total.is_multiple_of(8)
                    && body_len.is_multiple_of(8)
                    && (layout.body.is_none() || body_len >= TxBody::SIZE) =>
            {
                TxCommit::SIZE.saturating_add(body_len)
            }
            _ => return Err(TxCommitDirectError::Inconsistent(WireError::Length)),
        };
        if layout.total > reservation.remaining() {
            return Err(TxCommitDirectError::Ring(ProducerError::BadLength));
        }

        // The fixed part, complete: what the slice encoder patches in at
        // the end. No extension section is written here (`ext_len` 0).
        let mut tx_flags = fixed.tx_flags & !(TX_HAS_EXT | TX_BODY_OMITTED);
        if layout.writes_truncated {
            tx_flags |= TX_WRITES_TRUNCATED;
        }
        let (body, body_len) = match &layout.body {
            Some((body, len)) => {
                body.check().map_err(TxCommitDirectError::Body)?;
                let body_len = u32::try_from(*len)
                    .map_err(|_| TxCommitDirectError::Body(WireError::TooLong))?;
                let state = Body {
                    start: TxCommit::SIZE,
                    end: body_end,
                    num_keys: body.num_keys(),
                    num_lookup_tables: u32::from(body.num_lookup_tables),
                    num_instructions: body.num_instructions,
                    keys: 0,
                    lookups: 0,
                    bits: 0,
                    bitmap: 0,
                    instructions: 0,
                    closed: false,
                };
                (Some((body, state)), body_len)
            }
            None => {
                tx_flags |= TX_BODY_OMITTED;
                (None, 0)
            }
        };
        let header = Header {
            prefix,
            fixed,
            tx_flags,
            num_writes: layout.num_writes,
            body_len,
        };

        let mut w = Bounded {
            direct: Direct::new(reservation),
            end: body_end,
            over: false,
            group,
        };
        w.part(&header)
            .map_err(|error| w.refused(error, TxCommitDirectError::Inconsistent))?;
        if let Some((fixed, _)) = &body {
            w.part(*fixed)
                .map_err(|error| w.refused(error, TxCommitDirectError::Body))?;
        } else {
            w.end = layout.total;
        }
        Ok(Self {
            w,
            total: layout.total,
            num_writes: layout.num_writes,
            written: 0,
            body: body.map(|(_, state)| state),
            failed: None,
        })
    }

    /// Runs one append. The first error stays: the record is lost, and no
    /// later call writes.
    #[inline(always)]
    fn step(
        &mut self,
        append: impl FnOnce(&mut Self) -> Result<(), TxCommitDirectError>,
    ) -> Result<(), TxCommitDirectError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let result = append(self);
        if let Err(error) = result {
            self.failed = Some(error);
        }
        result
    }

    /// The body being written and the sink. A body part where no body was
    /// announced, or after the first account, is out of place.
    #[inline(always)]
    fn open_body(
        &mut self,
    ) -> Result<(&mut Body, &mut Bounded<'r, 'a, W, S, G>), TxCommitDirectError> {
        match self.body.as_mut() {
            Some(body) if !body.closed => Ok((body, &mut self.w)),
            _ => Err(TxCommitDirectError::Inconsistent(WireError::Sequence)),
        }
    }

    /// The next account key: static, then loaded writable, then loaded
    /// read-only.
    #[inline(always)]
    pub fn key(&mut self, key: &[u8; 32]) -> Result<(), TxCommitDirectError> {
        self.step(|this| {
            let (body, w) = this.open_body()?;
            if body.lookups != 0 || body.bits != 0 || body.instructions != 0 {
                return Err(TxCommitDirectError::Body(WireError::Sequence));
            }
            if body.keys >= body.num_keys {
                return Err(TxCommitDirectError::Body(WireError::Count));
            }
            w.bytes(key)
                .map_err(|error| w.refused(error, TxCommitDirectError::Body))?;
            body.keys = body.keys.saturating_add(1);
            Ok(())
        })
    }

    /// The next address lookup table key, after all account keys.
    #[inline(always)]
    pub fn lookup_table_key(&mut self, key: &[u8; 32]) -> Result<(), TxCommitDirectError> {
        self.step(|this| {
            let (body, w) = this.open_body()?;
            if body.keys != body.num_keys || body.bits != 0 || body.instructions != 0 {
                return Err(TxCommitDirectError::Body(WireError::Sequence));
            }
            if body.lookups >= body.num_lookup_tables {
                return Err(TxCommitDirectError::Body(WireError::Count));
            }
            w.bytes(key)
                .map_err(|error| w.refused(error, TxCommitDirectError::Body))?;
            body.lookups = body.lookups.saturating_add(1);
            Ok(())
        })
    }

    /// Whether the runtime treats the next account key as writable: a
    /// second pass over the keys, in the same order, after the lookup table
    /// keys. The bits go out LSB first as each byte fills; the last byte's
    /// spare bits and the padding to 8 after it are zero.
    #[inline(always)]
    pub fn writable(&mut self, writable: bool) -> Result<(), TxCommitDirectError> {
        self.step(|this| {
            let (body, w) = this.open_body()?;
            if !body.keys_done() || body.instructions != 0 {
                return Err(TxCommitDirectError::Body(WireError::Sequence));
            }
            if body.bits >= body.num_keys {
                return Err(TxCommitDirectError::Body(WireError::Count));
            }
            if writable {
                body.bitmap |= 1u8.checked_shl(body.bits % 8).unwrap_or(0);
            }
            body.bits = body.bits.saturating_add(1);
            let last = body.bits == body.num_keys;
            if body.bits % 8 == 0 || last {
                let byte = core::mem::take(&mut body.bitmap);
                w.u8(byte)
                    .map_err(|error| w.refused(error, TxCommitDirectError::Body))?;
            }
            if last {
                // Relative to the body, as in the slice encoder.
                let pad = pad_to_8(w.position().wrapping_sub(body.start));
                w.zeros(pad)
                    .map_err(|error| w.refused(error, TxCommitDirectError::Body))?;
            }
            Ok(())
        })
    }

    /// The next instruction, after every key and writable bit. `accounts`
    /// says how many indexes it yields, so the header goes out first; each
    /// index must be within the key list and their number must be the one
    /// announced.
    #[inline(always)]
    pub fn instruction<I>(
        &mut self,
        program_index: u16,
        accounts: I,
        data: &[u8],
    ) -> Result<(), TxCommitDirectError>
    where
        I: IntoIterator<Item = u16>,
        I::IntoIter: ExactSizeIterator,
    {
        self.step(|this| {
            let (body, w) = this.open_body()?;
            if !body.keys_done() || body.bits != body.num_keys {
                return Err(TxCommitDirectError::Body(WireError::Sequence));
            }
            if body.instructions >= body.num_instructions {
                return Err(TxCommitDirectError::Body(WireError::Count));
            }
            if u32::from(program_index) >= body.num_keys {
                return Err(TxCommitDirectError::Body(WireError::Index));
            }
            let accounts = accounts.into_iter();
            let header = InstructionHeader {
                program_index,
                num_accounts: u16::try_from(accounts.len())
                    .map_err(|_| TxCommitDirectError::Body(WireError::TooLong))?,
                data_len: u32::try_from(data.len())
                    .map_err(|_| TxCommitDirectError::Body(WireError::TooLong))?,
            };
            let mut left = header.num_accounts;
            let appended = (|| -> Result<(), WireError> {
                w.part(&header)?;
                for index in accounts {
                    left = left.checked_sub(1).ok_or(WireError::Count)?;
                    if u32::from(index) >= body.num_keys {
                        return Err(WireError::Index);
                    }
                    w.u16(index)?;
                }
                if left != 0 {
                    return Err(WireError::Count);
                }
                w.bytes(data)?;
                let pad = pad_to_8(w.position().wrapping_sub(body.start));
                w.zeros(pad)
            })();
            appended.map_err(|error| w.refused(error, TxCommitDirectError::Body))?;
            body.instructions = body.instructions.saturating_add(1);
            Ok(())
        })
    }

    /// Ends the body before the first account or the end of the record:
    /// everything announced was supplied, and it is exactly as long as
    /// announced.
    #[inline(always)]
    fn close_body(&mut self) -> Result<(), TxCommitDirectError> {
        let Some(body) = self.body.as_mut() else {
            return Ok(());
        };
        if body.closed {
            return Ok(());
        }
        if !body.done() {
            return Err(TxCommitDirectError::Body(WireError::Count));
        }
        if self.w.position() != body.end {
            return Err(TxCommitDirectError::Inconsistent(WireError::Length));
        }
        body.closed = true;
        self.w.end = self.total;
        Ok(())
    }

    /// The next stored account with the bytes copied for it, under the
    /// rules of [`AccountWrite::write_with_data`]; they are checked before
    /// any of its bytes is written.
    #[inline(always)]
    pub fn write(
        &mut self,
        account: &AccountWrite,
        data: &[u8],
    ) -> Result<(), TxCommitDirectError> {
        self.step(|this| {
            this.close_body()?;
            if this.written >= this.num_writes {
                return Err(TxCommitDirectError::Inconsistent(WireError::Count));
            }
            let (written, len) = (this.written, this.w.position());
            let appended = if G {
                this.w.account(account, data)
            } else {
                account.write_in(&mut this.w, data, AccountContext::Stored)
            };
            appended.map_err(|error| {
                this.w.refused(error, |error| TxCommitDirectError::Write {
                    written,
                    len,
                    error,
                })
            })?;
            this.written = written.saturating_add(1);
            Ok(())
        })
    }

    /// The record is what was announced: returns its exact length. Grouped,
    /// the last staged run is appended only after every check has passed;
    /// a refusal of that append is the ring's error.
    #[inline(always)]
    fn finish(
        mut self,
        filled: Result<(), TxCommitDirectError>,
    ) -> Result<usize, TxCommitDirectError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        filled?;
        self.close_body()?;
        if self.written != self.num_writes {
            return Err(TxCommitDirectError::Inconsistent(WireError::Count));
        }
        if self.w.position() != self.total {
            return Err(TxCommitDirectError::Inconsistent(WireError::Length));
        }
        if G {
            self.w
                .flush()
                .map_err(|error| self.w.refused(error, TxCommitDirectError::Inconsistent))?;
        }
        Ok(self.total)
    }
}

/// Encodes a `TX_COMMIT` record straight into a ring reservation: the bytes
/// [`TxCommitEncoder`](super::TxCommitEncoder) writes for the same record,
/// each appended once, in order, to the reservation's unpublished words.
/// Nothing is staged, patched or read back. Returns the exact body length,
/// `layout.total`, counted from the reservation's position on entry;
/// [`Reservation::commit`] then publishes the record.
///
/// `fixed` supplies the prefix and the scalar fields, as for the slice
/// encoder: its `num_writes`, `body_len`, `ext_len` and the `HAS_EXT` /
/// `BODY_OMITTED` bits are ignored, and its other flag bits are kept. Here
/// the counts, the body length and `BODY_OMITTED` / `WRITES_TRUNCATED` come
/// from `layout`; `ext_len` is 0 and `HAS_EXT` clear, since this encoder
/// writes no extension section. `fill` supplies what `layout` announced
/// (see [`TxCommitDirect`]).
///
/// On any error the reservation's cursor is where it was on entry, the
/// bytes of its incomplete word included: it can take another record, be
/// committed with what it held before, or be dropped. As with
/// [`encode_account_write_direct`](crate::wire::encode_account_write_direct)
/// the rollback is of the cursor, not of shared memory: unpublished words
/// from that position on may hold bytes of the failed attempt.
///
/// # Where this differs from the slice encoder
///
/// The slice encoder cannot contradict itself: it writes what it is given
/// and derives the fixed part. For a refused body or account
/// ([`TxCommitDirectError::Body`], [`TxCommitDirectError::Write`]) the
/// caller reaches the same record by encoding again with the reduced
/// layout. Three cases have no counterpart and end in
/// [`TxCommitDirectError::Inconsistent`], where the slice encoder would
/// still have produced a record of whatever length resulted:
///
/// - a body or a record that is not exactly as long as announced, by any
///   amount, also where the reservation has room to spare;
/// - fewer or more accounts than announced;
/// - body parts where no body was announced, or after the first account.
///
/// The parts of a body are taken in wire order only (keys, lookup table
/// keys, writable bits, instructions), where the slice encoder takes keys
/// and lookup table keys in any order; out of order is
/// [`TxCommitDirectError::Body`] with [`WireError::Sequence`].
#[inline(always)]
pub fn encode_tx_commit_direct<W, S, F>(
    reservation: &mut Reservation<'_, W, S>,
    fixed: &TxCommit,
    layout: &TxCommitLayout,
    fill: F,
) -> Result<usize, TxCommitDirectError>
where
    W: WordWrite,
    S: Store64,
    F: FnOnce(&mut TxCommitDirect<'_, '_, W, S>) -> Result<(), TxCommitDirectError>,
{
    reservation.rollback_on_error(|reservation| {
        let mut encoder =
            TxCommitDirect::begin(reservation, Group::none(), &fixed.prefix, fixed, layout)?;
        let filled = fill(&mut encoder);
        encoder.finish(filled)
    })
}

/// [`encode_tx_commit_direct`] with the bytes grouped in `scratch` (design
/// 26.4): the same record, the same announcement, parts, checks and errors,
/// the same bytes in the reservation after a success.
///
/// The record's fixed part, the message body, each account's fixed part
/// and every padding byte are staged in `scratch`, front to back, and
/// appended to the reservation in runs: before account data that
/// `grouping` streams, which then goes straight from `data` to the
/// reservation, and once at the end, after every check of the record has
/// passed. With [`TxCommitGrouping::ALL_PRIVATE`] the record is one append.
///
/// `scratch` is the caller's private memory, as it was left: it is never
/// cleared, read back or patched, and only the bytes this record writes
/// into it are appended. A run that does not fit what is left of it is
/// appended first; a part longer than all of it goes straight to the
/// reservation. Its length changes neither the bytes nor the outcome.
///
/// The prefix is `prefix`; `fixed.prefix` is not read. Everything else of
/// `fixed` is used as by [`encode_tx_commit_direct`].
///
/// On any error, an append refused at the end included, the reservation's
/// cursor is where it was on entry, the bytes of its incomplete word
/// included; nothing staged survives into another call. The caller can
/// encode again on the same reservation with the same `scratch`.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
pub fn encode_tx_commit_grouped<W, S, F>(
    reservation: &mut Reservation<'_, W, S>,
    scratch: &mut [u8],
    grouping: TxCommitGrouping,
    prefix: &FeedPrefix,
    fixed: &TxCommit,
    layout: &TxCommitLayout,
    fill: F,
) -> Result<usize, TxCommitDirectError>
where
    W: WordWrite,
    S: Store64,
    F: FnOnce(&mut TxCommitGrouped<'_, '_, W, S>) -> Result<(), TxCommitDirectError>,
{
    reservation.rollback_on_error(|reservation| {
        let group = Group {
            scratch,
            pending: 0,
            grouping,
        };
        let mut encoder = TxCommitDirect::begin(reservation, group, prefix, fixed, layout)?;
        let filled = fill(&mut encoder);
        encoder.finish(filled)
    })
}
