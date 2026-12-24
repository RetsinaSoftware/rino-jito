//! Typed, endian-explicit codecs for every record on the data rings (design
//! 5, 6.1, 15.3 to 15.5).
//!
//! # How bytes are read and written
//!
//! Nothing here touches shared memory. A decoder borrows a private, bounded
//! snapshot that the caller already copied out of a ring (the payload of a
//! [`crate::ring::RecordView`]) or received through the ABI; an encoder
//! writes into caller-provided scratch. Neither allocates.
//!
//! No struct is ever cast over bytes. Every scalar goes through
//! [`Reader`] and [`Writer`], which use `from_le_bytes` / `to_le_bytes` on
//! checked sub-slices and therefore do not depend on the alignment of the
//! slice. The `#[repr(C)]` structs below are plain values; each one is
//! declared together with its wire size and the wire offset of every field,
//! padding included, and both are asserted against the Rust layout at
//! compile time, so the declaration cannot drift from the bytes.
//!
//! # Exact body or ring payload
//!
//! Every body is 8-byte aligned and self-delimiting. A ring record is
//! 16-byte aligned, so a body read back from a ring may be followed by outer
//! record padding. Parsers take a [`Framing`]:
//!
//! - [`Framing::Exact`]: the slice is exactly the body (ABI calls, control
//!   frames, nested bodies).
//! - [`Framing::RingPayload`]: the slice is the payload of a ring record,
//!   exactly as a consumer copied it out. The record header is 16 bytes and
//!   records are 16-byte aligned, so the body is followed by exactly
//!   `(16 - body_len % 16) % 16` zero bytes: 8 after a body that is 8 mod
//!   16, none after a 16-aligned one. Missing padding, extra padding and
//!   non-zero padding are all rejected.
//!
//! Anything shorter is [`WireError::Truncated`], anything longer
//! [`WireError::TrailingBytes`]. An encoder returns the exact body length;
//! [`record_len`] gives the length of the ring record that carries it.
//!
//! Both framings are exact: they validate what a producer of this version
//! writes, and the golden, framing and encoder tests and our own producers'
//! tests use them ([`FeedRecord::parse_framed`], [`FeedRecord::parse_exact`]
//! and the `parse` of every concrete type).
//!
//! # What a module reads (design 28.2 item 5)
//!
//! Within a feed major the validator only adds record kinds, flag bits,
//! extension sections and fields after the end of a record's current body.
//! The default feed parse, [`FeedRecord::parse`] (and `abi::Record::parse`,
//! which calls it), is the module's reading of that rule at the outer
//! boundary of a feed record only:
//!
//! - an unknown kind is [`FeedItem::Unknown`] with the raw kind and payload,
//!   not an error, whatever the payload holds (empty, short, anything);
//! - a known kind is decoded exactly as the exact parse decodes it, every
//!   check inside the body included (nested `TxBody` length, extension
//!   sections tiling `ext_len` with unknown section kinds skipped, internal
//!   padding zero), and the bytes after the end of the body are ignored.
//!   `ignored_trailing` of [`FeedItem::Known`] says whether any were: it is
//!   `false` for at most the zero bytes that bring the body to a multiple
//!   of 16 (the ring padding, or none), `true` for a non-zero byte within
//!   that allowance or any byte beyond it.
//!
//! Nothing changes in what the validator reads from the runner (inject,
//! query and subscription requests, control frames): those keep their exact
//! framing.
//!
//! # What is validated
//!
//! Lengths, counts, nested lengths, alignment, key and account indexes, the
//! bounds the design states (inject transactions, query keys, subscription
//! keys) and flag combinations the design defines as contradictory. Reserved
//! and alignment padding must be zero and encoders always write it as zero.
//! Flag bits and code values the design does not assign are *not* rejected:
//! they are returned raw, and the typed accessors return `None` for them, so
//! the consumer of a record decides.

use crate::{
    access::{Store64, WordWrite},
    ring::{HEADER_BYTES, ProducerError, Reservation},
};

/// Why bytes are not a valid encoding, or why a value cannot be encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// The bytes end before the encoding does.
    Truncated,
    /// Bytes follow the encoding that the framing does not allow.
    TrailingBytes,
    /// Reserved or alignment padding is not zero.
    NonZeroPadding,
    /// A count is outside the bound the design states, or an encoder was
    /// given a different number of entries than it was told to expect.
    Count,
    /// A nested length contradicts the bytes or another length.
    Length,
    /// A key or account index points outside the key list.
    Index,
    /// Flags contradict each other or a length.
    Flags,
    /// The record kind is not one this ring carries.
    UnknownKind,
    /// Encoder: the output buffer is too small. Nothing useful was written.
    NoSpace,
    /// Encoder: a value does not fit the width of its wire field.
    TooLong,
    /// Encoder: the parts were supplied in the wrong order.
    Sequence,
}

/// How the slice given to a parser relates to the body. See the module docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    Exact,
    RingPayload,
}

/// Bytes needed after `len` to reach the next multiple of 8.
fn pad_to_8(len: usize) -> usize {
    len.wrapping_neg() % 8
}

fn len_of(value: u32) -> Result<usize, WireError> {
    usize::try_from(value).map_err(|_| WireError::Truncated)
}

/// Length of the ring record that carries a body of `body_len` bytes: the
/// record header plus the body, rounded up to the 16-byte record alignment.
pub fn record_len(body_len: usize) -> Option<u32> {
    let total = u64::try_from(body_len)
        .ok()?
        .checked_add(HEADER_BYTES)?
        .checked_next_multiple_of(16)?;
    u32::try_from(total).ok()
}

/// Checked little-endian cursor over private bytes. Alignment is relative to
/// the start of the slice it was created over.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes consumed so far.
    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// The unread bytes.
    pub fn rest(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }

    /// Splits off the next `len` bytes.
    pub fn bytes(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(len).ok_or(WireError::Truncated)?;
        let out = self.buf.get(self.pos..end).ok_or(WireError::Truncated)?;
        self.pos = end;
        Ok(out)
    }

    /// Copies the next `N` bytes.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        <[u8; N]>::try_from(self.bytes(N)?).map_err(|_| WireError::Truncated)
    }

    pub fn u8(&mut self) -> Result<u8, WireError> {
        Ok(u8::from_le_bytes(self.array()?))
    }

    pub fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// Consumes `len` bytes of padding, which must be zero.
    pub fn zeros(&mut self, len: usize) -> Result<(), WireError> {
        if self.bytes(len)?.iter().all(|byte| *byte == 0) {
            Ok(())
        } else {
            Err(WireError::NonZeroPadding)
        }
    }

    /// Consumes zero padding up to the next multiple of 8.
    pub fn align8(&mut self) -> Result<(), WireError> {
        self.zeros(pad_to_8(self.pos))
    }

    /// Checks what follows the body against the framing. The body is what
    /// was consumed so far: with [`Framing::Exact`] nothing may follow it,
    /// with [`Framing::RingPayload`] exactly the zero bytes that bring it to
    /// a multiple of 16 must follow, no fewer and no more.
    pub fn finish(self, framing: Framing) -> Result<(), WireError> {
        let rest = self.rest();
        let padding = match framing {
            Framing::Exact => 0,
            Framing::RingPayload => self.pos.wrapping_neg() % 16,
        };
        if rest.len() < padding {
            Err(WireError::Truncated)
        } else if rest.len() > padding {
            Err(WireError::TrailingBytes)
        } else if rest.iter().all(|byte| *byte == 0) {
            Ok(())
        } else {
            Err(WireError::NonZeroPadding)
        }
    }
}

/// Checked little-endian writer into caller-provided scratch. Alignment is
/// relative to the start of the slice it was created over.
#[derive(Debug)]
pub struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes written so far.
    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize) -> Result<&mut [u8], WireError> {
        let end = self.pos.checked_add(len).ok_or(WireError::NoSpace)?;
        let out = self.buf.get_mut(self.pos..end).ok_or(WireError::NoSpace)?;
        self.pos = end;
        Ok(out)
    }

    pub fn bytes(&mut self, src: &[u8]) -> Result<(), WireError> {
        self.take(src.len())?.copy_from_slice(src);
        Ok(())
    }

    pub fn u8(&mut self, value: u8) -> Result<(), WireError> {
        self.bytes(&value.to_le_bytes())
    }

    pub fn u16(&mut self, value: u16) -> Result<(), WireError> {
        self.bytes(&value.to_le_bytes())
    }

    pub fn u32(&mut self, value: u32) -> Result<(), WireError> {
        self.bytes(&value.to_le_bytes())
    }

    pub fn u64(&mut self, value: u64) -> Result<(), WireError> {
        self.bytes(&value.to_le_bytes())
    }

    /// Writes `len` zero bytes.
    pub fn zeros(&mut self, len: usize) -> Result<(), WireError> {
        self.take(len)?.fill(0);
        Ok(())
    }

    /// Writes zero padding up to the next multiple of 8.
    pub fn align8(&mut self) -> Result<(), WireError> {
        self.zeros(pad_to_8(self.pos))
    }

    /// A writer over `len` already written bytes at `start`, to fill in a
    /// part whose content is only known later.
    fn window(&mut self, start: usize, len: usize) -> Result<Writer<'_>, WireError> {
        let end = start.checked_add(len).ok_or(WireError::NoSpace)?;
        if end > self.pos {
            return Err(WireError::NoSpace);
        }
        Ok(Writer::new(
            self.buf.get_mut(start..end).ok_or(WireError::NoSpace)?,
        ))
    }

    /// Goes back to an earlier [`Writer::position`], discarding what was
    /// written after it. Used to undo an append that failed part-way, so the
    /// bytes before it stay a valid prefix.
    fn rewind(&mut self, position: usize) {
        if position <= self.pos {
            self.pos = position;
        }
    }

    /// Sets bits in an already written byte.
    fn or_at(&mut self, index: usize, mask: u8) -> Result<(), WireError> {
        if index >= self.pos {
            return Err(WireError::NoSpace);
        }
        let byte = self.buf.get_mut(index).ok_or(WireError::NoSpace)?;
        *byte |= mask;
        Ok(())
    }

    /// Total bytes written.
    pub fn finish(self) -> usize {
        self.pos
    }
}

/// A sequential destination of encoded bytes: the private [`Writer`], or a
/// ring reservation written directly ([`encode_account_write_direct`]).
/// Bytes only ever go to the end; alignment is relative to where the body
/// started. The fixed-layout encoders write through it, so both
/// destinations receive exactly the same bytes in the same order.
pub(crate) trait Sink {
    /// Bytes written to this body so far.
    fn position(&self) -> usize;
    /// Appends `src`.
    fn bytes(&mut self, src: &[u8]) -> Result<(), WireError>;
    /// Appends `len` zero bytes.
    fn zeros(&mut self, len: usize) -> Result<(), WireError>;

    /// Appends one little-endian `u8`: the bytes of [`Writer::u8`].
    #[inline(always)]
    fn u8(&mut self, value: u8) -> Result<(), WireError> {
        self.bytes(&value.to_le_bytes())
    }

    /// Appends one little-endian `u16`: the bytes of [`Writer::u16`].
    #[inline(always)]
    fn u16(&mut self, value: u16) -> Result<(), WireError> {
        self.bytes(&value.to_le_bytes())
    }

    /// Appends one little-endian `u32`: the bytes of [`Writer::u32`].
    #[inline(always)]
    fn u32(&mut self, value: u32) -> Result<(), WireError> {
        self.bytes(&value.to_le_bytes())
    }

    /// Appends one little-endian `u64`: the bytes of [`Writer::u64`].
    #[inline(always)]
    fn u64(&mut self, value: u64) -> Result<(), WireError> {
        self.bytes(&value.to_le_bytes())
    }
}

impl Sink for Writer<'_> {
    #[inline(always)]
    fn position(&self) -> usize {
        self.pos
    }

    #[inline(always)]
    fn bytes(&mut self, src: &[u8]) -> Result<(), WireError> {
        Writer::bytes(self, src)
    }

    #[inline(always)]
    fn zeros(&mut self, len: usize) -> Result<(), WireError> {
        Writer::zeros(self, len)
    }
}

/// Zero padding up to the next multiple of 8 of the body, on any sink.
#[inline(always)]
pub(crate) fn align8<K: Sink>(w: &mut K) -> Result<(), WireError> {
    w.zeros(pad_to_8(w.position()))
}

/// Why a direct encoder into a ring reservation failed. The reservation's
/// cursor is back where it was before the encoder ran: it can be written to
/// again, committed with what it held before, or dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectError {
    /// The value cannot be encoded, for the same reasons the slice encoder
    /// refuses it.
    Wire(WireError),
    /// The reservation refused an append: [`ProducerError::BadLength`] when
    /// the body does not fit what was reserved.
    Ring(ProducerError),
}

/// The direct sink: appends to a ring reservation, straight into the ring's
/// unpublished words. Positions count from where the body started.
struct Direct<'r, 'a, W, S> {
    reservation: &'r mut Reservation<'a, W, S>,
    start: usize,
    ring: Option<ProducerError>,
}

impl<'r, 'a, W: WordWrite, S: Store64> Direct<'r, 'a, W, S> {
    #[inline(always)]
    fn new(reservation: &'r mut Reservation<'a, W, S>) -> Self {
        let start = reservation.written();
        Self {
            reservation,
            start,
            ring: None,
        }
    }

    #[inline(always)]
    fn fail(&mut self, error: ProducerError) -> WireError {
        self.ring = Some(error);
        WireError::NoSpace
    }

    /// The error of a failed encode: the reservation's own, if it refused an
    /// append, otherwise the encoder's.
    #[inline(always)]
    fn error(&self, error: WireError) -> DirectError {
        match self.ring {
            Some(ring) => DirectError::Ring(ring),
            None => DirectError::Wire(error),
        }
    }
}

impl<W: WordWrite, S: Store64> Sink for Direct<'_, '_, W, S> {
    #[inline(always)]
    fn position(&self) -> usize {
        self.reservation.written().wrapping_sub(self.start)
    }

    #[inline(always)]
    fn bytes(&mut self, src: &[u8]) -> Result<(), WireError> {
        self.reservation
            .append(src)
            .map_err(|error| self.fail(error))
    }

    #[inline(always)]
    fn zeros(&mut self, len: usize) -> Result<(), WireError> {
        self.reservation
            .append_zeros(len)
            .map_err(|error| self.fail(error))
    }

    // The scalars go through the cursor's shift-and-OR merge instead of
    // a byte slice: the same little-endian bytes in the same place.
    #[inline(always)]
    fn u8(&mut self, value: u8) -> Result<(), WireError> {
        self.reservation
            .append_u8(value)
            .map_err(|error| self.fail(error))
    }

    #[inline(always)]
    fn u16(&mut self, value: u16) -> Result<(), WireError> {
        self.reservation
            .append_u16(value)
            .map_err(|error| self.fail(error))
    }

    #[inline(always)]
    fn u32(&mut self, value: u32) -> Result<(), WireError> {
        self.reservation
            .append_u32(value)
            .map_err(|error| self.fail(error))
    }

    #[inline(always)]
    fn u64(&mut self, value: u64) -> Result<(), WireError> {
        self.reservation
            .append_u64(value)
            .map_err(|error| self.fail(error))
    }
}

/// One wire field: its all-zero value and its little-endian codec.
pub(crate) trait Field: Sized {
    const ZERO: Self;
    fn get(r: &mut Reader<'_>) -> Result<Self, WireError>;
    fn put<K: Sink>(&self, w: &mut K) -> Result<(), WireError>;
}

macro_rules! scalar_field {
    ($($ty:ident),+) => {$(
        impl Field for $ty {
            const ZERO: Self = 0;

            fn get(r: &mut Reader<'_>) -> Result<Self, WireError> {
                r.$ty()
            }

            // The same bytes `Writer::$ty` writes, on any sink.
            #[inline(always)]
            fn put<K: Sink>(&self, w: &mut K) -> Result<(), WireError> {
                Sink::$ty(w, *self)
            }
        }
    )+};
}

scalar_field!(u8, u16, u32, u64);

impl<const N: usize> Field for [u8; N] {
    const ZERO: Self = [0; N];

    fn get(r: &mut Reader<'_>) -> Result<Self, WireError> {
        r.array()
    }

    #[inline(always)]
    fn put<K: Sink>(&self, w: &mut K) -> Result<(), WireError> {
        w.bytes(self)
    }
}

/// `N` reserved bytes. Always written as zero; a decoder rejects anything
/// else. It cannot hold another value.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pad<const N: usize>([u8; N]);

impl<const N: usize> Pad<N> {
    pub const ZERO: Self = Self([0; N]);
}

impl<const N: usize> Default for Pad<N> {
    fn default() -> Self {
        Self::ZERO
    }
}

impl<const N: usize> Field for Pad<N> {
    const ZERO: Self = Self([0; N]);

    fn get(r: &mut Reader<'_>) -> Result<Self, WireError> {
        r.zeros(N)?;
        Ok(Self::ZERO)
    }

    #[inline(always)]
    fn put<K: Sink>(&self, w: &mut K) -> Result<(), WireError> {
        w.zeros(N)
    }
}

/// Declares a fixed wire layout: a `#[repr(C)]` value struct, its wire size,
/// the wire offset of every field (asserted against the Rust layout), an
/// all-zero constant and field-by-field little-endian `read` / `write`.
macro_rules! wire_struct {
    (
        $(#[$meta:meta])*
        pub struct $name:ident [$size:literal] {
            $( $(#[$fmeta:meta])* $off:literal => $field:ident : $ty:ty ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[repr(C)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name {
            $( $(#[$fmeta])* pub $field: $ty, )+
        }

        const _: () = {
            assert!(core::mem::size_of::<$name>() == $size);
            $( assert!(core::mem::offset_of!($name, $field) == $off); )+
        };

        impl $name {
            /// Encoded size in bytes.
            pub const SIZE: usize = $size;
            /// Every field zero.
            pub const ZERO: Self = Self {
                $( $field: <$ty as $crate::wire::Field>::ZERO, )+
            };

            /// Reads the fields in wire order. Padding must be zero.
            pub fn read(r: &mut $crate::wire::Reader<'_>) -> Result<Self, $crate::wire::WireError> {
                Ok(Self {
                    $( $field: <$ty as $crate::wire::Field>::get(r)?, )+
                })
            }

            /// Writes the fields in wire order. Padding is written as zero.
            pub fn write(
                &self,
                w: &mut $crate::wire::Writer<'_>,
            ) -> Result<(), $crate::wire::WireError> {
                self.write_to(w)
            }

            /// [`Self::write`] on any sequential sink.
            #[inline(always)]
            pub(crate) fn write_to<K: $crate::wire::Sink>(
                &self,
                w: &mut K,
            ) -> Result<(), $crate::wire::WireError> {
                $( $crate::wire::Field::put(&self.$field, w)?; )+
                Ok(())
            }
        }

        impl $crate::wire::Field for $name {
            const ZERO: Self = <$name>::ZERO;

            fn get(r: &mut $crate::wire::Reader<'_>) -> Result<Self, $crate::wire::WireError> {
                Self::read(r)
            }

            #[inline(always)]
            fn put<K: $crate::wire::Sink>(
                &self,
                w: &mut K,
            ) -> Result<(), $crate::wire::WireError> {
                self.write_to(w)
            }
        }
    };
}

/// Gives a record that consists of one fixed struct its `parse` and
/// `encode`.
macro_rules! fixed_record {
    ($name:ident) => {
        impl $name {
            /// Parses the record body; see [`crate::wire::Framing`].
            pub fn parse(
                bytes: &[u8],
                framing: $crate::wire::Framing,
            ) -> Result<Self, $crate::wire::WireError> {
                let mut r = $crate::wire::Reader::new(bytes);
                let value = Self::read(&mut r)?;
                r.finish(framing)?;
                Ok(value)
            }

            /// Encodes the exact body into `out` and returns its length.
            pub fn encode(&self, out: &mut [u8]) -> Result<usize, $crate::wire::WireError> {
                let mut w = $crate::wire::Writer::new(out);
                self.write(&mut w)?;
                Ok(w.finish())
            }
        }
    };
}

/// Declares the assigned values of a code field. Unassigned values stay
/// representable as the raw integer.
macro_rules! wire_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident : $repr:ident {
            $( $(#[$vmeta:meta])* $variant:ident = $value:literal ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[repr($repr)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name {
            $( $(#[$vmeta])* $variant = $value, )+
        }

        impl $name {
            /// The assigned value, or `None` for one the design does not
            /// define.
            pub const fn from_wire(value: $repr) -> Option<Self> {
                match value {
                    $( $value => Some(Self::$variant), )+
                    _ => None,
                }
            }

            pub const fn to_wire(self) -> $repr {
                match self {
                    $( Self::$variant => $value, )+
                }
            }
        }
    };
}

mod feed;
mod request;
mod tx;

#[cfg(all(test, not(loom)))]
mod tests;

pub use {
    crate::layout::{
        KIND_GATE_DECISION, KIND_GET_ACCOUNTS, KIND_GET_BANKS, KIND_GET_CHANGED_ACCOUNTS,
        KIND_INJECT_REQUEST,
    },
    feed::*,
    request::*,
    tx::*,
};

/// A list of 32-byte keys inside a validated record.
#[derive(Clone, Copy, Debug)]
pub struct Keys<'a>(&'a [u8]);

impl<'a> Keys<'a> {
    /// `bytes` must be a whole number of keys; the parsers guarantee it.
    fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    fn chunks(&self) -> &'a [[u8; 32]] {
        self.0.as_chunks::<32>().0
    }

    pub fn len(&self) -> usize {
        self.chunks().len()
    }

    pub fn is_empty(&self) -> bool {
        self.chunks().is_empty()
    }

    pub fn get(&self, index: usize) -> Option<&'a [u8; 32]> {
        self.chunks().get(index)
    }

    pub fn iter(&self) -> impl Iterator<Item = &'a [u8; 32]> + 'a {
        self.chunks().iter()
    }
}

/// Byte length of `count` keys.
fn key_bytes(count: u32) -> Result<usize, WireError> {
    len_of(count)?.checked_mul(32).ok_or(WireError::Truncated)
}
