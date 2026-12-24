//! `TX_COMMIT`, `DESHRED_TX` and the parts they share with other records:
//! `TxBody`, `AccountWrite` and extension sections (design 5.1, 15.5).

use {
    super::{
        Direct, DirectError, Framing, Keys, Pad, Reader, Sink, WireError, Writer, align8,
        feed::FeedPrefix, key_bytes, len_of, pad_to_8,
    },
    crate::{
        access::{Store64, WordWrite},
        ring::Reservation,
    },
};

/// `TxCommit::tx_flags`: bits 0-2 are the origin, see [`Origin`].
pub const TX_ORIGIN_MASK: u8 = 0x07;
/// Not every stored account of the transaction is in the record.
pub const TX_WRITES_TRUNCATED: u8 = 1 << 3;
/// Extension sections follow the writes (`ext_len != 0`).
pub const TX_HAS_EXT: u8 = 1 << 4;
/// The message body could not be encoded; `body_len` is 0.
pub const TX_BODY_OMITTED: u8 = 1 << 5;

/// `TxCommit::tx_index` when the position in the block is not known.
pub const TX_INDEX_UNKNOWN: u32 = u32::MAX;
/// `TxCommit::err_ix` when the error is not an instruction error.
pub const ERR_IX_NONE: u8 = 0xFF;

/// `AccountWrite::acct_flags`.
pub const ACCT_EXECUTABLE: u32 = 1 << 0;
/// `copied_len < data_len`: the account alone exceeds `max_account_bytes`.
pub const ACCT_DATA_TRUNCATED: u32 = 1 << 1;
/// Query replies only: the account does not exist in the bank. It carries
/// no data bytes (`copied_len` is 0); the flag alone says nothing about
/// `lamports`. A transaction write or a standalone write with this flag is
/// rejected.
pub const ACCT_MISSING: u32 = 1 << 2;
/// `lamports == 0`, and no data bytes follow (`copied_len` is 0): the data
/// of a closed account is not copied. As for every short copy, a non-zero
/// `data_len` then needs `ACCT_DATA_OMITTED` or `ACCT_DATA_TRUNCATED`.
pub const ACCT_CLOSED: u32 = 1 << 3;
/// Not selected by the subscription: `copied_len` is 0.
pub const ACCT_DATA_OMITTED: u32 = 1 << 4;

wire_enum! {
    /// Who committed the transaction (`tx_flags` bits 0-2).
    pub enum Origin: u8 {
        ReplayOrOther = 0,
        LeaderBanking = 1,
        LeaderBundle = 2,
        MevInject = 3,
    }
}

wire_enum! {
    /// `TxBody::version`.
    pub enum TxVersion: u8 {
        Legacy = 0,
        V0 = 1,
        V1 = 2,
    }
}

wire_struct! {
    /// Fixed part of a `TX_COMMIT` record, prefix included. `num_writes`,
    /// `body_len`, `ext_len` and the `HAS_EXT` / `BODY_OMITTED` flag bits
    /// are filled in by [`TxCommitEncoder`].
    pub struct TxCommit [144] {
        0 => prefix: FeedPrefix,
        32 => signature: [u8; 64],
        96 => fee: u64,
        104 => compute_units: u64,
        /// Micro-lamports, 0 if none.
        112 => compute_unit_price: u64,
        /// Position in the block, or [`TX_INDEX_UNKNOWN`].
        120 => tx_index: u32,
        /// 0 ok, else the `TransactionError` discriminant + 1.
        124 => err_code: u32,
        /// Instruction index for an instruction error, else [`ERR_IX_NONE`].
        128 => err_ix: u8,
        129 => tx_flags: u8,
        130 => num_writes: u16,
        /// Exact encoded `TxBody` length, excluding record padding.
        132 => body_len: u32,
        /// Custom program error code, if any.
        136 => err_custom: u32,
        /// Bytes of extension sections after the writes.
        140 => ext_len: u32,
    }
}

impl TxCommit {
    /// The assigned origin, or `None` for the unassigned values 4 to 7.
    pub fn origin(&self) -> Option<Origin> {
        Origin::from_wire(self.tx_flags & TX_ORIGIN_MASK)
    }

    pub fn writes_truncated(&self) -> bool {
        self.tx_flags & TX_WRITES_TRUNCATED != 0
    }

    pub fn has_ext(&self) -> bool {
        self.tx_flags & TX_HAS_EXT != 0
    }

    pub fn body_omitted(&self) -> bool {
        self.tx_flags & TX_BODY_OMITTED != 0
    }

    pub fn is_ok(&self) -> bool {
        self.err_code == 0
    }
}

wire_struct! {
    /// Fixed part of a `TxBody`: 48 bytes, key 0 follows at offset 48. Then
    /// the keys (static, loaded writable, loaded read-only), the lookup
    /// table keys, the LSB-first writable bitmap padded to 8 and the
    /// instructions, each padded to 8.
    pub struct TxBody [48] {
        0 => recent_blockhash: [u8; 32],
        /// See [`TxVersion`].
        32 => version: u8,
        33 => num_signers: u8,
        34 => num_lookup_tables: u8,
        35 => _pad: Pad<1>,
        36 => num_static_keys: u16,
        38 => num_loaded_writable: u16,
        40 => num_loaded_readonly: u16,
        42 => num_instructions: u16,
        44 => _pad2: Pad<4>,
    }
}

impl TxBody {
    /// The signers are the first static keys, so there are never more of
    /// them. Checked by the body parser and the body encoder.
    fn check(&self) -> Result<(), WireError> {
        if u16::from(self.num_signers) > self.num_static_keys {
            return Err(WireError::Count);
        }
        Ok(())
    }

    /// Static plus loaded keys: the range instruction indexes refer to.
    pub fn num_keys(&self) -> u32 {
        u32::from(self.num_static_keys)
            .saturating_add(u32::from(self.num_loaded_writable))
            .saturating_add(u32::from(self.num_loaded_readonly))
    }

    pub fn tx_version(&self) -> Option<TxVersion> {
        TxVersion::from_wire(self.version)
    }
}

wire_struct! {
    /// Header of one instruction; `num_accounts` LE `u16` indexes and
    /// `data_len` data bytes follow, padded to 8.
    pub struct InstructionHeader [8] {
        0 => program_index: u16,
        2 => num_accounts: u16,
        4 => data_len: u32,
    }
}

wire_struct! {
    /// Fixed part of an account: `copied_len` data bytes follow, padded to 8.
    pub struct AccountWrite [88] {
        0 => pubkey: [u8; 32],
        32 => owner: [u8; 32],
        64 => lamports: u64,
        /// Real length of the account data.
        72 => data_len: u32,
        /// Data bytes that follow. Filled in by the encoders.
        76 => copied_len: u32,
        80 => acct_flags: u32,
        84 => _pad: Pad<4>,
    }
}

/// What an account is part of. `ACCT_MISSING` is a query-reply flag only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AccountContext {
    /// A transaction write or a standalone write.
    Stored,
    /// An entry of a `QUERY_REPLY`.
    QueryReply,
}

impl AccountWrite {
    pub fn executable(&self) -> bool {
        self.acct_flags & ACCT_EXECUTABLE != 0
    }

    pub fn data_truncated(&self) -> bool {
        self.acct_flags & ACCT_DATA_TRUNCATED != 0
    }

    pub fn missing(&self) -> bool {
        self.acct_flags & ACCT_MISSING != 0
    }

    pub fn closed(&self) -> bool {
        self.acct_flags & ACCT_CLOSED != 0
    }

    pub fn data_omitted(&self) -> bool {
        self.acct_flags & ACCT_DATA_OMITTED != 0
    }

    /// Whether the copied bytes are the whole account data.
    pub fn data_complete(&self) -> bool {
        self.copied_len == self.data_len
    }

    /// The length rules of 5.1: never more copied than there is; an omitted
    /// account copies nothing; a short copy is flagged as truncated or
    /// omitted, and a truncated one is in fact short. The flag rules of
    /// 17.2: a missing or closed account carries no data bytes, a closed
    /// one has no lamports, and only a query reply has missing accounts.
    /// Bits without a meaning in v1 are not looked at.
    fn check(&self, context: AccountContext) -> Result<(), WireError> {
        if self.copied_len > self.data_len {
            return Err(WireError::Length);
        }
        let short = self.copied_len < self.data_len;
        let absent = self.missing() || self.closed();
        let consistent = (!self.data_omitted() || self.copied_len == 0)
            && (!self.data_truncated() || short)
            && (!short || self.data_truncated() || self.data_omitted())
            && (!absent || self.copied_len == 0)
            && (!self.closed() || self.lamports == 0)
            && (!self.missing() || context == AccountContext::QueryReply);
        if consistent {
            Ok(())
        } else {
            Err(WireError::Flags)
        }
    }

    /// Encoded length of an account with `copied` data bytes.
    pub fn encoded_len(copied: usize) -> Option<usize> {
        Self::SIZE.checked_add(copied)?.checked_next_multiple_of(8)
    }

    /// Writes the account of a transaction write or a standalone write,
    /// followed by `data` and its padding. `copied_len` is set to
    /// `data.len()`. Refused: flags that contradict the lengths,
    /// `ACCT_MISSING` (a query-reply flag), and `ACCT_CLOSED` with data
    /// bytes or with lamports.
    pub fn write_with_data(&self, w: &mut Writer<'_>, data: &[u8]) -> Result<(), WireError> {
        self.write_in(w, data, AccountContext::Stored)
    }

    /// [`AccountWrite::write_with_data`] with the rules of `context`, on any
    /// sequential sink: the private [`Writer`] or a ring reservation written
    /// directly. This is the one account encoder. `copied_len` is recomputed
    /// from `data`, and the length and flag checks of
    /// [`AccountWrite::check`] run before any of this account's bytes are
    /// written, so every destination refuses the same accounts and receives
    /// the same bytes.
    #[inline(always)]
    pub(super) fn write_in<K: Sink>(
        &self,
        w: &mut K,
        data: &[u8],
        context: AccountContext,
    ) -> Result<(), WireError> {
        let mut fixed = *self;
        fixed.copied_len = u32::try_from(data.len()).map_err(|_| WireError::TooLong)?;
        fixed.check(context)?;
        fixed.write_to(w)?;
        w.bytes(data)?;
        align8(w)
    }
}

/// One account inside a validated record.
#[derive(Clone, Copy, Debug)]
pub struct AccountWriteView<'a> {
    pub fixed: AccountWrite,
    data: &'a [u8],
}

impl<'a> AccountWriteView<'a> {
    /// Reads one account of a transaction or a standalone write, its data
    /// and its padding. `ACCT_MISSING` is rejected here: it is valid in a
    /// query reply only, which [`super::QueryReplyView`] reads.
    pub fn read(r: &mut Reader<'a>) -> Result<Self, WireError> {
        Self::read_in(r, AccountContext::Stored)
    }

    /// [`AccountWriteView::read`] with the rules of `context`.
    pub(super) fn read_in(r: &mut Reader<'a>, context: AccountContext) -> Result<Self, WireError> {
        let fixed = AccountWrite::read(r)?;
        fixed.check(context)?;
        let data = r.bytes(len_of(fixed.copied_len)?)?;
        r.align8()?;
        Ok(Self { fixed, data })
    }

    /// The copied data: `copied_len` bytes, which is all of the account only
    /// if [`AccountWrite::data_complete`].
    pub fn data(&self) -> &'a [u8] {
        self.data
    }
}

/// Iterator over the accounts of a validated record.
#[derive(Clone, Debug)]
pub struct AccountWrites<'a> {
    r: Reader<'a>,
    left: u16,
    context: AccountContext,
}

impl<'a> AccountWrites<'a> {
    /// Validates `count` accounts at the reader under the rules of
    /// `context` and returns an iterator over exactly those bytes.
    pub(super) fn read(
        r: &mut Reader<'a>,
        count: u16,
        context: AccountContext,
    ) -> Result<Self, WireError> {
        let start = *r;
        for _ in 0..count {
            AccountWriteView::read_in(r, context)?;
        }
        let len = r
            .position()
            .checked_sub(start.position())
            .ok_or(WireError::Length)?;
        let bytes = start.rest().get(..len).ok_or(WireError::Length)?;
        Ok(Self {
            r: Reader::new(bytes),
            left: count,
            context,
        })
    }
}

impl<'a> Iterator for AccountWrites<'a> {
    type Item = AccountWriteView<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        self.left = self.left.checked_sub(1)?;
        AccountWriteView::read_in(&mut self.r, self.context).ok()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = usize::from(self.left);
        (left, Some(left))
    }
}

/// The account indexes of one instruction.
#[derive(Clone, Copy, Debug)]
pub struct AccountIndexes<'a>(&'a [u8]);

impl<'a> AccountIndexes<'a> {
    fn chunks(&self) -> &'a [[u8; 2]] {
        self.0.as_chunks::<2>().0
    }

    pub fn len(&self) -> usize {
        self.chunks().len()
    }

    pub fn is_empty(&self) -> bool {
        self.chunks().is_empty()
    }

    pub fn get(&self, index: usize) -> Option<u16> {
        self.chunks()
            .get(index)
            .map(|pair| u16::from_le_bytes(*pair))
    }

    pub fn iter(&self) -> impl Iterator<Item = u16> + 'a {
        self.chunks().iter().map(|pair| u16::from_le_bytes(*pair))
    }
}

/// One instruction of a validated `TxBody`. Its indexes are within the key
/// list.
#[derive(Clone, Copy, Debug)]
pub struct InstructionView<'a> {
    pub program_index: u16,
    pub accounts: AccountIndexes<'a>,
    pub data: &'a [u8],
}

impl<'a> InstructionView<'a> {
    fn read(r: &mut Reader<'a>, num_keys: u32) -> Result<Self, WireError> {
        let header = InstructionHeader::read(r)?;
        if u32::from(header.program_index) >= num_keys {
            return Err(WireError::Index);
        }
        let index_bytes = usize::from(header.num_accounts)
            .checked_mul(2)
            .ok_or(WireError::Truncated)?;
        let accounts = AccountIndexes(r.bytes(index_bytes)?);
        if accounts.iter().any(|index| u32::from(index) >= num_keys) {
            return Err(WireError::Index);
        }
        let data = r.bytes(len_of(header.data_len)?)?;
        r.align8()?;
        Ok(Self {
            program_index: header.program_index,
            accounts,
            data,
        })
    }
}

/// Iterator over the instructions of a validated `TxBody`.
#[derive(Clone, Debug)]
pub struct Instructions<'a> {
    r: Reader<'a>,
    left: u16,
    num_keys: u32,
}

impl<'a> Iterator for Instructions<'a> {
    type Item = InstructionView<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        self.left = self.left.checked_sub(1)?;
        InstructionView::read(&mut self.r, self.num_keys).ok()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = usize::from(self.left);
        (left, Some(left))
    }
}

/// A validated `TxBody`: the resolved message as the runtime saw it.
#[derive(Clone, Copy, Debug)]
pub struct TxBodyView<'a> {
    pub fixed: TxBody,
    keys: &'a [u8],
    lookup_table_keys: &'a [u8],
    bitmap: &'a [u8],
    instructions: &'a [u8],
}

impl<'a> TxBodyView<'a> {
    /// Parses exactly `body_len` bytes: `body` must end where the last
    /// instruction's padding ends. More signers than static keys are
    /// rejected with [`WireError::Count`].
    pub fn parse(body: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(body);
        let fixed = TxBody::read(&mut r)?;
        fixed.check()?;
        let num_keys = fixed.num_keys();
        let keys = r.bytes(key_bytes(num_keys)?)?;
        let lookup_table_keys = r.bytes(key_bytes(u32::from(fixed.num_lookup_tables))?)?;
        let bitmap = r.bytes(len_of(num_keys.div_ceil(8))?)?;
        // Bits past the last key are padding.
        let spare = bitmap
            .last()
            .and_then(|last| last.checked_shr(num_keys % 8))
            .unwrap_or(0);
        if num_keys % 8 != 0 && spare != 0 {
            return Err(WireError::NonZeroPadding);
        }
        r.align8()?;
        let instructions = r.rest();
        for _ in 0..fixed.num_instructions {
            InstructionView::read(&mut r, num_keys)?;
        }
        r.finish(Framing::Exact)?;
        Ok(Self {
            fixed,
            keys,
            lookup_table_keys,
            bitmap,
            instructions,
        })
    }

    /// All account keys: static, then loaded writable, then loaded
    /// read-only. Instruction indexes refer to this list.
    pub fn keys(&self) -> Keys<'a> {
        Keys::new(self.keys)
    }

    pub fn lookup_table_keys(&self) -> Keys<'a> {
        Keys::new(self.lookup_table_keys)
    }

    /// Whether key `index` is writable; `None` if there is no such key.
    pub fn is_writable(&self, index: usize) -> Option<bool> {
        if index >= self.keys().len() {
            return None;
        }
        let byte = self.bitmap.get(index / 8)?;
        let bit = u32::try_from(index % 8).ok()?;
        Some((byte.checked_shr(bit)? & 1) == 1)
    }

    pub fn instructions(&self) -> Instructions<'a> {
        Instructions {
            r: Reader::new(self.instructions),
            left: self.fixed.num_instructions,
            num_keys: self.fixed.num_keys(),
        }
    }
}

/// Streaming encoder of a `TxBody`. The counts are given up front in the
/// [`TxBody`]; then exactly that many keys, lookup table keys and
/// instructions are supplied, in this order.
#[derive(Debug)]
pub struct TxBodyEncoder<'w, 'a> {
    w: &'w mut Writer<'a>,
    start: usize,
    num_keys: u32,
    num_lookup_tables: u32,
    num_instructions: u16,
    keys_at: usize,
    lookups_at: usize,
    bitmap_at: usize,
    keys: u32,
    lookups: u32,
    instructions: u16,
}

impl<'w, 'a> TxBodyEncoder<'w, 'a> {
    /// Writes the fixed part and reserves the key, lookup key and bitmap
    /// areas (zeroed), so that a missing buffer shows up at once. More
    /// signers than static keys are refused with [`WireError::Count`]
    /// before anything is written.
    fn begin(w: &'w mut Writer<'a>, fixed: &TxBody) -> Result<Self, WireError> {
        fixed.check()?;
        let start = w.position();
        fixed.write(w)?;
        let num_keys = fixed.num_keys();
        let num_lookup_tables = u32::from(fixed.num_lookup_tables);
        let keys_at = w.position();
        w.zeros(key_bytes(num_keys).map_err(|_| WireError::NoSpace)?)?;
        let lookups_at = w.position();
        w.zeros(key_bytes(num_lookup_tables).map_err(|_| WireError::NoSpace)?)?;
        let bitmap_at = w.position();
        w.zeros(len_of(num_keys.div_ceil(8)).map_err(|_| WireError::NoSpace)?)?;
        // Relative to the body, which itself starts 8-aligned in its record.
        let body_len = w.position().checked_sub(start).ok_or(WireError::Sequence)?;
        w.zeros(pad_to_8(body_len))?;
        Ok(Self {
            w,
            start,
            num_keys,
            num_lookup_tables,
            num_instructions: fixed.num_instructions,
            keys_at,
            lookups_at,
            bitmap_at,
            keys: 0,
            lookups: 0,
            instructions: 0,
        })
    }

    fn slot(base: usize, index: u32) -> Result<usize, WireError> {
        key_bytes(index)
            .ok()
            .and_then(|offset| base.checked_add(offset))
            .ok_or(WireError::NoSpace)
    }

    /// The next account key (static, then loaded writable, then loaded
    /// read-only) and whether the runtime treats it as writable.
    pub fn key(&mut self, key: &[u8; 32], writable: bool) -> Result<(), WireError> {
        if self.keys >= self.num_keys {
            return Err(WireError::Count);
        }
        let at = Self::slot(self.keys_at, self.keys)?;
        self.w.window(at, 32)?.bytes(key)?;
        if writable {
            let byte = len_of(self.keys / 8)
                .ok()
                .and_then(|offset| self.bitmap_at.checked_add(offset))
                .ok_or(WireError::NoSpace)?;
            let mask = 1u8.checked_shl(self.keys % 8).ok_or(WireError::NoSpace)?;
            self.w.or_at(byte, mask)?;
        }
        self.keys = self.keys.saturating_add(1);
        Ok(())
    }

    /// The next address lookup table key.
    pub fn lookup_table_key(&mut self, key: &[u8; 32]) -> Result<(), WireError> {
        if self.lookups >= self.num_lookup_tables {
            return Err(WireError::Count);
        }
        let at = Self::slot(self.lookups_at, self.lookups)?;
        self.w.window(at, 32)?.bytes(key)?;
        self.lookups = self.lookups.saturating_add(1);
        Ok(())
    }

    /// The next instruction. All keys must have been supplied; indexes must
    /// be within the key list.
    ///
    /// On any error, also one that `accounts` only reveals after some
    /// indexes were written, the writer is rewound to where it was before
    /// the call and the instruction does not count: the encoded prefix is
    /// unchanged, and the instruction can be supplied again.
    pub fn instruction<I>(
        &mut self,
        program_index: u16,
        accounts: I,
        data: &[u8],
    ) -> Result<(), WireError>
    where
        I: IntoIterator<Item = u16>,
    {
        if self.keys != self.num_keys || self.lookups != self.num_lookup_tables {
            return Err(WireError::Sequence);
        }
        if self.instructions >= self.num_instructions {
            return Err(WireError::Count);
        }
        if u32::from(program_index) >= self.num_keys {
            return Err(WireError::Index);
        }
        let data_len = u32::try_from(data.len()).map_err(|_| WireError::TooLong)?;
        let checkpoint = self.w.position();
        if let Err(error) = self.append_instruction(program_index, accounts, data, data_len) {
            self.w.rewind(checkpoint);
            return Err(error);
        }
        self.instructions = self.instructions.saturating_add(1);
        Ok(())
    }

    /// Header, indexes, data and padding of one instruction, in one pass.
    /// The caller rewinds the writer on an error.
    fn append_instruction<I>(
        &mut self,
        program_index: u16,
        accounts: I,
        data: &[u8],
        data_len: u32,
    ) -> Result<(), WireError>
    where
        I: IntoIterator<Item = u16>,
    {
        let header_at = self.w.position();
        self.w.zeros(InstructionHeader::SIZE)?;
        let mut num_accounts = 0u16;
        for index in accounts {
            if u32::from(index) >= self.num_keys {
                return Err(WireError::Index);
            }
            num_accounts = num_accounts.checked_add(1).ok_or(WireError::TooLong)?;
            self.w.u16(index)?;
        }
        self.w.bytes(data)?;
        let body_len = self
            .w
            .position()
            .checked_sub(self.start)
            .ok_or(WireError::Sequence)?;
        self.w.zeros(pad_to_8(body_len))?;
        let header = InstructionHeader {
            program_index,
            num_accounts,
            data_len,
        };
        header.write(&mut self.w.window(header_at, InstructionHeader::SIZE)?)
    }

    /// Checks that everything announced was supplied; returns `body_len`.
    fn finish(self) -> Result<u32, WireError> {
        if self.keys != self.num_keys
            || self.lookups != self.num_lookup_tables
            || self.instructions != self.num_instructions
        {
            return Err(WireError::Count);
        }
        let len = self
            .w
            .position()
            .checked_sub(self.start)
            .ok_or(WireError::Sequence)?;
        u32::try_from(len).map_err(|_| WireError::TooLong)
    }
}

wire_struct! {
    /// Header of an extension section; `len` bytes follow, padded to 8.
    /// `len` excludes this header and the padding.
    pub struct ExtSectionHeader [8] {
        0 => section_kind: u16,
        2 => _pad: Pad<2>,
        4 => len: u32,
    }
}

/// One extension section. No kind is assigned in v1: a reader skips the
/// kinds it does not know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtSection<'a> {
    pub section_kind: u16,
    pub data: &'a [u8],
}

impl<'a> ExtSection<'a> {
    fn read(r: &mut Reader<'a>) -> Result<Self, WireError> {
        let header = ExtSectionHeader::read(r)?;
        let data = r.bytes(len_of(header.len)?)?;
        r.align8()?;
        Ok(Self {
            section_kind: header.section_kind,
            data,
        })
    }
}

/// Iterator over the extension sections of a validated record.
#[derive(Clone, Debug)]
pub struct ExtSections<'a> {
    r: Reader<'a>,
}

impl<'a> ExtSections<'a> {
    /// Validates that the sections fill `bytes` exactly.
    fn parse(bytes: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        while r.remaining() != 0 {
            ExtSection::read(&mut r)?;
        }
        Ok(Self {
            r: Reader::new(bytes),
        })
    }
}

impl<'a> Iterator for ExtSections<'a> {
    type Item = ExtSection<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.r.remaining() == 0 {
            return None;
        }
        ExtSection::read(&mut self.r).ok()
    }
}

/// A validated `TX_COMMIT` record.
#[derive(Clone, Debug)]
pub struct TxCommitView<'a> {
    pub fixed: TxCommit,
    body: Option<TxBodyView<'a>>,
    writes: AccountWrites<'a>,
    ext: ExtSections<'a>,
}

impl<'a> TxCommitView<'a> {
    /// Parses and validates the whole record: the fixed part, the body
    /// unless `BODY_OMITTED`, `num_writes` accounts and `ext_len` bytes of
    /// extension sections.
    pub fn parse(bytes: &'a [u8], framing: Framing) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let value = Self::decode(&mut r)?;
        r.finish(framing)?;
        Ok(value)
    }

    /// The body and every check inside it, from the start of `r`; what
    /// follows the extension sections is the caller's.
    pub(super) fn decode(r: &mut Reader<'a>) -> Result<Self, WireError> {
        let fixed = TxCommit::read(r)?;
        // `HAS_EXT` and `ext_len`, `BODY_OMITTED` and `body_len` say the
        // same thing twice; they must agree.
        if fixed.has_ext() != (fixed.ext_len != 0) || (fixed.body_omitted() && fixed.body_len != 0)
        {
            return Err(WireError::Flags);
        }
        let body = if fixed.body_omitted() {
            None
        } else {
            Some(TxBodyView::parse(r.bytes(len_of(fixed.body_len)?)?)?)
        };
        r.align8()?;
        let writes = AccountWrites::read(r, fixed.num_writes, AccountContext::Stored)?;
        let ext = ExtSections::parse(r.bytes(len_of(fixed.ext_len)?)?)?;
        Ok(Self {
            fixed,
            body,
            writes,
            ext,
        })
    }

    /// The message, unless the record has `BODY_OMITTED`.
    pub fn body(&self) -> Option<&TxBodyView<'a>> {
        self.body.as_ref()
    }

    /// The stored accounts in the record: all of the transaction's unless
    /// `WRITES_TRUNCATED`.
    pub fn writes(&self) -> AccountWrites<'a> {
        self.writes.clone()
    }

    pub fn ext_sections(&self) -> ExtSections<'a> {
        self.ext.clone()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Body,
    Writes,
    Ext,
}

/// Streaming, allocation-free encoder of a `TX_COMMIT` record into caller
/// scratch: optionally the body, then the accounts, then extension
/// sections, then [`TxCommitEncoder::finish`], which fills in the counts,
/// lengths and derived flag bits.
///
/// Every append is all or nothing. If [`TxCommitEncoder::body`],
/// [`TxCommitEncoder::write`] or [`TxCommitEncoder::ext_section`] returns an
/// error, whatever it wrote is discarded and the encoder is exactly as it
/// was before the call, so the record can still be finished from the valid
/// prefix: without the body (`BODY_OMITTED`), without the account
/// ([`TxCommitEncoder::mark_writes_truncated`]) or without the section.
#[derive(Debug)]
pub struct TxCommitEncoder<'a> {
    w: Writer<'a>,
    fixed: TxCommit,
    stage: Stage,
    has_body: bool,
    body_len: u32,
    num_writes: u16,
    ext_at: Option<usize>,
}

impl<'a> TxCommitEncoder<'a> {
    /// `fixed` supplies the prefix and the scalar fields; its `num_writes`,
    /// `body_len`, `ext_len` and the `HAS_EXT` / `BODY_OMITTED` bits are
    /// ignored and derived from what is appended.
    pub fn new(out: &'a mut [u8], fixed: &TxCommit) -> Result<Self, WireError> {
        let mut w = Writer::new(out);
        w.zeros(TxCommit::SIZE)?;
        Ok(Self {
            w,
            fixed: *fixed,
            stage: Stage::Body,
            has_body: false,
            body_len: 0,
            num_writes: 0,
            ext_at: None,
        })
    }

    /// Bytes still free in the output.
    pub fn remaining(&self) -> usize {
        self.w.remaining()
    }

    /// Encodes the message body; `fill` supplies the keys and instructions
    /// announced in `body`. Not calling this yields `BODY_OMITTED`.
    ///
    /// If the body does not fit, `fill` fails or it supplies something
    /// other than what `body` announced, the error is returned and nothing
    /// of the body remains: the record continues as one without a body, or
    /// the call can be repeated.
    pub fn body<F>(&mut self, body: &TxBody, fill: F) -> Result<(), WireError>
    where
        F: FnOnce(&mut TxBodyEncoder<'_, 'a>) -> Result<(), WireError>,
    {
        if self.stage != Stage::Body || self.has_body {
            return Err(WireError::Sequence);
        }
        let checkpoint = self.w.position();
        let encoded = match TxBodyEncoder::begin(&mut self.w, body) {
            Ok(mut encoder) => fill(&mut encoder).and_then(|()| encoder.finish()),
            Err(error) => Err(error),
        };
        match encoded {
            Ok(body_len) => {
                self.body_len = body_len;
                self.has_body = true;
                Ok(())
            }
            Err(error) => {
                self.w.rewind(checkpoint);
                Err(error)
            }
        }
    }

    /// Appends one stored account with the bytes copied for it, under the
    /// rules of [`AccountWrite::write_with_data`]. If it does not fit
    /// ([`WireError::NoSpace`]) or is refused, the encoder is unchanged, so
    /// the caller can finish the record without it
    /// ([`TxCommitEncoder::mark_writes_truncated`]) or retry with fewer
    /// bytes.
    pub fn write(&mut self, account: &AccountWrite, data: &[u8]) -> Result<(), WireError> {
        if self.stage == Stage::Ext {
            return Err(WireError::Sequence);
        }
        let num_writes = self.num_writes.checked_add(1).ok_or(WireError::Count)?;
        let checkpoint = self.w.position();
        if let Err(error) = account.write_with_data(&mut self.w, data) {
            self.w.rewind(checkpoint);
            return Err(error);
        }
        self.stage = Stage::Writes;
        self.num_writes = num_writes;
        Ok(())
    }

    /// Sets `WRITES_TRUNCATED`: not every stored account of the transaction
    /// is in the record.
    pub fn mark_writes_truncated(&mut self) {
        self.fixed.tx_flags |= TX_WRITES_TRUNCATED;
    }

    /// Appends one extension section. On an error the encoder is unchanged.
    pub fn ext_section(&mut self, section_kind: u16, data: &[u8]) -> Result<(), WireError> {
        let checkpoint = self.w.position();
        let appended = Self::append_section(&mut self.w, section_kind, data);
        if let Err(error) = appended {
            self.w.rewind(checkpoint);
            return Err(error);
        }
        self.stage = Stage::Ext;
        if self.ext_at.is_none() {
            self.ext_at = Some(checkpoint);
        }
        Ok(())
    }

    fn append_section(w: &mut Writer<'a>, section_kind: u16, data: &[u8]) -> Result<(), WireError> {
        let header = ExtSectionHeader {
            section_kind,
            _pad: Pad::ZERO,
            len: u32::try_from(data.len()).map_err(|_| WireError::TooLong)?,
        };
        header.write(w)?;
        w.bytes(data)?;
        w.align8()
    }

    /// Completes the record and returns the exact body length.
    pub fn finish(mut self) -> Result<usize, WireError> {
        let end = self.w.position();
        let ext_len = match self.ext_at {
            Some(at) => end.checked_sub(at).ok_or(WireError::Sequence)?,
            None => 0,
        };
        let mut fixed = self.fixed;
        fixed.num_writes = self.num_writes;
        fixed.body_len = self.body_len;
        fixed.ext_len = u32::try_from(ext_len).map_err(|_| WireError::TooLong)?;
        fixed.tx_flags &= !(TX_HAS_EXT | TX_BODY_OMITTED);
        if ext_len != 0 {
            fixed.tx_flags |= TX_HAS_EXT;
        }
        if !self.has_body {
            fixed.tx_flags |= TX_BODY_OMITTED;
        }
        fixed.write(&mut self.w.window(0, TxCommit::SIZE)?)?;
        Ok(end)
    }
}

wire_struct! {
    /// Fixed part of a `DESHRED_TX` record, prefix included; the `TxBody`
    /// follows. `body_len` is filled in by [`encode_deshred_tx`].
    pub struct DeshredTx [112] {
        0 => prefix: FeedPrefix,
        32 => shred_start: u32,
        36 => shred_end_exclusive: u32,
        40 => signature: [u8; 64],
        104 => body_len: u32,
        108 => _pad: Pad<4>,
    }
}

/// A validated `DESHRED_TX` record.
#[derive(Clone, Copy, Debug)]
pub struct DeshredTxView<'a> {
    pub fixed: DeshredTx,
    pub body: TxBodyView<'a>,
}

impl<'a> DeshredTxView<'a> {
    pub fn parse(bytes: &'a [u8], framing: Framing) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let value = Self::decode(&mut r)?;
        r.finish(framing)?;
        Ok(value)
    }

    /// The body, its nested `TxBody` and its alignment padding, from the
    /// start of `r`; what follows is the caller's.
    pub(super) fn decode(r: &mut Reader<'a>) -> Result<Self, WireError> {
        let fixed = DeshredTx::read(r)?;
        let body = TxBodyView::parse(r.bytes(len_of(fixed.body_len)?)?)?;
        r.align8()?;
        Ok(Self { fixed, body })
    }
}

/// Encodes a `DESHRED_TX` record; `fill` supplies the keys and instructions
/// announced in `body`. Returns the exact body length.
pub fn encode_deshred_tx<'a, F>(
    out: &'a mut [u8],
    fixed: &DeshredTx,
    body: &TxBody,
    fill: F,
) -> Result<usize, WireError>
where
    F: FnOnce(&mut TxBodyEncoder<'_, 'a>) -> Result<(), WireError>,
{
    let mut w = Writer::new(out);
    w.zeros(DeshredTx::SIZE)?;
    let mut encoder = TxBodyEncoder::begin(&mut w, body)?;
    fill(&mut encoder)?;
    let mut fixed = *fixed;
    fixed.body_len = encoder.finish()?;
    fixed.write(&mut w.window(0, DeshredTx::SIZE)?)?;
    Ok(w.finish())
}

/// `DeshredWireTx::deshred_flags`: the transaction came from a framed
/// completed data set entry (bit 0). Bits 1..31 are reserved for future
/// additive flags and preserved raw.
pub const DESHRED_ENTRY_FRAMED: u32 = 1 << 0;

wire_struct! {
    /// Fixed part of a `DESHRED_WIRE_TX` record (kind 13), prefix included;
    /// `wire_len` canonical bincode `VersionedTransaction` wire bytes follow,
    /// zero-padded to an 8-byte boundary. `wire_len` is filled in by
    /// [`encode_deshred_wire_tx`] and [`encode_deshred_wire_tx_direct`].
    /// `prefix.commit_seq` is always 0 on deshred records.
    pub struct DeshredWireTx [112] {
        0 => prefix: FeedPrefix,
        32 => shred_start: u32,
        36 => shred_end_exclusive: u32,
        40 => signature: [u8; 64],
        104 => wire_len: u32,
        /// See [`DESHRED_ENTRY_FRAMED`].
        108 => deshred_flags: u32,
    }
}

impl DeshredWireTx {
    /// Whether this record came from a framed completed data set entry.
    pub fn entry_framed(&self) -> bool {
        self.deshred_flags & DESHRED_ENTRY_FRAMED != 0
    }

    fn write_with_wire<K: Sink>(&self, w: &mut K, wire: &[u8]) -> Result<(), WireError> {
        if wire.is_empty() {
            return Err(WireError::Length);
        }
        let wire_len = u32::try_from(wire.len()).map_err(|_| WireError::TooLong)?;
        let mut fixed = *self;
        fixed.wire_len = wire_len;
        fixed.write_to(w)?;
        w.bytes(wire)?;
        align8(w)
    }
}

/// A validated `DESHRED_WIRE_TX` record (kind 13).
#[derive(Clone, Copy, Debug)]
pub struct DeshredWireTxView<'a> {
    pub fixed: DeshredWireTx,
    wire: &'a [u8],
}

impl<'a> DeshredWireTxView<'a> {
    /// Canonical bincode `VersionedTransaction` wire bytes (exact `wire_len`,
    /// without the 8-byte alignment padding).
    pub fn wire(&self) -> &'a [u8] {
        self.wire
    }

    pub fn parse(bytes: &'a [u8], framing: Framing) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let value = Self::decode(&mut r)?;
        r.finish(framing)?;
        Ok(value)
    }

    /// The fixed header, wire bytes and 8-byte alignment padding, from the
    /// start of `r`; what follows is the caller's.
    pub(super) fn decode(r: &mut Reader<'a>) -> Result<Self, WireError> {
        let fixed = DeshredWireTx::read(r)?;
        if fixed.wire_len == 0 {
            return Err(WireError::Length);
        }
        let wire = r.bytes(len_of(fixed.wire_len)?)?;
        r.align8()?;
        Ok(Self { fixed, wire })
    }
}

/// Encodes a `DESHRED_WIRE_TX` record (`wire` must be non-empty). Returns the
/// exact body length (8-byte aligned).
pub fn encode_deshred_wire_tx(
    out: &mut [u8],
    fixed: &DeshredWireTx,
    wire: &[u8],
) -> Result<usize, WireError> {
    let mut w = Writer::new(out);
    fixed.write_with_wire(&mut w, wire)?;
    Ok(w.finish())
}

/// [`encode_deshred_wire_tx`] straight into a ring reservation: appends the
/// 112-byte header, `wire` bytes, and 8-byte zero padding directly without
/// staging through a scratch buffer. Rolls back the reservation cursor on
/// error. Returns the exact body length.
#[inline(always)]
pub fn encode_deshred_wire_tx_direct<W: WordWrite, S: Store64>(
    reservation: &mut Reservation<'_, W, S>,
    fixed: &DeshredWireTx,
    wire: &[u8],
) -> Result<usize, DirectError> {
    reservation.rollback_on_error(|reservation| {
        let mut w = Direct::new(reservation);
        match fixed.write_with_wire(&mut w, wire) {
            Ok(()) => Ok(w.position()),
            Err(error) => Err(w.error(error)),
        }
    })
}

mod direct;
pub use direct::{
    TxCommitDirect, TxCommitDirectError, TxCommitGrouped, TxCommitGrouping, TxCommitLayout,
    encode_tx_commit_direct, encode_tx_commit_grouped,
};
