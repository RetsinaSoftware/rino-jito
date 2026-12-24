//! Records the module sends: inject requests, gate decisions, query requests
//! and the subscription body (design 5.5, 5.7, 6.1, 15.4). Kinds are local to
//! each ring: on the inject ring kind 1 is an inject request and kind 2 is
//! `GateDecision`; on the query-request ring kind 1 is `GetAccounts`, kind 2
//! is `GetBanks` and kind 3 is `GetChangedAccounts`.

use {
    super::{Framing, Keys, Pad, Reader, WireError, Writer, feed::MAX_INJECT_TXS, key_bytes},
    crate::layout::{
        KIND_GATE_DECISION, KIND_GET_ACCOUNTS, KIND_GET_BANKS, KIND_GET_CHANGED_ACCOUNTS,
        KIND_INJECT_REQUEST,
    },
};

/// `InjectRequest::req_flags`. Rejected as unsupported in v1.
pub const REQ_ALL_OR_NOTHING: u16 = 1 << 0;
/// Record the transactions only if `trigger_signature` is already committed
/// on the target bank.
pub const REQ_REQUIRE_TRIGGER: u16 = 1 << 1;

/// Largest wire transaction in an inject request.
pub const MAX_INJECT_TX_BYTES: u16 = 1232;
/// Most keys in one `GetAccounts`.
pub const MAX_QUERY_KEYS: u16 = 100;
/// Most owner programs in one `GetChangedAccounts`: what a request record
/// of the query-request ring carries (4,096 bytes with its header).
pub const MAX_CHANGED_OWNERS: u16 = 120;
/// Most owner programs in a subscription.
pub const MAX_SUBSCRIBE_OWNER_PROGRAMS: u32 = 256;
/// Most accounts in a subscription.
pub const MAX_SUBSCRIBE_ACCOUNTS: u32 = 65_536;

/// `SubscribeHeader::flags`.
pub const SUB_FULL_WRITE_SET: u32 = 1 << 0;
pub const SUB_WANT_DESHRED: u32 = 1 << 1;
/// Deliver all non-vote deshredded transactions regardless of the key filter
/// (so modules can resolve V0 ALT keys from their own mirror). Valid only when
/// [`SUB_WANT_DESHRED`] is also set.
pub const SUB_DESHRED_ALL: u32 = 1 << 2;

wire_struct! {
    /// Fixed part of an inject request; `num_txs` transactions follow.
    /// `num_txs` is filled in by [`encode_inject_request`].
    pub struct InjectRequest [120] {
        /// Chosen by the module, strictly increasing within a generation.
        0 => request_id: u64,
        8 => generation: u64,
        16 => target_slot: u64,
        24 => target_bank_id: u64,
        /// Informational, 0 if none.
        32 => trigger_commit_seq: u64,
        40 => submit_ns: u64,
        /// Used with [`REQ_REQUIRE_TRIGGER`].
        48 => trigger_signature: [u8; 64],
        112 => req_flags: u16,
        /// 1 to 4.
        114 => num_txs: u8,
        115 => _pad: Pad<5>,
    }
}

impl InjectRequest {
    pub fn all_or_nothing(&self) -> bool {
        self.req_flags & REQ_ALL_OR_NOTHING != 0
    }

    pub fn require_trigger(&self) -> bool {
        self.req_flags & REQ_REQUIRE_TRIGGER != 0
    }
}

wire_struct! {
    /// Header of one transaction in an inject request; `len` wire bytes
    /// (bincode `VersionedTransaction`, at most 1232) follow, padded to 8.
    pub struct InjectTxHeader [8] {
        0 => len: u16,
        2 => _pad: Pad<6>,
    }
}

fn read_inject_tx<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], WireError> {
    let header = InjectTxHeader::read(r)?;
    if header.len > MAX_INJECT_TX_BYTES {
        return Err(WireError::Length);
    }
    let tx = r.bytes(usize::from(header.len))?;
    r.align8()?;
    Ok(tx)
}

/// Iterator over the wire transactions of a validated inject request.
#[derive(Clone, Debug)]
pub struct InjectTxs<'a> {
    r: Reader<'a>,
    left: u8,
}

impl<'a> Iterator for InjectTxs<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        self.left = self.left.checked_sub(1)?;
        read_inject_tx(&mut self.r).ok()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = usize::from(self.left);
        (left, Some(left))
    }
}

/// A validated inject request. The transactions are opaque wire bytes:
/// decoding them is the validator's job and has its own reject code.
#[derive(Clone, Debug)]
pub struct InjectRequestView<'a> {
    pub fixed: InjectRequest,
    txs: InjectTxs<'a>,
}

impl<'a> InjectRequestView<'a> {
    /// Parses a request: [`Framing::Exact`] for the bytes a module hands to
    /// `inject`, [`Framing::RingPayload`] for what the validator copied out
    /// of the inject ring. `num_txs` must be 1 to 4 and every transaction
    /// at most 1232 bytes.
    pub fn parse(bytes: &'a [u8], framing: Framing) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let fixed = InjectRequest::read(&mut r)?;
        if fixed.num_txs == 0 || fixed.num_txs > MAX_INJECT_TXS {
            return Err(WireError::Count);
        }
        let start = r;
        for _ in 0..fixed.num_txs {
            read_inject_tx(&mut r)?;
        }
        r.finish(framing)?;
        Ok(Self {
            fixed,
            txs: InjectTxs {
                r: start,
                left: fixed.num_txs,
            },
        })
    }

    pub const fn request_id(&self) -> u64 {
        self.fixed.request_id
    }

    pub const fn generation(&self) -> u64 {
        self.fixed.generation
    }

    pub fn txs(&self) -> InjectTxs<'a> {
        self.txs.clone()
    }
}

/// Encodes an inject request with `txs` (1 to 4, each at most 1232 bytes).
/// Returns the exact body length.
pub fn encode_inject_request(
    out: &mut [u8],
    fixed: &InjectRequest,
    txs: &[&[u8]],
) -> Result<usize, WireError> {
    let num_txs = u8::try_from(txs.len()).map_err(|_| WireError::Count)?;
    if num_txs == 0 || num_txs > MAX_INJECT_TXS {
        return Err(WireError::Count);
    }
    let mut fixed = *fixed;
    fixed.num_txs = num_txs;
    let mut w = Writer::new(out);
    fixed.write(&mut w)?;
    for tx in txs {
        let len = u16::try_from(tx.len()).map_err(|_| WireError::TooLong)?;
        if len > MAX_INJECT_TX_BYTES {
            return Err(WireError::TooLong);
        }
        InjectTxHeader {
            len,
            _pad: Pad::ZERO,
        }
        .write(&mut w)?;
        w.bytes(tx)?;
        w.align8()?;
    }
    Ok(w.finish())
}

wire_struct! {
    /// Header of `GetAccounts`: 40 bytes, then `num_keys` keys. `bank_slot`
    /// and `bank_id` both 0 mean the current root. `num_keys` is filled in
    /// by [`encode_get_accounts`].
    pub struct GetAccounts [40] {
        0 => query_id: u64,
        8 => generation: u64,
        16 => bank_slot: u64,
        24 => bank_id: u64,
        /// At most 100.
        32 => num_keys: u16,
        34 => _pad: Pad<6>,
    }
}

/// A validated `GetAccounts` request.
#[derive(Clone, Copy, Debug)]
pub struct GetAccountsView<'a> {
    pub fixed: GetAccounts,
    pub keys: Keys<'a>,
}

impl<'a> GetAccountsView<'a> {
    pub fn parse(bytes: &'a [u8], framing: Framing) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let fixed = GetAccounts::read(&mut r)?;
        if fixed.num_keys > MAX_QUERY_KEYS {
            return Err(WireError::Count);
        }
        let keys = Keys::new(r.bytes(key_bytes(u32::from(fixed.num_keys))?)?);
        r.finish(framing)?;
        Ok(Self { fixed, keys })
    }
}

/// Encodes `GetAccounts` with `keys` (at most 100). Returns the exact body
/// length.
pub fn encode_get_accounts(
    out: &mut [u8],
    fixed: &GetAccounts,
    keys: &[[u8; 32]],
) -> Result<usize, WireError> {
    let num_keys = u16::try_from(keys.len()).map_err(|_| WireError::Count)?;
    if num_keys > MAX_QUERY_KEYS {
        return Err(WireError::Count);
    }
    let mut fixed = *fixed;
    fixed.num_keys = num_keys;
    let mut w = Writer::new(out);
    fixed.write(&mut w)?;
    for key in keys {
        w.bytes(key)?;
    }
    Ok(w.finish())
}

wire_struct! {
    /// `GetBanks`: 16 bytes.
    pub struct GetBanks [16] {
        0 => query_id: u64,
        8 => generation: u64,
    }
}
fixed_record!(GetBanks);

/// `GetChangedAccounts::form`: every bank above `from_slot`, rooted or in
/// bank forks.
pub const CHANGED_FROM_SLOT: u8 = 1;
/// `GetChangedAccounts::form`: the one bank `bank_slot`, `bank_id`.
pub const CHANGED_ONE_BANK: u8 = 2;

wire_struct! {
    /// Header of `GetChangedAccounts`: 48 bytes, then `num_owners` owner
    /// program keys. The reply lists the accounts that the banks in
    /// question stored and that one of these programs owns.
    ///
    /// With `form` [`CHANGED_FROM_SLOT`] the banks are all those with a
    /// slot above `from_slot`; `bank_slot` and `bank_id` are 0. With
    /// [`CHANGED_ONE_BANK`] it is the bank `bank_slot`, `bank_id`, and
    /// `from_slot` is 0. `num_owners` is filled in by
    /// [`encode_get_changed_accounts`].
    pub struct GetChangedAccounts [48] {
        0 => query_id: u64,
        8 => generation: u64,
        16 => from_slot: u64,
        24 => bank_slot: u64,
        32 => bank_id: u64,
        /// At most 120.
        40 => num_owners: u16,
        42 => form: u8,
        43 => _pad: Pad<5>,
    }
}

/// Which banks a `GetChangedAccounts` asks about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangedScope {
    /// Every bank with a slot above this one.
    FromSlot(u64),
    /// One bank, by slot and bank id.
    Bank { slot: u64, bank_id: u64 },
}

impl GetChangedAccounts {
    /// The fixed part of a request for `scope`.
    pub fn new(query_id: u64, generation: u64, scope: ChangedScope) -> Self {
        let (form, from_slot, bank_slot, bank_id) = match scope {
            ChangedScope::FromSlot(slot) => (CHANGED_FROM_SLOT, slot, 0, 0),
            ChangedScope::Bank { slot, bank_id } => (CHANGED_ONE_BANK, 0, slot, bank_id),
        };
        Self {
            query_id,
            generation,
            from_slot,
            bank_slot,
            bank_id,
            form,
            ..Self::ZERO
        }
    }

    /// What the request asks about; an error for a form that is not
    /// defined or fields that the form does not use and that are not 0.
    pub fn scope(&self) -> Result<ChangedScope, WireError> {
        match self.form {
            CHANGED_FROM_SLOT if self.bank_slot == 0 && self.bank_id == 0 => {
                Ok(ChangedScope::FromSlot(self.from_slot))
            }
            CHANGED_ONE_BANK if self.from_slot == 0 => Ok(ChangedScope::Bank {
                slot: self.bank_slot,
                bank_id: self.bank_id,
            }),
            _ => Err(WireError::Flags),
        }
    }
}

/// A validated `GetChangedAccounts` request.
#[derive(Clone, Copy, Debug)]
pub struct GetChangedAccountsView<'a> {
    pub fixed: GetChangedAccounts,
    pub scope: ChangedScope,
    pub owners: Keys<'a>,
}

impl<'a> GetChangedAccountsView<'a> {
    pub fn parse(bytes: &'a [u8], framing: Framing) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let fixed = GetChangedAccounts::read(&mut r)?;
        if fixed.num_owners > MAX_CHANGED_OWNERS {
            return Err(WireError::Count);
        }
        let scope = fixed.scope()?;
        let owners = Keys::new(r.bytes(key_bytes(u32::from(fixed.num_owners))?)?);
        r.finish(framing)?;
        Ok(Self {
            fixed,
            scope,
            owners,
        })
    }
}

/// Largest encoded `GetChangedAccounts`.
pub const MAX_GET_CHANGED_ACCOUNTS_BYTES: usize =
    GetChangedAccounts::SIZE + MAX_CHANGED_OWNERS as usize * 32;

// With its 16-byte record header it fits the largest request record.
const _: () = assert!(
    MAX_GET_CHANGED_ACCOUNTS_BYTES + 16 <= crate::layout::QUERY_REQ_MAX_RECORD_BYTES as usize
);

/// Encodes `GetChangedAccounts` with `owners` (at most 120). Returns the
/// exact body length.
pub fn encode_get_changed_accounts(
    out: &mut [u8],
    fixed: &GetChangedAccounts,
    owners: &[[u8; 32]],
) -> Result<usize, WireError> {
    let num_owners = u16::try_from(owners.len()).map_err(|_| WireError::Count)?;
    if num_owners > MAX_CHANGED_OWNERS {
        return Err(WireError::Count);
    }
    let mut fixed = *fixed;
    fixed.num_owners = num_owners;
    fixed.scope()?;
    let mut w = Writer::new(out);
    fixed.write(&mut w)?;
    for owner in owners {
        w.bytes(owner)?;
    }
    Ok(w.finish())
}

/// A request on the query-request ring.
#[derive(Clone, Copy, Debug)]
pub enum QueryRequest<'a> {
    GetAccounts(GetAccountsView<'a>),
    GetBanks(GetBanks),
    GetChangedAccounts(GetChangedAccountsView<'a>),
}

impl<'a> QueryRequest<'a> {
    /// Parses a query request of `kind` (1 `GetAccounts`, 2 `GetBanks`,
    /// 3 `GetChangedAccounts`), as
    /// passed to the ABI's `query` ([`Framing::Exact`]) or copied out of the
    /// query-request ring ([`Framing::RingPayload`]).
    pub fn parse(kind: u16, bytes: &'a [u8], framing: Framing) -> Result<Self, WireError> {
        match kind {
            KIND_GET_ACCOUNTS => Ok(Self::GetAccounts(GetAccountsView::parse(bytes, framing)?)),
            KIND_GET_BANKS => Ok(Self::GetBanks(GetBanks::parse(bytes, framing)?)),
            KIND_GET_CHANGED_ACCOUNTS => Ok(Self::GetChangedAccounts(
                GetChangedAccountsView::parse(bytes, framing)?,
            )),
            _ => Err(WireError::UnknownKind),
        }
    }

    pub fn kind(&self) -> u16 {
        match self {
            Self::GetAccounts(_) => KIND_GET_ACCOUNTS,
            Self::GetBanks(_) => KIND_GET_BANKS,
            Self::GetChangedAccounts(_) => KIND_GET_CHANGED_ACCOUNTS,
        }
    }

    pub fn query_id(&self) -> u64 {
        match self {
            Self::GetAccounts(view) => view.fixed.query_id,
            Self::GetBanks(request) => request.query_id,
            Self::GetChangedAccounts(view) => view.fixed.query_id,
        }
    }

    pub fn generation(&self) -> u64 {
        match self {
            Self::GetAccounts(view) => view.fixed.generation,
            Self::GetBanks(request) => request.generation,
            Self::GetChangedAccounts(view) => view.fixed.generation,
        }
    }
}

/// Parses an `InjectRequest` record of the inject ring (kind 1).
pub fn parse_inject_record(kind: u16, payload: &[u8]) -> Result<InjectRequestView<'_>, WireError> {
    if kind != KIND_INJECT_REQUEST {
        return Err(WireError::UnknownKind);
    }
    InjectRequestView::parse(payload, Framing::RingPayload)
}

wire_enum! {
    /// Decision signalled by a module for an active market-gate trigger
    /// (ABI 1.2 / protocol 1.6).
    pub enum GateDecisionKind: u8 {
        /// Trigger yielded no opportunity; wake and clear the gate immediately.
        DoneNoArb = 0,
        /// Trigger produced candidate(s) currently being built; extend hold up
        /// to `wait_us`.
        PendingBuild = 1,
    }
}

wire_struct! {
    /// Fixed-size gate decision on the inject ring (`kind = 2`, 88 bytes,
    /// little-endian, explicit zero padding, zero pointers).
    pub struct GateDecision [88] {
        /// Session generation this decision belongs to.
        0 => generation: u64,
        /// Leader slot of the triggering transaction.
        8 => slot: u64,
        /// Signature of the triggering transaction.
        16 => trigger_signature: [u8; 64],
        /// Wire value of [`GateDecisionKind`]: `0 = DoneNoArb`, `1 = PendingBuild`.
        80 => decision: u8,
        81 => _pad: Pad<7>,
    }
}
fixed_record!(GateDecision);

impl GateDecision {
    /// Builds a gate decision with zeroed padding.
    pub const fn new(
        generation: u64,
        slot: u64,
        trigger_signature: [u8; 64],
        decision: GateDecisionKind,
    ) -> Self {
        Self {
            generation,
            slot,
            trigger_signature,
            decision: decision.to_wire(),
            _pad: Pad::ZERO,
        }
    }

    /// Typed decision value, or `None` for an unassigned wire code.
    pub const fn decision_kind(&self) -> Option<GateDecisionKind> {
        GateDecisionKind::from_wire(self.decision)
    }
}

/// Any record carried on the inject ring (`kind = 1` [`InjectRequestView`] or
/// `kind = 2` [`GateDecision`]).
#[derive(Clone, Debug)]
pub enum InjectRingRecord<'a> {
    InjectRequest(InjectRequestView<'a>),
    GateDecision(GateDecision),
}

impl<'a> InjectRingRecord<'a> {
    /// Parses an inject-ring record of `kind` under `framing`.
    pub fn parse(kind: u16, payload: &'a [u8], framing: Framing) -> Result<Self, WireError> {
        match kind {
            KIND_INJECT_REQUEST => Ok(Self::InjectRequest(InjectRequestView::parse(
                payload, framing,
            )?)),
            KIND_GATE_DECISION => Ok(Self::GateDecision(GateDecision::parse(payload, framing)?)),
            _ => Err(WireError::UnknownKind),
        }
    }

    pub const fn kind(&self) -> u16 {
        match self {
            Self::InjectRequest(_) => KIND_INJECT_REQUEST,
            Self::GateDecision(_) => KIND_GATE_DECISION,
        }
    }

    pub const fn generation(&self) -> u64 {
        match self {
            Self::InjectRequest(view) => view.generation(),
            Self::GateDecision(decision) => decision.generation,
        }
    }
}

wire_struct! {
    /// Header of the subscription body; the owner program keys and then the
    /// account keys follow. This is what the ABI's `subscribe` takes and
    /// what follows `generation` in the control socket's Subscribe frame.
    /// The two counts are filled in by [`encode_subscribe`].
    pub struct SubscribeHeader [24] {
        0 => sub_version: u64,
        8 => flags: u32,
        /// May only lower the validator's limit.
        12 => max_account_bytes: u32,
        /// At most 256.
        16 => num_owner_programs: u32,
        /// At most 65,536.
        20 => num_accounts: u32,
    }
}

impl SubscribeHeader {
    pub fn full_write_set(&self) -> bool {
        self.flags & SUB_FULL_WRITE_SET != 0
    }

    pub fn want_deshred(&self) -> bool {
        self.flags & SUB_WANT_DESHRED != 0
    }

    pub fn deshred_all(&self) -> bool {
        self.flags & SUB_DESHRED_ALL != 0
    }

    /// Rejects contradictory flag combinations: [`SUB_DESHRED_ALL`] is valid
    /// only when [`SUB_WANT_DESHRED`] is also set.
    pub fn check(&self) -> Result<(), WireError> {
        if self.deshred_all() && !self.want_deshred() {
            return Err(WireError::Flags);
        }
        Ok(())
    }
}

/// A validated subscription body.
#[derive(Clone, Copy, Debug)]
pub struct SubscribeView<'a> {
    pub header: SubscribeHeader,
    pub owner_programs: Keys<'a>,
    pub accounts: Keys<'a>,
}

impl<'a> SubscribeView<'a> {
    /// Parses a subscription body. Its length must equal the header plus
    /// exactly the counted keys; it never travels on a ring, so there is no
    /// padding to allow.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let header = SubscribeHeader::read(&mut r)?;
        header.check()?;
        if header.num_owner_programs > MAX_SUBSCRIBE_OWNER_PROGRAMS
            || header.num_accounts > MAX_SUBSCRIBE_ACCOUNTS
        {
            return Err(WireError::Count);
        }
        let owner_programs = Keys::new(r.bytes(key_bytes(header.num_owner_programs)?)?);
        let accounts = Keys::new(r.bytes(key_bytes(header.num_accounts)?)?);
        r.finish(Framing::Exact)?;
        Ok(Self {
            header,
            owner_programs,
            accounts,
        })
    }
}

/// Encodes a subscription body. Returns its exact length.
pub fn encode_subscribe(
    out: &mut [u8],
    header: &SubscribeHeader,
    owner_programs: &[[u8; 32]],
    accounts: &[[u8; 32]],
) -> Result<usize, WireError> {
    header.check()?;
    let num_owner_programs = u32::try_from(owner_programs.len()).map_err(|_| WireError::Count)?;
    let num_accounts = u32::try_from(accounts.len()).map_err(|_| WireError::Count)?;
    if num_owner_programs > MAX_SUBSCRIBE_OWNER_PROGRAMS || num_accounts > MAX_SUBSCRIBE_ACCOUNTS {
        return Err(WireError::Count);
    }
    let mut header = *header;
    header.num_owner_programs = num_owner_programs;
    header.num_accounts = num_accounts;
    let mut w = Writer::new(out);
    header.write(&mut w)?;
    for key in owner_programs.iter().chain(accounts) {
        w.bytes(key)?;
    }
    Ok(w.finish())
}
