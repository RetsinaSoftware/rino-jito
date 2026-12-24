//! Typed readers of the private feed, inject, query and subscription
//! payloads (design 5, 6.1, 15.3 to 15.5).
//!
//! # Input
//!
//! Byte 0 is the mode: bit 0 ([`MODE_SEEDED`]) picks a mutated canonical
//! record over raw bytes, bit 1 ([`MODE_RING`]) picks `Framing::RingPayload`
//! over `Framing::Exact`.
//!
//! - raw: `[mode, surface, kind lo, kind hi, bytes..]`; `surface % 4` is 0
//!   feed, 1 query request, 2 inject ring, 3 subscription body. At most
//!   [`MAX_BYTES`] bytes are used.
//! - seeded: `[mode, index, edits..]`; record `index % CANONICAL` is built
//!   with the public encoders (zero-padded to 16 for ring framing) and then
//!   edited by [`crate::input::mutate`]. `[mode, index]` alone is the valid
//!   record, so every selector is its own seed.
//!
//! # Checks
//!
//! A record that parses is walked through every iterator and accessor; the
//! counts the fixed part announces must be what the iterators yield, and
//! indexes must be inside the key list. The walk yields a digest, and:
//!
//! - an exact body that parses also parses, with the same digest, as a ring
//!   payload once it has its zero padding, and not without it;
//! - a ring payload that parses is a multiple of 16 bytes and is the padded
//!   form of exactly one exact body;
//! - the exact dispatching entry points (`FeedRecord::parse_exact`,
//!   `abi::Record::parse_exact`, `parse_inject_record`) agree with the
//!   framed parsers;
//! - the compatible reading (`FeedRecord::parse`, `abi::Record::parse`,
//!   design 28.2 item 5) agrees with itself through both entry points,
//!   accepts what the exact parse accepts with the same digest and nothing
//!   ignored, returns an unknown kind with its bytes untouched exactly when
//!   the exact parse says `UnknownKind`, and fails only where the exact
//!   parse fails too;
//! - a feed record that parses obeys the relations of design 17 in its raw
//!   bytes (`raw_relations`): the fields are read at their fixed offsets
//!   as little-endian integers, without the views, accessors or constants
//!   of the code under test.

use {
    crate::input::{Input, mutate},
    mev_api::{
        abi::Record,
        wire::{
            ACCT_DATA_OMITTED, ACCT_EXECUTABLE, ACCT_MISSING, AccountWrite, AccountWriteView,
            BANK_FROZEN, BankEntry, BankEvent, BankStatus, BanksReply, BanksReplyEncoder,
            CHANGED_BANK, CHANGED_ROOTED, CaughtUp, ChangedAccount, ChangedReply,
            ChangedReplyEncoder, ChangedScope, DESHRED_ENTRY_FRAMED, DeshredTx, DeshredWireTx,
            FeedItem, FeedPrefix, FeedRecord, Framing, GetAccounts, GetBanks, GetChangedAccounts,
            InjectRequest, InjectRequestView, InjectResult, KIND_ACCOUNT_WRITE, KIND_BANK_EVENT,
            KIND_BANK_STATUS, KIND_BANKS_REPLY, KIND_CAUGHT_UP, KIND_CHANGED_REPLY,
            KIND_DESHRED_TX, KIND_DESHRED_WIRE_TX, KIND_GET_ACCOUNTS, KIND_GET_BANKS,
            KIND_GET_CHANGED_ACCOUNTS, KIND_INJECT_REQUEST, KIND_INJECT_RESULT, KIND_LOSS,
            KIND_QUERY_REPLY, KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT, Loss, LossCauseCode,
            MAX_INJECT_TX_BYTES, QueryReply, QueryReplyEncoder, QueryRequest,
            REPLY_CLOSED_NOT_LISTED, REPLY_FROZEN, REPLY_MORE, REQ_REQUIRE_TRIGGER,
            SUB_WANT_DESHRED, SubscribeHeader, SubscribeView, SubscriptionActive, TxBody,
            TxBodyEncoder, TxBodyView, TxCommit, TxCommitEncoder, WireError, encode_account_write,
            encode_deshred_tx, encode_get_accounts, encode_get_changed_accounts,
            encode_inject_request, encode_subscribe, parse_inject_record,
        },
    },
};

/// Most bytes handed to a parser.
pub const MAX_BYTES: usize = 4096;
const SEED_BYTES: usize = 1024;

pub const MODE_SEEDED: u8 = 1;
pub const MODE_RING: u8 = 2;

/// Number of canonical records; see [`canonical`].
pub const CANONICAL: u8 = 18;

/// Which family of parsers the bytes go to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Surface {
    Feed(u16),
    Query(u16),
    Inject(u16),
    Subscribe,
}

impl Surface {
    fn raw(selector: u8, kind: u16) -> Self {
        match selector % 4 {
            0 => Self::Feed(kind),
            1 => Self::Query(kind),
            2 => Self::Inject(kind),
            _ => Self::Subscribe,
        }
    }

    fn raw_selector(self) -> (u8, u16) {
        match self {
            Self::Feed(kind) => (0, kind),
            Self::Query(kind) => (1, kind),
            Self::Inject(kind) => (2, kind),
            Self::Subscribe => (3, 0),
        }
    }
}

/// What one run parsed: the digest of the walk, or the parser's error.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub surface: Option<Surface>,
    pub result: Option<Result<u64, WireError>>,
}

/// Order-sensitive digest of everything a walk read.
#[derive(Default)]
struct Digest(u64);

impl Digest {
    fn n(&mut self, value: u64) {
        self.0 = (self.0 ^ value)
            .wrapping_mul(0x0000_0100_0000_01B3)
            .rotate_left(5);
    }

    fn b(&mut self, bytes: &[u8]) {
        self.n(bytes.len() as u64);
        for byte in bytes {
            self.n(u64::from(*byte));
        }
    }

    fn prefix(&mut self, prefix: &FeedPrefix) {
        self.n(prefix.publish_ns);
        self.n(prefix.slot);
        self.n(prefix.bank_id);
        self.n(prefix.commit_seq);
    }

    /// The five reply flag accessors against bits 0 to 4.
    fn reply_flags(&mut self, flags: u8, accessors: [bool; 5]) {
        for (bit, set) in accessors.into_iter().enumerate() {
            assert_eq!(set, ((flags >> bit) & 1) == 1);
        }
        self.n(u64::from(flags));
    }
}

fn account(d: &mut Digest, write: &AccountWriteView<'_>) {
    let fixed = &write.fixed;
    assert_eq!(write.data().len(), fixed.copied_len as usize);
    assert!(fixed.copied_len <= fixed.data_len);
    assert_eq!(fixed.data_complete(), fixed.copied_len == fixed.data_len);
    assert!(fixed.data_complete() || fixed.data_truncated() || fixed.data_omitted());
    d.b(&fixed.pubkey);
    d.b(&fixed.owner);
    d.n(fixed.lamports);
    d.n(u64::from(fixed.data_len));
    d.n(u64::from(fixed.acct_flags));
    d.n(u64::from(fixed.executable()) | u64::from(fixed.missing()) << 1);
    d.n(u64::from(fixed.closed()));
    d.b(write.data());
}

fn tx_body(d: &mut Digest, body: &TxBodyView<'_>) {
    let num_keys = body.fixed.num_keys();
    let keys = body.keys();
    assert_eq!(keys.len() as u32, num_keys);
    assert_eq!(keys.is_empty(), num_keys == 0);
    for (index, key) in keys.iter().enumerate() {
        assert_eq!(keys.get(index), Some(key));
        d.b(key);
        d.n(u64::from(body.is_writable(index).expect("a key has a bit")));
    }
    assert!(keys.get(keys.len()).is_none());
    assert!(body.is_writable(keys.len()).is_none());
    let lookups = body.lookup_table_keys();
    assert_eq!(lookups.len(), usize::from(body.fixed.num_lookup_tables));
    for key in lookups.iter() {
        d.b(key);
    }
    let mut instructions = 0usize;
    for instruction in body.instructions() {
        assert!(u32::from(instruction.program_index) < num_keys);
        d.n(u64::from(instruction.program_index));
        let accounts = instruction.accounts;
        assert_eq!(accounts.iter().count(), accounts.len());
        assert_eq!(accounts.is_empty(), accounts.iter().next().is_none());
        for (index, account) in accounts.iter().enumerate() {
            assert_eq!(accounts.get(index), Some(account));
            assert!(u32::from(account) < num_keys);
            d.n(u64::from(account));
        }
        assert!(accounts.get(accounts.len()).is_none());
        d.b(instruction.data);
        instructions += 1;
    }
    assert_eq!(instructions, usize::from(body.fixed.num_instructions));
    d.n(body
        .fixed
        .tx_version()
        .map_or(u64::MAX, |v| u64::from(v.to_wire())));
    d.n(u64::from(body.fixed.num_signers));
    d.b(&body.fixed.recent_blockhash);
}

fn feed(kind: u16, record: &FeedRecord<'_>) -> u64 {
    let mut d = Digest::default();
    assert_eq!(record.kind(), kind);
    d.prefix(record.prefix());
    match record {
        FeedRecord::TxCommit(view) => {
            let fixed = &view.fixed;
            d.b(&fixed.signature);
            d.n(fixed.fee ^ fixed.compute_units ^ fixed.compute_unit_price);
            d.n(u64::from(fixed.tx_index) | u64::from(fixed.err_code) << 32);
            d.n(u64::from(fixed.err_ix) | u64::from(fixed.err_custom) << 8);
            d.n(fixed.origin().map_or(u64::MAX, |o| u64::from(o.to_wire())));
            d.n(u64::from(fixed.writes_truncated()) | u64::from(fixed.is_ok()) << 1);
            assert_eq!(view.body().is_none(), fixed.body_omitted());
            if let Some(body) = view.body() {
                tx_body(&mut d, body);
            }
            let mut writes = 0usize;
            for write in view.writes() {
                account(&mut d, &write);
                writes += 1;
            }
            assert_eq!(writes, usize::from(fixed.num_writes));
            let mut ext = 0usize;
            for section in view.ext_sections() {
                d.n(u64::from(section.section_kind));
                d.b(section.data);
                ext += 8 + section.data.len().next_multiple_of(8);
            }
            assert_eq!(ext, fixed.ext_len as usize);
            assert_eq!(fixed.has_ext(), ext != 0);
        }
        FeedRecord::AccountWrite(record) => account(&mut d, &record.write),
        FeedRecord::BankStatus(status) => {
            d.n(status.leader().map_or(u64::MAX, |l| u64::from(l.to_wire())));
            d.n(status.parent_slot ^ status.block_height ^ status.root_slot);
            d.b(&status.last_blockhash);
        }
        FeedRecord::InjectResult(result) => {
            assert!(result.num_txs <= 4);
            d.n(result.status().map_or(u64::MAX, |s| u64::from(s.to_wire())));
            for index in 0..5 {
                let status = result.tx(index);
                assert!(index < usize::from(result.num_txs) || status.is_none());
                d.n(status.map_or(u64::MAX, |s| u64::from(s.to_wire())));
            }
            d.n(result.request_id ^ result.generation);
        }
        FeedRecord::DeshredTx(view) => {
            d.n(u64::from(view.fixed.shred_start) | u64::from(view.fixed.shred_end_exclusive) << 32);
            d.b(&view.fixed.signature);
            tx_body(&mut d, &view.body);
        }
        FeedRecord::DeshredWireTx(view) => {
            d.n(u64::from(view.fixed.shred_start) | u64::from(view.fixed.shred_end_exclusive) << 32);
            d.n(u64::from(view.fixed.deshred_flags));
            d.b(&view.fixed.signature);
            d.b(view.wire());
        }
        FeedRecord::QueryReply(view) => {
            let fixed = &view.fixed;
            d.reply_flags(
                fixed.reply_flags,
                [
                    fixed.frozen(),
                    fixed.live(),
                    fixed.bank_not_found(),
                    fixed.more(),
                    fixed.aborted(),
                ],
            );
            d.n(fixed.query_id);
            let mut accounts = 0usize;
            for write in view.accounts() {
                account(&mut d, &write);
                accounts += 1;
            }
            assert_eq!(accounts, usize::from(fixed.num));
        }
        FeedRecord::Loss(loss) => {
            let cause = loss.cause_code();
            assert!(cause != Some(LossCauseCode::Overrun) || loss.lost_count().is_none());
            d.n(cause.map_or(u64::MAX, |c| u64::from(c.to_wire())));
            d.n(loss.lost_count().unwrap_or(u64::MAX));
            d.n(u64::from(loss.ring_id));
        }
        FeedRecord::BankEvent(event) => {
            d.n(event.kind().map_or(u64::MAX, |k| u64::from(k.to_wire())));
            d.n(event.parent_slot ^ event.parent_bank_id);
        }
        FeedRecord::SubscriptionActive(active) => {
            assert_eq!(active.watermark(), active.prefix.commit_seq);
            d.n(active.sub_version);
        }
        FeedRecord::CaughtUp(record) => {
            assert_eq!(record.time_ns(), record.prefix.publish_ns);
            d.n(record.time_ns());
        }
        FeedRecord::BanksReply(view) => {
            let fixed = &view.fixed;
            d.reply_flags(
                fixed.reply_flags,
                [
                    fixed.frozen(),
                    fixed.live(),
                    fixed.bank_not_found(),
                    fixed.more(),
                    fixed.aborted(),
                ],
            );
            d.n(fixed.query_id ^ fixed.root_slot ^ fixed.root_bank_id);
            let mut banks = 0usize;
            for bank in view.banks() {
                d.n(bank.slot ^ bank.bank_id ^ bank.parent_slot ^ bank.parent_bank_id);
                d.n(u64::from(bank.frozen()));
                banks += 1;
            }
            assert_eq!(banks, usize::from(fixed.num));
        }
        FeedRecord::ChangedReply(view) => {
            let fixed = &view.fixed;
            let flags = fixed.reply_flags;
            assert_eq!(fixed.more(), flags & 0x08 != 0);
            assert_eq!(fixed.aborted(), flags & 0x10 != 0);
            assert_eq!(fixed.not_available(), flags & 0x40 != 0);
            assert_eq!(fixed.closed_not_listed(), flags & 0x80 != 0);
            assert!(!(fixed.more() && fixed.aborted()));
            d.n(u64::from(flags));
            assert!(!(fixed.more() && fixed.not_available()));
            d.n(u64::from(fixed.not_available()) | (u64::from(fixed.closed_not_listed()) << 1));
            d.n(fixed.query_id ^ fixed.root_slot ^ fixed.root_bank_id);
            let (slot, bank_id) = fixed.bank().unwrap_or((u64::MAX, u64::MAX));
            d.n(slot ^ bank_id);
            let states = [
                fixed.rooted(),
                fixed.not_frozen(),
                fixed.discarded(),
                fixed.gone(),
            ];
            for state in states {
                d.n(u64::from(state));
            }
            let mut accounts = 0usize;
            for account in view.accounts() {
                d.b(&account.pubkey);
                d.b(&account.owner);
                d.n(account.lamports ^ account.data_len);
                accounts += 1;
            }
            assert_eq!(accounts, usize::from(fixed.num));
            // Accounts only for a bank that lists them.
            let [_, not_frozen, discarded, gone] = states;
            assert!(
                accounts == 0 || (fixed.bank().is_some() && !not_frozen && !discarded && !gone)
            );
        }
    }
    d.0
}

fn le<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    bytes[at..at + N]
        .try_into()
        .expect("a parsed record holds its fixed fields")
}

/// `reply_flags`: FROZEN (bit 0) excludes LIVE (bit 1), MORE (bit 3)
/// excludes ABORTED (bit 4).
fn raw_reply_flags(flags: u8) {
    assert_ne!(flags & 0b0000_0011, 0b0000_0011, "FROZEN with LIVE");
    assert_ne!(flags & 0b0001_1000, 0b0001_1000, "MORE with ABORTED");
}

/// A `TxBody` at `at`: `num_signers` (u8 at 33) against `num_static_keys`
/// (u16 at 36).
fn raw_body(bytes: &[u8], at: usize) {
    let signers = u16::from(bytes[at + 33]);
    let static_keys = u16::from_le_bytes(le(bytes, at + 36));
    assert!(signers <= static_keys, "{signers} signers of {static_keys}");
}

/// `count` accounts from `at`. Per account: lamports u64 at 64, `data_len`
/// u32 at 72, `copied_len` u32 at 76, flags u32 at 80, then the copied
/// bytes padded to 8. Flag bits: 1 truncated, 2 missing, 3 closed,
/// 4 omitted.
fn raw_accounts(bytes: &[u8], mut at: usize, count: u16, query_reply: bool) {
    for _ in 0..count {
        let lamports = u64::from_le_bytes(le(bytes, at + 64));
        let data_len = u32::from_le_bytes(le(bytes, at + 72));
        let copied = u32::from_le_bytes(le(bytes, at + 76));
        let flags = u32::from_le_bytes(le(bytes, at + 80));
        let (truncated, missing) = (flags & 0x02 != 0, flags & 0x04 != 0);
        let (closed, omitted) = (flags & 0x08 != 0, flags & 0x10 != 0);
        assert!(copied <= data_len);
        assert!(
            copied == data_len || truncated || omitted,
            "unflagged short copy"
        );
        assert!(!(missing || closed) || copied == 0, "absent with data");
        assert!(!closed || lamports == 0, "closed with lamports");
        assert!(!missing || query_reply, "missing outside a query reply");
        at += 88 + (copied as usize).next_multiple_of(8);
    }
    assert!(at <= bytes.len());
}

/// The relations of design 17 items 2 and 5 on the raw bytes of a feed
/// record that parsed. The same bytes in either framing: the offsets count
/// from the start of the record.
fn raw_relations(kind: u16, bytes: &[u8]) {
    match kind {
        // tx_flags u8 at 129 (bit 5: body omitted), num_writes u16 at 130,
        // body_len u32 at 132, body at 144, writes after the body.
        KIND_TX_COMMIT => {
            let body_len = u32::from_le_bytes(le(bytes, 132)) as usize;
            if bytes[129] & 0x20 == 0 {
                raw_body(bytes, 144);
            } else {
                assert_eq!(body_len, 0);
            }
            let writes = u16::from_le_bytes(le(bytes, 130));
            raw_accounts(bytes, 144 + body_len.next_multiple_of(8), writes, false);
        }
        KIND_ACCOUNT_WRITE => raw_accounts(bytes, 32, 1, false),
        KIND_DESHRED_TX => raw_body(bytes, 112),
        // num u16 at 40, reply_flags u8 at 42, accounts at 48.
        KIND_QUERY_REPLY => {
            raw_reply_flags(bytes[42]);
            raw_accounts(bytes, 48, u16::from_le_bytes(le(bytes, 40)), true);
        }
        KIND_BANKS_REPLY => raw_reply_flags(bytes[58]),
        // num u16 at 56, reply_flags u8 at 58, bank_flags u8 at 59: MORE
        // (bit 3) excludes NOT_AVAILABLE (bit 6), and accounts need BANK
        // (bit 0) without NOT_FROZEN, DISCARDED or GONE (bits 2 to 4).
        KIND_CHANGED_REPLY => {
            raw_reply_flags(bytes[58]);
            assert_ne!(bytes[58] & 0x48, 0x48, "MORE with NOT_AVAILABLE");
            let num = u16::from_le_bytes(le(bytes, 56));
            assert!(
                num == 0 || bytes[59] & 0x1D == 0x01,
                "accounts without a bank"
            );
            assert!(64 + usize::from(num) * 80 <= bytes.len());
        }
        _ => {}
    }
}

fn query(kind: u16, request: &QueryRequest<'_>) -> u64 {
    let mut d = Digest::default();
    assert_eq!(request.kind(), kind);
    d.n(request.query_id());
    d.n(request.generation());
    if let QueryRequest::GetAccounts(view) = request {
        assert_eq!(view.keys.len(), usize::from(view.fixed.num_keys));
        assert!(view.keys.len() <= 100);
        for key in view.keys.iter() {
            d.b(key);
        }
        d.n(view.fixed.bank_slot ^ view.fixed.bank_id);
    }
    if let QueryRequest::GetChangedAccounts(view) = request {
        assert_eq!(view.owners.len(), usize::from(view.fixed.num_owners));
        assert!(view.owners.len() <= 120);
        for owner in view.owners.iter() {
            d.b(owner);
        }
        // The scope is what the fixed part says, and nothing else is set.
        assert_eq!(view.fixed.scope(), Ok(view.scope));
        match view.scope {
            ChangedScope::FromSlot(slot) => {
                assert_eq!((view.fixed.bank_slot, view.fixed.bank_id), (0, 0));
                d.n(slot);
            }
            ChangedScope::Bank { slot, bank_id } => {
                assert_eq!(view.fixed.from_slot, 0);
                d.n(slot ^ bank_id);
                d.n(1);
            }
        }
    }
    d.0
}

fn inject(view: &InjectRequestView<'_>) -> u64 {
    let mut d = Digest::default();
    let fixed = &view.fixed;
    assert!((1..=4).contains(&fixed.num_txs));
    let mut txs = 0usize;
    for tx in view.txs() {
        assert!(tx.len() <= usize::from(MAX_INJECT_TX_BYTES));
        d.b(tx);
        txs += 1;
    }
    assert_eq!(txs, usize::from(fixed.num_txs));
    d.n(fixed.request_id ^ fixed.generation ^ fixed.target_slot ^ fixed.target_bank_id);
    d.n(u64::from(fixed.all_or_nothing()) | u64::from(fixed.require_trigger()) << 1);
    d.b(&fixed.trigger_signature);
    d.0
}

fn subscribe(view: &SubscribeView<'_>) -> u64 {
    let mut d = Digest::default();
    let header = &view.header;
    assert_eq!(view.owner_programs.len() as u32, header.num_owner_programs);
    assert_eq!(view.accounts.len() as u32, header.num_accounts);
    for key in view.owner_programs.iter().chain(view.accounts.iter()) {
        d.b(key);
    }
    d.n(header.sub_version);
    d.n(u64::from(header.full_write_set()) | u64::from(header.want_deshred()) << 1);
    d.n(u64::from(header.max_account_bytes));
    d.0
}

/// The compatible reading of a feed record as a comparable value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Compat {
    Known { digest: u64, ignored_trailing: bool },
    Unknown,
}

/// [`FeedRecord::parse`] of `bytes`, walked. An unknown kind must come back
/// with exactly the kind and the bytes it was given.
fn compatible(kind: u16, bytes: &[u8]) -> Result<Compat, WireError> {
    compatible_item(kind, bytes, FeedRecord::parse(kind, bytes))
}

fn compatible_item(
    kind: u16,
    bytes: &[u8],
    item: Result<FeedItem<'_>, WireError>,
) -> Result<Compat, WireError> {
    Ok(match item? {
        FeedItem::Known {
            record,
            ignored_trailing,
        } => Compat::Known {
            digest: feed(kind, &record),
            ignored_trailing,
        },
        FeedItem::Unknown {
            kind: seen,
            payload,
        } => {
            assert_eq!(seen, kind);
            assert!(
                core::ptr::eq(payload, bytes),
                "unknown payload is not the bytes given"
            );
            Compat::Unknown
        }
    })
}

/// The compatible reading against the exact one of the same bytes. What
/// the exact parse accepts, the compatible one accepts with the same digest
/// and nothing ignored; an unknown kind is exactly what the exact parse
/// calls `UnknownKind`; a compatible error is an exact error too (which
/// error comes first is not compared).
fn check_compatible(exact: &Result<u64, WireError>, compat: &Result<Compat, WireError>) {
    match (exact, compat) {
        (Ok(digest), compat) => assert_eq!(
            *compat,
            Ok(Compat::Known {
                digest: *digest,
                ignored_trailing: false
            }),
            "accepted exactly, read differently"
        ),
        (Err(WireError::UnknownKind), compat) => assert_eq!(*compat, Ok(Compat::Unknown)),
        (Err(_), Ok(Compat::Unknown)) => panic!("unknown kind the exact parse knows"),
        (Err(_), Ok(Compat::Known { .. }) | Err(_)) => {}
    }
}

/// Parses `bytes` on `surface` and walks the result.
fn parse(surface: Surface, bytes: &[u8], framing: Framing) -> Result<u64, WireError> {
    match surface {
        Surface::Feed(kind) => {
            let result = FeedRecord::parse_framed(kind, bytes, framing).map(|r| feed(kind, &r));
            if result.is_ok() {
                raw_relations(kind, bytes);
            }
            let record = Record {
                kind,
                flags: 0,
                seq: 0,
                ring_id: 0,
                payload: bytes,
            };
            if framing == Framing::RingPayload {
                let direct = FeedRecord::parse_exact(kind, bytes).map(|r| feed(kind, &r));
                assert_eq!(direct, result);
                assert_eq!(record.parse_exact().map(|r| feed(kind, &r)), result);
            }
            // The compatible reading, under either framing.
            let compat = compatible(kind, bytes);
            assert_eq!(compatible_item(kind, bytes, record.parse()), compat);
            check_compatible(&result, &compat);
            result
        }
        Surface::Query(kind) => QueryRequest::parse(kind, bytes, framing).map(|q| query(kind, &q)),
        Surface::Inject(kind) => {
            if kind != KIND_INJECT_REQUEST {
                let refused = parse_inject_record(kind, bytes).map(|v| inject(&v));
                assert_eq!(refused, Err(WireError::UnknownKind));
                return refused;
            }
            let result = InjectRequestView::parse(bytes, framing).map(|v| inject(&v));
            if framing == Framing::RingPayload {
                assert_eq!(parse_inject_record(kind, bytes).map(|v| inject(&v)), result);
            }
            result
        }
        // Never on a ring: one framing only.
        Surface::Subscribe => SubscribeView::parse(bytes).map(|v| subscribe(&v)),
    }
}

/// Parses `buf[..len]` and checks the two framings against each other.
fn check(
    surface: Surface,
    buf: &mut [u8; MAX_BYTES + 16],
    len: usize,
    framing: Framing,
) -> Result<u64, WireError> {
    let result = parse(surface, &buf[..len], framing);
    let Ok(digest) = result else {
        return result;
    };
    if surface == Surface::Subscribe {
        return result;
    }
    match framing {
        Framing::Exact => {
            let padded = len.next_multiple_of(16);
            buf[len..padded].fill(0);
            let ring = parse(surface, &buf[..padded], Framing::RingPayload);
            assert_eq!(ring, Ok(digest), "padded body is not a ring payload");
            if padded != len {
                let bare = parse(surface, &buf[..len], Framing::RingPayload);
                assert_eq!(bare, Err(WireError::Truncated));
            }
        }
        Framing::RingPayload => {
            assert!(len.is_multiple_of(16), "ring payload of {len} bytes");
            let bodies = (0..16usize.min(len + 1))
                .filter(|cut| parse(surface, &buf[..len - cut], Framing::Exact) == Ok(digest))
                .count();
            assert_eq!(bodies, 1, "ring payload is not one padded body");
        }
    }
    result
}

/// Runs one input. Panics if a check of the module docs fails.
pub fn run(data: &[u8]) -> Outcome {
    let mut input = Input::new(data);
    let Some(mode) = input.u8() else {
        return Outcome::default();
    };
    let framing = if mode & MODE_RING == 0 {
        Framing::Exact
    } else {
        Framing::RingPayload
    };
    let mut buf = [0u8; MAX_BYTES + 16];
    let (surface, len) = if mode & MODE_SEEDED == 0 {
        let (Some(selector), Some(kind)) = (input.u8(), input.u16()) else {
            return Outcome::default();
        };
        let rest = input.rest();
        let len = rest.len().min(MAX_BYTES);
        buf[..len].copy_from_slice(&rest[..len]);
        (Surface::raw(selector, kind), len)
    } else {
        let Some(index) = input.u8() else {
            return Outcome::default();
        };
        let mut seed = [0u8; SEED_BYTES];
        let (surface, body) = canonical(index, &mut seed).expect("canonical record encodes");
        // The scratch is zeroed, so rounding up is the record padding.
        let seed_len = match (framing, surface) {
            (Framing::RingPayload, Surface::Feed(_) | Surface::Query(_) | Surface::Inject(_)) => {
                body.next_multiple_of(16)
            }
            _ => body,
        };
        let len = mutate(&mut buf[..MAX_BYTES], &seed[..seed_len], &mut input);
        (surface, len)
    };
    Outcome {
        surface: Some(surface),
        result: Some(check(surface, &mut buf, len, framing)),
    }
}

fn body() -> TxBody {
    TxBody {
        recent_blockhash: [6; 32],
        version: 1,
        num_signers: 1,
        num_lookup_tables: 1,
        num_static_keys: 3,
        num_loaded_writable: 1,
        num_loaded_readonly: 1,
        num_instructions: 2,
        ..TxBody::ZERO
    }
}

fn fill_body(encoder: &mut TxBodyEncoder<'_, '_>) -> Result<(), WireError> {
    for index in 0..5u8 {
        encoder.key(&[index + 1; 32], index % 2 == 0)?;
    }
    encoder.lookup_table_key(&[9; 32])?;
    encoder.instruction(2, [0u16, 1, 4], &[1, 2, 3])?;
    encoder.instruction(4, core::iter::empty::<u16>(), &[])
}

fn stored(pubkey: u8, data_len: u32, acct_flags: u32) -> AccountWrite {
    AccountWrite {
        pubkey: [pubkey; 32],
        owner: [0xEE; 32],
        lamports: 1_000_000,
        data_len,
        acct_flags,
        ..AccountWrite::ZERO
    }
}

/// Encodes canonical record `index % CANONICAL` into `out` and returns its
/// surface and exact body length. Between them the records cover every feed
/// kind, the query kinds, the inject request and the subscription body,
/// with nested instructions, writes and extension sections, and bodies of
/// both residues modulo 16.
pub fn canonical(index: u8, out: &mut [u8]) -> Result<(Surface, usize), WireError> {
    let prefix = FeedPrefix {
        publish_ns: 11,
        slot: 22,
        bank_id: 33,
        commit_seq: 44,
    };
    Ok(match index % CANONICAL {
        0 => {
            let fixed = TxCommit {
                prefix,
                signature: [7; 64],
                fee: 5000,
                compute_units: 1234,
                tx_index: 3,
                tx_flags: 1,
                err_ix: 0xFF,
                ..TxCommit::ZERO
            };
            let mut encoder = TxCommitEncoder::new(out, &fixed)?;
            encoder.body(&body(), fill_body)?;
            encoder.write(&stored(1, 5, ACCT_EXECUTABLE), &[1, 2, 3, 4, 5])?;
            encoder.write(&stored(2, 100, ACCT_DATA_OMITTED), &[])?;
            encoder.mark_writes_truncated();
            encoder.ext_section(1, &[9, 9, 9])?;
            encoder.ext_section(2, &[])?;
            (Surface::Feed(KIND_TX_COMMIT), encoder.finish()?)
        }
        1 => {
            let fixed = TxCommit {
                prefix,
                err_code: 9,
                ..TxCommit::ZERO
            };
            let encoder = TxCommitEncoder::new(out, &fixed)?;
            (Surface::Feed(KIND_TX_COMMIT), encoder.finish()?)
        }
        2 => (
            Surface::Feed(KIND_ACCOUNT_WRITE),
            encode_account_write(out, &prefix, &stored(3, 9, 0), &[5; 9])?,
        ),
        3 => {
            let status = BankStatus {
                prefix,
                leader_state: 1,
                parent_slot: 21,
                last_blockhash: [4; 32],
                ..BankStatus::ZERO
            };
            (Surface::Feed(KIND_BANK_STATUS), status.encode(out)?)
        }
        4 => {
            let result = InjectResult {
                prefix,
                request_id: 8,
                generation: 2,
                num_txs: 2,
                tx_status: [1, 3, 0, 0],
                ..InjectResult::ZERO
            };
            (Surface::Feed(KIND_INJECT_RESULT), result.encode(out)?)
        }
        5 => {
            let fixed = DeshredTx {
                prefix,
                shred_start: 1,
                shred_end_exclusive: 3,
                signature: [8; 64],
                ..DeshredTx::ZERO
            };
            (
                Surface::Feed(KIND_DESHRED_TX),
                encode_deshred_tx(out, &fixed, &body(), fill_body)?,
            )
        }
        6 => {
            let fixed = QueryReply {
                prefix,
                query_id: 9,
                reply_flags: REPLY_FROZEN | REPLY_MORE,
                ..QueryReply::ZERO
            };
            let mut encoder = QueryReplyEncoder::new(out, &fixed)?;
            encoder.account(&stored(4, 4, 0), &[1, 2, 3, 4])?;
            encoder.account(&stored(5, 0, ACCT_MISSING), &[])?;
            (Surface::Feed(KIND_QUERY_REPLY), encoder.finish()?)
        }
        7 => (
            Surface::Feed(KIND_LOSS),
            Loss::synthesised(5, 3, LossCauseCode::Overrun, 0).encode(out)?,
        ),
        8 => {
            let event = BankEvent {
                prefix,
                event: 2,
                parent_slot: 21,
                parent_bank_id: 32,
                ..BankEvent::ZERO
            };
            (Surface::Feed(KIND_BANK_EVENT), event.encode(out)?)
        }
        9 => {
            let active = SubscriptionActive {
                prefix,
                sub_version: 4,
            };
            (Surface::Feed(KIND_SUBSCRIPTION_ACTIVE), active.encode(out)?)
        }
        10 => {
            let fixed = BanksReply {
                prefix,
                query_id: 10,
                root_slot: 20,
                root_bank_id: 30,
                reply_flags: REPLY_FROZEN,
                ..BanksReply::ZERO
            };
            let mut encoder = BanksReplyEncoder::new(out, &fixed)?;
            for slot in [21u64, 22] {
                encoder.bank(&BankEntry {
                    slot,
                    bank_id: slot + 10,
                    parent_slot: slot - 1,
                    parent_bank_id: slot + 9,
                    bank_flags: BANK_FROZEN,
                    ..BankEntry::ZERO
                })?;
            }
            (Surface::Feed(KIND_BANKS_REPLY), encoder.finish()?)
        }
        11 => {
            let fixed = GetAccounts {
                query_id: 12,
                generation: 2,
                ..GetAccounts::ZERO
            };
            (
                Surface::Query(KIND_GET_ACCOUNTS),
                encode_get_accounts(out, &fixed, &[[1; 32], [2; 32], [3; 32]])?,
            )
        }
        12 => {
            let request = GetBanks {
                query_id: 13,
                generation: 2,
            };
            (Surface::Query(KIND_GET_BANKS), request.encode(out)?)
        }
        13 => {
            let fixed = InjectRequest {
                request_id: 14,
                generation: 2,
                target_slot: 22,
                target_bank_id: 33,
                trigger_signature: [7; 64],
                req_flags: REQ_REQUIRE_TRIGGER,
                ..InjectRequest::ZERO
            };
            (
                Surface::Inject(KIND_INJECT_REQUEST),
                encode_inject_request(out, &fixed, &[&[1; 70], &[2; 5]])?,
            )
        }
        14 => {
            let header = SubscribeHeader {
                sub_version: 1,
                flags: SUB_WANT_DESHRED,
                max_account_bytes: 1024,
                ..SubscribeHeader::ZERO
            };
            (
                Surface::Subscribe,
                encode_subscribe(out, &header, &[[7; 32]], &[[8; 32], [9; 32]])?,
            )
        }
        15 => {
            let fixed = ChangedReply {
                prefix,
                query_id: 15,
                root_slot: 20,
                root_bank_id: 30,
                reply_flags: REPLY_MORE | REPLY_CLOSED_NOT_LISTED,
                bank_flags: CHANGED_BANK | CHANGED_ROOTED,
                ..ChangedReply::ZERO
            };
            let mut encoder = ChangedReplyEncoder::new(out, &fixed)?;
            for key in [1u8, 2, 3] {
                encoder.account(&ChangedAccount {
                    pubkey: [key; 32],
                    owner: [0xEE; 32],
                    lamports: u64::from(key),
                    data_len: 165,
                })?;
            }
            (Surface::Feed(KIND_CHANGED_REPLY), encoder.finish()?)
        }
        16 => {
            let fixed = GetChangedAccounts::new(16, 2, ChangedScope::FromSlot(19));
            (
                Surface::Query(KIND_GET_CHANGED_ACCOUNTS),
                encode_get_changed_accounts(out, &fixed, &[[4; 32], [5; 32]])?,
            )
        }
        _ => (
            Surface::Feed(KIND_CAUGHT_UP),
            CaughtUp::new(17).encode(out)?,
        ),
    })
}

/// The exact bytes of canonical record `index` and its surface.
fn canonical_bytes(index: u8) -> (Surface, Vec<u8>) {
    let mut out = [0u8; SEED_BYTES];
    let (surface, len) = canonical(index, &mut out).expect("canonical record encodes");
    (surface, out[..len].to_vec())
}

/// Structured seeds: every canonical record as a seeded input in both
/// framings and as raw bytes in both framings.
pub fn seeds() -> Vec<(String, Vec<u8>)> {
    let mut seeds = Vec::new();
    for index in 0..CANONICAL {
        let (surface, exact) = canonical_bytes(index);
        let (selector, kind) = surface.raw_selector();
        let mut padded = exact.clone();
        padded.resize(exact.len().next_multiple_of(16), 0);
        seeds.push((format!("seeded_exact_{index}"), vec![MODE_SEEDED, index]));
        seeds.push((
            format!("seeded_ring_{index}"),
            vec![MODE_SEEDED | MODE_RING, index],
        ));
        for (name, mode, bytes) in [("exact", 0, &exact), ("ring", MODE_RING, &padded)] {
            if mode == MODE_RING && surface == Surface::Subscribe {
                continue;
            }
            let mut input = vec![mode, selector];
            input.extend_from_slice(&kind.to_le_bytes());
            input.extend_from_slice(bytes);
            seeds.push((format!("raw_{name}_{index}"), input));
        }
    }
    seeds
}

#[cfg(test)]
mod tests {
    use {super::*, crate::input::XorShift};

    #[test]
    fn every_seed_parses_and_framings_agree() {
        for index in 0..CANONICAL {
            let exact = run(&[MODE_SEEDED, index]);
            let ring = run(&[MODE_SEEDED | MODE_RING, index]);
            assert!(matches!(exact.result, Some(Ok(_))), "{index}: {exact:?}");
            assert_eq!(exact, ring, "{index}");
        }
        for (name, input) in seeds() {
            let outcome = run(&input);
            assert!(matches!(outcome.result, Some(Ok(_))), "{name}: {outcome:?}");
        }
    }

    #[test]
    fn seeds_cover_every_kind_and_both_paddings() {
        let all: Vec<(Surface, Vec<u8>)> = (0..CANONICAL).map(canonical_bytes).collect();
        for kind in 1..=12u16 {
            assert!(all.iter().any(|(s, _)| *s == Surface::Feed(kind)), "{kind}");
        }
        for surface in [
            Surface::Query(KIND_GET_ACCOUNTS),
            Surface::Query(KIND_GET_BANKS),
            Surface::Query(KIND_GET_CHANGED_ACCOUNTS),
            Surface::Inject(KIND_INJECT_REQUEST),
            Surface::Subscribe,
        ] {
            assert!(all.iter().any(|(s, _)| *s == surface), "{surface:?}");
        }
        for residue in [0, 8] {
            assert!(all.iter().any(|(_, bytes)| bytes.len() % 16 == residue));
        }
    }

    #[test]
    fn unknown_kinds_are_refused_on_every_ring() {
        for (selector, kinds) in [
            (0u8, [0u16, 13, 0xFFFF]),
            (1, [0, 4, 0xFFFF]),
            (2, [0, 2, 0xFFFF]),
        ] {
            for kind in kinds {
                for mode in [0, MODE_RING] {
                    let mut input = vec![mode, selector];
                    input.extend_from_slice(&kind.to_le_bytes());
                    input.extend_from_slice(&[0; 64]);
                    assert_eq!(run(&input).result, Some(Err(WireError::UnknownKind)));
                }
            }
        }
    }

    #[test]
    fn truncated_and_extended_bodies_are_refused() {
        for index in 0..CANONICAL {
            let (surface, exact) = canonical_bytes(index);
            let (selector, kind) = surface.raw_selector();
            let mut head = vec![0, selector];
            head.extend_from_slice(&kind.to_le_bytes());
            for cut in 0..exact.len() {
                let mut input = head.clone();
                input.extend_from_slice(&exact[..cut]);
                let outcome = run(&input);
                assert!(matches!(outcome.result, Some(Err(_))), "{index} cut {cut}");
            }
            let mut input = head.clone();
            input.extend_from_slice(&exact);
            input.push(0);
            assert!(matches!(run(&input).result, Some(Err(_))), "{index}");
        }
    }

    /// Runs `bytes` as a raw feed record of `kind`, as an exact body and as
    /// a ring payload, which must agree.
    fn raw_feed(kind: u16, bytes: &[u8]) -> Result<u64, WireError> {
        let input = |mode: u8, len: usize| {
            let mut input = vec![mode, 0];
            input.extend_from_slice(&kind.to_le_bytes());
            input.extend_from_slice(bytes);
            input.resize(4 + len, 0);
            input
        };
        let exact = run(&input(0, bytes.len())).result;
        let ring = run(&input(MODE_RING, bytes.len().next_multiple_of(16))).result;
        assert_eq!(exact, ring);
        exact.expect("a raw input is parsed")
    }

    /// One account in each record that carries accounts: the kind, the
    /// bytes, the offset of the account and whether it is a query reply.
    fn one_account(fixed: &AccountWrite, data: &[u8]) -> [(u16, Vec<u8>, usize, bool); 3] {
        let mut out = [0u8; SEED_BYTES];
        let len = encode_account_write(&mut out, &FeedPrefix::ZERO, fixed, data).unwrap();
        let standalone = out[..len].to_vec();
        let mut out = [0u8; SEED_BYTES];
        let mut encoder = TxCommitEncoder::new(&mut out, &TxCommit::ZERO).unwrap();
        encoder.write(fixed, data).unwrap();
        let len = encoder.finish().unwrap();
        let commit = out[..len].to_vec();
        let mut out = [0u8; SEED_BYTES];
        let reply = QueryReply {
            reply_flags: REPLY_FROZEN,
            ..QueryReply::ZERO
        };
        let mut encoder = QueryReplyEncoder::new(&mut out, &reply).unwrap();
        encoder.account(fixed, data).unwrap();
        let len = encoder.finish().unwrap();
        let query = out[..len].to_vec();
        [
            (KIND_ACCOUNT_WRITE, standalone, 32, false),
            (KIND_TX_COMMIT, commit, 144, false),
            (KIND_QUERY_REPLY, query, 48, true),
        ]
    }

    /// Sets lamports (u64 at 64) and flags (u32 at 80) of the account at
    /// `at`.
    fn edit_account(bytes: &[u8], at: usize, lamports: u64, flags: u32) -> Vec<u8> {
        let mut edited = bytes.to_vec();
        edited[at + 64..at + 72].copy_from_slice(&lamports.to_le_bytes());
        edited[at + 80..at + 84].copy_from_slice(&flags.to_le_bytes());
        edited
    }

    #[test]
    fn contradictory_reply_flags_are_refused() {
        // The flags byte of the canonical query reply, banks reply and
        // changed reply; the rest of each record stays as the encoders
        // made it.
        for (index, kind, at) in [
            (6u8, KIND_QUERY_REPLY, 42usize),
            (10, KIND_BANKS_REPLY, 58),
            (15, KIND_CHANGED_REPLY, 58),
        ] {
            let (surface, good) = canonical_bytes(index);
            assert_eq!(surface, Surface::Feed(kind));
            for flags in 0..=u8::MAX {
                let mut bytes = good.clone();
                bytes[at] = flags;
                // A changed reply also cannot be MORE and NOT_AVAILABLE.
                let contradictory = flags & 0x03 == 0x03
                    || flags & 0x18 == 0x18
                    || (kind == KIND_CHANGED_REPLY && flags & 0x48 == 0x48);
                let result = raw_feed(kind, &bytes);
                if contradictory {
                    assert_eq!(result, Err(WireError::Flags), "{kind} {flags:#x}");
                } else {
                    assert!(result.is_ok(), "{kind} {flags:#x}: {result:?}");
                }
            }
        }
    }

    #[test]
    fn closed_and_missing_accounts_are_refused_where_they_contradict() {
        const MISSING: u32 = 0x04;
        const CLOSED: u32 = 0x08;
        const OMITTED: u32 = 0x10;
        const UNASSIGNED: u32 = 0xFFFF_FF00;

        // An account without data bytes. Lamports and flags, then whether
        // that is valid as a stored write and as a query-reply entry.
        let cases = [
            (1_000_000u64, OMITTED, true, true),
            (0, OMITTED | CLOSED, true, true),
            (0, OMITTED | CLOSED | UNASSIGNED, true, true),
            (1, OMITTED | CLOSED, false, false),
            (u64::MAX, OMITTED | CLOSED | UNASSIGNED, false, false),
            (0, OMITTED | MISSING, false, true),
            (5, OMITTED | MISSING, false, true),
            (0, OMITTED | MISSING | CLOSED | UNASSIGNED, false, true),
            (5, OMITTED | MISSING | CLOSED, false, false),
        ];
        for (kind, good, at, query_reply) in one_account(&stored(7, 64, ACCT_DATA_OMITTED), &[]) {
            assert!(raw_feed(kind, &good).is_ok());
            for (lamports, flags, stored_ok, query_ok) in cases {
                let result = raw_feed(kind, &edit_account(&good, at, lamports, flags));
                let valid = if query_reply { query_ok } else { stored_ok };
                if valid {
                    assert!(result.is_ok(), "{kind} {lamports} {flags:#x}: {result:?}");
                } else {
                    assert_eq!(
                        result,
                        Err(WireError::Flags),
                        "{kind} {lamports} {flags:#x}"
                    );
                }
            }
        }

        // An account with all four of its data bytes is neither closed nor
        // missing, in any record, whatever its balance.
        for (kind, good, at, _) in one_account(&stored(7, 4, 0), &[1, 2, 3, 4]) {
            assert!(raw_feed(kind, &good).is_ok());
            for lamports in [0, 1_000_000] {
                assert!(raw_feed(kind, &edit_account(&good, at, lamports, 0)).is_ok());
                for flags in [CLOSED, MISSING, MISSING | CLOSED, CLOSED | UNASSIGNED] {
                    assert_eq!(
                        raw_feed(kind, &edit_account(&good, at, lamports, flags)),
                        Err(WireError::Flags),
                        "{kind} {lamports} {flags:#x}"
                    );
                }
            }
        }
    }

    #[test]
    fn signers_beyond_the_static_keys_are_refused() {
        // Both canonical bodies have three static and two loaded keys; the
        // signer count is the byte at offset 33 of the body.
        for (index, kind, body_at) in [(0u8, KIND_TX_COMMIT, 144usize), (5, KIND_DESHRED_TX, 112)] {
            let (surface, good) = canonical_bytes(index);
            assert_eq!(surface, Surface::Feed(kind));
            assert_eq!(good[body_at + 36..body_at + 42], [3, 0, 1, 0, 1, 0]);
            for signers in 0..=u8::MAX {
                let mut bytes = good.clone();
                bytes[body_at + 33] = signers;
                let result = raw_feed(kind, &bytes);
                if signers <= 3 {
                    assert!(result.is_ok(), "{kind} {signers}: {result:?}");
                } else {
                    assert_eq!(result, Err(WireError::Count), "{kind} {signers}");
                }
            }
        }
    }

    #[test]
    fn oversize_input_is_capped() {
        let mut input = vec![0, 0, 3, 0];
        input.resize(4 + 3 * MAX_BYTES, 0);
        assert_eq!(run(&input).result, Some(Err(WireError::TrailingBytes)));
        assert_eq!(run(&[]), Outcome::default());
        assert_eq!(run(&[MODE_SEEDED]), Outcome::default());
    }

    #[test]
    fn mutated_seeds_keep_the_invariants() {
        let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
        let mut parsed = 0u32;
        for (_, input) in seeds() {
            for _ in 0..2000 {
                let outcome = run(&rng.mutated(&input));
                parsed += u32::from(matches!(outcome.result, Some(Ok(_))));
            }
        }
        // Mutations that keep a record valid exercise the walkers too.
        assert!(parsed > 1000, "{parsed}");
    }

    #[test]
    fn seeded_edits_keep_the_invariants() {
        let mut rng = XorShift(0xD1B5_4A32_D192_ED03);
        for _ in 0..60_000 {
            let mut input = [0u8; 40];
            for chunk in input.chunks_mut(8) {
                chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
            }
            input[0] |= MODE_SEEDED;
            run(&input[..2 + (rng.next_u64() % 39) as usize]);
        }
    }
}
