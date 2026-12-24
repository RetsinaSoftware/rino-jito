//! Golden bytes, framing, malformed input and hostile property tests for the
//! wire codecs. The golden bytes are built by a hand-written little-endian
//! builder that shares no code with the encoders.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use {
    super::*,
    crate::{
        access::{heap_cell64, heap_words},
        ring::{
            Consumer, ConsumerCells, KIND_PAD, Mode, PlainTail, Poll, Producer, ProducerCells,
            UniformLimit,
        },
    },
    proptest::prelude::*,
};

type EncodeFn = fn(&mut [u8]) -> Result<usize, WireError>;

/// Independent little-endian byte builder.
#[derive(Default)]
struct B(Vec<u8>);

impl B {
    fn u8(mut self, value: u8) -> Self {
        self.0.push(value);
        self
    }

    fn u16(mut self, value: u16) -> Self {
        self.0.push(value as u8);
        self.0.push((value >> 8) as u8);
        self
    }

    fn u32(mut self, value: u32) -> Self {
        for shift in [0, 8, 16, 24] {
            self.0.push((value >> shift) as u8);
        }
        self
    }

    fn u64(mut self, value: u64) -> Self {
        for shift in [0, 8, 16, 24, 32, 40, 48, 56] {
            self.0.push((value >> shift) as u8);
        }
        self
    }

    fn bytes(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
        self
    }

    fn fill(mut self, byte: u8, count: usize) -> Self {
        self.0.extend(std::iter::repeat_n(byte, count));
        self
    }

    fn zeros(self, count: usize) -> Self {
        self.fill(0, count)
    }

    fn prefix(self, prefix: &FeedPrefix) -> Self {
        self.u64(prefix.publish_ns)
            .u64(prefix.slot)
            .u64(prefix.bank_id)
            .u64(prefix.commit_seq)
    }

    /// One `AccountWrite` with its data and padding.
    #[allow(clippy::too_many_arguments)]
    fn account(
        self,
        pubkey: u8,
        owner: u8,
        lamports: u64,
        data_len: u32,
        acct_flags: u32,
        data: &[u8],
    ) -> Self {
        self.fill(pubkey, 32)
            .fill(owner, 32)
            .u64(lamports)
            .u32(data_len)
            .u32(data.len() as u32)
            .u32(acct_flags)
            .zeros(4)
            .bytes(data)
            .zeros((8 - data.len() % 8) % 8)
    }

    fn done(self) -> Vec<u8> {
        self.0
    }
}

const P: FeedPrefix = FeedPrefix {
    publish_ns: 0x0102_0304_0506_0708,
    slot: 0x1112_1314_1516_1718,
    bank_id: 0x2122_2324_2526_2728,
    commit_seq: 0x3132_3334_3536_3738,
};

fn account(pubkey: u8, owner: u8, lamports: u64, data_len: u32, acct_flags: u32) -> AccountWrite {
    AccountWrite {
        pubkey: [pubkey; 32],
        owner: [owner; 32],
        lamports,
        data_len,
        // Garbage: the encoders must overwrite it.
        copied_len: 0xBAD0_BAD0,
        acct_flags,
        ..AccountWrite::ZERO
    }
}

// ---- TxBody: a small one and one that exceeds every legacy width ----

const KEY_A: [u8; 32] = [0xA1; 32];
const KEY_B: [u8; 32] = [0xB2; 32];
const LUT: [u8; 32] = [0xC3; 32];
const SMALL_BODY_LEN: usize = 168;

fn small_body() -> TxBody {
    TxBody {
        recent_blockhash: [0x11; 32],
        version: 1,
        num_signers: 1,
        num_lookup_tables: 1,
        num_static_keys: 1,
        num_loaded_writable: 1,
        num_loaded_readonly: 0,
        num_instructions: 1,
        ..TxBody::ZERO
    }
}

fn fill_small_body(body: &mut TxBodyEncoder<'_, '_>) -> Result<(), WireError> {
    body.key(&KEY_A, true)?;
    body.key(&KEY_B, true)?;
    body.lookup_table_key(&LUT)?;
    body.instruction(1, [0u16, 1], &[0xDD])
}

/// Offsets inside: keys 48, lookup key 112, bitmap 144, instruction header
/// 152 (program 152, num_accounts 154, data_len 156), indexes 160 and 162,
/// data 164, padding 165..168.
fn small_body_bytes() -> Vec<u8> {
    B::default()
        .fill(0x11, 32)
        .u8(1)
        .u8(1)
        .u8(1)
        .u8(0)
        .u16(1)
        .u16(1)
        .u16(0)
        .u16(1)
        .zeros(4)
        .bytes(&KEY_A)
        .bytes(&KEY_B)
        .bytes(&LUT)
        .u8(0b11)
        .zeros(7)
        .u16(1)
        .u16(2)
        .u32(1)
        .u16(0)
        .u16(1)
        .u8(0xDD)
        .zeros(3)
        .done()
}

const BIG_KEYS: u32 = 303;
const BIG_DATA_LEN: u32 = 70_000;
const BIG_BODY_LEN: usize = 79_896;

fn key(index: u32) -> [u8; 32] {
    let mut key = [(index % 251) as u8; 32];
    key[0] = index as u8;
    key[1] = (index >> 8) as u8;
    key
}

fn big_data() -> Vec<u8> {
    (0..BIG_DATA_LEN).map(|i| (i % 253) as u8).collect()
}

/// 300 static keys, an account index of 302 and 70,000 bytes of instruction
/// data: none of them fits the pre-V1 `u8` / `u16` fields.
fn big_body() -> TxBody {
    TxBody {
        recent_blockhash: [0xB7; 32],
        version: 2,
        num_signers: 3,
        num_lookup_tables: 2,
        num_static_keys: 300,
        num_loaded_writable: 2,
        num_loaded_readonly: 1,
        num_instructions: 3,
        ..TxBody::ZERO
    }
}

fn fill_big_body(body: &mut TxBodyEncoder<'_, '_>) -> Result<(), WireError> {
    for index in 0..BIG_KEYS {
        body.key(&key(index), index % 3 == 0)?;
    }
    body.lookup_table_key(&[0xA0; 32])?;
    body.lookup_table_key(&[0xA1; 32])?;
    body.instruction(299, [0u16, 256, 302], &[1, 2, 3, 4, 5])?;
    body.instruction(1, core::iter::empty::<u16>(), &big_data())?;
    body.instruction(2, [1u16], &[])
}

fn big_body_bytes() -> Vec<u8> {
    let mut b = B::default()
        .fill(0xB7, 32)
        .u8(2)
        .u8(3)
        .u8(2)
        .u8(0)
        .u16(300)
        .u16(2)
        .u16(1)
        .u16(3)
        .zeros(4);
    for index in 0..BIG_KEYS {
        b = b.bytes(&key(index));
    }
    let mut bitmap = [0u8; 38];
    for index in (0..BIG_KEYS as usize).step_by(3) {
        bitmap[index / 8] |= 1 << (index % 8);
    }
    let bytes = b
        .fill(0xA0, 32)
        .fill(0xA1, 32)
        .bytes(&bitmap)
        .zeros(2)
        // Instruction 0: 8 + 6 + 5 = 19, padded to 24.
        .u16(299)
        .u16(3)
        .u32(5)
        .u16(0)
        .u16(256)
        .u16(302)
        .bytes(&[1, 2, 3, 4, 5])
        .zeros(5)
        // Instruction 1: 8 + 70,000, already aligned.
        .u16(1)
        .u16(0)
        .u32(BIG_DATA_LEN)
        .bytes(&big_data())
        // Instruction 2: 8 + 2, padded to 16.
        .u16(2)
        .u16(1)
        .u32(0)
        .u16(1)
        .zeros(6)
        .done();
    assert_eq!(bytes.len(), BIG_BODY_LEN);
    bytes
}

// ---- One golden case per kind and shape ----

fn v_tx_commit_big() -> TxCommit {
    TxCommit {
        prefix: P,
        signature: [0x5A; 64],
        fee: 0x0A0B_0C0D_0E0F_1011,
        compute_units: 0x1213_1415_1617_1819,
        compute_unit_price: 0x1A1B_1C1D_1E1F_2021,
        tx_index: 0x2223_2425,
        err_code: 0x2627_2829,
        err_ix: 0x2A,
        // BODY_OMITTED is garbage here: the encoder derives it.
        tx_flags: 2 | TX_WRITES_TRUNCATED | TX_BODY_OMITTED,
        num_writes: 0xEEEE,
        body_len: 0xDDDD_DDDD,
        err_custom: 0x2B2C_2D2E,
        ext_len: 0xCCCC_CCCC,
    }
}

const BIG_COMMIT_LEN: usize = 144 + BIG_BODY_LEN + 96 + 96 + 88 + 24;

fn e_tx_commit_big(out: &mut [u8]) -> Result<usize, WireError> {
    let mut encoder = TxCommitEncoder::new(out, &v_tx_commit_big())?;
    encoder.body(&big_body(), fill_big_body)?;
    encoder.write(
        &account(0x01, 0x02, 0x0303_0303_0303_0303, 5, ACCT_EXECUTABLE),
        &[1, 2, 3, 4, 5],
    )?;
    encoder.write(
        &account(0x04, 0x05, 7, 1000, ACCT_DATA_TRUNCATED),
        &[0xEE; 8],
    )?;
    encoder.write(
        &account(0x06, 0x07, 0, 77, ACCT_DATA_OMITTED | ACCT_CLOSED),
        &[],
    )?;
    encoder.ext_section(0x7001, &[9, 9, 9])?;
    encoder.ext_section(2, &[])?;
    encoder.finish()
}

fn g_tx_commit_big() -> Vec<u8> {
    let bytes = B::default()
        .prefix(&P)
        .fill(0x5A, 64)
        .u64(0x0A0B_0C0D_0E0F_1011)
        .u64(0x1213_1415_1617_1819)
        .u64(0x1A1B_1C1D_1E1F_2021)
        .u32(0x2223_2425)
        .u32(0x2627_2829)
        .u8(0x2A)
        // Origin 2, WRITES_TRUNCATED, HAS_EXT.
        .u8(0b0001_1010)
        .u16(3)
        .u32(BIG_BODY_LEN as u32)
        .u32(0x2B2C_2D2E)
        .u32(24)
        .bytes(&big_body_bytes())
        .account(0x01, 0x02, 0x0303_0303_0303_0303, 5, 1, &[1, 2, 3, 4, 5])
        .account(0x04, 0x05, 7, 1000, 2, &[0xEE; 8])
        .account(0x06, 0x07, 0, 77, 16 | 8, &[])
        .u16(0x7001)
        .u16(0)
        .u32(3)
        .bytes(&[9, 9, 9])
        .zeros(5)
        .u16(2)
        .u16(0)
        .u32(0)
        .done();
    assert_eq!(bytes.len(), BIG_COMMIT_LEN);
    bytes
}

fn v_tx_commit_omitted() -> TxCommit {
    TxCommit {
        prefix: P,
        signature: [0x77; 64],
        fee: 5000,
        tx_index: TX_INDEX_UNKNOWN,
        err_code: 9,
        err_ix: ERR_IX_NONE,
        tx_flags: 3,
        err_custom: 0xDEAD_BEEF,
        ..TxCommit::ZERO
    }
}

fn e_tx_commit_omitted(out: &mut [u8]) -> Result<usize, WireError> {
    TxCommitEncoder::new(out, &v_tx_commit_omitted())?.finish()
}

fn g_tx_commit_omitted() -> Vec<u8> {
    B::default()
        .prefix(&P)
        .fill(0x77, 64)
        .u64(5000)
        .u64(0)
        .u64(0)
        .u32(0xFFFF_FFFF)
        .u32(9)
        .u8(0xFF)
        // Origin 3, BODY_OMITTED.
        .u8(0b0010_0011)
        .u16(0)
        .u32(0)
        .u32(0xDEAD_BEEF)
        .u32(0)
        .done()
}

fn e_account_write(out: &mut [u8]) -> Result<usize, WireError> {
    encode_account_write(
        out,
        &P,
        &account(0x21, 0x22, 0x0102_0304_0506_0708, 9, 0),
        &[1, 2, 3, 4, 5, 6, 7, 8, 9],
    )
}

/// Offsets: account 32, data_len 104, copied_len 108, acct_flags 112,
/// padding 116, data 120..129, padding 129..136.
fn g_account_write() -> Vec<u8> {
    B::default()
        .prefix(&P)
        .account(
            0x21,
            0x22,
            0x0102_0304_0506_0708,
            9,
            0,
            &[1, 2, 3, 4, 5, 6, 7, 8, 9],
        )
        .done()
}

fn v_bank_status() -> BankStatus {
    BankStatus {
        prefix: P,
        leader_state: 1,
        _pad: Pad::ZERO,
        parent_slot: 0x4000_0000_0000_0001,
        block_height: 0x4000_0000_0000_0002,
        last_blockhash: [0x99; 32],
        root_slot: 0x4000_0000_0000_0003,
        next_leader_slot: 0x4000_0000_0000_0004,
        leader_range_end: 0x4000_0000_0000_0005,
        tick_height: 0x4000_0000_0000_0006,
        max_tick_height: 0x4000_0000_0000_0007,
    }
}

fn e_bank_status(out: &mut [u8]) -> Result<usize, WireError> {
    v_bank_status().encode(out)
}

fn g_bank_status() -> Vec<u8> {
    B::default()
        .prefix(&P)
        .u8(1)
        .zeros(7)
        .u64(0x4000_0000_0000_0001)
        .u64(0x4000_0000_0000_0002)
        .fill(0x99, 32)
        .u64(0x4000_0000_0000_0003)
        .u64(0x4000_0000_0000_0004)
        .u64(0x4000_0000_0000_0005)
        .u64(0x4000_0000_0000_0006)
        .u64(0x4000_0000_0000_0007)
        .done()
}

fn v_inject_result() -> InjectResult {
    InjectResult {
        prefix: P,
        request_id: u64::MAX,
        generation: 0x0000_0001_0000_0002,
        recv_ns: 11,
        exec_start_ns: 22,
        done_ns: 33,
        request_status: 17,
        num_txs: 4,
        retries: 8,
        _pad: Pad::ZERO,
        tx_status: [1, 2, 3, 0],
    }
}

fn e_inject_result(out: &mut [u8]) -> Result<usize, WireError> {
    v_inject_result().encode(out)
}

fn g_inject_result() -> Vec<u8> {
    B::default()
        .prefix(&P)
        .u64(u64::MAX)
        .u64(0x0000_0001_0000_0002)
        .u64(11)
        .u64(22)
        .u64(33)
        .u8(17)
        .u8(4)
        .u8(8)
        .u8(0)
        .bytes(&[1, 2, 3, 0])
        .done()
}

fn v_deshred() -> DeshredTx {
    DeshredTx {
        prefix: FeedPrefix {
            publish_ns: 5,
            slot: 6,
            ..FeedPrefix::ZERO
        },
        shred_start: 0x0102_0304,
        shred_end_exclusive: 0x0506_0708,
        signature: [0x3C; 64],
        body_len: 0xDDDD_DDDD,
        _pad: Pad::ZERO,
    }
}

/// The body starts at offset 112.
const DESHRED_BODY_AT: usize = 112;

fn e_deshred(out: &mut [u8]) -> Result<usize, WireError> {
    encode_deshred_tx(out, &v_deshred(), &small_body(), fill_small_body)
}

fn g_deshred() -> Vec<u8> {
    B::default()
        .u64(5)
        .u64(6)
        .u64(0)
        .u64(0)
        .u32(0x0102_0304)
        .u32(0x0506_0708)
        .fill(0x3C, 64)
        .u32(SMALL_BODY_LEN as u32)
        .zeros(4)
        .bytes(&small_body_bytes())
        .done()
}

fn v_deshred_wire() -> DeshredWireTx {
    DeshredWireTx {
        prefix: FeedPrefix {
            publish_ns: 5,
            slot: 6,
            ..FeedPrefix::ZERO
        },
        shred_start: 0x0102_0304,
        shred_end_exclusive: 0x0506_0708,
        signature: [0x3C; 64],
        wire_len: 0xDDDD_DDDD,
        deshred_flags: DESHRED_ENTRY_FRAMED,
    }
}

const SAMPLE_WIRE_TX: &[u8] = &[
    0x01, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22, 0x33, 0x44,
];

fn e_deshred_wire(out: &mut [u8]) -> Result<usize, WireError> {
    encode_deshred_wire_tx(out, &v_deshred_wire(), SAMPLE_WIRE_TX)
}

fn g_deshred_wire() -> Vec<u8> {
    B::default()
        .u64(5)
        .u64(6)
        .u64(0)
        .u64(0)
        .u32(0x0102_0304)
        .u32(0x0506_0708)
        .fill(0x3C, 64)
        .u32(SAMPLE_WIRE_TX.len() as u32)
        .u32(DESHRED_ENTRY_FRAMED)
        .bytes(SAMPLE_WIRE_TX)
        .zeros(5)
        .done()
}

fn v_query_reply(reply_flags: u8) -> QueryReply {
    QueryReply {
        prefix: P,
        query_id: 0x0F0E_0D0C_0B0A_0908,
        num: 0xEEEE,
        reply_flags,
        _pad: Pad::ZERO,
    }
}

fn e_query_reply(out: &mut [u8]) -> Result<usize, WireError> {
    let mut encoder = QueryReplyEncoder::new(out, &v_query_reply(REPLY_FROZEN | REPLY_MORE))?;
    encoder.account(&account(0x31, 0x32, 1, 3, 0), &[7, 8, 9])?;
    encoder.account(&account(0x33, 0x00, 0, 0, ACCT_MISSING), &[])?;
    encoder.finish()
}

fn g_query_reply() -> Vec<u8> {
    B::default()
        .prefix(&P)
        .u64(0x0F0E_0D0C_0B0A_0908)
        .u16(2)
        .u8(0b0000_1001)
        .zeros(5)
        .account(0x31, 0x32, 1, 3, 0, &[7, 8, 9])
        .account(0x33, 0x00, 0, 0, 4, &[])
        .done()
}

fn e_query_reply_empty(out: &mut [u8]) -> Result<usize, WireError> {
    QueryReplyEncoder::new(out, &v_query_reply(REPLY_BANK_NOT_FOUND | REPLY_ABORTED))?.finish()
}

fn g_query_reply_empty() -> Vec<u8> {
    B::default()
        .prefix(&P)
        .u64(0x0F0E_0D0C_0B0A_0908)
        .u16(0)
        .u8(0b0001_0100)
        .zeros(5)
        .done()
}

fn v_banks_reply() -> BanksReply {
    BanksReply {
        prefix: P,
        query_id: 77,
        root_slot: 100,
        root_bank_id: 200,
        num: 0xEEEE,
        reply_flags: REPLY_LIVE | REPLY_MORE,
        _pad: Pad::ZERO,
    }
}

fn v_banks() -> [BankEntry; 2] {
    [
        BankEntry {
            slot: 101,
            bank_id: 201,
            parent_slot: 100,
            parent_bank_id: 200,
            bank_flags: BANK_FROZEN,
            _pad: Pad::ZERO,
        },
        BankEntry {
            slot: 102,
            bank_id: 0x0102_0304_0506_0708,
            parent_slot: 101,
            parent_bank_id: 201,
            bank_flags: 0,
            _pad: Pad::ZERO,
        },
    ]
}

fn e_banks_reply(out: &mut [u8]) -> Result<usize, WireError> {
    let mut encoder = BanksReplyEncoder::new(out, &v_banks_reply())?;
    for bank in v_banks() {
        encoder.bank(&bank)?;
    }
    encoder.finish()
}

fn g_banks_reply() -> Vec<u8> {
    B::default()
        .prefix(&P)
        .u64(77)
        .u64(100)
        .u64(200)
        .u16(2)
        .u8(0b0000_1010)
        .zeros(5)
        .u64(101)
        .u64(201)
        .u64(100)
        .u64(200)
        .u8(1)
        .zeros(7)
        .u64(102)
        .u64(0x0102_0304_0506_0708)
        .u64(101)
        .u64(201)
        .u8(0)
        .zeros(7)
        .done()
}

fn v_loss() -> Loss {
    Loss::synthesised(
        0x0102_0304_0506_0708,
        3,
        LossCauseCode::Overrun,
        LOST_UNKNOWN,
    )
}

fn e_loss(out: &mut [u8]) -> Result<usize, WireError> {
    v_loss().encode(out)
}

/// Written out byte by byte.
fn g_loss() -> Vec<u8> {
    #[rustfmt::skip]
    let bytes = [
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // publish_ns
        0, 0, 0, 0, 0, 0, 0, 0, // slot
        0, 0, 0, 0, 0, 0, 0, 0, // bank_id
        0, 0, 0, 0, 0, 0, 0, 0, // commit_seq
        0x03, 0, 0, 0, // ring_id
        0x04, 0, 0, 0, // cause: overrun
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // lost: unknown
    ];
    bytes.to_vec()
}

fn v_bank_event() -> BankEvent {
    BankEvent {
        prefix: P,
        event: 5,
        _pad: Pad::ZERO,
        parent_slot: 0x5152_5354_5556_5758,
        parent_bank_id: 0x6162_6364_6566_6768,
    }
}

fn e_bank_event(out: &mut [u8]) -> Result<usize, WireError> {
    v_bank_event().encode(out)
}

fn g_bank_event() -> Vec<u8> {
    B::default()
        .prefix(&P)
        .u8(5)
        .zeros(7)
        .u64(0x5152_5354_5556_5758)
        .u64(0x6162_6364_6566_6768)
        .done()
}

fn v_subscription_active() -> SubscriptionActive {
    SubscriptionActive {
        prefix: P,
        sub_version: 0x7172_7374_7576_7778,
    }
}

fn e_subscription_active(out: &mut [u8]) -> Result<usize, WireError> {
    v_subscription_active().encode(out)
}

fn g_subscription_active() -> Vec<u8> {
    B::default().prefix(&P).u64(0x7172_7374_7576_7778).done()
}

fn e_caught_up(out: &mut [u8]) -> Result<usize, WireError> {
    CaughtUp::new(0x0102_0304_0506_0708).encode(out)
}

/// Written out byte by byte: T, and nothing else of the prefix.
fn g_caught_up() -> Vec<u8> {
    #[rustfmt::skip]
    let bytes = [
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // publish_ns: T
        0, 0, 0, 0, 0, 0, 0, 0, // slot
        0, 0, 0, 0, 0, 0, 0, 0, // bank_id
        0, 0, 0, 0, 0, 0, 0, 0, // commit_seq
    ];
    bytes.to_vec()
}

fn v_inject_request() -> InjectRequest {
    InjectRequest {
        request_id: 0x0101_0101_0101_0101,
        generation: 2,
        target_slot: 3,
        target_bank_id: 4,
        trigger_commit_seq: 5,
        submit_ns: 6,
        trigger_signature: [0x6D; 64],
        req_flags: REQ_REQUIRE_TRIGGER,
        num_txs: 0xEE,
        _pad: Pad::ZERO,
    }
}

fn e_inject_request(out: &mut [u8]) -> Result<usize, WireError> {
    encode_inject_request(
        out,
        &v_inject_request(),
        &[&[0xAB; 1232][..], &[1, 2, 3][..]],
    )
}

/// Offsets: req_flags 112, num_txs 114, padding 115, first transaction
/// header 120 (len 120, padding 122), its bytes 128..1360, second header
/// 1360, its bytes 1368..1371, padding 1371..1376.
fn g_inject_request() -> Vec<u8> {
    B::default()
        .u64(0x0101_0101_0101_0101)
        .u64(2)
        .u64(3)
        .u64(4)
        .u64(5)
        .u64(6)
        .fill(0x6D, 64)
        .u16(2)
        .u8(2)
        .zeros(5)
        .u16(1232)
        .zeros(6)
        .fill(0xAB, 1232)
        .u16(3)
        .zeros(6)
        .bytes(&[1, 2, 3])
        .zeros(5)
        .done()
}

fn v_get_accounts() -> GetAccounts {
    GetAccounts {
        query_id: 9,
        generation: 8,
        bank_slot: 7,
        bank_id: 6,
        num_keys: 0xEEEE,
        _pad: Pad::ZERO,
    }
}

fn e_get_accounts(out: &mut [u8]) -> Result<usize, WireError> {
    encode_get_accounts(out, &v_get_accounts(), &[[0x41; 32], [0x42; 32]])
}

fn g_get_accounts() -> Vec<u8> {
    B::default()
        .u64(9)
        .u64(8)
        .u64(7)
        .u64(6)
        .u16(2)
        .zeros(6)
        .fill(0x41, 32)
        .fill(0x42, 32)
        .done()
}

fn v_changed_reply() -> ChangedReply {
    ChangedReply {
        prefix: P,
        query_id: 78,
        root_slot: 100,
        root_bank_id: 200,
        num: 0xEEEE,
        reply_flags: REPLY_MORE | REPLY_CLOSED_NOT_LISTED,
        bank_flags: CHANGED_BANK | CHANGED_ROOTED,
        _pad: Pad::ZERO,
    }
}

fn v_changed_accounts() -> [ChangedAccount; 2] {
    [
        ChangedAccount {
            pubkey: [0x61; 32],
            owner: [0x62; 32],
            lamports: 0x0102_0304_0506_0708,
            data_len: 653,
        },
        ChangedAccount {
            pubkey: [0x63; 32],
            owner: [0x64; 32],
            lamports: 0,
            data_len: 0,
        },
    ]
}

fn e_changed_reply(out: &mut [u8]) -> Result<usize, WireError> {
    let mut encoder = ChangedReplyEncoder::new(out, &v_changed_reply())?;
    for account in v_changed_accounts() {
        encoder.account(&account)?;
    }
    encoder.finish()
}

fn g_changed_reply() -> Vec<u8> {
    B::default()
        .prefix(&P)
        .u64(78)
        .u64(100)
        .u64(200)
        .u16(2)
        .u8(0b1000_1000)
        .u8(0b0000_0011)
        .zeros(4)
        .fill(0x61, 32)
        .fill(0x62, 32)
        .u64(0x0102_0304_0506_0708)
        .u64(653)
        .fill(0x63, 32)
        .fill(0x64, 32)
        .u64(0)
        .u64(0)
        .done()
}

fn v_get_changed_accounts() -> GetChangedAccounts {
    GetChangedAccounts {
        query_id: 9,
        generation: 8,
        from_slot: 7,
        bank_slot: 0,
        bank_id: 0,
        num_owners: 0xEEEE,
        form: CHANGED_FROM_SLOT,
        _pad: Pad::ZERO,
    }
}

fn e_get_changed_accounts(out: &mut [u8]) -> Result<usize, WireError> {
    encode_get_changed_accounts(out, &v_get_changed_accounts(), &[[0x71; 32], [0x72; 32]])
}

fn g_get_changed_accounts() -> Vec<u8> {
    B::default()
        .u64(9)
        .u64(8)
        .u64(7)
        .u64(0)
        .u64(0)
        .u16(2)
        .u8(1)
        .zeros(5)
        .fill(0x71, 32)
        .fill(0x72, 32)
        .done()
}

fn v_get_banks() -> GetBanks {
    GetBanks {
        query_id: 0x0102_0304_0506_0708,
        generation: 0x1112_1314_1516_1718,
    }
}

fn e_get_banks(out: &mut [u8]) -> Result<usize, WireError> {
    v_get_banks().encode(out)
}

fn g_get_banks() -> Vec<u8> {
    vec![
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12,
        0x11,
    ]
}

fn v_subscribe() -> SubscribeHeader {
    SubscribeHeader {
        sub_version: 0x0807_0605_0403_0201,
        flags: SUB_FULL_WRITE_SET | SUB_WANT_DESHRED,
        max_account_bytes: 0x0001_0000,
        num_owner_programs: 0xEEEE_EEEE,
        num_accounts: 0xEEEE_EEEE,
    }
}

fn e_subscribe(out: &mut [u8]) -> Result<usize, WireError> {
    encode_subscribe(
        out,
        &v_subscribe(),
        &[[0x51; 32]],
        &[[0x52; 32], [0x53; 32]],
    )
}

fn g_subscribe() -> Vec<u8> {
    B::default()
        .u64(0x0807_0605_0403_0201)
        .u32(3)
        .u32(0x0001_0000)
        .u32(1)
        .u32(2)
        .fill(0x51, 32)
        .fill(0x52, 32)
        .fill(0x53, 32)
        .done()
}

// ---- The table and the one parse entry every test goes through ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entry {
    Feed(u16),
    Inject,
    Query(u16),
    Subscribe,
}

struct Case {
    name: &'static str,
    entry: Entry,
    golden: Vec<u8>,
    encode: EncodeFn,
}

fn table() -> Vec<Case> {
    let case = |name, entry, golden, encode| Case {
        name,
        entry,
        golden,
        encode,
    };
    vec![
        case(
            "tx_commit_big",
            Entry::Feed(KIND_TX_COMMIT),
            g_tx_commit_big(),
            e_tx_commit_big as EncodeFn,
        ),
        case(
            "tx_commit_omitted",
            Entry::Feed(KIND_TX_COMMIT),
            g_tx_commit_omitted(),
            e_tx_commit_omitted,
        ),
        case(
            "account_write",
            Entry::Feed(KIND_ACCOUNT_WRITE),
            g_account_write(),
            e_account_write,
        ),
        case(
            "bank_status",
            Entry::Feed(KIND_BANK_STATUS),
            g_bank_status(),
            e_bank_status,
        ),
        case(
            "inject_result",
            Entry::Feed(KIND_INJECT_RESULT),
            g_inject_result(),
            e_inject_result,
        ),
        case(
            "deshred_tx",
            Entry::Feed(KIND_DESHRED_TX),
            g_deshred(),
            e_deshred,
        ),
        case(
            "query_reply",
            Entry::Feed(KIND_QUERY_REPLY),
            g_query_reply(),
            e_query_reply,
        ),
        case(
            "query_reply_empty",
            Entry::Feed(KIND_QUERY_REPLY),
            g_query_reply_empty(),
            e_query_reply_empty,
        ),
        case("loss", Entry::Feed(KIND_LOSS), g_loss(), e_loss),
        case(
            "bank_event",
            Entry::Feed(KIND_BANK_EVENT),
            g_bank_event(),
            e_bank_event,
        ),
        case(
            "subscription_active",
            Entry::Feed(KIND_SUBSCRIPTION_ACTIVE),
            g_subscription_active(),
            e_subscription_active,
        ),
        case(
            "banks_reply",
            Entry::Feed(KIND_BANKS_REPLY),
            g_banks_reply(),
            e_banks_reply,
        ),
        case(
            "changed_reply",
            Entry::Feed(KIND_CHANGED_REPLY),
            g_changed_reply(),
            e_changed_reply,
        ),
        case(
            "caught_up",
            Entry::Feed(KIND_CAUGHT_UP),
            g_caught_up(),
            e_caught_up,
        ),
        case(
            "deshred_wire_tx",
            Entry::Feed(KIND_DESHRED_WIRE_TX),
            g_deshred_wire(),
            e_deshred_wire,
        ),
        case(
            "inject_request",
            Entry::Inject,
            g_inject_request(),
            e_inject_request,
        ),
        case(
            "get_accounts",
            Entry::Query(KIND_GET_ACCOUNTS),
            g_get_accounts(),
            e_get_accounts,
        ),
        case(
            "get_banks",
            Entry::Query(KIND_GET_BANKS),
            g_get_banks(),
            e_get_banks,
        ),
        case(
            "get_changed_accounts",
            Entry::Query(KIND_GET_CHANGED_ACCOUNTS),
            g_get_changed_accounts(),
            e_get_changed_accounts,
        ),
        case("subscribe", Entry::Subscribe, g_subscribe(), e_subscribe),
    ]
}

fn golden(name: &str) -> Vec<u8> {
    table()
        .into_iter()
        .find(|case| case.name == name)
        .unwrap_or_else(|| panic!("no case {name}"))
        .golden
}

/// Zero bytes a ring record adds after a body of `len` bytes.
fn ring_padding(len: usize) -> usize {
    (16 - len % 16) % 16
}

/// The body as a consumer finds it in a ring: padded to the record
/// alignment with zeros.
fn ring_payload(body: &[u8]) -> Vec<u8> {
    let mut payload = body.to_vec();
    payload.resize(body.len() + ring_padding(body.len()), 0);
    payload
}

/// Visits everything a body exposes and returns the bytes it reached.
fn walk_body(body: &TxBodyView<'_>) -> usize {
    let keys = body.keys();
    assert_eq!(keys.len() as u32, body.fixed.num_keys());
    assert_eq!(keys.iter().count(), keys.len());
    assert_eq!(keys.is_empty(), body.fixed.num_keys() == 0);
    let mut total = TxBody::SIZE;
    for index in 0..keys.len() {
        total += keys.get(index).unwrap().len();
        body.is_writable(index).unwrap();
    }
    assert!(keys.get(keys.len()).is_none());
    assert!(body.is_writable(keys.len()).is_none());
    let lookups = body.lookup_table_keys();
    assert_eq!(lookups.len(), usize::from(body.fixed.num_lookup_tables));
    total += lookups.iter().count() * 32;
    let mut instructions = 0;
    for instruction in body.instructions() {
        instructions += 1;
        assert!(usize::from(instruction.program_index) < keys.len());
        assert_eq!(
            instruction.accounts.iter().count(),
            instruction.accounts.len()
        );
        for (position, index) in instruction.accounts.iter().enumerate() {
            assert!(usize::from(index) < keys.len());
            assert_eq!(instruction.accounts.get(position), Some(index));
        }
        assert!(
            instruction
                .accounts
                .get(instruction.accounts.len())
                .is_none()
        );
        total += 8 + instruction.accounts.len() * 2 + instruction.data.len();
    }
    assert_eq!(instructions, usize::from(body.fixed.num_instructions));
    total
}

fn walk_accounts(accounts: AccountWrites<'_>, expected: u16) -> usize {
    let mut total = 0;
    let mut count = 0;
    for account in accounts {
        count += 1;
        assert_eq!(account.data().len() as u32, account.fixed.copied_len);
        assert!(account.fixed.copied_len <= account.fixed.data_len);
        total += AccountWrite::SIZE + account.data().len();
    }
    assert_eq!(count, usize::from(expected));
    total
}

fn walk_feed(record: &FeedRecord<'_>) -> usize {
    let _ = record.prefix();
    match record {
        FeedRecord::TxCommit(view) => {
            assert_eq!(view.body().is_none(), view.fixed.body_omitted());
            let body = view.body().map_or(0, walk_body);
            let ext: usize = view
                .ext_sections()
                .map(|section| 8 + section.data.len())
                .sum();
            TxCommit::SIZE + body + walk_accounts(view.writes(), view.fixed.num_writes) + ext
        }
        FeedRecord::AccountWrite(record) => {
            FeedPrefix::SIZE + AccountWrite::SIZE + record.write.data().len()
        }
        FeedRecord::BankStatus(_) => BankStatus::SIZE,
        FeedRecord::InjectResult(result) => {
            for index in 0..8 {
                let _ = result.tx(index);
            }
            InjectResult::SIZE
        }
        FeedRecord::DeshredTx(view) => DeshredTx::SIZE + walk_body(&view.body),
        FeedRecord::DeshredWireTx(view) => DeshredWireTx::SIZE + view.wire().len(),
        FeedRecord::QueryReply(view) => {
            QueryReply::SIZE + walk_accounts(view.accounts(), view.fixed.num)
        }
        FeedRecord::Loss(_) => Loss::SIZE,
        FeedRecord::BankEvent(_) => BankEvent::SIZE,
        FeedRecord::SubscriptionActive(_) => SubscriptionActive::SIZE,
        FeedRecord::BanksReply(view) => {
            assert_eq!(view.banks().count(), usize::from(view.fixed.num));
            BanksReply::SIZE + view.banks().count() * BankEntry::SIZE
        }
        FeedRecord::ChangedReply(view) => {
            assert_eq!(view.accounts().count(), usize::from(view.fixed.num));
            ChangedReply::SIZE + view.accounts().count() * ChangedAccount::SIZE
        }
        FeedRecord::CaughtUp(record) => {
            assert_eq!(record.time_ns(), record.prefix.publish_ns);
            CaughtUp::SIZE
        }
    }
}

/// The parse entry of every table-driven and property test: the same
/// functions production code calls. Returns the bytes the result exposes.
fn parse_entry(entry: Entry, bytes: &[u8], framing: Framing) -> Result<usize, WireError> {
    match entry {
        Entry::Feed(kind) => {
            let record = match framing {
                Framing::RingPayload => FeedRecord::parse_exact(kind, bytes)?,
                Framing::Exact => FeedRecord::parse_framed(kind, bytes, framing)?,
            };
            assert_eq!(record.kind(), kind);
            Ok(walk_feed(&record))
        }
        Entry::Inject => {
            let view = match framing {
                Framing::RingPayload => parse_inject_record(KIND_INJECT_REQUEST, bytes)?,
                Framing::Exact => InjectRequestView::parse(bytes, framing)?,
            };
            let mut total = InjectRequest::SIZE;
            let mut count = 0;
            for tx in view.txs() {
                count += 1;
                assert!(tx.len() <= 1232);
                total += 8 + tx.len();
            }
            assert_eq!(count, usize::from(view.fixed.num_txs));
            assert!((1..=4).contains(&count));
            Ok(total)
        }
        Entry::Query(kind) => {
            let request = QueryRequest::parse(kind, bytes, framing)?;
            assert_eq!(request.kind(), kind);
            let _ = (request.query_id(), request.generation());
            Ok(match request {
                QueryRequest::GetAccounts(view) => {
                    assert_eq!(view.keys.len(), usize::from(view.fixed.num_keys));
                    assert!(view.keys.len() <= 100);
                    GetAccounts::SIZE + view.keys.iter().count() * 32
                }
                QueryRequest::GetBanks(_) => GetBanks::SIZE,
                QueryRequest::GetChangedAccounts(view) => {
                    assert_eq!(view.owners.len(), usize::from(view.fixed.num_owners));
                    assert!(view.owners.len() <= 120);
                    assert_eq!(view.fixed.scope(), Ok(view.scope));
                    GetChangedAccounts::SIZE + view.owners.iter().count() * 32
                }
            })
        }
        Entry::Subscribe => {
            // Never on a ring: there is only the exact form.
            let view = SubscribeView::parse(bytes)?;
            assert!(view.owner_programs.len() <= 256);
            assert!(view.accounts.len() <= 65_536);
            Ok(SubscribeHeader::SIZE
                + (view.owner_programs.iter().count() + view.accounts.iter().count()) * 32)
        }
    }
}

/// Cut points: all of them for a small case, a spread for a large one.
fn cuts(len: usize) -> Vec<usize> {
    if len <= 4096 {
        return (0..len).collect();
    }
    let mut cuts: Vec<usize> = (0..len).step_by(len / 700 + 1).collect();
    cuts.extend(len - 64..len);
    cuts
}

#[test]
fn encoders_produce_the_golden_bytes_into_dirty_scratch() {
    for case in table() {
        assert_eq!(case.golden.len() % 8, 0, "{}: body alignment", case.name);
        // Dirty scratch: every byte of padding must be written explicitly.
        let mut out = vec![0xFF; case.golden.len() + 40];
        let len = (case.encode)(&mut out).unwrap_or_else(|e| panic!("{}: {e:?}", case.name));
        assert_eq!(len, case.golden.len(), "{}: length", case.name);
        assert!(out[..len] == case.golden[..], "{}: bytes differ", case.name);
        assert!(
            out[len..].iter().all(|byte| *byte == 0xFF),
            "{}: wrote past the body",
            case.name
        );
        // An exactly sized buffer is enough.
        let mut exact = vec![0xFF; case.golden.len()];
        assert_eq!((case.encode)(&mut exact), Ok(len), "{}", case.name);
        assert!(exact == case.golden, "{}", case.name);
    }
}

#[test]
fn encoders_report_no_space_for_every_short_buffer() {
    for case in table() {
        for cut in cuts(case.golden.len()) {
            let mut out = vec![0xFF; cut];
            assert_eq!(
                (case.encode)(&mut out),
                Err(WireError::NoSpace),
                "{} into {cut} bytes",
                case.name
            );
        }
    }
}

#[test]
fn parsers_accept_the_goldens_and_enforce_the_framing() {
    for case in table() {
        let name = case.name;
        let golden = &case.golden;
        let exposed = parse_entry(case.entry, golden, Framing::Exact)
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert!(exposed <= golden.len(), "{name}");
        // Every strict prefix of the body is rejected.
        for cut in cuts(golden.len()) {
            assert!(
                parse_entry(case.entry, &golden[..cut], Framing::Exact).is_err(),
                "{name}: prefix of {cut} bytes accepted"
            );
        }
        // Zero bytes after the body: never part of an exact body.
        for extra in (1..=33).chain([4096]) {
            let mut long = golden.clone();
            long.resize(golden.len() + extra, 0);
            assert_eq!(
                parse_entry(case.entry, &long, Framing::Exact),
                Err(WireError::TrailingBytes),
                "{name}: {extra} trailing bytes"
            );
        }
        if case.entry == Entry::Subscribe {
            // Never on a ring.
            continue;
        }

        // The physical record: the body and exactly its alignment padding.
        let padding = ring_padding(golden.len());
        let payload = ring_payload(golden);
        assert_eq!(payload.len() % 16, 0);
        assert_eq!(
            parse_entry(case.entry, &payload, Framing::RingPayload),
            Ok(exposed),
            "{name}: ring payload"
        );
        // Every strict prefix of the payload is rejected, the bare body and
        // a partly padded one included.
        for cut in cuts(payload.len()) {
            assert!(
                parse_entry(case.entry, &payload[..cut], Framing::RingPayload).is_err(),
                "{name}: payload prefix of {cut} bytes accepted"
            );
        }
        // Any other amount of zero padding is wrong, in either direction.
        for extra in (0..=33).chain([4096]) {
            let mut other = golden.clone();
            other.resize(golden.len() + extra, 0);
            let expected = match extra.cmp(&padding) {
                core::cmp::Ordering::Less => Err(WireError::Truncated),
                core::cmp::Ordering::Equal => Ok(exposed),
                core::cmp::Ordering::Greater => Err(WireError::TrailingBytes),
            };
            assert_eq!(
                parse_entry(case.entry, &other, Framing::RingPayload),
                expected,
                "{name}: {extra} bytes of padding where {padding} belong"
            );
        }
        // Padding that is not zero.
        for dirty in golden.len()..payload.len() {
            let mut bad = payload.clone();
            bad[dirty] = 1;
            assert_eq!(
                parse_entry(case.entry, &bad, Framing::RingPayload),
                Err(WireError::NonZeroPadding),
                "{name}: dirty padding"
            );
        }
    }
}

/// The two shapes spelled out: a body that is 8 mod 16 and one that is
/// 16-aligned, then the inbound kinds under both framings.
#[test]
fn ring_framing_is_exact() {
    use WireError::*;
    let ring = Framing::RingPayload;
    let exact = Framing::Exact;
    let zeros_after = |body: &[u8], extra: usize| {
        let mut bytes = body.to_vec();
        bytes.resize(body.len() + extra, 0);
        bytes
    };

    // SUBSCRIPTION_ACTIVE: 40 bytes, so its record carries 8 bytes of padding.
    let body = g_subscription_active();
    assert_eq!(body.len(), 40);
    let value = v_subscription_active();
    assert_eq!(SubscriptionActive::parse(&body, exact), Ok(value));
    for (extra, expected) in [
        (0, Err(Truncated)),
        (1, Err(Truncated)),
        (7, Err(Truncated)),
        (8, Ok(value)),
        (9, Err(TrailingBytes)),
        (16, Err(TrailingBytes)),
        (24, Err(TrailingBytes)),
    ] {
        let bytes = zeros_after(&body, extra);
        assert_eq!(SubscriptionActive::parse(&bytes, ring), expected, "{extra}");
        assert_eq!(
            FeedRecord::parse_exact(KIND_SUBSCRIPTION_ACTIVE, &bytes).map(|r| r.kind()),
            expected.map(|_| KIND_SUBSCRIPTION_ACTIVE),
            "{extra}"
        );
        if extra != 0 {
            assert_eq!(SubscriptionActive::parse(&bytes, exact), Err(TrailingBytes));
        }
    }
    let mut dirty = zeros_after(&body, 8);
    dirty[47] = 1;
    assert_eq!(SubscriptionActive::parse(&dirty, ring), Err(NonZeroPadding));
    // The explicit framing gives the same answers through the dispatch.
    assert!(FeedRecord::parse_framed(KIND_SUBSCRIPTION_ACTIVE, &body, exact).is_ok());
    assert_eq!(
        FeedRecord::parse_framed(KIND_SUBSCRIPTION_ACTIVE, &body, ring).err(),
        Some(Truncated)
    );

    // BANK_STATUS: 128 bytes, already aligned, so no padding at all.
    let body = g_bank_status();
    assert_eq!(body.len(), 128);
    let value = v_bank_status();
    for framing in [exact, ring] {
        assert_eq!(BankStatus::parse(&body, framing), Ok(value));
        for extra in [1, 8, 15, 16, 32] {
            assert_eq!(
                BankStatus::parse(&zeros_after(&body, extra), framing),
                Err(TrailingBytes),
                "{extra} as {framing:?}"
            );
        }
        assert_eq!(BankStatus::parse(&body[..120], framing), Err(Truncated));
    }
    assert!(FeedRecord::parse_exact(KIND_BANK_STATUS, &body).is_ok());

    // GetBanks: 16 bytes, aligned.
    let body = g_get_banks();
    for framing in [exact, ring] {
        assert!(QueryRequest::parse(KIND_GET_BANKS, &body, framing).is_ok());
        assert_eq!(
            QueryRequest::parse(KIND_GET_BANKS, &zeros_after(&body, 8), framing).err(),
            Some(TrailingBytes)
        );
    }

    // GetAccounts with one key: 72 bytes, 8 bytes of padding on the ring.
    let mut out = [0xFFu8; 72];
    assert_eq!(
        encode_get_accounts(&mut out, &v_get_accounts(), &[[9; 32]]),
        Ok(72)
    );
    let on_ring = zeros_after(&out, 8);
    let parse = |bytes: &[u8], framing| {
        QueryRequest::parse(KIND_GET_ACCOUNTS, bytes, framing).map(|request| request.query_id())
    };
    assert_eq!(parse(&out, exact), Ok(9));
    assert_eq!(parse(&out, ring), Err(Truncated));
    assert_eq!(parse(&on_ring, ring), Ok(9));
    assert_eq!(parse(&on_ring, exact), Err(TrailingBytes));
    assert_eq!(parse(&zeros_after(&out, 16), ring), Err(TrailingBytes));

    // An inject request with one 1-byte transaction: 136 bytes, 8 of padding.
    let mut out = [0xFFu8; 136];
    assert_eq!(
        encode_inject_request(&mut out, &v_inject_request(), &[&[7u8][..]]),
        Ok(136)
    );
    let on_ring = zeros_after(&out, 8);
    let parse = |bytes: &[u8], framing| {
        InjectRequestView::parse(bytes, framing).map(|view| view.fixed.num_txs)
    };
    assert_eq!(parse(&out, exact), Ok(1));
    assert_eq!(parse(&out, ring), Err(Truncated));
    assert_eq!(parse(&on_ring, ring), Ok(1));
    assert_eq!(parse(&on_ring, exact), Err(TrailingBytes));
    assert_eq!(
        parse_inject_record(KIND_INJECT_REQUEST, &on_ring).map(|view| view.txs().count()),
        Ok(1)
    );
    assert_eq!(
        parse_inject_record(KIND_INJECT_REQUEST, &out).err(),
        Some(Truncated)
    );
    // The golden request is 1376 bytes: aligned, the same under both.
    let body = g_inject_request();
    assert_eq!(parse(&body, exact), Ok(2));
    assert_eq!(parse(&body, ring), Ok(2));
    assert_eq!(parse(&zeros_after(&body, 8), ring), Err(TrailingBytes));
}

#[test]
fn kinds_are_local_to_their_ring() {
    assert_eq!(
        [
            KIND_TX_COMMIT,
            KIND_ACCOUNT_WRITE,
            KIND_BANK_STATUS,
            KIND_INJECT_RESULT,
            KIND_DESHRED_TX,
            KIND_QUERY_REPLY,
            KIND_LOSS,
            KIND_BANK_EVENT,
            KIND_SUBSCRIPTION_ACTIVE,
            KIND_BANKS_REPLY,
            KIND_CHANGED_REPLY,
            KIND_CAUGHT_UP,
            KIND_DESHRED_WIRE_TX,
        ],
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]
    );
    assert_eq!(
        (
            KIND_INJECT_REQUEST,
            KIND_GET_ACCOUNTS,
            KIND_GET_BANKS,
            KIND_GET_CHANGED_ACCOUNTS
        ),
        (1, 1, 2, 3)
    );
    let zeros = [0u8; 256];
    for kind in [0, 14, 15, 0x100, KIND_PAD] {
        assert_eq!(
            FeedRecord::parse_exact(kind, &zeros).err(),
            Some(WireError::UnknownKind)
        );
    }
    for kind in [0, 4, KIND_PAD] {
        for framing in [Framing::Exact, Framing::RingPayload] {
            assert_eq!(
                QueryRequest::parse(kind, &zeros, framing).err(),
                Some(WireError::UnknownKind)
            );
        }
    }
    for kind in [0, 2, KIND_PAD] {
        assert_eq!(
            parse_inject_record(kind, &g_inject_request()).err(),
            Some(WireError::UnknownKind)
        );
    }
    // The same bytes mean different things on different rings: a GetBanks
    // body is not a feed record of kind 2.
    assert!(FeedRecord::parse_exact(KIND_GET_BANKS, &g_get_banks()).is_err());
}

// ---- The compatible feed reading (design 28.2 item 5) ----

/// The compatible reading of a known kind: the bytes the record exposes,
/// its prefix and whether trailing bytes were ignored.
fn compatible(kind: u16, bytes: &[u8]) -> Result<(usize, FeedPrefix, bool), WireError> {
    match FeedRecord::parse(kind, bytes)? {
        FeedItem::Known {
            record,
            ignored_trailing,
        } => {
            assert_eq!(record.kind(), kind);
            Ok((walk_feed(&record), *record.prefix(), ignored_trailing))
        }
        FeedItem::Unknown { kind, .. } => panic!("kind {kind} is known"),
    }
}

#[test]
fn unknown_feed_kinds_are_returned_with_their_raw_bytes() {
    let golden = ring_payload(&g_bank_event());
    for (kind, payload) in [
        (0, Vec::new()),
        (14, vec![1, 2, 3]),
        (15, golden.clone()),
        (0x7777, vec![0xFF; 48]),
        (KIND_PAD, vec![0; 16]),
    ] {
        let item = FeedRecord::parse(kind, &payload).unwrap();
        let FeedItem::Unknown {
            kind: raw_kind,
            payload: raw,
        } = item
        else {
            panic!("kind {kind}: {item:?}")
        };
        assert_eq!(raw_kind, kind);
        assert!(core::ptr::eq(raw, &payload[..]), "the bytes, not a copy");
        assert_eq!(
            FeedRecord::parse_exact(kind, &payload).err(),
            Some(WireError::UnknownKind)
        );
    }
}

/// Every feed golden: the compatible reading agrees with the strict one on
/// the ring payload and the bare body; zero padding within the record
/// alignment, or none, is clean; a dirty padding byte, zeros beyond the
/// alignment and an appended field are ignored and counted; a truncated
/// body is an error in both readings. The strict readings refuse every
/// tail.
#[test]
fn known_feed_kinds_ignore_and_report_trailing_bytes() {
    let mut cases = 0;
    for case in table() {
        let Entry::Feed(kind) = case.entry else {
            continue;
        };
        cases += 1;
        let name = case.name;
        let body = case.golden;
        let payload = ring_payload(&body);
        let walked = parse_entry(case.entry, &payload, Framing::RingPayload).unwrap();
        let strict = FeedRecord::parse_exact(kind, &payload).unwrap();
        let clean = (walked, *strict.prefix(), false);
        let ignored = (walked, *strict.prefix(), true);
        assert_eq!(compatible(kind, &payload), Ok(clean), "{name}");
        assert_eq!(compatible(kind, &body), Ok(clean), "{name} bare");

        let mut tails = vec![
            ([&payload[..], &[0; 16]].concat(), "zeros beyond"),
            ([&payload[..], &[0xAB; 16]].concat(), "appended field"),
            (
                [&body[..], &[0xAB; 16]].concat(),
                "appended to the bare body",
            ),
        ];
        if payload.len() > body.len() {
            let mut first = payload.clone();
            first[body.len()] = 1;
            let mut last = payload.clone();
            *last.last_mut().unwrap() = 0x80;
            tails.push((first, "first padding byte"));
            tails.push((last, "last padding byte"));
            tails.push((
                [&body[..], &vec![0; payload.len() - body.len() + 1][..]].concat(),
                "one zero too many",
            ));
        }
        for (bytes, what) in &tails {
            assert_eq!(compatible(kind, bytes), Ok(ignored), "{name}: {what}");
            assert!(
                FeedRecord::parse_exact(kind, bytes).is_err(),
                "{name}: {what}"
            );
            assert!(
                FeedRecord::parse_framed(kind, bytes, Framing::Exact).is_err(),
                "{name}: {what}"
            );
        }
        for cut in cuts(body.len()) {
            assert!(compatible(kind, &body[..cut]).is_err(), "{name} cut {cut}");
        }
    }
    assert_eq!(cases, 15);
}

/// Unknown extension sections are skipped by both readings, which still
/// check every section's header, length and padding.
#[test]
fn unknown_tx_extensions_are_skipped_and_their_tiling_stays_strict() {
    let body = g_tx_commit_big();
    let len = body.len();
    let sections = |bytes: &[u8]| -> Vec<(u16, Vec<u8>)> {
        let FeedItem::Known {
            record: FeedRecord::TxCommit(view),
            ..
        } = FeedRecord::parse(KIND_TX_COMMIT, bytes).unwrap()
        else {
            panic!("not a TX_COMMIT")
        };
        view.ext_sections()
            .map(|section| (section.section_kind, section.data.to_vec()))
            .collect()
    };
    let expected = vec![(0x7001, vec![9, 9, 9]), (2, Vec::new())];
    let payload = ring_payload(&body);
    assert_eq!(sections(&payload), expected);
    assert_eq!(sections(&[&payload[..], &[0xAB; 32]].concat()), expected);
    let FeedRecord::TxCommit(strict) = FeedRecord::parse_exact(KIND_TX_COMMIT, &payload).unwrap()
    else {
        panic!("not a TX_COMMIT")
    };
    assert_eq!(strict.ext_sections().count(), 2);

    // The first section: header at `len - 24`, 3 bytes of data, 5 of
    // padding; then the second section's 8-byte header. A length of 4
    // claims a padding byte that is genuinely zero: the sections still tile
    // `ext_len`, so both readings accept it, with that byte as data.
    let mut longer = body.clone();
    longer[len - 20] = 4;
    let expected = vec![(0x7001, vec![9, 9, 9, 0]), (2, Vec::new())];
    assert_eq!(sections(&ring_payload(&longer)), expected);
    assert!(FeedRecord::parse_exact(KIND_TX_COMMIT, &ring_payload(&longer)).is_ok());
    for (at, value, what) in [
        (len - 9, 1, "a dirty padding byte inside the sections"),
        (len - 20, 100, "a section longer than ext_len"),
        (len - 20, 17, "a section that runs past ext_len"),
        (len - 4, 1, "a last section past the end"),
    ] {
        let mut broken = body.clone();
        broken[at] = value;
        for bytes in [broken.clone(), ring_payload(&broken)] {
            assert!(FeedRecord::parse(KIND_TX_COMMIT, &bytes).is_err(), "{what}");
            assert!(
                FeedRecord::parse_exact(KIND_TX_COMMIT, &bytes).is_err(),
                "{what}"
            );
        }
    }

    // A nested `TxBody` length 8 bytes past the body (`body_len` at 132)
    // stays an error, even with an appended field after the record.
    let mut long_body = body.clone();
    long_body[132..136].copy_from_slice(&(BIG_BODY_LEN as u32 + 8).to_le_bytes());
    let appended = [&ring_payload(&long_body)[..], &[0xAB; 16]].concat();
    assert!(FeedRecord::parse(KIND_TX_COMMIT, &appended).is_err());
    assert!(FeedRecord::parse_exact(KIND_TX_COMMIT, &ring_payload(&long_body)).is_err());
}

#[test]
fn record_len_is_header_plus_body_rounded_to_16() {
    for (body, record) in [(0, 16), (1, 32), (16, 32), (40, 64), (56, 80), (144, 160)] {
        assert_eq!(record_len(body), Some(record));
    }
    assert_eq!(record_len(usize::MAX), None);
    assert_eq!(record_len(u32::MAX as usize), None);
}

// ---- Typed access to every field ----

#[test]
fn fixed_records_decode_to_the_values_that_were_encoded() {
    // The bare body, and the body as its ring record carries it.
    let framed = |body: Vec<u8>| {
        [
            (ring_payload(&body), Framing::RingPayload),
            (body, Framing::Exact),
        ]
    };
    for (bytes, framing) in framed(g_bank_status()) {
        assert_eq!(BankStatus::parse(&bytes, framing), Ok(v_bank_status()));
    }
    for (bytes, framing) in framed(g_inject_result()) {
        assert_eq!(InjectResult::parse(&bytes, framing), Ok(v_inject_result()));
    }
    for (bytes, framing) in framed(g_loss()) {
        assert_eq!(Loss::parse(&bytes, framing), Ok(v_loss()));
    }
    for (bytes, framing) in framed(g_bank_event()) {
        assert_eq!(BankEvent::parse(&bytes, framing), Ok(v_bank_event()));
    }
    for (bytes, framing) in framed(g_subscription_active()) {
        assert_eq!(
            SubscriptionActive::parse(&bytes, framing),
            Ok(v_subscription_active())
        );
    }
    for (bytes, framing) in framed(g_get_banks()) {
        assert_eq!(GetBanks::parse(&bytes, framing), Ok(v_get_banks()));
    }

    let status = v_bank_status();
    assert_eq!(status.leader(), Some(LeaderState::LeaderBankActive));
    assert_eq!(
        (status.prefix.slot, status.prefix.bank_id),
        (P.slot, P.bank_id)
    );

    let result = v_inject_result();
    assert_eq!(result.status(), Some(RequestStatus::TriggerNotCommitted));
    assert_eq!(
        [
            result.tx(0),
            result.tx(1),
            result.tx(2),
            result.tx(3),
            result.tx(4)
        ],
        [
            Some(TxStatus::CommittedOk),
            Some(TxStatus::CommittedFailed),
            Some(TxStatus::NotIncluded),
            Some(TxStatus::NotAttempted),
            None,
        ]
    );
    assert_eq!(result.retries, 8);

    let loss = v_loss();
    assert_eq!(loss.cause_code(), Some(LossCauseCode::Overrun));
    assert_eq!(loss.lost_count(), None);
    assert_eq!(
        loss.prefix,
        FeedPrefix {
            publish_ns: 0x0102_0304_0506_0708,
            slot: 0,
            bank_id: 0,
            commit_seq: 0
        }
    );
    let counted = Loss::synthesised(1, 0, LossCauseCode::RingFullOrGap, 12);
    assert_eq!((counted.cause, counted.lost_count()), (1, Some(12)));

    assert_eq!(v_bank_event().kind(), Some(BankEventKind::Discarded));
    assert_eq!(v_subscription_active().watermark(), P.commit_seq);
}

#[test]
fn code_fields_have_exactly_the_assigned_values() {
    use RequestStatus as R;
    let statuses = [
        R::Executed,
        R::BadEncoding,
        R::StaleGeneration,
        R::Unsupported,
        R::DuplicateRequest,
        R::RateLimited,
        R::BamActive,
        R::NotLeader,
        R::StaleBank,
        R::DuplicateTx,
        R::SigVerify,
        R::Sanitize,
        R::Blacklisted,
        R::AlreadyProcessed,
        R::AccountInUse,
        R::CostLimit,
        R::RecordFailed,
        R::TriggerNotCommitted,
    ];
    for (value, status) in statuses.into_iter().enumerate() {
        assert_eq!(RequestStatus::from_wire(value as u8), Some(status));
        assert_eq!(status.to_wire(), value as u8);
    }
    for value in 18..=255 {
        assert_eq!(RequestStatus::from_wire(value), None);
    }

    use {BankEventKind as E, LossCauseCode as L, TxStatus as T};
    let events = [E::Created, E::Frozen, E::Rooted, E::Dead, E::Discarded];
    let causes = [L::RingFullOrGap, L::NoRing, L::EventsContention, L::Overrun];
    let tx = [
        T::NotAttempted,
        T::CommittedOk,
        T::CommittedFailed,
        T::NotIncluded,
    ];
    let origins = [
        Origin::ReplayOrOther,
        Origin::LeaderBanking,
        Origin::LeaderBundle,
        Origin::MevInject,
    ];
    let versions = [TxVersion::Legacy, TxVersion::V0, TxVersion::V1];
    for value in 0..=255u8 {
        let index = usize::from(value);
        assert_eq!(
            BankEventKind::from_wire(value),
            index.checked_sub(1).and_then(|i| events.get(i)).copied()
        );
        assert_eq!(
            LossCauseCode::from_wire(u32::from(value)),
            index.checked_sub(1).and_then(|i| causes.get(i)).copied()
        );
        assert_eq!(TxStatus::from_wire(value), tx.get(index).copied());
        assert_eq!(Origin::from_wire(value), origins.get(index).copied());
        assert_eq!(TxVersion::from_wire(value), versions.get(index).copied());
        assert_eq!(
            LeaderState::from_wire(value),
            [LeaderState::NotLeader, LeaderState::LeaderBankActive]
                .get(index)
                .copied()
        );
    }
    assert_eq!(LossCauseCode::from_wire(u32::MAX), None);
    assert_eq!(E::Discarded.to_wire(), 5);
    assert_eq!(L::Overrun.to_wire(), 4);

    // Flag bit positions.
    assert_eq!(
        (
            TX_ORIGIN_MASK,
            TX_WRITES_TRUNCATED,
            TX_HAS_EXT,
            TX_BODY_OMITTED
        ),
        (7, 8, 16, 32)
    );
    assert_eq!(
        (
            ACCT_EXECUTABLE,
            ACCT_DATA_TRUNCATED,
            ACCT_MISSING,
            ACCT_CLOSED,
            ACCT_DATA_OMITTED
        ),
        (1, 2, 4, 8, 16)
    );
    assert_eq!(
        (
            REPLY_FROZEN,
            REPLY_LIVE,
            REPLY_BANK_NOT_FOUND,
            REPLY_MORE,
            REPLY_ABORTED
        ),
        (1, 2, 4, 8, 16)
    );
    assert_eq!((REQ_ALL_OR_NOTHING, REQ_REQUIRE_TRIGGER), (1, 2));
    assert_eq!(
        (
            SUB_FULL_WRITE_SET,
            SUB_WANT_DESHRED,
            SUB_DESHRED_ALL,
            BANK_FROZEN,
            DESHRED_ENTRY_FRAMED,
            LOSS_FLAG_DESHRED
        ),
        (1, 2, 4, 1, 1, 1)
    );
    assert_eq!(
        (TX_INDEX_UNKNOWN, ERR_IX_NONE, LOST_UNKNOWN),
        (u32::MAX, 0xFF, u64::MAX)
    );
}

#[test]
fn unassigned_codes_and_flag_bits_are_returned_raw_not_rejected() {
    // Origins 4..7 and the two unassigned flag bits.
    for tx_flags in [4u8, 7, 0x40, 0x80, 0xC7] {
        let mut bytes = g_tx_commit_omitted();
        bytes[129] = tx_flags | TX_BODY_OMITTED;
        let view = TxCommitView::parse(&bytes, Framing::Exact).unwrap();
        assert_eq!(view.fixed.tx_flags, tx_flags | TX_BODY_OMITTED);
        assert_eq!(
            view.fixed.origin(),
            Origin::from_wire(tx_flags & 7),
            "flags {tx_flags:#x}"
        );
    }
    for origin in 0..4u8 {
        let mut bytes = g_tx_commit_omitted();
        bytes[129] = origin | TX_BODY_OMITTED;
        let view = TxCommitView::parse(&bytes, Framing::Exact).unwrap();
        assert_eq!(view.fixed.origin().map(Origin::to_wire), Some(origin));
    }

    let mut bytes = g_inject_result();
    bytes[72] = 200;
    bytes[76] = 9;
    let result = InjectResult::parse(&bytes, Framing::Exact).unwrap();
    assert_eq!((result.request_status, result.status()), (200, None));
    assert_eq!((result.tx_status[0], result.tx(0)), (9, None));

    let mut bytes = g_bank_event();
    bytes[32] = 0;
    assert_eq!(
        BankEvent::parse(&bytes, Framing::Exact).unwrap().kind(),
        None
    );
    let mut bytes = g_loss();
    bytes[36] = 9;
    assert_eq!(
        Loss::parse(&bytes, Framing::Exact).unwrap().cause_code(),
        None
    );
    let mut bytes = g_bank_status();
    bytes[32] = 2;
    assert_eq!(
        BankStatus::parse(&bytes, Framing::Exact).unwrap().leader(),
        None
    );

    // Request flags, including ALL_OR_NOTHING, reach the validator: the
    // reject code is its decision.
    let mut bytes = g_inject_request();
    bytes[112] = 0xFF;
    bytes[113] = 0xFF;
    let view = InjectRequestView::parse(&bytes, Framing::Exact).unwrap();
    assert_eq!(view.fixed.req_flags, 0xFFFF);
    assert!(view.fixed.all_or_nothing() && view.fixed.require_trigger());
}

#[test]
fn tx_commit_exposes_every_part() {
    // As a consumer finds it: 80,344 bytes of body and 8 of record padding.
    let bytes = ring_payload(&g_tx_commit_big());
    assert_eq!(bytes.len(), BIG_COMMIT_LEN + 8);
    let FeedRecord::TxCommit(view) = FeedRecord::parse_exact(KIND_TX_COMMIT, &bytes).unwrap()
    else {
        panic!("not a TX_COMMIT");
    };
    let expected = TxCommit {
        tx_flags: 2 | TX_WRITES_TRUNCATED | TX_HAS_EXT,
        num_writes: 3,
        body_len: BIG_BODY_LEN as u32,
        ext_len: 24,
        ..v_tx_commit_big()
    };
    assert_eq!(view.fixed, expected);
    assert_eq!(view.fixed.origin(), Some(Origin::LeaderBundle));
    assert!(view.fixed.writes_truncated() && view.fixed.has_ext());
    assert!(!view.fixed.body_omitted() && !view.fixed.is_ok());

    let body = view.body().unwrap();
    assert_eq!(body.fixed, big_body());
    assert_eq!(body.fixed.tx_version(), Some(TxVersion::V1));
    assert_eq!(body.keys().len(), 303);
    for index in 0..BIG_KEYS {
        let at = index as usize;
        assert_eq!(body.keys().get(at), Some(&key(index)));
        assert_eq!(body.is_writable(at), Some(index % 3 == 0), "key {index}");
    }
    assert_eq!(body.is_writable(303), None);
    let lookups: Vec<_> = body.lookup_table_keys().iter().copied().collect();
    assert_eq!(lookups, vec![[0xA0; 32], [0xA1; 32]]);

    let instructions: Vec<_> = body.instructions().collect();
    assert_eq!(instructions.len(), 3);
    assert_eq!(instructions[0].program_index, 299);
    assert_eq!(
        instructions[0].accounts.iter().collect::<Vec<_>>(),
        vec![0, 256, 302]
    );
    assert_eq!(instructions[0].accounts.get(2), Some(302));
    assert_eq!(instructions[0].data, &[1, 2, 3, 4, 5]);
    assert_eq!(instructions[1].program_index, 1);
    assert!(instructions[1].accounts.is_empty());
    assert_eq!(instructions[1].data, &big_data()[..]);
    assert_eq!(instructions[2].program_index, 2);
    assert_eq!(instructions[2].accounts.iter().collect::<Vec<_>>(), vec![1]);
    assert!(instructions[2].data.is_empty());

    let writes: Vec<_> = view.writes().collect();
    assert_eq!(writes.len(), 3);
    // Complete.
    assert_eq!(writes[0].fixed.pubkey, [0x01; 32]);
    assert_eq!(writes[0].fixed.owner, [0x02; 32]);
    assert_eq!(writes[0].fixed.lamports, 0x0303_0303_0303_0303);
    assert_eq!(
        (writes[0].fixed.data_len, writes[0].fixed.copied_len),
        (5, 5)
    );
    assert!(writes[0].fixed.executable() && writes[0].fixed.data_complete());
    assert_eq!(writes[0].data(), &[1, 2, 3, 4, 5]);
    // Truncated: the account is still there, with its real length.
    assert_eq!(
        (writes[1].fixed.data_len, writes[1].fixed.copied_len),
        (1000, 8)
    );
    assert!(writes[1].fixed.data_truncated() && !writes[1].fixed.data_complete());
    assert_eq!(writes[1].data(), &[0xEE; 8]);
    // Omitted and closed: key, owner, lamports and length without data.
    assert_eq!(writes[2].fixed.pubkey, [0x06; 32]);
    assert_eq!(
        (writes[2].fixed.data_len, writes[2].fixed.copied_len),
        (77, 0)
    );
    assert!(writes[2].fixed.data_omitted() && writes[2].fixed.closed());
    assert!(!writes[2].fixed.executable() && !writes[2].fixed.missing());
    assert_eq!(writes[2].fixed.lamports, 0);
    assert!(writes[2].data().is_empty());

    // Extension sections of kinds nobody knows are skipped by their bounds.
    let sections: Vec<_> = view.ext_sections().collect();
    assert_eq!(
        sections,
        vec![
            ExtSection {
                section_kind: 0x7001,
                data: &[9, 9, 9]
            },
            ExtSection {
                section_kind: 2,
                data: &[]
            },
        ]
    );

    let bytes = g_tx_commit_omitted();
    let omitted = TxCommitView::parse(&bytes, Framing::Exact).unwrap();
    assert!(omitted.body().is_none());
    assert_eq!(omitted.fixed.origin(), Some(Origin::MevInject));
    assert_eq!(omitted.fixed.tx_index, TX_INDEX_UNKNOWN);
    assert_eq!(omitted.fixed.err_ix, ERR_IX_NONE);
    assert_eq!(omitted.writes().count(), 0);
    assert_eq!(omitted.ext_sections().count(), 0);
}

#[test]
fn body_omitted_keeps_the_writes() {
    let mut out = vec![0xFF; 512];
    let mut encoder = TxCommitEncoder::new(&mut out, &v_tx_commit_omitted()).unwrap();
    encoder
        .write(&account(1, 2, 3, 4, 0), &[1, 2, 3, 4])
        .unwrap();
    let len = encoder.finish().unwrap();
    let view = TxCommitView::parse(&out[..len], Framing::Exact).unwrap();
    assert!(view.fixed.body_omitted());
    assert_eq!(view.fixed.body_len, 0);
    assert!(view.body().is_none());
    let writes: Vec<_> = view.writes().collect();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].data(), &[1, 2, 3, 4]);
}

#[test]
fn replies_and_requests_expose_every_part() {
    let bytes = g_query_reply();
    let view = QueryReplyView::parse(&bytes, Framing::Exact).unwrap();
    assert_eq!(view.fixed.query_id, 0x0F0E_0D0C_0B0A_0908);
    assert_eq!(view.fixed.prefix, P);
    assert!(view.fixed.frozen() && view.fixed.more());
    assert!(!view.fixed.live() && !view.fixed.bank_not_found() && !view.fixed.aborted());
    let accounts: Vec<_> = view.accounts().collect();
    assert_eq!(accounts.len(), 2);
    assert_eq!(accounts[0].data(), &[7, 8, 9]);
    assert!(accounts[1].fixed.missing());
    assert_eq!(accounts[1].fixed.pubkey, [0x33; 32]);

    let bytes = g_query_reply_empty();
    let empty = QueryReplyView::parse(&bytes, Framing::Exact).unwrap();
    assert!(empty.fixed.bank_not_found() && empty.fixed.aborted());
    assert!(!empty.fixed.more() && !empty.fixed.frozen());
    assert_eq!(empty.accounts().count(), 0);

    let bytes = g_banks_reply();
    let view = BanksReplyView::parse(&bytes, Framing::Exact).unwrap();
    assert_eq!(
        (
            view.fixed.query_id,
            view.fixed.root_slot,
            view.fixed.root_bank_id
        ),
        (77, 100, 200)
    );
    assert!(view.fixed.live() && view.fixed.more() && !view.fixed.frozen());
    let banks: Vec<_> = view.banks().collect();
    assert_eq!(banks, v_banks().to_vec());
    assert!(banks[0].frozen() && !banks[1].frozen());

    let bytes = g_account_write();
    let record = AccountWriteRecord::parse(&bytes, Framing::Exact).unwrap();
    assert_eq!(record.prefix, P);
    assert_eq!(record.write.fixed.lamports, 0x0102_0304_0506_0708);
    assert_eq!(record.write.data(), &[1, 2, 3, 4, 5, 6, 7, 8, 9]);

    let bytes = g_deshred();
    let view = DeshredTxView::parse(&bytes, Framing::Exact).unwrap();
    assert_eq!(
        view.fixed,
        DeshredTx {
            body_len: SMALL_BODY_LEN as u32,
            ..v_deshred()
        }
    );
    assert_eq!(view.body.fixed, small_body());
    assert_eq!(view.body.keys().get(1), Some(&KEY_B));
    assert_eq!(view.body.lookup_table_keys().get(0), Some(&LUT));
    assert_eq!(view.body.is_writable(0), Some(true));

    let bytes = g_inject_request();
    let view = InjectRequestView::parse(&bytes, Framing::Exact).unwrap();
    assert_eq!(
        view.fixed,
        InjectRequest {
            num_txs: 2,
            ..v_inject_request()
        }
    );
    assert!(view.fixed.require_trigger() && !view.fixed.all_or_nothing());
    assert_eq!(view.fixed.trigger_signature, [0x6D; 64]);
    let txs: Vec<_> = view.txs().collect();
    assert_eq!(txs, vec![&[0xAB; 1232][..], &[1, 2, 3][..]]);

    let bytes = g_get_accounts();
    let view = GetAccountsView::parse(&bytes, Framing::Exact).unwrap();
    assert_eq!(
        (
            view.fixed.query_id,
            view.fixed.generation,
            view.fixed.bank_slot,
            view.fixed.bank_id
        ),
        (9, 8, 7, 6)
    );
    assert_eq!(
        view.keys.iter().copied().collect::<Vec<_>>(),
        vec![[0x41; 32], [0x42; 32]]
    );

    let bytes = g_subscribe();
    let view = SubscribeView::parse(&bytes).unwrap();
    assert_eq!(
        view.header,
        SubscribeHeader {
            num_owner_programs: 1,
            num_accounts: 2,
            ..v_subscribe()
        }
    );
    assert!(view.header.full_write_set() && view.header.want_deshred());
    assert_eq!(view.owner_programs.get(0), Some(&[0x51; 32]));
    assert_eq!(view.accounts.get(1), Some(&[0x53; 32]));
    assert_eq!(view.accounts.get(2), None);
}

#[test]
fn stated_bounds_are_enforced_at_both_ends() {
    // GetAccounts: 0 and 100 keys are fine, 101 is not.
    let keys = vec![[7u8; 32]; 101];
    let mut out = vec![0u8; 40 + 101 * 32];
    assert_eq!(
        encode_get_accounts(&mut out, &v_get_accounts(), &[]),
        Ok(40)
    );
    let empty = GetAccountsView::parse(&out[..40], Framing::Exact).unwrap();
    assert!(empty.keys.is_empty());
    let len = encode_get_accounts(&mut out, &v_get_accounts(), &keys[..100]).unwrap();
    assert_eq!(len, 40 + 3200);
    assert_eq!(
        GetAccountsView::parse(&out[..len], Framing::Exact)
            .unwrap()
            .keys
            .len(),
        100
    );
    assert_eq!(
        encode_get_accounts(&mut out, &v_get_accounts(), &keys),
        Err(WireError::Count)
    );
    let too_many = B::default()
        .zeros(32)
        .u16(101)
        .zeros(6)
        .zeros(101 * 32)
        .done();
    assert_eq!(
        GetAccountsView::parse(&too_many, Framing::Exact).err(),
        Some(WireError::Count)
    );

    // Inject: 1..=4 transactions of at most 1232 bytes.
    let tx = [0x55u8; 1233];
    let mut out = vec![0u8; 8192];
    let four: [&[u8]; 4] = [&tx[..1232], &tx[..0], &tx[..1], &tx[..1232]];
    let len = encode_inject_request(&mut out, &v_inject_request(), &four).unwrap();
    assert_eq!(len, 120 + (8 + 1232) + 8 + (8 + 8) + (8 + 1232));
    let view = InjectRequestView::parse(&out[..len], Framing::Exact).unwrap();
    assert_eq!(view.fixed.num_txs, 4);
    assert_eq!(view.txs().collect::<Vec<_>>(), four.to_vec());
    assert_eq!(
        encode_inject_request(&mut out, &v_inject_request(), &[]),
        Err(WireError::Count)
    );
    let five: [&[u8]; 5] = [&tx[..1]; 5];
    assert_eq!(
        encode_inject_request(&mut out, &v_inject_request(), &five),
        Err(WireError::Count)
    );
    assert_eq!(
        encode_inject_request(&mut out, &v_inject_request(), &[&tx[..]]),
        Err(WireError::TooLong)
    );

    // Subscription: 256 owner programs and 65,536 accounts at most. The
    // counts are checked before any key is looked at.
    let header = |owners: u32, accounts: u32| {
        B::default()
            .u64(1)
            .u32(0)
            .u32(0)
            .u32(owners)
            .u32(accounts)
            .done()
    };
    assert_eq!(
        SubscribeView::parse(&header(0, 0)).map(|v| v.accounts.len()),
        Ok(0)
    );
    for (owners, accounts) in [(257, 0), (0, 65_537), (u32::MAX, u32::MAX)] {
        assert_eq!(
            SubscribeView::parse(&header(owners, accounts)).err(),
            Some(WireError::Count)
        );
    }
    let owners = vec![[1u8; 32]; 257];
    let mut out = vec![0u8; 24 + 257 * 32];
    assert_eq!(
        encode_subscribe(&mut out, &v_subscribe(), &owners, &[]),
        Err(WireError::Count)
    );
    let len = encode_subscribe(&mut out, &v_subscribe(), &owners[..256], &[]).unwrap();
    assert_eq!(
        SubscribeView::parse(&out[..len])
            .unwrap()
            .owner_programs
            .len(),
        256
    );
    let accounts = vec![[2u8; 32]; 65_537];
    let mut out = vec![0u8; 24 + 65_537 * 32];
    assert_eq!(
        encode_subscribe(&mut out, &v_subscribe(), &[], &accounts),
        Err(WireError::Count)
    );
    let len = encode_subscribe(&mut out, &v_subscribe(), &[], &accounts[..65_536]).unwrap();
    assert_eq!(
        SubscribeView::parse(&out[..len]).unwrap().accounts.len(),
        65_536
    );

    // INJECT_RESULT: `tx_status` has four entries.
    let mut result = v_inject_result();
    result.num_txs = 5;
    assert_eq!(result.encode(&mut [0u8; 80]), Err(WireError::Count));
}

// ---- Malformed input ----

#[derive(Clone, Copy, Debug)]
enum Edit {
    U8(usize, u8),
    U16(usize, u16),
    U32(usize, u32),
}

fn apply(bytes: &mut [u8], edit: Edit) {
    match edit {
        Edit::U8(at, value) => bytes[at] = value,
        Edit::U16(at, value) => bytes[at..at + 2].copy_from_slice(&value.to_le_bytes()),
        Edit::U32(at, value) => bytes[at..at + 4].copy_from_slice(&value.to_le_bytes()),
    }
}

/// Applies each edit set to the golden and expects the given error from the
/// exact parse; `None` means the result must be valid.
fn check_edits(name: &str, entry: Entry, vectors: &[(&[Edit], Option<WireError>)]) {
    let golden = golden(name);
    for (edits, expected) in vectors {
        let mut bytes = golden.clone();
        for edit in *edits {
            apply(&mut bytes, *edit);
        }
        let got = parse_entry(entry, &bytes, Framing::Exact);
        match expected {
            Some(error) => assert_eq!(got.err(), Some(*error), "{name}: {edits:?}"),
            None => assert!(got.is_ok(), "{name}: {edits:?} gave {got:?}"),
        }
        // The same bytes as they sit in a ring, zero-padded to 16. The
        // edit may have changed a length, so the padding the *edited* body
        // calls for is not necessarily what was appended: physical zero
        // bytes can legitimately be read as content (account data, an empty
        // extension section). The oracle is computed independently of the
        // ring framing: bodies are 8-aligned and payloads 16-aligned, so
        // the body is either the whole payload or the payload without
        // eight trailing zero bytes, each judged by the exact parser.
        if entry != Entry::Subscribe {
            let payload = ring_payload(&bytes);
            assert_eq!(payload.len() % 16, 0);
            let whole = parse_entry(entry, &payload, Framing::Exact);
            let short = payload
                .len()
                .checked_sub(8)
                .filter(|cut| payload[*cut..].iter().all(|byte| *byte == 0))
                .map(|cut| parse_entry(entry, &payload[..cut], Framing::Exact));
            assert!(
                !(whole.is_ok() && matches!(short, Some(Ok(_)))),
                "{name}: {edits:?} has two valid bodies"
            );
            let oracle = match (whole, short) {
                (Ok(exposed), _) | (Err(_), Some(Ok(exposed))) => Some(exposed),
                _ => None,
            };
            let from_ring = parse_entry(entry, &payload, Framing::RingPayload);
            assert_eq!(
                from_ring.ok(),
                oracle,
                "{name}: {edits:?} from a ring gave {from_ring:?}"
            );
            // A valid exact body is always valid with its own padding.
            if expected.is_none() {
                assert_eq!(from_ring.ok(), got.ok(), "{name}: {edits:?}");
            }
        }
    }
}

/// The two vectors where the exact body is truncated but the physical
/// record is a different, valid record: the outer zero bytes are claimed by
/// a length inside it. The strict decoder is right in both readings.
#[test]
fn physical_zero_bytes_can_be_claimed_by_a_declared_length() {
    // ACCOUNT_WRITE with 17 data bytes declared where 9 were encoded: the
    // 136-byte body is short, the 144-byte payload holds exactly 17 + 7.
    let mut bytes = g_account_write();
    apply(&mut bytes, Edit::U32(104, 17));
    apply(&mut bytes, Edit::U32(108, 17));
    assert_eq!(
        AccountWriteRecord::parse(&bytes, Framing::Exact).err(),
        Some(WireError::Truncated)
    );
    let payload = ring_payload(&bytes);
    assert_eq!(payload.len(), 144);
    for framing in [Framing::RingPayload, Framing::Exact] {
        let record = AccountWriteRecord::parse(&payload, framing).unwrap();
        assert_eq!(
            record.write.data(),
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(record.write.fixed.data_len, 17);
    }
    // One more declared byte and nothing fits any more.
    apply(&mut bytes, Edit::U32(104, 25));
    apply(&mut bytes, Edit::U32(108, 25));
    assert!(AccountWriteRecord::parse(&ring_payload(&bytes), Framing::RingPayload).is_err());

    // TX_COMMIT with ext_len 32 where 24 were encoded: the eight outer
    // zero bytes are a well-formed empty section of kind 0.
    let mut bytes = g_tx_commit_big();
    apply(&mut bytes, Edit::U32(140, 32));
    assert_eq!(
        TxCommitView::parse(&bytes, Framing::Exact).err(),
        Some(WireError::Truncated)
    );
    let payload = ring_payload(&bytes);
    assert_eq!(payload.len(), BIG_COMMIT_LEN + 8);
    for framing in [Framing::RingPayload, Framing::Exact] {
        let view = TxCommitView::parse(&payload, framing).unwrap();
        assert_eq!(view.fixed.ext_len, 32);
        let sections: Vec<_> = view.ext_sections().collect();
        assert_eq!(sections.len(), 3);
        assert_eq!(
            sections[2],
            ExtSection {
                section_kind: 0,
                data: &[]
            }
        );
    }
    // The unedited record keeps its two sections and its padding.
    let payload = ring_payload(&g_tx_commit_big());
    let view = TxCommitView::parse(&payload, Framing::RingPayload).unwrap();
    assert_eq!(view.ext_sections().count(), 2);
    assert_eq!(
        TxCommitView::parse(&payload, Framing::Exact).err(),
        Some(WireError::TrailingBytes)
    );
}

#[test]
fn malformed_tx_bodies_are_rejected() {
    use {Edit::*, WireError::*};
    const AT: usize = DESHRED_BODY_AT;
    check_edits(
        "deshred_tx",
        Entry::Feed(KIND_DESHRED_TX),
        &[
            // Reserved bytes of the fixed part.
            (&[U8(AT + 35, 1)], Some(NonZeroPadding)),
            (&[U8(AT + 44, 1)], Some(NonZeroPadding)),
            (&[U8(AT + 47, 0x80)], Some(NonZeroPadding)),
            // Counts that do not match the bytes.
            (&[U16(AT + 36, 2)], Some(Truncated)),
            (&[U16(AT + 36, 0xFFFF)], Some(Truncated)),
            (
                &[U16(AT + 38, 0xFFFF), U16(AT + 40, 0xFFFF)],
                Some(Truncated),
            ),
            (&[U8(AT + 34, 2)], Some(Truncated)),
            (&[U8(AT + 34, 0)], Some(NonZeroPadding)),
            (&[U16(AT + 42, 0)], Some(TrailingBytes)),
            (&[U16(AT + 42, 2)], Some(Truncated)),
            (&[U16(AT + 42, 0xFFFF)], Some(Truncated)),
            // Writable bitmap: a bit past the last key, dirty padding.
            (&[U8(AT + 144, 0b111)], Some(NonZeroPadding)),
            (&[U8(AT + 144, 0x80)], Some(NonZeroPadding)),
            (&[U8(AT + 145, 1)], Some(NonZeroPadding)),
            (&[U8(AT + 151, 1)], Some(NonZeroPadding)),
            // A clear bit is just a read-only key.
            (&[U8(AT + 144, 0b01)], None),
            // Indexes outside the key list.
            (&[U16(AT + 152, 2)], Some(Index)),
            (&[U16(AT + 152, 0xFFFF)], Some(Index)),
            (&[U16(AT + 160, 2)], Some(Index)),
            (&[U16(AT + 162, 0x0100)], Some(Index)),
            // Instruction lengths.
            (&[U16(AT + 154, 3)], Some(Index)),
            (&[U16(AT + 154, 0xFFFF)], Some(Truncated)),
            (&[U32(AT + 156, 5)], Some(Truncated)),
            (&[U32(AT + 156, u32::MAX)], Some(Truncated)),
            (&[U32(AT + 156, 0)], Some(NonZeroPadding)),
            (&[U8(AT + 165, 1)], Some(NonZeroPadding)),
            // body_len against the body.
            (&[U32(104, 160)], Some(Truncated)),
            (&[U32(104, 176)], Some(Truncated)),
            (&[U32(104, 0)], Some(Truncated)),
            (&[U32(104, u32::MAX)], Some(Truncated)),
            (&[U8(108, 1)], Some(NonZeroPadding)),
            // Unassigned version values are data.
            (&[U8(AT + 32, 3)], None),
            (&[U8(AT + 32, 0xFF)], None),
        ],
    );
    let mut bytes = g_deshred();
    bytes[AT + 32] = 3;
    let view = DeshredTxView::parse(&bytes, Framing::Exact).unwrap();
    assert_eq!(
        (view.body.fixed.version, view.body.fixed.tx_version()),
        (3, None)
    );
}

#[test]
fn malformed_accounts_are_rejected() {
    use {Edit::*, WireError::*};
    check_edits(
        "account_write",
        Entry::Feed(KIND_ACCOUNT_WRITE),
        &[
            // More copied than there is.
            (&[U32(108, 10)], Some(Length)),
            (&[U32(104, 8)], Some(Length)),
            (&[U32(104, 0)], Some(Length)),
            // A short copy that says nothing about it.
            (&[U32(104, 10)], Some(Flags)),
            (&[U32(104, u32::MAX)], Some(Flags)),
            // The same, flagged: a valid truncated account.
            (&[U32(104, 10), U32(112, ACCT_DATA_TRUNCATED)], None),
            (&[U32(104, u32::MAX), U32(112, ACCT_DATA_TRUNCATED)], None),
            // Truncated without being short; omitted with data.
            (&[U32(112, ACCT_DATA_TRUNCATED)], Some(Flags)),
            (&[U32(112, ACCT_DATA_OMITTED)], Some(Flags)),
            (&[U32(104, 10), U32(112, ACCT_DATA_OMITTED)], Some(Flags)),
            // Flags that say nothing about lengths, unassigned bits included.
            (&[U32(112, ACCT_EXECUTABLE)], None),
            (&[U32(112, 0xFFFF_FFE0 | ACCT_EXECUTABLE)], None),
            // The golden account has nine data bytes and lamports: it is
            // neither closed nor missing, and a standalone write is never
            // missing.
            (&[U32(112, ACCT_CLOSED)], Some(Flags)),
            (&[U32(112, ACCT_MISSING)], Some(Flags)),
            (
                &[U32(112, ACCT_EXECUTABLE | ACCT_CLOSED | ACCT_MISSING)],
                Some(Flags),
            ),
            (&[U32(112, u32::MAX)], Some(Flags)),
            // Padding.
            (&[U8(116, 1)], Some(NonZeroPadding)),
            (&[U8(119, 1)], Some(NonZeroPadding)),
            (&[U8(129, 1)], Some(NonZeroPadding)),
            (&[U8(135, 1)], Some(NonZeroPadding)),
            // copied_len against the bytes.
            (&[U32(104, 8), U32(108, 8)], Some(TrailingBytes)),
            // Sixteen "copied" bytes swallow the padding: valid, different.
            (&[U32(104, 16), U32(108, 16)], None),
            (&[U32(104, 17), U32(108, 17)], Some(Truncated)),
            (&[U32(104, u32::MAX), U32(108, u32::MAX)], Some(Truncated)),
        ],
    );
    // The omitted form: no data, real length kept.
    let mut out = [0xFFu8; 120];
    let len = encode_account_write(
        &mut out,
        &P,
        &account(1, 2, 0, 4096, ACCT_DATA_OMITTED),
        &[],
    )
    .unwrap();
    assert_eq!(len, 120);
    let record = AccountWriteRecord::parse(&out, Framing::Exact).unwrap();
    assert_eq!(
        (record.write.fixed.data_len, record.write.fixed.copied_len),
        (4096, 0)
    );
    // The encoder refuses the same contradictions.
    for (data_len, flags, data) in [
        (3u32, 0u32, &[1u8, 2, 3, 4][..]),
        (9, 0, &[1, 2][..]),
        (2, ACCT_DATA_TRUNCATED, &[1, 2][..]),
        (9, ACCT_DATA_OMITTED, &[1][..]),
    ] {
        let mut out = [0u8; 256];
        let got = encode_account_write(&mut out, &P, &account(1, 2, 3, data_len, flags), data);
        assert!(
            matches!(got, Err(WireError::Length | WireError::Flags)),
            "{data_len} {flags} {got:?}"
        );
    }
}

#[test]
fn malformed_tx_commits_are_rejected() {
    use {Edit::*, WireError::*};
    check_edits(
        "tx_commit_omitted",
        Entry::Feed(KIND_TX_COMMIT),
        &[
            // No body, but not marked as omitted.
            (&[U8(129, 3)], Some(Truncated)),
            // Omitted with a body length.
            (&[U32(132, 8)], Some(Flags)),
            (&[U32(132, u32::MAX)], Some(Flags)),
            // HAS_EXT and ext_len disagree, either way.
            (&[U8(129, 3 | TX_BODY_OMITTED | TX_HAS_EXT)], Some(Flags)),
            (&[U32(140, 8)], Some(Flags)),
            // Counts and lengths beyond the bytes.
            (&[U16(130, 1)], Some(Truncated)),
            (&[U16(130, 0xFFFF)], Some(Truncated)),
            (
                &[U8(129, 3 | TX_BODY_OMITTED | TX_HAS_EXT), U32(140, 8)],
                Some(Truncated),
            ),
            (
                &[
                    U8(129, 3 | TX_BODY_OMITTED | TX_HAS_EXT),
                    U32(140, u32::MAX),
                ],
                Some(Truncated),
            ),
            // WRITES_TRUNCATED says nothing about lengths.
            (&[U8(129, 3 | TX_BODY_OMITTED | TX_WRITES_TRUNCATED)], None),
        ],
    );

    const WRITES_AT: usize = 144 + BIG_BODY_LEN;
    const EXT_AT: usize = WRITES_AT + 96 + 96 + 88;
    check_edits(
        "tx_commit_big",
        Entry::Feed(KIND_TX_COMMIT),
        &[
            // body_len: shorter, longer, or absent with the flag.
            (&[U32(132, BIG_BODY_LEN as u32 - 8)], Some(Truncated)),
            (&[U32(132, BIG_BODY_LEN as u32 + 8)], Some(TrailingBytes)),
            (&[U8(129, 0b0011_1010)], Some(Flags)),
            // num_writes: fewer leaves bytes that are not sections, more
            // runs into the sections.
            (&[U16(130, 2)], Some(NonZeroPadding)),
            (&[U16(130, 4)], Some(Truncated)),
            // A write inside the record.
            (&[U32(WRITES_AT + 76, 6)], Some(Length)),
            (&[U32(WRITES_AT + 96 + 80, 0)], Some(Flags)),
            (&[U8(WRITES_AT + 88 + 5, 1)], Some(NonZeroPadding)),
            // Extension sections: lengths, padding, tiling.
            (&[U32(140, 16)], Some(TrailingBytes)),
            (&[U32(140, 32)], Some(Truncated)),
            (&[U32(140, 20)], Some(Truncated)),
            (&[U32(EXT_AT + 4, 100)], Some(Truncated)),
            (&[U32(EXT_AT + 4, u32::MAX)], Some(Truncated)),
            (&[U8(EXT_AT + 2, 1)], Some(NonZeroPadding)),
            (&[U8(EXT_AT + 11, 1)], Some(NonZeroPadding)),
            (&[U8(EXT_AT + 16 + 3, 1)], Some(NonZeroPadding)),
            (&[U32(EXT_AT + 16 + 4, 1)], Some(Truncated)),
            // Any section kind is acceptable.
            (&[U16(EXT_AT, 0xFFFF), U16(EXT_AT + 16, 0)], None),
        ],
    );
}

#[test]
fn malformed_replies_and_requests_are_rejected() {
    use {Edit::*, WireError::*};
    check_edits(
        "query_reply",
        Entry::Feed(KIND_QUERY_REPLY),
        &[
            (&[U16(40, 1)], Some(TrailingBytes)),
            (&[U16(40, 3)], Some(Truncated)),
            (&[U16(40, 0xFFFF)], Some(Truncated)),
            (&[U8(43, 1)], Some(NonZeroPadding)),
            (&[U8(47, 1)], Some(NonZeroPadding)),
            (&[U32(48 + 76, 4)], Some(Length)),
            // Unassigned flag bits are data; the two contradictory pairs
            // are not.
            (&[U8(42, 0xE0 | REPLY_FROZEN | REPLY_MORE)], None),
            (
                &[U8(
                    42,
                    0xE0 | REPLY_LIVE | REPLY_BANK_NOT_FOUND | REPLY_ABORTED,
                )],
                None,
            ),
            (&[U8(42, REPLY_FROZEN | REPLY_LIVE)], Some(Flags)),
            (&[U8(42, REPLY_MORE | REPLY_ABORTED)], Some(Flags)),
            (&[U8(42, 0xFF)], Some(Flags)),
        ],
    );
    check_edits(
        "banks_reply",
        Entry::Feed(KIND_BANKS_REPLY),
        &[
            (&[U16(56, 1)], Some(TrailingBytes)),
            (&[U16(56, 3)], Some(Truncated)),
            (&[U16(56, 0xFFFF)], Some(Truncated)),
            (&[U8(59, 1)], Some(NonZeroPadding)),
            (&[U8(64 + 33, 1)], Some(NonZeroPadding)),
            (&[U8(64 + 40 + 39, 1)], Some(NonZeroPadding)),
            (
                &[U8(64 + 32, 0xFF), U8(58, 0xE0 | REPLY_LIVE | REPLY_MORE)],
                None,
            ),
            (&[U8(58, 0xE0 | REPLY_FROZEN | REPLY_ABORTED)], None),
            (&[U8(58, REPLY_FROZEN | REPLY_LIVE)], Some(Flags)),
            (&[U8(58, REPLY_MORE | REPLY_ABORTED)], Some(Flags)),
            (&[U8(58, 0xFF)], Some(Flags)),
        ],
    );
    check_edits(
        "inject_result",
        Entry::Feed(KIND_INJECT_RESULT),
        &[
            (&[U8(73, 5)], Some(Count)),
            (&[U8(73, 0xFF)], Some(Count)),
            (&[U8(75, 1)], Some(NonZeroPadding)),
            (&[U8(73, 0)], None),
        ],
    );
    check_edits(
        "bank_status",
        Entry::Feed(KIND_BANK_STATUS),
        &[
            (&[U8(33, 1)], Some(NonZeroPadding)),
            (&[U8(39, 1)], Some(NonZeroPadding)),
        ],
    );
    check_edits(
        "bank_event",
        Entry::Feed(KIND_BANK_EVENT),
        &[
            (&[U8(33, 1)], Some(NonZeroPadding)),
            (&[U8(39, 1)], Some(NonZeroPadding)),
        ],
    );
    check_edits(
        "inject_request",
        Entry::Inject,
        &[
            (&[U8(114, 0)], Some(Count)),
            (&[U8(114, 5)], Some(Count)),
            (&[U8(114, 0xFF)], Some(Count)),
            (&[U8(114, 1)], Some(TrailingBytes)),
            (&[U8(114, 3)], Some(Truncated)),
            (&[U8(115, 1)], Some(NonZeroPadding)),
            (&[U8(119, 1)], Some(NonZeroPadding)),
            (&[U16(120, 1233)], Some(Length)),
            (&[U16(120, 0xFFFF)], Some(Length)),
            (&[U16(120, 1224)], Some(NonZeroPadding)),
            (&[U8(122, 1)], Some(NonZeroPadding)),
            (&[U8(127, 1)], Some(NonZeroPadding)),
            (&[U16(1360, 9)], Some(Truncated)),
            (&[U16(1360, 0)], Some(TrailingBytes)),
            (&[U8(1371, 1)], Some(NonZeroPadding)),
        ],
    );
    check_edits(
        "changed_reply",
        Entry::Feed(KIND_CHANGED_REPLY),
        &[
            (&[U16(56, 1)], Some(TrailingBytes)),
            (&[U16(56, 3)], Some(Truncated)),
            (&[U16(56, 0xFFFF)], Some(Truncated)),
            (&[U8(60, 1)], Some(NonZeroPadding)),
            (&[U8(63, 1)], Some(NonZeroPadding)),
            // Bits without a meaning in this record are data.
            (
                &[U8(58, 0x25 | REPLY_MORE), U8(59, 0xE0 | CHANGED_BANK)],
                None,
            ),
            (&[U8(58, REPLY_ABORTED)], None),
            (&[U8(58, REPLY_MORE | REPLY_ABORTED)], Some(Flags)),
            (&[U8(58, REPLY_MORE | REPLY_NOT_AVAILABLE)], Some(Flags)),
            // Accounts need a bank that lists them.
            (&[U8(59, 0)], Some(Flags)),
            (&[U8(59, CHANGED_ROOTED)], Some(Flags)),
            (&[U8(59, CHANGED_BANK | CHANGED_NOT_FROZEN)], Some(Flags)),
            (&[U8(59, CHANGED_BANK | CHANGED_DISCARDED)], Some(Flags)),
            (&[U8(59, CHANGED_BANK | CHANGED_GONE)], Some(Flags)),
        ],
    );
    check_edits(
        "get_changed_accounts",
        Entry::Query(KIND_GET_CHANGED_ACCOUNTS),
        &[
            (&[U16(40, 1)], Some(TrailingBytes)),
            (&[U16(40, 3)], Some(Truncated)),
            (&[U16(40, 121)], Some(Count)),
            (&[U16(40, 0xFFFF)], Some(Count)),
            (&[U8(43, 1)], Some(NonZeroPadding)),
            (&[U8(47, 1)], Some(NonZeroPadding)),
            // A form that is not defined, and fields the form does not use.
            (&[U8(42, 0)], Some(Flags)),
            (&[U8(42, 3)], Some(Flags)),
            (&[U8(24, 1)], Some(Flags)),
            (&[U8(32, 1)], Some(Flags)),
            (&[U8(42, CHANGED_ONE_BANK)], Some(Flags)),
            (
                &[U8(42, CHANGED_ONE_BANK), U8(16, 0), U8(24, 5), U8(32, 6)],
                None,
            ),
        ],
    );
    check_edits(
        "get_accounts",
        Entry::Query(KIND_GET_ACCOUNTS),
        &[
            (&[U16(32, 1)], Some(TrailingBytes)),
            (&[U16(32, 3)], Some(Truncated)),
            (&[U16(32, 101)], Some(Count)),
            (&[U16(32, 0xFFFF)], Some(Count)),
            (&[U8(34, 1)], Some(NonZeroPadding)),
            (&[U8(39, 1)], Some(NonZeroPadding)),
        ],
    );
    check_edits(
        "subscribe",
        Entry::Subscribe,
        &[
            (&[U32(16, 0)], Some(TrailingBytes)),
            (&[U32(16, 2)], Some(Truncated)),
            (&[U32(20, 1)], Some(TrailingBytes)),
            (&[U32(20, 3)], Some(Truncated)),
            (&[U32(16, 257)], Some(Count)),
            (&[U32(20, 65_537)], Some(Count)),
            (&[U32(8, u32::MAX)], None),
        ],
    );
}

// ---- Encoders: order, counts and space ----

#[test]
fn body_encoder_enforces_counts_order_and_indexes() {
    let run = |fill: fn(&mut TxBodyEncoder<'_, '_>) -> Result<(), WireError>| {
        let mut out = vec![0u8; 512];
        encode_deshred_tx(&mut out, &v_deshred(), &small_body(), fill)
    };
    assert_eq!(run(fill_small_body), Ok(112 + SMALL_BODY_LEN));
    // Nothing, or not everything, supplied.
    assert_eq!(run(|_| Ok(())), Err(WireError::Count));
    assert_eq!(
        run(|body| {
            body.key(&KEY_A, true)?;
            body.key(&KEY_B, false)?;
            body.lookup_table_key(&LUT)
        }),
        Err(WireError::Count)
    );
    // Too many.
    assert_eq!(
        run(|body| {
            body.key(&KEY_A, true)?;
            body.key(&KEY_B, false)?;
            body.key(&KEY_B, false)
        }),
        Err(WireError::Count)
    );
    assert_eq!(
        run(|body| {
            body.lookup_table_key(&LUT)?;
            body.lookup_table_key(&LUT)
        }),
        Err(WireError::Count)
    );
    assert_eq!(
        run(|body| {
            fill_small_body(body)?;
            body.instruction(0, [0u16], &[])
        }),
        Err(WireError::Count)
    );
    // An instruction before the keys are complete.
    assert_eq!(
        run(|body| {
            body.key(&KEY_A, true)?;
            body.instruction(0, [0u16], &[])
        }),
        Err(WireError::Sequence)
    );
    // Indexes outside the key list.
    assert_eq!(
        run(|body| {
            body.key(&KEY_A, true)?;
            body.key(&KEY_B, false)?;
            body.lookup_table_key(&LUT)?;
            body.instruction(2, [0u16], &[])
        }),
        Err(WireError::Index)
    );
    assert_eq!(
        run(|body| {
            body.key(&KEY_A, true)?;
            body.key(&KEY_B, false)?;
            body.lookup_table_key(&LUT)?;
            body.instruction(1, [0u16, 2], &[])
        }),
        Err(WireError::Index)
    );

    // Read-only keys leave their bit clear; the bitmap is LSB-first.
    let mut out = vec![0xFFu8; 512];
    let len = encode_deshred_tx(&mut out, &v_deshred(), &small_body(), |body| {
        body.key(&KEY_A, false)?;
        body.key(&KEY_B, true)?;
        body.lookup_table_key(&LUT)?;
        body.instruction(0, core::iter::empty::<u16>(), &[])
    })
    .unwrap();
    assert_eq!(out[DESHRED_BODY_AT + 144], 0b10);
    let view = DeshredTxView::parse(&out[..len], Framing::Exact).unwrap();
    assert_eq!(view.body.is_writable(0), Some(false));
    assert_eq!(view.body.is_writable(1), Some(true));
}

#[test]
fn commit_encoder_enforces_order_and_keeps_its_state_when_full() {
    let fixed = v_tx_commit_omitted();
    // The body comes first and only once.
    let mut out = vec![0u8; 2048];
    let mut encoder = TxCommitEncoder::new(&mut out, &fixed).unwrap();
    encoder.body(&small_body(), fill_small_body).unwrap();
    assert_eq!(
        encoder.body(&small_body(), fill_small_body),
        Err(WireError::Sequence)
    );
    encoder.write(&account(1, 1, 1, 0, 0), &[]).unwrap();
    assert_eq!(
        encoder.body(&small_body(), fill_small_body),
        Err(WireError::Sequence)
    );
    encoder.ext_section(1, &[1]).unwrap();
    assert_eq!(
        encoder.write(&account(1, 1, 1, 0, 0), &[]),
        Err(WireError::Sequence)
    );
    let len = encoder.finish().unwrap();
    let view = TxCommitView::parse(&out[..len], Framing::Exact).unwrap();
    assert_eq!(view.fixed.body_len as usize, SMALL_BODY_LEN);
    assert!(!view.fixed.body_omitted() && view.fixed.has_ext());
    assert_eq!((view.fixed.num_writes, view.fixed.ext_len), (1, 16));

    // A write that does not fit leaves the encoder as it was: the record is
    // finished without it and says so.
    let mut out = vec![0xFFu8; 144 + 96 + 96 + 40];
    let mut encoder = TxCommitEncoder::new(&mut out, &fixed).unwrap();
    encoder.write(&account(1, 1, 1, 8, 0), &[1; 8]).unwrap();
    encoder.write(&account(2, 2, 2, 8, 0), &[2; 8]).unwrap();
    assert_eq!(encoder.remaining(), 40);
    assert_eq!(
        encoder.write(&account(3, 3, 3, 8, 0), &[3; 8]),
        Err(WireError::NoSpace)
    );
    // A refused account (flags against its lengths) changes nothing either.
    assert_eq!(
        encoder.write(&account(3, 3, 3, 8, ACCT_DATA_OMITTED), &[3]),
        Err(WireError::Flags)
    );
    assert_eq!(encoder.remaining(), 40);
    encoder.mark_writes_truncated();
    let len = encoder.finish().unwrap();
    assert_eq!(len, 144 + 96 + 96);
    let view = TxCommitView::parse(&out[..len], Framing::Exact).unwrap();
    assert!(view.fixed.writes_truncated());
    assert_eq!(view.fixed.origin(), Some(Origin::MevInject));
    assert_eq!(view.writes().count(), 2);
}

/// A body that fails after it wrote bytes, for whatever reason, leaves no
/// trace: the record goes on without it and still parses.
#[test]
fn a_failed_body_is_rolled_back_and_the_record_finishes_without_it() {
    type Fill = fn(&mut TxBodyEncoder<'_, '_>) -> Result<(), WireError>;
    let failures: [(Fill, WireError); 5] = [
        // The producer gives up part-way (say, over its byte budget).
        (
            |body| {
                body.key(&KEY_A, true)?;
                body.key(&KEY_B, true)?;
                Err(WireError::TooLong)
            },
            WireError::TooLong,
        ),
        // Fewer parts than announced.
        (
            |body| {
                body.key(&KEY_A, true)?;
                body.key(&KEY_B, true)?;
                body.lookup_table_key(&LUT)
            },
            WireError::Count,
        ),
        // An index outside the keys, after everything else was written.
        (
            |body| {
                body.key(&KEY_A, true)?;
                body.key(&KEY_B, true)?;
                body.lookup_table_key(&LUT)?;
                body.instruction(1, [0u16, 9], &[0xDD])
            },
            WireError::Index,
        ),
        (|_| Ok(()), WireError::Count),
        (|_| Err(WireError::Sequence), WireError::Sequence),
    ];
    for (fill, error) in failures {
        let mut out = vec![0xFFu8; 1024];
        let mut encoder = TxCommitEncoder::new(&mut out, &v_tx_commit_omitted()).unwrap();
        let before = encoder.remaining();
        assert_eq!(encoder.body(&small_body(), fill), Err(error));
        assert_eq!(encoder.remaining(), before, "{error:?}");
        // The fallback: no body, the writes are still delivered.
        encoder
            .write(&account(1, 2, 3, 4, 0), &[1, 2, 3, 4])
            .unwrap();
        encoder.ext_section(5, &[5; 5]).unwrap();
        let len = encoder.finish().unwrap();
        assert_eq!(len, 144 + 96 + 16, "{error:?}");
        let payload = ring_payload(&out[..len]);
        let FeedRecord::TxCommit(view) = FeedRecord::parse_exact(KIND_TX_COMMIT, &payload).unwrap()
        else {
            panic!("not a TX_COMMIT");
        };
        assert!(view.fixed.body_omitted() && view.body().is_none());
        assert_eq!((view.fixed.body_len, view.fixed.num_writes), (0, 1));
        let writes: Vec<_> = view.writes().collect();
        assert_eq!(writes[0].data(), &[1, 2, 3, 4]);
        assert_eq!(
            view.ext_sections().collect::<Vec<_>>(),
            vec![ExtSection {
                section_kind: 5,
                data: &[5; 5]
            }]
        );
    }

    // No room for the body at all: the same, with every size of buffer that
    // holds the fixed part and the write but not the whole body.
    for size in (144 + 96..144 + SMALL_BODY_LEN + 96).step_by(8) {
        let mut out = vec![0xFFu8; size];
        let mut encoder = TxCommitEncoder::new(&mut out, &v_tx_commit_omitted()).unwrap();
        let body = encoder.body(&small_body(), fill_small_body);
        if size < 144 + SMALL_BODY_LEN {
            assert_eq!(body, Err(WireError::NoSpace), "{size}");
            assert_eq!(encoder.remaining(), size - 144);
        }
        // With the body in place the write may no longer fit; then the
        // record is finished without it and flagged.
        if encoder
            .write(&account(1, 2, 3, 4, 0), &[1, 2, 3, 4])
            .is_err()
        {
            encoder.mark_writes_truncated();
        }
        let len = encoder.finish().unwrap();
        let view = TxCommitView::parse(&out[..len], Framing::Exact).unwrap();
        assert_eq!(view.body().is_some(), body.is_ok(), "{size}");
        assert_eq!(view.fixed.body_omitted(), body.is_err());
        assert_eq!(
            view.writes().count(),
            usize::from(!view.fixed.writes_truncated()),
            "{size}"
        );
    }

    // A body that failed can be tried again, for example a smaller one.
    let mut out = vec![0xFFu8; 1024];
    let mut encoder = TxCommitEncoder::new(&mut out, &v_tx_commit_omitted()).unwrap();
    assert_eq!(
        encoder.body(&small_body(), |_| Err(WireError::TooLong)),
        Err(WireError::TooLong)
    );
    encoder.body(&small_body(), fill_small_body).unwrap();
    let len = encoder.finish().unwrap();
    assert_eq!(len, 144 + SMALL_BODY_LEN);
    let view = TxCommitView::parse(&out[..len], Framing::Exact).unwrap();
    assert_eq!(view.body().map(|body| body.fixed), Some(small_body()));
}

#[test]
fn a_failed_extension_section_is_rolled_back() {
    // Room for the fixed part, one account and one 16-byte section.
    let mut out = vec![0xFFu8; 144 + 96 + 16 + 12];
    let mut encoder = TxCommitEncoder::new(&mut out, &v_tx_commit_omitted()).unwrap();
    encoder
        .write(&account(1, 2, 3, 4, 0), &[1, 2, 3, 4])
        .unwrap();
    // Too large, before any section exists: the encoder is still at the
    // writes and takes another account.
    assert_eq!(encoder.ext_section(7, &[7; 64]), Err(WireError::NoSpace));
    assert_eq!(encoder.remaining(), 28);
    assert_eq!(
        encoder.write(&account(9, 9, 9, 0, 0), &[]),
        Err(WireError::NoSpace)
    );
    encoder.ext_section(1, &[1; 8]).unwrap();
    // The header fits, the data does not; then header and data fit but the
    // padding does not.
    assert_eq!(encoder.ext_section(2, &[2; 8]), Err(WireError::NoSpace));
    assert_eq!(encoder.ext_section(2, &[2; 3]), Err(WireError::NoSpace));
    assert_eq!(encoder.remaining(), 12);
    let len = encoder.finish().unwrap();
    assert_eq!(len, 144 + 96 + 16);
    let view = TxCommitView::parse(&out[..len], Framing::Exact).unwrap();
    assert!(view.fixed.has_ext());
    assert_eq!(view.fixed.ext_len, 16);
    assert_eq!(
        view.ext_sections().collect::<Vec<_>>(),
        vec![ExtSection {
            section_kind: 1,
            data: &[1; 8]
        }]
    );

    // Only failed sections: the record has none and does not claim any.
    let mut out = vec![0xFFu8; 144 + 4];
    let mut encoder = TxCommitEncoder::new(&mut out, &v_tx_commit_omitted()).unwrap();
    assert_eq!(encoder.ext_section(1, &[]), Err(WireError::NoSpace));
    let len = encoder.finish().unwrap();
    assert!(out[..len] == g_tx_commit_omitted()[..]);
}

#[test]
fn an_overrun_never_carries_a_count() {
    // Whatever count is offered, an overrun is recorded as unknown.
    for offered in [0, 1, 12, u64::MAX - 1, u64::MAX] {
        let loss = Loss::synthesised(5, 2, LossCauseCode::Overrun, offered);
        assert_eq!((loss.cause, loss.lost), (4, u64::MAX));
        assert_eq!(loss.lost_count(), None);
        let mut out = [0xFFu8; 48];
        assert_eq!(loss.encode(&mut out), Ok(48));
        assert_eq!(Loss::parse(&out, Framing::RingPayload), Ok(loss));
    }
    // The other causes keep their count, known or not.
    for cause in [
        LossCauseCode::RingFullOrGap,
        LossCauseCode::NoRing,
        LossCauseCode::EventsContention,
    ] {
        for lost in [0, 12, u64::MAX] {
            let loss = Loss::synthesised(5, 2, cause, lost);
            assert_eq!((loss.cause, loss.lost), (cause.to_wire(), lost));
            let mut out = [0xFFu8; 48];
            assert_eq!(loss.encode(&mut out), Ok(48));
            assert_eq!(Loss::parse(&out, Framing::Exact), Ok(loss));
        }
    }
    // What a ring consumer reports maps onto the record.
    let gap = crate::ring::Loss {
        cause: crate::ring::LossCause::SequenceGap,
        lost: 3,
    };
    let overrun = crate::ring::Loss {
        cause: crate::ring::LossCause::Overrun,
        lost: u64::MAX,
    };
    assert_eq!(
        Loss::from_ring(9, 1, gap),
        Loss::synthesised(9, 1, LossCauseCode::RingFullOrGap, 3)
    );
    assert_eq!(Loss::from_ring(9, 1, overrun), v_loss_at(9, 1));

    // A record built by hand that contradicts 15.3 is neither encoded nor
    // accepted.
    let contradictory = Loss {
        lost: 7,
        ..v_loss()
    };
    assert_eq!(contradictory.encode(&mut [0u8; 48]), Err(WireError::Count));
    let mut bytes = g_loss();
    bytes[40..48].copy_from_slice(&7u64.to_le_bytes());
    for framing in [Framing::Exact, Framing::RingPayload] {
        assert_eq!(Loss::parse(&bytes, framing), Err(WireError::Count));
    }
    assert_eq!(
        FeedRecord::parse_exact(KIND_LOSS, &bytes).err(),
        Some(WireError::Count)
    );
    bytes[40] = 0;
    assert_eq!(Loss::parse(&bytes, Framing::Exact), Err(WireError::Count));
}

fn v_loss_at(publish_ns: u64, ring_id: u32) -> Loss {
    Loss {
        prefix: FeedPrefix::clock_only(publish_ns),
        ring_id,
        cause: 4,
        lost: u64::MAX,
    }
}

/// A reply split over records by the caller, the way a service would.
#[test]
fn replies_chunk_on_no_space() {
    let accounts: Vec<(AccountWrite, Vec<u8>)> = (0..10u8)
        .map(|i| (account(i, 0x70, u64::from(i), 20, 0), vec![i; 20]))
        .collect();
    // Room for the header and three accounts of 88 + 24 bytes.
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut next = 0;
    while next < accounts.len() {
        let mut out = vec![0xFFu8; 48 + 3 * 112 + 8];
        let mut encoder = QueryReplyEncoder::new(&mut out, &v_query_reply(REPLY_FROZEN)).unwrap();
        while let Some((fixed, data)) = accounts.get(next) {
            match encoder.account(fixed, data) {
                Ok(()) => next += 1,
                Err(WireError::NoSpace) => break,
                Err(other) => panic!("{other:?}"),
            }
        }
        assert!(encoder.num() > 0);
        if next < accounts.len() {
            encoder.set_reply_flags(REPLY_FROZEN | REPLY_MORE);
        }
        let len = encoder.finish().unwrap();
        out.truncate(len);
        chunks.push(out);
    }
    assert_eq!(chunks.len(), 4);
    let mut seen = Vec::new();
    for (index, chunk) in chunks.iter().enumerate() {
        let view = QueryReplyView::parse(chunk, Framing::Exact).unwrap();
        assert_eq!(view.fixed.more(), index + 1 < chunks.len());
        assert!(view.fixed.frozen());
        seen.extend(
            view.accounts()
                .map(|a| (a.fixed.pubkey[0], a.data().to_vec())),
        );
    }
    // Entries in request order.
    let expected: Vec<_> = (0..10u8).map(|i| (i, vec![i; 20])).collect();
    assert_eq!(seen, expected);

    // The same for banks: 40 bytes each.
    let mut out = [0xFFu8; 64 + 2 * 40 + 39];
    let mut encoder = BanksReplyEncoder::new(&mut out, &v_banks_reply()).unwrap();
    let [first, second] = v_banks();
    encoder.bank(&first).unwrap();
    encoder.bank(&second).unwrap();
    assert_eq!(encoder.bank(&first), Err(WireError::NoSpace));
    assert_eq!((encoder.num(), encoder.remaining()), (2, 39));
    let len = encoder.finish().unwrap();
    assert!(out[..len] == g_banks_reply()[..]);
}

// ---- Review dispositions (design 17): flags, signers, instruction retry ----

/// One account and where it is valid.
struct AccountCase {
    lamports: u64,
    /// The real length of the account data.
    data_len: u32,
    flags: u32,
    /// The copied bytes.
    data: &'static [u8],
    /// Valid as a standalone write and as a transaction write.
    stored: bool,
    /// Valid as a query-reply entry.
    queried: bool,
}

/// Closed and missing accounts, as a standalone write, as a transaction
/// write and as a query-reply entry. The encoder is compared with bytes
/// built by hand, and the same hand-built bytes go to the parser, so the
/// two sides are judged independently.
#[test]
fn closed_and_missing_accounts_are_checked_in_every_context() {
    const UNASSIGNED: u32 = 0xFFFF_FFE0;
    let case = |lamports, data_len, flags, data: &'static [u8], stored, queried| AccountCase {
        lamports,
        data_len,
        flags,
        data,
        stored,
        queried,
    };
    let cases = [
        case(5, 3, UNASSIGNED, &[1, 2, 3], true, true),
        // Closed: no lamports and no data bytes. A real length is still
        // reported, flagged like every short copy.
        case(0, 0, ACCT_CLOSED | UNASSIGNED, &[], true, true),
        case(0, 77, ACCT_CLOSED | ACCT_DATA_OMITTED, &[], true, true),
        case(0, 77, ACCT_CLOSED, &[], false, false),
        case(1, 0, ACCT_CLOSED, &[], false, false),
        case(0, 3, ACCT_CLOSED, &[1, 2, 3], false, false),
        // Missing: a query-reply entry only, without data bytes. The flag
        // alone does not require a zero balance.
        case(7, 0, ACCT_MISSING, &[], false, true),
        case(
            0,
            0,
            ACCT_MISSING | ACCT_CLOSED | UNASSIGNED,
            &[],
            false,
            true,
        ),
        case(0, 40, ACCT_MISSING | ACCT_DATA_OMITTED, &[], false, true),
        case(0, 2, ACCT_MISSING, &[1, 2], false, false),
        case(3, 0, ACCT_MISSING | ACCT_CLOSED, &[], false, false),
    ];
    for AccountCase {
        lamports,
        data_len,
        flags,
        data,
        stored,
        queried,
    } in cases
    {
        let what = format!("lamports {lamports} data_len {data_len} flags {flags:#x} {data:?}");
        let fixed = account(0x41, 0x42, lamports, data_len, flags);
        let raw_account = B::default()
            .account(0x41, 0x42, lamports, data_len, flags, data)
            .done();
        let expected = (flags, lamports, data.to_vec());

        // Standalone write.
        let raw = B::default().prefix(&P).bytes(&raw_account).done();
        let mut out = vec![0xFFu8; raw.len()];
        let encoded = encode_account_write(&mut out, &P, &fixed, data);
        let parsed = AccountWriteRecord::parse(&raw, Framing::Exact).map(|record| {
            let write = record.write;
            (
                write.fixed.acct_flags,
                write.fixed.lamports,
                write.data().to_vec(),
            )
        });
        if stored {
            assert_eq!(encoded, Ok(raw.len()), "{what}");
            assert!(out == raw, "{what}");
            assert_eq!(parsed, Ok(expected.clone()), "{what}");
        } else {
            assert_eq!(encoded, Err(WireError::Flags), "{what}");
            assert_eq!(parsed.err(), Some(WireError::Flags), "{what}");
        }
        assert_eq!(
            FeedRecord::parse_framed(KIND_ACCOUNT_WRITE, &raw, Framing::Exact).is_ok(),
            stored,
            "{what}"
        );

        // Transaction write: the record without a body, one write.
        let mut raw = g_tx_commit_omitted();
        raw[130] = 1;
        raw.extend_from_slice(&raw_account);
        let mut out = vec![0xFFu8; raw.len()];
        let mut encoder = TxCommitEncoder::new(&mut out, &v_tx_commit_omitted()).unwrap();
        let before = encoder.remaining();
        let appended = encoder.write(&fixed, data);
        let parsed = TxCommitView::parse(&raw, Framing::Exact).map(|view| {
            view.writes()
                .map(|write| {
                    (
                        write.fixed.acct_flags,
                        write.fixed.lamports,
                        write.data().to_vec(),
                    )
                })
                .collect::<Vec<_>>()
        });
        if stored {
            assert_eq!(appended, Ok(()), "{what}");
            assert_eq!(encoder.finish(), Ok(raw.len()), "{what}");
            assert!(out == raw, "{what}");
            assert_eq!(parsed, Ok(vec![expected.clone()]), "{what}");
        } else {
            // Refused, and the record finishes without it.
            assert_eq!(appended, Err(WireError::Flags), "{what}");
            assert_eq!(encoder.remaining(), before, "{what}");
            assert_eq!(encoder.finish(), Ok(144), "{what}");
            assert!(out[..144] == g_tx_commit_omitted()[..], "{what}");
            assert_eq!(parsed.err(), Some(WireError::Flags), "{what}");
        }

        // Query-reply entry. The iterator of the parsed record applies the
        // same rules as the parser: it yields the missing account.
        let raw = B::default()
            .prefix(&P)
            .u64(0x0F0E_0D0C_0B0A_0908)
            .u16(1)
            .u8(1)
            .zeros(5)
            .bytes(&raw_account)
            .done();
        let mut out = vec![0xFFu8; raw.len()];
        let mut encoder = QueryReplyEncoder::new(&mut out, &v_query_reply(REPLY_FROZEN)).unwrap();
        let appended = encoder.account(&fixed, data);
        let parsed = QueryReplyView::parse(&raw, Framing::Exact).map(|view| {
            view.accounts()
                .map(|write| {
                    (
                        write.fixed.acct_flags,
                        write.fixed.lamports,
                        write.data().to_vec(),
                    )
                })
                .collect::<Vec<_>>()
        });
        if queried {
            assert_eq!(appended, Ok(()), "{what}");
            assert_eq!(encoder.finish(), Ok(raw.len()), "{what}");
            assert!(out == raw, "{what}");
            assert_eq!(parsed, Ok(vec![expected]), "{what}");
        } else {
            assert_eq!(appended, Err(WireError::Flags), "{what}");
            assert_eq!(encoder.num(), 0, "{what}");
            assert_eq!(encoder.finish(), Ok(48), "{what}");
            assert_eq!(parsed.err(), Some(WireError::Flags), "{what}");
        }
    }
}

/// Reply flags on a query reply with one account and a banks reply with
/// one bank. The flags that count are the ones in place at `finish`,
/// whether given at construction or set after the entry was appended; the
/// parsers are given bytes built by hand.
#[test]
fn contradictory_reply_flags_are_refused_when_finished_and_when_parsed() {
    // Bits 6 and 7 have no meaning in these two replies. Bit 5 is
    // `REPLY_BANK_PASSED`, which contradicts nothing.
    const UNASSIGNED: u8 = 0xC0;
    let valid = [
        0,
        UNASSIGNED,
        REPLY_BANK_PASSED,
        REPLY_FROZEN | REPLY_MORE | UNASSIGNED | REPLY_BANK_PASSED,
        REPLY_LIVE | REPLY_BANK_NOT_FOUND | REPLY_ABORTED,
    ];
    // FROZEN (bit 0) with LIVE (bit 1); MORE (bit 3) with ABORTED (bit 4).
    let contradictory = [0b0000_0011u8, 0b0001_1000, 0xFF];

    // A query reply of 48 + 96 bytes and a banks reply of 64 + 40.
    let entry = account(0x51, 0x52, 9, 3, 0);
    let [bank, _] = v_banks();
    let query_raw = |flags: u8| {
        B::default()
            .prefix(&P)
            .u64(0x0F0E_0D0C_0B0A_0908)
            .u16(1)
            .u8(flags)
            .zeros(5)
            .account(0x51, 0x52, 9, 3, 0, &[1, 2, 3])
            .done()
    };
    let banks_raw = |flags: u8| {
        B::default()
            .prefix(&P)
            .u64(77)
            .u64(100)
            .u64(200)
            .u16(1)
            .u8(flags)
            .zeros(5)
            .u64(101)
            .u64(201)
            .u64(100)
            .u64(200)
            .u8(1)
            .zeros(7)
            .done()
    };
    // Encodes with `first` flags, appends the entry, then sets `last`.
    let query = |first: u8, last: Option<u8>| {
        let mut out = vec![0xFFu8; 144];
        let mut encoder = QueryReplyEncoder::new(&mut out, &v_query_reply(first)).unwrap();
        encoder.account(&entry, &[1, 2, 3]).unwrap();
        if let Some(flags) = last {
            encoder.set_reply_flags(flags);
        }
        (encoder.finish(), out)
    };
    let banks = |first: u8, last: Option<u8>| {
        let fixed = BanksReply {
            reply_flags: first,
            ..v_banks_reply()
        };
        let mut out = vec![0xFFu8; 104];
        let mut encoder = BanksReplyEncoder::new(&mut out, &fixed).unwrap();
        encoder.bank(&bank).unwrap();
        if let Some(flags) = last {
            encoder.set_reply_flags(flags);
        }
        (encoder.finish(), out)
    };
    let parsed_query = |flags: u8| {
        QueryReplyView::parse(&query_raw(flags), Framing::Exact).map(|view| view.fixed.reply_flags)
    };
    let parsed_banks = |flags: u8| {
        BanksReplyView::parse(&banks_raw(flags), Framing::Exact).map(|view| view.fixed.reply_flags)
    };

    for flags in valid {
        // At construction, set later, and set later over contradictory
        // ones, which the caller thereby corrected.
        for (first, last) in [
            (flags, None),
            (REPLY_FROZEN, Some(flags)),
            (0xFF, Some(flags)),
        ] {
            assert_eq!(
                query(first, last),
                (Ok(144), query_raw(flags)),
                "{flags:#x}"
            );
            assert_eq!(
                banks(first, last),
                (Ok(104), banks_raw(flags)),
                "{flags:#x}"
            );
        }
        assert_eq!(parsed_query(flags), Ok(flags));
        assert_eq!(parsed_banks(flags), Ok(flags));
    }
    for flags in contradictory {
        // At construction, and set after the entry over valid ones.
        for (first, last) in [(flags, None), (REPLY_FROZEN, Some(flags))] {
            assert_eq!(query(first, last).0, Err(WireError::Flags), "{flags:#x}");
            assert_eq!(banks(first, last).0, Err(WireError::Flags), "{flags:#x}");
        }
        assert_eq!(parsed_query(flags), Err(WireError::Flags));
        assert_eq!(parsed_banks(flags), Err(WireError::Flags));
    }
}

fn signer_body(num_signers: u8, num_static_keys: u16, num_loaded_writable: u16) -> TxBody {
    TxBody {
        recent_blockhash: [0x33; 32],
        num_signers,
        num_static_keys,
        num_loaded_writable,
        ..TxBody::ZERO
    }
}

fn fill_keys(body: &mut TxBodyEncoder<'_, '_>, keys: u32) -> Result<(), WireError> {
    for index in 0..keys {
        body.key(&key(index), index % 2 == 0)?;
    }
    Ok(())
}

/// `num_signers <= num_static_keys` in both records that carry a body, on
/// the encoder and, with the signer byte set by hand, on the parser.
#[test]
fn signers_never_exceed_the_static_keys() {
    // Signers, static keys, loaded writable keys, valid.
    let cases: [(u8, u16, u16, bool); 12] = [
        (0, 0, 0, true),
        (0, 0, 2, true),
        (0, 3, 0, true),
        (1, 1, 0, true),
        (2, 3, 2, true),
        (3, 3, 2, true),
        (255, 255, 0, true),
        // Loaded keys are not signers, however many there are.
        (1, 0, 0, false),
        (1, 0, 5, false),
        (4, 3, 2, false),
        (255, 254, 3, false),
        (255, 0, 300, false),
    ];
    for (signers, statics, loaded, valid) in cases {
        let what = format!("{signers} signers, {statics} static, {loaded} loaded");
        let body = signer_body(signers, statics, loaded);
        let keys = body.num_keys();
        let body_len = 48 + keys as usize * 32 + (keys as usize).div_ceil(8).next_multiple_of(8);

        // The encoders, with the count as the caller states it.
        let mut out = vec![0xFFu8; 112 + body_len];
        let encoded = encode_deshred_tx(&mut out, &v_deshred(), &body, |b| fill_keys(b, keys));
        if valid {
            assert_eq!(encoded, Ok(112 + body_len), "{what}");
            assert_eq!(out[112 + 33], signers, "{what}");
            assert_eq!(out[112 + 36..112 + 38], statics.to_le_bytes(), "{what}");
        } else {
            assert_eq!(encoded, Err(WireError::Count), "{what}");
        }
        let mut out = vec![0xFFu8; 144 + body_len];
        let mut encoder = TxCommitEncoder::new(&mut out, &v_tx_commit_omitted()).unwrap();
        let before = encoder.remaining();
        let appended = encoder.body(&body, |b| fill_keys(b, keys));
        if valid {
            assert_eq!(appended, Ok(()), "{what}");
            assert_eq!(encoder.finish(), Ok(144 + body_len), "{what}");
            assert_eq!(out[144 + 33], signers, "{what}");
        } else {
            // Nothing of the body was written; the record goes on
            // without it.
            assert_eq!(appended, Err(WireError::Count), "{what}");
            assert_eq!(encoder.remaining(), before, "{what}");
            assert_eq!(encoder.finish(), Ok(144), "{what}");
            assert!(out[..144] == g_tx_commit_omitted()[..], "{what}");
        }

        // The parsers: a valid body with the same keys, then the signer
        // byte (offset 33 of the body) set to the count under test.
        let legal = u8::try_from(statics).unwrap_or(u8::MAX).min(signers);
        let legal_body = signer_body(legal, statics, loaded);
        let expected = if valid {
            Ok(signers)
        } else {
            Err(WireError::Count)
        };
        let mut out = vec![0xFFu8; 112 + body_len];
        let len =
            encode_deshred_tx(&mut out, &v_deshred(), &legal_body, |b| fill_keys(b, keys)).unwrap();
        out[112 + 33] = signers;
        assert_eq!(
            DeshredTxView::parse(&out[..len], Framing::Exact)
                .map(|view| view.body.fixed.num_signers),
            expected,
            "{what}"
        );
        let mut out = vec![0xFFu8; 144 + body_len];
        let mut encoder = TxCommitEncoder::new(&mut out, &v_tx_commit_omitted()).unwrap();
        encoder.body(&legal_body, |b| fill_keys(b, keys)).unwrap();
        let len = encoder.finish().unwrap();
        out[144 + 33] = signers;
        assert_eq!(
            TxCommitView::parse(&out[..len], Framing::Exact)
                .map(|view| view.body().map(|body| body.fixed.num_signers)),
            expected.map(Some),
            "{what}"
        );
    }
}

/// Two static keys and two instructions of 24 encoded bytes each: 168
/// bytes, the second instruction at offset 144.
const RETRY_BODY_LEN: usize = 168;

fn retry_body() -> TxBody {
    TxBody {
        recent_blockhash: [0x22; 32],
        num_signers: 1,
        num_static_keys: 2,
        num_instructions: 2,
        ..TxBody::ZERO
    }
}

fn fill_retry_clean(body: &mut TxBodyEncoder<'_, '_>) -> Result<(), WireError> {
    body.key(&KEY_A, true)?;
    body.key(&KEY_B, false)?;
    body.instruction(0, [0u16, 1], &[0xAA; 5])?;
    body.instruction(1, [1u16, 0, 1], &[0xBB; 3])
}

/// The same body from a producer whose second instruction fails several
/// times before it succeeds, and who carries on after each failure. Needs
/// a buffer that ends exactly where the body ends.
fn fill_retry_after_failures(body: &mut TxBodyEncoder<'_, '_>) -> Result<(), WireError> {
    body.key(&KEY_A, true)?;
    body.key(&KEY_B, false)?;
    body.instruction(0, [0u16, 1], &[0xAA; 5])?;
    // The third index is outside the keys: the header and two indexes
    // were already written.
    assert_eq!(
        body.instruction(1, [1u16, 0, 9], &[0xCC; 11]),
        Err(WireError::Index)
    );
    // The indexes fit, the data does not.
    assert_eq!(
        body.instruction(1, [1u16, 0, 1], &[0xCC; 64]),
        Err(WireError::NoSpace)
    );
    // The indexes alone run out of room.
    assert_eq!(
        body.instruction(1, std::iter::repeat_n(0u16, 40), &[]),
        Err(WireError::NoSpace)
    );
    // Refused before anything is written.
    assert_eq!(body.instruction(7, [0u16], &[]), Err(WireError::Index));
    body.instruction(1, [1u16, 0, 1], &[0xBB; 3])
}

/// An instruction that fails part-way leaves no trace: the retry yields the
/// bytes and the length of an encoding that never failed, through both
/// entry points.
#[test]
fn a_failed_instruction_is_rolled_back_and_can_be_retried() {
    let second = B::default()
        .u16(1)
        .u16(3)
        .u32(3)
        .u16(1)
        .u16(0)
        .u16(1)
        .bytes(&[0xBB; 3])
        .zeros(7)
        .done();

    // DESHRED_TX.
    let len = 112 + RETRY_BODY_LEN;
    let mut clean = vec![0xFFu8; len];
    assert_eq!(
        encode_deshred_tx(&mut clean, &v_deshred(), &retry_body(), fill_retry_clean),
        Ok(len)
    );
    assert_eq!(clean[112 + 144..], second[..]);
    let mut retried = vec![0xFFu8; len];
    assert_eq!(
        encode_deshred_tx(
            &mut retried,
            &v_deshred(),
            &retry_body(),
            fill_retry_after_failures
        ),
        Ok(len)
    );
    assert!(retried == clean);
    let view = DeshredTxView::parse(&retried, Framing::Exact).unwrap();
    assert_eq!(view.fixed.body_len as usize, RETRY_BODY_LEN);
    let instructions: Vec<(u16, Vec<u16>, &[u8])> = view
        .body
        .instructions()
        .map(|ix| (ix.program_index, ix.accounts.iter().collect(), ix.data))
        .collect();
    assert_eq!(
        instructions,
        [
            (0, vec![0, 1], &[0xAA; 5][..]),
            (1, vec![1, 0, 1], &[0xBB; 3][..])
        ]
    );

    // TX_COMMIT.
    let len = 144 + RETRY_BODY_LEN;
    let mut clean = vec![0xFFu8; len];
    let mut encoder = TxCommitEncoder::new(&mut clean, &v_tx_commit_omitted()).unwrap();
    encoder.body(&retry_body(), fill_retry_clean).unwrap();
    assert_eq!(encoder.finish(), Ok(len));
    assert_eq!(clean[144 + 144..], second[..]);
    let mut retried = vec![0xFFu8; len];
    let mut encoder = TxCommitEncoder::new(&mut retried, &v_tx_commit_omitted()).unwrap();
    encoder
        .body(&retry_body(), fill_retry_after_failures)
        .unwrap();
    assert_eq!(encoder.remaining(), 0);
    assert_eq!(encoder.finish(), Ok(len));
    assert!(retried == clean);
    let view = TxCommitView::parse(&retried, Framing::Exact).unwrap();
    assert_eq!(view.fixed.body_len as usize, RETRY_BODY_LEN);
    assert_eq!(view.body().unwrap().instructions().count(), 2);

    // A failure that is not retried still fails the body as a whole, and
    // the record finishes without it.
    let mut out = vec![0xFFu8; len];
    let mut encoder = TxCommitEncoder::new(&mut out, &v_tx_commit_omitted()).unwrap();
    let abandoned = encoder.body(&retry_body(), |body| {
        body.key(&KEY_A, true)?;
        body.key(&KEY_B, false)?;
        body.instruction(0, [0u16, 1], &[0xAA; 5])?;
        let _ = body.instruction(1, [1u16, 0, 9], &[0xCC; 11]);
        Ok(())
    });
    assert_eq!(abandoned, Err(WireError::Count));
    assert_eq!(encoder.finish(), Ok(144));
    assert!(out[..144] == g_tx_commit_omitted()[..]);
}

/// The short case of the same rule: a `DESHRED_TX` of 112 + 136 = 248 bytes
/// (two static keys and one 16-byte instruction) whose instruction first
/// fails after exactly its 8-byte header was written. The retry gives the
/// length and every byte of an encoding that never failed, in a buffer with
/// room to spare.
#[test]
fn a_failed_instruction_header_is_rolled_back_in_a_248_byte_deshred_tx() {
    const LEN: usize = 112 + 136;
    let body = TxBody {
        num_instructions: 1,
        ..retry_body()
    };

    let mut clean = [0xFFu8; 256];
    let encoded = encode_deshred_tx(&mut clean, &v_deshred(), &body, |body| {
        body.key(&KEY_A, true)?;
        body.key(&KEY_B, false)?;
        body.instruction(0, [0u16, 1], &[0xAA; 3])
    });
    assert_eq!(encoded, Ok(LEN));

    let mut retried = [0xFFu8; 256];
    let encoded = encode_deshred_tx(&mut retried, &v_deshred(), &body, |body| {
        body.key(&KEY_A, true)?;
        body.key(&KEY_B, false)?;
        // The first index is outside the keys: the header was written, no
        // index was.
        assert_eq!(body.instruction(0, [9u16], &[]), Err(WireError::Index));
        body.instruction(0, [0u16, 1], &[0xAA; 3])
    });
    assert_eq!(encoded, Ok(LEN));
    // The whole buffer: nothing of the failed attempt is left past the end.
    assert!(retried == clean);
    assert!(retried[LEN..] == [0xFF; 8]);

    let view = DeshredTxView::parse(&retried[..LEN], Framing::Exact).unwrap();
    assert_eq!(view.fixed.body_len, 136);
    let instructions: Vec<(u16, Vec<u16>, &[u8])> = view
        .body
        .instructions()
        .map(|ix| (ix.program_index, ix.accounts.iter().collect(), ix.data))
        .collect();
    assert_eq!(instructions, [(0, vec![0, 1], &[0xAA; 3][..])]);
}

// ---- Through a real ring ----

/// Every feed golden is published through the ring and parsed from the
/// consumer's private copy with the production entry point, record padding
/// included.
#[test]
fn feed_records_survive_a_ring_with_their_record_padding() {
    const CAPACITY: u64 = 1 << 20;
    const MAX_RECORD: u32 = 1 << 17;
    let (raw, peek) = heap_words((CAPACITY / 8) as usize);
    let (head_store, head_load) = heap_cell64(0);
    let (next_seq_store, next_seq_load) = heap_cell64(0);
    let (dropped_store, _dropped_load) = heap_cell64(0);
    let (_tail_store, tail_load) = heap_cell64(0);
    let tail = PlainTail(tail_load);
    let mut producer = Producer::new(
        raw,
        ProducerCells {
            head: head_store,
            next_seq: next_seq_store,
            dropped: dropped_store,
        },
        CAPACITY,
        MAX_RECORD,
    )
    .unwrap();
    let mut consumer = Consumer::new(
        peek,
        ConsumerCells {
            head: head_load,
            next_seq: next_seq_load,
        },
        UniformLimit(MAX_RECORD),
        Mode::Feed,
        CAPACITY,
    )
    .unwrap();

    let mut padded = 0;
    // The table's encoders are the slice encoders, some of which backpatch:
    // they encode into private memory and only the initialized prefix they
    // report is appended to the reservation (the adapter every
    // random-access encoder uses with the write cursor). The private buffer
    // is filled with a marker so a byte the encoder did not write but the
    // record carried would show.
    let mut private = vec![0xA5u8; MAX_RECORD as usize];
    for case in table() {
        let Entry::Feed(kind) = case.entry else {
            continue;
        };
        let len = record_len(case.golden.len()).unwrap();
        private.fill(0xA5);
        let body_len = (case.encode)(&mut private).unwrap();
        assert_eq!(body_len, case.golden.len());
        let mut reservation = producer.offer(&tail, len).unwrap();
        reservation.append(&private[..body_len]).unwrap();
        assert_eq!(reservation.commit(kind, 0).map(|_| ()), Ok(()));

        let Poll::Record(view) = consumer.poll().unwrap() else {
            panic!("{}: no record", case.name);
        };
        assert_eq!(view.header().kind, kind);
        let payload = view.payload();
        assert_eq!(payload.len(), len as usize - 16);
        padded += usize::from(payload.len() != case.golden.len());
        assert!(
            payload[..case.golden.len()] == case.golden[..],
            "{}",
            case.name
        );
        let record = FeedRecord::parse_exact(kind, payload)
            .unwrap_or_else(|e| panic!("{}: {e:?}", case.name));
        assert_eq!(record.kind(), kind);
        assert_eq!(
            walk_feed(&record),
            parse_entry(case.entry, &case.golden, Framing::Exact).unwrap()
        );
    }
    // Several bodies are 8 mod 16 and really did carry record padding.
    assert!(padded >= 4, "{padded}");
}

type HeapProducer = Producer<crate::access::HeapWordWriter, crate::access::HeapStore64>;
type HeapConsumer =
    Consumer<crate::access::HeapWordReader, crate::access::HeapLoad64, UniformLimit>;

fn heap_ring(
    capacity: u64,
    max_record: u32,
) -> (
    HeapProducer,
    HeapConsumer,
    PlainTail<crate::access::HeapLoad64>,
    crate::access::HeapStore64,
) {
    let (raw, peek) = heap_words((capacity / 8) as usize);
    let (head_store, head_load) = heap_cell64(0);
    let (next_seq_store, next_seq_load) = heap_cell64(0);
    let (dropped_store, _dropped_load) = heap_cell64(0);
    let (tail_store, tail_load) = heap_cell64(0);
    let producer = Producer::new(
        raw,
        ProducerCells {
            head: head_store,
            next_seq: next_seq_store,
            dropped: dropped_store,
        },
        capacity,
        max_record,
    )
    .unwrap();
    let consumer = Consumer::new(
        peek,
        ConsumerCells {
            head: head_load,
            next_seq: next_seq_load,
        },
        UniformLimit(max_record),
        Mode::Feed,
        capacity,
    )
    .unwrap();
    (producer, consumer, PlainTail(tail_load), tail_store)
}

/// The direct `ACCOUNT_WRITE` encoder writes exactly the bytes of the slice
/// encoder, for every data length mod 16 (so the fixed part, the data and
/// the internal and record padding land on every word alignment), with a
/// real sequence and a record that wraps behind a `PAD`.
#[test]
fn direct_account_write_is_byte_identical_to_the_slice_encoder() {
    // Small enough that the 126 records lap it several times.
    const CAPACITY: u64 = 1 << 12;
    const MAX_RECORD: u32 = 1 << 10;
    let (mut producer, mut consumer, tail, tail_store) = heap_ring(CAPACITY, MAX_RECORD);
    let mut expected_seq = 0;
    let mut wrapped = 0;
    for round in 0..3 {
        for data_len in 0..=41usize {
            let data: Vec<u8> = (0..data_len).map(|i| (i as u8) ^ 0x5C ^ round).collect();
            let fixed = account(
                7,
                9,
                1_000 + data_len as u64,
                data_len as u32 + 3,
                ACCT_DATA_TRUNCATED,
            );
            let prefix = FeedPrefix {
                publish_ns: 0xABCD_0000 + data_len as u64,
                ..P
            };
            let mut golden = vec![0xEEu8; 256];
            let body = encode_account_write(&mut golden, &prefix, &fixed, &data).unwrap();
            golden.truncate(body);
            let len = record_len(body).unwrap();

            let mut reservation = producer.offer(&tail, len).unwrap();
            wrapped += usize::from(reservation.wraps());
            assert_eq!(
                encode_account_write_direct(&mut reservation, &prefix, &fixed, &data),
                Ok(body)
            );
            assert_eq!(reservation.written(), body);
            assert_eq!(reservation.commit(KIND_ACCOUNT_WRITE, 0), Ok(expected_seq));

            let Poll::Record(view) = consumer.poll().unwrap() else {
                panic!("no record for {data_len}");
            };
            assert_eq!(view.header().seq, expected_seq);
            assert_eq!(view.header().len, len);
            let payload = view.payload();
            assert_eq!(&payload[..body], &golden[..], "data_len {data_len}");
            // Record padding is written zeros.
            assert!(payload[body..].iter().all(|byte| *byte == 0));
            let record = AccountWriteRecord::parse(payload, Framing::RingPayload).unwrap();
            assert_eq!(record.write.data(), &data[..]);
            expected_seq += 1;
            // Release the record so the producer laps over earlier ones.
            tail_store.store_relaxed(consumer.tail());
        }
    }
    assert!(wrapped > 0);
    assert!(producer.head() > 2 * CAPACITY);
}

/// The same checks as the slice encoder at the same points, and a
/// reservation that is too short reports the ring's refusal. Either way the
/// cursor is back where it was and nothing is published.
#[test]
fn direct_account_write_refuses_what_the_slice_encoder_refuses() {
    let (mut producer, mut consumer, tail, _tail_store) = heap_ring(1 << 16, 1 << 12);
    let data = [1u8; 24];
    // Contradictory flags: a complete copy flagged truncated.
    let bad = account(1, 2, 3, 24, ACCT_DATA_TRUNCATED);
    let mut out = [0u8; 256];
    assert_eq!(
        encode_account_write(&mut out, &P, &bad, &data),
        Err(WireError::Flags)
    );
    {
        let mut reservation = producer.offer(&tail, 256).unwrap();
        assert_eq!(
            encode_account_write_direct(&mut reservation, &P, &bad, &data),
            Err(DirectError::Wire(WireError::Flags))
        );
        // The prefix went in before the account was refused, and was rolled
        // back with it.
        assert_eq!(reservation.written(), 0);
    }

    // A body of 32 + 88 + 24 = 144 bytes does not fit a 144-byte record.
    let good = account(1, 2, 3, 24, 0);
    {
        let mut reservation = producer.offer(&tail, 144).unwrap();
        assert_eq!(
            encode_account_write_direct(&mut reservation, &P, &good, &data),
            Err(DirectError::Ring(crate::ring::ProducerError::BadLength))
        );
        // The data was refused after the whole fixed part: all rolled back.
        assert_eq!(reservation.written(), 0);
    }

    // Neither abandoned reservation published or counted anything.
    assert!(matches!(consumer.poll().unwrap(), Poll::Empty));
    assert_eq!(
        (producer.head(), producer.next_seq(), producer.dropped()),
        (0, 0, 0)
    );
}

/// The direct encoder after a legal, not word-aligned prefix already in the
/// reservation: the body is byte-identical to the slice encoder's, its
/// internal 8-byte padding counted from where the body starts, and the
/// record tail is written zeros.
#[test]
fn direct_account_write_after_an_unaligned_prefix() {
    let (mut producer, mut consumer, tail, tail_store) = heap_ring(1 << 14, 1 << 12);
    let mut seq = 0;
    for prefix_len in [1usize, 3, 5, 7] {
        for data_len in [0usize, 5, 13, 24] {
            let prefix: Vec<u8> = (0..prefix_len).map(|i| 0xD0 | i as u8).collect();
            let data: Vec<u8> = (0..data_len).map(|i| i as u8 ^ 0x3C).collect();
            let fixed = account(5, 6, 7 + data_len as u64, data_len as u32, 0);
            let mut golden = vec![0u8; 512];
            let body = encode_account_write(&mut golden, &P, &fixed, &data).unwrap();
            golden.truncate(body);
            let len = record_len(prefix_len + body).unwrap();

            let mut reservation = producer.offer(&tail, len).unwrap();
            reservation.append(&prefix).unwrap();
            assert_eq!(
                encode_account_write_direct(&mut reservation, &P, &fixed, &data),
                Ok(body),
                "prefix {prefix_len} data {data_len}"
            );
            assert_eq!(reservation.written(), prefix_len + body);
            assert_eq!(reservation.commit(KIND_ACCOUNT_WRITE, 0), Ok(seq));

            let Poll::Record(view) = consumer.poll().unwrap() else {
                panic!("no record");
            };
            assert_eq!(view.header().len, len);
            let mut expected = prefix.clone();
            expected.extend_from_slice(&golden);
            expected.resize(len as usize - 16, 0);
            assert_eq!(
                view.payload(),
                &expected[..],
                "prefix {prefix_len} data {data_len}"
            );
            seq += 1;
            tail_store.store_relaxed(consumer.tail());
        }
    }
}

// ---- The public account encoders across the flag matrix ----

/// One standalone account write: its balance, real data length, flags and
/// the number of data bytes handed to the encoders, and what both public
/// encoders answer when there is room for all of it.
struct StoredWrite {
    lamports: u64,
    data_len: u32,
    flags: u32,
    copied: usize,
    refused: Option<WireError>,
}

/// `encode_account_write` and `encode_account_write_direct` over every flag
/// rule of 5.1 and 17.2 for a standalone (stored) account, bits without a
/// meaning included. Each case states its own outcome; the two encoders give
/// it alike. An accepted account is committed and the consumer's copy is the
/// slice encoder's bytes followed by written zeros. A refused one leaves the
/// cursor where it was, publishes nothing and counts nothing.
#[test]
fn account_write_encoders_agree_across_the_flag_matrix() {
    const UNASSIGNED: u32 = 0xFFFF_FFE0;
    let flags = Some(WireError::Flags);
    let case = |lamports, data_len, acct_flags, copied, refused| StoredWrite {
        lamports,
        data_len,
        flags: acct_flags,
        copied,
        refused,
    };
    let cases = [
        case(5, 3, UNASSIGNED, 3, None),
        case(9, 0, 0, 0, None),
        case(9, 13, ACCT_EXECUTABLE, 13, None),
        case(9, 41, ACCT_EXECUTABLE | UNASSIGNED, 41, None),
        // Short copies: flagged, a flag without a short copy, unflagged.
        case(9, 10, ACCT_DATA_TRUNCATED, 5, None),
        case(9, 5, ACCT_DATA_TRUNCATED, 5, flags),
        case(9, 10, 0, 5, flags),
        case(9, 4, ACCT_DATA_OMITTED, 0, None),
        case(9, 0, ACCT_DATA_OMITTED, 0, None),
        case(9, 4, ACCT_DATA_OMITTED, 1, flags),
        // More copied than there is: a length error whatever the flags.
        case(9, 2, ACCT_EXECUTABLE, 3, Some(WireError::Length)),
        // Closed: no lamports, no data bytes; a real length is still a
        // short copy and says so.
        case(0, 0, ACCT_CLOSED | UNASSIGNED, 0, None),
        case(0, 77, ACCT_CLOSED | ACCT_DATA_OMITTED, 0, None),
        case(0, 77, ACCT_CLOSED | ACCT_DATA_TRUNCATED, 0, None),
        case(0, 77, ACCT_CLOSED, 0, flags),
        case(1, 0, ACCT_CLOSED, 0, flags),
        case(0, 3, ACCT_CLOSED, 3, flags),
        // Missing is a query-reply flag: never in a standalone write.
        case(7, 0, ACCT_MISSING, 0, flags),
        case(0, 0, ACCT_MISSING | ACCT_CLOSED | UNASSIGNED, 0, flags),
        case(0, 40, ACCT_MISSING | ACCT_DATA_OMITTED, 0, flags),
        case(0, 2, ACCT_MISSING, 2, flags),
    ];

    let (mut producer, mut consumer, tail, tail_store) = heap_ring(1 << 16, 1 << 12);
    let mut accepted = 0;
    for case in cases {
        let what = format!(
            "lamports {} data_len {} flags {:#x} copied {}",
            case.lamports, case.data_len, case.flags, case.copied
        );
        let fixed = account(0x61, 0x62, case.lamports, case.data_len, case.flags);
        let data: Vec<u8> = (0..case.copied).map(|i| i as u8 ^ 0x6B).collect();
        let body = FeedPrefix::SIZE + AccountWrite::encoded_len(case.copied).unwrap();
        let expected = match case.refused {
            None => Ok(body),
            Some(error) => Err(error),
        };

        let mut golden = vec![0xEEu8; 256];
        assert_eq!(
            encode_account_write(&mut golden, &P, &fixed, &data),
            expected,
            "{what}"
        );

        let before = (producer.head(), producer.next_seq(), producer.dropped());
        let direct = {
            let mut reservation = producer.offer(&tail, 256).unwrap();
            let direct = encode_account_write_direct(&mut reservation, &P, &fixed, &data);
            if direct.is_ok() {
                assert_eq!(reservation.written(), body, "{what}");
                assert_eq!(reservation.commit(KIND_ACCOUNT_WRITE, 0), Ok(before.1));
            } else {
                // Refused after the prefix, before any account byte; the
                // prefix is rolled back.
                assert_eq!(reservation.written(), 0, "{what}");
            }
            direct
        };
        let direct = direct.map_err(|error| match error {
            DirectError::Wire(error) => error,
            DirectError::Ring(error) => panic!("{what}: ring error {error:?}"),
        });
        assert_eq!(direct, expected, "{what}");
        let after = (producer.head(), producer.next_seq(), producer.dropped());

        if expected.is_err() {
            assert_eq!(after, before, "{what}");
            assert!(matches!(consumer.poll().unwrap(), Poll::Empty), "{what}");
            continue;
        }
        accepted += 1;
        let len = record_len(body).unwrap();
        assert_eq!(
            after,
            (before.0 + u64::from(len), before.1 + 1, before.2),
            "{what}"
        );
        let Poll::Record(view) = consumer.poll().unwrap() else {
            panic!("{what}: no record");
        };
        assert_eq!(view.header().len, len, "{what}");
        let payload = view.payload();
        assert_eq!(&payload[..body], &golden[..body], "{what}");
        assert!(payload[body..].iter().all(|byte| *byte == 0), "{what}");
        // `copied_len` is the number of bytes that follow, whatever the
        // caller's struct said, and bits without a meaning are carried.
        assert_eq!(
            payload[108..112],
            (case.copied as u32).to_le_bytes(),
            "{what}"
        );
        assert_eq!(payload[112..116], case.flags.to_le_bytes(), "{what}");
        let record = AccountWriteRecord::parse(payload, Framing::RingPayload).unwrap();
        assert_eq!(record.write.data(), &data[..], "{what}");
        assert_eq!(record.write.fixed.data_len, case.data_len, "{what}");
        tail_store.store_relaxed(consumer.tail());
    }
    assert_eq!(accepted, 10);
    assert_eq!((producer.next_seq(), producer.dropped()), (accepted, 0));
}

type HeapReservation<'a> =
    crate::ring::Reservation<'a, crate::access::HeapWordWriter, crate::access::HeapStore64>;

/// One record as the consumer copied it: its header and its whole payload,
/// record padding included.
#[derive(Debug, PartialEq, Eq)]
struct Published {
    len: u32,
    kind: u16,
    flags: u16,
    seq: u64,
    payload: Vec<u8>,
}

/// A small feed ring whose consumer releases every record it takes, so the
/// producer laps it.
struct Rig {
    producer: HeapProducer,
    consumer: HeapConsumer,
    tail: PlainTail<crate::access::HeapLoad64>,
    tail_store: crate::access::HeapStore64,
}

impl Rig {
    const CAPACITY: u64 = 1 << 12;

    fn new() -> Self {
        let (producer, consumer, tail, tail_store) = heap_ring(Self::CAPACITY, 1 << 10);
        Self {
            producer,
            consumer,
            tail,
            tail_store,
        }
    }

    /// The producer's head, next sequence and drop count.
    fn counters(&self) -> (u64, u64, u64) {
        (
            self.producer.head(),
            self.producer.next_seq(),
            self.producer.dropped(),
        )
    }

    /// Fills a reservation of `need` bytes with a marker and abandons it:
    /// the words the next reservation gets are dirty to their end.
    fn scribble(&mut self, need: u32) {
        let mut reservation = self.producer.offer(&self.tail, need).unwrap();
        let marker = vec![0xCC; reservation.remaining()];
        reservation.append(&marker).unwrap();
    }

    /// Reserves `need` bytes, lets `write` fill the reservation and commits
    /// it. Exactly one record is published, with the next sequence; it is
    /// returned as the consumer copied it, and released.
    fn publish(&mut self, need: u32, write: impl FnOnce(&mut HeapReservation<'_>)) -> Published {
        let (_, next_seq, dropped) = self.counters();
        let mut reservation = self.producer.offer(&self.tail, need).unwrap();
        write(&mut reservation);
        assert_eq!(reservation.commit(KIND_ACCOUNT_WRITE, 0), Ok(next_seq));
        assert_eq!(
            (self.producer.next_seq(), self.producer.dropped()),
            (next_seq + 1, dropped)
        );
        let published = {
            let Poll::Record(view) = self.consumer.poll().unwrap() else {
                panic!("no record");
            };
            let header = view.header();
            Published {
                len: header.len,
                kind: header.kind,
                flags: header.flags,
                seq: header.seq,
                payload: view.payload().to_vec(),
            }
        };
        assert!(matches!(self.consumer.poll().unwrap(), Poll::Empty));
        self.tail_store.store_relaxed(self.consumer.tail());
        published
    }
}

/// One failing direct encode: the account and data, the error, and the
/// payload room the reservation has after what it already holds. `None` is
/// room for the body that is encoded after the failure.
struct Refusal<'a> {
    room: Option<usize>,
    account: &'a AccountWrite,
    data: &'a [u8],
    error: DirectError,
}

/// A body the encoders accept, and its encoded length.
struct Accepted<'a> {
    account: AccountWrite,
    data: &'a [u8],
    body: usize,
}

/// Fails `case` on `reservation`: the slice encoder refuses the same input
/// in the same room, the direct encoder reports `case.error`, and the cursor
/// is where it was.
fn refuse(reservation: &mut HeapReservation<'_>, case: &Refusal<'_>, what: &str) {
    let cursor = (reservation.written(), reservation.remaining());
    let mut out = vec![0u8; cursor.1];
    let slice = match case.error {
        DirectError::Wire(error) => error,
        DirectError::Ring(_) => WireError::NoSpace,
    };
    assert_eq!(
        encode_account_write(&mut out, &P, case.account, case.data),
        Err(slice),
        "{what}"
    );
    assert_eq!(
        encode_account_write_direct(reservation, &P, case.account, case.data),
        Err(case.error),
        "{what}"
    );
    assert_eq!(
        (reservation.written(), reservation.remaining()),
        cursor,
        "{what}"
    );
}

/// Every class of failure of the direct encoder, in the order the checks
/// run (the prefix's room, the account's length and flag rules, the fixed
/// part's room, the data's room), after word-aligned and unaligned bytes
/// already in the reservation. The slice encoder gives the same answer for
/// the same room, and the failure leaves no trace:
///
/// - dropped, the reservation publishes and counts nothing;
/// - committed, it publishes exactly what it held before, the record a ring
///   that never saw the failure publishes, although the failed attempt
///   stored over the word those bytes end in and the words after it;
/// - given a body that fits, after failing twice, it publishes the record
///   of an encoding that never failed: header, sequence, bytes and padding.
///
/// `P` has no zero byte, so the word the held bytes end in is dirty after
/// every failure that stored anything, and each reservation is made over
/// words filled with a marker: a word that was not stored again would show.
#[test]
fn direct_account_write_failures_roll_back_and_can_be_retried() {
    let ring = DirectError::Ring(crate::ring::ProducerError::BadLength);
    let flags = DirectError::Wire(WireError::Flags);
    let length = DirectError::Wire(WireError::Length);
    let data: &[u8] = &[0xC7u8; 9];
    let oversized: &[u8] = &[0xC8u8; 300];
    let good = account(0x51, 0x52, 3, 9, 0);
    let contradictory = account(0x51, 0x52, 3, 9, ACCT_DATA_TRUNCATED);
    let too_long = account(0x51, 0x52, 3, 8, 0);
    let closed_with_lamports = account(0x51, 0x52, 1, 0, ACCT_CLOSED);
    let missing = account(0x51, 0x52, 7, 0, ACCT_MISSING);
    let too_much = account(0x51, 0x52, 3, 300, ACCT_EXECUTABLE);
    let refusal = |room, account, data, error| Refusal {
        room,
        account,
        data,
        error,
    };
    let cases = [
        // No room for the prefix: nothing else is looked at, not even flags
        // that would be refused. With no room at all the encoder fails
        // before it stores anything.
        refusal(Some(0), &contradictory, data, ring),
        refusal(Some(16), &contradictory, data, ring),
        // The account's own rules, after the prefix and before the
        // account's room is looked at.
        refusal(Some(32), &contradictory, data, flags),
        refusal(Some(32), &too_long, data, length),
        // No room for the fixed part, or for the data after it.
        refusal(Some(80), &good, data, ring),
        refusal(Some(112), &good, data, ring),
        // The same in a reservation with room for a good body: an invalid
        // field, and data that does not fit after a fixed part that does.
        refusal(None, &contradictory, data, flags),
        refusal(None, &too_long, data, length),
        refusal(None, &closed_with_lamports, &[], flags),
        refusal(None, &missing, &[], flags),
        refusal(None, &too_much, oversized, ring),
    ];
    let accepted = |account, data: &'static [u8]| Accepted {
        account,
        data,
        body: FeedPrefix::SIZE + AccountWrite::encoded_len(data.len()).unwrap(),
    };
    let retries = [
        accepted(account(0x61, 0x62, 9, 9, ACCT_EXECUTABLE), &[0xD9; 9]),
        accepted(
            account(0x63, 0x64, 0, 77, ACCT_CLOSED | ACCT_DATA_TRUNCATED),
            &[],
        ),
    ];

    // `failed` sees the failures; `clean` publishes the same records and
    // never sees one.
    let mut failed = Rig::new();
    let mut clean = Rig::new();
    for held_len in [8usize, 16, 1, 3, 7, 13] {
        let held: Vec<u8> = (0..held_len).map(|i| 0xD1 + i as u8).collect();
        for case in &cases {
            let rooms: Vec<(u32, Option<&Accepted<'_>>)> = match case.room {
                Some(room) => vec![(record_len(held_len + room).unwrap(), None)],
                None => retries
                    .iter()
                    .map(|retry| (record_len(held_len + retry.body).unwrap(), Some(retry)))
                    .collect(),
            };
            for (need, retry) in rooms {
                let what = format!(
                    "held {held_len} need {need} flags {:#x} data {} error {:?}",
                    case.account.acct_flags,
                    case.data.len(),
                    case.error
                );

                // Refused and dropped: nothing is published or counted.
                failed.scribble(need);
                let before = failed.counters();
                {
                    let mut reservation = failed.producer.offer(&failed.tail, need).unwrap();
                    reservation.append(&held).unwrap();
                    refuse(&mut reservation, case, &what);
                }
                assert_eq!(failed.counters(), before, "{what}");
                assert!(
                    matches!(failed.consumer.poll().unwrap(), Poll::Empty),
                    "{what}"
                );

                // Refused and committed: only what the reservation held,
                // its last word flushed without the failed attempt's bytes
                // and zeros up to the record end.
                let reference = clean.publish(need, |reservation| {
                    reservation.append(&held).unwrap();
                });
                let committed = failed.publish(need, |reservation| {
                    reservation.append(&held).unwrap();
                    refuse(reservation, case, &what);
                });
                assert_eq!(committed, reference, "{what}");
                let mut expected = held.clone();
                expected.resize(record_len(held_len).unwrap() as usize - 16, 0);
                assert_eq!(committed.payload, expected, "{what}");
                assert_eq!(failed.counters(), clean.counters(), "{what}");

                // Refused twice, then a body that fits: the record of an
                // encoding that never failed.
                let Some(retry) = retry else {
                    continue;
                };
                let encode = |reservation: &mut HeapReservation<'_>| {
                    assert_eq!(
                        encode_account_write_direct(reservation, &P, &retry.account, retry.data),
                        Ok(retry.body),
                        "{what}"
                    );
                    assert_eq!(reservation.written(), held_len + retry.body, "{what}");
                };
                let reference = clean.publish(need, |reservation| {
                    reservation.append(&held).unwrap();
                    encode(reservation);
                });
                failed.scribble(need);
                let retried = failed.publish(need, |reservation| {
                    reservation.append(&held).unwrap();
                    refuse(reservation, case, &what);
                    refuse(reservation, case, &what);
                    encode(reservation);
                });
                assert_eq!(retried, reference, "{what}");
                assert_eq!(retried.len, need, "{what}");
                let mut golden = vec![0xEEu8; 256];
                let body =
                    encode_account_write(&mut golden, &P, &retry.account, retry.data).unwrap();
                assert_eq!(body, retry.body, "{what}");
                let mut expected = held.clone();
                expected.extend_from_slice(&golden[..body]);
                expected.resize(need as usize - 16, 0);
                assert_eq!(retried.payload, expected, "{what}");
                assert_eq!(failed.counters(), clean.counters(), "{what}");
            }
        }
    }
    // The records lapped the ring, so reservations also wrapped behind a
    // `PAD`, and nothing was ever dropped.
    let (head, next_seq, dropped) = failed.counters();
    assert!(head > 2 * Rig::CAPACITY, "{head}");
    assert!(next_seq > 0);
    assert_eq!(dropped, 0);
}

/// The rollback of the direct encoder is for every error, also the backing
/// refusing a word store part-way. The reservation holds three bytes, so the
/// encoder's first store flushes the word they are in, merged with prefix
/// bytes; every later store is refused in turn. The encoder reports the
/// ring's refusal with the cursor where it was, and the reservation then
/// publishes exactly its three bytes, or those and a body encoded after the
/// failure, as the slice encoder writes it.
#[test]
fn direct_account_write_rolls_back_a_refused_store() {
    type Words = crate::access::RefusingWords;
    const CAPACITY: u64 = 1 << 12;
    const MAX_RECORD: u32 = 1 << 10;
    let held = [0xD1u8, 0xD2, 0xD3];
    let data = [0xC7u8; 9];
    let fixed = account(0x51, 0x52, 3, 9, ACCT_EXECUTABLE);
    let mut golden = vec![0xEEu8; 256];
    let body = encode_account_write(&mut golden, &P, &fixed, &data).unwrap();
    golden.truncate(body);
    let need = record_len(held.len() + body).unwrap();

    // Three bytes held and 136 of the body: 17 whole words, 3 bytes over.
    let stores = 17;
    for refused in 1..=stores {
        for retry in [false, true] {
            let what = format!("store {refused} retry {retry}");
            let (raw, peek) = heap_words((CAPACITY / 8) as usize);
            let words = Words::new(raw);
            let (head_store, head_load) = heap_cell64(0);
            let (next_seq_store, next_seq_load) = heap_cell64(0);
            let (dropped_store, _dropped_load) = heap_cell64(0);
            let (_tail_store, tail_load) = heap_cell64(0);
            let tail = PlainTail(tail_load);
            let mut producer = Producer::new(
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
            let mut consumer = Consumer::new(
                peek,
                ConsumerCells {
                    head: head_load,
                    next_seq: next_seq_load,
                },
                UniformLimit(MAX_RECORD),
                Mode::Feed,
                CAPACITY,
            )
            .unwrap();

            let mut reservation = producer.offer(&tail, need).unwrap();
            reservation.append(&held).unwrap();
            words.refuse_after(refused);
            let encoded = encode_account_write_direct(&mut reservation, &P, &fixed, &data);
            if refused == stores {
                // There is no further store.
                assert_eq!(encoded, Ok(body), "{what}");
                assert!(words.disarm(), "{what}");
                continue;
            }
            assert_eq!(
                encoded,
                Err(DirectError::Ring(crate::ring::ProducerError::Backing)),
                "{what}"
            );
            assert!(!words.disarm(), "{what}");
            assert_eq!(reservation.written(), held.len(), "{what}");

            let mut expected = held.to_vec();
            if retry {
                assert_eq!(
                    encode_account_write_direct(&mut reservation, &P, &fixed, &data),
                    Ok(body),
                    "{what}"
                );
                expected.extend_from_slice(&golden);
            }
            let len = record_len(expected.len()).unwrap();
            expected.resize(len as usize - 16, 0);
            assert_eq!(reservation.commit(KIND_ACCOUNT_WRITE, 0), Ok(0), "{what}");
            assert_eq!(
                (producer.head(), producer.next_seq(), producer.dropped()),
                (u64::from(len), 1, 0),
                "{what}"
            );
            {
                let Poll::Record(view) = consumer.poll().unwrap() else {
                    panic!("{what}: no record");
                };
                assert_eq!((view.header().len, view.header().seq), (len, 0), "{what}");
                assert_eq!(view.payload(), &expected[..], "{what}");
            }
            assert!(matches!(consumer.poll().unwrap(), Poll::Empty), "{what}");
        }
    }
}

// ---- Hostile input ----

fn all_entries(kind: u16) -> [Entry; 4] {
    [
        Entry::Feed(kind),
        Entry::Inject,
        Entry::Query(kind),
        Entry::Subscribe,
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Arbitrary bytes under every kind and framing: an error or a result
    /// whose every part lies inside the input.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn arbitrary_bytes_are_rejected_or_stay_in_bounds(
        kind in 0u16..13,
        bytes in proptest::collection::vec(any::<u8>(), 0..700),
    ) {
        for entry in all_entries(kind) {
            for framing in [Framing::Exact, Framing::RingPayload] {
                if let Ok(exposed) = parse_entry(entry, &bytes, framing) {
                    prop_assert!(exposed <= bytes.len());
                }
            }
        }
    }

    /// Mostly zero input gets much further into the parsers than noise.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn sparse_bytes_are_rejected_or_stay_in_bounds(
        kind in 1u16..11,
        len in 0usize..1500,
        edits in proptest::collection::vec((any::<prop::sample::Index>(), 1u8..6), 0..12),
    ) {
        let mut bytes = vec![0u8; len];
        for (at, value) in edits {
            if !bytes.is_empty() {
                let at = at.index(bytes.len().min(256));
                bytes[at] = value;
            }
        }
        for entry in all_entries(kind) {
            for framing in [Framing::Exact, Framing::RingPayload] {
                if let Ok(exposed) = parse_entry(entry, &bytes, framing) {
                    prop_assert!(exposed <= bytes.len());
                }
            }
        }
    }

    /// Valid records with a few bytes changed, cut short or extended: the
    /// structured input a hostile peer would send.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn mutated_goldens_are_rejected_or_stay_in_bounds(
        case in any::<prop::sample::Index>(),
        edits in proptest::collection::vec(
            (any::<bool>(), any::<prop::sample::Index>(), any::<u8>()),
            1..6,
        ),
        cut in proptest::option::of(any::<prop::sample::Index>()),
        extend in 0usize..24,
    ) {
        let table = table();
        let case = &table[case.index(table.len())];
        let mut bytes = case.golden.clone();
        for (near_start, at, value) in edits {
            // Half of the edits land in the fixed parts, where the counts,
            // lengths and flags are.
            let range = if near_start { bytes.len().min(200) } else { bytes.len() };
            let at = at.index(range);
            bytes[at] = value;
        }
        if let Some(cut) = cut {
            bytes.truncate(cut.index(bytes.len() + 1));
        }
        bytes.resize(bytes.len() + extend, 0);
        for framing in [Framing::Exact, Framing::RingPayload] {
            if let Ok(exposed) = parse_entry(case.entry, &bytes, framing) {
                prop_assert!(exposed <= bytes.len(), "{}", case.name);
            }
        }
    }

    /// Any transaction the encoder accepts comes back field for field.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn tx_commits_round_trip(
        has_body in any::<bool>(),
        counts in (1u16..40, 0u16..4, 0u16..4, 0u8..3),
        instructions in proptest::collection::vec(
            (
                any::<u16>(),
                proptest::collection::vec(any::<u16>(), 0..6),
                proptest::collection::vec(any::<u8>(), 0..40),
            ),
            0..5,
        ),
        writes in proptest::collection::vec(
            (0u8..3, 1u32..5000, proptest::collection::vec(any::<u8>(), 0..70), any::<u64>()),
            0..6,
        ),
        sections in proptest::collection::vec(
            (any::<u16>(), proptest::collection::vec(any::<u8>(), 0..20)),
            0..3,
        ),
        flags in 0u8..16,
        seed in any::<u64>(),
    ) {
        let (num_static, num_writable, num_readonly, num_lookups) = counts;
        let num_keys = u32::from(num_static) + u32::from(num_writable) + u32::from(num_readonly);
        let fixed = TxCommit {
            prefix: FeedPrefix {
                publish_ns: seed,
                slot: seed ^ 1,
                bank_id: seed ^ 2,
                commit_seq: seed ^ 3,
            },
            signature: [seed as u8; 64],
            fee: seed.rotate_left(7),
            compute_units: seed.rotate_left(13),
            compute_unit_price: seed.rotate_left(29),
            tx_index: seed as u32,
            err_code: (seed >> 32) as u32,
            err_ix: (seed >> 8) as u8,
            tx_flags: flags,
            err_custom: (seed >> 16) as u32,
            ..TxCommit::ZERO
        };
        let body = TxBody {
            recent_blockhash: [(seed >> 24) as u8; 32],
            version: 2,
            num_signers: 1,
            num_lookup_tables: num_lookups,
            num_static_keys: num_static,
            num_loaded_writable: num_writable,
            num_loaded_readonly: num_readonly,
            num_instructions: instructions.len() as u16,
            ..TxBody::ZERO
        };
        let resolved: Vec<(u16, Vec<u16>, &[u8])> = instructions
            .iter()
            .map(|(program, accounts, data)| {
                (
                    (u32::from(*program) % num_keys) as u16,
                    accounts.iter().map(|a| (u32::from(*a) % num_keys) as u16).collect(),
                    &data[..],
                )
            })
            .collect();
        let stored: Vec<(AccountWrite, &[u8])> = writes
            .iter()
            .map(|(mode, extra, data, lamports)| {
                let copied = data.len() as u32;
                let (data_len, acct_flags, data) = match mode {
                    0 => (copied, ACCT_EXECUTABLE, &data[..]),
                    1 => (copied + extra, ACCT_DATA_TRUNCATED, &data[..]),
                    _ => (*extra, ACCT_DATA_OMITTED, &[][..]),
                };
                (account(*mode, 7, *lamports, data_len, acct_flags), data)
            })
            .collect();

        let mut out = vec![0xA5u8; 1 << 14];
        let mut encoder = TxCommitEncoder::new(&mut out, &fixed).unwrap();
        if has_body {
            encoder
                .body(&body, |encoder| {
                    for index in 0..num_keys {
                        encoder.key(&key(index), index % 2 == 0)?;
                    }
                    for index in 0..num_lookups {
                        encoder.lookup_table_key(&[index; 32])?;
                    }
                    for (program, accounts, data) in &resolved {
                        encoder.instruction(*program, accounts.iter().copied(), data)?;
                    }
                    Ok(())
                })
                .unwrap();
        }
        for (fixed, data) in &stored {
            encoder.write(fixed, data).unwrap();
        }
        for (section_kind, data) in &sections {
            encoder.ext_section(*section_kind, data).unwrap();
        }
        let len = encoder.finish().unwrap();
        prop_assert_eq!(len % 8, 0);

        // As it comes back from a ring: followed by zero record padding.
        let payload_len = record_len(len).unwrap() as usize - 16;
        out[len..payload_len].fill(0);
        let record = FeedRecord::parse_exact(KIND_TX_COMMIT, &out[..payload_len]).unwrap();
        prop_assert!(walk_feed(&record) <= len);
        let FeedRecord::TxCommit(view) = record else {
            panic!("not a TX_COMMIT");
        };
        prop_assert_eq!(view.fixed.prefix, fixed.prefix);
        prop_assert_eq!(view.fixed.signature, fixed.signature);
        prop_assert_eq!(
            (view.fixed.fee, view.fixed.compute_units, view.fixed.compute_unit_price),
            (fixed.fee, fixed.compute_units, fixed.compute_unit_price)
        );
        prop_assert_eq!(
            (view.fixed.tx_index, view.fixed.err_code, view.fixed.err_ix, view.fixed.err_custom),
            (fixed.tx_index, fixed.err_code, fixed.err_ix, fixed.err_custom)
        );
        prop_assert_eq!(view.fixed.tx_flags & 0x0F, flags);
        prop_assert_eq!(view.fixed.body_omitted(), !has_body);
        prop_assert_eq!(view.fixed.has_ext(), !sections.is_empty());
        prop_assert_eq!(usize::from(view.fixed.num_writes), stored.len());

        prop_assert_eq!(view.body().is_some(), has_body);
        if let Some(decoded) = view.body() {
            prop_assert_eq!(decoded.fixed, body);
            for index in 0..num_keys {
                prop_assert_eq!(decoded.keys().get(index as usize), Some(&key(index)));
                prop_assert_eq!(decoded.is_writable(index as usize), Some(index % 2 == 0));
            }
            let lookups: Vec<[u8; 32]> = decoded.lookup_table_keys().iter().copied().collect();
            let expected: Vec<[u8; 32]> = (0..num_lookups).map(|index| [index; 32]).collect();
            prop_assert_eq!(lookups, expected);
            let decoded: Vec<(u16, Vec<u16>, &[u8])> = decoded
                .instructions()
                .map(|ix| (ix.program_index, ix.accounts.iter().collect(), ix.data))
                .collect();
            prop_assert_eq!(decoded, resolved);
        }
        let decoded: Vec<(AccountWrite, &[u8])> =
            view.writes().map(|write| (write.fixed, write.data())).collect();
        let expected: Vec<(AccountWrite, &[u8])> = stored
            .iter()
            .map(|(fixed, data)| {
                (
                    AccountWrite {
                        copied_len: data.len() as u32,
                        ..*fixed
                    },
                    *data,
                )
            })
            .collect();
        prop_assert_eq!(decoded, expected);
        let decoded: Vec<(u16, &[u8])> =
            view.ext_sections().map(|s| (s.section_kind, s.data)).collect();
        let expected: Vec<(u16, &[u8])> =
            sections.iter().map(|(kind, data)| (*kind, &data[..])).collect();
        prop_assert_eq!(decoded, expected);
    }
}

/// The two forms of `GetChangedAccounts`, the most owners a request takes,
/// and a `CHANGED_REPLY` that names no bank.
#[test]
fn changed_accounts_requests_and_replies_keep_their_rules() {
    let mut out = vec![0u8; MAX_GET_CHANGED_ACCOUNTS_BYTES + 32];
    for scope in [
        ChangedScope::FromSlot(0),
        ChangedScope::FromSlot(u64::MAX),
        ChangedScope::Bank {
            slot: 5,
            bank_id: 0,
        },
        ChangedScope::Bank {
            slot: 0,
            bank_id: 9,
        },
    ] {
        let fixed = GetChangedAccounts::new(3, 4, scope);
        let len = encode_get_changed_accounts(&mut out, &fixed, &[[1; 32]]).unwrap();
        assert_eq!(len, 48 + 32);
        let view = GetChangedAccountsView::parse(&out[..len], Framing::Exact).unwrap();
        assert_eq!(view.scope, scope);
        assert_eq!((view.fixed.query_id, view.fixed.generation), (3, 4));
        assert_eq!(view.owners.get(0), Some(&[1; 32]));
    }
    // 120 owners fit one request record, 121 are refused.
    let fixed = GetChangedAccounts::new(3, 4, ChangedScope::FromSlot(1));
    let owners = vec![[7u8; 32]; 121];
    let len = encode_get_changed_accounts(&mut out, &fixed, &owners[..120]).unwrap();
    assert_eq!(len, MAX_GET_CHANGED_ACCOUNTS_BYTES);
    assert!(len + 16 <= 4096);
    assert_eq!(
        encode_get_changed_accounts(&mut out, &fixed, &owners),
        Err(WireError::Count)
    );
    // The encoder refuses a header its own parser would.
    let both = GetChangedAccounts {
        bank_id: 1,
        ..fixed
    };
    assert_eq!(
        encode_get_changed_accounts(&mut out, &both, &[]),
        Err(WireError::Flags)
    );

    // A record without a bank: no accounts may follow.
    let none = ChangedReply {
        query_id: 5,
        reply_flags: REPLY_NOT_AVAILABLE | REPLY_CLOSED_NOT_LISTED,
        ..ChangedReply::ZERO
    };
    let mut body = [0u8; 256];
    let len = ChangedReplyEncoder::new(&mut body, &none)
        .unwrap()
        .finish()
        .unwrap();
    assert_eq!(len, ChangedReply::SIZE);
    let view = ChangedReplyView::parse(&body[..len], Framing::RingPayload).unwrap();
    assert!(view.fixed.not_available() && view.fixed.closed_not_listed());
    assert!(!view.fixed.more() && !view.fixed.aborted());
    assert_eq!(view.fixed.bank(), None);
    assert_eq!(view.accounts().count(), 0);
    let mut encoder = ChangedReplyEncoder::new(&mut body, &none).unwrap();
    encoder.account(&v_changed_accounts()[0]).unwrap();
    assert_eq!(encoder.finish(), Err(WireError::Flags));

    // The golden record: a rooted bank with two accounts, more to follow.
    let golden = g_changed_reply();
    let view = ChangedReplyView::parse(&golden, Framing::Exact).unwrap();
    assert_eq!(view.fixed.bank(), Some((P.slot, P.bank_id)));
    assert!(view.fixed.rooted() && view.fixed.more());
    assert!(!view.fixed.not_frozen() && !view.fixed.discarded() && !view.fixed.gone());
    assert_eq!(view.accounts().collect::<Vec<_>>(), v_changed_accounts());
    // An account that does not fit leaves the encoder as it was.
    let mut small = [0u8; ChangedReply::SIZE + ChangedAccount::SIZE + 8];
    let mut encoder = ChangedReplyEncoder::new(&mut small, &v_changed_reply()).unwrap();
    encoder.account(&v_changed_accounts()[0]).unwrap();
    assert_eq!(
        encoder.account(&v_changed_accounts()[1]),
        Err(WireError::NoSpace)
    );
    assert_eq!((encoder.num(), encoder.remaining()), (1, 8));
    assert_eq!(
        encoder.finish(),
        Ok(ChangedReply::SIZE + ChangedAccount::SIZE)
    );
}

#[test]
fn deshred_wire_tx_encodes_parses_and_direct_writes_identically() {
    assert_eq!(DeshredWireTx::SIZE, 112);
    assert_eq!(DeshredWireTx::SIZE, DeshredTx::SIZE);

    let bytes = g_deshred_wire();
    assert_eq!(bytes.len(), DeshredWireTx::SIZE + 16);
    let view = DeshredWireTxView::parse(&bytes, Framing::Exact).unwrap();
    assert_eq!(
        view.fixed,
        DeshredWireTx {
            wire_len: SAMPLE_WIRE_TX.len() as u32,
            ..v_deshred_wire()
        }
    );
    assert!(view.fixed.entry_framed());
    assert_eq!(view.fixed.prefix.commit_seq, 0);
    assert_eq!(view.wire(), SAMPLE_WIRE_TX);

    // FeedRecord dispatch (exact and compatible).
    let payload = ring_payload(&bytes);
    let FeedRecord::DeshredWireTx(parsed) =
        FeedRecord::parse_exact(KIND_DESHRED_WIRE_TX, &payload).unwrap()
    else {
        panic!("not DESHRED_WIRE_TX");
    };
    assert_eq!(parsed.wire(), SAMPLE_WIRE_TX);
    assert_eq!(parsed.fixed.prefix.slot, 6);
    assert_eq!(
        FeedRecord::DeshredWireTx(parsed).kind(),
        KIND_DESHRED_WIRE_TX
    );

    // Empty wire_bytes is rejected on both encode and decode.
    let mut out = [0u8; 256];
    assert_eq!(
        encode_deshred_wire_tx(&mut out, &v_deshred_wire(), &[]),
        Err(WireError::Length)
    );
    let mut zero_len = g_deshred_wire();
    zero_len[104..108].copy_from_slice(&0u32.to_le_bytes());
    zero_len.truncate(DeshredWireTx::SIZE);
    assert_eq!(
        DeshredWireTxView::parse(&zero_len, Framing::Exact).err(),
        Some(WireError::Length)
    );

    // Non-zero alignment padding is rejected.
    let mut bad_pad = g_deshred_wire();
    bad_pad[DeshredWireTx::SIZE + SAMPLE_WIRE_TX.len()] = 1;
    assert_eq!(
        DeshredWireTxView::parse(&bad_pad, Framing::Exact).err(),
        Some(WireError::NonZeroPadding)
    );

    // Unassigned deshred_flags bits are preserved raw (feed 1.0 additive rule).
    let mut extra_flag = g_deshred_wire();
    extra_flag[108..112].copy_from_slice(&(DESHRED_ENTRY_FRAMED | (1 << 7)).to_le_bytes());
    let view = DeshredWireTxView::parse(&extra_flag, Framing::Exact).unwrap();
    assert!(view.fixed.entry_framed());
    assert_eq!(view.fixed.deshred_flags, DESHRED_ENTRY_FRAMED | (1 << 7));

    // Direct-to-ring encoder matches slice encoder byte-for-byte.
    let mut rig = Rig::new();
    let need = record_len(bytes.len()).unwrap();
    rig.scribble(need);
    let mut res = rig.producer.offer(&rig.tail, need).unwrap();
    // Rollback on empty wire leaves cursor intact.
    assert_eq!(
        encode_deshred_wire_tx_direct(&mut res, &v_deshred_wire(), &[]),
        Err(DirectError::Wire(WireError::Length))
    );
    assert_eq!(res.written(), 0);
    let written =
        encode_deshred_wire_tx_direct(&mut res, &v_deshred_wire(), SAMPLE_WIRE_TX).unwrap();
    assert_eq!(written, bytes.len());
    res.commit(KIND_DESHRED_WIRE_TX, 0).unwrap();

    let rec = match rig.consumer.poll().unwrap() {
        crate::ring::Poll::Record(rec) => rec,
        other => panic!("expected record, got {other:?}"),
    };
    assert_eq!(rec.header().kind, KIND_DESHRED_WIRE_TX);
    assert_eq!(rec.payload(), ring_payload(&bytes).as_slice());
}

#[test]
fn subscribe_deshred_all_requires_want_deshred() {
    let mut out = [0u8; 256];
    let bad = SubscribeHeader {
        sub_version: 1,
        flags: SUB_DESHRED_ALL,
        max_account_bytes: 1024,
        num_owner_programs: 0,
        num_accounts: 0,
    };
    assert_eq!(bad.check(), Err(WireError::Flags));
    assert_eq!(
        encode_subscribe(&mut out, &bad, &[], &[]),
        Err(WireError::Flags)
    );

    // Also rejected with SUB_FULL_WRITE_SET when SUB_WANT_DESHRED is absent.
    let bad_with_full = SubscribeHeader {
        flags: SUB_FULL_WRITE_SET | SUB_DESHRED_ALL,
        ..bad
    };
    assert_eq!(
        encode_subscribe(&mut out, &bad_with_full, &[], &[]),
        Err(WireError::Flags)
    );

    // Raw wire bytes with SUB_DESHRED_ALL and no SUB_WANT_DESHRED are rejected by SubscribeView::parse.
    let mut raw = g_subscribe();
    raw[8..12].copy_from_slice(&SUB_DESHRED_ALL.to_le_bytes());
    assert_eq!(SubscribeView::parse(&raw).err(), Some(WireError::Flags));

    // Valid when paired with SUB_WANT_DESHRED.
    let good = SubscribeHeader {
        flags: SUB_WANT_DESHRED | SUB_DESHRED_ALL,
        ..bad
    };
    assert_eq!(good.check(), Ok(()));
    let n = encode_subscribe(&mut out, &good, &[], &[]).unwrap();
    let parsed = SubscribeView::parse(&out[..n]).unwrap();
    assert!(parsed.header.want_deshred());
    assert!(parsed.header.deshred_all());
}

#[test]
fn gate_decision_layout_round_trip_and_framing() {
    assert_eq!(KIND_GATE_DECISION, 2);
    assert_eq!(GateDecision::SIZE, 88);
    assert_eq!(record_len(GateDecision::SIZE), Some(112));
    assert_eq!(GateDecisionKind::DoneNoArb.to_wire(), 0);
    assert_eq!(GateDecisionKind::PendingBuild.to_wire(), 1);
    assert_eq!(
        GateDecisionKind::from_wire(0),
        Some(GateDecisionKind::DoneNoArb)
    );
    assert_eq!(
        GateDecisionKind::from_wire(1),
        Some(GateDecisionKind::PendingBuild)
    );
    assert_eq!(GateDecisionKind::from_wire(2), None);

    for kind in [GateDecisionKind::DoneNoArb, GateDecisionKind::PendingBuild] {
        let mut sig = [0u8; 64];
        for (i, b) in sig.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(3).wrapping_add(1);
        }
        let dec = GateDecision::new(42, 999_001, sig, kind);
        let mut exact = [0xAAu8; GateDecision::SIZE];
        let written = dec.encode(&mut exact).unwrap();
        assert_eq!(written, 88);
        assert_eq!(&exact[0..8], &42u64.to_le_bytes());
        assert_eq!(&exact[8..16], &999_001u64.to_le_bytes());
        assert_eq!(&exact[16..80], &sig);
        assert_eq!(exact[80], kind.to_wire());
        assert_eq!(&exact[81..88], &[0u8; 7]);

        let parsed = GateDecision::parse(&exact, Framing::Exact).unwrap();
        assert_eq!(parsed, dec);
        assert_eq!(parsed.decision_kind(), Some(kind));

        // Exact framing rejects truncated or trailing bytes.
        assert_eq!(
            GateDecision::parse(&exact[..87], Framing::Exact),
            Err(WireError::Truncated)
        );
        let mut with_pad = vec![0u8; 96];
        with_pad[..88].copy_from_slice(&exact);
        assert_eq!(
            GateDecision::parse(&with_pad, Framing::Exact),
            Err(WireError::TrailingBytes)
        );

        // RingPayload framing requires 8 trailing zero bytes (88 -> 96 mod 16).
        let parsed_ring = GateDecision::parse(&with_pad, Framing::RingPayload).unwrap();
        assert_eq!(parsed_ring, dec);
        assert_eq!(
            GateDecision::parse(&exact, Framing::RingPayload),
            Err(WireError::Truncated)
        );

        // Non-zero internal padding and non-zero ring padding are rejected.
        let mut dirty_internal = exact;
        dirty_internal[87] = 1;
        assert_eq!(
            GateDecision::parse(&dirty_internal, Framing::Exact),
            Err(WireError::NonZeroPadding)
        );
        let mut dirty_ring = with_pad.clone();
        dirty_ring[95] = 1;
        assert_eq!(
            GateDecision::parse(&dirty_ring, Framing::RingPayload),
            Err(WireError::NonZeroPadding)
        );

        // InjectRingRecord dispatches both KIND_INJECT_REQUEST and KIND_GATE_DECISION.
        let rec =
            InjectRingRecord::parse(KIND_GATE_DECISION, &with_pad, Framing::RingPayload).unwrap();
        assert_eq!(rec.kind(), KIND_GATE_DECISION);
        assert_eq!(rec.generation(), 42);
        match rec {
            InjectRingRecord::GateDecision(d) => assert_eq!(d, dec),
            InjectRingRecord::InjectRequest(_) => panic!("expected GateDecision"),
        }
        assert_eq!(
            InjectRingRecord::parse(3, &with_pad, Framing::RingPayload).err(),
            Some(WireError::UnknownKind)
        );
    }

    // Unassigned decision wire values decode raw and return None from decision_kind().
    let mut raw = [0u8; GateDecision::SIZE];
    raw[80] = 9;
    let parsed = GateDecision::parse(&raw, Framing::Exact).unwrap();
    assert_eq!(parsed.decision, 9);
    assert_eq!(parsed.decision_kind(), None);
}
