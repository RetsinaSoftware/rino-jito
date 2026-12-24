//! The direct `TX_COMMIT` encoder against two references that share no
//! code with it: the bytes built by hand here from the layout of design
//! 5.1, and the slice encoder into dirty scratch. Whole byte sequences are
//! compared, as a consumer copies them out of a ring whose words were dirty.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use {
    super::{
        TxCommitDirectError::{Body as BodyRefused, Inconsistent, Ring, Write as WriteRefused},
        *,
    },
    crate::{
        access::{
            HeapLoad64, HeapStore64, HeapWordReader, HeapWordWriter, RefusingWords, heap_cell64,
            heap_words,
        },
        ring::{
            Consumer, ConsumerCells, Mode, PlainTail, Poll, Producer, ProducerCells, UniformLimit,
        },
        wire::{
            ACCT_CLOSED, ACCT_DATA_OMITTED, ACCT_DATA_TRUNCATED, ACCT_EXECUTABLE, ACCT_MISSING,
            ERR_IX_NONE, FeedPrefix, Framing, KIND_TX_COMMIT, TX_INDEX_UNKNOWN, TxCommitEncoder,
            TxCommitView, TxVersion, record_len,
        },
    },
    std::{collections::BTreeSet, ops::Range},
};

// ---- The records: a model the three encodings are made from ----

#[derive(Clone)]
struct Message {
    fixed: TxBody,
    /// Each key and whether it is writable.
    keys: Vec<([u8; 32], bool)>,
    lookups: Vec<[u8; 32]>,
    /// Program index, account indexes, data.
    instructions: Vec<(u16, Vec<u16>, Vec<u8>)>,
}

#[derive(Clone)]
struct Record {
    fixed: TxCommit,
    body: Option<Message>,
    writes: Vec<(AccountWrite, Vec<u8>)>,
    truncated: bool,
}

fn key(n: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = (n as u8).wrapping_mul(31).wrapping_add(i as u8) ^ 0x6B;
    }
    key[..4].copy_from_slice(&n.to_le_bytes());
    key
}

/// A fixed part with a fixed timestamp and sequence, every scalar set, and
/// garbage in the fields the encoders derive. Across the seeds: success, an
/// instruction error with a custom code, another error; a known and an
/// unknown index; every origin; stray `HAS_EXT` / `BODY_OMITTED` bits and
/// unassigned bits in the input.
fn commit(seed: u32) -> TxCommit {
    let (err_code, err_ix, err_custom) = match seed % 3 {
        0 => (0, ERR_IX_NONE, 0),
        1 => (9, 2, 0xDEAD_BEEF),
        _ => (4, ERR_IX_NONE, 0),
    };
    let mut tx_flags = (seed % 4) as u8;
    if seed.is_multiple_of(7) {
        tx_flags |= TX_HAS_EXT | TX_BODY_OMITTED;
    }
    if seed.is_multiple_of(11) {
        tx_flags |= 0xC0;
    }
    let mut signature = [0u8; 64];
    for (i, byte) in signature.iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(7) ^ seed as u8 ^ 0x93;
    }
    TxCommit {
        prefix: FeedPrefix {
            publish_ns: 0x0102_0304_0506_0708,
            slot: 0x1112_1314_1516_1718 ^ u64::from(seed),
            bank_id: 0x2122_2324_2526_2728,
            commit_seq: 0x3132_3334_3536_3738,
        },
        signature,
        fee: 5_000 + u64::from(seed),
        compute_units: 0x0000_0001_0002_0003 * u64::from(seed + 1),
        compute_unit_price: u64::from(seed) << 33,
        tx_index: if seed.is_multiple_of(5) {
            TX_INDEX_UNKNOWN
        } else {
            seed
        },
        err_code,
        err_ix,
        tx_flags,
        num_writes: 0xBAD0,
        body_len: 0xBAD0_BAD0,
        err_custom,
        ext_len: 0xBAD0_BAD0,
    }
}

/// A message of `keys` account keys. V0 loads some of them through lookup
/// tables; the others have static keys only. Every fourth seed makes all
/// keys writable, so the last bitmap byte is full up to its spare bits.
fn message(version: TxVersion, keys: u16, seed: u32) -> Message {
    let (loaded_writable, loaded_readonly) = match version {
        TxVersion::V0 => (keys / 3, keys / 4),
        _ => (0, 0),
    };
    let lookups = if loaded_writable + loaded_readonly == 0 {
        0
    } else {
        1 + (keys % 2) as u8
    };
    let shapes: &[(usize, usize)] = match seed % 4 {
        0 => &[(0, 0)],
        1 => &[(1, 1), (3, 5)],
        2 => &[(2, 4), (0, 13), (5, 8)],
        _ => &[],
    };
    let num_keys = u32::from(keys);
    let instructions: Vec<(u16, Vec<u16>, Vec<u8>)> = shapes
        .iter()
        .enumerate()
        .map(|(i, (accounts, data))| {
            (
                ((i as u32 * 5 + seed) % num_keys) as u16,
                (0..*accounts)
                    .map(|j| ((j as u32 * 3 + seed + i as u32) % num_keys) as u16)
                    .collect(),
                (0..*data).map(|j| (j as u8) ^ seed as u8 ^ 0xD0).collect(),
            )
        })
        .collect();
    Message {
        fixed: TxBody {
            recent_blockhash: key(seed ^ 0x400),
            version: version.to_wire(),
            num_signers: 1,
            num_lookup_tables: lookups,
            num_static_keys: keys - loaded_writable - loaded_readonly,
            num_loaded_writable: loaded_writable,
            num_loaded_readonly: loaded_readonly,
            num_instructions: instructions.len() as u16,
            ..TxBody::ZERO
        },
        keys: (0..num_keys)
            .map(|i| {
                (
                    key(i ^ (seed << 8)),
                    seed.is_multiple_of(4) || !(i * 7 + seed).is_multiple_of(3),
                )
            })
            .collect(),
        lookups: (0..u32::from(lookups)).map(|i| key(i ^ 0x800)).collect(),
        instructions,
    }
}

/// A stored account with `len` bytes to copy. The kinds: complete,
/// truncated, omitted, closed with truncated data, executable, closed and
/// empty. `copied_len` is garbage: the encoders set it.
fn stored(kind: u32, len: usize, n: u32) -> (AccountWrite, Vec<u8>) {
    let data: Vec<u8> = (0..len)
        .map(|i| (i as u8).wrapping_mul(13) ^ n as u8 ^ 0x5C)
        .collect();
    let fixed = |lamports: u64, data_len: usize, acct_flags: u32| AccountWrite {
        pubkey: key(n ^ 0x100),
        owner: key(n ^ 0x200),
        lamports,
        data_len: data_len as u32,
        copied_len: 0xBAD0_BAD0,
        acct_flags,
        ..AccountWrite::ZERO
    };
    let lamports = 1 + u64::from(n);
    match kind % 6 {
        0 => (fixed(lamports, len, 0), data),
        1 => (fixed(lamports, len + 5, ACCT_DATA_TRUNCATED), data),
        2 => (fixed(lamports, 77, ACCT_DATA_OMITTED), Vec::new()),
        3 => (fixed(0, 40, ACCT_CLOSED | ACCT_DATA_TRUNCATED), Vec::new()),
        4 => (fixed(lamports, len, ACCT_EXECUTABLE), data),
        _ => (fixed(0, 0, ACCT_CLOSED), Vec::new()),
    }
}

fn writes(seed: u32) -> Vec<(AccountWrite, Vec<u8>)> {
    const LENS: [usize; 8] = [0, 1, 7, 8, 9, 16, 33, 200];
    let count = [0u32, 1, 2, 3, 6][seed as usize % 5];
    (0..count)
        .map(|i| {
            let n = seed * 3 + i;
            stored(n, LENS[(n as usize * 3 + n as usize / 6) % 8], n)
        })
        .collect()
}

/// Legacy, V0 with resolved lookup table keys and V1, with key counts
/// around every bitmap byte boundary; records without a body; every copied
/// length from 0 to 17 complete and truncated.
fn records() -> Vec<Record> {
    let mut out = Vec::new();
    let mut seed = 0u32;
    for keys in [1u16, 7, 8, 9, 15, 16, 17, 63, 64, 65] {
        for version in [TxVersion::Legacy, TxVersion::V0, TxVersion::V1] {
            out.push(Record {
                fixed: commit(seed),
                body: Some(message(version, keys, seed)),
                writes: writes(seed),
                truncated: seed % 5 == 3,
            });
            seed += 1;
        }
    }
    for n in 0..8 {
        out.push(Record {
            fixed: commit(seed),
            body: None,
            writes: writes(n),
            truncated: n % 2 == 0,
        });
        seed += 1;
    }
    for len in 0..=17usize {
        out.push(Record {
            fixed: commit(seed),
            body: (len % 2 == 0).then(|| message(TxVersion::V0, 5, seed)),
            writes: vec![stored(0, len, seed), stored(1, len, seed + 1)],
            truncated: false,
        });
        seed += 1;
    }
    out
}

// ---- Reference 1: the bytes of design 5.1, built by hand ----

fn le(out: &mut Vec<u8>, value: u64, width: usize) {
    out.extend_from_slice(&value.to_le_bytes()[..width]);
}

fn pad8(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
}

fn message_bytes(message: &Message) -> Vec<u8> {
    let fixed = &message.fixed;
    let mut out = Vec::new();
    out.extend_from_slice(&fixed.recent_blockhash);
    out.extend_from_slice(&[fixed.version, fixed.num_signers, fixed.num_lookup_tables, 0]);
    le(&mut out, u64::from(fixed.num_static_keys), 2);
    le(&mut out, u64::from(fixed.num_loaded_writable), 2);
    le(&mut out, u64::from(fixed.num_loaded_readonly), 2);
    le(&mut out, u64::from(fixed.num_instructions), 2);
    out.extend_from_slice(&[0; 4]);
    assert_eq!(out.len(), 48);
    for (key, _) in &message.keys {
        out.extend_from_slice(key);
    }
    for lookup in &message.lookups {
        out.extend_from_slice(lookup);
    }
    let mut bitmap = vec![0u8; message.keys.len().div_ceil(8)];
    for (i, (_, writable)) in message.keys.iter().enumerate() {
        if *writable {
            bitmap[i / 8] |= 1 << (i % 8);
        }
    }
    out.extend_from_slice(&bitmap);
    pad8(&mut out);
    for (program, accounts, data) in &message.instructions {
        le(&mut out, u64::from(*program), 2);
        le(&mut out, accounts.len() as u64, 2);
        le(&mut out, data.len() as u64, 4);
        for index in accounts {
            le(&mut out, u64::from(*index), 2);
        }
        out.extend_from_slice(data);
        pad8(&mut out);
    }
    out
}

fn record_bytes(record: &Record) -> Vec<u8> {
    let fixed = &record.fixed;
    let body = record.body.as_ref().map(message_bytes);
    // Origin and unassigned bits as given; the three derived bits.
    let mut flags = fixed.tx_flags & !0x30;
    if record.truncated {
        flags |= 0x08;
    }
    if body.is_none() {
        flags |= 0x20;
    }
    let mut out = Vec::new();
    le(&mut out, fixed.prefix.publish_ns, 8);
    le(&mut out, fixed.prefix.slot, 8);
    le(&mut out, fixed.prefix.bank_id, 8);
    le(&mut out, fixed.prefix.commit_seq, 8);
    out.extend_from_slice(&fixed.signature);
    le(&mut out, fixed.fee, 8);
    le(&mut out, fixed.compute_units, 8);
    le(&mut out, fixed.compute_unit_price, 8);
    le(&mut out, u64::from(fixed.tx_index), 4);
    le(&mut out, u64::from(fixed.err_code), 4);
    out.push(fixed.err_ix);
    out.push(flags);
    le(&mut out, record.writes.len() as u64, 2);
    le(&mut out, body.as_ref().map_or(0, Vec::len) as u64, 4);
    le(&mut out, u64::from(fixed.err_custom), 4);
    le(&mut out, 0, 4);
    assert_eq!(out.len(), 144);
    if let Some(body) = &body {
        out.extend_from_slice(body);
    }
    for (account, data) in &record.writes {
        out.extend_from_slice(&account.pubkey);
        out.extend_from_slice(&account.owner);
        le(&mut out, account.lamports, 8);
        le(&mut out, u64::from(account.data_len), 4);
        le(&mut out, data.len() as u64, 4);
        le(&mut out, u64::from(account.acct_flags), 4);
        le(&mut out, 0, 4);
        out.extend_from_slice(data);
        pad8(&mut out);
    }
    out
}

// ---- Reference 2: the slice encoder, driven as the runtime drives it ----

/// A refused body is omitted; the accounts stop at the first refused one
/// and the record is then `WRITES_TRUNCATED`.
fn slice_bytes(record: &Record) -> Vec<u8> {
    let mut out = vec![0xA5u8; 1 << 14];
    let mut encoder = TxCommitEncoder::new(&mut out, &record.fixed).unwrap();
    if let Some(message) = &record.body {
        let _ = encoder.body(&message.fixed, |body| {
            for (key, writable) in &message.keys {
                body.key(key, *writable)?;
            }
            for lookup in &message.lookups {
                body.lookup_table_key(lookup)?;
            }
            for (program, accounts, data) in &message.instructions {
                body.instruction(*program, accounts.iter().copied(), data)?;
            }
            Ok(())
        });
    }
    let mut truncated = record.truncated;
    for (account, data) in &record.writes {
        if encoder.write(account, data).is_err() {
            truncated = true;
            break;
        }
    }
    if truncated {
        encoder.mark_writes_truncated();
    }
    let len = encoder.finish().unwrap();
    out.truncate(len);
    out
}

// ---- The direct encoder, driven as the runtime will drive it ----

fn message_len(message: &Message) -> usize {
    let keys = message.keys.len();
    let head = (48 + 32 * keys + 32 * message.lookups.len() + keys.div_ceil(8)).next_multiple_of(8);
    message
        .instructions
        .iter()
        .map(|(_, accounts, data)| (8 + 2 * accounts.len() + data.len()).next_multiple_of(8))
        .sum::<usize>()
        + head
}

/// What a plan announces for `record`: sizes computed from the parts, not
/// from any encoding.
fn layout(record: &Record) -> TxCommitLayout {
    let body = record
        .body
        .as_ref()
        .map(|message| (message.fixed, message_len(message)));
    let data: usize = record
        .writes
        .iter()
        .map(|(_, data)| 88 + data.len().next_multiple_of(8))
        .sum();
    TxCommitLayout {
        body,
        num_writes: record.writes.len() as u16,
        writes_truncated: record.truncated,
        total: 144 + body.map_or(0, |(_, len)| len) + data,
    }
}

/// The parts `layout` announces, from `record`, in either way.
fn supply<W: WordWrite, S: Store64, const G: bool>(
    encoder: &mut TxCommitDirect<'_, '_, W, S, G>,
    record: &Record,
    layout: &TxCommitLayout,
) -> Result<(), TxCommitDirectError> {
    if let (Some(message), true) = (&record.body, layout.body.is_some()) {
        for (key, _) in &message.keys {
            encoder.key(key)?;
        }
        for lookup in &message.lookups {
            encoder.lookup_table_key(lookup)?;
        }
        for (_, writable) in &message.keys {
            encoder.writable(*writable)?;
        }
        for (program, accounts, data) in &message.instructions {
            encoder.instruction(*program, accounts.iter().copied(), data)?;
        }
    }
    for (account, data) in record.writes.iter().take(usize::from(layout.num_writes)) {
        encoder.write(account, data)?;
    }
    Ok(())
}

/// One attempt: the parts `layout` announces, from `record`.
fn direct<W: WordWrite, S: Store64>(
    reservation: &mut Reservation<'_, W, S>,
    record: &Record,
    layout: &TxCommitLayout,
) -> Result<usize, TxCommitDirectError> {
    encode_tx_commit_direct(reservation, &record.fixed, layout, |encoder| {
        supply(encoder, record, layout)
    })
}

/// A prefix no record has: what `fixed` carries into the grouped encoder,
/// which must take the live one it is given instead.
const STALE: FeedPrefix = FeedPrefix {
    publish_ns: 0xEEEE_EEEE_EEEE_EEEE,
    slot: 0xEFEF_EFEF_EFEF_EFEF,
    bank_id: 0xFEFE_FEFE_FEFE_FEFE,
    commit_seq: 0xFFFF_FFFF_FFFF_FFFF,
};

/// One grouped attempt, as the runtime will make it: the live prefix
/// apart, `fixed` with a stale one.
fn grouped<W: WordWrite, S: Store64>(
    reservation: &mut Reservation<'_, W, S>,
    scratch: &mut [u8],
    grouping: TxCommitGrouping,
    record: &Record,
    layout: &TxCommitLayout,
) -> Result<usize, TxCommitDirectError> {
    let stale = TxCommit {
        prefix: STALE,
        ..record.fixed
    };
    encode_tx_commit_grouped(
        reservation,
        scratch,
        grouping,
        &record.fixed.prefix,
        &stale,
        layout,
        |encoder| supply(encoder, record, layout),
    )
}

/// One attempt of a way of encoding, on a reservation of the heap ring.
type Encode<'e> = dyn for<'x> FnMut(
        &mut HeapReservation<'x>,
        &Record,
        &TxCommitLayout,
    ) -> Result<usize, TxCommitDirectError>
    + 'e;

/// At most three attempts on the same reservation: as planned, then
/// without a refused body, then with the accounts before a refused one.
/// Returns the outcome and the refusals on the way. Every refusal leaves
/// the cursor where it was.
fn with_fallback(
    reservation: &mut HeapReservation<'_>,
    record: &Record,
    encode: &mut Encode<'_>,
) -> (Result<usize, TxCommitDirectError>, Vec<TxCommitDirectError>) {
    let mut layout = layout(record);
    let mut refusals = Vec::new();
    loop {
        let cursor = (reservation.written(), reservation.remaining());
        let result = encode(reservation, record, &layout);
        let Err(error) = result else {
            return (result, refusals);
        };
        assert_eq!((reservation.written(), reservation.remaining()), cursor);
        refusals.push(error);
        match (error, layout.body) {
            (BodyRefused(_), Some((_, len))) if refusals.len() < 3 => {
                layout.body = None;
                layout.total -= len;
            }
            (WriteRefused { written, len, .. }, _) if refusals.len() < 3 => {
                layout.num_writes = written;
                layout.writes_truncated = true;
                layout.total = len;
            }
            _ => return (result, refusals),
        }
    }
}

// ---- A ring whose consumer releases what it takes ----

type HeapReservation<'a> = Reservation<'a, HeapWordWriter, HeapStore64>;
type HeapConsumer = Consumer<HeapWordReader, HeapLoad64, UniformLimit>;

const CAPACITY: u64 = 1 << 15;
const MAX_RECORD: u32 = 1 << 13;

fn ring<W: WordWrite>(
    words: W,
    peek: HeapWordReader,
) -> (
    Producer<W, HeapStore64>,
    HeapConsumer,
    PlainTail<HeapLoad64>,
    HeapStore64,
) {
    let (head_store, head_load) = heap_cell64(0);
    let (next_seq_store, next_seq_load) = heap_cell64(0);
    let (dropped_store, _dropped_load) = heap_cell64(0);
    let (tail_store, tail_load) = heap_cell64(0);
    let producer = Producer::new(
        words,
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
            head: head_load,
            next_seq: next_seq_load,
        },
        UniformLimit(MAX_RECORD),
        Mode::Feed,
        CAPACITY,
    )
    .unwrap();
    (producer, consumer, PlainTail(tail_load), tail_store)
}

/// One record as the consumer copied it, record padding included.
#[derive(Debug, PartialEq, Eq)]
struct Published {
    len: u32,
    kind: u16,
    seq: u64,
    payload: Vec<u8>,
}

struct Rig {
    producer: Producer<HeapWordWriter, HeapStore64>,
    consumer: HeapConsumer,
    tail: PlainTail<HeapLoad64>,
    tail_store: HeapStore64,
}

impl Rig {
    fn new() -> Self {
        let (words, peek) = heap_words((CAPACITY / 8) as usize);
        let (producer, consumer, tail, tail_store) = ring(words, peek);
        Self {
            producer,
            consumer,
            tail,
            tail_store,
        }
    }

    fn counters(&self) -> (u64, u64, u64) {
        (
            self.producer.head(),
            self.producer.next_seq(),
            self.producer.dropped(),
        )
    }

    /// Publishes and drains filler records until exactly 16 bytes are left
    /// before the end of the buffer, so the next reservation of more than
    /// 16 bytes wraps behind a `PAD`. Each filler is a whole record of 32
    /// bytes to `MAX_RECORD`; a distance of 16 is never left over, and one
    /// that starts as 16 goes once more around.
    fn park(&mut self) {
        const SUFFIX: u64 = 16;
        for _ in 0..64 {
            let at = self.producer.head() % CAPACITY;
            let distance = (CAPACITY - SUFFIX + CAPACITY - at) % CAPACITY;
            if distance == 0 {
                return;
            }
            let mut len = distance.clamp(32, u64::from(MAX_RECORD));
            if distance > len && distance - len == 16 {
                len -= 16;
            }
            let filler = vec![0xF1u8; len as usize - 16];
            let published = self.publish(len as u32, |reservation| {
                reservation.append(&filler).unwrap();
            });
            assert_eq!(published.len, len as u32);
        }
        panic!("the ring was not parked: head {}", self.producer.head());
    }

    /// Fills a reservation of `need` bytes with a marker and abandons it:
    /// the words the next reservation gets are dirty to their end.
    fn scribble(&mut self, need: u32) {
        let mut reservation = self.producer.offer(&self.tail, need).unwrap();
        let marker = vec![0xCC; reservation.remaining()];
        reservation.append(&marker).unwrap();
    }

    /// Reserves `need` bytes over dirty words, lets `write` fill the
    /// reservation and commits it: exactly one record, with the next
    /// sequence, returned as the consumer copied it and released.
    fn publish(&mut self, need: u32, write: impl FnOnce(&mut HeapReservation<'_>)) -> Published {
        self.scribble(need);
        let (_, next_seq, dropped) = self.counters();
        let mut reservation = self.producer.offer(&self.tail, need).unwrap();
        write(&mut reservation);
        assert_eq!(reservation.commit(KIND_TX_COMMIT, 0), Ok(next_seq));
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
                seq: header.seq,
                payload: view.payload().to_vec(),
            }
        };
        assert!(matches!(self.consumer.poll().unwrap(), Poll::Empty));
        self.tail_store.store_relaxed(self.consumer.tail());
        published
    }
}

fn held(len: usize) -> Vec<u8> {
    (0..len).map(|i| 0xD1 + i as u8).collect()
}

/// The payload of a record that is `held`, then `body`, then zeros up to
/// the 16-byte record alignment.
fn payload_of(held: &[u8], body: &[u8]) -> Vec<u8> {
    let mut expected = held.to_vec();
    expected.extend_from_slice(body);
    let len = record_len(expected.len()).unwrap() as usize - 16;
    expected.resize(len, 0);
    expected
}

fn cursor(reservation: &HeapReservation<'_>) -> (usize, usize) {
    (reservation.written(), reservation.remaining())
}

// ---- Tests ----

/// The three encodings of every generated record are the same bytes, and
/// the direct one arrives as those bytes after each of the 16 lengths
/// already in the reservation (every position of the cursor's incomplete
/// word, word-aligned or not), over dirty ring words, wrapped behind a
/// `PAD` or not, followed by zero record padding.
#[test]
fn direct_tx_commit_is_byte_identical_to_the_slice_encoder() {
    let mut rig = Rig::new();
    let mut wrapped = 0usize;
    let (mut with_body, mut padded, mut spare) = (0usize, 0usize, 0usize);
    for (n, record) in records().iter().enumerate() {
        let golden = record_bytes(record);
        assert_eq!(slice_bytes(record), golden, "record {n}");
        let layout = layout(record);
        assert_eq!(layout.total, golden.len(), "record {n}");
        with_body += usize::from(record.body.is_some());
        if let Some(message) = &record.body {
            // The last bitmap byte has spare bits and a writable last key.
            let keys = message.keys.len();
            spare += usize::from(keys % 8 != 0 && message.keys[keys - 1].1);
        }

        for held_len in 0..16usize {
            let what = format!("record {n} held {held_len}");
            let held = held(held_len);
            let need = record_len(held_len + layout.total).unwrap();
            let published = rig.publish(need, |reservation| {
                wrapped += usize::from(reservation.wraps());
                reservation.append(&held).unwrap();
                assert_eq!(
                    direct(reservation, record, &layout),
                    Ok(layout.total),
                    "{what}"
                );
                assert_eq!(reservation.written(), held_len + layout.total, "{what}");
            });
            assert_eq!((published.len, published.kind), (need, KIND_TX_COMMIT));
            assert!(published.payload == payload_of(&held, &golden), "{what}");
            padded += usize::from(published.payload.len() != held_len + golden.len());

            if held_len == 0 {
                let view = TxCommitView::parse(&published.payload, Framing::RingPayload)
                    .unwrap_or_else(|error| panic!("{what}: {error:?}"));
                assert_eq!(view.body().is_some(), record.body.is_some(), "{what}");
                assert_eq!(view.writes().count(), record.writes.len(), "{what}");
                assert_eq!(view.fixed.ext_len, 0, "{what}");
                assert!(!view.fixed.has_ext(), "{what}");
                assert_eq!(view.fixed.writes_truncated(), record.truncated, "{what}");
            }
        }
    }
    assert!(with_body >= 30 && spare >= 5, "{with_body} {spare}");
    assert!(padded > 0 && wrapped > 0, "{padded} {wrapped}");
    let (head, _, dropped) = rig.counters();
    assert!(head > 2 * CAPACITY, "{head}");
    assert_eq!(dropped, 0);
}

// ---- The grouped way: where the bytes go on their way ----

/// The grouped endpoints: everything staged, and account data streaming
/// from each threshold, each paired with that threshold as this model has
/// it (`usize::MAX`: none). Around the data lengths of [`records`]: below,
/// at and above 1, 8, 9, 16 and the longest, and 0, where only empty data
/// would be at the threshold.
fn groupings() -> Vec<(usize, TxCommitGrouping)> {
    let mut out = vec![(usize::MAX, TxCommitGrouping::ALL_PRIVATE)];
    for from in [0usize, 1, 2, 7, 8, 9, 15, 16, 17, 32, 33, 34, 199, 200, 201] {
        out.push((from, TxCommitGrouping::streaming_data_from(from)));
    }
    out
}

/// The account data of `record` that goes straight to the reservation when
/// data of `from` bytes or more streams: where each such run is in the
/// record. Empty data is never a run of its own.
fn streamed(record: &Record, from: usize) -> Vec<Range<usize>> {
    let mut at = 144 + record.body.as_ref().map_or(0, message_len);
    let mut out = Vec::new();
    for (_, data) in &record.writes {
        at += 88;
        if !data.is_empty() && data.len() >= from {
            out.push(at..at + data.len());
        }
        at += data.len().next_multiple_of(8);
    }
    out
}

/// The scratch after a grouped record of `golden` bytes, with the `streamed`
/// runs not staged: each staged run is written from the start of the
/// scratch, a later one over an earlier; past the longest, the scratch is
/// as it was.
fn scratch_after(scratch: &mut [u8], golden: &[u8], streamed: &[Range<usize>]) {
    let mut from = 0;
    for range in streamed
        .iter()
        .cloned()
        .chain(std::iter::once(golden.len()..golden.len()))
    {
        let run = &golden[from..range.start];
        scratch[..run.len()].copy_from_slice(run);
        from = range.end;
    }
}

/// Every generated record, encoded grouped at every endpoint and threshold
/// after each of the 16 lengths already in the reservation, over dirty ring
/// words, wrapped or not: the record of the oracle, whole, with the live
/// prefix and not the stale one in `fixed`. The one scratch is reused dirty
/// from record to record, and after each it is exactly what the model says:
/// so the data the model streams was not staged, the data it stages was,
/// and nothing else was written into it.
#[test]
fn grouped_tx_commit_is_the_record_at_every_threshold() {
    const SCRATCH: usize = 1 << 13;
    let records = records();
    let mut rig = Rig::new();
    let mut scratch = vec![0xEEu8; SCRATCH];
    let mut model = scratch.clone();
    let (mut mixed, mut empty_at_zero, mut multiple, mut wrapped) =
        (0usize, 0usize, 0usize, 0usize);

    // The thresholds have data on both sides of them and at them.
    let lens: BTreeSet<usize> = records
        .iter()
        .flat_map(|record| record.writes.iter().map(|(_, data)| data.len()))
        .collect();
    for from in [1usize, 2, 8, 9, 16, 17] {
        assert!(
            lens.contains(&(from - 1)) && lens.contains(&from),
            "{from} {lens:?}"
        );
    }
    for from in [0usize, 1, 7, 8, 15, 16] {
        assert!(lens.contains(&(from + 1)), "{from} {lens:?}");
    }

    for (n, record) in records.iter().enumerate() {
        let golden = record_bytes(record);
        let layout = layout(record);
        assert_eq!(layout.total, golden.len(), "record {n}");
        assert!(golden.len() <= SCRATCH, "record {n}");
        for (from, grouping) in groupings() {
            let streamed = streamed(record, from);
            let staged_data = record
                .writes
                .iter()
                .filter(|(_, data)| !data.is_empty() && data.len() < from)
                .count();
            mixed += usize::from(!streamed.is_empty() && staged_data != 0);
            multiple += usize::from(streamed.len() > 1);
            if from == 0 {
                empty_at_zero += record
                    .writes
                    .iter()
                    .filter(|(_, data)| data.is_empty())
                    .count();
            }
            for held_len in 0..16usize {
                let what = format!("record {n} from {from} held {held_len}");
                let held = held(held_len);
                let need = record_len(held_len + layout.total).unwrap();
                let published = rig.publish(need, |reservation| {
                    wrapped += usize::from(reservation.wraps());
                    reservation.append(&held).unwrap();
                    assert_eq!(
                        grouped(reservation, &mut scratch, grouping, record, &layout),
                        Ok(layout.total),
                        "{what}"
                    );
                    assert_eq!(reservation.written(), held_len + layout.total, "{what}");
                });
                assert_eq!((published.len, published.kind), (need, KIND_TX_COMMIT));
                assert!(published.payload == payload_of(&held, &golden), "{what}");
                scratch_after(&mut model, &golden, &streamed);
                assert!(scratch == model, "{what}: the scratch");
            }
        }
    }
    assert!(mixed > 0 && multiple > 0, "{mixed} {multiple}");
    assert!(
        empty_at_zero > 0 && wrapped > 0,
        "{empty_at_zero} {wrapped}"
    );
    let (head, _, dropped) = rig.counters();
    assert!(head > 2 * CAPACITY, "{head}");
    assert_eq!(dropped, 0);
}

/// A scratch too short for a part, for a run or for the record changes
/// neither the bytes nor the outcome: the run is appended first, or the part
/// goes straight to the reservation. Lengths around the parts' sizes (8,
/// 48, 88, 144), every record, nothing streaming and data streaming. The
/// scratch is a dirty prefix of a buffer whose rest is never written.
#[test]
fn a_short_scratch_changes_neither_bytes_nor_outcome() {
    const SENTINEL: u8 = 0x5A;
    let records = records();
    let mut rig = Rig::new();
    let mut buffer = vec![SENTINEL; 1 << 10];
    let endpoints = [
        TxCommitGrouping::ALL_PRIVATE,
        TxCommitGrouping::streaming_data_from(9),
        TxCommitGrouping::streaming_data_from(1),
    ];
    for len in [
        0usize, 1, 7, 8, 31, 32, 47, 48, 87, 88, 89, 143, 144, 145, 400,
    ] {
        buffer[..len].fill(0xEE);
        for grouping in endpoints {
            for (n, record) in records.iter().enumerate() {
                let golden = record_bytes(record);
                let layout = layout(record);
                for held_len in [0usize, 5] {
                    let what = format!("record {n} {grouping:?} scratch {len} held {held_len}");
                    let held = held(held_len);
                    let need = record_len(held_len + layout.total).unwrap();
                    let published = rig.publish(need, |reservation| {
                        reservation.append(&held).unwrap();
                        assert_eq!(
                            grouped(reservation, &mut buffer[..len], grouping, record, &layout),
                            Ok(layout.total),
                            "{what}"
                        );
                    });
                    assert!(published.payload == payload_of(&held, &golden), "{what}");
                    assert!(buffer[len..].iter().all(|byte| *byte == SENTINEL), "{what}");
                    if grouping == TxCommitGrouping::ALL_PRIVATE && golden.len() <= len {
                        assert!(buffer[..golden.len()] == golden[..], "{what}");
                    }
                }
            }
        }
    }
}

const K0: [u8; 32] = [0xA1; 32];
const K1: [u8; 32] = [0xB2; 32];
const LUT: [u8; 32] = [0xC3; 32];

/// Two keys, one lookup table key, one instruction, one account with three
/// bytes: 144 + 168 + 96 = 408 bytes.
fn small() -> Record {
    Record {
        fixed: TxCommit {
            tx_flags: 2 | TX_HAS_EXT,
            ..commit(1)
        },
        body: Some(Message {
            fixed: TxBody {
                recent_blockhash: [0x11; 32],
                version: 1,
                num_signers: 1,
                num_lookup_tables: 1,
                num_static_keys: 1,
                num_loaded_writable: 1,
                num_instructions: 1,
                ..TxBody::ZERO
            },
            keys: vec![(K0, true), (K1, false)],
            lookups: vec![LUT],
            instructions: vec![(1, vec![0, 1], vec![0xDD])],
        }),
        writes: vec![(
            AccountWrite {
                pubkey: [0x51; 32],
                owner: [0x52; 32],
                lamports: 7,
                data_len: 3,
                copied_len: 0xBAD0_BAD0,
                acct_flags: 0,
                ..AccountWrite::ZERO
            },
            vec![1, 2, 3],
        )],
        truncated: false,
    }
}

/// The direct record at its wire offsets, each named here and none taken
/// from an encoder: the derived fields of the fixed part, the bitmap after
/// the keys, the instruction header before its indexes, the account's
/// copied length, and every pad.
#[test]
fn direct_tx_commit_layout_at_its_offsets() {
    let record = small();
    let layout = layout(&record);
    assert_eq!(layout.total, 408);
    let mut rig = Rig::new();
    let published = rig.publish(record_len(408).unwrap(), |reservation| {
        assert_eq!(direct(reservation, &record, &layout), Ok(408));
    });
    let p = &published.payload;
    // 408 is 8 mod 16: eight bytes of record padding.
    assert_eq!((published.len, p.len()), (432, 416));
    assert_eq!(p[..8], 0x0102_0304_0506_0708u64.to_le_bytes());
    // Origin 2 kept, the stray `HAS_EXT` cleared, a body present.
    assert_eq!(p[129], 2);
    assert_eq!(p[130..132], 1u16.to_le_bytes());
    assert_eq!(p[132..136], 168u32.to_le_bytes());
    assert_eq!(p[136..140], 0xDEAD_BEEFu32.to_le_bytes());
    assert_eq!(p[140..144], [0u8; 4]);
    // The body: fixed part, two keys, the lookup table key.
    assert_eq!(p[144..176], [0x11u8; 32]);
    assert_eq!(
        p[176..192],
        [1u8, 1, 1, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0]
    );
    assert_eq!(p[192..224], K0);
    assert_eq!(p[224..256], K1);
    assert_eq!(p[256..288], LUT);
    // Key 0 writable, key 1 not; the bitmap padded to 8.
    assert_eq!(p[288..296], [0b01u8, 0, 0, 0, 0, 0, 0, 0]);
    // Program 1, two accounts, one data byte; then the indexes, the data
    // and three bytes of padding.
    assert_eq!(p[296..304], [1u8, 0, 2, 0, 1, 0, 0, 0]);
    assert_eq!(p[304..312], [0u8, 0, 1, 0, 0xDD, 0, 0, 0]);
    // The account: data_len 3, copied_len 3, no flags, reserved zero.
    assert_eq!(p[312..344], [0x51u8; 32]);
    assert_eq!(p[344..376], [0x52u8; 32]);
    assert_eq!(p[376..384], 7u64.to_le_bytes());
    assert_eq!(
        p[384..400],
        [3u8, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        p[400..416],
        [1u8, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );

    // Without a body and truncated: the two bits, independently.
    for (body, truncated, flags) in [
        (false, false, 2u8 | 0x20),
        (false, true, 2 | 0x20 | 0x08),
        (true, true, 2 | 0x08),
    ] {
        let mut record = small();
        record.truncated = truncated;
        if !body {
            record.body = None;
        }
        let layout = self::layout(&record);
        let published = rig.publish(record_len(layout.total).unwrap(), |reservation| {
            assert_eq!(direct(reservation, &record, &layout), Ok(layout.total));
        });
        assert_eq!(published.payload[129], flags);
        let body_len = if body { 168u32 } else { 0 };
        assert_eq!(published.payload[132..136], body_len.to_le_bytes());
        assert_eq!(published.payload, payload_of(&[], &record_bytes(&record)));
    }
}

/// Nine keys in three groups, two lookup table keys, three instructions
/// and three accounts.
fn base() -> Record {
    Record {
        fixed: commit(1),
        body: Some(message(TxVersion::V0, 9, 2)),
        writes: vec![stored(0, 9, 1), stored(1, 16, 2), stored(4, 3, 3)],
        truncated: false,
    }
}

/// A record the encoders refuse a part of, the refusals the direct encoder
/// reports on the way, and the record that is published instead.
struct Fallback {
    name: &'static str,
    record: Record,
    refusals: Vec<TxCommitDirectError>,
    effective: Record,
}

fn fallbacks() -> Vec<Fallback> {
    let without_body = |record: &Record| Record {
        body: None,
        ..record.clone()
    };
    let first = |record: &Record, writes: usize| Record {
        writes: record.writes[..writes].to_vec(),
        truncated: true,
        ..record.clone()
    };
    let refused_write = |effective: &Record, error| WriteRefused {
        written: effective.writes.len() as u16,
        len: layout(effective).total,
        error,
    };
    let body = |name, error, edit: fn(&mut Message)| {
        let mut record = base();
        edit(record.body.as_mut().unwrap());
        let effective = without_body(&record);
        Fallback {
            name,
            record,
            refusals: vec![BodyRefused(error)],
            effective,
        }
    };
    let write = |name, error, at: usize, bad: (AccountWrite, Vec<u8>)| {
        let mut record = base();
        record.writes.insert(at, bad);
        let effective = first(&record, at);
        Fallback {
            name,
            refusals: vec![refused_write(&effective, error)],
            record,
            effective,
        }
    };
    // A complete copy flagged truncated; a query-reply flag; more copied
    // than the account has.
    let contradictory = (stored(0, 4, 9).0, vec![9; 4]);
    let mut flagged = contradictory.clone();
    flagged.0.acct_flags = ACCT_DATA_TRUNCATED;
    let mut missing = stored(5, 0, 9);
    missing.0.acct_flags = ACCT_MISSING;
    let mut too_long = contradictory.clone();
    too_long.0.data_len = 2;

    let mut cases = vec![
        // Refused before any byte of the record is written.
        body("more signers than static keys", WireError::Count, |m| {
            m.fixed.num_signers = 5
        }),
        // Refused deep in the body: the fixed parts, every key, the bitmap
        // and two instructions are already in the ring.
        body("account index outside the keys", WireError::Index, |m| {
            m.instructions[2].1[3] = 9
        }),
        body("program index outside the keys", WireError::Index, |m| {
            m.instructions[0].0 = 9
        }),
        // Refused where the body ends.
        body("an instruction short", WireError::Count, |m| {
            m.instructions.pop();
        }),
        body("an instruction too many", WireError::Count, |m| {
            m.fixed.num_instructions = 2
        }),
        write("first account refused", WireError::Flags, 0, missing),
        write(
            "third account refused",
            WireError::Flags,
            2,
            flagged.clone(),
        ),
        write("last account refused", WireError::Length, 3, too_long),
    ];

    // Both: three attempts.
    let mut record = base();
    record.body.as_mut().unwrap().instructions[1].0 = 9;
    record.writes.insert(1, flagged);
    let effective = first(&without_body(&record), 1);
    cases.push(Fallback {
        name: "body and second account refused",
        refusals: vec![
            BodyRefused(WireError::Index),
            refused_write(&effective, WireError::Flags),
        ],
        record,
        effective,
    });
    cases
}

/// A refused body or account: the direct encoder says which, with the
/// cursor back where it was, and encoding again on the same reservation
/// with the layout the refusal describes publishes the record the slice
/// encoder finishes from its valid prefix, and the record of a ring that
/// never saw a refusal: header, sequence, bytes and padding. The words are
/// dirty and the bytes already held end inside a word, so a word the
/// refused attempt stored and the retry did not store again would show.
#[test]
fn refused_values_roll_back_and_the_retry_is_the_slice_record() {
    values_roll_back(&mut direct::<HeapWordWriter, HeapStore64>);
}

/// The same for the grouped way at each endpoint, with one scratch reused
/// dirty: also where account data has already gone to the reservation in
/// runs before the refusal (the third account), the reservation holds
/// nothing of the refused attempt and the retry is the record. A scratch
/// shorter than the fixed part as well.
#[test]
fn grouped_refused_values_roll_back_and_the_retry_is_the_slice_record() {
    let mut scratch = vec![0xEEu8; 1 << 13];
    for grouping in [
        TxCommitGrouping::ALL_PRIVATE,
        TxCommitGrouping::streaming_data_from(0),
        TxCommitGrouping::streaming_data_from(1),
        TxCommitGrouping::streaming_data_from(9),
        TxCommitGrouping::streaming_data_from(10),
    ] {
        values_roll_back(&mut |reservation, record, layout| {
            grouped(reservation, &mut scratch, grouping, record, layout)
        });
    }
    let mut short = [0xEEu8; 100];
    values_roll_back(&mut |reservation, record, layout| {
        grouped(
            reservation,
            &mut short,
            TxCommitGrouping::streaming_data_from(9),
            record,
            layout,
        )
    });
}

/// The refusals of [`fallbacks`] in a ring encoded by `encode`, against a
/// ring that only ever sees the direct encoder's record of what is left.
fn values_roll_back(encode: &mut Encode<'_>) {
    let mut failed = Rig::new();
    let mut clean = Rig::new();
    // Six rounds, so the records lap the ring. In each, the retry after
    // three held bytes is made with both rings parked 16 bytes before the
    // end of the buffer: that reservation wraps behind a `PAD`.
    let cases = fallbacks();
    let mut wrapped = 0usize;
    for case in (0..6).flat_map(|_| &cases) {
        let golden = record_bytes(&case.effective);
        assert_eq!(slice_bytes(&case.record), golden, "{}", case.name);
        let effective = layout(&case.effective);
        assert_eq!(effective.total, golden.len(), "{}", case.name);

        for held_len in [0usize, 3, 8, 13] {
            let what = format!("{} held {held_len}", case.name);
            let held = held(held_len);
            // Reserved for the record as first planned.
            let need = record_len(held_len + layout(&case.record).total).unwrap();

            // Refused and dropped: nothing is published or counted.
            let before = failed.counters();
            {
                let mut reservation = failed.producer.offer(&failed.tail, need).unwrap();
                reservation.append(&held).unwrap();
                let entry = cursor(&reservation);
                assert_eq!(
                    encode(&mut reservation, &case.record, &layout(&case.record)),
                    Err(case.refusals[0]),
                    "{what}"
                );
                assert_eq!(cursor(&reservation), entry, "{what}");
            }
            assert_eq!(failed.counters(), before, "{what}");
            assert!(matches!(failed.consumer.poll().unwrap(), Poll::Empty));

            // Refused and committed: only what the reservation held.
            if held_len != 0 {
                let committed = failed.publish(need, |reservation| {
                    reservation.append(&held).unwrap();
                    assert!(encode(reservation, &case.record, &layout(&case.record)).is_err());
                });
                let reference = clean.publish(need, |reservation| {
                    reservation.append(&held).unwrap();
                });
                assert_eq!(committed, reference, "{what}");
                assert_eq!(committed.payload, payload_of(&held, &[]), "{what}");
            }

            // Refused, then retried as the refusals say. After three held
            // bytes, behind a `PAD`: both rings are first brought to the
            // same place, 16 bytes before the end of the buffer.
            let parked = held_len == 3;
            if parked {
                failed.park();
                clean.park();
                assert_eq!(failed.counters(), clean.counters(), "{what}");
                assert_eq!(failed.counters().0 % CAPACITY, CAPACITY - 16, "{what}");
            }
            let before = failed.counters();
            let retried = failed.publish(need, |reservation| {
                assert!(reservation.wraps() || !parked, "{what}");
                reservation.append(&held).unwrap();
                let (result, refusals) = with_fallback(reservation, &case.record, &mut *encode);
                assert_eq!(result, Ok(golden.len()), "{what}");
                assert_eq!(refusals, case.refusals, "{what}");
                assert!(!refusals.is_empty(), "{what}");
                wrapped += usize::from(parked && reservation.wraps());
                assert_eq!(reservation.written(), held_len + golden.len(), "{what}");
            });
            if parked {
                // The 16-byte `PAD` and the record, which starts the
                // buffer again; one sequence, and the consumer took both.
                let len = u64::from(retried.len);
                let (head, next_seq, dropped) = failed.counters();
                assert_eq!(head, before.0 + 16 + len, "{what}");
                assert_eq!(head % CAPACITY, len, "{what}");
                assert_eq!((next_seq, dropped), (before.1 + 1, before.2), "{what}");
                assert_eq!(failed.consumer.tail(), head, "{what}");
            }
            let reference = clean.publish(need, |reservation| {
                assert!(reservation.wraps() || !parked, "{what}");
                reservation.append(&held).unwrap();
                assert_eq!(
                    direct(reservation, &case.effective, &effective),
                    Ok(golden.len()),
                    "{what}"
                );
            });
            assert_eq!(retried, reference, "{what}");
            assert!(retried.payload == payload_of(&held, &golden), "{what}");
            assert_eq!(failed.counters(), clean.counters(), "{what}");
            assert_eq!(failed.consumer.tail(), clean.consumer.tail(), "{what}");
        }
    }
    let (head, _, dropped) = failed.counters();
    assert!(head > 2 * CAPACITY, "{head}");
    assert_eq!(
        wrapped,
        6 * cases.len(),
        "retried reservations that wrapped"
    );
    assert_eq!(dropped, 0);
}

/// The ring refusing a word store at every point of the record, from its
/// first word (which merges the three bytes already held with the start of
/// the fixed part) to its last: the ring's error, the cursor and its
/// incomplete word back where they were, and then either exactly the three
/// bytes are published or those and the whole record, encoded again.
#[test]
fn a_refused_store_rolls_the_whole_record_back() {
    let refused_stores = stores_roll_back(&mut direct::<RefusingWords, HeapStore64>);
    // The record is 928 bytes: more than a hundred word stores.
    assert!(refused_stores > 100, "{refused_stores}");
}

/// The same for the grouped way, where the refused store is in an append
/// of a staged run: the last one, after every check (the only one when
/// nothing streams), one before streamed data, or one forced by a scratch
/// too short for the run or the part; or in streamed data itself. One
/// scratch per endpoint, reused dirty across the attempts.
#[test]
fn grouped_a_refused_store_rolls_the_whole_record_back() {
    for (len, grouping) in [
        (1usize << 13, TxCommitGrouping::ALL_PRIVATE),
        (1 << 13, TxCommitGrouping::streaming_data_from(1)),
        (1 << 13, TxCommitGrouping::streaming_data_from(9)),
        (1 << 13, TxCommitGrouping::streaming_data_from(10)),
        (100, TxCommitGrouping::ALL_PRIVATE),
        (50, TxCommitGrouping::streaming_data_from(9)),
        (0, TxCommitGrouping::ALL_PRIVATE),
    ] {
        let mut scratch = vec![0xEEu8; len];
        let refused_stores = stores_roll_back(&mut |reservation, record, layout| {
            grouped(reservation, &mut scratch, grouping, record, layout)
        });
        assert!(refused_stores > 100, "{grouping:?} {len}: {refused_stores}");
    }
}

type RefusingReservation<'a> = Reservation<'a, RefusingWords, HeapStore64>;

/// One attempt of a way of encoding, on a reservation of a refusing ring.
type EncodeRefusing<'e> = dyn for<'x> FnMut(
        &mut RefusingReservation<'x>,
        &Record,
        &TxCommitLayout,
    ) -> Result<usize, TxCommitDirectError>
    + 'e;

/// The ring refusing each store of [`base`] encoded by `encode`, in turn;
/// returns how many stores the record takes.
fn stores_roll_back(encode: &mut EncodeRefusing<'_>) -> u64 {
    let record = base();
    let layout = layout(&record);
    let golden = record_bytes(&record);
    let held = held(3);
    let need = record_len(held.len() + layout.total).unwrap();
    let mut refused_stores = 0u64;
    loop {
        let (raw, peek) = heap_words((CAPACITY / 8) as usize);
        let words = RefusingWords::new(raw);
        let (mut producer, mut consumer, tail, _tail_store) = ring(words.clone(), peek);
        let mut reservation = producer.offer(&tail, need).unwrap();
        reservation.append(&held).unwrap();
        words.refuse_after(refused_stores);
        let encoded = encode(&mut reservation, &record, &layout);
        if encoded.is_ok() {
            // Every store of the record was let through.
            assert_eq!(encoded, Ok(layout.total));
            assert!(words.disarm());
            break;
        }
        let what = format!("store {refused_stores}");
        assert_eq!(encoded, Err(Ring(ProducerError::Backing)), "{what}");
        assert!(!words.disarm(), "{what}");
        assert_eq!(reservation.written(), held.len(), "{what}");

        let retry = refused_stores.is_multiple_of(2);
        let mut body: &[u8] = &[];
        if retry {
            assert_eq!(
                encode(&mut reservation, &record, &layout),
                Ok(layout.total),
                "{what}"
            );
            body = &golden;
        }
        let expected = payload_of(&held, body);
        assert_eq!(reservation.commit(KIND_TX_COMMIT, 0), Ok(0), "{what}");
        assert_eq!(
            (producer.head(), producer.next_seq(), producer.dropped()),
            (expected.len() as u64 + 16, 1, 0),
            "{what}"
        );
        let Poll::Record(view) = consumer.poll().unwrap() else {
            panic!("{what}: no record");
        };
        assert!(view.payload() == &expected[..], "{what}");
        refused_stores += 1;
    }
    refused_stores
}

/// A record with eight bytes of ring slack: its length is 8 mod 16.
fn slack() -> Record {
    let mut record = base();
    record.writes.push(stored(0, 9, 4));
    assert_eq!(layout(&record).total % 16, 8);
    record
}

/// An announcement that is not what is then supplied. The slice encoder
/// has no such case: it writes what it is given and derives the lengths
/// and counts, so for the same parts it produces a record. The direct
/// encoder has already written a fixed part that says something else, so
/// it refuses the record whole, never by the reservation's length: also
/// where the difference fits the bytes the ring rounded the reservation up
/// by. Nothing is salvaged; the cursor is back, and the right announcement
/// on the same reservation publishes the record.
#[test]
fn announcements_are_held_exactly() {
    announcements_held(&mut direct::<HeapWordWriter, HeapStore64>);
}

/// The same for the grouped way: refused by the same checks with the same
/// errors, also where staged runs or streamed data have already reached the
/// reservation, and where the record's end is checked before its last run
/// is appended.
#[test]
fn grouped_announcements_are_held_exactly() {
    for (len, grouping) in [
        (1usize << 13, TxCommitGrouping::ALL_PRIVATE),
        (1 << 13, TxCommitGrouping::streaming_data_from(1)),
        (1 << 13, TxCommitGrouping::streaming_data_from(9)),
        (100, TxCommitGrouping::streaming_data_from(16)),
    ] {
        let mut scratch = vec![0xEEu8; len];
        announcements_held(&mut |reservation, record, layout| {
            grouped(reservation, &mut scratch, grouping, record, layout)
        });
    }
}

/// The announcements against [`slack`] encoded by `encode`, against a ring
/// that only ever sees the direct encoder's record.
fn announcements_held(encode: &mut Encode<'_>) {
    let record = slack();
    let good = layout(&record);
    let golden = record_bytes(&record);
    assert_eq!(slice_bytes(&record), golden);
    let (body, body_len) = good.body.unwrap();
    let with = |edit: fn(&mut TxCommitLayout)| {
        let mut layout = good;
        edit(&mut layout);
        layout
    };
    let length = Inconsistent(WireError::Length);
    let count = Inconsistent(WireError::Count);
    let cases: Vec<(&str, TxCommitLayout, TxCommitDirectError)> = vec![
        // Checked before anything is written.
        ("total not 8-aligned", with(|l| l.total += 4), length),
        (
            "total below the fixed part",
            with(|l| l.total = 136),
            length,
        ),
        (
            "total below the parts of known size",
            with(|l| l.total = 144 + 480 + 4 * 88 - 8),
            length,
        ),
        (
            "body not 8-aligned",
            TxCommitLayout {
                body: Some((body, body_len + 4)),
                total: good.total + 8,
                ..good
            },
            length,
        ),
        (
            "body below its fixed part",
            TxCommitLayout {
                body: Some((body, 40)),
                ..good
            },
            length,
        ),
        // Found where the body ends: eight bytes short of the announced
        // end, and eight bytes past it in the last instruction.
        (
            "body announced longer",
            TxCommitLayout {
                body: Some((body, body_len + 8)),
                total: good.total + 8,
                ..good
            },
            length,
        ),
        (
            "body announced shorter",
            TxCommitLayout {
                body: Some((body, body_len - 8)),
                total: good.total - 8,
                ..good
            },
            length,
        ),
        // Found where the record ends.
        ("total announced longer", with(|l| l.total += 8), length),
        ("total announced shorter", with(|l| l.total -= 8), length),
        (
            "an account more announced",
            with(|l| {
                l.num_writes += 1;
                l.total += 88;
            }),
            count,
        ),
        // The accounts supplied end before the announced total.
        (
            "an account less announced",
            with(|l| l.num_writes -= 1),
            length,
        ),
    ];
    assert_eq!(body_len, 480);

    let mut failed = Rig::new();
    let mut clean = Rig::new();
    for (name, layout, error) in &cases {
        for (held_len, room) in [(0usize, 0usize), (0, 256), (5, 256)] {
            let what = format!("{name} held {held_len} room {room}");
            let held = held(held_len);
            let need = record_len(held_len + good.total + room).unwrap();
            let retried = failed.publish(need, |reservation| {
                reservation.append(&held).unwrap();
                let entry = cursor(reservation);
                // Without room to spare, eight bytes of slack: a longer
                // total is the ring's refusal unless it fits them.
                let expected = if layout.total > entry.1 {
                    Ring(ProducerError::BadLength)
                } else {
                    *error
                };
                assert_eq!(
                    encode(reservation, &record, layout),
                    Err(expected),
                    "{what}"
                );
                assert_eq!(cursor(reservation), entry, "{what}");
                assert_eq!(
                    encode(reservation, &record, &good),
                    Ok(good.total),
                    "{what}"
                );
            });
            let reference = clean.publish(need, |reservation| {
                reservation.append(&held).unwrap();
                assert_eq!(
                    direct(reservation, &record, &good),
                    Ok(good.total),
                    "{what}"
                );
            });
            assert_eq!(retried, reference, "{what}");
            assert!(retried.payload == payload_of(&held, &golden), "{what}");
        }
    }

    // In the slack itself: the reservation takes `total + 8` bytes, and a
    // record announced or produced eight bytes longer is refused all the
    // same, by the encoder and not by the ring.
    let need = record_len(good.total).unwrap();
    {
        let mut reservation = failed.producer.offer(&failed.tail, need).unwrap();
        assert_eq!(reservation.remaining(), good.total + 8);
        for name in [
            "total announced longer",
            "body announced longer",
            "total announced shorter",
        ] {
            let (_, layout, error) = cases.iter().find(|case| case.0 == name).unwrap();
            assert_eq!(
                encode(&mut reservation, &record, layout),
                Err(*error),
                "{name}"
            );
            assert_eq!(reservation.written(), 0, "{name}");
        }
    }

    // A reservation shorter than the record: the ring's refusal, before
    // anything is written.
    for short in [16u32, 32] {
        let mut reservation = failed.producer.offer(&failed.tail, need - short).unwrap();
        let entry = cursor(&reservation);
        assert_eq!(
            encode(&mut reservation, &record, &good),
            Err(Ring(ProducerError::BadLength))
        );
        assert_eq!(cursor(&reservation), entry);
    }
    assert_eq!(failed.counters(), clean.counters());
}

type Encoder<'r, 'a, const G: bool> = TxCommitDirect<'r, 'a, HeapWordWriter, HeapStore64, G>;

/// An entry point, called with what the caller supplies: the direct one,
/// or the grouped one with its scratch (reused dirty) and endpoint. The
/// grouped one is given the live prefix apart and a stale one in `fixed`.
trait Way<const G: bool> {
    fn encode<F>(
        &mut self,
        reservation: &mut HeapReservation<'_>,
        fixed: &TxCommit,
        layout: &TxCommitLayout,
        fill: F,
    ) -> Result<usize, TxCommitDirectError>
    where
        F: FnOnce(&mut Encoder<'_, '_, G>) -> Result<(), TxCommitDirectError>;
}

struct DirectWay;

impl Way<false> for DirectWay {
    fn encode<F>(
        &mut self,
        reservation: &mut HeapReservation<'_>,
        fixed: &TxCommit,
        layout: &TxCommitLayout,
        fill: F,
    ) -> Result<usize, TxCommitDirectError>
    where
        F: FnOnce(&mut Encoder<'_, '_, false>) -> Result<(), TxCommitDirectError>,
    {
        encode_tx_commit_direct(reservation, fixed, layout, fill)
    }
}

struct GroupedWay {
    scratch: Vec<u8>,
    grouping: TxCommitGrouping,
}

impl Way<true> for GroupedWay {
    fn encode<F>(
        &mut self,
        reservation: &mut HeapReservation<'_>,
        fixed: &TxCommit,
        layout: &TxCommitLayout,
        fill: F,
    ) -> Result<usize, TxCommitDirectError>
    where
        F: FnOnce(&mut Encoder<'_, '_, true>) -> Result<(), TxCommitDirectError>,
    {
        let stale = TxCommit {
            prefix: STALE,
            ..*fixed
        };
        encode_tx_commit_grouped(
            reservation,
            &mut self.scratch,
            self.grouping,
            &fixed.prefix,
            &stale,
            layout,
            fill,
        )
    }
}

/// An iterator that says it has `claimed` items whatever it yields.
struct Liar {
    claimed: usize,
    items: std::vec::IntoIter<u16>,
}

impl Iterator for Liar {
    type Item = u16;

    fn next(&mut self) -> Option<u16> {
        self.items.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.claimed, Some(self.claimed))
    }
}

impl ExactSizeIterator for Liar {
    fn len(&self) -> usize {
        self.claimed
    }
}

fn refuse<const G: bool>(
    way: &mut impl Way<G>,
    reservation: &mut HeapReservation<'_>,
    record: &Record,
    layout: &TxCommitLayout,
    error: TxCommitDirectError,
    what: &str,
    fill: impl FnOnce(&mut Encoder<'_, '_, G>) -> Result<(), TxCommitDirectError>,
) {
    let entry = cursor(reservation);
    assert_eq!(
        way.encode(reservation, &record.fixed, layout, fill),
        Err(error),
        "{what}"
    );
    assert_eq!(cursor(reservation), entry, "{what}");
}

/// The keys and the lookup table key of [`small`].
fn keys<const G: bool>(e: &mut Encoder<'_, '_, G>) -> Result<(), TxCommitDirectError> {
    e.key(&K0)?;
    e.key(&K1)?;
    e.lookup_table_key(&LUT)
}

/// And its writable bits.
fn bits<const G: bool>(e: &mut Encoder<'_, '_, G>) -> Result<(), TxCommitDirectError> {
    keys(e)?;
    e.writable(true)?;
    e.writable(false)
}

/// And its instruction: the whole body.
fn whole_body<const G: bool>(e: &mut Encoder<'_, '_, G>) -> Result<(), TxCommitDirectError> {
    bits(e)?;
    e.instruction(1, [0u16, 1], &[0xDD])
}

/// Every check of the parts as they are supplied, each on the same dirty
/// reservation after five bytes it already held: order, counts, indexes,
/// widths, an iterator that lies about its length, an error the caller
/// ignores and one of its own. Each leaves the cursor where it was, and
/// the record encoded after all of them is the one of a ring that saw none.
#[test]
fn supplied_parts_are_checked_in_order() {
    parts_checked_in_order(&mut DirectWay);
}

/// The same for the grouped way, nothing streaming and every account's
/// data streaming (a refused part after a run already appended), and with
/// a scratch shorter than the fixed part.
#[test]
fn grouped_supplied_parts_are_checked_in_order() {
    for (len, grouping) in [
        (1usize << 13, TxCommitGrouping::ALL_PRIVATE),
        (1 << 13, TxCommitGrouping::streaming_data_from(1)),
        (100, TxCommitGrouping::streaming_data_from(1)),
    ] {
        parts_checked_in_order(&mut GroupedWay {
            scratch: vec![0xEE; len],
            grouping,
        });
    }
}

fn parts_checked_in_order<const G: bool>(way: &mut impl Way<G>) {
    let record = small();
    let good = layout(&record);
    let (account, data) = record.writes[0].clone();
    let sequence = BodyRefused(WireError::Sequence);
    let count = BodyRefused(WireError::Count);
    let index = BodyRefused(WireError::Index);
    let body = whole_body::<G>;
    let bits = bits::<G>;

    let held = held(5);
    let need = record_len(held.len() + good.total).unwrap();
    let mut failed = Rig::new();
    let mut clean = Rig::new();
    let published = failed.publish(need, |r| {
        r.append(&held).unwrap();
        let fixed = &record;

        refuse(
            way,
            r,
            fixed,
            &good,
            sequence,
            "lookup key before the keys",
            |e| {
                e.key(&K0)?;
                e.lookup_table_key(&LUT)
            },
        );
        refuse(
            way,
            r,
            fixed,
            &good,
            sequence,
            "key after a lookup key",
            |e| {
                keys(e)?;
                e.key(&K0)
            },
        );
        refuse(way, r, fixed, &good, count, "a third key", |e| {
            e.key(&K0)?;
            e.key(&K1)?;
            e.key(&K0)
        });
        refuse(way, r, fixed, &good, count, "a second lookup key", |e| {
            keys(e)?;
            e.lookup_table_key(&LUT)
        });
        refuse(
            way,
            r,
            fixed,
            &good,
            sequence,
            "a bit before the lookup key",
            |e| {
                e.key(&K0)?;
                e.key(&K1)?;
                e.writable(true)
            },
        );
        refuse(way, r, fixed, &good, count, "a third bit", |e| {
            bits(e)?;
            e.writable(true)
        });
        refuse(
            way,
            r,
            fixed,
            &good,
            sequence,
            "a key after the bits",
            |e| {
                bits(e)?;
                e.key(&K0)
            },
        );
        refuse(
            way,
            r,
            fixed,
            &good,
            sequence,
            "an instruction before the last bit",
            |e| {
                keys(e)?;
                e.writable(true)?;
                e.instruction(1, [0u16, 1], &[0xDD])
            },
        );
        refuse(
            way,
            r,
            fixed,
            &good,
            index,
            "program index 2 of 2 keys",
            |e| {
                bits(e)?;
                e.instruction(2, [0u16, 1], &[0xDD])
            },
        );
        refuse(
            way,
            r,
            fixed,
            &good,
            index,
            "account index 2 of 2 keys",
            |e| {
                bits(e)?;
                e.instruction(1, [0u16, 2], &[0xDD])
            },
        );
        refuse(way, r, fixed, &good, count, "a second instruction", |e| {
            body(e)?;
            e.instruction(1, [0u16, 1], &[0xDD])
        });
        refuse(
            way,
            r,
            fixed,
            &good,
            count,
            "an account before the instruction",
            |e| {
                bits(e)?;
                e.write(&account, &data)
            },
        );
        refuse(
            way,
            r,
            fixed,
            &good,
            count,
            "no instruction at the end",
            bits,
        );
        for (claimed, what) in [
            (3, "fewer indexes than said"),
            (1, "more indexes than said"),
        ] {
            refuse(way, r, fixed, &good, count, what, |e| {
                bits(e)?;
                let accounts = Liar {
                    claimed,
                    items: vec![0, 1].into_iter(),
                };
                e.instruction(1, accounts, &[0xDD])
            });
        }
        refuse(
            way,
            r,
            fixed,
            &good,
            BodyRefused(WireError::TooLong),
            "65536 indexes",
            |e| {
                bits(e)?;
                e.instruction(1, (0..65_536u32).map(|_| 0u16), &[0xDD])
            },
        );
        // The instruction is not the announced length.
        let length = Inconsistent(WireError::Length);
        refuse(way, r, fixed, &good, length, "a longer instruction", |e| {
            bits(e)?;
            e.instruction(1, [0u16, 1], &[0xDD; 9])
        });
        refuse(way, r, fixed, &good, length, "a shorter instruction", |e| {
            bits(e)?;
            e.instruction(1, [0u16; 0], &[])?;
            e.write(&account, &data)
        });
        // The account's data is not the announced length.
        refuse(way, r, fixed, &good, length, "a longer account", |e| {
            body(e)?;
            let mut longer = account;
            longer.data_len = 9;
            e.write(&longer, &[7; 9])
        });
        refuse(way, r, fixed, &good, length, "a shorter account", |e| {
            body(e)?;
            let mut shorter = account;
            shorter.data_len = 0;
            e.write(&shorter, &[])
        });
        // The accounts are not the announced number, or not after the body.
        let out_of_place = Inconsistent(WireError::Sequence);
        let miscounted = Inconsistent(WireError::Count);
        refuse(way, r, fixed, &good, miscounted, "no account", body);
        refuse(way, r, fixed, &good, miscounted, "a second account", |e| {
            body(e)?;
            e.write(&account, &data)?;
            e.write(&account, &data)
        });
        refuse(
            way,
            r,
            fixed,
            &good,
            out_of_place,
            "a key after the account",
            |e| {
                body(e)?;
                e.write(&account, &data)?;
                e.key(&K0)
            },
        );
        let omitted = TxCommitLayout {
            body: None,
            total: 144 + 96,
            ..good
        };
        refuse(
            way,
            r,
            fixed,
            &omitted,
            out_of_place,
            "a key without a body",
            |e| e.key(&K0),
        );
        // An error the caller ignores is kept: every later call returns
        // it, and the record fails although `fill` says `Ok`.
        refuse(way, r, fixed, &good, count, "an ignored error", |e| {
            keys(e)?;
            assert_eq!(e.lookup_table_key(&LUT), Err(count));
            assert_eq!(e.writable(true), Err(count));
            assert_eq!(e.instruction(1, [0u16, 1], &[0xDD]), Err(count));
            assert_eq!(e.write(&account, &data), Err(count));
            Ok(())
        });
        // An error of the caller's own passes through.
        let own = BodyRefused(WireError::UnknownKind);
        refuse(way, r, fixed, &good, own, "the caller's error", |e| {
            body(e)?;
            Err(own)
        });

        assert_eq!(
            way.encode(r, &record.fixed, &good, |e| {
                body(e)?;
                e.write(&account, &data)
            }),
            Ok(408)
        );
    });
    let reference = clean.publish(need, |r| {
        r.append(&held).unwrap();
        assert_eq!(direct(r, &record, &good), Ok(408));
    });
    assert_eq!(published, reference);
    let golden = record_bytes(&record);
    assert_eq!(slice_bytes(&record), golden);
    assert!(published.payload == payload_of(&held, &golden));
    assert_eq!(failed.counters(), clean.counters());
}

/// The slice encoder refuses what the direct encoder refuses as a value,
/// with the same error, for the checks both make at the same point.
#[test]
fn value_refusals_carry_the_slice_encoders_error() {
    let record = small();
    let message = record.body.as_ref().unwrap();
    let mut out = vec![0u8; 1 << 18];
    let cases: [(u16, Vec<u16>, WireError); 3] = [
        (2, vec![0, 1], WireError::Index),
        (1, vec![0, 2], WireError::Index),
        (1, vec![0; 65_536], WireError::TooLong),
    ];
    let mut rig = Rig::new();
    let mut reservation = rig.producer.offer(&rig.tail, 1 << 12).unwrap();
    for (program, accounts, error) in cases {
        let mut encoder = TxCommitEncoder::new(&mut out, &record.fixed).unwrap();
        let slice = encoder.body(&message.fixed, |body| {
            body.key(&K0, true)?;
            body.key(&K1, false)?;
            body.lookup_table_key(&LUT)?;
            body.instruction(program, accounts.iter().copied(), &[0xDD])
        });
        assert_eq!(slice, Err(error));
        let direct = encode_tx_commit_direct(
            &mut reservation,
            &record.fixed,
            &layout(&record),
            |e: &mut Encoder<'_, '_, false>| {
                e.key(&K0)?;
                e.key(&K1)?;
                e.lookup_table_key(&LUT)?;
                e.writable(true)?;
                e.writable(false)?;
                e.instruction(program, accounts.iter().copied(), &[0xDD])
            },
        );
        assert_eq!(direct, Err(BodyRefused(error)));
        assert_eq!(reservation.written(), 0);
    }
}
