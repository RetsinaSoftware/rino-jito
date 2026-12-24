//! Behaviour of the whole module behind a fake host table: a controllable
//! clock, per-callback statuses and a record of every call the module made,
//! accepted or not.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
// Most tests of the pool set need the stand-in for the first fill, which
// only a build with the feature `test-args` has; without it their helpers
// are not used.
#![cfg_attr(not(feature = "test-args"), allow(dead_code, unused_imports))]

use {
    crate::{
        Placeholder,
        config::hex_key,
        echo::{Trigger, TxSource},
        mirror::{
            ACTIVATION_TIMEOUT_NS, BACKOFF_MAX_NS, BACKOFF_MIN_NS, QUERY_TIMEOUT_NS,
            reads::{MAX_LOOKED, MAX_NAMED},
        },
        stats::{Reporter, Stats},
    },
    core::ffi::c_void,
    mev_api::{
        abi::{
            Config, FEED_VERSION_1_0, Host, MEV_ABI_VERSION, MEV_CLOSED, MEV_DROPPED,
            MEV_HOST_SIZE, MEV_INVALID, MEV_UNAVAILABLE, MevHost, MevModule, Record,
        },
        layout::{RING_EVENTS, RING_STANDALONE_STORES, RING_STATUS},
        wire::{
            ACCT_CLOSED, ACCT_DATA_OMITTED, ACCT_DATA_TRUNCATED, ACCT_MISSING, AccountWrite,
            BANK_FROZEN, BankEntry, BankEvent, BankEventKind, BankStatus, BanksReply,
            BanksReplyEncoder, CHANGED_BANK, CHANGED_NOT_FROZEN, CHANGED_ROOTED, CaughtUp,
            ChangedAccount, ChangedReply, ChangedReplyEncoder, ChangedScope, FeedPrefix, Framing,
            InjectRequestView, InjectResult, KIND_ACCOUNT_WRITE, KIND_BANK_EVENT, KIND_BANK_STATUS,
            KIND_BANKS_REPLY, KIND_CAUGHT_UP, KIND_CHANGED_REPLY, KIND_INJECT_RESULT, KIND_LOSS,
            KIND_QUERY_REPLY, KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT, Loss, LossCauseCode,
            Origin, QueryReply, QueryReplyEncoder, QueryRequest, REPLY_ABORTED, REPLY_BANK_PASSED,
            REPLY_CLOSED_NOT_LISTED, REPLY_FROZEN, REPLY_MORE, REPLY_NOT_AVAILABLE,
            REQ_REQUIRE_TRIGGER, RequestStatus, SUB_FULL_WRITE_SET, SubscribeView,
            SubscriptionActive, TX_BODY_OMITTED, TX_WRITES_TRUNCATED, TxBody, TxCommit,
            TxCommitEncoder, encode_account_write,
        },
    },
    std::{
        collections::BTreeMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicI32, AtomicU64, Ordering},
        },
        time::{Duration, Instant},
    },
};

#[cfg(feature = "test-args")]
mod file_model;
mod fill_wiring;

type Pubkey = [u8; 32];

const GENERATION: u64 = 7;
/// A pool ring.
const POOL: u32 = 4;
/// The query-response ring.
const K: u32 = 6;
const T0: u64 = 1_000_000_000_000;
const ROOT: (u64, u64) = (10, 100);
const A: Pubkey = [0xA1; 32];
const B: Pubkey = [0xB2; 32];
const OWNER: Pubkey = [0x0E; 32];
const OTHER_OWNER: Pubkey = [0x0F; 32];
/// Fee payer of other people's transactions.
const PAYER: Pubkey = [0x50; 32];
/// The test source's fee payer.
const OWN_PAYER: Pubkey = [0x5E; 32];

// ---------------------------------------------------------------- fake host

#[derive(Clone, Debug)]
enum Call {
    Subscribe(Vec<u8>),
    Query(u16, Vec<u8>),
    Inject(Vec<u8>),
}

#[derive(Default)]
struct Fake {
    now: AtomicU64,
    subscribe_status: AtomicI32,
    query_status: AtomicI32,
    inject_status: AtomicI32,
    calls: Mutex<Vec<Call>>,
    logs: Mutex<Vec<String>>,
}

/// A call as the host saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Sent {
    Subscribe {
        version: u64,
        flags: u32,
        max_account_bytes: u32,
        owners: Vec<Pubkey>,
        accounts: Vec<Pubkey>,
    },
    GetBanks(u64),
    GetAccounts {
        id: u64,
        bank: (u64, u64),
        keys: Vec<Pubkey>,
    },
    GetChanged {
        id: u64,
        scope: ChangedScope,
        owners: Vec<Pubkey>,
    },
    Inject {
        request_id: u64,
        generation: u64,
        target: (u64, u64),
        trigger_commit_seq: u64,
        signature: [u8; 64],
        req_flags: u16,
        txs: Vec<Vec<u8>>,
    },
}

/// The shred version the fake host of this test thread states; 0 is "not
/// stated", what a validator before control protocol 1.3 gives.
const SHRED_VERSION: u32 = 4242;
thread_local! {
    static STATED_SHRED_VERSION: std::cell::Cell<u32> = const { std::cell::Cell::new(SHRED_VERSION) };
}

impl Fake {
    fn leak() -> &'static Self {
        let fake: &'static Self = Box::leak(Box::default());
        fake.now.store(T0 + 1_000_000, Ordering::SeqCst);
        fake
    }

    fn table(&'static self) -> MevHost {
        MevHost {
            abi_version: MEV_ABI_VERSION,
            size: MEV_HOST_SIZE,
            feed_version: FEED_VERSION_1_0,
            shred_version: STATED_SHRED_VERSION.with(std::cell::Cell::get),
            ctx: core::ptr::from_ref(self).cast_mut().cast(),
            inject: Some(fake_inject),
            subscribe: Some(fake_subscribe),
            query: Some(fake_query),
            log: Some(fake_log),
            now_ns: Some(fake_now),
            generation: GENERATION,
            identity: [9; 32],
            capabilities: 0,
            gate_decision: None,
        }
    }

    fn host(&'static self) -> Host {
        let table = self.table();
        // SAFETY: the table is complete and its `ctx` is a leaked `Fake`.
        unsafe { Host::from_raw(&table) }.unwrap()
    }

    fn record(&self, call: Call) {
        self.calls.lock().unwrap().push(call);
    }

    fn advance(&self, ns: u64) {
        self.now.fetch_add(ns, Ordering::SeqCst);
    }

    fn logs(&self) -> Vec<String> {
        self.logs.lock().unwrap().clone()
    }

    /// Every call since the last `take`, decoded.
    fn take(&self) -> Vec<Sent> {
        let calls = std::mem::take(&mut *self.calls.lock().unwrap());
        calls.iter().map(decode).collect()
    }
}

fn decode(call: &Call) -> Sent {
    match call {
        Call::Subscribe(body) => {
            let view = SubscribeView::parse(body).unwrap();
            Sent::Subscribe {
                version: view.header.sub_version,
                flags: view.header.flags,
                max_account_bytes: view.header.max_account_bytes,
                owners: view.owner_programs.iter().copied().collect(),
                accounts: view.accounts.iter().copied().collect(),
            }
        }
        Call::Query(kind, body) => {
            match QueryRequest::parse(*kind, body, Framing::Exact).unwrap() {
                QueryRequest::GetBanks(request) => {
                    assert_eq!(request.generation, GENERATION);
                    Sent::GetBanks(request.query_id)
                }
                QueryRequest::GetAccounts(view) => {
                    assert_eq!(view.fixed.generation, GENERATION);
                    Sent::GetAccounts {
                        id: view.fixed.query_id,
                        bank: (view.fixed.bank_slot, view.fixed.bank_id),
                        keys: view.keys.iter().copied().collect(),
                    }
                }
                QueryRequest::GetChangedAccounts(view) => {
                    assert_eq!(view.fixed.generation, GENERATION);
                    Sent::GetChanged {
                        id: view.fixed.query_id,
                        scope: view.scope,
                        owners: view.owners.iter().copied().collect(),
                    }
                }
            }
        }
        Call::Inject(body) => {
            let view = InjectRequestView::parse(body, Framing::Exact).unwrap();
            Sent::Inject {
                request_id: view.fixed.request_id,
                generation: view.fixed.generation,
                target: (view.fixed.target_slot, view.fixed.target_bank_id),
                trigger_commit_seq: view.fixed.trigger_commit_seq,
                signature: view.fixed.trigger_signature,
                req_flags: view.fixed.req_flags,
                txs: view.txs().map(<[u8]>::to_vec).collect(),
            }
        }
    }
}

/// # Safety
///
/// `ctx` is a leaked `Fake`; `(ptr, len)` is readable.
unsafe fn args<'a>(ctx: *mut c_void, ptr: *const u8, len: usize) -> (&'a Fake, &'a [u8]) {
    // SAFETY: by the caller's contract.
    unsafe { (&*ctx.cast::<Fake>(), core::slice::from_raw_parts(ptr, len)) }
}

unsafe extern "C" fn fake_inject(ctx: *mut c_void, req: *const u8, len: usize) -> i32 {
    // SAFETY: the table's `ctx`; the module passes readable bytes.
    let (fake, bytes) = unsafe { args(ctx, req, len) };
    fake.record(Call::Inject(bytes.to_vec()));
    fake.inject_status.load(Ordering::SeqCst)
}

unsafe extern "C" fn fake_subscribe(ctx: *mut c_void, sub: *const u8, len: usize) -> i32 {
    // SAFETY: as above.
    let (fake, bytes) = unsafe { args(ctx, sub, len) };
    fake.record(Call::Subscribe(bytes.to_vec()));
    fake.subscribe_status.load(Ordering::SeqCst)
}

unsafe extern "C" fn fake_query(ctx: *mut c_void, kind: u16, req: *const u8, len: usize) -> i32 {
    // SAFETY: as above.
    let (fake, bytes) = unsafe { args(ctx, req, len) };
    fake.record(Call::Query(kind, bytes.to_vec()));
    fake.query_status.load(Ordering::SeqCst)
}

unsafe extern "C" fn fake_log(ctx: *mut c_void, _level: u32, msg: *const u8, len: usize) {
    // SAFETY: as above.
    let (fake, bytes) = unsafe { args(ctx, msg, len) };
    fake.logs
        .lock()
        .unwrap()
        .push(String::from_utf8_lossy(bytes).into_owned());
}

unsafe extern "C" fn fake_now(ctx: *mut c_void) -> u64 {
    // SAFETY: the table's `ctx`.
    unsafe { &*ctx.cast::<Fake>() }.now.load(Ordering::SeqCst)
}

// ------------------------------------------------------------------ records

fn pad16(mut body: Vec<u8>) -> Vec<u8> {
    body.resize(body.len().next_multiple_of(16), 0);
    body
}

fn encoded(fill: impl FnOnce(&mut [u8]) -> usize) -> Vec<u8> {
    let mut buf = vec![0u8; 16 * 1024];
    let len = fill(&mut buf);
    buf.truncate(len);
    pad16(buf)
}

fn prefix(publish_ns: u64, bank: (u64, u64), commit_seq: u64) -> FeedPrefix {
    FeedPrefix {
        publish_ns,
        slot: bank.0,
        bank_id: bank.1,
        commit_seq,
    }
}

fn account(key: Pubkey, owner: Pubkey, lamports: u64, data_len: usize) -> AccountWrite {
    AccountWrite {
        pubkey: key,
        owner,
        lamports,
        data_len: data_len as u32,
        ..AccountWrite::ZERO
    }
}

fn activation(sub_version: u64, publish_ns: u64) -> Vec<u8> {
    let record = SubscriptionActive {
        prefix: prefix(publish_ns, (0, 0), 0),
        sub_version,
    };
    encoded(|buf| record.encode(buf).unwrap())
}

fn bank_event(
    kind: BankEventKind,
    bank: (u64, u64),
    parent: (u64, u64),
    publish_ns: u64,
) -> Vec<u8> {
    let record = BankEvent {
        prefix: prefix(publish_ns, bank, 0),
        event: kind.to_wire(),
        parent_slot: parent.0,
        parent_bank_id: parent.1,
        ..BankEvent::ZERO
    };
    encoded(|buf| record.encode(buf).unwrap())
}

fn bank_status(publish_ns: u64) -> Vec<u8> {
    let record = BankStatus {
        prefix: prefix(publish_ns, (0, 0), 0),
        ..BankStatus::ZERO
    };
    encoded(|buf| record.encode(buf).unwrap())
}

fn loss(ring_id: u32, publish_ns: u64) -> Vec<u8> {
    let record = Loss::synthesised(publish_ns, ring_id, LossCauseCode::RingFullOrGap, 2);
    encoded(|buf| record.encode(buf).unwrap())
}

/// A complete reply listing only the root.
fn banks_reply(query_id: u64, root: (u64, u64), publish_ns: u64) -> Vec<u8> {
    let fixed = BanksReply {
        prefix: prefix(publish_ns, (0, 0), 0),
        query_id,
        root_slot: root.0,
        root_bank_id: root.1,
        ..BanksReply::ZERO
    };
    encoded(|buf| {
        let mut encoder = BanksReplyEncoder::new(buf, &fixed).unwrap();
        encoder
            .bank(&BankEntry {
                slot: root.0,
                bank_id: root.1,
                parent_slot: root.0 - 1,
                parent_bank_id: root.1 - 1,
                bank_flags: BANK_FROZEN,
                ..BankEntry::ZERO
            })
            .unwrap();
        encoder.finish().unwrap()
    })
}

/// A complete, frozen reply with every key present: 5 lamports, 8 bytes.
fn accounts_reply(query_id: u64, bank: (u64, u64), keys: &[Pubkey], publish_ns: u64) -> Vec<u8> {
    let fixed = QueryReply {
        prefix: prefix(publish_ns, bank, 1),
        query_id,
        reply_flags: REPLY_FROZEN,
        ..QueryReply::ZERO
    };
    encoded(|buf| {
        let mut encoder = QueryReplyEncoder::new(buf, &fixed).unwrap();
        for key in keys {
            encoder
                .account(&account(*key, OWNER, 5, 8), &[1; 8])
                .unwrap();
        }
        encoder.finish().unwrap()
    })
}

struct Tx {
    bank: (u64, u64),
    commit_seq: u64,
    origin: Origin,
    fee_payer: Pubkey,
    /// `(key, owner)`; every write is 7 lamports and 8 full bytes.
    writes: Vec<(Pubkey, Pubkey)>,
    truncated: bool,
    publish_ns: u64,
    /// Extension sections `(section_kind, data)`, after the writes.
    ext: Vec<(u16, Vec<u8>)>,
}

impl Tx {
    fn leader(bank: (u64, u64), commit_seq: u64, writes: &[Pubkey]) -> Self {
        Self {
            bank,
            commit_seq,
            origin: Origin::LeaderBanking,
            fee_payer: PAYER,
            writes: writes.iter().map(|key| (*key, OWNER)).collect(),
            truncated: false,
            publish_ns: T0 + 500,
            ext: Vec::new(),
        }
    }

    fn signature(&self) -> [u8; 64] {
        let mut signature = [0u8; 64];
        signature[..8].copy_from_slice(&self.commit_seq.to_le_bytes());
        signature
    }

    fn encode(&self) -> Vec<u8> {
        let mut tx_flags = self.origin.to_wire();
        if self.truncated {
            tx_flags |= TX_WRITES_TRUNCATED;
        }
        let fixed = TxCommit {
            prefix: prefix(self.publish_ns, self.bank, self.commit_seq),
            signature: self.signature(),
            tx_flags,
            ..TxCommit::ZERO
        };
        let keys: Vec<Pubkey> = core::iter::once(self.fee_payer)
            .chain(self.writes.iter().map(|(key, _)| *key))
            .collect();
        let body = TxBody {
            num_signers: 1,
            num_static_keys: keys.len() as u16,
            ..TxBody::ZERO
        };
        encoded(|buf| {
            let mut encoder = TxCommitEncoder::new(buf, &fixed).unwrap();
            encoder
                .body(&body, |body| {
                    for key in &keys {
                        body.key(key, true)?;
                    }
                    Ok(())
                })
                .unwrap();
            for (key, owner) in &self.writes {
                encoder
                    .write(&account(*key, *owner, 7, 8), &[2; 8])
                    .unwrap();
            }
            for (section_kind, data) in &self.ext {
                encoder.ext_section(*section_kind, data).unwrap();
            }
            encoder.finish().unwrap()
        })
    }
}

/// A standalone store of `key` (owner [`OTHER_OWNER`], 3 lamports, 8 bytes).
fn account_write(bank: (u64, u64), commit_seq: u64, key: Pubkey) -> Vec<u8> {
    let prefix = prefix(T0 + 600, bank, commit_seq);
    encoded(|buf| {
        encode_account_write(buf, &prefix, &account(key, OTHER_OWNER, 3, 8), &[4; 8]).unwrap()
    })
}

fn inject_result(request_id: u64, generation: u64, status: RequestStatus) -> Vec<u8> {
    let record = InjectResult {
        prefix: prefix(T0 + 900, (11, 101), 0),
        request_id,
        generation,
        request_status: status.to_wire(),
        num_txs: 1,
        ..InjectResult::ZERO
    };
    encoded(|buf| record.encode(buf).unwrap())
}

// ------------------------------------------------------------------ harness

/// Recipient of the echo transfers.
const RECIPIENT: Pubkey = [0x7C; 32];
/// Recent blockhash of the synthetic transfers.
const BLOCKHASH: [u8; 32] = [0x3B; 32];
/// The system program id: 32 zero bytes.
const SYSTEM_PROGRAM: Pubkey = [0; 32];
/// `SystemInstruction::Transfer`.
const TRANSFER: u32 = 2;
/// Length of [`transfer_tx`]: 1 + 64 signature, 3 header, 1 + 3 * 32 keys,
/// 32 blockhash, 1 instruction count, 1 program index, 1 + 2 accounts,
/// 1 + 12 data.
const TRANSFER_TX_LEN: usize = 215;

/// A system-program transfer as a serialized legacy `VersionedTransaction`
/// (bincode wire form with compact-u16 lengths). Offline and synthetic: no
/// real key is involved and the signature is a fixed pattern, which only the
/// validator's signature check would reject.
fn transfer_tx(payer: &Pubkey, to: &Pubkey, lamports: u64) -> Vec<u8> {
    let mut tx = Vec::with_capacity(TRANSFER_TX_LEN);
    tx.push(1); // one signature
    tx.extend_from_slice(&[0x5A; 64]);
    // Header: one signer, no read-only signer, one read-only unsigned key
    // (the program). A legacy message: the first byte has no 0x80 bit.
    tx.extend_from_slice(&[1, 0, 1]);
    tx.push(3);
    for key in [payer, to, &SYSTEM_PROGRAM] {
        tx.extend_from_slice(key);
    }
    tx.extend_from_slice(&BLOCKHASH);
    tx.push(1); // one instruction
    tx.push(2); // program: key 2
    tx.extend_from_slice(&[2, 0, 1]); // accounts: from, to
    tx.push(12);
    tx.extend_from_slice(&TRANSFER.to_le_bytes());
    tx.extend_from_slice(&lamports.to_le_bytes());
    assert_eq!(tx.len(), TRANSFER_TX_LEN);
    tx
}

/// Reads back what [`transfer_tx`] wrote, checking every structural byte:
/// `(payer, to, lamports)`.
fn parse_transfer(tx: &[u8]) -> (Pubkey, Pubkey, u64) {
    assert_eq!(tx.len(), TRANSFER_TX_LEN);
    assert_eq!(tx[0], 1, "one signature");
    let message = &tx[65..];
    assert_eq!(&message[..4], &[1, 0, 1, 3], "header and key count");
    let key = |index: usize| -> Pubkey { message[4 + 32 * index..][..32].try_into().unwrap() };
    assert_eq!(key(2), SYSTEM_PROGRAM);
    let rest = &message[4 + 96..];
    assert_eq!(&rest[..32], &BLOCKHASH);
    assert_eq!(
        &rest[32..37],
        &[1, 2, 2, 0, 1],
        "one instruction of key 2 on keys 0, 1"
    );
    assert_eq!(rest[37], 12, "data length");
    assert_eq!(
        u32::from_le_bytes(rest[38..42].try_into().unwrap()),
        TRANSFER
    );
    let lamports = u64::from_le_bytes(rest[42..50].try_into().unwrap());
    (key(0), key(1), lamports)
}

/// Builds a transfer from its own fee payer to [`RECIPIENT`] per trigger.
struct TestSource {
    seen: Arc<Mutex<Vec<Trigger>>>,
}

impl TxSource for TestSource {
    fn fee_payer(&self) -> Pubkey {
        OWN_PAYER
    }

    fn transfer(&mut self, trigger: &Trigger) -> Option<Vec<u8>> {
        self.seen.lock().unwrap().push(*trigger);
        Some(transfer_tx(&OWN_PAYER, &RECIPIENT, trigger.amount))
    }
}

struct Harness {
    fake: &'static Fake,
    module: Placeholder,
    seq: BTreeMap<u32, u64>,
    triggers: Arc<Mutex<Vec<Trigger>>>,
}

impl Harness {
    fn new(config: &str) -> Self {
        Self::build(config, false)
    }

    fn with_source(config: &str) -> Self {
        Self::build(config, true)
    }

    fn build(config: &str, source: bool) -> Self {
        let fake = Fake::leak();
        let host = fake.host();
        let triggers = Arc::new(Mutex::new(Vec::new()));
        let source: Option<Box<dyn TxSource>> = source.then(|| {
            Box::new(TestSource {
                seen: Arc::clone(&triggers),
            }) as Box<dyn TxSource>
        });
        let config = Config::parse(config.as_bytes()).unwrap();
        let mut module = Placeholder::with_source(host, config, source).unwrap();
        // A cache file is opened in a thread; the module subscribes at the
        // first callback after that. The tests go on from there.
        if module.mirror().is_opening() {
            module.mirror().wait_opened();
            module.poll_for_tests();
        }
        Self {
            fake,
            module,
            seq: BTreeMap::new(),
            triggers,
        }
    }

    fn stats(&self) -> &Stats {
        self.module.stats()
    }

    fn feed_seq(&mut self, ring_id: u32, kind: u16, seq: u64, payload: &[u8]) {
        self.module.on_record(Record {
            kind,
            flags: 0,
            seq,
            ring_id,
            payload,
        });
    }

    /// Feeds with the ring's next `seq` (0 for `LOSS`).
    fn feed(&mut self, ring_id: u32, kind: u16, payload: &[u8]) {
        let seq = if kind == KIND_LOSS {
            0
        } else {
            let seq = self.seq.entry(ring_id).or_insert(0);
            *seq += 1;
            *seq
        };
        self.feed_seq(ring_id, kind, seq, payload);
    }

    /// A record that changes nothing, to drive the module's clock.
    fn tick(&mut self) {
        let now = self.fake.now.load(Ordering::SeqCst);
        self.feed(RING_STATUS, KIND_BANK_STATUS, &bank_status(now));
    }

    fn tx(&mut self, tx: &Tx) {
        self.tx_on(POOL, tx);
    }

    fn tx_on(&mut self, ring_id: u32, tx: &Tx) {
        self.feed(ring_id, KIND_TX_COMMIT, &tx.encode());
    }

    fn settled(&self) -> bool {
        self.module.mirror().is_settled()
    }

    /// Every key was read, from a bank that the root has not reached.
    fn read_but_one_owed(&self) -> bool {
        let mirror = self.module.mirror();
        mirror.is_idle() && mirror.read_owed() && !mirror.is_settled()
    }

    /// Subscription active, tree rebuilt at [`ROOT`], `keys` read there,
    /// and bank 101 (slot 11) created on top of the root.
    fn settle(&mut self, keys: &[Pubkey]) {
        let sent = self.fake.take();
        assert!(
            matches!(
                &sent[..],
                [Sent::Subscribe { version: 1, .. }, Sent::GetBanks(1)]
            ),
            "{sent:?}"
        );
        self.feed(
            RING_STATUS,
            KIND_SUBSCRIPTION_ACTIVE,
            &activation(1, T0 + 1),
        );
        assert_eq!(self.sent(), vec![], "no baseline before the tree");
        self.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
        if keys.is_empty() {
            assert_eq!(self.sent(), vec![]);
        } else {
            let sent = self.sent();
            assert_eq!(
                sent,
                vec![Sent::GetAccounts {
                    id: 2,
                    bank: ROOT,
                    keys: keys.to_vec(),
                }]
            );
            self.feed(K, KIND_QUERY_REPLY, &accounts_reply(2, ROOT, keys, T0 + 3));
        }
        assert!(self.settled());
        assert_eq!(self.module.mirror().reply_ring(), Some(K));
        self.feed(
            RING_EVENTS,
            KIND_BANK_EVENT,
            &bank_event(BankEventKind::Created, (11, 101), ROOT, T0 + 10),
        );
        assert_eq!(self.sent(), vec![]);
    }

    /// What was sent since the last look, without a `GetBanks` that only the
    /// provisional slot waits for: most tests of a file without an L are
    /// about something else, and leave it without an answer.
    fn sent(&self) -> Vec<Sent> {
        let pools = self.module.mirror().pools();
        let mut sent = self.fake.take();
        sent.retain(|sent| {
            !matches!(sent, Sent::GetBanks(id)
                if pools.is_some_and(|pools| pools.start().awaits_banks(*id)))
        });
        sent
    }

    fn injects(&self) -> Vec<Sent> {
        self.fake
            .take()
            .into_iter()
            .filter(|sent| matches!(sent, Sent::Inject { .. }))
            .collect()
    }
}

fn accounts_config(keys: &[Pubkey]) -> String {
    let list: Vec<String> = keys.iter().map(hex_key).collect();
    format!("accounts={}\n", list.join(","))
}

fn echo_config() -> String {
    // The owner is subscribed: an account matched only by its key is not
    // trusted beyond the bank it was read from (design 5.6).
    format!(
        "{}owners={}\necho_inject=1\necho_amount_base=1000\n",
        accounts_config(&[A]),
        hex_key(&OWNER)
    )
}

// -------------------------------------------------------------------- tests

#[test]
fn create_subscribes_from_config_and_asks_for_banks_once() {
    let config = format!(
        "{}owners={}\nfull_write_set=1\nmax_account_bytes=512\n",
        accounts_config(&[A, B]),
        hex_key(&OWNER)
    );
    let mut h = Harness::new(&config);
    assert_eq!(
        h.fake.take(),
        vec![
            Sent::Subscribe {
                version: 1,
                flags: SUB_FULL_WRITE_SET,
                max_account_bytes: 512,
                owners: vec![OWNER],
                accounts: vec![A, B],
            },
            Sent::GetBanks(1),
        ]
    );
    // Outstanding requests are not repeated, however many records arrive.
    for _ in 0..50 {
        h.tick();
    }
    assert_eq!(h.fake.take(), vec![]);
    assert!(!h.settled());
    assert_eq!(h.stats().records[usize::from(KIND_BANK_STATUS)].get(), 50);
    assert!(h.fake.logs()[0].contains("owners=1"));
}

#[test]
fn echo_sends_one_transfer_per_trigger_with_increasing_ids_and_unique_amounts() {
    let mut h = Harness::with_source(&echo_config());
    h.settle(&[A]);
    let first = Tx::leader((11, 101), 20, &[A]);
    let mut second = Tx::leader((11, 101), 21, &[A]);
    second.origin = Origin::LeaderBundle;
    h.tx(&first);
    h.tx(&second);
    let injects = h.injects();
    assert_eq!(
        injects,
        vec![
            Sent::Inject {
                request_id: 1,
                generation: GENERATION,
                target: (11, 101),
                trigger_commit_seq: 20,
                signature: first.signature(),
                req_flags: REQ_REQUIRE_TRIGGER,
                txs: vec![transfer_tx(&OWN_PAYER, &RECIPIENT, 1001)],
            },
            Sent::Inject {
                request_id: 2,
                generation: GENERATION,
                target: (11, 101),
                trigger_commit_seq: 21,
                signature: second.signature(),
                req_flags: REQ_REQUIRE_TRIGGER,
                txs: vec![transfer_tx(&OWN_PAYER, &RECIPIENT, 1002)],
            },
        ]
    );
    // The requests as the validator decodes them carry one transfer each,
    // with distinct amounts.
    let amounts: Vec<u64> = injects
        .iter()
        .map(|sent| {
            let Sent::Inject { txs, .. } = sent else {
                unreachable!()
            };
            assert_eq!(txs.len(), 1);
            let (payer, to, lamports) = parse_transfer(&txs[0]);
            assert_eq!((payer, to), (OWN_PAYER, RECIPIENT));
            lamports
        })
        .collect();
    assert_eq!(amounts, vec![1001, 1002]);
    let triggers = h.triggers.lock().unwrap().clone();
    assert_eq!(triggers.len(), 2);
    assert_eq!(triggers[0].fee_payer, PAYER);
    assert_ne!(triggers[0].amount, triggers[1].amount);
    assert_eq!(h.stats().echo_injected.get(), 2);

    // A refused request still uses up its id.
    h.fake.inject_status.store(MEV_DROPPED, Ordering::SeqCst);
    h.tx(&Tx::leader((11, 101), 22, &[A]));
    h.fake.inject_status.store(0, Ordering::SeqCst);
    h.tx(&Tx::leader((11, 101), 23, &[A]));
    let ids: Vec<u64> = h
        .injects()
        .iter()
        .map(|sent| match sent {
            Sent::Inject { request_id, .. } => *request_id,
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(ids, vec![3, 4]);
    assert_eq!(h.stats().echo_refused.get(), 1);

    // Results: ours by generation and id, the rest foreign.
    h.feed(
        1,
        KIND_INJECT_RESULT,
        &inject_result(1, GENERATION, RequestStatus::Executed),
    );
    h.feed(
        1,
        KIND_INJECT_RESULT,
        &inject_result(2, GENERATION, RequestStatus::NotLeader),
    );
    h.feed(
        1,
        KIND_INJECT_RESULT,
        &inject_result(1, GENERATION + 1, RequestStatus::Executed),
    );
    h.feed(
        1,
        KIND_INJECT_RESULT,
        &inject_result(99, GENERATION, RequestStatus::Executed),
    );
    assert_eq!(h.stats().results_ours.get(), 2);
    assert_eq!(h.stats().results_ours_executed.get(), 1);
    assert_eq!(h.stats().results_foreign.get(), 2);
}

#[test]
fn echo_ignores_injections_its_own_fee_payer_other_origins_and_dead_banks() {
    let mut h = Harness::with_source(&echo_config());
    h.settle(&[A]);
    let mut injected = Tx::leader((11, 101), 20, &[A]);
    injected.origin = Origin::MevInject;
    let mut own = Tx::leader((11, 101), 21, &[A]);
    own.fee_payer = OWN_PAYER;
    let mut replay = Tx::leader((11, 101), 22, &[A]);
    replay.origin = Origin::ReplayOrOther;
    // Neither configured nor owned by the subscribed program.
    let mut unrelated = Tx::leader((11, 101), 23, &[]);
    unrelated.writes.push((B, OTHER_OWNER));
    for tx in [&injected, &own, &replay, &unrelated] {
        h.tx(tx);
    }
    h.feed(
        RING_EVENTS,
        KIND_BANK_EVENT,
        &bank_event(BankEventKind::Frozen, (11, 101), ROOT, T0 + 30),
    );
    h.tx(&Tx::leader((11, 101), 24, &[A]));
    assert_eq!(h.injects(), vec![]);
    let stats = h.stats();
    assert_eq!(stats.echo_skipped_origin.get(), 1);
    assert_eq!(stats.echo_skipped_self.get(), 1);
    assert_eq!(stats.echo_skipped_bank.get(), 1);
    // Origins 0 and 3 and a write of an unwatched account are not
    // triggers: only the own-payer one and the one in the frozen bank.
    assert_eq!(stats.echo_triggers.get(), 2);
    assert_eq!(h.module.echo().last_request_id(), 0);
}

#[test]
fn echo_is_off_by_default_and_never_injects_without_a_source() {
    let mut h = Harness::with_source(&accounts_config(&[A]));
    h.settle(&[A]);
    h.tx(&Tx::leader((11, 101), 20, &[A]));
    assert_eq!(h.injects(), vec![]);
    assert_eq!(h.stats().echo_triggers.get(), 0);

    let mut h = Harness::new(&echo_config());
    h.settle(&[A]);
    h.tx(&Tx::leader((11, 101), 20, &[A]));
    assert_eq!(h.injects(), vec![]);
    assert_eq!(h.stats().echo_triggers.get(), 1);
    assert_eq!(h.stats().echo_skipped_no_source.get(), 1);
}

#[test]
fn account_loss_untrusts_until_reread_and_refused_queries_neither_storm_nor_restore() {
    let mut h = Harness::with_source(&echo_config());
    h.settle(&[A]);
    assert_eq!(h.stats().trusted.get(), 1);

    // Queries are refused transiently (a full ring): backoff, no latch.
    h.fake.query_status.store(MEV_DROPPED, Ordering::SeqCst);
    h.feed(POOL, KIND_LOSS, &loss(POOL, T0 + 20));
    assert!(!h.settled());
    assert_eq!(h.stats().trusted.get(), 0);
    assert_eq!(h.fake.take(), vec![], "bank 11 is short and not frozen yet");
    assert_eq!(h.stats().loss_events[2].get(), 1);
    assert_eq!(h.stats().lost_records.get(), 2);

    // Writes do not make the bank whole again.
    let b11 = (11, 101);
    for seq in 30..60 {
        h.tx(&Tx::leader(b11, seq, &[A]));
    }
    assert_eq!(h.fake.take(), vec![], "no inject, no query storm");
    assert_eq!(h.stats().echo_skipped_untrusted.get(), 30);
    // A fork created after the loss is whole, and the read at the root
    // survives a loss: A is trusted there, whatever is read for others.
    let fork = (12, 102);
    h.event(BankEventKind::Created, fork, ROOT, T0 + 30);
    h.tx(&Tx::leader(fork, 30, &[A]));
    assert_eq!(h.injects().len(), 1);
    assert!(!h.settled());

    // One attempt per backoff period.
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 31);
    assert_eq!(
        h.fake.take(),
        vec![Sent::GetAccounts {
            id: 3,
            bank: b11,
            keys: vec![A],
        }]
    );
    h.fake.advance(BACKOFF_MIN_NS);
    h.tick();
    h.tick();
    assert_eq!(h.fake.take().len(), 1);
    h.fake.advance(BACKOFF_MIN_NS);
    h.tick();
    assert_eq!(h.fake.take(), vec![], "the delay doubled");
    h.fake.advance(BACKOFF_MIN_NS);
    h.tick();
    assert_eq!(h.fake.take().len(), 1);
    assert_eq!(h.stats().queries_refused.get(), 3);
    let warnings = h.fake.logs();
    let warnings = warnings
        .iter()
        .filter(|line| line.contains("GetAccounts refused"));
    assert_eq!(warnings.count(), 1, "one warning per streak");

    // Available again: only the reply restores trust in bank 11.
    h.fake.query_status.store(0, Ordering::SeqCst);
    h.fake.advance(BACKOFF_MAX_NS);
    h.tick();
    let sent = h.fake.take();
    let [Sent::GetAccounts { id, .. }] = sent[..] else {
        panic!("{sent:?}");
    };
    let trusted = |h: &Harness| h.module.mirror().trusted_at(&[A], b11.1);
    assert!(!trusted(&h));
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(id, b11, &[A], T0 + 40));
    assert!(trusted(&h));
    assert!(h.read_but_one_owed());
    // And in what follows it.
    let child = (13, 103);
    h.event(BankEventKind::Created, child, b11, T0 + 41);
    h.tx(&Tx::leader(child, 61, &[A]));
    assert_eq!(h.injects().len(), 1);
    assert_eq!(h.stats().queries_unavailable.get(), 0);
}

#[test]
fn a_closed_query_latches_for_the_instance_without_storms() {
    let mut h = Harness::with_source(&echo_config());
    h.settle(&[A]);
    // As the WP3 runner, which does not drive the query ring, answers.
    h.fake.query_status.store(MEV_CLOSED, Ordering::SeqCst);
    h.feed(POOL, KIND_LOSS, &loss(POOL, T0 + 20));
    let b11 = (11, 101);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 21);
    assert_eq!(
        h.fake.take(),
        vec![Sent::GetAccounts {
            id: 3,
            bank: b11,
            keys: vec![A],
        }]
    );
    assert_eq!(h.stats().queries_unavailable.get(), 1);
    // Losses of every kind, records, triggers and time: no query, no
    // resubscription, no inject; not even once the host would answer.
    h.fake.query_status.store(0, Ordering::SeqCst);
    for round in 0..5u64 {
        h.fake.advance(BACKOFF_MAX_NS);
        h.feed(RING_EVENTS, KIND_LOSS, &loss(RING_EVENTS, T0 + 30 + round));
        h.feed(POOL, KIND_LOSS, &loss(POOL, T0 + 40 + round));
        h.feed(K, KIND_LOSS, &loss(K, T0 + 50 + round));
        h.tick();
        h.tx(&Tx::leader((11, 101), 60 + round, &[A]));
    }
    assert_eq!(h.fake.take(), vec![]);
    assert!(!h.settled());
    assert_eq!(h.stats().queries_refused.get(), 1);
    assert_eq!(h.stats().subscribes_sent.get(), 1);
    let logs = h.fake.logs();
    assert_eq!(
        logs.iter()
            .filter(|line| line.contains("closed (-3)"))
            .count(),
        1
    );
}

#[test]
fn exhausted_ids_and_amounts_are_never_reused_or_submitted() {
    let mut h = Harness::with_source(&echo_config());
    h.settle(&[A]);
    h.module.echo_mut().set_last_request_id(u64::MAX);
    h.tx(&Tx::leader((11, 101), 20, &[A]));
    assert_eq!(h.injects(), vec![]);
    assert_eq!(h.stats().echo_ids_exhausted.get(), 1);
    assert_eq!(h.module.echo().last_request_id(), u64::MAX);

    h.module.mirror_mut().set_last_query_id(u64::MAX);
    h.feed(POOL, KIND_LOSS, &loss(POOL, T0 + 20));
    h.event(BankEventKind::Frozen, (11, 101), ROOT, T0 + 21);
    assert_eq!(h.fake.take(), vec![], "no query with a reused id");
    assert_eq!(h.stats().ids_exhausted.get(), 1);
    assert!(!h.settled());

    let config = format!(
        "{}owners={}\necho_inject=1\necho_amount_base={}\n",
        accounts_config(&[A]),
        hex_key(&OWNER),
        u64::MAX
    );
    let mut h = Harness::with_source(&config);
    h.settle(&[A]);
    h.tx(&Tx::leader((11, 101), 20, &[A]));
    assert_eq!(h.injects(), vec![]);
    assert_eq!(h.stats().echo_skipped_amount.get(), 1);
    assert_eq!(h.module.echo().last_request_id(), 1);
}

#[test]
fn topology_loss_rebuilds_the_tree_before_reading_accounts() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.settle(&[A]);
    h.feed(RING_EVENTS, KIND_LOSS, &loss(RING_EVENTS, T0 + 20));
    assert!(!h.module.mirror().tree().is_trusted());
    assert_eq!(h.fake.take(), vec![Sent::GetBanks(3)]);
    let b12 = (12, 102);
    // Created after the request, so a reply without it does not end it.
    h.event(BankEventKind::Created, b12, ROOT, T0 + 2_000_000);
    h.event(BankEventKind::Frozen, b12, ROOT, T0 + 2_000_001);
    assert_eq!(h.fake.take(), vec![], "not before the tree");
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(3, ROOT, T0 + 23));
    let sent = h.fake.take();
    let [Sent::GetAccounts { id: 4, bank, .. }] = sent[..] else {
        panic!("{sent:?}");
    };
    assert_eq!(bank, b12);
    assert!(!h.settled());
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(4, b12, &[A], T0 + 24));
    assert!(h.read_but_one_owed());
    h.event(BankEventKind::Rooted, b12, ROOT, T0 + 25);
    assert!(h.settled());
    assert_eq!(h.stats().loss_events[0].get(), 1);
    assert_eq!(h.stats().banks_rebuilds.get(), 2);
}

/// A loss of account writes while bank 11 is live, in a module without a
/// cache: a read at the root does not show what bank 11 did. The keys are
/// read from bank 11 as soon as it is frozen, and are trusted from there
/// on. The mirror is not settled until the root has reached it, and then
/// nothing is read again.
#[test]
fn a_loss_owes_a_read_at_the_banks_that_were_live() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.settle(&[A]);
    h.feed(POOL, KIND_LOSS, &loss(POOL, T0 + 20));
    let (b11, b12) = ((11, 101), (12, 102));
    // A bank created after the loss owes nothing of its own.
    h.event(BankEventKind::Created, b12, b11, T0 + 30);
    assert_eq!(h.fake.take(), vec![], "the root is below bank 11");
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 31);
    let sent = h.fake.take();
    let [Sent::GetAccounts { id, bank, .. }] = sent[..] else {
        panic!("{sent:?}");
    };
    assert_eq!(bank, b11, "at the first frozen bank, not at the root");
    let trusted = |h: &Harness| h.module.mirror().trusted_at(&[A], b11.1);
    assert!(!trusted(&h));
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(id, b11, &[A], T0 + 32));
    assert!(trusted(&h), "before the root is there");
    assert!(h.read_but_one_owed());
    assert_eq!((h.stats().trusted.get(), h.stats().read_owed.get()), (0, 1));
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 33);
    assert!(h.settled());
    assert_eq!((h.stats().trusted.get(), h.stats().read_owed.get()), (1, 0));
    h.event(BankEventKind::Frozen, b12, b11, T0 + 34);
    h.event(BankEventKind::Rooted, b12, b11, T0 + 35);
    h.tick();
    assert_eq!(h.fake.take(), vec![], "once is enough");
}

/// A record whose writes were cut does not name every account it wrote:
/// the same read is owed at its bank, also when no watched key was seen
/// damaged.
#[test]
fn a_cut_record_owes_a_read_at_its_bank() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.settle(&[A]);
    let b11 = (11, 101);
    let mut tx = Tx::leader(b11, 20, &[]);
    tx.truncated = true;
    h.tx(&tx);
    assert!(h.module.mirror().read_owed());
    assert!(!h.settled());
}

/// A bank that was live at the activation owes the read as well, without
/// a cache too.
#[test]
fn a_bank_that_was_live_at_the_activation_owes_a_read() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.settle(&[A]);
    // Activation is at T0 + 1.
    let (b11, b12) = ((11, 101), (12, 102));
    h.event(BankEventKind::Created, b12, b11, T0);
    assert!(h.module.mirror().needs_baseline() && h.module.mirror().read_owed());
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 30);
    assert_eq!(h.fake.take(), vec![], "below the short bank");
    h.event(BankEventKind::Frozen, b12, b11, T0 + 31);
    let read = h.answer_all(|_, _| Some(&[1; 8]));
    assert_eq!(read, vec![(b12, vec![A])]);
    assert!(h.read_but_one_owed());
}

/// A bank that only its child names owes the read as well.
#[test]
fn a_bank_whose_creation_was_not_seen_owes_a_read() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.settle(&[A]);
    h.event(BankEventKind::Created, (13, 103), (12, 102), T0 + 30);
    assert!(h.module.mirror().needs_baseline() && h.module.mirror().read_owed());
    h.event(BankEventKind::Frozen, (11, 101), ROOT, T0 + 31);
    h.event(BankEventKind::Rooted, (11, 101), ROOT, T0 + 32);
    assert_eq!(h.fake.take(), vec![], "bank 12 is above the root");
}

/// `BANK_PASSED` installs nothing. The same bank is asked again only after
/// the backoff; once the tree has another frozen bank, that one is asked
/// at once.
#[test]
fn a_reply_that_the_root_passed_is_asked_again_from_the_next_bank() {
    let b11 = (11, 101);
    let passed = |query_id: u64, publish_ns: u64| {
        let fixed = QueryReply {
            prefix: prefix(publish_ns, b11, 1),
            query_id,
            reply_flags: REPLY_BANK_PASSED,
            ..QueryReply::ZERO
        };
        encoded(|buf| {
            QueryReplyEncoder::new(buf, &fixed)
                .unwrap()
                .finish()
                .unwrap()
        })
    };
    let get_accounts = |id: u64, bank: (u64, u64)| {
        vec![Sent::GetAccounts {
            id,
            bank,
            keys: vec![A],
        }]
    };
    let mut h = Harness::new(&accounts_config(&[A]));
    h.settle(&[A]);
    // An account loss: A is read again, as of the next frozen bank.
    h.feed(POOL, KIND_LOSS, &loss(POOL, T0 + 20));
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    assert_eq!(h.fake.take(), get_accounts(3, b11));

    h.feed(K, KIND_QUERY_REPLY, &passed(3, T0 + 21));
    assert_eq!(h.stats().query_rejects.get(), 1);
    assert_eq!(h.stats().baselines.get(), 1, "nothing was installed");
    assert!(!h.settled());
    h.tick();
    assert_eq!(h.fake.take(), vec![], "the same bank: backing off");
    h.fake.advance(BACKOFF_MIN_NS);
    h.tick();
    assert_eq!(h.fake.take(), get_accounts(4, b11));
    h.feed(K, KIND_QUERY_REPLY, &passed(4, T0 + 22));
    h.tick();
    assert_eq!(h.fake.take(), vec![]);

    // Another bank is frozen: that bank is asked without waiting.
    let next = (12, 102);
    h.event(BankEventKind::Created, next, b11, T0 + 23);
    h.event(BankEventKind::Frozen, next, b11, T0 + 24);
    assert_eq!(h.fake.take(), get_accounts(5, next));
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(5, next, &[A], T0 + 25));
    assert!(h.read_but_one_owed());
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 26);
    assert!(!h.settled());
    h.event(BankEventKind::Rooted, next, b11, T0 + 27);
    assert!(h.settled());
    assert_eq!(h.stats().query_rejects.get(), 2);
    assert_eq!(h.stats().baselines.get(), 2);
}

fn contention_loss(publish_ns: u64) -> Vec<u8> {
    let record = Loss::synthesised(publish_ns, RING_EVENTS, LossCauseCode::EventsContention, 4);
    encoded(|buf| record.encode(buf).unwrap())
}

/// Cause 3 on ring 3 (design 19.3) damages the tree *and* every baseline,
/// the exact one at the root included: counted once, under its own scope;
/// the rebuilt tree alone does not settle the mirror, the re-read does.
#[test]
fn contention_loss_needs_a_rebuilt_tree_and_a_fresh_reread() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.settle(&[A]);
    let root_trusted = |h: &Harness| {
        let mirror = h.module.mirror();
        mirror.versions().resolve(mirror.tree(), &A, ROOT.1).trusted
    };
    assert!(root_trusted(&h));
    h.feed(RING_EVENTS, KIND_LOSS, &contention_loss(T0 + 20));
    assert!(!h.settled());
    assert!(!h.module.mirror().tree().is_trusted());
    assert!(!root_trusted(&h), "the root's exact read is retired");
    assert_eq!(h.fake.take(), vec![Sent::GetBanks(3)]);
    let scopes: Vec<u64> = h.stats().loss_events.iter().map(|c| c.get()).collect();
    assert_eq!(scopes, vec![0, 0, 0, 0, 0, 1, 0], "one joint loss");

    // The tree is rebuilt: trusted again, but the old baseline is not.
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(3, ROOT, T0 + 21));
    assert!(h.module.mirror().tree().is_trusted());
    assert!(!root_trusted(&h));
    assert!(!h.settled());
    let next = (12, 102);
    h.event(BankEventKind::Created, next, ROOT, T0 + 2_000_000);
    // A write does not restore it either.
    h.tx(&Tx::leader(next, 50, &[A]));
    assert!(!root_trusted(&h));
    let trusted = |h: &Harness| h.module.mirror().trusted_at(&[A], next.1);
    assert!(!trusted(&h));
    assert_eq!(h.fake.take(), vec![]);
    h.event(BankEventKind::Frozen, next, ROOT, T0 + 2_000_001);
    let read = h.answer_all(|_, _| Some(&[1; 8]));
    assert_eq!(read, vec![(next, vec![A])]);
    assert!(h.read_but_one_owed());
    assert!(trusted(&h));
}

/// Another cause on ring 3 keeps its ring's meaning: topology only, and
/// the root's exact read survives.
#[test]
fn a_gap_on_ring_three_is_topology_only() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.settle(&[A]);
    h.feed(RING_EVENTS, KIND_LOSS, &loss(RING_EVENTS, T0 + 20));
    let scopes: Vec<u64> = h.stats().loss_events.iter().map(|c| c.get()).collect();
    assert_eq!(scopes, vec![1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(h.fake.take(), vec![Sent::GetBanks(3)]);
    // The rebuilt tree alone restores the root's exact read.
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(3, ROOT, T0 + 21));
    let mirror = h.module.mirror();
    assert!(mirror.versions().resolve(mirror.tree(), &A, ROOT.1).trusted);
}

#[test]
fn reply_loss_voids_the_outstanding_query_and_its_late_reply() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.settle(&[A]);
    h.feed(
        RING_STANDALONE_STORES,
        KIND_LOSS,
        &loss(RING_STANDALONE_STORES, T0 + 20),
    );
    let b11 = (11, 101);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    assert_eq!(h.fake.take().len(), 1, "re-read 3");
    h.feed(K, KIND_LOSS, &loss(K, T0 + 21));
    assert_eq!(
        h.fake.take(),
        vec![Sent::GetAccounts {
            id: 4,
            bank: b11,
            keys: vec![A],
        }]
    );
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(3, b11, &[A], T0 + 22));
    assert!(h.module.mirror().needs_baseline());
    assert_eq!(h.stats().foreign_replies.get(), 1);
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(4, b11, &[A], T0 + 23));
    assert!(h.read_but_one_owed());
    assert_eq!(h.stats().loss_events[3].get(), 1);
}

#[test]
fn a_loss_on_an_unknown_ring_above_three_counts_for_accounts_and_replies() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.fake.take();
    // No reply has come yet, so ring K is not known.
    h.feed(K, KIND_LOSS, &loss(K, T0 + 1));
    assert_eq!(h.module.mirror().reply_ring(), None);
    assert_eq!(h.stats().loss_events[4].get(), 1);
}

/// One `CHANGED_REPLY` record: `bank` with its flags and `accounts`
/// accounts of [`OWNER`].
fn changed_reply(
    query_id: u64,
    bank: Option<((u64, u64), u8)>,
    accounts: u8,
    reply_flags: u8,
) -> Vec<u8> {
    let (ids, bank_flags) = bank.map_or(((0, 0), 0), |(ids, flags)| (ids, flags | CHANGED_BANK));
    let fixed = ChangedReply {
        prefix: prefix(T0 + 30, ids, 1),
        query_id,
        root_slot: ROOT.0,
        root_bank_id: ROOT.1,
        reply_flags: reply_flags | REPLY_CLOSED_NOT_LISTED,
        bank_flags,
        ..ChangedReply::ZERO
    };
    encoded(|buf| {
        let mut encoder = ChangedReplyEncoder::new(buf, &fixed).unwrap();
        for index in 0..accounts {
            encoder
                .account(&ChangedAccount {
                    pubkey: [index; 32],
                    owner: OWNER,
                    lamports: 5,
                    data_len: 8,
                })
                .unwrap();
        }
        encoder.finish().unwrap()
    })
}

fn changed_config(back: u64) -> String {
    format!(
        "{}owners={}\nchanged_back={back}\n",
        accounts_config(&[A]),
        hex_key(&OWNER)
    )
}

/// The module with `changed_back`, brought to the point where the tree
/// is rebuilt at [`ROOT`] and the `GetAccounts` with id 2 is out.
fn changed_harness(back: u64) -> Harness {
    let mut h = Harness::new(&changed_config(back));
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    assert_eq!(h.fake.take().len(), 1, "GetAccounts 2");
    h
}

/// The `GetChangedAccounts` probe: asked once the mirror is settled, from
/// `changed_back` slots below the root and for the owner programs; a bank
/// named as not frozen is asked for by id once the tree has it frozen.
#[test]
fn changed_back_asks_once_settled_and_again_by_id_for_a_bank_that_was_not_frozen() {
    let mut h = changed_harness(4);
    assert_eq!(h.stats().changed_asked.get(), 0, "not settled yet");
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(2, ROOT, &[A], T0 + 3));
    assert!(h.settled());
    assert_eq!(
        h.fake.take(),
        vec![Sent::GetChanged {
            id: 3,
            scope: ChangedScope::FromSlot(ROOT.0 - 4),
            owners: vec![OWNER],
        }]
    );
    // Asked once for this subscription, however often it is polled.
    h.tick();
    assert_eq!(h.fake.take(), vec![]);

    // The root with 60 accounts in two records, then a bank that still
    // stores. A reply to another id is not this module's.
    let next = (11, 101);
    let rooted = Some((ROOT, CHANGED_ROOTED));
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &changed_reply(3, rooted, 50, REPLY_MORE),
    );
    h.feed(K, KIND_CHANGED_REPLY, &changed_reply(77, rooted, 9, 0));
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &changed_reply(3, rooted, 10, REPLY_MORE),
    );
    assert_eq!(h.stats().changed_complete.get(), 0);
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &changed_reply(3, Some((next, CHANGED_NOT_FROZEN)), 0, 0),
    );
    let stats = h.stats();
    assert_eq!(stats.foreign_replies.get(), 1);
    assert_eq!(
        (
            stats.changed_asked.get(),
            stats.changed_by_id.get(),
            stats.changed_complete.get(),
            stats.changed_banks.get(),
            stats.changed_rooted.get(),
            stats.changed_not_frozen.get(),
            stats.changed_accounts.get(),
        ),
        (1, 0, 1, 2, 1, 1, 60)
    );
    assert_eq!(
        stats.records[usize::from(KIND_CHANGED_REPLY)].get(),
        4,
        "by kind"
    );
    assert!(h.settled(), "the probe changes nothing of the mirror");

    // The tree does not know the bank, then has it live: not asked yet.
    h.tick();
    h.feed(
        RING_EVENTS,
        KIND_BANK_EVENT,
        &bank_event(BankEventKind::Created, next, ROOT, T0 + 40),
    );
    h.tick();
    assert_eq!(h.fake.take(), vec![]);
    h.feed(
        RING_EVENTS,
        KIND_BANK_EVENT,
        &bank_event(BankEventKind::Frozen, next, ROOT, T0 + 41),
    );
    assert_eq!(
        h.fake.take(),
        vec![Sent::GetChanged {
            id: 4,
            scope: ChangedScope::Bank {
                slot: next.0,
                bank_id: next.1,
            },
            owners: vec![OWNER],
        }]
    );
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &changed_reply(4, Some((next, 0)), 2, 0),
    );
    let stats = h.stats();
    assert_eq!(
        (
            stats.changed_asked.get(),
            stats.changed_by_id.get(),
            stats.changed_complete.get(),
            stats.changed_banks.get(),
            stats.changed_not_frozen.get(),
            stats.changed_accounts.get(),
        ),
        (1, 1, 2, 3, 1, 62)
    );
    h.tick();
    assert_eq!(h.fake.take(), vec![]);
    assert_eq!(h.stats().changed_timeouts.get(), 0);
    assert_eq!(h.stats().parse_errors.get(), 0);
}

/// A `CHANGED_REPLY` record carries no index, so a `LOSS` on the reply ring
/// while a reply is open is the only sign that a record of it is missing.
/// The reply then counts as aborted, also when its last record still
/// arrives, and the request is sent again (review of B2, point P3-1).
#[test]
fn a_loss_on_the_reply_ring_during_a_changed_reply_leaves_it_incomplete() {
    let mut h = changed_harness(4);
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(2, ROOT, &[A], T0 + 3));
    let from_slot = |id| Sent::GetChanged {
        id,
        scope: ChangedScope::FromSlot(ROOT.0 - 4),
        owners: vec![OWNER],
    };
    assert_eq!(h.fake.take(), vec![from_slot(3)]);
    let rooted = Some((ROOT, CHANGED_ROOTED));
    let next = (11, 101);
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &changed_reply(3, rooted, 50, REPLY_MORE),
    );
    // A record of the reply is lost; its last record still arrives.
    h.feed(K, KIND_LOSS, &loss(K, T0 + 31));
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &changed_reply(3, Some((next, 0)), 2, 0),
    );
    let stats = h.stats();
    assert_eq!(
        (
            stats.changed_complete.get(),
            stats.changed_aborted.get(),
            stats.foreign_replies.get(),
        ),
        (0, 1, 1),
        "a reply with a record missing is not complete"
    );
    // Asked again from the slot, under a new id, and that one is whole.
    assert_eq!(h.fake.take(), vec![from_slot(4)]);
    h.feed(K, KIND_CHANGED_REPLY, &changed_reply(4, rooted, 3, 0));
    assert_eq!(h.stats().changed_complete.get(), 1);
    assert_eq!(h.stats().changed_asked.get(), 2);

    // The same for a request by id: the bank is asked for again.
    let mut h = changed_harness(4);
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(2, ROOT, &[A], T0 + 3));
    h.fake.take();
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &changed_reply(3, Some((next, CHANGED_NOT_FROZEN)), 0, 0),
    );
    h.feed(
        RING_EVENTS,
        KIND_BANK_EVENT,
        &bank_event(BankEventKind::Created, next, ROOT, T0 + 40),
    );
    h.feed(
        RING_EVENTS,
        KIND_BANK_EVENT,
        &bank_event(BankEventKind::Frozen, next, ROOT, T0 + 41),
    );
    let by_id = |id| Sent::GetChanged {
        id,
        scope: ChangedScope::Bank {
            slot: next.0,
            bank_id: next.1,
        },
        owners: vec![OWNER],
    };
    assert_eq!(h.fake.take(), vec![by_id(4)]);
    h.feed(K, KIND_LOSS, &loss(K, T0 + 42));
    assert_eq!(h.fake.take(), vec![by_id(5)]);
    assert_eq!(h.stats().changed_aborted.get(), 1);
    assert_eq!(h.stats().changed_complete.get(), 1, "the one from the slot");
}

/// Another test of the same: the record of another bank
/// is lost between the first record and the last.
#[test]
fn review_loss_in_a_changed_reply() {
    let mut h = changed_harness(4);
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(2, ROOT, &[A], T0 + 3));
    h.fake.take();
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &changed_reply(3, Some((ROOT, CHANGED_ROOTED)), 50, REPLY_MORE),
    );
    // The record of another bank is lost here.
    h.feed(K, KIND_LOSS, &loss(K, T0 + 20));
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &changed_reply(3, Some(((12, 102), 0)), 1, 0),
    );
    assert_eq!(h.stats().changed_complete.get(), 0, "counted as complete");
}

/// A reply that is not available is counted as that, makes the probe
/// incomplete and is not asked again. One that never comes is given up
/// after the query timeout and asked for again.
#[test]
fn changed_back_counts_a_reply_that_is_not_available_and_one_that_never_comes() {
    let mut h = changed_harness(0);
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(2, ROOT, &[A], T0 + 3));
    assert_eq!(
        h.fake.take(),
        vec![Sent::GetChanged {
            id: 3,
            scope: ChangedScope::FromSlot(ROOT.0),
            owners: vec![OWNER],
        }]
    );
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &changed_reply(3, None, 0, REPLY_NOT_AVAILABLE),
    );
    let stats = h.stats();
    assert_eq!(
        (
            stats.changed_not_available.get(),
            stats.changed_complete.get(),
            stats.changed_banks.get()
        ),
        (1, 0, 0)
    );
    assert_eq!(stats.changed_incomplete.get(), 1);
    h.tick();
    assert_eq!(h.fake.take(), vec![]);

    let mut h = changed_harness(1_000);
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(2, ROOT, &[A], T0 + 3));
    assert_eq!(
        h.fake.take(),
        vec![Sent::GetChanged {
            id: 3,
            // Not below slot 0.
            scope: ChangedScope::FromSlot(0),
            owners: vec![OWNER],
        }]
    );
    h.fake.advance(QUERY_TIMEOUT_NS);
    h.tick();
    assert_eq!(h.stats().changed_timeouts.get(), 1);
    // Its late reply is nobody's.
    h.feed(K, KIND_CHANGED_REPLY, &changed_reply(3, None, 0, 0));
    assert_eq!(h.stats().foreign_replies.get(), 1);
    assert_eq!(h.stats().changed_complete.get(), 0);
    // The request that got no reply is made again, under a new id.
    h.fake.advance(BACKOFF_MAX_NS);
    h.tick();
    assert_eq!(
        h.fake.take(),
        vec![Sent::GetChanged {
            id: 4,
            scope: ChangedScope::FromSlot(0),
            owners: vec![OWNER],
        }]
    );
    assert_eq!(h.stats().changed_incomplete.get(), 0);
}

// ---- No bank is lost without a word (ruling for C, on the probe) ------
//
// A bank that still needs an answer leaves the list of the probe only
// when its reply ended whole. In every other case it stays in the list or
// goes back to it, or the probe says that it is incomplete.

/// The probe settled, with its request from the slot (id 3) out.
fn asked_from_slot() -> Harness {
    let mut h = changed_harness(4);
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(2, ROOT, &[A], T0 + 3));
    assert_eq!(h.fake.take().len(), 1, "GetChangedAccounts 3");
    h
}

/// A whole reply to `id` that names each of `banks` as not frozen.
fn name_not_frozen(h: &mut Harness, id: u64, banks: &[(u64, u64)]) {
    for (at, bank) in banks.iter().enumerate() {
        let more = if at + 1 < banks.len() { REPLY_MORE } else { 0 };
        h.feed(
            K,
            KIND_CHANGED_REPLY,
            &changed_reply(id, Some((*bank, CHANGED_NOT_FROZEN)), 0, more),
        );
    }
}

/// The feed reports `bank`, a child of the root, as created and frozen.
fn freeze(h: &mut Harness, bank: (u64, u64)) {
    for kind in [BankEventKind::Created, BankEventKind::Frozen] {
        h.feed(
            RING_EVENTS,
            KIND_BANK_EVENT,
            &bank_event(kind, bank, ROOT, T0 + 40),
        );
    }
}

fn asked_by_id(id: u64, bank: (u64, u64)) -> Sent {
    Sent::GetChanged {
        id,
        scope: ChangedScope::Bank {
            slot: bank.0,
            bank_id: bank.1,
        },
        owners: vec![OWNER],
    }
}

fn many_banks(count: u64) -> Vec<(u64, u64)> {
    (0..count).map(|n| (11 + n, 101 + n)).collect()
}

/// Path: a reply names a bank as not frozen and the list is full. The
/// list does not grow; the probe is incomplete.
#[test]
fn a_bank_named_as_not_frozen_with_the_list_full_makes_the_probe_incomplete() {
    let mut h = asked_from_slot();
    name_not_frozen(&mut h, 3, &many_banks(64));
    assert_eq!(h.module.mirror().changed_pending().len(), 64);
    assert_eq!(h.stats().changed_incomplete.get(), 0);

    let mut h = asked_from_slot();
    name_not_frozen(&mut h, 3, &many_banks(65));
    assert_eq!(h.module.mirror().changed_pending().len(), 64);
    assert_eq!(h.stats().changed_incomplete.get(), 1);
    let mut previous = crate::stats::Snapshot::default();
    let report = h.stats().report(Duration::from_secs(1), &mut previous);
    assert!(report.iter().any(|line| {
        line.starts_with("placeholder: changed ") && line.ends_with(" incomplete=1")
    }));
}

/// Path: a `LOSS` on the reply ring ends a request by id and the bank
/// finds the list full when it goes back. The probe is incomplete.
#[test]
fn a_lost_reply_whose_bank_finds_the_list_full_makes_the_probe_incomplete() {
    let mut h = asked_from_slot();
    let banks = many_banks(64);
    name_not_frozen(&mut h, 3, &banks);
    freeze(&mut h, banks[0]);
    assert_eq!(h.fake.take(), vec![asked_by_id(4, banks[0])]);
    assert_eq!(h.module.mirror().changed_pending().len(), 63);
    // Its reply begins with another bank that is not frozen, which takes
    // the last place, and then a record of it is lost.
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &changed_reply(4, Some(((500, 900), CHANGED_NOT_FROZEN)), 0, REPLY_MORE),
    );
    assert_eq!(h.stats().changed_incomplete.get(), 0);
    h.feed(K, KIND_LOSS, &loss(K, T0 + 50));
    assert_eq!(h.module.mirror().changed_pending().len(), 64);
    assert!(!h.module.mirror().changed_pending().contains(&banks[0]));
    assert_eq!(h.stats().changed_incomplete.get(), 1);
}

/// Path: the bank is ready to be asked for and no query id is left. It
/// stays in the list, and the probe is incomplete.
#[test]
fn a_bank_stays_kept_when_no_query_id_is_left() {
    let mut h = asked_from_slot();
    let bank = (11, 101);
    name_not_frozen(&mut h, 3, &[bank]);
    h.module.mirror_mut().set_last_query_id(u64::MAX);
    freeze(&mut h, bank);
    assert_eq!(h.fake.take(), vec![], "no request with a reused id");
    assert_eq!(h.stats().ids_exhausted.get(), 1);
    assert_eq!(h.module.mirror().changed_pending(), &[bank]);
    assert_eq!(h.stats().changed_incomplete.get(), 1);
}

/// Path: a reply ends as `ABORTED`. The request is made again, by id and
/// from the slot; after the third in a row the probe is incomplete and
/// does not ask a fourth time.
#[test]
fn an_aborted_reply_is_asked_for_again_up_to_three_times() {
    let mut h = asked_from_slot();
    let bank = (11, 101);
    name_not_frozen(&mut h, 3, &[bank]);
    freeze(&mut h, bank);
    assert_eq!(h.fake.take(), vec![asked_by_id(4, bank)]);
    for id in [4, 5] {
        h.feed(
            K,
            KIND_CHANGED_REPLY,
            &changed_reply(id, Some((bank, 0)), 1, REPLY_ABORTED),
        );
        assert_eq!(h.module.mirror().changed_pending(), &[bank]);
        h.tick();
        assert_eq!(h.fake.take(), vec![], "not before the backoff");
        h.fake.advance(BACKOFF_MAX_NS);
        h.tick();
        assert_eq!(h.fake.take(), vec![asked_by_id(id + 1, bank)]);
        assert_eq!(h.stats().changed_incomplete.get(), 0);
    }
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &changed_reply(6, Some((bank, 0)), 1, REPLY_ABORTED),
    );
    assert_eq!(h.stats().changed_aborted.get(), 3);
    assert_eq!(h.stats().changed_incomplete.get(), 1);
    h.fake.advance(BACKOFF_MAX_NS);
    h.tick();
    assert_eq!(h.fake.take(), vec![]);

    // From the slot: asked again, and a whole reply ends the count.
    let mut h = asked_from_slot();
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &changed_reply(3, Some((ROOT, CHANGED_ROOTED)), 4, REPLY_ABORTED),
    );
    h.fake.advance(BACKOFF_MAX_NS);
    h.tick();
    assert_eq!(
        h.fake.take(),
        vec![Sent::GetChanged {
            id: 4,
            scope: ChangedScope::FromSlot(ROOT.0 - 4),
            owners: vec![OWNER],
        }]
    );
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &changed_reply(4, Some((ROOT, CHANGED_ROOTED)), 4, 0),
    );
    assert_eq!(h.stats().changed_complete.get(), 1);
    assert_eq!(h.stats().changed_incomplete.get(), 0);
}

/// Path: a request by id gets no reply in time. The bank goes back to the
/// list and is asked for again.
#[test]
fn a_request_by_id_that_times_out_is_made_again() {
    let mut h = asked_from_slot();
    let bank = (11, 101);
    name_not_frozen(&mut h, 3, &[bank]);
    freeze(&mut h, bank);
    assert_eq!(h.fake.take(), vec![asked_by_id(4, bank)]);
    assert_eq!(h.module.mirror().changed_pending(), &[]);
    h.fake.advance(QUERY_TIMEOUT_NS);
    h.tick();
    assert_eq!(h.stats().changed_timeouts.get(), 1);
    assert_eq!(h.module.mirror().changed_pending(), &[bank]);
    h.fake.advance(BACKOFF_MAX_NS);
    h.tick();
    assert_eq!(h.fake.take(), vec![asked_by_id(5, bank)]);
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &changed_reply(5, Some((bank, 0)), 2, 0),
    );
    assert_eq!(h.module.mirror().changed_pending(), &[]);
    assert_eq!(h.stats().changed_incomplete.get(), 0);
    h.fake.advance(BACKOFF_MAX_NS);
    h.tick();
    assert_eq!(h.fake.take(), vec![]);
}

/// A check for C: a bank is kept once, however often it is
/// named, since every extra request costs one of the ten per second.
#[test]
fn a_bank_named_more_than_once_is_kept_and_asked_for_once() {
    let mut h = asked_from_slot();
    let (first, second) = ((11, 101), (12, 102));
    name_not_frozen(&mut h, 3, &[first, second, first, second, first]);
    assert_eq!(h.module.mirror().changed_pending(), &[first, second]);
    freeze(&mut h, first);
    assert_eq!(h.fake.take(), vec![asked_by_id(4, first)]);
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &changed_reply(4, Some((first, 0)), 1, 0),
    );
    h.tick();
    assert_eq!(h.fake.take(), vec![], "the second one is not frozen yet");
    assert_eq!(h.module.mirror().changed_pending(), &[second]);
}

/// Acceptance test g of the pool cache design, B2, the module's side: in a
/// session without the request (-4 from this runner, -2 from one built
/// before the request existed) the module stops asking for changed
/// accounts, says so once, and goes on reading accounts as before.
#[test]
fn changed_back_ends_in_a_session_that_has_no_such_request() {
    for status in [MEV_UNAVAILABLE, MEV_INVALID] {
        let mut h = changed_harness(4);
        h.fake.query_status.store(status, Ordering::SeqCst);
        h.feed(K, KIND_QUERY_REPLY, &accounts_reply(2, ROOT, &[A], T0 + 3));
        assert!(h.settled());
        assert!(
            matches!(&h.fake.take()[..], [Sent::GetChanged { id: 3, .. }]),
            "status {status}"
        );
        h.fake.query_status.store(0, Ordering::SeqCst);
        let stats = h.stats();
        assert_eq!(stats.changed_unavailable.get(), 1);
        assert_eq!(stats.changed_asked.get(), 0);
        assert_eq!(stats.queries_refused.get(), 0);
        let said = |h: &Harness| {
            h.fake
                .logs()
                .iter()
                .filter(|line| line.contains("GetChangedAccounts is not available"))
                .count()
        };
        assert_eq!(said(&h), 1);
        // No further attempt, also after every back-off.
        h.fake.advance(BACKOFF_MAX_NS);
        h.tick();
        assert_eq!(h.fake.take(), vec![]);
        // The other queries go on: an account loss is read again.
        let b11 = (11, 101);
        h.event(BankEventKind::Created, b11, ROOT, T0 + 10);
        h.feed(POOL, KIND_LOSS, &loss(POOL, T0 + 20));
        h.event(BankEventKind::Frozen, b11, ROOT, T0 + 21);
        let read = h.answer_all(|_, _| Some(&[1; 8]));
        assert_eq!(read, vec![(b11, vec![A])]);
        h.event(BankEventKind::Rooted, b11, ROOT, T0 + 22);
        assert!(h.settled());
        assert_eq!(h.fake.take(), vec![]);
        assert_eq!(said(&h), 1);
        assert_eq!(h.stats().queries_unavailable.get(), 0);
    }
}

#[test]
fn an_unanswered_query_times_out_and_is_retried_with_a_new_id() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    assert_eq!(h.fake.take().len(), 1, "GetAccounts 2");
    h.fake.advance(QUERY_TIMEOUT_NS);
    h.tick();
    assert_eq!(h.fake.take(), vec![], "backing off");
    assert_eq!(h.stats().query_timeouts.get(), 1);
    h.fake.advance(BACKOFF_MIN_NS);
    h.tick();
    assert_eq!(
        h.fake.take(),
        vec![Sent::GetAccounts {
            id: 3,
            bank: ROOT,
            keys: vec![A],
        }]
    );
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(2, ROOT, &[A], T0 + 3));
    assert!(!h.settled(), "a given-up query does not count");
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(3, ROOT, &[A], T0 + 4));
    assert!(h.settled());
}

#[test]
fn activation_timeout_and_rebarrier_send_new_versions_and_stale_activations_are_ignored() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.fake.take();
    h.fake.advance(ACTIVATION_TIMEOUT_NS);
    h.tick();
    let sent = h.fake.take();
    assert!(
        matches!(&sent[..], [Sent::Subscribe { version: 2, .. }]),
        "{sent:?}"
    );
    assert_eq!(h.stats().activation_timeouts.get(), 1);
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    assert_eq!(h.stats().stale_activations.get(), 1);
    assert_eq!(h.module.mirror().subscription(), (Some(2), false));
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(2, T0 + 2),
    );
    assert_eq!(h.module.mirror().subscription(), (Some(2), true));
    // GetBanks 1 timed out meanwhile and is retried after its backoff.
    assert_eq!(h.stats().query_timeouts.get(), 1);
    h.fake.advance(BACKOFF_MIN_NS);
    h.tick();
    assert_eq!(h.fake.take(), vec![Sent::GetBanks(2)]);
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(2, ROOT, T0 + 3));
    let sent = h.fake.take();
    let [Sent::GetAccounts { id, .. }] = sent[..] else {
        panic!("{sent:?}");
    };
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(id, ROOT, &[A], T0 + 4));
    assert!(h.settled());

    // A rebarrier: untrusted from the send until the new activation and
    // the baselines read after it.
    h.module.mirror_mut().request_rebarrier();
    h.tick();
    let sent = h.fake.take();
    assert!(
        matches!(&sent[..], [Sent::Subscribe { version: 3, .. }]),
        "{sent:?}"
    );
    assert!(!h.settled());
    h.tick();
    assert_eq!(h.fake.take(), vec![], "no baseline before the barrier");
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(3, T0 + 5),
    );
    let sent = h.fake.take();
    let [Sent::GetAccounts { id, .. }] = sent[..] else {
        panic!("{sent:?}");
    };
    assert!(!h.settled());
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(id, ROOT, &[A], T0 + 6));
    assert!(h.settled());
    assert_eq!(h.stats().barriers.get(), 2);
}

#[test]
fn replies_to_queries_not_pending_are_counted_and_change_nothing() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.fake.take();
    // The runner's own startup GetBanks is query 0.
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(0, ROOT, T0 + 1));
    h.feed(K, KIND_QUERY_REPLY, &accounts_reply(77, ROOT, &[A], T0 + 2));
    assert_eq!(h.stats().foreign_replies.get(), 2);
    assert_eq!(h.module.mirror().tree().root(), None);
    assert!(h.module.mirror().needs_banks());
}

#[test]
fn order_checks_are_per_ring_keep_the_max_across_loss_and_count_duplicate_commit_seqs() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.settle(&[A]);
    let status = bank_status(T0);
    let seq_regressions = |h: &Harness| h.stats().seq_regressions.get();
    h.feed_seq(10, KIND_BANK_STATUS, 5, &status);
    h.feed_seq(11, KIND_BANK_STATUS, 1, &status);
    h.feed_seq(10, KIND_BANK_STATUS, 6, &status);
    assert_eq!(seq_regressions(&h), 0, "rings are independent");
    h.feed_seq(10, KIND_BANK_STATUS, 6, &status);
    assert_eq!(seq_regressions(&h), 1);
    h.feed_seq(10, KIND_LOSS, 0, &loss(10, T0 + 20));
    assert_eq!(seq_regressions(&h), 1, "LOSS is synthesised with seq 0");
    h.feed_seq(10, KIND_BANK_STATUS, 4, &status);
    assert_eq!(seq_regressions(&h), 2, "the max survives the loss");
    h.feed_seq(10, KIND_BANK_STATUS, 9, &status);
    assert_eq!(seq_regressions(&h), 2);

    h.tx(&Tx::leader((11, 101), 30, &[A]));
    h.tx(&Tx::leader((11, 101), 31, &[A]));
    assert_eq!(h.stats().duplicate_seq.get(), 0);
    assert_eq!(h.stats().commit_seq_regressions.get(), 0);
    h.tx(&Tx::leader((11, 101), 31, &[A]));
    assert_eq!(h.stats().duplicate_seq.get(), 1);
    assert_eq!(h.stats().commit_seq_regressions.get(), 1);
}

#[test]
fn commit_seq_must_rise_per_bank_and_ring_while_cross_ring_reversal_is_legal() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.settle(&[A]);
    let regressions = |h: &Harness| h.stats().commit_seq_regressions.get();
    let reversals = |h: &Harness| h.stats().cross_ring_reversals.get();
    // Ring 5 is drained after ring 4 got ahead: legal.
    h.tx_on(4, &Tx::leader((11, 101), 30, &[A]));
    h.tx_on(5, &Tx::leader((11, 101), 25, &[A]));
    h.tx_on(5, &Tx::leader((11, 101), 26, &[A]));
    assert_eq!((regressions(&h), reversals(&h)), (0, 2));
    // On one ring, with a rising ring `seq`, a lower `commit_seq`: a
    // violation.
    h.tx_on(4, &Tx::leader((11, 101), 29, &[A]));
    assert_eq!((regressions(&h), reversals(&h)), (1, 2));
    assert_eq!(h.stats().seq_regressions.get(), 0);
    // Another bank has its own order.
    h.feed(
        RING_EVENTS,
        KIND_BANK_EVENT,
        &bank_event(BankEventKind::Created, (12, 102), ROOT, T0 + 20),
    );
    h.tx_on(4, &Tx::leader((12, 102), 1, &[A]));
    assert_eq!(regressions(&h), 1);
    // Standalone stores: `commit_seq` is reserved once per record (design
    // 5.6), so neither a repeat, even for another key, nor a step back is
    // legal. A higher one is.
    let ring = RING_STANDALONE_STORES;
    h.feed(ring, KIND_ACCOUNT_WRITE, &account_write((11, 101), 40, B));
    assert_eq!(regressions(&h), 1);
    h.feed(
        ring,
        KIND_ACCOUNT_WRITE,
        &account_write((11, 101), 40, [0xC1; 32]),
    );
    assert_eq!(regressions(&h), 2, "a shared commit_seq");
    h.feed(
        ring,
        KIND_ACCOUNT_WRITE,
        &account_write((11, 101), 39, [0xC2; 32]),
    );
    assert_eq!(regressions(&h), 3, "a step back");
    h.feed(
        ring,
        KIND_ACCOUNT_WRITE,
        &account_write((11, 101), 41, [0xC3; 32]),
    );
    assert_eq!(regressions(&h), 3);
    // The mirror keeps the highest write of A in bank 101 whatever the
    // arrival order; nothing was a duplicate.
    let mirror = h.module.mirror();
    let resolved = mirror.versions().resolve(mirror.tree(), &A, 101);
    assert_eq!(resolved.version.unwrap().commit_seq, 30);
    h.module.mirror().publish(h.stats(), T0);
    assert_eq!(h.stats().duplicate_seq.get(), 0);
    assert!(h.stats().reordered.get() >= 3);
}

#[test]
fn a_truncated_write_is_reread_once_its_bank_is_rooted() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.settle(&[A]);
    let mut tx = Tx::leader((11, 101), 30, &[A]);
    tx.truncated = true;
    h.tx(&tx);
    assert_eq!(h.fake.take(), vec![], "nothing to read until it is rooted");
    let mirror = h.module.mirror();
    assert!(!mirror.versions().resolve(mirror.tree(), &A, 101).trusted);
    for kind in [BankEventKind::Frozen, BankEventKind::Rooted] {
        h.feed(
            RING_EVENTS,
            KIND_BANK_EVENT,
            &bank_event(kind, (11, 101), ROOT, T0 + 40),
        );
    }
    assert_eq!(h.module.mirror().tree().root(), Some(101));
    let sent = h.fake.take();
    let [Sent::GetAccounts { id, .. }] = sent[..] else {
        panic!("{sent:?}");
    };
    assert!(!h.settled());
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &accounts_reply(id, (11, 101), &[A], T0 + 41),
    );
    assert!(h.settled());
    let mirror = h.module.mirror();
    assert!(mirror.versions().resolve(mirror.tree(), &A, 101).trusted);
}

#[test]
fn accounts_of_watched_owners_are_discovered_and_read_if_their_bank_is_dropped() {
    let mut h = Harness::new(&format!("owners={}\n", hex_key(&OWNER)));
    h.settle(&[]);
    let mut tx = Tx::leader((11, 101), 30, &[B]);
    tx.writes.push(([0xCC; 32], OTHER_OWNER));
    h.tx(&tx);
    assert_eq!(h.stats().watched.get(), 1);
    // The record has all of B, in a bank that is whole: nothing to read.
    let b11 = (11, 101);
    assert!(h.module.mirror().trusted_at(&[B], b11.1));
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 40);
    assert_eq!(h.fake.take(), vec![]);
    assert!(h.settled());
    // On a fork that does not have it nothing is known of B. When bank 11
    // is dropped for that fork, B is read there.
    let fork = (12, 102);
    h.event(BankEventKind::Created, fork, ROOT, T0 + 41);
    h.event(BankEventKind::Frozen, fork, ROOT, T0 + 42);
    assert_eq!(h.fake.take(), vec![]);
    h.event(BankEventKind::Rooted, fork, ROOT, T0 + 43);
    let read = h.answer_all(|_, _| None);
    assert_eq!(read, vec![(fork, vec![B])]);
}

#[test]
fn dropped_calls_back_off_closed_ones_latch_and_a_closed_handle_makes_no_calls() {
    let status = bank_status(T0);
    let feed = |module: &mut Placeholder, seq: u64| {
        module.on_record(Record {
            kind: KIND_BANK_STATUS,
            flags: 0,
            seq,
            ring_id: RING_STATUS,
            payload: &status,
        });
    };
    let start = |refusal: i32| {
        let fake = Fake::leak();
        fake.subscribe_status.store(refusal, Ordering::SeqCst);
        fake.query_status.store(refusal, Ordering::SeqCst);
        let host = fake.host();
        let config = accounts_config(&[A]);
        let module = Placeholder::with_source(
            host.clone(),
            Config::parse(config.as_bytes()).unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(fake.take().len(), 2, "one subscribe, one GetBanks");
        (fake, host, module)
    };

    // Transient: one retry of each per backoff period.
    let (fake, host, mut module) = start(MEV_DROPPED);
    for seq in 1..=100 {
        feed(&mut module, seq);
    }
    assert_eq!(fake.take(), vec![]);
    fake.advance(BACKOFF_MIN_NS);
    feed(&mut module, 101);
    assert_eq!(fake.take().len(), 2, "one retry of each");
    assert_eq!(module.stats().subscribes_refused.get(), 2);
    assert_eq!(module.stats().subscribe_unavailable.get(), 0);

    // A closed handle makes no call at all.
    host.close();
    fake.advance(BACKOFF_MAX_NS);
    for seq in 102..110 {
        feed(&mut module, seq);
    }
    assert_eq!(fake.take(), vec![]);

    // Closed (-3): never again from this instance.
    let (fake, _host, mut module) = start(MEV_CLOSED);
    for seq in 1..=10 {
        fake.advance(BACKOFF_MAX_NS);
        feed(&mut module, seq);
    }
    assert_eq!(fake.take(), vec![]);
    assert_eq!(module.stats().subscribe_unavailable.get(), 1);
    assert_eq!(module.stats().queries_unavailable.get(), 1);
    assert_eq!(module.stats().subscribes_refused.get(), 1);
}

#[test]
fn the_reporter_reports_while_idle_and_stops_promptly() {
    let fake = Fake::leak();
    let stats = Arc::new(Stats::default());
    stats.records[1].set(3);
    let reporter =
        Reporter::spawn(fake.host(), Arc::clone(&stats), Duration::from_millis(20)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let reports = || {
        fake.logs()
            .iter()
            .filter(|line| line.starts_with("placeholder: up="))
            .count()
    };
    while reports() < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(reports() >= 2);
    assert!(
        fake.logs()
            .iter()
            .any(|line| line.contains(" tx_commit=3 "))
    );
    let start = Instant::now();
    drop(reporter);
    assert!(start.elapsed() < Duration::from_secs(1));
    let after = fake.logs().len();
    std::thread::sleep(Duration::from_millis(60));
    assert_eq!(fake.logs().len(), after);
}

#[test]
fn hang_after_holds_later_callbacks_until_released_and_drop_is_prompt() {
    let mut h = Harness::new("hang_after=2\n");
    h.tick();
    h.tick();
    let stats = Arc::clone(h.module.stats());
    let release = h.module.hang_release();
    let feeder = std::thread::spawn(move || {
        h.tick();
        h
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while stats.hung.get() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(stats.hung.get(), 1);
    assert_eq!(stats.records[usize::from(KIND_BANK_STATUS)].get(), 2);
    release.release();
    let h = feeder.join().unwrap();
    assert_eq!(stats.hung.get(), 0);
    assert_eq!(stats.records[usize::from(KIND_BANK_STATUS)].get(), 3);
    let start = Instant::now();
    drop(h);
    assert!(start.elapsed() < Duration::from_secs(1));
}

/// Design 28.2 item 5 through `on_record`: unknown kinds count as
/// `unknown` and are not parsed; a known body is processed with trailing
/// bytes ignored and counted unless they are this version's zero padding;
/// a broken known body is a parse error.
#[test]
fn unknown_kinds_and_ignored_trailing_bytes_are_counted_and_known_bodies_still_processed() {
    let mut h = Harness::new(&accounts_config(&[A]));
    let sent = h.fake.take();
    assert!(
        matches!(
            &sent[..],
            [Sent::Subscribe { version: 1, .. }, Sent::GetBanks(1)]
        ),
        "{sent:?}"
    );

    // Unknown kinds, also empty and shorter than any prefix: counted, never
    // parsed, no latency sample, no host call.
    for (kind, payload) in [
        (0x7777, Vec::new()),
        (0x7777, vec![1, 2, 3]),
        (14, vec![0xFF; 48]),
    ] {
        h.feed(POOL, kind, &payload);
    }
    let stats = h.stats();
    assert_eq!(stats.records[0].get(), 3);
    assert_eq!(stats.ignored_trailing.get(), 0);
    assert_eq!(stats.parse_errors.get(), 0);
    assert_eq!(stats.latency.snapshot().count(), 0);
    assert_eq!(h.fake.take(), vec![]);

    // `SUBSCRIPTION_ACTIVE` is 40 bytes: 8 bytes of padding allowed. Each
    // is for a version not sent, so the mirror counts it as stale: proof
    // that the record was processed.
    let body = {
        let record = SubscriptionActive {
            prefix: prefix(T0 + 1, (0, 0), 0),
            sub_version: 99,
        };
        let mut buf = vec![0u8; 64];
        let len = record.encode(&mut buf).unwrap();
        buf.truncate(len);
        buf
    };
    assert_eq!(body.len(), 40);
    let with = |tail: &[u8]| [&body[..], tail].concat();
    let mut dirty = with(&[0; 8]);
    dirty[47] = 1;
    let mut appended = with(&[0; 8]);
    appended.extend_from_slice(&[0xAB; 16]);
    for (payload, ignored) in [
        (with(&[0; 8]), 0),
        (body.clone(), 0),
        (dirty, 1),
        (with(&[0; 24]), 2),
        (appended, 3),
    ] {
        h.feed(RING_STATUS, KIND_SUBSCRIPTION_ACTIVE, &payload);
        assert_eq!(h.stats().ignored_trailing.get(), ignored, "{payload:?}");
    }
    // Record flag bits this version does not assign are not looked at.
    let seq = h.seq[&RING_STATUS] + 1;
    h.seq.insert(RING_STATUS, seq);
    h.module.on_record(Record {
        kind: KIND_SUBSCRIPTION_ACTIVE,
        flags: 0xFFFF,
        seq,
        ring_id: RING_STATUS,
        payload: &with(&[0; 8]),
    });
    let stats = h.stats();
    assert_eq!(stats.stale_activations.get(), 6);
    assert_eq!(stats.latency.snapshot().count(), 6);
    assert_eq!(stats.ignored_trailing.get(), 3);
    assert_eq!(stats.parse_errors.get(), 0);

    // A truncated known body is a parse error, not ignored trailing bytes.
    h.feed(RING_STATUS, KIND_SUBSCRIPTION_ACTIVE, &body[..39]);
    let stats = h.stats();
    assert_eq!(stats.parse_errors.get(), 1);
    assert_eq!(stats.stale_activations.get(), 6);
    assert_eq!(stats.ignored_trailing.get(), 3);
    assert_eq!(stats.records[0].get(), 3);
    assert_eq!(
        stats.records[usize::from(KIND_SUBSCRIPTION_ACTIVE)].get(),
        7
    );
}

/// The final summary ends with the three feed-reading counters, each its
/// own value, after a periodic report that showed them clean: one unknown
/// kind, two records with appended bytes, three truncated bodies, all
/// through `on_record`. The fields before them are unchanged.
#[test]
fn final_summary_ends_with_unknown_ignored_trailing_and_parse_errors() {
    let mut h = Harness::new(&accounts_config(&[A]));
    // A fixed body without end padding: any appended byte is trailing.
    let body = bank_status(T0 + 1);
    // A clean record, then a clean periodic report and summary.
    h.feed(RING_STATUS, KIND_BANK_STATUS, &body);
    let mut previous = crate::stats::Snapshot::default();
    let report = h.stats().report(Duration::from_secs(1), &mut previous);
    assert!(report[0].contains(" unknown=0 "), "{}", report[0]);
    assert!(
        report[0].ends_with(" ignored_trailing=0 parse_errors=0"),
        "{}",
        report[0]
    );
    let clean = h.stats().summary();
    assert!(
        clean.ends_with(" unknown=0 ignored_trailing=0 parse_errors=0"),
        "{clean}"
    );

    h.feed(POOL, 0x7777, &[1, 2, 3]);
    let appended = [&body[..], &[0xAB; 16][..]].concat();
    for _ in 0..2 {
        h.feed(RING_STATUS, KIND_BANK_STATUS, &appended);
    }
    for _ in 0..3 {
        h.feed(RING_STATUS, KIND_BANK_STATUS, &body[..body.len() - 1]);
    }
    let stats = h.stats();
    assert_eq!(stats.records[0].get(), 1);
    assert_eq!(stats.ignored_trailing.get(), 2);
    assert_eq!(stats.parse_errors.get(), 3);
    assert_eq!(
        stats.summary(),
        format!(
            "placeholder: final records=7 loss_events=0 commit_seq_regressions=0 duplicate_seq=0 \
             seq_regressions=0 injected=0 queries_unavailable={} unknown=1 ignored_trailing=2 \
             parse_errors=3",
            stats.queries_unavailable.get()
        )
    );
    assert!(stats.summary().len() < 512);
}

/// A `TX_COMMIT` with an extension section of a kind no version assigns
/// is read by both readings; trailing bytes after it are ignored, while a
/// section that breaks the record's tiling is still a parse error.
#[test]
fn unknown_tx_extensions_are_skipped_and_still_checked() {
    let mut h = Harness::with_source(&echo_config());
    h.settle(&[A]);
    let ext = |commit_seq| {
        let mut tx = Tx::leader((11, 101), commit_seq, &[A]);
        tx.ext = vec![(0x5A5A, vec![9; 5])];
        tx.encode()
    };

    let clean = ext(20);
    let strict = mev_api::wire::FeedRecord::parse_exact(KIND_TX_COMMIT, &clean).unwrap();
    let mev_api::wire::FeedRecord::TxCommit(view) = strict else {
        unreachable!()
    };
    let sections: Vec<_> = view
        .ext_sections()
        .map(|section| (section.section_kind, section.data.to_vec()))
        .collect();
    assert_eq!(sections, vec![(0x5A5A, vec![9; 5])]);
    h.feed(POOL, KIND_TX_COMMIT, &clean);

    let mut appended = ext(21);
    appended.extend_from_slice(&[0xCD; 16]);
    h.feed(POOL, KIND_TX_COMMIT, &appended);
    assert_eq!(h.injects().len(), 2, "both transactions were processed");
    assert_eq!(h.stats().ignored_trailing.get(), 1);
    assert_eq!(h.stats().parse_errors.get(), 0);

    // The section claims 9 bytes: it no longer tiles `ext_len`.
    let mut broken = ext(22);
    let header = [0x5A, 0x5A, 0, 0, 5, 0, 0, 0];
    let at = broken
        .windows(header.len())
        .position(|window| window == header)
        .unwrap();
    broken[at + 4] = 9;
    h.feed(POOL, KIND_TX_COMMIT, &broken);
    assert_eq!(h.injects(), vec![]);
    let stats = h.stats();
    assert_eq!(stats.parse_errors.get(), 1);
    assert_eq!(stats.ignored_trailing.get(), 1);
    assert_eq!(stats.records[0].get(), 0);
    assert_eq!(stats.echo_injected.get(), 2);
}

#[test]
fn latency_ends_at_callback_entry_and_future_timestamps_are_not_samples() {
    // No reporter; the first callback is held while the clock moves on.
    let mut h = Harness::new("hang_after=0\nstats_secs=0\n");
    let fake = h.fake;
    let stats = Arc::clone(h.module.stats());
    let release = h.module.hang_release();
    let publish_ns = fake.now.load(Ordering::SeqCst) - 1_000;
    let feeder = std::thread::spawn(move || {
        h.feed(RING_STATUS, KIND_BANK_STATUS, &bank_status(publish_ns));
        h
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while stats.hung.get() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(stats.hung.get(), 1);
    fake.advance(1_000_000_000);
    release.release();
    let mut h = feeder.join().unwrap();
    let latency = stats.latency.snapshot();
    assert_eq!(latency.count(), 1);
    assert_eq!(latency.max, 1_000, "the held second is not transit");

    let now = fake.now.load(Ordering::SeqCst);
    h.feed(RING_STATUS, KIND_BANK_STATUS, &bank_status(now + 5));
    assert_eq!(stats.latency_future.get(), 1);
    assert_eq!(stats.latency.snapshot().count(), 1);
}

#[test]
fn burn_us_spends_the_time_inside_the_callback() {
    let mut h = Harness::new("burn_us=3000\n");
    let start = Instant::now();
    h.tick();
    assert!(start.elapsed() >= Duration::from_micros(3000));
}

#[test]
fn exported_symbols_create_feed_and_destroy() {
    let fake = Fake::leak();
    let table = fake.table();
    assert_eq!(crate::mev_abi_version(), MEV_ABI_VERSION);
    // The optional export: the package's name and version.
    let info = crate::mev_module_info();
    // SAFETY: views of two string literals of this library.
    let (name, version) = unsafe {
        (
            core::slice::from_raw_parts(info.name, info.name_len),
            core::slice::from_raw_parts(info.version, info.version_len),
        )
    };
    assert_eq!(name, env!("CARGO_PKG_NAME").as_bytes());
    assert_eq!(version, env!("CARGO_PKG_VERSION").as_bytes());

    let bad = b"echo=1";
    // SAFETY: a complete table and a readable configuration.
    let instance = unsafe { crate::mev_create(&table, bad.as_ptr(), bad.len()) };
    assert!(instance.is_null());
    assert!(
        fake.logs()
            .iter()
            .any(|line| line.contains("unknown configuration key"))
    );

    let good = format!("{}stats_secs=1\n", accounts_config(&[A]));
    // SAFETY: as above.
    let instance = unsafe { crate::mev_create(&table, good.as_ptr(), good.len()) };
    assert!(!instance.is_null());
    assert_eq!(fake.take().len(), 2);
    let payload = activation(1, T0 + 1);
    // SAFETY: a live instance and a private payload.
    unsafe {
        crate::mev_on_record(
            instance,
            KIND_SUBSCRIPTION_ACTIVE,
            0,
            1,
            RING_STATUS,
            payload.as_ptr(),
            payload.len(),
        );
    }
    let start = Instant::now();
    // SAFETY: destroyed once, nothing runs on it concurrently.
    unsafe { crate::mev_destroy(instance) };
    assert!(start.elapsed() < Duration::from_secs(1));
    let logs = fake.logs().len();
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!(fake.logs().len(), logs, "the reporter is gone");
    assert_eq!(fake.take(), vec![]);
}

// ------------------------------------------------------------- pool cache

const C: Pubkey = [0xC3; 32];
/// The ring id of records the runner makes itself.
const NO_RING: u32 = u32::MAX;

/// A directory for one cache file, removed with the test.
struct CacheFile(std::path::PathBuf);

impl CacheFile {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mev-placeholder-cache-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> std::path::PathBuf {
        self.0.join("pools")
    }
}

impl Drop for CacheFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What a cache file holds: slot and bytes by key.
type FileEntries = BTreeMap<Pubkey, (u64, Vec<u8>)>;
/// A `GetChangedAccounts` the module sent: its id and scope.
type AskedChanged = (u64, ChangedScope);
/// A `GetAccounts` the module sent: its id and keys.
type AskedAccounts = (u64, Vec<Pubkey>);

fn cache_config(file: &CacheFile, extra: &str) -> String {
    let fixed = "cache_entries=16\ncache_bytes=4096\ncache_label=test\nstats_secs=0";
    format!(
        "owners={}\ncache={}\n{fixed}\n{extra}",
        hex_key(&OWNER),
        file.path().display()
    )
}

/// A commit record of `bank` with one write.
fn commit_with(bank: (u64, u64), commit_seq: u64, write: &AccountWrite, data: &[u8]) -> Vec<u8> {
    let mut signature = [0u8; 64];
    signature[..8].copy_from_slice(&commit_seq.to_le_bytes());
    signature[8..16].copy_from_slice(&bank.1.to_le_bytes());
    let fixed = TxCommit {
        prefix: prefix(T0 + 500, bank, commit_seq),
        signature,
        tx_flags: Origin::LeaderBanking.to_wire(),
        ..TxCommit::ZERO
    };
    let body = TxBody {
        num_signers: 1,
        num_static_keys: 2,
        ..TxBody::ZERO
    };
    encoded(|buf| {
        let mut encoder = TxCommitEncoder::new(buf, &fixed).unwrap();
        encoder
            .body(&body, |body| {
                body.key(&PAYER, true)?;
                body.key(&write.pubkey, true)
            })
            .unwrap();
        encoder.write(write, data).unwrap();
        encoder.finish().unwrap()
    })
}

/// A commit record of `bank` with at most one write and the given flags:
/// its list of writes cut, or its body omitted.
fn commit_record(
    bank: (u64, u64),
    seq: u64,
    write: Option<(&AccountWrite, &[u8])>,
    flags: u8,
) -> Vec<u8> {
    let mut signature = [0u8; 64];
    signature[..8].copy_from_slice(&seq.to_le_bytes());
    signature[8..16].copy_from_slice(&bank.1.to_le_bytes());
    let fixed = TxCommit {
        prefix: prefix(T0 + 500, bank, seq),
        signature,
        tx_flags: Origin::LeaderBanking.to_wire() | flags,
        ..TxCommit::ZERO
    };
    let body = TxBody {
        num_signers: 1,
        num_static_keys: 1,
        ..TxBody::ZERO
    };
    encoded(|buf| {
        let mut encoder = TxCommitEncoder::new(buf, &fixed).unwrap();
        if flags & TX_BODY_OMITTED == 0 {
            encoder.body(&body, |body| body.key(&PAYER, true)).unwrap();
        }
        if let Some((write, data)) = write {
            encoder.write(write, data).unwrap();
        }
        encoder.finish().unwrap()
    })
}

/// A commit of `bank` that stores `key`, owned by [`OWNER`], with `data`.
fn store(bank: (u64, u64), commit_seq: u64, key: Pubkey, data: &[u8]) -> Vec<u8> {
    commit_with(bank, commit_seq, &account(key, OWNER, 7, data.len()), data)
}

/// A commit of `bank` that closes `key`.
fn close(bank: (u64, u64), commit_seq: u64, key: Pubkey) -> Vec<u8> {
    let write = AccountWrite {
        acct_flags: ACCT_CLOSED,
        ..account(key, OWNER, 0, 0)
    };
    commit_with(bank, commit_seq, &write, &[])
}

/// A frozen `GetAccounts` reply of `bank`: each key with its data, or
/// missing. With `reply_flags` `REPLY_MORE` another record follows.
fn read_reply(
    query_id: u64,
    bank: (u64, u64),
    accounts: &[(Pubkey, Option<&[u8]>)],
    reply_flags: u8,
) -> Vec<u8> {
    let fixed = QueryReply {
        prefix: prefix(T0 + 3, bank, 1),
        query_id,
        reply_flags: REPLY_FROZEN | reply_flags,
        ..QueryReply::ZERO
    };
    encoded(|buf| {
        let mut encoder = QueryReplyEncoder::new(buf, &fixed).unwrap();
        for (key, data) in accounts {
            match data {
                Some(data) => encoder
                    .account(&account(*key, OWNER, 5, data.len()), data)
                    .unwrap(),
                None => {
                    let missing = AccountWrite {
                        pubkey: *key,
                        acct_flags: ACCT_MISSING,
                        ..AccountWrite::ZERO
                    };
                    encoder.account(&missing, &[]).unwrap();
                }
            }
        }
        encoder.finish().unwrap()
    })
}

/// One record of a `GetChangedAccounts` reply: `bank` with its flags and
/// the accounts it stored, each with its length.
fn listed_reply(
    query_id: u64,
    bank: Option<((u64, u64), u8)>,
    reply_flags: u8,
    root: (u64, u64),
    accounts: &[(Pubkey, u64)],
) -> Vec<u8> {
    let (ids, bank_flags) = bank.map_or(((0, 0), 0), |(ids, flags)| (ids, flags | CHANGED_BANK));
    let fixed = ChangedReply {
        prefix: prefix(T0 + 30, ids, 1),
        query_id,
        root_slot: root.0,
        root_bank_id: root.1,
        reply_flags: reply_flags | REPLY_CLOSED_NOT_LISTED,
        bank_flags,
        ..ChangedReply::ZERO
    };
    encoded(|buf| {
        let mut encoder = ChangedReplyEncoder::new(buf, &fixed).unwrap();
        for (key, data_len) in accounts {
            encoder
                .account(&ChangedAccount {
                    pubkey: *key,
                    owner: OWNER,
                    lamports: 5,
                    data_len: *data_len,
                })
                .unwrap();
        }
        encoder.finish().unwrap()
    })
}

impl Harness {
    fn event(&mut self, kind: BankEventKind, bank: (u64, u64), parent: (u64, u64), ns: u64) {
        self.feed(
            RING_EVENTS,
            KIND_BANK_EVENT,
            &bank_event(kind, bank, parent, ns),
        );
    }

    /// A bank the feed covers: created, frozen and rooted, then a "caught
    /// up" record later than all three.
    fn rooted_bank(&mut self, bank: (u64, u64), parent: (u64, u64), ns: u64) {
        self.event(BankEventKind::Created, bank, parent, ns);
        self.event(BankEventKind::Frozen, bank, parent, ns + 1);
        self.event(BankEventKind::Rooted, bank, parent, ns + 2);
        self.caught_up(ns + 3);
    }

    fn caught_up(&mut self, t_ns: u64) {
        let record = CaughtUp::new(t_ns);
        let payload = encoded(|buf| record.encode(buf).unwrap());
        self.feed_seq(NO_RING, KIND_CAUGHT_UP, 0, &payload);
    }

    fn logged(&self, text: &str) -> bool {
        self.fake.logs().iter().any(|line| line.contains(text))
    }

    /// L as the file has it, and its entries by key: slot and data.
    fn file(&self) -> (Option<u64>, FileEntries) {
        let cache = self.module.mirror().pools().unwrap().cache().unwrap();
        let entries = cache
            .entries()
            .map(|entry| {
                assert_eq!(entry.owner, OWNER);
                (entry.key, (entry.slot, entry.data.to_vec()))
            })
            .collect();
        (cache.last_complete_slot(), entries)
    }

    /// Answers every `GetAccounts` from `state`, what the bank of the
    /// request holds for a key, and every `GetChangedAccounts` with the
    /// frozen banks of the module's own tree and no account, until nothing
    /// more is asked. Returns the banks and keys read.
    fn answer_all<'a>(
        &mut self,
        state: impl Fn((u64, u64), &Pubkey) -> Option<&'a [u8]>,
    ) -> Vec<((u64, u64), Vec<Pubkey>)> {
        let mut read = Vec::new();
        loop {
            let sent = self.fake.take();
            if sent.is_empty() {
                return read;
            }
            for sent in sent {
                match sent {
                    Sent::GetChanged { id, scope, .. } => {
                        let tree = self.module.mirror().tree();
                        let root = (tree.root_slot().unwrap(), tree.root().unwrap());
                        let mut banks: Vec<(u64, u64)> = match scope {
                            ChangedScope::Bank { slot, bank_id } => vec![(slot, bank_id)],
                            ChangedScope::FromSlot(from) => tree
                                .banks()
                                .filter(|(_, bank)| bank.slot > from && bank.frozen)
                                .map(|(id, bank)| (bank.slot, id))
                                .collect(),
                        };
                        let last = banks.pop();
                        for bank in banks {
                            let reply = listed_reply(id, Some((bank, 0)), REPLY_MORE, root, &[]);
                            self.feed(K, KIND_CHANGED_REPLY, &reply);
                        }
                        let last = last.map(|bank| (bank, 0));
                        let reply = listed_reply(id, last, 0, root, &[]);
                        self.feed(K, KIND_CHANGED_REPLY, &reply);
                    }
                    Sent::GetAccounts { id, bank, keys } => {
                        let found: Vec<(Pubkey, Option<&[u8]>)> =
                            keys.iter().map(|key| (*key, state(bank, key))).collect();
                        read.push((bank, keys));
                        self.feed(K, KIND_QUERY_REPLY, &read_reply(id, bank, &found, 0));
                    }
                    other => panic!("{other:?}"),
                }
            }
        }
    }

    /// The `GetChangedAccounts` sent since the last `take`, and the keys
    /// of every `GetAccounts`.
    fn asked(&self) -> (Vec<AskedChanged>, Vec<AskedAccounts>) {
        let mut changed = Vec::new();
        let mut read = Vec::new();
        for sent in self.sent() {
            match sent {
                Sent::GetChanged { id, scope, owners } => {
                    assert_eq!(owners, vec![OWNER]);
                    changed.push((id, scope));
                }
                Sent::GetAccounts { id, keys, .. } => read.push((id, keys)),
                other => panic!("{other:?}"),
            }
        }
        (changed, read)
    }

    /// The first start on a new file, with `cache_assume_empty`: settled
    /// at [`ROOT`] with L there, and bank 101 (slot 11) on top of it.
    #[cfg(feature = "test-args")]
    fn first_start(file: &CacheFile, extra: &str) -> Self {
        let mut h = Self::new(&cache_config(
            file,
            &format!("cache_assume_empty=1\n{extra}"),
        ));
        assert!(h.logged("placeholder: cache created entries=0 "));
        assert!(h.logged(ASSUME_WARNING), "a warning at every start with it");
        assert!(h.logged("placeholder: pool set incomplete (NoStart), l=-; running on"));
        h.settle(&[]);
        assert!(h.logged("pool set taken as whole up to slot 10 (cache_assume_empty)"));
        assert!(h.logged("placeholder: pool set: gap closed, l=10"));
        assert_eq!(h.file().0, Some(ROOT.0));
        h
    }

    /// Stores `key` in `bank`. The record has all of its data, so it is
    /// not read.
    fn found(&mut self, bank: (u64, u64), commit_seq: u64, key: Pubkey, data: &[u8]) {
        self.feed(POOL, KIND_TX_COMMIT, &store(bank, commit_seq, key, data));
        assert_eq!(self.asked(), (vec![], vec![]));
        assert!(self.settled());
    }
}

/// The start of a module with a cache, twice. The first start has no file
/// and finds two accounts of its owner program; L follows the root. The
/// second start reads the file's keys by key and asks what changed since
/// L: one account was created, one changed its length and one was closed
/// in the gap. Afterwards the file holds what the bank holds.
#[cfg(feature = "test-args")]
#[test]
fn a_warm_start_reads_its_pool_set_and_closes_the_gap() {
    let file = CacheFile::new();
    let b11 = (11, 101);
    {
        let mut h = Harness::first_start(&file, "");
        h.found(b11, 1, A, &[1; 8]);
        h.found(b11, 2, B, &[2; 24]);
        // Stored when found, in a bank that is not rooted yet.
        let (l, entries) = h.file();
        assert_eq!(l, Some(10));
        assert_eq!(entries[&A], (11, vec![1; 8]));
        assert_eq!(entries[&B], (11, vec![2; 24]));
        // A write that changes neither owner nor length stores nothing.
        h.feed(POOL, KIND_TX_COMMIT, &store(b11, 3, A, &[9; 8]));
        assert_eq!(h.file().1[&A], (11, vec![1; 8]));
        h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
        h.event(BankEventKind::Rooted, b11, ROOT, T0 + 30);
        assert_eq!(
            h.file().0,
            Some(10),
            "rooted, but the feed has not caught up"
        );
        h.caught_up(T0 + 40);
        assert_eq!(h.file().0, Some(11));
        let pools = &h.stats().pools;
        assert_eq!(
            (pools.cache.get(), pools.gap.get(), pools.l.get()),
            (1, 1, 11)
        );
        assert_eq!((pools.entries.get(), pools.added.get()), (2, 2));
        assert_eq!(h.fake.take(), vec![]);
    }

    // The module is replaced. The validator ran on: its root is 13.
    let root = (13, 103);
    let mut h = Harness::new(&cache_config(&file, ""));
    assert!(h.logged("placeholder: cache kept entries=2 "));
    assert!(h.logged(" entries_missing=0 l=11 was_clean=1 "));
    assert!(h.logged("placeholder: pool set: gap open, l=11"));
    let sent = h.fake.take();
    assert!(
        matches!(
            &sent[..],
            [Sent::Subscribe { version: 1, .. }, Sent::GetBanks(1)]
        ),
        "{sent:?}"
    );
    // Step 3: asked from L as soon as the subscription is active.
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    assert_eq!(h.asked(), (vec![(2, ChangedScope::FromSlot(11))], vec![]));
    // Step 4: every key of the file is read by key at the root.
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, root, T0 + 2));
    assert_eq!(h.asked(), (vec![], vec![(3, vec![A, B])]));
    // The reply: bank 12 created C, bank 13 made A longer. B was closed;
    // the list does not name closed accounts.
    let rooted = CHANGED_ROOTED;
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &listed_reply(2, Some(((12, 102), rooted)), REPLY_MORE, root, &[(C, 8)]),
    );
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &listed_reply(2, Some((root, rooted)), 0, root, &[(A, 16), (B, 24)]),
    );
    // All is answered, but the keys are not read yet.
    assert!(!h.logged("placeholder: pool set: gap closed"));
    let pools = &h.stats().pools;
    // C is new and A changed: both are held until they are read. B is in
    // the file as named.
    assert_eq!(
        (pools.gap.get(), pools.held.get(), pools.answered.get()),
        (0, 2, 2)
    );
    // The read at the root: A as it is now, B gone.
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(3, root, &[(A, Some(&[3; 16])), (B, None)], 0),
    );
    assert_eq!(h.asked(), (vec![], vec![(4, vec![C])]));
    assert_eq!(h.stats().pools.held.get(), 1);
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(4, root, &[(C, Some(&[4; 8]))], 0),
    );
    assert!(h.settled());
    assert!(h.logged("placeholder: pool set: gap closed, l=11"));
    assert_eq!(h.stats().pools.gap.get(), 1);
    let (l, entries) = h.file();
    assert_eq!(l, Some(11), "no bank above L was seen frozen yet");
    assert_eq!(entries[&A], (13, vec![3; 16]));
    assert_eq!(entries[&C], (13, vec![4; 8]));
    // B is in doubt, and so is the new C; the next root decides.
    assert!(entries.contains_key(&B));
    let pools = &h.stats().pools;
    assert_eq!((pools.held.get(), pools.doubt.get()), (0, 2));
    // Step 5: the feed covers the next bank; L passes the answered banks.
    h.rooted_bank((14, 104), root, T0 + 50);
    let (l, entries) = h.file();
    assert_eq!(l, Some(14));
    assert_eq!(
        entries,
        BTreeMap::from([(A, (13, vec![3; 16])), (C, (13, vec![4; 8]))])
    );
    let pools = &h.stats().pools;
    assert_eq!((pools.doubt.get(), pools.removed.get()), (0, 1));
    assert_eq!(h.asked(), (vec![], vec![]));
    assert_eq!(h.stats().pools.entries_missing.get(), 0);
    assert_eq!(h.stats().foreign_replies.get(), 0);
}

/// A `LOSS` on the reply ring while a reply of the start sequence is open
/// leaves it incomplete, for each of the three requests: the first record
/// with `MORE`, the loss, then the last record. Nothing of the reply
/// counts, L does not move on it, and the request is made again.
#[cfg(feature = "test-args")]
#[test]
fn a_reply_ring_loss_during_any_reply_of_a_start_leaves_it_incomplete() {
    let file = CacheFile::new();
    {
        let mut h = Harness::first_start(&file, "");
        h.found((11, 101), 1, A, &[1; 8]);
        h.found((11, 101), 2, B, &[2; 8]);
        h.event(BankEventKind::Frozen, (11, 101), ROOT, T0 + 20);
        h.event(BankEventKind::Rooted, (11, 101), ROOT, T0 + 30);
        h.caught_up(T0 + 40);
        assert_eq!(h.file().0, Some(11));
    }
    let root = (13, 103);
    let mut h = Harness::new(&cache_config(&file, ""));
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    assert_eq!(h.asked(), (vec![(2, ChangedScope::FromSlot(11))], vec![]));

    // GetBanks: a first record with MORE, a loss, the last record. The
    // tree is not rebuilt from it, and the request is made again.
    let more = {
        let fixed = BanksReply {
            prefix: prefix(T0 + 2, (0, 0), 0),
            query_id: 1,
            root_slot: root.0,
            root_bank_id: root.1,
            reply_flags: REPLY_MORE,
            ..BanksReply::ZERO
        };
        encoded(|buf| {
            let mut encoder = BanksReplyEncoder::new(buf, &fixed).unwrap();
            encoder
                .bank(&BankEntry {
                    slot: root.0,
                    bank_id: root.1,
                    parent_slot: 12,
                    parent_bank_id: 102,
                    bank_flags: BANK_FROZEN,
                    ..BankEntry::ZERO
                })
                .unwrap();
            encoder.finish().unwrap()
        })
    };
    h.feed(K, KIND_BANKS_REPLY, &more);
    h.feed(K, KIND_LOSS, &loss(K, T0 + 3));
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, root, T0 + 4));
    assert!(h.module.mirror().needs_banks());
    assert_eq!(h.stats().banks_rebuilds.get(), 0);
    // The loss took the open GetChangedAccounts reply with it as well.
    assert_eq!(h.stats().pools.reply_losses.get(), 1);
    let sent = h.fake.take();
    assert_eq!(sent, vec![Sent::GetBanks(3)], "asked again");
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(3, root, T0 + 5));
    assert_eq!(h.stats().banks_rebuilds.get(), 1);
    assert_eq!(h.asked(), (vec![], vec![(4, vec![A, B])]));

    // GetAccounts: the same. No baseline, nothing to the file, asked again.
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(4, root, &[(A, None)], REPLY_MORE),
    );
    h.feed(K, KIND_LOSS, &loss(K, T0 + 6));
    h.feed(K, KIND_QUERY_REPLY, &read_reply(4, root, &[(B, None)], 0));
    assert!(!h.settled());
    assert_eq!(h.stats().baselines.get(), 0);
    assert_eq!(h.file().1.len(), 2, "A and B stay in the file");
    assert_eq!(h.asked(), (vec![], vec![(5, vec![A, B])]));
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(5, root, &[(A, Some(&[1; 8])), (B, Some(&[2; 8]))], 0),
    );
    assert!(h.settled());

    // GetChangedAccounts: asked again after the first loss, a little
    // later. Then the same three records.
    h.fake.advance(200_000_000);
    h.tick();
    assert_eq!(h.asked(), (vec![(6, ChangedScope::FromSlot(11))], vec![]));
    let rooted = CHANGED_ROOTED;
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &listed_reply(6, Some(((12, 102), rooted)), REPLY_MORE, root, &[]),
    );
    h.feed(K, KIND_LOSS, &loss(K, T0 + 7));
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &listed_reply(6, Some((root, rooted)), 0, root, &[]),
    );
    let pools = &h.stats().pools;
    assert_eq!(pools.reply_losses.get(), 2);
    assert_eq!((pools.complete.get(), pools.answered.get()), (0, 0));
    assert_eq!(pools.gap.get(), 0, "the gap is not complete");
    assert_eq!(
        h.stats().foreign_replies.get(),
        3,
        "the late last record of each of the three replies"
    );
    // A covered bank is rooted and the feed has caught up: L stays, the
    // banks of the gap are not answered.
    h.rooted_bank((14, 104), root, T0 + 50);
    assert_eq!(h.file().0, Some(11));
    // The loss voided the reads as well; they are made again.
    let (changed, read) = h.asked();
    assert_eq!(changed, vec![]);
    for (id, keys) in read {
        let reply: Vec<(Pubkey, Option<&[u8]>)> =
            keys.iter().map(|key| (*key, Some(&[1u8; 8][..]))).collect();
        h.feed(K, KIND_QUERY_REPLY, &read_reply(id, (14, 104), &reply, 0));
    }
    // Asked again, under a new id, and this time whole.
    h.fake.advance(200_000_000);
    h.tick();
    let (changed, _) = h.asked();
    let [(id, ChangedScope::FromSlot(11))] = changed[..] else {
        panic!("{changed:?}")
    };
    assert!(id > 6);
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &listed_reply(id, Some(((12, 102), rooted)), REPLY_MORE, (14, 104), &[]),
    );
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &listed_reply(id, Some((root, rooted)), REPLY_MORE, (14, 104), &[]),
    );
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &listed_reply(id, Some(((14, 104), rooted)), 0, (14, 104), &[]),
    );
    assert_eq!(h.stats().pools.gap.get(), 1);
    assert_eq!(h.file().0, Some(14));
}

/// A full file is counted and marked, and the mark survives the restart:
/// the next start is incomplete whatever the validator would answer, and
/// does not ask. Only an empty start clears it.
#[cfg(feature = "test-args")]
#[test]
fn a_full_file_marks_entries_missing_and_the_next_start_is_incomplete() {
    let file = CacheFile::new();
    {
        let mut h = Harness::first_start(&file, "cache_entries=1\n");
        h.found((11, 101), 1, A, &[1; 8]);
        assert_eq!(h.stats().pools.entries_missing.get(), 0);
        h.found((11, 101), 2, B, &[2; 8]);
        let pools = &h.stats().pools;
        assert_eq!((pools.full.get(), pools.refused_new.get()), (1, 1));
        assert_eq!((pools.entries.get(), pools.entries_missing.get()), (1, 1));
        assert_eq!((pools.gap.get(), pools.why.get()), (2, 8), "at once");
    }
    let mut h = Harness::new(&cache_config(&file, "cache_entries=1\n"));
    assert!(h.logged("placeholder: cache kept entries=1 "));
    assert!(h.logged(" entries_missing=1 "));
    assert!(h.logged("placeholder: pool set incomplete (EntriesMissing), l=10; running on"));
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    // The key of the file is read; nothing is asked of the gap.
    assert_eq!(h.asked(), (vec![], vec![(2, vec![A])]));
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(2, ROOT, &[(A, Some(&[1; 8]))], 0),
    );
    assert!(h.settled());
    h.rooted_bank((11, 101), ROOT, T0 + 50);
    assert_eq!(h.file().0, Some(10), "L does not move");
    let pools = &h.stats().pools;
    assert_eq!((pools.gap.get(), pools.why.get()), (2, 2));
    assert_eq!(pools.asked_from.get(), 0);
    drop(h);

    let h = Harness::new(&cache_config(&file, "cache_entries=1\ncache_empty=1\n"));
    assert!(h.logged("placeholder: cache started empty (Requested) entries=0 "));
    assert!(h.logged("placeholder: pool set incomplete (NoStart), l=-; running on"));
}

/// A file that is foreign, damaged or held by another instance never
/// stops the module: it says what it found and runs on.
#[cfg(feature = "test-args")]
#[test]
fn a_file_that_cannot_be_used_never_stops_the_module() {
    // Not a cache file: left alone, no cache.
    let file = CacheFile::new();
    let foreign = b"not a cache file, and long enough to matter".to_vec();
    std::fs::write(file.path(), &foreign).unwrap();
    let mut h = Harness::new(&cache_config(&file, ""));
    assert!(h.logged("placeholder: cache not available (Foreign); running without"));
    assert!(h.logged("placeholder: pool set incomplete (NoStart), l=-; running on"));
    h.settle(&[]);
    h.feed(POOL, KIND_TX_COMMIT, &store((11, 101), 1, A, &[1; 8]));
    assert_eq!(h.stats().watched.get(), 1, "the mirror works as before");
    let pools = &h.stats().pools;
    assert_eq!(
        (pools.cache.get(), pools.gap.get(), pools.why.get()),
        (4, 2, 1)
    );
    assert_eq!(std::fs::read(file.path()).unwrap(), foreign);
    drop(h);

    // A good file with one damaged entry: the entry is dropped, the mark
    // is set, the other entry is used.
    let file = CacheFile::new();
    {
        let mut h = Harness::first_start(&file, "");
        h.found((11, 101), 1, A, &[1; 8]);
        h.found((11, 101), 2, B, &[2; 8]);
    }
    let mut bytes = std::fs::read(file.path()).unwrap();
    let data_start = 4096 + 16 * 128;
    // The first byte of the first entry's data.
    bytes[data_start] ^= 0xFF;
    std::fs::write(file.path(), &bytes).unwrap();
    let h = Harness::new(&cache_config(&file, ""));
    assert!(h.logged("placeholder: cache kept entries=1 dropped_damaged=1 "));
    assert!(h.logged("placeholder: pool set incomplete (EntriesMissing)"));
    assert_eq!(h.stats().watched.get(), 1);

    // A second instance on the same file: it runs without a cache.
    let second = Harness::new(&cache_config(&file, ""));
    assert!(
        second
            .logged("placeholder: cache not available: another instance holds it; running without")
    );
    assert!(second.logged("placeholder: pool set incomplete (NoStart)"));
    assert_eq!(
        h.stats().pools.entries.get(),
        1,
        "the first is not disturbed"
    );
}

/// A pool closed on a fork that is dropped stays in the file; one closed
/// on the rooted chain leaves it when its bank is rooted.
#[cfg(feature = "test-args")]
#[test]
fn an_account_closed_on_a_dropped_fork_stays_in_the_file() {
    let file = CacheFile::new();
    let mut h = Harness::first_start(&file, "");
    let b11 = (11, 101);
    h.found(b11, 1, A, &[1; 8]);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 21);
    // Two children of 11. The one at slot 12 closes A and is dropped.
    h.event(BankEventKind::Created, (12, 102), b11, T0 + 30);
    h.event(BankEventKind::Created, (13, 103), b11, T0 + 31);
    h.feed(POOL, KIND_TX_COMMIT, &close((12, 102), 1, A));
    assert_eq!(h.stats().pools.doubt.get(), 1);
    assert!(
        h.file().1.contains_key(&A),
        "not before the close is rooted"
    );
    h.event(BankEventKind::Frozen, (13, 103), b11, T0 + 40);
    h.event(BankEventKind::Rooted, (13, 103), b11, T0 + 41);
    assert_eq!(h.stats().pools.doubt.get(), 0);
    assert!(
        h.file().1.contains_key(&A),
        "closed on the dropped fork only"
    );
    // Closed again on the chain that is rooted.
    h.event(BankEventKind::Created, (14, 104), (13, 103), T0 + 50);
    h.feed(POOL, KIND_TX_COMMIT, &close((14, 104), 1, A));
    h.event(BankEventKind::Frozen, (14, 104), (13, 103), T0 + 51);
    assert!(h.file().1.contains_key(&A));
    h.event(BankEventKind::Rooted, (14, 104), (13, 103), T0 + 52);
    assert!(!h.file().1.contains_key(&A));
    assert_eq!(h.stats().pools.removed.get(), 1);
    h.caught_up(T0 + 60);
    assert_eq!(h.file().0, Some(14));
}

/// An account that comes without all of its data is held, and read by key
/// from its bank as soon as that is frozen. L does not reach its slot
/// before that read is answered.
#[cfg(feature = "test-args")]
#[test]
fn an_account_found_without_its_data_holds_l_until_it_is_read() {
    let file = CacheFile::new();
    let mut h = Harness::first_start(&file, "");
    let b11 = (11, 101);
    let truncated = AccountWrite {
        acct_flags: ACCT_DATA_TRUNCATED,
        ..account(A, OWNER, 7, 100)
    };
    h.feed(
        POOL,
        KIND_TX_COMMIT,
        &commit_with(b11, 1, &truncated, &[1; 8]),
    );
    assert_eq!(h.stats().pools.held.get(), 1);
    assert!(h.file().1.is_empty());
    assert_eq!(h.asked(), (vec![], vec![]), "the root is below the write");
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    let (_, read) = h.asked();
    assert_eq!(read, vec![(2, vec![A])]);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 30);
    h.caught_up(T0 + 40);
    assert_eq!(h.file().0, Some(10), "held at slot 11");
    let data = [5u8; 100];
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(2, b11, &[(A, Some(&data))], 0),
    );
    assert_eq!(h.stats().pools.held.get(), 0);
    assert_eq!(h.file().1[&A], (11, data.to_vec()));
    assert_eq!(h.file().0, Some(11));
    // The answer comes before the root.
    let b12 = (12, 102);
    h.event(BankEventKind::Created, b12, b11, T0 + 50);
    let cut = AccountWrite {
        pubkey: B,
        ..truncated
    };
    h.feed(POOL, KIND_TX_COMMIT, &commit_with(b12, 1, &cut, &[1; 8]));
    h.event(BankEventKind::Frozen, b12, b11, T0 + 51);
    h.caught_up(T0 + 52);
    let read = h.answer_all(|_, _| Some(&[6; 100]));
    assert_eq!(read, vec![(b12, vec![B])], "and not A");
    assert!(h.module.mirror().trusted_at(&[A, B], b12.1));
    // Like an account that came with all of its data: stored, and in
    // doubt until the next root.
    let pools = &h.stats().pools;
    assert_eq!((pools.held.get(), pools.doubt.get()), (0, 2), "A and B");
    assert_eq!(h.file().1[&B], (12, vec![6; 100]));
    assert_eq!(h.file().0, Some(11));
    h.event(BankEventKind::Rooted, b12, b11, T0 + 53);
    assert_eq!(h.stats().pools.doubt.get(), 0);
    assert_eq!(h.file().0, Some(12));
}

/// A start without a file up to the beginning of the provisional slot: the
/// tree's own `GetBanks` was asked before the activation, so another is asked
/// for after it. Bank 101 (slot 11) is on top of [`ROOT`].
fn start_without_a_file(file: &CacheFile) -> Harness {
    let mut h = Harness::new(&cache_config(file, ""));
    assert!(h.logged("placeholder: pool set incomplete (NoStart), l=-; running on"));
    let sent = h.fake.take();
    assert!(
        matches!(&sent[..], [Sent::Subscribe { .. }, Sent::GetBanks(1)]),
        "{sent:?}"
    );
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    assert_eq!(h.fake.take(), vec![]);
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    assert_eq!(h.fake.take(), vec![Sent::GetBanks(2)]);
    assert!(h.settled(), "the module does not wait for it");
    h.event(BankEventKind::Created, (11, 101), ROOT, T0 + 10);
    h
}

/// Without `cache_assume_empty` a first start has no last complete slot:
/// the pool set is reported incomplete, nothing is asked of the gap, L
/// stays unset, and the module finds and stores accounts as it runs. The
/// provisional slot begins and follows the root, and the file has none of it.
#[test]
fn a_first_start_without_a_fill_is_incomplete_and_runs_on() {
    let file = CacheFile::new();
    let (b11, b12) = ((11, 101), (12, 102));
    let mut h = start_without_a_file(&file);
    let p = |h: &Harness| {
        let pools = &h.stats().pools;
        (pools.p.get(), pools.p_from.get(), pools.p_behind.get())
    };
    assert_eq!(p(&h), (u64::MAX, u64::MAX, u64::MAX));
    let reads = h.stats().reads_every_key.get();
    let rebuilds = h.stats().banks_rebuilds.get();
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(2, ROOT, T0 + 12));
    assert_eq!(h.stats().foreign_replies.get(), 0);
    assert_eq!(h.stats().banks_rebuilds.get(), rebuilds, "tree untouched");
    assert_eq!(h.stats().reads_every_key.get(), reads, "nothing anew");
    assert!(h.logged("provisional slot begins at 11; a fill needs an archive of slot 12 or later"));
    assert_eq!(p(&h), (11, 12, 0), "P is above the root");
    h.found(b11, 1, A, &[1; 8]);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 30);
    h.caught_up(T0 + 40);
    assert_eq!(p(&h), (11, 12, 0));
    h.event(BankEventKind::Created, b12, b11, T0 + 50);
    h.event(BankEventKind::Frozen, b12, b11, T0 + 51);
    h.event(BankEventKind::Rooted, b12, b11, T0 + 52);
    assert_eq!(p(&h), (11, 12, 1), "12 is not sealed");
    h.caught_up(T0 + 60);
    assert_eq!(p(&h), (12, 12, 0));
    h.fake.advance(3_000_000_000);
    h.tick();
    assert_eq!(h.stats().pools.p_age_s.get(), 3);
    let (l, entries) = h.file();
    assert_eq!(l, None);
    assert_eq!(entries.len(), 1);
    let pools = &h.stats().pools;
    assert_eq!((pools.gap.get(), pools.why.get()), (2, 1));
    assert_eq!((pools.p_begun.get(), pools.p_given_up.get()), (1, 0));
    assert_eq!((pools.asked_from.get(), pools.asked_by_id.get()), (0, 0));
    assert_eq!(pools.caught_up.get(), 2);
    // The record kind is counted by its name, and is no latency sample.
    assert_eq!(h.stats().records[usize::from(KIND_CAUGHT_UP)].get(), 2);
    assert_eq!(h.stats().records[0].get(), 0);
    assert_eq!(h.stats().seq_regressions.get(), 0);
    assert_eq!(h.fake.take(), vec![]);
}

/// Rule: after a loss of bank events the tree asks for the banks anew, and
/// that answer does for the provisional slot as well. The one on its way
/// before does not count.
#[test]
fn the_provisional_slot_begins_with_the_answer_after_a_loss() {
    let file = CacheFile::new();
    let mut h = start_without_a_file(&file);
    h.feed(RING_EVENTS, KIND_LOSS, &loss(RING_EVENTS, T0 + 20));
    let sent = h.fake.take();
    let [Sent::GetBanks(id)] = sent[..] else {
        panic!("{sent:?}");
    };
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(2, ROOT, T0 + 21));
    assert_eq!(h.stats().pools.p_begun.get(), 0, "asked before the loss");
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(id, ROOT, T0 + 22));
    assert_eq!(h.stats().pools.p_begun.get(), 1);
    assert_eq!(h.stats().pools.p.get(), 11);
    assert!(
        h.fake
            .take()
            .iter()
            .all(|sent| !matches!(sent, Sent::GetBanks(_)))
    );
}

/// Rule: a `GetBanks` reply that only the provisional slot waits for does not
/// feed its frozen banks back into `Reads` (which would unseal an already
/// sealed bank and make a later accounts loss mark it short again).
#[test]
fn the_provisional_slot_banks_reply_leaves_sealed_banks_alone() {
    let file = CacheFile::new();
    let (b11, b12) = ((11, 101), (12, 102));
    let mut h = start_without_a_file(&file);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 15);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 16);
    // Past the initial fake clock (T0 + 1_000_000) so ROOT and b11 are sealed.
    h.caught_up(T0 + 2_000_000);
    h.fake.advance(2_000_000);
    h.event(BankEventKind::Created, b12, b11, T0 + 2_500_000);
    let reads = h.stats().reads_every_key.get();
    let rebuilds = h.stats().banks_rebuilds.get();
    // P's own GetBanks reply arrives after b11 was frozen, rooted, and sealed.
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(2, b11, T0 + 2_800_000));
    assert_eq!(h.stats().banks_rebuilds.get(), rebuilds);
    assert_eq!(h.stats().reads_every_key.get(), reads);
    assert_eq!(h.stats().pools.p.get(), 12);
    // An accounts loss while b12 is live must only mark b12 short, not b11.
    h.feed(
        RING_STANDALONE_STORES,
        KIND_LOSS,
        &loss(RING_STANDALONE_STORES, T0 + 3_500_000),
    );
    assert!(
        !h.module.mirror().short_at_root(),
        "b11 was already sealed before P's GetBanks reply"
    );
}

/// The keys of the cache are refused without `cache`, and `cache` is
/// refused together with `changed_back`.
#[test]
fn cache_keys_need_the_cache_and_exclude_the_probe() {
    for bad in [
        "cache_entries=4\n".to_owned(),
        "cache_empty=1\n".to_owned(),
        "cache=\n".to_owned(),
        "cache=/tmp/x\ncache_entries=0\n".to_owned(),
        "cache=/tmp/x\ncache_bytes=0\n".to_owned(),
        format!("cache=/tmp/x\ncache_label={}\n", "l".repeat(65)),
        "cache=/tmp/x\nchanged_back=3\n".to_owned(),
        "cache=/tmp/x\ncache_empty=2\n".to_owned(),
    ] {
        let config = Config::parse(bad.as_bytes()).unwrap();
        assert!(crate::config::Settings::parse(&config).is_err(), "{bad:?}");
    }
    let good = [
        "cache=/tmp/x",
        "cache_entries=7",
        "cache_bytes=9",
        "cache_label=m",
        "cache_empty=1",
        "pool_dump=/tmp/d",
    ]
    .join("\n");
    let settings =
        crate::config::Settings::parse(&Config::parse(good.as_bytes()).unwrap()).unwrap();
    let cache = settings.cache.unwrap();
    assert_eq!(
        (cache.path.as_str(), cache.entries, cache.bytes),
        ("/tmp/x", 7, 9)
    );
    assert_eq!((cache.label.as_str(), cache.empty), ("m", true));
    assert_eq!(settings.pool_dump.as_deref(), Some("/tmp/d"));
}

// ---- The test-only arguments (ruling for C) ----------------------------

/// The warning a start with `cache_assume_empty` logs.
#[cfg(feature = "test-args")]
const ASSUME_WARNING: &str = "placeholder: WARNING: cache_assume_empty is set";

/// Condition: the normal build, without the cargo feature `test-args`,
/// refuses `cache_assume_empty` and `cache_kill_after` like any unknown
/// argument, with and without `cache`, and the module is not created.
#[cfg(not(feature = "test-args"))]
#[test]
fn the_normal_build_refuses_the_test_arguments() {
    use crate::config::{Settings, SettingsError};
    for key in ["cache_assume_empty", "cache_kill_after"] {
        for with in ["", "cache=/tmp/x\n"] {
            let text = format!("{with}{key}=1\n");
            let config = Config::parse(text.as_bytes()).unwrap();
            assert_eq!(
                Settings::parse(&config),
                Err(SettingsError::UnknownKey(key.to_owned())),
                "{text:?}"
            );
            // Exactly what a key nobody ever heard of gets.
            let other = Config::parse(b"no_such_key=1\n").unwrap();
            assert_eq!(
                Settings::parse(&other),
                Err(SettingsError::UnknownKey("no_such_key".to_owned()))
            );
            let fake = Fake::leak();
            let config = Config::parse(text.as_bytes()).unwrap();
            assert!(Placeholder::with_source(fake.host(), config, None).is_err());
        }
    }
    assert!(!crate::config::KEYS.contains(&"cache_assume_empty"));
    assert!(!crate::config::KEYS.contains(&"cache_kill_after"));
}

/// The test build has both, and they need `cache`.
#[cfg(feature = "test-args")]
#[test]
fn the_test_build_has_the_test_arguments() {
    use crate::config::Settings;
    for bad in ["cache_assume_empty=1\n", "cache_kill_after=3\n"] {
        let config = Config::parse(bad.as_bytes()).unwrap();
        assert!(Settings::parse(&config).is_err(), "{bad:?}");
    }
    let good = "cache=/tmp/x\ncache_assume_empty=1\ncache_kill_after=3\n";
    let settings = Settings::parse(&Config::parse(good.as_bytes()).unwrap()).unwrap();
    let cache = settings.cache.unwrap();
    assert!(cache.test_only_assume_empty);
    assert_eq!(cache.test_only_kill_after, Some(3));
}

/// Condition: `cache_assume_empty` works only on a file that this start
/// made. A file that existed, here one of a first start without a fill
/// (entries, no L), keeps its gap incomplete; the warning is logged all
/// the same.
#[cfg(feature = "test-args")]
#[test]
fn assume_empty_does_nothing_for_a_file_that_existed() {
    let file = CacheFile::new();
    {
        let mut h = Harness::new(&cache_config(&file, ""));
        assert!(!h.logged(ASSUME_WARNING));
        h.settle(&[]);
        h.found((11, 101), 1, A, &[1; 8]);
        assert_eq!(h.file().0, None);
        assert_eq!(h.file().1.len(), 1);
    }
    let mut h = Harness::new(&cache_config(&file, "cache_assume_empty=1\n"));
    assert!(h.logged(ASSUME_WARNING));
    assert!(h.logged("placeholder: cache kept entries=1 "));
    assert!(h.logged("placeholder: pool set incomplete (NoStart), l=-; running on"));
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    assert_eq!(h.asked(), (vec![], vec![(2, vec![A])]));
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(2, ROOT, &[(A, Some(&[1; 8]))], 0),
    );
    assert!(h.settled());
    h.rooted_bank((11, 101), ROOT, T0 + 50);
    h.caught_up(T0 + 60);
    assert!(!h.logged("pool set taken as whole"));
    assert_eq!(h.file().0, None, "no L");
    let pools = &h.stats().pools;
    assert_eq!((pools.gap.get(), pools.why.get()), (2, 1));
}

/// Condition: `cache_assume_empty` never clears the mark of missing
/// entries. A file of this start that got the mark before the module
/// settled is not taken as whole, and the mark stays.
#[cfg(feature = "test-args")]
#[test]
fn assume_empty_leaves_a_marked_file_incomplete() {
    let file = CacheFile::new();
    let mut h = Harness::new(&cache_config(&file, "cache_assume_empty=1\n"));
    assert!(h.logged("placeholder: cache created entries=0 "));
    h.module.mirror_mut().pools_mut().unwrap().note_missing();
    h.settle(&[]);
    h.rooted_bank((11, 101), ROOT, T0 + 50);
    h.caught_up(T0 + 60);
    assert!(!h.logged("pool set taken as whole"));
    assert_eq!(h.file().0, None, "no L");
    let cache = h.module.mirror().pools().unwrap().cache().unwrap();
    assert!(cache.entries_missing());
    assert_eq!(h.stats().pools.gap.get(), 2);
}

// ---- The ledger of the file (shred version) ----------------------------

/// The file is opened with the shred version the validator stated. A file
/// made under another one starts empty. With none stated (a validator
/// before control protocol 1.3) the file is kept, its L is dropped and the
/// gap stays incomplete: nothing is asked of it.
#[cfg(feature = "test-args")]
#[test]
fn a_file_is_of_the_ledger_the_validator_states() {
    let file = CacheFile::new();
    {
        let mut h = Harness::first_start(&file, "");
        assert!(h.logged(&format!(" shred_version={SHRED_VERSION} dropped_l=-")));
        h.found((11, 101), 1, A, &[1; 8]);
    }
    // The same ledger: kept, with its L.
    {
        let h = Harness::new(&cache_config(&file, ""));
        assert!(h.logged("placeholder: cache kept entries=1 "));
        assert!(h.logged("placeholder: pool set: gap open, l=10"));
    }
    // No shred version stated: kept, L dropped, incomplete.
    STATED_SHRED_VERSION.with(|stated| stated.set(0));
    {
        let mut h = Harness::new(&cache_config(&file, ""));
        assert!(h.logged("placeholder: cache kept entries=1 "));
        assert!(h.logged(&format!(" shred_version={SHRED_VERSION} dropped_l=10")));
        assert!(h.logged("placeholder: pool set incomplete (NoStart), l=-; running on"));
        h.fake.take();
        h.feed(
            RING_STATUS,
            KIND_SUBSCRIPTION_ACTIVE,
            &activation(1, T0 + 1),
        );
        h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
        assert_eq!(h.asked(), (vec![], vec![(2, vec![A])]));
        assert_eq!(h.file().0, None);
    }
    // Another ledger: the file starts empty.
    STATED_SHRED_VERSION.with(|stated| stated.set(SHRED_VERSION + 1));
    let h = Harness::new(&cache_config(&file, ""));
    assert!(h.logged(&format!(
        "placeholder: cache started empty (ShredVersion {{ found: {SHRED_VERSION} }}) entries=0 "
    )));
    assert!(h.logged("placeholder: pool set incomplete (NoStart), l=-; running on"));
    assert!(h.logged(&format!(" shred_version={} ", SHRED_VERSION + 1)));
}

/// The slot rule holds while the file has an L (regression test).
/// A validator can restart with a root below L. An account created
/// between that root and L reads as missing there; its entry stays, or L
/// would say more than the file holds.
#[cfg(feature = "test-args")]
#[test]
fn an_entry_above_a_root_below_l_stays_when_the_read_finds_it_missing() {
    let file = CacheFile::new();
    let b11 = (11, 101);
    {
        let mut h = Harness::first_start(&file, "");
        h.found(b11, 1, A, &[1; 8]);
        h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
        h.event(BankEventKind::Rooted, b11, ROOT, T0 + 30);
        h.caught_up(T0 + 40);
        assert_eq!(h.file().0, Some(11));
    }
    // The module is replaced, and the validator is back at root 10.
    let mut h = Harness::new(&cache_config(&file, ""));
    assert!(h.logged("placeholder: pool set: gap open, l=11"));
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    assert_eq!(h.asked(), (vec![(2, ChangedScope::FromSlot(11))], vec![]));
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    assert_eq!(h.asked(), (vec![], vec![(3, vec![A])]));
    // Nothing is above L, and at root 10 the account does not exist yet.
    h.feed(K, KIND_CHANGED_REPLY, &listed_reply(2, None, 0, ROOT, &[]));
    h.feed(K, KIND_QUERY_REPLY, &read_reply(3, ROOT, &[(A, None)], 0));
    assert!(h.settled());
    let (l, entries) = h.file();
    assert_eq!(l, Some(11));
    assert_eq!(entries[&A], (11, vec![1; 8]), "the entry of slot 11 stays");
    assert_eq!(h.stats().pools.removed.get(), 0);
}

/// Step 4 of the start: every known key is read by key from a frozen bank
/// at or above every bank the feed did not cover. Here a bank that was
/// created before the activation is seen above the root of the first read.
/// Whatever it closed, no record and no list of changed accounts says so:
/// the module reads every key from that bank. The account that is gone
/// there is in doubt, and leaves the set and the file when that bank is
/// the root, not before.
#[cfg(feature = "test-args")]
#[test]
fn every_key_is_read_from_a_bank_above_those_the_feed_did_not_cover() {
    let file = CacheFile::new();
    let mut h = Harness::first_start(&file, "");
    h.found((11, 101), 1, A, &[1; 8]);
    assert_eq!(h.file().1.len(), 1);
    // Created before the activation (T0 + 1): not covered.
    let old = (12, 102);
    h.event(BankEventKind::Created, old, ROOT, T0);
    assert_eq!(h.asked(), (vec![], vec![]), "not before it is frozen");
    h.event(BankEventKind::Frozen, old, ROOT, T0 + 20);
    let (changed, read) = h.asked();
    let [(read_id, ref keys)] = read[..] else {
        panic!("{read:?}");
    };
    assert_eq!(keys, &vec![A]);
    let [(id, scope)] = changed[..] else {
        panic!("{changed:?}");
    };
    assert_eq!(
        scope,
        ChangedScope::Bank {
            slot: 12,
            bank_id: 102
        }
    );
    // Its list names nothing: a close is not in it.
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &listed_reply(id, Some((old, 0)), 0, ROOT, &[]),
    );
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(read_id, old, &[(A, None)], 0),
    );
    assert_eq!(h.stats().pools.doubt.get(), 1);
    assert_eq!(h.file().1.len(), 1, "that bank may never be the root");
    h.event(BankEventKind::Rooted, old, ROOT, T0 + 30);
    assert_eq!(h.file().1.len(), 0, "gone at the root: out of the file");
    assert_eq!(h.asked(), (vec![], vec![]), "it was read once");
    // Once: the next root does not read again.
    h.rooted_bank((13, 103), old, T0 + 60);
    assert_eq!(h.asked().1, vec![]);
}

/// The root takes another fork than the bank that was read. The keys that
/// are known at the new root are not read again, the others are. What the
/// dropped bank said of a key decides nothing.
#[cfg(feature = "test-args")]
#[test]
fn a_root_on_another_fork_reads_the_keys_it_does_not_know() {
    let file = CacheFile::new();
    let mut h = Harness::first_start(&file, "");
    let bank = |slot: u64| (slot, 90 + slot);
    let (b11, b12, b13, b14, b15) = (bank(11), bank(12), bank(13), bank(14), bank(15));
    for (seq, key) in [(1, A), (2, B), (3, C)] {
        h.found(b11, seq, key, &[3; 8]);
    }
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 21);
    h.caught_up(T0 + 22);
    // Two forks, 12 and 13, are short. 14 follows 12, 15 follows 13, and
    // both are whole.
    h.event(BankEventKind::Created, b12, b11, T0 + 23);
    h.event(BankEventKind::Created, b13, b11, T0 + 24);
    h.feed(POOL, KIND_LOSS, &loss(POOL, T0 + 30));
    h.event(BankEventKind::Created, b14, b12, T0 + 40);
    h.event(BankEventKind::Created, b15, b13, T0 + 41);
    h.feed(POOL, KIND_TX_COMMIT, &store(b15, 1, A, &[4; 8]));
    h.event(BankEventKind::Frozen, b12, b11, T0 + 42);
    assert_eq!(h.answer_all(|_, _| None), vec![], "13 is short too");
    h.event(BankEventKind::Frozen, b14, b12, T0 + 43);
    // Bank 12 closed A and B. Both are in doubt, and stay.
    let read = h.answer_all(|_, key| (*key == C).then_some(&[3; 8]));
    assert_eq!(read, vec![(b14, vec![A, B, C])]);
    assert!(h.read_but_one_owed());
    assert_eq!((h.file().1.len(), h.stats().pools.doubt.get()), (3, 2));
    h.event(BankEventKind::Frozen, b13, b11, T0 + 50);
    h.event(BankEventKind::Frozen, b15, b13, T0 + 51);
    assert_eq!(h.answer_all(|_, _| None), vec![]);
    h.event(BankEventKind::Rooted, b13, b11, T0 + 52);
    h.caught_up(T0 + 53);
    // B is gone on this chain as well, C is not.
    let read = h.answer_all(|_, key| (*key == C).then_some(&[3; 8]));
    assert_eq!(read, vec![(b15, vec![B, C])], "A is known in 15");
    assert_eq!(h.file().1.len(), 3, "the root is at 13");
    assert_eq!(h.file().0, Some(11));
    h.event(BankEventKind::Rooted, b15, b13, T0 + 54);
    h.caught_up(T0 + 55);
    for _ in 0..3 {
        h.answer_all(|_, _| None);
        h.fake.advance(200_000_000);
        h.tick();
    }
    assert!(h.settled());
    assert_eq!(h.file().1.keys().copied().collect::<Vec<_>>(), vec![A, C]);
    assert_eq!(h.file().0, Some(15));
}

/// A read of more keys than one request takes goes on in a newer frozen
/// bank of the same chain, and not in one of another fork.
#[test]
fn a_long_read_moves_on_along_its_chain() {
    let keys: Vec<Pubkey> = (0..250u8).map(|n| [n; 32]).collect();
    let mut h = Harness::new(&accounts_config(&keys));
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    let mut banks = Vec::new();
    let mut step = |h: &mut Harness| {
        let sent = h.fake.take();
        let [Sent::GetAccounts { id, bank, ref keys }] = sent[..] else {
            panic!("{sent:?}");
        };
        banks.push((bank.0, keys.len()));
        (id, bank, keys.clone())
    };
    let (id, bank, asked) = step(&mut h);
    let (b11, b12, b13) = ((11, 101), (12, 102), (13, 103));
    h.event(BankEventKind::Created, b11, ROOT, T0 + 10);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 11);
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &accounts_reply(id, bank, &asked, T0 + 12),
    );
    // The second request is in bank 11. A fork of the root is newer.
    let (id, bank, asked) = step(&mut h);
    h.event(BankEventKind::Created, b12, b11, T0 + 13);
    h.event(BankEventKind::Frozen, b12, b11, T0 + 14);
    h.event(BankEventKind::Created, b13, ROOT, T0 + 15);
    h.event(BankEventKind::Frozen, b13, ROOT, T0 + 16);
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &accounts_reply(id, bank, &asked, T0 + 17),
    );
    let (id, bank, asked) = step(&mut h);
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &accounts_reply(id, bank, &asked, T0 + 18),
    );
    assert_eq!(h.fake.take(), vec![]);
    assert_eq!(banks, vec![(10, 100), (11, 100), (12, 50)]);
    assert!(h.read_but_one_owed());
}

/// A covered bank closes A; the record is lost. The read that follows the
/// loss is at the older root. No list names the close.
#[cfg(feature = "test-args")]
#[test]
fn review_c_a_close_lost_in_a_covered_bank() {
    let file = CacheFile::new();
    let mut h = Harness::first_start(&file, "");
    let b11 = (11, 101);
    h.found(b11, 1, A, &[1; 8]);
    h.found(b11, 2, B, &[2; 8]);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 30);
    h.caught_up(T0 + 40);
    let b12 = (12, 102);
    h.event(BankEventKind::Created, b12, b11, T0 + 50);
    h.feed(POOL, KIND_LOSS, &loss(POOL, T0 + 55));
    // Answer everything the module asks, until it asks no more.
    // Neither "settled" nor "gap closed" before the read at bank 12.
    let closed_gap = |h: &Harness| h.stats().pools.gap.get() == 1;
    let mut root = b11;
    let mut reads = Vec::new();
    let mut parent = b12;
    let mut answer = |h: &mut Harness, root: (u64, u64), b12_state: u8| {
        for _ in 0..8 {
            h.fake.now.fetch_add(200_000_000, Ordering::SeqCst);
            h.tick();
            let (mut changed, mut read) = (Vec::new(), Vec::new());
            for sent in h.fake.take() {
                match sent {
                    Sent::GetChanged { id, scope, .. } => changed.push((id, scope)),
                    Sent::GetAccounts { id, bank, keys } => read.push((id, bank, keys)),
                    other => panic!("{other:?}"),
                }
            }
            for (id, scope) in changed {
                let bank = match scope {
                    ChangedScope::FromSlot(from) if from >= 12 => None,
                    _ => Some((b12, b12_state)),
                };
                h.feed(K, KIND_CHANGED_REPLY, &listed_reply(id, bank, 0, root, &[]));
            }
            for (id, at, keys) in read {
                reads.push(at.0);
                let there: Option<&[u8]> = if at.0 >= 12 { None } else { Some(&[1; 8]) };
                let all: Vec<_> = keys
                    .iter()
                    .map(|k| {
                        if *k == A {
                            (A, there)
                        } else {
                            (*k, Some(&[2u8; 8][..]))
                        }
                    })
                    .collect();
                h.feed(K, KIND_QUERY_REPLY, &read_reply(id, at, &all, 0));
            }
        }
    };
    answer(&mut h, root, mev_api::wire::CHANGED_NOT_FROZEN);
    h.event(BankEventKind::Frozen, b12, b11, T0 + 60);
    h.caught_up(T0 + 65);
    answer(&mut h, root, 0);
    assert!(h.read_but_one_owed());
    assert!(!closed_gap(&h));
    h.event(BankEventKind::Rooted, b12, b11, T0 + 70);
    root = b12;
    h.caught_up(T0 + 75);
    answer(&mut h, root, CHANGED_ROOTED);
    for slot in 13..40u64 {
        let bank = (slot, 90 + slot);
        h.rooted_bank(bank, parent, T0 + slot * 100);
        parent = bank;
        root = bank;
        answer(&mut h, root, CHANGED_ROOTED);
    }
    assert!(h.settled());
    let mirror = h.module.mirror();
    let resolved = mirror.versions().resolve(mirror.tree(), &A, root.1);
    println!(
        "REVIEW loss: root {root:?} reads at {reads:?}; mirror {:?} trusted={}; settled={}",
        resolved.version.map(|v| &v.state),
        resolved.trusted,
        h.settled()
    );
    println!(
        "REVIEW loss: B (alive, not written since) trusted={}",
        mirror.versions().resolve(mirror.tree(), &B, root.1).trusted
    );
    let (l, entries) = h.file();
    println!(
        "REVIEW loss: L={l:?} in file={} gap={}",
        entries.contains_key(&A),
        h.stats().pools.gap.get()
    );
    assert!(!entries.contains_key(&A), "closed in 12, still in the set");
}

/// The question tested: between the two reads, is an account that an
/// uncovered bank closed ever trusted at or above that bank?
#[cfg(feature = "test-args")]
#[test]
fn review_c_not_trusted_between_the_two_reads() {
    let file = CacheFile::new();
    let mut h = Harness::first_start(&file, "");
    h.found((11, 101), 1, A, &[1; 8]);
    let old = (12, 102);
    let trusted = |h: &Harness, bank: u64| {
        let m = h.module.mirror();
        m.trusted_at(&[A], bank) || m.versions().resolve(m.tree(), &A, bank).trusted
    };
    h.event(BankEventKind::Created, old, ROOT, T0);
    println!("REVIEW trust: at 102 live {}", trusted(&h, 102));
    assert!(!trusted(&h, 102));
    // A covered child and grandchild of it.
    h.event(BankEventKind::Created, (13, 103), old, T0 + 30);
    h.event(BankEventKind::Created, (14, 104), (13, 103), T0 + 31);
    h.event(BankEventKind::Frozen, old, ROOT, T0 + 40);
    for bank in [102, 103, 104] {
        assert!(!trusted(&h, bank), "{bank}");
    }
    // Rooted: before the second read is answered, also with the root on.
    h.event(BankEventKind::Rooted, old, ROOT, T0 + 50);
    for bank in [102, 103, 104] {
        assert!(!trusted(&h, bank), "rooted, {bank}");
    }
    h.event(BankEventKind::Frozen, (13, 103), old, T0 + 60);
    h.event(BankEventKind::Rooted, (13, 103), old, T0 + 70);
    for bank in [103, 104] {
        assert!(!trusted(&h, bank), "13 rooted, {bank}");
    }
}

// ------------------------------------------------- more checks of part C

/// A store and a close of one key in one bank, delivered the other way
/// round (two rings; legal, see `order_checks`): the account was closed
/// first (commit_seq 5) and made again (commit_seq 6), so it is alive.
#[cfg(feature = "test-args")]
#[test]
fn review_c_close_delivered_after_the_store_that_followed_it() {
    let file = CacheFile::new();
    let mut h = Harness::first_start(&file, "");
    let b11 = (11, 101);
    h.found(b11, 1, A, &[1; 8]);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 30);
    h.caught_up(T0 + 40);
    let b12 = (12, 102);
    h.event(BankEventKind::Created, b12, b11, T0 + 50);
    h.feed(POOL + 1, KIND_TX_COMMIT, &store(b12, 6, A, &[7; 8]));
    h.feed(POOL, KIND_TX_COMMIT, &close(b12, 5, A));
    h.event(BankEventKind::Frozen, b12, b11, T0 + 60);
    h.event(BankEventKind::Rooted, b12, b11, T0 + 70);
    h.caught_up(T0 + 80);
    h.tick();
    let mirror = h.module.mirror();
    let state = &mirror
        .versions()
        .resolve(mirror.tree(), &A, 102)
        .version
        .unwrap()
        .state;
    println!("REVIEW order: mirror {state:?}");
    assert!(matches!(
        state,
        mev_api::account_versions::AccountState::Present { .. }
    ));
    let (l, entries) = h.file();
    println!(
        "REVIEW order: L={l:?} in file={} gap={}",
        entries.contains_key(&A),
        h.stats().pools.gap.get()
    );
    assert!(
        entries.contains_key(&A),
        "alive at L {l:?} and not in the file"
    );
}

/// The file has A. It was closed while no module ran, and a bank the feed
/// covers makes it again with the same owner and length before the read by
/// key at the older root says "missing".
#[cfg(feature = "test-args")]
#[test]
fn review_c_made_again_above_the_root_of_the_read() {
    let file = CacheFile::new();
    let b11 = (11, 101);
    {
        let mut h = Harness::first_start(&file, "");
        h.found(b11, 1, A, &[1; 8]);
        h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
        h.event(BankEventKind::Rooted, b11, ROOT, T0 + 30);
        h.caught_up(T0 + 40);
        assert_eq!(h.file().0, Some(11));
    }
    // Bank 12 closed A; the root is 12.
    let root = (12, 102);
    let mut h = Harness::new(&cache_config(&file, ""));
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    assert_eq!(h.asked().0, vec![(2, ChangedScope::FromSlot(11))]);
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, root, T0 + 2));
    assert_eq!(h.asked().1, vec![(3, vec![A])]);
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &listed_reply(2, Some((root, CHANGED_ROOTED)), 0, root, &[]),
    );
    // Covered: created after the activation. Makes A again.
    let b13 = (13, 103);
    h.event(BankEventKind::Created, b13, root, T0 + 50);
    h.feed(POOL, KIND_TX_COMMIT, &store(b13, 1, A, &[7; 8]));
    h.feed(K, KIND_QUERY_REPLY, &read_reply(3, root, &[(A, None)], 0));
    h.event(BankEventKind::Frozen, b13, root, T0 + 60);
    h.event(BankEventKind::Rooted, b13, root, T0 + 70);
    h.caught_up(T0 + 80);
    h.tick();
    println!("REVIEW again: asked {:?}", h.asked());
    let mirror = h.module.mirror();
    let state = &mirror
        .versions()
        .resolve(mirror.tree(), &A, 103)
        .version
        .unwrap()
        .state;
    println!("REVIEW again: mirror {state:?}");
    let (l, entries) = h.file();
    println!(
        "REVIEW again: L={l:?} in file={} gap={}",
        entries.contains_key(&A),
        h.stats().pools.gap.get()
    );
    assert!(
        entries.contains_key(&A),
        "alive at L {l:?} and not in the file"
    );
}

// --------------------------------------------------- accounts in doubt

/// A first start with A found in bank 11, which is rooted: its entry is of
/// slot 11 and so is L.
#[cfg(feature = "test-args")]
fn with_a_rooted_at_11(file: &CacheFile, extra: &str) -> Harness {
    let mut h = Harness::first_start(file, extra);
    let b11 = (11, 101);
    h.found(b11, 1, A, &[1; 8]);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 21);
    h.caught_up(T0 + 22);
    assert_eq!(h.file().0, Some(11));
    h
}

/// Closed on the chain and made again by a bank of a fork. While that bank
/// is live the entry stays; when it is dropped the account is gone, and
/// the entry leaves the file at that root.
#[cfg(feature = "test-args")]
#[test]
fn an_account_made_again_on_a_fork_leaves_the_file_when_the_fork_is_dropped() {
    let file = CacheFile::new();
    let mut h = with_a_rooted_at_11(&file, "");
    let (b11, b12, b13, b14) = ((11, 101), (12, 102), (13, 103), (14, 104));
    h.event(BankEventKind::Created, b12, b11, T0 + 30);
    h.feed(POOL, KIND_TX_COMMIT, &close(b12, 1, A));
    h.event(BankEventKind::Frozen, b12, b11, T0 + 31);
    h.event(BankEventKind::Created, b13, b12, T0 + 32);
    h.event(BankEventKind::Created, b14, b12, T0 + 33);
    h.feed(POOL, KIND_TX_COMMIT, &store(b13, 1, A, &[7; 8]));
    h.event(BankEventKind::Rooted, b12, b11, T0 + 34);
    assert_eq!(h.file().1[&A].0, 11, "gone at 12, but 13 has it");
    assert_eq!(h.stats().pools.doubt.get(), 1);
    h.event(BankEventKind::Frozen, b14, b12, T0 + 35);
    h.event(BankEventKind::Rooted, b14, b12, T0 + 36);
    assert!(!h.file().1.contains_key(&A), "13 is dropped");
    let pools = &h.stats().pools;
    assert_eq!((pools.doubt.get(), pools.removed.get()), (0, 1));
    assert_eq!(h.asked(), (vec![], vec![]), "the records say it all");
}

/// Alive at the root while a bank above it has closed the account: the
/// doubt stays open for that bank.
#[cfg(feature = "test-args")]
#[test]
fn a_doubt_outlives_the_roots_below_the_close() {
    let file = CacheFile::new();
    let mut h = with_a_rooted_at_11(&file, "");
    let (b11, b12, b13) = ((11, 101), (12, 102), (13, 103));
    h.event(BankEventKind::Created, b12, b11, T0 + 30);
    h.event(BankEventKind::Frozen, b12, b11, T0 + 31);
    h.event(BankEventKind::Created, b13, b12, T0 + 32);
    h.feed(POOL, KIND_TX_COMMIT, &close(b13, 1, A));
    h.event(BankEventKind::Rooted, b12, b11, T0 + 33);
    assert!(h.file().1.contains_key(&A));
    assert_eq!(h.stats().pools.doubt.get(), 1);
    h.event(BankEventKind::Frozen, b13, b12, T0 + 34);
    h.event(BankEventKind::Rooted, b13, b12, T0 + 35);
    assert!(!h.file().1.contains_key(&A));
    assert_eq!(h.stats().pools.doubt.get(), 0);
}

/// With the list of doubts full one more new entry, or one more close, is
/// counted and the entry stays. Nothing else is lost: the others are
/// decided, and L waits for none of them.
#[cfg(feature = "test-args")]
#[test]
fn a_doubt_without_room_keeps_its_entry_and_is_counted() {
    let max = crate::pools::MAX_DOUBT as u64;
    let key = |n: u64| {
        let mut key = [0xD0; 32];
        key[..8].copy_from_slice(&n.to_be_bytes());
        key
    };
    let file = CacheFile::new();
    let mut h = Harness::first_start(&file, "cache_entries=8192\ncache_bytes=1048576\n");
    let (b11, b12, b13) = ((11, 101), (12, 102), (13, 103));
    for n in 0..=max {
        h.feed(POOL, KIND_TX_COMMIT, &store(b11, n + 1, key(n), &[1; 8]));
    }
    // Every new entry is in doubt, the last one found no room.
    let pools = &h.stats().pools;
    assert_eq!((pools.doubt.get(), pools.doubt_full.get()), (max, 1));
    assert_eq!(pools.entries.get(), max + 1);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 21);
    h.caught_up(T0 + 22);
    assert_ne!(h.stats().pools.doubt.get(), 0, "not all in one callback");
    assert_eq!(h.file().0, Some(11), "L waits for no doubt");
    for _ in 0..max / 256 {
        h.tick();
    }
    let pools = &h.stats().pools;
    assert_eq!((pools.doubt.get(), pools.entries.get()), (0, max + 1));
    h.event(BankEventKind::Created, b12, b11, T0 + 30);
    for n in 0..=max {
        h.feed(POOL, KIND_TX_COMMIT, &close(b12, n + 1, key(n)));
    }
    let pools = &h.stats().pools;
    assert_eq!((pools.doubt.get(), pools.doubt_full.get()), (max, 2));
    h.event(BankEventKind::Frozen, b12, b11, T0 + 31);
    h.event(BankEventKind::Rooted, b12, b11, T0 + 32);
    assert_ne!(h.stats().pools.doubt.get(), 0, "not all in one callback");
    h.event(BankEventKind::Created, b13, b12, T0 + 33);
    for _ in 0..max / 256 {
        h.tick();
    }
    assert_eq!(h.stats().pools.doubt.get(), 0);
    let entries = h.file().1;
    assert_eq!(entries.keys().collect::<Vec<_>>(), vec![&key(max)]);
}

/// Rule 9 with a root that moves and is still below the entry: an entry
/// stored at slot 12 is not removed at root 11, where the account does not
/// exist yet. At root 12 on another fork, where it never came to exist, it
/// is.
#[cfg(feature = "test-args")]
#[test]
fn a_doubt_waits_for_a_root_at_the_slot_of_the_entry() {
    let file = CacheFile::new();
    {
        let mut h = Harness::first_start(&file, "");
        let (b11, b12) = ((11, 101), (12, 102));
        h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
        h.event(BankEventKind::Created, b12, b11, T0 + 21);
        h.found(b12, 1, A, &[1; 8]);
        assert_eq!(h.file().1[&A].0, 12);
    }
    // The validator is back at root 10 and builds other banks.
    let mut h = Harness::new(&cache_config(&file, ""));
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    let [(changed, _)] = h.asked().0[..] else {
        panic!("not asked what changed");
    };
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &listed_reply(changed, None, 0, ROOT, &[]),
    );
    let [(read, _)] = h.asked().1[..] else {
        panic!("A is not read");
    };
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(read, ROOT, &[(A, None)], 0),
    );
    let (b11, b12) = ((11, 201), (12, 202));
    h.rooted_bank(b11, ROOT, T0 + 50);
    assert_eq!(h.file().1[&A].0, 12, "root 11 says nothing about slot 12");
    assert_eq!(h.stats().pools.doubt.get(), 1);
    h.rooted_bank(b12, b11, T0 + 60);
    assert!(!h.file().1.contains_key(&A));
    assert_eq!(h.asked(), (vec![], vec![]));
}

/// An account given to another owner is not trusted at the root: nothing
/// says what that owner did with it. It is read by key at that root, and
/// the reply decides.
#[cfg(feature = "test-args")]
#[test]
fn an_account_in_doubt_that_is_not_trusted_is_read_at_the_root() {
    let file = CacheFile::new();
    let mut h = with_a_rooted_at_11(&file, "");
    let (b11, b12) = ((11, 101), (12, 102));
    h.event(BankEventKind::Created, b12, b11, T0 + 30);
    let given = account(A, [0x77; 32], 5, 8);
    h.feed(POOL, KIND_TX_COMMIT, &commit_with(b12, 1, &given, &[1; 8]));
    h.event(BankEventKind::Frozen, b12, b11, T0 + 31);
    assert_eq!(h.asked(), (vec![], vec![]));
    h.event(BankEventKind::Rooted, b12, b11, T0 + 32);
    let [(read, ref keys)] = h.asked().1[..] else {
        panic!("A is not read");
    };
    assert_eq!(keys, &vec![A]);
    assert!(h.settled(), "this read is about the file only");
    assert!(h.file().1.contains_key(&A));
    h.feed(K, KIND_QUERY_REPLY, &read_reply(read, b12, &[(A, None)], 0));
    assert!(!h.file().1.contains_key(&A));
    let pools = &h.stats().pools;
    assert_eq!((pools.doubt.get(), pools.doubt_reads.get()), (0, 1));
}

/// An account a reply listed is missing in the read at the root, and a
/// bank above the root has it again, without all of its data: it stays
/// held, now for that bank, and L does not reach that bank before it is
/// stored.
#[cfg(feature = "test-args")]
#[test]
fn a_held_account_made_again_above_the_root_stays_held() {
    let file = CacheFile::new();
    drop(with_a_rooted_at_11(&file, ""));
    let root = (12, 102);
    let mut h = Harness::new(&cache_config(&file, ""));
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, root, T0 + 2));
    let (changed, read) = h.asked();
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(read[0].0, root, &[(A, Some(&[1; 8]))], 0),
    );
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &listed_reply(
            changed[0].0,
            Some((root, CHANGED_ROOTED)),
            0,
            root,
            &[(B, 8)],
        ),
    );
    let [(read, ref keys)] = h.asked().1[..] else {
        panic!("B is not read");
    };
    assert_eq!(keys, &vec![B]);
    let b13 = (13, 103);
    h.event(BankEventKind::Created, b13, root, T0 + 50);
    let cut = AccountWrite {
        acct_flags: ACCT_DATA_TRUNCATED,
        ..account(B, OWNER, 7, 100)
    };
    h.feed(POOL, KIND_TX_COMMIT, &commit_with(b13, 1, &cut, &[1; 8]));
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(read, root, &[(B, None)], 0),
    );
    assert_eq!(h.stats().pools.held.get(), 1);
    h.event(BankEventKind::Frozen, b13, root, T0 + 60);
    h.event(BankEventKind::Rooted, b13, root, T0 + 61);
    h.caught_up(T0 + 62);
    // Bank 12 has no `frozen` event here, so L could only go to 13.
    assert_eq!(h.file().0, Some(11), "B of bank 13 is not stored yet");
    let [(read, _)] = h.asked().1[..] else {
        panic!("B is not read again");
    };
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(read, b13, &[(B, Some(&[7; 100]))], 0),
    );
    assert_eq!(h.file().1[&B], (13, vec![7; 100]));
    assert_eq!(h.file().0, Some(13));
}

// ------------------------------------------------ what the set cannot keep

/// A file with `n` entries that another module stored, L at 10, and a
/// module started with it.
#[cfg(feature = "test-args")]
fn started_with_entries(file: &CacheFile, n: u64) -> Harness {
    let config = |extra: &str| {
        let fixed = "cache_entries=70000\ncache_bytes=8388608\ncache_label=test\nstats_secs=0";
        format!(
            "owners={}\ncache={}\n{fixed}\n{extra}",
            hex_key(&OWNER),
            file.path().display()
        )
    };
    {
        use mev_pool_cache::file::{Ledger, Options, open};
        let mut o = Options::new(file.path(), 70_000, 8 << 20);
        o.label = "test".to_owned();
        let h = Harness::new(&config(""));
        let shred = h
            .module
            .mirror()
            .pools()
            .unwrap()
            .cache()
            .unwrap()
            .ledger_stated();
        assert!(shred);
        drop(h);
        o.ledger = Ledger::ShredVersion(SHRED_VERSION);
        let mut c = open(&o).cache.unwrap();
        for i in 0..n {
            let mut key = [0xEE; 32];
            key[..8].copy_from_slice(&i.to_be_bytes());
            c.put(&key, &OWNER, 5, &[1; 8]).unwrap();
        }
        assert!(c.set_last_complete_slot(10));
    }
    Harness::new(&config(""))
}

/// The watch list is full: an account found without its data is held and
/// can never be read.
#[cfg(feature = "test-args")]
#[test]
fn review_c_more_entries_than_the_module_tracks() {
    let file = CacheFile::new();
    let mut h = started_with_entries(&file, crate::mirror::MAX_DISCOVERED as u64 + 10);
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    let (changed, _) = h.asked();
    println!("REVIEW many: asked {changed:?}");
    if let Some((id, _)) = changed.first() {
        h.feed(
            K,
            KIND_CHANGED_REPLY,
            &listed_reply(*id, None, 0, ROOT, &[]),
        );
    }
    let pools = h.module.mirror().pools().unwrap();
    println!(
        "REVIEW many: gap {:?}, mark {}",
        pools.start().gap(),
        pools.cache().unwrap().entries_missing()
    );
    assert!(
        !(pools.start().gap() == mev_pool_cache::start::Gap::Complete),
        "{} keys are not tracked",
        10
    );
    // A reason of its own, and the file has its mark.
    assert_eq!(
        (h.stats().pools.gap.get(), h.stats().pools.why.get()),
        (2, 8)
    );
    assert!(h.logged("placeholder: pool set incomplete (NotKept), l=10; running on"));
    assert_eq!(
        h.fake
            .logs()
            .iter()
            .filter(|line| line.contains("placeholder: pool set incomplete (NotKept)"))
            .count(),
        1,
        "NotKept is logged once"
    );
    // What to do about it, which no fill does.
    assert!(h.logged("(cache_entries, cache_bytes) or the list of accounts of the module is full"));
    assert!(h.logged("No fill helps before a restart with more room"));
}

/// The watch list is full and a record brings a new account without all of
/// its data. It can never be read by key, so nothing waits for it: no key
/// is held, the set is incomplete and no root starts a read of every key.
#[cfg(feature = "test-args")]
#[test]
fn an_account_that_cannot_be_tracked_is_not_held() {
    let file = CacheFile::new();
    let mut h = started_with_entries(&file, crate::mirror::MAX_DISCOVERED as u64);
    let pools = &h.stats().pools;
    assert_eq!((pools.gap.get(), pools.entries_missing.get()), (0, 0));
    let cut = AccountWrite {
        acct_flags: ACCT_DATA_TRUNCATED,
        ..account(B, OWNER, 7, 100)
    };
    h.feed(
        POOL,
        KIND_TX_COMMIT,
        &commit_with((11, 101), 1, &cut, &[1; 8]),
    );
    let pools = &h.stats().pools;
    assert_eq!((pools.held.get(), pools.unread.get()), (0, 1));
    assert_eq!(
        (
            pools.gap.get(),
            pools.why.get(),
            pools.entries_missing.get()
        ),
        (2, 8, 1)
    );
    // With all of its data it is stored, but not tracked.
    h.feed(POOL, KIND_TX_COMMIT, &store((11, 101), 2, C, &[3; 8]));
    assert!(h.file().1.contains_key(&C));
    assert_eq!(h.stats().pools.held.get(), 0);
}

/// The report says how old L is, in seconds and in slots.
#[cfg(feature = "test-args")]
#[test]
fn the_report_says_how_old_l_is() {
    let file = CacheFile::new();
    let mut h = with_a_rooted_at_11(&file, "");
    let age = |h: &Harness| {
        let pools = &h.stats().pools;
        (pools.l.get(), pools.l_age_s.get(), pools.l_behind.get())
    };
    assert_eq!(age(&h), (11, 0, 0));
    h.fake.advance(90_000_000_000);
    h.event(BankEventKind::Created, (14, 104), (11, 101), T0 + 30);
    h.event(BankEventKind::Frozen, (14, 104), (11, 101), T0 + 31);
    h.event(BankEventKind::Rooted, (14, 104), (11, 101), T0 + 32);
    assert_eq!(age(&h), (11, 90, 3), "no caught up record");
    h.caught_up(T0 + 40);
    assert_eq!(age(&h), (14, 0, 0));
}

// ------------------------------------------- what L and new entries wait for

/// A bank whose record lost its list of writes is short: it may have made
/// again an account that a bank below it closed, and nothing names that.
/// L goes up to the bank before it and waits there for the read that is
/// owed for it.
#[cfg(feature = "test-args")]
#[test]
fn l_waits_for_the_read_owed_for_a_cut_list_of_writes() {
    let file = CacheFile::new();
    let mut h = with_a_rooted_at_11(&file, "");
    let (b11, b12, b13) = ((11, 101), (12, 102), (13, 103));
    h.event(BankEventKind::Created, b12, b11, T0 + 50);
    h.feed(POOL, KIND_TX_COMMIT, &close(b12, 1, A));
    h.event(BankEventKind::Frozen, b12, b11, T0 + 51);
    h.event(BankEventKind::Created, b13, b12, T0 + 52);
    h.feed(
        POOL,
        KIND_TX_COMMIT,
        &commit_record(b13, 1, None, TX_WRITES_TRUNCATED),
    );
    h.event(BankEventKind::Frozen, b13, b12, T0 + 53);
    h.caught_up(T0 + 54);
    let (changed, read) = h.asked();
    let [(id, _)] = changed[..] else {
        panic!("not asked what changed");
    };
    // The file has A as the list names it, so A is not held.
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &listed_reply(id, Some((b13, 0)), 0, b11, &[(A, 8)]),
    );
    h.event(BankEventKind::Rooted, b12, b11, T0 + 60);
    assert!(!h.file().1.contains_key(&A), "gone at 12");
    h.event(BankEventKind::Rooted, b13, b12, T0 + 61);
    h.caught_up(T0 + 62);
    assert_eq!(h.file().0, Some(12), "a read at 13 is owed");
    let [(read, ref keys)] = read[..] else {
        panic!("A is not read");
    };
    assert_eq!(keys, &vec![A]);
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(read, b13, &[(A, Some(&[6; 8]))], 0),
    );
    h.tick();
    assert_eq!(h.file().1[&A], (13, vec![6; 8]));
    assert_eq!(h.file().0, Some(13));
}

/// The read for short bank 13 is made in bank 14, above it. L does not pass
/// 13 before the root has reached 14. If the root takes the fork without
/// 14, that read counts for nothing: L waits for another one.
#[cfg(feature = "test-args")]
#[test]
fn l_waits_until_the_bank_that_was_read_is_rooted() {
    for dropped in [false, true] {
        let file = CacheFile::new();
        let mut h = with_a_rooted_at_11(&file, "");
        let (b11, b12, b13) = ((11, 101), (12, 102), (13, 103));
        let (b14, b15) = ((14, 104), (15, 105));
        h.event(BankEventKind::Created, b12, b11, T0 + 50);
        h.event(BankEventKind::Frozen, b12, b11, T0 + 51);
        h.event(BankEventKind::Created, b13, b12, T0 + 52);
        let cut = commit_record(b13, 1, None, TX_WRITES_TRUNCATED);
        h.feed(POOL, KIND_TX_COMMIT, &cut);
        h.event(BankEventKind::Created, b14, b13, T0 + 53);
        // Only bank 14 is there to be read: 13 is answered late.
        h.event(BankEventKind::Frozen, b14, b13, T0 + 54);
        let (changed, read) = h.asked();
        assert!(changed.len() <= 1, "{changed:?}");
        let [(id, ref keys)] = read[..] else {
            panic!("A is not read: {read:?}");
        };
        assert_eq!(keys, &vec![A]);
        h.feed(
            K,
            KIND_QUERY_REPLY,
            &read_reply(id, b14, &[(A, Some(&[6; 8]))], 0),
        );
        h.event(BankEventKind::Frozen, b13, b12, T0 + 55);
        h.event(BankEventKind::Created, b15, b13, T0 + 56);
        h.event(BankEventKind::Frozen, b15, b13, T0 + 57);
        h.caught_up(T0 + 58);
        for (id, _) in changed.into_iter().chain(h.asked().0) {
            h.feed(
                K,
                KIND_CHANGED_REPLY,
                &listed_reply(id, Some((b13, 0)), 0, b11, &[]),
            );
        }
        h.event(BankEventKind::Rooted, b12, b11, T0 + 60);
        h.event(BankEventKind::Rooted, b13, b12, T0 + 61);
        h.caught_up(T0 + 62);
        assert_eq!(h.file().0, Some(12), "14 is not rooted");
        if dropped {
            h.event(BankEventKind::Rooted, b15, b13, T0 + 63);
            h.caught_up(T0 + 64);
            assert_eq!(h.file().0, Some(12), "the read of 14 counts for nothing");
            let (_, read) = h.asked();
            let [(id, _)] = read[..] else {
                panic!("not read again: {read:?}");
            };
            h.feed(
                K,
                KIND_QUERY_REPLY,
                &read_reply(id, b15, &[(A, Some(&[7; 8]))], 0),
            );
            h.caught_up(T0 + 66);
            assert_eq!(h.file().0, Some(15));
        } else {
            h.event(BankEventKind::Rooted, b14, b13, T0 + 63);
            h.caught_up(T0 + 64);
            assert_eq!(h.file().0, Some(14));
        }
    }
}

/// Bank 13 is short. A is not read for it, because bank 14 wrote it in full.
/// Then it turns out that bank 14 lost writes, by a record without its list
/// of them or by a loss: A was not known there after all. L does not pass 13
/// on the strength of that read.
#[cfg(feature = "test-args")]
#[test]
fn what_a_bank_lost_takes_back_the_read_for_an_earlier_bank() {
    for by_loss in [false, true] {
        let file = CacheFile::new();
        let mut h = with_a_rooted_at_11(&file, "");
        let (b11, b12, b13, b14) = ((11, 101), (12, 102), (13, 103), (14, 104));
        let chain = [(b12, b11), (b13, b12), (b14, b13)];
        for (bank, parent) in chain {
            h.event(BankEventKind::Created, bank, parent, T0 + 4 * bank.0);
            if bank == b14 {
                h.feed(POOL, KIND_TX_COMMIT, &store(b14, 1, A, &[4; 8]));
            }
            h.event(BankEventKind::Frozen, bank, parent, T0 + 4 * bank.0 + 1);
        }
        let cut = |bank, seq| commit_record(bank, seq, None, TX_WRITES_TRUNCATED);
        h.feed(POOL + 1, KIND_TX_COMMIT, &cut(b13, 1));
        let (mut changed, read) = h.asked();
        assert_eq!(read, vec![], "A is known in bank 14");
        if by_loss {
            h.feed(POOL, KIND_LOSS, &loss(POOL, T0 + 59));
        } else {
            h.feed(POOL + 1, KIND_TX_COMMIT, &cut(b14, 2));
        }
        assert!(!h.module.mirror().trusted_at(&[A], b14.1));
        h.caught_up(T0 + 60);
        for (bank, parent) in chain {
            h.event(BankEventKind::Rooted, bank, parent, T0 + 60 + bank.0);
        }
        h.caught_up(T0 + 80);
        // What changed is answered for every bank, A is not.
        for _ in 0..8 {
            for (id, scope) in core::mem::take(&mut changed) {
                let banks = match scope {
                    ChangedScope::Bank { slot, bank_id } => vec![(slot, bank_id)],
                    ChangedScope::FromSlot(from) => chain
                        .iter()
                        .map(|(bank, _)| *bank)
                        .filter(|bank| bank.0 > from)
                        .collect(),
                };
                for (at, bank) in banks.iter().enumerate() {
                    let more = if at + 1 < banks.len() { REPLY_MORE } else { 0 };
                    let reply = listed_reply(id, Some((*bank, 0)), more, b14, &[]);
                    h.feed(K, KIND_CHANGED_REPLY, &reply);
                }
            }
            h.fake.advance(100_000_000);
            h.tick();
            changed.extend(h.asked().0);
        }
        assert!(h.file().0 < Some(13), "by_loss {by_loss}: {:?}", h.file().0);
    }
}

/// Bank 12 closed A, and the entry left the file. Bank 13 lost its list of
/// writes; the reply about it names A, so A is held for 13. Root 12 knows A
/// as gone. That does not decide about 13.
#[cfg(feature = "test-args")]
#[test]
fn a_held_key_is_not_decided_below_the_bank_that_named_it() {
    let file = CacheFile::new();
    let mut h = with_a_rooted_at_11(&file, "");
    let (b11, b12, b13) = ((11, 101), (12, 102), (13, 103));
    h.event(BankEventKind::Created, b12, b11, T0 + 50);
    h.feed(POOL, KIND_TX_COMMIT, &close(b12, 1, A));
    h.event(BankEventKind::Frozen, b12, b11, T0 + 51);
    h.event(BankEventKind::Rooted, b12, b11, T0 + 52);
    assert!(!h.file().1.contains_key(&A));
    h.event(BankEventKind::Created, b13, b12, T0 + 53);
    let cut = commit_record(b13, 1, None, TX_WRITES_TRUNCATED);
    h.feed(POOL, KIND_TX_COMMIT, &cut);
    h.event(BankEventKind::Frozen, b13, b12, T0 + 54);
    h.caught_up(T0 + 55);
    let (changed, read) = h.asked();
    let ([(id, _)], [(read, _)]) = (&changed[..], &read[..]) else {
        panic!("{changed:?} {read:?}");
    };
    let names_a = listed_reply(*id, Some((b13, 0)), 0, b12, &[(A, 8)]);
    h.feed(K, KIND_CHANGED_REPLY, &names_a);
    h.tick();
    assert_eq!(h.stats().pools.held.get(), 1);
    let found = read_reply(*read, b13, &[(A, Some(&[6; 8]))], 0);
    h.feed(K, KIND_QUERY_REPLY, &found);
    assert_eq!(h.stats().pools.held.get(), 0);
    assert_eq!(h.file().1[&A], (13, vec![6; 8]));
}

/// A is in doubt since bank 12, which closed it and made it again. Bank 13
/// closes it for good. A root at 12 has it, which does not end the doubt.
#[cfg(feature = "test-args")]
#[test]
fn a_second_close_above_the_root_keeps_the_doubt_open() {
    let file = CacheFile::new();
    let mut h = with_a_rooted_at_11(&file, "");
    let (b11, b12, b13) = ((11, 101), (12, 102), (13, 103));
    h.event(BankEventKind::Created, b12, b11, T0 + 50);
    h.feed(POOL, KIND_TX_COMMIT, &close(b12, 1, A));
    h.feed(POOL, KIND_TX_COMMIT, &store(b12, 2, A, &[4; 8]));
    h.event(BankEventKind::Frozen, b12, b11, T0 + 51);
    h.event(BankEventKind::Created, b13, b12, T0 + 52);
    h.feed(POOL, KIND_TX_COMMIT, &close(b13, 1, A));
    h.event(BankEventKind::Frozen, b13, b12, T0 + 53);
    h.event(BankEventKind::Rooted, b12, b11, T0 + 54);
    assert!(h.file().1.contains_key(&A));
    h.event(BankEventKind::Rooted, b13, b12, T0 + 55);
    assert!(!h.file().1.contains_key(&A), "closed at 13");
}

/// The reply names C for bank 12, which made it, and for bank 17, which
/// made it again after a close in 14. The read at root 15 finds it
/// missing. Banks 16 to 18 were live at the activation, so no record of
/// them comes: L stays until every key was read from bank 18 or above, and
/// the root has reached it.
#[cfg(feature = "test-args")]
#[test]
fn l_waits_for_the_read_owed_for_banks_from_before_the_activation() {
    let file = CacheFile::new();
    drop(with_a_rooted_at_11(&file, ""));
    let b = |slot: u64| (slot, 90 + slot);
    let root = b(15);
    let mut h = Harness::new(&cache_config(&file, ""));
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, root, T0 + 2));
    for slot in 16..=18 {
        h.event(BankEventKind::Created, b(slot), b(slot - 1), T0);
    }
    let (changed, read) = h.asked();
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(read[0].0, root, &[(A, Some(&[1; 8]))], 0),
    );
    for slot in 12..=18 {
        let listed: &[(Pubkey, u64)] = match slot {
            12 => &[(C, 8)],
            17 => &[(C, 16)],
            _ => &[],
        };
        let flags = if slot <= 15 { CHANGED_ROOTED } else { 0 };
        let more = if slot == 18 { 0 } else { REPLY_MORE };
        h.feed(
            K,
            KIND_CHANGED_REPLY,
            &listed_reply(changed[0].0, Some((b(slot), flags)), more, root, listed),
        );
    }
    let [(read, ref keys)] = h.asked().1[..] else {
        panic!("C is not read");
    };
    assert_eq!(keys, &vec![C]);
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(read, root, &[(C, None)], 0),
    );
    assert_eq!(h.stats().pools.held.get(), 0);
    let there = |bank: (u64, u64), key: &Pubkey| -> Option<&[u8]> {
        match *key {
            A => Some(&[1; 8]),
            _ => (bank.0 >= 17).then_some(&[7; 16]),
        }
    };
    let mut reads = Vec::new();
    for slot in 16..=17 {
        h.event(BankEventKind::Frozen, b(slot), b(slot - 1), T0 + 40 + slot);
        reads.extend(h.answer_all(there));
        h.event(BankEventKind::Rooted, b(slot), b(slot - 1), T0 + 60 + slot);
        reads.extend(h.answer_all(there));
    }
    h.caught_up(T0 + 90);
    reads.extend(h.answer_all(there));
    assert!(reads.iter().all(|(_, keys)| *keys == vec![C]), "{reads:?}");
    assert_eq!(h.file().0, Some(11), "a read at 18 is owed");
    h.event(BankEventKind::Frozen, b(18), b(17), T0 + 91);
    let read = h.answer_all(there);
    assert_eq!(read, vec![(b(18), vec![A, C])]);
    h.caught_up(T0 + 92);
    assert_eq!(h.file().0, Some(11), "and the root at 18");
    h.event(BankEventKind::Rooted, b(18), b(17), T0 + 93);
    h.caught_up(T0 + 94);
    h.answer_all(there);
    assert_eq!(h.file().1[&C].1, vec![7; 16]);
    assert_eq!(h.file().0, Some(18));
}

/// Cut data in every bank, as on a leader with full batches: one record
/// without its body and one without all of the data. Both name A, so no
/// bank is short: A is read, and no other key, and L follows the root
/// although that read is never answered.
#[cfg(feature = "test-args")]
#[test]
fn l_follows_the_root_with_cut_data_in_every_bank() {
    let file = CacheFile::new();
    let mut h = with_a_rooted_at_11(&file, "");
    let mut parent = (11, 101);
    for slot in 12..=20u64 {
        let (bank, ns) = ((slot, 90 + slot), T0 + slot * 100);
        h.event(BankEventKind::Created, bank, parent, ns);
        let whole = account(A, OWNER, 5, 8);
        h.feed(
            POOL,
            KIND_TX_COMMIT,
            &commit_record(bank, 1, Some((&whole, &[3; 8])), TX_BODY_OMITTED),
        );
        let cut = AccountWrite {
            acct_flags: ACCT_DATA_TRUNCATED,
            ..account(A, OWNER, 5, 8)
        };
        h.feed(POOL, KIND_TX_COMMIT, &commit_with(bank, 2, &cut, &[3; 4]));
        h.event(BankEventKind::Frozen, bank, parent, ns + 1);
        h.caught_up(ns + 2);
        // The bank without a body is asked for.
        let (changed, read) = h.asked();
        let first = if slot == 12 { 1 } else { 0 };
        assert_eq!(read.len(), first, "one request at a time");
        assert!(read.iter().all(|(_, keys)| *keys == vec![A]));
        for (id, _) in changed {
            h.feed(
                K,
                KIND_CHANGED_REPLY,
                &listed_reply(id, Some((bank, 0)), 0, parent, &[(A, 8)]),
            );
        }
        h.event(BankEventKind::Rooted, bank, parent, ns + 3);
        assert!(!h.module.mirror().needs_baseline(), "not every key");
        assert!(!h.module.mirror().read_owed(), "no bank is short");
        assert_eq!(h.file().0, Some(slot));
        // The next request from L has its turn.
        h.fake.advance(100_000_000);
        h.tick();
        parent = bank;
    }
}

/// The steps of 60 banks with the root 31 behind, every bank with a new
/// account, and `extra` new ones that their records do not give whole. Each
/// request is answered once the next bank is frozen. Returns by how many
/// slots L was behind the root after each root.
#[cfg(feature = "test-args")]
fn l_behind_the_root(extra: bool) -> Vec<u64> {
    let file = CacheFile::new();
    let mut h = with_a_rooted_at_11(&file, "cache_entries=512\ncache_bytes=65536\n");
    let bank = |slot: u64| (slot, 90 + slot);
    let mut behind = Vec::new();
    for slot in 12..=71u64 {
        let (at, parent, ns) = (bank(slot), bank(slot - 1), T0 + slot * 100);
        h.event(BankEventKind::Created, at, parent, ns);
        let key = |n: u8| [[slot as u8; 16], [n; 16]].concat().try_into().unwrap();
        h.feed(POOL, KIND_TX_COMMIT, &store(at, 1, key(1), &[3; 8]));
        if extra {
            let cut = |n: u8, acct_flags: u32| AccountWrite {
                acct_flags,
                ..account(key(n), OWNER, 5, 8)
            };
            let records = [
                commit_with(at, 2, &cut(2, ACCT_DATA_TRUNCATED), &[3; 4]),
                commit_with(at, 3, &cut(3, ACCT_DATA_OMITTED), &[]),
                commit_record(at, 4, Some((&cut(4, 0), &[3; 8])), TX_BODY_OMITTED),
            ];
            for record in &records {
                h.feed(POOL, KIND_TX_COMMIT, record);
            }
            let held = h.module.mirror().pools().unwrap().start().held();
            assert!(held >= 3, "held {held}");
        }
        // The requests of the bank before, each from that bank: none is
        // made at the root, for a new entry in doubt neither.
        for (read, _) in h.answer_all(|_, _| Some(&[3; 8])) {
            assert_eq!(read, parent);
        }
        h.event(BankEventKind::Frozen, at, parent, ns + 1);
        h.caught_up(ns + 2);
        if let Some(root) = slot.checked_sub(31).filter(|root| *root >= 12) {
            h.event(BankEventKind::Rooted, bank(root), bank(root - 1), ns + 3);
            behind.push(root - h.file().0.unwrap());
        }
        h.fake.advance(100_000_000);
        h.tick();
    }
    if extra {
        assert_eq!(h.file().1.len(), 1 + 60 * 4 - 3, "the last are asked for");
    }
    behind
}

/// New accounts that come without all of their data, in every bank: each is
/// held for its read, and that read goes to the next frozen bank. So it is
/// answered long before the root is there, and L is no further behind the
/// root than without such accounts: not at all.
#[cfg(feature = "test-args")]
#[test]
fn new_accounts_with_cut_data_do_not_hold_l() {
    let without = l_behind_the_root(false);
    assert_eq!(without, vec![0; 29]);
    assert_eq!(l_behind_the_root(true), without);
}

/// A new entry is in doubt from the start. Its close came before it, on
/// another ring: at the root the account is gone and the entry leaves.
#[cfg(feature = "test-args")]
#[test]
fn an_entry_stored_after_its_close_leaves_the_file() {
    let file = CacheFile::new();
    let mut h = Harness::first_start(&file, "");
    let b11 = (11, 101);
    h.feed(POOL, KIND_TX_COMMIT, &close(b11, 2, A));
    assert!(h.file().1.is_empty());
    h.feed(POOL + 1, KIND_TX_COMMIT, &store(b11, 1, A, &[1; 8]));
    assert!(h.file().1.contains_key(&A));
    assert_eq!(h.stats().pools.doubt.get(), 1);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    // A close alone does not say that every record of A was seen.
    let read = h.answer_all(|_, _| None);
    assert_eq!(read, vec![(b11, vec![A])]);
    assert!(h.file().1.contains_key(&A), "not before the root");
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 21);
    assert!(h.file().1.is_empty());
    assert_eq!(h.stats().pools.doubt.get(), 0);
    assert_eq!(h.asked(), (vec![], vec![]));
}

/// An entry of a bank that is dropped leaves the file: no record and no
/// list would ever name it as closed.
#[cfg(feature = "test-args")]
#[test]
fn an_entry_of_a_dropped_bank_leaves_the_file() {
    let file = CacheFile::new();
    let mut h = with_a_rooted_at_11(&file, "");
    let (b11, b12, b13) = ((11, 101), (12, 102), (13, 103));
    h.event(BankEventKind::Created, b12, b11, T0 + 30);
    h.event(BankEventKind::Created, b13, b11, T0 + 31);
    h.found(b12, 1, B, &[2; 8]);
    h.event(BankEventKind::Frozen, b13, b11, T0 + 32);
    h.event(BankEventKind::Rooted, b13, b11, T0 + 33);
    // Nothing is known of B on this chain, so it is read.
    let read = h.answer_all(|_, _| None);
    assert_eq!(read, vec![(b13, vec![B])]);
    assert_eq!(h.file().1.keys().collect::<Vec<_>>(), vec![&A]);
    assert_eq!(h.stats().pools.doubt.get(), 0);
}

// -------------------------------------------------- reads at the tip

/// A module with four accounts of its owner program, read at [`ROOT`], and
/// bank 11 on top of it.
fn with_four_read() -> (Harness, [Pubkey; 4]) {
    let keys = [[1; 32], [2; 32], [3; 32], [4; 32]];
    let config = format!("{}owners={}\n", accounts_config(&keys), hex_key(&OWNER));
    let mut h = Harness::new(&config);
    h.settle(&keys);
    (h, keys)
}

/// A record without the body of its transaction, one that cuts the data and
/// one that leaves it out each name an account that is not trusted from
/// there on. Those are read from the next frozen bank, and no others; the
/// mirror stays settled. A close has no data to leave out.
#[test]
fn accounts_named_without_their_data_are_read_from_the_next_frozen_bank() {
    let (mut h, keys) = with_four_read();
    let b11 = (11, 101);
    let cut = |key: Pubkey, acct_flags: u32| AccountWrite {
        acct_flags,
        ..account(key, OWNER, 5, 8)
    };
    let closed = AccountWrite {
        acct_flags: ACCT_CLOSED,
        ..account(keys[3], OWNER, 0, 0)
    };
    let whole = account(keys[0], OWNER, 5, 8);
    let records = [
        commit_record(b11, 1, Some((&whole, &[3; 8])), TX_BODY_OMITTED),
        commit_with(b11, 2, &cut(keys[1], ACCT_DATA_TRUNCATED), &[3; 4]),
        commit_with(b11, 3, &cut(keys[2], ACCT_DATA_OMITTED), &[]),
        commit_with(b11, 4, &closed, &[]),
    ];
    for record in &records {
        h.feed(POOL, KIND_TX_COMMIT, record);
    }
    let trusted =
        |h: &Harness, bank: u64| keys.map(|key| h.module.mirror().trusted_at(&[key], bank));
    assert_eq!(trusted(&h, b11.1)[..3], [false; 3]);
    assert_eq!(h.fake.take(), vec![], "the bank is live");
    assert!(h.settled(), "no bank is short");
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    let read = h.answer_all(|_, _| Some(&[3; 8]));
    assert_eq!(read, vec![(b11, keys[..3].to_vec())]);
    assert_eq!(trusted(&h, b11.1)[..3], [true; 3], "before the root");
    // In what follows too, and nothing is read again at the root.
    let b12 = (12, 102);
    h.event(BankEventKind::Created, b12, b11, T0 + 21);
    assert_eq!(trusted(&h, b12.1)[..3], [true; 3]);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 22);
    h.tick();
    assert_eq!(h.fake.take(), vec![]);
}

/// An account that two banks of one chain name is asked for once.
#[test]
fn a_key_that_two_banks_name_is_read_once() {
    let (mut h, keys) = with_four_read();
    let (b11, b12) = ((11, 101), (12, 102));
    h.event(BankEventKind::Created, b12, b11, T0 + 20);
    let whole = account(keys[0], OWNER, 5, 8);
    for bank in [b11, b12] {
        let record = commit_record(bank, 1, Some((&whole, &[3; 8])), TX_BODY_OMITTED);
        h.feed(POOL, KIND_TX_COMMIT, &record);
    }
    // Both freeze while no query is possible.
    h.fake.query_status.store(MEV_DROPPED, Ordering::SeqCst);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 21);
    h.event(BankEventKind::Frozen, b12, b11, T0 + 22);
    h.fake.take();
    h.fake.query_status.store(0, Ordering::SeqCst);
    h.fake.advance(BACKOFF_MAX_NS);
    h.tick();
    let read = h.answer_all(|_, _| Some(&[3; 8]));
    assert_eq!(read, vec![(b12, vec![keys[0]])]);
}

/// The bank that answered is dropped, and the one that named the account
/// is not: the account is read again.
#[test]
fn a_key_is_read_again_if_the_bank_that_answered_is_dropped() {
    let (mut h, keys) = with_four_read();
    let (b11, b12, b13) = ((11, 101), (12, 102), (13, 103));
    let whole = account(keys[0], OWNER, 5, 8);
    let record = commit_record(b11, 1, Some((&whole, &[3; 8])), TX_BODY_OMITTED);
    h.feed(POOL, KIND_TX_COMMIT, &record);
    h.event(BankEventKind::Created, b12, b11, T0 + 20);
    h.event(BankEventKind::Created, b13, b11, T0 + 21);
    h.fake.query_status.store(MEV_DROPPED, Ordering::SeqCst);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 22);
    h.event(BankEventKind::Frozen, b12, b11, T0 + 23);
    h.fake.take();
    h.fake.query_status.store(0, Ordering::SeqCst);
    h.fake.advance(BACKOFF_MAX_NS);
    h.tick();
    let read = h.answer_all(|_, _| Some(&[3; 8]));
    assert_eq!(read, vec![(b12, vec![keys[0]])]);
    h.event(BankEventKind::Frozen, b13, b11, T0 + 24);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 25);
    assert_eq!(h.fake.take(), vec![]);
    h.event(BankEventKind::Rooted, b13, b11, T0 + 26);
    let read = h.answer_all(|_, _| Some(&[3; 8]));
    assert_eq!(read, vec![(b13, vec![keys[0]])]);
    assert!(h.module.mirror().trusted_at(&[keys[0]], b13.1));
}

/// A record of another ring comes after its bank was rooted and ends the
/// trust in its account: the account is read again.
#[test]
fn a_key_is_read_again_if_a_record_comes_after_the_root() {
    let (mut h, keys) = with_four_read();
    let b11 = (11, 101);
    let whole = account(keys[0], OWNER, 5, 8);
    let record = commit_record(b11, 1, Some((&whole, &[3; 8])), TX_BODY_OMITTED);
    h.feed(POOL, KIND_TX_COMMIT, &record);
    h.feed(POOL, KIND_TX_COMMIT, &store(b11, 2, keys[0], &[4; 8]));
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 21);
    let trusted = |h: &Harness| h.module.mirror().trusted_at(&[keys[0]], b11.1);
    assert!(trusted(&h), "the second record has all of it");
    assert_eq!(h.fake.take(), vec![]);
    h.feed(POOL + 1, KIND_TX_COMMIT, &store(b11, 3, keys[0], &[5; 8]));
    assert!(!trusted(&h));
    let read = h.answer_all(|_, _| Some(&[5; 8]));
    assert_eq!(read, vec![(b11, vec![keys[0]])]);
    assert!(trusted(&h));
}

/// A record without its list of writes comes after its bank was read: an
/// account that was not read, because the feed had brought it, is not
/// trusted any more. It is read now, and only it.
#[test]
fn a_cut_list_after_the_read_of_its_bank_starts_the_read_again() {
    let (mut h, keys) = with_four_read();
    let b12 = (12, 102);
    h.feed(POOL, KIND_LOSS, &loss(POOL, T0 + 20));
    h.event(BankEventKind::Created, b12, (11, 101), T0 + 21);
    h.feed(POOL, KIND_TX_COMMIT, &store(b12, 1, keys[0], &[4; 8]));
    h.event(BankEventKind::Frozen, b12, (11, 101), T0 + 22);
    let read = h.answer_all(|_, _| Some(&[3; 8]));
    assert_eq!(read, vec![(b12, keys[1..].to_vec())]);
    h.feed(
        POOL + 1,
        KIND_TX_COMMIT,
        &commit_record(b12, 2, None, TX_WRITES_TRUNCATED),
    );
    assert!(!h.module.mirror().trusted_at(&[keys[0]], b12.1));
    let read = h.answer_all(|_, _| Some(&[4; 8]));
    assert_eq!(read, vec![(b12, vec![keys[0]])]);
    assert!(h.module.mirror().trusted_at(&keys, b12.1));
}

/// While a read of every key goes on, an account that a record names has its
/// turn between two requests of it. What has been read can be used before
/// the rest is here.
#[test]
fn a_named_key_does_not_wait_for_the_end_of_a_long_read() {
    let keys: Vec<Pubkey> = (0..250u8).map(|n| [n; 32]).collect();
    let config = format!("{}owners={}\n", accounts_config(&keys), hex_key(&OWNER));
    let mut h = Harness::new(&config);
    h.fake.take();
    let active = activation(1, T0 + 1);
    h.feed(RING_STATUS, KIND_SUBSCRIPTION_ACTIVE, &active);
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    let answer = |h: &mut Harness| {
        let sent = h.fake.take();
        let [Sent::GetAccounts { id, bank, ref keys }] = sent[..] else {
            panic!("{sent:?}");
        };
        h.feed(K, KIND_QUERY_REPLY, &accounts_reply(id, bank, keys, T0 + 3));
        (bank, keys.clone())
    };
    assert_eq!(answer(&mut h), (ROOT, keys[..100].to_vec()));
    assert!(h.module.mirror().needs_baseline(), "150 keys are left");
    assert!(h.module.mirror().trusted_at(&keys[..100], ROOT.1));
    assert!(!h.module.mirror().trusted_at(&keys[100..101], ROOT.1));
    let b11 = (11, 101);
    h.event(BankEventKind::Created, b11, ROOT, T0 + 10);
    let whole = account(keys[0], OWNER, 5, 8);
    let record = commit_record(b11, 1, Some((&whole, &[3; 8])), TX_BODY_OMITTED);
    h.feed(POOL, KIND_TX_COMMIT, &record);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 11);
    assert_eq!(answer(&mut h), (ROOT, keys[100..200].to_vec()));
    assert_eq!(answer(&mut h), (b11, vec![keys[0]]));
    assert_eq!(answer(&mut h), (b11, keys[200..].to_vec()));
    assert_eq!(h.fake.take(), vec![]);
}

/// One callback passes over a bounded number of keys that need no read, at
/// the tip and at the root.
#[test]
fn one_callback_passes_over_a_bounded_number_of_keys() {
    let count = 2 * MAX_LOOKED + 10;
    let all: Vec<Pubkey> = (0..count)
        .map(|n| {
            let mut key = [7; 32];
            key[..2].copy_from_slice(&(n as u16).to_be_bytes());
            key
        })
        .collect();
    let config = format!("{}owners={}\n", accounts_config(&all), hex_key(&OWNER));
    let mut h = Harness::new(&config);
    h.fake.take();
    let active = activation(1, T0 + 1);
    h.feed(RING_STATUS, KIND_SUBSCRIPTION_ACTIVE, &active);
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    h.answer_all(|_, _| Some(&[1; 8]));
    // Bank 11 is short, so nothing is read before bank 12.
    let (b11, b12) = ((11, 101), (12, 102));
    h.event(BankEventKind::Created, b11, ROOT, T0 + 4);
    h.feed(POOL, KIND_LOSS, &loss(POOL, T0 + 5));
    assert_eq!(h.fake.take(), vec![]);
    // A bank created after the loss brings all of them but the last.
    h.event(BankEventKind::Created, b12, b11, T0 + 10);
    for (n, key) in all[..count - 1].iter().enumerate() {
        h.feed(
            POOL,
            KIND_TX_COMMIT,
            &store(b12, n as u64 + 1, *key, &[1; 8]),
        );
    }
    // Nothing to ask for in the first two callbacks.
    h.event(BankEventKind::Frozen, b12, b11, T0 + 11);
    assert!(h.fake.take().is_empty() && h.module.mirror().needs_baseline());
    h.tick();
    assert!(h.fake.take().is_empty() && h.module.mirror().needs_baseline());
    h.tick();
    let read = h.answer_all(|_, _| Some(&[1; 8]));
    assert_eq!(read, vec![(b12, vec![all[count - 1]])]);
    assert!(h.read_but_one_owed());
    // Each callback looks at the keys at the root at most twice.
    h.event(BankEventKind::Rooted, b12, b11, T0 + 12);
    assert!(!h.settled());
    h.tick();
    assert!(h.settled());
}

/// An account that is longer than a reply can carry is not read over and
/// over, and does not keep the mirror from settling.
#[test]
fn an_account_longer_than_a_reply_is_read_once() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.fake.take();
    let active = activation(1, T0 + 1);
    h.feed(RING_STATUS, KIND_SUBSCRIPTION_ACTIVE, &active);
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    let sent = h.fake.take();
    let [Sent::GetAccounts { id, bank, .. }] = sent[..] else {
        panic!("{sent:?}");
    };
    let long = AccountWrite {
        acct_flags: ACCT_DATA_TRUNCATED,
        ..account(A, OWNER, 5, 1 << 20)
    };
    let fixed = QueryReply {
        prefix: prefix(T0 + 3, bank, 1),
        query_id: id,
        reply_flags: REPLY_FROZEN,
        ..QueryReply::ZERO
    };
    let reply = encoded(|buf| {
        let mut encoder = QueryReplyEncoder::new(buf, &fixed).unwrap();
        encoder.account(&long, &[1; 8]).unwrap();
        encoder.finish().unwrap()
    });
    h.feed(K, KIND_QUERY_REPLY, &reply);
    for _ in 0..4 {
        h.fake.advance(1_000_000_000);
        h.tick();
        assert_eq!(h.fake.take(), vec![]);
    }
    assert!(h.settled());
    assert!(!h.module.mirror().trusted_at(&[A], ROOT.1));
}

/// A read of every key that takes ten slots, with a cut list of writes in
/// every fourth bank, and the root 31 behind. A bank that becomes short
/// does not start the open read again: it ends, the next one follows, and L
/// moves up to the last short bank that a read began with, as soon as the
/// root has the last bank of that read.
#[cfg(feature = "test-args")]
#[test]
fn a_read_that_takes_longer_than_the_time_between_two_short_banks_ends() {
    let keys: Vec<Pubkey> = (0..1000u16)
        .map(|n| {
            [[n as u8; 16], [(n >> 8) as u8; 16]]
                .concat()
                .try_into()
                .unwrap()
        })
        .collect();
    let file = CacheFile::new();
    let extra = format!("cache_assume_empty=1\n{}", accounts_config(&keys));
    let room = "cache_entries=2048\ncache_bytes=65536\n";
    let mut h = Harness::new(&cache_config(&file, &(extra + room)));
    h.fake.take();
    let active = activation(1, T0 + 1);
    h.feed(RING_STATUS, KIND_SUBSCRIPTION_ACTIVE, &active);
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    h.answer_all(|_, _| Some(&[1; 8]));
    h.caught_up(T0 + 3);
    assert_eq!(h.file().0, Some(ROOT.0));
    let bank = |slot: u64| (slot, 90 + slot);
    let (mut behind, mut moves) = (Vec::new(), 0);
    for slot in 11..=210u64 {
        let (at, parent, ns) = (bank(slot), bank(slot - 1), T0 + slot * 100);
        h.event(BankEventKind::Created, at, parent, ns);
        if slot.is_multiple_of(4) {
            let cut = commit_record(at, 1, None, TX_WRITES_TRUNCATED);
            h.feed(POOL, KIND_TX_COMMIT, &cut);
        }
        h.event(BankEventKind::Frozen, at, parent, ns + 1);
        h.caught_up(ns + 2);
        // One answer in each slot: 100 keys.
        let (mut answered, mut later) = (false, Vec::new());
        for sent in h.fake.take() {
            match sent {
                Sent::GetAccounts { id, bank, keys } if !answered => {
                    answered = true;
                    let reply = accounts_reply(id, bank, &keys, ns + 3);
                    h.feed(K, KIND_QUERY_REPLY, &reply);
                }
                Sent::GetChanged { id, scope, .. } => later.push((id, scope)),
                other => panic!("{other:?}"),
            }
        }
        for (id, scope) in later {
            let bank = match scope {
                ChangedScope::Bank { slot, bank_id } => Some(((slot, bank_id), 0)),
                // Asked again from L: the bank itself is asked for by id.
                ChangedScope::FromSlot(_) => None,
            };
            h.feed(K, KIND_CHANGED_REPLY, &listed_reply(id, bank, 0, ROOT, &[]));
        }
        let before = h.file().0;
        if let Some(root) = slot.checked_sub(31).filter(|root| *root > ROOT.0) {
            h.event(BankEventKind::Rooted, bank(root), bank(root - 1), ns + 4);
            behind.push(root - h.file().0.unwrap());
        }
        moves += u64::from(h.file().0 != before);
        h.fake.advance(100_000_000);
        h.tick();
    }
    // A read and the next one: twice ten slots, and the way to the next
    // frozen bank.
    let most = *behind.iter().max().unwrap();
    assert!((11..=22).contains(&most), "{behind:?}");
    assert!(moves >= 15, "{moves} moves, {behind:?}");
    let stats = h.stats();
    let reads = stats.reads_short.get();
    assert!((18..=21).contains(&reads), "{reads} reads in 200 slots");
}

/// The read for a short bank ended before T, its bank was rooted after T,
/// and then a loss comes. The read is as sure as before: the loss is of
/// later banks. The short bank stays made good.
#[test]
fn a_loss_after_the_root_does_not_take_back_a_read_from_before_t() {
    for sure in [true, false] {
        let mut h = Harness::new(&accounts_config(&[A]));
        h.settle(&[A]);
        let (b11, b12) = ((11, 101), (12, 102));
        let cut = commit_record(b11, 1, None, TX_WRITES_TRUNCATED);
        h.feed(POOL, KIND_TX_COMMIT, &cut);
        h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
        h.answer_all(|_, _| Some(&[3; 8]));
        // The clock of the module is the time at which the read ended.
        h.fake.advance(1_000);
        let now = h.fake.now.load(Ordering::SeqCst);
        h.caught_up(if sure { now } else { T0 + 21 });
        h.event(BankEventKind::Rooted, b11, ROOT, now + 1);
        assert!(!h.module.mirror().short_at_root());
        h.event(BankEventKind::Created, b12, b11, now + 2);
        h.feed(POOL, KIND_LOSS, &loss(POOL, now + 3));
        assert_eq!(h.module.mirror().short_at_root(), !sure, "sure {sure}");
    }
}

/// More named accounts than there is room for: every key that is not
/// trusted is read instead.
#[test]
fn more_named_keys_than_there_is_room_for_start_a_read_of_every_key() {
    let count = MAX_NAMED + 10;
    let keys: Vec<Pubkey> = (1..=count).map(|n| [n as u8; 32]).collect();
    let config = format!("{}owners={}\n", accounts_config(&keys), hex_key(&OWNER));
    let mut h = Harness::new(&config);
    h.settle(&keys);
    let b11 = (11, 101);
    for (n, key) in keys.iter().enumerate() {
        let whole = account(*key, OWNER, 5, 8);
        let seq = n as u64 + 1;
        let record = commit_record(b11, seq, Some((&whole, &[3; 8])), TX_BODY_OMITTED);
        h.feed(POOL, KIND_TX_COMMIT, &record);
    }
    assert_eq!(
        h.stats().reads_every_key.get(),
        2,
        "the first, and this one"
    );
    assert!(!h.module.mirror().read_owed(), "no bank is short");
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.answer_all(|_, _| Some(&[3; 8]));
    assert!(h.module.mirror().trusted_at(&keys, b11.1));
}

/// Regression: overflowing the named-key list raises
/// `reads.from_slot`. A new activation calls `read_all_anew`, which must
/// reset `reads.from_slot` so the module does not stay stuck waiting for a
/// higher slot from before the activation.
#[test]
fn read_all_anew_resets_from_slot_after_named_overflow() {
    let count = MAX_NAMED + 1;
    let keys: Vec<Pubkey> = (1..=count).map(|n| [n as u8; 32]).collect();
    let config = format!("{}owners={}\n", accounts_config(&keys), hex_key(&OWNER));
    let mut h = Harness::new(&config);
    h.settle(&keys);
    // Overflow `reads.named` with records for a higher slot (20) whose bank
    // was never created in the tree, raising `reads.from_slot` to 20 while
    // `highest_slot` remains 11.
    let b20 = (20, 120);
    for (n, key) in keys.iter().enumerate() {
        let whole = account(*key, OWNER, 5, 8);
        let seq = n as u64 + 1;
        let record = commit_record(b20, seq, Some((&whole, &[3; 8])), TX_BODY_OMITTED);
        h.feed(POOL, KIND_TX_COMMIT, &record);
    }
    // Freeze and root b11 (slot 11): still below `from_slot = 20`.
    let b11 = (11, 101);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 25);
    assert_eq!(h.fake.take(), vec![], "waiting for slot >= 20 before reset");
    // A new activation calls `read_all_anew`, resetting `from_slot` to 0 so
    // the read immediately runs at the rooted bank b11 (slot 11) and settles.
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 30),
    );
    let read = h.answer_all(|_, _| Some(&[3; 8]));
    assert!(!read.is_empty(), "must read at b11 after read_all_anew");
    assert!(read.iter().all(|(bank, _)| *bank == b11), "{read:?}");
    assert!(h.settled(), "must settle at root b11 after read_all_anew");
}

/// A record of bank 11 names A without its body. Bank 12, on another fork,
/// is newer and frozen first. It cannot answer for bank 11.
#[test]
fn a_named_key_is_not_read_from_a_bank_of_another_fork() {
    let mut h = Harness::new(&format!(
        "{}owners={}\n",
        accounts_config(&[A]),
        hex_key(&OWNER)
    ));
    h.settle(&[A]);
    let (b11, b12) = ((11, 101), (12, 102));
    let whole = account(A, OWNER, 5, 8);
    let record = commit_record(b11, 1, Some((&whole, &[3; 8])), TX_BODY_OMITTED);
    h.feed(POOL, KIND_TX_COMMIT, &record);
    h.event(BankEventKind::Created, b12, ROOT, T0 + 20);
    h.event(BankEventKind::Frozen, b12, ROOT, T0 + 21);
    assert_eq!(h.fake.take(), vec![]);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 22);
    let read = h.answer_all(|_, _| Some(&[3; 8]));
    assert_eq!(read, vec![(b11, vec![A])]);
    assert!(h.module.mirror().trusted_at(&[A], b11.1));
}

/// A new account comes without its data, and its bank is dropped before it
/// is frozen. The account is read at the root of the other fork.
#[test]
fn a_key_named_by_a_bank_that_is_dropped_is_read_at_the_root() {
    let mut h = Harness::new(&format!("owners={}\n", hex_key(&OWNER)));
    h.settle(&[]);
    let (b11, b12) = ((11, 101), (12, 102));
    let cut = AccountWrite {
        acct_flags: ACCT_DATA_TRUNCATED,
        ..account(B, OWNER, 7, 100)
    };
    h.feed(POOL, KIND_TX_COMMIT, &commit_with(b11, 1, &cut, &[1; 8]));
    h.event(BankEventKind::Created, b12, ROOT, T0 + 20);
    h.event(BankEventKind::Frozen, b12, ROOT, T0 + 21);
    assert_eq!(h.fake.take(), vec![]);
    h.event(BankEventKind::Rooted, b12, ROOT, T0 + 22);
    let read = h.answer_all(|_, _| None);
    assert_eq!(read, vec![(b12, vec![B])]);
    assert!(h.settled());
}

/// Without room to remember which bank answered, every key that is not
/// trusted is read when a bank is dropped.
#[test]
fn more_answers_than_there_is_room_for_start_a_read_when_a_bank_is_dropped() {
    let each = MAX_NAMED * 5 / 8;
    let keys: Vec<Pubkey> = (1..=2 * each).map(|n| [n as u8; 32]).collect();
    let config = format!("{}owners={}\n", accounts_config(&keys), hex_key(&OWNER));
    let mut h = Harness::new(&config);
    h.settle(&keys);
    let name = |h: &mut Harness, bank: (u64, u64), keys: &[Pubkey]| {
        for (n, key) in keys.iter().enumerate() {
            let whole = account(*key, OWNER, 5, 8);
            let seq = n as u64 + 1;
            let record = commit_record(bank, seq, Some((&whole, &[3; 8])), TX_BODY_OMITTED);
            h.feed(POOL, KIND_TX_COMMIT, &record);
        }
    };
    let (b11, b12, b13, b14) = ((11, 101), (12, 102), (13, 103), (14, 104));
    // Bank 11 answers for its own, and that is remembered.
    name(&mut h, b11, &keys[..each]);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    assert_eq!(h.answer_all(|_, _| Some(&[3; 8])).len(), 1);
    // Bank 14 answers for bank 12: not all of that can be remembered.
    h.event(BankEventKind::Created, b12, b11, T0 + 21);
    name(&mut h, b12, &keys[each..]);
    h.event(BankEventKind::Created, b13, b12, T0 + 22);
    h.event(BankEventKind::Created, b14, b12, T0 + 23);
    h.fake.query_status.store(MEV_DROPPED, Ordering::SeqCst);
    h.event(BankEventKind::Frozen, b12, b11, T0 + 24);
    h.event(BankEventKind::Frozen, b14, b12, T0 + 25);
    h.fake.take();
    h.fake.query_status.store(0, Ordering::SeqCst);
    h.fake.advance(BACKOFF_MAX_NS);
    h.tick();
    let read = h.answer_all(|_, _| Some(&[3; 8]));
    assert_eq!(read, vec![(b14, keys[each..].to_vec())]);
    // It is dropped. The keys of bank 12 are not known in bank 13.
    h.event(BankEventKind::Frozen, b13, b12, T0 + 26);
    for (bank, parent) in [(b11, ROOT), (b12, b11), (b13, b12)] {
        h.event(BankEventKind::Rooted, bank, parent, T0 + 27);
    }
    h.tick();
    let read = h.answer_all(|_, _| Some(&[3; 8]));
    assert_eq!(read, vec![(b13, keys[each..].to_vec())]);
    assert!(h.module.mirror().trusted_at(&keys, b13.1));
}

/// The log says how long it took until the first and until all keys were
/// trusted at the tip, after an attach and after a loss. The report counts
/// the trusted keys at the newest frozen bank, whatever the root has.
#[test]
fn the_report_tells_the_tip_from_the_root() {
    let keys: Vec<Pubkey> = (1..=150u8).map(|n| [n; 32]).collect();
    let config = format!("{}owners={}\n", accounts_config(&keys), hex_key(&OWNER));
    let mut h = Harness::new(&config);
    h.fake.take();
    let active = activation(1, T0 + 1);
    h.feed(RING_STATUS, KIND_SUBSCRIPTION_ACTIVE, &active);
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    // Two requests, 5 and 9 ms after the attach.
    for ms in [5, 4] {
        let sent = h.fake.take();
        let [Sent::GetAccounts { id, bank, ref keys }] = sent[..] else {
            panic!("{sent:?}");
        };
        h.fake.advance(ms * 1_000_000);
        h.feed(K, KIND_QUERY_REPLY, &accounts_reply(id, bank, keys, T0 + 3));
    }
    assert!(
        h.logged(
            "placeholder: keys read at the tip after attach: first_trusted_ms=5 all_ms=9 keys=150 \
             read=150 slot=10"
        ),
        "{:?}",
        h.fake.logs()
    );
    let count = |h: &mut Harness| {
        h.fake.advance(1_000_000_000);
        for _ in 0..4 {
            h.tick();
        }
        (h.stats().tip_trusted.get(), h.stats().tip_slot.get())
    };
    assert_eq!(count(&mut h), (150, 10));

    let b11 = (11, 101);
    h.event(BankEventKind::Created, b11, ROOT, T0 + 10);
    h.feed(POOL, KIND_LOSS, &loss(POOL, T0 + 20));
    h.fake.advance(300_000_000);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 21);
    assert_eq!(count(&mut h), (0, 11));
    h.answer_all(|_, _| Some(&[1; 8]));
    assert_eq!(count(&mut h), (150, 11));
    assert!(h.logged(
        "placeholder: keys read at the tip after a loss: first_trusted_ms=1300 all_ms=1300 \
         keys=150 read=150 slot=11"
    ));
    assert_eq!(h.stats().tip_ms.get(), 1300);
    assert_eq!((h.stats().trusted.get(), h.stats().read_owed.get()), (0, 1));

    // Two more losses within a second: two reads, one line.
    let lines = |h: &Harness| {
        let logs = h.fake.logs();
        logs.iter()
            .filter(|line| line.contains("after a loss"))
            .count()
    };
    let (said, reads) = (lines(&h), h.stats().reads_every_key.get());
    for (bank, parent) in [((12, 102), b11), ((13, 103), (12, 102))] {
        let ns = T0 + bank.0 * 10;
        h.event(BankEventKind::Created, bank, parent, ns);
        h.feed(POOL, KIND_LOSS, &loss(POOL, ns + 1));
        h.event(BankEventKind::Frozen, bank, parent, ns + 2);
        h.answer_all(|_, _| Some(&[1; 8]));
    }
    assert_eq!(h.stats().reads_every_key.get(), reads + 2);
    assert_eq!(lines(&h), said + 1);
}

/// What the first read of a start brings does not go into doubt: that is
/// what the root has, and it can be many at once. Except where a bank
/// above the root has closed it already: no close will come again.
#[cfg(feature = "test-args")]
#[test]
fn entries_of_a_read_at_the_root_are_in_doubt_only_if_closed_above_it() {
    let file = CacheFile::new();
    let mut h = Harness::new(&cache_config(&file, &accounts_config(&[A, B])));
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    let [(read, _)] = h.asked().1[..] else {
        panic!("not read");
    };
    let b11 = (11, 101);
    h.event(BankEventKind::Created, b11, ROOT, T0 + 10);
    h.feed(POOL, KIND_TX_COMMIT, &close(b11, 1, B));
    let found: [(Pubkey, Option<&[u8]>); 2] = [(A, Some(&[1; 8])), (B, Some(&[2; 8]))];
    h.feed(K, KIND_QUERY_REPLY, &read_reply(read, ROOT, &found, 0));
    assert_eq!(h.file().1.len(), 2);
    assert_eq!(h.stats().pools.doubt.get(), 1, "B only");
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 11);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 12);
    assert_eq!(h.file().1.keys().collect::<Vec<_>>(), vec![&A]);
    assert_eq!(h.stats().pools.doubt.get(), 0);
}

/// A reply whose root the tree does not know yet overtakes the events of
/// an older root. The tree stops trusting itself at that event, without a
/// loss: the banks are asked for again.
#[test]
fn a_tree_that_an_event_contradicts_is_asked_for_again() {
    let mut h = Harness::new(&accounts_config(&[A]));
    h.settle(&[A]);
    h.feed(RING_EVENTS, KIND_LOSS, &loss(RING_EVENTS, T0 + 20));
    let [Sent::GetBanks(id)] = h.fake.take()[..] else {
        panic!("the banks are not asked for after a loss");
    };
    let root = (13, 103);
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(id, root, T0 + 21));
    let sent = h.fake.take();
    assert!(matches!(&sent[..], [Sent::GetAccounts { .. }]), "{sent:?}");
    h.event(BankEventKind::Rooted, (11, 101), ROOT, T0 + 19);
    let [Sent::GetBanks(id)] = h.fake.take()[..] else {
        panic!("untrusted and asks for nothing");
    };
    assert!(!h.module.mirror().tree().is_trusted());
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(id, root, T0 + 22));
    assert!(h.module.mirror().tree().is_trusted());
}

/// Deshred ring overrun tagged with `LOSS_FLAG_DESHRED` does not invalidate
/// committed account baselines or trigger re-reads, and `KIND_DESHRED_WIRE_TX`
/// + `deshred_all` settings work cleanly.
#[test]
fn deshred_ring_overrun_does_not_invalidate_baselines() {
    use {
        crate::{Settings, SettingsError},
        mev_api::wire::{
            DESHRED_ENTRY_FRAMED, DeshredWireTx, KIND_DESHRED_WIRE_TX, LOSS_FLAG_DESHRED, Loss,
            LossCauseCode, SUB_DESHRED_ALL, SUB_WANT_DESHRED, encode_deshred_wire_tx,
        },
    };

    // `deshred_all=1` without `want_deshred=1` is rejected at config parse.
    let bad = Config::parse(b"deshred_all=1\n").unwrap();
    assert_eq!(
        Settings::parse(&bad),
        Err(SettingsError::Needs {
            key: "deshred_all",
            other: "want_deshred",
            together: true,
        })
    );
    let cfg_text = format!(
        "accounts={}\nwant_deshred=1\ndeshred_all=1\nstats_secs=0\n",
        hex_key(&A)
    );
    let parsed_cfg = Settings::parse(&Config::parse(cfg_text.as_bytes()).unwrap()).unwrap();
    assert_eq!(parsed_cfg.sub_flags, SUB_WANT_DESHRED | SUB_DESHRED_ALL);

    let mut h = Harness::new(&cfg_text);
    h.settle(&[A]);
    assert!(h.settled());
    assert!(h.module.mirror().trusted_at(&[A], ROOT.1));

    // Deliver a `KIND_DESHRED_WIRE_TX` record.
    let wire_tx = [0x42u8; 24];
    let mut wire_buf = [0u8; 256];
    let fixed = DeshredWireTx {
        prefix: prefix(T0 + 15, (ROOT.0 + 1, 0), 0),
        shred_start: 0,
        shred_end_exclusive: 4,
        signature: [0x11; 64],
        wire_len: wire_tx.len() as u32,
        deshred_flags: DESHRED_ENTRY_FRAMED,
    };
    let wire_len = encode_deshred_wire_tx(&mut wire_buf, &fixed, &wire_tx).unwrap();
    h.feed(POOL, KIND_DESHRED_WIRE_TX, &wire_buf[..wire_len]);
    assert_eq!(
        h.stats().records[usize::from(KIND_DESHRED_WIRE_TX)].get(),
        1
    );
    assert_eq!(h.stats().parse_errors.get(), 0);

    // Deliver a `KIND_LOSS` overrun on pool ring 4 tagged with `LOSS_FLAG_DESHRED`.
    let overrun = Loss::synthesised(T0 + 20, POOL, LossCauseCode::Overrun, 0);
    let mut loss_buf = [0u8; Loss::SIZE];
    let loss_len = overrun.encode(&mut loss_buf).unwrap();
    h.fake.take();
    h.module.on_record(Record {
        kind: KIND_LOSS,
        flags: LOSS_FLAG_DESHRED,
        seq: 0,
        ring_id: POOL,
        payload: &loss_buf[..loss_len],
    });

    // Baselines remain trusted and zero re-reads were issued.
    assert!(h.settled());
    assert!(h.module.mirror().trusted_at(&[A], ROOT.1));
    assert!(h.fake.take().is_empty());
    let scopes: Vec<u64> = h.stats().loss_events.iter().map(|c| c.get()).collect();
    assert_eq!(scopes, vec![0, 0, 0, 0, 0, 0, 1]);
}
