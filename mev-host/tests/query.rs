//! The query channel (design 5.7) over a real control socket and real
//! regions: a runner writes `GetAccounts`, `GetBanks` and
//! `GetChangedAccounts` to the query-request ring of its R, the `mevQuery` thread answers on the
//! query-response ring of V from a source of the test.
#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use {
    common::*,
    mev_api::{
        abi::mev_version,
        control::{DetachReason, Hello},
        layout::{
            KIND_GET_ACCOUNTS, KIND_GET_BANKS, KIND_GET_CHANGED_ACCOUNTS, LayoutConfig, Limits,
            MAX_ACCOUNT_BYTES_CAP, RING_EVENTS,
        },
        shm::{InboundProducer, RunnerRing},
        wire::{
            ACCT_DATA_TRUNCATED, AccountWrite, BankEntry, BanksReply, BanksReplyView, CHANGED_BANK,
            CHANGED_DISCARDED, CHANGED_GONE, CHANGED_NOT_FROZEN, CHANGED_ROOTED, ChangedReply,
            ChangedReplyView, ChangedScope, Framing, GetAccounts, GetBanks, GetChangedAccounts,
            KIND_BANKS_REPLY, KIND_CHANGED_REPLY, KIND_QUERY_REPLY, KIND_SUBSCRIPTION_ACTIVE,
            QueryReply, QueryReplyView, REPLY_ABORTED, REPLY_BANK_NOT_FOUND, REPLY_BANK_PASSED,
            REPLY_CLOSED_NOT_LISTED, REPLY_FROZEN, REPLY_LIVE, REPLY_MORE, REPLY_NOT_AVAILABLE,
            encode_get_accounts, encode_get_changed_accounts,
        },
    },
    mev_host::{
        AccountsAnswer, AccountsRead, BankList, BankListEntry, ChangedAccount, ChangedAnswer,
        ChangedBank, ChangedRead, ChangedState, Host, HostConfig, HostError, QueriedAccount,
        QuerySource, QueryTotals,
    },
    std::{
        collections::HashMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering::SeqCst},
        },
        thread,
        time::{Duration, Instant},
    },
};

const OWNER: [u8; 32] = [0xAA; 32];

#[derive(Clone)]
struct Stored {
    lamports: u64,
    executable: bool,
    data: Vec<u8>,
}

/// What the source says of the bank it is asked for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Frozen,
    Live,
    NotFound,
    Passed,
}

/// One call to [`QuerySource::accounts`], as the source saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Call {
    thread: String,
    bank: Option<(u64, u64)>,
    keys: Vec<[u8; 32]>,
    max_data_bytes: usize,
}

/// One call to [`QuerySource::changed`], as the source saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ChangedCall {
    thread: String,
    scope: ChangedScope,
    owners: Vec<[u8; 32]>,
}

/// The banks the source lists for `GetChangedAccounts`, each with what it
/// stored; `None`: not available.
type ChangedBanks = Option<Vec<(ChangedBank, Vec<ChangedAccount>)>>;

/// What the source hands back for one `GetChangedAccounts`. `held` stands
/// for the slot caches a real source keeps alive.
struct Changes {
    banks: Vec<ChangedBank>,
    accounts: Vec<Vec<ChangedAccount>>,
    _held: Arc<()>,
}

impl ChangedRead for Changes {
    fn root(&self) -> (u64, u64) {
        (100, 10)
    }

    fn banks(&self) -> &[ChangedBank] {
        &self.banks
    }

    fn accounts(&self, index: usize, out: &mut Vec<ChangedAccount>) {
        out.clear();
        out.extend_from_slice(&self.accounts[index]);
    }
}

struct Source {
    changed: Mutex<ChangedBanks>,
    changed_calls: Mutex<Vec<ChangedCall>>,
    /// One more reference for every [`Changes`] that is alive.
    held: Arc<()>,
    mode: Mutex<Mode>,
    accounts: Mutex<HashMap<[u8; 32], Stored>>,
    banks: Mutex<BankList>,
    calls: Mutex<Vec<Call>>,
    bank_threads: Mutex<Vec<String>>,
    dropped: Arc<AtomicBool>,
}

impl Source {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            changed: Mutex::new(Some(Vec::new())),
            changed_calls: Mutex::new(Vec::new()),
            held: Arc::new(()),
            mode: Mutex::new(Mode::Frozen),
            accounts: Mutex::new(HashMap::new()),
            banks: Mutex::new(BankList {
                root_slot: 100,
                root_bank_id: 10,
                banks: Vec::new(),
            }),
            calls: Mutex::new(Vec::new()),
            bank_threads: Mutex::new(Vec::new()),
            dropped: Arc::new(AtomicBool::new(false)),
        })
    }

    fn put(&self, key: [u8; 32], lamports: u64, data: Vec<u8>) {
        self.accounts.lock().unwrap().insert(
            key,
            Stored {
                lamports,
                executable: false,
                data,
            },
        );
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        self.dropped.store(true, SeqCst);
    }
}

fn thread_name() -> String {
    thread::current().name().unwrap_or("unnamed").to_string()
}

struct Read {
    bank: (u64, u64),
    frozen: bool,
    accounts: Vec<Option<Stored>>,
}

impl AccountsRead for Read {
    fn bank(&self) -> (u64, u64) {
        self.bank
    }

    fn frozen(&self) -> bool {
        self.frozen
    }

    fn len(&self) -> usize {
        self.accounts.len()
    }

    fn account(&self, index: usize) -> Option<QueriedAccount<'_>> {
        let stored = self.accounts.get(index)?.as_ref()?;
        Some(QueriedAccount {
            owner: OWNER,
            lamports: stored.lamports,
            executable: stored.executable,
            data: &stored.data,
        })
    }
}

impl QuerySource for Source {
    fn banks(&self) -> BankList {
        self.bank_threads.lock().unwrap().push(thread_name());
        self.banks.lock().unwrap().clone()
    }

    fn accounts(
        &self,
        bank: Option<(u64, u64)>,
        keys: &[[u8; 32]],
        max_data_bytes: usize,
    ) -> AccountsAnswer {
        self.calls.lock().unwrap().push(Call {
            thread: thread_name(),
            bank,
            keys: keys.to_vec(),
            max_data_bytes,
        });
        let named = bank.unwrap_or((100, 10));
        let mode = *self.mode.lock().unwrap();
        let stored = self.accounts.lock().unwrap();
        // As the validator's source does: the account that crosses the
        // budget is the last one read.
        let mut read_bytes = 0usize;
        let mut accounts = Vec::new();
        for key in keys {
            if read_bytes > max_data_bytes {
                break;
            }
            let account = stored.get(key).cloned();
            read_bytes += account.as_ref().map_or(0, |account| account.data.len());
            accounts.push(account);
        }
        match mode {
            Mode::NotFound => AccountsAnswer::BankNotFound,
            Mode::Passed => AccountsAnswer::BankPassed {
                slot: named.0,
                bank_id: named.1,
                read_bytes: read_bytes as u64,
            },
            Mode::Frozen | Mode::Live => AccountsAnswer::Read(Box::new(Read {
                bank: named,
                frozen: mode == Mode::Frozen,
                accounts,
            })),
        }
    }

    fn changed(&self, scope: ChangedScope, owners: &[[u8; 32]]) -> ChangedAnswer {
        self.changed_calls.lock().unwrap().push(ChangedCall {
            thread: thread_name(),
            scope,
            owners: owners.to_vec(),
        });
        match self.changed.lock().unwrap().clone() {
            None => ChangedAnswer::NotAvailable { root: (100, 10) },
            Some(banks) => ChangedAnswer::Read(Box::new(Changes {
                banks: banks.iter().map(|(bank, _)| *bank).collect(),
                accounts: banks.into_iter().map(|(_, accounts)| accounts).collect(),
                _held: Arc::clone(&self.held),
            })),
        }
    }
}

/// A host with all three service threads and `source` as its query source.
fn start_with(config: HostConfig, source: &Arc<Source>) -> Arc<Host> {
    let host = start(config);
    host.set_query_source(Some(Arc::clone(source) as Arc<dyn QuerySource>));
    host.start_query().unwrap();
    host
}

/// One record of a `GetAccounts` reply: its fixed part, and its accounts
/// with their data.
type ReplyRecord = (QueryReply, Vec<(AccountWrite, Vec<u8>)>);
/// One record of a `GetChangedAccounts` reply.
type ChangedRecord = (ChangedReply, Vec<mev_api::wire::ChangedAccount>);
/// The body of a request for a generation.
type MakeBody = Box<dyn Fn(u64) -> Vec<u8>>;

/// The runner's two ends of the query channel.
struct Channel {
    requests: InboundProducer,
    replies: RunnerRing,
    generation: u64,
}

impl Channel {
    fn of(runner: &Runner) -> Self {
        Self {
            requests: runner.regions.take_query_req_producer().unwrap(),
            replies: runner.ring(runner.regions.layout().query_rsp_ring_id()),
            generation: runner.generation,
        }
    }

    fn get_accounts(&mut self, query_id: u64, bank: (u64, u64), keys: &[[u8; 32]]) {
        let mut body = vec![0u8; 4096];
        let fixed = GetAccounts {
            query_id,
            generation: self.generation,
            bank_slot: bank.0,
            bank_id: bank.1,
            ..GetAccounts::ZERO
        };
        let len = encode_get_accounts(&mut body, &fixed, keys).unwrap();
        self.requests
            .publish(KIND_GET_ACCOUNTS, 0, &body[..len])
            .unwrap();
    }

    fn get_banks(&mut self, query_id: u64) {
        let mut body = [0u8; GetBanks::SIZE];
        GetBanks {
            query_id,
            generation: self.generation,
        }
        .encode(&mut body)
        .unwrap();
        self.requests.publish(KIND_GET_BANKS, 0, &body).unwrap();
    }

    fn get_changed(&mut self, query_id: u64, scope: ChangedScope, owners: &[[u8; 32]]) {
        let mut body = vec![0u8; 4096];
        let fixed = GetChangedAccounts::new(query_id, self.generation, scope);
        let len = encode_get_changed_accounts(&mut body, &fixed, owners).unwrap();
        self.requests
            .publish(KIND_GET_CHANGED_ACCOUNTS, 0, &body[..len])
            .unwrap();
    }

    /// The records of the reply to a `GetChangedAccounts`, up to the one
    /// without `MORE`.
    fn changed_reply(&mut self, query_id: u64) -> Vec<ChangedRecord> {
        let mut records = Vec::new();
        wait_until("the last record of a changed reply", || {
            for item in drain(&mut self.replies) {
                let Item::Record { kind, payload, .. } = item else {
                    panic!("a loss on the query-response ring");
                };
                assert_eq!(kind, KIND_CHANGED_REPLY);
                let view = ChangedReplyView::parse(&payload, Framing::RingPayload).unwrap();
                assert_eq!(view.fixed.query_id, query_id);
                records.push((view.fixed, view.accounts().collect()));
            }
            records
                .last()
                .is_some_and(|(fixed, _): &ChangedRecord| !fixed.more())
        });
        records
    }

    /// The records of the reply to `query_id`, up to the one without
    /// `MORE`: for each its fixed part and its accounts with their data.
    fn account_reply(&mut self, query_id: u64) -> Vec<ReplyRecord> {
        let mut records = Vec::new();
        wait_until("the last record of a reply", || {
            for item in drain(&mut self.replies) {
                let Item::Record { kind, payload, .. } = item else {
                    panic!("a loss on the query-response ring");
                };
                assert_eq!(kind, KIND_QUERY_REPLY);
                let view = QueryReplyView::parse(&payload, Framing::RingPayload).unwrap();
                assert_eq!(view.fixed.query_id, query_id);
                let accounts = view
                    .accounts()
                    .map(|account| (account.fixed, account.data().to_vec()))
                    .collect();
                records.push((view.fixed, accounts));
            }
            records.last().is_some_and(|(fixed, _)| !fixed.more())
        });
        records
    }

    fn banks_reply(&mut self, query_id: u64) -> Vec<(BanksReply, Vec<BankEntry>)> {
        let mut records = Vec::new();
        wait_until("the last record of a banks reply", || {
            for item in drain(&mut self.replies) {
                let Item::Record { kind, payload, .. } = item else {
                    panic!("a loss on the query-response ring");
                };
                assert_eq!(kind, KIND_BANKS_REPLY);
                let view = BanksReplyView::parse(&payload, Framing::RingPayload).unwrap();
                assert_eq!(view.fixed.query_id, query_id);
                records.push((view.fixed, view.banks().collect()));
            }
            records.last().is_some_and(|(fixed, _)| !fixed.more())
        });
        records
    }
}

fn key(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn stop(host: &Host) {
    host.request_shutdown();
    host.join();
}

#[test]
fn get_accounts_is_answered_in_request_order_on_the_query_thread() {
    let dir = TestDir::new();
    let source = Source::new();
    // Two of these fit one record of this layout (4080 bytes of body), a
    // third does not.
    for byte in 1..=5u8 {
        source.put(key(byte), u64::from(byte) * 10, vec![byte; 1_500]);
    }
    // Larger than a record carries: 3944 bytes of it are copied.
    source.put(key(9), 90, vec![9; 5_000]);
    let host = start_with(config(&dir), &source);
    let runner = attach(&host, &dir.socket());
    let mut channel = Channel::of(&runner);

    // Key 7 does not exist.
    let keys = [key(1), key(2), key(7), key(3), key(9), key(4), key(5)];
    channel.get_accounts(41, (105, 15), &keys);
    let records = channel.account_reply(41);

    // The source was asked once, with the request as sent, by `mevQuery`.
    assert_eq!(
        source.calls(),
        [Call {
            thread: "mevQuery".to_string(),
            bank: Some((105, 15)),
            keys: keys.to_vec(),
            max_data_bytes: 32 << 20,
        }]
    );

    let mut answered = Vec::new();
    for (index, (fixed, accounts)) in records.iter().enumerate() {
        let last = index + 1 == records.len();
        let flags = if last {
            REPLY_FROZEN
        } else {
            REPLY_FROZEN | REPLY_MORE
        };
        assert_eq!(fixed.reply_flags, flags, "record {index}");
        assert_eq!((fixed.prefix.slot, fixed.prefix.bank_id), (105, 15));
        assert_eq!(usize::from(fixed.num), accounts.len());
        assert!(!accounts.is_empty());
        answered.extend(accounts.iter().cloned());
    }
    assert!(records.len() >= 4, "{} records", records.len());
    // One `commit_seq` for the whole reply, loaded before the read.
    let commit_seq = records[0].0.prefix.commit_seq;
    assert!(
        records
            .iter()
            .all(|(fixed, _)| fixed.prefix.commit_seq == commit_seq)
    );

    assert_eq!(answered.len(), keys.len());
    for ((fixed, data), key) in answered.iter().zip(keys) {
        assert_eq!(fixed.pubkey, key);
        match key[0] {
            7 => {
                assert!(fixed.missing());
                assert!(data.is_empty());
            }
            9 => {
                assert!(fixed.data_truncated() && !fixed.missing());
                assert_eq!(fixed.data_len, 5_000);
                assert_eq!(data, &vec![9u8; 3_944]);
                assert_eq!((fixed.owner, fixed.lamports), (OWNER, 90));
            }
            byte => {
                assert_eq!(fixed.acct_flags, 0);
                assert_eq!(data, &vec![byte; 1_500]);
                assert_eq!((fixed.owner, fixed.lamports), (OWNER, u64::from(byte) * 10));
            }
        }
    }

    // Slot 0 with bank id 0 asks for the root.
    channel.get_accounts(42, (0, 0), &[key(1)]);
    let records = channel.account_reply(42);
    assert_eq!(records.len(), 1);
    assert_eq!(source.calls()[1].bank, None);
    assert_eq!(records[0].1[0].0.lamports, 10);

    let totals = host.query_totals();
    assert_eq!(totals.get_accounts, 2);
    assert_eq!(totals.read_bytes, 5 * 1_500 + 5_000 + 1_500);
    assert_eq!(
        (
            totals.aborted,
            totals.faults,
            totals.bank_passed,
            totals.bank_not_found
        ),
        (0, 0, 0, 0)
    );
    stop(&host);
}

#[test]
fn get_banks_lists_every_bank_in_chunks() {
    let dir = TestDir::new();
    let source = Source::new();
    // 100 entries fit one record of this layout; 150 need two.
    let banks: Vec<BankListEntry> = (0..150u64)
        .map(|index| BankListEntry {
            slot: 100 + index,
            bank_id: 10 + index,
            parent_slot: 99 + index,
            parent_bank_id: 9 + index,
            frozen: index % 2 == 0,
        })
        .collect();
    source.banks.lock().unwrap().banks = banks.clone();
    let host = start_with(config(&dir), &source);
    let runner = attach(&host, &dir.socket());
    let mut channel = Channel::of(&runner);

    channel.get_banks(5);
    let records = channel.banks_reply(5);
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].0.reply_flags, REPLY_MORE);
    assert_eq!(records[1].0.reply_flags, 0);
    let mut listed = Vec::new();
    for (fixed, entries) in &records {
        assert_eq!((fixed.root_slot, fixed.root_bank_id), (100, 10));
        assert_eq!(usize::from(fixed.num), entries.len());
        listed.extend(entries.iter().map(|entry| BankListEntry {
            slot: entry.slot,
            bank_id: entry.bank_id,
            parent_slot: entry.parent_slot,
            parent_bank_id: entry.parent_bank_id,
            frozen: entry.frozen(),
        }));
    }
    assert_eq!(listed, banks);
    assert_eq!(*source.bank_threads.lock().unwrap(), ["mevQuery"]);
    assert_eq!(host.query_totals().get_banks, 1);
    stop(&host);
}

#[test]
fn what_the_source_says_of_the_bank_becomes_the_reply_flags() {
    let dir = TestDir::new();
    let source = Source::new();
    source.put(key(1), 10, vec![1; 8]);
    let host = start_with(config(&dir), &source);
    let runner = attach(&host, &dir.socket());
    let mut channel = Channel::of(&runner);

    // A bank that is not frozen: diagnostics only.
    *source.mode.lock().unwrap() = Mode::Live;
    channel.get_accounts(1, (105, 15), &[key(1), key(2)]);
    let records = channel.account_reply(1);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0.reply_flags, REPLY_LIVE);
    assert_eq!(records[0].1.len(), 2);

    // No such bank, and a bank that the root left behind during the read:
    // one record each, without any account. Not even a missing one.
    for (query_id, mode, flags) in [
        (2, Mode::NotFound, REPLY_BANK_NOT_FOUND),
        (3, Mode::Passed, REPLY_BANK_PASSED),
    ] {
        *source.mode.lock().unwrap() = mode;
        channel.get_accounts(query_id, (105, 15), &[key(1), key(2)]);
        let records = channel.account_reply(query_id);
        assert_eq!(records.len(), 1);
        let (fixed, accounts) = &records[0];
        assert_eq!(fixed.reply_flags, flags);
        assert_eq!((fixed.prefix.slot, fixed.prefix.bank_id), (105, 15));
        assert!(accounts.is_empty());
    }

    // Without a source every request ends as aborted.
    host.set_query_source(None);
    channel.get_accounts(4, (105, 15), &[key(1)]);
    let records = channel.account_reply(4);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0.reply_flags, REPLY_ABORTED);
    assert!(records[0].1.is_empty());
    channel.get_banks(5);
    let records = channel.banks_reply(5);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0.reply_flags, REPLY_ABORTED);

    let totals = host.query_totals();
    assert_eq!(
        totals,
        QueryTotals {
            get_accounts: 4,
            get_banks: 1,
            get_changed_accounts: 0,
            records: 5,
            aborted: 2,
            bank_not_found: 1,
            bank_passed: 1,
            not_available: 0,
            // The live read and the passed one read the account.
            read_bytes: 16,
            changed_accounts: 0,
            request_losses: 0,
            faults: 0,
        }
    );
    stop(&host);
}

#[test]
fn a_read_that_the_byte_budget_ended_is_answered_as_aborted() {
    let dir = TestDir::new();
    let source = Source::new();
    for byte in 1..=4u8 {
        source.put(key(byte), 1, vec![byte; 1_000]);
    }
    let mut config = config(&dir);
    config.query.max_read_bytes = 1_500;
    let host = start_with(config, &source);
    let runner = attach(&host, &dir.socket());
    let mut channel = Channel::of(&runner);

    channel.get_accounts(1, (105, 15), &[key(1), key(2), key(3), key(4)]);
    let records = channel.account_reply(1);
    assert_eq!(source.calls()[0].max_data_bytes, 1_500);
    // The second account crossed the budget and is the last one read.
    assert_eq!(records.len(), 1);
    let (fixed, accounts) = &records[0];
    assert_eq!(fixed.reply_flags, REPLY_FROZEN | REPLY_ABORTED);
    let answered: Vec<[u8; 32]> = accounts.iter().map(|(fixed, _)| fixed.pubkey).collect();
    assert_eq!(answered, [key(1), key(2)]);
    assert_eq!(host.query_totals().aborted, 1);
    stop(&host);
}

/// An unknown request kind, a body that does not parse and a foreign
/// generation each end the session as a protocol fault (design 28.7: the
/// validator accepts from the runner only what the negotiated version has).
#[test]
fn a_bad_request_is_a_protocol_fault() {
    let dir = TestDir::new();
    let source = Source::new();
    let host = start_with(config(&dir), &source);

    let mut good = [0u8; GetBanks::SIZE];
    let cases: [(&str, u16, MakeBody); 4] = [
        (
            "a kind that no version has",
            4,
            Box::new(|generation| {
                let mut body = vec![0u8; GetBanks::SIZE];
                GetBanks {
                    query_id: 1,
                    generation,
                }
                .encode(&mut body)
                .unwrap();
                body
            }),
        ),
        (
            "a GetBanks of the wrong length",
            KIND_GET_BANKS,
            Box::new(|_| vec![0u8; GetBanks::SIZE + 16]),
        ),
        (
            "a GetAccounts with more keys than it has bytes for",
            KIND_GET_ACCOUNTS,
            Box::new(|generation| {
                let mut body = vec![0u8; 4096];
                let fixed = GetAccounts {
                    query_id: 1,
                    generation,
                    ..GetAccounts::ZERO
                };
                let len = encode_get_accounts(&mut body, &fixed, &[key(1)]).unwrap();
                // Says two keys, carries one.
                body[32] = 2;
                body.truncate(len);
                body
            }),
        ),
        (
            "another generation",
            KIND_GET_BANKS,
            Box::new(|generation| {
                let mut body = vec![0u8; GetBanks::SIZE];
                GetBanks {
                    query_id: 1,
                    generation: generation + 1,
                }
                .encode(&mut body)
                .unwrap();
                body
            }),
        ),
    ];
    for (faults, (what, kind, body)) in cases.iter().enumerate() {
        let mut runner = attach(&host, &dir.socket());
        let mut channel = Channel::of(&runner);
        // The session works before the fault.
        channel.get_banks(9);
        assert_eq!(channel.banks_reply(9).len(), 1, "{what}");

        channel
            .requests
            .publish(*kind, 0, &body(runner.generation))
            .unwrap();
        assert_eq!(
            runner.detach_reason(),
            Some(DetachReason::ProtocolFault),
            "{what}"
        );
        assert_eq!(host.query_totals().faults, faults as u64 + 1, "{what}");
        // Nothing was answered for it, and nothing after it is read.
        GetBanks {
            query_id: 10,
            generation: runner.generation,
        }
        .encode(&mut good)
        .unwrap();
        let _ = channel.requests.publish(KIND_GET_BANKS, 0, &good);
        thread::sleep(Duration::from_millis(20));
        assert!(drain(&mut channel.replies).is_empty(), "{what}");
        wait_until("the session to end", || !host.status().attached);
    }
    // The source was never asked for an account.
    assert!(source.calls().is_empty());
    stop(&host);
}

/// The two rates of the channel hold requests back; none is dropped.
#[test]
fn requests_wait_for_the_request_rate_and_the_byte_rate() {
    let dir = TestDir::new();
    let source = Source::new();
    source.put(key(1), 1, vec![1; 2_000]);
    let mut config = config(&dir);
    // One request per 50 ms and no burst; 10,000 bytes per second.
    config.query.requests_per_second = 20;
    config.query.read_bytes_per_second = 10_000;
    config.query.burst_ns = 0;
    let host = start_with(config, &source);
    let runner = attach(&host, &dir.socket());
    let mut channel = Channel::of(&runner);

    // Five at once: the last is served four intervals after the first.
    for query_id in 1..=5 {
        channel.get_banks(query_id);
    }
    let start = Instant::now();
    channel.banks_reply(1);
    for query_id in 2..=5 {
        channel.banks_reply(query_id);
    }
    let spread = start.elapsed();
    assert!(spread >= Duration::from_millis(150), "{spread:?}");
    assert_eq!(host.query_totals().get_banks, 5);

    // A read of 2,000 bytes is paid off in 200 ms before the next request
    // is served, which is longer than the request interval.
    channel.get_accounts(6, (105, 15), &[key(1)]);
    channel.account_reply(6);
    let start = Instant::now();
    channel.get_accounts(7, (105, 15), &[key(1)]);
    channel.account_reply(7);
    let waited = start.elapsed();
    assert!(waited >= Duration::from_millis(150), "{waited:?}");
    assert_eq!(host.query_totals().read_bytes, 4_000);
    stop(&host);
}

/// `GetChangedAccounts` has a rate of its own beside the request rate
/// (pool cache design, B2). Requests wait for it; none is dropped.
#[test]
fn get_changed_accounts_waits_for_its_own_rate() {
    let limits = mev_host::QueryLimits::default();
    assert_eq!((limits.changed_per_second, limits.changed_burst), (10, 10));

    let dir = TestDir::new();
    let source = Source::new();
    let mut config = config(&dir);
    // One per 50 ms after a burst of two. The request rate stays at its
    // default of 1,000 per second and does not hold these back.
    config.query.changed_per_second = 20;
    config.query.changed_burst = 2;
    let host = start_with(config, &source);
    let runner = attach(&host, &dir.socket());
    let mut channel = Channel::of(&runner);

    // Five at once, and a request of another kind behind them. Two are
    // served at once, the fifth three intervals later, each in the order
    // it was sent, and the request behind them only after the last.
    let start = Instant::now();
    for query_id in 1..=5 {
        channel.get_changed(query_id, ChangedScope::FromSlot(100), &[]);
    }
    channel.get_banks(6);
    let mut seen: Vec<(u64, Duration)> = Vec::new();
    let mut banks_replied = false;
    wait_until("five changed replies and the banks reply", || {
        for item in drain(&mut channel.replies) {
            let Item::Record { kind, payload, .. } = item else {
                panic!("a loss on the query-response ring");
            };
            if kind == KIND_BANKS_REPLY {
                // The request behind them: answered after the last of them.
                assert_eq!(seen.len(), 5, "{seen:?}");
                banks_replied = true;
                continue;
            }
            assert_eq!(kind, KIND_CHANGED_REPLY, "after {seen:?}");
            let view = ChangedReplyView::parse(&payload, Framing::RingPayload).unwrap();
            assert!(!view.fixed.more());
            assert_eq!(view.fixed.reply_flags, REPLY_CLOSED_NOT_LISTED);
            seen.push((view.fixed.query_id, start.elapsed()));
        }
        seen.len() == 5 && banks_replied
    });
    let ids: Vec<u64> = seen.iter().map(|(query_id, _)| *query_id).collect();
    assert_eq!(ids, [1, 2, 3, 4, 5]);
    let (burst, spread) = (seen[1].1, seen[4].1);
    assert!(spread >= Duration::from_millis(150), "{seen:?}");
    assert!(burst < Duration::from_millis(150), "{seen:?}");
    let totals = host.query_totals();
    assert_eq!((totals.get_changed_accounts, totals.get_banks), (5, 1));
    assert_eq!(source.changed_calls.lock().unwrap().len(), 5);
    stop(&host);
}

/// A reply whose record finds the response ring full for the wait limit
/// ends as aborted, and the session goes on.
#[test]
fn a_reply_ends_as_aborted_when_the_response_ring_stays_full() {
    let dir = TestDir::new();
    let source = Source::new();
    let keys: Vec<[u8; 32]> = (1..=100u8).map(key).collect();
    for key in &keys {
        // 100 of these are six times the 64 KiB of the response ring.
        source.put(*key, 1, vec![key[0]; 3_900]);
    }
    let mut config = config(&dir);
    config.query.reply_wait_ns = 50_000_000;
    let host = start_with(config, &source);
    let runner = attach(&host, &dir.socket());
    let mut channel = Channel::of(&runner);

    channel.get_accounts(1, (105, 15), &keys);
    // Nobody reads the ring: after the wait limit the reply is given up.
    wait_until("the reply to be aborted", || {
        host.query_totals().aborted == 1
    });
    let records = channel.account_reply(1);
    let (last, accounts) = records.last().unwrap();
    assert_eq!(last.reply_flags, REPLY_FROZEN | REPLY_ABORTED);
    assert!(accounts.is_empty());
    let answered: usize = records.iter().map(|(_, accounts)| accounts.len()).sum();
    assert!(answered > 0 && answered < keys.len(), "{answered}");
    for (fixed, _) in &records[..records.len() - 1] {
        assert_eq!(fixed.reply_flags, REPLY_FROZEN | REPLY_MORE);
    }

    // The next request is served as usual.
    channel.get_accounts(2, (105, 15), &keys[..1]);
    let records = channel.account_reply(2);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0.reply_flags, REPLY_FROZEN);
    assert!(host.status().attached);
    stop(&host);
}

/// `mevQuery` is one of the host's service threads: started once ever, ended by
/// the join within the teardown's bound even while it waits on a full
/// response ring, and it releases the source as it ends.
#[test]
fn the_query_thread_starts_once_and_ends_with_the_host() {
    let dir = TestDir::new();
    let source = Source::new();
    let keys: Vec<[u8; 32]> = (1..=100u8).map(key).collect();
    for key in &keys {
        source.put(*key, 1, vec![key[0]; 3_900]);
    }
    let dropped = Arc::clone(&source.dropped);
    let mut config = config(&dir);
    // Far beyond the test: the thread sits on the full ring.
    config.query.reply_wait_ns = 3_600_000_000_000;
    let host = start_with(config, &source);
    assert_eq!(host.start_query(), Err(HostError::AlreadyStarted));
    let runner = attach(&host, &dir.socket());
    let mut channel = Channel::of(&runner);
    channel.get_accounts(1, (105, 15), &keys);
    wait_until("the response ring to fill", || {
        host.query_totals().records >= 10
    });
    thread::sleep(Duration::from_millis(20));
    drop(source);
    assert!(!dropped.load(SeqCst));

    let start = Instant::now();
    stop(&host);
    let took = start.elapsed();
    assert!(took < Duration::from_millis(2_500), "{took:?}");
    // The thread is gone, and with it the host's reference to the source.
    assert!(dropped.load(SeqCst));
    assert_eq!(host.start_query(), Err(HostError::AlreadyStarted));
    drop(channel);
    drop(runner);
}

/// A host whose query thread was never started reads no request, and its
/// teardown is the same as before.
#[test]
fn without_the_query_thread_no_request_is_read() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    let runner = attach(&host, &dir.socket());
    let mut channel = Channel::of(&runner);
    channel.get_banks(1);
    thread::sleep(Duration::from_millis(50));
    assert!(drain(&mut channel.replies).is_empty());
    assert_eq!(host.query_totals(), QueryTotals::default());
    assert!(host.status().attached);
    stop(&host);
    // A host that has been stopped starts no query thread.
    assert_eq!(host.start_query(), Err(HostError::Stopped));
}

fn changed_bank(slot: u64, bank_id: u64, rooted: bool, state: ChangedState) -> ChangedBank {
    ChangedBank {
        slot,
        bank_id,
        rooted,
        state,
    }
}

fn changed_accounts(first: u16, count: u16) -> Vec<ChangedAccount> {
    (first..first + count)
        .map(|index| {
            let mut key = [0u8; 32];
            key[..2].copy_from_slice(&index.to_le_bytes());
            ChangedAccount {
                key,
                owner: OWNER,
                lamports: u64::from(index) + 1,
                data_len: u64::from(index) * 3,
            }
        })
        .collect()
}

/// A `GetChangedAccounts` reply names every bank the source listed, in its
/// order, each with what it stored: the accounts of a bank that do not fit
/// one record go on in the next, and a bank that is not frozen, discarded
/// or gone has none.
#[test]
fn get_changed_accounts_names_every_bank_with_its_accounts() {
    let dir = TestDir::new();
    let source = Source::new();
    // 50 accounts fit one record of this layout (4080 bytes of body).
    let banks = vec![
        (
            changed_bank(101, 11, true, ChangedState::Frozen),
            changed_accounts(0, 120),
        ),
        // What a source lists for a bank that is not frozen is not sent.
        (
            changed_bank(102, 12, false, ChangedState::NotFrozen),
            changed_accounts(500, 3),
        ),
        (
            changed_bank(102, 13, false, ChangedState::Discarded),
            Vec::new(),
        ),
        (
            changed_bank(103, 14, false, ChangedState::Frozen),
            Vec::new(),
        ),
        (
            changed_bank(104, 15, false, ChangedState::Frozen),
            changed_accounts(700, 1),
        ),
    ];
    *source.changed.lock().unwrap() = Some(banks.clone());
    let host = start_with(config(&dir), &source);
    host.capture_feed_samples();
    let runner = attach(&host, &dir.socket());
    let mut channel = Channel::of(&runner);

    let owners = [key(0xA1), key(0xA2)];
    channel.get_changed(51, ChangedScope::FromSlot(100), &owners);
    let records = channel.changed_reply(51);
    assert_eq!(
        *source.changed_calls.lock().unwrap(),
        [ChangedCall {
            thread: "mevQuery".to_string(),
            scope: ChangedScope::FromSlot(100),
            owners: owners.to_vec(),
        }]
    );
    // Nothing of the source is kept once the reply is out.
    wait_until("the answer to be dropped", || {
        Arc::strong_count(&source.held) == 1
    });

    let expected_flags = [
        (11, CHANGED_BANK | CHANGED_ROOTED, 50),
        (11, CHANGED_BANK | CHANGED_ROOTED, 50),
        (11, CHANGED_BANK | CHANGED_ROOTED, 20),
        (12, CHANGED_BANK | CHANGED_NOT_FROZEN, 0),
        (13, CHANGED_BANK | CHANGED_DISCARDED, 0),
        (14, CHANGED_BANK, 0),
        (15, CHANGED_BANK, 1),
    ];
    assert_eq!(records.len(), expected_flags.len());
    let commit_seq = records[0].0.prefix.commit_seq;
    for (index, ((fixed, accounts), (bank_id, bank_flags, num))) in
        records.iter().zip(expected_flags).enumerate()
    {
        let last = index + 1 == records.len();
        let more = if last { 0 } else { REPLY_MORE };
        assert_eq!(
            fixed.reply_flags,
            REPLY_CLOSED_NOT_LISTED | more,
            "record {index}"
        );
        assert_eq!(fixed.bank_flags, bank_flags, "record {index}");
        assert_eq!(fixed.prefix.bank_id, bank_id, "record {index}");
        assert_eq!(fixed.bank().unwrap().1, bank_id);
        assert_eq!((fixed.root_slot, fixed.root_bank_id), (100, 10));
        assert_eq!(fixed.prefix.commit_seq, commit_seq);
        assert_eq!((usize::from(fixed.num), accounts.len()), (num, num));
    }
    // Every account of a frozen bank, once, in the source's order.
    let listed = |bank_id: u64| -> Vec<ChangedAccount> {
        records
            .iter()
            .filter(|(fixed, _)| fixed.prefix.bank_id == bank_id)
            .flat_map(|(_, accounts)| accounts)
            .map(|account| ChangedAccount {
                key: account.pubkey,
                owner: account.owner,
                lamports: account.lamports,
                data_len: account.data_len,
            })
            .collect()
    };
    assert_eq!(listed(11), banks[0].1);
    assert_eq!(listed(15), banks[4].1);
    assert_eq!(records[0].0.prefix.slot, 101);

    let totals = host.query_totals();
    assert_eq!(
        (
            totals.get_changed_accounts,
            totals.changed_accounts,
            totals.records,
            totals.not_available,
            totals.aborted
        ),
        (1, 121, 7, 0, 0)
    );
    // Item h: the same counters are in the host's status, and each is in
    // the `mev-feed` datapoints exactly once.
    assert_eq!(host.status().query, totals);
    stop(&host);
    let samples = host.feed_samples();
    assert!(!samples.is_empty());
    let sum = |field: fn(&QueryTotals) -> u64| -> u64 {
        samples.iter().map(|sample| field(&sample.query)).sum()
    };
    assert_eq!(
        QueryTotals {
            get_accounts: sum(|query| query.get_accounts),
            get_banks: sum(|query| query.get_banks),
            get_changed_accounts: sum(|query| query.get_changed_accounts),
            records: sum(|query| query.records),
            aborted: sum(|query| query.aborted),
            bank_not_found: sum(|query| query.bank_not_found),
            bank_passed: sum(|query| query.bank_passed),
            not_available: sum(|query| query.not_available),
            read_bytes: sum(|query| query.read_bytes),
            changed_accounts: sum(|query| query.changed_accounts),
            request_losses: sum(|query| query.request_losses),
            faults: sum(|query| query.faults),
        },
        host.query_totals()
    );
    assert_eq!(host.query_totals(), totals);
}

/// The replies that name no bank or one bank only: nothing above the slot,
/// not available, and a bank asked for by id that is gone.
#[test]
fn get_changed_accounts_says_when_there_is_nothing_to_list() {
    let dir = TestDir::new();
    let source = Source::new();
    let host = start_with(config(&dir), &source);
    let runner = attach(&host, &dir.socket());
    let mut channel = Channel::of(&runner);

    // No bank above the slot: one record that names none.
    channel.get_changed(1, ChangedScope::FromSlot(100), &[]);
    let records = channel.changed_reply(1);
    assert_eq!(records.len(), 1);
    let (fixed, accounts) = &records[0];
    assert_eq!(fixed.reply_flags, REPLY_CLOSED_NOT_LISTED);
    assert_eq!((fixed.bank(), accounts.len()), (None, 0));
    assert_eq!((fixed.root_slot, fixed.root_bank_id), (100, 10));

    // Not available: one record, no bank, and the request goes on.
    *source.changed.lock().unwrap() = None;
    channel.get_changed(2, ChangedScope::FromSlot(7), &[key(1)]);
    let records = channel.changed_reply(2);
    assert_eq!(records.len(), 1);
    let (fixed, accounts) = &records[0];
    assert_eq!(
        fixed.reply_flags,
        REPLY_NOT_AVAILABLE | REPLY_CLOSED_NOT_LISTED
    );
    assert!(fixed.not_available() && fixed.bank().is_none() && accounts.is_empty());
    assert_eq!((fixed.root_slot, fixed.root_bank_id), (100, 10));

    // One bank by id, gone.
    let scope = ChangedScope::Bank {
        slot: 102,
        bank_id: 12,
    };
    *source.changed.lock().unwrap() = Some(vec![(
        changed_bank(102, 12, false, ChangedState::Gone),
        Vec::new(),
    )]);
    channel.get_changed(3, scope, &[key(1)]);
    let records = channel.changed_reply(3);
    assert_eq!(records.len(), 1);
    let (fixed, accounts) = &records[0];
    assert_eq!(fixed.reply_flags, REPLY_CLOSED_NOT_LISTED);
    assert_eq!(fixed.bank_flags, CHANGED_BANK | CHANGED_GONE);
    assert_eq!((fixed.bank(), accounts.len()), (Some((102, 12)), 0));
    assert_eq!(source.changed_calls.lock().unwrap()[2].scope, scope);

    let totals = host.query_totals();
    assert_eq!(
        (
            totals.get_changed_accounts,
            totals.not_available,
            totals.changed_accounts
        ),
        (3, 1, 0)
    );

    // Without a source the reply is aborted.
    host.set_query_source(None);
    channel.get_changed(4, ChangedScope::FromSlot(7), &[]);
    let records = channel.changed_reply(4);
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].0.reply_flags,
        REPLY_ABORTED | REPLY_CLOSED_NOT_LISTED
    );
    assert_eq!(records[0].0.bank(), None);
    assert_eq!(host.query_totals().aborted, 1);
    stop(&host);
}

/// Acceptance test f of the pool cache design, B2: with the reply ring
/// full, what the source handed back (the slot caches) is dropped after
/// the fixed time, and the reply ends as aborted.
///
/// The wait for room of one record is set far beyond the test, so only the
/// hold time can end the reply.
#[test]
fn a_full_reply_ring_drops_the_changed_answer_after_the_hold_time() {
    let dir = TestDir::new();
    let source = Source::new();
    // 3,000 accounts are 240,000 bytes: more than three times the 64 KiB
    // of the response ring.
    *source.changed.lock().unwrap() = Some(vec![
        (
            changed_bank(101, 11, true, ChangedState::Frozen),
            changed_accounts(0, 3_000),
        ),
        (
            changed_bank(102, 12, false, ChangedState::Frozen),
            changed_accounts(5_000, 10),
        ),
    ]);
    let mut config = config(&dir);
    config.query.reply_wait_ns = 3_600_000_000_000;
    config.query.changed_hold_ns = 200_000_000;
    let host = start_with(config, &source);
    let runner = attach(&host, &dir.socket());
    let mut channel = Channel::of(&runner);

    let start = Instant::now();
    channel.get_changed(1, ChangedScope::FromSlot(100), &[key(1)]);
    wait_until("the source to be asked", || {
        !source.changed_calls.lock().unwrap().is_empty()
    });
    // Nobody reads the ring. The answer is held while records go out and
    // while the ring is full, and let go at the hold time.
    wait_until("the response ring to fill", || {
        host.query_totals().records >= 10
    });
    assert_eq!(Arc::strong_count(&source.held), 2);
    wait_until("the answer to be dropped", || {
        Arc::strong_count(&source.held) == 1
    });
    let held = start.elapsed();
    assert!(held >= Duration::from_millis(190), "{held:?}");
    assert!(held < Duration::from_millis(1_500), "{held:?}");
    // Nothing of the source is held while the record that ends the reply
    // is sent: it is small, so it goes out at once if the ring has room
    // for it, and else waits for the reader.
    thread::sleep(Duration::from_millis(50));
    let sent = host.query_totals().records;
    assert_eq!(Arc::strong_count(&source.held), 1);

    let records = channel.changed_reply(1);
    let total = host.query_totals().records;
    assert_eq!(records.len() as u64, total);
    assert!(total == sent || total == sent + 1, "{sent} {total}");
    let (last, accounts) = records.last().unwrap();
    assert_eq!(last.reply_flags, REPLY_ABORTED | REPLY_CLOSED_NOT_LISTED);
    assert!(last.aborted() && last.bank().is_none() && accounts.is_empty());
    for (fixed, accounts) in &records[..records.len() - 1] {
        assert_eq!(fixed.reply_flags, REPLY_MORE | REPLY_CLOSED_NOT_LISTED);
        assert_eq!(fixed.bank(), Some((101, 11)));
        assert!(!accounts.is_empty());
    }
    let listed: usize = records.iter().map(|(_, accounts)| accounts.len()).sum();
    assert!(listed > 0 && listed < 3_000, "{listed}");
    assert_eq!(host.query_totals().aborted, 1);

    // The next request is served as usual.
    channel.get_changed(
        2,
        ChangedScope::Bank {
            slot: 102,
            bank_id: 12,
        },
        &[key(1)],
    );
    let records = channel.changed_reply(2);
    assert!(!records.last().unwrap().0.aborted());
    assert!(host.status().attached);
    stop(&host);
}

/// Acceptance test g of the pool cache design, B2, on the validator: a
/// session with a runner of protocol 1.1 runs at minor 1, which does not
/// have `GetChangedAccounts`. Such a request on its ring is a protocol
/// fault; the same request in a session at minor 2 is served.
#[test]
fn get_changed_accounts_is_a_fault_in_a_session_below_minor_2() {
    let dir = TestDir::new();
    let source = Source::new();
    let mut config = config(&dir);
    config.shred_version = 0x4D56;
    let host = start_with(config, &source);

    // A runner of this build: served, and told the shred version.
    let runner = attach(&host, &dir.socket());
    assert_eq!(
        host.status().protocol_version,
        Some(mev_api::control::PROTOCOL_VERSION)
    );
    assert_eq!(runner.shred_version, 0x4D56);
    let mut channel = Channel::of(&runner);
    channel.get_changed(1, ChangedScope::FromSlot(100), &[key(1)]);
    assert_eq!(channel.changed_reply(1).len(), 1);
    drop(channel);
    drop(runner);
    wait_until("the session to end", || !host.status().attached);

    // A runner of protocol 1.2, the minor before the shred version: its
    // Welcome has zero in the bytes that are reserved for it, the session
    // runs at 1.2 and the request of 1.2 is served as before.
    let mut frame = vec![0u8; Hello::FRAME_BYTES];
    Hello {
        protocol_version: mev_version(1, 2),
        ..Hello::new(std::process::id())
    }
    .encode_frame(&mut frame)
    .unwrap();
    let runner = greet_with(&dir.socket(), &frame).runner();
    assert_eq!(runner.shred_version, 0);
    runner.control.announce_ready();
    wait_until("the 1.2 runner's session", || {
        let status = host.status();
        status.attached && status.generation == runner.generation && host.is_active()
    });
    assert_eq!(host.status().protocol_version, Some(mev_version(1, 2)));
    let mut channel = Channel::of(&runner);
    channel.get_changed(5, ChangedScope::FromSlot(100), &[key(1)]);
    assert_eq!(channel.changed_reply(5).len(), 1);
    drop(channel);
    drop(runner);
    wait_until("the session to end", || !host.status().attached);

    // An older runner: the session runs at 1.1.
    let mut frame = vec![0u8; Hello::FRAME_BYTES];
    Hello {
        protocol_version: mev_version(1, 1),
        ..Hello::new(std::process::id())
    }
    .encode_frame(&mut frame)
    .unwrap();
    let mut runner = greet_with(&dir.socket(), &frame).runner();
    runner.control.announce_ready();
    wait_until("the older runner's session", || {
        let status = host.status();
        status.attached && status.generation == runner.generation && host.is_active()
    });
    assert_eq!(host.status().protocol_version, Some(mev_version(1, 1)));
    let mut channel = Channel::of(&runner);
    // What minor 1 has is served.
    channel.get_banks(2);
    assert_eq!(channel.banks_reply(2).len(), 1);
    // The request of minor 2 ends the session and is not answered.
    channel.get_changed(3, ChangedScope::FromSlot(100), &[key(1)]);
    assert_eq!(runner.detach_reason(), Some(DetachReason::ProtocolFault));
    assert_eq!(host.query_totals().faults, 1);
    assert!(drain(&mut channel.replies).is_empty());
    assert_eq!(source.changed_calls.lock().unwrap().len(), 2);
    assert_eq!(host.query_totals().get_changed_accounts, 2);
    stop(&host);
}

/// A `GetChangedAccounts` that waits for the rate of its kind
/// when its session ends is not answered in the next session, which is
/// served at once.
#[test]
fn review_a_held_changed_request_ends_with_its_session() {
    let dir = TestDir::new();
    let source = Source::new();
    let mut config = config(&dir);
    // One per second: the second request is held for that long.
    config.query.changed_per_second = 1;
    config.query.changed_burst = 1;
    let host = start_with(config, &source);

    let runner = attach(&host, &dir.socket());
    let mut channel = Channel::of(&runner);
    channel.get_changed(1, ChangedScope::FromSlot(100), &[key(1)]);
    assert_eq!(channel.changed_reply(1).len(), 1);
    channel.get_changed(2, ChangedScope::FromSlot(100), &[key(2)]);
    thread::sleep(Duration::from_millis(50));
    assert_eq!(source.changed_calls.lock().unwrap().len(), 1);
    drop(channel);
    drop(runner);
    wait_until("the session to end", || !host.status().attached);

    let runner = attach(&host, &dir.socket());
    let mut channel = Channel::of(&runner);
    let start = Instant::now();
    channel.get_banks(3);
    assert_eq!(channel.banks_reply(3).len(), 1);
    assert!(start.elapsed() < Duration::from_millis(500));
    // Past the time the held request would have been served.
    thread::sleep(Duration::from_millis(1_300));
    assert!(drain(&mut channel.replies).is_empty());
    assert_eq!(source.changed_calls.lock().unwrap().len(), 1);
    channel.get_changed(4, ChangedScope::FromSlot(100), &[key(4)]);
    assert_eq!(channel.changed_reply(4).len(), 1);
    assert_eq!(source.changed_calls.lock().unwrap()[1].owners, vec![key(4)]);
    stop(&host);
}

/// A source whose answers take their time, as a read from a slow disk does.
struct Slow {
    inner: Arc<Source>,
    takes: Duration,
    asked: AtomicBool,
    answered: Mutex<Option<Instant>>,
}

impl Slow {
    fn wait(&self) {
        self.asked.store(true, SeqCst);
        thread::sleep(self.takes);
        *self.answered.lock().unwrap() = Some(Instant::now());
    }
}

impl QuerySource for Slow {
    fn banks(&self) -> BankList {
        self.inner.banks()
    }

    fn accounts(
        &self,
        bank: Option<(u64, u64)>,
        keys: &[[u8; 32]],
        max_data_bytes: usize,
    ) -> AccountsAnswer {
        self.wait();
        self.inner.accounts(bank, keys, max_data_bytes)
    }

    fn changed(&self, scope: ChangedScope, owners: &[[u8; 32]]) -> ChangedAnswer {
        self.wait();
        self.inner.changed(scope, owners)
    }
}

/// How a session ends when the next one comes.
#[derive(Clone, Copy, Debug)]
enum End {
    Replaced,
    Detached,
}

/// Ends the session of `old` and subscribes the next one.
fn next_session(host: &Host, dir: &TestDir, old: &mut Runner, end: End) -> (Runner, RunnerRing) {
    if matches!(end, End::Detached) {
        old.goodbye();
        wait_until("the detach", || !host.status().attached);
    }
    let mut runner = attach(host, &dir.socket());
    let events = runner.ring(RING_EVENTS);
    runner.subscribe(1, 0, &[key(1)]);
    (runner, events)
}

fn is_active(events: &mut RunnerRing) -> bool {
    drain(events).iter().any(|item| {
        matches!(
            item,
            Item::Record {
                kind: KIND_SUBSCRIPTION_ACTIVE,
                ..
            }
        )
    })
}

/// An activation waits for the one request that is being answered to an
/// earlier session, and comes as soon as the source has returned. That
/// holds when the source is closed meanwhile, too.
#[test]
fn an_activation_waits_for_the_source_and_no_longer() {
    for end in [End::Replaced, End::Detached] {
        for changed in [false, true] {
            for close in [false, true] {
                let context = format!("{end:?} changed {changed} close {close}");
                let dir = TestDir::new();
                let inner = Source::new();
                inner.put(key(1), 1, vec![1; 64]);
                let source = Arc::new(Slow {
                    inner,
                    takes: Duration::from_millis(200),
                    asked: AtomicBool::new(false),
                    answered: Mutex::new(None),
                });
                let host = start(config(&dir));
                host.set_query_source(Some(Arc::clone(&source) as Arc<dyn QuerySource>));
                host.start_query().unwrap();
                let mut old = attach(&host, &dir.socket());
                let mut channel = Channel::of(&old);
                if changed {
                    channel.get_changed(1, ChangedScope::FromSlot(100), &[key(1)]);
                } else {
                    channel.get_accounts(1, (105, 15), &[key(1)]);
                }
                // A second request, which the old session gets no answer to.
                channel.get_banks(2);
                wait_until("the source to be asked", || source.asked.load(SeqCst));

                let (runner, mut events) = next_session(&host, &dir, &mut old, end);
                if close {
                    host.close_query_source();
                }
                assert!(source.answered.lock().unwrap().is_none(), "{context}");
                while !is_active(&mut events) {
                    if let Some(answered) = *source.answered.lock().unwrap() {
                        let late = answered.elapsed();
                        assert!(late < Duration::from_millis(100), "{context}: {late:?}");
                    }
                    thread::sleep(Duration::from_micros(100));
                }
                assert!(source.answered.lock().unwrap().is_some(), "{context}");

                // The new session is served; without a source as aborted.
                let mut next = Channel::of(&runner);
                next.get_banks(3);
                let records = next.banks_reply(3);
                let flags = if close { REPLY_ABORTED } else { 0 };
                assert_eq!(records.last().unwrap().0.reply_flags, flags, "{context}");
                assert_eq!(host.query_totals().get_banks, 1, "{context}");
                let start = Instant::now();
                stop(&host);
                assert!(start.elapsed() < Duration::from_secs(1), "{context}");
            }
        }
    }
}

/// What a reply waits for when its session ends.
#[derive(Clone, Copy, Debug)]
enum Waits {
    /// The next record of a `GetAccounts`, for an hour at most.
    Accounts,
    /// The next record of a `GetChangedAccounts`, for an hour at most.
    Changed,
    /// The last word of a reply, which has no limit.
    LastWord,
}

/// A reply that waits for room in a full response ring is given up as soon
/// as its session is no longer installed, whatever its own limit is: the
/// activation of the next session does not wait for that. What the source
/// handed back is let go with it. The old runner is left with a reply that
/// does not end.
#[test]
fn a_reply_that_waits_for_room_ends_with_its_session() {
    for end in [End::Replaced, End::Detached] {
        for waits in [Waits::Accounts, Waits::Changed, Waits::LastWord] {
            let context = format!("{end:?} {waits:?}");
            let dir = TestDir::new();
            let source = Source::new();
            let keys: Vec<[u8; 32]> = (1..=100u8).map(key).collect();
            for key in &keys {
                source.put(*key, 1, vec![key[0]; 3_900]);
            }
            *source.changed.lock().unwrap() = Some(vec![(
                changed_bank(101, 11, true, ChangedState::Frozen),
                changed_accounts(0, 3_000),
            )]);
            let mut config = config(&dir);
            const HOUR_NS: u64 = 3_600_000_000_000;
            config.query.reply_wait_ns = HOUR_NS;
            config.query.changed_hold_ns = HOUR_NS;
            config.query.requests_per_second = 0;
            let host = start_with(config, &source);
            let mut old = attach(&host, &dir.socket());
            let mut channel = Channel::of(&old);
            match waits {
                Waits::Accounts => channel.get_accounts(1, (105, 15), &keys),
                Waits::Changed => channel.get_changed(1, ChangedScope::FromSlot(100), &[key(1)]),
                Waits::LastWord => {
                    // Replies of one record each, until one finds no room.
                    *source.mode.lock().unwrap() = Mode::NotFound;
                    let mut query_id = 0;
                    loop {
                        query_id += 1;
                        channel.get_accounts(query_id, (105, 15), &keys[..1]);
                        wait_until("the request to be taken", || {
                            host.query_totals().bank_not_found == query_id
                        });
                        let start = Instant::now();
                        while host.query_totals().records < query_id
                            && start.elapsed() < Duration::from_millis(100)
                        {
                            thread::yield_now();
                        }
                        if host.query_totals().records < query_id {
                            break;
                        }
                    }
                }
            }
            // Nobody reads: the ring fills, and the reply waits.
            let mut sent = 0;
            wait_until("the response ring to fill", || {
                thread::sleep(Duration::from_millis(20));
                let before = std::mem::replace(&mut sent, host.query_totals().records);
                sent >= 10 && sent == before
            });
            let held = usize::from(matches!(waits, Waits::Changed));
            assert_eq!(Arc::strong_count(&source.held), 1 + held, "{context}");

            let (runner, mut events) = next_session(&host, &dir, &mut old, end);
            let start = Instant::now();
            wait_until("the activation", || is_active(&mut events));
            let took = start.elapsed();
            assert!(took < Duration::from_millis(500), "{context}: {took:?}");
            assert_eq!(Arc::strong_count(&source.held), 1, "{context}");
            let totals = host.query_totals();
            assert_eq!((totals.records, totals.aborted), (sent, 0), "{context}");

            // The old runner can read what was sent: no end among it.
            let old_records = drain(&mut channel.replies);
            assert_eq!(old_records.len() as u64, sent, "{context}");
            if let Some(Item::Record { payload, .. }) = old_records.last() {
                match waits {
                    Waits::Accounts => {
                        let last = QueryReplyView::parse(payload, Framing::RingPayload).unwrap();
                        assert!(last.fixed.more(), "{context}");
                    }
                    Waits::Changed => {
                        let last = ChangedReplyView::parse(payload, Framing::RingPayload).unwrap();
                        assert!(last.fixed.more(), "{context}");
                    }
                    Waits::LastWord => {}
                }
            }
            // The ring serves the new session.
            let mut next = Channel::of(&runner);
            next.get_banks(3);
            assert_eq!(next.banks_reply(3).last().unwrap().0.reply_flags, 0);
            stop(&host);
        }
    }
}

/// With the default `LayoutConfig` (8 MiB query rings, effective max record
/// 2 MiB), a full 1 MiB (`1_048_576 B`) account round-trips cleanly through
/// `GetAccounts` with `max_account_bytes = 1 MiB` and
/// `max_record_bytes >= 2 MiB` without truncation.
#[test]
fn default_layout_delivers_one_mib_account_without_truncation() {
    let dir = TestDir::new();
    let source = Source::new();
    let one_mib = usize::try_from(MAX_ACCOUNT_BYTES_CAP).unwrap();
    assert_eq!(one_mib, 1_048_576);
    let payload: Vec<u8> = (0..one_mib)
        .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
        .collect();
    let account_key = key(0x42);
    source.put(account_key, 123_456, payload.clone());

    let mut host_config = config(&dir);
    host_config.layout = LayoutConfig::default();
    assert_eq!(host_config.layout.query_ring_bytes, 8 << 20);
    host_config.limits = Limits {
        max_account_bytes: MAX_ACCOUNT_BYTES_CAP,
        max_record_bytes: 2 << 20,
        ..Limits::default()
    };

    let host = start_with(host_config, &source);
    let runner = attach(&host, &dir.socket());
    let mut channel = Channel::of(&runner);

    channel.get_accounts(99, (200, 20), &[account_key]);
    let records = channel.account_reply(99);

    assert_eq!(records.len(), 1);
    let (fixed, accounts) = &records[0];
    assert_eq!(fixed.reply_flags, REPLY_FROZEN);
    assert_eq!(accounts.len(), 1);
    let (write, data) = &accounts[0];
    assert_eq!(write.pubkey, account_key);
    assert_eq!(write.lamports, 123_456);
    assert_eq!(write.data_len, MAX_ACCOUNT_BYTES_CAP);
    assert_eq!(write.acct_flags & ACCT_DATA_TRUNCATED, 0);
    assert_eq!(data.len(), one_mib);
    assert_eq!(data.as_slice(), payload.as_slice());

    stop(&host);
}
