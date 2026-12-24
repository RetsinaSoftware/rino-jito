//! Bank-path tests of the MEV feed taps (design 5.1, 5.2, 5.5, 18, 19): real
//! `Bank` stores and commits, the real host installed globally, and a real
//! runner over the control socket reading the rings with the WP1 consumers
//! (the host's own `tests/common` fixture). Records are parsed with the
//! typed wire views and compared with the actual store inputs.
//!
//! Every test runs its body in a child process of this test binary
//! (`--exact` on its own name, selected by `MEV_BANK_TEST_CHILD`), so the
//! process-wide installation never sees the stores of the runtime's other,
//! concurrently running bank tests. The parent only checks the exit status.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

#[path = "../../mev-host/tests/common/mod.rs"]
mod common;

use {
    crate::{
        bank::{Bank, BankId},
        genesis_utils::create_genesis_config,
        installed_scheduler_pool::BankWithScheduler,
        mev::TransactionIndexes,
    },
    common::*,
    mev_api::{
        access::Load64,
        layout::{FIRST_POOL_RING, Limits, RING_EVENTS, RING_STANDALONE_STORES},
        shm::RunnerRing,
        wire::{
            ACCT_CLOSED, ACCT_DATA_OMITTED, ACCT_DATA_TRUNCATED, AccountWriteRecord,
            AccountWriteView, ERR_IX_NONE, FeedRecord, KIND_ACCOUNT_WRITE,
            KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT, SUB_FULL_WRITE_SET, TX_INDEX_UNKNOWN,
            TX_ORIGIN_MASK, TxBodyView, TxCommitView, TxVersion,
        },
    },
    mev_host::Host,
    solana_account::{AccountSharedData, ReadableAccount, WritableAccount},
    solana_accounts_db::storable_accounts::{AccountForStorage, StorableAccounts},
    solana_clock::Slot,
    solana_hash::Hash,
    solana_keypair::Keypair,
    solana_leader_schedule::SlotLeader,
    solana_native_token::LAMPORTS_PER_SOL,
    solana_pubkey::Pubkey,
    solana_signer::Signer,
    solana_svm::transaction_processor::ExecutionRecordingConfig,
    solana_svm_timings::ExecuteTimings,
    solana_svm_transaction::svm_message::SVMMessage,
    solana_system_transaction as system_transaction,
    solana_transaction::Transaction,
    std::{
        process::Command,
        sync::{Arc, Mutex},
        thread,
        time::{Duration, Instant},
    },
};

const CHILD: &str = "MEV_BANK_TEST_CHILD";

/// Runs `body` in a child process of this binary that runs only the test
/// `name`; in the parent, checks that the child succeeded. Inside another
/// test's child, does nothing.
fn isolated(name: &str, body: impl FnOnce()) {
    match std::env::var(CHILD) {
        Ok(child) if child == name => body(),
        Ok(_) => {}
        Err(_) => {
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    &format!("mev_tests::{name}"),
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, name)
                .status()
                .unwrap();
            assert!(status.success(), "{name} failed in its child: {status}");
        }
    }
}

/// The host a [`Feed`] constructs, chosen once at its cold setup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostMode {
    /// `Host::new`: the legacy stock host of every fixture by default.
    Stock,
    /// `Host::new_with_service_windows`: the checked lock-free service
    /// windows. Refused (a panic, never a fallback to stock) where the host
    /// cannot provide them.
    Windowed,
    /// `Host::new_validator`: the validator's own constructor, service
    /// windows where 128-bit CAS is lock-free, stock otherwise.
    Validator,
    /// `Host::new_validator` as on a CPU without a lock-free 128-bit CAS
    /// (`Host::new_validator_without_lock_free_for_tests`): the stock
    /// fallback, whatever this CPU offers.
    ValidatorStock,
}

/// Records the dev assessment log of a windowed [`Feed`] keeps.
const SERVICE_ASSESSMENT_LOG: usize = 4096;
/// Epoch transitions the thread's publisher may log on a windowed
/// [`Feed`]: reserved cold, before its first measured call.
const TX_WINDOW_LOG: usize = 4096;

/// `common::start` for `mode`: constructed, serving and accepting. A
/// windowed host must report its service windows and a lock-free backend;
/// its backend is printed, not compared. Its assessment log is enabled
/// before any runner attaches.
fn start_host(mode: HostMode, config: mev_host::HostConfig) -> Arc<Host> {
    match mode {
        HostMode::Stock => start(config),
        HostMode::Validator | HostMode::ValidatorStock => {
            let host = if mode == HostMode::Validator {
                Host::new_validator(config)
            } else {
                Host::new_validator_without_lock_free_for_tests(config)
            }
            .unwrap_or_else(|error| panic!("no validator host: {error:?}"));
            let capability = host.service_window_capability();
            if mode == HostMode::ValidatorStock {
                assert!(!capability.windows, "the forced fallback is stock");
            } else {
                // Service windows exactly where this CPU has the lock-free
                // compare-and-swap.
                assert_eq!(capability.windows, capability.lock_free);
            }
            eprintln!(
                "validator host: windows {} backend {}",
                capability.windows, capability.backend
            );
            if capability.windows {
                host.enable_service_assessment_log(SERVICE_ASSESSMENT_LOG)
                    .expect("the assessment log");
            }
            host.start_service().unwrap();
            host.start_accepting().unwrap();
            host
        }
        HostMode::Windowed => {
            let host = Host::new_with_service_windows(config)
                .unwrap_or_else(|error| panic!("no service-window host here: {error:?}"));
            let capability = host.service_window_capability();
            assert!(
                capability.windows && capability.lock_free,
                "not a windowed lock-free host: windows {} lock_free {} backend {}",
                capability.windows,
                capability.lock_free,
                capability.backend
            );
            eprintln!(
                "windowed host: backend {} always_lock_free {}",
                capability.backend, capability.always_lock_free
            );
            host.enable_service_assessment_log(SERVICE_ASSESSMENT_LOG)
                .expect("the assessment log");
            host.start_service().unwrap();
            host.start_accepting().unwrap();
            host
        }
    }
}

/// Cold preparation of this thread's publisher once the gate is open and
/// before any measured call: on the windowed host, its transition log
/// reserved (no allocation on a later commit call). Nothing on stock.
fn prepare_publisher(mode: HostMode) {
    // A stock fixture's thread gets no publisher here: its tests count
    // claims and slots from their own first tap.
    if mode == HostMode::Stock {
        return;
    }
    let windowed = mev_host::with_publisher(|publisher| publisher.has_service_windows())
        .expect("this thread's publisher");
    if windowed {
        mev_host::with_publisher(|publisher| publisher.reserve_tx_window_log(TX_WINDOW_LOG))
            .expect("this thread's publisher")
            .expect("the transition log");
    }
}

/// The installed host, an attached runner subscribed as asked, and the
/// runner's ring 2 and pool rings.
struct Feed {
    _dir: TestDir,
    host: Arc<Host>,
    /// The host [`Feed::start_in`] constructed.
    mode: HostMode,
    runner: Runner,
    ring2: RunnerRing,
    pools: Vec<RunnerRing>,
    events: RunnerRing,
}

impl Feed {
    fn start(flags: u32, owners: &[Pubkey], accounts: &[Pubkey]) -> Self {
        Self::start_with(|_| {}, flags, owners, accounts)
    }

    /// [`Feed::start_full`] on the windowed host
    /// (`Host::new_with_service_windows`): capability checked, assessment
    /// log enabled before attach, and the calling thread's transition log
    /// reserved after the gate opens and before any measured call. The test
    /// configuration (`common::config`) shares 1,000,000 ppm; a budget test
    /// sets its own window and share through `adjust`.
    fn start_windowed(
        adjust: impl FnOnce(&mut mev_host::HostConfig),
        flags: u32,
        max_account_bytes: u32,
        owners: &[Pubkey],
        accounts: &[Pubkey],
    ) -> Self {
        Self::start_in(
            HostMode::Windowed,
            adjust,
            flags,
            max_account_bytes,
            owners,
            accounts,
        )
    }

    /// [`Feed::start`] with the test configuration adjusted by `adjust`
    /// (record and call budgets).
    fn start_with(
        adjust: impl FnOnce(&mut mev_host::HostConfig),
        flags: u32,
        owners: &[Pubkey],
        accounts: &[Pubkey],
    ) -> Self {
        Self::start_full(adjust, flags, u32::MAX, owners, accounts)
    }

    /// [`Feed::start_with`] with the Subscribe header's `max_account_bytes`
    /// (the runner's per-account copy limit; 0 copies no data).
    fn start_full(
        adjust: impl FnOnce(&mut mev_host::HostConfig),
        flags: u32,
        max_account_bytes: u32,
        owners: &[Pubkey],
        accounts: &[Pubkey],
    ) -> Self {
        Self::start_in(
            HostMode::Stock,
            adjust,
            flags,
            max_account_bytes,
            owners,
            accounts,
        )
    }

    /// [`Feed::start_full`] on the host of `mode` (see [`start_host`]).
    fn start_in(
        mode: HostMode,
        adjust: impl FnOnce(&mut mev_host::HostConfig),
        flags: u32,
        max_account_bytes: u32,
        owners: &[Pubkey],
        accounts: &[Pubkey],
    ) -> Self {
        let dir = TestDir::new();
        let mut host_config = config(&dir);
        adjust(&mut host_config);
        let feed_rings = host_config.layout.feed_ring_count;
        let host = start_host(mode, host_config);
        mev_host::install(&host);
        let mut runner = attach(&host, &dir.socket());
        let ring2 = runner.ring(RING_STANDALONE_STORES);
        let mut events = runner.ring(RING_EVENTS);
        let pools = (FIRST_POOL_RING..feed_rings)
            .map(|ring_id| runner.ring(ring_id))
            .collect();
        let owners = owners.iter().map(Pubkey::to_bytes).collect::<Vec<_>>();
        let accounts = accounts.iter().map(Pubkey::to_bytes).collect::<Vec<_>>();
        runner.subscribe_with(1, flags, max_account_bytes, &owners, &accounts);
        wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
        wait_until("the hook gate", mev_host::enabled);
        prepare_publisher(mode);
        Self {
            _dir: dir,
            host,
            mode,
            runner,
            ring2,
            pools,
            events,
        }
    }

    /// Every `BANK_EVENT` available now, in ring order.
    fn bank_events(&mut self) -> Vec<mev_api::wire::BankEvent> {
        let mut found = Vec::new();
        records(
            std::slice::from_mut(&mut self.events),
            mev_api::wire::KIND_BANK_EVENT,
            &mut found,
        );
        found
            .iter()
            .map(|payload| {
                match FeedRecord::parse_exact(mev_api::wire::KIND_BANK_EVENT, payload).unwrap() {
                    FeedRecord::BankEvent(event) => event,
                    _ => panic!("not a BANK_EVENT"),
                }
            })
            .collect()
    }

    /// Exactly `count` records of `kind` from ring 2, in ring order.
    fn standalone(&mut self, count: usize) -> Vec<Vec<u8>> {
        take(
            std::slice::from_mut(&mut self.ring2),
            KIND_ACCOUNT_WRITE,
            count,
        )
    }

    /// Exactly `count` `TX_COMMIT` records from the pool rings.
    fn commits(&mut self, count: usize) -> Vec<Vec<u8>> {
        take(&mut self.pools, KIND_TX_COMMIT, count)
    }

    fn finish(self) {
        mev_host::uninstall();
        self.host.shutdown();
    }
}

fn records(rings: &mut [RunnerRing], kind: u16, found: &mut Vec<Vec<u8>>) {
    for ring in rings {
        for item in drain(ring) {
            if let Item::Record {
                kind: got, payload, ..
            } = item
                && got == kind
            {
                found.push(payload);
            }
        }
    }
}

/// Waits for `count` records of `kind`, then checks that no more arrive.
fn take(rings: &mut [RunnerRing], kind: u16, count: usize) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    wait_until("records", || {
        records(rings, kind, &mut found);
        found.len() >= count
    });
    thread::sleep(Duration::from_millis(20));
    records(rings, kind, &mut found);
    assert_eq!(
        found.len(),
        count,
        "unexpected extra records of kind {kind}"
    );
    found
}

fn account_write(payload: &[u8]) -> AccountWriteRecord<'_> {
    match FeedRecord::parse_exact(KIND_ACCOUNT_WRITE, payload).unwrap() {
        FeedRecord::AccountWrite(record) => record,
        _ => panic!("not an ACCOUNT_WRITE"),
    }
}

fn tx_commit(payload: &[u8]) -> TxCommitView<'_> {
    match FeedRecord::parse_exact(KIND_TX_COMMIT, payload).unwrap() {
        FeedRecord::TxCommit(view) => view,
        _ => panic!("not a TX_COMMIT"),
    }
}

/// One published account against the store input it came from, for a
/// subscriber that wants its data in full.
fn assert_write(write: &AccountWriteView<'_>, pubkey: &Pubkey, account: &AccountSharedData) {
    assert_eq!(write.fixed.pubkey, pubkey.to_bytes());
    assert_eq!(write.fixed.owner, account.owner().to_bytes());
    assert_eq!(write.fixed.lamports, account.lamports());
    assert_eq!(write.fixed.data_len as usize, account.data().len());
    if account.lamports() == 0 {
        // Closed: the real length, nothing copied, whatever the source.
        assert_ne!(write.fixed.acct_flags & ACCT_CLOSED, 0);
        assert!(write.data().is_empty());
        let expected = if account.data().is_empty() {
            0
        } else {
            ACCT_DATA_TRUNCATED
        };
        assert_eq!(
            write.fixed.acct_flags & (ACCT_DATA_TRUNCATED | ACCT_DATA_OMITTED),
            expected
        );
    } else {
        assert_eq!(write.fixed.acct_flags & ACCT_CLOSED, 0);
        assert_eq!(write.data(), account.data());
    }
}

/// The record's body is the message the bank executed.
fn assert_body<Tx: SVMMessage>(body: &TxBodyView<'_>, tx: &Tx, version: TxVersion) {
    assert_eq!(body.fixed.version, version.to_wire());
    assert_eq!(
        body.fixed.recent_blockhash,
        tx.recent_blockhash().to_bytes()
    );
    assert_eq!(
        usize::from(body.fixed.num_signers),
        tx.num_transaction_signatures() as usize
    );
    assert_eq!(body.fixed.num_lookup_tables, 0);
    let keys = body.keys().iter().copied().collect::<Vec<_>>();
    let expected = tx
        .account_keys()
        .iter()
        .map(Pubkey::to_bytes)
        .collect::<Vec<_>>();
    assert_eq!(keys, expected);
    for index in 0..keys.len() {
        assert_eq!(body.is_writable(index), Some(tx.is_writable(index)));
    }
    let instructions = body.instructions().collect::<Vec<_>>();
    let expected = tx.instructions_iter().collect::<Vec<_>>();
    assert_eq!(instructions.len(), expected.len());
    for (got, want) in instructions.iter().zip(&expected) {
        assert_eq!(got.program_index, u16::from(want.program_id_index));
        assert_eq!(
            got.accounts.iter().collect::<Vec<_>>(),
            want.accounts
                .iter()
                .map(|index| u16::from(*index))
                .collect::<Vec<_>>()
        );
        assert_eq!(got.data, want.data);
    }
}

fn account(lamports: u64, data: &[u8], owner: &Pubkey) -> AccountSharedData {
    let mut account = AccountSharedData::new(lamports, data.len(), owner);
    account.data_as_mut_slice().copy_from_slice(data);
    account
}

fn funded(bank: &Bank, lamports: u64) -> Keypair {
    let keypair = Keypair::new();
    bank.store_account(
        &keypair.pubkey(),
        &AccountSharedData::new(lamports, 0, &solana_system_interface::program::id()),
    );
    keypair
}

/// Non-transaction stores: a key stored twice (both states, in order), a
/// batch with an unsubscribed key and a closed account with a non-empty
/// source, then a child bank's own store and its clock update, each with its
/// slot and its bank's id.
#[test]
fn standalone_stores_publish_their_inputs() {
    isolated("standalone_stores_publish_their_inputs", || {
        let genesis = create_genesis_config(LAMPORTS_PER_SOL);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let owner = Pubkey::new_unique();
        let (a, b, closed, unsubscribed) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let clock = solana_sdk_ids::sysvar::clock::id();
        let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[], &[a, b, closed, clock]);

        let a1 = account(5, &(1..=20).collect::<Vec<u8>>(), &owner);
        let a2 = account(6, &[7; 13], &owner);
        let b1 = account(8, &[], &owner);
        let other = account(9, &[1; 8], &owner);
        let closing = account(0, &[9; 10], &owner);
        bank0.store_account(&a, &a1);
        bank0.store_account(&a, &a2);
        bank0.store_accounts(
            (
                bank0.slot(),
                &[(&b, &b1), (&unsubscribed, &other), (&closed, &closing)][..],
            ),
            None,
        );
        // Final states of the stock store.
        assert_eq!(bank0.get_account(&a).unwrap(), a2);
        assert_eq!(bank0.get_account(&b).unwrap(), b1);
        assert_eq!(bank0.get_account(&unsubscribed).unwrap(), other);

        // The stock store removed the closed account; its record still has
        // the source's real length and copies nothing.
        assert_eq!(bank0.get_account(&closed), None);

        let payloads = feed.standalone(4);
        let parsed = payloads
            .iter()
            .map(|payload| account_write(payload))
            .collect::<Vec<_>>();
        let expected = [(&a, &a1), (&a, &a2), (&b, &b1), (&closed, &closing)];
        for (record, (pubkey, account)) in parsed.iter().zip(expected) {
            assert_eq!(record.prefix.slot, bank0.slot());
            assert_eq!(record.prefix.bank_id, u64::from(bank0.bank_id()));
            assert_write(&record.write, pubkey, account);
        }
        assert_eq!(parsed[3].write.fixed.data_len, 10);
        assert!(parsed[3].write.data().is_empty());
        // Separate stores take separate blocks in store order; one store's
        // matches are consecutive.
        assert!(parsed[0].prefix.commit_seq < parsed[1].prefix.commit_seq);
        assert!(parsed[1].prefix.commit_seq < parsed[2].prefix.commit_seq);
        assert_eq!(parsed[3].prefix.commit_seq, parsed[2].prefix.commit_seq + 1);

        // A child bank: distinct id and slot; its clock update is published
        // with exactly what was stored.
        let bank1 = Bank::new_from_parent(Arc::clone(&bank0), SlotLeader::default(), 1);
        assert_ne!(bank1.bank_id(), bank0.bank_id());
        let a3 = account(10, &[3; 9], &owner);
        bank1.store_account(&a, &a3);
        let mut found = Vec::new();
        wait_until("the child's writes", || {
            records(
                std::slice::from_mut(&mut feed.ring2),
                KIND_ACCOUNT_WRITE,
                &mut found,
            );
            found
                .iter()
                .any(|payload| account_write(payload).write.fixed.pubkey == a.to_bytes())
        });
        let child = found
            .iter()
            .map(|payload| account_write(payload))
            .collect::<Vec<_>>();
        for record in &child {
            assert_eq!(record.prefix.slot, 1);
            assert_eq!(record.prefix.bank_id, u64::from(bank1.bank_id()));
        }
        let last_clock = child
            .iter()
            .rev()
            .find(|record| record.write.fixed.pubkey == clock.to_bytes())
            .expect("the child's clock update");
        assert_write(
            &last_clock.write,
            &clock,
            &bank1.get_account(&clock).unwrap(),
        );
        let a_write = child
            .iter()
            .find(|record| record.write.fixed.pubkey == a.to_bytes())
            .unwrap();
        assert_write(&a_write.write, &a, &a3);
        assert_eq!(
            bank0.get_account(&a).unwrap(),
            a2,
            "the parent is unchanged"
        );
        feed.finish();
    });
}

/// The same stored account becomes the same record whichever way the
/// standalone tap takes: alone in its store, the one match among accounts
/// that do not match (both shaped before ring 2's lock), and one of two
/// matches (shaped under it). Everything after the prefix is compared byte
/// for byte, padding included; of the prefix only `publish_ns` and
/// `commit_seq` are the record's own. For a copy that fits with padding, a
/// copy cut at the subscription's limit, and a closed account.
///
/// Each store holds ring 2's lock once, whatever it publishes, and the
/// truncated records are counted once each although the batch counts them
/// only after the lock.
#[test]
fn one_match_and_several_publish_the_same_record() {
    isolated("one_match_and_several_publish_the_same_record", || {
        const LIMIT: usize = 16;
        let genesis = create_genesis_config(LAMPORTS_PER_SOL);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let owner = Pubkey::new_unique();
        let (a, b, unsubscribed) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let mut feed = Feed::start_full(|_| {}, SUB_FULL_WRITE_SET, LIMIT as u32, &[], &[a, b]);
        let other = account(9, &[1; 8], &owner);
        let b1 = account(8, &[4; 3], &owner);
        let states = [
            // Fits: 13 bytes, padded to 16 in the record.
            account(5, &(1..=13).collect::<Vec<u8>>(), &owner),
            // Cut at the limit.
            account(6, &(1..=40).collect::<Vec<u8>>(), &owner),
            // Closed with a non-empty source: nothing copied.
            account(0, &[9; 10], &owner),
        ];
        let before = feed.host.status().totals;
        let attempts = crate::mev::test_counters::standalone_lock_attempts();

        for (case, state) in states.iter().enumerate() {
            bank.store_account(&a, state);
            bank.store_accounts(
                (bank.slot(), &[(&unsubscribed, &other), (&a, state)][..]),
                None,
            );
            bank.store_accounts((bank.slot(), &[(&a, state), (&b, &b1)][..]), None);
            let payloads = feed.standalone(4);
            let parsed = payloads
                .iter()
                .map(|payload| account_write(payload))
                .collect::<Vec<_>>();
            let prefix = mev_api::wire::FeedPrefix::SIZE;
            for (path, (payload, record)) in payloads.iter().zip(&parsed).take(3).enumerate() {
                assert_eq!(
                    payload[prefix..],
                    payloads[0][prefix..],
                    "case {case} path {path}"
                );
                assert_eq!(record.prefix.slot, bank.slot());
                assert_eq!(record.prefix.bank_id, u64::from(bank.bank_id()));
                assert_ne!(record.prefix.publish_ns, 0);
                assert_eq!(record.write.fixed.pubkey, a.to_bytes());
            }
            // What the shared record is, against the store input.
            let write = &parsed[0].write;
            assert_eq!(write.fixed.owner, owner.to_bytes());
            assert_eq!(write.fixed.lamports, state.lamports());
            assert_eq!(write.fixed.data_len as usize, state.data().len());
            let (copied, truncated): (&[u8], bool) = match case {
                0 => (state.data(), false),
                1 => (&state.data()[..LIMIT], true),
                _ => (&[], true),
            };
            assert_eq!(write.data(), copied, "case {case}");
            assert_eq!(
                write.fixed.acct_flags & ACCT_DATA_TRUNCATED != 0,
                truncated,
                "case {case}"
            );
            assert_eq!(write.fixed.acct_flags & ACCT_CLOSED != 0, case == 2);
            // Separate stores in store order; the two matches consecutive.
            assert!(parsed[0].prefix.commit_seq < parsed[1].prefix.commit_seq);
            assert!(parsed[1].prefix.commit_seq < parsed[2].prefix.commit_seq);
            assert_eq!(parsed[3].prefix.commit_seq, parsed[2].prefix.commit_seq + 1);
            assert_eq!(parsed[3].write.fixed.pubkey, b.to_bytes());
            assert_eq!(parsed[3].write.data(), b1.data());
        }

        // Nine stores: nine lock attempts and nine holds, twelve records;
        // the six truncated records of `a` counted once each.
        let after = feed.host.status().totals;
        assert_eq!(
            crate::mev::test_counters::standalone_lock_attempts() - attempts,
            9
        );
        assert_eq!(
            after.ring2_validator_hold_count - before.ring2_validator_hold_count,
            9
        );
        assert_eq!(after.truncated - before.truncated, 6);
        assert_eq!(
            (
                after.ring2_try_lock_misses,
                after.dropped_ring_full,
                after.post_offer_cancelled,
                after.post_offer_failed,
            ),
            (
                before.ring2_try_lock_misses,
                before.dropped_ring_full,
                before.post_offer_cancelled,
                before.post_offer_failed,
            )
        );
        assert_eq!(bank.get_account(&unsubscribed).unwrap(), other);
        feed.finish();
    });
}

/// A store with one matching account has it shaped and sized before ring
/// 2's lock is tried: with the lock held by someone else the try misses,
/// and the record's size was computed all the same, to the body the record
/// would have had. The tap is charged twice, once for matching and once
/// for everything after the store; the miss is one contention loss and no
/// hold, and the store ran.
#[test]
fn a_sole_match_is_sized_before_the_lock_is_tried() {
    isolated("a_sole_match_is_sized_before_the_lock_is_tried", || {
        let genesis = create_genesis_config(LAMPORTS_PER_SOL);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let owner = Pubkey::new_unique();
        let (a, unsubscribed) = (Pubkey::new_unique(), Pubkey::new_unique());
        let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[], &[a]);
        // 13 bytes of data: 16 in the record.
        let a1 = account(5, &[7; 13], &owner);
        let other = account(9, &[1; 8], &owner);
        let before = feed.host.status().totals;

        let hold = feed.host.hold_standalone_ring();
        let (attempts, sized) = thread::scope(|scope| {
            scope
                .spawn(|| {
                    bank.store_accounts(
                        (bank.slot(), &[(&unsubscribed, &other), (&a, &a1)][..]),
                        None,
                    );
                    (
                        crate::mev::test_counters::standalone_lock_attempts(),
                        crate::mev::test_counters::sized_before_lock(),
                    )
                })
                .join()
                .unwrap()
        });
        drop(hold);
        let body = mev_api::wire::FeedPrefix::SIZE + mev_api::wire::AccountWrite::SIZE + 16;
        assert_eq!((attempts, sized), (1, (1, body)));
        let after = feed.host.status().totals;
        assert_eq!(after.taps - before.taps, 2);
        assert_eq!(
            (
                after.ring2_try_lock_misses - before.ring2_try_lock_misses,
                after.events_contention - before.events_contention,
                after.ring2_validator_hold_count - before.ring2_validator_hold_count,
                after.published - before.published,
            ),
            (1, 1, 0, 0)
        );
        assert_eq!(bank.get_account(&a).unwrap(), a1);
        assert_eq!(bank.get_account(&unsubscribed).unwrap(), other);
        feed.standalone(0);

        // The same store with the lock free: its one record, one hold, two
        // more taps.
        let before = feed.host.status().totals;
        bank.store_accounts(
            (bank.slot(), &[(&unsubscribed, &other), (&a, &a1)][..]),
            None,
        );
        let payloads = feed.standalone(1);
        assert_write(&account_write(&payloads[0]).write, &a, &a1);
        let after = feed.host.status().totals;
        assert_eq!(after.taps - before.taps, 2);
        assert_eq!(
            after.ring2_validator_hold_count - before.ring2_validator_hold_count,
            1
        );
        feed.finish();
    });
}

/// The slot the stores of the match index tests are published for.
const PROBED_SLOT: Slot = 7;

/// A store input that notes which of its positions are read while ring 2's
/// lock is held. Its stores are tapped directly ([`tap_store`]), so nothing
/// reaches a bank.
struct Probed<'a> {
    host: &'a Host,
    accounts: &'a [(Pubkey, AccountSharedData)],
    reads: Mutex<Reads>,
}

#[derive(Clone, Default)]
struct Reads {
    /// Positions passed to `account` with ring 2's lock free.
    free: Vec<usize>,
    /// Positions passed to `account`, and to `pubkey`, with it held.
    accounts_held: Vec<usize>,
    pubkeys_held: Vec<usize>,
}

impl<'a> Probed<'a> {
    /// The logs have room for two stores of `accounts`, so a read noted
    /// under ring 2's lock does not allocate there.
    fn new(host: &'a Host, accounts: &'a [(Pubkey, AccountSharedData)]) -> Self {
        let log = || Vec::with_capacity(2 * (accounts.len() + 1));
        Self {
            host,
            accounts,
            reads: Mutex::new(Reads {
                free: log(),
                accounts_held: log(),
                pubkeys_held: log(),
            }),
        }
    }

    fn reads(&self) -> Reads {
        self.reads.lock().unwrap().clone()
    }
}

impl<'a> StorableAccounts<'a> for Probed<'a> {
    fn account<Ret>(
        &self,
        index: usize,
        mut callback: impl for<'local> FnMut(AccountForStorage<'local>) -> Ret,
    ) -> Ret {
        let held = !self.host.standalone_ring_is_free();
        {
            let mut reads = self.reads.lock().unwrap();
            if held {
                reads.accounts_held.push(index);
            } else {
                reads.free.push(index);
            }
        }
        let (pubkey, account) = &self.accounts[index];
        callback((pubkey, account).into())
    }

    fn account_for_geyser<Ret>(
        &self,
        index: usize,
        mut callback: impl for<'local> FnMut(&'local Pubkey, &'local AccountSharedData) -> Ret,
    ) -> Ret {
        let (pubkey, account) = &self.accounts[index];
        callback(pubkey, account)
    }

    fn is_zero_lamport(&self, index: usize) -> bool {
        self.accounts[index].1.lamports() == 0
    }

    fn data_len(&self, index: usize) -> usize {
        self.accounts[index].1.data().len()
    }

    fn pubkey(&self, index: usize) -> &Pubkey {
        if !self.host.standalone_ring_is_free() {
            self.reads.lock().unwrap().pubkeys_held.push(index);
        }
        &self.accounts[index].0
    }

    fn slot(&self, _index: usize) -> Slot {
        PROBED_SLOT
    }

    fn target_slot(&self) -> Slot {
        PROBED_SLOT
    }

    fn len(&self) -> usize {
        self.accounts.len()
    }
}

/// Runs the standalone tap over `accounts` on this thread, with `store` in
/// the place of the stock store.
fn tap_store(accounts: &Probed<'_>, store: impl FnOnce()) {
    let mut store = Some(store);
    crate::mev::standalone_store(PROBED_SLOT, BankId::FIRST, accounts, &mut store);
    assert!(store.is_none(), "the tap ran the store");
}

/// Under ring 2's lock only the matching accounts of a store are read,
/// however far apart they are among a thousand that do not match (design
/// 25.5). A sole match is read before the lock, so nothing at all is read
/// under it. Each account is read once before the store, to be matched.
#[test]
fn only_the_matching_accounts_are_read_under_ring_2() {
    isolated("only_the_matching_accounts_are_read_under_ring_2", || {
        const LEN: usize = 1_000;
        let owner = Pubkey::new_unique();
        let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
        let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[], &[a, b]);
        let host = Arc::clone(&feed.host);
        for positions in [&[500][..], &[500, 501], &[0, LEN - 1]] {
            let mut accounts = (0..LEN)
                .map(|_| (Pubkey::new_unique(), account(1, &[0; 8], &owner)))
                .collect::<Vec<_>>();
            for (&position, key) in positions.iter().zip([a, b]) {
                accounts[position] = (key, account(5, &[3; 8], &owner));
            }
            let probed = Probed::new(&host, &accounts);
            let before = host.status();

            tap_store(&probed, || {});

            let sole = positions.len() == 1;
            let held = if sole { Vec::new() } else { positions.to_vec() };
            let reads = probed.reads();
            assert_eq!(reads.accounts_held, held, "{positions:?}");
            assert_eq!(reads.pubkeys_held, held, "{positions:?}");
            let mut free = (0..LEN).collect::<Vec<_>>();
            if sole {
                free.push(positions[0]);
            }
            assert_eq!(reads.free, free, "{positions:?}");

            let payloads = feed.standalone(positions.len());
            let parsed = payloads
                .iter()
                .map(|payload| account_write(payload))
                .collect::<Vec<_>>();
            for (nth, (record, &position)) in parsed.iter().zip(positions).enumerate() {
                assert_write(&record.write, &accounts[position].0, &accounts[position].1);
                assert_eq!(
                    record.prefix.commit_seq,
                    parsed[0].prefix.commit_seq + nth as u64
                );
            }
            let after = host.status();
            assert_eq!(after.commit_seq - before.commit_seq, positions.len() as u64);
            assert_eq!(
                (
                    after.totals.ring2_validator_hold_count
                        - before.totals.ring2_validator_hold_count,
                    after.totals.ring2_match_index_overflow_stores,
                ),
                (1, 0)
            );
        }
        feed.finish();
    });
}

/// A store with 64 matches is published from the noted positions, the same
/// store with one more by the scan under the lock, and the 64 records they
/// share are byte for byte the same after the prefix. Among them: matches
/// whose data is not wanted (a subscribed program's own account, the first
/// at the second position and one at the 64th), a copy cut at the
/// subscription's limit, a closed account, and the excluded sysvar, which
/// would match by its owner. Each store takes one contiguous block of
/// `commit_seq`; only the second is counted as too large. A store with just
/// one of those accounts, the sole-match path, publishes the same bytes.
#[test]
fn the_noted_positions_and_the_scan_publish_the_same_records() {
    isolated(
        "the_noted_positions_and_the_scan_publish_the_same_records",
        || {
            const LIMIT: usize = 16;
            const CAPACITY: usize = 64;
            let (program, listed, other) = (
                Pubkey::new_unique(),
                Pubkey::new_unique(),
                Pubkey::new_unique(),
            );
            let excluded = solana_sdk_ids::sysvar::recent_blockhashes::ID;
            // No full write set: `listed`, a subscribed program stored as an
            // account of another owner, matches without its data.
            let mut feed = Feed::start_full(|_| {}, 0, LIMIT as u32, &[program, listed], &[]);
            let host = Arc::clone(&feed.host);

            let mut accounts = Vec::new();
            let mut positions = Vec::new();
            for nth in 0..=CAPACITY {
                accounts.push((Pubkey::new_unique(), account(1, &[0; 8], &other)));
                if nth == 1 {
                    accounts.push((excluded, account(1, &[1; 8], &program)));
                }
                positions.push(accounts.len());
                accounts.push(match nth {
                    1 | 63 => (listed, account(5, &[3; 24], &other)),
                    2 => (Pubkey::new_unique(), account(5, &[4; 40], &program)),
                    3 => (Pubkey::new_unique(), account(0, &[9; 10], &program)),
                    _ => (Pubkey::new_unique(), account(5, &[nth as u8; 13], &program)),
                });
            }
            let full = &accounts[..positions[CAPACITY]];
            let before = host.status();

            let probed = Probed::new(&host, full);
            tap_store(&probed, || {});
            let reads = probed.reads();
            assert_eq!(reads.accounts_held, positions[..CAPACITY]);
            assert_eq!(reads.pubkeys_held, positions[..CAPACITY]);
            let planned = feed.standalone(CAPACITY);
            let between = host.status();
            assert_eq!(between.commit_seq - before.commit_seq, CAPACITY as u64);
            assert_eq!(between.totals.ring2_match_index_overflow_stores, 0);

            let probed = Probed::new(&host, &accounts);
            tap_store(&probed, || {});
            // The scan reads every account up to the last match, under the
            // lock, but for the excluded one.
            let scanned = (0..accounts.len())
                .filter(|&index| accounts[index].0 != excluded)
                .collect::<Vec<_>>();
            assert_eq!(probed.reads().accounts_held, scanned);
            let scan = feed.standalone(CAPACITY + 1);
            let after = host.status();
            assert_eq!(after.commit_seq - between.commit_seq, CAPACITY as u64 + 1);
            assert_eq!(after.totals.ring2_match_index_overflow_stores, 1);

            let prefix = mev_api::wire::FeedPrefix::SIZE;
            for (nth, (left, right)) in planned.iter().zip(&scan).enumerate() {
                assert_eq!(left[prefix..], right[prefix..], "match {nth}");
            }
            for payloads in [&planned, &scan] {
                let first = account_write(&payloads[0]).prefix.commit_seq;
                for (nth, payload) in payloads.iter().enumerate() {
                    let record = account_write(payload);
                    assert_eq!(record.prefix.slot, PROBED_SLOT);
                    assert_eq!(record.prefix.commit_seq, first + nth as u64);
                    let (pubkey, input) = &accounts[positions[nth]];
                    assert_eq!(record.write.fixed.pubkey, pubkey.to_bytes());
                    assert_eq!(record.write.fixed.lamports, input.lamports());
                    assert_eq!(record.write.fixed.data_len as usize, input.data().len());
                    let (copied, flags): (&[u8], _) = match nth {
                        1 | 63 => (&[], ACCT_DATA_OMITTED),
                        2 => (&input.data()[..LIMIT], ACCT_DATA_TRUNCATED),
                        3 => (&[], ACCT_CLOSED | ACCT_DATA_TRUNCATED),
                        _ => (input.data(), 0),
                    };
                    assert_eq!(record.write.data(), copied, "match {nth}");
                    assert_eq!(
                        record.write.fixed.acct_flags
                            & (ACCT_CLOSED | ACCT_DATA_OMITTED | ACCT_DATA_TRUNCATED),
                        flags,
                        "match {nth}"
                    );
                }
            }
            // The cut copy and the closed account, in each store.
            assert_eq!(after.totals.truncated - before.totals.truncated, 4);
            assert_eq!(
                after.totals.ring2_validator_hold_count - before.totals.ring2_validator_hold_count,
                2
            );

            for nth in [0, 1, 2, 3, 63] {
                let one = &accounts[positions[nth]..=positions[nth]];
                let probed = Probed::new(&host, one);
                tap_store(&probed, || {});
                assert!(probed.reads().accounts_held.is_empty());
                let sole = feed.standalone(1);
                assert_eq!(sole[0][prefix..], planned[nth][prefix..], "match {nth}");
            }
            assert_eq!(host.status().totals.ring2_match_index_overflow_stores, 1);
            feed.finish();
        },
    );
}

/// A store with more matches than are noted is counted once as such when it
/// publishes nothing too: when it misses ring 2's lock, and when its session
/// is gone by the time the store has returned.
#[test]
fn an_oversized_store_is_counted_when_it_misses_or_is_stale() {
    isolated(
        "an_oversized_store_is_counted_when_it_misses_or_is_stale",
        || {
            const MATCHES: u64 = 65;
            let program = Pubkey::new_unique();
            let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[program], &[]);
            let host = Arc::clone(&feed.host);
            let accounts = (0..MATCHES)
                .map(|_| (Pubkey::new_unique(), account(1, &[0; 8], &program)))
                .collect::<Vec<_>>();
            let probed = Probed::new(&host, &accounts);
            let before = host.status();

            let hold = host.hold_standalone_ring();
            tap_store(&probed, || {});
            drop(hold);
            let missed = host.status();
            assert_eq!(
                (
                    missed.totals.ring2_match_index_overflow_stores,
                    missed.totals.ring2_try_lock_misses - before.totals.ring2_try_lock_misses,
                    missed.totals.published - before.totals.published,
                    missed.commit_seq - before.commit_seq,
                ),
                (1, MATCHES, 0, 0)
            );
            feed.standalone(0);

            // The runner leaves while the store runs: the tap still pins its
            // session, and finds it replaced afterwards.
            let runner = feed.runner;
            tap_store(&probed, || {
                drop(runner);
                wait_until("the detach", || !host.status().attached);
            });
            let stale = host.status();
            assert_eq!(
                (
                    stale.totals.ring2_match_index_overflow_stores,
                    stale.totals.stale - missed.totals.stale,
                    stale.totals.published - missed.totals.published,
                    stale.commit_seq - missed.commit_seq,
                ),
                (2, MATCHES, 0, 0)
            );
            mev_host::uninstall();
            host.shutdown();
        },
    );
}

/// With ring 2's lock held, a store with two matching accounts still runs,
/// once; both are counted as contention drops and nothing is published.
#[test]
fn held_ring2_drops_every_match_and_the_store_still_runs() {
    isolated(
        "held_ring2_drops_every_match_and_the_store_still_runs",
        || {
            let genesis = create_genesis_config(LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let owner = Pubkey::new_unique();
            let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
            let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[], &[a, b]);
            let (a1, b1) = (account(5, &[1; 16], &owner), account(6, &[2; 3], &owner));
            let before = feed.host.status();

            let hold = feed.host.hold_standalone_ring();
            let (pinned, attempts) = thread::scope(|scope| {
                scope
                    .spawn(|| {
                        bank.store_accounts((bank.slot(), &[(&a, &a1), (&b, &b1)][..]), None);
                        (
                            crate::mev::test_counters::standalone_pinned(),
                            crate::mev::test_counters::standalone_lock_attempts(),
                        )
                    })
                    .join()
                    .unwrap()
            });
            drop(hold);
            assert_eq!((pinned, attempts), (1, 1));
            let after = feed.host.status();
            assert_eq!(
                after.totals.events_contention - before.totals.events_contention,
                2
            );
            assert_eq!(after.sub_version, before.sub_version);
            assert_eq!(bank.get_account(&a).unwrap(), a1);
            assert_eq!(bank.get_account(&b).unwrap(), b1);
            feed.standalone(0);
            feed.finish();
        },
    );
}

/// A Geyser notifier that, when it is told of the update of `trigger`,
/// stores `nested` into another bank from inside the notification: a
/// standalone store reached from within the stock store of another one, on
/// the same thread.
struct StoresFromNotification {
    trigger: Pubkey,
    other: Arc<Bank>,
    nested: (Pubkey, AccountSharedData),
    fired_on: std::sync::Mutex<Vec<thread::ThreadId>>,
}

impl std::fmt::Debug for StoresFromNotification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoresFromNotification")
    }
}

impl solana_accounts_db::accounts_update_notifier_interface::AccountsUpdateNotifierInterface
    for StoresFromNotification
{
    fn snapshot_notifications_enabled(&self) -> bool {
        false
    }

    fn notify_account_update(
        &self,
        _slot: solana_clock::Slot,
        _bank_id: crate::bank::BankId,
        _account: &AccountSharedData,
        _txn: &Option<&solana_transaction::sanitized::SanitizedTransaction>,
        pubkey: &Pubkey,
        _write_version: u64,
    ) {
        if *pubkey == self.trigger {
            self.fired_on.lock().unwrap().push(thread::current().id());
            self.other.store_account(&self.nested.0, &self.nested.1);
        }
    }

    fn notify_account_restore_from_snapshot(
        &self,
        _slot: solana_clock::Slot,
        _write_version: u64,
        _account: &solana_accounts_db::accounts_update_notifier_interface::AccountForGeyser<'_>,
    ) {
    }

    fn notify_end_of_restore_from_snapshot(&self) {}
}

/// Design 24.5 on the normal store path: a subscribed store whose stock
/// store (run inside the tap) notifies Geyser, and the notification stores a
/// subscribed account into another bank on the same thread. The nested hook
/// is refused: its own stock store still runs, exactly once; its record is
/// lost and counted once in `dropped_events_contention`, which `mevStatus`
/// mirrors to V; the outer store's record is delivered; and the same store
/// made afterwards, outside any hook, is delivered and counts nothing.
#[test]
fn a_store_nested_in_a_store_is_refused_and_counted_once() {
    isolated(
        "a_store_nested_in_a_store_is_refused_and_counted_once",
        || {
            let genesis = create_genesis_config(LAMPORTS_PER_SOL);
            let owner = Pubkey::new_unique();
            let (a, c) = (Pubkey::new_unique(), Pubkey::new_unique());
            let (a1, c1, c2) = (
                account(5, &[1; 16], &owner),
                account(6, &[2; 3], &owner),
                account(7, &[3; 5], &owner),
            );
            let other = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
            let notifier = Arc::new(StoresFromNotification {
                trigger: a,
                other: Arc::clone(&other),
                nested: (c, c1.clone()),
                fired_on: std::sync::Mutex::default(),
            });
            let bank = Bank::new_from_genesis(
                &genesis.genesis_config,
                Arc::default(),
                vec![],
                None,
                solana_accounts_db::accounts_db::ACCOUNTS_DB_CONFIG_FOR_TESTING,
                Some(notifier.clone()),
                None,
                Arc::default(),
                None,
                None,
            );
            let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[], &[a, c]);
            let contention = |feed: &Feed| feed.host.status().totals.events_contention;
            let mirrored =
                |feed: &Feed| feed.runner.control.dropped_events_contention.load_seq_cst();
            let (before, mirrored_before) = (contention(&feed), mirrored(&feed));

            let (storing_thread, pinned, attempts) = thread::scope(|scope| {
                scope
                    .spawn(|| {
                        bank.store_account(&a, &a1);
                        (
                            thread::current().id(),
                            crate::mev::test_counters::standalone_pinned(),
                            crate::mev::test_counters::standalone_lock_attempts(),
                        )
                    })
                    .join()
                    .unwrap()
            });
            // The notification, and so the nested store, ran once, on the
            // storing thread, inside the outer hook.
            assert_eq!(*notifier.fired_on.lock().unwrap(), [storing_thread]);
            // Both stock stores ran; only the outer hook pinned a session
            // and tried ring 2.
            assert_eq!(bank.get_account(&a).unwrap(), a1);
            assert_eq!(other.get_account(&c).unwrap(), c1);
            assert_eq!((pinned, attempts), (1, 1));
            // Exactly one loss: the refused nested hook.
            assert_eq!(contention(&feed), before + 1);
            // The outer record is delivered; the nested one is not.
            let payloads = feed.standalone(1);
            assert_write(&account_write(&payloads[0]).write, &a, &a1);
            wait_until("the mirrored loss", || {
                mirrored(&feed) == mirrored_before + 1
            });

            // The same store outside any hook: delivered, nothing counted.
            other.store_account(&c, &c2);
            let payloads = feed.standalone(1);
            let record = account_write(&payloads[0]);
            assert_write(&record.write, &c, &c2);
            assert_eq!(record.prefix.bank_id, u64::from(other.bank_id()));
            assert_eq!(contention(&feed), before + 1);
            assert_eq!(mirrored(&feed), mirrored_before + 1);
            feed.finish();
        },
    );
}

/// The TowerBFT boundary tick's recent-blockhashes store, though the key is
/// subscribed by name: no pin, no lock attempt, no record, and the store is
/// made. The key is reserved, so no transaction can write it.
#[test]
fn boundary_tick_store_is_excluded_before_matching() {
    isolated("boundary_tick_store_is_excluded_before_matching", || {
        let genesis = create_genesis_config(LAMPORTS_PER_SOL);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        #[allow(deprecated)]
        let recent = solana_sdk_ids::sysvar::recent_blockhashes::id();
        assert!(bank.get_reserved_account_keys().contains(&recent));
        // A transaction that asks to write the key, sanitized under the
        // bank's real reserved set: the key is demoted to read-only.
        let payer = Keypair::new();
        let instruction = solana_instruction::Instruction::new_with_bytes(
            solana_system_interface::program::id(),
            &[],
            vec![
                solana_instruction::AccountMeta::new(payer.pubkey(), true),
                solana_instruction::AccountMeta::new(recent, false),
            ],
        );
        let request = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&payer.pubkey()),
            &[&payer],
            bank.last_blockhash(),
        );
        let index = request
            .message
            .account_keys
            .iter()
            .position(|key| *key == recent)
            .unwrap();
        assert!(request.message.is_maybe_writable_with_reserved_addresses(
            index,
            None::<&std::collections::HashSet<Pubkey>>
        ));
        let sanitized =
            solana_transaction::sanitized::SanitizedTransaction::try_from_legacy_transaction(
                request,
                bank.get_reserved_account_keys(),
            )
            .unwrap();
        assert!(!SVMMessage::is_writable(&sanitized, index));
        let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[], &[recent]);
        let scheduler = BankWithScheduler::no_scheduler_available();
        while bank.tick_height() + 1 < bank.max_tick_height() {
            bank.register_tick(&Hash::new_unique(), &scheduler);
        }
        let before = bank.get_account(&recent).unwrap();
        let pinned = crate::mev::test_counters::standalone_pinned();
        let attempts = crate::mev::test_counters::standalone_lock_attempts();

        bank.register_tick(&Hash::new_unique(), &scheduler);
        assert!(bank.is_complete());
        assert_ne!(bank.get_account(&recent).unwrap(), before, "the store ran");
        assert_eq!(crate::mev::test_counters::standalone_pinned(), pinned);
        assert_eq!(
            crate::mev::test_counters::standalone_lock_attempts(),
            attempts
        );
        feed.standalone(0);
        feed.finish();
    });
}

/// One commit call: an unprocessed transaction, a processed one the filter
/// does not select, a success and an instruction failure. Indexes count
/// committed transactions only; the records carry the executed message, the
/// fee, the status and exactly the stored accounts.
#[test]
fn transaction_commits_publish_status_body_and_stored_accounts() {
    isolated(
        "transaction_commits_publish_status_body_and_stored_accounts",
        || {
            let ran = transaction_commits_on(HostMode::Stock, |_, commit| commit(), |_| {});
            assert!(ran, "the stock host always runs");
        },
    );
}

/// The body of [`transaction_commits_publish_status_body_and_stored_accounts`]
/// on the host of `mode`, its real bank commit calls (three: two batches
/// through `load_execute_and_commit_transactions_with_pre_commit_callback_and_indexes`
/// and one `process_transaction`) each made by `around` (which must call
/// `commit` exactly once), and `at_end` run on the feed before it is
/// finished. `false`, nothing run, when `mode` is [`HostMode::Validator`]
/// and this CPU's validator host is the stock fallback.
fn transaction_commits_on(
    mode: HostMode,
    mut around: impl FnMut(&Feed, &mut dyn FnMut()),
    at_end: impl FnOnce(&Feed),
) -> bool {
    {
        {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let (to_ok, to_fail, elsewhere) = (
                Pubkey::new_unique(),
                Pubkey::new_unique(),
                Pubkey::new_unique(),
            );
            let mut feed = Feed::start_in(
                mode,
                |_| {},
                SUB_FULL_WRITE_SET,
                u32::MAX,
                &[],
                &[to_ok, to_fail],
            );
            if mode == HostMode::Validator && !feed.host.service_window_capability().windows {
                eprintln!(
                    "skipped: Host::new_validator is the stock fallback here ({})",
                    feed.host.service_window_capability().backend
                );
                feed.finish();
                return false;
            }
            let blockhash = bank.last_blockhash();
            let payers = [
                funded(&bank, 10 * LAMPORTS_PER_SOL),
                funded(&bank, 10 * LAMPORTS_PER_SOL),
                funded(&bank, 10 * LAMPORTS_PER_SOL),
                funded(&bank, LAMPORTS_PER_SOL),
            ];
            let unprocessed = system_transaction::transfer(
                &payers[0],
                &to_ok,
                LAMPORTS_PER_SOL,
                Hash::new_unique(),
            );
            let filtered =
                system_transaction::transfer(&payers[1], &elsewhere, LAMPORTS_PER_SOL, blockhash);
            let ok = system_transaction::transfer(&payers[2], &to_ok, LAMPORTS_PER_SOL, blockhash);
            // More than the payer has: the transfer instruction fails with
            // `SystemError::ResultWithNegativeLamports` (custom 1).
            let failing =
                system_transaction::transfer(&payers[3], &to_fail, 5 * LAMPORTS_PER_SOL, blockhash);
            let pre_ok = bank.get_balance(&payers[2].pubkey());
            let pre_fail = bank.get_balance(&payers[3].pubkey());
            // Standalone stores of the funding are not subscribed.
            feed.standalone(0);

            let txs: Vec<Transaction> = vec![unprocessed, filtered, ok.clone(), failing.clone()];
            let batch = bank.prepare_batch_for_tests(txs);
            let mut committed = None;
            around(&feed, &mut || {
                committed = Some(
                    bank.load_execute_and_commit_transactions_with_pre_commit_callback_and_indexes(
                        &batch,
                        ExecutionRecordingConfig::new_single_setting(false),
                        &mut ExecuteTimings::default(),
                        None,
                        |_| Ok(()),
                        TransactionIndexes::CommittedFrom(10),
                    ),
                );
            });
            let (results, _) = committed.expect("the commit call was made").unwrap();
            assert!(results[0].is_err());
            assert!(results[1].is_ok() && results[2].is_ok() && results[3].is_ok());

            let payloads = feed.commits(2);
            let (ok_record, fail_record) = (tx_commit(&payloads[0]), tx_commit(&payloads[1]));
            let sanitized = batch.sanitized_transactions();

            // The success.
            let fixed = &ok_record.fixed;
            assert_eq!(&fixed.signature[..], ok.signatures[0].as_ref());
            assert_eq!(fixed.prefix.slot, bank.slot());
            assert_eq!(fixed.prefix.bank_id, u64::from(bank.bank_id()));
            assert_eq!(fixed.tx_index, 11, "one committed transaction precedes it");
            assert_eq!(
                (fixed.err_code, fixed.err_ix, fixed.err_custom),
                (0, ERR_IX_NONE, 0)
            );
            assert_eq!(fixed.tx_flags & TX_ORIGIN_MASK, 0);
            assert!(!fixed.writes_truncated() && !fixed.body_omitted());
            let post_payer = bank.get_balance(&payers[2].pubkey());
            assert_eq!(pre_ok - post_payer, LAMPORTS_PER_SOL + fixed.fee);
            assert_body(ok_record.body().unwrap(), &sanitized[2], TxVersion::Legacy);
            let writes = ok_record.writes().collect::<Vec<_>>();
            assert_eq!(writes.len(), 2, "payer and recipient; not the program");
            assert_write(
                &writes[0],
                &payers[2].pubkey(),
                &bank.get_account(&payers[2].pubkey()).unwrap(),
            );
            assert_write(&writes[1], &to_ok, &bank.get_account(&to_ok).unwrap());

            // The failure: the fee payer's rollback is all that was stored.
            let fixed = &fail_record.fixed;
            assert_eq!(&fixed.signature[..], failing.signatures[0].as_ref());
            assert_eq!(fixed.tx_index, 12);
            assert_eq!((fixed.err_code, fixed.err_ix, fixed.err_custom), (9, 0, 1));
            assert_eq!(
                fail_record.fixed.prefix.commit_seq,
                ok_record.fixed.prefix.commit_seq + 1
            );
            assert_body(
                fail_record.body().unwrap(),
                &sanitized[3],
                TxVersion::Legacy,
            );
            let writes = fail_record.writes().collect::<Vec<_>>();
            assert_eq!(writes.len(), 1);
            let payer_post = bank.get_account(&payers[3].pubkey()).unwrap();
            assert_eq!(pre_fail - payer_post.lamports(), fixed.fee);
            assert_write(&writes[0], &payers[3].pubkey(), &payer_post);
            assert!(bank.get_account(&to_fail).is_none());
            drop(batch);

            // Replay numbering: positions as given, whatever is filtered.
            // (Distinct amounts: a repeated signature is `AlreadyProcessed`.)
            let filtered = system_transaction::transfer(
                &payers[1],
                &Pubkey::new_unique(),
                LAMPORTS_PER_SOL + 1,
                blockhash,
            );
            let ok =
                system_transaction::transfer(&payers[2], &to_ok, LAMPORTS_PER_SOL + 2, blockhash);
            let batch = bank.prepare_batch_for_tests(vec![filtered, ok.clone()]);
            let mut committed = None;
            around(&feed, &mut || {
                committed = Some(
                    bank.load_execute_and_commit_transactions_with_pre_commit_callback_and_indexes(
                        &batch,
                        ExecutionRecordingConfig::new_single_setting(false),
                        &mut ExecuteTimings::default(),
                        None,
                        |_| Ok(()),
                        TransactionIndexes::PerTransaction(&[40, 41]),
                    ),
                );
            });
            let (results, _) = committed.expect("the commit call was made").unwrap();
            assert!(results.iter().all(|result| result.is_ok()), "{results:?}");
            let payloads = feed.commits(1);
            let record = tx_commit(&payloads[0]);
            assert_eq!(&record.fixed.signature[..], ok.signatures[0].as_ref());
            assert_eq!(record.fixed.tx_index, 41);
            let writes = record.writes().collect::<Vec<_>>();
            assert_write(&writes[1], &to_ok, &bank.get_account(&to_ok).unwrap());
            drop(batch);

            // The legacy entry point knows no index.
            let ok =
                system_transaction::transfer(&payers[2], &to_ok, LAMPORTS_PER_SOL + 3, blockhash);
            let mut processed = None;
            around(&feed, &mut || {
                processed = Some(bank.process_transaction(&ok))
            });
            processed.expect("the commit call was made").unwrap();
            let payloads = feed.commits(1);
            assert_eq!(tx_commit(&payloads[0]).fixed.tx_index, TX_INDEX_UNKNOWN);
            at_end(&feed);
            feed.finish();
            true
        }
    }
}

/// Records every account update the bank reports with a transaction, as
/// the Geyser interface receives it.
#[derive(Debug, Default)]
struct Notified(std::sync::Mutex<Vec<(solana_signature::Signature, Pubkey, AccountSharedData)>>);

impl solana_accounts_db::accounts_update_notifier_interface::AccountsUpdateNotifierInterface
    for Notified
{
    fn snapshot_notifications_enabled(&self) -> bool {
        false
    }

    fn notify_account_update(
        &self,
        _slot: solana_clock::Slot,
        _bank_id: crate::bank::BankId,
        account: &AccountSharedData,
        txn: &Option<&solana_transaction::sanitized::SanitizedTransaction>,
        pubkey: &Pubkey,
        _write_version: u64,
    ) {
        if let Some(tx) = txn {
            self.0
                .lock()
                .unwrap()
                .push((*tx.signature(), *pubkey, account.clone()));
        }
    }

    fn notify_account_restore_from_snapshot(
        &self,
        _slot: solana_clock::Slot,
        _write_version: u64,
        _account: &solana_accounts_db::accounts_update_notifier_interface::AccountForGeyser<'_>,
    ) {
    }

    fn notify_end_of_restore_from_snapshot(&self) {}
}

/// Every write of `record` is what the stock store left in `bank` (no
/// later store touches these keys in the tests that use it).
fn assert_stored(record: &TxCommitView<'_>, bank: &Bank) {
    for write in record.writes() {
        let pubkey = Pubkey::new_from_array(write.fixed.pubkey);
        assert_write(&write, &pubkey, &bank.get_account(&pubkey).unwrap());
    }
}

/// Commits `txs` in one real call and returns the commit results.
fn commit(bank: &Bank, txs: Vec<Transaction>) -> Vec<bool> {
    let batch = bank.prepare_batch_for_tests(txs);
    let (results, _) = bank
        .load_execute_and_commit_transactions_with_pre_commit_callback_and_indexes(
            &batch,
            ExecutionRecordingConfig::new_single_setting(false),
            &mut ExecuteTimings::default(),
            None,
            |_| Ok(()),
            TransactionIndexes::CommittedFrom(0),
        )
        .unwrap();
    results.iter().map(|result| result.is_ok()).collect()
}

/// Real commits, with and without a Geyser notifier: a key written by two
/// successive commit calls (intermediate then final state), an instruction
/// failure (fee-payer rollback), a durable-nonce failure (nonce and fee
/// payer rollback), a fees-only load failure and, where the bank commits
/// it, a no-op. Each record's writes are the stock store's results, and with
/// Geyser on, exactly the updates the notifier received for that
/// transaction, in order.
#[test]
fn commit_records_match_the_stock_store_with_and_without_geyser() {
    isolated(
        "commit_records_match_the_stock_store_with_and_without_geyser",
        || {
            use {
                solana_instruction::{AccountMeta, Instruction},
                solana_nonce::{
                    state::{Data as NonceData, DurableNonce, State as NonceState},
                    versions::Versions as NonceVersions,
                },
                solana_system_interface::instruction as system_instruction,
            };
            let (to, to_fail, to_nonce, to_fees, to_noop) = (
                Pubkey::new_unique(),
                Pubkey::new_unique(),
                Pubkey::new_unique(),
                Pubkey::new_unique(),
                Pubkey::new_unique(),
            );
            let mut feed = Feed::start(
                SUB_FULL_WRITE_SET,
                &[],
                &[to, to_fail, to_nonce, to_fees, to_noop],
            );
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            for geyser in [false, true] {
                let notified = Arc::new(Notified::default());
                let (bank, _forks) = if geyser {
                    let bank = Bank::new_from_genesis(
                        &genesis.genesis_config,
                        Arc::default(),
                        vec![],
                        None,
                        solana_accounts_db::accounts_db::ACCOUNTS_DB_CONFIG_FOR_TESTING,
                        Some(notified.clone()),
                        None,
                        Arc::default(),
                        None,
                        None,
                    );
                    bank.wrap_with_bank_forks_for_tests()
                } else {
                    Bank::new_with_bank_forks_for_tests(&genesis.genesis_config)
                };
                let blockhash = bank.last_blockhash();
                let check = |record: &TxCommitView<'_>| {
                    assert_stored(record, &bank);
                    if geyser {
                        let signature = solana_signature::Signature::from(record.fixed.signature);
                        let updates = notified
                            .0
                            .lock()
                            .unwrap()
                            .iter()
                            .filter(|(notified, ..)| *notified == signature)
                            .map(|(_, pubkey, account)| (*pubkey, account.clone()))
                            .collect::<Vec<_>>();
                        let writes = record.writes().collect::<Vec<_>>();
                        assert_eq!(writes.len(), updates.len());
                        for (write, (pubkey, account)) in writes.iter().zip(&updates) {
                            assert_write(write, pubkey, account);
                        }
                    }
                };

                // The same key by two commit calls: each record has the state
                // its own call stored.
                let (payer_a, payer_b) = (
                    funded(&bank, 10 * LAMPORTS_PER_SOL),
                    funded(&bank, 10 * LAMPORTS_PER_SOL),
                );
                for (payer, amount) in [
                    (&payer_a, LAMPORTS_PER_SOL),
                    (&payer_b, 2 * LAMPORTS_PER_SOL),
                ] {
                    let tx = system_transaction::transfer(payer, &to, amount, blockhash);
                    assert_eq!(commit(&bank, vec![tx]), [true]);
                    let payloads = feed.commits(1);
                    let record = tx_commit(&payloads[0]);
                    assert_eq!(record.fixed.err_code, 0);
                    check(&record);
                }
                assert_eq!(
                    bank.get_balance(&to),
                    3 * LAMPORTS_PER_SOL,
                    "intermediate then final"
                );

                // Failures in one call.
                let fail_payer = funded(&bank, LAMPORTS_PER_SOL);
                let failing = system_transaction::transfer(
                    &fail_payer,
                    &to_fail,
                    5 * LAMPORTS_PER_SOL,
                    blockhash,
                );
                let nonce_payer = funded(&bank, LAMPORTS_PER_SOL);
                let nonce = Pubkey::new_unique();
                let durable = DurableNonce::from_blockhash(&Hash::new_unique());
                let versions = NonceVersions::new(NonceState::Initialized(NonceData::new(
                    nonce_payer.pubkey(),
                    durable,
                    5_000,
                )));
                let data = wincode::serialize(&versions).unwrap();
                assert_eq!(data.len(), NonceState::size());
                let nonce_account = AccountSharedData::new_with_data(
                    bank.get_minimum_balance_for_rent_exemption(NonceState::size()),
                    data,
                    &solana_system_interface::program::id(),
                );
                bank.store_account(&nonce, &nonce_account);
                let nonced = Transaction::new_signed_with_payer(
                    &[
                        system_instruction::advance_nonce_account(&nonce, &nonce_payer.pubkey()),
                        system_instruction::transfer(
                            &nonce_payer.pubkey(),
                            &to_nonce,
                            5 * LAMPORTS_PER_SOL,
                        ),
                    ],
                    Some(&nonce_payer.pubkey()),
                    &[&nonce_payer],
                    *durable.as_hash(),
                );
                let fees_payer = funded(&bank, LAMPORTS_PER_SOL);
                let fees_only = Transaction::new_signed_with_payer(
                    &[Instruction::new_with_bytes(
                        Pubkey::new_unique(),
                        &[],
                        vec![AccountMeta::new(to_fees, false)],
                    )],
                    Some(&fees_payer.pubkey()),
                    &[&fees_payer],
                    blockhash,
                );
                let no_op = system_transaction::transfer(
                    &Keypair::new(),
                    &to_noop,
                    LAMPORTS_PER_SOL,
                    blockhash,
                );
                let signatures = [
                    failing.signatures[0],
                    nonced.signatures[0],
                    fees_only.signatures[0],
                    no_op.signatures[0],
                ];
                let committed = commit(&bank, vec![failing, nonced, fees_only, no_op]);
                assert_eq!(committed[..3], [true, true, true]);
                let payloads = feed.commits(3 + usize::from(committed[3]));
                let records = payloads
                    .iter()
                    .map(|payload| tx_commit(payload))
                    .collect::<Vec<_>>();
                // Every one is committed, so each is numbered by position.
                for (position, (record, signature)) in records.iter().zip(&signatures).enumerate() {
                    assert_eq!(&record.fixed.signature[..], signature.as_ref());
                    assert_eq!(record.fixed.tx_index as usize, position);
                }
                // Instruction failure: the fee payer only.
                assert_eq!(
                    (
                        records[0].fixed.err_code,
                        records[0].fixed.err_ix,
                        records[0].fixed.err_custom
                    ),
                    (9, 0, 1)
                );
                assert_eq!(records[0].writes().count(), 1);
                check(&records[0]);
                // Durable nonce: the advanced nonce and the fee payer.
                assert_eq!(
                    (
                        records[1].fixed.err_code,
                        records[1].fixed.err_ix,
                        records[1].fixed.err_custom
                    ),
                    (9, 1, 1)
                );
                let keys = records[1]
                    .writes()
                    .map(|write| Pubkey::new_from_array(write.fixed.pubkey))
                    .collect::<Vec<_>>();
                assert_eq!(keys.len(), 2);
                assert!(keys.contains(&nonce) && keys.contains(&nonce_payer.pubkey()));
                assert_ne!(bank.get_account(&nonce).unwrap(), nonce_account, "advanced");
                check(&records[1]);
                // Fees-only: the fee payer only, with the load error.
                assert_ne!(records[2].fixed.err_code, 0);
                assert_eq!(records[2].fixed.err_ix, ERR_IX_NONE);
                assert_eq!(records[2].writes().count(), 1);
                check(&records[2]);
                // No-op, when committed: the status and nothing stored.
                if committed[3] {
                    assert_ne!(records[3].fixed.err_code, 0);
                    assert_eq!(records[3].writes().count(), 0);
                }
                assert_eq!(bank.get_account(&to_noop), None);
            }
            feed.finish();
        },
    );
}

/// The updates `notified` received for the transaction `signature`, in
/// store order.
fn notified_for(
    notified: &Notified,
    signature: &solana_signature::Signature,
) -> Vec<(Pubkey, AccountSharedData)> {
    notified
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|(notified, ..)| notified == signature)
        .map(|(_, pubkey, account)| (*pubkey, account.clone()))
        .collect()
}

/// The encoded length of the resolved projection of a V1 message, computed
/// from the SDK message alone: the 48-byte fixed part, the keys, the
/// writable bitmap padded to 8, then each instruction (8-byte header, `u16`
/// indexes, data) padded to 8. No lookup tables; nothing for the V1 header's
/// read-only counts or its configuration.
fn projection_len(message: &solana_message::v1::Message) -> usize {
    let keys = message.account_keys.len();
    let mut len = (48 + keys * 32 + keys.div_ceil(8)).next_multiple_of(8);
    for instruction in &message.instructions {
        len += (8 + 2 * instruction.accounts.len() + instruction.data.len()).next_multiple_of(8);
    }
    len
}

/// Real V1 transactions (inline configuration: priority fee, compute-unit,
/// loaded-data and heap limits) committed by the bank in one call: a success
/// and an instruction failure. Each record's body is the resolved
/// projection only, checked against the SDK message (keys, effective
/// writable bitmap, instructions) and the executed sanitized message; its
/// length leaves no room for the V1 header's read-only counts or the
/// configuration, and no extension section is written. Fee, executed units,
/// effective price, error and index fields match the bank's own commit
/// results and balances.
#[test]
fn v1_commits_carry_the_resolved_projection_and_effective_fields() {
    isolated(
        "v1_commits_carry_the_resolved_projection_and_effective_fields",
        || {
            use {
                solana_instruction::{AccountMeta, Instruction},
                solana_instruction_error::InstructionError,
                solana_message::{VersionedMessage, v1},
                solana_system_interface::instruction as system_instruction,
                solana_transaction::versioned::VersionedTransaction,
                solana_transaction_error::TransactionError,
            };
            const PRIORITY_FEE: u64 = 3_000;
            const CU_LIMIT: u32 = 200_000;
            let (to, to_fail, extra) = (
                Pubkey::new_unique(),
                Pubkey::new_unique(),
                Pubkey::new_unique(),
            );
            let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[], &[to, to_fail]);
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let mut bank = Bank::new_for_tests(&genesis.genesis_config);
            bank.activate_feature(&agave_feature_set::enable_tx_v1::id());
            let (bank, _forks) = bank.wrap_with_bank_forks_for_tests();
            let blockhash = bank.last_blockhash();
            bank.store_account(&extra, &account(1, &[5; 3], &Pubkey::new_unique()));
            let payer = funded(&bank, 10 * LAMPORTS_PER_SOL);
            let fail_payer = funded(&bank, LAMPORTS_PER_SOL);
            feed.standalone(0);

            let config = || v1::TransactionConfig {
                priority_fee: Some(PRIORITY_FEE),
                compute_unit_limit: Some(CU_LIMIT),
                loaded_accounts_data_size_limit: Some(64 * 1024 * 1024),
                heap_size: Some(64 * 1024),
            };
            let v1_tx = |payer: &Keypair, instructions: &[Instruction]| {
                let message = v1::Message::try_compile_with_config(
                    &payer.pubkey(),
                    instructions,
                    blockhash,
                    config(),
                )
                .unwrap();
                let tx =
                    VersionedTransaction::try_new(VersionedMessage::V1(message.clone()), &[payer])
                        .unwrap();
                (message, tx)
            };
            // Two instructions, one with an extra read-only account.
            let mut first = system_instruction::transfer(&payer.pubkey(), &to, LAMPORTS_PER_SOL);
            first.accounts.push(AccountMeta::new_readonly(extra, false));
            let second = system_instruction::transfer(&payer.pubkey(), &to, 2 * LAMPORTS_PER_SOL);
            let (ok_message, ok_tx) = v1_tx(&payer, &[first, second]);
            // The second instruction asks for more than the payer has.
            let (fail_message, fail_tx) = v1_tx(
                &fail_payer,
                &[
                    system_instruction::transfer(
                        &fail_payer.pubkey(),
                        &to_fail,
                        LAMPORTS_PER_SOL / 10,
                    ),
                    system_instruction::transfer(
                        &fail_payer.pubkey(),
                        &to_fail,
                        5 * LAMPORTS_PER_SOL,
                    ),
                ],
            );
            assert_eq!(ok_message.account_keys.len(), 4);

            let pre_ok = bank.get_balance(&payer.pubkey());
            let pre_fail = bank.get_balance(&fail_payer.pubkey());
            let batch = bank
                .prepare_entry_batch(vec![ok_tx.clone(), fail_tx.clone()])
                .unwrap();
            let (results, _) = bank
                .load_execute_and_commit_transactions_with_pre_commit_callback_and_indexes(
                    &batch,
                    ExecutionRecordingConfig::new_single_setting(false),
                    &mut ExecuteTimings::default(),
                    None,
                    |_| Ok(()),
                    TransactionIndexes::CommittedFrom(7),
                )
                .unwrap();
            let committed = results
                .iter()
                .map(|result| result.as_ref().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(committed[0].status, Ok(()));
            assert_eq!(
                committed[1].status,
                Err(TransactionError::InstructionError(
                    1,
                    InstructionError::Custom(1)
                ))
            );

            let payloads = feed.commits(2);
            let records = payloads
                .iter()
                .map(|payload| tx_commit(payload))
                .collect::<Vec<_>>();
            let sanitized = batch.sanitized_transactions();
            let effective_price = PRIORITY_FEE * 1_000_000 / u64::from(CU_LIMIT);
            assert_eq!(effective_price, 15_000);
            let cases = [
                (&ok_message, &ok_tx, &payer, [payer.pubkey(), to]),
                (
                    &fail_message,
                    &fail_tx,
                    &fail_payer,
                    [fail_payer.pubkey(), to_fail],
                ),
            ];
            for (position, (record, (message, tx, _, writable))) in
                records.iter().zip(&cases).enumerate()
            {
                let fixed = &record.fixed;
                assert_eq!(&fixed.signature[..], tx.signatures[0].as_ref());
                assert_eq!(fixed.prefix.slot, bank.slot());
                assert_eq!(fixed.prefix.bank_id, u64::from(bank.bank_id()));
                assert_eq!(fixed.tx_index as usize, 7 + position);
                assert_eq!(fixed.fee, committed[position].fee_details.total_fee());
                assert_eq!(fixed.compute_units, committed[position].executed_units);
                assert_eq!(fixed.compute_unit_price, effective_price);
                assert_eq!(fixed.tx_flags & TX_ORIGIN_MASK, 0);
                // Nothing beyond the projection: no extension, no omission.
                assert!(!fixed.writes_truncated() && !fixed.body_omitted());
                assert!(!fixed.has_ext());
                assert_eq!(fixed.ext_len, 0);
                assert_eq!(record.ext_sections().count(), 0);
                assert_eq!(fixed.body_len as usize, projection_len(message));

                let body = record.body().unwrap();
                assert_body(body, &sanitized[position], TxVersion::V1);
                assert_eq!(body.fixed.recent_blockhash, blockhash.to_bytes());
                assert_eq!(
                    body.fixed.num_signers,
                    message.header.num_required_signatures
                );
                assert_eq!(
                    usize::from(body.fixed.num_static_keys),
                    message.account_keys.len()
                );
                assert_eq!(
                    (
                        body.fixed.num_lookup_tables,
                        body.fixed.num_loaded_writable,
                        body.fixed.num_loaded_readonly
                    ),
                    (0, 0, 0)
                );
                assert_eq!(body.lookup_table_keys().len(), 0);
                // The keys are the SDK message's; the bitmap is the effective
                // writability: the payer and the recipient only.
                let keys = body
                    .keys()
                    .iter()
                    .map(|key| Pubkey::new_from_array(*key))
                    .collect::<Vec<_>>();
                assert_eq!(keys, message.account_keys);
                for (index, key) in keys.iter().enumerate() {
                    assert_eq!(
                        body.is_writable(index),
                        Some(writable.contains(key)),
                        "{key}"
                    );
                }
                assert_eq!(body.is_writable(keys.len()), None);
                let instructions = body.instructions().collect::<Vec<_>>();
                assert_eq!(instructions.len(), message.instructions.len());
                for (got, want) in instructions.iter().zip(&message.instructions) {
                    assert_eq!(got.program_index, u16::from(want.program_id_index));
                    assert_eq!(
                        got.accounts.iter().collect::<Vec<_>>(),
                        want.accounts
                            .iter()
                            .map(|index| u16::from(*index))
                            .collect::<Vec<_>>()
                    );
                    assert_eq!(got.data, &want.data[..]);
                }
                assert_stored(record, &bank);
            }

            // The success: fee, both transfers and two stored accounts.
            let ok = &records[0].fixed;
            assert_eq!((ok.err_code, ok.err_ix, ok.err_custom), (0, ERR_IX_NONE, 0));
            assert_eq!(
                pre_ok - bank.get_balance(&payer.pubkey()),
                3 * LAMPORTS_PER_SOL + ok.fee
            );
            assert!(ok.fee >= PRIORITY_FEE, "the priority fee is charged");
            let written = records[0]
                .writes()
                .map(|write| Pubkey::new_from_array(write.fixed.pubkey))
                .collect::<Vec<_>>();
            assert_eq!(written, [payer.pubkey(), to]);
            assert_eq!(bank.get_balance(&to), 3 * LAMPORTS_PER_SOL);

            // The failure at instruction 1: the fee payer's rollback only.
            let fail = &records[1].fixed;
            assert_eq!((fail.err_code, fail.err_ix, fail.err_custom), (9, 1, 1));
            assert_eq!(pre_fail - bank.get_balance(&fail_payer.pubkey()), fail.fee);
            assert!(fail.fee >= PRIORITY_FEE);
            assert_eq!(records[1].writes().count(), 1);
            assert_eq!(
                records[1].writes().next().unwrap().fixed.pubkey,
                fail_payer.pubkey().to_bytes()
            );
            assert_eq!(bank.get_account(&to_fail), None);
            assert_eq!(
                records[1].fixed.prefix.commit_seq,
                records[0].fixed.prefix.commit_seq + 1
            );
            drop(batch);
            feed.finish();
        },
    );
}

/// With `relax_fee_payer_constraint` explicitly active, one real commit
/// call: a transaction the bank does not commit (unknown blockhash), a
/// fees-only load failure and a no-op (nonexistent fee payer). The no-op is
/// committed: the bank returns it with `InvalidAccountForFee`, no fee and
/// its reported units, puts it in the status cache and stores nothing for
/// it (the Geyser notifier, fed by the stock store collector, gets no
/// update for it). Its record has that status, those fields and no writes.
/// The noncommitted transaction has no status, no record, no store and no
/// index; the fees-only one keeps its fee payer write.
#[test]
fn feature_on_no_op_is_committed_with_its_status_and_no_writes() {
    isolated(
        "feature_on_no_op_is_committed_with_its_status_and_no_writes",
        || {
            use {
                solana_instruction::{AccountMeta, Instruction},
                solana_transaction_error::TransactionError,
            };
            let (to_noop, to_fees, to_dropped) = (
                Pubkey::new_unique(),
                Pubkey::new_unique(),
                Pubkey::new_unique(),
            );
            let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[], &[to_noop, to_fees, to_dropped]);
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let notified = Arc::new(Notified::default());
            let mut bank = Bank::new_from_genesis(
                &genesis.genesis_config,
                Arc::default(),
                vec![],
                None,
                solana_accounts_db::accounts_db::ACCOUNTS_DB_CONFIG_FOR_TESTING,
                Some(notified.clone()),
                None,
                Arc::default(),
                None,
                None,
            );
            let relax = agave_feature_set::relax_fee_payer_constraint::id();
            bank.activate_feature(&relax);
            assert!(bank.feature_set.is_active(&relax));
            let (bank, _forks) = bank.wrap_with_bank_forks_for_tests();
            let blockhash = bank.last_blockhash();
            let fees_payer = funded(&bank, LAMPORTS_PER_SOL);
            let dropped_payer = funded(&bank, LAMPORTS_PER_SOL);
            let unfunded = Keypair::new();
            let not_committed = system_transaction::transfer(
                &dropped_payer,
                &to_dropped,
                LAMPORTS_PER_SOL,
                Hash::new_unique(),
            );
            let fees_only = Transaction::new_signed_with_payer(
                &[Instruction::new_with_bytes(
                    Pubkey::new_unique(),
                    &[],
                    vec![AccountMeta::new(to_fees, false)],
                )],
                Some(&fees_payer.pubkey()),
                &[&fees_payer],
                blockhash,
            );
            let no_op =
                system_transaction::transfer(&unfunded, &to_noop, LAMPORTS_PER_SOL, blockhash);
            let pre_fees = bank.get_balance(&fees_payer.pubkey());
            let pre_dropped = bank.get_balance(&dropped_payer.pubkey());
            feed.standalone(0);

            let batch = bank.prepare_batch_for_tests(vec![
                not_committed.clone(),
                fees_only.clone(),
                no_op.clone(),
            ]);
            let (results, _) = bank
                .load_execute_and_commit_transactions_with_pre_commit_callback_and_indexes(
                    &batch,
                    ExecutionRecordingConfig::new_single_setting(false),
                    &mut ExecuteTimings::default(),
                    None,
                    |_| Ok(()),
                    TransactionIndexes::CommittedFrom(0),
                )
                .unwrap();

            // The bank's own verdicts.
            assert!(matches!(
                &results[0],
                Err(TransactionError::BlockhashNotFound)
            ));
            let fees = results[1].as_ref().unwrap();
            assert!(fees.status.is_err());
            assert!(fees.fee_details.total_fee() > 0);
            let noop = results[2].as_ref().unwrap();
            assert_eq!(noop.status, Err(TransactionError::InvalidAccountForFee));
            assert_eq!(noop.fee_details.total_fee(), 0);
            assert_eq!(
                bank.get_signature_status(&no_op.signatures[0]),
                Some(Err(TransactionError::InvalidAccountForFee)),
                "the no-op is committed"
            );
            assert_eq!(
                bank.get_signature_status(&not_committed.signatures[0]),
                None
            );
            assert!(
                bank.get_signature_status(&fees_only.signatures[0])
                    .is_some()
            );

            // Exactly two records: the noncommitted transaction has none
            // and takes no index.
            let payloads = feed.commits(2);
            let records = payloads
                .iter()
                .map(|payload| tx_commit(payload))
                .collect::<Vec<_>>();
            let sanitized = batch.sanitized_transactions();

            // Fees-only: the load error, the fee and the fee payer.
            let fixed = &records[0].fixed;
            assert_eq!(&fixed.signature[..], fees_only.signatures[0].as_ref());
            assert_eq!(fixed.tx_index, 0);
            assert_eq!(
                (fixed.err_code, fixed.err_ix, fixed.err_custom),
                crate::mev::error_fields(fees.status.as_ref().err())
            );
            assert_ne!(fixed.err_code, 0);
            assert_eq!(fixed.err_ix, ERR_IX_NONE);
            assert_eq!(fixed.fee, fees.fee_details.total_fee());
            assert_eq!(pre_fees - bank.get_balance(&fees_payer.pubkey()), fixed.fee);
            assert_eq!(fixed.compute_units, fees.executed_units);
            let writes = records[0].writes().collect::<Vec<_>>();
            assert_eq!(writes.len(), 1);
            let stock = notified_for(&notified, &fees_only.signatures[0]);
            assert_eq!(stock.len(), 1);
            assert_eq!(stock[0].0, fees_payer.pubkey());
            assert_write(&writes[0], &stock[0].0, &stock[0].1);
            assert_stored(&records[0], &bank);
            assert_eq!(bank.get_account(&to_fees), None);

            // The no-op: committed, with its status and units, no fee, no
            // writes; the stock store stored nothing for it.
            let fixed = &records[1].fixed;
            assert_eq!(&fixed.signature[..], no_op.signatures[0].as_ref());
            assert_eq!(fixed.tx_index, 1);
            assert_eq!(
                (fixed.err_code, fixed.err_ix, fixed.err_custom),
                (6, ERR_IX_NONE, 0),
                "InvalidAccountForFee"
            );
            assert_eq!(fixed.fee, 0);
            assert_eq!(fixed.compute_units, noop.executed_units);
            assert!(noop.executed_units > 0, "a no-op reports its limit");
            assert_eq!(fixed.compute_unit_price, 0);
            assert_eq!(fixed.tx_flags & TX_ORIGIN_MASK, 0);
            assert_eq!(fixed.num_writes, 0);
            assert_eq!(records[1].writes().count(), 0);
            assert!(!fixed.writes_truncated() && !fixed.body_omitted() && !fixed.has_ext());
            assert_eq!(fixed.ext_len, 0);
            assert_body(records[1].body().unwrap(), &sanitized[2], TxVersion::Legacy);
            assert_eq!(
                records[1].fixed.prefix.commit_seq,
                records[0].fixed.prefix.commit_seq + 1
            );
            assert!(notified_for(&notified, &no_op.signatures[0]).is_empty());
            assert_eq!(bank.get_account(&unfunded.pubkey()), None);
            assert_eq!(bank.get_account(&to_noop), None);

            // Not committed: nothing stored or notified.
            assert!(notified_for(&notified, &not_committed.signatures[0]).is_empty());
            assert_eq!(bank.get_balance(&dropped_payer.pubkey()), pre_dropped);
            assert_eq!(bank.get_account(&to_dropped), None);
            drop(batch);
            feed.finish();
        },
    );
}

/// `(kind, slot, bank_id, parent_slot, parent_bank_id)` of an event.
fn event_ids(event: &mev_api::wire::BankEvent) -> (u8, u64, u64, u64, u64) {
    (
        event.event,
        event.prefix.slot,
        event.prefix.bank_id,
        event.parent_slot,
        event.parent_bank_id,
    )
}

/// The event `kind` for `bank` with its real parent `parent`.
fn ids(kind: mev_api::wire::BankEventKind, bank: &Bank, parent: &Bank) -> (u8, u64, u64, u64, u64) {
    (
        kind.to_wire(),
        bank.slot(),
        u64::from(bank.bank_id()),
        parent.slot(),
        u64::from(parent.bank_id()),
    )
}

/// The rooted-bank classification reads only the two roots' immutable
/// ancestors: it holds after the old root was removed from bank forks
/// first and after squashes, and a different bank at a formerly rooted
/// slot is not taken for the rooted one. Process-local: nothing installed.
#[test]
fn rooted_classification_is_independent_of_removal_order() {
    use crate::{bank_forks::BankForks, mev::lifecycle::on_chain_of};
    let genesis = create_genesis_config(LAMPORTS_PER_SOL);
    let forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis.genesis_config));
    let bank0 = forks.read().unwrap().root_bank();
    let child = |parent: &Arc<Bank>, slot| {
        let bank = Bank::new_from_parent(Arc::clone(parent), SlotLeader::default(), slot);
        forks
            .write()
            .unwrap()
            .insert(bank)
            .clone_without_scheduler()
    };
    // 0 - 1 - 2 (old root, keeping 0 and 1) - 4 (new root), fork 3 off 2.
    let bank1 = child(&bank0, 1);
    let bank2 = child(&bank1, 2);
    bank2.freeze();
    let _removed = forks.write().unwrap().set_root(2, None, Some(0));
    let fork3 = child(&bank2, 3);
    let bank4 = child(&bank2, 4);
    // The old root leaves bank forks before the older retained banks.
    let old_root = forks
        .write()
        .unwrap()
        .remove(2)
        .unwrap()
        .clone_without_scheduler();
    let rooted = |bank: &Bank| {
        [&old_root, &bank4]
            .iter()
            .any(|chain| on_chain_of(chain, bank.slot(), bank.bank_id()))
    };
    assert!(rooted(&bank0) && rooted(&bank1) && rooted(&bank2));
    assert!(!rooted(&fork3));
    // After the squash, 4's own ancestors stop at 2; the old root keeps 0, 1.
    assert!(!bank4.ancestors.contains_key(&0));
    // Another bank at the formerly rooted slot 1.
    let other1 = Bank::new_from_parent(Arc::clone(&bank0), SlotLeader::default(), 1);
    assert_ne!(other1.bank_id(), bank1.bank_id());
    assert!(!rooted(&other1));
}

/// Real banks in real bank forks: CREATED before the child's first
/// preparation store, FROZEN once (none for the parentless startup root),
/// ROOTED once per newly rooted bank, DISCARDED for never-rooted pruned
/// banks and a same-slot replacement, and never for a rooted ancestor
/// retained over two advances and pruned after a squash cut its
/// descendants' parent chain. A contended ring 3 loses exactly the one
/// event and counts it once.
///
/// Cross-ring caveat: CREATED is published before the child's preparation,
/// but its timestamp can equal that of a preparation write, and delivery on
/// the two rings (3 and 2) can be in the reverse order.
#[test]
fn lifecycle_events_follow_real_bank_forks() {
    isolated("lifecycle_events_follow_real_bank_forks", || {
        use {
            crate::bank_forks::BankForks,
            mev_api::wire::BankEventKind::{Created, Discarded, Frozen, Rooted},
        };
        let clock = solana_sdk_ids::sysvar::clock::id();
        let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[], &[clock]);
        let genesis = create_genesis_config(LAMPORTS_PER_SOL);
        let forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis.genesis_config));
        let bank0 = forks.read().unwrap().root_bank();
        let child = |parent: &Arc<Bank>, slot| {
            let bank = Bank::new_from_parent(Arc::clone(parent), SlotLeader::default(), slot);
            forks
                .write()
                .unwrap()
                .insert(bank)
                .clone_without_scheduler()
        };
        let of_kind = |events: &[mev_api::wire::BankEvent], kind: mev_api::wire::BankEventKind| {
            let mut found = events
                .iter()
                .filter(|event| event.event == kind.to_wire())
                .map(event_ids)
                .collect::<Vec<_>>();
            found.sort_unstable();
            found
        };

        // Bank 1: created with its real parent before its own clock store;
        // freezing the parentless startup root publishes nothing.
        let mut events = feed.bank_events();
        let bank1 = child(&bank0, 1);
        events.extend(feed.bank_events());
        assert!(of_kind(&events, Frozen).is_empty());
        assert_eq!(events.len(), 1);
        let created = events.last().unwrap();
        assert_eq!(event_ids(created), ids(Created, &bank1, &bank0));
        let created_ns = created.prefix.publish_ns;
        let mut stores = Vec::new();
        wait_until("bank 1's clock", || {
            records(
                std::slice::from_mut(&mut feed.ring2),
                KIND_ACCOUNT_WRITE,
                &mut stores,
            );
            stores
                .iter()
                .any(|payload| account_write(payload).prefix.bank_id == u64::from(bank1.bank_id()))
        });
        let first_store = stores
            .iter()
            .map(|payload| account_write(payload))
            .find(|record| record.prefix.bank_id == u64::from(bank1.bank_id()))
            .unwrap();
        assert!(created_ns <= first_store.prefix.publish_ns);
        bank0.freeze();
        assert!(feed.bank_events().is_empty(), "frozen twice");

        // 0 - 1 - 2 - 4 - 5, and a sibling 3 off 1.
        let bank2 = child(&bank1, 2);
        let sibling3 = child(&bank1, 3);
        let bank4 = child(&bank2, 4);
        let bank5 = child(&bank4, 5);
        bank2.freeze();
        feed.bank_events();
        // Root 2, keeping 0 and 1 for RPC.
        let _removed = forks.write().unwrap().set_root(2, None, Some(0));
        let events = feed.bank_events();
        assert_eq!(
            of_kind(&events, Rooted),
            [ids(Rooted, &bank1, &bank0), ids(Rooted, &bank2, &bank1)]
        );
        assert_eq!(
            of_kind(&events, Discarded),
            [ids(Discarded, &sibling3, &bank1)]
        );
        assert!(forks.read().unwrap().get(0).is_some(), "0 retained");

        // After the squash: 6 off root 2 (its ancestors stop at 2) and an
        // unrelated 3 off 2, between the old and the new root.
        let bank6 = child(&bank2, 6);
        let unrelated3 = child(&bank2, 3);
        bank6.freeze();
        feed.bank_events();
        let _removed = forks.write().unwrap().set_root(6, None, Some(0));
        let events = feed.bank_events();
        assert!(forks.read().unwrap().get(0).is_none(), "0 pruned");
        assert!(forks.read().unwrap().get(1).is_none(), "1 pruned");
        assert_eq!(of_kind(&events, Rooted), [ids(Rooted, &bank6, &bank2)]);
        let mut expected = vec![
            ids(Discarded, &unrelated3, &bank2),
            ids(Discarded, &bank4, &bank2),
            ids(Discarded, &bank5, &bank4),
        ];
        expected.sort_unstable();
        assert_eq!(of_kind(&events, Discarded), expected, "never 0 or 1");

        // A repeated root assignment is silent.
        let _removed = forks.write().unwrap().set_root(6, None, Some(0));
        assert!(feed.bank_events().is_empty());

        // Same-slot replacement: the cleared bank by its own id, then the
        // replacement's creation by its new id.
        let first7 = child(&bank6, 7);
        feed.bank_events();
        forks.write().unwrap().clear_bank(7, false);
        assert_eq!(
            feed.bank_events().iter().map(event_ids).collect::<Vec<_>>(),
            [ids(Discarded, &first7, &bank6)]
        );
        drop(first7);
        let second7 = child(&bank6, 7);
        assert_eq!(
            feed.bank_events().iter().map(event_ids).collect::<Vec<_>>(),
            [ids(Created, &second7, &bank6)]
        );

        // Ring 3 held: the creation of 8 is lost and counted once; nothing
        // else is affected.
        second7.freeze();
        feed.bank_events();
        let before = feed.host.status().totals.events_contention;
        let hold = feed.host.hold_events_ring();
        let bank8 = child(&second7, 8);
        drop(hold);
        assert_eq!(feed.host.status().totals.events_contention, before + 1);
        assert!(feed.bank_events().is_empty());
        assert_eq!(
            forks.read().unwrap().get(8).map(|bank| bank.bank_id()),
            Some(bank8.bank_id())
        );
        feed.finish();
    });
}

/// The explicit `TransactionError` numbering, with the instruction index and
/// custom code split out. Process-local: nothing is installed.
#[test]
fn error_fields_follow_the_declaration_order() {
    use {
        crate::mev::error_fields, solana_instruction_error::InstructionError,
        solana_transaction_error::TransactionError,
    };
    assert_eq!(error_fields(None), (0, ERR_IX_NONE, 0));
    assert_eq!(
        error_fields(Some(&TransactionError::AccountInUse)),
        (1, ERR_IX_NONE, 0)
    );
    assert_eq!(
        error_fields(Some(&TransactionError::InstructionError(
            2,
            InstructionError::Custom(7)
        ))),
        (9, 2, 7)
    );
    assert_eq!(
        error_fields(Some(&TransactionError::InstructionError(
            1,
            InstructionError::InvalidArgument
        ))),
        (9, 1, 0)
    );
    assert_eq!(
        error_fields(Some(&TransactionError::BailOut)),
        (40, ERR_IX_NONE, 0)
    );
}

/// Section 9 load case, a substitute for banking-bench (none exists at the
/// base): an owner subscription with `FULL_WRITE_SET` over real bank
/// commits, one per call, drained by the in-process runner as it goes.
/// Reports offered, published and dropped records and the elapsed time.
#[test]
fn owner_full_write_set_under_load() {
    isolated("owner_full_write_set_under_load", || {
        const OFFERED: u64 = 2_000;
        let genesis = create_genesis_config(10 * OFFERED * LAMPORTS_PER_SOL);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let system = solana_system_interface::program::id();
        let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[system], &[]);
        let blockhash = bank.last_blockhash();
        let before = feed.host.status().totals;

        let mut published = Vec::new();
        let start = Instant::now();
        for i in 0..OFFERED {
            let tx = system_transaction::transfer(
                &genesis.mint_keypair,
                &Pubkey::new_unique(),
                LAMPORTS_PER_SOL,
                blockhash,
            );
            bank.process_transaction(&tx).unwrap();
            if i % 32 == 31 {
                records(&mut feed.pools, KIND_TX_COMMIT, &mut published);
            }
        }
        let elapsed = start.elapsed();
        thread::sleep(Duration::from_millis(20));
        records(&mut feed.pools, KIND_TX_COMMIT, &mut published);
        let after = feed.host.status().totals;
        let dropped = (after.dropped_ring_full - before.dropped_ring_full)
            + (after.dropped_no_ring - before.dropped_no_ring);
        eprintln!(
            "owner FULL_WRITE_SET over real bank commits (banking-bench substitute): offered \
             {OFFERED}, published {}, dropped {dropped}, elapsed {elapsed:?}",
            published.len()
        );
        assert!(!published.is_empty());
        assert_eq!(published.len() as u64 + dropped, OFFERED);
        for payload in &published {
            let record = tx_commit(payload);
            assert_eq!(record.writes().count(), 2);
        }
        feed.finish();
    });
}

// ----- Section 9/11 normal-Bank regressions -----

/// Sets `max_record_bytes` (the ring capacity is far larger).
fn record_cap(max_record_bytes: u32) -> impl FnOnce(&mut mev_host::HostConfig) {
    move |config| config.limits.max_record_bytes = max_record_bytes
}

/// What one published write says an account is, with the record's identity.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Observed {
    slot: u64,
    bank_id: u64,
    commit_seq: u64,
    pubkey: [u8; 32],
    lamports: u64,
    owner: [u8; 32],
    data: Vec<u8>,
}

impl Observed {
    fn of(prefix: &mev_api::wire::FeedPrefix, write: &AccountWriteView<'_>) -> Self {
        Self {
            slot: prefix.slot,
            bank_id: prefix.bank_id,
            commit_seq: prefix.commit_seq,
            pubkey: write.fixed.pubkey,
            lamports: write.fixed.lamports,
            owner: write.fixed.owner,
            data: write.data().to_vec(),
        }
    }

    /// The account state these fields describe.
    fn is(&self, account: &AccountSharedData) -> bool {
        self.lamports == account.lamports()
            && self.owner == account.owner().to_bytes()
            && self.data == account.data()
    }
}

/// A consumer's reconstruction: for `pubkey` in bank `bank_id`, the write
/// with the highest `commit_seq`, whatever order the rings delivered them.
fn latest<'a>(observed: &'a [Observed], bank_id: u64, pubkey: &Pubkey) -> &'a Observed {
    observed
        .iter()
        .filter(|seen| seen.bank_id == bank_id && seen.pubkey == pubkey.to_bytes())
        .max_by_key(|seen| seen.commit_seq)
        .expect("a write of the key in the bank")
}

/// Two genuine paths on different rings write one subscribed key in one
/// bank: a standalone store (ring 2), then a committed transfer into it (a
/// pool ring). The consumer reads the later pool record first, so the raw
/// arrival order is the reverse of the stores'; the per-bank highest
/// `commit_seq` still gives the bank's actual post-state.
#[test]
fn cross_ring_writes_reconstruct_the_post_state_by_sequence() {
    isolated(
        "cross_ring_writes_reconstruct_the_post_state_by_sequence",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let program = Pubkey::new_unique();
            let mut feed = Feed::start(0, &[], &[key]);
            let payer = funded(&bank, 10 * LAMPORTS_PER_SOL);
            let blockhash = bank.last_blockhash();

            let rent = bank.get_minimum_balance_for_rent_exemption(24);
            bank.store_account(&key, &account(rent, &[3; 24], &program));
            let stored_first = bank.get_account(&key).unwrap();
            assert_eq!(stored_first, account(rent, &[3; 24], &program));
            let transfer = system_transaction::transfer(&payer, &key, LAMPORTS_PER_SOL, blockhash);
            assert_eq!(commit(&bank, vec![transfer.clone()]), [true]);
            let stored_last = bank.get_account(&key).unwrap();
            assert_eq!(stored_last.lamports(), rent + LAMPORTS_PER_SOL);
            assert_eq!(stored_last.data(), &[3; 24]);

            // The pool record first, then ring 2.
            let pool = feed.commits(1);
            let standalone = feed.standalone(1);
            let commit_record = tx_commit(&pool[0]);
            assert_eq!(
                &commit_record.fixed.signature[..],
                transfer.signatures[0].as_ref()
            );
            let store_record = account_write(&standalone[0]);
            let mut arrival = commit_record
                .writes()
                .map(|write| Observed::of(&commit_record.fixed.prefix, &write))
                .collect::<Vec<_>>();
            arrival.push(Observed::of(&store_record.prefix, &store_record.write));
            let of_key = arrival
                .iter()
                .filter(|seen| seen.pubkey == key.to_bytes())
                .collect::<Vec<_>>();
            assert_eq!(of_key.len(), 2);
            let (from_pool, from_ring2) = (of_key[0], of_key[1]);
            // Arrival order reversed: the first one read is the later write.
            assert!(from_pool.commit_seq > from_ring2.commit_seq);
            // One bank, same slot, both identities.
            let bank_id = u64::from(bank.bank_id());
            for seen in [from_pool, from_ring2] {
                assert_eq!((seen.slot, seen.bank_id), (bank.slot(), bank_id));
            }
            // Each record is the value its store actually wrote.
            assert!(from_ring2.is(&stored_first), "{from_ring2:?}");
            assert!(from_pool.is(&stored_last), "{from_pool:?}");
            // Highest sequence per bank: the bank's post-state.
            assert!(latest(&arrival, bank_id, &key).is(&bank.get_account(&key).unwrap()));
            let payer_post = bank.get_account(&payer.pubkey()).unwrap();
            assert!(latest(&arrival, bank_id, &payer.pubkey()).is(&payer_post));
            assert!(feed.host.is_active());
            feed.finish();
        },
    );
}

/// Two real banks at one slot (the first cleared from bank forks, as for a
/// duplicate block, then a replacement) write the same subscribed key with
/// different values. Records carry both identities and each bank's own
/// stored value; the cleared bank is marked terminal by `DISCARDED` with
/// its own id, so a consumer keeping the highest sequence per surviving
/// bank has the replacement's post-state. (No dead-bank path exists in the
/// runtime; `DEAD` is covered by the core replay fixtures.)
#[test]
fn same_slot_competing_banks_keep_their_own_identities_and_values() {
    isolated(
        "same_slot_competing_banks_keep_their_own_identities_and_values",
        || {
            use {
                crate::bank_forks::BankForks,
                mev_api::wire::BankEventKind::{Created, Discarded},
            };
            let key = Pubkey::new_unique();
            let owner = Pubkey::new_unique();
            let mut feed = Feed::start(0, &[], &[key]);
            let genesis = create_genesis_config(LAMPORTS_PER_SOL);
            let forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis.genesis_config));
            let bank0 = forks.read().unwrap().root_bank();
            let child = |parent: &Arc<Bank>, slot| {
                let bank = Bank::new_from_parent(Arc::clone(parent), SlotLeader::default(), slot);
                forks
                    .write()
                    .unwrap()
                    .insert(bank)
                    .clone_without_scheduler()
            };
            feed.bank_events();

            let first = child(&bank0, 1);
            let first_value = account(11, &[0xA1; 16], &owner);
            first.store_account(&key, &first_value);
            let first_stored = first.get_account(&key).unwrap();
            assert_eq!(first_stored, first_value);
            let first_record = feed.standalone(1);
            forks.write().unwrap().clear_bank(1, false);

            let second = child(&bank0, 1);
            assert_ne!(second.bank_id(), first.bank_id());
            let second_value = account(22, &[0xB2; 8], &owner);
            second.store_account(&key, &second_value);
            let second_stored = second.get_account(&key).unwrap();
            assert_eq!(second_stored, second_value);
            let second_record = feed.standalone(1);

            let observed = [&first_record[0], &second_record[0]]
                .map(|payload| {
                    let record = account_write(payload);
                    Observed::of(&record.prefix, &record.write)
                })
                .to_vec();
            let (first_id, second_id) = (u64::from(first.bank_id()), u64::from(second.bank_id()));
            assert_eq!((observed[0].slot, observed[0].bank_id), (1, first_id));
            assert_eq!((observed[1].slot, observed[1].bank_id), (1, second_id));
            assert!(observed[0].is(&first_stored));
            assert!(observed[1].is(&second_stored));
            assert_ne!(observed[0].data, observed[1].data);

            // The losing bank is terminal, by its own id.
            let events = feed.bank_events();
            assert_eq!(
                events.iter().map(event_ids).collect::<Vec<_>>(),
                [
                    ids(Created, &first, &bank0),
                    ids(Discarded, &first, &bank0),
                    ids(Created, &second, &bank0),
                ]
            );
            let discarded = events
                .iter()
                .filter(|event| event.event == Discarded.to_wire())
                .map(|event| event.prefix.bank_id)
                .collect::<Vec<_>>();
            let surviving = observed
                .iter()
                .map(|seen| seen.bank_id)
                .filter(|bank_id| !discarded.contains(bank_id))
                .collect::<Vec<_>>();
            assert_eq!(surviving, [second_id]);
            assert!(latest(&observed, second_id, &key).is(&second.get_account(&key).unwrap()));
            assert!(bank0.get_account(&key).is_none(), "the parent is unchanged");
            feed.finish();
        },
    );
}

/// Without `FULL_WRITE_SET`, a key subscribed only as an owner program
/// selects its own stores for metadata, not data. Closed with data, it is
/// `CLOSED | DATA_OMITTED` with its real length; a closed account selected
/// for data is `CLOSED | DATA_TRUNCATED`; a live metadata-only account is
/// `DATA_OMITTED`. Nothing is copied for any of them.
#[test]
fn metadata_only_closed_account_is_omitted_not_truncated() {
    isolated(
        "metadata_only_closed_account_is_omitted_not_truncated",
        || {
            use mev_api::wire::ACCT_EXECUTABLE;
            let genesis = create_genesis_config(LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let (metadata_closed, metadata_live, selected_closed) = (
                Pubkey::new_unique(),
                Pubkey::new_unique(),
                Pubkey::new_unique(),
            );
            let elsewhere = Pubkey::new_unique();
            let mut feed = Feed::start(0, &[metadata_closed, metadata_live], &[selected_closed]);
            let closing = account(0, &[4; 12], &elsewhere);
            let live = account(7, &[6; 5], &elsewhere);
            let selected = account(0, &[5; 9], &elsewhere);
            bank.store_accounts(
                (
                    bank.slot(),
                    &[
                        (&metadata_closed, &closing),
                        (&metadata_live, &live),
                        (&selected_closed, &selected),
                    ][..],
                ),
                None,
            );
            assert_eq!(bank.get_account(&metadata_closed), None);
            assert_eq!(bank.get_account(&metadata_live).unwrap(), live);
            let payloads = feed.standalone(3);
            let records = payloads
                .iter()
                .map(|payload| account_write(payload))
                .collect::<Vec<_>>();
            let expected = [
                (&metadata_closed, &closing, ACCT_CLOSED | ACCT_DATA_OMITTED),
                (&metadata_live, &live, ACCT_DATA_OMITTED),
                (
                    &selected_closed,
                    &selected,
                    ACCT_CLOSED | ACCT_DATA_TRUNCATED,
                ),
            ];
            for (record, (pubkey, source, flags)) in records.iter().zip(expected) {
                let fixed = &record.write.fixed;
                assert_eq!(fixed.pubkey, pubkey.to_bytes());
                assert_eq!(fixed.owner, elsewhere.to_bytes());
                assert_eq!(fixed.lamports, source.lamports());
                assert_eq!(fixed.data_len as usize, source.data().len());
                assert_eq!(fixed.acct_flags & !ACCT_EXECUTABLE, flags, "{pubkey}");
                assert!(record.write.data().is_empty());
                assert_eq!(record.prefix.bank_id, u64::from(bank.bank_id()));
            }
            feed.finish();
        },
    );
}

/// Under a 1024-byte record cap, a committed transfer into a subscribed
/// 2000-byte account: the fixed part, both writes' metadata and the body
/// fit; the account's data is cut to the 512 whole bytes left (1008-byte
/// body: 144 fixed + 2 × 88 writes + 176 message), with `DATA_TRUNCATED`.
/// The decoded record has the bank's identity, signature and exact flags,
/// and the session stays attached.
#[test]
fn record_cap_truncates_a_large_selected_account() {
    isolated("record_cap_truncates_a_large_selected_account", || {
        let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let key = Pubkey::new_unique();
        let program = Pubkey::new_unique();
        let mut feed = Feed::start_with(record_cap(1024), 0, &[], &[key]);
        let payer = funded(&bank, 10 * LAMPORTS_PER_SOL);
        let data = (0..2000u32).map(|i| i as u8).collect::<Vec<_>>();
        let rent = bank.get_minimum_balance_for_rent_exemption(data.len());
        bank.store_account(&key, &account(rent, &data, &program));
        // The standalone store of the same account: 1008-byte cap too.
        let stored = account_write(&feed.standalone(1)[0]).write.data().len();
        assert_eq!(stored, 1008 - 32 - 88);

        let transfer =
            system_transaction::transfer(&payer, &key, LAMPORTS_PER_SOL, bank.last_blockhash());
        assert_eq!(commit(&bank, vec![transfer.clone()]), [true]);
        let payloads = feed.commits(1);
        assert_eq!(payloads[0].len(), 1008);
        let record = tx_commit(&payloads[0]);
        let fixed = &record.fixed;
        assert_eq!(&fixed.signature[..], transfer.signatures[0].as_ref());
        assert_eq!(
            (fixed.prefix.slot, fixed.prefix.bank_id),
            (bank.slot(), u64::from(bank.bank_id()))
        );
        assert_eq!(fixed.tx_flags, 0, "nothing omitted, every write listed");
        assert!(record.body().is_some());
        let writes = record.writes().collect::<Vec<_>>();
        assert_eq!(writes.len(), 2);
        let payer_post = bank.get_account(&payer.pubkey()).unwrap();
        assert_eq!(writes[0].fixed.pubkey, payer.pubkey().to_bytes());
        assert_eq!(writes[0].fixed.lamports, payer_post.lamports());
        assert_eq!(writes[0].fixed.acct_flags, ACCT_DATA_OMITTED);
        let post = bank.get_account(&key).unwrap();
        let write = &writes[1];
        assert_eq!(write.fixed.pubkey, key.to_bytes());
        assert_eq!(write.fixed.lamports, post.lamports());
        assert_eq!(write.fixed.data_len, 2000);
        assert_eq!(write.fixed.acct_flags, ACCT_DATA_TRUNCATED);
        assert_eq!(write.data(), &post.data()[..512]);
        assert!(feed.host.is_active());
        assert!(feed.runner.quiet_for(Duration::from_millis(20)));
        feed.finish();
    });
}

/// Under a 512-byte record cap (496-byte body), one transaction storing
/// seven accounts: only four writes' metadata fit (144 + 4 × 88 = 496), so
/// the record lists the first four in store order (payer, then the message's
/// next three keys) with `WRITES_TRUNCATED`,
/// and no room is left for the body (`BODY_OMITTED`).
#[test]
fn record_cap_truncates_the_write_list() {
    isolated("record_cap_truncates_the_write_list", || {
        use mev_api::wire::{TX_BODY_OMITTED, TX_WRITES_TRUNCATED};
        let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let recipients = (0..6).map(|_| Pubkey::new_unique()).collect::<Vec<_>>();
        let mut feed = Feed::start_with(record_cap(512), 0, &[], &recipients);
        let payer = funded(&bank, 100 * LAMPORTS_PER_SOL);
        let instructions = recipients
            .iter()
            .map(|to| {
                solana_system_interface::instruction::transfer(
                    &payer.pubkey(),
                    to,
                    LAMPORTS_PER_SOL,
                )
            })
            .collect::<Vec<_>>();
        let tx = Transaction::new_signed_with_payer(
            &instructions,
            Some(&payer.pubkey()),
            &[&payer],
            bank.last_blockhash(),
        );
        assert_eq!(commit(&bank, vec![tx.clone()]), [true]);
        for to in &recipients {
            assert_eq!(bank.get_balance(to), LAMPORTS_PER_SOL);
        }
        let payloads = feed.commits(1);
        assert_eq!(payloads[0].len(), 496);
        let record = tx_commit(&payloads[0]);
        assert_eq!(&record.fixed.signature[..], tx.signatures[0].as_ref());
        assert_eq!(record.fixed.tx_flags, TX_WRITES_TRUNCATED | TX_BODY_OMITTED);
        assert!(record.body().is_none());
        let writes = record.writes().collect::<Vec<_>>();
        assert_eq!(writes.len(), 4);
        assert_eq!(writes[0].fixed.pubkey, payer.pubkey().to_bytes());
        assert_eq!(writes[0].fixed.lamports, bank.get_balance(&payer.pubkey()));
        // Store order is the message's key order (the compiler sorts the
        // writable non-signers), not the instruction order.
        let keys = &tx.message.account_keys;
        for (write, key) in writes[1..].iter().zip(&keys[1..4]) {
            assert!(recipients.contains(key));
            assert_write(write, key, &bank.get_account(key).unwrap());
        }
        assert!(feed.host.is_active());
        feed.finish();
    });
}

/// A 407-byte call cap (400 in whole 16-byte units) is less than the
/// transfer's whole 512-byte record (144 + 2 × 88 + 176, and the header)
/// but more than its 336 bytes without the message: the body is omitted
/// (`BODY_OMITTED` only) while the fixed part and every write are
/// published, and the call is charged the record's 336 bytes. The record
/// cap is the ordinary 4096.
#[test]
fn small_call_budget_omits_the_body() {
    isolated("small_call_budget_omits_the_body", || {
        use mev_api::wire::TX_BODY_OMITTED;
        let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let key = Pubkey::new_unique();
        let mut feed = Feed::start_with(
            |config| config.limits.max_commit_call_bytes = 407,
            0,
            &[],
            &[key],
        );
        let payer = funded(&bank, 10 * LAMPORTS_PER_SOL);
        let before = feed.host.status().totals;
        let transfer =
            system_transaction::transfer(&payer, &key, LAMPORTS_PER_SOL, bank.last_blockhash());
        assert_eq!(commit(&bank, vec![transfer.clone()]), [true]);
        let payloads = feed.commits(1);
        assert_eq!(payloads[0].len(), 144 + 2 * 88);
        let record = tx_commit(&payloads[0]);
        assert_eq!(&record.fixed.signature[..], transfer.signatures[0].as_ref());
        assert_eq!(record.fixed.tx_flags, TX_BODY_OMITTED);
        assert!(record.body().is_none());
        let writes = record.writes().collect::<Vec<_>>();
        assert_eq!(writes.len(), 2);
        assert_write(&writes[1], &key, &bank.get_account(&key).unwrap());
        let after = feed.host.status().totals;
        assert_eq!(after.call_bytes - before.call_bytes, 336);
        assert_eq!(after.floor_summaries, before.floor_summaries);
        feed.finish();
    });
}

// ----- Design 21: whole-record call caps, the floor summary, admission -----

/// What the bank reported for one committed transaction.
struct Outcome {
    fee: u64,
    units: u64,
    error: Option<solana_transaction_error::TransactionError>,
}

/// Commits `txs` in one real call; the bank's outcome of each, `None` for a
/// transaction it did not commit.
fn commit_outcomes(bank: &Bank, txs: Vec<Transaction>) -> Vec<Option<Outcome>> {
    let batch = bank.prepare_batch_for_tests(txs);
    let (results, _) = bank
        .load_execute_and_commit_transactions_with_pre_commit_callback_and_indexes(
            &batch,
            ExecutionRecordingConfig::new_single_setting(false),
            &mut ExecuteTimings::default(),
            None,
            |_| Ok(()),
            TransactionIndexes::CommittedFrom(0),
        )
        .unwrap();
    results
        .into_iter()
        .map(|result| {
            result.ok().map(|committed| Outcome {
                fee: committed.fee_details.total_fee(),
                units: committed.executed_units,
                error: committed.status.err(),
            })
        })
        .collect()
}

/// The ring bytes of a record read as `payload`: the payload as read (whole
/// 16-byte units) and the 16-byte header. What a call's cap is charged.
fn ring_bytes(payload: &[u8]) -> u64 {
    payload.len() as u64 + 16
}

/// The record's fixed fields are the bank's for `tx`, at `tx_index`.
fn assert_fixed(
    record: &TxCommitView<'_>,
    tx: &Transaction,
    outcome: &Outcome,
    bank: &Bank,
    tx_index: u32,
) {
    let fixed = &record.fixed;
    assert_eq!(&fixed.signature[..], tx.signatures[0].as_ref());
    assert_eq!(
        (fixed.prefix.slot, fixed.prefix.bank_id),
        (bank.slot(), u64::from(bank.bank_id()))
    );
    assert_eq!(fixed.fee, outcome.fee);
    assert_eq!(fixed.compute_units, outcome.units);
    assert!(fixed.compute_units > 0);
    assert_eq!(fixed.compute_unit_price, 0);
    assert_eq!(fixed.tx_index, tx_index);
    assert_eq!(
        (fixed.err_code, fixed.err_ix, fixed.err_custom),
        crate::mev::error_fields(outcome.error.as_ref())
    );
    assert_eq!(fixed.ext_len, 0);
}

/// The forced floor summary (design 21.3): 160 bytes in the ring, the fixed
/// part alone, `WRITES_TRUNCATED | BODY_OMITTED` and no entries.
fn assert_floor(payload: &[u8]) {
    use mev_api::wire::{TX_BODY_OMITTED, TX_WRITES_TRUNCATED};
    assert_eq!(ring_bytes(payload), 160);
    let record = tx_commit(payload);
    assert_eq!(record.fixed.tx_flags, TX_WRITES_TRUNCATED | TX_BODY_OMITTED);
    assert_eq!(record.fixed.num_writes, 0);
    assert!(record.body().is_none());
    assert_eq!(record.writes().count(), 0);
}

/// Waits for `count` `TX_COMMIT` records from the pool rings, each with its
/// ring; no loss may be reported.
fn pool_records(pools: &mut [RunnerRing], count: usize) -> Vec<(u32, Vec<u8>)> {
    let mut found = Vec::new();
    wait_until("pool records", || {
        for ring in pools.iter_mut() {
            let ring_id = ring.ring_id();
            for item in drain(ring) {
                match item {
                    Item::Record { kind, payload, .. } => {
                        assert_eq!(kind, KIND_TX_COMMIT);
                        found.push((ring_id, payload));
                    }
                    Item::Loss { lost } => panic!("{lost} records lost on ring {ring_id}"),
                }
            }
        }
        found.len() >= count
    });
    assert_eq!(found.len(), count);
    found
}

/// A bank with `relax_fee_payer_constraint` active, in bank forks: a
/// transfer from an unfunded payer is committed as a no-op that stores
/// nothing (see `feature_on_no_op_is_committed_with_its_status_and_no_writes`).
fn no_op_bank() -> (
    Arc<Bank>,
    Arc<std::sync::RwLock<crate::bank_forks::BankForks>>,
) {
    let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
    let mut bank = Bank::new_for_tests(&genesis.genesis_config);
    let relax = agave_feature_set::relax_fee_payer_constraint::id();
    bank.activate_feature(&relax);
    assert!(bank.feature_set.is_active(&relax));
    bank.wrap_with_bank_forks_for_tests()
}

/// The bank's no-op verdict: committed, `InvalidAccountForFee`, no fee.
fn is_no_op(outcome: &Option<Outcome>) -> bool {
    use solana_transaction_error::TransactionError;
    outcome.as_ref().is_some_and(|outcome| {
        outcome.fee == 0 && outcome.error == Some(TransactionError::InvalidAccountForFee)
    })
}

/// Call cap 0: three matching transfers in one call, around one that
/// matches nothing, each get the 160-byte floor summary with both flags and
/// the bank's own fixed fields, in execution order with consecutive
/// sequence numbers, and the stock store committed all four. The session
/// stays attached in its generation; a call matching nothing publishes and
/// charges nothing, and the next match is again a floor summary.
#[test]
fn zero_call_cap_publishes_a_floor_summary_for_every_match() {
    isolated(
        "zero_call_cap_publishes_a_floor_summary_for_every_match",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let keys = (0..4).map(|_| Pubkey::new_unique()).collect::<Vec<_>>();
            let elsewhere = Pubkey::new_unique();
            let mut feed = Feed::start_with(
                |config| config.limits.max_commit_call_bytes = 0,
                0,
                &[],
                &keys,
            );
            let generation = feed.runner.generation;
            let funding = 10 * LAMPORTS_PER_SOL;
            let payers = (0..6).map(|_| funded(&bank, funding)).collect::<Vec<_>>();
            let blockhash = bank.last_blockhash();
            let amount = |index: usize| LAMPORTS_PER_SOL + index as u64;
            let recipients = [keys[0], keys[1], elsewhere, keys[2]];
            let txs = recipients
                .iter()
                .enumerate()
                .map(|(index, to)| {
                    system_transaction::transfer(&payers[index], to, amount(index), blockhash)
                })
                .collect::<Vec<_>>();
            let before = feed.host.status().totals;
            let outcomes = commit_outcomes(&bank, txs.clone());
            for (index, to) in recipients.iter().enumerate() {
                let outcome = outcomes[index].as_ref().unwrap();
                assert!(outcome.error.is_none());
                assert_eq!(bank.get_balance(to), amount(index), "stored");
                assert_eq!(
                    bank.get_balance(&payers[index].pubkey()),
                    funding - amount(index) - outcome.fee
                );
            }

            let payloads = feed.commits(3);
            // Execution positions 0, 1 and 3; all four were committed.
            for (payload, position) in payloads.iter().zip([0usize, 1, 3]) {
                assert_floor(payload);
                assert_fixed(
                    &tx_commit(payload),
                    &txs[position],
                    outcomes[position].as_ref().unwrap(),
                    &bank,
                    position as u32,
                );
            }
            let seqs = payloads
                .iter()
                .map(|payload| tx_commit(payload).fixed.prefix.commit_seq)
                .collect::<Vec<_>>();
            assert_eq!(seqs, [seqs[0], seqs[0] + 1, seqs[0] + 2]);
            let after = feed.host.status().totals;
            assert_eq!(after.floor_summaries - before.floor_summaries, 3);
            assert_eq!(after.call_bytes - before.call_bytes, 3 * 160);
            assert_eq!(
                after.call_bytes - before.call_bytes,
                payloads
                    .iter()
                    .map(|payload| ring_bytes(payload))
                    .sum::<u64>()
            );
            assert_eq!(after.truncated - before.truncated, 3);
            assert_eq!(after.dropped_ring_full, before.dropped_ring_full);
            assert_eq!(after.dropped_no_ring, before.dropped_no_ring);
            assert_eq!(after.detaches, before.detaches);
            // No byte detach: the same generation goes on.
            assert!(feed.runner.quiet_for(Duration::from_millis(20)));
            let status = feed.host.status();
            assert!(status.attached && feed.host.is_active());
            assert_eq!(status.generation, generation);

            // Matching nothing: nothing published, nothing charged.
            let unmatched = system_transaction::transfer(&payers[4], &elsewhere, 7, blockhash);
            assert_eq!(commit(&bank, vec![unmatched]), [true]);
            feed.commits(0);
            let quiet = feed.host.status().totals;
            assert_eq!(
                (quiet.call_bytes, quiet.floor_summaries),
                (after.call_bytes, after.floor_summaries)
            );

            // The live session's next match: a floor summary again.
            let next = system_transaction::transfer(&payers[5], &keys[3], amount(5), blockhash);
            let outcome = commit_outcomes(&bank, vec![next.clone()]);
            assert_eq!(bank.get_balance(&keys[3]), amount(5));
            let payload = feed.commits(1).remove(0);
            assert_floor(&payload);
            let record = tx_commit(&payload);
            assert_fixed(&record, &next, outcome[0].as_ref().unwrap(), &bank, 0);
            assert_eq!(record.fixed.prefix.commit_seq, seqs[2] + 1);
            let last = feed.host.status().totals;
            assert_eq!(last.floor_summaries - before.floor_summaries, 4);
            assert_eq!(last.call_bytes - before.call_bytes, 4 * 160);
            assert_eq!(feed.host.status().generation, generation);
            feed.finish();
        },
    );
}

/// A no-op stores nothing. With room it is published as it is: its body, no
/// entries and no `WRITES_TRUNCATED` (its 320 bytes, 336 in the ring, are
/// exactly the 336-byte call cap). With 176 bytes it is `BODY_OMITTED`
/// only. When the call's cap is exhausted (two later matches keep 320 of
/// the 336) it gets the forced floor like any match: both flags though it
/// wrote nothing (design 21.3). Only the exhausted call counts floors.
#[test]
fn a_no_op_is_forced_to_the_floor_only_by_an_exhausted_call_cap() {
    isolated(
        "a_no_op_is_forced_to_the_floor_only_by_an_exhausted_call_cap",
        || {
            use mev_api::wire::{TX_BODY_OMITTED, TX_WRITES_TRUNCATED};
            let (bank, _forks) = no_op_bank();
            let to = (0..6).map(|_| Pubkey::new_unique()).collect::<Vec<_>>();
            let mut feed = Feed::start_with(
                |config| config.limits.max_commit_call_bytes = 336,
                0,
                &[],
                &to,
            );
            let payers = (0..3)
                .map(|_| funded(&bank, 10 * LAMPORTS_PER_SOL))
                .collect::<Vec<_>>();
            let blockhash = bank.last_blockhash();
            let no_op = |to: &Pubkey| {
                system_transaction::transfer(&Keypair::new(), to, LAMPORTS_PER_SOL, blockhash)
            };
            let pay = |payer: &Keypair, to: &Pubkey| {
                system_transaction::transfer(payer, to, LAMPORTS_PER_SOL, blockhash)
            };

            // Room: the natural record.
            let natural = no_op(&to[0]);
            let start = feed.host.status().totals;
            let outcomes = commit_outcomes(&bank, vec![natural.clone()]);
            assert!(is_no_op(&outcomes[0]));
            assert_eq!(bank.get_account(&to[0]), None, "nothing stored");
            let payload = feed.commits(1).remove(0);
            assert_eq!(ring_bytes(&payload), 336);
            let record = tx_commit(&payload);
            assert_fixed(&record, &natural, outcomes[0].as_ref().unwrap(), &bank, 0);
            assert_eq!(record.fixed.tx_flags, 0);
            assert_eq!(record.fixed.num_writes, 0);
            let keys = record
                .body()
                .unwrap()
                .keys()
                .iter()
                .copied()
                .collect::<Vec<_>>();
            let expected = natural
                .message
                .account_keys
                .iter()
                .map(Pubkey::to_bytes)
                .collect::<Vec<_>>();
            assert_eq!(keys, expected);
            let natural_done = feed.host.status().totals;
            assert_eq!(natural_done.call_bytes - start.call_bytes, 336);
            assert_eq!(natural_done.floor_summaries, start.floor_summaries);

            // Exhausted: the no-op and both later matches are floors.
            let forced = vec![
                no_op(&to[1]),
                pay(&payers[0], &to[2]),
                pay(&payers[1], &to[3]),
            ];
            let outcomes = commit_outcomes(&bank, forced.clone());
            assert!(is_no_op(&outcomes[0]));
            assert_eq!(bank.get_balance(&to[2]), LAMPORTS_PER_SOL);
            assert_eq!(bank.get_balance(&to[3]), LAMPORTS_PER_SOL);
            let payloads = feed.commits(3);
            for (index, payload) in payloads.iter().enumerate() {
                assert_floor(payload);
                assert_fixed(
                    &tx_commit(payload),
                    &forced[index],
                    outcomes[index].as_ref().unwrap(),
                    &bank,
                    index as u32,
                );
            }
            let forced_done = feed.host.status().totals;
            assert_eq!(
                forced_done.floor_summaries - natural_done.floor_summaries,
                3
            );
            assert_eq!(forced_done.call_bytes - natural_done.call_bytes, 3 * 160);

            // 176 bytes: the no-op omits its body only; the transfer, with
            // the remaining 176, has no room for an entry. Neither is a
            // floor summary.
            let short = vec![no_op(&to[4]), pay(&payers[2], &to[5])];
            let outcomes = commit_outcomes(&bank, short.clone());
            assert!(is_no_op(&outcomes[0]));
            let payloads = feed.commits(2);
            let no_op_record = tx_commit(&payloads[0]);
            assert_eq!(ring_bytes(&payloads[0]), 160);
            assert_fixed(
                &no_op_record,
                &short[0],
                outcomes[0].as_ref().unwrap(),
                &bank,
                0,
            );
            assert_eq!(no_op_record.fixed.tx_flags, TX_BODY_OMITTED);
            assert_eq!(no_op_record.fixed.num_writes, 0);
            let transfer_record = tx_commit(&payloads[1]);
            assert_eq!(ring_bytes(&payloads[1]), 160);
            assert_fixed(
                &transfer_record,
                &short[1],
                outcomes[1].as_ref().unwrap(),
                &bank,
                1,
            );
            assert_eq!(
                transfer_record.fixed.tx_flags,
                TX_WRITES_TRUNCATED | TX_BODY_OMITTED
            );
            assert_eq!(transfer_record.fixed.num_writes, 0);
            let short_done = feed.host.status().totals;
            assert_eq!(short_done.floor_summaries, forced_done.floor_summaries);
            assert_eq!(short_done.call_bytes - forced_done.call_bytes, 320);
            assert!(feed.host.is_active());
            feed.finish();
        },
    );
}

/// An admitted 160-byte record cap (a 144-byte body) limits the ring, not
/// the call: a transfer lists none of its two entries (`WRITES_TRUNCATED`)
/// and no body, while a no-op that stored nothing is `BODY_OMITTED` only.
/// Neither is a floor summary; the call cap is the default.
#[test]
fn a_160_byte_record_cap_never_marks_a_no_op_writes_truncated() {
    isolated(
        "a_160_byte_record_cap_never_marks_a_no_op_writes_truncated",
        || {
            use mev_api::wire::{TX_BODY_OMITTED, TX_WRITES_TRUNCATED};
            let (bank, _forks) = no_op_bank();
            let (to_no_op, to_paid) = (Pubkey::new_unique(), Pubkey::new_unique());
            let mut feed = Feed::start_with(record_cap(160), 0, &[], &[to_no_op, to_paid]);
            assert_eq!(feed.host.max_feed_body(), 144);
            let payer = funded(&bank, 10 * LAMPORTS_PER_SOL);
            let blockhash = bank.last_blockhash();
            let txs = vec![
                system_transaction::transfer(&Keypair::new(), &to_no_op, 1, blockhash),
                system_transaction::transfer(&payer, &to_paid, LAMPORTS_PER_SOL, blockhash),
            ];
            let before = feed.host.status().totals;
            let outcomes = commit_outcomes(&bank, txs.clone());
            assert!(is_no_op(&outcomes[0]));
            assert_eq!(bank.get_balance(&to_paid), LAMPORTS_PER_SOL);
            let payloads = feed.commits(2);
            let flags = [TX_BODY_OMITTED, TX_WRITES_TRUNCATED | TX_BODY_OMITTED];
            for (index, (payload, flags)) in payloads.iter().zip(flags).enumerate() {
                assert_eq!(ring_bytes(payload), 160);
                let record = tx_commit(payload);
                assert_fixed(
                    &record,
                    &txs[index],
                    outcomes[index].as_ref().unwrap(),
                    &bank,
                    index as u32,
                );
                assert_eq!(record.fixed.tx_flags, flags);
                assert_eq!(record.fixed.num_writes, 0);
            }
            let after = feed.host.status().totals;
            assert_eq!(after.floor_summaries, before.floor_summaries);
            assert_eq!(after.call_bytes - before.call_bytes, 2 * 160);
            assert!(feed.host.is_active());
            feed.finish();
        },
    );
}

/// K = 4 (no pool ring) with the 160-byte record floor and call cap 0 is an
/// admitted layout: a matching commit is stored by the bank, its record is
/// the ordinary `dropped_no_ring` loss and nothing is charged; the session
/// stays attached.
#[test]
fn without_a_pool_ring_a_match_is_a_no_ring_loss_and_not_charged() {
    isolated(
        "without_a_pool_ring_a_match_is_a_no_ring_loss_and_not_charged",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let mut feed = Feed::start_with(
                |config| {
                    config.layout.feed_ring_count = 4;
                    config.limits.max_record_bytes = 160;
                    config.limits.max_commit_call_bytes = 0;
                },
                0,
                &[],
                &[key],
            );
            assert!(feed.pools.is_empty());
            let payer = funded(&bank, 10 * LAMPORTS_PER_SOL);
            let before = feed.host.status().totals;
            let transfer =
                system_transaction::transfer(&payer, &key, LAMPORTS_PER_SOL, bank.last_blockhash());
            assert_eq!(commit(&bank, vec![transfer]), [true]);
            assert_eq!(bank.get_balance(&key), LAMPORTS_PER_SOL);
            let status = feed.host.status();
            let after = status.totals;
            assert_eq!(after.dropped_no_ring - before.dropped_no_ring, 1);
            assert_eq!(after.call_bytes, before.call_bytes);
            assert_eq!(after.floor_summaries, before.floor_summaries);
            assert_eq!(after.detaches, before.detaches);
            assert_eq!((status.feed_rings, status.pool_rings_claimed), (4, 0));
            assert!(feed.runner.quiet_for(Duration::from_millis(20)));
            assert!(feed.host.is_active());
            feed.finish();
        },
    );
}

/// Two matching transfers into fresh subscribed keys, each 512 bytes whole
/// in the ring (144 + 2 × 88 + 176, and the header), in one call under a
/// `cap`-byte call cap. Checks the fixed fields, the sequence numbers, the
/// stored state and that the charge is the records' ring bytes; then runs
/// `check(bank, txs, payloads, charged, floor summaries)`.
fn two_transfers_under(cap: u32, check: impl FnOnce(&Bank, &[Transaction], &[Vec<u8>], u64, u64)) {
    let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
    let bank = Bank::new_for_tests(&genesis.genesis_config);
    let keys = [Pubkey::new_unique(), Pubkey::new_unique()];
    let mut feed = Feed::start_with(
        move |config| config.limits.max_commit_call_bytes = cap,
        0,
        &[],
        &keys,
    );
    let payers = [
        funded(&bank, 10 * LAMPORTS_PER_SOL),
        funded(&bank, 10 * LAMPORTS_PER_SOL),
    ];
    let blockhash = bank.last_blockhash();
    let txs = payers
        .iter()
        .zip(&keys)
        .map(|(payer, to)| system_transaction::transfer(payer, to, LAMPORTS_PER_SOL, blockhash))
        .collect::<Vec<_>>();
    let before = feed.host.status().totals;
    let outcomes = commit_outcomes(&bank, txs.clone());
    for to in &keys {
        assert_eq!(bank.get_balance(to), LAMPORTS_PER_SOL);
    }
    let payloads = feed.commits(2);
    for (index, payload) in payloads.iter().enumerate() {
        assert_fixed(
            &tx_commit(payload),
            &txs[index],
            outcomes[index].as_ref().unwrap(),
            &bank,
            index as u32,
        );
    }
    assert_eq!(
        tx_commit(&payloads[1]).fixed.prefix.commit_seq,
        tx_commit(&payloads[0]).fixed.prefix.commit_seq + 1
    );
    let after = feed.host.status().totals;
    let charged = after.call_bytes - before.call_bytes;
    assert_eq!(
        charged,
        payloads
            .iter()
            .map(|payload| ring_bytes(payload))
            .sum::<u64>()
    );
    assert!(charged <= u64::from(cap).max(2 * 160));
    assert!(feed.runner.quiet_for(Duration::from_millis(20)));
    assert!(feed.host.is_active());
    check(
        &bank,
        &txs,
        &payloads,
        charged,
        after.floor_summaries - before.floor_summaries,
    );
    feed.finish();
}

/// A 672-byte call cap is exactly one whole transfer record and one floor
/// summary: the first record, planned within 672 − 160, is whole; the
/// second is the floor; the call publishes exactly its cap.
#[test]
fn call_cap_exact_fit_keeps_the_first_record_whole() {
    isolated("call_cap_exact_fit_keeps_the_first_record_whole", || {
        two_transfers_under(672, |bank, _txs, payloads, charged, floors| {
            assert_eq!(ring_bytes(&payloads[0]), 512);
            let first = tx_commit(&payloads[0]);
            assert_eq!(first.fixed.tx_flags, 0);
            assert!(first.body().is_some());
            assert_eq!(first.writes().count(), 2);
            assert_stored(&first, bank);
            assert_floor(&payloads[1]);
            assert_eq!((charged, floors), (672, 1));
        });
    });
}

/// One byte short (671, 496 for the first record after the second's floor,
/// in whole 16-byte units): the first record omits its body and keeps both
/// entries (336 bytes); the second has 335 left, 320 in whole units, and
/// lists only the payer's entry, with no body (232 bytes, 256 in the ring).
/// Neither is a floor summary.
#[test]
fn call_cap_one_short_gives_up_the_body_then_trailing_entries() {
    isolated(
        "call_cap_one_short_gives_up_the_body_then_trailing_entries",
        || {
            use mev_api::wire::{TX_BODY_OMITTED, TX_WRITES_TRUNCATED};
            two_transfers_under(671, |bank, txs, payloads, charged, floors| {
                assert_eq!(ring_bytes(&payloads[0]), 336);
                let first = tx_commit(&payloads[0]);
                assert_eq!(first.fixed.tx_flags, TX_BODY_OMITTED);
                assert!(first.body().is_none());
                assert_eq!(first.writes().count(), 2);
                assert_stored(&first, bank);

                assert_eq!(ring_bytes(&payloads[1]), 256);
                let second = tx_commit(&payloads[1]);
                assert_eq!(second.fixed.tx_flags, TX_WRITES_TRUNCATED | TX_BODY_OMITTED);
                assert_eq!(second.fixed.num_writes, 1);
                let writes = second.writes().collect::<Vec<_>>();
                let payer = txs[1].message.account_keys[0];
                assert_write(&writes[0], &payer, &bank.get_account(&payer).unwrap());
                assert_eq!((charged, floors), (336 + 256, 0));
            });
        },
    );
}

/// One committed transfer into a subscribed 2000-byte account under a
/// `cap`-byte call cap (the record cap is the ordinary 4096, so the call's
/// cap decides). Checks the fixed fields, the stored state and the charge;
/// then runs `check(record, payload, bank, payer, key)`.
fn heavy_transfer_under(
    cap: u32,
    check: impl FnOnce(&TxCommitView<'_>, &[u8], &Bank, &Pubkey, &Pubkey),
) {
    let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
    let bank = Bank::new_for_tests(&genesis.genesis_config);
    let key = Pubkey::new_unique();
    let program = Pubkey::new_unique();
    let mut feed = Feed::start_with(
        move |config| config.limits.max_commit_call_bytes = cap,
        0,
        &[],
        &[key],
    );
    let payer = funded(&bank, 10 * LAMPORTS_PER_SOL);
    let data = (0..2000u32).map(|i| i as u8).collect::<Vec<_>>();
    let rent = bank.get_minimum_balance_for_rent_exemption(data.len());
    bank.store_account(&key, &account(rent, &data, &program));
    feed.standalone(1);
    let transfer =
        system_transaction::transfer(&payer, &key, LAMPORTS_PER_SOL, bank.last_blockhash());
    let before = feed.host.status().totals;
    let outcomes = commit_outcomes(&bank, vec![transfer.clone()]);
    assert_eq!(bank.get_balance(&key), rent + LAMPORTS_PER_SOL);
    let payload = feed.commits(1).remove(0);
    let record = tx_commit(&payload);
    assert_fixed(&record, &transfer, outcomes[0].as_ref().unwrap(), &bank, 0);
    let after = feed.host.status().totals;
    assert_eq!(after.call_bytes - before.call_bytes, ring_bytes(&payload));
    assert!(ring_bytes(&payload) <= u64::from(cap));
    assert_eq!(after.floor_summaries, before.floor_summaries);
    check(&record, &payload, &bank, &payer.pubkey(), &key);
    feed.finish();
}

/// The ring bytes of a `TX_COMMIT` body of `body` bytes: WP1's
/// `record_len`, the shared measure of the tests.
fn record_bytes(body: usize) -> u64 {
    u64::from(mev_api::wire::record_len(body).unwrap())
}

/// Design 21.2, step by step, on one committed transfer into a selected
/// 2000-byte account (fixed part 144, two 88-byte entries, a 176-byte
/// body), the call cap falling from 1024 to 335. Each record is checked
/// against the bank and charged its `record_len`; the account data copied
/// only shrinks, and a layer once given up never returns:
///
/// - 1024 (1008 body bytes): everything, the data cut to the 512 bytes left
///   (`DATA_TRUNCATED` on the entry, no transaction flag);
/// - 512 (496): metadata and body exactly; no data;
/// - 511 (one short of metadata and body, 480): `BODY_OMITTED`, both
///   entries, and still no data though 160 bytes are left;
/// - 336 (320): metadata alone, the same record;
/// - 335 (304): the payer's entry only, `WRITES_TRUNCATED | BODY_OMITTED`,
///   and no data or body in the 72 bytes left.
///
/// None of them is a floor summary.
#[test]
fn call_cap_gives_up_data_then_the_body_then_trailing_entries() {
    isolated(
        "call_cap_gives_up_data_then_the_body_then_trailing_entries",
        || {
            use mev_api::wire::{TX_BODY_OMITTED, TX_WRITES_TRUNCATED};
            let both = TX_WRITES_TRUNCATED | TX_BODY_OMITTED;
            // (cap, record body, tx_flags, body kept, entries, data copied)
            let steps = [
                (1024, 1008, 0, true, 2, 512),
                (512, 496, 0, true, 2, 0),
                (511, 320, TX_BODY_OMITTED, false, 2, 0),
                (336, 320, TX_BODY_OMITTED, false, 2, 0),
                (335, 232, both, false, 1, 0),
            ];
            let mut copied_before = usize::MAX;
            for (cap, body_bytes, flags, has_body, entries, copied) in steps {
                let message = if has_body { 176 } else { 0 };
                assert_eq!(144 + entries * 88 + message + copied, body_bytes);
                heavy_transfer_under(cap, |record, payload, bank, payer, key| {
                    assert_eq!(ring_bytes(payload), record_bytes(body_bytes), "cap {cap}");
                    assert_eq!(record.fixed.tx_flags, flags, "cap {cap}");
                    assert_eq!(record.body().is_some(), has_body, "cap {cap}");
                    let writes = record.writes().collect::<Vec<_>>();
                    assert_eq!(writes.len(), entries, "cap {cap}");
                    assert_write(&writes[0], payer, &bank.get_account(payer).unwrap());
                    let data = writes.get(1).map_or(0, |write| write.data().len());
                    assert_eq!(data, copied, "cap {cap}");
                    assert!(data <= copied_before, "cap {cap}: data came back");
                    copied_before = data;
                    if let Some(write) = writes.get(1) {
                        let post = bank.get_account(key).unwrap();
                        assert_eq!(write.fixed.pubkey, key.to_bytes());
                        assert_eq!(write.fixed.lamports, post.lamports());
                        assert_eq!(write.fixed.data_len, 2000);
                        assert_eq!(write.fixed.acct_flags, ACCT_DATA_TRUNCATED);
                        assert_eq!(write.data(), &post.data()[..copied]);
                    }
                });
            }
        },
    );
}

/// When entries are given up, the kept ones copy no data even with room
/// left: a transaction paying two selected 24-byte accounts stores three
/// (payer, then both in message key order) under a 400-byte call cap (a
/// 384-byte body): the payer's and the first account's entries fit (320),
/// the second's does not; the 64 bytes left take neither the first
/// account's data (`DATA_TRUNCATED`, nothing copied) nor the body.
#[test]
fn call_cap_dropping_entries_leaves_the_kept_ones_without_data() {
    isolated(
        "call_cap_dropping_entries_leaves_the_kept_ones_without_data",
        || {
            use mev_api::wire::{TX_BODY_OMITTED, TX_WRITES_TRUNCATED};
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let keys = [Pubkey::new_unique(), Pubkey::new_unique()];
            let program = Pubkey::new_unique();
            let mut feed = Feed::start_with(
                |config| config.limits.max_commit_call_bytes = 400,
                0,
                &[],
                &keys,
            );
            let rent = bank.get_minimum_balance_for_rent_exemption(24);
            for key in &keys {
                bank.store_account(key, &account(rent, &[9; 24], &program));
            }
            feed.standalone(2);
            let payer = funded(&bank, 10 * LAMPORTS_PER_SOL);
            let instructions = keys
                .iter()
                .map(|to| solana_system_interface::instruction::transfer(&payer.pubkey(), to, 5))
                .collect::<Vec<_>>();
            let tx = Transaction::new_signed_with_payer(
                &instructions,
                Some(&payer.pubkey()),
                &[&payer],
                bank.last_blockhash(),
            );
            let before = feed.host.status().totals;
            let outcomes = commit_outcomes(&bank, vec![tx.clone()]);
            for key in &keys {
                assert_eq!(bank.get_balance(key), rent + 5);
            }
            let payload = feed.commits(1).remove(0);
            assert_eq!(ring_bytes(&payload), record_bytes(144 + 2 * 88));
            let record = tx_commit(&payload);
            assert_fixed(&record, &tx, outcomes[0].as_ref().unwrap(), &bank, 0);
            assert_eq!(record.fixed.tx_flags, TX_WRITES_TRUNCATED | TX_BODY_OMITTED);
            let writes = record.writes().collect::<Vec<_>>();
            assert_eq!(writes.len(), 2);
            let payer_key = payer.pubkey();
            assert_write(
                &writes[0],
                &payer_key,
                &bank.get_account(&payer_key).unwrap(),
            );
            let first = tx.message.account_keys[1];
            assert!(keys.contains(&first));
            let post = bank.get_account(&first).unwrap();
            let kept = &writes[1].fixed;
            assert_eq!(kept.pubkey, first.to_bytes());
            assert_eq!(kept.lamports, post.lamports());
            assert_eq!(kept.data_len, 24);
            assert_eq!(kept.acct_flags, ACCT_DATA_TRUNCATED);
            assert!(writes[1].data().is_empty());
            let after = feed.host.status().totals;
            assert_eq!(after.call_bytes - before.call_bytes, ring_bytes(&payload));
            assert_eq!(after.floor_summaries, before.floor_summaries);
            feed.finish();
        },
    );
}

/// A Subscribe header's `max_account_bytes` of 0 is a valid copy limit.
/// Standalone stores: a selected account with data has its real length, no
/// bytes and `DATA_TRUNCATED`; one without data is unflagged; a selected
/// closed account is `CLOSED | DATA_TRUNCATED`; an account whose owner is a
/// subscribed program is selected for data too (design 5.5), so it is also
/// `DATA_TRUNCATED` with nothing copied. A committed transfer into the
/// selected account keeps its body and both entries (`tx_flags` 0) and
/// copies no data; its other write, the payer, is neither subscribed nor
/// owned by a subscribed program, and is the metadata-only
/// `DATA_OMITTED`.
#[test]
fn zero_max_account_bytes_copies_no_account_data() {
    isolated("zero_max_account_bytes_copies_no_account_data", || {
        use mev_api::wire::ACCT_EXECUTABLE;
        let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let (live, empty, closed, by_owner) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let (program, elsewhere) = (Pubkey::new_unique(), Pubkey::new_unique());
        let mut feed = Feed::start_full(|_| {}, 0, 0, &[program], &[live, empty, closed]);
        let rent = bank.get_minimum_balance_for_rent_exemption(24);
        let sources = [
            (live, account(rent, &[6; 24], &elsewhere)),
            (empty, account(5, &[], &elsewhere)),
            (closed, account(0, &[5; 9], &elsewhere)),
            (by_owner, account(7, &[4; 5], &program)),
        ];
        let flags = [
            ACCT_DATA_TRUNCATED,
            0,
            ACCT_CLOSED | ACCT_DATA_TRUNCATED,
            ACCT_DATA_TRUNCATED,
        ];
        let stores = sources
            .iter()
            .map(|(pubkey, source)| (pubkey, source))
            .collect::<Vec<_>>();
        bank.store_accounts((bank.slot(), &stores[..]), None);
        let payloads = feed.standalone(4);
        for ((payload, (pubkey, source)), flags) in payloads.iter().zip(&sources).zip(flags) {
            let record = account_write(payload);
            let fixed = &record.write.fixed;
            assert_eq!(fixed.pubkey, pubkey.to_bytes());
            assert_eq!(fixed.lamports, source.lamports());
            assert_eq!(fixed.data_len as usize, source.data().len());
            assert_eq!(fixed.acct_flags & !ACCT_EXECUTABLE, flags, "{pubkey}");
            assert!(record.write.data().is_empty());
        }

        let payer = funded(&bank, 10 * LAMPORTS_PER_SOL);
        let transfer =
            system_transaction::transfer(&payer, &live, LAMPORTS_PER_SOL, bank.last_blockhash());
        let outcomes = commit_outcomes(&bank, vec![transfer.clone()]);
        let payload = feed.commits(1).remove(0);
        assert_eq!(ring_bytes(&payload), 512);
        let record = tx_commit(&payload);
        assert_fixed(&record, &transfer, outcomes[0].as_ref().unwrap(), &bank, 0);
        assert_eq!(record.fixed.tx_flags, 0);
        assert!(record.body().is_some());
        let writes = record.writes().collect::<Vec<_>>();
        assert_eq!(writes.len(), 2);
        assert_eq!(writes[0].fixed.pubkey, payer.pubkey().to_bytes());
        assert_eq!(writes[0].fixed.acct_flags, ACCT_DATA_OMITTED);
        assert!(writes[0].data().is_empty());
        let post = bank.get_account(&live).unwrap();
        assert_eq!(post.lamports(), rent + LAMPORTS_PER_SOL);
        let write = &writes[1];
        assert_eq!(write.fixed.pubkey, live.to_bytes());
        assert_eq!(write.fixed.lamports, post.lamports());
        assert_eq!(write.fixed.data_len, 24);
        assert_eq!(write.fixed.acct_flags, ACCT_DATA_TRUNCATED);
        assert!(write.data().is_empty());
        feed.finish();
    });
}

/// A real wrap of a pool ring with a nonzero `PAD`, under a call cap of
/// exactly two whole records. Each call commits two transfers into
/// subscribed 24-byte accounts: 144 + 176 + 2 × 88 + 24 = 520 bytes, 544 in
/// the ring. Each call's records are read before the next call, so the ring
/// never fills. The 65,536-byte ring takes 120 such records (65,280 bytes);
/// the 121st, the first of call 61, cannot start in the 256 bytes left, so
/// the producer pads them and the record starts the ring again. The reader's
/// position (every record a whole 16-byte unit, none straddling the end)
/// passes the end only through that `PAD`. The second record of that call
/// is still whole: charging the `PAD` would leave it 288 bytes. The charge
/// is exactly the records' 130 × 544 bytes, and no record is lost.
/// Independently of the lengths read, the runner's own mirrored tail of
/// the ring, as the producer reads it from R, starts at 0 and ends at
/// 130 × 544 + 256: the real `PAD` was consumed.
#[test]
fn a_ring_wrap_pad_is_not_charged_to_the_call() {
    isolated("a_ring_wrap_pad_is_not_charged_to_the_call", || {
        let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let keys = [Pubkey::new_unique(), Pubkey::new_unique()];
        let program = Pubkey::new_unique();
        let mut feed = Feed::start_with(
            |config| config.limits.max_commit_call_bytes = 2 * 544,
            0,
            &[],
            &keys,
        );
        let capacity = feed.host.config().layout.feed_ring_bytes;
        assert_eq!(capacity, 65_536);
        let rent = bank.get_minimum_balance_for_rent_exemption(24);
        for key in &keys {
            bank.store_account(key, &account(rent, &[3; 24], &program));
        }
        feed.standalone(2);
        let payers = [
            funded(&bank, 100 * LAMPORTS_PER_SOL),
            funded(&bank, 100 * LAMPORTS_PER_SOL),
        ];
        let blockhash = bank.last_blockhash();
        let generation = feed.runner.generation;
        for pool in &feed.pools {
            assert_eq!(
                feed.host.session_ring_tail(generation, pool.ring_id()),
                Some(0),
                "a fresh ring"
            );
        }
        let before = feed.host.status().totals;
        let mut records = Vec::new();
        for call in 0..65u64 {
            let txs = payers
                .iter()
                .zip(&keys)
                .map(|(payer, key)| system_transaction::transfer(payer, key, 1 + call, blockhash))
                .collect::<Vec<_>>();
            assert_eq!(commit(&bank, txs), [true, true]);
            records.extend(pool_records(&mut feed.pools, 2));
        }
        let ring = records[0].0;
        assert!(
            records.iter().all(|(ring_id, _)| *ring_id == ring),
            "one publisher, one pool ring"
        );
        let mut position = 0u64;
        let mut pads = Vec::new();
        for (index, (_, payload)) in records.iter().enumerate() {
            let len = ring_bytes(payload);
            assert_eq!(len, 544, "record {index}");
            let record = tx_commit(payload);
            assert_eq!(record.fixed.tx_flags, 0, "record {index} is whole");
            let writes = record.writes().collect::<Vec<_>>();
            assert_eq!(writes.len(), 2);
            assert_eq!(writes[1].data(), &[3; 24]);
            let offset = position % capacity;
            if offset + len > capacity {
                pads.push((index, capacity - offset));
                position += capacity - offset;
            }
            position += len;
        }
        assert_eq!(pads, [(120, 256)]);
        assert_eq!(position, 130 * 544 + 256);
        // The reader mirrored its tail after the last records and stopped:
        // the producer's view of it includes the PAD.
        assert_eq!(
            feed.host.session_ring_tail(generation, ring),
            Some(130 * 544 + 256)
        );
        let seqs = records
            .iter()
            .map(|(_, payload)| tx_commit(payload).fixed.prefix.commit_seq)
            .collect::<Vec<_>>();
        assert!(seqs.windows(2).all(|pair| pair[1] == pair[0] + 1));
        for key in &keys {
            assert_eq!(bank.get_balance(key), rent + (1..=65).sum::<u64>());
        }
        let after = feed.host.status().totals;
        assert_eq!(after.call_bytes - before.call_bytes, 130 * 544);
        assert_eq!(after.dropped_ring_full, before.dropped_ring_full);
        assert_eq!(after.floor_summaries, before.floor_summaries);
        assert_eq!(after.truncated, before.truncated);
        let pool = feed
            .pools
            .iter()
            .find(|pool| pool.ring_id() == ring)
            .unwrap();
        assert_eq!(pool.dropped(), 0);
        assert!(feed.host.is_active());
        feed.finish();
    });
}

/// A full pool ring is an ordinary loss, never a byte detach: with nothing
/// read, 128 whole 512-byte transfer records fill the 65,536-byte ring and
/// the next two are dropped (`dropped_ring_full`, the ring's own counter
/// and a sequence gap the reader sees) and charged nothing. Every transfer
/// is stored. Read out, the ring takes the next record, whose sequence
/// number follows the dropped ones'.
#[test]
fn a_full_pool_ring_drops_records_and_charges_nothing() {
    isolated("a_full_pool_ring_drops_records_and_charges_nothing", || {
        let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let key = Pubkey::new_unique();
        let mut feed = Feed::start(0, &[], &[key]);
        let payer = funded(&bank, 100 * LAMPORTS_PER_SOL);
        let blockhash = bank.last_blockhash();
        let before = feed.host.status().totals;
        for call in 0..130u64 {
            let transfer = system_transaction::transfer(&payer, &key, 1 + call, blockhash);
            assert_eq!(commit(&bank, vec![transfer]), [true]);
        }
        assert_eq!(bank.get_balance(&key), (1..=130).sum::<u64>());
        let after = feed.host.status().totals;
        assert_eq!(after.dropped_ring_full - before.dropped_ring_full, 2);
        assert_eq!(after.call_bytes - before.call_bytes, 128 * 512);
        assert_eq!(after.detaches, before.detaches);

        let mut seqs = Vec::new();
        let mut lost = 0;
        let mut ring = None;
        wait_until("the full ring", || {
            for pool in feed.pools.iter_mut() {
                let ring_id = pool.ring_id();
                for item in drain(pool) {
                    match item {
                        Item::Record { kind, payload, .. } => {
                            assert_eq!(kind, KIND_TX_COMMIT);
                            assert_eq!(ring_bytes(&payload), 512);
                            seqs.push(tx_commit(&payload).fixed.prefix.commit_seq);
                            ring = Some(ring_id);
                        }
                        Item::Loss { lost: count } => lost += count,
                    }
                }
            }
            seqs.len() == 128 && lost == 2
        });
        assert!(seqs.windows(2).all(|pair| pair[1] == pair[0] + 1));
        let pool = feed
            .pools
            .iter()
            .find(|pool| Some(pool.ring_id()) == ring)
            .unwrap();
        assert_eq!(pool.dropped(), 2);
        assert!(feed.runner.quiet_for(Duration::from_millis(20)));
        assert!(feed.host.is_active());

        let transfer = system_transaction::transfer(&payer, &key, 1_000, blockhash);
        assert_eq!(commit(&bank, vec![transfer]), [true]);
        let payload = feed.commits(1).remove(0);
        assert_eq!(
            tx_commit(&payload).fixed.prefix.commit_seq,
            seqs[127] + 3,
            "the dropped records kept their numbers"
        );
        let last = feed.host.status().totals;
        assert_eq!(last.call_bytes - after.call_bytes, 512);
        feed.finish();
    });
}

// Differential tests of the windowed `TX_COMMIT` route against the staged
// publisher, on the fixtures above (the windowed host through
// `Feed::start_windowed`).
mod tx_candidates;

// The validator's own route: `Host::new_validator` and the bank's
// `publish_commits` dispatch, windowed and stock fallback.
mod validator_route;

// The real all-miss cost of the service-window route against its 2%
// allowance: one opt-in, physically timed test (ignored by default).
mod service_window_cost;

// The commit-call cap keeps the list of writes (design 35): real bank
// commits on the validator's host and on the stock host.
mod call_lists;

/// A `commit_seq` that was reserved is in a record whatever the limits are:
/// the largest records the tap makes fit the ring, from the smallest ring
/// and the smallest record an admitted host can have to the largest. A
/// record over the maximum would be counted nowhere.
#[test]
fn the_largest_records_fit_under_all_limits() {
    isolated("the_largest_records_fit_under_all_limits", || {
        use mev_api::layout::{
            MAX_ACCOUNT_BYTES_CAP, MAX_COMMIT_CALL_BYTES_CAP, MAX_RECORD_BYTES_CAP,
        };
        const SMALLEST_RING: u64 = 4096;
        const LARGEST_DATA: usize = 2 << 20;
        let program = Pubkey::new_unique();
        let data = vec![0xA5; LARGEST_DATA];
        for mode in [HostMode::Stock, HostMode::Windowed] {
            for (ring, record) in [
                (SMALLEST_RING, 160),
                (SMALLEST_RING, 175),
                (SMALLEST_RING, 256),
                (SMALLEST_RING, 337),
                (SMALLEST_RING, 1_000),
                (SMALLEST_RING, MAX_RECORD_BYTES_CAP),
                (4 << 20, MAX_RECORD_BYTES_CAP),
            ] {
                for call in [0, 1_000, MAX_COMMIT_CALL_BYTES_CAP] {
                    let context = format!("{mode:?} ring {ring} record {record} call {call}");
                    let genesis = create_genesis_config(1_000_000 * LAMPORTS_PER_SOL);
                    let bank = Bank::new_for_tests(&genesis.genesis_config);
                    let keys = [(); 3].map(|()| Pubkey::new_unique());
                    let mut feed = Feed::start_in(
                        mode,
                        |config| {
                            config.layout.feed_ring_bytes = ring;
                            config.limits = Limits {
                                max_account_bytes: MAX_ACCOUNT_BYTES_CAP,
                                max_record_bytes: record,
                                max_commit_call_bytes: call,
                            };
                        },
                        0,
                        u32::MAX,
                        &[],
                        &keys,
                    );
                    let max_body = feed.host.max_feed_body();
                    let target = account(1_000 * LAMPORTS_PER_SOL, &data, &program);
                    let stores = keys.map(|key| (key, target.clone()));
                    let stores = stores.each_ref().map(|(key, account)| (key, account));
                    // Alone in its store, and three in one.
                    bank.store_account(&keys[0], &target);
                    let mut payloads = feed.standalone(1);
                    bank.store_accounts((bank.slot(), &stores[..]), None);
                    payloads.extend(feed.standalone(3));
                    // As much data as the record takes.
                    for payload in &payloads {
                        assert_eq!(payload.len(), max_body, "{context}");
                    }
                    let mut numbers: Vec<_> = payloads
                        .iter()
                        .map(|payload| account_write(payload).prefix.commit_seq)
                        .collect();
                    let transfers = keys
                        .iter()
                        .map(|key| {
                            let payer = funded(&bank, 10 * LAMPORTS_PER_SOL);
                            system_transaction::transfer(&payer, key, 1, bank.last_blockhash())
                        })
                        .collect();
                    assert_eq!(commit(&bank, transfers), [true; 3], "{context}");
                    for payload in feed.commits(3) {
                        assert!(payload.len() <= max_body, "{context}");
                        numbers.push(tx_commit(&payload).fixed.prefix.commit_seq);
                    }
                    let first = numbers[0];
                    let expected: Vec<_> = (first..).take(7).collect();
                    assert_eq!(numbers, expected, "{context}");
                    feed.finish();
                }
            }
        }
    });
}

/// The same for a call of more transactions than the windowed route plans
/// in one pass: there the sizes are worked out by the staged loop, on the
/// windowed tap. A few matches from the first position to the last, with as
/// much data as a record takes, in the smallest ring; and every transaction
/// a match, which keeps a floor record back for each later one.
#[test]
fn the_largest_records_of_an_oversized_call_fit_under_all_limits() {
    isolated(
        "the_largest_records_of_an_oversized_call_fit_under_all_limits",
        || {
            use {
                crate::mev::tx_bench::MAX_PLANNED,
                mev_api::layout::{
                    MAX_ACCOUNT_BYTES_CAP, MAX_COMMIT_CALL_BYTES_CAP, MAX_RECORD_BYTES_CAP,
                },
            };
            const CALL: usize = MAX_PLANNED + 1;
            let program = Pubkey::new_unique();
            let some = vec![0, CALL / 2, CALL - 1];
            let all = (0..CALL).collect::<Vec<_>>();
            for (ring, data_len, matches) in [(4096, 2 << 20, some), (4 << 20, 4_000, all)] {
                for record in [160, 175, 256, 337, 1_000, MAX_RECORD_BYTES_CAP] {
                    for call in [0, 1_000, 100_000, MAX_COMMIT_CALL_BYTES_CAP] {
                        let context = format!("ring {ring} record {record} call {call}");
                        let genesis = create_genesis_config(1_000_000 * LAMPORTS_PER_SOL);
                        let bank = Bank::new_for_tests(&genesis.genesis_config);
                        let target =
                            account(1_000 * LAMPORTS_PER_SOL, &vec![0xA5; data_len], &program);
                        let keys = matches
                            .iter()
                            .map(|_| Pubkey::new_unique())
                            .collect::<Vec<_>>();
                        for key in &keys {
                            bank.store_account(key, &target);
                        }
                        let mut to = (0..CALL).map(|_| Pubkey::new_unique()).collect::<Vec<_>>();
                        for (position, key) in matches.iter().zip(&keys) {
                            to[*position] = *key;
                        }
                        let transfers = to
                            .iter()
                            .map(|to| {
                                let payer = funded(&bank, 10 * LAMPORTS_PER_SOL);
                                let blockhash = bank.last_blockhash();
                                system_transaction::transfer(
                                    &payer,
                                    to,
                                    LAMPORTS_PER_SOL,
                                    blockhash,
                                )
                            })
                            .collect();
                        let mut feed = Feed::start_in(
                            HostMode::Windowed,
                            |config| {
                                config.layout.feed_ring_bytes = ring;
                                config.limits = Limits {
                                    max_account_bytes: MAX_ACCOUNT_BYTES_CAP,
                                    max_record_bytes: record,
                                    max_commit_call_bytes: call,
                                };
                            },
                            0,
                            u32::MAX,
                            &[],
                            &keys,
                        );
                        let max_body = feed.host.max_feed_body();
                        let before = feed.host.status().totals;
                        assert_eq!(commit(&bank, transfers), [true; CALL], "{context}");
                        let payloads = feed.commits(keys.len());
                        let after = feed.host.status().totals;
                        assert_eq!(
                            after.tx_commit_plan_fallback_calls,
                            before.tx_commit_plan_fallback_calls + 1,
                            "{context}: the oversized route"
                        );
                        let charged = after.call_bytes - before.call_bytes;
                        let floors = 160 * keys.len() as u64;
                        assert!(
                            charged <= u64::from(call).max(floors),
                            "{context}: {charged}"
                        );
                        // The first match has the call's cap nearly to
                        // itself, and more data than a record of the
                        // smallest ring takes.
                        if ring == 4096 && call == MAX_COMMIT_CALL_BYTES_CAP && record >= 1_000 {
                            assert_eq!(payloads[0].len(), max_body, "{context}");
                        }
                        let first = tx_commit(&payloads[0]).fixed.prefix.commit_seq;
                        for (payload, number) in payloads.iter().zip(first..) {
                            assert!(payload.len() <= max_body, "{context}");
                            let record = tx_commit(payload);
                            assert_eq!(record.fixed.prefix.commit_seq, number, "{context}");
                        }
                        feed.finish();
                    }
                }
            }
        },
    );
}
