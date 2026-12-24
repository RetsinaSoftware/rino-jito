//! Feed-only end-to-end checks at real core entry points, each in a child
//! process of this test binary (`--exact` on its own name, selected by
//! `MEV_E2E_TEST_CHILD`) so the process-global installation is its own:
//!
//! - two conflicting replay transactions through the real unified scheduler
//!   (two handler threads) on a real Bank, read back from every claimed
//!   pool ring and resolved by the per-bank `commit_seq`;
//! - `BANK_STATUS` on ring 0 through a real `MevService` (no socket before
//!   `start_accepting`, the WP1 Welcome identity and descriptors, the fields
//!   of the selected Bank, cleanup on drop);
//! - `GetBanks` and `GetAccounts` through a real `MevService`, answered
//!   from real bank forks on the query-response ring.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use {
    super::{MevConfig, MevService, test_fixture as common},
    common::{
        Item, Runner, TestDir, attach_global, config, drain, layout, start, wait_record, wait_until,
    },
    mev_api::{
        layout::{
            FIRST_POOL_RING, KIND_GET_ACCOUNTS, KIND_GET_BANKS, KIND_GET_CHANGED_ACCOUNTS,
            RING_STATUS,
        },
        shm::RunnerRing,
        wire::{
            BankStatus, BanksReplyView, CHANGED_BANK, CHANGED_GONE, CHANGED_NOT_FROZEN,
            ChangedReplyView, ChangedScope, FeedRecord, Framing, GetAccounts, GetBanks,
            GetChangedAccounts, KIND_BANK_STATUS, KIND_BANKS_REPLY, KIND_CHANGED_REPLY,
            KIND_QUERY_REPLY, KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT,
            LeaderState as WireLeaderState, QueryReplyView, REPLY_BANK_NOT_FOUND,
            REPLY_CLOSED_NOT_LISTED, REPLY_FROZEN, REPLY_LIVE, REPLY_MORE, SUB_FULL_WRITE_SET,
            TX_ORIGIN_MASK, encode_get_accounts, encode_get_changed_accounts,
        },
    },
    solana_account::AccountSharedData,
    solana_leader_schedule::SlotLeader,
    solana_poh::poh_recorder::SharedLeaderState,
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank::Bank,
        bank_forks::BankForks,
        genesis_utils::{GenesisConfigInfo, create_genesis_config},
        installed_scheduler_pool::{BankWithScheduler, InstalledSchedulerPool, SchedulingContext},
    },
    solana_runtime_transaction::runtime_transaction::ReplayTransaction,
    solana_signer::Signer,
    solana_system_transaction as system_transaction,
    solana_unified_scheduler_pool::DefaultSchedulerPool,
    std::{
        path::Path,
        process::Command,
        sync::{Arc, atomic::AtomicBool},
        thread,
        time::Duration,
    },
};

const CHILD: &str = "MEV_E2E_TEST_CHILD";

/// Runs `body` in a child process of this test binary that runs only the
/// test `path` (its full test path); in the parent, checks the child
/// succeeded. Inside another test's child, does nothing.
pub(crate) fn isolated_at(path: &str, body: impl FnOnce()) {
    match std::env::var(CHILD) {
        Ok(child) if child == path => body(),
        Ok(_) => {}
        Err(_) => {
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", path, "--nocapture", "--test-threads=1"])
                .env(CHILD, path)
                .status()
                .unwrap();
            assert!(status.success(), "{path} failed in its child: {status}");
        }
    }
}

fn isolated(name: &str, body: impl FnOnce()) {
    isolated_at(&format!("mev::e2e_tests::{name}"), body);
}

/// Every record of `kind` now in `rings`, consumed in reverse ring order.
pub(crate) fn take_records(rings: &mut [RunnerRing], kind: u16) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    for ring in rings.iter_mut().rev() {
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
    found
}

/// The installed host and an attached runner subscribed to `accounts`, with
/// every pool ring claimed.
pub(crate) fn feed(accounts: &[Pubkey]) -> (TestDir, Arc<mev_host::Host>, Runner, Vec<RunnerRing>) {
    let dir = TestDir::new();
    let host = start(config(&dir));
    mev_host::install(&host);
    let mut runner = attach_global(&host, &dir.socket());
    let mut events = runner.ring(mev_api::layout::RING_EVENTS);
    let pools = (FIRST_POOL_RING..layout().feed_ring_count)
        .map(|ring_id| runner.ring(ring_id))
        .collect();
    let accounts = accounts.iter().map(Pubkey::to_bytes).collect::<Vec<_>>();
    runner.subscribe_with(1, SUB_FULL_WRITE_SET, u32::MAX, &[], &accounts);
    wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
    (dir, host, runner, pools)
}

/// Two transfers to the same key, scheduled as tasks 0 and 1 on a real
/// unified scheduler with two handler threads: the scheduler serialises
/// them on the shared key in task order. Every claimed pool ring is read in
/// reverse order; sorted by `commit_seq`, the records are task 0 then task
/// 1, with the key's intermediate and final states, `tx_index` equal to the
/// task id (replay's per-transaction index) and the replay origin (0: the
/// scheduler's handler threads register no other).
#[test]
fn replay_conflicts_through_the_unified_scheduler() {
    isolated("replay_conflicts_through_the_unified_scheduler", || {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(1_000_000_000);
        let shared = Pubkey::new_unique();
        let (_dir, host, _runner, mut pools) = feed(&[shared]);
        let bank = Bank::new_for_tests(&genesis_config);
        let forks = BankForks::new_rw_arc(bank);
        let bank = forks.read().unwrap().root_bank();
        bank.set_fork_graph_in_program_cache(Arc::downgrade(&forks));
        let payers = [
            solana_keypair::Keypair::new(),
            solana_keypair::Keypair::new(),
        ];
        for payer in &payers {
            bank.transfer(10_000_000, &mint_keypair, &payer.pubkey())
                .unwrap();
        }
        take_records(&mut pools, KIND_TX_COMMIT);
        let txs = [(0, 3_000_000), (1, 5_000_000)].map(|(payer, lamports)| {
            system_transaction::transfer(&payers[payer], &shared, lamports, genesis_config.hash())
        });

        let pool = DefaultSchedulerPool::new(Some(2), None, None, None, None, None);
        let scheduler = pool
            .take_scheduler(SchedulingContext::new(bank.clone()))
            .unwrap();
        for (task_id, tx) in txs.iter().enumerate() {
            scheduler
                .schedule_execution(ReplayTransaction::from(tx.clone()), task_id as _)
                .unwrap();
        }
        let bank = BankWithScheduler::new(bank, Some(scheduler));
        let (result, _) = bank.wait_for_completed_scheduler().unwrap();
        result.unwrap();
        assert_eq!(bank.get_balance(&shared), 8_000_000);

        let mut payloads = Vec::new();
        wait_until("both commits", || {
            payloads.extend(take_records(&mut pools, KIND_TX_COMMIT));
            payloads.len() >= 2
        });
        thread::sleep(Duration::from_millis(20));
        payloads.extend(take_records(&mut pools, KIND_TX_COMMIT));
        assert_eq!(payloads.len(), 2);
        let mut commits = payloads
            .iter()
            .map(
                |payload| match FeedRecord::parse_exact(KIND_TX_COMMIT, payload).unwrap() {
                    FeedRecord::TxCommit(view) => view,
                    _ => unreachable!(),
                },
            )
            .collect::<Vec<_>>();
        commits.sort_by_key(|view| view.fixed.prefix.commit_seq);
        assert_eq!(
            commits[1].fixed.prefix.commit_seq,
            commits[0].fixed.prefix.commit_seq + 1
        );
        for ((task_id, view), (tx, balance)) in commits
            .iter()
            .enumerate()
            .zip(txs.iter().zip([3_000_000, 8_000_000]))
        {
            assert_eq!(&view.fixed.signature[..], tx.signatures[0].as_ref());
            assert_eq!(u64::from(view.fixed.tx_index), task_id as u64);
            assert_eq!(
                u64::from(view.fixed.tx_flags & TX_ORIGIN_MASK),
                u64::from(crate::mev::ORIGIN_REPLAY),
                "replay origin"
            );
            assert_eq!(view.fixed.prefix.bank_id, u64::from(bank.bank_id()));
            let write = view
                .writes()
                .find(|write| write.fixed.pubkey == shared.to_bytes())
                .unwrap();
            assert_eq!(write.fixed.lamports, balance);
        }
        mev_host::uninstall();
        host.shutdown();
    });
}

/// A funded bank in bank forks for a scheduler run, and its mint.
fn scheduler_bank() -> (
    Arc<Bank>,
    Arc<std::sync::RwLock<BankForks>>,
    solana_keypair::Keypair,
) {
    let GenesisConfigInfo {
        genesis_config,
        mint_keypair,
        ..
    } = create_genesis_config(1_000_000_000);
    let forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis_config));
    let bank = forks.read().unwrap().root_bank();
    bank.set_fork_graph_in_program_cache(Arc::downgrade(&forks));
    (bank, forks, mint_keypair)
}

/// Runs one transfer from `mint` to `to` as task 0 on `pool`'s scheduler.
fn replay_one(
    pool: &DefaultSchedulerPool,
    bank: &Arc<Bank>,
    mint: &solana_keypair::Keypair,
    to: &Pubkey,
) {
    let tx = system_transaction::transfer(mint, to, 3_000_000, bank.last_blockhash());
    let scheduler = pool
        .take_scheduler(SchedulingContext::new(bank.clone()))
        .unwrap();
    scheduler
        .schedule_execution(ReplayTransaction::from(tx), 0)
        .unwrap();
    let bank = BankWithScheduler::new(bank.clone(), Some(scheduler));
    let (result, _) = bank.wait_for_completed_scheduler().unwrap();
    result.unwrap();
    assert_eq!(bank.get_balance(to), 3_000_000);
}

/// Design 21.5, warm: with the feature configured and a session attached,
/// each of a new scheduler's two real handler threads creates its
/// publisher at thread entry, before its task loop: two more statistics
/// slots are held before any task is scheduled, and no pool ring is
/// claimed for it (a ring is claimed only by a publish). The first replayed
/// commit is then published with the replay origin, as in
/// `replay_conflicts_through_the_unified_scheduler`.
#[test]
fn scheduler_handlers_warm_their_publishers_at_thread_entry() {
    isolated(
        "scheduler_handlers_warm_their_publishers_at_thread_entry",
        || {
            let shared = Pubkey::new_unique();
            let (_dir, host, _runner, mut pools) = feed(&[shared]);
            let (bank, _forks, mint) = scheduler_bank();
            // This test thread's own publisher, if any, is already counted.
            let before = host.stat_slots_in_use();
            let claimed = host.status().pool_rings_claimed;

            let pool = DefaultSchedulerPool::new(Some(2), None, None, None, None, None);
            let scheduler = pool
                .take_scheduler(SchedulingContext::new(bank.clone()))
                .unwrap();
            wait_until("both handlers warmed", || {
                host.stat_slots_in_use() == before + 2
            });
            thread::sleep(Duration::from_millis(20));
            assert_eq!(host.stat_slots_in_use(), before + 2, "one per handler");
            assert_eq!(host.status().pool_rings_claimed, claimed, "no ring yet");
            assert!(take_records(&mut pools, KIND_TX_COMMIT).is_empty());

            let tx = system_transaction::transfer(&mint, &shared, 3_000_000, bank.last_blockhash());
            scheduler
                .schedule_execution(ReplayTransaction::from(tx.clone()), 0)
                .unwrap();
            let bank = BankWithScheduler::new(bank, Some(scheduler));
            let (result, _) = bank.wait_for_completed_scheduler().unwrap();
            result.unwrap();
            let mut payloads = Vec::new();
            wait_until("the commit", || {
                payloads.extend(take_records(&mut pools, KIND_TX_COMMIT));
                !payloads.is_empty()
            });
            assert_eq!(payloads.len(), 1);
            let FeedRecord::TxCommit(view) =
                FeedRecord::parse_exact(KIND_TX_COMMIT, &payloads[0]).unwrap()
            else {
                unreachable!()
            };
            assert_eq!(&view.fixed.signature[..], tx.signatures[0].as_ref());
            assert_eq!(
                u64::from(view.fixed.tx_flags & TX_ORIGIN_MASK),
                u64::from(crate::mev::ORIGIN_REPLAY)
            );
            assert_eq!(host.status().pool_rings_claimed, claimed + 1);
            assert_eq!(host.stat_slots_in_use(), before + 2);
            drop(bank);
            drop(pool);
            mev_host::uninstall();
            host.shutdown();
        },
    );
}

/// Design 21.5, off: without the feature configured (a host exists but is
/// not installed), the real handler threads create no publisher at entry
/// or after replaying a transaction: no statistics slot and no ring.
#[test]
fn scheduler_handlers_do_nothing_when_unconfigured() {
    isolated("scheduler_handlers_do_nothing_when_unconfigured", || {
        let dir = TestDir::new();
        let host = start(config(&dir));
        assert!(!mev_host::configured());
        let (bank, _forks, mint) = scheduler_bank();
        let pool = DefaultSchedulerPool::new(Some(2), None, None, None, None, None);
        replay_one(&pool, &bank, &mint, &Pubkey::new_unique());
        thread::sleep(Duration::from_millis(20));
        assert!(!mev_host::configured());
        assert_eq!(host.stat_slots_in_use(), 0);
        assert_eq!(host.status().pool_rings_claimed, 0);
        drop(pool);
        host.shutdown();
    });
}

fn prepare(socket: &Path) -> MevService {
    MevService::prepare(
        &MevConfig {
            feed_rings: Some(6),
            feed_ring_bytes: 65_536,
            ..MevConfig::new(socket.to_path_buf())
        },
        &crate::mev::PublisherThreads {
            block_production_workers: 4,
            scheduler_bindings: false,
            scheduler_handler_threads: 2,
        },
        Arc::default(),
        Arc::new(|| [7; 32]),
        0x4D56,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap()
}

/// The newest `BANK_STATUS` on ring 0 naming `bank_id`, waiting for it.
fn bank_status(ring: &mut RunnerRing, bank_id: u64) -> BankStatus {
    let mut found = None;
    wait_until("BANK_STATUS of the bank", || {
        for item in drain(ring) {
            if let Item::Record { kind, payload, .. } = item
                && kind == KIND_BANK_STATUS
                && let FeedRecord::BankStatus(status) =
                    FeedRecord::parse_exact(KIND_BANK_STATUS, &payload).unwrap()
                && status.prefix.bank_id == bank_id
            {
                found = Some(status);
            }
        }
        found.is_some()
    });
    found.unwrap()
}

fn assert_status(status: &BankStatus, bank: &Bank, root: &Bank, leader: WireLeaderState) {
    assert_eq!(status.prefix.slot, bank.slot());
    assert_eq!(status.prefix.bank_id, u64::from(bank.bank_id()));
    assert_eq!(status.leader(), Some(leader));
    assert_eq!(status.parent_slot, bank.parent_slot());
    assert_eq!(status.block_height, bank.block_height());
    assert_eq!(status.last_blockhash, bank.last_blockhash().to_bytes());
    assert_eq!(status.root_slot, root.slot());
    assert_eq!(status.tick_height, bank.tick_height());
    assert_eq!(status.max_tick_height, bank.max_tick_height());
}

/// The real service entry: prepared with no socket until `start_accepting`;
/// the Welcome carries the identity source's key, the shred version and both descriptors (the
/// fixture attaches V and R from them); ring 0 then carries `BANK_STATUS`
/// for the forks' working bank, a tick on it and a same-slot leader
/// replacement by its own id; dropping the service removes the socket and
/// the installation.
#[test]
fn service_publishes_bank_status_of_the_selected_bank() {
    isolated("service_publishes_bank_status_of_the_selected_bank", || {
        let dir = TestDir::new();
        let socket = dir.socket();
        let service = prepare(&socket);
        assert!(!socket.exists(), "no socket before start_accepting");

        let genesis = create_genesis_config(1_000_000_000);
        let forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis.genesis_config));
        let bank0 = forks.read().unwrap().root_bank();
        let bank1 = Bank::new_from_parent(Arc::clone(&bank0), SlotLeader::default(), 1);
        let bank1 = forks
            .write()
            .unwrap()
            .insert(bank1)
            .clone_without_scheduler();
        let mut leader = SharedLeaderState::new(0, None, Some((4, 7)));
        service.set_status_source(leader.clone(), forks.read().unwrap().sharable_banks());
        service.start_accepting().unwrap();
        assert!(socket.exists());

        let runner = attach_global(service.host(), &socket);
        assert_eq!(runner.identity, [7; 32]);
        // The shred version the validator was prepared with (protocol 1.3).
        assert_eq!(runner.shred_version, 0x4D56);
        let mut ring0 = runner.ring(RING_STATUS);
        let status = bank_status(&mut ring0, u64::from(bank1.bank_id()));
        assert_status(&status, &bank1, &bank0, WireLeaderState::NotLeader);
        assert_eq!((status.next_leader_slot, status.leader_range_end), (4, 7));

        bank1.register_unique_recent_blockhash_for_test();
        bank1.register_default_tick_for_test();
        wait_until("the tick", || {
            bank_status(&mut ring0, u64::from(bank1.bank_id())).tick_height == bank1.tick_height()
        });

        // Same-slot leader banks: each named by its own id.
        for _ in 0..2 {
            let leader_bank = Arc::new(Bank::new_from_parent(
                Arc::clone(&bank1),
                SlotLeader::default(),
                2,
            ));
            leader.store(Arc::new(solana_poh::poh_recorder::LeaderState::new(
                Some(Arc::clone(&leader_bank)),
                0,
                None,
                Some((2, 5)),
            )));
            let status = bank_status(&mut ring0, u64::from(leader_bank.bank_id()));
            assert_status(
                &status,
                &leader_bank,
                &bank0,
                WireLeaderState::LeaderBankActive,
            );
        }

        drop(runner);
        drop(service);
        assert!(!mev_host::configured());
        wait_until("the socket removed", || !socket.exists());
    });
}

/// The real service entry for the query channel: `start_queries` gives
/// `mevQuery` the bank forks; `GetBanks` lists them with the root, and
/// `GetAccounts` reads accounts as of the bank it names, by slot and bank
/// id: a frozen bank, a live one, the root, and a bank that does not exist.
#[test]
fn service_answers_queries_from_the_bank_forks() {
    isolated("service_answers_queries_from_the_bank_forks", || {
        let dir = TestDir::new();
        let socket = dir.socket();
        let service = prepare(&socket);

        let genesis = create_genesis_config(1_000_000_000);
        let forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis.genesis_config));
        let bank0 = forks.read().unwrap().root_bank();
        let insert = |bank: Bank| {
            forks
                .write()
                .unwrap()
                .insert(bank)
                .clone_without_scheduler()
        };
        let (key, owner, absent) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let account = |lamports: u64, byte: u8| {
            let mut account = AccountSharedData::new(lamports, 64, &owner);
            account.set_data_from_slice(&[byte; 64]);
            account
        };
        // The account does not exist in the root, is written in slot 1 and
        // rewritten in slot 2, which stays unfrozen.
        let bank1 = insert(Bank::new_from_parent(
            Arc::clone(&bank0),
            SlotLeader::default(),
            1,
        ));
        bank1.store_account(&key, &account(100, 1));
        bank1.freeze();
        let bank2 = insert(Bank::new_from_parent(
            Arc::clone(&bank1),
            SlotLeader::default(),
            2,
        ));
        bank2.store_account(&key, &account(200, 2));
        let id = |bank: &Bank| u64::from(bank.bank_id());

        service.set_status_source(
            SharedLeaderState::new(0, None, None),
            forks.read().unwrap().sharable_banks(),
        );
        service.start_queries(Arc::clone(&forks)).unwrap();
        service.start_accepting().unwrap();
        let runner = attach_global(service.host(), &socket);
        let mut requests = runner.regions.take_query_req_producer().unwrap();
        // Six feed rings: the query-response ring is ring 6.
        let mut replies = runner.ring(6);

        let mut body = [0u8; GetBanks::SIZE];
        GetBanks {
            query_id: 1,
            generation: runner.generation,
        }
        .encode(&mut body)
        .unwrap();
        requests.publish(KIND_GET_BANKS, 0, &body).unwrap();
        let reply = wait_record(&mut replies, KIND_BANKS_REPLY);
        let view = BanksReplyView::parse(&reply, Framing::RingPayload).unwrap();
        assert_eq!(view.fixed.query_id, 1);
        assert_eq!(view.fixed.reply_flags, 0);
        assert_eq!(
            (view.fixed.root_slot, view.fixed.root_bank_id),
            (0, id(&bank0))
        );
        let mut listed: Vec<_> = view
            .banks()
            .map(|bank| {
                (
                    (bank.slot, bank.bank_id),
                    (bank.parent_slot, bank.parent_bank_id),
                    bank.frozen(),
                )
            })
            .collect();
        listed.sort_unstable();
        assert_eq!(
            listed,
            [
                // The root this validator started from names itself.
                ((0, id(&bank0)), (0, id(&bank0)), true),
                ((1, id(&bank1)), (0, id(&bank0)), true),
                ((2, id(&bank2)), (1, id(&bank1)), false),
            ]
        );

        // One reply record each: (lamports, first data byte) of the key if
        // it exists, and whether the absent key is reported missing.
        let mut ask = |query_id: u64, bank: (u64, u64)| {
            let mut body = [0u8; 256];
            let fixed = GetAccounts {
                query_id,
                generation: runner.generation,
                bank_slot: bank.0,
                bank_id: bank.1,
                ..GetAccounts::ZERO
            };
            let keys = [key.to_bytes(), absent.to_bytes()];
            let len = encode_get_accounts(&mut body, &fixed, &keys).unwrap();
            requests
                .publish(KIND_GET_ACCOUNTS, 0, &body[..len])
                .unwrap();
            let reply = wait_record(&mut replies, KIND_QUERY_REPLY);
            let view = QueryReplyView::parse(&reply, Framing::RingPayload).unwrap();
            assert_eq!(view.fixed.query_id, query_id);
            let accounts: Vec<_> = view
                .accounts()
                .map(|account| {
                    let fixed = account.fixed;
                    assert_eq!(fixed.missing(), account.data().is_empty());
                    (!fixed.missing()).then(|| {
                        assert_eq!(fixed.owner, owner.to_bytes());
                        assert_eq!(account.data().len(), 64);
                        (fixed.pubkey, fixed.lamports, account.data()[0])
                    })
                })
                .collect();
            (
                view.fixed.reply_flags,
                (view.fixed.prefix.slot, view.fixed.prefix.bank_id),
                accounts,
            )
        };

        // As of the frozen bank of slot 1: the first version; the other key
        // is missing.
        assert_eq!(
            ask(2, (1, id(&bank1))),
            (
                REPLY_FROZEN,
                (1, id(&bank1)),
                vec![Some((key.to_bytes(), 100, 1)), None]
            )
        );
        // As of the unfrozen bank of slot 2: the rewrite.
        assert_eq!(
            ask(3, (2, id(&bank2))),
            (
                REPLY_LIVE,
                (2, id(&bank2)),
                vec![Some((key.to_bytes(), 200, 2)), None]
            )
        );
        // Slot 0 with bank id 0 is the root, where the account is not yet.
        assert_eq!(
            ask(4, (0, 0)),
            (REPLY_FROZEN, (0, id(&bank0)), vec![None, None])
        );
        // Slot 1 exists, but not with this bank id.
        assert_eq!(
            ask(5, (1, id(&bank2))),
            (REPLY_BANK_NOT_FOUND, (1, id(&bank2)), vec![])
        );

        // `GetChangedAccounts` (pool cache phase, B2), answered from the
        // banks' slot caches: every record of a reply as (bank, bank
        // flags, accounts as (key, lamports, data length)).
        let mut changed = |query_id: u64, scope: ChangedScope| {
            let mut body = [0u8; 256];
            let fixed = GetChangedAccounts::new(query_id, runner.generation, scope);
            let len = encode_get_changed_accounts(&mut body, &fixed, &[owner.to_bytes()]).unwrap();
            requests
                .publish(KIND_GET_CHANGED_ACCOUNTS, 0, &body[..len])
                .unwrap();
            // Every record of the reply, however many arrive at once.
            let mut records = Vec::new();
            let mut done = false;
            wait_until("the reply", || {
                for item in drain(&mut replies) {
                    let Item::Record { kind, payload, .. } = item else {
                        panic!("a loss on the query-response ring");
                    };
                    assert_eq!(kind, KIND_CHANGED_REPLY);
                    assert!(!done, "a record after the last");
                    let view = ChangedReplyView::parse(&payload, Framing::RingPayload).unwrap();
                    let fixed = view.fixed;
                    assert_eq!(fixed.query_id, query_id);
                    assert_eq!((fixed.root_slot, fixed.root_bank_id), (0, id(&bank0)));
                    assert_eq!(
                        fixed.reply_flags & !REPLY_MORE,
                        REPLY_CLOSED_NOT_LISTED,
                        "{fixed:?}"
                    );
                    let accounts: Vec<_> = view
                        .accounts()
                        .map(|account| {
                            assert_eq!(account.owner, owner.to_bytes());
                            (account.pubkey, account.lamports, account.data_len)
                        })
                        .collect();
                    records.push((fixed.bank(), fixed.bank_flags, accounts));
                    done = !fixed.more();
                }
                done
            });
            records
        };
        // Above slot 0: slot 1 with what it stored for the owner (not the
        // sysvars it stored too), and slot 2, which still stores.
        assert_eq!(
            changed(6, ChangedScope::FromSlot(0)),
            [
                (
                    Some((1, id(&bank1))),
                    CHANGED_BANK,
                    vec![(key.to_bytes(), 100, 64)]
                ),
                (
                    Some((2, id(&bank2))),
                    CHANGED_BANK | CHANGED_NOT_FROZEN,
                    vec![]
                ),
            ]
        );
        // Slot 2 by id once it is frozen, and a bank that does not exist.
        bank2.freeze();
        let by_id = |bank: &Bank, slot: u64| ChangedScope::Bank {
            slot,
            bank_id: id(bank),
        };
        assert_eq!(
            changed(7, by_id(&bank2, 2)),
            [(
                Some((2, id(&bank2))),
                CHANGED_BANK,
                vec![(key.to_bytes(), 200, 64)]
            )]
        );
        assert_eq!(
            changed(8, by_id(&bank2, 1)),
            [(Some((1, id(&bank2))), CHANGED_BANK | CHANGED_GONE, vec![])]
        );
        // Nothing above the highest slot: one record without a bank.
        assert_eq!(changed(9, ChangedScope::FromSlot(2)), [(None, 0, vec![])]);
        // Item h: the counters are in `mevStatus`.
        let status = super::admin_status();
        assert_eq!(
            (
                status.query_get_banks,
                status.query_get_accounts,
                status.query_get_changed_accounts,
                status.query_changed_accounts,
                status.query_bank_not_found,
                status.query_not_available,
            ),
            (1, 4, 4, 2, 1, 0)
        );
        assert!(status.query_records >= 10, "{status:?}");

        let totals = service.host().query_totals();
        assert_eq!((totals.get_banks, totals.get_accounts), (1, 4));
        assert_eq!(
            (totals.get_changed_accounts, totals.changed_accounts),
            (4, 2)
        );
        assert_eq!(
            (totals.aborted, totals.bank_passed, totals.faults),
            (0, 0, 0)
        );
        assert_eq!(totals.bank_not_found, 1);

        drop(runner);
        drop(service);
        // `mevQuery` has ended and released the bank forks.
        assert_eq!(Arc::strong_count(&forks), 1);
        assert!(!mev_host::configured());
    });
}
