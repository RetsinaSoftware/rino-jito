//! Comprehensive tests for `ValidatorInjectSource` and `MevService::start_inject`
//! against real `Bank`, `BankForks`, `Consumer`, `BundleAccountLocker`,
//! `TransactionRecorder`, `SharedLeaderState`, and `BamConnectionState`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use {
    super::{
        MevConfig, MevService, ORIGIN_MEV_INJECT, PublisherThreads, ValidatorInjectDeps,
        ValidatorInjectSource,
        e2e_tests::{isolated_at, take_records},
        test_fixture as common,
    },
    crate::{
        bam_dependencies::BamConnectionState,
        bundle_stage::bundle_account_locker::BundleAccountLocker,
    },
    ahash::HashSet as AHashSet,
    arc_swap::ArcSwap,
    crossbeam_channel::unbounded,
    mev_api::{
        access::Load32,
        layout::{FIRST_POOL_RING, KIND_INJECT_REQUEST, RING_EVENTS, RING_INJECT_RESULTS},
        park::WakeWord,
        wire::{
            FeedRecord, Framing, InjectRequest, InjectResult, KIND_INJECT_RESULT,
            KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT, REQ_ALL_OR_NOTHING, REQ_REQUIRE_TRIGGER,
            RequestStatus, SUB_FULL_WRITE_SET, TX_ORIGIN_MASK, TxStatus, encode_inject_request,
        },
    },
    mev_host::InjectSource,
    solana_hash::Hash,
    solana_instruction::Instruction,
    solana_keypair::Keypair,
    solana_leader_schedule::SlotLeader,
    solana_ledger::genesis_utils::{
        GenesisConfigInfo, bootstrap_validator_stake_lamports, create_genesis_config_with_leader,
    },
    solana_message::{AddressLookupTableAccount, VersionedMessage, v0},
    solana_poh::{
        poh_recorder::{LeaderState, SharedLeaderState},
        record_channels::{RecordReceiver, record_channels},
        transaction_recorder::TransactionRecorder,
    },
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank::Bank, bank_forks::BankForks, prioritization_fee_cache::PrioritizationFeeCache,
    },
    solana_signature::Signature,
    solana_signer::Signer,
    solana_system_interface::instruction as system_instruction,
    solana_system_transaction::transfer,
    solana_transaction::{Transaction, versioned::VersionedTransaction},
    std::{
        sync::{
            Arc, RwLock,
            atomic::{AtomicBool, AtomicU8, Ordering},
        },
        thread,
        time::{Duration, Instant},
    },
};

struct Harness {
    dir: common::TestDir,
    service: MevService,
    runner: common::Runner,
    prod: mev_api::shm::InboundProducer,
    res_ring: mev_api::shm::RunnerRing,
    pools: Vec<mev_api::shm::RunnerRing>,
    _forks: Arc<RwLock<BankForks>>,
    bank: Arc<Bank>,
    leader: SharedLeaderState,
    record_receiver: RecordReceiver,
    locker: BundleAccountLocker,
    bam_enabled: Arc<AtomicU8>,
    mint: Keypair,
    tip_program: Pubkey,
    next_req_id: u64,
}

impl Harness {
    fn new(inject_enabled: bool, max_injects_per_slot: u32) -> Self {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config_with_leader(
            100_000_000_000,
            &Pubkey::new_unique(),
            bootstrap_validator_stake_lamports(),
        );
        let bank0 = Bank::new_for_tests(&genesis_config);
        let forks = BankForks::new_rw_arc(bank0);
        let bank0 = forks.read().unwrap().root_bank();
        let bank1 = Bank::new_from_parent(Arc::clone(&bank0), SlotLeader::default(), 1);
        let bank = forks
            .write()
            .unwrap()
            .insert(bank1)
            .clone_without_scheduler();
        let sharable_banks = forks.read().unwrap().sharable_banks();

        let mut leader = SharedLeaderState::new(0, None, None);
        leader.store(Arc::new(LeaderState::new(
            Some(Arc::clone(&bank)),
            0,
            None,
            Some((1, 4)),
        )));

        let (record_sender, mut record_receiver) = record_channels(true);
        record_receiver.restart(bank.bank_id());
        let (replay_vote_sender, _replay_votes) = unbounded();
        let locker = BundleAccountLocker::default();
        let bam_enabled = Arc::new(AtomicU8::new(BamConnectionState::Disconnected as u8));
        let bam_url = Arc::new(ArcSwap::from_pointee(None));
        let tip_program = Pubkey::new_unique();
        let mut blacklisted = AHashSet::default();
        blacklisted.insert(tip_program);

        let dir = common::TestDir::new();
        let mut cfg = MevConfig::new(dir.socket());
        cfg.inject = inject_enabled;
        cfg.max_injects_per_slot = max_injects_per_slot;
        cfg.feed_rings = Some(8);
        cfg.feed_ring_bytes = 65_536;
        cfg.max_record_bytes = 4096;
        let threads = PublisherThreads {
            block_production_workers: 1,
            scheduler_bindings: false,
            scheduler_handler_threads: 1,
        };
        let service = MevService::prepare(
            &cfg,
            &threads,
            Arc::clone(&bam_url),
            Arc::new(|| [7u8; 32]),
            1,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        service.set_status_source(leader.clone(), sharable_banks.clone());
        let deps = inject_enabled.then(|| ValidatorInjectDeps {
            leader_state: leader.clone(),
            sharable_banks,
            transaction_recorder: TransactionRecorder::new(record_sender),
            transaction_status_sender: None,
            replay_vote_sender,
            prioritization_fee_cache: Some(Arc::new(PrioritizationFeeCache::new(0))),
            log_messages_bytes_limit: None,
            bundle_account_locker: locker.clone(),
            bam_enabled: Arc::clone(&bam_enabled),
            bam_url: Arc::clone(&bam_url),
            blacklisted_accounts: Arc::new(blacklisted),
        });
        service.start_inject(deps).unwrap();
        service.start_accepting().unwrap();

        let runner = common::attach_global(service.host(), &dir.socket());
        let prod = runner.regions.take_inject_producer().unwrap();
        let res_ring = runner.ring(RING_INJECT_RESULTS);
        let pools = (FIRST_POOL_RING..8).map(|id| runner.ring(id)).collect();

        Self {
            dir,
            service,
            runner,
            prod,
            res_ring,
            pools,
            _forks: forks,
            bank,
            leader,
            record_receiver,
            locker,
            bam_enabled,
            mint: mint_keypair,
            tip_program,
            next_req_id: 1,
        }
    }

    fn subscribe_accounts(&mut self, accounts: &[Pubkey]) {
        let mut events = self.runner.ring(RING_EVENTS);
        let keys: Vec<[u8; 32]> = accounts.iter().map(Pubkey::to_bytes).collect();
        self.runner
            .subscribe_with(1, SUB_FULL_WRITE_SET, u32::MAX, &[], &keys);
        common::wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
    }

    fn next_req(&mut self) -> InjectRequest {
        let id = self.next_req_id;
        self.next_req_id += 1;
        InjectRequest {
            request_id: id,
            generation: self.runner.generation,
            target_slot: self.bank.slot(),
            target_bank_id: u64::from(self.bank.bank_id()),
            ..InjectRequest::ZERO
        }
    }

    fn send(&mut self, req: &InjectRequest, txs: &[&[u8]]) -> InjectResult {
        let mut buf = vec![0u8; 8192];
        let len = encode_inject_request(&mut buf, req, txs).unwrap();
        self.prod
            .publish(KIND_INJECT_REQUEST, 0, &buf[..len])
            .unwrap();
        if self.runner.control.inject_parked.load_seq_cst() != 0 {
            self.runner.control.inject_wake.bump();
            let _ = self.runner.control.inject_wake.wake(1);
        }
        self.recv_result()
    }

    fn send_raw(&mut self, payload: &[u8]) -> InjectResult {
        self.prod.publish(KIND_INJECT_REQUEST, 0, payload).unwrap();
        if self.runner.control.inject_parked.load_seq_cst() != 0 {
            self.runner.control.inject_wake.bump();
            let _ = self.runner.control.inject_wake.wake(1);
        }
        self.recv_result()
    }

    fn recv_result(&mut self) -> InjectResult {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(item) = common::drain(&mut self.res_ring).into_iter().next() {
                match item {
                    common::Item::Record { kind, payload, .. } => {
                        assert_eq!(kind, KIND_INJECT_RESULT);
                        return InjectResult::parse(&payload, Framing::RingPayload).unwrap();
                    }
                    common::Item::Loss { lost } => panic!("unexpected loss: {lost}"),
                }
            }
            assert!(
                Instant::now() < deadline,
                "timeout waiting for INJECT_RESULT"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn wire_transfer(&self, from: &Keypair, to: &Pubkey, lamports: u64) -> Vec<u8> {
        let tx =
            VersionedTransaction::from(transfer(from, to, lamports, self.bank.last_blockhash()));
        bincode::serialize(&tx).unwrap()
    }
}

#[test]
fn all_reject_codes_and_execution_semantics() {
    isolated_at(
        "mev::inject_tests::all_reject_codes_and_execution_semantics",
        || {
            let mut h = Harness::new(true, 64);
            let payer = Keypair::new();
            let recipient = Pubkey::new_unique();
            h.bank
                .transfer(10_000_000_000, &h.mint, &payer.pubkey())
                .unwrap();
            h.subscribe_accounts(&[recipient]);

            // 1a. BAD_ENCODING (malformed wire framing).
            let r = h.send_raw(&[0u8; 32]);
            assert_eq!(r.status(), Some(RequestStatus::BadEncoding));

            // 1b. BAD_ENCODING (invalid bincode transaction bytes).
            let req = h.next_req();
            let r = h.send(&req, &[&[0xFF, 0xFE, 0xFD]]);
            assert_eq!(r.status(), Some(RequestStatus::BadEncoding));

            // 2. STALE_GENERATION.
            let mut req = h.next_req();
            req.generation = h.runner.generation + 7;
            let good_tx = h.wire_transfer(&payer, &recipient, 1_000);
            let r = h.send(&req, &[&good_tx]);
            assert_eq!(r.status(), Some(RequestStatus::StaleGeneration));

            // 3. UNSUPPORTED (ALL_OR_NOTHING bit 0).
            let mut req = h.next_req();
            req.req_flags = REQ_ALL_OR_NOTHING;
            let r = h.send(&req, &[&good_tx]);
            assert_eq!(r.status(), Some(RequestStatus::Unsupported));

            // 0. EXECUTED (valid single tx) + verify Origin::MevInject + no-handover record.
            let req = h.next_req();
            let r = h.send(&req, &[&good_tx]);
            assert_eq!(r.status(), Some(RequestStatus::Executed));
            assert_eq!(r.tx(0), Some(TxStatus::CommittedOk));
            assert_eq!(
                (r.prefix.slot, r.prefix.bank_id),
                (h.bank.slot(), u64::from(h.bank.bank_id()))
            );
            assert_eq!(h.bank.get_balance(&recipient), 1_000);

            // Verify recorded entry disabled PoH handover rescheduling.
            let records: Vec<_> = h.record_receiver.drain().collect();
            assert_eq!(records.len(), 1);
            assert!(!records[0].reschedule_on_sad_handover);

            // Verify TX_COMMIT carries ORIGIN_MEV_INJECT (3).
            let mut tx_commits = Vec::new();
            common::wait_until("mevInject TX_COMMIT", || {
                tx_commits.extend(take_records(&mut h.pools, KIND_TX_COMMIT));
                !tx_commits.is_empty()
            });
            let FeedRecord::TxCommit(view) =
                FeedRecord::parse_exact(KIND_TX_COMMIT, &tx_commits[0]).unwrap()
            else {
                unreachable!()
            };
            assert_eq!(view.fixed.tx_flags & TX_ORIGIN_MASK, ORIGIN_MEV_INJECT);

            // 4. DUPLICATE_REQUEST (reusing same request_id).
            let tx2 = h.wire_transfer(&payer, &recipient, 2_000);
            let r = h.send(&req, &[&tx2]);
            assert_eq!(r.status(), Some(RequestStatus::DuplicateRequest));

            // 6. BAM_ACTIVE (defense-in-depth check when BamConnectionState != Disconnected).
            h.bam_enabled
                .store(BamConnectionState::Connected as u8, Ordering::Release);
            let req = h.next_req();
            let r = h.send(&req, &[&tx2]);
            assert_eq!(r.status(), Some(RequestStatus::BamActive));
            h.bam_enabled
                .store(BamConnectionState::Disconnected as u8, Ordering::Release);

            // 7. NOT_LEADER.
            h.leader
                .store(Arc::new(LeaderState::new(None, 0, None, None)));
            let req = h.next_req();
            let r = h.send(&req, &[&tx2]);
            assert_eq!(r.status(), Some(RequestStatus::NotLeader));
            h.leader.store(Arc::new(LeaderState::new(
                Some(Arc::clone(&h.bank)),
                0,
                None,
                Some((1, 4)),
            )));

            // 8. STALE_BANK (wrong slot and wrong bank_id).
            let mut req = h.next_req();
            req.target_slot = h.bank.slot() + 1;
            assert_eq!(
                h.send(&req, &[&tx2]).status(),
                Some(RequestStatus::StaleBank)
            );
            let mut req = h.next_req();
            req.target_bank_id = u64::from(h.bank.bank_id()) + 1;
            assert_eq!(
                h.send(&req, &[&tx2]).status(),
                Some(RequestStatus::StaleBank)
            );

            // 9. DUPLICATE_TX (same message twice in one request).
            let req = h.next_req();
            let r = h.send(&req, &[&tx2, &tx2]);
            assert_eq!(r.status(), Some(RequestStatus::DuplicateTx));

            // 10. SIG_VERIFY (corrupted signature).
            let mut bad_sig_tx = VersionedTransaction::from(transfer(
                &payer,
                &recipient,
                3_000,
                h.bank.last_blockhash(),
            ));
            bad_sig_tx.signatures[0] = Signature::from([1u8; 64]);
            let bad_sig_bytes = bincode::serialize(&bad_sig_tx).unwrap();
            let req = h.next_req();
            let r = h.send(&req, &[&bad_sig_bytes]);
            assert_eq!(r.status(), Some(RequestStatus::SigVerify));

            // 11. SANITIZE (V0 tx referencing non-existent ALT in target bank).
            let fake_alt = AddressLookupTableAccount {
                key: Pubkey::new_unique(),
                addresses: vec![Pubkey::new_unique()],
            };
            let v0_msg = v0::Message::try_compile(
                &payer.pubkey(),
                &[system_instruction::transfer(
                    &payer.pubkey(),
                    &fake_alt.addresses[0],
                    100,
                )],
                &[fake_alt],
                h.bank.last_blockhash(),
            )
            .unwrap();
            let alt_tx =
                VersionedTransaction::try_new(VersionedMessage::V0(v0_msg), &[&payer]).unwrap();
            let alt_bytes = bincode::serialize(&alt_tx).unwrap();
            let req = h.next_req();
            let r = h.send(&req, &[&alt_bytes]);
            assert_eq!(r.status(), Some(RequestStatus::Sanitize));

            // 12. BLACKLISTED (tx touching tip payment program id).
            let tip_ix = Instruction::new_with_bytes(h.tip_program, &[1], vec![]);
            let tip_tx = VersionedTransaction::from(Transaction::new_signed_with_payer(
                &[tip_ix],
                Some(&payer.pubkey()),
                &[&payer],
                h.bank.last_blockhash(),
            ));
            let tip_bytes = bincode::serialize(&tip_tx).unwrap();
            let req = h.next_req();
            let r = h.send(&req, &[&tip_bytes]);
            assert_eq!(r.status(), Some(RequestStatus::Blacklisted));

            // 13. ALREADY_PROCESSED (resending `good_tx` that already committed).
            let req = h.next_req();
            let r = h.send(&req, &[&good_tx]);
            assert_eq!(r.status(), Some(RequestStatus::AlreadyProcessed));

            // 17. TRIGGER_NOT_COMMITTED (REQUIRE_TRIGGER with unknown trigger signature).
            let mut req = h.next_req();
            req.req_flags = REQ_REQUIRE_TRIGGER;
            req.trigger_signature = [9u8; 64];
            let r = h.send(&req, &[&tx2]);
            assert_eq!(r.status(), Some(RequestStatus::TriggerNotCommitted));

            // REQUIRE_TRIGGER with already-committed trigger signature succeeds!
            let trigger_tx: VersionedTransaction = bincode::deserialize(&good_tx).unwrap();
            let mut req = h.next_req();
            req.req_flags = REQ_REQUIRE_TRIGGER;
            req.trigger_signature = trigger_tx.signatures[0].into();
            let r = h.send(&req, &[&tx2]);
            assert_eq!(r.status(), Some(RequestStatus::Executed));
            assert_eq!(r.tx(0), Some(TxStatus::CommittedOk));
            assert_eq!(h.bank.get_balance(&recipient), 3_000);
            let _ = h.record_receiver.drain().count();

            // Multi-tx ordered prefix with failing middle tx:
            // tx_a succeeds, tx_b tries to transfer more than payer balance (dropped by drop_on_failure),
            // tx_c is NEVER attempted.
            let tx_a = h.wire_transfer(&payer, &recipient, 500);
            let tx_b = h.wire_transfer(&payer, &recipient, 999_000_000_000);
            let tx_c = h.wire_transfer(&payer, &recipient, 700);
            let req = h.next_req();
            let r = h.send(&req, &[&tx_a, &tx_b, &tx_c]);
            assert_eq!(r.status(), Some(RequestStatus::Executed));
            assert_eq!(r.tx(0), Some(TxStatus::CommittedOk));
            assert_eq!(r.tx(1), Some(TxStatus::NotIncluded));
            assert_eq!(r.tx(2), Some(TxStatus::NotAttempted));
            assert_eq!(h.bank.get_balance(&recipient), 3_500);
            let _ = h.record_receiver.drain().count();

            // 14. ACCOUNT_IN_USE (shared BundleAccountLocker write lock held -> 8 retries).
            let locked_tx = h.wire_transfer(&payer, &recipient, 600);
            let dummy_tx = transfer(&payer, &recipient, 1, Hash::default());
            let sanitized_dummy = solana_runtime_transaction::runtime_transaction::RuntimeTransaction::from_transaction_for_tests(dummy_tx);
            h.locker
                .lock_bundle(std::slice::from_ref(&sanitized_dummy), &h.bank)
                .unwrap();
            let req = h.next_req();
            let r = h.send(&req, &[&locked_tx]);
            assert_eq!(r.status(), Some(RequestStatus::AccountInUse));
            assert_eq!(r.retries, 8);
            assert_eq!(r.tx(0), Some(TxStatus::NotIncluded));
            h.locker
                .unlock_bundle(std::slice::from_ref(&sanitized_dummy), &h.bank)
                .unwrap();

            // After lock release, the same tx succeeds!
            let req = h.next_req();
            let r = h.send(&req, &[&locked_tx]);
            assert_eq!(r.status(), Some(RequestStatus::Executed));
            assert_eq!(r.tx(0), Some(TxStatus::CommittedOk));
            assert_eq!(r.retries, 0);
            let _ = h.record_receiver.drain().count();

            // 15. COST_LIMIT (fill target bank cost tracker to block limit).
            let saved_limits = h.bank.read_cost_tracker().unwrap().get_limits();
            h.bank.write_cost_tracker().unwrap().set_limits(
                solana_cost_model::cost_tracker::CostTrackerLimits::new(0, 0, 0),
            );
            let tx_cost = h.wire_transfer(&payer, &recipient, 800);
            let req = h.next_req();
            let r = h.send(&req, &[&tx_cost]);
            assert_eq!(r.status(), Some(RequestStatus::CostLimit));
            assert_eq!(r.tx(0), Some(TxStatus::NotIncluded));
            // Restore original limits.
            h.bank
                .write_cost_tracker()
                .unwrap()
                .set_limits(saved_limits);

            // 16. RECORD_FAILED (PoH record channel shut down).
            h.record_receiver.shutdown();
            let tx_rec = h.wire_transfer(&payer, &recipient, 900);
            let req = h.next_req();
            let r = h.send(&req, &[&tx_rec]);
            assert_eq!(r.status(), Some(RequestStatus::RecordFailed));
            assert_eq!(r.tx(0), Some(TxStatus::NotIncluded));
        },
    );
}

#[test]
fn rate_limit_persists_across_reattach() {
    isolated_at(
        "mev::inject_tests::rate_limit_persists_across_reattach",
        || {
            let mut h = Harness::new(true, 2);
            let payer = Keypair::new();
            let recipient = Pubkey::new_unique();
            h.bank
                .transfer(10_000_000_000, &h.mint, &payer.pubkey())
                .unwrap();

            let tx1 = h.wire_transfer(&payer, &recipient, 100);
            let tx2 = h.wire_transfer(&payer, &recipient, 200);
            let tx3 = h.wire_transfer(&payer, &recipient, 300);

            let req1 = h.next_req();
            assert_eq!(
                h.send(&req1, &[&tx1]).status(),
                Some(RequestStatus::Executed)
            );
            let req2 = h.next_req();
            assert_eq!(
                h.send(&req2, &[&tx2]).status(),
                Some(RequestStatus::Executed)
            );
            // 3rd request in same slot -> 5 RATE_LIMITED.
            let req3 = h.next_req();
            assert_eq!(
                h.send(&req3, &[&tx3]).status(),
                Some(RequestStatus::RateLimited)
            );

            // Disconnect runner 1 and re-attach runner 2 in the SAME slot.
            let socket = h.dir.socket();
            drop(h.prod);
            drop(h.res_ring);
            drop(h.pools);
            drop(h.runner);
            common::wait_until("detached", || !h.service.host().status().attached);

            let runner2 = loop {
                match common::greet(&socket) {
                    common::Greeting::Welcome(runner) => {
                        runner.control.announce_ready();
                        common::wait_until("session 2 attached", || {
                            let st = h.service.host().status();
                            st.attached && st.generation == runner.generation
                        });
                        break *runner;
                    }
                    common::Greeting::Reject(Some(mev_api::control::RejectCode::RateLimit)) => {
                        thread::sleep(Duration::from_millis(100));
                    }
                    common::Greeting::Reject(other) => panic!("unexpected reject: {other:?}"),
                    common::Greeting::Closed => panic!("socket closed during reattach"),
                }
            };
            assert!(runner2.generation > 1);
            let mut prod2 = runner2.regions.take_inject_producer().unwrap();
            let mut res2 = runner2.ring(RING_INJECT_RESULTS);

            let req_after = InjectRequest {
                request_id: 1,
                generation: runner2.generation,
                target_slot: h.bank.slot(),
                target_bank_id: u64::from(h.bank.bank_id()),
                ..InjectRequest::ZERO
            };
            let mut buf = vec![0u8; 8192];
            let len = encode_inject_request(&mut buf, &req_after, &[&tx3]).unwrap();
            prod2.publish(KIND_INJECT_REQUEST, 0, &buf[..len]).unwrap();
            if runner2.control.inject_parked.load_seq_cst() != 0 {
                runner2.control.inject_wake.bump();
                let _ = runner2.control.inject_wake.wake(1);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            let result = loop {
                if let Some(common::Item::Record { payload, .. }) =
                    common::drain(&mut res2).into_iter().next()
                {
                    break InjectResult::parse(&payload, Framing::RingPayload).unwrap();
                }
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(1));
            };
            assert_eq!(result.status(), Some(RequestStatus::RateLimited));
            // Ensure tx3 was never executed.
            assert_eq!(h.bank.get_balance(&recipient), 300);
        },
    );
}

#[test]
fn mev_inject_off_cleanly_rejects_without_executing() {
    isolated_at(
        "mev::inject_tests::mev_inject_off_cleanly_rejects_without_executing",
        || {
            let mut h = Harness::new(false, 64);
            let payer = Keypair::new();
            let recipient = Pubkey::new_unique();
            h.bank
                .transfer(10_000_000_000, &h.mint, &payer.pubkey())
                .unwrap();
            let tx = h.wire_transfer(&payer, &recipient, 1_000);
            let req = h.next_req();
            let r = h.send(&req, &[&tx]);
            assert_eq!(r.status(), Some(RequestStatus::Unsupported));
            assert_eq!(h.bank.get_balance(&recipient), 0);
        },
    );
}

#[test]
fn should_spin_follows_leader_proximity_window() {
    let GenesisConfigInfo { genesis_config, .. } = create_genesis_config_with_leader(
        10_000_000,
        &Pubkey::new_unique(),
        bootstrap_validator_stake_lamports(),
    );
    let bank0 = Bank::new_for_tests(&genesis_config);
    let forks = BankForks::new_rw_arc(bank0);
    let bank0 = forks.read().unwrap().root_bank();
    let bank10 = Bank::new_from_parent(Arc::clone(&bank0), SlotLeader::default(), 10);
    let bank10 = forks
        .write()
        .unwrap()
        .insert(bank10)
        .clone_without_scheduler();
    let sharable_banks = forks.read().unwrap().sharable_banks();
    let mut leader = SharedLeaderState::new(0, None, None);
    let (record_sender, _record_receiver) = record_channels(false);
    let (replay_vote_sender, _replay_votes) = unbounded();

    let source = ValidatorInjectSource::new(ValidatorInjectDeps {
        leader_state: leader.clone(),
        sharable_banks,
        transaction_recorder: TransactionRecorder::new(record_sender),
        transaction_status_sender: None,
        replay_vote_sender,
        prioritization_fee_cache: None,
        log_messages_bytes_limit: None,
        bundle_account_locker: BundleAccountLocker::default(),
        bam_enabled: Arc::new(AtomicU8::new(BamConnectionState::Disconnected as u8)),
        bam_url: Arc::new(ArcSwap::from_pointee(None)),
        blacklisted_accounts: Arc::new(AHashSet::default()),
    });

    // No leader bank and no upcoming leader slot -> park.
    assert!(!source.should_spin());

    // Upcoming leader slot 3 slots away (13 > 10 + 2) -> park.
    leader.store(Arc::new(LeaderState::new(None, 0, None, Some((13, 16)))));
    assert!(!source.should_spin());

    // Upcoming leader slot 2 slots away (12 <= 10 + 2) -> spin.
    leader.store(Arc::new(LeaderState::new(None, 0, None, Some((12, 15)))));
    assert!(source.should_spin());

    // Active leader bank -> spin.
    leader.store(Arc::new(LeaderState::new(Some(bank10), 0, None, None)));
    assert!(source.should_spin());
}
