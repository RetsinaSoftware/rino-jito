//! A real bundle through bundle stage's private `process_and_record_bundle` (a
//! test-only child of `bundle_stage`), with the real host installed and a
//! real runner attached: two transactions writing the same key in one commit
//! call. Runs in its own child process (see `mev::e2e_tests::isolated_at`).
//!
//! The consumer runs on a thread entered the way the bundle stage thread is
//! (`crate::mev::thread_start(ORIGIN_BUNDLE)` first), not on the stage's own
//! `solBundleStgTx` thread, whose loop needs a block engine and PoH.

use {
    super::bundle_consumer::process_and_record_bundle,
    crate::{
        banking_stage::{
            committer::{CommitTransactionDetails, Committer},
            consumer::Consumer,
            scheduler_messages::MaxAge,
        },
        bundle_stage::BundleStage,
        mev::{
            MevConfig,
            e2e_tests::{feed, isolated_at, take_records},
        },
        validator::ValidatorConfig,
    },
    crossbeam_channel::unbounded,
    mev_api::wire::{FeedRecord, KIND_TX_COMMIT, TX_INDEX_UNKNOWN, TX_ORIGIN_MASK},
    solana_keypair::Keypair,
    solana_ledger::genesis_utils::{
        GenesisConfigInfo, bootstrap_validator_stake_lamports, create_genesis_config_with_leader,
    },
    solana_poh::{
        record_channels::{RecordReceiver, RecordSender, record_channels},
        transaction_recorder::TransactionRecorder,
    },
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank::Bank, prioritization_fee_cache::PrioritizationFeeCache,
        transaction_execution::TransactionStatusSender,
    },
    solana_runtime_transaction::runtime_transaction::RuntimeTransaction,
    solana_signer::Signer,
    solana_system_transaction::transfer,
    solana_transaction::Transaction,
    std::{sync::Arc, thread, time::Duration},
};

/// Two transfers to one key in a single bundle, committed in one call: two
/// `TX_COMMIT` records with consecutive `commit_seq`, the key's intermediate
/// then final bytes (lamports), the bank's final state, the bundle origin
/// (2, from the worker entry registration) and the block indexes 0 and 1
/// (the recorder tracks indexes, so the committer numbers them).
#[test]
fn bundle_writes_one_key_twice_in_one_commit_call() {
    isolated_at(
        "bundle_stage::mev_bundle_tests::bundle_writes_one_key_twice_in_one_commit_call",
        || {
            let GenesisConfigInfo {
                genesis_config,
                mint_keypair,
                ..
            } = create_genesis_config_with_leader(
                1_000_000_000,
                &Pubkey::new_unique(),
                bootstrap_validator_stake_lamports(),
            );
            let shared = Pubkey::new_unique();
            let (_dir, host, _runner, mut pools) = feed(&[shared]);
            let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
            let payer = Keypair::new();
            bank.transfer(100_000_000, &mint_keypair, &payer.pubkey())
                .unwrap();
            take_records(&mut pools, KIND_TX_COMMIT);

            let txs = [3_000_000, 5_000_000]
                .map(|lamports| transfer(&payer, &shared, lamports, genesis_config.hash()));
            let bundle = txs
                .iter()
                .cloned()
                .map(RuntimeTransaction::from_transaction_for_tests)
                .collect::<Vec<_>>();

            let (record_sender, mut record_receiver) = record_channels(true);
            record_receiver.restart(bank.bank_id());
            let (replay_vote_sender, _replay_votes) = unbounded();
            let consumer = Consumer::new(
                Committer::new(
                    None,
                    replay_vote_sender,
                    Some(Arc::new(PrioritizationFeeCache::new(0u64))),
                ),
                TransactionRecorder::new(record_sender),
                None,
            );
            let worker_bank = Arc::clone(&bank);
            thread::scope(|scope| {
                scope
                    .spawn(move || {
                        crate::mev::thread_start(crate::mev::ORIGIN_BUNDLE);
                        let output = process_and_record_bundle(
                            &consumer,
                            &worker_bank,
                            &bundle,
                            &[MaxAge::MAX; 2],
                            Duration::from_secs(5),
                        );
                        assert!(BundleStage::to_bundle_result(&output).is_ok());
                    })
                    .join()
                    .unwrap();
            });
            assert_eq!(bank.get_balance(&shared), 8_000_000);
            drop(record_receiver);

            let mut payloads = Vec::new();
            crate::mev::test_fixture::wait_until("both bundle commits", || {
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
            for ((index, view), (tx, balance)) in commits
                .iter()
                .enumerate()
                .zip(txs.iter().zip([3_000_000u64, 8_000_000]))
            {
                assert_eq!(&view.fixed.signature[..], tx.signatures[0].as_ref());
                assert_eq!(u64::from(view.fixed.tx_index), index as u64);
                assert_eq!(
                    u64::from(view.fixed.tx_flags & TX_ORIGIN_MASK),
                    u64::from(crate::mev::ORIGIN_BUNDLE)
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
        },
    );
}

/// The stock record channels, tracking by the production decision
/// (`crate::mev::track_transaction_indexes`, the one `Validator::new` uses).
fn record_channels_for(
    transaction_status_sender: Option<&TransactionStatusSender>,
    config: &ValidatorConfig,
) -> (RecordSender, RecordReceiver) {
    record_channels(crate::mev::track_transaction_indexes(
        transaction_status_sender.is_some(),
        config,
    ))
}

/// Design 24.3 with the real banking `Consumer` and `Committer` and the real
/// bundle consumer on one shared recorder, no transaction status sender, no
/// live leader: a banking batch of two, a bundle of two, a banking batch of
/// one.
///
/// Default (`--mev-track-leader-tx-index` off): the recorder has no index
/// state (a recorded batch reports no starting index), and every `TX_COMMIT`
/// of the banking and bundle commits carries `tx_index = u32::MAX`.
///
/// Opted in: the same commits carry their block positions 0, 1 (banking),
/// 2, 3 (bundle) and 4 (banking: the shared recorder counted the bundle),
/// and the next recorded batch would start at 5.
///
/// With a status sender and no opt-in, the recorder tracks as upstream.
#[test]
fn leader_tx_index_is_the_sentinel_unless_tracked() {
    isolated_at(
        "bundle_stage::mev_bundle_tests::leader_tx_index_is_the_sentinel_unless_tracked",
        || {
            let GenesisConfigInfo {
                genesis_config,
                mint_keypair,
                ..
            } = create_genesis_config_with_leader(
                1_000_000_000,
                &Pubkey::new_unique(),
                bootstrap_validator_stake_lamports(),
            );
            let targets = [(); 4].map(|()| Pubkey::new_unique());
            let (dir, host, _runner, mut pools) = feed(&targets);

            // Upstream's own choice is unchanged: a status sender tracks.
            let (status_sender, _statuses) = unbounded();
            let status_sender = TransactionStatusSender {
                sender: status_sender,
                dependency_tracker: None,
            };
            let unconfigured = ValidatorConfig::default_for_test();
            // The whole decision: a status sender or the opt-in, nothing else.
            let opted_in = |opt_in| {
                let mut config = ValidatorConfig::default_for_test();
                config.mev = Some(MevConfig {
                    track_leader_tx_index: opt_in,
                    ..MevConfig::new(dir.socket())
                });
                config
            };
            for (has_sender, config, tracks) in [
                (false, &unconfigured, false),
                (true, &unconfigured, true),
                (false, &opted_in(false), false),
                (true, &opted_in(false), true),
                (false, &opted_in(true), true),
                (true, &opted_in(true), true),
            ] {
                assert_eq!(
                    crate::mev::track_transaction_indexes(has_sender, config),
                    tracks
                );
            }
            let tracked_by_status = |sender: Option<&TransactionStatusSender>| {
                let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
                let (record_sender, mut record_receiver) =
                    record_channels_for(sender, &unconfigured);
                record_receiver.restart(bank.bank_id());
                let summary = TransactionRecorder::new(record_sender).record_transactions(
                    bank.bank_id(),
                    vec![transfer(&mint_keypair, &targets[0], 1, genesis_config.hash()).into()],
                    false,
                );
                assert!(summary.result.is_ok());
                summary.starting_transaction_index
            };
            assert_eq!(tracked_by_status(Some(&status_sender)), Some(0));
            assert_eq!(tracked_by_status(None), None);

            for opt_in in [false, true] {
                let config = opted_in(opt_in);

                let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
                let payers = [(); 4].map(|()| Keypair::new());
                for payer in &payers {
                    bank.transfer(100_000_000, &mint_keypair, &payer.pubkey())
                        .unwrap();
                }
                take_records(&mut pools, KIND_TX_COMMIT);

                // No transaction status sender anywhere below.
                let (record_sender, mut record_receiver) = record_channels_for(None, &config);
                record_receiver.restart(bank.bank_id());
                let recorder = TransactionRecorder::new(record_sender);
                let (replay_vote_sender, _replay_votes) = unbounded();
                let committer = Committer::new(None, replay_vote_sender, None);
                let banking = Consumer::new(committer.clone(), recorder.clone(), None);
                let bundles = Consumer::new(committer, recorder.clone(), None);

                let pay = |payer: usize, target: usize, lamports| {
                    transfer(
                        &payers[payer],
                        &targets[target],
                        lamports,
                        genesis_config.hash(),
                    )
                };
                // (transaction, origin, block position).
                let first = [pay(0, 0, 1_000_000), pay(1, 1, 1_000_000)];
                let bundle = [pay(2, 2, 3_000_000), pay(2, 2, 5_000_000)];
                let last = [pay(3, 3, 1_000_000)];
                let runtime = |txs: &[Transaction]| {
                    txs.iter()
                        .cloned()
                        .map(RuntimeTransaction::from_transaction_for_tests)
                        .collect::<Vec<_>>()
                };
                let run_banking = |txs: &[Transaction]| {
                    let txs = runtime(txs);
                    thread::scope(|scope| {
                        scope
                            .spawn(|| {
                                crate::mev::thread_start(crate::mev::ORIGIN_BANKING);
                                let committed = banking
                                    .process_and_record_transactions(&bank, &txs)
                                    .execute_and_commit_transactions_output
                                    .commit_transactions_result
                                    .unwrap();
                                assert_eq!(committed.len(), txs.len());
                                assert!(committed.iter().all(|details| matches!(
                                    details,
                                    CommitTransactionDetails::Committed { result: Ok(()), .. }
                                )));
                            })
                            .join()
                            .unwrap();
                    });
                };
                run_banking(&first);
                let bundle_txs = runtime(&bundle);
                thread::scope(|scope| {
                    scope
                        .spawn(|| {
                            crate::mev::thread_start(crate::mev::ORIGIN_BUNDLE);
                            let output = process_and_record_bundle(
                                &bundles,
                                &bank,
                                &bundle_txs,
                                &[MaxAge::MAX; 2],
                                Duration::from_secs(5),
                            );
                            assert!(BundleStage::to_bundle_result(&output).is_ok());
                        })
                        .join()
                        .unwrap();
                });
                run_banking(&last);
                assert_eq!(bank.get_balance(&targets[2]), 8_000_000);

                let expected = first
                    .iter()
                    .map(|tx| (tx, crate::mev::ORIGIN_BANKING))
                    .chain(bundle.iter().map(|tx| (tx, crate::mev::ORIGIN_BUNDLE)))
                    .chain(last.iter().map(|tx| (tx, crate::mev::ORIGIN_BANKING)))
                    .enumerate()
                    .map(|(position, (tx, origin))| {
                        let tx_index = if opt_in {
                            position as u32
                        } else {
                            TX_INDEX_UNKNOWN
                        };
                        (tx.signatures[0].as_ref().to_vec(), origin, tx_index)
                    })
                    .collect::<Vec<_>>();

                let mut payloads = Vec::new();
                crate::mev::test_fixture::wait_until("the five leader commits", || {
                    payloads.extend(take_records(&mut pools, KIND_TX_COMMIT));
                    payloads.len() >= expected.len()
                });
                thread::sleep(Duration::from_millis(20));
                payloads.extend(take_records(&mut pools, KIND_TX_COMMIT));
                let mut commits = payloads
                    .iter()
                    .map(|payload| {
                        match FeedRecord::parse_exact(KIND_TX_COMMIT, payload).unwrap() {
                            FeedRecord::TxCommit(view) => view,
                            _ => unreachable!(),
                        }
                    })
                    .collect::<Vec<_>>();
                commits.sort_by_key(|view| view.fixed.prefix.commit_seq);
                let published = commits
                    .iter()
                    .map(|view| {
                        (
                            view.fixed.signature.to_vec(),
                            view.fixed.tx_flags & TX_ORIGIN_MASK,
                            view.fixed.tx_index,
                        )
                    })
                    .collect::<Vec<_>>();
                assert_eq!(published, expected, "opt-in: {opt_in}");

                // The recorder itself: no index state when off; when on, the
                // next batch starts after the five recorded transactions.
                let next =
                    recorder.record_transactions(bank.bank_id(), vec![pay(0, 0, 1).into()], false);
                assert!(next.result.is_ok());
                assert_eq!(next.starting_transaction_index, opt_in.then_some(5));
                drop(record_receiver);
            }
            mev_host::uninstall();
            host.shutdown();
        },
    );
}
