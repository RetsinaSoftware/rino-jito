//! The validator's own `TX_COMMIT` route (section 4.5), through the bank's
//! entry (`tx_bench::publish_commits_as_wired`: the gate, then
//! `publish_commits` and its dispatch on the thread's publisher), on the
//! host the validator builds (`Host::new_validator`):
//!
//! - with service windows (where this CPU has a lock-free 128-bit CAS):
//!   the windowed route, its records the staged oracle's
//!   (`tx_bench::publish_commits_staged` on the same host) byte for byte
//!   outside `publish_ns` and `commit_seq`, the same counters, one attached
//!   windowed call per bank call; beyond the one-pass plan the staged loop
//!   on the windowed tap, counted once as a plan fallback;
//! - forced to the stock fallback
//!   (`Host::new_validator_without_lock_free_for_tests`): no service
//!   windows, the staged route, no fallback count, and the stock
//!   per-thread budget detaching for its own generation.
//!
//! Each test runs in its own child process ([`isolated`]): the plan fallback
//! total is process-wide.

use {
    super::*,
    crate::{mev::tx_bench, transaction_batch::TransactionBatch},
    solana_runtime_transaction::runtime_transaction::RuntimeTransaction,
    solana_svm::{
        transaction_error_metrics::TransactionErrorMetrics,
        transaction_processing_result::{
            TransactionProcessingResult, TransactionProcessingResultExtensions,
        },
        transaction_processor::TransactionProcessingConfig,
    },
    solana_transaction::sanitized::SanitizedTransaction,
};

type Tx = RuntimeTransaction<SanitizedTransaction>;

/// Loads and executes the batch as the bank does before a commit, and
/// commits nothing: the results can be replayed.
fn execute(bank: &Bank, batch: &TransactionBatch<'_, '_, Tx>) -> Vec<TransactionProcessingResult> {
    bank.load_and_execute_transactions(
        batch,
        bank.max_processing_age(),
        &mut ExecuteTimings::default(),
        &mut TransactionErrorMetrics::default(),
        TransactionProcessingConfig {
            account_overrides: None,
            log_messages_bytes_limit: None,
            limit_to_load_programs: false,
            recording_config: ExecutionRecordingConfig::new_single_setting(false),
            drop_on_failure: false,
            all_or_nothing: false,
            strict_nonce_size_check: false,
            drop_noop_transactions: false,
            drop_bail_out_transactions: false,
        },
    )
    .processing_results
}

fn one_transfer(bank: &Bank, key: &Pubkey) -> Vec<Transaction> {
    let payer = funded(bank, 100 * LAMPORTS_PER_SOL);
    vec![system_transaction::transfer(
        &payer,
        key,
        LAMPORTS_PER_SOL,
        bank.last_blockhash(),
    )]
}

/// The attached calls of this thread's windowed schedule.
fn window_attached() -> u64 {
    mev_host::with_publisher(|publisher| publisher.tx_window_checkpoint().attached)
        .expect("this thread's publisher")
}

/// Whether this thread's publisher charges service windows.
fn has_windows() -> bool {
    mev_host::with_publisher(|publisher| publisher.has_service_windows())
        .expect("this thread's publisher")
}

/// The counters a call may move, the plan fallback and the reserved
/// sequence included: taps, filtered, published, bytes, call bytes,
/// truncated, floor summaries, ring-full, no-ring and stale drops, plan
/// fallbacks, `commit_seq`.
fn charges(before: &mev_host::HostStatus, after: &mev_host::HostStatus) -> [u64; 12] {
    let (b, a) = (&before.totals, &after.totals);
    [
        a.taps - b.taps,
        a.filtered - b.filtered,
        a.published - b.published,
        a.bytes - b.bytes,
        a.call_bytes - b.call_bytes,
        a.truncated - b.truncated,
        a.floor_summaries - b.floor_summaries,
        a.dropped_ring_full - b.dropped_ring_full,
        a.dropped_no_ring - b.dropped_no_ring,
        a.stale - b.stale,
        a.tx_commit_plan_fallback_calls - b.tx_commit_plan_fallback_calls,
        after.commit_seq - before.commit_seq,
    ]
}

/// Two payloads are the same record outside `publish_ns` `[0,8)` and
/// `commit_seq` `[24,32)`.
fn assert_static(got: &[u8], want: &[u8], what: &str) {
    assert_eq!(got.len(), want.len(), "{what}");
    assert!(
        got[8..24] == want[8..24] && got[32..] == want[32..],
        "{what}: the records differ"
    );
}

/// The bank's own call.
fn as_wired(bank: &Bank, txs: &[Tx], results: &[TransactionProcessingResult]) {
    tx_bench::publish_commits_as_wired(
        bank.slot(),
        bank.bank_id(),
        &bank.feature_set,
        txs,
        results,
        TransactionIndexes::CommittedFrom(0),
    );
}

/// The staged oracle, its dispatch bypassed.
fn staged(bank: &Bank, txs: &[Tx], results: &[TransactionProcessingResult]) {
    tx_bench::publish_commits_staged(
        bank.slot(),
        bank.bank_id(),
        &bank.feature_set,
        txs,
        results,
        TransactionIndexes::CommittedFrom(0),
    );
}

/// The validator host of `mode`; `None` (the test skipped) when `mode` is
/// [`HostMode::Validator`] and this CPU has no lock-free 128-bit CAS, so
/// that host is the stock fallback, tested on its own.
fn validator_feed(
    mode: HostMode,
    adjust: impl FnOnce(&mut mev_host::HostConfig),
    owners: &[Pubkey],
    accounts: &[Pubkey],
) -> Option<Feed> {
    let feed = Feed::start_in(mode, adjust, SUB_FULL_WRITE_SET, u32::MAX, owners, accounts);
    let capability = feed.host.service_window_capability();
    assert_eq!(has_windows(), capability.windows);
    if mode == HostMode::Validator && !capability.windows {
        eprintln!(
            "skipped: Host::new_validator is the stock fallback here ({})",
            capability.backend
        );
        feed.finish();
        return None;
    }
    Some(feed)
}

/// On the validator's host with service windows, the bank's call takes the
/// windowed route: one attached windowed call each time, the staged
/// oracle's record outside the live fields, the same counters, no plan
/// fallback, no budget crossing.
#[test]
fn the_validator_host_publishes_the_staged_bytes_on_the_windowed_route() {
    isolated(
        "validator_route::the_validator_host_publishes_the_staged_bytes_on_the_windowed_route",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let txs = one_transfer(&bank, &key);
            let Some(mut feed) = validator_feed(HostMode::Validator, |_| {}, &[], &[key]) else {
                return;
            };
            assert!(has_windows());
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            assert!(results[0].was_processed_with_successful_result());
            let txs = batch.sanitized_transactions();

            let before = feed.host.status();
            let attached = window_attached();
            staged(&bank, txs, &results);
            assert_eq!(
                window_attached(),
                attached,
                "the staged oracle is not windowed"
            );
            let oracle_charges = charges(&before, &feed.host.status());
            let oracle = feed.commits(1).remove(0);

            // More than the 64 exact calls of an epoch, so that weighted and
            // unsampled calls are among them whatever the epoch's phase.
            for call in 0..200u64 {
                let before = feed.host.status();
                let attached = window_attached();
                as_wired(&bank, txs, &results);
                assert_eq!(window_attached(), attached + 1, "call {call}: windowed");
                let counted = charges(&before, &feed.host.status());
                assert_eq!(counted, oracle_charges, "call {call}: counters");
                assert_eq!(counted[10], 0, "call {call}: no plan fallback");
                let payload = feed.commits(1).remove(0);
                assert_static(&payload, &oracle, &format!("call {call}"));
            }
            let budget = mev_api::control::DetachReason::Budget.to_wire() as usize;
            assert_eq!(feed.host.status().totals.detaches[budget], 0);
            assert!(feed.host.is_active());
            drop(batch);
            feed.finish();
        },
    );
}

/// On the validator's host with service windows, a call of more than
/// `MAX_PLANNED` positions takes the staged loop on the windowed tap:
/// counted once as a plan fallback, the oracle's record otherwise.
#[test]
fn the_validator_route_beyond_the_plan_counts_one_fallback() {
    isolated(
        "validator_route::the_validator_route_beyond_the_plan_counts_one_fallback",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let txs = one_transfer(&bank, &key);
            let Some(mut feed) = validator_feed(HostMode::Validator, |_| {}, &[], &[key]) else {
                return;
            };
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            let tx = batch.sanitized_transactions()[0].clone();
            let n = tx_bench::MAX_PLANNED + 1;
            let many = vec![tx; n];
            let mut many_results = results;
            many_results.resize_with(n, || {
                Err(solana_transaction_error::TransactionError::AccountNotFound)
            });

            let before = feed.host.status();
            staged(&bank, &many, &many_results);
            let mut oracle_charges = charges(&before, &feed.host.status());
            assert_eq!(
                oracle_charges[10], 0,
                "the staged oracle counts no fallback"
            );
            let oracle = feed.commits(1).remove(0);

            let before = feed.host.status();
            let attached = window_attached();
            as_wired(&bank, &many, &many_results);
            assert_eq!(window_attached(), attached + 1);
            let counted = charges(&before, &feed.host.status());
            oracle_charges[10] = 1;
            assert_eq!(
                counted, oracle_charges,
                "one fallback, the rest the oracle's"
            );
            assert_static(&feed.commits(1).remove(0), &oracle, "beyond the plan");

            // A call of exactly MAX_PLANNED positions is planned.
            let planned = &many[..tx_bench::MAX_PLANNED];
            let planned_results = &many_results[..tx_bench::MAX_PLANNED];
            let before = feed.host.status();
            as_wired(&bank, planned, planned_results);
            assert_eq!(charges(&before, &feed.host.status())[10], 0);
            assert_static(&feed.commits(1).remove(0), &oracle, "planned");
            drop(batch);
            feed.finish();
        },
    );
}

/// The bank's own load, execute and commit (and `process_transaction`) on
/// the host the validator builds: the records of the stock regression
/// ([`transaction_commits_on`], whose stock run stays the control), each
/// real commit call one attached windowed call of this thread's publisher,
/// counted taps, no plan fallback and no budget detach, and its spend
/// charged to the session's ledger: the service's own assessment of the
/// session's generation shows a nonzero peak.
#[test]
fn real_bank_commits_on_the_validator_host_are_charged_to_its_windows() {
    isolated(
        "validator_route::real_bank_commits_on_the_validator_host_are_charged_to_its_windows",
        || {
            let mut calls = 0u64;
            let ran = transaction_commits_on(
                HostMode::Validator,
                |feed, commit| {
                    assert!(has_windows(), "the windowed route");
                    let before = feed.host.status();
                    let attached = window_attached();
                    commit();
                    let after = feed.host.status();
                    assert_eq!(
                        window_attached(),
                        attached + 1,
                        "call {calls}: one windowed call per bank commit call"
                    );
                    assert!(after.totals.taps > before.totals.taps, "call {calls}: taps");
                    assert_eq!(
                        after.totals.tx_commit_plan_fallback_calls,
                        before.totals.tx_commit_plan_fallback_calls,
                        "call {calls}: no plan fallback"
                    );
                    calls += 1;
                },
                |feed| {
                    let status = feed.host.status();
                    assert!(status.attached);
                    let budget = mev_api::control::DetachReason::Budget.to_wire() as usize;
                    assert_eq!(status.totals.detaches[budget], 0);
                    let generation = status.generation;
                    // The open epoch closes on the service's clock.
                    wait_until("an assessment of the session's spend", || {
                        feed.host.service_assessments().iter().any(|assessment| {
                            assessment.generation == generation && assessment.peak_ns > 0
                        })
                    });
                    let crossed = feed
                        .host
                        .service_assessments()
                        .iter()
                        .any(|assessment| assessment.crossed);
                    assert!(!crossed, "no assessment crossed");
                },
            );
            if ran {
                assert_eq!(calls, 3, "three real commit calls");
            }
        },
    );
}

/// `Host::new_validator` without a lock-free 128-bit CAS: the stock host,
/// the staged route through the bank's call (no windowed call, no plan
/// fallback even beyond the plan), and the stock per-thread budget, here
/// at 0 ppm, detaching the session for its own generation once a later tap
/// closes the window.
#[test]
fn the_forced_stock_fallback_takes_the_staged_route_and_the_stock_budget() {
    isolated(
        "validator_route::the_forced_stock_fallback_takes_the_staged_route_and_the_stock_budget",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let txs = one_transfer(&bank, &key);
            let mut feed = validator_feed(HostMode::ValidatorStock, |_| {}, &[], &[key])
                .expect("the forced fallback always runs");
            assert!(!has_windows());
            assert!(!feed.host.service_window_capability().windows);
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            let txs = batch.sanitized_transactions();

            let before = feed.host.status();
            staged(&bank, txs, &results);
            let oracle_charges = charges(&before, &feed.host.status());
            let oracle = feed.commits(1).remove(0);
            let before = feed.host.status();
            let attached = window_attached();
            as_wired(&bank, txs, &results);
            assert_eq!(
                window_attached(),
                attached,
                "no windowed call on a stock host"
            );
            assert_eq!(charges(&before, &feed.host.status()), oracle_charges);
            assert_static(&feed.commits(1).remove(0), &oracle, "stock as wired");

            // Beyond the plan: still the staged route, no fallback counted.
            let tx = txs[0].clone();
            let n = tx_bench::MAX_PLANNED + 1;
            let many = vec![tx; n];
            let mut many_results = results;
            many_results.resize_with(n, || {
                Err(solana_transaction_error::TransactionError::AccountNotFound)
            });
            let before = feed.host.status();
            as_wired(&bank, &many, &many_results);
            assert_eq!(charges(&before, &feed.host.status())[10], 0);
            assert_static(&feed.commits(1).remove(0), &oracle, "stock beyond the plan");
            drop(batch);
            feed.finish();

            // The stock budget at 0 ppm: a tap with any spend crosses once a
            // later tap closes its window, and the session is detached.
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let txs = one_transfer(&bank, &key);
            let feed = validator_feed(
                HostMode::ValidatorStock,
                |config| config.timing.tap_share_ppm = 0,
                &[],
                &[key],
            )
            .expect("the forced fallback always runs");
            let generation = feed.host.status().generation;
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            as_wired(&bank, batch.sanitized_transactions(), &results);
            // No clock but a tap's closes a stock window: one whole window
            // later the first one has ended wherever it began.
            std::thread::sleep(std::time::Duration::from_nanos(
                mev_host::Timing::default().tap_share_window_ns,
            ));
            as_wired(&bank, batch.sanitized_transactions(), &results);
            let budget = mev_api::control::DetachReason::Budget.to_wire() as usize;
            wait_until("the stock budget detach", || {
                feed.host.status().totals.detaches[budget] == 1
            });
            let status = feed.host.status();
            assert!(!status.attached);
            assert_eq!(status.generation, generation);
            drop(batch);
            feed.finish();
        },
    );
}
