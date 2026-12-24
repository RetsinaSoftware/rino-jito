//! Differential tests of the windowed `TX_COMMIT` route (the validator's on
//! a host with service windows) against the staged publisher (a stock
//! host's route, unchanged), on the same real inputs.
//!
//! The inputs are executed by a real bank and not committed, so the same
//! transactions and processing results are replayed through each route of
//! [`ROUTES`] and every record is taken from the runner's side of the real
//! session. Every differential fixture runs on the windowed host
//! (`Host::new_with_service_windows` through [`Feed::start_windowed`]: its
//! capability checked, never a stock fallback), both routes on the same
//! host: `staged-as-wired` (`tx_bench::publish_commits_staged`: the gate,
//! then the staged loop of `publish_commits` with its dispatch bypassed)
//! and `adjacent-windowed`
//! (`tx_bench::publish_commits_sampled_as::<TX_TAP_WINDOWED>`: the windowed
//! tap, the decision that looks up each distinct key once per transaction
//! (the label is older than that rule) and placement policy 1, account
//! data appended straight from the account from
//! [`tx_bench::STREAM_DATA_FROM`] byte). Every call is witnessed
//! ([`witnessed`]): the windowed route advances this thread's windowed
//! schedule by exactly one attached call on a live session, the staged
//! route never; a mode on the wrong host refuses without any change
//! ([`a_tap_mode_on_the_wrong_host_refuses_without_a_change`]).
//!
//! Archived controls of the earlier sampled tap (modes 1 to 4) keep the
//! stock host (`Feed::start`) and their own fixtures:
//! `the_sampled_route_publishes_and_counts_what_the_staged_publisher_does`,
//! `the_sampled_route_on_a_miss_moves_only_taps_and_filtered`,
//! `the_sampled_route_beyond_the_plan_is_the_staged_call_counted_once`,
//! `the_counted_sampled_route_reads_the_tap_clock_by_outcome`,
//! `the_counted_route_samples_the_drawn_schedule`,
//! `a_real_all_miss_workload_crosses_the_share_and_detaches`,
//! `the_seeded_draw_converges_on_long_periodic_workloads`,
//! `the_periodic_trace_aliases_on_a_permanent_phase_not_on_the_fresh_draw`
//! and `the_logged_schedule_continues_the_mode_1_checkpoints`.
//!
//! Three comparisons:
//!
//! - live: each route publishes the whole commit call with the host's own
//!   clock and sequence. The candidate's records are the unmodified
//!   publisher's byte for byte outside `publish_ns` `[0,8)` and
//!   `commit_seq` `[24,32)`, which are checked on their own (non-zero and
//!   non-decreasing, consecutive); the host counters move by the same
//!   amounts, the charged call bytes included;
//! - fixed prefix: for each transaction, alone in its call, the windowed
//!   call publishes the record with `publish_ns` and `commit_seq` zero
//!   through a real call (`tx_bench::publish_sampled_fixed_prefix`), and
//!   the whole payload as received, record padding included, is the
//!   staged oracle's (`tx_bench::staged_oracle`), with a real call's
//!   charges; its decision is `selects`' and its closed-form plan is
//!   `Plan::new`'s at every record limit of [`limits`]
//!   (`tx_bench::closed_form_differential`);
//! - staged encode: the as-wired plan of the oracle drives `Plan::encode`
//!   into dirty memory, and a fresh `Plan::new` of the same limit does the
//!   same (`tx_bench::with_staged_encode`), with a zero and a non-zero
//!   prefix.
//!
//! `MEV_TX_CANDIDATE_EXPORT_DIR=<dir>` writes every compared payload there,
//! as received, for an independent `cmp`:
//! `<test>.live<n>.<route>.bin`, `<test>.tx<i>.oracle.bin`,
//! `<test>.tx<i>.adjacent-windowed.fixed.bin`,
//! `<test>.tx<i>.same-plan.staged.bin` and
//! `<test>.live<n>.<route>.norm.bin` (the live record with both live
//! fields zero). Only the `corpus_*` files of
//! [`a_corpus_is_byte_identical_across_runs`], other than the live records
//! as received, are the same from run to run (labeled keys, seeded
//! signers, a registered blockhash); that test checks it itself on two
//! fresh processes.
//!
//! The windowed call beyond the plan (more than [`tx_bench::MAX_PLANNED`]
//! positions: `publish_commits`' staged loop on the windowed tap) also
//! keeps both live fields zero in the fixed-prefix emitter and records every
//! offer. Further files: `corpus_fallback.fixed<k>.adjacent-windowed.bin`
//! (whole payloads, the same in every run),
//! `failed_first_*.selected<k>.<label>.norm.bin` (every route and the
//! emitter, both live fields checked first) and `owner_selected.*`;
//! `sampled_budget_detach.json` is the result of the share-budget test and
//! `window_maxima_samples.json` the windowed host's periodic and final
//! `mev-feed` datapoints of
//! [`the_fallback_total_and_closed_window_maxima_reach_mev_feed`]. The
//! seeded controls of the per-block draw export `sampler_long_control.json`
//! with `sampler_long_control.positions.seed<k>.bin`,
//! `sampler_aliases_128.json` and `sampler_logged_schedule.json`.
//!
//! Beyond the plan's edges: a ring-full first offer followed by a smaller
//! one that commits in the same call, at 256 and 257 positions, whole and
//! zip-short ([`failed_first`]); a reentrant call; many writes under
//! several selection patterns and caps.

use {
    super::*,
    crate::{mev::tx_bench, transaction_batch::TransactionBatch},
    mev_api::wire::record_len,
    mev_host::FeedTotals,
    solana_instruction::{AccountMeta, Instruction},
    solana_runtime_transaction::runtime_transaction::RuntimeTransaction,
    solana_svm::{
        transaction_error_metrics::TransactionErrorMetrics,
        transaction_processing_result::{
            TransactionProcessingResult, TransactionProcessingResultExtensions,
        },
        transaction_processor::TransactionProcessingConfig,
    },
    solana_system_interface::instruction as system_instruction,
    solana_transaction::sanitized::SanitizedTransaction,
    tx_bench::PlanFacts,
};

type Tx = RuntimeTransaction<SanitizedTransaction>;

const EXPORT: &str = "MEV_TX_CANDIDATE_EXPORT_DIR";
/// The windowed sampled tap of the candidate (native clock).
const WINDOWED_TAP: u8 = mev_host::Publisher::TX_TAP_WINDOWED;
/// Every gated route of [`live`]: the staged loop a stock host's
/// `publish_commits` takes (`tx_bench::publish_commits_staged`, its
/// dispatch bypassed: on this host the bank's call takes the windowed
/// route), then the windowed route (the once-per-key decision on the
/// windowed tap), which counts a plan fallback beyond
/// [`tx_bench::MAX_PLANNED`]. Both run on the same windowed host
/// ([`windowed`]); the bank's own dispatching call is checked against them
/// in `validator_route`. The staged label keeps its archived name, so the
/// exported file names stay comparable.
const ROUTES: [&str; 2] = ["staged-as-wired", "adjacent-windowed"];
/// The index in [`ROUTES`] of the windowed call.
const WINDOWED_ROUTE: usize = 1;
/// The label of the windowed fixed-prefix emitter: its route's.
const WINDOWED_LABEL: &str = ROUTES[WINDOWED_ROUTE];
/// [`WINDOWED_LABEL`] of the fixed-prefix emitter, in messages.
const WINDOWED_FIXED_LABEL: &str = "adjacent-windowed fixed";

/// `payload` with `publish_ns` `[0,8)` and `commit_seq` `[24,32)` zero, the
/// two fields a live record has of its own; the caller checks them first.
fn normalized(payload: &[u8]) -> Vec<u8> {
    let mut payload = payload.to_vec();
    payload[0..8].fill(0);
    payload[24..32].fill(0);
    payload
}

/// Every record body length from nothing to well past the corpus' records,
/// and three far beyond: the limits the closed-form plan is compared at.
fn limits() -> Vec<usize> {
    let mut limits = (0..=3_000).collect::<Vec<usize>>();
    limits.extend([1 << 16, 1 << 20, usize::MAX]);
    limits
}

fn export(name: &str, bytes: &[u8]) {
    if let Ok(dir) = std::env::var(EXPORT) {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(std::path::Path::new(&dir).join(name), bytes).unwrap();
    }
}

/// Position-dependent account data.
fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31) ^ (i >> 8) as u8 ^ 0x5A)
        .collect()
}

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

/// One commit call through route `route` of [`ROUTES`]: the gate and that
/// route's `publish_commits`, as the bench brackets it. Unwitnessed: for a
/// call made where this thread's publisher is already in use.
fn route_call(
    route: usize,
    bank: &Bank,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    indexes: TransactionIndexes<'_>,
) {
    let (slot, bank_id, features) = (bank.slot(), bank.bank_id(), &*bank.feature_set);
    match route {
        0 => tx_bench::publish_commits_staged(slot, bank_id, features, txs, results, indexes),
        WINDOWED_ROUTE => tx_bench::publish_commits_sampled_as::<WINDOWED_TAP, _>(
            slot, bank_id, features, txs, results, indexes,
        ),
        other => panic!("no route {other}"),
    }
}

/// [`route_call`], witnessed: the windowed route advances this thread's
/// windowed schedule by exactly one attached call while a session is live
/// (selected, missed or empty alike), and by none with the gate shut; the
/// staged route never advances it.
fn live(
    route: usize,
    bank: &Bank,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    indexes: TransactionIndexes<'_>,
) {
    witnessed(route == WINDOWED_ROUTE, ROUTES[route], || {
        route_call(route, bank, txs, results, indexes)
    });
}

/// The attached calls of this thread's windowed schedule
/// (`Publisher::tx_window_checkpoint`); `None` with no host installed.
fn window_attached() -> Option<u64> {
    mev_host::with_publisher(|publisher| publisher.tx_window_checkpoint().attached)
}

/// Runs `call` and checks that it advanced the windowed schedule by exactly
/// one attached call if it is `windowed` and the gate is open, otherwise by
/// none. Unchecked when no host is installed before or after.
fn witnessed<R>(windowed: bool, what: &str, call: impl FnOnce() -> R) -> R {
    let open = mev_host::enabled();
    let before = window_attached();
    let result = call();
    if let (Some(before), Some(after)) = (before, window_attached()) {
        assert_eq!(
            after.wrapping_sub(before),
            u64::from(windowed && open),
            "{what}: windowed attached calls"
        );
    }
    result
}

/// The fixed-prefix emitter of the sampled tap of `MODE`: a real call with
/// `publish_ns` and `commit_seq` zero, every offer recorded; beyond the
/// plan its staged loop, still with both fields zero and every offer
/// recorded. Unwitnessed.
fn fixed_prefix<const MODE: u8>(
    bank: &Bank,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    indexes: TransactionIndexes<'_>,
) -> Vec<tx_bench::CombinedFixed> {
    let (slot, bank_id, features) = (bank.slot(), bank.bank_id(), &*bank.feature_set);
    tx_bench::publish_sampled_fixed_prefix::<MODE, _>(
        slot, bank_id, features, txs, results, indexes,
    )
}

/// The windowed fixed-prefix emitter ([`fixed_prefix`] of
/// [`WINDOWED_TAP`]), witnessed as the windowed route.
fn windowed_fixed(
    bank: &Bank,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    indexes: TransactionIndexes<'_>,
) -> Vec<tx_bench::CombinedFixed> {
    witnessed(true, WINDOWED_FIXED_LABEL, || {
        fixed_prefix::<WINDOWED_TAP>(bank, txs, results, indexes)
    })
}

// ----- The windowed host of the differential fixtures -----

/// [`Feed::start`] on the windowed host.
fn windowed(flags: u32, owners: &[Pubkey], accounts: &[Pubkey]) -> Feed {
    windowed_with(|_| {}, flags, owners, accounts)
}

/// [`Feed::start_with`] on the windowed host.
fn windowed_with(
    adjust: impl FnOnce(&mut mev_host::HostConfig),
    flags: u32,
    owners: &[Pubkey],
    accounts: &[Pubkey],
) -> Feed {
    Feed::start_windowed(adjust, flags, u32::MAX, owners, accounts)
}

/// The end of a differential fixture: a windowed host whose service never
/// assessed a crossing nor detached a session for its budget, and whose
/// transition and assessment logs never overflowed; then
/// [`Feed::finish`]. (Not for a budget test, which crosses on purpose.)
fn finish_windowed(feed: Feed) {
    assert_eq!(feed.mode, HostMode::Windowed, "a windowed fixture");
    let budget = mev_api::control::DetachReason::Budget.to_wire() as usize;
    assert_eq!(
        feed.host.status().totals.detaches[budget],
        0,
        "a budget detach"
    );
    let crossed = feed
        .host
        .service_assessments()
        .into_iter()
        .filter(|assessment| assessment.crossed)
        .map(|assessment| (assessment.generation, assessment.epoch))
        .collect::<Vec<_>>();
    assert!(crossed.is_empty(), "crossed assessments: {crossed:?}");
    assert_eq!(
        feed.host.service_assessment_log_overflow(),
        0,
        "assessment log"
    );
    if let Some(overflow) = mev_host::with_publisher(|publisher| publisher.tx_window_log_overflow())
    {
        assert_eq!(overflow, 0, "transition log");
    }
    feed.finish();
}

/// The counters and sequence an offer of a sampled call may move, from
/// two host statuses: taps, filtered, published, bytes, call bytes,
/// truncated, floor summaries, drops (ring-full, no-ring, stale), the plan
/// fallback and reserved `commit_seq` values.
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

/// The counters a route may move: published, bytes, filtered, truncated,
/// floor summaries, call bytes, ring-full, no-ring and stale drops.
fn moved(before: &FeedTotals, after: &FeedTotals) -> [u64; 9] {
    [
        after.published - before.published,
        after.bytes - before.bytes,
        after.filtered - before.filtered,
        after.truncated - before.truncated,
        after.floor_summaries - before.floor_summaries,
        after.call_bytes - before.call_bytes,
        after.dropped_ring_full - before.dropped_ring_full,
        after.dropped_no_ring - before.dropped_no_ring,
        after.stale - before.stale,
    ]
}

fn le_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().unwrap())
}

/// `body` and the zero bytes that bring its record to a multiple of 16:
/// the payload a consumer copies out.
fn padded(body: &[u8]) -> Vec<u8> {
    let mut payload = body.to_vec();
    payload.resize(record_len(body.len()).unwrap() as usize - 16, 0);
    payload
}

/// Two payloads are the same record outside `publish_ns` and `commit_seq`.
fn assert_static(got: &[u8], want: &[u8], what: &str) {
    assert_eq!(got.len(), want.len(), "{what}");
    assert!(
        got[8..24] == want[8..24] && got[32..] == want[32..],
        "{what}: differs at payload byte {:?}",
        got.iter()
            .zip(want)
            .enumerate()
            .position(|(at, (a, b))| !(at < 8 || (24..32).contains(&at)) && a != b)
    );
}

fn describe(name: &str, n: usize, payload: &[u8]) {
    let record = tx_commit(payload);
    let writes = record
        .writes()
        .map(|write| {
            format!(
                "{}/{}:{:#x}",
                write.data().len(),
                write.fixed.data_len,
                write.fixed.acct_flags
            )
        })
        .collect::<Vec<_>>();
    eprintln!(
        "{name}: record {n}: {} ring bytes, flags {:#04x}, err {}, body_len {}, writes {} \
         (copied/data_len:flags) {writes:?}",
        ring_bytes(payload),
        record.fixed.tx_flags,
        record.fixed.err_code,
        record.fixed.body_len,
        record.fixed.num_writes,
    );
}

/// The three comparisons of the module docs for one commit call. Returns
/// the unmodified publisher's payloads and the number of transactions the
/// fixed-prefix and same-plan comparisons covered.
fn differential(
    feed: &mut Feed,
    bank: &Bank,
    name: &str,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    indexes: TransactionIndexes<'_>,
) -> (Vec<Vec<u8>>, usize) {
    // ----- Live: the whole call through each route -----
    let mut wired: Option<([u64; 9], Vec<Vec<u8>>)> = None;
    let mut last_seq = None;
    let mut last_ns = 0u64;
    for (route, label) in ROUTES.iter().enumerate() {
        let what = format!("{name} {label}");
        let before = feed.host.status().totals;
        live(route, bank, txs, results, indexes);
        let after = feed.host.status().totals;
        let counters = moved(&before, &after);
        assert_eq!(after.taps - before.taps, 1, "{what}");
        assert_eq!(counters[6..], [0, 0, 0], "{what}: a drop");
        let payloads = feed.commits(counters[0] as usize);
        let ring = payloads
            .iter()
            .map(|payload| ring_bytes(payload))
            .sum::<u64>();
        assert_eq!((counters[1], counters[5]), (ring, ring), "{what}");
        for (n, payload) in payloads.iter().enumerate() {
            // Parsed as a ring payload: every pad and the record padding
            // are zero.
            let prefix = tx_commit(payload).fixed.prefix;
            assert!(
                prefix.publish_ns != 0 && prefix.publish_ns >= last_ns,
                "{what}"
            );
            assert_eq!(
                (prefix.slot, prefix.bank_id),
                (bank.slot(), u64::from(bank.bank_id())),
                "{what}"
            );
            if let Some(last) = last_seq {
                assert_eq!(prefix.commit_seq, last + 1, "{what}");
            }
            last_seq = Some(prefix.commit_seq);
            last_ns = prefix.publish_ns;
            export(&format!("{name}.live{n}.{label}.bin"), payload);
            // Both live fields checked above: the rest of the record, for
            // a comparison across runs.
            export(
                &format!("{name}.live{n}.{label}.norm.bin"),
                &normalized(payload),
            );
        }
        match &wired {
            None => {
                for (n, payload) in payloads.iter().enumerate() {
                    describe(name, n, payload);
                }
                wired = Some((counters, payloads));
            }
            Some((want, records)) => {
                assert_eq!(&counters, want, "{what}: counters");
                assert_eq!(payloads.len(), records.len(), "{what}");
                for (n, (got, want)) in payloads.iter().zip(records).enumerate() {
                    assert_static(got, want, &format!("{what} record {n}"));
                }
            }
        }
    }
    let (_, wired) = wired.unwrap();

    // ----- Each selected transaction alone, with a fixed prefix -----
    let (slot, bank_id, features) = (bank.slot(), bank.bank_id(), &*bank.feature_set);
    let mut covered = 0usize;
    let limits = limits();
    for (i, (tx, result)) in txs.iter().zip(results).enumerate() {
        let Some(oracle) = tx_bench::staged_oracle(slot, bank_id, features, tx, result, indexes)
        else {
            continue;
        };

        // ----- The sampled decision and closed-form plan against Plan::new -----
        // (A simple vote is never selected, whatever its keys.)
        if !oracle.simple_vote {
            assert_eq!(
                oracle.visits.selected, oracle.selected,
                "{name} tx {i}: the sampled decision"
            );
        }
        let closed = tx_bench::closed_form_differential(tx, result, &limits)
            .unwrap_or_else(|| panic!("{name} tx {i}: no closed-form comparison"));
        assert_eq!(closed.selected, oracle.selected, "{name} tx {i}: selection");
        assert_eq!(closed.selects, oracle.selected, "{name} tx {i}: selects");
        assert!(
            closed.mismatches.is_empty(),
            "{name} tx {i}: the closed form differs from Plan::new: {:?}",
            &closed.mismatches[..closed.mismatches.len().min(4)]
        );
        assert_eq!(
            closed.compared,
            if oracle.selected { limits.len() } else { 0 },
            "{name} tx {i}"
        );

        // ----- The windowed call, the transaction alone, prefix zero -----
        let one = (std::slice::from_ref(tx), std::slice::from_ref(result));
        {
            let label = WINDOWED_LABEL;
            let what = format!("{name} tx {i} {label} fixed");
            let before = feed.host.status();
            let offers = windowed_fixed(bank, one.0, one.1, indexes);
            let after = feed.host.status();
            if !oracle.selected {
                // Filtered: a tap and a filtered count, nothing reserved,
                // offered, published or charged.
                assert!(offers.is_empty(), "{what}: {offers:?}");
                assert_eq!(
                    charges(&before, &after),
                    [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    "{what}"
                );
                feed.commits(0);
                continue;
            }
            assert_eq!(offers.len(), 1, "{what}: {offers:?}");
            let offer = offers[0];
            assert!(
                matches!(offer.outcome, mev_host::Publish::Published { .. }),
                "{what}: {:?}",
                offer.outcome
            );
            assert_eq!(offer.encoded, oracle.encoded_len, "{what}");
            assert_eq!(
                offer.plan,
                PlanFacts {
                    writes: oracle.writes,
                    writes_truncated: oracle.writes_truncated,
                    has_body: oracle.has_body,
                    body_len: oracle.body_len,
                    data_budget: oracle.data_budget,
                    total: oracle.total,
                    truncated: oracle.truncated,
                    floor: oracle.floor,
                },
                "{what}: the plan"
            );
            let payload = feed.commits(1).remove(0);
            export(&format!("{name}.tx{i}.{label}.fixed.bin"), &payload);
            let template = padded(&oracle.body);
            assert!(
                payload == template,
                "{what}: {} payload bytes, the oracle has {}; first difference at {:?}",
                payload.len(),
                template.len(),
                payload.iter().zip(&template).position(|(a, b)| a != b)
            );
            // A real call's charges: one tap, one reserved sequence, the
            // record published and charged to the call at its ring length.
            let ring = ring_bytes(&payload);
            assert_eq!(
                charges(&before, &after),
                [
                    1,
                    0,
                    1,
                    ring,
                    ring,
                    u64::from(oracle.truncated),
                    u64::from(oracle.floor),
                    0,
                    0,
                    0,
                    0,
                    1
                ],
                "{what}"
            );
        }

        if !oracle.selected {
            continue;
        }
        covered += 1;
        let what = format!("{name} tx {i}");
        assert!(oracle.dirty_scratch_identical, "{what}");
        assert_eq!(oracle.encoded_len, oracle.total, "{what}");
        let template = padded(&oracle.body);
        // The oracle is a record of this transaction.
        assert_eq!(
            &tx_commit(&template).fixed.signature[..],
            tx.signature().as_ref(),
            "{what}"
        );
        export(&format!("{name}.tx{i}.oracle.bin"), &template);

        // ----- The as-wired plan, the staged encoder, dirty memory -----
        // The oracle's plan (as `publish_commits` makes it for this
        // transaction alone) encodes into memory that is not zero, and a
        // fresh `Plan::new` of the same limit encodes the same bytes.
        for (ns, seq) in [(0u64, 0u64), (0x0102_0304_0506_0708, 0x1112_1314_1516_1718)] {
            let what = format!("{what} staged encode prefix {ns:#x}");
            let (total, encoded, replanned) = tx_bench::with_staged_encode(
                slot,
                bank_id,
                features,
                tx,
                result,
                indexes,
                |plan| {
                    let total = plan.total();
                    let mut out = vec![0xA5u8; total];
                    let len = plan.encode(ns, seq, &mut out);
                    let mut again = vec![0x5Au8; total];
                    let again_len = plan.plan_and_encode(ns, seq, &mut again);
                    (
                        total,
                        len.map(|len| out[..len].to_vec()),
                        again_len.map(|len| again[..len].to_vec()),
                    )
                },
            )
            .unwrap_or_else(|| panic!("{what}: no plan"));
            assert_eq!(total, oracle.total, "{what}");
            let staged = encoded.unwrap_or_else(|| panic!("{what}: the staged encoding"));
            assert_eq!(staged.len(), oracle.encoded_len, "{what}");
            assert!(
                replanned.as_deref() == Some(&staged[..]),
                "{what}: a fresh Plan::new differs"
            );
            let payload = padded(&staged);
            assert!(payload[staged.len()..].iter().all(|byte| *byte == 0));
            if (ns, seq) == (0, 0) {
                assert!(
                    staged == oracle.body,
                    "{what}: staged differs from the oracle"
                );
                assert!(payload == template, "{what}");
                export(&format!("{name}.tx{i}.same-plan.staged.bin"), &payload);
            } else {
                assert_static(&payload, &template, &what);
                assert_eq!(
                    (le_u64(&payload[0..8]), le_u64(&payload[24..32])),
                    (ns, seq),
                    "{what}"
                );
            }
        }
    }
    (wired, covered)
}

// ----- Legacy transactions under filters and caps -----

/// Data lengths of the subscribed destinations: around the 8-byte padding,
/// and one above every small budget.
const DATA_LENS: [usize; 5] = [0, 7, 8, 9, 300];

struct Setup {
    /// Subscribe by owner program (data of the owned accounts only) instead
    /// of by account key.
    by_owner: bool,
    flags: u32,
    max_account_bytes: u32,
    adjust: fn(&mut mev_host::HostConfig),
}

const DEFAULT: Setup = Setup {
    by_owner: false,
    flags: SUB_FULL_WRITE_SET,
    max_account_bytes: u32::MAX,
    adjust: |_| {},
};

enum Expect {
    /// Every record has its body and all its writes.
    Whole,
    /// Every record is the forced floor summary.
    Floors,
    /// No record carries account data.
    NoData,
    /// Whatever the caps give; printed, and equal across the routes.
    Printed,
}

/// One real call of five legacy transactions under `setup`:
/// 0. not processed (unknown blockhash);
/// 1. a transfer to a key nobody subscribed to;
/// 2. a transfer into the 300-byte destination;
/// 3. five instructions writing six accounts: the destinations of 0, 7, 8
///    and 9 data bytes, and a signer drained to zero lamports (closed);
/// 4. a transfer of more than the payer has, to a subscribed key: an
///    instruction error, only the fee payer's rollback is stored.
fn legacy(name: &str, setup: Setup, expect: Expect) {
    let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
    let bank = Bank::new_for_tests(&genesis.genesis_config);
    let owner = Pubkey::new_unique();
    let dests = DATA_LENS.map(|_| Pubkey::new_unique());
    for (key, len) in dests.iter().zip(DATA_LENS) {
        bank.store_account(key, &account(LAMPORTS_PER_SOL, &pattern(len), &owner));
    }
    let (to_fail, elsewhere) = (Pubkey::new_unique(), Pubkey::new_unique());
    let payers = [
        funded(&bank, 10 * LAMPORTS_PER_SOL),
        funded(&bank, 10 * LAMPORTS_PER_SOL),
        funded(&bank, 10 * LAMPORTS_PER_SOL),
        funded(&bank, 10 * LAMPORTS_PER_SOL),
        funded(&bank, LAMPORTS_PER_SOL),
    ];
    let drain = funded(&bank, LAMPORTS_PER_SOL);
    let blockhash = bank.last_blockhash();

    let mut keys = dests.to_vec();
    keys.extend([to_fail, drain.pubkey()]);
    let (owners, accounts): (&[Pubkey], &[Pubkey]) = if setup.by_owner {
        (std::slice::from_ref(&owner), &[][..])
    } else {
        (&[][..], &keys[..])
    };
    let mut feed = Feed::start_windowed(
        setup.adjust,
        setup.flags,
        setup.max_account_bytes,
        owners,
        accounts,
    );

    let mut instructions = dests[..4]
        .iter()
        .enumerate()
        .map(|(i, dest)| system_instruction::transfer(&payers[3].pubkey(), dest, 1_000 + i as u64))
        .collect::<Vec<_>>();
    instructions.push(system_instruction::transfer(
        &drain.pubkey(),
        &dests[0],
        LAMPORTS_PER_SOL,
    ));
    let txs = vec![
        system_transaction::transfer(&payers[0], &dests[4], 1, Hash::new_unique()),
        system_transaction::transfer(&payers[1], &elsewhere, LAMPORTS_PER_SOL, blockhash),
        system_transaction::transfer(&payers[2], &dests[4], LAMPORTS_PER_SOL, blockhash),
        Transaction::new_signed_with_payer(
            &instructions,
            Some(&payers[3].pubkey()),
            &[&payers[3], &drain],
            blockhash,
        ),
        system_transaction::transfer(&payers[4], &to_fail, 5 * LAMPORTS_PER_SOL, blockhash),
    ];
    let batch = bank.prepare_batch_for_tests(txs);
    let results = execute(&bank, &batch);
    assert!(results[0].is_err(), "{name}");
    assert!(results[1..].iter().all(|result| result.is_ok()), "{name}");

    let (wired, covered) = differential(
        &mut feed,
        &bank,
        name,
        batch.sanitized_transactions(),
        &results,
        TransactionIndexes::CommittedFrom(10),
    );
    assert!(
        wired.len() >= 2 && covered >= 2,
        "{name}: {covered} covered"
    );
    for payload in &wired {
        let record = tx_commit(payload);
        match expect {
            Expect::Whole => {
                assert!(!record.fixed.body_omitted() && !record.fixed.writes_truncated());
            }
            Expect::Floors => assert_floor(payload),
            Expect::NoData => assert!(record.writes().all(|write| write.data().is_empty())),
            Expect::Printed => {}
        }
    }
    drop(batch);
    finish_windowed(feed);
}

macro_rules! legacy_cases {
    ($($test:ident: $setup:expr, $expect:expr;)+) => {$(
        #[test]
        fn $test() {
            let name = concat!("tx_candidates::", stringify!($test));
            isolated(name, || legacy(stringify!($test), $setup, $expect));
        }
    )+};
}

legacy_cases! {
    legacy_by_key_with_the_full_write_set: DEFAULT, Expect::Whole;
    legacy_by_key_selected_data_only: Setup { flags: 0, ..DEFAULT }, Expect::Whole;
    legacy_by_owner_program: Setup { by_owner: true, flags: 0, ..DEFAULT }, Expect::Whole;
    legacy_by_owner_program_with_the_full_write_set:
        Setup { by_owner: true, ..DEFAULT }, Expect::Whole;
    legacy_account_cap_0: Setup { max_account_bytes: 0, ..DEFAULT }, Expect::NoData;
    legacy_account_cap_7: Setup { max_account_bytes: 7, ..DEFAULT }, Expect::Printed;
    legacy_account_cap_8: Setup { max_account_bytes: 8, ..DEFAULT }, Expect::Printed;
    legacy_account_cap_9: Setup { max_account_bytes: 9, ..DEFAULT }, Expect::Printed;
    legacy_record_cap_160:
        Setup { adjust: |config| config.limits.max_record_bytes = 160, ..DEFAULT },
        Expect::Printed;
    legacy_record_cap_512:
        Setup { adjust: |config| config.limits.max_record_bytes = 512, ..DEFAULT },
        Expect::Printed;
    legacy_record_cap_1024:
        Setup { adjust: |config| config.limits.max_record_bytes = 1024, ..DEFAULT },
        Expect::Printed;
    legacy_call_cap_0:
        Setup { adjust: |config| config.limits.max_commit_call_bytes = 0, ..DEFAULT },
        Expect::Floors;
    legacy_call_cap_407:
        Setup { adjust: |config| config.limits.max_commit_call_bytes = 407, ..DEFAULT },
        Expect::Printed;
    legacy_call_cap_700:
        Setup { adjust: |config| config.limits.max_commit_call_bytes = 700, ..DEFAULT },
        Expect::Printed;
    legacy_call_cap_1500:
        Setup { adjust: |config| config.limits.max_commit_call_bytes = 1500, ..DEFAULT },
        Expect::Printed;
    legacy_call_cap_2400:
        Setup { adjust: |config| config.limits.max_commit_call_bytes = 2400, ..DEFAULT },
        Expect::Printed;
}

// ----- Fees-only and no-op outcomes -----

/// A fees-only load failure (unknown program), a no-op (unfunded payer,
/// `relax_fee_payer_constraint`) and a success in one call: whatever each
/// stored, down to nothing, every route publishes the same records.
#[test]
fn fees_only_and_no_op_outcomes() {
    isolated("tx_candidates::fees_only_and_no_op_outcomes", || {
        let name = "fees_only_and_no_op_outcomes";
        let (bank, _forks) = no_op_bank();
        let (to_noop, to_fees, to_ok) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let fees_payer = funded(&bank, LAMPORTS_PER_SOL);
        let ok_payer = funded(&bank, 10 * LAMPORTS_PER_SOL);
        let unfunded = Keypair::new();
        let blockhash = bank.last_blockhash();
        let mut feed = windowed(SUB_FULL_WRITE_SET, &[], &[to_noop, to_fees, to_ok]);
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
        let no_op = system_transaction::transfer(&unfunded, &to_noop, LAMPORTS_PER_SOL, blockhash);
        let ok = system_transaction::transfer(&ok_payer, &to_ok, LAMPORTS_PER_SOL, blockhash);
        let batch = bank.prepare_batch_for_tests(vec![fees_only, no_op, ok]);
        let results = execute(&bank, &batch);
        let (wired, covered) = differential(
            &mut feed,
            &bank,
            name,
            batch.sanitized_transactions(),
            &results,
            TransactionIndexes::CommittedFrom(0),
        );
        // Selected by their account keys, whatever they stored.
        assert_eq!((wired.len(), covered), (3, 3), "{name}");
        // The success is the last record, with both its writes.
        let last = tx_commit(wired.last().unwrap());
        assert_eq!((last.fixed.err_code, last.writes().count()), (0, 2));
        // At least one record is an error that stored less than that.
        assert!(wired.iter().any(|payload| {
            let record = tx_commit(payload);
            record.fixed.err_code != 0 && record.writes().count() < 2
        }));
        drop(batch);
        finish_windowed(feed);
    });
}

// ----- V1: the resolved projection and the inline price -----

/// Real V1 transactions with inline configuration, a success and an
/// instruction error: the body is the resolved projection and
/// `compute_unit_price` the effective price, the same from every route.
#[test]
fn v1_projection_and_inline_price() {
    isolated("tx_candidates::v1_projection_and_inline_price", || {
        use {
            solana_message::{VersionedMessage, v1},
            solana_transaction::versioned::VersionedTransaction,
        };
        let name = "v1_projection_and_inline_price";
        let (to, to_fail, extra) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
        let mut bank = Bank::new_for_tests(&genesis.genesis_config);
        bank.activate_feature(&agave_feature_set::enable_tx_v1::id());
        let (bank, _forks) = bank.wrap_with_bank_forks_for_tests();
        let blockhash = bank.last_blockhash();
        bank.store_account(&extra, &account(1, &[5; 3], &Pubkey::new_unique()));
        let payer = funded(&bank, 10 * LAMPORTS_PER_SOL);
        let fail_payer = funded(&bank, LAMPORTS_PER_SOL);
        let mut feed = windowed(SUB_FULL_WRITE_SET, &[], &[to, to_fail]);

        let v1_tx = |payer: &Keypair, instructions: &[Instruction]| {
            let message = v1::Message::try_compile_with_config(
                &payer.pubkey(),
                instructions,
                blockhash,
                v1::TransactionConfig {
                    priority_fee: Some(3_000),
                    compute_unit_limit: Some(200_000),
                    loaded_accounts_data_size_limit: Some(64 * 1024 * 1024),
                    heap_size: Some(64 * 1024),
                },
            )
            .unwrap();
            VersionedTransaction::try_new(VersionedMessage::V1(message), &[payer]).unwrap()
        };
        let mut first = system_instruction::transfer(&payer.pubkey(), &to, LAMPORTS_PER_SOL);
        first.accounts.push(AccountMeta::new_readonly(extra, false));
        let second = system_instruction::transfer(&payer.pubkey(), &to, 2 * LAMPORTS_PER_SOL);
        let ok = v1_tx(&payer, &[first, second]);
        let fail = v1_tx(
            &fail_payer,
            &[
                system_instruction::transfer(&fail_payer.pubkey(), &to_fail, LAMPORTS_PER_SOL / 10),
                system_instruction::transfer(&fail_payer.pubkey(), &to_fail, 5 * LAMPORTS_PER_SOL),
            ],
        );
        let batch = bank.prepare_entry_batch(vec![ok, fail]).unwrap();
        let results = execute(&bank, &batch);
        let (wired, covered) = differential(
            &mut feed,
            &bank,
            name,
            batch.sanitized_transactions(),
            &results,
            TransactionIndexes::CommittedFrom(7),
        );
        assert_eq!((wired.len(), covered), (2, 2), "{name}");
        for (payload, failed) in wired.iter().zip([false, true]) {
            let record = tx_commit(payload);
            assert_eq!(record.fixed.compute_unit_price, 15_000);
            assert_eq!(record.fixed.err_code != 0, failed);
            assert_eq!(
                record.body().unwrap().fixed.version,
                TxVersion::V1.to_wire()
            );
            assert_eq!((record.fixed.ext_len, record.fixed.has_ext()), (0, false));
        }
        drop(batch);
        finish_windowed(feed);
    });
}

// ----- V0: keys loaded through an address lookup table -----

/// A real V0 transaction whose message loads one writable and one
/// read-only key through an on-chain lookup table: the body carries the
/// resolved keys in order (static, loaded writable, loaded read-only), the
/// table's key and the effective writable bits, the same from every route.
#[test]
fn v0_loaded_keys_and_lookup_table() {
    isolated("tx_candidates::v0_loaded_keys_and_lookup_table", || {
        use {
            solana_address_lookup_table_interface::state::{AddressLookupTable, LookupTableMeta},
            solana_message::{AddressLookupTableAccount, VersionedMessage, v0},
            solana_transaction::versioned::VersionedTransaction,
        };
        let name = "v0_loaded_keys_and_lookup_table";
        let owner = Pubkey::new_unique();
        let (table, loaded_writable, loaded_readonly) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
        let bank0 = Bank::new_for_tests(&genesis.genesis_config);
        bank0.store_account(
            &loaded_writable,
            &account(LAMPORTS_PER_SOL, &pattern(41), &owner),
        );
        bank0.store_account(&loaded_readonly, &account(1, &[5; 3], &owner));
        let addresses = vec![loaded_writable, loaded_readonly];
        let data = AddressLookupTable {
            meta: LookupTableMeta::default(),
            addresses: std::borrow::Cow::Owned(addresses.clone()),
        }
        .serialize_for_tests()
        .unwrap();
        bank0.store_account(
            &table,
            &account(
                LAMPORTS_PER_SOL,
                &data,
                &solana_address_lookup_table_interface::program::id(),
            ),
        );
        let payer = funded(&bank0, 10 * LAMPORTS_PER_SOL);
        // A later slot than the table's last extension: its addresses are
        // active.
        let (bank0, _forks) = bank0.wrap_with_bank_forks_for_tests();
        let bank = Bank::new_from_parent(Arc::clone(&bank0), SlotLeader::default(), 1);
        let mut feed = windowed(SUB_FULL_WRITE_SET, &[owner], &[]);

        let mut transfer =
            system_instruction::transfer(&payer.pubkey(), &loaded_writable, LAMPORTS_PER_SOL);
        transfer
            .accounts
            .push(AccountMeta::new_readonly(loaded_readonly, false));
        let message = v0::Message::try_compile(
            &payer.pubkey(),
            &[transfer],
            &[AddressLookupTableAccount {
                key: table,
                addresses,
            }],
            bank.last_blockhash(),
        )
        .unwrap();
        assert_eq!(message.address_table_lookups.len(), 1);
        assert_eq!(
            (
                message.address_table_lookups[0].writable_indexes.len(),
                message.address_table_lookups[0].readonly_indexes.len()
            ),
            (1, 1)
        );
        let tx = VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer]).unwrap();
        let batch = bank.prepare_entry_batch(vec![tx]).unwrap();
        let results = execute(&bank, &batch);
        assert!(
            results[0].was_processed_with_successful_result(),
            "{:?}",
            results[0].flattened_result()
        );
        let (wired, covered) = differential(
            &mut feed,
            &bank,
            name,
            batch.sanitized_transactions(),
            &results,
            TransactionIndexes::CommittedFrom(0),
        );
        assert_eq!((wired.len(), covered), (1, 1), "{name}");
        let record = tx_commit(&wired[0]);
        let body = record.body().unwrap();
        assert_eq!(body.fixed.version, TxVersion::V0.to_wire());
        assert_eq!(
            (
                body.fixed.num_lookup_tables,
                body.fixed.num_loaded_writable,
                body.fixed.num_loaded_readonly
            ),
            (1, 1, 1)
        );
        assert_eq!(
            body.lookup_table_keys().iter().copied().collect::<Vec<_>>(),
            vec![table.to_bytes()]
        );
        let keys = body.keys().iter().copied().collect::<Vec<_>>();
        let statics = usize::from(body.fixed.num_static_keys);
        assert_eq!(keys.len(), statics + 2);
        assert_eq!(keys[statics], loaded_writable.to_bytes());
        assert_eq!(keys[statics + 1], loaded_readonly.to_bytes());
        assert_eq!(body.is_writable(statics), Some(true));
        assert_eq!(body.is_writable(statics + 1), Some(false));
        // The loaded writable account's post-image, whole.
        let write = record
            .writes()
            .find(|write| write.fixed.pubkey == loaded_writable.to_bytes())
            .unwrap();
        assert_eq!(write.data(), &pattern(41)[..]);

        // The sampled decision's lookups by role on this prepared processed
        // transaction (diagnostics, outside any route): message keys payer,
        // System Program (static), then the loaded writable and the loaded
        // read-only key, last; no key subscribed, so all four are looked
        // up. Stored owners: System Program (the payer; a message key, so
        // not looked up again), then `owner`, the hit. The last owner is
        // not the previous stored owner: no adjacent skip.
        let sanitized = &batch.sanitized_transactions()[0];
        let processed = results[0].processed_transaction().unwrap();
        let message_keys = sanitized.account_keys().iter().copied().collect::<Vec<_>>();
        assert_eq!(
            message_keys,
            [
                payer.pubkey(),
                solana_system_interface::program::id(),
                loaded_writable,
                loaded_readonly
            ]
        );
        let visits = mev_host::with_publisher(|publisher| {
            let tap = publisher.tap().unwrap();
            let filter = tap.filter();
            assert!(filter.full_write_set());
            tx_bench::decision_visits(filter, sanitized, processed)
        })
        .unwrap();
        let want = tx_bench::DecisionVisits {
            selected: true,
            message_keys: 4,
            owner_lookups: 1,
            owner_lookups_of_message_keys: 0,
            repeated_owner_lookups: 0,
            adjacent_skips: 0,
        };
        assert_eq!(visits, want, "{name}: once per key");
        // The staged oracle reports the same decision under the same filter.
        let oracle = tx_bench::staged_oracle(
            bank.slot(),
            bank.bank_id(),
            &bank.feature_set,
            sanitized,
            &results[0],
            TransactionIndexes::CommittedFrom(0),
        )
        .unwrap();
        assert_eq!(oracle.visits, want, "{name}: the oracle's visits");
        drop(batch);
        finish_windowed(feed);
    });
}

// ----- Refused offers through the gated wrappers -----

/// One executed transfer into a subscribed key, to replay.
fn one_transfer(bank: &Bank, key: &Pubkey) -> Vec<Transaction> {
    let payer = funded(bank, 100 * LAMPORTS_PER_SOL);
    vec![system_transaction::transfer(
        &payer,
        key,
        LAMPORTS_PER_SOL,
        bank.last_blockhash(),
    )]
}

/// Without a pool ring every route's match is a `dropped_no_ring` loss:
/// nothing published, nothing charged to the call, no floor summary.
#[test]
fn without_a_pool_ring_no_route_publishes_or_charges() {
    isolated(
        "tx_candidates::without_a_pool_ring_no_route_publishes_or_charges",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let txs = one_transfer(&bank, &key);
            let feed = windowed_with(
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
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            for (route, label) in ROUTES.iter().enumerate() {
                let before = feed.host.status().totals;
                live(
                    route,
                    &bank,
                    batch.sanitized_transactions(),
                    &results,
                    TransactionIndexes::CommittedFrom(0),
                );
                let after = feed.host.status().totals;
                assert_eq!(
                    moved(&before, &after),
                    [0, 0, 0, 0, 0, 0, 0, 1, 0],
                    "{label}"
                );
                assert_eq!(after.taps - before.taps, 1, "{label}");
            }
            assert!(feed.host.is_active());
            drop(batch);
            finish_windowed(feed);
        },
    );
}

/// Every record and loss the pool rings hold now.
fn drain_pools(feed: &mut Feed, records: &mut Vec<Vec<u8>>, lost: &mut u64) {
    for pool in feed.pools.iter_mut() {
        for item in drain(pool) {
            match item {
                Item::Record { kind, payload, .. } => {
                    assert_eq!(kind, KIND_TX_COMMIT);
                    records.push(payload);
                }
                Item::Loss { lost: count } => *lost += count,
            }
        }
    }
}

/// Each route in turn fills the undrained pool ring until two offers are
/// refused: the refused records are ring-full drops, never published and
/// never charged, and the charged call bytes are exactly the ring bytes of
/// the records the runner then reads. The first record of every route is
/// the unmodified publisher's outside the two live fields.
#[test]
fn a_full_pool_ring_refuses_every_route_without_a_charge() {
    isolated(
        "tx_candidates::a_full_pool_ring_refuses_every_route_without_a_charge",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let txs = one_transfer(&bank, &key);
            let mut feed = windowed(0, &[], &[key]);
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            let mut wired: Option<Vec<u8>> = None;
            for (route, label) in ROUTES.iter().enumerate() {
                let before = feed.host.status().totals;
                let mut calls = 0u64;
                while feed.host.status().totals.dropped_ring_full - before.dropped_ring_full < 2 {
                    live(
                        route,
                        &bank,
                        batch.sanitized_transactions(),
                        &results,
                        TransactionIndexes::CommittedFrom(0),
                    );
                    calls += 1;
                    assert!(calls < 1_000, "{label}: the ring never filled");
                }
                let after = feed.host.status().totals;
                let counters = moved(&before, &after);
                let published = counters[0];
                assert_eq!(published, calls - 2, "{label}");
                assert_eq!(counters[6..], [2, 0, 0], "{label}");
                assert_eq!(after.taps - before.taps, calls, "{label}");
                // Refused and retried offers are within the plan: no
                // fallback.
                assert_eq!(
                    after.tx_commit_plan_fallback_calls, before.tx_commit_plan_fallback_calls,
                    "{label}"
                );

                let (mut records, mut lost) = (Vec::new(), 0u64);
                wait_until("the full ring", || {
                    drain_pools(&mut feed, &mut records, &mut lost);
                    records.len() as u64 == published && lost == 2
                });
                let ring = records
                    .iter()
                    .map(|payload| ring_bytes(payload))
                    .sum::<u64>();
                assert_eq!((counters[1], counters[5]), (ring, ring), "{label}");
                let seqs = records
                    .iter()
                    .map(|payload| tx_commit(payload).fixed.prefix.commit_seq)
                    .collect::<Vec<_>>();
                assert!(
                    seqs.windows(2).all(|pair| pair[1] == pair[0] + 1),
                    "{label}"
                );
                match &wired {
                    None => wired = Some(records.remove(0)),
                    Some(wired) => {
                        for (n, record) in records.iter().enumerate() {
                            assert_static(record, wired, &format!("{label} record {n}"));
                        }
                    }
                }
                assert!(feed.host.is_active(), "{label}");
            }
            drop(batch);
            finish_windowed(feed);
        },
    );
}

// ----- A call nothing in the subscription selects -----

/// A real executed transfer under a subscription to an owner and an account
/// it does not touch: through every route the call is one tap and one
/// filtered transaction, and nothing else. No sequence is reserved, no pool
/// ring is claimed, nothing is offered, published, charged or dropped, and
/// the runner's pool rings stay empty. Under the empty subscription (flags
/// 0, no owner, no account) the same call is one tap and nothing else, not
/// even a filtered count.
#[test]
fn a_call_nothing_selects_moves_only_taps_and_filtered() {
    isolated(
        "tx_candidates::a_call_nothing_selects_moves_only_taps_and_filtered",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let txs = one_transfer(&bank, &key);
            let mut feed = windowed(
                SUB_FULL_WRITE_SET,
                &[Pubkey::new_unique()],
                &[Pubkey::new_unique()],
            );
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            assert!(results[0].was_processed_with_successful_result());
            for (route, label) in ROUTES.iter().enumerate() {
                for _ in 0..3 {
                    let before = feed.host.status();
                    live(
                        route,
                        &bank,
                        batch.sanitized_transactions(),
                        &results,
                        TransactionIndexes::CommittedFrom(0),
                    );
                    let after = feed.host.status();
                    assert_eq!(
                        charges(&before, &after),
                        [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        "{label}"
                    );
                    assert_eq!(after.totals.wakes, before.totals.wakes, "{label}");
                    assert_eq!(
                        (after.pool_rings_claimed, before.pool_rings_claimed),
                        (0, 0),
                        "{label}"
                    );
                }
                feed.commits(0);
            }
            // The closed-form scan agrees: not selected, nothing planned.
            let tx = &batch.sanitized_transactions()[0];
            let closed = tx_bench::closed_form_differential(tx, &results[0], &limits()).unwrap();
            assert!(!closed.selected && !closed.selects && closed.compared == 0);
            finish_windowed(feed);

            // The empty subscription.
            let mut feed = windowed(0, &[], &[]);
            for (route, label) in ROUTES.iter().enumerate() {
                let before = feed.host.status();
                live(
                    route,
                    &bank,
                    batch.sanitized_transactions(),
                    &results,
                    TransactionIndexes::CommittedFrom(0),
                );
                let after = feed.host.status();
                assert_eq!(
                    charges(&before, &after),
                    [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    "empty subscription {label}"
                );
                assert_eq!(after.totals.wakes, before.totals.wakes, "{label}");
                feed.commits(0);
            }
            drop(batch);
            finish_windowed(feed);
        },
    );
}

// ----- Match bits at the bitmap's word edges -----

/// Input positions at the edges of the windowed call's match bitmap words.
const EDGES: [usize; 8] = [0, 63, 64, 127, 128, 191, 192, 255];

/// A call of [`tx_bench::MAX_PLANNED`] positions whose selected, executed
/// transfers sit at [`EDGES`] and every other position holds an
/// unprocessed transaction; once with every result, once with the results
/// ending at position 192 (the transfers at 192 and 255 then take no part).
/// Through every route: one record per selected position, in position
/// order, with that position's per-transaction index (`1000 + position`),
/// or with the committed ordinal (`5 + k`) where the indexes number the
/// committed transactions; the same counters and bytes from every route,
/// one reserved `commit_seq` per record and no plan fallback.
#[test]
fn match_bits_at_word_edges_keep_positions_and_ordinals() {
    isolated(
        "tx_candidates::match_bits_at_word_edges_keep_positions_and_ordinals",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let keys = EDGES.map(|_| Pubkey::new_unique());
            let transfers = keys
                .iter()
                .flat_map(|key| one_transfer(&bank, key))
                .collect::<Vec<_>>();
            let mut feed = windowed(SUB_FULL_WRITE_SET, &[], &keys);
            let batch = bank.prepare_batch_for_tests(transfers);
            let sanitized = batch.sanitized_transactions();
            let per_position = (0..tx_bench::MAX_PLANNED)
                .map(|position| 1_000 + position)
                .collect::<Vec<_>>();
            for (results_len, published) in [(tx_bench::MAX_PLANNED, 8usize), (192, 6)] {
                let mut executed = execute(&bank, &batch).into_iter();
                let mut txs = Vec::new();
                let mut results = Vec::new();
                for position in 0..tx_bench::MAX_PLANNED {
                    match EDGES.iter().position(|edge| *edge == position) {
                        Some(k) => {
                            txs.push(sanitized[k].clone());
                            let result = executed.next().unwrap();
                            assert!(result.was_processed_with_successful_result());
                            results.push(result);
                        }
                        None => {
                            txs.push(sanitized[0].clone());
                            results.push(Err(
                                solana_transaction_error::TransactionError::AccountNotFound,
                            ));
                        }
                    }
                }
                results.truncate(results_len);
                for indexes in [
                    TransactionIndexes::PerTransaction(&per_position),
                    TransactionIndexes::CommittedFrom(5),
                ] {
                    let mut wired: Option<([u64; 12], Vec<Vec<u8>>)> = None;
                    for (route, label) in ROUTES.iter().enumerate() {
                        let what = format!("{results_len} results {indexes:?} {label}");
                        let before = feed.host.status();
                        live(route, &bank, &txs, &results, indexes);
                        let after = feed.host.status();
                        let counted = charges(&before, &after);
                        assert_eq!(counted[0], 1, "{what}: taps");
                        assert_eq!(counted[2], published as u64, "{what}: published");
                        assert_eq!(counted[10], 0, "{what}: plan fallback");
                        assert_eq!(counted[11], published as u64, "{what}: commit_seq");
                        let payloads = feed.commits(published);
                        for (k, payload) in payloads.iter().enumerate() {
                            let record = tx_commit(payload);
                            assert_eq!(
                                &record.fixed.signature[..],
                                sanitized[k].signature().as_ref(),
                                "{what} record {k}"
                            );
                            let index = match indexes {
                                TransactionIndexes::PerTransaction(_) => 1_000 + EDGES[k],
                                _ => 5 + k,
                            };
                            assert_eq!(record.fixed.tx_index as usize, index, "{what} record {k}");
                        }
                        match &wired {
                            None => wired = Some((counted, payloads)),
                            Some((want, records)) => {
                                assert_eq!(&counted, want, "{what}: counters");
                                for (k, (got, want)) in payloads.iter().zip(records).enumerate() {
                                    assert_static(got, want, &format!("{what} record {k}"));
                                }
                            }
                        }
                    }
                }
            }
            drop(batch);
            finish_windowed(feed);
        },
    );
}

// ----- The windowed call beyond its plan -----

/// A slice of more than [`tx_bench::MAX_PLANNED`] transactions, most of
/// them not processed: the windowed route counts one plan fallback per call
/// and publishes what the unmodified publisher publishes for the same call,
/// with the same counters; the staged route counts none.
#[test]
fn a_call_beyond_the_plan_is_the_staged_call_counted_once() {
    isolated(
        "tx_candidates::a_call_beyond_the_plan_is_the_staged_call_counted_once",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let txs = one_transfer(&bank, &key);
            let mut feed = windowed(SUB_FULL_WRITE_SET, &[], &[key]);
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            assert!(results[0].was_processed_with_successful_result());
            // The executed transfer, then the same transaction unprocessed
            // up to 257 positions: one record per call.
            let tx = batch.sanitized_transactions()[0].clone();
            let n = tx_bench::MAX_PLANNED + 1;
            let many = vec![tx; n];
            let mut many_results = results;
            many_results.resize_with(n, || {
                Err(solana_transaction_error::TransactionError::AccountNotFound)
            });
            let mut wired: Option<([u64; 12], Vec<u8>)> = None;
            for (route, label) in ROUTES.iter().enumerate() {
                let before = feed.host.status();
                live(
                    route,
                    &bank,
                    &many,
                    &many_results,
                    TransactionIndexes::CommittedFrom(0),
                );
                let after = feed.host.status();
                let mut counted = charges(&before, &after);
                let fallback = counted[10];
                assert_eq!(
                    fallback,
                    u64::from(route == WINDOWED_ROUTE),
                    "{label}: fallbacks"
                );
                counted[10] = 0;
                let payload = feed.commits(1).remove(0);
                match &wired {
                    None => wired = Some((counted, payload)),
                    Some((want, record)) => {
                        assert_eq!(&counted, want, "{label}: counters");
                        assert_static(&payload, record, label);
                    }
                }
            }
            drop(batch);
            finish_windowed(feed);
        },
    );
}

// ----- The plan fallback total across host replacement -----

/// `tx_commit_plan_fallback_calls` is one count for the OS process, not
/// for a host (design 26.4). In this test's own fresh child process (so the
/// absolute 0 at the start is this process's): every attached windowed call
/// of more than [`tx_bench::MAX_PLANNED`] transactions counts once by the
/// slice's length, its results zip-short or not; a planned call of 1 or 256
/// positions and the staged route's call of 257 count nothing; with the
/// session gone, or the host uninstalled, nothing counts; reattaching keeps
/// the total; a second, distinct host installed in the same process after
/// the first was uninstalled and shut down starts from the first host's
/// total, and its own call of 257 adds exactly one, seen through both.
#[test]
fn the_plan_fallback_total_outlives_its_host() {
    isolated(
        "tx_candidates::the_plan_fallback_total_outlives_its_host",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let txs = one_transfer(&bank, &key);
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            assert!(results[0].was_processed_with_successful_result());
            let unprocessed = || Err(solana_transaction_error::TransactionError::AccountNotFound);
            // The executed transfer, then the same transaction unprocessed
            // up to 257 positions; nothing in the subscription selects it,
            // so no route publishes and no ring needs draining.
            let n = tx_bench::MAX_PLANNED + 1;
            let many = vec![batch.sanitized_transactions()[0].clone(); n];
            let mut full = results;
            full.resize_with(n, unprocessed);
            let one: Vec<TransactionProcessingResult> = vec![unprocessed()];
            let none: Vec<TransactionProcessingResult> = Vec::new();
            let owner = Pubkey::new_unique();
            let account = Pubkey::new_unique();
            let start = || windowed(0, &[owner], &[account]);
            let total = |host: &Host| host.status().totals.tx_commit_plan_fallback_calls;
            let call = |route: usize, txs: &[Tx], results: &[TransactionProcessingResult]| {
                live(
                    route,
                    &bank,
                    txs,
                    results,
                    TransactionIndexes::CommittedFrom(0),
                );
            };

            let mut feed = start();
            let first = Arc::clone(&feed.host);
            let mut want = total(&first);
            assert_eq!(want, 0, "a fresh process starts at 0");

            // Attached: once per windowed call beyond the plan, whatever the
            // length of its results.
            let label = WINDOWED_LABEL;
            for results in [&full[..], &one[..], &none[..]] {
                call(WINDOWED_ROUTE, &many, results);
                want += 1;
                assert_eq!(total(&first), want, "{label}: {} results", results.len());
            }
            // Planned windowed calls and the staged route: none.
            for (route, label) in ROUTES.iter().enumerate() {
                call(
                    route,
                    &many[..tx_bench::MAX_PLANNED],
                    &full[..tx_bench::MAX_PLANNED],
                );
                call(route, &many[..1], &full[..1]);
                if route != WINDOWED_ROUTE {
                    call(route, &many, &full);
                }
                assert_eq!(total(&first), want, "{label}: no fallback");
            }

            // Detached: the gate is shut and nothing counts.
            feed.runner.goodbye();
            wait_until("the Goodbye", || {
                !first.status().attached && !mev_host::enabled()
            });
            assert_eq!(total(&first), want, "a detach keeps the total");
            call(WINDOWED_ROUTE, &many, &full);
            assert_eq!(total(&first), want, "detached calls count nothing");

            // Reattached to the same host: the total is kept, and an
            // attached call counts again. The socket is the host's own
            // (`Feed`'s directory keeps it alive until `finish`).
            let runner = attach(&first, &first.config().socket_path);
            feed.ring2 = runner.ring(RING_STANDALONE_STORES);
            feed.events = runner.ring(RING_EVENTS);
            feed.pools = (FIRST_POOL_RING..first.config().layout.feed_ring_count)
                .map(|ring_id| runner.ring(ring_id))
                .collect();
            feed.runner = runner;
            feed.runner
                .subscribe_with(1, 0, u32::MAX, &[owner.to_bytes()], &[account.to_bytes()]);
            wait_record(&mut feed.events, KIND_SUBSCRIPTION_ACTIVE);
            wait_until("the hook gate", mev_host::enabled);
            assert_eq!(total(&first), want, "a reattach keeps the total");
            call(WINDOWED_ROUTE, &many, &full);
            want += 1;
            assert_eq!(total(&first), want, "reattached");

            // The first host uninstalled and shut down: nothing counts.
            finish_windowed(feed);
            call(WINDOWED_ROUTE, &many, &full);
            assert_eq!(total(&first), want, "uninstalled");

            // A second, distinct host in the same process carries the total
            // on, before and after its own call beyond the plan.
            let feed = start();
            let second = Arc::clone(&feed.host);
            assert!(!Arc::ptr_eq(&first, &second), "a distinct host");
            assert_eq!(total(&second), want, "the second host inherits the total");
            assert_eq!(total(&first), want);
            call(WINDOWED_ROUTE, &many, &none);
            want += 1;
            assert_eq!(total(&second), want, "the second host's own call");
            assert_eq!(total(&first), want, "one count for the process");
            call(WINDOWED_ROUTE, &many[..tx_bench::MAX_PLANNED], &none);
            assert_eq!(total(&second), want, "planned on the second host");

            drop(batch);
            finish_windowed(feed);
            drop(first);
        },
    );
}

// ----- The plan fallback and closed-window maxima in `mev-feed` -----

/// The service window of [`the_fallback_total_and_closed_window_maxima_reach_mev_feed`].
const MAXIMA_WINDOW_NS: u64 = 1_000_000_000;
/// Its share: 100 ms of five 1 s epochs. All charges of the test together
/// stay below it.
const MAXIMA_PPM: u64 = 20_000;
/// Its `mev-feed` period: one periodic datapoint, at the close of E2.
const MAXIMA_METRICS_NS: u64 = 5_000_000_000;
/// The counting clock's step of the one exact call of E1 to E4: its
/// prefix, and its whole charge (a miss: no suffix).
const MAXIMA_STEPS_NS: [u64; 4] = [2_000_000, 5_000_000, 3_000_000, 30_000_000];
/// The service clock at the end of E1 to E3, after T0: E2 is 4 s long.
const MAXIMA_CLOSES_NS: [u64; 3] = [1_000_000_000, 5_000_000_000, 6_000_000_000];

/// The `mev-feed` datapoints of a windowed host carry the process-lifetime
/// plan fallback total and the independent closed-window maxima, through
/// the real periodic and final reports.
///
/// One executed transfer is prepared and executed before any host exists
/// (no tap of this thread precedes the measured calls). The windowed host
/// runs on a manual service clock (T0, frozen between the test's moves), a
/// 1 s window at 20,000 ppm and a 5 s metrics period, under a subscription
/// that selects nothing. Each of epochs E1 to E4 has exactly one call of
/// the real runtime route on the counting clock
/// (`TX_TAP_WINDOWED_COUNTED`), the first of its epoch so exact (weight 1),
/// a miss whose charge is one counting-clock step: E1 the one call of
/// 257 positions (beyond the plan: one fallback), 2 ms; E2, E3 and E4 a
/// call of 1 position, 5 ms, 3 ms and 30 ms. The clock moves to T0 + 1 s
/// (E1 closes), T0 + 5 s (E2 closes, 4 s long, and the periodic datapoint
/// is taken in the same service tick, after the close) and T0 + 6 s (E3
/// closes); each move waits for its own epoch's assessment. E4 is never
/// closed, and the host is shut down.
///
/// Periodic: peak 5 ms (E2) and share 2,000 ppm (E1, 2 ms / 1 s; E2's is
/// 1,250), taps 2, tap time 7 ms, fallback total 1. Final: E3 alone (3 ms,
/// 3,000 ppm), taps 2 and tap time 33 ms (E3 and the open E4), fallback
/// total still 1, one shutdown detach and no other. The budget is judged by
/// the sums instead: 2, 7 and 10 ms of five, eight and eight seconds. No
/// assessment crosses; nothing is published, reserved or claimed by a call. The
/// control records of the attach (before the baseline) are itemized on
/// their own. The result is printed as one JSON line
/// (`MEV_TX_WINDOW_MAXIMA`) and exported as `window_maxima_samples.json`.
#[test]
fn the_fallback_total_and_closed_window_maxima_reach_mev_feed() {
    isolated(
        "tx_candidates::the_fallback_total_and_closed_window_maxima_reach_mev_feed",
        || {
            use std::sync::atomic::Ordering::SeqCst;

            const COUNTED_WINDOWED: u8 = mev_host::Publisher::TX_TAP_WINDOWED_COUNTED;
            // ----- Prepared and executed before any host exists -----
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let txs = one_transfer(&bank, &key);
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            assert!(results[0].was_processed_with_successful_result());
            // The executed transfer, then the same transaction unprocessed
            // up to 257 positions.
            let n = tx_bench::MAX_PLANNED + 1;
            let many = vec![batch.sanitized_transactions()[0].clone(); n];
            let mut full = results;
            full.resize_with(n, || {
                Err(solana_transaction_error::TransactionError::AccountNotFound)
            });

            // ----- The windowed host on a manual service clock -----
            let mut clock = None;
            let mut feed = windowed_with(
                |config| {
                    clock = Some(manual_clock(config));
                    config.timing.tap_share_window_ns = MAXIMA_WINDOW_NS;
                    config.timing.tap_share_ppm = MAXIMA_PPM;
                    config.timing.metrics_period_ns = MAXIMA_METRICS_NS;
                },
                SUB_FULL_WRITE_SET,
                &[Pubkey::new_unique()],
                &[Pubkey::new_unique()],
            );
            let clock = clock.expect("the manual clock");
            let host = Arc::clone(&feed.host);
            host.capture_feed_samples();
            let t0 = clock.load(SeqCst);
            let generation = feed.runner.generation;
            let budget = mev_api::control::DetachReason::Budget.to_wire() as usize;
            let shutdown = mev_api::control::DetachReason::Shutdown.to_wire() as usize;

            // ----- The baseline, after the attach's control records -----
            let drain_rings =
                |feed: &mut Feed, found: &mut Vec<(&'static str, u16, u64, usize)>| {
                    let mut rings = vec![("events", &mut feed.events), ("ring2", &mut feed.ring2)];
                    rings.extend(feed.pools.iter_mut().map(|ring| ("pool", ring)));
                    for (name, ring) in rings {
                        for item in drain(ring) {
                            match item {
                                Item::Record { kind, seq, payload } => {
                                    found.push((name, kind, seq, payload.len()))
                                }
                                Item::Loss { lost } => panic!("loss on {name}: {lost}"),
                            }
                        }
                    }
                };
            let mut setup_records = Vec::new();
            drain_rings(&mut feed, &mut setup_records);
            let (first_epoch, first_start) = host.service_epoch();
            assert_eq!(first_start, t0, "E1 opened at T0 on the service clock");
            assert!(host.service_assessments().is_empty(), "nothing closed yet");
            assert!(host.feed_samples().is_empty(), "no datapoint yet");
            let pre = host.status();
            assert!(pre.attached && pre.generation == generation);
            assert_eq!(
                (pre.totals.taps, pre.totals.tap_ns),
                (0, 0),
                "no tap before the first call"
            );
            assert_eq!(
                pre.totals.tx_commit_plan_fallback_calls, 0,
                "a fresh process starts at 0"
            );
            assert_eq!(host.service_window_mode_refusals(), 0);
            let _ = mev_host::Publisher::take_tx_window_charge();

            // ----- One exact call per epoch, each awaited closed -----
            let mut calls = Vec::new();
            let mut assessed_at = Vec::new();
            let mut call_records = Vec::new();
            for (i, step) in MAXIMA_STEPS_NS.into_iter().enumerate() {
                let epoch = first_epoch + i as u64;
                let start = if i == 0 { 0 } else { MAXIMA_CLOSES_NS[i - 1] };
                assert_eq!(
                    host.service_epoch(),
                    (epoch, t0 + start),
                    "E{}: the open epoch",
                    i + 1
                );
                let (txs, results) = if i == 0 {
                    (&many[..], &full[..])
                } else {
                    (&many[..1], &full[..1])
                };
                let before = host.status();
                mev_host::Publisher::set_tx_counting_clock(1 << 40, step);
                witnessed(true, "counted windowed", || {
                    tx_bench::publish_commits_sampled_as::<COUNTED_WINDOWED, _>(
                        bank.slot(),
                        bank.bank_id(),
                        &bank.feature_set,
                        txs,
                        results,
                        TransactionIndexes::CommittedFrom(0),
                    )
                });
                let reads = mev_host::Publisher::tx_counting_clock_reads();
                let after = host.status();
                let charge =
                    mev_host::Publisher::take_tx_window_charge().expect("one charge record");
                assert_eq!(
                    mev_host::Publisher::take_tx_window_charge(),
                    None,
                    "E{}: one record",
                    i + 1
                );
                // An exact miss: entry and decision stamped, nothing else.
                assert_eq!(reads, 2, "E{}: counting-clock reads", i + 1);
                assert_eq!(
                    (
                        charge.generation,
                        charge.entry_epoch,
                        charge.receipt_epoch,
                        charge.weight,
                        charge.selected,
                    ),
                    (generation, epoch, epoch, 1, false),
                    "E{}: {charge:?}",
                    i + 1
                );
                assert_eq!(
                    (
                        charge.prefix_ns,
                        charge.suffix_ns,
                        charge.amount,
                        charge.cumulative
                    ),
                    (step, 0, step, step),
                    "E{}: {charge:?}",
                    i + 1
                );
                // One tap and one filtered transaction (the one processed
                // position); a fallback for the call of 257 only; nothing
                // published, charged to the call, reserved or claimed.
                assert_eq!(
                    charges(&before, &after),
                    [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, u64::from(i == 0), 0],
                    "E{}",
                    i + 1
                );
                assert_eq!(
                    after.totals.tap_ns - before.totals.tap_ns,
                    step,
                    "E{}: tap_ns",
                    i + 1
                );
                assert_eq!(after.pool_rings_claimed, 0, "E{}: no claim", i + 1);
                assert_eq!(
                    after.totals.tx_commit_plan_fallback_calls,
                    1,
                    "E{}: the process total",
                    i + 1
                );
                // No record on any ring.
                feed.commits(0);
                drain_rings(&mut feed, &mut call_records);
                assert!(call_records.is_empty(), "E{}: {call_records:?}", i + 1);
                calls.push(charge);

                // Close E1 to E3; E4 stays open.
                if let Some(&close) = MAXIMA_CLOSES_NS.get(i) {
                    clock.store(t0 + close, SeqCst);
                    wait_until("the epoch's own assessment", || {
                        host.service_epoch() == (epoch + 1, t0 + close)
                            && host.service_assessments().len() > i
                    });
                    if i == 1 {
                        // The periodic datapoint of the same tick as E2's
                        // close (the close is first).
                        wait_until("the periodic datapoint", || !host.feed_samples().is_empty());
                    }
                    assessed_at.push(host.status());
                    assert_eq!(
                        host.service_assessments().len(),
                        i + 1,
                        "E{}: one assessment per close",
                        i + 1
                    );
                    assert_eq!(
                        host.feed_samples().len(),
                        usize::from(i >= 1),
                        "E{}: datapoints",
                        i + 1
                    );
                }
            }

            // ----- The closed epochs, as the service assessed them -----
            let assessments = host.service_assessments();
            let want = [
                (0, MAXIMA_CLOSES_NS[0], MAXIMA_STEPS_NS[0], 2_000),
                (
                    MAXIMA_CLOSES_NS[0],
                    MAXIMA_CLOSES_NS[1],
                    MAXIMA_STEPS_NS[1],
                    1_250,
                ),
                (
                    MAXIMA_CLOSES_NS[1],
                    MAXIMA_CLOSES_NS[2],
                    MAXIMA_STEPS_NS[2],
                    3_000,
                ),
            ];
            assert_eq!(assessments.len(), want.len());
            let ledger = assessments[0].ledger;
            for (k, (assessment, (start, end, peak, share))) in
                assessments.iter().zip(want).enumerate()
            {
                assert_eq!(
                    (
                        assessment.generation,
                        assessment.ledger,
                        assessment.epoch,
                        assessment.start_ns,
                        assessment.end_ns,
                        assessment.length_ns,
                        assessment.ppm,
                        assessment.peak_ns,
                        assessment.share_ppm,
                    ),
                    (
                        generation,
                        ledger,
                        first_epoch + k as u64,
                        t0 + start,
                        t0 + end,
                        end - start,
                        MAXIMA_PPM,
                        peak,
                        share,
                    ),
                    "E{}: {assessment:?}",
                    k + 1
                );
                // What decides: this window with those before it, the ones
                // from before the session nominal and empty.
                assert_eq!(
                    (
                        assessment.judged_spend_ns,
                        assessment.judged_length_ns,
                        assessment.judged_share_ppm,
                    ),
                    [
                        (2_000_000, 5_000_000_000, 400),
                        (7_000_000, 8_000_000_000, 875),
                        (10_000_000, 8_000_000_000, 1_250),
                    ][k],
                    "E{}: {assessment:?}",
                    k + 1
                );
                assert!(
                    !assessment.crossed
                        && !assessment.first_crossing
                        && !assessment.released
                        && !assessment.detach_posted,
                    "E{}: {assessment:?}",
                    k + 1
                );
            }

            // ----- The periodic datapoint -----
            let periodic = host.feed_samples().remove(0);
            assert!(periodic.attached, "{periodic:?}");
            assert_eq!(periodic.generation, generation);
            assert_eq!(periodic.tx_commit_plan_fallback_calls_total, 1);
            assert_eq!(
                (
                    periodic.max_thread_window_tap_ns,
                    periodic.max_thread_tap_share_ppm
                ),
                (5_000_000, 2_000),
                "the E2 peak and the E1 share: {periodic:?}"
            );
            assert_eq!((periodic.taps, periodic.tap_ns), (2, 7_000_000));
            // Since the service started: the attach's control records only.
            assert_eq!(periodic.published, pre.totals.published as i64);
            assert_eq!(periodic.dropped_ring_full, 0);
            assert_eq!(periodic.detaches, [0; 8], "no detach: {periodic:?}");
            assert_eq!(periodic.shutdown_elapsed_ns, 0);
            assert!(!periodic.shutdown_incomplete);

            // ----- Shutdown with E4 open: the final datapoint -----
            let before_finish = host.status();
            assert!(before_finish.attached && host.is_active());
            assert_eq!(host.service_epoch().0, first_epoch + 3, "E4 open");
            let (b, a) = (&pre.totals, &before_finish.totals);
            assert_eq!(a.taps - b.taps, 4);
            assert_eq!(a.tap_ns - b.tap_ns, MAXIMA_STEPS_NS.iter().sum::<u64>());
            assert_eq!(moved(b, a), [0, 0, 4, 0, 0, 0, 0, 0, 0], "TX output");
            assert_eq!(before_finish.commit_seq, pre.commit_seq, "no reservation");
            assert_eq!(a.detaches, b.detaches, "no detach");
            assert_eq!(host.service_window_mode_refusals(), 0);
            assert_eq!(host.service_assessment_log_overflow(), 0);
            let transitions = mev_host::with_publisher(|publisher| {
                (
                    publisher.tx_window_log_overflow(),
                    publisher.tx_window_checkpoint(),
                )
            })
            .unwrap();
            assert_eq!(transitions.0, 0, "transition log");
            let checkpoint = transitions.1;
            drop(batch);
            feed.finish();

            let samples = host.feed_samples();
            assert_eq!(samples.len(), 2, "periodic and final: {samples:?}");
            assert_eq!(samples[0], periodic, "the periodic datapoint, unchanged");
            let last = samples[1].clone();
            assert_eq!(last.generation, generation);
            assert_eq!(last.tx_commit_plan_fallback_calls_total, 1);
            assert_eq!(
                (last.max_thread_window_tap_ns, last.max_thread_tap_share_ppm),
                (3_000_000, 3_000),
                "E3 alone, E4 open: {last:?}"
            );
            assert_eq!((last.taps, last.tap_ns), (2, 33_000_000), "E3 and E4");
            assert_eq!(last.published, 0);
            assert_eq!(last.dropped_ring_full, 0);
            let mut want_detaches = [0i64; 8];
            want_detaches[shutdown] = 1;
            assert_eq!(last.detaches, want_detaches, "{last:?}");
            assert_eq!(last.detaches[budget], 0);
            assert!(!last.shutdown_incomplete, "{last:?}");
            assert_eq!(last.shutdown_outstanding_pins, 0);
            assert_eq!(host.service_assessments(), assessments, "E4 never closed");
            let terminal = host.status();

            // ----- The receipt -----
            let sample_json = |sample: &mev_host::FeedSample| {
                serde_json::json!({
                    "attached": sample.attached,
                    "generation": sample.generation,
                    "published": sample.published,
                    "dropped_ring_full": sample.dropped_ring_full,
                    "attaches": sample.attaches,
                    "rejects": sample.rejects,
                    "detaches_disconnect_replaced_watchdog_protocol_admin_budget_shutdown_goodbye":
                        sample.detaches,
                    "status_late_ticks": sample.status_late_ticks,
                    "taps": sample.taps,
                    "tap_ns": sample.tap_ns,
                    "shutdown_incomplete": sample.shutdown_incomplete,
                    "shutdown_outstanding_pins": sample.shutdown_outstanding_pins,
                    "shutdown_elapsed_ns": sample.shutdown_elapsed_ns,
                    "tx_commit_plan_fallback_calls_total":
                        sample.tx_commit_plan_fallback_calls_total,
                    "max_thread_window_tap_ns": sample.max_thread_window_tap_ns,
                    "max_thread_tap_share_ppm": sample.max_thread_tap_share_ppm,
                })
            };
            let status_json = |status: &mev_host::HostStatus| {
                serde_json::json!({
                    "attached": status.attached,
                    "generation": status.generation,
                    "commit_seq": status.commit_seq,
                    "pool_rings_claimed": status.pool_rings_claimed,
                    "retired_sessions": status.retired_sessions,
                    "taps": status.totals.taps,
                    "tap_ns": status.totals.tap_ns,
                    "filtered": status.totals.filtered,
                    "published": status.totals.published,
                    "bytes": status.totals.bytes,
                    "call_bytes": status.totals.call_bytes,
                    "wakes": status.totals.wakes,
                    "detaches": status.totals.detaches,
                    "tx_commit_plan_fallback_calls": status.totals.tx_commit_plan_fallback_calls,
                })
            };
            let records_json = |records: &[(&str, u16, u64, usize)]| {
                records
                    .iter()
                    .map(|(ring, kind, seq, len)| {
                        serde_json::json!({"ring": ring, "kind": kind, "seq": seq, "len": len})
                    })
                    .collect::<Vec<_>>()
            };
            let result = serde_json::json!({
                "test": "the_fallback_total_and_closed_window_maxima_reach_mev_feed",
                "t0_ns": t0,
                "window_ns": MAXIMA_WINDOW_NS,
                "ppm": MAXIMA_PPM,
                "metrics_period_ns": MAXIMA_METRICS_NS,
                "generation": generation,
                "first_epoch": first_epoch,
                "attach_control_records": records_json(&setup_records),
                "call_records": records_json(&call_records),
                "calls": calls
                    .iter()
                    .zip(MAXIMA_STEPS_NS)
                    .enumerate()
                    .map(|(i, (charge, step))| serde_json::json!({
                        "epoch_label": format!("E{}", i + 1),
                        "positions": if i == 0 { n } else { 1 },
                        "step_ns": step,
                        "generation": charge.generation,
                        "entry_epoch": charge.entry_epoch,
                        "receipt_epoch": charge.receipt_epoch,
                        "ordinal": charge.ordinal,
                        "weight": charge.weight,
                        "selected": charge.selected,
                        "prefix_ns": charge.prefix_ns,
                        "suffix_ns": charge.suffix_ns,
                        "amount": charge.amount,
                        "cumulative": charge.cumulative,
                        "closed": i < MAXIMA_CLOSES_NS.len(),
                    }))
                    .collect::<Vec<_>>(),
                "assessments": assessments
                    .iter()
                    .map(|assessment| serde_json::json!({
                        "generation": assessment.generation,
                        "ledger": assessment.ledger,
                        "epoch": assessment.epoch,
                        "start_ns": assessment.start_ns,
                        "end_ns": assessment.end_ns,
                        "length_ns": assessment.length_ns,
                        "ppm": assessment.ppm,
                        "peak_ns": assessment.peak_ns,
                        "share_ppm": assessment.share_ppm,
                        "first_crossing": assessment.first_crossing,
                        "crossed": assessment.crossed,
                        "released": assessment.released,
                        "detach_posted": assessment.detach_posted,
                    }))
                    .collect::<Vec<_>>(),
                "status_after_closes": assessed_at.iter().map(status_json).collect::<Vec<_>>(),
                "status_baseline": status_json(&pre),
                "status_before_shutdown": status_json(&before_finish),
                "status_terminal": status_json(&terminal),
                "window_checkpoint": {
                    "attached": checkpoint.attached,
                    "epoch": checkpoint.epoch,
                    "epoch_first_ordinal": checkpoint.epoch_first_ordinal,
                    "exact_used": checkpoint.exact_used,
                    "draws": checkpoint.draws,
                },
                "periodic": sample_json(&periodic),
                "final": sample_json(&last),
            });
            println!("MEV_TX_WINDOW_MAXIMA {result}");
            export("window_maxima_samples.json", result.to_string().as_bytes());
        },
    );
}

// ----- A failed first offer at 256 and 257 positions -----

/// The call cap of [`failed_first`] with all five selections kept.
const FAILED_FIRST_CAP: u32 = 4560;
/// The call cap of a zip-short [`failed_first`], which keeps three:
/// 2,512 + 2 × 512, the least under which `A` is whole. A dropped `A`
/// charged to the call would then leave `B` 512 of its 544 bytes.
const FAILED_FIRST_SHORT_CAP: u32 = 3536;
/// 512-byte filler records the staged publisher puts on the pool ring
/// before the call and nobody reads: 65,536 − 124 × 512 = 2,048 bytes are
/// left free, all of them before the ring's end, so nothing can wrap.
const FILLERS: usize = 124;
/// Data of the subscribed destination of each selected transaction, in
/// input order (`A` to `E` in [`failed_first`]).
const FAILED_FIRST_DATA: [usize; 5] = [2000, 24, 24, 3000, 24];

/// One commit call of `n` input positions and `n_results` results (fewer:
/// zip-short), five selected transfers at the noncontiguous `selected`
/// positions, and around them unprocessed transactions and processed ones
/// nothing selects. It goes through every route of [`ROUTES`] and the
/// sampled fixed-prefix emitter, each on a fresh host whose pool ring
/// was prefilled by the staged publisher with [`FILLERS`] records the
/// runner does not read until the call is over (its tail stays at 0).
///
/// The selected transactions, under the 4,560-byte call cap, all five kept.
/// Their lists of writes (512 bytes each) fit the cap, so the call keeps
/// 512 bytes back for each later one (design 35):
///
/// - `A` (2,000 data bytes, whole record 2,512 ring bytes), planned within
///   4,560 − 4 × 512 = 2,512: whole, and it does not fit the 2,048 bytes
///   left: `RingFull`, no bytes charged;
/// - `B` (24 bytes) within 4,560 − 3 × 512 = 3,024: whole, 544 bytes, and it
///   fits (1,504 left). Had `A` been charged, `B` would have had 512: its
///   list without its data;
/// - `C` (24) within 4,016 − 2 × 512: whole, 544 (960 left);
/// - `D` (3,000) within 3,472 − 512 = 2,960: its data cut to 2,448 bytes,
///   2,960 in the ring, more than the 960 left: `RingFull`, not charged;
/// - `E` (24) within 3,472: whole, 544 (416 left). Had `D` been charged, its
///   list without its data.
///
/// A zip-short call keeps `A`, `B` and `C`, under its own cap of 3,536
/// bytes: with three selections the cap above would leave `B` whole even
/// after a charge for `A`.
///
/// - `A` within 3,536 − 2 × 512 = 2,512: whole, `RingFull`, not charged;
/// - `B` within 3,536 − 512 = 3,024: whole, 544 (1,504 left). Had `A` been
///   charged, `B` would have had 1,024 − 512 = 512: its list without its
///   data;
/// - `C` within 2,992: whole, 544.
///
/// `published` and `totals` are each kept selection's outcome and planned
/// length.
///
/// Every route must then give the same thing: one tap; the filtered
/// count; one reserved block of `commit_seq` for the kept selections, the
/// published records at their own offsets in it (the first right after
/// the fillers'), and the dropped ones' numbers lost with them; on the
/// runner's side, after the fillers in ring order, a one-record loss where
/// each dropped record would have been and the published records with the
/// next ring sequence numbers, each with the bank's execution index
/// (`CommittedFrom(100)` plus the processed transactions before it); no
/// floor, truncation or charge beyond the published bytes; the plan
/// fallback counted exactly for the windowed route and emitter on a call
/// beyond [`tx_bench::MAX_PLANNED`]. The fixed-prefix emitter's offers are
/// the outcomes and plans above, its records the same bytes with
/// `publish_ns` and `commit_seq` zero, past the plan too (its staged loop
/// records every offer). After both live fields
/// are checked and set to zero, every route's records are byte for byte
/// the staged publisher's.
fn failed_first(
    name: &str,
    n: usize,
    n_results: usize,
    selected: [usize; 5],
    published: &[bool],
    totals: &[usize],
) {
    assert!(selected.windows(2).all(|pair| pair[0] < pair[1]));
    let matching = selected.iter().filter(|at| **at < n_results).count();
    assert_eq!((published.len(), totals.len()), (matching, matching));
    let cap = match matching {
        5 => FAILED_FIRST_CAP,
        3 => FAILED_FIRST_SHORT_CAP,
        _ => panic!("{name}: {matching} selections kept"),
    };
    let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
    let bank = Bank::new_for_tests(&genesis.genesis_config);
    let owner = Pubkey::new_unique();
    let dests = FAILED_FIRST_DATA.map(|len| {
        let key = Pubkey::new_unique();
        bank.store_account(&key, &account(LAMPORTS_PER_SOL, &pattern(len), &owner));
        key
    });
    let filler_key = Pubkey::new_unique();
    let mut subscribed = dests.to_vec();
    subscribed.push(filler_key);
    let blockhash = bank.last_blockhash();
    let transfer = |to: &Pubkey| {
        system_transaction::transfer(
            &funded(&bank, 10 * LAMPORTS_PER_SOL),
            to,
            LAMPORTS_PER_SOL,
            blockhash,
        )
    };
    let chosen = bank.prepare_batch_for_tests(dests.iter().map(&transfer).collect());
    let filler = bank.prepare_batch_for_tests(vec![transfer(&filler_key)]);
    let others =
        bank.prepare_batch_for_tests((0..8).map(|_| transfer(&Pubkey::new_unique())).collect());
    let filler_results = execute(&bank, &filler);
    assert!(filler_results[0].was_processed_with_successful_result());

    // The call: a selected transaction at each of `selected`; elsewhere,
    // every third position a processed transfer nothing selects, the rest
    // not processed.
    let mut chosen_results = execute(&bank, &chosen).into_iter();
    let mut txs = Vec::with_capacity(n);
    let mut results: Vec<TransactionProcessingResult> = Vec::with_capacity(n_results);
    let mut ordinals = Vec::new();
    let (mut processed, mut filtered) = (0u32, 0u64);
    let mut spare: std::vec::IntoIter<TransactionProcessingResult> = Vec::new().into_iter();
    let mut next_other = 0usize;
    for position in 0..n {
        let kept = position < n_results;
        if let Some(k) = selected.iter().position(|at| *at == position) {
            let result = chosen_results.next().unwrap();
            assert!(result.was_processed_with_successful_result(), "{name}");
            txs.push(chosen.sanitized_transactions()[k].clone());
            if kept {
                results.push(result);
                ordinals.push(processed);
                processed += 1;
            }
        } else if position % 3 == 0 {
            if spare.as_slice().is_empty() {
                spare = execute(&bank, &others).into_iter();
                next_other = 0;
            }
            let result = spare.next().unwrap();
            assert!(result.was_processed_with_successful_result(), "{name}");
            txs.push(others.sanitized_transactions()[next_other].clone());
            next_other += 1;
            if kept {
                results.push(result);
                processed += 1;
                filtered += 1;
            }
        } else {
            txs.push(others.sanitized_transactions()[0].clone());
            if kept {
                results.push(Err(
                    solana_transaction_error::TransactionError::AccountNotFound,
                ));
            }
        }
    }
    assert_eq!((txs.len(), results.len()), (n, n_results));

    let indexes = TransactionIndexes::CommittedFrom(100);
    let (slot, bank_id) = (bank.slot(), bank.bank_id());
    let beyond = n > tx_bench::MAX_PLANNED;
    let kept = published.iter().filter(|whole| **whole).count() as u64;
    let lost = matching as u64 - kept;
    let mut reference: Option<Vec<Vec<u8>>> = None;
    // Every gated route of `live` by its index, then the windowed call's
    // fixed-prefix emitter.
    #[derive(Clone, Copy)]
    enum Run {
        Route(usize),
        Fixed,
    }
    let runs = ROUTES
        .iter()
        .enumerate()
        .map(|(route, label)| (Run::Route(route), label.to_string()))
        .chain([(Run::Fixed, format!("{WINDOWED_LABEL} fixed"))]);
    for (run, label) in runs {
        // The windowed route and emitter, which count a plan fallback.
        let one_pass = match run {
            Run::Route(route) => route == WINDOWED_ROUTE,
            Run::Fixed => true,
        };
        // Records with both live fields zero and every offer recorded: the
        // emitter's, planned or beyond the plan (its staged loop keeps both
        // fields zero too).
        let zero_prefix = matches!(run, Run::Fixed);
        let what = format!("{name} {label}");
        let mut feed = windowed_with(
            |config| config.limits.max_commit_call_bytes = cap,
            0,
            &[],
            &subscribed,
        );
        let start = feed.host.status().totals;
        for _ in 0..FILLERS {
            live(
                0,
                &bank,
                filler.sanitized_transactions(),
                &filler_results,
                TransactionIndexes::CommittedFrom(0),
            );
        }
        let before = feed.host.status();
        let fill = FILLERS as u64;
        assert_eq!(
            moved(&start, &before.totals),
            [fill, fill * 512, 0, 0, 0, fill * 512, 0, 0, 0],
            "{what}: the prefill"
        );

        let offers = match run {
            Run::Route(route) => {
                live(route, &bank, &txs, &results, indexes);
                None
            }
            Run::Fixed => Some(windowed_fixed(&bank, &txs, &results, indexes)),
        };
        let after = feed.host.status();
        assert_eq!(
            charges(&before, &after),
            [
                1,
                filtered,
                kept,
                kept * 544,
                kept * 544,
                0,
                0,
                lost,
                0,
                0,
                u64::from(one_pass && beyond),
                matching as u64,
            ],
            "{what}: counters"
        );
        if let Some(offers) = &offers {
            assert!(zero_prefix, "{what}");
            let got = offers
                .iter()
                .map(|offer| {
                    let outcome = match offer.outcome {
                        mev_host::Publish::Published { .. } => "published",
                        mev_host::Publish::RingFull => "full",
                        _ => "other",
                    };
                    (outcome, offer.plan.total, offer.plan.floor)
                })
                .collect::<Vec<_>>();
            let want = published
                .iter()
                .zip(totals)
                .map(|(whole, total)| (if *whole { "published" } else { "full" }, *total, false))
                .collect::<Vec<_>>();
            assert_eq!(got, want, "{what}: offers");
        }

        // The runner's side, read only now.
        let mut items: Vec<(u32, Item)> = Vec::new();
        let records = FILLERS + kept as usize;
        wait_until("the prefilled pool ring", || {
            for pool in feed.pools.iter_mut() {
                let ring = pool.ring_id();
                items.extend(drain(pool).into_iter().map(|item| (ring, item)));
            }
            items
                .iter()
                .filter(|(_, item)| matches!(item, Item::Record { .. }))
                .count()
                >= records
        });
        assert_eq!(items.len(), FILLERS + matching, "{what}: items");
        let ring = items[0].0;
        assert!(
            items.iter().all(|(id, _)| *id == ring),
            "{what}: one pool ring"
        );
        let (mut seq, mut commit_seq) = (None, 0u64);
        for (n, (_, item)) in items[..FILLERS].iter().enumerate() {
            let Item::Record {
                kind,
                seq: got,
                payload,
            } = item
            else {
                panic!("{what}: filler {n} lost");
            };
            assert_eq!(
                (*kind, ring_bytes(payload)),
                (KIND_TX_COMMIT, 512),
                "{what}: filler {n}"
            );
            if let Some(last) = seq {
                assert_eq!(*got, last + 1, "{what}: filler {n}");
            }
            seq = Some(*got);
            let prefix = tx_commit(payload).fixed.prefix;
            if n > 0 {
                assert_eq!(prefix.commit_seq, commit_seq + 1, "{what}: filler {n}");
            }
            commit_seq = prefix.commit_seq;
        }
        let mut seq = seq.unwrap();
        let mut last_ns = 0u64;
        let mut records = Vec::new();
        for (k, ((_, item), whole)) in items[FILLERS..].iter().zip(published).enumerate() {
            seq += 1;
            let what = format!("{what}: selected {k}");
            if !whole {
                assert_eq!(item, &Item::Loss { lost: 1 }, "{what}");
                continue;
            }
            let Item::Record {
                kind,
                seq: got,
                payload,
            } = item
            else {
                panic!("{what}: lost");
            };
            assert_eq!((*kind, *got), (KIND_TX_COMMIT, seq), "{what}");
            assert_eq!(ring_bytes(payload), 544, "{what}");
            let record = tx_commit(payload);
            assert_eq!(
                &record.fixed.signature[..],
                chosen.sanitized_transactions()[k].signature().as_ref(),
                "{what}"
            );
            assert_eq!(record.fixed.tx_index, 100 + ordinals[k], "{what}");
            assert!(
                !record.fixed.body_omitted() && !record.fixed.writes_truncated(),
                "{what}: whole"
            );
            let writes = record.writes().collect::<Vec<_>>();
            assert_eq!(writes.len(), 2, "{what}");
            assert_eq!(writes[1].fixed.pubkey, dests[k].to_bytes(), "{what}");
            assert_eq!(writes[1].data(), &pattern(24)[..], "{what}");
            let prefix = record.fixed.prefix;
            assert_eq!(
                (prefix.slot, prefix.bank_id),
                (slot, u64::from(bank_id)),
                "{what}"
            );
            if zero_prefix {
                assert_eq!((prefix.publish_ns, prefix.commit_seq), (0, 0), "{what}");
            } else {
                assert!(
                    prefix.publish_ns != 0 && prefix.publish_ns >= last_ns,
                    "{what}: publish_ns"
                );
                last_ns = prefix.publish_ns;
                assert_eq!(
                    prefix.commit_seq,
                    commit_seq + 1 + k as u64,
                    "{what}: commit_seq"
                );
            }
            // Both live fields checked above (zero, or the run's clock and
            // the reserved offset): the rest, by route.
            export(
                &format!("{name}.selected{k}.{}.norm.bin", label.replace(' ', "-")),
                &normalized(payload),
            );
            records.push(normalized(payload));
        }
        match &reference {
            None => reference = Some(records),
            Some(want) => assert!(
                records == *want,
                "{what}: not the staged publisher's records (first difference in record {:?})",
                records.iter().zip(want).position(|(a, b)| a != b)
            ),
        }
        assert!(feed.host.is_active(), "{what}");
        finish_windowed(feed);
    }
}

#[test]
fn a_failed_first_offer_in_a_planned_call_of_256() {
    isolated(
        "tx_candidates::a_failed_first_offer_in_a_planned_call_of_256",
        || {
            failed_first(
                "failed_first_256",
                256,
                256,
                [5, 63, 128, 191, 255],
                &[false, true, true, false, true],
                &[2496, 520, 520, 2944, 520],
            );
        },
    );
}

#[test]
fn a_failed_first_offer_in_a_staged_call_of_257() {
    isolated(
        "tx_candidates::a_failed_first_offer_in_a_staged_call_of_257",
        || {
            failed_first(
                "failed_first_257",
                257,
                257,
                [5, 64, 127, 200, 256],
                &[false, true, true, false, true],
                &[2496, 520, 520, 2944, 520],
            );
        },
    );
}

#[test]
fn a_failed_first_offer_in_a_zip_short_call_of_256() {
    isolated(
        "tx_candidates::a_failed_first_offer_in_a_zip_short_call_of_256",
        || {
            failed_first(
                "failed_first_256_short",
                256,
                200,
                [5, 63, 128, 201, 255],
                &[false, true, true],
                &[2496, 520, 520],
            );
        },
    );
}

#[test]
fn a_failed_first_offer_in_a_zip_short_call_of_257() {
    isolated(
        "tx_candidates::a_failed_first_offer_in_a_zip_short_call_of_257",
        || {
            failed_first(
                "failed_first_257_short",
                257,
                200,
                [5, 64, 127, 200, 256],
                &[false, true, true],
                &[2496, 520, 520],
            );
        },
    );
}

// ----- A reentrant call -----

/// A commit call made while this thread's publisher is already in use (from
/// inside `with_publisher`) publishes, reserves and counts nothing through
/// any route, at 1, 256 and 257 positions: no tap, no plan fallback. The
/// next ordinary call publishes as before.
#[test]
fn a_reentrant_call_publishes_and_counts_nothing() {
    isolated(
        "tx_candidates::a_reentrant_call_publishes_and_counts_nothing",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let txs = one_transfer(&bank, &key);
            let mut feed = windowed(0, &[], &[key]);
            let batch = bank.prepare_batch_for_tests(txs);
            let mut results = execute(&bank, &batch);
            let n = tx_bench::MAX_PLANNED + 1;
            let many = vec![batch.sanitized_transactions()[0].clone(); n];
            results.resize_with(n, || {
                Err(solana_transaction_error::TransactionError::AccountNotFound)
            });
            for (route, label) in ROUTES.iter().enumerate() {
                for len in [1, tx_bench::MAX_PLANNED, n] {
                    let before = feed.host.status();
                    // The windowed schedule too is untouched: no ordinal,
                    // no draw, no epoch observation.
                    let inner = mev_host::with_publisher(|publisher| {
                        let schedule = publisher.tx_window_checkpoint();
                        route_call(
                            route,
                            &bank,
                            &many[..len],
                            &results[..len],
                            TransactionIndexes::CommittedFrom(0),
                        );
                        assert_eq!(
                            publisher.tx_window_checkpoint(),
                            schedule,
                            "{label} {len}: the windowed schedule"
                        );
                    });
                    assert!(inner.is_some(), "{label} {len}: the outer publisher");
                    let after = feed.host.status();
                    assert_eq!(charges(&before, &after), [0; 12], "{label} {len}");
                }
            }
            let before = feed.host.status();
            live(
                WINDOWED_ROUTE,
                &bank,
                &many[..1],
                &results[..1],
                TransactionIndexes::CommittedFrom(0),
            );
            let after = feed.host.status();
            assert_eq!(charges(&before, &after)[2], 1, "the next ordinary call");
            let payload = feed.commits(1).remove(0);
            assert_eq!(
                &tx_commit(&payload).fixed.signature[..],
                many[0].signature().as_ref()
            );
            drop(batch);
            finish_windowed(feed);
        },
    );
}

// ----- A tap mode on the wrong host -----

/// This thread's windowed checkpoint.
fn window_checkpoint() -> mev_host::TxWindowCheckpoint {
    mev_host::with_publisher(|publisher| publisher.tx_window_checkpoint()).unwrap()
}

/// A selected transfer through a tap mode its host does not serve: the
/// windowed modes on the stock host (`Host::new`), the old sampled modes
/// (1, and 2 on the counting clock) on the windowed host. Each call, live
/// or fixed-prefix, takes no tap: no counter moves, no record is published
/// and no offer is recorded, and the windowed checkpoint stays as it was.
/// On each host its own route then publishes the record.
#[test]
fn a_tap_mode_on_the_wrong_host_refuses_without_a_change() {
    isolated(
        "tx_candidates::a_tap_mode_on_the_wrong_host_refuses_without_a_change",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let txs = one_transfer(&bank, &key);
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            assert!(results[0].was_processed_with_successful_result());
            let txs = batch.sanitized_transactions();
            let indexes = TransactionIndexes::CommittedFrom(0);
            let (slot, bank_id, features) = (bank.slot(), bank.bank_id(), &*bank.feature_set);
            let refused = |feed: &mut Feed, what: &str, call: &dyn Fn() -> usize| {
                let before = feed.host.status();
                let checkpoint = window_checkpoint();
                let offers = call();
                let after = feed.host.status();
                assert_eq!(offers, 0, "{what}: offers");
                assert_eq!(charges(&before, &after), [0; 12], "{what}");
                assert_eq!(
                    after.totals.tap_ns, before.totals.tap_ns,
                    "{what}: tap time"
                );
                assert_eq!(after.totals.wakes, before.totals.wakes, "{what}: wakes");
                assert_eq!(window_checkpoint(), checkpoint, "{what}: the schedule");
                feed.commits(0);
            };

            // The windowed modes on the stock host.
            let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[], &[key]);
            refused(&mut feed, "windowed on stock", &|| {
                tx_bench::publish_commits_sampled_as::<WINDOWED_TAP, _>(
                    slot, bank_id, features, txs, &results, indexes,
                );
                0
            });
            refused(&mut feed, "windowed fixed on stock", &|| {
                fixed_prefix::<WINDOWED_TAP>(&bank, txs, &results, indexes).len()
            });
            let before = feed.host.status();
            live(0, &bank, txs, &results, indexes);
            assert_eq!(
                charges(&before, &feed.host.status())[2],
                1,
                "staged on stock"
            );
            feed.commits(1);
            feed.finish();

            // The old sampled modes on the windowed host.
            let mut feed = windowed(SUB_FULL_WRITE_SET, &[], &[key]);
            refused(&mut feed, "mode 1 on windowed", &|| {
                sampled(&bank, txs, &results);
                0
            });
            refused(&mut feed, "mode 2 on windowed", &|| {
                tx_bench::publish_commits_sampled_as::<COUNTED_TAP, _>(
                    slot, bank_id, features, txs, &results, indexes,
                );
                0
            });
            refused(&mut feed, "mode 1 fixed on windowed", &|| {
                fixed_prefix::<SAMPLED_TAP>(&bank, txs, &results, indexes).len()
            });
            for (route, label) in ROUTES.iter().enumerate() {
                let before = feed.host.status();
                live(route, &bank, txs, &results, indexes);
                assert_eq!(
                    charges(&before, &feed.host.status())[2],
                    1,
                    "{label} on windowed"
                );
                feed.commits(1);
            }
            drop(batch);
            finish_windowed(feed);
        },
    );
}

// ----- Selection and data patterns over many writes -----

/// Data lengths of the ten destinations of the many-writes transaction:
/// each side of 8 and 16, one over the small account limits, and one
/// beyond a 1,024-byte record.
const MANY_LENS: [usize; 10] = [0, 1, 7, 8, 9, 15, 16, 17, 300, 1000];

/// One call of four real transactions whose selection and data come from
/// different parts of a subscription to one owner program and some keys:
///
/// 0. a transfer whose only subscribed key is an account it reads and does
///    not write (selected by that key; nothing of it is stored);
/// 1. a transfer into an account owned by the subscribed program and not
///    subscribed by key (selected by the owner only);
/// 2. one payer paying ten destinations ([`MANY_LENS`]), owned alternately
///    by the subscribed program and by another, every third also
///    subscribed by key, and a second signer drained to zero lamports
///    (closed): twelve entries, some wanted and some not;
/// 3. a transfer nothing subscribed touches (filtered).
///
/// The whole [`differential`] (every route live; each selected transaction
/// alone through the staged oracle, the sampled fixed-prefix emitter and the
/// as-wired staged encode; and the closed-form plan against `Plan::new` at
/// every record limit from 0 to 3,000 and three far beyond) under eight subscriptions and caps: the
/// selected accounts' data or the full write set, account limits of 0, 8,
/// 9 and 17 bytes, a 1,024-byte record cap and odd call caps of 1,999 and
/// 2,501 bytes, so entries, the body and data are given up at different
/// points of the same records.
#[test]
fn selection_and_data_patterns_over_many_writes() {
    isolated(
        "tx_candidates::selection_and_data_patterns_over_many_writes",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let (program, other) = (Pubkey::new_unique(), Pubkey::new_unique());
            let watched = Pubkey::new_unique();
            bank.store_account(&watched, &account(LAMPORTS_PER_SOL, &[5; 5], &other));
            let owned = Pubkey::new_unique();
            bank.store_account(&owned, &account(LAMPORTS_PER_SOL, &pattern(33), &program));
            let dests = MANY_LENS.map(|_| Pubkey::new_unique());
            for (i, (key, len)) in dests.iter().zip(MANY_LENS).enumerate() {
                let by = if i % 2 == 0 { &program } else { &other };
                bank.store_account(key, &account(LAMPORTS_PER_SOL, &pattern(len), by));
            }
            let mut accounts = vec![watched];
            accounts.extend(dests.iter().step_by(3));

            let payers = [
                funded(&bank, 10 * LAMPORTS_PER_SOL),
                funded(&bank, 10 * LAMPORTS_PER_SOL),
                funded(&bank, 10 * LAMPORTS_PER_SOL),
                funded(&bank, 10 * LAMPORTS_PER_SOL),
            ];
            let drain = funded(&bank, LAMPORTS_PER_SOL);
            let blockhash = bank.last_blockhash();
            let mut reads =
                system_instruction::transfer(&payers[0].pubkey(), &Pubkey::new_unique(), 7);
            reads
                .accounts
                .push(AccountMeta::new_readonly(watched, false));
            let mut many = dests
                .iter()
                .enumerate()
                .map(|(i, dest)| {
                    system_instruction::transfer(&payers[2].pubkey(), dest, 1_000 + i as u64)
                })
                .collect::<Vec<_>>();
            many.push(system_instruction::transfer(
                &drain.pubkey(),
                &dests[1],
                LAMPORTS_PER_SOL,
            ));
            let txs = vec![
                Transaction::new_signed_with_payer(
                    &[reads],
                    Some(&payers[0].pubkey()),
                    &[&payers[0]],
                    blockhash,
                ),
                system_transaction::transfer(&payers[1], &owned, 11, blockhash),
                Transaction::new_signed_with_payer(
                    &many,
                    Some(&payers[2].pubkey()),
                    &[&payers[2], &drain],
                    blockhash,
                ),
                system_transaction::transfer(&payers[3], &Pubkey::new_unique(), 13, blockhash),
            ];
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            for (i, result) in results.iter().enumerate() {
                assert!(
                    result.was_processed_with_successful_result(),
                    "tx {i}: {:?}",
                    result.flattened_result()
                );
            }

            type Adjust = fn(&mut mev_host::HostConfig);
            let setups: [(&str, u32, u32, Adjust); 8] = [
                ("selected", 0, u32::MAX, |_| {}),
                ("full", SUB_FULL_WRITE_SET, u32::MAX, |_| {}),
                ("selected_account_9", 0, 9, |_| {}),
                ("full_account_8", SUB_FULL_WRITE_SET, 8, |_| {}),
                ("full_account_0", SUB_FULL_WRITE_SET, 0, |_| {}),
                ("selected_record_1024", 0, u32::MAX, |config| {
                    config.limits.max_record_bytes = 1024
                }),
                ("full_call_1999", SUB_FULL_WRITE_SET, u32::MAX, |config| {
                    config.limits.max_commit_call_bytes = 1999
                }),
                (
                    "full_account_17_call_2501",
                    SUB_FULL_WRITE_SET,
                    17,
                    |config| config.limits.max_commit_call_bytes = 2501,
                ),
            ];
            for (label, flags, max_account_bytes, adjust) in setups {
                let name = format!("patterns_{label}");
                let mut feed =
                    Feed::start_windowed(adjust, flags, max_account_bytes, &[program], &accounts);
                let (wired, covered) = differential(
                    &mut feed,
                    &bank,
                    &name,
                    batch.sanitized_transactions(),
                    &results,
                    TransactionIndexes::CommittedFrom(3),
                );
                assert_eq!((wired.len(), covered), (3, 3), "{name}");
                // In input order: the read-only key's, the owner's, the
                // many writes'.
                for (payload, tx) in wired.iter().zip(batch.sanitized_transactions()) {
                    assert_eq!(
                        &tx_commit(payload).fixed.signature[..],
                        tx.signature().as_ref(),
                        "{name}"
                    );
                }
                finish_windowed(feed);
            }
            drop(batch);
        },
    );
}

// ----- A corpus reproducible across runs -----

/// A labeled key: the same in every run.
fn labeled(tag: u8) -> Pubkey {
    Pubkey::new_from_array([tag; 32])
}

/// A keypair from a labeled seed, stored with `lamports`.
fn seeded(bank: &Bank, tag: u8, lamports: u64) -> Keypair {
    let keypair = solana_keypair::keypair_from_seed(&[tag; 32]).unwrap();
    bank.store_account(
        &keypair.pubkey(),
        &AccountSharedData::new(lamports, 0, &solana_system_interface::program::id()),
    );
    keypair
}

/// The corpus of [`a_corpus_is_byte_identical_across_runs`], exported under
/// `MEV_TX_CANDIDATE_EXPORT_DIR`. Every key, signer and the blockhash are
/// labeled constants and the bank is at slot 1 (id 1) of a fork whose root
/// registered the blockhash, so the records depend on nothing of the run:
///
/// - `corpus_multi`: one call of eight transactions: legacy transfers into
///   24- and 300-byte accounts, one paying 0-, 7-, 8- and 9-byte accounts
///   with a signer drained to zero (closed), an instruction error, a V0
///   transfer through an on-chain lookup table (a loaded writable and a
///   loaded read-only key), a V1 transfer with inline configuration, a
///   transfer nothing subscribed touches, and one with an unknown
///   blockhash (not processed);
/// - `corpus_split<i>`: each processed one alone in its call;
/// - `corpus_fallback`: the eight and 249 unprocessed copies, 257
///   positions, through every route: the staged call.
fn corpus() {
    use {
        solana_address_lookup_table_interface::state::{AddressLookupTable, LookupTableMeta},
        solana_message::{AddressLookupTableAccount, VersionedMessage, v0, v1},
        solana_transaction::versioned::VersionedTransaction,
    };
    let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
    let mut root = Bank::new_for_tests(&genesis.genesis_config);
    root.activate_feature(&agave_feature_set::enable_tx_v1::id());
    let program = labeled(0x0E);
    let (d0, d7, d8, d9, d24, d300) = (
        labeled(0x20),
        labeled(0x21),
        labeled(0x22),
        labeled(0x23),
        labeled(0x24),
        labeled(0x25),
    );
    for (key, len) in [(d0, 0), (d7, 7), (d8, 8), (d9, 9), (d24, 24), (d300, 300)] {
        root.store_account(&key, &account(LAMPORTS_PER_SOL, &pattern(len), &program));
    }
    let (to_fail, to_v1, elsewhere) = (labeled(0x2F), labeled(0x31), labeled(0x3F));
    let (table, loaded_writable, loaded_readonly) = (labeled(0x30), labeled(0x32), labeled(0x33));
    root.store_account(
        &loaded_writable,
        &account(LAMPORTS_PER_SOL, &pattern(41), &program),
    );
    root.store_account(&loaded_readonly, &account(1, &[5; 3], &program));
    let addresses = vec![loaded_writable, loaded_readonly];
    let data = AddressLookupTable {
        meta: LookupTableMeta::default(),
        addresses: std::borrow::Cow::Owned(addresses.clone()),
    }
    .serialize_for_tests()
    .unwrap();
    root.store_account(
        &table,
        &account(
            LAMPORTS_PER_SOL,
            &data,
            &solana_address_lookup_table_interface::program::id(),
        ),
    );
    let payers = [0x11u8, 0x12, 0x13, 0x15, 0x16, 0x17, 0x18, 0x19]
        .map(|tag| seeded(&root, tag, 10 * LAMPORTS_PER_SOL));
    let poor = seeded(&root, 0x1A, LAMPORTS_PER_SOL);
    let drain = seeded(&root, 0x14, LAMPORTS_PER_SOL);
    let blockhash = Hash::new_from_array([0xB7; 32]);
    root.register_recent_blockhash_for_test(&blockhash, None);
    let (root, _forks) = root.wrap_with_bank_forks_for_tests();
    let bank = Bank::new_from_parent(Arc::clone(&root), SlotLeader::default(), 1);
    let mut feed = windowed(
        SUB_FULL_WRITE_SET,
        &[program],
        &[d0, d7, d8, d9, d24, d300, to_fail, to_v1],
    );

    let legacy: fn(Transaction) -> VersionedTransaction = VersionedTransaction::from;
    let mut pays = [d0, d7, d8, d9]
        .iter()
        .enumerate()
        .map(|(i, to)| system_instruction::transfer(&payers[2].pubkey(), to, 1_000 + i as u64))
        .collect::<Vec<_>>();
    pays.push(system_instruction::transfer(
        &drain.pubkey(),
        &d0,
        LAMPORTS_PER_SOL,
    ));
    let mut through_table =
        system_instruction::transfer(&payers[4].pubkey(), &loaded_writable, LAMPORTS_PER_SOL);
    through_table
        .accounts
        .push(AccountMeta::new_readonly(loaded_readonly, false));
    let v0_message = v0::Message::try_compile(
        &payers[4].pubkey(),
        &[through_table],
        &[AddressLookupTableAccount {
            key: table,
            addresses,
        }],
        blockhash,
    )
    .unwrap();
    let v1_message = v1::Message::try_compile_with_config(
        &payers[5].pubkey(),
        &[
            system_instruction::transfer(&payers[5].pubkey(), &to_v1, LAMPORTS_PER_SOL),
            system_instruction::transfer(&payers[5].pubkey(), &to_v1, 2 * LAMPORTS_PER_SOL),
        ],
        blockhash,
        v1::TransactionConfig {
            priority_fee: Some(3_000),
            compute_unit_limit: Some(200_000),
            loaded_accounts_data_size_limit: Some(64 * 1024 * 1024),
            heap_size: Some(64 * 1024),
        },
    )
    .unwrap();
    let txs = vec![
        legacy(system_transaction::transfer(
            &payers[0],
            &d24,
            LAMPORTS_PER_SOL,
            blockhash,
        )),
        legacy(system_transaction::transfer(
            &payers[1],
            &d300,
            LAMPORTS_PER_SOL,
            blockhash,
        )),
        legacy(Transaction::new_signed_with_payer(
            &pays,
            Some(&payers[2].pubkey()),
            &[&payers[2], &drain],
            blockhash,
        )),
        legacy(system_transaction::transfer(
            &poor,
            &to_fail,
            5 * LAMPORTS_PER_SOL,
            blockhash,
        )),
        VersionedTransaction::try_new(VersionedMessage::V0(v0_message), &[&payers[4]]).unwrap(),
        VersionedTransaction::try_new(VersionedMessage::V1(v1_message), &[&payers[5]]).unwrap(),
        legacy(system_transaction::transfer(
            &payers[6],
            &elsewhere,
            LAMPORTS_PER_SOL,
            blockhash,
        )),
        legacy(system_transaction::transfer(
            &payers[7],
            &labeled(0x3E),
            1,
            Hash::new_from_array([0xBB; 32]),
        )),
    ];
    let batch = bank.prepare_entry_batch(txs).unwrap();
    let results = execute(&bank, &batch);
    for (i, result) in results[..7].iter().enumerate() {
        assert!(
            result.is_ok(),
            "corpus tx {i}: {:?}",
            result.flattened_result()
        );
    }
    assert!(results[7].is_err(), "corpus tx 7 is not processed");
    let sanitized = batch.sanitized_transactions();

    let (wired, covered) = differential(
        &mut feed,
        &bank,
        "corpus_multi",
        sanitized,
        &results,
        TransactionIndexes::CommittedFrom(0),
    );
    assert_eq!((wired.len(), covered), (6, 6), "corpus_multi");
    for i in 0..7 {
        let name = format!("corpus_split{i}");
        let (wired, _) = differential(
            &mut feed,
            &bank,
            &name,
            &sanitized[i..=i],
            &results[i..=i],
            TransactionIndexes::CommittedFrom(i),
        );
        assert_eq!(wired.len(), usize::from(i != 6), "{name}");
    }

    // 257 positions: the corpus, then unprocessed copies of its first.
    let n = tx_bench::MAX_PLANNED + 1;
    let mut many = sanitized.to_vec();
    many.resize(n, sanitized[0].clone());
    let mut all = results;
    all.resize_with(n, || {
        Err(solana_transaction_error::TransactionError::AccountNotFound)
    });
    let mut first: Option<Vec<Vec<u8>>> = None;
    for (route, label) in ROUTES.iter().enumerate() {
        let before = feed.host.status();
        live(
            route,
            &bank,
            &many,
            &all,
            TransactionIndexes::CommittedFrom(0),
        );
        let after = feed.host.status();
        let counted = charges(&before, &after);
        assert_eq!(
            counted[10],
            u64::from(route == WINDOWED_ROUTE),
            "corpus_fallback {label}"
        );
        assert_eq!(counted[2], 6, "corpus_fallback {label}");
        let payloads = feed.commits(6);
        let mut records = Vec::new();
        for (k, payload) in payloads.iter().enumerate() {
            let prefix = tx_commit(payload).fixed.prefix;
            assert!(prefix.publish_ns != 0, "corpus_fallback {label} {k}");
            assert_eq!(
                prefix.commit_seq,
                tx_commit(&payloads[0]).fixed.prefix.commit_seq + k as u64,
                "corpus_fallback {label} {k}"
            );
            let record = normalized(payload);
            export(
                &format!("corpus_fallback.live{k}.{label}.norm.bin"),
                &record,
            );
            records.push(record);
        }
        match &first {
            None => first = Some(records),
            Some(want) => assert!(records == *want, "corpus_fallback {label}"),
        }
    }
    // The windowed call's own staged loop beyond the plan, with both live
    // fields zero: whole payloads, the same in every run, and the staged
    // publisher's records once those fields are set aside.
    let first = first.unwrap();
    {
        let label = WINDOWED_LABEL;
        let what = format!("corpus_fallback {label} fixed");
        let before = feed.host.status();
        let offers = windowed_fixed(&bank, &many, &all, TransactionIndexes::CommittedFrom(0));
        let after = feed.host.status();
        let counted = charges(&before, &after);
        assert_eq!((counted[2], counted[10], counted[11]), (6, 1, 6), "{what}");
        assert_eq!(offers.len(), 6, "{what}: {offers:?}");
        let payloads = feed.commits(6);
        for (k, (payload, offer)) in payloads.iter().zip(&offers).enumerate() {
            assert!(
                matches!(offer.outcome, mev_host::Publish::Published { .. }),
                "{what} {k}"
            );
            assert_eq!(
                u64::from(record_len(offer.encoded).unwrap()),
                ring_bytes(payload),
                "{what} {k}"
            );
            let prefix = tx_commit(payload).fixed.prefix;
            assert_eq!((prefix.publish_ns, prefix.commit_seq), (0, 0), "{what} {k}");
            assert!(*payload == first[k], "{what} {k}: not the staged record");
            export(&format!("corpus_fallback.fixed{k}.{label}.bin"), payload);
        }
    }
    drop(batch);
    finish_windowed(feed);
}

/// Whether an exported file is one [`corpus`] makes the same in every run:
/// every corpus file but the live records as received (their `publish_ns`
/// and `commit_seq` are the run's; their `.norm.bin` twins are compared).
fn reproducible(name: &str) -> bool {
    name.starts_with("corpus_")
        && name.ends_with(".bin")
        && (!name.contains(".live") || name.ends_with(".norm.bin"))
}

/// The corpus of [`corpus`] run twice, each time in a fresh child process
/// of this binary exporting to its own directory: the reproducible files
/// (see [`reproducible`]) are the same set, byte for byte. With
/// `MEV_TX_CANDIDATE_EXPORT_DIR` set, the first run's files are also
/// copied there, for an independent `cmp` with a later run.
#[test]
fn a_corpus_is_byte_identical_across_runs() {
    const NAME: &str = "tx_candidates::a_corpus_is_byte_identical_across_runs";
    match std::env::var(CHILD) {
        Ok(child) if child == NAME => return corpus(),
        Ok(_) => return,
        Err(_) => {}
    }
    let base = TestDir::new();
    let runs = ["a", "b"].map(|run| {
        let dir = base.0.join(run);
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("mev_tests::{NAME}"),
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, NAME)
            .env(EXPORT, &dir)
            .status()
            .unwrap();
        assert!(status.success(), "corpus run {run}: {status}");
        let mut files = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| reproducible(name))
            .collect::<Vec<_>>();
        files.sort();
        (dir, files)
    });
    let [(dir_a, files_a), (dir_b, files_b)] = runs;
    assert_eq!(files_a, files_b, "the same files");
    assert!(
        files_a.iter().any(|name| name.starts_with("corpus_multi."))
            && files_a.iter().any(|name| name.starts_with("corpus_split"))
            && files_a
                .iter()
                .any(|name| name.starts_with("corpus_fallback.")),
        "{files_a:?}"
    );
    for name in &files_a {
        let a = std::fs::read(dir_a.join(name)).unwrap();
        let b = std::fs::read(dir_b.join(name)).unwrap();
        assert!(a == b, "{name} differs between runs");
    }
    eprintln!(
        "corpus: {} files byte-identical across two runs",
        files_a.len()
    );
    if let Ok(out) = std::env::var(EXPORT) {
        std::fs::create_dir_all(&out).unwrap();
        for name in &files_a {
            std::fs::copy(dir_a.join(name), std::path::Path::new(&out).join(name)).unwrap();
        }
    }
}

// ----- Archived: the earlier sampled tap (modes 1 to 4), stock host -----

const SAMPLED_TAP: u8 = mev_host::Publisher::TX_TAP_SAMPLED;
const COUNTED_TAP: u8 = mev_host::Publisher::TX_TAP_COUNTED;

/// The gated sampled route (mode 1).
fn sampled(bank: &Bank, txs: &[Tx], results: &[TransactionProcessingResult]) {
    tx_bench::publish_commits_sampled(
        bank.slot(),
        bank.bank_id(),
        &bank.feature_set,
        txs,
        results,
        TransactionIndexes::CommittedFrom(0),
    );
}

/// Sets the first explicit seed (from 0) under which this publisher's next
/// attached sampled call is `sampled` or not, found with the sampler's own
/// draw. The ordinal is not changed.
fn steer(publisher: &mut mev_host::Publisher, sampled: bool) {
    let ordinal = publisher.tx_attached_calls();
    let seed = (0u64..)
        .find(|seed| mev_host::Publisher::tx_sample_is_sampled(*seed, ordinal) == sampled)
        .unwrap();
    publisher.set_tx_sample_seed(seed);
}

/// A selected transfer: the sampled route publishes the record and moves
/// the counters the staged publisher does; its fixed-prefix call makes the
/// staged oracle's offer, with the same plan and the same bytes.
#[test]
fn the_sampled_route_publishes_and_counts_what_the_staged_publisher_does() {
    isolated(
        "tx_candidates::the_sampled_route_publishes_and_counts_what_the_staged_publisher_does",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let txs = one_transfer(&bank, &key);
            let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[], &[key]);
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            assert!(results[0].was_processed_with_successful_result());
            let txs = batch.sanitized_transactions();
            let indexes = TransactionIndexes::CommittedFrom(0);

            let before = feed.host.status();
            live(0, &bank, txs, &results, indexes);
            let staged = charges(&before, &feed.host.status());
            let staged_record = feed.commits(1).remove(0);
            assert_eq!(staged[2], 1, "staged-as-wired published");
            for round in 0..3 {
                let before = feed.host.status();
                sampled(&bank, txs, &results);
                let after = feed.host.status();
                assert_eq!(charges(&before, &after), staged, "round {round}");
                assert_static(&feed.commits(1).remove(0), &staged_record, "sampled-mixed");
            }

            let (slot, bank_id, features) = (bank.slot(), bank.bank_id(), &*bank.feature_set);
            let oracle =
                tx_bench::staged_oracle(slot, bank_id, features, &txs[0], &results[0], indexes)
                    .unwrap();
            assert!(oracle.selected && oracle.visits.selected);
            let template = padded(&oracle.body);
            assert_static(&template, &staged_record, "the oracle");
            for round in 0..2 {
                let fixed = fixed_prefix::<SAMPLED_TAP>(&bank, txs, &results, indexes);
                assert_eq!(fixed.len(), 1, "round {round}");
                assert!(matches!(
                    fixed[0].outcome,
                    mev_host::Publish::Published { .. }
                ));
                assert_eq!(fixed[0].encoded, oracle.encoded_len, "round {round}");
                assert_eq!(
                    fixed[0].plan,
                    PlanFacts {
                        writes: oracle.writes,
                        writes_truncated: oracle.writes_truncated,
                        has_body: oracle.has_body,
                        body_len: oracle.body_len,
                        data_budget: oracle.data_budget,
                        total: oracle.total,
                        truncated: oracle.truncated,
                        floor: oracle.floor,
                    },
                    "round {round}"
                );
                let record = feed.commits(1).remove(0);
                assert_eq!(record, template, "the oracle's fixed-prefix bytes");
            }
            drop(batch);
            feed.finish();
        },
    );
}

/// A call nothing selects (and an empty call): one tap and one filtered
/// count per unselected transaction, nothing reserved, claimed, published,
/// charged or woken.
#[test]
fn the_sampled_route_on_a_miss_moves_only_taps_and_filtered() {
    isolated(
        "tx_candidates::the_sampled_route_on_a_miss_moves_only_taps_and_filtered",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let txs = one_transfer(&bank, &key);
            let mut feed = Feed::start(
                SUB_FULL_WRITE_SET,
                &[Pubkey::new_unique()],
                &[Pubkey::new_unique()],
            );
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            let txs = batch.sanitized_transactions();
            for _ in 0..3 {
                let before = feed.host.status();
                sampled(&bank, txs, &results);
                let after = feed.host.status();
                assert_eq!(
                    charges(&before, &after),
                    [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
                );
                assert_eq!(after.totals.wakes, before.totals.wakes);
                assert_eq!(after.pool_rings_claimed, 0);
            }
            let before = feed.host.status();
            sampled(&bank, &[], &[]);
            assert_eq!(
                charges(&before, &feed.host.status()),
                [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            );
            feed.commits(0);
            drop(batch);
            feed.finish();
        },
    );
}

/// A call of 257 positions: the staged call's counters and record, and the
/// plan fallback once.
#[test]
fn the_sampled_route_beyond_the_plan_is_the_staged_call_counted_once() {
    isolated(
        "tx_candidates::the_sampled_route_beyond_the_plan_is_the_staged_call_counted_once",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let txs = one_transfer(&bank, &key);
            let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[], &[key]);
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            let tx = batch.sanitized_transactions()[0].clone();
            let n = tx_bench::MAX_PLANNED + 1;
            let many = vec![tx; n];
            let mut many_results = results;
            many_results.resize_with(n, || {
                Err(solana_transaction_error::TransactionError::AccountNotFound)
            });
            let indexes = TransactionIndexes::CommittedFrom(0);
            let before = feed.host.status();
            live(0, &bank, &many, &many_results, indexes);
            let staged = charges(&before, &feed.host.status());
            let staged_record = feed.commits(1).remove(0);
            assert_eq!(staged[10], 0);
            let label = "sampled 257";
            let before = feed.host.status();
            sampled(&bank, &many, &many_results);
            let mut counted = charges(&before, &feed.host.status());
            assert_eq!(counted[10], 1, "one plan fallback, {label}");
            counted[10] = 0;
            assert_eq!(counted, staged, "{label}");
            assert_static(&feed.commits(1).remove(0), &staged_record, label);
            drop(batch);
            feed.finish();
        },
    );
}

/// Through the runtime route on the counting clock (mode 2): an unsampled
/// miss reads no tap clock, an unsampled hit and a sampled miss two, a
/// sampled hit three; each call records one charge.
#[test]
fn the_counted_sampled_route_reads_the_tap_clock_by_outcome() {
    isolated(
        "tx_candidates::the_counted_sampled_route_reads_the_tap_clock_by_outcome",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let txs = one_transfer(&bank, &key);
            let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[], &[key]);
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            let txs = batch.sanitized_transactions();
            let call = |txs: &[Tx], results: &[TransactionProcessingResult]| {
                tx_bench::publish_commits_sampled_as::<COUNTED_TAP, _>(
                    bank.slot(),
                    bank.bank_id(),
                    &bank.feature_set,
                    txs,
                    results,
                    TransactionIndexes::CommittedFrom(0),
                )
            };
            // Makes the next attached call sampled, or not, under the fresh
            // draw: the first explicit seed that does.
            let next = |sampled: bool| {
                mev_host::with_publisher(|publisher| steer(publisher, sampled)).unwrap()
            };
            mev_host::Publisher::set_tx_counting_clock(1 << 40, 10);
            let _ = mev_host::Publisher::take_tx_charge();
            for (sampled, hit, reads) in [
                (false, false, 0),
                (false, true, 2),
                (true, false, 2),
                (true, true, 3),
            ] {
                next(sampled);
                let before = mev_host::Publisher::tx_counting_clock_reads();
                if hit {
                    call(txs, &results);
                } else {
                    call(&[], &[]);
                }
                let after = mev_host::Publisher::tx_counting_clock_reads();
                assert_eq!(after - before, reads, "sampled {sampled}, hit {hit}");
                let charge = mev_host::Publisher::take_tx_charge();
                let prefix = if sampled { 10 } else { 0 };
                let suffix = if hit { 10 } else { 0 };
                assert_eq!(charge, Some((sampled, hit, prefix, suffix)));
                assert_eq!(mev_host::Publisher::take_tx_charge(), None, "one record");
                if hit {
                    feed.commits(1);
                }
            }
            drop(batch);
            feed.finish();
        },
    );
}

/// The decision's lookups by role under a filter with a
/// union (an owner and accounts subscribed). A transfer's message keys are
/// its payer, its recipient and the System Program, last; its stored
/// accounts are the payer and the recipient (a failed transfer: the payer
/// only), both owned by the System Program. A miss looks up its three
/// distinct keys and no more: the message-key loop already answered for the
/// first owner, and the second, the same owner again, is an adjacent skip.
/// An early message-key hit reaches no owner. The windowed route decides, publishes and counts as the staged
/// publisher does.
#[test]
fn the_adjacent_decision_under_a_union_looks_up_each_owner_run_once() {
    isolated(
        "tx_candidates::the_adjacent_decision_under_a_union_looks_up_each_owner_run_once",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let blockhash = bank.last_blockhash();
            let (to, poor_to, subscribed) = (
                Pubkey::new_unique(),
                Pubkey::new_unique(),
                Pubkey::new_unique(),
            );
            let transfer = |lamports: u64, to: &Pubkey, amount: u64| {
                let payer = funded(&bank, lamports);
                system_transaction::transfer(&payer, to, amount, blockhash)
            };
            let txs = vec![
                transfer(100 * LAMPORTS_PER_SOL, &to, LAMPORTS_PER_SOL),
                // Fails: fees only, the payer stored.
                transfer(LAMPORTS_PER_SOL, &poor_to, 10 * LAMPORTS_PER_SOL),
                transfer(100 * LAMPORTS_PER_SOL, &subscribed, LAMPORTS_PER_SOL),
            ];
            let mut feed = windowed(
                SUB_FULL_WRITE_SET,
                &[Pubkey::new_unique()],
                &[Pubkey::new_unique(), subscribed],
            );
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            assert!(results[0].was_processed_with_successful_result());
            assert!(
                results[1].was_processed() && !results[1].was_processed_with_successful_result()
            );
            assert!(results[2].was_processed_with_successful_result());
            let txs = batch.sanitized_transactions();

            let visits = |index: usize| {
                mev_host::with_publisher(|publisher| {
                    let tap = publisher.tap().unwrap();
                    assert!(tap.filter().union_absence().is_none(), "a union");
                    let processed = results[index].processed_transaction().unwrap();
                    tx_bench::decision_visits(tap.filter(), &txs[index], processed)
                })
                .unwrap()
            };
            // Every owner here is the System Program, a message key: none is
            // looked up.
            let visits_of = |selected, message_keys, adjacent_skips| tx_bench::DecisionVisits {
                selected,
                message_keys,
                adjacent_skips,
                ..tx_bench::DecisionVisits::default()
            };
            // Executed miss: three keys, three lookups; the second owner
            // adjacent.
            assert_eq!(visits(0), visits_of(false, 3, 1));
            // Failed miss: the payer only.
            assert_eq!(visits(1), visits_of(false, 3, 0));
            // Early hit on the recipient: no owner reached.
            assert_eq!(visits(2), visits_of(true, 2, 0));

            // The whole batch, each route: one tap, two filtered, one
            // record, the same bytes.
            let before = feed.host.status();
            live(
                0,
                &bank,
                txs,
                &results,
                TransactionIndexes::CommittedFrom(0),
            );
            let staged = charges(&before, &feed.host.status());
            let record = feed.commits(1).remove(0);
            assert_eq!((staged[0], staged[1], staged[2]), (1, 2, 1));
            let before = feed.host.status();
            live(
                WINDOWED_ROUTE,
                &bank,
                txs,
                &results,
                TransactionIndexes::CommittedFrom(0),
            );
            assert_eq!(charges(&before, &feed.host.status()), staged);
            assert_static(
                &feed.commits(1).remove(0),
                &record,
                "adjacent-windowed batch",
            );
            drop(batch);
            finish_windowed(feed);
        },
    );
}

/// Through the runtime route on the counting clock: from an explicit seed
/// and a mid-block ordinal, every attached call is sampled exactly when
/// the sampler's draw says, one per whole block; calls on an empty batch
/// included.
#[test]
fn the_counted_route_samples_the_drawn_schedule() {
    isolated(
        "tx_candidates::the_counted_route_samples_the_drawn_schedule",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[Pubkey::new_unique()], &[]);
            let call = || {
                tx_bench::publish_commits_sampled_as::<COUNTED_TAP, Tx>(
                    bank.slot(),
                    bank.bank_id(),
                    &bank.feature_set,
                    &[],
                    &[],
                    TransactionIndexes::CommittedFrom(0),
                );
            };
            mev_host::Publisher::set_tx_counting_clock(1 << 40, 10);
            let _ = mev_host::Publisher::take_tx_charge();
            let start = 64 * 9 + 50;
            for seed in [0u64, 0x91E1_0DA5_C79E_7B1D, 0xD1B5_4A32_D192_ED03] {
                mev_host::with_publisher(|publisher| {
                    publisher.set_tx_sample_seed(seed);
                    publisher.set_tx_attached_calls(start);
                })
                .unwrap();
                let flags: Vec<bool> = (0..150)
                    .map(|_| {
                        call();
                        mev_host::Publisher::take_tx_charge().unwrap().0
                    })
                    .collect();
                let expected: Vec<bool> = (start..start + 150)
                    .map(|ordinal| mev_host::Publisher::tx_sample_is_sampled(seed, ordinal))
                    .collect();
                assert_eq!(flags, expected, "seed {seed:#x}");
                // Block 10 (640..704) is whole.
                let whole = usize::try_from(640 - start).unwrap();
                assert_eq!(flags[whole..whole + 64].iter().filter(|f| **f).count(), 1);
                let checkpoint =
                    mev_host::with_publisher(|publisher| publisher.tx_sampler_checkpoint())
                        .unwrap();
                assert_eq!(
                    (checkpoint.0, checkpoint.1, checkpoint.2, checkpoint.3),
                    (Some(seed), true, start + 150, Some((start + 149) >> 6))
                );
            }
            feed.commits(0);
            feed.finish();
        },
    );
}

// ----- The decision's lookups on owner-selected inputs -----

/// Real executed legacy transfers, each paid by a system-owned payer:
///
/// 0. `late`: into an account owned by the subscribed program `P`, which is
///    no message key: message keys payer, destination, System Program
///    (last); stored owners System Program (the payer's), then `P` — an
///    owner-only hit at the last owner (the bench fixture's geometry: four
///    lookups, the first owner's answer already known);
/// 1. `distinct`: the same into another `P` account, with one ignored
///    read-only key `X` on the instruction, ordered after the System
///    Program (both read-only non-signers, in key order; the System Program
///    is all zero bytes): the last message key `X` differs from the first
///    stored owner, and the two stored owners differ: no adjacent skip;
/// 2. `adjacent`: one payer paying two accounts owned by an unsubscribed
///    program `Q`: the second `Q` is an adjacent repeat, and nothing
///    selects it.
///
/// Under a filter with the union (`P` and an unrelated account) and one
/// without (`P` only: the union is not needed),
/// [`tx_bench::decision_visits`] counts each role, as the staged oracle
/// reports it; the real windowed route selects, publishes and
/// counts what the staged publisher does, the same bytes; each
/// transaction's count is the same alone and after the others (nothing
/// carries across transactions).
#[test]
fn owner_selected_inputs_on_the_adjacent_decision() {
    isolated(
        "tx_candidates::owner_selected_inputs_on_the_adjacent_decision",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let blockhash = bank.last_blockhash();
            let (program, other) = (Pubkey::new_unique(), Pubkey::new_unique());
            let store = |owner: &Pubkey| {
                let key = Pubkey::new_unique();
                bank.store_account(&key, &account(LAMPORTS_PER_SOL, &pattern(24), owner));
                key
            };
            let (late_to, distinct_to) = (store(&program), store(&program));
            let (q1, q2) = (store(&other), store(&other));
            let ignored = Pubkey::new_from_array([0xEE; 32]);
            let payers = [0; 3].map(|_| funded(&bank, 10 * LAMPORTS_PER_SOL));
            let mut with_ignored =
                system_instruction::transfer(&payers[1].pubkey(), &distinct_to, 5);
            with_ignored
                .accounts
                .push(AccountMeta::new_readonly(ignored, false));
            let txs = vec![
                system_transaction::transfer(&payers[0], &late_to, 3, blockhash),
                Transaction::new_signed_with_payer(
                    &[with_ignored],
                    Some(&payers[1].pubkey()),
                    &[&payers[1]],
                    blockhash,
                ),
                Transaction::new_signed_with_payer(
                    &[
                        system_instruction::transfer(&payers[2].pubkey(), &q1, 7),
                        system_instruction::transfer(&payers[2].pubkey(), &q2, 9),
                    ],
                    Some(&payers[2].pubkey()),
                    &[&payers[2]],
                    blockhash,
                ),
            ];
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            for (i, result) in results.iter().enumerate() {
                assert!(result.was_processed_with_successful_result(), "tx {i}");
            }
            let txs = batch.sanitized_transactions();
            // The geometry, decoded.
            let system = solana_system_interface::program::id();
            let keys = |i: usize| txs[i].account_keys().iter().copied().collect::<Vec<_>>();
            assert_eq!(keys(0), [payers[0].pubkey(), late_to, system]);
            assert_eq!(keys(1), [payers[1].pubkey(), distinct_to, system, ignored]);
            assert_eq!(keys(2).len(), 4);
            assert_eq!(keys(2)[3], system);

            let visits =
                |selected, message_keys, owner_lookups, adjacent_skips| tx_bench::DecisionVisits {
                    selected,
                    message_keys,
                    owner_lookups,
                    adjacent_skips,
                    ..tx_bench::DecisionVisits::default()
                };
            // Per transaction: the one owner that is no message key.
            let want = [
                visits(true, 3, 1, 0),
                visits(true, 4, 1, 0),
                visits(false, 4, 1, 1),
            ];
            let accounts_for = [vec![Pubkey::new_unique()], vec![]];
            for (union, accounts) in [true, false].into_iter().zip(&accounts_for) {
                let mut feed = windowed(SUB_FULL_WRITE_SET, &[program], accounts);
                let got = mev_host::with_publisher(|publisher| {
                    let tap = publisher.tap().unwrap();
                    let filter = tap.filter();
                    assert_eq!(
                        filter.union_absence(),
                        (!union).then_some("not-needed"),
                        "union {union}"
                    );
                    (0..3)
                        .map(|i| {
                            let processed = results[i].processed_transaction().unwrap();
                            tx_bench::decision_visits(filter, &txs[i], processed)
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap();
                for (i, (got, want)) in got.iter().zip(&want).enumerate() {
                    assert_eq!(got, want, "union {union} tx {i}");
                    let oracle = tx_bench::staged_oracle(
                        bank.slot(),
                        bank.bank_id(),
                        &bank.feature_set,
                        &txs[i],
                        &results[i],
                        TransactionIndexes::CommittedFrom(0),
                    )
                    .unwrap();
                    assert_eq!(
                        (oracle.selected, &oracle.visits),
                        (want.selected, want),
                        "union {union} tx {i}: the oracle"
                    );
                }

                // Through the real routes: the staged publisher's records
                // and counts, the batch and each transaction alone.
                for range in [0..3, 0..1, 1..2, 2..3] {
                    let (call, call_results) = (&txs[range.clone()], &results[range.clone()]);
                    let mut wired: Option<([u64; 12], Vec<Vec<u8>>)> = None;
                    for (route, label) in ROUTES.iter().enumerate() {
                        let what = format!("union {union} {range:?} {label}");
                        let before = feed.host.status();
                        live(
                            route,
                            &bank,
                            call,
                            call_results,
                            TransactionIndexes::CommittedFrom(0),
                        );
                        let counted = charges(&before, &feed.host.status());
                        let selected = range.clone().filter(|i| *i < 2).count();
                        assert_eq!(counted[2], selected as u64, "{what}");
                        let payloads = feed.commits(selected);
                        for (n, payload) in payloads.iter().enumerate() {
                            export(
                                &format!(
                                    "owner_selected.union{}.{}-{}.live{n}.{}.norm.bin",
                                    u8::from(union),
                                    range.start,
                                    range.end,
                                    label
                                ),
                                &normalized(payload),
                            );
                        }
                        match &wired {
                            None => wired = Some((counted, payloads)),
                            Some((want, records)) => {
                                assert_eq!(&counted, want, "{what}");
                                for (n, (got, want)) in payloads.iter().zip(records).enumerate() {
                                    assert_static(got, want, &format!("{what} record {n}"));
                                }
                            }
                        }
                    }
                }
                finish_windowed(feed);
            }
            drop(batch);
        },
    );
}

/// The stored accounts' owners of a processed transaction, in store order.
fn stored_owners(tx: &Tx, result: &TransactionProcessingResult) -> Vec<Pubkey> {
    let mut owners = Vec::new();
    crate::account_saver::visit_stored_accounts(
        tx,
        result.processed_transaction().unwrap(),
        |_, account| owners.push(*account.owner()),
    );
    owners
}

/// Expected lookups of a decision that repeats none.
fn once_per_key(
    selected: bool,
    message_keys: u64,
    owner_lookups: u64,
    adjacent_skips: u64,
) -> tx_bench::DecisionVisits {
    tx_bench::DecisionVisits {
        selected,
        message_keys,
        owner_lookups,
        owner_lookups_of_message_keys: 0,
        repeated_owner_lookups: 0,
        adjacent_skips,
    }
}

/// Each transaction alone under a subscription to `owners` and `accounts`:
/// the decision's lookups are `want`'s, the staged oracle selects the same,
/// and through both routes a miss only counts as filtered (no record, no
/// sequence) and a hit publishes the same record.
fn assert_decisions(
    what: &str,
    bank: &Bank,
    txs: &[Tx],
    results: &[TransactionProcessingResult],
    (owners, accounts): (&[Pubkey], &[Pubkey]),
    want: &[tx_bench::DecisionVisits],
) {
    assert_eq!((txs.len(), results.len()), (want.len(), want.len()));
    let mut feed = windowed(SUB_FULL_WRITE_SET, owners, accounts);
    for (i, want) in want.iter().enumerate() {
        let what = format!("{what} tx {i}");
        // What the message-key loop relies on: no message key repeats.
        let mut keys = txs[i].account_keys().iter().copied().collect::<Vec<_>>();
        let num_keys = keys.len();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), num_keys, "{what}: distinct message keys");
        let got = mev_host::with_publisher(|publisher| {
            let tap = publisher.tap().unwrap();
            let processed = results[i].processed_transaction().unwrap();
            tx_bench::decision_visits(tap.filter(), &txs[i], processed)
        })
        .unwrap();
        assert_eq!(&got, want, "{what}");
        let oracle = tx_bench::staged_oracle(
            bank.slot(),
            bank.bank_id(),
            &bank.feature_set,
            &txs[i],
            &results[i],
            TransactionIndexes::CommittedFrom(0),
        )
        .unwrap();
        assert_eq!(oracle.selected, want.selected, "{what}: the oracle");

        let records = usize::from(want.selected);
        let mut wired: Option<([u64; 12], Vec<Vec<u8>>)> = None;
        for (route, label) in ROUTES.iter().enumerate() {
            let what = format!("{what} {label}");
            let before = feed.host.status();
            live(
                route,
                bank,
                &txs[i..=i],
                &results[i..=i],
                TransactionIndexes::CommittedFrom(0),
            );
            let counted = charges(&before, &feed.host.status());
            assert_eq!(
                (counted[1], counted[2], counted[11]),
                (1 - records as u64, records as u64, records as u64),
                "{what}: filtered, published, sequence"
            );
            let payloads = feed.commits(records);
            match &wired {
                None => wired = Some((counted, payloads)),
                Some((want, staged)) => {
                    assert_eq!(&counted, want, "{what}");
                    for (got, want) in payloads.iter().zip(staged) {
                        assert_static(got, want, &what);
                    }
                }
            }
        }
    }
    finish_windowed(feed);
}

/// Owners that repeat after another owner, and owners subscribed only as an
/// account. Real executed transfers into accounts owned by `A` or `B`,
/// neither a message key unless said:
///
/// 0. stored owners System Program (the payer's), `A`, `B`, `A`;
/// 1. the same with `A`, `A`, `B`, `A`;
/// 2. one account of `A`, with `A` itself a read-only message key.
#[test]
fn each_owner_is_looked_up_once_and_only_as_an_owner() {
    isolated(
        "tx_candidates::each_owner_is_looked_up_once_and_only_as_an_owner",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let blockhash = bank.last_blockhash();
            let system = solana_system_interface::program::id();
            let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
            let owners: [Vec<Pubkey>; 3] = [vec![a, b, a], vec![a, a, b, a], vec![a]];
            let txs = owners
                .iter()
                .enumerate()
                .map(|(i, owners)| {
                    // A message orders its writable keys by value.
                    let mut to = owners
                        .iter()
                        .map(|_| Pubkey::new_unique())
                        .collect::<Vec<_>>();
                    to.sort();
                    let payer = funded(&bank, 10 * LAMPORTS_PER_SOL);
                    let mut transfers = Vec::new();
                    for (to, owner) in to.iter().zip(owners) {
                        bank.store_account(to, &account(LAMPORTS_PER_SOL, &pattern(24), owner));
                        transfers.push(system_instruction::transfer(&payer.pubkey(), to, 5));
                    }
                    if i == 2 {
                        transfers[0]
                            .accounts
                            .push(AccountMeta::new_readonly(a, false));
                    }
                    Transaction::new_signed_with_payer(
                        &transfers,
                        Some(&payer.pubkey()),
                        &[&payer],
                        blockhash,
                    )
                })
                .collect::<Vec<_>>();
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            let txs = batch.sanitized_transactions();
            // The geometry, decoded.
            for (i, owners) in owners.iter().enumerate() {
                assert!(
                    results[i].was_processed_with_successful_result(),
                    "tx {i}: {:?}",
                    results[i].flattened_result()
                );
                let stored = stored_owners(&txs[i], &results[i]);
                assert_eq!(stored, [&[system][..], &owners[..]].concat(), "tx {i}");
                let keys = txs[i].account_keys().iter().copied().collect::<Vec<_>>();
                assert_eq!(keys.len(), owners.len() + 2 + usize::from(i == 2), "tx {i}");
                assert_eq!(keys.last(), Some(if i == 2 { &a } else { &system }));
                assert!(!keys.contains(&b));
            }

            let decide = |what, owners: &[Pubkey], accounts: &[Pubkey], want: &[_]| {
                assert_decisions(what, &bank, txs, &results, (owners, accounts), want);
            };
            // Nothing selects: `A` and `B` once each, however they repeat;
            // a message key never as an owner.
            let miss = [
                once_per_key(false, 5, 2, 0),
                once_per_key(false, 6, 2, 1),
                once_per_key(false, 4, 0, 0),
            ];
            let unrelated = [Pubkey::new_unique()];
            decide("unrelated owner", &unrelated, &[], &miss);
            decide("unrelated both", &unrelated, &[Pubkey::new_unique()], &miss);
            // `A` subscribed as an account: owning a stored account selects
            // nothing, being a message key does.
            let by_account = [miss[0], miss[1], once_per_key(true, 4, 0, 0)];
            decide("account only", &[], &[a], &by_account);
            decide("account and unrelated owner", &unrelated, &[a], &by_account);
            // `A` subscribed as an owner: selected by the first owner that
            // is no message key, or by the message key.
            let by_owner = [
                once_per_key(true, 5, 1, 0),
                once_per_key(true, 6, 1, 0),
                once_per_key(true, 4, 0, 0),
            ];
            decide("owner A", &[a], &[], &by_owner);
            // `B` as an owner: found after `A`.
            let by_later_owner = [
                once_per_key(true, 5, 2, 0),
                once_per_key(true, 6, 2, 1),
                miss[2],
            ];
            decide("owner B", &[b], &[], &by_later_owner);
            drop(batch);
        },
    );
}

/// A V0 transaction of 47 message keys, 45 of them loaded through a lookup
/// table, so decided by sorting. Its 44 recipients are owned, in store
/// order, by 20 programs, then by the System Program and a program `L` that
/// is itself a loaded read-only key, alternately, twice, then by the 20
/// programs again. Only the 20 are looked up as owners, once each, in key
/// order.
#[test]
fn a_large_transaction_looks_up_each_owner_once() {
    isolated(
        "tx_candidates::a_large_transaction_looks_up_each_owner_once",
        || {
            use {
                solana_address_lookup_table_interface::state::{
                    AddressLookupTable, LookupTableMeta,
                },
                solana_message::{AddressLookupTableAccount, VersionedMessage, v0},
                solana_transaction::versioned::VersionedTransaction,
            };
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank0 = Bank::new_for_tests(&genesis.genesis_config);
            let system = solana_system_interface::program::id();
            let (table, loaded_owner) = (Pubkey::new_unique(), Pubkey::new_unique());
            let mut programs = [(); 20].map(|()| Pubkey::new_unique());
            programs.sort();
            let mut owners = programs.to_vec();
            owners.extend([system, loaded_owner, system, loaded_owner]);
            owners.extend(programs);
            let mut to = owners
                .iter()
                .map(|_| Pubkey::new_unique())
                .collect::<Vec<_>>();
            to.sort();
            for (to, owner) in to.iter().zip(&owners) {
                bank0.store_account(to, &account(LAMPORTS_PER_SOL, &pattern(24), owner));
            }
            let mut addresses = to.clone();
            addresses.push(loaded_owner);
            let data = AddressLookupTable {
                meta: LookupTableMeta::default(),
                addresses: std::borrow::Cow::Owned(addresses.clone()),
            }
            .serialize_for_tests()
            .unwrap();
            bank0.store_account(
                &table,
                &account(
                    LAMPORTS_PER_SOL,
                    &data,
                    &solana_address_lookup_table_interface::program::id(),
                ),
            );
            let payer = funded(&bank0, 10 * LAMPORTS_PER_SOL);
            // A later slot than the table's last extension: its addresses
            // are active.
            let (bank0, _forks) = bank0.wrap_with_bank_forks_for_tests();
            let bank = Bank::new_from_parent(Arc::clone(&bank0), SlotLeader::default(), 1);

            let mut transfers = to
                .iter()
                .map(|to| system_instruction::transfer(&payer.pubkey(), to, 5))
                .collect::<Vec<_>>();
            transfers[0]
                .accounts
                .push(AccountMeta::new_readonly(loaded_owner, false));
            let message = v0::Message::try_compile(
                &payer.pubkey(),
                &transfers,
                &[AddressLookupTableAccount {
                    key: table,
                    addresses,
                }],
                bank.last_blockhash(),
            )
            .unwrap();
            assert_eq!(message.account_keys.len(), 2, "payer and System Program");
            let tx =
                VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer]).unwrap();
            let batch = bank.prepare_entry_batch(vec![tx]).unwrap();
            let results = execute(&bank, &batch);
            assert!(
                results[0].was_processed_with_successful_result(),
                "{:?}",
                results[0].flattened_result()
            );
            let txs = batch.sanitized_transactions();
            // The geometry, decoded.
            let keys = txs[0].account_keys().iter().copied().collect::<Vec<_>>();
            assert_eq!(keys.len(), 47);
            assert!(keys.contains(&loaded_owner));
            assert!(programs.iter().all(|program| !keys.contains(program)));
            assert_eq!(
                stored_owners(&txs[0], &results[0]),
                [&[system][..], &owners[..]].concat()
            );

            let decide = |what, owners: &[Pubkey], accounts: &[Pubkey], want| {
                assert_decisions(what, &bank, txs, &results, (owners, accounts), &[want]);
            };
            let unrelated = [Pubkey::new_unique()];
            let miss = once_per_key(false, 47, 20, 0);
            decide("unrelated owner", &unrelated, &[], miss);
            decide("account only", &unrelated, &programs[..1], miss);
            decide("first", &programs[..1], &[], once_per_key(true, 47, 1, 0));
            decide("last", &programs[19..], &[], once_per_key(true, 47, 20, 0));
            // A loaded message key ends the decision before any owner.
            let at = keys.iter().position(|key| *key == loaded_owner).unwrap();
            let by_key = once_per_key(true, at as u64 + 1, 0, 0);
            decide("loaded key", &[loaded_owner], &[], by_key);
            drop(batch);
        },
    );
}

/// The decision's lookups by role on a durable-nonce rollback, and the same
/// under both write-set scopes. Two prepared processed legacy transactions
/// (executed, not committed), under a subscription to one owner program `P`
/// that neither selects by key:
///
/// 0. `nonce`: `advance_nonce_account` then a transfer larger than the fee
///    payer holds, so the transaction fails and the store keeps only the
///    rollback: the advanced nonce account and the fee payer, both owned by
///    the System Program (a message key). Not selected; every message key
///    is looked up; the first stored owner is one of them, so its answer is
///    known, and the second an adjacent repeat. (The last message key is not
///    the System Program: the read-only non-signers are ordered by key, and
///    the RecentBlockhashes sysvar sorts after it.)
/// 1. `owned`: a transfer into an account owned by `P`: selected at the
///    second stored owner (the late owner-only hit of the bench fixture).
///
/// Every count is the same whether the subscription asks for the full write
/// set or not: the scope decides what a selected record carries, never what
/// the decision looks up.
#[test]
fn decision_visits_on_a_nonce_rollback_under_both_write_scopes() {
    isolated(
        "tx_candidates::decision_visits_on_a_nonce_rollback_under_both_write_scopes",
        || {
            use solana_nonce::{
                state::{Data as NonceData, DurableNonce, State as NonceState},
                versions::Versions as NonceVersions,
            };
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let blockhash = bank.last_blockhash();
            let system = solana_system_interface::program::id();
            let program = Pubkey::new_unique();
            let owned_to = Pubkey::new_unique();
            bank.store_account(
                &owned_to,
                &account(LAMPORTS_PER_SOL, &pattern(16), &program),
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
            let nonce_account = AccountSharedData::new_with_data(
                bank.get_minimum_balance_for_rent_exemption(NonceState::size()),
                data,
                &system,
            );
            bank.store_account(&nonce, &nonce_account);
            let nonced = Transaction::new_signed_with_payer(
                &[
                    system_instruction::advance_nonce_account(&nonce, &nonce_payer.pubkey()),
                    system_instruction::transfer(
                        &nonce_payer.pubkey(),
                        &Pubkey::new_unique(),
                        5 * LAMPORTS_PER_SOL,
                    ),
                ],
                Some(&nonce_payer.pubkey()),
                &[&nonce_payer],
                *durable.as_hash(),
            );
            let owned_payer = funded(&bank, 10 * LAMPORTS_PER_SOL);
            let owned = system_transaction::transfer(&owned_payer, &owned_to, 7, blockhash);
            let batch = bank.prepare_batch_for_tests(vec![nonced, owned]);
            let results = execute(&bank, &batch);
            assert!(
                results[0].was_processed() && !results[0].was_processed_with_successful_result(),
                "the nonce transaction fails and is processed: {:?}",
                results[0].flattened_result()
            );
            assert!(results[1].was_processed_with_successful_result());
            let txs = batch.sanitized_transactions();

            // The geometry, decoded.
            let keys = |i: usize| txs[i].account_keys().iter().copied().collect::<Vec<_>>();
            let stored = |i: usize| {
                let mut stored = Vec::new();
                crate::account_saver::visit_stored_accounts(
                    &txs[i],
                    results[i].processed_transaction().unwrap(),
                    |pubkey, account| stored.push((*pubkey, *account.owner())),
                );
                stored
            };
            let nonce_keys = keys(0);
            assert!(nonce_keys.contains(&system) && nonce_keys.contains(&nonce));
            assert!(!nonce_keys.contains(&program));
            let nonce_stored = stored(0);
            assert_eq!(nonce_stored.len(), 2, "the rollback: nonce and fee payer");
            assert!(
                nonce_stored.iter().any(|(key, _)| *key == nonce)
                    && nonce_stored
                        .iter()
                        .any(|(key, _)| *key == nonce_payer.pubkey())
            );
            assert!(nonce_stored.iter().all(|(_, owner)| *owner == system));
            let last_is_system = nonce_keys.last() == Some(&system);
            assert!(
                !last_is_system,
                "the last message key: {:?}",
                nonce_keys.last()
            );
            assert_eq!(keys(1), [owned_payer.pubkey(), owned_to, system]);
            assert_eq!(
                stored(1),
                [(owned_payer.pubkey(), system), (owned_to, program)]
            );

            let visits = |selected, message_keys: usize, owner_lookups, adjacent_skips| {
                tx_bench::DecisionVisits {
                    selected,
                    message_keys: message_keys as u64,
                    owner_lookups,
                    adjacent_skips,
                    ..tx_bench::DecisionVisits::default()
                }
            };
            // Per transaction.
            let want = [visits(false, nonce_keys.len(), 0, 1), visits(true, 3, 1, 0)];
            let mut by_scope = Vec::new();
            for flags in [SUB_FULL_WRITE_SET, 0] {
                let feed = windowed(flags, &[program], &[]);
                let got = mev_host::with_publisher(|publisher| {
                    let tap = publisher.tap().unwrap();
                    let filter = tap.filter();
                    assert_eq!(filter.full_write_set(), flags == SUB_FULL_WRITE_SET);
                    (0..2)
                        .map(|i| {
                            let processed = results[i].processed_transaction().unwrap();
                            tx_bench::decision_visits(filter, &txs[i], processed)
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap();
                for (i, (got, want)) in got.iter().zip(&want).enumerate() {
                    assert_eq!(got, want, "flags {flags:#x} tx {i}");
                    let oracle = tx_bench::staged_oracle(
                        bank.slot(),
                        bank.bank_id(),
                        &bank.feature_set,
                        &txs[i],
                        &results[i],
                        TransactionIndexes::CommittedFrom(0),
                    )
                    .unwrap();
                    assert_eq!(
                        (oracle.selected, &oracle.visits),
                        (want.selected, want),
                        "flags {flags:#x} tx {i}: the oracle"
                    );
                }
                by_scope.push(got);
                finish_windowed(feed);
            }
            assert_eq!(by_scope[0], by_scope[1], "the same under both scopes");
            drop(batch);
        },
    );
}

// ----- The share budget on the sampled tap, through the runtime -----

const LOGGED_TAP: u8 = mev_host::Publisher::TX_TAP_LOGGED;
/// The seed of [`a_real_all_miss_workload_crosses_the_share_and_detaches`].
const BUDGET_SEED: u64 = 0xD1B5_4A32_D192_ED03;
/// Its quota window and share: the host's defaults, set explicitly.
const BUDGET_WINDOW_NS: u64 = 1_000_000_000;
const BUDGET_PPM: u64 = 20_000;
/// 2% of the five windows judged together.
const BUDGET_LIMIT_NS: u64 = 5 * BUDGET_WINDOW_NS / 1_000_000 * BUDGET_PPM;

/// One logged sampled call's charge and the ordinal it took.
#[derive(Clone, Copy, Debug)]
struct Logged {
    ordinal: u64,
    sampled: bool,
    hit: bool,
    prefix_ns: u64,
    suffix_ns: u64,
}

/// One call on the logged sampled tap (mode 3: the monotonic clock and the
/// decision of mode 1, its charge recorded): the charge, `None` when the
/// call took no tap (gate shut or no session), then checked against the
/// draw of [`BUDGET_SEED`] for the ordinal it took.
fn logged_call(bank: &Bank, txs: &[Tx], results: &[TransactionProcessingResult]) -> Option<Logged> {
    let ordinal = mev_host::with_publisher(|publisher| publisher.tx_attached_calls()).unwrap();
    tx_bench::publish_commits_sampled_as::<LOGGED_TAP, Tx>(
        bank.slot(),
        bank.bank_id(),
        &bank.feature_set,
        txs,
        results,
        TransactionIndexes::CommittedFrom(0),
    );
    let after = mev_host::with_publisher(|publisher| publisher.tx_attached_calls()).unwrap();
    let Some((sampled, hit, prefix_ns, suffix_ns)) = mev_host::Publisher::take_tx_charge() else {
        assert_eq!(after, ordinal, "no tap, no ordinal");
        return None;
    };
    assert_eq!(
        after,
        ordinal.wrapping_add(1),
        "one ordinal per attached call"
    );
    assert_eq!(
        sampled,
        mev_host::Publisher::tx_sample_is_sampled(BUDGET_SEED, ordinal),
        "ordinal {ordinal}: the draw"
    );
    assert!(
        sampled || prefix_ns == 0,
        "ordinal {ordinal}: a prefix unsampled"
    );
    assert_eq!(hit, suffix_ns > 0, "ordinal {ordinal}: a suffix is a hit's");
    Some(Logged {
        ordinal,
        sampled,
        hit,
        prefix_ns,
        suffix_ns,
    })
}

/// Exactly one sampled ordinal in every block of 64 wholly inside `log`
/// (consecutive ordinals); the number of such blocks.
fn one_per_whole_block(log: &[Logged]) -> u64 {
    let Some(first) = log.first() else {
        return 0;
    };
    let end = first.ordinal + log.len() as u64;
    let mut whole = 0;
    let mut block = first.ordinal.div_ceil(64);
    while (block + 1) * 64 <= end {
        // By position: a log can hold a second of calls.
        let at = (block * 64 - first.ordinal) as usize;
        let sampled = log[at..at + 64]
            .iter()
            .filter(|call| call.ordinal / 64 == block && call.sampled)
            .count();
        assert_eq!(sampled, 1, "block {block}");
        whole += 1;
        block += 1;
    }
    whole
}

/// The sampled route's weighted charge alone detaches a session whose calls
/// all miss. A real call of 64 executed transfers, each with 16 extra
/// read-only keys (19 message keys, two stored owners), under a
/// subscription (an owner and an account, so the filter has its union) none
/// of them touches; the logged tap of mode 3 (the clock and decision of
/// mode 1) on the host's real 2% share of five one-second windows, seed
/// [`BUDGET_SEED`] set before the first sampled call. No work is added to
/// the decision: calls are repeated until the host is inactive (at most
/// 60 s or 2,000,000 calls), which a window's end decides, so about a
/// second of them.
///
/// Every attached call is a miss: sampled exactly at the drawn ordinals,
/// one per whole block, a prefix only, no suffix; the host's taps, filtered
/// and tap time are the logged calls' exactly; nothing is reserved,
/// claimed, published, charged to a call or woken. The weighted prefixes
/// sum to more than 2% of five windows, the runner receives a `Budget` detach
/// and the host counts one. Reattached, the same publisher continues its
/// ordinals and draws in the new generation; a mixed workload (the same
/// input selected, then unselected after a subscription change) charges
/// the suffix of every hit and one weighted prefix per whole block, and
/// does not detach the new generation. Its aggregate `published` and
/// `bytes` deltas are reconciled component by component: the TX records
/// (one per hit, consecutive `commit_seq`, the call bytes) and, counted on
/// the events ring on their own, the control records of the window: exactly
/// the subscription change's `SUBSCRIPTION_ACTIVE` (sub_version 2, its
/// watermark separating the two filters' records), which the session
/// thread publishes into the shared slot without reserving a `commit_seq`.
/// The result is printed as one JSON
/// line (`MEV_TX_SAMPLED_BUDGET`) and exported as
/// `sampled_budget_detach.json`.
#[test]
fn a_real_all_miss_workload_crosses_the_share_and_detaches() {
    isolated(
        "tx_candidates::a_real_all_miss_workload_crosses_the_share_and_detaches",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let blockhash = bank.last_blockhash();
            let extra = (0..16).map(|_| Pubkey::new_unique()).collect::<Vec<_>>();
            let expensive = (0..64)
                .map(|_| {
                    let payer = funded(&bank, 10 * LAMPORTS_PER_SOL);
                    let mut ix = system_instruction::transfer(
                        &payer.pubkey(),
                        &Pubkey::new_unique(),
                        LAMPORTS_PER_SOL,
                    );
                    ix.accounts.extend(
                        extra
                            .iter()
                            .map(|key| AccountMeta::new_readonly(*key, false)),
                    );
                    Transaction::new_signed_with_payer(
                        &[ix],
                        Some(&payer.pubkey()),
                        &[&payer],
                        blockhash,
                    )
                })
                .collect::<Vec<_>>();
            let (hit_a, hit_b) = (Pubkey::new_unique(), Pubkey::new_unique());
            let mut pair = one_transfer(&bank, &hit_a);
            pair.extend(one_transfer(&bank, &hit_b));
            let mut feed = Feed::start_with(
                |config| {
                    config.timing.tap_share_window_ns = BUDGET_WINDOW_NS;
                    config.timing.tap_share_ppm = BUDGET_PPM;
                },
                0,
                &[Pubkey::new_unique()],
                &[Pubkey::new_unique()],
            );
            let expensive = bank.prepare_batch_for_tests(expensive);
            let expensive_results = execute(&bank, &expensive);
            for (i, result) in expensive_results.iter().enumerate() {
                assert!(result.was_processed_with_successful_result(), "tx {i}");
            }
            let expensive_txs = expensive.sanitized_transactions();
            assert_eq!(expensive_txs[0].account_keys().len(), 19);
            let pair = bank.prepare_batch_for_tests(pair);
            let pair_results = execute(&bank, &pair);
            let pair_txs = pair.sanitized_transactions();

            mev_host::with_publisher(|publisher| publisher.set_tx_sample_seed(BUDGET_SEED))
                .unwrap();
            let _ = mev_host::Publisher::take_tx_charge();
            let generation = feed.runner.generation;
            let budget = mev_api::control::DetachReason::Budget.to_wire() as usize;

            // ----- Misses only, until the host detaches -----
            let before = feed.host.status();
            let started = Instant::now();
            let mut log = Vec::new();
            let mut untapped = 0u64;
            while feed.host.is_active() {
                assert!(
                    started.elapsed() < Duration::from_secs(60) && log.len() < 2_000_000,
                    "no detach after {} attached calls in {:?}: {} sampled, {} weighted ns",
                    log.len(),
                    started.elapsed(),
                    log.iter().filter(|call: &&Logged| call.sampled).count(),
                    log.iter()
                        .map(|call: &Logged| call.prefix_ns * 64)
                        .sum::<u64>()
                );
                match logged_call(&bank, expensive_txs, &expensive_results) {
                    Some(call) => {
                        assert!(!call.hit && call.suffix_ns == 0, "{call:?}");
                        assert!(untapped == 0, "attached again after an untapped call");
                        log.push(call);
                    }
                    None => untapped += 1,
                }
            }
            let elapsed = started.elapsed();
            assert_eq!(
                feed.runner.detach_reason(),
                Some(mev_api::control::DetachReason::Budget)
            );
            let after = feed.host.status();
            let calls = log.len() as u64;
            let sampled = log.iter().filter(|call| call.sampled).count() as u64;
            let prefix_ns = log.iter().map(|call| call.prefix_ns).sum::<u64>();
            let weighted = log.iter().fold(0u64, |sum, call| {
                sum.wrapping_add(call.prefix_ns.saturating_mul(64))
            });
            let whole_blocks = one_per_whole_block(&log);
            let (b, a) = (&before.totals, &after.totals);
            assert_eq!(a.taps - b.taps, calls, "taps");
            assert_eq!(a.filtered - b.filtered, calls * 64, "filtered");
            assert_eq!(a.tap_ns.wrapping_sub(b.tap_ns), weighted, "tap_ns");
            assert_eq!(
                charges(&before, &after),
                [calls, calls * 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                "only taps and filtered"
            );
            assert_eq!(a.wakes, b.wakes, "no wake");
            assert_eq!(
                after.pool_rings_claimed, before.pool_rings_claimed,
                "no claim"
            );
            assert_eq!(
                a.detaches[budget] - b.detaches[budget],
                1,
                "one budget detach"
            );
            assert!(!after.attached, "detached");
            assert!(
                sampled >= 1 && weighted > BUDGET_LIMIT_NS,
                "{sampled} {weighted}"
            );
            feed.commits(0);
            let ordinal_at_detach =
                mev_host::with_publisher(|publisher| publisher.tx_attached_calls()).unwrap();
            assert_eq!(ordinal_at_detach, log[0].ordinal + calls);

            // ----- Reattached: the same publisher, a new generation -----
            let runner = attach(&feed.host, &feed.host.config().socket_path);
            feed.ring2 = runner.ring(RING_STANDALONE_STORES);
            feed.events = runner.ring(RING_EVENTS);
            feed.pools = (FIRST_POOL_RING..feed.host.config().layout.feed_ring_count)
                .map(|ring_id| runner.ring(ring_id))
                .collect();
            feed.runner = runner;
            let second = feed.runner.generation;
            assert!(second > generation, "a new generation");
            feed.runner
                .subscribe_with(1, SUB_FULL_WRITE_SET, u32::MAX, &[], &[hit_a.to_bytes()]);
            wait_record(&mut feed.events, KIND_SUBSCRIPTION_ACTIVE);
            wait_until("the hook gate", mev_host::enabled);
            assert_eq!(
                mev_host::with_publisher(|publisher| publisher.tx_attached_calls()).unwrap(),
                ordinal_at_detach,
                "the ordinals continue"
            );

            // ----- Mixed: even calls the selected transfer, odd the other;
            // halfway the subscription moves to the other transfer -----
            let one = |k: usize| (&pair_txs[k..=k], &pair_results[k..=k]);
            // Every record of the events ring in the mixed window, by kind,
            // as received: the subscription change publishes its
            // `SUBSCRIPTION_ACTIVE` there from the session thread, counted
            // in the host's aggregate `published` and `bytes` but not a TX
            // record (no `commit_seq` reserved, no call bytes).
            let mut control: Vec<(u16, u64, Vec<u8>)> = Vec::new();
            let drain_events = |events: &mut RunnerRing, control: &mut Vec<(u16, u64, Vec<u8>)>| {
                for item in drain(events) {
                    match item {
                        Item::Record { kind, seq, payload } => control.push((kind, seq, payload)),
                        Item::Loss { lost } => panic!("loss on the events ring: {lost}"),
                    }
                }
            };
            // The TX records of the mixed window, as received, in order.
            let mut tx_records: Vec<Vec<u8>> = Vec::new();
            // Anything already on the events ring belongs before the window.
            let mut before_window = Vec::new();
            drain_events(&mut feed.events, &mut before_window);
            let before_mixed = feed.host.status();
            let mut mixed = Vec::new();
            let mut changed_at = None;
            let mut cases = [[0u64; 2]; 2];
            let mut published = 0u64;
            for call in 0..2_048usize {
                let whole = mixed.len() >= 64 * 9 && {
                    let blocks = one_per_whole_block(&mixed);
                    blocks >= 8 && cases.iter().flatten().all(|count| *count > 0)
                };
                if whole {
                    break;
                }
                assert!(call < 64 * 32, "four cases within 32 blocks: {cases:?}");
                if call == 64 * 4 {
                    feed.runner.subscribe_with(
                        2,
                        SUB_FULL_WRITE_SET,
                        u32::MAX,
                        &[],
                        &[hit_b.to_bytes()],
                    );
                    // As `wait_record`, keeping every record it drains.
                    wait_until("the SUBSCRIPTION_ACTIVE of sub_version 2", || {
                        drain_events(&mut feed.events, &mut control);
                        control
                            .iter()
                            .any(|(kind, ..)| *kind == KIND_SUBSCRIPTION_ACTIVE)
                    });
                    changed_at = Some(mixed.len());
                }
                let selected = usize::from(changed_at.is_some());
                let k = if call % 2 == 0 {
                    selected
                } else {
                    1 - selected
                };
                let (txs, results) = one(k);
                let logged = logged_call(&bank, txs, results).expect("attached");
                assert_eq!(logged.hit, call % 2 == 0, "call {call}");
                cases[usize::from(logged.sampled)][usize::from(logged.hit)] += 1;
                if logged.hit {
                    let payload = feed.commits(1).remove(0);
                    assert_eq!(
                        &tx_commit(&payload).fixed.signature[..],
                        txs[0].signature().as_ref(),
                        "call {call}"
                    );
                    tx_records.push(payload);
                    published += 1;
                }
                mixed.push(logged);
            }
            let after_mixed = feed.host.status();
            // Any late control record of the window (none is expected).
            thread::sleep(Duration::from_millis(20));
            drain_events(&mut feed.events, &mut control);
            let mixed_calls = mixed.len() as u64;
            let hits = mixed.iter().filter(|call| call.hit).count() as u64;
            let mixed_weighted = mixed.iter().fold(0u64, |sum, call| {
                sum.wrapping_add(
                    call.prefix_ns
                        .saturating_mul(64)
                        .saturating_add(call.suffix_ns),
                )
            });
            let (b, a) = (&before_mixed.totals, &after_mixed.totals);
            assert_eq!(a.taps - b.taps, mixed_calls);
            assert_eq!(a.filtered - b.filtered, mixed_calls - hits);

            // The control component: exactly one record on the events ring,
            // the SUBSCRIPTION_ACTIVE of sub_version 2, its watermark inside
            // the window's commit_seq range.
            assert_eq!(
                control.len(),
                1,
                "control records of the window, by kind: {:?}",
                control
                    .iter()
                    .map(|(kind, seq, _)| (*kind, *seq))
                    .collect::<Vec<_>>()
            );
            let (control_kind, control_seq, control_payload) = &control[0];
            assert_eq!(*control_kind, KIND_SUBSCRIPTION_ACTIVE);
            // A ring payload: the record and exactly its padding.
            let FeedRecord::SubscriptionActive(active) =
                FeedRecord::parse_exact(KIND_SUBSCRIPTION_ACTIVE, control_payload).unwrap()
            else {
                panic!("not a SUBSCRIPTION_ACTIVE")
            };
            let watermark = active.prefix.commit_seq;
            assert_eq!(active.sub_version, 2);
            assert_eq!((active.prefix.slot, active.prefix.bank_id), (0, 0));
            assert!(active.prefix.publish_ns > 0);
            assert!(
                (before_mixed.commit_seq..=after_mixed.commit_seq).contains(&watermark),
                "watermark {watermark} outside {}..={}",
                before_mixed.commit_seq,
                after_mixed.commit_seq
            );
            assert_eq!(after_mixed.sub_version, Some(2));
            assert_eq!(a.subscriptions - b.subscriptions, 1, "one subscription");
            let control_published = control.len() as u64;
            let control_bytes = control
                .iter()
                .map(|(_, _, payload)| u64::from(record_len(payload.len()).unwrap()))
                .sum::<u64>();
            assert_eq!(
                control_bytes,
                u64::from(record_len(mev_api::wire::SubscriptionActive::SIZE).unwrap())
            );

            // The TX component: one record per hit, the selected transfer's
            // signature (checked above), commit_seq consecutive from the
            // window's first, below the watermark before the change and at
            // or above it after.
            assert_eq!(published, hits);
            assert_eq!(tx_records.len() as u64, hits);
            assert_eq!(after_mixed.commit_seq - before_mixed.commit_seq, hits);
            let changed_at_hit = mixed[..changed_at.unwrap()]
                .iter()
                .filter(|call| call.hit)
                .count();
            for (n, payload) in tx_records.iter().enumerate() {
                let commit_seq = tx_commit(payload).fixed.prefix.commit_seq;
                assert_eq!(
                    commit_seq,
                    before_mixed.commit_seq + n as u64,
                    "TX record {n}"
                );
                assert_eq!(
                    commit_seq >= watermark,
                    n >= changed_at_hit,
                    "TX record {n}"
                );
            }
            let tx_bytes = tx_records
                .iter()
                .map(|payload| u64::from(record_len(payload.len()).unwrap()))
                .sum::<u64>();
            assert_eq!(a.call_bytes - b.call_bytes, tx_bytes, "TX call bytes");

            // The aggregate: TX hits plus the control records counted on
            // their own, in records and in bytes.
            assert_eq!(a.published - b.published, hits + control_published);
            assert_eq!(a.bytes - b.bytes, tx_bytes + control_bytes);
            assert_eq!(a.tap_ns.wrapping_sub(b.tap_ns), mixed_weighted);
            assert_eq!(a.detaches[budget], b.detaches[budget], "no second detach");
            assert!(after_mixed.attached && feed.host.is_active());
            assert_eq!(after_mixed.generation, second);
            assert_eq!(mixed[0].ordinal, ordinal_at_detach, "continuous ordinals");
            let mixed_blocks = one_per_whole_block(&mixed);

            let sampled_prefixes = log
                .iter()
                .filter(|call| call.sampled)
                .map(|call| [call.ordinal, call.prefix_ns])
                .collect::<Vec<_>>();
            let calls_logged = mixed
                .iter()
                .map(|call| {
                    [
                        call.ordinal,
                        u64::from(call.sampled),
                        u64::from(call.hit),
                        call.prefix_ns,
                        call.suffix_ns,
                    ]
                })
                .collect::<Vec<_>>();
            let misses = serde_json::json!({
                    "generation": generation,
                    "transactions_per_call": 64,
                    "message_keys_per_transaction": 19,
                    "first_ordinal": log[0].ordinal,
                    "attached_calls": calls,
                    "untapped_calls_before_inactive": untapped,
                    "sampled_calls": sampled,
                    "whole_blocks": whole_blocks,
                    "prefix_ns": prefix_ns,
                    "weighted_ns": weighted,
                    "host_taps_delta": after.totals.taps - before.totals.taps,
                    "host_tap_ns_delta": after.totals.tap_ns.wrapping_sub(before.totals.tap_ns),
                    "host_filtered_delta": after.totals.filtered - before.totals.filtered,
                    "budget_detaches_delta": after.totals.detaches[budget] - before.totals.detaches[budget],
                    "elapsed_ns": elapsed.as_nanos() as u64,
                    "sampled_prefixes_ordinal_ns": sampled_prefixes,
            });
            let reattached = serde_json::json!({
                    "generation": second,
                    "first_ordinal": mixed[0].ordinal,
                    "calls": mixed_calls,
                    "hits": hits,
                    "subscription_changed_at_call": changed_at,
                    "whole_blocks": mixed_blocks,
                    "cases_unsampled_miss_hit_sampled_miss_hit": cases,
                    "weighted_ns": mixed_weighted,
                    "host_tap_ns_delta": a.tap_ns.wrapping_sub(b.tap_ns),
                    "calls_ordinal_sampled_hit_prefix_suffix": calls_logged,
            });
            // What each component of the aggregate delta is, counted on its
            // own ring, for the generation the window ran in.
            let tx_component = serde_json::json!({
                "records": tx_records.len(),
                "hits": hits,
                "bytes": tx_bytes,
                "commit_seq_first": before_mixed.commit_seq,
                "commit_seq_reserved": after_mixed.commit_seq - before_mixed.commit_seq,
                "hits_before_change": changed_at_hit,
                "host_call_bytes_delta": a.call_bytes - b.call_bytes,
            });
            let control_component = serde_json::json!({
                "records": control_published,
                "kind": control_kind,
                "events_ring_seq": control_seq,
                "sub_version": active.sub_version,
                "watermark_commit_seq": watermark,
                "publish_ns": active.prefix.publish_ns,
                "bytes": control_bytes,
                "payload_hex": control_payload
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
                "host_subscriptions_delta": a.subscriptions - b.subscriptions,
            });
            let aggregate = serde_json::json!({
                "host_published_delta": a.published - b.published,
                "host_bytes_delta": a.bytes - b.bytes,
                "tx_plus_control_published": hits + control_published,
                "tx_plus_control_bytes": tx_bytes + control_bytes,
            });
            let receipt = serde_json::json!({
                "generation": after_mixed.generation,
                "sub_version": after_mixed.sub_version,
                "events_records_before_window": before_window
                    .iter()
                    .map(|(kind, seq, _)| [u64::from(*kind), *seq])
                    .collect::<Vec<_>>(),
                "tx": tx_component,
                "control": control_component,
                "aggregate": aggregate,
            });
            let result = serde_json::json!({
                "test": "a_real_all_miss_workload_crosses_the_share_and_detaches",
                "seed": format!("{BUDGET_SEED:#018x}"),
                "draw": "Publisher::tx_sample_position: SplitMix64 output `block` from the seed",
                "window_ns": BUDGET_WINDOW_NS,
                "ppm": BUDGET_PPM,
                "limit_ns": BUDGET_LIMIT_NS,
                "misses": misses,
                "reattached": reattached,
                "reattached_receipt": receipt,
            });
            eprintln!("MEV_TX_SAMPLED_BUDGET {result}");
            export("sampled_budget_detach.json", result.to_string().as_bytes());
            drop(expensive);
            drop(pair);
            feed.finish();
        },
    );
}

// ----- Seeded convergence of the per-block draw (design 26.5) -----

/// The predeclared seeds of design 26.5's controls.
const CONTROL_SEEDS: [u64; 3] = [0, 0x91E1_0DA5_C79E_7B1D, 0xD1B5_4A32_D192_ED03];
const FIXED_PHASE_TAP: u8 = mev_host::Publisher::TX_TAP_FIXED_PHASE;
/// Blocks of 64 calls per seed in the long control.
const LONG_BLOCKS: u64 = 65_536;

/// A synthetic per-call workload over call ordinals `n` (from 0, block
/// aligned): the prefix a sampled call measures, whether the call is a hit,
/// and the suffix a hit is charged (exactly, once, sampled or not).
struct Workload {
    name: &'static str,
    definition: &'static str,
    prefix_ns: fn(u64) -> u64,
    hit: fn(u64) -> bool,
    suffix_ns: fn(u64) -> u64,
}

fn never(_: u64) -> bool {
    false
}

fn nothing(_: u64) -> u64 {
    0
}

fn period64_prefix(n: u64) -> u64 {
    if n % 64 == 5 { 100_000 } else { 10 }
}

fn period128_prefix(n: u64) -> u64 {
    if n % 128 == 5 { 100_000 } else { 10 }
}

fn every_third(n: u64) -> bool {
    n.is_multiple_of(3)
}

fn mixed_prefix(n: u64) -> u64 {
    if n % 64 == 17 {
        20_000
    } else if every_third(n) {
        50
    } else {
        20
    }
}

fn mixed_suffix(n: u64) -> u64 {
    if every_third(n) {
        1_000 + 10 * (n % 7)
    } else {
        0
    }
}

fn flat_prefix(_: u64) -> u64 {
    40
}

fn every_second(n: u64) -> bool {
    n.is_multiple_of(2)
}

fn flat_suffix(n: u64) -> u64 {
    if every_second(n) { 300 } else { 0 }
}

/// The long control's explicit workloads.
const WORKLOADS: [Workload; 4] = [
    Workload {
        name: "period64-miss",
        definition: "every call a miss; prefix 100000 ns at n % 64 == 5, otherwise 10 ns",
        prefix_ns: period64_prefix,
        hit: never,
        suffix_ns: nothing,
    },
    Workload {
        name: "period128-miss",
        definition: "every call a miss; prefix 100000 ns at n % 128 == 5, otherwise 10 ns",
        prefix_ns: period128_prefix,
        hit: never,
        suffix_ns: nothing,
    },
    Workload {
        name: "period64-mixed",
        definition: "hit at n % 3 == 0 with suffix 1000 + 10 * (n % 7) ns; prefix 20000 ns at n % \
                     64 == 17, otherwise 50 ns on a hit and 20 ns on a miss",
        prefix_ns: mixed_prefix,
        hit: every_third,
        suffix_ns: mixed_suffix,
    },
    Workload {
        name: "flat-mixed",
        definition: "prefix 40 ns on every call; hit at n % 2 == 0 with suffix 300 ns",
        prefix_ns: flat_prefix,
        hit: every_second,
        suffix_ns: flat_suffix,
    },
];

/// A workload's exact totals over [`LONG_BLOCKS`] blocks, independent of
/// any seed.
struct Truth {
    prefix_ns: u64,
    suffix_ns: u64,
    hits: u64,
    /// The prefixes at each position, summed over the blocks: a permanent
    /// phase `p` estimates the prefix total as `64 * by_position[p]`.
    by_position: [u64; 64],
}

fn truth_of(workload: &Workload) -> Truth {
    let mut truth = Truth {
        prefix_ns: 0,
        suffix_ns: 0,
        hits: 0,
        by_position: [0; 64],
    };
    for n in 0..LONG_BLOCKS * 64 {
        let prefix = (workload.prefix_ns)(n);
        truth.prefix_ns += prefix;
        truth.by_position[(n % 64) as usize] += prefix;
        if (workload.hit)(n) {
            truth.hits += 1;
            truth.suffix_ns += (workload.suffix_ns)(n);
        }
    }
    truth
}

fn relative(estimate: u64, truth: u64) -> f64 {
    (estimate as f64 - truth as f64) / truth as f64
}

/// The long periodic control: [`LONG_BLOCKS`] blocks of 64 calls under each
/// of [`CONTROL_SEEDS`] (4,194,304 calls per seed), on the explicit
/// [`WORKLOADS`]. The schedule is the production draw itself
/// (`Publisher::tx_sample_position` per block, and
/// `Publisher::tx_sample_is_sampled` per ordinal, which must agree: exactly
/// one sampled call per block), evaluated off any tap: the workload's costs
/// are synthetic, so the estimate is exact arithmetic, not a measurement.
///
/// Per seed and workload: the true prefix total, the estimate (64 times the
/// sampled call's prefix, per block), its exact variance under a uniform
/// position (`Σ_b 64·Σc² − (Σc)²`), the error, z and the relative error;
/// the suffix of every hit charged exactly once, sampled or not, so the
/// total's error is the prefix's. The permanent-phase comparator's estimate
/// at every phase is reported per workload. Per seed: the 64 position bins
/// and their χ² against uniform.
///
/// Exported (`MEV_TX_CANDIDATE_EXPORT_DIR`) as `sampler_long_control.json`
/// and the ordered drawn positions, one byte per block,
/// `sampler_long_control.positions.seed<k>.bin`.
#[test]
fn the_seeded_draw_converges_on_long_periodic_workloads() {
    let truths = WORKLOADS.iter().map(truth_of).collect::<Vec<_>>();
    let mut per_seed = Vec::new();
    for (k, seed) in CONTROL_SEEDS.into_iter().enumerate() {
        let positions = (0..LONG_BLOCKS)
            .map(|block| mev_host::Publisher::tx_sample_position(seed, block))
            .collect::<Vec<u8>>();
        let mut bins = [0u64; 64];
        for (block, position) in (0..LONG_BLOCKS).zip(&positions) {
            assert!(*position < 64);
            bins[usize::from(*position)] += 1;
            let sampled = (0..64)
                .filter(|i| mev_host::Publisher::tx_sample_is_sampled(seed, block * 64 + i))
                .collect::<Vec<u64>>();
            assert_eq!(
                sampled,
                [u64::from(*position)],
                "seed {seed:#x} block {block}"
            );
        }
        let expected_bin = LONG_BLOCKS as f64 / 64.0;
        let chi_square = bins
            .iter()
            .map(|count| (*count as f64 - expected_bin).powi(2) / expected_bin)
            .sum::<f64>();
        assert_eq!(bins.iter().sum::<u64>(), LONG_BLOCKS);
        // 63 degrees of freedom: mean 63, sd 11.2.
        assert!(chi_square < 140.0, "seed {seed:#x}: χ² {chi_square}");

        let mut rows = Vec::new();
        for (workload, truth) in WORKLOADS.iter().zip(&truths) {
            let mut estimate_prefix = 0u64;
            let mut variance = 0u128;
            let mut sampled_calls = 0u64;
            let mut sampled_hits = 0u64;
            let mut suffix_charged = 0u64;
            let mut suffix_charges = 0u64;
            for (block, position) in (0..LONG_BLOCKS).zip(&positions) {
                let (mut sum, mut squares) = (0u128, 0u128);
                for i in 0..64u64 {
                    let n = block * 64 + i;
                    let prefix = (workload.prefix_ns)(n);
                    sum += u128::from(prefix);
                    squares += u128::from(prefix) * u128::from(prefix);
                    let sampled = i == u64::from(*position);
                    if sampled {
                        sampled_calls += 1;
                        estimate_prefix += 64 * prefix;
                    }
                    // The suffix of a hit: charged once, whether or not
                    // the call is sampled.
                    if (workload.hit)(n) {
                        suffix_charges += 1;
                        suffix_charged += (workload.suffix_ns)(n);
                        sampled_hits += u64::from(sampled);
                    }
                }
                variance += 64 * squares - sum * sum;
            }
            assert_eq!(sampled_calls, LONG_BLOCKS, "{}", workload.name);
            assert_eq!(suffix_charges, truth.hits, "{}", workload.name);
            assert_eq!(suffix_charged, truth.suffix_ns, "{}", workload.name);
            let error = estimate_prefix as f64 - truth.prefix_ns as f64;
            let sd = (variance as f64).sqrt();
            let z = if variance == 0 {
                assert_eq!(estimate_prefix, truth.prefix_ns, "{}", workload.name);
                0.0
            } else {
                error / sd
            };
            assert!(
                z.abs() <= 5.0,
                "seed {seed:#x} {}: z {z} (estimate {estimate_prefix}, truth {})",
                workload.name,
                truth.prefix_ns
            );
            let truth_total = truth.prefix_ns + truth.suffix_ns;
            let estimate_total = estimate_prefix + suffix_charged;
            rows.push(serde_json::json!({
                "workload": workload.name,
                "true_prefix_ns": truth.prefix_ns,
                "estimated_prefix_ns": estimate_prefix,
                "prefix_error_ns": estimate_prefix as i64 - truth.prefix_ns as i64,
                "prefix_relative_error": relative(estimate_prefix, truth.prefix_ns),
                "prefix_variance_ns2": variance.to_string(),
                "prefix_sd_ns": sd,
                "prefix_z": z,
                "true_suffix_ns": truth.suffix_ns,
                "estimated_suffix_ns": suffix_charged,
                "suffix_charges": suffix_charges,
                "hits": truth.hits,
                "sampled_calls": sampled_calls,
                "sampled_hits": sampled_hits,
                "true_total_ns": truth_total,
                "estimated_total_ns": estimate_total,
                "total_relative_error": relative(estimate_total, truth_total),
                "total_z": z,
            }));
        }
        let file = format!("sampler_long_control.positions.seed{k}.bin");
        export(&file, &positions);
        per_seed.push(serde_json::json!({
            "seed": format!("{seed:#018x}"),
            "blocks": LONG_BLOCKS,
            "calls": LONG_BLOCKS * 64,
            "positions_file": file,
            "position_bins": &bins[..],
            "chi_square_uniform": chi_square,
            "workloads": rows,
        }));
    }

    let workloads = WORKLOADS
        .iter()
        .zip(&truths)
        .map(|(workload, truth)| {
            let fixed = truth
                .by_position
                .iter()
                .map(|sum| 64 * sum)
                .collect::<Vec<u64>>();
            serde_json::json!({
                "name": workload.name,
                "definition": workload.definition,
                "calls": LONG_BLOCKS * 64,
                "true_prefix_ns": truth.prefix_ns,
                "true_suffix_ns": truth.suffix_ns,
                "hits": truth.hits,
                "permanent_phase_estimated_prefix_ns_by_phase": fixed,
                "permanent_phase_relative_error_by_phase": fixed
                    .iter()
                    .map(|estimate| relative(*estimate, truth.prefix_ns))
                    .collect::<Vec<_>>(),
            })
        })
        .collect::<Vec<_>>();
    // The permanent phase aliases with the period-64 workload; the fresh
    // draw does not (above).
    let period64 = &truths[0];
    assert!(64 * period64.by_position[5] > 50 * period64.prefix_ns);
    assert!(64 * period64.by_position[6] * 100 < period64.prefix_ns);

    let result = serde_json::json!({
        "test": "the_seeded_draw_converges_on_long_periodic_workloads",
        "draw": "Publisher::tx_sample_position(seed, block) per block; \
                 Publisher::tx_sample_is_sampled(seed, ordinal) per call, checked equal",
        "estimator": "prefix: 64 x the sampled call's prefix per block; suffix: every hit's, once",
        "variance": "sum over blocks of 64 * sum(c^2) - (sum c)^2 (uniform position)",
        "seeds": CONTROL_SEEDS.map(|seed| format!("{seed:#018x}")),
        "workloads": workloads,
        "per_seed": per_seed,
    });
    eprintln!("MEV_TX_SAMPLER_LONG_CONTROL {result}");
    export("sampler_long_control.json", result.to_string().as_bytes());
}

/// The prefix of call `call` of the periodic trace: 10 000 ns at
/// `call % 64 == 5`, otherwise 10 ns (all misses).
fn trace_step(call: u64) -> u64 {
    if call % 64 == 5 { 10_000 } else { 10 }
}

/// The periodic trace through the real route (empty calls under a
/// subscription: attached misses) on the counting clock: the permanent
/// phase of mode 4 (the original comparator) at each of the 64 phases over
/// 2 blocks (128 cases: phase × block), and the fresh draw of mode 2 under
/// each of [`CONTROL_SEEDS`] over 128 blocks (128 cases per seed: block).
/// Every call is sampled exactly when its mode says, charged its step at
/// weight 64 then; the permanent phase charges the whole period at phase 5
/// and almost nothing elsewhere. Exported as `sampler_aliases_128.json`.
#[test]
fn the_periodic_trace_aliases_on_a_permanent_phase_not_on_the_fresh_draw() {
    isolated(
        "tx_candidates::the_periodic_trace_aliases_on_a_permanent_phase_not_on_the_fresh_draw",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[Pubkey::new_unique()], &[]);
            let (none, no_results): (&[Tx], &[TransactionProcessingResult]) = (&[], &[]);
            let mut now = 1u64 << 40;
            let _ = mev_host::Publisher::take_tx_charge();
            // `calls` empty calls on mode 4 (`fixed`) or 2: per call,
            // whether it was sampled and its prefix.
            let mut run = |fixed: bool, calls: u64| -> Vec<(bool, u64)> {
                // A fresh share window for every trace.
                now += 2_000_000_000;
                (0..calls)
                    .map(|call| {
                        let step = trace_step(call);
                        mev_host::Publisher::set_tx_counting_clock(now, step);
                        let route = if fixed {
                            tx_bench::publish_commits_sampled_as::<FIXED_PHASE_TAP, Tx>
                        } else {
                            tx_bench::publish_commits_sampled_as::<COUNTED_TAP, Tx>
                        };
                        route(
                            bank.slot(),
                            bank.bank_id(),
                            &bank.feature_set,
                            none,
                            no_results,
                            TransactionIndexes::CommittedFrom(0),
                        );
                        now += 3 * step + 1_000;
                        let (sampled, hit, prefix, suffix) =
                            mev_host::Publisher::take_tx_charge().expect("attached");
                        assert!(!hit && suffix == 0, "call {call}: a miss");
                        assert_eq!(prefix, if sampled { step } else { 0 }, "call {call}");
                        (sampled, prefix)
                    })
                    .collect()
            };
            let truth_2 = (0..128).map(trace_step).sum::<u64>();

            // The original comparator: 64 phases × 2 blocks.
            let mut original = Vec::new();
            let mut by_phase = Vec::new();
            for phase in 0..64u8 {
                mev_host::with_publisher(|publisher| {
                    publisher.set_tx_sample_phase(phase);
                    publisher.set_tx_attached_calls(0);
                })
                .unwrap();
                let trace = run(true, 128);
                let mut weighted = 0;
                for block in 0..2u64 {
                    let calls = &trace[(block * 64) as usize..(block * 64 + 64) as usize];
                    let flags = calls.iter().map(|call| call.0).collect::<Vec<_>>();
                    let want = (0..64u64)
                        .map(|i| i == u64::from(phase))
                        .collect::<Vec<_>>();
                    assert_eq!(flags, want, "phase {phase} block {block}");
                    let charged = calls.iter().map(|call| 64 * call.1).sum::<u64>();
                    assert_eq!(charged, 64 * trace_step(block * 64 + u64::from(phase)));
                    weighted += charged;
                    let true_block = (block * 64..block * 64 + 64).map(trace_step).sum::<u64>();
                    original.push(serde_json::json!({
                        "phase": phase,
                        "block": block,
                        "weighted_prefix_ns": charged,
                        "true_block_prefix_ns": true_block,
                    }));
                }
                by_phase.push(weighted);
            }
            assert_eq!(by_phase[5], 2 * 64 * 10_000);
            assert!(
                by_phase
                    .iter()
                    .enumerate()
                    .all(|(phase, weighted)| phase == 5 || *weighted == 2 * 64 * 10)
            );

            // The fresh draw: 128 blocks per seed.
            let mut fresh = Vec::new();
            for seed in CONTROL_SEEDS {
                mev_host::with_publisher(|publisher| {
                    publisher.set_tx_sample_seed(seed);
                    publisher.set_tx_attached_calls(0);
                })
                .unwrap();
                let trace = run(false, 128 * 64);
                let mut cases = Vec::new();
                let mut weighted = 0u64;
                for block in 0..128u64 {
                    let position = mev_host::Publisher::tx_sample_position(seed, block);
                    let calls = &trace[(block * 64) as usize..(block * 64 + 64) as usize];
                    let flags = calls.iter().map(|call| call.0).collect::<Vec<_>>();
                    let want = (0..64u64)
                        .map(|i| i == u64::from(position))
                        .collect::<Vec<_>>();
                    assert_eq!(flags, want, "seed {seed:#x} block {block}");
                    let charged = calls.iter().map(|call| 64 * call.1).sum::<u64>();
                    assert_eq!(charged, 64 * trace_step(block * 64 + u64::from(position)));
                    weighted += charged;
                    cases.push([block, u64::from(position), charged]);
                }
                let truth = (0..128 * 64).map(trace_step).sum::<u64>();
                let expensive = cases.iter().filter(|case| case[1] == 5).count();
                fresh.push(serde_json::json!({
                    "seed": format!("{seed:#018x}"),
                    "blocks": 128,
                    "true_prefix_ns": truth,
                    "weighted_prefix_ns": weighted,
                    "relative_error": relative(weighted, truth),
                    "blocks_drawn_at_the_expensive_position": expensive,
                    "cases_block_position_weighted_ns": cases,
                }));
            }
            feed.commits(0);
            let result = serde_json::json!({
                "test": "the_periodic_trace_aliases_on_a_permanent_phase_not_on_the_fresh_draw",
                "workload": "every call an attached miss (an empty call); prefix 10000 ns at \
                             ordinal % 64 == 5, otherwise 10 ns (counting clock step)",
                "original": {
                    "mode": "4 (permanent phase, counting clock)",
                    "blocks": 2,
                    "true_prefix_ns": truth_2,
                    "weighted_prefix_ns_by_phase": by_phase,
                    "cases": original,
                },
                "fresh": {
                    "mode": "2 (fresh per-block draw, counting clock)",
                    "per_seed": fresh,
                },
            });
            eprintln!("MEV_TX_SAMPLER_ALIASES {result}");
            export("sampler_aliases_128.json", result.to_string().as_bytes());
            feed.finish();
        },
    );
}

/// Warm-up calls on mode 1 before the logged calls, per seed of
/// [`CONTROL_SEEDS`]: the logging starts mid-block.
const LOGGED_WARM_OFFSETS: [u64; 3] = [37, 5, 61];
/// Logged calls per seed.
const LOGGED_CALLS: u64 = 64 * 2 + 50;

/// A sampler checkpoint: `(seed, explicit, attached, drawn_block,
/// position)`.
type Checkpoint = (Option<u64>, bool, u64, Option<u64>, u8);

fn checkpoint_json(checkpoint: Checkpoint) -> serde_json::Value {
    serde_json::json!({
        "seed": checkpoint.0.map(|seed| format!("{seed:#018x}")),
        "explicit": checkpoint.1,
        "attached": checkpoint.2,
        "drawn_block": checkpoint.3,
        "position": checkpoint.4,
    })
}

/// The logged tap (mode 3: mode 1's clock and decision, its charges
/// recorded) continues mode 1's schedule on the same publisher, off any
/// bracket. Per seed of [`CONTROL_SEEDS`], from a block-aligned ordinal:
/// [`LOGGED_WARM_OFFSETS`] mode 1 calls, a checkpoint (seed, ordinal, drawn
/// block and position, the draw's), [`LOGGED_CALLS`] real logged calls
/// (every third the selected transfer, published and drained; the others
/// empty), whose sampled flags are the replay of the checkpoint's seed from
/// its ordinal, a checkpoint, 64 more mode 1 calls and a last checkpoint.
/// Every block the logged calls cover wholly has exactly one sampled call;
/// a partly covered one has one exactly when its drawn position is covered.
/// Across the seeds at least 4 whole and 2 partial blocks. The host's taps
/// and tap time move by the logged calls' exactly. Exported as
/// `sampler_logged_schedule.json`.
#[test]
fn the_logged_schedule_continues_the_mode_1_checkpoints() {
    isolated(
        "tx_candidates::the_logged_schedule_continues_the_mode_1_checkpoints",
        || {
            let genesis = create_genesis_config(1_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let key = Pubkey::new_unique();
            let txs = one_transfer(&bank, &key);
            let mut feed = Feed::start(SUB_FULL_WRITE_SET, &[], &[key]);
            let batch = bank.prepare_batch_for_tests(txs);
            let results = execute(&bank, &batch);
            assert!(results[0].was_processed_with_successful_result());
            let txs = batch.sanitized_transactions();
            let (none, no_results): (&[Tx], &[TransactionProcessingResult]) = (&[], &[]);
            let checkpoint = || -> Checkpoint {
                mev_host::with_publisher(|publisher| publisher.tx_sampler_checkpoint()).unwrap()
            };
            let _ = mev_host::Publisher::take_tx_charge();
            let (mut whole_blocks, mut partial_blocks) = (0u64, 0u64);
            let mut per_seed = Vec::new();
            for (k, (seed, warm)) in CONTROL_SEEDS
                .into_iter()
                .zip(LOGGED_WARM_OFFSETS)
                .enumerate()
            {
                // The checkpoint left after `attached` calls.
                let expect = |attached: u64| -> Checkpoint {
                    let block = (attached - 1) >> 6;
                    (
                        Some(seed),
                        true,
                        attached,
                        Some(block),
                        mev_host::Publisher::tx_sample_position(seed, block),
                    )
                };
                let base = 64 * 1_000 * (k as u64 + 1);
                mev_host::with_publisher(|publisher| {
                    publisher.set_tx_sample_seed(seed);
                    publisher.set_tx_attached_calls(base);
                })
                .unwrap();
                for _ in 0..warm {
                    sampled(&bank, none, no_results);
                }
                assert_eq!(
                    mev_host::Publisher::take_tx_charge(),
                    None,
                    "mode 1 records no charge"
                );
                let warm_checkpoint = checkpoint();
                assert_eq!(warm_checkpoint, expect(base + warm), "seed {seed:#x}");
                let first = warm_checkpoint.2;

                let before = feed.host.status();
                let mut log = Vec::new();
                for call in 0..LOGGED_CALLS {
                    let hit = call % 3 == 0;
                    let (call_txs, call_results) = if hit {
                        (txs, &results[..])
                    } else {
                        (none, no_results)
                    };
                    tx_bench::publish_commits_sampled_as::<LOGGED_TAP, Tx>(
                        bank.slot(),
                        bank.bank_id(),
                        &bank.feature_set,
                        call_txs,
                        call_results,
                        TransactionIndexes::CommittedFrom(0),
                    );
                    let (drawn, charged_hit, prefix_ns, suffix_ns) =
                        mev_host::Publisher::take_tx_charge().expect("attached");
                    let ordinal = first + call;
                    assert_eq!(
                        drawn,
                        mev_host::Publisher::tx_sample_is_sampled(seed, ordinal),
                        "seed {seed:#x} ordinal {ordinal}"
                    );
                    assert_eq!(charged_hit, hit, "ordinal {ordinal}");
                    assert!(drawn || prefix_ns == 0, "ordinal {ordinal}");
                    assert_eq!(hit, suffix_ns > 0, "ordinal {ordinal}");
                    if hit {
                        feed.commits(1);
                    }
                    log.push(Logged {
                        ordinal,
                        sampled: drawn,
                        hit,
                        prefix_ns,
                        suffix_ns,
                    });
                }
                let after = feed.host.status();
                let logged_checkpoint = checkpoint();
                assert_eq!(logged_checkpoint, expect(first + LOGGED_CALLS));
                for _ in 0..64 {
                    sampled(&bank, none, no_results);
                }
                let last_checkpoint = checkpoint();
                assert_eq!(last_checkpoint, expect(first + LOGGED_CALLS + 64));

                let weighted = log.iter().fold(0u64, |sum, call| {
                    sum.wrapping_add(call.prefix_ns * 64 + call.suffix_ns)
                });
                let hits = log.iter().filter(|call| call.hit).count() as u64;
                assert_eq!(after.totals.taps - before.totals.taps, LOGGED_CALLS);
                assert_eq!(
                    after.totals.tap_ns.wrapping_sub(before.totals.tap_ns),
                    weighted
                );
                assert_eq!(after.totals.published - before.totals.published, hits);

                // The blocks the logged calls touch.
                let end = first + LOGGED_CALLS;
                let mut blocks = Vec::new();
                for block in first >> 6..=(end - 1) >> 6 {
                    let (from, to) = ((block * 64).max(first), (block * 64 + 64).min(end));
                    let position = mev_host::Publisher::tx_sample_position(seed, block);
                    let at = block * 64 + u64::from(position);
                    let covered = (from..to).contains(&at);
                    let sampled_calls = log
                        .iter()
                        .filter(|call| call.ordinal / 64 == block && call.sampled)
                        .count() as u64;
                    assert_eq!(sampled_calls, u64::from(covered), "block {block}");
                    let whole = to - from == 64;
                    if whole {
                        whole_blocks += 1;
                    } else {
                        partial_blocks += 1;
                    }
                    blocks.push(serde_json::json!({
                        "block": block,
                        "position": position,
                        "logged_ordinals": [from, to],
                        "whole": whole,
                        "position_logged": covered,
                        "sampled_logged_calls": sampled_calls,
                    }));
                }
                let flags = log
                    .iter()
                    .map(|call| if call.sampled { '1' } else { '0' })
                    .collect::<String>();
                let calls = log
                    .iter()
                    .map(|call| {
                        [
                            call.ordinal,
                            u64::from(call.sampled),
                            u64::from(call.hit),
                            call.prefix_ns,
                            call.suffix_ns,
                        ]
                    })
                    .collect::<Vec<_>>();
                let counts = serde_json::json!({
                    "logged_calls": LOGGED_CALLS,
                    "hits": hits,
                    "sampled": log.iter().filter(|call| call.sampled).count(),
                    "weighted_ns": weighted,
                    "host_taps_delta": after.totals.taps - before.totals.taps,
                    "host_tap_ns_delta": after.totals.tap_ns.wrapping_sub(before.totals.tap_ns),
                    "host_published_delta": after.totals.published - before.totals.published,
                });
                per_seed.push(serde_json::json!({
                    "seed": format!("{seed:#018x}"),
                    "base_ordinal": base,
                    "mode_1_warm_calls": warm,
                    "checkpoint_after_warm": checkpoint_json(warm_checkpoint),
                    "checkpoint_after_logged": checkpoint_json(logged_checkpoint),
                    "checkpoint_after_64_more_mode_1": checkpoint_json(last_checkpoint),
                    "counts": counts,
                    "flags": flags,
                    "blocks": blocks,
                    "calls_ordinal_sampled_hit_prefix_suffix": calls,
                }));
            }
            assert!(
                whole_blocks >= 4 && partial_blocks >= 2,
                "{whole_blocks} whole, {partial_blocks} partial"
            );
            let result = serde_json::json!({
                "test": "the_logged_schedule_continues_the_mode_1_checkpoints",
                "workload": "every third logged call the selected transfer (published), the \
                             others empty calls; mode 1 calls empty",
                "whole_blocks": whole_blocks,
                "partial_blocks": partial_blocks,
                "per_seed": per_seed,
            });
            eprintln!("MEV_TX_SAMPLER_LOGGED {result}");
            export(
                "sampler_logged_schedule.json",
                result.to_string().as_bytes(),
            );
            drop(batch);
            feed.finish();
        },
    );
}
