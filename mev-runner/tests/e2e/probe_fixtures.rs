//! Fixtures with the raw C-ABI probe module (`tests/probe-module`): it
//! decodes every payload with the WP1 codec and logs every callback in
//! delivery order (`probe: rec`), can hold one callback until a file
//! appears (or forever) and calls the host table itself around
//! `mev_destroy`. Every order and count asserted here is fixed by what the
//! fixture published before releasing the runner, not by timing; every
//! look at the log of a live runner waits for the expected lines first
//! (stderr is collected by another thread, so a moved tail is no fence).

use {
    super::{
        Rec, assert_no_decode_error, assert_no_goodbye, assert_raw_host_calls, field, frame_bytes,
        has_line, line_index, recs, terminate_cleanly, wait_drained, wait_recs, wait_recs_where,
    },
    crate::{
        harness::{
            EXIT_DETACHED, K, Listener, POOL_A, POOL_B, RView, Runner, RunnerArgs, TempDir,
            Validator, attach, layout_config,
        },
        records,
    },
    mev_api::{
        control::{Detach, DetachReason},
        layout::{LayoutConfig, RING_INJECT_RESULTS, RING_STANDALONE_STORES, RING_STATUS},
        ring::HEADER_BYTES,
        wire::{
            KIND_ACCOUNT_WRITE, KIND_BANK_STATUS, KIND_BANKS_REPLY, KIND_INJECT_RESULT, KIND_LOSS,
            KIND_QUERY_REPLY, KIND_TX_COMMIT, LOST_UNKNOWN,
        },
    },
    std::{
        path::{Path, PathBuf},
        thread,
        time::{Duration, Instant},
    },
};

/// The runner's per-ring, per-sweep quotas (`feed::QUOTA_RECORDS`,
/// `feed::QUOTA_BYTES`).
const QUOTA_RECORDS: usize = 256;
const QUOTA_BYTES: u64 = 262_144;
/// `LossCauseCode` values.
const CAUSE_GAP: u64 = 1;
const CAUSE_OVERRUN: u64 = 4;
/// The supervisor's shutdown grace (`supervisor::SHUTDOWN_GRACE_NS`).
const GRACE: Duration = Duration::from_secs(2);

fn hold_sets(kind: u16, release: Option<&Path>) -> Vec<String> {
    let mut sets = vec!["log_records=1".to_string(), format!("hold_kind={kind}")];
    if let Some(release) = release {
        sets.push(format!("hold_file={}", release.display()));
    }
    sets
}

fn release_file(dir: &TempDir) -> PathBuf {
    dir.path().join("release")
}

fn release(path: &Path) {
    std::fs::write(path, b"").unwrap();
}

fn on_ring(recs: &[Rec], ring: u32) -> Vec<Rec> {
    recs.iter()
        .copied()
        .filter(|rec| rec.ring == u64::from(ring))
        .collect()
}

fn is_loss(rec: &Rec) -> bool {
    rec.kind == u64::from(KIND_LOSS)
}

/// The ring ids of the logged callbacks, as runs: `[(ring, count), ...]`.
fn runs(recs: &[Rec]) -> Vec<(u64, usize)> {
    let mut runs: Vec<(u64, usize)> = Vec::new();
    for rec in recs {
        match runs.last_mut() {
            Some((ring, count)) if *ring == rec.ring => *count += 1,
            _ => runs.push((rec.ring, 1)),
        }
    }
    runs
}

/// Waits for the held callback. The runner logs every earlier callback
/// before this line on the same thread, so the log up to here is complete.
fn wait_for_hold(runner: &mut Runner, kind: u16, ring: u32) -> Vec<Rec> {
    let needle = format!("probe: hold begin kind={kind} ring={ring} ");
    runner.wait_for_line("the held callback", |line| line.contains(&needle));
    // Nothing is logged while the callback is held.
    assert_no_decode_error(runner);
    recs(runner)
}

/// A callback that never returns: the feed thread is stuck, so the
/// heartbeat in R stops. The validator's watchdog detaches; the runner's
/// control thread ends the process with 2 once the grace has passed,
/// without `mev_destroy` (the callback is still running) and without the
/// orderly exit (no statistics line, no `atexit` handlers).
#[test]
fn a_hung_callback_stops_the_heartbeat_and_a_watchdog_detach_ends_it_after_the_grace() {
    let dir = TempDir::new("hang");
    let listener = Listener::bind(&dir);
    let mut validator = Validator::new();
    let mut session = validator.session(1);
    let args = RunnerArgs::probe("park:100", &hold_sets(KIND_BANK_STATUS, None));
    let (mut runner, peer) = attach(&listener, &validator, &session, &args, false);
    validator.activate(&session);
    validator.put(
        &mut session,
        RING_STATUS,
        KIND_BANK_STATUS,
        &records::bank_status(),
    );
    validator.wake(&session);
    wait_for_hold(&mut runner, KIND_BANK_STATUS, RING_STATUS);

    let before = session.heartbeat();
    thread::sleep(Duration::from_millis(500));
    assert_eq!(
        session.heartbeat(),
        before,
        "heartbeat moved during a hung callback"
    );
    assert!(runner.try_exit().is_none());

    let start = Instant::now();
    peer.send(
        &frame_bytes(|out| {
            Detach::new(DetachReason::WatchdogTimeout)
                .encode_frame(out)
                .unwrap()
        }),
        &[],
    );
    validator.mark_detached();
    assert_eq!(runner.wait_exit(), EXIT_DETACHED);
    let elapsed = start.elapsed();
    assert!(
        elapsed >= GRACE - Duration::from_millis(100) && elapsed < GRACE * 5,
        "exit after {elapsed:?}"
    );
    // A hard exit prints nothing: the control thread never writes to
    // stderr, and its diagnostic is reported only on an orderly exit.
    for absent in [
        "detached by the validator",
        "probe: hold end",
        "probe: calls in-destroy",
        "probe: calls after-destroy",
        "mev-runner stats:",
        "mev-runner: exiting with",
    ] {
        assert!(!has_line(&runner, absent), "unexpected {absent:?}");
    }
    assert_eq!(session.heartbeat(), before);
}

/// The validator replaces the session while a callback runs, and the new
/// epoch of the same ring overwrites the physical bytes of the record in
/// the callback before the callback returns. The callback's payload (the
/// runner's private copy) keeps the checksum it had at entry and still
/// decodes; nothing after it is delivered to the old module (neither what
/// the old session published during the hold nor the new epoch); the
/// runner exits 2 without a Goodbye and destroys the module in order, its
/// raw host calls closed inside and after `mev_destroy`.
#[test]
fn a_replacement_during_a_callback_ends_the_session_right_after_it() {
    let dir = TempDir::new("span");
    let listener = Listener::bind(&dir);
    let release_path = release_file(&dir);
    let mut validator = Validator::new();
    let mut session = validator.session(1);
    let args = RunnerArgs::probe(
        "park:100",
        &hold_sets(KIND_BANK_STATUS, Some(&release_path)),
    );
    let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, false);
    validator.activate(&session);
    validator.put(
        &mut session,
        RING_STATUS,
        KIND_BANK_STATUS,
        &records::bank_status(),
    );
    validator.wake(&session);
    assert_eq!(
        wait_for_hold(&mut runner, KIND_BANK_STATUS, RING_STATUS).len(),
        1
    );

    // Published by the old session while the callback runs.
    validator.put(
        &mut session,
        RING_STATUS,
        KIND_BANK_STATUS,
        &records::bank_status(),
    );
    validator.put(&mut session, POOL_A, KIND_TX_COMMIT, &records::tx_commit(7));
    // The replacement takes over; its epoch of ring 0 wraps the ring, so
    // the held record's bytes in V are overwritten. Nobody consumes the new
    // epoch: the test advances its tail in the new R (test-only fault
    // facility) to let the producer go round.
    let mut replacement = validator.session(2);
    validator.activate(&replacement);
    let new_view = RView::new(&validator, &replacement);
    let capacity = layout_config().feed_ring_bytes;
    let start_head = validator.producer_head(RING_STATUS);
    let mut overwritten = 0u64;
    while validator.producer_head(RING_STATUS) < start_head + capacity + 4096 {
        new_view.forge_tail(RING_STATUS, validator.producer_head(RING_STATUS));
        validator.put(
            &mut replacement,
            RING_STATUS,
            KIND_BANK_STATUS,
            &records::bank_status(),
        );
        overwritten += 1;
    }
    assert!(overwritten > 100);
    assert_eq!(validator.producer_dropped(RING_STATUS), 0);
    release(&release_path);

    assert_eq!(runner.wait_exit(), EXIT_DETACHED);
    assert_no_goodbye(&peer.read_to_eof());
    let end = runner
        .lines()
        .into_iter()
        .find(|line| line.contains("probe: hold end "))
        .expect("the held callback returned");
    assert!(
        end.contains(&format!("kind={KIND_BANK_STATUS} ring=0 ")) && end.ends_with(" stable=1"),
        "{end}"
    );
    let seen = recs(&runner);
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(
        (seen[0].kind, seen[0].ring),
        (u64::from(KIND_BANK_STATUS), 0)
    );
    assert_no_decode_error(&runner);
    assert!(
        line_index(&runner, "probe: hold end")
            < line_index(&runner, "the session is no longer current")
    );
    let stats = runner.line_starting("mev-runner stats:");
    for wanted in [
        "accepted=1 ",
        "completed_records=1 ",
        "undelivered=0 ",
        "kinds=[3:1]",
    ] {
        assert!(stats.contains(wanted), "missing {wanted:?} in {stats}");
    }
    assert!(
        runner
            .lines()
            .iter()
            .any(|line| line == "mev-runner: exiting with 2")
    );
    assert_raw_host_calls(&runner);
    // The old session's pool ring was never consumed.
    assert_eq!(session.tail(POOL_A), 0);
}

/// A real overrun: while the runner is held in a callback on ring 0, the
/// consumer tail of an unread pool ring is forged forward in R (test-only
/// fault facility), so the producer laps the consumer without refusing
/// anything. The runner reports one `LOSS` with cause overrun and an
/// unknown count, delivers none of the overwritten records, and then
/// continues with the next record without a further loss.
#[test]
fn a_lapped_consumer_reports_its_overrun_as_two_losses_of_unknown_size() {
    let dir = TempDir::new("overrun");
    let listener = Listener::bind(&dir);
    let release_path = release_file(&dir);
    let mut validator = Validator::new();
    let mut session = validator.session(1);
    let args = RunnerArgs::probe(
        "park:100",
        &hold_sets(KIND_BANK_STATUS, Some(&release_path)),
    );
    let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, false);
    let view = RView::new(&validator, &session);
    validator.activate(&session);
    validator.put(
        &mut session,
        RING_STATUS,
        KIND_BANK_STATUS,
        &records::bank_status(),
    );
    validator.wake(&session);
    wait_for_hold(&mut runner, KIND_BANK_STATUS, RING_STATUS);

    for commit_seq in 10..18 {
        validator.put(
            &mut session,
            POOL_A,
            KIND_TX_COMMIT,
            &records::tx_commit(commit_seq),
        );
    }
    view.forge_tail(POOL_A, validator.producer_head(POOL_A));
    let mut commit_seq = 100;
    loop {
        let payload = records::tx_commit(commit_seq);
        let len = payload.len() as u32 + HEADER_BYTES as u32;
        if !validator.has_room(&session, POOL_A, len) {
            break;
        }
        validator.put(&mut session, POOL_A, KIND_TX_COMMIT, &payload);
        commit_seq += 1;
    }
    let capacity = layout_config().feed_ring_bytes;
    assert!(
        validator.producer_head(POOL_A) > capacity,
        "the producer did not lap"
    );
    assert_eq!(validator.producer_dropped(POOL_A), 0);

    release(&release_path);
    wait_recs_where(&mut runner, "both LOSS of the overrun", |recs| {
        on_ring(recs, POOL_A).len() >= 2
    });
    validator.put(
        &mut session,
        POOL_A,
        KIND_TX_COMMIT,
        &records::tx_commit(1000),
    );
    validator.wake(&session);
    wait_recs_where(&mut runner, "the commit after the overrun", |recs| {
        on_ring(recs, POOL_A).len() >= 3
    });
    terminate_cleanly(&mut runner, &mut peer, 1);

    let pool = on_ring(&recs(&runner), POOL_A);
    assert_eq!(pool.len(), 3, "{pool:?}");
    for loss in &pool[..2] {
        assert!(is_loss(loss));
        assert_eq!(
            (loss.cause, loss.lost),
            (Some(CAUSE_OVERRUN), Some(LOST_UNKNOWN))
        );
    }
    assert_eq!(pool[2].kind, u64::from(KIND_TX_COMMIT));
    assert_no_decode_error(&runner);
    let stats = runner.line_starting("mev-runner stats:");
    for wanted in [
        "accepted=2 ".to_string(),
        "loss_unknown=2 ".to_string(),
        "dropped=0 ".to_string(),
        "losses=[gap:0 no_ring:0 contention:0 overrun:2 other:0]".to_string(),
        format!("ring_losses=[{POOL_A}:events=2,lost=0,unknown=2]"),
    ] {
        assert!(stats.contains(&wanted), "missing {wanted:?} in {stats}");
    }
}

/// Two full pool rings of commits with refused publishes (rings of 256
/// KiB, so each holds more than one record quota). Ring A gets a successor
/// while the runner is held after the first sweep: its gap is reported
/// right before that successor. Ring B has no successor: its gap is
/// reported as a trailing loss once the ring is drained, before any
/// successor exists; a later record does not report it again.
#[test]
fn a_gap_before_its_successor_and_a_trailing_gap_are_each_reported_once() {
    let dir = TempDir::new("gaps");
    let listener = Listener::bind(&dir);
    let release_path = release_file(&dir);
    let mut validator = Validator::with_config(&LayoutConfig {
        feed_ring_bytes: 1 << 18,
        ..layout_config()
    });
    let mut session = validator.session(1);
    let args = RunnerArgs::probe(
        "park:100",
        &hold_sets(KIND_BANKS_REPLY, Some(&release_path)),
    );
    let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, false);

    let commit = |base: u64| move |i: u64| records::tx_commit(base + i);
    let a_fill = validator.fill_and_drop(&mut session, POOL_A, KIND_TX_COMMIT, commit(10_000), 2);
    let b_fill = validator.fill_and_drop(&mut session, POOL_B, KIND_TX_COMMIT, commit(20_000), 3);
    assert!(a_fill as usize > QUOTA_RECORDS && b_fill as usize > QUOTA_RECORDS);
    validator.put(&mut session, K, KIND_BANKS_REPLY, &records::banks_reply(1));
    validator.activate(&session);
    validator.wake(&session);

    // One sweep so far: a record quota of each pool ring, then K.
    let first_sweep = wait_for_hold(&mut runner, KIND_BANKS_REPLY, K);
    assert_eq!(on_ring(&first_sweep, POOL_A).len(), QUOTA_RECORDS);
    assert_eq!(on_ring(&first_sweep, POOL_B).len(), QUOTA_RECORDS);
    validator.put(
        &mut session,
        POOL_A,
        KIND_TX_COMMIT,
        &records::tx_commit(30_000),
    );
    release(&release_path);

    // Ring B: the trailing loss arrives with no successor published.
    let trailing_at = b_fill as usize;
    let b = on_ring(
        &wait_recs_where(&mut runner, "ring B's trailing loss", |recs| {
            on_ring(recs, POOL_B).len() > trailing_at
        }),
        POOL_B,
    );
    let trailing = b[trailing_at];
    assert_eq!(
        (trailing.kind, trailing.cause, trailing.lost),
        (u64::from(KIND_LOSS), Some(CAUSE_GAP), Some(3))
    );
    validator.put(
        &mut session,
        POOL_B,
        KIND_TX_COMMIT,
        &records::tx_commit(40_000),
    );
    validator.wake(&session);
    wait_recs_where(&mut runner, "both successors", |recs| {
        on_ring(recs, POOL_A).len() == a_fill as usize + 2
            && on_ring(recs, POOL_B).len() == b_fill as usize + 2
    });
    wait_drained(&mut runner, &validator, &session);
    terminate_cleanly(&mut runner, &mut peer, 1);

    let all = recs(&runner);
    for (ring, fill, drops) in [(POOL_A, a_fill, 2u64), (POOL_B, b_fill, 3u64)] {
        let ring_recs = on_ring(&all, ring);
        let fill = fill as usize;
        assert_eq!(ring_recs.len(), fill + 2, "ring {ring}");
        assert!(
            ring_recs[..fill].iter().all(|rec| !is_loss(rec)),
            "ring {ring}"
        );
        let loss = ring_recs[fill];
        assert_eq!(
            (loss.kind, loss.cause, loss.lost),
            (u64::from(KIND_LOSS), Some(CAUSE_GAP), Some(drops))
        );
        let successor = ring_recs[fill + 1];
        assert_eq!(successor.kind, u64::from(KIND_TX_COMMIT));
        // The successor's ring `seq` skips exactly the refused publishes.
        assert_eq!(
            successor.seq,
            ring_recs[fill - 1].seq + drops + 1,
            "ring {ring}"
        );
    }
    assert_no_decode_error(&runner);
    let stats = runner.line_starting("mev-runner stats:");
    for wanted in [
        "losses=[gap:2 no_ring:0 contention:0 overrun:0 other:0]".to_string(),
        format!(
            "ring_losses=[{POOL_A}:events=1,lost=2,unknown=0 {POOL_B}:events=1,lost=3,unknown=0]"
        ),
        "dropped=5 ".to_string(),
        "loss_unknown=0 ".to_string(),
    ] {
        assert!(stats.contains(&wanted), "missing {wanted:?} in {stats}");
    }
}

/// Records of a ring per sweep under the byte quota: the ring is served
/// while the bytes taken (record headers included) are below the quota.
fn per_sweep(record_bytes: u64) -> usize {
    QUOTA_BYTES.div_ceil(record_bytes) as usize
}

/// Sweep order and quotas, from a backlog published before activation:
/// rings 0 and 1 first, then 2 and 3, then the pool rings below the high
/// watermark, then the query-response ring K whatever the watermark; at
/// most 256 records or 256 KiB per ring and sweep.
#[test]
fn sweeps_serve_rings_in_priority_order_within_record_and_byte_quotas() {
    let dir = TempDir::new("quota");
    let listener = Listener::bind(&dir);
    let args = RunnerArgs::probe("park:100", &["log_records=1".to_string()]);

    // Record quota, with the watermark at 0: no pool ring is served, K is.
    let mut validator = Validator::new();
    validator.set_watermark(0);
    let mut session = validator.session(1);
    let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, false);
    for commit_seq in 1..=300 {
        let store = records::account_write(commit_seq);
        validator.put(
            &mut session,
            RING_STANDALONE_STORES,
            KIND_ACCOUNT_WRITE,
            &store,
        );
    }
    for _ in 0..300 {
        validator.put(
            &mut session,
            RING_STATUS,
            KIND_BANK_STATUS,
            &records::bank_status(),
        );
    }
    for request_id in 0..3 {
        let result = records::inject_result(request_id, 1);
        validator.put(
            &mut session,
            RING_INJECT_RESULTS,
            KIND_INJECT_RESULT,
            &result,
        );
    }
    for commit_seq in 1_000..1_005 {
        validator.put(
            &mut session,
            POOL_A,
            KIND_TX_COMMIT,
            &records::tx_commit(commit_seq),
        );
    }
    for query_id in 1..=2 {
        validator.put(
            &mut session,
            K,
            KIND_QUERY_REPLY,
            &records::query_reply(query_id),
        );
    }
    validator.activate(&session);
    validator.wake(&session);
    let k = u64::from(K);
    let served = wait_recs(&mut runner, 605);
    assert_eq!(
        runs(&served),
        vec![(0, 256), (1, 3), (2, 256), (k, 2), (0, 44), (2, 44)]
    );
    thread::sleep(Duration::from_millis(200));
    assert_eq!(
        session.tail(POOL_A),
        0,
        "a pool ring above the watermark was read"
    );
    assert_eq!(recs(&runner).len(), 605);
    validator.set_watermark(K);
    validator.wake(&session);
    let all = wait_recs(&mut runner, 610);
    assert_eq!(runs(&all).last(), Some(&(u64::from(POOL_A), 5)));
    terminate_cleanly(&mut runner, &mut peer, 1);
    assert_eq!(recs(&runner).len(), 610);
    assert_no_decode_error(&runner);

    // Byte quota on 1 MiB rings: large typed stores on ring 2 and large
    // commits on a pool ring, plus one short status on ring 0.
    let mut validator = Validator::with_config(&LayoutConfig {
        feed_ring_bytes: 1 << 20,
        ..layout_config()
    });
    let mut session = validator.session(2);
    let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, false);
    let store_bytes = records::account_write_sized(0, 3800).len() as u64 + HEADER_BYTES;
    let commit_bytes = records::tx_commit_sized(0, 3500).len() as u64 + HEADER_BYTES;
    assert!(store_bytes <= 4096 && commit_bytes <= 4096);
    let (stores, commits) = (per_sweep(store_bytes), per_sweep(commit_bytes));
    assert!(stores < 100 && commits < 100 && stores < QUOTA_RECORDS);
    for commit_seq in 1..=100 {
        let store = records::account_write_sized(commit_seq, 3800);
        validator.put(
            &mut session,
            RING_STANDALONE_STORES,
            KIND_ACCOUNT_WRITE,
            &store,
        );
        let commit = records::tx_commit_sized(1_000 + commit_seq, 3500);
        validator.put(&mut session, POOL_A, KIND_TX_COMMIT, &commit);
    }
    validator.put(
        &mut session,
        RING_STATUS,
        KIND_BANK_STATUS,
        &records::bank_status(),
    );
    validator.activate(&session);
    validator.wake(&session);
    let all = wait_recs(&mut runner, 201);
    let pool = u64::from(POOL_A);
    assert_eq!(
        runs(&all),
        vec![
            (0, 1),
            (2, stores),
            (pool, commits),
            (2, 100 - stores),
            (pool, 100 - commits)
        ]
    );
    terminate_cleanly(&mut runner, &mut peer, 2);
    assert_no_decode_error(&runner);
    let stats = runner.line_starting("mev-runner stats:");
    assert_eq!(field(&stats, "accepted="), 201, "{stats}");
}
