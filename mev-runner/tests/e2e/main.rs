//! End-to-end fixtures: the real `mev-runner` binary with a real module
//! `.so` (the placeholder, or the raw C-ABI probe of `mev-probe-module`,
//! see [`probe_fixtures`]), attached to a fake validator in the test process
//! over a path-based Unix stream socket, V and R in `SCM_RIGHTS`, records
//! through the WP1 ring producers. See [`harness`].
//!
//! Each fixture asserts what crossed the process boundary: the frames the
//! runner sent, the words it wrote in R (poisoned before every Welcome), its
//! mappings, its exit code, its final statistics line and the module's own
//! output (counters, per-callback log, host-call statuses) on the runner's
//! stderr.
#![cfg(target_os = "linux")]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    // Shared by fixtures that use different parts of the harness.
    dead_code
)]

mod c_example;
#[cfg(target_env = "gnu")]
mod cache;
mod confinement;
mod harness;
mod held_call;
#[cfg(target_env = "gnu")]
mod inject;
mod limits;
mod probe_fixtures;
#[cfg(target_env = "gnu")]
mod queries;
mod records;
#[cfg(target_env = "gnu")]
mod subscribe;
mod trust;

use {
    harness::{
        EXIT_CLEAN, EXIT_DETACHED, EXIT_MODULE, EXIT_PROTOCOL, K, Listener, POOL_A, POOL_B, Peer,
        Runner, RunnerArgs, Session, TempDir, Validator, attach, connect, hex, placeholder_so,
        probe_so, wait_until,
    },
    mev_api::{
        control::{
            Detach, DetachReason, Frame, Goodbye, OPTIONAL_KIND_BIT, PROTOCOL_VERSION, Reject,
            RejectCode,
        },
        layout::{RING_EVENTS, RING_INJECT_RESULTS, RING_STANDALONE_STORES, RING_STATUS},
        park::WakeAction,
        shm::Readiness,
        wire::{
            KIND_ACCOUNT_WRITE, KIND_BANK_EVENT, KIND_BANK_STATUS, KIND_BANKS_REPLY,
            KIND_CAUGHT_UP, KIND_DESHRED_TX, KIND_INJECT_RESULT, KIND_LOSS, KIND_QUERY_REPLY,
            KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT, SUB_FULL_WRITE_SET,
        },
    },
    mev_placeholder_module::stats::KIND_NAMES,
    records::{ACCOUNT, OWNER},
    std::{
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        thread,
        time::{Duration, Instant},
    },
};

/// Refused publishes on [`POOL_B`] once it is full: the gap.
const GAP_DROPS: u64 = 3;
/// Aggregate drops added while the session is live.
const NO_RING_DROPS: u64 = 3;
const CONTENTION_DROPS: u64 = 2;

fn placeholder_sets() -> Vec<String> {
    vec![
        format!("owners={}", hex(&OWNER)),
        format!("accounts={}", hex(&ACCOUNT)),
        "full_write_set=1".to_string(),
        "stats_secs=1".to_string(),
    ]
}

/// The runner's `kinds=[...]` field for these per-kind callback counts.
fn kinds_field(kinds: &[u64; 11]) -> String {
    let entries: Vec<String> = kinds
        .iter()
        .enumerate()
        .filter(|(_, count)| **count != 0)
        .map(|(kind, count)| {
            if kind == 0 {
                format!("other:{count}")
            } else {
                format!("{kind}:{count}")
            }
        })
        .collect();
    format!("kinds=[{}]", entries.join(" "))
}

/// The decimal after `key` (`"parks="`, `"sent:"`) in a log line.
fn field(line: &str, key: &str) -> u64 {
    let start = line
        .find(key)
        .unwrap_or_else(|| panic!("no {key} in {line}"))
        + key.len();
    let digits: String = line[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits
        .parse()
        .unwrap_or_else(|_| panic!("{key} is not followed by a number in {line}"))
}

/// The runner left without a Goodbye: whatever it sent was a Subscribe.
fn assert_no_goodbye(frames: &[Vec<u8>]) {
    for frame in frames {
        assert!(
            matches!(Frame::parse(frame), Ok(Frame::Subscribe(_))),
            "unexpected frame {frame:?}"
        );
    }
}

/// The heartbeat word in R moves at least twice in 400 ms (period 100 ms).
fn assert_heartbeat_advances(session: &Session, what: &str) {
    let before = session.heartbeat();
    thread::sleep(Duration::from_millis(400));
    let after = session.heartbeat();
    assert!(
        after >= before + 2,
        "heartbeat {before} -> {after} while {what}"
    );
}

fn wait_drained(runner: &mut Runner, validator: &Validator, session: &Session) {
    wait_until(Some(runner), "the runner to drain every ring", || {
        // A wake is harmless when the runner is not parked.
        validator.wake(session);
        validator.drained(session)
    });
}

/// SIGTERM: every frame up to EOF is a Subscribe of this generation but
/// the last, a Goodbye of this generation; exit 0. Returns the Subscribes.
fn terminate_cleanly(runner: &mut Runner, peer: &mut Peer, generation: u64) -> usize {
    runner.signal(libc::SIGTERM);
    let frames = peer.read_to_eof();
    let (last, subscribes) = frames.split_last().expect("a Goodbye before EOF");
    let Ok(Frame::Goodbye(goodbye)) = Frame::parse(last) else {
        panic!("last frame is not a Goodbye: {last:?}");
    };
    assert_eq!(goodbye.generation, generation);
    for frame in subscribes {
        let Ok(Frame::Subscribe(subscribe)) = Frame::parse(frame) else {
            panic!("unexpected frame before Goodbye: {frame:?}");
        };
        assert_eq!(subscribe.generation, generation);
    }
    assert_eq!(runner.wait_exit(), EXIT_CLEAN);
    subscribes.len()
}

/// The first Subscribe: decoded here, as the validator would.
fn read_subscription(peer: &mut Peer, generation: u64) -> u64 {
    let frame = peer.read_frame();
    let Ok(Frame::Subscribe(subscribe)) = Frame::parse(&frame) else {
        panic!("expected a Subscribe, got {frame:?}");
    };
    assert_eq!(subscribe.generation, generation);
    let header = subscribe.body.header;
    assert_eq!(header.flags & SUB_FULL_WRITE_SET, SUB_FULL_WRITE_SET);
    assert_eq!(header.max_account_bytes, u32::MAX);
    let owners: Vec<_> = subscribe.body.owner_programs.iter().copied().collect();
    let accounts: Vec<_> = subscribe.body.accounts.iter().copied().collect();
    assert_eq!(owners, vec![OWNER]);
    assert_eq!(accounts, vec![ACCOUNT]);
    assert_ne!(header.sub_version, 0);
    header.sub_version
}

/// `commit_seq` of the commits filling [`POOL_B`], and of its successor:
/// far above the load phase's, so every record keeps its own.
const FILL_COMMIT_SEQ: u64 = 1_000_000;
const SUCCESSOR_COMMIT_SEQ: u64 = 2_000_000;

/// One of every producer kind on its ring, plus [`POOL_B`] filled with
/// commits and [`GAP_DROPS`] refused publishes, and both aggregate counters
/// raised.
fn publish_one_of_each(validator: &mut Validator, session: &mut Session) {
    validator.fill_and_drop(
        session,
        POOL_B,
        KIND_TX_COMMIT,
        |i| records::tx_commit(FILL_COMMIT_SEQ + i),
        GAP_DROPS,
    );
    assert_eq!(validator.producer_dropped(POOL_B), GAP_DROPS);
    validator.add_dropped_no_ring(NO_RING_DROPS);
    validator.add_dropped_contention(CONTENTION_DROPS);
    let generation = session.generation;
    validator.put(
        session,
        RING_STATUS,
        KIND_BANK_STATUS,
        &records::bank_status(),
    );
    validator.put(
        session,
        RING_INJECT_RESULTS,
        KIND_INJECT_RESULT,
        &records::inject_result(77, generation),
    );
    validator.put(
        session,
        RING_STANDALONE_STORES,
        KIND_ACCOUNT_WRITE,
        &records::account_write(1),
    );
    validator.put(
        session,
        RING_EVENTS,
        KIND_BANK_EVENT,
        &records::bank_created(),
    );
    validator.put(session, POOL_A, KIND_TX_COMMIT, &records::tx_commit(2));
    validator.put(session, POOL_A, KIND_DESHRED_TX, &records::deshred_tx(3));
    validator.put(session, K, KIND_QUERY_REPLY, &records::query_reply(900));
    validator.put(session, K, KIND_BANKS_REPLY, &records::banks_reply(901));
}

/// The positive path in one idle mode: attach with a fragmented Welcome,
/// heartbeat before activation, nothing consumed before it, the
/// subscription decoded, all ten kinds delivered (LOSS synthesised for the
/// gap and both aggregate counters, each once), spin or park wake, heartbeat
/// idle and under load, no inject traffic and only valid queries, SIGTERM
/// with Goodbye.
fn positive_feed(idle: &str) {
    let park = idle.starts_with("park");
    let dir = TempDir::new("feed");
    let listener = Listener::bind(&dir);
    let mut validator = Validator::new();
    let mut session = validator.session(1);
    let args = RunnerArgs::placeholder(idle, &placeholder_sets());
    let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, true);

    // R as the runner initialised it before `runner_ready`.
    assert_eq!(session.feed_parked(), 0);
    for ring_id in 0..=K {
        assert_eq!(session.tail(ring_id), 0);
    }
    runner.wait_for_line("startup GetBanks", |line| {
        line.contains("attached generation 1, K=6; startup GetBanks -> 0")
    });
    runner.wait_for_line("module describe", |line| {
        line.contains("placeholder: generation=1 owners=1 ") && line.contains(" accounts=1 ")
    });
    assert_heartbeat_advances(&session, "waiting for activation");

    // Published before activation: nothing may be consumed yet.
    publish_one_of_each(&mut validator, &mut session);
    thread::sleep(Duration::from_millis(50));
    for ring_id in 0..=K {
        assert_eq!(session.tail(ring_id), 0, "ring {ring_id} consumed early");
    }

    validator.activate(&session);
    let sub_version = read_subscription(&mut peer, 1);
    validator.put(
        &mut session,
        RING_EVENTS,
        KIND_SUBSCRIPTION_ACTIVE,
        &records::subscription_active(sub_version),
    );
    wait_drained(&mut runner, &validator, &session);
    // After the trailing loss: the next record must not count it again.
    validator.put(
        &mut session,
        POOL_B,
        KIND_TX_COMMIT,
        &records::tx_commit(SUCCESSOR_COMMIT_SEQ),
    );
    wait_drained(&mut runner, &validator, &session);

    if park {
        // A record published to a parked runner is delivered by the futex
        // wake; the kernel reports the woken waiter at least once.
        let mut woken = 0;
        for _ in 0..50 {
            wait_until(Some(&mut runner), "the runner to park", || {
                session.feed_parked() == 1
            });
            thread::sleep(Duration::from_millis(2));
            validator.put(
                &mut session,
                RING_STATUS,
                KIND_BANK_STATUS,
                &records::bank_status(),
            );
            if let WakeAction::Direct { woken: n } = validator.wake(&session) {
                woken += u64::from(n);
            }
            wait_drained(&mut runner, &validator, &session);
            if woken >= 3 {
                break;
            }
        }
        assert!(woken > 0, "no wake reached a parked runner");
    } else {
        for _ in 0..100 {
            assert_eq!(session.feed_parked(), 0, "a spinning runner parked");
            thread::sleep(Duration::from_millis(1));
        }
    }
    assert_heartbeat_advances(&session, "idle");

    // Heartbeat under load: commits as fast as the ring takes them.
    let before = session.heartbeat();
    let start = Instant::now();
    let mut commit_seq = 1000;
    while start.elapsed() < Duration::from_millis(400) {
        if validator.has_room(&session, POOL_A, 1024) {
            validator.put(
                &mut session,
                POOL_A,
                KIND_TX_COMMIT,
                &records::tx_commit(commit_seq),
            );
            commit_seq += 1;
            if park {
                validator.wake(&session);
            }
        } else {
            thread::yield_now();
        }
    }
    let after = session.heartbeat();
    assert!(
        after >= before + 2,
        "heartbeat {before} -> {after} under load"
    );
    assert!(
        commit_seq > 1100,
        "only {} commits under load",
        commit_seq - 1000
    );
    wait_drained(&mut runner, &validator, &session);

    // The module saw every kind, parsed every payload.
    let mut expected = session.kinds;
    expected[usize::from(KIND_LOSS)] = 3;
    let report = runner.wait_for_line("the module's report of every record", |line| {
        line.contains("placeholder: up=")
            && line.ends_with(" parse_errors=0")
            && (1..=10)
                .all(|kind| line.contains(&format!(" {}={} ", KIND_NAMES[kind], expected[kind])))
    });
    assert!(report.contains(" unknown=0 "), "{report}");
    assert!(report.contains(" ignored_trailing=0 "), "{report}");
    session.assert_inbound_traffic();

    let subscribes = terminate_cleanly(&mut runner, &mut peer, 1);

    let stats = runner.line_starting("mev-runner stats:");
    let records = session.records;
    for wanted in [
        kinds_field(&expected),
        format!("accepted={records} "),
        "undelivered=0 ".to_string(),
        format!("dropped={} ", NO_RING_DROPS + CONTENTION_DROPS + GAP_DROPS),
        "loss_unknown=0 ".to_string(),
        format!("completed_records={records} "),
        "completed_losses=3 ".to_string(),
        "losses=[gap:1 no_ring:1 contention:1 overrun:0 other:0]".to_string(),
        format!(
            "ring_losses=[3:events=1,lost={CONTENTION_DROPS},unknown=0 \
             5:events=1,lost={GAP_DROPS},unknown=0 \
             no_ring:events=1,lost={NO_RING_DROPS},unknown=0]"
        ),
        "skipped:0]".to_string(),
    ] {
        assert!(stats.contains(&wanted), "missing {wanted:?} in {stats}");
    }
    assert_eq!(field(&stats, " sent:"), subscribes as u64 + 1, "{stats}");
    if park {
        assert!(field(&stats, " parks=") > 0, "{stats}");
    } else {
        assert_eq!(field(&stats, " parks="), 0, "{stats}");
    }
    assert!(field(&stats, " heartbeats=") >= 8, "{stats}");
    // The runner told the module when it had nothing left to deliver; these
    // records are in no other total.
    assert!(field(&stats, " caught_up=") >= 1, "{stats}");
    assert!(
        stats.ends_with(&format!(" {}", placeholder_info_fields())),
        "{stats}"
    );

    let summary = runner.line_starting("placeholder: final ");
    assert!(
        summary.contains(&format!(
            "records={} loss_events=3 commit_seq_regressions=0 duplicate_seq=0 seq_regressions=0 \
             injected=0 queries_unavailable=0",
            records + 3
        )),
        "{summary}"
    );
    // The feed-reading counters after exit: each key once, exactly "0".
    for key in ["unknown", "ignored_trailing", "parse_errors"] {
        let values: Vec<&str> = summary
            .split_whitespace()
            .filter_map(|word| word.strip_prefix(key)?.strip_prefix('='))
            .collect();
        assert_eq!(values, ["0"], "{key} in {summary}");
    }
    assert!(
        runner
            .lines()
            .iter()
            .any(|line| line == "mev-runner: exiting with 0")
    );
}

#[test]
fn positive_feed_spin() {
    positive_feed("spin");
}

#[test]
fn positive_feed_park() {
    // Above the caps: each wait ends at the next heartbeat at the latest.
    positive_feed("park:1000000");
}

// ------------------------------------------------------------ exit codes

/// Activates a fresh attach and returns it with the Subscribe read.
fn live(listener: &Listener, validator: &Validator, generation: u64) -> (Session, Runner, Peer) {
    let session = validator.session(generation);
    let args = RunnerArgs::placeholder("park:100", &placeholder_sets());
    let (runner, mut peer) = attach(listener, validator, &session, &args, false);
    validator.activate(&session);
    read_subscription(&mut peer, generation);
    (session, runner, peer)
}

#[test]
fn a_validator_without_the_clock_word_is_named_in_the_log() {
    let dir = TempDir::new("no-clock");
    let listener = Listener::bind(&dir);
    let validator = Validator::new().without_mirror_clock();
    let (_session, mut runner, peer) = live(&listener, &validator, 1);
    let started = Instant::now();
    runner.wait_for_line("the missing clock word", |line| {
        line.starts_with("mev-runner: warning: ") && line.contains("(mirror_clock=0)")
    });
    assert!(started.elapsed() > Duration::from_secs(4));
    drop(peer);
    assert_eq!(runner.wait_exit(), EXIT_DETACHED);
    let said = runner
        .lines()
        .iter()
        .filter(|line| line.contains("mirror_clock=0"))
        .count();
    assert_eq!(said, 1);
}

fn frame_bytes(encode: impl FnOnce(&mut [u8]) -> usize) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    let len = encode(&mut out);
    out.truncate(len);
    out
}

#[test]
fn detach_eof_and_validator_protocol_faults_end_the_session() {
    let dir = TempDir::new("exit");
    let listener = Listener::bind(&dir);
    let validator = Validator::new();

    // Detach: 2, and no Goodbye.
    let (_session, mut runner, mut peer) = live(&listener, &validator, 1);
    peer.send(
        &frame_bytes(|out| {
            Detach::new(DetachReason::Administrative)
                .encode_frame(out)
                .unwrap()
        }),
        &[],
    );
    assert_eq!(runner.wait_exit(), EXIT_DETACHED);
    assert_no_goodbye(&peer.read_to_eof());
    assert!(
        runner
            .lines()
            .iter()
            .any(|line| line.contains("detached by the validator: code 4"))
    );

    // EOF at a frame boundary: 2.
    let (_session, mut runner, peer) = live(&listener, &validator, 2);
    drop(peer);
    assert_eq!(runner.wait_exit(), EXIT_DETACHED);

    // A runner frame from the validator: 3.
    let (_session, mut runner, peer) = live(&listener, &validator, 3);
    peer.send(
        &frame_bytes(|out| Goodbye { generation: 3 }.encode_frame(out).unwrap()),
        &[],
    );
    assert_eq!(runner.wait_exit(), EXIT_PROTOCOL);

    // A descriptor after the handshake: 3.
    let (_session, mut runner, peer) = live(&listener, &validator, 4);
    let detach = frame_bytes(|out| {
        Detach::new(DetachReason::Shutdown)
            .encode_frame(out)
            .unwrap()
    });
    peer.send(&detach, &[validator.region.fd().as_raw_fd()]);
    assert_eq!(runner.wait_exit(), EXIT_PROTOCOL);

    // The validator marks the live session detached in V: 2.
    let (_session, mut runner, _peer) = live(&listener, &validator, 5);
    validator.mark_detached();
    assert_eq!(runner.wait_exit(), EXIT_DETACHED);
}

/// A runner that polls before it parks, here for a minute, parks no more
/// once it has delivered a record. Meanwhile its heartbeat goes on and it
/// takes a signal, a Detach and the detached mark in V.
#[test]
fn polling_before_a_park_notices_every_end() {
    let dir = TempDir::new("poll");
    let listener = Listener::bind(&dir);
    for end in 1..=3 {
        let mut validator = Validator::new();
        let mut session = validator.session(end);
        let args = RunnerArgs::placeholder("park:1000000,after:60000000", &placeholder_sets());
        let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, false);
        validator.activate(&session);
        read_subscription(&mut peer, end);
        validator.put(
            &mut session,
            RING_STATUS,
            KIND_BANK_STATUS,
            &records::bank_status(),
        );
        wait_drained(&mut runner, &validator, &session);
        let before = session.heartbeat();
        for _ in 0..300 {
            assert_eq!(session.feed_parked(), 0, "parked while it should poll");
            thread::sleep(Duration::from_millis(1));
        }
        let after = session.heartbeat();
        assert!(after >= before + 2, "heartbeat {before} -> {after}");
        match end {
            1 => {
                terminate_cleanly(&mut runner, &mut peer, end);
            }
            2 => {
                peer.send(
                    &frame_bytes(|out| {
                        Detach::new(DetachReason::Administrative)
                            .encode_frame(out)
                            .unwrap()
                    }),
                    &[],
                );
                assert_eq!(runner.wait_exit(), EXIT_DETACHED);
            }
            _ => {
                validator.mark_detached();
                assert_eq!(runner.wait_exit(), EXIT_DETACHED);
            }
        }
        assert_eq!(session.feed_parked(), 0);
    }
}

/// The validator ends the session as soon as it has read the Goodbye, as the
/// real one does: the runner exits 0 all the same. The runner may see the end
/// before or after its own stop request, so this repeats, over both signals
/// and idle modes. `MEV_RUNNER_CLEAN_SHUTDOWNS` sets the number of runners.
#[test]
fn a_session_ended_on_the_goodbye_is_a_clean_exit() {
    let rounds: u64 = std::env::var("MEV_RUNNER_CLEAN_SHUTDOWNS")
        .map_or(40, |rounds| rounds.parse().expect("a number of runners"));
    let dir = TempDir::new("goodbye");
    let listener = Listener::bind(&dir);
    let mut unclean = Vec::new();
    for generation in 1..=rounds {
        let signal = [libc::SIGTERM, libc::SIGINT][(generation % 2) as usize];
        let idle = ["spin", "park:100"][(generation / 2 % 2) as usize];
        // A new V each time: in one that still says detached, the runner may
        // see its generation before the state that `activate` stores next.
        let validator = Validator::new();
        let session = validator.session(generation);
        let args = RunnerArgs::placeholder(idle, &placeholder_sets());
        let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, false);
        validator.activate(&session);
        read_subscription(&mut peer, generation);
        runner.signal(signal);
        let frame = peer.read_frame();
        validator.mark_detached();
        let Ok(Frame::Goodbye(goodbye)) = Frame::parse(&frame) else {
            panic!("not a Goodbye: {frame:?}");
        };
        assert_eq!(goodbye.generation, generation);
        drop(peer);
        let code = runner.wait_exit();
        if code != EXIT_CLEAN {
            unclean.push((generation, signal, idle, code));
        }
    }
    println!("{} of {rounds} shutdowns not clean", unclean.len());
    assert!(
        unclean.is_empty(),
        "{} of {rounds} (generation, signal, idle, code): {unclean:?}",
        unclean.len()
    );
}

#[test]
fn rejects_map_to_their_exit_codes() {
    let dir = TempDir::new("reject");
    let listener = Listener::bind(&dir);
    for (code, exit) in [
        (RejectCode::RateLimit, EXIT_DETACHED),
        (RejectCode::Credentials, EXIT_DETACHED),
        (RejectCode::ProtocolOrVersion, EXIT_PROTOCOL),
    ] {
        let args = RunnerArgs::placeholder("spin", &[]);
        let (mut runner, peer) = connect(&listener, &args);
        peer.send(
            &frame_bytes(|out| Reject::new(code).encode_frame(out).unwrap()),
            &[],
        );
        assert_eq!(runner.wait_exit(), exit, "{code:?}");
    }
}

/// The seals the validator puts on R: size fixed, no further seal.
const R_SEALS: libc::c_int = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;

/// A memfd of `bytes` with `seals` (none if 0) that is not the session's R.
fn foreign_memfd(bytes: u64, seals: libc::c_int) -> OwnedFd {
    // SAFETY: plain system calls; the descriptor is owned right away.
    unsafe {
        let raw = libc::memfd_create(
            c"e2e-foreign".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        );
        assert!(raw >= 0);
        let fd = OwnedFd::from_raw_fd(raw);
        assert_eq!(libc::ftruncate(raw, bytes as libc::off_t), 0);
        if seals != 0 {
            assert_eq!(libc::fcntl(raw, libc::F_ADD_SEALS, seals), 0);
        }
        fd
    }
}

/// The seals the validator puts on V: R's plus `F_SEAL_FUTURE_WRITE`.
const V_SEALS: libc::c_int = R_SEALS | libc::F_SEAL_FUTURE_WRITE;

/// Every descriptor case of the Welcome but the right one ends the attach
/// with 3 before R is touched; seal and size cases change one property of
/// an otherwise correct V or R. The genuine pair is then accepted.
#[test]
fn bad_descriptors_are_refused_before_readiness() {
    let dir = TempDir::new("fds");
    let listener = Listener::bind(&dir);
    let validator = Validator::new();
    let layout = *validator.region.layout();
    let (v_bytes, r_bytes) = (layout.v_bytes(), layout.r_bytes());
    let v = validator.region.fd().as_raw_fd();
    let unsealed_r = foreign_memfd(r_bytes, 0);
    let write_sealed_r = foreign_memfd(r_bytes, R_SEALS | libc::F_SEAL_WRITE);
    let future_write_sealed_r = foreign_memfd(r_bytes, V_SEALS);
    let writable_v = foreign_memfd(v_bytes, R_SEALS);
    let short_v = foreign_memfd(v_bytes / 2, V_SEALS);
    let long_v = foreign_memfd(v_bytes * 2, V_SEALS);
    let short_r = foreign_memfd(r_bytes / 2, R_SEALS);
    let long_r = foreign_memfd(r_bytes * 2, R_SEALS);
    let cases = [
        ("no descriptor", "descriptors, expected 2"),
        ("V only", "descriptors, expected 2"),
        ("three descriptors", "descriptors, expected 2"),
        ("V and R swapped", "V/R refused"),
        ("V as R", "V/R refused"),
        ("unsealed R", "V/R refused"),
        ("R with F_SEAL_WRITE", "V/R refused"),
        ("R with F_SEAL_FUTURE_WRITE", "V/R refused"),
        ("V without F_SEAL_FUTURE_WRITE", "V/R refused"),
        ("short V", "V/R refused"),
        ("long V", "V/R refused"),
        ("short R", "V/R refused"),
        ("long R", "V/R refused"),
    ];
    for (generation, (what, why)) in (1u64..).zip(cases) {
        let session = validator.session(generation);
        let r = session.region.fd().as_raw_fd();
        let fds = match what {
            "no descriptor" => vec![],
            "V only" => vec![v],
            "three descriptors" => vec![v, r, v],
            "V and R swapped" => vec![r, v],
            "V as R" => vec![v, v],
            "unsealed R" => vec![v, unsealed_r.as_raw_fd()],
            "R with F_SEAL_WRITE" => vec![v, write_sealed_r.as_raw_fd()],
            "R with F_SEAL_FUTURE_WRITE" => vec![v, future_write_sealed_r.as_raw_fd()],
            "V without F_SEAL_FUTURE_WRITE" => vec![writable_v.as_raw_fd(), r],
            "short V" => vec![short_v.as_raw_fd(), r],
            "long V" => vec![long_v.as_raw_fd(), r],
            "short R" => vec![v, short_r.as_raw_fd()],
            _ => vec![v, long_r.as_raw_fd()],
        };
        let args = RunnerArgs::placeholder("spin", &[]);
        let (mut runner, peer) = connect(&listener, &args);
        peer.send(&Peer::welcome_bytes(&validator, &session), &fds);
        assert_eq!(runner.wait_exit(), EXIT_PROTOCOL, "{what}");
        assert!(
            runner.lines().iter().any(|line| line.contains(why)),
            "{what}: no {why:?} in {:#?}",
            runner.lines()
        );
        assert_eq!(session.readiness(), Readiness::Pending, "{what}");
        assert_eq!(session.heartbeat(), 0, "{what}");
    }

    // The genuine WP1 pair on the same V is still accepted.
    let generation = cases.len() as u64 + 1;
    let session = validator.session(generation);
    let args = RunnerArgs::placeholder("spin", &[]);
    let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, false);
    terminate_cleanly(&mut runner, &mut peer, generation);
}

#[test]
fn module_failures_exit_four() {
    let dir = TempDir::new("module");
    let listener = Listener::bind(&dir);

    // Not loadable: before connecting.
    let not_elf = dir.path().join("not-a-module.so");
    std::fs::write(&not_elf, b"not an ELF object").unwrap();
    for module in [dir.path().join("missing.so"), not_elf] {
        let mut args = RunnerArgs::placeholder("spin", &[]);
        args.module = module;
        let mut runner = Runner::spawn(&listener.path, &args);
        assert_eq!(runner.wait_exit(), EXIT_MODULE);
        assert!(
            runner
                .lines()
                .iter()
                .any(|line| line.contains("module load failed"))
        );
    }

    // `mev_create` refuses its configuration: after the attach, never ready.
    let validator = Validator::new();
    let session = validator.session(1);
    let args = RunnerArgs::placeholder("spin", &["bogus_key=1".to_string()]);
    let (mut runner, peer) = connect(&listener, &args);
    peer.send_welcome(&validator, &session, false);
    assert_eq!(runner.wait_exit(), EXIT_MODULE);
    assert_eq!(session.readiness(), Readiness::Pending);
    assert!(
        runner
            .lines()
            .iter()
            .any(|line| line.contains("mev_create returned NULL"))
    );
}

/// The probe's `mev_abi_version` override (`mev-probe-module`).
const PROBE_ABI_ENV: &str = "MEV_PROBE_ABI_VERSION";

/// The fields that end every runner stats line for the placeholder, which
/// exports `mev_module_info` with its package name and version (the
/// workspace version, as this crate's).
fn placeholder_info_fields() -> String {
    format!(
        "module_name=\"mev-placeholder-module\" module_version=\"{}\"",
        env!("CARGO_PKG_VERSION")
    )
}

/// The same fields for a module without `mev_module_info` (the probe).
const ABSENT_INFO_FIELDS: &str = "module_name=- module_version=-";

/// A module of another ABI major or a newer minor is refused before the
/// runner connects: exit 4, both versions named as `major.minor`. The
/// version is reported by the probe from the runner child's environment.
#[test]
fn incompatible_module_abi_versions_exit_four_before_connecting() {
    let dir = TempDir::new("abi");
    let listener = Listener::bind(&dir);
    // 0.1 is what a module built from the header before 1.0 returns.
    for version in ["1.3", "1.65535", "2.0", "0.1", "0.0"] {
        let args = RunnerArgs::probe("spin", &[]).with_env(PROBE_ABI_ENV, version);
        let mut runner = Runner::spawn(&listener.path, &args);
        assert_eq!(runner.wait_exit(), EXIT_MODULE, "{version}");
        let lines = runner.lines();
        let refusal = lines
            .iter()
            .find(|line| line.contains("module load failed"))
            .unwrap_or_else(|| panic!("{version}: no refusal in {lines:#?}"));
        assert!(
            refusal.contains(&format!("module ABI {version},"))
                && refusal.contains("runner ABI 1.2"),
            "{version}: {refusal}"
        );
        assert!(
            !lines.iter().any(|line| line.contains("loaded module")),
            "{version}: {lines:#?}"
        );
        assert!(!listener.connection_pending(), "{version}: connected");
    }

    // ABI 1.0, 1.1, and 1.2 modules all load and connect on an ABI 1.2 runner.
    for accepted in ["1.0", "1.1", "1.2"] {
        let args = RunnerArgs::probe("spin", &[]).with_env(PROBE_ABI_ENV, accepted);
        let (mut runner, peer) = connect(&listener, &args);
        peer.send(
            &frame_bytes(|out| {
                Reject::new(RejectCode::RateLimit)
                    .encode_frame(out)
                    .unwrap()
            }),
            &[],
        );
        assert_eq!(runner.wait_exit(), EXIT_DETACHED, "{accepted}");
        let loaded = runner
            .lines()
            .into_iter()
            .find(|line| line.starts_with("mev-runner: loaded module "))
            .expect("a load line");
        assert!(
            loaded.ends_with(&format!(
                ": module ABI {accepted}, runner ABI 1.2 {ABSENT_INFO_FIELDS}"
            )),
            "{loaded}"
        );
    }
}

/// The module's name and version: logged at load and at the end of every
/// runner stats line, periodic and final; a module without
/// `mev_module_info` is shown as such.
#[test]
fn module_info_is_logged_at_load_and_in_every_stats_line() {
    let dir = TempDir::new("info");
    let listener = Listener::bind(&dir);
    let validator = Validator::new();
    let placeholder = placeholder_info_fields();
    for (generation, fields) in [(1u64, placeholder.as_str()), (2, ABSENT_INFO_FIELDS)] {
        let session = validator.session(generation);
        let mut args = if generation == 1 {
            RunnerArgs::placeholder("park:100", &placeholder_sets())
        } else {
            RunnerArgs::probe("park:100", &[])
        };
        args.stats_secs = 1;
        let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, false);
        validator.activate(&session);
        if generation == 1 {
            read_subscription(&mut peer, generation);
        }
        let periodic = runner.wait_for_line("a periodic stats line", |line| {
            line.starts_with("mev-runner stats:")
        });
        assert!(periodic.ends_with(&format!(" {fields}")), "{periodic}");
        terminate_cleanly(&mut runner, &mut peer, generation);

        let lines = runner.lines();
        let loaded: Vec<&String> = lines
            .iter()
            .filter(|line| line.starts_with("mev-runner: loaded module "))
            .collect();
        assert_eq!(loaded.len(), 1, "{lines:#?}");
        assert!(
            loaded[0].ends_with(&format!("module ABI 1.2, runner ABI 1.2 {fields}")),
            "{}",
            loaded[0]
        );
        let stats: Vec<&String> = lines
            .iter()
            .filter(|line| line.starts_with("mev-runner stats:"))
            .collect();
        // At least one periodic line and the final one.
        assert!(stats.len() >= 2, "{lines:#?}");
        for line in stats {
            assert!(line.ends_with(&format!(" {fields}")), "{line}");
            // Nothing of the module precedes the counters.
            assert_eq!(line.matches("module_name=").count(), 1, "{line}");
        }

        // The same texts went to the validator, once and bound to the
        // generation (design 28.7); a module that says nothing sends none.
        if generation == 1 {
            let [frame] = peer.module_infos.as_slice() else {
                panic!("{} ModuleInfo frames", peer.module_infos.len());
            };
            let Ok(Frame::ModuleInfo(info)) = Frame::parse(frame) else {
                panic!("not a ModuleInfo: {frame:?}");
            };
            assert_eq!(info.generation, generation);
            assert_eq!(info.name_bytes(), Some(&b"mev-placeholder-module"[..]));
            assert_eq!(
                info.version_bytes(),
                Some(env!("CARGO_PKG_VERSION").as_bytes())
            );
        } else {
            assert!(peer.module_infos.is_empty());
        }
    }
}

/// Design 28.7 against the real runner. An older validator (protocol 1.0)
/// gets a session without the ModuleInfo that came with 1.1; a newer one
/// (a later minor and feed minor, fields this runner does not know behind
/// its Welcome, a notice of a kind this runner does not know) gets a
/// session of this runner's own minor, ModuleInfo included, and its feed
/// version is the one the runner puts in the module's host table. The
/// shred version a validator of 1.3 or later states reaches the module
/// through the host table; from a validator below 1.3 the module sees 0.
#[test]
fn an_older_and_a_newer_validator_are_attached_to() {
    let dir = TempDir::new("growth");
    let listener = Listener::bind(&dir);
    let validator = Validator::new();
    let version = |major: u32, minor: u32| (major << 16) | minor;
    let ours = PROTOCOL_VERSION & 0xFFFF;
    let cases = [
        (
            1u64,
            version(1, 0),
            version(1, 0),
            0usize,
            "1.0",
            0usize,
            0u32,
        ),
        (2, version(1, 7), version(1, 3), 64, "1.7", 1, 0x1234),
        (3, PROTOCOL_VERSION, version(1, 0), 0, "", 1, 0xBEEF),
        (4, version(1, 2), version(1, 0), 0, "1.2", 1, 0),
        (5, version(1, 3), version(1, 0), 0, "1.3", 1, 0xCAFE),
    ];
    for (generation, protocol, feed, extra, stated, infos, shred) in cases {
        let session = validator.session(generation);
        let args = RunnerArgs::placeholder("park:100", &placeholder_sets());
        let (mut runner, mut peer) = connect(&listener, &args);
        let welcome = Peer::welcome_bytes_as(&validator, &session, protocol, feed, shred, extra);
        peer.send_welcome_bytes(&validator, &session, &welcome);
        wait_until(Some(&mut runner), "runner_ready", || {
            session.readiness() == Readiness::Ready
        });
        let runs = (protocol & 0xFFFF).min(ours);
        let stated = if stated.is_empty() {
            format!("1.{ours}")
        } else {
            stated.to_string()
        };
        runner.wait_for_line("the negotiated version", |line| {
            line == format!(
                "mev-runner: generation {generation} runs protocol 1.{runs} (validator {stated}), \
                 feed 1.{}, shred version {shred}",
                feed & 0xFFFF
            )
        });
        // What the module finds in its host table.
        runner.wait_for_line("the module's shred version", |line| {
            line.contains(&format!("placeholder: generation={generation} "))
                && line.ends_with(&format!(" shred_version={shred}"))
        });
        validator.activate(&session);
        if generation == 2 {
            // A notice from a later minor, ahead of the session's end.
            let mut notice = 48u32.to_le_bytes().to_vec();
            notice.extend((OPTIONAL_KIND_BIT | 0x51).to_le_bytes());
            notice.extend([0xC7; 40]);
            peer.send(&notice, &[]);
        }
        read_subscription(&mut peer, generation);
        assert_heartbeat_advances(&session, "after a Welcome of another minor");
        terminate_cleanly(&mut runner, &mut peer, generation);
        assert_eq!(peer.module_infos.len(), infos, "generation {generation}");
    }

    // Another major, either way round, is a protocol error before
    // readiness, and so is a validator below 1.3 that puts something into
    // the bytes that are reserved in its minor.
    for (generation, protocol, feed, shred) in [
        (6u64, version(2, 0), version(1, 0), 0u32),
        (7, version(0, 1), version(1, 0), 0),
        (8, PROTOCOL_VERSION, version(2, 0), 0),
        (9, version(1, 2), version(1, 0), 0x1234),
    ] {
        let session = validator.session(generation);
        let args = RunnerArgs::placeholder("park:100", &placeholder_sets());
        let (mut runner, peer) = connect(&listener, &args);
        let welcome = Peer::welcome_bytes_as(&validator, &session, protocol, feed, shred, 0);
        peer.send_welcome_bytes(&validator, &session, &welcome);
        assert_eq!(runner.wait_exit(), EXIT_PROTOCOL, "generation {generation}");
        assert_eq!(session.readiness(), Readiness::Pending);
    }
}

// --------------------------------------------------------------- restart

/// Whether the file at `path` is mapped into process `pid`.
fn maps_contain(pid: u32, path: &std::path::Path) -> bool {
    let path = std::fs::canonicalize(path).unwrap();
    let path = path.to_string_lossy();
    std::fs::read_to_string(format!("/proc/{pid}/maps"))
        .unwrap()
        .lines()
        .any(|line| line.ends_with(&*path))
}

/// Installs `source` at `path` as a deployment would: a full copy next to
/// it, then an atomic `rename` over the configured path.
fn install_module(source: &std::path::Path, path: &std::path::Path) {
    let staged = path.with_extension("so.new");
    std::fs::copy(source, &staged).unwrap();
    std::fs::rename(&staged, path).unwrap();
}

fn has_line(runner: &Runner, needle: &str) -> bool {
    runner.lines().iter().any(|line| line.contains(needle))
}

/// Index of the first stderr line containing `needle`.
fn line_index(runner: &Runner, needle: &str) -> usize {
    runner
        .lines()
        .iter()
        .position(|line| line.contains(needle))
        .unwrap_or_else(|| panic!("no line with {needle:?}"))
}

/// One V across a killed runner and its replacement: a new R, a newer
/// generation activated later, records of the dead session never reach the
/// replacement, aggregate drops between the sessions are nobody's loss.
/// The configured module path is replaced by an atomic rename between the
/// two processes, and each runs its own revision: the placeholder, then
/// the probe (different log markers). The probe's raw host calls show the
/// table open before `mev_destroy`, closed inside it, and still callable
/// (closed) after it returned, at process exit, so the library was never
/// unloaded.
#[test]
fn killed_runner_is_replaced_on_the_same_v_with_a_new_r_and_module() {
    let dir = TempDir::new("restart");
    let listener = Listener::bind(&dir);
    let mut validator = Validator::new();
    let module = dir.path().join("module.so");
    install_module(&placeholder_so(), &module);

    let mut first = validator.session(1);
    let mut sets = placeholder_sets();
    let mut args = RunnerArgs::placeholder("park:100", &sets);
    args.module = module.clone();
    let (mut runner, mut peer) = attach(&listener, &validator, &first, &args, false);
    assert!(maps_contain(runner.pid(), &module));
    runner.wait_for_line("the placeholder revision", |line| {
        line.contains("placeholder: generation=1 ")
    });
    validator.activate(&first);
    read_subscription(&mut peer, 1);
    for _ in 0..10 {
        validator.put(
            &mut first,
            RING_STATUS,
            KIND_BANK_STATUS,
            &records::bank_status(),
        );
    }
    wait_drained(&mut runner, &validator, &first);

    runner.signal(libc::SIGKILL);
    let status = runner.wait_status();
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(libc::SIGKILL)
    );
    assert_no_goodbye(&peer.read_to_eof());
    assert!(!has_line(&runner, "probe:"));

    // The dead session's leftovers and drops while nobody is attached.
    for _ in 0..5 {
        validator.put(
            &mut first,
            RING_STATUS,
            KIND_BANK_STATUS,
            &records::bank_status(),
        );
    }
    validator.add_dropped_no_ring(4);

    // The new revision at the same path, same configuration (the probe
    // ignores the placeholder's keys).
    install_module(&probe_so(), &module);
    sets.push("log_records=1".to_string());
    let mut args = RunnerArgs::probe("park:100", &sets);
    args.module = module.clone();
    let mut second = validator.session(2);
    let (mut runner, mut peer) = attach(&listener, &validator, &second, &args, true);
    assert!(maps_contain(runner.pid(), &module));
    runner.wait_for_line("the probe revision", |line| {
        line.contains("probe: create marker=probe-r1 generation=2 ")
    });
    assert!(!has_line(&runner, "placeholder:"));
    // Still generation 1 in V: the replacement waits, consuming nothing.
    validator.put(
        &mut second,
        RING_STATUS,
        KIND_BANK_STATUS,
        &records::bank_status(),
    );
    thread::sleep(Duration::from_millis(100));
    assert_eq!(second.tail(RING_STATUS), 0);
    assert_eq!(second.readiness(), Readiness::Ready);
    assert_heartbeat_advances(&second, "waiting for the delayed activation");

    validator.activate(&second);
    validator.put(&mut second, POOL_A, KIND_TX_COMMIT, &records::tx_commit(5));
    validator.add_dropped_no_ring(1);
    wait_drained(&mut runner, &validator, &second);
    // The status, the commit and the synthesised no-ring LOSS (which no
    // tail can show): wait for all three callbacks in the log, then check
    // that nothing else, in particular none of the dead session's records,
    // was delivered.
    let mut seen: Vec<(u64, u64)> = wait_recs(&mut runner, 3)
        .iter()
        .map(|rec| (rec.kind, rec.ring))
        .collect();
    seen.sort_unstable();
    assert_eq!(
        seen,
        vec![
            (u64::from(KIND_TX_COMMIT), u64::from(POOL_A)),
            (u64::from(KIND_BANK_STATUS), u64::from(RING_STATUS)),
            (u64::from(KIND_LOSS), u64::from(u32::MAX)),
        ]
    );
    let loss = recs(&runner)
        .into_iter()
        .find(|rec| rec.kind == u64::from(KIND_LOSS));
    assert_eq!(
        loss.map(|rec| (rec.cause, rec.lost)),
        Some((Some(2), Some(1)))
    );
    second.assert_inbound_traffic();
    assert_eq!(
        terminate_cleanly(&mut runner, &mut peer, 2),
        0,
        "the probe never subscribes"
    );

    let stats = runner.line_starting("mev-runner stats:");
    assert!(
        stats.contains(&format!("accepted={} ", second.records)),
        "{stats}"
    );
    assert!(stats.contains("kinds=[1:1 3:1 7:1]"), "{stats}");
    assert!(
        stats.contains("ring_losses=[no_ring:events=1,lost=1,unknown=0]"),
        "{stats}"
    );
    assert_raw_host_calls(&runner);
    assert_no_decode_error(&runner);
}

/// The probe's raw calls of the runner's table: open (`inject`, `subscribe`
/// and `query` refuse a body that is not theirs with -2) before
/// `mev_destroy`, every call -3 inside it, and the same after it returned
/// (at process exit, after the runner's last line), with `now_ns` working
/// throughout.
fn assert_raw_host_calls(runner: &Runner) {
    let live = line_index(
        runner,
        "probe: calls live inject=-2 query=-2 subscribe=-2 now_ok=1",
    );
    let during = line_index(
        runner,
        "probe: calls in-destroy inject=-3 query=-3 subscribe=-3 now_ok=1",
    );
    let exiting = line_index(runner, "mev-runner: exiting with ");
    let after = line_index(
        runner,
        "probe: calls after-destroy inject=-3 query=-3 subscribe=-3 now_ok=1",
    );
    assert!(live < during && during < exiting && exiting < after);
}

/// One `probe: rec` line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rec {
    kind: u64,
    ring: u64,
    seq: u64,
    len: u64,
    cause: Option<u64>,
    lost: Option<u64>,
}

/// Every callback the probe logged so far, in order. On a live runner use
/// [`wait_recs`] or [`wait_recs_where`]: stderr is collected by another
/// thread.
fn recs(runner: &Runner) -> Vec<Rec> {
    parse_recs(&runner.lines())
}

/// Waits until the probe has logged at least `count` callbacks; fails on a
/// decode error.
fn wait_recs(runner: &mut Runner, count: usize) -> Vec<Rec> {
    wait_recs_where(runner, &format!("{count} callbacks"), |recs| {
        recs.len() >= count
    })
}

/// Waits until the logged callbacks satisfy `done`; fails on a decode
/// error.
fn wait_recs_where(runner: &mut Runner, what: &str, done: impl Fn(&[Rec]) -> bool) -> Vec<Rec> {
    let lines = runner.wait_lines(what, |lines| {
        lines
            .iter()
            .any(|line| line.contains("probe: decode-error"))
            || done(&parse_recs(lines))
    });
    assert_no_decode_error(runner);
    parse_recs(&lines)
}

/// The probe decoded every payload it was given with the WP1 codec.
fn assert_no_decode_error(runner: &Runner) {
    let errors: Vec<String> = runner
        .lines()
        .into_iter()
        .filter(|line| line.contains("probe: decode-error"))
        .collect();
    assert!(errors.is_empty(), "{errors:#?}");
}

/// The callbacks the probe logged, without the runner's own `CAUGHT_UP`
/// records: how many of those there are depends on when the feed was idle.
/// The runner's stats line counts them (`caught_up=`).
fn parse_recs(lines: &[String]) -> Vec<Rec> {
    lines
        .iter()
        .filter(|line| line.contains("probe: rec "))
        .map(|line| Rec {
            kind: field(line, " kind="),
            ring: field(line, " ring="),
            seq: field(line, " seq="),
            len: field(line, " len="),
            cause: line.contains(" cause=").then(|| field(line, " cause=")),
            lost: line.contains(" lost=").then(|| field(line, " lost=")),
        })
        .filter(|rec| rec.kind != u64::from(KIND_CAUGHT_UP))
        .collect()
}

/// Not a test: how often a busy feed lets the runner take every ring to its
/// end, and with it the module a `CAUGHT_UP` record (design 37.1). A module whose
/// callback takes `burn_us` handles at most `1e6 / burn_us` records a
/// second; commits are published on two rings at a share of that for two
/// seconds, and the runner's totals are printed. With the feed at or over
/// what the module handles no sweep gets there, and the last complete slot
/// of a module with a cache then does not move: the rule is not weakened
/// for that, this only shows where it happens.
///
/// ```text
/// cargo test --release -p mev-runner --test e2e -- --ignored --exact \
///   measure_empty_sweeps_on_a_busy_feed --nocapture
/// ```
#[test]
#[ignore = "measurement"]
fn measure_empty_sweeps_on_a_busy_feed() {
    const LOAD: Duration = Duration::from_secs(2);
    for idle in ["spin", "park:100"] {
        for (burn_us, percent) in [
            (0u64, 0u64),
            (20, 10),
            (20, 50),
            (20, 80),
            (20, 90),
            (20, 95),
            (20, 99),
            (20, 100),
            (20, 120),
        ] {
            let dir = TempDir::new("busy");
            let listener = Listener::bind(&dir);
            let mut validator = Validator::new();
            let mut session = validator.session(1);
            let mut sets = placeholder_sets();
            sets.push(format!("burn_us={burn_us}"));
            let mut args = RunnerArgs::placeholder(idle, &sets);
            args.stats_secs = 1;
            let last_stats = |runner: &Runner| {
                runner
                    .lines()
                    .iter()
                    .rev()
                    .find(|line| line.starts_with("mev-runner stats:"))
                    .cloned()
            };
            let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, true);
            validator.activate(&session);
            let sub_version = read_subscription(&mut peer, 1);
            validator.put(
                &mut session,
                RING_EVENTS,
                KIND_SUBSCRIPTION_ACTIVE,
                &records::subscription_active(sub_version),
            );
            wait_drained(&mut runner, &validator, &session);
            // Records a second: a share of what the module handles, or as
            // fast as the rings take them (`percent` 0).
            let rate = (burn_us > 0).then(|| 1_000_000 / burn_us * percent / 100);
            let start = Instant::now();
            let (mut sent, mut full) = (0u64, 0u64);
            while start.elapsed() < LOAD {
                let due = rate.is_none_or(|rate| {
                    let elapsed = u64::try_from(start.elapsed().as_micros()).unwrap();
                    sent < elapsed * rate / 1_000_000
                });
                if !due {
                    std::hint::spin_loop();
                    continue;
                }
                let ring = if sent % 2 == 0 { POOL_A } else { POOL_B };
                if validator.has_room(&session, ring, 1024) {
                    validator.put(
                        &mut session,
                        ring,
                        KIND_TX_COMMIT,
                        &records::tx_commit(1000 + sent),
                    );
                    sent += 1;
                    if idle != "spin" {
                        validator.wake(&session);
                    }
                } else {
                    full += 1;
                    thread::yield_now();
                }
            }
            let loaded = start.elapsed();
            // What the runner counted while the feed was busy, before it
            // drains what is left.
            let during = last_stats(&runner);
            wait_drained(&mut runner, &validator, &session);
            terminate_cleanly(&mut runner, &mut peer, 1);
            let stats = last_stats(&runner).expect("the final stats line");
            println!(
                "BUSY idle={idle} burn_us={burn_us} share={percent}% rate={} sent={sent} \
                 ring_full={full} in {:.2}s: sweeps={} caught_up={} parks={} \
                 completed_records={}; last periodic line while loaded: {}",
                rate.map_or_else(|| "max".to_string(), |rate| rate.to_string()),
                loaded.as_secs_f64(),
                field(&stats, " sweeps="),
                field(&stats, " caught_up="),
                field(&stats, " parks="),
                field(&stats, " completed_records="),
                during.map_or_else(
                    || "-".to_string(),
                    |line| format!(
                        "sweeps={} caught_up={}",
                        field(&line, " sweeps="),
                        field(&line, " caught_up=")
                    )
                ),
            );
        }
    }
}
