//! A host call that a module thread has already been admitted to, held
//! inside the runner across shutdown (phase E).
//!
//! The probe (`marker_dir`) has a background thread make one `log` call of
//! 4096 bytes of 0x01, which the runner escapes (`escape_debug`, `\u{1}`
//! each) to about 24 KiB and writes to its stderr. That stderr is a private
//! one-page pipe the test does not read ([`RawStderr`]), so the write
//! blocks inside the host backend, admitted, holding the stderr lock.
//!
//! Every observation is out of band: marker files with sequence numbers
//! written by the probe (`bg_calling`; `open_seen`/`closed_seen` from a
//! watcher that calls `subscribe` with a malformed body, -2 while the table
//! is open and -3 once `HostTable::close` has begun; `destroy_entered`,
//! first in `mev_destroy`), the bytes in the pipe (`FIONREAD`), frames on
//! the socket, words in R and exit codes.
//!
//! What is and is not ordered. WP1's `close` returns only after the
//! admitted backend call has *finished*; it says nothing about when the
//! module's thread, back from that call, gets to run again. So the probe's
//! `bg_returned` marker may come before or after `destroy_entered`, or not
//! at all (the process can exit first), and no test relies on it. What is
//! proven: the call was admitted and held (`bg_calling`, bytes waiting, no
//! return); close began while it was held (`closed_seen`); and while the
//! call is held `mev_destroy` is not entered. An orderly end is told from
//! the watchdog by `destroy_entered` and the runner's own exit line, which
//! a hard exit never writes.

use {
    super::{
        assert_heartbeat_advances, assert_no_goodbye, frame_bytes, terminate_cleanly, wait_drained,
        wait_recs,
    },
    crate::{
        harness::{
            EXIT_CLEAN, EXIT_DETACHED, Listener, Peer, RView, RawStderr, Runner, RunnerArgs,
            Session, TempDir, Validator, attach, wait_until,
        },
        records,
    },
    mev_api::{
        control::{Detach, DetachReason, Frame},
        layout::RING_STATUS,
        shm::Readiness,
        wire::KIND_BANK_STATUS,
    },
    std::{
        fs,
        path::{Path, PathBuf},
        time::{Duration, Instant},
    },
};

/// The supervisor's shutdown grace (`supervisor::SHUTDOWN_GRACE_NS`).
const GRACE: Duration = Duration::from_secs(2);

/// The sequence number in marker `name`, if the probe wrote it.
fn seq(markers: &Path, name: &str) -> Option<u64> {
    fs::read_to_string(markers.join(name))
        .ok()
        .and_then(|text| text.trim().parse().ok())
}

fn markers_in(dir: &TempDir) -> PathBuf {
    let markers = dir.path().join("markers");
    fs::create_dir(&markers).unwrap();
    markers
}

fn probe_with_markers(markers: &Path) -> RunnerArgs {
    RunnerArgs::probe("park:100", &[format!("marker_dir={}", markers.display())])
}

/// The runner's line for the held call, as it writes it.
fn held_line() -> String {
    format!("mev-runner: module[2]: {}\n", "\\u{1}".repeat(4096))
}

/// [`crate::harness::attach`] for a runner on a [`RawStderr`]: R poisoned
/// before the Welcome and checked after readiness; startup output drained
/// into the returned buffer meanwhile.
fn attach_raw(
    listener: &Listener,
    validator: &Validator,
    session: &Session,
    args: &RunnerArgs,
) -> (Runner, Peer, RawStderr, Vec<u8>) {
    let (raw, write) = RawStderr::new();
    let mut runner = Runner::spawn_raw(&listener.path, args, write);
    let mut peer = listener.accept(&mut runner);
    peer.read_hello(runner.pid());
    let view = RView::new(validator, session);
    view.poison();
    peer.send_welcome(validator, session, false);
    let mut out = Vec::new();
    wait_until(Some(&mut runner), "runner_ready", || {
        out.extend(raw.drain());
        session.readiness() == Readiness::Ready
    });
    view.assert_initialised();
    (runner, peer, raw, out)
}

/// Triggers the background `log` call and waits until it is admitted and
/// held: its marker is written and its bytes are entering the (otherwise
/// drained) pipe, which cannot take them all.
fn hold_a_log_call(runner: &mut Runner, raw: &RawStderr, markers: &Path, out: &mut Vec<u8>) {
    wait_until(Some(&mut *runner), "the probe's threads", || {
        out.extend(raw.drain());
        // The first record makes the probe log one line. It must be out
        // before the pipe is taken to be quiet: later it can come before
        // the held call and be taken for it, or wait behind it, and then
        // the feed thread is held too and never begins to close.
        seq(markers, "bg_ready").is_some()
            && seq(markers, "open_seen").is_some()
            && String::from_utf8_lossy(out).contains("probe: calls live ")
    });
    out.extend(raw.drain());
    assert_eq!(raw.available(), 0);
    fs::write(markers.join("trigger"), b"").unwrap();
    wait_until(Some(&mut *runner), "the log call writing to stderr", || {
        seq(markers, "bg_calling").is_some() && raw.available() > 0
    });
    // ~24 KiB cannot fit a one-page pipe: the call is inside the backend.
    assert!(raw.capacity < held_line().len());
    assert_eq!(seq(markers, "bg_returned"), None);
}

/// SIGTERM while the call is held: the control thread is not held (the
/// Goodbye arrives), the feed thread reaches `HostTable::close`, which
/// refuses new calls at once (the watcher sees -3) and waits for the
/// admitted one, so `mev_destroy` is not entered. Draining the pipe lets
/// the call finish; the runner then destroys the module and exits 0 in
/// order, and the held line comes out whole. The raw table is -3 inside and
/// after `mev_destroy`, `now_ns` still works.
#[test]
fn close_waits_for_an_admitted_host_call_and_destroy_comes_after_it() {
    let dir = TempDir::new("held");
    let listener = Listener::bind(&dir);
    let markers = markers_in(&dir);
    let validator = Validator::new();
    let session = validator.session(1);
    let args = probe_with_markers(&markers);
    let (mut runner, mut peer, raw, mut out) = attach_raw(&listener, &validator, &session, &args);
    validator.activate(&session);
    hold_a_log_call(&mut runner, &raw, &markers, &mut out);

    runner.signal(libc::SIGTERM);
    let frame = peer.read_frame();
    let Ok(Frame::Goodbye(goodbye)) = Frame::parse(&frame) else {
        panic!("expected a Goodbye, got {frame:?}");
    };
    assert_eq!(goodbye.generation, 1);
    wait_until(Some(&mut runner), "close to begin", || {
        seq(&markers, "closed_seen").is_some()
    });
    // Closed, the call held: destroy has not been entered.
    assert_eq!(seq(&markers, "bg_returned"), None, "the call is still held");
    assert_eq!(
        seq(&markers, "destroy_entered"),
        None,
        "destroy while close waits"
    );
    assert!(runner.try_exit().is_none());

    let reader = raw.read_to_end();
    assert_eq!(runner.wait_exit(), EXIT_CLEAN);
    out.extend(reader.join().unwrap());
    let text = String::from_utf8_lossy(&out);

    // Orderly, not the watchdog: destroy entered, and the runner's own
    // exit line, which `_exit` never writes.
    let order: Vec<u64> = ["open_seen", "bg_calling", "closed_seen", "destroy_entered"]
        .iter()
        .map(|name| seq(&markers, name).unwrap_or_else(|| panic!("no marker {name}")))
        .collect();
    assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{order:?}");
    let position = |needle: &str| {
        text.find(needle)
            .unwrap_or_else(|| panic!("no {needle:?} in the output"))
    };
    let held = position(&held_line());
    let during = position("probe: calls in-destroy inject=-3 query=-3 subscribe=-3 now_ok=1");
    let exiting = position("mev-runner: exiting with 0\n");
    let after = position("probe: calls after-destroy inject=-3 query=-3 subscribe=-3 now_ok=1");
    assert!(held < during && during < exiting && exiting < after);
    assert!(peer.read_to_eof().is_empty(), "nothing after the Goodbye");
}

/// The validator marked the session detached and the runner is closing, held
/// by the call, when the signal comes: it still exits 2, without a Goodbye.
#[test]
fn a_signal_after_the_session_ended_does_not_change_the_exit_code() {
    for signal in [libc::SIGTERM, libc::SIGINT] {
        let dir = TempDir::new("late");
        let listener = Listener::bind(&dir);
        let markers = markers_in(&dir);
        let validator = Validator::new();
        let session = validator.session(1);
        let args = probe_with_markers(&markers);
        let (mut runner, mut peer, raw, mut out) =
            attach_raw(&listener, &validator, &session, &args);
        validator.activate(&session);
        hold_a_log_call(&mut runner, &raw, &markers, &mut out);

        validator.mark_detached();
        wait_until(Some(&mut runner), "close to begin", || {
            seq(&markers, "closed_seen").is_some()
        });
        runner.signal(signal);
        // Time for the control thread's 50 ms round to see the signal before
        // the runner is let go. Nothing shows that from outside; the unit
        // tests prove the decision without it.
        std::thread::sleep(Duration::from_millis(150));
        let reader = raw.read_to_end();
        assert_eq!(runner.wait_exit(), EXIT_DETACHED);
        out.extend(reader.join().unwrap());
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("mev-runner: exiting with 2\n"), "{text}");
        assert_no_goodbye(&peer.read_to_eof());
    }
}

/// The call never returns. The validator detaches the old runner after the
/// call is admitted: close begins and waits (`closed_seen`, no destroy).
/// While that runner is still alive and held, a new runner attaches
/// generation 2 on the same V with a fresh R and is fed. The old one ends
/// by the watchdog, about the grace after the Detach, with exit 2 and
/// without `mev_destroy`.
#[test]
fn a_host_call_that_never_returns_holds_only_its_own_runner() {
    let dir = TempDir::new("stuck");
    let listener = Listener::bind(&dir);
    let markers = markers_in(&dir);
    let mut validator = Validator::new();
    let old = validator.session(1);
    let args = probe_with_markers(&markers);
    let (mut held, held_peer, raw, mut out) = attach_raw(&listener, &validator, &old, &args);
    validator.activate(&old);
    hold_a_log_call(&mut held, &raw, &markers, &mut out);

    let detached = Instant::now();
    held_peer.send(
        &frame_bytes(|out| {
            Detach::new(DetachReason::Replaced)
                .encode_frame(out)
                .unwrap()
        }),
        &[],
    );
    wait_until(Some(&mut held), "the old close to begin", || {
        seq(&markers, "closed_seen").is_some()
    });
    assert_eq!(seq(&markers, "destroy_entered"), None);
    assert_eq!(seq(&markers, "bg_returned"), None);

    // Generation 2: same V, new R, new runner, fed, while the old one is
    // still held.
    let mut new = validator.session(2);
    let args = RunnerArgs::probe("park:100", &["log_records=1".to_string()]);
    let (mut runner, mut peer) = attach(&listener, &validator, &new, &args, false);
    validator.activate(&new);
    for _ in 0..3 {
        validator.put(
            &mut new,
            RING_STATUS,
            KIND_BANK_STATUS,
            &records::bank_status(),
        );
    }
    wait_drained(&mut runner, &validator, &new);
    assert_eq!(wait_recs(&mut runner, 3).len(), 3);
    let served = detached.elapsed();
    assert!(
        served < GRACE,
        "generation 2 took {served:?}: the old runner's grace may be over"
    );
    assert!(
        held.try_exit().is_none(),
        "the old runner ended before the grace"
    );
    assert_eq!(seq(&markers, "destroy_entered"), None);

    assert_eq!(held.wait_exit(), EXIT_DETACHED);
    let elapsed = detached.elapsed();
    assert!(
        elapsed >= GRACE - Duration::from_millis(100) && elapsed < GRACE * 5,
        "watchdog after {elapsed:?}"
    );
    assert_eq!(
        seq(&markers, "destroy_entered"),
        None,
        "destroy after a hard exit"
    );
    // Nothing more was written: the held call's bytes and no exit line.
    let tail = String::from_utf8_lossy(&raw.drain()).into_owned();
    assert!(!tail.contains("mev-runner: exiting with"), "{tail}");
    drop(raw);

    // Generation 2 was never affected.
    assert_heartbeat_advances(&new, "serving generation 2");
    assert_eq!(terminate_cleanly(&mut runner, &mut peer, 2), 0);
    let stats = runner.line_starting("mev-runner stats:");
    assert!(stats.contains("accepted=3 "), "{stats}");
}
