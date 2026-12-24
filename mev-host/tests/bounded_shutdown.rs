//! Shutdown with a deadline (design 25.7), on the real service threads:
//! `Host::shutdown` returns within the 2 s deadline plus a margin whatever
//! holds a session and whichever service thread is stuck. It logs one error
//! per pinned generation and one per thread it detached, and the one final
//! `mev-feed` datapoint, which the join emits, says whether it is incomplete,
//! by how many pins and detached threads and how long it took, all as of when
//! it was emitted. A teardown that overran is warned about once.
//!
//! One test only: it installs the process's logger and reads what was logged,
//! the datapoint as the metrics agent formats it included.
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
    mev_api::wire::{BankEventKind, BankStatus},
    mev_host::{Host, StatusSource, monotonic_ns},
    std::{
        cell::RefCell,
        fs::File,
        io::Write,
        os::unix::fs::MetadataExt,
        path::{Path, PathBuf},
        sync::{
            Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak,
            atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
            mpsc,
        },
        thread,
        time::{Duration, Instant},
    },
};

const DEADLINE_OF_SHUTDOWN: Duration = Duration::from_secs(2);
/// The deadline of 2 s inside the 2.5 s the join may take.
const JOIN_BOUND: Duration = Duration::from_millis(2_500);

const DATAPOINT: &str = "datapoint: mev-feed ";
const PINNED: &str = "shutdown deadline passed";
const DETACHED: &str = "not finished at the deadline";
const OVERRUN: &str = "mev host: shutdown overran its 2 s deadline: shutdown_elapsed_ns=";
const DEADLINE_NS: i64 = 2_000_000_000;

/// The shutdown errors, the overrun warnings and the `mev-feed` datapoints
/// this process logged, in the order they were logged. Info is enabled so
/// that the datapoints are submitted at all.
struct Captured(Mutex<Vec<String>>);

static CAPTURED: Captured = Captured(Mutex::new(Vec::new()));

/// A tap the logger leaves when it is next given a detached-thread error,
/// before it returns to the join that is logging it.
static LEFT_AT_DETACH: Mutex<Option<HeldTap>> = Mutex::new(None);

fn left_at_detach() -> MutexGuard<'static, Option<HeldTap>> {
    LEFT_AT_DETACH
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

impl log::Log for Captured {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Info
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = record.args().to_string();
        let shutdown_error = record.level() == log::Level::Error
            && (line.contains(PINNED) || line.contains(DETACHED));
        let overrun = record.level() == log::Level::Warn && line.starts_with(OVERRUN);
        if shutdown_error && line.contains(DETACHED) {
            // Waits for the publisher to have recorded its tap and returned.
            let held = left_at_detach().take();
            if let Some(held) = held {
                held.release();
            }
        }
        if shutdown_error || overrun || line.starts_with(DATAPOINT) {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(line);
        }
    }

    fn flush(&self) {}
}

/// What was logged since the last call.
fn take_logged() -> Vec<String> {
    // The metrics agent logs a datapoint on its own thread.
    solana_metrics::flush();
    let mut lines = CAPTURED.0.lock().unwrap_or_else(PoisonError::into_inner);
    std::mem::take(&mut *lines)
}

/// The error for a generation pinned by one session reference.
fn one_session_pin(generation: u64) -> String {
    format!(
        "mev host: shutdown deadline passed with generation {generation} still pinned: pins=1 \
         session=1 superseded_filter=0 current_filter=0 mapping=0 r_retained=true"
    )
}

/// The error for a thread detached at the deadline.
fn detached(thread: &str, pins: i64) -> String {
    format!(
        "mev host: shutdown: thread {thread} not finished at the deadline, detached; pins={pins}"
    )
}

/// A publisher thread suspended inside a tap. It leaves the tap when
/// released, when this is dropped, or after [`DEADLINE`].
struct HeldTap {
    release: mpsc::Sender<()>,
    thread: thread::JoinHandle<()>,
}

impl HeldTap {
    fn new(host: &Arc<Host>) -> Self {
        let (reached, arrived) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let host = Arc::clone(host);
        let thread = thread::spawn(move || {
            let mut publisher = host.publisher();
            let tap = publisher.tap().expect("an attached session");
            reached.send(()).unwrap();
            let _ = released.recv_timeout(DEADLINE);
            drop(tap);
        });
        arrived.recv_timeout(DEADLINE).expect("inside the tap");
        Self { release, thread }
    }

    fn release(self) {
        self.release.send(()).unwrap();
        self.thread.join().unwrap();
    }
}

/// Holds the first thread to pass once armed, until released or for
/// [`DEADLINE`].
#[derive(Default)]
struct Stall {
    state: Mutex<StallState>,
    changed: Condvar,
}

#[derive(Default)]
struct StallState {
    armed: bool,
    entered: bool,
    released: bool,
}

impl Stall {
    fn state(&self) -> MutexGuard<'_, StallState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn arm(&self) {
        self.state().armed = true;
    }

    fn pass(&self) {
        let mut state = self.state();
        if !state.armed {
            return;
        }
        state.armed = false;
        state.entered = true;
        drop(
            self.changed
                .wait_timeout_while(state, DEADLINE, |state| !state.released),
        );
    }

    fn wait_entered(&self) {
        wait_until("a thread to be stuck", || self.state().entered);
    }

    fn release(&self) {
        self.state().released = true;
        self.changed.notify_all();
    }
}

/// `Host::shutdown` on a helper thread. The receiver yields when it
/// returned.
fn shut_down(host: &Arc<Host>) -> mpsc::Receiver<Instant> {
    let (done, joined) = mpsc::channel();
    let host = Arc::clone(host);
    thread::spawn(move || {
        host.shutdown();
        let _ = done.send(Instant::now());
    });
    joined
}

/// [`shut_down`], waited for: the time it took, which must be within the
/// bound.
fn timed_shutdown(host: &Arc<Host>) -> Duration {
    let requested = Instant::now();
    let returned = shut_down(host)
        .recv_timeout(DEADLINE)
        .expect("shutdown returns");
    let took = returned - requested;
    assert!(took < JOIN_BOUND, "{took:?}");
    took
}

/// What a run logged and what its one datapoint, the final one, says.
struct Report {
    /// `shutdown_incomplete`, `shutdown_outstanding_pins` and
    /// `shutdown_detached_threads`.
    sample: (bool, i64, i64),
    /// `shutdown_elapsed_ns`.
    elapsed_ns: i64,
    pinned: Vec<String>,
    detached: Vec<String>,
    overruns: Vec<String>,
    /// Errors logged before the datapoint.
    errors_first: usize,
    /// Every line logged before the datapoint, in order.
    before_datapoint: Vec<String>,
}

/// The datapoint as logged carries the same values as the one the host kept
/// for tests.
fn final_report(host: &Host) -> Report {
    let samples = host.feed_samples();
    assert_eq!(samples.len(), 1, "the final datapoint only: {samples:?}");
    let incomplete = samples[0].shutdown_incomplete;
    let pins = samples[0].shutdown_outstanding_pins;
    let threads = samples[0].shutdown_detached_threads;
    let elapsed_ns = samples[0].shutdown_elapsed_ns;
    assert!(elapsed_ns > 0, "{samples:?}");

    let logged = take_logged();
    let is_datapoint = |line: &&String| line.starts_with(DATAPOINT);
    let datapoints: Vec<_> = logged.iter().filter(is_datapoint).collect();
    assert_eq!(datapoints.len(), 1, "{logged:?}");
    let field = |name: &str| {
        datapoints[0]
            .split(' ')
            .find_map(|part| part.strip_prefix(name)?.strip_prefix('='))
    };
    assert_eq!(
        field("shutdown_incomplete"),
        Some(incomplete.to_string().as_str()),
        "{datapoints:?}"
    );
    assert_eq!(
        field("shutdown_outstanding_pins"),
        Some(format!("{pins}i").as_str()),
        "{datapoints:?}"
    );
    assert_eq!(
        field("shutdown_detached_threads"),
        Some(format!("{threads}i").as_str()),
        "{datapoints:?}"
    );
    assert_eq!(
        field("shutdown_elapsed_ns"),
        Some(format!("{elapsed_ns}i").as_str()),
        "{datapoints:?}"
    );
    assert_eq!(incomplete, pins > 0 || threads > 0, "{datapoints:?}");
    let lines = |part: &str| -> Vec<String> {
        logged
            .iter()
            .filter(|line| !line.starts_with(DATAPOINT) && line.contains(part))
            .cloned()
            .collect()
    };
    let detached_lines = lines(DETACHED);
    assert_eq!(detached_lines.len() as i64, threads, "{logged:?}");
    Report {
        sample: (incomplete, pins, threads),
        elapsed_ns,
        pinned: lines(PINNED),
        detached: detached_lines,
        overruns: lines(OVERRUN),
        errors_first: logged
            .iter()
            .take_while(|line| !line.starts_with(DATAPOINT))
            .filter(|line| !line.starts_with(OVERRUN))
            .count(),
        before_datapoint: logged
            .iter()
            .take_while(|line| !line.starts_with(DATAPOINT))
            .cloned()
            .collect(),
    }
}

impl Report {
    fn assert_errors_came_first(&self) {
        assert_eq!(
            self.errors_first,
            self.pinned.len() + self.detached.len(),
            "every error before the datapoint"
        );
    }

    /// The final datapoint was taken past the deadline, and the one warning
    /// carries its figure.
    fn assert_late(&self) {
        assert!(self.elapsed_ns > DEADLINE_NS, "{}", self.elapsed_ns);
        assert_eq!(self.overruns, [format!("{OVERRUN}{}", self.elapsed_ns)]);
    }

    fn assert_in_time(&self) {
        assert!(self.elapsed_ns <= DEADLINE_NS, "{}", self.elapsed_ns);
        assert_eq!(self.overruns, Vec::<String>::new());
    }

    /// Incomplete with `pins` outstanding. `mevSession` gives up on them at
    /// the same deadline as the join waiting for it, so it may or may not
    /// have exited when the join looks; no other thread is detached.
    fn assert_pinned(&self, pins: i64) {
        assert_eq!((self.sample.0, self.sample.1), (true, pins));
        if self.sample.2 > 0 {
            assert_eq!(self.detached, [detached("mevSession", pins)]);
        }
    }
}

/// Two generations whose taps are never left: the join returns anyway, with
/// an error for each and their sum in the datapoint.
fn pins_held_past_the_deadline() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    host.capture_feed_samples();
    let first = attach(&host, &dir.socket());
    let old = HeldTap::new(&host);
    let second = attach(&host, &dir.socket());
    wait_until("the replaced session to be kept", || {
        host.status().retired_sessions == 1
    });
    let live = HeldTap::new(&host);

    let took = timed_shutdown(&host);
    assert!(took >= DEADLINE_OF_SHUTDOWN, "{took:?}");

    let report = final_report(&host);
    report.assert_pinned(2);
    assert_eq!(
        report.pinned,
        [
            one_session_pin(first.generation),
            one_session_pin(second.generation)
        ]
    );
    report.assert_errors_came_first();
    report.assert_late();
    assert_eq!(host.status().retired_sessions, 2);
    // Leaving the taps afterwards is harmless.
    old.release();
    live.release();
    drop((first, second));
}

/// Two generations pinned, one released shortly before the deadline: the
/// deadline is not started again, and only the other is reported.
fn a_release_before_the_deadline_does_not_restart_it() {
    let dir = TestDir::new();
    let host = start(config(&dir));
    host.capture_feed_samples();
    let first = attach(&host, &dir.socket());
    let old = HeldTap::new(&host);
    let second = attach(&host, &dir.socket());
    wait_until("the replaced session to be kept", || {
        host.status().retired_sessions == 1
    });
    let live = HeldTap::new(&host);

    let requested = Instant::now();
    let joined = shut_down(&host);
    wait_until("both sessions to be kept", || {
        host.status().retired_sessions == 2
    });
    thread::sleep(Duration::from_millis(1_500).saturating_sub(requested.elapsed()));
    old.release();
    let returned = joined
        .recv_timeout(DEADLINE)
        .expect("shutdown returns with one tap still held");
    let took = returned - requested;
    assert!(took < JOIN_BOUND, "{took:?}");

    let report = final_report(&host);
    report.assert_pinned(1);
    assert_eq!(report.pinned, [one_session_pin(second.generation)]);
    report.assert_errors_came_first();
    report.assert_late();
    live.release();
    drop((first, second));
}

/// A tap left while shutdown is waiting for it, the second time just before
/// the deadline: nothing is given up, and the whole 2 s were there to use.
fn a_pin_released_within_the_deadline(after: Duration) {
    let dir = TestDir::new();
    let host = start(config(&dir));
    host.capture_feed_samples();
    let runner = attach(&host, &dir.socket());
    let held = HeldTap::new(&host);

    let requested = Instant::now();
    let joined = shut_down(&host);
    wait_until("the session to be kept", || {
        host.status().retired_sessions == 1
    });
    thread::sleep(after.saturating_sub(requested.elapsed()));
    held.release();
    joined.recv_timeout(DEADLINE).expect("shutdown returns");

    let report = final_report(&host);
    assert_eq!(report.sample, (false, 0, 0), "released after {after:?}");
    assert_eq!(report.pinned, Vec::<String>::new());
    assert_eq!(report.detached, Vec::<String>::new());
    report.assert_in_time();
    assert_eq!(host.status().retired_sessions, 0);
    drop(runner);
}

/// A bank event that holds the only pin past the deadline and records its tap
/// at 2.08 s, with the first join at 2.25 s. `mevSession` has given up on it,
/// logged it and exited by then; the sample is of the later moment: nothing
/// outstanding, nothing detached, and the tap in it. R stays all the same.
fn a_pin_released_after_the_deadline_and_before_the_join(spin: bool) {
    let dir = TestDir::new();
    let mut config = config(&dir);
    config.status_spin = spin;
    let host = start(config);
    host.capture_feed_samples();
    let runner = attach(&host, &dir.socket());
    let r = File::from(runner.r_fd.try_clone().unwrap());
    let blocks = r.metadata().unwrap().blocks();

    let (reached, arrived) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let released = Mutex::new(released);
    let publishing = Arc::clone(&host);
    let event = thread::spawn(move || {
        let mut publisher = publishing.publisher();
        publisher.set_charge_hook(move || {
            let _ = reached.send(());
            let released = released.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = released.recv_timeout(DEADLINE);
        });
        publisher.bank_event(BankEventKind::Frozen, 20, 21, 19, 18);
    });
    arrived.recv_timeout(DEADLINE).expect("inside the event");

    let requested = Instant::now();
    host.request_shutdown();
    thread::sleep(Duration::from_millis(2_080).saturating_sub(requested.elapsed()));
    release.send(()).unwrap();
    event.join().unwrap();
    thread::sleep(Duration::from_millis(2_250).saturating_sub(requested.elapsed()));
    assert!(
        host.feed_samples().is_empty(),
        "no final sample before a join"
    );
    host.join();

    let report = final_report(&host);
    assert_eq!(report.sample, (false, 0, 0), "spin {spin}");
    assert_eq!(report.pinned, [one_session_pin(runner.generation)]);
    report.assert_errors_came_first();
    report.assert_late();
    assert_eq!(host.feed_samples()[0].taps, 1, "spin {spin}");
    assert_eq!(host.status().retired_sessions, 1, "kept for good");
    drop(runner);
    assert_eq!(r.metadata().unwrap().blocks(), blocks, "never released");
}

/// The only pin is let go while the join logs the thread it detached:
/// `mevStatus`, stuck in its clock and holding no session. The errors say what
/// was held when they were made, one pin. The sample is counted after them, so
/// it has no pin and has the tap; it is incomplete for the detached thread
/// alone. The warning comes between the errors and the sample.
fn a_pin_released_while_the_detached_thread_is_logged(spin: bool) {
    let dir = TestDir::new();
    let clock_stall = Arc::new(Stall::default());
    let mut config = config(&dir);
    config.status_spin = spin;
    let stall = Arc::clone(&clock_stall);
    config.status_clock = Some(Arc::new(move || {
        stall.pass();
        monotonic_ns()
    }));
    let host = start(config);
    host.capture_feed_samples();
    let runner = attach(&host, &dir.socket());
    let held = HeldTap::new(&host);
    clock_stall.arm();
    clock_stall.wait_entered();
    *left_at_detach() = Some(held);

    timed_shutdown(&host);
    assert!(left_at_detach().is_none(), "spin {spin}: the tap was left");

    let report = final_report(&host);
    // `mevSession` may be detached too: it gives up on the pin at the same
    // deadline.
    let threads = report.sample.2;
    assert!((1..=2).contains(&threads), "spin {spin}: {threads}");
    assert_eq!(report.sample, (true, 0, threads), "spin {spin}");
    assert_eq!(report.pinned, [one_session_pin(runner.generation)]);
    assert!(
        report.detached.contains(&detached("mevStatus", 1)),
        "{:?}",
        report.detached
    );
    for line in &report.detached {
        assert!(
            *line == detached("mevStatus", 1) || *line == detached("mevSession", 1),
            "spin {spin}: {line}"
        );
    }
    assert_eq!(host.feed_samples()[0].taps, 1, "spin {spin}");
    report.assert_errors_came_first();
    report.assert_late();
    let (warning, errors) = report.before_datapoint.split_last().unwrap();
    assert!(warning.starts_with(OVERRUN), "spin {spin}: {warning}");
    assert_eq!(errors.len(), report.pinned.len() + report.detached.len());

    clock_stall.release();
    wait_until("the detached threads to exit", || {
        Arc::strong_count(&host) == 1
    });
    assert_eq!(host.feed_samples().len(), 1, "spin {spin}: no second one");
    drop(runner);
}

/// Service threads stuck in a callback of the host: `mevStatus` in its clock,
/// `mevSession` in the identity source while it prepares a Welcome. Both are
/// detached by name, one datapoint is emitted, and nothing more when they
/// resume. Two joins at once do all of that once between them, and neither
/// returns early. With a session attached and a tap held, the stuck `mevSession`
/// cannot count it: the join does, and R stays after the tap is left.
fn stuck_callbacks(spin: bool, clock: bool, identity: bool, pinned: bool) {
    let case = format!("spin {spin}, clock {clock}, identity {identity}, pinned {pinned}");
    let dir = TestDir::new();
    let clock_stall = Arc::new(Stall::default());
    let identity_stall = Arc::new(Stall::default());
    let mut config = config(&dir);
    config.status_spin = spin;
    let stall = Arc::clone(&clock_stall);
    config.status_clock = Some(Arc::new(move || {
        stall.pass();
        monotonic_ns()
    }));
    let stall = Arc::clone(&identity_stall);
    config.identity = Arc::new(move || {
        stall.pass();
        [7; 32]
    });
    let host = start(config);
    host.capture_feed_samples();
    let runner = pinned.then(|| attach(&host, &dir.socket()));
    let held = pinned.then(|| HeldTap::new(&host));
    let r = runner
        .as_ref()
        .map(|runner| File::from(runner.r_fd.try_clone().unwrap()));
    let blocks = r.as_ref().map(|r| r.metadata().unwrap().blocks());
    if clock {
        clock_stall.arm();
        clock_stall.wait_entered();
    }
    let candidate = identity.then(|| {
        identity_stall.arm();
        let mut stream = connect(&dir.socket());
        stream.write_all(&hello_frame()).unwrap();
        identity_stall.wait_entered();
        stream
    });

    let requested = Instant::now();
    let joins = [shut_down(&host), shut_down(&host)];
    for joined in joins {
        let returned = joined.recv_timeout(DEADLINE).expect("shutdown returns");
        let took = returned - requested;
        assert!(
            took >= DEADLINE_OF_SHUTDOWN && took < JOIN_BOUND,
            "{case}: {took:?}"
        );
    }

    let pins = i64::from(pinned);
    let report = final_report(&host);
    let stuck_threads = i64::from(clock) + i64::from(identity);
    assert_eq!(report.sample, (true, pins, stuck_threads), "{case}");
    report.assert_late();
    let expected: Vec<_> = runner
        .iter()
        .map(|runner| one_session_pin(runner.generation))
        .collect();
    assert_eq!(report.pinned, expected, "{case}");
    // Only the stuck ones: neither service thread waits for the other.
    let mut named = report.detached.clone();
    named.sort();
    let stuck: Vec<_> = [(identity, "mevSession"), (clock, "mevStatus")]
        .into_iter()
        .filter(|(is_stuck, _)| *is_stuck)
        .map(|(_, name)| detached(name, pins))
        .collect();
    assert_eq!(named, stuck, "{case}: each once");
    report.assert_errors_came_first();

    // The tap is left before the stuck threads run again.
    if let Some(held) = held {
        held.release();
    }
    clock_stall.release();
    identity_stall.release();
    wait_until("the detached threads to exit", || {
        Arc::strong_count(&host) == 1
    });
    assert_eq!(host.feed_samples().len(), 1, "{case}: no second one");
    assert_eq!(take_logged(), Vec::<String>::new(), "{case}");
    drop((candidate, runner));
    assert_eq!(
        r.map(|r| r.metadata().unwrap().blocks()),
        blocks,
        "{case}: the pinned R is never released"
    );
}

/// Plants, on the thread that calls it, a thread-local whose destructor is
/// held by `tail`.
struct Plant {
    tail: Arc<Stall>,
    /// The `/proc` directory of that thread.
    task: Arc<OnceLock<PathBuf>>,
}

struct Tail(Arc<Stall>);

impl Drop for Tail {
    fn drop(&mut self) {
        self.0.pass();
    }
}

thread_local! {
    static TAIL: RefCell<Option<Tail>> = const { RefCell::new(None) };
}

impl StatusSource for Plant {
    fn bank_status(&self) -> Option<BankStatus> {
        TAIL.with(|tail| {
            tail.borrow_mut()
                .get_or_insert_with(|| Tail(Arc::clone(&self.tail)));
        });
        self.task.get_or_init(|| {
            let task = std::fs::read_link("/proc/thread-self").unwrap();
            Path::new("/proc").join(task)
        });
        None
    }
}

/// `mevStatus` has done all its work and is held in a thread-local
/// destructor: it has not exited. A join waiting at the deadline detaches it,
/// and the sample says so. If it is let go at 2.252 s and the join comes only
/// afterwards, the thread is joined and the sample is complete, however late.
fn a_thread_stuck_in_a_thread_local_destructor(spin: bool, let_go: bool) {
    let case = format!("spin {spin}, let go {let_go}");
    let dir = TestDir::new();
    let mut config = config(&dir);
    config.status_spin = spin;
    let host = start(config);
    host.capture_feed_samples();
    let runner = attach(&host, &dir.socket());
    let tail = Arc::new(Stall::default());
    tail.arm();
    let task = Arc::new(OnceLock::new());
    host.set_status_source(Some(Arc::new(Plant {
        tail: Arc::clone(&tail),
        task: Arc::clone(&task),
    })));
    wait_until("the status source to be called", || task.get().is_some());
    let task: &PathBuf = task.get().unwrap();

    if let_go {
        let requested = Instant::now();
        host.request_shutdown();
        tail.wait_entered();
        thread::sleep(Duration::from_millis(2_252).saturating_sub(requested.elapsed()));
        assert!(host.feed_samples().is_empty(), "{case}: no join yet");
        assert!(task.exists(), "{case}: still held");
        tail.release();
        wait_until("mevStatus to exit", || !task.exists());
        host.join();
    } else {
        let took = timed_shutdown(&host);
        assert!(took >= DEADLINE_OF_SHUTDOWN, "{case}: {took:?}");
        tail.wait_entered();
    }

    let report = final_report(&host);
    let stuck = if let_go {
        Vec::new()
    } else {
        vec![detached("mevStatus", 0)]
    };
    assert_eq!(report.sample, (!let_go, 0, i64::from(!let_go)), "{case}");
    assert_eq!(report.pinned, Vec::<String>::new());
    assert_eq!(report.detached, stuck, "{case}");
    report.assert_errors_came_first();
    report.assert_late();
    tail.release();
    host.join();
    assert_eq!(host.feed_samples().len(), 1, "{case}: no second one");
    assert_eq!(take_logged(), Vec::<String>::new(), "{case}");
    drop(runner);
}

/// Periodic datapoints say nothing about a teardown. A request to stop ends
/// both threads at once, and a join long after the deadline then finds
/// nothing to give up on: no error, and a complete final datapoint, which
/// says how late it is, with the one warning. A second join adds nothing.
fn a_join_long_after_a_clean_stop_is_complete_but_late() {
    let dir = TestDir::new();
    let mut config = config(&dir);
    config.timing.metrics_period_ns = 10_000_000;
    let host = start(config);
    host.capture_feed_samples();
    wait_until("periodic datapoints", || host.feed_samples().len() >= 3);

    let requested = Instant::now();
    host.request_shutdown();
    wait_until("both threads to exit", || Arc::strong_count(&host) == 1);
    thread::sleep(Duration::from_millis(2_100).saturating_sub(requested.elapsed()));
    let before = host.feed_samples();
    assert!(before.len() >= 3);
    for sample in &before {
        assert_eq!(
            (
                sample.shutdown_incomplete,
                sample.shutdown_outstanding_pins,
                sample.shutdown_detached_threads,
                sample.shutdown_elapsed_ns
            ),
            (false, 0, 0, 0)
        );
    }
    host.join();

    let samples = host.feed_samples();
    assert_eq!(samples.len(), before.len() + 1);
    let last = samples.last().unwrap();
    assert_eq!(
        (
            last.shutdown_incomplete,
            last.shutdown_outstanding_pins,
            last.shutdown_detached_threads
        ),
        (false, 0, 0)
    );
    assert!(last.shutdown_elapsed_ns > DEADLINE_NS, "{last:?}");
    let logged = take_logged();
    let others: Vec<_> = logged
        .iter()
        .filter(|line| !line.starts_with(DATAPOINT))
        .collect();
    assert_eq!(
        others,
        [&format!("{OVERRUN}{}", last.shutdown_elapsed_ns)],
        "{logged:?}"
    );
    host.join();
    assert_eq!(host.feed_samples(), samples);
    assert_eq!(take_logged(), Vec::<String>::new());
}

/// With `mevStatus` stuck, `mevSession` sees the replay exit flag and stops,
/// and the deadline counts from then, not from a join that comes later.
fn the_session_thread_sees_the_exit_flag_too() {
    let dir = TestDir::new();
    let clock_stall = Arc::new(Stall::default());
    let mut config = config(&dir);
    let stall = Arc::clone(&clock_stall);
    config.status_clock = Some(Arc::new(move || {
        stall.pass();
        monotonic_ns()
    }));
    let exit = Arc::new(AtomicBool::new(false));
    config.exit = Some(Arc::clone(&exit));
    let host = start(config);
    host.capture_feed_samples();
    clock_stall.arm();
    clock_stall.wait_entered();

    let raised = Instant::now();
    exit.store(true, SeqCst);
    wait_until("mevSession to stop", || !dir.socket().exists());
    thread::sleep(Duration::from_millis(1_000).saturating_sub(raised.elapsed()));
    timed_shutdown(&host);
    let took = raised.elapsed();
    assert!(
        took >= DEADLINE_OF_SHUTDOWN && took < JOIN_BOUND,
        "{took:?}"
    );

    let report = final_report(&host);
    assert_eq!(report.sample, (true, 0, 1));
    assert_eq!(report.detached, [detached("mevStatus", 0)]);
    report.assert_late();
    clock_stall.release();
    wait_until("mevStatus to exit", || Arc::strong_count(&host) == 1);
}

/// A source whose destructor calls back into the host's source slot.
struct Reentrant {
    host: Weak<Host>,
    dropped: Arc<AtomicUsize>,
}

impl StatusSource for Reentrant {
    fn bank_status(&self) -> Option<BankStatus> {
        None
    }
}

impl Drop for Reentrant {
    fn drop(&mut self) {
        if let Some(host) = self.host.upgrade() {
            host.set_status_source(None);
        }
        self.dropped.fetch_add(1, SeqCst);
    }
}

/// A replaced source, and one offered after the slot was closed, are dropped
/// with no lock held.
fn a_status_source_is_dropped_outside_the_slot() {
    let dir = TestDir::new();
    let host = Host::new(config(&dir)).unwrap();
    let dropped = Arc::new(AtomicUsize::new(0));
    let (done, finished) = mpsc::channel();
    let count = Arc::clone(&dropped);
    thread::spawn(move || {
        let source = || {
            Some(Arc::new(Reentrant {
                host: Arc::downgrade(&host),
                dropped: Arc::clone(&count),
            }) as Arc<dyn StatusSource>)
        };
        host.set_status_source(source());
        host.set_status_source(None);
        host.close_status_source();
        host.set_status_source(source());
        let _ = done.send(());
    });
    finished.recv_timeout(DEADLINE).expect("no deadlock");
    assert_eq!(dropped.load(SeqCst), 2);
}

#[test]
fn shutdown_gives_up_at_the_deadline_and_says_so() {
    log::set_logger(&CAPTURED).unwrap();
    log::set_max_level(log::LevelFilter::Info);
    a_status_source_is_dropped_outside_the_slot();
    a_pin_released_within_the_deadline(Duration::ZERO);
    a_pin_released_within_the_deadline(Duration::from_millis(1_950));
    pins_held_past_the_deadline();
    a_release_before_the_deadline_does_not_restart_it();
    a_join_long_after_a_clean_stop_is_complete_but_late();
    the_session_thread_sees_the_exit_flag_too();
    for spin in [false, true] {
        a_pin_released_after_the_deadline_and_before_the_join(spin);
        a_pin_released_while_the_detached_thread_is_logged(spin);
        // `mevStatus` alone, no session.
        stuck_callbacks(spin, true, false, false);
        // `mevSession`, with a session attached and pinned.
        stuck_callbacks(spin, false, true, true);
        // Both, no session.
        stuck_callbacks(spin, true, true, false);
        a_thread_stuck_in_a_thread_local_destructor(spin, false);
        a_thread_stuck_in_a_thread_local_destructor(spin, true);
    }
}
