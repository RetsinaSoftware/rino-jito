//! The host's operator log as an operator gets it: real hosts with real
//! runners in a process of their own, the validator's own logger setup
//! (`agave_logger::setup_with_default_filter`), and its stderr read back.
//!
//! - Under the default filter (`RUST_LOG` unset) the attach, end, `mlock`,
//!   BAM, release and shutdown lines are all there, under one target. The
//!   recurring ones stop at their limit, each kind on its own, while the
//!   counters have every event. The closing of admission and the end at a
//!   shutdown are not lost to a flood of other lines, and what was left out
//!   is reported once at the end.
//! - The documented filter turns the metrics off and leaves the log on.
//! - A session ended for a budget has the cause and its figures in its line.
//! - Lines the filter hides use no room and are not reported as left out.
//!
//! The 60 s of the limits are not waited for here: the rolling window and
//! its boundaries are unit tests of `src/operator_log.rs`.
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
    arc_swap::ArcSwap,
    common::*,
    mev_api::{
        control::{DetachReason, RejectCode},
        layout::RING_EVENTS,
        wire::KIND_SUBSCRIPTION_ACTIVE,
    },
    mev_host::{ExcludedUrl, Host, HostConfig, Publisher},
    nix::libc,
    std::{process::Command, sync::Arc, thread, time::Duration},
};

/// The case the re-executed child runs.
const CASE_ENV: &str = "MEV_HOST_OPERATOR_LOG_CASE";
const LIMITS: &str = "limits";
const ONE_SESSION: &str = "one session";
const FILTERED: &str = "filtered";
const BUDGET: &str = "budget";
const BARRIER: &str = "barrier";
/// Printed by the child if its `mlock` is allowed whatever the limit.
const MLOCK_ALLOWED: &str = "UNSUPPORTED on this host: mlock is not refused at a limit of 0";

const TARGET: &str = "solana_mev_host";
/// Attaches of the first host: more than the limits of 20.
const ATTACHES: u64 = 25;
/// Lines about ends of one reason.
const ENDS_OF_ONE_REASON: u64 = 13;
/// `max_unreleased_sessions` of the fourth host: one more than the lines
/// there are about refused releases.
const UNRELEASED_LIMIT: u64 = 5;
/// BAM refusals, and then refused releases, of the third: more than 4.
const REPEATS: u64 = 6;
/// `detaches` index of a Goodbye.
const GOODBYE: usize = 7;

fn index_of(reason: DetachReason) -> usize {
    usize::try_from(reason.to_wire()).unwrap()
}

// ---- the child ----

/// Soft `RLIMIT_MEMLOCK` of 0, so that the best-effort `mlock` of V and of
/// every R is refused, as on a validator started with a low limit. A process
/// may always lower its own.
fn forbid_mlock() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is writable, and only read by the second call.
    let lowered = unsafe {
        libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut limit) == 0 && {
            limit.rlim_cur = 0;
            libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const limit) == 0
        }
    };
    assert!(lowered, "{}", std::io::Error::last_os_error());
}

/// [`config`] with no pause between two attaches.
fn eager_config(dir: &TestDir) -> HostConfig {
    let mut config = config(dir);
    config.timing.attach_interval_ns = 1;
    config.timing.attach_backoff_max_ns = 1;
    config
}

fn nothing_retired(host: &Host) {
    wait_until("the replaced session to be released", || {
        host.status().retired_sessions == 0
    });
}

/// 25 generations, each replacing the one before. The last is still pinned
/// by a tap when the shutdown gives up on it, long after the attach and end
/// lines have reached their limits.
fn reconnect_and_overrun() {
    let dir = TestDir::new();
    let host = start(eager_config(&dir));
    let mut runner = attach(&host, &dir.socket());
    if host.status().session_mlock_errno.is_none() {
        eprintln!("{MLOCK_ALLOWED}");
    }
    for _ in 1..ATTACHES {
        let next = attach(&host, &dir.socket());
        assert_eq!(runner.detach_reason(), Some(DetachReason::Replaced));
        nothing_retired(&host);
        runner = next;
    }
    assert_eq!(runner.generation, ATTACHES);

    let mut publisher = host.publisher();
    let tap = publisher.tap().expect("an attached session");
    thread::scope(|scope| {
        scope.spawn(|| host.shutdown());
    });
    drop(tap);
    // Adds nothing.
    host.join();

    let totals = host.status().totals;
    assert_eq!(totals.attaches, ATTACHES);
    let mut detaches = [0; 8];
    detaches[index_of(DetachReason::Replaced)] = ATTACHES - 1;
    detaches[index_of(DetachReason::Shutdown)] = 1;
    assert_eq!(totals.detaches, detaches);
}

/// One session that says Goodbye and one that is there at the shutdown.
fn two_sessions() {
    let dir = TestDir::new();
    let host = start(eager_config(&dir));
    let mut first = attach(&host, &dir.socket());
    first.goodbye();
    wait_until("goodbye", || !host.status().attached);
    nothing_retired(&host);
    let second = attach(&host, &dir.socket());
    host.shutdown();
    drop((first, second));
    let totals = host.status().totals;
    assert_eq!(totals.attaches, 2);
    let mut detaches = [0; 8];
    detaches[GOODBYE] = 1;
    detaches[index_of(DetachReason::Shutdown)] = 1;
    assert_eq!(totals.detaches, detaches);
}

/// Six times a runner is refused because the BAM URL is set and the next one
/// is attached once it is cleared; then six retired sessions whose memory is
/// not released (the host's test hook reports the refusal in the kernel's
/// place).
fn bam_refusals_and_refused_releases() {
    let dir = TestDir::new();
    let url = Arc::new(ArcSwap::from_pointee(None::<String>));
    let mut config = eager_config(&dir);
    config.excluded_url = Some(Arc::clone(&url) as ExcludedUrl);
    config.max_unreleased_sessions = 10;
    let host = start(config);
    let mut live = None;
    for _ in 0..REPEATS {
        url.store(Arc::new(Some("http://bam.example:50055".to_string())));
        let mut refused = greet(&dir.socket()).runner();
        refused.control.announce_ready();
        assert_eq!(refused.detach_reason(), Some(DetachReason::Administrative));
        url.store(Arc::new(None));
        live = Some(attach(&host, &dir.socket()));
        nothing_retired(&host);
    }
    // The refused candidates and the replaced sessions.
    wait_until("every earlier R to be released", || {
        host.status().released_sessions == 2 * REPEATS - 1
    });
    host.fail_next_releases(u32::try_from(REPEATS).unwrap(), libc::EOPNOTSUPP);
    for unreleased in 1..=REPEATS {
        live = Some(attach(&host, &dir.socket()));
        wait_until("a refused release", || {
            host.status().unreleased_sessions == unreleased
        });
    }
    host.shutdown();
    // Reports nothing again.
    host.join();
    drop(live);
    let status = host.status();
    assert_eq!(status.totals.attaches, 2 * REPEATS);
    assert_eq!(status.unreleased_sessions, REPEATS);
}

/// The fifth refused release closes admission after the four lines there are
/// about such refusals. The next runners are refused, and the release of the
/// last session fails as well.
fn admission_closes() {
    let dir = TestDir::new();
    let mut config = eager_config(&dir);
    config.max_unreleased_sessions = u32::try_from(UNRELEASED_LIMIT).unwrap();
    let host = start(config);
    host.fail_next_releases(
        u32::try_from(UNRELEASED_LIMIT + 1).unwrap(),
        libc::EOPNOTSUPP,
    );
    let mut live = attach(&host, &dir.socket());
    for unreleased in 1..=UNRELEASED_LIMIT {
        live = attach(&host, &dir.socket());
        wait_until("a refused release", || {
            host.status().unreleased_sessions == unreleased
        });
    }
    for _ in 0..2 {
        assert_eq!(
            greet(&dir.socket()).reject_code(),
            Some(RejectCode::ResourceFailure)
        );
    }
    let status = host.status();
    assert!(status.attached);
    assert_eq!(status.generation, live.generation);
    assert_eq!(status.totals.attaches, UNRELEASED_LIMIT + 1);
    host.shutdown();
    host.join();
    assert_eq!(host.status().unreleased_sessions, UNRELEASED_LIMIT + 1);
}

/// More attaches and ends than the limits, and a BAM refusal, with the log
/// filtered out; then one of each with the filter lifted.
fn events_before_and_after_the_filter_is_lifted() {
    agave_logger::setup_with("solana=info,solana_mev_host=off");
    let dir = TestDir::new();
    let url = Arc::new(ArcSwap::from_pointee(None::<String>));
    let mut config = eager_config(&dir);
    config.excluded_url = Some(Arc::clone(&url) as ExcludedUrl);
    let host = start(config);
    let mut live = attach(&host, &dir.socket());
    for _ in 1..ATTACHES {
        live = attach(&host, &dir.socket());
        nothing_retired(&host);
    }
    url.store(Arc::new(Some("http://bam.example:50055".to_string())));
    for lifted in [false, true] {
        if lifted {
            // Every earlier event has been handled by now.
            wait_until("the refused and the replaced R to be released", || {
                host.status().released_sessions == ATTACHES
            });
            agave_logger::setup_with(agave_logger::DEFAULT_FILTER);
        }
        let mut refused = greet(&dir.socket()).runner();
        refused.control.announce_ready();
        assert_eq!(refused.detach_reason(), Some(DetachReason::Administrative));
    }
    url.store(Arc::new(None));
    let last = attach(&host, &dir.socket());
    assert_eq!(live.detach_reason(), Some(DetachReason::Replaced));
    assert_eq!(last.generation, ATTACHES + 3);
    host.shutdown();
    assert_eq!(host.status().totals.attaches, ATTACHES + 1);
}

/// A session whose publisher spends 2 ms, by a clock of the test's, in the
/// one sampled tap of a block of 64: 128 ms at its weight, of five windows of
/// a second. The tap ends where its window does, which closes it.
fn a_session_over_its_tap_share() {
    let dir = TestDir::new();
    let mut config = eager_config(&dir);
    config.timing.tap_share_window_ns = 1_000_000_000;
    config.timing.tap_share_ppm = 20_000;
    let host = start(config);
    let mut runner = attach(&host, &dir.socket());
    let mut publisher = host.publisher();
    Publisher::set_tx_counting_clock(10_000_000_000 - 2_000_000, 2_000_000);
    for _ in 0..64 {
        // `None` once the host has detached the session.
        let Some(mut tap) = publisher.sampled_tx_tap::<{ Publisher::TX_TAP_COUNTED }>() else {
            break;
        };
        assert_eq!(tap.decide(0, 1), None);
    }
    assert_eq!(runner.detach_reason(), Some(DetachReason::Budget));
    drop(publisher);
    host.shutdown();
}

/// A subscription that waits for a tap on an earlier session, and one that
/// waits for a tap with the filter it replaces: 1.2 s each.
fn two_activations_that_wait() {
    let dir = TestDir::new();
    let host = start(eager_config(&dir));
    let first = attach(&host, &dir.socket());
    let mut publisher = host.publisher();
    let tap = publisher.tap().unwrap();
    let mut runner = attach(&host, &dir.socket());
    let mut events = runner.ring(RING_EVENTS);
    runner.subscribe(1, 0, &[[1; 32]]);
    thread::sleep(Duration::from_millis(1_200));
    drop(tap);
    wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
    let tap = publisher.tap().unwrap();
    runner.subscribe(2, 0, &[[2; 32]]);
    thread::sleep(Duration::from_millis(1_200));
    drop(tap);
    wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
    // One that does not wait.
    runner.subscribe(3, 0, &[[3; 32]]);
    wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
    drop((publisher, first));
    host.shutdown();
}

/// Entry point of the re-executed process. Does nothing unless a parent test
/// set the case.
#[test]
#[ignore = "re-executed by the tests below"]
fn child_entry() {
    let Ok(case) = std::env::var(CASE_ENV) else {
        return;
    };
    agave_logger::setup_with_default_filter();
    match case.as_str() {
        LIMITS => {
            forbid_mlock();
            reconnect_and_overrun();
            two_sessions();
            bam_refusals_and_refused_releases();
            admission_closes();
        }
        FILTERED => events_before_and_after_the_filter_is_lifted(),
        BUDGET => a_session_over_its_tap_share(),
        BARRIER => two_activations_that_wait(),
        ONE_SESSION => {
            let dir = TestDir::new();
            let host = start(eager_config(&dir));
            let runner = attach(&host, &dir.socket());
            host.shutdown();
            drop(runner);
        }
        other => panic!("unknown case {other:?}"),
    }
    // The metrics agent logs a datapoint on its own thread.
    solana_metrics::flush();
}

// ---- the parent ----

/// One line of the logger: `[<time> <level> <target>] <message>`.
#[derive(Clone, Debug)]
struct Line {
    level: String,
    target: String,
    message: String,
}

impl Line {
    fn parse(line: &str) -> Option<Self> {
        let (header, message) = line.strip_prefix('[')?.split_once("] ")?;
        let mut fields = header.split_whitespace().skip(1);
        Some(Self {
            level: fields.next()?.to_string(),
            target: fields.next()?.to_string(),
            message: message.to_string(),
        })
    }

    fn is_datapoint(&self) -> bool {
        self.message.starts_with("datapoint: mev-feed ")
    }

    /// Whether the host wrote it for the operator, by its text.
    fn is_operators(&self) -> bool {
        ["mev session ", "mev host: ", "mev: "]
            .iter()
            .any(|start| self.message.starts_with(start))
    }
}

/// Runs `case` in a new process with `rust_log` as its only log filter
/// override. Returns what it logged, and its whole stderr.
fn run_child(case: &str, rust_log: Option<&str>) -> (Vec<Line>, String) {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["child_entry", "--exact", "--ignored", "--nocapture"])
        .env(CASE_ENV, case);
    for inherited in [
        "RUST_LOG",
        "_RUST_LOG",
        "RUST_LOG_STYLE",
        "SOLANA_METRICS_CONFIG",
    ] {
        command.env_remove(inherited);
    }
    if let Some(filter) = rust_log {
        command.env("RUST_LOG", filter);
    }
    let output = command.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{case}, {rust_log:?}: {:?}\n{stdout}\n{stderr}",
        output.status
    );
    (stderr.lines().filter_map(Line::parse).collect(), stderr)
}

/// The operator messages of `lines` that contain `part`, all of which must be
/// at `level`.
fn messages<'a>(lines: &'a [Line], level: &str, part: &str) -> Vec<&'a str> {
    lines
        .iter()
        .filter(|line| line.is_operators() && line.message.contains(part))
        .map(|line| {
            assert_eq!(line.level, level, "{line:?}");
            line.message.as_str()
        })
        .collect()
}

const ATTACHED: &str = " attached";
const ENDED: &str = " ended (reason index ";
const MLOCK: &str = "mev host: mlock of R for generation ";
const BAM: &str = "mev: a ready runner was not attached because a BAM URL is set";
const RELEASE: &str = " retired session(s) could not be released";
const CLOSED: &str = "mev host: no further session is admitted until the validator restarts: ";
const SUPPRESSED: &str = "mev host: suppressed lines not reported before: ";
const PINNED: &str = "mev host: shutdown deadline passed with generation ";
const OVERRUN: &str = "mev host: shutdown overran its 2 s deadline";

fn attached(generation: u64) -> String {
    format!("mev session {generation} attached")
}

fn ended(generation: u64, index: usize) -> String {
    format!("mev session {generation} ended (reason index {index})")
}

/// The whole log of four hosts under the validator's default filter.
#[test]
fn the_default_filter_shows_the_operator_log_within_its_limits() {
    let (lines, stderr) = run_child(LIMITS, None);
    let mlock_refused = !stderr.contains(MLOCK_ALLOWED);
    if !mlock_refused {
        eprintln!("{MLOCK_ALLOWED}; the mlock warnings are not checked");
    }
    for line in lines.iter().filter(|line| line.is_operators()) {
        assert_eq!(line.target, TARGET, "{line:?}");
    }
    // The default filter delivers the metrics as before: the final datapoint
    // of each host.
    assert_eq!(lines.iter().filter(|line| line.is_datapoint()).count(), 4);

    // Each host starts with the line about its V.
    let starts: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.message.starts_with("mev host: V is "))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(starts.len(), 4, "{stderr}");
    let hosts = [
        &lines[starts[0]..starts[1]],
        &lines[starts[1]..starts[2]],
        &lines[starts[2]..starts[3]],
        &lines[starts[3]..],
    ];
    let mlock_warnings = |lines: &[Line], generations: &[u64]| {
        let warnings = messages(lines, "WARN", MLOCK);
        if mlock_refused {
            assert_eq!(warnings.len(), generations.len(), "{warnings:#?}");
            for (warning, generation) in warnings.iter().zip(generations) {
                let start = format!("{MLOCK}{generation} failed (errno ");
                assert!(warning.starts_with(&start), "{warnings:#?}");
            }
        } else {
            assert!(warnings.is_empty(), "{warnings:#?}");
        }
    };
    let replaced = index_of(DetachReason::Replaced);
    let shutdown = index_of(DetachReason::Shutdown);

    // 25 attaches, 24 replacements and the shutdown: the first 20 attaches,
    // the first 13 replacements, the first 4 `mlock` warnings, and the end at
    // the shutdown with its errors and the one overrun warning.
    let [first, second, third, fourth] = hosts;
    assert_eq!(
        messages(first, "INFO", ATTACHED),
        (1..=20).map(attached).collect::<Vec<_>>()
    );
    assert_eq!(
        messages(first, "INFO", ENDED),
        (1..=ENDS_OF_ONE_REASON)
            .map(|generation| ended(generation, replaced))
            .chain([format!(
                "{} ({} earlier lines of this kind suppressed)",
                ended(ATTACHES, shutdown),
                ATTACHES - 1 - ENDS_OF_ONE_REASON
            )])
            .collect::<Vec<_>>()
    );
    mlock_warnings(first, &[1, 2, 3, 4]);
    let pinned = messages(first, "ERROR", PINNED);
    assert_eq!(pinned.len(), 1, "{pinned:#?}");
    assert!(
        pinned[0].starts_with(&format!("{PINNED}{ATTACHES} still pinned: pins=1 ")),
        "{pinned:#?}"
    );
    assert_eq!(messages(first, "WARN", OVERRUN).len(), 1, "once");

    // The next host in the process has limits of its own.
    assert_eq!(
        messages(second, "INFO", ATTACHED),
        [attached(1), attached(2)]
    );
    assert_eq!(
        messages(second, "INFO", ENDED),
        [ended(1, GOODBYE), ended(2, shutdown)]
    );
    mlock_warnings(second, &[1, 2]);
    assert!(messages(second, "ERROR", PINNED).is_empty());
    assert!(messages(second, "WARN", OVERRUN).is_empty());

    // The refusals of one kind take nothing from another. Every second
    // generation was a refused candidate until the sixth attach.
    let generations: Vec<u64> = (1..=REPEATS)
        .map(|nth| 2 * nth)
        .chain((1..=REPEATS).map(|nth| 2 * REPEATS + nth))
        .collect();
    assert_eq!(
        messages(third, "INFO", "mev session ")
            .into_iter()
            .filter(|message| message.ends_with(ATTACHED))
            .collect::<Vec<_>>(),
        generations
            .iter()
            .map(|generation| attached(*generation))
            .collect::<Vec<_>>()
    );
    assert_eq!(messages(third, "INFO", ENDED).len(), generations.len());
    mlock_warnings(third, &generations[..4]);
    assert_eq!(messages(third, "WARN", BAM).len(), 4);
    let releases = messages(third, "ERROR", RELEASE);
    assert_eq!(releases.len(), 4, "{releases:#?}");
    for (release, count) in releases.iter().zip(1..) {
        let start = format!("mev host: the memory of {count}{RELEASE} (errno Some(");
        assert!(release.starts_with(&start), "{releases:#?}");
    }
    assert!(messages(third, "ERROR", CLOSED).is_empty());

    // Four refused releases, then the closing of admission, once: the runners
    // refused after it and the sixth refused release add no line.
    let errors: Vec<&str> = fourth
        .iter()
        .filter(|line| line.is_operators() && line.level == "ERROR")
        .map(|line| line.message.as_str())
        .collect();
    assert_eq!(errors.len(), 5, "{errors:#?}");
    assert!(errors[..4].iter().all(|error| error.contains(RELEASE)));
    assert!(
        errors[4].starts_with(&format!(
            "{CLOSED}the memory of {UNRELEASED_LIMIT} retired sessions was not released (errno "
        )),
        "{errors:#?}"
    );

    // What was left out and not reported by a later line: once for each of
    // the last two hosts, joined twice, and never for the second, which left
    // nothing out. The thread of the first was given up on, so its line may
    // be missing or come late.
    let left_out = |attach: u64, mlocks: u64, bam: u64, release: u64| {
        let mlock = if mlock_refused { mlocks - 4 } else { 0 };
        format!(
            "{SUPPRESSED}attach={attach} end=0 mlock={mlock} ledger=0 bam={bam} release={release} \
             activation=0"
        )
    };
    let of_first = left_out(ATTACHES - 20, ATTACHES, 0, 0);
    let mut reports = messages(&lines, "WARN", SUPPRESSED);
    reports.retain(|report| *report != of_first);
    assert_eq!(
        reports,
        [
            left_out(0, 2 * REPEATS, REPEATS - 4, REPEATS - 4),
            left_out(0, UNRELEASED_LIMIT + 1, 0, 1),
        ]
    );
}

/// Lines the filter hides use up no limit, are not reported as left out
/// once it is lifted, and do not pass for a reported BAM refusal.
#[test]
fn lines_the_filter_hides_are_not_counted() {
    let (lines, stderr) = run_child(FILTERED, None);
    assert_eq!(messages(&lines, "WARN", BAM).len(), 1, "{stderr}");
    let last = ATTACHES + 3;
    assert_eq!(
        messages(&lines, "INFO", "mev session "),
        [
            attached(last),
            ended(ATTACHES, index_of(DetachReason::Replaced)),
            ended(last, index_of(DetachReason::Shutdown)),
        ]
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.is_operators() && line.message.contains("suppressed")),
        "{stderr}"
    );
}

/// The line about a budget end names the limit, what was measured and the
/// configured share, under the default filter.
#[test]
fn a_budget_end_names_its_cause() {
    let (lines, stderr) = run_child(BUDGET, None);
    assert_eq!(
        messages(&lines, "INFO", ENDED),
        [
            "mev session 1 ended (reason index 5, cause tap_share: measured 25600 ppm, limit \
             20000 ppm)"
        ],
        "{stderr}"
    );
}

/// `solana_mev_host::metrics=off,mev_host=off` turns the datapoints off and
/// nothing else; `solana_mev_host=off` in its place hides the operator log
/// as well; and the filter of the live test has the datapoints alone.
#[test]
fn the_metrics_can_be_turned_off_without_the_operator_log() {
    for (filter, operators, datapoints) in [
        (
            "info,solana_mev_host::metrics=off,mev_host=off",
            true,
            false,
        ),
        ("info,solana_mev_host=off,mev_host=off", false, false),
        (
            "error,mev_host::service=info,solana_metrics::metrics=info",
            false,
            true,
        ),
    ] {
        let (lines, stderr) = run_child(ONE_SESSION, Some(filter));
        let has = |message: &str| lines.iter().any(|line| line.message == message);
        for message in [attached(1), ended(1, index_of(DetachReason::Shutdown))] {
            assert_eq!(has(&message), operators, "{filter}: {message}\n{stderr}");
        }
        assert_eq!(
            lines.iter().any(Line::is_operators),
            operators,
            "{filter}\n{stderr}"
        );
        assert_eq!(
            lines.iter().any(Line::is_datapoint),
            datapoints,
            "{filter}\n{stderr}"
        );
    }
}

/// A thread that holds an activation up for more than a second is named, by
/// what it holds, once in a minute.
#[test]
fn an_activation_that_waits_says_what_for() {
    let (lines, _) = run_child(BARRIER, None);
    let waits = messages(&lines, "WARN", "SUBSCRIPTION_ACTIVE");
    assert_eq!(waits.len(), 2, "{waits:?}");
    for (line, held) in waits.iter().zip(["session 1", "the filter it replaced"]) {
        assert!(
            line.starts_with("mev session 2: SUBSCRIPTION_ACTIVE has waited 1"),
            "{line}"
        );
        assert!(line.ends_with(&format!("still uses {held}")), "{line}");
    }
}
