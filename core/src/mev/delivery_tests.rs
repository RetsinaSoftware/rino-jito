//! Delivery of the MEV datapoints from the real `MevService` through the
//! metrics agent's HTTP writer to a receiver on loopback. Each service runs in
//! a child process of this test binary, which has its own metrics
//! configuration, log filter and metrics agent.

use {
    super::{CHILD, config, prepare, prepare_with},
    crate::mev::{MevAdminDetach, MevAdminStatus, MevConfig, test_fixture as common},
    common::{TestDir, attach_global, wait_until},
    mev_api::wire::KIND_TX_COMMIT,
    mev_host::{FeedSample, Publish},
    solana_metrics::datapoint::DataPoint,
    std::{
        collections::{BTreeMap, BTreeSet},
        io::{BufRead, BufReader, ErrorKind, Read, Write},
        net::{TcpListener, TcpStream},
        process::{Child, Command},
        sync::Arc,
        thread,
        time::{Duration, Instant},
    },
};

/// The wait mode of a delivery child: `spin` or `deadline`.
const WAIT_MODE: &str = "MEV_SERVICE_TEST_WAIT_MODE";

/// Submitted by every delivery child straight to the metrics queue, whatever
/// its log filter: it shows that the receiver is reachable, so that the
/// absence of MEV points means something.
const CONTROL: &str = "delivery-control";

/// Far above what a child writes at once.
const MAX_BODY_BYTES: usize = 1 << 20;

/// The fields of `mev-feed`: all `i64` but the two in [`FEED_BOOLEANS`].
const FEED_FIELDS: &str =
    "attached generation shutdown_incomplete shutdown_outstanding_pins shutdown_detached_threads \
     shutdown_elapsed_ns published dropped_ring_full dropped_no_ring dropped_events_contention \
     post_offer_cancelled post_offer_failed dropped_stale filtered truncated floor_summaries \
     commit_call_bytes bytes max_record tx_commit_plan_fallback_calls_total taps tap_ns \
     max_thread_tap_share_ppm max_thread_window_tap_ns max_slot_tap_ns overflow_tap_ns \
     overflow_taps stat_slots_in_use wakes wakes_suppressed wakes_deferred_served \
     session_direct_zero_wakes reclaimed_sessions released_sessions unreleased_sessions \
     release_errno attaches rejects subscriptions detach_disconnect detach_replaced \
     detach_watchdog detach_protocol detach_admin detach_budget detach_shutdown detach_goodbye \
     pool_rings_claimed rings_high_watermark status_late_max_ns status_late_ticks \
     ring2_try_lock_misses ring3_try_lock_misses ring2_match_index_overflow_stores \
     ring2_validator_hold_max_ns ring2_validator_hold_over_1us ring2_service_hold_max_ns \
     ring2_service_hold_over_1us ring3_validator_hold_max_ns ring3_validator_hold_over_1us \
     ring3_service_hold_max_ns ring3_service_hold_over_1us ring2_validator_hold_count \
     ring2_service_hold_count ring3_validator_hold_count ring3_service_hold_count \
     detach_budget_tap_share detach_budget_wake_limits detach_budget_subscription_keys \
     last_tap_share_detach_ppm tap_share_suspicions tap_share_confirmed live_tap_share_ppm \
     live_tap_share_exact query_get_accounts query_get_banks query_get_changed_accounts \
     query_records query_aborted query_bank_not_found query_bank_passed query_not_available \
     query_read_bytes query_changed_accounts query_request_losses query_faults";
const FEED_BOOLEANS: &[&str] = &["shutdown_incomplete", "live_tap_share_exact"];

/// The fields of `mev-feed-slot`: all `i64` but the boolean `in_use`.
const SLOT_FIELDS: &str = "slot tap_ns taps claims in_use";

/// One line of the line protocol, as the receiver got it.
#[derive(Debug)]
struct Line {
    measurement: String,
    fields: BTreeMap<String, String>,
    timestamp_ns: u128,
}

impl Line {
    fn parse(line: &str) -> Self {
        let parts = line.split(' ').collect::<Vec<_>>();
        let [series, fields, timestamp] = parts[..] else {
            panic!("not a line of the protocol: {line}");
        };
        let (measurement, tags) = series.split_once(',').unwrap();
        assert!(tags.starts_with("host_id="), "{line}");
        let mut parsed = BTreeMap::new();
        for field in fields.split(',') {
            let (name, value) = field.split_once('=').unwrap();
            assert!(
                parsed.insert(name.to_string(), value.to_string()).is_none(),
                "{name} twice: {line}"
            );
        }
        Self {
            measurement: measurement.to_string(),
            fields: parsed,
            timestamp_ns: timestamp.parse().unwrap(),
        }
    }

    fn text(&self, name: &str) -> &str {
        self.fields
            .get(name)
            .unwrap_or_else(|| panic!("no {name}: {self:?}"))
    }

    /// An integer field, which the protocol marks with an `i`.
    fn int(&self, name: &str) -> i64 {
        self.text(name)
            .strip_suffix('i')
            .unwrap_or_else(|| panic!("{name} is not an integer: {self:?}"))
            .parse()
            .unwrap()
    }

    /// Exactly the fields `names`, all integers but the boolean `boolean`.
    fn assert_schema(&self, names: &str, booleans: &[&str]) {
        assert_eq!(
            self.fields
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            names.split_whitespace().collect::<BTreeSet<_>>(),
        );
        for name in self.fields.keys() {
            if booleans.contains(&name.as_str()) {
                assert!(matches!(self.text(name), "true" | "false"), "{self:?}");
            } else {
                self.int(name);
            }
        }
    }
}

fn sum(lines: &[&Line], name: &str) -> i64 {
    lines.iter().map(|line| line.int(name)).sum()
}

fn of<'a>(lines: &'a [Line], measurement: &str) -> Vec<&'a Line> {
    lines
        .iter()
        .filter(|line| line.measurement == measurement)
        .collect()
}

/// Kills a child that is still running when the test gives up on it.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Answers one write request of the metrics agent and returns its lines.
fn receive_write(stream: TcpStream) -> Vec<Line> {
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    reader.read_line(&mut request).unwrap();
    assert_eq!(
        request.trim_end(),
        "POST /write?db=mevtest&u=writer&p=local&precision=n HTTP/1.1"
    );
    let mut length = None;
    loop {
        let mut header = String::new();
        assert!(
            reader.read_line(&mut header).unwrap() > 0,
            "headers cut off"
        );
        let Some((name, value)) = header.trim_end().split_once(':') else {
            break;
        };
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.trim().parse::<usize>().unwrap());
        }
    }
    let length = length.expect("a content length");
    assert!(length <= MAX_BODY_BYTES, "a body of {length} bytes");
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    reader
        .get_mut()
        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        .unwrap();
    String::from_utf8(body)
        .unwrap()
        .lines()
        .map(Line::parse)
        .collect()
}

/// Runs the child of test `name` with its metrics configured for a receiver
/// on loopback and with `rust_log` as its only log filter override. Returns
/// every line the receiver got, in order of arrival.
fn delivered(name: &str, wait_mode: &str, rust_log: Option<&str>) -> Vec<Line> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let metrics = format!(
        "host=http://{},db=mevtest,u=writer,p=local",
        listener.local_addr().unwrap()
    );
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            &format!("mev::imp::service_tests::delivery_tests::{name}"),
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, name)
        .env(WAIT_MODE, wait_mode)
        .env("SOLANA_METRICS_CONFIG", metrics);
    for inherited in [
        "RUST_LOG",
        "_RUST_LOG",
        "SOLANA_METRICS_MAX_POINTS_PER_SECOND",
        // The write must reach the loopback receiver itself.
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        command.env_remove(inherited);
    }
    if let Some(filter) = rust_log {
        command.env("RUST_LOG", filter);
    }
    let mut child = KillOnDrop(command.spawn().unwrap());
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut lines = Vec::new();
    loop {
        // Looked at before the accept: what an exited child sent is queued.
        let exited = child.0.try_wait().unwrap();
        loop {
            match listener.accept() {
                Ok((stream, _)) => lines.extend(receive_write(stream)),
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => panic!("accept: {error}"),
            }
        }
        if let Some(status) = exited {
            assert!(status.success(), "{name} failed in its child: {status}");
            return lines;
        }
        assert!(Instant::now() < deadline, "{name}: the child did not exit");
        thread::sleep(Duration::from_millis(5));
    }
}

/// The real service under the validator's default log filter: a session, five
/// publications of one thread, both admin calls, periodic datapoints and the
/// final one of the drop. Ends with the control point, which carries what the
/// receiver cannot know by itself.
fn publish_and_report(status_spin: bool) {
    const TAPS: i64 = 5;
    /// Index of `detach_admin` in a sample's detaches.
    const ADMIN: usize = 4;
    agave_logger::setup_with_default_filter();
    let dir = TestDir::new();
    let service = prepare_with(&MevConfig {
        status_spin,
        ..config(&dir.socket())
    })
    .unwrap();
    let host = Arc::clone(service.host());
    host.capture_feed_samples();
    service.start_accepting().unwrap();
    let total =
        |field: fn(&FeedSample) -> i64| -> i64 { host.feed_samples().iter().map(field).sum() };
    // Attached just after a periodic datapoint.
    wait_until("a periodic datapoint", || !host.feed_samples().is_empty());
    let initial = crate::mev::admin_status();
    assert!(initial.configured && initial.accepting && !initial.attached);
    assert_eq!((initial.generation, initial.session_mlock_errno), (0, None));
    let nothing_to_detach = MevAdminDetach {
        configured: true,
        requested: false,
        generation: 0,
    };
    assert_eq!(crate::mev::admin_detach(), nothing_to_detach);
    let mut runner = attach_global(&host, &dir.socket());
    runner.beat();
    let admin = crate::mev::admin_status();
    assert_eq!(
        (admin.attached, admin.generation),
        (true, runner.generation)
    );
    assert!(mev_host::enabled());
    let mut publisher = host.publisher();
    assert!(publisher.has_own_stats());
    for ordinal in 0..TAPS {
        let Some(mut tap) = publisher.tap() else {
            // All read after the refusal, not at it.
            let gate = host.is_active();
            let status = host.status();
            let totals = status.totals;
            panic!(
                "tap {ordinal} of {TAPS} (from 0) refused; read afterwards: gate={} attached={} \
                 generation={} runner_generation={} commit_seq={} taps={} published={} \
                 attaches={} detaches={:?} (index 2 watchdog, 4 admin, 5 budget)",
                u8::from(gate),
                u8::from(status.attached),
                status.generation,
                runner.generation,
                status.commit_seq,
                totals.taps,
                totals.published,
                totals.attaches,
                totals.detaches,
            );
        };
        let outcome = tap.publish(KIND_TX_COMMIT, 64, |_, _| Some(64));
        assert!(matches!(outcome, Publish::Published { .. }), "{outcome:?}");
    }
    // The session outlives its heartbeat timeout only while the runner beats.
    wait_until("the taps in a datapoint", || {
        runner.beat();
        total(|sample| sample.taps) == TAPS
    });

    let admin = crate::mev::admin_status();
    assert!(admin.configured && admin.accepting && admin.attached);
    assert_eq!(admin.generation, runner.generation);
    assert_eq!(admin.published, u64::try_from(TAPS).unwrap());
    let attached_mlock_errno = admin.session_mlock_errno;
    let detach = crate::mev::admin_detach();
    assert!(detach.configured && detach.requested);
    assert_eq!(detach.generation, runner.generation);
    wait_until("the detach in a datapoint", || {
        total(|sample| sample.detaches[ADMIN]) == 1
    });
    // Counted after the session was cleared: the status is detached, with
    // that session's generation and `mlock` outcome.
    let detached = crate::mev::admin_status();
    assert!(detached.configured && !detached.attached);
    assert_eq!(
        (detached.generation, detached.session_mlock_errno),
        (runner.generation, attached_mlock_errno)
    );
    assert_eq!(crate::mev::admin_detach(), nothing_to_detach);
    // A sample is recorded just before its point is queued, both under one
    // lock: once there is a later one, the earlier points are in the queue.
    let samples = host.feed_samples().len();
    wait_until("one more datapoint", || host.feed_samples().len() > samples);
    solana_metrics::flush();

    let generation = runner.generation;
    let totals = host.status().totals;
    let admin = crate::mev::admin_status();
    drop(publisher);
    drop(runner);
    drop(service);
    // The final datapoint is out; a repeated join adds nothing.
    host.join();
    assert_eq!(crate::mev::admin_status(), MevAdminStatus::default());
    assert_eq!(crate::mev::admin_detach(), MevAdminDetach::default());
    solana_metrics::flush();

    let mut control = DataPoint::new(CONTROL);
    for (name, value) in [
        ("generation", generation),
        ("taps", totals.taps),
        ("tap_ns", totals.tap_ns),
        ("published", admin.published),
        ("bytes", totals.bytes),
    ] {
        control.add_field_i64(name, i64::try_from(value).unwrap());
    }
    solana_metrics::submit(control, log::Level::Info);
    solana_metrics::flush();
}

/// Under the untouched default filter both MEV measurements reach the
/// configured receiver, in both wait modes of `mevStatus`: periodic `mev-feed`
/// points and exactly one final one, and the `mev-feed-slot` points of the one
/// publishing thread. Their deltas add up to what the host counted.
#[test]
fn the_default_log_filter_delivers_the_metrics() {
    const NAME: &str = "the_default_log_filter_delivers_the_metrics";
    if std::env::var(CHILD).is_ok_and(|child| child == NAME) {
        publish_and_report(std::env::var(WAIT_MODE).unwrap() == "spin");
        return;
    }
    for wait_mode in ["deadline", "spin"] {
        let lines = delivered(NAME, wait_mode, None);
        let control = of(&lines, CONTROL);
        assert_eq!(control.len(), 1, "{wait_mode}: {lines:?}");
        let expected = |name: &str| control[0].int(name);
        let feed = of(&lines, "mev-feed");
        let slots = of(&lines, "mev-feed-slot");
        assert!(
            !feed.is_empty() && !slots.is_empty(),
            "{wait_mode}: {lines:?}"
        );

        for line in &feed {
            line.assert_schema(FEED_FIELDS, FEED_BOOLEANS);
        }
        let (finals, periodic): (Vec<&Line>, Vec<&Line>) = feed
            .iter()
            .copied()
            .partition(|line| line.int("shutdown_elapsed_ns") > 0);
        assert_eq!(finals.len(), 1, "{wait_mode}: {feed:?}");
        assert!(!periodic.is_empty(), "{wait_mode}: {feed:?}");
        for line in &feed {
            assert_eq!(line.text("shutdown_incomplete"), "false", "{line:?}");
            assert_eq!(line.int("shutdown_outstanding_pins"), 0, "{line:?}");
            assert_eq!(line.int("shutdown_detached_threads"), 0, "{line:?}");
            // The child's taps are generic ones: no commit call went beyond
            // the one-pass plan in its process.
            assert_eq!(
                line.int("tx_commit_plan_fallback_calls_total"),
                0,
                "{line:?}"
            );
        }
        for line in &periodic {
            assert_eq!(line.int("shutdown_elapsed_ns"), 0, "{line:?}");
            assert!(line.timestamp_ns < finals[0].timestamp_ns, "{wait_mode}");
        }
        assert!(std::ptr::eq(feed[feed.len() - 1], finals[0]), "{feed:?}");
        assert_eq!(finals[0].int("attached"), 0, "{:?}", finals[0]);
        assert!(
            periodic.iter().any(|line| line.int("attached") == 1
                && line.int("generation") == expected("generation")),
            "{wait_mode}: {periodic:?}"
        );

        assert_eq!(expected("taps"), 5);
        assert_eq!(expected("published"), 5);
        assert!(expected("tap_ns") > 0 && expected("bytes") > 0);
        for name in ["taps", "tap_ns", "published", "bytes"] {
            assert_eq!(sum(&feed, name), expected(name), "{wait_mode}: {name}");
        }
        for (name, count) in [
            ("attaches", 1),
            ("rejects", 0),
            ("detach_admin", 1),
            ("detach_disconnect", 0),
            ("detach_watchdog", 0),
            ("detach_budget", 0),
            ("detach_budget_tap_share", 0),
            ("detach_budget_wake_limits", 0),
            ("detach_budget_subscription_keys", 0),
            // A gauge, but 0 in every datapoint without such an end.
            ("last_tap_share_detach_ppm", 0),
            ("tap_share_confirmed", 0),
            ("detach_shutdown", 0),
            ("dropped_ring_full", 0),
            ("dropped_no_ring", 0),
            ("overflow_taps", 0),
            ("overflow_tap_ns", 0),
        ] {
            assert_eq!(sum(&feed, name), count, "{wait_mode}: {name}");
        }

        for line in &slots {
            line.assert_schema(SLOT_FIELDS, &["in_use"]);
            assert_eq!(line.int("slot"), slots[0].int("slot"), "{slots:?}");
            assert!(line.int("taps") > 0 && line.int("tap_ns") > 0, "{line:?}");
            // The publisher outlived every datapoint with its taps.
            assert_eq!(line.text("in_use"), "true", "{line:?}");
        }
        assert!(slots[0].int("slot") >= 0, "{slots:?}");
        for name in ["taps", "tap_ns"] {
            assert_eq!(sum(&slots, name), expected(name), "{wait_mode}: {name}");
        }
        // A datapoint between the claim and the first tap takes the claim
        // without a slot point.
        assert!((0..=1).contains(&sum(&slots, "claims")), "{slots:?}");
    }
}

/// Which log filters let the datapoints out: INFO for either
/// `solana_mev_host::metrics` or `mev_host::service`. The metrics agent's own
/// target has no say in it.
#[test]
fn either_producer_target_admits_the_metrics() {
    const NAME: &str = "either_producer_target_admits_the_metrics";
    if std::env::var(CHILD).is_ok_and(|child| child == NAME) {
        agave_logger::setup_with_default_filter();
        let dir = TestDir::new();
        drop(prepare(&dir.socket()).unwrap());
        let mut control = DataPoint::new(CONTROL);
        control.add_field_i64("one", 1);
        solana_metrics::submit(control, log::Level::Info);
        solana_metrics::flush();
        return;
    }
    for (filter, admitted) in [
        ("error,solana_mev_host::metrics=info", true),
        ("mev_host=info", true),
        // The filter of `local-cluster/tests/mev_live.rs`.
        (
            "error,mev_host::service=info,solana_metrics::metrics=info",
            true,
        ),
        ("solana_metrics=warn,info", true),
        ("info,solana_mev_host=off", true),
        // One of the two targets is not enough to turn them off.
        ("info,solana_mev_host::metrics=off", true),
        // The documented way: only the datapoints, not the operator lines
        // (`mev-host/tests/operator_log.rs`).
        ("info,solana_mev_host::metrics=off,mev_host=off", false),
        ("warn", false),
        ("solana=info,agave=info,solana_mev_host=off", false),
        ("info,solana_mev_host=off,mev_host=off", false),
    ] {
        let lines = delivered(NAME, "deadline", Some(filter));
        assert_eq!(of(&lines, CONTROL).len(), 1, "{filter}: {lines:?}");
        // The final datapoint of the drop; a slow child may add periodic ones.
        assert_eq!(
            !of(&lines, "mev-feed").is_empty(),
            admitted,
            "{filter}: {lines:?}"
        );
    }
}
