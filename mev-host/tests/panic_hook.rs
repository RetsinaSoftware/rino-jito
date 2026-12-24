//! The host under the validator's production panic hook
//! (`solana_metrics::set_panic_hook`, which exits the process with status 1
//! on any panic, on any thread). Defensive acceptance of the host's own
//! control-socket parsing: a disposable child process of this test binary
//! installs the real hook, starts a host on a private socket in a private
//! directory, and sends a fixed list of malformed and boundary control
//! inputs through the real socket and readiness word, ending with a genuine
//! attach, a maximum-sized Subscribe and a record consumed with the WP1
//! consumer. A panic anywhere in the host (session or status thread) would
//! end the child with status 1; the parent requires exit status 0 and the
//! child's success sentinel on stdout, and kills a child that does not
//! finish in time.
//!
//! The control case runs the same hook in a child that panics on purpose,
//! so the oracle is known to see a panic.
//!
//! No metrics destination is configured in the children, so the hook's
//! datapoint goes nowhere.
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
    mev_api::{
        control::{
            DetachReason, FRAME_HEADER_BYTES, FrameKind, Hello, MAX_FRAME_BYTES, RejectCode,
            encode_subscribe_frame, subscribe_frame_len,
        },
        layout::RING_EVENTS,
        wire::{
            BankEventKind, FeedRecord, KIND_BANK_EVENT, KIND_SUBSCRIPTION_ACTIVE,
            MAX_SUBSCRIBE_ACCOUNTS, MAX_SUBSCRIBE_OWNER_PROGRAMS, SubscribeHeader,
        },
    },
    mev_host::{EventOutcome, Host},
    std::{
        io::{Read, Write},
        net::Shutdown,
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    },
};

const CHILD: &str = "MEV_PANIC_HOOK_CHILD";
const SENTINEL: &str = "MEV-PANIC-HOOK-CHILD-OK";
/// Longest a child may run before it is killed and the test fails.
const CHILD_DEADLINE: Duration = Duration::from_secs(180);
const HELLO_DEADLINE_NS: u64 = 300_000_000;
const READY_DEADLINE_NS: u64 = 500_000_000;
/// Identifiable fields of the typed record published by the final session:
/// `(slot, bank_id, parent_slot, parent_bank_id)`.
const SAMPLE_BANK: (u64, u64, u64, u64) = (0x5150_0007, 0x5150_0008, 0x5150_0006, 0x5150_0005);

/// The outcome of a child run: exit code and everything it wrote to stdout.
struct ChildRun {
    code: Option<i32>,
    stdout: String,
}

/// Runs the test `name` of this binary in a child with `CHILD=mode`, no
/// metrics destination, and a hard deadline.
fn run_child(name: &str, mode: &str) -> ChildRun {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(CHILD, mode)
        .env_remove("SOLANA_METRICS_CONFIG")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    // Read stdout on another thread, so a full pipe never stalls the child.
    let mut stdout = child.stdout.take().unwrap();
    let reader = thread::spawn(move || {
        let mut out = String::new();
        let _ = stdout.read_to_string(&mut out);
        out
    });
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() >= CHILD_DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child {name} ({mode}) did not finish within {CHILD_DEADLINE:?}");
        }
        thread::sleep(Duration::from_millis(20));
    };
    ChildRun {
        code: status.code(),
        stdout: reader.join().unwrap(),
    }
}

fn install_production_hook() {
    solana_metrics::set_panic_hook("validator", Some("mev-host-test".to_string()));
}

/// A frame header: `total_len` (header included) and `kind`, little endian.
fn header(total_len: u32, kind: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(FRAME_HEADER_BYTES);
    bytes.extend_from_slice(&total_len.to_le_bytes());
    bytes.extend_from_slice(&kind.to_le_bytes());
    bytes
}

/// A header followed by `payload` zero bytes, consistently sized.
fn zero_frame(kind: u32, payload: usize) -> Vec<u8> {
    let mut bytes = header(u32::try_from(FRAME_HEADER_BYTES + payload).unwrap(), kind);
    bytes.resize(FRAME_HEADER_BYTES + payload, 0);
    bytes
}

fn subscribe_frame(
    generation: u64,
    sub_version: u64,
    owners: &[[u8; 32]],
    accounts: &[[u8; 32]],
) -> Vec<u8> {
    let mut frame = vec![0u8; subscribe_frame_len(owners.len(), accounts.len()).unwrap()];
    let header = SubscribeHeader {
        sub_version,
        flags: 0,
        max_account_bytes: u32::MAX,
        num_owner_programs: 0,
        num_accounts: 0,
    };
    encode_subscribe_frame(&mut frame, generation, &header, owners, accounts).unwrap();
    frame
}

/// Distinct keys `[tag, i (8 bytes LE), 0...]`.
fn keys(tag: u8, count: usize) -> Vec<[u8; 32]> {
    (0..count as u64)
        .map(|i| {
            let mut key = [0u8; 32];
            key[0] = tag;
            key[1..9].copy_from_slice(&i.to_le_bytes());
            key
        })
        .collect()
}

/// Waits until no session is attached and nothing is left to retire, so the
/// next attach is not refused for its back-off or backlog.
fn settle(host: &Host) {
    wait_until("the session to end and retire", || {
        let status = host.status();
        !status.attached && status.retired_sessions == 0
    });
}

/// A pre-Hello input that must be refused with `ProtocolOrVersion`.
fn refused(host: &Host, dir: &TestDir, case: &str, bytes: &[u8]) {
    assert_eq!(
        greet_with(&dir.socket(), bytes).reject_code(),
        Some(RejectCode::ProtocolOrVersion),
        "{case}"
    );
    assert!(host.status().accepting, "{case}");
}

/// A live-session input that must end the session with `ProtocolFault`.
fn faults_live(host: &Host, dir: &TestDir, case: &str, bytes: impl FnOnce(u64) -> Vec<u8>) {
    let mut runner = attach(host, &dir.socket());
    let input = bytes(runner.generation);
    runner.stream.write_all(&input).unwrap();
    assert_eq!(
        runner.detach_reason(),
        Some(DetachReason::ProtocolFault),
        "{case}"
    );
    drop(runner);
    settle(host);
}

/// The child body: every case in order, then the sentinel.
fn control_inputs_child() {
    install_production_hook();
    let dir = TestDir::new();
    let mut config = config(&dir);
    config.timing.hello_deadline_ns = HELLO_DEADLINE_NS;
    config.timing.ready_deadline_ns = READY_DEADLINE_NS;
    let host = start(config);
    let hello = hello_frame();
    let hello_kind = FrameKind::Hello.to_wire();
    let mut cases = 0u32;
    let mut welcomed = 0u64;

    // Before a Hello: each refused, the host keeps accepting.
    refused(&host, &dir, "zero total_len", &header(0, hello_kind));
    refused(
        &host,
        &dir,
        "header only, empty Hello payload",
        &zero_frame(hello_kind, 0),
    );
    refused(&host, &dir, "unknown kind 0", &zero_frame(0, Hello::SIZE));
    refused(&host, &dir, "unknown kind 99", &zero_frame(99, Hello::SIZE));
    refused(
        &host,
        &dir,
        "total_len above the frame maximum",
        &header(MAX_FRAME_BYTES + 1, FrameKind::Subscribe.to_wire()),
    );
    let mut longer = hello.clone();
    longer[..4].copy_from_slice(&u32::try_from(hello.len() + 32).unwrap().to_le_bytes());
    longer.resize(hello.len() + 32, 0);
    refused(&host, &dir, "Hello length disagrees with its kind", &longer);
    let mut bad_magic = hello.clone();
    bad_magic[FRAME_HEADER_BYTES] ^= 0xff;
    refused(&host, &dir, "Hello with a wrong magic", &bad_magic);
    refused(
        &host,
        &dir,
        "Subscribe before Hello",
        &subscribe_frame(1, 1, &[], &[[1; 32]]),
    );
    refused(
        &host,
        &dir,
        "validator-side kind from the runner",
        &zero_frame(
            FrameKind::Detach.to_wire(),
            FrameKind::Detach.payload_bounds().0,
        ),
    );
    // Truncated and held open: refused at the Hello deadline.
    refused(
        &host,
        &dir,
        "truncated Hello held open",
        &hello[..hello.len() - 1],
    );
    cases += 10;

    // Connected and closed at once: nothing to answer.
    drop(connect(&dir.socket()));
    // Truncated, then half-closed: closed without a Welcome.
    let mut stream = connect(&dir.socket());
    stream.write_all(&hello[..FRAME_HEADER_BYTES + 3]).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_frame(&mut stream), None, "truncated then closed");
    drop(stream);
    assert!(host.status().accepting);
    cases += 2;

    // Readiness never announced: detached at the ready deadline.
    let mut runner = greet(&dir.socket()).runner();
    welcomed += 1;
    assert_eq!(runner.generation, welcomed);
    assert_eq!(
        runner.detach_reason(),
        Some(DetachReason::WatchdogTimeout),
        "never ready"
    );
    assert!(!host.status().attached);
    drop(runner);
    settle(&host);

    // Readiness announced late, within the deadline: promoted. Then a
    // Subscribe whose counts disagree with its length ends it.
    let mut runner = greet(&dir.socket()).runner();
    welcomed += 1;
    thread::sleep(Duration::from_nanos(READY_DEADLINE_NS / 2));
    assert!(!host.status().attached, "not before ready");
    runner.control.announce_ready();
    wait_until("the late-ready promotion", || {
        let status = host.status();
        status.attached && status.generation == runner.generation
    });
    let mut mismatch = subscribe_frame(runner.generation, 1, &[], &[[1; 32]]);
    // `num_accounts` (frame offset 8 + 8 + 20) says 2; one key follows.
    mismatch[36..40].copy_from_slice(&2u32.to_le_bytes());
    runner.stream.write_all(&mismatch).unwrap();
    assert_eq!(
        runner.detach_reason(),
        Some(DetachReason::ProtocolFault),
        "Subscribe counts disagree with its length"
    );
    drop(runner);
    settle(&host);
    cases += 2;

    // On a live session: each ends it with a protocol fault.
    faults_live(
        &host,
        &dir,
        "Subscribe for another generation",
        |generation| subscribe_frame(generation + 5, 1, &[], &[[1; 32]]),
    );
    faults_live(&host, &dir, "unknown kind", |_| zero_frame(99, 8));
    faults_live(&host, &dir, "empty Goodbye", |_| {
        zero_frame(FrameKind::Goodbye.to_wire(), 0)
    });
    faults_live(&host, &dir, "total_len above the frame maximum", |_| {
        header(MAX_FRAME_BYTES + 1, FrameKind::Subscribe.to_wire())
    });
    faults_live(&host, &dir, "a second Hello", |_| hello_frame());
    welcomed += 5;
    cases += 5;

    // Finally, a genuine session: the largest legal Subscribe is
    // acknowledged, and a typed BANK_EVENT is consumed and decoded on ring 3.
    let mut runner = attach(&host, &dir.socket());
    welcomed += 1;
    assert_eq!(runner.generation, welcomed, "every welcome counted");
    let mut events = runner.ring(RING_EVENTS);
    let owners = keys(1, MAX_SUBSCRIBE_OWNER_PROGRAMS as usize);
    let accounts = keys(2, MAX_SUBSCRIBE_ACCOUNTS as usize);
    let largest = subscribe_frame(runner.generation, 9, &owners, &accounts);
    assert!(largest.len() <= MAX_FRAME_BYTES as usize);
    runner.stream.write_all(&largest).unwrap();
    let payload = wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
    let Ok(FeedRecord::SubscriptionActive(active)) =
        FeedRecord::parse_exact(KIND_SUBSCRIPTION_ACTIVE, &payload)
    else {
        panic!("not a SUBSCRIPTION_ACTIVE");
    };
    assert_eq!(active.sub_version, 9);
    let mut publisher = host.publisher();
    {
        let tap = publisher.tap().unwrap();
        assert_eq!(tap.generation(), runner.generation);
        assert!(tap.filter().is_account(&accounts[accounts.len() - 1]));
        assert!(!tap.filter().is_account(&[3; 32]));
    }
    // A typed record encoded by the host and decoded by the shared parser:
    // an arbitrary payload of the right kind cannot satisfy this.
    let (slot, bank_id, parent_slot, parent_bank_id) = SAMPLE_BANK;
    let outcome = publisher.bank_event(
        BankEventKind::Rooted,
        slot,
        bank_id,
        parent_slot,
        parent_bank_id,
    );
    assert!(
        matches!(outcome, EventOutcome::Published { .. }),
        "{outcome:?}"
    );
    let payload = wait_record(&mut events, KIND_BANK_EVENT);
    let Ok(FeedRecord::BankEvent(event)) = FeedRecord::parse_exact(KIND_BANK_EVENT, &payload)
    else {
        panic!("not a decodable BANK_EVENT");
    };
    assert!(matches!(event.kind(), Some(BankEventKind::Rooted)));
    assert_eq!((event.prefix.slot, event.prefix.bank_id), (slot, bank_id));
    assert_eq!(
        (event.parent_slot, event.parent_bank_id),
        (parent_slot, parent_bank_id)
    );
    cases += 1;

    // The service threads are still running.
    let ticks = host.status().status_ticks;
    wait_until("mevStatus to keep ticking", || {
        host.status().status_ticks > ticks
    });
    assert!(host.status().accepting && host.status().attached);
    drop(publisher);
    drop(runner);
    host.shutdown();
    assert!(!dir.socket().exists());
    println!("{SENTINEL} cases={cases} generation={welcomed}");
}

/// The control child: the same hook, a host started, and a deliberate
/// panic on another thread. Never prints the sentinel.
fn deliberate_panic_child() {
    install_production_hook();
    let dir = TestDir::new();
    let host = start(config(&dir));
    let _ = thread::spawn(|| panic!("deliberate panic under the production hook")).join();
    // Not reached: the hook exits the process.
    println!("{SENTINEL} unexpected");
    host.shutdown();
}

#[test]
fn control_inputs_under_the_production_panic_hook() {
    const NAME: &str = "control_inputs_under_the_production_panic_hook";
    match std::env::var(CHILD).as_deref() {
        Ok("inputs") => return control_inputs_child(),
        Ok(_) => return,
        Err(_) => {}
    }
    let run = run_child(NAME, "inputs");
    assert_eq!(run.code, Some(0), "child failed; stdout:\n{}", run.stdout);
    // The test harness can print its status prefix on the sentinel's line,
    // so the marker is located, exactly once, anywhere in the output.
    assert_eq!(
        run.stdout.matches(SENTINEL).count(),
        1,
        "exactly one sentinel; stdout:\n{}",
        run.stdout
    );
    let (_, fields) = run.stdout.split_once(SENTINEL).unwrap();
    let fields = fields.lines().next().unwrap_or_default();
    assert_eq!(fields, " cases=20 generation=8", "stdout:\n{}", run.stdout);
}

/// The oracle: a panic under the same hook is exit status 1 and no
/// sentinel.
#[test]
fn production_panic_hook_ends_the_process_with_status_1() {
    const NAME: &str = "production_panic_hook_ends_the_process_with_status_1";
    match std::env::var(CHILD).as_deref() {
        Ok("panic") => return deliberate_panic_child(),
        Ok(_) => return,
        Err(_) => {}
    }
    let run = run_child(NAME, "panic");
    assert_eq!(run.code, Some(1));
    assert!(!run.stdout.contains(SENTINEL), "{}", run.stdout);
}
