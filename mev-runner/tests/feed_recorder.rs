//! The feed recorder (`mev-feed-recorder`) in the real `mev-runner`,
//! against the fake validator of the end-to-end fixtures: what the
//! validator published is in the files, byte for byte, whether the runner
//! is stopped or killed.
#![cfg(target_os = "linux")]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    // Shared with fixtures that use other parts of it.
    dead_code
)]

#[path = "e2e/harness.rs"]
mod harness;
#[path = "e2e/records.rs"]
mod records;

use {
    harness::{
        EXIT_CLEAN, EXIT_MODULE, K, Listener, POOL_A, POOL_B, Peer, Runner, RunnerArgs,
        SOCKET_NAME, Session, TempDir, Validator, hex, placeholder_so, wait_until,
    },
    mev_api::{
        control::Frame,
        layout::{RING_EVENTS, RING_INJECT_RESULTS, RING_STANDALONE_STORES, RING_STATUS},
        shm::Readiness,
        wire::{
            KIND_ACCOUNT_WRITE, KIND_BANK_EVENT, KIND_BANK_STATUS, KIND_BANKS_REPLY,
            KIND_CAUGHT_UP, KIND_DESHRED_TX, KIND_INJECT_RESULT, KIND_LOSS, KIND_QUERY_REPLY,
            KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT, SubscribeView,
        },
    },
    mev_feed_file::{
        END_SESSION, ENTRY_END, ENTRY_GAP, ENTRY_RECORD, End, Header,
        read::{Reader, Tail, recordings},
    },
    records::{ACCOUNT, OWNER},
    std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        time::Duration,
    },
};

/// The recorder's library is a dev-dependency as the placeholder is, so
/// Cargo puts it next to that one.
fn recorder_so() -> PathBuf {
    let path = placeholder_so().with_file_name("libmev_feed_recorder.so");
    assert!(path.is_file(), "{path:?}");
    path
}

type Published = (u32, u64, u16, Vec<u8>);

struct Fixture {
    validator: Validator,
    session: Session,
    runner: Runner,
    peer: Peer,
    sent: Vec<Published>,
    /// On [`POOL_B`] before everything else; three more were refused.
    filler: Vec<Vec<u8>>,
    dir: TempDir,
    _listener: Listener,
}

fn runner_args(dir: &TempDir, settings: &str) -> RunnerArgs {
    let path = dir.path().join("settings");
    fs::write(&path, settings).unwrap();
    let mut args = RunnerArgs::placeholder(
        "park:100,after:50",
        &[format!("settings={}", path.display())],
    );
    args.module = recorder_so();
    args
}

impl Fixture {
    /// Attached, subscribed, and the subscription active.
    fn new() -> Self {
        let dir = TempDir::new("record");
        let listener = Listener::bind(&dir);
        let mut validator = Validator::new();
        let mut session = validator.session(3);
        let settings = format!(
            "owners={}\naccounts={}\ndir={}\nmax_bytes=100000000\nmin_free_bytes=1000\n{}",
            hex(&OWNER),
            hex(&ACCOUNT),
            dir.path().display(),
            "buffer_bytes=16842752\nstats_secs=1\n"
        );
        let mut runner = Runner::spawn(&listener.path, &runner_args(&dir, &settings));
        let mut peer = listener.accept(&mut runner);
        peer.read_hello(runner.pid());
        peer.send_welcome(&validator, &session, false);
        wait_until(Some(&mut runner), "the runner to be ready", || {
            session.readiness() == Readiness::Ready
        });
        // The runner takes nothing yet, so the ring does run full.
        let mut filler = Vec::new();
        let accepted = validator.fill_and_drop(
            &mut session,
            POOL_B,
            KIND_TX_COMMIT,
            |n| {
                let payload = records::tx_commit_sized(n, 3000);
                filler.push(payload.clone());
                payload
            },
            3,
        );
        filler.truncate(usize::try_from(accepted).unwrap());
        validator.activate(&session);
        let frame = peer.read_frame();
        let Ok(Frame::Subscribe(subscribe)) = Frame::parse(&frame) else {
            panic!("expected a Subscribe, got {frame:?}");
        };
        let payload = records::subscription_active(subscribe.body.header.sub_version);
        let seq = validator.put(
            &mut session,
            RING_EVENTS,
            KIND_SUBSCRIPTION_ACTIVE,
            &payload,
        );
        Self {
            validator,
            session,
            runner,
            peer,
            sent: vec![(RING_EVENTS, seq, KIND_SUBSCRIPTION_ACTIVE, payload)],
            filler,
            dir,
            _listener: listener,
        }
    }

    fn put(&mut self, ring: u32, kind: u16, payload: Vec<u8>) {
        let len = u32::try_from(payload.len() + 16).unwrap();
        let (validator, session) = (&mut self.validator, &self.session);
        wait_until(Some(&mut self.runner), "room", || {
            validator.wake(session);
            validator.has_room(session, ring, len)
        });
        let seq = self.validator.put(&mut self.session, ring, kind, &payload);
        self.sent.push((ring, seq, kind, payload));
    }

    /// Records of every kind on every ring.
    fn publish(&mut self, rounds: u64) {
        let generation = self.session.generation;
        for n in 0..rounds {
            self.put(RING_STATUS, KIND_BANK_STATUS, records::bank_status());
            self.put(
                RING_INJECT_RESULTS,
                KIND_INJECT_RESULT,
                records::inject_result(n, generation),
            );
            self.put(
                RING_STANDALONE_STORES,
                KIND_ACCOUNT_WRITE,
                records::account_write(n),
            );
            self.put(RING_EVENTS, KIND_BANK_EVENT, records::bank_created());
            self.put(POOL_A, KIND_TX_COMMIT, records::tx_commit_sized(n, 2000));
            self.put(POOL_A, KIND_DESHRED_TX, records::deshred_tx(n));
            self.put(POOL_B, KIND_TX_COMMIT, records::tx_commit(n));
            self.put(K, KIND_QUERY_REPLY, records::query_reply(1_000_000 + n));
            self.put(K, KIND_BANKS_REPLY, records::banks_reply(1_000_000 + n));
        }
    }

    fn drain(&mut self) {
        let (validator, session) = (&self.validator, &self.session);
        wait_until(Some(&mut self.runner), "the rings to be empty", || {
            validator.wake(session);
            validator.drained(session)
        });
    }
}

struct Recorded {
    header: Header,
    /// By ring, in the order of the file.
    records: Vec<Published>,
    caught_up: usize,
    losses: usize,
    gaps: usize,
    end: Option<End>,
    tail: Tail,
}

fn read(dir: &Path) -> Recorded {
    let (id, _) = recordings(dir).unwrap().pop_first().unwrap();
    let mut reader = Reader::open(dir, id).unwrap();
    let mut out = Recorded {
        header: reader.header().clone(),
        records: Vec::new(),
        caught_up: 0,
        losses: 0,
        gaps: 0,
        end: None,
        tail: Tail::Whole,
    };
    while let Some(entry) = reader.next_entry().unwrap() {
        let head = entry.head;
        match (head.entry_type, head.kind) {
            (ENTRY_RECORD, KIND_CAUGHT_UP) => out.caught_up += 1,
            (ENTRY_RECORD, KIND_LOSS) => out.losses += 1,
            (ENTRY_RECORD, kind) => {
                out.records
                    .push((head.ring, head.seq, kind, entry.payload.to_vec()));
            }
            (ENTRY_GAP, _) => out.gaps += 1,
            (ENTRY_END, _) => out.end = End::parse(entry.payload),
            _ => {}
        }
    }
    out.tail = reader.tail().unwrap();
    out
}

/// Both in the order of each ring; the rings' order among each other is
/// the runner's.
fn by_ring(mut records: Vec<Published>) -> Vec<Published> {
    records.sort_by_key(|(ring, ..)| *ring);
    records
}

#[test]
fn what_the_validator_publishes_is_in_the_files() {
    let mut fixture = Fixture::new();
    fixture.publish(300);
    fixture.drain();
    fixture.runner.signal(libc::SIGTERM);
    let _ = fixture.peer.read_to_eof();
    assert_eq!(fixture.runner.wait_exit(), EXIT_CLEAN);
    let last = fixture.runner.line_starting("recorder: ended");
    assert!(last.contains("the session is over"), "{last}");

    let recorded = read(fixture.dir.path());
    assert_eq!(recorded.header.generation, 3);
    assert_eq!(recorded.header.identity, [0x1D; 32]);
    let sub = SubscribeView::parse(&recorded.header.subscription).unwrap();
    assert_eq!(sub.owner_programs.get(0), Some(&OWNER));
    assert_eq!(sub.accounts.get(0), Some(&ACCOUNT));
    let end = recorded.end.unwrap();
    assert_eq!(
        (end.reason, end.dropped, end.unwritten),
        (END_SESSION, 0, 0)
    );
    assert_eq!((recorded.tail, recorded.gaps), (Tail::Whole, 0));
    assert_eq!(recorded.losses, 1);
    assert!(recorded.caught_up > 0);
    let (filler, records): (Vec<_>, Vec<_>) = recorded
        .records
        .into_iter()
        .partition(|(_, _, _, payload)| fixture.filler.contains(payload));
    let filler: Vec<_> = filler.into_iter().map(|record| record.3).collect();
    assert!(!filler.is_empty() && filler == fixture.filler);
    assert!(by_ring(records) == by_ring(fixture.sent.clone()));
    let mode = fs::read_dir(fixture.dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .find(|entry| entry.file_name().to_string_lossy().ends_with(".mevfeed"))
        .unwrap()
        .metadata()
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// SIGKILL: what had reached the files is read, and is what was sent.
#[test]
fn a_killed_recorder_leaves_files_that_can_be_read() {
    let mut fixture = Fixture::new();
    fixture.publish(200);
    fixture.drain();
    let dir = fixture.dir.path().to_path_buf();
    // A block is written 250 ms after its first record at the latest, if
    // the feed goes on.
    let (sent, filler) = (fixture.sent.len(), fixture.filler.len());
    std::thread::sleep(Duration::from_millis(300));
    fixture.publish(1);
    fixture.drain();
    wait_until(Some(&mut fixture.runner), "the records on disk", || {
        read(&dir).records.len() >= sent + filler
    });
    fixture.publish(50);
    fixture.runner.signal(libc::SIGKILL);
    let _ = fixture.runner.wait_status();
    let recorded = read(&dir);
    assert_eq!((recorded.end, recorded.gaps), (None, 0));
    let sent = by_ring(fixture.sent.clone());
    for ring in 0..=K {
        let of = |records: &[Published]| -> Vec<Published> {
            let mut records = records.to_vec();
            records.retain(|record| record.0 == ring && !fixture.filler.contains(&record.3));
            records
        };
        let (written, sent) = (of(&recorded.records), of(&sent));
        assert!(written[..] == sent[..written.len()], "ring {ring}");
        assert!(!written.is_empty(), "ring {ring}");
    }
}

#[test]
fn without_settings_the_runner_exits_with_4() {
    let dir = TempDir::new("record");
    let listener = Listener::bind(&dir);
    let validator = Validator::new();
    let session = validator.session(1);
    let args = runner_args(&dir, "# nothing yet\n");
    let mut runner = Runner::spawn(&listener.path, &args);
    let mut peer = listener.accept(&mut runner);
    peer.read_hello(runner.pid());
    peer.send_welcome(&validator, &session, false);
    assert_eq!(runner.wait_exit(), EXIT_MODULE);
    let log = runner.lines().join("\n");
    assert!(log.contains("recorder: not started: settings"), "{log}");
}

/// The recorder behind the real host and the real runner at a steady rate:
/// nothing is lost on the way and every record is in the files. Takes as
/// long as it is told, so it is run by hand, in a release build:
/// `MEV_LOAD_DIR` (on a real disk), `MEV_LOAD_RATE` records per second,
/// `MEV_LOAD_BYTES` each, `MEV_LOAD_SECS`.
#[test]
#[ignore = "a load test, run by hand"]
fn nothing_is_lost_at_a_steady_rate() {
    let number = |name: &str, default: u64| {
        std::env::var(name).map_or(default, |value| value.parse().unwrap())
    };
    let rate = number("MEV_LOAD_RATE", 42_000);
    let bytes = usize::try_from(number("MEV_LOAD_BYTES", 2_000)).unwrap();
    let records = rate * number("MEV_LOAD_SECS", 60);
    let dir = TempDir::new("record");
    let files = std::env::var("MEV_LOAD_DIR").map_or(dir.path().to_path_buf(), PathBuf::from);
    let socket = dir.path().join(SOCKET_NAME);
    let mut config = mev_host::HostConfig::new(socket.clone());
    config.validator_version = "load".to_string();
    config.timing.tap_share_ppm = 1_000_000;
    let host = mev_host::Host::new(config).unwrap();
    host.start_service().unwrap();
    host.start_accepting().unwrap();
    let settings = format!(
        "owners={}
dir={}
max_bytes=20000000000
min_free_bytes=1000000000
stats_secs=10
",
        hex(&OWNER),
        files.display(),
    );
    let mut runner = Runner::spawn(&socket, &runner_args(&dir, &settings));
    wait_until(Some(&mut runner), "the subscription", || {
        host.status().totals.ring3_service_hold_count > 0
    });
    // Four threads, each with a ring of its own, one record after the other.
    const THREADS: u64 = 4;
    let mut body = vec![0x5A; bytes.next_multiple_of(16)];
    let refused: u64 = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS)
            .map(|thread| {
                let (mut publisher, mut body) =
                    (host.publisher(), std::mem::take(&mut body.clone()));
                scope.spawn(move || {
                    let start = std::time::Instant::now();
                    let mut refused = 0;
                    for n in (thread..records).step_by(usize::try_from(THREADS).unwrap()) {
                        let due = Duration::from_nanos(n * 1_000_000_000 / rate);
                        if let Some(left) = due.checked_sub(start.elapsed()) {
                            std::thread::sleep(left);
                        }
                        body[32..40].copy_from_slice(&n.to_le_bytes());
                        let mut tap = publisher.tap().unwrap();
                        let outcome = tap.publish(KIND_TX_COMMIT, body.len(), |out, stamp| {
                            out.copy_from_slice(&body);
                            out[..8].copy_from_slice(&stamp.to_le_bytes());
                            Some(body.len())
                        });
                        refused +=
                            u64::from(!matches!(outcome, mev_host::Publish::Published { .. }));
                    }
                    refused
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .sum()
    });
    body.clear();
    // The module is behind by at most what its rings hold.
    std::thread::sleep(Duration::from_secs(1));
    host.shutdown();
    if runner.try_exit().is_none() {
        runner.signal(libc::SIGTERM);
    }
    let _ = runner.wait_status();

    let (id, _) = recordings(&files).unwrap().pop_first().unwrap();
    let mut reader = Reader::open(&files, id).unwrap();
    let (mut found, mut losses, mut gaps, mut end) = (0u64, 0u64, 0u64, None);
    let mut seen = vec![false; usize::try_from(records).unwrap()];
    while let Some(entry) = reader.next_entry().unwrap() {
        match (entry.head.entry_type, entry.head.kind) {
            (ENTRY_RECORD, KIND_TX_COMMIT) => {
                let n = u64::from_le_bytes(entry.payload[32..40].try_into().unwrap());
                let seen = &mut seen[usize::try_from(n).unwrap()];
                assert!(!std::mem::replace(seen, true), "record {n} is there twice");
                found += 1;
            }
            (ENTRY_RECORD, KIND_LOSS) => losses += 1,
            (ENTRY_GAP, _) => gaps += 1,
            (ENTRY_END, _) => end = End::parse(entry.payload),
            _ => {}
        }
    }
    eprintln!(
        "{records} at {rate}/s: refused {refused}, recorded {found}, LOSS {losses}, gaps {gaps}, \
         {end:?}"
    );
    assert_eq!((refused, losses, gaps, found), (0, 0, 0, records));
    assert_eq!(end.map(|end| (end.dropped, end.unwritten)), Some((0, 0)));
}
