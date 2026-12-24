//! Validator and runner roles in two processes over real sealed memfds.
//!
//! The parent test is the validator. It re-executes this test binary as the
//! runner (a fresh address space, not a fork) and passes the two memfds as
//! inherited descriptors. There is no session service: the test hands over
//! the layout by using the same configuration on both sides.
//!
//! Covered: seals as seen from the peer process, feed records through V,
//! inject records through R, generation-tagged tails, and real shared-futex
//! wakes in both directions, including the deferred (suppressed) wake that
//! the helper performs and a park that ends by timeout. One feed notification,
//! direct or from the helper, wakes the runners of both a replaced and the
//! current session; an inject notification wakes one waiter.
#![cfg(all(target_os = "linux", not(loom)))]
#![allow(clippy::arithmetic_side_effects)]

use {
    mev_api::{
        access::{Load32, Load64, Store32, Store64},
        epoch::FeedPoll,
        layout::{KIND_INJECT_REQUEST, Layout, LayoutConfig, Limits, VALIDATOR_STATE_LIVE},
        park::{
            DeferredWake, PARK_TIMEOUT_CAP_NS, ParkOutcome, ServiceAction, TokenBucket,
            WaitOutcome, WaitWord, WakeAction, WakeWord, park, wake_after_publish,
        },
        ring::Poll,
        shm::{PageKind, Readiness, RunnerRegions, RunnerRing, ValidatorRegion, WaitCell},
    },
    std::{
        cell::RefCell,
        os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        process::{Child, Command, ExitStatus},
        sync::atomic::{AtomicU32, Ordering},
        thread,
        time::{Duration, Instant},
    },
};

const ROLE_ENV: &str = "MEV_API_TWO_PROCESS_ROLE";
const V_FD_ENV: &str = "MEV_API_TWO_PROCESS_V_FD";
const R_FD_ENV: &str = "MEV_API_TWO_PROCESS_R_FD";

const GENERATION: u64 = 1;
const DIRECT_CYCLES: u64 = 100;
const DEFERRED_CYCLES: u64 = 100;
const INJECT_CYCLES: u64 = 50;
const KIND_DATA: u16 = 1;
const KIND_DONE: u16 = 2;
const STATS_TAG: u64 = u64::MAX;
const PATTERN_BYTES: usize = 200;
const SETTLE: Duration = Duration::from_millis(1);
const DEADLINE: Duration = Duration::from_secs(60);
const STALE_GENERATION: u64 = 1;
const CURRENT_GENERATION: u64 = 2;
const BROADCAST_ATTEMPTS: u32 = 10;
const WAITER_TIMEOUT_NS: u64 = 10_000_000_000;

fn config() -> LayoutConfig {
    LayoutConfig {
        feed_ring_count: 4,
        feed_ring_bytes: 65_536,
        inject_ring_bytes: 32_768,
        query_ring_bytes: 65_536,
    }
}

fn limits() -> Limits {
    Limits {
        max_record_bytes: 4096,
        ..Limits::default()
    }
}

fn pattern(index: u64) -> Vec<u8> {
    (0..PATTERN_BYTES)
        .map(|i| (index as u8).wrapping_mul(31).wrapping_add(i as u8))
        .collect()
}

fn matches_pattern(payload: &[u8], index: u64) -> bool {
    payload.len() >= PATTERN_BYTES
        && payload[..PATTERN_BYTES] == pattern(index)[..]
        && payload[PATTERN_BYTES..].iter().all(|byte| *byte == 0)
}

fn word(payload: &[u8], index: usize) -> u64 {
    u64::from_le_bytes(payload[index * 8..index * 8 + 8].try_into().unwrap())
}

fn now_ns(start: Instant) -> u64 {
    start.elapsed().as_nanos() as u64
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap()
}

/// The runner process. Killed and reaped when the test ends, however it ends.
struct KillOnDrop(RefCell<Child>);

impl KillOnDrop {
    fn id(&self) -> u32 {
        self.0.borrow().id()
    }

    fn try_wait(&self) -> Option<ExitStatus> {
        self.0.borrow_mut().try_wait().unwrap()
    }

    fn wait(&self) -> ExitStatus {
        self.0.borrow_mut().wait().unwrap()
    }
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let child = self.0.get_mut();
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// Polls `condition` until it holds. Fails if the peer process exited or the
/// deadline passed, so no step can hang.
fn wait_until(child: Option<&KillOnDrop>, what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + DEADLINE;
    while !condition() {
        if let Some(child) = child {
            let exited = child.try_wait();
            assert!(
                exited.is_none(),
                "runner exited ({exited:?}) while waiting for {what}"
            );
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_micros(50));
    }
}

/// A duplicate without `FD_CLOEXEC`, so the re-executed child inherits it.
fn inheritable(fd: BorrowedFd<'_>) -> OwnedFd {
    // SAFETY: plain system call on a descriptor the test holds.
    let raw = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD, 3) };
    assert!(raw >= 0, "F_DUPFD failed: {}", errno());
    // SAFETY: `raw` is a new descriptor that nothing else owns.
    unsafe { OwnedFd::from_raw_fd(raw) }
}

/// Re-executes this test binary in `role` with duplicates of the two fds.
fn spawn_child(role: &str, v: BorrowedFd<'_>, r: BorrowedFd<'_>) -> KillOnDrop {
    let v_child = inheritable(v);
    let r_child = inheritable(r);
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["child_entry", "--exact", "--ignored", "--nocapture"])
        .env(ROLE_ENV, role)
        .env(V_FD_ENV, v_child.as_raw_fd().to_string())
        .env(R_FD_ENV, r_child.as_raw_fd().to_string())
        .spawn()
        .unwrap();
    KillOnDrop(RefCell::new(child))
}

fn thread_id() -> u32 {
    // SAFETY: `gettid` has no arguments and cannot fail.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) };
    u32::try_from(tid).unwrap()
}

/// Whether the thread is in an interruptible sleep. Only meaningful once the
/// thread has announced that the next thing it blocks on is the futex.
fn is_asleep(pid: u32, tid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")).is_ok_and(|stat| {
        // The state follows the parenthesised command name.
        stat.rsplit_once(") ")
            .is_some_and(|(_, rest)| rest.starts_with('S'))
    })
}

#[test]
fn two_process_feed_inject_and_futex() {
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let report = region.report();
    if report.page_kind == PageKind::Regular {
        eprintln!(
            "UNSUPPORTED on this host: hugetlb V ({:?}); this run uses regular pages",
            report.huge_error
        );
    }
    if let Some(errno) = report.mlock_errno {
        eprintln!("UNSUPPORTED on this host: mlock of V (errno {errno})");
    }
    let session = region.new_session(GENERATION).unwrap();

    let child = spawn_child("runner", region.fd(), session.fd());

    let vc = region.control().unwrap();
    let sc = session.control().unwrap();
    let mut producer = region.take_ring_producer(0).unwrap();
    let tail = session.ring_tail(0).unwrap();
    let mut inject = session.take_inject_consumer().unwrap();
    let mut inject_tail = region.take_inject_tail().unwrap();
    // The validator's order: LIVE, then the generation.
    vc.validator_state.store_seq_cst(VALIDATOR_STATE_LIVE);
    vc.generation.store_seq_cst(GENERATION);
    vc.rings_high_watermark.store_seq_cst(1);

    // The runner reports ready some time after it was started; until then
    // the word reads as pending, and it never holds an undefined value.
    wait_until(Some(&child), "runner_ready", || {
        sc.readiness().expect("runner_ready value") == Readiness::Ready
    });

    // Feed direction. Every cycle publishes one record to a consumer that
    // has drained the ring and announced that it is parked.
    let start = Instant::now();
    let deferred = DeferredWake::new();
    let mut published = 0u64;
    let (mut direct_hits, mut direct_misses) = (0u64, 0u64);
    let (mut deferred_hits, mut deferred_misses) = (0u64, 0u64);
    let settle = |head: u64| {
        wait_until(Some(&child), "the runner to drain the feed ring", || {
            tail.load() == head
        });
        wait_until(Some(&child), "the runner to park", || {
            sc.feed_parked.load_seq_cst() == 1
        });
        // Let it get from the flag store into the kernel.
        thread::sleep(SETTLE);
    };
    for cycle in 0..DIRECT_CYCLES + DEFERRED_CYCLES {
        settle(producer.state().head());
        producer
            .publish(&tail, KIND_DATA, 0, &pattern(published))
            .unwrap();
        published += 1;
        let now = now_ns(start);
        if cycle < DIRECT_CYCLES {
            let mut bucket = TokenBucket::new(now);
            match wake_after_publish(&vc.feed_wake, &sc.feed_parked, &mut bucket, &deferred, now) {
                WakeAction::Direct { woken: 1 } => direct_hits += 1,
                WakeAction::Direct { woken: 0 } | WakeAction::NotParked => direct_misses += 1,
                other => panic!("unexpected {other:?}"),
            }
        } else {
            // An empty bucket suppresses the direct wake; the helper tick
            // delivers it.
            let mut bucket = TokenBucket::exhausted(now);
            match wake_after_publish(&vc.feed_wake, &sc.feed_parked, &mut bucket, &deferred, now) {
                WakeAction::Deferred => match deferred.service(&vc.feed_wake) {
                    ServiceAction::Woke { woken: 1 } => deferred_hits += 1,
                    ServiceAction::Woke { woken: 0 } => deferred_misses += 1,
                    other => panic!("unexpected {other:?}"),
                },
                WakeAction::NotParked => {
                    assert_eq!(deferred.service(&vc.feed_wake), ServiceAction::Idle);
                    deferred_misses += 1;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }
    assert_eq!(producer.state().dropped(), 0);

    // No publish for longer than the park cap: the runner's wait must end by
    // timeout, not by a wake.
    settle(producer.state().head());
    thread::sleep(Duration::from_nanos(PARK_TIMEOUT_CAP_NS) + Duration::from_millis(200));

    settle(producer.state().head());
    producer.publish(&tail, KIND_DONE, 0, &[]).unwrap();
    let now = now_ns(start);
    wake_after_publish(
        &vc.feed_wake,
        &sc.feed_parked,
        &mut TokenBucket::new(now),
        &deferred,
        now,
    );

    // Inject direction: this side parks on the runner's futex word in R.
    enum Got {
        Empty,
        Record(Vec<u8>),
    }
    let mut inject_seen = 0u64;
    let mut parent_woken = 0u64;
    let stats = loop {
        let got = match inject.poll().expect("inject ring fault") {
            Poll::Record(view) => {
                assert_eq!(view.header().kind, KIND_INJECT_REQUEST);
                Got::Record(view.payload().to_vec())
            }
            Poll::Empty => Got::Empty,
            Poll::Loss(loss) => panic!("unexpected {loss:?}"),
        };
        match got {
            Got::Record(payload) if word(&payload, 0) == STATS_TAG => break payload,
            Got::Record(payload) => {
                assert_eq!(word(&payload, 0), inject_seen);
                assert!(matches_pattern(&payload[8..], inject_seen));
                inject_seen += 1;
            }
            Got::Empty => {
                assert!(inject_tail.publish(GENERATION, inject.tail()));
                let exited = child.try_wait();
                assert!(exited.is_none(), "runner exited early: {exited:?}");
                assert!(start.elapsed() < DEADLINE * 2, "inject phase timed out");
                let outcome = park(
                    &sc.inject_wake,
                    &vc.inject_parked,
                    PARK_TIMEOUT_CAP_NS,
                    || !inject.is_idle(),
                );
                if outcome == ParkOutcome::Waited(WaitOutcome::Woken) {
                    parent_woken += 1;
                }
            }
        }
    };
    assert!(inject_tail.publish(GENERATION, inject.tail()));

    let status = child.wait();
    assert!(status.success(), "runner failed: {status:?}");
    // The runner's view of the validator's informational drop counter was
    // checked in the child; nothing was dropped on this side either.
    assert_eq!(producer.state().dropped(), 0);

    let (feed_records, feed_bad, child_woken, child_timed_out, inject_hits) = (
        word(&stats, 1),
        word(&stats, 2),
        word(&stats, 3),
        word(&stats, 4),
        word(&stats, 5),
    );
    eprintln!(
        "feed: published {published}, delivered {feed_records}, corrupt {feed_bad}; direct wakes \
         {direct_hits} hit / {direct_misses} miss; deferred wakes {deferred_hits} hit / \
         {deferred_misses} miss; runner waits woken {child_woken}, timed out {child_timed_out}; \
         inject: delivered {inject_seen}, runner wakes hit {inject_hits}, validator waits woken \
         {parent_woken}"
    );
    assert_eq!(feed_records, published);
    assert_eq!(feed_bad, 0);
    assert_eq!(inject_seen, INJECT_CYCLES);
    // The kernel reported a woken waiter for a direct wake and for a
    // deferred one, and the runner's waits saw at least those wakes.
    assert!(direct_hits > 0);
    assert!(deferred_hits > 0);
    assert!(child_woken >= direct_hits + deferred_hits);
    assert!(child_timed_out > 0);
    // The other direction: the runner's wake hit this process while it was
    // asleep on a word in the read-only mapping of R.
    assert!(inject_hits > 0);
    assert!(parent_woken >= inject_hits);
}

#[derive(Clone, Copy, Debug)]
enum WakePath {
    Direct,
    Helper,
}

/// Puts the runners of a replaced and of the current session to sleep on the
/// feed word, then publishes with one notification. Returns `false` if the
/// notification did not find both asleep (a park can time out at any moment);
/// the children are killed and reaped on every way out.
fn notify_both_observers(path: WakePath) -> bool {
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let stale = region.new_session(STALE_GENERATION).unwrap();
    let current = region.new_session(CURRENT_GENERATION).unwrap();
    let vc = region.control().unwrap();
    let mut producer = region.take_ring_producer(0).unwrap();
    let tail = current.ring_tail(0).unwrap();
    // The validator's order: LIVE, then the generation.
    vc.validator_state.store_seq_cst(VALIDATOR_STATE_LIVE);
    vc.generation.store_seq_cst(STALE_GENERATION);
    vc.rings_high_watermark.store_seq_cst(1);

    let observers =
        [("stale-observer", &stale), ("current-observer", &current)].map(|(role, session)| {
            (
                spawn_child(role, region.fd(), session.fd()),
                session.control().unwrap(),
            )
        });
    // Each observer stores its thread id in its heartbeat word on the way
    // into the wait.
    wait_until(None, "both observers to sleep", || {
        observers.iter().all(|(child, sc)| {
            assert!(child.try_wait().is_none(), "observer exited early");
            let tid = u32::try_from(sc.heartbeat.load_seq_cst()).unwrap();
            tid != 0 && sc.feed_parked.load_seq_cst() == 1 && is_asleep(child.id(), tid)
        })
    });

    vc.generation.store_seq_cst(CURRENT_GENERATION);
    producer.publish(&tail, KIND_DATA, 0, &pattern(0)).unwrap();
    let parked = &observers[1].1.feed_parked;
    let deferred = DeferredWake::for_feed(CURRENT_GENERATION);
    let mut bucket = match path {
        WakePath::Direct => TokenBucket::new(0),
        WakePath::Helper => TokenBucket::exhausted(0),
    };
    let action = wake_after_publish(&vc.feed_wake, parked, &mut bucket, &deferred, 0);
    let woken = match (path, action) {
        (_, WakeAction::NotParked) => return false,
        (WakePath::Direct, WakeAction::Direct { woken }) => woken,
        (WakePath::Helper, WakeAction::Deferred) => match deferred.service(&vc.feed_wake) {
            ServiceAction::Woke { woken } => woken,
            other => panic!("unexpected {other:?}"),
        },
        other => panic!("unexpected {other:?}"),
    };
    if woken != 2 {
        return false;
    }
    for (child, _) in &observers {
        wait_until(None, "an observer to leave", || child.try_wait().is_some());
        let status = child.wait();
        assert!(status.success(), "observer failed: {status:?}");
    }
    true
}

#[test]
fn one_feed_notification_wakes_stale_and_current_runners() {
    for path in [WakePath::Direct, WakePath::Helper] {
        assert!(
            (0..BROADCAST_ATTEMPTS).any(|_| notify_both_observers(path)),
            "{path:?}: no notification woke both observers"
        );
    }
}

/// Puts two threads to sleep on `wait` and expects each call of `wake_one` to
/// wake exactly one of them.
fn assert_wakes_one_at_a_time(wait: &WaitCell, wake_one: impl Fn() -> Result<u32, i32>) {
    let expected = wait.snapshot();
    let tids = [AtomicU32::new(0), AtomicU32::new(0)];
    thread::scope(|scope| {
        let waiters = tids.each_ref().map(|slot| {
            scope.spawn(move || {
                slot.store(thread_id(), Ordering::SeqCst);
                wait.wait(expected, WAITER_TIMEOUT_NS)
            })
        });
        wait_until(None, "both waiters to sleep", || {
            tids.iter().all(|slot| {
                let tid = slot.load(Ordering::SeqCst);
                tid != 0 && is_asleep(std::process::id(), tid)
            })
        });
        assert_eq!(wake_one(), Ok(1));
        assert_eq!(wake_one(), Ok(1));
        for waiter in waiters {
            assert_eq!(waiter.join().unwrap(), WaitOutcome::Woken);
        }
    });
}

#[test]
fn inject_notification_and_explicit_feed_wake_reach_one_waiter() {
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let session = region.new_session(GENERATION).unwrap();
    let runner = RunnerRegions::attach(
        region.fd().try_clone_to_owned().unwrap(),
        session.fd().try_clone_to_owned().unwrap(),
        &region.layout().welcome(),
        region.limits(),
        GENERATION,
    )
    .unwrap();
    let vc = region.control().unwrap();
    let sc = session.control().unwrap();
    let rc = runner.control().unwrap();

    assert_wakes_one_at_a_time(&sc.inject_wake, || rc.inject_wake.notify());
    // An explicit count stays explicit on the feed word.
    assert_wakes_one_at_a_time(&rc.feed_wake, || vc.feed_wake.wake(1));
}

/// What the runner process is not allowed to do with the fds it was given.
fn assert_peer_cannot_tamper(v: BorrowedFd<'_>, r: BorrowedFd<'_>, layout: &Layout) {
    let failed = |result: libc::c_int| (result != 0).then(errno);
    for (fd, bytes) in [(v, layout.v_bytes()), (r, layout.r_bytes())] {
        let raw = fd.as_raw_fd();
        // SAFETY: plain system calls on inherited descriptors.
        assert_eq!(
            failed(unsafe { libc::ftruncate(raw, 0) }),
            Some(libc::EPERM)
        );
        // SAFETY: as above.
        let grow = unsafe { libc::ftruncate(raw, (bytes * 2) as libc::off_t) };
        assert_eq!(failed(grow), Some(libc::EPERM));
        // SAFETY: as above.
        let sealed = unsafe { libc::fcntl(raw, libc::F_ADD_SEALS, libc::F_SEAL_WRITE) };
        assert_eq!(failed(sealed), Some(libc::EPERM));
    }

    let raw = v.as_raw_fd();
    let len = layout.v_bytes() as usize;
    // SAFETY: a new mapping at a kernel-chosen address; expected to fail.
    let writable = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            raw,
            0,
        )
    };
    assert_eq!(writable, libc::MAP_FAILED, "writable shared mapping of V");
    assert_eq!(errno(), libc::EPERM);

    // SAFETY: a new read-only mapping at a kernel-chosen address.
    let read_only = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            len,
            libc::PROT_READ,
            libc::MAP_SHARED,
            raw,
            0,
        )
    };
    assert_ne!(read_only, libc::MAP_FAILED);
    // SAFETY: the range is the mapping just created; expected to fail.
    let upgraded = unsafe { libc::mprotect(read_only, len, libc::PROT_READ | libc::PROT_WRITE) };
    assert_eq!(failed(upgraded), Some(libc::EACCES));
    // SAFETY: the range is the mapping just created.
    assert_eq!(unsafe { libc::munmap(read_only, len) }, 0);

    let byte = [1u8];
    // SAFETY: `byte` is valid for one byte; expected to fail.
    let written = unsafe { libc::pwrite(raw, byte.as_ptr().cast(), 1, 0) };
    assert_eq!(written, -1, "write to V");
    // SAFETY: plain system call; expected to fail.
    let punched = unsafe {
        libc::fallocate(
            raw,
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            0,
            (2 << 20) as libc::off_t,
        )
    };
    assert_eq!(failed(punched), Some(libc::EPERM), "hole punch in V");
}

fn inherited_fd(name: &str) -> OwnedFd {
    let raw: i32 = std::env::var(name).unwrap().parse().unwrap();
    // SAFETY: the parent duplicated this descriptor for this process only.
    unsafe { OwnedFd::from_raw_fd(raw) }
}

fn runner_child() {
    use std::os::fd::AsFd;

    let v = inherited_fd(V_FD_ENV);
    let r = inherited_fd(R_FD_ENV);
    let layout = Layout::new(&config()).unwrap();
    assert_peer_cannot_tamper(v.as_fd(), r.as_fd(), &layout);

    let regions = RunnerRegions::attach(v, r, &layout.welcome(), &limits(), GENERATION).unwrap();
    let rc = regions.control().unwrap();
    let mut ring = regions.take_ring(0).unwrap();
    let mut inject = regions.take_inject_producer().unwrap();
    rc.announce_ready();

    let start = Instant::now();
    let (mut records, mut bad, mut woken, mut timed_out) = (0u64, 0u64, 0u64, 0u64);
    let mut done = false;
    while !done {
        loop {
            match ring.poll().expect("feed ring fault") {
                FeedPoll::Record(view) if view.header().kind == KIND_DONE => done = true,
                FeedPoll::Record(view) => {
                    if view.header().kind != KIND_DATA || !matches_pattern(view.payload(), records)
                    {
                        bad += 1;
                    }
                    records += 1;
                }
                FeedPoll::Empty | FeedPoll::Inactive => break,
                FeedPoll::Stale => panic!("ring went stale"),
                FeedPoll::Loss(loss) => panic!("unexpected {loss:?}"),
            }
        }
        ring.mirror_tail();
        if done {
            break;
        }
        assert!(start.elapsed() < DEADLINE, "feed phase timed out");
        match park(&rc.feed_wake, &rc.feed_parked, PARK_TIMEOUT_CAP_NS, || {
            !ring.is_idle()
        }) {
            ParkOutcome::Waited(WaitOutcome::Woken) => woken += 1,
            ParkOutcome::Waited(WaitOutcome::TimedOut) => timed_out += 1,
            ParkOutcome::Waited(WaitOutcome::Error(errno)) => panic!("futex wait errno {errno}"),
            ParkOutcome::Ready | ParkOutcome::Waited(_) => {}
        }
    }

    assert_eq!(ring.dropped(), 0);

    // Inject direction: publish to a validator that announced it is parked on
    // this session's futex word.
    let deferred = DeferredWake::new();
    let mut inject_hits = 0u64;
    for index in 0..=INJECT_CYCLES {
        wait_until(None, "the validator's inject tail", || {
            inject.consumer_tail() == Some(inject.state().head())
        });
        wait_until(None, "the validator to park", || {
            rc.inject_parked.load_seq_cst() == 1
        });
        thread::sleep(SETTLE);
        let mut payload = Vec::new();
        if index < INJECT_CYCLES {
            payload.extend_from_slice(&index.to_le_bytes());
            payload.extend_from_slice(&pattern(index));
        } else {
            for value in [STATS_TAG, records, bad, woken, timed_out, inject_hits] {
                payload.extend_from_slice(&value.to_le_bytes());
            }
        }
        inject
            .publish(KIND_INJECT_REQUEST, 0, &payload)
            .expect("inject publish");
        let now = now_ns(start);
        let mut bucket = TokenBucket::new(now);
        match wake_after_publish(
            &rc.inject_wake,
            &rc.inject_parked,
            &mut bucket,
            &deferred,
            now,
        ) {
            WakeAction::Direct { woken: 1 } => inject_hits += 1,
            WakeAction::Direct { woken: 0 } | WakeAction::NotParked => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(inject.state().dropped(), 0);
}

/// A runner of session `generation` that only parks. The current session
/// leaves when it has a record, a replaced one when it sees its successor.
fn observer_child(generation: u64) {
    let v = inherited_fd(V_FD_ENV);
    let r = inherited_fd(R_FD_ENV);
    let layout = Layout::new(&config()).unwrap();
    let regions = RunnerRegions::attach(v, r, &layout.welcome(), &limits(), generation).unwrap();
    let rc = regions.control().unwrap();
    let mut ring = regions.take_ring(0).unwrap();
    let current = generation == CURRENT_GENERATION;
    let ready = |ring: &RunnerRing| {
        if current {
            !ring.is_idle()
        } else {
            rc.generation.load_seq_cst() != generation
        }
    };

    let tid = u64::from(thread_id());
    let start = Instant::now();
    let mut last_park = None;
    while !ready(&ring) {
        assert!(start.elapsed() < DEADLINE, "observer timed out");
        last_park = Some(park(
            &rc.feed_wake,
            &rc.feed_parked,
            PARK_TIMEOUT_CAP_NS,
            || {
                let ready = ready(&ring);
                if !ready {
                    rc.heartbeat.store_seq_cst(tid);
                }
                ready
            },
        ));
    }
    // The parent requires success only after the kernel reported two woken
    // waiters, and then this wait was one of them. After a missed attempt the
    // exit status is ignored.
    assert_eq!(last_park, Some(ParkOutcome::Waited(WaitOutcome::Woken)));
    assert_eq!(rc.generation.load_seq_cst(), CURRENT_GENERATION);
    if current {
        match ring.poll().expect("feed ring fault") {
            FeedPoll::Record(view) => assert!(matches_pattern(view.payload(), 0)),
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// Entry point of the re-executed runner processes. Does nothing unless the
/// parent test set the role.
#[test]
#[ignore = "re-executed by the two-process tests"]
fn child_entry() {
    match std::env::var(ROLE_ENV).as_deref() {
        Ok("runner") => runner_child(),
        Ok("stale-observer") => observer_child(STALE_GENERATION),
        Ok("current-observer") => observer_child(CURRENT_GENERATION),
        _ => {}
    }
}
