//! Retired R memory (design 23.2) through the host's normal entry points.
//!
//! The parent test is the validator: a real `Host` with its control socket.
//! It re-executes this test binary as one cooperating peer process (a fresh
//! address space, not a fork). That one process attaches generation after
//! generation over the real socket (Hello, Welcome with V and R in
//! `SCM_RIGHTS`, `RunnerRegions::attach`) and never lets go of anything: for
//! every generation it keeps a descriptor of R and the `MAP_SHARED` mapping
//! of the attached regions until the end of the test, and it touches none of
//! those mappings again after `runner_ready` until the parent has finished
//! its checks.
//!
//! The parent keeps no descriptor of R of its own: it reads the size, the
//! allocated blocks (`st_blocks`) and the full seal mask of each R through
//! the peer's descriptor (`/proc/<pid>/fd/<n>`), opened for one sample and
//! closed again.
//!
//! The two sides are coordinated with small files beside the socket, written
//! under another name and renamed into place; every wait has a deadline and
//! the peer is killed and reaped when the test ends, however it ends.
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
        control::{DetachReason, RejectCode},
        layout::Layout,
        wire::KIND_TX_COMMIT,
    },
    mev_host::{Host, HostError, Publish},
    nix::{
        fcntl::{FcntlArg, fcntl},
        libc,
    },
    std::{
        fs::{self, File},
        os::{fd::AsRawFd, unix::fs::MetadataExt},
        path::{Path, PathBuf},
        process::{Child, Command, ExitStatus},
        thread,
        time::{Duration, Instant},
    },
};

const ROLE_ENV: &str = "MEV_HOST_RETIRED_R_ROLE";
const DIR_ENV: &str = "MEV_HOST_RETIRED_R_DIR";

/// Attach and become ready.
const ATTACH: &str = "attach";
/// Take the Welcome and never become ready.
const GREET: &str = "greet";
/// Touch every held mapping again and exit.
const FINISH: &str = "finish";

const SIZE_SEALS: libc::c_int = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
const WRITE_SEALS: libc::c_int = libc::F_SEAL_WRITE | libc::F_SEAL_FUTURE_WRITE;

/// What `fstat` and `F_GET_SEALS` say about one R.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Facts {
    size: u64,
    /// `st_blocks`: 512-byte units actually allocated.
    blocks: u64,
    /// The full seal mask.
    seals: libc::c_int,
}

impl Facts {
    /// Through descriptor `fd` of process `pid`, opened only for the sample.
    fn of_peer(pid: u32, fd: i32) -> Self {
        let file = File::open(format!("/proc/{pid}/fd/{fd}")).unwrap();
        let meta = file.metadata().unwrap();
        Self {
            size: meta.size(),
            blocks: meta.blocks(),
            seals: fcntl(&file, FcntlArg::F_GET_SEALS).unwrap(),
        }
    }
}

/// Writes `content` under another name and renames it to `name`, so a reader
/// sees all of it or nothing.
fn post(dir: &Path, name: &str, content: &str) {
    let staged = dir.join(format!("{name}.part"));
    fs::write(&staged, content).unwrap();
    fs::rename(&staged, dir.join(name)).unwrap();
}

/// The cooperating peer process.
struct Peer {
    child: Child,
    dir: PathBuf,
    step: u32,
}

impl Peer {
    fn spawn(dir: &TestDir) -> Self {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["child_entry", "--exact", "--ignored", "--nocapture"])
            .env(ROLE_ENV, "holder")
            .env(DIR_ENV, &dir.0)
            .spawn()
            .unwrap();
        Self {
            child,
            dir: dir.0.clone(),
            step: 0,
        }
    }

    fn exited(&mut self) -> Option<ExitStatus> {
        self.child.try_wait().unwrap()
    }

    /// Posts the next command. For [`ATTACH`] and [`GREET`], waits for the
    /// peer's answer: the generation it was welcomed to and its descriptor
    /// number of that generation's R.
    fn command(&mut self, verb: &str) -> (u64, i32) {
        let step = self.step;
        self.step += 1;
        post(&self.dir, &format!("cmd-{step}"), verb);
        let answer = self.dir.join(format!("ack-{step}"));
        let mut text = None;
        wait_until("the peer's answer", || {
            let exited = self.exited();
            assert!(exited.is_none(), "the peer exited early: {exited:?}");
            text = fs::read_to_string(&answer).ok();
            text.is_some()
        });
        let text = text.unwrap();
        let (generation, fd) = text.split_once(' ').unwrap();
        (generation.parse().unwrap(), fd.parse().unwrap())
    }

    fn facts(&self, fd: i32) -> Facts {
        Facts::of_peer(self.child.id(), fd)
    }

    /// Lets the peer touch its mappings again and waits, bounded, for its
    /// exit.
    fn finish(mut self) -> ExitStatus {
        let step = self.step;
        post(&self.dir, &format!("cmd-{step}"), FINISH);
        let deadline = Instant::now() + DEADLINE;
        loop {
            if let Some(status) = self.exited() {
                return status;
            }
            assert!(Instant::now() < deadline, "the peer did not exit");
            thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One generation as the parent saw it.
struct Row {
    how: &'static str,
    generation: u64,
    fd: i32,
    /// Welcomed, before its end.
    live: Facts,
    /// After its end, once the validator's last reader had left.
    retired: Facts,
}

/// Design 23.2, for every way a generation ends, with one surviving peer
/// process holding the descriptor and the `MAP_SHARED` mapping of all of
/// them:
///
/// 1. replaced while a publisher still pins it: nothing is released under
///    the publisher's guard; everything once the guard is gone;
/// 2. detached (administratively);
/// 3. welcomed but never ready: the pending session is never promoted and
///    its R is released when the attempt is abandoned;
/// 4. live when the host shuts down.
///
/// Each R is fully allocated while live and has no allocated block after
/// its end; its size and its seal mask never change; the earlier ones stay
/// released while the later generations run. Only then does the peer touch
/// its mappings again.
#[test]
fn retired_r_is_released_for_every_end_of_a_generation() {
    let dir = TestDir::new();
    let mut config = config(&dir);
    // The attach interval plays no part here; the pending attempt is
    // abandoned after one second.
    config.timing.attach_interval_ns = 1;
    config.timing.attach_backoff_max_ns = 1;
    config.timing.ready_deadline_ns = 1_000_000_000;
    let host = start(config);
    let r_bytes = Layout::new(&layout()).unwrap().r_bytes();
    let mut peer = Peer::spawn(&dir);
    let mut publisher = host.publisher();
    let attached = |generation: u64| {
        wait_until("the session to be promoted", || {
            let status = host.status();
            status.attached && status.generation == generation
        });
    };
    let mut rows = Vec::new();

    // 1. Replaced while a publisher pins it.
    let (first, first_fd) = peer.command(ATTACH);
    attached(first);
    let tap = publisher.tap().unwrap();
    assert_eq!(tap.generation(), first);
    let live = peer.facts(first_fd);
    let (second, second_fd) = peer.command(ATTACH);
    attached(second);
    wait_until("the retire list", || host.status().retired_sessions == 1);
    // Several rounds of the session thread.
    thread::sleep(Duration::from_millis(50));
    let guarded = peer.facts(first_fd);
    let guarded_retired = host.status().retired_sessions;
    let reclaimed = host.status().reclaimed_sessions;
    drop(tap);
    wait_until("the replaced session to be released", || {
        let status = host.status();
        status.retired_sessions == 0 && status.reclaimed_sessions > reclaimed
    });
    let retired = peer.facts(first_fd);
    eprintln!(
        "generation {first} (replaced): R is {r_bytes} bytes; live {live:?}; under a publisher's \
         guard {guarded:?}; guard gone {retired:?}"
    );
    rows.push(Row {
        how: "replaced",
        generation: first,
        fd: first_fd,
        live,
        retired,
    });

    // 2. Detached administratively.
    let live = peer.facts(second_fd);
    let reclaimed = host.status().reclaimed_sessions;
    assert!(host.request_detach());
    wait_until("the detached session to be released", || {
        let status = host.status();
        !status.attached && status.retired_sessions == 0 && status.reclaimed_sessions > reclaimed
    });
    let retired = peer.facts(second_fd);
    eprintln!("generation {second} (detached): live {live:?}; after {retired:?}");
    rows.push(Row {
        how: "detached",
        generation: second,
        fd: second_fd,
        live,
        retired,
    });

    // 3. Welcomed, never ready.
    let before = host.status();
    let (third, third_fd) = peer.command(GREET);
    let live = peer.facts(third_fd);
    wait_until("the pending session to be abandoned", || {
        host.status().reclaimed_sessions > before.reclaimed_sessions
    });
    let retired = peer.facts(third_fd);
    let after = host.status();
    let never_promoted = !after.attached
        && after.generation == second
        && after.totals.attaches == before.totals.attaches;
    eprintln!(
        "generation {third} (pending, never ready): live {live:?}; after {retired:?}; never \
         promoted {never_promoted}"
    );
    rows.push(Row {
        how: "pending, never promoted",
        generation: third,
        fd: third_fd,
        live,
        retired,
    });

    // 4. Live at shutdown.
    let (fourth, fourth_fd) = peer.command(ATTACH);
    attached(fourth);
    let live = peer.facts(fourth_fd);
    drop(publisher);
    host.shutdown();
    let retired = peer.facts(fourth_fd);
    eprintln!("generation {fourth} (live at shutdown): live {live:?}; after {retired:?}");
    rows.push(Row {
        how: "live at shutdown",
        generation: fourth,
        fd: fourth_fd,
        live,
        retired,
    });

    // The one peer is still there, holding all of them, untouched.
    let exited = peer.exited();
    assert!(exited.is_none(), "the peer exited early: {exited:?}");
    let finals = rows
        .iter()
        .map(|row| peer.facts(row.fd))
        .collect::<Vec<_>>();
    for (row, last) in rows.iter().zip(&finals) {
        eprintln!(
            "generation {} ({}) at the end, peer {} still holding fd {}: {last:?} (seals {:#x})",
            row.generation,
            row.how,
            peer.child.id(),
            row.fd,
            last.seals
        );
    }

    assert_eq!((first, second, third, fourth), (1, 2, 3, 4));
    assert!(
        never_promoted,
        "a runner that never became ready was promoted"
    );
    assert_eq!(
        (guarded, guarded_retired),
        (rows[0].live, 1),
        "released under a publisher's guard"
    );
    for (row, last) in rows.iter().zip(&finals) {
        let (generation, how) = (row.generation, row.how);
        assert_eq!(row.live.size, r_bytes, "generation {generation} ({how})");
        assert_eq!(
            row.live.seals & SIZE_SEALS,
            SIZE_SEALS,
            "generation {generation} ({how}): size seals, mask {:#x}",
            row.live.seals
        );
        assert_eq!(
            row.live.seals & WRITE_SEALS,
            0,
            "generation {generation} ({how}): R carries no write seal, mask {:#x}",
            row.live.seals
        );
        assert!(
            row.live.blocks.saturating_mul(512) >= r_bytes,
            "generation {generation} ({how}): a welcomed R is fully allocated: {:?}",
            row.live
        );
        assert_eq!(
            (row.retired.size, row.retired.seals),
            (row.live.size, row.live.seals),
            "generation {generation} ({how}): size or seal mask changed"
        );
        assert_eq!(
            row.retired.blocks, 0,
            "generation {generation} ({how}): st_blocks did not return to zero while the peer \
             holds its descriptor and mapping"
        );
        assert_eq!(
            *last, row.retired,
            "generation {generation} ({how}): changed while later generations ran"
        );
    }
    let status = host.status();
    assert_eq!(status.retired_sessions, 0);
    assert_eq!(
        (
            status.released_sessions,
            status.unreleased_sessions,
            status.release_errno
        ),
        (4, 0, None),
        "every generation's release is accounted, none refused"
    );

    // Only now does the peer touch its mappings again.
    let status = peer.finish();
    assert!(status.success(), "the peer failed: {status:?}");
}

/// Design 23.2, the bound: once `max_unreleased_sessions` retired sessions
/// could not have their memory released, no further session is admitted.
/// The refusals are reported (count and errno), the session attached at
/// that moment is kept and keeps publishing, a refused attach consumes no
/// generation, and the state is sticky. Below the limit, attaching and
/// replacing go on as usual.
///
/// Every refusal here is the retirement of a real session of this host
/// whose release was made to fail (the release is skipped and reports the
/// errno, as a kernel refusing the hole punch would; no system call is
/// made to fail). It is accounted by the region's own ledger, the one the
/// status reports and the admission compares. What the kernel does with a
/// real R is the test above.
#[test]
fn refused_releases_stop_admission_and_keep_the_live_session() {
    let released = |host: &Host| {
        let status = host.status();
        (
            status.released_sessions,
            status.unreleased_sessions,
            status.release_errno,
        )
    };
    let dir = TestDir::new();
    let mut config = config(&dir);
    config.max_unreleased_sessions = 2;
    let host = start(config);
    let mut first = attach(&host, &dir.socket());
    assert_eq!(released(&host), (0, 0, None));
    assert_eq!(host.status().max_unreleased_sessions, 2);

    // Generation 1 is replaced and its release fails: one refusal, below
    // the limit.
    host.fail_next_releases(1, libc::EOPNOTSUPP);
    let mut second = attach(&host, &dir.socket());
    assert_eq!(second.generation, 2);
    assert_eq!(first.detach_reason(), Some(DetachReason::Replaced));
    wait_until("the first refused release", || {
        host.status().unreleased_sessions == 1
    });
    assert_eq!(released(&host), (0, 1, Some(libc::EOPNOTSUPP)));

    // Below the limit a replacement is admitted, and generation 2 is
    // released as usual; the earlier refusal stays.
    let mut third = attach(&host, &dir.socket());
    assert_eq!(third.generation, 3);
    assert_eq!(second.detach_reason(), Some(DetachReason::Replaced));
    wait_until("a release", || host.status().released_sessions == 1);
    assert_eq!(released(&host), (1, 1, Some(libc::EOPNOTSUPP)));

    // Generation 3 is replaced and its release fails: the limit.
    host.fail_next_releases(1, libc::ENOSYS);
    let mut fourth = attach(&host, &dir.socket());
    assert_eq!(fourth.generation, 4);
    assert_eq!(third.detach_reason(), Some(DetachReason::Replaced));
    wait_until("the second refused release", || {
        host.status().unreleased_sessions == 2
    });
    assert_eq!(released(&host), (1, 2, Some(libc::ENOSYS)));
    // All three were unmapped, released or not.
    wait_until("the reclaim count", || {
        host.status().reclaimed_sessions == 3
    });

    // Refused from now on, with the incumbent untouched and publishing.
    // Past the attach interval (1 ms here), so the refusal is this one.
    thread::sleep(Duration::from_millis(10));
    let rejects = host.status().totals.rejects;
    for _ in 0..2 {
        assert_eq!(
            greet(&dir.socket()).reject_code(),
            Some(RejectCode::ResourceFailure)
        );
        thread::sleep(Duration::from_millis(10));
    }
    fourth.beat();
    assert!(fourth.quiet_for(Duration::from_millis(50)), "no Detach");
    let status = host.status();
    assert!(status.attached);
    assert_eq!(
        status.generation, 4,
        "a refused attach consumes no generation"
    );
    assert_eq!(status.totals.rejects, rejects + 2);
    assert_eq!(released(&host), (1, 2, Some(libc::ENOSYS)));
    let mut publisher = host.publisher();
    let outcome = publisher
        .tap()
        .unwrap()
        .publish(KIND_TX_COMMIT, 64, |_, _| Some(64));
    assert!(matches!(outcome, Publish::Published { .. }), "{outcome:?}");
    let mut ring = fourth.ring(publisher.ring_id().unwrap());
    assert_eq!(wait_record(&mut ring, KIND_TX_COMMIT).len(), 64);

    // The incumbent ends and is released; the bound stays.
    drop(publisher);
    drop(ring);
    drop(fourth);
    wait_until("the disconnect", || {
        let status = host.status();
        !status.attached && status.released_sessions == 2
    });
    thread::sleep(Duration::from_millis(10));
    assert_eq!(
        greet(&dir.socket()).reject_code(),
        Some(RejectCode::ResourceFailure)
    );
    assert_eq!(host.status().generation, 4);
    host.shutdown();
    assert_eq!(released(&host), (2, 2, Some(libc::ENOSYS)), "sticky");
}

/// The limit must be positive: a host with 0 is not created.
#[test]
fn a_zero_unreleased_limit_is_refused() {
    let dir = TestDir::new();
    let mut zero = config(&dir);
    zero.max_unreleased_sessions = 0;
    assert!(matches!(Host::new(zero), Err(HostError::Config(_))));
    let mut one = config(&dir);
    one.max_unreleased_sessions = 1;
    assert!(Host::new(one).is_ok());
}

/// The cooperating peer: carries out the parent's commands in order and
/// keeps every runner it was welcomed as (its descriptor of R, its attached
/// regions and its control stream). It touches no mapping after
/// `runner_ready` until it is told to finish.
fn holder_child() {
    let dir = PathBuf::from(std::env::var_os(DIR_ENV).unwrap());
    let socket = dir.join("s");
    let mut held: Vec<Runner> = Vec::new();
    for step in 0u32.. {
        let command = dir.join(format!("cmd-{step}"));
        let deadline = Instant::now() + DEADLINE;
        let verb = loop {
            if let Ok(verb) = fs::read_to_string(&command) {
                break verb;
            }
            assert!(Instant::now() < deadline, "no command {step}");
            thread::sleep(Duration::from_millis(1));
        };
        match verb.as_str() {
            ATTACH | GREET => {
                let runner = greet(&socket).runner();
                if verb == ATTACH {
                    runner.control.announce_ready();
                }
                post(
                    &dir,
                    &format!("ack-{step}"),
                    &format!("{} {}", runner.generation, runner.r_fd.as_raw_fd()),
                );
                held.push(runner);
            }
            FINISH => break,
            other => panic!("unknown command {other:?}"),
        }
    }
    // The size seals kept every mapping valid: each can be written again.
    for runner in &mut held {
        runner.beat();
        let file = File::from(runner.r_fd.try_clone().unwrap());
        assert!(file.metadata().unwrap().blocks() > 0, "the peer's own page");
    }
    eprintln!(
        "peer {}: wrote to the mappings of {} generations after their release",
        std::process::id(),
        held.len()
    );
}

/// Entry point of the re-executed peer process. Does nothing unless the
/// parent test set the role.
#[test]
#[ignore = "re-executed by the retired-R test"]
fn child_entry() {
    if std::env::var(ROLE_ENV).as_deref() == Ok("holder") {
        holder_child();
    }
}
