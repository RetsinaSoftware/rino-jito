//! Retired R memory (design 23.2), on real sealed memfds from
//! `ValidatorRegion::new_session`.
//!
//! R is allocated and touched by the validator, so its pages stay charged to
//! the validator for as long as anyone holds the descriptor or a mapping. Once
//! the last validator-side reader of a generation has left, the validator
//! releases the pages itself; the size seals keep the peer's mapping valid.
//!
//! The parent test is the validator. For every generation it re-executes this
//! test binary as a cooperating peer (a fresh address space, not a fork) that
//! inherits the R descriptor, maps it `MAP_SHARED`, stores one word and then
//! sleeps without touching the mapping again until the parent has finished
//! its checks. Every peer survives until the end of the test, so each retired
//! generation is still held, by descriptor and by mapping, while the later
//! ones are created and retired.
//!
//! The parent keeps no descriptor of its own for the measurements: it reads
//! the size, the allocated blocks and the seals of each R through the peer's
//! descriptor (`/proc/<pid>/fd/<n>`), opened for the sample and closed again.
#![cfg(all(target_os = "linux", not(loom)))]
#![allow(clippy::arithmetic_side_effects)]

use {
    mev_api::{
        access::Load64,
        layout::{LayoutConfig, Limits, R_HEARTBEAT},
        shm::{ValidatorRegion, reclaim_session_mappings},
    },
    std::{
        fs::File,
        io::Read,
        os::{
            fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
            unix::fs::MetadataExt,
        },
        process::{Child, ChildStdin, Command, Stdio},
        sync::atomic::{AtomicU64, Ordering},
        thread,
        time::{Duration, Instant},
    },
};

const ROLE_ENV: &str = "MEV_API_RETIRED_R_ROLE";
const R_FD_ENV: &str = "MEV_API_RETIRED_R_FD";

/// Successive generations, each retired while every earlier peer still holds
/// its descriptor and mapping.
const GENERATIONS: u64 = 4;
/// The word the peer stores once it has mapped R.
const MARKER: u64 = 0x5245_5449_5245_4452;
const DEADLINE: Duration = Duration::from_secs(30);
/// Longer than the cleanup thread's poll period (100 ms).
const ORPHAN_SETTLE: Duration = Duration::from_millis(350);

const SIZE_SEALS: libc::c_int = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
const WRITE_SEALS: libc::c_int = libc::F_SEAL_WRITE | libc::F_SEAL_FUTURE_WRITE;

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

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap()
}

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
    fn of(file: &File) -> Self {
        let meta = file.metadata().unwrap();
        // SAFETY: plain system call on a descriptor the test holds.
        let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
        assert!(seals >= 0, "F_GET_SEALS failed: {}", errno());
        Self {
            size: meta.size(),
            blocks: meta.blocks(),
            seals,
        }
    }

    /// Through descriptor `fd` of process `pid`, opened only for the sample.
    fn of_peer(pid: u32, fd: i32) -> Self {
        Self::of(&File::open(format!("/proc/{pid}/fd/{fd}")).unwrap())
    }

    fn assert_shape(&self, bytes: u64, what: &str) {
        assert_eq!(self.size, bytes, "{what}: size");
        assert_eq!(
            self.seals & SIZE_SEALS,
            SIZE_SEALS,
            "{what}: size seals, mask {:#x}",
            self.seals
        );
        assert_eq!(
            self.seals & WRITE_SEALS,
            0,
            "{what}: R carries no write seal, mask {:#x}",
            self.seals
        );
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

/// The peer process of one generation. Killed and reaped when the test ends,
/// however it ends.
struct Holder {
    child: Child,
    /// Closed to let the peer go on to its own checks and exit.
    stdin: Option<ChildStdin>,
    /// The peer's descriptor number of R.
    fd: i32,
}

impl Holder {
    fn spawn(r: BorrowedFd<'_>) -> Self {
        let r_child = inheritable(r);
        let fd = r_child.as_raw_fd();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["child_entry", "--exact", "--ignored", "--nocapture"])
            .env(ROLE_ENV, "holder")
            .env(R_FD_ENV, fd.to_string())
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        Self { child, stdin, fd }
    }

    fn facts(&self) -> Facts {
        Facts::of_peer(self.child.id(), self.fd)
    }

    fn exited(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().unwrap()
    }

    /// Lets the peer leave its sleep and waits, bounded, for its exit.
    fn finish(mut self) -> std::process::ExitStatus {
        drop(self.stdin.take());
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

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Polls `condition` until it holds. Fails if the peer exited or the deadline
/// passed, so no step can hang.
fn wait_until(holder: &mut Holder, what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + DEADLINE;
    while !condition() {
        let exited = holder.exited();
        assert!(
            exited.is_none(),
            "peer exited ({exited:?}) while waiting for {what}"
        );
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_micros(200));
    }
}

/// What was seen of one generation.
struct Row {
    generation: u64,
    /// Attached and read by the validator.
    live: Facts,
    /// `reclaim_session_mappings` while a validator-side reader remained.
    reclaimed_early: usize,
    /// At that point.
    guarded: Facts,
    /// The peer's word as that reader still read it.
    read_under_guard: u64,
    /// `reclaim_session_mappings` after the last reader left.
    reclaimed: usize,
    /// At that point.
    retired: Facts,
}

/// Design 23.2. Per generation: R is fully allocated while live; with the
/// region object gone but a validator-side reader still holding handles,
/// nothing is released and the reader keeps reading; once that reader has
/// left, the next reclaim on the creating thread releases every block, with
/// the size and the seals unchanged, although the peer process still holds
/// the descriptor and its `MAP_SHARED` mapping. All of that stays true while
/// the later generations come and go. Only then do the peers touch their
/// mappings again: still valid, reading zero, and writable.
#[test]
fn retired_r_is_released_while_a_peer_keeps_descriptor_and_mapping() {
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let r_bytes = region.layout().r_bytes();
    let mut rows = Vec::new();
    let mut holders = Vec::new();

    for generation in 1..=GENERATIONS {
        let session = region.new_session(generation).unwrap();
        let mut holder = Holder::spawn(session.fd());
        // A real validator-side reader of this generation.
        let control = session.control().unwrap();
        let tail = session.ring_tail(0).unwrap();
        wait_until(&mut holder, "the peer's mapping", || {
            control.heartbeat.load_seq_cst() == MARKER
        });
        let live = holder.facts();

        // The region object goes; the reader's handles remain.
        drop(session);
        let reclaimed_early = reclaim_session_mappings();
        let guarded = holder.facts();
        let read_under_guard = control.heartbeat.load_seq_cst();
        let _ = tail.load();

        // The last validator-side reader leaves.
        drop(control);
        drop(tail);
        let reclaimed = reclaim_session_mappings();
        let retired = holder.facts();
        eprintln!(
            "generation {generation}: R is {r_bytes} bytes; live {live:?}; reader kept (reclaimed \
             {reclaimed_early}) {guarded:?}; reader gone (reclaimed {reclaimed}) {retired:?}"
        );
        rows.push(Row {
            generation,
            live,
            reclaimed_early,
            guarded,
            read_under_guard,
            reclaimed,
            retired,
        });
        holders.push(holder);
    }

    // Every peer is still there with its descriptor and mapping, and has not
    // touched the mapping since its one store.
    let finals = holders
        .iter_mut()
        .map(|holder| {
            let exited = holder.exited();
            assert!(exited.is_none(), "a peer exited early: {exited:?}");
            holder.facts()
        })
        .collect::<Vec<_>>();
    for (row, last) in rows.iter().zip(&finals) {
        eprintln!(
            "generation {} after all {GENERATIONS} generations, peer still holding: {last:?} \
             (seals {:#x})",
            row.generation, last.seals
        );
    }

    for (row, last) in rows.iter().zip(&finals) {
        let generation = row.generation;
        row.live.assert_shape(r_bytes, "live");
        assert!(
            row.live.blocks.saturating_mul(512) >= r_bytes,
            "generation {generation}: a live R is fully allocated: {:?}",
            row.live
        );
        assert_eq!(
            (row.reclaimed_early, row.guarded),
            (0, row.live),
            "generation {generation}: released under a validator-side reader"
        );
        assert_eq!(
            row.read_under_guard, MARKER,
            "generation {generation}: the reader lost the peer's word"
        );
        assert_eq!(row.reclaimed, 1, "generation {generation}: not unmapped");
        row.retired.assert_shape(r_bytes, "retired");
        assert_eq!(
            row.retired.seals, row.live.seals,
            "generation {generation}: the seal mask changed"
        );
        assert_eq!(
            row.retired.blocks, 0,
            "generation {generation}: st_blocks of a retired R did not return to zero while a \
             peer holds its descriptor and mapping"
        );
        assert_eq!(
            *last, row.retired,
            "generation {generation}: changed while later generations ran"
        );
    }

    let report = region.release_report();
    assert_eq!(
        (report.released, report.unreleased, report.last_errno),
        (GENERATIONS, 0, None),
        "every release is accounted for this region, none refused"
    );

    // Only now do the peers touch their mappings again.
    for (index, holder) in holders.into_iter().enumerate() {
        let status = holder.finish();
        assert!(
            status.success(),
            "the peer of generation {} failed: {status:?}",
            index + 1
        );
    }
}

/// Polls `blocks` of `file` until it is zero, for at most [`DEADLINE`].
fn released_within_deadline(file: &File) -> bool {
    let deadline = Instant::now() + DEADLINE / 3;
    loop {
        if Facts::of(file).blocks == 0 {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// Design 23.2 on the implicit paths: the thread that created the regions
/// exits. An R nothing else refers to is released as that thread exits; an R
/// a reader still holds goes to the process's cleanup thread, which releases
/// nothing while the reader remains and everything once it has left. A
/// duplicate descriptor in this process stands in for the peer's here.
#[test]
fn r_of_an_exited_creator_thread_is_released() {
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let r_bytes = region.layout().r_bytes();
    let (shared, reader, unshared, live) = thread::scope(|scope| {
        scope
            .spawn(|| {
                let first = region.new_session(1).unwrap();
                let shared = File::from(first.fd().try_clone_to_owned().unwrap());
                let reader = first.control().unwrap();
                drop(first);
                let second = region.new_session(2).unwrap();
                let unshared = File::from(second.fd().try_clone_to_owned().unwrap());
                let live = (Facts::of(&shared), Facts::of(&unshared));
                drop(second);
                (shared, reader, unshared, live)
            })
            .join()
            .unwrap()
    });
    let unshared_at_exit = Facts::of(&unshared);
    thread::sleep(ORPHAN_SETTLE);
    let shared_guarded = Facts::of(&shared);
    let _ = reader.heartbeat.load_seq_cst();
    drop(reader);
    let shared_released = released_within_deadline(&shared);
    let shared_after = Facts::of(&shared);
    eprintln!(
        "creator thread exited: R is {r_bytes} bytes; live {live:?}; unshared at exit \
         {unshared_at_exit:?}; shared under a reader {shared_guarded:?}; shared after the reader \
         left {shared_after:?}"
    );

    live.0.assert_shape(r_bytes, "shared, live");
    live.1.assert_shape(r_bytes, "unshared, live");
    assert!(live.0.blocks.saturating_mul(512) >= r_bytes, "{live:?}");
    assert!(live.1.blocks.saturating_mul(512) >= r_bytes, "{live:?}");
    assert_eq!(
        shared_guarded, live.0,
        "released under a reader after the creating thread exited"
    );
    unshared_at_exit.assert_shape(r_bytes, "unshared, at thread exit");
    assert_eq!(
        unshared_at_exit.blocks, 0,
        "st_blocks of an R nobody refers to did not return to zero at the creating thread's exit"
    );
    shared_after.assert_shape(r_bytes, "shared, after the reader left");
    assert!(
        shared_released,
        "st_blocks of an orphaned R did not return to zero after its last reader left: \
         {shared_after:?}"
    );
    assert_eq!(shared_after.seals, live.0.seals);
}

fn inherited_fd(name: &str) -> OwnedFd {
    let raw: i32 = std::env::var(name).unwrap().parse().unwrap();
    // SAFETY: the parent passed this descriptor for this process to own.
    unsafe { OwnedFd::from_raw_fd(raw) }
}

/// The cooperating peer: holds the descriptor and a `MAP_SHARED` mapping of
/// R, stores one word, and touches nothing again until its standard input
/// ends (the parent finished its checks, or is gone).
fn holder_child() {
    let r = File::from(inherited_fd(R_FD_ENV));
    let before = Facts::of(&r);
    let len = usize::try_from(before.size).unwrap();
    // SAFETY: a new shared mapping at an address chosen by the kernel.
    let base = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            r.as_raw_fd(),
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED, "mmap failed: {}", errno());
    let offset = usize::try_from(R_HEARTBEAT).unwrap();
    assert!(offset + 8 <= len);
    // SAFETY: an aligned 8-byte word inside the mapping above, which lives
    // until this process exits; only atomic accesses are made to it.
    let word = unsafe { &*base.cast::<u8>().add(offset).cast::<AtomicU64>() };
    word.store(MARKER, Ordering::SeqCst);

    // Asleep in a read; the mapping is not touched.
    let mut rest = Vec::new();
    std::io::stdin().read_to_end(&mut rest).unwrap();

    // The size seals kept the mapping valid: the released page reads as
    // zero and can be written again, now as this process's own page.
    let after = Facts::of(&r);
    assert_eq!((after.size, after.seals), (before.size, before.seals));
    assert_eq!(
        word.load(Ordering::SeqCst),
        0,
        "the peer's page survived the release"
    );
    word.store(MARKER, Ordering::SeqCst);
    assert_eq!(word.load(Ordering::SeqCst), MARKER);
    let touched = Facts::of(&r);
    assert!(touched.blocks > 0, "the peer's own page is allocated");
    eprintln!(
        "peer {}: size and seals unchanged ({after:?}); after its own store {touched:?}",
        std::process::id()
    );
}

/// Entry point of the re-executed peer processes. Does nothing unless the
/// parent test set the role.
#[test]
#[ignore = "re-executed by the retired-R tests"]
fn child_entry() {
    if std::env::var(ROLE_ENV).as_deref() == Ok("holder") {
        holder_child();
    }
}
