//! Peer faults over owned, cooperating fixtures.
//!
//! Every process here is this test binary, re-executed by the test that
//! needs it, and every descriptor a peer uses was handed to it on purpose:
//! inherited at spawn, or passed back over a socket pair the two share.
//!
//! - Case 3 (five tests) is a real peer process that dies: a runner killed
//!   holding an inject reservation, at chosen word stores of a publish, and
//!   at an arbitrary moment; a feed reader killed before a generation
//!   cutover; a validator killed while it writes the feed ring. The
//!   surviving side must get exactly the published records and then
//!   nothing, and a new session must work.
//! - Cases 1 and 2 (three tests) are single-process: the library's consumer
//!   and producer over heap fixtures, given a scripted sequence of fixed
//!   cursor values or header words. Nothing changes a value while the
//!   library is between two of its own loads other than the script, which
//!   is deterministic.
//! - Case 4 (one test) inspects the seals, sizes and access modes of the
//!   two region descriptors as a peer process inherits them.
//!
//! Not covered here, on purpose: a peer that rewrites cursors or headers
//! from another process while they are being read, a write attempt through
//! the read-only side, and damage to the backing file under a reader
//! (truncation, hole punching). Words that an abandoned or killed writer
//! left beyond the published head are looked at only as evidence of where
//! that writer stopped; nothing treats them as valid records.
#![cfg(all(target_os = "linux", not(loom), not(miri)))]
#![allow(clippy::arithmetic_side_effects)]

use {
    mev_api::{
        access::{
            Load64, Store32, Store64, WordRead, WordWrite, heap_cell64, heap_words,
            seq_cst_load_barrier,
        },
        epoch::{FeedPoll, TaggedTailReader, TaggedTailWriter},
        layout::{
            HDR_DROPPED, HDR_HEAD, HDR_NEXT_SEQ, InjectLimits, KIND_INJECT_REQUEST, Layout,
            LayoutConfig, Limits, TAGGED_GENERATION, TAGGED_TAIL, V_INJECT_TAIL,
            VALIDATOR_STATE_LIVE,
        },
        ring::{
            Consumer, ConsumerCells, Fault, KIND_PAD, KindLimits, Mode, PlainTail, Poll, Producer,
            ProducerCells, RecordHeader, UniformLimit,
        },
        shm::{
            InjectConsumer, PublishError, Readiness, RingProducer, RunnerRegions, RunnerRing,
            RwU64, SessionRingTail, ValidatorRegion,
        },
    },
    std::{
        cell::Cell,
        fs::File,
        io::{BufRead, BufReader, Write},
        os::{
            fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
            unix::process::ExitStatusExt,
        },
        process::{Child, Command, ExitStatus, Stdio},
        rc::Rc,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        thread,
        time::{Duration, Instant},
    },
};

const ROLE_ENV: &str = "MEV_API_PEER_FAULTS_ROLE";
const ARG_ENV: &str = "MEV_API_PEER_FAULTS_ARG";
const GEN_ENV: &str = "MEV_API_PEER_FAULTS_GEN";
const V_FD_ENV: &str = "MEV_API_PEER_FAULTS_V_FD";
const R_FD_ENV: &str = "MEV_API_PEER_FAULTS_R_FD";
const CMD_FD_ENV: &str = "MEV_API_PEER_FAULTS_CMD_FD";
const ACK_FD_ENV: &str = "MEV_API_PEER_FAULTS_ACK_FD";
/// The child's end of the socket pair it passes descriptors back over.
const HANDOFF_FD_ENV: &str = "MEV_API_PEER_FAULTS_HANDOFF_FD";
/// Fixes the seed of the tests that kill a peer at an arbitrary moment.
const SEED_ENV: &str = "PEER_FAULTS_SEED";

const DEADLINE: Duration = Duration::from_secs(60);
const KIND_FEED: u16 = 1;
/// Not in every libc release.
const F_SEAL_EXEC: libc::c_int = 0x0020;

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

fn round_up_16(bytes: usize) -> usize {
    (bytes + 15) & !15
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

/// The seed of a test that kills at an arbitrary moment: `PEER_FAULTS_SEED`
/// if set, otherwise the clock. Every use is bounded and logs the seed. The
/// seed fixes the delays, not the schedule: a replay kills after the same
/// waits, not at the same instruction.
fn seed() -> u64 {
    if let Ok(fixed) = std::env::var(SEED_ENV) {
        return fixed.parse::<u64>().expect("PEER_FAULTS_SEED is not a u64") | 1;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    nanos | 1
}

/// Aborts the whole test binary if a case does not finish: a hang is a
/// defect and must not look like a slow test.
struct Watchdog(Arc<AtomicBool>);

fn watchdog(name: &'static str, limit: Duration) -> Watchdog {
    let done = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&done);
    thread::spawn(move || {
        let start = Instant::now();
        while !flag.load(Ordering::Relaxed) {
            if start.elapsed() > limit {
                eprintln!("HANG: {name} did not finish within {limit:?}; aborting");
                std::process::abort();
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
    Watchdog(done)
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------------------
// A mapping made by the test itself, outside the library.
// ---------------------------------------------------------------------------

struct RawMap {
    base: *mut u8,
    len: usize,
}

// SAFETY: plain shared memory, accessed only through atomic operations.
unsafe impl Send for RawMap {}
// SAFETY: as above.
unsafe impl Sync for RawMap {}

impl RawMap {
    fn new(fd: BorrowedFd<'_>, len: u64, writable: bool) -> Result<Arc<Self>, i32> {
        let len = usize::try_from(len).unwrap();
        let prot = if writable {
            libc::PROT_READ | libc::PROT_WRITE
        } else {
            libc::PROT_READ
        };
        // SAFETY: a new mapping at a kernel-chosen address.
        let address = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                len,
                prot,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if address == libc::MAP_FAILED {
            return Err(errno());
        }
        Ok(Arc::new(Self {
            base: address.cast(),
            len,
        }))
    }

    fn cell(&self, offset: u64) -> &AtomicU64 {
        let offset = usize::try_from(offset).unwrap();
        assert!(
            offset.is_multiple_of(8) && offset + 8 <= self.len,
            "test bug: raw access at {offset} outside the mapping"
        );
        // SAFETY: in bounds of the live mapping and 8-byte aligned.
        unsafe { AtomicU64::from_ptr(self.base.add(offset).cast::<u64>()) }
    }

    fn load(&self, offset: u64) -> u64 {
        self.cell(offset).load(Ordering::Relaxed)
    }

    fn store(&self, offset: u64, value: u64) {
        self.cell(offset).store(value, Ordering::SeqCst);
    }

    fn store_relaxed(&self, offset: u64, value: u64) {
        self.cell(offset).store(value, Ordering::Relaxed);
    }
}

impl Drop for RawMap {
    fn drop(&mut self) {
        // SAFETY: exactly the mapping created in `new`.
        unsafe { libc::munmap(self.base.cast(), self.len) };
    }
}

/// `Load64` over a raw mapping, with the barrier the library uses.
struct RawLoad {
    map: Arc<RawMap>,
    offset: u64,
}

impl Load64 for RawLoad {
    fn load_seq_cst(&self) -> u64 {
        seq_cst_load_barrier();
        let value = self.map.load(self.offset);
        seq_cst_load_barrier();
        value
    }

    fn load_relaxed(&self) -> u64 {
        self.map.load(self.offset)
    }
}

// ---------------------------------------------------------------------------
// Peer processes.
// ---------------------------------------------------------------------------

/// Serialises "duplicate without CLOEXEC, spawn, close": test threads run in
/// parallel and one must not leak its pipe ends into another one's child.
static SPAWN: Mutex<()> = Mutex::new(());

fn inheritable(fd: BorrowedFd<'_>) -> OwnedFd {
    // SAFETY: plain system call on a descriptor the test holds.
    let raw = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD, 3) };
    assert!(raw >= 0, "F_DUPFD failed: {}", errno());
    // SAFETY: `raw` is a new descriptor that nothing else owns.
    unsafe { OwnedFd::from_raw_fd(raw) }
}

fn pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is valid for two descriptors.
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: both are new descriptors that nothing else owns.
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

/// A connected pair of local stream sockets, both close-on-exec. The end the
/// test keeps gives up on a receive after [`DEADLINE`].
fn socket_pair() -> (OwnedFd, OwnedFd) {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is valid for two descriptors.
    let made = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    assert_eq!(made, 0, "socketpair failed: {}", errno());
    // SAFETY: both are new descriptors that nothing else owns.
    let (kept, given) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    let timeout = libc::timeval {
        tv_sec: DEADLINE.as_secs() as libc::time_t,
        tv_usec: 0,
    };
    // SAFETY: `timeout` is a valid `timeval` of the length given.
    let set = unsafe {
        libc::setsockopt(
            kept.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const timeout).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    assert_eq!(set, 0, "SO_RCVTIMEO failed: {}", errno());
    (kept, given)
}

/// Descriptors passed in one message of a handoff.
const HANDOFF_FDS: usize = 2;
const HANDOFF_BYTES: u32 = (HANDOFF_FDS * size_of::<libc::c_int>()) as u32;

/// Room for one control message carrying [`HANDOFF_FDS`] descriptors, as
/// `u64`s so that it is aligned for a `cmsghdr`.
fn handoff_control() -> Vec<u64> {
    // SAFETY: arithmetic on a length; no memory is touched.
    let space = unsafe { libc::CMSG_SPACE(HANDOFF_BYTES) } as usize;
    vec![0u64; space.div_ceil(8)]
}

/// Sends `fds` to the peer at the other end of `socket`: one byte of data
/// with one `SCM_RIGHTS` message. The owner of the descriptors calls this;
/// the peer gets its own duplicates.
fn send_fds(socket: BorrowedFd<'_>, fds: [BorrowedFd<'_>; HANDOFF_FDS]) {
    let raw = fds.map(|fd| fd.as_raw_fd());
    let mut control = handoff_control();
    let mut byte = [0x46u8];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: byte.len(),
    };
    // SAFETY: an all-zero `msghdr` is a valid empty one.
    let mut message: libc::msghdr = unsafe { core::mem::zeroed() };
    message.msg_iov = &raw mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = (control.len() * 8) as _;
    // SAFETY: `message` points at `iov` and at `control`, which is aligned
    // and large enough for one header and `HANDOFF_BYTES` of data; both
    // outlive the call.
    let sent = unsafe {
        let header = libc::CMSG_FIRSTHDR(&raw const message);
        assert!(!header.is_null());
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(HANDOFF_BYTES) as _;
        core::ptr::copy_nonoverlapping(
            raw.as_ptr().cast::<u8>(),
            libc::CMSG_DATA(header),
            HANDOFF_BYTES as usize,
        );
        libc::sendmsg(socket.as_raw_fd(), &raw const message, libc::MSG_NOSIGNAL)
    };
    assert_eq!(sent, 1, "sendmsg failed: {}", errno());
}

/// Receives the descriptors of one [`send_fds`], close-on-exec. Fails if the
/// peer closed the socket, sent anything else, or did not send in time.
fn recv_fds(socket: BorrowedFd<'_>) -> [OwnedFd; HANDOFF_FDS] {
    let mut control = handoff_control();
    let mut byte = [0u8];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: byte.len(),
    };
    // SAFETY: an all-zero `msghdr` is a valid empty one.
    let mut message: libc::msghdr = unsafe { core::mem::zeroed() };
    message.msg_iov = &raw mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = (control.len() * 8) as _;
    // SAFETY: `message` points at `iov` and `control`, which outlive the
    // call.
    let got =
        unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, libc::MSG_CMSG_CLOEXEC) };
    assert_eq!(got, 1, "the peer handed over nothing (errno {})", errno());
    assert_eq!(byte, [0x46]);
    assert_eq!(
        message.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC),
        0,
        "the handoff was truncated"
    );
    let mut raw = [-1 as libc::c_int; HANDOFF_FDS];
    // SAFETY: the kernel filled `control` up to `msg_controllen`; the first
    // header, if there is one, lies inside it, and its length is checked to
    // be exactly one header and `HANDOFF_BYTES` of data before they are
    // copied out.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&raw const message);
        assert!(!header.is_null(), "the handoff carried no descriptors");
        assert_eq!(
            ((*header).cmsg_level, (*header).cmsg_type),
            (libc::SOL_SOCKET, libc::SCM_RIGHTS)
        );
        assert_eq!(
            (*header).cmsg_len as usize,
            libc::CMSG_LEN(HANDOFF_BYTES) as usize,
            "the handoff did not carry exactly {HANDOFF_FDS} descriptors"
        );
        core::ptr::copy_nonoverlapping(
            libc::CMSG_DATA(header),
            raw.as_mut_ptr().cast::<u8>(),
            HANDOFF_BYTES as usize,
        );
    }
    raw.map(|fd| {
        assert!(fd >= 0);
        // SAFETY: a new descriptor the kernel installed for this process.
        unsafe { OwnedFd::from_raw_fd(fd) }
    })
}

struct Peer {
    role: String,
    child: Child,
    cmd: File,
    ack: BufReader<File>,
    /// This process's end of the handoff socket, if the peer has one.
    handoff: Option<OwnedFd>,
}

impl Peer {
    fn spawn(
        role: &str,
        arg: &str,
        generation: u64,
        v: Option<BorrowedFd<'_>>,
        r: Option<BorrowedFd<'_>>,
    ) -> Self {
        Self::spawn_inner(role, arg, generation, v, r, false)
    }

    /// A peer that creates its own regions and hands their descriptors
    /// back: it inherits one end of a socket pair instead of descriptors.
    fn spawn_with_handoff(role: &str, arg: &str, generation: u64) -> Self {
        Self::spawn_inner(role, arg, generation, None, None, true)
    }

    fn spawn_inner(
        role: &str,
        arg: &str,
        generation: u64,
        v: Option<BorrowedFd<'_>>,
        r: Option<BorrowedFd<'_>>,
        handoff: bool,
    ) -> Self {
        let _guard = SPAWN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (cmd_read, cmd_write) = pipe();
        let (ack_read, ack_write) = pipe();
        let cmd_child = inheritable(cmd_read.as_fd());
        let ack_child = inheritable(ack_write.as_fd());
        drop(cmd_read);
        drop(ack_write);
        let v_child = v.map(inheritable);
        let r_child = r.map(inheritable);
        let (handoff, handoff_child) = if handoff {
            let (kept, given) = socket_pair();
            (Some(kept), Some(inheritable(given.as_fd())))
        } else {
            (None, None)
        };
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["child_entry", "--exact", "--ignored", "--nocapture"])
            .stdout(Stdio::null())
            .env(ROLE_ENV, role)
            .env(ARG_ENV, arg)
            .env(GEN_ENV, generation.to_string())
            .env(CMD_FD_ENV, cmd_child.as_raw_fd().to_string())
            .env(ACK_FD_ENV, ack_child.as_raw_fd().to_string());
        if let Some(fd) = &v_child {
            command.env(V_FD_ENV, fd.as_raw_fd().to_string());
        }
        if let Some(fd) = &r_child {
            command.env(R_FD_ENV, fd.as_raw_fd().to_string());
        }
        if let Some(fd) = &handoff_child {
            command.env(HANDOFF_FD_ENV, fd.as_raw_fd().to_string());
        }
        let child = command.spawn().unwrap();
        // The inheritable duplicates are closed here, when they go out of
        // scope: after the spawn only the child holds its ends, so a dead
        // child is an end of file on the pipe and on the socket.
        Self {
            role: role.to_string(),
            child,
            cmd: File::from(cmd_write),
            ack: BufReader::new(File::from(ack_read)),
            handoff,
        }
    }

    /// The two descriptors the peer hands over, in the order it sent them.
    fn recv_handoff(&mut self) -> [OwnedFd; HANDOFF_FDS] {
        let socket = self.handoff.as_ref().expect("peer without a handoff");
        recv_fds(socket.as_fd())
    }

    fn send(&mut self, line: &str) {
        writeln!(self.cmd, "{line}").unwrap();
        self.cmd.flush().unwrap();
    }

    /// The next line from the peer. Fails if the peer is gone.
    fn recv(&mut self) -> String {
        let mut line = String::new();
        let read = self.ack.read_line(&mut line).unwrap();
        if read == 0 {
            let status = self.child.wait();
            panic!(
                "peer `{}` exited ({status:?}) instead of answering",
                self.role
            );
        }
        line.trim_end().to_string()
    }

    fn expect(&mut self, want: &str) {
        let got = self.recv();
        assert_eq!(got, want, "unexpected answer from peer `{}`", self.role);
    }

    fn try_wait(&mut self) -> Option<ExitStatus> {
        self.child.try_wait().unwrap()
    }

    fn assert_alive(&mut self, when: &str) {
        let status = self.try_wait();
        assert!(
            status.is_none(),
            "peer `{}` exited ({status:?}) {when}",
            self.role
        );
    }

    fn kill9(&mut self) {
        self.child.kill().unwrap();
    }

    fn wait_exit(&mut self) -> ExitStatus {
        let deadline = Instant::now() + DEADLINE;
        loop {
            if let Some(status) = self.try_wait() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "peer `{}` did not exit",
                self.role
            );
            thread::sleep(Duration::from_micros(200));
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct ChildCtx {
    arg: String,
    generation: u64,
    v: Option<OwnedFd>,
    r: Option<OwnedFd>,
    handoff: Option<OwnedFd>,
    cmd: BufReader<File>,
    ack: File,
}

impl ChildCtx {
    fn from_env() -> Self {
        let fd = |name: &str| -> Option<OwnedFd> {
            let raw: i32 = std::env::var(name).ok()?.parse().unwrap();
            // SAFETY: the parent duplicated this descriptor for this process.
            Some(unsafe { OwnedFd::from_raw_fd(raw) })
        };
        Self {
            arg: std::env::var(ARG_ENV).unwrap_or_default(),
            generation: std::env::var(GEN_ENV).unwrap().parse().unwrap(),
            v: fd(V_FD_ENV),
            r: fd(R_FD_ENV),
            handoff: fd(HANDOFF_FD_ENV),
            cmd: BufReader::new(File::from(fd(CMD_FD_ENV).unwrap())),
            ack: File::from(fd(ACK_FD_ENV).unwrap()),
        }
    }

    fn ack(&mut self, line: &str) {
        writeln!(self.ack, "{line}").unwrap();
        self.ack.flush().unwrap();
    }

    /// The next command; `None` when the parent closed the pipe.
    fn command(&mut self) -> Option<String> {
        let mut line = String::new();
        (self.cmd.read_line(&mut line).unwrap() != 0).then(|| line.trim_end().to_string())
    }

    fn attach(&mut self) -> RunnerRegions {
        let layout = Layout::new(&config()).unwrap();
        RunnerRegions::attach(
            self.v.take().unwrap(),
            self.r.take().unwrap(),
            &layout.welcome(),
            &limits(),
            self.generation,
        )
        .unwrap()
    }
}

fn kill_self() -> ! {
    // SAFETY: plain system calls.
    unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
    loop {
        thread::sleep(Duration::from_secs(1));
    }
}

fn spin_until(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + DEADLINE;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::yield_now();
    }
}

// ---------------------------------------------------------------------------
// Record contents.
// ---------------------------------------------------------------------------

/// `len` payload bytes that name their generation and index.
fn make_payload(generation: u64, index: u64, len: usize) -> Vec<u8> {
    assert!(len >= 16);
    let mut payload = Vec::with_capacity(len);
    payload.extend_from_slice(&generation.to_le_bytes());
    payload.extend_from_slice(&index.to_le_bytes());
    payload.extend((16..len).map(|i| {
        (index as u8)
            .wrapping_mul(31)
            .wrapping_add(i as u8)
            .wrapping_add((generation as u8).wrapping_mul(0x11))
    }));
    payload
}

fn check_payload(payload: &[u8], generation: u64, index: u64, len: usize) -> Result<(), String> {
    if payload.len() != round_up_16(len) {
        return Err(format!(
            "payload is {} bytes, expected {}",
            payload.len(),
            round_up_16(len)
        ));
    }
    let got_generation = u64::from_le_bytes(payload[0..8].try_into().unwrap());
    let got_index = u64::from_le_bytes(payload[8..16].try_into().unwrap());
    if got_generation != generation || got_index != index {
        return Err(format!(
            "record says generation {got_generation} index {got_index}, expected generation \
             {generation} index {index}"
        ));
    }
    if payload[..len] != make_payload(generation, index, len)[..] {
        return Err("payload bytes differ from what was published".to_string());
    }
    if payload[len..].iter().any(|byte| *byte != 0) {
        return Err("record padding is not zero".to_string());
    }
    Ok(())
}

fn varied_len(index: u64) -> usize {
    16 + (index * 37 % 900) as usize
}

fn fixed_len(_index: u64) -> usize {
    FIXED_PAYLOAD
}

/// Payload of 208 bytes: a 224-byte record.
const FIXED_PAYLOAD: usize = 208;
const FIXED_RECORD: u64 = 224;

struct Expect {
    generation: u64,
    next: u64,
    len_of: fn(u64) -> usize,
}

/// Takes everything the inject ring holds. Anything but a published record,
/// in order, or `Empty` is a failure.
fn drain_inject(
    consumer: &mut InjectConsumer,
    tail: &mut TaggedTailWriter<RwU64>,
    expect: &mut Expect,
) -> u64 {
    drain_inject_some(consumer, tail, expect, u64::MAX)
}

/// Records taken per call while the writer is still publishing: a reader
/// that waits for `Empty` never returns under a writer that keeps up.
const BATCH: u64 = 512;

/// As [`drain_inject`], but takes at most `limit` records.
fn drain_inject_some(
    consumer: &mut InjectConsumer,
    tail: &mut TaggedTailWriter<RwU64>,
    expect: &mut Expect,
    limit: u64,
) -> u64 {
    let mut got = 0;
    while got < limit {
        match consumer.poll() {
            Ok(Poll::Record(view)) => {
                let header = view.header();
                assert_eq!(header.kind, KIND_INJECT_REQUEST);
                assert_eq!(header.seq, expect.next, "sequence of a delivered record");
                let len = (expect.len_of)(expect.next);
                if let Err(error) =
                    check_payload(view.payload(), expect.generation, expect.next, len)
                {
                    panic!(
                        "DEFECT: record {} is not what was published: {error}",
                        expect.next
                    );
                }
                expect.next += 1;
                got += 1;
            }
            Ok(Poll::Empty) => break,
            Ok(Poll::Loss(loss)) => panic!("unexpected {loss:?} at record {}", expect.next),
            Err(fault) => panic!("unexpected fault {fault:?} at record {}", expect.next),
        }
        assert!(tail.publish(expect.generation, consumer.tail()));
    }
    assert!(tail.publish(expect.generation, consumer.tail()));
    got
}

/// After a writer died: the reader keeps running and sees nothing more.
fn assert_inject_quiet(consumer: &mut InjectConsumer) {
    for _ in 0..10_000 {
        match consumer.poll() {
            Ok(Poll::Empty) => {}
            other => panic!("DEFECT: reader saw {other:?} after the writer died"),
        }
    }
    assert!(consumer.is_idle());
}

fn died_by_sigkill(status: ExitStatus) -> bool {
    status.signal() == Some(libc::SIGKILL)
}

fn first_word(len: u64, kind: u16, flags: u16) -> u64 {
    RecordHeader {
        len: len as u32,
        kind,
        flags,
        seq: 0,
    }
    .to_words()[0]
}

// ---------------------------------------------------------------------------
// Case 3: the writer is killed.
// ---------------------------------------------------------------------------

fn publish_inject_waiting(producer: &mut mev_api::shm::InboundProducer, payload: &[u8]) {
    let len = round_up_16(16 + payload.len()) as u32;
    spin_until("room in the inject ring", || producer.has_room(len));
    producer.publish(KIND_INJECT_REQUEST, 0, payload).unwrap();
}

/// Child: a well-behaved runner that publishes `arg` records and leaves.
fn inject_ok_child(mut ctx: ChildCtx) {
    let count: u64 = ctx.arg.parse().unwrap();
    let regions = ctx.attach();
    let control = regions.control().unwrap();
    let mut producer = regions.take_inject_producer().unwrap();
    control.announce_ready();
    for index in 0..count {
        publish_inject_waiting(
            &mut producer,
            &make_payload(ctx.generation, index, varied_len(index)),
        );
    }
    spin_until("the validator to consume everything", || {
        producer.consumer_tail() == Some(producer.state().head())
    });
}

/// Payload bytes a peer appends to a reservation it never commits.
const HELD_BYTES: usize = 1008;
const HELD_WORD: u64 = 0xEEEE_EEEE_EEEE_EEEE;

/// Child: publishes five records, takes a reservation, appends to it and
/// dies without committing.
fn inject_reserve_kill_child(mut ctx: ChildCtx) {
    let regions = ctx.attach();
    let mut producer = regions.take_inject_producer().unwrap();
    regions.control().unwrap().announce_ready();
    for index in 0..5 {
        publish_inject_waiting(
            &mut producer,
            &make_payload(ctx.generation, index, FIXED_PAYLOAD),
        );
    }
    let mut reservation = producer.offer(4096).unwrap();
    reservation.append(&[0xEE; HELD_BYTES]).unwrap();
    assert_eq!(reservation.written(), HELD_BYTES);
    ctx.ack("held");
    kill_self();
}

/// Child: publishes as fast as the ring allows until it is killed.
fn inject_spam_child(mut ctx: ChildCtx) {
    let regions = ctx.attach();
    let mut producer = regions.take_inject_producer().unwrap();
    regions.control().unwrap().announce_ready();
    let mut index = 0;
    loop {
        let payload = make_payload(ctx.generation, index, varied_len(index));
        let len = round_up_16(16 + payload.len()) as u32;
        if producer.has_room(len) {
            producer.publish(KIND_INJECT_REQUEST, 0, &payload).unwrap();
            index += 1;
        }
    }
}

/// When to die inside a publish: at a word store of the append or of the
/// commit, or at the head store.
struct Fuse {
    /// Word stores still allowed; the next one kills. `u64::MAX`: disarmed.
    stores_left: AtomicU64,
    /// Die at the head store.
    at_head: AtomicBool,
}

struct KillWords {
    map: Arc<RawMap>,
    base: u64,
    words: usize,
    fuse: Arc<Fuse>,
}

impl WordWrite for KillWords {
    fn word_len(&self) -> usize {
        self.words
    }

    fn store_word(&self, index: usize, value: u64) -> bool {
        if index >= self.words {
            return false;
        }
        let left = self.fuse.stores_left.load(Ordering::Relaxed);
        if left == 0 {
            kill_self();
        }
        if left != u64::MAX {
            self.fuse.stores_left.store(left - 1, Ordering::Relaxed);
        }
        self.map.store_relaxed(self.base + 8 * index as u64, value);
        true
    }
}

struct KillCell {
    map: Arc<RawMap>,
    offset: u64,
    fuse: Option<Arc<Fuse>>,
}

impl mev_api::access::Store64 for KillCell {
    fn store_seq_cst(&self, value: u64) {
        if let Some(fuse) = &self.fuse
            && fuse.at_head.load(Ordering::Relaxed)
        {
            kill_self();
        }
        self.map.store(self.offset, value);
    }

    fn store_relaxed(&self, value: u64) {
        self.map.store_relaxed(self.offset, value);
    }
}

/// Where a writer dies inside the publish of one record.
struct MidwritePlan {
    /// Complete records before the fatal one.
    complete: u64,
    /// Payload bytes of the fatal record.
    payload: usize,
    /// Word stores of the fatal publish that still happen.
    stores: u64,
    /// Die at the head store instead, after every word store.
    at_head: bool,
}

const MIDWRITE_MODES: [&str; 5] = [
    "first-word",
    "half",
    "partial-word",
    "all-words",
    "pad-and-wrap",
];

/// A publish stores the payload's whole words first, in order, as they are
/// appended. The commit then stores the `PAD` header and the zeros of its
/// suffix (if the record wraps), the payload's last incomplete word, the
/// zero words up to the record end and the two header words, and publishes
/// with the head store.
fn midwrite_plan(mode: &str) -> MidwritePlan {
    let plan = |complete, payload, stores, at_head| MidwritePlan {
        complete,
        payload,
        stores,
        at_head,
    };
    match mode {
        // The first payload word is in the ring, nothing else.
        "first-word" => plan(5, FIXED_PAYLOAD, 1, false),
        // Half of the record's 28 words, all of them payload.
        "half" => plan(5, FIXED_PAYLOAD, 14, false),
        // 203 bytes: the 25 whole words are in the ring, the three bytes of
        // the last word are still private to the writer, and no header.
        "partial-word" => plan(5, FIXED_PAYLOAD - 5, 25, false),
        // Every word is written, header last; the head store never happens.
        "all-words" => plan(5, FIXED_PAYLOAD, u64::MAX, true),
        // 146 records leave a 64-byte suffix, so the record goes to offset
        // 0 behind a PAD: its 26 payload words, the PAD header (2) and the
        // first zero word of the PAD's suffix are written.
        "pad-and-wrap" => plan(146, FIXED_PAYLOAD, 29, false),
        other => panic!("unknown mode {other}"),
    }
}

/// Child: the library's producer over this process's own mapping of the
/// inject ring, with accessors that kill the process at a chosen store.
fn inject_midwrite_kill_child(ctx: ChildCtx) {
    let layout = Layout::new(&config()).unwrap();
    let v = RawMap::new(ctx.v.as_ref().unwrap().as_fd(), layout.v_bytes(), false).unwrap();
    let r = RawMap::new(ctx.r.as_ref().unwrap().as_fd(), layout.r_bytes(), true).unwrap();
    let (data, cap) = layout.inject_data();
    let header = layout.inject_header_offset();
    let fuse = Arc::new(Fuse {
        stores_left: AtomicU64::new(u64::MAX),
        at_head: AtomicBool::new(false),
    });
    let cell = |field: u64, fused: bool| KillCell {
        map: Arc::clone(&r),
        offset: header + field,
        fuse: fused.then(|| Arc::clone(&fuse)),
    };
    let mut producer = Producer::new(
        KillWords {
            map: Arc::clone(&r),
            base: data,
            words: (cap / 8) as usize,
            fuse: Arc::clone(&fuse),
        },
        ProducerCells {
            head: cell(HDR_HEAD, true),
            next_seq: cell(HDR_NEXT_SEQ, false),
            dropped: cell(HDR_DROPPED, false),
        },
        cap,
        InjectLimits::for_capacity(cap).max_any(),
    )
    .unwrap();
    let reader = TaggedTailReader {
        tail: RawLoad {
            map: Arc::clone(&v),
            offset: V_INJECT_TAIL + TAGGED_TAIL,
        },
        generation: RawLoad {
            map: Arc::clone(&v),
            offset: V_INJECT_TAIL + TAGGED_GENERATION,
        },
    };
    let tail = reader.for_generation(ctx.generation);
    let plan = midwrite_plan(&ctx.arg);
    for index in 0..=plan.complete {
        spin_until("room in the inject ring", || {
            producer.has_room(&tail, FIXED_RECORD as u32)
        });
        let mut len = FIXED_PAYLOAD;
        if index == plan.complete {
            fuse.stores_left.store(plan.stores, Ordering::Relaxed);
            fuse.at_head.store(plan.at_head, Ordering::Relaxed);
            len = plan.payload;
        }
        let payload = make_payload(ctx.generation, index, len);
        producer
            .publish(&tail, KIND_INJECT_REQUEST, 0, &payload)
            .unwrap();
    }
    panic!("the fuse did not fire");
}

/// A new session on a fresh R, after the previous runner died.
fn assert_new_session_works(
    region: &ValidatorRegion,
    inject_tail: &mut TaggedTailWriter<RwU64>,
    generation: u64,
) {
    let session = region.new_session(generation).unwrap();
    let mut consumer = session.take_inject_consumer().unwrap();
    assert_eq!(consumer.tail(), 0);
    assert!(inject_tail.publish(generation, 0));
    let mut peer = Peer::spawn(
        "inject_ok",
        "20",
        generation,
        Some(region.fd()),
        Some(session.fd()),
    );
    let mut expect = Expect {
        generation,
        next: 0,
        len_of: varied_len,
    };
    let deadline = Instant::now() + DEADLINE;
    while expect.next < 20 {
        drain_inject(&mut consumer, inject_tail, &mut expect);
        assert!(
            Instant::now() < deadline,
            "the new session delivered nothing"
        );
    }
    let status = peer.wait_exit();
    assert!(status.success(), "runner of the new session: {status:?}");
    assert_eq!(drain_inject(&mut consumer, inject_tail, &mut expect), 0);
    assert_eq!(session.control().unwrap().readiness(), Ok(Readiness::Ready));
}

#[test]
fn case3_inject_writer_killed_holding_reservation() {
    let _watchdog = watchdog("case3 reservation", Duration::from_secs(120));
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let layout = *region.layout();
    let mut inject_tail = region.take_inject_tail().unwrap();
    let session = region.new_session(1).unwrap();
    let mut consumer = session.take_inject_consumer().unwrap();
    assert!(inject_tail.publish(1, 0));
    let mut peer = Peer::spawn(
        "inject_reserve_kill",
        "",
        1,
        Some(region.fd()),
        Some(session.fd()),
    );
    peer.expect("held");
    let status = peer.wait_exit();
    assert!(died_by_sigkill(status), "{status:?}");

    let mut expect = Expect {
        generation: 1,
        next: 0,
        len_of: fixed_len,
    };
    assert_eq!(
        drain_inject(&mut consumer, &mut inject_tail, &mut expect),
        5
    );
    assert_inject_quiet(&mut consumer);

    // The head is where the fifth record ends: the reservation was never
    // published. Its whole words are in R all the same, stored as they were
    // appended, behind a header that was never written; they are evidence
    // that the writer died holding it, and nothing the reader may use.
    let raw = RawMap::new(session.fd(), layout.r_bytes(), false).unwrap();
    let (data, _) = layout.inject_data();
    let head = raw.load(layout.inject_header_offset() + HDR_HEAD);
    assert_eq!(head, 5 * FIXED_RECORD);
    assert_eq!(consumer.tail(), head);
    let record = data + head;
    assert_eq!((raw.load(record), raw.load(record + 8)), (0, 0));
    let held = HELD_BYTES as u64;
    assert!(
        (16..16 + held)
            .step_by(8)
            .all(|at| raw.load(record + at) == HELD_WORD)
    );
    assert_eq!(raw.load(record + 16 + held), 0);
    eprintln!(
        "case 3 [inject ring, uncommitted reservation] writer died by SIGKILL; reader got the 5 \
         published records, then Empty x10000; the {HELD_BYTES} appended bytes are in R beyond \
         the head, without a header"
    );
    assert_new_session_works(&region, &mut inject_tail, 2);
    eprintln!("case 3 [inject ring, uncommitted reservation] new session on a fresh R: ok");
}

#[test]
fn case3_inject_writer_killed_mid_record() {
    let _watchdog = watchdog("case3 mid-record", Duration::from_secs(180));
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let layout = *region.layout();
    let (data, cap) = layout.inject_data();
    let mut inject_tail = region.take_inject_tail().unwrap();
    let mut generation = 0;
    for mode in MIDWRITE_MODES {
        generation += 1;
        let complete = midwrite_plan(mode).complete;
        let session = region.new_session(generation).unwrap();
        let mut consumer = session.take_inject_consumer().unwrap();
        assert!(inject_tail.publish(generation, 0));
        let mut peer = Peer::spawn(
            "inject_midwrite_kill",
            mode,
            generation,
            Some(region.fd()),
            Some(session.fd()),
        );
        let mut expect = Expect {
            generation,
            next: 0,
            len_of: fixed_len,
        };
        let status = loop {
            drain_inject(&mut consumer, &mut inject_tail, &mut expect);
            if let Some(status) = peer.try_wait() {
                break status;
            }
        };
        assert!(died_by_sigkill(status), "{mode}: {status:?}");
        drain_inject(&mut consumer, &mut inject_tail, &mut expect);
        assert_eq!(
            expect.next, complete,
            "DEFECT: {mode}: the reader did not get exactly the published records"
        );
        assert_inject_quiet(&mut consumer);

        // Evidence that the writer really died inside the record, in the
        // order a publish writes: payload words, then the header. These
        // words lie beyond the head; they show where the writer stopped and
        // are nothing the reader may use. The words the fatal publish did
        // not reach are zero in this session's fresh R, except at offset 0
        // after a wrap, where the first record of the session still is.
        let raw = RawMap::new(session.fd(), layout.r_bytes(), false).unwrap();
        let head = raw.load(layout.inject_header_offset() + HDR_HEAD);
        assert_eq!(head, complete * FIXED_RECORD, "{mode}");
        assert_eq!(consumer.tail(), head, "{mode}");
        let at = data + (head & (cap - 1));
        let record_word = first_word(FIXED_RECORD, KIND_INJECT_REQUEST, 0);
        // The fatal record's payload starts with its generation and index.
        let named = |record: u64| (raw.load(record + 16), raw.load(record + 24));
        let evidence = match mode {
            "first-word" => {
                assert_eq!(named(at), (generation, 0), "{mode}");
                assert_eq!((raw.load(at), raw.load(at + 8)), (0, 0), "{mode}");
                "payload word 0 of the next record is in the ring, word 1 and the header are not"
            }
            "half" => {
                assert_eq!(named(at), (generation, complete), "{mode}");
                assert_ne!(raw.load(at + 16 + 8 * 13), 0, "{mode}");
                assert_eq!(raw.load(at + 16 + 8 * 14), 0, "{mode}");
                assert_eq!((raw.load(at), raw.load(at + 8)), (0, 0), "{mode}");
                "14 payload words of the next record are in the ring, the header is not"
            }
            "partial-word" => {
                assert_eq!(named(at), (generation, complete), "{mode}");
                assert_ne!(raw.load(at + 16 + 8 * 24), 0, "{mode}");
                assert_eq!(raw.load(at + 16 + 8 * 25), 0, "{mode}");
                assert_eq!((raw.load(at), raw.load(at + 8)), (0, 0), "{mode}");
                "the 25 whole payload words are in the ring; the last three bytes, which the \
                 commit flushes, and the header are not"
            }
            "all-words" => {
                assert_eq!((raw.load(at), raw.load(at + 8)), (record_word, complete));
                assert_eq!(named(at), (generation, complete), "{mode}");
                assert_ne!(raw.load(at + 8 * 27), 0);
                "all 28 words of the next record are in the ring, the head is not"
            }
            _ => {
                assert_eq!(cap - (head & (cap - 1)), 64);
                assert_eq!(named(data), (generation, complete), "{mode}");
                // The header at offset 0 is still the one of the session's
                // first record: the commit died before it wrote the new one.
                assert_eq!((raw.load(data), raw.load(data + 8)), (record_word, 0));
                assert_eq!(
                    (raw.load(at), raw.load(at + 8), raw.load(at + 16)),
                    (first_word(64, KIND_PAD, 0), 0, 0)
                );
                "the wrapped record's payload at offset 0 and the PAD header are in the ring, the \
                 record's header is not"
            }
        };
        eprintln!(
            "case 3 [inject ring, killed mid-record: {mode}] {evidence}; reader got exactly \
             {complete} records, then Empty x10000"
        );
        generation += 1;
        assert_new_session_works(&region, &mut inject_tail, generation);
    }
    eprintln!("case 3 [inject ring, killed mid-record] a new session worked after every kill");
}

#[test]
fn case3_inject_writer_killed_at_random() {
    let _watchdog = watchdog("case3 random kills", Duration::from_secs(180));
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let mut inject_tail = region.take_inject_tail().unwrap();
    let seed = seed();
    let mut rng = Rng(seed);
    let mut total = 0;
    const ROUNDS: u64 = 25;
    for generation in 1..=ROUNDS {
        let session = region.new_session(generation).unwrap();
        let mut consumer = session.take_inject_consumer().unwrap();
        assert!(inject_tail.publish(generation, 0));
        let mut peer = Peer::spawn(
            "inject_spam",
            "",
            generation,
            Some(region.fd()),
            Some(session.fd()),
        );
        let mut expect = Expect {
            generation,
            next: 0,
            len_of: varied_len,
        };
        let deadline = Instant::now() + DEADLINE;
        while expect.next == 0 {
            drain_inject_some(&mut consumer, &mut inject_tail, &mut expect, BATCH);
            peer.assert_alive("before it was killed");
            assert!(Instant::now() < deadline);
        }
        let kill_at = Instant::now() + Duration::from_micros(200 + rng.below(15_000));
        while Instant::now() < kill_at {
            drain_inject_some(&mut consumer, &mut inject_tail, &mut expect, BATCH);
        }
        peer.kill9();
        assert!(died_by_sigkill(peer.wait_exit()));
        drain_inject(&mut consumer, &mut inject_tail, &mut expect);
        assert_inject_quiet(&mut consumer);
        total += expect.next;
    }
    eprintln!(
        "case 3 [inject ring, SIGKILL at a random moment while publishing] {ROUNDS} runners \
         killed (seed {seed}); {total} records delivered, every one complete and in order"
    );
    assert_new_session_works(&region, &mut inject_tail, ROUNDS + 1);
}

fn publish_feed_waiting(
    producer: &mut RingProducer,
    tail: &SessionRingTail,
    payload: &[u8],
    peer: &mut Peer,
) {
    let len = round_up_16(16 + payload.len()) as u32;
    let deadline = Instant::now() + DEADLINE;
    while !producer.has_room(tail, len).unwrap() {
        peer.assert_alive("while the validator waited for room");
        assert!(Instant::now() < deadline, "the feed ring stayed full");
        thread::yield_now();
    }
    producer.publish(tail, KIND_FEED, 0, payload).unwrap();
}

/// Child: a runner that consumes feed ring 0 of its generation and insists
/// that every record names that generation and the next index.
fn feed_reader_child(mut ctx: ChildCtx) {
    let want: Option<u64> = ctx.arg.strip_prefix("count:").map(|n| n.parse().unwrap());
    let generation = ctx.generation;
    let regions = ctx.attach();
    let control = regions.control().unwrap();
    let mut ring = regions.take_ring(0).unwrap();
    control.announce_ready();
    let (mut inactive, mut index) = (0u64, 0u64);
    let mut first_seq = None;
    let started = Instant::now();
    loop {
        match ring.poll().expect("feed ring fault") {
            FeedPoll::Inactive => {
                assert_eq!(index, 0, "ring inactive after it delivered records");
                inactive += 1;
                if inactive == 2000 {
                    ctx.ack("inactive");
                }
                thread::yield_now();
            }
            FeedPoll::Empty => thread::yield_now(),
            FeedPoll::Record(view) => {
                let header = view.header();
                assert_eq!(header.kind, KIND_FEED);
                let seq = *first_seq.get_or_insert(header.seq) + index;
                assert_eq!(header.seq, seq, "sequence of record {index}");
                if let Err(error) = check_payload(view.payload(), generation, index, 1008) {
                    panic!(
                        "DEFECT: generation {generation} reader got record {index} (seq {}): \
                         {error}",
                        header.seq
                    );
                }
                index += 1;
            }
            FeedPoll::Stale => panic!("ring went stale"),
            FeedPoll::Loss(loss) => panic!("unexpected {loss:?}"),
        }
        ring.mirror_tail();
        if want == Some(index) {
            ctx.ack(&format!("done {}", first_seq.unwrap()));
            return;
        }
        if want.is_some() {
            assert!(started.elapsed() < DEADLINE * 2, "feed reader timed out");
        }
    }
}

#[test]
fn case3_feed_ring_cutover_after_reader_killed() {
    let _watchdog = watchdog("case3 cutover", Duration::from_secs(180));
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let cap = region.layout().feed_ring_bytes();
    let control = region.control().unwrap();
    let mut producer = region.take_ring_producer(0).unwrap();

    // Generation 1: the ring is lapped several times, so every byte of the
    // data area holds generation-1 data.
    let session1 = region.new_session(1).unwrap();
    let tail1 = session1.ring_tail(0).unwrap();
    // The validator's order: LIVE, then the generation.
    control.validator_state.store_seq_cst(VALIDATOR_STATE_LIVE);
    control.generation.store_seq_cst(1);
    control.rings_high_watermark.store_seq_cst(1);
    let mut old_runner = Peer::spawn(
        "feed_reader",
        "forever",
        1,
        Some(region.fd()),
        Some(session1.fd()),
    );
    let mut index = 0;
    while index < 600 {
        publish_feed_waiting(
            &mut producer,
            &tail1,
            &make_payload(1, index, 1008),
            &mut old_runner,
        );
        index += 1;
    }
    assert!(producer.state().head() > 9 * cap);
    // The runner can be a whole ring behind here. It is killed once it has
    // left room for two records; from then on the room only grows. So the
    // fill below ends with room for exactly one, the abandoned reservation.
    let deadline = Instant::now() + DEADLINE;
    while !producer.has_room(&tail1, 2048).unwrap() {
        old_runner.assert_alive("while the validator waited for room for two records");
        assert!(Instant::now() < deadline, "the feed ring stayed full");
        thread::yield_now();
    }
    // The runner is killed with records it has not consumed; more follow
    // until the ring is nearly full of them.
    old_runner.kill9();
    assert!(died_by_sigkill(old_runner.wait_exit()));
    while producer.has_room(&tail1, 2048).unwrap() {
        producer
            .publish(&tail1, KIND_FEED, 0, &make_payload(1, index, 1008))
            .unwrap();
        index += 1;
    }
    let unconsumed = producer.state().head() - tail1.load();
    assert!(unconsumed >= cap - 2048, "{unconsumed}");
    // A publish that started under the old session and was never committed:
    // its bytes are in the ring's words, beyond the head.
    {
        let mut reservation = producer.offer(&tail1, 1024).unwrap();
        reservation.append(&[0x11; 1008]).unwrap();
    }
    let start_head = producer.state().head();
    let start_seq = producer.state().next_seq();
    assert_eq!(producer.state().dropped(), 0);

    // Generation 2 on a fresh R.
    let session2 = region.new_session(2).unwrap();
    let tail2 = session2.ring_tail(0).unwrap();
    control.generation.store_seq_cst(2);
    let mut new_runner = Peer::spawn(
        "feed_reader",
        "count:600",
        2,
        Some(region.fd()),
        Some(session2.fd()),
    );
    // Until the producer cuts over, the new reader sees an inactive ring,
    // although the ring is full of generation-1 records.
    new_runner.expect("inactive");
    thread::sleep(Duration::from_millis(100));
    assert_eq!(producer.state().generation(), 1);
    for index in 0..600 {
        publish_feed_waiting(
            &mut producer,
            &tail2,
            &make_payload(2, index, 1008),
            &mut new_runner,
        );
    }
    assert_eq!(producer.state().generation(), 2);
    // Its first record is the first one of the new epoch.
    new_runner.expect(&format!("done {start_seq}"));
    let status = new_runner.wait_exit();
    assert!(status.success(), "generation-2 runner: {status:?}");
    assert_eq!(producer.state().dropped(), 0);
    assert_eq!(producer.state().head(), start_head + 600 * 1024);
    // The dead session cannot be published to any more.
    assert_eq!(
        producer.publish(&tail1, KIND_FEED, 0, &make_payload(1, 0, 1008)),
        Err(PublishError::StaleSession)
    );
    eprintln!(
        "case 3 [feed ring 0, cutover] generation-1 runner killed with {unconsumed} unconsumed \
         bytes in the ring and one abandoned reservation; generation-2 runner saw Inactive until \
         the cutover, then exactly the 600 generation-2 records starting at seq {start_seq}"
    );
}

/// Child: a validator. Creates V and R itself, hands both descriptors to the
/// test over the socket it inherited for that, and publishes on feed ring 0.
fn validator_child(mut ctx: ChildCtx) {
    let generation = ctx.generation;
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let session = region.new_session(generation).unwrap();
    let socket = ctx.handoff.take().expect("no handoff socket");
    send_fds(socket.as_fd(), [region.fd(), session.fd()]);
    drop(socket);
    ctx.ack("handed over");
    assert_eq!(ctx.command().as_deref(), Some("go"));
    let session_control = session.control().unwrap();
    spin_until("runner_ready", || {
        session_control.readiness() == Ok(Readiness::Ready)
    });
    let control = region.control().unwrap();
    // The validator's order: LIVE, then the generation.
    control.validator_state.store_seq_cst(VALIDATOR_STATE_LIVE);
    control.generation.store_seq_cst(generation);
    control.rings_high_watermark.store_seq_cst(1);
    let mut producer = region.take_ring_producer(0).unwrap();
    let tail = session.ring_tail(0).unwrap();
    let hold = ctx.arg == "reserve";
    let mut index = 0;
    loop {
        if hold && index == 5 {
            let mut reservation = producer.offer(&tail, 1024).unwrap();
            reservation.append(&[0xEE; HELD_BYTES]).unwrap();
            ctx.ack("held");
            kill_self();
        }
        if producer.has_room(&tail, 1024).unwrap() {
            producer
                .publish(&tail, KIND_FEED, 0, &make_payload(generation, index, 1008))
                .unwrap();
            index += 1;
        }
    }
}

fn drain_feed(ring: &mut RunnerRing, generation: u64, next: &mut u64) -> u64 {
    drain_feed_some(ring, generation, next, u64::MAX)
}

/// As [`drain_feed`], but takes at most `limit` records.
fn drain_feed_some(ring: &mut RunnerRing, generation: u64, next: &mut u64, limit: u64) -> u64 {
    let mut got = 0;
    while got < limit {
        match ring.poll() {
            Ok(FeedPoll::Record(view)) => {
                assert_eq!(view.header().kind, KIND_FEED);
                assert_eq!(view.header().seq, *next);
                if let Err(error) = check_payload(view.payload(), generation, *next, 1008) {
                    panic!("DEFECT: feed record {next} is not what was published: {error}");
                }
                *next += 1;
                got += 1;
            }
            Ok(FeedPoll::Empty | FeedPoll::Inactive) => break,
            other => panic!("unexpected {other:?} at feed record {next}"),
        }
        ring.mirror_tail();
    }
    ring.mirror_tail();
    got
}

#[test]
fn case3_feed_writer_killed() {
    let _watchdog = watchdog("case3 validator killed", Duration::from_secs(180));
    let layout = Layout::new(&config()).unwrap();
    let seed = seed();
    let mut rng = Rng(seed);
    let mut total = 0;
    const ROUNDS: u64 = 12;
    for generation in 1..=ROUNDS {
        // Round 1: killed holding a reservation. Later rounds: killed at a
        // random moment while publishing.
        let mode = if generation == 1 { "reserve" } else { "spam" };
        let mut peer = Peer::spawn_with_handoff("validator", mode, generation);
        // The validator owns V and R and passes both to its runner, as a
        // session service would: this process never looks them up.
        let [v, r] = peer.recv_handoff();
        peer.expect("handed over");
        let regions =
            RunnerRegions::attach(v, r, &layout.welcome(), &limits(), generation).unwrap();
        let mut ring = regions.take_ring(0).unwrap();
        regions.control().unwrap().announce_ready();
        peer.send("go");
        let mut next = 0;
        if mode == "reserve" {
            peer.expect("held");
        } else {
            let deadline = Instant::now() + DEADLINE;
            while next == 0 {
                drain_feed_some(&mut ring, generation, &mut next, BATCH);
                peer.assert_alive("before it was killed");
                assert!(Instant::now() < deadline, "no feed record arrived");
            }
            let kill_at = Instant::now() + Duration::from_micros(200 + rng.below(15_000));
            while Instant::now() < kill_at {
                drain_feed_some(&mut ring, generation, &mut next, BATCH);
            }
            peer.kill9();
        }
        assert!(died_by_sigkill(peer.wait_exit()));
        drain_feed(&mut ring, generation, &mut next);
        if mode == "reserve" {
            assert_eq!(
                next, 5,
                "DEFECT: reader did not get exactly the published records"
            );
        }
        for _ in 0..10_000 {
            match ring.poll() {
                Ok(FeedPoll::Empty) => {}
                other => panic!("DEFECT: reader saw {other:?} after the writer died"),
            }
        }
        assert!(ring.is_idle());
        total += next;
    }
    eprintln!(
        "case 3 [feed ring 0, validator process killed] 1 validator killed holding a reservation \
         (reader got its 5 records), {} killed at a random moment while publishing (seed {seed}); \
         {total} records delivered, every one complete and in order; the reader kept returning \
         Empty on the orphaned V",
        ROUNDS - 1
    );
}

// ---------------------------------------------------------------------------
// Cases 1 and 2: scripted cursor and header snapshots, in one process.
// ---------------------------------------------------------------------------

/// Capacity and record limit of the heap rings of cases 1 and 2.
const SMALL_RING: u64 = 4096;
const SMALL_MAX: u32 = 1024;
/// Fills the words of a scripted data area that no record occupies.
const UNCOMMITTED: u64 = 0x5A5A_5A5A_5A5A_5A5A;

/// A private data area behind the library's [`WordRead`], which records what
/// was asked of it. The words are fixed, except that word 0 can be given a
/// script: the value each successive load of it returns, in a cycle. The
/// script advances only when the library loads the word, so a run is the
/// same every time; nothing changes concurrently.
struct ScriptedWords {
    words: Vec<u64>,
    word0: Vec<u64>,
    word0_loads: Cell<usize>,
    loads: Cell<usize>,
    highest: Cell<Option<usize>>,
    out_of_bounds: Cell<usize>,
}

#[derive(Clone)]
struct Scripted(Rc<ScriptedWords>);

impl Scripted {
    fn new(words: Vec<u64>, word0: Vec<u64>) -> Self {
        Self(Rc::new(ScriptedWords {
            words,
            word0,
            word0_loads: Cell::new(0),
            loads: Cell::new(0),
            highest: Cell::new(None),
            out_of_bounds: Cell::new(0),
        }))
    }
}

impl WordRead for Scripted {
    fn word_len(&self) -> usize {
        self.0.words.len()
    }

    fn load_word(&self, index: usize) -> Option<u64> {
        let state = &*self.0;
        let Some(word) = state.words.get(index) else {
            state.out_of_bounds.set(state.out_of_bounds.get() + 1);
            return None;
        };
        state.loads.set(state.loads.get() + 1);
        state.highest.set(state.highest.get().max(Some(index)));
        if index == 0 && !state.word0.is_empty() {
            let load = state.word0_loads.get();
            state.word0_loads.set(load + 1);
            return Some(state.word0[load % state.word0.len()]);
        }
        Some(*word)
    }
}

/// The 16 payload bytes of the one record in a scripted data area.
const SCRIPTED_PAYLOAD: [u8; 16] = *b"one valid record";

/// A data area of [`SMALL_RING`] bytes holding one valid 32-byte record at
/// offset 0 and [`UNCOMMITTED`] everywhere else.
fn one_record_area() -> (Vec<u64>, [u64; 2]) {
    let header = RecordHeader {
        len: 32,
        kind: KIND_INJECT_REQUEST,
        flags: 0,
        seq: 0,
    }
    .to_words();
    let mut words = vec![UNCOMMITTED; (SMALL_RING / 8) as usize];
    words[..2].copy_from_slice(&header);
    for (word, bytes) in words[2..4].iter_mut().zip(SCRIPTED_PAYLOAD.chunks(8)) {
        *word = u64::from_le_bytes(bytes.try_into().unwrap());
    }
    (words, header)
}

/// Case 1, reader side, on fixed snapshots. The validator's inbound
/// consumer is shown a sequence of head cursor values a runner could have
/// mirrored: misaligned, more than a capacity ahead, absurd, correct, and
/// behind the previous one. Each invalid value is a fault that moves
/// nothing and reads no word outside the one committed record; the correct
/// value delivers exactly that record. The values are set between polls:
/// this is not a peer changing its cursor while it is being read.
#[test]
fn case1_inbound_reader_faults_on_invalid_head_cursor_snapshots() {
    let (words, header) = one_record_area();
    let data = Scripted::new(words, Vec::new());
    let (head_store, head) = heap_cell64(0);
    let (next_seq_store, next_seq) = heap_cell64(0);
    let mut consumer = Consumer::new(
        data.clone(),
        ConsumerCells { head, next_seq },
        UniformLimit(SMALL_MAX),
        Mode::Inbound,
        SMALL_RING,
    )
    .unwrap();
    let log = &*data.0;
    // No load is out of bounds, and none is beyond the committed record.
    let within_the_record = || {
        assert_eq!(log.out_of_bounds.get(), 0);
        assert!(log.highest.get() < Some(4), "{:?}", log.highest.get());
    };

    assert!(matches!(consumer.poll(), Ok(Poll::Empty)));
    for (snapshot, fault) in [
        (8, Fault::BadHead),
        (SMALL_RING + 16, Fault::Overrun),
        (u64::MAX - 15, Fault::Overrun),
    ] {
        head_store.store_seq_cst(snapshot);
        assert_eq!(consumer.poll().err(), Some(fault), "head {snapshot}");
        assert_eq!(consumer.tail(), 0, "head {snapshot}");
        within_the_record();
    }

    // The correct cursor after the invalid ones: the record, whole.
    head_store.store_seq_cst(32);
    next_seq_store.store_seq_cst(1);
    match consumer.poll() {
        Ok(Poll::Record(view)) => {
            assert_eq!(view.header().to_words(), header);
            assert_eq!(view.payload(), &SCRIPTED_PAYLOAD[..]);
        }
        other => panic!("DEFECT: the valid record was not delivered: {other:?}"),
    }
    assert_eq!(consumer.tail(), 32);
    assert_eq!(log.highest.get(), Some(3));
    within_the_record();

    // A head behind the one already seen.
    head_store.store_seq_cst(16);
    assert_eq!(consumer.poll().err(), Some(Fault::BadHead));
    assert_eq!(consumer.tail(), 32);
    within_the_record();
    eprintln!(
        "case 1 [reader, scripted head snapshots] 4 invalid heads faulted without moving the \
         tail; the valid one delivered the record; {} word loads, none beyond the record",
        log.loads.get()
    );
}

/// A heap data area that counts the word stores made through it.
struct CountingWords {
    words: mev_api::access::HeapWordWriter,
    stores: Rc<Cell<u64>>,
}

impl WordWrite for CountingWords {
    fn word_len(&self) -> usize {
        self.words.word_len()
    }

    fn store_word(&self, index: usize, value: u64) -> bool {
        self.stores.set(self.stores.get() + 1);
        self.words.store_word(index, value)
    }
}

/// Case 1, writer side, on fixed snapshots. A producer whose ring is full is
/// shown a sequence of tail cursor values a consumer could have mirrored:
/// ahead of the head, absurd, misaligned, and later one behind a tail it
/// had accepted. Each is counted, gives no room, stores nothing and moves
/// no cursor or counter; the accepted tail stays in force, an equal one is
/// neither progress nor invalid, and a correct one gives room again. The
/// consumer gets every published record, in order, and nothing else. The
/// values are set between calls: this is not a peer changing its cursor
/// while it is being read.
#[test]
fn case1_writer_gives_no_room_on_invalid_tail_cursor_snapshots() {
    let (raw, peek) = heap_words((SMALL_RING / 8) as usize);
    let stores = Rc::new(Cell::new(0));
    let (head_store, head) = heap_cell64(0);
    let (next_seq_store, next_seq) = heap_cell64(0);
    let (dropped_store, dropped) = heap_cell64(0);
    let (tail_store, tail) = heap_cell64(0);
    let tail = PlainTail(tail);
    let mut producer = Producer::new(
        CountingWords {
            words: raw,
            stores: Rc::clone(&stores),
        },
        ProducerCells {
            head: head_store,
            next_seq: next_seq_store,
            dropped: dropped_store,
        },
        SMALL_RING,
        SMALL_MAX,
    )
    .unwrap();
    let mut consumer = Consumer::new(
        peek,
        ConsumerCells {
            head: head.clone(),
            next_seq: next_seq.clone(),
        },
        UniformLimit(SMALL_MAX),
        Mode::Feed,
        SMALL_RING,
    )
    .unwrap();
    // Takes up to `limit` records, each the next one published, whole.
    let taken = Cell::new(0u64);
    let take = |consumer: &mut Consumer<_, _, _>, limit: u64| {
        for _ in 0..limit {
            let next = taken.get();
            match consumer.poll() {
                Ok(Poll::Record(view)) => {
                    assert_eq!((view.header().kind, view.header().seq), (KIND_FEED, next));
                    check_payload(view.payload(), 1, next, 1008).unwrap();
                    taken.set(next + 1);
                }
                Ok(Poll::Empty) => break,
                other => panic!("DEFECT: the reader saw {other:?}"),
            }
        }
    };
    let published = Cell::new(0u64);
    let publish = |producer: &mut Producer<_, _>| {
        let next = published.get();
        let seq = producer.publish(&tail, KIND_FEED, 0, &make_payload(1, next, 1008));
        assert_eq!(seq, Ok(next));
        published.set(next + 1);
    };

    for _ in 0..4 {
        publish(&mut producer);
    }
    // What a refused cursor must leave alone: the private and the mirrored
    // head and sequence, the drop count and every data word.
    let state = |producer: &Producer<_, _>| {
        (
            producer.head(),
            producer.next_seq(),
            producer.dropped(),
            head.load_seq_cst(),
            next_seq.load_seq_cst(),
            dropped.load_seq_cst(),
            stores.get(),
        )
    };
    let full = state(&producer);
    assert_eq!((full.0, full.1, full.2), (SMALL_RING, 4, 0));
    assert_eq!((full.3, full.4, full.5), (SMALL_RING, 4, 0));
    let mut invalid = 0;
    for snapshot in [SMALL_RING + 16, u64::MAX, 1028, 8] {
        tail_store.store_seq_cst(snapshot);
        invalid += 1;
        assert!(!producer.has_room(&tail, 1024), "tail {snapshot}");
        assert_eq!(producer.invalid_tails(), invalid, "tail {snapshot}");
        assert_eq!(state(&producer), full, "tail {snapshot}");
    }

    // The consumer takes one record and mirrors its tail: room for one.
    take(&mut consumer, 1);
    tail_store.store_seq_cst(consumer.tail());
    assert_eq!(consumer.tail(), 1024);
    assert!(producer.has_room(&tail, 1024));
    assert_eq!(producer.invalid_tails(), invalid);
    publish(&mut producer);
    let full = state(&producer);
    // The same tail again, then one behind it, then an absurd one: no room,
    // and the accepted tail stays in force (the ring is exactly full).
    assert!(!producer.has_room(&tail, 1024));
    assert_eq!(producer.invalid_tails(), invalid);
    for snapshot in [0, 512, u64::MAX] {
        tail_store.store_seq_cst(snapshot);
        invalid += 1;
        assert!(!producer.has_room(&tail, 1024), "tail {snapshot}");
        assert_eq!(producer.invalid_tails(), invalid, "tail {snapshot}");
        assert_eq!(state(&producer), full, "tail {snapshot}");
    }

    // Recovery: the consumer takes everything and mirrors a correct tail.
    take(&mut consumer, u64::MAX);
    assert_eq!(taken.get(), published.get());
    tail_store.store_seq_cst(consumer.tail());
    assert!(producer.has_room(&tail, 1024));
    publish(&mut producer);
    take(&mut consumer, u64::MAX);
    assert_eq!((taken.get(), published.get()), (6, 6));
    assert_eq!(producer.invalid_tails(), invalid);
    assert_eq!(producer.dropped(), 0);
    eprintln!(
        "case 1 [writer, scripted tail snapshots] {invalid} invalid tails counted, none gave room \
         or caused a store; {} records delivered in order",
        taken.get()
    );
}

/// Case 2 on fixed snapshots. The first header word of the one committed
/// record returns a different scripted value on every load: the valid one,
/// lengths beyond the committed span, below a header, misaligned or huge,
/// and non-zero flags. Whatever the library does with its loads, each poll
/// must end in a fault that moves nothing, or in the valid record: a
/// header and a payload that agree with each other, validated on the copy
/// the reader was given. No load may leave the committed record. Both
/// outcomes occur. The script advances only on the reader's own loads;
/// nothing rewrites the header from outside while it is read.
#[test]
fn case2_reader_validates_its_own_copy_of_scripted_header_snapshots() {
    let (words, valid) = one_record_area();
    let word0 = |len: u32, flags: u16| {
        RecordHeader {
            len,
            kind: KIND_INJECT_REQUEST,
            flags,
            seq: 0,
        }
        .to_words()[0]
    };
    let snapshots = [
        valid[0],
        valid[0],
        word0(48, 0),
        word0(0, 0),
        word0(8, 0),
        word0(24, 0),
        word0(1 << 20, 0),
        word0(u32::MAX - 15, 0),
        word0(32, 1),
    ];
    let (mut accepted, mut faulted, mut loads) = (0, 0, 0);
    for start in 0..snapshots.len() {
        let mut script = snapshots.to_vec();
        script.rotate_left(start);
        let data = Scripted::new(words.clone(), script);
        let (_head_store, head) = heap_cell64(32);
        let (_next_seq_store, next_seq) = heap_cell64(1);
        let mut consumer = Consumer::new(
            data.clone(),
            ConsumerCells { head, next_seq },
            UniformLimit(SMALL_MAX),
            Mode::Inbound,
            SMALL_RING,
        )
        .unwrap();
        let delivered = match consumer.poll() {
            Ok(Poll::Record(view)) => {
                // The copy the reader got is the valid record and nothing
                // of the other snapshots.
                let header = view.header();
                assert_eq!(header.to_words(), valid, "start {start}");
                assert_eq!(header.len as usize, 16 + view.payload().len());
                assert_eq!(view.payload(), &SCRIPTED_PAYLOAD[..], "start {start}");
                true
            }
            Err(_) => false,
            other => panic!("DEFECT: start {start}: neither a record nor a fault: {other:?}"),
        };
        // A delivered record is consumed; a fault moves nothing.
        if delivered {
            accepted += 1;
            assert_eq!(consumer.tail(), 32, "start {start}");
        } else {
            faulted += 1;
            assert_eq!(consumer.tail(), 0, "start {start}");
        }
        let log = &*data.0;
        assert_eq!(log.out_of_bounds.get(), 0, "start {start}");
        assert!(
            log.highest.get() < Some(4),
            "start {start}: {:?}",
            log.highest.get()
        );
        // A header and at most the record, a small number of times.
        assert!(log.loads.get() <= 16, "start {start}: {}", log.loads.get());
        loads += log.loads.get();
        assert!(log.word0_loads.get() > 0, "start {start}");
    }
    assert!(accepted > 0, "the valid snapshot was never accepted");
    assert!(faulted > 0, "no invalid snapshot was refused");
    eprintln!(
        "case 2 [reader, scripted header snapshots] {} scripts: {accepted} delivered the valid \
         record, {faulted} faulted; {loads} word loads, none beyond the committed record",
        snapshots.len()
    );
}

// ---------------------------------------------------------------------------
// Case 4: the descriptors as a peer inherits them.
// ---------------------------------------------------------------------------

/// Seals, size and access mode of `fd`, as one line.
fn describe_fd(fd: BorrowedFd<'_>) -> String {
    // SAFETY: plain system calls on a descriptor this process holds; `stat`
    // is valid for the kernel to fill.
    unsafe {
        let seals = libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS);
        assert!(seals >= 0, "F_GET_SEALS failed: {}", errno());
        let mut stat: libc::stat = core::mem::zeroed();
        assert_eq!(libc::fstat(fd.as_raw_fd(), &raw mut stat), 0);
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        assert!(flags >= 0, "F_GETFL failed: {}", errno());
        format!("{seals} {} {}", stat.st_size, flags & libc::O_ACCMODE)
    }
}

/// Child: reports what it inherited, attaches as a runner would and reports
/// again.
fn seal_report_child(mut ctx: ChildCtx) {
    let v = ctx.v.as_ref().unwrap().try_clone().unwrap();
    let r = ctx.r.as_ref().unwrap().try_clone().unwrap();
    ctx.ack(&describe_fd(v.as_fd()));
    ctx.ack(&describe_fd(r.as_fd()));
    let regions = ctx.attach();
    regions.control().unwrap().announce_ready();
    ctx.ack(&describe_fd(v.as_fd()));
    ctx.ack(&describe_fd(r.as_fd()));
}

/// Case 4 as an inspection. A runner process inherits V and R and reports
/// their seals, sizes and access modes before and after it attaches: V can
/// not be resized, sealed further or mapped writable any more; R can not be
/// resized or sealed further and stays writable; both have exactly the
/// layout's size and neither changes. Nothing here tries to write through
/// the read-only side or to damage a file under a reader.
#[test]
fn case4_inherited_region_descriptors_report_their_seals_and_sizes() {
    let _watchdog = watchdog("case4 seals", Duration::from_secs(120));
    const BASE: libc::c_int = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let layout = *region.layout();
    let session = region.new_session(1).unwrap();
    let v_here = describe_fd(region.fd());
    let r_here = describe_fd(session.fd());
    let mut peer = Peer::spawn("seal_report", "", 1, Some(region.fd()), Some(session.fd()));
    let v_before = peer.recv();
    let r_before = peer.recv();
    let v_after = peer.recv();
    let r_after = peer.recv();
    let status = peer.wait_exit();
    assert!(status.success(), "{status:?}");
    assert_eq!(session.control().unwrap().readiness(), Ok(Readiness::Ready));

    // The peer sees what this process sees, before and after attaching.
    assert_eq!((&v_before, &v_after), (&v_here, &v_here));
    assert_eq!((&r_before, &r_after), (&r_here, &r_here));
    assert_eq!(describe_fd(region.fd()), v_here);
    assert_eq!(describe_fd(session.fd()), r_here);

    let fields = |line: &str| -> (libc::c_int, u64, libc::c_int) {
        let mut fields = line.split(' ');
        let mut next = || fields.next().unwrap();
        (
            next().parse().unwrap(),
            next().parse().unwrap(),
            next().parse().unwrap(),
        )
    };
    // The kernel adds the exec seal where the memfd was created no-exec.
    let known = |seals: libc::c_int| seals & !F_SEAL_EXEC;
    let (v_seals, v_size, v_mode) = fields(&v_here);
    assert_eq!(known(v_seals), BASE | libc::F_SEAL_FUTURE_WRITE, "V seals");
    assert_eq!(v_size, layout.v_bytes());
    let (r_seals, r_size, r_mode) = fields(&r_here);
    assert_eq!(known(r_seals), BASE, "R seals");
    assert_eq!(r_size, layout.r_bytes());
    // A memfd descriptor is always read-write: what keeps a peer from
    // writing V is the seal, not the descriptor's mode.
    assert_eq!((v_mode, r_mode), (libc::O_RDWR, libc::O_RDWR));
    eprintln!(
        "case 4 [inherited descriptors] V seals {v_seals:#x} size {v_size}; R seals {r_seals:#x} \
         size {r_size}; unchanged by attaching"
    );
}

/// Entry point of every re-executed peer process. Does nothing unless the
/// parent test set a role.
#[test]
#[ignore = "re-executed by the tests in this file"]
fn child_entry() {
    let Ok(role) = std::env::var(ROLE_ENV) else {
        return;
    };
    // Never outlive the test process.
    // SAFETY: plain system calls.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong);
        if libc::getppid() == 1 {
            libc::_exit(3);
        }
    }
    let ctx = ChildCtx::from_env();
    match role.as_str() {
        "inject_ok" => inject_ok_child(ctx),
        "inject_reserve_kill" => inject_reserve_kill_child(ctx),
        "inject_midwrite_kill" => inject_midwrite_kill_child(ctx),
        "inject_spam" => inject_spam_child(ctx),
        "feed_reader" => feed_reader_child(ctx),
        "validator" => validator_child(ctx),
        "seal_report" => seal_report_child(ctx),
        other => panic!("unknown role {other}"),
    }
}
