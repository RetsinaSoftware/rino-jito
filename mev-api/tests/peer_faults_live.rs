//! The live two-process half of the second-party robustness tests (design
//! 3.2, 4.1, 4.2, 15): what one side of the shared-memory transport can do
//! to the other while the other is running. `peer_faults.rs` covers the
//! same cases with scripted single-process fixtures, and the process
//! lifecycle (case 3) with real children; this file restores what that port
//! left out.
//!
//! Every case uses real sealed memfds and a real second process. The parent
//! test re-executes this test binary (`child_entry`) in a role, hands it the
//! memfds as inherited descriptors and talks to it over two pipes. A hostile
//! peer does not go through the library: it maps the region itself and stores
//! whatever words it likes.
//!
//! 1. `case1_*`: hostile cursors stored by another process (heads seen by a
//!    reader, tails seen by a writer): chosen values and a random storm.
//! 2. `case2_*`: a record header that another process keeps rewriting under
//!    the reader.
//! 4. `case4_*`: what the kernel lets the holder of each fd do, and a hole
//!    punched into R under the validator's reader.
//!
//! A defect is a panic, crash, hang, unbounded loop, read outside the region
//! or a delivered record that was never published.
#![cfg(all(target_os = "linux", not(loom), not(miri)))]
#![allow(clippy::arithmetic_side_effects)]

use {
    mev_api::{
        access::{Load64, Store32, Store64, WordRead, seq_cst_load_barrier},
        epoch::{FeedPoll, TaggedTailWriter},
        layout::{
            HDR_HEAD, HDR_NEXT_SEQ, InjectLimits, KIND_GATE_DECISION, KIND_INJECT_REQUEST, Layout,
            LayoutConfig, Limits, QueryRequestLimits, SLOT_TAIL, TAGGED_GENERATION, TAGGED_TAIL,
            V_DROPPED_EVENTS_CONTENTION, V_DROPPED_NO_RING, V_INJECT_TAIL, V_QUERY_REQ_TAIL,
            VALIDATOR_STATE_LIVE,
        },
        ring::{
            Consumer, ConsumerCells, Fault, KIND_PAD, KindLimits, Loss, Mode, Poll, ProducerError,
            RecordHeader,
        },
        shm::{
            InjectConsumer, PageKind, PublishError, Readiness, RingProducer, RoU64, RoWords,
            RunnerRegions, RunnerRing, RwU64, SessionRegion, SessionRingTail, ValidatorRegion,
        },
    },
    std::{
        collections::BTreeMap,
        fs::File,
        io::{BufRead, BufReader, Write},
        os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        process::{Child, Command, ExitStatus, Stdio},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        },
        thread,
        time::{Duration, Instant},
    },
};

const ROLE_ENV: &str = "MEV_API_PEER_FAULTS_LIVE_ROLE";
const ARG_ENV: &str = "MEV_API_PEER_FAULTS_LIVE_ARG";
const GEN_ENV: &str = "MEV_API_PEER_FAULTS_LIVE_GEN";
const V_FD_ENV: &str = "MEV_API_PEER_FAULTS_LIVE_V_FD";
const R_FD_ENV: &str = "MEV_API_PEER_FAULTS_LIVE_R_FD";
const CMD_FD_ENV: &str = "MEV_API_PEER_FAULTS_LIVE_CMD_FD";
const ACK_FD_ENV: &str = "MEV_API_PEER_FAULTS_LIVE_ACK_FD";
/// Seconds the header-flip reader polls (default 10; the original ran 32).
const FLIP_SECS_ENV: &str = "PEER_FAULTS_FLIP_SECS";

const DEADLINE: Duration = Duration::from_secs(60);
const KIND_FEED: u16 = 1;
const POISON: u64 = 0xDEAD_BEEF_DEAD_BEEF;
const GUARD_BYTES: u64 = 4096;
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

fn errno_name(value: i32) -> String {
    let name = match value {
        libc::EPERM => "EPERM",
        libc::EACCES => "EACCES",
        libc::EINVAL => "EINVAL",
        libc::EBADF => "EBADF",
        libc::EOPNOTSUPP => "EOPNOTSUPP",
        libc::ENOSPC => "ENOSPC",
        libc::EFBIG => "EFBIG",
        libc::ENOMEM => "ENOMEM",
        libc::ETXTBSY => "ETXTBSY",
        libc::ENODEV => "ENODEV",
        _ => "errno",
    };
    format!("{name}({value})")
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

fn time_seed() -> u64 {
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

struct Peer {
    role: String,
    child: Child,
    cmd: File,
    ack: BufReader<File>,
}

impl Peer {
    fn spawn(
        role: &str,
        arg: &str,
        generation: u64,
        v: Option<BorrowedFd<'_>>,
        r: Option<BorrowedFd<'_>>,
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
        let child = command.spawn().unwrap();
        Self {
            role: role.to_string(),
            child,
            cmd: File::from(cmd_write),
            ack: BufReader::new(File::from(ack_read)),
        }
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
    let mut got = 0;
    loop {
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

// ---------------------------------------------------------------------------
// Case 1: peer cursors.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Out {
    Empty,
    Loss(Loss),
    Record { seq: u64, len: u32 },
    Fault(Fault),
}

fn poll_out<K: KindLimits>(consumer: &mut Consumer<RoWords, RoU64, K>) -> Out {
    let started = Instant::now();
    let out = match consumer.poll() {
        Ok(Poll::Empty) => Out::Empty,
        Ok(Poll::Loss(loss)) => Out::Loss(loss),
        Ok(Poll::Record(view)) => Out::Record {
            seq: view.header().seq,
            len: view.header().len,
        },
        Err(fault) => Out::Fault(fault),
    };
    let _ = consumer.is_idle();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "DEFECT: one poll took {:?}",
        started.elapsed()
    );
    out
}

/// A session whose runner is a process that stores what it is told to.
struct Poker {
    session: SessionRegion,
    peer: Peer,
}

impl Poker {
    fn new(region: &ValidatorRegion, generation: u64) -> Self {
        let session = region.new_session(generation).unwrap();
        let mut peer = Peer::spawn("poke", "", generation, None, Some(session.fd()));
        peer.expect("ready");
        Self { session, peer }
    }

    fn store(&mut self, offset: u64, value: u64) {
        self.peer.send(&format!("s {offset} {value}"));
        self.peer.expect("ok");
    }

    /// Writes a well-formed 32-byte record of kind 1 at ring offset `at`.
    fn record(&mut self, data: u64, at: u64, seq: u64) {
        let header = RecordHeader {
            len: 32,
            kind: 1,
            flags: 0,
            seq,
        };
        let [first, second] = header.to_words();
        for (index, word) in [first, second, 0x1111 + seq, 0x2222 + seq]
            .into_iter()
            .enumerate()
        {
            self.store(data + at + 8 * index as u64, word);
        }
    }
}

fn reader_cursor_cases<K: KindLimits>(
    region: &ValidatorRegion,
    generation: &mut u64,
    name: &str,
    take: impl Fn(&SessionRegion) -> Consumer<RoWords, RoU64, K>,
    header: u64,
    (data, cap): (u64, u64),
) {
    let head = header + HDR_HEAD;
    let mut fresh = || {
        *generation += 1;
        let poker = Poker::new(region, *generation);
        let consumer = take(&poker.session);
        (poker, consumer)
    };
    let record = |seq: u64| Out::Record { seq, len: 32 };
    // A fault must stick: no later poll may turn a bad cursor into data.
    let stays = |consumer: &mut Consumer<RoWords, RoU64, K>, want: &Out, what: &str| {
        for _ in 0..1000 {
            assert_eq!(&poll_out(consumer), want, "{name}: {what} (repeated poll)");
        }
    };

    // A head that decreases.
    let (mut poker, mut consumer) = fresh();
    for (at, seq) in [(0, 0), (32, 1), (64, 2)] {
        poker.record(data, at, seq);
    }
    assert_eq!(poll_out(&mut consumer), Out::Empty);
    poker.store(head, 32);
    assert_eq!(poll_out(&mut consumer), record(0));
    for lower in [16, 0] {
        poker.store(head, lower);
        let out = poll_out(&mut consumer);
        assert_eq!(
            out,
            Out::Fault(Fault::BadHead),
            "{name}: head 32 -> {lower}"
        );
        stays(&mut consumer, &out, "decreased head");
    }
    // The reader's private state is intact: with the old head back it goes on.
    poker.store(head, 32);
    assert_eq!(poll_out(&mut consumer), Out::Empty);
    poker.store(head, 96);
    assert_eq!(poll_out(&mut consumer), record(1));
    // Lower than before but still ahead of the private tail (64).
    poker.store(head, 64);
    let out = poll_out(&mut consumer);
    assert_eq!(out, Out::Fault(Fault::BadHead), "{name}: head 96 -> 64");
    stays(&mut consumer, &out, "decreased head above the tail");
    poker.store(head, 96);
    assert_eq!(poll_out(&mut consumer), record(2));
    assert_eq!(poll_out(&mut consumer), Out::Empty);
    eprintln!("case 1 [{name}] head decreases: BadHead, reader state intact");

    // A head beyond capacity from the private tail.
    let (mut poker, mut consumer) = fresh();
    for beyond in [cap + 16, 2 * cap, 1 << 63, u64::MAX - 15] {
        poker.store(head, beyond);
        let out = poll_out(&mut consumer);
        assert_eq!(out, Out::Fault(Fault::Overrun), "{name}: head {beyond:#x}");
        stays(&mut consumer, &out, "head beyond capacity");
    }
    let (mut poker, mut consumer) = fresh();
    poker.record(data, 0, 0);
    poker.store(head, 32);
    assert_eq!(poll_out(&mut consumer), record(0));
    poker.store(head, 32 + cap + 16);
    let out = poll_out(&mut consumer);
    assert_eq!(
        out,
        Out::Fault(Fault::Overrun),
        "{name}: tail 32, head +cap+16"
    );
    stays(&mut consumer, &out, "head beyond capacity from tail 32");
    // Exactly one capacity ahead is inside the rule; the unwritten (zero)
    // header behind it is not a record.
    poker.store(head, 32 + cap);
    let out = poll_out(&mut consumer);
    assert_eq!(out, Out::Fault(Fault::BadLength), "{name}: zero header");
    stays(&mut consumer, &out, "zero header");
    eprintln!("case 1 [{name}] head beyond capacity: Overrun; zero header: BadLength");

    // A head that is not a multiple of 16.
    let (mut poker, mut consumer) = fresh();
    for odd in [1, 8, 15, 17, 24, cap + 8, u64::MAX - 7, u64::MAX] {
        poker.store(head, odd);
        let out = poll_out(&mut consumer);
        assert_eq!(out, Out::Fault(Fault::BadHead), "{name}: head {odd:#x}");
        stays(&mut consumer, &out, "misaligned head");
    }
    eprintln!("case 1 [{name}] misaligned head: BadHead");

    // Arbitrary head values at full speed while the reader polls. Nothing was
    // ever written to the data area, so any record would be an invention.
    let (mut poker, mut consumer) = fresh();
    poker
        .peer
        .send(&format!("storm {head} 1500 {} {cap}", time_seed()));
    let until = Instant::now() + Duration::from_millis(1700);
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    while Instant::now() < until {
        for _ in 0..256 {
            let out = poll_out(&mut consumer);
            assert!(
                matches!(out, Out::Empty | Out::Fault(_)),
                "DEFECT: {name}: {out:?} from an empty ring under a head storm"
            );
            *counts.entry(format!("{out:?}")).or_default() += 1;
        }
    }
    poker.peer.expect("ok");
    eprintln!("case 1 [{name}] head storm: {counts:?}");
}

fn fill(producer: &mut RingProducer, tail: &SessionRingTail, payload: &[u8]) -> u64 {
    let mut published = 0;
    loop {
        match producer.publish(tail, KIND_FEED, 0, payload) {
            Ok(_) => published += 1,
            Err(PublishError::Ring(ProducerError::Full)) => return published,
            Err(other) => panic!("unexpected {other:?}"),
        }
        assert!(published <= 4096, "DEFECT: the ring never fills");
    }
}

#[test]
fn case1_peer_cursors_reader() {
    let _watchdog = watchdog("case1_peer_cursors_reader", Duration::from_secs(180));
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let layout = *region.layout();
    let mut generation = 0;
    reader_cursor_cases(
        &region,
        &mut generation,
        "inject ring",
        |session| session.take_inject_consumer().unwrap(),
        layout.inject_header_offset(),
        layout.inject_data(),
    );
    reader_cursor_cases(
        &region,
        &mut generation,
        "query-request ring",
        |session| session.take_query_req_consumer().unwrap(),
        layout.query_req_header_offset(),
        layout.query_req_data(),
    );
}

#[test]
fn case1_peer_cursors_writer() {
    let _watchdog = watchdog("case1_peer_cursors_writer", Duration::from_secs(120));
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let layout = *region.layout();
    let cap = layout.feed_ring_bytes();
    let slot = layout.ring_tail_offset(0).unwrap() + SLOT_TAIL;
    let mut producer = region.take_ring_producer(0).unwrap();
    let mut poker = Poker::new(&region, 1);
    let tail = poker.session.ring_tail(0).unwrap();
    // 1008 payload bytes: a 1024-byte record, 64 to a ring.
    let payload = vec![0xAB; 1008];

    assert_eq!(fill(&mut producer, &tail, &payload), cap / 1024);
    assert_eq!(producer.state().head(), cap);
    let mut drops = 1;
    assert_eq!(producer.state().dropped(), drops);

    // A valid tail frees exactly its distance.
    let mut valid_tail = 4096;
    poker.store(slot, valid_tail);
    assert_eq!(tail.load(), valid_tail);
    assert_eq!(fill(&mut producer, &tail, &payload), 4);
    drops += 1;
    let head = producer.state().head();
    assert_eq!(head, cap + 4096);

    let no_progress = |producer: &mut RingProducer, drops: &mut u64, what: &str| {
        assert_eq!(producer.has_room(&tail, 1024), Ok(false), "{what}");
        assert_eq!(
            fill(producer, &tail, &payload),
            0,
            "DEFECT: {what} made room"
        );
        *drops += 1;
        assert_eq!(producer.state().head(), head, "{what}");
        assert_eq!(producer.state().dropped(), *drops, "{what}");
    };

    // A tail that decreases. The producer now counts a tail
    // behind one it accepted as invalid (the original base ignored it
    // silently); this producer cut over at head 0, so the zero counts too.
    let mut invalid = producer.state().invalid_tails();
    assert_eq!(invalid, 0, "valid tails were counted as invalid");
    for lower in [2048, 16, 0] {
        poker.store(slot, lower);
        no_progress(&mut producer, &mut drops, "a decreased tail");
        assert!(
            producer.state().invalid_tails() > invalid,
            "a tail that went back to {lower} was not counted as invalid"
        );
        invalid = producer.state().invalid_tails();
    }
    let invalid_after_decrease = invalid;

    // A tail ahead of the head.
    for ahead in [head + 16, head + cap, 1 << 63, u64::MAX - 15] {
        poker.store(slot, ahead);
        no_progress(&mut producer, &mut drops, "a tail ahead of the head");
        assert!(producer.state().invalid_tails() > invalid);
        invalid = producer.state().invalid_tails();
    }

    // A misaligned tail, including ones that would otherwise be progress.
    for odd in [valid_tail + 8, 8191, head - 8, 1, u64::MAX] {
        poker.store(slot, odd);
        no_progress(&mut producer, &mut drops, "a misaligned tail");
        assert!(producer.state().invalid_tails() > invalid);
        invalid = producer.state().invalid_tails();
    }
    eprintln!(
        "case 1 [feed ring writer] decreased tail: no progress (counted invalid: \
         {invalid_after_decrease}); tail ahead of head and misaligned tail: no progress, \
         invalid_tails = {invalid}"
    );

    // The writer still works with honest tails afterwards, and they are not
    // counted.
    valid_tail = 8192;
    poker.store(slot, valid_tail);
    assert_eq!(fill(&mut producer, &tail, &payload), 4);
    assert_eq!(producer.state().invalid_tails(), invalid);
    assert!(producer.state().head() - valid_tail <= cap);
    valid_tail = producer.state().head();
    poker.store(slot, valid_tail);
    assert_eq!(fill(&mut producer, &tail, &payload), cap / 1024);
    assert!(producer.state().head() - valid_tail <= cap);

    // Arbitrary tails at full speed while the writer publishes.
    poker
        .peer
        .send(&format!("storm {slot} 1500 {} {cap}", time_seed()));
    let until = Instant::now() + Duration::from_millis(1700);
    let (mut accepted, mut full) = (0u64, 0u64);
    let mut last_head = producer.state().head();
    while Instant::now() < until {
        for _ in 0..256 {
            let started = Instant::now();
            match producer.publish(&tail, KIND_FEED, 0, &payload) {
                Ok(_) => accepted += 1,
                Err(PublishError::Ring(ProducerError::Full)) => full += 1,
                Err(other) => panic!("unexpected {other:?} under a tail storm"),
            }
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "DEFECT: slow publish"
            );
            let now = producer.state().head();
            assert!(now >= last_head && now.is_multiple_of(16));
            last_head = now;
        }
    }
    poker.peer.expect("ok");
    poker.peer.assert_alive("after the tail storm");
    eprintln!(
        "case 1 [feed ring writer] tail storm: {accepted} published, {full} full, invalid_tails = \
         {}",
        producer.state().invalid_tails()
    );
}

/// Child: stores the words it is told to into R, through its own mapping.
fn poke_child(mut ctx: ChildCtx) {
    let layout = Layout::new(&config()).unwrap();
    let r = RawMap::new(ctx.r.as_ref().unwrap().as_fd(), layout.r_bytes(), true).unwrap();
    ctx.ack("ready");
    while let Some(line) = ctx.command() {
        let fields: Vec<&str> = line.split(' ').collect();
        let number = |index: usize| -> u64 { fields[index].parse().unwrap() };
        match fields[0] {
            "s" => r.store(number(1), number(2)),
            "storm" => {
                let (offset, cap) = (number(1), number(4));
                let until = Instant::now() + Duration::from_millis(number(2));
                let mut rng = Rng(number(3));
                while Instant::now() < until {
                    for _ in 0..256 {
                        r.store_relaxed(offset, hostile_cursor(&mut rng, cap));
                    }
                }
            }
            other => panic!("unknown command {other}"),
        }
        ctx.ack("ok");
    }
}

fn hostile_cursor(rng: &mut Rng, cap: u64) -> u64 {
    match rng.below(8) {
        0 => 0,
        1 => rng.below(64) * 16,
        2 => rng.below(1024) * 8 + rng.below(8),
        3 => cap + rng.below(8) * 16,
        4 => rng.next(),
        5 => u64::MAX - rng.below(32),
        6 => rng.below(1 << 20) * 16,
        _ => cap * rng.below(4) + rng.below(3),
    }
}

// ---------------------------------------------------------------------------
// Case 2: a header that changes under the reader.
// ---------------------------------------------------------------------------

/// What the hostile writer keeps in every data word that is not the header
/// it is currently flipping. Read as a header it has length 8: never valid.
fn static_word(index: u64) -> u64 {
    (index << 32) | 8
}

#[derive(Clone, Copy)]
struct FlipRing {
    header: u64,
    data: u64,
    cap: u64,
    max: u32,
    /// Where the validator mirrors its tail (generation-tagged, in V).
    tail_base: u64,
    /// Where the test's validator mirrors the sequence it expects next.
    hint: u64,
}

fn flip_rings(layout: &Layout) -> [FlipRing; 2] {
    let (inject_data, inject_cap) = layout.inject_data();
    let (query_data, query_cap) = layout.query_req_data();
    [
        FlipRing {
            header: layout.inject_header_offset(),
            data: inject_data,
            cap: inject_cap,
            max: InjectLimits::for_capacity(inject_cap).max_any(),
            tail_base: V_INJECT_TAIL,
            hint: V_DROPPED_NO_RING,
        },
        FlipRing {
            header: layout.query_req_header_offset(),
            data: query_data,
            cap: query_cap,
            max: QueryRequestLimits::for_capacity(query_cap).max_any(),
            tail_base: V_QUERY_REQ_TAIL,
            hint: V_DROPPED_EVENTS_CONTENTION,
        },
    ]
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

/// Child thread: keeps a header at the reader's tail and rewrites its first
/// word as fast as it can, between a valid value and broken ones.
fn flipper(v: &RawMap, r: &RawMap, ring: FlipRing, generation: u64, seed: u64) {
    let mask = ring.cap - 1;
    let max = u64::from(ring.max);
    let mut rng = Rng(seed);
    let mut current: Option<u64> = None;
    let mut head = 0u64;
    loop {
        let tagged = ring.tail_base + TAGGED_GENERATION;
        let tail = if v.load(tagged) == generation {
            let tail = v.load(ring.tail_base + TAGGED_TAIL);
            if v.load(tagged) == generation {
                tail
            } else {
                0
            }
        } else {
            0
        };
        let expected = v.load(ring.hint);
        let offset = tail & mask;
        if current != Some(offset) {
            if let Some(old) = current {
                r.store(ring.data + old, static_word(old / 8));
                r.store(ring.data + old + 8, static_word(old / 8 + 1));
            }
            current = Some(offset);
        }
        let suffix = ring.cap - offset;
        let pick = if rng.below(2) == 0 {
            16 * (1 + rng.below(16))
        } else {
            16 * (1 + rng.below(max / 16))
        };
        let len = pick.min(suffix).min(max);
        // Now and then end the lap with a well-formed PAD, so the reader also
        // wraps.
        let pad_round = offset != 0 && suffix <= max && rng.below(4) == 0;
        let seq = if pad_round {
            0
        } else {
            match rng.below(16) {
                0 => expected + 1 + rng.below(4),
                1 => expected.wrapping_sub(1),
                _ => expected,
            }
        };
        r.store(ring.data + offset + 8, seq);
        let step = [16, 32, len, len + 16, 4096, ring.cap][rng.below(6) as usize];
        head = head.max(tail + step.min(ring.cap));
        r.store(ring.header + HDR_HEAD, head);
        r.store(ring.header + HDR_NEXT_SEQ, expected);

        let valid = first_word(len, 1, 0);
        let variants = [
            first_word(len + 16, 1, 0), // length up
            first_word((len + 16 * (1 + rng.below(64))).min(max), 1, 0),
            first_word(len.saturating_sub(16), 1, 0), // length down
            first_word(16, 1, 0),
            first_word(0, 1, 0),       // zero
            first_word(len + 8, 1, 0), // not a multiple of 16
            first_word(len + 1, 1, 0),
            first_word(len, KIND_PAD, 0), // PAD and back
            first_word(suffix.min(u64::from(u32::MAX)), KIND_PAD, 0),
            first_word(0xFFFF_FFF0, 1, 0),
            first_word(suffix.min(u64::from(u32::MAX)), 1, 0),
            first_word(len, 1, 1),
            first_word(len, 7, 0),
            first_word(len, 2, 0),
        ];
        let burst = 8 + rng.below(248);
        for _ in 0..burst {
            r.store_relaxed(ring.data + offset, valid);
            let variant = variants[rng.below(variants.len() as u64) as usize];
            r.store_relaxed(ring.data + offset, variant);
        }
        let rest = if pad_round {
            first_word(suffix, KIND_PAD, 0)
        } else if rng.below(8) == 0 {
            variants[rng.below(variants.len() as u64) as usize]
        } else {
            valid
        };
        r.store_relaxed(ring.data + offset, rest);
        for _ in 0..rng.below(64) {
            std::hint::spin_loop();
        }
    }
}

/// Child: the hostile writer of both runner-written rings.
fn flip_child(mut ctx: ChildCtx) {
    let layout = Layout::new(&config()).unwrap();
    let v = RawMap::new(ctx.v.as_ref().unwrap().as_fd(), layout.v_bytes(), false).unwrap();
    let r = RawMap::new(ctx.r.as_ref().unwrap().as_fd(), layout.r_bytes(), true).unwrap();
    let rings = flip_rings(&layout);
    for ring in &rings {
        // Guard words on both sides of the data area: a reader that leaves
        // the area and delivers what it found delivers these.
        let end = ring.data + ring.cap;
        let guards = (ring.data - GUARD_BYTES..ring.data)
            .chain(end..(end + GUARD_BYTES).min(layout.r_bytes()))
            .step_by(8);
        for offset in guards {
            r.store(offset, POISON);
        }
        for index in 0..ring.cap / 8 {
            r.store(ring.data + index * 8, static_word(index));
        }
    }
    ctx.ack("ready");
    let generation = ctx.generation;
    let seed = time_seed();
    thread::scope(|scope| {
        for (index, ring) in rings.into_iter().enumerate() {
            let (v, r) = (&v, &r);
            scope.spawn(move || {
                flipper(v, r, ring, generation, seed.rotate_left(index as u32 * 17))
            });
        }
    });
}

/// `WordRead` over the test's own read-only mapping that records every
/// access the ring code attempts.
struct AuditWords {
    map: Arc<RawMap>,
    base: u64,
    words: usize,
    audit: Arc<Audit>,
}

#[derive(Default)]
struct Audit {
    loads: AtomicU64,
    outside: AtomicU64,
    max_index: AtomicUsize,
}

impl WordRead for AuditWords {
    fn word_len(&self) -> usize {
        self.words
    }

    fn load_word(&self, index: usize) -> Option<u64> {
        self.audit.loads.fetch_add(1, Ordering::Relaxed);
        if index >= self.words {
            self.audit.outside.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        self.audit.max_index.fetch_max(index, Ordering::Relaxed);
        Some(self.map.load(self.base + 8 * index as u64))
    }
}

#[derive(Debug, Default)]
struct FlipStats {
    polls: u64,
    records: u64,
    record_bytes: u64,
    longest: u32,
    pad_wraps: u64,
    /// Polls that accepted a PAD (the tail moved to the next lap) and then
    /// found no valid record at offset 0.
    pad_skips: u64,
    losses: u64,
    empties: u64,
    faults: BTreeMap<String, u64>,
}

/// The sequence an inbound reader expects next. Only a feed ring loses its
/// expectation (after an overrun); these two rings are inbound.
fn inbound_expected<R: WordRead, L: Load64, K: KindLimits>(
    name: &str,
    consumer: &Consumer<R, L, K>,
) -> u64 {
    consumer
        .expected_seq()
        .unwrap_or_else(|| panic!("DEFECT: {name}: an inbound reader has no expected sequence"))
}

/// Polls until `until`. Every record must be exactly what the ring holds at
/// the position the reader was at, for exactly the validated length.
fn flip_reader<R: WordRead, L: Load64, K: KindLimits>(
    name: &str,
    consumer: &mut Consumer<R, L, K>,
    ring: FlipRing,
    kinds: &[u16],
    mut publish: impl FnMut(u64, u64),
    until: Instant,
) -> FlipStats {
    let mask = ring.cap - 1;
    let mut stats = FlipStats::default();
    publish(0, 0);
    loop {
        if stats.polls.is_multiple_of(256) && Instant::now() >= until {
            return stats;
        }
        stats.polls += 1;
        let before = consumer.tail();
        let expected = inbound_expected(name, consumer);
        let before_offset = before & mask;
        // (length, whether the bytes match the ring at `before`, at offset 0)
        let mut record: Option<(u64, bool, bool)> = None;
        match consumer.poll() {
            Ok(Poll::Record(view)) => {
                let header = view.header();
                let payload = view.payload();
                let len = u64::from(header.len);
                let sane = len >= 16
                    && len.is_multiple_of(16)
                    && header.len <= ring.max
                    && kinds.contains(&header.kind)
                    && header.flags == 0
                    && header.seq >= expected
                    && payload.len() as u64 == len - 16;
                assert!(
                    sane,
                    "DEFECT: {name}: poll {} delivered an invalid record {header:?} with {} \
                     payload bytes (tail {before}, expected seq {expected})",
                    stats.polls,
                    payload.len()
                );
                let matches_at =
                    |start: u64| {
                        start + len <= ring.cap
                            && payload.as_chunks::<8>().0.iter().enumerate().all(
                                |(index, bytes)| {
                                    u64::from_le_bytes(*bytes)
                                        == static_word(start / 8 + 2 + index as u64)
                                },
                            )
                    };
                record = Some((len, matches_at(before_offset), matches_at(0)));
                stats.records += 1;
                stats.record_bytes += len;
                stats.longest = stats.longest.max(header.len);
            }
            Ok(Poll::Empty) => stats.empties += 1,
            Ok(Poll::Loss(_)) => stats.losses += 1,
            Err(fault) => *stats.faults.entry(format!("{fault:?}")).or_default() += 1,
        }
        let after = consumer.tail();
        if let Some((len, at_tail, at_zero)) = record {
            // The record starts where the reader was, or at the start of the
            // next lap if a PAD closed this one.
            let advanced = after - before;
            let ok = if advanced == len {
                at_tail
            } else {
                stats.pad_wraps += 1;
                before_offset != 0 && advanced == ring.cap - before_offset + len && at_zero
            };
            assert!(
                ok,
                "DEFECT: {name}: poll {} delivered {len} bytes that are not the ring contents at \
                 its position (tail {before} -> {after}, matches at tail: {at_tail}, at lap \
                 start: {at_zero})",
                stats.polls
            );
        }
        assert!(
            after >= before && after.is_multiple_of(16),
            "DEFECT: {name}: tail went from {before} to {after}"
        );
        if record.is_none() && after != before {
            // Only an accepted PAD moves the tail without a record, and it
            // moves it exactly to the start of the next lap.
            assert!(
                before_offset != 0 && after - before == ring.cap - before_offset,
                "DEFECT: {name}: tail went from {before} to {after} without a record"
            );
            stats.pad_skips += 1;
        }
        let now_expected = inbound_expected(name, consumer);
        if after != before || now_expected != expected {
            publish(after, now_expected);
        }
    }
}

#[test]
fn case2_changing_header() {
    let seconds: u64 = std::env::var(FLIP_SECS_ENV)
        .ok()
        .map(|value| value.parse().unwrap())
        .unwrap_or(10);
    let _watchdog = watchdog("case2_changing_header", Duration::from_secs(seconds + 60));
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let layout = *region.layout();
    let session = region.new_session(1).unwrap();
    let mut peer = Peer::spawn("flip", "", 1, Some(region.fd()), Some(session.fd()));
    peer.expect("ready");

    let [inject_ring, query_ring] = flip_rings(&layout);
    let control = region.control().unwrap();
    let mut inject_tail = region.take_inject_tail().unwrap();
    let mut query_tail = region.take_query_req_tail().unwrap();
    // The inject ring through the library's own endpoint over R.
    let mut inject = session.take_inject_consumer().unwrap();
    // The query-request ring through the same ring code over an accessor
    // that records what the code tries to read.
    let raw = RawMap::new(session.fd(), layout.r_bytes(), false).unwrap();
    let audit = Arc::new(Audit::default());
    let cell = |field: u64| RawLoad {
        map: Arc::clone(&raw),
        offset: query_ring.header + field,
    };
    let mut query = Consumer::new(
        AuditWords {
            map: Arc::clone(&raw),
            base: query_ring.data,
            words: (query_ring.cap / 8) as usize,
            audit: Arc::clone(&audit),
        },
        ConsumerCells {
            head: cell(HDR_HEAD),
            next_seq: cell(HDR_NEXT_SEQ),
        },
        QueryRequestLimits::for_capacity(query_ring.cap),
        Mode::Inbound,
        query_ring.cap,
    )
    .unwrap();

    let started = Instant::now();
    let until = started + Duration::from_secs(seconds);
    let (inject_stats, query_stats) = thread::scope(|scope| {
        let inject_thread = scope.spawn(|| {
            flip_reader(
                "inject ring",
                &mut inject,
                inject_ring,
                &[KIND_INJECT_REQUEST, KIND_GATE_DECISION],
                |tail, expected| {
                    control.dropped_no_ring.store_relaxed(expected);
                    assert!(inject_tail.publish(1, tail));
                },
                until,
            )
        });
        let query_thread = scope.spawn(|| {
            flip_reader(
                "query-request ring (audited)",
                &mut query,
                query_ring,
                &[1, 2],
                |tail, expected| {
                    control.dropped_events_contention.store_relaxed(expected);
                    assert!(query_tail.publish(1, tail));
                },
                until,
            )
        });
        (inject_thread.join().unwrap(), query_thread.join().unwrap())
    });
    let elapsed = started.elapsed();
    peer.assert_alive("while flipping headers");

    eprintln!("case 2: polled for {elapsed:?} against a writer flipping the header at the tail");
    eprintln!("case 2 [inject ring, shm endpoint] {inject_stats:?}");
    eprintln!("case 2 [query-request ring, audited accessor] {query_stats:?}");
    let (loads, outside, max_index) = (
        audit.loads.load(Ordering::Relaxed),
        audit.outside.load(Ordering::Relaxed),
        audit.max_index.load(Ordering::Relaxed),
    );
    eprintln!(
        "case 2 [audit] {loads} word loads, {outside} outside the data area, highest index \
         {max_index} of {}",
        query_ring.cap / 8
    );
    assert!(elapsed >= Duration::from_secs(seconds.min(30)));
    assert_eq!(
        outside, 0,
        "DEFECT: the reader tried to read outside its data area"
    );
    assert!(max_index < (query_ring.cap / 8) as usize);
    for stats in [&inject_stats, &query_stats] {
        // The test only means something if both outcomes really occurred.
        assert!(stats.records > 1000, "too few records: {stats:?}");
        assert!(
            stats.faults.get("HeaderChanged").copied().unwrap_or(0) > 0,
            "the header never changed between the reader's two looks: {stats:?}"
        );
        assert!(stats.faults.get("BadLength").copied().unwrap_or(0) > 0);
        assert!(
            stats.pad_wraps + stats.pad_skips > 0,
            "the reader never crossed a PAD: {stats:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// A well-behaved runner, for the session after a fault.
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

/// Takes everything feed ring 0 holds; returns the records taken.
fn drain_feed(ring: &mut RunnerRing, generation: u64, next: &mut u64) -> u64 {
    let mut got = 0;
    loop {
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

// ---------------------------------------------------------------------------
// Case 4: what the kernel allows on each fd.
// ---------------------------------------------------------------------------

fn outcome(result: i64) -> String {
    if result >= 0 {
        "ALLOWED".to_string()
    } else {
        format!("refused {}", errno_name(errno()))
    }
}

/// Tries every way this process could change the file behind `fd`.
fn probe(fd: BorrowedFd<'_>, size: u64) -> Vec<(String, String)> {
    let raw = fd.as_raw_fd();
    let len = size as usize;
    let off = |value: u64| value as libc::off_t;
    let mut rows: Vec<(String, String)> = Vec::new();
    let mut row = |name: &str, result: String| rows.push((name.to_string(), result));
    let map = |prot: libc::c_int, flags: libc::c_int, fd: libc::c_int| {
        // SAFETY: a new mapping at a kernel-chosen address.
        let address = unsafe { libc::mmap(core::ptr::null_mut(), len, prot, flags, fd, 0) };
        if address == libc::MAP_FAILED {
            Err(outcome(-1))
        } else {
            Ok(address)
        }
    };
    let unmap = |address: *mut libc::c_void| {
        // SAFETY: a mapping created by `map`.
        assert_eq!(unsafe { libc::munmap(address, len) }, 0);
    };
    let rw = libc::PROT_READ | libc::PROT_WRITE;
    let bytes = [0xFFu8; 8];

    match map(rw, libc::MAP_SHARED, raw) {
        Ok(address) => {
            row("mmap(PROT_READ|PROT_WRITE, MAP_SHARED)", "ALLOWED".into());
            // SAFETY: a range inside the mapping just created.
            let removed = unsafe {
                libc::madvise(
                    address.cast::<u8>().add(4096).cast(),
                    4096,
                    libc::MADV_REMOVE,
                )
            };
            row(
                "madvise(MADV_REMOVE) through that writable mapping",
                outcome(removed.into()),
            );
            unmap(address);
        }
        Err(refused) => row("mmap(PROT_READ|PROT_WRITE, MAP_SHARED)", refused),
    }
    match map(libc::PROT_WRITE, libc::MAP_SHARED, raw) {
        Ok(address) => {
            row("mmap(PROT_WRITE, MAP_SHARED)", "ALLOWED".into());
            unmap(address);
        }
        Err(refused) => row("mmap(PROT_WRITE, MAP_SHARED)", refused),
    }
    match map(libc::PROT_READ, libc::MAP_SHARED, raw) {
        Ok(address) => {
            // SAFETY: the mapping just created.
            let upgraded = unsafe { libc::mprotect(address, len, rw) };
            row(
                "mprotect(PROT_READ|PROT_WRITE) of a PROT_READ MAP_SHARED mapping",
                outcome(upgraded.into()),
            );
            // SAFETY: a range inside the mapping just created.
            let removed = unsafe {
                libc::madvise(
                    address.cast::<u8>().add(4096).cast(),
                    4096,
                    libc::MADV_REMOVE,
                )
            };
            row(
                "madvise(MADV_REMOVE) through a PROT_READ MAP_SHARED mapping",
                outcome(removed.into()),
            );
            unmap(address);
        }
        Err(refused) => row("mmap(PROT_READ, MAP_SHARED)", refused),
    }
    match map(rw, libc::MAP_PRIVATE, raw) {
        Ok(address) => {
            // Copy-on-write: the store goes to a private page.
            // SAFETY: a writable private mapping of at least 8200 bytes.
            unsafe { address.cast::<u8>().add(8192).write_volatile(0xFF) };
            row(
                "mmap(PROT_READ|PROT_WRITE, MAP_PRIVATE) and a store (copy-on-write)",
                "ALLOWED".into(),
            );
            unmap(address);
        }
        Err(refused) => row(
            "mmap(PROT_READ|PROT_WRITE, MAP_PRIVATE) and a store (copy-on-write)",
            refused,
        ),
    }

    // SAFETY (all calls below): plain system calls on descriptors this
    // process holds, with valid buffers.
    let written = unsafe {
        libc::lseek(raw, 8192, libc::SEEK_SET);
        libc::write(raw, bytes.as_ptr().cast(), bytes.len())
    };
    row("write(2), 8 bytes at offset 8192", outcome(written as i64));
    let written = unsafe { libc::pwrite(raw, bytes.as_ptr().cast(), bytes.len(), 8192) };
    row("pwrite(2), 8 bytes at offset 8192", outcome(written as i64));

    for (name, target) in [
        ("ftruncate(size + 4096)", size + 4096),
        ("ftruncate(2 * size)", 2 * size),
        ("ftruncate(size - 4096)", size - 4096),
        ("ftruncate(0)", 0),
    ] {
        row(
            name,
            outcome(unsafe { libc::ftruncate(raw, off(target)) }.into()),
        );
    }

    let keep = libc::FALLOC_FL_KEEP_SIZE;
    let punch = libc::FALLOC_FL_PUNCH_HOLE | keep;
    for (name, mode, offset, bytes) in [
        ("fallocate(mode 0) inside the file", 0, 16_384, 4096),
        ("fallocate(mode 0) past the end", 0, size, 4096),
        ("fallocate(KEEP_SIZE) past the end", keep, size, 4096),
        (
            "fallocate(PUNCH_HOLE|KEEP_SIZE), one page",
            punch,
            16_384,
            4096,
        ),
        (
            "fallocate(PUNCH_HOLE|KEEP_SIZE), whole file",
            punch,
            0,
            size,
        ),
        (
            "fallocate(ZERO_RANGE|KEEP_SIZE)",
            libc::FALLOC_FL_ZERO_RANGE | keep,
            16_384,
            4096,
        ),
        (
            "fallocate(ZERO_RANGE) past the end",
            libc::FALLOC_FL_ZERO_RANGE,
            size,
            4096,
        ),
        (
            "fallocate(COLLAPSE_RANGE)",
            libc::FALLOC_FL_COLLAPSE_RANGE,
            16_384,
            4096,
        ),
        (
            "fallocate(INSERT_RANGE)",
            libc::FALLOC_FL_INSERT_RANGE,
            16_384,
            4096,
        ),
    ] {
        let result = unsafe { libc::fallocate(raw, mode, off(offset), off(bytes)) };
        row(name, outcome(result.into()));
    }

    let seals_before = unsafe { libc::fcntl(raw, libc::F_GET_SEALS) };
    for (name, seals) in [
        ("fcntl(F_ADD_SEALS, F_SEAL_WRITE)", libc::F_SEAL_WRITE),
        (
            "fcntl(F_ADD_SEALS, F_SEAL_FUTURE_WRITE)",
            libc::F_SEAL_FUTURE_WRITE,
        ),
        ("fcntl(F_ADD_SEALS, F_SEAL_EXEC)", F_SEAL_EXEC),
        (
            "fcntl(F_ADD_SEALS, F_SEAL_GROW) [already set]",
            libc::F_SEAL_GROW,
        ),
        (
            "fcntl(F_ADD_SEALS, F_SEAL_SHRINK) [already set]",
            libc::F_SEAL_SHRINK,
        ),
        (
            "fcntl(F_ADD_SEALS, F_SEAL_SEAL) [already set]",
            libc::F_SEAL_SEAL,
        ),
        ("fcntl(F_ADD_SEALS, 0) [the only way to ask for fewer]", 0),
    ] {
        row(
            name,
            outcome(unsafe { libc::fcntl(raw, libc::F_ADD_SEALS, seals) }.into()),
        );
    }
    let seals_after = unsafe { libc::fcntl(raw, libc::F_GET_SEALS) };
    row(
        "seals before -> after (no interface removes a seal)",
        format!("{seals_before:#x} -> {seals_after:#x}"),
    );

    // A second open file description of the same inode, opened read-write.
    let path = std::ffi::CString::new(format!("/proc/self/fd/{raw}")).unwrap();
    let reopened = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    row("open(/proc/self/fd/N, O_RDWR)", outcome(reopened.into()));
    if reopened >= 0 {
        match map(rw, libc::MAP_SHARED, reopened) {
            Ok(address) => {
                row(
                    "reopened: mmap(PROT_READ|PROT_WRITE, MAP_SHARED)",
                    "ALLOWED".into(),
                );
                unmap(address);
            }
            Err(refused) => row("reopened: mmap(PROT_READ|PROT_WRITE, MAP_SHARED)", refused),
        }
        let written = unsafe { libc::pwrite(reopened, bytes.as_ptr().cast(), bytes.len(), 8192) };
        row("reopened: pwrite(2)", outcome(written as i64));
        let truncated = unsafe { libc::ftruncate(reopened, 0) };
        row("reopened: ftruncate(0)", outcome(truncated.into()));
        let punched = unsafe { libc::fallocate(reopened, punch, 16_384, 4096) };
        row(
            "reopened: fallocate(PUNCH_HOLE|KEEP_SIZE)",
            outcome(punched.into()),
        );
        unsafe { libc::close(reopened) };
    }

    // SAFETY: an all-zero `stat` is valid for the kernel to fill.
    let mut stat: libc::stat = unsafe { core::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(raw, &raw mut stat) }, 0);
    row(
        "file size before -> after",
        format!("{size} -> {}", stat.st_size),
    );
    rows
}

fn print_rows(title: &str, rows: &[(String, String)]) {
    eprintln!("case 4 [{title}]");
    for (name, result) in rows {
        eprintln!("    {result:<22} {name}");
    }
}

fn result_of<'a>(rows: &'a [(String, String)], name: &str) -> &'a str {
    rows.iter()
        .find(|(row, _)| row == name)
        .map(|(_, result)| result.as_str())
        .unwrap_or_else(|| panic!("no row `{name}`"))
}

fn allowed(rows: &[(String, String)]) -> Vec<&str> {
    rows.iter()
        .filter(|(_, result)| result == "ALLOWED")
        .map(|(name, _)| name.as_str())
        .collect()
}

/// What must be refused on every region, whoever asks: a change of size is
/// a SIGBUS under a validator thread, a new seal can take R away from the
/// runner.
///
/// `seals` is what the library sets apart from `F_SEAL_EXEC`, which the
/// kernel adds on its own where the memfd could be created with
/// `MFD_NOEXEC_SEAL` (the library falls back to a memfd without it).
fn assert_size_and_seals_fixed(
    title: &str,
    rows: &[(String, String)],
    size: u64,
    seals: libc::c_int,
) {
    for (name, result) in rows {
        let fixed = name.contains("ftruncate")
            || name.contains("F_ADD_SEALS")
            || name.contains("past the end")
            || name.contains("COLLAPSE_RANGE")
            || name.contains("INSERT_RANGE");
        assert!(
            !fixed || result.starts_with("refused"),
            "DEFECT: {title}: `{name}` was {result}"
        );
    }
    assert_eq!(
        result_of(rows, "file size before -> after"),
        format!("{size} -> {size}")
    );
    let seal_row = result_of(rows, "seals before -> after (no interface removes a seal)");
    let unchanged = |seals: libc::c_int| format!("{seals:#x} -> {seals:#x}");
    assert!(
        seal_row == unchanged(seals) || seal_row == unchanged(seals | F_SEAL_EXEC),
        "DEFECT: {title}: seals went {seal_row}, expected {}",
        unchanged(seals)
    );
}

/// Child: a runner that first tries everything on the fd named by `arg`.
fn probe_child(mut ctx: ChildCtx) {
    let layout = Layout::new(&config()).unwrap();
    let rows = match ctx.arg.as_str() {
        "v" => probe(ctx.v.as_ref().unwrap().as_fd(), layout.v_bytes()),
        _ => probe(ctx.r.as_ref().unwrap().as_fd(), layout.r_bytes()),
    };
    for (name, result) in rows {
        ctx.ack(&format!("row\t{name}\t{result}"));
    }
    ctx.ack("done");
    if ctx.arg == "v" {
        // V is still what the validator wrote: attach and read its record,
        // then one more that it publishes afterwards.
        let generation = ctx.generation;
        let regions = ctx.attach();
        let mut ring = regions.take_ring(0).unwrap();
        regions.control().unwrap().announce_ready();
        let mut next = 0;
        for want in [1, 2] {
            spin_until("a feed record", || {
                drain_feed(&mut ring, generation, &mut next);
                next >= want
            });
            ctx.ack(&format!("read {next}"));
        }
    }
}

fn collect_rows(peer: &mut Peer) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    loop {
        let line = peer.recv();
        if line == "done" {
            return rows;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields[0], "row", "{line}");
        rows.push((fields[1].to_string(), fields[2].to_string()));
    }
}

#[test]
fn case4_read_only_side() {
    let _watchdog = watchdog("case4", Duration::from_secs(120));
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let layout = *region.layout();
    let report = region.report();
    eprintln!(
        "case 4: V is backed by {:?} pages on this host (huge-page attempt: {:?})",
        report.page_kind, report.huge_error
    );

    // V, from the runner process, which holds the read-only view.
    let session = region.new_session(1).unwrap();
    let tail = session.ring_tail(0).unwrap();
    let control = region.control().unwrap();
    // The validator's order: LIVE, then the generation.
    control.validator_state.store_seq_cst(VALIDATOR_STATE_LIVE);
    control.generation.store_seq_cst(1);
    control.rings_high_watermark.store_seq_cst(1);
    let mut producer = region.take_ring_producer(0).unwrap();
    producer
        .publish(&tail, KIND_FEED, 0, &make_payload(1, 0, 1008))
        .unwrap();
    let mut peer = Peer::spawn("probe", "v", 1, Some(region.fd()), Some(session.fd()));
    let rows = collect_rows(&mut peer);
    print_rows("V, tried by the runner process", &rows);
    let v_seals =
        libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL | libc::F_SEAL_FUTURE_WRITE;
    assert_size_and_seals_fixed("V", &rows, layout.v_bytes(), v_seals);
    // Nothing that changes the contents of V may be allowed. Three things
    // cannot: a copy-on-write private mapping, re-opening the file (every
    // operation on the new descriptor is refused again), and allocating
    // pages that already exist.
    let harmless = [
        "mmap(PROT_READ|PROT_WRITE, MAP_PRIVATE) and a store (copy-on-write)",
        "open(/proc/self/fd/N, O_RDWR)",
        "fallocate(mode 0) inside the file",
    ];
    let leaks: Vec<&str> = allowed(&rows)
        .into_iter()
        .filter(|name| !harmless.contains(name))
        .collect();
    assert!(
        leaks.is_empty(),
        "DEFECT: the kernel allowed on V: {leaks:?}"
    );
    eprintln!(
        "case 4 [V] allowed without changing V: {:?}",
        allowed(&rows)
    );
    // V is intact: the runner reads the record published before its attempts
    // and one published after them through the validator's own mapping.
    peer.expect("read 1");
    producer
        .publish(&tail, KIND_FEED, 0, &make_payload(1, 1, 1008))
        .unwrap();
    peer.expect("read 2");
    assert!(peer.wait_exit().success());
    if report.page_kind == PageKind::Regular {
        eprintln!("case 4: NOT COVERED on this host: a hugetlb-backed V (no huge pages reserved)");
    }

    // R, from the runner process (which may write it) ...
    let session = region.new_session(2).unwrap();
    let mut peer = Peer::spawn("probe", "r", 2, None, Some(session.fd()));
    let rows = collect_rows(&mut peer);
    assert!(peer.wait_exit().success());
    print_rows("R, tried by the runner process", &rows);
    let r_seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    assert_size_and_seals_fixed("R (runner)", &rows, layout.r_bytes(), r_seals);
    eprintln!("case 4 [R, runner] the kernel allows: {:?}", allowed(&rows));
    // The design states that hole punching in R remains possible.
    assert_eq!(
        result_of(&rows, "fallocate(PUNCH_HOLE|KEEP_SIZE), whole file"),
        "ALLOWED"
    );

    // ... and from the validator process, whose mapping of R is read-only
    // but whose descriptor is the same file.
    let session = region.new_session(3).unwrap();
    let rows = probe(session.fd(), layout.r_bytes());
    print_rows("R, tried by the validator process", &rows);
    assert_size_and_seals_fixed("R (validator)", &rows, layout.r_bytes(), r_seals);
    eprintln!(
        "case 4 [R, validator] the kernel allows: {:?}",
        allowed(&rows)
    );
}

/// Child: a runner that publishes three inject records and then punches
/// holes into R on command.
fn punch_child(mut ctx: ChildCtx) {
    let layout = Layout::new(&config()).unwrap();
    let r_fd = ctx.r.as_ref().unwrap().try_clone().unwrap();
    let generation = ctx.generation;
    let regions = ctx.attach();
    let mut producer = regions.take_inject_producer().unwrap();
    regions.control().unwrap().announce_ready();
    for index in 0..3 {
        publish_inject_waiting(
            &mut producer,
            &make_payload(generation, index, FIXED_PAYLOAD),
        );
    }
    ctx.ack("published");
    let punch = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
    while let Some(line) = ctx.command() {
        let (offset, len) = match line.as_str() {
            "punch data" => layout.inject_data(),
            "punch all" => (0, layout.r_bytes()),
            other => panic!("unknown command {other}"),
        };
        // SAFETY: plain system call on a descriptor this process holds.
        let result = unsafe {
            libc::fallocate(
                r_fd.as_raw_fd(),
                punch,
                offset as libc::off_t,
                len as libc::off_t,
            )
        };
        ctx.ack(&outcome(result.into()));
    }
}

#[test]
fn case4_hole_punch_in_r_under_the_reader() {
    let _watchdog = watchdog("case4 hole punch", Duration::from_secs(120));
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let mut inject_tail = region.take_inject_tail().unwrap();
    let session = region.new_session(1).unwrap();
    let session_control = session.control().unwrap();
    let mut consumer = session.take_inject_consumer().unwrap();
    assert!(inject_tail.publish(1, 0));
    let mut peer = Peer::spawn("punch", "", 1, Some(region.fd()), Some(session.fd()));
    peer.expect("published");
    assert_eq!(session_control.readiness(), Ok(Readiness::Ready));
    assert_eq!(
        poll_out(&mut consumer),
        Out::Record {
            seq: 0,
            len: FIXED_RECORD as u32
        }
    );

    // Two published, unread records disappear from under the reader.
    peer.send("punch data");
    peer.expect("ALLOWED");
    let after_data = poll_out(&mut consumer);
    assert_eq!(after_data, Out::Fault(Fault::BadLength));
    for _ in 0..1000 {
        assert_eq!(poll_out(&mut consumer), after_data);
    }

    // The whole file, control words and cursors included.
    peer.send("punch all");
    peer.expect("ALLOWED");
    let after_all = poll_out(&mut consumer);
    assert_eq!(after_all, Out::Fault(Fault::BadHead));
    for _ in 0..1000 {
        assert_eq!(poll_out(&mut consumer), after_all);
    }
    assert_eq!(session_control.readiness(), Ok(Readiness::Pending));
    assert_eq!(session_control.heartbeat.load_relaxed(), 0);
    peer.assert_alive("after punching holes");
    eprintln!(
        "case 4 [hole punch in R under the validator's reader] data area punched: {after_data:?}; \
         whole file punched: {after_all:?}, runner_ready reads Pending; no signal, no record \
         invented"
    );
    assert_new_session_works(&region, &mut inject_tail, 2);
}

// ---------------------------------------------------------------------------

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
        "poke" => poke_child(ctx),
        "flip" => flip_child(ctx),
        "inject_ok" => inject_ok_child(ctx),
        "probe" => probe_child(ctx),
        "punch" => punch_child(ctx),
        other => panic!("unknown role {other}"),
    }
}
