//! The fake validator of the end-to-end fixtures: the test process.
//!
//! It owns one persistent V ([`ValidatorRegion::create`], ring producers
//! taken once) and creates a fresh R per attach ([`Validator::session`]).
//! It listens on a path-based Unix stream socket in a private temporary
//! directory, accepts the connection the real `mev-runner` binary opens
//! itself (`--socket`), reads its Hello and sends the Welcome with V and R
//! in `SCM_RIGHTS`. The runner is a child process ([`Runner`]) whose stderr
//! is captured line by line; it is killed and reaped whatever happens.
//!
//! Nothing here leaves the machine: one Unix socket in a 0700 directory,
//! memfds, futexes on shared memory and a child process. The child inherits
//! this process's CPU affinity and is additionally pinned with `--cpu` to a
//! CPU of the allowed set ([`runner_cpu`]).

// Its own file: the unit tests of `src/module.rs` use it too. The path is
// relative to this file, which `tests/tx_captures` includes as well.
#[path = "module_so.rs"]
mod module_so;

pub use module_so::{placeholder_so, probe_so};
use {
    mev_api::{
        abi::monotonic_ns,
        access::{Load32, Load64, Store32, Store64},
        control::{
            FRAME_HEADER_BYTES, Frame, FrameKind, PROTOCOL_MINOR, PROTOCOL_VERSION, Welcome,
            parse_header,
        },
        layout::{
            KIND_GET_BANKS, Layout, LayoutConfig, Limits, R_FEED_PARKED, R_HEARTBEAT,
            R_INJECT_WAKE_SEQ, R_RUNNER_READY, SLOT_TAIL, VALIDATOR_STATE_DETACHED,
            VALIDATOR_STATE_LIVE,
        },
        park::{DeferredWake, TokenBucket, WakeAction, wake_after_publish},
        ring::{Poll, ProducerError},
        shm::{
            PublishError, Readiness, RingProducer, SessionControl, SessionRegion, SessionRingTail,
            ValidatorControl, ValidatorRegion,
        },
        wire::{Framing, QueryRequest},
    },
    std::{
        ffi::OsString,
        fs,
        io::{BufRead, BufReader, ErrorKind, Read},
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
            unix::{
                fs::DirBuilderExt,
                net::{UnixListener, UnixStream},
                process::ExitStatusExt,
            },
        },
        path::{Path, PathBuf},
        process::{Child, Command, ExitStatus, Stdio},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        },
        thread::{self, JoinHandle},
        time::{Duration, Instant},
    },
};

/// K: rings 0 to 3 fixed, 4 and 5 pool rings, 6 the query-response ring.
pub const K: u32 = 6;
pub const POOL_A: u32 = 4;
pub const POOL_B: u32 = 5;
/// Bound of every wait in the fixtures.
pub const DEADLINE: Duration = Duration::from_secs(20);
/// Exit codes of `mev-runner`.
pub const EXIT_CLEAN: i32 = 0;
pub const EXIT_DETACHED: i32 = 2;
pub const EXIT_PROTOCOL: i32 = 3;
pub const EXIT_MODULE: i32 = 4;
pub const EXIT_USAGE: i32 = 64;
/// Largest V or R a fixture may really create.
pub const MAX_FIXTURE_REGION_BYTES: u64 = 32 << 20;

pub fn layout_config() -> LayoutConfig {
    LayoutConfig {
        feed_ring_count: K,
        feed_ring_bytes: 65_536,
        inject_ring_bytes: 32_768,
        query_ring_bytes: 65_536,
    }
}

pub fn limits() -> Limits {
    Limits {
        max_record_bytes: 4096,
        ..Limits::default()
    }
}

// ------------------------------------------------------------- environment

/// Longest socket path this harness creates, below `sun_path` (108 bytes
/// with the NUL) whatever `TMPDIR` is.
const MAX_SOCKET_PATH: usize = 100;
/// Name of the socket inside a [`TempDir`].
pub const SOCKET_NAME: &str = "v.sock";

/// A 0700 directory created by this process (`mkdir` fails on any existing
/// entry, so a name taken by anyone else is skipped, never reused), removed
/// with its contents on drop. It is under `TMPDIR` when the socket path
/// fits `sun_path` there, else under `/tmp`.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let tmp = std::env::temp_dir();
        // The name below is at most ~40 bytes.
        let base = if tmp.as_os_str().len() + 48 + SOCKET_NAME.len() <= MAX_SOCKET_PATH {
            tmp
        } else {
            PathBuf::from("/tmp")
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.subsec_nanos());
        for _ in 0..1000 {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let tag: String = tag.chars().take(8).collect();
            let path = base.join(format!(
                "mev-e2e-{}-{tag}-{nanos:08x}-{n}",
                std::process::id()
            ));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    let socket = path.join(SOCKET_NAME);
                    assert!(socket.as_os_str().len() <= MAX_SOCKET_PATH, "{socket:?}");
                    return Self(path);
                }
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => panic!("mkdir {path:?}: {error}"),
            }
        }
        panic!("no free temporary directory name under {base:?}");
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Only ever a directory this process created.
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The CPUs this process may run on.
pub fn allowed_cpus() -> Vec<usize> {
    // SAFETY: a zeroed `cpu_set_t` is a valid empty set; the call writes at
    // most its size.
    let mut set: libc::cpu_set_t = unsafe { core::mem::zeroed() };
    // SAFETY: as above.
    let rc =
        unsafe { libc::sched_getaffinity(0, core::mem::size_of::<libc::cpu_set_t>(), &mut set) };
    assert_eq!(
        rc,
        0,
        "sched_getaffinity: {}",
        std::io::Error::last_os_error()
    );
    (0..libc::CPU_SETSIZE as usize)
        // SAFETY: `cpu` is below `CPU_SETSIZE`.
        .filter(|cpu| unsafe { libc::CPU_ISSET(*cpu, &set) })
        .collect()
}

/// The `--cpu` of the next runner: `MEV_E2E_CPU` if set (it must be in the
/// allowed set), else one CPU of the allowed set, from the top and rotating,
/// so concurrent fixtures in spin mode do not share one CPU.
pub fn runner_cpu() -> usize {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let allowed = allowed_cpus();
    assert!(!allowed.is_empty());
    if let Ok(text) = std::env::var("MEV_E2E_CPU") {
        let cpu: usize = text.parse().expect("MEV_E2E_CPU is a CPU number");
        assert!(
            allowed.contains(&cpu),
            "MEV_E2E_CPU={cpu} is outside {allowed:?}"
        );
        return cpu;
    }
    let n = NEXT.fetch_add(1, Ordering::Relaxed) as usize % allowed.len();
    allowed[allowed.len() - 1 - n]
}

/// The mappings of the runner `pid` show V read-only and R read-write, both
/// shared (memfd names `mev-v` and `mev-r` from WP1).
pub fn assert_child_mappings(pid: u32) {
    let maps = fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let perms = |name: &str| -> Vec<String> {
        maps.lines()
            .filter(|line| line.contains(name))
            .filter_map(|line| line.split_whitespace().nth(1).map(str::to_string))
            .collect()
    };
    let v = perms("memfd:mev-v");
    let r = perms("memfd:mev-r");
    assert!(!v.is_empty(), "V is not mapped:\n{maps}");
    assert!(
        v.iter()
            .all(|perms| perms.starts_with("r-") && perms.ends_with('s')),
        "V mapped writable or private: {v:?}"
    );
    assert!(
        r.iter().any(|perms| perms == "rw-s"),
        "R is not mapped shared read-write: {r:?}"
    );
}

pub fn hex(key: &[u8; 32]) -> String {
    key.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Polls `condition` every 200 µs until it holds; fails after [`DEADLINE`]
/// or as soon as `runner` (if given) has exited.
pub fn wait_until(runner: Option<&mut Runner>, what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + DEADLINE;
    let mut runner = runner;
    while !condition() {
        if let Some(runner) = runner.as_deref_mut()
            && let Some(status) = runner.try_exit()
        {
            panic!("runner exited ({status:?}) while waiting for {what}");
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_micros(200));
    }
}

// ---------------------------------------------------------------- validator

/// The persistent part of the fake validator: V, its control words and
/// every ring producer, kept across sessions.
pub struct Validator {
    pub region: ValidatorRegion,
    pub vc: ValidatorControl,
    producers: Vec<RingProducer>,
    deferred: DeferredWake,
    /// Validator-side values of the aggregate drop counters (store-only
    /// words).
    no_ring: u64,
    contention: u64,
    /// Keeps the clock word of V moving. The fixture stores the words it
    /// speaks for directly, so they are complete at any time.
    mirror_clock: Option<MirrorClock>,
}

/// The part of `mevStatus` that says up to when the copied words of V are
/// complete (design 37.1): stores the clock every 100 µs until dropped.
struct MirrorClock {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl MirrorClock {
    fn start(vc: ValidatorControl) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            while !stopped.load(Ordering::Relaxed) {
                vc.mirror_clock_ns.store_seq_cst(monotonic_ns());
                thread::sleep(Duration::from_micros(100));
            }
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for MirrorClock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// One attach: a fresh R and its tails.
pub struct Session {
    pub generation: u64,
    pub region: SessionRegion,
    pub control: SessionControl,
    tails: Vec<SessionRingTail>,
    /// Rings published to in this session.
    touched: Vec<bool>,
    /// Records accepted by the producers in this session, per kind (index
    /// 0: any other kind).
    pub kinds: [u64; 11],
    pub records: u64,
}

impl Validator {
    pub fn new() -> Self {
        Self::with_config(&layout_config())
    }

    /// V of another geometry. The fixtures that name rings use [`K`]; any
    /// K works for attaching.
    /// The geometry is computed first, and no fixture region may exceed
    /// [`MAX_FIXTURE_REGION_BYTES`]: ring strides are 2 MiB-aligned, so a
    /// harmless-looking configuration can be large.
    pub fn with_config(config: &LayoutConfig) -> Self {
        Self::with_config_and_limits(config, &limits())
    }

    /// [`Validator::with_config`] with other validator budgets, which the
    /// Welcome carries (`welcome_bytes` reads them from V). For fixtures
    /// whose records are beyond [`limits`]; every other fixture keeps the
    /// default geometry and limits.
    pub fn with_config_and_limits(config: &LayoutConfig, limits: &Limits) -> Self {
        let geometry = Layout::new(config).unwrap();
        assert!(
            geometry.v_bytes() <= MAX_FIXTURE_REGION_BYTES
                && geometry.r_bytes() <= MAX_FIXTURE_REGION_BYTES,
            "fixture regions of V {} and R {} bytes: claim large layouts, do not create them",
            geometry.v_bytes(),
            geometry.r_bytes()
        );
        let region = ValidatorRegion::create(config, limits).unwrap();
        let k = region.layout().query_rsp_ring_id();
        let vc = region.control().unwrap();
        let producers = (0..=k)
            .map(|ring_id| region.take_ring_producer(ring_id).unwrap())
            .collect();
        vc.rings_high_watermark.store_seq_cst(k);
        let mirror_clock = MirrorClock::start(region.control().unwrap());
        Self {
            region,
            vc,
            producers,
            deferred: DeferredWake::new(),
            no_ring: 0,
            contention: 0,
            mirror_clock: Some(mirror_clock),
        }
    }

    /// As a validator from before the clock word: it stays 0.
    pub fn without_mirror_clock(mut self) -> Self {
        self.mirror_clock = None;
        self.vc.mirror_clock_ns.store_seq_cst(0);
        self
    }

    pub fn session(&self, generation: u64) -> Session {
        let region = self.region.new_session(generation).unwrap();
        let control = region.control().unwrap();
        let k = self.k();
        let tails = (0..=k)
            .map(|ring_id| region.ring_tail(ring_id).unwrap())
            .collect();
        Session {
            generation,
            region,
            control,
            tails,
            touched: vec![false; k as usize + 1],
            kinds: [0; 11],
            records: 0,
        }
    }

    /// K of this V: the id of the query-response ring.
    pub fn k(&self) -> u32 {
        self.region.layout().query_rsp_ring_id()
    }

    pub fn activate(&self, session: &Session) {
        // The validator's order: LIVE, then the generation.
        self.vc.validator_state.store_seq_cst(VALIDATOR_STATE_LIVE);
        self.vc.generation.store_seq_cst(session.generation);
    }

    pub fn mark_detached(&self) {
        self.vc
            .validator_state
            .store_seq_cst(VALIDATOR_STATE_DETACHED);
    }

    pub fn publish(
        &mut self,
        session: &mut Session,
        ring_id: u32,
        kind: u16,
        payload: &[u8],
    ) -> Result<u64, PublishError> {
        let index = ring_id as usize;
        let seq = self.producers[index].publish(&session.tails[index], kind, 0, payload)?;
        session.touched[index] = true;
        session.records += 1;
        session.kinds[if (kind as usize) < 11 {
            kind as usize
        } else {
            0
        }] += 1;
        Ok(seq)
    }

    /// Publishes one record that must be accepted.
    pub fn put(&mut self, session: &mut Session, ring_id: u32, kind: u16, payload: &[u8]) -> u64 {
        self.publish(session, ring_id, kind, payload)
            .unwrap_or_else(|error| panic!("publish kind {kind} on ring {ring_id}: {error:?}"))
    }

    /// Publishes `payload(i)` (i = 0, 1, ...) on `ring_id` until the ring is
    /// full, then counts `drops` refused publishes. Returns the records
    /// accepted.
    pub fn fill_and_drop(
        &mut self,
        session: &mut Session,
        ring_id: u32,
        kind: u16,
        mut payload: impl FnMut(u64) -> Vec<u8>,
        drops: u64,
    ) -> u64 {
        let mut accepted = 0;
        let mut dropped = 0;
        while dropped < drops {
            let bytes = payload(accepted + dropped);
            match self.publish(session, ring_id, kind, &bytes) {
                Ok(_) => accepted += 1,
                Err(PublishError::Ring(ProducerError::Full)) => {
                    session.touched[ring_id as usize] = true;
                    dropped += 1;
                }
                Err(error) => panic!("fill ring {ring_id}: {error:?}"),
            }
        }
        accepted
    }

    pub fn has_room(&mut self, session: &Session, ring_id: u32, len: u32) -> bool {
        let index = ring_id as usize;
        self.producers[index]
            .has_room(&session.tails[index], len)
            .unwrap()
    }

    pub fn add_dropped_no_ring(&mut self, n: u64) {
        self.no_ring += n;
        self.vc.dropped_no_ring.store_seq_cst(self.no_ring);
    }

    pub fn add_dropped_contention(&mut self, n: u64) {
        self.contention += n;
        self.vc
            .dropped_events_contention
            .store_seq_cst(self.contention);
    }

    /// The validator's wake after a publish (design 4.3).
    pub fn wake(&self, session: &Session) -> WakeAction {
        let now = monotonic_ns();
        wake_after_publish(
            &self.vc.feed_wake,
            &session.control.feed_parked,
            &mut TokenBucket::new(now),
            &self.deferred,
            now,
        )
    }

    /// Every ring published to in this session has been consumed and its
    /// tail mirrored up to the producer's head.
    pub fn drained(&self, session: &Session) -> bool {
        (0..=self.k() as usize).all(|index| {
            !session.touched[index]
                || session.tails[index].load() == self.producers[index].state().head()
        })
    }

    pub fn producer_dropped(&self, ring_id: u32) -> u64 {
        self.producers[ring_id as usize].state().dropped()
    }

    pub fn producer_head(&self, ring_id: u32) -> u64 {
        self.producers[ring_id as usize].state().head()
    }

    pub fn set_watermark(&self, rings: u32) {
        self.vc.rings_high_watermark.store_seq_cst(rings);
    }
}

/// A test-only fault-injection facility: an extra read-write shared mapping
/// of a session's R. The real validator maps R read-only (WP1's
/// `SessionRegion`), and the fixtures' ordinary path uses only the
/// role-specific WP1 handles. This mapping exists for two controlled
/// manipulations: poisoning the runner-written words before R is handed
/// over (so that `runner_ready` proves the runner initialised them), and
/// forging a consumer tail to simulate a faulty or lapped consumer. It is
/// possible only because R carries the size seals and no write seal. V is
/// never written this way.
pub struct RView {
    base: *mut u8,
    len: usize,
    tails: Vec<usize>,
}

/// What [`RView::poison`] writes; `runner_ready` stays 0 (pending).
const POISON32: u32 = 0xBAD0_BAD0;
const POISON64: u64 = 0xBAD0_BAD0_BAD0_BAD0;

impl RView {
    pub fn new(validator: &Validator, session: &Session) -> Self {
        let layout = validator.region.layout();
        let len = layout.r_bytes() as usize;
        // SAFETY: a new shared mapping of the whole R file, which is exactly
        // `len` bytes and cannot shrink (sealed).
        let base = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                session.region.fd().as_raw_fd(),
                0,
            )
        };
        assert_ne!(
            base,
            libc::MAP_FAILED,
            "{}",
            std::io::Error::last_os_error()
        );
        let tails = (0..=validator.k())
            .map(|ring_id| (layout.ring_tail_offset(ring_id).unwrap() + SLOT_TAIL) as usize)
            .collect();
        Self {
            base: base.cast(),
            len,
            tails,
        }
    }

    fn word32(&self, offset: u64) -> &AtomicU32 {
        let offset = offset as usize;
        assert!(offset + 4 <= self.len && offset.is_multiple_of(4));
        // SAFETY: aligned, inside the live mapping, only accessed atomically.
        unsafe { AtomicU32::from_ptr(self.base.add(offset).cast()) }
    }

    fn word64(&self, offset: u64) -> &AtomicU64 {
        let offset = offset as usize;
        assert!(offset + 8 <= self.len && offset.is_multiple_of(8));
        // SAFETY: as above.
        unsafe { AtomicU64::from_ptr(self.base.add(offset).cast()) }
    }

    /// Every runner-written word but `runner_ready` gets a value no
    /// initialised runner leaves there.
    pub fn poison(&self) {
        self.word32(R_FEED_PARKED).store(POISON32, Ordering::SeqCst);
        self.word32(R_INJECT_WAKE_SEQ)
            .store(POISON32, Ordering::SeqCst);
        self.word64(R_HEARTBEAT).store(POISON64, Ordering::SeqCst);
        for tail in &self.tails {
            self.word64(*tail as u64).store(POISON64, Ordering::SeqCst);
        }
        assert_eq!(self.word32(R_RUNNER_READY).load(Ordering::SeqCst), 0);
    }

    /// Right after `runner_ready`: no poison left. `feed_parked` is 0 (the
    /// session is not activated, so the runner does not park), the tails
    /// and `inject_wake_seq` are 0 and the heartbeat counts from 0 (the
    /// first bump may still be on its way).
    pub fn assert_initialised(&self) {
        assert_eq!(self.word32(R_FEED_PARKED).load(Ordering::SeqCst), 0);
        assert_eq!(self.word32(R_INJECT_WAKE_SEQ).load(Ordering::SeqCst), 0);
        let heartbeat = self.word64(R_HEARTBEAT).load(Ordering::SeqCst);
        assert!(heartbeat < 1000, "heartbeat {heartbeat:#x}");
        for (ring_id, tail) in self.tails.iter().enumerate() {
            assert_eq!(
                self.word64(*tail as u64).load(Ordering::SeqCst),
                0,
                "tail of ring {ring_id}"
            );
        }
    }

    /// Overwrites the consumer tail the producer of `ring_id` reads.
    pub fn forge_tail(&self, ring_id: u32, value: u64) {
        self.word64(self.tails[ring_id as usize] as u64)
            .store(value, Ordering::SeqCst);
    }
}

impl Drop for RView {
    fn drop(&mut self) {
        // SAFETY: exactly the mapping made in `new`; no reference into it
        // outlives `self`.
        unsafe { libc::munmap(self.base.cast(), self.len) };
    }
}

impl Session {
    pub fn readiness(&self) -> Readiness {
        self.control.readiness().expect("runner_ready holds 0 or 1")
    }

    pub fn heartbeat(&self) -> u64 {
        self.control.heartbeat.load_seq_cst()
    }

    pub fn feed_parked(&self) -> u32 {
        self.control.feed_parked.load_seq_cst()
    }

    pub fn tail(&self, ring_id: u32) -> u64 {
        self.tails[ring_id as usize].load()
    }

    /// The runner wrote nothing to the inject ring, and to the
    /// query-request ring only requests the validator takes (design 5.7,
    /// 28.7): `GetAccounts` and `GetBanks` of this generation, the first of
    /// them the runner's own startup `GetBanks` with query id 0. Returns
    /// kind and query id of each.
    pub fn assert_inbound_traffic(&self) -> Vec<(u16, u64)> {
        let mut inject = self.region.take_inject_consumer().unwrap();
        assert!(
            matches!(inject.poll(), Ok(Poll::Empty)),
            "inject ring is not empty"
        );
        let mut query = self.region.take_query_req_consumer().unwrap();
        let mut requests = Vec::new();
        loop {
            match query.poll() {
                Ok(Poll::Empty) => break,
                Ok(Poll::Record(record)) => {
                    let kind = record.header().kind;
                    let request =
                        QueryRequest::parse(kind, record.payload(), Framing::RingPayload).unwrap();
                    assert_eq!(request.generation(), self.generation);
                    let query_id = match request {
                        QueryRequest::GetAccounts(view) => view.fixed.query_id,
                        QueryRequest::GetBanks(request) => request.query_id,
                        QueryRequest::GetChangedAccounts(view) => view.fixed.query_id,
                    };
                    requests.push((kind, query_id));
                }
                Ok(Poll::Loss(_)) | Err(_) => panic!("query-request ring: loss or fault"),
            }
        }
        assert_eq!(requests.first(), Some(&(KIND_GET_BANKS, 0)), "{requests:?}");
        requests
    }
}

// ----------------------------------------------------------------- socket

pub struct Listener {
    listener: UnixListener,
    pub path: PathBuf,
}

impl Listener {
    pub fn bind(dir: &TempDir) -> Self {
        let path = dir.path().join(SOCKET_NAME);
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        Self { listener, path }
    }

    /// Whether a connection is waiting to be accepted (it is accepted and
    /// dropped). After a runner has exited, `false` means it never
    /// connected.
    pub fn connection_pending(&self) -> bool {
        match self.listener.accept() {
            Ok(_) => true,
            Err(error) if error.kind() == ErrorKind::WouldBlock => false,
            Err(error) => panic!("accept: {error}"),
        }
    }

    /// The runner's connection.
    pub fn accept(&self, runner: &mut Runner) -> Peer {
        let deadline = Instant::now() + DEADLINE;
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(DEADLINE)).unwrap();
                    return Peer::new(stream);
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) => panic!("accept: {error}"),
            }
            if let Some(status) = runner.try_exit() {
                panic!("runner exited ({status:?}) before connecting");
            }
            assert!(Instant::now() < deadline, "the runner did not connect");
            thread::sleep(Duration::from_millis(1));
        }
    }
}

/// The validator end of one control connection.
pub struct Peer {
    pub stream: UnixStream,
    /// The ModuleInfo frames the runner sent (design 28.7), as the frame
    /// readers below met them. They are kept here, out of the way of the
    /// session's other frames: the runner sends at most one, before any
    /// Subscribe or Goodbye, which the readers check.
    pub module_infos: Vec<Vec<u8>>,
    /// Frames read after the Hello that were no ModuleInfo.
    session_frames: usize,
}

impl Peer {
    pub fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            module_infos: Vec::new(),
            session_frames: 0,
        }
    }

    /// One whole frame: the header and exactly the payload it announces.
    /// A ModuleInfo is put aside and the frame after it returned.
    pub fn read_frame(&mut self) -> Vec<u8> {
        loop {
            let mut header = [0u8; FRAME_HEADER_BYTES];
            self.stream.read_exact(&mut header).expect("frame header");
            if let Some(frame) = self.read_payload(header) {
                return frame;
            }
        }
    }

    /// The frame `header` announces; `None` for a ModuleInfo, which is put
    /// aside.
    fn read_payload(&mut self, header: [u8; FRAME_HEADER_BYTES]) -> Option<Vec<u8>> {
        let head = parse_header(&header).expect("valid frame header");
        let mut frame = header.to_vec();
        frame.resize(FRAME_HEADER_BYTES + head.payload_len(), 0);
        self.stream
            .read_exact(&mut frame[FRAME_HEADER_BYTES..])
            .expect("frame payload");
        if head.kind() == FrameKind::ModuleInfo {
            assert!(
                self.module_infos.is_empty() && self.session_frames == 0,
                "a ModuleInfo is sent once, ahead of every other session frame"
            );
            self.module_infos.push(frame);
            return None;
        }
        if head.kind() != FrameKind::Hello {
            self.session_frames += 1;
        }
        Some(frame)
    }

    /// The runner's Hello; checks magic, version and the pid. The session
    /// runs at this build's own protocol minor.
    pub fn read_hello(&mut self, pid: u32) {
        let frame = self.read_frame();
        let Ok(Frame::Hello(hello)) = Frame::parse(&frame) else {
            panic!("expected a Hello, got {frame:?}");
        };
        assert_eq!(hello.check(), Ok(PROTOCOL_MINOR));
        assert_eq!(hello.protocol_version, PROTOCOL_VERSION);
        assert_eq!(hello.pid, pid);
    }

    pub fn send(&self, bytes: &[u8], fds: &[RawFd]) {
        send_with_fds(&self.stream, bytes, fds);
    }

    /// The encoded Welcome frame for `session` over `validator`'s V.
    pub fn welcome_bytes(validator: &Validator, session: &Session) -> Vec<u8> {
        let welcome = Welcome::new(
            session.generation,
            validator.region.layout(),
            [0x1D; 32],
            "e2e-fake-validator",
            validator.region.limits(),
        )
        .unwrap();
        let mut out = vec![0u8; Welcome::FRAME_BYTES];
        let len = welcome.encode_frame(&mut out).unwrap();
        out.truncate(len);
        out
    }

    /// [`Peer::welcome_bytes`] as a validator of another protocol and feed
    /// version would state it (design 28.7), with `extra` bytes of fields
    /// this build does not know behind the ones it does.
    pub fn welcome_bytes_as(
        validator: &Validator,
        session: &Session,
        protocol_version: u32,
        feed_version: u32,
        shred_version: u32,
        extra: usize,
    ) -> Vec<u8> {
        let mut bytes = Self::welcome_bytes(validator, session);
        let major = (protocol_version >> 16) as u16;
        let minor = (protocol_version & 0xFFFF) as u16;
        let base_len = if major == mev_api::control::PROTOCOL_MAJOR
            && minor >= mev_api::control::MINOR_DESHRED_RING
        {
            Welcome::FRAME_BYTES
        } else {
            FRAME_HEADER_BYTES + mev_api::control::WELCOME_V1_0_BYTES
        };
        bytes.truncate(base_len);
        // Payload offsets 204, 208 and 212, behind the header.
        let at = FRAME_HEADER_BYTES + 204;
        bytes[at..at + 4].copy_from_slice(&protocol_version.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&feed_version.to_le_bytes());
        bytes[at + 8..at + 12].copy_from_slice(&shred_version.to_le_bytes());
        bytes.resize(base_len + extra, 0xC7);
        let total = bytes.len() as u32;
        bytes[..4].copy_from_slice(&total.to_le_bytes());
        bytes
    }

    /// Sends `welcome` with V and R.
    pub fn send_welcome_bytes(&self, validator: &Validator, session: &Session, welcome: &[u8]) {
        let fds = [
            validator.region.fd().as_raw_fd(),
            session.region.fd().as_raw_fd(),
        ];
        self.send(welcome, &fds);
    }

    /// Sends the Welcome with V and R. `fragmented`: the descriptors ride
    /// on the first 5 bytes and the rest follows in a second write.
    pub fn send_welcome(&self, validator: &Validator, session: &Session, fragmented: bool) {
        let bytes = Self::welcome_bytes(validator, session);
        let fds = [
            validator.region.fd().as_raw_fd(),
            session.region.fd().as_raw_fd(),
        ];
        if fragmented {
            self.send(&bytes[..5], &fds);
            thread::sleep(Duration::from_millis(20));
            self.send(&bytes[5..], &[]);
        } else {
            self.send(&bytes, &fds);
        }
    }

    /// Reads frames until the peer closes; returns them.
    pub fn read_to_eof(&mut self) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        loop {
            let mut header = [0u8; FRAME_HEADER_BYTES];
            match self.stream.read(&mut header[..1]) {
                Ok(0) => return frames,
                Ok(_) => {}
                Err(error) => panic!("waiting for EOF: {error}"),
            }
            self.stream
                .read_exact(&mut header[1..])
                .expect("frame header");
            frames.extend(self.read_payload(header));
        }
    }
}

/// `sendmsg` of `bytes` with `fds` in one `SCM_RIGHTS` message (none if
/// empty).
pub fn send_with_fds(stream: &UnixStream, bytes: &[u8], fds: &[RawFd]) {
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    let fd_bytes = core::mem::size_of_val(fds) as u32;
    // SAFETY: pure arithmetic macro.
    let space = unsafe { libc::CMSG_SPACE(fd_bytes) } as usize;
    // u64 storage keeps the control buffer aligned for `cmsghdr`.
    let mut control = vec![0u64; space.div_ceil(8)];
    // SAFETY: an all-zero `msghdr` is valid (no name, no control).
    let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: the control buffer holds `CMSG_SPACE(fd_bytes)` bytes, so
        // the first header and its data fit.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            assert!(!cmsg.is_null());
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(fd_bytes) as _;
            core::ptr::copy_nonoverlapping(
                fds.as_ptr(),
                libc::CMSG_DATA(cmsg).cast::<RawFd>(),
                fds.len(),
            );
        }
    }
    // SAFETY: `msg` points at live buffers for the duration of the call.
    let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
    assert_eq!(
        sent,
        bytes.len() as isize,
        "sendmsg: {}",
        std::io::Error::last_os_error()
    );
}

// ------------------------------------------------------------------ runner

pub struct RunnerArgs {
    pub module: PathBuf,
    /// `--idle` value: `spin` or `park:<us>[,after:<us>]`.
    pub idle: String,
    /// `--set` values, `key=value`.
    pub sets: Vec<String>,
    pub stats_secs: u64,
    pub cpu: Option<usize>,
    /// More arguments, as given (e.g. `--max-feed-rings=6`).
    pub extra: Vec<String>,
    /// Environment variables of the runner child only; the test process's
    /// own environment is never changed.
    pub env: Vec<(String, String)>,
}

impl RunnerArgs {
    pub fn placeholder(idle: &str, sets: &[String]) -> Self {
        Self {
            module: placeholder_so(),
            idle: idle.to_string(),
            sets: sets.to_vec(),
            stats_secs: 0,
            cpu: Some(runner_cpu()),
            extra: Vec::new(),
            env: Vec::new(),
        }
    }

    /// With an environment variable for the runner child.
    pub fn with_env(mut self, key: &str, value: &str) -> Self {
        self.env.push((key.to_string(), value.to_string()));
        self
    }

    /// With more arguments.
    pub fn with_extra(mut self, extra: &[&str]) -> Self {
        self.extra.extend(extra.iter().map(|arg| arg.to_string()));
        self
    }

    /// The probe module with `sets` (see `mev-probe-module`).
    pub fn probe(idle: &str, sets: &[String]) -> Self {
        Self {
            module: probe_so(),
            ..Self::placeholder(idle, sets)
        }
    }
}

/// The `mev-runner` child. Killed (SIGKILL) and reaped on drop unless it
/// already exited; its stderr is collected by a thread.
pub struct Runner {
    child: Child,
    log: Arc<Mutex<Vec<String>>>,
    reader: Option<JoinHandle<()>>,
    status: Option<ExitStatus>,
}

impl Runner {
    pub fn spawn(socket: &Path, args: &RunnerArgs) -> Self {
        Self::spawn_command(Self::command(socket, args))
    }

    /// [`Runner::spawn`] of a [`Runner::command`] the fixture changed.
    pub fn spawn_command(mut command: Command) -> Self {
        let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
        let stderr = child.stderr.take().unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&log);
        let pid = child.id();
        let reader = thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                eprintln!("[runner {pid}] {line}");
                sink.lock().unwrap().push(line);
            }
        });
        Self {
            child,
            log,
            reader: Some(reader),
            status: None,
        }
    }

    /// A runner whose stderr is the write end of a [`RawStderr`] pipe the
    /// test drains itself (or not); [`Runner::lines`] stays empty.
    pub fn spawn_raw(socket: &Path, args: &RunnerArgs, stderr: OwnedFd) -> Self {
        let child = Self::command(socket, args)
            .stderr(Stdio::from(stderr))
            .spawn()
            .unwrap();
        Self {
            child,
            log: Arc::new(Mutex::new(Vec::new())),
            reader: None,
            status: None,
        }
    }

    pub fn command(socket: &Path, args: &RunnerArgs) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_mev-runner"));
        command
            .arg("--socket")
            .arg(socket)
            .arg("--module")
            .arg(&args.module)
            .arg("--idle")
            .arg(&args.idle)
            .arg("--stats-secs")
            .arg(args.stats_secs.to_string());
        if let Some(cpu) = args.cpu {
            command.arg("--cpu").arg(cpu.to_string());
        }
        for set in &args.sets {
            command.arg("--set").arg(OsString::from(set));
        }
        command.args(&args.extra);
        command.envs(args.env.iter().map(|(key, value)| (key, value)));
        command.stdin(Stdio::null()).stdout(Stdio::null());
        command
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn try_exit(&mut self) -> Option<ExitStatus> {
        if self.status.is_none() {
            self.status = self.child.try_wait().unwrap();
        }
        self.status
    }

    pub fn signal(&self, signal: libc::c_int) {
        // SAFETY: plain system call on our own unreaped child.
        let rc = unsafe { libc::kill(self.child.id() as libc::pid_t, signal) };
        assert_eq!(rc, 0, "kill: {}", std::io::Error::last_os_error());
    }

    /// Waits for the exit (fails after [`DEADLINE`]) and until stderr is
    /// fully collected.
    pub fn wait_status(&mut self) -> ExitStatus {
        let deadline = Instant::now() + DEADLINE;
        let status = loop {
            if let Some(status) = self.try_exit() {
                break status;
            }
            assert!(Instant::now() < deadline, "the runner did not exit");
            thread::sleep(Duration::from_millis(2));
        };
        if let Some(reader) = self.reader.take() {
            reader.join().unwrap();
        }
        status
    }

    /// The exit code; fails on a timeout or a death by signal.
    pub fn wait_exit(&mut self) -> i32 {
        let status = self.wait_status();
        status
            .code()
            .unwrap_or_else(|| panic!("runner killed by signal {:?}", status.signal()))
    }

    pub fn lines(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    /// Waits until the collected stderr satisfies `done`, and returns it.
    /// stderr is read by a separate thread, so what the runner did in
    /// shared memory (a tail moved) is no fence for what it logged: every
    /// assertion on log content of a live runner goes through this.
    pub fn wait_lines(&mut self, what: &str, done: impl Fn(&[String]) -> bool) -> Vec<String> {
        let deadline = Instant::now() + DEADLINE;
        loop {
            let lines = self.lines();
            if done(&lines) {
                return lines;
            }
            if self.try_exit().is_some() {
                if let Some(reader) = self.reader.take() {
                    reader.join().unwrap();
                }
                let lines = self.lines();
                assert!(done(&lines), "runner exited before {what}");
                return lines;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(2));
        }
    }

    /// The last stderr line matching `pred`, waiting for one.
    pub fn wait_for_line(&mut self, what: &str, pred: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + DEADLINE;
        loop {
            if let Some(line) = self.lines().iter().rev().find(|line| pred(line)) {
                return line.clone();
            }
            if self.try_exit().is_some() {
                if let Some(reader) = self.reader.take() {
                    reader.join().unwrap();
                }
                if let Some(line) = self.lines().iter().rev().find(|line| pred(line)) {
                    return line.clone();
                }
                panic!("runner exited before logging {what}");
            }
            assert!(Instant::now() < deadline, "no log line for {what}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// The single line starting with `prefix`, after exit.
    pub fn line_starting(&self, prefix: &str) -> String {
        let lines: Vec<String> = self
            .lines()
            .into_iter()
            .filter(|line| line.starts_with(prefix))
            .collect();
        assert_eq!(lines.len(), 1, "lines starting with {prefix:?}: {lines:#?}");
        lines.into_iter().next().unwrap()
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        if self.status.is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

// ------------------------------------------------------------ raw stderr

/// A private stderr pipe for one runner, shrunk to one page, that the test
/// reads only when it chooses: a runner thread writing more than the pipe
/// holds is then kept inside `write`, observably (the bytes it got in are
/// visible with `FIONREAD`), and released by draining. Both ends are
/// close-on-exec in this process, so no other child holds the write end.
pub struct RawStderr {
    read: OwnedFd,
    pub capacity: usize,
}

fn errno_text() -> String {
    std::io::Error::last_os_error().to_string()
}

impl RawStderr {
    /// The pipe, and its write end for [`Runner::spawn_raw`].
    pub fn new() -> (Self, OwnedFd) {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `fds` has room for both descriptors.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        assert_eq!(rc, 0, "pipe2: {}", errno_text());
        // SAFETY: both descriptors are new and owned only here.
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        // SAFETY: plain system calls on descriptors owned here.
        let capacity = unsafe {
            let page = libc::sysconf(libc::_SC_PAGESIZE);
            libc::fcntl(write.as_raw_fd(), libc::F_SETPIPE_SZ, page as libc::c_int)
        };
        assert!(capacity > 0, "F_SETPIPE_SZ: {}", errno_text());
        // Non-blocking on the read end only: its own open file description.
        // SAFETY: as above.
        unsafe {
            let flags = libc::fcntl(read.as_raw_fd(), libc::F_GETFL);
            assert!(flags >= 0);
            assert_eq!(
                libc::fcntl(read.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK),
                0
            );
        }
        (
            Self {
                read,
                capacity: capacity as usize,
            },
            write,
        )
    }

    /// Bytes waiting in the pipe, without reading them.
    pub fn available(&self) -> usize {
        let mut count: libc::c_int = 0;
        // SAFETY: `count` is writable; plain ioctl on our descriptor.
        let rc = unsafe { libc::ioctl(self.read.as_raw_fd(), libc::FIONREAD, &mut count) };
        assert_eq!(rc, 0, "FIONREAD: {}", errno_text());
        count as usize
    }

    /// Everything readable now, without waiting.
    pub fn drain(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            // SAFETY: `buf` is writable for its length.
            let n =
                unsafe { libc::read(self.read.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                return out;
            }
            out.extend_from_slice(&buf[..n as usize]);
        }
    }

    /// From now on a thread reads to EOF (blocking), which also releases
    /// any write held on the pipe; joined for the bytes.
    pub fn read_to_end(self) -> JoinHandle<Vec<u8>> {
        // SAFETY: plain system calls on our descriptor.
        unsafe {
            let flags = libc::fcntl(self.read.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(
                self.read.as_raw_fd(),
                libc::F_SETFL,
                flags & !libc::O_NONBLOCK,
            );
        }
        let mut file = fs::File::from(self.read);
        thread::spawn(move || {
            let mut out = Vec::new();
            let _ = file.read_to_end(&mut out);
            out
        })
    }
}

// ----------------------------------------------------------------- attach

/// A runner spawned, connected and its Hello read; nothing sent yet.
pub fn connect(listener: &Listener, args: &RunnerArgs) -> (Runner, Peer) {
    let mut runner = Runner::spawn(&listener.path, args);
    let mut peer = listener.accept(&mut runner);
    peer.read_hello(runner.pid());
    (runner, peer)
}

/// A runner attached to `session`: spawned, connected, Hello read, the
/// runner-written words of R poisoned, Welcome sent, `runner_ready` seen,
/// then R checked free of poison and the runner's mappings checked (V
/// read-only, R read-write). The session is not activated yet.
pub fn attach(
    listener: &Listener,
    validator: &Validator,
    session: &Session,
    args: &RunnerArgs,
    fragmented: bool,
) -> (Runner, Peer) {
    let (mut runner, peer) = connect(listener, args);
    let view = RView::new(validator, session);
    view.poison();
    assert_eq!(session.readiness(), Readiness::Pending);
    peer.send_welcome(validator, session, fragmented);
    wait_until(Some(&mut runner), "runner_ready", || {
        session.readiness() == Readiness::Ready
    });
    view.assert_initialised();
    assert_child_mappings(runner.pid());
    (runner, peer)
}
