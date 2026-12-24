//! A real runner over the real control socket: Hello, Welcome with V and R
//! in `SCM_RIGHTS`, `RunnerRegions::attach`, `runner_ready`, heartbeat, and
//! the WP1 ring consumers. Shared by the integration tests.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use {
    mev_api::{
        access::{Store32, Store64},
        control::{
            DetachReason, Frame, Goodbye, Hello, RejectCode, encode_subscribe_frame, parse_header,
            subscribe_frame_len,
        },
        epoch::FeedPoll,
        layout::{LayoutConfig, Limits},
        ring::LossCause,
        shm::{RunnerControl, RunnerRegions, RunnerRing},
        wire::{LossCauseCode, SubscribeHeader},
    },
    mev_host::{Host, HostConfig, Timing},
    nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg},
    std::{
        io::{IoSliceMut, Read, Write},
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
            unix::{fs::DirBuilderExt, net::UnixStream},
        },
        path::{Path, PathBuf},
        sync::{
            Arc,
            atomic::{AtomicU64, Ordering::Relaxed},
        },
        thread,
        time::{Duration, Instant},
    },
};

pub const DEADLINE: Duration = Duration::from_secs(30);
pub const POOL_RING: u32 = 4;

pub fn layout() -> LayoutConfig {
    LayoutConfig {
        feed_ring_count: 6,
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

/// A private directory for the socket, removed at the end.
pub struct TestDir(pub PathBuf);

impl TestDir {
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mevh-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Relaxed)
        ));
        // Only its owner may use the socket directory (design 23.1), whatever
        // the umask.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }

    pub fn socket(&self) -> PathBuf {
        self.0.join("s")
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Short deadlines, no attach back-off, no tap-share budget.
pub fn config(dir: &TestDir) -> HostConfig {
    let mut config = HostConfig::new(dir.socket());
    config.layout = layout();
    config.limits = limits();
    config.validator_version = "test".to_string();
    config.timing = Timing {
        hello_deadline_ns: 2_000_000_000,
        ready_deadline_ns: 2_000_000_000,
        heartbeat_timeout_ns: 60_000_000_000,
        attach_interval_ns: 1_000_000,
        attach_backoff_max_ns: 1_000_000,
        short_session_ns: 0,
        subscribe_interval_ns: 1_000_000,
        close_linger_ns: 500_000_000,
        session_poll_ms: 1,
        tap_share_ppm: 1_000_000,
        metrics_period_ns: 3_600_000_000_000,
        ..Timing::default()
    };
    config
}

/// A `mevStatus` clock the test moves by hand.
pub fn manual_clock(config: &mut HostConfig) -> Arc<AtomicU64> {
    let now = Arc::new(AtomicU64::new(1_000_000_000));
    let clock = Arc::clone(&now);
    config.status_clock = Some(Arc::new(move || clock.load(Relaxed)));
    now
}

pub fn start(config: HostConfig) -> Arc<Host> {
    let host = Host::new(config).unwrap();
    host.start_service().unwrap();
    host.start_accepting().unwrap();
    host
}

pub fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + DEADLINE;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_micros(200));
    }
}

pub fn connect(path: &Path) -> UnixStream {
    let stream = UnixStream::connect(path).unwrap();
    stream.set_read_timeout(Some(DEADLINE)).unwrap();
    stream
}

pub fn hello_frame() -> Vec<u8> {
    let mut frame = vec![0u8; Hello::FRAME_BYTES];
    Hello::new(std::process::id())
        .encode_frame(&mut frame)
        .unwrap();
    frame
}

/// Reads one whole frame. `None` when the peer closed the connection.
pub fn read_frame(stream: &mut UnixStream) -> Option<Vec<u8>> {
    let mut header = [0u8; 8];
    if stream.read_exact(&mut header).is_err() {
        return None;
    }
    let head = parse_header(&header).unwrap();
    let mut frame = header.to_vec();
    frame.resize(8 + head.payload_len(), 0);
    stream.read_exact(&mut frame[8..]).unwrap();
    Some(frame)
}

/// Reads the first frame with the descriptors that travel with it.
fn read_first(stream: &mut UnixStream) -> Option<(Vec<u8>, Vec<OwnedFd>)> {
    let mut header = [0u8; 8];
    let mut cmsg = nix::cmsg_space!([RawFd; 2]);
    let (read, raw_fds) = {
        let mut iov = [IoSliceMut::new(&mut header)];
        let message = recvmsg::<()>(
            stream.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg),
            MsgFlags::MSG_CMSG_CLOEXEC,
        )
        .unwrap();
        let mut raw_fds = Vec::new();
        for control in message.cmsgs().unwrap() {
            if let ControlMessageOwned::ScmRights(fds) = control {
                raw_fds.extend(fds);
            }
        }
        (message.bytes, raw_fds)
    };
    let fds = raw_fds
        .into_iter()
        // SAFETY: each descriptor was just received in SCM_RIGHTS and is
        // owned by nothing else in this process.
        .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
        .collect();
    if read == 0 {
        return None;
    }
    if read < 8 {
        stream.read_exact(&mut header[read..]).unwrap();
    }
    let head = parse_header(&header).unwrap();
    let mut frame = header.to_vec();
    frame.resize(8 + head.payload_len(), 0);
    stream.read_exact(&mut frame[8..]).unwrap();
    Some((frame, fds))
}

pub enum Greeting {
    Welcome(Box<Runner>),
    Reject(Option<RejectCode>),
    Closed,
}

impl Greeting {
    pub fn runner(self) -> Runner {
        match self {
            Self::Welcome(runner) => *runner,
            Self::Reject(code) => panic!("rejected: {code:?}"),
            Self::Closed => panic!("closed"),
        }
    }

    pub fn reject_code(self) -> Option<RejectCode> {
        match self {
            Self::Reject(code) => code,
            Self::Welcome(_) => panic!("welcomed"),
            Self::Closed => panic!("closed"),
        }
    }
}

/// Sends `hello` and maps what comes back. Does not announce readiness.
pub fn greet_with(path: &Path, hello: &[u8]) -> Greeting {
    let mut stream = connect(path);
    stream.write_all(hello).unwrap();
    let Some((frame, mut fds)) = read_first(&mut stream) else {
        return Greeting::Closed;
    };
    match Frame::parse(&frame).unwrap() {
        Frame::Reject(reject) => Greeting::Reject(reject.reject_code()),
        Frame::Welcome(welcome) => {
            welcome.validate().unwrap();
            assert_eq!(fds.len(), 2, "V and R travel with the Welcome");
            let r_fd = fds.pop().unwrap();
            let v_fd = fds.pop().unwrap();
            let r_keep = r_fd.try_clone().unwrap();
            let regions = RunnerRegions::attach(
                v_fd,
                r_fd,
                &welcome.layout(),
                &welcome.limits(),
                welcome.generation,
            )
            .unwrap();
            let control = regions.control().unwrap();
            Greeting::Welcome(Box::new(Runner {
                stream,
                generation: welcome.generation,
                identity: welcome.identity,
                shred_version: welcome.shred_version,
                deshred_ring_id: welcome.deshred_ring_id,
                capabilities: welcome.capabilities,
                inject_enabled: welcome.inject_enabled(),
                regions,
                control,
                r_fd: r_keep,
                beats: 0,
            }))
        }
        other => panic!("unexpected first frame {other:?}"),
    }
}

pub fn greet(path: &Path) -> Greeting {
    greet_with(path, &hello_frame())
}

/// A runner that is attached and ready: publishers can tap its session.
pub fn attach(host: &Host, path: &Path) -> Runner {
    let runner = greet(path).runner();
    runner.control.announce_ready();
    wait_until("the session to be promoted", || {
        let status = host.status();
        status.attached && status.generation == runner.generation && host.is_active()
    });
    runner
}

/// [`attach`] for the installed host: returns once a validator hook would
/// reach the session. An installed host that reports it attached must have
/// the hook gate open already, which is asserted, not waited for.
pub fn attach_global(host: &Arc<Host>, path: &Path) -> Runner {
    let runner = greet(path).runner();
    runner.control.announce_ready();
    wait_until("the installed host's session", || {
        let installed =
            mev_host::global_host().is_some_and(|installed| Arc::ptr_eq(&installed, host));
        let status = host.status();
        let ready = installed
            && status.attached
            && status.generation == runner.generation
            && host.is_active();
        // Read after the readiness it must not lag behind.
        let enabled = mev_host::enabled();
        assert!(
            enabled || !ready,
            "generation {} attached with the hook gate closed",
            runner.generation
        );
        ready && enabled
    });
    runner
}

pub struct Runner {
    pub stream: UnixStream,
    pub generation: u64,
    pub identity: [u8; 32],
    /// What the Welcome states as the validator's shred version.
    pub shred_version: u32,
    /// What the Welcome states as the dedicated deshred ring id (0 if absent).
    pub deshred_ring_id: u32,
    /// What the Welcome states in `capabilities` (protocol >= 1.5; 0 otherwise).
    pub capabilities: u32,
    /// Whether `WELCOME_CAP_INJECT` was set in the Welcome.
    pub inject_enabled: bool,
    pub regions: RunnerRegions,
    pub control: RunnerControl,
    /// A descriptor of this session's R of the runner's own, beside the one
    /// `regions` keeps with its `MAP_SHARED` mapping.
    pub r_fd: OwnedFd,
    beats: u64,
}

/// One item taken from a ring.
#[derive(Debug, PartialEq, Eq)]
pub enum Item {
    Record {
        kind: u16,
        seq: u64,
        payload: Vec<u8>,
    },
    Loss {
        lost: u64,
    },
}

impl Runner {
    pub fn ring(&self, ring_id: u32) -> RunnerRing {
        self.regions.take_ring(ring_id).unwrap()
    }

    pub fn beat(&mut self) {
        self.beats = self.beats.wrapping_add(1);
        self.control.heartbeat.store_relaxed(self.beats);
    }

    pub fn set_parked(&self, parked: bool) {
        self.control.feed_parked.store_seq_cst(u32::from(parked));
    }

    pub fn subscribe(&mut self, sub_version: u64, flags: u32, accounts: &[[u8; 32]]) {
        self.subscribe_with(sub_version, flags, u32::MAX, &[], accounts);
    }

    /// Subscribes to owner programs and accounts with a per-account budget.
    pub fn subscribe_with(
        &mut self,
        sub_version: u64,
        flags: u32,
        max_account_bytes: u32,
        owners: &[[u8; 32]],
        accounts: &[[u8; 32]],
    ) {
        let mut frame = vec![0u8; subscribe_frame_len(owners.len(), accounts.len()).unwrap()];
        let header = SubscribeHeader {
            sub_version,
            flags,
            max_account_bytes,
            num_owner_programs: 0,
            num_accounts: 0,
        };
        encode_subscribe_frame(&mut frame, self.generation, &header, owners, accounts).unwrap();
        self.stream.write_all(&frame).unwrap();
    }

    pub fn goodbye(&mut self) {
        let mut frame = vec![0u8; Goodbye::FRAME_BYTES];
        Goodbye {
            generation: self.generation,
        }
        .encode_frame(&mut frame)
        .unwrap();
        self.stream.write_all(&frame).unwrap();
    }

    /// The next frame must be a Detach; returns its reason.
    pub fn detach_reason(&mut self) -> Option<DetachReason> {
        let frame = read_frame(&mut self.stream).expect("a Detach frame");
        match Frame::parse(&frame).unwrap() {
            Frame::Detach(detach) => detach.reason(),
            other => panic!("expected Detach, got {other:?}"),
        }
    }

    /// Whether nothing has arrived on the control stream within `wait`.
    pub fn quiet_for(&mut self, wait: Duration) -> bool {
        thread::sleep(wait);
        let mut byte = [0u8; 1];
        matches!(
            nix::sys::socket::recv(
                self.stream.as_raw_fd(),
                &mut byte,
                MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT,
            ),
            Err(nix::errno::Errno::EAGAIN)
        )
    }
}

/// Everything available on `ring` now, mirroring the tail afterwards. A
/// loss is taken through the `LOSS` record the runner makes of it, which
/// must name this ring and, for a sequence gap, cause 1.
pub fn drain(ring: &mut RunnerRing) -> Vec<Item> {
    let ring_id = ring.ring_id();
    let mut items = Vec::new();
    loop {
        match ring.poll().unwrap() {
            FeedPoll::Record(view) => items.push(Item::Record {
                kind: view.header().kind,
                seq: view.header().seq,
                payload: view.payload().to_vec(),
            }),
            FeedPoll::Loss(loss) => {
                let record = mev_api::wire::Loss::from_ring(0, ring_id, loss);
                assert_eq!(record.ring_id, ring_id);
                if loss.cause == LossCause::SequenceGap {
                    assert_eq!(record.cause, LossCauseCode::RingFullOrGap.to_wire());
                }
                items.push(Item::Loss { lost: record.lost });
            }
            FeedPoll::Empty | FeedPoll::Inactive | FeedPoll::Stale => break,
        }
    }
    ring.mirror_tail();
    items
}

/// Polls `ring` until it yields a record of `kind`.
pub fn wait_record(ring: &mut RunnerRing, kind: u16) -> Vec<u8> {
    let mut found = None;
    wait_until("a record", || {
        for item in drain(ring) {
            if let Item::Record {
                kind: got, payload, ..
            } = item
                && got == kind
            {
                found = Some(payload);
            }
        }
        found.is_some()
    });
    found.unwrap()
}
