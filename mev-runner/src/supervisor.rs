//! The control thread: owns the socket after the handshake, unpinned.
//!
//! - Reads validator frames with the strict reader. Detach ends the session
//!   (exit 2); EOF at a frame boundary or a socket error too (2); EOF inside
//!   a frame, a frame that does not complete within [`FRAME_DEADLINE_NS`],
//!   any other frame kind, a malformed frame or descriptors after the
//!   handshake are protocol errors (3).
//! - On SIGTERM/SIGINT marks a clean stop as pending, sends
//!   `Goodbye { generation }` (bounded) and asks for exit 0. The mark comes
//!   first because the validator may end the session as soon as it has the
//!   Goodbye, and the feed thread may see that before this thread goes on:
//!   from the mark on, the end of the session is no exit 2. The request
//!   comes last because the process may be gone right after it. A session
//!   whose end was recorded before the mark gets no Goodbye and exits 2
//!   ([`Shared::begin_clean_stop`]).
//! - An optional notice of a kind this build does not know is skipped
//!   (design 28.7); every other unknown kind stays a protocol error.
//! - Once the feed thread has seen the session activated, sends the
//!   module's name and version first, once, if the module has any and the
//!   session's protocol minor has the frame (ModuleInfo, design 28.7); like
//!   a subscription it must be taken within [`SEND_DEADLINE_NS`].
//! - Once the feed thread has seen the session activated, sends the newest
//!   unsent subscription ([`crate::shared::PendingSubscription`]): the first
//!   one at once, then at most one per [`SUBSCRIBE_INTERVAL_NS`]. Each must
//!   be taken within [`SEND_DEADLINE_NS`] (an absolute deadline); a validator
//!   that does not take it ends the session (2). Between two of them the
//!   rounds go on as always: they wait on the socket and check signals and
//!   the stop deadline, whatever the module hands over.
//! - A round that finds a stop, or a signal, sends no subscription any more:
//!   the unsent one is discarded and never goes ahead of the Goodbye. (The
//!   feed thread may ask for a stop while a round is already sending; there
//!   is no Goodbye then.) A subscription that is being written when a signal
//!   arrives is finished first, or ends the session at its deadline: a
//!   Goodbye behind part of a frame could not be read.
//! - Whoever asks for the stop, the process is gone [`SHUTDOWN_GRACE_NS`]
//!   after the start of the round that finds the request: if the feed thread
//!   is stuck in a callback, in `HostTable::close` or in `mev_destroy`, this
//!   thread exits the process with the requested code without further
//!   cleanup. That round starts within one wait ([`TICK_NS`]) of the request,
//!   or up to [`SEND_DEADLINE_NS`] later than that if the request comes while
//!   a subscription is being written.
//! - This thread never writes to stderr and never calls into the module or
//!   the host table: a module thread may hold the stderr lock inside a
//!   write that blocks for good, and the shutdown deadline must still
//!   fire. Every error requests the stop first and then keeps its first
//!   diagnostic in [`Shared::note`]; the session prints it on an orderly
//!   exit. On a hard exit it is lost; the exit code tells.

use {
    crate::{
        exit::Exit,
        frame::FrameReader,
        shared::Shared,
        signals,
        socket::{Ancillary, Recv, Socket, TICK_NS},
    },
    mev_api::{
        abi::monotonic_ns,
        control::{Frame, FrameKind, Goodbye, ModuleInfo},
    },
    std::thread::JoinHandle,
};

/// A frame that has started must be complete within this.
pub const FRAME_DEADLINE_NS: u64 = 1_000_000_000;
/// Each runner frame must be taken by the validator within this.
pub const SEND_DEADLINE_NS: u64 = 1_000_000_000;
/// Least time between the end of one Subscribe and the start of the next:
/// the host's own 100 ms (`Timing::subscribe_interval_ns` of `mev-host`) and
/// 10 ms more.
///
/// The host counts from the round in which it takes a frame, and its rounds
/// are about 2 ms apart (`session_poll_ms`), so it takes slightly less than
/// one per 100 ms. With exactly 100 ms here every Subscribe would wait a
/// little longer in the socket than the one before. A module that never
/// paused would then always have one there after some seconds, with the
/// Goodbye stuck behind it: measured, a disconnect at the host in 55 of 100
/// stops after 10 s and in all 100 after 30 s.
pub const SUBSCRIBE_INTERVAL_NS: u64 = 110_000_000;
/// Time from the round that finds a stop request to the end of the process,
/// whatever the module does.
pub const SHUTDOWN_GRACE_NS: u64 = 2_000_000_000;

const SESSION_KINDS: &[FrameKind] = &[FrameKind::Detach];

/// Ends the process now, without destructors or `mev_destroy`. Writes
/// nothing: stderr may be held by a stuck module thread or be a full pipe.
/// The stop reason kept in [`Shared::note`] is reported only on an orderly
/// exit; on this path it is lost and the exit code is the record.
#[cfg_attr(test, allow(dead_code))]
pub fn hard_exit(exit: Exit) -> ! {
    // SAFETY: `_exit` ends the process; nothing runs afterwards.
    unsafe { libc::_exit(libc::c_int::from(exit.code())) }
}

/// Starts the control thread. `module_info` is the encoded ModuleInfo
/// frame to send once the session is activated, or none.
pub fn spawn(
    socket: Socket,
    shared: &'static Shared,
    module_info: Option<Vec<u8>>,
) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("mev-control".to_string())
        .spawn(move || {
            let mut control = Control::new(socket, shared);
            control.module_info = module_info;
            while control.tick() {}
        })
}

/// The ModuleInfo frame of a session (design 28.7), or none: the frame
/// exists from protocol 1.1, so a session that runs below it (an older
/// validator) gets none, and neither does a module that says nothing about
/// itself. An absent name or version is sent empty.
pub fn module_info_frame(
    negotiated_minor: u16,
    generation: u64,
    info: &crate::module::ModuleInfo,
) -> Option<Vec<u8>> {
    if negotiated_minor < FrameKind::ModuleInfo.since_minor()
        || (info.name.is_none() && info.version.is_none())
    {
        return None;
    }
    let text = |value: &Option<String>| value.as_deref().unwrap_or_default().as_bytes().to_vec();
    let frame = ModuleInfo::new(generation, &text(&info.name), &text(&info.version));
    let mut out = vec![0u8; ModuleInfo::FRAME_BYTES];
    let len = frame.encode_frame(&mut out).ok()?;
    out.truncate(len);
    Some(out)
}

pub struct Control<'a> {
    socket: Socket,
    shared: &'a Shared,
    reader: FrameReader,
    /// Still reading from and writing to the validator.
    open: bool,
    stop_deadline_ns: Option<u64>,
    /// No Subscribe is sent before this.
    next_subscribe_ns: u64,
    /// The encoded ModuleInfo frame, until it has been sent.
    pub module_info: Option<Vec<u8>>,
    shutdown_grace_ns: u64,
    /// Called just before (`false`) and just after (`true`) the Goodbye, so
    /// that a test can act between the steps of a clean stop.
    #[cfg(test)]
    pub on_goodbye: Option<Box<dyn FnMut(bool) + 'a>>,
}

impl<'a> Control<'a> {
    pub fn new(socket: Socket, shared: &'a Shared) -> Self {
        Self {
            socket,
            shared,
            reader: FrameReader::skipping(SESSION_KINDS),
            open: true,
            stop_deadline_ns: None,
            next_subscribe_ns: 0,
            module_info: None,
            shutdown_grace_ns: SHUTDOWN_GRACE_NS,
            #[cfg(test)]
            on_goodbye: None,
        }
    }

    /// Keeps the diagnostic, then publishes the stop: the feed thread can
    /// only see the stop (SeqCst) after the note is stored, so its orderly
    /// exit always finds the diagnostic. Bounded and I/O-free.
    fn fail(&mut self, exit: Exit, why: &str) {
        self.open = false;
        self.shared.note(format!("control socket: {why}"));
        self.shared.request_stop(exit);
    }

    /// One round. `false` once the feed thread has finished (the process is
    /// about to exit).
    pub fn tick(&mut self) -> bool {
        self.tick_with(signals::terminate_requested())
    }

    pub fn tick_with(&mut self, terminate: bool) -> bool {
        if self.shared.finished() {
            return false;
        }
        let now = monotonic_ns();
        if terminate && self.shared.begin_clean_stop() {
            #[cfg(test)]
            if let Some(hook) = self.on_goodbye.as_mut() {
                hook(false);
            }
            self.send_goodbye();
            #[cfg(test)]
            if let Some(hook) = self.on_goodbye.as_mut() {
                hook(true);
            }
            self.shared.request_stop(Exit::Clean);
        }
        if let Some(exit) = self.shared.stop() {
            let deadline = *self
                .stop_deadline_ns
                .get_or_insert(now.saturating_add(self.shutdown_grace_ns));
            if now >= deadline {
                self.on_grace_expired(exit);
                return false;
            }
            // Nothing more is read or sent; just wait for the feed thread.
            std::thread::sleep(std::time::Duration::from_nanos(
                TICK_NS.min(deadline.saturating_sub(now)),
            ));
            return true;
        }
        if !self.open {
            std::thread::sleep(std::time::Duration::from_nanos(TICK_NS));
            return true;
        }
        let mut wait_ns = TICK_NS;
        if self.shared.activated() {
            self.send_module_info();
            if !self.open {
                return true;
            }
            if now < self.next_subscribe_ns {
                // Be back when the next one may go, if one is there by then.
                wait_ns = TICK_NS.min(self.next_subscribe_ns.saturating_sub(now));
            } else {
                self.send_subscription();
                if !self.open {
                    return true;
                }
            }
        }
        if let Some(started) = self.reader.started_ns()
            && now.saturating_sub(started) >= FRAME_DEADLINE_NS
        {
            self.fail(Exit::Protocol, "a frame did not complete in time");
            return true;
        }
        match self.socket.wait(libc::POLLIN, wait_ns) {
            Ok(true) => self.read(),
            Ok(false) => {}
            Err(error) => self.fail(Exit::Detached, &format!("poll: {error}")),
        }
        true
    }

    #[cfg(not(test))]
    fn on_grace_expired(&self, exit: Exit) {
        hard_exit(exit);
    }

    /// Tests observe the decision instead of losing the process.
    #[cfg(test)]
    fn on_grace_expired(&self, exit: Exit) {
        eprintln!("mev-runner test: grace expired with {exit:?}");
    }

    fn send_goodbye(&mut self) {
        if !self.open {
            return;
        }
        let mut frame = [0u8; Goodbye::FRAME_BYTES];
        let goodbye = Goodbye {
            generation: self.shared.generation,
        };
        let Ok(len) = goodbye.encode_frame(&mut frame) else {
            return;
        };
        let deadline = monotonic_ns().saturating_add(SEND_DEADLINE_NS);
        if let Err(error) = self
            .socket
            .send_all(frame.get(..len).unwrap_or_default(), deadline)
        {
            self.shared.note(format!("Goodbye not delivered: {error}"));
        }
    }

    /// Sends the module's name and version, once, within its deadline.
    fn send_module_info(&mut self) {
        let Some(frame) = self.module_info.take() else {
            return;
        };
        let deadline = monotonic_ns().saturating_add(SEND_DEADLINE_NS);
        if let Err(error) = self.socket.send_all(&frame, deadline) {
            self.fail(Exit::Detached, &format!("sending ModuleInfo: {error}"));
        }
    }

    /// Sends the unsent subscription, if there is one, within its deadline.
    fn send_subscription(&mut self) {
        let Some(frame) = self.shared.subscribe.take() else {
            return;
        };
        let deadline = monotonic_ns().saturating_add(SEND_DEADLINE_NS);
        if let Err(error) = self.socket.send_all(&frame, deadline) {
            self.fail(Exit::Detached, &format!("sending Subscribe: {error}"));
            return;
        }
        self.next_subscribe_ns = monotonic_ns().saturating_add(SUBSCRIBE_INTERVAL_NS);
        self.shared.subscribe.mark_sent();
    }

    fn read(&mut self) {
        let mut ancillary = Ancillary::default();
        let received = self.socket.recv(self.reader.buffer(), &mut ancillary);
        if !ancillary.is_empty() {
            // Dropping `ancillary` closes whatever arrived.
            self.fail(
                Exit::Protocol,
                "descriptors or control data after the handshake",
            );
            return;
        }
        let n = match received {
            Ok(Recv::Data(n)) => n,
            Ok(Recv::WouldBlock) => return,
            Ok(Recv::Eof) => {
                if self.reader.in_frame() {
                    self.fail(Exit::Protocol, "EOF inside a frame");
                } else {
                    self.fail(Exit::Detached, "EOF");
                }
                return;
            }
            Err(error) => {
                self.fail(Exit::Detached, &format!("recv: {error}"));
                return;
            }
        };
        let (head, payload) = match self.reader.advance(n, monotonic_ns()) {
            Ok(None) => return,
            Ok(Some(frame)) => frame,
            Err(error) => {
                self.fail(Exit::Protocol, &format!("bad frame: {error}"));
                return;
            }
        };
        match Frame::parse_payload(head, &payload) {
            Ok(Frame::Detach(detach)) => {
                self.open = false;
                // Note first, then stop (see `fail`).
                self.shared.note(format!(
                    "detached by the validator: code {} ({:?})",
                    detach.code,
                    detach.reason()
                ));
                self.shared.request_stop(Exit::Detached);
            }
            Ok(other) => {
                let why = format!("unexpected {:?}", other.kind());
                self.fail(Exit::Protocol, &why);
            }
            Err(error) => self.fail(Exit::Protocol, &format!("malformed frame: {error:?}")),
        }
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub mod tests {
    use {
        super::*,
        crate::{
            shared::{
                SubscribeCounts,
                tests::{body, version},
            },
            socket::tests::{pair, pipe, send_with_fds, small_pair},
        },
        mev_api::control::{
            Detach, DetachReason, FRAME_HEADER_BYTES, MAX_SUBSCRIBE_PAYLOAD_BYTES, parse_header,
        },
        std::{
            io::Read,
            os::{
                fd::{AsFd, AsRawFd, OwnedFd},
                unix::net::UnixStream,
            },
        },
    };

    fn detach_bytes() -> Vec<u8> {
        let mut out = vec![0u8; Detach::FRAME_BYTES];
        Detach::new(DetachReason::Replaced)
            .encode_frame(&mut out)
            .unwrap();
        out
    }

    pub fn drain(peer: &OwnedFd) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            // SAFETY: `buf` is writable.
            let n = unsafe {
                libc::recv(
                    peer.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n <= 0 {
                return out;
            }
            out.extend_from_slice(&buf[..n as usize]);
        }
    }

    fn ticks(control: &mut Control<'_>, terminate: bool, rounds: usize) {
        for _ in 0..rounds {
            if !control.tick_with(terminate) {
                return;
            }
        }
    }

    #[test]
    fn detach_stops_with_two() {
        let shared = Shared::new(9);
        let (ours, theirs) = pair();
        let mut control = Control::new(ours, &shared);
        send_with_fds(theirs.as_fd(), &detach_bytes()[..3], &[]);
        ticks(&mut control, false, 2);
        assert_eq!(shared.stop(), None);
        send_with_fds(theirs.as_fd(), &detach_bytes()[3..], &[]);
        ticks(&mut control, false, 3);
        assert_eq!(shared.stop(), Some(Exit::Detached));
        // Kept for the session to print, not printed here.
        assert_eq!(
            shared.diagnostic(),
            Some("detached by the validator: code 1 (Some(Replaced))")
        );
    }

    #[test]
    fn eof_at_a_boundary_and_inside_a_frame() {
        let shared = Shared::new(9);
        let (ours, theirs) = pair();
        let mut control = Control::new(ours, &shared);
        drop(theirs);
        ticks(&mut control, false, 2);
        assert_eq!(shared.stop(), Some(Exit::Detached));

        let shared = Shared::new(9);
        let (ours, theirs) = pair();
        let mut control = Control::new(ours, &shared);
        send_with_fds(theirs.as_fd(), &detach_bytes()[..9], &[]);
        drop(theirs);
        ticks(&mut control, false, 4);
        assert_eq!(shared.stop(), Some(Exit::Protocol));
    }

    #[test]
    fn descriptors_after_the_handshake_are_a_protocol_error() {
        let shared = Shared::new(9);
        let (ours, theirs) = pair();
        let mut control = Control::new(ours, &shared);
        let (a, _b) = pipe();
        send_with_fds(theirs.as_fd(), &detach_bytes(), &[a.as_fd()]);
        ticks(&mut control, false, 2);
        assert_eq!(shared.stop(), Some(Exit::Protocol));
    }

    #[test]
    fn runner_frames_from_the_validator_are_a_protocol_error() {
        let shared = Shared::new(9);
        let (ours, theirs) = pair();
        let mut control = Control::new(ours, &shared);
        let mut goodbye = [0u8; Goodbye::FRAME_BYTES];
        Goodbye { generation: 9 }
            .encode_frame(&mut goodbye)
            .unwrap();
        send_with_fds(theirs.as_fd(), &goodbye, &[]);
        ticks(&mut control, false, 2);
        assert_eq!(shared.stop(), Some(Exit::Protocol));
    }

    #[test]
    fn stalled_partial_frame_is_a_protocol_error() {
        let shared = Shared::new(9);
        let (ours, theirs) = pair();
        let mut control = Control::new(ours, &shared);
        send_with_fds(theirs.as_fd(), &detach_bytes()[..4], &[]);
        let start = monotonic_ns();
        while shared.stop().is_none() && monotonic_ns() - start < 3 * FRAME_DEADLINE_NS {
            control.tick_with(false);
        }
        assert_eq!(shared.stop(), Some(Exit::Protocol));
        assert!(monotonic_ns() - start >= FRAME_DEADLINE_NS);
        drop(theirs);
    }

    #[test]
    fn sigterm_sends_goodbye_with_the_generation() {
        let shared = Shared::new(77);
        let (ours, theirs) = pair();
        let mut control = Control::new(ours, &shared);
        ticks(&mut control, true, 1);
        assert_eq!(shared.stop(), Some(Exit::Clean));
        let bytes = drain(&theirs);
        let Ok(Frame::Goodbye(goodbye)) = Frame::parse(&bytes) else {
            panic!("not a Goodbye: {bytes:?}");
        };
        assert_eq!(goodbye.generation, 77);
        // Only once.
        ticks(&mut control, true, 1);
        assert!(drain(&theirs).is_empty());
    }

    #[test]
    fn sigterm_after_detach_sends_nothing() {
        let shared = Shared::new(77);
        let (ours, theirs) = pair();
        let mut control = Control::new(ours, &shared);
        shared.request_stop(Exit::Detached);
        ticks(&mut control, true, 1);
        assert_eq!(shared.stop(), Some(Exit::Detached));
        assert!(drain(&theirs).is_empty());
    }

    /// The `sub_version` of every frame the validator got, all Subscribes.
    fn versions(bytes: &[u8]) -> Vec<u64> {
        let mut versions = Vec::new();
        let mut rest = bytes;
        while let Some((header, _)) = rest.split_first_chunk::<FRAME_HEADER_BYTES>() {
            let len = FRAME_HEADER_BYTES + parse_header(header).unwrap().payload_len();
            versions.push(version(&rest[..len]));
            rest = &rest[len..];
        }
        assert!(rest.is_empty());
        versions
    }

    /// Rounds until the validator has bytes: those and the number of rounds.
    fn ticks_until_sent(control: &mut Control<'_>, peer: &OwnedFd) -> (Vec<u8>, u64) {
        let start = monotonic_ns();
        let mut rounds = 0;
        loop {
            control.tick_with(false);
            rounds += 1;
            let bytes = drain(peer);
            if !bytes.is_empty() {
                return (bytes, rounds);
            }
            assert!(monotonic_ns() - start < 10 * SUBSCRIBE_INTERVAL_NS);
        }
    }

    #[test]
    fn the_interval_is_longer_than_the_one_of_the_host() {
        let host = mev_host::Timing::default();
        let rounds = 2 * 1_000_000 * u64::from(host.session_poll_ms);
        assert!(SUBSCRIBE_INTERVAL_NS >= host.subscribe_interval_ns + rounds);
    }

    /// Many submissions in one interval: the first one is sent at once after
    /// the activation, the newest one after the interval, nothing between
    /// them and nothing after. Waiting for it does not spin.
    #[test]
    fn one_interval_sends_the_first_and_the_newest_only() {
        let shared = Shared::new(5);
        let (ours, theirs) = pair();
        let mut control = Control::new(ours, &shared);
        shared.subscribe.push(&body(1, 0, 0)).unwrap();
        ticks(&mut control, false, 2);
        assert!(drain(&theirs).is_empty(), "sent before the activation");
        shared.set_activated();
        let first_ns = monotonic_ns();
        ticks(&mut control, false, 1);
        let bytes = drain(&theirs);
        assert_eq!(versions(&bytes), [1]);
        let Ok(Frame::Subscribe(subscribe)) = Frame::parse(&bytes) else {
            unreachable!();
        };
        assert_eq!(subscribe.generation, 5);

        for newer in 2..=500 {
            assert_eq!(shared.subscribe.push(&body(newer, 0, 0)), Ok(()));
        }
        let (bytes, rounds) = ticks_until_sent(&mut control, &theirs);
        let after_ns = monotonic_ns() - first_ns;
        eprintln!(
            "sent {:?} after {after_ns} ns, {rounds} rounds",
            versions(&bytes)
        );
        assert_eq!(versions(&bytes), [500]);
        assert!(after_ns >= SUBSCRIBE_INTERVAL_NS, "{after_ns}");
        // 50 ms, 50 ms, the rest, and the round that sends. A poll may be
        // interrupted or end early once in a while, not thousands of times.
        assert!(rounds <= 8, "{rounds} rounds");
        let until = monotonic_ns() + SUBSCRIBE_INTERVAL_NS + 2 * TICK_NS;
        while monotonic_ns() < until {
            control.tick_with(false);
        }
        assert!(drain(&theirs).is_empty());
        assert_eq!(
            shared.subscribe.counts(),
            SubscribeCounts {
                queued: 500,
                sent: 2,
                replaced: 498,
                invalid: 0
            }
        );
    }

    #[test]
    fn an_invalid_subscription_does_not_replace_a_waiting_one() {
        let shared = Shared::new(5);
        let (ours, theirs) = pair();
        let mut control = Control::new(ours, &shared);
        shared.set_activated();
        shared.subscribe.push(&body(1, 0, 0)).unwrap();
        ticks(&mut control, false, 1);
        assert_eq!(versions(&drain(&theirs)), [1]);
        shared.subscribe.push(&body(2, 0, 0)).unwrap();
        assert!(shared.subscribe.push(&body(3, 0, 1)[..40]).is_err());
        let (bytes, _) = ticks_until_sent(&mut control, &theirs);
        assert_eq!(versions(&bytes), [2]);
    }

    /// 256 owner programs and 65,536 accounts, far more than the socket
    /// holds, replaced once and then sent whole, with a Goodbye after it.
    #[test]
    fn the_largest_subscription_is_sent_whole() {
        let shared = Shared::new(5);
        let (ours, theirs) = pair();
        let mut control = Control::new(ours, &shared);
        shared.set_activated();
        let largest = body(2, 256, 65_536);
        assert_eq!(largest.len() + 8, MAX_SUBSCRIBE_PAYLOAD_BYTES);
        shared.subscribe.push(&body(1, 256, 65_536)).unwrap();
        shared.subscribe.push(&largest).unwrap();
        let reader = std::thread::spawn(move || {
            let mut peer = UnixStream::from(theirs);
            peer.set_nonblocking(false).unwrap();
            let mut bytes = Vec::new();
            peer.read_to_end(&mut bytes).unwrap();
            bytes
        });
        ticks(&mut control, false, 1);
        ticks(&mut control, true, 1);
        drop(control);
        let bytes = reader.join().unwrap();
        let (frame, goodbye) = bytes.split_at(FRAME_HEADER_BYTES + MAX_SUBSCRIBE_PAYLOAD_BYTES);
        let Ok(Frame::Subscribe(subscribe)) = Frame::parse(frame) else {
            panic!("not a Subscribe");
        };
        assert!(subscribe.body_bytes == largest);
        assert!(matches!(Frame::parse(goodbye), Ok(Frame::Goodbye(_))));
        assert_eq!(shared.stop(), Some(Exit::Clean));
    }

    /// The validator takes a subscription larger than the socket buffer only
    /// after a while. The interval to the next one counts from the end of the write.
    #[test]
    fn the_interval_starts_after_a_slow_write() {
        const SLOW_NS: u64 = 60_000_000;
        let shared = Shared::new(5);
        let (ours, theirs) = small_pair();
        let mut control = Control::new(ours, &shared);
        shared.set_activated();
        shared.subscribe.push(&body(1, 256, 65_536)).unwrap();
        let start_ns = monotonic_ns();
        let reader = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_nanos(SLOW_NS));
            // The write cannot end before this.
            let read_ns = monotonic_ns();
            let mut peer = UnixStream::from(theirs);
            peer.set_nonblocking(false).unwrap();
            let mut bytes = vec![0; FRAME_HEADER_BYTES + MAX_SUBSCRIBE_PAYLOAD_BYTES];
            peer.read_exact(&mut bytes).unwrap();
            (read_ns, bytes, peer)
        });
        control.send_subscription();
        let (read_ns, bytes, _peer) = reader.join().unwrap();
        assert_eq!(shared.stop(), None);
        assert_eq!(versions(&bytes), [1]);
        assert!(read_ns >= start_ns + SLOW_NS);
        assert!(control.next_subscribe_ns >= read_ns + SUBSCRIBE_INTERVAL_NS);
    }

    /// While a subscription waits for the interval, the next rounds still
    /// take a Detach or a signal, and the subscription is discarded: after
    /// a signal the validator gets the Goodbye and nothing else.
    #[test]
    fn a_stop_discards_the_waiting_subscription() {
        for exit in [Exit::Detached, Exit::Clean, Exit::Module] {
            let shared = Shared::new(5);
            let (ours, theirs) = pair();
            let mut control = Control::new(ours, &shared);
            shared.set_activated();
            shared.subscribe.push(&body(1, 0, 0)).unwrap();
            ticks(&mut control, false, 1);
            assert_eq!(versions(&drain(&theirs)), [1]);
            shared.subscribe.push(&body(2, 0, 0)).unwrap();
            // However slow this test runs, it still waits.
            control.next_subscribe_ns = u64::MAX;
            match exit {
                Exit::Detached => send_with_fds(theirs.as_fd(), &detach_bytes(), &[]),
                Exit::Clean => {}
                // The feed thread's request.
                _ => assert!(shared.request_stop(exit)),
            }
            // A Detach takes two rounds, its header and its payload.
            ticks(&mut control, exit == Exit::Clean, 2);
            assert_eq!(shared.stop(), Some(exit));
            // The module may go on until the host table closes.
            shared.subscribe.push(&body(3, 0, 0)).unwrap();
            // Only the stop holds it back from here on.
            control.next_subscribe_ns = 0;
            ticks(&mut control, false, 2);
            let bytes = drain(&theirs);
            if exit == Exit::Clean {
                assert!(matches!(Frame::parse(&bytes), Ok(Frame::Goodbye(_))));
            } else {
                assert!(bytes.is_empty(), "{exit:?}");
            }
            let counts = shared.subscribe.counts();
            assert_eq!((counts.queued, counts.sent, counts.replaced), (3, 1, 1));
        }
    }

    #[test]
    fn a_module_that_never_stops_cannot_starve_detach_or_sigterm() {
        for terminate in [false, true] {
            let shared = Shared::new(5);
            let (ours, theirs) = pair();
            let mut control = Control::new(ours, &shared);
            shared.set_activated();
            if !terminate {
                send_with_fds(theirs.as_fd(), &detach_bytes(), &[]);
            }
            let running = std::sync::atomic::AtomicBool::new(true);
            let busy = std::sync::Barrier::new(3);
            shared.subscribe.push(&body(1, 0, 8)).unwrap();
            std::thread::scope(|scope| {
                for _ in 0..2 {
                    scope.spawn(|| {
                        busy.wait();
                        while running.load(std::sync::atomic::Ordering::SeqCst) {
                            shared.subscribe.push(&body(1, 0, 8)).unwrap();
                        }
                    });
                }
                busy.wait();
                // A Detach takes two rounds, its header and its payload.
                control.tick_with(terminate);
                control.next_subscribe_ns = u64::MAX;
                control.tick_with(terminate);
                running.store(false, std::sync::atomic::Ordering::SeqCst);
            });
            let bytes = drain(&theirs);
            if terminate {
                assert_eq!(shared.stop(), Some(Exit::Clean));
                assert!(matches!(Frame::parse(&bytes), Ok(Frame::Goodbye(_))));
            } else {
                assert_eq!(shared.stop(), Some(Exit::Detached));
                assert_eq!(versions(&bytes), [1]);
            }
        }
    }

    #[test]
    fn grace_period_starts_at_the_stop_request() {
        let shared = Shared::new(1);
        let (ours, _theirs) = pair();
        let mut control = Control::new(ours, &shared);
        control.shutdown_grace_ns = 20_000_000;
        assert!(control.tick_with(false));
        shared.request_stop(Exit::Detached);
        let start = monotonic_ns();
        while control.tick_with(false) {}
        assert!(monotonic_ns() - start >= 20_000_000);
        // On a signal it starts before the Goodbye, however long that takes.
        let goodbye_ns = std::cell::Cell::new(0);
        let shared = Shared::new(1);
        let (ours, _theirs) = pair();
        let mut control = Control::new(ours, &shared);
        control.shutdown_grace_ns = 20_000_000;
        control.on_goodbye = Some(Box::new(|sent| {
            if !sent {
                goodbye_ns.set(monotonic_ns());
                while monotonic_ns() == goodbye_ns.get() {}
            }
        }));
        control.tick_with(true);
        assert_eq!(shared.stop(), Some(Exit::Clean));
        assert!(control.stop_deadline_ns.unwrap() <= goodbye_ns.get() + 20_000_000);
        // A finished feed thread ends the loop at once.
        let shared = Shared::new(1);
        let (ours, _theirs) = pair();
        let mut control = Control::new(ours, &shared);
        shared.mark_finished();
        assert!(!control.tick_with(false));
    }
    fn info(name: Option<&str>, version: Option<&str>) -> crate::module::ModuleInfo {
        crate::module::ModuleInfo {
            name: name.map(str::to_string),
            version: version.map(str::to_string),
        }
    }

    /// Design 28.7: the frame exists from protocol 1.1 and only for a
    /// module that says something about itself.
    #[test]
    fn module_info_is_only_for_a_minor_that_has_it_and_a_module_that_says() {
        let named = info(Some("name"), Some("1.2"));
        // An older validator: the session runs at 1.0, which has no such
        // frame, whatever the module says.
        assert_eq!(module_info_frame(0, 7, &named), None);
        // A module without `mev_module_info`.
        for minor in [1, 2, u16::MAX] {
            assert_eq!(module_info_frame(minor, 7, &info(None, None)), None);
        }
        for minor in [1, 2, u16::MAX] {
            let frame = module_info_frame(minor, 7, &named).unwrap();
            let Ok(Frame::ModuleInfo(sent)) = Frame::parse(&frame) else {
                panic!("not a ModuleInfo: {frame:?}");
            };
            assert_eq!(sent.generation, 7);
            assert_eq!(sent.name_bytes(), Some(&b"name"[..]));
            assert_eq!(sent.version_bytes(), Some(&b"1.2"[..]));
        }
        // One of the two texts is enough; the other is sent empty.
        let frame = module_info_frame(1, 7, &info(None, Some("9"))).unwrap();
        let Ok(Frame::ModuleInfo(sent)) = Frame::parse(&frame) else {
            panic!("not a ModuleInfo");
        };
        assert_eq!(sent.name_bytes(), Some(&b""[..]));
        assert_eq!(sent.version_bytes(), Some(&b"9"[..]));
    }

    /// The ModuleInfo goes out once, after the activation and ahead of the
    /// first Subscribe; a session without one sends the Subscribe alone.
    #[test]
    fn module_info_is_sent_once_and_before_the_first_subscribe() {
        let shared = Shared::new(5);
        let (ours, theirs) = pair();
        let mut control = Control::new(ours, &shared);
        control.module_info = module_info_frame(1, 5, &info(Some("m"), Some("v")));
        shared.subscribe.push(&body(1, 0, 0)).unwrap();
        ticks(&mut control, false, 2);
        assert!(drain(&theirs).is_empty(), "sent before the activation");
        shared.set_activated();
        ticks(&mut control, false, 1);
        let bytes = drain(&theirs);
        let (first, rest) = bytes.split_at(ModuleInfo::FRAME_BYTES);
        let Ok(Frame::ModuleInfo(sent)) = Frame::parse(first) else {
            panic!("the first frame is not a ModuleInfo: {first:?}");
        };
        assert_eq!(sent.generation, 5);
        assert_eq!(versions(rest), [1]);
        // Never again, whatever follows.
        shared.subscribe.push(&body(2, 0, 0)).unwrap();
        let (bytes, _) = ticks_until_sent(&mut control, &theirs);
        assert_eq!(versions(&bytes), [2]);
        assert_eq!(control.module_info, None);
        assert_eq!(shared.stop(), None);

        // Without one.
        let shared = Shared::new(6);
        let (ours, theirs) = pair();
        let mut control = Control::new(ours, &shared);
        shared.subscribe.push(&body(1, 0, 0)).unwrap();
        shared.set_activated();
        ticks(&mut control, false, 1);
        assert_eq!(versions(&drain(&theirs)), [1]);
    }

    /// An optional notice of a kind this runner does not know is skipped
    /// and the session goes on: the Detach behind it is acted on. The same
    /// kind without the optional bit is a protocol error.
    #[test]
    fn an_unknown_optional_notice_is_skipped_and_an_unknown_kind_is_not() {
        use mev_api::control::OPTIONAL_KIND_BIT;

        let frame_of = |kind: u32, payload: &[u8]| {
            let mut bytes = ((payload.len() + FRAME_HEADER_BYTES) as u32)
                .to_le_bytes()
                .to_vec();
            bytes.extend(kind.to_le_bytes());
            bytes.extend(payload);
            bytes
        };
        let shared = Shared::new(9);
        let (ours, theirs) = pair();
        let mut control = Control::new(ours, &shared);
        send_with_fds(
            theirs.as_fd(),
            &frame_of(OPTIONAL_KIND_BIT | 0x41, &[0xC7; 40]),
            &[],
        );
        ticks(&mut control, false, 4);
        assert_eq!(shared.stop(), None, "a notice ends nothing");
        send_with_fds(
            theirs.as_fd(),
            &frame_of(OPTIONAL_KIND_BIT | 0x42, &[]),
            &[],
        );
        send_with_fds(theirs.as_fd(), &detach_bytes(), &[]);
        ticks(&mut control, false, 4);
        assert_eq!(shared.stop(), Some(Exit::Detached));
        assert_eq!(
            shared.diagnostic(),
            Some("detached by the validator: code 1 (Some(Replaced))")
        );

        let shared = Shared::new(9);
        let (ours, theirs) = pair();
        let mut control = Control::new(ours, &shared);
        send_with_fds(theirs.as_fd(), &frame_of(0x41, &[0; 8]), &[]);
        ticks(&mut control, false, 3);
        assert_eq!(shared.stop(), Some(Exit::Protocol));
    }
}
