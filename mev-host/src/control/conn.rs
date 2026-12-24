//! One non-blocking control connection: bounded frame reassembly and a
//! bounded write queue. Nothing here blocks or waits.
//!
//! Reading follows `mev_api::control`: exactly the 8 header bytes, then
//! `parse_header` (which bounds the payload by the frame kind), and only then
//! is the payload buffer sized. A peer can therefore make this side allocate
//! at most one Subscribe payload (about 2 MiB) per connection.
//!
//! A frame kind the negotiated protocol minor does not have is a fault at
//! its header, like a kind no version has (design 28.7).

use {
    mev_api::control::{
        ControlError, FRAME_HEADER_BYTES, Frame, FrameHead, FrameKind, Peer, parse_header,
    },
    nix::{
        errno::Errno,
        poll::{PollFd, PollFlags, PollTimeout, poll},
        sys::socket::{
            ControlMessage, MsgFlags, UnixCredentials, getsockopt, sendmsg,
            sockopt::PeerCredentials,
        },
    },
    std::{
        io::{ErrorKind, IoSlice, Read},
        os::{
            fd::{AsRawFd, BorrowedFd},
            unix::net::UnixStream,
        },
    },
};

/// `POLLRDHUP`, which nix 0.31 does not name: Linux reports it once the
/// peer can send nothing more (its `shutdown(SHUT_WR)` or close), whatever
/// is still queued.
const POLL_PEER_GONE: PollFlags = PollFlags::from_bits_retain(nix::libc::POLLRDHUP);

/// Zero-timeout polls [`Conn::peer_end`] makes before it gives up on a
/// `poll` that keeps being interrupted.
const PEER_POLL_TRIES: u32 = 3;

/// Largest queue of outbound bytes: a Welcome and a Detach.
const OUT_MAX: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadStep {
    /// No complete frame yet.
    Pending,
    /// A complete frame is buffered; see [`Conn::frame`].
    Frame(FrameKind),
    /// The peer closed the connection or it failed.
    Closed,
    /// The bytes are not a frame the runner may send.
    Fault,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FlushStep {
    Done,
    Pending,
    Failed,
}

pub(crate) struct Conn {
    stream: UnixStream,
    header: [u8; FRAME_HEADER_BYTES],
    header_len: usize,
    head: Option<FrameHead>,
    payload: Vec<u8>,
    payload_len: usize,
    out: Vec<u8>,
    out_pos: usize,
    /// The fds of the Welcome still have to travel with its first byte.
    fds_pending: bool,
    /// The protocol minor negotiated with the Hello; 0 before it. A frame
    /// kind that came after it is a fault.
    minor: u16,
}

impl Conn {
    /// Wraps an accepted stream. `None` if it cannot be made non-blocking.
    pub fn new(stream: UnixStream) -> Option<Self> {
        stream.set_nonblocking(true).ok()?;
        let mut out = Vec::new();
        out.try_reserve_exact(OUT_MAX).ok()?;
        Some(Self {
            stream,
            header: [0; FRAME_HEADER_BYTES],
            header_len: 0,
            head: None,
            payload: Vec::new(),
            payload_len: 0,
            out,
            out_pos: 0,
            fds_pending: false,
            minor: 0,
        })
    }

    /// Sets the protocol minor the Hello negotiated: from here on a frame
    /// kind is accepted only if that minor has it.
    pub fn set_minor(&mut self, minor: u16) {
        self.minor = minor;
    }

    pub fn fd(&self) -> BorrowedFd<'_> {
        use std::os::fd::AsFd;
        self.stream.as_fd()
    }

    /// The uid of the connecting process (`SO_PEERCRED`).
    pub fn peer_uid(&self) -> Option<u32> {
        let credentials: UnixCredentials = getsockopt(&self.stream, PeerCredentials).ok()?;
        Some(credentials.uid())
    }

    /// [`Self::read_frame`] for a connection that has not sent its Hello
    /// yet: the only reader of the greeting stage (design 23.8).
    ///
    /// Only a Hello passes the header, with a payload within the bounds
    /// of its kind (the 24 bytes of this build's layout plus at most the
    /// fields later minors may append, 256 bytes in all; design 28.7): any
    /// other kind or length is a fault as soon as its header is complete,
    /// before a byte is reserved for its body or read from it.
    pub fn read_hello(&mut self) -> ReadStep {
        self.read(true)
    }

    /// Reads without blocking until a whole frame is buffered. Calling it
    /// again while a frame is buffered returns the same frame.
    pub fn read_frame(&mut self) -> ReadStep {
        self.read(false)
    }

    fn read(&mut self, hello_only: bool) -> ReadStep {
        loop {
            let Some(head) = self.head else {
                let Some(space) = self.header.get_mut(self.header_len..) else {
                    return ReadStep::Fault;
                };
                match (&self.stream).read(space) {
                    Ok(0) => return ReadStep::Closed,
                    Ok(read) => self.header_len = self.header_len.saturating_add(read),
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        return ReadStep::Pending;
                    }
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return ReadStep::Closed,
                }
                if self.header_len < FRAME_HEADER_BYTES {
                    continue;
                }
                let Ok(head) = parse_header(&self.header) else {
                    return ReadStep::Fault;
                };
                if head.kind().sender() != Peer::Runner {
                    return ReadStep::Fault;
                }
                if hello_only && head.kind() != FrameKind::Hello {
                    return ReadStep::Fault;
                }
                // What the negotiated minor does not have, the runner may
                // not send (design 28.7).
                if head.kind().since_minor() > self.minor {
                    return ReadStep::Fault;
                }
                // Sized only now, from a length the kind allows.
                self.payload.clear();
                if self.payload.try_reserve_exact(head.payload_len()).is_err() {
                    return ReadStep::Fault;
                }
                self.payload.resize(head.payload_len(), 0);
                self.payload_len = 0;
                self.head = Some(head);
                continue;
            };
            if self.payload_len >= head.payload_len() {
                return ReadStep::Frame(head.kind());
            }
            let Some(space) = self.payload.get_mut(self.payload_len..) else {
                return ReadStep::Fault;
            };
            match (&self.stream).read(space) {
                Ok(0) => return ReadStep::Closed,
                Ok(read) => self.payload_len = self.payload_len.saturating_add(read),
                Err(error) if error.kind() == ErrorKind::WouldBlock => return ReadStep::Pending,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(_) => return ReadStep::Closed,
            }
        }
    }

    /// Whether the peer will send nothing more: it closed the connection,
    /// shut down its sending side, or the socket failed. For a connection
    /// whose input is deliberately left unread (design 3.4: detach on EOF
    /// or error, independently of the heartbeat). One zero-timeout `poll`
    /// for `POLLRDHUP` (Linux: the peer's `shutdown(SHUT_WR)` or close),
    /// with `POLLHUP` and `POLLERR` always reported. Readability is never
    /// requested, so bytes queued behind the barrier neither make this
    /// spin nor mask the hang-up; nothing is read or consumed. Bytes still
    /// queued (a Subscribe sent before the close) can no longer be acted
    /// on in protocol order: the peer has no further input, so the session
    /// ends as a disconnect. Where the normal reader can take a queued
    /// Goodbye it does so first, as before (this is not called there).
    ///
    /// The result is the count `poll` returns, not the decoded `revents`:
    /// nix's `PollFd::revents` uses `PollFlags::from_bits`, which yields
    /// `None` whenever the kernel sets a bit nix does not name, and
    /// `POLLRDHUP` is such a bit. The count is enough: there is exactly one
    /// descriptor and its only requested event is `POLLRDHUP`; the kernel
    /// masks `revents` to the requested events plus `POLLHUP`, `POLLERR`
    /// and `POLLNVAL`, which it always reports. Ordinary queued data
    /// (`POLLIN`) is not requested, so it alone never makes the count
    /// nonzero. Any nonzero count is therefore a hang-up, half-close or
    /// error.
    ///
    /// An interrupted `poll` reads as "not gone": the callers ask again on
    /// their next round, and the session they serve is already live.
    pub fn peer_gone(&self) -> bool {
        self.peer_end() == Some(true)
    }

    /// [`Self::peer_gone`] for a decision that must not be taken on an
    /// unknown answer (the promotion of a candidate, design 23.3):
    /// `Some(gone)`, or `None` when the zero-timeout `poll` was interrupted
    /// on each of [`PEER_POLL_TRIES`] tries.
    pub fn peer_end(&self) -> Option<bool> {
        for _ in 0..PEER_POLL_TRIES {
            let mut fds = [PollFd::new(self.fd(), POLL_PEER_GONE)];
            match poll(&mut fds, PollTimeout::ZERO) {
                Ok(ready) => return Some(ready > 0),
                Err(Errno::EINTR) => {}
                // A descriptor `poll` refuses is a failed connection.
                Err(_) => return Some(true),
            }
        }
        None
    }

    /// Decodes the buffered frame with the typed codec.
    pub fn frame(&self) -> Result<Frame<'_>, ControlError> {
        let head = self.head.ok_or(ControlError::Truncated)?;
        let payload = self
            .payload
            .get(..self.payload_len)
            .ok_or(ControlError::Truncated)?;
        Frame::parse_payload(head, payload)
    }

    /// Discards the buffered frame and releases a large payload buffer.
    pub fn consume(&mut self) {
        self.head = None;
        self.header_len = 0;
        self.payload_len = 0;
        self.payload = Vec::new();
    }

    /// Queues an encoded frame. `false` if the queue is full; nothing is
    /// queued then.
    pub fn queue(&mut self, frame: &[u8]) -> bool {
        let fits = self
            .out
            .len()
            .checked_add(frame.len())
            .is_some_and(|total| total <= OUT_MAX);
        if fits {
            self.out.extend_from_slice(frame);
        }
        fits
    }

    /// Marks the queued bytes as a Welcome whose first byte carries fds.
    pub fn expect_fds(&mut self) {
        self.fds_pending = true;
    }

    /// Sends what is queued without blocking. `fds` travel in `SCM_RIGHTS`
    /// with the first byte that is actually sent, and only once.
    pub fn flush(&mut self, fds: Option<[BorrowedFd<'_>; 2]>) -> FlushStep {
        loop {
            let Some(rest) = self.out.get(self.out_pos..).filter(|rest| !rest.is_empty()) else {
                return FlushStep::Done;
            };
            let raw_fds;
            let rights;
            let control: &[ControlMessage<'_>] = if self.fds_pending {
                let Some([first, second]) = fds else {
                    return FlushStep::Failed;
                };
                raw_fds = [first.as_raw_fd(), second.as_raw_fd()];
                rights = [ControlMessage::ScmRights(&raw_fds)];
                &rights
            } else {
                &[]
            };
            let sent = sendmsg::<()>(
                self.stream.as_raw_fd(),
                &[IoSlice::new(rest)],
                control,
                MsgFlags::MSG_NOSIGNAL | MsgFlags::MSG_DONTWAIT,
                None,
            );
            match sent {
                Ok(0) => return FlushStep::Failed,
                Ok(sent) => {
                    self.fds_pending = false;
                    self.out_pos = self.out_pos.saturating_add(sent);
                }
                Err(Errno::EAGAIN) => return FlushStep::Pending,
                Err(Errno::EINTR) => {}
                Err(_) => return FlushStep::Failed,
            }
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use {
        super::*,
        std::{io::Write, net::Shutdown},
    };

    fn pair() -> (Conn, UnixStream) {
        let (ours, peer) = UnixStream::pair().unwrap();
        (Conn::new(ours).unwrap(), peer)
    }

    /// The end of the peer's input is seen without reading, whatever is
    /// queued in front of it; queued input alone is not an end, and the
    /// check consumes nothing, so the normal reader still gets every byte
    /// in order and then the end of the stream.
    #[test]
    fn peer_gone_sees_close_half_close_and_queued_input_apart() {
        // Live and silent.
        let (conn, _peer) = pair();
        assert!(!conn.peer_gone());
        assert_eq!(conn.peer_end(), Some(false));

        // Live with bytes queued (a frame behind the barrier): never an
        // end, however often it is asked.
        let (mut conn, mut peer) = pair();
        peer.write_all(&[1, 2, 3]).unwrap();
        for _ in 0..1_000 {
            assert!(!conn.peer_gone());
        }

        // Half-close with the same bytes still queued.
        peer.shutdown(Shutdown::Write).unwrap();
        assert!(conn.peer_gone());
        assert!(conn.peer_gone(), "nothing was consumed");
        let mut buffered = [0u8; 8];
        let read = (&conn.stream).read(&mut buffered).unwrap();
        assert_eq!(&buffered[..read], &[1, 2, 3]);
        assert_eq!(conn.read_frame(), ReadStep::Closed);

        // Empty half-close.
        let (conn, peer) = pair();
        peer.shutdown(Shutdown::Write).unwrap();
        assert!(conn.peer_gone());

        // Full close with bytes queued.
        let (conn, mut peer) = pair();
        peer.write_all(&[4; 16]).unwrap();
        drop(peer);
        assert!(conn.peer_gone());

        // Full close, nothing queued.
        let (conn, peer) = pair();
        drop(peer);
        assert!(conn.peer_gone());
        assert_eq!(conn.peer_end(), Some(true));
    }

    /// The header of a frame of `kind` with `payload` bytes behind it, as
    /// the codec accepts it.
    fn header(kind: FrameKind, payload: usize) -> [u8; FRAME_HEADER_BYTES] {
        let total = u32::try_from(payload + FRAME_HEADER_BYTES).unwrap();
        let mut header = [0u8; FRAME_HEADER_BYTES];
        header[..4].copy_from_slice(&total.to_le_bytes());
        header[4..].copy_from_slice(&kind.to_wire().to_le_bytes());
        let head = parse_header(&header).unwrap();
        assert_eq!((head.kind(), head.payload_len()), (kind, payload));
        header
    }

    /// Design 23.8. Before its Hello a connection may send a Hello and
    /// nothing else: a header of another runner kind is refused when the
    /// header is complete, whether its body follows or not, and nothing
    /// was reserved for that body.
    #[test]
    fn a_greeting_is_refused_at_the_header_before_any_body() {
        use mev_api::control::{Goodbye, MAX_SUBSCRIBE_PAYLOAD_BYTES};

        // The largest Subscribe the codec admits, body never sent.
        let (mut conn, mut peer) = pair();
        peer.write_all(&header(FrameKind::Subscribe, MAX_SUBSCRIBE_PAYLOAD_BYTES))
            .unwrap();
        assert_eq!(conn.read_hello(), ReadStep::Fault);
        assert_eq!(conn.payload.capacity(), 0, "nothing reserved for the body");

        // A small frame of the wrong kind: its header alone, then whole.
        let (mut conn, mut peer) = pair();
        peer.write_all(&header(FrameKind::Goodbye, Goodbye::SIZE))
            .unwrap();
        assert_eq!(conn.read_hello(), ReadStep::Fault);
        assert_eq!(conn.payload.capacity(), 0);
        let (mut conn, mut peer) = pair();
        let mut frame = [0u8; Goodbye::FRAME_BYTES];
        Goodbye { generation: 1 }.encode_frame(&mut frame).unwrap();
        peer.write_all(&frame).unwrap();
        assert_eq!(conn.read_hello(), ReadStep::Fault);
        assert_eq!(conn.payload.capacity(), 0);
    }

    /// What 23.8 leaves alone: a header still arriving is neither a fault
    /// nor an allocation, a Hello is read as before, and once greeted the
    /// same connection takes the other runner frames.
    #[test]
    fn a_greeting_takes_a_hello_and_the_connection_then_takes_the_rest() {
        use mev_api::control::{Goodbye, Hello};

        // Half a header, then the end of the stream.
        let (mut conn, mut peer) = pair();
        peer.write_all(&header(FrameKind::Hello, Hello::SIZE)[..4])
            .unwrap();
        assert_eq!(conn.read_hello(), ReadStep::Pending);
        assert_eq!(conn.payload.capacity(), 0);
        drop(peer);
        assert_eq!(conn.read_hello(), ReadStep::Closed);

        // The Hello in two parts.
        let (mut conn, mut peer) = pair();
        let mut hello = [0u8; Hello::FRAME_BYTES];
        Hello::new(7).encode_frame(&mut hello).unwrap();
        assert_eq!(Hello::FRAME_BYTES, FRAME_HEADER_BYTES + 24);
        peer.write_all(&hello[..FRAME_HEADER_BYTES]).unwrap();
        assert_eq!(conn.read_hello(), ReadStep::Pending);
        peer.write_all(&hello[FRAME_HEADER_BYTES..]).unwrap();
        assert_eq!(conn.read_hello(), ReadStep::Frame(FrameKind::Hello));
        assert!(matches!(conn.frame(), Ok(Frame::Hello(hello)) if hello.check().is_ok()));
        conn.consume();

        // Greeted: the ordinary reader, with its header-then-body sizing.
        let mut goodbye = [0u8; Goodbye::FRAME_BYTES];
        Goodbye { generation: 1 }
            .encode_frame(&mut goodbye)
            .unwrap();
        peer.write_all(&goodbye).unwrap();
        assert_eq!(conn.read_frame(), ReadStep::Frame(FrameKind::Goodbye));
        conn.consume();
        peer.write_all(&header(FrameKind::Subscribe, 32 + 64))
            .unwrap();
        assert_eq!(conn.read_frame(), ReadStep::Pending);
        assert_eq!(conn.payload.len(), 32 + 64);
    }
    /// Design 28.7 at the header: a Hello may carry the fields of a later
    /// minor, up to its cap and in whole 8-byte steps, and no more is
    /// reserved for it than it announces; a frame kind that came after the
    /// negotiated minor is a fault before any of its body is read.
    #[test]
    fn a_grown_hello_is_bounded_and_a_later_kind_needs_its_minor() {
        use mev_api::control::{Hello, MAX_HELLO_PAYLOAD_BYTES, ModuleInfo};

        // The largest Hello: accepted at the header, sized exactly.
        let (mut conn, mut peer) = pair();
        peer.write_all(&header(FrameKind::Hello, MAX_HELLO_PAYLOAD_BYTES))
            .unwrap();
        assert_eq!(conn.read_hello(), ReadStep::Pending);
        assert_eq!(conn.payload.len(), MAX_HELLO_PAYLOAD_BYTES);
        // One step above, and a length that is no whole number of steps:
        // refused with nothing reserved. (`header` checks its own bytes
        // with the codec, so these are built by hand.)
        for payload in [
            MAX_HELLO_PAYLOAD_BYTES + 8,
            Hello::SIZE + 1,
            Hello::SIZE - 8,
        ] {
            let (mut conn, mut peer) = pair();
            let total = u32::try_from(payload + FRAME_HEADER_BYTES).unwrap();
            let mut head = [0u8; FRAME_HEADER_BYTES];
            head[..4].copy_from_slice(&total.to_le_bytes());
            head[4..].copy_from_slice(&FrameKind::Hello.to_wire().to_le_bytes());
            peer.write_all(&head).unwrap();
            assert_eq!(conn.read_hello(), ReadStep::Fault, "payload {payload}");
            assert_eq!(conn.payload.capacity(), 0);
        }

        // ModuleInfo came with minor 1: a fault at its header before the
        // Hello (minor 0 until it is negotiated) and in a session that
        // runs at 1.0, a frame like any other at 1.1.
        let mut frame = [0u8; ModuleInfo::FRAME_BYTES];
        ModuleInfo::new(1, b"n", b"v")
            .encode_frame(&mut frame)
            .unwrap();
        for minor in [None, Some(0)] {
            let (mut conn, mut peer) = pair();
            if let Some(minor) = minor {
                conn.set_minor(minor);
            }
            peer.write_all(&frame[..FRAME_HEADER_BYTES]).unwrap();
            assert_eq!(conn.read_frame(), ReadStep::Fault, "{minor:?}");
            assert_eq!(conn.payload.capacity(), 0);
        }
        for minor in [1, 2, u16::MAX] {
            let (mut conn, mut peer) = pair();
            conn.set_minor(minor);
            peer.write_all(&frame).unwrap();
            assert_eq!(conn.read_frame(), ReadStep::Frame(FrameKind::ModuleInfo));
            assert!(matches!(conn.frame(), Ok(Frame::ModuleInfo(info)) if info.generation == 1));
        }
        // What 1.0 has is taken at every minor.
        let (mut conn, mut peer) = pair();
        peer.write_all(&header(FrameKind::Subscribe, 32)).unwrap();
        assert_eq!(conn.read_frame(), ReadStep::Pending);
    }
}
