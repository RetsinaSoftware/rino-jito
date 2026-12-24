//! Attach handshake (design 3.3, 15.1, 15.2): Hello within 1 s, then
//! exactly one Welcome (with V and R in `SCM_RIGHTS`) or Reject within a
//! bounded time. Every byte and descriptor is accounted for: descriptors
//! with anything but the Welcome, a count other than two, truncated or
//! foreign control data, a malformed or out-of-place frame are protocol
//! errors, and every descriptor received is closed on every error path.

use {
    crate::{
        exit::Exit,
        frame::{FrameError, FrameReader},
        socket::{Ancillary, Recv, Socket, TICK_NS},
    },
    mev_api::{
        abi::monotonic_ns,
        control::{Frame, FrameKind, Hello, Welcome, WelcomeError},
        layout::{LayoutError, RunnerLayoutLimits},
    },
    std::os::fd::OwnedFd,
};

/// Hello must be on the wire within this (design 3.3).
pub const HELLO_DEADLINE_NS: u64 = 1_000_000_000;
/// The validator's answer must be complete within this after the Hello.
pub const REPLY_DEADLINE_NS: u64 = 5_000_000_000;

const HANDSHAKE_KINDS: &[FrameKind] = &[FrameKind::Welcome, FrameKind::Reject];

/// A Welcome that passed [`Welcome::validate`], with V and R in the order
/// they were sent.
#[derive(Debug)]
pub struct Attached {
    pub welcome: Welcome,
    pub v: OwnedFd,
    pub r: OwnedFd,
}

pub fn handshake(socket: &Socket) -> Result<Attached, Exit> {
    handshake_within(socket, HELLO_DEADLINE_NS, REPLY_DEADLINE_NS)
}

pub fn handshake_within(
    socket: &Socket,
    hello_deadline_ns: u64,
    reply_deadline_ns: u64,
) -> Result<Attached, Exit> {
    let mut hello = [0u8; Hello::FRAME_BYTES];
    let len = Hello::new(std::process::id())
        .encode_frame(&mut hello)
        .map_err(|error| {
            eprintln!("mev-runner: cannot encode Hello: {error:?}");
            Exit::Protocol
        })?;
    let start = monotonic_ns();
    socket
        .send_all(
            hello.get(..len).unwrap_or_default(),
            start.saturating_add(hello_deadline_ns),
        )
        .map_err(|error| {
            eprintln!("mev-runner: sending Hello: {error}");
            Exit::Detached
        })?;

    let deadline = monotonic_ns().saturating_add(reply_deadline_ns);
    let mut reader = FrameReader::new(HANDSHAKE_KINDS);
    let mut ancillary = Ancillary::default();
    loop {
        let now = monotonic_ns();
        if now >= deadline {
            eprintln!(
                "mev-runner: no complete Welcome or Reject within {} ms",
                reply_deadline_ns.checked_div(1_000_000).unwrap_or(0)
            );
            return Err(if reader.in_frame() {
                Exit::Protocol
            } else {
                Exit::Detached
            });
        }
        let ready = socket
            .wait(libc::POLLIN, deadline.saturating_sub(now).min(TICK_NS))
            .map_err(|error| {
                eprintln!("mev-runner: waiting for Welcome: {error}");
                Exit::Detached
            })?;
        if !ready {
            continue;
        }
        let received = socket.recv(reader.buffer(), &mut ancillary);
        if ancillary.truncated || ancillary.foreign {
            eprintln!("mev-runner: truncated or unexpected control data during the handshake");
            return Err(Exit::Protocol);
        }
        let n = match received {
            Ok(Recv::Data(n)) => n,
            Ok(Recv::WouldBlock) => continue,
            Ok(Recv::Eof) => {
                eprintln!("mev-runner: the validator closed the socket during the handshake");
                return Err(if reader.in_frame() {
                    Exit::Protocol
                } else {
                    Exit::Detached
                });
            }
            Err(error) => {
                eprintln!("mev-runner: reading Welcome: {error}");
                return Err(Exit::Detached);
            }
        };
        match reader.advance(n, monotonic_ns()) {
            Ok(None) => {}
            Ok(Some((head, payload))) => {
                return decide(Frame::parse_payload(head, &payload), ancillary.fds);
            }
            Err(error) => {
                report(error);
                return Err(Exit::Protocol);
            }
        }
    }
}

fn report(error: FrameError) {
    eprintln!("mev-runner: bad frame from the validator: {error}");
}

/// Says whether a `Limits` refusal is this process's local policy (17.7)
/// and not a hard cap of the budgets. WP1 decides; this only explains.
/// When `validate` returns `Limits` for the geometry, the geometry was
/// already recomputed and matched, so the stated K, V and R are exact.
fn report_local_limits(welcome: &Welcome, error: WelcomeError) {
    if error != WelcomeError::Layout(LayoutError::Limits) {
        return;
    }
    let limits = RunnerLayoutLimits::current();
    let over = welcome.feed_ring_count > limits.max_feed_rings
        || welcome.v_bytes > limits.max_region_bytes
        || welcome.r_bytes > limits.max_region_bytes;
    if over {
        eprintln!(
            "mev-runner: the Welcome exceeds the local layout limits: K={} V={} R={} bytes; this \
             runner accepts K<={} and at most {} bytes per region",
            welcome.feed_ring_count,
            welcome.v_bytes,
            welcome.r_bytes,
            limits.max_feed_rings,
            limits.max_region_bytes
        );
    }
}

fn decide(
    frame: Result<Frame<'_>, mev_api::control::ControlError>,
    fds: Vec<OwnedFd>,
) -> Result<Attached, Exit> {
    match frame {
        Ok(Frame::Reject(reject)) => {
            if !fds.is_empty() {
                eprintln!("mev-runner: Reject carried {} descriptors", fds.len());
                return Err(Exit::Protocol);
            }
            let exit = Exit::for_reject(reject.reject_code());
            eprintln!(
                "mev-runner: attach rejected with code {} ({:?})",
                reject.code,
                reject.reject_code()
            );
            Err(exit)
        }
        Ok(Frame::Welcome(welcome)) => {
            let count = fds.len();
            let Ok([v, r]) = <[OwnedFd; 2]>::try_from(fds) else {
                eprintln!("mev-runner: Welcome carried {count} descriptors, expected 2");
                return Err(Exit::Protocol);
            };
            if let Err(error) = welcome.validate() {
                eprintln!("mev-runner: invalid Welcome: {error:?}");
                report_local_limits(&welcome, error);
                return Err(Exit::Protocol);
            }
            Ok(Attached { welcome, v, r })
        }
        Ok(other) => {
            eprintln!(
                "mev-runner: unexpected {:?} during the handshake",
                other.kind()
            );
            Err(Exit::Protocol)
        }
        Err(error) => {
            eprintln!("mev-runner: malformed handshake frame: {error:?}");
            Err(Exit::Protocol)
        }
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use {
        super::*,
        crate::socket::tests::{pair, pipe, send_with_fds},
        mev_api::{
            control::{Detach, DetachReason, Reject, RejectCode},
            layout::{Layout, LayoutConfig, Limits},
        },
        std::os::fd::{AsFd, AsRawFd},
    };

    fn welcome_bytes(generation: u64) -> Vec<u8> {
        let layout = Layout::new(&LayoutConfig::default()).unwrap();
        let welcome =
            Welcome::new(generation, &layout, [5; 32], "test", &Limits::default()).unwrap();
        let mut out = vec![0u8; Welcome::FRAME_BYTES];
        let len = welcome.encode_frame(&mut out).unwrap();
        out.truncate(len);
        out
    }

    fn reject_bytes(code: RejectCode) -> Vec<u8> {
        let mut out = vec![0u8; Reject::FRAME_BYTES];
        Reject::new(code).encode_frame(&mut out).unwrap();
        out
    }

    /// Reads the Hello the runner sent and checks it.
    fn read_hello(peer: &OwnedFd) {
        let mut buf = [0u8; Hello::FRAME_BYTES];
        // SAFETY: `buf` is writable.
        let n = unsafe {
            libc::recv(
                peer.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        assert_eq!(n as usize, Hello::FRAME_BYTES);
        let Ok(Frame::Hello(hello)) = Frame::parse(&buf) else {
            panic!("not a Hello");
        };
        assert_eq!(hello.check(), Ok(mev_api::control::PROTOCOL_MINOR));
        assert_eq!(hello.pid, std::process::id());
    }

    fn run(peer_sends: impl FnOnce(&OwnedFd)) -> Result<Attached, Exit> {
        let (ours, theirs) = pair();
        // The socket buffer holds the Hello and the reply, so the peer can
        // write before the runner reads.
        peer_sends(&theirs);
        let result = handshake_within(&ours, 1_000_000_000, 200_000_000);
        read_hello(&theirs);
        result
    }

    #[test]
    fn welcome_with_two_descriptors_attaches() {
        let (v, r) = pipe();
        let attached = run(|peer| {
            send_with_fds(peer.as_fd(), &welcome_bytes(3), &[v.as_fd(), r.as_fd()]);
        })
        .unwrap();
        assert_eq!(attached.welcome.generation, 3);
        assert_ne!(attached.v.as_raw_fd(), attached.r.as_raw_fd());
    }

    #[test]
    fn welcome_split_across_reads_still_attaches() {
        let (v, r) = pipe();
        let bytes = welcome_bytes(4);
        let attached = run(|peer| {
            send_with_fds(peer.as_fd(), &bytes[..5], &[v.as_fd(), r.as_fd()]);
            send_with_fds(peer.as_fd(), &bytes[5..], &[]);
        })
        .unwrap();
        assert_eq!(attached.welcome.generation, 4);
    }

    #[test]
    fn descriptor_count_must_be_two() {
        let (a, b) = pipe();
        let (c, _d) = pipe();
        for fds in [&[][..], &[a.as_fd()], &[a.as_fd(), b.as_fd(), c.as_fd()]] {
            let result = run(|peer| send_with_fds(peer.as_fd(), &welcome_bytes(3), fds));
            assert_eq!(result.err(), Some(Exit::Protocol), "{} fds", fds.len());
        }
    }

    #[test]
    fn rejects_map_to_exit_codes() {
        assert_eq!(
            run(|peer| send_with_fds(peer.as_fd(), &reject_bytes(RejectCode::RateLimit), &[]))
                .err(),
            Some(Exit::Detached)
        );
        assert_eq!(
            run(|peer| send_with_fds(
                peer.as_fd(),
                &reject_bytes(RejectCode::ProtocolOrVersion),
                &[]
            ))
            .err(),
            Some(Exit::Protocol)
        );
        // A Reject must not carry descriptors.
        let (a, b) = pipe();
        assert_eq!(
            run(|peer| send_with_fds(
                peer.as_fd(),
                &reject_bytes(RejectCode::RateLimit),
                &[a.as_fd(), b.as_fd()]
            ))
            .err(),
            Some(Exit::Protocol)
        );
    }

    #[test]
    fn invalid_welcome_and_wrong_frames_are_protocol_errors() {
        let (v, r) = pipe();
        let mut generation_zero = welcome_bytes(3);
        generation_zero[8..16].fill(0);
        assert_eq!(
            run(|peer| send_with_fds(peer.as_fd(), &generation_zero, &[v.as_fd(), r.as_fd()]))
                .err(),
            Some(Exit::Protocol)
        );
        let mut detach = vec![0u8; Detach::FRAME_BYTES];
        Detach::new(DetachReason::Shutdown)
            .encode_frame(&mut detach)
            .unwrap();
        assert_eq!(
            run(|peer| send_with_fds(peer.as_fd(), &detach, &[])).err(),
            Some(Exit::Protocol)
        );
    }

    #[test]
    fn silence_and_partial_frames_time_out() {
        // Nothing at all: the validator is not answering.
        assert_eq!(run(|_| {}).err(), Some(Exit::Detached));
        // Half a Welcome, then nothing: the frame never completes.
        let bytes = welcome_bytes(3);
        assert_eq!(
            run(|peer| send_with_fds(peer.as_fd(), &bytes[..100], &[])).err(),
            Some(Exit::Protocol)
        );
    }

    #[test]
    fn closed_peer_is_a_detach() {
        let (ours, theirs) = pair();
        drop(theirs);
        // The Hello cannot even be sent.
        assert_eq!(
            handshake_within(&ours, 100_000_000, 100_000_000).err(),
            Some(Exit::Detached)
        );
    }

    #[test]
    fn eof_is_a_detach_unless_inside_a_frame() {
        let shut = |peer: &OwnedFd| {
            // SAFETY: plain system call on a live socket.
            assert_eq!(
                unsafe { libc::shutdown(peer.as_raw_fd(), libc::SHUT_WR) },
                0
            );
        };
        assert_eq!(run(shut).err(), Some(Exit::Detached));
        let bytes = welcome_bytes(3);
        assert_eq!(
            run(|peer| {
                send_with_fds(peer.as_fd(), &bytes[..20], &[]);
                shut(peer);
            })
            .err(),
            Some(Exit::Protocol)
        );
    }
    /// `welcome_bytes` restated for another protocol and feed version, with
    /// `extra` bytes of fields this build does not know behind it.
    fn welcome_of(protocol: u32, feed: u32, extra: usize) -> Vec<u8> {
        use mev_api::control::{
            FRAME_HEADER_BYTES, MINOR_DESHRED_RING, PROTOCOL_MAJOR, WELCOME_V1_0_BYTES,
        };
        let mut bytes = welcome_bytes(3);
        let major = (protocol >> 16) as u16;
        let minor = (protocol & 0xFFFF) as u16;
        let base_len = if major == PROTOCOL_MAJOR && minor >= MINOR_DESHRED_RING {
            Welcome::FRAME_BYTES
        } else {
            FRAME_HEADER_BYTES + WELCOME_V1_0_BYTES
        };
        bytes.truncate(base_len);
        // Payload offsets 204 and 208, behind the 8 header bytes.
        bytes[212..216].copy_from_slice(&protocol.to_le_bytes());
        bytes[216..220].copy_from_slice(&feed.to_le_bytes());
        bytes.resize(base_len + extra, 0xC7);
        let total = bytes.len() as u32;
        bytes[..4].copy_from_slice(&total.to_le_bytes());
        bytes
    }

    fn version(major: u16, minor: u16) -> u32 {
        (u32::from(major) << 16) | u32::from(minor)
    }

    /// Design 28.7, the runner's side. An older validator (protocol 1.0, 1.3)
    /// and a newer one (a later minor, with fields this build does not
    /// know behind the ones it does) are both attached to; the session
    /// runs at the lower minor, and the feed version is the validator's.
    #[test]
    fn a_welcome_of_an_older_or_newer_validator_attaches() {
        let (v, r) = pipe();
        let attach = |bytes: Vec<u8>| {
            run(|peer| send_with_fds(peer.as_fd(), &bytes, &[v.as_fd(), r.as_fd()]))
        };
        let older = attach(welcome_of(version(1, 0), version(1, 0), 0)).unwrap();
        assert_eq!(older.welcome.negotiated_minor(), Some(0));
        assert_eq!(older.welcome.deshred_ring_id, 0);
        let v13 = attach(welcome_of(version(1, 3), version(1, 0), 0)).unwrap();
        assert_eq!(v13.welcome.negotiated_minor(), Some(3));
        assert_eq!(v13.welcome.deshred_ring_id, 0);
        assert_eq!(v13.welcome.capabilities, 0);
        assert!(!v13.welcome.inject_enabled());
        let v14 = attach(welcome_of(version(1, 4), version(1, 0), 0)).unwrap();
        assert_eq!(v14.welcome.negotiated_minor(), Some(4));
        assert_eq!(v14.welcome.capabilities, 0);
        assert!(!v14.welcome.inject_enabled());
        let v15 = attach(welcome_of(version(1, 5), version(1, 0), 0)).unwrap();
        assert_eq!(v15.welcome.negotiated_minor(), Some(5));
        assert_eq!(v15.welcome.capabilities, 0);
        assert!(!v15.welcome.gate_enabled());
        for (minor, extra) in [(6, 0), (7, 0), (7, 8), (8, 64), (u16::MAX, 800)] {
            let newer = attach(welcome_of(version(1, minor), version(1, 4), extra)).unwrap();
            assert_eq!(
                newer.welcome.negotiated_minor(),
                Some(mev_api::control::PROTOCOL_MINOR),
                "1.{minor} + {extra}"
            );
            // A later feed minor is the module's to read (28.2 item 5).
            assert_eq!(newer.welcome.feed_version, version(1, 4));
            assert_eq!(newer.welcome.generation, 3);
        }
    }

    /// Another protocol major, another feed major, a Welcome above its cap
    /// and one of a known minor with bytes behind its layout are protocol
    /// errors, and the descriptors that came with them are closed.
    #[test]
    fn a_welcome_of_another_major_or_of_a_wrong_length_is_a_protocol_error() {
        let (v, r) = pipe();
        let feed = version(1, 0);
        let cases = [
            welcome_of(version(2, 0), feed, 0),
            welcome_of(version(2, 5), feed, 16),
            welcome_of(version(0, 1), feed, 0),
            // The scalar version of the builds before 28.7.
            welcome_of(1, feed, 0),
            welcome_of(version(1, 1), version(2, 0), 0),
            welcome_of(version(1, 1), 0, 0),
            welcome_of(version(1, 9), version(2, 0), 8),
            // A minor this build knows has exactly its layout.
            welcome_of(version(1, 5), feed, 8),
            welcome_of(version(1, 4), feed, 8),
            welcome_of(version(1, 1), feed, 8),
            welcome_of(version(1, 0), feed, 8),
            // Above the cap of a Welcome, and no whole 8-byte step.
            welcome_of(version(1, 9), feed, 816),
            welcome_of(version(1, 9), feed, 4),
        ];
        for bytes in cases {
            assert_eq!(
                run(|peer| send_with_fds(peer.as_fd(), &bytes, &[v.as_fd(), r.as_fd()])).err(),
                Some(Exit::Protocol),
                "{} bytes, protocol {:?}",
                bytes.len(),
                &bytes[212..216]
            );
        }
    }
}
