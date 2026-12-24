//! The control socket: a non-blocking Unix stream with deadline-bounded
//! sends and `recvmsg` reads that collect `SCM_RIGHTS` descriptors
//! (received close-on-exec and owned at once, so every path closes them).

use {
    mev_api::abi::monotonic_ns,
    std::{
        io,
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::ffi::OsStrExt,
        },
        path::Path,
    },
};

/// Longest single wait; deadlines and stop requests are re-checked at least
/// this often.
pub const TICK_NS: u64 = 50_000_000;

/// Room for the control messages of one read: 64 bytes hold the header and
/// up to twelve descriptors, more than any frame may carry, so an excess is
/// seen as a count rather than lost to truncation.
const CONTROL_WORDS: usize = 8;

/// Descriptors and anomalies of the control data of one or more reads.
#[derive(Debug, Default)]
pub struct Ancillary {
    pub fds: Vec<OwnedFd>,
    /// `MSG_CTRUNC`: the kernel dropped control data (and closed any
    /// descriptors in it).
    pub truncated: bool,
    /// A control message other than `SCM_RIGHTS`.
    pub foreign: bool,
}

impl Ancillary {
    pub fn is_empty(&self) -> bool {
        self.fds.is_empty() && !self.truncated && !self.foreign
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Recv {
    Data(usize),
    /// Orderly shutdown by the peer.
    Eof,
    /// Nothing available now (or interrupted).
    WouldBlock,
}

#[derive(Debug)]
pub enum SendError {
    /// The peer did not take the bytes before the deadline.
    Timeout,
    Io(io::Error),
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => write!(f, "send deadline passed"),
            Self::Io(error) => write!(f, "{error}"),
        }
    }
}

pub struct Socket {
    fd: OwnedFd,
}

fn last_error() -> io::Error {
    io::Error::last_os_error()
}

fn is_retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

/// Milliseconds for `poll`, rounded up so a short wait is not a busy loop.
fn poll_ms(timeout_ns: u64) -> libc::c_int {
    let ms = timeout_ns.div_ceil(1_000_000);
    libc::c_int::try_from(ms).unwrap_or(libc::c_int::MAX)
}

impl Socket {
    /// Connects to the validator's socket. A full backlog is a failure, not
    /// a wait.
    // `c_char` and `sa_family_t` differ across targets.
    #[allow(clippy::unnecessary_cast)]
    pub fn connect(path: &Path) -> io::Result<Self> {
        let bytes = path.as_os_str().as_bytes();
        // SAFETY: an all-zero `sockaddr_un` is a valid value.
        let mut addr: libc::sockaddr_un = unsafe { core::mem::zeroed() };
        if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= addr.sun_path.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "socket path is empty, contains NUL or is too long",
            ));
        }
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
            *dst = *src as libc::c_char;
        }
        let len = core::mem::offset_of!(libc::sockaddr_un, sun_path)
            .checked_add(bytes.len())
            .and_then(|len| len.checked_add(1))
            .and_then(|len| libc::socklen_t::try_from(len).ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path"))?;
        // SAFETY: plain system call.
        let raw = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if raw < 0 {
            return Err(last_error());
        }
        // SAFETY: `raw` is a new descriptor nothing else owns.
        let socket = Self {
            fd: unsafe { OwnedFd::from_raw_fd(raw) },
        };
        // SAFETY: `addr` is a valid `sockaddr_un` of `len` bytes.
        let rc = unsafe {
            libc::connect(
                socket.fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                len,
            )
        };
        if rc == 0 {
            return Ok(socket);
        }
        let error = last_error();
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(error);
        }
        // Unix stream sockets complete or fail at once; wait briefly anyway.
        if !socket.wait(libc::POLLOUT, 1_000_000_000)? {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "connect"));
        }
        let mut status: libc::c_int = 0;
        let mut status_len = libc::socklen_t::try_from(core::mem::size_of::<libc::c_int>())
            .unwrap_or(libc::socklen_t::MAX);
        // SAFETY: `status` is writable for `status_len` bytes.
        let rc = unsafe {
            libc::getsockopt(
                socket.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut status).cast(),
                &raw mut status_len,
            )
        };
        if rc != 0 {
            return Err(last_error());
        }
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        Ok(socket)
    }

    /// The effective user id the peer had when it started listening
    /// (`SO_PEERCRED` of this connection, not a look at the path).
    pub fn peer_uid(&self) -> io::Result<libc::uid_t> {
        let mut peer = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let size = core::mem::size_of::<libc::ucred>();
        let mut len = libc::socklen_t::try_from(size).unwrap_or(libc::socklen_t::MAX);
        // SAFETY: `peer` is writable for `len` bytes.
        let rc = unsafe {
            libc::getsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut peer).cast(),
                &raw mut len,
            )
        };
        if rc != 0 {
            return Err(last_error());
        }
        if usize::try_from(len).ok() != Some(size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short SO_PEERCRED",
            ));
        }
        Ok(peer.uid)
    }

    /// Wraps a connected, non-blocking stream socket.
    #[cfg(test)]
    pub fn from_fd(fd: OwnedFd) -> Self {
        Self { fd }
    }

    /// Waits up to `timeout_ns` for `events`. `false` on timeout or
    /// interruption; an error or hang-up counts as ready, so the following
    /// read or write reports it.
    pub fn wait(&self, events: libc::c_short, timeout_ns: u64) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events,
            revents: 0,
        };
        // SAFETY: one valid `pollfd`.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, poll_ms(timeout_ns)) };
        if rc < 0 {
            let error = last_error();
            return if is_retry(&error) {
                Ok(false)
            } else {
                Err(error)
            };
        }
        Ok(rc > 0 && pfd.revents != 0)
    }

    /// Sends all of `bytes` before `deadline_ns` (`CLOCK_MONOTONIC`). The
    /// deadline is absolute: partial progress does not extend it. A send
    /// that reports 0 bytes for a non-empty buffer is an error. Never raises
    /// `SIGPIPE`.
    pub fn send_all(&self, mut bytes: &[u8], deadline_ns: u64) -> Result<(), SendError> {
        while !bytes.is_empty() {
            if monotonic_ns() >= deadline_ns {
                return Err(SendError::Timeout);
            }
            // SAFETY: `bytes` is readable for its length.
            let rc = unsafe {
                libc::send(
                    self.fd.as_raw_fd(),
                    bytes.as_ptr().cast(),
                    bytes.len(),
                    libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                )
            };
            if rc == 0 {
                return Err(SendError::Io(io::Error::from(io::ErrorKind::WriteZero)));
            }
            if rc > 0 {
                let sent = usize::try_from(rc).unwrap_or(0);
                bytes = bytes.get(sent..).unwrap_or_default();
                continue;
            }
            let error = last_error();
            if !is_retry(&error) {
                return Err(SendError::Io(error));
            }
            let now = monotonic_ns();
            if now >= deadline_ns {
                return Err(SendError::Timeout);
            }
            let wait = deadline_ns.saturating_sub(now).min(TICK_NS);
            self.wait(libc::POLLOUT, wait).map_err(SendError::Io)?;
        }
        Ok(())
    }

    /// One non-blocking `recvmsg` into `buf`. Descriptors that arrive are
    /// appended to `ancillary` (owned, close-on-exec), also when the read
    /// returns no data.
    // `msg_controllen` is `size_t` or `socklen_t` depending on the target.
    #[allow(clippy::unnecessary_cast)]
    pub fn recv(&self, buf: &mut [u8], ancillary: &mut Ancillary) -> io::Result<Recv> {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut control = [0u64; CONTROL_WORDS];
        // SAFETY: an all-zero `msghdr` is a valid value.
        let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = core::mem::size_of_val(&control) as _;
        // SAFETY: `msg` points at one iovec over `buf` and at `control`, all
        // live and writable for the call.
        let rc = unsafe {
            libc::recvmsg(
                self.fd.as_raw_fd(),
                &raw mut msg,
                libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
            )
        };
        if rc < 0 {
            let error = last_error();
            return if is_retry(&error) {
                Ok(Recv::WouldBlock)
            } else {
                Err(error)
            };
        }
        // SAFETY: `msg` was filled by the kernel; its control area is
        // `control`, which is 8-byte aligned and still alive.
        unsafe { collect(&msg, ancillary) };
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            ancillary.truncated = true;
        }
        match usize::try_from(rc) {
            Ok(0) if !buf.is_empty() => Ok(Recv::Eof),
            Ok(n) => Ok(Recv::Data(n)),
            Err(_) => Ok(Recv::WouldBlock),
        }
    }
}

/// Takes ownership of every descriptor in the control messages of `msg`.
///
/// # Safety
///
/// `msg` must have been filled by `recvmsg`, with its control buffer still
/// alive and aligned for `cmsghdr`.
// `cmsg_len` is `size_t` or `socklen_t` depending on the target.
#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
unsafe fn collect(msg: &libc::msghdr, ancillary: &mut Ancillary) {
    let int = core::mem::size_of::<libc::c_int>();
    // SAFETY: by the caller's contract.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(msg) };
    while !cmsg.is_null() {
        // SAFETY: a non-null header inside the control buffer.
        let header = unsafe { &*cmsg };
        if header.cmsg_level == libc::SOL_SOCKET && header.cmsg_type == libc::SCM_RIGHTS {
            // SAFETY: `CMSG_LEN` only computes.
            let empty = usize::try_from(unsafe { libc::CMSG_LEN(0) }).unwrap_or(usize::MAX);
            let bytes = usize::try_from(header.cmsg_len)
                .unwrap_or(0)
                .saturating_sub(empty);
            let count = bytes.checked_div(int).unwrap_or(0);
            // SAFETY: the data of this header.
            let data = unsafe { libc::CMSG_DATA(cmsg) }.cast::<libc::c_int>();
            for index in 0..count {
                // SAFETY: `index < count` descriptors lie within the
                // header's data, which may be unaligned for `c_int`.
                let fd = unsafe { data.add(index).read_unaligned() };
                if fd >= 0 {
                    // SAFETY: the kernel installed this descriptor for us;
                    // nothing else owns it.
                    ancillary.fds.push(unsafe { OwnedFd::from_raw_fd(fd) });
                }
            }
        } else {
            ancillary.foreign = true;
        }
        // SAFETY: `cmsg` is a header of `msg`.
        cmsg = unsafe { libc::CMSG_NXTHDR(msg, cmsg) };
    }
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::unnecessary_cast,
    clippy::cast_possible_truncation
)]
pub mod tests {
    use {
        super::*,
        std::os::fd::{AsFd, BorrowedFd},
    };

    /// A connected, non-blocking pair.
    pub fn pair() -> (Socket, OwnedFd) {
        let mut fds: [libc::c_int; 2] = [0; 2];
        // SAFETY: `fds` is writable for two descriptors.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0, "socketpair: {}", last_error());
        let [ours, theirs] = fds;
        // SAFETY: both are new descriptors nothing else owns.
        unsafe {
            (
                Socket::from_fd(OwnedFd::from_raw_fd(ours)),
                OwnedFd::from_raw_fd(theirs),
            )
        }
    }

    /// A pair whose first end buffers very little, whatever the host's
    /// default sizes are, so that a large write waits for the peer.
    pub fn small_pair() -> (Socket, OwnedFd) {
        let (ours, theirs) = pair();
        // The kernel rounds it up to its minimum.
        let size: libc::c_int = 4096;
        // SAFETY: `size` is a readable `c_int` of the length passed.
        let rc = unsafe {
            libc::setsockopt(
                ours.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw const size).cast(),
                core::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "SO_SNDBUF: {}", last_error());
        (ours, theirs)
    }

    /// Sends `bytes` with `fds` attached as one `sendmsg`.
    pub fn send_with_fds(socket: BorrowedFd<'_>, bytes: &[u8], fds: &[BorrowedFd<'_>]) {
        let raw: Vec<libc::c_int> = fds.iter().map(|fd| fd.as_raw_fd()).collect();
        let mut iov = libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: bytes.len(),
        };
        let mut control = [0u64; 16];
        // SAFETY: an all-zero `msghdr` is a valid value.
        let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        if !raw.is_empty() {
            let data_len = u32::try_from(raw.len() * 4).unwrap();
            // SAFETY: computing sizes only.
            let space = unsafe { libc::CMSG_SPACE(data_len) } as usize;
            assert!(space <= core::mem::size_of_val(&control));
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            // SAFETY: the control buffer is large enough for one header with
            // `raw.len()` descriptors.
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(data_len) as _;
                let data = libc::CMSG_DATA(cmsg).cast::<libc::c_int>();
                for (index, fd) in raw.iter().enumerate() {
                    data.add(index).write_unaligned(*fd);
                }
            }
        }
        // SAFETY: `msg` describes live buffers.
        let rc = unsafe { libc::sendmsg(socket.as_raw_fd(), &raw const msg, libc::MSG_NOSIGNAL) };
        assert_eq!(
            usize::try_from(rc).ok(),
            Some(bytes.len()),
            "sendmsg: {}",
            last_error()
        );
    }

    pub fn pipe() -> (OwnedFd, OwnedFd) {
        let mut fds: [libc::c_int; 2] = [0; 2];
        // SAFETY: `fds` is writable for two descriptors.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let [read, write] = fds;
        // SAFETY: new descriptors nothing else owns.
        unsafe { (OwnedFd::from_raw_fd(read), OwnedFd::from_raw_fd(write)) }
    }

    fn fd_flags(fd: BorrowedFd<'_>) -> libc::c_int {
        // SAFETY: plain system call on a live descriptor.
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) }
    }

    #[test]
    fn descriptors_arrive_owned_and_close_on_exec() {
        let (ours, theirs) = pair();
        let (read, write) = pipe();
        send_with_fds(theirs.as_fd(), b"abc", &[read.as_fd(), write.as_fd()]);
        let mut ancillary = Ancillary::default();
        let mut buf = [0u8; 2];
        assert_eq!(ours.recv(&mut buf, &mut ancillary).unwrap(), Recv::Data(2));
        assert_eq!(&buf, b"ab");
        assert_eq!(ancillary.fds.len(), 2);
        assert!(!ancillary.truncated && !ancillary.foreign);
        for fd in &ancillary.fds {
            assert_ne!(fd_flags(fd.as_fd()) & libc::FD_CLOEXEC, 0);
        }
        // The rest of the bytes carries no descriptors.
        let mut more = Ancillary::default();
        assert_eq!(ours.recv(&mut buf, &mut more).unwrap(), Recv::Data(1));
        assert!(more.is_empty());
        assert_eq!(ours.recv(&mut buf, &mut more).unwrap(), Recv::WouldBlock);
        drop(theirs);
        assert_eq!(ours.recv(&mut buf, &mut more).unwrap(), Recv::Eof);
    }

    #[test]
    fn send_all_and_wait() {
        let (ours, theirs) = pair();
        ours.send_all(b"hello", monotonic_ns() + 1_000_000_000)
            .unwrap();
        let mut buf = [0u8; 8];
        // SAFETY: `buf` is writable.
        let n = unsafe {
            libc::recv(
                theirs.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        assert_eq!(n, 5);
        assert!(!ours.wait(libc::POLLIN, 1_000_000).unwrap());
        drop(theirs);
        assert!(ours.wait(libc::POLLIN, 1_000_000).unwrap());
        assert!(matches!(
            ours.send_all(b"x", monotonic_ns() + 1_000_000),
            Err(SendError::Io(_))
        ));
    }

    #[test]
    fn send_to_a_peer_that_does_not_read_times_out() {
        let (ours, _theirs) = small_pair();
        let chunk = vec![0u8; 1 << 20];
        let start = monotonic_ns();
        let deadline = start + 50_000_000;
        let result = ours.send_all(&chunk, deadline);
        let end = monotonic_ns();
        assert!(matches!(result, Err(SendError::Timeout)), "{result:?}");
        assert!(end >= deadline);
        // The wall deadline holds across partial progress: one poll tick of
        // slack at most, not one per partial write.
        assert!(end - deadline < TICK_NS + 50_000_000, "{}", end - deadline);
        // An expired deadline refuses before writing anything.
        assert!(matches!(
            ours.send_all(b"x", start),
            Err(SendError::Timeout)
        ));
    }

    #[test]
    fn the_peer_uid_is_read_from_the_connection() {
        let (ours, _theirs) = pair();
        // SAFETY: plain system call.
        assert_eq!(ours.peer_uid().unwrap(), unsafe { libc::geteuid() });
        // Not a socket: an error, not a uid.
        let (read, _write) = pipe();
        assert!(Socket::from_fd(read).peer_uid().is_err());
    }

    #[test]
    fn connect_refuses_bad_paths() {
        assert!(Socket::connect(Path::new("")).is_err());
        let long = "x".repeat(200);
        assert!(Socket::connect(Path::new(&long)).is_err());
        assert!(Socket::connect(Path::new("/nonexistent/mev-runner.sock")).is_err());
    }
}
