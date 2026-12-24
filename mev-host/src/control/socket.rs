//! Ownership of the socket path (design 3.3, 23.1, 23.7).
//!
//! The directory. The socket lives in a directory that is opened once, with
//! `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, and checked with `fstat`: it must
//! be owned by this process's effective uid and not be writable by group or
//! other, or the start fails. Everything afterwards is anchored to that one
//! descriptor, which the listener keeps for its lifetime: the lock, the
//! bind, the mode change, the rename, every `stat` and every unlink. The
//! pathname the operator gave is resolved exactly once, by that open; a
//! directory that is renamed afterwards, or whose old name is taken over by
//! something else, changes nothing. Access control is the directory's mode
//! plus the peer-credential check. Opening with `O_DIRECTORY` also means a
//! FIFO in the directory's place is refused instead of waited on.
//!
//! Order: a socket is created and bound to a short temporary name in the
//! directory, pinned (an `O_PATH | O_NOFOLLOW` descriptor of the new inode,
//! checked to be a socket of this uid), given its mode, moved to the final
//! name with `renameat2(RENAME_NOREPLACE)` (which fails if the name exists,
//! so a listener that appeared meanwhile is never replaced), and only then
//! does it listen. Until the rename nothing can connect to it under the
//! final name, and until `listen` nothing can connect at all.
//!
//! Identity. The listener keeps the pin for its lifetime, so the inode
//! number of its socket cannot be reused while it lives. A name is only
//! ever unlinked (`unlinkat` on the directory descriptor) after `fstatat`
//! showed it to be the pinned device and inode: the temporary name when a
//! start fails, the final name when a later step fails and on drop.
//!
//! The mode is set with `fchmodat(directory, temporary name,
//! AT_SYMLINK_NOFOLLOW)` under the lock, after the pin and its checks; the
//! name is then checked again to be the pinned inode, and the pinned inode
//! to carry exactly the requested mode. No pathname of the caller's is ever
//! given to `chmod` or `unlink`. A C library that does not support the flag
//! fails the start (`Io { op: "chmod", kind: Unsupported }`).
//!
//! An existing final name is pinned the same way and removed only if it is
//! a socket whose listener is gone (a non-blocking connect to the pinned
//! inode, through `/proc/self/fd/<pin>`, is refused) and the name is still
//! that inode when it is removed. The probe address does not depend on the
//! length of the name or of the directory. A listener whose backlog is full
//! is in use: the probe never blocks on it.
//!
//! Serialization. Every step that looks at or changes a name (the stale
//! check and removal, bind, chmod, rename, listen, and the removal on drop)
//! runs under one cooperative `flock` on the directory's inode, so two hosts
//! starting on the same path, or one starting while another is cleaning up,
//! cannot interleave a probe with an unlink. The lock is taken on an open
//! file description of its own (`openat(directory, ".")`), tried without
//! blocking (`File::try_lock`), and released by closing that description
//! and by nothing else: there is no explicit unlock that could fail. It is
//! tried for at most [`BIND_LOCK_WAIT`] at bind and [`DROP_LOCK_WAIT`] on
//! drop, so a directory shared with a process that holds the lock (for
//! whatever reason) can delay startup or teardown by that bound, never more:
//! - at bind, a busy lock fails the start with `Io { op: "flock",
//!   kind: WouldBlock }`, having created nothing;
//! - on drop, a busy lock closes the listener and leaves the name, now a
//!   stale socket, for the next serialized start to remove.
//!
//! Nothing before the lock timer can block: the directory open cannot wait
//! (`O_DIRECTORY`, and `O_NONBLOCK` besides), and the lock is only tried.
//!
//! The lock is not taken again inside the bind: a failure after the rename
//! removes the name (inode-checked) under the lock the bind already holds;
//! the listener value, whose drop takes the lock, exists only once `listen`
//! has succeeded.
//!
//! Temporary name. `.mev` + 16 hex digits + `.tmp`, always bound through
//! `/proc/self/fd/<directory fd>/`, whose length does not depend on the
//! directory's. `/proc` is therefore required.

use {
    crate::{config::HostError, host::monotonic_ns, operator_log::LOG_TARGET},
    nix::{
        errno::Errno,
        fcntl::{AtFlags, OFlag, RenameFlags, open, openat, renameat2},
        sys::{
            socket::{
                AddressFamily, Backlog, SockFlag, SockType, UnixAddr, bind, connect, listen, socket,
            },
            stat::{FchmodatFlags, FileStat, Mode, SFlag, fchmodat, fstat, fstatat},
        },
        unistd::{UnlinkatFlags, geteuid, unlinkat},
    },
    std::{
        ffi::{OsStr, OsString},
        fs::{File, TryLockError},
        io::ErrorKind,
        os::{
            fd::{AsRawFd, OwnedFd},
            unix::{ffi::OsStrExt, net::UnixListener},
        },
        path::{Path, PathBuf},
        thread,
        time::{Duration, Instant},
    },
};

/// The permission bits of a mode, with set-id and sticky.
const MODE_BITS: u32 = 0o7777;
/// The read, write and execute bits of a mode.
const ACCESS_BITS: u32 = 0o777;
/// Write permission for group and for other.
const GROUP_OTHER_WRITE: u32 = 0o022;

/// Pending connections the listener queues.
const BACKLOG: i32 = 16;
/// Longest a bind tries the directory lock.
pub(crate) const BIND_LOCK_WAIT: Duration = Duration::from_millis(500);
/// Longest a drop tries the directory lock.
pub(crate) const DROP_LOCK_WAIT: Duration = Duration::from_millis(100);
/// Pause between two tries of the directory lock.
const LOCK_RETRY: Duration = Duration::from_millis(1);

fn io(op: &'static str) -> impl Fn(std::io::Error) -> HostError {
    move |error| HostError::Io {
        op,
        kind: error.kind(),
    }
}

fn errno(op: &'static str) -> impl Fn(Errno) -> HostError {
    move |error| HostError::Io {
        op,
        kind: std::io::Error::from(error).kind(),
    }
}

fn unix_socket(flags: SockFlag) -> Result<OwnedFd, HostError> {
    socket(
        AddressFamily::Unix,
        SockType::Stream,
        flags | SockFlag::SOCK_CLOEXEC,
        None,
    )
    .map_err(errno("socket"))
}

fn too_long() -> HostError {
    HostError::Config("socket path too long")
}

fn not_a_socket_name() -> HostError {
    HostError::Config("socket path must end in a socket filename")
}

/// The directory of `path` and its final component.
///
/// The path must end with the socket's name as the operator wrote it. A
/// spelling that ends with `/` or with `/.` names a directory, and
/// [`Path::file_name`] would silently drop that ending and bind the
/// component before it; both are refused here, on the raw bytes (the path
/// need not be UTF-8), before anything is opened or created. A `.`
/// component elsewhere in the path is an ordinary spelling and is kept.
fn split(path: &Path) -> Result<(PathBuf, OsString), HostError> {
    let raw = path.as_os_str().as_bytes();
    if raw.ends_with(b"/") || raw.ends_with(b"/.") {
        return Err(not_a_socket_name());
    }
    let name = path
        .file_name()
        .ok_or(HostError::Config("socket path has no file name"))?;
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => PathBuf::from("."),
    };
    Ok((dir, name.to_os_string()))
}

fn invalid(op: &'static str) -> HostError {
    HostError::Io {
        op,
        kind: ErrorKind::InvalidData,
    }
}

/// The cooperative lock on a directory inode, held while it lives. It is
/// released by the close of this open file description when the value is
/// dropped; nothing ever unlocks it explicitly.
pub(crate) struct DirLock {
    _held: File,
}

/// The identity of an inode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Inode {
    dev: u64,
    ino: u64,
}

impl Inode {
    fn of(stat: &FileStat) -> Self {
        Self {
            dev: stat.st_dev,
            ino: stat.st_ino,
        }
    }
}

fn is_socket(stat: &FileStat) -> bool {
    stat.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFSOCK.bits()
}

/// Whether `stat` is a socket owned by `euid`.
fn is_own_socket(stat: &FileStat, euid: u32) -> bool {
    is_socket(stat) && stat.st_uid == euid
}

/// The rule for the socket directory (design 23.1), on its `fstat`: owned
/// by `euid`, the validator's effective uid, and not writable by group or
/// other.
fn check_directory(stat: &FileStat, euid: u32) -> Result<(), HostError> {
    if stat.st_uid != euid {
        return Err(HostError::Config(
            "the socket directory is not owned by the validator's user",
        ));
    }
    if stat.st_mode & GROUP_OTHER_WRITE != 0 {
        return Err(HostError::Config(
            "the socket directory is writable by group or other",
        ));
    }
    Ok(())
}

/// An `O_PATH` descriptor of a name with its `fstat`; `None`: no such name.
type Pinned = Option<(OwnedFd, FileStat)>;

/// What a name in the socket directory is, compared with a pinned inode.
enum Entry {
    Same,
    Other,
    Missing,
}

/// What a non-blocking connect to an existing socket found.
enum Probe {
    Live,
    Stale,
}

/// Connects, without blocking, to the socket inode `pin` holds (an `O_PATH`
/// descriptor), through `/proc/self/fd`: the address is short whatever the
/// socket's own name is, and it reaches the pinned inode, not whatever a
/// name refers to by now.
fn probe(pin: &OwnedFd) -> Result<Probe, HostError> {
    let via_pin = PathBuf::from(format!("/proc/self/fd/{}", pin.as_raw_fd()));
    let address = UnixAddr::new(&via_pin).map_err(|_| too_long())?;
    let fd = unix_socket(SockFlag::SOCK_NONBLOCK)?;
    match connect(fd.as_raw_fd(), &address) {
        // Accepted, queued, or the backlog is full: someone listens.
        Ok(()) | Err(Errno::EAGAIN) | Err(Errno::EINPROGRESS) => Ok(Probe::Live),
        Err(Errno::ECONNREFUSED) => Ok(Probe::Stale),
        Err(error) => Err(errno("connect")(error)),
    }
}

/// The checked socket directory (design 23.1): one descriptor, opened once,
/// that every later step is relative to.
struct SocketDir(OwnedFd);

impl SocketDir {
    /// Opens `dir` without following a symbolic link in its last component
    /// and without waiting on anything that is not a directory, and checks
    /// that it is owned by this process's effective uid and not writable by
    /// group or other.
    fn open(dir: &Path) -> Result<Self, HostError> {
        let fd = open(
            dir,
            OFlag::O_RDONLY
                | OFlag::O_DIRECTORY
                | OFlag::O_NOFOLLOW
                | OFlag::O_CLOEXEC
                | OFlag::O_NONBLOCK,
            Mode::empty(),
        )
        .map_err(errno("open directory"))?;
        let stat = fstat(&fd).map_err(errno("stat directory"))?;
        check_directory(&stat, geteuid().as_raw())?;
        Ok(Self(fd))
    }

    /// Tries the directory lock for at most `wait`, never blocking in the
    /// kernel, on an open file description of its own. `Ok(None)` if the
    /// lock stayed busy (the description is closed again).
    fn lock(&self, wait: Duration) -> Result<Option<DirLock>, HostError> {
        let fd = openat(
            &self.0,
            ".",
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(errno("open directory"))?;
        let held = File::from(fd);
        let started = Instant::now();
        loop {
            match held.try_lock() {
                Ok(()) => return Ok(Some(DirLock { _held: held })),
                Err(TryLockError::WouldBlock) => {
                    if started.elapsed() >= wait {
                        return Ok(None);
                    }
                    thread::sleep(LOCK_RETRY);
                }
                Err(TryLockError::Error(error)) => return Err(io("flock")(error)),
            }
        }
    }

    /// The address of `name` in this directory, through the descriptor.
    fn address(&self, name: &OsStr) -> Result<UnixAddr, HostError> {
        let via_fd = PathBuf::from(format!("/proc/self/fd/{}", self.0.as_raw_fd())).join(name);
        UnixAddr::new(&via_fd).map_err(|_| too_long())
    }

    /// An `O_PATH` descriptor of whatever `name` is (a symbolic link is not
    /// followed), with its `fstat`. `None` if there is no such name. Opens
    /// nothing in the sense of the file's type, so it cannot block.
    fn pin(&self, name: &OsStr) -> Result<Pinned, HostError> {
        let fd = match openat(
            &self.0,
            name,
            OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::ENOENT) => return Ok(None),
            Err(error) => return Err(errno("open socket")(error)),
        };
        let stat = fstat(&fd).map_err(errno("stat"))?;
        Ok(Some((fd, stat)))
    }

    /// What `name` is now, compared with `inode`.
    fn entry(&self, name: &OsStr, inode: Inode) -> Result<Entry, HostError> {
        match fstatat(&self.0, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(stat) if Inode::of(&stat) == inode => Ok(Entry::Same),
            Ok(_) => Ok(Entry::Other),
            Err(Errno::ENOENT) => Ok(Entry::Missing),
            Err(error) => Err(errno("stat")(error)),
        }
    }

    /// Removes `name` if it is still `inode`, an identity the caller
    /// established itself (never one looked up for the removal). Call it
    /// with the directory lock held. Returns whether it was removed.
    fn remove_if_same(&self, name: &OsStr, inode: Inode) -> Result<bool, HostError> {
        match self.entry(name, inode)? {
            Entry::Same => match unlinkat(&self.0, name, UnlinkatFlags::NoRemoveDir) {
                Ok(()) => Ok(true),
                Err(Errno::ENOENT) => Ok(false),
                Err(error) => Err(errno("unlink")(error)),
            },
            Entry::Other | Entry::Missing => Ok(false),
        }
    }

    /// Removes `name` if it is a socket nobody listens on. Call it with the
    /// directory lock held.
    fn remove_stale(&self, name: &OsStr) -> Result<(), HostError> {
        let Some((pin, stat)) = self.pin(name)? else {
            return Ok(());
        };
        if !is_socket(&stat) {
            return Err(HostError::SocketPathNotSocket);
        }
        match probe(&pin)? {
            Probe::Live => return Err(HostError::SocketInUse),
            Probe::Stale => {}
        }
        // Is the name still the socket that refused the connection? `pin`
        // keeps its inode number from being reused meanwhile.
        let inode = Inode::of(&stat);
        match self.entry(name, inode)? {
            Entry::Same => self.remove_if_same(name, inode).map(|_| ()),
            Entry::Other => Err(HostError::SocketInUse),
            Entry::Missing => Ok(()),
        }
    }

    /// Pins `temp` with `pin` and requires the pinned inode to be `bound`,
    /// the identity captured right after the bind, and a socket of this
    /// process's uid.
    fn pin_bound(
        &self,
        temp: &OsStr,
        bound: Inode,
        pin: impl FnOnce(&Self, &OsStr) -> Result<Pinned, HostError>,
    ) -> Result<OwnedFd, HostError> {
        let Some((pin, stat)) = pin(self, temp)? else {
            return Err(HostError::Io {
                op: "open socket",
                kind: ErrorKind::NotFound,
            });
        };
        if Inode::of(&stat) != bound || !is_own_socket(&stat, geteuid().as_raw()) {
            return Err(invalid("open socket"));
        }
        Ok(pin)
    }

    /// Gives the pinned socket at `temp` its mode: by name relative to the
    /// directory, never following a symbolic link, then checked against the
    /// pin (the name is still that inode, and that inode has the requested
    /// access bits). As with `chmod`, only the permission bits of `mode`
    /// are used. Call it with the directory lock held.
    fn set_mode(
        &self,
        temp: &OsStr,
        pin: &OwnedFd,
        inode: Inode,
        mode: u32,
    ) -> Result<(), HostError> {
        let mode = mode & MODE_BITS;
        fchmodat(
            &self.0,
            temp,
            Mode::from_bits_truncate(mode),
            FchmodatFlags::NoFollowSymlink,
        )
        .map_err(errno("chmod"))?;
        if !matches!(self.entry(temp, inode)?, Entry::Same) {
            return Err(invalid("chmod"));
        }
        let stat = fstat(pin).map_err(errno("stat"))?;
        if stat.st_mode & ACCESS_BITS != mode & ACCESS_BITS {
            return Err(invalid("chmod"));
        }
        Ok(())
    }

    /// Pins the socket bound at `temp`, gives it `mode` and moves it to
    /// `name`, which must not exist. Call it with the directory lock held,
    /// right after the bind.
    fn publish(
        &self,
        temp: &OsStr,
        name: &OsStr,
        mode: u32,
    ) -> Result<(OwnedFd, Inode), HostError> {
        self.publish_with(temp, name, mode, Self::pin)
    }

    /// [`Self::publish`] with the pinning step given (tests replace it).
    ///
    /// The identity of what was bound is captured once, first, with a
    /// `stat` of `temp` relative to the directory that follows no symbolic
    /// link: it must be a socket of this process's uid. The pin must then
    /// be that same inode. If pinning, the mode change or the rename fails,
    /// `temp` is removed only if it is still exactly the captured inode;
    /// no identity is ever looked up again for the cleanup, and with none
    /// captured the name is left alone.
    fn publish_with(
        &self,
        temp: &OsStr,
        name: &OsStr,
        mode: u32,
        pin: impl FnOnce(&Self, &OsStr) -> Result<Pinned, HostError>,
    ) -> Result<(OwnedFd, Inode), HostError> {
        let bound = fstatat(&self.0, temp, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(errno("stat"))?;
        if !is_own_socket(&bound, geteuid().as_raw()) {
            return Err(invalid("stat"));
        }
        let inode = Inode::of(&bound);
        let published = self.pin_bound(temp, inode, pin).and_then(|pin| {
            self.set_mode(temp, &pin, inode, mode)?;
            renameat2(&self.0, temp, &self.0, name, RenameFlags::RENAME_NOREPLACE).map_err(
                |error| match error {
                    Errno::EEXIST => HostError::SocketInUse,
                    error => errno("renameat2")(error),
                },
            )?;
            Ok(pin)
        });
        match published {
            Ok(pin) => Ok((pin, inode)),
            Err(error) => {
                let _ = self.remove_if_same(temp, inode);
                Err(error)
            }
        }
    }
}

pub(crate) struct ControlListener {
    listener: UnixListener,
    /// The path as configured, for messages only: nothing resolves it again.
    path: PathBuf,
    /// The checked directory the socket was bound in.
    dir: SocketDir,
    /// The socket's name in `dir`.
    name: OsString,
    /// Keeps the socket's inode, and so `(dev, ino)`, from being reused.
    _pin: OwnedFd,
    dev: u64,
    ino: u64,
}

impl ControlListener {
    pub fn bind(path: &Path, mode: u32) -> Result<Self, HostError> {
        Self::bind_with(path, mode, BIND_LOCK_WAIT)
    }

    pub(crate) fn bind_with(path: &Path, mode: u32, wait: Duration) -> Result<Self, HostError> {
        // The final path must be connectable at all.
        UnixAddr::new(path).map_err(|_| too_long())?;
        let (dir_path, name) = split(path)?;
        let dir = SocketDir::open(&dir_path)?;
        let Some(dir_lock) = dir.lock(wait)? else {
            return Err(HostError::Io {
                op: "flock",
                kind: ErrorKind::WouldBlock,
            });
        };
        dir.remove_stale(&name)?;

        let nonce = monotonic_ns() ^ u64::from(std::process::id()).rotate_left(32);
        let temp = OsString::from(format!(".mev{nonce:016x}.tmp"));
        let temp_address = dir.address(&temp)?;
        let fd = unix_socket(SockFlag::SOCK_NONBLOCK)?;
        bind(fd.as_raw_fd(), &temp_address).map_err(errno("bind"))?;
        let (pin, inode) = dir.publish(&temp, &name, mode)?;
        // The name is ours from here on, if it is the pinned inode.
        if !matches!(dir.entry(&name, inode)?, Entry::Same) {
            // Not ours to judge any more: leave whatever is there.
            return Err(invalid("stat"));
        }
        let listener = UnixListener::from(fd);
        let listened = Backlog::new(BACKLOG)
            .map_err(errno("listen"))
            .and_then(|backlog| listen(&listener, backlog).map_err(errno("listen")));
        if let Err(error) = listened {
            // Under the lock this bind holds; no listener value exists yet,
            // so nothing tries the lock again.
            drop(listener);
            let _ = dir.remove_if_same(&name, inode);
            return Err(error);
        }
        drop(dir_lock);
        Ok(Self {
            listener,
            path: path.to_path_buf(),
            dir,
            name,
            _pin: pin,
            dev: inode.dev,
            ino: inode.ino,
        })
    }

    pub fn listener(&self) -> &UnixListener {
        &self.listener
    }

    /// Removes this listener's name from its directory if it is still its
    /// inode, under the directory lock tried for at most `wait`. Returns
    /// whether it was removed; with the lock busy it is left, to be found
    /// stale by the next start.
    fn remove_locked(&self, wait: Duration) -> bool {
        let inode = Inode {
            dev: self.dev,
            ino: self.ino,
        };
        match self.dir.lock(wait) {
            Ok(Some(_locked)) => self.dir.remove_if_same(&self.name, inode).unwrap_or(false),
            Ok(None) | Err(_) => {
                log::warn!(
                    target: LOG_TARGET,
                    "mev host: socket directory busy; leaving the closed socket {} for the next \
                     start",
                    self.path.display()
                );
                false
            }
        }
    }
}

impl Drop for ControlListener {
    fn drop(&mut self) {
        // The listener closes with the struct; whether the name is removed
        // first or left stale does not matter to a connecting client.
        let _ = self.remove_locked(DROP_LOCK_WAIT);
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod tests {
    use {
        super::*,
        nix::unistd::mkfifo,
        std::{
            fs,
            os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
            sync::{Arc, Barrier, mpsc},
        },
    };

    /// The directory lock of `dir`, tried once: `None` if it is held.
    fn try_lock(dir: &Path) -> Option<DirLock> {
        SocketDir::open(dir).unwrap().lock(Duration::ZERO).unwrap()
    }

    /// Longest a start may take to refuse a path it must never wait on
    /// (design 23.7). Far above any scheduling delay, far below a hang.
    const PROMPT: Duration = Duration::from_secs(5);

    /// Creates `path` as a directory only its owner can use, whatever the
    /// umask (design 23.1).
    fn private_dir(path: &Path) {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    /// A fresh directory, removed with everything in it on drop.
    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            let nonce = monotonic_ns();
            let dir =
                std::env::temp_dir().join(format!("mevsock-{}-{nonce:x}", std::process::id()));
            private_dir(&dir);
            Self(dir)
        }

        fn names(&self) -> Vec<OsString> {
            let mut names = fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>();
            names.sort();
            names
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn inode(path: &Path) -> u64 {
        fs::symlink_metadata(path).unwrap().ino()
    }

    fn connects(path: &Path) -> bool {
        let fd = unix_socket(SockFlag::SOCK_NONBLOCK).unwrap();
        matches!(
            connect(fd.as_raw_fd(), &UnixAddr::new(path).unwrap()),
            Ok(()) | Err(Errno::EAGAIN) | Err(Errno::EINPROGRESS)
        )
    }

    fn lock_busy() -> HostError {
        HostError::Io {
            op: "flock",
            kind: ErrorKind::WouldBlock,
        }
    }

    fn entries(dir: &Path) -> usize {
        fs::read_dir(dir).unwrap().count()
    }

    /// A socket bound at `path` by something that is not a host, listening.
    /// Dropping it leaves the path behind as a stale socket.
    fn foreign_listener(path: &Path) -> OwnedFd {
        let server = unix_socket(SockFlag::empty()).unwrap();
        bind(server.as_raw_fd(), &UnixAddr::new(path).unwrap()).unwrap();
        listen(&server, Backlog::new(4).unwrap()).unwrap();
        server
    }

    /// The longest path in `dir` a socket address takes.
    fn longest_path_len(dir: &Path) -> usize {
        let base = dir.as_os_str().len();
        (1..=256usize)
            .rev()
            .find(|len| {
                *len > base + 1 && UnixAddr::new(&dir.join("x".repeat(len - base - 1))).is_ok()
            })
            .unwrap()
    }

    /// `name` in `dir` with the raw bytes `ending` appended as written.
    fn spelled(dir: &Path, name: &[u8], ending: &[u8]) -> PathBuf {
        use std::os::unix::ffi::OsStringExt;
        let mut raw = dir.as_os_str().as_bytes().to_vec();
        raw.push(b'/');
        raw.extend_from_slice(name);
        raw.extend_from_slice(ending);
        PathBuf::from(OsString::from_vec(raw))
    }

    /// A configured path that ends with `/` or with `/.` is refused as
    /// written, before anything is created: no socket appears under the
    /// name before that ending, and nothing can connect to it.
    #[test]
    fn a_socket_path_spelled_as_a_directory_is_refused() {
        let endings: [&[u8]; 4] = [b"/", b"/.", b"//", b"/./"];
        for ending in endings {
            let dir = Dir::new();
            let path = spelled(&dir.0, b"s", ending);
            assert!(path.as_os_str().as_bytes().ends_with(ending));
            let refused = ControlListener::bind(&path, 0o600).err();
            assert_eq!(refused, Some(not_a_socket_name()), "{path:?}");
            assert!(dir.names().is_empty(), "{path:?}: nothing created");
            let s = dir.0.join("s");
            assert!(fs::symlink_metadata(&s).is_err(), "{path:?}: no `s`");
            assert!(!connects(&s), "{path:?}");
        }
    }

    /// The refusal does not depend on what the name before the ending is:
    /// an existing directory there is not opened, changed or removed.
    #[test]
    fn a_trailing_slash_after_an_existing_directory_is_refused() {
        let endings: [&[u8]; 2] = [b"/", b"/."];
        for ending in endings {
            let dir = Dir::new();
            private_dir(&dir.0.join("sub"));
            let path = spelled(&dir.0, b"sub", ending);
            let refused = ControlListener::bind(&path, 0o600).err();
            assert_eq!(refused, Some(not_a_socket_name()), "{path:?}");
            assert_eq!(dir.names(), [OsString::from("sub")], "{path:?}");
            assert_eq!(entries(&dir.0.join("sub")), 0, "{path:?}");
        }
    }

    /// Spellings that do name a socket still bind, and a client connects
    /// to each as it was configured: an ordinary name, a name that is not
    /// UTF-8, a `.` component inside the path, and names that merely
    /// contain or end with a dot.
    #[test]
    fn socket_paths_that_name_a_socket_bind_and_connect() {
        let dir = Dir::new();
        private_dir(&dir.0.join("sub"));
        let ordinary = dir.0.join("mev.sock");
        let not_utf8 = spelled(&dir.0, b"mev\xff\xfe.sock", b"");
        assert!(not_utf8.to_str().is_none());
        let interior = spelled(&dir.0, b"./mev.sock", b"");
        let nested = spelled(&dir.0, b"sub/./mev.sock", b"");
        let dotted = spelled(&dir.0, b"mev.sock.", b"");
        let hidden = spelled(&dir.0, b".sock", b"");
        let sub = dir.0.join("sub");
        let cases: [(&PathBuf, &[u8], &PathBuf); 6] = [
            (&ordinary, b"mev.sock", &dir.0),
            (&not_utf8, b"mev\xff\xfe.sock", &dir.0),
            (&interior, b"mev.sock", &dir.0),
            (&nested, b"mev.sock", &sub),
            (&dotted, b"mev.sock.", &dir.0),
            (&hidden, b".sock", &dir.0),
        ];
        for (path, name, within) in cases {
            let listener = ControlListener::bind(path, 0o600)
                .unwrap_or_else(|error| panic!("{path:?}: {error:?}"));
            assert!(connects(path), "{path:?}");
            let names = fs::read_dir(within)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .filter(|entry| entry.as_bytes() != b"sub")
                .collect::<Vec<_>>();
            assert_eq!(names.len(), 1, "{path:?}");
            assert_eq!(names[0].as_bytes(), name, "{path:?}");
            drop(listener);
            assert!(!connects(path), "{path:?}");
            assert_eq!(entries(within), usize::from(*within == dir.0), "{path:?}");
        }
    }

    /// Design 23.1: the socket directory must not be writable by group or
    /// other. Such a directory is refused before anything is created in
    /// it; read and search permission for others is not write access.
    #[test]
    fn a_directory_writable_by_group_or_other_is_refused() {
        let root = Dir::new();
        let mut accepted = Vec::new();
        for mode in [0o770u32, 0o707, 0o720, 0o702, 0o1777] {
            let dir = root.0.join(format!("w{mode:o}"));
            private_dir(&dir);
            // Set explicitly, so the umask plays no part.
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, mode);
            let result = ControlListener::bind(&dir.join("mev.sock"), 0o600);
            let created = entries(&dir);
            eprintln!(
                "directory mode {mode:o}: bind error {:?}, entries created {created}",
                result.as_ref().err()
            );
            if result.is_ok() || created != 0 {
                accepted.push(format!("{mode:o}"));
            }
        }
        assert!(
            accepted.is_empty(),
            "bound in, or wrote to, directories writable by group or other: modes {accepted:?}"
        );

        for mode in [0o700u32, 0o750, 0o755] {
            let dir = root.0.join(format!("p{mode:o}"));
            private_dir(&dir);
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
            let path = dir.join("mev.sock");
            let listener = ControlListener::bind(&path, 0o600).unwrap();
            assert!(connects(&path), "mode {mode:o}");
            drop(listener);
            assert_eq!(entries(&dir), 0, "mode {mode:o}");
        }
    }

    /// Design 23.1: the directory is opened with `O_NOFOLLOW`. A symbolic
    /// link as the directory component is refused and nothing is created
    /// behind it; the directory it points to, named directly, is fine.
    #[test]
    fn a_symlink_for_the_socket_directory_is_refused() {
        let root = Dir::new();
        let real = root.0.join("real");
        private_dir(&real);
        let link = root.0.join("link");
        symlink(&real, &link).unwrap();

        let result = ControlListener::bind(&link.join("mev.sock"), 0o600);
        let created = entries(&real);
        eprintln!(
            "symlinked directory: bind error {:?}, entries created behind the link {created}",
            result.as_ref().err()
        );
        let refused = result.is_err();
        drop(result);
        assert!(refused, "bound through a symbolic link to the directory");
        assert_eq!(created, 0, "created an entry behind the link");

        let listener = ControlListener::bind(&real.join("mev.sock"), 0o600).unwrap();
        // A client may still reach it through the link.
        assert!(connects(&link.join("mev.sock")));
        drop(listener);
        assert_eq!(entries(&real), 0);
    }

    /// Design 23.1: cleanup is anchored to the directory the socket was
    /// bound in, not to its pathname. The directory is moved after the bind
    /// and an unrelated directory takes over the old path: the drop removes
    /// this listener's own socket where it now is, and leaves the unrelated
    /// one alone, whether it is a stale socket of the same name or absent.
    #[test]
    fn cleanup_follows_the_bound_directory_not_its_pathname() {
        let root = Dir::new();

        // The old path is taken over by an unrelated directory and socket.
        let (home, moved) = (root.0.join("home"), root.0.join("moved"));
        private_dir(&home);
        let path = home.join("mev.sock");
        let listener = ControlListener::bind(&path, 0o600).unwrap();
        let ours = inode(&path);
        fs::rename(&home, &moved).unwrap();
        private_dir(&home);
        drop(foreign_listener(&path));
        let theirs = inode(&path);
        assert_ne!(theirs, ours, "two live inodes");
        assert_eq!(inode(&moved.join("mev.sock")), ours);
        drop(listener);
        let unrelated_kept =
            fs::symlink_metadata(&path).map(|meta| meta.ino()).ok() == Some(theirs);
        let own_removed = fs::symlink_metadata(moved.join("mev.sock")).is_err();

        // The old path is simply gone.
        let (lone, lone_moved) = (root.0.join("lone"), root.0.join("lone-moved"));
        private_dir(&lone);
        let listener = ControlListener::bind(&lone.join("mev.sock"), 0o600).unwrap();
        fs::rename(&lone, &lone_moved).unwrap();
        drop(listener);
        let lone_removed = fs::symlink_metadata(lone_moved.join("mev.sock")).is_err();

        eprintln!(
            "moved directory: unrelated same-name socket kept {unrelated_kept}, own socket \
             removed {own_removed}; moved without replacement: own socket removed {lone_removed}"
        );
        assert!(
            unrelated_kept,
            "removed an unrelated socket at the old path"
        );
        assert!(
            own_removed,
            "left its own socket behind in the directory it was bound in"
        );
        assert!(
            lone_removed,
            "left its own socket behind when the old pathname no longer exists"
        );
        assert_eq!(entries(&moved), 0);
        assert_eq!(entries(&lone_moved), 0);
    }

    /// Design 23.1: only the inode this listener created is ever removed.
    /// Something else that takes the same name while the listener lives (a
    /// live socket, a regular file) is left exactly as it is on drop; and
    /// the requested mode is the mode of the bound socket whatever the
    /// umask.
    #[test]
    fn a_same_name_replacement_is_not_removed_on_drop() {
        let dir = Dir::new();
        let path = dir.0.join("mev.sock");

        let listener = ControlListener::bind(&path, 0o640).unwrap();
        assert_eq!(fs::symlink_metadata(&path).unwrap().mode() & 0o7777, 0o640);
        let ours = inode(&path);
        fs::remove_file(&path).unwrap();
        let other = foreign_listener(&path);
        let theirs = inode(&path);
        // The listener still holds its own inode, so the number is not free.
        assert_ne!(theirs, ours);
        drop(listener);
        assert_eq!(
            inode(&path),
            theirs,
            "the other listener's path was removed"
        );
        assert!(connects(&path));
        drop(other);
        fs::remove_file(&path).unwrap();

        let listener = ControlListener::bind(&path, 0o600).unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"keep").unwrap();
        drop(listener);
        assert_eq!(fs::read(&path).unwrap(), b"keep");
        assert_eq!(dir.names(), [OsString::from("mev.sock")]);
    }

    /// Design 23.7: nothing on startup blocks before the lock timer runs.
    /// A FIFO where the directory should be is refused at once: opening it
    /// as a plain file would wait for a writer for ever. If the start does
    /// block, this test's own writer releases it, so nothing stays blocked
    /// behind the failure.
    #[test]
    fn a_fifo_for_the_socket_directory_fails_promptly() {
        let root = Dir::new();
        let fifo = root.0.join("fifo");
        mkfifo(&fifo, Mode::from_bits_truncate(0o600)).unwrap();
        let path = fifo.join("mev.sock");

        let (done, result) = mpsc::channel();
        let started = Instant::now();
        let starter = thread::spawn(move || {
            let outcome = ControlListener::bind_with(&path, 0o600, Duration::from_millis(50));
            let _ = done.send(outcome.err());
        });
        let prompt = result.recv_timeout(PROMPT);
        let elapsed = started.elapsed();
        let blocked = prompt.is_err();
        let mut outcome = prompt.ok();
        if blocked {
            // The cooperating writer: a non-blocking open for writing
            // succeeds once a reader waits in its open, and releases it.
            let deadline = Instant::now() + PROMPT;
            let writer = loop {
                let opened = fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(nix::libc::O_NONBLOCK)
                    .open(&fifo);
                match opened {
                    Ok(writer) => break Some(writer),
                    Err(_) if Instant::now() < deadline => thread::sleep(LOCK_RETRY),
                    Err(_) => break None,
                }
            };
            outcome = result.recv_timeout(PROMPT).ok();
            drop(writer);
        }
        if outcome.is_some() {
            starter.join().unwrap();
        }
        eprintln!(
            "FIFO as the socket directory: blocked {blocked} (first answer after {elapsed:?}), \
             outcome {outcome:?}"
        );
        assert!(
            !blocked,
            "the start blocked on a FIFO for {elapsed:?} until a writer opened it"
        );
        assert!(
            matches!(outcome, Some(Some(_))),
            "a FIFO is not a directory: {outcome:?}"
        );
        assert_eq!(root.names(), [OsString::from("fifo")]);
    }

    /// Design 23.7: the directory lock is released by the close of its
    /// descriptor and by nothing else (no explicit unlock, which could fail
    /// and, in `Flock::drop`, panic). A `flock` belongs to the open file
    /// description, so while a duplicate of the lock's descriptor is open,
    /// a lock that is only ever closed stays held; an explicit unlock on
    /// drop would release it under the duplicate.
    #[test]
    fn the_directory_lock_is_released_by_the_last_close_only() {
        let dir = Dir::new();
        let held = try_lock(&dir.0).unwrap();
        let DirLock { _held: locked } = &held;
        let duplicate = locked.try_clone().unwrap();
        drop(held);
        let held_under_duplicate = try_lock(&dir.0).is_none();
        drop(duplicate);
        let free_after_last_close = try_lock(&dir.0).is_some();
        eprintln!(
            "directory lock: still held under a duplicate descriptor {held_under_duplicate}, free \
             after the last close {free_after_last_close}"
        );
        assert!(
            held_under_duplicate,
            "dropping the lock unlocked explicitly instead of only closing its descriptor"
        );
        assert!(free_after_last_close, "the last close did not release it");
    }

    /// A socket bound, as a start binds it, at `temp` in `dir`.
    fn bound_at(dir: &SocketDir, temp: &OsStr) -> OwnedFd {
        let fd = unix_socket(SockFlag::SOCK_NONBLOCK).unwrap();
        bind(fd.as_raw_fd(), &dir.address(temp).unwrap()).unwrap();
        fd
    }

    fn inode_in(dir: &Dir, name: &str) -> Option<u64> {
        fs::symlink_metadata(dir.0.join(name))
            .ok()
            .map(|meta| meta.ino())
    }

    /// Design 23.1: the pin of the bound socket fails (as with no
    /// descriptor left). The start fails and the temporary name is removed,
    /// because it is still exactly the inode captured after the bind;
    /// nothing appears under the final name.
    #[test]
    fn a_failed_pin_removes_only_the_socket_that_was_bound() {
        let dir = Dir::new();
        let socket_dir = SocketDir::open(&dir.0).unwrap();
        let _lock = socket_dir.lock(Duration::ZERO).unwrap().unwrap();
        let temp = OsStr::new(".mevtest.tmp");
        let _bound = bound_at(&socket_dir, temp);
        assert!(inode_in(&dir, ".mevtest.tmp").is_some());
        let no_descriptor = HostError::Io {
            op: "open socket",
            kind: ErrorKind::Other,
        };
        let failed = no_descriptor.clone();
        let result =
            socket_dir.publish_with(temp, OsStr::new("mev.sock"), 0o600, move |_, _| Err(failed));
        assert_eq!(result.err(), Some(no_descriptor));
        assert!(dir.names().is_empty(), "{:?}", dir.names());
    }

    /// Design 23.1: between the bind and the pin the temporary name comes
    /// to refer to another socket of the same uid. The pin is not the inode
    /// captured after the bind, so the start fails; and the cleanup, which
    /// only ever removes that captured inode, leaves the other socket
    /// alone. Nothing is published.
    #[test]
    fn a_pin_of_another_inode_fails_and_spares_it() {
        let dir = Dir::new();
        let socket_dir = SocketDir::open(&dir.0).unwrap();
        let _lock = socket_dir.lock(Duration::ZERO).unwrap().unwrap();
        let temp = OsStr::new(".mevtest.tmp");
        // Kept open, so its inode number stays taken.
        let _bound = bound_at(&socket_dir, temp);
        let ours = inode_in(&dir, ".mevtest.tmp").unwrap();
        let mut other = None;
        let result = socket_dir.publish_with(temp, OsStr::new("mev.sock"), 0o600, |dir, temp| {
            unlinkat(&dir.0, temp, UnlinkatFlags::NoRemoveDir).unwrap();
            other = Some(bound_at(dir, temp));
            dir.pin(temp)
        });
        assert_eq!(result.err(), Some(invalid("open socket")));
        let theirs = inode_in(&dir, ".mevtest.tmp").unwrap();
        assert_ne!(theirs, ours);
        assert_eq!(dir.names(), [OsString::from(".mevtest.tmp")]);
        drop(other);
    }

    /// Design 23.1: with no identity established for the temporary name
    /// (it is missing, or is not a socket), nothing is pinned and nothing
    /// is removed.
    #[test]
    fn without_a_bound_identity_nothing_is_touched() {
        let dir = Dir::new();
        let socket_dir = SocketDir::open(&dir.0).unwrap();
        let _lock = socket_dir.lock(Duration::ZERO).unwrap().unwrap();
        let temp = OsStr::new(".mevtest.tmp");
        let unreachable = |_: &SocketDir, _: &OsStr| -> Result<Pinned, HostError> {
            panic!("pinned without an identity")
        };
        let missing = socket_dir.publish_with(temp, OsStr::new("mev.sock"), 0o600, unreachable);
        assert_eq!(
            missing.err(),
            Some(HostError::Io {
                op: "stat",
                kind: ErrorKind::NotFound,
            })
        );
        fs::write(dir.0.join(".mevtest.tmp"), b"keep").unwrap();
        let not_socket = socket_dir.publish_with(temp, OsStr::new("mev.sock"), 0o600, unreachable);
        assert_eq!(not_socket.err(), Some(invalid("stat")));
        assert_eq!(fs::read(dir.0.join(".mevtest.tmp")).unwrap(), b"keep");
        assert_eq!(dir.names(), [OsString::from(".mevtest.tmp")]);
    }

    /// Design 23.1, the owner half of the rules, on real `stat` results
    /// judged for another effective uid (no second user is needed): a
    /// directory or a socket owned by someone else is refused.
    #[test]
    fn another_uids_directory_and_socket_are_refused() {
        let dir = Dir::new();
        let euid = geteuid().as_raw();
        let other = euid.wrapping_add(1);
        let socket_dir = SocketDir::open(&dir.0).unwrap();
        let dir_stat = fstat(&socket_dir.0).unwrap();
        assert_eq!(check_directory(&dir_stat, euid), Ok(()));
        assert_eq!(
            check_directory(&dir_stat, other),
            Err(HostError::Config(
                "the socket directory is not owned by the validator's user"
            ))
        );

        let temp = OsStr::new(".mevtest.tmp");
        let _bound = bound_at(&socket_dir, temp);
        let socket_stat = fstatat(&socket_dir.0, temp, AtFlags::AT_SYMLINK_NOFOLLOW).unwrap();
        assert!(is_own_socket(&socket_stat, euid));
        assert!(!is_own_socket(&socket_stat, other));
        assert!(!is_own_socket(&dir_stat, euid), "not a socket");
    }

    /// As with `chmod`, only the permission bits of the requested mode are
    /// used: file-type bits in it are ignored, not refused.
    #[test]
    fn only_the_permission_bits_of_the_mode_are_used() {
        let dir = Dir::new();
        let path = dir.0.join("mev.sock");
        let listener = ControlListener::bind(&path, 0o100_600).unwrap();
        assert_eq!(fs::symlink_metadata(&path).unwrap().mode() & 0o7777, 0o600);
        drop(listener);
        assert!(dir.names().is_empty());
    }

    /// The stale probe and the live check at the longest final name a
    /// socket address takes: a stale socket is replaced, a live listener is
    /// in use and untouched.
    #[test]
    fn stale_and_live_are_told_apart_at_the_longest_name() {
        let dir = Dir::new();
        let base = dir.0.as_os_str().len();
        let max = longest_path_len(&dir.0);
        let long = dir.0.join("n".repeat(max - base - 1));
        assert_eq!(long.as_os_str().len(), max);

        drop(foreign_listener(&long));
        assert!(!connects(&long), "stale");
        let stale = inode(&long);
        let ours = ControlListener::bind(&long, 0o600).unwrap();
        assert!(connects(&long), "the stale socket was replaced");
        assert_eq!(inode(&long), ours.ino);
        eprintln!(
            "longest name ({max} bytes): stale inode {stale} replaced by listening inode {}",
            ours.ino
        );
        drop(ours);
        assert!(dir.names().is_empty());

        let other = foreign_listener(&long);
        let theirs = inode(&long);
        assert_eq!(
            ControlListener::bind(&long, 0o600).err(),
            Some(HostError::SocketInUse)
        );
        assert_eq!(inode(&long), theirs);
        assert!(connects(&long));
        assert_eq!(dir.names().len(), 1);
        drop(other);
    }

    /// Hosts starting on one path at once: exactly one listens; the others
    /// fail without touching its path, and no temporary name is left.
    #[test]
    fn concurrent_startup_has_exactly_one_winner() {
        let dir = Dir::new();
        let path = dir.0.join("mev.sock");
        let barrier = Arc::new(Barrier::new(4));
        let results = (0..4)
            .map(|_| {
                let (path, barrier) = (path.clone(), Arc::clone(&barrier));
                thread::spawn(move || {
                    barrier.wait();
                    ControlListener::bind(&path, 0o600)
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>();
        let winners = results.iter().filter(|result| result.is_ok()).count();
        assert_eq!(
            winners,
            1,
            "{:?}",
            results.iter().map(|r| r.as_ref().err()).collect::<Vec<_>>()
        );
        for result in &results {
            if let Err(error) = result {
                assert!(
                    *error == HostError::SocketInUse || *error == lock_busy(),
                    "{error:?}"
                );
            }
        }
        let winner = results
            .iter()
            .find_map(|result| result.as_ref().ok())
            .unwrap();
        assert_eq!(inode(&path), winner.ino);
        assert!(connects(&path));
        assert_eq!(dir.names(), [OsString::from("mev.sock")]);
        drop(results);
        assert!(dir.names().is_empty(), "the winner's drop removed its path");
    }

    /// A stale socket is replaced; another live listener, and a path that is
    /// not a socket, are left exactly as they were.
    #[test]
    fn only_a_stale_socket_is_replaced() {
        let dir = Dir::new();
        let path = dir.0.join("mev.sock");

        // Stale: bound, then closed (the std listener does not unlink).
        drop(UnixListener::bind(&path).unwrap());
        assert!(!connects(&path));
        let ours = ControlListener::bind(&path, 0o600).unwrap();
        // Inode numbers can be reused; whether it listens cannot be.
        assert!(connects(&path));
        assert_eq!(inode(&path), ours.ino);
        assert_eq!(fs::symlink_metadata(&path).unwrap().mode() & 0o777, 0o600);
        drop(ours);
        assert!(!path.exists());

        // Another live listener.
        let other = UnixListener::bind(&path).unwrap();
        let theirs = inode(&path);
        assert_eq!(
            ControlListener::bind(&path, 0o600).err(),
            Some(HostError::SocketInUse)
        );
        assert_eq!(inode(&path), theirs);
        assert!(connects(&path));
        assert_eq!(dir.names(), [OsString::from("mev.sock")]);
        drop(other);
        fs::remove_file(&path).unwrap();

        // Not a socket.
        fs::write(&path, b"keep").unwrap();
        assert_eq!(
            ControlListener::bind(&path, 0o600).err(),
            Some(HostError::SocketPathNotSocket)
        );
        assert_eq!(fs::read(&path).unwrap(), b"keep");
        assert_eq!(dir.names(), [OsString::from("mev.sock")]);
    }

    /// A listener whose backlog is full is in use: the probe does not block
    /// on it and its path is spared.
    #[test]
    fn a_full_backlog_is_in_use() {
        let dir = Dir::new();
        let path = dir.0.join("mev.sock");
        let address = UnixAddr::new(&path).unwrap();
        let server = unix_socket(SockFlag::empty()).unwrap();
        bind(server.as_raw_fd(), &address).unwrap();
        listen(&server, Backlog::new(0).unwrap()).unwrap();
        let mut clients = Vec::new();
        let mut full = false;
        for _ in 0..64 {
            let client = unix_socket(SockFlag::SOCK_NONBLOCK).unwrap();
            match connect(client.as_raw_fd(), &address) {
                Ok(()) => clients.push(client),
                Err(Errno::EAGAIN) => {
                    full = true;
                    break;
                }
                Err(error) => panic!("{error}"),
            }
        }
        assert!(full, "the backlog never filled");
        let before = inode(&path);
        let started = Instant::now();
        assert_eq!(
            ControlListener::bind(&path, 0o600).err(),
            Some(HostError::SocketInUse)
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(inode(&path), before);
        drop(clients);
    }

    /// The longest final path a socket address takes: with a long name in a
    /// short directory, and with a one-byte name in a deep directory (the
    /// temporary name then goes through `/proc/self/fd`). One byte more is
    /// refused before anything is created.
    #[test]
    fn the_longest_valid_final_path_binds() {
        let dir = Dir::new();
        let base = dir.0.as_os_str().len();
        let max = (1..=256usize)
            .rev()
            .find(|len| {
                *len > base + 1 && UnixAddr::new(&dir.0.join("x".repeat(len - base - 1))).is_ok()
            })
            .unwrap();

        // A long name.
        let long = dir.0.join("n".repeat(max - base - 1));
        assert_eq!(long.as_os_str().len(), max);
        let listener = ControlListener::bind(&long, 0o600).unwrap();
        assert!(connects(&long));
        assert_eq!(dir.names().len(), 1);
        drop(listener);
        assert!(dir.names().is_empty());

        // One byte more.
        let overlong = dir.0.join("n".repeat(max - base));
        assert_eq!(
            ControlListener::bind(&overlong, 0o600).err(),
            Some(too_long())
        );
        assert!(dir.names().is_empty());

        // A deep directory and a one-byte name: `<deep>/s` is `max` long.
        let mut deep = dir.0.clone();
        let mut left = max - 2 - base;
        while left > 62 {
            deep.push("d".repeat(60));
            left -= 61;
        }
        assert!(left >= 2);
        deep.push("d".repeat(left - 1));
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&deep)
            .unwrap();
        let short = deep.join("s");
        assert_eq!(short.as_os_str().len(), max);
        assert!(UnixAddr::new(&deep.join(".mev0000000000000000.tmp")).is_err());
        let listener = ControlListener::bind(&short, 0o600).unwrap();
        assert!(connects(&short));
        let entries = fs::read_dir(&deep).unwrap().count();
        assert_eq!(entries, 1, "no temporary name left");
        drop(listener);
        assert!(!short.exists());
    }

    /// The directory lock held elsewhere: a start gives up after its bound
    /// having created nothing; a drop gives up after its bound, closes the
    /// listener and leaves a stale path that the next start removes.
    #[test]
    fn a_busy_directory_lock_is_bounded() {
        let dir = Dir::new();
        let path = dir.0.join("mev.sock");

        let held = try_lock(&dir.0).unwrap();
        let wait = Duration::from_millis(20);
        let started = Instant::now();
        assert_eq!(
            ControlListener::bind_with(&path, 0o600, wait).err(),
            Some(lock_busy())
        );
        let elapsed = started.elapsed();
        assert!(elapsed >= wait);
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        assert!(dir.names().is_empty(), "nothing created");
        drop(held);

        let listener = ControlListener::bind(&path, 0o600).unwrap();
        let ours = inode(&path);
        let held = try_lock(&dir.0).unwrap();
        let started = Instant::now();
        drop(listener);
        let elapsed = started.elapsed();
        assert!(elapsed >= DROP_LOCK_WAIT);
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        assert_eq!(inode(&path), ours, "left in place");
        assert!(!connects(&path), "and stale");
        drop(held);

        let next = ControlListener::bind(&path, 0o600).unwrap();
        assert!(connects(&path), "the stale path was replaced");
        assert_eq!(inode(&path), next.ino);
        drop(next);
        assert!(dir.names().is_empty());
    }
}
