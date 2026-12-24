//! The writer thread: blocks from the feed thread into files, within the
//! limits of the settings.

use {
    crate::{
        settings::Settings,
        stats::{LOG_ERROR, LOG_INFO, LOG_WARN},
        tape::Shared,
    },
    mev_api::abi::{Host, monotonic_ns},
    mev_feed_file::{
        BLOCK_HEAD, Block, END_DISK_ERROR, END_MAX_BYTES, END_MAX_SECS, END_MIN_FREE, END_SESSION,
        ENTRY_END, ENTRY_HEAD, End, EntryHead, FILE_RECORDING, Header, SYNC_BYTES,
        parse_segment_name, segment_name,
    },
    std::{
        fs::{File, OpenOptions},
        io,
        os::{
            fd::AsRawFd,
            unix::{
                ffi::OsStrExt,
                fs::{FileExt, OpenOptionsExt},
            },
        },
        path::{Path, PathBuf},
        sync::{
            Arc,
            atomic::Ordering,
            mpsc::{Receiver, SyncSender, TryRecvError},
        },
        time::Duration,
    },
};

/// The writer looks for a new block this often.
const POLL: Duration = Duration::from_millis(1);
/// Between two tries after a failed write.
const RETRY: Duration = Duration::from_secs(1);
/// How long after `max_secs` a feed without a record ends the recording.
const QUIET_END_NS: u64 = 1_000_000_000;
/// Room kept for the last block, which says why the recording ended, and
/// for what the file system itself needs.
const END_BYTES: u64 = (BLOCK_HEAD + ENTRY_HEAD + 32) as u64;
const FREE_MARGIN: u64 = 64 << 10;

/// The disk, as far as the writer needs it. Tests put a slow or a full one
/// in its place.
pub trait Disk: Send + 'static {
    /// Makes a new file; an existing one is an error.
    fn create(&mut self, path: &Path) -> io::Result<()>;
    /// Writes all of `bytes` to the newest file.
    fn write_at(&mut self, bytes: &[u8], offset: u64) -> io::Result<()>;
    fn set_len(&mut self, len: u64) -> io::Result<()>;
    /// Brings the newest file to the disk.
    fn sync(&mut self) -> io::Result<()>;
    /// Bytes free to this user in `dir`.
    fn free(&mut self, dir: &Path) -> io::Result<u64>;
}

/// The real one.
#[derive(Default)]
pub struct Files {
    file: Option<File>,
}

impl Files {
    fn file(&self) -> io::Result<&File> {
        self.file
            .as_ref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }
}

impl Disk for Files {
    fn create(&mut self, path: &Path) -> io::Result<()> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        self.file = Some(file);
        Ok(())
    }

    fn write_at(&mut self, bytes: &[u8], offset: u64) -> io::Result<()> {
        self.file()?.write_all_at(bytes, offset)
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.file()?.set_len(len)
    }

    fn sync(&mut self) -> io::Result<()> {
        let file = self.file()?;
        file.sync_data()?;
        // The recording is not read here. Without this it would push what
        // others read out of the page cache. Only advice: no matter if it
        // is refused.
        // SAFETY: a plain system call on a descriptor this struct owns.
        unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
        Ok(())
    }

    fn free(&mut self, dir: &Path) -> io::Result<u64> {
        let path = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
        // SAFETY: all-zero is a valid `statvfs`.
        let mut stat: libc::statvfs = unsafe { core::mem::zeroed() };
        // SAFETY: a NUL-terminated path and a struct to write to, both
        // alive during the call.
        if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
    }
}

/// Why a recording could not be begun.
#[derive(Debug)]
pub enum OpenError {
    Io(PathBuf, io::Error),
    Full(PathBuf, &'static str),
    Header,
}

impl core::fmt::Display for OpenError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(path, error) => write!(f, "{}: {error}", path.display()),
            Self::Full(dir, limit) => {
                write!(f, "{}: {limit} is reached already", dir.display())
            }
            Self::Header => write!(f, "the subscription is too long for a header"),
        }
    }
}

struct Limits {
    dir: PathBuf,
    max_bytes: u64,
    /// On the monotonic clock.
    ends_ns: u64,
    min_free_bytes: u64,
    segment_bytes: u64,
}

pub struct Writer<D> {
    disk: D,
    limits: Limits,
    header: Header,
    shared: Arc<Shared>,
    /// The newest file: its name, whole blocks in it, and its first byte
    /// that is not on the disk yet.
    path: PathBuf,
    offset: u64,
    unsynced: u64,
    /// All recordings in the directory.
    dir_bytes: u64,
    next_block: u64,
    records: u64,
}

impl<D: Disk> Writer<D> {
    /// Begins a recording: checks the limits and makes the first segment.
    pub fn open(
        mut disk: D,
        settings: &Settings,
        mut header: Header,
        shared: Arc<Shared>,
    ) -> Result<Self, OpenError> {
        let io = |error| OpenError::Io(settings.dir.clone(), error);
        let mut dir_bytes = 0u64;
        for entry in std::fs::read_dir(&settings.dir).map_err(io)? {
            let entry = entry.map_err(io)?;
            if entry
                .file_name()
                .to_str()
                .and_then(parse_segment_name)
                .is_some()
            {
                dir_bytes = dir_bytes.saturating_add(entry.metadata().map_err(io)?.len());
            }
        }
        header.file_kind = FILE_RECORDING;
        header.segment = 0;
        let limits = Limits {
            dir: settings.dir.clone(),
            max_bytes: settings.max_bytes.unwrap_or(u64::MAX),
            ends_ns: settings.max_secs.map_or(u64::MAX, |secs| {
                header
                    .mono_ns
                    .saturating_add(secs.saturating_mul(1_000_000_000))
            }),
            min_free_bytes: settings.min_free_bytes,
            segment_bytes: settings.segment_bytes,
        };
        let path = limits.dir.join(segment_name(header.recording_id, 0));
        let bytes = header.encode().ok_or(OpenError::Header)?;
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if dir_bytes.saturating_add(len).saturating_add(END_BYTES) > limits.max_bytes {
            return Err(OpenError::Full(limits.dir, "max_bytes"));
        }
        let free = disk.free(&limits.dir).map_err(io)?;
        if free < needed(&limits, len) {
            return Err(OpenError::Full(limits.dir, "min_free_bytes"));
        }
        let new = |error| OpenError::Io(path.clone(), error);
        disk.create(&path).map_err(new)?;
        disk.write_at(&bytes, 0).map_err(new)?;
        shared.written_bytes.fetch_add(len, Ordering::Relaxed);
        Ok(Self {
            disk,
            limits,
            header,
            shared,
            path,
            offset: len,
            unsynced: len,
            dir_bytes: dir_bytes.saturating_add(len),
            next_block: 0,
            records: 0,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Runs until the session or the recording is over. Makes the blocks of
    /// the buffer first, `blocks` in all with those that exist: their
    /// memory is written to once, which takes too long for `mev_create`.
    pub fn run(
        mut self,
        host: &Host,
        blocks: u64,
        stats_secs: u64,
        full: Receiver<Block>,
        empty: SyncSender<Block>,
    ) {
        let period = stats_secs.saturating_mul(1_000_000_000);
        let mut next_line = monotonic_ns().saturating_add(period);
        let mut ended = false;
        let mut unwritten = 0u64;
        loop {
            let now = monotonic_ns();
            if period != 0 && now >= next_line {
                next_line = now.saturating_add(period);
                host.log(LOG_INFO, &self.shared.line());
            }
            let more = self.shared.blocks.load(Ordering::Relaxed) < blocks;
            if more {
                self.shared.blocks.fetch_add(1, Ordering::Relaxed);
                self.shared.give_back(&empty, Block::new());
            }
            match full.try_recv() {
                Ok(mut block) => {
                    if !ended {
                        match self.write_block(host, &mut block) {
                            Ok(true) => {}
                            Ok(false) => {
                                unwritten = unwritten.saturating_add(u64::from(block.entries()));
                            }
                            Err(limit) => {
                                ended = true;
                                self.end(host, limit, 0);
                            }
                        }
                    }
                    block.clear();
                    self.shared.queued.fetch_sub(1, Ordering::Relaxed);
                    self.shared.give_back(&empty, block);
                }
                Err(TryRecvError::Empty) => {
                    // A feed that says nothing ends the recording, too. Else
                    // the first block that begins after the end does.
                    if !ended && now >= self.limits.ends_ns.saturating_add(QUIET_END_NS) {
                        ended = true;
                        self.end(host, END_MAX_SECS, 0);
                    }
                    if !more {
                        std::thread::sleep(POLL);
                    }
                }
                Err(TryRecvError::Disconnected) => {
                    if !ended {
                        self.end(host, END_SESSION, unwritten);
                    }
                    return;
                }
            }
        }
    }

    fn past_close(&self) -> bool {
        let close_by = self.shared.close_by_ns.load(Ordering::Relaxed);
        close_by != 0 && monotonic_ns() >= close_by
    }

    /// Writes one block; tries again for as long as the disk refuses it.
    /// `Ok(false)`: the session was over before it took it. `Err`: a limit
    /// is reached and the block is not written.
    fn write_block(&mut self, host: &Host, block: &mut Block) -> Result<bool, u32> {
        if block.first_recv_ns() >= self.limits.ends_ns {
            return Err(END_MAX_SECS);
        }
        if self.past_close() {
            return Ok(false);
        }
        let records = block.records();
        let bytes = block.seal(self.next_block);
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let mut failed = false;
        loop {
            let written = self.prepare(host, len).and_then(|()| {
                self.disk
                    .write_at(bytes, self.offset)
                    .map_err(Trouble::Disk)
            });
            match written {
                Ok(()) => break,
                Err(Trouble::Limit(reason)) => return Err(reason),
                Err(Trouble::Disk(error)) => {
                    self.shared.write_errors.fetch_add(1, Ordering::Relaxed);
                    if !failed {
                        host.log(
                            LOG_WARN,
                            &format!(
                                "recorder: {}: {error}; trying again every second",
                                self.path.display()
                            ),
                        );
                        failed = true;
                    }
                    if !self.wait_to_retry() {
                        return Ok(false);
                    }
                }
            }
        }
        self.offset = self.offset.saturating_add(len);
        self.dir_bytes = self.dir_bytes.saturating_add(len);
        self.next_block = self.next_block.saturating_add(1);
        self.records = self.records.saturating_add(u64::from(records));
        self.shared.written_bytes.fetch_add(len, Ordering::Relaxed);
        self.shared
            .written_records
            .store(self.records, Ordering::Relaxed);
        self.unsynced = self.unsynced.saturating_add(len);
        if self.unsynced >= SYNC_BYTES {
            self.sync(host)?;
        }
        Ok(true)
    }

    /// `false` if the session ended meanwhile.
    fn wait_to_retry(&self) -> bool {
        let until = std::time::Instant::now().checked_add(RETRY);
        while until.is_some_and(|until| std::time::Instant::now() < until) {
            if self.past_close() {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        !self.past_close()
    }

    /// Whether `len` more bytes keep both limits of size.
    fn room(&mut self, len: u64) -> Result<(), Trouble> {
        if self.dir_bytes.saturating_add(len).saturating_add(END_BYTES) > self.limits.max_bytes {
            return Err(Trouble::Limit(END_MAX_BYTES));
        }
        let free = self.disk.free(&self.limits.dir).map_err(Trouble::Disk)?;
        if free < needed(&self.limits, len) {
            return Err(Trouble::Limit(END_MIN_FREE));
        }
        Ok(())
    }

    /// Sees to it that `len` bytes can go to `offset` of the newest file,
    /// which then has a header. May be called again after any failure.
    ///
    /// A new file is only made if its header and these `len` bytes keep the
    /// limits together.
    fn prepare(&mut self, host: &Host, len: u64) -> Result<(), Trouble> {
        let fits = self.offset.saturating_add(len) <= self.limits.segment_bytes;
        if self.offset != 0 && fits {
            return self.room(len);
        }
        // With an offset of 0 the file was made and did not get its header.
        let made = self.offset == 0;
        let mut header = self.header.clone();
        if !made {
            header.segment = header.segment.saturating_add(1);
            header.mono_ns = monotonic_ns();
            header.real_ns = crate::real_ns();
        }
        let bytes = encoded(&header)?;
        let header_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.room(header_len.saturating_add(len))?;
        if !made {
            if self.unsynced > 0 {
                self.sync(host).map_err(Trouble::Limit)?;
            }
            let path = self
                .limits
                .dir
                .join(segment_name(header.recording_id, header.segment));
            self.disk.create(&path).map_err(Trouble::Disk)?;
            self.path = path;
            self.header = header;
            self.offset = 0;
        }
        self.write_header(&bytes)
    }

    /// Gives the newest file its header.
    fn write_header(&mut self, bytes: &[u8]) -> Result<(), Trouble> {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.disk.write_at(bytes, 0).map_err(Trouble::Disk)?;
        self.offset = len;
        self.dir_bytes = self.dir_bytes.saturating_add(len);
        self.unsynced = self.unsynced.saturating_add(len);
        self.shared.written_bytes.fetch_add(len, Ordering::Relaxed);
        Ok(())
    }

    /// The last block's place. Never the start of a file: one that was made
    /// and did not get its header gets it now, if the limits allow that.
    fn prepare_end(&mut self) -> Result<(), Trouble> {
        // Cuts what a failed write may have left behind.
        self.disk.set_len(self.offset).map_err(Trouble::Disk)?;
        if self.offset == 0 {
            let bytes = encoded(&self.header)?;
            self.room(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
            self.write_header(&bytes)?;
        }
        Ok(())
    }

    fn sync(&mut self, host: &Host) -> Result<(), u32> {
        self.unsynced = 0;
        self.disk.sync().map_err(|error| {
            // What the kernel could not write is gone from its cache, so
            // writing on would leave a hole no one knows of.
            self.shared.write_errors.fetch_add(1, Ordering::Relaxed);
            host.log(
                LOG_ERROR,
                &format!("recorder: {}: sync: {error}", self.path.display()),
            );
            END_DISK_ERROR
        })
    }

    /// The last block: why, and the totals. Errors are only logged; the
    /// file is then one that was cut off.
    fn end(&mut self, host: &Host, reason: u32, unwritten: u64) {
        self.shared.stopped.store(true, Ordering::Relaxed);
        let end = End {
            reason,
            records: self.records,
            dropped: self.shared.dropped.load(Ordering::Relaxed),
            unwritten,
        };
        let head = EntryHead {
            entry_type: ENTRY_END,
            recv_ns: monotonic_ns(),
            ..EntryHead::default()
        };
        let mut block = Block::new();
        let pushed = block.push(&head, &end.encode());
        let bytes = block.seal(self.next_block);
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let written = match self.prepare_end() {
            // Room for these few bytes was kept.
            Ok(()) => self.disk.write_at(bytes, self.offset),
            Err(Trouble::Disk(error)) => Err(error),
            Err(Trouble::Limit(_)) => Err(io::Error::other("no room for the header of the file")),
        };
        match written {
            Ok(()) if pushed => {
                self.offset = self.offset.saturating_add(len);
                self.next_block = self.next_block.saturating_add(1);
                self.shared.written_bytes.fetch_add(len, Ordering::Relaxed);
            }
            Ok(()) => {}
            Err(error) => say(
                host,
                LOG_ERROR,
                &format!("recorder: {}: the end: {error}", self.path.display()),
            ),
        }
        // A session that ends has no time to wait for the disk: the kernel
        // writes the rest after this process.
        if reason != END_SESSION
            && reason != END_DISK_ERROR
            && let Err(error) = self.disk.sync()
        {
            host.log(
                LOG_ERROR,
                &format!("recorder: {}: sync: {error}", self.path.display()),
            );
        }
        let why = match reason {
            END_MAX_BYTES => "max_bytes is reached",
            END_MAX_SECS => "max_secs is reached",
            END_MIN_FREE => "min_free_bytes is reached",
            END_DISK_ERROR => "the disk failed",
            _ => "the session is over",
        };
        say(
            host,
            LOG_INFO,
            &format!(
                "recorder: ended, {why}; last file {}; not written from the buffer: {unwritten}; \
                 {}",
                self.path.display(),
                self.shared.line()
            ),
        );
    }
}

enum Trouble {
    Limit(u32),
    Disk(io::Error),
}

fn encoded(header: &Header) -> Result<Vec<u8>, Trouble> {
    header
        .encode()
        .ok_or_else(|| Trouble::Disk(io::ErrorKind::InvalidInput.into()))
}

/// To the host's log, or to stderr once the host is closed.
fn say(host: &Host, level: u32, line: &str) {
    if host.is_closed() {
        eprintln!("{line}");
    } else {
        host.log(level, line);
    }
}

fn needed(limits: &Limits, len: u64) -> u64 {
    limits
        .min_free_bytes
        .saturating_add(len)
        .saturating_add(FREE_MARGIN)
}
