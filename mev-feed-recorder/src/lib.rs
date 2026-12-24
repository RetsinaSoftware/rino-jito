//! `mev-feed-recorder`: an out-of-process MEV module that writes every
//! record of the feed to files, unchanged, and never holds up the feed.
//!
//! Built as a `cdylib` for `mev-runner --module`. The files are those of
//! [`mev_feed_file`]. How to run it is in `docs/mev/OPERATOR.md`, "Record
//! the feed".
//!
//! # Configuration
//!
//! One module argument, `--set settings=PATH`: the settings file. Without
//! it, or if anything in the file is missing, unknown or malformed,
//! `mev_create` fails and the runner exits with 4. The file has one
//! `key=value` per line; blanks around both are ignored, as are empty lines
//! and lines that begin with `#`.
//!
//! | key | value | default |
//! |---|---|---|
//! | `owners` | owner programs of the subscription, comma-separated; may be repeated | none |
//! | `accounts` | accounts of the subscription, likewise | none |
//! | `full_write_set` | `0` or `1`: subscription flag `FULL_WRITE_SET` | `0` |
//! | `want_deshred` | `0` or `1`: subscription flag `WANT_DESHRED` | `0` |
//! | `max_account_bytes` | may only lower the validator's limit | `4294967295` |
//! | `dir` | existing directory for the files | required |
//! | `max_bytes` | most bytes of all recordings in `dir` together | this or `max_secs` |
//! | `max_secs` | most seconds of this recording | this or `max_bytes` |
//! | `min_free_bytes` | bytes that always stay free on the file system of `dir` | required |
//! | `keys_file` | file with one key per line, read with `GetAccounts` besides `accounts` | none |
//! | `buffer_bytes` | memory between the feed and the disk | `536870912` |
//! | `segment_bytes` | a new file is begun at this size | `4294967296` |
//! | `stats_secs` | period of the log line; `0`: only the last one | `10` |
//!
//! One of the first four must be given: a subscription of nothing is
//! refused. A key is 64 hexadecimal digits.
//!
//! # What it does
//!
//! - [`tape`]: the callback copies the record into memory that was taken
//!   before and returns. It takes no lock, allocates nothing, waits for
//!   nothing and makes no system call.
//! - [`writer`]: a thread of its own brings full blocks to the disk.
//! - If the disk is too slow the buffer runs full. Records are then dropped
//!   and counted, and a gap entry says in the file which are missing. One
//!   sixteenth of the buffer is kept for bank events, status, losses and
//!   replies.
//! - [`fill`]: it asks for the banks and for the accounts of its key list,
//!   so that the recording holds what a replay starts from.
//! - At a limit it ends the file in order and records nothing more. It
//!   stays loaded until the session ends, so that a service manager does
//!   not start the next recording.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

pub mod fill;
pub mod settings;
pub mod stats;
pub mod tape;
#[cfg(test)]
mod tests;
pub mod writer;

use {
    crate::{
        fill::Fill,
        settings::{Settings, SettingsError},
        stats::{LOG_ERROR, LOG_INFO},
        tape::{Shared, Tape},
        writer::{Disk, Files, OpenError, Writer},
    },
    mev_api::{
        abi::{Config, Host, HostError, MevModule, Record},
        wire::{SubscribeHeader, encode_subscribe},
    },
    mev_feed_file::{BLOCK_MAX, Block, FILE_RECORDING, Header},
    std::{
        path::Path,
        sync::{Arc, atomic::Ordering, mpsc::sync_channel},
        thread::JoinHandle,
        time::{Duration, SystemTime, UNIX_EPOCH},
    },
};

/// The one subscription of a session.
const SUB_VERSION: u64 = 1;
/// Blocks made before the first record; the writer makes the others.
const FIRST_BLOCKS: u64 = 4;
/// The runner gives a module two seconds to end in all.
const DRAIN_NS: u64 = 1_200_000_000;
/// Part of that time in which a full buffer may still get room for the last
/// gaps.
const FINISH_PATIENCE: Duration = Duration::from_secs(1);

/// Why [`Recorder::with_disk`] failed.
#[derive(Debug)]
pub enum CreateError {
    /// Other module arguments than `settings=PATH`.
    Arguments,
    Settings(SettingsError),
    Open(OpenError),
    Subscribe(HostError),
    Thread(std::io::Error),
}

impl core::fmt::Display for CreateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Arguments => write!(f, "the one module argument is settings=PATH"),
            Self::Settings(error) => write!(f, "settings: {error}"),
            Self::Open(error) => write!(f, "{error}"),
            Self::Subscribe(error) => write!(f, "subscribe: {error:?}"),
            Self::Thread(error) => write!(f, "thread: {error}"),
        }
    }
}

pub(crate) fn real_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| u64::try_from(time.as_nanos()).ok())
        .unwrap_or(0)
}

/// The module. See the [crate docs](crate).
pub struct Recorder {
    host: Host,
    shared: Arc<Shared>,
    fill: Fill,
    /// Gone once the module is dropped.
    tape: Option<Tape>,
    writer: Option<JoinHandle<()>>,
}

impl Recorder {
    fn from_config(host: Host, config: Config<'_>) -> Result<Self, CreateError> {
        let mut entries = config.entries();
        let (Some(("settings", path)), None) = (entries.next(), entries.next()) else {
            return Err(CreateError::Arguments);
        };
        let settings = Settings::load(Path::new(path)).map_err(CreateError::Settings)?;
        Self::with_disk(host, &settings, Files::default())
    }

    /// Begins a recording on `disk`.
    pub fn with_disk(
        host: Host,
        settings: &Settings,
        disk: impl Disk,
    ) -> Result<Self, CreateError> {
        let subscription = subscription(settings)
            .map_err(|error| CreateError::Subscribe(HostError::Encode(error)))?;
        let real_ns = real_ns();
        let header = Header {
            file_kind: FILE_RECORDING,
            recording_id: real_ns,
            segment: 0,
            feed_version: host.feed_version(),
            shred_version: host.shred_version().unwrap_or(0),
            generation: host.generation(),
            mono_ns: host.now_ns(),
            real_ns,
            identity: *host.identity(),
            subscription: subscription.clone(),
        };
        let shared = Arc::new(Shared::default());
        let writer =
            Writer::open(disk, settings, header, Arc::clone(&shared)).map_err(CreateError::Open)?;
        host.log(
            LOG_INFO,
            &format!(
                "recorder: {} owners, {} accounts, flags {:#x}, {} keys to read, to {}",
                settings.owners.len(),
                settings.accounts.len(),
                settings.sub_flags,
                settings.keys.len(),
                writer.path().display()
            ),
        );

        let block_bytes = u64::try_from(BLOCK_MAX).unwrap_or(u64::MAX);
        let blocks = settings.buffer_bytes.div_ceil(block_bytes);
        let places = usize::try_from(blocks).unwrap_or(usize::MAX);
        let (full_in, full_out) = sync_channel(places);
        let (empty_in, empty_out) = sync_channel(places);
        for _ in 0..FIRST_BLOCKS.min(blocks) {
            shared.blocks.fetch_add(1, Ordering::Relaxed);
            shared.give_back(&empty_in, Block::new());
        }
        host.subscribe_raw(&subscription)
            .map_err(CreateError::Subscribe)?;
        let stats_secs = settings.stats_secs;
        let of_writer = host.clone();
        let thread = std::thread::Builder::new()
            .name("mevRecWriter".to_string())
            .spawn(move || writer.run(&of_writer, blocks, stats_secs, full_out, empty_in))
            .map_err(CreateError::Thread)?;
        Ok(Self {
            fill: Fill::new(settings.keys.clone(), SUB_VERSION, Arc::clone(&shared)),
            tape: Some(Tape::new(Arc::clone(&shared), places, empty_out, full_in)),
            writer: Some(thread),
            host,
            shared,
        })
    }

    pub fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }
}

fn subscription(settings: &Settings) -> Result<Vec<u8>, mev_api::wire::WireError> {
    let keys = settings
        .owners
        .len()
        .saturating_add(settings.accounts.len());
    let len = keys
        .saturating_mul(32)
        .saturating_add(SubscribeHeader::SIZE);
    let mut body = vec![0u8; len];
    let header = SubscribeHeader {
        sub_version: SUB_VERSION,
        flags: settings.sub_flags,
        max_account_bytes: settings.max_account_bytes,
        ..SubscribeHeader::ZERO
    };
    let written = encode_subscribe(&mut body, &header, &settings.owners, &settings.accounts)?;
    body.truncate(written);
    Ok(body)
}

impl MevModule for Recorder {
    fn create(host: Host, config: Config<'_>) -> Option<Self> {
        match Self::from_config(host.clone(), config) {
            Ok(recorder) => Some(recorder),
            Err(error) => {
                host.log(LOG_ERROR, &format!("recorder: not started: {error}"));
                None
            }
        }
    }

    fn on_record(&mut self, record: Record<'_>) {
        if self.shared.stopped.load(Ordering::Relaxed) {
            return;
        }
        let Some(tape) = &mut self.tape else {
            return;
        };
        let now = self.host.now_ns();
        let taken = tape.record(&record, now);
        self.fill.on_record(&record, now);
        if !taken {
            self.fill.restart(now);
        }
        self.fill.poll(&self.host, now);
        if let Some(mark) = self.fill.due_mark()
            && !tape.dropping()
            && tape.mark(&mark, now)
        {
            self.fill.mark_taken();
        }
    }
}

impl Drop for Recorder {
    /// Inside `mev_destroy`: gives the writer a bounded time to write what
    /// is in the buffer and to end the file, and joins it. If a write hangs
    /// in the kernel longer than the runner waits, the process ends there
    /// and the file is one that was cut off, which can be read.
    fn drop(&mut self) {
        let now = self.host.now_ns();
        self.shared
            .close_by_ns
            .store(now.saturating_add(DRAIN_NS), Ordering::Relaxed);
        if let Some(tape) = self.tape.take() {
            tape.finish(now, FINISH_PATIENCE);
        }
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}

mev_api::declare_mev_module!(Recorder);
mev_api::declare_mev_module_info!(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
