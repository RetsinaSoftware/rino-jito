//! Optional external counter control: brackets the real loops of a row with
//! `enable` / `disable` commands on the control FIFO of
//! `perf stat --control=fifo:CTL,ACK`, so that the counters cover the real
//! producers and consumer only, not set-up, prefault, floors, sorting or
//! output.
//!
//! Off and inert unless both `MEV_BENCH_PERF_CTL` and `MEV_BENCH_PERF_ACK`
//! name the two FIFOs. Supported by the `publish` and `t5` modes; for `t5`
//! `MEV_BENCH_PERF_SCOPE=mev` or `shaq` selects which queue's rounds are
//! counted.
//!
//! Sequence when selected: every thread of the row finishes its pinned
//! set-up and meets at the row's own start barrier; the barrier's leader
//! writes `enable` and waits for the acknowledgement; a second barrier then
//! releases all of them into the real loops. The main thread writes
//! `disable` and waits for the acknowledgement once every thread has been
//! joined, before any floor, sorting or formatting. The counted window is
//! therefore inclusive: release from the second barrier, the producers'
//! loops with their credit waits, the consumer, thread exit and join.
//!
//! Example (one producer, counters for the real loops only):
//!
//! ```text
//! mkfifo $D/perf/ctl $D/perf/ack
//! MEV_BENCH_PERF_CTL=$D/perf/ctl MEV_BENCH_PERF_ACK=$D/perf/ack \
//!   perf stat -D -1 --control=fifo:$D/perf/ctl,$D/perf/ack \
//!   -e cycles:u,instructions:u,r0864:u,r5c44:u -o $D/perf/publish-1-2048.stat -- \
//!   $D/target/release/mev-bench publish --producers 1 --record-bytes 2048 \
//!   --ring-bytes 16777216 --producer-cpus 6 --samples 10000000 \
//!   --consumer-cpu 7 --helper-cpu 8
//! ```
//!
//! `-D -1` starts perf with the events disabled. Add `--per-thread` or use
//! `perf record` with the same control pair for a split by role.

use {
    serde_json::{Value, json},
    std::{
        fs::{File, OpenOptions},
        io::{ErrorKind, Read, Write},
        os::{
            fd::AsRawFd,
            unix::fs::{FileTypeExt, OpenOptionsExt},
        },
        sync::{
            Barrier, BarrierWaitResult, Mutex,
            atomic::{AtomicBool, Ordering},
        },
    },
};

pub const ENV_CTL: &str = "MEV_BENCH_PERF_CTL";
pub const ENV_ACK: &str = "MEV_BENCH_PERF_ACK";
pub const ENV_SCOPE: &str = "MEV_BENCH_PERF_SCOPE";

/// How long an acknowledgement may take before the row fails.
const ACK_TIMEOUT_MS: i32 = 10_000;

/// The two FIFOs of a `perf --control=fifo:CTL,ACK` session.
pub struct PerfControl {
    ctl: File,
    ack: File,
    ctl_path: String,
    ack_path: String,
    /// `MEV_BENCH_PERF_SCOPE`, if set.
    pub scope: Option<String>,
}

impl PerfControl {
    /// `None` unless selected. Selected with only one of the two paths, or
    /// with a FIFO nobody has open on the other end, is an error.
    pub fn from_env() -> Result<Option<Self>, String> {
        let (ctl_path, ack_path) = match (std::env::var(ENV_CTL), std::env::var(ENV_ACK)) {
            (Err(_), Err(_)) => return Ok(None),
            (Ok(ctl), Ok(ack)) => (ctl, ack),
            _ => return Err(format!("{ENV_CTL} and {ENV_ACK} must be set together")),
        };
        // Non-blocking on both: a control FIFO without a reader fails here
        // (ENXIO) instead of blocking, and a missing acknowledgement is a
        // timeout instead of a hang.
        let ctl = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&ctl_path)
            .map_err(|error| format!("{ENV_CTL}={ctl_path}: {error}"))?;
        let ack = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&ack_path)
            .map_err(|error| format!("{ENV_ACK}={ack_path}: {error}"))?;
        // Checked on the opened descriptors, before any command is written:
        // a regular file or anything else in place of a FIFO is an error.
        for (file, name, path) in [(&ctl, ENV_CTL, &ctl_path), (&ack, ENV_ACK, &ack_path)] {
            let is_fifo = file
                .metadata()
                .map_err(|error| format!("{name}={path}: {error}"))?
                .file_type()
                .is_fifo();
            if !is_fifo {
                return Err(format!("{name}={path} is not a FIFO"));
            }
        }
        Ok(Some(Self {
            ctl,
            ack,
            ctl_path,
            ack_path,
            scope: std::env::var(ENV_SCOPE).ok(),
        }))
    }

    /// Sends one command and waits for exactly one acknowledgement.
    fn command(&self, word: &str) -> Result<(), String> {
        (&self.ctl)
            .write_all(format!("{word}\n").as_bytes())
            .map_err(|error| format!("perf control: write {word}: {error}"))?;
        let mut got: Vec<u8> = Vec::new();
        loop {
            let mut poll = libc::pollfd {
                fd: self.ack.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `poll` is one valid pollfd.
            let ready = unsafe { libc::poll(&raw mut poll, 1, ACK_TIMEOUT_MS) };
            if ready == 0 {
                return Err(format!(
                    "perf control: no acknowledgement of {word} within {ACK_TIMEOUT_MS} ms"
                ));
            }
            if ready < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("perf control: poll: {error}"));
            }
            let mut chunk = [0u8; 16];
            match (&self.ack).read(&mut chunk) {
                Ok(0) => {
                    return Err(format!(
                        "perf control: acknowledgement FIFO closed after {word}"
                    ));
                }
                Ok(read) => {
                    // perf terminates its acknowledgement with a NUL byte;
                    // NULs carry nothing.
                    got.extend(chunk.iter().take(read).filter(|byte| **byte != 0));
                }
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
                {
                    continue;
                }
                Err(error) => return Err(format!("perf control: read: {error}")),
            }
            if got.contains(&b'\n') {
                break;
            }
            if got.len() > 64 {
                break;
            }
        }
        if got != b"ack\n" {
            return Err(format!(
                "perf control: unexpected reply to {word}: {:?}",
                String::from_utf8_lossy(&got)
            ));
        }
        Ok(())
    }

    fn json(&self) -> Value {
        json!({
            "ctl": self.ctl_path,
            "ack": self.ack_path,
            "scope": self.scope,
        })
    }
}

/// The bracket around one row's real loops. Without a [`PerfControl`] every
/// method returns at once and nothing is added to the row's start-up.
pub struct Bracket<'a> {
    perf: Option<&'a PerfControl>,
    go: Barrier,
    failed: AtomicBool,
    enabled: AtomicBool,
    disabled: AtomicBool,
    error: Mutex<Option<String>>,
}

impl<'a> Bracket<'a> {
    /// `parties` is the number of threads that meet at the row's start
    /// barrier.
    pub fn new(perf: Option<&'a PerfControl>, parties: usize) -> Self {
        Self {
            perf,
            go: Barrier::new(parties),
            failed: AtomicBool::new(false),
            enabled: AtomicBool::new(false),
            disabled: AtomicBool::new(false),
            error: Mutex::new(None),
        }
    }

    /// Called by every thread right after the row's start barrier, with that
    /// barrier's result. Returns `false` if the counters could not be
    /// enabled; the row must then abort. Every party always reaches the
    /// second barrier, so a failure cannot leave a thread waiting.
    pub fn pass(&self, released: BarrierWaitResult) -> bool {
        let Some(perf) = self.perf else {
            return true;
        };
        if released.is_leader() {
            match perf.command("enable") {
                Ok(()) => self.enabled.store(true, Ordering::SeqCst),
                Err(error) => {
                    self.failed.store(true, Ordering::SeqCst);
                    if let Ok(mut slot) = self.error.lock() {
                        *slot = Some(error);
                    }
                }
            }
        }
        self.go.wait();
        !self.failed.load(Ordering::SeqCst)
    }

    /// Called by the main thread once every thread of the row has been
    /// joined, before anything else: disables the counters if they were
    /// enabled and reports any control failure.
    pub fn finish(&self) -> Result<(), String> {
        let Some(perf) = self.perf else {
            return Ok(());
        };
        let disabled = if self.enabled.load(Ordering::SeqCst) {
            let result = perf.command("disable");
            self.disabled.store(result.is_ok(), Ordering::SeqCst);
            result
        } else {
            Ok(())
        };
        if let Some(error) = self.error.lock().ok().and_then(|mut slot| slot.take()) {
            return Err(error);
        }
        disabled
    }

    /// What the bracket did; `None` when no control was selected.
    pub fn json(&self) -> Option<Value> {
        let perf = self.perf?;
        Some(json!({
            "control": perf.json(),
            "enabled_and_acknowledged": self.enabled.load(Ordering::SeqCst),
            "disabled_and_acknowledged": self.disabled.load(Ordering::SeqCst),
            "window": "from the second start barrier (after every thread's pinned set-up) to \
                       the join of the last thread: the real producer loops with their credit \
                       waits, the consumer, thread exit and join. Floors, sorting and output \
                       are outside it",
        }))
    }
}
