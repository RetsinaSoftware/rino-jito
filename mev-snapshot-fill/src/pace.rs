//! What keeps the tool out of the validator's way: the lowest processor and
//! disk priority, and a limit on the bytes read per second. The unit file
//! sets the same and more; this also holds when the tool is started by hand.

use std::{
    io,
    thread::sleep,
    time::{Duration, Instant},
};

/// Gives the process the lowest processor priority and the idle class for
/// disk reads. Both can be had without privileges. The idle class only has
/// an effect under a disk scheduler that knows classes.
pub fn lower_priority() -> io::Result<()> {
    const IOPRIO_WHO_PROCESS: libc::c_int = 1;
    const IOPRIO_CLASS_IDLE: libc::c_int = 3 << 13;
    // SAFETY: integer arguments only; 0 is the calling process.
    if unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 19) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: integer arguments only; 0 is the calling thread.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_ioprio_set,
            IOPRIO_WHO_PROCESS,
            0,
            IOPRIO_CLASS_IDLE,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The longest sleep between two questions whether to stop.
const SLICE: Duration = Duration::from_millis(100);

/// A limit on the bytes read per second, and the question whether to go on.
/// Time not used is not saved up.
pub struct Pace {
    bytes_per_second: Option<u64>,
    /// When the bytes read so far are paid for.
    free_at: Instant,
    ends: Option<Box<dyn FnMut() -> bool>>,
    ended: bool,
}

impl Pace {
    /// `None`: no limit.
    pub fn new(bytes_per_second: Option<u64>) -> Self {
        Self {
            bytes_per_second,
            free_at: Instant::now(),
            ends: None,
            ended: false,
        }
    }

    /// Work ends early once `ends` has returned `true`. It is asked often.
    #[must_use]
    pub fn until(mut self, ends: impl FnMut() -> bool + 'static) -> Self {
        self.ends = Some(Box::new(ends));
        self
    }

    /// Whether to end now. Once so, always so.
    pub fn is_ended(&mut self) -> bool {
        self.ended = self.ended || self.ends.as_mut().is_some_and(|ends| ends());
        self.ended
    }

    /// Waits until the bytes of the calls before are paid for, then books
    /// `bytes`. Returns whether to go on.
    pub fn take(&mut self, bytes: usize) -> bool {
        if self.is_ended() {
            return false;
        }
        let Some(rate) = self.bytes_per_second else {
            return true;
        };
        let mut now = Instant::now();
        while let Some(wait) = self
            .free_at
            .checked_duration_since(now)
            .filter(|wait| !wait.is_zero())
        {
            sleep(wait.min(SLICE));
            if self.is_ended() {
                return false;
            }
            now = Instant::now();
        }
        #[allow(clippy::cast_precision_loss)]
        let cost = Duration::from_secs_f64(bytes as f64 / rate.max(1) as f64);
        let from = self.free_at.max(now);
        self.free_at = from.checked_add(cost).unwrap_or(from);
        true
    }
}
