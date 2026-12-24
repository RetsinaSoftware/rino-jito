//! Fault switches for exercising the runner's supervision.
//!
//! - `burn_us=N`: every callback spins for `N` microseconds before it
//!   handles its record, which slows the feed thread (and its heartbeat)
//!   without blocking it.
//! - `hang_after=N`: the first `N` callbacks are served; every later one
//!   blocks before handling its record. Only the runner's supervision
//!   (a stale heartbeat, then a bounded teardown) ends that, or a
//!   [`HangRelease`] a test holds. The hang lives in the callback alone:
//!   nothing in `mev_destroy` waits for it, and no module thread is held
//!   by it, so dropping the module never hangs.

use {
    crate::stats::Stats,
    std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    },
};

/// How often a held callback looks at its release.
const HANG_POLL: Duration = Duration::from_millis(10);

/// Ends a `hang_after` hold, now and for every later callback.
#[derive(Clone, Debug, Default)]
pub struct HangRelease(Arc<AtomicBool>);

impl HangRelease {
    pub fn release(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_released(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Debug)]
pub struct Faults {
    burn: Duration,
    hang_after: Option<u64>,
    served: u64,
    release: HangRelease,
}

impl Faults {
    pub fn new(burn_us: u64, hang_after: Option<u64>) -> Self {
        Self {
            burn: Duration::from_micros(burn_us),
            hang_after,
            served: 0,
            release: HangRelease::default(),
        }
    }

    pub fn release_handle(&self) -> HangRelease {
        self.release.clone()
    }

    /// Whether a callback may spend time in [`Faults::enter`].
    pub fn is_active(&self) -> bool {
        !self.burn.is_zero() || self.hang_after.is_some()
    }

    /// Callbacks that got past the hang.
    pub fn served(&self) -> u64 {
        self.served
    }

    /// Runs at the start of every callback.
    pub fn enter(&mut self, stats: &Stats) {
        if self.hang_after.is_some_and(|limit| self.served >= limit) && !self.release.is_released()
        {
            stats.hung.set(1);
            while !self.release.is_released() {
                std::thread::sleep(HANG_POLL);
            }
            stats.hung.set(0);
        }
        self.served = self.served.saturating_add(1);
        if !self.burn.is_zero() {
            let start = Instant::now();
            while start.elapsed() < self.burn {
                core::hint::spin_loop();
            }
        }
    }
}
