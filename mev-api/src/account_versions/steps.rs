//! Counts what a call looks at, for the tests of its cost (design 31.2).

#[cfg(all(test, not(loom)))]
use core::sync::atomic::{AtomicU64, Ordering};

/// Does nothing and takes no room outside of tests.
#[derive(Default)]
pub(super) struct Steps {
    #[cfg(all(test, not(loom)))]
    count: AtomicU64,
}

impl Steps {
    #[inline]
    pub(super) fn count(&self) {
        #[cfg(all(test, not(loom)))]
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    /// Steps since the last call.
    #[cfg(all(test, not(loom)))]
    pub(super) fn take(&self) -> u64 {
        self.count.swap(0, Ordering::Relaxed)
    }
}
