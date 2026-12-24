//! Park and wake (design 4.3).
//!
//! One direction has a futex word (`wake_seq`) written by the producer side
//! and a `parked` word written by the consumer side. The feed direction uses
//! `feed_wake_seq` (V) and `feed_parked` (R); the inject direction mirrors it
//! with `inject_wake_seq` (R) and `inject_parked` (V).
//!
//! Consumer: snapshot the wake word, set `parked`, re-check for work, wait on
//! the snapshot with a timeout, clear `parked`. Producer, after its `SeqCst`
//! head store: if `parked` is set, change the wake word and wake. Because the
//! word changes before the wake, a consumer that has not slept yet gets
//! `EAGAIN`.
//!
//! Direct wakes are limited by a private per-thread token bucket. When it is
//! empty the producer sets a private pending flag instead of making the
//! system call and a helper (on `mevStatus`) performs the wake, so an armed
//! waiter is always notified. Deferrals are counted for the abuse threshold.
//!
//! A notification of the feed word wakes every waiter, so that a runner of a
//! replaced session still asleep on it cannot absorb the wake of the current
//! one. In the feed direction direct wakes that woke nobody are counted too
//! ([`DeferredWake::for_feed`]) and judged by [`FeedWakeMonitor`].
//!
//! The functions are generic over the word capabilities so the same code runs
//! over mapped memory, over heap words with the real futex, and in the loom
//! model.

use crate::{
    access::{Load32, Store32},
    sync::{AtomicBool, AtomicU64, Ordering},
};

/// Upper bound of one park, so the heartbeat keeps moving.
pub const PARK_TIMEOUT_CAP_NS: u64 = 500_000_000;
/// Token-bucket burst of direct wakes per producer thread.
pub const WAKE_BURST: u32 = 64;
/// One token per this interval: 64 per millisecond.
pub const WAKE_REFILL_INTERVAL_NS: u64 = 15_625;
/// More deferred wakes than this in one window detaches the session. Like
/// [`DIRECT_ZERO_WAKE_LIMIT`], enforced to within the number of threads
/// publishing at a window boundary (design 23.6).
pub const DEFERRED_WAKE_LIMIT: u64 = 10_000;
/// Window of the deferred-wake limit.
pub const DEFERRED_WAKE_WINDOW_NS: u64 = 1_000_000_000;
/// More direct feed wakes that woke nobody than this in one window detaches
/// the session.
pub const DIRECT_ZERO_WAKE_LIMIT: u64 = 10_000;
/// Window of that limit. Windows are aligned to multiples of this on the
/// producers' monotonic clock.
pub const DIRECT_ZERO_WAKE_WINDOW_NS: u64 = 1_000_000_000;
/// A run of at least this many consecutive direct wakes that woke nobody
/// detaches the session once it has lasted [`DIRECT_ZERO_RUN_NS`].
pub const DIRECT_ZERO_RUN_MIN: u64 = 64;
/// How long such a run must have been observed.
pub const DIRECT_ZERO_RUN_NS: u64 = 100_000_000;

/// The packed rate word is `window << RATE_COUNT_BITS | count`. Any `u64`
/// nanosecond timestamp gives a window number below `2^35`.
const RATE_COUNT_BITS: u32 = 16;
const RATE_COUNT_MASK: u64 = 0xFFFF;
const _: () = assert!(DIRECT_ZERO_WAKE_LIMIT < RATE_COUNT_MASK);
const _: () = assert!(DEFERRED_WAKE_LIMIT < RATE_COUNT_MASK);

/// Adds one to the count of `window` in the packed `rate` word. A count
/// above `limit` is final: nothing changes the word again. A caller whose
/// window is older than the stored one counts into the stored one, so the
/// window never goes back.
///
/// Boundary tolerance (design 23.6). `window` comes from the publication
/// timestamp the producer already holds, and no clock is read here. A
/// producer stamped in the previous window can arrive after another thread
/// has opened the next one, and its event is then booked in the newer
/// window. Each publishing thread carries at most one such event across a
/// boundary. Both rate limits (deferred wakes and direct wakes that woke
/// nobody) are therefore enforced to within the number of threads
/// publishing at a window boundary. 10,001 in the earlier window can
/// escape, and 10,000 in the later window can latch.
fn count_in_window(rate: &AtomicU64, window: u64, limit: u64) {
    let mut state = rate.load(Ordering::SeqCst);
    while state & RATE_COUNT_MASK <= limit {
        let next = if window > state.wrapping_shr(RATE_COUNT_BITS) {
            window.wrapping_shl(RATE_COUNT_BITS) | 1
        } else {
            // The count is at most the limit, so this stays inside its
            // bits.
            state.saturating_add(1)
        };
        match rate.compare_exchange_weak(state, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return,
            Err(current) => state = current,
        }
    }
}

/// How a futex wait ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitOutcome {
    /// Returned 0: woken by a `FUTEX_WAKE`, or spuriously.
    Woken,
    /// `EAGAIN`: the word no longer held the expected value.
    Mismatch,
    /// `ETIMEDOUT`.
    TimedOut,
    /// `EINTR`.
    Interrupted,
    /// Any other errno.
    Error(i32),
}

/// Waiter capability on a futex word: load it and sleep on it.
pub trait WaitWord {
    /// `SeqCst` load of the word.
    fn snapshot(&self) -> u32;

    /// Sleeps while the word equals `expected`, for at most `timeout_ns`.
    fn wait(&self, expected: u32, timeout_ns: u64) -> WaitOutcome;
}

/// Waker capability on a futex word the caller's side owns.
pub trait WakeWord {
    /// `SeqCst` wrapping increment of the word.
    fn bump(&self);

    /// Wakes up to `count` waiters; returns how many the kernel woke.
    fn wake(&self, count: u32) -> Result<u32, i32>;

    /// The wake that announces new work: one waiter, unless the word may
    /// have stale waiters beside the intended one and overrides this to wake
    /// them all.
    fn notify(&self) -> Result<u32, i32> {
        self.wake(1)
    }
}

impl<T: WaitWord + ?Sized> WaitWord for &T {
    fn snapshot(&self) -> u32 {
        (**self).snapshot()
    }

    fn wait(&self, expected: u32, timeout_ns: u64) -> WaitOutcome {
        (**self).wait(expected, timeout_ns)
    }
}

impl<T: WakeWord + ?Sized> WakeWord for &T {
    fn bump(&self) {
        (**self).bump()
    }

    fn wake(&self, count: u32) -> Result<u32, i32> {
        (**self).wake(count)
    }

    fn notify(&self) -> Result<u32, i32> {
        (**self).notify()
    }
}

/// Result of one [`park`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParkOutcome {
    /// Work (or detach) was seen after arming; no system call was made.
    Ready,
    /// The thread waited; the caller re-checks its predicate and loops.
    Waited(WaitOutcome),
}

/// One arm-check-wait round of the consumer. `ready` must return `true` when
/// any ring is non-empty or the session is detached. The caller runs this in
/// its predicate loop and handles every outcome by re-checking.
///
/// The wait is capped at [`PARK_TIMEOUT_CAP_NS`].
pub fn park<W: WaitWord, P: Store32>(
    wake: &W,
    parked: &P,
    timeout_ns: u64,
    ready: impl FnOnce() -> bool,
) -> ParkOutcome {
    let seq = wake.snapshot();
    parked.store_seq_cst(1);
    if ready() {
        parked.store_seq_cst(0);
        return ParkOutcome::Ready;
    }
    let outcome = wake.wait(seq, timeout_ns.min(PARK_TIMEOUT_CAP_NS));
    parked.store_seq_cst(0);
    ParkOutcome::Waited(outcome)
}

/// Private per-thread budget of direct wakes: burst [`WAKE_BURST`], refilled
/// at one token per [`WAKE_REFILL_INTERVAL_NS`]. Time is supplied by the
/// caller (the publish timestamp), so no clock is read here.
#[derive(Clone, Copy, Debug)]
pub struct TokenBucket {
    tokens: u32,
    last_ns: u64,
}

impl TokenBucket {
    /// A full bucket.
    pub fn new(now_ns: u64) -> Self {
        Self {
            tokens: WAKE_BURST,
            last_ns: now_ns,
        }
    }

    /// An empty bucket.
    pub fn exhausted(now_ns: u64) -> Self {
        Self {
            tokens: 0,
            last_ns: now_ns,
        }
    }

    /// Tokens available without refilling.
    pub fn tokens(&self) -> u32 {
        self.tokens
    }

    /// Takes one token if available. A clock that goes backwards refills
    /// nothing.
    pub fn take(&mut self, now_ns: u64) -> bool {
        let elapsed = now_ns.saturating_sub(self.last_ns);
        let earned = elapsed.checked_div(WAKE_REFILL_INTERVAL_NS).unwrap_or(0);
        if earned > 0 {
            let total = u64::from(self.tokens).saturating_add(earned);
            match u32::try_from(total) {
                Ok(total) if total < WAKE_BURST => {
                    self.tokens = total;
                    self.last_ns = self
                        .last_ns
                        .saturating_add(earned.saturating_mul(WAKE_REFILL_INTERVAL_NS));
                }
                _ => {
                    self.tokens = WAKE_BURST;
                    self.last_ns = now_ns;
                }
            }
        }
        match self.tokens.checked_sub(1) {
            Some(left) => {
                self.tokens = left;
                true
            }
            None => false,
        }
    }
}

/// Validator-private state shared by the producer threads of one direction
/// and the helper that performs deferred wakes.
pub struct DeferredWake {
    pending: AtomicBool,
    deferred: AtomicU64,
    /// Session whose direct feed wakes are accounted; 0 accounts none.
    generation: u64,
    /// Direct wakes that woke nobody. Never reset.
    direct_zeros: AtomicU64,
    /// `direct_zeros` as of the latest wake that woke someone.
    hit_mark: AtomicU64,
    /// Count of `direct_zeros` in one window, packed with the window number.
    /// A count above the limit is final.
    zero_rate: AtomicU64,
    /// Start of this session's deferred-wake windows on the producers'
    /// clock ([`DeferredWake::start`]); 0 until then.
    epoch_ns: AtomicU64,
    /// Count of deferred wakes in one of those windows, packed with the
    /// window number. A count above the limit is final. Only kept for a
    /// session (`generation != 0`).
    deferred_rate: AtomicU64,
}

impl DeferredWake {
    /// State without direct-wake accounting.
    pub fn new() -> Self {
        Self::for_feed(0)
    }

    /// State of the feed direction of session `generation`, shared by all its
    /// producer threads and the helper. [`wake_after_publish`] and
    /// [`DeferredWake::service`] do the accounting; the caller does not count
    /// the returned actions. Generation 0 is the same as
    /// [`DeferredWake::new`].
    pub fn for_feed(generation: u64) -> Self {
        Self {
            pending: AtomicBool::new(false),
            deferred: AtomicU64::new(0),
            generation,
            direct_zeros: AtomicU64::new(0),
            hit_mark: AtomicU64::new(0),
            zero_rate: AtomicU64::new(0),
            epoch_ns: AtomicU64::new(0),
            deferred_rate: AtomicU64::new(0),
        }
    }

    /// Starts the session's deferred-wake windows at `epoch_ns` of the
    /// producers' clock: the consecutive [`DEFERRED_WAKE_WINDOW_NS`]
    /// windows the limit is judged in are counted from here (design 23.6).
    /// Called once by the thread that makes the session current, before
    /// any producer can reach this state; a wake deferred with an earlier
    /// timestamp counts into the first window. Without it the windows are
    /// counted from 0 of that clock.
    pub fn start(&self, epoch_ns: u64) {
        self.epoch_ns.store(epoch_ns, Ordering::SeqCst);
    }

    /// More than [`DEFERRED_WAKE_LIMIT`] wakes were deferred in one window
    /// of this session. Latched by the producers: it stays true however
    /// late it is read. Always false without a session.
    pub fn deferred_rate_exceeded(&self) -> bool {
        self.deferred_rate.load(Ordering::SeqCst) & RATE_COUNT_MASK > DEFERRED_WAKE_LIMIT
    }

    /// The session whose direct feed wakes are accounted, if any.
    pub fn generation(&self) -> Option<u64> {
        (self.generation != 0).then_some(self.generation)
    }

    /// Total direct wakes so far that woke nobody.
    pub fn direct_zero_wakes(&self) -> u64 {
        self.direct_zeros.load(Ordering::SeqCst)
    }

    /// Accounts one successful direct wake made at `now_ns`.
    fn record_direct(&self, woken: u32, now_ns: u64) {
        if woken > 0 {
            self.end_zero_run();
        } else if self.generation != 0 {
            self.direct_zeros.fetch_add(1, Ordering::SeqCst);
            // Windows aligned to the producers' clock, as before.
            let window = now_ns.checked_div(DIRECT_ZERO_WAKE_WINDOW_NS).unwrap_or(0);
            count_in_window(&self.zero_rate, window, DIRECT_ZERO_WAKE_LIMIT);
        }
    }

    /// A wake woke someone: the zeros counted so far no longer form a run.
    fn end_zero_run(&self) {
        if self.generation != 0 {
            // Concurrent callers can arrive with older totals; the mark only
            // moves forward.
            self.hit_mark
                .fetch_max(self.direct_zeros.load(Ordering::SeqCst), Ordering::SeqCst);
        }
    }

    fn zero_rate_exceeded(&self) -> bool {
        self.zero_rate.load(Ordering::SeqCst) & RATE_COUNT_MASK > DIRECT_ZERO_WAKE_LIMIT
    }

    /// Records one wake the producer could not afford at `now_ns` and
    /// leaves it to the helper. For a session it is also counted in the
    /// session's window of `now_ns` (see [`DeferredWake::start`]), so the
    /// limit does not depend on when the helper looks.
    fn defer(&self, now_ns: u64) {
        self.deferred.fetch_add(1, Ordering::Relaxed);
        if self.generation != 0 {
            let window = now_ns
                .saturating_sub(self.epoch_ns.load(Ordering::Relaxed))
                .checked_div(DEFERRED_WAKE_WINDOW_NS)
                .unwrap_or(0);
            count_in_window(&self.deferred_rate, window, DEFERRED_WAKE_LIMIT);
        }
        self.pending.store(true, Ordering::SeqCst);
    }

    /// Total wakes deferred so far.
    pub fn deferred(&self) -> u64 {
        self.deferred.load(Ordering::Relaxed)
    }

    /// Helper tick: performs the pending wake, if any. A flag set after this
    /// tick took it is seen by the next tick.
    pub fn service<K: WakeWord>(&self, wake: &K) -> ServiceAction {
        if !self.pending.load(Ordering::SeqCst) || !self.pending.swap(false, Ordering::SeqCst) {
            return ServiceAction::Idle;
        }
        wake.bump();
        match wake.notify() {
            Ok(woken) => {
                // A helper wake that woke nobody is not a direct zero.
                if woken > 0 {
                    self.end_zero_run();
                }
                ServiceAction::Woke { woken }
            }
            Err(errno) => ServiceAction::Failed(errno),
        }
    }
}

/// What the producer did about a possibly parked consumer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeAction {
    /// `parked` was clear: one load, nothing else.
    NotParked,
    /// The wake word was changed and `FUTEX_WAKE` woke `woken` waiters
    /// (0 when the consumer had not slept yet and gets `EAGAIN` instead).
    Direct { woken: u32 },
    /// The wake word was changed but `FUTEX_WAKE` failed with this errno.
    Failed(i32),
    /// The bucket was empty: the wake was left to the helper.
    Deferred,
}

/// What a helper tick did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceAction {
    Idle,
    Woke { woken: u32 },
    Failed(i32),
}

/// Producer side, called after the `SeqCst` head store. `now_ns` is the
/// caller's monotonic timestamp.
pub fn wake_after_publish<K: WakeWord, P: Load32>(
    wake: &K,
    parked: &P,
    bucket: &mut TokenBucket,
    deferred: &DeferredWake,
    now_ns: u64,
) -> WakeAction {
    if parked.load_seq_cst() == 0 {
        return WakeAction::NotParked;
    }
    if !bucket.take(now_ns) {
        deferred.defer(now_ns);
        return WakeAction::Deferred;
    }
    wake.bump();
    match wake.notify() {
        Ok(woken) => {
            deferred.record_direct(woken, now_ns);
            WakeAction::Direct { woken }
        }
        Err(errno) => WakeAction::Failed(errno),
    }
}

/// Helper-private detector of the deferred-wake abuse threshold: more than
/// [`DEFERRED_WAKE_LIMIT`] deferrals inside one [`DEFERRED_WAKE_WINDOW_NS`]
/// window (windows are consecutive, not sliding).
///
/// For a session ([`DeferredWake::for_feed`]) the windows are the
/// session's own, counted by the producers from its start
/// ([`DeferredWake::start`]) and latched there
/// ([`DeferredWake::deferred_rate_exceeded`]): the answer does not depend
/// on when this monitor was created or how often it looks, and it stays
/// true once a window went over the limit. For any other state the windows
/// are this monitor's, from its creation, as before.
#[derive(Clone, Copy, Debug)]
pub struct AbuseMonitor {
    window_start_ns: u64,
    base: u64,
}

impl AbuseMonitor {
    pub fn new(now_ns: u64, deferred: &DeferredWake) -> Self {
        Self {
            window_start_ns: now_ns,
            base: deferred.deferred(),
        }
    }

    /// Returns `true` when the session should be detached.
    pub fn observe(&mut self, deferred: &DeferredWake, now_ns: u64) -> bool {
        if deferred.generation != 0 {
            return deferred.deferred_rate_exceeded();
        }
        let total = deferred.deferred();
        let exceeded = total.wrapping_sub(self.base) > DEFERRED_WAKE_LIMIT;
        if now_ns.saturating_sub(self.window_start_ns) >= DEFERRED_WAKE_WINDOW_NS {
            self.window_start_ns = now_ns;
            self.base = total;
        }
        exceeded
    }
}

/// Helper-private detector of a consumer that looks parked but is never there
/// to be woken. The session should be detached on either of:
///
/// - rate: more than [`DIRECT_ZERO_WAKE_LIMIT`] direct wakes that woke nobody
///   in one [`DIRECT_ZERO_WAKE_WINDOW_NS`] window. The producers latch this,
///   so a late observation still sees it, and nothing resets it.
/// - duration: a run of at least [`DIRECT_ZERO_RUN_MIN`] such wakes that has
///   lasted [`DIRECT_ZERO_RUN_NS`], measured from the first observation of the
///   run. A wake that woke someone, an observation of a clear `parked` word
///   and a new session each end the run.
#[derive(Clone, Copy, Debug)]
pub struct FeedWakeMonitor {
    generation: u64,
    /// Zeros up to here were followed by an observation of a clear `parked`.
    cut: u64,
    /// The hit mark of the previous observation.
    mark: u64,
    run_since_ns: Option<u64>,
}

impl FeedWakeMonitor {
    /// A monitor for the session of `wake`. Wakes counted before the first
    /// [`FeedWakeMonitor::observe`] are judged by it; the run's clock starts
    /// there, not at `now_ns`.
    pub fn new(wake: &DeferredWake, _now_ns: u64) -> Self {
        Self::fresh(wake.generation)
    }

    fn fresh(generation: u64) -> Self {
        Self {
            generation,
            cut: 0,
            mark: 0,
            run_since_ns: None,
        }
    }

    /// Samples the session that owns `wake` and `parked`. Returns that
    /// session's generation when it should be detached. A `wake` of another
    /// generation than the previous call's starts over.
    pub fn observe<P: Load32>(
        &mut self,
        wake: &DeferredWake,
        parked: &P,
        now_ns: u64,
    ) -> Option<u64> {
        if wake.generation != self.generation {
            *self = Self::fresh(wake.generation);
        }
        let generation = wake.generation()?;
        // `parked` before the total: if it is clear, the cut below covers
        // every wake counted by the time it was seen.
        let unparked = parked.load_seq_cst() == 0;
        // Total before mark: a hit that lands in between can only shorten
        // the run.
        let total = wake.direct_zero_wakes();
        let mark = wake.hit_mark.load(Ordering::SeqCst);
        if mark != self.mark {
            self.mark = mark;
            self.run_since_ns = None;
        }
        if unparked {
            self.cut = total;
        }
        let run = total.saturating_sub(self.cut.max(mark));
        let stuck = if run == 0 {
            self.run_since_ns = None;
            false
        } else {
            let since = *self.run_since_ns.get_or_insert(now_ns);
            run >= DIRECT_ZERO_RUN_MIN && now_ns.saturating_sub(since) >= DIRECT_ZERO_RUN_NS
        };
        (stuck || wake.zero_rate_exceeded()).then_some(generation)
    }
}

#[cfg(all(target_os = "linux", not(loom)))]
mod heap {
    use {
        super::{WaitOutcome, WaitWord, WakeWord},
        crate::futex,
        core::sync::atomic::{AtomicU32, Ordering},
        std::sync::Arc,
    };

    /// Waker half of a heap-backed futex word.
    #[derive(Clone)]
    pub struct HeapWakeWord(Arc<AtomicU32>);

    /// Waiter half of a heap-backed futex word.
    #[derive(Clone)]
    pub struct HeapWaitWord(Arc<AtomicU32>);

    /// Allocates a heap-backed futex word and splits it by capability.
    pub fn heap_futex() -> (HeapWakeWord, HeapWaitWord) {
        let word = Arc::new(AtomicU32::new(0));
        (HeapWakeWord(Arc::clone(&word)), HeapWaitWord(word))
    }

    impl WakeWord for HeapWakeWord {
        fn bump(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn wake(&self, count: u32) -> Result<u32, i32> {
            // SAFETY: the pointer comes from a live `AtomicU32` that the `Arc`
            // keeps allocated for the duration of the call.
            unsafe { futex::wake(self.0.as_ptr().cast_const(), count) }
        }
    }

    impl WaitWord for HeapWaitWord {
        fn snapshot(&self) -> u32 {
            self.0.load(Ordering::SeqCst)
        }

        fn wait(&self, expected: u32, timeout_ns: u64) -> WaitOutcome {
            // SAFETY: the pointer comes from a live `AtomicU32` that the `Arc`
            // keeps allocated for the duration of the call.
            unsafe { futex::wait(self.0.as_ptr().cast_const(), expected, timeout_ns) }
        }
    }
}

#[cfg(all(target_os = "linux", not(loom)))]
pub use heap::{HeapWaitWord, HeapWakeWord, heap_futex};

#[cfg(all(test, not(loom)))]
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
        crate::access::{HeapLoad32, Load64, Store64, heap_cell32, heap_cell64},
        std::{
            cell::Cell,
            thread,
            time::{Duration, Instant},
        },
    };

    #[derive(Default)]
    struct FakeWake {
        bumps: Cell<u32>,
        wakes: Cell<u32>,
        woken: u32,
        fail: Option<i32>,
    }

    impl WakeWord for FakeWake {
        fn bump(&self) {
            self.bumps.set(self.bumps.get() + 1);
        }

        fn wake(&self, count: u32) -> Result<u32, i32> {
            assert_eq!(count, 1);
            self.wakes.set(self.wakes.get() + 1);
            match self.fail {
                Some(errno) => Err(errno),
                None => Ok(self.woken),
            }
        }
    }

    /// Makes `count` direct wakes at `now_ns`, each waking `woken` waiters.
    fn direct_wakes(state: &DeferredWake, woken: u32, count: u64, now_ns: u64) {
        let wake = FakeWake {
            woken,
            ..FakeWake::default()
        };
        let (_parked_store, parked) = heap_cell32(1);
        for _ in 0..count {
            let mut bucket = TokenBucket::new(now_ns);
            assert_eq!(
                wake_after_publish(&wake, &parked, &mut bucket, state, now_ns),
                WakeAction::Direct { woken }
            );
        }
    }

    struct FakeWait {
        word: u32,
        parked: HeapLoad32,
        outcome: WaitOutcome,
        calls: Cell<u32>,
        last: Cell<(u32, u64, u32)>,
    }

    impl WaitWord for FakeWait {
        fn snapshot(&self) -> u32 {
            self.word
        }

        fn wait(&self, expected: u32, timeout_ns: u64) -> WaitOutcome {
            self.calls.set(self.calls.get() + 1);
            self.last
                .set((expected, timeout_ns, self.parked.load_seq_cst()));
            self.outcome
        }
    }

    #[test]
    fn token_bucket_burst_and_refill() {
        let mut bucket = TokenBucket::new(1_000);
        for _ in 0..WAKE_BURST {
            assert!(bucket.take(1_000));
        }
        assert!(!bucket.take(1_000));
        assert!(!bucket.take(1_000 + WAKE_REFILL_INTERVAL_NS - 1));
        assert!(bucket.take(1_000 + WAKE_REFILL_INTERVAL_NS));
        assert!(!bucket.take(1_000 + WAKE_REFILL_INTERVAL_NS));

        // Credit below one token is kept, not discarded.
        let mut bucket = TokenBucket::exhausted(0);
        assert!(!bucket.take(10_000));
        assert!(bucket.take(20_000));
        assert!(!bucket.take(31_249));
        assert!(bucket.take(31_250));

        // One millisecond refills exactly the burst.
        let mut bucket = TokenBucket::exhausted(0);
        let taken = (0..200).filter(|_| bucket.take(1_000_000)).count();
        assert_eq!(taken, 64);

        // A long idle period never yields more than the burst.
        let mut bucket = TokenBucket::exhausted(0);
        let taken = (0..200).filter(|_| bucket.take(u64::MAX)).count();
        assert_eq!(taken, 64);

        // A clock that goes backwards refills nothing.
        let mut bucket = TokenBucket::exhausted(5_000_000);
        assert!(!bucket.take(0));
        assert_eq!(bucket.tokens(), 0);
    }

    #[test]
    fn unparked_consumer_costs_one_load() {
        let wake = FakeWake::default();
        let (_parked_store, parked) = heap_cell32(0);
        let deferred = DeferredWake::new();
        let mut bucket = TokenBucket::new(0);
        for _ in 0..1_000 {
            assert_eq!(
                wake_after_publish(&wake, &parked, &mut bucket, &deferred, 0),
                WakeAction::NotParked
            );
        }
        assert_eq!(wake.bumps.get(), 0);
        assert_eq!(wake.wakes.get(), 0);
        assert_eq!(bucket.tokens(), WAKE_BURST);
        assert_eq!(deferred.deferred(), 0);
    }

    #[test]
    fn stuck_parked_flag_is_rate_limited_and_deferred() {
        let wake = FakeWake::default();
        let (_parked_store, parked) = heap_cell32(1);
        let deferred = DeferredWake::new();
        let mut bucket = TokenBucket::new(0);
        let mut direct = 0;
        let mut later = 0;
        for _ in 0..1_000 {
            match wake_after_publish(&wake, &parked, &mut bucket, &deferred, 0) {
                WakeAction::Direct { woken: 0 } => direct += 1,
                WakeAction::Deferred => later += 1,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!((direct, later), (64, 936));
        assert_eq!(wake.bumps.get(), 64);
        assert_eq!(wake.wakes.get(), 64);
        assert_eq!(deferred.deferred(), 936);

        // One millisecond later exactly one more burst is allowed.
        for _ in 0..1_000 {
            wake_after_publish(&wake, &parked, &mut bucket, &deferred, 1_000_000);
        }
        assert_eq!(wake.wakes.get(), 128);
        assert_eq!(deferred.deferred(), 936 + 936);

        // However many were deferred, the helper makes one wake per tick.
        assert_eq!(deferred.service(&wake), ServiceAction::Woke { woken: 0 });
        assert_eq!(deferred.service(&wake), ServiceAction::Idle);
        assert_eq!(wake.wakes.get(), 129);
        assert_eq!(wake.bumps.get(), 129);
    }

    #[test]
    fn helper_sees_a_flag_set_after_it_took_the_previous_one() {
        let wake = FakeWake::default();
        let (_parked_store, parked) = heap_cell32(1);
        let deferred = DeferredWake::new();
        let mut bucket = TokenBucket::exhausted(0);
        assert_eq!(deferred.service(&wake), ServiceAction::Idle);
        assert_eq!(
            wake_after_publish(&wake, &parked, &mut bucket, &deferred, 0),
            WakeAction::Deferred
        );
        assert_eq!(deferred.service(&wake), ServiceAction::Woke { woken: 0 });
        assert_eq!(
            wake_after_publish(&wake, &parked, &mut bucket, &deferred, 0),
            WakeAction::Deferred
        );
        assert_eq!(deferred.service(&wake), ServiceAction::Woke { woken: 0 });
        assert_eq!(deferred.service(&wake), ServiceAction::Idle);
        assert_eq!(wake.bumps.get(), 2);
    }

    #[test]
    fn wake_errors_are_reported() {
        let wake = FakeWake {
            fail: Some(libc::EFAULT),
            ..FakeWake::default()
        };
        let (_parked_store, parked) = heap_cell32(1);
        let deferred = DeferredWake::new();
        let mut bucket = TokenBucket::new(0);
        assert_eq!(
            wake_after_publish(&wake, &parked, &mut bucket, &deferred, 0),
            WakeAction::Failed(libc::EFAULT)
        );
        let mut bucket = TokenBucket::exhausted(0);
        wake_after_publish(&wake, &parked, &mut bucket, &deferred, 0);
        assert_eq!(deferred.service(&wake), ServiceAction::Failed(libc::EFAULT));
    }

    #[test]
    fn abuse_threshold_is_more_than_ten_thousand_per_window() {
        let wake = FakeWake::default();
        let (_parked_store, parked) = heap_cell32(1);
        let deferred = DeferredWake::new();
        let mut bucket = TokenBucket::exhausted(0);
        let mut monitor = AbuseMonitor::new(0, &deferred);
        for _ in 0..DEFERRED_WAKE_LIMIT {
            wake_after_publish(&wake, &parked, &mut bucket, &deferred, 0);
        }
        assert!(!monitor.observe(&deferred, 500_000_000));
        wake_after_publish(&wake, &parked, &mut bucket, &deferred, 0);
        assert!(monitor.observe(&deferred, 600_000_000));

        // The window that ends is still judged, then a new one starts.
        assert!(monitor.observe(&deferred, DEFERRED_WAKE_WINDOW_NS));
        assert!(!monitor.observe(&deferred, DEFERRED_WAKE_WINDOW_NS + 1));
        for _ in 0..DEFERRED_WAKE_LIMIT {
            wake_after_publish(&wake, &parked, &mut bucket, &deferred, 0);
        }
        assert!(!monitor.observe(&deferred, 2 * DEFERRED_WAKE_WINDOW_NS));
        assert_eq!(wake.wakes.get(), 0);
    }

    /// Design 23.6. A session's deferred wakes are counted by the producers
    /// in the session's own one-second windows, from its start: strictly
    /// more than the limit in one window is over it, the limit in each of
    /// two adjacent windows is not, and once over it stays over, whenever
    /// the monitor was created and however late it looks. A state without
    /// a session keeps no such count.
    #[test]
    fn a_sessions_deferred_wakes_are_judged_in_its_own_windows() {
        const EPOCH: u64 = 7_300_000_000;
        const WINDOW: u64 = DEFERRED_WAKE_WINDOW_NS;
        let wake = FakeWake::default();
        let (_parked_store, parked) = heap_cell32(1);
        let defer = |state: &DeferredWake, count: u64, now_ns: u64| {
            let mut bucket = TokenBucket::exhausted(now_ns);
            for _ in 0..count {
                assert_eq!(
                    wake_after_publish(&wake, &parked, &mut bucket, state, now_ns),
                    WakeAction::Deferred
                );
            }
        };
        let state = DeferredWake::for_feed(1);
        state.start(EPOCH);
        // Created five windows in: it has no window of its own.
        let mut monitor = AbuseMonitor::new(EPOCH + 5 * WINDOW, &state);

        // The first window: a timestamp before the start counts into it,
        // and its last nanosecond is still it. Exactly the limit.
        defer(&state, 1, EPOCH - 5);
        defer(&state, DEFERRED_WAKE_LIMIT - 1, EPOCH + WINDOW - 1);
        assert!(!state.deferred_rate_exceeded());
        // The second window starts one nanosecond later: the limit again.
        defer(&state, DEFERRED_WAKE_LIMIT, EPOCH + WINDOW);
        assert!(!monitor.observe(&state, EPOCH + 5 * WINDOW));
        // One more in the second window.
        defer(&state, 1, EPOCH + 2 * WINDOW - 1);
        assert!(state.deferred_rate_exceeded());
        // Final: later windows do not reset it.
        defer(&state, 1, EPOCH + 10 * WINDOW);
        assert!(monitor.observe(&state, EPOCH + 20 * WINDOW));
        assert_eq!(state.deferred(), 2 * DEFERRED_WAKE_LIMIT + 2);
        assert_eq!(wake.wakes.get(), 0);

        let plain = DeferredWake::new();
        defer(&plain, DEFERRED_WAKE_LIMIT + 1, EPOCH);
        assert!(!plain.deferred_rate_exceeded());
        assert_eq!(plain.deferred(), DEFERRED_WAKE_LIMIT + 1);
    }

    /// The window number and the count of a packed rate word.
    fn window_and_count(rate: &AtomicU64) -> (u64, u64) {
        let word = rate.load(Ordering::SeqCst);
        (word >> RATE_COUNT_BITS, word & RATE_COUNT_MASK)
    }

    /// The boundary tolerance of design 23.6, in both directions and for
    /// both limits. The timestamps are synthetic and far from the real
    /// clock, so the asserted window numbers hold only if no clock is read.
    /// An event stamped in the earlier window that arrives after the later
    /// window opened is booked in the later one. The stored window only
    /// moves forward.
    ///
    /// (a) 10,001 in the earlier window can escape. The last of them
    /// arrives late and is booked forward.
    /// (b) 10,000 in the later window can latch. One late event of the
    /// earlier window is booked with them.
    #[test]
    fn an_event_booked_late_counts_in_the_newer_window_and_never_moves_it_back() {
        const EPOCH: u64 = 7_300_000_000;
        const WINDOW: u64 = DEFERRED_WAKE_WINDOW_NS;
        const LIMIT: u64 = DEFERRED_WAKE_LIMIT;
        // Windows 3 and 4 of the session, by producer timestamps.
        const EARLIER: u64 = EPOCH + 3 * WINDOW + 5;
        const LATER: u64 = EPOCH + 4 * WINDOW + 1;
        let wake = FakeWake::default();
        let (_parked_store, parked) = heap_cell32(1);
        // Each producer sample starts from an empty bucket, so every call
        // is a deferral whatever its timestamp.
        let defer = |state: &DeferredWake, count: u64, now_ns: u64| {
            for _ in 0..count {
                let mut bucket = TokenBucket::exhausted(now_ns);
                assert_eq!(
                    wake_after_publish(&wake, &parked, &mut bucket, state, now_ns),
                    WakeAction::Deferred
                );
            }
        };

        // (a) The earlier window really has one more than the limit.
        let state = DeferredWake::for_feed(1);
        state.start(EPOCH);
        defer(&state, LIMIT, EARLIER);
        assert_eq!(window_and_count(&state.deferred_rate), (3, LIMIT));
        defer(&state, 1, LATER);
        assert_eq!(window_and_count(&state.deferred_rate), (4, 1));
        // Its 10,001st, held by a producer across the boundary.
        defer(&state, 1, EARLIER);
        assert_eq!(window_and_count(&state.deferred_rate), (4, 2));
        assert!(!state.deferred_rate_exceeded(), "booked forward: escaped");
        assert_eq!(state.deferred(), LIMIT + 2);

        // (b) The later window really has exactly the limit.
        let state = DeferredWake::for_feed(1);
        state.start(EPOCH);
        defer(&state, 1, LATER);
        defer(&state, 1, EARLIER);
        assert_eq!(window_and_count(&state.deferred_rate), (4, 2));
        defer(&state, LIMIT - 2, LATER);
        assert_eq!(window_and_count(&state.deferred_rate), (4, LIMIT));
        assert!(!state.deferred_rate_exceeded());
        defer(&state, 1, LATER);
        assert_eq!(window_and_count(&state.deferred_rate), (4, LIMIT + 1));
        assert!(state.deferred_rate_exceeded(), "latched by the late event");
        assert_eq!(state.deferred(), LIMIT + 1);
        // Final, and still not moved by an older or a newer timestamp.
        defer(&state, 1, EARLIER);
        defer(&state, 1, LATER + WINDOW);
        assert_eq!(window_and_count(&state.deferred_rate), (4, LIMIT + 1));
        assert_eq!(wake.wakes.get(), 0, "nothing was woken directly");

        // The same for direct wakes that woke nobody, whose windows are
        // multiples of the window on the producers' clock.
        const ZERO_LIMIT: u64 = DIRECT_ZERO_WAKE_LIMIT;
        let earlier_window = EARLIER / DIRECT_ZERO_WAKE_WINDOW_NS;
        let later_window = LATER / DIRECT_ZERO_WAKE_WINDOW_NS;
        assert_eq!(later_window, earlier_window + 1);
        let state = DeferredWake::for_feed(1);
        direct_wakes(&state, 0, ZERO_LIMIT, EARLIER);
        direct_wakes(&state, 0, 1, LATER);
        direct_wakes(&state, 0, 1, EARLIER);
        assert_eq!(window_and_count(&state.zero_rate), (later_window, 2));
        assert!(!state.zero_rate_exceeded(), "booked forward: escaped");
        assert_eq!(state.direct_zero_wakes(), ZERO_LIMIT + 2);

        let state = DeferredWake::for_feed(1);
        direct_wakes(&state, 0, 1, LATER);
        direct_wakes(&state, 0, 1, EARLIER);
        direct_wakes(&state, 0, ZERO_LIMIT - 2, LATER);
        assert!(!state.zero_rate_exceeded());
        direct_wakes(&state, 0, 1, LATER);
        assert_eq!(
            window_and_count(&state.zero_rate),
            (later_window, ZERO_LIMIT + 1)
        );
        assert!(state.zero_rate_exceeded(), "latched by the late event");
        assert_eq!(state.direct_zero_wakes(), ZERO_LIMIT + 1);
    }

    #[test]
    fn notification_is_one_waiter_unless_overridden_and_references_forward_it() {
        struct All;
        impl WakeWord for All {
            fn bump(&self) {}

            fn wake(&self, count: u32) -> Result<u32, i32> {
                Ok(count)
            }

            fn notify(&self) -> Result<u32, i32> {
                self.wake(u32::MAX)
            }
        }

        // The qualified calls pick the implementation of each reference depth.
        assert_eq!(<All as WakeWord>::notify(&All), Ok(u32::MAX));
        assert_eq!(<&All as WakeWord>::notify(&&All), Ok(u32::MAX));
        assert_eq!(<&&All as WakeWord>::notify(&&&All), Ok(u32::MAX));
        // The default asks for one waiter (`FakeWake` asserts the count).
        let one = FakeWake::default();
        assert_eq!(<&FakeWake as WakeWord>::notify(&&one), Ok(0));
        assert_eq!(one.wakes.get(), 1);

        // Both the direct and the helper path use the notification.
        let (_parked_store, parked) = heap_cell32(1);
        let state = DeferredWake::new();
        assert_eq!(
            wake_after_publish(&All, &parked, &mut TokenBucket::new(0), &state, 0),
            WakeAction::Direct { woken: u32::MAX }
        );
        wake_after_publish(&All, &parked, &mut TokenBucket::exhausted(0), &state, 0);
        assert_eq!(state.service(&All), ServiceAction::Woke { woken: u32::MAX });
    }

    #[test]
    fn only_direct_feed_wakes_that_woke_nobody_are_counted() {
        let state = DeferredWake::for_feed(7);
        assert_eq!(state.generation(), Some(7));
        let wake = FakeWake::default();
        let (_unparked_store, unparked) = heap_cell32(0);
        let (_parked_store, parked) = heap_cell32(1);

        // Not parked, deferred (with its helper wake) and failed.
        let mut bucket = TokenBucket::new(0);
        assert_eq!(
            wake_after_publish(&wake, &unparked, &mut bucket, &state, 0),
            WakeAction::NotParked
        );
        let mut bucket = TokenBucket::exhausted(0);
        assert_eq!(
            wake_after_publish(&wake, &parked, &mut bucket, &state, 0),
            WakeAction::Deferred
        );
        assert_eq!(state.service(&wake), ServiceAction::Woke { woken: 0 });
        let failing = FakeWake {
            fail: Some(libc::EFAULT),
            ..FakeWake::default()
        };
        let mut bucket = TokenBucket::new(0);
        assert_eq!(
            wake_after_publish(&failing, &parked, &mut bucket, &state, 0),
            WakeAction::Failed(libc::EFAULT)
        );
        assert_eq!(state.direct_zero_wakes(), 0);
        assert_eq!(state.zero_rate.load(Ordering::SeqCst), 0);

        direct_wakes(&state, 0, 3, 0);
        direct_wakes(&state, 1, 2, 0);
        assert_eq!(state.direct_zero_wakes(), 3);
        assert_eq!(state.deferred(), 1);

        // Without a generation nothing is accounted or reported.
        for disabled in [DeferredWake::new(), DeferredWake::for_feed(0)] {
            assert_eq!(disabled.generation(), None);
            let mut monitor = FeedWakeMonitor::new(&disabled, 0);
            direct_wakes(&disabled, 0, DIRECT_ZERO_WAKE_LIMIT + 1, 0);
            assert_eq!(disabled.direct_zero_wakes(), 0);
            assert_eq!(monitor.observe(&disabled, &parked, 0), None);
            assert_eq!(
                monitor.observe(&disabled, &parked, DIRECT_ZERO_RUN_NS),
                None
            );
        }
    }

    #[test]
    fn zero_wake_rate_is_more_than_ten_thousand_in_one_second() {
        // An unparked sample keeps the duration rule out of these cases, and
        // shows that it does not reset the rate.
        let (_unparked_store, unparked) = heap_cell32(0);
        let state = DeferredWake::for_feed(1);
        let mut monitor = FeedWakeMonitor::new(&state, 0);
        // The numbers are the agreed policy, written out so that a changed
        // constant fails here.
        direct_wakes(&state, 0, 10_000, 0);
        assert_eq!(state.direct_zero_wakes(), 10_000);
        assert_eq!(monitor.observe(&state, &unparked, 1), None);
        // Neither a wake that woke someone nor the unparked sample resets it.
        direct_wakes(&state, 1, 1, 2);
        // The 10,001st, in the last nanosecond of the same second.
        direct_wakes(&state, 0, 1, 999_999_999);
        assert_eq!(state.direct_zero_wakes(), 10_001);
        assert_eq!(monitor.observe(&state, &unparked, 999_999_999), Some(1));
    }

    #[test]
    fn zero_wakes_of_different_seconds_do_not_add_up() {
        let (_unparked_store, unparked) = heap_cell32(0);
        let state = DeferredWake::for_feed(1);
        let mut monitor = FeedWakeMonitor::new(&state, 0);
        direct_wakes(&state, 0, DIRECT_ZERO_WAKE_LIMIT, 999_999_999);
        direct_wakes(&state, 0, DIRECT_ZERO_WAKE_LIMIT, 1_000_000_000);
        assert_eq!(monitor.observe(&state, &unparked, 1_000_000_000), None);
        direct_wakes(&state, 0, 1, 1_999_999_999);
        assert_eq!(monitor.observe(&state, &unparked, 1_999_999_999), Some(1));
        assert_eq!(state.direct_zero_wakes(), 2 * DIRECT_ZERO_WAKE_LIMIT + 1);
    }

    #[test]
    fn crossed_rate_stays_crossed_until_observed() {
        let (_unparked_store, unparked) = heap_cell32(0);
        let state = DeferredWake::for_feed(3);
        // The whole burst happens before the monitor exists.
        direct_wakes(&state, 0, DIRECT_ZERO_WAKE_LIMIT + 1, 0);
        // Later seconds do not roll the crossed one away.
        direct_wakes(&state, 0, 5, 7 * DIRECT_ZERO_WAKE_WINDOW_NS);
        let late = 100 * DIRECT_ZERO_WAKE_WINDOW_NS;
        let mut monitor = FeedWakeMonitor::new(&state, late);
        assert_eq!(monitor.observe(&state, &unparked, late), Some(3));
        assert_eq!(monitor.observe(&state, &unparked, late + 1), Some(3));
    }

    #[test]
    fn late_timestamp_counts_into_the_current_second() {
        let (_unparked_store, unparked) = heap_cell32(0);
        let state = DeferredWake::for_feed(1);
        let mut monitor = FeedWakeMonitor::new(&state, 0);
        let current = 5 * DIRECT_ZERO_WAKE_WINDOW_NS;
        direct_wakes(&state, 0, 1, current);
        direct_wakes(&state, 0, DIRECT_ZERO_WAKE_LIMIT - 1, 0);
        assert_eq!(monitor.observe(&state, &unparked, current), None);
        // The window did not go back, so this is the 10,001st of second 5.
        direct_wakes(&state, 0, 1, current);
        assert_eq!(monitor.observe(&state, &unparked, current), Some(1));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn concurrent_zero_wakes_are_all_counted() {
        let (_unparked_store, unparked) = heap_cell32(0);
        let state = DeferredWake::for_feed(1);
        let mut monitor = FeedWakeMonitor::new(&state, 0);
        thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| direct_wakes(&state, 0, DIRECT_ZERO_WAKE_LIMIT / 4, 0));
            }
        });
        assert_eq!(state.direct_zero_wakes(), DIRECT_ZERO_WAKE_LIMIT);
        assert_eq!(monitor.observe(&state, &unparked, 0), None);
        direct_wakes(&state, 0, 1, 0);
        assert_eq!(monitor.observe(&state, &unparked, 0), Some(1));
    }

    #[test]
    fn zero_wake_run_needs_sixty_four_wakes_and_a_hundred_milliseconds() {
        let (_parked_store, parked) = heap_cell32(1);

        let state = DeferredWake::for_feed(1);
        let mut monitor = FeedWakeMonitor::new(&state, 0);
        // An empty observation does not start the clock.
        assert_eq!(monitor.observe(&state, &parked, 0), None);
        // The numbers are the agreed policy, written out so that a changed
        // constant fails here: 63 wakes are not enough after 100 ms.
        direct_wakes(&state, 0, 63, 0);
        let start = 500;
        assert_eq!(monitor.observe(&state, &parked, start), None);
        assert_eq!(monitor.observe(&state, &parked, start + 100_000_000), None);
        // The 64th is.
        direct_wakes(&state, 0, 1, 0);
        assert_eq!(
            monitor.observe(&state, &parked, start + 100_000_000),
            Some(1)
        );

        // 64 wakes are not enough before 100 ms.
        let state = DeferredWake::for_feed(2);
        let mut monitor = FeedWakeMonitor::new(&state, 0);
        direct_wakes(&state, 0, 64, 0);
        assert_eq!(monitor.observe(&state, &parked, start), None);
        assert_eq!(monitor.observe(&state, &parked, start + 99_000_000), None);
        assert_eq!(monitor.observe(&state, &parked, start + 99_999_999), None);
        assert_eq!(
            monitor.observe(&state, &parked, start + 100_000_000),
            Some(2)
        );
    }

    /// Expects a run that starts being observed at `start` to be reported
    /// exactly [`DIRECT_ZERO_RUN_NS`] later, not earlier.
    fn assert_fresh_run(
        monitor: &mut FeedWakeMonitor,
        state: &DeferredWake,
        parked: &HeapLoad32,
        start: u64,
    ) {
        let due = start + DIRECT_ZERO_RUN_NS;
        assert_eq!(monitor.observe(state, parked, start), None);
        assert_eq!(monitor.observe(state, parked, due - 1), None);
        assert_eq!(monitor.observe(state, parked, due), state.generation());
    }

    #[test]
    fn zero_wake_run_is_ended_by_unpark_hit_and_replacement() {
        let (parked_store, parked) = heap_cell32(1);
        let state = DeferredWake::for_feed(1);
        let mut monitor = FeedWakeMonitor::new(&state, 0);
        direct_wakes(&state, 0, DIRECT_ZERO_RUN_MIN, 0);
        assert_fresh_run(&mut monitor, &state, &parked, 0);

        // A sample of a clear park word.
        parked_store.store_seq_cst(0);
        assert_eq!(monitor.observe(&state, &parked, 200_000_000), None);
        parked_store.store_seq_cst(1);
        assert_eq!(monitor.observe(&state, &parked, 400_000_000), None);
        direct_wakes(&state, 0, DIRECT_ZERO_RUN_MIN - 1, 0);
        assert_eq!(monitor.observe(&state, &parked, 500_000_000), None);
        // The zeros before the clear sample are not part of the new run.
        assert_eq!(monitor.observe(&state, &parked, 700_000_000), None);
        direct_wakes(&state, 0, 1, 0);
        assert_eq!(monitor.observe(&state, &parked, 700_000_000), Some(1));

        // A direct wake that woke someone, followed by new zeros before the
        // next sample: the clock restarts.
        direct_wakes(&state, 1, 1, 0);
        direct_wakes(&state, 0, DIRECT_ZERO_RUN_MIN, 0);
        assert_fresh_run(&mut monitor, &state, &parked, 1_000_000_000);

        // A helper wake that woke someone.
        let helper_wake = |woken| {
            let wake = FakeWake {
                woken,
                ..FakeWake::default()
            };
            let mut bucket = TokenBucket::exhausted(0);
            wake_after_publish(&wake, &parked, &mut bucket, &state, 0);
            assert_eq!(state.service(&wake), ServiceAction::Woke { woken });
        };
        helper_wake(1);
        assert_eq!(monitor.observe(&state, &parked, 2_000_000_000), None);
        direct_wakes(&state, 0, DIRECT_ZERO_RUN_MIN, 0);
        assert_fresh_run(&mut monitor, &state, &parked, 3_000_000_000);
        // One that woke nobody changes nothing.
        let zeros = state.direct_zero_wakes();
        helper_wake(0);
        assert_eq!(state.direct_zero_wakes(), zeros);
        assert_eq!(monitor.observe(&state, &parked, 3_100_000_000), Some(1));

        // A new session: nothing of the old one carries over, and its own
        // wakes from before the first sample count.
        let next = DeferredWake::for_feed(2);
        direct_wakes(&next, 0, DIRECT_ZERO_RUN_MIN, 0);
        assert_fresh_run(&mut monitor, &next, &parked, 4_000_000_000);
    }

    #[test]
    fn zeros_counted_before_an_unpark_is_seen_are_not_part_of_a_run() {
        /// A park word that reads clear, after a full run's worth of zero
        /// wakes completed just before the read.
        struct ZerosThenClear<'a>(&'a DeferredWake);
        impl Load32 for ZerosThenClear<'_> {
            fn load_seq_cst(&self) -> u32 {
                direct_wakes(self.0, 0, DIRECT_ZERO_RUN_MIN, 0);
                0
            }
        }

        let (_parked_store, parked) = heap_cell32(1);
        let state = DeferredWake::for_feed(1);
        let mut monitor = FeedWakeMonitor::new(&state, 0);
        assert_eq!(monitor.observe(&state, &ZerosThenClear(&state), 0), None);
        assert_eq!(state.direct_zero_wakes(), DIRECT_ZERO_RUN_MIN);
        for now in [1, 1 + DIRECT_ZERO_RUN_NS, 10 * DIRECT_ZERO_RUN_NS] {
            assert_eq!(monitor.observe(&state, &parked, now), None);
        }
    }

    #[test]
    fn replacement_is_judged_only_by_its_own_wakes() {
        let (_parked_store, parked) = heap_cell32(1);
        let old = DeferredWake::for_feed(1);
        let mut monitor = FeedWakeMonitor::new(&old, 0);
        direct_wakes(&old, 0, DIRECT_ZERO_WAKE_LIMIT + 1, 0);
        assert_eq!(monitor.observe(&old, &parked, 0), Some(1));
        let next = DeferredWake::for_feed(2);
        assert_eq!(monitor.observe(&next, &parked, DIRECT_ZERO_RUN_NS), None);

        // A burst before the first sample of a replacement is reported by
        // that sample.
        let burst = DeferredWake::for_feed(3);
        direct_wakes(&burst, 0, DIRECT_ZERO_WAKE_LIMIT + 1, 0);
        assert_eq!(
            monitor.observe(&burst, &parked, DIRECT_ZERO_RUN_NS),
            Some(3)
        );
    }

    #[test]
    fn park_arms_checks_and_caps_the_timeout() {
        let (parked_store, parked) = heap_cell32(0);
        let wait = FakeWait {
            word: 41,
            parked: parked.clone(),
            outcome: WaitOutcome::TimedOut,
            calls: Cell::new(0),
            last: Cell::new((0, 0, 0)),
        };

        // Work found after arming: no wait, flag cleared.
        let mut saw_parked = 0;
        let outcome = park(&wait, &parked_store, 1_000, || {
            saw_parked = parked.load_seq_cst();
            true
        });
        assert_eq!(outcome, ParkOutcome::Ready);
        assert_eq!(saw_parked, 1);
        assert_eq!(wait.calls.get(), 0);
        assert_eq!(parked.load_seq_cst(), 0);

        // No work: waits on the snapshot with the flag set, then clears it.
        let outcome = park(&wait, &parked_store, 1_000, || false);
        assert_eq!(outcome, ParkOutcome::Waited(WaitOutcome::TimedOut));
        assert_eq!(wait.last.get(), (41, 1_000, 1));
        assert_eq!(parked.load_seq_cst(), 0);

        let outcome = park(&wait, &parked_store, u64::MAX, || false);
        assert_eq!(outcome, ParkOutcome::Waited(WaitOutcome::TimedOut));
        assert_eq!(wait.last.get(), (41, PARK_TIMEOUT_CAP_NS, 1));
        assert_eq!(wait.calls.get(), 2);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn futex_wait_reports_mismatch_and_timeout() {
        let (wake, wait) = heap_futex();
        assert_eq!(wait.wait(1, 1_000_000_000), WaitOutcome::Mismatch);
        wake.bump();
        assert_eq!(wait.snapshot(), 1);
        assert_eq!(wait.wait(0, 1_000_000_000), WaitOutcome::Mismatch);

        let started = Instant::now();
        assert_eq!(wait.wait(1, 20_000_000), WaitOutcome::TimedOut);
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(19), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");

        // Nobody is waiting: the kernel reports zero woken.
        assert_eq!(wake.wake(1), Ok(0));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn futex_wake_reports_the_woken_waiter() {
        let (wake, wait) = heap_futex();
        let waiter = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                match wait.wait(0, PARK_TIMEOUT_CAP_NS) {
                    WaitOutcome::Woken => return true,
                    WaitOutcome::TimedOut | WaitOutcome::Interrupted => {}
                    other => panic!("unexpected {other:?}"),
                }
                if Instant::now() > deadline {
                    return false;
                }
            }
        });
        // The word is never changed, so the only way out is a real wake.
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut woken = 0;
        while woken == 0 && Instant::now() < deadline {
            woken = wake.wake(1).unwrap();
            thread::yield_now();
        }
        assert_eq!(woken, 1);
        assert!(waiter.join().unwrap());
    }

    /// Runs one publish against a consumer that is asleep in the kernel and
    /// returns what the producer and the helper observed.
    fn publish_to_sleeping_consumer(exhausted: bool) -> (WakeAction, ServiceAction, u32) {
        let (wake, wait) = heap_futex();
        let (parked_store, parked) = heap_cell32(0);
        let (head_store, head) = heap_cell64(0);
        let consumer = thread::spawn(move || {
            let mut kernel_wakes = 0;
            while head.load_seq_cst() == 0 {
                let outcome = park(&wait, &parked_store, PARK_TIMEOUT_CAP_NS, || {
                    head.load_seq_cst() != 0
                });
                if outcome == ParkOutcome::Waited(WaitOutcome::Woken) {
                    kernel_wakes += 1;
                }
            }
            kernel_wakes
        });
        while parked.load_seq_cst() == 0 {
            thread::yield_now();
        }
        // Give the consumer time to get from the flag store into the kernel.
        thread::sleep(Duration::from_millis(20));

        let deferred = DeferredWake::new();
        let mut bucket = if exhausted {
            TokenBucket::exhausted(0)
        } else {
            TokenBucket::new(0)
        };
        head_store.store_seq_cst(1);
        let action = wake_after_publish(&wake, &parked, &mut bucket, &deferred, 0);
        let service = deferred.service(&wake);
        let kernel_wakes = consumer.join().unwrap();
        (action, service, kernel_wakes)
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn sleeping_consumer_gets_a_direct_wake() {
        // Every attempt must terminate; at least one must hit the consumer
        // while it is enrolled in the kernel (the others end with EAGAIN or a
        // timeout if the machine is slow).
        let mut hit = false;
        for _ in 0..20 {
            let (action, service, kernel_wakes) = publish_to_sleeping_consumer(false);
            assert_eq!(service, ServiceAction::Idle);
            match action {
                WakeAction::Direct { woken: 1 } => {
                    assert_eq!(kernel_wakes, 1);
                    hit = true;
                    break;
                }
                WakeAction::Direct { woken: 0 } | WakeAction::NotParked => {}
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(hit);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn sleeping_consumer_gets_the_deferred_wake_from_the_helper() {
        let mut hit = false;
        for _ in 0..20 {
            let (action, service, kernel_wakes) = publish_to_sleeping_consumer(true);
            match (action, service) {
                (WakeAction::Deferred, ServiceAction::Woke { woken: 1 }) => {
                    assert_eq!(kernel_wakes, 1);
                    hit = true;
                    break;
                }
                (WakeAction::Deferred, ServiceAction::Woke { woken: 0 })
                | (WakeAction::NotParked, ServiceAction::Idle) => {}
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(hit);
    }
}

#[cfg(all(test, loom))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod loom_tests {
    //! The production `park`, `wake_after_publish` and `DeferredWake::service`
    //! run against a futex model with kernel semantics: the word check and the
    //! enrolment are atomic with respect to a wake, a wake only counts for a
    //! waiter that is enrolled, and nothing is remembered otherwise. Waits
    //! have no timeout, so a lost wake is a deadlock that loom reports.
    //!
    //! Loom treats `SeqCst` loads and stores as `AcqRel` but models
    //! `fence(SeqCst)`. The store/load pairs the protocol relies on (head
    //! store then `parked` load, `parked` store then head load) get their
    //! ordering from the fences inside `load_seq_cst`, which are the same
    //! code in production.

    use {
        super::*,
        crate::access::{Load64, Store64, heap_cell32, heap_cell64},
        loom::{
            sync::{
                Arc, Condvar, Mutex,
                atomic::{AtomicU32, Ordering},
            },
            thread,
        },
    };

    struct Waiters {
        enrolled: u32,
        granted: u32,
    }

    struct ModelFutex {
        word: AtomicU32,
        waiters: Mutex<Waiters>,
        wakeup: Condvar,
    }

    #[derive(Clone)]
    struct Model(Arc<ModelFutex>);

    impl Model {
        fn new() -> Self {
            Self(Arc::new(ModelFutex {
                word: AtomicU32::new(0),
                waiters: Mutex::new(Waiters {
                    enrolled: 0,
                    granted: 0,
                }),
                wakeup: Condvar::new(),
            }))
        }
    }

    impl WaitWord for Model {
        fn snapshot(&self) -> u32 {
            self.0.word.load(Ordering::SeqCst)
        }

        fn wait(&self, expected: u32, _timeout_ns: u64) -> WaitOutcome {
            let mut waiters = self.0.waiters.lock().unwrap();
            if self.0.word.load(Ordering::SeqCst) != expected {
                return WaitOutcome::Mismatch;
            }
            waiters.enrolled += 1;
            loop {
                if waiters.granted > 0 {
                    waiters.granted -= 1;
                    waiters.enrolled -= 1;
                    return WaitOutcome::Woken;
                }
                waiters = self.0.wakeup.wait(waiters).unwrap();
            }
        }
    }

    impl WakeWord for Model {
        fn bump(&self) {
            self.0.word.fetch_add(1, Ordering::SeqCst);
        }

        fn wake(&self, count: u32) -> Result<u32, i32> {
            let mut waiters = self.0.waiters.lock().unwrap();
            let sleeping = waiters.enrolled - waiters.granted;
            let woken = count.min(sleeping);
            waiters.granted += woken;
            if woken > 0 {
                self.0.wakeup.notify_all();
            }
            Ok(woken)
        }
    }

    #[test]
    fn direct_wake_is_never_lost() {
        loom::model(|| {
            let futex = Model::new();
            let (parked_store, parked) = heap_cell32(0);
            let (head_store, head) = heap_cell64(0);
            let consumer = {
                let futex = futex.clone();
                thread::spawn(move || {
                    let outcome = park(&futex, &parked_store, PARK_TIMEOUT_CAP_NS, || {
                        head.load_seq_cst() != 0
                    });
                    // Leaving the wait means the word changed before the
                    // sleep or an enrolled waiter was woken; both happen only
                    // after the head store.
                    match outcome {
                        ParkOutcome::Ready => {}
                        ParkOutcome::Waited(WaitOutcome::Woken | WaitOutcome::Mismatch) => {}
                        other => panic!("unexpected {other:?}"),
                    }
                    assert_ne!(head.load_seq_cst(), 0);
                })
            };
            let deferred = DeferredWake::new();
            let mut bucket = TokenBucket::new(0);
            head_store.store_seq_cst(1);
            let action = wake_after_publish(&futex, &parked, &mut bucket, &deferred, 0);
            assert!(matches!(
                action,
                WakeAction::NotParked | WakeAction::Direct { .. }
            ));
            consumer.join().unwrap();
        });
    }

    #[test]
    fn exhausted_bucket_wake_is_delivered_by_the_helper() {
        loom::model(|| {
            let futex = Model::new();
            let (parked_store, parked) = heap_cell32(0);
            let (head_store, head) = heap_cell64(0);
            let deferred = Arc::new(DeferredWake::new());

            let consumer = {
                let futex = futex.clone();
                thread::spawn(move || {
                    let outcome = park(&futex, &parked_store, PARK_TIMEOUT_CAP_NS, || {
                        head.load_seq_cst() != 0
                    });
                    match outcome {
                        ParkOutcome::Ready => {}
                        ParkOutcome::Waited(WaitOutcome::Woken | WaitOutcome::Mismatch) => {}
                        other => panic!("unexpected {other:?}"),
                    }
                    assert_ne!(head.load_seq_cst(), 0);
                })
            };
            // The helper is periodic. One tick races the consumer arming and
            // sleeping and the producer deferring; the next tick comes after
            // the producer is done. Neither tick is told about the deferral:
            // each finds the pending flag or does nothing.
            let racing_tick = {
                let futex = futex.clone();
                let deferred = Arc::clone(&deferred);
                thread::spawn(move || deferred.service(&futex))
            };

            let mut bucket = TokenBucket::exhausted(0);
            head_store.store_seq_cst(1);
            let action = wake_after_publish(&futex, &parked, &mut bucket, &deferred, 0);
            let first = racing_tick.join().unwrap();
            let second = deferred.service(&futex);
            let woke = |tick: ServiceAction| matches!(tick, ServiceAction::Woke { .. });
            match action {
                WakeAction::Deferred => {
                    assert_eq!(deferred.deferred(), 1);
                    // Exactly one tick performs the bump and the wake.
                    assert!(woke(first) != woke(second), "{first:?} {second:?}");
                }
                // The consumer had not armed yet; it sees the head itself.
                WakeAction::NotParked => {
                    assert_eq!(first, ServiceAction::Idle);
                    assert_eq!(second, ServiceAction::Idle);
                }
                other => panic!("unexpected {other:?}"),
            }
            // No timeout in the model: this join only returns if the consumer
            // saw the head, saw the changed word or was woken while enrolled.
            consumer.join().unwrap();
        });
    }

    #[test]
    fn pending_set_after_the_helper_took_the_flag_is_serviced_later() {
        loom::model(|| {
            let futex = Model::new();
            let (parked_store, parked) = heap_cell32(0);
            let (head_store, head) = heap_cell64(0);
            let deferred = Arc::new(DeferredWake::new());

            // The consumer needs both publishes and re-parks in between, so
            // the second deferral can land after a tick took the first flag.
            let consumer = {
                let futex = futex.clone();
                thread::spawn(move || {
                    let mut seen = 0;
                    while seen < 2 {
                        park(&futex, &parked_store, PARK_TIMEOUT_CAP_NS, || {
                            head.load_seq_cst() != seen
                        });
                        seen = head.load_seq_cst();
                    }
                })
            };
            let mut bucket = TokenBucket::exhausted(0);
            let mut publish = |published: u64| {
                head_store.store_seq_cst(published);
                let action = wake_after_publish(&futex, &parked, &mut bucket, &deferred, 0);
                assert!(matches!(
                    action,
                    WakeAction::NotParked | WakeAction::Deferred
                ));
                action == WakeAction::Deferred
            };

            let first_deferred = publish(1);
            // This tick races the second publish: it can take the first flag
            // before the second deferral sets it again.
            let racing_tick = {
                let futex = futex.clone();
                let deferred = Arc::clone(&deferred);
                thread::spawn(move || deferred.service(&futex))
            };
            let second_deferred = publish(2);
            let first = racing_tick.join().unwrap();
            // The next periodic tick, after the producer is done.
            let second = deferred.service(&futex);

            let woke = |tick: ServiceAction| matches!(tick, ServiceAction::Woke { .. });
            if first_deferred || second_deferred {
                assert!(woke(first) || woke(second), "{first:?} {second:?}");
            } else {
                assert!(!woke(first) && !woke(second));
            }
            // A third tick finds nothing: no wake is remembered.
            assert_eq!(deferred.service(&futex), ServiceAction::Idle);
            // No timeout in the model: a lost wake is a deadlock here.
            consumer.join().unwrap();
        });
    }

    /// The model is explored at this preemption bound only; schedules that
    /// need more preemptions are not covered.
    const TWO_PRODUCER_PREEMPTION_BOUND: usize = 3;

    /// Design 20.6: two producers of different rings and the helper on one
    /// wake word, against one consumer that needs both rings. One producer
    /// has wake budget and changes the word itself; the other has none and
    /// leaves its wake to the helper, whose tick races both. In every
    /// schedule explored at the bound, whatever the order of the two bumps
    /// and the two notifications, the consumer sees both heads: with no
    /// timeout in the model, a wake lost between the three wakers is a
    /// deadlock.
    #[test]
    fn two_producers_and_the_helper_share_one_wake_word() {
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
        static RUNS: AtomicUsize = AtomicUsize::new(0);
        static DIRECT: AtomicUsize = AtomicUsize::new(0);
        static DEFERRED: AtomicUsize = AtomicUsize::new(0);
        static NOT_PARKED: AtomicUsize = AtomicUsize::new(0);
        static HELPER_WOKE: AtomicUsize = AtomicUsize::new(0);

        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(TWO_PRODUCER_PREEMPTION_BOUND);
        builder.check(|| {
            RUNS.fetch_add(1, Relaxed);
            let futex = Model::new();
            let (parked_store, parked) = heap_cell32(0);
            let (direct_head_store, direct_head) = heap_cell64(0);
            let (deferring_head_store, deferring_head) = heap_cell64(0);
            let deferred = Arc::new(DeferredWake::new());

            // The consumer parks until it has seen both rings' records,
            // re-arming after every wake as the feed thread does.
            let consumer = {
                let futex = futex.clone();
                thread::spawn(move || {
                    let (mut direct_seen, mut deferring_seen) = (0, 0);
                    while direct_seen == 0 || deferring_seen == 0 {
                        park(&futex, &parked_store, PARK_TIMEOUT_CAP_NS, || {
                            direct_head.load_seq_cst() != direct_seen
                                || deferring_head.load_seq_cst() != deferring_seen
                        });
                        direct_seen = direct_head.load_seq_cst();
                        deferring_seen = deferring_head.load_seq_cst();
                    }
                })
            };
            // A producer without wake budget.
            let deferring = {
                let futex = futex.clone();
                let parked = parked.clone();
                let deferred = Arc::clone(&deferred);
                thread::spawn(move || {
                    let mut bucket = TokenBucket::exhausted(0);
                    deferring_head_store.store_seq_cst(1);
                    wake_after_publish(&futex, &parked, &mut bucket, &deferred, 0)
                })
            };
            // One helper tick that races both producers and the consumer.
            let racing_tick = {
                let futex = futex.clone();
                let deferred = Arc::clone(&deferred);
                thread::spawn(move || deferred.service(&futex))
            };
            // A producer with wake budget, on this thread.
            let mut bucket = TokenBucket::new(0);
            direct_head_store.store_seq_cst(1);
            let direct = wake_after_publish(&futex, &parked, &mut bucket, &deferred, 0);

            let deferring = deferring.join().unwrap();
            let first = racing_tick.join().unwrap();
            // The helper is periodic: its next tick comes after both
            // producers are done.
            let second = deferred.service(&futex);
            let woke = |tick: ServiceAction| matches!(tick, ServiceAction::Woke { .. });

            match direct {
                WakeAction::Direct { .. } => DIRECT.fetch_add(1, Relaxed),
                WakeAction::NotParked => NOT_PARKED.fetch_add(1, Relaxed),
                other => panic!("unexpected {other:?}"),
            };
            match deferring {
                WakeAction::Deferred => {
                    DEFERRED.fetch_add(1, Relaxed);
                    assert_eq!(deferred.deferred(), 1);
                    // Exactly one tick performs the deferred wake.
                    assert!(woke(first) != woke(second), "{first:?} {second:?}");
                    HELPER_WOKE.fetch_add(1, Relaxed);
                }
                WakeAction::NotParked => {
                    assert_eq!(deferred.deferred(), 0);
                    assert!(!woke(first) && !woke(second), "{first:?} {second:?}");
                }
                other => panic!("unexpected {other:?}"),
            }
            // No wake is remembered beyond the one that was owed.
            assert_eq!(deferred.service(&futex), ServiceAction::Idle);
            consumer.join().unwrap();
        });

        let count = |counter: &AtomicUsize| counter.load(Relaxed);
        println!(
            "two-producer wake model: {} executions at preemption bound \
             {TWO_PRODUCER_PREEMPTION_BOUND}; direct {} / not parked {}; deferred {} (helper woke \
             {})",
            count(&RUNS),
            count(&DIRECT),
            count(&NOT_PARKED),
            count(&DEFERRED),
            count(&HELPER_WOKE),
        );
        // The schedules explored reach a direct wake, a deferred wake
        // performed by the helper, and a producer that found nobody parked.
        assert!(count(&DIRECT) > 0 && count(&DEFERRED) > 0 && count(&NOT_PARKED) > 0);
    }
}
