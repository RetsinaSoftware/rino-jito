//! The host: region V, ring ownership, the session pointer, `commit_seq`,
//! and the publish paths of the rings with a fixed owner.
//!
//! Ring ownership (design 4.4). Every producer is taken from
//! [`ValidatorRegion`] once, at startup. Ring 0 (status), ring 2 (standalone
//! stores) and ring 3 (events) sit behind their own mutex. Rings 4..K are a
//! pool: a slot holds the producer while the ring is free, and a claiming
//! thread moves it out and owns it until its [`crate::Publisher`] is
//! dropped. Ring K, the query-response ring, sits behind a mutex that only
//! `mevQuery` takes. Ring 1 is not taken here.
//!
//! A producer writes records straight into its ring and has no buffer of its
//! own. Each pool ring carries one private encode buffer ([`PoolRing`]) for
//! the records that are built with random access before they are appended
//! (`TX_COMMIT`): it is allocated and written once, here at startup, sized
//! to the largest feed record body, and moves with the producer on claim and
//! return. The rings with a fixed owner have none.
//!
//! The validator never reads back what it mirrors into V: the watermark and
//! the drop counters below are private atomics, written to V by the single
//! `mevStatus` thread.

use {
    crate::{
        config::{HostConfig, HostError, check_feed_record_floor, check_status_period},
        control,
        detach::End,
        global,
        inject::{InjectSlot, InjectStats, InjectTotals},
        operator_log::{Budgets, LOG_TARGET},
        publisher::{FillError, Offered, Publish, Publisher, complete_record},
        query::{QuerySlot, QueryStats, QueryTotals},
        quota::Crossing,
        service,
        session::Session,
        stats::{FeedTotals, HoldStats, StatSlot, Stats},
        teardown::{ServiceThread, Teardown},
    },
    arc_swap::ArcSwapOption,
    mev_api::{
        access::{Store32, Store64},
        layout::{
            FIRST_POOL_RING, Limits, RING_EVENTS, RING_INJECT_RESULTS, RING_STANDALONE_STORES,
            RING_STATUS, VALIDATOR_STATE_DETACHED, VALIDATOR_STATE_LIVE,
        },
        park::{TokenBucket, WakeAction, WakeWord, wake_after_publish},
        shm::{
            NumaPolicy, PageKind, PolicyRegion, PublishError, ReleaseReport, RingProducer,
            SessionRingTail, ValidatorControl, ValidatorRegion,
        },
        wire::{
            BankEvent, BankEventKind, BankStatus, FeedPrefix, InjectResult, KIND_BANK_EVENT,
            KIND_BANK_STATUS, KIND_INJECT_RESULT, KIND_SUBSCRIPTION_ACTIVE, Pad,
            SubscriptionActive, record_len,
        },
    },
    std::{
        sync::{
            Arc, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError,
            atomic::{
                AtomicBool, AtomicU8, AtomicU32, AtomicU64,
                Ordering::{Acquire, Relaxed, Release, SeqCst},
            },
        },
        thread::{JoinHandle, Thread},
    },
};

/// Longest a validator thread keeps trying the lock of ring 2 or ring 3,
/// from the start of its publishing call (design 25.4; 1 µs and 10 µs
/// before it). Ordinary cold holds were measured at several microseconds,
/// above the former budgets and well inside this one. A miss is still
/// possible: a holder descheduled for longer, a waiter descheduled between
/// its tries, a run of short holders, or a budget already used up before a
/// first try that finds the lock busy.
///
/// The spin is tap time: about 1000 full misses by one thread in five
/// windows reach the default tap-share budget. A caller that publishes
/// several events in a row, such as a bank-forks removal, can spend this
/// once per event while one holder stays descheduled.
pub(crate) const VALIDATOR_LOCK_BUDGET_NS: u64 = 100_000;

/// A fixed record ready for its ring: the encoded body with what the ring
/// needs of it, looked up once. For ring 3 that is before the ring's lock
/// is tried. Ring 0 builds it under its own lock.
#[derive(Clone, Copy)]
struct Fixed<'a> {
    /// The session's tail of the ring.
    tail: &'a SessionRingTail,
    /// The record's length: header and `body`, rounded.
    len: u32,
    kind: u16,
    body: &'a [u8],
    /// The record's `publish_ns` and the time of its wake step.
    now_ns: u64,
}

impl<'a> Fixed<'a> {
    /// `None` when the session has no such ring or the body has no record
    /// length; neither happens for a fixed record of an admitted host.
    fn new(
        session: &'a Session,
        ring_id: u32,
        kind: u16,
        body: &'a [u8],
        now_ns: u64,
    ) -> Option<Self> {
        Some(Self {
            tail: session.tail(ring_id)?,
            len: record_len(body.len())?,
            kind,
            body,
            now_ns,
        })
    }
}

/// A ring lock won by one try, with the clock sample taken just before
/// that try. No clock is read while it lives (design 25.1).
pub(crate) struct Held<'a> {
    pub(crate) ring: MutexGuard<'a, RingProducer>,
    /// Where the hold is measured from; for ring 2 also the `publish_ns`
    /// of the batch.
    pub(crate) before_ns: u64,
}

impl Held<'_> {
    /// Releases the lock, then reads the clock and accounts the hold. The
    /// caller's wake step comes after this.
    pub(crate) fn release(self, hold: &HoldStats) {
        let Self { ring, before_ns } = self;
        drop(ring);
        hold.record(before_ns, monotonic_ns());
    }
}

/// Tries `ring` without ever waiting or sleeping (design 19, 25.1).
/// `start_ns` is the caller's publication-start stamp and `budget_ns` how
/// long after it the thread keeps trying. The first try is unconditional.
/// Each later try is made only if a clock sample taken just before it is
/// still inside the budget, and a try that wins the lock keeps it, even if
/// preemption carried the thread past the deadline after that sample: the
/// budget bounds the trying, not when a record may be published. Validator
/// threads pass their budget; a mev service thread passes none (`0, 0`) for
/// the single try it retries on its next round.
pub(crate) fn try_lock_ring(
    ring: &Mutex<RingProducer>,
    start_ns: u64,
    budget_ns: u64,
) -> Option<Held<'_>> {
    bounded_try(
        || match ring.try_lock() {
            Ok(guard) => Some(guard),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        },
        start_ns,
        budget_ns,
        monotonic_ns,
    )
    .map(|(ring, before_ns)| Held { ring, before_ns })
}

/// The bounded try of [`try_lock_ring`], over any attempt and clock.
/// Returns what the attempt acquired with the clock sample taken just
/// before the attempt that acquired it.
///
/// The clock is read once before every attempt and never after one. The
/// sample before the first attempt decides nothing. A retry is made only
/// on a sample `now` with `start_ns <= now < start_ns + budget_ns`.
///
/// The WP1 clock reads 0 when `clock_gettime` fails. A start stamp of 0
/// allows no retry, and a sample of 0 or below `start_ns` (missing or
/// retrograde) ends the retries as a miss, so a persistent clock failure
/// cannot spin forever.
fn bounded_try<T>(
    mut attempt: impl FnMut() -> Option<T>,
    start_ns: u64,
    budget_ns: u64,
    mut clock: impl FnMut() -> u64,
) -> Option<(T, u64)> {
    let mut before_ns = clock();
    let deadline = start_ns.saturating_add(budget_ns);
    loop {
        if let Some(acquired) = attempt() {
            return Some((acquired, before_ns));
        }
        if start_ns == 0 {
            return None;
        }
        std::hint::spin_loop();
        before_ns = clock();
        if before_ns == 0 || before_ns < start_ns || before_ns >= deadline {
            return None;
        }
    }
}

/// `CLOCK_MONOTONIC` in nanoseconds; the clock of every `publish_ns`.
#[inline]
pub fn monotonic_ns() -> u64 {
    mev_api::abi::monotonic_ns()
}

/// Locks a mutex whose holders cannot panic; a poisoned lock is still used.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Supplies the content of `BANK_STATUS` (design 5.3). Called from the
/// `mevStatus` loop every period, so it must be cheap and must not block.
/// The prefix names the working slot and bank id; `publish_ns` and
/// `commit_seq` are filled in by the host.
///
/// Its destructor must not block either ([`HostConfig`], "Caller-supplied
/// code"). [`Host::set_status_source`] says which thread can run it.
pub trait StatusSource: Send + Sync {
    fn bank_status(&self) -> Option<BankStatus>;
}

/// A pool ring as it is owned: the producer and the private buffer its slice
/// encoders build a record body in before it is appended to the ring.
pub(crate) struct PoolRing {
    pub(crate) producer: RingProducer,
    /// [`feed_body_bytes`] long, allocated and written at host start; never
    /// grown, shrunk or reallocated afterwards.
    pub(crate) scratch: Vec<u8>,
}

pub(crate) struct PoolSlot {
    /// Private claim word (design 4.4).
    claimed: AtomicBool,
    /// Holds the ring while it is free.
    ring: Mutex<Option<PoolRing>>,
}

/// Dedicated SPSC ring slot reserved exclusively for deshredded transactions
/// (`solComplDataSet`), never handed to general pool/commit threads.
struct DeshredSlot {
    claimed: AtomicBool,
    ring: Mutex<Option<RingProducer>>,
}

/// Largest record body a feed ring of `feed_ring_bytes` carries: the
/// effective record maximum of that capacity under `max_record_bytes`, less
/// the record header. The one sizing rule of [`Host::max_feed_body`] and of
/// the pool rings' private buffers.
fn feed_body_bytes(limits: &Limits, feed_ring_bytes: u64) -> usize {
    let max_record = limits.ring_max_record(feed_ring_bytes);
    usize::try_from(u64::from(max_record).saturating_sub(mev_api::ring::HEADER_BYTES)).unwrap_or(0)
}

/// A pool ring's private buffer: `len` zero bytes, allocated fallibly and
/// initialized at host start.
fn pool_scratch(len: usize) -> Result<Vec<u8>, HostError> {
    let mut scratch = Vec::new();
    scratch
        .try_reserve_exact(len)
        .map_err(|_| HostError::Alloc)?;
    scratch.resize(len, 0);
    Ok(scratch)
}

/// Holds one of the fixed rings' locks from a test.
#[cfg(feature = "dev-context-only-utils")]
pub struct RingHold<'a>(#[allow(dead_code)] MutexGuard<'a, RingProducer>);

/// Result of a publish on the events ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventOutcome {
    Published {
        seq: u64,
    },
    /// No session is attached, or the host is stopping.
    Inactive,
    /// The lock was busy; counted in `dropped_events_contention`.
    Contended,
    /// The ring was full; counted by the ring itself.
    RingFull,
    /// The session was replaced meanwhile; discarded.
    Stale,
    Failed,
}

/// Outcome of a publish on a ring with a fixed owner. Every fixed record
/// fits every admitted feed ring ([`crate::check_feed_record_floor`]), so
/// a missing room is always a full ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FixedOutcome {
    Published(u64),
    /// The ring is full for now; retried, or counted as a ring loss.
    NoRoom,
    /// A service thread found ring 3's lock held: nothing was tried or
    /// counted, and the caller retries on its next round (design 25.1).
    Busy,
    Stale,
    /// Nothing was published. If the ring had accepted the offer, the
    /// record is a counted ring loss (design 26.2).
    Failed,
}

impl From<Publish> for FixedOutcome {
    fn from(outcome: Publish) -> Self {
        match outcome {
            Publish::Published { seq } => Self::Published(seq),
            Publish::RingFull => Self::NoRoom,
            Publish::Stale => Self::Stale,
            Publish::NoRing | Publish::TooLarge | Publish::Cancelled | Publish::Failed => {
                Self::Failed
            }
        }
    }
}

/// A host's gate with no session to tap.
const GATE_IDLE: u8 = 0;
/// A session is attached and publishers may tap it.
const GATE_ACTIVE: u8 = 1;
/// Stopping has been asked for. Final.
const GATE_STOPPED: u8 = 2;

/// The session a status is about.
enum ObservedSession {
    Attached(Arc<Session>),
    /// None: the generation and `mlock` outcome of the last one detached.
    Detached((u64, Option<i32>)),
}

/// What `mevStatus` (the admin RPC) reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostStatus {
    pub accepting: bool,
    /// A session is installed and this host's gate ([`Host::is_active`]),
    /// which every publisher checks first, is open for it. A session being
    /// installed is not attached before the gate opens. For the global host
    /// the hook gate ([`crate::enabled`]) is open by then too. A host that
    /// is being installed with a session already attached can read attached
    /// before [`crate::install`] has opened it, to a caller that did not get
    /// the host from [`crate::global_host`]. `false` from a request to stop
    /// on, also while the session is still installed.
    pub attached: bool,
    /// Generation of the attached session, or of the last one detached, also
    /// while its successor is being installed.
    pub generation: u64,
    /// `sub_version` of the filter in force, if a session has subscribed.
    pub sub_version: Option<u64>,
    /// The control protocol version the attached session runs at
    /// (`major << 16 | minor`, the lower of the two minors; design 28.7).
    /// `None` with no session attached.
    pub protocol_version: Option<u32>,
    /// What the attached session's runner said its module calls itself,
    /// cut to 64 bytes of printable ASCII by this host. `None` with no
    /// session attached, or one whose runner has not said (an older
    /// runner, or a module without `mev_module_info`).
    pub module_name: Option<String>,
    /// The module's own version text; as `module_name`.
    pub module_version: Option<String>,
    pub feed_rings: u32,
    pub pool_rings_claimed: u32,
    pub rings_high_watermark: u32,
    pub huge_pages: bool,
    pub mlocked: bool,
    pub commit_seq: u64,
    /// Replaced or detached sessions whose R is still mapped because a
    /// publisher has not released them yet.
    pub retired_sessions: u32,
    /// Regions R unmapped so far by `mevSession` (`reclaim_session_mappings`),
    /// whether or not their memory could be released.
    pub reclaimed_sessions: u64,
    /// Regions R of this host whose memory was released after their last
    /// validator-side reader left (design 23.2), on whichever thread retired
    /// them.
    pub released_sessions: u64,
    /// Regions R of this host whose memory could not be released: the
    /// kernel refused the hole punch. Never decreases. At
    /// `max_unreleased_sessions` no further session is admitted.
    pub unreleased_sessions: u64,
    /// errno of the latest refused release.
    pub release_errno: Option<i32>,
    /// The configured limit of `unreleased_sessions`.
    pub max_unreleased_sessions: u32,
    /// errno of the best-effort `mlock` of the R of the session
    /// `generation` names, if it failed.
    pub session_mlock_errno: Option<i32>,
    /// The feed memory policy (design 29.1): the outcome on the first
    /// region, V or an R, on which it did not take effect, kept from then
    /// on; else [`NumaPolicy::Inherited`] if V or a created R kept the
    /// creating thread's own policy (design 29.2); else V's
    /// ([`NumaPolicy::Applied`], or [`NumaPolicy::Off`] when turned off).
    pub feed_numa_policy: NumaPolicy,
    /// Direct feed wakes of the attached session that woke nobody (WP1's
    /// count; design 20.5).
    pub direct_zero_wakes: u64,
    /// Rounds of the `mevStatus` loop so far.
    pub status_ticks: u64,
    /// Largest lateness of an attached `mevStatus` tick past its absolute
    /// deadline so far, in nanoseconds (design 21.6, 23.10). Every
    /// deadline of the cadence is a tick: the one a wakeup was for, and
    /// those that passed during a wait or while a round overran, each
    /// measured when the service first saw it passed.
    pub status_late_max_ns: u64,
    /// Those ticks that were more than [`crate::LATE_TICK_NS`] late.
    pub status_late_ticks: u64,
    /// Timer slack of `mevStatus` as it read it back after setting it to
    /// 1 ns at its start; 0 before the service has started.
    pub status_timer_slack_ns: u64,
    pub totals: FeedTotals,
    /// The counters of the query channel, since the host started.
    pub query: QueryTotals,
    /// Whether `--mev-inject` is enabled on this host.
    pub inject_enabled: bool,
    /// The counters of the inject channel, since the host started.
    pub inject: InjectTotals,
}

pub struct Host {
    pub(crate) config: HostConfig,
    pub(crate) region: ValidatorRegion,
    pub(crate) control: ValidatorControl,
    pub(crate) session: ArcSwapOption<Session>,
    /// This host's gate, the instance copy of the hook gate: [`GATE_IDLE`],
    /// [`GATE_ACTIVE`] or [`GATE_STOPPED`]. [`Host::request_shutdown`] alone
    /// stores the last, with no lock. The other two change under the gate
    /// lock and by compare-exchange, so a stop is never overwritten.
    gate: AtomicU8,
    /// This host drives the process-global gate.
    pub(crate) is_global: AtomicBool,
    /// Attached session currently wants deshred (`SUB_WANT_DESHRED`).
    deshred_wanted: AtomicBool,
    commit_seq: AtomicU64,
    deshred_ring: Option<DeshredSlot>,
    deshred_ring_id: Option<u32>,
    pool: Vec<PoolSlot>,
    pool_free: AtomicU32,
    pub(crate) high_watermark: AtomicU32,
    status_ring: Mutex<RingProducer>,
    pub(crate) events_ring: Mutex<RingProducer>,
    pub(crate) standalone_ring: Mutex<RingProducer>,
    pub(crate) stats: Stats,
    /// `BANK_STATUS` must be published again (attach).
    pub(crate) status_dirty: AtomicBool,
    /// Generation an administrative detach was requested for; 0: none.
    /// A request for a budget is the session's own ([`Session::budget`]).
    admin_detach: AtomicU64,
    status_source: Mutex<StatusSlot>,
    /// The query-response ring (ring id K). Only `mevQuery` publishes on
    /// it, so this lock is never contended and no publisher waits for it.
    query_ring: Mutex<RingProducer>,
    /// The validator's consumed position of the session's query-request
    /// ring, mirrored to V. Only `mevQuery` writes it.
    pub(crate) query_tail: Mutex<QueryTail>,
    pub(crate) query_source: Mutex<QuerySlot>,
    pub(crate) query_stats: QueryStats,
    /// Ring 1 (`INJECT_RESULT`, design 4.4). Only `mevInject` publishes on it.
    inject_ring: Mutex<RingProducer>,
    /// The validator's consumed position of the session's inject ring,
    /// mirrored to V. Only `mevInject` writes it.
    pub(crate) inject_tail: Mutex<InjectTail>,
    pub(crate) inject_source: Mutex<InjectSlot>,
    pub(crate) inject_stats: InjectStats,
    /// Lock-free callback notified when the active session detaches, is
    /// replaced, or the host stops (used by `MevGate::on_detach`).
    detach_listener: ArcSwapOption<HostCallback>,
    /// Lock-free periodic metrics callback invoked by `mevStatus` alongside
    /// `mev-feed` / `mev-inject` datapoints (used by `MevGate` telemetry).
    gate_metrics_reporter: ArcSwapOption<HostCallback>,
    /// The deadline of the teardown and what is to be retired (design 25.7).
    pub(crate) teardown: Teardown,
    /// The baselines of the `mev-feed` datapoints, shared by `mevStatus`,
    /// which emits the periodic ones, and the join, which emits the final
    /// one.
    pub(crate) reporter: Mutex<service::Reporter>,
    /// Generation and `mlock` errno of the last session that was detached
    /// ((0, none) before the first), for a status taken with no session
    /// attached. Written in [`Host::end_session`], by `mevSession` or the
    /// teardown deadline, which counts the end and empties the session
    /// pointer under this lock;
    /// read by status calls that found the pointer empty. Never touched by
    /// a publisher, nor by an install.
    last_detached: Mutex<(u64, Option<i32>)>,
    /// The first failure of the feed memory policy has been logged.
    numa_policy_logged: AtomicBool,
    /// How often the recurring operator lines are logged. Used by
    /// `mevSession` only, with no other lock held.
    pub(crate) log_budgets: Budgets,
    /// Length of the session thread's retire list, for status.
    pub(crate) retired_sessions: AtomicU32,
    /// Regions R unmapped by `mevSession`. Written by that thread only.
    pub(crate) reclaimed_sessions: AtomicU64,
    /// Rounds of the `mevStatus` loop.
    pub(crate) status_ticks: AtomicU64,
    /// Lateness of the active cadence; written by `mevStatus` only.
    pub(crate) status_late_max_ns: AtomicU64,
    pub(crate) status_late_ticks: AtomicU64,
    /// Timer slack `mevStatus` read back after setting it; 0 before.
    status_timer_slack_ns: AtomicU64,
    accepting: AtomicBool,
    /// The `mevStatus` thread, once started; read without a lock by
    /// [`Host::request_shutdown`].
    service_thread: OnceLock<Thread>,
    pub(crate) threads: Mutex<Vec<JoinHandle<()>>>,
    /// Service thread spawns still to fail (tests).
    #[cfg(feature = "dev-context-only-utils")]
    fail_spawns: AtomicU32,
    /// What the `mev-feed` datapoints of this host carried, in order, once
    /// a test asked for it ([`Host::capture_feed_samples`]); `None`, and
    /// nothing is kept, otherwise.
    #[cfg(feature = "dev-context-only-utils")]
    feed_samples: Mutex<Option<Vec<service::FeedSample>>>,
    /// Holds one wake step for a test of this crate
    /// (`Host::stall_next_wake`).
    #[cfg(all(test, feature = "dev-context-only-utils"))]
    wake_gate: WakeGate,
    /// The service-window budget (`crate::epoch`): present on a host built
    /// by [`Host::new_validator`] where the build and CPU have a lock-free
    /// 128-bit compare-and-swap; the stock per-thread budget otherwise, and
    /// on every host built by [`Host::new`].
    pub(crate) windows: windows::Windows,
}

/// What [`Host::build`] is asked for: the proof that service windows can be
/// built, or the stock budget with the capability detected for it (for the
/// report; detected once per construction).
type WindowsChoice = Result<crate::epoch::LockFree, crate::epoch::Capability>;

mod windows;
#[cfg(feature = "dev-context-only-utils")]
pub use windows::ServiceAssessment;
pub use windows::ServiceWindowCapability;

/// The writer of the query-request ring's consumed position in V.
pub(crate) type QueryTail = mev_api::epoch::TaggedTailWriter<mev_api::shm::RwU64>;
/// The writer of the inject ring's consumed position in V.
pub(crate) type InjectTail = mev_api::epoch::TaggedTailWriter<mev_api::shm::RwU64>;

/// Lock-free callback wrapper stored in [`ArcSwapOption`].
struct HostCallback(Arc<dyn Fn() + Send + Sync>);

/// Where [`Host::set_status_source`] keeps the source.
#[derive(Default)]
struct StatusSlot {
    source: Option<Arc<dyn StatusSource>>,
    /// The host is being torn down: the source is not called or replaced
    /// any more.
    closed: bool,
}

/// Longest a stalled start of `mevStatus` waits to be released.
#[cfg(feature = "dev-context-only-utils")]
const START_STALL_MAX: std::time::Duration = std::time::Duration::from_secs(10);

#[cfg(feature = "dev-context-only-utils")]
static START_STALL: Mutex<Option<std::sync::mpsc::Receiver<()>>> = Mutex::new(None);

/// Holds the next `mevStatus` thread of this process that is told to go,
/// before its first step, until `release` receives or its sender is dropped,
/// for 10 s at most. The start itself has succeeded by then. For tests that
/// cannot reach the host before it is started.
#[cfg(feature = "dev-context-only-utils")]
pub fn stall_next_status_start(release: std::sync::mpsc::Receiver<()>) {
    *lock(&START_STALL) = Some(release);
}

#[cfg(feature = "dev-context-only-utils")]
fn pass_start_stall() {
    let stalled = lock(&START_STALL).take();
    if let Some(release) = stalled {
        // Released, abandoned or timed out: go on either way.
        let _ = release.recv_timeout(START_STALL_MAX);
    }
}

/// Datapoints a capturing test host keeps at most.
#[cfg(feature = "dev-context-only-utils")]
const FEED_SAMPLES_CAP: usize = 1024;

/// Longest a wake step a test stalled waits to be released.
#[cfg(all(test, feature = "dev-context-only-utils"))]
const WAKE_STALL_MAX: std::time::Duration = std::time::Duration::from_secs(10);

/// Lets a test hold the next wake step of this host where it starts, in
/// the real wake path and before its parked load, to look at the ring locks
/// meanwhile. Compiled into this crate's own tests only: no other build,
/// with the dev feature or without, does anything for it on a wake step.
#[cfg(all(test, feature = "dev-context-only-utils"))]
#[derive(Default)]
struct WakeGate {
    armed: AtomicBool,
    state: Mutex<WakeStall>,
    changed: std::sync::Condvar,
}

#[cfg(all(test, feature = "dev-context-only-utils"))]
#[derive(Default)]
struct WakeStall {
    /// Generation of the session whose wake step is, or was, held.
    generation: Option<u64>,
    released: bool,
}

#[cfg(all(test, feature = "dev-context-only-utils"))]
impl WakeGate {
    /// The start of a wake step for the session of `generation`: held here
    /// if a test armed the gate, until it is released or
    /// [`WAKE_STALL_MAX`] has passed.
    fn pass(&self, generation: u64) {
        if !self.armed.swap(false, SeqCst) {
            return;
        }
        let mut state = lock(&self.state);
        state.generation = Some(generation);
        self.changed.notify_all();
        drop(
            self.changed
                .wait_timeout_while(state, WAKE_STALL_MAX, |stall| !stall.released)
                .unwrap_or_else(PoisonError::into_inner),
        );
    }
}

impl Host {
    /// Creates region V (sealed, pre-faulted, locked best effort) and takes
    /// every producer this host owns. Starts no thread and opens no socket.
    /// On failure `config`, its callbacks included, is dropped on the calling
    /// thread.
    ///
    /// The explicit legacy constructor: the stock per-thread tap-share
    /// budget ([`crate::quota`]) and the staged `TX_COMMIT` route, whatever
    /// the CPU offers. The validator builds its host with
    /// [`Host::new_validator`].
    pub fn new(config: HostConfig) -> Result<Arc<Self>, HostError> {
        Self::build(config, Err(crate::epoch::Capability::detect()))
    }

    fn build(config: HostConfig, windows: WindowsChoice) -> Result<Arc<Self>, HostError> {
        let version = config.validator_version.as_bytes();
        if version.len() > 32 || version.contains(&0) {
            return Err(HostError::Config("validator_version"));
        }
        if config.timing.tap_share_window_ns < 1_000_000_000 {
            return Err(HostError::Config("tap_share_window_ns"));
        }
        if config.max_unreleased_sessions == 0 {
            return Err(HostError::Config(
                "max_unreleased_sessions must be at least 1",
            ));
        }
        // The attached cadence, and with it the stop latency (design 21.6).
        check_status_period(&config.timing)?;
        // Every fixed record, the 160-byte TX_COMMIT summary included, fits
        // every feed ring of an admitted host (design 21.3).
        check_feed_record_floor(&config.layout, &config.limits)?;
        let region = ValidatorRegion::create_with_numa_policy(
            &config.layout,
            &config.limits,
            config.feed_numa_policy,
        )?;
        let control = region.control()?;
        let shared = |ring_id: u32| -> Result<Mutex<RingProducer>, HostError> {
            Ok(Mutex::new(region.take_ring_producer(ring_id)?))
        };
        let status_ring = shared(RING_STATUS)?;
        let inject_ring = shared(RING_INJECT_RESULTS)?;
        let standalone_ring = shared(RING_STANDALONE_STORES)?;
        let events_ring = shared(RING_EVENTS)?;
        let query_ring = shared(region.layout().query_rsp_ring_id())?;
        let query_tail = Mutex::new(region.take_query_req_tail()?);
        let inject_tail = Mutex::new(region.take_inject_tail()?);
        let rings = region.layout().feed_ring_count();
        let (deshred_ring, deshred_ring_id, pool_start) =
            if config.reserve_deshred_ring && rings > FIRST_POOL_RING {
                let producer = region.take_ring_producer(FIRST_POOL_RING)?;
                (
                    Some(DeshredSlot {
                        claimed: AtomicBool::new(false),
                        ring: Mutex::new(Some(producer)),
                    }),
                    Some(FIRST_POOL_RING),
                    FIRST_POOL_RING.saturating_add(1),
                )
            } else {
                (None, None, FIRST_POOL_RING)
            };
        let pool_len = rings.saturating_sub(pool_start);
        let mut pool = Vec::new();
        pool.try_reserve_exact(usize::try_from(pool_len).map_err(|_| HostError::Alloc)?)
            .map_err(|_| HostError::Alloc)?;
        let scratch_len = feed_body_bytes(region.limits(), region.layout().feed_ring_bytes());
        for ring_id in pool_start..rings {
            let producer = region.take_ring_producer(ring_id)?;
            let scratch = pool_scratch(scratch_len)?;
            pool.push(PoolSlot {
                claimed: AtomicBool::new(false),
                ring: Mutex::new(Some(PoolRing { producer, scratch })),
            });
        }
        // Rings 0..4 have fixed owners and may hold data from the start.
        control.rings_high_watermark.store_seq_cst(FIRST_POOL_RING);
        let stats = Stats::new(config.stat_slots)?;
        log::info!(
            target: LOG_TARGET,
            "mev host: V is {} bytes, {rings} feed rings, report {:?}",
            region.layout().v_bytes(),
            region.report()
        );
        // Last before the host exists: epoch 1 opens on the service's clock
        // here, before any call can be served.
        let windows = windows::Windows::new(&config, windows)?;
        let host = Arc::new(Self {
            config,
            region,
            control,
            session: ArcSwapOption::const_empty(),
            gate: AtomicU8::new(GATE_IDLE),
            is_global: AtomicBool::new(false),
            deshred_wanted: AtomicBool::new(false),
            commit_seq: AtomicU64::new(1),
            deshred_ring,
            deshred_ring_id,
            pool,
            pool_free: AtomicU32::new(pool_len),
            high_watermark: AtomicU32::new(FIRST_POOL_RING),
            status_ring,
            events_ring,
            standalone_ring,
            stats,
            status_dirty: AtomicBool::new(false),
            admin_detach: AtomicU64::new(0),
            status_source: Mutex::new(StatusSlot::default()),
            query_ring,
            query_tail,
            query_source: Mutex::new(QuerySlot::default()),
            query_stats: QueryStats::default(),
            inject_ring,
            inject_tail,
            inject_source: Mutex::new(InjectSlot::default()),
            inject_stats: InjectStats::default(),
            detach_listener: ArcSwapOption::const_empty(),
            gate_metrics_reporter: ArcSwapOption::const_empty(),
            teardown: Teardown::new(),
            reporter: Mutex::new(service::Reporter::default()),
            last_detached: Mutex::new((0, None)),
            numa_policy_logged: AtomicBool::new(false),
            log_budgets: Budgets::default(),
            retired_sessions: AtomicU32::new(0),
            reclaimed_sessions: AtomicU64::new(0),
            status_ticks: AtomicU64::new(0),
            status_late_max_ns: AtomicU64::new(0),
            status_late_ticks: AtomicU64::new(0),
            status_timer_slack_ns: AtomicU64::new(0),
            accepting: AtomicBool::new(false),
            service_thread: OnceLock::new(),
            threads: Mutex::new(Vec::new()),
            #[cfg(feature = "dev-context-only-utils")]
            fail_spawns: AtomicU32::new(0),
            #[cfg(feature = "dev-context-only-utils")]
            feed_samples: Mutex::new(None),
            #[cfg(all(test, feature = "dev-context-only-utils"))]
            wake_gate: WakeGate::default(),
            windows,
        });
        host.log_numa_policy();
        Ok(host)
    }

    /// Logs the first region on which the feed memory policy did not take
    /// effect (design 29.1), once per host: after V is created, and on the
    /// session thread after each admission, whether or not it then
    /// succeeded.
    pub(crate) fn log_numa_policy(&self) {
        let Some((region, outcome)) = self.region.numa_policy().first_failure else {
            // Nothing failed yet.
            return;
        };
        if self.numa_policy_logged.swap(true, Relaxed) {
            return;
        }
        let errno = outcome.errno().unwrap_or(0);
        let region = match region {
            PolicyRegion::V => String::from("V"),
            PolicyRegion::R { generation } => format!("R of generation {generation}"),
        };
        log::warn!(
            target: LOG_TARGET,
            "mev host: feed memory policy not applied to {region} (errno {errno}); that region \
             is used without it; first failure only"
        );
    }

    /// Starts the `mevStatus` thread: deferred wakes, counter mirrors,
    /// `BANK_STATUS`, budgets and metrics.
    ///
    /// Everything the thread keeps for its lifetime (the tap-share window,
    /// a place in the join list) is allocated here first; on any failure,
    /// the thread spawn's included, nothing is started and the call may be
    /// retried on the same host.
    ///
    /// The new thread sets itself up before this returns (design 21.6): it
    /// checks `status_cpu` against its own inherited affinity before
    /// changing anything, sets its timer slack to 1 ns and, if configured,
    /// pins itself to `status_cpu`. Only that thread's attributes change. A
    /// setup failure is returned here after the thread has been joined.
    ///
    /// By the time this succeeds the thread is on the join list and the
    /// stream of `mev-feed` datapoints is open, so a later [`Host::join`]
    /// ends it with a final one however far the thread has got (design 25.7).
    /// [`HostError::Stopped`] if a join reached the shutdown deadline while
    /// this was under way; nothing is started then.
    pub fn start_service(self: &Arc<Self>) -> Result<(), HostError> {
        self.begin_start(ServiceThread::Status)?;
        let started = self.spawn_service();
        if started.is_err() {
            self.start_failed(ServiceThread::Status);
        }
        started
    }

    fn spawn_service(self: &Arc<Self>) -> Result<(), HostError> {
        let window = service::Window::new(self.stats.slot_count())?;
        self.reserve_thread_slot()?;
        let host = Arc::clone(self);
        // A cold, one-time handshake in two steps: the thread reports its
        // own setup, then waits until the starter has recorded it.
        let (ready, setup) = std::sync::mpsc::sync_channel(1);
        let (go, proceed) = std::sync::mpsc::sync_channel::<()>(1);
        let handle = self.spawn_thread("mevStatus", move || {
            let outcome = service::setup(&host.config).map(|slack| {
                host.status_timer_slack_ns.store(slack, Relaxed);
            });
            let set_up = outcome.is_ok();
            // The starter waits for this; a failed send leaves nothing to do.
            if ready.send(outcome).is_ok() && set_up && proceed.recv().is_ok() {
                #[cfg(feature = "dev-context-only-utils")]
                pass_start_stall();
                service::run(host);
            }
        })?;
        let outcome = setup.recv().unwrap_or(Err(HostError::Thread));
        if let Err(error) = outcome {
            // The thread returns right after sending; nothing of it is kept.
            let _ = handle.join();
            return Err(error);
        }
        let thread = handle.thread().clone();
        let committed = self.commit_start(ServiceThread::Status, handle, || {
            service::arm(self, window);
            // Set once: a successful start only gets here once.
            let _ = self.service_thread.set(thread);
        });
        if let Err(handle) = committed {
            // Never told to go, so it returns at once.
            drop(go);
            let _ = handle.join();
            return Err(HostError::Stopped);
        }
        // The thread is waiting for this.
        let _ = go.send(());
        Ok(())
    }

    /// Room in the join list for one more thread, so that recording a
    /// started thread cannot fail.
    pub(crate) fn reserve_thread_slot(&self) -> Result<(), HostError> {
        lock(&self.threads)
            .try_reserve(1)
            .map_err(|_| HostError::Alloc)
    }

    /// Spawns a named service thread. In tests, a pending injected failure
    /// fails it instead, as an OS refusal would.
    pub(crate) fn spawn_thread(
        &self,
        name: &str,
        body: impl FnOnce() + Send + 'static,
    ) -> Result<JoinHandle<()>, HostError> {
        #[cfg(feature = "dev-context-only-utils")]
        if self
            .fail_spawns
            .try_update(SeqCst, SeqCst, |left| left.checked_sub(1))
            .is_ok()
        {
            return Err(HostError::Thread);
        }
        std::thread::Builder::new()
            .name(name.to_string())
            .spawn(body)
            .map_err(|_| HostError::Thread)
    }

    /// Makes the next `count` service thread spawns of this host fail.
    #[cfg(feature = "dev-context-only-utils")]
    pub fn fail_next_spawns(&self, count: u32) {
        self.fail_spawns.store(count, SeqCst);
    }

    /// Opens the control socket and starts the `mevSession` thread. Called
    /// once startup replay has finished; no attach is possible before.
    pub fn start_accepting(self: &Arc<Self>) -> Result<(), HostError> {
        if self.accepting.swap(true, SeqCst) {
            return Err(HostError::AlreadyStarted);
        }
        // Claimed before anything is bound or spawned: a join waits for a
        // session thread that is being started, and a start that comes after
        // `mevStatus` has ended or a join has been through is refused here,
        // with no socket bound.
        if let Err(error) = self.begin_start(ServiceThread::Session) {
            self.accepting.store(false, SeqCst);
            return Err(error);
        }
        let started = self.spawn_session();
        if started.is_err() {
            // Nothing runs, and the start may be retried.
            self.start_failed(ServiceThread::Session);
            self.accepting.store(false, SeqCst);
        }
        started
    }

    fn spawn_session(self: &Arc<Self>) -> Result<(), HostError> {
        let (handle, go) = control::spawn(Arc::clone(self))?;
        if let Err(handle) = self.commit_start(ServiceThread::Session, handle, || ()) {
            // Never told to go, so it removes the socket and returns.
            drop(go);
            let _ = handle.join();
            return Err(HostError::Stopped);
        }
        // The thread is waiting for this.
        let _ = go.send(());
        Ok(())
    }

    /// Closes this host's gate for good, asks both service threads to stop
    /// and starts the deadline of the teardown ([`Host::begin_teardown`]).
    /// Never blocks; may be called under any lock.
    ///
    /// No publisher is admitted once this has returned: [`Self::is_active`]
    /// is `false` and stays so, whatever is installed afterwards. A tap or a
    /// standalone store admitted before keeps its session until it is
    /// dropped, and the teardown waits for it up to its deadline. A
    /// standalone store that has yet to publish counts its matches as stale.
    ///
    /// The hook gate ([`crate::enabled`]) is not written here, which would
    /// take a lock. For the global host it can stay open until `mevSession`
    /// or the teardown deadline clears the session, or the host is removed or
    /// replaced; a hook that gets through meanwhile is refused by the host.
    /// With `mevSession` stuck and nobody joining, that has no time limit.
    pub fn request_shutdown(&self) {
        self.begin_teardown();
        self.gate.store(GATE_STOPPED, SeqCst);
        self.unpark_service();
        self.notify_detach();
    }

    /// Stops the host if the replay Finalizer's exit flag is up, without
    /// waiting, and says whether it is. Each service thread asks every
    /// round. The flag carries no time of its own: the teardown deadline
    /// counts from the first request, which for the flag is when one of
    /// them first sees it.
    pub(crate) fn stop_on_exit_flag(&self) -> bool {
        let raised = self
            .config
            .exit
            .as_ref()
            .is_some_and(|exit| exit.load(Relaxed));
        if raised {
            self.request_shutdown();
        }
        raised
    }

    /// Waits for both service threads, one that is being started included,
    /// and then emits the final `mev-feed` datapoint of a started service.
    /// `mevSession` ends the session with `Detach { shutdown }`, removes the
    /// socket and waits for every retired session to be released by its last
    /// publisher, so R is never unmapped on another thread.
    ///
    /// Once stopping has been asked for, this returns within 2 s of the
    /// first request whatever the publishers and service threads are doing
    /// (design 25.7). A publisher need not have stopped: not every thread
    /// that publishes is one the validator joins first. A service thread may
    /// be stuck in a callback. This calls no caller-supplied callback and
    /// destroys none; the outside code it does run is the logger, which the
    /// bound cannot cover.
    /// At the deadline, what is still pinned is logged and stays in memory
    /// until the process exits, and a thread that has not exited is logged
    /// and detached. A start still under way then is refused. With no request
    /// to stop, this waits for as long as the threads run.
    ///
    /// The final datapoint is emitted from here and nowhere else, once, after
    /// every thread has been joined or detached. It describes the teardown as
    /// it is at that moment, however late the call was made: it is incomplete
    /// if a pin is still outstanding or a thread was detached. A pin released
    /// after the deadline, or a thread that exited late and was joined, does
    /// not count against it. If no join is ever made there is no final
    /// datapoint. Concurrent calls take turns, and none returns before the
    /// first has emitted it.
    ///
    /// Once this has returned after a request to stop, `mevSession` cannot be
    /// started any more.
    ///
    /// Must not be called from inside a tap, whose own pin it would wait the
    /// whole time for, or while holding a lock a publishing thread may
    /// need.
    pub fn join(&self) {
        self.join_threads();
    }

    /// [`Host::request_shutdown`] followed by [`Host::join`].
    pub fn shutdown(&self) {
        self.request_shutdown();
        self.join();
    }

    pub fn config(&self) -> &HostConfig {
        &self.config
    }

    /// Whether [`HostConfig::excluded_url`] holds a URL now (design 30).
    /// One lock-free load; cold.
    pub fn attach_excluded(&self) -> bool {
        self.config
            .excluded_url
            .as_ref()
            .is_some_and(|url| url.is_set())
    }

    pub fn limits(&self) -> &Limits {
        self.region.limits()
    }

    /// Largest record body a feed ring (pool ring or ring 2) carries: the
    /// effective record maximum of the ring capacity under
    /// `max_record_bytes`, less the record header.
    pub fn max_feed_body(&self) -> usize {
        feed_body_bytes(self.limits(), self.region.layout().feed_ring_bytes())
    }

    /// Whether this host has an active session whose subscription wants
    /// deshredded transactions (`SUB_WANT_DESHRED`).
    #[inline(always)]
    pub fn deshred_wanted(&self) -> bool {
        self.is_active() && self.deshred_wanted.load(Relaxed)
    }

    /// Ring id of the dedicated SPSC deshred feed ring, if reserved.
    pub fn deshred_ring_id(&self) -> Option<u32> {
        self.deshred_ring_id
    }

    /// Updates `self.deshred_wanted` and, when globally installed, the
    /// process-global fast flag. Called on filter swaps.
    pub(crate) fn sync_deshred_wanted(&self, want: bool) {
        let _gate = global::gate_lock();
        self.deshred_wanted.store(want, SeqCst);
        if self.is_global.load(SeqCst) {
            global::set_deshred_wanted(want && self.is_ready());
        }
    }

    /// This host's gate: a session is attached, stopping has not been asked
    /// for and publishers may tap. One relaxed load, which orders nothing
    /// else.
    #[inline(always)]
    pub fn is_active(&self) -> bool {
        self.gate.load(Relaxed) == GATE_ACTIVE
    }

    /// [`Self::is_active`] for what is reported. Cold.
    ///
    /// An acquire load: if it returns `true` for a promotion of the global
    /// host, the opening of the hook gate before it happens before whatever
    /// the caller does next, so a later [`crate::enabled`] sees it unless the
    /// gate has changed again. A host that became ready before it was
    /// installed has no hook gate to publish with its readiness; there the
    /// installed pointer ([`crate::global_host`]) carries it.
    pub(crate) fn is_ready(&self) -> bool {
        self.gate.load(Acquire) == GATE_ACTIVE
    }

    /// Whether stopping has been asked for ([`Self::request_shutdown`]).
    /// Cold.
    pub(crate) fn stop_requested(&self) -> bool {
        self.gate.load(Acquire) == GATE_STOPPED
    }

    /// A handle for one publishing thread. Warms the session pointer's
    /// per-thread reader state so the first tap does not allocate for it.
    pub fn publisher(self: &Arc<Self>) -> Publisher {
        Publisher::new(Arc::clone(self))
    }

    /// Installs or clears a lock-free detach listener invoked whenever the
    /// active session detaches, is replaced, or the host shuts down.
    pub fn set_detach_listener(&self, listener: Option<Arc<dyn Fn() + Send + Sync>>) {
        let wrapped = listener.map(|cb| Arc::new(HostCallback(cb)));
        drop(self.detach_listener.swap(wrapped));
    }

    /// Invokes the registered detach listener, if any. Lock-free load.
    pub(crate) fn notify_detach(&self) {
        if let Some(cb) = self.detach_listener.load().as_deref() {
            (cb.0)();
        }
    }

    /// Installs or clears a periodic gate-metrics reporter invoked by
    /// `mevStatus` on each periodic metrics interval.
    pub fn set_gate_metrics_reporter(&self, reporter: Option<Arc<dyn Fn() + Send + Sync>>) {
        let wrapped = reporter.map(|cb| Arc::new(HostCallback(cb)));
        drop(self.gate_metrics_reporter.swap(wrapped));
    }

    /// Invokes the periodic gate-metrics reporter, if any.
    pub(crate) fn report_gate_metrics(&self) {
        if let Some(cb) = self.gate_metrics_reporter.load().as_deref() {
            (cb.0)();
        }
    }

    /// Drops the gate-metrics reporter on `mevStatus` exit so its destructor
    /// never runs on a later `Host::join` or host drop.
    pub(crate) fn retire_gate_metrics_reporter(&self) {
        drop(self.gate_metrics_reporter.swap(None));
    }

    /// Borrows the currently active session's [`Filter`] lock-free without
    /// cloning an `Arc<Session>` or `Arc<Filter>` past the closure, so filter
    /// activation barriers and session retirement cannot be delayed.
    #[inline]
    pub fn with_active_filter<R>(&self, f: impl FnOnce(&crate::filter::Filter) -> R) -> Option<R> {
        if !self.is_active() {
            return None;
        }
        let session = self.session.load();
        let session = session.as_deref()?;
        let filter = session.filter.load();
        Some(f(&filter))
    }

    /// Whether `--mev-inject` is configured and the currently attached session
    /// negotiated protocol `>= 1.6` (`WELCOME_CAP_GATE`).
    pub fn active_session_gate_capable(&self) -> bool {
        if !self.config.inject_enabled || !self.is_active() {
            return false;
        }
        self.session
            .load()
            .as_deref()
            .is_some_and(|session| session.protocol_minor >= mev_api::control::MINOR_GATE)
    }

    /// Replaces the source of `BANK_STATUS`. After
    /// [`Host::close_status_source`] the argument is not taken. Whichever
    /// source is not kept is released here with no lock held, so its
    /// destructor may call back into the host, though it must not block
    /// ([`HostConfig`], "Caller-supplied code").
    ///
    /// The destructor runs on the thread that releases the last reference.
    /// Unless the caller keeps one of its own, that is:
    ///
    /// - for a replaced source, this thread, or `mevStatus` if it is still
    ///   in a call to it;
    /// - for a source not taken, this thread;
    /// - for the source installed when `mevStatus` ends, `mevStatus`;
    /// - if `mevStatus` never started, a failed start included, whichever
    ///   thread destroys the host.
    pub fn set_status_source(&self, source: Option<Arc<dyn StatusSource>>) {
        let unused = {
            let mut slot = lock(&self.status_source);
            if slot.closed {
                source
            } else {
                std::mem::replace(&mut slot.source, source)
            }
        };
        self.status_dirty.store(true, Relaxed);
        drop(unused);
    }

    /// For a teardown: the status source is not called or replaced any more.
    /// `mevStatus` drops it as it ends, whoever asked it to stop, within the
    /// bound of [`Host::join`]. If that thread is detached, the source stays
    /// alive with it, and if it never started, with the host. Never blocks on
    /// the source.
    pub fn close_status_source(&self) {
        lock(&self.status_source).closed = true;
    }

    pub(crate) fn status_source(&self) -> Option<Arc<dyn StatusSource>> {
        let slot = lock(&self.status_source);
        slot.source.clone().filter(|_| !slot.closed)
    }

    /// Closes the slot and drops its source, on the calling thread and with
    /// no lock held. `mevStatus` ends with this, so that the source's
    /// destructor is never left to whoever drops the host last.
    pub(crate) fn retire_status_source(&self) {
        let source = {
            let mut slot = lock(&self.status_source);
            slot.closed = true;
            slot.source.take()
        };
        drop(source);
    }

    /// Requests an administrative detach (`mevDetach`) of the session
    /// installed right now, which may be one not yet reported attached
    /// because its gate is still closed. Returns `false`, and requests
    /// nothing, when none is installed. The request names that session's
    /// generation, so it can never detach a successor; the session thread
    /// carries it out. A stopping host takes the request too while its
    /// session is installed, but a session thread that has seen the stop
    /// ends the session as a shutdown instead.
    pub fn request_detach(&self) -> bool {
        self.request_detach_generation().is_some()
    }

    /// [`Self::request_detach`] returning the one generation it sampled and
    /// queued (`mevDetach` reports exactly this value), or `None` when no
    /// session is installed.
    pub fn request_detach_generation(&self) -> Option<u64> {
        let generation = self
            .session
            .load()
            .as_deref()
            .map_or(0, |session| session.generation);
        if generation == 0 {
            return None;
        }
        Self::post_detach(&self.admin_detach, generation);
        Some(generation)
    }

    /// Asks for the session of a stock publisher's `crossing` to be detached
    /// for that thread's tap share; never for bytes (design 21.3). Posted to
    /// that session itself, and only while it is installed: a replaced one
    /// is never detached twice, nor its successor for it. `mevStatus` posts
    /// its own requests to the session it holds. No lock, sleep or
    /// allocation.
    #[cold]
    pub(crate) fn post_budget_detach(&self, crossing: Crossing) {
        let installed = self.session.load();
        if let Some(session) = installed.as_deref()
            && session.generation == crossing.generation
        {
            session
                .budget
                .post_stock_share(crossing.generation, crossing.observed_ppm);
        }
    }

    /// Posts an administrative request for `generation`. Generations only grow,
    /// so the pending word keeps the newest: a delayed call that sampled an
    /// older session can never overwrite a newer pending request (it is
    /// dropped as stale when taken), and a newer request always replaces an
    /// older one.
    fn post_detach(pending: &AtomicU64, generation: u64) {
        pending.fetch_max(generation, SeqCst);
    }

    /// Takes the pending administrative request if it is for the live session
    /// `generation`. One for an older generation is stale and is dropped; one
    /// for a newer generation is left pending. With no live session
    /// (`generation` 0) everything is stale.
    pub(crate) fn take_admin_detach(&self, generation: u64) -> bool {
        // A newer pending value (`Err`) is left in place and reads as 0.
        let pending = self
            .admin_detach
            .try_update(SeqCst, SeqCst, |value| {
                (generation == 0 || value <= generation).then_some(0)
            })
            .unwrap_or_default();
        generation != 0 && pending == generation
    }

    /// The end selected for the live `session` from the requests observed,
    /// if any: an administrative one, otherwise one for a budget
    /// ([`BudgetRequests::requested`]). The budget requests are read first,
    /// so one that arrives after that misses this decision. The
    /// administrative request is consumed; those for a budget stay with the
    /// session, which ends.
    ///
    /// [`BudgetRequests::requested`]: crate::detach::BudgetRequests::requested
    pub(crate) fn requested_end(&self, session: &Session) -> Option<End> {
        let budget = session.budget.requested(session.generation);
        if self.take_admin_detach(session.generation) {
            Some(End::Administrative)
        } else if session.query_fault.load(Relaxed) || session.inject_fault.load(Relaxed) {
            // `mevQuery` or `mevInject` found its inbound ring broken or
            // exceeded the bad-request threshold.
            Some(End::Protocol)
        } else {
            budget.map(End::Budget)
        }
    }

    /// [`Self::requested_end`], after which nothing is requested: for tests
    /// that keep the session and post to it again.
    #[cfg(test)]
    pub(crate) fn take_requested_end(&self, session: &Session) -> Option<End> {
        let end = self.requested_end(session);
        session.budget.take(session.generation);
        end
    }

    /// What the runner would be told of the end requested for `generation`,
    /// taken as the session thread takes it: from the installed session if it
    /// is that one. For 0 (no live session) every request is dropped.
    #[cfg(test)]
    pub(crate) fn take_detach(&self, generation: u64) -> Option<mev_api::control::DetachReason> {
        let installed = self.session.load();
        match installed.as_deref() {
            Some(session) if session.generation == generation => {
                self.take_requested_end(session).and_then(End::wire)
            }
            installed => {
                self.take_admin_detach(generation);
                if let Some(session) = installed
                    && generation == 0
                {
                    session.budget.take(session.generation);
                }
                None
            }
        }
    }

    /// Reserves a contiguous block of `count` sequence numbers and returns
    /// the first (design 5.6). Called after the store, inside the exclusion
    /// window, while the tap still holds its filter.
    #[inline]
    pub(crate) fn reserve_seq(&self, count: u64) -> u64 {
        self.commit_seq.fetch_add(count, SeqCst)
    }

    /// The activation watermark: every block reserved so far is below it.
    pub(crate) fn seq_watermark(&self) -> u64 {
        self.commit_seq.load(SeqCst)
    }

    /// What became of the memory of this host's retired sessions (design
    /// 23.2): the region's own account, which every management path that
    /// retires an R writes to, and the one the admission limit is checked
    /// against (`ValidatorRegion::admit_session`). Cold.
    pub(crate) fn release_report(&self) -> ReleaseReport {
        self.region.release_report()
    }

    /// Makes the next `count` retirements of this host's sessions fail to
    /// release their memory with `errno`, as a kernel that refuses the
    /// hole punch would; they are accounted in the region's own ledger
    /// like real failures.
    #[cfg(feature = "dev-context-only-utils")]
    pub fn fail_next_releases(&self, count: u32, errno: i32) {
        self.region.fail_next_releases(count, errno);
    }

    pub fn status(&self) -> HostStatus {
        self.status_of(&self.observe_session())
    }

    /// The session publishers can tap at this moment, pinned, or else the
    /// last one detached (design 23.9). Cold.
    ///
    /// Read under the lock [`Self::end_session`] holds while it closes the
    /// gate and empties the pointer, so no detach is half done. An install
    /// can be: its session is in the pointer before the gate opens, and
    /// until then the pair of the last detached session stands (zero and
    /// none before the first). A replacement leaves the gate open. A stop
    /// closes it ahead of the detach, so until the shutdown has detached the
    /// session, the pair of the one detached before it stands.
    fn observe_session(&self) -> ObservedSession {
        let detached = lock(&self.last_detached);
        match self.session.load_full() {
            Some(session) if self.is_ready() => ObservedSession::Attached(session),
            _ => ObservedSession::Detached(*detached),
        }
    }

    /// [`Self::status`] of what [`Self::observe_session`] saw. Everything
    /// said about an attached session is read from that one object: its
    /// generation, its `mlock` outcome, its filter and its wake count.
    fn status_of(&self, observed: &ObservedSession) -> HostStatus {
        let (session, (generation, session_mlock_errno)) = match observed {
            ObservedSession::Attached(session) => (
                Some(session.as_ref()),
                (session.generation, session.mlock_errno),
            ),
            ObservedSession::Detached(last) => (None, *last),
        };
        let filter = session.map(Session::filter_full);
        let module = session.and_then(|session| session.module.get());
        let report = self.region.report();
        let release = self.release_report();
        let rings = self.region.layout().feed_ring_count();
        HostStatus {
            accepting: self.accepting.load(Relaxed),
            attached: session.is_some(),
            generation,
            sub_version: filter
                .filter(|filter| filter.is_subscribed())
                .map(|filter| filter.sub_version()),
            protocol_version: session.map(|session| {
                mev_api::abi::mev_version(mev_api::control::PROTOCOL_MAJOR, session.protocol_minor)
            }),
            module_name: module.map(|module| module.name.clone()),
            module_version: module.map(|module| module.version.clone()),
            feed_rings: rings,
            pool_rings_claimed: u32::try_from(self.pool.len())
                .unwrap_or(0)
                .saturating_sub(self.pool_free.load(Relaxed)),
            rings_high_watermark: self.high_watermark.load(Relaxed),
            huge_pages: report.page_kind == PageKind::Huge2M,
            mlocked: report.mlock_errno.is_none(),
            commit_seq: self.commit_seq.load(Relaxed),
            retired_sessions: self.retired_sessions.load(Relaxed),
            reclaimed_sessions: self.reclaimed_sessions.load(Relaxed),
            released_sessions: release.released,
            unreleased_sessions: release.unreleased,
            release_errno: release.last_errno,
            max_unreleased_sessions: self.config.max_unreleased_sessions,
            session_mlock_errno,
            feed_numa_policy: self.region.numa_policy().outcome(),
            direct_zero_wakes: session.map_or(0, |session| session.wake.direct_zero_wakes()),
            status_ticks: self.status_ticks.load(Relaxed),
            status_late_max_ns: self.status_late_max_ns.load(Relaxed),
            status_late_ticks: self.status_late_ticks.load(Relaxed),
            status_timer_slack_ns: self.status_timer_slack_ns.load(Relaxed),
            totals: self.stats.totals(),
            query: self.query_totals(),
            inject_enabled: self.config.inject_enabled,
            inject: self.inject_totals(),
        }
    }

    // ---- session pointer (session thread, or the teardown deadline) ----

    /// Makes `session` the current one. Returns the session it replaced,
    /// which the caller retires. `mevSession` installs with
    /// [`Host::promote_session`]; this is for tests.
    #[cfg(test)]
    pub(crate) fn install_session(&self, session: Arc<Session>) -> Option<Arc<Session>> {
        self.prepare_session(&session);
        let previous = self.swap_session_in(session);
        if previous.is_some() {
            self.notify_detach();
        }
        self.session_installed();
        previous
    }

    /// What an install does before any producer can reach `session`.
    pub(crate) fn prepare_session(&self, session: &Session) {
        let generation = session.generation;
        // A host with service windows budgets every session it installs.
        debug_assert!(
            self.service_windows().is_none() || session.ledger().is_some(),
            "a session of a host with service windows has its ledger"
        );
        if let Some(errno) = session.mlock_errno
            && let Some(suppressed) = self.log_budgets.mlock.admit(log::Level::Warn)
        {
            log::warn!(
                target: LOG_TARGET,
                "mev host: mlock of R for generation {generation} failed (errno \
                 {errno}){suppressed}"
            );
        }
        // The generation starts here (design 23.6): its deferred-wake
        // windows are counted from this reading of the publication clock,
        // set before any producer can reach the session.
        session.wake.start(monotonic_ns());
    }

    /// Publishes `session` in the pointer and opens the gate, which stays
    /// shut on a stopped host. Only memory is written: this runs under the
    /// custody lock.
    pub(crate) fn swap_session_in(&self, session: Arc<Session>) -> Option<Arc<Session>> {
        self.swap_session_in_stepped(session, || ())
    }

    /// [`Self::swap_session_in`], running `between` after the first of its
    /// two stores into V, so that a test can look at what a runner would see
    /// there.
    fn swap_session_in_stepped(
        &self,
        session: Arc<Session>,
        between: impl FnOnce(),
    ) -> Option<Arc<Session>> {
        // LIVE first (design 33). A runner reads the generation and then
        // this word, and leaves if it finds its own generation detached.
        // After an earlier detach the word still says DETACHED, so it has to
        // change before the new generation can be seen.
        self.control
            .validator_state
            .store_seq_cst(VALIDATOR_STATE_LIVE);
        between();
        // The generation second: whoever reads it and then the state finds
        // the LIVE stored above, or a later detach of this session.
        self.control.generation.store_seq_cst(session.generation);
        let want_deshred = session.filter.load().want_deshred();
        let previous = self.session.swap(Some(session));
        self.deshred_wanted.store(want_deshred, SeqCst);
        self.set_active(true);
        previous
    }

    /// Tells those waiting that a session was installed.
    pub(crate) fn session_installed(&self) {
        self.status_dirty.store(true, Relaxed);
        self.wake_feed();
        self.unpark_service();
    }

    /// Ends the current session as `end` if it is `generation`, and counts
    /// that. A late fault of an earlier session cannot detach its successor.
    /// Of two callers for one session, one is told it ended it, and only its
    /// `end` is counted. The other finds the count there: the final interval
    /// cannot miss an end whose session is gone.
    pub(crate) fn end_session(&self, generation: u64, end: End) -> bool {
        self.clear(generation, Some(end))
    }

    /// [`Self::end_session`] without a count, for tests of what else it does.
    #[cfg(test)]
    pub(crate) fn clear_session(&self, generation: u64) -> bool {
        self.clear(generation, None)
    }

    fn clear(&self, generation: u64, end: Option<End>) -> bool {
        {
            // What a status reports while no session is attached, written
            // with the swap that makes it true (design 23.9): a status
            // that finds the pointer empty under this lock reads this
            // session's pair, never an older or a newer one.
            let mut last = lock(&self.last_detached);
            let current = self
                .session
                .load()
                .as_deref()
                .filter(|session| session.generation == generation)
                .map(|session| (session.generation, session.mlock_errno));
            let Some(detached) = current else {
                return false;
            };
            // Before anything shows that the session is gone, and under the
            // lock a losing caller takes: it reads this count afterwards.
            if let Some(end) = end {
                self.stats.count_end(end);
            }
            self.set_active(false);
            self.control
                .validator_state
                .store_seq_cst(VALIDATOR_STATE_DETACHED);
            *last = detached;
            // The session is also held for retirement.
            drop(self.session.swap(None));
        }
        self.wake_feed();
        self.notify_detach();
        true
    }

    /// Opens or closes this host's gate and, for the global host, the hook
    /// gate: the hook gate opens first and closes last, so whoever finds the
    /// host ready ([`Self::is_ready`]) finds the hook gate open. A stopped
    /// host is not opened: asked to, this closes the hook gate instead.
    fn set_active(&self, value: bool) {
        self.set_active_stepped(value, || ());
    }

    /// [`Self::set_active`], running `between` after the first of its two
    /// writes, so that a test can look at what a reader would see there.
    /// `between` runs under the gate lock.
    fn set_active_stepped(&self, value: bool, between: impl FnOnce()) {
        let _gate = global::gate_lock();
        let is_global = self.is_global.load(SeqCst);
        if value && !self.stop_requested() {
            let want = self.deshred_wanted.load(SeqCst);
            if is_global {
                global::set_gate(true);
                global::set_deshred_wanted(want);
            }
            between();
            // A stop takes no lock, so one can have arrived since the check.
            // It stays, and the hook gate is taken down again before the gate
            // lock is released.
            let opened = self
                .gate
                .compare_exchange(GATE_IDLE, GATE_ACTIVE, SeqCst, SeqCst);
            if opened == Err(GATE_STOPPED) && is_global {
                global::set_gate(false);
                global::set_deshred_wanted(false);
            }
        } else {
            // Fails, leaving it as it is, if the gate is idle or stopped.
            let _ = self
                .gate
                .compare_exchange(GATE_ACTIVE, GATE_IDLE, SeqCst, SeqCst);
            self.deshred_wanted.store(false, SeqCst);
            between();
            if is_global {
                global::set_gate(false);
                global::set_deshred_wanted(false);
            }
        }
    }

    /// Marks V detached (shutdown with no session attached).
    pub(crate) fn mark_detached(&self) {
        self.control
            .validator_state
            .store_seq_cst(VALIDATOR_STATE_DETACHED);
        self.wake_feed();
    }

    /// The clock of `mevStatus`; injectable for tests.
    pub(crate) fn status_now(&self) -> u64 {
        match &self.config.status_clock {
            Some(clock) => clock(),
            None => monotonic_ns(),
        }
    }

    /// Changes the feed wake word and wakes every waiter, unaccounted. Only
    /// for session transitions (attach, detach, shutdown), which section 20
    /// lets wake old waiters; everything else goes through
    /// [`Host::wake_after`].
    pub(crate) fn wake_feed(&self) {
        self.control.feed_wake.bump();
        let _ = self.control.feed_wake.wake(u32::MAX);
    }

    /// Lock-free: the handle is set once, when the thread starts.
    fn unpark_service(&self) {
        if let Some(thread) = self.service_thread.get() {
            thread.unpark();
        }
    }

    // ---- pool ----

    /// Claims a free pool ring: the private claim word first, then the
    /// producer and its private buffer are moved out of the slot together.
    /// `None` when the pool is exhausted.
    pub(crate) fn claim_ring(&self) -> Option<(usize, PoolRing)> {
        if self.pool_free.load(Relaxed) == 0 {
            return None;
        }
        for (index, slot) in self.pool.iter().enumerate() {
            if slot
                .claimed
                .compare_exchange(false, true, Acquire, Relaxed)
                .is_err()
            {
                continue;
            }
            // Only the claimant touches the slot's mutex from here on; a
            // releasing thread stores the producer before it clears the
            // claim word, so the lock is free.
            let taken = match slot.ring.try_lock() {
                Ok(mut guard) => guard.take(),
                Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner().take(),
                Err(TryLockError::WouldBlock) => None,
            };
            let Some(ring) = taken else {
                slot.claimed.store(false, Release);
                continue;
            };
            self.pool_free.fetch_sub(1, Relaxed);
            // Release: `mevStatus` loads it with Acquire (`service::tick`).
            // The claim is made before anything is published on the ring.
            self.high_watermark
                .fetch_max(ring.producer.ring_id().saturating_add(1), Release);
            return Some((index, ring));
        }
        None
    }

    /// Returns a pool ring, with its private buffer. Its cursors and
    /// sequences continue with the next claimant.
    ///
    /// Order: the ring is stored, then the slot is counted free, and
    /// only then is the claim word cleared (Release). A claimant can win
    /// the slot only through its Acquire compare-exchange of that word, so
    /// its decrement always follows this increment: `pool_free` never
    /// counts a claimable slot late and never wraps below 0, whatever the
    /// number of concurrent claimants. A scan may still race a release in
    /// progress and miss the slot; that is the existing best-effort claim.
    pub(crate) fn release_ring(&self, index: usize, ring: PoolRing) {
        let Some(slot) = self.pool.get(index) else {
            return;
        };
        *lock(&slot.ring) = Some(ring);
        self.pool_free.fetch_add(1, Relaxed);
        slot.claimed.store(false, Release);
    }

    /// Claims the dedicated SPSC deshred ring (`solComplDataSet`). Returns
    /// `None` if no deshred ring was reserved or another thread already holds
    /// it. Never hands out a general pool ring.
    pub(crate) fn claim_deshred_ring(&self) -> Option<RingProducer> {
        let slot = self.deshred_ring.as_ref()?;
        if slot
            .claimed
            .compare_exchange(false, true, Acquire, Relaxed)
            .is_err()
        {
            return None;
        }
        let taken = match slot.ring.try_lock() {
            Ok(mut guard) => guard.take(),
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner().take(),
            Err(TryLockError::WouldBlock) => None,
        };
        let Some(ring) = taken else {
            slot.claimed.store(false, Release);
            return None;
        };
        self.high_watermark
            .fetch_max(ring.ring_id().saturating_add(1), Release);
        Some(ring)
    }

    /// Returns the dedicated SPSC deshred ring when its owning publisher drops.
    pub(crate) fn release_deshred_ring(&self, ring: RingProducer) {
        let Some(slot) = self.deshred_ring.as_ref() else {
            return;
        };
        *lock(&slot.ring) = Some(ring);
        slot.claimed.store(false, Release);
    }

    // ---- rings with a fixed owner ----

    /// Offers one fixed record on `ring`, with the room checked first when
    /// `check_room`. Touches the ring only: counting the record and its
    /// wake step are the caller's, with [`Offered::finish`], and for ring 3
    /// after the lock is released (design 25.1). Reads no clock. The room
    /// check and the offer use the one tail and the one length of `fixed`.
    fn offer_fixed(ring: &mut RingProducer, fixed: &Fixed<'_>, check_room: bool) -> Offered {
        let Fixed {
            tail,
            len,
            kind,
            body,
            now_ns,
        } = *fixed;
        if check_room {
            match ring.has_room(tail, len) {
                Ok(true) => {}
                // Nothing was offered, so nothing is lost or counted, but
                // a parked consumer of a full ring must run.
                Ok(false) => return Offered::owed(Publish::RingFull, now_ns),
                Err(PublishError::StaleSession) => {
                    return Offered::quiet(Publish::Stale, now_ns);
                }
                Err(_) => return Offered::quiet(Publish::Failed, now_ns),
            }
        }
        // The body is exact, so only a ring store error or a failed commit
        // can lose it after the offer; that is then a counted ring loss.
        complete_record(
            ring,
            tail,
            kind,
            body.len(),
            len,
            now_ns,
            |reservation, _| reservation.append(body).map_err(|_| FillError::Failed),
        )
    }

    /// [`Self::offer_fixed`] with its count and its wake step, all under
    /// the caller's lock: ring 0, which only `mevStatus` publishes on.
    #[allow(clippy::too_many_arguments)]
    fn publish_fixed(
        &self,
        ring: &mut RingProducer,
        session: &Session,
        bucket: &mut TokenBucket,
        stats: &StatSlot,
        kind: u16,
        body: &[u8],
        now_ns: u64,
        check_room: bool,
    ) -> FixedOutcome {
        let Some(fixed) = Fixed::new(session, ring.ring_id(), kind, body, now_ns) else {
            return FixedOutcome::Failed;
        };
        Self::offer_fixed(ring, &fixed, check_room)
            .finish(self, session, bucket, stats)
            .into()
    }

    /// The producer half of park and wake (design 4.3), after the head store.
    pub(crate) fn wake_after(
        &self,
        session: &Session,
        bucket: &mut TokenBucket,
        now_ns: u64,
        stats: &StatSlot,
    ) {
        // Before the parked load, for a test to hold a wake step here.
        #[cfg(all(test, feature = "dev-context-only-utils"))]
        self.wake_gate.pass(session.generation);
        match wake_after_publish(
            &self.control.feed_wake,
            &session.control.feed_parked,
            bucket,
            &session.wake,
            now_ns,
        ) {
            WakeAction::NotParked => {}
            // Zero-waiter accounting is done by WP1 in `session.wake`.
            WakeAction::Direct { .. } | WakeAction::Failed(_) => StatSlot::add(&stats.wakes, 1),
            WakeAction::Deferred => StatSlot::add(&stats.wakes_deferred, 1),
        }
    }

    /// Publishes a `BANK_EVENT` on ring 3 from a validator thread: the lock
    /// is tried for at most 100 µs and never waited for (design 25.4). The
    /// record is encoded before the try, with `start_ns` as its
    /// `publish_ns`; the lock covers the offer and the commit, and the
    /// wake step follows its release (design 25.1). `session` is the one the
    /// caller pins, and keeps pinned until it has recorded its tap (design
    /// 25.6).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn publish_event(
        &self,
        session: &Session,
        start_ns: u64,
        bucket: &mut TokenBucket,
        stats: &StatSlot,
        kind: BankEventKind,
        slot: u64,
        bank_id: u64,
        parent_slot: u64,
        parent_bank_id: u64,
    ) -> EventOutcome {
        let event = BankEvent {
            prefix: FeedPrefix {
                publish_ns: start_ns,
                slot,
                bank_id,
                commit_seq: 0,
            },
            event: kind.to_wire(),
            _pad: Pad::ZERO,
            parent_slot,
            parent_bank_id,
        };
        let mut body = [0u8; BankEvent::SIZE];
        if event.encode(&mut body).is_err() {
            return EventOutcome::Failed;
        }
        // The session's tail of ring 3 and the record's length, before the
        // lock is tried.
        let Some(fixed) = Fixed::new(session, RING_EVENTS, KIND_BANK_EVENT, &body, start_ns) else {
            return EventOutcome::Failed;
        };
        let Some(mut held) = try_lock_ring(&self.events_ring, start_ns, VALIDATOR_LOCK_BUDGET_NS)
        else {
            self.stats.ring3_try_lock_misses.fetch_add(1, Relaxed);
            self.stats.events_contention.fetch_add(1, Relaxed);
            return EventOutcome::Contended;
        };
        // Under the lock: the offer, the append of the encoded body and the
        // commit, or the ring's own drop count. The hold is sampled, the
        // record counted and the consumer woken after it, in that order.
        let offered = Self::offer_fixed(&mut held.ring, &fixed, false);
        held.release(&self.stats.ring3_validator_hold);
        match offered.finish(self, session, bucket, stats) {
            Publish::Published { seq } => EventOutcome::Published { seq },
            Publish::RingFull => EventOutcome::RingFull,
            Publish::Stale => EventOutcome::Stale,
            Publish::NoRing | Publish::TooLarge | Publish::Cancelled | Publish::Failed => {
                EventOutcome::Failed
            }
        }
    }

    /// Publishes `SUBSCRIPTION_ACTIVE` from the session thread. The lock is
    /// tried once and never waited for, so it never has a waiter for a
    /// validator thread to wake: a busy lock is [`FixedOutcome::Busy`],
    /// counted nowhere, and the caller tries again on its next round. Room
    /// is checked first, so a full ring is retried without a sequence gap.
    /// The wake step follows the release of the lock (design 25.1).
    pub(crate) fn publish_subscription_active(
        &self,
        session: &Session,
        bucket: &mut TokenBucket,
        sub_version: u64,
        watermark: u64,
    ) -> FixedOutcome {
        let now_ns = monotonic_ns();
        let record = SubscriptionActive {
            prefix: FeedPrefix {
                publish_ns: now_ns,
                slot: 0,
                bank_id: 0,
                commit_seq: watermark,
            },
            sub_version,
        };
        let mut body = [0u8; SubscriptionActive::SIZE];
        if record.encode(&mut body).is_err() {
            return FixedOutcome::Failed;
        }
        let Some(fixed) = Fixed::new(
            session,
            RING_EVENTS,
            KIND_SUBSCRIPTION_ACTIVE,
            &body,
            now_ns,
        ) else {
            return FixedOutcome::Failed;
        };
        let Some(mut held) = try_lock_ring(&self.events_ring, 0, 0) else {
            return FixedOutcome::Busy;
        };
        // Under the lock: the room check, then as for an event.
        let offered = Self::offer_fixed(&mut held.ring, &fixed, true);
        held.release(&self.stats.ring3_service_hold);
        offered
            .finish(self, session, bucket, self.stats.shared())
            .into()
    }

    /// Publishes `BANK_STATUS` on ring 0 from `mevStatus`. Room is checked
    /// first; the caller retries on the next loop.
    pub(crate) fn publish_status(
        &self,
        session: &Session,
        bucket: &mut TokenBucket,
        status: &BankStatus,
    ) -> FixedOutcome {
        let now_ns = monotonic_ns();
        let mut record = *status;
        record.prefix.publish_ns = now_ns;
        record.prefix.commit_seq = 0;
        let mut body = [0u8; BankStatus::SIZE];
        if record.encode(&mut body).is_err() {
            return FixedOutcome::Failed;
        }
        let mut ring = lock(&self.status_ring);
        self.publish_fixed(
            &mut ring,
            session,
            bucket,
            self.stats.shared(),
            KIND_BANK_STATUS,
            &body,
            now_ns,
            true,
        )
    }

    /// Publishes one record of a query reply on the query-response ring
    /// from `mevQuery`, the only thread that takes this ring's lock. Room
    /// is checked first, so a full ring loses nothing and is tried again.
    pub(crate) fn publish_query_record(
        &self,
        session: &Session,
        bucket: &mut TokenBucket,
        kind: u16,
        body: &[u8],
    ) -> FixedOutcome {
        let now_ns = monotonic_ns();
        let mut ring = lock(&self.query_ring);
        self.publish_fixed(
            &mut ring,
            session,
            bucket,
            self.stats.shared(),
            kind,
            body,
            now_ns,
            true,
        )
    }

    /// Publishes one `INJECT_RESULT` on ring 1 from `mevInject`, the only
    /// thread that takes this ring's lock. Never blocks: if ring 1 is full,
    /// the ring records the drop and advances its sequence so the runner
    /// observes a `LOSS`.
    pub(crate) fn publish_inject_result(
        &self,
        session: &Session,
        bucket: &mut TokenBucket,
        result: &InjectResult,
    ) -> FixedOutcome {
        let mut body = [0u8; InjectResult::SIZE];
        if result.encode(&mut body).is_err() {
            return FixedOutcome::Failed;
        }
        let mut ring = lock(&self.inject_ring);
        self.publish_fixed(
            &mut ring,
            session,
            bucket,
            self.stats.shared(),
            KIND_INJECT_RESULT,
            &body,
            result.done_ns,
            false,
        )
    }

    /// Makes this host keep what its `mev-feed` datapoints carry from now
    /// on, for a test to read with [`Host::feed_samples`]: at most
    /// `FEED_SAMPLES_CAP` of them. A host that was not asked keeps
    /// nothing.
    #[cfg(feature = "dev-context-only-utils")]
    pub fn capture_feed_samples(&self) {
        lock(&self.feed_samples).get_or_insert_with(Vec::new);
    }

    /// Keeps what a `mev-feed` datapoint carried, as it is emitted, if
    /// this host captures them.
    #[cfg(feature = "dev-context-only-utils")]
    pub(crate) fn record_feed_sample(&self, sample: service::FeedSample) {
        if let Some(samples) = lock(&self.feed_samples).as_mut()
            && samples.len() < FEED_SAMPLES_CAP
        {
            samples.push(sample);
        }
    }

    /// What the `mev-feed` datapoints emitted since
    /// [`Host::capture_feed_samples`] carried, in order: the periodic ones
    /// and the final one of a stopping service.
    #[cfg(feature = "dev-context-only-utils")]
    pub fn feed_samples(&self) -> Vec<service::FeedSample> {
        lock(&self.feed_samples).clone().unwrap_or_default()
    }

    /// Per-thread statistics slots held now: one for each live publisher
    /// that got a slot of its own (a publisher is created, and its slot
    /// claimed, when a thread warms up or first publishes).
    #[cfg(feature = "dev-context-only-utils")]
    pub fn stat_slots_in_use(&self) -> usize {
        (0..self.stats.slot_count())
            .filter(|index| self.stats.in_use(*index))
            .count()
    }

    /// The raw free-ring count of the pool, unclamped (the public
    /// `pool_rings_claimed` saturates), so a test can check under churn
    /// that it never exceeds the pool.
    #[cfg(feature = "dev-context-only-utils")]
    pub fn pool_free_raw(&self) -> u32 {
        self.pool_free.load(Relaxed)
    }

    /// The runner's mirrored consumer tail of feed ring `ring_id` in the
    /// attached session of `generation`, as the producers read it (WP1's
    /// raw [`mev_api::shm::SessionRingTail::load`]): the byte position the
    /// runner has consumed to, ring `PAD`s included. `None` when that
    /// session is not attached or the ring does not exist.
    #[cfg(feature = "dev-context-only-utils")]
    pub fn session_ring_tail(&self, generation: u64, ring_id: u32) -> Option<u64> {
        let guard = self.session.load();
        let session = guard
            .as_deref()
            .filter(|live| live.generation == generation)?;
        session.tail(ring_id).map(|tail| tail.load())
    }

    /// Holds ring 2's producer lock, as a concurrent standalone publish
    /// would.
    #[cfg(feature = "dev-context-only-utils")]
    pub fn hold_standalone_ring(&self) -> RingHold<'_> {
        RingHold(lock(&self.standalone_ring))
    }

    /// Whether ring 2's producer lock is free right now, so a test can see
    /// what is done while it is held. Never waits; a free lock is taken and
    /// released at once.
    #[cfg(feature = "dev-context-only-utils")]
    pub fn standalone_ring_is_free(&self) -> bool {
        !matches!(
            self.standalone_ring.try_lock(),
            Err(TryLockError::WouldBlock)
        )
    }

    /// Holds ring 3's producer lock.
    #[cfg(feature = "dev-context-only-utils")]
    pub fn hold_events_ring(&self) -> RingHold<'_> {
        RingHold(lock(&self.events_ring))
    }

    /// Makes the next wake step of this host stop where it starts, before
    /// its parked load, until [`Host::release_stalled_wake`] (or 10 s).
    #[cfg(all(test, feature = "dev-context-only-utils"))]
    pub(crate) fn stall_next_wake(&self) {
        *lock(&self.wake_gate.state) = WakeStall::default();
        self.wake_gate.armed.store(true, SeqCst);
    }

    /// Waits up to `wait` for a wake step to be stalled. Returns the
    /// generation of the session it is for, or `None` if none arrived.
    #[cfg(all(test, feature = "dev-context-only-utils"))]
    pub(crate) fn stalled_wake(&self, wait: std::time::Duration) -> Option<u64> {
        let state = lock(&self.wake_gate.state);
        let (state, _) = self
            .wake_gate
            .changed
            .wait_timeout_while(state, wait, |stall| stall.generation.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        state.generation
    }

    /// Lets the stalled wake step go on, and stalls no later one.
    #[cfg(all(test, feature = "dev-context-only-utils"))]
    pub(crate) fn release_stalled_wake(&self) {
        self.wake_gate.armed.store(false, SeqCst);
        lock(&self.wake_gate.state).released = true;
        self.wake_gate.changed.notify_all();
    }

    /// Whether ring 2's and ring 3's producer locks are free right now.
    #[cfg(all(test, feature = "dev-context-only-utils"))]
    pub(crate) fn ring_locks_free(&self) -> (bool, bool) {
        let free =
            |ring: &Mutex<RingProducer>| !matches!(ring.try_lock(), Err(TryLockError::WouldBlock));
        (free(&self.standalone_ring), free(&self.events_ring))
    }

    /// Runs `f` with the attached session's generation and its feed wake
    /// state, so a test can drive WP1's `wake_after_publish` with a scripted
    /// wake word and timestamps against the real session object.
    #[cfg(feature = "dev-context-only-utils")]
    pub fn with_live_feed_wake<R>(
        &self,
        f: impl FnOnce(u64, &mev_api::park::DeferredWake) -> R,
    ) -> Option<R> {
        let guard = self.session.load();
        let session = guard.as_deref()?;
        Some(f(session.generation, &session.wake))
    }
}

#[cfg(test)]
#[path = "host_ready_tests.rs"]
mod ready_tests;

#[cfg(test)]
#[path = "stop_tests.rs"]
mod stop_tests;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
pub(crate) mod tests {
    use {
        super::*,
        crate::detach::BudgetCause,
        mev_api::{control::DetachReason, layout::LayoutConfig},
        std::path::PathBuf,
    };

    /// 250 ms of five one-second windows (the default): 50,000 ppm.
    fn crossing(generation: u64) -> Crossing {
        Crossing {
            generation,
            observed_ppm: 50_000,
        }
    }

    pub(crate) fn host() -> Arc<Host> {
        let mut config = HostConfig::new(PathBuf::from("/nonexistent/mev.sock"));
        config.layout = LayoutConfig {
            feed_ring_count: 6,
            feed_ring_bytes: 65_536,
            inject_ring_bytes: 32_768,
            query_ring_bytes: 65_536,
        };
        config.limits = Limits {
            max_record_bytes: 4096,
            ..Limits::default()
        };
        Host::new(config).unwrap()
    }

    fn install(host: &Host, generation: u64) -> Option<Arc<Session>> {
        let session = Session::create(&host.region, generation).unwrap();
        host.install_session(Arc::new(session))
    }

    fn host_with(layout: LayoutConfig, max_record_bytes: u32) -> Result<Arc<Host>, HostError> {
        let mut config = HostConfig::new(PathBuf::from("/nonexistent/mev.sock"));
        config.layout = layout;
        config.limits = Limits {
            max_record_bytes,
            ..Limits::default()
        };
        Host::new(config)
    }

    fn layout(feed_ring_count: u32, feed_ring_bytes: u64) -> LayoutConfig {
        LayoutConfig {
            feed_ring_count,
            feed_ring_bytes,
            inject_ring_bytes: 32_768,
            query_ring_bytes: 65_536,
        }
    }

    /// The public construction refuses a record limit below the 160-byte
    /// summary before creating anything, and admits 160 (and 175, which is
    /// 160 once aligned) with six rings or with four (no pool) and the
    /// smallest query ring.
    #[test]
    fn host_new_admits_the_160_byte_floor_only() {
        for max in [0, 128, 144, 159] {
            assert!(
                matches!(host_with(layout(6, 65_536), max), Err(HostError::Config(_))),
                "{max}"
            );
        }
        for max in [160, 175] {
            assert!(host_with(layout(6, 65_536), max).is_ok(), "{max}");
        }
        let no_pool = LayoutConfig {
            query_ring_bytes: 4096,
            inject_ring_bytes: 4096,
            ..layout(4, 4096)
        };
        let host = host_with(no_pool, 160).unwrap();
        assert_eq!(host.status().feed_rings, 4);
        assert_eq!(host.max_feed_body(), 144);
        assert!(matches!(host_with(no_pool, 159), Err(HostError::Config(_))));
    }

    #[test]
    fn host_new_admits_record_cap_up_to_4_mib() {
        let large_ring = LayoutConfig {
            query_ring_bytes: 4096,
            inject_ring_bytes: 4096,
            ..layout(4, 16 << 20)
        };
        let host_2m = host_with(large_ring, 2 << 20).unwrap();
        assert_eq!(host_2m.max_feed_body(), (2 << 20) - 16);
        let host_4m = host_with(large_ring, 4 << 20).unwrap();
        assert_eq!(host_4m.max_feed_body(), (4 << 20) - 16);

        // Smaller ring still clamps the effective max record to capacity / 4.
        let mid_ring = LayoutConfig {
            query_ring_bytes: 4096,
            inject_ring_bytes: 4096,
            ..layout(4, 4 << 20)
        };
        let host_clamped = host_with(mid_ring, 4 << 20).unwrap();
        assert_eq!(host_clamped.max_feed_body(), (1 << 20) - 16);

        assert!(matches!(
            host_with(large_ring, (4 << 20) + 1),
            Err(HostError::Shm(mev_api::shm::ShmError::Layout(
                mev_api::layout::LayoutError::Limits
            )))
        ));
    }

    /// Host sizing only (no reader; the bytes are not a typed record — the
    /// typed round trip is `tests/budget.rs`): at the floor every fixed
    /// record is published normally, a 144-byte `TX_COMMIT` body is accepted
    /// by a pool ring, and an oversize offer is the ordinary `TooLarge`: no
    /// detach request and no loss is counted.
    #[test]
    fn every_fixed_record_publishes_at_the_floor() {
        use {crate::publisher::Publish, mev_api::wire::KIND_TX_COMMIT};
        let host = host_with(layout(6, 65_536), 160).unwrap();
        let _ = install(&host, 1);
        let guard = host.session.load();
        let session = guard.as_deref().unwrap();
        let mut bucket = TokenBucket::new(monotonic_ns());
        let status = host.publish_status(session, &mut bucket, &BankStatus::ZERO);
        assert!(matches!(status, FixedOutcome::Published(_)), "{status:?}");
        let event = host.publish_event(
            session,
            monotonic_ns(),
            &mut bucket,
            host.stats.shared(),
            BankEventKind::Frozen,
            2,
            2,
            1,
            1,
        );
        assert!(matches!(event, EventOutcome::Published { .. }), "{event:?}");
        let active = host.publish_subscription_active(session, &mut bucket, 1, 1);
        assert!(matches!(active, FixedOutcome::Published(_)), "{active:?}");
        drop(guard);

        let mut publisher = host.publisher();
        let mut tap = publisher.tap().unwrap();
        assert_eq!(tap.max_body(), 144);
        let summary = tap.publish(KIND_TX_COMMIT, 144, |_, _| Some(144));
        assert!(matches!(summary, Publish::Published { .. }), "{summary:?}");
        let oversize = tap.publish(KIND_TX_COMMIT, 145, |_, _| Some(145));
        assert_eq!(oversize, Publish::TooLarge);
        drop(tap);
        drop(publisher);
        let totals = host.stats.totals();
        assert_eq!(totals.published, 4);
        assert_eq!(totals.dropped_ring_full, 0);
        assert_eq!(totals.dropped_no_ring, 0);
        assert_eq!(totals.stale, 0);
        assert_eq!(host.take_detach(1), None);
    }

    /// The rings with a fixed owner lose a record after its offer as the
    /// pool and ring 2 do (design 26.2): one sequence, one mirrored drop,
    /// one wake step and `post_offer_failed`, seen by a mapped consumer as
    /// the first thing on its ring. A preflight miss offers nothing: it
    /// wakes, and the retry after the consumer made room takes the next
    /// sequence. A full ring without the preflight stays the ring's own
    /// drop, and a replaced session is refused before any offer.
    #[test]
    fn a_fixed_record_lost_after_its_offer_is_counted_and_a_preflight_miss_is_not() {
        use mev_api::{
            epoch::FeedPoll,
            ring::{KIND_PAD, LossCause},
            shm::{RunnerRegions, RunnerRing},
        };
        let host = host();
        let _ = install(&host, 1);
        let guard = host.session.load();
        let session = guard.as_deref().unwrap();
        let runner = RunnerRegions::attach(
            host.region.fd().try_clone_to_owned().unwrap(),
            session.region.fd().try_clone_to_owned().unwrap(),
            &host.region.layout().welcome(),
            host.region.limits(),
            1,
        )
        .unwrap();
        // Every wake step is counted from here.
        runner.control().unwrap().feed_parked.store_seq_cst(1);
        let mut status_ring = runner.take_ring(RING_STATUS).unwrap();
        let mut bucket = TokenBucket::new(monotonic_ns());
        let mut body = [0u8; BankStatus::SIZE];
        BankStatus::ZERO.encode(&mut body).unwrap();
        // More records than the ring can hold.
        let most =
            host.region.layout().feed_ring_bytes() / u64::from(record_len(body.len()).unwrap());
        // `[published, ring full, cancelled and failed after an offer,
        // stale, wake steps]`.
        let counts = || {
            let totals = host.stats.totals();
            [
                totals.published,
                totals.dropped_ring_full,
                totals.post_offer_cancelled,
                totals.post_offer_failed,
                totals.stale,
                totals.wakes + totals.wakes_deferred,
            ]
        };
        // `[head, next sequence, dropped]` of ring 0.
        let cursor = || {
            let ring = lock(&host.status_ring);
            let state = ring.state();
            [state.head(), state.next_seq(), state.dropped()]
        };
        let mut fixed = |session: &Session, kind: u16, check_room: bool| {
            host.publish_fixed(
                &mut lock(&host.status_ring),
                session,
                &mut bucket,
                host.stats.shared(),
                kind,
                &body,
                monotonic_ns(),
                check_room,
            )
        };
        // The sequences of the records read until the ring is empty and the
        // records lost before them, then the tail is mirrored.
        fn read(ring: &mut RunnerRing) -> (Vec<u64>, u64) {
            let (mut records, mut lost) = (Vec::new(), 0);
            loop {
                match ring.poll().unwrap() {
                    FeedPoll::Record(view) => records.push(view.header().seq),
                    FeedPoll::Loss(loss) => {
                        assert_eq!(loss.cause, LossCause::SequenceGap);
                        lost += loss.lost;
                    }
                    FeedPoll::Empty => break,
                    other => panic!("{other:?}"),
                }
            }
            ring.mirror_tail();
            (records, lost)
        }

        // A commit the ring refuses, after the preflight and the offer.
        assert_eq!(fixed(session, KIND_PAD, true), FixedOutcome::Failed);
        assert_eq!(cursor(), [0, 1, 1]);
        assert_eq!(counts(), [0, 0, 0, 1, 0, 1]);
        assert_eq!(status_ring.dropped(), 1);
        assert_eq!(read(&mut status_ring), (vec![], 1));
        let outcome = fixed(session, KIND_BANK_STATUS, true);
        assert_eq!(outcome, FixedOutcome::Published(1));
        assert_eq!(read(&mut status_ring), (vec![1], 0));

        // The consumer does not read: the preflight finds the ring full.
        let mut published = 1;
        let mut full = false;
        for _ in 0..=most {
            match fixed(session, KIND_BANK_STATUS, true) {
                FixedOutcome::Published(_) => published += 1,
                FixedOutcome::NoRoom => {
                    full = true;
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(full, "the ring never filled");
        let snapshot = cursor();
        assert_eq!(snapshot[1..], [published + 1, 1]);
        assert_eq!(counts(), [published, 0, 0, 1, 0, published + 2]);
        // A retry, and a record whose commit would fail, are not offered:
        // a wake step each, and nothing else.
        for (round, kind) in [KIND_BANK_STATUS, KIND_PAD].into_iter().enumerate() {
            assert_eq!(fixed(session, kind, true), FixedOutcome::NoRoom);
            assert_eq!(cursor(), snapshot);
            assert_eq!(
                counts(),
                [published, 0, 0, 1, 0, published + 3 + round as u64]
            );
        }
        assert_eq!(status_ring.dropped(), 1);
        // The consumer reads and mirrors its tail: the retry is published
        // with the sequence the misses left untouched.
        let (records, lost) = read(&mut status_ring);
        assert_eq!((records.len() as u64, lost), (published - 1, 0));
        let outcome = fixed(session, KIND_BANK_STATUS, true);
        assert_eq!(outcome, FixedOutcome::Published(snapshot[1]));
        assert_eq!(cursor()[1..], [snapshot[1] + 1, 1]);
        assert_eq!(counts(), [published + 1, 0, 0, 1, 0, published + 5]);
        assert_eq!(read(&mut status_ring), (vec![snapshot[1]], 0));

        // Without the preflight a full ring is the ring's own drop, before
        // any fill or commit, and not a loss after an offer.
        let mut more = 0;
        let mut full = false;
        for _ in 0..=most {
            match fixed(session, KIND_BANK_STATUS, false) {
                FixedOutcome::Published(_) => more += 1,
                FixedOutcome::NoRoom => {
                    full = true;
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(full, "the ring never filled");
        assert_eq!(cursor()[1..], [snapshot[1] + 1 + more + 1, 2]);
        assert_eq!(
            counts(),
            [published + 1 + more, 1, 0, 1, 0, published + 5 + more + 1]
        );
        assert_eq!(status_ring.dropped(), 2);
        let (records, lost) = read(&mut status_ring);
        assert_eq!((records.len() as u64, lost), (more, 1));

        // A newer session cuts the same producer over. The old session is
        // then refused before any offer, by the preflight (not counted) and
        // by the offer (counted stale): no sequence, no drop, no loss after
        // an offer and no wake step, whatever the record.
        let _first = install(&host, 2);
        let next = host.session.load();
        let outcome = fixed(next.as_deref().unwrap(), KIND_BANK_STATUS, true);
        assert!(matches!(outcome, FixedOutcome::Published(_)), "{outcome:?}");
        let before = (counts(), cursor());
        assert_eq!(fixed(session, KIND_BANK_STATUS, true), FixedOutcome::Stale);
        assert_eq!((counts(), cursor()), before);
        assert_eq!(fixed(session, KIND_PAD, false), FixedOutcome::Stale);
        let mut stale = before.0;
        stale[4] += 1;
        assert_eq!((counts(), cursor()), (stale, before.1));
        assert_eq!(status_ring.dropped(), 2);
    }

    #[test]
    fn admin_detach_needs_a_session_and_names_its_generation() {
        let host = host();
        assert!(!host.request_detach());
        assert_eq!(host.take_detach(1), None);

        let none = install(&host, 1);
        assert!(none.is_none());
        assert!(host.request_detach());
        // Replaced before the session thread saw the request: the request
        // for generation 1 must not detach generation 2.
        let old = install(&host, 2);
        assert_eq!(old.as_ref().map(|s| s.generation), Some(1));
        assert_eq!(host.take_detach(2), None);
        // Nothing is left over either.
        assert_eq!(host.take_detach(2), None);
    }

    #[test]
    fn stale_budget_detach_does_not_swallow_admin_request() {
        let host = host();
        let _ = install(&host, 1);
        let _old = install(&host, 2);
        host.post_budget_detach(crossing(1));
        assert!(host.request_detach());
        assert_eq!(host.take_detach(2), Some(DetachReason::Administrative));
        host.post_budget_detach(crossing(2));
        assert_eq!(host.take_detach(2), Some(DetachReason::Budget));
        host.post_budget_detach(crossing(1));
        assert_eq!(host.take_detach(2), None);
    }

    /// A budget request and its cause stay with the session they are for:
    /// the successor of a session that had one pending has none, a post that
    /// comes after the replacement goes nowhere, and the first crossing of a
    /// session is the one it ends with, its share in full.
    #[test]
    fn a_replaced_session_keeps_its_budget_cause_to_itself() {
        let host = host();
        assert_eq!(host.config.timing.tap_share_window_ns, 1_000_000_000);
        let _ = install(&host, 1);
        host.post_budget_detach(crossing(1));
        let old = install(&host, 2).unwrap();
        let live = host.session.load_full().unwrap();
        assert_eq!(host.take_requested_end(&live), None);
        // Still the old one's, which is never asked again.
        let cause = BudgetCause::TapShare {
            observed_ppm: 50_000,
        };
        assert_eq!(old.budget.take(1), Some(cause));
        host.post_budget_detach(crossing(1));
        assert_eq!((old.budget.take(1), live.budget.take(2)), (None, None));

        // 2 % and a nanosecond is over the limit and measures the limit.
        host.post_budget_detach(Crossing {
            generation: 2,
            observed_ppm: 20_000,
        });
        live.budget.post_wake_limits(2);
        host.post_budget_detach(crossing(2));
        let cause = BudgetCause::TapShare {
            observed_ppm: 20_000,
        };
        assert_eq!(host.take_requested_end(&live), Some(End::Budget(cause)));
        assert_eq!(host.take_requested_end(&live), None);
    }

    /// Two stock publishers cross and the first is stopped in its post. The
    /// second's request is there all the same: for its own share if the
    /// first had not recorded one, else for the first's, in full either way.
    /// When the first goes on, it changes nothing.
    #[test]
    fn a_crossing_is_requested_while_another_publisher_is_stopped_in_its_post() {
        use crate::detach::pause::{self, Stage};
        // 2.5%, and all there can be with a one-second window.
        let (stopped, completed) = (25_000, u64::MAX / 1_000);
        let requested = [Stage::BeforeFreeze, Stage::AfterFreeze].map(|stage| {
            let host = host();
            assert!(install(&host, 1).is_none());
            let live = host.session.load_full().unwrap();
            let post = |observed_ppm| {
                host.post_budget_detach(Crossing {
                    generation: 1,
                    observed_ppm,
                })
            };
            std::thread::scope(|scope| {
                let (arm, paused) = pause::stop_at(stage);
                let poster = scope.spawn(move || {
                    arm();
                    post(stopped);
                });
                paused.wait();
                post(completed);
                let while_stopped = host.requested_end(&live);
                drop(paused);
                poster.join().unwrap();
                (while_stopped, host.requested_end(&live))
            })
        });
        let share = |observed_ppm| Some(End::Budget(BudgetCause::TapShare { observed_ppm }));
        let of_completed = share(18_446_744_073_709_551);
        let of_stopped = share(25_000);
        assert_eq!(
            requested,
            [(of_completed, of_completed), (of_stopped, of_stopped)]
        );
    }

    /// An end is counted while its session is still installed and active.
    /// The thread that ends it is stopped in between, at the gate lock held
    /// here. (No `status` meanwhile: it would wait for that thread.) An end
    /// for another generation, or for a session that has ended, is refused
    /// and not counted.
    #[test]
    fn an_end_is_counted_once_and_before_its_session_is_gone() {
        use std::{
            thread,
            time::{Duration, Instant},
        };
        let host = host();
        assert!(install(&host, 1).is_none());
        let counts = || {
            let totals = host.stats.totals();
            (totals.detach_budget_wake_limits, totals.detaches)
        };
        let end = End::Budget(BudgetCause::WakeLimits);
        assert!(!host.end_session(2, end));
        assert_eq!(counts(), (0, [0; 8]));

        let counted = (1, [0, 0, 0, 0, 0, 1, 0, 0]);
        thread::scope(|scope| {
            // Released by a failed assertion too, before the scope joins.
            let gate = global::gate_lock();
            let ending = scope.spawn(|| host.end_session(1, end));
            let deadline = Instant::now() + Duration::from_secs(10);
            while counts() != counted {
                assert!(Instant::now() < deadline, "not counted ahead of the gate");
                thread::sleep(Duration::from_millis(1));
            }
            assert!(host.is_active());
            let installed = host.session.load_full().map(|live| live.generation);
            assert_eq!(installed, Some(1));
            assert!(!ending.is_finished());
            drop(gate);
            assert!(ending.join().unwrap());
        });
        assert!(!host.is_active() && host.session.load().is_none());

        assert!(!host.end_session(1, End::Shutdown));
        assert_eq!(counts(), counted);
    }

    /// Design 23.9. A status snapshot describes one session: the one it
    /// observed. When that session is replaced between the observation and
    /// the snapshot (here the replacement is installed in between), the
    /// generation and the `mlock` outcome reported are still those of the
    /// pinned session, like `attached`. With no session, the snapshot keeps
    /// reporting the last generation and its `mlock` outcome.
    #[test]
    fn status_reports_the_generation_of_the_session_it_pinned() {
        use nix::libc::{ENOMEM, EPERM};
        let snapshot = |status: HostStatus| {
            (
                status.attached,
                status.generation,
                status.session_mlock_errno,
            )
        };
        let host = host();
        // The outcomes are set here so that the two sessions differ
        // whatever `mlock` did on this machine.
        let mut first = Session::create(&host.region, 1).unwrap();
        first.mlock_errno = Some(ENOMEM);
        assert!(host.install_session(Arc::new(first)).is_none());
        assert_eq!(snapshot(host.status()), (true, 1, Some(ENOMEM)));

        let observed = host.observe_session();
        let mut second = Session::create(&host.region, 2).unwrap();
        second.mlock_errno = Some(EPERM);
        let replaced = host.install_session(Arc::new(second));
        assert_eq!(replaced.as_ref().map(|old| old.generation), Some(1));
        assert_eq!(
            snapshot(host.status_of(&observed)),
            (true, 1, Some(ENOMEM)),
            "every field is of the observed generation 1"
        );
        drop(observed);
        drop(replaced);
        assert_eq!(snapshot(host.status()), (true, 2, Some(EPERM)));

        assert!(host.clear_session(2));
        let status = host.status();
        assert_eq!((status.sub_version, status.direct_zero_wakes), (None, 0));
        assert_eq!(snapshot(status), (false, 2, Some(EPERM)));
    }

    /// Design 25.7. A join waits for a start that is under way, and for the
    /// thread it commits or until it fails. A failed start may be retried.
    #[test]
    fn a_join_waits_for_a_start_in_progress() {
        use std::{sync::mpsc, time::Duration};
        for thread in [ServiceThread::Status, ServiceThread::Session] {
            for fails in [true, false] {
                let case = format!("{thread:?}, fails {fails}");
                let host = host();
                host.begin_start(thread).unwrap();
                assert_eq!(host.begin_start(thread), Err(HostError::AlreadyStarted));
                host.start_failed(thread);
                host.begin_start(thread).unwrap();

                let (done, joined) = mpsc::channel();
                let joining = Arc::clone(&host);
                let join = std::thread::spawn(move || {
                    joining.join();
                    let _ = done.send(());
                });
                assert!(
                    joined.recv_timeout(Duration::from_millis(50)).is_err(),
                    "{case}: the start is still under way"
                );
                if fails {
                    host.start_failed(thread);
                } else {
                    let (exit, told) = mpsc::channel::<()>();
                    let handle = std::thread::spawn(move || {
                        let _ = told.recv();
                    });
                    host.commit_start(thread, handle, || ()).unwrap();
                    assert!(
                        joined.recv_timeout(Duration::from_millis(50)).is_err(),
                        "{case}: the thread is still running"
                    );
                    drop(exit);
                }
                joined.recv_timeout(Duration::from_secs(30)).unwrap();
                join.join().unwrap();
                let again = if fails {
                    Ok(())
                } else {
                    Err(HostError::AlreadyStarted)
                };
                assert_eq!(host.begin_start(thread), again, "{case}");
            }
        }
    }

    /// A join that reaches the deadline closes a start still under way:
    /// nothing is prepared or recorded for it afterwards, and none follows.
    #[test]
    fn a_join_past_the_deadline_closes_a_start_in_progress() {
        for thread in [ServiceThread::Status, ServiceThread::Session] {
            let host = host();
            host.begin_start(thread).unwrap();
            let requested = std::time::Instant::now();
            host.shutdown();
            assert!(requested.elapsed() >= crate::teardown::SHUTDOWN_DEADLINE);

            let handle = std::thread::spawn(|| ());
            let refused = host.commit_start(thread, handle, || panic!("{thread:?}: prepared"));
            refused.unwrap_err().join().unwrap();
            host.start_failed(thread);
            assert_eq!(host.begin_start(thread), Err(HostError::Stopped));
            assert_eq!(host.start_service(), Err(HostError::Stopped));
            assert_eq!(host.start_accepting(), Err(HostError::Stopped));
            assert!(!host.status().accepting);
            assert!(lock(&host.threads).is_empty());
        }
    }

    /// With nothing started, a join closes nothing unless stopping was asked
    /// for, and then only the session thread.
    #[test]
    fn a_join_before_any_start() {
        let idle = host();
        idle.join();
        for thread in [ServiceThread::Status, ServiceThread::Session] {
            assert_eq!(idle.begin_start(thread), Ok(()), "{thread:?}");
        }

        let stopped = host();
        stopped.shutdown();
        assert_eq!(stopped.start_accepting(), Err(HostError::Stopped));
        assert!(!stopped.status().accepting);
        assert_eq!(stopped.begin_start(ServiceThread::Status), Ok(()));
    }

    /// A status that found no session reports that detached moment whole,
    /// never a session installed since as if that one had been detached.
    /// Here generation 1 is detached, the status observes it, generation 2
    /// is installed, and only then is the snapshot built; the next status
    /// has generation 2.
    #[test]
    fn a_status_that_found_no_session_never_reports_a_later_one_as_detached() {
        use nix::libc::{ENOMEM, EPERM};
        let snapshot = |status: HostStatus| {
            (
                status.attached,
                status.generation,
                status.session_mlock_errno,
            )
        };
        let host = host();
        assert_eq!(snapshot(host.status()), (false, 0, None));
        let mut first = Session::create(&host.region, 1).unwrap();
        first.mlock_errno = Some(ENOMEM);
        drop(host.install_session(Arc::new(first)));
        assert!(host.clear_session(1));
        assert_eq!(snapshot(host.status()), (false, 1, Some(ENOMEM)));

        let observed = host.observe_session();
        let mut second = Session::create(&host.region, 2).unwrap();
        second.mlock_errno = Some(EPERM);
        drop(host.install_session(Arc::new(second)));
        // Installed, never detached: the pair of generation 1 stands.
        assert_eq!(*lock(&host.last_detached), (1, Some(ENOMEM)));
        assert_eq!(
            snapshot(host.status_of(&observed)),
            (false, 1, Some(ENOMEM)),
            "the detached moment of generation 1"
        );
        assert_eq!(snapshot(host.status()), (true, 2, Some(EPERM)));

        // A clear that is not the current session's changes nothing.
        assert!(!host.clear_session(1));
        assert_eq!(snapshot(host.status()), (true, 2, Some(EPERM)));
        assert!(host.clear_session(2));
        assert_eq!(snapshot(host.status()), (false, 2, Some(EPERM)));
    }

    /// Design 33. A runner reads the generation and then the validator
    /// state, and leaves if it finds its own generation detached. Generation
    /// 2 is installed after generation 1 was detached. Read between the two
    /// stores, through the mapping of the new session's runner and in its
    /// order, the words never show generation 2 as detached.
    #[test]
    fn a_session_after_a_detach_never_looks_detached_to_its_runner() {
        use mev_api::{
            access::{Load32, Load64},
            shm::RunnerRegions,
        };
        let host = host();
        assert!(install(&host, 1).is_none());
        assert!(host.clear_session(1));

        let second = Arc::new(Session::create(&host.region, 2).unwrap());
        let runner = RunnerRegions::attach(
            host.region.fd().try_clone_to_owned().unwrap(),
            second.region.fd().try_clone_to_owned().unwrap(),
            &host.region.layout().welcome(),
            host.region.limits(),
            2,
        )
        .unwrap();
        let control = runner.control().unwrap();
        // In the order of `session()` in mev-runner/src/feed.rs.
        let read = || {
            let generation = control.generation.load_seq_cst();
            (generation, control.validator_state.load_seq_cst())
        };
        assert_eq!(read(), (1, VALIDATOR_STATE_DETACHED));

        host.prepare_session(&second);
        let mut between = None;
        let previous = host.swap_session_in_stepped(second, || between = Some(read()));
        assert!(previous.is_none());
        let between = between.unwrap();
        assert_ne!(
            between,
            (2, VALIDATOR_STATE_DETACHED),
            "generation 2 looks detached to its own runner"
        );
        assert_eq!(between, (1, VALIDATOR_STATE_LIVE));
        assert_eq!(read(), (2, VALIDATOR_STATE_LIVE));
    }

    /// A delayed admin or budget post that sampled an older session never
    /// overwrites a newer pending request, in either order, and a take for
    /// an older generation never consumes a newer request.
    #[test]
    fn delayed_detach_posts_never_replace_a_newer_request() {
        let host = host();
        let _ = install(&host, 1);
        let _old = install(&host, 2);

        // Old call paused after sampling generation 1; the new call posts 2
        // first; the old store lands last.
        assert_eq!(host.request_detach_generation(), Some(2));
        Host::post_detach(&host.admin_detach, 1);
        assert_eq!(host.admin_detach.load(SeqCst), 2);
        assert_eq!(host.take_detach(2), Some(DetachReason::Administrative));
        assert_eq!(host.take_detach(2), None, "taken once");

        // The other order: the stale post first, then the newer one.
        Host::post_detach(&host.admin_detach, 1);
        assert_eq!(host.request_detach_generation(), Some(2));
        assert_eq!(host.take_detach(2), Some(DetachReason::Administrative));

        // Budget: the same rule.
        host.post_budget_detach(crossing(2));
        host.post_budget_detach(crossing(1));
        assert_eq!(host.take_detach(2), Some(DetachReason::Budget));

        // An older generation's take leaves a newer request pending.
        host.post_budget_detach(crossing(2));
        assert_eq!(host.request_detach_generation(), Some(2));
        assert_eq!(host.take_detach(1), None);
        assert_eq!(host.admin_detach.load(SeqCst), 2);
        assert_eq!(host.take_detach(2), Some(DetachReason::Administrative));
        assert_eq!(host.take_detach(2), None, "both consumed by the take for 2");
        host.post_budget_detach(crossing(2));
        assert_eq!(host.take_detach(1), None);
        assert_eq!(host.take_detach(2), Some(DetachReason::Budget));
        // No live session: everything pending is stale.
        host.post_budget_detach(crossing(2));
        assert_eq!(host.request_detach_generation(), Some(2));
        assert_eq!(host.take_detach(0), None);
        assert_eq!(host.admin_detach.load(SeqCst), 0);
        assert_eq!(host.take_detach(2), None);
    }

    /// A scripted clock: returns `reads` in order and panics if read more
    /// often, so the number of clock reads is part of each case.
    fn script(reads: &[u64]) -> impl FnMut() -> u64 + '_ {
        let mut next = 0;
        move || {
            let now = *reads
                .get(next)
                .unwrap_or_else(|| panic!("clock read {} times", next + 1));
            next += 1;
            now
        }
    }

    /// An attempt that fails `failures` times, then succeeds; counts calls.
    fn attempts(failures: u32, calls: &mut u32) -> impl FnMut() -> Option<()> + '_ {
        move || {
            *calls += 1;
            (*calls > failures).then_some(())
        }
    }

    /// Exact boundaries of the bounded try with start 100 and budget 10
    /// (deadline 110), on a scripted clock (design 25.1). The clock is
    /// read once before each attempt and never after one: every script
    /// holds exactly those readings, and one more would panic. What is
    /// returned with the acquisition is the reading before the attempt
    /// that made it.
    #[test]
    fn bounded_try_boundaries() {
        // The first attempt is unconditional: its reading decides nothing,
        // whether it is in the budget, past it or failed.
        for first in [100, 500, 0] {
            let mut calls = 0;
            assert_eq!(
                bounded_try(attempts(0, &mut calls), 100, 10, script(&[first])),
                Some(((), first))
            );
            assert_eq!(calls, 1);
        }

        // A miss, then a retry on a reading below the deadline. Nothing is
        // read after it succeeds.
        let mut calls = 0;
        assert_eq!(
            bounded_try(attempts(1, &mut calls), 100, 10, script(&[100, 109])),
            Some(((), 109))
        );
        assert_eq!(calls, 2);

        // A reading at the deadline: no retry is made.
        let mut calls = 0;
        assert_eq!(
            bounded_try(attempts(1, &mut calls), 100, 10, script(&[100, 110])),
            None
        );
        assert_eq!(calls, 1);

        // Retries until a reading reaches the deadline, then gives up.
        let mut calls = 0;
        assert_eq!(
            bounded_try(
                attempts(u32::MAX, &mut calls),
                100,
                10,
                script(&[100, 100, 105, 109, 110])
            ),
            None
        );
        assert_eq!(calls, 4);

        // The budget runs from the caller's start stamp, not from the first
        // reading: a retry reading already past it allows no retry.
        let mut calls = 0;
        assert_eq!(
            bounded_try(attempts(1, &mut calls), 100, 10, script(&[100, 500])),
            None
        );
        assert_eq!(calls, 1);

        // Saturating deadline.
        let mut calls = 0;
        assert_eq!(
            bounded_try(
                attempts(1, &mut calls),
                u64::MAX - 1,
                10,
                script(&[u64::MAX - 1, u64::MAX - 1])
            ),
            Some(((), u64::MAX - 1))
        );
    }

    /// A retry made on a reading inside the budget keeps the lock it wins,
    /// however late the thread then is: the clock is at 109 before the
    /// retry and far past the deadline as soon as the retry has won (a
    /// preemption between the two). The lock is kept, and the clock is not
    /// looked at again.
    #[test]
    fn bounded_try_keeps_a_lock_won_after_its_sample() {
        let now = std::cell::Cell::new(100);
        let (mut calls, mut reads) = (0, 0);
        let acquired = bounded_try(
            || {
                calls += 1;
                (calls == 2).then(|| now.set(1_000_000))
            },
            100,
            10,
            || {
                reads += 1;
                now.replace(109)
            },
        );
        assert_eq!(acquired, Some(((), 109)));
        assert_eq!((calls, reads), (2, 2));
        assert_eq!(now.get(), 1_000_000);
    }

    /// The WP1 clock reads 0 on failure: a failed or retrograde reading
    /// before a retry ends the retries as a miss (the scripted clock
    /// panics on any further read, so none can loop), and a start stamp of
    /// 0 allows the first attempt only.
    #[test]
    fn bounded_try_rejects_a_failed_or_retrograde_clock() {
        // Contended with a failing clock: one retry check, then a miss.
        let mut calls = 0;
        assert_eq!(
            bounded_try(attempts(u32::MAX, &mut calls), 100, 10, script(&[0, 0])),
            None
        );
        assert_eq!(calls, 1);

        // A good retry reading, then a failed one: the second attempt was
        // made, a third is not.
        let mut calls = 0;
        assert_eq!(
            bounded_try(
                attempts(u32::MAX, &mut calls),
                100,
                10,
                script(&[100, 105, 0])
            ),
            None
        );
        assert_eq!(calls, 2);

        // A reading below the start stamp is retrograde: no retry, at once
        // or after a good one.
        let mut calls = 0;
        assert_eq!(
            bounded_try(attempts(1, &mut calls), 100, 10, script(&[100, 99])),
            None
        );
        assert_eq!(calls, 1);
        let mut calls = 0;
        assert_eq!(
            bounded_try(
                attempts(u32::MAX, &mut calls),
                100,
                10,
                script(&[100, 101, 50])
            ),
            None
        );
        assert_eq!(calls, 2);

        // Start stamp 0 (the clock failed before the first attempt): the
        // uncontended attempt still wins, a contended one is not retried
        // and the clock is not read for a retry.
        let mut calls = 0;
        assert_eq!(
            bounded_try(attempts(0, &mut calls), 0, 10, script(&[42])),
            Some(((), 42))
        );
        let mut calls = 0;
        assert_eq!(
            bounded_try(attempts(1, &mut calls), 0, 10, script(&[42])),
            None
        );
        assert_eq!(calls, 1);
    }

    /// The real ring lock: held, the try gives up no earlier than the
    /// deadline from the caller's stamp; with a stamp already past its
    /// budget it makes the single attempt only; free, the first attempt
    /// wins whatever the stamp.
    #[test]
    fn bounded_try_lock_gives_up() {
        let host = host();
        let held = lock(&host.standalone_ring);
        let start = monotonic_ns();
        assert!(try_lock_ring(&host.standalone_ring, start, VALIDATOR_LOCK_BUDGET_NS).is_none());
        let elapsed = monotonic_ns() - start;
        assert!(elapsed >= VALIDATOR_LOCK_BUDGET_NS);
        // Generous: a preempted test thread can overshoot, never block. Not
        // a latency claim.
        assert!(elapsed < 1_000_000_000);
        assert!(try_lock_ring(&host.standalone_ring, 0, VALIDATOR_LOCK_BUDGET_NS).is_none());
        drop(held);
        assert!(try_lock_ring(&host.standalone_ring, 0, VALIDATOR_LOCK_BUDGET_NS).is_some());
        assert!(
            try_lock_ring(
                &host.standalone_ring,
                monotonic_ns(),
                VALIDATOR_LOCK_BUDGET_NS
            )
            .is_some()
        );
    }

    /// The production budget of both validator paths (design 25.4), on the
    /// production retry logic with a scripted clock. The lock comes free
    /// for the second attempt, so the outcome is decided by the one sample
    /// taken before it: a retry is made past the two former budgets and one
    /// nanosecond short of 100 µs, and none at 100 µs or later.
    #[test]
    fn the_validator_budget_is_one_hundred_microseconds() {
        const START: u64 = 5_000_000;
        assert_eq!(VALIDATOR_LOCK_BUDGET_NS, 100_000);
        for (elapsed, retried) in [
            (999, true),
            (1_000, true),
            (9_999, true),
            (10_000, true),
            (10_001, true),
            (99_999, true),
            (100_000, false),
            (100_001, false),
            (1_000_000_000, false),
        ] {
            let sample = START + elapsed;
            let mut calls = 0;
            let acquired = bounded_try(
                attempts(1, &mut calls),
                START,
                VALIDATOR_LOCK_BUDGET_NS,
                script(&[START, sample]),
            );
            assert_eq!(
                (acquired, calls),
                if retried {
                    (Some(((), sample)), 2)
                } else {
                    (None, 1)
                },
                "{elapsed} ns after the start"
            );
        }

        // The first attempt is made whatever the clock says, also with the
        // budget long used up.
        let mut calls = 0;
        let late = START + 10 * VALIDATOR_LOCK_BUDGET_NS;
        assert_eq!(
            bounded_try(
                attempts(0, &mut calls),
                START,
                VALIDATOR_LOCK_BUDGET_NS,
                script(&[late])
            ),
            Some(((), late))
        );
        assert_eq!(calls, 1);

        // A retry sampled inside the budget keeps the lock it wins, however
        // late the thread is by then, and reads no clock after it.
        let now = std::cell::Cell::new(START);
        let (mut calls, mut reads) = (0, 0);
        let acquired = bounded_try(
            || {
                calls += 1;
                (calls == 2).then(|| now.set(START + 1_000_000_000))
            },
            START,
            VALIDATOR_LOCK_BUDGET_NS,
            || {
                reads += 1;
                now.replace(START + 99_999)
            },
        );
        assert_eq!(acquired, Some(((), START + 99_999)));
        assert_eq!((calls, reads), (2, 2));
    }

    /// Retirement relies on `ArcSwap::swap` paying every reader's debt, so
    /// that a guard taken before the swap is visible in the strong count.
    #[test]
    fn guard_taken_before_swap_is_counted_after_it() {
        let host = host();
        let _ = install(&host, 1);
        let guard = host.session.load();
        let old = host.session.swap(None).unwrap();
        assert!(Arc::strong_count(&old) >= 2);
        drop(guard);
        assert_eq!(Arc::strong_count(&old), 1);
    }
}
