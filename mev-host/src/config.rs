//! Host configuration, timing constants and errors.

use {
    mev_api::layout::{LayoutConfig, Limits},
    std::{
        path::PathBuf,
        sync::{Arc, atomic::AtomicBool},
    },
};

/// Reads the validator identity at attach time (it can change at runtime).
/// Called by `mevSession` for each Welcome.
///
/// A call, and the destruction of the callback and its captures, must return
/// without blocking. Destruction happens on whichever thread releases the last
/// reference (see [`HostConfig`], "Caller-supplied code").
pub type IdentitySource = Arc<dyn Fn() -> [u8; 32] + Send + Sync>;

/// A `CLOCK_MONOTONIC` reading in nanoseconds. Only `mevStatus` uses an
/// injected clock (tests); publishing threads never read it.
///
/// A call, and the destruction of the callback and its captures, must return
/// without blocking. Destruction happens on whichever thread releases the last
/// reference (see [`HostConfig`], "Caller-supplied code").
pub type StatusClock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Deadlines and periods, in nanoseconds of `CLOCK_MONOTONIC`. The defaults
/// are the design values; tests shorten them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// Hello must arrive this long after accept (3.3 step 2).
    pub hello_deadline_ns: u64,
    /// `runner_ready` must be set this long after Welcome was queued. Not
    /// given by the design; chosen equal to the Hello deadline.
    pub ready_deadline_ns: u64,
    /// Heartbeat silence that detaches the session (3.4).
    pub heartbeat_timeout_ns: u64,
    /// Base attach interval (3.3 step 3).
    pub attach_interval_ns: u64,
    /// Upper bound of the doubled attach interval.
    pub attach_backoff_max_ns: u64,
    /// A session that lived less than this doubles the attach interval.
    pub short_session_ns: u64,
    /// Minimum time between two filter swaps (5.5).
    pub subscribe_interval_ns: u64,
    /// How long a queued Reject or Detach may wait for the peer to read it.
    pub close_linger_ns: u64,
    /// Period of the `mevStatus` loop while a session is attached: each
    /// round waits to an absolute `CLOCK_MONOTONIC` deadline this far after
    /// the previous one, skipping deadlines already missed (design 21.6).
    /// Must be in `1..=`[`MAX_STATUS_PERIOD_NS`] (4.3); [`Host::new`]
    /// refuses any other value. An attached wait is not interrupted by a
    /// shutdown request, so this period also bounds how long `mevStatus`
    /// takes to see one.
    ///
    /// [`Host::new`]: crate::Host::new
    pub service_sleep_ns: u64,
    /// Sleep of the `mevStatus` loop with no session.
    pub service_idle_ns: u64,
    /// Longest wait of the `mevSession` loop, in milliseconds.
    pub session_poll_ms: u16,
    /// One window of the tap-share budget (4.5, 26.5.2); at least one
    /// second. The budget is judged over the last five closed ones together.
    pub tap_share_window_ns: u64,
    /// Tap share of a thread's wall time over those five windows, in parts
    /// per million, above which the session is detached. What is allowed is
    /// this share of their total length. So if four are empty and all five
    /// are equally long, the fifth may use up to exactly five times this
    /// share (10% at 2%). With service windows the five are timed exactly
    /// first: sampled calls alone never detach (26.5.3).
    pub tap_share_ppm: u64,
    /// Period of the `mev-feed` datapoint (8).
    pub metrics_period_ns: u64,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            hello_deadline_ns: 1_000_000_000,
            ready_deadline_ns: 1_000_000_000,
            heartbeat_timeout_ns: 2_000_000_000,
            attach_interval_ns: 1_000_000_000,
            attach_backoff_max_ns: 60_000_000_000,
            short_session_ns: 10_000_000_000,
            subscribe_interval_ns: 100_000_000,
            close_linger_ns: 1_000_000_000,
            service_sleep_ns: 100_000,
            service_idle_ns: 10_000_000,
            session_poll_ms: 2,
            tap_share_window_ns: 1_000_000_000,
            tap_share_ppm: 20_000,
            metrics_period_ns: 2_000_000_000,
        }
    }
}

/// What the validator flags configure.
///
/// # Caller-supplied code
///
/// The host runs and owns four pieces of its caller's code: [`identity`],
/// [`status_clock`], the `StatusSource` given to `Host::set_status_source`
/// and the `QuerySource` given to `Host::set_query_source`. What follows
/// holds for the first three. A query source may take as long as its reads
/// take; its own rules are with `QuerySource`. Its destructor is bound like
/// the others.
///
/// **A call must not block.** A stalled `identity` stops `mevSession`, and a
/// stalled `status_clock` or status source stops `mevStatus`. Only a teardown
/// stops waiting for them: at its deadline it detaches the thread.
///
/// On a host with service windows, `mevStatus` also calls `status_clock`
/// while it closes an epoch, under the lock that registering a session's
/// budget takes: once per statistics slot plus one, per retained ledger,
/// and once more, about once per window. A `status_clock` stalled there
/// also stops `mevSession`'s attach until it returns. It must not call back
/// into the host (any `Host` method), which may wait for that same lock.
///
/// **A destructor must not block, on any path, a failed startup included.**
/// This covers the callback and everything it captures, directly or through
/// other owners: no waiting for a lock, I/O, a thread or validator progress.
/// The final drop runs on whichever thread releases the last reference, which
/// can be a validator thread, and no teardown deadline covers it.
///
/// The host releases `identity` and `status_clock` when it is destroyed, or
/// on the calling thread if [`Host::new`] fails. Any holder of a reference to
/// the host can be the one to destroy it:
///
/// - its owner;
/// - a thread with a `Publisher`, the thread-local one of a validator worker
///   included, when that publisher is replaced or the thread exits;
/// - a temporary holder through the process-global installation, such as an
///   admin request or a publication hook;
/// - a caller of `install`, `install_service`, `uninstall`, `uninstall_if`
///   or `uninstall_service` that removes or replaces the installation (after
///   the gate lock is released). A service whose shutdown was incomplete
///   stays installed, and so keeps its host, until one of these calls or the
///   end of the process;
/// - a service thread as it exits, a detached one whenever it gets there.
///
/// A caller that keeps its own clone of this config or of a callback can be
/// the last owner instead.
///
/// [`identity`]: HostConfig::identity
/// [`status_clock`]: HostConfig::status_clock
/// [`Host::new`]: crate::Host::new
#[derive(Clone)]
pub struct HostConfig {
    /// `--mev-socket`.
    pub socket_path: PathBuf,
    /// `--mev-runner-uid`; `None` is the validator's effective uid.
    pub runner_uid: Option<u32>,
    /// Socket file mode; `None` is 0600 when the runner uid is the
    /// validator's and 0666 otherwise (the credential check is the gate).
    pub socket_mode: Option<u32>,
    pub layout: LayoutConfig,
    pub limits: Limits,
    /// At most 32 bytes, no NUL.
    pub validator_version: String,
    pub identity: IdentitySource,
    /// The validator's shred version, stated in the Welcome from protocol
    /// 1.3; 0 if it is not known. Fixed for the life of the process.
    pub shred_version: u16,
    pub timing: Timing,
    /// Connections that may wait for their Hello at the same time.
    pub max_greeting_conns: usize,
    /// Statistics slots for publishing threads; further threads share one.
    pub stat_slots: usize,
    /// The process exit flag the replay Finalizer raises. `mevStatus` and,
    /// once started, `mevSession` poll it and request the host's shutdown
    /// when it is set (non-blocking); the caller still joins. The teardown
    /// deadline starts when the flag is first seen, unless stopping was
    /// asked for before.
    pub exit: Option<Arc<AtomicBool>>,
    /// Clock of the `mevStatus` budget checks; `None` is `CLOCK_MONOTONIC`.
    /// The active cadence and its lateness always use `CLOCK_MONOTONIC`.
    /// It should not go back; a reading that does is never taken before a
    /// window's start (see the type's "Caller-supplied code").
    pub status_clock: Option<StatusClock>,
    /// `--mev-status-cpu`: the one CPU `mevStatus` pins itself to. It must
    /// be in the thread's inherited affinity, or the service does not
    /// start. `None` leaves the affinity alone.
    pub status_cpu: Option<usize>,
    /// `--mev-status-spin`: while attached, `mevStatus` spins to each
    /// deadline instead of sleeping in `clock_nanosleep`.
    pub status_spin: bool,
    /// `--mev-max-unreleased-sessions` (design 23.2): once this many
    /// retired sessions could not have the memory of their R released (the
    /// kernel refused the hole punch), no further session is admitted; an
    /// attached one is kept. At least 1; [`Host::new`] refuses 0.
    ///
    /// [`Host::new`]: crate::Host::new
    pub max_unreleased_sessions: u32,
    /// The feed memory policy (design 29.1): V and every R are bound to the
    /// nodes the creating thread may allocate on before their pages are
    /// populated, which exempts them from automatic NUMA balancing. On by
    /// default; `--mev-disable-feed-numa-policy` turns it off, and then no
    /// policy call is made. A refusal never fails the host.
    pub feed_numa_policy: bool,
    /// A URL slot of the validator that excludes the feed (design 30: the
    /// BAM URL). While it holds a URL, the host is not installed as a
    /// service (`install_service_checked`, which reads it under the gate
    /// lock) and `mevSession` promotes no ready runner; it is told
    /// [`Administrative`] and the session in place, if any, stays. Read
    /// with one lock-free load; no code of the caller runs. `None`, the
    /// default: nothing is excluded.
    ///
    /// [`Administrative`]: mev_api::control::DetachReason::Administrative
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    pub excluded_url: Option<ExcludedUrl>,
    /// The limits of the query channel (design 5.7), which `mevQuery`
    /// keeps on its own. Validator-private.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    pub query: crate::query::QueryLimits,
    /// Whether `--mev-inject` is enabled (design 6). Off by default.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    pub inject_enabled: bool,
    /// Validator-private limits of the inject channel (design 6.2).
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    pub inject: crate::inject::InjectLimits,
    /// Reserve one dedicated SPSC feed ring (`FIRST_POOL_RING`) exclusively for
    /// deshredded transactions (`solComplDataSet`), never handed to commit
    /// threads, and advertise its id in Welcome (protocol 1.4).
    pub reserve_deshred_ring: bool,
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod sealed {
    pub trait Sealed {}
    impl<T: Send + Sync> Sealed for arc_swap::ArcSwap<Option<T>> {}
}

/// Sealed handle to a lock-free `ArcSwap<Option<T>>` exclusion slot (design 30).
/// Implemented only for `arc_swap::ArcSwap<Option<T>>`, so reading it performs
/// one lock-free load and never executes arbitrary caller code.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub trait ExcludedUrlSlot: sealed::Sealed + Send + Sync {
    fn is_set(&self) -> bool;
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
impl<T: Send + Sync> ExcludedUrlSlot for arc_swap::ArcSwap<Option<T>> {
    fn is_set(&self) -> bool {
        self.load().is_some()
    }
}

/// The slot [`HostConfig::excluded_url`] reads.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub type ExcludedUrl = Arc<dyn ExcludedUrlSlot>;

/// Default of [`HostConfig::max_unreleased_sessions`].
pub const DEFAULT_MAX_UNRELEASED_SESSIONS: u32 = 2;

impl HostConfig {
    /// Design defaults for `socket_path`, with an all-zero identity.
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            runner_uid: None,
            socket_mode: None,
            layout: LayoutConfig::default(),
            limits: Limits::default(),
            validator_version: String::new(),
            identity: Arc::new(|| [0u8; 32]),
            shred_version: 0,
            timing: Timing::default(),
            max_greeting_conns: 4,
            stat_slots: 256,
            exit: None,
            status_clock: None,
            status_cpu: None,
            status_spin: false,
            max_unreleased_sessions: DEFAULT_MAX_UNRELEASED_SESSIONS,
            feed_numa_policy: true,
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            excluded_url: None,
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            query: crate::query::QueryLimits::default(),
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            inject_enabled: false,
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            inject: crate::inject::InjectLimits::default(),
            reserve_deshred_ring: false,
        }
    }
}

/// Longest attached `mevStatus` period (design 4.3): 200 µs. This bounds
/// the scheduled cadence only; the late-tick metric has its own threshold.
pub const MAX_STATUS_PERIOD_NS: u64 = 200_000;

/// Admission of the attached `mevStatus` period: `1..=MAX_STATUS_PERIOD_NS`.
/// Zero would never wait; a longer one would break the design cadence and
/// delay a shutdown by up to that long, since an absolute
/// `clock_nanosleep` cannot be unparked.
pub fn check_status_period(timing: &Timing) -> Result<(), HostError> {
    if (1..=MAX_STATUS_PERIOD_NS).contains(&timing.service_sleep_ns) {
        Ok(())
    } else {
        Err(HostError::Config("service_sleep_ns must be 1 to 200000 ns"))
    }
}

/// Smallest record every feed ring must carry (design 21.3): the floor
/// `TX_COMMIT` summary, its 144-byte fixed part plus the 16-byte record
/// header. Every other fixed-size record the host publishes is no larger:
/// `BANK_STATUS` and a data-less `ACCOUNT_WRITE` are 144 bytes,
/// `BANK_EVENT` 80 and `SUBSCRIPTION_ACTIVE` 64, header and alignment
/// included.
pub const MIN_FEED_RECORD_BYTES: u32 = 160;

/// Startup admission of the feed record limit (design 21.3): the configured
/// `max_record_bytes` must be at least [`MIN_FEED_RECORD_BYTES`], and so must
/// the effective maximum of a feed ring of `layout.feed_ring_bytes` (the
/// smaller of that and a quarter of the capacity, 16-aligned). Feed rings
/// only: the inject and query rings, and the number of feed rings, play no
/// part. A layout that passes `mev_api::layout::Layout::new` always passes
/// the physical half (its smallest ring carries 1024-byte records); it is
/// checked regardless.
pub fn check_feed_record_floor(layout: &LayoutConfig, limits: &Limits) -> Result<(), HostError> {
    if limits.max_record_bytes < MIN_FEED_RECORD_BYTES {
        return Err(HostError::Config(
            "max_record_bytes is below 160, the TX_COMMIT summary",
        ));
    }
    if limits.ring_max_record(layout.feed_ring_bytes) < MIN_FEED_RECORD_BYTES {
        return Err(HostError::Config(
            "feed_ring_bytes cannot carry a 160-byte TX_COMMIT summary",
        ));
    }
    Ok(())
}

/// Why the host could not be created or the listener not started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostError {
    /// This target has no sealed memfds or futexes.
    Unsupported,
    /// A configuration value is not usable.
    Config(&'static str),
    /// Region V or one of its endpoints could not be set up.
    #[cfg(target_os = "linux")]
    Shm(mev_api::shm::ShmError),
    /// A system call on the socket path failed.
    Io {
        op: &'static str,
        kind: std::io::ErrorKind,
    },
    /// The socket path is in use by a live listener.
    SocketInUse,
    /// The socket path exists and is not a socket.
    SocketPathNotSocket,
    /// The listener or the service was already started.
    AlreadyStarted,
    /// The host has stopped, so the thread asked for is not started:
    /// `mevStatus` has ended or a join has been through (`Host::join`).
    Stopped,
    /// Private bookkeeping could not be allocated.
    Alloc,
    /// A service thread could not be spawned.
    Thread,
}

#[cfg(target_os = "linux")]
impl From<mev_api::shm::ShmError> for HostError {
    fn from(error: mev_api::shm::ShmError) -> Self {
        Self::Shm(error)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use {
        super::*,
        mev_api::wire::{
            AccountWrite, BankEvent, BankStatus, FeedPrefix, SubscriptionActive, TxCommit,
            record_len,
        },
    };

    fn limits(max_record_bytes: u32) -> Limits {
        Limits {
            max_record_bytes,
            ..Limits::default()
        }
    }

    /// The floor is the `TX_COMMIT` summary, and every other fixed record
    /// fits under it.
    #[test]
    fn the_floor_is_the_tx_commit_summary_and_covers_every_fixed_record() {
        assert_eq!(record_len(TxCommit::SIZE), Some(MIN_FEED_RECORD_BYTES));
        for body in [
            BankStatus::SIZE,
            FeedPrefix::SIZE + AccountWrite::SIZE,
            BankEvent::SIZE,
            SubscriptionActive::SIZE,
        ] {
            assert!(record_len(body).unwrap() <= MIN_FEED_RECORD_BYTES, "{body}");
        }
    }

    /// The attached period is admitted from 1 ns to 200 µs (raw limits
    /// `1..=200_000` ns); the production
    /// default (100 µs) is inside. Nothing is started to check it.
    #[test]
    fn the_status_period_is_admitted_from_1_ns_to_200_us() {
        let with = |service_sleep_ns| Timing {
            service_sleep_ns,
            ..Timing::default()
        };
        assert_eq!(Timing::default().service_sleep_ns, 100_000);
        assert_eq!(check_status_period(&Timing::default()), Ok(()));
        for valid in [1, 100_000, MAX_STATUS_PERIOD_NS] {
            assert_eq!(check_status_period(&with(valid)), Ok(()), "{valid}");
        }
        for invalid in [0, MAX_STATUS_PERIOD_NS + 1, u64::MAX] {
            assert!(check_status_period(&with(invalid)).is_err(), "{invalid}");
        }
    }

    #[test]
    fn raw_and_effective_record_limits_are_admitted_at_160() {
        let layout = LayoutConfig::default();
        assert!(check_feed_record_floor(&layout, &limits(159)).is_err());
        assert!(check_feed_record_floor(&layout, &limits(0)).is_err());
        assert_eq!(check_feed_record_floor(&layout, &limits(160)), Ok(()));
        // 175 is 160 once 16-aligned.
        assert_eq!(check_feed_record_floor(&layout, &limits(175)), Ok(()));
        // The default commit-call cap plays no part, 0 included.
        let zero_call = Limits {
            max_commit_call_bytes: 0,
            ..limits(160)
        };
        assert_eq!(check_feed_record_floor(&layout, &zero_call), Ok(()));
    }

    /// The physical half, on a ring too small for any validated layout:
    /// 512 bytes carry 128-byte records.
    #[test]
    fn a_feed_ring_too_small_for_the_summary_is_refused() {
        let small = LayoutConfig {
            feed_ring_bytes: 512,
            ..LayoutConfig::default()
        };
        assert!(check_feed_record_floor(&small, &limits(4096)).is_err());
        let smallest_valid = LayoutConfig {
            feed_ring_bytes: 4096,
            ..LayoutConfig::default()
        };
        assert_eq!(
            check_feed_record_floor(&smallest_valid, &limits(4096)),
            Ok(())
        );
    }

    /// Feed rings only: four rings (no pool) and the smallest query and
    /// inject rings do not change the outcome.
    #[test]
    fn ring_count_and_query_capacity_are_independent() {
        let layout = LayoutConfig {
            feed_ring_count: 4,
            feed_ring_bytes: 4096,
            inject_ring_bytes: 4096,
            query_ring_bytes: 4096,
        };
        assert_eq!(check_feed_record_floor(&layout, &limits(160)), Ok(()));
        assert!(check_feed_record_floor(&layout, &limits(159)).is_err());
    }
}
