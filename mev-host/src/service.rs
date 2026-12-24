//! The `mevStatus` loop (design 4.3, 4.5, 5.3, 8). Period at most 200 µs
//! while a session is attached.
//!
//! - Cadence (design 21.6): while attached, each round waits to an absolute
//!   `CLOCK_MONOTONIC` deadline, the previous one plus whole periods, the
//!   fewest that put it after now (missed deadlines are skipped, never
//!   caught up). It sleeps in `clock_nanosleep(TIMER_ABSTIME)` with a 1 ns
//!   timer slack, or spins with `--mev-status-spin`; an `EINTR` waits again
//!   for the same deadline. The period is admitted from 1 ns to 200 µs. A clock
//!   reading of 0 (failure) or more than a period before the deadline, or
//!   a failed sleep, costs one relative period instead ([`wait_step`]).
//!   The spin and an interrupted sleep also stop for shutdown, the replay
//!   exit flag or a detach. The grid of an attached stretch starts at the
//!   entry of its first round (after an attach, a re-attach, or a wait
//!   that could not trust the clock), so that round's own overrun is on
//!   it and the time spent detached is not. Every deadline of the grid is
//!   a tick, waited for or not (design 23.10): its lateness is measured
//!   at the first reading that sees it passed, the wakeup for the
//!   deadline waited for and any that passed during the wait, the end of
//!   the round for those the round overran. The largest is kept, and
//!   ticks strictly more than [`LATE_TICK_NS`] late are counted. When it
//!   stops, the loop hands what the last period has of this to the join,
//!   which emits the last `mev-feed` interval (design 25.7). Detached, the
//!   loop parks with a timeout as before, so attach and shutdown wake it at
//!   once; attached, shutdown and detach are seen within one period.
//!
//! - Performs the wake a publisher deferred when its bucket was empty, and
//!   counts deferrals against the abuse threshold.
//! - Watches the session's zero-waiter direct wakes with one
//!   `FeedWakeMonitor` per generation (design 20.5). The producers' counts
//!   live in the session's `DeferredWake`; nothing here counts a zero.
//! - Is the single writer of the mirrored watermark and drop counters in V,
//!   so those shared words only ever move forward. A change wakes a parked
//!   runner through the ordinary producer wake, because it is something to
//!   notice that is not a record.
//! - Publishes `BANK_STATUS` on ring 0 on change and once after attach.
//! - Emits the `mev-feed` datapoint, with per-thread tap time.
//! - Closes the tap-share windows of a host that has service windows
//!   ([`crate::epoch`]). On a stock host the budget is enforced by each
//!   publisher for its own thread ([`crate::quota`]). Either way the detach
//!   request is carried out by `mevSession`, only while the generation it
//!   names is live.

use {
    crate::{
        config::{HostConfig, HostError},
        host::{FixedOutcome, Host, lock, monotonic_ns},
        inject::InjectTotals,
        operator_log::LOG_TARGET,
        query::QueryTotals,
        stats::{FeedTotals, Stats},
        teardown::Terminal,
    },
    mev_api::{
        abi::monotonic_ns_before_loads,
        access::{Store32, Store64},
        layout::FIRST_POOL_RING,
        park::{AbuseMonitor, FeedWakeMonitor, ServiceAction, TokenBucket},
        wire::BankStatus,
    },
    nix::{
        errno::Errno,
        sched::{CpuSet, sched_getaffinity, sched_setaffinity},
        sys::{
            prctl::{get_timerslack, set_timerslack},
            time::TimeSpec,
        },
        time::{ClockId, ClockNanosleepFlags, clock_nanosleep},
        unistd::Pid,
    },
    solana_metrics::create_datapoint,
    std::{
        sync::{
            Arc,
            atomic::Ordering::{Acquire, Relaxed},
        },
        time::Duration,
    },
};

/// An elapsed deadline of the attached `mevStatus` cadence first seen
/// later than this past it is a late tick (strictly greater; design 21.6,
/// 23.10).
pub const LATE_TICK_NS: u64 = 200_000;

/// Timer slack of `mevStatus`. 0 would restore the inherited default.
const STATUS_TIMER_SLACK_NS: nix::libc::c_ulong = 1;

fn io_error(op: &'static str) -> impl FnOnce(Errno) -> HostError {
    move |errno| HostError::Io {
        op,
        kind: std::io::Error::from(errno).kind(),
    }
}

/// The setup `mevStatus` performs on itself before its loop (design 21.6).
/// The affinity check comes before any change, so a refused CPU leaves the
/// thread exactly as it was created. Returns the timer slack read back.
pub(crate) fn setup(config: &HostConfig) -> Result<u64, HostError> {
    // The calling thread.
    let this_thread = Pid::from_raw(0);
    let pin = match config.status_cpu {
        Some(cpu) => {
            let inherited =
                sched_getaffinity(this_thread).map_err(io_error("sched_getaffinity"))?;
            // A CPU past the set's capacity is not in it either.
            if !inherited.is_set(cpu).unwrap_or(false) {
                return Err(HostError::Config(
                    "status_cpu is not in the inherited CPU affinity",
                ));
            }
            let mut only = CpuSet::new();
            only.set(cpu).map_err(|_| {
                HostError::Config("status_cpu is not in the inherited CPU affinity")
            })?;
            Some(only)
        }
        None => None,
    };
    set_timerslack(STATUS_TIMER_SLACK_NS).map_err(io_error("set_timerslack"))?;
    let slack = get_timerslack().map_err(io_error("get_timerslack"))?;
    if let Some(only) = pin {
        sched_setaffinity(this_thread, &only).map_err(io_error("sched_setaffinity"))?;
    }
    if config.status_spin && config.status_cpu.is_none() {
        log::warn!(
            target: LOG_TARGET,
            "mev host: mevStatus spins while attached without a pinned CPU"
        );
    }
    Ok(u64::try_from(slack).unwrap_or(0))
}

/// The next absolute deadline: one period after now when there is no
/// previous one; otherwise `previous + k * period` with the smallest
/// `k >= 1` that puts it after `now_ns`. A zero period counts as 1 ns.
pub(crate) fn next_deadline(previous: Option<u64>, now_ns: u64, period_ns: u64) -> u64 {
    let period = period_ns.max(1);
    let Some(previous) = previous else {
        return now_ns.saturating_add(period);
    };
    let first = previous.saturating_add(period);
    if first > now_ns {
        return first;
    }
    // `now_ns >= first > previous`: whole periods elapsed since `previous`,
    // plus one.
    let periods = now_ns
        .saturating_sub(previous)
        .checked_div(period)
        .unwrap_or(0)
        .saturating_add(1);
    previous.saturating_add(periods.saturating_mul(period))
}

/// Lateness of the attached cadence (design 21.6, 23.10), kept by
/// `mevStatus`. Every deadline that has elapsed is one tick: the one a
/// wakeup was for, those that passed during a wait, and those a round
/// overran. Each is measured at the first reading that saw it passed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Lateness {
    /// Largest lateness of an elapsed deadline so far.
    pub(crate) max_ns: u64,
    /// Elapsed deadlines strictly more than [`LATE_TICK_NS`] late so far.
    pub(crate) late_ticks: u64,
    /// Largest lateness since the last `mev-feed` datapoint.
    period_max_ns: u64,
    /// `late_ticks` at the last `mev-feed` datapoint.
    period_base: u64,
}

impl Lateness {
    /// One tick observed `late_ns` after its deadline.
    #[cfg(test)]
    pub(crate) fn record(&mut self, late_ns: u64) {
        self.add(late_ns, u64::from(late_ns > LATE_TICK_NS));
    }

    fn add(&mut self, max_late_ns: u64, late_ticks: u64) {
        self.max_ns = self.max_ns.max(max_late_ns);
        self.period_max_ns = self.period_max_ns.max(max_late_ns);
        self.late_ticks = self.late_ticks.saturating_add(late_ticks);
    }

    /// Records every deadline of the grid `first_ns`, `first_ns +
    /// period_ns`, ... that is not after `now_ns`, each as one tick that
    /// is as late as `now_ns` is after it (design 23.10): the reading at
    /// which the service first saw them passed. Returns the last of them,
    /// or `None` when `first_ns` is still ahead (nothing is recorded).
    ///
    /// Constant time, whatever the number of deadlines. Let `d` be
    /// `now_ns` less `first_ns`, and `over` be `d` less [`LATE_TICK_NS`].
    /// Deadline `k` (from 0) is `d` less `k` periods late: there are
    /// `d / period_ns + 1` of them and the first is the latest. Those
    /// strictly more than [`LATE_TICK_NS`] late are the `k` whose `k`
    /// periods are below `over`: the first `ceil(over / period_ns)` of
    /// them, and none when `over` is not positive.
    pub(crate) fn record_passed(
        &mut self,
        first_ns: u64,
        now_ns: u64,
        period_ns: u64,
    ) -> Option<u64> {
        let period = period_ns.max(1);
        let late = now_ns.checked_sub(first_ns)?;
        // Whole periods after the first deadline.
        let more = late.checked_div(period).unwrap_or(0);
        let late_ticks = match late.checked_sub(LATE_TICK_NS) {
            None | Some(0) => 0,
            Some(over) => over
                .saturating_sub(1)
                .checked_div(period)
                .unwrap_or(0)
                .saturating_add(1),
        };
        self.add(late, late_ticks);
        Some(first_ns.saturating_add(more.saturating_mul(period)))
    }

    /// The period's largest lateness and late-tick count; starts the next.
    fn take_period(&mut self) -> (u64, u64) {
        let period = (
            self.period_max_ns,
            self.late_ticks.saturating_sub(self.period_base),
        );
        self.period_max_ns = 0;
        self.period_base = self.late_ticks;
        period
    }
}

/// What a clock reading means for the wait to `deadline_ns`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// The deadline has passed.
    Reached,
    /// The deadline is at most one period ahead: wait for it.
    Wait,
    /// The reading cannot be trusted: 0 (the WP1 clock's failure value) or
    /// further than one period before the deadline (no valid reading can
    /// be, since the deadline was set at most one period after an earlier
    /// one). Never waited to; one relative period is slept instead.
    Fallback,
}

pub(crate) fn wait_step(now_ns: u64, deadline_ns: u64, period_ns: u64) -> Step {
    if now_ns == 0 {
        Step::Fallback
    } else if now_ns >= deadline_ns {
        Step::Reached
    } else if deadline_ns.saturating_sub(now_ns) > period_ns.max(1) {
        Step::Fallback
    } else {
        Step::Wait
    }
}

/// How an attached wait ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Woke {
    /// At or after the deadline, with the reading taken right after.
    Reached(u64),
    /// The clock could not be trusted; one relative period was slept and
    /// no lateness is recorded.
    Fallback,
    /// Shutdown, the replay exit flag or a detach was seen; the loop
    /// re-checks them at once.
    Interrupted,
}

/// Sleeps to `deadline_ns` with `sleep_abs` (an absolute
/// `clock_nanosleep`), resuming the same deadline after `EINTR` unless
/// `interrupted`. Every attempt is preceded by a [`wait_step`] reading, so
/// a failed or backwards clock costs one `sleep_rel(period)`, never a wait
/// to the deadline from it. Injected for tests.
pub(crate) fn sleep_to(
    deadline_ns: u64,
    period_ns: u64,
    mut clock: impl FnMut() -> u64,
    mut sleep_abs: impl FnMut(u64) -> Result<(), Errno>,
    mut sleep_rel: impl FnMut(u64),
    mut interrupted: impl FnMut() -> bool,
) -> Woke {
    loop {
        match wait_step(clock(), deadline_ns, period_ns) {
            Step::Reached => return Woke::Reached(clock()),
            Step::Fallback => {
                sleep_rel(period_ns);
                return Woke::Fallback;
            }
            Step::Wait => {}
        }
        match sleep_abs(deadline_ns) {
            Ok(()) => return Woke::Reached(clock()),
            // The same deadline again, re-read first.
            Err(Errno::EINTR) => {
                if interrupted() {
                    return Woke::Interrupted;
                }
            }
            // Not expected with a valid request.
            Err(_) => {
                sleep_rel(period_ns);
                return Woke::Fallback;
            }
        }
    }
}

/// Spins to `deadline_ns`, checking `interrupted` on every pass. A failed
/// or backwards clock costs one `sleep_rel(period)` as in [`sleep_to`], so
/// the spin always ends within about a period. Injected for tests.
pub(crate) fn spin_to(
    deadline_ns: u64,
    period_ns: u64,
    mut clock: impl FnMut() -> u64,
    mut sleep_rel: impl FnMut(u64),
    mut interrupted: impl FnMut() -> bool,
) -> Woke {
    loop {
        if interrupted() {
            return Woke::Interrupted;
        }
        let now = clock();
        match wait_step(now, deadline_ns, period_ns) {
            Step::Reached => return Woke::Reached(now),
            Step::Fallback => {
                sleep_rel(period_ns);
                return Woke::Fallback;
            }
            Step::Wait => std::hint::spin_loop(),
        }
    }
}

/// Shutdown, the replay Finalizer's exit flag, or no session attached.
fn interrupted(host: &Host) -> bool {
    host.stop_requested()
        || host
            .config
            .exit
            .as_ref()
            .is_some_and(|exit| exit.load(Relaxed))
        || !host.is_active()
}

fn sleep_relative(ns: u64) {
    std::thread::sleep(Duration::from_nanos(ns));
}

fn clock_nanosleep_abs(deadline_ns: u64) -> Result<(), Errno> {
    let request = TimeSpec::from(Duration::from_nanos(deadline_ns));
    clock_nanosleep(
        ClockId::CLOCK_MONOTONIC,
        ClockNanosleepFlags::TIMER_ABSTIME,
        &request,
    )
    .map(drop)
}

struct State {
    generation: u64,
    abuse: Option<AbuseMonitor>,
    feed_monitor: Option<FeedWakeMonitor>,
    /// This thread's wake budget (rings 0 and 3 are published from here).
    bucket: TokenBucket,
    mirrored_watermark: u32,
    mirrored_no_ring: u64,
    mirrored_contention: u64,
    last_status: Option<BankStatus>,
    metrics_at_ns: u64,
    /// Lateness of the attached cadence.
    lateness: Lateness,
    /// When the open service window is due to close (`u64::MAX`: never, a
    /// stock host). The only thing a round looks at until then.
    window_due_ns: u64,
}

/// One statistics slot's counters at the last `mev-feed` datapoint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SlotBase {
    tap_ns: u64,
    taps: u64,
    claims: u64,
}

/// The per-slot baselines of the `mev-feed` and `mev-feed-slot`
/// datapoints, one per statistics slot. Allocated by
/// [`Host::start_service`] before the thread exists, so the per-slot
/// metrics always cover every slot without allocating. (The tap-share
/// budget itself is kept by each publisher; see [`crate::quota`].)
pub(crate) struct Window(Vec<SlotBase>);

impl Window {
    pub(crate) fn new(slots: usize) -> Result<Self, HostError> {
        // One more: the shared overflow slot, last.
        let len = slots.saturating_add(1);
        let mut baselines = Vec::new();
        baselines
            .try_reserve_exact(len)
            .map_err(|_| HostError::Alloc)?;
        baselines.resize(len, SlotBase::default());
        Ok(Self(baselines))
    }
}

/// The clock and the sleeps of the attached cadence, and what ends a wait
/// early. `mevStatus` waits on [`HostTimer`]; the tests on a model of time.
pub(crate) trait Timer {
    /// `CLOCK_MONOTONIC` in nanoseconds; 0 when the reading failed.
    fn now(&self) -> u64;
    /// Sleeps to the absolute `deadline_ns`.
    fn sleep_abs(&self, deadline_ns: u64) -> Result<(), Errno>;
    /// Sleeps for `ns`.
    fn sleep_rel(&self, ns: u64);
    /// Shutdown, the exit flag or a detach is pending.
    fn interrupted(&self) -> bool;
}

struct HostTimer<'a>(&'a Host);

impl Timer for HostTimer<'_> {
    fn now(&self) -> u64 {
        monotonic_ns()
    }

    fn sleep_abs(&self, deadline_ns: u64) -> Result<(), Errno> {
        clock_nanosleep_abs(deadline_ns)
    }

    fn sleep_rel(&self, ns: u64) {
        sleep_relative(ns);
    }

    fn interrupted(&self) -> bool {
        interrupted(self.0)
    }
}

/// The attached cadence of `mevStatus`: the absolute deadline the previous
/// wait was for, and the one wait that follows every attached round.
#[derive(Debug, Default)]
pub(crate) struct Cadence {
    /// The last deadline of the grid that was accounted. None while there
    /// is no grid: detached, before the first attached wait, and after a
    /// wait that retired it.
    deadline: Option<u64>,
    /// The clock at the entry of the current round, read only while there
    /// is no grid; 0: not read, or the reading failed.
    entry_ns: u64,
}

impl Cadence {
    /// The start of a round, before its work. A round that has no grid
    /// (the first attached one, the first after a detach, and the one
    /// after a wait that retired the grid) is anchored here: if it turns
    /// out attached, its deadlines are counted from this reading, so an
    /// overrun of that very round is seen. One clock reading, and only
    /// when there is no grid: an attached round on its grid reads nothing
    /// here.
    fn enter(&mut self, timer: &impl Timer) {
        if self.deadline.is_none() {
            self.entry_ns = timer.now();
        }
    }

    /// No session: the time spent detached belongs to no grid. The next
    /// attached round starts a new one at its own entry.
    fn detached(&mut self) {
        self.deadline = None;
        self.entry_ns = 0;
    }

    /// Waits for the next deadline after an attached round, sleeping or
    /// (`spin`) spinning, and records every deadline of the grid as a tick
    /// exactly once, at the first reading that sees it passed (design
    /// 23.10). There are two such readings, for two disjoint stretches of
    /// the grid:
    ///
    /// - the end of the round (the reading this starts with): the
    ///   deadlines after the previous wait's that the round overran,
    ///   which are never waited for;
    /// - the wakeup: the deadline waited for and any that passed before
    ///   the thread ran again.
    ///
    /// `deadline` is the last deadline recorded, so the next stretch
    /// starts one period after it. A round without a grid starts its
    /// stretch one period after its entry ([`Self::enter`]); the entry is
    /// not a deadline. Without a usable entry reading the grid starts one
    /// period after the end of the round, and that round has no deadline
    /// to miss.
    ///
    /// Nothing is ever accounted from a reading that cannot be trusted,
    /// and no debt is carried across one:
    ///
    /// - a round-end reading of 0 (a failed clock) costs one relative
    ///   period, as before, and retires the grid;
    /// - a reading before the stretch (a clock that went back) records
    ///   nothing;
    /// - a fallback sleep, an interrupted wait and a wakeup whose reading
    ///   failed retire the grid: the deadlines of the abandoned stretch
    ///   are charged to nobody, and the next attached round is anchored
    ///   at its own entry.
    fn wait(
        &mut self,
        period_ns: u64,
        spin: bool,
        timer: &impl Timer,
        lateness: &mut Lateness,
    ) -> Woke {
        let round_end = timer.now();
        let entry = std::mem::take(&mut self.entry_ns);
        // The grid point the stretch of this round follows.
        let mut anchor = self.deadline.take().or((entry != 0).then_some(entry));
        if round_end == 0 {
            timer.sleep_rel(period_ns);
            return Woke::Fallback;
        }
        if let Some(previous) = anchor
            && let Some(last) = lateness.record_passed(
                previous.saturating_add(period_ns.max(1)),
                round_end,
                period_ns,
            )
        {
            anchor = Some(last);
        }
        let next = next_deadline(anchor, round_end, period_ns);
        let woke = if spin {
            spin_to(
                next,
                period_ns,
                || timer.now(),
                |ns| timer.sleep_rel(ns),
                || timer.interrupted(),
            )
        } else {
            sleep_to(
                next,
                period_ns,
                || timer.now(),
                |deadline| timer.sleep_abs(deadline),
                |ns| timer.sleep_rel(ns),
                || timer.interrupted(),
            )
        };
        self.deadline = match woke {
            // The deadline waited for and any passed since, at the wakeup.
            // A reading still before it (an early return of the sleep)
            // leaves it to the end of the next round.
            Woke::Reached(now) if now != 0 => {
                lateness.record_passed(next, now, period_ns).or(anchor)
            }
            // The grid is retired.
            Woke::Reached(_) | Woke::Fallback | Woke::Interrupted => None,
        };
        woke
    }
}

/// What the next `mev-feed` datapoint counts from, and whether the final
/// one is out. Kept by the host, under a lock of its own: `mevStatus` emits
/// the periodic datapoints and the join the final one (design 25.7). Whoever
/// emits does so under that lock.
#[derive(Default)]
pub(crate) struct Reporter {
    /// `mevStatus` was started: there is a stream of datapoints to end.
    armed: bool,
    /// The final datapoint is out: nothing is emitted any more.
    finished: bool,
    /// Per-slot counters at the last `mev-feed` datapoint.
    slot_tap_base: Vec<SlotBase>,
    metrics_base: FeedTotals,
    /// The query channel's counters at the last `mev-feed` datapoint.
    query_base: QueryTotals,
    /// The inject channel's counters at the last `mev-inject` datapoint.
    inject_base: InjectTotals,
    /// The cadence's largest lateness and late ticks since the last periodic
    /// datapoint, as `mevStatus` left them when it ended; zero if it has not.
    cadence: (u64, u64),
}

/// Opens the stream of datapoints, before `mevStatus` is told to go.
pub(crate) fn arm(host: &Host, window: Window) {
    let Window(slot_tap_base) = window;
    let mut reporter = lock(&host.reporter);
    reporter.slot_tap_base = slot_tap_base;
    reporter.armed = true;
}

impl State {
    fn new(host: &Host, now_ns: u64) -> Self {
        Self {
            generation: 0,
            abuse: None,
            feed_monitor: None,
            bucket: TokenBucket::new(monotonic_ns()),
            // What V says since `Host::new`, not the count now: a ring
            // claimed before this thread runs has not been mirrored.
            mirrored_watermark: FIRST_POOL_RING,
            mirrored_no_ring: 0,
            mirrored_contention: 0,
            last_status: None,
            metrics_at_ns: now_ns,
            lateness: Lateness::default(),
            window_due_ns: host.window_due_ns(),
        }
    }
}

pub(crate) fn run(host: Arc<Host>) {
    let mut state = State::new(&host, host.status_now());
    let timing = host.config.timing;
    let spin = host.config.status_spin;
    // The absolute deadlines of the attached cadence.
    let mut cadence = Cadence::default();
    while !host.stop_requested() {
        if host.stop_on_exit_flag() {
            break;
        }
        cadence.enter(&HostTimer(&host));
        let attached = tick(&host, &mut state, host.status_now());
        if !attached {
            cadence.detached();
            std::thread::park_timeout(Duration::from_nanos(timing.service_idle_ns));
            continue;
        }
        // Admitted from 1 ns to 200 µs (1..=200_000 ns) by `Host::new`.
        // Shutdown, exit and detach are re-checked at the top of the loop,
        // however the wait ended.
        let _ = cadence.wait(
            timing.service_sleep_ns,
            spin,
            &HostTimer(&host),
            &mut state.lateness,
        );
        // Single writer: plain stores of this thread's own values.
        host.status_late_max_ns
            .store(state.lateness.max_ns, Relaxed);
        host.status_late_ticks
            .store(state.lateness.late_ticks, Relaxed);
    }
    // The final interval is the join's to emit (design 25.7). Left for it
    // first: the destructor of the status source may take its time.
    let cadence = state.lateness.take_period();
    lock(&host.reporter).cadence = cadence;
    // No session is started once this thread has ended.
    host.close_absent_session_start();
    host.retire_status_source();
    host.retire_gate_metrics_reporter();
}

/// The final interval (design 23.11, 25.7): everything since the last
/// periodic one, emitted by the join once it has joined or detached every
/// service thread and logged what it had to. Nothing if it is out already.
/// If it is taken past the shutdown deadline a warning says so too.
pub(crate) fn report_final(host: &Host, detached_threads: u64) {
    // Started by whoever asked to stop. This starts it for a service that
    // ended without being asked.
    host.begin_teardown();
    report(host, Interval::Final { detached_threads });
}

/// One round. Returns whether a session is attached.
fn tick(host: &Host, state: &mut State, now_ns: u64) -> bool {
    let changed = mirror_words(host, state, || {});

    // Service windows (design 26.5): one compare until the open epoch is
    // due, attached or not, so a replaced generation is still assessed
    // with every publisher idle. Before the session is loaded below: a
    // detach it posts names the generation live at the close.
    host.close_windows(now_ns, &mut state.window_due_ns);

    let guard = host.session.load();
    let session = guard.as_deref();
    // For the datapoint: whether publishers could tap the pinned session,
    // read before the status source is called. A detach may complete before
    // the datapoint is emitted.
    let attached = session.is_some() && host.is_ready();
    if let Some(session) = session {
        if state.generation != session.generation {
            state.generation = session.generation;
            state.abuse = Some(AbuseMonitor::new(now_ns, &session.wake));
            state.feed_monitor = Some(FeedWakeMonitor::new(&session.wake, now_ns));
            state.last_status = None;
        }
        // WP1 accounts the helper wake (a hit ends a zero run; a helper zero
        // is not counted).
        match session.wake.service(&host.control.feed_wake) {
            ServiceAction::Idle => {}
            ServiceAction::Woke { .. } | ServiceAction::Failed(_) => {
                host.stats.deferred_wakes_served.fetch_add(1, Relaxed);
            }
        }
        if changed {
            // An ordinary producer wake with the real publication clock, not
            // the injectable status clock: the rate windows are keyed by it.
            host.wake_after(
                session,
                &mut state.bucket,
                monotonic_ns(),
                host.stats.shared(),
            );
        }
        let over_budget = state
            .abuse
            .as_mut()
            .is_some_and(|abuse| abuse.observe(&session.wake, now_ns));
        // Every tick, the first included; it names the generation sampled.
        let detach = state.feed_monitor.as_mut().and_then(|monitor| {
            monitor.observe(&session.wake, &session.control.feed_parked, now_ns)
        });
        publish_status(host, state, session);
        // The tap-share budget is not checked here: the close above and each
        // stock publisher post for it themselves. Posted to the session
        // sampled, so a successor never sees it, and only while it is
        // current.
        if (over_budget || detach == Some(session.generation))
            && host
                .session
                .load()
                .as_deref()
                .is_some_and(|live| live.generation == session.generation)
        {
            session.budget.post_wake_limits(session.generation);
        }
    }
    host.status_ticks.fetch_add(1, Relaxed);
    if now_ns.saturating_sub(state.metrics_at_ns) >= host.config.timing.metrics_period_ns {
        state.metrics_at_ns = now_ns;
        let lateness = state.lateness.take_period();
        report(host, Interval::Periodic { lateness, attached });
    }
    session.is_some()
}

/// Copies the host's count of rings and its two drop counters to V and says
/// up to when they are complete. Returns whether a word changed. `between`
/// is for a test: it runs after the sources were read and before M is
/// stored.
fn mirror_words(host: &Host, state: &mut State, between: impl FnOnce()) -> bool {
    let mut changed = false;
    // M, the clock of the three words below (design 37.1). Read before
    // their sources: a ring claimed, or a drop counted, before this time is
    // seen by the loads that follow. The real clock, not the injectable one
    // of this round: the runner compares it with its own.
    let mirror_clock_ns = monotonic_ns_before_loads();
    let watermark = host.high_watermark.load(Acquire);
    if watermark > state.mirrored_watermark {
        host.control.rings_high_watermark.store_seq_cst(watermark);
        state.mirrored_watermark = watermark;
        changed = true;
    }
    let no_ring = host.stats.dropped_no_ring.load(Acquire);
    if no_ring > state.mirrored_no_ring {
        host.control.dropped_no_ring.store_seq_cst(no_ring);
        state.mirrored_no_ring = no_ring;
        changed = true;
    }
    let contention = host.stats.events_contention.load(Acquire);
    if contention > state.mirrored_contention {
        host.control
            .dropped_events_contention
            .store_seq_cst(contention);
        state.mirrored_contention = contention;
        changed = true;
    }
    between();
    // After the words it speaks for, on every round: a round that found
    // nothing to mirror is news too. No wake for it.
    host.control.mirror_clock_ns.store_seq_cst(mirror_clock_ns);
    changed
}

fn publish_status(host: &Host, state: &mut State, session: &crate::session::Session) {
    let Some(source) = host.status_source() else {
        return;
    };
    let Some(mut status) = source.bank_status() else {
        return;
    };
    // Compared without the fields the host fills in.
    status.prefix.publish_ns = 0;
    status.prefix.commit_seq = 0;
    let dirty = host.status_dirty.load(Relaxed);
    if !dirty && state.last_status == Some(status) {
        return;
    }
    // Cleared before the publish: a request raised meanwhile is kept.
    host.status_dirty.store(false, Relaxed);
    match host.publish_status(session, &mut state.bucket, &status) {
        FixedOutcome::Published(_) => state.last_status = Some(status),
        // Ring full or a session change: try again on the next round.
        FixedOutcome::NoRoom | FixedOutcome::Busy | FixedOutcome::Stale | FixedOutcome::Failed => {
            state.last_status = None;
            host.status_dirty.store(true, Relaxed);
        }
    }
}

/// Per-thread tap time of one `mev-feed` period (design 4.5, 8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ThreadTaps {
    /// Largest tap time of one owned statistics slot in the period. A slot
    /// is one thread at a time; a slot reused by successive threads within
    /// the period reports their sum (never more than the period).
    max_slot_tap_ns: u64,
    /// Tap time of every publisher without a slot of its own, summed: an
    /// aggregate, not one thread's time.
    overflow_tap_ns: u64,
    /// Taps of those publishers, summed.
    overflow_taps: u64,
    /// Owned slots held by a publisher now.
    slots_in_use: u64,
    /// Largest tap time one publisher (owned slot or overflow) spent in one
    /// tap-share window, as kept by its own budget.
    max_window_tap_ns: u64,
}

/// One owned statistics slot's tap time in one `mev-feed` period (design
/// 4.5, 8), reported as `mev-feed-slot`. A slot belongs to one publishing
/// thread at a time, but can be taken by successive threads: `claims` says
/// how many new occupants took it during the period. With `claims == 0`
/// the time is that of the one thread holding the slot since before the
/// period; otherwise it is the sum of the period's occupants (never more
/// than the period per thread). Publishers without a slot of their own are
/// not here: their time is the overflow aggregate of `mev-feed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SlotReport {
    pub(crate) slot: usize,
    pub(crate) tap_ns: u64,
    pub(crate) taps: u64,
    pub(crate) claims: u64,
    /// Held by a publisher at the end of the period.
    pub(crate) in_use: bool,
}

/// Reads the per-slot counters since `base` (one entry per owned slot, then
/// the shared slot) and advances `base`. Each owned slot that tapped in the
/// period is passed to `each`, once, in slot order; a slot without taps
/// produces nothing. At most one call per configured slot, whatever the
/// publishers did. No allocation.
fn thread_taps(
    stats: &Stats,
    base: &mut [SlotBase],
    mut each: impl FnMut(SlotReport),
) -> ThreadTaps {
    let mut taps = ThreadTaps {
        max_window_tap_ns: stats.take_max_window_tap_ns(),
        ..ThreadTaps::default()
    };
    let owned = stats.slot_count();
    for (index, base) in base.iter_mut().enumerate() {
        // An index past the owned slots reads the shared slot.
        let now = SlotBase {
            tap_ns: stats.tap_ns(index),
            taps: stats.taps(index),
            claims: stats.claims(index),
        };
        let tap_ns = now.tap_ns.saturating_sub(base.tap_ns);
        let tap_count = now.taps.saturating_sub(base.taps);
        let claims = now.claims.saturating_sub(base.claims);
        *base = now;
        if index < owned {
            let in_use = stats.in_use(index);
            taps.max_slot_tap_ns = taps.max_slot_tap_ns.max(tap_ns);
            taps.slots_in_use = taps.slots_in_use.saturating_add(u64::from(in_use));
            if tap_count > 0 || tap_ns > 0 {
                each(SlotReport {
                    slot: index,
                    tap_ns,
                    taps: tap_count,
                    claims,
                    in_use,
                });
            }
        } else {
            taps.overflow_tap_ns = tap_ns;
            taps.overflow_taps = tap_count;
        }
    }
    taps
}

/// `ns` as parts per million of `window_ns`, for reporting only (the
/// budget compares exactly, without a quotient).
fn share_ppm(ns: u64, window_ns: u64) -> u64 {
    u128::from(ns)
        .saturating_mul(1_000_000)
        .checked_div(u128::from(window_ns))
        .map_or(0, |ppm| u64::try_from(ppm).unwrap_or(u64::MAX))
}

/// `max_thread_window_tap_ns` and `max_thread_tap_share_ppm` of one
/// datapoint. Stock: the largest window spend the publishers recorded, and
/// its share of the nominal window. Of one window either way, so above the
/// limit it need not be a crossing, which is of five (design 26.5.2). With
/// service windows: the largest
/// single-publisher peak and, separately, the largest actual share
/// (`peak / L`) of the epochs fully closed since the previous datapoint,
/// possibly from different epochs; 0 and 0 when none closed. The open
/// epoch is in neither, the final datapoint included. Taken by the one
/// emitter, under its lock, so each closed epoch is reported once; the take
/// is one atomic swap and never waits for the registry's lock, so a
/// registration or a close stalled inside it cannot hold up the final
/// datapoint. An epoch whose close had not published its report (a service
/// thread stalled or detached there) is in no datapoint.
fn window_maxima(host: &Host, stock_ns: u64, window_ns: u64) -> (u64, u64) {
    if let Some(report) = host.take_window_report() {
        return (report.peak_ns, report.share_ppm);
    }
    (stock_ns, share_ppm(stock_ns, window_ns))
}

fn as_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// `tx_commit_plan_fallback_calls_total` of `mev-feed`: the process-lifetime
/// count as it stands, in every datapoint, periodic or final, attached or
/// not. Never a delta against the metrics base and never reset.
fn fallback_calls_total(totals: &FeedTotals) -> i64 {
    as_i64(totals.tx_commit_plan_fallback_calls)
}

/// `last_tap_share_detach_ppm` of `mev-feed`: the share that ended the last
/// session ended for one, as it stands, in every datapoint. Never a delta;
/// `i64::MAX` for what does not fit.
fn last_tap_share_detach_ppm(totals: &FeedTotals) -> i64 {
    as_i64(totals.last_tap_share_detach_ppm)
}

/// Which `mev-feed` interval [`report`] is to emit.
enum Interval {
    /// One of `mevStatus`, with the cadence's largest lateness and late ticks
    /// of the period and whether its round saw a session publishers could
    /// tap.
    Periodic {
        lateness: (u64, u64),
        attached: bool,
    },
    /// The last one, of a join that detached this many service threads.
    Final { detached_threads: u64 },
}

/// Emits one `mev-feed` interval (design 25.7). Nothing is emitted after the
/// final one.
///
/// Everything the final one says of the teardown is read together, under the
/// reporter lock and with no call into the logger in between: the pins, then
/// the elapsed time, then the counters. A pin released before its scan starts
/// is not counted, and if it finds none, every tap of a former holder is in
/// the counters. One released during the scan, which looks at one object after
/// another, may or may not be counted.
fn report(host: &Host, interval: Interval) {
    // Asked before the lock is taken: the logger is not ours. Either target
    // admits the points: the first is in the validator's default filter, the
    // second is this module's path.
    let emit = log::log_enabled!(target: "solana_mev_host::metrics", log::Level::Info)
        || log::log_enabled!(log::Level::Info);
    let status = host.status();
    let mut reporter = lock(&host.reporter);
    if !reporter.armed || reporter.finished {
        return;
    }
    let (lateness, attached, terminal) = match interval {
        Interval::Periodic { lateness, attached } => (lateness, attached, None),
        Interval::Final { detached_threads } => {
            // Before the counters: see `Host::outstanding_pins`.
            let pins = host.outstanding_pins();
            let terminal = Terminal {
                pins,
                detached_threads,
                elapsed_ns: host.teardown_elapsed_ns(),
            };
            (reporter.cadence, host.is_ready(), Some(terminal))
        }
    };
    let last = terminal.is_some();
    let terminal = terminal.unwrap_or_default();
    let shutdown_incomplete = terminal.incomplete();
    let shutdown_outstanding_pins = as_i64(terminal.pins);
    let shutdown_detached_threads = as_i64(terminal.detached_threads);
    let shutdown_elapsed_ns = as_i64(terminal.elapsed_ns);
    let totals = host.stats.totals();
    let base = reporter.metrics_base;
    // The query channel of this period: what `mevQuery` took and answered.
    let query = status.query;
    let query_base = reporter.query_base;
    let inject = status.inject;
    let inject_base = reporter.inject_base;
    let delta = |now: u64, before: u64| as_i64(now.saturating_sub(before));
    let detach = |index: usize| {
        let now = totals.detaches.get(index).copied().unwrap_or(0);
        let before = base.detaches.get(index).copied().unwrap_or(0);
        delta(now, before)
    };
    let published = delta(totals.published, base.published);
    let dropped_ring_full = delta(totals.dropped_ring_full, base.dropped_ring_full);
    let attaches = delta(totals.attaches, base.attaches);
    let rejects = delta(totals.rejects, base.rejects);
    let detaches: [i64; 8] = std::array::from_fn(detach);
    let [
        detach_disconnect,
        detach_replaced,
        detach_watchdog,
        detach_protocol,
        detach_admin,
        detach_budget,
        detach_shutdown,
        detach_goodbye,
    ] = detaches;
    // By cause, from the same totals: they add up to `detach_budget`.
    let detach_budget_tap_share =
        delta(totals.detach_budget_tap_share, base.detach_budget_tap_share);
    let detach_budget_wake_limits = delta(
        totals.detach_budget_wake_limits,
        base.detach_budget_wake_limits,
    );
    let detach_budget_subscription_keys = delta(
        totals.detach_budget_subscription_keys,
        base.detach_budget_subscription_keys,
    );
    // Per-thread publish time (4.5): one point per owned slot that tapped
    // in the period, bounded by the configured slot count.
    // The points are only queued for the metrics thread.
    let taps = thread_taps(&host.stats, &mut reporter.slot_tap_base, |slot| {
        if !emit {
            return;
        }
        let point = create_datapoint!(
            @point "mev-feed-slot",
            (
                "slot",
                as_i64(u64::try_from(slot.slot).unwrap_or(u64::MAX)),
                i64
            ),
            ("tap_ns", as_i64(slot.tap_ns), i64),
            ("taps", as_i64(slot.taps), i64),
            ("claims", as_i64(slot.claims), i64),
            ("in_use", slot.in_use, bool),
        );
        solana_metrics::submit(point, log::Level::Info);
    });
    let window_ns = host.config.timing.tap_share_window_ns;
    let (max_window_tap_ns, max_tap_share_ppm) =
        window_maxima(host, taps.max_window_tap_ns, window_ns);
    let tap_share_suspicions = delta(totals.tap_share_suspicions, base.tap_share_suspicions);
    let tap_share_confirmed = delta(totals.tap_share_confirmed, base.tap_share_confirmed);
    // Design 26.5.3, as it stands: of the session attached now.
    let live_tap_share = host.live_tap_share();
    let tap_count = delta(totals.taps, base.taps);
    let tap_ns = delta(totals.tap_ns, base.tap_ns);
    let (late_max_ns, late_ticks) = lateness;
    // Design 25.2, for this period: the try-lock misses per ring, and per
    // lock and holder kind the longest hold and the holds above 1 µs. The
    // maxima are taken, so each hold is in exactly one period.
    let ring2_try_lock_misses = delta(totals.ring2_try_lock_misses, base.ring2_try_lock_misses);
    let ring3_try_lock_misses = delta(totals.ring3_try_lock_misses, base.ring3_try_lock_misses);
    // Design 25.5: stores of this period too large for a match index.
    let ring2_match_index_overflow_stores = delta(
        totals.ring2_match_index_overflow_stores,
        base.ring2_match_index_overflow_stores,
    );
    let hold_max_ns = host.stats.take_hold_interval_max_ns().map(as_i64);
    let hold_over_1us = [
        delta(
            totals.ring2_validator_hold_over_1us,
            base.ring2_validator_hold_over_1us,
        ),
        delta(
            totals.ring2_service_hold_over_1us,
            base.ring2_service_hold_over_1us,
        ),
        delta(
            totals.ring3_validator_hold_over_1us,
            base.ring3_validator_hold_over_1us,
        ),
        delta(
            totals.ring3_service_hold_over_1us,
            base.ring3_service_hold_over_1us,
        ),
    ];
    // The denominators of `hold_over_1us` (design 25.4). A hold released
    // while the totals were read can be in one of the two and in the next
    // period's other.
    let hold_count = [
        delta(
            totals.ring2_validator_hold_count,
            base.ring2_validator_hold_count,
        ),
        delta(
            totals.ring2_service_hold_count,
            base.ring2_service_hold_count,
        ),
        delta(
            totals.ring3_validator_hold_count,
            base.ring3_validator_hold_count,
        ),
        delta(
            totals.ring3_service_hold_count,
            base.ring3_service_hold_count,
        ),
    ];
    let [
        ring2_validator_hold_count,
        ring2_service_hold_count,
        ring3_validator_hold_count,
        ring3_service_hold_count,
    ] = hold_count;
    let [
        ring2_validator_hold_max_ns,
        ring2_service_hold_max_ns,
        ring3_validator_hold_max_ns,
        ring3_service_hold_max_ns,
    ] = hold_max_ns;
    let [
        ring2_validator_hold_over_1us,
        ring2_service_hold_over_1us,
        ring3_validator_hold_over_1us,
        ring3_service_hold_over_1us,
    ] = hold_over_1us;
    let point = create_datapoint!(
        @point "mev-feed",
        ("attached", i64::from(attached), i64),
        ("generation", as_i64(status.generation), i64),
        // Design 25.7, all zero or false on a periodic interval.
        ("shutdown_incomplete", shutdown_incomplete, bool),
        ("shutdown_outstanding_pins", shutdown_outstanding_pins, i64),
        ("shutdown_detached_threads", shutdown_detached_threads, i64),
        ("shutdown_elapsed_ns", shutdown_elapsed_ns, i64),
        ("published", published, i64),
        ("dropped_ring_full", dropped_ring_full, i64),
        (
            "dropped_no_ring",
            delta(totals.dropped_no_ring, base.dropped_no_ring),
            i64
        ),
        (
            "dropped_events_contention",
            delta(totals.events_contention, base.events_contention),
            i64
        ),
        (
            "post_offer_cancelled",
            delta(totals.post_offer_cancelled, base.post_offer_cancelled),
            i64
        ),
        (
            "post_offer_failed",
            delta(totals.post_offer_failed, base.post_offer_failed),
            i64
        ),
        ("dropped_stale", delta(totals.stale, base.stale), i64),
        ("filtered", delta(totals.filtered, base.filtered), i64),
        ("truncated", delta(totals.truncated, base.truncated), i64),
        (
            "floor_summaries",
            delta(totals.floor_summaries, base.floor_summaries),
            i64
        ),
        (
            "commit_call_bytes",
            delta(totals.call_bytes, base.call_bytes),
            i64
        ),
        // Since process start (a total, not a delta): attached commit calls
        // beyond the one-pass plan that took the staged path.
        (
            "tx_commit_plan_fallback_calls_total",
            fallback_calls_total(&totals),
            i64
        ),
        ("bytes", delta(totals.bytes, base.bytes), i64),
        ("max_record", as_i64(totals.max_record), i64),
        ("taps", tap_count, i64),
        ("tap_ns", tap_ns, i64),
        // Worst single publisher's share of one budget window (its own
        // spend, overflow publishers included and never summed).
        (
            "max_thread_tap_share_ppm",
            as_i64(max_tap_share_ppm),
            i64
        ),
        (
            "max_thread_window_tap_ns",
            as_i64(max_window_tap_ns),
            i64
        ),
        ("max_slot_tap_ns", as_i64(taps.max_slot_tap_ns), i64),
        ("overflow_tap_ns", as_i64(taps.overflow_tap_ns), i64),
        ("overflow_taps", as_i64(taps.overflow_taps), i64),
        ("stat_slots_in_use", as_i64(taps.slots_in_use), i64),
        ("wakes", delta(totals.wakes, base.wakes), i64),
        (
            "wakes_suppressed",
            delta(totals.wakes_deferred, base.wakes_deferred),
            i64
        ),
        (
            "wakes_deferred_served",
            delta(totals.deferred_wakes_served, base.deferred_wakes_served),
            i64
        ),
        // WP1's count for the attached session (a total, not a delta).
        (
            "session_direct_zero_wakes",
            as_i64(status.direct_zero_wakes),
            i64
        ),
        ("reclaimed_sessions", as_i64(status.reclaimed_sessions), i64),
        // Memory of retired sessions (design 23.2): totals, not deltas.
        ("released_sessions", as_i64(status.released_sessions), i64),
        (
            "unreleased_sessions",
            as_i64(status.unreleased_sessions),
            i64
        ),
        (
            "release_errno",
            i64::from(status.release_errno.unwrap_or(0)),
            i64
        ),
        ("attaches", attaches, i64),
        ("rejects", rejects, i64),
        (
            "subscriptions",
            delta(totals.subscriptions, base.subscriptions),
            i64
        ),
        ("detach_disconnect", detach_disconnect, i64),
        ("detach_replaced", detach_replaced, i64),
        ("detach_watchdog", detach_watchdog, i64),
        ("detach_protocol", detach_protocol, i64),
        ("detach_admin", detach_admin, i64),
        ("detach_budget", detach_budget, i64),
        ("detach_budget_tap_share", detach_budget_tap_share, i64),
        ("detach_budget_wake_limits", detach_budget_wake_limits, i64),
        (
            "detach_budget_subscription_keys",
            detach_budget_subscription_keys,
            i64
        ),
        // A value that stays, not a delta.
        (
            "last_tap_share_detach_ppm",
            last_tap_share_detach_ppm(&totals),
            i64
        ),
        ("tap_share_suspicions", tap_share_suspicions, i64),
        ("tap_share_confirmed", tap_share_confirmed, i64),
        // As they stand too: the last five windows judged of the session
        // attached, and whether they were timed exactly.
        ("live_tap_share_ppm", as_i64(live_tap_share.share_ppm), i64),
        ("live_tap_share_exact", live_tap_share.exact, bool),
        ("detach_shutdown", detach_shutdown, i64),
        ("detach_goodbye", detach_goodbye, i64),
        (
            "pool_rings_claimed",
            i64::from(status.pool_rings_claimed),
            i64
        ),
        (
            "rings_high_watermark",
            i64::from(status.rings_high_watermark),
            i64
        ),
        // Attached cadence of this period (design 21.6, 23.10): the largest
        // lateness of an elapsed deadline, and the elapsed deadlines
        // (waited for, passed during a wait, or overrun by a round) that
        // were strictly more than 200 µs late.
        ("status_late_max_ns", as_i64(late_max_ns), i64),
        ("status_late_ticks", as_i64(late_ticks), i64),
        ("ring2_try_lock_misses", ring2_try_lock_misses, i64),
        ("ring3_try_lock_misses", ring3_try_lock_misses, i64),
        (
            "ring2_match_index_overflow_stores",
            ring2_match_index_overflow_stores,
            i64
        ),
        (
            "ring2_validator_hold_max_ns",
            ring2_validator_hold_max_ns,
            i64
        ),
        (
            "ring2_validator_hold_over_1us",
            ring2_validator_hold_over_1us,
            i64
        ),
        // No service thread takes ring 2's lock: always zero.
        ("ring2_service_hold_max_ns", ring2_service_hold_max_ns, i64),
        (
            "ring2_service_hold_over_1us",
            ring2_service_hold_over_1us,
            i64
        ),
        (
            "ring3_validator_hold_max_ns",
            ring3_validator_hold_max_ns,
            i64
        ),
        (
            "ring3_validator_hold_over_1us",
            ring3_validator_hold_over_1us,
            i64
        ),
        ("ring3_service_hold_max_ns", ring3_service_hold_max_ns, i64),
        (
            "ring3_service_hold_over_1us",
            ring3_service_hold_over_1us,
            i64
        ),
        (
            "ring2_validator_hold_count",
            ring2_validator_hold_count,
            i64
        ),
        ("ring2_service_hold_count", ring2_service_hold_count, i64),
        (
            "ring3_validator_hold_count",
            ring3_validator_hold_count,
            i64
        ),
        ("ring3_service_hold_count", ring3_service_hold_count, i64),
        (
            "query_get_accounts",
            delta(query.get_accounts, query_base.get_accounts),
            i64
        ),
        (
            "query_get_banks",
            delta(query.get_banks, query_base.get_banks),
            i64
        ),
        (
            "query_get_changed_accounts",
            delta(query.get_changed_accounts, query_base.get_changed_accounts),
            i64
        ),
        (
            "query_records",
            delta(query.records, query_base.records),
            i64
        ),
        (
            "query_aborted",
            delta(query.aborted, query_base.aborted),
            i64
        ),
        (
            "query_bank_not_found",
            delta(query.bank_not_found, query_base.bank_not_found),
            i64
        ),
        (
            "query_bank_passed",
            delta(query.bank_passed, query_base.bank_passed),
            i64
        ),
        (
            "query_not_available",
            delta(query.not_available, query_base.not_available),
            i64
        ),
        (
            "query_read_bytes",
            delta(query.read_bytes, query_base.read_bytes),
            i64
        ),
        (
            "query_changed_accounts",
            delta(query.changed_accounts, query_base.changed_accounts),
            i64
        ),
        (
            "query_request_losses",
            delta(query.request_losses, query_base.request_losses),
            i64
        ),
        (
            "query_faults",
            delta(query.faults, query_base.faults),
            i64
        ),
    );
    #[cfg(feature = "dev-context-only-utils")]
    host.record_feed_sample(FeedSample {
        attached,
        generation: status.generation,
        published,
        dropped_ring_full,
        attaches,
        rejects,
        detaches,
        detach_budget_tap_share,
        detach_budget_wake_limits,
        detach_budget_subscription_keys,
        last_tap_share_detach_ppm: last_tap_share_detach_ppm(&totals),
        tap_share_suspicions,
        tap_share_confirmed,
        live_tap_share_ppm: as_i64(live_tap_share.share_ppm),
        live_tap_share_exact: live_tap_share.exact,
        status_late_ticks: as_i64(late_ticks),
        ring2_try_lock_misses,
        ring3_try_lock_misses,
        ring2_match_index_overflow_stores,
        hold_max_ns,
        hold_over_1us,
        hold_count,
        taps: tap_count,
        tap_ns,
        shutdown_incomplete,
        shutdown_outstanding_pins,
        shutdown_detached_threads,
        shutdown_elapsed_ns,
        tx_commit_plan_fallback_calls_total: fallback_calls_total(&totals),
        max_thread_window_tap_ns: as_i64(max_window_tap_ns),
        max_thread_tap_share_ppm: as_i64(max_tap_share_ppm),
        query: QueryTotals {
            get_accounts: query.get_accounts.saturating_sub(query_base.get_accounts),
            get_banks: query.get_banks.saturating_sub(query_base.get_banks),
            get_changed_accounts: query
                .get_changed_accounts
                .saturating_sub(query_base.get_changed_accounts),
            records: query.records.saturating_sub(query_base.records),
            aborted: query.aborted.saturating_sub(query_base.aborted),
            bank_not_found: query
                .bank_not_found
                .saturating_sub(query_base.bank_not_found),
            bank_passed: query.bank_passed.saturating_sub(query_base.bank_passed),
            not_available: query.not_available.saturating_sub(query_base.not_available),
            read_bytes: query.read_bytes.saturating_sub(query_base.read_bytes),
            changed_accounts: query
                .changed_accounts
                .saturating_sub(query_base.changed_accounts),
            request_losses: query
                .request_losses
                .saturating_sub(query_base.request_losses),
            faults: query.faults.saturating_sub(query_base.faults),
        },
    });
    reporter.metrics_base = totals;
    reporter.query_base = query;
    reporter.inject_base = inject;
    reporter.finished = last;
    let inject_point = (emit
        && (host.config.inject_enabled || inject.received > inject_base.received))
        .then(|| {
            let (p50_ns, p99_ns, max_ns) = host.inject_stats.drain_latency_percentiles();
            let st = |code: usize| {
                let now = inject.by_status.get(code).copied().unwrap_or(0);
                let prev = inject_base.by_status.get(code).copied().unwrap_or(0);
                delta(now, prev)
            };
            create_datapoint!(
                @point "mev-inject",
                ("received", delta(inject.received, inject_base.received), i64),
                ("executed", st(0), i64),
                ("reject_bad_encoding", st(1), i64),
                ("reject_stale_generation", st(2), i64),
                ("reject_unsupported", st(3), i64),
                ("reject_duplicate_request", st(4), i64),
                ("reject_rate_limited", st(5), i64),
                ("reject_bam_active", st(6), i64),
                ("reject_not_leader", st(7), i64),
                ("reject_stale_bank", st(8), i64),
                ("reject_duplicate_tx", st(9), i64),
                ("reject_sig_verify", st(10), i64),
                ("reject_sanitize", st(11), i64),
                ("reject_blacklisted", st(12), i64),
                ("reject_already_processed", st(13), i64),
                ("reject_account_in_use", st(14), i64),
                ("reject_cost_limit", st(15), i64),
                ("reject_record_failed", st(16), i64),
                ("reject_trigger_not_committed", st(17), i64),
                ("retries", delta(inject.retries, inject_base.retries), i64),
                (
                    "request_losses",
                    delta(inject.request_losses, inject_base.request_losses),
                    i64
                ),
                (
                    "protocol_faults",
                    delta(inject.protocol_faults, inject_base.protocol_faults),
                    i64
                ),
                (
                    "bad_request_detaches",
                    delta(inject.bad_request_detaches, inject_base.bad_request_detaches),
                    i64
                ),
                (
                    "result_drops",
                    delta(inject.result_drops, inject_base.result_drops),
                    i64
                ),
                ("recv_done_p50_ns", as_i64(p50_ns), i64),
                ("recv_done_p99_ns", as_i64(p99_ns), i64),
                ("recv_done_max_ns", as_i64(max_ns), i64),
            )
        });
    if !last {
        // Queued under the lock, so that it cannot follow the final one.
        if emit {
            solana_metrics::submit(point, log::Level::Info);
            if let Some(inject_point) = inject_point {
                solana_metrics::submit(inject_point, log::Level::Info);
            }
        }
        drop(reporter);
        if emit {
            host.report_gate_metrics();
        }
        return;
    }
    drop(reporter);
    // The warning calls the logger, so it comes after everything is read.
    host.warn_if_overrun(terminal.elapsed_ns);
    if emit {
        solana_metrics::submit(point, log::Level::Info);
        if let Some(inject_point) = inject_point {
            solana_metrics::submit(inject_point, log::Level::Info);
        }
    }
    // Last, with the sample handed over, whether or not anything was logged
    // or submitted: from here a new service may take this one's installation.
    if shutdown_incomplete {
        host.publish_finished_incomplete();
    }
}

/// What one `mev-feed` datapoint carried: the very values handed to the
/// metrics sink, kept for tests ([`Host::feed_samples`]). The counters are
/// the datapoint's deltas since the previous one.
#[cfg(feature = "dev-context-only-utils")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedSample {
    pub attached: bool,
    pub generation: u64,
    pub published: i64,
    pub dropped_ring_full: i64,
    pub attaches: i64,
    pub rejects: i64,
    /// By detach index: disconnect, replaced, watchdog, protocol, admin,
    /// budget, shutdown, goodbye.
    pub detaches: [i64; 8],
    /// The interval's `detach_budget_*`, adding up to the budget's entry of
    /// `detaches`.
    pub detach_budget_tap_share: i64,
    pub detach_budget_wake_limits: i64,
    pub detach_budget_subscription_keys: i64,
    /// `last_tap_share_detach_ppm`: a value as it stood, not a delta.
    pub last_tap_share_detach_ppm: i64,
    /// The interval's `tap_share_suspicions` and `tap_share_confirmed`.
    pub tap_share_suspicions: i64,
    pub tap_share_confirmed: i64,
    /// `live_tap_share_ppm` and `live_tap_share_exact`: as they stood, of
    /// the session attached; 0 and `false` without one.
    pub live_tap_share_ppm: i64,
    pub live_tap_share_exact: bool,
    pub status_late_ticks: i64,
    pub ring2_try_lock_misses: i64,
    pub ring3_try_lock_misses: i64,
    pub ring2_match_index_overflow_stores: i64,
    /// The interval's `ring{2,3}_{validator,service}_hold_max_ns`, in the
    /// order ring 2 validator, ring 2 service, ring 3 validator, ring 3
    /// service.
    pub hold_max_ns: [i64; 4],
    /// The interval's `ring{2,3}_{validator,service}_hold_over_1us`, in
    /// the same order.
    pub hold_over_1us: [i64; 4],
    /// The interval's `ring{2,3}_{validator,service}_hold_count`, in the
    /// same order.
    pub hold_count: [i64; 4],
    /// The interval's `taps`: a count of taps recorded.
    pub taps: i64,
    /// The interval's `tap_ns`: the time of those taps, in nanoseconds.
    pub tap_ns: i64,
    /// `shutdown_incomplete`: on the final interval, a pin was still
    /// outstanding when it was emitted, or a service thread had been
    /// detached. What is recorded afterwards is in no interval. A pin
    /// released late, or a thread that exited late and was joined, does not
    /// make it incomplete. `false` on a periodic one.
    pub shutdown_incomplete: bool,
    /// `shutdown_outstanding_pins`: on the final interval, the pins
    /// outstanding when it was emitted. May be 0 even if the interval is
    /// incomplete. 0 on a periodic one.
    pub shutdown_outstanding_pins: i64,
    /// `shutdown_detached_threads`: on the final interval, the service
    /// threads the join detached because they had not exited. 0 on a
    /// periodic one.
    pub shutdown_detached_threads: i64,
    /// `shutdown_elapsed_ns`: on the final interval, the time from the
    /// first request to stop to when it was emitted; 0 on a periodic one.
    pub shutdown_elapsed_ns: i64,
    /// `tx_commit_plan_fallback_calls_total`: unlike the counters above,
    /// the process-lifetime total as it stood, not a delta.
    pub tx_commit_plan_fallback_calls_total: i64,
    /// `max_thread_window_tap_ns`, as emitted.
    pub max_thread_window_tap_ns: i64,
    /// `max_thread_tap_share_ppm`, as emitted.
    pub max_thread_tap_share_ppm: i64,
    /// The interval's `query_*`, each under its name without the prefix.
    pub query: QueryTotals,
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use {super::*, crate::stats::SHARED_SLOT, std::cell::Cell};

    #[test]
    fn thread_taps_are_per_slot_with_the_overflow_aggregate_apart() {
        let stats = Stats::new(2).unwrap();
        let Window(mut base) = Window::new(stats.slot_count()).unwrap();
        assert_eq!(base.len(), 3);
        let first = stats.claim();
        assert_eq!(first, 0);
        stats.slot(first).tap_ns.fetch_add(7_000, Relaxed);
        stats.slot(1).tap_ns.fetch_add(3_000, Relaxed);
        // Two overflow publishers: their slot holds the sum.
        stats
            .slot(SHARED_SLOT)
            .tap_ns
            .fetch_add(4_000 + 5_000, Relaxed);
        stats
            .slot(SHARED_SLOT)
            .max_window_tap_ns
            .fetch_max(5_000, Relaxed);
        stats
            .slot(first)
            .max_window_tap_ns
            .fetch_max(2_000, Relaxed);
        stats.slot(SHARED_SLOT).taps.fetch_add(2, Relaxed);
        let mut slots = Vec::new();
        let taps = thread_taps(&stats, &mut base, |slot| slots.push(slot));
        assert_eq!(
            taps,
            ThreadTaps {
                max_slot_tap_ns: 7_000,
                overflow_tap_ns: 9_000,
                overflow_taps: 2,
                slots_in_use: 1,
                max_window_tap_ns: 5_000,
            }
        );
        assert_eq!(slots.len(), 2, "both owned slots tapped: {slots:?}");
        // The next period counts from the new baselines; the window maxima
        // were taken.
        stats.slot(1).tap_ns.fetch_add(1_000, Relaxed);
        let mut slots = Vec::new();
        let taps = thread_taps(&stats, &mut base, |slot| slots.push(slot));
        assert_eq!(taps.max_slot_tap_ns, 1_000);
        assert_eq!(taps.overflow_tap_ns, 0);
        assert_eq!(taps.overflow_taps, 0);
        assert_eq!(taps.max_window_tap_ns, 0);
        assert_eq!(slots.len(), 1);
        assert_eq!((slots[0].slot, slots[0].tap_ns), (1, 1_000));
    }

    /// Design 4.5 per-thread time: two owned slots with distinct times are
    /// each reported, independently and once per period, with their own
    /// tap counts and occupancy; an empty or idle slot reports nothing; the
    /// overflow publishers stay an aggregate apart; a slot taken by a new
    /// thread in a period says so.
    #[test]
    fn each_tapping_slot_is_reported_once_per_period() {
        let stats = Stats::new(4).unwrap();
        let Window(mut base) = Window::new(stats.slot_count()).unwrap();
        let (a, b, idle) = (stats.claim(), stats.claim(), stats.claim());
        assert_eq!((a, b, idle), (0, 1, 2));
        let tap = |slot: usize, count: u64, ns: u64| {
            stats.slot(slot).taps.fetch_add(count, Relaxed);
            stats.slot(slot).tap_ns.fetch_add(ns, Relaxed);
        };
        tap(a, 3, 30_000);
        tap(b, 1, 4_000);
        tap(SHARED_SLOT, 5, 50_000);
        let mut slots = Vec::new();
        let taps = thread_taps(&stats, &mut base, |slot| slots.push(slot));
        assert_eq!(
            slots,
            [
                SlotReport {
                    slot: a,
                    tap_ns: 30_000,
                    taps: 3,
                    claims: 1,
                    in_use: true,
                },
                SlotReport {
                    slot: b,
                    tap_ns: 4_000,
                    taps: 1,
                    claims: 1,
                    in_use: true,
                },
            ],
            "slot 2 (claimed, idle) and slot 3 (never claimed) report nothing"
        );
        assert_eq!((taps.overflow_taps, taps.overflow_tap_ns), (5, 50_000));
        assert_eq!(taps.slots_in_use, 3);

        // An idle period: no slot reported at all.
        let mut slots = Vec::new();
        thread_taps(&stats, &mut base, |slot| slots.push(slot));
        assert!(slots.is_empty());

        // Slot `a` released and taken by another thread, which taps: the
        // report is that period's time with one new occupant.
        stats.release(a);
        assert_eq!(stats.claim(), a);
        tap(a, 2, 6_000);
        tap(b, 1, 9_000);
        let mut slots = Vec::new();
        thread_taps(&stats, &mut base, |slot| slots.push(slot));
        assert_eq!(
            slots
                .iter()
                .map(|slot| (slot.slot, slot.tap_ns, slot.taps, slot.claims))
                .collect::<Vec<_>>(),
            [(a, 6_000, 2, 1), (b, 9_000, 1, 0)]
        );
        // Released and not retaken: its last period still reports, not
        // in use.
        stats.release(b);
        tap(b, 1, 1_000);
        let mut slots = Vec::new();
        thread_taps(&stats, &mut base, |slot| slots.push(slot));
        assert_eq!(slots.len(), 1);
        assert!(!slots[0].in_use);
    }

    /// `tx_commit_plan_fallback_calls_total` is the process-lifetime count
    /// as it stands: the same in the next period when nothing was added
    /// (not a delta against the metrics base, which the periodic and the
    /// final report share), and saturating as an `i64`. Explicit totals
    /// only: the process-wide counter itself is never moved by a test of
    /// this binary.
    #[test]
    fn the_fallback_total_is_exported_as_a_total() {
        let totals = |calls: u64| FeedTotals {
            tx_commit_plan_fallback_calls: calls,
            ..FeedTotals::default()
        };
        assert_eq!(fallback_calls_total(&FeedTotals::default()), 0);
        let base = totals(3);
        assert_eq!(fallback_calls_total(&base), 3);
        // A later period with no further call: still 3, not 0, whatever
        // the metrics base holds.
        let later = totals(3);
        assert_eq!(later, base);
        assert_eq!(fallback_calls_total(&later), 3);
        assert_eq!(
            fallback_calls_total(&FeedTotals {
                published: 9,
                ..later
            }),
            3
        );
        assert_eq!(fallback_calls_total(&totals(4)), 4);
        assert_eq!(fallback_calls_total(&totals(i64::MAX as u64)), i64::MAX);
        assert_eq!(fallback_calls_total(&totals(i64::MAX as u64 + 1)), i64::MAX);
        assert_eq!(fallback_calls_total(&totals(u64::MAX)), i64::MAX);
    }

    #[test]
    fn deadlines_are_absolute_and_skip_the_missed_ones() {
        // The first one is a period after now.
        assert_eq!(next_deadline(None, 1_000, 100), 1_100);
        // On time: the previous deadline plus one period, whatever now is
        // below it.
        assert_eq!(next_deadline(Some(1_100), 1_100, 100), 1_200);
        assert_eq!(next_deadline(Some(1_100), 1_199, 100), 1_200);
        // Now exactly on the next deadline: it is not after now, skipped.
        assert_eq!(next_deadline(Some(1_100), 1_200, 100), 1_300);
        // Late by more than a period: the missed deadlines are skipped,
        // the grid is kept.
        assert_eq!(next_deadline(Some(1_100), 1_250, 100), 1_300);
        assert_eq!(next_deadline(Some(1_100), 1_399, 100), 1_400);
        assert_eq!(next_deadline(Some(1_100), 1_400, 100), 1_500);
        // A zero period is 1 ns; no overflow at the top of the clock.
        assert_eq!(next_deadline(Some(10), 10, 0), 11);
        assert_eq!(next_deadline(None, u64::MAX, 100), u64::MAX);
        assert_eq!(next_deadline(Some(u64::MAX - 10), u64::MAX, 100), u64::MAX);
    }

    #[test]
    fn a_failed_or_backwards_reading_is_never_waited_from() {
        // The WP1 clock's failure value.
        assert_eq!(wait_step(0, 1_000, 100), Step::Fallback);
        assert_eq!(wait_step(0, 0, 100), Step::Fallback);
        assert_eq!(wait_step(1_000, 1_000, 100), Step::Reached);
        assert_eq!(wait_step(1_001, 1_000, 100), Step::Reached);
        assert_eq!(wait_step(900, 1_000, 100), Step::Wait);
        assert_eq!(wait_step(999, 1_000, 100), Step::Wait);
        // More than a period before the deadline: a backwards reading.
        assert_eq!(wait_step(899, 1_000, 100), Step::Fallback);
        assert_eq!(wait_step(1, u64::MAX, 200_000), Step::Fallback);
    }

    /// A scripted clock: its readings in order, then the last one forever.
    fn script(readings: &[u64]) -> impl FnMut() -> u64 + '_ {
        let mut index = 0;
        move || {
            let now = readings[index.min(readings.len() - 1)];
            index += 1;
            now
        }
    }

    #[test]
    fn eintr_resumes_the_same_deadline_and_honors_interruption() {
        // Two EINTRs, then the sleep completes: the same deadline thrice.
        let mut requests = Vec::new();
        let mut results = vec![Ok(()), Err(Errno::EINTR), Err(Errno::EINTR)];
        let woke = sleep_to(
            1_000,
            100,
            script(&[950, 960, 970, 1_003]),
            |deadline| {
                requests.push(deadline);
                results.pop().unwrap()
            },
            |_| panic!("no relative sleep"),
            || false,
        );
        assert_eq!(woke, Woke::Reached(1_003));
        assert_eq!(requests, [1_000, 1_000, 1_000]);

        // EINTR with a stop pending: no further sleep.
        let mut sleeps = 0;
        let woke = sleep_to(
            1_000,
            100,
            script(&[950]),
            |_| {
                sleeps += 1;
                Err(Errno::EINTR)
            },
            |_| panic!("no relative sleep"),
            || true,
        );
        assert_eq!((woke, sleeps), (Woke::Interrupted, 1));

        // The deadline passed before the sleep: none.
        let woke = sleep_to(
            1_000,
            100,
            script(&[1_000, 1_002]),
            |_| panic!("no sleep"),
            |_| panic!("no relative sleep"),
            || false,
        );
        assert_eq!(woke, Woke::Reached(1_002));
    }

    /// A zero or backwards reading, or a failing sleep, costs exactly one
    /// relative period: never the deadline itself (the machine's uptime
    /// from a zero reading), never an unbounded spin.
    #[test]
    fn clock_and_sleep_failures_fall_back_to_one_period() {
        let deadline = 5_000_000_000_000;
        for readings in [&[0u64][..], &[deadline - 100_001][..]] {
            let mut relative = Vec::new();
            let woke = sleep_to(
                deadline,
                100_000,
                script(readings),
                |_| panic!("no absolute sleep from {readings:?}"),
                |ns| relative.push(ns),
                || false,
            );
            assert_eq!((woke, relative), (Woke::Fallback, vec![100_000]));

            let mut relative = Vec::new();
            let woke = spin_to(
                deadline,
                100_000,
                script(readings),
                |ns| relative.push(ns),
                || false,
            );
            assert_eq!((woke, relative), (Woke::Fallback, vec![100_000]));
        }
        // A sleep error other than EINTR.
        let mut relative = Vec::new();
        let woke = sleep_to(
            deadline,
            100_000,
            script(&[deadline - 10]),
            |_| Err(Errno::EINVAL),
            |ns| relative.push(ns),
            || false,
        );
        assert_eq!((woke, relative), (Woke::Fallback, vec![100_000]));
        // The clock failing mid-spin ends it the same way.
        let mut relative = Vec::new();
        let woke = spin_to(
            deadline,
            100_000,
            script(&[deadline - 10, deadline - 5, 0]),
            |ns| relative.push(ns),
            || false,
        );
        assert_eq!((woke, relative), (Woke::Fallback, vec![100_000]));
    }

    #[test]
    fn the_spin_ends_at_the_deadline_or_on_interruption() {
        let woke = spin_to(
            1_000,
            100,
            script(&[950, 990, 1_001]),
            |_| panic!("no relative sleep"),
            || false,
        );
        assert_eq!(woke, Woke::Reached(1_001));
        // Shutdown, the exit flag or a detach, seen on the next pass.
        let mut passes = 0;
        let woke = spin_to(
            1_000,
            100,
            script(&[950]),
            |_| panic!("no relative sleep"),
            || {
                passes += 1;
                passes > 3
            },
        );
        assert_eq!((woke, passes), (Woke::Interrupted, 4));
    }

    #[test]
    fn late_ticks_count_strictly_above_200_us() {
        let mut lateness = Lateness::default();
        lateness.record(0);
        lateness.record(LATE_TICK_NS);
        assert_eq!(lateness.late_ticks, 0, "exactly 200 µs is not late");
        assert_eq!(lateness.max_ns, LATE_TICK_NS);
        lateness.record(LATE_TICK_NS + 1);
        assert_eq!(lateness.late_ticks, 1);
        assert_eq!(lateness.max_ns, LATE_TICK_NS + 1);
        lateness.record(5);
        assert_eq!(lateness.max_ns, LATE_TICK_NS + 1, "the maximum is kept");
        assert_eq!(lateness.take_period(), (LATE_TICK_NS + 1, 1));
        // The next period starts empty; the totals stay.
        lateness.record(7);
        assert_eq!(lateness.take_period(), (7, 0));
        lateness.record(900_000);
        lateness.record(300_000);
        assert_eq!(lateness.take_period(), (900_000, 2));
        assert_eq!(lateness.late_ticks, 3);
        assert_eq!(lateness.max_ns, 900_000);
    }

    /// The constant-time account of a stretch of passed deadlines is the
    /// account of each of them in turn: count, largest lateness, late
    /// ticks strictly above 200 µs and the last deadline, at and around
    /// every boundary, for periods from 1 ns to the largest admitted; a
    /// first deadline still ahead records nothing; nothing overflows at
    /// the top of the clock.
    #[test]
    fn passed_deadlines_are_accounted_in_constant_time_as_one_by_one() {
        let first = 5_000_000_000;
        for period in [1, 7, 99_999, 100_000, LATE_TICK_NS] {
            for late in [
                0,
                1,
                period - 1,
                period,
                period + 1,
                LATE_TICK_NS - 1,
                LATE_TICK_NS,
                LATE_TICK_NS + 1,
                LATE_TICK_NS + period,
                LATE_TICK_NS + period + 1,
                3 * LATE_TICK_NS + 17,
            ] {
                let now = first + late;
                let mut one_by_one = Lateness::default();
                let mut last = first;
                let mut deadline = first;
                while deadline <= now {
                    one_by_one.record(now - deadline);
                    last = deadline;
                    deadline += period;
                }
                let mut at_once = Lateness::default();
                let recorded = at_once.record_passed(first, now, period);
                assert_eq!(recorded, Some(last), "period {period}, {late} late");
                assert_eq!(at_once, one_by_one, "period {period}, {late} late");
            }
        }
        let mut lateness = Lateness::default();
        assert_eq!(lateness.record_passed(first, first - 1, 100_000), None);
        assert_eq!(lateness.record_passed(first, 0, 100_000), None);
        assert_eq!(lateness, Lateness::default());
        // A zero period counts as 1 ns; the top of the clock saturates.
        assert_eq!(lateness.record_passed(10, 12, 0), Some(12));
        let mut lateness = Lateness::default();
        assert_eq!(
            lateness.record_passed(1, u64::MAX, 100_000),
            Some(1 + (u64::MAX - 1) / 100_000 * 100_000)
        );
        assert_eq!(lateness.max_ns, u64::MAX - 1);
    }

    // ---- 23.10: the attached cadence, on a model of time ----

    const PERIOD: u64 = 100_000;

    /// Time as the cadence sees it. A clock reading costs `step` (0 for
    /// the sleeping cadence, where only sleeps pass time; more for the
    /// spinning one, which only advances by reading). An absolute sleep
    /// ends at its deadline. `stall` models a thread that is held up: the
    /// first reading at or after its first time returns its second.
    struct Model {
        now: Cell<u64>,
        step: u64,
        stall: Cell<Option<(u64, u64)>>,
        clock_fails: Cell<bool>,
        stop: Cell<bool>,
        eintr: Cell<u32>,
        relative_sleeps: Cell<u32>,
    }

    impl Model {
        /// At one second, for the spinning or the sleeping cadence.
        fn new(spin: bool) -> Self {
            Self {
                now: Cell::new(1_000_000_000),
                step: if spin { 10 } else { 0 },
                stall: Cell::new(None),
                clock_fails: Cell::new(false),
                stop: Cell::new(false),
                eintr: Cell::new(0),
                relative_sleeps: Cell::new(0),
            }
        }
    }

    impl Timer for Model {
        fn now(&self) -> u64 {
            if self.clock_fails.get() {
                return 0;
            }
            let mut now = self.now.get() + self.step;
            if let Some((from, until)) = self.stall.get()
                && now >= from
            {
                now = now.max(until);
                self.stall.set(None);
            }
            self.now.set(now);
            now
        }

        fn sleep_abs(&self, deadline_ns: u64) -> Result<(), Errno> {
            if let Some(left) = self.eintr.get().checked_sub(1) {
                self.eintr.set(left);
                return Err(Errno::EINTR);
            }
            self.now.set(self.now.get().max(deadline_ns));
            Ok(())
        }

        fn sleep_rel(&self, ns: u64) {
            self.relative_sleeps.set(self.relative_sleeps.get() + 1);
            self.now.set(self.now.get() + ns);
        }

        fn interrupted(&self) -> bool {
            self.stop.get()
        }
    }

    /// A cadence that has made its first wait on time, with the deadline
    /// that wait was for. The spinning model reads the clock in steps, so
    /// its readings are exact to within `slop`.
    fn started(spin: bool) -> (Model, Cadence, Lateness, u64, u64) {
        let model = Model::new(spin);
        let mut cadence = Cadence::default();
        let mut lateness = Lateness::default();
        let woke = cadence.wait(PERIOD, spin, &model, &mut lateness);
        assert!(matches!(woke, Woke::Reached(_)), "{woke:?}");
        let first = cadence.deadline.unwrap();
        let slop = if spin { 1_000 } else { 0 };
        assert!(lateness.max_ns <= slop);
        assert_eq!(lateness.late_ticks, 0);
        (model, cadence, lateness, first, slop)
    }

    /// Design 23.10. A round that overruns passes deadlines that are never
    /// waited for. Each of them is a tick, as late as the end of that
    /// round is after it: after a round that ends 4.5 periods past its
    /// deadline, the four deadlines passed were 350, 250, 150 and 50 µs
    /// late. Two are late ticks and the largest lateness is 350 µs. The
    /// grid is kept. Sleeping and spinning alike.
    #[test]
    fn deadlines_passed_by_an_overrunning_round_are_ticks_with_their_lateness() {
        for spin in [false, true] {
            let (model, mut cadence, mut lateness, first, slop) = started(spin);
            model.now.set(first + 450_000);
            let woke = cadence.wait(PERIOD, spin, &model, &mut lateness);
            assert!(matches!(woke, Woke::Reached(_)), "spin {spin}: {woke:?}");
            assert_eq!(cadence.deadline, Some(first + 500_000), "spin {spin}");
            assert_eq!(lateness.late_ticks, 2, "spin {spin}");
            assert!(
                lateness.max_ns.abs_diff(350_000) <= slop,
                "spin {spin}: {}",
                lateness.max_ns
            );
        }
    }

    /// The first attached round is on the grid too: its deadlines are
    /// counted from its entry, so a first round that takes 4.5 periods
    /// passed four of them (350, 250, 150 and 50 µs late at its end). The
    /// same after a detach, where the time spent detached is nobody's: the
    /// re-attached round accounts its own overrun and nothing else.
    /// Sleeping and spinning alike.
    #[test]
    fn an_overrun_of_the_first_attached_round_is_accounted_from_its_entry() {
        for spin in [false, true] {
            let slop = if spin { 1_000 } else { 0 };
            let model = Model::new(spin);
            let mut cadence = Cadence::default();
            let mut lateness = Lateness::default();
            for (round, late_ticks) in [(1, 2), (2, 4)] {
                let entry = model.now.get();
                cadence.enter(&model);
                model.now.set(entry + 450_000);
                let woke = cadence.wait(PERIOD, spin, &model, &mut lateness);
                assert!(matches!(woke, Woke::Reached(_)), "spin {spin}: {woke:?}");
                assert_eq!(lateness.late_ticks, late_ticks, "spin {spin}, {round}");
                assert!(
                    lateness.max_ns.abs_diff(350_000) <= slop,
                    "spin {spin}, {round}: {}",
                    lateness.max_ns
                );
                let grid = cadence.deadline.unwrap();
                assert!(grid.abs_diff(entry + 500_000) <= slop, "spin {spin}");

                // A round on the grid reads no entry and adds nothing.
                cadence.enter(&model);
                assert_eq!(cadence.entry_ns, 0, "spin {spin}");
                model.now.set(model.now.get() + 10_000);
                cadence.wait(PERIOD, spin, &model, &mut lateness);
                assert_eq!(lateness.late_ticks, late_ticks, "spin {spin}, {round}");

                // Detached for a second before the next first round.
                cadence.detached();
                model.now.set(model.now.get() + 1_000_000_000);
            }
        }
    }

    /// No debt comes from a reading that cannot be trusted. A failed
    /// reading at the entry of a first round leaves that round without
    /// deadlines; a failed reading at the end of a round, or a clock that
    /// went back since the entry, costs one relative period and retires
    /// the grid, so the next round starts at its own entry and is charged
    /// nothing for the time in between.
    #[test]
    fn an_untrusted_first_reading_creates_no_catch_up_debt() {
        for spin in [false, true] {
            let slop = if spin { 1_000 } else { 0 };
            let clean = |lateness: &Lateness| lateness.late_ticks == 0 && lateness.max_ns <= slop;

            // The entry reading failed.
            let model = Model::new(spin);
            let (mut cadence, mut lateness) = (Cadence::default(), Lateness::default());
            model.clock_fails.set(true);
            cadence.enter(&model);
            model.clock_fails.set(false);
            model.now.set(model.now.get() + 450_000);
            let round_end = model.now.get();
            let woke = cadence.wait(PERIOD, spin, &model, &mut lateness);
            assert!(matches!(woke, Woke::Reached(_)), "spin {spin}: {woke:?}");
            assert!(clean(&lateness), "spin {spin}: {lateness:?}");
            let grid = cadence.deadline.unwrap();
            assert!(grid.abs_diff(round_end + PERIOD) <= slop, "spin {spin}");

            // The reading at the end of the round failed.
            let model = Model::new(spin);
            let (mut cadence, mut lateness) = (Cadence::default(), Lateness::default());
            cadence.enter(&model);
            model.clock_fails.set(true);
            let woke = cadence.wait(PERIOD, spin, &model, &mut lateness);
            assert_eq!(woke, Woke::Fallback, "spin {spin}");
            assert_eq!(model.relative_sleeps.get(), 1, "spin {spin}");
            assert_eq!(cadence.deadline, None, "spin {spin}: the grid is retired");
            assert_eq!(lateness, Lateness::default(), "spin {spin}");
            // The clock is back much later: a new first round, no debt.
            model.clock_fails.set(false);
            model.now.set(model.now.get() + 1_000_000_000);
            cadence.enter(&model);
            model.now.set(model.now.get() + 30_000);
            let woke = cadence.wait(PERIOD, spin, &model, &mut lateness);
            assert!(matches!(woke, Woke::Reached(_)), "spin {spin}: {woke:?}");
            assert!(clean(&lateness), "spin {spin}: {lateness:?}");

            // The clock went back during the first round.
            let model = Model::new(spin);
            let (mut cadence, mut lateness) = (Cadence::default(), Lateness::default());
            let entry = model.now.get();
            cadence.enter(&model);
            model.now.set(entry - 250_000);
            let woke = cadence.wait(PERIOD, spin, &model, &mut lateness);
            assert_eq!(woke, Woke::Fallback, "spin {spin}");
            assert_eq!(model.relative_sleeps.get(), 1, "spin {spin}");
            assert_eq!(cadence.deadline, None, "spin {spin}");
            assert_eq!(lateness, Lateness::default(), "spin {spin}");
        }
    }

    /// The same for deadlines that pass while the thread waits: a wakeup
    /// 350 µs after its deadline also passed the next three, which were
    /// 250, 150 and 50 µs late when it woke. Two late ticks, counted once:
    /// the round that follows finds no deadline it has not accounted.
    #[test]
    fn deadlines_passed_during_the_wait_are_ticks_measured_at_the_wakeup() {
        for spin in [false, true] {
            let (model, mut cadence, mut lateness, first, slop) = started(spin);
            let awaited = first + PERIOD;
            model
                .stall
                .set(Some((first + PERIOD / 2, awaited + 350_000)));
            let woke = cadence.wait(PERIOD, spin, &model, &mut lateness);
            assert_eq!(woke, Woke::Reached(awaited + 350_000), "spin {spin}");
            assert_eq!(lateness.late_ticks, 2, "spin {spin}");
            assert_eq!(lateness.max_ns, 350_000, "spin {spin}");

            // A short round, then an ordinary wait for the next deadline.
            model.now.set(awaited + 360_000);
            let woke = cadence.wait(PERIOD, spin, &model, &mut lateness);
            assert!(matches!(woke, Woke::Reached(_)), "spin {spin}: {woke:?}");
            assert_eq!(cadence.deadline, Some(awaited + 400_000), "spin {spin}");
            assert_eq!(lateness.late_ticks, 2, "spin {spin}: counted once");
            assert!(lateness.max_ns.abs_diff(350_000) <= slop, "spin {spin}");
        }
    }

    /// The 200 µs boundary of a late tick is the same for a deadline
    /// passed by a round and for a wakeup: exactly 200 µs is not late,
    /// one nanosecond more is. (The sleeping model, exact to the
    /// nanosecond.)
    #[test]
    fn a_passed_deadline_is_late_strictly_above_200_us() {
        for (over, late_ticks) in [(0, 0), (1, 1)] {
            // The round ends 200 µs (and `over`) after the next deadline.
            let (model, mut cadence, mut lateness, first, _) = started(false);
            model.now.set(first + PERIOD + LATE_TICK_NS + over);
            cadence.wait(PERIOD, false, &model, &mut lateness);
            assert_eq!(lateness.max_ns, LATE_TICK_NS + over);
            assert_eq!(lateness.late_ticks, late_ticks, "round, {over} over");

            // The wakeup is 200 µs (and `over`) after its deadline.
            let (model, mut cadence, mut lateness, first, _) = started(false);
            let awaited = first + PERIOD;
            let woken = awaited + LATE_TICK_NS + over;
            model.stall.set(Some((awaited, woken)));
            let woke = cadence.wait(PERIOD, false, &model, &mut lateness);
            assert_eq!(woke, Woke::Reached(woken));
            assert_eq!(lateness.max_ns, LATE_TICK_NS + over);
            assert_eq!(lateness.late_ticks, late_ticks, "wakeup, {over} over");
        }
    }

    /// What accounts nothing: a clock that fails (one relative period is
    /// slept, as before), a wait ended by shutdown or detach, and the time
    /// spent detached (the next attached wait starts a new grid one period
    /// after it begins).
    #[test]
    fn a_failed_clock_an_interruption_and_a_detach_account_no_tick() {
        for spin in [false, true] {
            let (model, mut cadence, mut lateness, _, slop) = started(spin);
            let before = lateness;

            model.clock_fails.set(true);
            let woke = cadence.wait(PERIOD, spin, &model, &mut lateness);
            assert_eq!(woke, Woke::Fallback, "spin {spin}");
            assert_eq!(model.relative_sleeps.get(), 1, "spin {spin}");
            assert_eq!(lateness, before, "spin {spin}: a failed clock");
            model.clock_fails.set(false);

            // Detached for a second, then attached again.
            cadence.detached();
            model.now.set(model.now.get() + 1_000_000_000);
            let attached = model.now.get();
            let woke = cadence.wait(PERIOD, spin, &model, &mut lateness);
            assert!(matches!(woke, Woke::Reached(_)), "spin {spin}: {woke:?}");
            let grid = cadence.deadline.unwrap();
            assert!(grid.abs_diff(attached + PERIOD) <= slop, "spin {spin}");
            assert_eq!(lateness.late_ticks, 0, "spin {spin}: detached time");
            assert!(lateness.max_ns <= slop, "spin {spin}");

            // Shutdown or detach during the wait.
            let before = lateness;
            model.stop.set(true);
            model.eintr.set(1);
            let woke = cadence.wait(PERIOD, spin, &model, &mut lateness);
            assert_eq!(woke, Woke::Interrupted, "spin {spin}");
            assert_eq!(lateness, before, "spin {spin}: an interrupted wait");
        }
    }

    // ---- 23.6: deferred wakes, through the real round ----

    const MS: u64 = 1_000_000;

    fn wake_host() -> Arc<Host> {
        // No `mev-feed` datapoint from these rounds.
        host_reporting_every(u64::MAX)
    }

    fn host_reporting_every(metrics_period_ns: u64) -> Arc<Host> {
        use mev_api::layout::{LayoutConfig, Limits};
        let mut config = HostConfig::new(std::path::PathBuf::from("/nonexistent/mev.sock"));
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
        config.timing.metrics_period_ns = metrics_period_ns;
        Host::new(config).unwrap()
    }

    /// A round that pins a session whose gate is not open yet, as one can
    /// during a promotion, goes on as an attached round but its datapoint
    /// says detached. The datapoint of a round after the gate has opened
    /// says attached.
    #[cfg(feature = "dev-context-only-utils")]
    #[test]
    fn a_round_before_the_gate_opens_reports_no_session_attached() {
        const PERIOD_NS: u64 = 1_000 * MS;
        let host = host_reporting_every(PERIOD_NS);
        arm(&host, Window::new(host.stats.slot_count()).unwrap());
        host.capture_feed_samples();
        let start = monotonic_ns();
        let mut state = State::new(&host, start);
        let session = Arc::new(crate::session::Session::create(&host.region, 1).unwrap());
        host.prepare_session(&session);
        // An install as far as the pointer, short of the gate.
        host.session.store(Some(Arc::clone(&session)));
        assert!(!host.is_active());
        assert!(tick(&host, &mut state, start + PERIOD_NS));

        // The whole install, which opens the gate.
        drop(host.swap_session_in(session));
        assert!(host.is_active());
        assert!(tick(&host, &mut state, start + 2 * PERIOD_NS));

        let reported: Vec<_> = host
            .feed_samples()
            .iter()
            .map(|sample| (sample.attached, sample.generation))
            .collect();
        assert_eq!(reported, [(false, 0), (true, 1)]);
    }

    fn wake_state(host: &Host) -> State {
        State::new(host, monotonic_ns())
    }

    /// The runner's side of an installed session.
    struct Parked {
        control: mev_api::shm::RunnerControl,
        _regions: mev_api::shm::RunnerRegions,
        /// A reading of the publication clock right after the session was
        /// installed: the generation started at or just before it.
        started: u64,
    }

    /// Installs `generation` as the session thread does, with a runner
    /// that has mapped it and says it is parked.
    fn install_parked(host: &Host, generation: u64) -> Parked {
        use mev_api::{access::Store32, control::Welcome, shm::RunnerRegions};
        let session = crate::session::Session::create(&host.region, generation).unwrap();
        let welcome = Welcome::new(
            generation,
            host.region.layout(),
            [0; 32],
            "test",
            host.region.limits(),
        )
        .unwrap()
        .with_inject_enabled(host.config.inject_enabled, mev_api::control::PROTOCOL_MINOR);
        let regions = RunnerRegions::attach(
            host.region.fd().try_clone_to_owned().unwrap(),
            session.region.fd().try_clone_to_owned().unwrap(),
            &welcome.layout(),
            &welcome.limits(),
            generation,
        )
        .unwrap();
        let control = regions.control().unwrap();
        control.feed_parked.store_seq_cst(1);
        drop(host.install_session(Arc::new(session)));
        Parked {
            control,
            _regions: regions,
            started: monotonic_ns(),
        }
    }

    /// `count` wakes at `at_ns` of the publication clock by a producer
    /// whose bucket is empty, through the host's own producer path. Returns
    /// how many of them the session deferred.
    fn wakes(host: &Host, count: u64, at_ns: u64) -> u64 {
        let guard = host.session.load();
        let session = guard.as_deref().unwrap();
        let before = session.wake.deferred();
        let mut bucket = TokenBucket::exhausted(at_ns);
        for _ in 0..count {
            host.wake_after(session, &mut bucket, at_ns, host.stats.shared());
        }
        session.wake.deferred() - before
    }

    /// One round of `mevStatus` at `now_ns`; whether it asked for
    /// `generation` to be detached for its wake limits.
    fn round_detaches(host: &Host, state: &mut State, generation: u64, now_ns: u64) -> bool {
        use crate::detach::{BudgetCause, End};
        assert!(tick(host, state, now_ns), "attached");
        let session = host.session.load_full().unwrap();
        assert_eq!(session.generation, generation);
        match host.take_requested_end(&session) {
            None => false,
            Some(End::Budget(BudgetCause::WakeLimits)) => true,
            Some(other) => panic!("unexpected detach {other:?}"),
        }
    }

    /// Design 37.1. Every round says up to when the three copied words are
    /// complete, also one that had nothing to copy, and the time is from
    /// before the round looked.
    #[test]
    fn every_round_stores_the_clock_of_the_mirrored_words() {
        use mev_api::access::{Load32, Load64};
        let host = wake_host();
        let mut state = wake_state(&host);
        let parked = install_parked(&host, 1);
        let words = || {
            (
                parked.control.rings_high_watermark.load_seq_cst(),
                parked.control.dropped_no_ring.load_seq_cst(),
                parked.control.dropped_events_contention.load_seq_cst(),
            )
        };
        assert_eq!(parked.control.mirror_clock_ns.load_seq_cst(), 0);
        for round in 0..3 {
            let before = monotonic_ns();
            // The clock of the round is the status clock, not this one.
            assert!(tick(&host, &mut state, 1));
            let clock = parked.control.mirror_clock_ns.load_seq_cst();
            assert!(clock >= before && clock <= monotonic_ns(), "{round}");
            assert_eq!(words(), (FIRST_POOL_RING, 0, 0));
        }
        let claimed = host.claim_ring().unwrap();
        host.stats.dropped_no_ring.fetch_add(2, Relaxed);
        host.stats.events_contention.fetch_add(3, Relaxed);
        let happened = monotonic_ns();
        assert!(parked.control.mirror_clock_ns.load_seq_cst() < happened);
        assert_eq!(words(), (FIRST_POOL_RING, 0, 0));
        assert!(tick(&host, &mut state, 1));
        assert!(parked.control.mirror_clock_ns.load_seq_cst() >= happened);
        assert_eq!(words(), (FIRST_POOL_RING + 1, 2, 3));
        host.release_ring(claimed.0, claimed.1);
    }

    /// What happens while a round runs, after it has looked, is not in the
    /// three words yet, so M must not cover it: the clock is read before
    /// them.
    #[test]
    fn the_stored_clock_is_not_later_than_what_the_round_could_not_see() {
        use mev_api::access::{Load32, Load64};
        let host = wake_host();
        let mut state = wake_state(&host);
        let parked = install_parked(&host, 1);
        let mut happened = 0;
        let mut claimed = None;
        assert!(!mirror_words(&host, &mut state, || {
            claimed = host.claim_ring();
            host.stats.dropped_no_ring.fetch_add(1, Relaxed);
            happened = monotonic_ns();
        }));
        let clock = parked.control.mirror_clock_ns.load_seq_cst();
        assert_eq!(
            parked.control.rings_high_watermark.load_seq_cst(),
            FIRST_POOL_RING
        );
        assert_eq!(parked.control.dropped_no_ring.load_seq_cst(), 0);
        assert!(clock != 0 && clock <= happened, "{clock} {happened}");
        // The next round has both.
        assert!(mirror_words(&host, &mut state, || {}));
        assert!(parked.control.mirror_clock_ns.load_seq_cst() >= happened);
        assert_eq!(
            parked.control.rings_high_watermark.load_seq_cst(),
            FIRST_POOL_RING + 1
        );
        assert_eq!(parked.control.dropped_no_ring.load_seq_cst(), 1);
        let claimed = claimed.unwrap();
        host.release_ring(claimed.0, claimed.1);
    }

    /// A ring claimed before `mevStatus` runs is one V has to count: the
    /// thread starts from what V says, not from what is true.
    #[test]
    fn a_ring_claimed_before_the_first_round_is_mirrored() {
        use mev_api::access::Load32;
        let host = wake_host();
        let claimed = host.claim_ring().unwrap();
        let mut state = wake_state(&host);
        let parked = install_parked(&host, 1);
        assert!(tick(&host, &mut state, 1));
        assert_eq!(
            parked.control.rings_high_watermark.load_seq_cst(),
            FIRST_POOL_RING + 1
        );
        host.release_ring(claimed.0, claimed.1);
    }

    /// Design 23.6. Deferred wakes count from the start of the generation,
    /// not from the first round that samples it: 10,000 before that round
    /// are exactly the limit, and the next one is over it; 10,001 before
    /// the first round are over it when that round runs.
    #[test]
    fn deferred_wakes_before_the_first_sample_are_counted() {
        use mev_api::park::DEFERRED_WAKE_LIMIT;
        let host = wake_host();
        let mut state = wake_state(&host);
        let parked = install_parked(&host, 1);
        let at = parked.started + 100 * MS;
        assert_eq!(wakes(&host, DEFERRED_WAKE_LIMIT, at), DEFERRED_WAKE_LIMIT);
        assert!(!round_detaches(&host, &mut state, 1, at + MS), "the limit");
        assert_eq!(wakes(&host, 1, at + 2 * MS), 1);
        assert!(round_detaches(&host, &mut state, 1, at + 3 * MS), "10,001");

        let host = wake_host();
        let mut state = wake_state(&host);
        let parked = install_parked(&host, 1);
        let at = parked.started + 100 * MS;
        wakes(&host, DEFERRED_WAKE_LIMIT + 1, at);
        assert!(round_detaches(&host, &mut state, 1, at + MS));
    }

    /// The one-second windows are the generation's, counted from its
    /// start, not from the first sample (here half a second in): 5,001
    /// deferrals at 1.2 s and 5,000 at 1.8 s are 10,001 in the
    /// generation's second window, with a sample between them.
    #[test]
    fn deferred_wake_windows_start_with_the_generation() {
        let host = wake_host();
        let mut state = wake_state(&host);
        let start = install_parked(&host, 1).started;
        assert!(!round_detaches(&host, &mut state, 1, start + 500 * MS));
        wakes(&host, 5_001, start + 1_200 * MS);
        assert!(!round_detaches(&host, &mut state, 1, start + 1_500 * MS));
        wakes(&host, 5_000, start + 1_800 * MS);
        assert!(round_detaches(&host, &mut state, 1, start + 1_900 * MS));
    }

    /// A sample that comes late judges each window on its own: 6,000
    /// deferrals in each of two windows are not 12,000 in one. And a
    /// window that did go over the limit is still over it for a sample
    /// two windows later.
    #[test]
    fn a_late_sample_judges_every_completed_window_on_its_own() {
        let host = wake_host();
        let mut state = wake_state(&host);
        let start = install_parked(&host, 1).started;
        assert!(!round_detaches(&host, &mut state, 1, start + MS));
        wakes(&host, 6_000, start + 500 * MS);
        wakes(&host, 6_000, start + 1_500 * MS);
        assert!(
            !round_detaches(&host, &mut state, 1, start + 2_500 * MS),
            "no window is over the limit"
        );
        wakes(&host, 10_001, start + 3_500 * MS);
        assert!(round_detaches(&host, &mut state, 1, start + 5_500 * MS));
    }

    /// What stays as it is: a new generation starts its own account (the
    /// old one's deferrals, over the limit or not, are not its), and a
    /// runner that is not parked costs the producer no deferral.
    #[test]
    fn a_new_generation_and_an_unparked_runner_start_from_nothing() {
        use mev_api::access::Store32;
        let host = wake_host();
        let mut state = wake_state(&host);
        let first = install_parked(&host, 1);
        wakes(&host, 10_001, first.started + 100 * MS);
        let second = install_parked(&host, 2);
        wakes(&host, 9_000, second.started + 100 * MS);
        assert!(!round_detaches(
            &host,
            &mut state,
            2,
            second.started + 200 * MS
        ));
        assert_eq!(host.take_detach(2), None);

        second.control.feed_parked.store_seq_cst(0);
        assert_eq!(wakes(&host, 20_000, second.started + 300 * MS), 0);
        assert!(!round_detaches(
            &host,
            &mut state,
            2,
            second.started + 400 * MS
        ));
    }

    #[test]
    fn share_is_reported_in_ppm_and_saturates() {
        assert_eq!(share_ppm(20_000_000, 1_000_000_000), 20_000);
        assert_eq!(share_ppm(20_000_001, 1_000_000_000), 20_000);
        assert_eq!(share_ppm(1, 0), 0);
        assert_eq!(share_ppm(u64::MAX, 1), u64::MAX);
    }

    /// The datapoint is signed: a share beyond it reads as its largest.
    #[test]
    fn the_last_tap_share_is_clamped_for_the_datapoint() {
        for (ppm, emitted) in [(0, 0), (25_600, 25_600), (u64::MAX, i64::MAX)] {
            let totals = FeedTotals {
                last_tap_share_detach_ppm: ppm,
                ..FeedTotals::default()
            };
            assert_eq!(last_tap_share_detach_ppm(&totals), emitted);
        }
    }
}

/// The service-window maxima on the one `mev-feed` emitter.
#[cfg(all(test, feature = "dev-context-only-utils"))]
#[allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::indexing_slicing
)]
mod window_tests;
