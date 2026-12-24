//! The feed thread (design 4.3, 4.4, 4.6, 7).
//!
//! One thread, pinned with `--cpu`, delivers every record of the session to
//! the module, one callback at a time:
//!
//! - Activation. Nothing is polled before `VControl.generation` equals this
//!   session's generation (a poll consumes), and every callback is
//!   bracketed by one admission check: no stop requested (SIGTERM, Detach,
//!   EOF, a protocol fault seen by the control thread), the generation is
//!   this session's, and `validator_state` is not detached (which counts
//!   only while the generation is this session's). Failing before the call,
//!   the record is not delivered and is counted `undelivered` once; failing
//!   after it, the session ends right after the callback. A stop request
//!   keeps the first exit code.
//! - Activation tail. The first poll that finds a ring active mirrors the
//!   ring's epoch start as its tail, even if the ring is empty (4.6).
//! - Sweep order. The aggregate drop counters first (as `LOSS` records),
//!   then the fixed rings 0 and 1, then 2 and 3, then the pool rings below
//!   `rings_high_watermark`, then the query-response ring K, which is polled
//!   in every sweep whatever the watermark says. Each ring gets at most
//!   [`QUOTA_RECORDS`] records or [`QUOTA_BYTES`] bytes (record headers
//!   included) per sweep, and its tail is mirrored once per sweep.
//! - Loss. Ring gaps and overruns come from the ring consumer; the
//!   aggregate counters `dropped_no_ring` (ring id `0xFFFF_FFFF`) and
//!   `dropped_events_contention` (ring 3) are reported by their change since
//!   the baseline read immediately before `runner_ready` ([`Feed::start`]). The per-ring `dropped` counter
//!   is informational and never reported, so nothing is counted twice.
//! - Caught up. A sweep that left every ring when it was empty, not on its
//!   quota, entitles the module to one `CAUGHT_UP` record with T, the earlier
//!   of the round's clock read from before that sweep and M, the validator's
//!   clock word (design 37.1; pool cache design, C.5), also if it delivered
//!   records. The watermark and the aggregate counters in V are copies that a
//!   validator thread makes; M says up to when they are complete. The sweep
//!   looked at both counters and at every ring below the watermark after T
//!   and found the end of each, so
//!   every record whose publication was complete before T has been
//!   delivered, and every loss among them reported, before this record.
//!   With M = 0 (not stated) none is sent. At most one goes out per
//!   [`CAUGHT_UP_PERIOD_NS`], and one is owed until its T is not before the
//!   last delivery, so a feed that goes quiet still gets the one that covers
//!   its last record.
//!   (A record takes its `publish_ns` before it becomes visible, so a
//!   record with an earlier `publish_ns` can still follow; design 37.1.)
//!   It is made here, costs the
//!   validator nothing and does not count as a delivery for the idle rule.
//! - Heartbeat. Bumped at most every [`HEARTBEAT_PERIOD_NS`], checked
//!   around every callback, at every sweep and after every park. Each park
//!   waits at most the configured time, at most
//!   [`PARK_TIMEOUT_CAP_NS`] (500 ms, design 4.3) and never past the next
//!   heartbeat ([`park_wait_ns`]).
//! - Idle. In park mode the feed parks only when it delivered nothing for
//!   `after` ([`park_due`], design 32). Until then it polls: the same rounds
//!   as in spin mode, with the same checks.

use {
    crate::{config::Idle, exit::Exit, module::ModuleInfo, shared::Shared, stats::Stats},
    mev_api::{
        abi::monotonic_ns,
        access::{Load32, Load64, Store64},
        epoch::{FeedPoll, generation_is_current},
        layout::{RING_EVENTS, VALIDATOR_STATE_DETACHED},
        park::{PARK_TIMEOUT_CAP_NS, park},
        ring::{Fault, RecordView},
        shm::{RunnerControl, RunnerRing},
        wire::{
            CaughtUp, KIND_CAUGHT_UP, KIND_LOSS, LOSS_FLAG_DESHRED, LOST_UNKNOWN, Loss,
            LossCauseCode,
        },
    },
};

/// Records per ring per sweep.
pub const QUOTA_RECORDS: u32 = 256;
/// Bytes per ring per sweep, record headers and padding included.
pub const QUOTA_BYTES: u64 = 262_144;
/// Rings 0 to 3 have fixed roles and are swept whatever the watermark says.
pub const FIXED_RINGS: u32 = 4;
/// Ring id of a `LOSS` for `dropped_no_ring`, which can affect any bank.
pub const NO_RING_ID: u32 = u32::MAX;
/// Least time between two `CAUGHT_UP` records, and the longest park while one
/// is owed.
pub const CAUGHT_UP_PERIOD_NS: u64 = 1_000_000;

/// How long a live session may be without the clock word of V before the
/// runner says so.
const CLOCK_WORD_WAIT_NS: u64 = 5_000_000_000;
/// Heartbeat period; the validator detaches after 2 s without a change.
pub const HEARTBEAT_PERIOD_NS: u64 = 100_000_000;

/// How long one park may wait: the configured `--idle park:<us>` value,
/// at most 500 ms, and never past the next heartbeat. 0 means "arm, check
/// and return".
pub fn park_wait_ns(configured_ns: u64, now_ns: u64, last_beat_ns: u64) -> u64 {
    let beat_due = HEARTBEAT_PERIOD_NS.saturating_sub(now_ns.saturating_sub(last_beat_ns));
    configured_ns.min(PARK_TIMEOUT_CAP_NS).min(beat_due)
}

/// How long one park may wait while a `CAUGHT_UP` record is owed: the
/// validator's clock word moves without a wake. With a word of 0 (not
/// stated) no such record goes out, and nothing is waited for.
fn owed_wait_ns(wait_ns: u64, mirror_clock_ns: u64) -> u64 {
    if mirror_clock_ns == 0 {
        wait_ns
    } else {
        wait_ns.min(CAUGHT_UP_PERIOD_NS)
    }
}

/// Whether an empty round that read `now_ns` before its sweep may park: the
/// last callback returned at least `after_ns` earlier, or there was none (0).
fn park_due(after_ns: u64, now_ns: u64, last_delivery_ns: u64) -> bool {
    last_delivery_ns == 0 || now_ns.saturating_sub(last_delivery_ns) >= after_ns
}

/// How long the validator may take to activate this session after
/// `runner_ready`.
pub const ACTIVATION_TIMEOUT_SECS: u64 = 30;
pub const ACTIVATION_TIMEOUT_NS: u64 = 30_000_000_000;
/// Poll interval while waiting for activation in park mode.
const ACTIVATION_POLL_NS: u64 = 1_000_000;
/// Poll interval of an ended session while the control thread sends the
/// Goodbye of a clean stop.
const GOODBYE_POLL_NS: u64 = 1_000_000;

/// Where records go: the module's `mev_on_record`, or a test double.
pub trait Callbacks {
    fn on_record(&mut self, kind: u16, flags: u16, seq: u64, ring_id: u32, payload: &[u8]);
}

impl<F: FnMut(u16, u16, u64, u32, &[u8])> Callbacks for F {
    fn on_record(&mut self, kind: u16, flags: u16, seq: u64, ring_id: u32, payload: &[u8]) {
        self(kind, flags, seq, ring_id, payload);
    }
}

/// Why a sweep stopped the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Halt {
    /// The generation is no longer this session's, or the validator marked
    /// it detached.
    Ended,
    /// A stop was requested elsewhere; carries the first exit code.
    Stopped(Exit),
    Fault {
        ring_id: u32,
        fault: Fault,
    },
}

impl std::fmt::Display for Halt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ended => write!(f, "the session is no longer current"),
            Self::Stopped(exit) => write!(f, "stop requested (exit {})", exit.code()),
            Self::Fault { ring_id, fault } => write!(f, "ring {ring_id} fault {fault:?}"),
        }
    }
}

impl Halt {
    pub fn exit(self) -> Exit {
        match self {
            Self::Ended => Exit::Detached,
            Self::Stopped(exit) => exit,
            Self::Fault { .. } => Exit::Protocol,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Session {
    /// The validator has not activated this session yet.
    Waiting,
    Live,
    /// Replaced, or detached by the validator.
    Ended,
}

/// Delivery side of the feed: the module, the checks around it, the
/// heartbeat and the statistics. Separate from the rings so a ring can be
/// borrowed while records go out.
struct Out<'a, C> {
    control: &'a RunnerControl,
    shared: &'a Shared,
    generation: u64,
    deshred_ring_id: Option<u32>,
    callbacks: C,
    stats: Stats,
    heartbeat: u64,
    last_beat_ns: u64,
    /// When the last callback returned; 0 before the first.
    last_delivery_ns: u64,
}

impl<C: Callbacks> Out<'_, C> {
    fn bump(&mut self, now_ns: u64) {
        self.heartbeat = self.heartbeat.wrapping_add(1);
        self.control.heartbeat.store_seq_cst(self.heartbeat);
        self.last_beat_ns = now_ns;
        self.stats.heartbeats = self.stats.heartbeats.saturating_add(1);
    }

    fn beat(&mut self, now_ns: u64) {
        if now_ns.saturating_sub(self.last_beat_ns) >= HEARTBEAT_PERIOD_NS {
            self.bump(now_ns);
        }
    }

    /// Whether the module may be called (or may have been called) for this
    /// session: no stop requested, the generation is this session's and
    /// the validator has not marked it detached (design 4.6).
    fn admit(&self) -> Result<(), Halt> {
        if let Some(exit) = self.shared.stop() {
            return Err(Halt::Stopped(exit));
        }
        if !generation_is_current(&self.control.generation, self.generation) {
            return Err(Halt::Ended);
        }
        // Read only while the generation is this session's.
        if self.control.validator_state.load_seq_cst() == VALIDATOR_STATE_DETACHED {
            return Err(Halt::Ended);
        }
        Ok(())
    }

    /// The callback itself, after the caller's admission, and the
    /// admission check after it. `started_ns` is the caller's last clock
    /// read; the one for the heartbeat here ends the callback's time
    /// ([`Stats::on_callback_time`]) and starts the poll before a park
    /// ([`park_due`]), so no read is added for either.
    fn invoke(
        &mut self,
        started_ns: u64,
        kind: u16,
        flags: u16,
        seq: u64,
        ring_id: u32,
        payload: &[u8],
    ) -> Result<(), Halt> {
        self.callbacks.on_record(kind, flags, seq, ring_id, payload);
        self.stats.on_completed(kind);
        let ended_ns = monotonic_ns();
        self.stats.on_callback_time(kind, started_ns, ended_ns);
        self.last_delivery_ns = ended_ns;
        self.beat(ended_ns);
        self.admit()
    }

    /// A producer record, from the consumer's private copy.
    fn record(&mut self, ring_id: u32, view: RecordView<'_>) -> Result<(), Halt> {
        self.stats.on_accepted();
        let now = monotonic_ns();
        self.beat(now);
        if let Err(halt) = self.admit() {
            self.stats.on_undelivered();
            return Err(halt);
        }
        let header = view.header();
        self.stats.on_transit(now, view.payload());
        self.invoke(
            now,
            header.kind,
            header.flags,
            header.seq,
            ring_id,
            view.payload(),
        )
    }

    /// A synthesised `LOSS`: record `seq` 0, flags 0, `publish_ns` from the
    /// runner clock (design 15.3). Counted as a loss whether or not it can
    /// still be delivered.
    fn loss(&mut self, record: Loss) -> Result<(), Halt> {
        self.stats
            .on_loss(record.ring_id, record.cause, record.lost);
        self.admit()?;
        let mut buf = [0u8; Loss::SIZE];
        // Only an overrun with a count is refused, which `synthesised` never
        // builds.
        let Ok(len) = record.encode(&mut buf) else {
            return Ok(());
        };
        let flags = if record.cause_code() != Some(LossCauseCode::EventsContention)
            && self.deshred_ring_id == Some(record.ring_id)
        {
            LOSS_FLAG_DESHRED
        } else {
            0
        };
        self.invoke(
            // Read when the record was synthesised, just before this call.
            record.prefix.publish_ns,
            KIND_LOSS,
            flags,
            0,
            record.ring_id,
            buf.get(..len).unwrap_or_default(),
        )
    }

    /// The synthesised "caught up to T" record: `seq` 0, flags 0, ring id
    /// [`NO_RING_ID`]. It is no delivery for the idle rule
    /// ([`park_due`]): the time of the last one stays.
    fn caught_up(&mut self, t_ns: u64) -> Result<(), Halt> {
        self.admit()?;
        let mut buf = [0u8; CaughtUp::SIZE];
        let Ok(len) = CaughtUp::new(t_ns).encode(&mut buf) else {
            return Ok(());
        };
        let last_delivery_ns = self.last_delivery_ns;
        let result = self.invoke(
            monotonic_ns(),
            KIND_CAUGHT_UP,
            0,
            0,
            NO_RING_ID,
            buf.get(..len).unwrap_or_default(),
        );
        self.last_delivery_ns = last_delivery_ns;
        result
    }
}

pub struct Feed<'a, C> {
    /// Indexed by ring id, `0..=K`; `None` for a ring no record fits in.
    rings: Vec<Option<RunnerRing>>,
    /// Per ring: the tail has been mirrored since the ring became active.
    mirrored: Vec<bool>,
    /// Ring id of the query-response ring.
    k: u32,
    out: Out<'a, C>,
    shared: &'a Shared,
    idle: Idle,
    seen_no_ring: u64,
    seen_contention: u64,
    active: bool,
    /// The last sweep left every ring when it was empty.
    drained: bool,
    /// No `CAUGHT_UP` record was sent yet, or none with a T at or after the
    /// last delivery: one goes out after a sweep that drained the rings.
    caught_up_owed: bool,
    /// T of the last `CAUGHT_UP` record; 0 before the first.
    caught_up_ns: u64,
    /// The clock of the round that sent it; 0 before the first.
    caught_up_sent_ns: u64,
    /// The least time between two; [`CAUGHT_UP_PERIOD_NS`].
    caught_up_period_ns: u64,
    /// The first round that found the session live without the clock word
    /// of V, and whether that was logged.
    no_clock_since_ns: u64,
    no_clock_said: bool,
    started_ns: u64,
    stats_period_ns: u64,
    next_stats_ns: u64,
    /// The module's name and version fields, appended to every stats line
    /// after all numeric fields; formatted once, at load.
    module_info: String,
}

impl<'a, C: Callbacks> Feed<'a, C> {
    /// `rings` holds ring ids `0..=k` in order. The loss baseline of the
    /// aggregate counters is taken by [`Feed::start`].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        control: &'a RunnerControl,
        rings: Vec<Option<RunnerRing>>,
        k: u32,
        generation: u64,
        callbacks: C,
        shared: &'a Shared,
        idle: Idle,
        stats_secs: u64,
    ) -> Self {
        Self {
            mirrored: vec![false; rings.len()],
            rings,
            k,
            out: Out {
                control,
                shared,
                generation,
                deshred_ring_id: None,
                callbacks,
                stats: Stats::default(),
                heartbeat: 0,
                last_beat_ns: 0,
                last_delivery_ns: 0,
            },
            shared,
            idle,
            // Set by `start`.
            seen_no_ring: 0,
            seen_contention: 0,
            active: false,
            drained: false,
            caught_up_owed: true,
            caught_up_ns: 0,
            caught_up_sent_ns: 0,
            caught_up_period_ns: CAUGHT_UP_PERIOD_NS,
            no_clock_since_ns: 0,
            no_clock_said: false,
            started_ns: 0,
            stats_period_ns: stats_secs.saturating_mul(1_000_000_000),
            next_stats_ns: 0,
            module_info: ModuleInfo::default().fields(),
        }
    }

    /// The fields that name the module in the stats lines
    /// ([`ModuleInfo::fields`]); without a call, the module is shown as
    /// one without `mev_module_info`.
    pub fn set_module_info(&mut self, info: &ModuleInfo) {
        self.module_info = info.fields();
    }

    /// Sets the validator's dedicated deshred ring id (from Welcome in
    /// protocol 1.4). Synthesised `LOSS` records from that ring carry
    /// [`LOSS_FLAG_DESHRED`] in `flags`.
    pub fn set_deshred_ring_id(&mut self, ring_id: Option<u32>) {
        self.out.deshred_ring_id = ring_id;
    }

    #[cfg(test)]
    pub fn stats(&self) -> &Stats {
        &self.out.stats
    }

    /// The periodic and the final stats line: the counters, what became of
    /// the module's queries ([`crate::shared::QueryCounts`]), then the
    /// module's name and version, last, so no module text precedes a
    /// numeric field.
    pub fn stats_line(&self) -> String {
        let counters = self.out.stats.line(self.shared.subscribe.counts());
        let query = self.shared.query.counts();
        // How far the module is behind: the clock less T of the last record.
        let caught_up_age_ms = match self.caught_up_ns {
            0 => "-".to_string(),
            t_ns => monotonic_ns()
                .saturating_sub(t_ns)
                .checked_div(1_000_000)
                .unwrap_or(0)
                .to_string(),
        };
        format!(
            "{counters} caught_up_age_ms={caught_up_age_ms} query=[sent:{} dropped:{} invalid:{} \
             unavailable:{}] {}",
            query.sent, query.dropped, query.invalid, query.unavailable, self.module_info
        )
    }

    /// Takes the loss baseline, announces readiness and starts the
    /// heartbeat.
    ///
    /// The aggregate drop counters live as long as V, across sessions:
    /// what they count while an earlier session still serves (for example
    /// during a long `mev_create`) is not this session's. So the baseline
    /// is read immediately before `runner_ready`, never earlier, and never
    /// after (a drop of the new generation could then be missed). A drop
    /// between the two reads and activation is reported to this session,
    /// which errs on the side of a loss.
    pub fn start(&mut self) {
        let control = self.out.control;
        self.seen_no_ring = control.dropped_no_ring.load_seq_cst();
        self.seen_contention = control.dropped_events_contention.load_seq_cst();
        control.announce_ready();
        let now = monotonic_ns();
        self.started_ns = now;
        self.out.bump(now);
        self.next_stats_ns = now.saturating_add(self.stats_period_ns);
    }

    /// [`Feed::start`], then [`Feed::step`] until the session ends.
    pub fn run(&mut self) -> Exit {
        self.start();
        loop {
            if let Some(exit) = self.step() {
                return exit;
            }
        }
    }

    fn session(&self) -> Session {
        let control = self.out.control;
        let generation = control.generation.load_seq_cst();
        if generation == self.out.generation {
            if control.validator_state.load_seq_cst() == VALIDATOR_STATE_DETACHED {
                Session::Ended
            } else {
                Session::Live
            }
        } else if self.active || generation > self.out.generation {
            Session::Ended
        } else {
            Session::Waiting
        }
    }

    /// One round: stop and session checks, then a sweep or an idle wait.
    /// `Some` when the session is over.
    pub fn step(&mut self) -> Option<Exit> {
        if let Some(exit) = self.shared.stop() {
            return Some(exit);
        }
        let now = monotonic_ns();
        self.out.beat(now);
        if self.stats_period_ns != 0 && now >= self.next_stats_ns {
            eprintln!("{}", self.stats_line());
            self.next_stats_ns = now.saturating_add(self.stats_period_ns);
        }
        match self.session() {
            Session::Ended => {
                return self.terminate(
                    Exit::Detached,
                    format!(
                        "session {} ended (generation {}, validator_state {})",
                        self.out.generation,
                        self.out.control.generation.load_seq_cst(),
                        self.out.control.validator_state.load_seq_cst()
                    ),
                );
            }
            Session::Waiting => {
                if now.saturating_sub(self.started_ns) >= ACTIVATION_TIMEOUT_NS {
                    return self.terminate(
                        Exit::Detached,
                        format!(
                            "the validator did not activate session {} within \
                             {ACTIVATION_TIMEOUT_SECS} s",
                            self.out.generation
                        ),
                    );
                }
                match self.idle {
                    Idle::Spin => core::hint::spin_loop(),
                    Idle::Park { .. } => {
                        std::thread::sleep(std::time::Duration::from_nanos(ACTIVATION_POLL_NS));
                    }
                }
                return None;
            }
            Session::Live => {
                if !self.active {
                    self.active = true;
                    self.shared.set_activated();
                }
            }
        }
        // T of a sweep that drains the rings: `now`, which was read before it,
        // but not past M, the time for which the validator vouches for the
        // watermark and the two drop counters. The sweep reads those words
        // after M, so it sees a ring claimed or a drop counted before T.
        let mirror_clock_ns = self.out.control.mirror_clock_ns.load_seq_cst();
        if mirror_clock_ns == 0 {
            self.note_no_clock(now);
        }
        let caught_up_ns = now.min(mirror_clock_ns);
        let swept = self.sweep().and_then(|progress| {
            if progress {
                self.caught_up_owed = true;
            }
            let due = self.caught_up_sent_ns == 0
                || now.saturating_sub(self.caught_up_sent_ns) >= self.caught_up_period_ns;
            if self.drained && self.caught_up_owed && due && caught_up_ns > self.caught_up_ns {
                self.caught_up_sent_ns = now;
                self.caught_up_ns = caught_up_ns;
                // One with a T before the last delivery does not cover what
                // was delivered: another is owed once M has moved on.
                self.caught_up_owed = caught_up_ns < self.out.last_delivery_ns;
                self.out.caught_up(caught_up_ns)?;
            }
            Ok(progress)
        });
        match swept {
            Ok(true) => None,
            Ok(false) => {
                self.wait(now);
                None
            }
            // A stop requested elsewhere keeps its code and its diagnostic.
            Err(Halt::Stopped(exit)) => Some(self.shared.stop().unwrap_or(exit)),
            Err(halt) => self.terminate(halt.exit(), format!("feed stopped: {halt}")),
        }
    }

    /// The validator does not say up to when V is complete. It is of a
    /// version before that word, or its `mevStatus` does not run: no
    /// `CAUGHT_UP` record is sent. Said once, when it has lasted a while.
    fn note_no_clock(&mut self, now: u64) {
        if self.no_clock_since_ns == 0 {
            self.no_clock_since_ns = now;
        }
        if !self.no_clock_said && now.saturating_sub(self.no_clock_since_ns) >= CLOCK_WORD_WAIT_NS {
            self.no_clock_said = true;
            eprintln!(
                "mev-runner: warning: this validator does not state up to when its counters are \
                 complete (mirror_clock=0); no CAUGHT_UP record is sent, and the last complete \
                 slot of a pool cache does not move; validator and runner must both be of this \
                 version"
            );
        }
    }

    /// A terminal condition seen by the feed thread: the diagnostic is kept
    /// (unless one is already), then the stop is armed at once, so the
    /// control thread's deadline starts now even if a later write to stderr
    /// on this thread blocks behind a module thread. Nothing is printed
    /// here; the session reports the diagnostic on an orderly exit. Returns
    /// the code in force: a stop requested earlier keeps its own.
    ///
    /// `None` if the session ended while a clean stop is pending. The end is
    /// then no exit 2, and this thread must not finish yet: the process could
    /// be gone before the Goodbye is sent. The control thread requests the
    /// stop right after it, within its send deadline; the next
    /// [`Feed::step`] sees that, or comes back here.
    fn terminate(&self, exit: Exit, diagnostic: String) -> Option<Exit> {
        if exit == Exit::Detached && self.shared.clean_stop_pending() {
            std::thread::sleep(std::time::Duration::from_nanos(GOODBYE_POLL_NS));
            return None;
        }
        if self.shared.stop().is_none() {
            self.shared.note(diagnostic);
        }
        // Refused if a clean stop became pending since the check above; the
        // diagnostic of the end then stays, with exit 0.
        self.shared.request_stop(exit);
        self.shared.stop()
    }

    /// One pass over the aggregate counters and the rings. `true` if
    /// anything was delivered; `drained` says whether it left every ring
    /// empty.
    pub fn sweep(&mut self) -> Result<bool, Halt> {
        self.out.stats.sweeps = self.out.stats.sweeps.saturating_add(1);
        self.drained = false;
        let mut progress = self.aggregates()?;
        let mut drained = true;
        let k = self.k;
        let watermark = self.out.control.rings_high_watermark.load_seq_cst().min(k);
        let fixed = FIXED_RINGS.min(k);
        for ring_id in (0..fixed)
            .chain(fixed..watermark)
            .chain(core::iter::once(k))
        {
            let (delivered, emptied) = self.drain(ring_id)?;
            progress |= delivered;
            drained &= emptied;
        }
        self.drained = drained;
        Ok(progress)
    }

    /// `LOSS` for any change of the aggregate counters since last seen.
    fn aggregates(&mut self) -> Result<bool, Halt> {
        let control = self.out.control;
        let mut delivered = false;
        let no_ring = control.dropped_no_ring.load_seq_cst();
        if no_ring != self.seen_no_ring {
            // A counter that went backwards lost an unknown amount.
            let lost = no_ring
                .checked_sub(self.seen_no_ring)
                .unwrap_or(LOST_UNKNOWN);
            self.seen_no_ring = no_ring;
            let record = Loss::synthesised(monotonic_ns(), NO_RING_ID, LossCauseCode::NoRing, lost);
            self.out.loss(record)?;
            delivered = true;
        }
        let contention = control.dropped_events_contention.load_seq_cst();
        if contention != self.seen_contention {
            let lost = contention
                .checked_sub(self.seen_contention)
                .unwrap_or(LOST_UNKNOWN);
            self.seen_contention = contention;
            let record = Loss::synthesised(
                monotonic_ns(),
                RING_EVENTS,
                LossCauseCode::EventsContention,
                lost,
            );
            self.out.loss(record)?;
            delivered = true;
        }
        Ok(delivered)
    }

    /// Up to one quota of ring `ring_id`; mirrors its tail once if anything
    /// was taken, or if the ring just became active. Returns whether anything
    /// was delivered, and whether the ring was left when it had nothing
    /// more; a ring left on its quota may have.
    fn drain(&mut self, ring_id: u32) -> Result<(bool, bool), Halt> {
        // A ring that carries no record has nothing more.
        let Ok(index) = usize::try_from(ring_id) else {
            return Ok((false, true));
        };
        let Some(Some(ring)) = self.rings.get_mut(index) else {
            return Ok((false, true));
        };
        let out = &mut self.out;
        let mut records = 0u32;
        let mut bytes = 0u64;
        let mut moved = false;
        let mut active = false;
        let result = loop {
            if records >= QUOTA_RECORDS || bytes >= QUOTA_BYTES {
                break Ok(false);
            }
            let polled = ring.poll();
            if !matches!(polled, Ok(FeedPoll::Inactive)) {
                active = true;
            }
            let step = match polled {
                Err(fault) => Err(Halt::Fault { ring_id, fault }),
                Ok(FeedPoll::Inactive | FeedPoll::Empty) => break Ok(true),
                // The ring serves another generation now.
                Ok(FeedPoll::Stale) => Err(Halt::Ended),
                Ok(FeedPoll::Loss(loss)) => {
                    moved = true;
                    records = records.saturating_add(1);
                    out.loss(Loss::from_ring(monotonic_ns(), ring_id, loss))
                }
                Ok(FeedPoll::Record(view)) => {
                    moved = true;
                    records = records.saturating_add(1);
                    bytes = bytes.saturating_add(u64::from(view.header().len));
                    out.record(ring_id, view)
                }
            };
            if let Err(halt) = step {
                break Err(halt);
            }
        };
        let mirrored = self.mirrored.get_mut(index);
        let first = active && mirrored.as_ref().is_some_and(|done| !**done);
        if moved || first {
            ring.mirror_tail();
            if let Some(done) = mirrored {
                *done = true;
            }
        }
        result.map(|emptied| (moved, emptied))
    }

    /// Nothing to deliver: spin once, or park (design 4.3) with a predicate
    /// that also covers stop requests, the session words and the aggregate
    /// counters. `now_ns` is the round's clock read, from before its sweep,
    /// so a poll before a park (design 32) costs what a spin does.
    fn wait(&mut self, now_ns: u64) {
        let timeout_ns = match self.idle {
            Idle::Park {
                timeout_ns,
                after_ns,
            } if park_due(after_ns, now_ns, self.out.last_delivery_ns) => timeout_ns,
            Idle::Spin | Idle::Park { .. } => {
                core::hint::spin_loop();
                return;
            }
        };
        let control = self.out.control;
        let rings = &self.rings;
        let shared = self.shared;
        let generation = self.out.generation;
        let (seen_no_ring, seen_contention) = (self.seen_no_ring, self.seen_contention);
        let mut wait_ns = park_wait_ns(timeout_ns, monotonic_ns(), self.out.last_beat_ns);
        if self.caught_up_owed {
            wait_ns = owed_wait_ns(wait_ns, control.mirror_clock_ns.load_seq_cst());
        }
        park(&control.feed_wake, &control.feed_parked, wait_ns, || {
            shared.stop().is_some()
                || !generation_is_current(&control.generation, generation)
                || control.validator_state.load_seq_cst() == VALIDATOR_STATE_DETACHED
                || control.dropped_no_ring.load_seq_cst() != seen_no_ring
                || control.dropped_events_contention.load_seq_cst() != seen_contention
                || rings.iter().flatten().any(|ring| !ring.is_idle())
        });
        self.out.stats.parks = self.out.stats.parks.saturating_add(1);
        self.out.beat(monotonic_ns());
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod host_tests;

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use {
        super::*,
        crate::{
            socket::tests::{pair, send_with_fds},
            stats::RingLoss,
            supervisor::{Control, tests::drain},
        },
        mev_api::{
            access::Store32,
            control::{Detach, DetachReason, Frame},
            layout::{LayoutConfig, Limits, VALIDATOR_STATE_LIVE},
            shm::{
                PublishError, Readiness, RingProducer, RunnerRegions, SessionRegion,
                SessionRingTail, ValidatorControl, ValidatorRegion,
            },
            wire::{Framing, KIND_BANK_STATUS},
        },
        std::{cell::RefCell, collections::HashSet, os::fd::AsFd},
    };

    /// K = 6: rings 0..=3 fixed, 4 and 5 pool, 6 the query-response ring.
    const K: u32 = 6;
    const GENERATION: u64 = 7;

    struct Rig {
        region: ValidatorRegion,
        session: SessionRegion,
        vcontrol: ValidatorControl,
        control: RunnerControl,
        runner: RunnerRegions,
        shared: Shared,
    }

    fn rig(ring_bytes: u64) -> Rig {
        let config = LayoutConfig {
            feed_ring_count: K,
            feed_ring_bytes: ring_bytes,
            inject_ring_bytes: 32_768,
            query_ring_bytes: ring_bytes,
        };
        let limits = Limits {
            max_record_bytes: 4096,
            ..Limits::default()
        };
        let region = ValidatorRegion::create(&config, &limits).unwrap();
        let session = region.new_session(GENERATION).unwrap();
        let runner = RunnerRegions::attach(
            region.fd().try_clone_to_owned().unwrap(),
            session.fd().try_clone_to_owned().unwrap(),
            &region.layout().welcome(),
            region.limits(),
            GENERATION,
        )
        .unwrap();
        let vcontrol = region.control().unwrap();
        let control = runner.control().unwrap();
        Rig {
            region,
            session,
            vcontrol,
            control,
            runner,
            shared: Shared::new(GENERATION),
        }
    }

    impl Rig {
        fn rings(&self) -> Vec<Option<RunnerRing>> {
            (0..=K)
                .map(|ring_id| Some(self.runner.take_ring(ring_id).unwrap()))
                .collect()
        }

        /// A round of the validator's mirror: the words of V hold what is
        /// true now. Returns the clock word.
        fn mirror(&self) -> u64 {
            let now_ns = monotonic_ns();
            self.vcontrol.mirror_clock_ns.store_seq_cst(now_ns);
            now_ns
        }

        fn producer(&self, ring_id: u32) -> (RingProducer, SessionRingTail) {
            (
                self.region.take_ring_producer(ring_id).unwrap(),
                self.session.ring_tail(ring_id).unwrap(),
            )
        }

        fn activate(&self) {
            // The validator's order: LIVE, then the generation.
            self.vcontrol
                .validator_state
                .store_seq_cst(VALIDATOR_STATE_LIVE);
            self.vcontrol.generation.store_seq_cst(GENERATION);
        }

        fn feed<C: Callbacks>(&self, callbacks: C) -> Feed<'_, C> {
            Feed::new(
                &self.control,
                self.rings(),
                K,
                GENERATION,
                callbacks,
                &self.shared,
                Idle::Spin,
                0,
            )
        }
    }

    /// A record whose prefix carries `publish_ns` and whose second word is
    /// a marker.
    fn payload(len: usize, marker: u64) -> Vec<u8> {
        let mut out = vec![0u8; len.max(16)];
        out[..8].copy_from_slice(&monotonic_ns().to_le_bytes());
        out[8..16].copy_from_slice(&marker.to_le_bytes());
        out
    }

    fn publish(
        producer: &mut (RingProducer, SessionRingTail),
        len: usize,
        marker: u64,
    ) -> Result<u64, PublishError> {
        producer
            .0
            .publish(&producer.1, KIND_BANK_STATUS, 0, &payload(len, marker))
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Seen {
        kind: u16,
        seq: u64,
        ring_id: u32,
        marker: u64,
    }

    fn recorder(log: &RefCell<Vec<(Seen, Vec<u8>)>>) -> impl FnMut(u16, u16, u64, u32, &[u8]) + '_ {
        move |kind, _flags, seq, ring_id, payload: &[u8]| {
            let marker = payload
                .get(8..16)
                .map_or(0, |bytes| u64::from_le_bytes(bytes.try_into().unwrap()));
            log.borrow_mut().push((
                Seen {
                    kind,
                    seq,
                    ring_id,
                    marker,
                },
                payload.to_vec(),
            ));
        }
    }

    /// How many of the callbacks in `log` were records or losses: all but
    /// the runner's own `CAUGHT_UP`.
    fn delivered(log: &RefCell<Vec<(Seen, Vec<u8>)>>) -> usize {
        log.borrow()
            .iter()
            .filter(|(seen, _)| seen.kind != KIND_CAUGHT_UP)
            .count()
    }

    #[test]
    fn nothing_is_delivered_before_activation() {
        let rig = rig(65_536);
        let mut ring0 = rig.producer(0);
        publish(&mut ring0, 32, 1).unwrap();
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        assert_eq!(
            rig.session.control().unwrap().readiness(),
            Ok(Readiness::Ready)
        );
        assert_eq!(rig.session.control().unwrap().heartbeat.load_seq_cst(), 1);
        // An older session is still live: wait, poll nothing.
        rig.vcontrol.generation.store_seq_cst(GENERATION - 1);
        for _ in 0..3 {
            assert_eq!(feed.step(), None);
        }
        assert!(log.borrow().is_empty());
        assert!(!rig.shared.activated());
        rig.activate();
        assert_eq!(feed.step(), None);
        assert!(rig.shared.activated());
        let log = log.borrow();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].0.ring_id, 0);
        assert_eq!(log[0].0.marker, 1);
        assert_eq!(feed.stats().accepted, 1);
        assert_eq!(feed.stats().completed_records, 1);
        assert_eq!(feed.stats().transit.count(), 1);
    }

    #[test]
    fn rings_zero_and_one_first_then_quota_per_ring() {
        let rig = rig(65_536);
        rig.activate();
        rig.vcontrol.rings_high_watermark.store_seq_cst(K);
        let mut pool = rig.producer(4);
        for marker in 0..300 {
            publish(&mut pool, 32, marker).unwrap();
        }
        let mut ring1 = rig.producer(1);
        publish(&mut ring1, 32, 1001).unwrap();
        let mut ring0 = rig.producer(0);
        publish(&mut ring0, 32, 1000).unwrap();
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        assert_eq!(feed.sweep(), Ok(true));
        {
            let log = log.borrow();
            let rings: Vec<u32> = log.iter().map(|(seen, _)| seen.ring_id).collect();
            assert_eq!(&rings[..2], &[0, 1]);
            assert_eq!(rings.len(), 2 + QUOTA_RECORDS as usize);
            assert!(rings[2..].iter().all(|ring_id| *ring_id == 4));
        }
        assert_eq!(feed.sweep(), Ok(true));
        assert_eq!(log.borrow().len(), 302);
        assert_eq!(feed.sweep(), Ok(false));
        // In order, no loss.
        let markers: Vec<u64> = log.borrow()[2..]
            .iter()
            .map(|(seen, _)| seen.marker)
            .collect();
        assert_eq!(markers, (0..300).collect::<Vec<_>>());
        assert_eq!(feed.stats().losses, [0; 5]);
    }

    #[test]
    fn byte_quota_counts_record_headers() {
        let rig = rig(1 << 20);
        rig.activate();
        rig.vcontrol.rings_high_watermark.store_seq_cst(K);
        let mut pool = rig.producer(5);
        // 4080 bytes of payload: 4096-byte records with the header.
        for marker in 0..100 {
            publish(&mut pool, 4080, marker).unwrap();
        }
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        assert_eq!(feed.sweep(), Ok(true));
        assert_eq!(log.borrow().len(), (QUOTA_BYTES / 4096) as usize);
        assert_eq!(feed.sweep(), Ok(true));
        assert_eq!(log.borrow().len(), 100);
    }

    #[test]
    fn query_response_ring_ignores_the_watermark() {
        let rig = rig(65_536);
        rig.activate();
        rig.vcontrol.rings_high_watermark.store_seq_cst(0);
        let mut pool = rig.producer(4);
        publish(&mut pool, 32, 4).unwrap();
        let mut fixed = rig.producer(2);
        publish(&mut fixed, 32, 2).unwrap();
        let mut replies = rig.producer(K);
        publish(&mut replies, 32, 6).unwrap();
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        assert_eq!(feed.sweep(), Ok(true));
        let rings: Vec<u32> = log.borrow().iter().map(|(seen, _)| seen.ring_id).collect();
        assert_eq!(rings, vec![2, K]);
        // The pool ring is drained once the watermark covers it.
        rig.vcontrol.rings_high_watermark.store_seq_cst(5);
        assert_eq!(feed.sweep(), Ok(true));
        assert_eq!(log.borrow().last().unwrap().0.ring_id, 4);
    }

    fn parse_loss(payload: &[u8]) -> Loss {
        Loss::parse(payload, Framing::Exact).unwrap()
    }

    #[test]
    fn the_loss_baseline_is_taken_immediately_before_ready() {
        let rig = rig(65_536);
        rig.activate();
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        // Drops while the module is being created (an earlier session may
        // still be serving) are not this session's.
        rig.vcontrol.dropped_no_ring.store_seq_cst(5);
        rig.vcontrol.dropped_events_contention.store_seq_cst(6);
        assert_eq!(
            rig.session.control().unwrap().readiness(),
            Ok(Readiness::Pending)
        );
        feed.start();
        assert_eq!(
            rig.session.control().unwrap().readiness(),
            Ok(Readiness::Ready)
        );
        assert_eq!(feed.sweep(), Ok(false));
        assert!(log.borrow().is_empty());
        // From ready on, every drop is reported.
        rig.vcontrol.dropped_no_ring.store_seq_cst(7);
        assert_eq!(feed.sweep(), Ok(true));
        let log = log.borrow();
        assert_eq!(log.len(), 1);
        assert_eq!(parse_loss(&log[0].1).lost, 2);
        assert_eq!(feed.stats().dropped, 2);
    }

    #[test]
    fn aggregate_counters_become_loss_records_once() {
        let rig = rig(65_536);
        rig.activate();
        // Drops before the baseline are not this session's.
        rig.vcontrol.dropped_no_ring.store_seq_cst(10);
        rig.vcontrol.dropped_events_contention.store_seq_cst(20);
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        assert_eq!(feed.sweep(), Ok(false));
        rig.vcontrol.dropped_no_ring.store_seq_cst(13);
        rig.vcontrol.dropped_events_contention.store_seq_cst(21);
        assert_eq!(feed.sweep(), Ok(true));
        assert_eq!(feed.sweep(), Ok(false));
        {
            let log = log.borrow();
            assert_eq!(log.len(), 2);
            for (seen, _) in log.iter() {
                assert_eq!((seen.kind, seen.seq), (KIND_LOSS, 0));
            }
            let no_ring = parse_loss(&log[0].1);
            assert_eq!(log[0].0.ring_id, NO_RING_ID);
            assert_eq!((no_ring.ring_id, no_ring.lost), (NO_RING_ID, 3));
            assert_eq!(no_ring.cause_code(), Some(LossCauseCode::NoRing));
            let contention = parse_loss(&log[1].1);
            assert_eq!((contention.ring_id, contention.lost), (RING_EVENTS, 1));
            assert_eq!(
                contention.cause_code(),
                Some(LossCauseCode::EventsContention)
            );
            assert_ne!(no_ring.prefix.publish_ns, 0);
            assert_eq!(no_ring.prefix.slot, 0);
        }
        // A counter that goes backwards is a loss of unknown size.
        rig.vcontrol.dropped_no_ring.store_seq_cst(1);
        assert_eq!(feed.sweep(), Ok(true));
        assert_eq!(parse_loss(&log.borrow()[2].1).lost, LOST_UNKNOWN);
        let stats = feed.stats();
        assert_eq!(stats.dropped, 4);
        assert_eq!(stats.loss_unknown, 1);
        assert_eq!(stats.completed_losses, 3);
        assert_eq!(stats.accepted, 0);
        assert_eq!(stats.offered_known(), 4);
        // Per ring id, next to the aggregate counts above.
        assert_eq!(
            stats.ring_losses.get(&NO_RING_ID),
            Some(&RingLoss {
                events: 2,
                lost: 3,
                unknown: 1
            })
        );
        assert_eq!(
            stats.ring_losses.get(&RING_EVENTS),
            Some(&RingLoss {
                events: 1,
                lost: 1,
                unknown: 0
            })
        );
        assert_eq!(stats.ring_losses.len(), 2);
    }

    #[test]
    fn ring_gap_is_reported_with_its_count() {
        let rig = rig(65_536);
        rig.activate();
        let mut ring0 = rig.producer(0);
        let mut published = 0u64;
        let mut refused = 0u64;
        let mut marker = 0;
        while refused < 3 {
            match publish(&mut ring0, 32, marker) {
                Ok(_) => published += 1,
                Err(_) => refused += 1,
            }
            marker += 1;
        }
        let log_cell = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log_cell));
        feed.start();
        while feed.sweep().unwrap() {}
        let log = log_cell.borrow();
        let records = log
            .iter()
            .filter(|(seen, _)| seen.kind != KIND_LOSS)
            .count();
        assert_eq!(records as u64, published);
        let losses: Vec<Loss> = log
            .iter()
            .filter(|(seen, _)| seen.kind == KIND_LOSS)
            .map(|(_, payload)| parse_loss(payload))
            .collect();
        assert_eq!(losses.len(), 1);
        assert_eq!((losses[0].ring_id, losses[0].lost), (0, 3));
        assert_eq!(losses[0].cause_code(), Some(LossCauseCode::RingFullOrGap));
        assert_eq!(feed.stats().dropped, 3);
        assert_eq!(feed.stats().offered_known(), published + 3);
        // The trailing gap is counted once, on its ring only.
        assert_eq!(
            feed.stats().ring_losses.get(&0),
            Some(&RingLoss {
                events: 1,
                lost: 3,
                unknown: 0
            })
        );
        assert_eq!(feed.stats().ring_losses.len(), 1);
        // The ring's own `dropped` counter is never reported a second time.
        assert!(feed.sweep().is_ok_and(|progress| !progress));
        assert_eq!(feed.stats().dropped, 3);

        drop(log);

        // A gap followed by a data record is also counted once: fill the
        // ring again, lose two, free room with one partial sweep, then
        // publish one more record behind the gap.
        let mut more = 0u64;
        let mut gaps = 0u64;
        while gaps < 2 {
            match publish(&mut ring0, 32, 20_000 + more + gaps) {
                Ok(_) => more += 1,
                Err(_) => gaps += 1,
            }
        }
        assert!(more > u64::from(QUOTA_RECORDS));
        assert_eq!(feed.sweep(), Ok(true));
        publish(&mut ring0, 32, 30_000).unwrap();
        while feed.sweep().unwrap() {}
        let stats = feed.stats();
        assert_eq!(
            stats.ring_losses.get(&0),
            Some(&RingLoss {
                events: 2,
                lost: 5,
                unknown: 0
            })
        );
        assert_eq!(stats.dropped, 5);
        assert_eq!(stats.accepted, published + more + 1);
        assert_eq!(stats.offered_known(), published + more + 1 + 5);
        let log = log_cell.borrow();
        let tail: Vec<u16> = log[log.len() - 2..]
            .iter()
            .map(|(seen, _)| seen.kind)
            .collect();
        assert_eq!(tail, vec![KIND_LOSS, KIND_BANK_STATUS]);
        assert_eq!(log.last().unwrap().0.marker, 30_000);
    }

    #[test]
    fn stop_requested_during_a_callback_ends_the_sweep() {
        let rig = rig(65_536);
        rig.activate();
        let mut ring0 = rig.producer(0);
        for marker in 0..10 {
            publish(&mut ring0, 32, marker).unwrap();
        }
        let calls = RefCell::new(0u32);
        let shared = &rig.shared;
        let mut feed = rig.feed(|_kind, _flags, _seq, _ring_id, _payload: &[u8]| {
            *calls.borrow_mut() += 1;
            // SIGTERM (or a Detach) handled by the control thread meanwhile.
            shared.request_stop(Exit::Clean);
        });
        feed.start();
        assert_eq!(feed.step(), Some(Exit::Clean));
        assert_eq!(*calls.borrow(), 1);
        assert_eq!(feed.stats().completed_records, 1);
        assert_eq!(feed.stats().accepted, 1);
        assert_eq!(feed.stats().undelivered, 0);
        // A later request does not change the first code.
        rig.shared.request_stop(Exit::Detached);
        assert_eq!(feed.step(), Some(Exit::Clean));
    }

    #[test]
    fn stop_or_detach_before_the_callback_is_undelivered_once() {
        let rig = rig(65_536);
        rig.activate();
        let mut ring0 = rig.producer(0);
        for marker in 0..4 {
            publish(&mut ring0, 32, marker).unwrap();
        }
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        // The validator marks this session detached; the generation stays.
        rig.vcontrol
            .validator_state
            .store_seq_cst(VALIDATOR_STATE_DETACHED);
        assert_eq!(feed.sweep(), Err(Halt::Ended));
        assert!(log.borrow().is_empty());
        assert_eq!(feed.stats().undelivered, 1);
        rig.vcontrol
            .validator_state
            .store_seq_cst(VALIDATOR_STATE_LIVE);
        rig.shared.request_stop(Exit::Protocol);
        assert_eq!(feed.sweep(), Err(Halt::Stopped(Exit::Protocol)));
        assert!(log.borrow().is_empty());
        assert_eq!(feed.stats().undelivered, 2);
        assert_eq!(feed.stats().accepted, 2);
        assert_eq!(feed.step(), Some(Exit::Protocol));
    }

    #[test]
    fn activation_mirrors_the_epoch_start_of_an_empty_ring() {
        let config = LayoutConfig {
            feed_ring_count: K,
            feed_ring_bytes: 65_536,
            inject_ring_bytes: 32_768,
            query_ring_bytes: 65_536,
        };
        let region = ValidatorRegion::create(&config, &Limits::default()).unwrap();
        let old = region.new_session(GENERATION - 1).unwrap();
        let session = region.new_session(GENERATION).unwrap();
        let runner = RunnerRegions::attach(
            region.fd().try_clone_to_owned().unwrap(),
            session.fd().try_clone_to_owned().unwrap(),
            &region.layout().welcome(),
            region.limits(),
            GENERATION,
        )
        .unwrap();
        let control = runner.control().unwrap();
        let vcontrol = region.control().unwrap();
        let mut producer = region.take_ring_producer(0).unwrap();
        let old_tail = old.ring_tail(0).unwrap();
        for marker in 0..3 {
            producer
                .publish(&old_tail, KIND_BANK_STATUS, 0, &payload(32, marker))
                .unwrap();
        }
        // Cut ring 0 over to this session without publishing anything.
        let tail = session.ring_tail(0).unwrap();
        assert!(producer.has_room(&tail, 64).unwrap());
        assert_eq!(tail.load(), 0);
        vcontrol.generation.store_seq_cst(GENERATION);
        let shared = Shared::new(GENERATION);
        let rings = (0..=K)
            .map(|ring_id| Some(runner.take_ring(ring_id).unwrap()))
            .collect();
        let log = RefCell::new(Vec::new());
        let mut feed = Feed::new(
            &control,
            rings,
            K,
            GENERATION,
            recorder(&log),
            &shared,
            Idle::Spin,
            0,
        );
        feed.start();
        assert_eq!(feed.sweep(), Ok(false));
        assert!(log.borrow().is_empty());
        // Three 48-byte records of the old session precede the epoch.
        assert_eq!(tail.load(), 3 * 48);
    }

    #[test]
    fn park_waits_are_capped() {
        // Long configured parks are capped at 500 ms and at the heartbeat.
        assert_eq!(
            park_wait_ns(10_000_000_000, 1_000, 1_000),
            HEARTBEAT_PERIOD_NS
        );
        assert_eq!(
            park_wait_ns(10_000_000_000, 60_000_000, 0),
            HEARTBEAT_PERIOD_NS - 60_000_000
        );
        assert_eq!(park_wait_ns(10_000_000_000, 500_000_000, 0), 0);
        assert_eq!(park_wait_ns(5_000, 0, 0), 5_000);
        assert_eq!(park_wait_ns(0, 0, 0), 0);
        assert!(park_wait_ns(u64::MAX, 0, 0) <= PARK_TIMEOUT_CAP_NS);
    }

    #[test]
    fn replacement_during_a_callback_stops_after_it() {
        let rig = rig(65_536);
        rig.activate();
        let mut ring0 = rig.producer(0);
        for marker in 0..3 {
            publish(&mut ring0, 32, marker).unwrap();
        }
        let calls = RefCell::new(0u32);
        let vcontrol = &rig.vcontrol;
        let mut feed = rig.feed(|_kind, _flags, _seq, _ring_id, _payload: &[u8]| {
            *calls.borrow_mut() += 1;
            // The validator replaces the session while the module runs.
            vcontrol.generation.store_seq_cst(GENERATION + 1);
        });
        feed.start();
        assert_eq!(feed.step(), Some(Exit::Detached));
        assert_eq!(*calls.borrow(), 1);
        assert_eq!(feed.stats().completed_records, 1);
        assert_eq!(feed.stats().accepted, 1);
    }

    #[test]
    fn generation_change_before_the_callback_is_not_delivered() {
        let rig = rig(65_536);
        rig.activate();
        let mut ring0 = rig.producer(0);
        publish(&mut ring0, 32, 0).unwrap();
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        assert_eq!(feed.step(), None);
        publish(&mut ring0, 32, 1).unwrap();
        rig.vcontrol.generation.store_seq_cst(0);
        assert_eq!(feed.sweep(), Err(Halt::Ended));
        assert_eq!(log.borrow().len(), 1);
        assert_eq!(feed.stats().undelivered, 1);
        assert_eq!(feed.step(), Some(Exit::Detached));
    }

    #[test]
    fn detached_state_counts_only_for_this_generation() {
        let rig = rig(65_536);
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        // Another session's detach is not ours.
        rig.vcontrol.generation.store_seq_cst(GENERATION - 1);
        rig.vcontrol
            .validator_state
            .store_seq_cst(VALIDATOR_STATE_DETACHED);
        assert_eq!(feed.step(), None);
        rig.vcontrol.generation.store_seq_cst(GENERATION);
        assert_eq!(feed.step(), Some(Exit::Detached));
    }

    #[test]
    fn a_newer_generation_ends_a_waiting_session() {
        let rig = rig(65_536);
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        rig.vcontrol.generation.store_seq_cst(GENERATION + 1);
        assert_eq!(feed.step(), Some(Exit::Detached));
        // The stop is armed by the feed thread itself, with its diagnostic
        // kept for the orderly exit instead of being printed here.
        assert_eq!(rig.shared.stop(), Some(Exit::Detached));
        assert_eq!(
            rig.shared.diagnostic(),
            Some("session 7 ended (generation 8, validator_state 0)")
        );
    }

    #[test]
    fn a_fault_arms_the_stop_and_a_requested_stop_keeps_its_diagnostic() {
        // A halted sweep: stop armed with the fault's code.
        let rig = rig(65_536);
        rig.activate();
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        rig.vcontrol
            .validator_state
            .store_seq_cst(VALIDATOR_STATE_DETACHED);
        assert_eq!(feed.step(), Some(Exit::Detached));
        assert_eq!(rig.shared.stop(), Some(Exit::Detached));
        assert!(rig.shared.diagnostic().is_some());

        // A stop requested elsewhere, with its diagnostic: the feed adds
        // none and keeps the code.
        let rig = self::rig(65_536);
        rig.activate();
        let mut ring0 = rig.producer(0);
        publish(&mut ring0, 32, 0).unwrap();
        let shared = &rig.shared;
        let mut feed = rig.feed(|_kind, _flags, _seq, _ring_id, _payload: &[u8]| {
            shared.note("control socket: EOF".to_string());
            shared.request_stop(Exit::Detached);
        });
        feed.start();
        assert_eq!(feed.step(), Some(Exit::Detached));
        assert_eq!(rig.shared.diagnostic(), Some("control socket: EOF"));
    }

    #[test]
    fn stop_requests_win() {
        let rig = rig(65_536);
        rig.activate();
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        assert_eq!(feed.step(), None);
        rig.shared.request_stop(Exit::Clean);
        assert_eq!(feed.step(), Some(Exit::Clean));
    }

    /// What a validator may do to a session, as the feed thread sees it.
    const ENDS: [fn(&Rig); 3] = [
        |rig| {
            rig.vcontrol
                .validator_state
                .store_seq_cst(VALIDATOR_STATE_DETACHED)
        },
        |rig| rig.vcontrol.generation.store_seq_cst(GENERATION + 1),
        |rig| rig.vcontrol.generation.store_seq_cst(0),
    ];

    fn assert_goodbye(bytes: &[u8]) {
        let Ok(Frame::Goodbye(goodbye)) = Frame::parse(bytes) else {
            panic!("not a Goodbye: {bytes:?}");
        };
        assert_eq!(goodbye.generation, GENERATION);
    }

    /// The validator has the Goodbye and ends the session, and the feed
    /// thread sees that, all before the control thread gets to request the
    /// stop.
    #[test]
    fn a_session_ended_after_the_goodbye_is_a_clean_exit() {
        for end in ENDS {
            let rig = rig(65_536);
            rig.activate();
            let log = RefCell::new(Vec::new());
            let feed = RefCell::new(rig.feed(recorder(&log)));
            feed.borrow_mut().start();
            assert_eq!(feed.borrow_mut().step(), None);
            let (ours, theirs) = pair();
            let mut control = Control::new(ours, &rig.shared);
            control.on_goodbye = Some(Box::new(|sent| {
                if sent {
                    assert_goodbye(&drain(&theirs));
                    end(&rig);
                    let mut detach = [0u8; Detach::FRAME_BYTES];
                    Detach::new(DetachReason::Shutdown)
                        .encode_frame(&mut detach)
                        .unwrap();
                    send_with_fds(theirs.as_fd(), &detach, &[]);
                    feed.borrow_mut().step();
                }
            }));
            control.tick_with(true);
            assert_eq!(rig.shared.stop(), Some(Exit::Clean));
            assert_eq!(feed.borrow_mut().step(), Some(Exit::Clean));
            // The end that followed is not reported as the reason.
            assert_eq!(rig.shared.diagnostic(), None);
        }
    }

    /// The session ends when the signal has been taken but the Goodbye is
    /// not out: the feed thread does not finish before it is.
    #[test]
    fn the_feed_outlives_the_goodbye() {
        for end in ENDS {
            let rig = rig(65_536);
            rig.activate();
            let log = RefCell::new(Vec::new());
            let feed = RefCell::new(rig.feed(recorder(&log)));
            feed.borrow_mut().start();
            assert_eq!(feed.borrow_mut().step(), None);
            let (ours, theirs) = pair();
            let mut control = Control::new(ours, &rig.shared);
            control.on_goodbye = Some(Box::new(|sent| {
                if !sent {
                    end(&rig);
                    for _ in 0..3 {
                        assert_eq!(feed.borrow_mut().step(), None);
                    }
                    assert!(drain(&theirs).is_empty());
                } else {
                    // Sent, and still no stop: it is requested after this.
                    assert_eq!(rig.shared.stop(), None);
                    assert!(rig.shared.clean_stop_pending());
                }
            }));
            control.tick_with(true);
            assert_goodbye(&drain(&theirs));
            assert_eq!(feed.borrow_mut().step(), Some(Exit::Clean));
        }
    }

    /// The same end found by the check after a callback, in a sweep. A ring
    /// fault found while the Goodbye is sent keeps its code.
    #[test]
    fn a_sweep_halted_during_a_clean_stop() {
        let rig = rig(65_536);
        rig.activate();
        let mut ring0 = rig.producer(0);
        publish(&mut ring0, 32, 0).unwrap();
        let mut feed = rig.feed(|_kind, _flags, _seq, _ring_id, _payload: &[u8]| {
            assert!(rig.shared.begin_clean_stop());
            ENDS[0](&rig);
        });
        feed.start();
        assert_eq!(feed.step(), None);
        assert_eq!(feed.stats().completed_records, 1);
        assert_eq!(rig.shared.stop(), None);
        assert_eq!(
            feed.terminate(Exit::Protocol, "fault".to_string()),
            Some(Exit::Protocol)
        );
        assert!(!rig.shared.request_stop(Exit::Clean));
        assert_eq!(rig.shared.diagnostic(), Some("fault"));
    }

    /// The feed thread recorded the end before the signal was taken: 2, and
    /// no Goodbye.
    #[test]
    fn a_session_ended_before_the_signal_stays_detached() {
        for end in ENDS {
            let rig = rig(65_536);
            rig.activate();
            let log = RefCell::new(Vec::new());
            let mut feed = rig.feed(recorder(&log));
            feed.start();
            assert_eq!(feed.step(), None);
            end(&rig);
            assert_eq!(feed.step(), Some(Exit::Detached));
            let (ours, theirs) = pair();
            let mut control = Control::new(ours, &rig.shared);
            control.tick_with(true);
            assert_eq!(rig.shared.stop(), Some(Exit::Detached));
            assert!(drain(&theirs).is_empty());
        }
    }

    #[test]
    fn park_returns_and_beats() {
        let rig = rig(65_536);
        rig.activate();
        let log = RefCell::new(Vec::new());
        let mut feed = Feed::new(
            &rig.control,
            rig.rings(),
            K,
            GENERATION,
            recorder(&log),
            &rig.shared,
            Idle::Park {
                timeout_ns: 2_000_000,
                after_ns: 0,
            },
            0,
        );
        feed.start();
        let before = rig.session.control().unwrap().heartbeat.load_seq_cst();
        let started = monotonic_ns();
        while monotonic_ns() - started < 2 * HEARTBEAT_PERIOD_NS + 50_000_000 {
            assert_eq!(feed.step(), None);
        }
        assert!(feed.stats().parks > 0);
        let after = rig.session.control().unwrap().heartbeat.load_seq_cst();
        assert!(after >= before + 2, "{before} -> {after}");
        // `feed_parked` is clear whenever the feed is not inside a park.
        assert_eq!(rig.session.control().unwrap().feed_parked.load_seq_cst(), 0);
    }

    /// Longer than any test runs.
    const FOREVER_NS: u64 = 3_600_000_000_000;

    /// A park that does not sleep, so that only whether the feed parks
    /// matters.
    fn park_after(after_ns: u64) -> Idle {
        Idle::Park {
            timeout_ns: 0,
            after_ns,
        }
    }

    #[test]
    fn a_park_is_due_after_the_last_delivery() {
        assert!(!park_due(50, 1_000, 1_000));
        assert!(!park_due(50, 1_049, 1_000));
        assert!(park_due(50, 1_050, 1_000));
        // Not a moment to poll.
        assert!(park_due(0, 1_000, 1_000));
        // Nothing was delivered yet.
        assert!(park_due(50, 1_000, 0));
        assert!(park_due(u64::MAX, 1_000, 0));
        // A round that began before the delivery ended.
        assert!(!park_due(50, 1_000, 1_001));
    }

    /// A record and a loss each start the poll.
    #[test]
    fn no_park_soon_after_a_delivery() {
        for loss in [false, true] {
            let rig = rig(65_536);
            rig.activate();
            let mut ring0 = rig.producer(0);
            let log = RefCell::new(Vec::new());
            let mut feed = rig.feed(recorder(&log));
            feed.idle = park_after(FOREVER_NS);
            feed.start();
            // Nothing was delivered yet: nothing to poll for.
            assert_eq!(feed.step(), None);
            assert_eq!(feed.stats().parks, 1);
            if loss {
                rig.vcontrol.dropped_no_ring.store_seq_cst(1);
            } else {
                publish(&mut ring0, 32, 1).unwrap();
            }
            for _ in 0..100 {
                assert_eq!(feed.step(), None);
            }
            assert_eq!(delivered(&log), 1);
            assert_eq!(feed.stats().parks, 1);
        }
    }

    #[test]
    fn a_park_follows_a_poll_without_a_delivery() {
        const AFTER_NS: u64 = 2_000_000;
        let rig = rig(65_536);
        rig.activate();
        let mut ring0 = rig.producer(0);
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.idle = park_after(AFTER_NS);
        feed.start();
        for marker in 1..=3 {
            publish(&mut ring0, 32, marker).unwrap();
            let parks = feed.stats().parks;
            let before = monotonic_ns();
            assert_eq!(feed.step(), None);
            assert_eq!(delivered(&log), marker as usize);
            while feed.stats().parks == parks {
                assert_eq!(feed.step(), None);
            }
            assert!(monotonic_ns() - before >= AFTER_NS);
            // It keeps parking until something is delivered again.
            assert_eq!(feed.step(), None);
            assert_eq!(feed.stats().parks, parks + 2);
        }
    }

    /// The poll starts when the callback returns, not when it was called:
    /// after one that took longer than the poll, the feed still polls.
    #[test]
    fn a_long_callback_is_followed_by_a_whole_poll() {
        const AFTER_NS: u64 = 20_000_000;
        let rig = rig(65_536);
        rig.activate();
        let mut ring0 = rig.producer(0);
        let returned_ns = std::cell::Cell::new(0);
        let mut feed = rig.feed(|_kind, _flags, _seq, _ring_id, _payload: &[u8]| {
            std::thread::sleep(std::time::Duration::from_nanos(2 * AFTER_NS));
            returned_ns.set(monotonic_ns());
        });
        feed.idle = park_after(AFTER_NS);
        feed.start();
        for marker in 1.. {
            publish(&mut ring0, 32, marker).unwrap();
            let parks = feed.stats().parks;
            assert_eq!(feed.step(), None);
            assert_eq!(feed.stats().completed_records, marker);
            assert_eq!(feed.step(), None);
            // Says nothing if this thread was held up for the whole poll.
            if monotonic_ns() - returned_ns.get() < AFTER_NS {
                assert_eq!(feed.stats().parks, parks);
                break;
            }
            assert!(marker < 100, "held up every time");
        }
    }

    #[test]
    fn after_zero_parks_on_the_first_empty_sweep() {
        let rig = rig(65_536);
        rig.activate();
        let mut ring0 = rig.producer(0);
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.idle = park_after(0);
        feed.start();
        for marker in 1..=3 {
            publish(&mut ring0, 32, marker).unwrap();
            assert_eq!(feed.step(), None);
            assert_eq!(feed.stats().parks, marker - 1);
            assert_eq!(feed.step(), None);
            assert_eq!(feed.stats().parks, marker);
        }
    }

    /// While it polls before a park, the feed sees a stop request and every
    /// end of the session in the next round, and its heartbeat goes on.
    #[test]
    fn a_poll_before_a_park_handles_what_a_spin_does() {
        let stop: fn(&Rig) = |rig| {
            rig.shared.request_stop(Exit::Clean);
        };
        for (end, exit) in ENDS
            .map(|end| (end, Exit::Detached))
            .into_iter()
            .chain([(stop, Exit::Clean)])
        {
            let rig = rig(65_536);
            rig.activate();
            let mut ring0 = rig.producer(0);
            publish(&mut ring0, 32, 1).unwrap();
            let log = RefCell::new(Vec::new());
            let mut feed = rig.feed(recorder(&log));
            feed.idle = park_after(FOREVER_NS);
            feed.start();
            let heartbeat = &rig.session.control().unwrap().heartbeat;
            let before = heartbeat.load_seq_cst();
            while heartbeat.load_seq_cst() < before + 2 {
                assert_eq!(feed.step(), None);
                assert!(monotonic_ns() - feed.started_ns < 60 * HEARTBEAT_PERIOD_NS);
            }
            end(&rig);
            assert_eq!(feed.step(), Some(exit));
            assert_eq!(feed.stats().parks, 0);
        }
    }

    /// A module that takes `SLOW_NS` for records of `slow_kind`, and the
    /// `publish_ns` of the last one.
    fn slow_module(slow_kind: u16, published: &RefCell<u64>) -> impl Callbacks + '_ {
        move |kind: u16, _flags: u16, _seq: u64, _ring_id: u32, payload: &[u8]| {
            if kind == slow_kind {
                *published.borrow_mut() = u64::from_le_bytes(payload[..8].try_into().unwrap());
                std::thread::sleep(std::time::Duration::from_nanos(SLOW_NS));
            }
        }
    }

    const SLOW_NS: u64 = 50_000_000;

    /// The longest callback is the slow one, and what is reported lies
    /// between the module's own time and the time since it was published.
    fn assert_longest<C: Callbacks>(feed: &Feed<'_, C>, kind: u16, published: &RefCell<u64>) {
        let since_publish = monotonic_ns() - *published.borrow();
        let (ns, longest) = feed.stats().callback_max.unwrap();
        assert_eq!(longest, kind);
        assert!((SLOW_NS..=since_publish).contains(&ns), "{ns}");
        assert!(
            feed.stats_line()
                .contains(&format!(" callback_max_ns={ns} callback_max_kind={kind} "))
        );
    }

    #[test]
    fn the_longest_callback_covers_producer_records() {
        let rig = rig(65_536);
        rig.activate();
        let mut ring0 = rig.producer(0);
        publish(&mut ring0, 32, 1).unwrap();
        let published = RefCell::new(0);
        let mut feed = rig.feed(slow_module(KIND_BANK_STATUS, &published));
        feed.start();
        assert_eq!(feed.stats().callback_max, None);
        assert_eq!(feed.sweep(), Ok(true));
        assert_longest(&feed, KIND_BANK_STATUS, &published);
    }

    #[test]
    fn the_longest_callback_covers_a_ring_loss() {
        let rig = rig(65_536);
        rig.activate();
        let mut ring0 = rig.producer(0);
        let mut refused = 0;
        for marker in 0.. {
            if publish(&mut ring0, 32, marker).is_err() {
                refused += 1;
            }
            if refused == 2 {
                break;
            }
        }
        let published = RefCell::new(0);
        let mut feed = rig.feed(slow_module(KIND_LOSS, &published));
        feed.start();
        while feed.sweep().unwrap() {}
        assert_eq!(feed.stats().completed_losses, 1);
        assert!(feed.stats().completed_records > 0);
        assert_longest(&feed, KIND_LOSS, &published);
    }

    #[test]
    fn the_longest_callback_covers_aggregate_losses() {
        // Once for each of the two counters.
        for no_ring in [true, false] {
            let rig = rig(65_536);
            rig.activate();
            let published = RefCell::new(0);
            let mut feed = rig.feed(slow_module(KIND_LOSS, &published));
            feed.start();
            let counter = if no_ring {
                &rig.vcontrol.dropped_no_ring
            } else {
                &rig.vcontrol.dropped_events_contention
            };
            counter.store_seq_cst(3);
            assert_eq!(feed.sweep(), Ok(true));
            assert_eq!(feed.stats().completed_losses, 1);
            assert_longest(&feed, KIND_LOSS, &published);
        }
    }

    #[test]
    fn an_undelivered_record_or_loss_is_no_callback() {
        let rig = rig(65_536);
        rig.activate();
        let mut ring0 = rig.producer(0);
        publish(&mut ring0, 32, 1).unwrap();
        let published = RefCell::new(0);
        let mut feed = rig.feed(slow_module(KIND_BANK_STATUS, &published));
        feed.start();
        rig.shared.request_stop(Exit::Clean);
        assert_eq!(feed.sweep(), Err(Halt::Stopped(Exit::Clean)));
        rig.vcontrol.dropped_no_ring.store_seq_cst(1);
        assert_eq!(feed.sweep(), Err(Halt::Stopped(Exit::Clean)));
        let stats = feed.stats();
        assert_eq!((stats.undelivered, stats.dropped), (1, 1));
        assert_eq!(stats.callback_max, None);
    }
    fn caught_up_times(log: &RefCell<Vec<(Seen, Vec<u8>)>>) -> Vec<u64> {
        log.borrow()
            .iter()
            .filter(|(seen, _)| seen.kind == KIND_CAUGHT_UP)
            .map(|(seen, payload)| {
                assert_eq!((seen.seq, seen.ring_id), (0, NO_RING_ID));
                CaughtUp::parse(payload, Framing::Exact).unwrap().time_ns()
            })
            .collect()
    }

    /// Waits until another `CAUGHT_UP` record may go out.
    fn past_period() {
        std::thread::sleep(std::time::Duration::from_nanos(2 * CAUGHT_UP_PERIOD_NS));
    }

    #[test]
    fn caught_up_is_sent_once_for_what_was_delivered_and_carries_the_time_before_its_sweep() {
        let rig = rig(65_536);
        rig.activate();
        let mut ring3 = rig.producer(3);
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        assert!(feed.stats_line().contains(" caught_up_age_ms=- "));
        feed.start();
        // The first drained sweep of the session, and no second record while
        // nothing is delivered.
        let before = rig.mirror();
        for _ in 0..4 {
            assert_eq!(feed.step(), None);
            past_period();
            rig.mirror();
        }
        let first = caught_up_times(&log);
        assert_eq!(first.len(), 1);
        assert!(first[0] >= before && first[0] <= monotonic_ns());
        assert_eq!(log.borrow().len(), 1);
        // A record, and then the one that covers it, from a sweep that began
        // after the delivery. The sweep that delivered it sends one as well,
        // with an earlier T.
        publish(&mut ring3, 32, 9).unwrap();
        for _ in 0..4 {
            assert_eq!(feed.step(), None);
            past_period();
            rig.mirror();
        }
        assert_eq!(log.borrow()[1].0.marker, 9);
        let delivered_ns = feed.out.last_delivery_ns;
        let times = caught_up_times(&log);
        assert_eq!(times.len(), 3);
        assert!(times[1] < delivered_ns && times[2] >= delivered_ns);
        assert_eq!(log.borrow().len(), 4);
        // Counted apart: no record, no loss.
        assert_eq!(feed.stats().caught_up, 3);
        assert_eq!(feed.stats().completed_records, 1);
        assert_eq!(feed.stats().completed_losses, 0);
        assert_eq!(feed.stats().accepted, 1);
        assert!(!feed.stats_line().contains(" caught_up_age_ms=- "));
    }

    #[test]
    fn a_feed_that_never_pauses_still_gets_caught_up() {
        let rig = rig(65_536);
        rig.activate();
        let mut ring3 = rig.producer(3);
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        let mut published = Vec::new();
        for marker in 0..8 {
            publish(&mut ring3, 32, marker).unwrap();
            published.push(rig.mirror());
            // Never a sweep without a delivery.
            assert_eq!(feed.step(), None);
            assert_eq!(delivered(&log) as u64, marker + 1);
            past_period();
        }
        let times = caught_up_times(&log);
        assert_eq!(times.len(), 8);
        // Each covers the record published before its T.
        assert!(times.iter().zip(&published).all(|(time, at)| time >= at));
    }

    #[test]
    fn caught_up_comes_at_most_once_per_period() {
        let rig = rig(65_536);
        rig.activate();
        let mut ring3 = rig.producer(3);
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        let start = monotonic_ns();
        let (mut steps, mut sent) = (0u64, 0u64);
        // However long this thread is kept from running: until the limit
        // has shown, many rounds for a few records.
        while sent < 3 || steps <= 2 * sent {
            publish(&mut ring3, 32, steps).unwrap();
            rig.mirror();
            assert_eq!(feed.step(), None);
            steps += 1;
            sent = caught_up_times(&log).len() as u64;
            let periods = (monotonic_ns() - start) / CAUGHT_UP_PERIOD_NS;
            assert!(sent <= periods + 1, "{sent} in {periods}");
        }
    }

    #[test]
    fn no_caught_up_before_activation_or_while_a_ring_has_records() {
        let rig = rig(65_536);
        rig.vcontrol.rings_high_watermark.store_seq_cst(K);
        let mut pool = rig.producer(4);
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        // Not live yet: nothing at all.
        rig.vcontrol.generation.store_seq_cst(GENERATION - 1);
        for _ in 0..3 {
            assert_eq!(feed.step(), None);
        }
        assert!(log.borrow().is_empty());
        // More than one sweep's quota on one ring: no record claims that the
        // feed is drained while the ring was left on its quota.
        for marker in 0..(2 * QUOTA_RECORDS as u64 + 1) {
            publish(&mut pool, 32, marker).unwrap();
        }
        rig.activate();
        for sweep in 1..=2 {
            rig.mirror();
            assert_eq!(feed.step(), None);
            assert_eq!(log.borrow().len(), sweep * QUOTA_RECORDS as usize);
            assert!(caught_up_times(&log).is_empty());
        }
        // The sweep that takes the last record finds the end of the ring.
        rig.mirror();
        assert_eq!(feed.step(), None);
        assert_eq!(delivered(&log), 2 * QUOTA_RECORDS as usize + 1);
        assert_eq!(caught_up_times(&log).len(), 1);
        assert_eq!(log.borrow().last().unwrap().0.kind, KIND_CAUGHT_UP);
    }

    /// Something happened that V does not say yet: the mirror is made by a
    /// thread of the validator, some time later. `CAUGHT_UP` must not claim
    /// that time.
    fn caught_up_waits_for_the_mirror(
        happens: impl FnOnce(&mut (RingProducer, SessionRingTail)),
        mirrored: impl FnOnce(&ValidatorControl),
    ) {
        let rig = rig(65_536);
        rig.activate();
        rig.vcontrol.rings_high_watermark.store_seq_cst(FIXED_RINGS);
        let mut pool = rig.producer(4);
        let mut events = rig.producer(3);
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        rig.mirror();
        assert_eq!(feed.step(), None);
        assert_eq!(delivered(&log), 0);
        happens(&mut pool);
        let happened = monotonic_ns();
        // An event the runner can see, so that a `CAUGHT_UP` is owed.
        publish(&mut events, 32, 1).unwrap();
        for _ in 0..4 {
            past_period();
            assert_eq!(feed.step(), None);
        }
        assert_eq!(delivered(&log), 1);
        for time_ns in caught_up_times(&log) {
            assert!(time_ns < happened, "{time_ns} {happened}");
        }
        // The mirror: delivered, and only then caught up with.
        mirrored(&rig.vcontrol);
        rig.mirror();
        assert_eq!(feed.step(), None);
        assert_eq!(delivered(&log), 2);
        past_period();
        rig.mirror();
        assert_eq!(feed.step(), None);
        assert!(*caught_up_times(&log).last().unwrap() > happened);
        assert_eq!(log.borrow().last().unwrap().0.kind, KIND_CAUGHT_UP);
    }

    #[test]
    fn caught_up_does_not_pass_a_ring_the_watermark_does_not_count_yet() {
        caught_up_waits_for_the_mirror(
            |pool| {
                publish(pool, 32, 2).unwrap();
            },
            |control| control.rings_high_watermark.store_seq_cst(5),
        );
    }

    #[test]
    fn caught_up_does_not_pass_a_no_ring_loss_v_does_not_count_yet() {
        caught_up_waits_for_the_mirror(|_| {}, |control| control.dropped_no_ring.store_seq_cst(1));
    }

    #[test]
    fn caught_up_does_not_pass_a_contention_loss_v_does_not_count_yet() {
        caught_up_waits_for_the_mirror(
            |_| {},
            |control| control.dropped_events_contention.store_seq_cst(1),
        );
    }

    #[test]
    fn a_quiet_feed_still_gets_the_caught_up_that_covers_its_last_record() {
        let rig = rig(65_536);
        rig.activate();
        let mut events = rig.producer(3);
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        rig.mirror();
        assert_eq!(feed.step(), None);
        // A round of the mirror between the last record sent and the
        // delivery: a T that is news and does not cover the delivery.
        rig.mirror();
        publish(&mut events, 32, 1).unwrap();
        let published = monotonic_ns();
        // Delivered, then empty sweeps while the clock word stands still.
        for _ in 0..4 {
            past_period();
            assert_eq!(feed.step(), None);
        }
        assert!(caught_up_times(&log).iter().all(|time| *time < published));
        // Nothing else is ever published: the record comes all the same,
        // once.
        for _ in 0..4 {
            past_period();
            rig.mirror();
            assert_eq!(feed.step(), None);
        }
        let times = caught_up_times(&log);
        let covering = times.iter().filter(|time| **time > published).count();
        assert_eq!(covering, 1, "{times:?} {published}");
    }

    /// Design 17.4. A record is dropped right after the loss of an overrun
    /// was reported, and none follows it on that ring. The bank it belonged
    /// to freezes afterwards: the module must hear of a loss after the drop
    /// and before it is told that it has caught up.
    #[test]
    fn a_drop_right_after_an_overrun_is_reported_before_caught_up() {
        let rig = rig(65_536);
        rig.activate();
        rig.vcontrol.rings_high_watermark.store_seq_cst(K);
        // A second consumer that keeps up stands for a tail that does not
        // hold the producer back, so that it laps the feed.
        let other = RunnerRegions::attach(
            rig.region.fd().try_clone_to_owned().unwrap(),
            rig.session.fd().try_clone_to_owned().unwrap(),
            &rig.region.layout().welcome(),
            rig.region.limits(),
            GENERATION,
        )
        .unwrap();
        let mut keeps_up = other.take_ring(4).unwrap();
        let mut pool = rig.producer(4);
        let mut events = rig.producer(3);
        for marker in 0..80 {
            publish(&mut pool, 1024, marker).unwrap();
            while !matches!(keeps_up.poll().unwrap(), FeedPoll::Empty) {}
            keeps_up.mirror_tail();
        }
        while publish(&mut pool, 1024, 0).is_ok() {}

        let log = RefCell::new(Vec::new());
        let mut record = recorder(&log);
        let mut dropped = false;
        let mut feed = rig.feed(|kind, flags, seq, ring_id, payload: &[u8]| {
            record(kind, flags, seq, ring_id, payload);
            if kind == KIND_LOSS && !dropped {
                dropped = true;
                assert!(publish(&mut pool, 1024, 0).is_err());
                publish(&mut events, 32, 1).unwrap();
            }
        });
        feed.start();
        for _ in 0..4 {
            rig.mirror();
            assert_eq!(feed.step(), None);
            past_period();
        }
        let kinds: Vec<u16> = log.borrow().iter().map(|(seen, _)| seen.kind).collect();
        let caught_up = kinds.iter().position(|kind| *kind == KIND_CAUGHT_UP);
        let (before, _) = kinds.split_at(caught_up.unwrap());
        let losses = before.iter().filter(|kind| **kind == KIND_LOSS).count();
        assert_eq!(losses, 2, "{kinds:?}");
        assert!(kinds.contains(&KIND_BANK_STATUS));
    }

    #[test]
    fn a_validator_without_the_clock_word_gets_no_caught_up() {
        let rig = rig(65_536);
        rig.activate();
        let mut events = rig.producer(3);
        let log = RefCell::new(Vec::new());
        let mut feed = rig.feed(recorder(&log));
        feed.start();
        publish(&mut events, 32, 1).unwrap();
        for _ in 0..4 {
            assert_eq!(feed.step(), None);
        }
        assert_eq!(delivered(&log), 1);
        assert!(caught_up_times(&log).is_empty());
        // And no short parks for one that cannot come.
        assert_eq!(
            owed_wait_ns(5 * CAUGHT_UP_PERIOD_NS, 0),
            5 * CAUGHT_UP_PERIOD_NS
        );
        assert_eq!(
            owed_wait_ns(5 * CAUGHT_UP_PERIOD_NS, 1),
            CAUGHT_UP_PERIOD_NS
        );
        assert_eq!(owed_wait_ns(1, 1), 1);
    }

    /// Two pool rings and the event ring under random operations, some of
    /// them while the feed runs, inside its callbacks, with the words of V
    /// stored some operations after they were read.
    struct World<'a> {
        rig: &'a Rig,
        pools: [(RingProducer, SessionRingTail); 2],
        events: (RingProducer, SessionRingTail),
        /// A second reader of ring 4: it takes so many records away that
        /// the feed finds itself overrun.
        keeps_up: RunnerRing,
        watermark: u32,
        no_ring: u64,
        /// Clock and words of a round of the mirror that has not stored yet.
        pending: Option<(u64, u32, u64)>,
        marker: u64,
        random: u64,
        offers: Vec<Offer>,
        /// Ring and marker of each record, ring alone of each loss.
        log: Vec<(u32, Option<u64>)>,
        seen: HashSet<u64>,
        counts: WorldCounts,
        last_caught_up: u64,
    }

    struct Offer {
        ring_id: u32,
        /// 0: refused for want of a ring.
        marker: u64,
        /// The clock after it.
        at_ns: u64,
        /// The length of the log then: a loss after that speaks for it.
        log_len: usize,
    }

    #[derive(Default)]
    struct WorldCounts {
        published: u64,
        ring_full: u64,
        caught_up: u64,
        overruns: u64,
    }

    impl World<'_> {
        fn below(&mut self, n: u64) -> u64 {
            self.random ^= self.random << 13;
            self.random ^= self.random >> 7;
            self.random ^= self.random << 17;
            (self.random >> 9) % n
        }

        fn note(&mut self, ring_id: u32, marker: u64) {
            self.offers.push(Offer {
                ring_id,
                marker,
                at_ns: monotonic_ns(),
                log_len: self.log.len(),
            });
        }

        fn put(&mut self, ring_id: u32) {
            self.marker += 1;
            let marker = self.marker;
            let put = match ring_id {
                3 => publish(&mut self.events, 32, marker),
                _ => publish(&mut self.pools[ring_id as usize - 4], 1024, marker),
            };
            match put {
                Ok(_) => self.counts.published += 1,
                Err(_) => self.counts.ring_full += 1,
            }
            self.note(ring_id, marker);
        }

        fn operate(&mut self) {
            match self.below(24) {
                0..=6 => self.put(4),
                7..=9 => {
                    self.watermark = K;
                    self.put(5);
                }
                10..=12 => self.put(3),
                13 | 14 => {
                    self.no_ring += 1;
                    self.note(NO_RING_ID, 0);
                }
                15 if self.below(2) == 0 => {
                    for _ in 0..50 + self.below(90) {
                        self.put(4);
                        while !matches!(self.keeps_up.poll().unwrap(), FeedPoll::Empty) {}
                        self.keeps_up.mirror_tail();
                    }
                }
                16 if self.below(3) == 0 => {
                    // Small records: more than one quota fits the ring.
                    for _ in 0..200 + self.below(300) {
                        self.put(3);
                    }
                }
                17..=19 if self.pending.is_none() => {
                    self.pending = Some((monotonic_ns(), self.watermark, self.no_ring));
                }
                20..=23 => {
                    if let Some((clock, watermark, no_ring)) = self.pending.take() {
                        let words = &self.rig.vcontrol;
                        words.rings_high_watermark.store_seq_cst(watermark);
                        words.dropped_no_ring.store_seq_cst(no_ring);
                        words.mirror_clock_ns.store_seq_cst(clock);
                    }
                }
                _ => {}
            }
        }

        /// Delivered, or a loss of its ring was reported after it.
        fn settled(&self, offer: &Offer) -> bool {
            self.seen.contains(&offer.marker)
                || self.log[offer.log_len..]
                    .iter()
                    .any(|(ring_id, marker)| marker.is_none() && *ring_id == offer.ring_id)
        }

        fn caught_up(&mut self, time_ns: u64) {
            self.counts.caught_up += 1;
            assert!(time_ns > self.last_caught_up);
            self.last_caught_up = time_ns;
            let offers = std::mem::take(&mut self.offers);
            for offer in offers {
                let settled = self.settled(&offer);
                assert!(
                    settled || offer.at_ns >= time_ns,
                    "ring {} record {} of {}, caught up to {time_ns}",
                    offer.ring_id,
                    offer.marker,
                    offer.at_ns
                );
                if !settled || offer.at_ns >= time_ns {
                    self.offers.push(offer);
                }
            }
        }
    }

    /// Whatever happens in whatever order: at `CAUGHT_UP` every record from
    /// before its time was delivered or is in a loss reported since.
    /// `MEV_FEED_WORLDS` sets the number of seeds.
    #[test]
    fn caught_up_is_true_in_random_worlds() {
        let worlds = std::env::var("MEV_FEED_WORLDS").map_or(200, |n| n.parse().unwrap());
        let mut total = WorldCounts::default();
        for seed in 1..=worlds {
            let rig = rig(65_536);
            rig.activate();
            rig.vcontrol.rings_high_watermark.store_seq_cst(5);
            let other = RunnerRegions::attach(
                rig.region.fd().try_clone_to_owned().unwrap(),
                rig.session.fd().try_clone_to_owned().unwrap(),
                &rig.region.layout().welcome(),
                rig.region.limits(),
                GENERATION,
            )
            .unwrap();
            let world = RefCell::new(World {
                rig: &rig,
                pools: [rig.producer(4), rig.producer(5)],
                events: rig.producer(3),
                keeps_up: other.take_ring(4).unwrap(),
                watermark: 5,
                no_ring: 0,
                pending: None,
                marker: 0,
                random: u64::wrapping_mul(seed, 0x9e37_79b9_7f4a_7c15),
                offers: Vec::new(),
                log: Vec::new(),
                seen: HashSet::new(),
                counts: WorldCounts::default(),
                last_caught_up: 0,
            });
            let mut feed = rig.feed(
                |kind, _flags: u16, _seq: u64, ring_id: u32, payload: &[u8]| {
                    let mut world = world.borrow_mut();
                    match kind {
                        KIND_CAUGHT_UP => world
                            .caught_up(CaughtUp::parse(payload, Framing::Exact).unwrap().time_ns()),
                        KIND_LOSS => {
                            let loss = Loss::parse(payload, Framing::Exact).unwrap();
                            if loss.cause_code() == Some(LossCauseCode::Overrun) {
                                world.counts.overruns += 1;
                            }
                            world.log.push((ring_id, None));
                        }
                        _ => {
                            let marker = u64::from_le_bytes(payload[8..16].try_into().unwrap());
                            world.log.push((ring_id, Some(marker)));
                            world.seen.insert(marker);
                        }
                    }
                    if world.below(3) == 0 {
                        world.operate();
                    }
                },
            );
            // After every sweep that may send one, not one in a millisecond.
            feed.caught_up_period_ns = 0;
            feed.start();
            for _ in 0..400 {
                assert_eq!(feed.step(), None);
                let mut world = world.borrow_mut();
                for _ in 0..world.below(3) {
                    world.operate();
                }
            }
            // The mirror keeps up from here. The feed may still make work for
            // itself, less and less of it.
            for _ in 0..3000 {
                {
                    let world = world.borrow();
                    let words = &rig.vcontrol;
                    words.rings_high_watermark.store_seq_cst(world.watermark);
                    words.dropped_no_ring.store_seq_cst(world.no_ring);
                }
                rig.mirror();
                assert_eq!(feed.step(), None);
            }
            assert!(!feed.caught_up_owed && feed.caught_up_ns >= feed.out.last_delivery_ns);
            let world = world.borrow();
            assert!(world.offers.iter().all(|offer| world.settled(offer)));
            total.published += world.counts.published;
            total.ring_full += world.counts.ring_full;
            total.caught_up += world.counts.caught_up;
            total.overruns += world.counts.overruns;
        }
        println!(
            "{worlds} worlds: published {}, ring full {}, caught up {}, overrun losses {}",
            total.published, total.ring_full, total.caught_up, total.overruns
        );
        assert!(total.ring_full > worlds && total.overruns > worlds && total.caught_up > worlds);
    }

    /// A loss originating from the dedicated `deshred_ring_id` is tagged with
    /// `LOSS_FLAG_DESHRED` in `flags`; a loss on any commit pool ring keeps
    /// `flags == 0`.
    #[test]
    fn deshred_ring_loss_carries_loss_flag_deshred_and_commit_ring_does_not() {
        const DESHRED_RING: u32 = 4;
        const COMMIT_RING: u32 = 5;
        let rig = rig(65_536);
        rig.activate();
        let mut p_deshred = rig.producer(DESHRED_RING);
        let mut p_commit = rig.producer(COMMIT_RING);
        rig.vcontrol.rings_high_watermark.store_seq_cst(6);

        let seen = RefCell::new(Vec::<(u16, u16, u32)>::new());
        let mut feed = rig.feed(|kind, flags, _seq, ring_id, _payload: &[u8]| {
            seen.borrow_mut().push((kind, flags, ring_id));
        });
        feed.set_deshred_ring_id(Some(DESHRED_RING));
        feed.start();

        // Publish one initial record on each ring and drain so both rings are active.
        p_deshred
            .0
            .publish(
                &p_deshred.1,
                mev_api::wire::KIND_DESHRED_WIRE_TX,
                0,
                &payload(32, 1),
            )
            .unwrap();
        publish(&mut p_commit, 32, 2).unwrap();
        assert_eq!(feed.sweep(), Ok(true));
        seen.borrow_mut().clear();

        // Fill each ring until one record is refused (inducing a sequence gap),
        // then drain and publish one more record to close the gap with a LOSS.
        for p in [&mut p_deshred, &mut p_commit] {
            loop {
                match publish(p, 4080, 99) {
                    Ok(_) => {}
                    Err(PublishError::Ring(mev_api::ring::ProducerError::Full)) => break,
                    Err(err) => panic!("unexpected publish error: {err:?}"),
                }
            }
        }
        while feed.sweep().unwrap() {}
        p_deshred
            .0
            .publish(
                &p_deshred.1,
                mev_api::wire::KIND_DESHRED_WIRE_TX,
                0,
                &payload(32, 3),
            )
            .unwrap();
        publish(&mut p_commit, 32, 4).unwrap();
        while feed.sweep().unwrap() {}

        let records = seen.borrow();
        let losses: Vec<(u32, u16)> = records
            .iter()
            .filter(|(kind, _, _)| *kind == KIND_LOSS)
            .map(|(_, flags, ring_id)| (*ring_id, *flags))
            .collect();
        assert_eq!(
            losses,
            vec![(DESHRED_RING, LOSS_FLAG_DESHRED), (COMMIT_RING, 0)]
        );
    }
}
