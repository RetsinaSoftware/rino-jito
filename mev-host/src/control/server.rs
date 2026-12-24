//! The `mevSession` loop: accept, handshake, Subscribe and the activation
//! barrier, liveness, detach and retirement (design 3.3, 3.4, 5.5).
//!
//! Everything is non-blocking and every wait has a deadline of its own, so a
//! stalled handshake never delays the watchdog of the live session, and the
//! live session's traffic never delays a handshake.
//!
//! This thread is the only one that installs a session or a filter, and the
//! only one that drops a session (unmapping R). Retired sessions and filters
//! are kept in the host's custody ([`crate::teardown`]) until nobody else
//! holds them. At shutdown this thread waits for that until the teardown
//! deadline; what is still held then is never dropped by anyone, and if this
//! thread is stuck then, the thread joining it decides that (design 25.7).

use {
    super::{
        conn::{Conn, FlushStep, ReadStep},
        socket::ControlListener,
    },
    crate::{
        config::HostError,
        detach::End,
        filter::{Filter, FilterError},
        host::{FixedOutcome, Host, monotonic_ns},
        operator_log::LOG_TARGET,
        session::{ModuleIdentity, Session},
        teardown::RetireLists,
    },
    log::Level,
    mev_api::{
        access::Load64,
        control::{Detach, DetachReason, Frame, FrameKind, Reject, RejectCode, Welcome},
        park::TokenBucket,
        shm::{Readiness, SessionRefusal, reclaim_session_mappings},
    },
    nix::poll::{PollFd, PollFlags, PollTimeout, poll},
    std::{
        io::ErrorKind,
        os::{fd::AsFd, unix::net::UnixStream},
        sync::{Arc, atomic::Ordering::Relaxed},
        time::Duration,
    },
};

/// Retired sessions that may be pending before attaches are refused (3.3).
const MAX_RETIRE_BACKLOG: usize = 2;
/// Room of the session retire list. See [`Server::admission_room`]: a
/// Welcome is sent only if the list can also take the live session and the
/// session being welcomed.
const RETIRED_SESSIONS_CAP: usize = MAX_RETIRE_BACKLOG.saturating_add(1);
/// Room of the filter retire list: one filter per retiring session (the
/// previous filter of an activation still in progress when it ends).
const RETIRED_FILTERS_CAP: usize = RETIRED_SESSIONS_CAP.saturating_add(1);
/// Room of the list of current filters that outlived their session: one for
/// every session that can still retire, beside as many already there as the
/// session backlog allows.
const RETIRED_CURRENT_CAP: usize = RETIRED_SESSIONS_CAP.saturating_add(MAX_RETIRE_BACKLOG);
/// Initial room of the list of R guards: one for each session that is live,
/// retired or has left only a last filter behind. An R held on its own needs
/// one too and is not counted here, so each Welcome reserves its own.
const RETIRED_MAPPINGS_CAP: usize = RETIRED_SESSIONS_CAP.saturating_add(RETIRED_CURRENT_CAP);
/// Sleep of the shutdown drain between two checks.
const DRAIN_SLEEP: Duration = Duration::from_millis(1);
/// Connections accepted per round.
const MAX_ACCEPTS_PER_TICK: usize = 8;
/// Connections that may be waiting for a Reject or Detach to drain.
const MAX_CLOSING: usize = 8;

/// A connection that has not sent its Hello yet.
struct Greeting {
    conn: Conn,
    deadline_ns: u64,
}

/// A runner that got its Welcome and has not set `runner_ready` yet.
struct PendingReady {
    conn: Conn,
    session: Arc<Session>,
    deadline_ns: u64,
    welcome_ns: u64,
}

/// A filter swap whose `SUBSCRIPTION_ACTIVE` is still owed.
struct Activation {
    sub_version: u64,
    /// Taken once no publisher holds the previous filter or an earlier
    /// session.
    watermark: Option<u64>,
    /// When the filter was swapped.
    since_ns: u64,
    /// When a line says next what is still waited for.
    say_ns: u64,
}

/// What the barrier of an activation waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// The filter that the Subscribe replaced.
    Filter,
    /// The session of this generation, replaced or detached.
    Session(u64),
}

impl std::fmt::Display for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Filter => write!(f, "the filter it replaced"),
            Self::Session(generation) => write!(f, "session {generation}"),
        }
    }
}

/// How long the barrier waits before a line says so, and the time between
/// two such lines. A commit call takes far less than the first: a longer
/// wait means that a thread of the validator is stuck.
const BARRIER_LINE_AFTER_NS: u64 = 1_000_000_000;
const BARRIER_LINE_EVERY_NS: u64 = 60_000_000_000;

impl Activation {
    fn new(sub_version: u64, now_ns: u64) -> Self {
        Self {
            sub_version,
            watermark: None,
            since_ns: now_ns,
            say_ns: now_ns.saturating_add(BARRIER_LINE_AFTER_NS),
        }
    }

    /// How long it has waited, when a line is to say so.
    fn line_due(&mut self, now_ns: u64) -> Option<Duration> {
        if now_ns < self.say_ns {
            return None;
        }
        self.say_ns = now_ns.saturating_add(BARRIER_LINE_EVERY_NS);
        Some(Duration::from_nanos(now_ns.saturating_sub(self.since_ns)))
    }
}

struct Live {
    conn: Conn,
    session: Arc<Session>,
    attached_ns: u64,
    heartbeat: u64,
    heartbeat_ns: u64,
    activation: Option<Activation>,
    next_subscribe_ns: u64,
}

struct Closing {
    conn: Conn,
    deadline_ns: u64,
}

/// What is left of a live session once the session itself is retired.
struct Ending {
    generation: u64,
    conn: Conn,
    attached_ns: u64,
}

/// The attach rate limit (3.3 step 3; design 23.4, 23.5).
struct RateLimit {
    /// The interval an admission is charged now: the base one, doubled by
    /// short sessions up to the maximum.
    wait_ns: u64,
    next_allowed_ns: u64,
    /// When the latest admission was charged. A session carries its own
    /// (`welcome_ns`, `attached_ns`), so the end of a session can tell
    /// whether `next_allowed_ns` is still its charge or a later one's.
    last_admission_ns: u64,
}

impl RateLimit {
    /// Charges the admission that starts at `now_ns`: nothing is admitted
    /// for the current interval from here, whatever becomes of this one.
    fn charge(&mut self, now_ns: u64) {
        self.last_admission_ns = now_ns;
        self.next_allowed_ns = now_ns.saturating_add(self.wait_ns);
    }
}

/// How long the listener is left alone after `accept` failed for want of a
/// resource (design 23.4): neither polled nor accepted from.
const ACCEPT_BACKOFF_NS: u64 = 100_000_000;

/// `accept` failed because the process or the system is out of
/// descriptors or memory. The connection stays in the backlog, where it
/// would make the listener readable at once again.
fn out_of_resources(error: &std::io::Error) -> bool {
    use nix::libc::{EMFILE, ENFILE, ENOBUFS, ENOMEM};
    error
        .raw_os_error()
        .is_some_and(|errno| [EMFILE, ENFILE, ENOBUFS, ENOMEM].contains(&errno))
}

/// What a frame on the live connection asks for.
enum Action {
    Subscribe(Result<Filter, FilterError>),
    End(End),
    /// The frame was taken and asks for nothing more.
    Done,
}

struct Server {
    host: Arc<Host>,
    /// Dropped (and the path removed) when shutdown starts.
    listener: Option<ControlListener>,
    /// This thread's wake budget (`SUBSCRIPTION_ACTIVE` on ring 3).
    bucket: TokenBucket,
    runner_uid: u32,
    greeting: Vec<Greeting>,
    pending: Option<PendingReady>,
    live: Option<Live>,
    closing: Vec<Closing>,
    rate: RateLimit,
    last_generation: u64,
    /// The total of refused releases of retired R memory when this thread
    /// last looked (design 23.2). It can grow by more than one between two
    /// looks, and advances whether or not a line was logged.
    unreleased_seen: u64,
    /// A line about a runner refused for the excluded URL has been logged
    /// since the last promotion (design 30). One that the limit or the log
    /// filter left out does not count: the next refusal tries again.
    excluded_logged: bool,
    /// This thread's clock: `monotonic_ns`, or a test's.
    clock: fn() -> u64,
    /// No connection is accepted, and the listener is not polled, before
    /// this time (design 23.4). 0: no such time.
    accept_after_ns: u64,
    /// Failures a test asked for.
    #[cfg(test)]
    faults: Faults,
}

/// Results injected by the tests of this module in place of the system
/// call they stand for; what the server does with them is its own code.
#[cfg(test)]
#[derive(Default)]
struct Faults {
    /// errno of the next `accept` calls, last first.
    accept: Vec<i32>,
    /// `accept` calls made so far, the failed ones included.
    accepts: u32,
    /// Answers of the next hang-up checks of a ready candidate, last
    /// first; `None` is a `poll` interrupted every time.
    peer_end: Vec<Option<bool>>,
    /// Failure of the key table of the next Subscribe. The table's seeds
    /// are random, so no set of keys makes it fail every time.
    filter: Option<FilterError>,
    /// What happens while the key table of the next Subscribe is built.
    during_filter: Option<DuringFilter>,
}

#[cfg(test)]
type DuringFilter = Box<dyn FnOnce(&Host)>;

/// The retire lists, sized for their bounds before the session thread is
/// started (a start that cannot get them fails and may be retried).
///
/// Why a retirement always finds room. Only a live session is retired, with
/// at most one replaced filter (that of an activation in progress). A session
/// becomes live only through a Welcome, and at most one Welcome is
/// outstanding (pending) at a time. A Welcome is sent only after
/// [`Server::admission_room`] found room for everything that can retire
/// before the next Welcome: the current live session and the session being
/// welcomed, each with one filter. A pending session that never becomes ready
/// is dropped by this thread without being retired. The lists only shrink
/// otherwise, except that a retired session leaving its list can leave its
/// last filter on the third one, which has room for every session that can
/// still retire. The list of R guards grows only when a session becomes live,
/// into room reserved before its Welcome
/// ([`Host::reserve_mapping_guard`]).
impl RetireLists {
    pub(crate) fn new() -> Result<Self, HostError> {
        let mut lists = Self::default();
        lists
            .sessions
            .try_reserve_exact(RETIRED_SESSIONS_CAP)
            .map_err(|_| HostError::Alloc)?;
        lists
            .filters
            .try_reserve_exact(RETIRED_FILTERS_CAP)
            .map_err(|_| HostError::Alloc)?;
        lists
            .current
            .try_reserve_exact(RETIRED_CURRENT_CAP)
            .map_err(|_| HostError::Alloc)?;
        lists
            .mappings
            .try_reserve_exact(RETIRED_MAPPINGS_CAP)
            .map_err(|_| HostError::Alloc)?;
        Ok(lists)
    }
}

/// The session thread.
pub(crate) fn run(host: Arc<Host>, listener: ControlListener, runner_uid: u32, lists: RetireLists) {
    let mut server = Server::new(host, listener, runner_uid, lists, monotonic_ns);
    // The exit flag is watched here too: `mevStatus` may be stuck, and the
    // teardown deadline counts from when a thread first sees the flag.
    while !server.host.stop_requested() && !server.host.stop_on_exit_flag() {
        server.wait();
        server.tick((server.clock)());
    }
    let now_ns = (server.clock)();
    server.shutdown(now_ns);
}

/// Whether the count of sessions whose memory was not released reaches the
/// limit with the step from `before` to `now`, which can be more than one.
fn closes_admission(before: u64, now: u64, max: u64) -> bool {
    before < max && max <= now
}

impl Server {
    fn new(
        host: Arc<Host>,
        listener: ControlListener,
        runner_uid: u32,
        lists: RetireLists,
        clock: fn() -> u64,
    ) -> Self {
        let wait_ns = host.config().timing.attach_interval_ns;
        host.adopt_retire_lists(lists);
        Self {
            host,
            listener: Some(listener),
            bucket: TokenBucket::new(monotonic_ns()),
            runner_uid,
            greeting: Vec::new(),
            pending: None,
            live: None,
            closing: Vec::new(),
            rate: RateLimit {
                wait_ns,
                next_allowed_ns: 0,
                last_admission_ns: 0,
            },
            last_generation: 0,
            unreleased_seen: 0,
            excluded_logged: false,
            clock,
            accept_after_ns: 0,
            #[cfg(test)]
            faults: Faults::default(),
        }
    }

    /// The listener, while this thread accepts from it: until shutdown
    /// starts, and not before `accept_after_ns`. Both the poll set of
    /// [`Self::wait`] and [`Self::accept`] go by this.
    fn listening(&self, now_ns: u64) -> Option<&ControlListener> {
        self.listener
            .as_ref()
            .filter(|_| now_ns >= self.accept_after_ns)
    }

    /// One `accept` on the listener. `None` once it is closed.
    fn accept_next(&mut self) -> Option<std::io::Result<UnixStream>> {
        let listener = self.listener.as_ref()?;
        #[cfg(test)]
        {
            self.faults.accepts = self.faults.accepts.saturating_add(1);
            if let Some(errno) = self.faults.accept.pop() {
                return Some(Err(std::io::Error::from_raw_os_error(errno)));
            }
        }
        Some(listener.listener().accept().map(|(stream, _)| stream))
    }

    /// Whether a ready candidate's connection has ended ([`Conn::peer_end`];
    /// `None`: not known this round).
    fn candidate_gone(&mut self, conn: &Conn) -> Option<bool> {
        #[cfg(test)]
        if let Some(answer) = self.faults.peer_end.pop() {
            return answer;
        }
        conn.peer_end()
    }

    /// The clock now, never before the time `round_ns` this round started
    /// at (a failed reading is 0).
    fn fresh(&self, round_ns: u64) -> u64 {
        (self.clock)().max(round_ns)
    }

    /// The admission step of [`Self::welcome`] for `generation` (design
    /// 23.2, 23.4): the unreleased-memory limit is checked first and
    /// refuses without a charge; past it the attach interval is charged,
    /// from a fresh reading, before anything of R is prepared, so a
    /// preparation that fails is paced like one that succeeds.
    fn admit(
        &mut self,
        generation: u64,
        round_ns: u64,
    ) -> (usize, Result<Session, SessionRefusal>) {
        let clock = self.clock;
        let rate = &mut self.rate;
        Session::admit(
            &self.host.region,
            generation,
            u64::from(self.host.config().max_unreleased_sessions),
            || rate.charge(clock().max(round_ns)),
        )
    }

    /// Sleeps until a connection this round would read from is readable, at
    /// most one poll period. Connections whose input is deliberately left
    /// unread (a throttled Subscribe, a pending activation, a runner that is
    /// not ready) are not polled, so they cannot spin the loop; the live
    /// one is checked once per round for the end of its input instead
    /// ([`Conn::peer_gone`]: hang-up, half-close or error, never
    /// readability).
    fn wait(&self) {
        let now_ns = (self.clock)();
        let mut fds = Vec::new();
        if fds
            .try_reserve_exact(self.greeting.len().saturating_add(2))
            .is_ok()
        {
            if let Some(listener) = self.listening(now_ns) {
                fds.push(PollFd::new(listener.listener().as_fd(), PollFlags::POLLIN));
            }
            for greeting in &self.greeting {
                fds.push(PollFd::new(greeting.conn.fd(), PollFlags::POLLIN));
            }
            if let Some(live) = &self.live
                && live.activation.is_none()
                && live.next_subscribe_ns <= now_ns
            {
                fds.push(PollFd::new(live.conn.fd(), PollFlags::POLLIN));
            }
        }
        let timeout = PollTimeout::from(self.host.config().timing.session_poll_ms);
        if fds.is_empty() || poll(&mut fds, timeout).is_err() {
            std::thread::sleep(std::time::Duration::from_millis(u64::from(
                self.host.config().timing.session_poll_ms,
            )));
        }
    }

    fn tick(&mut self, now_ns: u64) {
        self.accept(now_ns);
        self.serve_greetings(now_ns);
        self.serve_pending(now_ns);
        self.serve_live(now_ns);
        self.serve_closing(now_ns);
        self.retire();
    }

    fn accept(&mut self, now_ns: u64) {
        if self.listening(now_ns).is_none() {
            return;
        }
        for _ in 0..MAX_ACCEPTS_PER_TICK {
            let Some(accepted) = self.accept_next() else {
                return;
            };
            let stream = match accepted {
                Ok(stream) => stream,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => {
                    // Out of descriptors or memory: the backlog would keep
                    // the listener readable and this thread spinning. It
                    // is left alone for a while; every connection already
                    // accepted is served as usual meanwhile.
                    if out_of_resources(&error) {
                        self.accept_after_ns = now_ns.saturating_add(ACCEPT_BACKOFF_NS);
                    }
                    return;
                }
            };
            let Some(conn) = Conn::new(stream) else {
                continue;
            };
            if conn.peer_uid() != Some(self.runner_uid) {
                self.reject(conn, RejectCode::Credentials, now_ns);
                continue;
            }
            if self.greeting.len() >= self.host.config().max_greeting_conns
                || self.greeting.try_reserve(1).is_err()
            {
                self.reject(conn, RejectCode::RateLimit, now_ns);
                continue;
            }
            self.greeting.push(Greeting {
                conn,
                deadline_ns: now_ns.saturating_add(self.host.config().timing.hello_deadline_ns),
            });
        }
    }

    fn serve_greetings(&mut self, now_ns: u64) {
        for mut greeting in std::mem::take(&mut self.greeting) {
            if now_ns >= greeting.deadline_ns {
                self.reject(greeting.conn, RejectCode::ProtocolOrVersion, now_ns);
                continue;
            }
            match greeting.conn.read_hello() {
                ReadStep::Pending => {
                    if self.greeting.try_reserve(1).is_ok() {
                        self.greeting.push(greeting);
                    }
                }
                ReadStep::Closed => {}
                ReadStep::Fault => {
                    self.reject(greeting.conn, RejectCode::ProtocolOrVersion, now_ns);
                }
                ReadStep::Frame(_) => {
                    // The magic and the protocol major; the session runs at
                    // the lower of the two minors (design 28.7).
                    let minor = match greeting.conn.frame() {
                        Ok(Frame::Hello(hello)) => hello.check().ok(),
                        _ => None,
                    };
                    greeting.conn.consume();
                    match minor {
                        Some(minor) => {
                            // From here on the connection takes only what
                            // that minor has.
                            greeting.conn.set_minor(minor);
                            self.welcome(greeting.conn, minor, now_ns);
                        }
                        None => {
                            self.reject(greeting.conn, RejectCode::ProtocolOrVersion, now_ns);
                        }
                    }
                }
            }
        }
    }

    /// Steps 3 and 4 of the handshake for a valid Hello, whose session
    /// will run at protocol `minor`.
    fn welcome(&mut self, mut conn: Conn, minor: u16, now_ns: u64) {
        // One runner at a time may be between Welcome and ready.
        if self.pending.is_some() || now_ns < self.rate.next_allowed_ns {
            return self.reject(conn, RejectCode::RateLimit, now_ns);
        }
        if !self.admission_room() {
            // The live session, if any, is kept.
            return self.reject(conn, RejectCode::RetireBacklog, now_ns);
        }
        let Some(generation) = self.last_generation.checked_add(1) else {
            return self.reject(conn, RejectCode::ResourceFailure, now_ns);
        };
        let host = Arc::clone(&self.host);
        let config = host.config();
        let mut frame = [0u8; Welcome::FRAME_BYTES];
        // Design 23.2: one admission step. It retires every R this thread
        // no longer shares (the only reclaim of this admission; its count
        // is booked below), compares the region's own count of sessions
        // whose memory the kernel refused to release with the limit, and
        // creates R only below it. A refusal by the limit creates nothing,
        // charges nothing and keeps the live session. Past the limit the
        // attach interval is charged before R is prepared (design 23.4),
        // so every failure below is paced like a Welcome.
        self.host.release_retired_mappings();
        let (reclaimed, admitted) = self.admit(generation, now_ns);
        // Design 29.1: a refusal on this R is logged even if its creation
        // failed afterwards.
        host.log_numa_policy();
        self.reclaimed(reclaimed);
        let prepared = admitted.ok().and_then(|session| {
            // A host with service windows registers the generation's budget
            // ledger here, before anything can see the session; a ledger
            // that cannot be allocated refuses like any failed preparation
            // (the attach interval stays charged).
            let session = host.attach_ledger(session.with_protocol_minor(minor))?;
            let welcome = Welcome::new(
                generation,
                host.region.layout(),
                (config.identity)(),
                &config.validator_version,
                host.region.limits(),
            )
            .ok()?
            // Stated only to a runner whose minor has each field.
            .with_shred_version(u32::from(config.shred_version), minor)
            .with_deshred_ring_id(host.deshred_ring_id().unwrap_or(0), minor)
            .with_inject_enabled(config.inject_enabled, minor)
            .with_gate_enabled(config.inject_enabled, minor);
            welcome.encode_frame(&mut frame).ok()?;
            Some(session)
        });
        let Some(session) = prepared else {
            return self.reject(conn, RejectCode::ResourceFailure, now_ns);
        };
        if !host.reserve_mapping_guard() || !conn.queue(&frame) {
            return self.reject(conn, RejectCode::ResourceFailure, now_ns);
        }
        conn.expect_fds();
        // The generation is consumed here, by a Welcome only. The rate limit
        // was charged by the admission above, not at the swap: a peer that
        // never becomes ready is limited too. The session keeps the time
        // of its own charge (`welcome_ns`, for the back-off). Its ready
        // deadline is another time: `ready_deadline_ns` after the Welcome
        // was queued, read now, so that the time the preparation took is
        // not taken from the runner.
        self.last_generation = generation;
        let admitted_ns = self.rate.last_admission_ns;
        let queued_ns = self.fresh(now_ns).max(admitted_ns);
        self.pending = Some(PendingReady {
            conn,
            session: Arc::new(session),
            deadline_ns: queued_ns.saturating_add(config.timing.ready_deadline_ns),
            welcome_ns: admitted_ns,
        });
    }

    fn serve_pending(&mut self, now_ns: u64) {
        let Some(mut pending) = self.pending.take() else {
            return;
        };
        // V first, R second.
        let fds = [self.host.region.fd(), pending.session.region.fd()];
        let outcome = match pending.conn.flush(Some(fds)) {
            FlushStep::Failed => Some(None),
            FlushStep::Pending => (now_ns >= pending.deadline_ns).then_some(None),
            FlushStep::Done => match pending.session.control.readiness() {
                // Design 30: no runner is attached while the excluded URL
                // (BAM) is set. The candidate is told, ends like any other
                // pending one (charged for the back-off) and the session in
                // place stays; one that gets ready after the URL is cleared
                // is promoted.
                Ok(Readiness::Ready) if self.host.attach_excluded() => {
                    let bam = &self.host.log_budgets.bam;
                    // By a fresh reading: the round may have started long
                    // before this line.
                    if !self.excluded_logged
                        && let Some(suppressed) = bam.admit_by(Level::Warn, || self.fresh(now_ns))
                    {
                        log::warn!(
                            target: LOG_TARGET,
                            "mev: a ready runner was not attached because a BAM URL is set; MEV \
                             and BAM exclude each other, clear the BAM URL to attach{suppressed}"
                        );
                        self.excluded_logged = true;
                    }
                    Some(Some(DetachReason::Administrative))
                }
                // Design 23.3: ready is not enough. Right before the swap
                // the deadline is compared with a fresh reading, not with
                // the time this round started at, and the connection must
                // not have ended already (hang-up, half-close or error).
                // A candidate turned away here ends like any other pending
                // one: the session in place stays and keeps publishing.
                Ok(Readiness::Ready) => {
                    let fresh_ns = self.fresh(now_ns);
                    if fresh_ns >= pending.deadline_ns {
                        Some(Some(DetachReason::WatchdogTimeout))
                    } else {
                        match self.candidate_gone(&pending.conn) {
                            Some(false) => return self.promote(pending, fresh_ns),
                            // Nobody is left to tell.
                            Some(true) => Some(None),
                            // Not known (the check was interrupted): no
                            // swap on a guess. The candidate stays pending
                            // and the next round checks its deadline and
                            // its connection afresh.
                            None => None,
                        }
                    }
                }
                Ok(Readiness::Pending) => {
                    (now_ns >= pending.deadline_ns).then_some(Some(DetachReason::WatchdogTimeout))
                }
                Err(_) => Some(Some(DetachReason::ProtocolFault)),
            },
        };
        match outcome {
            None => self.pending = Some(pending),
            Some(reason) => {
                // Never became a session: R is dropped here and now, and the
                // attempt counts as a short-lived session for the back-off.
                self.session_ended(pending.welcome_ns, now_ns);
                if let Some(reason) = reason {
                    self.close_with_detach(pending.conn, reason, now_ns);
                }
                drop(pending.session);
            }
        }
    }

    /// Step 5: the runner is ready, so the session pointer is swapped and
    /// the previous runner is told it was replaced.
    fn promote(&mut self, pending: PendingReady, now_ns: u64) {
        // Checked before anything is taken apart: after a stop both peers
        // stay as they are for the shutdown to end. A stop that arrives
        // later finds the promotion under way. It completes, but the gate
        // stays shut.
        if self.host.stop_requested() {
            self.pending = Some(pending);
            return;
        }
        let (previous, replaced) = match self.live.take() {
            Some(Live {
                conn,
                session,
                attached_ns,
                ..
            }) => {
                let ending = Ending {
                    generation: session.generation,
                    conn,
                    attached_ns,
                };
                (Some(ending), Some(session))
            }
            None => (None, None),
        };
        if !self.host.promote_session(&pending.session, replaced) {
            // The teardown deadline has passed: nothing is installed any
            // more.
            return;
        }
        self.host.stats.attaches.fetch_add(1, Relaxed);
        if previous.is_some() {
            // Before the logger is called.
            self.host.stats.count_end(End::Replaced);
        }
        self.excluded_logged = false;
        if let Some(suppressed) = self.host.log_budgets.attach.admit(Level::Info) {
            log::info!(
                target: LOG_TARGET,
                "mev session {} attached{suppressed}",
                pending.session.generation
            );
        }
        self.live = Some(Live {
            heartbeat: pending.session.control.heartbeat.load_relaxed(),
            heartbeat_ns: now_ns,
            conn: pending.conn,
            session: pending.session,
            attached_ns: pending.welcome_ns,
            activation: None,
            next_subscribe_ns: 0,
        });
        if let Some(previous) = previous {
            self.finish_end(previous, End::Replaced, now_ns);
        }
    }

    fn serve_live(&mut self, now_ns: u64) {
        let Some(live) = self.live.take() else {
            // Requests with no session to act on are stale and dropped. One
            // for a budget went with its session.
            let _ = self.host.take_admin_detach(0);
            return;
        };
        let Some(mut live) = self.serve_requests(live, now_ns) else {
            return;
        };
        let generation = live.session.generation;
        let timing = self.host.config().timing;

        // Liveness: local monotonic time since the counter last changed.
        let heartbeat = live.session.control.heartbeat.load_relaxed();
        if heartbeat != live.heartbeat {
            live.heartbeat = heartbeat;
            live.heartbeat_ns = now_ns;
        } else if now_ns.saturating_sub(live.heartbeat_ns) >= timing.heartbeat_timeout_ns {
            return self.end(live, End::Watchdog, now_ns);
        }

        if let Some(activation) = live.activation.as_mut() {
            // The barrier: no publisher may still hold the previous filter,
            // nor an earlier session. Such a call takes its numbers from the
            // same counter and publishes to the earlier runner, so this one
            // would see neither the record nor a loss of it. All of those
            // numbers are below the watermark then.
            if activation.watermark.is_none() {
                let held = if self.host.superseded_filter_released(generation) {
                    self.host
                        .earlier_session_held(generation)
                        .map(Held::Session)
                } else {
                    Some(Held::Filter)
                };
                match held {
                    None => activation.watermark = Some(self.host.seq_watermark()),
                    Some(held) => {
                        if let Some(waited) = activation.line_due(now_ns)
                            && let Some(suppressed) =
                                self.host.log_budgets.activation.admit(Level::Warn)
                        {
                            log::warn!(
                                target: LOG_TARGET,
                                "mev session {generation}: SUBSCRIPTION_ACTIVE has waited {} ms \
                                 for a thread of the validator that still uses {held}{suppressed}",
                                waited.as_millis()
                            );
                        }
                    }
                }
            }
            if let Some(watermark) = activation.watermark {
                let published = self.host.publish_subscription_active(
                    &live.session,
                    &mut self.bucket,
                    activation.sub_version,
                    watermark,
                );
                // A full ring, and a ring whose lock was busy (it is tried
                // once and never waited for; design 25.1), are retried on
                // the next round. The record always fits an admitted
                // ring 3 (design 21.3).
                if matches!(published, FixedOutcome::Published(_)) {
                    live.activation = None;
                }
            }
            // No further frame is read until the acknowledgement is out, so
            // at most one filter is ever pending. The end of the peer's
            // input (close, half-close or error; 3.4) is still seen
            // meanwhile, without reading and whatever it queued before: the
            // session ends as a disconnect and the previous filter, if a
            // publisher still holds it, retires with it.
            if live.activation.is_some() && live.conn.peer_gone() {
                return self.end(live, End::Disconnected, now_ns);
            }
            self.live = Some(live);
            return;
        }

        let action = match live.conn.read_frame() {
            ReadStep::Pending => None,
            ReadStep::Closed => Some(Action::End(End::Disconnected)),
            ReadStep::Fault => Some(Action::End(End::Protocol)),
            // Replacement is rate-limited: the frame stays buffered, and the
            // socket is not read meanwhile; the end of the peer's input
            // behind it (close, half-close or error) still ends the session
            // as a disconnect (3.4).
            ReadStep::Frame(FrameKind::Subscribe) if now_ns < live.next_subscribe_ns => live
                .conn
                .peer_gone()
                .then_some(Action::End(End::Disconnected)),
            ReadStep::Frame(_) => {
                let action = match live.conn.frame() {
                    Ok(Frame::Subscribe(frame)) if frame.generation == generation => {
                        let max_account_bytes = self.host.limits().max_account_bytes;
                        let filter = Filter::from_subscribe(&frame.body, max_account_bytes);
                        #[cfg(test)]
                        let filter = self.faults.filter.take().map_or(filter, Err);
                        #[cfg(test)]
                        if let Some(during) = self.faults.during_filter.take() {
                            during(&self.host);
                        }
                        Action::Subscribe(filter)
                    }
                    Ok(Frame::Goodbye(frame)) if frame.generation == generation => {
                        Action::End(End::Goodbye)
                    }
                    // Optional, at most once in a session, and only in one
                    // whose negotiated minor has it: the header was refused
                    // otherwise (design 28.7). The texts are cut and
                    // sanitised again here.
                    Ok(Frame::ModuleInfo(frame)) if frame.generation == generation => {
                        let taken = ModuleIdentity::from_frame(&frame)
                            .is_some_and(|identity| live.session.module.set(identity).is_ok());
                        if taken {
                            Action::Done
                        } else {
                            // A second one, or no memory for it.
                            Action::End(End::Protocol)
                        }
                    }
                    // A wrong generation, a second Hello, a body the codec
                    // refuses.
                    _ => Action::End(End::Protocol),
                };
                live.conn.consume();
                Some(action)
            }
        };
        match action {
            None | Some(Action::Done) => self.live = Some(live),
            Some(Action::End(end)) => self.end(live, end, now_ns),
            // The peer's keys could not be placed within the probe limit, or
            // there was no memory for their table. Building it took time:
            // what was requested meanwhile is looked at with this. Either
            // the session ends or, after a stop, it waits for the shutdown;
            // the frame is gone and the previous filter stays.
            Some(Action::Subscribe(Err(error))) => {
                let budget = &live.session.budget;
                budget.post_subscription_keys(generation, error);
                if let Some(live) = self.serve_requests(live, now_ns) {
                    self.live = Some(live);
                }
            }
            Some(Action::Subscribe(Ok(filter))) => {
                let sub_version = filter.sub_version();
                // Refused only once the teardown deadline has passed.
                if self.host.replace_filter(&live.session, filter) {
                    self.host.stats.subscriptions.fetch_add(1, Relaxed);
                    live.activation = Some(Activation::new(sub_version, now_ns));
                    live.next_subscribe_ns = now_ns.saturating_add(timing.subscribe_interval_ns);
                }
                self.live = Some(live);
            }
        }
    }

    /// One decision about the live session, from the requests observed. After
    /// a stop it stays live for the shutdown to end. Otherwise it ends for
    /// an administrative request, otherwise for the tap share, otherwise for
    /// the wake limits, otherwise for the subscription keys; it is returned
    /// if none was observed. What arrives after it was looked for misses
    /// this decision.
    fn serve_requests(&mut self, live: Live, now_ns: u64) -> Option<Live> {
        let requested = self.host.requested_end(&live.session);
        // Looked at after the requests are read, so that one posted after a
        // stop does not end the session ahead of the shutdown.
        if self.host.stop_requested() {
            self.live = Some(live);
            return None;
        }
        let Some(end) = requested else {
            return Some(live);
        };
        self.end(live, end, now_ns);
        None
    }

    /// Detaches the live session, conditional on its generation, counts its
    /// end and retires it.
    fn end(&mut self, live: Live, end: End, now_ns: u64) {
        let Live {
            conn,
            session,
            attached_ns,
            ..
        } = live;
        let ending = Ending {
            generation: session.generation,
            conn,
            attached_ns,
        };
        let end = if self.host.end_session(ending.generation, end) {
            end
        } else {
            // The teardown deadline cleared it first, which ended it as a
            // shutdown and counted that. Whatever this thread was about to
            // end it for did not.
            End::Shutdown
        };
        self.host.retire_session(session);
        self.finish_end(ending, end, now_ns);
    }

    /// Logs the `end`, already counted, of a session that is no longer the
    /// current one, and tells the runner if there is a reason to.
    fn finish_end(&mut self, ending: Ending, end: End, now_ns: u64) {
        let Ending {
            generation,
            conn,
            attached_ns,
        } = ending;
        let index = end.index();
        if let Some(suppressed) = self.host.log_budgets.end.admit(Level::Info, index) {
            let detail = end.detail(self.host.config().timing.tap_share_ppm);
            log::info!(
                target: LOG_TARGET,
                "mev session {generation} ended (reason index {index}{detail}){suppressed}"
            );
        }
        self.session_ended(attached_ns, now_ns);
        if let Some(reason) = end.wire() {
            self.close_with_detach(conn, reason, now_ns);
        }
    }

    /// Whether a Welcome may be sent (design 3.3, 20): fewer than
    /// [`MAX_RETIRE_BACKLOG`] sessions are retired, and both retire lists
    /// have room for what can retire before the next Welcome: the live
    /// session (if any) and the session being welcomed, each with the
    /// previous filter of an activation in progress. Checked against the
    /// fixed caps the lists were reserved for, never their growth.
    fn admission_room(&self) -> bool {
        let live = self.live.as_ref().map(|live| live.session.generation);
        let (retired, retired_filters, retired_current) = self.host.retire_backlog(live);
        let candidates = usize::from(live.is_some()).saturating_add(1);
        let sessions = retired.saturating_add(candidates);
        let filters = retired_filters.saturating_add(candidates);
        // Every session that can still retire may leave its last filter.
        let current = retired_current.saturating_add(sessions);
        retired < MAX_RETIRE_BACKLOG
            && sessions <= RETIRED_SESSIONS_CAP
            && filters <= RETIRED_FILTERS_CAP
            && current <= RETIRED_CURRENT_CAP
    }

    /// Drops retired sessions and filters that nobody else holds, then
    /// unmaps every R of this thread that nothing refers to any more. Runs
    /// every round.
    fn retire(&mut self) {
        self.host.sweep_retired();
        self.reclaim();
    }

    /// `reclaim_session_mappings` on the thread that created every R: each
    /// R nothing refers to any more is unmapped, the pages of its file are
    /// released and its descriptor is closed (design 23.2). A release the
    /// kernel refused is reported once, wherever it happened.
    fn reclaim(&mut self) {
        self.reclaimed(reclaim_session_mappings());
    }

    /// Books `reclaimed` regions R retired on this thread, by
    /// [`Self::reclaim`] or by an admission, and reports refused releases.
    /// Their total never falls, so of the totals seen here one is the first
    /// at or past the limit, however far it jumped. That one is reported as
    /// the closing of admission, once and outside the limit of the others.
    fn reclaimed(&mut self, reclaimed: usize) {
        if reclaimed > 0 {
            self.host
                .reclaimed_sessions
                .fetch_add(u64::try_from(reclaimed).unwrap_or(u64::MAX), Relaxed);
        }
        let release = self.host.release_report();
        if release.unreleased <= self.unreleased_seen {
            return;
        }
        let before = std::mem::replace(&mut self.unreleased_seen, release.unreleased);
        let max = u64::from(self.host.config().max_unreleased_sessions);
        if closes_admission(before, release.unreleased, max) {
            log::error!(
                target: LOG_TARGET,
                "mev host: no further session is admitted until the validator restarts: the \
                 memory of {} retired sessions was not released (errno {:?}), the limit is {max}",
                release.unreleased,
                release.last_errno
            );
        } else if let Some(suppressed) = self.host.log_budgets.release.admit(Level::Error) {
            log::error!(
                target: LOG_TARGET,
                "mev host: the memory of {} retired session(s) could not be released (errno \
                 {:?}); no session is admitted from {max} on{suppressed}",
                release.unreleased,
                release.last_errno
            );
        }
    }

    /// Attach rate limit (3.3 step 3) at the end of the session admitted
    /// at `started_ns`. One that lived less than the short-session time
    /// doubles the wait, up to the maximum. A longer one resets the wait
    /// to the base interval, and (design 23.5) the time of the next
    /// admission follows the reset when it is still this session's own
    /// charge: it becomes the base interval after this session's
    /// admission, never later than it was. A charge made by a later
    /// admission (a pending, failed or replacing one) is not this
    /// session's to change and stays.
    fn session_ended(&mut self, started_ns: u64, now_ns: u64) {
        let timing = self.host.config().timing;
        if now_ns.saturating_sub(started_ns) < timing.short_session_ns {
            self.rate.wait_ns = self
                .rate
                .wait_ns
                .saturating_mul(2)
                .min(timing.attach_backoff_max_ns);
            self.rate.next_allowed_ns = self
                .rate
                .next_allowed_ns
                .max(started_ns.saturating_add(self.rate.wait_ns));
        } else {
            self.rate.wait_ns = timing.attach_interval_ns;
            if self.rate.last_admission_ns == started_ns {
                self.rate.next_allowed_ns = self
                    .rate
                    .next_allowed_ns
                    .min(started_ns.saturating_add(timing.attach_interval_ns));
            }
        }
    }

    fn reject(&mut self, mut conn: Conn, code: RejectCode, now_ns: u64) {
        self.host.stats.rejects.fetch_add(1, Relaxed);
        let mut frame = [0u8; Reject::FRAME_BYTES];
        if Reject::new(code).encode_frame(&mut frame).is_ok() && conn.queue(&frame) {
            self.close_later(conn, now_ns);
        }
    }

    fn close_with_detach(&mut self, mut conn: Conn, reason: DetachReason, now_ns: u64) {
        let mut frame = [0u8; Detach::FRAME_BYTES];
        if Detach::new(reason).encode_frame(&mut frame).is_ok() && conn.queue(&frame) {
            self.close_later(conn, now_ns);
        }
    }

    /// Sends what is queued and closes; a peer that does not read is given
    /// the linger time and no more.
    fn close_later(&mut self, mut conn: Conn, now_ns: u64) {
        if conn.flush(None) != FlushStep::Pending {
            return;
        }
        if self.closing.len() >= MAX_CLOSING || self.closing.try_reserve(1).is_err() {
            return;
        }
        self.closing.push(Closing {
            conn,
            deadline_ns: now_ns.saturating_add(self.host.config().timing.close_linger_ns),
        });
    }

    fn serve_closing(&mut self, now_ns: u64) {
        self.closing.retain_mut(|closing| {
            closing.conn.flush(None) == FlushStep::Pending && now_ns < closing.deadline_ns
        });
    }

    /// Stops accepting (removes the socket path), ends the session with
    /// `Detach { shutdown }`, marks V detached and stays until every retired
    /// session and filter has been released by the publishers still inside
    /// a tap, so R is only ever unmapped on this thread.
    ///
    /// It stays until the teardown deadline at the latest (design 25.7):
    /// MEV may not keep a validator from stopping. The deadline started when
    /// stopping was first asked for. If this thread gets to its check late
    /// and nothing is held by then, the teardown is complete all the same.
    /// Returns the pins outstanding at the deadline.
    ///
    /// The drain covers earlier generations still pinned as well as the live
    /// one, and the final metrics interval is emitted by the join, after this
    /// thread has exited. A publisher records its tap before it releases its
    /// pin (design 25.6), so the periodic samples and the final one together
    /// include every tap exactly once; the final one has only what no
    /// earlier sample took.
    ///
    /// What a publisher recorded is visible to this thread before the drain
    /// ends, and so to the thread that joins it. A publisher reads the
    /// session pointer through `ArcSwap`. If it still holds its pin when the
    /// pointer is swapped, the swap gives the pin its own `Arc` reference,
    /// and dropping the last reference here comes after the publisher dropped
    /// that one. If it released the pin before then, the swap itself comes
    /// after the release. No publisher waits for any of this. A pin still
    /// held when the final sample is taken makes it incomplete; none of the
    /// above is promised for that publisher.
    fn shutdown(mut self, now_ns: u64) -> u64 {
        self.host.begin_teardown();
        drop(self.listener.take());
        self.greeting.clear();
        if let Some(live) = self.live.take() {
            self.end(live, End::Shutdown, now_ns);
        }
        if let Some(pending) = self.pending.take() {
            self.close_with_detach(pending.conn, DetachReason::Shutdown, now_ns);
            // Never installed: this thread is its sole owner.
            drop(pending.session);
        }
        self.host.mark_detached();
        loop {
            let now_ns = monotonic_ns();
            self.serve_closing(now_ns);
            self.retire();
            // Made by the thread joining this one.
            if self.host.teardown_verdict().is_some() {
                break;
            }
            if self.all_released() {
                self.host.complete_teardown();
                break;
            }
            let left = self.host.teardown_left().unwrap_or(Duration::ZERO);
            if left.is_zero() {
                self.host.decide_teardown();
                break;
            }
            std::thread::sleep(DRAIN_SLEEP.min(left));
        }
        let host = Arc::clone(&self.host);
        let pins = self.leave();
        // A join that is under way does this itself.
        host.log_verdict(true);
        pins
    }

    /// Nothing is left to wait for: no retired object, no R this thread
    /// still owns, and no connection with something to send.
    fn all_released(&self) -> bool {
        self.host.nothing_retired()
            && self.host.region.owned_session_mappings() == 0
            && self.closing.is_empty()
    }

    /// The end of the drain, the verdict made. Releases what the verdict did
    /// not keep. An R still referred to is left mapped rather than handed to
    /// the cleanup thread, and connections still sending are closed. Last,
    /// with nothing left to book, the suppressed lines are reported. Returns
    /// the verdict's pins.
    fn leave(mut self) -> u64 {
        self.host.retire_installed();
        self.retire();
        let released = self.host.region.abandon_session_mappings(|_, _| {});
        self.reclaimed(released);
        self.closing.clear();
        let pins = self.host.teardown_verdict().unwrap_or(0);
        self.host.log_budgets.log_suppressed();
        pins
    }
}

/// The session loop round by round (design 23.3, 23.4, 23.5, 23.8): the
/// real `Server` on a real host and a real listening socket in a private
/// directory, with peers on real connections in this thread. Nothing
/// sleeps and nothing is timed: each round is [`Server::tick`] at a time
/// the test names, and the server's clock reads what the test set.
#[cfg(test)]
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
        crate::{
            config::{HostConfig, Timing},
            publisher::Publish,
            teardown::SHUTDOWN_DEADLINE,
        },
        mev_api::{
            access::Store32,
            control::{
                FRAME_HEADER_BYTES, Goodbye, Hello, MAX_HELLO_PAYLOAD_BYTES, ModuleInfo,
                PROTOCOL_MINOR, PROTOCOL_VERSION, encode_subscribe_frame, parse_header,
                subscribe_frame_len,
            },
            layout::{LayoutConfig, Limits},
            shm::{RunnerControl, RunnerRegions},
            wire::{KIND_TX_COMMIT, SubscribeHeader},
        },
        nix::libc,
        std::{
            cell::{Cell, RefCell},
            collections::VecDeque,
            fs::File,
            io::{Read, Write},
            net::Shutdown,
            os::unix::fs::{DirBuilderExt, MetadataExt},
            path::PathBuf,
            sync::atomic::AtomicU64,
            time::Instant,
        },
    };

    const MS: u64 = 1_000_000;
    const SEC: u64 = 1_000 * MS;
    /// Where every test's time starts.
    const T0: u64 = 100 * SEC;

    thread_local! {
        /// What the server's clock reads in this test.
        static NOW: Cell<u64> = const { Cell::new(0) };
        /// Readings the clock returns first, in order, each becoming what
        /// it reads from then on: time that passes inside one round.
        static NEXT_READINGS: RefCell<VecDeque<u64>> = const { RefCell::new(VecDeque::new()) };
    }

    fn test_clock() -> u64 {
        if let Some(reading) = NEXT_READINGS.with(|next| next.borrow_mut().pop_front()) {
            NOW.with(|now| now.set(reading));
        }
        NOW.with(Cell::get)
    }

    /// One second between admissions, doubled up to 64 s by sessions
    /// shorter than two seconds; two seconds to say Hello and to get ready.
    fn timing() -> Timing {
        Timing {
            hello_deadline_ns: 2 * SEC,
            ready_deadline_ns: 2 * SEC,
            heartbeat_timeout_ns: 3_600 * SEC,
            attach_interval_ns: SEC,
            attach_backoff_max_ns: 64 * SEC,
            short_session_ns: 2 * SEC,
            subscribe_interval_ns: MS,
            close_linger_ns: SEC,
            ..Timing::default()
        }
    }

    /// The socket's private directory, removed at the end.
    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Dropped in this order: the server (its listener removes the socket)
    /// before the directory.
    struct Fixture {
        server: Server,
        _dir: Dir,
    }

    fn fixture() -> Fixture {
        fixture_with(|_| {})
    }

    fn fixture_with(adjust: impl FnOnce(&mut HostConfig)) -> Fixture {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mevsrv-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let dir = Dir(path);
        let mut config = HostConfig::new(dir.0.join("s"));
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
        config.validator_version = "test".to_string();
        config.timing = timing();
        adjust(&mut config);
        let host = Host::new(config).unwrap();
        let listener = ControlListener::bind(&host.config().socket_path, 0o600).unwrap();
        let uid = nix::unistd::geteuid().as_raw();
        NOW.with(|now| now.set(T0));
        let lists = RetireLists::new().unwrap();
        Fixture {
            server: Server::new(host, listener, uid, lists, test_clock),
            _dir: dir,
        }
    }

    fn hello_frame() -> [u8; Hello::FRAME_BYTES] {
        let mut frame = [0u8; Hello::FRAME_BYTES];
        Hello::new(std::process::id())
            .encode_frame(&mut frame)
            .unwrap();
        frame
    }

    /// The header of a frame of `kind` with `payload` bytes behind it.
    fn header(kind: FrameKind, payload: usize) -> [u8; FRAME_HEADER_BYTES] {
        let total = u32::try_from(payload + FRAME_HEADER_BYTES).unwrap();
        let mut header = [0u8; FRAME_HEADER_BYTES];
        header[..4].copy_from_slice(&total.to_le_bytes());
        header[4..].copy_from_slice(&kind.to_wire().to_le_bytes());
        let head = parse_header(&header).unwrap();
        assert_eq!((head.kind(), head.payload_len()), (kind, payload));
        header
    }

    /// What the server has sent on a connection by now.
    #[derive(Debug, PartialEq, Eq)]
    enum Reply {
        /// A Welcome for this generation.
        Welcome(u64),
        Reject(Option<RejectCode>),
        Detach(Option<DetachReason>),
        /// The server closed the connection without a frame.
        Closed,
        /// Still open, nothing sent.
        Nothing,
    }

    /// Takes the next frame the server sent on `stream`, without waiting
    /// for one. (The descriptors of a Welcome are not taken here.)
    fn reply(stream: &mut UnixStream) -> Reply {
        let mut header = [0u8; FRAME_HEADER_BYTES];
        stream.set_nonblocking(true).unwrap();
        let first = stream.read(&mut header);
        stream.set_nonblocking(false).unwrap();
        let read = match first {
            Ok(0) => return Reply::Closed,
            Ok(read) => read,
            Err(error) if error.kind() == ErrorKind::WouldBlock => return Reply::Nothing,
            Err(_) => return Reply::Closed,
        };
        // A frame is sent whole; the rest is there.
        stream.read_exact(&mut header[read..]).unwrap();
        let head = parse_header(&header).unwrap();
        let mut frame = header.to_vec();
        frame.resize(FRAME_HEADER_BYTES + head.payload_len(), 0);
        stream.read_exact(&mut frame[FRAME_HEADER_BYTES..]).unwrap();
        match Frame::parse(&frame).unwrap() {
            Frame::Welcome(welcome) => Reply::Welcome(welcome.generation),
            Frame::Reject(reject) => Reply::Reject(reject.reject_code()),
            Frame::Detach(detach) => Reply::Detach(detach.reason()),
            other => panic!("unexpected frame {other:?}"),
        }
    }

    /// A peer that got a Welcome and mapped its session's regions.
    struct Runner {
        stream: UnixStream,
        generation: u64,
        control: RunnerControl,
        _regions: RunnerRegions,
    }

    impl Runner {
        fn subscribe(&mut self, sub_version: u64) {
            let key = [9u8; 32];
            let mut frame = vec![0u8; subscribe_frame_len(0, 1).unwrap()];
            let header = SubscribeHeader {
                sub_version,
                flags: 0,
                max_account_bytes: u32::MAX,
                num_owner_programs: 0,
                num_accounts: 0,
            };
            encode_subscribe_frame(&mut frame, self.generation, &header, &[], &[key]).unwrap();
            self.stream.write_all(&frame).unwrap();
        }

        /// Sends a ModuleInfo for `generation` with these raw texts.
        fn module_info(&mut self, generation: u64, name: &[u8], version: &[u8]) {
            let mut frame = [0u8; ModuleInfo::FRAME_BYTES];
            ModuleInfo::new(generation, name, version)
                .encode_frame(&mut frame)
                .unwrap();
            self.stream.write_all(&frame).unwrap();
        }

        fn goodbye(&mut self) {
            let mut frame = [0u8; Goodbye::FRAME_BYTES];
            Goodbye {
                generation: self.generation,
            }
            .encode_frame(&mut frame)
            .unwrap();
            self.stream.write_all(&frame).unwrap();
        }

        /// Makes the pending session fail at once: `runner_ready` holds a
        /// value that is neither pending nor ready.
        fn spoil(&self) {
            self.control.runner_ready.store_seq_cst(7);
        }
    }

    impl Fixture {
        /// One round that starts at `now_ns`, the clock reading the same.
        fn tick(&mut self, now_ns: u64) {
            self.tick_at(now_ns, now_ns);
        }

        /// One round that starts at `round_ns` while the clock already
        /// reads `clock_ns`.
        fn tick_at(&mut self, round_ns: u64, clock_ns: u64) {
            NOW.with(|now| now.set(clock_ns));
            self.server.tick(round_ns);
        }

        fn connect(&self) -> UnixStream {
            let stream = UnixStream::connect(&self.server.host.config().socket_path).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            stream
        }

        /// Connects, says Hello and runs the round at `now_ns` that takes
        /// it.
        fn hello(&mut self, now_ns: u64) -> UnixStream {
            let mut stream = self.connect();
            stream.write_all(&hello_frame()).unwrap();
            self.tick(now_ns);
            stream
        }

        /// A peer welcomed at `now_ns` that has not announced readiness.
        /// It maps V and the pending session's R from the validator's own
        /// descriptors, the ones the Welcome carried.
        fn candidate(&mut self, now_ns: u64) -> Runner {
            self.candidate_prepared_in(now_ns, 0)
        }

        /// [`Self::candidate`] whose admission is charged at `now_ns` and
        /// whose preparation then takes `took_ns`: the clock reads
        /// `now_ns` at the charge and `now_ns + took_ns` when the Welcome
        /// is queued, the two readings an admission makes.
        fn candidate_prepared_in(&mut self, now_ns: u64, took_ns: u64) -> Runner {
            self.candidate_greeting(now_ns, took_ns, &hello_frame())
        }

        /// [`Self::candidate_prepared_in`] of a peer that greets with the
        /// bytes of `hello`.
        fn candidate_greeting(&mut self, now_ns: u64, took_ns: u64, hello: &[u8]) -> Runner {
            let mut stream = self.connect();
            stream.write_all(hello).unwrap();
            NEXT_READINGS.with(|next| next.borrow_mut().extend([now_ns, now_ns + took_ns]));
            self.tick(now_ns);
            assert!(
                NEXT_READINGS.with(|next| next.borrow().is_empty()),
                "one reading at the charge, one when the Welcome is queued"
            );
            let generation = match reply(&mut stream) {
                Reply::Welcome(generation) => generation,
                other => panic!("no Welcome at {now_ns}: {other:?}"),
            };
            let host = &self.server.host;
            let pending = self.server.pending.as_ref().expect("a pending session");
            assert_eq!(pending.session.generation, generation);
            let welcome = Welcome::new(
                generation,
                host.region.layout(),
                [0; 32],
                "test",
                host.region.limits(),
            )
            .unwrap()
            .with_inject_enabled(host.config().inject_enabled, pending.session.protocol_minor)
            .with_gate_enabled(host.config().inject_enabled, pending.session.protocol_minor);
            let regions = RunnerRegions::attach(
                host.region.fd().try_clone_to_owned().unwrap(),
                pending.session.region.fd().try_clone_to_owned().unwrap(),
                &welcome.layout(),
                &welcome.limits(),
                generation,
            )
            .unwrap();
            Runner {
                stream,
                generation,
                control: regions.control().unwrap(),
                _regions: regions,
            }
        }

        /// A peer that greeted with `hello`, welcomed and promoted at
        /// `now_ns`.
        fn attach_greeting(&mut self, now_ns: u64, hello: &[u8]) -> Runner {
            let runner = self.candidate_greeting(now_ns, 0, hello);
            runner.control.announce_ready();
            self.tick(now_ns);
            assert_eq!(self.live(), Some(runner.generation));
            runner
        }

        /// A peer welcomed and promoted at `now_ns`.
        fn attach(&mut self, now_ns: u64) -> Runner {
            let runner = self.candidate(now_ns);
            runner.control.announce_ready();
            self.tick(now_ns);
            assert_eq!(self.live(), Some(runner.generation));
            runner
        }

        /// Generation of the session this thread serves as live.
        fn live(&self) -> Option<u64> {
            self.server
                .live
                .as_ref()
                .map(|live| live.session.generation)
        }

        /// Generation of the session the publishers see.
        fn published(&self) -> Option<u64> {
            let guard = self.server.host.session.load();
            guard.as_deref().map(|session| session.generation)
        }

        /// The candidate was turned away and generation 1 goes on: it is
        /// still the session, was told nothing, and a publisher's record
        /// still goes to it.
        fn assert_incumbent_kept(&mut self, incumbent: &mut Runner) {
            assert!(self.server.pending.is_none(), "the candidate is gone");
            assert_eq!((self.live(), self.published()), (Some(1), Some(1)));
            let host = Arc::clone(&self.server.host);
            assert!(host.is_active());
            assert_eq!(host.stats.attaches.load(Relaxed), 1, "one promotion");
            assert_eq!(reply(&mut incumbent.stream), Reply::Nothing);
            let mut publisher = host.publisher();
            let mut tap = publisher.tap().expect("an attached session");
            assert_eq!(tap.generation(), 1);
            let outcome = tap.publish(KIND_TX_COMMIT, 64, |_, _| Some(64));
            assert!(matches!(outcome, Publish::Published { .. }), "{outcome:?}");
        }
    }

    // ---- a stop this thread has not handled yet ----

    /// A candidate that is ready after a stop is not promoted. The session
    /// in place stays until the shutdown, which tells both peers why and
    /// counts the one that was attached.
    /// A line after a second, however often it is looked at, and then one a
    /// minute.
    #[test]
    fn a_waiting_activation_is_reported_at_a_low_rate() {
        const S: u64 = 1_000_000_000;
        let from = 5 * S;
        let mut activation = Activation::new(1, from);
        let lines: Vec<u64> = (0..1_300)
            .filter_map(|tenth| activation.line_due(from + tenth * S / 10))
            .map(|waited| waited.as_secs())
            .collect();
        assert_eq!(lines, [1, 61, 121]);
    }

    #[test]
    fn a_candidate_ready_after_a_stop_is_not_promoted() {
        let mut fx = fixture();
        let mut incumbent = fx.attach(T0);
        let mut candidate = fx.candidate(T0 + 10 * SEC);
        candidate.control.announce_ready();
        let host = Arc::clone(&fx.server.host);

        host.request_shutdown();
        fx.tick(T0 + 10 * SEC);

        assert_eq!((fx.live(), fx.published()), (Some(1), Some(1)));
        assert!(fx.server.pending.is_some(), "still pending");
        assert_eq!(host.stats.attaches.load(Relaxed), 1);
        assert_eq!(reply(&mut incumbent.stream), Reply::Nothing);
        assert_eq!(reply(&mut candidate.stream), Reply::Nothing);

        assert_eq!(shut_down(fx), 0);

        for runner in [&mut incumbent, &mut candidate] {
            assert_eq!(
                reply(&mut runner.stream),
                Reply::Detach(Some(DetachReason::Shutdown)),
                "generation {}",
                runner.generation
            );
        }
        let detaches = host.status().totals.detaches;
        assert_eq!(detaches[End::Shutdown.index()], 1);
        assert_eq!(detaches.iter().sum::<u64>(), 1);
    }

    /// An administrative detach this thread finds along with a stop,
    /// requested before it or after it, ends the session as the shutdown.
    #[test]
    fn a_detach_requested_around_a_stop_ends_as_the_shutdown() {
        let ended = [false, true].map(|after_the_stop| {
            let mut fx = fixture();
            let mut runner = fx.attach(T0);
            let host = Arc::clone(&fx.server.host);
            if after_the_stop {
                host.request_shutdown();
            }
            assert_eq!(host.request_detach_generation(), Some(1));
            host.request_shutdown();
            fx.tick(T0 + 10 * MS);
            assert_eq!(shut_down(fx), 0);
            let detaches = host.status().totals.detaches;
            (
                reply(&mut runner.stream),
                detaches[End::Shutdown.index()],
                detaches.iter().sum::<u64>(),
            )
        });
        let shutdown = || (Reply::Detach(Some(DetachReason::Shutdown)), 1, 1);
        assert_eq!(ended, [shutdown(), shutdown()]);
    }

    // ---- 25.7: the shutdown deadline ----
    //
    // These run `Server::shutdown` on the thread that created R. The ones
    // that hold something take its whole real deadline.

    /// Runs the shutdown of `fx`, returning the pins it gave up on.
    fn shut_down(fx: Fixture) -> u64 {
        let Fixture { server, _dir } = fx;
        let entered = Instant::now();
        let pins = server.shutdown(T0 + SEC);
        if pins > 0 {
            assert!(
                entered.elapsed() >= SHUTDOWN_DEADLINE,
                "gave up before the deadline"
            );
        }
        pins
    }

    /// Independent references are counted apart: a paused publisher's
    /// session, a filter held since before a Subscribe replaced it, and two
    /// ring tail handles on R of the same generation are four pins. The
    /// handles the session itself holds are none. Releasing everything
    /// afterwards unmaps and releases nothing.
    #[test]
    fn the_deadline_counts_each_reference_that_is_still_held() {
        let mut fx = fixture();
        let mut runner = fx.attach(T0);
        let host = Arc::clone(&fx.server.host);
        let live = &fx.server.live.as_ref().unwrap().session;
        let superseded = live.filter_full();
        let tails = [
            live.region.ring_tail(0).unwrap(),
            live.region.ring_tail(1).unwrap(),
        ];
        runner.subscribe(1);
        fx.tick(T0 + 10 * MS);
        assert!(
            fx.server.live.as_ref().unwrap().activation.is_some(),
            "the filter was replaced"
        );
        let session = host.session.load();

        assert_eq!(shut_down(fx), 4);

        assert_eq!(host.release_report().released, 0);
        assert_eq!(host.outstanding_pins(), 4);
        let [first, second] = tails;
        drop(first);
        assert_eq!(host.outstanding_pins(), 3);
        drop((session, superseded, second));
        assert_eq!(host.outstanding_pins(), 0);
        assert_eq!(reclaim_session_mappings(), 0);
        assert_eq!(host.release_report().released, 0);
    }

    /// A publisher inside an ordinary tap holds the session and its current
    /// filter: one pin. One that took its filter before a Subscribe replaced
    /// it holds that filter's own retirement up as well: two.
    #[test]
    fn a_tap_is_one_pin_and_two_with_a_replaced_filter() {
        for resubscribed in [false, true] {
            let mut fx = fixture();
            let mut runner = fx.attach(T0);
            let host = Arc::clone(&fx.server.host);
            let mut publisher = host.publisher();
            let tap = publisher.tap().unwrap();
            if resubscribed {
                runner.subscribe(1);
                fx.tick(T0 + 10 * MS);
                assert!(fx.server.live.as_ref().unwrap().activation.is_some());
            }
            assert_eq!(shut_down(fx), 1 + u64::from(resubscribed));
            drop(tap);
        }
    }

    /// A reference to the last filter of a session, held without the
    /// session, is one pin of its own; the session and R are released.
    #[test]
    fn a_current_filter_that_outlives_its_session_is_one_pin() {
        let mut fx = fixture();
        let _runner = fx.attach(T0);
        let host = Arc::clone(&fx.server.host);
        let current = fx.server.live.as_ref().unwrap().session.filter_full();

        assert_eq!(shut_down(fx), 1);

        assert_eq!(host.release_report().released, 1, "R does not wait for it");
        assert!(!current.is_subscribed());
        assert_eq!(host.outstanding_pins(), 1);
        drop(current);
        assert_eq!(host.outstanding_pins(), 0);
    }

    /// Mappings of R in this process whose file is `inode`.
    fn mappings_of(inode: u64) -> usize {
        let inode = inode.to_string();
        std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .filter(|line| {
                line.contains("memfd:mev-r")
                    && line.split_whitespace().nth(4) == Some(inode.as_str())
            })
            .count()
    }

    /// Descriptors of this process open on `file`'s file, its own included.
    fn descriptors_of(file: &File) -> usize {
        let identity = |file: std::fs::Metadata| (file.dev(), file.ino());
        let wanted = identity(file.metadata().unwrap());
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| std::fs::metadata(entry.ok()?.path()).ok())
            .filter(|metadata| identity(metadata.clone()) == wanted)
            .count()
    }

    /// R pinned by a handle alone, with no session reference, past the
    /// deadline: it stays mapped, its descriptor open and its pages
    /// allocated, after the handle is dropped and after the thread that
    /// created it has exited, which would otherwise hand it to the cleanup
    /// thread. With nothing held, the same shutdown unmaps it, closes the
    /// descriptor and releases every page.
    #[test]
    fn r_pinned_at_the_deadline_is_never_unmapped_or_released() {
        for held in [true, false] {
            let (host, file, tail, blocks) = std::thread::spawn(move || {
                let mut fx = fixture();
                let runner = fx.attach(T0);
                let host = Arc::clone(&fx.server.host);
                let region = &fx.server.live.as_ref().unwrap().session.region;
                let file = File::from(region.fd().try_clone_to_owned().unwrap());
                let tail = held.then(|| region.ring_tail(0).unwrap());
                // The runner's own mapping and descriptor go with it.
                drop(runner);
                let inode = file.metadata().unwrap().ino();
                let blocks = file.metadata().unwrap().blocks();
                assert!(blocks > 0);
                assert_eq!(mappings_of(inode), 1, "the validator's");
                assert_eq!(descriptors_of(&file), 2, "the validator's and this one");

                assert_eq!(shut_down(fx), u64::from(held));
                (host, file, tail, blocks)
            })
            .join()
            .unwrap();
            drop(tail);
            // Several rounds of the cleanup thread, had it been given R.
            std::thread::sleep(Duration::from_millis(500));
            let inode = file.metadata().unwrap().ino();
            let left = (
                mappings_of(inode),
                descriptors_of(&file),
                file.metadata().unwrap().blocks(),
            );
            let expected = if held { (1, 2, blocks) } else { (0, 1, 0) };
            assert_eq!(left, expected, "held {held}");
            assert_eq!(host.release_report().released, u64::from(!held));
        }
    }

    /// Last filters held on after their sessions are gone, as many as the
    /// session backlog allows, do not change who is admitted, and leave
    /// their list once dropped.
    #[test]
    fn held_current_filters_do_not_refuse_admissions() {
        let mut fx = fixture();
        let mut runners = Vec::new();
        let mut filters = Vec::new();
        for nth in 0..4u64 {
            let at = T0 + nth * 100 * SEC;
            runners.push(fx.attach(at));
            fx.tick(at + MS);
            let (sessions, _, current) = fx.server.host.retire_backlog(None);
            assert_eq!(sessions, 0, "attach {nth}");
            assert_eq!(current as u64, nth.min(2), "attach {nth}");
            assert!(fx.server.admission_room(), "attach {nth}");
            if nth < 2 {
                filters.push(fx.server.live.as_ref().unwrap().session.filter_full());
            }
        }
        drop(filters);
        fx.tick(T0 + 400 * SEC);
        assert_eq!(fx.server.host.retire_backlog(None).2, 0);
    }

    /// The verdict made for this thread by the one joining it, while this one
    /// is between two rounds (it is stuck in a callback, say). It stands when
    /// this thread resumes: nothing is installed any more, what was held is
    /// never released, even though it was let go before this thread ran
    /// again, and the rest is released as usual.
    #[test]
    fn a_verdict_made_for_a_stuck_thread_stands_when_it_resumes() {
        #[derive(Clone, Copy, Debug)]
        enum Held {
            Nothing,
            Tail,
            ReplacedFilter,
        }
        for held in [Held::Nothing, Held::Tail, Held::ReplacedFilter] {
            let mut fx = fixture();
            let mut runner = fx.attach(T0);
            let host = Arc::clone(&fx.server.host);
            let live = &fx.server.live.as_ref().unwrap().session;
            let tail = matches!(held, Held::Tail).then(|| live.region.ring_tail(0).unwrap());
            let filter = matches!(held, Held::ReplacedFilter).then(|| live.filter_full());
            if filter.is_some() {
                runner.subscribe(1);
                fx.tick(T0 + 10 * MS);
            }
            let pins = u64::from(!matches!(held, Held::Nothing));

            host.begin_teardown();
            host.decide_teardown();
            // The verdict is not made again.
            host.decide_teardown();
            assert_eq!(host.teardown_verdict(), Some(pins), "{held:?}");
            // This thread's own reference is no pin.
            assert_eq!(host.outstanding_pins(), pins, "{held:?}");
            assert!(!host.is_active(), "{held:?}");
            drop((tail, filter));
            assert_eq!(host.outstanding_pins(), 0, "{held:?}: let go");
            fx.tick(T0 + 20 * MS);
            assert_eq!(host.outstanding_pins(), 0, "{held:?}: resumed");

            let Fixture { server, _dir } = fx;
            assert_eq!(server.shutdown(T0 + SEC), pins, "{held:?}");
            assert_eq!(host.outstanding_pins(), 0, "{held:?}: shut down");
            assert_eq!(
                host.release_report().released,
                u64::from(!matches!(held, Held::Tail)),
                "{held:?}"
            );
            let detaches = host.status().totals.detaches;
            assert_eq!(detaches.iter().sum::<u64>(), 1, "{held:?}: counted once");
        }
    }

    /// A reference taken out of the live session before the deadline, and
    /// let go after it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Pin {
        /// A publisher inside a tap: the session.
        Tap,
        /// The last filter, without the session.
        CurrentFilter,
        /// A filter replaced by a Subscribe, without the session.
        ReplacedFilter,
        /// A handle on R, without the session.
        Mapping,
    }

    /// The pins are counted again when asked: what has been let go since the
    /// deadline is no longer one, and R stays all the same. So whether this
    /// thread made the verdict itself and left, or it was made for it while
    /// it was stuck, before and after it resumes.
    #[test]
    fn a_pin_let_go_after_the_deadline_is_no_longer_counted() {
        for pin in [
            Pin::Tap,
            Pin::CurrentFilter,
            Pin::ReplacedFilter,
            Pin::Mapping,
        ] {
            for stuck in [false, true] {
                let case = format!("{pin:?}, stuck {stuck}");
                let mut fx = fixture();
                let mut runner = fx.attach(T0);
                let host = Arc::clone(&fx.server.host);
                let live = &fx.server.live.as_ref().unwrap().session;
                let filter = matches!(pin, Pin::CurrentFilter | Pin::ReplacedFilter)
                    .then(|| live.filter_full());
                let tail = (pin == Pin::Mapping).then(|| live.region.ring_tail(0).unwrap());
                if pin == Pin::ReplacedFilter {
                    runner.subscribe(1);
                    fx.tick(T0 + 10 * MS);
                }
                let mut publisher = host.publisher();
                let tap = (pin == Pin::Tap).then(|| publisher.tap().unwrap());

                let Fixture { server, _dir } = fx;
                if stuck {
                    host.begin_teardown();
                    host.decide_teardown();
                    assert_eq!(host.teardown_verdict(), Some(1), "{case}");
                    assert_eq!(host.outstanding_pins(), 1, "{case}");
                    drop((tap, filter, tail));
                    assert_eq!(host.outstanding_pins(), 0, "{case}");
                    assert_eq!(server.shutdown(T0 + SEC), 1, "{case}: it stands");
                } else {
                    assert_eq!(server.shutdown(T0 + SEC), 1, "{case}");
                    // The thread has left; the holder has not.
                    assert_eq!(host.outstanding_pins(), 1, "{case}");
                    drop((tap, filter, tail));
                }
                assert_eq!(host.outstanding_pins(), 0, "{case}");
                // R was kept for a tap or a handle on it, not for a filter.
                let r_kept = matches!(pin, Pin::Tap | Pin::Mapping);
                assert_eq!(host.release_report().released, u64::from(!r_kept), "{case}");
            }
        }
    }

    /// Each R held on its own, with nothing else left of its session, needs
    /// a guard, and there is no limit to how many there are. Every Welcome
    /// makes room for one more before the session can be promoted.
    #[test]
    fn every_welcome_reserves_room_for_its_mapping_guard() {
        const SESSIONS: usize = RETIRED_MAPPINGS_CAP + 3;
        let mut fx = fixture();
        let host = Arc::clone(&fx.server.host);
        let mut tails = Vec::new();
        let mut runners = Vec::new();
        for (nth, at) in (0..SESSIONS).zip((T0..).step_by(100 * SEC as usize)) {
            let runner = fx.candidate(at);
            let (guards, room) = host.mapping_guards();
            assert_eq!(guards, nth);
            assert!(room > guards, "reserved before promotion {nth}");
            runner.control.announce_ready();
            fx.tick(at);
            assert_eq!(fx.live(), Some(runner.generation));
            let region = &fx.server.live.as_ref().unwrap().session.region;
            tails.push(region.ring_tail(0).unwrap());
            runners.push(runner);
            fx.tick(at + MS);
            assert_eq!(host.retire_backlog(None), (0, 0, 0), "only R is held");
        }
        assert_eq!(host.mapping_guards().0, SESSIONS);
        drop(tails);
        fx.tick(T0 + SESSIONS as u64 * 100 * SEC);
        assert_eq!(host.mapping_guards().0, 1, "the live session's");
        assert_eq!(shut_down(fx), 0);
    }

    // ---- 23.3: promotion ----

    /// A candidate seen ready by the round that starts exactly at its
    /// deadline is too late: it gets `Detach { watchdog }` and generation 1
    /// goes on.
    #[test]
    fn a_candidate_ready_at_its_deadline_is_not_promoted() {
        let mut fixture = fixture();
        let mut incumbent = fixture.attach(T0);
        let welcomed = T0 + 10 * SEC;
        let mut candidate = fixture.candidate(welcomed);
        assert_eq!(candidate.generation, 2);
        candidate.control.announce_ready();
        fixture.tick(welcomed + timing().ready_deadline_ns);
        assert_eq!(
            reply(&mut candidate.stream),
            Reply::Detach(Some(DetachReason::WatchdogTimeout))
        );
        fixture.assert_incumbent_kept(&mut incumbent);
    }

    /// The deadline is compared with the clock as it reads right before
    /// the swap, not with the time the round started at: a round that
    /// started one nanosecond early and reaches the candidate at its
    /// deadline does not promote it.
    #[test]
    fn a_deadline_reached_during_the_round_stops_the_promotion() {
        let mut fixture = fixture();
        let mut incumbent = fixture.attach(T0);
        let welcomed = T0 + 10 * SEC;
        let mut candidate = fixture.candidate(welcomed);
        candidate.control.announce_ready();
        let deadline = welcomed + timing().ready_deadline_ns;
        fixture.tick_at(deadline - 1, deadline);
        assert_eq!(
            reply(&mut candidate.stream),
            Reply::Detach(Some(DetachReason::WatchdogTimeout))
        );
        fixture.assert_incumbent_kept(&mut incumbent);
    }

    // ---- design 30: the excluded (BAM) URL ----

    /// Called with a line as it is logged.
    type LineHook = Box<dyn Fn(&str)>;

    thread_local! {
        /// The host's lines logged by this thread while it has a [`Capture`].
        static CAPTURED: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
        /// Runs inside the logger, with every captured line.
        static IN_LOGGER: RefCell<Option<LineHook>> = const { RefCell::new(None) };
    }

    /// The process's logger. It is off on every thread without a [`Capture`],
    /// so the other tests log nothing.
    struct ThreadLogger;

    impl log::Log for ThreadLogger {
        fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
            metadata.target() == LOG_TARGET && CAPTURED.with(|lines| lines.borrow().is_some())
        }

        fn log(&self, record: &log::Record<'_>) {
            if !self.enabled(record.metadata()) {
                return;
            }
            let line = record.args().to_string();
            IN_LOGGER.with(|hook| {
                if let Some(hook) = hook.borrow().as_ref() {
                    hook(&line);
                }
            });
            CAPTURED.with(|lines| {
                if let Some(lines) = lines.borrow_mut().as_mut() {
                    lines.push(line);
                }
            });
        }

        fn flush(&self) {}
    }

    struct Capture;

    impl Capture {
        fn start() -> Self {
            static INSTALL: std::sync::Once = std::sync::Once::new();
            INSTALL.call_once(|| {
                log::set_logger(&ThreadLogger).unwrap();
                log::set_max_level(log::LevelFilter::Info);
            });
            CAPTURED.with(|lines| *lines.borrow_mut() = Some(Vec::new()));
            Self
        }

        /// Takes the lines logged since the last call, those with `part`.
        fn take(&self, part: &str) -> Vec<String> {
            let mut lines = CAPTURED
                .with(|lines| lines.borrow_mut().replace(Vec::new()))
                .unwrap();
            lines.retain(|line| line.contains(part));
            lines
        }

        /// The refusals for the excluded URL logged since the last call.
        fn take_excluded(&self) -> Vec<String> {
            self.take("a BAM URL is set")
        }
    }

    impl Drop for Capture {
        fn drop(&mut self) {
            IN_LOGGER.with(|hook| *hook.borrow_mut() = None);
            CAPTURED.with(|lines| *lines.borrow_mut() = None);
        }
    }

    // ---- budget ends and their causes ----

    /// The operator lines about the end of a session.
    const ENDED: &str = " ended (reason index ";
    /// Index of a budget end.
    const BUDGET: usize = 5;

    /// The budget ends counted by cause: tap share, wake limits,
    /// subscription keys. The total must be their sum.
    fn budget_ends(host: &Host) -> [u64; 3] {
        let totals = host.stats.totals();
        let causes = [
            totals.detach_budget_tap_share,
            totals.detach_budget_wake_limits,
            totals.detach_budget_subscription_keys,
        ];
        assert_eq!(totals.detaches[BUDGET], causes.iter().sum::<u64>());
        causes
    }

    /// A publisher that found its thread at `observed_ppm`, over its share.
    fn cross(host: &Host, generation: u64, observed_ppm: u64) {
        host.post_budget_detach(crate::quota::Crossing {
            generation,
            observed_ppm,
        });
    }

    /// The request of `mevStatus` for the wake limits of the live session.
    fn over_wake_limits(host: &Host) {
        let live = host.session.load_full().unwrap();
        live.budget.post_wake_limits(live.generation);
    }

    /// What ends the live session for a budget in the next round.
    #[derive(Clone, Copy, Debug)]
    enum Cause {
        TapShare,
        WakeLimits,
        Keys(FilterError),
    }

    impl Cause {
        fn raise(self, fx: &mut Fixture, runner: &mut Runner) {
            match self {
                Self::TapShare => cross(&fx.server.host, runner.generation, 25_000),
                Self::WakeLimits => over_wake_limits(&fx.server.host),
                Self::Keys(error) => {
                    fx.server.faults.filter = Some(error);
                    runner.subscribe(1);
                }
            }
        }
    }

    /// Each cause ends the session with the one wire code, adds to its own
    /// count only, which is there before the logger is called, and is named
    /// in the one line. The session attached next has none of it.
    #[test]
    fn a_budget_end_is_counted_and_logged_with_its_cause() {
        for (cause, counted, detail) in [
            (
                Cause::TapShare,
                [1, 0, 0],
                "tap_share: measured 25000 ppm, limit 20000 ppm",
            ),
            (Cause::WakeLimits, [0, 1, 0], "wake_limits"),
            (
                Cause::Keys(FilterError::ProbeLimit),
                [0, 0, 1],
                "subscription_keys: the keys could not be placed within the probe limit",
            ),
            (
                Cause::Keys(FilterError::Alloc),
                [0, 0, 1],
                "subscription_keys: the key table could not be allocated",
            ),
        ] {
            let log = Capture::start();
            let mut fx = fixture();
            let host = Arc::clone(&fx.server.host);
            let mut runner = fx.attach(T0);
            assert_eq!(budget_ends(&host), [0; 3], "{cause:?}");
            let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
            let hook: LineHook = {
                let (host, seen) = (Arc::clone(&host), Arc::clone(&seen));
                Box::new(move |line: &str| {
                    if line.contains(ENDED) {
                        seen.lock().unwrap().push(budget_ends(&host));
                    }
                })
            };
            IN_LOGGER.with(|slot| *slot.borrow_mut() = Some(hook));

            cause.raise(&mut fx, &mut runner);
            fx.tick(T0 + 10 * MS);

            assert_eq!(fx.live(), None, "{cause:?}");
            assert_eq!(
                reply(&mut runner.stream),
                Reply::Detach(Some(DetachReason::Budget)),
                "{cause:?}"
            );
            assert_eq!(*seen.lock().unwrap(), [counted], "{cause:?}: in the logger");
            assert_eq!(budget_ends(&host), counted, "{cause:?}");
            // The gauge has the share of the line, and keeps it below.
            let last_ppm = || host.stats.totals().last_tap_share_detach_ppm;
            let expected_ppm = counted[0] * 25_000;
            assert_eq!(last_ppm(), expected_ppm, "{cause:?}");
            assert_eq!(
                log.take(ENDED),
                [format!(
                    "mev session 1 ended (reason index 5, cause {detail})"
                )]
            );

            let mut next = fx.attach(T0 + 10 * SEC);
            fx.tick(T0 + 10 * SEC + MS);
            assert_eq!(fx.live(), Some(2), "{cause:?}");
            assert_eq!(reply(&mut next.stream), Reply::Nothing, "{cause:?}");
            assert_eq!(budget_ends(&host), counted, "{cause:?}");
            assert_eq!(shut_down(fx), 0);
            let ended = log.take(ENDED);
            assert_eq!(ended, ["mev session 2 ended (reason index 6)"]);
            let detaches = host.stats.totals().detaches;
            assert_eq!(detaches.iter().sum::<u64>(), 2, "{cause:?}");
            assert_eq!(last_ppm(), expected_ppm, "{cause:?}");
        }
    }

    /// A publisher over its tap share is stopped in its post, before or after
    /// its share is recorded. A wake request made meanwhile ends the session
    /// in the next round, told, logged and counted once, with the publisher
    /// still stopped. When it goes on, the session attached since has none
    /// of its request.
    #[test]
    fn a_publisher_stopped_in_its_post_does_not_hold_up_a_wake_request() {
        use {
            crate::detach::pause::{self, Stage},
            std::thread,
        };
        for stage in [Stage::BeforeFreeze, Stage::AfterFreeze] {
            let log = Capture::start();
            // Any tap is over this share, once its window has closed.
            let mut fx = fixture_with(|config| config.timing.tap_share_ppm = 0);
            let host = Arc::clone(&fx.server.host);
            let mut runner = fx.attach(T0);
            let mut next = thread::scope(|scope| {
                let (arm, paused) = pause::stop_at(stage);
                let publishing = Arc::clone(&host);
                let publisher = scope.spawn(move || {
                    arm();
                    let mut publisher = publishing.publisher();
                    let tap = publisher.tap().unwrap();
                    thread::sleep(Duration::from_millis(1));
                    drop(tap);
                    // The next tap of a later window closes it.
                    let window_ns = publishing.config().timing.tap_share_window_ns;
                    thread::sleep(Duration::from_nanos(window_ns));
                    drop(publisher.tap().unwrap());
                });
                paused.wait();
                over_wake_limits(&host);
                fx.tick(T0 + 10 * MS);

                assert_eq!(fx.live(), None, "{stage:?}: held up");
                assert_eq!(
                    reply(&mut runner.stream),
                    Reply::Detach(Some(DetachReason::Budget)),
                    "{stage:?}"
                );
                assert_eq!(
                    log.take(ENDED),
                    ["mev session 1 ended (reason index 5, cause wake_limits)"],
                    "{stage:?}"
                );
                assert_eq!(budget_ends(&host), [0, 1, 0], "{stage:?}");

                let next = fx.attach(T0 + 10 * SEC);
                assert!(!publisher.is_finished(), "{stage:?}");
                drop(paused);
                publisher.join().unwrap();
                next
            });
            fx.tick(T0 + 10 * SEC + MS);
            assert_eq!(fx.live(), Some(2), "{stage:?}");
            assert_eq!(reply(&mut next.stream), Reply::Nothing, "{stage:?}");
            assert_eq!(budget_ends(&host), [0, 1, 0], "{stage:?}");
            assert!(log.take(ENDED).is_empty(), "{stage:?}");
            assert_eq!(shut_down(fx), 0);
            let detaches = host.stats.totals().detaches;
            assert_eq!(detaches.iter().sum::<u64>(), 2, "{stage:?}");
        }
    }

    /// With both requests there before the round, the session ends for the
    /// tap share in either order of the posts, and only that gets the count
    /// and the line of the end.
    #[test]
    fn the_tap_share_comes_before_the_wake_limits_in_either_order() {
        let ended = [false, true].map(|wake_first| {
            let log = Capture::start();
            let mut fx = fixture();
            let host = Arc::clone(&fx.server.host);
            let mut runner = fx.attach(T0);
            if wake_first {
                over_wake_limits(&host);
            }
            cross(&host, 1, 25_000);
            if !wake_first {
                over_wake_limits(&host);
            }
            fx.tick(T0 + 10 * MS);
            assert_eq!(fx.live(), None);
            assert_eq!(
                reply(&mut runner.stream),
                Reply::Detach(Some(DetachReason::Budget))
            );
            (budget_ends(&host), log.take(ENDED))
        });
        let line = "mev session 1 ended (reason index 5, cause tap_share: measured 25000 ppm, \
                    limit 20000 ppm)";
        let tap_share = || ([1, 0, 0], vec![line.to_owned()]);
        assert_eq!(ended, [tap_share(), tap_share()]);
    }

    /// What is requested while the key table of a Subscribe that fails is
    /// built is seen by the decision that follows, and selected over the keys.
    /// After a stop the session is still live for the shutdown to end. One
    /// end, one line and one count in every case.
    #[test]
    fn a_request_made_while_a_subscribe_fails_comes_before_the_keys() {
        const TAP: &str = "5, cause tap_share: measured 25000 ppm, limit 20000 ppm";
        const WAKE: &str = "5, cause wake_limits";
        const KEYS: &str = "5, cause subscription_keys: the key table could not be allocated";
        let tap = |host: &Host| cross(host, 1, 25_000);
        let admin = |host: &Host| assert_eq!(host.request_detach_generation(), Some(1));
        let cases: [(&str, DuringFilter, Option<u64>, DetachReason, &str); 7] = [
            ("none", Box::new(|_| {}), None, DetachReason::Budget, KEYS),
            ("tap", Box::new(tap), None, DetachReason::Budget, TAP),
            (
                "wake",
                Box::new(over_wake_limits),
                None,
                DetachReason::Budget,
                WAKE,
            ),
            (
                "wake, tap",
                Box::new(move |host| {
                    over_wake_limits(host);
                    tap(host);
                }),
                None,
                DetachReason::Budget,
                TAP,
            ),
            (
                "admin",
                Box::new(admin),
                None,
                DetachReason::Administrative,
                "4",
            ),
            (
                "tap, wake, admin",
                Box::new(move |host| {
                    tap(host);
                    over_wake_limits(host);
                    admin(host);
                }),
                None,
                DetachReason::Administrative,
                "4",
            ),
            (
                "tap, admin, stop",
                Box::new(move |host| {
                    tap(host);
                    admin(host);
                    host.request_shutdown();
                }),
                Some(1),
                DetachReason::Shutdown,
                "6",
            ),
        ];
        let (mut ended, mut expected) = (Vec::new(), Vec::new());
        for (name, during, live, reason, line) in cases {
            let log = Capture::start();
            let mut fx = fixture();
            let host = Arc::clone(&fx.server.host);
            let mut runner = fx.attach(T0);
            fx.server.faults.filter = Some(FilterError::Alloc);
            fx.server.faults.during_filter = Some(during);
            runner.subscribe(1);
            fx.tick(T0 + 10 * MS);
            let live_after = fx.live();
            assert_eq!(host.stats.totals().subscriptions, 0, "{name}");
            assert_eq!(shut_down(fx), 0, "{name}");
            assert_eq!(host.stats.totals().detaches.iter().sum::<u64>(), 1);
            let told = reply(&mut runner.stream);
            ended.push((name, live_after, told, log.take(ENDED)));
            expected.push((
                name,
                live,
                Reply::Detach(Some(reason)),
                vec![format!("mev session 1 ended (reason index {line})")],
            ));
        }
        assert_eq!(ended, expected);
    }

    /// A session replaced with a budget request pending ends as replaced,
    /// counted before the logger hears of its successor, which goes on.
    #[test]
    fn a_budget_request_of_a_replaced_session_ends_nothing() {
        let log = Capture::start();
        let mut fx = fixture();
        let host = Arc::clone(&fx.server.host);
        let mut first = fx.attach(T0);
        let mut second = fx.candidate(T0 + 10 * SEC);
        second.control.announce_ready();
        let _ = log.take("");
        let replaced = Arc::new(AtomicU64::new(0));
        let hook: LineHook = {
            let (host, replaced) = (Arc::clone(&host), Arc::clone(&replaced));
            Box::new(move |line: &str| {
                if line == "mev session 2 attached" {
                    let detaches = host.stats.totals().detaches;
                    replaced.store(detaches[End::Replaced.index()], Relaxed);
                }
            })
        };
        IN_LOGGER.with(|slot| *slot.borrow_mut() = Some(hook));

        cross(&host, 1, 25_000);
        fx.tick(T0 + 10 * SEC);
        cross(&host, 1, 25_000);
        fx.tick(T0 + 10 * SEC + MS);

        assert_eq!((fx.live(), fx.published()), (Some(2), Some(2)));
        assert_eq!(replaced.load(Relaxed), 1, "counted before it was logged");
        assert_eq!(
            reply(&mut first.stream),
            Reply::Detach(Some(DetachReason::Replaced))
        );
        assert_eq!(reply(&mut second.stream), Reply::Nothing);
        assert_eq!(budget_ends(&host), [0; 3]);
        assert_eq!(log.take(ENDED), ["mev session 1 ended (reason index 1)"]);
    }

    /// `mevDetach` comes before a budget request, and a stop before both:
    /// the budget is then neither counted nor logged.
    #[test]
    fn an_administrative_detach_and_a_stop_come_before_a_budget_end() {
        for stop in [false, true] {
            let log = Capture::start();
            let mut fx = fixture();
            let host = Arc::clone(&fx.server.host);
            let mut runner = fx.attach(T0);
            cross(&host, 1, 25_000);
            assert_eq!(host.request_detach_generation(), Some(1));
            if stop {
                host.request_shutdown();
            }
            fx.tick(T0 + 10 * MS);
            let (end, reason) = if stop {
                assert_eq!(shut_down(fx), 0);
                (End::Shutdown, DetachReason::Shutdown)
            } else {
                (End::Administrative, DetachReason::Administrative)
            };
            assert_eq!(reply(&mut runner.stream), Reply::Detach(Some(reason)));
            assert_eq!(budget_ends(&host), [0; 3], "stop {stop}");
            let detaches = host.stats.totals().detaches;
            assert_eq!(detaches[end.index()], 1, "stop {stop}");
            assert_eq!(detaches.iter().sum::<u64>(), 1, "stop {stop}");
            assert_eq!(
                log.take(ENDED),
                [format!(
                    "mev session 1 ended (reason index {})",
                    end.index()
                )]
            );
        }
    }

    /// A budget end that finds the session cleared by the teardown deadline
    /// is the shutdown that did it: the runner and the log are told so, it
    /// was counted once by the teardown, and no budget cause is anywhere.
    #[test]
    fn a_budget_end_that_loses_to_the_teardown_is_the_shutdown() {
        for cause in [
            Cause::TapShare,
            Cause::WakeLimits,
            Cause::Keys(FilterError::ProbeLimit),
        ] {
            let log = Capture::start();
            let mut fx = fixture();
            let host = Arc::clone(&fx.server.host);
            let mut runner = fx.attach(T0);
            cause.raise(&mut fx, &mut runner);
            host.begin_teardown();
            host.decide_teardown();

            fx.tick(T0 + 10 * MS);

            assert_eq!(fx.live(), None, "{cause:?}");
            assert_eq!(
                reply(&mut runner.stream),
                Reply::Detach(Some(DetachReason::Shutdown)),
                "{cause:?}"
            );
            assert_eq!(shut_down(fx), 0);
            assert_eq!(budget_ends(&host), [0; 3], "{cause:?}");
            let last_ppm = host.stats.totals().last_tap_share_detach_ppm;
            assert_eq!(last_ppm, 0, "{cause:?}: the share ended nothing");
            let detaches = host.stats.totals().detaches;
            assert_eq!(detaches[End::Shutdown.index()], 1, "{cause:?}");
            assert_eq!(detaches.iter().sum::<u64>(), 1, "{cause:?}");
            assert_eq!(
                log.take(ENDED),
                ["mev session 1 ended (reason index 6)"],
                "{cause:?}"
            );
        }
    }

    /// Whichever of the two ends the session, the final interval has that
    /// one end, with its cause if it is a budget, and nothing else.
    #[cfg(feature = "dev-context-only-utils")]
    #[test]
    fn the_final_interval_has_the_end_that_took_effect() {
        use crate::service::{Window, arm, report_final};
        for lost in [false, true] {
            let mut fx = fixture();
            let host = Arc::clone(&fx.server.host);
            arm(&host, Window::new(host.stats.slot_count()).unwrap());
            host.capture_feed_samples();
            let _runner = fx.attach(T0);
            cross(&host, 1, 25_000);
            if lost {
                host.begin_teardown();
                host.decide_teardown();
            }
            fx.tick(T0 + 10 * MS);
            assert_eq!(shut_down(fx), 0);
            report_final(&host, 0);

            let samples = host.feed_samples();
            assert_eq!(samples.len(), 1, "lost {lost}: {samples:?}");
            let last = &samples[0];
            let index = if lost { End::Shutdown.index() } else { BUDGET };
            let mut detaches = [0; 8];
            detaches[index] = 1;
            assert_eq!(last.detaches, detaches, "lost {lost}");
            assert_eq!(
                (
                    last.detach_budget_tap_share,
                    last.detach_budget_wake_limits,
                    last.detach_budget_subscription_keys,
                ),
                (i64::from(!lost), 0, 0),
                "lost {lost}"
            );
            let expected_ppm = if lost { 0 } else { 25_000 };
            assert_eq!(last.last_tap_share_detach_ppm, expected_ppm);
        }
    }

    /// The deadline passes and the final interval is taken while the session
    /// thread is in the middle of a budget end, stopped at the gate lock:
    /// the interval has that end, with its cause, and no shutdown.
    #[cfg(feature = "dev-context-only-utils")]
    #[test]
    fn a_final_interval_during_a_budget_end_has_that_end() {
        use {
            crate::service::{Window, arm, report_final},
            std::thread,
        };
        let mut fx = fixture();
        let host = Arc::clone(&fx.server.host);
        arm(&host, Window::new(host.stats.slot_count()).unwrap());
        host.capture_feed_samples();
        let mut runner = fx.attach(T0);
        cross(&host, 1, 25_000);
        let held = std::sync::Barrier::new(2);
        thread::scope(|scope| {
            scope.spawn(|| {
                // Released by a failed assertion too.
                let gate = crate::global::gate_lock();
                held.wait();
                let deadline = Instant::now() + Duration::from_secs(10);
                while budget_ends(&host) != [1, 0, 0] {
                    assert!(Instant::now() < deadline, "not counted ahead of the gate");
                    thread::sleep(Duration::from_millis(1));
                }
                scope.spawn(|| {
                    host.begin_teardown();
                    host.decide_teardown();
                    report_final(&host, 0);
                });
                drop(gate);
            });
            held.wait();
            fx.tick(T0 + 10 * MS);
        });

        assert_eq!(
            reply(&mut runner.stream),
            Reply::Detach(Some(DetachReason::Budget))
        );
        let samples = host.feed_samples();
        assert_eq!(samples.len(), 1, "{samples:?}");
        assert_eq!(samples[0].detaches, [0, 0, 0, 0, 0, 1, 0, 0]);
        assert_eq!(samples[0].detach_budget_tap_share, 1);
        assert_eq!(samples[0].last_tap_share_detach_ppm, 25_000);
        assert_eq!(host.stats.totals().detaches, [0, 0, 0, 0, 0, 1, 0, 0]);
    }

    fn excluded_url() -> Arc<arc_swap::ArcSwap<Option<String>>> {
        Arc::new(arc_swap::ArcSwap::from_pointee(None))
    }

    fn set(url: &arc_swap::ArcSwap<Option<String>>, value: Option<&str>) {
        url.store(Arc::new(value.map(str::to_owned)));
    }

    /// While the excluded URL is set, a ready candidate is told
    /// `Administrative` and dropped like any other pending one: the session
    /// in place keeps publishing, and the attempt is charged as a short
    /// session. Once the URL is cleared, the next candidate is promoted and
    /// replaces the incumbent as usual.
    #[test]
    fn a_ready_candidate_is_refused_while_the_excluded_url_is_set() {
        let log = Capture::start();
        let url = excluded_url();
        let mut fixture = fixture_with(|config| config.excluded_url = Some(Arc::clone(&url) as _));
        let mut incumbent = fixture.attach(T0);
        set(&url, Some("http://bam.example:50055"));
        let welcomed = T0 + 10 * SEC;
        let mut candidate = fixture.candidate(welcomed);
        candidate.control.announce_ready();
        let wait_ns = fixture.server.rate.wait_ns;
        fixture.tick(welcomed);
        assert_eq!(
            reply(&mut candidate.stream),
            Reply::Detach(Some(DetachReason::Administrative))
        );
        fixture.assert_incumbent_kept(&mut incumbent);
        assert_eq!(fixture.server.rate.wait_ns, 2 * wait_ns, "short session");
        assert!(fixture.server.rate.next_allowed_ns >= welcomed + 2 * wait_ns);
        assert_eq!(log.take_excluded().len(), 1);
        assert!(fixture.server.excluded_logged);

        set(&url, None);
        let later = fixture.server.rate.next_allowed_ns.max(welcomed + 10 * SEC);
        let next = fixture.candidate(later);
        next.control.announce_ready();
        fixture.tick(later);
        assert_eq!(
            (fixture.live(), fixture.published()),
            (Some(next.generation), Some(next.generation))
        );
        assert_eq!(fixture.server.host.stats.attaches.load(Relaxed), 2);
        assert_eq!(
            reply(&mut incumbent.stream),
            Reply::Detach(Some(DetachReason::Replaced))
        );
        assert!(!fixture.server.excluded_logged);
    }

    /// A refusal whose line the limit left out is not taken for reported:
    /// the first one with room again is logged although no runner was
    /// attached in between, and those after it are not.
    #[test]
    fn an_excluded_url_refusal_is_logged_once_there_is_room() {
        const URL: Option<&str> = Some("http://bam.example:50055");
        fn refuse(fx: &mut Fixture, at: u64) {
            let mut candidate = fx.candidate(at);
            candidate.control.announce_ready();
            fx.tick(at);
            assert_eq!(
                reply(&mut candidate.stream),
                Reply::Detach(Some(DetachReason::Administrative))
            );
        }
        let log = Capture::start();
        let url = excluded_url();
        let mut fx = fixture_with(|config| {
            config.excluded_url = Some(Arc::clone(&url) as _);
            config.timing.attach_interval_ns = 1;
            config.timing.attach_backoff_max_ns = 1;
        });
        let mut runners = Vec::new();
        for nth in 0..4 {
            set(&url, URL);
            refuse(&mut fx, T0 + nth * SEC);
            assert_eq!(log.take_excluded().len(), 1, "refusal {nth}");
            assert!(fx.server.excluded_logged);
            set(&url, None);
            runners.push(fx.attach(T0 + nth * SEC + MS));
            assert!(!fx.server.excluded_logged);
        }

        set(&url, URL);
        for at in [T0 + 10 * SEC, T0 + 60 * SEC - 1] {
            refuse(&mut fx, at);
            assert!(log.take_excluded().is_empty());
            assert!(!fx.server.excluded_logged);
        }
        refuse(&mut fx, T0 + 60 * SEC);
        let lines = log.take_excluded();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].ends_with(" (2 earlier lines of this kind suppressed)"),
            "{lines:?}"
        );
        assert!(fx.server.excluded_logged);
        // There is room for this one, but the refusal is reported already.
        refuse(&mut fx, T0 + 70 * SEC);
        assert!(log.take_excluded().is_empty());
        assert_eq!(fx.server.host.stats.attaches.load(Relaxed), 4);
    }

    /// A refusal's line takes its room when it is logged, not when its round
    /// started: the oldest of four, logged 10 s into its round, keeps its
    /// room until 60 s after that. Then a refusal is logged although no
    /// runner was attached in between, and the next is not.
    #[test]
    fn a_refusal_logged_late_in_its_round_keeps_its_room_from_then() {
        const URL: Option<&str> = Some("http://bam.example:50055");
        /// A refusal in a round of `round_ns` that gets to it at `clock_ns`.
        fn refuse(fx: &mut Fixture, round_ns: u64, clock_ns: u64) {
            let mut candidate = fx.candidate(round_ns);
            candidate.control.announce_ready();
            fx.tick_at(round_ns, clock_ns);
            assert_eq!(
                reply(&mut candidate.stream),
                Reply::Detach(Some(DetachReason::Administrative))
            );
        }
        let log = Capture::start();
        let url = excluded_url();
        let mut fx = fixture_with(|config| {
            config.excluded_url = Some(Arc::clone(&url) as _);
            config.timing.attach_interval_ns = 1;
            config.timing.attach_backoff_max_ns = 1;
        });
        let logged_ns = T0 + 10 * SEC;
        let mut runners = Vec::new();
        for (round_ns, clock_ns) in [
            (T0, logged_ns),
            (T0 + 20 * SEC, T0 + 20 * SEC),
            (T0 + 30 * SEC, T0 + 30 * SEC),
            (T0 + 40 * SEC, T0 + 40 * SEC),
        ] {
            set(&url, URL);
            refuse(&mut fx, round_ns, clock_ns);
            assert_eq!(log.take_excluded().len(), 1, "at {clock_ns}");
            set(&url, None);
            runners.push(fx.attach(clock_ns + SEC));
        }

        set(&url, URL);
        let reopens_ns = logged_ns + 60 * SEC;
        for at in [T0 + 60 * SEC, reopens_ns - 1] {
            refuse(&mut fx, at, at);
            let early_ns = reopens_ns - at;
            let lines = log.take_excluded();
            assert!(lines.is_empty(), "{early_ns} ns early: {lines:?}");
            assert!(!fx.server.excluded_logged);
        }
        refuse(&mut fx, reopens_ns, reopens_ns);
        let lines = log.take_excluded();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].ends_with(" (2 earlier lines of this kind suppressed)"),
            "{lines:?}"
        );
        // There is room again, but the refusal is reported already.
        let later_ns = T0 + 80 * SEC;
        refuse(&mut fx, later_ns, later_ns);
        assert!(log.take_excluded().is_empty());
        assert_eq!(fx.server.host.stats.attaches.load(Relaxed), 4);
    }

    /// The limit is reached by the step that gets to it or past it, and by no
    /// later one.
    #[test]
    fn admission_closes_once_however_many_releases_fail_together() {
        for (before, now, max, closes) in [
            (0, 1, 1, true),
            (0, 1, 2, false),
            (1, 2, 2, true),
            (0, 3, 2, true),
            (2, 3, 2, false),
            (3, 7, 2, false),
        ] {
            assert_eq!(
                closes_admission(before, now, max),
                closes,
                "{before} to {now} of {max}"
            );
        }
    }

    /// The URL is read at the swap, not at the Welcome: one set while the
    /// candidate is welcomed and cleared before it is ready does not keep
    /// it from being promoted; one set after the Welcome refuses it.
    #[test]
    fn the_excluded_url_is_read_when_the_candidate_is_ready() {
        for set_at_ready in [false, true] {
            let url = excluded_url();
            let mut fixture =
                fixture_with(|config| config.excluded_url = Some(Arc::clone(&url) as _));
            set(&url, (!set_at_ready).then_some("https://203.0.113.1:50056"));
            let mut candidate = fixture.candidate(T0);
            set(&url, set_at_ready.then_some("https://203.0.113.1:50056"));
            candidate.control.announce_ready();
            fixture.tick(T0);
            if set_at_ready {
                assert_eq!(fixture.live(), None);
                assert_eq!(fixture.published(), None);
                assert!(fixture.server.pending.is_none(), "the candidate is gone");
                assert_eq!(
                    reply(&mut candidate.stream),
                    Reply::Detach(Some(DetachReason::Administrative))
                );
                assert_eq!(fixture.server.host.stats.attaches.load(Relaxed), 0);
            } else {
                assert_eq!(fixture.live(), Some(candidate.generation));
                assert_eq!(reply(&mut candidate.stream), Reply::Nothing);
            }
        }
    }

    /// A candidate that announced readiness and then shut down its sending
    /// side, or closed, is not swapped in: generation 1 goes on, and the
    /// candidate is dropped without a frame.
    #[test]
    fn a_ready_candidate_that_hung_up_is_not_promoted() {
        for closes in [false, true] {
            let mut fixture = fixture();
            let mut incumbent = fixture.attach(T0);
            let welcomed = T0 + 10 * SEC;
            let candidate = fixture.candidate(welcomed);
            candidate.control.announce_ready();
            // The mapping and its handles stay; only the connection ends.
            let Runner { stream: gone, .. } = candidate;
            let half_closed = if closes {
                drop(gone);
                None
            } else {
                gone.shutdown(Shutdown::Write).unwrap();
                Some(gone)
            };
            fixture.tick(welcomed + MS);
            fixture.assert_incumbent_kept(&mut incumbent);
            if let Some(mut stream) = half_closed {
                assert_eq!(reply(&mut stream), Reply::Closed, "no frame for it");
            }
        }
    }

    /// The checks of 23.3 turn nobody else away: ready one nanosecond
    /// before the deadline, with the connection open, the candidate
    /// replaces generation 1.
    #[test]
    fn a_ready_candidate_inside_its_deadline_replaces_the_incumbent() {
        let mut fixture = fixture();
        let mut incumbent = fixture.attach(T0);
        let welcomed = T0 + 10 * SEC;
        let mut candidate = fixture.candidate(welcomed);
        candidate.control.announce_ready();
        fixture.tick(welcomed + timing().ready_deadline_ns - 1);
        assert_eq!((fixture.live(), fixture.published()), (Some(2), Some(2)));
        assert_eq!(
            reply(&mut incumbent.stream),
            Reply::Detach(Some(DetachReason::Replaced))
        );
        assert_eq!(reply(&mut candidate.stream), Reply::Nothing);
    }

    /// The ready deadline runs from the queued Welcome (a fresh reading
    /// after the preparation), not from the admission's charge: with a
    /// preparation that took half a second the candidate still has its
    /// whole two seconds, while the rate limit and the back-off go by the
    /// charge. The deadline it got is then enforced at the swap like any
    /// other.
    #[test]
    fn the_ready_deadline_runs_from_the_queued_welcome() {
        const TOOK: u64 = 500 * MS;
        let welcomed = T0 + 10 * SEC;
        let deadline = welcomed + TOOK + timing().ready_deadline_ns;
        for in_time in [true, false] {
            let mut fixture = fixture();
            let mut incumbent = fixture.attach(T0);
            let mut candidate = fixture.candidate_prepared_in(welcomed, TOOK);
            let pending = fixture.server.pending.as_ref().unwrap();
            assert_eq!(
                (pending.welcome_ns, pending.deadline_ns),
                (welcomed, deadline)
            );
            assert_eq!(fixture.server.rate.next_allowed_ns, welcomed + SEC);
            candidate.control.announce_ready();
            if in_time {
                // Past two seconds from the charge, inside its own two.
                fixture.tick(deadline - 1);
                assert_eq!((fixture.live(), fixture.published()), (Some(2), Some(2)));
                let live = fixture.server.live.as_ref().unwrap();
                assert_eq!(live.attached_ns, welcomed, "the back-off's time");
                assert_eq!(
                    reply(&mut incumbent.stream),
                    Reply::Detach(Some(DetachReason::Replaced))
                );
            } else {
                // The round starts in time; the clock at the swap does not.
                fixture.tick_at(deadline - 1, deadline);
                assert_eq!(
                    reply(&mut candidate.stream),
                    Reply::Detach(Some(DetachReason::WatchdogTimeout))
                );
                fixture.assert_incumbent_kept(&mut incumbent);
            }
        }
    }

    /// A hang-up check that could not be made (its `poll` interrupted
    /// every time) decides nothing: the ready candidate is neither swapped
    /// in nor dropped, and the next round checks again, the deadline
    /// first.
    #[test]
    fn an_interrupted_hang_up_check_leaves_the_candidate_pending() {
        let welcomed = T0 + 10 * SEC;
        for promoted_later in [true, false] {
            let mut fixture = fixture();
            let mut incumbent = fixture.attach(T0);
            let mut candidate = fixture.candidate(welcomed);
            candidate.control.announce_ready();
            fixture.server.faults.peer_end.push(None);
            fixture.tick(welcomed + MS);
            assert!(fixture.server.faults.peer_end.is_empty(), "it was asked");
            assert!(fixture.server.pending.is_some(), "still pending");
            assert_eq!((fixture.live(), fixture.published()), (Some(1), Some(1)));
            assert_eq!(reply(&mut candidate.stream), Reply::Nothing);
            assert_eq!(reply(&mut incumbent.stream), Reply::Nothing);

            if promoted_later {
                fixture.tick(welcomed + 2 * MS);
                assert_eq!((fixture.live(), fixture.published()), (Some(2), Some(2)));
            } else {
                fixture.tick(welcomed + timing().ready_deadline_ns);
                assert_eq!(
                    reply(&mut candidate.stream),
                    Reply::Detach(Some(DetachReason::WatchdogTimeout))
                );
                fixture.assert_incumbent_kept(&mut incumbent);
            }
        }
    }

    // ---- 23.4: pacing ----

    /// `accept` failing for want of a resource backs the listener off for
    /// a bounded time: no further `accept` and no interest in the listener
    /// until then, with a connection waiting in the backlog all along. The
    /// live session is served meanwhile (its Subscribe is taken and
    /// acknowledged), and the waiting connection is taken afterwards.
    #[test]
    fn a_resource_error_at_accept_backs_the_listener_off_and_spares_the_session() {
        for errno in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            let mut fixture = fixture();
            let mut live = fixture.attach(T0);
            let mut waiting = fixture.connect();
            waiting.write_all(&hello_frame()).unwrap();
            let failed = T0 + 10 * SEC;
            fixture.server.faults.accept.push(errno);
            let accepts = fixture.server.faults.accepts;
            fixture.tick(failed);
            assert_eq!(fixture.server.faults.accepts, accepts + 1, "errno {errno}");
            let until = fixture.server.accept_after_ns;
            assert!(
                until > failed && until - failed <= SEC,
                "errno {errno}: a bounded back-off, not {until} at {failed}"
            );

            // Backed off: two rounds, the second its last nanosecond.
            live.subscribe(1);
            for now in [failed + 1, until - 1] {
                assert!(fixture.server.listening(now).is_none(), "not polled");
                fixture.tick(now);
                assert_eq!(fixture.server.faults.accepts, accepts + 1, "no accept");
            }
            assert_eq!(reply(&mut waiting), Reply::Nothing);
            let host = Arc::clone(&fixture.server.host);
            assert_eq!(host.stats.subscriptions.load(Relaxed), 1);
            assert_eq!(host.status().sub_version, Some(1));
            let served = fixture.server.live.as_ref().unwrap();
            assert!(served.activation.is_none(), "acknowledged on ring 3");
            assert_eq!(reply(&mut live.stream), Reply::Nothing);

            // Over: polled again, and the waiting Hello is answered.
            assert!(fixture.server.listening(until).is_some());
            fixture.tick(until);
            assert_eq!(reply(&mut waiting), Reply::Welcome(2));
            assert_eq!(fixture.live(), Some(1));
        }
    }

    /// Only a shortage backs the listener off: after an aborted connection
    /// the next round accepts as before.
    #[test]
    fn another_accept_error_does_not_back_the_listener_off() {
        let mut fixture = fixture();
        let mut waiting = fixture.connect();
        waiting.write_all(&hello_frame()).unwrap();
        fixture.server.faults.accept.push(libc::ECONNABORTED);
        fixture.tick(T0);
        assert!(fixture.server.listening(T0 + 1).is_some());
        fixture.tick(T0 + 1);
        assert_eq!(reply(&mut waiting), Reply::Welcome(1));
    }

    /// The attach interval is charged when an admission starts, before R
    /// is prepared: a preparation that fails still holds the next valid
    /// candidate off for the interval. It consumes no generation and is
    /// not a short session (the interval is not doubled).
    ///
    /// The failure is the region's own creation of R failing (as for want
    /// of memory), inside the server's ordinary admission and after its
    /// charge: nothing here charges on the server's behalf.
    #[cfg(feature = "dev-context-only-utils")]
    #[test]
    fn a_failed_preparation_is_charged_like_an_admission() {
        let mut fixture = fixture();
        fixture.server.host.region.fail_next_creates(1);
        let mut failed = fixture.hello(T0);
        assert_eq!(
            reply(&mut failed),
            Reply::Reject(Some(RejectCode::ResourceFailure))
        );
        assert!(fixture.server.pending.is_none());
        assert_eq!(fixture.server.last_generation, 0);
        assert_eq!(fixture.server.rate.last_admission_ns, T0, "charged");

        let mut early = fixture.hello(T0 + SEC - 1);
        assert_eq!(
            reply(&mut early),
            Reply::Reject(Some(RejectCode::RateLimit))
        );
        assert!(fixture.server.pending.is_none());

        let mut next = fixture.hello(T0 + SEC);
        assert_eq!(reply(&mut next), Reply::Welcome(1));
    }

    /// The limit of design 23.2 refuses before the charge: it prepares
    /// nothing, so it is not an admission. Here the one session's release
    /// is made to fail (as a kernel refusing the hole punch would) with a
    /// limit of one.
    #[cfg(feature = "dev-context-only-utils")]
    #[test]
    fn a_refusal_by_the_unreleased_limit_is_not_charged() {
        let mut fixture = fixture_with(|config| config.max_unreleased_sessions = 1);
        let mut first = fixture.attach(T0);
        fixture.server.host.fail_next_releases(1, libc::EOPNOTSUPP);
        first.goodbye();
        fixture.tick(T0 + 3 * SEC);
        assert_eq!(fixture.live(), None);
        assert_eq!(fixture.server.host.status().unreleased_sessions, 1);
        let charged =
            |server: &Server| (server.rate.last_admission_ns, server.rate.next_allowed_ns);
        let before = charged(&fixture.server);
        assert_eq!(before, (T0, T0 + SEC));

        let mut refused = fixture.hello(T0 + 10 * SEC);
        assert_eq!(
            reply(&mut refused),
            Reply::Reject(Some(RejectCode::ResourceFailure))
        );
        assert_eq!(charged(&fixture.server), before, "no charge");
        assert_eq!(fixture.server.last_generation, 1);
    }

    // ---- 23.5: back-off ----

    /// Two attempts that fail at once double the interval twice (to 4 s),
    /// so generation 3 is charged four seconds. It then lives three
    /// seconds, which is a long session: the interval is the base one
    /// again, and the time of the next admission is taken from it (one
    /// second after generation 3 was admitted), not left at the four
    /// seconds charged under the doubled interval.
    #[test]
    fn a_long_session_drops_its_own_doubled_deadline() {
        let mut fixture = fixture();
        let first = fixture.candidate(T0);
        first.spoil();
        fixture.tick(T0 + MS);
        assert!(fixture.server.pending.is_none());
        // 2 s from generation 1's admission.
        let second = fixture.candidate(T0 + 2 * SEC);
        second.spoil();
        fixture.tick(T0 + 2 * SEC + MS);
        // 4 s from generation 2's admission.
        let mut early = fixture.hello(T0 + 6 * SEC - 1);
        assert_eq!(
            reply(&mut early),
            Reply::Reject(Some(RejectCode::RateLimit))
        );
        let admitted = T0 + 6 * SEC;
        let mut long = fixture.attach(admitted);
        assert_eq!(long.generation, 3);

        long.goodbye();
        fixture.tick(admitted + 3 * SEC);
        assert_eq!(fixture.live(), None);
        let mut next = fixture.hello(admitted + 3 * SEC + MS);
        assert_eq!(reply(&mut next), Reply::Welcome(4));
    }

    /// A long session that ends does not take the deadline of an admission
    /// made after its own. Here generation 2 was admitted (and charged)
    /// five seconds after generation 1 and replaced it: generation 1 ends
    /// as a long session, and the next candidate still waits out the
    /// interval from generation 2's admission.
    #[test]
    fn a_long_session_keeps_the_deadline_of_the_session_that_replaced_it() {
        let mut fixture = fixture();
        let mut first = fixture.attach(T0);
        let admitted = T0 + 5 * SEC;
        let _second = fixture.attach(admitted);
        assert_eq!(
            reply(&mut first.stream),
            Reply::Detach(Some(DetachReason::Replaced))
        );
        let mut early = fixture.hello(admitted + SEC - 1);
        assert_eq!(
            reply(&mut early),
            Reply::Reject(Some(RejectCode::RateLimit))
        );
        let mut next = fixture.hello(admitted + SEC);
        assert_eq!(reply(&mut next), Reply::Welcome(3));
    }

    /// The same with the later admission still pending when the long
    /// session ends, and failing afterwards: its charge stands while it is
    /// pending, and its failure doubles the interval from its own
    /// admission as before.
    #[test]
    fn a_long_session_keeps_the_deadline_of_a_pending_admission_that_then_fails() {
        let mut fixture = fixture();
        let mut first = fixture.attach(T0);
        let admitted = T0 + 5 * SEC;
        let second = fixture.candidate(admitted);
        first.goodbye();
        fixture.tick(admitted + 100 * MS);
        assert_eq!(fixture.live(), None);
        assert_eq!(fixture.server.rate.next_allowed_ns, admitted + SEC);

        second.spoil();
        fixture.tick(admitted + 200 * MS);
        assert!(fixture.server.pending.is_none());
        let mut early = fixture.hello(admitted + 2 * SEC - 1);
        assert_eq!(
            reply(&mut early),
            Reply::Reject(Some(RejectCode::RateLimit))
        );
        let mut next = fixture.hello(admitted + 2 * SEC);
        assert_eq!(reply(&mut next), Reply::Welcome(3));
    }

    // ---- 23.8: greeting ----

    /// A connection that has not said Hello and sends the header of
    /// another runner frame is rejected by the round that reads the header:
    /// the body (here the largest Subscribe, never sent) is not waited for.
    /// A session that is live takes a Subscribe as before.
    #[test]
    fn a_greeting_of_another_kind_is_rejected_at_its_header() {
        use mev_api::control::MAX_SUBSCRIBE_PAYLOAD_BYTES;

        let mut fixture = fixture();
        let mut live = fixture.attach(T0);
        for (kind, payload) in [
            (FrameKind::Subscribe, MAX_SUBSCRIBE_PAYLOAD_BYTES),
            (FrameKind::Goodbye, Goodbye::SIZE),
        ] {
            let mut peer = fixture.connect();
            peer.write_all(&header(kind, payload)).unwrap();
            fixture.tick(T0 + MS);
            assert_eq!(
                reply(&mut peer),
                Reply::Reject(Some(RejectCode::ProtocolOrVersion)),
                "{kind:?}"
            );
            assert!(fixture.server.greeting.is_empty(), "{kind:?}");
        }

        live.subscribe(1);
        fixture.tick(T0 + 2 * MS);
        fixture.tick(T0 + 3 * MS);
        assert_eq!(fixture.server.host.status().sub_version, Some(1));
        assert_eq!(fixture.live(), Some(1));
        assert_eq!(reply(&mut live.stream), Reply::Nothing);
    }
    // ---- 28.7: protocol growth ----

    /// The Hello of a runner of protocol `1.minor` (or of another major)
    /// with `extra` bytes of fields this build does not know behind it.
    fn hello_of(version: u32, extra: usize) -> Vec<u8> {
        let hello = Hello {
            protocol_version: version,
            ..Hello::new(std::process::id())
        };
        let mut frame = vec![0u8; Hello::FRAME_BYTES];
        hello.encode_frame(&mut frame).unwrap();
        frame.resize(Hello::FRAME_BYTES + extra, 0xC7);
        let total = u32::try_from(frame.len()).unwrap();
        frame[..4].copy_from_slice(&total.to_le_bytes());
        frame
    }

    fn version(major: u16, minor: u16) -> u32 {
        (u32::from(major) << 16) | u32::from(minor)
    }

    /// The Welcome the server sent on `stream`: its generation, protocol
    /// version and feed version.
    fn welcome_of(stream: &mut UnixStream) -> (u64, u32, u32) {
        let mut frame = vec![0u8; Welcome::FRAME_BYTES];
        stream.read_exact(&mut frame).unwrap();
        let Ok(Frame::Welcome(welcome)) = Frame::parse(&frame) else {
            panic!("not a Welcome: {frame:?}");
        };
        (
            welcome.generation,
            welcome.protocol_version,
            welcome.feed_version,
        )
    }

    /// Protocol 1.3: the Welcome states the validator's shred version to a
    /// runner whose minor has the field. To a runner below 1.3 the four
    /// bytes stay zero, as that runner requires of reserved bytes, and the
    /// whole frame is one a build of 1.2 reads.
    #[test]
    fn the_welcome_states_the_shred_version_to_a_runner_of_1_3_or_later() {
        let read = |minor: u16, extra: usize, shred_version: u16| {
            let mut fixture = fixture_with(|config| config.shred_version = shred_version);
            let mut stream = fixture.connect();
            stream
                .write_all(&hello_of(version(1, minor), extra))
                .unwrap();
            fixture.tick(T0);
            let mut frame = vec![0u8; Welcome::FRAME_BYTES];
            stream.read_exact(&mut frame).unwrap();
            let Ok(Frame::Welcome(welcome)) = Frame::parse(&frame) else {
                panic!("not a Welcome: {frame:?}");
            };
            assert_eq!(welcome.protocol_version, PROTOCOL_VERSION);
            // Payload bytes 212..216 (shred_version), as they are on the wire.
            let raw: [u8; 4] = frame[8 + 212..8 + 216].try_into().unwrap();
            (welcome.shred_version, raw)
        };
        for (minor, extra) in [(3, 0), (4, 0), (5, 0), (6, 0), (7, 16), (u16::MAX, 8)] {
            assert_eq!(
                read(minor, extra, 0xBEEF),
                (0xBEEF, 0xBEEFu32.to_le_bytes()),
                "1.{minor}"
            );
        }
        for minor in [0, 1, 2] {
            assert_eq!(read(minor, 0, 0xBEEF), (0, [0; 4]), "1.{minor}");
        }
        // A validator that does not know its shred version states 0.
        assert_eq!(read(3, 0, 0), (0, [0; 4]));
    }

    /// Protocol 1.5 / 1.6: the Welcome states `WELCOME_CAP_INJECT` at offset
    /// 220 from minor 5 and `WELCOME_CAP_GATE` from minor 6 iff
    /// `inject_enabled` is true. To a runner below 1.5 (including 1.4, which
    /// reads offset 220..224 as `_deshred_pad: Pad<4>`), the four bytes stay
    /// zero; to a 1.5 runner, bit 1 stays zero.
    #[test]
    fn the_welcome_states_inject_capability_to_a_runner_of_1_5_or_later() {
        use mev_api::control::{WELCOME_CAP_GATE, WELCOME_CAP_INJECT};
        let read = |minor: u16, extra: usize, inject_enabled: bool| {
            let mut fixture = fixture_with(|config| config.inject_enabled = inject_enabled);
            let mut stream = fixture.connect();
            stream
                .write_all(&hello_of(version(1, minor), extra))
                .unwrap();
            fixture.tick(T0);
            let mut frame = vec![0u8; Welcome::FRAME_BYTES];
            stream.read_exact(&mut frame).unwrap();
            let Ok(Frame::Welcome(welcome)) = Frame::parse(&frame) else {
                panic!("not a Welcome: {frame:?}");
            };
            assert_eq!(welcome.protocol_version, PROTOCOL_VERSION);
            let raw: [u8; 4] = frame[8 + 220..8 + 224].try_into().unwrap();
            (
                welcome.capabilities,
                welcome.inject_enabled(),
                welcome.gate_enabled(),
                raw,
            )
        };
        assert_eq!(
            read(5, 0, true),
            (
                WELCOME_CAP_INJECT,
                true,
                false,
                WELCOME_CAP_INJECT.to_le_bytes()
            ),
            "1.5 inject on (gate bit kept zero)"
        );
        assert_eq!(
            read(5, 0, false),
            (0, false, false, [0; 4]),
            "1.5 inject off"
        );
        let both = WELCOME_CAP_INJECT | WELCOME_CAP_GATE;
        for (minor, extra) in [(6, 0), (7, 16), (u16::MAX, 8)] {
            assert_eq!(
                read(minor, extra, true),
                (both, true, true, both.to_le_bytes()),
                "1.{minor} inject on"
            );
            assert_eq!(
                read(minor, extra, false),
                (0, false, false, [0; 4]),
                "1.{minor} inject off"
            );
        }
        for minor in [0, 1, 2, 3, 4] {
            assert_eq!(
                read(minor, 0, true),
                (0, false, false, [0; 4]),
                "1.{minor} inject on -> zeroed for older runner"
            );
        }
    }

    /// An older runner (protocol 1.0) is welcomed with this build's own
    /// version and feed, and its session runs at 1.0: a ModuleInfo, which
    /// 1.0 does not have, is a protocol fault at its header, like a kind
    /// no version has.
    #[test]
    fn an_older_runner_runs_its_own_minor_and_may_not_send_what_came_later() {
        let mut fixture = fixture();
        let mut stream = fixture.connect();
        stream.write_all(&hello_of(version(1, 0), 0)).unwrap();
        fixture.tick(T0);
        assert_eq!(
            welcome_of(&mut stream),
            (1, PROTOCOL_VERSION, mev_api::abi::FEED_VERSION)
        );
        let pending = fixture.server.pending.as_ref().unwrap();
        assert_eq!(pending.session.protocol_minor, 0);

        // The same peer, attached: its status says 1.0 and no module.
        let mut fixture = self::fixture();
        let at = T0;
        let mut runner = fixture.attach_greeting(at, &hello_of(version(1, 0), 0));
        let status = fixture.server.host.status();
        assert_eq!(status.protocol_version, Some(version(1, 0)));
        assert_eq!((status.module_name, status.module_version), (None, None));
        // Everything 1.0 has still works.
        runner.subscribe(5);
        fixture.tick(at + MS);
        fixture.tick(at + 2 * MS);
        assert_eq!(fixture.server.host.status().sub_version, Some(5));
        // What came with 1.1 does not: only the header is needed to refuse.
        runner
            .stream
            .write_all(&header(FrameKind::ModuleInfo, ModuleInfo::SIZE))
            .unwrap();
        fixture.tick(at + 3 * MS);
        assert_eq!(fixture.live(), None);
        assert_eq!(
            reply(&mut runner.stream),
            Reply::Detach(Some(DetachReason::ProtocolFault))
        );
        let status = fixture.server.host.status();
        assert_eq!((status.attached, status.protocol_version), (false, None));
    }

    /// A newer runner (a later minor, with fields this build does not
    /// know appended to its Hello) is welcomed; its session runs at this
    /// build's minor and takes a ModuleInfo, once.
    #[test]
    fn a_newer_runner_runs_this_minor_and_its_added_hello_fields_are_ignored() {
        for (minor, extra) in [(7, 0), (7, 16), (9, 232), (u16::MAX, 8)] {
            let mut fixture = fixture();
            let mut runner = fixture.attach_greeting(T0, &hello_of(version(1, minor), extra));
            assert_eq!(runner.generation, 1, "1.{minor} + {extra}");
            let live = fixture.server.live.as_ref().unwrap();
            assert_eq!(live.session.protocol_minor, PROTOCOL_MINOR);
            assert_eq!(
                fixture.server.host.status().protocol_version,
                Some(PROTOCOL_VERSION)
            );
            runner.module_info(1, b"module", b"2.0");
            fixture.tick(T0 + MS);
            assert_eq!(fixture.live(), Some(1));
            let status = fixture.server.host.status();
            assert_eq!(status.module_name.as_deref(), Some("module"));
            assert_eq!(status.module_version.as_deref(), Some("2.0"));
            assert_eq!(reply(&mut runner.stream), Reply::Nothing);
        }
    }

    /// A Hello of another protocol major, the scalar version of the builds
    /// before 28.7 included, is refused with code 1, whatever follows its
    /// fields; so is one above the cap of a Hello, at its header, and one
    /// of a minor this build knows that is longer than that minor's
    /// layout. No session is created and nothing is charged.
    #[test]
    fn a_hello_of_another_major_or_of_a_wrong_length_is_rejected() {
        let mut fixture = fixture();
        let mut at = T0;
        let wrong: Vec<Vec<u8>> = vec![
            hello_of(1, 0),
            hello_of(0, 0),
            hello_of(version(0, 1), 0),
            hello_of(version(2, 0), 0),
            hello_of(version(2, 1), 16),
            hello_of(u32::MAX, 0),
            // Known minors have exactly their layout.
            hello_of(version(1, 0), 8),
            hello_of(version(1, 1), 8),
            hello_of(version(1, 2), 8),
            hello_of(version(1, 3), 8),
            hello_of(version(1, 4), 8),
            hello_of(version(1, 5), 8),
        ];
        for hello in wrong {
            let mut stream = fixture.connect();
            stream.write_all(&hello).unwrap();
            fixture.tick(at);
            assert_eq!(
                reply(&mut stream),
                Reply::Reject(Some(RejectCode::ProtocolOrVersion)),
                "{hello:?}"
            );
            at += MS;
        }
        // Above the cap, or not whole 8-byte fields: only the header is
        // sent, and it is refused before any body is waited for.
        for payload in [MAX_HELLO_PAYLOAD_BYTES + 8, Hello::SIZE + 4, 16, 4096] {
            let mut stream = fixture.connect();
            let total = u32::try_from(payload + FRAME_HEADER_BYTES).unwrap();
            let mut head = [0u8; FRAME_HEADER_BYTES];
            head[..4].copy_from_slice(&total.to_le_bytes());
            head[4..].copy_from_slice(&FrameKind::Hello.to_wire().to_le_bytes());
            stream.write_all(&head).unwrap();
            fixture.tick(at);
            assert_eq!(
                reply(&mut stream),
                Reply::Reject(Some(RejectCode::ProtocolOrVersion)),
                "payload {payload}"
            );
            assert!(fixture.server.greeting.is_empty(), "payload {payload}");
            at += MS;
        }
        assert!(fixture.server.pending.is_none());
        assert_eq!(fixture.server.last_generation, 0);
        // None of it was an admission: the next valid Hello is welcomed at
        // once.
        let mut stream = fixture.hello(at);
        assert_eq!(reply(&mut stream), Reply::Welcome(1));
    }

    /// The module's identity is the runner's claim: bound to the
    /// generation, taken once, and cut and sanitised by the validator
    /// whatever the runner sent. It is shown for the session it was sent
    /// in and goes with it.
    #[test]
    fn a_module_info_is_sanitised_bound_to_its_generation_and_taken_once() {
        // Hostile bytes: control characters, a quote, non-ASCII, a NUL.
        let mut fixture = fixture();
        let mut runner = fixture.attach(T0);
        let mut name = b"a\nb\x1b[31m\"c\xff\0d".to_vec();
        name.resize(64, b'z');
        runner.module_info(1, &name, &[0x80; 64]);
        fixture.tick(T0 + MS);
        assert_eq!(fixture.live(), Some(1));
        let status = fixture.server.host.status();
        let shown = status.module_name.unwrap();
        assert_eq!(&shown[..14], "a?b?[31m\"c??dz");
        assert_eq!(shown.len(), 64);
        assert!(shown.bytes().all(|byte| (0x20..=0x7E).contains(&byte)));
        assert_eq!(status.module_version.unwrap(), "?".repeat(64));

        // A second one ends the session.
        runner.module_info(1, b"other", b"");
        fixture.tick(T0 + 2 * MS);
        assert_eq!(fixture.live(), None);
        assert_eq!(
            reply(&mut runner.stream),
            Reply::Detach(Some(DetachReason::ProtocolFault))
        );
        let status = fixture.server.host.status();
        assert_eq!((status.module_name, status.module_version), (None, None));

        // Another generation's, and one the codec refuses (a length above
        // its field), end the session too; the next session starts with no
        // identity.
        let mut at = T0 + 100 * SEC;
        for case in 0..2 {
            let mut runner = fixture.attach(at);
            let generation = runner.generation;
            if case == 0 {
                runner.module_info(generation + 1, b"m", b"1");
            } else {
                let mut frame = [0u8; ModuleInfo::FRAME_BYTES];
                ModuleInfo::new(generation, b"m", b"1")
                    .encode_frame(&mut frame)
                    .unwrap();
                frame[FRAME_HEADER_BYTES + 8] = 65;
                runner.stream.write_all(&frame).unwrap();
            }
            let status = fixture.server.host.status();
            assert_eq!((status.module_name, status.module_version), (None, None));
            fixture.tick(at + MS);
            assert_eq!(fixture.live(), None, "case {case}");
            assert_eq!(
                reply(&mut runner.stream),
                Reply::Detach(Some(DetachReason::ProtocolFault)),
                "case {case}"
            );
            at += 100 * SEC;
        }

        // Empty texts are an identity too: the module said nothing useful.
        let mut runner = fixture.attach(at);
        runner.module_info(runner.generation, b"", b"");
        fixture.tick(at + MS);
        assert_eq!(fixture.live(), Some(runner.generation));
        let status = fixture.server.host.status();
        assert_eq!(status.module_name.as_deref(), Some(""));
        assert_eq!(status.module_version.as_deref(), Some(""));
    }

    /// A frame kind no version has stays a protocol fault in a live
    /// session of this build's own minor, with or without the bit that
    /// marks an optional notice from the validator: the validator skips
    /// nothing.
    #[test]
    fn an_unknown_kind_from_the_runner_is_a_protocol_fault() {
        let mut at = T0;
        let mut fixture = fixture();
        for kind in [8u32, 0x100, mev_api::control::OPTIONAL_KIND_BIT | 8] {
            let mut runner = fixture.attach(at);
            let mut head = [0u8; FRAME_HEADER_BYTES];
            head[..4].copy_from_slice(&16u32.to_le_bytes());
            head[4..].copy_from_slice(&kind.to_le_bytes());
            runner.stream.write_all(&head).unwrap();
            runner.stream.write_all(&[0u8; 8]).unwrap();
            fixture.tick(at + MS);
            assert_eq!(fixture.live(), None, "kind {kind:#x}");
            assert_eq!(
                reply(&mut runner.stream),
                Reply::Detach(Some(DetachReason::ProtocolFault)),
                "kind {kind:#x}"
            );
            at += 100 * SEC;
        }
    }
}
