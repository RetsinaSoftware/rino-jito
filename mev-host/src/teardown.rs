//! Teardown with one deadline for all of it, the threads included (design
//! 25.7).
//!
//! What `mevSession` must retire is kept here, so that at the deadline either
//! it or the thread in [`Host::join`] can count what is still held and keep it
//! for good. The first of the two to get there decides what is kept.
//! `mevSession` may be stuck in a callback at that time, and `mevStatus` in
//! another.
//!
//! The final metrics interval is emitted by [`Host::join`] alone, once it has
//! joined or detached every thread and logged its errors. It describes the
//! teardown as it is then: what is kept is counted again, and a thread counts
//! against it only if it was detached.
//!
//! The custody lock is taken by cold paths only, never by a publisher. Nothing
//! but bookkeeping happens while it is held: no callback, system call, wait or
//! log. The other two locks here are cold too. The join lock is held for a
//! whole join, and only joins take it. The lifecycle lock arbitrates between
//! the start of a thread and a join; neither a thread's own setup nor any
//! caller-supplied code runs under it. They are taken in the order join,
//! lifecycle, then the host's thread list or reporter. The final interval
//! counts the pins under the reporter lock, so the reporter lock comes before
//! the custody lock, never after it.

use {
    crate::{
        config::HostError,
        detach::End,
        filter::Filter,
        host::{Host, lock},
        operator_log::LOG_TARGET,
        service,
        session::Session,
    },
    mev_api::{join::try_join, shm::SessionRetention},
    std::{
        collections::BTreeMap,
        mem::ManuallyDrop,
        sync::{
            Arc, Mutex, MutexGuard,
            atomic::{
                AtomicBool, AtomicU64,
                Ordering::{Acquire, Relaxed, Release, SeqCst},
                fence,
            },
        },
        thread::JoinHandle,
        time::{Duration, Instant},
    },
};

/// How long the whole teardown may take, measured once from the first request
/// to stop.
pub(crate) const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(2);
/// Sleep of a join between two looks at the threads.
const JOIN_POLL: Duration = Duration::from_millis(1);

/// Whether a teardown that has taken `elapsed_ns` has overrun its deadline.
/// Taking exactly the deadline has not.
fn overran(elapsed_ns: u64) -> bool {
    u128::from(elapsed_ns) > SHUTDOWN_DEADLINE.as_nanos()
}

/// What the final metrics interval says about the teardown, as it is when the
/// interval is emitted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Terminal {
    /// Pins still outstanding.
    pub pins: u64,
    /// Service threads the join detached.
    pub detached_threads: u64,
    /// Time since the first request to stop.
    pub elapsed_ns: u64,
}

impl Terminal {
    pub(crate) fn incomplete(&self) -> bool {
        self.pins > 0 || self.detached_threads > 0
    }
}

/// What holds on to one generation after the shutdown deadline, in pins:
/// references held by anyone but the host's own bookkeeping and `mevSession`
/// to something that generation's retirement needs. Not threads or
/// publishers; one of those can hold several.
#[derive(Clone, Copy, Debug, Default)]
struct Pins {
    /// References to the session.
    session: usize,
    /// References to a filter replaced by a Subscribe.
    superseded_filter: usize,
    /// References to the session's last filter while the session itself is
    /// not held. While it is, they are part of its pins.
    current_filter: usize,
    /// References to the mapping of R beyond those the session holds itself.
    mapping: usize,
    /// R was left mapped. Not a pin, so not part of the total.
    r_retained: bool,
}

impl Pins {
    fn total(&self) -> usize {
        self.session
            .saturating_add(self.superseded_filter)
            .saturating_add(self.current_filter)
            .saturating_add(self.mapping)
    }
}

/// The pinned generations.
type Pinned = BTreeMap<u64, Pins>;

fn total_pins(pinned: &Pinned) -> u64 {
    let pins = pinned
        .values()
        .fold(0usize, |sum, pins| sum.saturating_add(pins.total()));
    u64::try_from(pins).unwrap_or(u64::MAX)
}

/// What `mevSession` has retired and not yet released. The lists are sized
/// for their bounds before that thread starts.
#[derive(Default)]
pub(crate) struct RetireLists {
    /// Replaced and detached sessions. The only reference of the host's own.
    pub(crate) sessions: Vec<Arc<Session>>,
    /// Filters replaced by a Subscribe, each with its session's generation.
    /// The only reference of the host's own.
    pub(crate) filters: Vec<(u64, Arc<Filter>)>,
    /// Last filters of dropped sessions that someone else still holds.
    pub(crate) current: Vec<(u64, Arc<Filter>)>,
    /// One guard for the R of every session installed so far and not yet
    /// let go: it is not retired while this exists.
    pub(crate) mappings: Vec<(u64, SessionRetention)>,
}

/// A session that was held at the deadline.
struct KeptSession {
    session: ManuallyDrop<Arc<Session>>,
    /// `mevSession` still has its own reference.
    session_thread_holds: bool,
}

/// A filter that was held at the deadline.
struct KeptFilter {
    generation: u64,
    filter: ManuallyDrop<Arc<Filter>>,
    /// Replaced by a Subscribe; otherwise the last one of its session.
    superseded: bool,
}

/// What the verdict keeps for good: none of it is ever dropped, not even with
/// the host, so nothing is unmapped or released whatever its holders do next.
/// It stays readable, to count who still holds it.
#[derive(Default)]
struct Kept {
    sessions: Vec<KeptSession>,
    filters: Vec<KeptFilter>,
    /// The guard of each R left mapped, with its generation.
    mappings: Vec<(u64, ManuallyDrop<SessionRetention>)>,
}

#[derive(Default)]
struct Custody {
    lists: RetireLists,
    /// The installed session. `mevSession` holds the other reference of the
    /// host's own, besides the session pointer.
    live: Option<Arc<Session>>,
    kept: Kept,
    /// The deadline has passed: nothing is installed or replaced any more.
    sealed: bool,
    /// What was pinned when it was decided what to keep; made once.
    verdict: Option<Pinned>,
    /// Someone has taken the verdict's errors to log them.
    log_claimed: bool,
    /// A thread is inside [`Host::join`].
    joining: bool,
}

/// Where the start of one service thread is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Start {
    /// Never started, or its start failed. It may be started.
    #[default]
    Absent,
    /// Being started: not in the thread list yet.
    Starting,
    /// In the thread list, or taken from it by a join.
    Started,
    /// A join has been through: it is not started any more.
    Closed,
}

impl Start {
    fn close_if_absent(&mut self) {
        if *self == Self::Absent {
            *self = Self::Closed;
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ServiceThread {
    Status,
    Session,
    /// `mevQuery` (design 5.7).
    Query,
    /// `mevInject` (design 6).
    Inject,
}

#[derive(Default)]
struct Lifecycle {
    status: Start,
    session: Start,
    query: Start,
    inject: Start,
}

impl Lifecycle {
    fn of(&mut self, thread: ServiceThread) -> &mut Start {
        match thread {
            ServiceThread::Status => &mut self.status,
            ServiceThread::Session => &mut self.session,
            ServiceThread::Query => &mut self.query,
            ServiceThread::Inject => &mut self.inject,
        }
    }

    fn starting(&self) -> bool {
        [self.status, self.session, self.query, self.inject].contains(&Start::Starting)
    }

    /// Nothing more is started, what is being started included.
    fn close(&mut self) {
        for start in [
            &mut self.status,
            &mut self.session,
            &mut self.query,
            &mut self.inject,
        ] {
            if *start != Start::Started {
                *start = Start::Closed;
            }
        }
    }

    /// A session, query or inject thread that has not been started is not
    /// any more.
    fn close_absent_followers(&mut self) {
        self.session.close_if_absent();
        self.query.close_if_absent();
        self.inject.close_if_absent();
    }
}

/// How a join's wait for the threads ended.
struct Waited {
    /// The deadline passed with a thread running or being started.
    gave_up: bool,
    /// `mevStatus` was started: there is a stream of datapoints to end.
    status_started: bool,
    /// `mevSession` was started.
    session_started: bool,
}

pub(crate) struct Teardown {
    born: Instant,
    /// Nanoseconds after `born` at which stopping was first asked for; 0:
    /// not yet.
    requested: AtomicU64,
    custody: Mutex<Custody>,
    /// The one overrun warning of this host has been taken.
    overrun_claimed: AtomicBool,
    lifecycle: Mutex<Lifecycle>,
    /// Held for a whole join, so that no other returns before its errors and
    /// the final sample are out.
    join: Mutex<()>,
    /// The final sample said the shutdown was incomplete. Set at most once,
    /// by the join that emits that sample, and never cleared.
    final_incomplete: AtomicBool,
}

impl Teardown {
    pub(crate) fn new() -> Self {
        Self {
            born: Instant::now(),
            requested: AtomicU64::new(0),
            custody: Mutex::new(Custody::default()),
            overrun_claimed: AtomicBool::new(false),
            lifecycle: Mutex::new(Lifecycle::default()),
            join: Mutex::new(()),
            final_incomplete: AtomicBool::new(false),
        }
    }

    fn elapsed_ns(&self) -> u64 {
        u64::try_from(self.born.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn custody(&self) -> MutexGuard<'_, Custody> {
        lock(&self.custody)
    }
}

fn push<T>(list: &mut Vec<T>, item: T) {
    debug_assert!(list.len() < list.capacity(), "admission reserved room");
    list.push(item);
}

/// The references to the last filter of `session` held by anyone but the
/// session, with that filter.
fn current_filter_holders(session: &Session) -> (usize, Arc<Filter>) {
    let filter = session.filter_full();
    // The swap turns every guard of the filter still out into a reference,
    // so the count below is complete.
    drop(session.filter.swap(Arc::clone(&filter)));
    // The session's own and the one just taken.
    let holders = Arc::strong_count(&filter).saturating_sub(2);
    (holders, filter)
}

impl Custody {
    /// The session of `generation`, if it has not been dropped.
    fn session(&self, generation: u64) -> Option<&Arc<Session>> {
        let kept = self.kept.sessions.iter().map(|kept| &*kept.session);
        self.live
            .iter()
            .chain(&self.lists.sessions)
            .chain(kept)
            .find(|session| session.generation == generation)
    }

    /// Keeps `session` if someone else holds it, and otherwise returns it.
    /// A session nobody else holds can still have its last filter held on
    /// its own, which is then kept.
    fn keep_session(
        &mut self,
        session: Arc<Session>,
        session_thread_holds: bool,
    ) -> Option<Arc<Session>> {
        // Custody's own, and that of `mevSession`.
        let own = 1usize.saturating_add(usize::from(session_thread_holds));
        if Arc::strong_count(&session) > own {
            self.kept.sessions.push(KeptSession {
                session: ManuallyDrop::new(session),
                session_thread_holds,
            });
            return None;
        }
        let (holders, filter) = current_filter_holders(&session);
        if holders > 0 {
            self.kept.filters.push(KeptFilter {
                generation: session.generation,
                filter: ManuallyDrop::new(filter),
                superseded: false,
            });
        }
        Some(session)
    }

    /// Takes each filter of the list that someone else holds into `kept`.
    fn keep_filters(
        list: &mut Vec<(u64, Arc<Filter>)>,
        kept: &mut Vec<KeptFilter>,
        superseded: bool,
    ) {
        let mut index = 0usize;
        while let Some((_, filter)) = list.get(index) {
            if Arc::strong_count(filter) <= 1 {
                index = index.saturating_add(1);
                continue;
            }
            let (generation, filter) = list.remove(index);
            kept.push(KeptFilter {
                generation,
                filter: ManuallyDrop::new(filter),
                superseded,
            });
        }
    }

    /// Keeps each object that someone else holds, with the R behind a held
    /// session. The rest is left to be retired as usual.
    fn keep_what_is_held(&mut self) {
        if let Some(live) = self.live.take() {
            // The session pointer is empty.
            self.live = self.keep_session(live, true);
        }
        let mut index = 0usize;
        while index < self.lists.sessions.len() {
            let session = self.lists.sessions.remove(index);
            if let Some(unheld) = self.keep_session(session, false) {
                self.lists.sessions.insert(index, unheld);
                index = index.saturating_add(1);
            }
        }
        Self::keep_filters(&mut self.lists.filters, &mut self.kept.filters, true);
        Self::keep_filters(&mut self.lists.current, &mut self.kept.filters, false);
        let mut index = 0usize;
        while let Some((generation, guard)) = self.lists.mappings.get(index) {
            let generation = *generation;
            let session_kept = self
                .kept
                .sessions
                .iter()
                .any(|kept| kept.session.generation == generation);
            if !session_kept && self.mapping_holders(generation, guard) == 0 {
                index = index.saturating_add(1);
                continue;
            }
            let (generation, guard) = self.lists.mappings.remove(index);
            self.kept
                .mappings
                .push((generation, ManuallyDrop::new(guard)));
        }
    }

    /// References to the R behind `guard` held by anyone but the guard, the
    /// thread that created R and the session, while there is one.
    fn mapping_holders(&self, generation: u64, guard: &SessionRetention) -> usize {
        let of_session = self
            .session(generation)
            .map_or(0, |session| session.mapping_refs);
        guard.refs().saturating_sub(of_session.saturating_add(2))
    }

    /// The pins on what was kept, as they are now: holders may have let go
    /// since. Each object is looked at once, and the counts are those seen
    /// then, not one instant's. Nothing that was not kept can have gained a
    /// holder.
    fn count_pins(&self) -> Pinned {
        let mut pinned = Pinned::new();
        for kept in &self.kept.sessions {
            let own = 1usize.saturating_add(usize::from(kept.session_thread_holds));
            let holders = Arc::strong_count(&kept.session).saturating_sub(own);
            let pins = pinned.entry(kept.session.generation).or_default();
            if holders > 0 {
                pins.session = holders;
            } else {
                let holders = current_filter_holders(&kept.session).0;
                pins.current_filter = pins.current_filter.saturating_add(holders);
            }
        }
        for kept in &self.kept.filters {
            let session_holds = self
                .session(kept.generation)
                .is_some_and(|session| Arc::ptr_eq(&session.filter.load(), &kept.filter));
            // The one kept here, and the session's.
            let own = 1usize.saturating_add(usize::from(session_holds));
            let holders = Arc::strong_count(&kept.filter).saturating_sub(own);
            let pins = pinned.entry(kept.generation).or_default();
            let count = if kept.superseded {
                &mut pins.superseded_filter
            } else {
                &mut pins.current_filter
            };
            *count = count.saturating_add(holders);
        }
        for (generation, guard) in &self.kept.mappings {
            let holders = self.mapping_holders(*generation, guard);
            let pins = pinned.entry(*generation).or_default();
            pins.r_retained = true;
            pins.mapping = pins.mapping.saturating_add(holders);
        }
        pinned
    }

    /// Drops `mevSession`'s reference to a session that custody, or what it
    /// keeps, has a reference to as well. Under the lock, so that a count
    /// never sees the one without the other.
    fn drop_session_thread_reference(&mut self, session: Arc<Session>) {
        for kept in &mut self.kept.sessions {
            if kept.session.generation == session.generation {
                kept.session_thread_holds = false;
            }
        }
        drop(session);
    }

    /// Drops the guard of every R that only it and the creating thread still
    /// refer to.
    fn release_mappings(&mut self) {
        self.lists.mappings.retain(|(_, guard)| guard.refs() > 2);
    }

    fn retired_sessions(&self) -> u32 {
        let count = self
            .lists
            .sessions
            .len()
            .saturating_add(self.kept.sessions.len());
        u32::try_from(count).unwrap_or(u32::MAX)
    }
}

impl Host {
    // ---- the deadline ----

    /// Starts the one deadline of the teardown, unless it has started
    /// already. Does not stop anything by itself: [`Host::request_shutdown`]
    /// does, and starts it too. A caller with cleanup of its own to do first
    /// calls this before that cleanup. Never blocks.
    pub fn begin_teardown(&self) {
        let now_ns = self.teardown.elapsed_ns().max(1);
        // Only the first request counts.
        let _ = self
            .teardown
            .requested
            .compare_exchange(0, now_ns, SeqCst, SeqCst);
    }

    /// Nanoseconds since stopping was first asked for; `None` before.
    fn since_requested_ns(&self) -> Option<u64> {
        let requested = self.teardown.requested.load(SeqCst);
        (requested != 0).then(|| self.teardown.elapsed_ns().saturating_sub(requested))
    }

    /// [`Self::since_requested_ns`], 0 before.
    pub(crate) fn teardown_elapsed_ns(&self) -> u64 {
        self.since_requested_ns().unwrap_or(0)
    }

    /// What is left of the deadline; `None` before it has started.
    pub(crate) fn teardown_left(&self) -> Option<Duration> {
        let spent = Duration::from_nanos(self.since_requested_ns()?);
        Some(SHUTDOWN_DEADLINE.saturating_sub(spent))
    }

    /// Warns, once per host, if `elapsed_ns` is past the deadline. Not called
    /// with the custody or lifecycle lock held.
    pub(crate) fn warn_if_overrun(&self, elapsed_ns: u64) {
        if overran(elapsed_ns) && !self.teardown.overrun_claimed.swap(true, SeqCst) {
            log::warn!(
                target: LOG_TARGET,
                "mev host: shutdown overran its 2 s deadline: shutdown_elapsed_ns={elapsed_ns}"
            );
        }
    }

    // ---- starting the service threads ----

    /// Claims the start of `thread`. Until [`Self::commit_start`] or
    /// [`Self::start_failed`], a join waits for it. Refused while the thread
    /// exists or has existed, and with [`HostError::Stopped`] once a join has
    /// closed it.
    pub(crate) fn begin_start(&self, thread: ServiceThread) -> Result<(), HostError> {
        let mut lifecycle = lock(&self.teardown.lifecycle);
        let start = lifecycle.of(thread);
        match *start {
            Start::Absent => {
                *start = Start::Starting;
                Ok(())
            }
            Start::Starting | Start::Started => Err(HostError::AlreadyStarted),
            Start::Closed => Err(HostError::Stopped),
        }
    }

    /// The claimed start failed: it may be retried, unless a join has closed
    /// it meanwhile.
    pub(crate) fn start_failed(&self, thread: ServiceThread) {
        let mut lifecycle = lock(&self.teardown.lifecycle);
        let start = lifecycle.of(thread);
        if *start == Start::Starting {
            *start = Start::Absent;
        }
    }

    /// Records a spawned thread, which is waiting to be told to go, after
    /// running `prepare` for it. Both happen in one step as a join sees it.
    /// Gives the handle back, with nothing done, if a join gave up on this
    /// start: the thread is then not to go.
    pub(crate) fn commit_start(
        &self,
        thread: ServiceThread,
        handle: JoinHandle<()>,
        prepare: impl FnOnce(),
    ) -> Result<(), JoinHandle<()>> {
        let mut lifecycle = lock(&self.teardown.lifecycle);
        let start = lifecycle.of(thread);
        if *start != Start::Starting {
            return Err(handle);
        }
        prepare();
        lock(&self.threads).push(handle);
        *start = Start::Started;
        Ok(())
    }

    /// `mevStatus` is ending: a session thread or a query thread that has
    /// not been started is not any more.
    pub(crate) fn close_absent_session_start(&self) {
        lock(&self.teardown.lifecycle).close_absent_followers();
    }

    // ---- custody (`mevSession`) ----

    pub(crate) fn adopt_retire_lists(&self, lists: RetireLists) {
        self.teardown.custody().lists = lists;
    }

    /// Room to keep hold of the R of one more session, taken before its
    /// Welcome so that [`Self::promote_session`] cannot need it and not get
    /// it. An R whose session is gone can be held by a publisher for any
    /// length of time, so there is no fixed number of these. `false` when
    /// the allocation fails.
    pub(crate) fn reserve_mapping_guard(&self) -> bool {
        self.teardown
            .custody()
            .lists
            .mappings
            .try_reserve(1)
            .is_ok()
    }

    /// R guards held now, and the room there is for them.
    #[cfg(test)]
    pub(crate) fn mapping_guards(&self) -> (usize, usize) {
        let custody = self.teardown.custody();
        let mappings = &custody.lists.mappings;
        (mappings.len(), mappings.capacity())
    }

    /// Installs `session`, retiring the one it replaces and taking over the
    /// caller's reference to that one. `false`, with nothing installed, once
    /// the deadline has passed.
    pub(crate) fn promote_session(
        &self,
        session: &Arc<Session>,
        replaced: Option<Arc<Session>>,
    ) -> bool {
        self.prepare_session(session);
        {
            let mut custody = self.teardown.custody();
            if custody.sealed {
                if let Some(replaced) = replaced {
                    custody.drop_session_thread_reference(replaced);
                }
                return false;
            }
            if let Some(previous) = custody.live.take() {
                push(&mut custody.lists.sessions, previous);
            }
            drop(replaced);
            custody.live = Some(Arc::clone(session));
            push(
                &mut custody.lists.mappings,
                (session.generation, session.region.retention()),
            );
            // The pointer's reference to the previous session.
            let replaced_prev = self.swap_session_in(Arc::clone(session)).is_some();
            drop(custody);
            if replaced_prev {
                self.notify_detach();
            }
        }
        self.session_installed();
        true
    }

    /// Takes over the caller's reference to a session that is no longer the
    /// current one.
    pub(crate) fn retire_session(&self, session: Arc<Session>) {
        let mut custody = self.teardown.custody();
        if custody
            .live
            .as_ref()
            .is_some_and(|live| live.generation == session.generation)
            && let Some(live) = custody.live.take()
        {
            push(&mut custody.lists.sessions, live);
        }
        // Never the last reference: custody has one, listed or kept.
        custody.drop_session_thread_reference(session);
    }

    /// Puts `filter` in force for `session` and retires the one it replaces.
    /// `false`, with nothing changed, once the deadline has passed.
    pub(crate) fn replace_filter(&self, session: &Session, filter: Filter) -> bool {
        let want_deshred = filter.want_deshred();
        let filter = Arc::new(filter);
        let mut custody = self.teardown.custody();
        if custody.sealed {
            return false;
        }
        let is_live = custody
            .live
            .as_ref()
            .is_some_and(|live| live.generation == session.generation);
        let old = session.filter.swap(filter);
        push(&mut custody.lists.filters, (session.generation, old));
        if is_live {
            self.sync_deshred_wanted(want_deshred);
        }
        true
    }

    /// Whether no publisher holds a replaced filter of `generation` any
    /// more; if so it is dropped.
    pub(crate) fn superseded_filter_released(&self, generation: u64) -> bool {
        let mut custody = self.teardown.custody();
        if custody.sealed {
            return false;
        }
        let filters = &mut custody.lists.filters;
        let Some(index) = filters.iter().position(|(owner, _)| *owner == generation) else {
            return true;
        };
        if filters
            .get(index)
            .is_some_and(|(_, filter)| Arc::strong_count(filter) > 1)
        {
            return false;
        }
        filters.remove(index);
        true
    }

    /// The oldest session before `generation`, replaced or detached, that
    /// someone still holds; one that was kept at the deadline included.
    /// `None` is final for this `generation`: an earlier session is
    /// unreachable from the session pointer, so nobody can take it any more.
    /// What its holders did before they let go, a `commit_seq` they took
    /// included, is then visible to the caller.
    pub(crate) fn earlier_session_held(&self, generation: u64) -> Option<u64> {
        let custody = self.teardown.custody();
        let kept = custody.kept.sessions.iter().map(|kept| &*kept.session);
        let held = custody
            .lists
            .sessions
            .iter()
            .chain(kept)
            .filter(|session| session.generation < generation && Arc::strong_count(session) > 1)
            .map(|session| session.generation)
            .min();
        // The counts are read relaxed. This pairs with the release of each
        // reference found gone, here or by this thread's last sweep.
        fence(Acquire);
        held
    }

    /// Drops retired sessions, filters and R guards that nobody else holds.
    /// A retired object is unreachable from the session pointer, so a count
    /// of one cannot grow again. For `mevSession` only: a session is dropped
    /// on no other thread.
    pub(crate) fn sweep_retired(&self) {
        let mut custody = self.teardown.custody();
        let Custody { lists, kept, .. } = &mut *custody;
        let mut index = 0usize;
        while let Some(session) = lists.sessions.get(index) {
            if Arc::strong_count(session) > 1 {
                index = index.saturating_add(1);
                continue;
            }
            let session = lists.sessions.remove(index);
            let generation = session.generation;
            let current = session.filter_full();
            // Dropping the session's `ArcSwap` turns every guard of the
            // filter still out into a reference, so the count is complete
            // afterwards.
            drop(session);
            // One the verdict kept is counted where it is: a second
            // reference of the host's own would read as a holder.
            let kept_already = kept
                .filters
                .iter()
                .any(|kept| Arc::ptr_eq(&kept.filter, &current));
            if !kept_already && Arc::strong_count(&current) > 1 {
                push(&mut lists.current, (generation, current));
            }
        }
        lists
            .filters
            .retain(|(_, filter)| Arc::strong_count(filter) > 1);
        lists
            .current
            .retain(|(_, filter)| Arc::strong_count(filter) > 1);
        custody.release_mappings();
        self.retired_sessions
            .store(custody.retired_sessions(), Relaxed);
    }

    /// The R part of [`Self::sweep_retired`], ahead of an admission, whose
    /// own reclaim then sees every R nobody refers to any more.
    pub(crate) fn release_retired_mappings(&self) {
        self.teardown.custody().release_mappings();
    }

    /// Retired sessions, replaced filters of sessions other than `live`, and
    /// last filters kept on their own.
    pub(crate) fn retire_backlog(&self, live: Option<u64>) -> (usize, usize, usize) {
        let custody = self.teardown.custody();
        let lists = &custody.lists;
        let filters = lists
            .filters
            .iter()
            .filter(|(generation, _)| Some(*generation) != live)
            .count();
        (lists.sessions.len(), filters, lists.current.len())
    }

    /// Nothing is left for `mevSession` to release.
    pub(crate) fn nothing_retired(&self) -> bool {
        let custody = self.teardown.custody();
        let lists = &custody.lists;
        custody.live.is_none()
            && lists.sessions.is_empty()
            && lists.filters.is_empty()
            && lists.current.is_empty()
            && lists.mappings.is_empty()
    }

    /// Retires a session still recorded as installed, which it is if the
    /// deadline passed while `mevSession` was replacing it.
    pub(crate) fn retire_installed(&self) {
        let mut custody = self.teardown.custody();
        if let Some(live) = custody.live.take() {
            push(&mut custody.lists.sessions, live);
        }
    }

    // ---- the verdict ----

    /// Everything was released in time. Changes nothing if the verdict is
    /// made already.
    pub(crate) fn complete_teardown(&self) {
        let mut custody = self.teardown.custody();
        if custody.verdict.is_none() {
            custody.sealed = true;
            custody.verdict = Some(Pinned::new());
        }
    }

    /// The deadline has passed: makes the verdict, unless it is made
    /// already. Whatever is still held is kept for the life of the process.
    pub(crate) fn decide_teardown(&self) {
        let live = {
            let mut custody = self.teardown.custody();
            if custody.verdict.is_some() {
                return;
            }
            custody.sealed = true;
            custody.live.as_ref().map(|session| session.generation)
        };
        // Still installed if `mevSession` is stuck, unless it is ending the
        // session right now: whoever does first has it counted. Clearing the
        // pointer turns its guards into references that can be counted.
        // Outside the lock: it wakes the runner.
        if let Some(generation) = live {
            let _ = self.end_session(generation, End::Shutdown);
        }
        let mut custody = self.teardown.custody();
        if custody.verdict.is_some() {
            return;
        }
        custody.keep_what_is_held();
        self.retired_sessions
            .store(custody.retired_sessions(), Relaxed);
        let pinned = custody.count_pins();
        custody.verdict = Some(pinned);
    }

    /// The pins at the time of the verdict, if it is made.
    pub(crate) fn teardown_verdict(&self) -> Option<u64> {
        self.teardown.custody().verdict.as_ref().map(total_pins)
    }

    /// The pins outstanding now: 0 before the verdict, and whenever every
    /// holder of what was kept has let go. What a holder recorded before it
    /// did so is visible to the caller afterwards.
    pub(crate) fn outstanding_pins(&self) -> u64 {
        let pinned = self.teardown.custody().count_pins();
        // The counts are read relaxed. This pairs with the release of each
        // reference found gone, so that the counters read next have what its
        // holder recorded (design 25.6).
        fence(Acquire);
        total_pins(&pinned)
    }

    /// Logs one error per pinned generation, if that falls to the caller and
    /// nobody has done it. A thread in [`Host::join`] does it ahead of
    /// `mevSession` (`by_session`), so that join does not return before the
    /// errors are out.
    pub(crate) fn log_verdict(&self, by_session: bool) {
        let pinned = {
            let mut custody = self.teardown.custody();
            if custody.log_claimed || (by_session && custody.joining) {
                return;
            }
            let Some(pinned) = custody.verdict.clone() else {
                return;
            };
            custody.log_claimed = true;
            pinned
        };
        for (generation, pins) in &pinned {
            log::error!(
                target: LOG_TARGET,
                "mev host: shutdown deadline passed with generation {generation} still pinned: \
                 pins={} session={} superseded_filter={} current_filter={} mapping={} \
                 r_retained={}",
                pins.total(),
                pins.session,
                pins.superseded_filter,
                pins.current_filter,
                pins.mapping,
                pins.r_retained,
            );
        }
    }

    /// Records that the final sample, now handed over, said the shutdown was
    /// incomplete.
    pub(crate) fn publish_finished_incomplete(&self) {
        self.teardown.final_incomplete.store(true, Release);
    }

    /// Whether the final sample is out and said the shutdown was incomplete.
    /// `false` before it, after a complete shutdown and for a service that
    /// never started. What is let go later does not change it. Lock-free.
    pub(crate) fn finished_incomplete(&self) -> bool {
        self.teardown.final_incomplete.load(Acquire)
    }

    // ---- the join ----

    /// Joins the threads that have exited and returns how many have not.
    fn reap_threads(&self) -> usize {
        let mut threads = lock(&self.threads);
        let mut index = 0usize;
        while index < threads.len() {
            let handle = threads.swap_remove(index);
            if let Err(busy) = try_join(handle) {
                threads.push(busy);
                let last = threads.len().saturating_sub(1);
                threads.swap(index, last);
                index = index.saturating_add(1);
            }
        }
        threads.len()
    }

    /// Waits until every thread that was started, or is being started, has
    /// exited, or until the deadline. After the deadline nothing more is
    /// started.
    fn wait_for_threads(&self) -> Waited {
        loop {
            let left = self.teardown_left();
            {
                let mut lifecycle = lock(&self.teardown.lifecycle);
                if left.is_some() {
                    lifecycle.close_absent_followers();
                }
                let done = self.reap_threads() == 0 && !lifecycle.starting();
                if done || left.is_some_and(|left| left.is_zero()) {
                    let status_started = lifecycle.status == Start::Started;
                    let session_started = lifecycle.session == Start::Started;
                    if !done {
                        lifecycle.close();
                    } else if status_started {
                        // No session and no query follow the final sample.
                        lifecycle.close_absent_followers();
                    }
                    return Waited {
                        gave_up: !done,
                        status_started,
                        session_started,
                    };
                }
            }
            // With nobody asking to stop, this waits as long as it takes.
            std::thread::sleep(left.map_or(JOIN_POLL, |left| left.min(JOIN_POLL)));
        }
    }

    /// Joins each thread that has exited by now and detaches the others,
    /// whose names it returns.
    fn detach_threads(&self) -> Vec<String> {
        let handles = std::mem::take(&mut *lock(&self.threads));
        handles
            .into_iter()
            .filter_map(|handle| try_join(handle).err())
            // Dropping the handle detaches the thread.
            .map(|busy| busy.thread().name().unwrap_or("unnamed").to_owned())
            .collect()
    }

    /// [`Host::join`]: waits, decides if need be, joins or detaches every
    /// thread, and then emits the final sample of a started service, once.
    pub(crate) fn join_threads(&self) {
        let _join = lock(&self.teardown.join);
        self.teardown.custody().joining = true;
        let waited = self.wait_for_threads();
        // A `mevSession` that exited made the verdict first, unless it
        // unwound.
        if (waited.gave_up && self.reap_threads() > 0) || waited.session_started {
            self.decide_teardown();
        }
        // What `mevSession` left to this join.
        self.log_verdict(false);
        let detached = if waited.gave_up {
            self.detach_threads()
        } else {
            Vec::new()
        };
        if !detached.is_empty() {
            // As of the detaching. The final sample counts again, after
            // these calls into the logger.
            let pins = self.outstanding_pins();
            for name in &detached {
                log::error!(
                    target: LOG_TARGET,
                    "mev host: shutdown: thread {name} not finished at the deadline, detached; \
                     pins={pins}"
                );
            }
        }
        if waited.status_started {
            let detached_threads = u64::try_from(detached.len()).unwrap_or(u64::MAX);
            service::report_final(self, detached_threads);
        } else if !detached.is_empty() {
            self.warn_if_overrun(self.teardown_elapsed_ns());
        }
        self.teardown.custody().joining = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_more_than_the_deadline_is_an_overrun() {
        assert!(!overran(0));
        assert!(!overran(2_000_000_000));
        assert!(overran(2_000_000_001));
        assert!(overran(u64::MAX));
    }
}
