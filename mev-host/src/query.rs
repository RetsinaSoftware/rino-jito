//! `mevQuery`: the query channel (design 5.7).
//!
//! The runner writes `GetAccounts`, `GetBanks` and `GetChangedAccounts`
//! requests to the query-request ring in its region R. This thread, and no other, reads
//! them, asks the validator's [`QuerySource`] and writes the reply to the
//! query-response ring (ring id K) in V. A commit or replay thread never
//! serves a query, and this thread takes no lock that one of them waits
//! for: the request ring's lock and the response ring's lock are its own.
//!
//! One request is served at a time, in the order of the ring:
//!
//! 1. The request is copied out of R and checked on the copy. A record the
//!    ring refuses, a kind the session's protocol minor does not have, a
//!    body that does not parse or a foreign generation is a protocol fault:
//!    the session thread ends the session.
//! 2. The consumed position is mirrored to V, so that the runner sees the
//!    room.
//! 3. Two limits of this thread alone hold the request back until it may
//!    run: requests per second, and bytes of account data read per second
//!    ([`QueryLimits`]). Nothing is dropped for a limit. Requests wait in
//!    the ring, and the runner sees a full ring. A `GetChangedAccounts`
//!    has a third limit of its own kind, lower than the request rate; it
//!    waits for it after it was taken, and the requests behind it wait
//!    with it.
//! 4. The source is asked. For `GetAccounts` it reads every key, at most
//!    [`QueryLimits::max_read_bytes`] of account data, and only then says
//!    whether the bank could be read (see [`AccountsAnswer`]).
//! 5. The reply goes out as one or more records. Each but the last has
//!    `MORE`. If the response ring stays full for
//!    [`QueryLimits::reply_wait_ns`], or the read budget ended the read
//!    early, the reply ends with `ABORTED`.
//!
//! `GetChangedAccounts` (pool cache design, B2) differs in two ways. The
//! source decides whether the banks can be listed completely before
//! anything is sent, so a reply is either `NOT_AVAILABLE` as a whole or
//! names every bank. And what the source hands back ([`ChangedRead`]) keeps
//! write cache memory of the validator alive, so it is dropped
//! [`QueryLimits::changed_hold_ns`] after it was taken at the latest, also
//! when the response ring is full; the reply then ends as `ABORTED`. The
//! record that says so is written after the drop.
//!
//! Nothing here runs unless the thread was started with
//! [`Host::start_query`], and it does nothing while no session is attached.

use {
    crate::{
        Host, HostError,
        host::{FixedOutcome, lock, monotonic_ns},
        session::Session,
        teardown::ServiceThread,
    },
    mev_api::{
        control::query_kind_since_minor,
        park::TokenBucket,
        ring::Poll,
        wire::{
            ACCT_DATA_TRUNCATED, ACCT_EXECUTABLE, ACCT_MISSING, AccountWrite, BANK_FROZEN,
            BankEntry, BanksReply, BanksReplyEncoder, CHANGED_BANK, CHANGED_DISCARDED,
            CHANGED_GONE, CHANGED_NOT_FROZEN, CHANGED_ROOTED, ChangedReply, ChangedReplyEncoder,
            ChangedScope, FeedPrefix, Framing, KIND_BANKS_REPLY, KIND_CHANGED_REPLY,
            KIND_QUERY_REPLY, MAX_CHANGED_OWNERS, MAX_QUERY_KEYS, Pad, QueryReply,
            QueryReplyEncoder, QueryRequest, REPLY_ABORTED, REPLY_BANK_NOT_FOUND,
            REPLY_BANK_PASSED, REPLY_CLOSED_NOT_LISTED, REPLY_FROZEN, REPLY_LIVE, REPLY_MORE,
            REPLY_NOT_AVAILABLE, WireError,
        },
    },
    std::{
        sync::{
            Arc,
            atomic::{AtomicU64, Ordering::Relaxed},
        },
        time::Duration,
    },
};

/// The limits of the query channel. They are the validator's own: nothing
/// of them is sent to the runner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryLimits {
    /// Requests served per second (design 5.7: 1,000). 0: no limit.
    pub requests_per_second: u32,
    /// Bytes of account data read per second, over all requests. A request
    /// is never cut short for this limit; the next one waits for what it
    /// used. 0: no limit.
    pub read_bytes_per_second: u64,
    /// How much of either rate may be used at once after an idle time, as
    /// the time it takes to earn it.
    pub burst_ns: u64,
    /// Bytes of account data one `GetAccounts` may read. The account that
    /// crosses the limit is the last one read, and the reply ends as
    /// `ABORTED` unless it was the last key.
    pub max_read_bytes: usize,
    /// How long one record of a reply waits for room in the response ring
    /// before the reply is ended as `ABORTED` (design 15: 100 ms).
    pub reply_wait_ns: u64,
    /// How long the thread sleeps when it found nothing to do.
    pub idle_poll_ns: u64,
    /// How long one `GetChangedAccounts` may keep what its source handed
    /// back, which holds write cache memory of the validator. After this
    /// time it is dropped whatever the state of the reply, which then ends
    /// as `ABORTED`.
    pub changed_hold_ns: u64,
    /// `GetChangedAccounts` served per second (pool cache design, B2: 10),
    /// beside `requests_per_second`: one such request walks every account
    /// stored in up to about 40 banks. 0: no limit.
    pub changed_per_second: u32,
    /// How many `GetChangedAccounts` may be served without a wait after
    /// an idle time (10). 0 is taken as 1.
    pub changed_burst: u32,
}

impl Default for QueryLimits {
    fn default() -> Self {
        Self {
            requests_per_second: 1_000,
            read_bytes_per_second: 64 << 20,
            burst_ns: 10_000_000,
            max_read_bytes: 32 << 20,
            reply_wait_ns: 100_000_000,
            idle_poll_ns: 1_000_000,
            changed_hold_ns: 500_000_000,
            changed_per_second: 10,
            changed_burst: 10,
        }
    }
}

/// One bank of [`BankList`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BankListEntry {
    pub slot: u64,
    pub bank_id: u64,
    pub parent_slot: u64,
    pub parent_bank_id: u64,
    pub frozen: bool,
}

/// What `GetBanks` reports: the root and every bank in bank forks, from one
/// read of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankList {
    pub root_slot: u64,
    pub root_bank_id: u64,
    pub banks: Vec<BankListEntry>,
}

/// One account as it was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueriedAccount<'a> {
    pub owner: [u8; 32],
    pub lamports: u64,
    pub executable: bool,
    pub data: &'a [u8],
}

/// The accounts one `GetAccounts` read, in the order of its keys.
pub trait AccountsRead {
    /// Slot and bank id of the bank that was read.
    fn bank(&self) -> (u64, u64);

    /// Whether the bank was frozen before the first account was read.
    fn frozen(&self) -> bool;

    /// How many keys were read: all of them, or fewer if the byte budget
    /// ended the read.
    fn len(&self) -> usize;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The account of key `index`; `None` if it does not exist in the bank
    /// or `index` is not below [`Self::len`].
    fn account(&self, index: usize) -> Option<QueriedAccount<'_>>;
}

/// The answer of a [`QuerySource`] to `GetAccounts`.
pub enum AccountsAnswer {
    /// No such bank, by slot and bank id.
    BankNotFound,
    /// After every key was read, the current root was neither the bank nor
    /// one of its ancestors, by slot and bank id. A read of such a bank can
    /// miss accounts that exist, so nothing of it is reported.
    /// `read_bytes` is the account data that was read before that.
    BankPassed {
        slot: u64,
        bank_id: u64,
        read_bytes: u64,
    },
    /// The root was still the bank or an ancestor of it after the read.
    /// Only then may an account be reported as missing.
    Read(Box<dyn AccountsRead>),
}

/// What a `GetChangedAccounts` says of one bank.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangedState {
    /// Frozen when it was listed: its accounts are final.
    Frozen,
    /// Still storing: no account is listed.
    NotFrozen,
    /// Removed, and never to be rooted: no account is listed.
    Discarded,
    /// Asked for by id and not there (any more): no account is listed.
    Gone,
}

/// One bank of a [`ChangedRead`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChangedBank {
    pub slot: u64,
    pub bank_id: u64,
    pub rooted: bool,
    pub state: ChangedState,
}

/// One account that a bank stored, without its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChangedAccount {
    pub key: [u8; 32],
    pub owner: [u8; 32],
    pub lamports: u64,
    pub data_len: u64,
}

/// The banks of one `GetChangedAccounts`, and what each stored. It may
/// keep memory of the validator alive, so `mevQuery` drops it within
/// [`QueryLimits::changed_hold_ns`]. Its destructor must not block.
pub trait ChangedRead {
    /// Slot and bank id of the root when the banks were listed.
    fn root(&self) -> (u64, u64);

    /// The banks, in the order they are reported.
    fn banks(&self) -> &[ChangedBank];

    /// Replaces `out` with the accounts of bank `index` that one of the
    /// request's owner programs owns. Nothing for a bank that is not
    /// [`ChangedState::Frozen`]. Takes no lock that a commit thread, replay
    /// or transaction loading waits for.
    fn accounts(&self, index: usize, out: &mut Vec<ChangedAccount>);
}

/// The answer of a [`QuerySource`] to `GetChangedAccounts`.
pub enum ChangedAnswer {
    /// The banks in question cannot be listed completely.
    NotAvailable {
        /// Slot and bank id of the root.
        root: (u64, u64),
    },
    Read(Box<dyn ChangedRead>),
}

/// Supplies the answers of the query channel. Called from `mevQuery` only,
/// one call at a time.
///
/// A call may take as long as reading the accounts takes, but must not wait
/// for a lock that a commit thread, replay or transaction loading holds for
/// long, and must not hold one that they need while it reads. A call that
/// never returns keeps `mevQuery` from ending; a teardown then detaches the
/// thread at its deadline.
///
/// Its destructor must not block ([`HostConfig`](crate::HostConfig),
/// "Caller-supplied code"). [`Host::set_query_source`] says which thread
/// can run it.
pub trait QuerySource: Send + Sync {
    /// The root and every bank in bank forks.
    fn banks(&self) -> BankList;

    /// Reads `keys` as of `bank` (slot and bank id), or as of the current
    /// root with `None`, stopping after the account with which the data
    /// read exceeds `max_data_bytes`.
    fn accounts(
        &self,
        bank: Option<(u64, u64)>,
        keys: &[[u8; 32]],
        max_data_bytes: usize,
    ) -> AccountsAnswer;

    /// Lists the banks of `scope` and takes hold of what each stored, for
    /// the accounts that one of `owners` owns. Whether the list is
    /// complete is decided here, before anything is reported.
    fn changed(&self, scope: ChangedScope, owners: &[[u8; 32]]) -> ChangedAnswer;
}

/// Where [`Host::set_query_source`] keeps the source.
#[derive(Default)]
pub(crate) struct QuerySlot {
    source: Option<Arc<dyn QuerySource>>,
    /// The host is being torn down: the source is not called or replaced
    /// any more.
    closed: bool,
}

/// Counters of the query channel, all since the host was created.
#[derive(Default)]
pub(crate) struct QueryStats {
    get_accounts: AtomicU64,
    get_banks: AtomicU64,
    get_changed_accounts: AtomicU64,
    records: AtomicU64,
    aborted: AtomicU64,
    bank_not_found: AtomicU64,
    bank_passed: AtomicU64,
    not_available: AtomicU64,
    read_bytes: AtomicU64,
    changed_accounts: AtomicU64,
    request_losses: AtomicU64,
    faults: AtomicU64,
}

/// A copy of the counters of the query channel ([`Host::query_totals`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueryTotals {
    /// `GetAccounts` requests taken from the ring.
    pub get_accounts: u64,
    /// `GetBanks` requests taken from the ring.
    pub get_banks: u64,
    /// `GetChangedAccounts` requests taken from the ring.
    pub get_changed_accounts: u64,
    /// Reply records published on the query-response ring.
    pub records: u64,
    /// Replies that ended as `ABORTED`: a full response ring, the read
    /// budget, the hold time of a `GetChangedAccounts`, or no source.
    pub aborted: u64,
    /// Replies that were `BANK_NOT_FOUND`.
    pub bank_not_found: u64,
    /// Replies that were `BANK_PASSED`.
    pub bank_passed: u64,
    /// `GetChangedAccounts` replies that were `NOT_AVAILABLE`.
    pub not_available: u64,
    /// Bytes of account data read for `GetAccounts`.
    pub read_bytes: u64,
    /// Accounts listed in `GetChangedAccounts` replies.
    pub changed_accounts: u64,
    /// Times the request ring reported requests lost before they were read.
    pub request_losses: u64,
    /// Sessions ended because of what was found on the request ring.
    pub faults: u64,
}

impl Host {
    /// Replaces the source of the query channel's answers. After
    /// [`Host::close_query_source`] the argument is not taken. Whichever
    /// source is not kept is released here with no lock held, as for
    /// [`Host::set_status_source`]: on this thread, or on `mevQuery` if it
    /// is still in a call to it. The source installed when `mevQuery` ends
    /// is released by `mevQuery`; if that thread never started, by
    /// whichever thread destroys the host.
    ///
    /// Without a source every request is answered `ABORTED`.
    pub fn set_query_source(&self, source: Option<Arc<dyn QuerySource>>) {
        let unused = {
            let mut slot = lock(&self.query_source);
            if slot.closed {
                source
            } else {
                std::mem::replace(&mut slot.source, source)
            }
        };
        drop(unused);
    }

    /// For a teardown: the query source is not called or replaced any more.
    /// `mevQuery` drops it as it ends. Never blocks on the source.
    pub fn close_query_source(&self) {
        lock(&self.query_source).closed = true;
    }

    fn query_source(&self) -> Option<Arc<dyn QuerySource>> {
        let slot = lock(&self.query_source);
        slot.source.clone().filter(|_| !slot.closed)
    }

    /// Closes the slot and drops its source, on the calling thread and with
    /// no lock held.
    fn retire_query_source(&self) {
        let source = {
            let mut slot = lock(&self.query_source);
            slot.closed = true;
            slot.source.take()
        };
        drop(source);
    }

    /// Starts the `mevQuery` thread, which serves the query channel of
    /// whichever session is attached. Without it requests are never read.
    ///
    /// Everything the thread keeps for its lifetime is allocated here
    /// first; on any failure nothing is started and the call may be
    /// retried. [`HostError::AlreadyStarted`] if the thread exists or has
    /// existed, [`HostError::Stopped`] once a teardown has been through.
    /// A later [`Host::join`] ends the thread like the other two.
    pub fn start_query(self: &Arc<Self>) -> Result<(), HostError> {
        self.begin_start(ServiceThread::Query)?;
        let started = self.spawn_query();
        if started.is_err() {
            self.start_failed(ServiceThread::Query);
        }
        started
    }

    fn spawn_query(self: &Arc<Self>) -> Result<(), HostError> {
        let server = Server::new(self)?;
        self.reserve_thread_slot()?;
        let host = Arc::clone(self);
        let (go, proceed) = std::sync::mpsc::sync_channel::<()>(1);
        let handle = self.spawn_thread("mevQuery", move || {
            if proceed.recv().is_ok() {
                server.run(&host);
            }
            host.retire_query_source();
        })?;
        if let Err(handle) = self.commit_start(ServiceThread::Query, handle, || ()) {
            // Never told to go, so it returns at once.
            drop(go);
            let _ = handle.join();
            return Err(HostError::Stopped);
        }
        // The thread is waiting for this.
        let _ = go.send(());
        Ok(())
    }

    /// The counters of the query channel.
    pub fn query_totals(&self) -> QueryTotals {
        let stats = &self.query_stats;
        let load = |counter: &AtomicU64| counter.load(Relaxed);
        QueryTotals {
            get_accounts: load(&stats.get_accounts),
            get_banks: load(&stats.get_banks),
            get_changed_accounts: load(&stats.get_changed_accounts),
            records: load(&stats.records),
            aborted: load(&stats.aborted),
            bank_not_found: load(&stats.bank_not_found),
            bank_passed: load(&stats.bank_passed),
            not_available: load(&stats.not_available),
            read_bytes: load(&stats.read_bytes),
            changed_accounts: load(&stats.changed_accounts),
            request_losses: load(&stats.request_losses),
            faults: load(&stats.faults),
        }
    }

    /// Whether `session` is still the installed one.
    pub(crate) fn is_installed(&self, session: &Session) -> bool {
        self.session
            .load()
            .as_deref()
            .is_some_and(|live| live.generation == session.generation)
    }
}

fn count(counter: &AtomicU64) {
    counter.fetch_add(1, Relaxed);
}

/// Spaces work at a rate: each piece of work pushes the time of the next
/// one out by what it costs. After an idle time, work that costs up to
/// `burst_ns` may start together with the first piece.
#[derive(Clone, Copy, Debug)]
struct Pacer {
    next_ns: u64,
    burst_ns: u64,
}

impl Pacer {
    fn new(burst_ns: u64) -> Self {
        Self {
            next_ns: 0,
            burst_ns,
        }
    }

    /// How long from `now_ns` until the next piece of work may start.
    fn wait_ns(&self, now_ns: u64) -> u64 {
        self.next_ns.saturating_sub(now_ns)
    }

    /// Work that costs `cost_ns` of the rate started at `now_ns`.
    fn charge(&mut self, now_ns: u64, cost_ns: u64) {
        self.next_ns = self
            .next_ns
            .max(now_ns.saturating_sub(self.burst_ns))
            .saturating_add(cost_ns);
    }
}

/// Nanoseconds that `amount` units cost at `per_second` units per second;
/// nothing at a rate of 0, which is no limit.
fn cost_ns(amount: u64, per_second: u64) -> u64 {
    u128::from(amount)
        .saturating_mul(1_000_000_000)
        .checked_div(u128::from(per_second))
        .map_or(0, |ns| u64::try_from(ns).unwrap_or(u64::MAX))
}

/// A request, copied out of the ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Request {
    /// The keys are in [`Server::keys`].
    Accounts {
        query_id: u64,
        bank: Option<(u64, u64)>,
    },
    Banks {
        query_id: u64,
    },
    /// The owner programs are in [`Server::keys`].
    Changed {
        query_id: u64,
        scope: ChangedScope,
    },
}

/// What one look at the request ring found.
enum Taken {
    /// Nothing to do for now.
    Nothing,
    /// Something was consumed that needs no answer.
    Skipped,
    Request(Request),
}

/// How the attempt to publish one record ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    Published,
    /// The ring had no room until the deadline.
    Full,
    /// The session is gone, the host is stopping or the record cannot be
    /// published at all: the reply is given up.
    GaveUp,
}

/// The state of the `mevQuery` thread.
struct Server {
    limits: QueryLimits,
    /// Data bytes of an account that are copied into a reply.
    max_account_bytes: usize,
    requests: Pacer,
    read_bytes: Pacer,
    /// The rate of `GetChangedAccounts` alone.
    changed_rate: Pacer,
    /// A `GetChangedAccounts` that was taken from the ring and waits for
    /// `changed_rate`, with the generation of its session. Its owner
    /// programs stay in `keys`: nothing else is taken while it waits.
    held: Option<(u64, Request)>,
    /// The wake step's own rate limit, as every producer has one.
    bucket: TokenBucket,
    /// The keys of the request being served: of a `GetAccounts`, or the
    /// owner programs of a `GetChangedAccounts`.
    keys: Vec<[u8; 32]>,
    /// The accounts of the bank being reported for a `GetChangedAccounts`.
    changed: Vec<ChangedAccount>,
    /// One record body: as long as the largest the response ring carries.
    body: Vec<u8>,
}

impl Server {
    fn new(host: &Host) -> Result<Self, HostError> {
        let layout = host.region.layout();
        let limits = host.region.limits();
        let max_record = limits.ring_max_record(layout.query_ring_bytes());
        let body_len =
            usize::try_from(u64::from(max_record).saturating_sub(mev_api::ring::HEADER_BYTES))
                .map_err(|_| HostError::Alloc)?;
        // One account with a byte of data must fit a record of its own.
        let least = QueryReply::SIZE
            .saturating_add(AccountWrite::SIZE)
            .saturating_add(8);
        if body_len < least {
            return Err(HostError::Config(
                "query_ring_bytes cannot carry one account of a reply",
            ));
        }
        let mut body = Vec::new();
        body.try_reserve_exact(body_len)
            .map_err(|_| HostError::Alloc)?;
        body.resize(body_len, 0);
        let mut keys = Vec::new();
        keys.try_reserve_exact(usize::from(MAX_QUERY_KEYS.max(MAX_CHANGED_OWNERS)))
            .map_err(|_| HostError::Alloc)?;
        // One account of a `CHANGED_REPLY` must fit a record.
        if body_len < ChangedReply::SIZE.saturating_add(mev_api::wire::ChangedAccount::SIZE) {
            return Err(HostError::Config(
                "query_ring_bytes cannot carry one account of a reply",
            ));
        }
        let query = host.config.query;
        Ok(Self {
            limits: query,
            max_account_bytes: usize::try_from(limits.max_account_bytes).unwrap_or(usize::MAX),
            requests: Pacer::new(query.burst_ns),
            read_bytes: Pacer::new(query.burst_ns),
            // A burst of n is the first request and n - 1 more at once.
            changed_rate: Pacer::new(
                cost_ns(1, u64::from(query.changed_per_second))
                    .saturating_mul(u64::from(query.changed_burst.saturating_sub(1))),
            ),
            held: None,
            bucket: TokenBucket::new(monotonic_ns()),
            keys,
            changed: Vec::new(),
            body,
        })
    }

    fn run(mut self, host: &Host) {
        let idle = Duration::from_nanos(self.limits.idle_poll_ns);
        while !host.stop_requested() {
            let wait_ns = self.round(host);
            if wait_ns > 0 {
                std::thread::park_timeout(Duration::from_nanos(wait_ns).min(idle));
            }
        }
    }

    /// Serves at most one request. Returns how long there is nothing to
    /// do, in nanoseconds; 0 if the ring is to be looked at again at once.
    fn round(&mut self, host: &Host) -> u64 {
        // Counted: the session and its R stay until this request is done.
        // The session thread never lets go of a session that is held.
        let Some(session) = host.session.load_full() else {
            return self.limits.idle_poll_ns;
        };
        if session.query_fault.load(Relaxed) {
            return self.limits.idle_poll_ns;
        }
        // A request that waits for the rate of its kind was taken and
        // charged to the request rate before. One of another session is
        // owed no answer.
        let held = self
            .held
            .take()
            .filter(|(generation, _)| *generation == session.generation);
        let request = if let Some((_, request)) = held {
            request
        } else {
            let now_ns = monotonic_ns();
            let wait_ns = self
                .requests
                .wait_ns(now_ns)
                .max(self.read_bytes.wait_ns(now_ns));
            if wait_ns > 0 {
                return wait_ns;
            }
            let request = match self.take(host, &session) {
                Taken::Nothing => return self.limits.idle_poll_ns,
                Taken::Skipped => return 0,
                Taken::Request(request) => request,
            };
            self.requests.charge(
                now_ns,
                cost_ns(1, u64::from(self.limits.requests_per_second)),
            );
            request
        };
        if matches!(request, Request::Changed { .. }) {
            // The request waits here, at the head of the ring, and the
            // ones behind it with it: none is dropped.
            let now_ns = monotonic_ns();
            let wait_ns = self.changed_rate.wait_ns(now_ns);
            if wait_ns > 0 {
                self.held = Some((session.generation, request));
                return wait_ns;
            }
            self.changed_rate.charge(
                now_ns,
                cost_ns(1, u64::from(self.limits.changed_per_second)),
            );
        }
        match request {
            Request::Banks { query_id } => {
                count(&host.query_stats.get_banks);
                self.serve_banks(host, &session, query_id);
            }
            Request::Accounts { query_id, bank } => {
                count(&host.query_stats.get_accounts);
                let read = self.serve_accounts(host, &session, query_id, bank);
                host.query_stats.read_bytes.fetch_add(read, Relaxed);
                self.read_bytes.charge(
                    monotonic_ns(),
                    cost_ns(read, self.limits.read_bytes_per_second),
                );
            }
            Request::Changed { query_id, scope } => {
                count(&host.query_stats.get_changed_accounts);
                self.serve_changed(host, &session, query_id, scope);
            }
        }
        0
    }

    /// Takes the next record of the request ring, checks it and mirrors
    /// the consumed position.
    fn take(&mut self, host: &Host, session: &Session) -> Taken {
        let (taken, tail) = {
            let mut requests = lock(&session.query_requests);
            let taken = match requests.poll() {
                Ok(Poll::Empty) => return Taken::Nothing,
                // The runner's own ring was full: it refused those requests
                // to its module, and none of them is owed an answer.
                Ok(Poll::Loss(_)) => {
                    count(&host.query_stats.request_losses);
                    Some(Taken::Skipped)
                }
                Ok(Poll::Record(record)) => {
                    let kind = record.header().kind;
                    parse(
                        kind,
                        record.payload(),
                        session.protocol_minor,
                        session.generation,
                        &mut self.keys,
                    )
                    .map(Taken::Request)
                }
                Err(_) => None,
            };
            (taken, requests.tail())
        };
        let Some(taken) = taken else {
            // The session thread ends the session; nothing more is read.
            count(&host.query_stats.faults);
            session.query_fault.store(true, Relaxed);
            return Taken::Nothing;
        };
        lock(&host.query_tail).publish(session.generation, tail);
        taken
    }

    fn serve_banks(&mut self, host: &Host, session: &Session, query_id: u64) {
        let watermark = host.seq_watermark();
        let Some(source) = host.query_source() else {
            let fixed = banks_reply(query_id, (0, 0), watermark, REPLY_ABORTED);
            count(&host.query_stats.aborted);
            self.send_banks(host, session, &fixed, &[], None);
            return;
        };
        let list = source.banks();
        let root = (list.root_slot, list.root_bank_id);
        let mut left = list.banks.as_slice();
        loop {
            let fixed = banks_reply(query_id, root, watermark, 0);
            let wait = Some(self.limits.reply_wait_ns);
            match self.send_banks(host, session, &fixed, left, wait) {
                (Sent::Published, 0) => return,
                (Sent::Published, rest) => {
                    left = left.get(left.len().saturating_sub(rest)..).unwrap_or(&[]);
                }
                (Sent::Full, _) => {
                    let fixed = banks_reply(query_id, root, watermark, REPLY_ABORTED);
                    count(&host.query_stats.aborted);
                    self.send_banks(host, session, &fixed, &[], None);
                    return;
                }
                (Sent::GaveUp, _) => return,
            }
        }
    }

    /// Publishes one `BANKS_REPLY` record with as many of `banks` as fit,
    /// flagged `MORE` if some are left. Returns how many are left.
    fn send_banks(
        &mut self,
        host: &Host,
        session: &Session,
        fixed: &BanksReply,
        banks: &[BankListEntry],
        wait_ns: Option<u64>,
    ) -> (Sent, usize) {
        let encoded = (|| {
            let mut encoder = BanksReplyEncoder::new(&mut self.body, fixed)?;
            let mut taken = 0usize;
            for bank in banks {
                let entry = BankEntry {
                    slot: bank.slot,
                    bank_id: bank.bank_id,
                    parent_slot: bank.parent_slot,
                    parent_bank_id: bank.parent_bank_id,
                    bank_flags: if bank.frozen { BANK_FROZEN } else { 0 },
                    _pad: Pad::ZERO,
                };
                match encoder.bank(&entry) {
                    Ok(()) => taken = taken.saturating_add(1),
                    // At most 65,535 to a record, and what fits.
                    Err(WireError::NoSpace | WireError::Count) => break,
                    Err(error) => return Err(error),
                }
            }
            let left = banks.len().saturating_sub(taken);
            if left > 0 {
                if taken == 0 {
                    return Err(WireError::NoSpace);
                }
                encoder.set_reply_flags(fixed.reply_flags | REPLY_MORE);
            }
            Ok((encoder.finish()?, left))
        })();
        let Ok((len, left)) = encoded else {
            return (Sent::GaveUp, banks.len());
        };
        (
            self.send(host, session, KIND_BANKS_REPLY, len, wait_ns),
            left,
        )
    }

    /// Serves one `GetChangedAccounts`.
    ///
    /// The source's answer is dropped before this returns, and at the
    /// latest [`QueryLimits::changed_hold_ns`] after it was taken: no
    /// record waits for room past that time while it is held. The record
    /// that ends an aborted reply is written after the drop, since it
    /// waits for room without a limit.
    fn serve_changed(
        &mut self,
        host: &Host,
        session: &Session,
        query_id: u64,
        scope: ChangedScope,
    ) {
        let watermark = host.seq_watermark();
        let stats = &host.query_stats;
        let ends = |flags: u8| ChangedReply {
            prefix: prefix((0, 0), watermark),
            query_id,
            reply_flags: flags | REPLY_CLOSED_NOT_LISTED,
            ..ChangedReply::ZERO
        };
        let Some(source) = host.query_source() else {
            count(&stats.aborted);
            self.send_changed_end(host, session, &ends(REPLY_ABORTED));
            return;
        };
        let read = match source.changed(scope, &self.keys) {
            ChangedAnswer::NotAvailable { root } => {
                count(&stats.not_available);
                let fixed = ChangedReply {
                    root_slot: root.0,
                    root_bank_id: root.1,
                    ..ends(REPLY_NOT_AVAILABLE)
                };
                self.send_changed_end(host, session, &fixed);
                return;
            }
            ChangedAnswer::Read(read) => read,
        };
        let hold_until = monotonic_ns().saturating_add(self.limits.changed_hold_ns);
        let root = read.root();
        let complete = self.send_changed(
            host,
            session,
            query_id,
            watermark,
            read.as_ref(),
            hold_until,
        );
        // Before the last word, which may wait for room for long.
        drop(read);
        match complete {
            Some(true) => {}
            Some(false) => {
                count(&stats.aborted);
                let fixed = ChangedReply {
                    root_slot: root.0,
                    root_bank_id: root.1,
                    ..ends(REPLY_ABORTED)
                };
                self.send_changed_end(host, session, &fixed);
            }
            // The session is gone: nobody to tell.
            None => {}
        }
    }

    /// Publishes the records of a `GetChangedAccounts` reply while `read`
    /// is held. `Some(true)`: all of them, the last without `MORE`.
    /// `Some(false)`: the reply has to end as `ABORTED`, because a record
    /// found no room in time or `hold_until` passed; every record sent had
    /// `MORE`. `None`: the reply was given up.
    fn send_changed(
        &mut self,
        host: &Host,
        session: &Session,
        query_id: u64,
        watermark: u64,
        read: &dyn ChangedRead,
        hold_until: u64,
    ) -> Option<bool> {
        let root = read.root();
        let banks = read.banks();
        if banks.is_empty() {
            let fixed = ChangedReply {
                prefix: prefix((0, 0), watermark),
                query_id,
                root_slot: root.0,
                root_bank_id: root.1,
                reply_flags: REPLY_CLOSED_NOT_LISTED,
                ..ChangedReply::ZERO
            };
            let len = ChangedReplyEncoder::new(&mut self.body, &fixed)
                .and_then(|encoder| encoder.finish())
                .ok()?;
            return self.send_held(host, session, len, hold_until);
        }
        let mut accounts = std::mem::take(&mut self.changed);
        let mut outcome = Some(true);
        'banks: for (index, bank) in banks.iter().enumerate() {
            if monotonic_ns() >= hold_until {
                outcome = Some(false);
                break;
            }
            read.accounts(index, &mut accounts);
            let last_bank = index.saturating_add(1) == banks.len();
            let mut bank_flags = CHANGED_BANK;
            if bank.rooted {
                bank_flags |= CHANGED_ROOTED;
            }
            bank_flags |= match bank.state {
                ChangedState::Frozen => 0,
                ChangedState::NotFrozen => CHANGED_NOT_FROZEN,
                ChangedState::Discarded => CHANGED_DISCARDED,
                ChangedState::Gone => CHANGED_GONE,
            };
            if bank.state != ChangedState::Frozen {
                accounts.clear();
            }
            let fixed = ChangedReply {
                prefix: prefix((bank.slot, bank.bank_id), watermark),
                query_id,
                root_slot: root.0,
                root_bank_id: root.1,
                reply_flags: REPLY_CLOSED_NOT_LISTED,
                bank_flags,
                ..ChangedReply::ZERO
            };
            let mut left = accounts.as_slice();
            // At least one record a bank, also for one without accounts.
            loop {
                let Ok((len, rest)) = self.encode_changed(&fixed, left, last_bank) else {
                    outcome = None;
                    break 'banks;
                };
                let listed = left.len().saturating_sub(rest);
                match self.send_held(host, session, len, hold_until) {
                    Some(true) => {}
                    other => {
                        outcome = other;
                        break 'banks;
                    }
                }
                host.query_stats
                    .changed_accounts
                    .fetch_add(u64::try_from(listed).unwrap_or(u64::MAX), Relaxed);
                left = left.get(listed..).unwrap_or(&[]);
                if left.is_empty() {
                    break;
                }
            }
        }
        accounts.clear();
        self.changed = accounts;
        outcome
    }

    /// Encodes one `CHANGED_REPLY` record with as many of `accounts` as
    /// fit. It has `MORE` unless it holds the last account of the last
    /// bank. Returns the body length and how many accounts are left.
    fn encode_changed(
        &mut self,
        fixed: &ChangedReply,
        accounts: &[ChangedAccount],
        last_bank: bool,
    ) -> Result<(usize, usize), WireError> {
        let mut encoder = ChangedReplyEncoder::new(&mut self.body, fixed)?;
        let mut taken = 0usize;
        for account in accounts {
            let entry = mev_api::wire::ChangedAccount {
                pubkey: account.key,
                owner: account.owner,
                lamports: account.lamports,
                data_len: account.data_len,
            };
            match encoder.account(&entry) {
                Ok(()) => taken = taken.saturating_add(1),
                // At most 65,535 to a record, and what fits.
                Err(WireError::NoSpace | WireError::Count) => break,
                Err(error) => return Err(error),
            }
        }
        let left = accounts.len().saturating_sub(taken);
        if left > 0 && taken == 0 {
            return Err(WireError::NoSpace);
        }
        if left > 0 || !last_bank {
            encoder.set_reply_flags(fixed.reply_flags | REPLY_MORE);
        }
        Ok((encoder.finish()?, left))
    }

    /// Publishes one record of a `GetChangedAccounts` reply while the
    /// source's answer is held: it waits for room for
    /// [`QueryLimits::reply_wait_ns`], and never past `hold_until`.
    /// `Some(true)` published, `Some(false)` no room in time, `None` given
    /// up.
    fn send_held(
        &mut self,
        host: &Host,
        session: &Session,
        len: usize,
        hold_until: u64,
    ) -> Option<bool> {
        let left = hold_until.saturating_sub(monotonic_ns());
        let wait = self.limits.reply_wait_ns.min(left);
        match self.send(host, session, KIND_CHANGED_REPLY, len, Some(wait)) {
            Sent::Published => Some(true),
            Sent::Full => Some(false),
            Sent::GaveUp => None,
        }
    }

    /// Publishes a `CHANGED_REPLY` record that names no bank and ends its
    /// reply, with no deadline. Nothing of the validator is held by then.
    fn send_changed_end(&mut self, host: &Host, session: &Session, fixed: &ChangedReply) {
        let encoded =
            ChangedReplyEncoder::new(&mut self.body, fixed).and_then(|encoder| encoder.finish());
        if let Ok(len) = encoded {
            self.send(host, session, KIND_CHANGED_REPLY, len, None);
        }
    }

    /// Serves one `GetAccounts`. Returns the bytes of account data read.
    fn serve_accounts(
        &mut self,
        host: &Host,
        session: &Session,
        query_id: u64,
        bank: Option<(u64, u64)>,
    ) -> u64 {
        // Loaded before the read: every account is at least as new as this
        // (design 5.7).
        let watermark = host.seq_watermark();
        let named = bank.unwrap_or((0, 0));
        let stats = &host.query_stats;
        let Some(source) = host.query_source() else {
            count(&stats.aborted);
            self.send_flags(host, session, query_id, named, watermark, REPLY_ABORTED);
            return 0;
        };
        let read = match source.accounts(bank, &self.keys, self.limits.max_read_bytes) {
            AccountsAnswer::BankNotFound => {
                count(&stats.bank_not_found);
                let flags = REPLY_BANK_NOT_FOUND;
                self.send_flags(host, session, query_id, named, watermark, flags);
                return 0;
            }
            AccountsAnswer::BankPassed {
                slot,
                bank_id,
                read_bytes,
            } => {
                count(&stats.bank_passed);
                let flags = REPLY_BANK_PASSED;
                self.send_flags(host, session, query_id, (slot, bank_id), watermark, flags);
                return read_bytes;
            }
            AccountsAnswer::Read(read) => read,
        };
        let state = if read.frozen() {
            REPLY_FROZEN
        } else {
            REPLY_LIVE
        };
        let answered = read.len().min(self.keys.len());
        let complete = answered == self.keys.len();
        let read_bytes =
            (0..answered)
                .filter_map(|index| read.account(index))
                .fold(0u64, |sum, account| {
                    sum.saturating_add(u64::try_from(account.data.len()).unwrap_or(u64::MAX))
                });
        let mut next = 0usize;
        loop {
            let fixed = query_reply(query_id, read.bank(), watermark, state);
            let ends = if complete { 0 } else { REPLY_ABORTED };
            let encoded = self.encode_accounts(&fixed, read.as_ref(), next, answered, ends);
            let Ok((len, after)) = encoded else {
                return read_bytes;
            };
            let last = after == answered;
            match self.send(
                host,
                session,
                KIND_QUERY_REPLY,
                len,
                Some(self.limits.reply_wait_ns),
            ) {
                Sent::Published if last => {
                    if !complete {
                        count(&stats.aborted);
                    }
                    return read_bytes;
                }
                Sent::Published => next = after,
                Sent::Full => {
                    count(&stats.aborted);
                    let flags = state | REPLY_ABORTED;
                    self.send_flags(host, session, query_id, read.bank(), watermark, flags);
                    return read_bytes;
                }
                Sent::GaveUp => return read_bytes,
            }
        }
    }

    /// Encodes one `QUERY_REPLY` record with the accounts from `next` on
    /// that fit, up to `end`. A record that is not the last has `MORE`; the
    /// last one has `ends`. Returns the body length and the index after the
    /// last account encoded.
    fn encode_accounts(
        &mut self,
        fixed: &QueryReply,
        read: &dyn AccountsRead,
        next: usize,
        end: usize,
        ends: u8,
    ) -> Result<(usize, usize), WireError> {
        // What one account may bring at most: a record of its own.
        let room = self
            .body
            .len()
            .saturating_sub(QueryReply::SIZE)
            .saturating_sub(AccountWrite::SIZE);
        let max_copy = self.max_account_bytes.min(room) & !7usize;
        let mut encoder = QueryReplyEncoder::new(&mut self.body, fixed)?;
        let mut index = next;
        while index < end {
            let key = *self.keys.get(index).ok_or(WireError::Count)?;
            let appended = match read.account(index) {
                None => encoder.account(
                    &AccountWrite {
                        pubkey: key,
                        acct_flags: ACCT_MISSING,
                        ..AccountWrite::ZERO
                    },
                    &[],
                ),
                Some(account) => {
                    let copied = account.data.get(..max_copy).unwrap_or(account.data);
                    let mut acct_flags = 0;
                    if account.executable {
                        acct_flags |= ACCT_EXECUTABLE;
                    }
                    if copied.len() < account.data.len() {
                        acct_flags |= ACCT_DATA_TRUNCATED;
                    }
                    encoder.account(
                        &AccountWrite {
                            pubkey: key,
                            owner: account.owner,
                            lamports: account.lamports,
                            data_len: u32::try_from(account.data.len())
                                .map_err(|_| WireError::TooLong)?,
                            acct_flags,
                            ..AccountWrite::ZERO
                        },
                        copied,
                    )
                }
            };
            match appended {
                Ok(()) => index = index.saturating_add(1),
                Err(WireError::NoSpace | WireError::Count) if index > next => break,
                Err(error) => return Err(error),
            }
        }
        let flags = if index < end { REPLY_MORE } else { ends };
        encoder.set_reply_flags(fixed.reply_flags | flags);
        Ok((encoder.finish()?, index))
    }

    /// Publishes a `QUERY_REPLY` record that has only `flags` to say, with
    /// no deadline: it is the last word of its reply.
    fn send_flags(
        &mut self,
        host: &Host,
        session: &Session,
        query_id: u64,
        bank: (u64, u64),
        watermark: u64,
        flags: u8,
    ) {
        let fixed = query_reply(query_id, bank, watermark, flags);
        let encoded = QueryReplyEncoder::new(&mut self.body, &fixed).and_then(|e| e.finish());
        if let Ok(len) = encoded {
            self.send(host, session, KIND_QUERY_REPLY, len, None);
        }
    }

    /// Publishes the first `len` bytes of the record buffer. A full ring is
    /// tried again until there is room, the session is no longer installed
    /// or the host is stopping; with `wait_ns`, only that long.
    fn send(
        &mut self,
        host: &Host,
        session: &Session,
        kind: u16,
        len: usize,
        wait_ns: Option<u64>,
    ) -> Sent {
        let Some(body) = self.body.get(..len) else {
            return Sent::GaveUp;
        };
        let deadline = wait_ns.map(|wait| monotonic_ns().saturating_add(wait));
        loop {
            match host.publish_query_record(session, &mut self.bucket, kind, body) {
                FixedOutcome::Published(_) => {
                    count(&host.query_stats.records);
                    return Sent::Published;
                }
                FixedOutcome::NoRoom | FixedOutcome::Busy => {}
                FixedOutcome::Stale | FixedOutcome::Failed => return Sent::GaveUp,
            }
            if host.stop_requested() || !host.is_installed(session) {
                return Sent::GaveUp;
            }
            if deadline.is_some_and(|deadline| monotonic_ns() >= deadline) {
                return Sent::Full;
            }
            std::thread::park_timeout(FULL_RING_POLL);
        }
    }
}

/// How long `mevQuery` sleeps between two tries on a full response ring.
const FULL_RING_POLL: Duration = Duration::from_micros(100);

fn prefix(bank: (u64, u64), watermark: u64) -> FeedPrefix {
    FeedPrefix {
        publish_ns: monotonic_ns(),
        slot: bank.0,
        bank_id: bank.1,
        commit_seq: watermark,
    }
}

fn query_reply(query_id: u64, bank: (u64, u64), watermark: u64, reply_flags: u8) -> QueryReply {
    QueryReply {
        prefix: prefix(bank, watermark),
        query_id,
        reply_flags,
        ..QueryReply::ZERO
    }
}

fn banks_reply(query_id: u64, root: (u64, u64), watermark: u64, reply_flags: u8) -> BanksReply {
    BanksReply {
        prefix: prefix(root, watermark),
        query_id,
        root_slot: root.0,
        root_bank_id: root.1,
        reply_flags,
        ..BanksReply::ZERO
    }
}

/// Checks one record of the request ring, as copied out of it, and takes
/// what the request says. `None` is a protocol fault: a kind that the
/// session's protocol minor does not have, a body that does not parse, or
/// a generation other than the session's.
fn parse(
    kind: u16,
    payload: &[u8],
    protocol_minor: u16,
    generation: u64,
    keys: &mut Vec<[u8; 32]>,
) -> Option<Request> {
    parse_since(
        kind,
        payload,
        protocol_minor,
        generation,
        keys,
        query_kind_since_minor,
    )
}

/// [`parse`] with the first minor of each kind from `since_minor` (design
/// 28.7: the validator accepts only what the negotiated minor has).
fn parse_since(
    kind: u16,
    payload: &[u8],
    protocol_minor: u16,
    generation: u64,
    keys: &mut Vec<[u8; 32]>,
    since_minor: fn(u16) -> Option<u16>,
) -> Option<Request> {
    if since_minor(kind)? > protocol_minor {
        return None;
    }
    let request = QueryRequest::parse(kind, payload, Framing::RingPayload).ok()?;
    if request.generation() != generation {
        return None;
    }
    Some(match request {
        QueryRequest::GetBanks(request) => Request::Banks {
            query_id: request.query_id,
        },
        QueryRequest::GetAccounts(view) => {
            keys.clear();
            // Reserved for the most a request carries: this never grows.
            keys.extend(view.keys.iter().copied());
            let fixed = view.fixed;
            let root = fixed.bank_slot == 0 && fixed.bank_id == 0;
            Request::Accounts {
                query_id: fixed.query_id,
                bank: (!root).then_some((fixed.bank_slot, fixed.bank_id)),
            }
        }
        QueryRequest::GetChangedAccounts(view) => {
            keys.clear();
            // Reserved for the most a request carries: this never grows.
            keys.extend(view.owners.iter().copied());
            Request::Changed {
                query_id: view.fixed.query_id,
                scope: view.scope,
            }
        }
    })
}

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
        mev_api::{
            layout::{KIND_GET_ACCOUNTS, KIND_GET_BANKS},
            wire::{GetAccounts, GetBanks, encode_get_accounts},
        },
    };

    #[test]
    fn a_pacer_allows_a_burst_after_idling_and_then_the_rate() {
        // One unit per 1,000 ns; three more may start with the first.
        let mut pacer = Pacer::new(3_000);
        let start = 1_000_000;
        for _ in 0..4 {
            assert_eq!(pacer.wait_ns(start), 0);
            pacer.charge(start, 1_000);
        }
        // The fifth waits for one interval, the next for one more.
        assert_eq!(pacer.wait_ns(start), 1_000);
        pacer.charge(start, 1_000);
        assert_eq!(pacer.wait_ns(start), 2_000);
        assert_eq!(pacer.wait_ns(start + 2_000), 0);
        // A long idle time earns the burst again, and no more.
        let later = start + 1_000_000_000;
        for _ in 0..4 {
            assert_eq!(pacer.wait_ns(later), 0);
            pacer.charge(later, 1_000);
        }
        assert_eq!(pacer.wait_ns(later), 1_000);
        // One large piece of work is paid off before the next starts.
        let mut pacer = Pacer::new(4_000);
        pacer.charge(start, 50_000);
        assert_eq!(pacer.wait_ns(start), 46_000);
        assert_eq!(pacer.wait_ns(start + 46_000), 0);
    }

    #[test]
    fn costs_follow_the_rate_and_zero_is_no_limit() {
        assert_eq!(cost_ns(1, 1_000), 1_000_000);
        assert_eq!(cost_ns(32 << 20, 64 << 20), 500_000_000);
        assert_eq!(cost_ns(0, 1_000), 0);
        assert_eq!(cost_ns(5, 0), 0);
        assert_eq!(cost_ns(u64::MAX, 1), u64::MAX);
    }

    fn get_accounts(generation: u64, bank: (u64, u64), keys: &[[u8; 32]]) -> Vec<u8> {
        let mut out = vec![0u8; 4096];
        let fixed = GetAccounts {
            query_id: 7,
            generation,
            bank_slot: bank.0,
            bank_id: bank.1,
            ..GetAccounts::ZERO
        };
        let len = encode_get_accounts(&mut out, &fixed, keys).unwrap();
        // As the ring hands it over: padded with zeros to 16 bytes.
        out.truncate(len.next_multiple_of(16));
        out
    }

    /// Both kinds of this build are of minor 0, so the rule is shown with
    /// a table in which `GetBanks` came with minor 1: a session at minor 0
    /// does not have it, a session at minor 1 or above does, and
    /// `GetAccounts` is taken at both.
    #[test]
    fn a_kind_newer_than_the_sessions_minor_is_a_fault() {
        fn since(kind: u16) -> Option<u16> {
            match kind {
                KIND_GET_ACCOUNTS => Some(0),
                KIND_GET_BANKS => Some(1),
                _ => None,
            }
        }
        let mut keys = Vec::new();
        let mut banks = [0u8; GetBanks::SIZE];
        GetBanks {
            query_id: 8,
            generation: 3,
        }
        .encode(&mut banks)
        .unwrap();
        let accounts = get_accounts(3, (5, 9), &[[1; 32]]);
        let taken = Some(Request::Banks { query_id: 8 });
        assert_eq!(
            parse_since(KIND_GET_BANKS, &banks, 0, 3, &mut keys, since),
            None
        );
        for minor in [1, 2, u16::MAX] {
            assert_eq!(
                parse_since(KIND_GET_BANKS, &banks, minor, 3, &mut keys, since),
                taken
            );
        }
        for minor in [0, 1] {
            assert!(
                parse_since(KIND_GET_ACCOUNTS, &accounts, minor, 3, &mut keys, since).is_some()
            );
        }
        // The table of this build, at the lowest minor: both are taken.
        assert_eq!(parse(KIND_GET_BANKS, &banks, 0, 3, &mut keys), taken);
        assert!(parse(KIND_GET_ACCOUNTS, &accounts, 0, 3, &mut keys).is_some());
    }

    #[test]
    fn a_request_is_taken_only_if_the_negotiated_minor_has_it_and_it_is_whole() {
        let mut keys = Vec::new();
        let body = get_accounts(3, (5, 9), &[[1; 32], [2; 32]]);
        assert_eq!(
            parse(KIND_GET_ACCOUNTS, &body, 0, 3, &mut keys),
            Some(Request::Accounts {
                query_id: 7,
                bank: Some((5, 9)),
            })
        );
        assert_eq!(keys, [[1; 32], [2; 32]]);
        // Slot 0 with bank id 0 is the current root; either alone is a bank.
        let root = get_accounts(3, (0, 0), &[[4; 32]]);
        assert_eq!(
            parse(KIND_GET_ACCOUNTS, &root, 0, 3, &mut keys),
            Some(Request::Accounts {
                query_id: 7,
                bank: None,
            })
        );
        assert_eq!(keys, [[4; 32]]);
        let slot_only = get_accounts(3, (5, 0), &[]);
        assert_eq!(
            parse(KIND_GET_ACCOUNTS, &slot_only, 0, 3, &mut keys),
            Some(Request::Accounts {
                query_id: 7,
                bank: Some((5, 0)),
            })
        );

        let mut banks = [0u8; GetBanks::SIZE];
        GetBanks {
            query_id: 8,
            generation: 3,
        }
        .encode(&mut banks)
        .unwrap();
        assert_eq!(
            parse(KIND_GET_BANKS, &banks, 0, 3, &mut keys),
            Some(Request::Banks { query_id: 8 })
        );

        // Faults: a kind no minor has (an inject request's kind is one of
        // another ring), a body of the wrong kind or length, a foreign
        // generation.
        for kind in [0, 3, 99, u16::MAX] {
            assert_eq!(parse(kind, &body, u16::MAX, 3, &mut keys), None, "{kind}");
        }
        assert_eq!(parse(KIND_GET_BANKS, &body, 0, 3, &mut keys), None);
        assert_eq!(
            parse(KIND_GET_ACCOUNTS, &body[..body.len() - 8], 0, 3, &mut keys),
            None
        );
        assert_eq!(parse(KIND_GET_ACCOUNTS, &body, 0, 4, &mut keys), None);
        assert_eq!(parse(KIND_GET_BANKS, &banks, 0, 2, &mut keys), None);
    }
}
