//! Counters shared between the feed thread and the reporter thread, and the
//! reporter itself.
//!
//! The feed thread only does atomic increments and stores; the reporter
//! reads them every `stats_secs` (0: no reporter), whether records arrive or
//! not, and hands a few short lines to the host log (the runner cuts a log
//! line at 4096 bytes). Counts are totals since `mev_create`.
//!
//! Latency is `publish_ns` to callback entry. The histogram is cumulative
//! and has one writer, the feed thread; the reporter derives each
//! interval's counts and quantiles from the difference of two snapshots.
//! `max` is the largest sample since `mev_create` (an interval maximum
//! cannot be derived from cumulative counts), and covers every sample a
//! snapshot counts.

use {
    mev_api::{
        abi::Host,
        account_versions::LossScope,
        wire::{
            KIND_ACCOUNT_WRITE, KIND_BANK_EVENT, KIND_BANK_STATUS, KIND_BANKS_REPLY,
            KIND_CAUGHT_UP, KIND_CHANGED_REPLY, KIND_DESHRED_TX, KIND_DESHRED_WIRE_TX,
            KIND_INJECT_RESULT, KIND_LOSS, KIND_QUERY_REPLY, KIND_SUBSCRIPTION_ACTIVE,
            KIND_TX_COMMIT, Loss,
        },
    },
    std::{
        fmt::Write,
        sync::{
            Arc, Condvar, Mutex, PoisonError,
            atomic::{AtomicU64, Ordering},
        },
        thread::JoinHandle,
        time::{Duration, Instant},
    },
};

/// Log level of the periodic report. The design assigns no values; the
/// runner prints the number.
pub const LOG_INFO: u32 = 2;
pub const LOG_WARN: u32 = 1;
pub const LOG_ERROR: u32 = 0;

/// A relaxed counter or gauge.
#[derive(Debug, Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub fn inc(&self) {
        self.add(1);
    }

    pub fn add(&self, value: u64) {
        // Wraps after 2^64; a report shows it, nothing depends on it.
        self.0.fetch_add(value, Ordering::Relaxed);
    }

    pub fn set(&self, value: u64) {
        self.0.store(value, Ordering::Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Buckets: 0 holds the value 0, bucket `b` holds `2^(b-1) ..= 2^b - 1`.
const BUCKETS: usize = 65;

/// A log2 histogram of nanoseconds.
#[derive(Debug)]
pub struct Histogram {
    buckets: [AtomicU64; BUCKETS],
    max: AtomicU64,
}

impl Default for Histogram {
    fn default() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; BUCKETS],
            max: AtomicU64::new(0),
        }
    }
}

fn bucket_of(value: u64) -> usize {
    usize::try_from(u64::BITS.saturating_sub(value.leading_zeros())).unwrap_or(BUCKETS)
}

/// The largest value of bucket `index`.
fn bucket_top(index: usize) -> u64 {
    u32::try_from(index)
        .ok()
        .and_then(|bits| 1u64.checked_shl(bits))
        .map_or(u64::MAX, |top| top.saturating_sub(1))
}

impl Histogram {
    /// One sample. The maximum is raised before the bucket is counted
    /// (release), so a reader that sees the count (acquire) sees a maximum
    /// at least as large as the sample.
    pub fn record(&self, value: u64) {
        self.max.fetch_max(value, Ordering::Relaxed);
        if let Some(bucket) = self.buckets.get(bucket_of(value)) {
            bucket.fetch_add(1, Ordering::Release);
        }
    }

    /// The counts since creation, and a maximum that covers all of them.
    pub fn snapshot(&self) -> Snapshot {
        let mut counts = [0u64; BUCKETS];
        for (count, bucket) in counts.iter_mut().zip(&self.buckets) {
            *count = bucket.load(Ordering::Acquire);
        }
        Snapshot {
            counts,
            max: self.max.load(Ordering::Relaxed),
        }
    }
}

/// Counts of a [`Histogram`], since creation or over an interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    counts: [u64; BUCKETS],
    /// The largest sample since creation.
    pub max: u64,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            counts: [0; BUCKETS],
            max: 0,
        }
    }
}

impl Snapshot {
    /// The samples counted in `self` but not in `earlier`; the maximum
    /// stays the one since creation.
    pub fn since(&self, earlier: &Self) -> Self {
        let mut counts = self.counts;
        for (count, old) in counts.iter_mut().zip(&earlier.counts) {
            *count = count.saturating_sub(*old);
        }
        Self {
            counts,
            max: self.max,
        }
    }

    pub fn count(&self) -> u64 {
        self.counts
            .iter()
            .fold(0u64, |sum, count| sum.saturating_add(*count))
    }

    /// Upper bound of the bucket that holds the `per_mille` quantile, capped
    /// at the maximum seen; 0 if empty.
    pub fn quantile(&self, per_mille: u64) -> u64 {
        let total = self.count();
        if total == 0 {
            return 0;
        }
        let rank = total.saturating_mul(per_mille).div_ceil(1000).max(1);
        let mut seen = 0u64;
        for (index, count) in self.counts.iter().enumerate() {
            seen = seen.saturating_add(*count);
            if seen >= rank {
                return bucket_top(index).min(self.max);
            }
        }
        self.max
    }
}

/// Names of the record kinds, by kind; index 0 is "unknown kind".
pub const KIND_NAMES: [&str; 14] = [
    "unknown",
    "tx_commit",
    "account_write",
    "bank_status",
    "inject_result",
    "deshred_tx",
    "query_reply",
    "loss",
    "bank_event",
    "subscription_active",
    "banks_reply",
    "changed_reply",
    "caught_up",
    "deshred_wire_tx",
];

const _: () = {
    assert!(KIND_TX_COMMIT == 1 && KIND_ACCOUNT_WRITE == 2 && KIND_BANK_STATUS == 3);
    assert!(KIND_INJECT_RESULT == 4 && KIND_DESHRED_TX == 5 && KIND_QUERY_REPLY == 6);
    assert!(KIND_LOSS == 7 && KIND_BANK_EVENT == 8 && KIND_SUBSCRIPTION_ACTIVE == 9);
    assert!(KIND_BANKS_REPLY == 10 && KIND_CHANGED_REPLY == 11 && KIND_CAUGHT_UP == 12);
    assert!(KIND_DESHRED_WIRE_TX == 13);
};

pub const SCOPE_NAMES: [&str; 7] = [
    "topology",
    "metrics",
    "accounts",
    "replies",
    "accounts_or_replies",
    "topology_and_accounts",
    "deshred",
];

pub fn scope_index(scope: LossScope) -> usize {
    match scope {
        LossScope::Topology => 0,
        LossScope::Metrics => 1,
        LossScope::Accounts => 2,
        LossScope::Replies => 3,
        LossScope::AccountsAndReplies => 4,
        // Cause 3: one loss of both capabilities, counted once.
        LossScope::TopologyAndAccounts => 5,
        LossScope::Deshred => 6,
    }
}

pub const BANK_EVENT_NAMES: [&str; 6] = [
    "unknown",
    "created",
    "frozen",
    "rooted",
    "dead",
    "discarded",
];

/// Everything the module counts.
#[derive(Debug, Default)]
pub struct Stats {
    /// By kind; index 0 counts kinds above 13.
    pub records: [Counter; 14],
    /// Records of a known kind read with trailing bytes ignored: an
    /// appended field, or padding that is not this version's zeros
    /// (design 28.2 item 5). Each such record is still processed.
    pub ignored_trailing: Counter,
    pub parse_errors: Counter,
    pub latency: Histogram,
    /// Records whose `publish_ns` is after callback entry: not sampled.
    pub latency_future: Counter,

    /// `LOSS` records by [`LossScope`] (see [`SCOPE_NAMES`]).
    pub loss_events: [Counter; 7],
    /// Sum of the known `lost` counts.
    pub lost_records: Counter,
    /// `LOSS` records without a count.
    pub lost_unknown: Counter,

    /// By `BankEvent::event` (see [`BANK_EVENT_NAMES`]).
    pub bank_events: [Counter; 6],

    /// A record's `seq` not above the highest one seen on its ring.
    pub seq_regressions: Counter,
    /// Per-bank ordering violations (must stay 0): a `TX_COMMIT` or
    /// `ACCOUNT_WRITE` whose `commit_seq` is not above the last one of the
    /// same bank, ring and kind. `commit_seq` is reserved once per record
    /// (design 5.6), so a repeat counts even for another key.
    pub commit_seq_regressions: Counter,
    /// A record of a bank with a lower `commit_seq` than one already seen
    /// for that bank on another ring: legal, rings are drained
    /// independently.
    pub cross_ring_reversals: Counter,
    /// Gauges copied from `VersionStats`; `duplicate_seq` must stay 0.
    pub duplicate_seq: Counter,
    pub reordered: Counter,
    pub stale_writes: Counter,
    pub overflows: Counter,

    pub subscribes_sent: Counter,
    pub subscribes_refused: Counter,
    pub barriers: Counter,
    /// `SUBSCRIPTION_ACTIVE` for a `sub_version` that is not the last sent.
    pub stale_activations: Counter,
    pub activation_timeouts: Counter,

    pub accounts_queries: Counter,
    pub banks_queries: Counter,
    /// Host calls refused (-1, -2, -3 or an encoding error).
    pub queries_refused: Counter,
    /// Gauges, latched at 1: the host answered -3 to a query (to the
    /// subscription), so this instance makes no further one.
    pub queries_unavailable: Counter,
    pub subscribe_unavailable: Counter,
    /// Gauge, latched at 1: query ids (subscription versions) ran out.
    pub ids_exhausted: Counter,
    pub query_timeouts: Counter,
    pub query_rejects: Counter,
    pub baselines: Counter,
    pub banks_rebuilds: Counter,
    /// The `GetChangedAccounts` probe (`changed_back`): requests from a
    /// slot and for one bank by id; replies by how they ended; and what
    /// they named, counted per reply (a bank named as not frozen and asked
    /// for again counts twice in `changed_banks`).
    pub changed_asked: Counter,
    pub changed_by_id: Counter,
    pub changed_complete: Counter,
    pub changed_not_available: Counter,
    pub changed_aborted: Counter,
    pub changed_banks: Counter,
    pub changed_rooted: Counter,
    pub changed_not_frozen: Counter,
    pub changed_discarded: Counter,
    pub changed_gone: Counter,
    pub changed_accounts: Counter,
    /// Gauge, latched at 1: the session has no `GetChangedAccounts` (-4,
    /// or -2 from an older runner).
    pub changed_unavailable: Counter,
    pub changed_timeouts: Counter,
    /// Gauge, latched at 1: a bank that still needed an answer could not
    /// be kept to ask for (the list was full, the replies kept ending as
    /// `ABORTED` or were not available, or no query id is left). What the
    /// probe counted is not everything the banks stored.
    pub changed_incomplete: Counter,
    /// Replies to queries this module does not have pending.
    pub foreign_replies: Counter,
    /// Replies on another ring than the first one replies came on.
    pub reply_ring_conflicts: Counter,

    /// Gauges: 1 if every watched key is known at the root, and nothing is
    /// outstanding. Single accounts are trusted before that.
    pub trusted: Counter,
    /// 1 while some watched key was not read since the last short bank or
    /// loss, or was read above the root and the root is not there yet.
    pub read_owed: Counter,
    /// Watched keys that are trusted at the newest frozen bank, by the
    /// last count, the slot of that bank, and how long the last read of
    /// every key took until it was done at the tip.
    pub tip_trusted: Counter,
    pub tip_slot: Counter,
    pub tip_ms: Counter,
    /// Reads of every watched key that were begun, and those of them that
    /// were made for a bank of which not every write is known.
    pub reads_every_key: Counter,
    pub reads_short: Counter,
    pub tree_trusted: Counter,
    pub banks: Counter,
    pub accounts: Counter,
    pub watched: Counter,
    pub watch_overflows: Counter,

    pub echo_triggers: Counter,
    pub echo_injected: Counter,
    pub echo_refused: Counter,
    pub echo_skipped_origin: Counter,
    pub echo_skipped_self: Counter,
    pub echo_skipped_untrusted: Counter,
    pub echo_skipped_bank: Counter,
    pub echo_skipped_no_source: Counter,
    pub echo_skipped_no_body: Counter,
    /// `echo_amount_base + request_id` does not fit a `u64`.
    pub echo_skipped_amount: Counter,
    /// Request ids ran out; nothing more is injected.
    pub echo_ids_exhausted: Counter,
    pub results_ours: Counter,
    pub results_ours_executed: Counter,
    pub results_foreign: Counter,

    /// Gauge: 1 while a callback is held by `hang_after`.
    pub hung: Counter,

    /// The pool set's cache file and start sequence (`cache`).
    pub pools: PoolStats,
}

/// Gauges of [`crate::pools::Pools`], all 0 without the argument `cache`.
#[derive(Debug, Default)]
pub struct PoolStats {
    /// What the open did: 1 created, 2 kept, 3 started empty, 4 no cache.
    pub cache: Counter,
    pub entries: Counter,
    pub free_bytes: Counter,
    pub added: Counter,
    pub updated: Counter,
    pub removed: Counter,
    /// Stores refused: no slot or no room, and longer than an entry may
    /// be.
    pub full: Counter,
    pub too_large: Counter,
    /// The persistent mark of the file.
    pub entries_missing: Counter,
    /// Refused stores (new keys or updates of existing keys).
    pub refused_new: Counter,
    /// Named keys that could not be read: the watch list was full.
    pub unread: Counter,
    /// 0 open, 1 complete, 2 incomplete; and why: 1 no last complete
    /// slot, 2 entries missing, 3 not available, 4 aborted, 5 bank gone,
    /// 6 no request, 7 a bound.
    pub gap: Counter,
    pub why: Counter,
    /// L; `u64::MAX` is none.
    pub l: Counter,
    /// Seconds since L moved, and slots from L to the root; `u64::MAX` is
    /// no L or no root.
    pub l_age_s: Counter,
    pub l_behind: Counter,
    /// The provisional slot and S, the least slot of an archive for a fill;
    /// seconds since it moved and slots from it to the root. `u64::MAX`:
    /// there is none.
    pub p: Counter,
    pub p_from: Counter,
    pub p_age_s: Counter,
    pub p_behind: Counter,
    /// Times it began, and times it was given up.
    pub p_begun: Counter,
    pub p_given_up: Counter,
    pub held: Counter,
    /// Accounts in doubt, those that found no room there, and the
    /// requests that read some of them.
    pub doubt: Counter,
    pub doubt_full: Counter,
    pub doubt_reads: Counter,
    pub asked_from: Counter,
    pub asked_by_id: Counter,
    pub complete: Counter,
    pub aborted: Counter,
    pub reply_losses: Counter,
    pub timeouts: Counter,
    pub sealed_clean: Counter,
    pub sealed_unclean: Counter,
    pub answered: Counter,
    pub broken_chains: Counter,
    pub advances: Counter,
    pub caught_up: Counter,
}

impl Stats {
    pub fn count_kind(&self, kind: u16) {
        if let Some(counter) = self.records.get(usize::from(kind)).or(self.records.first()) {
            counter.inc();
        }
    }

    pub fn on_loss(&self, loss: &Loss, scope: LossScope) {
        if let Some(counter) = self.loss_events.get(scope_index(scope)) {
            counter.inc();
        }
        match loss.lost_count() {
            Some(lost) => self.lost_records.add(lost),
            None => self.lost_unknown.inc(),
        }
    }

    /// One concise line, for the end of the module's life. New fields go at
    /// its end: checks match the earlier ones as they are.
    pub fn summary(&self) -> String {
        // Without `CAUGHT_UP`: the runner makes one whenever it has taken
        // the rings to their end, so their number says nothing about what was published.
        let records = self
            .records
            .iter()
            .enumerate()
            .filter(|(kind, _)| *kind != usize::from(KIND_CAUGHT_UP))
            .fold(0u64, |sum, (_, counter)| sum.saturating_add(counter.get()));
        let losses = self
            .loss_events
            .iter()
            .fold(0u64, |sum, counter| sum.saturating_add(counter.get()));
        format!(
            "placeholder: final records={records} loss_events={losses} commit_seq_regressions={} \
             duplicate_seq={} seq_regressions={} injected={} queries_unavailable={} unknown={} \
             ignored_trailing={} parse_errors={}",
            self.commit_seq_regressions.get(),
            self.duplicate_seq.get(),
            self.seq_regressions.get(),
            self.echo_injected.get(),
            self.queries_unavailable.get(),
            self.records[0].get(),
            self.ignored_trailing.get(),
            self.parse_errors.get(),
        )
    }

    /// The report: a few lines, each well below the runner's log cut.
    /// `previous` is the latency snapshot of the last report and is
    /// replaced by this one's.
    pub fn report(&self, uptime: Duration, previous: &mut Snapshot) -> Vec<String> {
        let mut lines = Vec::with_capacity(7);
        let mut line = format!("placeholder: up={}s records", uptime.as_secs());
        for (name, counter) in KIND_NAMES.iter().zip(&self.records) {
            let _ = write!(line, " {name}={}", counter.get());
        }
        // `parse_errors` stays last: checks match the line's end.
        let _ = write!(
            line,
            " ignored_trailing={} parse_errors={}",
            self.ignored_trailing.get(),
            self.parse_errors.get()
        );
        lines.push(line);

        let mut line = String::from("placeholder: loss");
        for (name, counter) in SCOPE_NAMES.iter().zip(&self.loss_events) {
            let _ = write!(line, " {name}={}", counter.get());
        }
        let total = self.latency.snapshot();
        let interval = total.since(previous);
        *previous = total;
        let _ = write!(
            line,
            " lost={} lost_unknown={} latency_ns interval n={} p50<={} p90<={} p99<={} total n={} \
             max={} future={}",
            self.lost_records.get(),
            self.lost_unknown.get(),
            interval.count(),
            interval.quantile(500),
            interval.quantile(900),
            interval.quantile(990),
            total.count(),
            total.max,
            self.latency_future.get(),
        );
        lines.push(line);

        let mut line = String::from("placeholder: banks");
        for (name, counter) in BANK_EVENT_NAMES.iter().zip(&self.bank_events) {
            let _ = write!(line, " {name}={}", counter.get());
        }
        let _ = write!(
            line,
            " order commit_seq_regressions={} duplicate_seq={} cross_ring_reversals={} \
             seq_regressions={} reordered={} stale_writes={} overflows={}",
            self.commit_seq_regressions.get(),
            self.duplicate_seq.get(),
            self.cross_ring_reversals.get(),
            self.seq_regressions.get(),
            self.reordered.get(),
            self.stale_writes.get(),
            self.overflows.get(),
        );
        lines.push(line);

        lines.push(format!(
            "placeholder: state trusted={} tree_trusted={} banks={} accounts={} watched={} \
             watch_overflows={} subscribes={} refused={} barriers={} stale_activations={} \
             activation_timeouts={} unavailable={} queries accounts={} banks={} refused={} \
             unavailable={} ids_exhausted={} timeouts={} rejects={} baselines={} rebuilds={} \
             foreign_replies={} reply_ring_conflicts={} read_owed={} tip_trusted={} tip_slot={} \
             tip_ms={} reads_every_key={} reads_short={}",
            self.trusted.get(),
            self.tree_trusted.get(),
            self.banks.get(),
            self.accounts.get(),
            self.watched.get(),
            self.watch_overflows.get(),
            self.subscribes_sent.get(),
            self.subscribes_refused.get(),
            self.barriers.get(),
            self.stale_activations.get(),
            self.activation_timeouts.get(),
            self.subscribe_unavailable.get(),
            self.accounts_queries.get(),
            self.banks_queries.get(),
            self.queries_refused.get(),
            self.queries_unavailable.get(),
            self.ids_exhausted.get(),
            self.query_timeouts.get(),
            self.query_rejects.get(),
            self.baselines.get(),
            self.banks_rebuilds.get(),
            self.foreign_replies.get(),
            self.reply_ring_conflicts.get(),
            self.read_owed.get(),
            self.tip_trusted.get(),
            self.tip_slot.get(),
            self.tip_ms.get(),
            self.reads_every_key.get(),
            self.reads_short.get(),
        ));

        lines.push(format!(
            "placeholder: changed asked={} by_id={} complete={} not_available={} aborted={} \
             banks={} rooted={} not_frozen={} discarded={} gone={} accounts={} unavailable={} \
             timeouts={} incomplete={}",
            self.changed_asked.get(),
            self.changed_by_id.get(),
            self.changed_complete.get(),
            self.changed_not_available.get(),
            self.changed_aborted.get(),
            self.changed_banks.get(),
            self.changed_rooted.get(),
            self.changed_not_frozen.get(),
            self.changed_discarded.get(),
            self.changed_gone.get(),
            self.changed_accounts.get(),
            self.changed_unavailable.get(),
            self.changed_timeouts.get(),
            self.changed_incomplete.get(),
        ));

        lines.push(format!(
            "placeholder: echo triggers={} injected={} refused={} skipped origin={} self={} \
             untrusted={} bank={} no_source={} no_body={} amount={} ids_exhausted={} results \
             ours={} executed={} foreign={} hung={}",
            self.echo_triggers.get(),
            self.echo_injected.get(),
            self.echo_refused.get(),
            self.echo_skipped_origin.get(),
            self.echo_skipped_self.get(),
            self.echo_skipped_untrusted.get(),
            self.echo_skipped_bank.get(),
            self.echo_skipped_no_source.get(),
            self.echo_skipped_no_body.get(),
            self.echo_skipped_amount.get(),
            self.echo_ids_exhausted.get(),
            self.results_ours.get(),
            self.results_ours_executed.get(),
            self.results_foreign.get(),
            self.hung.get(),
        ));

        // Only with the argument `cache`.
        let pools = &self.pools;
        if pools.cache.get() != 0 {
            let or_dash = |value: u64| {
                if value == u64::MAX {
                    "-".to_owned()
                } else {
                    value.to_string()
                }
            };
            lines.push(format!(
                "placeholder: pools cache={} entries={} free_bytes={} added={} updated={} \
                 removed={} full={} too_large={} entries_missing={} refused_new={} unread={} \
                 gap={} why={} l={} l_age_s={} l_behind={} held={} doubt={} doubt_full={} \
                 doubt_reads={} asked_from={} asked_by_id={} complete={} aborted={} \
                 reply_losses={} timeouts={} sealed_clean={} sealed_unclean={} answered={} \
                 broken_chains={} advances={} caught_up={} p={} p_from={} p_age_s={} p_behind={} \
                 p_begun={} p_given_up={}",
                pools.cache.get(),
                pools.entries.get(),
                pools.free_bytes.get(),
                pools.added.get(),
                pools.updated.get(),
                pools.removed.get(),
                pools.full.get(),
                pools.too_large.get(),
                pools.entries_missing.get(),
                pools.refused_new.get(),
                pools.unread.get(),
                pools.gap.get(),
                pools.why.get(),
                or_dash(pools.l.get()),
                or_dash(pools.l_age_s.get()),
                or_dash(pools.l_behind.get()),
                pools.held.get(),
                pools.doubt.get(),
                pools.doubt_full.get(),
                pools.doubt_reads.get(),
                pools.asked_from.get(),
                pools.asked_by_id.get(),
                pools.complete.get(),
                pools.aborted.get(),
                pools.reply_losses.get(),
                pools.timeouts.get(),
                pools.sealed_clean.get(),
                pools.sealed_unclean.get(),
                pools.answered.get(),
                pools.broken_chains.get(),
                pools.advances.get(),
                pools.caught_up.get(),
                or_dash(pools.p.get()),
                or_dash(pools.p_from.get()),
                or_dash(pools.p_age_s.get()),
                or_dash(pools.p_behind.get()),
                pools.p_begun.get(),
                pools.p_given_up.get(),
            ));
        }
        lines
    }
}

/// The thread that logs [`Stats::report`] every period, idle or not. A
/// period too long to add to the clock means no report until the stop.
/// Dropping it stops and joins the thread; that waits for one report's log
/// calls at most.
#[derive(Debug)]
pub struct Reporter {
    stop: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl Reporter {
    pub fn spawn(host: Host, stats: Arc<Stats>, period: Duration) -> std::io::Result<Self> {
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let signal = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("mev-ph-stats".to_owned())
            .spawn(move || report_loop(&host, &stats, &signal, period))?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}

fn report_loop(host: &Host, stats: &Stats, stop: &(Mutex<bool>, Condvar), period: Duration) {
    let started = Instant::now();
    let (lock, wake) = stop;
    let mut stopped = lock.lock().unwrap_or_else(PoisonError::into_inner);
    let mut next = started.checked_add(period);
    let mut previous = Snapshot::default();
    loop {
        if *stopped || host.is_closed() {
            return;
        }
        let now = Instant::now();
        let Some(due) = next else {
            // Never due: sleep until the stop.
            stopped = wake.wait(stopped).unwrap_or_else(PoisonError::into_inner);
            continue;
        };
        if now < due {
            stopped = wake
                .wait_timeout(stopped, due.saturating_duration_since(now))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            continue;
        }
        // The log calls happen without the lock, so `drop` waits for one
        // report at most.
        drop(stopped);
        for line in stats.report(now.saturating_duration_since(started), &mut previous) {
            host.log(LOG_INFO, &line);
        }
        // Behind schedule (a slow log): skip the missed reports.
        next = due
            .checked_add(period)
            .filter(|at| *at > now)
            .or_else(|| now.checked_add(period));
        stopped = lock.lock().unwrap_or_else(PoisonError::into_inner);
    }
}

impl Drop for Reporter {
    fn drop(&mut self) {
        let (lock, wake) = &*self.stop;
        *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
        wake.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;

    #[test]
    fn histogram_buckets_quantiles_and_intervals() {
        let histogram = Histogram::default();
        assert_eq!(histogram.snapshot().quantile(500), 0);
        for value in [0, 1, 2, 3, 1_000, 1_000_000] {
            histogram.record(value);
        }
        let first = histogram.snapshot();
        assert_eq!(first.count(), 6);
        assert_eq!(first.max, 1_000_000);
        // Ranks: 0 | 1 | 2,3 | 1000 | 1e6.
        assert_eq!(first.quantile(500), 3);
        assert_eq!(first.quantile(990), 1_000_000);
        assert_eq!(first.quantile(1), 0);
        // An interval counts only its own samples; max stays cumulative.
        histogram.record(7);
        let second = histogram.snapshot();
        let interval = second.since(&first);
        assert_eq!(interval.count(), 1);
        assert_eq!(interval.quantile(500), 7);
        assert_eq!(interval.max, 1_000_000);
        assert_eq!(histogram.snapshot().since(&second).count(), 0);
        histogram.record(u64::MAX);
        assert_eq!(histogram.snapshot().since(&second).quantile(500), u64::MAX);
    }

    #[test]
    fn a_concurrent_reader_never_sees_a_count_without_its_maximum() {
        let histogram = Arc::new(Histogram::default());
        let writer = {
            let histogram = Arc::clone(&histogram);
            std::thread::spawn(move || {
                for value in 1..=20_000u64 {
                    histogram.record(value);
                }
            })
        };
        while !writer.is_finished() {
            let snapshot = histogram.snapshot();
            if snapshot.count() != 0 {
                // Sample `n` is the value `n`: the largest counted one is
                // at least `count`.
                assert!(snapshot.max >= snapshot.count());
            }
        }
        writer.join().unwrap();
        assert_eq!(histogram.snapshot().count(), 20_000);
    }

    #[test]
    fn unknown_kinds_count_as_unknown() {
        let stats = Stats::default();
        stats.count_kind(KIND_LOSS);
        stats.count_kind(99);
        stats.count_kind(0);
        assert_eq!(stats.records[usize::from(KIND_LOSS)].get(), 1);
        assert_eq!(stats.records[0].get(), 2);
    }

    #[test]
    fn report_lines_are_short_and_name_every_kind() {
        let stats = Stats::default();
        for kind in 0..=11 {
            stats.records[kind].set(u64::MAX);
        }
        stats.latency.record(5_000);
        let mut previous = Snapshot::default();
        let lines = stats.report(Duration::from_secs(3), &mut previous);
        assert_eq!(lines.len(), 6);
        assert!(lines.iter().all(|line| line.len() < 1024));
        for name in KIND_NAMES.iter().chain(&SCOPE_NAMES) {
            assert!(lines.join("\n").contains(&format!(" {name}=")), "{name}");
        }
        assert!(lines[1].contains("interval n=1 "), "{}", lines[1]);
        assert!(lines[1].contains("total n=1 max=5000 "), "{}", lines[1]);
        // The next interval is empty; totals stay.
        let lines = stats.report(Duration::from_secs(4), &mut previous);
        assert!(lines[1].contains("interval n=0 "), "{}", lines[1]);
        assert!(lines[1].contains("total n=1 max=5000 "), "{}", lines[1]);
        assert!(stats.summary().len() < 512);
    }
}
