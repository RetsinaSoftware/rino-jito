//! `mevInject`: the inject channel (design sections 5.4, 6, 15.4).
//!
//! The runner writes `InjectRequest` records to the inject ring in its region
//! R. This thread, and no other, reads them, validates them in the exact order
//! of design 6.2, enforces per-slot validator-private budgets that survive
//! re-attach, executes accepted requests through the validator's
//! [`InjectSource`], and publishes `INJECT_RESULT` records on ring 1 in V.
//!
//! When `--mev-inject` is off (no [`InjectSource`] installed), the thread
//! stays parked on `inject_wake` with a 1 ms timeout, never touches banking or
//! leader state, and rejects any valid-framing inject request cleanly with
//! `UNSUPPORTED` (or `STALE_GENERATION` / `BAD_ENCODING`).

use {
    crate::{
        Host, HostError,
        global::set_origin,
        host::{lock, monotonic_ns},
        session::Session,
        teardown::ServiceThread,
    },
    mev_api::{
        control::inject_kind_since_minor,
        layout::{KIND_GATE_DECISION, KIND_INJECT_REQUEST},
        park::{TokenBucket, park},
        ring::Poll,
        wire::{
            FeedPrefix, Framing, GateDecision, GateDecisionKind, InjectRequest, InjectResult,
            MAX_INJECT_TXS, Pad, REQ_REQUIRE_TRIGGER, RequestStatus, TxStatus, parse_inject_record,
        },
    },
    std::{
        any::Any,
        collections::BTreeMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicU64, Ordering::Relaxed},
        },
        time::Duration,
    },
};

/// `TX_COMMIT` origin for transactions committed by `mevInject` (design 5.1).
pub const ORIGIN_MEV_INJECT: u8 = 3;

/// Default of `--mev-max-injects-per-slot` (design 6.2).
pub const DEFAULT_MAX_INJECTS_PER_SLOT: u32 = 64;
/// Default signature budget multiplier per allowed inject request (64 -> 128).
const SIGS_PER_INJECT: u32 = 2;
/// Default decoded-byte budget per allowed inject request (64 -> 256 KiB).
const DECODED_BYTES_PER_INJECT: u64 = 4096;
/// Rejects with codes 1, 2 or 10 strictly above this within 1 s detach the
/// session (design 6.2 step 7: "> 64 within one second").
pub const DEFAULT_BAD_REQUEST_DETACH_THRESHOLD: u32 = 64;
/// Sliding window for the bad-request detach rule: 1 second.
pub const DEFAULT_BAD_REQUEST_WINDOW_NS: u64 = 1_000_000_000;
/// Park timeout when no leader bank is active or expected within 2 slots (1 ms).
pub const DEFAULT_INJECT_PARK_TIMEOUT_NS: u64 = 1_000_000;
/// Maximum retries on `AccountInUse` (design 6.2 step 6).
pub const DEFAULT_ACCOUNT_IN_USE_RETRIES: u8 = 8;
/// Delay between `AccountInUse` retries: 50 µs (design 6.2 step 6).
pub const DEFAULT_ACCOUNT_IN_USE_RETRY_DELAY_NS: u64 = 50_000;
/// Maximum distinct slot budget entries retained at once (bounds memory against
/// arbitrary `target_slot` values from an untrusted peer).
const MAX_TRACKED_SLOTS: usize = 256;
/// Half-width around the validator's current slot within which `target_slot`
/// gets its own slot bucket; requests outside this window charge `current_slot`.
const SLOT_WINDOW_RADIUS: u64 = 64;
/// Number of distinct [`RequestStatus`] codes (`0..=17`).
pub const NUM_REQUEST_STATUSES: usize = 18;
/// Bounded ring of recv->done latency samples kept per reporting period.
const LATENCY_SAMPLE_CAP: usize = 2048;

/// Validator-private limits of the inject channel (design 6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InjectLimits {
    /// Requests per slot (`--mev-max-injects-per-slot`, default 64).
    pub max_requests_per_slot: u32,
    /// Transactions per slot (default 64).
    pub max_txs_per_slot: u32,
    /// Signatures per slot (default 128).
    pub max_sigs_per_slot: u32,
    /// Decoded wire transaction bytes per slot (default 256 KiB).
    pub max_decoded_bytes_per_slot: u64,
    /// Detach the session if strictly more than this many requests are rejected
    /// with codes 1 (`BAD_ENCODING`), 2 (`STALE_GENERATION`), or 10
    /// (`SIG_VERIFY`) within `bad_request_window_ns` (default 64).
    pub bad_request_detach_threshold: u32,
    /// Window length for the bad-request detach check (default 1 s).
    pub bad_request_window_ns: u64,
    /// Park timeout when not spinning (default 1 ms).
    pub park_timeout_ns: u64,
    /// Retries on `AccountInUse` before returning `14 ACCOUNT_IN_USE` (default 8).
    pub account_in_use_retries: u8,
    /// Spacing between `AccountInUse` retries (default 50 µs).
    pub account_in_use_retry_delay_ns: u64,
}

impl InjectLimits {
    /// Derives all four per-slot limits from `--mev-max-injects-per-slot`
    /// (`n = 64` gives 64 requests, 64 txs, 128 signatures, 256 KiB decoded).
    pub const fn from_max_injects_per_slot(max_injects_per_slot: u32) -> Self {
        Self {
            max_requests_per_slot: max_injects_per_slot,
            max_txs_per_slot: max_injects_per_slot,
            max_sigs_per_slot: max_injects_per_slot.saturating_mul(SIGS_PER_INJECT),
            max_decoded_bytes_per_slot: (max_injects_per_slot as u64)
                .saturating_mul(DECODED_BYTES_PER_INJECT),
            bad_request_detach_threshold: DEFAULT_BAD_REQUEST_DETACH_THRESHOLD,
            bad_request_window_ns: DEFAULT_BAD_REQUEST_WINDOW_NS,
            park_timeout_ns: DEFAULT_INJECT_PARK_TIMEOUT_NS,
            account_in_use_retries: DEFAULT_ACCOUNT_IN_USE_RETRIES,
            account_in_use_retry_delay_ns: DEFAULT_ACCOUNT_IN_USE_RETRY_DELAY_NS,
        }
    }
}

impl Default for InjectLimits {
    fn default() -> Self {
        Self::from_max_injects_per_slot(DEFAULT_MAX_INJECTS_PER_SLOT)
    }
}

/// Summary extracted while decoding the raw wire transactions of one request
/// (check 1: `BAD_ENCODING`) before any signature verification or bank lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedTxSummary {
    /// Total number of signatures across all transactions in the request.
    pub num_signatures: u32,
    /// Total decoded wire bytes across all transactions in the request.
    pub decoded_bytes: u64,
}

/// Opaque decoded batch handed back to [`InjectSource::execute`].
pub type DecodedInjectBatch = Box<dyn Any + Send>;

/// Result of checks `6..=17` and ordered-prefix execution of one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InjectExecutionResult {
    /// `(slot, bank_id)` the request ran on, or `(0, 0)` if rejected before
    /// matching the active leader bank (codes `6..=8`).
    pub bank: (u64, u64),
    pub status: RequestStatus,
    /// `CLOCK_MONOTONIC` ns when execution started; 0 if rejected before
    /// execution.
    pub exec_start_ns: u64,
    /// Total `AccountInUse` retries performed across the request.
    pub retries: u8,
    /// Per-transaction status (`TxStatus` wire codes; unused entries are 0).
    pub tx_status: [u8; 4],
}

impl InjectExecutionResult {
    pub const fn rejected(bank: (u64, u64), status: RequestStatus) -> Self {
        Self {
            bank,
            status,
            exec_start_ns: 0,
            retries: 0,
            tx_status: [TxStatus::NotAttempted as u8; 4],
        }
    }
}

/// Arguments passed to [`InjectSource::execute`].
pub struct InjectExecuteArgs<'a> {
    pub request: &'a InjectRequest,
    pub account_in_use_retries: u8,
    pub account_in_use_retry_delay_ns: u64,
    /// Returns `true` while the session this request was admitted under is
    /// still the live installed session and host shutdown has not been asked
    /// for. Checked before every transaction call and retry (design 6.2 step 5).
    pub session_live: &'a dyn Fn() -> bool,
}

/// Validator-side backend for `mevInject`. Called from `mevInject` only, one
/// request at a time.
pub trait InjectSource: Send + Sync {
    /// Whether `mevInject` should spin rather than park: `true` while a leader
    /// bank is active or expected within 2 slots (design 6.2 step 1).
    fn should_spin(&self) -> bool;

    /// Current working slot for keying per-slot budgets, if known.
    fn current_slot(&self) -> Option<u64>;

    /// Check 1 (`BAD_ENCODING`): decodes and statically validates the raw wire
    /// transactions without verifying signatures or touching banks. Returns
    /// `None` if any transaction fails decoding.
    fn decode_txs(&self, txs: &[&[u8]]) -> Option<(DecodedInjectBatch, DecodedTxSummary)>;

    /// Checks `6 BAM_ACTIVE`, `7 NOT_LEADER`, `8 STALE_BANK`, `9 DUPLICATE_TX`,
    /// `10 SIG_VERIFY`, `11 SANITIZE`, `12 BLACKLISTED`, `13 ALREADY_PROCESSED`,
    /// `17 TRIGGER_NOT_COMMITTED`, and ordered-prefix execution with retries
    /// (design 6.2 steps 4–6).
    fn execute(
        &self,
        batch: DecodedInjectBatch,
        args: &InjectExecuteArgs<'_>,
    ) -> InjectExecutionResult;

    /// Fast-path gate decision (`GateDecision`, ABI 1.2 / protocol 1.6) from
    /// the inject ring. Default is a no-op when no market gate is active.
    fn on_gate_decision(
        &self,
        _slot: u64,
        _trigger_signature: [u8; 64],
        _decision: GateDecisionKind,
    ) {
    }
}

/// Where [`Host::set_inject_source`] keeps the source.
#[derive(Default)]
pub(crate) struct InjectSlot {
    source: Option<Arc<dyn InjectSource>>,
    closed: bool,
}

/// Bounded latency reservoir drained by `mevStatus` on each metrics interval.
#[derive(Default)]
struct LatencySamples {
    samples_ns: Vec<u64>,
}

impl LatencySamples {
    fn record(&mut self, ns: u64) {
        if self.samples_ns.len() < LATENCY_SAMPLE_CAP {
            self.samples_ns.push(ns);
        }
    }

    fn drain_percentiles(&mut self) -> (u64, u64, u64) {
        if self.samples_ns.is_empty() {
            return (0, 0, 0);
        }
        self.samples_ns.sort_unstable();
        let len = self.samples_ns.len();
        let at = |num: usize, den: usize| -> u64 {
            let idx = len
                .saturating_sub(1)
                .saturating_mul(num)
                .checked_div(den)
                .unwrap_or(0);
            self.samples_ns.get(idx).copied().unwrap_or(0)
        };
        let p50 = at(50, 100);
        let p99 = at(99, 100);
        let max = self.samples_ns.last().copied().unwrap_or(0);
        self.samples_ns.clear();
        (p50, p99, max)
    }
}

/// Counters of the inject channel, all since the host was created.
pub(crate) struct InjectStats {
    received: AtomicU64,
    by_status: [AtomicU64; NUM_REQUEST_STATUSES],
    retries: AtomicU64,
    request_losses: AtomicU64,
    protocol_faults: AtomicU64,
    bad_request_detaches: AtomicU64,
    result_drops: AtomicU64,
    latencies: Mutex<LatencySamples>,
}

impl Default for InjectStats {
    fn default() -> Self {
        Self {
            received: AtomicU64::new(0),
            by_status: std::array::from_fn(|_| AtomicU64::new(0)),
            retries: AtomicU64::new(0),
            request_losses: AtomicU64::new(0),
            protocol_faults: AtomicU64::new(0),
            bad_request_detaches: AtomicU64::new(0),
            result_drops: AtomicU64::new(0),
            latencies: Mutex::new(LatencySamples::default()),
        }
    }
}

impl InjectStats {
    fn record_status(&self, status: RequestStatus, retries: u8, latency_ns: u64) {
        self.received.fetch_add(1, Relaxed);
        if let Some(counter) = self.by_status.get(usize::from(status.to_wire())) {
            counter.fetch_add(1, Relaxed);
        }
        if retries > 0 {
            self.retries.fetch_add(u64::from(retries), Relaxed);
        }
        lock(&self.latencies).record(latency_ns);
    }

    pub(crate) fn drain_latency_percentiles(&self) -> (u64, u64, u64) {
        lock(&self.latencies).drain_percentiles()
    }
}

/// A copy of the counters of the inject channel ([`Host::inject_totals`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InjectTotals {
    /// Requests taken from the inject ring.
    pub received: u64,
    /// Per-[`RequestStatus`] counts indexed by wire status (`0..=17`).
    pub by_status: [u64; NUM_REQUEST_STATUSES],
    /// Total `AccountInUse` retries performed.
    pub retries: u64,
    /// Times the inject ring reported requests lost before they were read.
    pub request_losses: u64,
    /// Sessions ended for a ring-level protocol fault on the inject ring.
    pub protocol_faults: u64,
    /// Sessions ended for > 64 rejects with codes 1, 2 or 10 within 1 s.
    pub bad_request_detaches: u64,
    /// `INJECT_RESULT` records dropped because ring 1 was full.
    pub result_drops: u64,
}

impl InjectTotals {
    pub fn executed(&self) -> u64 {
        self.status_count(RequestStatus::Executed)
    }

    pub fn rejected(&self) -> u64 {
        self.received.saturating_sub(self.executed())
    }

    pub fn status_count(&self, status: RequestStatus) -> u64 {
        self.by_status
            .get(usize::from(status.to_wire()))
            .copied()
            .unwrap_or(0)
    }
}

impl Host {
    /// Installs or clears the validator backend of `mevInject`. Without a
    /// source (`None`), `mevInject` runs in inert reject-only mode when
    /// started (`--mev-inject` off): it never spins and rejects valid-framing
    /// requests with `3 UNSUPPORTED`.
    pub fn set_inject_source(&self, source: Option<Arc<dyn InjectSource>>) {
        let unused = {
            let mut slot = lock(&self.inject_source);
            if slot.closed {
                source
            } else {
                std::mem::replace(&mut slot.source, source)
            }
        };
        drop(unused);
    }

    /// For a teardown: the inject source is not called or replaced any more.
    /// `mevInject` drops it as it ends. Never blocks on the source.
    pub fn close_inject_source(&self) {
        lock(&self.inject_source).closed = true;
    }

    fn inject_source(&self) -> Option<Arc<dyn InjectSource>> {
        let slot = lock(&self.inject_source);
        slot.source.clone().filter(|_| !slot.closed)
    }

    fn retire_inject_source(&self) {
        let source = {
            let mut slot = lock(&self.inject_source);
            slot.closed = true;
            slot.source.take()
        };
        drop(source);
    }

    /// Starts the `mevInject` thread. Follows the same lifecycle rules as
    /// [`Host::start_query`].
    pub fn start_inject(self: &Arc<Self>) -> Result<(), HostError> {
        self.begin_start(ServiceThread::Inject)?;
        let started = self.spawn_inject();
        if started.is_err() {
            self.start_failed(ServiceThread::Inject);
        }
        started
    }

    fn spawn_inject(self: &Arc<Self>) -> Result<(), HostError> {
        let server = Server::new(self.config.inject)?;
        self.reserve_thread_slot()?;
        let host = Arc::clone(self);
        let (go, proceed) = std::sync::mpsc::sync_channel::<()>(1);
        let handle = self.spawn_thread("mevInject", move || {
            set_origin(ORIGIN_MEV_INJECT);
            if proceed.recv().is_ok() {
                server.run(&host);
            }
            host.retire_inject_source();
        })?;
        if let Err(handle) = self.commit_start(ServiceThread::Inject, handle, || ()) {
            drop(go);
            let _ = handle.join();
            return Err(HostError::Stopped);
        }
        let _ = go.send(());
        Ok(())
    }

    /// The counters of the inject channel.
    pub fn inject_totals(&self) -> InjectTotals {
        let stats = &self.inject_stats;
        InjectTotals {
            received: stats.received.load(Relaxed),
            by_status: std::array::from_fn(|i| {
                stats.by_status.get(i).map_or(0, |c| c.load(Relaxed))
            }),
            retries: stats.retries.load(Relaxed),
            request_losses: stats.request_losses.load(Relaxed),
            protocol_faults: stats.protocol_faults.load(Relaxed),
            bad_request_detaches: stats.bad_request_detaches.load(Relaxed),
            result_drops: stats.result_drops.load(Relaxed),
        }
    }
}

/// Usage accumulated in one slot across all sessions (never reset on re-attach).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SlotUsage {
    requests: u32,
    txs: u32,
    sigs: u32,
    decoded_bytes: u64,
}

impl SlotUsage {
    fn add(&mut self, requests: u32, txs: u32, sigs: u32, decoded_bytes: u64) {
        self.requests = self.requests.saturating_add(requests);
        self.txs = self.txs.saturating_add(txs);
        self.sigs = self.sigs.saturating_add(sigs);
        self.decoded_bytes = self.decoded_bytes.saturating_add(decoded_bytes);
    }

    fn within(&self, limits: &InjectLimits) -> bool {
        self.requests <= limits.max_requests_per_slot
            && self.txs <= limits.max_txs_per_slot
            && self.sigs <= limits.max_sigs_per_slot
            && self.decoded_bytes <= limits.max_decoded_bytes_per_slot
    }
}

/// Validator-private per-slot inject budget tracker (design 6.2 step 3).
/// Keyed by slot, bounded in size, and never reset by session re-attach.
#[derive(Default)]
struct SlotBudgets {
    slots: BTreeMap<u64, SlotUsage>,
}

impl SlotBudgets {
    fn resolve_slot(target_slot: u64, current_slot: Option<u64>) -> u64 {
        match current_slot {
            Some(cur) => {
                let low = cur.saturating_sub(SLOT_WINDOW_RADIUS);
                let high = cur.saturating_add(SLOT_WINDOW_RADIUS);
                if target_slot >= low && target_slot <= high {
                    target_slot
                } else {
                    cur
                }
            }
            None => target_slot,
        }
    }

    fn evict_if_full(&mut self, keep_slot: u64, current_slot: Option<u64>) {
        if self.slots.len() < MAX_TRACKED_SLOTS || self.slots.contains_key(&keep_slot) {
            return;
        }
        let cutoff = current_slot.map(|cur| cur.saturating_sub(SLOT_WINDOW_RADIUS));
        let candidate =
            self.slots
                .keys()
                .copied()
                .find(|&slot| {
                    slot != keep_slot
                        && current_slot.is_none_or(|cur| slot != cur)
                        && cutoff.is_none_or(|c| slot < c)
                })
                .or_else(|| {
                    self.slots.keys().copied().find(|&slot| {
                        slot != keep_slot && current_slot.is_none_or(|cur| slot != cur)
                    })
                });
        if let Some(evict) = candidate {
            self.slots.remove(&evict);
        }
    }

    fn charge_and_check(
        &mut self,
        target_slot: u64,
        current_slot: Option<u64>,
        requests: u32,
        txs: u32,
        sigs: u32,
        decoded_bytes: u64,
        limits: &InjectLimits,
    ) -> bool {
        let slot = Self::resolve_slot(target_slot, current_slot);
        self.evict_if_full(slot, current_slot);
        let entry = self.slots.entry(slot).or_default();
        entry.add(requests, txs, sigs, decoded_bytes);
        entry.within(limits)
    }

    fn charge_only(
        &mut self,
        target_slot: u64,
        current_slot: Option<u64>,
        requests: u32,
        txs: u32,
        sigs: u32,
        decoded_bytes: u64,
    ) {
        let slot = Self::resolve_slot(target_slot, current_slot);
        self.evict_if_full(slot, current_slot);
        self.slots
            .entry(slot)
            .or_default()
            .add(requests, txs, sigs, decoded_bytes);
    }
}

/// Monotonic `request_id` tracker per session generation (design 6.2 step 4).
#[derive(Default)]
struct RequestIdTracker {
    generation: u64,
    highest: Option<u64>,
}

impl RequestIdTracker {
    fn accept(&mut self, generation: u64, request_id: u64) -> bool {
        if self.generation != generation {
            self.generation = generation;
            self.highest = Some(request_id);
            return true;
        }
        if self.highest.is_some_and(|prev| request_id <= prev) {
            return false;
        }
        self.highest = Some(request_id);
        true
    }
}

/// Exact sliding-window counter for bad-request detach (design 6.2 step 7):
/// more than `threshold` (default 64) requests rejected with codes 1, 2 or 10
/// within `window_ns` (default 1 s) detaches the session.
struct BadRequestWindow {
    generation: u64,
    ring: Vec<u64>,
    len: usize,
    head: usize,
}

impl BadRequestWindow {
    fn new(threshold: u32) -> Result<Self, HostError> {
        let cap = usize::try_from(threshold)
            .ok()
            .and_then(|t| t.checked_add(1))
            .ok_or(HostError::Alloc)?;
        let mut ring = Vec::new();
        ring.try_reserve_exact(cap).map_err(|_| HostError::Alloc)?;
        ring.resize(cap, 0);
        Ok(Self {
            generation: 0,
            ring,
            len: 0,
            head: 0,
        })
    }

    fn record(&mut self, generation: u64, now_ns: u64, window_ns: u64) -> bool {
        if self.generation != generation {
            self.generation = generation;
            self.len = 0;
            self.head = 0;
        }
        let cap = self.ring.len();
        if cap == 0 {
            return true;
        }
        if let Some(slot) = self.ring.get_mut(self.head) {
            *slot = now_ns;
        }
        self.head = self.head.saturating_add(1).checked_rem(cap).unwrap_or(0);
        if self.len < cap {
            self.len = self.len.saturating_add(1);
        }
        if self.len < cap {
            return false;
        }
        // `self.head` now points to the oldest of the `threshold + 1` samples.
        let oldest = self.ring.get(self.head).copied().unwrap_or(0);
        now_ns.saturating_sub(oldest) <= window_ns
    }
}

fn is_bad_request_status(status: RequestStatus) -> bool {
    matches!(
        status,
        RequestStatus::BadEncoding | RequestStatus::StaleGeneration | RequestStatus::SigVerify
    )
}

fn le_u64_at(bytes: &[u8], offset: usize) -> u64 {
    let end = offset.saturating_add(8);
    bytes
        .get(offset..end)
        .and_then(|slice| <[u8; 8]>::try_from(slice).ok())
        .map_or(0, u64::from_le_bytes)
}

/// Owned copy of one record polled from the inject ring.
struct CopiedRecord {
    kind: u16,
    len: usize,
    recv_ns: u64,
}

enum Polled {
    Empty,
    Skipped,
    Record(CopiedRecord),
    Fault,
}

struct Server {
    limits: InjectLimits,
    budgets: SlotBudgets,
    request_ids: RequestIdTracker,
    bad_window: BadRequestWindow,
    bucket: TokenBucket,
    /// Private copy of the last polled record payload (max inject record is 8 KiB).
    scratch: Vec<u8>,
}

impl Server {
    fn new(limits: InjectLimits) -> Result<Self, HostError> {
        let bad_window = BadRequestWindow::new(limits.bad_request_detach_threshold)?;
        let cap = usize::try_from(mev_api::layout::INJECT_MAX_RECORD_BYTES)
            .map_err(|_| HostError::Alloc)?;
        let mut scratch = Vec::new();
        scratch
            .try_reserve_exact(cap)
            .map_err(|_| HostError::Alloc)?;
        scratch.resize(cap, 0);
        Ok(Self {
            limits,
            budgets: SlotBudgets::default(),
            request_ids: RequestIdTracker::default(),
            bad_window,
            bucket: TokenBucket::new(monotonic_ns()),
            scratch,
        })
    }

    fn run(mut self, host: &Host) {
        let idle = Duration::from_nanos(self.limits.park_timeout_ns.max(1));
        while !host.stop_requested() {
            let Some(session) = host.session.load_full() else {
                std::thread::park_timeout(idle);
                continue;
            };
            if session.inject_fault.load(Relaxed) {
                std::thread::park_timeout(idle);
                continue;
            }
            match self.poll_one(host, &session) {
                Polled::Record(copied) => {
                    self.handle_record(host, &session, copied);
                }
                Polled::Skipped => {}
                Polled::Fault => {
                    host.inject_stats.protocol_faults.fetch_add(1, Relaxed);
                    session.inject_fault.store(true, Relaxed);
                }
                Polled::Empty => {
                    let should_spin = host
                        .inject_source()
                        .is_some_and(|source| source.should_spin());
                    if should_spin {
                        std::hint::spin_loop();
                    } else {
                        let _ = park(
                            &session.control.inject_wake,
                            &host.control.inject_parked,
                            self.limits.park_timeout_ns,
                            || {
                                host.stop_requested()
                                    || !host.is_installed(&session)
                                    || session.inject_fault.load(Relaxed)
                                    || !lock(&session.inject_requests).is_idle()
                            },
                        );
                    }
                }
            }
        }
    }

    /// Polls at most one record from `session.inject_requests`, copies it into
    /// `self.scratch`, and mirrors the consumed tail to V.
    fn poll_one(&mut self, host: &Host, session: &Session) -> Polled {
        let (polled, tail) = {
            let mut requests = lock(&session.inject_requests);
            let polled = match requests.poll() {
                Ok(Poll::Empty) => return Polled::Empty,
                Ok(Poll::Loss(_)) => {
                    host.inject_stats.request_losses.fetch_add(1, Relaxed);
                    Polled::Skipped
                }
                Ok(Poll::Record(record)) => {
                    let recv_ns = monotonic_ns();
                    let payload = record.payload();
                    let len = payload.len();
                    if let Some(dst) = self.scratch.get_mut(..len) {
                        dst.copy_from_slice(payload);
                        Polled::Record(CopiedRecord {
                            kind: record.header().kind,
                            len,
                            recv_ns,
                        })
                    } else {
                        Polled::Fault
                    }
                }
                Err(_) => Polled::Fault,
            };
            (polled, requests.tail())
        };
        if !matches!(polled, Polled::Fault) {
            lock(&host.inject_tail).publish(session.generation, tail);
        }
        polled
    }

    fn handle_record(&mut self, host: &Host, session: &Session, copied: CopiedRecord) {
        let payload = self.scratch.get(..copied.len).unwrap_or(&[]);
        let source = host.inject_source();

        if inject_kind_since_minor(copied.kind).is_none_or(|since| session.protocol_minor < since) {
            host.inject_stats.protocol_faults.fetch_add(1, Relaxed);
            session.inject_fault.store(true, Relaxed);
            return;
        }

        if copied.kind == KIND_GATE_DECISION {
            let Ok(decision) = GateDecision::parse(payload, Framing::RingPayload) else {
                host.inject_stats.protocol_faults.fetch_add(1, Relaxed);
                session.inject_fault.store(true, Relaxed);
                return;
            };
            let Some(kind) = decision.decision_kind() else {
                host.inject_stats.protocol_faults.fetch_add(1, Relaxed);
                session.inject_fault.store(true, Relaxed);
                return;
            };
            if decision.generation != session.generation {
                return;
            }
            if let Some(executor) = source {
                executor.on_gate_decision(decision.slot, decision.trigger_signature, kind);
            }
            return;
        }

        if copied.kind != KIND_INJECT_REQUEST {
            host.inject_stats.protocol_faults.fetch_add(1, Relaxed);
            session.inject_fault.store(true, Relaxed);
            return;
        }

        let current_slot = source.as_ref().and_then(|s| s.current_slot());

        // Check 1a: wire framing of InjectRequest (BAD_ENCODING).
        let Ok(view) = parse_inject_record(copied.kind, payload) else {
            let request_id = le_u64_at(payload, 0);
            let generation = le_u64_at(payload, 8);
            let target_slot = le_u64_at(payload, 16);
            let bytes = u64::try_from(payload.len()).unwrap_or(u64::MAX);
            self.budgets
                .charge_only(target_slot, current_slot, 1, 0, 0, bytes);
            self.finish_result(
                host,
                session,
                (0, 0),
                request_id,
                generation,
                copied.recv_ns,
                0,
                RequestStatus::BadEncoding,
                0,
                0,
                [TxStatus::NotAttempted.to_wire(); 4],
            );
            return;
        };

        let fixed = view.fixed;
        let mut tx_slices: [&[u8]; MAX_INJECT_TXS as usize] = [&[]; MAX_INJECT_TXS as usize];
        let mut tx_count = 0usize;
        let mut raw_tx_bytes = 0u64;
        for tx in view.txs() {
            if let Some(slot) = tx_slices.get_mut(tx_count) {
                *slot = tx;
                tx_count = tx_count.saturating_add(1);
                raw_tx_bytes =
                    raw_tx_bytes.saturating_add(u64::try_from(tx.len()).unwrap_or(u64::MAX));
            }
        }
        let txs = tx_slices.get(..tx_count).unwrap_or(&[]);
        let num_txs_u32 = u32::from(fixed.num_txs);

        // When `--mev-inject` is off (no executor installed), reject cleanly
        // without touching banking/leader state.
        let Some(executor) = source else {
            self.budgets.charge_only(
                fixed.target_slot,
                current_slot,
                1,
                num_txs_u32,
                0,
                raw_tx_bytes,
            );
            let status = if fixed.generation != session.generation {
                RequestStatus::StaleGeneration
            } else {
                RequestStatus::Unsupported
            };
            self.finish_result(
                host,
                session,
                (0, 0),
                fixed.request_id,
                fixed.generation,
                copied.recv_ns,
                0,
                status,
                fixed.num_txs,
                0,
                [TxStatus::NotAttempted.to_wire(); 4],
            );
            return;
        };

        // Check 1b: transaction bincode/static decoding (BAD_ENCODING).
        let Some((batch, summary)) = executor.decode_txs(txs) else {
            self.budgets.charge_only(
                fixed.target_slot,
                current_slot,
                1,
                num_txs_u32,
                0,
                raw_tx_bytes,
            );
            self.finish_result(
                host,
                session,
                (0, 0),
                fixed.request_id,
                fixed.generation,
                copied.recv_ns,
                0,
                RequestStatus::BadEncoding,
                fixed.num_txs,
                0,
                [TxStatus::NotAttempted.to_wire(); 4],
            );
            return;
        };

        // Check 2: STALE_GENERATION.
        if fixed.generation != session.generation {
            self.budgets.charge_only(
                fixed.target_slot,
                current_slot,
                1,
                num_txs_u32,
                summary.num_signatures,
                summary.decoded_bytes,
            );
            self.finish_result(
                host,
                session,
                (0, 0),
                fixed.request_id,
                fixed.generation,
                copied.recv_ns,
                0,
                RequestStatus::StaleGeneration,
                fixed.num_txs,
                0,
                [TxStatus::NotAttempted.to_wire(); 4],
            );
            return;
        }

        // Check 3: UNSUPPORTED (ALL_OR_NOTHING bit 0 or any unknown req_flags).
        if fixed.req_flags & !REQ_REQUIRE_TRIGGER != 0 {
            self.budgets.charge_only(
                fixed.target_slot,
                current_slot,
                1,
                num_txs_u32,
                summary.num_signatures,
                summary.decoded_bytes,
            );
            self.finish_result(
                host,
                session,
                (0, 0),
                fixed.request_id,
                fixed.generation,
                copied.recv_ns,
                0,
                RequestStatus::Unsupported,
                fixed.num_txs,
                0,
                [TxStatus::NotAttempted.to_wire(); 4],
            );
            return;
        }

        // Check 4: DUPLICATE_REQUEST (strictly increasing request_id per generation).
        if !self
            .request_ids
            .accept(session.generation, fixed.request_id)
        {
            self.budgets.charge_only(
                fixed.target_slot,
                current_slot,
                1,
                num_txs_u32,
                summary.num_signatures,
                summary.decoded_bytes,
            );
            self.finish_result(
                host,
                session,
                (0, 0),
                fixed.request_id,
                fixed.generation,
                copied.recv_ns,
                0,
                RequestStatus::DuplicateRequest,
                fixed.num_txs,
                0,
                [TxStatus::NotAttempted.to_wire(); 4],
            );
            return;
        }

        // Check 5: RATE_LIMITED (per-slot budgets charged before any expensive step).
        if !self.budgets.charge_and_check(
            fixed.target_slot,
            current_slot,
            1,
            num_txs_u32,
            summary.num_signatures,
            summary.decoded_bytes,
            &self.limits,
        ) {
            self.finish_result(
                host,
                session,
                (0, 0),
                fixed.request_id,
                fixed.generation,
                copied.recv_ns,
                0,
                RequestStatus::RateLimited,
                fixed.num_txs,
                0,
                [TxStatus::NotAttempted.to_wire(); 4],
            );
            return;
        }

        // Checks 6..17 + ordered-prefix execution.
        let session_live = || !host.stop_requested() && host.is_installed(session);
        let args = InjectExecuteArgs {
            request: &fixed,
            account_in_use_retries: self.limits.account_in_use_retries,
            account_in_use_retry_delay_ns: self.limits.account_in_use_retry_delay_ns,
            session_live: &session_live,
        };
        let outcome = executor.execute(batch, &args);
        self.finish_result(
            host,
            session,
            outcome.bank,
            fixed.request_id,
            fixed.generation,
            copied.recv_ns,
            outcome.exec_start_ns,
            outcome.status,
            fixed.num_txs,
            outcome.retries,
            outcome.tx_status,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_result(
        &mut self,
        host: &Host,
        session: &Session,
        bank: (u64, u64),
        request_id: u64,
        generation: u64,
        recv_ns: u64,
        exec_start_ns: u64,
        status: RequestStatus,
        num_txs: u8,
        retries: u8,
        tx_status: [u8; 4],
    ) {
        let done_ns = monotonic_ns();
        let latency_ns = done_ns.saturating_sub(recv_ns);
        host.inject_stats.record_status(status, retries, latency_ns);

        let result = InjectResult {
            prefix: FeedPrefix {
                publish_ns: done_ns,
                slot: bank.0,
                bank_id: bank.1,
                commit_seq: 0,
            },
            request_id,
            generation,
            recv_ns,
            exec_start_ns,
            done_ns,
            request_status: status.to_wire(),
            num_txs: num_txs.min(MAX_INJECT_TXS),
            retries,
            _pad: Pad::ZERO,
            tx_status,
        };
        if !matches!(
            host.publish_inject_result(session, &mut self.bucket, &result),
            crate::host::FixedOutcome::Published(_) | crate::host::FixedOutcome::Stale
        ) {
            host.inject_stats.result_drops.fetch_add(1, Relaxed);
        }

        if is_bad_request_status(status)
            && self.bad_window.record(
                session.generation,
                done_ns,
                self.limits.bad_request_window_ns,
            )
        {
            host.inject_stats.bad_request_detaches.fetch_add(1, Relaxed);
            session.inject_fault.store(true, Relaxed);
        }
    }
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
    use super::*;

    #[test]
    fn default_limits_match_design() {
        let limits = InjectLimits::default();
        assert_eq!(limits.max_requests_per_slot, 64);
        assert_eq!(limits.max_txs_per_slot, 64);
        assert_eq!(limits.max_sigs_per_slot, 128);
        assert_eq!(limits.max_decoded_bytes_per_slot, 256 * 1024);
        assert_eq!(limits.bad_request_detach_threshold, 64);
        assert_eq!(limits.bad_request_window_ns, 1_000_000_000);
        assert_eq!(limits.park_timeout_ns, 1_000_000);
        assert_eq!(limits.account_in_use_retries, 8);
        assert_eq!(limits.account_in_use_retry_delay_ns, 50_000);
    }

    #[test]
    fn slot_budgets_enforce_all_four_dimensions_and_ignore_reattach() {
        let limits = InjectLimits {
            max_requests_per_slot: 3,
            max_txs_per_slot: 4,
            max_sigs_per_slot: 5,
            max_decoded_bytes_per_slot: 1000,
            ..InjectLimits::default()
        };
        let mut budgets = SlotBudgets::default();
        // Request limit: 3 allowed, 4th rejected on slot 10.
        assert!(budgets.charge_and_check(10, Some(10), 1, 1, 1, 100, &limits));
        assert!(budgets.charge_and_check(10, Some(10), 1, 1, 1, 100, &limits));
        assert!(budgets.charge_and_check(10, Some(10), 1, 1, 1, 100, &limits));
        assert!(!budgets.charge_and_check(10, Some(10), 1, 1, 1, 100, &limits));

        // Tx limit on slot 11: 2 + 3 = 5 > 4.
        assert!(budgets.charge_and_check(11, Some(11), 1, 2, 2, 100, &limits));
        assert!(!budgets.charge_and_check(11, Some(11), 1, 3, 2, 100, &limits));

        // Signature limit on slot 12: 3 + 3 = 6 > 5.
        assert!(budgets.charge_and_check(12, Some(12), 1, 1, 3, 100, &limits));
        assert!(!budgets.charge_and_check(12, Some(12), 1, 1, 3, 100, &limits));

        // Byte limit on slot 13: 600 + 401 = 1001 > 1000.
        assert!(budgets.charge_and_check(13, Some(13), 1, 1, 1, 600, &limits));
        assert!(!budgets.charge_and_check(13, Some(13), 1, 1, 1, 401, &limits));
    }

    #[test]
    fn slot_budgets_resist_fake_slot_spray() {
        let limits = InjectLimits::from_max_injects_per_slot(2);
        let mut budgets = SlotBudgets::default();
        // Spraying far-future target_slots while current_slot is 100 charges slot 100.
        assert!(budgets.charge_and_check(999_999, Some(100), 1, 1, 1, 100, &limits));
        assert!(budgets.charge_and_check(888_888, Some(100), 1, 1, 1, 100, &limits));
        assert!(!budgets.charge_and_check(100, Some(100), 1, 1, 1, 100, &limits));
        assert_eq!(budgets.slots.len(), 1);
    }

    #[test]
    fn request_id_must_strictly_increase_per_generation() {
        let mut ids = RequestIdTracker::default();
        assert!(ids.accept(1, 0));
        assert!(!ids.accept(1, 0));
        assert!(ids.accept(1, 5));
        assert!(!ids.accept(1, 5));
        assert!(!ids.accept(1, 4));
        assert!(ids.accept(1, 6));
        // New generation resets request_id tracking.
        assert!(ids.accept(2, 0));
        assert!(!ids.accept(2, 0));
        assert!(ids.accept(2, 1));
    }

    #[test]
    fn bad_request_window_detaches_on_65th_within_one_second() {
        let mut win = BadRequestWindow::new(64).unwrap();
        let window_ns = 1_000_000_000;
        let base = 10_000_000_000u64;
        for i in 0..64 {
            assert!(!win.record(1, base + i * 1_000_000, window_ns));
        }
        // 65th within 1 s triggers detach.
        assert!(win.record(1, base + 64 * 1_000_000, window_ns));

        // New generation resets the window; spacing > 1 s does not detach.
        for i in 0..64 {
            assert!(!win.record(2, base + i * 1_000_000, window_ns));
        }
        // 65th more than 1 s after the 1st does not detach.
        assert!(!win.record(2, base + window_ns + 1, window_ns));
        // Next one is within 1 s of the 2nd (base + 1 ms), so 65 within 1 s -> detach.
        assert!(win.record(2, base + window_ns + 1_000_000, window_ns));
    }
}
