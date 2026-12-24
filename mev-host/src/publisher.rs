//! One publishing thread's context, and its taps.
//!
//! A [`Publisher`] belongs to one thread. It owns:
//! - its pool ring outright: the producer, and with it the ring's private
//!   encode buffer, is moved out of the pool slot on the first publish and
//!   moved back when the publisher is dropped, so a tap takes no lock and
//!   allocates nothing;
//! - the thread's wake budget, used for every ring the thread publishes to
//!   (its pool ring, ring 2 and ring 3) and on every outcome that runs the
//!   wake step (a publish or a full ring). It persists across sessions;
//! - a statistics slot, into which its tap time is counted: tap work,
//!   standalone matching and post-store publication, contention misses and
//!   events. The time of the stock bank store itself is never counted.
//!   Threads beyond the configured slots share one overflow slot, whose
//!   counters are their sum;
//! - its own tap-share budget ([`crate::quota`]), charged with the same
//!   intervals, so the 2% rule applies to each actual thread, with a slot of
//!   its own or not, and is never applied to a sum of threads.
//!
//! A [`Tap`] pins the session and the filter for one transaction tap. It is
//! created after the account store has completed (design 5.5).
//!
//! A [`Standalone`] pins the session and the filter for one standalone
//! store (design 19). It is created before the store, when the gate is open,
//! and held across the store even when nothing matches, so a filter swap
//! cannot be acknowledged while the old predicate spans the store. The store
//! itself never runs inside a mev lock: after it returns,
//! [`Standalone::publish`] tries ring 2's lock for at most 100 µs; on failure
//! nothing is written and every matching account is counted in
//! `dropped_events_contention`.

use {
    crate::{
        epoch::{Ingress, Ledger, Private, Receipt},
        filter::Filter,
        host::{
            EventOutcome, Host, PoolRing, VALIDATOR_LOCK_BUDGET_NS, monotonic_ns, try_lock_ring,
        },
        quota::TapQuota,
        session::Session,
        stats::{SHARED_SLOT, SlotClaim, StatSlot},
    },
    arc_swap::Guard,
    mev_api::{
        layout::{Limits, RING_STANDALONE_STORES},
        park::TokenBucket,
        ring::{ProducerError, Reservation},
        shm::{PublishError, RingProducer, RwU64, RwWords, SessionRingTail},
        wire::{BankEventKind, DirectError, WireError, record_len},
    },
    std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

/// The host epoch a tap read at its entry, for the service-window budget
/// (`crate::epoch`; 0 on a stock host).
type Entry = u64;

/// What a ledger charge reports to its caller: the receipt where something
/// reads it, nothing otherwise.
#[cfg(any(test, feature = "dev-context-only-utils"))]
type Charged = Option<Receipt>;
#[cfg(not(any(test, feature = "dev-context-only-utils")))]
struct Charged;

#[cfg(any(test, feature = "dev-context-only-utils"))]
#[inline(always)]
fn charged(receipt: Option<Receipt>) -> Charged {
    receipt
}

#[cfg(not(any(test, feature = "dev-context-only-utils")))]
#[inline(always)]
fn charged(_receipt: Option<Receipt>) -> Charged {
    Charged
}

/// The reserved, unpublished record of a feed ring, as the direct `fill` of
/// [`StandaloneBatch::publish`] appends to it.
pub type FeedReservation<'a> = Reservation<'a, RwWords, RwU64>;

/// Result of offering one record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Publish {
    Published {
        seq: u64,
    },
    /// The ring was full: the record is counted as dropped by the ring and
    /// the consumer sees the gap.
    RingFull,
    /// No pool ring was free: counted in `dropped_no_ring`.
    NoRing,
    /// The offer exceeds the ring's maximum record length. Not counted as a
    /// loss and never a detach: the caller sizes its records to
    /// [`Tap::max_body`], which on an admitted host always carries the
    /// 160-byte `TX_COMMIT` summary and every fixed record (design 21.3).
    TooLarge,
    /// The session was replaced or detached meanwhile; discarded.
    Stale,
    /// `fill` declined: a slice `fill` returned `None`, or a direct `fill`
    /// returned a value the wire refuses (any [`DirectError::Wire`] other
    /// than `NoSpace`). Nothing was published. `fill` only runs on an
    /// accepted offer, so the record is lost like one a full ring dropped:
    /// the ring counts it, the consumer sees the gap and the wake step
    /// runs; the validator counts it in `post_offer_cancelled`.
    Cancelled,
    /// The body is longer than its offer, or the ring failed; nothing was
    /// published. A body longer than `max_body` has this one name however
    /// it shows: a slice `fill` that returned a length above `max_body`, a
    /// direct `fill` the reservation refused (`ProducerError::BadLength`),
    /// one that reported `WireError::NoSpace`, and one that fitted the
    /// reservation's 16-byte rounding but not `max_body`. A ring store
    /// error and a failed commit are reported the same way. All of these
    /// follow an accepted offer and are lost as [`Publish::Cancelled`] is,
    /// counted in `post_offer_failed`. A ring that fails before it accepts
    /// the offer counts nothing.
    Failed,
}

/// Why `fill` left an offered record unpublished, by the outcome reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FillError {
    Cancelled,
    Failed,
}

impl From<DirectError> for FillError {
    fn from(error: DirectError) -> Self {
        match error {
            // The output is too small: a body longer than its offer, like
            // the reservation's own `BadLength` below.
            DirectError::Wire(WireError::NoSpace) => Self::Failed,
            // A value the wire refuses.
            DirectError::Wire(_) => Self::Cancelled,
            // `BadLength` (the body does not fit what was reserved) and
            // every other ring error.
            DirectError::Ring(_) => Self::Failed,
        }
    }
}

/// What one record adds to the validator's own counters. Decided in one
/// place, [`publish_record`], and applied by its caller once the ring's
/// lock, if any, is released (design 25.1): the ring's sequence, head and
/// drop count are the ring's and move under the lock; these do not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Counted {
    /// Refused before any offer, or a full preflight: nothing.
    Nothing,
    /// Published, with the record's length (header included, rounded).
    Published(u32),
    /// `dropped_ring_full`.
    RingFull,
    /// `stale`: the ring refused the offer of a replaced session.
    Stale,
    /// `post_offer_cancelled`.
    Cancelled,
    /// `post_offer_failed`.
    Failed,
}

impl Counted {
    /// Counts one record. No more writes than the outcome needs: a
    /// published record touches the thread's own slot only.
    pub(crate) fn apply(self, host: &Host, stats: &StatSlot) {
        match self {
            Self::Nothing => {}
            Self::Published(len) => stats.count_published(1, u64::from(len), u64::from(len)),
            Self::RingFull => StatSlot::add(&stats.dropped_ring_full, 1),
            Self::Stale => StatSlot::add(&stats.stale, 1),
            Self::Cancelled => StatSlot::add(&host.stats.post_offer_cancelled, 1),
            Self::Failed => StatSlot::add(&host.stats.post_offer_failed, 1),
        }
    }
}

/// The [`Counted`] of every record of one ring 2 batch, as plain integers
/// kept while the lock is held and applied once after it is released. No
/// allocation, whatever the batch's size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Tally {
    published: u64,
    bytes: u64,
    max_record: u64,
    ring_full: u64,
    stale: u64,
    cancelled: u64,
    failed: u64,
}

impl Tally {
    pub(crate) fn note(&mut self, counted: Counted) {
        let one = |count: &mut u64| *count = count.saturating_add(1);
        match counted {
            Counted::Nothing => {}
            Counted::Published(len) => {
                one(&mut self.published);
                self.bytes = self.bytes.saturating_add(u64::from(len));
                self.max_record = self.max_record.max(u64::from(len));
            }
            Counted::RingFull => one(&mut self.ring_full),
            Counted::Stale => one(&mut self.stale),
            Counted::Cancelled => one(&mut self.cancelled),
            Counted::Failed => one(&mut self.failed),
        }
    }

    /// The same counters as [`Counted::apply`], each written at most once
    /// and only when the batch has something for it.
    pub(crate) fn apply(self, host: &Host, stats: &StatSlot) {
        if self.published > 0 {
            stats.count_published(self.published, self.bytes, self.max_record);
        }
        for (counter, count) in [
            (&stats.dropped_ring_full, self.ring_full),
            (&stats.stale, self.stale),
            (&host.stats.post_offer_cancelled, self.cancelled),
            (&host.stats.post_offer_failed, self.failed),
        ] {
            if count > 0 {
                StatSlot::add(counter, count);
            }
        }
    }
}

/// What [`publish_record`] did with one record, what it adds to the
/// counters, and whether the wake step is owed for it: after a publish, a
/// full ring and a record lost after its offer was accepted (design 20.8,
/// 26.2), and for nothing else.
#[must_use]
pub(crate) struct Offered {
    outcome: Publish,
    counted: Counted,
    wake: bool,
    now_ns: u64,
}

impl Offered {
    /// `outcome`, with nothing counted and no wake step owed.
    pub(crate) fn quiet(outcome: Publish, now_ns: u64) -> Self {
        Self {
            outcome,
            counted: Counted::Nothing,
            wake: false,
            now_ns,
        }
    }

    /// `outcome`, with nothing counted and the wake step owed.
    pub(crate) fn owed(outcome: Publish, now_ns: u64) -> Self {
        Self {
            outcome,
            counted: Counted::Nothing,
            wake: true,
            now_ns,
        }
    }

    fn new(outcome: Publish, counted: Counted, wake: bool, now_ns: u64) -> Self {
        Self {
            outcome,
            counted,
            wake,
            now_ns,
        }
    }

    /// Counts the record, then runs the wake step if it is owed, with the
    /// record's `now_ns`, and returns the outcome. The record's only
    /// count and only wake: where this is called is where they happen
    /// relative to the ring's lock (design 25).
    pub(crate) fn finish(
        self,
        host: &Host,
        session: &Session,
        bucket: &mut TokenBucket,
        stats: &StatSlot,
    ) -> Publish {
        self.counted.apply(host, stats);
        if self.wake {
            host.wake_after(session, bucket, self.now_ns, stats);
        }
        self.outcome
    }
}

/// Offers one record on `producer`, lets `fill` append its body and commits
/// what was appended. Shared by every validator feed ring: the pool, ring 2
/// and the rings with a fixed owner. `now_ns` is the record's `publish_ns`
/// and the time of its wake step. It touches the ring only: the validator's
/// counters and the wake step are left to the caller ([`Offered::finish`],
/// or a batch's [`Tally`]), so nothing but the ring's own words is written
/// under a ring lock.
///
/// Once the ring has accepted the offer the record is either published or
/// lost, never silently gone (design 26.2): whatever `fill` or the commit
/// then fails on, the ring counts one drop and uses one sequence, as for a
/// full ring, so the runner reports the loss, and the cause is counted in
/// `post_offer_cancelled` or `post_offer_failed`. Before that (no tail, an
/// oversize offer, a stale session, a ring error) nothing is counted on the
/// ring.
///
/// `tail` is the pinned session's tail of this ring, looked up by the
/// caller: `None`, a session without the ring, is a quiet
/// [`Publish::Failed`]. The offer still checks it against the live session.
fn publish_record<F>(
    tail: Option<&SessionRingTail>,
    producer: &mut RingProducer,
    kind: u16,
    max_body: usize,
    now_ns: u64,
    fill: F,
) -> Offered
where
    F: FnOnce(&mut FeedReservation<'_>, u64) -> Result<(), FillError>,
{
    let Some(tail) = tail else {
        return Offered::quiet(Publish::Failed, now_ns);
    };
    let Some(max_len) = record_len(max_body) else {
        return Offered::quiet(Publish::TooLarge, now_ns);
    };
    complete_record(producer, tail, kind, max_body, max_len, now_ns, fill)
}

/// The ring part of [`publish_record`], for a caller that already holds
/// the session's `tail` of this ring and `max_len`, the record length of
/// `max_body`: a fixed record looks both up before it tries its ring's
/// lock, once, for its room check and its offer.
pub(crate) fn complete_record<F>(
    producer: &mut RingProducer,
    tail: &SessionRingTail,
    kind: u16,
    max_body: usize,
    max_len: u32,
    now_ns: u64,
    fill: F,
) -> Offered
where
    F: FnOnce(&mut FeedReservation<'_>, u64) -> Result<(), FillError>,
{
    // The reservation ends with this block, on every path.
    let completed = {
        let mut reservation = match producer.offer(tail, max_len) {
            Ok(reservation) => reservation,
            Err(PublishError::Ring(ProducerError::Full)) => {
                return Offered::new(Publish::RingFull, Counted::RingFull, true, now_ns);
            }
            Err(PublishError::Ring(ProducerError::TooLarge)) => {
                return Offered::quiet(Publish::TooLarge, now_ns);
            }
            Err(PublishError::StaleSession) => {
                return Offered::new(Publish::Stale, Counted::Stale, false, now_ns);
            }
            Err(_) => return Offered::quiet(Publish::Failed, now_ns),
        };
        fill(&mut reservation, now_ns).and_then(|()| {
            let body_len = reservation.written();
            // The reservation's alignment slack is beyond what was offered.
            if body_len > max_body {
                return Err(FillError::Failed);
            }
            let len = record_len(body_len).ok_or(FillError::Failed)?;
            let seq = reservation.commit(kind, 0).map_err(|_| FillError::Failed)?;
            Ok((seq, len))
        })
    };
    let (outcome, counted) = match completed {
        Ok((seq, len)) => (Publish::Published { seq }, Counted::Published(len)),
        // The one place an accepted offer is lost: the ring first, so the
        // cause is only ever counted for a loss the wire shows.
        Err(cause) => {
            if producer.count_lost().is_err() {
                // An accepted offer always has a sequence left to lose.
                return Offered::quiet(Publish::Failed, now_ns);
            }
            match cause {
                FillError::Cancelled => (Publish::Cancelled, Counted::Cancelled),
                FillError::Failed => (Publish::Failed, Counted::Failed),
            }
        }
    };
    Offered::new(outcome, counted, true, now_ns)
}

struct Claim {
    slot: usize,
    ring: PoolRing,
}

/// What a publisher holds of its statistics slot: the `SlotClaim` its
/// exclusive writer is tied to (design 26.4). Read through [`stat_index`]
/// only.
type StatHold = SlotClaim;

/// The slot index `stat` names ([`SHARED_SLOT`] for the overflow slot).
#[inline(always)]
fn stat_index(stat: &StatHold) -> usize {
    stat.index()
}

/// A publishing thread's context. Not shared between threads.
pub struct Publisher {
    host: Arc<Host>,
    ring: Option<Claim>,
    /// Dedicated SPSC deshred ring (`Host::deshred_ring_id`), claimed only by
    /// `Tap::publish_deshred_direct` and never by commit hooks.
    deshred_ring: Option<RingProducer>,
    bucket: TokenBucket,
    stat: StatHold,
    /// This thread's own tap-share budget, whatever slot it counts into.
    /// Not used on a host with service windows.
    quota: TapQuota,
    /// On a host with service windows (`crate::epoch`): this thread's own
    /// running spend, charged to its pinned session's ledger by every kind
    /// of tap, instead of `quota`. `None` on a stock host.
    windows: Option<Private>,
    /// The receipts of the generic charges on a host with service windows
    /// since the last take (tests of this crate).
    #[cfg(test)]
    receipts: Vec<Receipt>,
    /// See [`Publisher::set_charge_hook`].
    #[cfg(feature = "dev-context-only-utils")]
    charge_hook: Option<Box<dyn FnMut() + Send + Sync>>,
    /// The prefix sampler of the sampled `TX_COMMIT` tap (design 26.5).
    sampler: tx_commit::Sampler,
    /// See [`Publisher::set_pin_hook`].
    #[cfg(test)]
    pin_hook: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl Publisher {
    pub(crate) fn new(host: Arc<Host>) -> Self {
        let stat = host.stats.claim_slot();
        // Warm the reader state of the session pointer on this thread. The
        // first load on a thread that never did one allocates (arc-swap's
        // per-thread debt node); this moves that off the commit path for
        // threads that create their publisher at start.
        drop(host.session.load());
        let timing = host.config.timing;
        // The one clock read of the construction: the token bucket's start
        // and, with the sampled tap, its seed source.
        let born_ns = monotonic_ns();
        let windows = host.service_windows().map(|_| Private::default());
        Self {
            ring: None,
            deshred_ring: None,
            bucket: TokenBucket::new(born_ns),
            stat,
            quota: TapQuota::new(timing.tap_share_window_ns, timing.tap_share_ppm),
            windows,
            #[cfg(test)]
            receipts: Vec::new(),
            host,
            #[cfg(feature = "dev-context-only-utils")]
            charge_hook: None,
            sampler: tx_commit::Sampler::new(born_ns),
            #[cfg(test)]
            pin_hook: None,
        }
    }

    /// Calls `hook` once, in the next admission, between its pin of the
    /// session and whatever it does with it, so that a test can close the
    /// gate there.
    #[cfg(test)]
    pub(crate) fn set_pin_hook(&mut self, hook: impl FnOnce() + Send + Sync + 'static) {
        self.pin_hook = Some(Box::new(hook));
    }

    /// The pin of a new admission, taken once the caller has found the gate
    /// open. The gate is looked at again with the session pinned, by one
    /// relaxed load: `None`, with the pin released, if it has closed
    /// meanwhile, for a detach or for good by a stop. A replacement leaves it
    /// open.
    #[inline(always)]
    fn pin_admitted(&mut self) -> Option<Guard<Option<Arc<Session>>>> {
        let pin = self.host.session.load();
        #[cfg(test)]
        if let Some(hook) = self.pin_hook.take() {
            hook();
        }
        self.host.is_active().then_some(pin)
    }

    /// Calls `hook` each time this publisher is about to record a tap, where
    /// it still pins the session the tap was for, so that a test can look at
    /// that pin or suspend the thread there. Not in a default build.
    ///
    /// The publisher owns the hook: it is destroyed on whichever thread
    /// replaces it or drops the publisher, so its destructor must not block.
    #[cfg(feature = "dev-context-only-utils")]
    pub fn set_charge_hook(&mut self, hook: impl FnMut() + Send + Sync + 'static) {
        self.charge_hook = Some(Box::new(hook));
    }

    pub fn host(&self) -> &Arc<Host> {
        &self.host
    }

    /// Whether this publisher charges service windows (`crate::epoch`):
    /// decided at its construction from its host, so the validator's
    /// `TX_COMMIT` dispatch reads a field of its own, not the host. On such
    /// a publisher the windowed [`Publisher::sampled_tx_tap`] modes are the
    /// route; otherwise [`Publisher::tap`] with the stock budget.
    #[inline(always)]
    pub fn has_service_windows(&self) -> bool {
        self.windows.is_some()
    }

    /// The receipts of this publisher's generic charges on a host with
    /// service windows since the last take, in order (tests of this crate).
    #[cfg(test)]
    pub(crate) fn take_window_receipts(&mut self) -> Vec<Receipt> {
        std::mem::take(&mut self.receipts)
    }

    /// The pool ring this thread owns, once it has published.
    pub fn ring_id(&self) -> Option<u32> {
        self.ring
            .as_ref()
            .map(|claim| claim.ring.producer.ring_id())
    }

    /// The dedicated deshred ring this thread owns, once it has published a
    /// deshred record.
    pub fn deshred_ring_id(&self) -> Option<u32> {
        self.deshred_ring.as_ref().map(RingProducer::ring_id)
    }

    /// Whether this publisher counts into its own statistics slot.
    pub fn has_own_stats(&self) -> bool {
        stat_index(&self.stat) != SHARED_SLOT
    }

    fn stats(&self) -> &StatSlot {
        self.host.stats.slot(stat_index(&self.stat))
    }

    /// Counts tap time `[start_ns, now)` spent for the pinned `session`
    /// (its `generation`; none: 0, nothing budgeted): into the statistics
    /// slot, and into this thread's own budget.
    /// The end stamp is the one clock read of the tap-time measurement. If
    /// this charge closes a window that, with the four before it, is the
    /// first over budget for `generation`, a `Budget` detach naming that
    /// generation is posted; it can never detach a successor. No lock,
    /// sleep or allocation.
    ///
    /// Every caller still pins the session of `generation` (design 25.6):
    /// shutdown waits for the last pin before the final metrics interval, so
    /// the periodic samples and the final one together include every tap
    /// exactly once. The final one has only what no earlier sample took.
    ///
    /// On a host with service windows (`crate::epoch`) the same interval,
    /// for a tap that read host epoch `entry` at its entry, goes instead
    /// to this thread's running spend in the ledger of `session`, the
    /// session the tap pins (an empty interval charges nothing); the
    /// counters are the same, the per-slot window peak is not written
    /// (the service reports the assessed peaks) and nothing is posted here:
    /// `mevStatus` assesses and detaches.
    fn charge(&mut self, start_ns: u64, session: Option<&Session>, entry: Entry) {
        #[cfg(feature = "dev-context-only-utils")]
        if let Some(hook) = self.charge_hook.as_mut() {
            hook();
        }
        let end_ns = monotonic_ns();
        if self.windows.is_some() {
            let spend = end_ns.saturating_sub(start_ns);
            let stats = self.host.stats.slot(stat_index(&self.stat));
            StatSlot::add(&stats.taps, 1);
            StatSlot::add(&stats.tap_ns, spend);
            if spend > 0
                && let Some(ledger) = session.and_then(Session::ledger)
            {
                let charged = self.charge_ledger::<false>(ledger, spend);
                #[cfg(test)]
                self.receipts.extend(charged.map(|receipt| Receipt {
                    entry_epoch: entry,
                    ..receipt
                }));
                #[cfg(not(test))]
                let _ = (charged, entry);
            }
            return;
        }
        let generation = session.map_or(0, |session| session.generation);
        let charged = self.quota.charge(generation, start_ns, end_ns);
        let stats = self.host.stats.slot(stat_index(&self.stat));
        StatSlot::add(&stats.taps, 1);
        StatSlot::add(&stats.tap_ns, end_ns.saturating_sub(start_ns));
        if charged.peak_ns > 0 {
            stats.max_window_tap_ns.fetch_max(charged.peak_ns, Relaxed);
        }
        if let Some(crossing) = charged.crossed {
            self.host.post_budget_detach(crossing);
        }
    }

    /// Charges `amount` ns, all or nothing, to this publisher's running spend
    /// in `ledger`, the pinned session's, on a host with service windows.
    /// `SAMPLED`: for a call of the windowed sampler, which can have been
    /// admitted to a sampled phase; every other tap times the whole call.
    /// The receipt is without the entry epoch.
    #[inline(always)]
    fn charge_ledger<const SAMPLED: bool>(&mut self, ledger: &Ledger, amount: u64) -> Charged {
        let slot = stat_index(&self.stat);
        if let Some(private) = self.windows.as_mut()
            && let Some(receipt) = private.charge_steady(ledger, slot, amount)
        {
            return charged(Some(receipt));
        }
        self.charge_landing::<SAMPLED>(ledger, amount)
    }

    /// [`Self::charge_ledger`] where the running spend is in another epoch or
    /// generation than the cell: usually a publisher's first charge in an
    /// epoch.
    #[cold]
    #[inline(never)]
    fn charge_landing<const SAMPLED: bool>(&mut self, ledger: &Ledger, amount: u64) -> Charged {
        let slot = stat_index(&self.stat);
        let ingress = if SAMPLED && self.sampler.in_sampled_phase() {
            Ingress::Sampled
        } else {
            Ingress::Timed
        };
        let receipt = self
            .windows
            .as_mut()
            .and_then(|private| private.charge_landing(ledger, slot, amount, ingress));
        if receipt.is_some_and(|receipt| receipt.exact) {
            self.sampler.reenter();
        }
        charged(receipt)
    }

    /// Starts a tap. `None` when no session is attached or the host is
    /// stopping. Call it after the account store the tap reports has
    /// completed.
    pub fn tap(&mut self) -> Option<Tap<'_>> {
        if !self.host.is_active() {
            return None;
        }
        let start_ns = monotonic_ns();
        let entry = self.entry();
        let session = self.pin_admitted()?;
        let filter = session.as_deref()?.filter.load();
        Some(Tap {
            publisher: self,
            session,
            filter,
            start_ns,
            entry,
        })
    }

    /// The host epoch at a tap's entry (`crate::epoch`): one relaxed load
    /// on a host with service windows, before the session is pinned.
    #[inline(always)]
    fn entry(&self) -> Entry {
        self.host.entry_epoch()
    }

    /// Starts a standalone store. `None` when no session is attached or the
    /// host is stopping; the caller then stores as usual. Call it before the
    /// store.
    pub fn standalone(&mut self) -> Option<Standalone<'_>> {
        if !self.host.is_active() {
            return None;
        }
        let start_ns = monotonic_ns();
        let entry = self.entry();
        let session = self.pin_admitted()?;
        let filter = session.as_deref()?.filter.load();
        Some(Standalone {
            publisher: self,
            session,
            filter,
            matching_from_ns: Some(start_ns),
            entry,
        })
    }

    /// Publishes a `BANK_EVENT` on ring 3. The lock is tried for at most
    /// 100 µs; a miss is counted in `dropped_events_contention`.
    pub fn bank_event(
        &mut self,
        kind: BankEventKind,
        slot: u64,
        bank_id: u64,
        parent_slot: u64,
        parent_bank_id: u64,
    ) -> EventOutcome {
        if !self.host.is_active() {
            return EventOutcome::Inactive;
        }
        let start_ns = monotonic_ns();
        let entry = self.entry();
        // The pin, held until the tap is recorded (design 25.6).
        let Some(pin) = self.pin_admitted() else {
            return EventOutcome::Inactive;
        };
        let Some(session) = pin.as_deref() else {
            // Detached since the check above: nothing is recorded without a
            // pin, as the final interval may already be out.
            return EventOutcome::Inactive;
        };
        let Self {
            host, bucket, stat, ..
        } = &mut *self;
        let host: &Host = host;
        let outcome = host.publish_event(
            session,
            start_ns,
            bucket,
            host.stats.slot(stat_index(stat)),
            kind,
            slot,
            bank_id,
            parent_slot,
            parent_bank_id,
        );
        self.charge(start_ns, Some(session), entry);
        drop(pin);
        outcome
    }
}

impl Drop for Publisher {
    fn drop(&mut self) {
        if let Some(claim) = self.ring.take() {
            self.host.release_ring(claim.slot, claim.ring);
        }
        if let Some(ring) = self.deshred_ring.take() {
            self.host.release_deshred_ring(ring);
        }
        self.host.stats.release_slot(&mut self.stat);
    }
}

/// One tap: the pinned session and filter of a publishing thread.
///
/// Field order is a lifetime invariant: fields drop in declaration order,
/// so the filter guard is released before the session guard. While a
/// publisher still holds the filter it also holds the session that owns
/// it, so `mevSession` (which retires a filter only alongside, or before,
/// its session) never leaves a publisher holding the last reference to a
/// filter of an already retired session.
pub struct Tap<'p> {
    publisher: &'p mut Publisher,
    filter: Guard<Arc<Filter>>,
    session: Guard<Option<Arc<Session>>>,
    start_ns: u64,
    /// The host epoch at its entry.
    entry: Entry,
}

impl Tap<'_> {
    /// The filter this tap's store is published under.
    pub fn filter(&self) -> &Filter {
        &self.filter
    }

    pub fn generation(&self) -> u64 {
        self.session
            .as_deref()
            .map_or(0, |session| session.generation)
    }

    /// The validator budgets (design 4.5).
    pub fn limits(&self) -> &Limits {
        self.publisher.host.limits()
    }

    /// Largest record body a pool ring carries.
    pub fn max_body(&self) -> usize {
        self.publisher.host.max_feed_body()
    }

    /// Reserves `count` consecutive `commit_seq` values; returns the first.
    ///
    /// Whoever reserves a number owes a record for it: one offer on this
    /// tap, with a `max_body` of at most [`Self::max_body`]. Such an offer
    /// is published or counted as a loss that the runner reports. One above
    /// it is [`Publish::TooLarge`], which is counted nowhere, so the runner
    /// would never learn that the number is missing.
    pub fn reserve_seq(&self, count: u64) -> u64 {
        self.publisher.host.reserve_seq(count)
    }

    /// Counts a transaction or store the filter did not select.
    pub fn note_filtered(&self) {
        StatSlot::add(&self.publisher.stats().filtered, 1);
    }

    /// Counts a record published with a truncation flag.
    pub fn note_truncated(&self) {
        StatSlot::add(&self.publisher.stats().truncated, 1);
    }

    /// Counts a published `TX_COMMIT` that is the forced 160-byte floor
    /// summary of a commit call whose byte cap was exhausted (design 21.3),
    /// as opposed to a record that naturally has no body or writes.
    pub fn note_floor_summary(&self) {
        StatSlot::add(&self.publisher.stats().floor_summaries, 1);
    }

    /// Counts `len` record bytes (header and alignment included) a commit
    /// call published and charged to its `max_commit_call_bytes`.
    pub fn note_call_bytes(&self, len: u64) {
        StatSlot::add(&self.publisher.stats().call_bytes, len);
    }

    /// Whether this host reserved a dedicated deshred ring.
    pub fn has_deshred_ring(&self) -> bool {
        self.publisher.host.deshred_ring_id().is_some()
    }

    /// Counts a deshredded transaction skipped without truncation because its
    /// wire record exceeded the ring's `max_body` (`--mev-max-record-bytes`).
    pub fn note_deshred_oversize(&self) {
        self.publisher
            .host
            .stats
            .deshred_oversize
            .fetch_add(1, Relaxed);
    }

    /// Publishes one deshred record of at most `max_body` bytes directly into
    /// the host's dedicated SPSC deshred ring (`Host::deshred_ring_id`),
    /// without staging through a scratch buffer and without reserving a
    /// `commit_seq`. Strictly non-blocking (`Publish::RingFull` returned
    /// immediately). Never claims from the commit pool and never increments
    /// `dropped_no_ring` (which would falsely invalidate committed account
    /// baselines).
    pub fn publish_deshred_direct<F>(&mut self, kind: u16, max_body: usize, fill: F) -> Publish
    where
        F: FnOnce(&mut FeedReservation<'_>, u64) -> Result<(), DirectError>,
    {
        let Self {
            publisher, session, ..
        } = self;
        let Some(session) = session.as_deref() else {
            return Publish::Stale;
        };
        let Publisher {
            host,
            deshred_ring,
            bucket,
            stat,
            ..
        } = &mut **publisher;
        let host: &Host = host;
        if deshred_ring.is_none() {
            *deshred_ring = host.claim_deshred_ring();
        }
        let Some(producer) = deshred_ring.as_mut() else {
            return Publish::NoRing;
        };
        let stats = host.stats.slot(stat_index(stat));
        publish_record(
            session.tail(producer.ring_id()),
            producer,
            kind,
            max_body,
            monotonic_ns(),
            |reservation, publish_ns| fill(reservation, publish_ns).map_err(FillError::from),
        )
        .finish(host, session, bucket, stats)
    }

    /// Publishes one record of at most `max_body` bytes on this thread's
    /// ring. `fill` receives the zeroed body and `publish_ns` and returns
    /// the body length, or `None` to cancel. It never blocks and takes no
    /// lock; the only system call is a budgeted wake.
    ///
    /// The body is the pool ring's private buffer, so `fill` may rewrite
    /// what it wrote. It runs only after the ring accepted the offer, and
    /// exactly the bytes up to the length it returns are published; a
    /// length above `max_body` is [`Publish::Failed`]. A record `fill`
    /// cancels or fails is a counted ring loss (see [`Publish`]).
    pub fn publish<F>(&mut self, kind: u16, max_body: usize, fill: F) -> Publish
    where
        F: FnOnce(&mut [u8], u64) -> Option<usize>,
    {
        self.publish_with_filter(kind, max_body, |_, body, publish_ns| fill(body, publish_ns))
    }

    /// [`Tap::publish`], with `fill` also given the tap's filter.
    pub fn publish_with_filter<F>(&mut self, kind: u16, max_body: usize, fill: F) -> Publish
    where
        F: FnOnce(&Filter, &mut [u8], u64) -> Option<usize>,
    {
        let Self {
            publisher,
            session,
            filter,
            ..
        } = self;
        let filter: &Filter = filter;
        let Some(session) = session.as_deref() else {
            return Publish::Stale;
        };
        let Publisher {
            host,
            ring,
            bucket,
            stat,
            ..
        } = &mut **publisher;
        let host: &Host = host;
        if ring.is_none() {
            *ring = host.claim_ring().map(|(slot, ring)| Claim { slot, ring });
        }
        let Some(claim) = ring.as_mut() else {
            host.stats.dropped_no_ring.fetch_add(1, Relaxed);
            return Publish::NoRing;
        };
        let PoolRing { producer, scratch } = &mut claim.ring;
        let stats = host.stats.slot(stat_index(stat));
        publish_record(
            session.tail(producer.ring_id()),
            producer,
            kind,
            max_body,
            monotonic_ns(),
            |reservation, publish_ns| {
                // An accepted offer is within the ring's record maximum,
                // which the buffer was sized to.
                let Some(body) = scratch.get_mut(..max_body) else {
                    return Err(FillError::Failed);
                };
                // Nothing of an earlier record is visible to `fill`.
                body.fill(0);
                let Some(len) = fill(filter, &mut *body, publish_ns) else {
                    return Err(FillError::Cancelled);
                };
                let Some(encoded) = body.get(..len) else {
                    return Err(FillError::Failed);
                };
                reservation.append(encoded).map_err(|_| FillError::Failed)
            },
        )
        // No lock on a pool ring: counted and woken for at once.
        .finish(host, session, bucket, stats)
    }

    /// Whether a record of at most `max_body` body bytes fits this
    /// publisher's ring now. `None` as long as nobody can say: the
    /// publisher owns no ring yet, or has not published on it in this
    /// session; the first publish sees to both.
    ///
    /// It publishes and counts nothing, moves neither the ring nor the
    /// session and wakes nobody. Like an offer it takes over how far the
    /// runner has read. Only this publisher writes to its ring and the
    /// runner only makes room, so a yes holds until the publisher's next
    /// publish, if the session is still the same then.
    ///
    /// For a caller that would rather wait than lose a record, such as a
    /// replay of a recording. The validator's own hooks never wait and do
    /// not call it.
    pub fn has_room(&mut self, max_body: usize) -> Option<bool> {
        let session = self.session.as_deref()?;
        let producer = &mut self.publisher.ring.as_mut()?.ring.producer;
        if producer.state().generation() != session.generation {
            return None;
        }
        let tail = session.tail(producer.ring_id())?;
        let Some(max_len) = record_len(max_body) else {
            return Some(false);
        };
        producer.has_room(tail, max_len).ok()
    }
}

impl Drop for Tap<'_> {
    fn drop(&mut self) {
        self.publisher
            .charge(self.start_ns, self.session.as_deref(), self.entry);
    }
}

/// Result of the post-store publication of a standalone store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StandaloneOutcome {
    /// The lock was taken; `first_seq` is the first `commit_seq` of the
    /// block reserved for the matching accounts.
    Locked { first_seq: u64 },
    /// The lock stayed busy for the whole budget: nothing was written and
    /// the matching accounts were counted as contention losses.
    Contended,
    /// The session was replaced or detached meanwhile: nothing was written.
    Stale,
}

/// One standalone store (design 19): the session and the filter pinned
/// before the store and held across it, whether or not anything matches.
/// The store never runs inside a mev lock; [`Standalone::publish`] tries
/// ring 2's lock after it.
pub struct Standalone<'p> {
    publisher: &'p mut Publisher,
    /// Before `session`: dropped first, as in [`Tap`].
    filter: Guard<Arc<Filter>>,
    session: Guard<Option<Arc<Session>>>,
    /// Set until the matching phase has been charged.
    matching_from_ns: Option<u64>,
    /// The host epoch at the entry of the matching phase.
    entry: Entry,
}

impl<'p> Standalone<'p> {
    /// The filter the store is matched under.
    pub fn filter(&self) -> &Filter {
        &self.filter
    }

    pub fn generation(&self) -> u64 {
        self.session
            .as_deref()
            .map_or(0, |session| session.generation)
    }

    pub fn limits(&self) -> &Limits {
        self.publisher.host.limits()
    }

    /// Ends the matching phase: its time is charged to the thread. Call it
    /// before the store, so the store's time is not. A `Standalone` dropped
    /// without it is charged then.
    pub fn end_matching(&mut self) {
        if let Some(start_ns) = self.matching_from_ns.take() {
            self.publisher
                .charge(start_ns, self.session.as_deref(), self.entry);
        }
    }

    /// After the store: tries ring 2's lock for at most 100 µs. On success it
    /// reserves `matching` consecutive `commit_seq` values under the lock
    /// and calls `publish` with a batch to publish the matching accounts in
    /// order; the lock is released when `publish` returns. On failure
    /// nothing is written and `matching` contention losses are counted.
    ///
    /// The same as [`Self::after_store`] followed at once by
    /// [`PostStore::publish`]: the retry budget and the tap time charged
    /// both start here.
    pub fn publish<F>(self, matching: u64, publish: F) -> StandaloneOutcome
    where
        F: FnOnce(&mut StandaloneBatch<'_>),
    {
        self.after_store().publish(matching, publish)
    }

    /// Call it when the store has returned, before anything is prepared
    /// for publication. Ends the matching phase if it is still open and
    /// takes the one clock sample the rest of the tap is measured from:
    /// what the caller prepares outside ring 2's lock, the tries for the
    /// lock and the publication are charged together, once, when the
    /// handle goes: at the end of [`PostStore::publish`], or unpublished.
    pub fn after_store(mut self) -> PostStore<'p> {
        self.end_matching();
        // The post-store interval's own entry: the store is in neither.
        let start_ns = monotonic_ns();
        let entry = self.publisher.entry();
        PostStore {
            start_ns,
            entry,
            standalone: self,
        }
    }

    /// The tap from `start_ns` on, but for its charge: the lock and the
    /// batch.
    fn publish_from<F>(&mut self, start_ns: u64, matching: u64, publish: F) -> StandaloneOutcome
    where
        F: FnOnce(&mut StandaloneBatch<'_>),
    {
        let Self {
            publisher,
            session,
            filter,
            ..
        } = self;
        let Some(session) = session.as_deref() else {
            return StandaloneOutcome::Stale;
        };
        let Publisher {
            host, bucket, stat, ..
        } = &mut **publisher;
        let host: &Host = host;
        let filter: &Filter = filter;
        post_store(
            host,
            session,
            filter,
            bucket,
            stat_index(stat),
            start_ns,
            matching,
            publish,
        )
    }
}

/// A matching phase still open is charged here, before the fields, and with
/// them the pin, are dropped (design 25.6). A no-op after
/// [`Standalone::end_matching`].
impl Drop for Standalone<'_> {
    fn drop(&mut self) {
        self.end_matching();
    }
}

/// A standalone store after the store itself (design 19, 25.1): the tap
/// time that follows it, measured from one sample taken by
/// [`Standalone::after_store`]. The caller may prepare a record here,
/// outside ring 2's lock, with the session and the filter still pinned;
/// that time is tap time and counts against the 100 µs the lock is tried
/// for, which run from the same sample. It is charged exactly once, when
/// the handle is dropped, published or not.
pub struct PostStore<'p> {
    standalone: Standalone<'p>,
    start_ns: u64,
    /// The host epoch when this interval began, after the store.
    entry: Entry,
}

impl PostStore<'_> {
    /// The filter the store was matched under.
    pub fn filter(&self) -> &Filter {
        self.standalone.filter()
    }

    /// Largest record body ring 2 carries.
    pub fn max_body(&self) -> usize {
        self.standalone.publisher.host.max_feed_body()
    }

    /// Counts this store as one with more matching accounts than the caller
    /// keeps positions of, which it will therefore scan under ring 2's lock
    /// (design 25.5): `ring2_match_index_overflow_stores`. Call it once,
    /// before [`Self::publish`], so that the store is counted whether the
    /// lock is then won, missed or the session is stale.
    pub fn note_match_index_overflow(&self) {
        self.standalone
            .publisher
            .host
            .stats
            .ring2_match_index_overflow_stores
            .fetch_add(1, Relaxed);
    }

    /// As [`Standalone::publish`], with the retry budget and the charge
    /// running from [`Standalone::after_store`]. The `publish_ns` of the
    /// batch is unchanged: the sample taken just before the try that won
    /// the lock.
    pub fn publish<F>(mut self, matching: u64, publish: F) -> StandaloneOutcome
    where
        F: FnOnce(&mut StandaloneBatch<'_>),
    {
        let start_ns = self.start_ns;
        // Charged when `self` is dropped, before this returns.
        self.standalone.publish_from(start_ns, matching, publish)
    }
}

impl Drop for PostStore<'_> {
    fn drop(&mut self) {
        let Standalone {
            publisher, session, ..
        } = &mut self.standalone;
        publisher.charge(self.start_ns, session.as_deref(), self.entry);
    }
}

#[allow(clippy::too_many_arguments)]
fn post_store<F>(
    host: &Host,
    session: &Session,
    filter: &Filter,
    bucket: &mut TokenBucket,
    stat: usize,
    start_ns: u64,
    matching: u64,
    publish: F,
) -> StandaloneOutcome
where
    F: FnOnce(&mut StandaloneBatch<'_>),
{
    let stats = host.stats.slot(stat);
    if matching == 0 {
        // Nothing to publish: ring 2's lock is not tried.
        return StandaloneOutcome::Locked {
            first_seq: host.seq_watermark(),
        };
    }
    let current = host
        .session
        .load()
        .as_deref()
        .is_some_and(|live| live.generation == session.generation);
    // Not a new admission, but nothing is published past a closed gate.
    if !current || !host.is_active() {
        StatSlot::add(&stats.stale, matching);
        return StandaloneOutcome::Stale;
    }
    // The pinned session's tail of ring 2, the same for every record of the
    // batch: looked up once, before the lock. Without one each record is a
    // quiet failure, as before, and the sequences are still reserved.
    let tail = session.tail(RING_STANDALONE_STORES);
    let Some(mut held) = try_lock_ring(&host.standalone_ring, start_ns, VALIDATOR_LOCK_BUDGET_NS)
    else {
        host.stats
            .ring2_try_lock_misses
            .fetch_add(matching, Relaxed);
        host.stats.events_contention.fetch_add(matching, Relaxed);
        return StandaloneOutcome::Contended;
    };
    // The sample taken just before the try that won the lock: no clock is
    // read under it (design 25.1).
    let publish_ns = held.before_ns;
    // Under the lock, so that ring order is `commit_seq` order (design 19).
    let first_seq = host.reserve_seq(matching);
    let mut batch = StandaloneBatch {
        host,
        tail,
        filter,
        producer: &mut held.ring,
        first_seq,
        reserved: matching,
        publish_ns,
        wake: false,
        tally: Tally::default(),
        truncated: AtomicU64::new(0),
    };
    publish(&mut batch);
    let StandaloneBatch {
        wake,
        tally,
        truncated,
        ..
    } = batch;
    // The lock goes and the hold is sampled; then the batch is counted,
    // once; then one wake step for the whole batch, for the session pinned
    // before the store, whatever its last record came to.
    held.release(&host.stats.ring2_validator_hold);
    tally.apply(host, stats);
    let truncated = truncated.into_inner();
    if truncated > 0 {
        StatSlot::add(&stats.truncated, truncated);
    }
    if wake {
        host.wake_after(session, bucket, publish_ns, stats);
    }
    StandaloneOutcome::Locked { first_seq }
}

/// Ring 2 while its lock is held for one standalone store. Nothing here
/// reads the clock, wakes, can enter the kernel or writes a counter of the
/// validator (design 25.1); `fill` must not either. What the records come
/// to is kept in the batch and counted after the lock is released.
pub struct StandaloneBatch<'a> {
    host: &'a Host,
    /// The pinned session's tail of ring 2, if it has one.
    tail: Option<&'a SessionRingTail>,
    filter: &'a Filter,
    producer: &'a mut RingProducer,
    first_seq: u64,
    reserved: u64,
    /// The `publish_ns` of every record of the batch.
    publish_ns: u64,
    /// A record of the batch owes the wake step.
    wake: bool,
    /// What the batch adds to the counters once the lock is released.
    tally: Tally,
    /// Records noted as truncated, counted with the tally. Local to the
    /// batch and never a counter of the host: atomic only so that the note
    /// takes a shared reference and the batch stays `Send + Sync`.
    truncated: AtomicU64,
}

impl<'a> StandaloneBatch<'a> {
    /// The filter the store was matched under (the one pinned before it).
    /// Not tied to the borrow of the batch, so records can be published
    /// while it is in use.
    pub fn filter(&self) -> &'a Filter {
        self.filter
    }
}

impl StandaloneBatch<'_> {
    /// Largest record body ring 2 carries.
    pub fn max_body(&self) -> usize {
        self.host.max_feed_body()
    }

    /// The first `commit_seq` of the block reserved for this store, known
    /// before any record is encoded: matching account `i` (in store order)
    /// carries `first_seq() + i` (design 5.6). Each number of the block is
    /// owed one offer of at most [`Self::max_body`], as for
    /// [`Tap::reserve_seq`].
    pub fn first_seq(&self) -> u64 {
        self.first_seq
    }

    /// Number of `commit_seq` values reserved (the matching count).
    pub fn reserved(&self) -> u64 {
        self.reserved
    }

    /// Publishes one record of at most `max_body` body bytes. A full ring
    /// drops this record only.
    ///
    /// `fill` runs only after the ring accepted the offer. It receives the
    /// reservation and `publish_ns` and appends the body straight into the
    /// ring, front to back. The record is the header plus what was
    /// appended, padded to 16 with zero bytes, and is counted at that
    /// length; bytes that are not appended are not published.
    ///
    /// `publish_ns` is the same for every record of the batch: the clock
    /// sample taken just before the lock was won. The wake step a record
    /// owes (published, ring full, or lost after its offer) runs once for
    /// the batch, after the lock is released.
    ///
    /// If `fill` fails the reservation is dropped, whatever it appended,
    /// and the record is lost: nothing is published, the ring counts one
    /// drop and uses one sequence, and the wake step is owed. A value the wire
    /// refuses (any [`DirectError::Wire`] but `NoSpace`) is
    /// [`Publish::Cancelled`]. A body longer than `max_body` is
    /// [`Publish::Failed`], whether the reservation refused it
    /// (`DirectError::Ring(ProducerError::BadLength)`), `fill` reported
    /// `DirectError::Wire(WireError::NoSpace)`, or the reservation's
    /// 16-byte rounding took it; so are any other ring error and a failed
    /// commit.
    pub fn publish<F>(&mut self, kind: u16, max_body: usize, fill: F) -> Publish
    where
        F: FnOnce(&mut FeedReservation<'_>, u64) -> Result<(), DirectError>,
    {
        let Offered {
            outcome,
            counted,
            wake,
            ..
        } = publish_record(
            self.tail,
            self.producer,
            kind,
            max_body,
            self.publish_ns,
            |reservation, publish_ns| fill(reservation, publish_ns).map_err(FillError::from),
        );
        self.tally.note(counted);
        self.wake |= wake;
        outcome
    }

    /// Counts a record published with a truncation flag (with the rest of
    /// the batch, after the lock).
    pub fn note_truncated(&self) {
        self.truncated.fetch_add(1, Relaxed);
    }
}

// The windowed `TX_COMMIT` tap (design 26.5, section 4.5): the validator's
// route on a host with service windows.
mod tx_commit;
#[cfg(feature = "dev-context-only-utils")]
pub use tx_commit::TxWindowCharge;
pub use tx_commit::{TxTap, TxWindowCheckpoint, TxWindowTransition};
