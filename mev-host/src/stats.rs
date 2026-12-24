//! Validator-private counters. Publishing threads count into their own
//! 128-byte slot so the hot path never shares a line; the `mevStatus` thread
//! sums the slots for metrics and reads per-slot tap time for the per-slot
//! metrics. Publishers that found no free slot count into one shared slot,
//! whose tap time is therefore their aggregate; the tap-share budget is not
//! read from slots at all but kept by each publisher (see [`crate::quota`]).
//!
//! Slot handoff and the exclusive writer (design 26.4). A slot's cumulative
//! counters have one writer at a time, the publisher holding its
//! `SlotClaim`; `mevStatus` only loads them, apart from `max_window_tap_ns`,
//! which it swaps to 0. A claim is won with `Acquire` and given up with
//! `Release`, so everything the previous holder stored happens before the
//! next holder's first load, and a `SlotWriter` may update a counter of a
//! slot it holds with a relaxed load, a wrapping add and a relaxed store
//! instead of a `fetch_add`. Nothing else qualifies: the shared overflow
//! slot (several writers) and `max_window_tap_ns` (two) stay
//! read-modify-write.

use {
    crate::{
        config::HostError,
        detach::{BudgetCause, End},
    },
    std::sync::atomic::{
        AtomicBool, AtomicU64,
        Ordering::{self, Acquire, Relaxed, Release},
    },
};

/// Ordering of the compare-exchange that wins an owned slot: see the
/// module docs.
const CLAIM: Ordering = Ordering::Acquire;
/// Ordering of the store that gives an owned slot up.
const RELINQUISH: Ordering = Ordering::Release;

/// Attached commit calls whose transaction slice was longer than the
/// one-pass plan's capacity and that took the staged path instead (design
/// 26.4). One count for the whole OS process: not per [`Stats`] or `Host`,
/// so a host installed after another one continues it. Never reset or set;
/// only `Stats::count_tx_commit_plan_fallback` adds to it: a call on a host
/// with the stock budget, which always takes the staged path, is not one.
static TX_COMMIT_PLAN_FALLBACK_CALLS: AtomicU64 = AtomicU64::new(0);

/// Index used by publishers that found no free slot.
pub(crate) const SHARED_SLOT: usize = usize::MAX;
/// `detaches` index of a session the peer closed without a Goodbye.
pub(crate) const DETACH_DISCONNECT: usize = 0;
/// `detaches` index of a Goodbye.
pub(crate) const DETACH_GOODBYE: usize = 7;
/// `detaches` index of a budget end.
const DETACH_BUDGET: usize = 5;

#[repr(align(128))]
#[derive(Default)]
pub(crate) struct StatSlot {
    in_use: AtomicBool,
    pub taps: AtomicU64,
    pub tap_ns: AtomicU64,
    pub published: AtomicU64,
    pub bytes: AtomicU64,
    pub filtered: AtomicU64,
    pub truncated: AtomicU64,
    /// Forced 160-byte `TX_COMMIT` floor summaries (design 21.3).
    pub floor_summaries: AtomicU64,
    /// `TX_COMMIT` bytes charged to commit-call caps: the 16-rounded
    /// record length of every published record, no ring `PAD`.
    pub call_bytes: AtomicU64,
    pub dropped_ring_full: AtomicU64,
    pub stale: AtomicU64,
    pub wakes: AtomicU64,
    pub wakes_deferred: AtomicU64,
    pub max_record: AtomicU64,
    /// Largest tap time, in ns, one publisher of this slot spent in one
    /// tap-share window, since `mevStatus` last took it. Each publisher's
    /// own window spend (see [`crate::quota`]): publishers sharing the
    /// overflow slot are never summed here.
    pub max_window_tap_ns: AtomicU64,
    /// Publishers that have taken this slot so far (owned slots only;
    /// counted once per claim, never on the tap path). Lets the per-slot
    /// metrics say whether a period's time was one thread's or several
    /// successive occupants'.
    pub claims: AtomicU64,
}

// Still one 128-byte line per slot.
const _: () = assert!(std::mem::size_of::<StatSlot>() == 128);

impl StatSlot {
    pub fn add(counter: &AtomicU64, value: u64) {
        counter.fetch_add(value, Relaxed);
    }

    /// `records` records were published, of `bytes` bytes together (header
    /// included, rounded) and of at most `max_len` each. The same
    /// definition on every ring; one record is `(1, len, len)`.
    pub fn count_published(&self, records: u64, bytes: u64, max_len: u64) {
        Self::add(&self.published, records);
        Self::add(&self.bytes, bytes);
        if max_len > self.max_record.load(Relaxed) {
            self.max_record.fetch_max(max_len, Relaxed);
        }
    }
}

/// How the `TX_COMMIT` tap counts into its statistics slot (design 26.4).
/// Every implementation counts the same events into the same counters with
/// the same values; they differ only in the instructions of an update.
pub(crate) trait Accounting {
    /// The slot counted into, for what stays read-modify-write whoever
    /// counts (`max_window_tap_ns`, the wake counters).
    fn slot(&self) -> &StatSlot;

    /// Adds `value` to the counter `counter` picks in this slot.
    fn add(&self, counter: impl FnOnce(&StatSlot) -> &AtomicU64, value: u64);

    /// One published record of `len` bytes: [`StatSlot::count_published`]
    /// of `(1, len, len)`.
    fn count_published(&self, len: u64);
}

/// Every update a `fetch_add`, correct for any number of writers: what
/// the target's own paths do, instruction for instruction. The reference
/// the tests hold [`SlotWriter`] to; no production path uses it.
#[cfg(test)]
pub(crate) struct SharedCount<'a>(pub &'a StatSlot);

#[cfg(test)]
impl Accounting for SharedCount<'_> {
    #[inline(always)]
    fn slot(&self) -> &StatSlot {
        self.0
    }

    #[inline(always)]
    fn add(&self, counter: impl FnOnce(&StatSlot) -> &AtomicU64, value: u64) {
        StatSlot::add(counter(self.0), value);
    }

    #[inline(always)]
    fn count_published(&self, len: u64) {
        self.0.count_published(1, len, len);
    }
}

/// One publisher's hold on a statistics slot: an owned slot of the
/// [`Stats`] that issued it, or the shared overflow slot. Made only by
/// [`Stats::claim_slot`] and ended by [`Stats::release_slot`]; neither
/// copied nor cloned, so one live claim names an owned slot at a time, and
/// its fields are private to this module.
#[derive(Debug)]
pub(crate) struct SlotClaim {
    index: usize,
    /// Address of the issuing [`Stats`] (stable: it lives in the host,
    /// which the holding publisher keeps alive).
    issuer: usize,
}

impl SlotClaim {
    /// The slot index, [`SHARED_SLOT`] for the overflow slot and after the
    /// claim was released.
    #[inline(always)]
    pub(crate) fn index(&self) -> usize {
        self.index
    }
}

/// The counters of the slot a live [`SlotClaim`] holds, borrowed for no
/// longer than the exclusive borrow of that claim (design 26.4).
///
/// For an owned slot of the issuing [`Stats`] the holder is the only writer
/// of the cumulative counters, so an update is a relaxed load, a wrapping
/// add and a relaxed store; observers load. For anything else (the overflow
/// slot, a released claim, a claim of another `Stats`) it counts exactly as
/// the target's own paths: every update a `fetch_add`. Not `Sync`: one
/// thread updates through it.
pub(crate) struct SlotWriter<'a> {
    slot: &'a StatSlot,
    exclusive: bool,
    _claim: std::marker::PhantomData<(&'a mut SlotClaim, std::cell::Cell<()>)>,
}

impl SlotWriter<'_> {
    /// Whether updates are single-writer stores (an owned slot).
    pub(crate) fn is_exclusive(&self) -> bool {
        self.exclusive
    }
}

impl Accounting for SlotWriter<'_> {
    #[inline(always)]
    fn slot(&self) -> &StatSlot {
        self.slot
    }

    #[inline(always)]
    fn add(&self, counter: impl FnOnce(&StatSlot) -> &AtomicU64, value: u64) {
        let counter = counter(self.slot);
        if self.exclusive {
            counter.store(counter.load(Relaxed).wrapping_add(value), Relaxed);
        } else {
            counter.fetch_add(value, Relaxed);
        }
    }

    #[inline(always)]
    fn count_published(&self, len: u64) {
        self.add(|slot| &slot.published, 1);
        self.add(|slot| &slot.bytes, len);
        if len > self.slot.max_record.load(Relaxed) {
            if self.exclusive {
                self.slot.max_record.store(len, Relaxed);
            } else {
                self.slot.max_record.fetch_max(len, Relaxed);
            }
        }
    }
}

/// A hold longer than this is counted (strictly; design 25.2).
pub(crate) const HOLD_OVER_NS: u64 = 1_000;

/// How long one kind of holder kept one ring's lock (design 25.2). An
/// estimate from above: each hold runs from the clock sample taken just
/// before the try that won the lock to the first sample after its release,
/// so it includes the instructions around both and any preemption between
/// them, and excludes the tries that failed and the wake step.
#[derive(Default)]
pub(crate) struct HoldStats {
    /// Largest hold since `mevStatus` last took it.
    interval_max_ns: AtomicU64,
    /// Largest hold so far.
    max_ns: AtomicU64,
    /// Holds longer than [`HOLD_OVER_NS`] so far.
    over_1us: AtomicU64,
    /// Holds so far, the denominator of `over_1us` (design 25.4): every
    /// acquisition, whatever the clock read and whatever was published.
    count: AtomicU64,
}

impl HoldStats {
    /// One hold from `before_ns` to `after_ns`, recorded after the lock
    /// was released. It is always counted; with a failed (zero) or
    /// retrograde reading it has no duration, so it is in neither maximum
    /// nor in `over_1us`.
    pub fn record(&self, before_ns: u64, after_ns: u64) {
        // One shared write per hold, outside the lock, on paths that run a
        // few times per slot. Counted before `over_1us`, which is read
        // first (`Stats::totals`).
        self.count.fetch_add(1, Relaxed);
        if before_ns == 0 || after_ns == 0 {
            return;
        }
        let Some(held_ns) = after_ns.checked_sub(before_ns) else {
            return;
        };
        // The maxima are written only by a new maximum.
        for max in [&self.interval_max_ns, &self.max_ns] {
            if held_ns > max.load(Relaxed) {
                max.fetch_max(held_ns, Relaxed);
            }
        }
        if held_ns > HOLD_OVER_NS {
            self.over_1us.fetch_add(1, Relaxed);
        }
    }

    /// Takes the largest hold since the last call. A hold recorded
    /// meanwhile is in this interval or the next, and in [`Self::max_ns`]
    /// either way.
    pub fn take_interval_max_ns(&self) -> u64 {
        self.interval_max_ns.swap(0, Relaxed)
    }

    pub fn max_ns(&self) -> u64 {
        self.max_ns.load(Relaxed)
    }

    pub fn over_1us(&self) -> u64 {
        self.over_1us.load(Relaxed)
    }

    pub fn count(&self) -> u64 {
        self.count.load(Relaxed)
    }
}

/// One value per ring lock and holder kind, in the order ring 2 by a
/// validator thread, ring 2 by a mev service thread, ring 3 by a validator
/// thread, ring 3 by a mev service thread.
pub(crate) type PerHolder = [u64; 4];

pub(crate) struct Stats {
    slots: Vec<StatSlot>,
    shared: StatSlot,
    pub dropped_no_ring: AtomicU64,
    pub events_contention: AtomicU64,
    /// Matching accounts not published because ring 2's lock was not won
    /// (design 25.2). Also in `events_contention`, which a hook refused
    /// for re-entry adds to as well.
    pub ring2_try_lock_misses: AtomicU64,
    /// Events not published because ring 3's lock was not won.
    pub ring3_try_lock_misses: AtomicU64,
    /// Standalone stores with more matching accounts than the caller keeps
    /// positions of (design 25.5). Stores, not accounts.
    pub ring2_match_index_overflow_stores: AtomicU64,
    pub ring2_validator_hold: HoldStats,
    /// No service thread takes ring 2's lock: always zero.
    pub ring2_service_hold: HoldStats,
    pub ring3_validator_hold: HoldStats,
    pub ring3_service_hold: HoldStats,
    /// Records lost after an accepted offer because `fill` declined
    /// (design 26.2). Each is also a ring loss on the wire.
    pub post_offer_cancelled: AtomicU64,
    /// As above, for an over-long body, a ring store error or a failed
    /// commit.
    pub post_offer_failed: AtomicU64,
    pub deferred_wakes_served: AtomicU64,
    pub attaches: AtomicU64,
    pub rejects: AtomicU64,
    /// Ends by reason, but budget ones, which are counted by cause below
    /// only: their total is the sum ([`Stats::totals`]).
    detaches: [AtomicU64; 8],
    /// Added to with `Release` after the share below is stored, and read
    /// with `Acquire` before it: whoever sees an end counted sees its share,
    /// or a later one's.
    detach_budget_tap_share: AtomicU64,
    detach_budget_wake_limits: AtomicU64,
    detach_budget_subscription_keys: AtomicU64,
    /// The measured share of the last end counted above, in ppm.
    last_tap_share_detach_ppm: AtomicU64,
    /// Read after the next one, which is added to later: never fewer.
    tap_share_suspicions: AtomicU64,
    tap_share_confirmed: AtomicU64,
    pub subscriptions: AtomicU64,
    /// Deshredded transactions skipped without truncation because their wire
    /// record exceeded the effective `--mev-max-record-bytes` budget.
    pub deshred_oversize: AtomicU64,
}

/// Sums of the feed counters since validator start (design 8, `mev-feed`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeedTotals {
    pub taps: u64,
    pub tap_ns: u64,
    pub published: u64,
    pub bytes: u64,
    pub filtered: u64,
    pub truncated: u64,
    /// Forced `TX_COMMIT` floor summaries: published with `BODY_OMITTED |
    /// WRITES_TRUNCATED` and no writes because the commit call's byte cap
    /// was exhausted (design 21.3). Also counted in `truncated`.
    pub floor_summaries: u64,
    /// `TX_COMMIT` bytes charged to commit-call caps (rounded record
    /// lengths of published records; ring `PAD` excluded).
    pub call_bytes: u64,
    pub dropped_ring_full: u64,
    pub dropped_no_ring: u64,
    pub events_contention: u64,
    /// Matching accounts lost because ring 2's try-lock missed (design
    /// 25.2), and events lost because ring 3's did. Both are in
    /// `events_contention`; a hook refused for re-entry is only there.
    pub ring2_try_lock_misses: u64,
    pub ring3_try_lock_misses: u64,
    /// Standalone stores with too many matching accounts for their positions
    /// to be noted before ring 2's lock, which were therefore to be scanned
    /// under it (design 25.5): one per store, whether it then published,
    /// missed the lock or was stale.
    pub ring2_match_index_overflow_stores: u64,
    /// Longest hold of the ring's lock by that kind of holder so far, and
    /// its holds strictly above 1 µs. Estimates from above: the samples
    /// straddle the acquisition and the release. No service thread takes
    /// ring 2's lock, so its pair stays zero.
    pub ring2_validator_hold_max_ns: u64,
    pub ring2_validator_hold_over_1us: u64,
    pub ring2_service_hold_max_ns: u64,
    pub ring2_service_hold_over_1us: u64,
    pub ring3_validator_hold_max_ns: u64,
    pub ring3_validator_hold_over_1us: u64,
    pub ring3_service_hold_max_ns: u64,
    pub ring3_service_hold_over_1us: u64,
    /// Holds of the ring's lock by that kind of holder so far (design
    /// 25.4): one per acquisition, a ring 2 batch of several records and a
    /// hold whose clock reading failed included, a missed try not. The
    /// denominator of `hold_over_1us`. Exact once the publishers are
    /// quiet; a hold released while the totals are read can be in one of
    /// the two and not yet in the other.
    pub ring2_validator_hold_count: u64,
    pub ring2_service_hold_count: u64,
    pub ring3_validator_hold_count: u64,
    pub ring3_service_hold_count: u64,
    /// Records lost after their offer was accepted, because `fill`
    /// declined. With `post_offer_failed` and `dropped_ring_full`, the sum
    /// of the rings' wire drop counts.
    pub post_offer_cancelled: u64,
    /// Records lost after their offer was accepted, to an over-long body,
    /// a ring store error or a failed commit.
    pub post_offer_failed: u64,
    /// Publishes discarded because their session had been replaced.
    pub stale: u64,
    pub wakes: u64,
    /// Wakes left to `mevStatus` because the thread's bucket was empty.
    pub wakes_deferred: u64,
    pub deferred_wakes_served: u64,
    pub max_record: u64,
    pub attaches: u64,
    pub rejects: u64,
    /// By reason: index 0 peer disconnect, 1 to 6 the Detach codes, 7
    /// Goodbye.
    pub detaches: [u64; 8],
    /// The budget ends (index 5 of `detaches`) by cause. Always adding up to
    /// it: a publishing thread over its tap share, a wake detector, and a
    /// subscription whose key table could not be built.
    pub detach_budget_tap_share: u64,
    pub detach_budget_wake_limits: u64,
    pub detach_budget_subscription_keys: u64,
    /// A value, not a sum: the share, in ppm, that ended the last session
    /// ended for a tap share, the one its log line gives (design 26.5.2),
    /// on a host with service windows from exactly timed ones.
    /// Kept when other sessions attach and end; 0 before the first, while
    /// `detach_budget_tap_share` is 0 (a share can round down to 0 too). A
    /// crossing that ended no session is not here. An end counted while the
    /// totals are read can have its share here before it is in the count.
    pub last_tap_share_detach_ppm: u64,
    /// Times the sampled estimate of a live session was over the tap-share
    /// limit, so that its calls were put under exact timing (design 26.5.3),
    /// and how many of those checks found it over the limit too and asked for
    /// its end. Both 0 on a stock host, which times every call. A confirmed
    /// session can still end for another reason first, so this is not
    /// `detach_budget_tap_share`.
    pub tap_share_suspicions: u64,
    pub tap_share_confirmed: u64,
    pub subscriptions: u64,
    /// Attached commit calls of more than 256 transactions that took the
    /// staged `TX_COMMIT` path instead of the one-pass plan (design 26.4),
    /// since the process started: one process-wide count, carried across
    /// host replacement, never reset. Counted once per call, whatever the
    /// filter selected; 0 where the one-pass path is not built.
    pub tx_commit_plan_fallback_calls: u64,
    /// Deshredded transactions skipped without truncation because their wire
    /// record exceeded `--mev-max-record-bytes`.
    pub deshred_oversize: u64,
}

impl Stats {
    pub fn new(slots: usize) -> Result<Self, HostError> {
        let mut table = Vec::new();
        table
            .try_reserve_exact(slots)
            .map_err(|_| HostError::Alloc)?;
        table.resize_with(slots, StatSlot::default);
        Ok(Self {
            slots: table,
            shared: StatSlot::default(),
            dropped_no_ring: AtomicU64::new(0),
            events_contention: AtomicU64::new(0),
            ring2_try_lock_misses: AtomicU64::new(0),
            ring3_try_lock_misses: AtomicU64::new(0),
            ring2_match_index_overflow_stores: AtomicU64::new(0),
            ring2_validator_hold: HoldStats::default(),
            ring2_service_hold: HoldStats::default(),
            ring3_validator_hold: HoldStats::default(),
            ring3_service_hold: HoldStats::default(),
            post_offer_cancelled: AtomicU64::new(0),
            post_offer_failed: AtomicU64::new(0),
            deferred_wakes_served: AtomicU64::new(0),
            attaches: AtomicU64::new(0),
            rejects: AtomicU64::new(0),
            detaches: [const { AtomicU64::new(0) }; 8],
            detach_budget_tap_share: AtomicU64::new(0),
            detach_budget_wake_limits: AtomicU64::new(0),
            detach_budget_subscription_keys: AtomicU64::new(0),
            last_tap_share_detach_ppm: AtomicU64::new(0),
            tap_share_suspicions: AtomicU64::new(0),
            tap_share_confirmed: AtomicU64::new(0),
            subscriptions: AtomicU64::new(0),
            deshred_oversize: AtomicU64::new(0),
        })
    }

    /// A slot for one publishing thread, or [`SHARED_SLOT`].
    pub fn claim(&self) -> usize {
        self.slots
            .iter()
            .position(|slot| {
                let won = slot
                    .in_use
                    .compare_exchange(false, true, CLAIM, Relaxed)
                    .is_ok();
                if won {
                    slot.claims.fetch_add(1, Relaxed);
                }
                won
            })
            .unwrap_or(SHARED_SLOT)
    }

    /// Claims of slot `index` so far; 0 for the shared slot.
    pub fn claims(&self, index: usize) -> u64 {
        self.slots
            .get(index)
            .map_or(0, |slot| slot.claims.load(Relaxed))
    }

    /// Cumulative taps of slot `index` (the shared slot when out of range).
    pub fn taps(&self, index: usize) -> u64 {
        self.slot(index).taps.load(Relaxed)
    }

    pub fn release(&self, index: usize) {
        if let Some(slot) = self.slots.get(index) {
            slot.in_use.store(false, RELINQUISH);
        }
    }

    /// Address of this table: what a [`SlotClaim`] records as its issuer.
    fn address(&self) -> usize {
        std::ptr::from_ref(self).addr()
    }

    /// [`Stats::claim`] as a [`SlotClaim`]: what a publisher holds.
    pub(crate) fn claim_slot(&self) -> SlotClaim {
        SlotClaim {
            index: self.claim(),
            issuer: self.address(),
        }
    }

    /// Gives the slot of `claim` up ([`Stats::release`], with `Release`)
    /// and ends the claim: afterwards it names the overflow slot and no
    /// writer made from it is exclusive. The holder's last counter store
    /// precedes this, so the next holder's `Acquire` claim sees it. A claim
    /// another `Stats` issued is left as it is.
    pub(crate) fn release_slot(&self, claim: &mut SlotClaim) {
        if claim.issuer != self.address() {
            return;
        }
        self.release(claim.index);
        claim.index = SHARED_SLOT;
    }

    /// The writer of the slot `claim` holds, for as long as the claim is
    /// borrowed. Exclusive only for a live claim of an owned slot of this
    /// `Stats`; otherwise it counts into the slot [`Stats::slot`] names for
    /// the claim (the overflow slot for a foreign or released claim) with
    /// read-modify-writes.
    #[inline(always)]
    pub(crate) fn writer<'a>(&'a self, claim: &'a mut SlotClaim) -> SlotWriter<'a> {
        let owned = if claim.issuer == self.address() {
            self.slots.get(claim.index)
        } else {
            None
        };
        SlotWriter {
            slot: owned.unwrap_or(&self.shared),
            exclusive: owned.is_some(),
            _claim: std::marker::PhantomData,
        }
    }

    /// Counts one attached commit call that took the staged path because
    /// its transaction slice was beyond the one-pass plan (design 26.4),
    /// into the process-wide total, whichever `Stats` it is called on.
    pub(crate) fn count_tx_commit_plan_fallback(&self) {
        TX_COMMIT_PLAN_FALLBACK_CALLS.fetch_add(1, Relaxed);
    }

    pub fn slot(&self, index: usize) -> &StatSlot {
        self.slots.get(index).unwrap_or(&self.shared)
    }

    pub fn shared(&self) -> &StatSlot {
        &self.shared
    }

    /// Number of per-thread slots.
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// Cumulative tap time of slot `index` (the shared slot when out of
    /// range).
    pub fn tap_ns(&self, index: usize) -> u64 {
        self.slot(index).tap_ns.load(Relaxed)
    }

    /// Whether slot `index` is held by a publisher now.
    pub fn in_use(&self, index: usize) -> bool {
        self.slots
            .get(index)
            .is_some_and(|slot| slot.in_use.load(Relaxed))
    }

    /// Takes the largest single-publisher window spend recorded in any
    /// slot, the shared one included, since the last call.
    pub fn take_max_window_tap_ns(&self) -> u64 {
        self.slots
            .iter()
            .chain(std::iter::once(&self.shared))
            .map(|slot| slot.max_window_tap_ns.swap(0, Relaxed))
            .max()
            .unwrap_or(0)
    }

    /// Counts one end of a session, once, by whoever ended it. The share of
    /// a tap-share end is kept with it.
    pub(crate) fn count_end(&self, end: End) {
        let counter = match end {
            End::Budget(BudgetCause::TapShare { observed_ppm }) => {
                self.last_tap_share_detach_ppm.store(observed_ppm, Relaxed);
                self.detach_budget_tap_share.fetch_add(1, Release);
                None
            }
            End::Budget(BudgetCause::WakeLimits) => Some(&self.detach_budget_wake_limits),
            End::Budget(BudgetCause::SubscriptionKeys(_)) => {
                Some(&self.detach_budget_subscription_keys)
            }
            end => self.detaches.get(end.index()),
        };
        if let Some(counter) = counter {
            counter.fetch_add(1, Relaxed);
        }
    }

    /// See [`FeedTotals::tap_share_suspicions`].
    pub(crate) fn count_tap_share_suspicion(&self) {
        self.tap_share_suspicions.fetch_add(1, Relaxed);
    }

    /// See [`FeedTotals::tap_share_confirmed`]. `Release`: whoever reads
    /// this one counted reads its suspicion counted.
    pub(crate) fn count_tap_share_confirmed(&self) {
        self.tap_share_confirmed.fetch_add(1, Release);
    }

    fn holds(&self) -> [&HoldStats; 4] {
        [
            &self.ring2_validator_hold,
            &self.ring2_service_hold,
            &self.ring3_validator_hold,
            &self.ring3_service_hold,
        ]
    }

    /// Takes the largest hold of each lock by each holder kind since the
    /// last call (`mevStatus` only).
    pub fn take_hold_interval_max_ns(&self) -> PerHolder {
        self.holds().map(HoldStats::take_interval_max_ns)
    }

    pub fn totals(&self) -> FeedTotals {
        // Each `over_1us` is read before its `count`, the order opposite
        // to the writes, and so is the tap-share count before its share.
        let detach_budget_tap_share = self.detach_budget_tap_share.load(Acquire);
        let last_tap_share_detach_ppm = self.last_tap_share_detach_ppm.load(Relaxed);
        let tap_share_confirmed = self.tap_share_confirmed.load(Acquire);
        let mut totals = FeedTotals {
            dropped_no_ring: self.dropped_no_ring.load(Relaxed),
            events_contention: self.events_contention.load(Relaxed),
            ring2_try_lock_misses: self.ring2_try_lock_misses.load(Relaxed),
            ring3_try_lock_misses: self.ring3_try_lock_misses.load(Relaxed),
            ring2_match_index_overflow_stores: self.ring2_match_index_overflow_stores.load(Relaxed),
            ring2_validator_hold_max_ns: self.ring2_validator_hold.max_ns(),
            ring2_validator_hold_over_1us: self.ring2_validator_hold.over_1us(),
            ring2_service_hold_max_ns: self.ring2_service_hold.max_ns(),
            ring2_service_hold_over_1us: self.ring2_service_hold.over_1us(),
            ring3_validator_hold_max_ns: self.ring3_validator_hold.max_ns(),
            ring3_validator_hold_over_1us: self.ring3_validator_hold.over_1us(),
            ring3_service_hold_max_ns: self.ring3_service_hold.max_ns(),
            ring3_service_hold_over_1us: self.ring3_service_hold.over_1us(),
            ring2_validator_hold_count: self.ring2_validator_hold.count(),
            ring2_service_hold_count: self.ring2_service_hold.count(),
            ring3_validator_hold_count: self.ring3_validator_hold.count(),
            ring3_service_hold_count: self.ring3_service_hold.count(),
            post_offer_cancelled: self.post_offer_cancelled.load(Relaxed),
            post_offer_failed: self.post_offer_failed.load(Relaxed),
            deferred_wakes_served: self.deferred_wakes_served.load(Relaxed),
            attaches: self.attaches.load(Relaxed),
            rejects: self.rejects.load(Relaxed),
            detach_budget_tap_share,
            detach_budget_wake_limits: self.detach_budget_wake_limits.load(Relaxed),
            detach_budget_subscription_keys: self.detach_budget_subscription_keys.load(Relaxed),
            last_tap_share_detach_ppm,
            tap_share_suspicions: self.tap_share_suspicions.load(Relaxed),
            tap_share_confirmed,
            subscriptions: self.subscriptions.load(Relaxed),
            tx_commit_plan_fallback_calls: TX_COMMIT_PLAN_FALLBACK_CALLS.load(Relaxed),
            deshred_oversize: self.deshred_oversize.load(Relaxed),
            ..FeedTotals::default()
        };
        for (out, counter) in totals.detaches.iter_mut().zip(&self.detaches) {
            *out = counter.load(Relaxed);
        }
        // Of the causes as read above, so that they always add up to it.
        totals.detaches[DETACH_BUDGET] = totals
            .detach_budget_tap_share
            .saturating_add(totals.detach_budget_wake_limits)
            .saturating_add(totals.detach_budget_subscription_keys);
        for slot in self.slots.iter().chain(std::iter::once(&self.shared)) {
            let sum = |total: &mut u64, counter: &AtomicU64| {
                *total = total.saturating_add(counter.load(Relaxed));
            };
            sum(&mut totals.taps, &slot.taps);
            sum(&mut totals.tap_ns, &slot.tap_ns);
            sum(&mut totals.published, &slot.published);
            sum(&mut totals.bytes, &slot.bytes);
            sum(&mut totals.filtered, &slot.filtered);
            sum(&mut totals.truncated, &slot.truncated);
            sum(&mut totals.floor_summaries, &slot.floor_summaries);
            sum(&mut totals.call_bytes, &slot.call_bytes);
            sum(&mut totals.dropped_ring_full, &slot.dropped_ring_full);
            sum(&mut totals.stale, &slot.stale);
            sum(&mut totals.wakes, &slot.wakes);
            sum(&mut totals.wakes_deferred, &slot.wakes_deferred);
            totals.max_record = totals.max_record.max(slot.max_record.load(Relaxed));
        }
        totals
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Design 25.2: the count is of holds strictly above 1 µs, the maximum
    /// is kept for the interval and for the lifetime, and taking the
    /// interval's leaves the lifetime's.
    #[test]
    fn a_hold_is_counted_above_one_microsecond_only() {
        let hold = HoldStats::default();
        hold.record(5_000, 5_999);
        hold.record(5_000, 6_000);
        assert_eq!((hold.max_ns(), hold.over_1us()), (1_000, 0));
        hold.record(5_000, 6_001);
        assert_eq!((hold.max_ns(), hold.over_1us()), (1_001, 1));
        hold.record(7_000, 7_010);
        assert_eq!((hold.max_ns(), hold.over_1us()), (1_001, 1));

        assert_eq!(hold.take_interval_max_ns(), 1_001);
        assert_eq!(hold.take_interval_max_ns(), 0);
        hold.record(9_000, 9_400);
        assert_eq!(hold.take_interval_max_ns(), 400);
        assert_eq!((hold.max_ns(), hold.over_1us()), (1_001, 1));
        // Every one of the five is in the denominator, the four at or
        // below the threshold included.
        assert_eq!(hold.count(), 5);
    }

    /// A reading the clock failed on (zero) or that went back gives no
    /// duration, on either side: the hold is counted (design 25.4) and is
    /// in neither maximum nor above the threshold. An empty hold is one of
    /// zero length.
    #[test]
    fn a_failed_or_retrograde_reading_is_counted_without_a_duration() {
        let hold = HoldStats::default();
        let mut count = 0;
        for (before_ns, after_ns) in [(0, 50_000), (50_000, 0), (0, 0), (50_000, 49_999)] {
            hold.record(before_ns, after_ns);
            count += 1;
            assert_eq!(
                (hold.max_ns(), hold.over_1us(), hold.take_interval_max_ns()),
                (0, 0, 0),
                "{before_ns} {after_ns}"
            );
            assert_eq!(hold.count(), count, "{before_ns} {after_ns}");
        }
        hold.record(50_000, 50_000);
        assert_eq!((hold.max_ns(), hold.over_1us(), hold.count()), (0, 0, 5));
        hold.record(1, u64::MAX);
        assert_eq!(
            (hold.max_ns(), hold.over_1us(), hold.count()),
            (u64::MAX - 1, 1, 6)
        );
    }

    /// Each budget cause has its own count and the budget total is their
    /// sum; every other end is counted under its index and under no cause.
    #[test]
    fn budget_ends_are_counted_by_cause_and_add_up() {
        use crate::filter::FilterError;
        let stats = Stats::new(1).unwrap();
        let causes = |totals: &FeedTotals| {
            [
                totals.detach_budget_tap_share,
                totals.detach_budget_wake_limits,
                totals.detach_budget_subscription_keys,
            ]
        };
        for (cause, expected) in [
            (BudgetCause::TapShare { observed_ppm: 9 }, [1, 0, 0]),
            (BudgetCause::WakeLimits, [1, 1, 0]),
            (BudgetCause::SubscriptionKeys(FilterError::Alloc), [1, 1, 1]),
            (
                BudgetCause::SubscriptionKeys(FilterError::ProbeLimit),
                [1, 1, 2],
            ),
        ] {
            stats.count_end(End::Budget(cause));
            let totals = stats.totals();
            assert_eq!(causes(&totals), expected, "{cause:?}");
            let mut detaches = [0; 8];
            detaches[5] = expected.iter().sum();
            assert_eq!(totals.detaches, detaches, "{cause:?}");
        }
        for end in [
            End::Disconnected,
            End::Replaced,
            End::Watchdog,
            End::Protocol,
            End::Administrative,
            End::Shutdown,
            End::Goodbye,
        ] {
            stats.count_end(end);
        }
        let totals = stats.totals();
        assert_eq!(totals.detaches, [1, 1, 1, 1, 1, 4, 1, 1]);
        assert_eq!(causes(&totals), [1, 1, 2]);
    }

    /// The share of the last tap-share end is a value: 0 before the first,
    /// replaced by the next one whether it is larger or smaller, in full,
    /// and left alone by every other end and by an attach.
    #[test]
    fn the_last_tap_share_is_kept_until_the_next_such_end() {
        use crate::filter::FilterError;
        let stats = Stats::new(1).unwrap();
        let seen = || {
            let totals = stats.totals();
            (
                totals.detach_budget_tap_share,
                totals.last_tap_share_detach_ppm,
            )
        };
        let other_ends = || {
            stats.attaches.fetch_add(1, Relaxed);
            for end in [
                End::Budget(BudgetCause::WakeLimits),
                End::Budget(BudgetCause::SubscriptionKeys(FilterError::Alloc)),
                End::Disconnected,
                End::Replaced,
                End::Watchdog,
                End::Protocol,
                End::Administrative,
                End::Shutdown,
                End::Goodbye,
            ] {
                stats.count_end(end);
            }
        };
        assert_eq!(seen(), (0, 0));
        other_ends();
        assert_eq!(seen(), (0, 0));
        for (count, observed_ppm) in (1..).zip([25_000, 20_000, u64::MAX, 0, 31_000]) {
            stats.count_end(End::Budget(BudgetCause::TapShare { observed_ppm }));
            assert_eq!(seen(), (count, observed_ppm));
            other_ends();
            assert_eq!(seen(), (count, observed_ppm));
        }
    }

    /// The totals carry each lock and holder kind under its own name, and
    /// the interval maxima come in the documented order.
    #[test]
    fn the_totals_name_each_lock_and_holder() {
        let stats = Stats::new(1).unwrap();
        stats.ring2_validator_hold.record(10, 2_010);
        stats.ring3_validator_hold.record(10, 3_010);
        stats.ring3_service_hold.record(10, 510);
        stats.ring3_service_hold.record(10, 20);
        stats.ring3_validator_hold.record(0, 20);
        stats.ring2_try_lock_misses.fetch_add(3, Relaxed);
        stats.ring3_try_lock_misses.fetch_add(1, Relaxed);
        let totals = stats.totals();
        assert_eq!(
            (totals.ring2_try_lock_misses, totals.ring3_try_lock_misses),
            (3, 1)
        );
        assert_eq!(
            [
                totals.ring2_validator_hold_max_ns,
                totals.ring2_service_hold_max_ns,
                totals.ring3_validator_hold_max_ns,
                totals.ring3_service_hold_max_ns,
            ],
            [2_000, 0, 3_000, 500]
        );
        assert_eq!(
            [
                totals.ring2_validator_hold_over_1us,
                totals.ring2_service_hold_over_1us,
                totals.ring3_validator_hold_over_1us,
                totals.ring3_service_hold_over_1us,
            ],
            [1, 0, 1, 0]
        );
        // The service on ring 3 twice, a validator thread on ring 3 once
        // more with a failed reading, nobody of the service on ring 2.
        assert_eq!(
            [
                totals.ring2_validator_hold_count,
                totals.ring2_service_hold_count,
                totals.ring3_validator_hold_count,
                totals.ring3_service_hold_count,
            ],
            [1, 0, 2, 2]
        );
        assert_eq!(stats.take_hold_interval_max_ns(), [2_000, 0, 3_000, 500]);
        assert_eq!(stats.take_hold_interval_max_ns(), [0; 4]);
        assert_eq!(stats.totals(), totals, "the lifetime values stay");
    }

    /// The staged-fallback total is one count for the process: every
    /// `Stats`, however new, reads the same value, and an empty
    /// `FeedTotals` holds 0. Nothing in this binary adds to it (the one
    /// test that does has a binary of its own, `tests/fallback_total.rs`),
    /// so whole-`FeedTotals` comparisons here cannot be disturbed.
    #[test]
    fn the_fallback_total_is_one_count_for_the_process() {
        assert_eq!(FeedTotals::default().tx_commit_plan_fallback_calls, 0);
        let first = Stats::new(2).unwrap();
        let before = first.totals().tx_commit_plan_fallback_calls;
        let second = Stats::new(0).unwrap();
        let read = second.totals().tx_commit_plan_fallback_calls;
        let after = first.totals().tx_commit_plan_fallback_calls;
        assert!(before <= read && read <= after, "{before} {read} {after}");
    }

    /// Slot ownership and the exclusive writer (design 26.4).
    #[allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::arithmetic_side_effects
    )]
    mod exclusive {
        use {
            super::*,
            std::{
                sync::{Arc, atomic::Ordering::SeqCst},
                thread,
            },
        };

        /// A claim names its slot until it is released, releases it once,
        /// and can neither release a successor's slot nor a slot of another
        /// table.
        #[test]
        fn a_claim_holds_one_slot_until_it_is_released() {
            let stats = Stats::new(1).unwrap();
            let mut first = stats.claim_slot();
            assert_eq!(first.index(), 0);
            let mut overflow = stats.claim_slot();
            assert_eq!(overflow.index(), SHARED_SLOT);
            stats.release_slot(&mut overflow);
            assert!(stats.in_use(0), "an overflow claim releases nothing");

            stats.release_slot(&mut first);
            assert_eq!(first.index(), SHARED_SLOT);
            assert!(!stats.in_use(0));
            let mut second = stats.claim_slot();
            assert_eq!(second.index(), 0);
            stats.release_slot(&mut first);
            assert!(stats.in_use(0), "a released claim holds nothing");
            assert_eq!(stats.claims(0), 2);

            let other = Stats::new(1).unwrap();
            other.release_slot(&mut second);
            assert_eq!(second.index(), 0, "another table leaves the claim alone");
            assert!(stats.in_use(0));
            stats.release_slot(&mut second);
            assert!(!stats.in_use(0));
        }

        /// The events of a few taps, through any accounting.
        fn count(stats: &impl Accounting) {
            for len in [160u64, 2048, 160, 4096, 16] {
                stats.add(|slot| &slot.taps, 1);
                stats.add(|slot| &slot.tap_ns, 700);
                stats.add(|slot| &slot.filtered, 3);
                stats.add(|slot| &slot.call_bytes, len);
                stats.add(|slot| &slot.truncated, 1);
                stats.add(|slot| &slot.floor_summaries, 1);
                stats.add(|slot| &slot.dropped_ring_full, 2);
                stats.add(|slot| &slot.stale, 1);
                stats.count_published(len);
            }
        }

        /// Exclusive only for a live claim of an owned slot of the issuing
        /// table. An overflow claim, a released claim and a claim of
        /// another table count into the overflow slot, not exclusively.
        #[test]
        fn only_a_live_claim_of_an_owned_slot_is_exclusive() {
            let stats = Stats::new(1).unwrap();
            let other = Stats::new(1).unwrap();
            let mut owned = stats.claim_slot();
            let mut overflow = stats.claim_slot();
            let mut foreign = other.claim_slot();
            assert_eq!((owned.index(), foreign.index()), (0, 0));
            assert!(stats.writer(&mut owned).is_exclusive());
            assert!(!stats.writer(&mut overflow).is_exclusive());
            assert!(!stats.writer(&mut foreign).is_exclusive());

            stats.writer(&mut owned).add(|slot| &slot.filtered, 7);
            stats.writer(&mut overflow).add(|slot| &slot.filtered, 1);
            stats.writer(&mut foreign).add(|slot| &slot.filtered, 3);
            assert_eq!(stats.slot(0).filtered.load(Relaxed), 7);
            assert_eq!(stats.shared().filtered.load(Relaxed), 4);
            assert_eq!(other.totals().filtered, 0);

            stats.release_slot(&mut owned);
            assert!(!stats.writer(&mut owned).is_exclusive());
            stats.writer(&mut owned).add(|slot| &slot.filtered, 2);
            assert_eq!(stats.slot(0).filtered.load(Relaxed), 7);
            assert_eq!(stats.shared().filtered.load(Relaxed), 6);
            assert_eq!(stats.totals().filtered, 13);
        }

        /// The same events give the same totals through `fetch_add`,
        /// through an exclusive writer and through an overflow writer, and
        /// a counter wraps the same way in each.
        #[test]
        fn every_accounting_counts_the_same() {
            let shared = Stats::new(1).unwrap();
            count(&SharedCount(shared.slot(0)));

            let owned = Stats::new(1).unwrap();
            let mut claim = owned.claim_slot();
            let writer = owned.writer(&mut claim);
            assert!(writer.is_exclusive());
            count(&writer);

            let overflow = Stats::new(0).unwrap();
            let mut claim = overflow.claim_slot();
            let writer = overflow.writer(&mut claim);
            assert!(!writer.is_exclusive());
            count(&writer);

            let want = shared.totals();
            assert_eq!(
                (want.taps, want.tap_ns, want.published, want.bytes),
                (5, 3_500, 5, 6_480)
            );
            assert_eq!(want.max_record, 4096);
            assert_eq!(owned.totals(), want);
            assert_eq!(overflow.totals(), want);

            let wraps = |stats: &dyn Fn(u64)| {
                stats(u64::MAX);
                stats(2);
            };
            let slot = Stats::new(1).unwrap();
            let mut claim = slot.claim_slot();
            let writer = slot.writer(&mut claim);
            wraps(&|value| writer.add(|slot| &slot.bytes, value));
            wraps(&|value| SharedCount(slot.shared()).add(|slot| &slot.bytes, value));
            assert_eq!(slot.slot(0).bytes.load(Relaxed), 1);
            assert_eq!(slot.shared().bytes.load(Relaxed), 1);
        }

        /// One slot handed from thread to thread: each holder continues
        /// from the cumulative values its predecessor stored, and the
        /// totals are exact.
        #[test]
        fn successive_holders_of_one_slot_lose_nothing() {
            const HOLDERS: u64 = 64;
            const ADDS: u64 = 20_000;
            let stats = Arc::new(Stats::new(1).unwrap());
            for holder in 0..HOLDERS {
                let stats = Arc::clone(&stats);
                thread::spawn(move || {
                    let mut claim = stats.claim_slot();
                    assert_eq!(claim.index(), 0);
                    {
                        let writer = stats.writer(&mut claim);
                        assert!(writer.is_exclusive());
                        for _ in 0..ADDS {
                            writer.add(|slot| &slot.taps, 1);
                            writer.add(|slot| &slot.tap_ns, 3);
                            writer.count_published(160 + holder * 16);
                        }
                    }
                    stats.release_slot(&mut claim);
                })
                .join()
                .unwrap();
            }
            let totals = stats.totals();
            assert_eq!(totals.taps, HOLDERS * ADDS);
            assert_eq!(totals.tap_ns, 3 * HOLDERS * ADDS);
            assert_eq!(totals.published, HOLDERS * ADDS);
            assert_eq!(
                totals.bytes,
                ADDS * (0..HOLDERS).map(|holder| 160 + holder * 16).sum::<u64>()
            );
            assert_eq!(totals.max_record, 160 + (HOLDERS - 1) * 16);
            assert_eq!(stats.claims(0), HOLDERS);
            assert!(!stats.in_use(0));
            assert_eq!(stats.shared().taps.load(Relaxed), 0);
        }

        /// Threads contending for one slot: whoever holds it writes
        /// exclusively, the others count into the overflow slot at the
        /// same time, and the slot changes hands thousands of times. An
        /// observer sees totals that never go back and end exact, and the
        /// resettable window peak is neither lost nor reported twice.
        #[test]
        fn contended_handoff_overflow_and_an_observer_stay_exact() {
            const THREADS: u64 = 4;
            const ROUNDS: u64 = 3_000;
            const ADDS: u64 = 40;
            let stats = Arc::new(Stats::new(1).unwrap());
            let done = Arc::new(AtomicBool::new(false));
            let observer = {
                let (stats, done) = (Arc::clone(&stats), Arc::clone(&done));
                thread::spawn(move || {
                    let (mut last, mut peak, mut peaks_seen) = (0u64, 0u64, 0u64);
                    loop {
                        let finished = done.load(SeqCst);
                        let taps = stats.totals().taps;
                        assert!(taps >= last, "{taps} after {last}");
                        last = taps;
                        let taken = stats.take_max_window_tap_ns();
                        peaks_seen += u64::from(taken != 0);
                        peak = peak.max(taken);
                        if finished {
                            return (last, peak, peaks_seen);
                        }
                    }
                })
            };
            let workers: Vec<_> = (0..THREADS)
                .map(|worker| {
                    let stats = Arc::clone(&stats);
                    thread::spawn(move || {
                        let mut exclusive = 0u64;
                        for round in 0..ROUNDS {
                            let mut claim = stats.claim_slot();
                            {
                                let writer = stats.writer(&mut claim);
                                exclusive += u64::from(writer.is_exclusive());
                                for _ in 0..ADDS {
                                    writer.add(|slot| &slot.taps, 1);
                                }
                                // As a tap charge posts it, whoever counts.
                                writer
                                    .slot()
                                    .max_window_tap_ns
                                    .fetch_max(worker * ROUNDS + round + 1, Relaxed);
                            }
                            stats.release_slot(&mut claim);
                        }
                        exclusive
                    })
                })
                .collect();
            let exclusive: u64 = workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .sum();
            done.store(true, SeqCst);
            let (last, peak, peaks_seen) = observer.join().unwrap();

            let total = THREADS * ROUNDS * ADDS;
            assert_eq!(last, total, "the observer's last look is the total");
            assert_eq!(stats.totals().taps, total);
            assert_eq!(
                stats.slot(0).taps.load(Relaxed),
                exclusive * ADDS,
                "the slot holds exactly what its holders stored"
            );
            assert_eq!(
                stats.shared().taps.load(Relaxed),
                (THREADS * ROUNDS - exclusive) * ADDS
            );
            assert!(exclusive > 0);
            assert_eq!(peak, THREADS * ROUNDS, "the largest peak was taken");
            assert!(peaks_seen > 0);
            assert_eq!(stats.take_max_window_tap_ns(), 0, "taken, not kept");
            assert!(!stats.in_use(0));
        }
    }
}
