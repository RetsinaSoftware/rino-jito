//! Service-defined tap-share windows: the validator's tap-share budget
//! (design 26.5 as amended for service epochs, section 4.5) wherever the
//! cells' 128-bit compare-and-swap is lock-free. Nothing here is reachable
//! from [`crate::Host::new`] (the legacy stock constructor) or from any
//! stock path: only a host built by `Host::new_validator` on such a CPU
//! (or, in benches and tests, `Host::new_with_service_windows`) has a
//! [`Registry`]; its sessions carry a [`Ledger`], its publishers a
//! [`Private`], and its `mevStatus` closes the epochs.
//!
//! # The windows
//!
//! The service owns one host-wide epoch number, published in one word
//! ([`Registry::epoch`]) that taps read with one relaxed load. Epoch 1
//! opens when the [`Registry`] is constructed, before any call is served.
//! [`Registry::close`] closes the open epoch once the service's due reading
//! (taken by its round, possibly before the close got the registry's lock)
//! is at least one window `W` past the epoch's start. That reading only
//! decides that a close is due; it never bounds what is assessed.
//!
//! Each cell has its own window in each epoch. The close swaps every cell
//! between two readings of the service clock (see below): the cell's window
//! in the closing epoch ends at the reading after the swap, and its window
//! in the next epoch begins at the reading before it. The reading after one
//! cell's swap is the reading before the next cell's. So a cell's window
//! always contains the whole time between the two swaps that bound its
//! spend, and wherever the service is late or preempted, between two cells
//! or between a swap and its reading, windows become longer, never too
//! short. A window's allowance is `ppm / 10⁶` of its own length `L`, never
//! of `W` and never of another cell's. A ledger registered during an epoch
//! starts every cell's window at that epoch's start.
//!
//! The price is that two successive windows of a cell overlap by the time
//! between the two readings around its swap: one clock read, unless the
//! service is preempted there. That time is in both allowances, so after a
//! long preemption a spend slightly over budget can pass, and a reported
//! share is at most the true one. This makes the close's own timing unable
//! to cause a crossing; it does not change what is charged: a carried
//! charge still lands whole in one window, and a weighted sample is still
//! an estimate.
//!
//! The epoch's own bounds are the service's: it ends at `G`, the largest of
//! the due reading, every cell's reading and one more read after the last
//! swap, and the next epoch starts at `G`. They tile the service's time,
//! schedule the next due check (`G + W`) and are reported with each
//! assessment; they are never a cell's window.
//!
//! On a monotonic clock every cell's window is at least `W`: its start is
//! at most the previous epoch's end `G`, and its end is read after a due
//! reading at least `G + W`. On an injected clock that goes back, the next
//! window's start is raised to the closing window's start, the closing
//! window's end to that next start, and `G` to the due reading; one cell's
//! raised bounds are never another's. A clock that stalls or goes back can
//! therefore make a cell's window shorter than `W`, or empty: it counts as
//! measured, never raised to `W`. Observed alone, a positive spend over an
//! empty window has the share `u64::MAX` and no spend the share 0.
//!
//! Attaching a session does not open an epoch.
//!
//! # The budget
//!
//! A cell is judged at every close by its last five closed windows together
//! (design 26.5.2): over budget when their spends exceed `ppm / 10⁶` of the
//! sum of their lengths ([`crate::tap_share`]). While calls are sampled that
//! is an estimate and raises a suspicion only; see the next section for what
//! ends a session. One interruption of a
//! publishing thread is charged to one of the five; a costly subscription
//! is in all of them. The windows of a cell from before its ledger was registered
//! count as no spend over `W` each, so a new session can cross at its first
//! close, by a spend over the allowance of all five. The four earlier
//! windows are the registry's, kept per cell; no publisher reads or writes
//! them.
//!
//! Every attached session generation has a [`Ledger`]: one cell per
//! statistics slot plus one for the shared overflow slot, each a 128-bit
//! word `(epoch, spend)` on its own 128-byte line, in validator-private
//! memory (not region V; no ring word changes width or order). The epoch
//! is a full `u64` tag and the spend a full `u64` that saturates only at
//! `u64::MAX`: no field is shortened and no value is a sentinel.
//!
//! A publisher keeps its own cumulative spend for one `(generation,
//! epoch)` ([`Private`]). A charge adds to it and raises its cell to at
//! least that sum (one compare-and-swap, or none when the cell already
//! holds at least as much). A cell therefore holds the largest single
//! publisher's spend in its epoch, never a sum of publishers: within one
//! window, successive occupants of one slot and the publishers sharing the
//! overflow slot each keep their own budget.
//!
//! Across windows the budget is the cell's, not a publisher's. The five
//! spends judged are each window's largest, and where publishers share or
//! follow each other in a cell they can be those of different ones: two
//! threads of the overflow slot that are busy in turn are judged like one
//! that is busy all the time. To tell them apart would take a history per
//! publisher, written on the tap path. A publisher alone in its slot is
//! judged by its own spends only. One that takes over a slot during a
//! session is judged with what the slot's last windows hold.
//!
//! A publisher that finds its cell tagged with an epoch other than its own
//! starts that epoch from 0, so the whole charge lands, exactly once, in
//! the epoch the cell is open for when the charge lands: the entry epoch if
//! the cell has not been closed yet, otherwise the first later epoch (a
//! carry).
//!
//! # A suspicion and its check
//!
//! `TX_COMMIT` calls past the first 64 of an epoch are sampled: one of 64 is
//! timed before its match and charged 64 times. One interruption there is
//! charged as 64, so a sampled share never ends a session (design 26.5.3).
//! A ledger is in one of three phases at each close ([`Phase`]):
//!
//! - Sampled. Judged over the last five windows. Over the limit in epoch
//!   `e`: a suspicion. The service then stores `e + 2` in
//!   [`Ledger::exact_from`], which puts the epochs `e + 2` to `e + 6` under
//!   exact timing. Epoch `e + 1` is already open and stays sampled.
//! - Pending: epoch `e + 1`. Not judged. The history becomes that of a new
//!   ledger: no spend over nominal lengths.
//! - Exact: the five epochs of the range. Judged as ever, over this history,
//!   so over exactly timed windows and nominal empty ones only. Over the
//!   limit: a crossing, and the first one of a ledger asks for the detach.
//!   After the close of `e + 6` the history is emptied again and the ledger
//!   is sampled.
//!
//! A range is never moved while it is pending or active, and a ledger that
//! has crossed is never suspected again. A replaced session's successor has
//! a ledger of its own, without range or history.
//!
//! What counts in an exactly timed window: every charge that is the whole time
//! of one call, at weight 1. That is every tap of another kind and, of
//! `TX_COMMIT`, the calls admitted timed in the same range ([`Ingress`]). Of the
//! calls admitted to a sampled phase, one of its first timed ones that ends
//! there counts at weight 1 too, but for the last of them. That one and every
//! later one, weighted or not, counts as nothing, however late it ends. Only the
//! first charge of a publisher in an epoch can come from another epoch, so only
//! that one looks at the range ([`Private::charge_landing`]). It then tells its
//! sampler to admit the next call timed ([`Receipt::exact`]), also when the
//! epoch is not published yet. So a running sum in an exactly timed epoch is
//! only ever continued by calls admitted timed, and the steady charge
//! ([`Private::charge_steady`]) need not ask.
//!
//! A publisher that sees its cell in an epoch sees the range that applies to
//! it: the store of the range comes before the swap into `e + 2` (a whole
//! close before), the swap is a `Release`, and the charges after it are
//! read-modify-writes that continue its release sequence. A call that reads
//! `e + 2` at its entry sees it by the publication.
//!
//! Until a suspicion is raised the budget remains an estimate. A few long
//! calls per second that no timed call meets can pass unseen.
//!
//! # The close, and why each charge is counted exactly once
//!
//! Under the registry's lock (taken by the service and by session
//! registration, never by a tap), [`Registry::close`]:
//!
//! 1. reads the service clock, if there is any ledger, and notes for each
//!    ledger, as it comes to it, whether any session still holds it;
//! 2. for every cell of every ledger in turn, swaps it from `(e, s)` to
//!    `(e + 1, 0)` and then reads the service clock: the cell's window in
//!    `e` ends at that reading, and its window in `e + 1` begins at the
//!    reading before it;
//! 3. reads the clock once more and ends the epoch at `G` (see above);
//! 4. then publishes `e + 1` with a `Release` store;
//! 5. judges each ledger that is not pending (see above) cell by cell, each over
//!    its last five windows, strictly and exactly: over when the sum of the
//!    spends times 10⁶ is more than `ppm` times the sum of the lengths. The
//!    ledger is over when any of its cells is, and is then reported at the share
//!    of one that is ([`Judged`]). Separately it observes the closed window
//!    alone: the largest share of any cell (`spend / L`, the cell's own) and the
//!    largest spend, which may be another cell's. These are what the metrics
//!    report, and they decide nothing;
//! 6. drops the ledgers no session held at step 1.
//!
//! Step 2 does no more per cell than it must: the time it takes between two
//! readings is in both windows of a cell. All of step 5 comes after the
//! publication, once per cell, still under the lock and off every tap.
//!
//! The clock is the caller's: it runs under the registry's lock, once per
//! cell of every ledger and twice more, once in all when there is no
//! ledger, and never when the close is not due.
//! Each window's start, and the earlier windows, are service-only state
//! beside the ledger, never in a cell: no publisher reads or writes them.
//!
//! A charge is one read-modify-write of one cell (or a load that finds
//! nothing to raise), and step 2 is one read-modify-write of the same
//! cell, so the cell's modification order puts the charge either before
//! the swap (it is in the swapped value: epoch `e`) or after it (the tag is
//! `e + 1`, the publisher's own sum restarts at 0, and the whole charge is
//! in the next swap). Nothing can be in both and nothing in neither. A
//! charge that skips the write because the cell already holds at least its
//! sum is ordered at its load the same way: whichever swap follows it
//! captures a value at least as large.
//!
//! A tap that read `e + 1` at its entry must never land in `e`. The store
//! of step 4 follows every swap of step 2, and a charge begins with an
//! `Acquire` fence after the tap's relaxed entry load: if that load saw
//! `e + 1`, every swap happens before the charge's load of the cell, which
//! therefore sees `e + 1` or later. The fence is on charged paths only; the
//! steady unsampled miss charges nothing and pays nothing for it.
//!
//! # Ledgers of replaced sessions
//!
//! A ledger is shared by the [`Registry`] and the session it was
//! registered for (an `Arc` each); it holds no reference to the session,
//! its region R, a ring or the host. A tap that pinned a replaced session
//! still charges that session's ledger, and the next close assesses it
//! like any other, however long the pin lasts and whether or not any
//! publisher taps again. Only when step 1 finds the registry's reference
//! the last one is the ledger released, after the close that captures what
//! remained: every publisher's last charge happens before the release of
//! its session pin, which happens before the session's destruction and
//! with it the release of the session's reference to the ledger; step 1
//! reads that count and then issues an `Acquire` fence, so those charges
//! are in the cells it swaps. A replaced generation's crossing is reported
//! with its own generation and the caller never turns it into a detach of
//! a successor.
//!
//! No tap allocates, locks, spins on a lock or reads a clock here. A
//! charge is lock-free: it retries only when its cell changed.
//!
//! # Capability
//!
//! The cells need a lock-free 128-bit compare-and-swap. `portable-atomic`
//! may otherwise fall back to a global lock, so [`Capability::detect`]
//! checks at run time, once, and a [`Registry`] can only be built from the
//! [`LockFree`] proof it gives.
//!
//! The evidence of a charge or a close (receipts, whole-close figures,
//! registry counts) is read only by tests and dev instrumentation; those
//! items alone allow dead code outside them.

// The atomics of `tests/epoch_loom.rs`, which checks this file in a model.
#[cfg(loom)]
use crate::sync::{AtomicU64, AtomicU128, fence};
use {
    crate::tap_share::{EARLIER, Share},
    arc_swap::ArcSwapOption,
    std::sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::Ordering::{Acquire, Relaxed, Release},
    },
};
#[cfg(not(loom))]
use {
    portable_atomic::AtomicU128,
    std::sync::atomic::{AtomicU64, fence},
};

/// Parts per million.
const PPM: u128 = 1_000_000;

/// How many windows a suspicion is checked over: the five of the rule.
const EXACT_WINDOWS: u64 = (EARLIER as u64).saturating_add(1);

/// The epoch the [`Registry`] opens at construction.
pub(crate) const FIRST_EPOCH: u64 = 1;

/// `(epoch, spend)` as one cell value: the epoch in the high half.
#[inline(always)]
const fn pack(epoch: u64, spend: u64) -> u128 {
    (epoch as u128).wrapping_shl(64) | spend as u128
}

/// The `(epoch, spend)` of a cell value.
#[inline(always)]
const fn unpack(value: u128) -> (u64, u64) {
    // Both halves, exactly: the casts keep the low 64 bits.
    (value.wrapping_shr(64) as u64, value as u64)
}

/// `spend / length_ns` in parts per million, rounded down; 0 for an empty
/// length. The rounding of the existing `max_thread_tap_share_ppm`.
#[inline]
pub(crate) fn share_ppm(spend: u64, length_ns: u64) -> u64 {
    u128::from(spend)
        .saturating_mul(PPM)
        .checked_div(u128::from(length_ns))
        .map_or(0, |ppm| u64::try_from(ppm).unwrap_or(u64::MAX))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Why the candidate budget cannot be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EpochError {
    /// No lock-free 128-bit compare-and-swap on this build and host.
    Unsupported,
    /// A ledger or the registry's list could not be allocated.
    Alloc,
    /// A zero window, or more statistics slots than a ledger can have.
    Config,
}

/// What this build and host offer the cells. Detected once, at host
/// construction; reported in benchmark receipts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Capability {
    /// `AtomicU128::is_lock_free()`: a native 128-bit compare-and-swap,
    /// known at compile time or detected at run time.
    pub lock_free: bool,
    /// `AtomicU128::is_always_lock_free()`: known at compile time (for
    /// x86_64, the `cmpxchg16b` target feature, as with x86-64-v2).
    pub always_lock_free: bool,
}

impl Capability {
    /// The capability of this build on this host.
    pub(crate) fn detect() -> Self {
        Self {
            lock_free: AtomicU128::is_lock_free(),
            always_lock_free: AtomicU128::is_always_lock_free(),
        }
    }

    /// The backend the cells would use, for receipts.
    pub(crate) fn backend(&self) -> &'static str {
        match (self.always_lock_free, self.lock_free) {
            (true, _) => "native 128-bit compare-and-swap, compile-time",
            (false, true) => "native 128-bit compare-and-swap, run-time detected",
            (false, false) => "unsupported: no lock-free 128-bit compare-and-swap",
        }
    }

    /// The proof a [`Registry`] is built from, if the cells are lock-free.
    pub(crate) fn lock_free(self) -> Result<LockFree, EpochError> {
        if self.lock_free {
            Ok(LockFree(self))
        } else {
            Err(EpochError::Unsupported)
        }
    }
}

/// Proof that the cells are lock-free on this host: only
/// [`Capability::lock_free`] makes one, and it keeps the capability it was
/// decided from, so a candidate host reports exactly what admitted it.
#[derive(Debug)]
pub(crate) struct LockFree(Capability);

impl LockFree {
    /// The capability this proof was decided from.
    pub(crate) fn capability(&self) -> Capability {
        self.0
    }
}

/// One cell: `(epoch, spend)`, alone on its line.
#[repr(align(128))]
struct Cell(AtomicU128);

/// One session generation's budget cells (see the [module docs](self)).
pub(crate) struct Ledger {
    generation: u64,
    /// Unique per registry, from 1: tells apart two ledgers of one
    /// generation (an admission that failed after registering leaves one
    /// nobody holds, and the generation is offered again).
    serial: u64,
    /// One per statistics slot, then the shared overflow slot's.
    cells: Vec<Cell>,
    /// Service only: the epoch whose close first crossed, always an exactly
    /// timed one; 0 none.
    crossed_epoch: AtomicU64,
    /// The first of the [`EXACT_WINDOWS`] epochs under exact timing (design
    /// 26.5.3); 0 none yet. Written by the service only, two epochs ahead
    /// and never while an earlier range is pending or active. One word, so
    /// a publisher never sees half of a range.
    exact_from: AtomicU64,
    /// See [`Ledger::last_judged`].
    judged: JudgedWord,
}

/// The last judged share of a ledger, `ppm << 1 | exact`. Written at every
/// close, so alone on its line: the fields that taps read stay shared.
#[repr(align(128))]
struct JudgedWord(AtomicU64);

/// What a ledger was last judged at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LastJudged {
    /// Rounded down. At most `u64::MAX >> 1`.
    pub share_ppm: u64,
    /// Over exactly timed windows and nominal empty ones only.
    pub exact: bool,
}

impl JudgedWord {
    fn store(&self, judged: LastJudged) {
        let ppm = judged.share_ppm.min(u64::MAX.wrapping_shr(1));
        self.0
            .store(ppm.wrapping_shl(1) | u64::from(judged.exact), Relaxed);
    }

    fn load(&self) -> LastJudged {
        let word = self.0.load(Relaxed);
        LastJudged {
            share_ppm: word.wrapping_shr(1),
            exact: word & 1 == 1,
        }
    }
}

/// How the calls of a closing epoch were timed, for one ledger (see the
/// [module docs](self)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    /// The estimate: over the limit it is a suspicion.
    Sampled,
    /// Sampled still, after the suspicion: not judged.
    Pending,
    /// The decision: over the limit it is a crossing.
    Exact {
        /// The fifth window of the range: sampled from here on.
        last: bool,
    },
}

impl Ledger {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// See the field.
    pub(crate) fn serial(&self) -> u64 {
        self.serial
    }

    /// Whether the windows of `epoch` are exactly timed, as far as the
    /// caller can see: it must first have synchronized with the opening or
    /// the publication of `epoch`. If the range read is newer than `epoch`,
    /// every cell has left `epoch` for good, and the caller sees that too.
    fn times_exactly(&self, epoch: u64) -> bool {
        let from = self.exact_from.load(Acquire);
        from != 0
            && epoch
                .checked_sub(from)
                .is_some_and(|window| window < EXACT_WINDOWS)
    }

    /// Service only: the phase of the epoch `closing`.
    fn phase(&self, closing: u64) -> Phase {
        let from = self.exact_from.load(Relaxed);
        if from == 0 {
            return Phase::Sampled;
        }
        match closing.checked_sub(from).map(|done| done.saturating_add(1)) {
            None => Phase::Pending,
            Some(window) if window <= EXACT_WINDOWS => Phase::Exact {
                last: window == EXACT_WINDOWS,
            },
            Some(_) => Phase::Sampled,
        }
    }

    /// Service only, at the close of a sampled epoch over the limit: puts
    /// the five epochs from `closing + 2` on under exact timing. Not at the
    /// end of the epoch numbers, and not once the ledger has crossed, whose
    /// session has nothing left to decide. Whether it did.
    fn suspect(&self, closing: u64) -> bool {
        if self.crossed_epoch.load(Relaxed) != 0 {
            return false;
        }
        let Some(from) = closing.checked_add(2) else {
            return false;
        };
        self.exact_from.store(from, Release);
        true
    }

    /// The five-window share of the last close that judged this ledger, and
    /// whether it was exact; 0 and sampled before the first. Any thread.
    pub(crate) fn last_judged(&self) -> LastJudged {
        self.judged.load()
    }

    /// The cell of statistics slot `slot`; any index past the owned slots
    /// (the shared slot's `usize::MAX` included) is the overflow cell.
    #[inline(always)]
    fn cell(&self, slot: usize) -> Option<&Cell> {
        let overflow = self.cells.len().checked_sub(1)?;
        self.cells.get(slot.min(overflow))
    }
}

/// What one charge did: the evidence of where it went. Read by tests and
/// the dev `TX_COMMIT` charge record only.
#[cfg_attr(not(any(test, feature = "dev-context-only-utils")), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Receipt {
    /// The generation of the ledger charged: the tap's pinned session.
    pub generation: u64,
    /// The host epoch the tap read at its entry.
    pub entry_epoch: u64,
    /// The epoch it landed in.
    pub epoch: u64,
    /// What of the charge counts: all of it, or nothing.
    pub amount: u64,
    /// The publisher's own spend in `(generation, epoch)` after it.
    pub cumulative: u64,
    /// The cell was raised; `false` when it already held at least
    /// `cumulative` (another publisher of the same cell spent more).
    pub wrote: bool,
    /// An older generation than the publisher's last: charged, but the
    /// publisher's own running sum was left with the newer one. A thread's
    /// taps are sequential, so this is not expected.
    pub regressed: bool,
    /// Landed in an exactly timed epoch and became the publisher's running
    /// sum there. Never set by [`Private::charge_steady`], which does not
    /// know and changes nothing about it.
    pub exact: bool,
}

#[cfg(test)]
impl Receipt {
    /// Landed in a later epoch than its entry: the whole charge carried.
    pub(crate) fn carried(&self) -> bool {
        self.epoch > self.entry_epoch
    }
}

/// A publisher's own running spend: one `(generation, epoch)` and its sum.
/// Private to the publisher; not shared.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Private {
    generation: u64,
    epoch: u64,
    spend: u64,
}

/// What a charge of `amount` by `private` does to a cell of `generation`
/// holding `current`: the epoch it lands in, the publisher's sum there,
/// and the value to install, if the cell must be raised.
#[inline(always)]
fn plan(private: Private, generation: u64, current: u128, amount: u64) -> (u64, u64, Option<u128>) {
    let (epoch, spend) = unpack(current);
    let base = if private.generation == generation && private.epoch == epoch {
        private.spend
    } else {
        0
    };
    let cumulative = base.saturating_add(amount);
    let raise = (spend < cumulative).then_some(pack(epoch, cumulative));
    (epoch, cumulative, raise)
}

/// What a whole charge does to a cell of `ledger` holding `current`.
#[derive(Clone, Copy, Debug)]
struct Landing {
    /// In an exactly timed epoch.
    exact: bool,
    /// What of the charge counts there.
    counted: u64,
    epoch: u64,
    cumulative: u64,
    raise: Option<u128>,
}

/// Decides a charge of `amount` by `private` (design 26.5.3): in an exactly
/// timed epoch a sampled call counts as nothing, and so does one for an
/// older generation than the publisher's last (`regressed`), whose sum the
/// publisher does not keep. The caller has synchronized with whatever
/// `current` it read.
fn land(
    private: Private,
    regressed: bool,
    ledger: &Ledger,
    current: u128,
    amount: u64,
    ingress: Ingress,
) -> Landing {
    let exact = ledger.times_exactly(unpack(current).0);
    let counted = if exact && (regressed || ingress == Ingress::Sampled) {
        0
    } else {
        amount
    };
    let base = if regressed {
        Private::default()
    } else {
        private
    };
    let (epoch, cumulative, raise) = plan(base, ledger.generation, current, counted);
    Landing {
        exact,
        counted,
        epoch,
        cumulative,
        raise,
    }
}

/// How the call that is charged was admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ingress {
    /// Timed as a whole: its charge is its own time, at weight 1.
    Timed,
    /// By a sampler past the exact calls of its epoch: the charge can have
    /// weight 64. It never reaches an exactly timed window.
    Sampled,
}

impl Private {
    /// The steady charge: `amount` ns more to statistics slot `slot` of
    /// `ledger`, if the cell is open for the very `(generation, epoch)` of
    /// this running sum. Otherwise nothing is done and the charge is
    /// [`Self::charge_landing`]'s. The check is made again whenever the cell
    /// changed. It says nothing about the kind of window, as it need not: a
    /// sum in an exactly timed epoch is continued only by calls admitted in
    /// it (see the [module docs](self)). No lock, allocation or clock.
    #[inline(always)]
    pub(crate) fn charge_steady(
        &mut self,
        ledger: &Ledger,
        slot: usize,
        amount: u64,
    ) -> Option<Receipt> {
        if self.generation != ledger.generation {
            return None;
        }
        let cell = ledger.cell(slot)?;
        // Pairs with the service's `Release` publication of the epoch the
        // tap read at its entry: every swap before it is visible below.
        fence(Acquire);
        let cumulative = self.spend.saturating_add(amount);
        let raised = pack(self.epoch, cumulative);
        let mut current = cell.0.load(Relaxed);
        #[cfg(test)]
        before_exchange::run();
        // One comparison of whole cell values stands for two: this thread
        // has seen the cell in `self.epoch`, so it never sees it in an
        // earlier one. Below `raised`, the cell is in this very epoch and
        // holds less.
        debug_assert!(unpack(current).0 >= self.epoch, "a cell went back");
        let receipt = |wrote| Receipt {
            generation: ledger.generation,
            entry_epoch: 0,
            epoch: unpack(raised).0,
            amount,
            cumulative,
            wrote,
            regressed: false,
            exact: false,
        };
        while current < raised {
            match cell
                .0
                .compare_exchange_weak(current, raised, Relaxed, Relaxed)
            {
                Ok(_) => {
                    self.spend = cumulative;
                    return Some(receipt(true));
                }
                Err(actual) => current = actual,
            }
        }
        if unpack(current).0 != self.epoch {
            return None;
        }
        self.spend = cumulative;
        Some(receipt(false))
    }

    /// Any charge, and the only one that can be a publisher's first in an
    /// epoch: where it lands decides what counts. In an exactly timed epoch
    /// a [`Ingress::Sampled`] call counts as nothing. Decided again, from the
    /// whole `amount`, whenever the cell changed. [`Receipt::exact`] says
    /// where it landed: the caller's sampler must then admit the next call
    /// timed. `None` only for a ledger without cells, which
    /// [`Registry::register`] never makes. No lock, allocation or clock.
    pub(crate) fn charge_landing(
        &mut self,
        ledger: &Ledger,
        slot: usize,
        amount: u64,
        ingress: Ingress,
    ) -> Option<Receipt> {
        let cell = ledger.cell(slot)?;
        // As in `charge_steady`.
        fence(Acquire);
        let generation = ledger.generation;
        let regressed = generation < self.generation;
        let mut current = cell.0.load(Relaxed);
        loop {
            // Pairs with the `Release` swap that opened the epoch of
            // `current`, by itself or at the head of the charges since: the
            // range is at least as new as that epoch needs.
            fence(Acquire);
            let Landing {
                exact,
                counted,
                epoch,
                cumulative,
                raise,
            } = land(*self, regressed, ledger, current, amount, ingress);
            #[cfg(test)]
            before_exchange::run();
            if let Some(raised) = raise
                && let Err(actual) = cell
                    .0
                    .compare_exchange_weak(current, raised, Relaxed, Relaxed)
            {
                current = actual;
                continue;
            }
            if !regressed {
                *self = Self {
                    generation,
                    epoch,
                    spend: cumulative,
                };
            }
            return Some(Receipt {
                generation,
                entry_epoch: 0,
                epoch,
                amount: counted,
                cumulative,
                wrote: raise.is_some(),
                regressed,
                exact: exact && !regressed,
            });
        }
    }

    /// Whether a call that read host epoch `entry_epoch` and then pinned the
    /// session of `ledger` is to be timed exactly: its epoch is, or the one
    /// this publisher's running sum in `ledger` is in. The second is not
    /// implied by the first: a long call can carry into an exactly timed
    /// epoch before that epoch is published.
    pub(crate) fn enters_exactly(&self, ledger: &Ledger, entry_epoch: u64) -> bool {
        // Pairs with the `Release` publication of `entry_epoch`.
        fence(Acquire);
        ledger.times_exactly(entry_epoch)
            || (self.generation == ledger.generation && ledger.times_exactly(self.epoch))
    }

    /// A whole charge of a timed call, without a sampler: for tests of the
    /// cells.
    #[cfg(test)]
    pub(crate) fn charge(
        &mut self,
        ledger: &Ledger,
        slot: usize,
        entry_epoch: u64,
        amount: u64,
    ) -> Option<Receipt> {
        let receipt = match self.charge_steady(ledger, slot, amount) {
            Some(receipt) => receipt,
            None => self.charge_landing(ledger, slot, amount, Ingress::Timed)?,
        };
        Some(Receipt {
            entry_epoch,
            ..receipt
        })
    }

    /// `(generation, epoch, spend)`: for evidence.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn state(&self) -> (u64, u64, u64) {
        (self.generation, self.epoch, self.spend)
    }
}

/// Runs something once between a charge's load of its cell and its exchange,
/// on this thread: a close there makes the exchange fail.
#[cfg(test)]
pub(crate) mod before_exchange {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    pub(crate) fn set(hook: impl FnOnce() + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(super) fn run() {
        let hook = HOOK.with(|slot| slot.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// Swaps `cell` from epoch `closing` to `(next, 0)`. Returns the spend
/// swapped out and whether the cell was tagged with another epoch than
/// `closing` (never expected; counted, and its spend is still captured).
/// `Release`, for [`Ledger::exact_from`]: whoever sees the cell in `next`
/// sees the range stored for `next` before.
#[inline]
fn rotate(cell: &Cell, closing: u64, next: u64) -> (u64, bool) {
    let (epoch, spend) = unpack(cell.0.swap(pack(next, 0), Release));
    (spend, epoch != closing)
}

/// One cell's window in one closed epoch: the spend swapped out of it, and
/// the service's readings that bound it: the last one before the swap that
/// opened it and the first one after the swap that closed it (see the
/// [module docs](self)). Outside tests and dev builds only the spend and
/// the length are read.
#[cfg_attr(not(any(test, feature = "dev-context-only-utils")), allow(dead_code))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Window {
    /// The cell's index in its ledger (the last is the overflow cell).
    pub cell: usize,
    pub start_ns: u64,
    /// Never before `start_ns`.
    pub end_ns: u64,
    /// The largest single publisher's spend in the window.
    pub spend_ns: u64,
}

impl Window {
    /// `end_ns - start_ns`: may be shorter than the window, or 0, only on
    /// an injected clock that stalled or went back.
    pub(crate) fn length_ns(&self) -> u64 {
        self.end_ns.saturating_sub(self.start_ns)
    }

    /// The spend's share of the window in ppm, rounded down; `u64::MAX`
    /// for a positive spend over an empty window, 0 for no spend.
    pub(crate) fn share_ppm(&self) -> u64 {
        if self.spend_ns > 0 && self.length_ns() == 0 {
            u64::MAX
        } else {
            share_ppm(self.spend_ns, self.length_ns())
        }
    }

    /// Whether `self` is a strictly larger share of its own window than
    /// `other` of its own, compared exactly; of equal shares, the larger
    /// spend. No spend is the least share, a positive spend over an empty
    /// window the greatest.
    fn heavier(&self, other: &Self) -> bool {
        // 0: no spend; 1: a spend over a window; 2: over an empty one.
        let rank = |window: &Self| match (window.spend_ns, window.length_ns()) {
            (0, _) => 0u8,
            (_, 0) => 2,
            _ => 1,
        };
        let by_rank = rank(self).cmp(&rank(other));
        let by_share = if rank(self) == 1 && rank(other) == 1 {
            // `a / la > b / lb` as `a · lb > b · la`: below 2¹²⁸.
            u128::from(self.spend_ns)
                .saturating_mul(u128::from(other.length_ns()))
                .cmp(&u128::from(other.spend_ns).saturating_mul(u128::from(self.length_ns())))
        } else {
            std::cmp::Ordering::Equal
        };
        by_rank
            .then(by_share)
            .then(self.spend_ns.cmp(&other.spend_ns))
            .is_gt()
    }
}

/// A closed window as the budget keeps it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Sample {
    spend_ns: u64,
    length_ns: u64,
}

/// What the registry keeps of one cell, beside the ledger. Service only.
#[derive(Clone, Copy, Debug)]
struct Track {
    /// The cell's window start in the open epoch: the last reading before
    /// the swap that opened it (never before the previous window's start),
    /// or the epoch's start if registered in it.
    start_ns: u64,
    /// The window the current close ended. The swap loop only notes it here.
    closed: Sample,
    /// The four windows before it, the latest first. One from before the
    /// ledger is empty and of the nominal length.
    earlier: [Sample; EARLIER],
}

impl Track {
    fn new(start_ns: u64, window_ns: u64) -> Self {
        Self {
            start_ns,
            closed: Sample::default(),
            earlier: Self::nothing(window_ns),
        }
    }

    /// The history of a cell that has none.
    fn nothing(window_ns: u64) -> [Sample; EARLIER] {
        [Sample {
            spend_ns: 0,
            length_ns: window_ns,
        }; EARLIER]
    }

    /// The spend and the length of the window just closed and the four
    /// before it, which the next close then finds one further back.
    fn judge(&mut self) -> Share {
        let windows = std::iter::once(&self.closed).chain(&self.earlier);
        let share = Share::of(windows.map(|window| (window.spend_ns, window.length_ns)));
        let [first, second, third, _] = self.earlier;
        self.earlier = [self.closed, first, second, third];
        share
    }
}

/// What a close judges a ledger by (design 26.5.2): one cell's last five
/// closed windows together. Of the ledger's cells, one that is over before
/// one that is not, then the largest rounded share, then the lowest index.
/// So `over` is whether any cell is. If none is, this is a healthy cell's
/// figure, and nothing was decided by it. A ledger that is not judged
/// ([`Phase::Pending`]) has cell 0 here, with no spend over no time.
///
/// Outside tests and dev builds only `over` and `share_ppm` are read.
#[cfg_attr(not(any(test, feature = "dev-context-only-utils")), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Judged {
    pub cell: usize,
    /// The sums over the five windows: what `over` compares.
    pub share: Share,
    /// `share.spend_ns · 10⁶ > ppm · share.length_ns`.
    pub over: bool,
    /// `share` in ppm, rounded down: at the limit, not above it, when
    /// `over` is by less than one ppm.
    pub share_ppm: u64,
}

impl Judged {
    fn new(cell: usize, share: Share, ppm: u64) -> Self {
        Self {
            cell,
            share,
            over: share.over(ppm),
            share_ppm: share.ppm(),
        }
    }

    /// Whether this represents its ledger rather than `other`, a cell of a
    /// lower index.
    fn before(&self, other: &Self) -> bool {
        (self.over, self.share_ppm) > (other.over, other.share_ppm)
    }
}

/// One ledger's assessment of one closed epoch. Outside tests and dev
/// builds only what decides a detach is read.
///
/// Two separate things (see the [module docs](self)). `judged`, `suspected`,
/// `crossed` and `first_crossing` are the budget's, over five windows.
/// `worst`, `share_ppm` and `peak_ns` observe the closed window alone, each
/// spend against its own cell's window, and decide nothing: the cell of the
/// largest share and the largest spend may be two, and neither the judged
/// one.
#[cfg_attr(not(any(test, feature = "dev-context-only-utils")), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Assessment {
    pub generation: u64,
    /// The ledger's [`Ledger::serial`].
    pub ledger: u64,
    /// The closed epoch.
    pub epoch: u64,
    /// The epoch's own bounds (the service's, not a cell's).
    pub start_ns: u64,
    pub end_ns: u64,
    /// `end_ns - start_ns`, at least the window.
    pub length_ns: u64,
    pub ppm: u64,
    /// The largest single publisher's spend in any one cell's window.
    pub peak_ns: u64,
    /// The cell of `peak_ns` (the lowest of equal ones).
    pub peak_cell: usize,
    /// The cell with the largest share of its own window (of equal ones,
    /// the larger spend, then the lowest cell), with that window.
    pub worst: Window,
    /// How the calls of the closed epoch were timed.
    pub phase: Phase,
    /// The cell the ledger is judged by, over its last five windows.
    pub judged: Judged,
    /// Some cell is over the budget as estimated, and the check of it was
    /// begun by this close.
    pub suspected: bool,
    /// Some cell is over the budget in exactly timed windows alone.
    pub crossed: bool,
    /// The first crossing assessed for this ledger.
    pub first_crossing: bool,
    /// `worst`'s share of its own window in ppm, rounded down (see
    /// [`Window::share_ppm`]): the largest of any cell's.
    pub share_ppm: u64,
    /// No session held the ledger when the close began: this is its last
    /// assessment, and it is released afterwards.
    pub released: bool,
    /// Cells found tagged with another epoch (never expected).
    pub stray_cells: u64,
}

/// One close, as a whole. The service reads `end_ns`; tests the rest.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Closed {
    pub epoch: u64,
    pub start_ns: u64,
    pub end_ns: u64,
    pub length_ns: u64,
    /// Ledgers assessed.
    pub assessed: usize,
    /// Of those, released.
    pub released: usize,
}

/// Maxima over fully closed epochs since the last [`Registry::take_report`]:
/// the raw peak and the share of one window, each the largest of its own
/// (they may come from different epochs). Not what the budget decides by: a
/// share above the limit here is one window's and need not be a crossing.
/// Zero when nothing closed. `epochs` is for tests.
///
/// Kept apart from the registry's lock (see [`Registry::take_report`]): a
/// close publishes its epoch's contribution after releasing the lock, so an
/// epoch whose close stopped before that publication (a service thread
/// stalled or detached at shutdown) is in no report, as if not yet closed.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Report {
    pub peak_ns: u64,
    pub share_ppm: u64,
    /// Epochs closed.
    pub epochs: u64,
}

impl Report {
    /// `self` and `other` as one report: the maxima of each, the epochs
    /// of both.
    fn merged(self, other: Self) -> Self {
        Self {
            peak_ns: self.peak_ns.max(other.peak_ns),
            share_ppm: self.share_ppm.max(other.share_ppm),
            epochs: self.epochs.saturating_add(other.epochs),
        }
    }
}

/// The published epoch, alone on its line: read by every tap.
#[repr(align(128))]
struct EpochWord(AtomicU64);

/// A ledger as the registry keeps it: with its cells' windows and what the
/// current close found. Service only, under the registry's lock; never seen
/// by a publisher.
struct Entry {
    ledger: Arc<Ledger>,
    /// One per cell of the ledger, in its order.
    tracks: Vec<Track>,
    /// The current close: no session held the ledger when it began.
    released: bool,
    /// The current close: the cell of the largest spend.
    peak: Window,
    /// The current close: the cell of the largest share of its window.
    worst: Window,
}

impl Entry {
    /// Once per close: judges every cell over its last five windows, unless
    /// the ledger is pending, and returns the one that stands for the
    /// ledger. The next close finds no history after a pending epoch or the
    /// last exactly timed one.
    fn judge(&mut self, phase: Phase, window_ns: u64, ppm: u64) -> Judged {
        let mut judged = Judged::new(0, Share::default(), ppm);
        if phase != Phase::Pending {
            for (cell, track) in self.tracks.iter_mut().enumerate() {
                let candidate = Judged::new(cell, track.judge(), ppm);
                if cell == 0 || candidate.before(&judged) {
                    judged = candidate;
                }
            }
        }
        if matches!(phase, Phase::Pending | Phase::Exact { last: true }) {
            for track in &mut self.tracks {
                track.earlier = Track::nothing(window_ns);
            }
        }
        judged
    }
}

struct State {
    /// The open epoch.
    epoch: u64,
    /// Its start: the end `G` of the previous one, or the registry's
    /// construction.
    start_ns: u64,
    /// Every ledger not yet released.
    ledgers: Vec<Entry>,
    stray_cells: u64,
    /// Serials given so far.
    serials: u64,
}

/// The host's epochs and the ledgers of every generation not yet released
/// (see the [module docs](self)). No reference to the host, a session, a
/// region or a ring.
pub(crate) struct Registry {
    epoch: EpochWord,
    window_ns: u64,
    ppm: u64,
    /// Cells per ledger: the statistics slots and the overflow slot.
    cells: usize,
    state: Mutex<State>,
    /// The [`Report`] of the epochs closed and published since the last
    /// take, whole: written only by [`Registry::close`] (the service),
    /// after it has released `state`, and drained as a whole by
    /// [`Registry::take_report`]. Never behind `state`.
    closed: ArcSwapOption<Report>,
}

impl Registry {
    /// Opens epoch [`FIRST_EPOCH`] at `start_ns`, before any call is
    /// served. `stat_slots` owned statistics slots; `window_ns` the
    /// shortest epoch (the host admits at least one second).
    pub(crate) fn new(
        _proof: LockFree,
        stat_slots: usize,
        window_ns: u64,
        ppm: u64,
        start_ns: u64,
    ) -> Result<Self, EpochError> {
        Self::starting_at(FIRST_EPOCH, stat_slots, window_ns, ppm, start_ns)
    }

    fn starting_at(
        epoch: u64,
        stat_slots: usize,
        window_ns: u64,
        ppm: u64,
        start_ns: u64,
    ) -> Result<Self, EpochError> {
        if window_ns == 0 {
            return Err(EpochError::Config);
        }
        let cells = stat_slots.checked_add(1).ok_or(EpochError::Config)?;
        Ok(Self {
            epoch: EpochWord(AtomicU64::new(epoch)),
            window_ns,
            ppm,
            cells,
            state: Mutex::new(State {
                epoch,
                start_ns,
                ledgers: Vec::new(),
                stray_cells: 0,
                serials: 0,
            }),
            closed: ArcSwapOption::const_empty(),
        })
    }

    /// The published epoch: the one relaxed load of a tap's entry.
    #[inline(always)]
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.0.load(Relaxed)
    }

    pub(crate) fn window_ns(&self) -> u64 {
        self.window_ns
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn ppm(&self) -> u64 {
        self.ppm
    }

    /// `(open epoch, its start)`.
    pub(crate) fn open(&self) -> (u64, u64) {
        let state = lock(&self.state);
        (state.epoch, state.start_ns)
    }

    /// Ledgers not yet released.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn retained(&self) -> usize {
        lock(&self.state).ledgers.len()
    }

    /// Cells found tagged with another epoch at a close, so far.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn stray_cells(&self) -> u64 {
        lock(&self.state).stray_cells
    }

    /// The ledger of a new session `generation`, its cells open in the
    /// current epoch, kept until a close finds it released. On the session
    /// thread, before the session is visible to any publisher: an
    /// allocation failure refuses the attach. Several generations may be
    /// registered in one epoch; each cell's first window starts at that
    /// epoch's start.
    pub(crate) fn register(&self, generation: u64) -> Result<Arc<Ledger>, EpochError> {
        let mut cells = Vec::new();
        cells
            .try_reserve_exact(self.cells)
            .map_err(|_| EpochError::Alloc)?;
        let mut tracks = Vec::new();
        tracks
            .try_reserve_exact(self.cells)
            .map_err(|_| EpochError::Alloc)?;
        let mut state = lock(&self.state);
        state
            .ledgers
            .try_reserve(1)
            .map_err(|_| EpochError::Alloc)?;
        let serial = state.serials.checked_add(1).ok_or(EpochError::Config)?;
        state.serials = serial;
        // Not yet visible to any publisher: the session that carries the
        // ledger is published after this returns.
        let open = pack(state.epoch, 0);
        cells.extend((0..self.cells).map(|_| Cell(AtomicU128::new(open))));
        // Within the reserved capacity: no allocation.
        tracks.resize(self.cells, Track::new(state.start_ns, self.window_ns));
        let ledger = Arc::new(Ledger {
            generation,
            serial,
            cells,
            crossed_epoch: AtomicU64::new(0),
            exact_from: AtomicU64::new(0),
            judged: JudgedWord(AtomicU64::new(0)),
        });
        state.ledgers.push(Entry {
            ledger: Arc::clone(&ledger),
            tracks,
            released: false,
            peak: Window::default(),
            worst: Window::default(),
        });
        Ok(ledger)
    }

    /// Closes the open epoch if `due_ns`, the service round's reading, is
    /// at least one window past its start; `None` otherwise (a reading
    /// before the start included), without calling `clock`. `due_ns` only
    /// decides that: every window is bounded by `clock`, called under the
    /// registry's lock once before the first cell's swap (if there is a
    /// ledger), right after each cell's swap, and once after the last (see
    /// the [module docs](self) for the order). `clock` and `each` (every
    /// ledger's assessment) run under the registry's lock: neither may call
    /// back into the registry.
    pub(crate) fn close(
        &self,
        due_ns: u64,
        mut clock: impl FnMut() -> u64,
        mut each: impl FnMut(&Assessment),
    ) -> Option<Closed> {
        let mut state = lock(&self.state);
        if due_ns.saturating_sub(state.start_ns) < self.window_ns {
            return None;
        }
        let closing = state.epoch;
        let next = closing.checked_add(1)?;
        let mut stray = 0u64;
        // The last reading before the next swap, raw: the first one is taken
        // here; then each swap's own reading serves the next swap, across
        // ledgers too. Without a ledger there is no swap: not read, not used.
        let mut reading = if state.ledgers.is_empty() {
            due_ns
        } else {
            clock()
        };
        // `G`: never before the due reading.
        let mut end_ns = due_ns;
        for entry in &mut state.ledgers {
            // Only the registry's reference left: every session that held
            // the ledger is gone, and with it every pin of a publisher that
            // charged it. The fence makes their charges visible below.
            entry.released = Arc::strong_count(&entry.ledger) == 1;
            if entry.released {
                fence(Acquire);
            }
            let cells = entry.ledger.cells.iter().zip(entry.tracks.iter_mut());
            for (index, (cell, track)) in cells.enumerate() {
                // The swap is between two readings: this cell's window in
                // `next` begins at the one before it, its window in `closing`
                // ends at the one after it. Ordered, and never before the
                // window's start, whatever an injected clock does.
                let next_start = reading.max(track.start_ns);
                let (spend_ns, strayed) = rotate(cell, closing, next);
                reading = clock();
                let cell_end = reading.max(next_start);
                let window = Window {
                    cell: index,
                    start_ns: track.start_ns,
                    end_ns: cell_end,
                    spend_ns,
                };
                track.start_ns = next_start;
                // Judged after the publication: time spent here is in the
                // next cell's window.
                track.closed = Sample {
                    spend_ns,
                    length_ns: window.length_ns(),
                };
                end_ns = end_ns.max(cell_end);
                if index == 0 || window.spend_ns > entry.peak.spend_ns {
                    entry.peak = window;
                }
                if index == 0 || window.heavier(&entry.worst) {
                    entry.worst = window;
                }
                stray = stray.saturating_add(u64::from(strayed));
            }
        }
        // After the last swap, before the publication: with no ledger, the
        // epoch still ends at the service's time, not the due reading.
        let end_ns = clock().max(end_ns);
        // After every swap: a tap that reads `next` charges `next` or later.
        self.epoch.0.store(next, Release);
        let start_ns = state.start_ns;
        let length_ns = end_ns.saturating_sub(start_ns);
        state.epoch = next;
        state.start_ns = end_ns;
        state.stray_cells = state.stray_cells.saturating_add(stray);
        let mut closed = Closed {
            epoch: closing,
            start_ns,
            end_ns,
            length_ns,
            assessed: 0,
            released: 0,
        };
        // This epoch's contribution alone; merged into the published report
        // once the lock is released.
        let mut report = Report {
            epochs: 1,
            ..Report::default()
        };
        for entry in &mut state.ledgers {
            let phase = entry.ledger.phase(closing);
            let judged = entry.judge(phase, self.window_ns, self.ppm);
            let ledger = &entry.ledger;
            let worst = entry.worst;
            let exact = matches!(phase, Phase::Exact { .. });
            let suspected = phase == Phase::Sampled && judged.over && ledger.suspect(closing);
            let crossed = exact && judged.over;
            let first_crossing = crossed && ledger.crossed_epoch.load(Relaxed) == 0;
            if first_crossing {
                ledger.crossed_epoch.store(closing, Relaxed);
            }
            if phase != Phase::Pending {
                ledger.judged.store(LastJudged {
                    share_ppm: judged.share_ppm,
                    exact,
                });
            }
            let share = worst.share_ppm();
            let peak_ns = entry.peak.spend_ns;
            report.peak_ns = report.peak_ns.max(peak_ns);
            report.share_ppm = report.share_ppm.max(share);
            closed.assessed = closed.assessed.saturating_add(1);
            closed.released = closed.released.saturating_add(usize::from(entry.released));
            each(&Assessment {
                generation: ledger.generation,
                ledger: ledger.serial,
                epoch: closing,
                start_ns,
                end_ns,
                length_ns,
                ppm: self.ppm,
                peak_ns,
                peak_cell: entry.peak.cell,
                worst,
                phase,
                judged,
                suspected,
                crossed,
                first_crossing,
                share_ppm: share,
                released: entry.released,
                stray_cells: stray,
            });
        }
        // Released after their last assessment; freed here, on the service.
        state.ledgers.retain(|entry| !entry.released);
        drop(state);
        self.publish_report(report);
        Some(closed)
    }

    /// Merges one closed epoch's `report` into the published one. On the
    /// service only (the one writer), never under `state`: a take between
    /// this load and its swap makes the swap retry against the emptied
    /// report, so each epoch is in exactly one take, whole.
    #[cold]
    fn publish_report(&self, report: Report) {
        let _previous = self.closed.rcu(|current| {
            let merged = current
                .as_deref()
                .copied()
                .unwrap_or_default()
                .merged(report);
            Some(Arc::new(merged))
        });
    }

    /// The maxima of [`Report`] since the last take, and starts afresh.
    /// The open epoch is in neither. One atomic swap: never waits for the
    /// registry's lock, whatever holds it (a registration or a close
    /// stalled inside it), so the final datapoint of a shutdown does not.
    pub(crate) fn take_report(&self) -> Report {
        self.closed
            .swap(None)
            .map_or_else(Report::default, |report| *report)
    }

    /// Instrumentation only, never a basis for a detach or a public metric:
    /// the open epoch's largest spend so far in each ledger, read without
    /// closing anything, with the length so far since the epoch's start.
    /// An approximation: the close judges each cell against its own window,
    /// which may have begun before the epoch's start (never after it).
    #[cfg(feature = "dev-context-only-utils")]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn observe_open(&self, now_ns: u64, mut each: impl FnMut(u64, u64, u64, u64)) {
        let state = lock(&self.state);
        let length_ns = now_ns.saturating_sub(state.start_ns);
        for Entry { ledger, .. } in &state.ledgers {
            let peak = ledger
                .cells
                .iter()
                .map(|cell| unpack(cell.0.load(Relaxed)))
                .filter(|(epoch, _)| *epoch == state.epoch)
                .map(|(_, spend)| spend)
                .max()
                .unwrap_or(0);
            each(ledger.generation, state.epoch, peak, length_ns);
        }
    }
}

#[cfg(all(test, not(loom)))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
// Named for rustfmt, which follows this from `tests/epoch_loom.rs` too and
// does not evaluate the `cfg`.
#[path = "epoch/tests.rs"]
mod tests;
