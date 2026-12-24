//! The sampled `TX_COMMIT` tap of the adjacent-owner encoder (design 26.4,
//! 26.5, section 4.5). Its windowed mode is the validator's `TX_COMMIT`
//! route on a host with service windows ([`Host::new_validator`] where
//! 128-bit CAS is lock-free); on a stock host the validator keeps the
//! staged [`Publisher::tap`] route. Nothing here changes [`Tap`](super::Tap),
//! [`Publisher::tap`], the generic [`Offered::finish`], the ring 2 batch
//! [`Tally`](super::Tally) or the fixed rings.
//!
//! A [`TxTap`] pins what a `Tap` pins, in the same order, and offers and
//! commits each record through the target's own [`publish_record`] and
//! [`complete_record`](super::complete_record): the same offer, the same
//! accepted-loss sequencing (`count_lost` first, then the cause), the same
//! [`FillError`] classification and the same commit. Three things differ:
//!
//! - its `fill` gets the ring's private buffer, as it was left, together
//!   with the reservation ([`TxTap::publish`]), so small fields can be
//!   grouped privately and appended while account data goes straight in;
//! - the [`Offered`] it gets back is finished by [`Offered::finish_by`],
//!   which writes the counters that belong to the publisher's slot
//!   (published, a full ring, stale) through the exclusive writer of the
//!   slot its publisher holds (`crate::stats::SlotWriter`: plain stores for
//!   an owned slot, read-modify-writes for the shared overflow slot) and
//!   leaves the host-wide failure counters to [`Counted::apply`], then runs
//!   the record's one owed wake step with the record's own timestamp;
//! - it is charged in two parts around one decision stamp (below).
//!
//! # A refused direct `fill`
//!
//! [`TxCommitDirectError`] maps onto the target's [`FillError`] through its
//! own `From<DirectError>`: a value the wire refuses ([`Body`] or
//! [`Write`] with anything but `NoSpace`) is [`Publish::Cancelled`];
//! `NoSpace`, any ring error (`BadLength` included) and a record that is not
//! what was announced ([`Inconsistent`]) are [`Publish::Failed`]. All of
//! them follow an accepted offer: the ring counts one loss and uses one
//! sequence, the cause is counted once, and the wake step is owed.
//!
//! [`Body`]: TxCommitDirectError::Body
//! [`Write`]: TxCommitDirectError::Write
//! [`Inconsistent`]: TxCommitDirectError::Inconsistent
//!
//! # The sampled tap (design 26.5)
//!
//! A [`TxTap`] has a mode, a const parameter; [`Publisher::sampled_tx_tap`]
//! returns it. Mode 1 is the candidate. A commit call is charged in two
//! parts around one decision stamp:
//!
//! - **Selection of the sample.** Every publisher numbers its attached
//!   sampled taps from 0 (the ordinal, a wrapping `u64`). Ordinals come in
//!   blocks of 64: block `b` is `64b..64b+64`, and exactly one of them, at
//!   position `p(b)` in the block, is sampled. `p(b)` is drawn afresh for
//!   every block, the first included, as the low 6 bits of the `b`-th
//!   output (from 0) of SplitMix64 started at the publisher's seed: a pure
//!   function of the seed and the block index (the Weyl state of output
//!   `b` is `seed + (b + 1)·γ`), so a draw is never consumed twice or
//!   skipped and can be replayed from `(seed, ordinal)` alone. 64 divides
//!   2⁶⁴, so a wrap of the ordinal returns to block 0 and its position.
//!   Nothing the caller passes and nothing a call turns out to be (hit,
//!   miss, size) reaches the draw.
//! - **The seed** is SplitMix64 of the monotonic clock value the
//!   publisher's construction already read for its token bucket, mixed with
//!   its statistics slot index; no pointer, and no new clock read, system
//!   call, lock or allocation. It is kept by the first admitted draw, not
//!   before (an entry refused before it computes the same seed again).
//! - **The draw** is made when a tap finds its block is not the one last
//!   drawn (a shift, a compare and a predictable branch per call; the mix,
//!   one per 64 attached calls, is out of line). It is made after the
//!   activity check and before the entry stamp, so it is never charged,
//!   and kept only by an admitted entry.
//!   The ordinal, the drawn block and its position belong to the
//!   publisher, not the session: an unfinished block carries over a
//!   session replacement. A new publisher (a new installation epoch on a
//!   thread) starts again from ordinal 0 with a seed of its own.
//! - **A tap that does not attach takes no ordinal.** An inactive host
//!   returns before the sampler is touched; so does a reentrant call, which
//!   `with_publisher` refuses before the publisher is reached. The pins are
//!   taken by `Publisher::pin_admitted`, which looks at the gate again
//!   with the session pinned. Two refusals, each `None` after the draw of
//!   the ordinal's block and, if that ordinal is the sampled one, after its
//!   entry stamp (one clock read wasted), with no ordinal taken and nothing
//!   charged or counted: admission refused there (the gate closed since the
//!   check: a detach or a stop) keeps nothing, not even the draw; admission
//!   granted but no session pinned (the gate still open: the race of a
//!   detach) keeps the draw, cached so the retry uses the same position.
//! - **Stamps.** A sampled tap stamps its entry after the activity check,
//!   before the session and filter loads. [`TxTap::decide`], called once
//!   the call's selection is complete, stamps the decision on a sampled tap
//!   or a hit (`matching > 0`); the drop stamps the end on a hit only. So
//!   an unsampled miss reads no tap clock, an unsampled hit and a sampled
//!   miss two, a sampled hit three.
//! - **Charge.** At the drop, before the pins are released, one quota
//!   charge ([`crate::quota::TapQuota::charge_parts`]): the prefix
//!   `[entry, decision)` at weight 64 if sampled, the suffix `[decision,
//!   end)` at weight 1 if a hit. `taps` is counted once whatever happened,
//!   `tap_ns` gets the same weighted sum (saturating; the cumulative counter
//!   wraps as it always did), `max_window_tap_ns` the charge's peak (a
//!   `fetch_max` whoever counts: `mevStatus` swaps it). The charge that
//!   closes the first window to leave this thread over budget, judged with
//!   the four before it, posts a budget detach naming the pinned
//!   generation. A tap dropped before its decision is a miss decided at the
//!   drop.
//! - **Nothing shared is written before the decision.** `filtered`, the
//!   plan fallback count and the sequence reservation are arguments and
//!   results of [`TxTap::decide`] (and [`TxTap::decide_oversized`]),
//!   written after its stamp; a sampled tap has no other way to write them.
//!   Records are published only after it (checked in debug builds).
//!
//! Modes 2, 3 and 4 (feature `dev-context-only-utils`) are test
//! instrumentation: modes 2 and 4 read a thread-local counting clock
//! instead of the monotonic one, and all three record each tap's charge for
//! [`Publisher::take_tx_charge`]. Mode 4 is the archived comparator of the
//! permanent phase: the ordinal is sampled when `ordinal mod 64` is a phase
//! set with [`Publisher::set_tx_sample_phase`]; it neither draws nor reads
//! the seed. Each mode is a separate instantiation: mode 1 has no counting
//! clock, no record and no phase comparison, not even as a branch.
//!
//! Modes 1 to 4 charge the stock per-thread budget, so they are refused
//! (`None`, counted in dev builds) on a host with service windows. Mode 1
//! is kept as the archived control of the benches; no validator route
//! instantiates it. Design 26.5.3 does not cover these modes: their weighted
//! estimate can still end a session by itself. The validator's stock
//! fallback uses the ordinary tap, which times every call.
//!
//! # The windowed tap (service epochs)
//!
//! Mode [`Publisher::TX_TAP_WINDOWED`] is the validator's route on a host
//! with service windows ([`Host::new_validator`] where 128-bit CAS is
//! lock-free; [`Publisher::has_service_windows`]). It is refused, the same
//! way, on a stock host, which the validator's dispatch never asks it on.
//! Its charge goes to the pinned session's ledger
//! (`crate::epoch`), the one budget every other tap of the publisher
//! charges too. Its sampler follows the service's epochs:
//!
//! - **Entry.** After the activity check, one relaxed load of the host
//!   epoch. If it differs from the epoch the publisher last saw, the call
//!   is the new epoch's first, an exact one; once admitted (with or without
//!   a session pinned), a cold step records the transition (below) and
//!   restarts the epoch's phase: the epoch's first ordinal is the next one,
//!   no exact call is used and no block is current. Nothing else is read or
//!   written per call.
//! - **Exact timing** (design 26.5.3). The same cold step, with the session
//!   pinned, asks its ledger whether the epoch is timed exactly. If so, the
//!   call begins an exact phase: every call of it is exact, however many
//!   there are. To keep the one compare at the entry, the sampler holds no
//!   epoch then (`REENTER`), so that every call of the phase takes the cold
//!   step, which asks again. The call that finds the epoch, the session or
//!   its timing changed begins an ordinary phase or another exact one. A
//!   charge that lands in an exactly timed epoch before this publisher saw
//!   it at an entry sends the next call there too. And a call that the
//!   sampler had admitted past the timed calls of an ordinary phase counts
//!   in such an epoch as nothing (`crate::epoch`): weighted, unsampled, and
//!   also the 64th timed one, which its sampler cannot tell from them.
//! - **Weights.** The first 64 attached calls of each epoch, per
//!   publisher, are exact: the prefix is stamped and charged at weight 1.
//!   After them come blocks of 64 calls; on entering a block the sampler
//!   computes one fresh position, `p = sample_position(seed, draws)` for the
//!   publisher's lifetime draw count `draws`, and the call at offset `p` of
//!   the block is charged at weight 64. Every other call is unsampled
//!   (weight 0): no prefix stamp. A block cut short by the next epoch
//!   keeps its draw; the next epoch starts afresh with 64 exact calls.
//! - **Tentative, then committed.** The weight, and for a new block its
//!   position, are decided before the pins are loaded, from state alone.
//!   An entry refused by `Publisher::pin_admitted` (the gate closed)
//!   commits nothing; the next entry sees the same transition and computes
//!   the same prospective draw again. An admitted entry commits an
//!   observed epoch's phase and transition; only an admitted, attached call
//!   (a session pinned) commits its ordinal, the block's first ordinal and
//!   position, `draws + 1` for a new block, `exact_used + 1` for an exact
//!   call, the seed. An admitted entry that finds no session commits
//!   nothing else and recomputes the same prospective draw next time.
//! - **Lifetime state.** The seed, the ordinal and `draws` belong to the
//!   publisher: they continue across epochs and session replacements, and a
//!   replacement within an epoch keeps its phase.
//! - **Stamps.** An exact or weighted call stamps its entry before the
//!   pins and its decision in [`TxTap::decide`]; a hit (any weight) stamps
//!   its decision and its end; a weighted or exact miss's end is its
//!   decision. So: weighted or exact hit 3 tap-clock reads, weighted or
//!   exact miss 2, unsampled hit 2, unsampled miss 0.
//! - **Charge.** At the drop, before the pins are released, one charge of
//!   `weight · prefix + suffix` (the suffix of a hit only) as one unit to
//!   the ledger of the pinned generation, for the epoch read at entry
//!   (it lands there, or carries whole into the next epoch once if the
//!   service closed it meanwhile; what lands in an exactly timed epoch is
//!   above). `taps` is counted once per attached call
//!   and `tap_ns` gets the same amount. No charge (and no fence) for a
//!   zero amount. Nothing is posted here: `mevStatus` assesses and
//!   detaches.
//! - **Transitions.** Each phase begun at an entry is
//!   `(epoch, attached_at, draws_at, exact)`: the next ordinal and the
//!   lifetime draws before it, and whether it is an exact one. The calls of
//!   an exact phase after the first add no entry. It is pushed to a log reserved beforehand
//!   ([`Publisher::reserve_tx_window_log`]) while below its capacity, and
//!   otherwise only counted as overflow: no call allocates. With the seed
//!   and [`Publisher::tx_sample_position`] the log replays every call's
//!   weight: call `o` of a phase that began at `attached_at = a` is exact
//!   if the phase is or `o - a < 64`, and otherwise in block `j = (o - a - 64) / 64` with
//!   draw `draws_at + j`. A repeated `attached_at` is an observation no
//!   attach followed.
//!
//! Modes [`Publisher::TX_TAP_WINDOWED_COUNTED`] (the counting clock),
//! [`Publisher::TX_TAP_WINDOWED_LOGGED`] (the monotonic clock) and
//! [`Publisher::TX_TAP_WINDOWED_REFERENCE`] (also stamps every unsampled
//! prefix, never charged) are diagnostics (feature
//! `dev-context-only-utils`): each records its call's [`TxWindowCharge`],
//! and all charge exactly what the native mode would for the same stamps.

use {
    super::{
        Claim, Counted, FeedReservation, FillError, Offered, Publish, Publisher, publish_record,
    },
    crate::{
        filter::Filter,
        host::{Host, PoolRing, monotonic_ns},
        quota::Part,
        session::Session,
        stats::{Accounting, StatSlot},
    },
    arc_swap::Guard,
    mev_api::{
        layout::Limits,
        park::TokenBucket,
        wire::{DirectError, KIND_TX_COMMIT, TxCommitDirectError},
    },
    std::{
        collections::TryReserveError,
        sync::{
            Arc,
            atomic::{AtomicU64, Ordering::Relaxed},
        },
    },
};

/// The sampled tap on the monotonic clock: the candidate.
const SAMPLED: u8 = 1;
/// The sampled tap on the counting clock, its charges recorded.
#[cfg(feature = "dev-context-only-utils")]
const COUNTED: u8 = 2;
/// The sampled tap on the monotonic clock, its charges recorded.
#[cfg(feature = "dev-context-only-utils")]
const LOGGED: u8 = 3;
/// The permanent-phase comparator on the counting clock, its charges
/// recorded.
#[cfg(feature = "dev-context-only-utils")]
const FIXED_PHASE: u8 = 4;
/// The windowed tap on the monotonic clock: the candidate on a host with
/// service windows.
const WINDOWED: u8 = 5;
/// The windowed tap on the counting clock, its charges recorded.
#[cfg(feature = "dev-context-only-utils")]
const WINDOWED_COUNTED: u8 = 6;
/// The windowed tap on the monotonic clock, its charges recorded.
#[cfg(feature = "dev-context-only-utils")]
const WINDOWED_LOGGED: u8 = 7;
/// The windowed tap on the monotonic clock, every prefix stamped (only the
/// native ones charged), its charges recorded.
#[cfg(feature = "dev-context-only-utils")]
const WINDOWED_REFERENCE: u8 = 8;

/// Attached calls of each epoch charged exactly, per publisher.
const EXACT_CALLS: u8 = 64;
/// The weight of a weighted prefix of the windowed tap.
const WINDOW_WEIGHT: u8 = 64;
const _: () = assert!(WINDOW_WEIGHT as u64 == SAMPLE_WEIGHT);
const _: () = assert!(EXACT_CALLS as u64 == SAMPLE_PERIOD);

/// One attached call in this many is sampled.
const SAMPLE_PERIOD: u64 = 64;
/// `SAMPLE_PERIOD - 1`.
const SAMPLE_MASK: u64 = 0x3F;
/// `log2(SAMPLE_PERIOD)`: an ordinal's block is `ordinal >> SAMPLE_SHIFT`.
const SAMPLE_SHIFT: u32 = 6;
/// The weight of a sampled prefix.
const SAMPLE_WEIGHT: u64 = SAMPLE_PERIOD;
/// No block drawn yet: never a block index (those are below 2⁵⁸).
const NO_BLOCK: u64 = u64::MAX;
/// In [`Window::epoch`]: every entry goes through the cold step. No epoch
/// has this number, so the one compare of an entry also serves exact timing.
const REENTER: u64 = 0;
/// SplitMix64's Weyl increment γ.
const GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

/// Whether `mode` is a sampled mode this build has (stock or windowed).
const fn is_sampled(mode: u8) -> bool {
    #[cfg(feature = "dev-context-only-utils")]
    if mode == COUNTED || mode == LOGGED || mode == FIXED_PHASE {
        return true;
    }
    mode == SAMPLED || is_windowed(mode)
}

/// Whether `mode` is a windowed mode this build has.
const fn is_windowed(mode: u8) -> bool {
    #[cfg(feature = "dev-context-only-utils")]
    if mode == WINDOWED_COUNTED || mode == WINDOWED_LOGGED || mode == WINDOWED_REFERENCE {
        return true;
    }
    mode == WINDOWED
}

/// Whether `mode` stamps every prefix (the windowed reference).
const fn references(mode: u8) -> bool {
    #[cfg(feature = "dev-context-only-utils")]
    if mode == WINDOWED_REFERENCE {
        return true;
    }
    let _ = mode;
    false
}

/// Whether `mode` records its charges (stock modes 2 to 4).
#[cfg(feature = "dev-context-only-utils")]
const fn logs(mode: u8) -> bool {
    mode == COUNTED || mode == LOGGED || mode == FIXED_PHASE
}

/// Whether `mode` records a [`TxWindowCharge`] (the windowed diagnostics).
#[cfg(feature = "dev-context-only-utils")]
const fn window_logs(mode: u8) -> bool {
    mode == WINDOWED_COUNTED || mode == WINDOWED_LOGGED || mode == WINDOWED_REFERENCE
}

/// A tap stamp of mode `MODE`.
#[inline(always)]
fn stamp<const MODE: u8>() -> u64 {
    #[cfg(feature = "dev-context-only-utils")]
    if MODE == COUNTED || MODE == FIXED_PHASE || MODE == WINDOWED_COUNTED {
        return instrument::read_clock();
    }
    monotonic_ns()
}

/// SplitMix64's output for the Weyl state `value - γ`: `value` plus γ,
/// then the finalizer (every input bit reaches the low bits).
const fn splitmix64(value: u64) -> u64 {
    let mut x = value.wrapping_add(GAMMA);
    x = (x ^ x.wrapping_shr(30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ x.wrapping_shr(27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ x.wrapping_shr(31)
}

/// The sampled position of block `block` under `seed`: the low 6 bits of
/// output `block` (from 0) of SplitMix64 started at `seed`, whose Weyl
/// state is `seed + (block + 1)·γ`. The one draw function of the sampler.
const fn sample_position(seed: u64, block: u64) -> u8 {
    let output = splitmix64(seed.wrapping_add(block.wrapping_mul(GAMMA)));
    // Six bits: always fits.
    (output & SAMPLE_MASK) as u8
}

/// The seed of a publisher constructed at `born_ns` (the clock value read
/// for its token bucket) that counts into statistics slot `slot`.
const fn sample_seed(born_ns: u64, slot: u64) -> u64 {
    splitmix64(born_ns ^ splitmix64(slot).rotate_left(32))
}

/// A publisher's sampling state (see the [module docs](self)).
pub(super) struct Sampler {
    /// Attached sampled taps so far, the next one's ordinal; wraps.
    attached: u64,
    /// The block whose position is `position`, or [`NO_BLOCK`].
    drawn_block: u64,
    /// The seed, once `seeded`.
    seed: u64,
    /// The clock value the publisher's construction read.
    born_ns: u64,
    /// `p(drawn_block)`, `0..64`.
    position: u8,
    seeded: bool,
    /// The seed was set by [`Publisher::set_tx_sample_seed`].
    #[cfg(feature = "dev-context-only-utils")]
    explicit: bool,
    /// The phase of the mode 4 comparator, `0..64`.
    #[cfg(feature = "dev-context-only-utils")]
    fixed_phase: u8,
    /// The windowed modes' epoch phase and lifetime draws.
    window: Window,
    /// Epoch transitions observed by the windowed modes, pushed only below
    /// the capacity [`Publisher::reserve_tx_window_log`] reserved.
    window_log: Vec<TxWindowTransition>,
    /// Transitions not kept for want of capacity.
    window_log_overflow: u64,
    /// The host epoch of the last phase begun; 0 before any. `window.epoch`
    /// unless that is [`REENTER`].
    observed_epoch: u64,
    /// That phase is an exact one.
    exact_phase: bool,
}

impl Sampler {
    /// The state of a publisher constructed at `born_ns`, the clock value
    /// its construction read for its token bucket. No draw, no seed yet.
    pub(super) const fn new(born_ns: u64) -> Self {
        Self {
            attached: 0,
            drawn_block: NO_BLOCK,
            seed: 0,
            born_ns,
            position: 0,
            seeded: false,
            #[cfg(feature = "dev-context-only-utils")]
            explicit: false,
            #[cfg(feature = "dev-context-only-utils")]
            fixed_phase: 0,
            window: Window {
                epoch: REENTER,
                epoch_first_ordinal: 0,
                draws: 0,
                block_first_ordinal: 0,
                exact_used: 0,
                position: None,
            },
            window_log: Vec::new(),
            window_log_overflow: 0,
            observed_epoch: 0,
            exact_phase: false,
        }
    }

    /// Whether the call in progress was admitted past the exact calls of a
    /// sampled phase, so that its charge can have weight 64. Also true of the
    /// last of those exact calls. Never true of a call of an exact phase.
    pub(super) fn in_sampled_phase(&self) -> bool {
        self.window.epoch != REENTER && self.window.exact_used == EXACT_CALLS
    }

    /// Sends the next windowed entry through the cold step that decides its
    /// phase, whatever epoch it reads.
    pub(super) fn reenter(&mut self) {
        self.window.epoch = REENTER;
    }

    /// Whether the seed was set explicitly.
    #[cfg(feature = "dev-context-only-utils")]
    fn explicit(&self) -> bool {
        self.explicit
    }

    /// Only a dev build can set the seed.
    #[cfg(not(feature = "dev-context-only-utils"))]
    fn explicit(&self) -> bool {
        false
    }
}

/// The windowed sampler's state (see the [module docs](self)). Epoch 0 is
/// never published, so the first windowed entry always observes a
/// transition.
#[derive(Clone, Copy)]
struct Window {
    /// The host epoch of the current sampled phase, or [`REENTER`].
    epoch: u64,
    /// The ordinal the first attached call of `epoch` took or will take.
    epoch_first_ordinal: u64,
    /// Lifetime draws committed: the next block's draw index.
    draws: u64,
    /// The first ordinal of the current block.
    block_first_ordinal: u64,
    /// Exact calls of `epoch` attached so far, up to [`EXACT_CALLS`].
    exact_used: u8,
    /// The weighted offset of the current block; `None` before its first
    /// call in `epoch`.
    position: Option<u8>,
}

/// The windowed sampler's state, for replay: read it outside timed work.
/// The position of 0-based lifetime draw `d` is
/// [`Publisher::tx_sample_position`]`(seed, d)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxWindowCheckpoint {
    /// `None` before the first draw of a publisher with no explicit seed.
    pub seed: Option<u64>,
    /// The seed was set with `Publisher::set_tx_sample_seed`.
    pub explicit: bool,
    /// Attached sampled calls so far: the next call's ordinal.
    pub attached: u64,
    /// The host epoch last observed at an entry; 0 before any.
    pub epoch: u64,
    /// The phase begun there is an exact one.
    pub exact_phase: bool,
    /// The ordinal of the epoch's first attached call.
    pub epoch_first_ordinal: u64,
    /// Exact calls attached in `epoch`, up to 64.
    pub exact_used: u8,
    /// Lifetime draws committed.
    pub draws: u64,
    /// The weighted offset of the current block, if one is current.
    pub position: Option<u8>,
    /// The first ordinal of the current block (stale when `position` is
    /// `None`).
    pub block_first_ordinal: u64,
}

/// One epoch transition a windowed entry observed, before it took its next
/// ordinal or draw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxWindowTransition {
    /// The host epoch observed.
    pub epoch: u64,
    /// The publisher's next ordinal then.
    pub attached_at: u64,
    /// Its lifetime draws committed then.
    pub draws_at: u64,
    /// The phase is an exact one: every call of it has weight 1.
    pub exact: bool,
}

/// One attached windowed call's charge (diagnostic modes only; see
/// [`Publisher::take_tx_window_charge`]).
#[cfg(feature = "dev-context-only-utils")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxWindowCharge {
    /// The pinned session's generation.
    pub generation: u64,
    /// The host epoch read at entry.
    pub entry_epoch: u64,
    /// The epoch the charge landed in; `entry_epoch` when nothing was
    /// charged.
    pub receipt_epoch: u64,
    /// The call's 0-based lifetime ordinal.
    pub ordinal: u64,
    /// 1 exact, 64 weighted, 0 unsampled.
    pub weight: u8,
    /// The call selected records (a hit): its suffix is charged.
    pub selected: bool,
    /// The raw prefix charged at `weight`; 0 when not taken.
    pub prefix_ns: u64,
    /// The raw suffix; 0 on a miss.
    pub suffix_ns: u64,
    /// The prefix of every call, charged or not (the reference mode only).
    pub true_prefix_ns: Option<u64>,
    /// `weight · prefix_ns + suffix_ns`: what was charged.
    pub amount: u64,
    /// The publisher's own spend in `(generation, receipt_epoch)` after
    /// this charge; 0 when nothing was charged.
    pub cumulative: u64,
}

/// The [`FillError`] of a refused direct `fill`: the target's own
/// classification of [`DirectError`] (see the [module docs](self)). A record
/// that is not what was announced is no value the wire refuses: `Failed`.
fn fill_error(error: TxCommitDirectError) -> FillError {
    match error {
        TxCommitDirectError::Body(error) | TxCommitDirectError::Write { error, .. } => {
            FillError::from(DirectError::Wire(error))
        }
        TxCommitDirectError::Ring(error) => FillError::from(DirectError::Ring(error)),
        TxCommitDirectError::Inconsistent(_) => FillError::Failed,
    }
}

impl Offered {
    /// [`Offered::finish`] for a [`TxTap`]: consumes the offer once, counts
    /// it once, then runs the wake step if one is owed, with the record's
    /// own `now_ns`, and returns its outcome. The counters of the
    /// publisher's slot (a publish, a full ring, a stale session) go through
    /// `stats`; the host-wide causes of a loss after the offer
    /// (`post_offer_cancelled`, `post_offer_failed`) and nothing at all go
    /// through [`Counted::apply`] unchanged. The wake step counts into the
    /// slot with read-modify-writes, as it always does.
    #[inline(always)]
    fn finish_by<A: Accounting>(
        self,
        host: &Host,
        session: &Session,
        bucket: &mut TokenBucket,
        stats: &A,
    ) -> Publish {
        match self.counted {
            Counted::Published(len) => stats.count_published(u64::from(len)),
            Counted::RingFull => stats.add(|slot| &slot.dropped_ring_full, 1),
            Counted::Stale => stats.add(|slot| &slot.stale, 1),
            counted @ (Counted::Nothing | Counted::Cancelled | Counted::Failed) => {
                counted.apply(host, stats.slot())
            }
        }
        if self.wake {
            host.wake_after(session, bucket, self.now_ns, stats.slot());
        }
        self.outcome
    }
}

impl Publisher {
    /// The mode of [`Self::sampled_tx_tap`] on the monotonic clock: the
    /// candidate.
    pub const TX_TAP_SAMPLED: u8 = SAMPLED;
    /// Instrumentation: the counting clock, charges recorded.
    #[cfg(feature = "dev-context-only-utils")]
    pub const TX_TAP_COUNTED: u8 = COUNTED;
    /// Instrumentation: the monotonic clock, charges recorded.
    #[cfg(feature = "dev-context-only-utils")]
    pub const TX_TAP_LOGGED: u8 = LOGGED;
    /// Instrumentation: the permanent-phase comparator, on the counting
    /// clock, charges recorded.
    #[cfg(feature = "dev-context-only-utils")]
    pub const TX_TAP_FIXED_PHASE: u8 = FIXED_PHASE;
    /// One attached sampled tap in this many has its prefix measured.
    pub const TX_SAMPLE_PERIOD: u64 = SAMPLE_PERIOD;
    /// The weight of a measured prefix.
    pub const TX_SAMPLE_WEIGHT: u64 = SAMPLE_WEIGHT;
    /// The windowed tap (service epochs) on the monotonic clock: the
    /// candidate on a host with service windows.
    pub const TX_TAP_WINDOWED: u8 = WINDOWED;
    /// Diagnostic: the windowed tap on the counting clock, charges recorded.
    #[cfg(feature = "dev-context-only-utils")]
    pub const TX_TAP_WINDOWED_COUNTED: u8 = WINDOWED_COUNTED;
    /// Diagnostic: the windowed tap on the monotonic clock, charges
    /// recorded.
    #[cfg(feature = "dev-context-only-utils")]
    pub const TX_TAP_WINDOWED_LOGGED: u8 = WINDOWED_LOGGED;
    /// Diagnostic: the windowed tap with every prefix stamped (charged as
    /// the native mode charges), charges recorded with the true prefix.
    #[cfg(feature = "dev-context-only-utils")]
    pub const TX_TAP_WINDOWED_REFERENCE: u8 = WINDOWED_REFERENCE;
    /// Exact calls at the start of each service epoch, per publisher.
    pub const TX_WINDOW_EXACT_CALLS: u64 = EXACT_CALLS as u64;

    /// The sampled `TX_COMMIT` tap of design 26.5 (see the [module
    /// docs](self)), in sampled mode `MODE`: the gate, the draw of a new
    /// block, the entry stamp if this call is sampled, the pins in
    /// [`Self::tap`]'s order. `None` when no session is attached; such a
    /// call takes no ordinal. Call it after the account store has
    /// completed.
    ///
    /// Modes 1 to 4 are always `None` on a host built with service windows
    /// ([`Host::new_validator`] where lock-free): they charge the stock
    /// budget. The windowed modes are always `None` on a stock host; the
    /// validator's dispatch, keyed on [`Publisher::has_service_windows`],
    /// never asks for one there. Each such refusal is counted in a dev
    /// build.
    #[inline(always)]
    pub fn sampled_tx_tap<const MODE: u8>(&mut self) -> Option<TxTap<'_, MODE>> {
        const { assert!(is_sampled(MODE), "not a sampled TxTap mode of this build") };
        if is_windowed(MODE) {
            return self.windowed_tx_tap::<MODE>();
        }
        if self.windows.is_some() {
            // These modes charge the stock budget; a host with service
            // windows budgets with its ledgers only. Refused, counted (dev),
            // so a pairing of the wrong mode and host fails visibly.
            #[cfg(feature = "dev-context-only-utils")]
            self.host.refuse_window_mode();
            return None;
        }
        if !self.host.is_active() {
            return None;
        }
        // Tentative until the admission: an entry refused there takes no
        // ordinal and caches no draw.
        let (sampled, drawn) = self.next_is_sampled::<MODE>();
        let start_ns = if sampled { stamp::<MODE>() } else { 0 };
        // The pin, held through the tap's accounting; `None`, with nothing
        // committed, if the gate closed meanwhile (design 25.6).
        let session = self.pin_admitted()?;
        // Admitted: the block's draw is kept, whether or not a session is
        // pinned (a pure function of the seed and the block, so the retry
        // of an entry that finds none uses the same position).
        self.keep_tx_sample_draw(drawn);
        // No session (the gate still open: the race of a detach): no
        // ordinal, nothing charged or counted.
        let filter = session.as_deref()?.filter.load();
        self.sampler.attached = self.sampler.attached.wrapping_add(1);
        Some(TxTap {
            publisher: self,
            filter,
            session,
            start_ns,
            decision_ns: 0,
            entry_epoch: 0,
            sampled,
            decided: false,
            hit: false,
            weight: 0,
        })
    }

    /// The windowed modes' [`Self::sampled_tx_tap`] (see the [module
    /// docs](self)): the gate, the one epoch load, the tentative weight,
    /// the entry stamp if exact, weighted or a reference, the admitted pins
    /// (`Publisher::pin_admitted`), the commit of an observed epoch's phase
    /// once admitted, then, with a session pinned, the commit of the
    /// ordinal and the sampler's state.
    #[inline(always)]
    fn windowed_tx_tap<const MODE: u8>(&mut self) -> Option<TxTap<'_, MODE>> {
        // A stock host: no ledger to charge. Refused, counted (dev).
        #[cfg(feature = "dev-context-only-utils")]
        if self.windows.is_none() {
            self.host.refuse_window_mode();
            return None;
        }
        #[cfg(not(feature = "dev-context-only-utils"))]
        self.windows.as_ref()?;
        if !self.host.is_active() {
            return None;
        }
        let entry_epoch = self.host.entry_epoch();
        // Tentative until the admission: a new epoch's phase restarts with
        // an exact call (no draw), so its plan needs no state change.
        let transition = entry_epoch != self.sampler.window.epoch;
        let (weight, drawn) = if transition {
            (1, None)
        } else {
            self.tx_window_plan()
        };
        let start_ns = if weight != 0 || references(MODE) {
            stamp::<MODE>()
        } else {
            0
        };
        // The pin, held through the tap's accounting; `None`, with no
        // phase, ordinal, exact use or draw committed, if the gate closed
        // meanwhile (design 25.6).
        let session = self.pin_admitted()?;
        // Admitted: an epoch transition seen is recorded and restarts the
        // phase, whether or not a session is pinned.
        if transition {
            self.observe_tx_window(entry_epoch, &session);
        }
        // No session (the gate still open: the race of a detach): no
        // ordinal, exact use or draw, nothing charged or counted.
        let filter = session.as_deref()?.filter.load();
        self.commit_tx_window(drawn);
        Some(TxTap {
            publisher: self,
            filter,
            session,
            start_ns,
            decision_ns: 0,
            entry_epoch,
            sampled: weight != 0,
            decided: false,
            hit: false,
            weight,
        })
    }

    /// The weight of the next attached windowed call, and the position of
    /// its block if it enters a new one (tentative: nothing is committed).
    #[inline(always)]
    fn tx_window_plan(&self) -> (u8, Option<u8>) {
        let window = &self.sampler.window;
        if window.exact_used < EXACT_CALLS {
            return (1, None);
        }
        let ordinal = self.sampler.attached;
        if let Some(position) = window.position {
            let offset = ordinal.wrapping_sub(window.block_first_ordinal);
            if offset < SAMPLE_PERIOD {
                let weight = if offset == u64::from(position) {
                    WINDOW_WEIGHT
                } else {
                    0
                };
                return (weight, None);
            }
        }
        // The first call of a new block: offset 0.
        let position = self.prospective_tx_window_draw();
        let weight = if position == 0 { WINDOW_WEIGHT } else { 0 };
        (weight, Some(position))
    }

    /// The position of the next lifetime draw, under the seed the publisher
    /// has or would mix. Recomputed, never consumed, by an entry that does
    /// not attach. Once per 64 attached calls.
    #[cold]
    #[inline(never)]
    fn prospective_tx_window_draw(&self) -> u8 {
        sample_position(self.tx_seed(), self.sampler.window.draws)
    }

    /// Commits an attached windowed call: its ordinal, and an exact call or
    /// a new block's draw (and the seed it was drawn under).
    #[inline(always)]
    fn commit_tx_window(&mut self, drawn: Option<u8>) {
        let ordinal = self.sampler.attached;
        self.sampler.attached = ordinal.wrapping_add(1);
        // A draw is planned only past the exact calls.
        if drawn.is_some() {
            self.ensure_tx_seed();
        }
        let window = &mut self.sampler.window;
        if window.exact_used < EXACT_CALLS {
            window.exact_used = window.exact_used.saturating_add(1);
        } else if let Some(position) = drawn {
            window.draws = window.draws.wrapping_add(1);
            window.block_first_ordinal = ordinal;
            window.position = Some(position);
        }
    }

    /// An entry is the first of a phase, or any of an exact phase: it saw
    /// host epoch `epoch` and pinned `session`. The session's ledger decides
    /// whether the phase is an exact one, at every such entry afresh, so a
    /// successor of a session under exact timing is sampled from its first
    /// call. A new phase is recorded (or counted); the later entries of an
    /// exact one are not. Before the entry takes an ordinal or a draw; no
    /// allocation.
    #[cold]
    #[inline(never)]
    fn observe_tx_window(&mut self, epoch: u64, session: &Guard<Option<Arc<Session>>>) {
        let exact = session
            .as_deref()
            .and_then(Session::ledger)
            .zip(self.windows.as_ref())
            .is_some_and(|(ledger, private)| private.enters_exactly(ledger, epoch));
        let sampler = &mut self.sampler;
        sampler.window.exact_used = 0;
        sampler.window.position = None;
        sampler.window.epoch = if exact { REENTER } else { epoch };
        if exact && sampler.exact_phase && sampler.observed_epoch == epoch {
            return;
        }
        sampler.observed_epoch = epoch;
        sampler.exact_phase = exact;
        sampler.window.epoch_first_ordinal = sampler.attached;
        let transition = TxWindowTransition {
            epoch,
            attached_at: sampler.attached,
            draws_at: sampler.window.draws,
            exact,
        };
        if sampler.window_log.len() < sampler.window_log.capacity() {
            sampler.window_log.push(transition);
        } else {
            sampler.window_log_overflow = sampler.window_log_overflow.saturating_add(1);
        }
    }

    /// The seed: the publisher's, or the one [`Self::ensure_tx_seed`]
    /// would mix (a pure function of its construction), without keeping it.
    #[inline(always)]
    fn tx_seed(&self) -> u64 {
        if self.sampler.seeded {
            return self.sampler.seed;
        }
        let slot = u64::try_from(self.stat.index()).unwrap_or(0);
        sample_seed(self.sampler.born_ns, slot)
    }

    /// Mixes the seed if there is none yet. Only an admitted entry's commit
    /// keeps it.
    #[inline(always)]
    fn ensure_tx_seed(&mut self) {
        if !self.sampler.seeded {
            self.sampler.seed = self.tx_seed();
            self.sampler.seeded = true;
        }
    }

    /// Reserves room for `cap` more epoch transitions of the windowed
    /// modes. Call it in cold setup, before the timed calls: a transition
    /// beyond the reserved capacity is only counted
    /// ([`Self::tx_window_log_overflow`]).
    pub fn reserve_tx_window_log(&mut self, cap: usize) -> Result<(), TryReserveError> {
        self.sampler.window_log.try_reserve_exact(cap)
    }

    /// The epoch transitions recorded so far, in order.
    pub fn tx_window_log(&self) -> &[TxWindowTransition] {
        &self.sampler.window_log
    }

    /// Epoch transitions not recorded for want of capacity.
    pub fn tx_window_log_overflow(&self) -> u64 {
        self.sampler.window_log_overflow
    }

    /// The windowed sampler's state, for replay. Read it outside timed
    /// work.
    pub fn tx_window_checkpoint(&self) -> TxWindowCheckpoint {
        let sampler = &self.sampler;
        let window = sampler.window;
        TxWindowCheckpoint {
            seed: sampler.seeded.then_some(sampler.seed),
            explicit: sampler.explicit(),
            attached: sampler.attached,
            epoch: sampler.observed_epoch,
            exact_phase: sampler.exact_phase,
            epoch_first_ordinal: window.epoch_first_ordinal,
            exact_used: window.exact_used,
            draws: window.draws,
            position: window.position,
            block_first_ordinal: window.block_first_ordinal,
        }
    }

    /// Whether the next attached sampled tap of mode `MODE` (ordinal
    /// `attached`) is sampled, and its block's draw if it is not the one
    /// drawn last (tentative: [`Self::keep_tx_sample_draw`] keeps it). Takes
    /// no ordinal.
    #[inline(always)]
    fn next_is_sampled<const MODE: u8>(&self) -> (bool, Option<(u64, u8)>) {
        let ordinal = self.sampler.attached;
        #[cfg(feature = "dev-context-only-utils")]
        if MODE == FIXED_PHASE {
            return (
                (ordinal & SAMPLE_MASK) == u64::from(self.sampler.fixed_phase),
                None,
            );
        }
        let block = ordinal >> SAMPLE_SHIFT;
        let (position, drawn) = if block == self.sampler.drawn_block {
            (self.sampler.position, None)
        } else {
            let position = self.prospective_tx_sample_draw(block);
            (position, Some((block, position)))
        };
        ((ordinal & SAMPLE_MASK) == u64::from(position), drawn)
    }

    /// The position of `block` under the seed the publisher has or would
    /// mix. Once per 64 attached calls (and per explicit seed).
    #[cold]
    #[inline(never)]
    fn prospective_tx_sample_draw(&self, block: u64) -> u8 {
        sample_position(self.tx_seed(), block)
    }

    /// Keeps an admitted entry's draw, if it drew: its block's position
    /// (and the seed it was drawn under). The ordinal is the caller's.
    #[inline(always)]
    fn keep_tx_sample_draw(&mut self, drawn: Option<(u64, u8)>) {
        if let Some((block, position)) = drawn {
            self.ensure_tx_seed();
            self.sampler.position = position;
            self.sampler.drawn_block = block;
        }
    }

    /// Attached sampled taps of this publisher so far (wrapping): the
    /// ordinal of the next one.
    pub fn tx_attached_calls(&self) -> u64 {
        self.sampler.attached
    }
}

/// Instrumentation of the sampled tap (modes 2, 3 and 4) and the sampler's
/// replay state.
#[cfg(feature = "dev-context-only-utils")]
impl Publisher {
    /// The sampled position (`0..64`) of block `block` under `seed`: the
    /// sampler's own draw function, for replay and oracles.
    pub fn tx_sample_position(seed: u64, block: u64) -> u8 {
        sample_position(seed, block)
    }

    /// Whether ordinal `ordinal` is sampled under `seed`.
    pub fn tx_sample_is_sampled(seed: u64, ordinal: u64) -> bool {
        (ordinal & SAMPLE_MASK) == u64::from(sample_position(seed, ordinal >> SAMPLE_SHIFT))
    }

    /// Sets this publisher's seed; the next tap draws its block afresh.
    /// The ordinal is not changed. Set it before the first sampled tap to
    /// make the whole schedule `(seed, ordinal)`. For the windowed modes,
    /// set it before the first windowed call: a block already current keeps
    /// the position drawn under the old seed, and the next block uses the
    /// new seed at the next lifetime draw.
    pub fn set_tx_sample_seed(&mut self, seed: u64) {
        self.sampler.seed = seed;
        self.sampler.seeded = true;
        self.sampler.explicit = true;
        self.sampler.drawn_block = NO_BLOCK;
    }

    /// Sets the ordinal of the next attached sampled tap (wrap tests,
    /// mid-block starts). The drawn block is kept: it is keyed by its
    /// index, so a tap in another block draws its own.
    pub fn set_tx_attached_calls(&mut self, ordinal: u64) {
        self.sampler.attached = ordinal;
    }

    /// The sampler's replay state: `(seed, explicit, attached, drawn_block,
    /// position)`. `seed` is `None` before the first draw of a publisher
    /// with no explicit seed; `explicit` whether it was set with
    /// [`Self::set_tx_sample_seed`] (a derived seed must not be published);
    /// `drawn_block` `None` before a draw; `position` that of
    /// `drawn_block`. Read it outside timed work.
    pub fn tx_sampler_checkpoint(&self) -> (Option<u64>, bool, u64, Option<u64>, u8) {
        let sampler = &self.sampler;
        (
            sampler.seeded.then_some(sampler.seed),
            sampler.explicit,
            sampler.attached,
            (sampler.drawn_block != NO_BLOCK).then_some(sampler.drawn_block),
            sampler.position,
        )
    }

    /// Sets the phase (modulo 64) of the mode 4 comparator; the other
    /// modes never read it.
    pub fn set_tx_sample_phase(&mut self, phase: u8) {
        self.sampler.fixed_phase = phase & 0x3F;
    }

    /// Restarts this thread's counting clock: the next read returns
    /// `start_ns`, each read `step_ns` more (saturating); the read count is
    /// reset.
    pub fn set_tx_counting_clock(start_ns: u64, step_ns: u64) {
        instrument::set_clock(start_ns, step_ns);
    }

    /// Reads of this thread's counting clock since it was last set.
    pub fn tx_counting_clock_reads() -> u64 {
        instrument::reads()
    }

    /// The charge of the last mode 2, 3 or 4 tap dropped on this thread
    /// since the last take: `(sampled, hit, prefix_ns, suffix_ns)`,
    /// unweighted.
    pub fn take_tx_charge() -> Option<(bool, bool, u64, u64)> {
        instrument::take()
    }

    /// The charge of the last windowed diagnostic tap
    /// ([`Self::TX_TAP_WINDOWED_COUNTED`], [`Self::TX_TAP_WINDOWED_LOGGED`],
    /// [`Self::TX_TAP_WINDOWED_REFERENCE`]) dropped on this thread since
    /// the last take. The native mode records nothing.
    pub fn take_tx_window_charge() -> Option<TxWindowCharge> {
        instrument::take_window()
    }
}

/// One sampled `TX_COMMIT` tap: the pinned session and filter of a
/// publishing thread, counting through the exclusive writer of the
/// publisher's statistics slot. See the [module docs](self).
///
/// Field order as in [`Tap`](super::Tap): the filter guard is released
/// before the session guard.
pub struct TxTap<'p, const MODE: u8> {
    publisher: &'p mut Publisher,
    filter: Guard<Arc<Filter>>,
    session: Guard<Option<Arc<Session>>>,
    /// The entry stamp, if sampled (windowed: exact, weighted, or any call
    /// of the reference mode).
    start_ns: u64,
    /// The decision stamp, if sampled or a hit (or any reference call).
    decision_ns: u64,
    /// The host epoch read at entry (windowed modes; 0 otherwise).
    entry_epoch: u64,
    sampled: bool,
    decided: bool,
    hit: bool,
    /// The prefix's weight (windowed modes: 1, 64 or 0; 0 otherwise).
    weight: u8,
}

impl<const MODE: u8> TxTap<'_, MODE> {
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

    /// Whether this tap's counters are single-writer stores: its publisher
    /// holds a statistics slot of its own. Otherwise it counts into the
    /// shared overflow slot with read-modify-writes.
    pub fn has_exclusive_stats(&mut self) -> bool {
        let Publisher { host, stat, .. } = &mut *self.publisher;
        host.stats.writer(stat).is_exclusive()
    }

    /// Whether this tap's prefix is measured and charged: known from its
    /// entry, whatever the call turns out to be.
    pub fn sampled(&self) -> bool {
        self.sampled
    }

    /// The weight of this tap's prefix in a windowed mode: 1 for one of the
    /// first 64 calls of its epoch, 64 for a block's drawn call, 0
    /// otherwise. 0 in modes 1 to 4.
    pub fn window_weight(&self) -> u8 {
        self.weight
    }

    /// The host epoch read at this tap's entry (windowed modes; 0 in modes
    /// 1 to 4).
    pub fn entry_epoch(&self) -> u64 {
        self.entry_epoch
    }

    /// Nothing is published or counted for a call before its decision.
    #[inline(always)]
    fn debug_decided(&self) {
        debug_assert!(
            self.decided,
            "a sampled TxTap publishes and counts only after its decision"
        );
    }

    /// Adds `value` to one counter of the publisher's slot; nothing for 0.
    #[inline(always)]
    fn count(&mut self, counter: impl FnOnce(&StatSlot) -> &AtomicU64, value: u64) {
        if value == 0 {
            return;
        }
        let Publisher { host, stat, .. } = &mut *self.publisher;
        host.stats.writer(stat).add(counter, value);
    }

    /// Counts `count` records published with a truncation flag.
    #[inline(always)]
    pub fn note_truncated(&mut self, count: u64) {
        self.debug_decided();
        self.count(|slot| &slot.truncated, count);
    }

    /// Counts `count` published forced floor summaries (design 21.3).
    #[inline(always)]
    pub fn note_floor_summaries(&mut self, count: u64) {
        self.debug_decided();
        self.count(|slot| &slot.floor_summaries, count);
    }

    /// Counts `len` record bytes a commit call published and charged to
    /// its `max_commit_call_bytes`: the sum of what
    /// [`Tap::note_call_bytes`](super::Tap::note_call_bytes) is given for
    /// each published record.
    #[inline(always)]
    pub fn note_call_bytes(&mut self, len: u64) {
        self.debug_decided();
        self.count(|slot| &slot.call_bytes, len);
    }

    /// The preamble of [`Tap::publish_with_filter`](super::Tap::publish_with_filter)
    /// (the pinned session, the claim of a pool ring, `dropped_no_ring`),
    /// then [`publish_record`] for a `TX_COMMIT` and [`Offered::finish_by`]
    /// through the slot's writer. `fill` gets the filter, the ring's whole
    /// private buffer as it was left, the reservation and `publish_ns`.
    #[inline(always)]
    fn offer<F>(&mut self, max_body: usize, fill: F) -> Publish
    where
        F: FnOnce(&Filter, &mut [u8], &mut FeedReservation<'_>, u64) -> Result<(), FillError>,
    {
        self.debug_decided();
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
        let scratch: &mut [u8] = scratch;
        publish_record(
            session.tail(producer.ring_id()),
            producer,
            KIND_TX_COMMIT,
            max_body,
            monotonic_ns(),
            |reservation, publish_ns| fill(filter, scratch, reservation, publish_ns),
        )
        // No lock on a pool ring: counted and woken for at once.
        .finish_by(host, session, bucket, &host.stats.writer(stat))
    }

    /// Publishes one `TX_COMMIT` of at most `max_body` bytes on this
    /// thread's ring. `fill` runs only after the ring accepted the offer
    /// and gets the filter, the ring's whole private buffer, the
    /// reservation and `publish_ns`.
    ///
    /// The record is the header plus what `fill` appended to the
    /// reservation, front to back, padded to 16 with zero bytes; bytes that
    /// are not appended are not published. The private buffer is not
    /// cleared here: it holds whatever an earlier record left, is as long
    /// as the largest body a pool ring carries, and is `fill`'s to use as
    /// forward scratch. Only what `fill` itself wrote there and then
    /// appended can reach the ring.
    ///
    /// A `fill` may roll back a refused value and encode again on the same
    /// reservation (`mev_api::wire::encode_tx_commit_grouped`): only what it
    /// finally returns `Ok` with is committed and counted. If it returns an
    /// error, the record is lost after its offer as the [module
    /// docs](self) say: one ring loss, one sequence, the cause counted once
    /// and the wake step owed. A body longer than `max_body` is
    /// [`Publish::Failed`], also where the reservation's 16-byte rounding
    /// took it.
    #[inline(always)]
    pub fn publish<F>(&mut self, max_body: usize, fill: F) -> Publish
    where
        F: FnOnce(
            &Filter,
            &mut [u8],
            &mut FeedReservation<'_>,
            u64,
        ) -> Result<(), TxCommitDirectError>,
    {
        self.offer(max_body, |filter, scratch, reservation, publish_ns| {
            fill(filter, scratch, reservation, publish_ns).map_err(fill_error)
        })
    }

    /// [`Tap::publish_with_filter`](super::Tap::publish_with_filter) for a
    /// `TX_COMMIT` on this tap: the staged record of a call beyond the
    /// one-pass plan. `fill` gets the filter, the first `max_body` bytes of
    /// the ring's private buffer cleared to zero, and `publish_ns`, and
    /// returns the body length or `None`; exactly that prefix is appended.
    /// Outcomes, losses and wakes are those of `publish_with_filter`: `None`
    /// is [`Publish::Cancelled`], a length above `max_body` (or an append
    /// the ring refuses) is [`Publish::Failed`]. Counted through the slot's
    /// writer, with the same totals.
    #[inline(always)]
    pub fn publish_staged_cleared<F>(&mut self, max_body: usize, fill: F) -> Publish
    where
        F: FnOnce(&Filter, &mut [u8], u64) -> Option<usize>,
    {
        self.offer(max_body, |filter, scratch, reservation, publish_ns| {
            // An accepted offer is within the ring's record maximum, which
            // the buffer was sized to.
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
        })
    }

    /// Ends the decision of a commit call of at most 256 transactions:
    /// `matching` transactions selected, `filtered` not. Stamps the
    /// decision (sampled or a hit), then counts `filtered`, then, on a hit,
    /// reserves `matching` consecutive `commit_seq` values and returns the
    /// first. Only the first call decides; a later one returns `None` and
    /// stamps, counts and reserves nothing. Each number is owed one offer of
    /// at most [`Self::max_body`], as for
    /// [`Tap::reserve_seq`](super::Tap::reserve_seq).
    #[inline(always)]
    pub fn decide(&mut self, matching: u64, filtered: u64) -> Option<u64> {
        self.decide_with(matching, filtered, false)
    }

    /// [`Self::decide`] for a commit call beyond the one-pass plan: also
    /// counts the call in the process-wide `tx_commit_plan_fallback_calls`,
    /// after the stamp and before the reservation. Call it once for every
    /// such call, an empty selection, an unsubscribed or empty filter
    /// included.
    #[inline(always)]
    pub fn decide_oversized(&mut self, matching: u64, filtered: u64) -> Option<u64> {
        self.decide_with(matching, filtered, true)
    }

    #[inline(always)]
    fn decide_with(&mut self, matching: u64, filtered: u64, oversized: bool) -> Option<u64> {
        if self.decided {
            return None;
        }
        self.decided = true;
        self.hit = matching != 0;
        if self.sampled || self.hit || references(MODE) {
            self.decision_ns = stamp::<MODE>();
        }
        self.count(|slot| &slot.filtered, filtered);
        if oversized {
            self.publisher.host.stats.count_tx_commit_plan_fallback();
        }
        self.hit.then(|| self.publisher.host.reserve_seq(matching))
    }

    /// The charge of the tap (see the [module docs](self)).
    #[inline(always)]
    fn charge_sampled(&mut self) {
        if !self.decided {
            // Dropped before its decision: a miss, decided now.
            self.decided = true;
            self.hit = false;
            if self.sampled {
                self.decision_ns = stamp::<MODE>();
            }
        }
        let (sampled, hit) = (self.sampled, self.hit);
        if !sampled && !hit {
            // An unsampled miss: no stamp, no part. `charge_parts` of no
            // part changes nothing (not the generation, the window or the
            // spend), so skipping it skips no window transition. Only the
            // tap is counted.
            #[cfg(feature = "dev-context-only-utils")]
            if logs(MODE) {
                instrument::log((false, false, 0, 0));
            }
            let Publisher { host, stat, .. } = &mut *self.publisher;
            host.stats.writer(stat).add(|slot| &slot.taps, 1);
            return;
        }
        let decision_ns = self.decision_ns;
        let end_ns = if hit { stamp::<MODE>() } else { decision_ns };
        let prefix_ns = if sampled {
            decision_ns.saturating_sub(self.start_ns)
        } else {
            0
        };
        let suffix_ns = end_ns.saturating_sub(decision_ns);
        let prefix = Part {
            from: self.start_ns,
            to: decision_ns,
            weight: SAMPLE_WEIGHT,
        };
        let suffix = Part {
            from: decision_ns,
            to: end_ns,
            weight: 1,
        };
        // The prefix if sampled, then the suffix if a hit; the unused tail
        // of the array is not charged.
        let all = if sampled {
            [prefix, suffix]
        } else {
            [suffix, prefix]
        };
        let used = usize::from(sampled).saturating_add(usize::from(hit));
        let parts = all.get(..used).unwrap_or(&[]);
        let tap_ns = prefix_ns
            .saturating_mul(SAMPLE_WEIGHT)
            .saturating_add(suffix_ns);
        #[cfg(feature = "dev-context-only-utils")]
        if logs(MODE) {
            instrument::log((sampled, hit, prefix_ns, suffix_ns));
        }
        let generation = self.generation();
        let Publisher {
            host, stat, quota, ..
        } = &mut *self.publisher;
        let host: &Host = host;
        let charged = quota.charge_parts(generation, parts);
        let stats = host.stats.writer(stat);
        stats.add(|slot| &slot.taps, 1);
        if tap_ns > 0 {
            stats.add(|slot| &slot.tap_ns, tap_ns);
        }
        if charged.peak_ns > 0 {
            stats
                .slot()
                .max_window_tap_ns
                .fetch_max(charged.peak_ns, Relaxed);
        }
        if let Some(crossing) = charged.crossed {
            host.post_budget_detach(crossing);
        }
    }

    /// The charge of a windowed tap (see the [module docs](self)): one
    /// unit, `weight · prefix + suffix`, to the pinned session's ledger for
    /// the entry epoch.
    #[inline(always)]
    fn charge_windowed(&mut self) {
        let timed = self.sampled || references(MODE);
        if !self.decided {
            // Dropped before its decision: a miss, decided now.
            self.decided = true;
            self.hit = false;
            if timed {
                self.decision_ns = stamp::<MODE>();
            }
        }
        let hit = self.hit;
        if !timed && !hit {
            // An unsampled miss: no stamp, no charge. Only the tap counts.
            #[cfg(feature = "dev-context-only-utils")]
            if window_logs(MODE) {
                self.record_window_charge(0, 0, None, 0, None);
            }
            let Publisher { host, stat, .. } = &mut *self.publisher;
            host.stats.writer(stat).add(|slot| &slot.taps, 1);
            return;
        }
        let decision_ns = self.decision_ns;
        let end_ns = if hit { stamp::<MODE>() } else { decision_ns };
        let observed_ns = if timed {
            decision_ns.saturating_sub(self.start_ns)
        } else {
            0
        };
        let prefix_ns = if self.sampled { observed_ns } else { 0 };
        let suffix_ns = end_ns.saturating_sub(decision_ns);
        let amount = prefix_ns
            .saturating_mul(u64::from(self.weight))
            .saturating_add(suffix_ns);
        let ledger = self.session.as_deref().and_then(Session::ledger);
        let Publisher { host, stat, .. } = &mut *self.publisher;
        let host: &Host = host;
        let stats = host.stats.writer(stat);
        stats.add(|slot| &slot.taps, 1);
        if amount > 0 {
            stats.add(|slot| &slot.tap_ns, amount);
        }
        #[cfg(feature = "dev-context-only-utils")]
        let mut receipt = None;
        if amount > 0
            && let Some(ledger) = ledger
        {
            let charged = self.publisher.charge_ledger::<true>(ledger, amount);
            #[cfg(feature = "dev-context-only-utils")]
            {
                receipt = charged;
            }
            #[cfg(not(feature = "dev-context-only-utils"))]
            let _ = charged;
        }
        #[cfg(feature = "dev-context-only-utils")]
        if window_logs(MODE) {
            let true_prefix_ns = references(MODE).then_some(observed_ns);
            self.record_window_charge(prefix_ns, suffix_ns, true_prefix_ns, amount, receipt);
        }
    }

    /// Records a windowed diagnostic call's charge for
    /// [`Publisher::take_tx_window_charge`]. Cold instrumentation.
    #[cfg(feature = "dev-context-only-utils")]
    fn record_window_charge(
        &self,
        prefix_ns: u64,
        suffix_ns: u64,
        true_prefix_ns: Option<u64>,
        amount: u64,
        receipt: Option<crate::epoch::Receipt>,
    ) {
        instrument::log_window(TxWindowCharge {
            generation: self.generation(),
            entry_epoch: self.entry_epoch,
            receipt_epoch: receipt.map_or(self.entry_epoch, |receipt| receipt.epoch),
            // This tap's ordinal: the publisher's next, less one.
            ordinal: self.publisher.sampler.attached.wrapping_sub(1),
            weight: self.weight,
            selected: self.hit,
            prefix_ns,
            suffix_ns,
            true_prefix_ns,
            amount,
            cumulative: receipt.map_or(0, |receipt| receipt.cumulative),
        });
    }
}

impl<const MODE: u8> Drop for TxTap<'_, MODE> {
    /// The weighted charge of the [module docs](self), before the pins are
    /// released. A test's charge hook (`Publisher::set_charge_hook`, feature
    /// `dev-context-only-utils`) runs first, as it does for every other tap.
    fn drop(&mut self) {
        #[cfg(feature = "dev-context-only-utils")]
        if let Some(hook) = self.publisher.charge_hook.as_mut() {
            hook();
        }
        if is_windowed(MODE) {
            self.charge_windowed();
        } else {
            self.charge_sampled();
        }
    }
}

/// The counting clock and the charge record of modes 2, 3 and 4:
/// thread-local cells with constant initializers (no allocation or
/// registration on first use).
#[cfg(feature = "dev-context-only-utils")]
mod instrument {
    use {super::TxWindowCharge, std::cell::Cell};

    /// `(sampled, hit, prefix_ns, suffix_ns)`.
    pub(super) type Charge = (bool, bool, u64, u64);

    thread_local! {
        static NEXT: Cell<u64> = const { Cell::new(0) };
        static STEP: Cell<u64> = const { Cell::new(1) };
        static READS: Cell<u64> = const { Cell::new(0) };
        static CHARGE: Cell<Option<Charge>> = const { Cell::new(None) };
        static WINDOW_CHARGE: Cell<Option<TxWindowCharge>> = const { Cell::new(None) };
    }

    pub(super) fn log_window(charge: TxWindowCharge) {
        WINDOW_CHARGE.set(Some(charge));
    }

    pub(super) fn take_window() -> Option<TxWindowCharge> {
        WINDOW_CHARGE.take()
    }

    pub(super) fn read_clock() -> u64 {
        READS.set(READS.get().wrapping_add(1));
        let now = NEXT.get();
        NEXT.set(now.saturating_add(STEP.get()));
        now
    }

    pub(super) fn set_clock(start_ns: u64, step_ns: u64) {
        NEXT.set(start_ns);
        STEP.set(step_ns);
        READS.set(0);
    }

    pub(super) fn reads() -> u64 {
        READS.get()
    }

    pub(super) fn log(charge: Charge) {
        CHARGE.set(Some(charge));
    }

    pub(super) fn take() -> Option<Charge> {
        CHARGE.take()
    }
}

#[cfg(all(test, feature = "dev-context-only-utils"))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod tests;

#[cfg(all(test, feature = "dev-context-only-utils"))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod window_tests;

#[cfg(all(test, feature = "dev-context-only-utils"))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod admission_tests;

#[cfg(all(test, feature = "dev-context-only-utils"))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod exact_tests;

#[cfg(all(test, feature = "dev-context-only-utils"))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod confirm_tests;
