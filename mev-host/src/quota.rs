//! The tap-share budget of one publishing thread (design 4.5).
//!
//! Every [`crate::Publisher`] keeps a [`TapQuota`] of its own, so the budget
//! is enforced per actual thread whatever statistics slot the thread counts
//! into: two healthy threads are never summed (one after the other in a
//! reused slot, or at the same time in the shared overflow slot), and no
//! thread escapes it for lack of a slot.
//!
//! Windows are wall time: `[k·W, (k+1)·W)` on `CLOCK_MONOTONIC`, `W` the
//! configured window (at least one second). A charge is the interval
//! between two stamps the publisher already takes (the tap's start and the
//! end stamp of its tap-time measurement); the part of it inside each window
//! is added to that window, so a tap that spans a boundary is split at it
//! and a window lying wholly inside one tap counts as fully spent.
//!
//! A window is judged when it closes, together with the four before it
//! (design 26.5.2, [`crate::tap_share`]): over budget when the five hold
//! more than `ppm / 10⁶` of `5·W`, compared exactly. Windows from before
//! the generation's first charge count as no spend. While a window is open
//! nothing is judged: a charge that stays inside it only adds to it.
//!
//! # When a window closes
//!
//! Only a charge closes windows: this budget has no timer of its own.
//!
//! - A charge that starts in a later window closes the current one, and the
//!   windows between them without spend.
//! - A charge that reaches a window's end closes that window, also when it
//!   ends exactly there. Each whole window inside it is closed as fully
//!   spent.
//!
//! The work is bounded whatever the stamps are: after five equal windows
//! one more changes nothing, so no more than five are gone through.
//!
//! So a publisher's last window is judged only by its next charge, and
//! never if there is none: the thread ended or idles, or its calls are all
//! unsampled misses, which charge nothing.
//!
//! Spend belongs to the session generation the tap pinned. A charge for a
//! different generation than the last one starts afresh, without judging
//! what the last one left. The first crossing of a generation is reported
//! once (the caller posts a detach request naming that generation, which can
//! never detach a successor); later crossings of the same generation are not
//! reported again.
//!
//! No clock is read, nothing is allocated and nothing blocks here.
//!
//! # Weighted parts (design 26.5)
//!
//! Not on the validator's route: its stock fallback times every tap as a
//! whole ([`TapQuota::charge`]), so what it judges is measured and needs no
//! check. A weighted part is an estimate, and here a crossing by one is
//! reported like any other: the check of design 26.5.3 does not cover it.
//!
//! [`TapQuota::charge_parts`] charges one tap as a few ordered intervals,
//! each with a weight: a sampled tap's prefix `[entry, decision)` at 64, a
//! selected tap's suffix `[decision, end)` at 1. Each part is first split
//! at window boundaries exactly as [`TapQuota::charge`] splits a tap (the
//! clamp of an older stamp to the current window's start, the whole window
//! inside one part, the tail), and only then is the overlap with each window
//! multiplied by the part's weight, saturating. Time is never stretched: a
//! part's overlap with a window is never more than that window's length,
//! and its weighted spend never lands in a window the interval does not
//! touch. The closing of windows, the generation reset and the latch are
//! those of `charge`, the latter two once per tap whatever the number of
//! parts. A tap with no part (an unsampled miss, which reads no clock)
//! changes nothing.

use crate::tap_share::{EARLIER, Share};

/// Windows judged together, and so the most equal ones worth closing one by
/// one.
const JUDGED: u64 = 5;
const _: () = assert!(JUDGED == EARLIER as u64 + 1);

/// One interval of a weighted charge: `[from, to)` of one thread's stamps,
/// each nanosecond of its overlap with a window counted `weight` times in
/// that window. See the [module docs](self).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Part {
    pub from: u64,
    pub to: u64,
    pub weight: u64,
}

/// The first crossing of a generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Crossing {
    /// The generation that crossed the budget.
    pub generation: u64,
    /// The share of the five windows that decided, in ppm, rounded down, so
    /// it can equal the limit. Of the first five over budget if one charge
    /// closes several windows, whatever the later ones hold. At most
    /// `u64::MAX / 1000`, as a window is at least a second.
    pub observed_ppm: u64,
}

/// What one charge observed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Charged {
    /// Set by the charge that closed the window which took its generation
    /// over budget for the first time.
    pub crossed: Option<Crossing>,
    /// Largest spend, in ns, of a window this charge added to.
    pub peak_ns: u64,
}

#[derive(Debug)]
pub(crate) struct TapQuota {
    window_ns: u64,
    /// The limit, in parts per million.
    ppm: u64,
    generation: u64,
    /// Index of the current window, the open one: its start is `window · W`.
    window: u64,
    /// What is spent in the current window so far.
    spent: u64,
    /// The spend of the windows closed before it, the latest first; 0 for
    /// those from before the generation's first charge. Read and written
    /// only when a window closes, and cleared with the generation.
    earlier: [u64; EARLIER],
    /// Generation whose crossing was reported; 0: none.
    latched: u64,
}

impl TapQuota {
    /// `window_ns` is at least one second (checked by [`crate::Host::new`]);
    /// a zero window disables the budget.
    pub(crate) fn new(window_ns: u64, ppm: u64) -> Self {
        Self {
            window_ns,
            ppm,
            generation: 0,
            window: 0,
            spent: 0,
            earlier: [0; EARLIER],
            latched: 0,
        }
    }

    fn index(&self, ns: u64) -> u64 {
        ns.checked_div(self.window_ns).unwrap_or(0)
    }

    fn start_of(&self, window: u64) -> u64 {
        window.saturating_mul(self.window_ns)
    }

    /// The crossing to report for a charge of `generation` that closed
    /// windows over budget, the first of them at `observed_ppm`: the first
    /// of the generation only.
    fn latch(&mut self, generation: u64, observed_ppm: Option<u64>) -> Option<Crossing> {
        let observed_ppm = observed_ppm.filter(|_| self.latched != generation)?;
        self.latched = generation;
        Some(Crossing {
            generation,
            observed_ppm,
        })
    }

    /// Starts `generation` afresh, with the window of `ns` open.
    fn begin(&mut self, generation: u64, ns: u64) {
        self.generation = generation;
        self.window = self.index(ns);
        self.spent = 0;
        self.earlier = [0; EARLIER];
    }

    /// Judges one window of `spent` ns with the four before it, and keeps it
    /// for the next ones. Their share in ppm, if they are over budget.
    fn judge(&mut self, spent: u64) -> Option<u64> {
        let windows = std::iter::once(&spent).chain(&self.earlier);
        let share = Share::of(windows.map(|spent| (*spent, self.window_ns)));
        let [first, second, third, _] = self.earlier;
        self.earlier = [spent, first, second, third];
        share.over(self.ppm).then(|| share.ppm())
    }

    /// Closes the current window and those between it and the later window
    /// `next`, each with `between` ns spent in it, and opens `next`. The
    /// share at the first close over budget, if any.
    ///
    /// After five windows of `between` the five judged are all equal, and so
    /// are those of every later close: no more are gone through.
    #[cold]
    #[inline(never)]
    fn close_until(&mut self, next: u64, between: u64) -> Option<u64> {
        let mut crossed = self.judge(self.spent);
        let whole = next.saturating_sub(self.window).saturating_sub(1);
        for _ in 0..whole.min(JUDGED) {
            // Judged whether or not an earlier one crossed: it is kept.
            let ppm = self.judge(between);
            crossed = crossed.or(ppm);
        }
        self.window = next;
        self.spent = 0;
        crossed
    }

    /// Moves on to `window`, the current one or a later one, with nothing
    /// spent between them. See [`Self::close_until`].
    #[inline]
    fn enter(&mut self, window: u64) -> Option<u64> {
        if window > self.window {
            self.close_until(window, 0)
        } else {
            None
        }
    }

    /// Adds `amount` to the current window, saturating. Returns its spend
    /// afterwards.
    fn add(&mut self, amount: u64) -> u64 {
        self.spent = self.spent.saturating_add(amount);
        self.spent
    }

    /// Charges the tap time `[start_ns, end_ns)` of a tap that pinned
    /// session `generation` (0: none, nothing is budgeted).
    pub(crate) fn charge(&mut self, generation: u64, start_ns: u64, end_ns: u64) -> Charged {
        if generation == 0 || self.window_ns == 0 {
            return Charged::default();
        }
        if generation != self.generation {
            self.begin(generation, start_ns);
        }
        // Stamps of one thread are ordered; an older stamp than the current
        // window is counted from the window's start, never backwards.
        let from = start_ns.max(self.start_of(self.window));
        let end = end_ns.max(from);
        let first = self.index(from);
        let boundary = self.start_of(first.saturating_add(1));
        let mut crossed = self.enter(first);
        let mut peak = self.add(end.min(boundary).saturating_sub(from));
        if end >= boundary {
            let last = self.index(end);
            // Not at the end of time, where the boundary saturates.
            if last > first {
                if last > first.saturating_add(1) {
                    // Whole windows inside this tap: each fully spent.
                    peak = peak.max(self.window_ns);
                }
                let ppm = self.close_until(last, self.window_ns);
                crossed = crossed.or(ppm);
                let tail = self.add(end.saturating_sub(self.start_of(last)));
                peak = peak.max(tail);
            }
        }
        Charged {
            crossed: self.latch(generation, crossed),
            peak_ns: peak,
        }
    }

    /// One part, split as [`Self::charge`] splits a tap, each window's
    /// overlap then weighted. Returns the largest spend of a window it added
    /// to, and the share at the first window it closed over budget, if any.
    fn charge_part(&mut self, part: Part) -> (u64, Option<u64>) {
        let weight = part.weight;
        let from = part.from.max(self.start_of(self.window));
        let end = part.to.max(from);
        let first = self.index(from);
        let boundary = self.start_of(first.saturating_add(1));
        let head = end.min(boundary).saturating_sub(from);
        let mut crossed = self.enter(first);
        let mut peak = self.add(head.saturating_mul(weight));
        if end >= boundary {
            let last = self.index(end);
            if last > first {
                // Each whole window inside this part: its length, weighted.
                let full = self.window_ns.saturating_mul(weight);
                if last > first.saturating_add(1) {
                    peak = peak.max(full);
                }
                let ppm = self.close_until(last, full);
                crossed = crossed.or(ppm);
                let tail = end.saturating_sub(self.start_of(last));
                peak = peak.max(self.add(tail.saturating_mul(weight)));
            }
        }
        (peak, crossed)
    }

    /// Charges one tap of session `generation` (0: none, nothing is
    /// budgeted) as `parts`, in order; each part starts at or after the
    /// previous one's end. See the [module docs](self). No part: nothing
    /// is charged and nothing changes, not even the generation.
    ///
    /// With one part of weight 1 this is [`Self::charge`] of that interval.
    pub(crate) fn charge_parts(&mut self, generation: u64, parts: &[Part]) -> Charged {
        if generation == 0 || self.window_ns == 0 {
            return Charged::default();
        }
        let Some(first) = parts.first() else {
            return Charged::default();
        };
        if generation != self.generation {
            self.begin(generation, first.from);
        }
        let mut peak = 0u64;
        let mut crossed = None;
        for part in parts {
            let (part_peak, part_crossed) = self.charge_part(*part);
            peak = peak.max(part_peak);
            crossed = crossed.or(part_crossed);
        }
        Charged {
            crossed: self.latch(generation, crossed),
            peak_ns: peak,
        }
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;
    /// 2% of five one-second windows.
    const LIMIT: u64 = 100_000_000;

    fn quota() -> TapQuota {
        TapQuota::new(S, 20_000)
    }

    fn crossing(generation: u64, observed_ppm: u64) -> Option<Crossing> {
        Some(Crossing {
            generation,
            observed_ppm,
        })
    }

    /// A charge that crosses nothing.
    fn within(peak_ns: u64) -> Charged {
        Charged {
            crossed: None,
            peak_ns,
        }
    }

    /// Closes every window before `window` with an empty charge at its start.
    fn close(quota: &mut TapQuota, generation: u64, window: u64) -> Option<Crossing> {
        quota.charge(generation, window * S, window * S).crossed
    }

    /// `(generation, window, spent, earlier, latched)`.
    type State = (u64, u64, u64, [u64; EARLIER], u64);

    fn state(quota: &TapQuota) -> State {
        (
            quota.generation,
            quota.window,
            quota.spent,
            quota.earlier,
            quota.latched,
        )
    }

    /// One charge that closes several windows over budget: the crossing is
    /// of the first, not of the fullest one or the last.
    #[test]
    fn the_first_window_over_budget_is_the_crossing() {
        // 150 ms of one window, a whole one, then 30 ms of a third.
        let (start, end) = (8 * S - 150_000_000, 9 * S + 30_000_000);
        let mut plain = quota();
        let expected = Charged {
            crossed: crossing(1, 30_000),
            peak_ns: S,
        };
        assert_eq!(plain.charge(1, start, end), expected);
        assert_eq!(close(&mut plain, 1, 10), None);
        // The first window within budget: the whole one is the crossing,
        // with the first's spend.
        let mut plain = quota();
        assert_eq!(
            plain.charge(1, 8 * S - LIMIT, end),
            Charged {
                crossed: crossing(1, 220_000),
                peak_ns: S,
            }
        );
        // Only with the last one over budget, which the tap leaves open.
        let mut plain = quota();
        assert_eq!(plain.charge(1, 8 * S - 1, 8 * S + LIMIT), within(LIMIT));
        assert_eq!(close(&mut plain, 1, 9), crossing(1, 20_000));
    }

    #[test]
    fn equality_is_within_budget_and_one_more_nanosecond_crosses() {
        let base = 7 * S;
        let mut exact = quota();
        assert_eq!(exact.charge(3, base, base + LIMIT), within(LIMIT));
        for window in 8..20 {
            assert_eq!(close(&mut exact, 3, window), None);
        }
        let mut quota = quota();
        assert_eq!(quota.charge(3, base, base + LIMIT), within(LIMIT));
        let at = base + S / 2;
        // Nothing is judged while the window is open.
        assert_eq!(quota.charge(3, at, at + 1), within(LIMIT + 1));
        assert_eq!(close(&mut quota, 3, 8), crossing(3, 20_000));
        // Latched: the same generation is not reported again.
        assert_eq!(quota.charge(3, 8 * S, 9 * S).crossed, None);
        assert_eq!(close(&mut quota, 3, 10), None);
    }

    #[test]
    fn many_short_charges_sum_within_the_window() {
        for (more, crossed) in [(0, None), (1, crossing(1, 20_000))] {
            let mut quota = quota();
            let base = 11 * S;
            for i in 0..100 {
                // 1 ms each, 5 ms apart: 100 ms in all, exactly the share.
                let start = base + i * 5_000_000;
                assert_eq!(quota.charge(1, start, start + 1_000_000).crossed, None);
            }
            let start = base + 600_000_000;
            assert_eq!(quota.charge(1, start, start + more).crossed, None);
            assert_eq!(close(&mut quota, 1, 12), crossed);
        }
    }

    /// A window's spend counts in its own close and the four after it.
    #[test]
    fn a_window_counts_until_the_fifth_close() {
        for gap in 1..8 {
            let mut quota = quota();
            let base = 5 * S;
            assert_eq!(quota.charge(1, base, base + LIMIT).crossed, None);
            // The window in between, if any, are empty.
            let later = base + gap * S;
            assert_eq!(quota.charge(1, later, later + 1), within(1));
            let expected = if gap < JUDGED {
                crossing(1, 20_000)
            } else {
                None
            };
            assert_eq!(close(&mut quota, 1, 6 + gap), expected, "gap {gap}");
        }
    }

    /// The share is of the five windows, not of any one: steady spend at
    /// the limit passes for ever, and above it crosses once enough windows
    /// hold it, at the share of those.
    #[test]
    fn a_steady_spend_is_judged_over_five_windows() {
        let run = |spend| {
            let mut quota = quota();
            (1..20).find_map(|window| quota.charge(1, window * S, window * S + spend).crossed)
        };
        assert_eq!(run(LIMIT / 5), None);
        assert_eq!(run(LIMIT / 5 + 1), crossing(1, 20_000));
        // 30 ms each: 90 ms after three, 120 ms after four.
        assert_eq!(run(30_000_000), crossing(1, 24_000));
    }

    #[test]
    fn a_tap_across_a_boundary_is_split_at_it() {
        let mut quota = quota();
        // 60 ms before the boundary and 60 ms after: 120 ms in all, of which
        // the first window to close holds 60 ms.
        let boundary = 9 * S;
        let span = quota.charge(1, boundary - 60_000_000, boundary + 60_000_000);
        assert_eq!(span, within(60_000_000));
        assert_eq!(state(&quota), (1, 9, 60_000_000, [60_000_000, 0, 0, 0], 0));
        // The later window keeps its part: 10 ms more.
        let later = boundary + S / 2;
        assert_eq!(
            quota.charge(1, later, later + 10_000_000),
            within(70_000_000)
        );
        assert_eq!(close(&mut quota, 1, 10), crossing(1, 26_000));
    }

    #[test]
    fn a_tap_started_before_a_boundary_counts_its_earlier_part() {
        let mut quota = quota();
        let boundary = 4 * S;
        // 60 ms earlier in the window, then a tap whose 41 ms before the
        // boundary push that window over.
        let early = boundary - S / 2;
        assert_eq!(quota.charge(2, early, early + 60_000_000).crossed, None);
        let span = quota.charge(2, boundary - 41_000_000, boundary + 1_000_000);
        let expected = Charged {
            crossed: crossing(2, 20_200),
            peak_ns: 101_000_000,
        };
        assert_eq!(span, expected);
    }

    /// A tap that ends exactly at a window's end has closed it; one that
    /// ends a nanosecond earlier has not.
    #[test]
    fn a_tap_that_ends_on_a_boundary_closes_the_window() {
        let boundary = 4 * S;
        let spend = LIMIT + 5_000;
        let mut quota = quota();
        let span = quota.charge(1, boundary - spend, boundary);
        let expected = Charged {
            crossed: crossing(1, 20_001),
            peak_ns: spend,
        };
        assert_eq!(span, expected);
        assert_eq!(state(&quota), (1, 4, 0, [spend, 0, 0, 0], 1));

        let mut quota = super::tests::quota();
        let span = quota.charge(1, boundary - spend - 1, boundary - 1);
        assert_eq!(span, within(spend));
        assert_eq!(state(&quota), (1, 3, spend, [0; EARLIER], 0));
    }

    #[test]
    fn a_whole_window_inside_one_tap_is_fully_spent() {
        let mut quota = quota();
        let base = 3 * S;
        let span = quota.charge(1, base + S / 2, base + 2 * S + 1);
        let expected = Charged {
            crossed: crossing(1, 100_000),
            peak_ns: S,
        };
        assert_eq!(span, expected);
        assert_eq!(state(&quota), (1, 5, 1, [S, S / 2, 0, 0], 1));
    }

    /// Any number of whole windows inside one tap, and of empty ones between
    /// two, is closed as if by one charge each: the same first crossing and
    /// the same state after.
    #[test]
    fn many_windows_at_once_are_closed_as_one_by_one() {
        // At 90%, a tap from the middle of a window crosses only when the
        // fifth whole window closes after it.
        for ppm in [20_000, 350_000, 900_000] {
            for windows in 0..12 {
                let (start, end) = (10 * S + S / 2, (11 + windows) * S + 7);
                let mut at_once = TapQuota::new(S, ppm);
                let long = at_once.charge(1, start, end);
                let mut stepwise = TapQuota::new(S, ppm);
                let mut crossed = stepwise.charge(1, start, 11 * S).crossed;
                for window in 11..11 + windows {
                    let charged = stepwise.charge(1, window * S, (window + 1) * S);
                    crossed = crossed.or(charged.crossed);
                }
                let tail = stepwise.charge(1, end - 7, end).crossed;
                assert_eq!(tail, None);
                assert_eq!(long.crossed, crossed, "{windows} at {ppm}");
                assert_eq!(state(&at_once), state(&stepwise), "{windows} at {ppm}");

                // Then as many windows without a tap.
                let next = 11 + windows + 1 + windows;
                let mut crossed = None;
                for window in 12 + windows..=next {
                    crossed = crossed.or(close(&mut stepwise, 1, window));
                }
                assert_eq!(close(&mut at_once, 1, next), crossed);
                assert_eq!(state(&at_once), state(&stepwise), "{windows} at {ppm}");
            }
        }
        let mut most = TapQuota::new(S, 900_000);
        let span = most.charge(1, S / 2, u64::MAX);
        assert_eq!(span.crossed, crossing(1, 1_000_000));
        assert_eq!(most.earlier, [S; EARLIER]);
    }

    /// Nothing but a charge closes a window, and the next one does however
    /// late it comes, leaving nothing of it behind.
    #[test]
    fn a_window_left_open_is_judged_by_the_next_charge() {
        let mut quota = quota();
        let base = 10 * S;
        assert_eq!(quota.charge(1, base, base + S / 2), within(S / 2));
        let later = 100_000 * S + 5;
        assert_eq!(
            quota.charge(1, later, later + 1),
            Charged {
                crossed: crossing(1, 100_000),
                peak_ns: 1,
            }
        );
        assert_eq!(state(&quota), (1, 100_000, 1, [0; EARLIER], 1));
    }

    #[test]
    fn each_generation_starts_afresh_and_is_reported_once() {
        let mut quota = quota();
        // Generation 4: the limit in a closed window, over it in an open one.
        assert_eq!(quota.charge(4, 19 * S, 19 * S + LIMIT).crossed, None);
        let base = 20 * S;
        assert_eq!(quota.charge(4, base, base + LIMIT).crossed, None);
        // A new session in the same window or a later one: generation 4's
        // spend is gone, and nobody is judged for it.
        for base in [base, base + S] {
            assert_eq!(
                quota.charge(5, base + 100, base + 100 + LIMIT).crossed,
                None
            );
            assert_eq!(state(&quota), (5, base / S, LIMIT, [0; EARLIER], 0));
            assert_eq!(quota.charge(4, base + S / 2, base + S / 2).crossed, None);
        }
        let base = base + S;
        assert_eq!(quota.charge(5, base, base + LIMIT + 1).crossed, None);
        assert_eq!(close(&mut quota, 5, 22), crossing(5, 20_000));
        // A tap that still pinned generation 4 reports 4, never 5: the
        // detach request names the generation it was sampled under.
        let late = quota.charge(4, 22 * S + 10, 22 * S + 10 + LIMIT + 1);
        assert_eq!(late.crossed, None);
        assert_eq!(close(&mut quota, 4, 23), crossing(4, 20_000));
    }

    #[test]
    fn an_older_stamp_never_moves_the_window_back() {
        let mut quota = quota();
        let base = 30 * S;
        let at = base + S / 2;
        assert_eq!(quota.charge(1, base - S, base - S + 5).crossed, None);
        assert_eq!(quota.charge(1, at, at + 1_000).peak_ns, 1_000);
        // A start in an earlier window counts from the current window's start.
        assert_eq!(quota.charge(1, base - S / 2, base + 2_000), within(3_000));
        // Wholly earlier: nothing.
        assert_eq!(quota.charge(1, base - S, base - 1), within(3_000));
        assert_eq!(state(&quota), (1, 30, 3_000, [5, 0, 0, 0], 0));
    }

    #[test]
    fn no_generation_or_no_window_budgets_nothing() {
        let mut quota = quota();
        assert_eq!(quota.charge(0, 0, 10 * S), Charged::default());
        let mut off = TapQuota::new(0, 20_000);
        assert_eq!(off.charge(1, 0, 10 * S), Charged::default());
        // At 100% no window can cross.
        let mut full = TapQuota::new(S, 1_000_000);
        assert_eq!(full.charge(1, S, 9 * S).crossed, None);
        assert_eq!(full.earlier, [S; EARLIER]);
    }

    #[test]
    fn extreme_stamps_saturate() {
        let mut quota = quota();
        assert_eq!(quota.charge(1, u64::MAX - 10, u64::MAX), within(10));
        // The last window never closes.
        assert_eq!(quota.charge(1, u64::MAX, u64::MAX), within(10));
        assert_eq!(quota.earlier, [0; EARLIER]);
    }

    /// [`TapQuota::charge_parts`] (design 26.5).
    mod parts {
        use super::*;

        /// The weight of a sampled prefix.
        const SAMPLED: u64 = 64;

        fn part(from: u64, to: u64, weight: u64) -> Part {
            Part { from, to, weight }
        }

        fn prefix(from: u64, to: u64) -> Part {
            part(from, to, SAMPLED)
        }

        fn suffix(from: u64, to: u64) -> Part {
            part(from, to, 1)
        }

        /// [`super::close`] with an empty prefix.
        fn close(quota: &mut TapQuota, generation: u64, window: u64) -> Option<Crossing> {
            let at = window * S;
            quota.charge_parts(generation, &[prefix(at, at)]).crossed
        }

        /// One part of weight 1 is `charge` of that interval: the same
        /// result and the same state after every step of a long sequence
        /// with generation switches, older starts, empty taps, taps across
        /// one boundary and over whole windows, up to more than are judged.
        #[test]
        fn one_part_of_weight_one_is_the_old_charge() {
            let (mut old, mut new) = (quota(), quota());
            let mut seed = 0x9E37_79B9_7F4A_7C15u64;
            let mut next = move || {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed
            };
            let mut at = 50 * S;
            for step in 0..20_000 {
                let r = next();
                // Long enough runs of each to close several windows.
                let generation = 1 + (step / 37) % 3;
                let start = if r & 0xF == 0 {
                    at.saturating_sub(r % (2 * S))
                } else {
                    at
                };
                let len = match (r >> 4) & 7 {
                    0 => 0,
                    1 => S + (r >> 8) % (8 * S),
                    2 => LIMIT,
                    3 => (r >> 8) % S,
                    _ => (r >> 8) % 100_000,
                };
                let end = start + len;
                assert_eq!(
                    new.charge_parts(generation, &[suffix(start, end)]),
                    old.charge(generation, start, end),
                    "step {step}"
                );
                assert_eq!(state(&new), state(&old), "step {step}");
                at = end.max(at) + (r >> 20) % (S / 4);
            }
            for (start, end) in [
                (u64::MAX - 10, u64::MAX),
                (u64::MAX, u64::MAX),
                (0, 3 * S),
                (5, u64::MAX),
            ] {
                let (mut old, mut new) = (quota(), quota());
                assert_eq!(
                    new.charge_parts(9, &[suffix(start, end)]),
                    old.charge(9, start, end)
                );
                assert_eq!(state(&new), state(&old));
            }
        }

        #[test]
        fn weighted_equality_is_within_budget_and_one_more_crosses() {
            let mut quota = quota();
            let base = 7 * S;
            // 1 562 500 sampled ns: exactly 2% once weighted.
            let exact = LIMIT / SAMPLED;
            assert_eq!(exact * SAMPLED, LIMIT);
            assert_eq!(
                quota.charge_parts(3, &[prefix(base, base + exact)]),
                within(LIMIT)
            );
            let at = base + S / 2;
            assert_eq!(
                quota.charge_parts(3, &[suffix(at, at + 1)]),
                within(LIMIT + 1)
            );
            assert_eq!(close(&mut quota, 3, 8), crossing(3, 20_000));
            // Latched: not reported again.
            assert_eq!(close(&mut quota, 3, 9), None);
            // Without the suffix it is not over.
            let mut equal = super::quota();
            let charge = equal.charge_parts(3, &[prefix(base, base + exact)]);
            assert_eq!(charge, within(LIMIT));
            assert_eq!(close(&mut equal, 3, 8), None);
            // One sampled nanosecond beyond the share crosses by its weight.
            let mut fresh = super::quota();
            assert_eq!(
                fresh.charge_parts(4, &[prefix(base, base + exact + 1)]),
                within(LIMIT + SAMPLED)
            );
            assert_eq!(close(&mut fresh, 4, 8), crossing(4, 20_000));
        }

        /// An unsampled miss has no part; a sampled miss its prefix; an
        /// unsampled hit its suffix; a sampled hit both, the suffix from the
        /// prefix's end (the shared decision stamp).
        #[test]
        fn the_four_tap_shapes() {
            let mut quota = quota();
            let base = 9 * S;
            assert_eq!(quota.charge_parts(2, &[]), Charged::default());
            assert_eq!(state(&quota), (0, 0, 0, [0; EARLIER], 0));
            assert_eq!(
                quota.charge_parts(2, &[prefix(base, base + 100)]),
                within(6_400)
            );
            assert_eq!(
                quota.charge_parts(2, &[suffix(base + 200, base + 300)]),
                within(6_500)
            );
            let decision = base + 1_000;
            assert_eq!(
                quota.charge_parts(
                    2,
                    &[
                        prefix(base + 400, decision),
                        suffix(decision, decision + 50)
                    ]
                ),
                within(6_500 + 600 * SAMPLED + 50)
            );
            assert_eq!(quota.charge_parts(2, &[]), Charged::default());
            let spent = 6_500 + 600 * SAMPLED + 50;
            assert_eq!(state(&quota), (2, 9, spent, [0; EARLIER], 0));
        }

        /// No part: not even the generation moves, and no window closes.
        #[test]
        fn a_tap_with_no_part_changes_nothing() {
            let mut quota = quota();
            let base = 20 * S;
            assert_eq!(
                quota.charge_parts(4, &[suffix(base, base + LIMIT)]).crossed,
                None
            );
            let before = state(&quota);
            assert_eq!(quota.charge_parts(5, &[]), Charged::default());
            assert_eq!(state(&quota), before);
            // Generation 4's window goes on: 1 ns more is over.
            let at = base + S / 2;
            assert_eq!(quota.charge_parts(4, &[suffix(at, at + 1)]).crossed, None);
            assert_eq!(quota.charge_parts(4, &[]), Charged::default());
            assert_eq!(close(&mut quota, 4, 21), crossing(4, 20_000));
        }

        /// 1 ns on each side of a boundary is 64 in each window, never 128
        /// in one.
        #[test]
        fn a_part_across_a_boundary_is_split_before_it_is_weighted() {
            let mut quota = quota();
            let boundary = 9 * S;
            assert_eq!(
                quota.charge_parts(1, &[prefix(boundary - 1, boundary + 1)]),
                within(SAMPLED)
            );
            let expected = (1, 9, SAMPLED, [SAMPLED, 0, 0, 0], 0);
            assert_eq!(state(&quota), expected);
            // Both windows count: LIMIT - 128 more is exactly 2%, and one
            // nanosecond more is over.
            for (more, crossed) in [(0, None), (1, crossing(1, 20_000))] {
                let mut quota = super::quota();
                let _ = quota.charge_parts(1, &[prefix(boundary - 1, boundary + 1)]);
                let later = boundary + S / 2;
                let rest = LIMIT - 2 * SAMPLED + more;
                assert_eq!(
                    quota.charge_parts(1, &[suffix(later, later + rest)]),
                    within(LIMIT - SAMPLED + more)
                );
                assert_eq!(close(&mut quota, 1, 10), crossed);
            }
        }

        /// The earlier window gets the weighted overlap before the boundary
        /// only, which can push it over.
        #[test]
        fn the_earlier_window_counts_its_weighted_overlap() {
            let mut quota = quota();
            let boundary = 4 * S;
            let early = boundary - S / 2;
            assert_eq!(
                quota
                    .charge_parts(2, &[suffix(early, early + 95_000_000)])
                    .crossed,
                None
            );
            // 100 µs sampled on each side: 6.4 ms in each window.
            let span = quota.charge_parts(2, &[prefix(boundary - 100_000, boundary + 100_000)]);
            let expected = Charged {
                crossed: crossing(2, 20_280),
                peak_ns: 101_400_000,
            };
            assert_eq!(span, expected);
            assert_eq!((quota.window, quota.spent), (4, 6_400_000));
        }

        /// A decision stamp on a boundary: the prefix ends in the earlier
        /// window and the suffix lies wholly in the later one.
        #[test]
        fn a_suffix_from_a_decision_on_the_boundary_is_in_the_next_window() {
            let mut quota = quota();
            let boundary = 6 * S;
            assert_eq!(
                quota.charge_parts(
                    3,
                    &[
                        prefix(boundary - 100, boundary),
                        suffix(boundary, boundary + 50)
                    ]
                ),
                within(6_400)
            );
            assert_eq!(state(&quota), (3, 6, 50, [6_400, 0, 0, 0], 0));
            let later = boundary + S / 2;
            assert_eq!(
                quota.charge_parts(3, &[suffix(later, later + LIMIT - 50)]),
                within(LIMIT)
            );
            // The prefix's window is what takes the next one over.
            assert_eq!(close(&mut quota, 3, 7), crossing(3, 20_001));
        }

        #[test]
        fn a_whole_window_inside_a_part_is_its_length_weighted() {
            let base = 3 * S;
            let mut quota = quota();
            assert_eq!(
                quota.charge_parts(1, &[suffix(base + S / 2, base + 2 * S + 1)]),
                Charged {
                    crossed: crossing(1, 100_000),
                    peak_ns: S,
                }
            );
            let mut quota = super::quota();
            assert_eq!(
                quota.charge_parts(1, &[prefix(base + S / 2, base + 3 * S + 7)]),
                Charged {
                    crossed: crossing(1, 6_400_000),
                    peak_ns: S * SAMPLED,
                }
            );
            let full = S * SAMPLED;
            let expected = (1, 6, 7 * SAMPLED, [full, full, full / 2, 0], 1);
            assert_eq!(state(&quota), expected);
        }

        /// The crossing is of the first window the parts close over budget;
        /// a later part adds to the peak only.
        #[test]
        fn the_first_part_over_budget_is_the_crossing() {
            let mut quota = quota();
            let boundary = 9 * S;
            // 128 ms to the boundary, then a whole window and more.
            let parts = [
                prefix(boundary - 2_000_000, boundary),
                suffix(boundary, boundary + S + 1),
            ];
            assert_eq!(
                quota.charge_parts(1, &parts),
                Charged {
                    crossed: crossing(1, 25_600),
                    peak_ns: S,
                }
            );
            // One prefix over a boundary: the window it leaves open holds
            // more, and is not the crossing.
            let mut quota = super::quota();
            assert_eq!(
                quota.charge_parts(2, &[prefix(boundary - 2_000_000, boundary + 3_000_000)]),
                Charged {
                    crossed: crossing(2, 25_600),
                    peak_ns: 192_000_000,
                }
            );
            assert_eq!(close(&mut quota, 2, 10), None);
        }

        #[test]
        fn weighted_spend_saturates_and_is_reported_once() {
            let base = 40 * S;
            let mut quota = quota();
            assert_eq!(
                quota.charge_parts(1, &[part(base, base + 2, u64::MAX)]),
                within(u64::MAX)
            );
            // Saturated, never wrapped.
            assert_eq!(
                quota.charge_parts(1, &[part(base + 3, base + 4, u64::MAX)]),
                within(u64::MAX)
            );
            assert_eq!(
                quota.charge_parts(1, &[suffix(base + 5, base + 6)]),
                within(u64::MAX)
            );
            assert_eq!(close(&mut quota, 1, 41), crossing(1, u64::MAX / 5_000));
            // Latched.
            assert_eq!(close(&mut quota, 1, 42), None);
            // Whole windows weighted beyond 64 bits: their sum is not.
            let mut quota = super::quota();
            assert_eq!(
                quota.charge_parts(2, &[part(base, base + 9 * S, u64::MAX / 2)]),
                Charged {
                    crossed: crossing(2, u64::MAX / 5_000),
                    peak_ns: u64::MAX,
                }
            );
            assert_eq!(quota.earlier, [u64::MAX; EARLIER]);
            // Extreme stamps: the last window ends at u64::MAX.
            let mut quota = super::quota();
            let last = quota.charge_parts(1, &[prefix(u64::MAX - 10, u64::MAX)]);
            assert_eq!(last, within(10 * SAMPLED));
        }

        #[test]
        fn each_generation_starts_afresh_and_names_itself() {
            let mut quota = quota();
            let base = 20 * S;
            let share = LIMIT / SAMPLED;
            assert_eq!(
                quota.charge_parts(4, &[prefix(base, base + share)]).crossed,
                None
            );
            // A replacement in the same window starts from 0.
            let at = base + 1_000_000;
            assert_eq!(
                quota.charge_parts(5, &[prefix(at, at + share)]).crossed,
                None
            );
            let mid = base + S / 2;
            assert_eq!(quota.charge_parts(5, &[suffix(mid, mid + 1)]).crossed, None);
            assert_eq!(close(&mut quota, 5, 21), crossing(5, 20_000));
            // A late tap that pinned 4 starts 4 afresh and names 4, never 5.
            let late = 21 * S + 10;
            let decision = late + share;
            assert_eq!(
                quota
                    .charge_parts(4, &[prefix(late, decision), suffix(decision, decision + 1)])
                    .crossed,
                None
            );
            assert_eq!(close(&mut quota, 4, 22), crossing(4, 20_000));
            assert_eq!(close(&mut quota, 4, 23), None);
        }

        #[test]
        fn an_older_part_never_moves_the_window_back() {
            let mut quota = quota();
            let base = 30 * S;
            let at = base + S / 2;
            assert_eq!(
                quota.charge_parts(1, &[suffix(at, at + 1_000)]).peak_ns,
                1_000
            );
            assert_eq!(
                quota.charge_parts(1, &[prefix(base - S / 2, base + 2_000)]),
                within(1_000 + 2_000 * SAMPLED)
            );
            assert_eq!(quota.window, 30);
        }

        #[test]
        fn no_generation_or_no_window_budgets_nothing() {
            let mut quota = quota();
            assert_eq!(
                quota.charge_parts(0, &[prefix(0, 10 * S)]),
                Charged::default()
            );
            assert_eq!(state(&quota), (0, 0, 0, [0; EARLIER], 0));
            let mut off = TapQuota::new(0, 20_000);
            assert_eq!(
                off.charge_parts(1, &[prefix(0, 10 * S)]),
                Charged::default()
            );
            // At 100% an unweighted window cannot cross; a weighted one can.
            let mut full = TapQuota::new(S, 1_000_000);
            assert_eq!(full.charge_parts(1, &[suffix(S, 5 * S)]).crossed, None);
            let mut full = TapQuota::new(S, 1_000_000);
            assert_eq!(
                full.charge_parts(1, &[prefix(S, 5 * S)]).crossed,
                crossing(1, 12_800_000)
            );
        }
    }
}
