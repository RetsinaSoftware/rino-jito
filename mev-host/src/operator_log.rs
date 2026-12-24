//! What the host tells the operator: the one log target of every line, and
//! how often a line that a runner can cause again and again is logged.
//!
//! All of it is cold: the session thread, startup and teardown. Nothing
//! here is on a publication path, and no counter depends on it: an event is
//! counted whether or not its line is logged.

use {
    crate::host::{lock, monotonic_ns},
    log::Level,
    std::{fmt, sync::Mutex},
};

/// Target of every operator line of this crate: under `solana`, which the
/// validator's default filter (`solana=info`) shows; this crate's own
/// `mev_host` is not. The `mev-feed` datapoints have a target of their own
/// below it, `solana_mev_host::metrics`.
pub(crate) const LOG_TARGET: &str = "solana_mev_host";

/// The time the limits below are for.
const WINDOW_NS: u64 = 60_000_000_000;

/// `detaches` indices, each with a line of its own in [`EndBudget`].
const END_REASONS: usize = 8;
/// Lines in any [`WINDOW_NS`] that the ends of sessions share, beside one for
/// each reason: 20 in all, and at most 13 for one reason.
const SHARED_ENDS: usize = 12;

/// Whether the logger takes a line of `level`. The logger is not ours, so it
/// is asked with none of the locks here held. A line it does not take uses no
/// room and is not reported as suppressed.
fn shown(level: Level) -> bool {
    log::log_enabled!(target: LOG_TARGET, level)
}

/// When the latest `LINES` lines were logged, oldest first; `None` before as
/// many have been.
struct Room<const LINES: usize>([Option<u64>; LINES]);

impl<const LINES: usize> Default for Room<LINES> {
    fn default() -> Self {
        Self([None; LINES])
    }
}

impl<const LINES: usize> Room<LINES> {
    /// Takes the room of one line, if there is any at `now_ns`.
    fn take(&mut self, now_ns: u64) -> bool {
        if let Some(Some(oldest)) = self.0.first().copied()
            && now_ns.saturating_sub(oldest) < WINDOW_NS
        {
            return false;
        }
        self.0.rotate_left(1);
        if let Some(newest) = self.0.last_mut() {
            *newest = Some(now_ns);
        }
        true
    }
}

#[derive(Default)]
struct Window<R> {
    room: R,
    /// The latest time seen. A reading below it (a clock that failed reads
    /// 0) counts as this, so it neither opens nor prolongs a window.
    latest_ns: u64,
    /// Lines refused since the last one logged.
    suppressed: u64,
}

impl<R> Window<R> {
    fn admit(&mut self, now_ns: u64, take: impl FnOnce(&mut R, u64) -> bool) -> Option<Suppressed> {
        self.latest_ns = self.latest_ns.max(now_ns);
        if take(&mut self.room, self.latest_ns) {
            return Some(Suppressed(std::mem::take(&mut self.suppressed)));
        }
        self.suppressed = self.suppressed.saturating_add(1);
        None
    }
}

/// The lines suppressed since the last one logged, which are then forgotten.
fn take_suppressed<R>(window: &Mutex<Window<R>>) -> u64 {
    std::mem::take(&mut lock(window).suppressed)
}

/// At most `LINES` lines in any [`WINDOW_NS`].
#[derive(Default)]
pub(crate) struct Budget<const LINES: usize>(Mutex<Window<Room<LINES>>>);

impl<const LINES: usize> Budget<LINES> {
    /// Whether one more line of `level` may be logged now; if so it is
    /// counted, and what comes back goes at the end of it. The lock is
    /// released by the time the caller calls the logger.
    pub(crate) fn admit(&self, level: Level) -> Option<Suppressed> {
        self.admit_by(level, monotonic_ns)
    }

    /// [`Self::admit`] by the caller's `clock`. It is read after the logger
    /// has answered, which can take its time, and not for a line that is not
    /// shown; no lock is held then either.
    pub(crate) fn admit_by(&self, level: Level, clock: impl FnOnce() -> u64) -> Option<Suppressed> {
        if !shown(level) {
            return None;
        }
        self.admit_at(clock())
    }

    fn admit_at(&self, now_ns: u64) -> Option<Suppressed> {
        lock(&self.0).admit(now_ns, Room::take)
    }
}

#[derive(Default)]
struct EndRoom {
    /// By `detaches` index.
    own: [Room<1>; END_REASONS],
    shared: Room<SHARED_ENDS>,
}

impl EndRoom {
    /// The reason's own line first: whatever the others have used, an end is
    /// logged if its reason had no line in the last [`WINDOW_NS`]. An index
    /// that is no reason has the shared lines only.
    fn take(&mut self, index: usize, now_ns: u64) -> bool {
        self.own.get_mut(index).is_some_and(|own| own.take(now_ns)) || self.shared.take(now_ns)
    }
}

/// The limit of the lines about the end of a session.
#[derive(Default)]
pub(crate) struct EndBudget(Mutex<Window<EndRoom>>);

impl EndBudget {
    /// [`Budget::admit`] for an end booked under `detaches[index]`. The
    /// suppressed lines are counted over all reasons.
    pub(crate) fn admit(&self, level: Level, index: usize) -> Option<Suppressed> {
        if !shown(level) {
            return None;
        }
        self.admit_at(monotonic_ns(), index)
    }

    fn admit_at(&self, now_ns: u64, index: usize) -> Option<Suppressed> {
        lock(&self.0).admit(now_ns, |room, now_ns| room.take(index, now_ns))
    }
}

/// How many lines of its kind were not logged before this one: nothing, or a
/// remark for the end of the line.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Suppressed(u64);

impl fmt::Display for Suppressed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            0 => Ok(()),
            lines => write!(f, " ({lines} earlier lines of this kind suppressed)"),
        }
    }
}

/// The limits of one host, each on its own: one kind of line cannot use up
/// another's. What is logged once (startup, the closing of admission, the
/// teardown's errors and its overrun warning) has none.
#[derive(Default)]
pub(crate) struct Budgets {
    pub(crate) attach: Budget<20>,
    /// Every end of a session, a normal one at shutdown included.
    pub(crate) end: EndBudget,
    pub(crate) mlock: Budget<4>,
    pub(crate) ledger: Budget<4>,
    pub(crate) bam: Budget<4>,
    pub(crate) release: Budget<4>,
    pub(crate) activation: Budget<4>,
}

impl Budgets {
    /// One line with the suppressed lines that no later line of their kind
    /// has reported, if there are any. For the end of `mevSession`, the only
    /// thread that logs these kinds.
    pub(crate) fn log_suppressed(&self) {
        if !shown(Level::Warn) {
            return;
        }
        let counts = [
            take_suppressed(&self.attach.0),
            take_suppressed(&self.end.0),
            take_suppressed(&self.mlock.0),
            take_suppressed(&self.ledger.0),
            take_suppressed(&self.bam.0),
            take_suppressed(&self.release.0),
            take_suppressed(&self.activation.0),
        ];
        if counts == [0; 7] {
            return;
        }
        let [attach, end, mlock, ledger, bam, release, activation] = counts;
        log::warn!(
            target: LOG_TARGET,
            "mev host: suppressed lines not reported before: attach={attach} end={end} \
             mlock={mlock} ledger={ledger} bam={bam} release={release} \
             activation={activation}"
        );
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    const T0: u64 = 1_000_000_000_000;
    const SEC: u64 = 1_000_000_000;

    /// The window rolls with each line: room comes back one line at a time,
    /// exactly one window after the line that took it.
    #[test]
    fn a_line_frees_its_room_exactly_one_window_later() {
        let budget = Budget::<4>::default();
        for nth in 0..4 {
            assert_eq!(budget.admit_at(T0 + nth * 10 * SEC), Some(Suppressed(0)));
        }
        assert_eq!(budget.admit_at(T0 + 30 * SEC), None);
        assert_eq!(budget.admit_at(T0 + WINDOW_NS - 1), None);
        assert_eq!(budget.admit_at(T0 + WINDOW_NS), Some(Suppressed(2)));
        // The second line's room is not free yet, then it is.
        assert_eq!(budget.admit_at(T0 + WINDOW_NS + 10 * SEC - 1), None);
        assert_eq!(
            budget.admit_at(T0 + WINDOW_NS + 10 * SEC),
            Some(Suppressed(1))
        );
    }

    /// However the attempts fall, across the multiples of the window too, no
    /// 60 s hold more lines than the limit, and every attempt is either
    /// logged or reported as suppressed.
    #[test]
    fn no_window_holds_more_than_the_limit() {
        let budget = Budget::<4>::default();
        let mut logged = Vec::new();
        let mut accounted = 0;
        let mut attempts = 0;
        for tick in 0..1_000 {
            // Every 0.7 s, with a pause of 45 s now and then.
            let now_ns = T0 + tick * 700_000_000 + tick / 100 * 45 * SEC;
            attempts += 1;
            if let Some(Suppressed(suppressed)) = budget.admit_at(now_ns) {
                logged.push(now_ns);
                accounted += 1 + suppressed;
            }
        }
        accounted += take_suppressed(&budget.0);
        assert_eq!(accounted, attempts);
        assert!(logged.len() > 8, "{logged:?}");
        for five in logged.windows(5) {
            assert!(five[4] - five[0] >= WINDOW_NS, "{five:?}");
        }
    }

    /// A clock that reads 0, or goes back, neither opens a full window nor
    /// keeps it shut for longer.
    #[test]
    fn a_failed_clock_reading_changes_no_window() {
        let budget = Budget::<4>::default();
        for _ in 0..4 {
            assert!(budget.admit_at(T0).is_some());
        }
        for failed in [0, T0 - 1, 0] {
            assert_eq!(budget.admit_at(failed), None);
        }
        assert_eq!(budget.admit_at(T0 + WINDOW_NS - 1), None);
        assert_eq!(budget.admit_at(T0 + WINDOW_NS), Some(Suppressed(4)));

        // Failing from the start: limited all the same.
        let budget = Budget::<4>::default();
        for _ in 0..4 {
            assert!(budget.admit_at(0).is_some());
        }
        assert_eq!(budget.admit_at(0), None);
        assert_eq!(budget.admit_at(WINDOW_NS), Some(Suppressed(1)));
    }

    /// 25 ends of one reason use up its own line and the shared ones; the
    /// first end of every other reason is logged all the same. With that, 20
    /// lines are out and there is no more until the window has passed.
    #[test]
    fn every_end_reason_has_a_line_of_its_own() {
        let budget = EndBudget::default();
        let logged = (0..25)
            .filter(|_| budget.admit_at(T0, 1) == Some(Suppressed(0)))
            .count();
        assert_eq!(logged, 1 + SHARED_ENDS);
        for (index, suppressed) in [(6, 12), (0, 0), (2, 0), (3, 0), (4, 0), (5, 0), (7, 0)] {
            assert_eq!(budget.admit_at(T0, index), Some(Suppressed(suppressed)));
        }
        for now_ns in [T0, T0 + WINDOW_NS - 1] {
            for index in 0..END_REASONS {
                assert_eq!(budget.admit_at(now_ns, index), None);
            }
        }
        assert_eq!(budget.admit_at(T0 + WINDOW_NS, 6), Some(Suppressed(16)));
    }

    /// Over changing floods: never more than 20 ends in 60 s or 13 of one
    /// reason, an end is left out only if its reason had a line in the last
    /// 60 s, and every end is either logged or reported as suppressed.
    #[test]
    fn no_window_holds_more_ends_than_the_limits() {
        const PER_PHASE: usize = 40;
        let budget = EndBudget::default();
        let mut logged: Vec<(u64, usize)> = Vec::new();
        let mut accounted = 0;
        let mut attempts = 0;
        let mut now_ns = T0;
        // An end every 0.7 s, of three reasons at a time, others every 28 s.
        for phase in 0..50 {
            for nth in 0..PER_PHASE {
                now_ns += 700_000_000;
                attempts += 1;
                let index = (phase * 3 + nth % 3) % END_REASONS;
                if let Some(Suppressed(suppressed)) = budget.admit_at(now_ns, index) {
                    logged.push((now_ns, index));
                    accounted += 1 + suppressed;
                } else {
                    assert!(
                        logged
                            .iter()
                            .any(|(at, of)| *of == index && now_ns - at < WINDOW_NS),
                        "reason {index} at {now_ns}"
                    );
                }
            }
        }
        accounted += take_suppressed(&budget.0);
        assert_eq!(accounted, attempts);
        for lines in logged.windows(21) {
            assert!(lines[20].0 - lines[0].0 >= WINDOW_NS, "{lines:?}");
        }
        for reason in 0..END_REASONS {
            let times: Vec<u64> = logged
                .iter()
                .filter(|(_, index)| *index == reason)
                .map(|(at, _)| *at)
                .collect();
            assert!(!times.is_empty(), "reason {reason}");
            for lines in times.windows(14) {
                assert!(lines[13] - lines[0] >= WINDOW_NS, "reason {reason}");
            }
        }
    }

    /// An index that is no reason has the shared lines only, and a clock that
    /// fails or goes back opens no room.
    #[test]
    fn an_unknown_end_reason_and_a_failed_clock_gain_nothing() {
        let budget = EndBudget::default();
        for _ in 0..SHARED_ENDS {
            assert!(budget.admit_at(T0, END_REASONS).is_some());
        }
        assert_eq!(budget.admit_at(T0, usize::MAX), None);
        assert_eq!(budget.admit_at(0, 2), Some(Suppressed(1)));
        for now_ns in [0, T0 - 1, T0 + WINDOW_NS - 1] {
            assert_eq!(budget.admit_at(now_ns, 2), None);
        }
        assert_eq!(budget.admit_at(T0 + WINDOW_NS, 2), Some(Suppressed(3)));
    }

    /// Each kind has its own limit, and another host has limits of its own.
    #[test]
    fn every_kind_is_limited_on_its_own() {
        type Admit<'a> = Box<dyn Fn() -> bool + 'a>;
        fn kinds(budgets: &Budgets) -> [(u32, Admit<'_>); 6] {
            [
                (20, Box::new(|| budgets.attach.admit_at(T0).is_some())),
                // Of one reason.
                (13, Box::new(|| budgets.end.admit_at(T0, 1).is_some())),
                (4, Box::new(|| budgets.mlock.admit_at(T0).is_some())),
                (4, Box::new(|| budgets.ledger.admit_at(T0).is_some())),
                (4, Box::new(|| budgets.bam.admit_at(T0).is_some())),
                (4, Box::new(|| budgets.release.admit_at(T0).is_some())),
            ]
        }
        for _host in 0..2 {
            let budgets = Budgets::default();
            // The ones before are used up, and take nothing from the next.
            for (limit, admit) in kinds(&budgets) {
                for _ in 0..limit {
                    assert!(admit());
                }
                assert!(!admit());
            }
        }
    }

    /// No logger of this process takes a line from this thread: the clock is
    /// not read, and the line is neither counted nor suppressed.
    #[test]
    fn the_clock_is_not_read_for_a_line_that_is_not_shown() {
        let budget = Budget::<1>::default();
        let read = std::cell::Cell::new(false);
        let admitted = budget.admit_by(Level::Warn, || {
            read.set(true);
            T0
        });
        assert_eq!((admitted, read.get()), (None, false));
        assert_eq!(budget.admit_at(T0), Some(Suppressed(0)));
    }

    #[test]
    fn only_suppressed_lines_are_remarked_on() {
        assert_eq!(Suppressed(0).to_string(), "");
        assert_eq!(
            Suppressed(7).to_string(),
            " (7 earlier lines of this kind suppressed)"
        );
    }
}
