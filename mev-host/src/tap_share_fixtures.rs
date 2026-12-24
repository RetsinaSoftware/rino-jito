//! The five cases of design 26.5.2, one test per case and budget: the
//! service's (`crate::epoch`) and the stock publisher's (`crate::quota`).
//! The service first suspects and then decides by exactly timed windows
//! (design 26.5.3).
//!
//! | Case | Stock | Service: suspected | Decided |
//! | --- | --- | --- | --- |
//! | 1.3%, one 200 µs interruption in a sampled prefix (weight 64) | none | no | none |
//! | 1.3%, one 15 ms interruption in an exactly timed part | none | no | none |
//! | a steady 2.5% | close of window 5 (4 is equality) | 5 | 11 |
//! | 12% | close of window 1, not before | 1 | 3 |
//! | a steady 2%, exactly | none | no | none |
//!
//! Nothing here reads a clock or sleeps. Every charge and every close goes
//! through the budget's own code with stamps the test makes up. Windows are
//! one second and the limit is 2%. Each test runs its whole timeline and
//! prints it before it asserts, so a failure shows every decision.
//!
//! A service decision is the assessment of a close. A stock publisher has no
//! one to close its windows but itself, so its decision on a window comes
//! with its first charge of a later one.

use crate::{
    epoch::{Capability, Private, Registry},
    quota::{Part, TapQuota},
};

const S: u64 = 1_000_000_000;
const MS: u64 = 1_000_000;
/// 2%.
const PPM: u64 = 20_000;
/// The start of window 1.
const T0: u64 = 10 * S;
/// Windows every case runs: after the interruption in window
/// [`INTERRUPTED`], it is in the last five, and then out of them again.
const WINDOWS: u64 = 12;
/// The window of the one interruption: the five before it are steady.
const INTERRUPTED: u64 = 6;
/// The weight of a sampled prefix.
const WEIGHT: u64 = 64;

/// The start of window `window`, from 1.
fn start_of(window: u64) -> u64 {
    T0 + (window - 1) * S
}

/// One interval of publishing work.
#[derive(Clone, Copy, Debug)]
struct Work {
    ns: u64,
    weight: u64,
}

impl Work {
    const fn exact(ns: u64) -> Self {
        Self { ns, weight: 1 }
    }

    const fn sampled(ns: u64) -> Self {
        Self { ns, weight: WEIGHT }
    }

    fn charged(self) -> u64 {
        self.ns * self.weight
    }
}

/// A sampled prefix interrupted for 200 µs: charged as 12.8 ms.
const IN_A_SAMPLE: Work = Work::sampled(200_000);
/// An exactly timed part interrupted for 15 ms.
const IN_AN_EXACT_PART: Work = Work::exact(15 * MS);

/// What one thread does: `steady_ms` charged milliseconds in every window,
/// one at a time, and `interruption` once, late in window [`INTERRUPTED`].
#[derive(Clone, Copy, Debug)]
struct Case {
    steady_ms: u64,
    interruption: Option<Work>,
}

impl Case {
    const fn steady(steady_ms: u64) -> Self {
        Self {
            steady_ms,
            interruption: None,
        }
    }

    /// 1.3%, and `interruption`.
    const fn interrupted(interruption: Work) -> Self {
        Self {
            steady_ms: 13,
            interruption: Some(interruption),
        }
    }

    /// The charges of `window`, each with its start, in order and all inside
    /// the window. A steady millisecond is `unit` of work.
    fn charges(self, window: u64, unit: Work) -> Vec<(u64, Work)> {
        assert_eq!(unit.charged(), MS);
        let start = start_of(window);
        let mut charges: Vec<_> = (1..=self.steady_ms)
            .map(|n| (start + n * 4 * MS, unit))
            .collect();
        if window == INTERRUPTED
            && let Some(interruption) = self.interruption
        {
            charges.push((start + 3 * S / 4, interruption));
        }
        let ends: Vec<_> = charges.iter().map(|(at, work)| at + work.ns).collect();
        assert!(
            charges
                .iter()
                .skip(1)
                .zip(&ends)
                .all(|(a, end)| a.0 >= *end)
        );
        assert!(ends.iter().all(|end| *end < start + S));
        charges
    }

    /// The most one window is charged, over all of them.
    fn largest_window_ns(self) -> u64 {
        self.steady_ms * MS + self.interruption.map_or(0, Work::charged)
    }
}

/// One thread on `slot` of a service ledger, every window closed on time.
/// `None`, with the reason printed, where the service budget cannot exist.
/// Returns the windows whose close found the ledger under suspicion and the
/// ones reported as its first crossing.
fn service(case: Case, slot: usize) -> Option<(Vec<u64>, Vec<u64>)> {
    let Ok(proof) = Capability::detect().lock_free() else {
        eprintln!("skipped: no lock-free 128-bit compare-and-swap");
        return None;
    };
    let registry = Registry::new(proof, 2, S, PPM, T0).unwrap();
    let ledger = registry.register(1).unwrap();
    let mut publisher = Private::default();
    let (mut suspected, mut first) = (Vec::new(), Vec::new());
    let mut timeline = Vec::new();
    for window in 1..=WINDOWS {
        assert_eq!(registry.epoch(), window, "epochs count as windows do");
        for (_, work) in case.charges(window, Work::exact(MS)) {
            publisher
                .charge(&ledger, slot, window, work.charged())
                .unwrap();
        }
        let end = start_of(window + 1);
        let mut assessed = 0;
        registry
            .close(
                end,
                || end,
                |assessment| {
                    assessed += 1;
                    assert_eq!(assessment.epoch, window);
                    timeline.push((window, assessment.peak_ns, assessment.crossed));
                    if assessment.suspected {
                        suspected.push(window);
                    }
                    if assessment.first_crossing {
                        first.push(window);
                    }
                },
            )
            .expect("due");
        assert_eq!(assessed, 1, "one ledger");
    }
    eprintln!("service, slot {slot}, {case:?}: (window, spend ns, over) {timeline:?}");
    let largest = registry.take_report().peak_ns;
    assert_eq!(largest, case.largest_window_ns(), "the largest one window");
    Some((suspected, first))
}

/// [`service`] on a slot of its own and on the shared overflow slot:
/// suspected and then decided, once each, at the closes of `expected`.
fn service_decides(case: Case, expected: Option<(u64, u64)>) {
    let (suspected, first): (Vec<_>, Vec<_>) = expected.into_iter().unzip();
    let runs = [0, usize::MAX].map(|slot| service(case, slot));
    for run in runs.into_iter().flatten() {
        assert_eq!(run, (suspected.clone(), first.clone()), "{case:?}");
    }
}

/// When a stock publisher's budget reported its crossing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reported {
    /// By the first charge after this window: the window was closed.
    AtTheCloseOf(u64),
    /// By a later charge inside this window, which was still open.
    Inside(u64),
}

/// How a stock publisher is charged.
#[derive(Clone, Copy, Debug)]
enum Calls {
    /// Taps timed as a whole, but for an interrupted sample.
    Plain,
    /// Sampled taps: every steady millisecond is a prefix at its weight.
    Sampled,
}

/// One stock publisher, through every window and one charge into the next,
/// which closes the last. Returns what it reported.
fn stock(case: Case, calls: Calls) -> Vec<Reported> {
    let unit = match calls {
        Calls::Plain => Work::exact(MS),
        Calls::Sampled => Work::sampled(MS / WEIGHT),
    };
    let mut quota = TapQuota::new(S, PPM);
    let mut reported = Vec::new();
    let mut largest = 0;
    for window in 1..=WINDOWS + 1 {
        let mut charges = case.charges(window, unit);
        if window > WINDOWS {
            charges.truncate(1);
        }
        for (n, (at, work)) in charges.into_iter().enumerate() {
            let end = at + work.ns;
            let charged = match (calls, work.weight) {
                (Calls::Plain, 1) => quota.charge(1, at, end),
                (_, weight) => quota.charge_parts(
                    1,
                    &[Part {
                        from: at,
                        to: end,
                        weight,
                    }],
                ),
            };
            largest = largest.max(charged.peak_ns);
            if charged.crossed.is_some() {
                reported.push(if n == 0 {
                    Reported::AtTheCloseOf(window - 1)
                } else {
                    Reported::Inside(window)
                });
            }
        }
    }
    eprintln!("stock, {calls:?}, {case:?}: reported {reported:?}, largest window {largest} ns");
    assert_eq!(largest, case.largest_window_ns(), "the largest one window");
    reported
}

/// [`stock`] on plain and on sampled taps, reporting exactly `expected`.
fn stock_reports(case: Case, expected: &[Reported]) {
    let runs = [Calls::Plain, Calls::Sampled].map(|calls| stock(case, calls));
    assert_eq!(runs, [expected, expected], "plain, then sampled: {case:?}");
}

#[test]
fn service_one_interrupted_sample_at_a_low_share_does_not_detach() {
    assert_eq!(IN_A_SAMPLE.charged(), 12_800_000);
    service_decides(Case::interrupted(IN_A_SAMPLE), None);
}

#[test]
fn stock_one_interrupted_sample_at_a_low_share_does_not_detach() {
    stock_reports(Case::interrupted(IN_A_SAMPLE), &[]);
}

#[test]
fn service_one_interrupted_exact_part_at_a_low_share_does_not_detach() {
    service_decides(Case::interrupted(IN_AN_EXACT_PART), None);
}

#[test]
fn stock_one_interrupted_exact_part_at_a_low_share_does_not_detach() {
    stock_reports(Case::interrupted(IN_AN_EXACT_PART), &[]);
}

/// Four windows of 25 ms are 100 ms in five seconds: exactly the limit, for
/// the suspicion and for the decision, whose windows begin with the seventh.
#[test]
fn service_a_steady_two_and_a_half_percent_detaches_at_the_eleventh_close() {
    service_decides(Case::steady(25), Some((5, 11)));
}

#[test]
fn stock_a_steady_two_and_a_half_percent_detaches_at_the_fifth_close() {
    stock_reports(Case::steady(25), &[Reported::AtTheCloseOf(5)]);
}

/// 120 ms in five seconds, four of which have not existed.
#[test]
fn service_twelve_percent_detaches_at_the_third_close() {
    service_decides(Case::steady(120), Some((1, 3)));
}

#[test]
fn stock_twelve_percent_detaches_at_the_first_close() {
    stock_reports(Case::steady(120), &[Reported::AtTheCloseOf(1)]);
}

#[test]
fn service_exactly_two_percent_does_not_detach() {
    service_decides(Case::steady(20), None);
}

#[test]
fn stock_exactly_two_percent_does_not_detach() {
    stock_reports(Case::steady(20), &[]);
}
