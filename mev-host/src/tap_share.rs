//! The tap-share rule (design 26.5.2), for the service's cells
//! ([`crate::epoch`]) and the stock publishers ([`crate::quota`]) alike.
//!
//! What is judged is the spend of the last five closed windows over their
//! five lengths, when the last of them closes. A window from before the
//! session counts as no spend over the nominal length. Five windows tell a
//! costly subscription from one interruption of a publishing thread. Over the
//! service's sampled windows this is an estimate, by which it only decides to
//! measure (design 26.5.3).
//!
//! A share is over the limit of `ppm` when `spend · 10⁶ > ppm · length`.
//! This is exact for every input. Five `u64` spends are below 2⁶⁷, so the
//! left product is below 2⁸⁷. The right one can exceed 128 bits for a huge
//! `ppm` and then saturates far above any left one, which is the same
//! answer. Nothing is rounded: 100 000 001 ns of five seconds are over 2%
//! and 100 000 000 ns are not.

/// The closed windows before the one that closes which are judged with it:
/// five in all.
pub(crate) const EARLIER: usize = 4;

/// Parts per million.
const PPM: u128 = 1_000_000;

/// The spend of some windows and their length, both in nanoseconds. Never
/// rounded or cut for the five windows of the rule.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Share {
    pub spend_ns: u128,
    pub length_ns: u128,
}

impl Share {
    /// The sum of `windows`, each a spend and a length.
    pub(crate) fn of(windows: impl IntoIterator<Item = (u64, u64)>) -> Self {
        windows
            .into_iter()
            .fold(Self::default(), |sum, (spend_ns, length_ns)| Self {
                spend_ns: sum.spend_ns.saturating_add(u128::from(spend_ns)),
                length_ns: sum.length_ns.saturating_add(u128::from(length_ns)),
            })
    }

    /// Whether this is more than `ppm / 10⁶`, exactly (see the [module
    /// docs](self)). A spend in no time is, whatever `ppm`; no spend never.
    pub(crate) fn over(self, ppm: u64) -> bool {
        self.spend_ns.saturating_mul(PPM) > u128::from(ppm).saturating_mul(self.length_ns)
    }

    /// This in parts per million, rounded down, for reports: `u64::MAX` if
    /// it does not fit and for a spend in no time, 0 for no spend.
    pub(crate) fn ppm(self) -> u64 {
        if self.spend_ns == 0 {
            return 0;
        }
        self.spend_ns
            .saturating_mul(PPM)
            .checked_div(self.length_ns)
            .map_or(u64::MAX, |ppm| u64::try_from(ppm).unwrap_or(u64::MAX))
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;

    fn five(spend_ns: u64, length_ns: u64) -> Share {
        Share::of([(spend_ns, length_ns); 5])
    }

    #[test]
    fn the_comparison_is_strict_and_exact() {
        let limit = five(20_000_000, S);
        assert_eq!((limit.over(20_000), limit.ppm()), (false, 20_000));
        // One nanosecond in five seconds more: over, and the same rounded.
        let more = Share {
            spend_ns: 100_000_001,
            ..limit
        };
        assert_eq!((more.over(20_000), more.ppm()), (true, 20_000));
        // Each window counts at its own length: 60 ms of 3 s.
        let uneven = [(0, S / 2), (60_000_000, S), (0, S / 2), (0, S), (0, 0)];
        assert_eq!(Share::of(uneven).ppm(), 20_000);
        assert!(!Share::of(uneven).over(20_000));
        assert!(Share::of(uneven).over(19_999));
        // 100%.
        assert!(!five(S, S).over(1_000_000));
        assert!(five(S + 1, S).over(1_000_000));
    }

    /// The largest sums neither wrap nor saturate on the side of the spend,
    /// and where the other product saturates it still compares right.
    #[test]
    fn the_extremes_compare_right() {
        let most = 5 * u128::from(u64::MAX);
        let full = five(u64::MAX, u64::MAX);
        assert_eq!((full.spend_ns, full.length_ns), (most, most));
        assert!(most.checked_mul(PPM).is_some());
        assert!(u128::from(u64::MAX).checked_mul(most).is_none());
        assert!(!full.over(u64::MAX), "the right product saturated");
        assert!(!full.over(1_000_000));
        assert!(full.over(999_999));
        assert_eq!(full.ppm(), 1_000_000);

        assert_eq!(five(u64::MAX, S).ppm(), u64::MAX / 1_000);
        assert_eq!(five(u64::MAX, 1).ppm(), u64::MAX, "does not fit");
        // No time at all.
        assert!(five(1, 0).over(u64::MAX));
        assert_eq!(five(1, 0).ppm(), u64::MAX);
        assert!(!five(0, 0).over(0));
        assert_eq!(five(0, 0).ppm(), 0);
        // A limit of nothing is exceeded by anything.
        assert!(five(1, u64::MAX).over(0));
        assert_eq!(five(1, u64::MAX).ppm(), 0);
        assert!(!five(0, u64::MAX).over(0));
    }
}
