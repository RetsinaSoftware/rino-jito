//! Statistics of the feed thread (design 7): per-kind counts, losses,
//! transit latency (`now − publish_ns`) and the offered / accepted /
//! dropped / callback-completed counts.
//!
//! The counts are kept truthful:
//! - `accepted` counts producer records taken off a ring; synthesised
//!   `LOSS` records are never counted as producer records.
//! - `dropped` counts records the producer is known to have lost (sequence
//!   gaps and the aggregate counters). A loss whose size is unknown (an
//!   overrun, or a counter that went backwards) adds nothing there and is
//!   counted in `loss_unknown` instead, so `offered = accepted + dropped` is
//!   a lower bound and says so.
//! - `completed` counts callbacks that returned, records and `LOSS`
//!   separately; a record taken off a ring but not delivered because the
//!   session had ended is `undelivered`.
//! - Losses are also kept per ring id (`0xFFFF_FFFF` for no-ring drops,
//!   ring 3 for events contention), each `LOSS` counted once where it is
//!   synthesised. The ring's own `dropped` counter is never added.
//! - `callback_max` is the longest callback that returned in this session,
//!   with its record kind (design 31.5), so that a slow module can be told
//!   from a slow feed. It is taken between two clock reads the feed thread
//!   makes anyway: the first is the one that dates the transit of a producer
//!   record, or the `publish_ns` of a synthesised `LOSS`; the second is the
//!   one behind the heartbeat check after the callback. So it also holds the
//!   runner's few steps before the call (heartbeat and admission checks, the
//!   transit sample or the encoding of the `LOSS`) and any time the thread
//!   was not running: an upper bound of the module's own time. Of equal
//!   ones the first is kept. A record that was not delivered does not count.

use {
    crate::shared::SubscribeCounts,
    mev_api::wire::{KIND_CAUGHT_UP, KIND_DESHRED_WIRE_TX, KIND_LOSS, LOST_UNKNOWN},
    std::collections::BTreeMap,
};

/// Losses of one ring id.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingLoss {
    /// `LOSS` records synthesised for this ring.
    pub events: u64,
    /// Records known lost.
    pub lost: u64,
    /// Events of unknown size.
    pub unknown: u64,
}

/// Kinds 1 to 13 have their own counter; index 0 is any other kind.
/// `CAUGHT_UP` (12) is counted apart ([`Stats::caught_up`]).
const KINDS: usize = 14;
const _: () = assert!(KIND_CAUGHT_UP == 12 && (KIND_DESHRED_WIRE_TX as usize) + 1 == KINDS);
/// Loss causes 1 to 4; index 0 is any other cause.
const CAUSES: usize = 5;

/// Power-of-two histogram of nanoseconds: bucket `b` holds values whose
/// bit length is `b` (bucket 0 is the value 0).
#[derive(Clone, Debug)]
pub struct Histogram {
    buckets: [u64; 65],
    count: u64,
    max: u64,
}

impl Default for Histogram {
    fn default() -> Self {
        Self {
            buckets: [0; 65],
            count: 0,
            max: 0,
        }
    }
}

impl Histogram {
    pub fn record(&mut self, value: u64) {
        let bucket = usize::try_from(u64::BITS.saturating_sub(value.leading_zeros())).unwrap_or(64);
        if let Some(slot) = self.buckets.get_mut(bucket) {
            *slot = slot.saturating_add(1);
        }
        self.count = self.count.saturating_add(1);
        self.max = self.max.max(value);
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn max(&self) -> u64 {
        self.max
    }

    /// Upper bound of the bucket holding the `permille`-th value; 0 when
    /// empty.
    pub fn quantile(&self, permille: u64) -> u64 {
        if self.count == 0 {
            return 0;
        }
        let rank = self
            .count
            .saturating_mul(permille.min(1000))
            .div_ceil(1000)
            .max(1);
        let mut seen = 0u64;
        for (bucket, count) in self.buckets.iter().enumerate() {
            seen = seen.saturating_add(*count);
            if seen >= rank {
                let bits = u32::try_from(bucket).unwrap_or(64);
                let bound = 1u64
                    .checked_shl(bits)
                    .map_or(u64::MAX, |top| top.saturating_sub(1));
                return bound.min(self.max);
            }
        }
        self.max
    }
}

#[derive(Clone, Debug, Default)]
pub struct Stats {
    /// Callbacks completed per kind (record kinds and `LOSS`).
    pub per_kind: [u64; KINDS],
    /// Producer records taken off a ring.
    pub accepted: u64,
    /// Taken off a ring but not delivered: the session had ended.
    pub undelivered: u64,
    /// Records the producer is known to have lost.
    pub dropped: u64,
    /// `LOSS` events whose size is unknown.
    pub loss_unknown: u64,
    /// `LOSS` events per cause.
    pub losses: [u64; CAUSES],
    /// Losses per ring id; sparse, at most K + 2 entries.
    pub ring_losses: BTreeMap<u32, RingLoss>,
    pub completed_records: u64,
    pub completed_losses: u64,
    pub transit: Histogram,
    /// Records whose `publish_ns` is in the future or missing.
    pub transit_skipped: u64,
    /// The longest callback so far: nanoseconds and record kind. `None`
    /// until one has returned.
    pub callback_max: Option<(u64, u16)>,
    pub sweeps: u64,
    pub parks: u64,
    pub heartbeats: u64,
    /// `CAUGHT_UP` records delivered, after sweeps that took every ring to
    /// its end.
    pub caught_up: u64,
}

impl Stats {
    pub fn on_accepted(&mut self) {
        self.accepted = self.accepted.saturating_add(1);
    }

    pub fn on_undelivered(&mut self) {
        self.undelivered = self.undelivered.saturating_add(1);
    }

    /// A `LOSS` about to be delivered (or not, if the session ended: the
    /// loss happened all the same).
    pub fn on_loss(&mut self, ring_id: u32, cause: u32, lost: u64) {
        let index = usize::try_from(cause)
            .ok()
            .filter(|index| *index < CAUSES)
            .unwrap_or(0);
        if let Some(slot) = self.losses.get_mut(index) {
            *slot = slot.saturating_add(1);
        }
        let ring = self.ring_losses.entry(ring_id).or_default();
        ring.events = ring.events.saturating_add(1);
        if lost == LOST_UNKNOWN {
            self.loss_unknown = self.loss_unknown.saturating_add(1);
            ring.unknown = ring.unknown.saturating_add(1);
        } else {
            self.dropped = self.dropped.saturating_add(lost);
            ring.lost = ring.lost.saturating_add(lost);
        }
    }

    /// A callback returned.
    pub fn on_completed(&mut self, kind: u16) {
        if kind == KIND_CAUGHT_UP {
            // Made by the runner, and no loss: counted apart, in neither
            // total and not in the list of kinds, where it would only say
            // how often the feed was idle.
            self.caught_up = self.caught_up.saturating_add(1);
            return;
        }
        let index = usize::from(kind);
        let index = if index < KINDS { index } else { 0 };
        if let Some(slot) = self.per_kind.get_mut(index) {
            *slot = slot.saturating_add(1);
        }
        if kind == KIND_LOSS {
            self.completed_losses = self.completed_losses.saturating_add(1);
        } else {
            self.completed_records = self.completed_records.saturating_add(1);
        }
    }

    /// How long the callback that just returned took, from `started_ns` to
    /// `ended_ns` (see the module docs for what that includes).
    pub fn on_callback_time(&mut self, kind: u16, started_ns: u64, ended_ns: u64) {
        let took = ended_ns.saturating_sub(started_ns);
        if self.callback_max.is_none_or(|(max, _)| took > max) {
            self.callback_max = Some((took, kind));
        }
    }

    /// Transit of a producer record: `now − publish_ns` from the record's
    /// prefix.
    pub fn on_transit(&mut self, now_ns: u64, payload: &[u8]) {
        let publish_ns = payload
            .first_chunk::<8>()
            .map(|bytes| u64::from_le_bytes(*bytes));
        match publish_ns.and_then(|publish_ns| now_ns.checked_sub(publish_ns)) {
            Some(transit) => self.transit.record(transit),
            None => self.transit_skipped = self.transit_skipped.saturating_add(1),
        }
    }

    /// Lower bound of the producer's offers: every one accepted or known to
    /// be lost.
    pub fn offered_known(&self) -> u64 {
        self.accepted.saturating_add(self.dropped)
    }

    /// One line for the log. Without a callback so far `callback_max_ns` is
    /// 0 and `callback_max_kind` is `-`; the kind is shown as its number,
    /// also one this runner does not know. For `subscribe=[...]` see
    /// [`SubscribeCounts`]: `queued` is `sent` plus `replaced` plus at most
    /// 2 that are not sent yet (in the final line: that were discarded).
    pub fn line(&self, subscribe: SubscribeCounts) -> String {
        let SubscribeCounts {
            queued,
            sent,
            replaced,
            invalid,
        } = subscribe;
        let (callback_max_ns, callback_max_kind) = match self.callback_max {
            Some((ns, kind)) => (ns, kind.to_string()),
            None => (0, "-".to_string()),
        };
        let kinds: Vec<String> = self
            .per_kind
            .iter()
            .enumerate()
            .filter(|(_, count)| **count != 0)
            .map(|(kind, count)| {
                if kind == 0 {
                    format!("other:{count}")
                } else {
                    format!("{kind}:{count}")
                }
            })
            .collect();
        let [
            loss_other,
            loss_gap,
            loss_no_ring,
            loss_contention,
            loss_overrun,
        ] = self.losses;
        let rings: Vec<String> = self
            .ring_losses
            .iter()
            .map(|(ring_id, loss)| {
                let name = if *ring_id == u32::MAX {
                    "no_ring".to_string()
                } else {
                    ring_id.to_string()
                };
                format!(
                    "{name}:events={},lost={},unknown={}",
                    loss.events, loss.lost, loss.unknown
                )
            })
            .collect();
        format!(
            "mev-runner stats: offered_known={} accepted={} dropped={} loss_unknown={} \
             undelivered={} completed_records={} completed_losses={} kinds=[{}] \
             losses=[gap:{loss_gap} no_ring:{loss_no_ring} contention:{loss_contention} \
             overrun:{loss_overrun} other:{loss_other}] ring_losses=[{}] transit_ns=[n:{} p50<={} \
             p90<={} p99<={} max:{} skipped:{}] sweeps={} parks={} heartbeats={} caught_up={} \
             subscribe=[queued:{queued} sent:{sent} replaced:{replaced} invalid:{invalid}] \
             callback_max_ns={callback_max_ns} callback_max_kind={callback_max_kind}",
            self.offered_known(),
            self.accepted,
            self.dropped,
            self.loss_unknown,
            self.undelivered,
            self.completed_records,
            self.completed_losses,
            kinds.join(" "),
            rings.join(" "),
            self.transit.count(),
            self.transit.quantile(500),
            self.transit.quantile(900),
            self.transit.quantile(990),
            self.transit.max(),
            self.transit_skipped,
            self.sweeps,
            self.parks,
            self.heartbeats,
            self.caught_up,
        )
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        mev_api::wire::{KIND_TX_COMMIT, LossCauseCode},
    };

    #[test]
    fn histogram_quantiles_are_bucket_bounds() {
        let mut histogram = Histogram::default();
        assert_eq!(histogram.quantile(500), 0);
        for value in [0, 1, 2, 3, 100, 1000] {
            histogram.record(value);
        }
        histogram.record(u64::MAX);
        assert_eq!(histogram.count(), 7);
        assert_eq!(histogram.quantile(1), 0);
        // The 4th of 7 values (3) is in bucket 2, bounded by 3.
        assert_eq!(histogram.quantile(500), 3);
        assert_eq!(histogram.quantile(1000), u64::MAX);
        assert_eq!(histogram.max(), u64::MAX);
    }

    #[test]
    fn unknown_losses_do_not_inflate_offers() {
        let mut stats = Stats::default();
        stats.on_accepted();
        stats.on_completed(KIND_TX_COMMIT);
        stats.on_loss(2, LossCauseCode::RingFullOrGap.to_wire(), 3);
        stats.on_loss(2, LossCauseCode::Overrun.to_wire(), LOST_UNKNOWN);
        stats.on_completed(KIND_LOSS);
        stats.on_completed(KIND_LOSS);
        assert_eq!(stats.offered_known(), 4);
        assert_eq!(stats.dropped, 3);
        assert_eq!(stats.loss_unknown, 1);
        // Loss callbacks are completed callbacks, not producer records.
        assert_eq!(stats.completed_records, 1);
        assert_eq!(stats.completed_losses, 2);
        assert_eq!(stats.accepted, 1);
        assert_eq!(stats.per_kind[usize::from(KIND_LOSS)], 2);
        assert_eq!(stats.losses, [0, 1, 0, 0, 1]);
        assert_eq!(
            stats.ring_losses.get(&2),
            Some(&RingLoss {
                events: 2,
                lost: 3,
                unknown: 1
            })
        );
        stats.on_loss(u32::MAX, LossCauseCode::NoRing.to_wire(), 5);
        let line = stats.line(SubscribeCounts {
            queued: 9,
            sent: 2,
            replaced: 6,
            invalid: 3,
        });
        assert!(
            line.contains(" subscribe=[queued:9 sent:2 replaced:6 invalid:3] "),
            "{line}"
        );
        assert!(line.contains("offered_known=9"), "{line}");
        assert!(line.contains("loss_unknown=1"), "{line}");
        assert!(line.contains("2:events=2,lost=3,unknown=1"), "{line}");
        assert!(line.contains("no_ring:events=1,lost=5,unknown=0"), "{line}");
    }

    #[test]
    fn transit_uses_the_prefix_clock() {
        let mut stats = Stats::default();
        stats.on_transit(1_000, &900u64.to_le_bytes());
        stats.on_transit(1_000, &2_000u64.to_le_bytes());
        stats.on_transit(1_000, &[1, 2, 3]);
        assert_eq!(stats.transit.count(), 1);
        assert_eq!(stats.transit.max(), 100);
        assert_eq!(stats.transit_skipped, 2);
        stats.on_completed(999);
        assert_eq!(stats.per_kind[0], 1);
    }

    #[test]
    fn the_longest_callback_keeps_the_first_of_equals() {
        let mut stats = Stats::default();
        let ends = |stats: &Stats, fields: &str| {
            let line = stats.line(SubscribeCounts::default());
            assert!(line.ends_with(&format!("] {fields}")), "{line}");
        };
        assert_eq!(stats.callback_max, None);
        ends(&stats, "callback_max_ns=0 callback_max_kind=-");
        // A clock that did not move still makes a first callback.
        stats.on_callback_time(KIND_TX_COMMIT, 100, 100);
        assert_eq!(stats.callback_max, Some((0, KIND_TX_COMMIT)));
        stats.on_callback_time(KIND_LOSS, 100, 150);
        assert_eq!(stats.callback_max, Some((50, KIND_LOSS)));
        // Equal, shorter, and an end before the start.
        stats.on_callback_time(KIND_TX_COMMIT, 200, 250);
        stats.on_callback_time(KIND_TX_COMMIT, 300, 349);
        stats.on_callback_time(KIND_TX_COMMIT, 400, 1);
        assert_eq!(stats.callback_max, Some((50, KIND_LOSS)));
        ends(
            &stats,
            &format!("callback_max_ns=50 callback_max_kind={KIND_LOSS}"),
        );
        // A kind this runner does not know keeps its number.
        stats.on_callback_time(999, 0, 51);
        ends(&stats, "callback_max_ns=51 callback_max_kind=999");
        // Counting callbacks is separate.
        assert_eq!(stats.completed_records, 0);
    }
}
