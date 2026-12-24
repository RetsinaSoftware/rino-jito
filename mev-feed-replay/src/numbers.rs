//! Whether every `commit_seq` given out in a recording is accounted for.
//!
//! The validator gives a number to a write it is about to publish. So each
//! number is in a record of the file or belongs to a record that was lost,
//! and a loss is reported. What is neither is counted here.
//!
//! A loss says how many records of a ring are missing, not which numbers
//! they had. They are between those of the records before and after it on
//! the ring, as a ring has its numbers in order. Each lost record accounts
//! for one missing number there, and they are given out so that as few
//! numbers as possible stay open.

use {
    crate::order::{HOLD_NS, word},
    mev_api::{
        layout::{FIRST_POOL_RING, RING_STANDALONE_STORES},
        wire::{
            KIND_ACCOUNT_WRITE, KIND_BANKS_REPLY, KIND_CHANGED_REPLY, KIND_DESHRED_WIRE_TX,
            KIND_QUERY_REPLY, KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT, Loss, LossCauseCode,
        },
    },
    mev_feed_file::Gap,
    std::{
        cmp::Reverse,
        collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap},
    },
};

/// Lost records and the numbers they can have had, both ends included.
/// `u64::MAX` records: as many as you like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cover {
    ring: u32,
    from: u64,
    to: u64,
    records: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Lane {
    /// The number of the last write on the ring.
    last: Option<u64>,
    /// Lost since.
    lost: u64,
}

/// What [`Numbers::count`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counted {
    /// The first number given out after the subscription became active, and
    /// the last one that was looked at.
    pub from: u64,
    pub to: u64,
    /// Not in the file.
    pub missing: u64,
    /// Of these, the ones that no loss accounts for, and the first.
    pub open: u64,
    pub first_open: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Numbers {
    /// `commit_seq` of the first `SUBSCRIPTION_ACTIVE`.
    from: Option<u64>,
    /// The numbers in the file, as first and last of each run.
    seen: BTreeMap<u64, u64>,
    lanes: HashMap<u32, Lane>,
    covers: Vec<Cover>,
    /// Rings with replies. Their losses were no writes.
    replies: BTreeSet<u32>,
    /// Writes that are too new to say that all before them were delivered:
    /// `publish_ns` and number.
    fresh: BTreeSet<(u64, u64)>,
    /// The highest number that is not.
    settled: Option<u64>,
}

impl Numbers {
    /// A record of the validator.
    pub(crate) fn record(&mut self, ring: u32, kind: u16, payload: &[u8]) {
        match kind {
            KIND_TX_COMMIT | KIND_ACCOUNT_WRITE => {}
            KIND_SUBSCRIPTION_ACTIVE => {
                if self.from.is_none() {
                    self.from = word(payload, 24);
                }
                return;
            }
            KIND_QUERY_REPLY | KIND_BANKS_REPLY | KIND_CHANGED_REPLY | KIND_DESHRED_WIRE_TX => {
                self.replies.insert(ring);
                return;
            }
            _ => return,
        }
        let (Some(published), Some(number)) = (word(payload, 0), word(payload, 24)) else {
            return;
        };
        self.fresh.insert((published, number));
        self.see(number);
        let lane = self.lanes.entry(ring).or_default();
        let before = std::mem::replace(
            lane,
            Lane {
                last: Some(number),
                lost: 0,
            },
        );
        if before.lost > 0 {
            let from = before.last.map_or(0, |last| last.saturating_add(1));
            // A ring that went to another thread can step back once.
            let (from, to) = if from < number {
                (from, number.saturating_sub(1))
            } else {
                (0, u64::MAX)
            };
            self.covers.push(Cover {
                ring,
                from,
                to,
                records: before.lost,
            });
        }
    }

    fn see(&mut self, number: u64) {
        let before = self
            .seen
            .range(..=number)
            .next_back()
            .map(|(from, to)| (*from, *to));
        let from = match before {
            Some((_, to)) if to >= number => return,
            Some((from, to)) if to.saturating_add(1) == number => from,
            _ => number,
        };
        let to = number
            .checked_add(1)
            .and_then(|next| self.seen.remove(&next))
            .unwrap_or(number);
        self.seen.insert(from, to);
    }

    /// A `LOSS` of the runner.
    pub(crate) fn loss(&mut self, loss: &Loss) {
        match loss.cause_code() {
            Some(LossCauseCode::NoRing) => self.lost_anywhere(loss.lost),
            // No number was taken for these.
            Some(LossCauseCode::EventsContention) => {}
            _ => self.lost(loss.ring_id, loss.lost),
        }
    }

    /// What the recorder dropped, and the losses it was told of meanwhile.
    pub(crate) fn gap(&mut self, ring: u32, gap: &Gap) {
        if ring == u32::MAX {
            self.lost_anywhere(gap.reported);
        } else {
            self.lost(ring, gap.records.saturating_add(gap.reported));
        }
    }

    fn lost(&mut self, ring: u32, records: u64) {
        if ring == RING_STANDALONE_STORES || ring >= FIRST_POOL_RING {
            let lane = self.lanes.entry(ring).or_default();
            lane.lost = lane.lost.saturating_add(records);
        }
    }

    fn lost_anywhere(&mut self, records: u64) {
        self.covers.push(Cover {
            ring: u32::MAX,
            from: 0,
            to: u64::MAX,
            records,
        });
    }

    /// A `CAUGHT_UP`: everything published before `time` was delivered.
    pub(crate) fn caught_up(&mut self, time: u64) {
        let settled = time.saturating_sub(HOLD_NS);
        while let Some((at, number)) = self.fresh.first().copied()
            && at <= settled
        {
            self.fresh.pop_first();
            self.settled = self.settled.max(Some(number));
        }
    }

    /// `None` if the file has no `SUBSCRIPTION_ACTIVE`, or no write that is
    /// older than its last `CAUGHT_UP` by the margin.
    pub fn count(&self) -> Option<Counted> {
        let from = self.from?;
        let to = self.settled.filter(|to| *to >= from)?;
        let mut left = Left::of(self);
        let mut counted = Counted {
            from,
            to,
            missing: 0,
            open: 0,
            first_open: None,
        };
        let mut at = from;
        for (first, last) in &self.seen {
            // `to` was seen, so no hole goes beyond it.
            if *first > to {
                break;
            }
            if *first > at {
                let missing = first.saturating_sub(at);
                counted.missing = counted.missing.saturating_add(missing);
                let (open, first_open) = left.take(at, *first);
                counted.open = counted.open.saturating_add(open);
                counted.first_open = counted.first_open.or(first_open);
            }
            at = at.max(last.saturating_add(1));
        }
        Some(counted)
    }
}

/// The losses not used up yet, for holes in ascending order. Of those that
/// fit, the one whose range ends first is used first.
struct Left {
    /// By their start, the next one last.
    later: Vec<Cover>,
    /// End of the range and records left.
    usable: BinaryHeap<Reverse<(u64, u64)>>,
}

impl Left {
    fn of(numbers: &Numbers) -> Self {
        let mut later = numbers.covers.clone();
        // After the last record of a ring no later one ends the range.
        later.extend(
            numbers
                .lanes
                .iter()
                .filter(|(_, lane)| lane.lost > 0)
                .map(|(ring, lane)| Cover {
                    ring: *ring,
                    from: lane.last.map_or(0, |last| last.saturating_add(1)),
                    to: u64::MAX,
                    records: lane.lost,
                }),
        );
        later.retain(|cover| !numbers.replies.contains(&cover.ring));
        later.sort_unstable_by_key(|cover| Reverse(cover.from));
        Self {
            later,
            usable: BinaryHeap::new(),
        }
    }

    /// For the missing numbers from `at` up to `end`, which is not one:
    /// how many of them no loss accounts for, and the first.
    fn take(&mut self, mut at: u64, end: u64) -> (u64, Option<u64>) {
        let (mut open, mut first) = (0u64, None);
        while at < end {
            while let Some(cover) = self.later.pop_if(|cover| cover.from <= at) {
                self.usable.push(Reverse((cover.to, cover.records)));
            }
            let stop = self.later.last().map_or(end, |next| next.from.min(end));
            let Some(Reverse((to, records))) = self.usable.pop() else {
                open = open.saturating_add(stop.saturating_sub(at));
                first = first.or(Some(at));
                at = stop;
                continue;
            };
            if to < at {
                continue;
            }
            let used = stop
                .min(to.saturating_add(1))
                .saturating_sub(at)
                .min(records);
            at = at.saturating_add(used);
            let records = if records == u64::MAX {
                records
            } else {
                records.saturating_sub(used)
            };
            if records > 0 {
                self.usable.push(Reverse((to, records)));
            }
        }
        (open, first)
    }
}

impl core::fmt::Display for Numbers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Some(counted) = self.count() else {
            return writeln!(
                f,
                "commit_seq: not checked, the file is too short or has no SUBSCRIPTION_ACTIVE"
            );
        };
        write!(
            f,
            "commit_seq {} to {}: {} not in the file, {} of them neither in a loss nor in a gap",
            counted.from, counted.to, counted.missing, counted.open
        )?;
        match counted.first_open {
            Some(first) => writeln!(f, ", the first {first}"),
            None => writeln!(f),
        }
    }
}
