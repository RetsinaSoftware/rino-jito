//! The records of a recording in the order in which they were published.
//!
//! The runner takes one ring after the other, so the file has the order of
//! each ring but not the one between rings. `publish_ns` gives that. What
//! is held back is bounded by the recorded `CAUGHT_UP` records: everything
//! that was complete before their time has been delivered before them.
//!
//! What is missing of a ring is found by its sequence numbers, whatever
//! lost it: the ring, the runner or the recorder.

use {
    mev_api::{
        layout::RING_STANDALONE_STORES,
        wire::{
            FeedItem, FeedRecord, KIND_ACCOUNT_WRITE, KIND_CAUGHT_UP, KIND_DESHRED_WIRE_TX,
            KIND_LOSS, KIND_TX_COMMIT, LOSS_FLAG_DESHRED, LossCauseCode,
        },
    },
    mev_feed_file::{
        ENTRY_GAP, ENTRY_MARK, ENTRY_RECORD, Gap, Header, Mark,
        read::{Location, ReadError, Reader, Tail},
    },
    std::collections::{BTreeMap, HashMap},
};

/// Records are held this much longer than `CAUGHT_UP` asks for. It is also
/// how long a write may take from its `commit_seq` to its record for
/// [`Item::floor`] to hold.
pub(crate) const HOLD_NS: u64 = 100_000_000;
/// Without a `CAUGHT_UP`, records are held this long after they came.
const HOLD_BLIND_NS: u64 = 1_000_000_000;
/// The ring id of a loss that belongs to no ring.
const NO_RING: u32 = u32::MAX;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    Record {
        kind: u16,
        payload: Vec<u8>,
        location: Location,
    },
    /// `count` records of the ring are missing. The next one that is there
    /// is of `kind`; at the end of the recording, where none comes any more,
    /// the one before. All were published after `since`.
    Lost {
        count: u64,
        kind: u16,
        since: u64,
    },
    /// Records that had no ring or did not get the lock of one. How many
    /// and where they belong is not known well enough to repeat it.
    LostOutsideRings {
        cause: u32,
        count: u64,
    },
    Mark(Mark),
}

/// One record, or what stands in the place of one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// When it is due: its `publish_ns`, and no earlier than the record
    /// before it on the same ring.
    pub due: u64,
    pub ring: u32,
    pub seq: u64,
    /// How high the host's `commit_seq` can stand after this item: not
    /// above a write that is still to come, also after the host has counted
    /// one up for each record and each loss of ring 2 that has been read.
    /// Where nothing follows for longer than [`HOLD_NS`] and at the end it
    /// is one above the last write. `None` before the first write.
    ///
    /// It is worked out from what has been read so far, and two things that
    /// have not been read yet can make it too high: a write that was
    /// published more than [`HOLD_NS`] after it took its `commit_seq`, and
    /// records of ring 2 that were published just before a write with a
    /// lower number than theirs.
    pub floor: Option<u64>,
    pub what: What,
}

#[derive(Debug, Default)]
struct Lane {
    due: u64,
    seq: Option<u64>,
    kind: u16,
    /// Reported lost since the last record, by the runner or the recorder.
    reported: u64,
}

pub struct Ordered {
    reader: Reader,
    held: BTreeMap<(u64, u64), Item>,
    /// `commit_seq` of every write in `held`, with how many there are.
    writes: BTreeMap<u64, u64>,
    /// The writes due after `settled`, by the keys of `held`.
    unsettled: BTreeMap<(u64, u64), u64>,
    /// What is due up to here took its `commit_seq` before every write
    /// that has not been read: those were published after a `CAUGHT_UP`
    /// that is [`HOLD_NS`] later.
    settled: u64,
    /// The highest `commit_seq` of the settled writes.
    highest: Option<u64>,
    /// Records and losses of ring 2 in `held`.
    stores: u64,
    next: u64,
    lanes: HashMap<u32, Lane>,
    /// Everything due up to here can go.
    horizon: u64,
    /// When the last entry came.
    last_ns: u64,
    ended: bool,
}

/// Why the recording cannot be played.
#[derive(Debug)]
pub enum OrderError {
    Read(ReadError),
    Content(String),
}

impl core::fmt::Display for OrderError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Read(error) => write!(f, "{error}"),
            Self::Content(what) => write!(f, "{what}"),
        }
    }
}

/// The little-endian word at `at`.
pub(crate) fn word(payload: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*payload.get(at..)?.first_chunk()?))
}

/// The `commit_seq` of a record that writes accounts.
fn write_seq(item: &Item) -> Option<u64> {
    match &item.what {
        What::Record { kind, payload, .. }
            if matches!(*kind, KIND_TX_COMMIT | KIND_ACCOUNT_WRITE) =>
        {
            word(payload, 24)
        }
        _ => None,
    }
}

/// How many places of ring 2 the item takes. The host counts its
/// `commit_seq` up by one for each.
fn stores(item: &Item) -> u64 {
    match &item.what {
        _ if item.ring != RING_STANDALONE_STORES => 0,
        What::Record { .. } => 1,
        What::Lost { count, .. } => *count,
        _ => 0,
    }
}

impl Ordered {
    pub fn new(reader: Reader) -> Self {
        Self {
            reader,
            held: BTreeMap::new(),
            writes: BTreeMap::new(),
            unsettled: BTreeMap::new(),
            settled: 0,
            highest: None,
            stores: 0,
            next: 0,
            lanes: HashMap::new(),
            horizon: 0,
            last_ns: 0,
            ended: false,
        }
    }

    pub fn header(&self) -> &Header {
        self.reader.header()
    }

    /// Set at the end.
    pub fn tail(&self) -> Option<Tail> {
        self.reader.tail()
    }

    /// The next item; `None` at the end.
    pub fn next_item(&mut self) -> Result<Option<Item>, OrderError> {
        loop {
            let due = self.held.first_key_value().map(|(key, _)| key.0);
            if due.is_some_and(|due| self.ended || due <= self.horizon) {
                return Ok(self.release());
            }
            if self.ended {
                return Ok(None);
            }
            self.read_one()?;
        }
    }

    fn release(&mut self) -> Option<Item> {
        let (_, mut item) = self.held.pop_first()?;
        if let Some(seq) = write_seq(&item)
            && let Some(count) = self.writes.get_mut(&seq)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.writes.remove(&seq);
            }
        }
        self.stores = self.stores.saturating_sub(stores(&item));
        item.floor = self.floor();
        Some(item)
    }

    /// See [`Item::floor`].
    fn floor(&mut self) -> Option<u64> {
        let (ended, settled) = (self.ended, self.settled);
        while let Some(write) = self.unsettled.first_entry()
            && (ended || write.key().0 <= settled)
        {
            self.highest = self.highest.max(Some(write.remove()));
        }
        // No unread write is below this, and a held one can be.
        let unread = self.highest?.saturating_add(1);
        let held = self.writes.first_key_value().map(|(seq, _)| *seq);
        let lowest = held.map_or(unread, |held| held.min(unread));
        Some(lowest.saturating_sub(self.stores))
    }

    fn hold(&mut self, due: u64, ring: u32, seq: u64, what: What) {
        let item = Item {
            due,
            ring,
            seq,
            floor: None,
            what,
        };
        if let Some(seq) = write_seq(&item) {
            let count = self.writes.entry(seq).or_insert(0);
            *count = count.saturating_add(1);
            self.unsettled.insert((due, self.next), seq);
        }
        self.stores = self.stores.saturating_add(stores(&item));
        self.held.insert((due, self.next), item);
        self.next = self.next.saturating_add(1);
    }

    /// Losses after the last record of a ring, which no sequence shows.
    fn lost_at_the_end(&mut self) {
        let mut lanes: Vec<_> = std::mem::take(&mut self.lanes).into_iter().collect();
        lanes.sort_unstable_by_key(|(ring, _)| *ring);
        for (ring, lane) in lanes {
            if lane.reported > 0 {
                let what = What::Lost {
                    count: lane.reported,
                    kind: lane.kind,
                    since: lane.due,
                };
                let seq = lane.seq.map_or(0, |seq| seq.saturating_add(1));
                self.hold(lane.due.max(self.last_ns), ring, seq, what);
            }
        }
    }

    fn read_one(&mut self) -> Result<(), OrderError> {
        let Some(entry) = self.reader.next_entry().map_err(OrderError::Read)? else {
            self.ended = true;
            self.lost_at_the_end();
            return Ok(());
        };
        let head = entry.head;
        self.last_ns = self.last_ns.max(head.recv_ns);
        self.horizon = self.horizon.max(head.recv_ns.saturating_sub(HOLD_BLIND_NS));
        match head.entry_type {
            ENTRY_RECORD if head.kind == KIND_CAUGHT_UP => {
                if let Some(time) = word(entry.payload, 0) {
                    self.settled = self.settled.max(time.saturating_sub(HOLD_NS));
                    self.horizon = self.horizon.max(self.settled);
                }
            }
            ENTRY_RECORD if head.kind == KIND_LOSS => {
                let Ok(FeedItem::Known {
                    record: FeedRecord::Loss(loss),
                    ..
                }) = FeedRecord::parse(head.kind, entry.payload)
                else {
                    return Err(OrderError::Content("a LOSS record cannot be read".into()));
                };
                let outside = [LossCauseCode::NoRing, LossCauseCode::EventsContention];
                if loss
                    .cause_code()
                    .is_none_or(|cause| outside.contains(&cause))
                {
                    let what = What::LostOutsideRings {
                        cause: loss.cause,
                        count: loss.lost,
                    };
                    self.hold(loss.prefix.publish_ns, loss.ring_id, 0, what);
                } else {
                    let lane = self.lanes.entry(loss.ring_id).or_default();
                    lane.reported = lane.reported.saturating_add(loss.lost_count().unwrap_or(1));
                    if head.flags & LOSS_FLAG_DESHRED != 0 && lane.kind == 0 {
                        lane.kind = KIND_DESHRED_WIRE_TX;
                    }
                }
            }
            ENTRY_RECORD => {
                let (kind, location) = (head.kind, entry.location);
                let payload = entry.payload.to_vec();
                let Some(published) = word(&payload, 0) else {
                    return Err(OrderError::Content(format!(
                        "a record of kind {kind} is too short"
                    )));
                };
                let lane = self.lanes.entry(head.ring).or_default();
                let missing = match lane.seq {
                    None => lane.reported,
                    Some(last) if head.seq > last => {
                        head.seq.saturating_sub(last).saturating_sub(1)
                    }
                    Some(last) => {
                        return Err(OrderError::Content(format!(
                            "ring {}: record {} comes after {last}",
                            head.ring, head.seq
                        )));
                    }
                };
                let since = lane.due;
                let due = published.max(since);
                *lane = Lane {
                    due,
                    seq: Some(head.seq),
                    kind,
                    reported: 0,
                };
                if missing > 0 {
                    let what = What::Lost {
                        count: missing,
                        kind,
                        since,
                    };
                    self.hold(due, head.ring, head.seq, what);
                }
                let what = What::Record {
                    kind,
                    payload,
                    location,
                };
                self.hold(due, head.ring, head.seq, what);
            }
            // The sequences say what is missing, except of what had no ring.
            ENTRY_GAP if head.ring == NO_RING => {
                let gap = Gap::parse(entry.payload).unwrap_or_default();
                if gap.reported > 0 {
                    let what = What::LostOutsideRings {
                        cause: 0,
                        count: gap.reported,
                    };
                    self.hold(head.recv_ns, NO_RING, 0, what);
                }
            }
            ENTRY_GAP => {
                let gap = Gap::parse(entry.payload).unwrap_or_default();
                let lane = self.lanes.entry(head.ring).or_default();
                lane.reported = lane.reported.saturating_add(gap.records);
            }
            ENTRY_MARK => {
                if let Some(mark) = Mark::parse(entry.payload) {
                    self.hold(head.recv_ns, NO_RING, 0, What::Mark(mark));
                }
            }
            _ => {}
        }
        Ok(())
    }
}
