//! What each ring of a recording carried, lost and held at most.
//!
//! A module does not see how full a ring is, so the fill is worked out from
//! the times in the file. A record is in its ring from its `publish_ns` to
//! its `recv_ns`. The ring is fullest right after a publication: it then
//! holds that record and those before it that were not delivered yet.
//! [`INACCURACIES`] says what this leaves out.

use {
    crate::{numbers::Numbers, order::word},
    mev_api::{
        ring::HEADER_BYTES,
        wire::{
            FeedItem, FeedRecord, KIND_CAUGHT_UP, KIND_LOSS, LOSS_FLAG_DESHRED, LOST_UNKNOWN,
            LossCauseCode,
        },
    },
    mev_feed_file::{
        ENTRY_GAP, ENTRY_RECORD, Gap,
        read::{ReadError, Reader},
    },
    std::collections::{BTreeMap, VecDeque},
};

/// For the help text and below the table.
pub const INACCURACIES: &str =
    "The highest fill is an estimate, worked out from publish and receive times: it is not a \
     reading of the ring. It leaves out the bytes that stay unused where a ring wraps. publish_ns \
     is taken just before a record is copied, so a record that is still being written counts \
     already. Records in a gap are not known and not counted.\n\nThe commit_seq line counts from \
     the first SUBSCRIPTION_ACTIVE to the last write that is 100 ms older than the last \
     CAUGHT_UP. A loss says how many records are missing and between which others of its ring, \
     not which numbers they had, so a missing number that fits a loss counts as part of it. A \
     loss of records that had no ring fits any number. What is left over is in neither.";

/// Losses of one cause.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lost {
    /// `LOSS` records.
    pub events: u64,
    /// Records lost, as far as the events say.
    pub records: u64,
    /// Events that do not know how many.
    pub unknown: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ring {
    pub records: u64,
    /// With the record headers, as in the ring.
    pub bytes: u64,
    pub highest_fill: u64,
    /// By [`mev_api::wire::Loss::cause`].
    pub lost: BTreeMap<u32, Lost>,
    /// Gaps of the recorder, and the records they stand for.
    pub gaps: u64,
    pub in_gaps: u64,
    /// The latest `publish_ns`, what is in the ring then, as delivery time
    /// and length, and the sum of the lengths.
    published: u64,
    inside: VecDeque<(u64, u64)>,
    fill: u64,
}

impl Ring {
    fn record(&mut self, published: Option<u64>, received: u64, len: u64) {
        self.records = self.records.saturating_add(1);
        self.bytes = self.bytes.saturating_add(len);
        // One cannot come before it was published, nor be published before
        // the one ahead of it.
        let published = published.unwrap_or(received).min(received);
        self.published = self.published.max(published);
        while let Some((_, len)) = self
            .inside
            .pop_front_if(|(received, _)| *received <= self.published)
        {
            self.fill = self.fill.saturating_sub(len);
        }
        self.inside.push_back((received, len));
        self.fill = self.fill.saturating_add(len);
        self.highest_fill = self.highest_fill.max(self.fill);
    }
}

/// The rings of a recording by their id, where `u32::MAX` is none, and the
/// `commit_seq` of its writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rings {
    pub rings: BTreeMap<u32, Ring>,
    pub numbers: Numbers,
}

impl Rings {
    /// Reads to the end. With an error, what came before it is in `self`.
    pub fn read(&mut self, reader: &mut Reader) -> Result<(), ReadError> {
        while let Some(entry) = reader.next_entry()? {
            let head = entry.head;
            match (head.entry_type, head.kind) {
                // The runner makes these two; they were in no ring.
                (ENTRY_RECORD, KIND_CAUGHT_UP) => {
                    if let Some(time) = word(entry.payload, 0) {
                        self.numbers.caught_up(time);
                    }
                }
                (ENTRY_RECORD, KIND_LOSS) => {
                    let Ok(FeedItem::Known {
                        record: FeedRecord::Loss(loss),
                        ..
                    }) = FeedRecord::parse(head.kind, entry.payload)
                    else {
                        continue;
                    };
                    if head.flags & LOSS_FLAG_DESHRED == 0 {
                        self.numbers.loss(&loss);
                    }
                    let ring = self.rings.entry(loss.ring_id).or_default();
                    let lost = ring.lost.entry(loss.cause).or_default();
                    lost.events = lost.events.saturating_add(1);
                    if loss.lost == LOST_UNKNOWN {
                        lost.unknown = lost.unknown.saturating_add(1);
                    } else {
                        lost.records = lost.records.saturating_add(loss.lost);
                    }
                }
                (ENTRY_RECORD, _) => {
                    self.numbers.record(head.ring, head.kind, entry.payload);
                    let published = entry
                        .payload
                        .first_chunk()
                        .map(|bytes| u64::from_le_bytes(*bytes));
                    let len = u64::try_from(entry.payload.len())
                        .unwrap_or(u64::MAX)
                        .saturating_add(HEADER_BYTES);
                    self.rings
                        .entry(head.ring)
                        .or_default()
                        .record(published, head.recv_ns, len);
                }
                (ENTRY_GAP, _) => {
                    let gap = Gap::parse(entry.payload).unwrap_or_default();
                    self.numbers.gap(head.ring, &gap);
                    let ring = self.rings.entry(head.ring).or_default();
                    ring.gaps = ring.gaps.saturating_add(1);
                    ring.in_gaps = ring.in_gaps.saturating_add(gap.records);
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn cause(code: u32) -> String {
    match LossCauseCode::from_wire(code) {
        Some(LossCauseCode::RingFullOrGap) => "ring full".to_string(),
        Some(LossCauseCode::NoRing) => "no ring".to_string(),
        Some(LossCauseCode::EventsContention) => "contention".to_string(),
        Some(LossCauseCode::Overrun) => "overrun".to_string(),
        _ => format!("cause {code}"),
    }
}

impl core::fmt::Display for Rings {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        writeln!(
            f,
            "{:>5} {:>12} {:>15} {:>19} {:>6} {:>10}  losses",
            "ring", "records", "bytes", "highest fill (est.)", "gaps", "in gaps"
        )?;
        for (id, ring) in &self.rings {
            let name = if *id == u32::MAX {
                "none".to_string()
            } else {
                id.to_string()
            };
            let lost: Vec<String> = ring
                .lost
                .iter()
                .map(|(code, lost)| {
                    let unknown = if lost.unknown > 0 {
                        format!(", {} times without a number", lost.unknown)
                    } else {
                        String::new()
                    };
                    format!(
                        "{}: {} records in {} losses{unknown}",
                        cause(*code),
                        lost.records,
                        lost.events
                    )
                })
                .collect();
            writeln!(
                f,
                "{name:>5} {:>12} {:>15} {:>19} {:>6} {:>10}  {}",
                ring.records,
                ring.bytes,
                ring.highest_fill,
                ring.gaps,
                ring.in_gaps,
                if lost.is_empty() {
                    "none".to_string()
                } else {
                    lost.join("; ")
                }
            )?;
        }
        write!(f, "{}", self.numbers)
    }
}
