//! The feed thread's side: records go into blocks of memory that was taken
//! at the start, and full blocks to the writer.
//!
//! Nothing here waits, allocates or makes a system call. The two channels
//! have a place for every block, so neither is ever full; the writer does
//! not sleep in a receive, so a send wakes nobody.
//!
//! A receive could wait: a sender of `std`'s channel takes a place first
//! and fills it afterwards, and a receiver that comes in between spins
//! until it is filled. So the writer counts each block once it is in the
//! channel ([`Shared::give_back`]), and nothing is received here that is
//! not counted. A send has no such case: it would need a place that the
//! writer is just emptying, and the channel has one for every block while
//! the one to be sent is in none.

use {
    mev_api::{
        abi::Record,
        wire::{
            FeedItem, FeedRecord, KIND_BANK_EVENT, KIND_BANK_STATUS, KIND_BANKS_REPLY,
            KIND_CAUGHT_UP, KIND_LOSS, KIND_QUERY_REPLY, KIND_SUBSCRIPTION_ACTIVE, LOST_UNKNOWN,
        },
    },
    mev_feed_file::{Block, ENTRY_GAP, ENTRY_MARK, ENTRY_RECORD, EntryHead, Gap, Mark, NO_SEQ},
    std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{Receiver, SyncSender},
    },
};

/// A block that is not full is handed over at this age, so that a quiet
/// feed reaches the disk too.
const BLOCK_AGE_NS: u64 = 250_000_000;
/// Not while this many blocks wait for the writer: it would spend the
/// buffer on blocks that are nearly empty.
const AGED_QUEUE: u64 = 4;
/// Rings with a gap at the same time that are kept apart.
const MAX_GAPS: usize = 4096;
/// `EntryHead::ring` of a gap that stands for every ring beyond
/// [`MAX_GAPS`].
pub const ANY_RING: u32 = u32::MAX;

/// Words both threads use.
#[derive(Debug, Default)]
pub struct Shared {
    /// Blocks in existence.
    pub blocks: AtomicU64,
    /// Blocks on their way to the writer or with it.
    pub queued: AtomicU64,
    /// Empty blocks that are in the channel to the feed thread, or were.
    returned: AtomicU64,
    /// Records taken into a block, and dropped.
    pub taken: AtomicU64,
    pub dropped: AtomicU64,
    /// Times the buffer ran full.
    pub episodes: AtomicU64,
    /// Nothing is recorded any more: a limit is reached.
    pub stopped: AtomicBool,
    /// Not 0: the session is over and the writer has until then to finish.
    pub close_by_ns: AtomicU64,
    /// Written to files: whole blocks and headers.
    pub written_bytes: AtomicU64,
    pub written_records: AtomicU64,
    pub write_errors: AtomicU64,
    /// Marks taken ([`mev_feed_file::Mark`]).
    pub marks: AtomicU64,
    /// Keys read so far in this round of [`crate::fill`].
    pub keys_read: AtomicU64,
}

impl Shared {
    /// Sends an empty block to the feed thread.
    pub fn give_back(&self, empty: &SyncSender<Block>, block: Block) {
        // Never full: it has a place for every block. The other side is
        // gone at the end only.
        if empty.try_send(block).is_ok() {
            // Not before the block is in its place.
            self.returned.fetch_add(1, Ordering::Release);
        }
    }
}

pub struct Tape {
    shared: Arc<Shared>,
    current: Option<Block>,
    /// Empty blocks at hand.
    stash: Vec<Block>,
    empty: Receiver<Block>,
    /// How many came out of `empty`.
    received: u64,
    full: SyncSender<Block>,
    dropping: bool,
    gaps: Vec<(u32, Gap)>,
}

/// Records a replay needs whatever else is missing: which banks there are,
/// and what was lost. They are few.
fn may_use_reserve(kind: u16) -> bool {
    matches!(
        kind,
        KIND_BANK_EVENT
            | KIND_BANK_STATUS
            | KIND_SUBSCRIPTION_ACTIVE
            | KIND_LOSS
            | KIND_BANKS_REPLY
            | KIND_QUERY_REPLY
    )
}

impl Tape {
    /// `blocks`: how many there will be in all. They arrive on `empty`.
    pub fn new(
        shared: Arc<Shared>,
        blocks: usize,
        empty: Receiver<Block>,
        full: SyncSender<Block>,
    ) -> Self {
        Self {
            shared,
            current: None,
            stash: Vec::with_capacity(blocks),
            empty,
            received: 0,
            full,
            dropping: false,
            gaps: Vec::with_capacity(MAX_GAPS),
        }
    }

    /// Whether records are being dropped now.
    pub fn dropping(&self) -> bool {
        self.dropping
    }

    /// Takes one record, or counts it as dropped. `false` if dropped.
    pub fn record(&mut self, record: &Record<'_>, now: u64) -> bool {
        let head = EntryHead {
            entry_type: ENTRY_RECORD,
            kind: record.kind,
            flags: record.flags,
            ring: record.ring_id,
            seq: record.seq,
            recv_ns: now,
        };
        let vital = may_use_reserve(record.kind);
        let taken = (vital || !self.still_dropping())
            && self.flush_gap(record.ring_id, vital, now)
            && self.append(&head, record.payload, vital);
        if taken {
            self.shared.taken.fetch_add(1, Ordering::Relaxed);
        } else {
            self.drop_record(record, vital);
        }
        self.hand_over_aged(now);
        taken
    }

    /// Writes a mark, and before it every gap that still waits for the next
    /// record of its ring: those records were dropped before the mark.
    /// `false`, and no mark, if there is no room for all of it.
    pub fn mark(&mut self, mark: &Mark, now: u64) -> bool {
        if !self.flush_gaps(now) {
            return false;
        }
        let head = EntryHead {
            entry_type: ENTRY_MARK,
            recv_ns: now,
            ..EntryHead::default()
        };
        self.append(&head, &mark.encode(), true)
    }

    /// The end of the session: the gaps that no record followed, then the
    /// last block. Waits, for at most `patience`, for the writer to return
    /// a block if there is none.
    pub fn finish(mut self, now: u64, patience: std::time::Duration) {
        let start = std::time::Instant::now();
        while !self.flush_gaps(now) && start.elapsed() < patience {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        self.hand_over();
    }

    /// Whether ordinary records are still refused. They are from the
    /// moment the buffer is full until half of it is empty again, so that
    /// a slow disk makes one gap and not one per block.
    fn still_dropping(&mut self) -> bool {
        if self.dropping {
            self.collect();
            self.dropping = self.stash.len() < self.blocks().div_ceil(2);
        }
        self.dropping
    }

    fn drop_record(&mut self, record: &Record<'_>, vital: bool) {
        if !vital && !self.dropping {
            self.dropping = true;
            self.shared.episodes.fetch_add(1, Ordering::Relaxed);
        }
        self.shared.dropped.fetch_add(1, Ordering::Relaxed);
        let known = self
            .gaps
            .iter()
            .position(|(ring, _)| *ring == record.ring_id);
        let index = known.unwrap_or_else(|| {
            let ring = if self.gaps.len() < MAX_GAPS.saturating_sub(1) {
                record.ring_id
            } else {
                ANY_RING
            };
            if self.gaps.len() < MAX_GAPS {
                let gap = Gap {
                    first_seq: NO_SEQ,
                    last_seq: NO_SEQ,
                    ..Gap::default()
                };
                self.gaps.push((ring, gap));
            }
            self.gaps.len().saturating_sub(1)
        });
        let Some((_, gap)) = self.gaps.get_mut(index) else {
            return;
        };
        gap.records = gap.records.saturating_add(1);
        if record.kind == KIND_LOSS {
            let lost = match record.parse() {
                Ok(FeedItem::Known {
                    record: FeedRecord::Loss(loss),
                    ..
                }) => loss.lost,
                _ => LOST_UNKNOWN,
            };
            gap.reported = gap.reported.saturating_add(lost);
        }
        // The runner's own records have no sequence.
        if !matches!(record.kind, KIND_LOSS | KIND_CAUGHT_UP) {
            if gap.first_seq == NO_SEQ {
                gap.first_seq = record.seq;
            }
            gap.last_seq = record.seq;
        }
    }

    /// Writes the gaps of all rings. `false` if one did not fit.
    fn flush_gaps(&mut self, now: u64) -> bool {
        while let Some((ring, gap)) = self.gaps.last().copied() {
            if !self.append_gap(ring, &gap, true, now) {
                return false;
            }
            self.gaps.pop();
        }
        true
    }

    /// Writes the gap of `ring`, if it has one. `false` if there is no
    /// room.
    fn flush_gap(&mut self, ring: u32, vital: bool, now: u64) -> bool {
        if self.gaps.is_empty() {
            return true;
        }
        let Some(index) = self.gaps.iter().position(|(of, _)| *of == ring) else {
            return true;
        };
        let Some((_, gap)) = self.gaps.get(index).copied() else {
            return true;
        };
        if !self.append_gap(ring, &gap, vital, now) {
            return false;
        }
        self.gaps.swap_remove(index);
        true
    }

    fn append_gap(&mut self, ring: u32, gap: &Gap, vital: bool, now: u64) -> bool {
        let head = EntryHead {
            entry_type: ENTRY_GAP,
            ring,
            seq: gap.first_seq,
            recv_ns: now,
            ..EntryHead::default()
        };
        self.append(&head, &gap.encode(), vital)
    }

    fn append(&mut self, head: &EntryHead, payload: &[u8], vital: bool) -> bool {
        if let Some(block) = &mut self.current {
            if block.push(head, payload) {
                return true;
            }
            self.hand_over();
        }
        self.collect();
        // Only bank events and the like may take the last sixteenth.
        let keep = if vital { 0 } else { self.blocks().div_ceil(16) };
        if self.stash.len() <= keep {
            return false;
        }
        let Some(mut block) = self.stash.pop() else {
            return false;
        };
        let pushed = block.push(head, payload);
        self.current = Some(block);
        pushed
    }

    /// Blocks there are now. In the first moments the writer still makes
    /// them, and what counts is what exists.
    fn blocks(&self) -> usize {
        usize::try_from(self.shared.blocks.load(Ordering::Relaxed)).unwrap_or(usize::MAX)
    }

    /// Takes back the blocks the writer is done with.
    fn collect(&mut self) {
        // Only what is in the channel for certain: see the module's docs.
        while self.received < self.shared.returned.load(Ordering::Acquire) {
            let Ok(block) = self.empty.try_recv() else {
                return;
            };
            self.received = self.received.saturating_add(1);
            self.stash.push(block);
        }
    }

    fn hand_over_aged(&mut self, now: u64) {
        let aged = self
            .current
            .as_ref()
            .is_some_and(|block| now.saturating_sub(block.first_recv_ns()) >= BLOCK_AGE_NS);
        if aged && self.shared.queued.load(Ordering::Relaxed) < AGED_QUEUE {
            self.hand_over();
        }
    }

    fn hand_over(&mut self) {
        if let Some(block) = self.current.take() {
            self.shared.queued.fetch_add(1, Ordering::Relaxed);
            // Never full: it has a place for every block. A writer that is
            // gone has set `stopped`.
            let _ = self.full.try_send(block);
        }
    }
}
