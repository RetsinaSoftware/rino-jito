//! Session cutover primitives (design 4.6 and 15.3).
//!
//! Generation 0 means inactive. A writer switching a value to a new
//! generation stores generation 0, then the values, then the new non-zero
//! generation last. A reader loads generation, values, generation and accepts
//! the values only if both generation loads equal the generation it expects.
//! Generations only grow, so a matching pair cannot straddle a switch.

use crate::{
    access::{Load64, Store64, WordRead},
    ring::{Consumer, Fault, KindLimits, Loss, RecordView, Step, TailSource},
};

const READ_TRIES: usize = 4;

/// Producer-written epoch words of a feed ring.
pub struct EpochCells<S> {
    pub start_head: S,
    pub start_seq: S,
    pub generation: S,
}

/// Publishes a ring epoch: invalidate, start values, generation last.
/// `generation` must be non-zero; [`crate::ring::Producer::cutover`] checks it.
pub fn publish_epoch<S: Store64>(
    cells: &EpochCells<S>,
    start_head: u64,
    start_seq: u64,
    generation: u64,
) {
    cells.generation.store_seq_cst(0);
    cells.start_head.store_seq_cst(start_head);
    cells.start_seq.store_seq_cst(start_seq);
    cells.generation.store_seq_cst(generation);
}

/// Where a consumer of one generation starts on a ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochStart {
    pub head: u64,
    pub seq: u64,
}

/// Consumer-side view of a ring's epoch words.
pub struct EpochView<L> {
    pub start_head: L,
    pub start_seq: L,
    pub generation: L,
}

impl<L: Load64> EpochView<L> {
    /// The start position if the ring currently serves `generation`.
    /// `None` while it serves another generation or is being switched.
    pub fn read(&self, generation: u64) -> Option<EpochStart> {
        if generation == 0 {
            return None;
        }
        for _ in 0..READ_TRIES {
            if self.generation.load_seq_cst() != generation {
                return None;
            }
            let head = self.start_head.load_seq_cst();
            let seq = self.start_seq.load_seq_cst();
            if self.generation.load_seq_cst() == generation {
                return Some(EpochStart { head, seq });
            }
        }
        None
    }

    /// Whether the ring still serves `generation`.
    pub fn is_current(&self, generation: u64) -> bool {
        generation != 0 && self.generation.load_seq_cst() == generation
    }
}

/// Whether a session-generation word still shows `generation`. The runner
/// checks this around module callbacks (design 4.6).
pub fn generation_is_current<L: Load64>(cell: &L, generation: u64) -> bool {
    generation != 0 && cell.load_seq_cst() == generation
}

/// Writer of a generation-tagged tail (the validator's consumer cursors for
/// the inject and query-request rings).
pub struct TaggedTailWriter<S> {
    tail: S,
    generation: S,
    current: u64,
}

impl<S: Store64> TaggedTailWriter<S> {
    pub fn new(tail: S, generation: S) -> Self {
        Self {
            tail,
            generation,
            current: 0,
        }
    }

    /// Mirrors `tail` for `generation`. A change of generation invalidates
    /// the pair first and publishes the new generation last. Returns `false`
    /// without writing when `generation` is zero or below the current one.
    pub fn publish(&mut self, generation: u64, tail: u64) -> bool {
        if generation == 0 || generation < self.current {
            return false;
        }
        if generation == self.current {
            self.tail.store_seq_cst(tail);
        } else {
            self.generation.store_seq_cst(0);
            self.tail.store_seq_cst(tail);
            self.generation.store_seq_cst(generation);
            self.current = generation;
        }
        true
    }
}

/// Reader of a generation-tagged tail.
pub struct TaggedTailReader<L> {
    pub tail: L,
    pub generation: L,
}

impl<L: Load64> TaggedTailReader<L> {
    /// The tail if it belongs to `generation`; `None` otherwise, which the
    /// producer treats as no progress (a tail of another generation counts as
    /// the start of the ring).
    pub fn read(&self, generation: u64) -> Option<u64> {
        if generation == 0 {
            return None;
        }
        for _ in 0..READ_TRIES {
            if self.generation.load_seq_cst() != generation {
                return None;
            }
            let tail = self.tail.load_seq_cst();
            if self.generation.load_seq_cst() == generation {
                return Some(tail);
            }
        }
        None
    }

    /// Binds the reader to one generation for use as a [`TailSource`].
    pub fn for_generation(&self, generation: u64) -> TaggedTail<'_, L> {
        TaggedTail {
            reader: self,
            generation,
        }
    }
}

/// A [`TaggedTailReader`] bound to one generation.
pub struct TaggedTail<'a, L> {
    reader: &'a TaggedTailReader<L>,
    generation: u64,
}

impl<L: Load64> TailSource for TaggedTail<'_, L> {
    fn load_tail(&self) -> Option<u64> {
        self.reader.read(self.generation)
    }
}

/// Result of one poll of a feed ring.
#[derive(Debug)]
pub enum FeedPoll<'a> {
    /// The ring does not serve this consumer's generation yet.
    Inactive,
    /// The ring was handed to another generation. Nothing more is delivered.
    Stale,
    Empty,
    Loss(Loss),
    Record(RecordView<'a>),
}

/// Consumer of a feed ring for one session generation.
///
/// It ignores the ring until the ring's epoch equals its generation, starts
/// at the epoch's start cursor and sequence, and re-checks the epoch after
/// every copy and before handing out a record or a loss. A record is always a
/// private copy, so a cutover or detach during a callback cannot change it.
pub struct FeedConsumer<R, L, K> {
    ring: Consumer<R, L, K>,
    epoch: EpochView<L>,
    generation: u64,
    active: bool,
    stale: bool,
}

impl<R: WordRead, L: Load64, K: KindLimits> FeedConsumer<R, L, K> {
    /// `ring` should be a [`crate::ring::Mode::Feed`] consumer. Returns `None`
    /// for generation 0.
    pub fn new(ring: Consumer<R, L, K>, epoch: EpochView<L>, generation: u64) -> Option<Self> {
        if generation == 0 {
            return None;
        }
        Some(Self {
            ring,
            epoch,
            generation,
            active: false,
            stale: false,
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Private tail to mirror once per batch; `None` until the ring is active.
    pub fn tail(&self) -> Option<u64> {
        self.active.then(|| self.ring.tail())
    }

    /// Whether nothing is pending (park predicate). An inactive ring is idle.
    pub fn is_idle(&self) -> bool {
        if self.stale {
            return true;
        }
        if !self.active {
            return !self.epoch.is_current(self.generation);
        }
        self.ring.is_idle()
    }

    pub fn poll(&mut self) -> Result<FeedPoll<'_>, Fault> {
        if self.stale {
            return Ok(FeedPoll::Stale);
        }
        if !self.active {
            let Some(start) = self.epoch.read(self.generation) else {
                return Ok(FeedPoll::Inactive);
            };
            self.ring.start_at(start.head, start.seq)?;
            self.active = true;
        }
        let step = self.ring.step();
        // The copy is only trusted if the ring still served this generation
        // after it was taken: from the cutover on the producer honours another
        // consumer's tail.
        if !self.epoch.is_current(self.generation) {
            self.stale = true;
            return Ok(FeedPoll::Stale);
        }
        Ok(match step? {
            Step::Empty => FeedPoll::Empty,
            Step::Loss(loss) => FeedPoll::Loss(loss),
            Step::Record(header) => FeedPoll::Record(self.ring.view(header)),
        })
    }
}

#[cfg(all(test, not(loom)))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod tests {
    use {
        super::*,
        crate::{
            access::{
                HeapLoad64, HeapStore64, HeapWordReader, HeapWordWriter, heap_cell64, heap_words,
            },
            ring::{
                ConsumerCells, LossCause, Mode, PlainTail, Producer, ProducerCells, ProducerError,
                UniformLimit,
            },
        },
    };

    const CAPACITY: u64 = 4096;
    const MAX_RECORD: u32 = 1024;

    type TestFeed = FeedConsumer<HeapWordReader, HeapLoad64, UniformLimit>;

    struct Ring {
        producer: Producer<HeapWordWriter, HeapStore64>,
        epoch: EpochCells<HeapStore64>,
        peek: HeapWordReader,
        head: HeapLoad64,
        next_seq: HeapLoad64,
        start_head: HeapLoad64,
        start_seq: HeapLoad64,
        generation: HeapLoad64,
        generation_store: HeapStore64,
    }

    fn ring() -> Ring {
        let (raw, peek) = heap_words(512);
        let (head_store, head) = heap_cell64(0);
        let (next_seq_store, next_seq) = heap_cell64(0);
        let (dropped_store, _dropped) = heap_cell64(0);
        let (start_head_store, start_head) = heap_cell64(0);
        let (start_seq_store, start_seq) = heap_cell64(0);
        let (generation_store, generation) = heap_cell64(0);
        let producer = Producer::new(
            raw,
            ProducerCells {
                head: head_store,
                next_seq: next_seq_store,
                dropped: dropped_store,
            },
            CAPACITY,
            MAX_RECORD,
        )
        .unwrap();
        Ring {
            producer,
            epoch: EpochCells {
                start_head: start_head_store,
                start_seq: start_seq_store,
                generation: generation_store.clone(),
            },
            peek,
            head,
            next_seq,
            start_head,
            start_seq,
            generation,
            generation_store,
        }
    }

    impl Ring {
        fn view(&self) -> EpochView<HeapLoad64> {
            EpochView {
                start_head: self.start_head.clone(),
                start_seq: self.start_seq.clone(),
                generation: self.generation.clone(),
            }
        }

        fn consumer(&self, generation: u64) -> TestFeed {
            let ring = Consumer::new(
                self.peek.clone(),
                ConsumerCells {
                    head: self.head.clone(),
                    next_seq: self.next_seq.clone(),
                },
                UniformLimit(MAX_RECORD),
                Mode::Feed,
                CAPACITY,
            )
            .unwrap();
            FeedConsumer::new(ring, self.view(), generation).unwrap()
        }
    }

    /// A session's tail slot: the consumer side stores, the producer loads.
    fn tail_slot() -> (HeapStore64, PlainTail<HeapLoad64>) {
        let (store, load) = heap_cell64(0);
        (store, PlainTail(load))
    }

    fn seqs(feed: &mut TestFeed, tail: &HeapStore64) -> Vec<u64> {
        let mut out = Vec::new();
        loop {
            match feed.poll().unwrap() {
                FeedPoll::Record(view) => out.push(view.header().seq),
                FeedPoll::Loss(loss) => panic!("unexpected {loss:?}"),
                FeedPoll::Empty | FeedPoll::Inactive | FeedPoll::Stale => break,
            }
        }
        if let Some(position) = feed.tail() {
            tail.store_seq_cst(position);
        }
        out
    }

    #[test]
    fn epoch_is_read_only_for_the_matching_generation() {
        let mut ring = ring();
        let view = ring.view();
        assert_eq!(view.read(1), None);
        assert_eq!(view.read(0), None);
        assert!(!view.is_current(0));

        let (_tail_store, tail) = tail_slot();
        ring.producer.publish(&tail, 1, 0, &[]).unwrap();
        ring.producer.cutover(&ring.epoch, 3).unwrap();
        assert_eq!(view.read(3), Some(EpochStart { head: 16, seq: 1 }));
        assert_eq!(view.read(2), None);
        assert_eq!(view.read(4), None);
        assert!(view.is_current(3));
        assert!(generation_is_current(&ring.generation, 3));
        assert!(!generation_is_current(&ring.generation, 0));
        assert_eq!(ring.producer.generation(), 3);

        // A switch in progress (generation 0) reads as inactive even though
        // the start values are in place.
        ring.generation_store.store_seq_cst(0);
        assert_eq!(view.read(3), None);
        assert!(!view.is_current(3));
    }

    #[test]
    fn cutover_requires_a_growing_non_zero_generation() {
        let mut ring = ring();
        assert_eq!(
            ring.producer.cutover(&ring.epoch, 0),
            Err(ProducerError::BadGeneration)
        );
        ring.producer.cutover(&ring.epoch, 2).unwrap();
        assert_eq!(
            ring.producer.cutover(&ring.epoch, 2),
            Err(ProducerError::BadGeneration)
        );
        assert_eq!(
            ring.producer.cutover(&ring.epoch, 1),
            Err(ProducerError::BadGeneration)
        );
        assert_eq!(ring.generation.load_seq_cst(), 2);
        ring.producer.cutover(&ring.epoch, 5).unwrap();
        assert_eq!(ring.generation.load_seq_cst(), 5);
        assert!(
            TestFeed::new(
                Consumer::new(
                    ring.peek.clone(),
                    ConsumerCells {
                        head: ring.head.clone(),
                        next_seq: ring.next_seq.clone(),
                    },
                    UniformLimit(MAX_RECORD),
                    Mode::Feed,
                    CAPACITY,
                )
                .unwrap(),
                ring.view(),
                0
            )
            .is_none()
        );
    }

    #[test]
    fn delayed_readiness_and_an_old_guard_publisher() {
        let mut ring = ring();
        let (tail_one_store, tail_one) = tail_slot();
        let (tail_two_store, tail_two) = tail_slot();
        let mut first = ring.consumer(1);
        let mut second = ring.consumer(2);

        // Nothing is delivered before the producer's own cutover.
        ring.producer.publish(&tail_one, 1, 0, &[]).unwrap();
        assert!(matches!(first.poll().unwrap(), FeedPoll::Inactive));
        assert!(first.is_idle());
        assert_eq!(first.tail(), None);

        ring.producer.cutover(&ring.epoch, 1).unwrap();
        assert!(!first.is_idle());
        ring.producer.publish(&tail_one, 1, 0, &[]).unwrap();
        ring.producer.publish(&tail_one, 1, 0, &[]).unwrap();
        // The record published before the cutover is never seen.
        assert_eq!(seqs(&mut first, &tail_one_store), vec![1, 2]);

        // Session 2 is attached, but this publisher still holds the session-1
        // guard: its publish finishes under the old epoch.
        assert!(matches!(second.poll().unwrap(), FeedPoll::Inactive));
        ring.producer.publish(&tail_one, 1, 0, &[]).unwrap();
        assert!(matches!(second.poll().unwrap(), FeedPoll::Inactive));
        assert!(second.is_idle());
        assert_eq!(seqs(&mut first, &tail_one_store), vec![3]);

        // The next publish sees the new session and cuts over first.
        ring.producer.cutover(&ring.epoch, 2).unwrap();
        ring.producer.publish(&tail_two, 1, 0, &[]).unwrap();
        assert_eq!(seqs(&mut second, &tail_two_store), vec![4]);
        assert_eq!(second.tail(), Some(ring.producer.head()));

        // The old consumer sees nothing of the new epoch.
        assert!(matches!(first.poll().unwrap(), FeedPoll::Stale));
        assert!(matches!(first.poll().unwrap(), FeedPoll::Stale));
        assert!(first.is_idle());
    }

    #[test]
    fn new_session_tail_slot_starts_at_the_epoch_start() {
        let mut ring = ring();
        let (tail_one_store, tail_one) = tail_slot();
        ring.producer.cutover(&ring.epoch, 1).unwrap();
        let mut first = ring.consumer(1);
        for _ in 0..3 {
            ring.producer.publish(&tail_one, 1, 0, &[0; 1008]).unwrap();
        }
        assert_eq!(seqs(&mut first, &tail_one_store).len(), 3);
        ring.producer.publish(&tail_one, 1, 0, &[0; 1008]).unwrap();
        assert_eq!(ring.producer.head(), 4096);

        // The new session's slot is zero, which is below the epoch start and
        // therefore counts as the epoch start: the whole ring is free again,
        // and the old session's tail is no longer consulted.
        let (tail_two_store, tail_two) = tail_slot();
        ring.producer.cutover(&ring.epoch, 2).unwrap();
        let mut second = ring.consumer(2);
        for _ in 0..4 {
            ring.producer.publish(&tail_two, 1, 0, &[0; 1008]).unwrap();
        }
        assert_eq!(
            ring.producer.publish(&tail_two, 1, 0, &[0; 1008]),
            Err(ProducerError::Full)
        );
        // A tail from before the epoch start is not accepted either.
        tail_two_store.store_seq_cst(1024);
        assert_eq!(
            ring.producer.publish(&tail_two, 1, 0, &[0; 1008]),
            Err(ProducerError::Full)
        );
        for expected in 4..8 {
            match second.poll().unwrap() {
                FeedPoll::Record(view) => assert_eq!(view.header().seq, expected),
                other => panic!("unexpected {other:?}"),
            }
        }
        match second.poll().unwrap() {
            FeedPoll::Loss(loss) => {
                assert_eq!(loss.cause, LossCause::SequenceGap);
                assert_eq!(loss.lost, 2);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(second.poll().unwrap(), FeedPoll::Empty));
        tail_two_store.store_seq_cst(second.tail().unwrap());
        assert_eq!(ring.producer.publish(&tail_two, 1, 0, &[]), Ok(10));
    }

    #[test]
    fn record_held_across_a_cutover_is_a_stable_private_copy() {
        let mut ring = ring();
        let (_tail_one_store, tail_one) = tail_slot();
        let (_tail_two_store, tail_two) = tail_slot();
        ring.producer.cutover(&ring.epoch, 1).unwrap();
        let mut first = ring.consumer(1);
        let body: Vec<u8> = (0..1008).map(|i| i as u8).collect();
        ring.producer.publish(&tail_one, 7, 0, &body).unwrap();

        let FeedPoll::Record(held) = first.poll().unwrap() else {
            panic!("expected a record");
        };
        // The session is replaced while the "callback" holds the record, and
        // the producer overwrites the whole ring for the new session.
        ring.producer.cutover(&ring.epoch, 2).unwrap();
        for _ in 0..8 {
            let _ = ring.producer.publish(&tail_two, 1, 0, &[0xFF; 1008]);
        }
        assert_eq!(ring.peek.load_word(2), Some(u64::MAX));
        assert_eq!(held.header().kind, 7);
        assert_eq!(held.payload(), &body[..]);

        assert!(matches!(first.poll().unwrap(), FeedPoll::Stale));
    }

    /// Design 17.4 through the feed consumer: a producer that does not see
    /// this consumer's tail laps it. Two losses of unknown size, an idle
    /// consumer, and the next record is delivered without another.
    #[test]
    fn lapped_feed_consumer_reports_its_overrun_and_resumes_at_the_next_record() {
        let mut ring = ring();
        let (tail_store, tail) = tail_slot();
        ring.producer.cutover(&ring.epoch, 1).unwrap();
        let mut feed = ring.consumer(1);
        assert_eq!(seqs(&mut feed, &tail_store), Vec::<u64>::new());
        for _ in 0..6 {
            // The slot says "all read"; the consumer has read nothing.
            tail_store.store_seq_cst(ring.producer.head());
            ring.producer.publish(&tail, 1, 0, &[0; 1008]).unwrap();
        }
        assert!(!feed.is_idle());
        for _ in 0..2 {
            assert!(!feed.is_idle());
            match feed.poll().unwrap() {
                FeedPoll::Loss(loss) => {
                    assert_eq!((loss.cause, loss.lost), (LossCause::Overrun, u64::MAX));
                }
                other => panic!("unexpected {other:?}"),
            }
            assert_eq!(feed.tail(), Some(ring.producer.head()));
        }
        assert!(matches!(feed.poll().unwrap(), FeedPoll::Empty));
        assert!(feed.is_idle());

        tail_store.store_seq_cst(ring.producer.head());
        ring.producer.publish(&tail, 1, 0, &[]).unwrap();
        assert!(!feed.is_idle());
        // `seqs` panics on a loss.
        assert_eq!(seqs(&mut feed, &tail_store), vec![6]);
        assert!(feed.is_idle());
    }

    #[test]
    fn copy_taken_during_a_cutover_is_not_delivered() {
        let mut ring = ring();
        let (_tail_store, tail) = tail_slot();
        ring.producer.cutover(&ring.epoch, 1).unwrap();
        let mut first = ring.consumer(1);
        assert!(matches!(first.poll().unwrap(), FeedPoll::Empty));
        ring.producer.publish(&tail, 1, 0, &[]).unwrap();
        // The epoch is invalidated between activation and delivery.
        ring.generation_store.store_seq_cst(0);
        assert!(matches!(first.poll().unwrap(), FeedPoll::Stale));
        ring.generation_store.store_seq_cst(1);
        assert!(matches!(first.poll().unwrap(), FeedPoll::Stale));
    }

    #[test]
    fn tagged_tail_follows_the_generation() {
        let (tail_store, tail) = heap_cell64(0);
        let (generation_store, generation) = heap_cell64(0);
        let mut writer = TaggedTailWriter::new(tail_store, generation_store.clone());
        let reader = TaggedTailReader {
            tail,
            generation: generation.clone(),
        };
        assert_eq!(reader.read(1), None);
        assert_eq!(reader.read(0), None);
        assert!(!writer.publish(0, 16));
        assert_eq!(generation.load_seq_cst(), 0);

        assert!(writer.publish(1, 32));
        assert_eq!(reader.read(1), Some(32));
        assert_eq!(reader.read(2), None);
        assert!(writer.publish(1, 64));
        assert_eq!(reader.for_generation(1).load_tail(), Some(64));

        assert!(writer.publish(2, 0));
        assert_eq!(reader.read(1), None);
        assert_eq!(reader.for_generation(1).load_tail(), None);
        assert_eq!(reader.read(2), Some(0));
        assert!(!writer.publish(1, 128));
        assert_eq!(reader.read(2), Some(0));

        // Mid-switch the pair is invalid for every generation.
        generation_store.store_seq_cst(0);
        assert_eq!(reader.read(2), None);
    }

    #[test]
    fn inbound_producer_ignores_a_tail_of_another_generation() {
        let (raw, _peek) = heap_words(512);
        let (head_store, _head) = heap_cell64(0);
        let (next_seq_store, _next_seq) = heap_cell64(0);
        let (dropped_store, _dropped) = heap_cell64(0);
        let mut producer = Producer::new(
            raw,
            ProducerCells {
                head: head_store,
                next_seq: next_seq_store,
                dropped: dropped_store,
            },
            CAPACITY,
            MAX_RECORD,
        )
        .unwrap();
        let (tail_store, tail) = heap_cell64(0);
        let (generation_store, generation) = heap_cell64(0);
        let mut writer = TaggedTailWriter::new(tail_store, generation_store);
        let reader = TaggedTailReader { tail, generation };

        // The validator's cursor still carries the previous session's tag.
        assert!(writer.publish(1, 4096));
        let source = reader.for_generation(2);
        for _ in 0..4 {
            producer.publish(&source, 1, 0, &[0; 1008]).unwrap();
        }
        assert_eq!(
            producer.publish(&source, 1, 0, &[0; 1008]),
            Err(ProducerError::Full)
        );
        assert_eq!(producer.invalid_tails(), 0);
        assert!(writer.publish(2, 2048));
        assert_eq!(producer.publish(&source, 1, 0, &[0; 1008]), Ok(5));
    }
}

#[cfg(all(test, loom))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod loom_tests {
    //! The cutover control-word sequence (design 4.6, 15.3, 20.1, 20.6): the
    //! production `Producer::cutover` (with its `SeqCst` fence) and `publish`
    //! against the production `FeedConsumer::poll` and `EpochView::read`,
    //! over two successive generations with different, non-zero starts.
    //!
    //! What the model checks:
    //!
    //! - a reader never accepts a start pair that mixes two generations;
    //! - a consumer of the previous generation that still finds its
    //!   generation current after a copy did not observe, in that copy, a
    //!   store the producer made for the next generation.
    //!
    //! What it cannot check. The ring data words are not visible to loom:
    //! the heap data area is made of `core` atomics even under `--cfg loom`
    //! (`access.rs`), and the mapped one of raw-pointer atomics. Loom
    //! therefore shows nothing about the data words themselves. The second
    //! property is checked on a stand-in: one loom-visible word, stored
    //! relaxed by the producer at its first data store for a generation and
    //! loaded relaxed by the reader at the end of each copy. The marker
    //! covers observations of reuse only: an accepted copy never read the
    //! next generation's stamp. It says nothing about when the copy ran;
    //! an obsolete reader may be concurrent with reuse and see old or new
    //! data, and its copy is then discarded or, having seen only old data,
    //! delivered. That the real words stand where the marker stands is the
    //! argument at the fence in `Producer::cutover`, together with both
    //! sides only ever accessing those words as equal-width aligned relaxed
    //! atomics.
    //!
    //! What the model is and is not sensitive to. For a `SeqCst` load, loom
    //! 0.7.2 excludes the older of two `SeqCst` stores to the same word in
    //! modification order, so the reader's final generation load already
    //! returns the newest generation stored, with or without the fence in
    //! `Producer::cutover`. Two private controls at the same bound confirm
    //! it: with only that fence removed, all 279 schedules passed with
    //! identical outcome counts; with the fence in place and the post-copy
    //! generation check of `FeedConsumer::poll` bypassed, the marker
    //! assertion failed (stamp 2 observed where 1 is required). The bounded
    //! model therefore exercises the control protocol and the post-copy
    //! check. It does not demonstrate that the fence is necessary: that
    //! follows from the separate `SeqCst` coherence argument at the fence.

    use {
        super::*,
        crate::{
            access::{
                HeapLoad64, HeapWordReader, HeapWordWriter, WordWrite, heap_cell64, heap_words,
            },
            ring::{ConsumerCells, Mode, PlainTail, Producer, ProducerCells, UniformLimit},
        },
        loom::{
            sync::atomic::{AtomicU64, Ordering},
            thread,
        },
        std::sync::{
            Arc,
            atomic::{AtomicU64 as PlainU64, AtomicUsize, Ordering::Relaxed},
        },
    };

    const CAPACITY: u64 = 4096;
    const MAX_RECORD: u32 = 1024;
    /// The model is explored at this preemption bound only; schedules that
    /// need more preemptions are not covered.
    const PREEMPTION_BOUND: usize = 3;

    /// Data area of the producer. The first data store after `stamp`
    /// changed stores the stamp into the loom-visible `marker`.
    struct StampedWriter {
        inner: HeapWordWriter,
        marker: Arc<AtomicU64>,
        /// Generation the producer writes for. Producer thread only.
        stamp: Arc<PlainU64>,
        stamped: PlainU64,
    }

    impl WordWrite for StampedWriter {
        fn word_len(&self) -> usize {
            self.inner.word_len()
        }

        fn store_word(&self, index: usize, value: u64) -> bool {
            let stamp = self.stamp.load(Relaxed);
            if self.stamped.swap(stamp, Relaxed) != stamp {
                self.marker.store(stamp, Ordering::Relaxed);
            }
            self.inner.store_word(index, value)
        }
    }

    /// Data area of a reader. Every copy ends with a relaxed load of the
    /// marker; `seen` keeps the highest stamp any copy observed.
    struct StampedReader {
        inner: HeapWordReader,
        marker: Arc<AtomicU64>,
        seen: Arc<PlainU64>,
    }

    impl WordRead for StampedReader {
        fn word_len(&self) -> usize {
            self.inner.word_len()
        }

        fn load_word(&self, index: usize) -> Option<u64> {
            self.inner.load_word(index)
        }

        fn copy_out(&self, start: usize, dst: &mut [u64]) -> bool {
            let copied = self.inner.copy_out(start, dst);
            self.seen
                .fetch_max(self.marker.load(Ordering::Relaxed), Relaxed);
            copied
        }
    }

    #[test]
    fn cutover_brackets_the_previous_reader_and_starts_the_next_one_whole() {
        static RUNS: AtomicUsize = AtomicUsize::new(0);
        static OLD_DELIVERED: AtomicUsize = AtomicUsize::new(0);
        static OLD_DISCARDED: AtomicUsize = AtomicUsize::new(0);
        static NEW_STARTED: AtomicUsize = AtomicUsize::new(0);
        static NEW_INACTIVE: AtomicUsize = AtomicUsize::new(0);
        const START_ONE: EpochStart = EpochStart { head: 16, seq: 1 };
        const START_TWO: EpochStart = EpochStart { head: 32, seq: 2 };

        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(PREEMPTION_BOUND);
        builder.check(|| {
            RUNS.fetch_add(1, Relaxed);
            let (raw, peek) = heap_words(usize::try_from(CAPACITY / 8).unwrap());
            let marker = Arc::new(AtomicU64::new(0));
            let stamp = Arc::new(PlainU64::new(1));
            let (head_store, head) = heap_cell64(0);
            let (next_seq_store, next_seq) = heap_cell64(0);
            let (dropped_store, _dropped) = heap_cell64(0);
            let (start_head_store, start_head) = heap_cell64(0);
            let (start_seq_store, start_seq) = heap_cell64(0);
            let (generation_store, generation) = heap_cell64(0);
            let mut producer = Producer::new(
                StampedWriter {
                    inner: raw,
                    marker: Arc::clone(&marker),
                    stamp: Arc::clone(&stamp),
                    stamped: PlainU64::new(0),
                },
                ProducerCells {
                    head: head_store,
                    next_seq: next_seq_store,
                    dropped: dropped_store,
                },
                CAPACITY,
                MAX_RECORD,
            )
            .unwrap();
            let epoch = EpochCells {
                start_head: start_head_store,
                start_seq: start_seq_store,
                generation: generation_store,
            };
            let view = || EpochView {
                start_head: start_head.clone(),
                start_seq: start_seq.clone(),
                generation: generation.clone(),
            };
            let (_tail_one_store, tail_one) = heap_cell64(0);
            let (_tail_two_store, tail_two) = heap_cell64(0);
            let (tail_one, tail_two) = (PlainTail(tail_one), PlainTail(tail_two));

            // Generation 1 starts after one record and holds one record.
            producer.publish(&tail_one, 1, 0, &[]).unwrap();
            producer.cutover(&epoch, 1).unwrap();
            producer.publish(&tail_one, 1, 0, &[]).unwrap();
            assert_eq!(view().read(1), Some(START_ONE));

            // The consumer of generation 1: one production poll.
            let previous = {
                let seen = Arc::new(PlainU64::new(0));
                let ring = Consumer::new(
                    StampedReader {
                        inner: peek,
                        marker: Arc::clone(&marker),
                        seen: Arc::clone(&seen),
                    },
                    ConsumerCells {
                        head: head.clone(),
                        next_seq: next_seq.clone(),
                    },
                    UniformLimit(MAX_RECORD),
                    Mode::Feed,
                    CAPACITY,
                )
                .unwrap();
                let mut feed: FeedConsumer<StampedReader, HeapLoad64, UniformLimit> =
                    FeedConsumer::new(ring, view(), 1).unwrap();
                thread::spawn(move || match feed.poll().unwrap() {
                    // Delivered: its generation was still current after the
                    // copy. Then it started at generation 1's start (the
                    // record there has sequence 1; any mixed start would
                    // show something else) and its copy did not observe the
                    // producer's first store for generation 2.
                    FeedPoll::Record(record) => {
                        assert_eq!(record.header().seq, 1);
                        assert_eq!(
                            seen.load(Relaxed),
                            1,
                            "a copy that overlapped reuse was delivered"
                        );
                        OLD_DELIVERED.fetch_add(1, Relaxed);
                    }
                    // The cutover was seen before or after the copy.
                    FeedPoll::Inactive | FeedPoll::Stale => {
                        OLD_DISCARDED.fetch_add(1, Relaxed);
                    }
                    other => panic!("unexpected {other:?}"),
                })
            };
            // A reader of generation 2: the start is whole or absent.
            let next = {
                let view = view();
                thread::spawn(move || match view.read(2) {
                    Some(start) => {
                        assert_eq!(start, START_TWO);
                        NEW_STARTED.fetch_add(1, Relaxed);
                    }
                    None => {
                        NEW_INACTIVE.fetch_add(1, Relaxed);
                    }
                })
            };

            producer.cutover(&epoch, 2).unwrap();
            stamp.store(2, Relaxed);
            producer.publish(&tail_two, 1, 0, &[]).unwrap();
            previous.join().unwrap();
            next.join().unwrap();
            assert_eq!(view().read(2), Some(START_TWO));
            assert_eq!(view().read(1), None);
        });

        let count = |counter: &AtomicUsize| counter.load(Relaxed);
        println!(
            "cutover model: {} executions at preemption bound {PREEMPTION_BOUND}; previous reader \
             delivered {} / discarded {}; next reader started {} / inactive {}",
            count(&RUNS),
            count(&OLD_DELIVERED),
            count(&OLD_DISCARDED),
            count(&NEW_STARTED),
            count(&NEW_INACTIVE),
        );
        // The schedules explored reach every outcome on both sides.
        assert!(count(&OLD_DELIVERED) > 0 && count(&OLD_DISCARDED) > 0);
        assert!(count(&NEW_STARTED) > 0 && count(&NEW_INACTIVE) > 0);
    }
}
