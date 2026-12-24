//! Ring consumer against a hostile peer (design 3.2, 4.6, 15.3).
//!
//! The input is a short script over one 4096-byte heap ring. Honest steps
//! publish through the real producer and mirror the consumer's tail; hostile
//! steps store arbitrary words, cursors, sequence mirrors and epoch words,
//! and can change what a single load returns in the middle of a poll. Every
//! read of the data area goes through [`Probe`], which counts loads and
//! records any index outside the area.
//!
//! What is asserted after every poll:
//!
//! - no load was requested outside the data area, the number of loads is
//!   bounded, and the consumer never reports `Fault::Backing`;
//! - a delivered record respects the length, kind and flag rules of its ring;
//! - when nothing changed a cursor mid-poll, the outcome for an invalid
//!   precondition is predicted exactly and reached without a single data
//!   load: a bad head, an overrun, an empty ring, a record stashed behind a
//!   loss, an inactive or stale epoch, a misaligned epoch start;
//! - an overrun leaves the plain consumer without an expected sequence. In
//!   that state (which the harness tells apart from a consumer whose
//!   expectation it cannot see) it is never idle, no regression and no gap
//!   is derived, and a second loss of unknown size comes before anything
//!   else: in front of the first record, which then sets the expectation to
//!   its sequence plus one, or on an empty ring, with the expectation taken
//!   from the sequence mirror;
//! - as long as the script was honest, every published record comes out
//!   once, in order and byte for byte, and the consumer reports no fault.

use {
    crate::input::Input,
    mev_api::{
        access::{
            HeapWordReader, HeapWordWriter, Load64, Store64, WordRead, WordWrite, heap_words,
        },
        epoch::{EpochCells, EpochView, FeedConsumer, FeedPoll},
        layout::{InjectLimits, QueryRequestLimits},
        ring::{
            Consumer, ConsumerCells, Fault, KIND_PAD, KindLimits, Loss, LossCause, Mode, PlainTail,
            Poll, Producer, ProducerCells, ProducerError, RecordHeader, UniformLimit,
        },
    },
    std::{cell::Cell, collections::VecDeque},
};

/// Ring capacity in bytes.
pub const CAPACITY: u64 = 4096;
const WORDS: usize = 512;
const PRODUCER_MAX_RECORD: u32 = 1024;
/// Script steps taken from one input.
const MAX_OPS: usize = 64;
/// Loads one poll can need: four passes of a header snapshot and a copy of
/// the largest record.
const MAX_LOADS: u32 = 4 * (2 + 128);
const FAULTS: usize = 11;

const OP_PUBLISH: u8 = 0;
const OP_MIRROR: u8 = 2;
const OP_POLL: u8 = 3;
const OP_POLL4: u8 = 5;
const OP_HEAD: u8 = 6;
const OP_NEXT_SEQ: u8 = 7;
const OP_HEADER: u8 = 8;
const OP_WORD: u8 = 9;
const OP_GLITCH: u8 = 10;
const OP_EPOCH: u8 = 11;
const OP_START: u8 = 12;
const OPS: u8 = 13;

/// `setup` bit: the ring is read in `Mode::Inbound`.
pub const SETUP_INBOUND: u8 = 1;
/// `setup` bit: the consumer is an epoch-bound `FeedConsumer`.
pub const SETUP_EPOCH: u8 = 2;
/// `setup` bits 2-3: 0 one limit of 1024, 1 one limit of 64, 2 inject ring
/// limits, 3 query-request ring limits.
pub const SETUP_LIMIT_SHIFT: u8 = 2;

/// How a relative cursor argument is applied; see [`relative`].
pub const ABSOLUTE: u8 = 0;
pub const TAIL_PLUS_RECORDS: u8 = 1;
pub const TAIL_PLUS_BYTES: u8 = 2;
pub const TAIL_MINUS_BYTES: u8 = 3;
pub const TAIL_PLUS_CAPACITY: u8 = 4;

pub const GLITCH_DATA: u8 = 0;
pub const GLITCH_HEAD: u8 = 1;
pub const GLITCH_GENERATION: u8 = 2;

pub const EPOCH_CUTOVER: u8 = 0;
pub const EPOCH_GENERATION: u8 = 1;
pub const EPOCH_START_HEAD: u8 = 2;
pub const EPOCH_START_SEQ: u8 = 3;
pub const EPOCH_TAIL: u8 = 4;

/// What a run did. The native tests use it to prove that the seeds reach
/// the paths they are meant to reach.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub polls: u32,
    pub records: u32,
    /// Records checked byte for byte against what the producer published.
    pub clean_records: u32,
    pub gap_losses: u32,
    pub overrun_losses: u32,
    pub empties: u32,
    pub inactive: u32,
    pub stale: u32,
    pub published: u32,
    pub full: u32,
    /// Outcomes that were predicted from the cursors alone and reached
    /// without a data load.
    pub zero_read_rejections: u32,
    /// Losses reported by a consumer that had no expected sequence.
    pub unset_losses: u32,
    /// Records that gave a consumer without an expected sequence one.
    pub seeded_records: u32,
    faults: [u32; FAULTS],
}

impl Stats {
    pub fn fault(&self, fault: Fault) -> u32 {
        self.faults[fault_index(fault)]
    }

    pub fn faults(&self) -> u32 {
        self.faults.iter().sum()
    }
}

fn fault_index(fault: Fault) -> usize {
    match fault {
        Fault::BadHead => 0,
        Fault::Overrun => 1,
        Fault::BadLength => 2,
        Fault::UnknownKind => 3,
        Fault::BadFlags => 4,
        Fault::BadPad => 5,
        Fault::HeaderChanged => 6,
        Fault::SeqRegressed => 7,
        Fault::SeqOverflow => 8,
        Fault::BadStart => 9,
        Fault::Backing => 10,
    }
}

/// A cursor or control word the peer owns. The script can arrange for its
/// value to change after a number of loads, that is in the middle of a poll.
#[derive(Default)]
struct Word {
    value: Cell<u64>,
    swap: Cell<Option<(u32, u64)>>,
}

impl Word {
    fn get(&self) -> u64 {
        self.value.get()
    }

    fn set(&self, value: u64) {
        self.value.set(value);
    }

    fn load(&self) -> u64 {
        match self.swap.get() {
            Some((0, value)) => {
                self.swap.set(None);
                self.value.set(value);
            }
            Some((after, value)) => self.swap.set(Some((after - 1, value))),
            None => {}
        }
        self.value.get()
    }
}

impl Load64 for Word {
    fn load_seq_cst(&self) -> u64 {
        self.load()
    }

    fn load_relaxed(&self) -> u64 {
        self.load()
    }
}

impl Store64 for Word {
    fn store_seq_cst(&self, value: u64) {
        self.set(value);
    }

    fn store_relaxed(&self, value: u64) {
        self.set(value);
    }
}

#[derive(Default)]
struct Cells {
    head: Word,
    next_seq: Word,
    dropped: Word,
    tail: Word,
    start_head: Word,
    start_seq: Word,
    generation: Word,
}

/// The consumer's only way to the data area. `copy_out` is left at its
/// default, so every word of a copy is one counted `load_word`.
struct Probe {
    inner: HeapWordReader,
    loads: Cell<u32>,
    out_of_range: Cell<bool>,
    /// `(n, mask)`: the n-th load of the poll returns its word xor `mask`,
    /// as if the peer rewrote the word and then restored it.
    glitch: Cell<Option<(u32, u64)>>,
}

impl WordRead for Probe {
    fn word_len(&self) -> usize {
        self.inner.word_len()
    }

    fn load_word(&self, index: usize) -> Option<u64> {
        let nth = self.loads.get();
        self.loads.set(nth.saturating_add(1));
        if index >= self.inner.word_len() {
            self.out_of_range.set(true);
        }
        let word = self.inner.load_word(index)?;
        match self.glitch.get() {
            Some((at, mask)) if at == nth => Some(word ^ mask),
            _ => Some(word),
        }
    }
}

#[derive(Clone, Copy)]
enum RingLimits {
    Uniform(UniformLimit),
    Inject(InjectLimits),
    Query(QueryRequestLimits),
}

impl KindLimits for RingLimits {
    fn max_len(&self, kind: u16) -> Option<u32> {
        match self {
            Self::Uniform(limits) => limits.max_len(kind),
            Self::Inject(limits) => limits.max_len(kind),
            Self::Query(limits) => limits.max_len(kind),
        }
    }

    fn max_any(&self) -> u32 {
        match self {
            Self::Uniform(limits) => limits.max_any(),
            Self::Inject(limits) => limits.max_any(),
            Self::Query(limits) => limits.max_any(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Inactive,
    Stale,
    Empty,
    Loss(Loss),
    Record(RecordHeader),
    Fault(Fault),
}

/// What the harness knows about the sequence the consumer expects next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expected {
    /// An epoch consumer keeps it private: nothing is predicted from it.
    Hidden,
    /// The consumer has none: it was lapped and no record has set one yet.
    Unset,
    Seq(u64),
}

enum Reader<'a> {
    Plain(Consumer<&'a Probe, &'a Word, RingLimits>),
    Epoch(FeedConsumer<&'a Probe, &'a Word, RingLimits>),
}

impl Reader<'_> {
    fn tail(&self) -> Option<u64> {
        match self {
            Self::Plain(consumer) => Some(consumer.tail()),
            Self::Epoch(consumer) => consumer.tail(),
        }
    }

    fn expected(&self) -> Expected {
        match self {
            Self::Plain(consumer) => match consumer.expected_seq() {
                Some(seq) => Expected::Seq(seq),
                None => Expected::Unset,
            },
            Self::Epoch(_) => Expected::Hidden,
        }
    }

    fn is_idle(&self) -> bool {
        match self {
            Self::Plain(consumer) => consumer.is_idle(),
            Self::Epoch(consumer) => consumer.is_idle(),
        }
    }

    /// One poll. A record's payload is copied to `payload`.
    fn poll(&mut self, payload: &mut Vec<u8>) -> Event {
        match self {
            Self::Plain(consumer) => match consumer.poll() {
                Ok(Poll::Empty) => Event::Empty,
                Ok(Poll::Loss(loss)) => Event::Loss(loss),
                Ok(Poll::Record(record)) => {
                    payload.clear();
                    payload.extend_from_slice(record.payload());
                    Event::Record(record.header())
                }
                Err(fault) => Event::Fault(fault),
            },
            Self::Epoch(consumer) => match consumer.poll() {
                Ok(FeedPoll::Inactive) => Event::Inactive,
                Ok(FeedPoll::Stale) => Event::Stale,
                Ok(FeedPoll::Empty) => Event::Empty,
                Ok(FeedPoll::Loss(loss)) => Event::Loss(loss),
                Ok(FeedPoll::Record(record)) => {
                    payload.clear();
                    payload.extend_from_slice(record.payload());
                    Event::Record(record.header())
                }
                Err(fault) => Event::Fault(fault),
            },
        }
    }
}

struct Sent {
    seq: u64,
    kind: u16,
    flags: u16,
    payload: Vec<u8>,
}

/// What the harness knows about the consumer's private state.
struct Model {
    /// No hostile step so far: the differential check applies.
    clean: bool,
    /// No cursor changed mid-poll so far: outcomes are predicted exactly.
    exact: bool,
    /// The head the consumer last accepted (plain consumer).
    prev_head: u64,
    /// A record is stashed behind a loss (plain consumer).
    stash: bool,
    /// The epoch consumer found its generation.
    active: bool,
    /// The epoch consumer reported `Stale`.
    stale: bool,
    queue: VecDeque<Sent>,
}

#[derive(Clone, Copy)]
struct Before {
    tail: Option<u64>,
    expected: Expected,
    head: u64,
    next_seq: u64,
    generation: u64,
    start_head: u64,
}

struct Rig<'a> {
    probe: &'a Probe,
    cells: &'a Cells,
    raw: HeapWordWriter,
    producer: Producer<HeapWordWriter, &'a Word>,
    reader: Reader<'a>,
    limits: RingLimits,
    mode: Mode,
    generation: u64,
    model: Model,
    payload: Vec<u8>,
    stats: Stats,
}

/// A cursor value from a script argument: absolute, or relative to the
/// consumer's tail in records of 16 bytes, in bytes (which may misalign it),
/// backwards, or more than one capacity ahead.
fn relative(how: u8, arg: u64, tail: u64) -> u64 {
    let small = arg & 0xFFFF;
    match how % 5 {
        ABSOLUTE => arg,
        TAIL_PLUS_RECORDS => tail.wrapping_add(small.wrapping_mul(16)),
        TAIL_PLUS_BYTES => tail.wrapping_add(small),
        TAIL_MINUS_BYTES => tail.wrapping_sub(small),
        _ => tail
            .wrapping_add(CAPACITY)
            .wrapping_add(small.wrapping_mul(16)),
    }
}

impl Rig<'_> {
    fn base_tail(&self) -> u64 {
        self.reader
            .tail()
            .unwrap_or_else(|| self.cells.start_head.get())
    }

    /// The sequence hostile headers and mirrors are placed relative to: the
    /// consumer's expectation, or the mirror when it has none or hides it.
    fn base_seq(&self) -> u64 {
        match self.reader.expected() {
            Expected::Seq(seq) => seq,
            Expected::Unset | Expected::Hidden => self.cells.next_seq.get(),
        }
    }

    fn publish(&mut self, kind: u8, flags: u8, len: u16, fill: u8) {
        let kind = if kind == 0xFF {
            KIND_PAD
        } else {
            u16::from(kind % 16)
        };
        let flags = if flags & 0x80 == 0 {
            0
        } else {
            u16::from(flags & 0x7F)
        };
        // Up to 32 bytes more than the producer accepts.
        let len = usize::from(len) % 1041;
        let mut scratch = [0u8; 1040];
        for (index, byte) in scratch.iter_mut().enumerate() {
            *byte = fill.wrapping_add(index as u8);
        }
        let payload = &scratch[..len];
        match self
            .producer
            .publish(&PlainTail(&self.cells.tail), kind, flags, payload)
        {
            Ok(seq) => {
                self.stats.published += 1;
                let record_len = (len as u32 + 16).next_multiple_of(16);
                let allowed = match self.limits.max_len(kind) {
                    Some(max) => record_len <= max,
                    None => false,
                };
                if !allowed || (self.mode == Mode::Inbound && flags != 0) {
                    self.model.clean = false;
                }
                if self.model.clean {
                    self.model.queue.push_back(Sent {
                        seq,
                        kind,
                        flags,
                        payload: payload.to_vec(),
                    });
                }
            }
            Err(ProducerError::Full) => self.stats.full += 1,
            Err(_) => {}
        }
    }

    fn mirror_tail(&mut self) {
        if let Some(tail) = self.reader.tail() {
            self.cells.tail.set(tail);
        }
    }

    fn hostile(&mut self) {
        self.model.clean = false;
        self.model.queue.clear();
    }

    fn write_header(&mut self, len: u32, kind: u16, flags: u16, seq_delta: u8, advance: u8) {
        self.hostile();
        let tail = self.base_tail();
        let seq = self
            .base_seq()
            .wrapping_add(i64::from(seq_delta as i8) as u64);
        let words = RecordHeader {
            len,
            kind,
            flags,
            seq,
        }
        .to_words();
        let index = ((tail & (CAPACITY - 1)) / 8) as usize;
        // The second word of a header at a misaligned tail may be out of
        // range; the writer refuses it, which is fine.
        let _ = self.raw.store_word(index, words[0]);
        let _ = self.raw.store_word(index + 1, words[1]);
        if advance & 1 != 0 {
            self.cells.head.set(tail.wrapping_add(u64::from(len)));
        }
    }

    fn glitch(&mut self, which: u8, after: u8, arg: u64) {
        self.hostile();
        let after = u32::from(after % 8);
        match which % 3 {
            GLITCH_DATA => self
                .probe
                .glitch
                .set(Some((after, if arg == 0 { 1 } else { arg }))),
            GLITCH_HEAD => self.cells.head.swap.set(Some((after, arg))),
            _ => self.cells.generation.swap.set(Some((after, arg % 4))),
        }
    }

    fn epoch(&mut self, how: u8, arg: u64) {
        match how % 5 {
            EPOCH_CUTOVER => {
                let cells = EpochCells {
                    start_head: &self.cells.start_head,
                    start_seq: &self.cells.start_seq,
                    generation: &self.cells.generation,
                };
                if self.producer.cutover(&cells, arg % 4).is_ok() {
                    // Records published before the cutover belong to no
                    // consumer of the new generation, and the producer
                    // forgot the tail a plain consumer mirrors.
                    self.model.queue.clear();
                    if matches!(self.reader, Reader::Plain(_)) {
                        self.model.clean = false;
                    }
                }
            }
            EPOCH_GENERATION => {
                self.hostile();
                self.cells.generation.set(arg % 4);
            }
            EPOCH_START_HEAD => {
                self.hostile();
                self.cells.start_head.set(arg);
            }
            EPOCH_START_SEQ => {
                self.hostile();
                self.cells.start_seq.set(arg);
            }
            _ => {
                self.hostile();
                self.cells.tail.set(arg);
            }
        }
    }

    fn start_at(&mut self, how: u8, arg: u64, seq: u64) {
        let tail = relative(how, arg, self.base_tail());
        if !matches!(self.reader, Reader::Plain(_)) {
            return;
        }
        self.hostile();
        let Reader::Plain(consumer) = &mut self.reader else {
            return;
        };
        let result = consumer.start_at(tail, seq);
        if tail.is_multiple_of(16) {
            assert_eq!(result, Ok(()));
            assert_eq!(consumer.tail(), tail);
            assert_eq!(consumer.expected_seq(), Some(seq));
            self.model.prev_head = tail;
            self.model.stash = false;
        } else {
            assert_eq!(result, Err(Fault::BadStart));
        }
    }

    fn poll(&mut self) {
        let cells = self.cells;
        let before = Before {
            tail: self.reader.tail(),
            expected: self.reader.expected(),
            head: cells.head.get(),
            next_seq: cells.next_seq.get(),
            generation: cells.generation.get(),
            start_head: cells.start_head.get(),
        };
        if cells.head.swap.get().is_some() || cells.generation.swap.get().is_some() {
            self.model.exact = false;
        }
        self.probe.loads.set(0);
        let event = self.reader.poll(&mut self.payload);
        let loads = self.probe.loads.get();
        self.probe.glitch.set(None);
        cells.head.swap.set(None);
        cells.generation.swap.set(None);

        self.stats.polls += 1;
        self.check_always(event, loads);
        if self.model.exact {
            if matches!(self.reader, Reader::Plain(_)) {
                self.check_plain(before, event, loads);
            } else {
                self.check_epoch(before, event, loads);
            }
        }
        if self.model.clean {
            self.check_clean(event);
        }
        match event {
            Event::Inactive => self.stats.inactive += 1,
            Event::Stale => self.stats.stale += 1,
            Event::Empty => self.stats.empties += 1,
            Event::Loss(loss) => match loss.cause {
                LossCause::SequenceGap => self.stats.gap_losses += 1,
                LossCause::Overrun => self.stats.overrun_losses += 1,
            },
            Event::Record(_) => self.stats.records += 1,
            Event::Fault(fault) => self.stats.faults[fault_index(fault)] += 1,
        }
        if before.expected == Expected::Unset {
            match event {
                Event::Loss(_) => self.stats.unset_losses += 1,
                Event::Record(_) => self.stats.seeded_records += 1,
                _ => {}
            }
        }
        // The park predicate reads cursors only.
        self.probe.loads.set(0);
        let idle = self.reader.is_idle();
        assert_eq!(self.probe.loads.get(), 0, "is_idle read ring data");
        // Without an expectation a loss or a stashed record is pending.
        if self.reader.expected() == Expected::Unset {
            assert!(!idle, "idle without an expectation");
        }
    }

    /// Holds for every poll, whatever the peer did.
    fn check_always(&mut self, event: Event, loads: u32) {
        assert!(!self.probe.out_of_range.get(), "load outside the data area");
        assert!(loads <= MAX_LOADS, "{loads} loads in one poll");
        assert_ne!(event, Event::Fault(Fault::Backing));
        if self.model.stale {
            assert_eq!(event, Event::Stale, "a stale consumer delivered again");
            assert_eq!(loads, 0);
        }
        match event {
            Event::Stale => self.model.stale = true,
            Event::Record(header) => {
                assert_ne!(header.kind, KIND_PAD);
                assert!(header.len >= 16 && header.len % 16 == 0);
                assert!(header.len <= self.limits.max_any());
                let max = self.limits.max_len(header.kind);
                assert!(max.is_some_and(|max| header.len <= max));
                assert_eq!(self.payload.len(), header.len as usize - 16);
                if self.mode == Mode::Inbound {
                    assert_eq!(header.flags, 0);
                }
            }
            Event::Loss(loss) if loss.cause == LossCause::Overrun => {
                assert_eq!(loss.lost, u64::MAX);
                assert_eq!(self.mode, Mode::Feed);
            }
            _ => {}
        }
        // Only an overrun takes the expectation away, and only on a feed
        // ring.
        if self.reader.expected() == Expected::Unset {
            assert_eq!(self.mode, Mode::Feed);
        }
    }

    /// Plain consumer, no cursor changed mid-poll: the first validation
    /// step is decided by `(head, tail, next_seq)` alone.
    fn check_plain(&mut self, before: Before, event: Event, loads: u32) {
        let Some(tail) = before.tail else {
            return;
        };
        // `None` is a consumer without an expectation, which is predicted
        // like any other state; a hidden one is not predicted at all.
        let expected = match before.expected {
            Expected::Hidden => return,
            Expected::Unset => None,
            Expected::Seq(seq) => Some(seq),
        };
        let now_tail = self.reader.tail().unwrap_or(0);
        let now_expected = self.reader.expected();
        if self.model.stash {
            self.model.stash = false;
            assert!(matches!(event, Event::Record(_)), "{event:?}");
            assert_eq!(loads, 0, "a stashed record was read again");
            return;
        }
        let head = before.head;
        if !head.is_multiple_of(16) || head < self.model.prev_head || head < tail {
            assert_eq!(event, Event::Fault(Fault::BadHead));
            assert_eq!(loads, 0);
            assert_eq!(now_tail, tail);
            assert_eq!(now_expected, before.expected);
            self.stats.zero_read_rejections += 1;
            return;
        }
        let avail = head - tail;
        if avail > CAPACITY {
            assert_eq!(loads, 0);
            match self.mode {
                Mode::Inbound => assert_eq!(event, Event::Fault(Fault::Overrun)),
                Mode::Feed => {
                    let loss = Loss {
                        cause: LossCause::Overrun,
                        lost: u64::MAX,
                    };
                    assert_eq!(event, Event::Loss(loss));
                    // The jump goes to the head this poll validated and
                    // takes nothing from the sequence mirror.
                    assert_eq!(now_tail, head);
                    assert_eq!(now_expected, Expected::Unset);
                    self.model.prev_head = head;
                }
            }
            self.stats.zero_read_rejections += 1;
            return;
        }
        self.model.prev_head = head;
        if avail == 0 {
            assert_eq!(loads, 0);
            // A counted loss needs an expectation to measure from.
            let (want, then) = match expected {
                None => (
                    Event::Loss(Loss {
                        cause: LossCause::Overrun,
                        lost: u64::MAX,
                    }),
                    Expected::Seq(before.next_seq),
                ),
                Some(expected) if before.next_seq > expected => (
                    Event::Loss(Loss {
                        cause: LossCause::SequenceGap,
                        lost: before.next_seq - expected,
                    }),
                    Expected::Seq(before.next_seq),
                ),
                _ => (Event::Empty, before.expected),
            };
            assert_eq!(event, want);
            assert_eq!(now_expected, then);
            assert_eq!(now_tail, tail);
            return;
        }
        assert!(loads >= 2, "committed bytes but no header snapshot");
        assert!(now_tail.is_multiple_of(16) && now_tail >= tail && now_tail <= head);
        match event {
            Event::Loss(loss) => {
                // The head did not move during the poll: no new overrun, but
                // without an expectation the second loss of the last one.
                let cause = match expected {
                    Some(_) => LossCause::SequenceGap,
                    None => LossCause::Overrun,
                };
                assert_eq!(loss.cause, cause);
                // A loss in front of a record leaves the record stashed and
                // the tail short of the head; a trailing one after a PAD
                // does not.
                self.model.stash = now_tail != head;
                if expected.is_none() && !self.model.stash {
                    assert_eq!(now_expected, Expected::Seq(before.next_seq));
                }
            }
            Event::Record(header) => {
                // Without an expectation a loss comes first.
                assert_eq!(Some(header.seq), expected);
                assert_eq!(now_expected, Expected::Seq(header.seq + 1));
            }
            Event::Fault(fault) => {
                assert_eq!(now_expected, before.expected);
                if expected.is_none() {
                    assert_ne!(fault, Fault::SeqRegressed, "a regression from nothing");
                }
            }
            // Only `PAD`s were consumed: no expectation is gained or lost.
            Event::Empty => {
                assert!(expected.is_some(), "empty with a loss pending");
                assert_eq!(now_expected, before.expected);
            }
            Event::Inactive | Event::Stale => {}
        }
    }

    /// Epoch consumer, no cursor changed mid-poll.
    fn check_epoch(&mut self, before: Before, event: Event, loads: u32) {
        if self.model.stale {
            return;
        }
        let current = before.generation == self.generation;
        if !self.model.active {
            if !current {
                assert_eq!(event, Event::Inactive);
                assert_eq!(loads, 0);
                self.stats.zero_read_rejections += 1;
                return;
            }
            if !before.start_head.is_multiple_of(16) {
                assert_eq!(event, Event::Fault(Fault::BadStart));
                assert_eq!(loads, 0);
                self.stats.zero_read_rejections += 1;
                return;
            }
            self.model.active = true;
        }
        if current {
            assert!(
                !matches!(event, Event::Inactive | Event::Stale),
                "{event:?}"
            );
        } else {
            // Whatever the copy looked like, it is not handed out.
            assert_eq!(event, Event::Stale);
        }
    }

    /// Honest producer, honest tail: nothing is lost unreported, nothing is
    /// altered, and the consumer never faults.
    fn check_clean(&mut self, event: Event) {
        match event {
            Event::Fault(fault) => panic!("fault {fault:?} against an honest producer"),
            Event::Loss(loss) if loss.cause == LossCause::Overrun => {
                panic!("overrun against a producer that honours the tail")
            }
            Event::Record(header) => {
                let Some(sent) = self.model.queue.pop_front() else {
                    panic!("record {header:?} was never published");
                };
                assert_eq!(
                    (header.seq, header.kind, header.flags),
                    (sent.seq, sent.kind, sent.flags)
                );
                let (body, padding) = self.payload.split_at(sent.payload.len());
                assert_eq!(body, &sent.payload[..]);
                assert!(padding.len() < 16 && padding.iter().all(|byte| *byte == 0));
                self.stats.clean_records += 1;
            }
            _ => {}
        }
    }
}

/// Runs one script. Panics if an invariant of the module docs is broken.
pub fn run(data: &[u8]) -> Stats {
    let mut input = Input::new(data);
    let (Some(setup), Some(generation)) = (input.u8(), input.u8()) else {
        return Stats::default();
    };
    let mode = if setup & SETUP_INBOUND == 0 {
        Mode::Feed
    } else {
        Mode::Inbound
    };
    let limits = match (setup >> SETUP_LIMIT_SHIFT) & 3 {
        0 => RingLimits::Uniform(UniformLimit(1024)),
        1 => RingLimits::Uniform(UniformLimit(64)),
        2 => RingLimits::Inject(InjectLimits::for_capacity(CAPACITY)),
        _ => RingLimits::Query(QueryRequestLimits::for_capacity(CAPACITY)),
    };
    let generation = u64::from(generation % 4);

    let (raw, data_reader) = heap_words(WORDS);
    let probe = Probe {
        inner: data_reader,
        loads: Cell::new(0),
        out_of_range: Cell::new(false),
        glitch: Cell::new(None),
    };
    let cells = Cells::default();
    let producer = Producer::new(
        raw.clone(),
        ProducerCells {
            head: &cells.head,
            next_seq: &cells.next_seq,
            dropped: &cells.dropped,
        },
        CAPACITY,
        PRODUCER_MAX_RECORD,
    )
    .expect("producer geometry");
    let consumer = Consumer::new(
        &probe,
        ConsumerCells {
            head: &cells.head,
            next_seq: &cells.next_seq,
        },
        limits,
        mode,
        CAPACITY,
    )
    .expect("consumer geometry");
    let reader = if setup & SETUP_EPOCH == 0 {
        Reader::Plain(consumer)
    } else {
        let epoch = EpochView {
            start_head: &cells.start_head,
            start_seq: &cells.start_seq,
            generation: &cells.generation,
        };
        match FeedConsumer::new(consumer, epoch, generation) {
            Some(consumer) => Reader::Epoch(consumer),
            None => {
                assert_eq!(generation, 0);
                return Stats::default();
            }
        }
    };
    let mut rig = Rig {
        probe: &probe,
        cells: &cells,
        raw,
        producer,
        reader,
        limits,
        mode,
        generation,
        model: Model {
            clean: true,
            exact: true,
            prev_head: 0,
            stash: false,
            active: false,
            stale: false,
            queue: VecDeque::new(),
        },
        payload: Vec::with_capacity(1024),
        stats: Stats::default(),
    };

    for _ in 0..MAX_OPS {
        if step(&mut rig, &mut input).is_none() {
            break;
        }
    }
    rig.stats
}

/// Takes one step of the script; `None` when the input is used up.
fn step(rig: &mut Rig<'_>, input: &mut Input<'_>) -> Option<()> {
    match input.u8()? % OPS {
        OP_PUBLISH | 1 => {
            let (kind, flags, len, fill) = (input.u8()?, input.u8()?, input.u16()?, input.u8()?);
            rig.publish(kind, flags, len, fill);
        }
        OP_MIRROR => rig.mirror_tail(),
        OP_POLL | 4 => rig.poll(),
        OP_POLL4 => {
            for _ in 0..4 {
                rig.poll();
            }
        }
        OP_HEAD => {
            let (how, arg) = (input.u8()?, input.u64()?);
            rig.hostile();
            rig.cells.head.set(relative(how, arg, rig.base_tail()));
        }
        OP_NEXT_SEQ => {
            let (how, arg) = (input.u8()?, input.u64()?);
            rig.hostile();
            let value = if how & 1 == 0 {
                arg
            } else {
                rig.base_seq().wrapping_add(arg & 0xFFFF)
            };
            rig.cells.next_seq.set(value);
        }
        OP_HEADER => {
            let (len, kind, flags) = (input.u32()?, input.u16()?, input.u16()?);
            let (seq_delta, advance) = (input.u8()?, input.u8()?);
            rig.write_header(len, kind, flags, seq_delta, advance);
        }
        OP_WORD => {
            let (index, value) = (input.u16()?, input.u64()?);
            rig.hostile();
            let _ = rig.raw.store_word(usize::from(index) % WORDS, value);
        }
        OP_GLITCH => {
            let (which, after, arg) = (input.u8()?, input.u8()?, input.u64()?);
            rig.glitch(which, after, arg);
        }
        OP_EPOCH => {
            let (how, arg) = (input.u8()?, input.u64()?);
            rig.epoch(how, arg);
        }
        _ => {
            let (how, arg, seq) = (input.u8()?, input.u64()?, input.u64()?);
            rig.start_at(how, arg, seq);
        }
    }
    Some(())
}

/// Builds a script in the encoding [`run`] reads.
pub struct Script(Vec<u8>);

impl Script {
    /// `setup` is a combination of the `SETUP_*` values; `generation` is
    /// the generation an epoch consumer is bound to.
    pub fn new(setup: u8, generation: u8) -> Self {
        Self(vec![setup, generation])
    }

    fn push(mut self, op: u8, args: &[&[u8]]) -> Self {
        self.0.push(op);
        for arg in args {
            self.0.extend_from_slice(arg);
        }
        self
    }

    /// Publishes through the real producer. `kind` 0xFF asks for `PAD`,
    /// which it refuses; `flags` are taken only with bit 7 set.
    pub fn publish(self, kind: u8, flags: u8, len: u16, fill: u8) -> Self {
        self.push(OP_PUBLISH, &[&[kind, flags], &len.to_le_bytes(), &[fill]])
    }

    pub fn mirror_tail(self) -> Self {
        self.push(OP_MIRROR, &[])
    }

    pub fn poll(self) -> Self {
        self.push(OP_POLL, &[])
    }

    pub fn poll4(self) -> Self {
        self.push(OP_POLL4, &[])
    }

    pub fn head(self, how: u8, arg: u64) -> Self {
        self.push(OP_HEAD, &[&[how], &arg.to_le_bytes()])
    }

    pub fn next_seq(self, value: u64) -> Self {
        self.push(OP_NEXT_SEQ, &[&[0], &value.to_le_bytes()])
    }

    /// Stores a record header at the consumer's tail. `seq_delta` is added
    /// (as `i8`) to the sequence the consumer expects; `advance` also moves
    /// the head to the end of the record.
    pub fn header(self, len: u32, kind: u16, flags: u16, seq_delta: i8, advance: bool) -> Self {
        self.push(
            OP_HEADER,
            &[
                &len.to_le_bytes(),
                &kind.to_le_bytes(),
                &flags.to_le_bytes(),
                &[seq_delta as u8, u8::from(advance)],
            ],
        )
    }

    pub fn word(self, index: u16, value: u64) -> Self {
        self.push(OP_WORD, &[&index.to_le_bytes(), &value.to_le_bytes()])
    }

    pub fn glitch(self, which: u8, after: u8, arg: u64) -> Self {
        self.push(OP_GLITCH, &[&[which, after], &arg.to_le_bytes()])
    }

    pub fn epoch(self, how: u8, arg: u64) -> Self {
        self.push(OP_EPOCH, &[&[how], &arg.to_le_bytes()])
    }

    pub fn start_at(self, how: u8, arg: u64, seq: u64) -> Self {
        self.push(OP_START, &[&[how], &arg.to_le_bytes(), &seq.to_le_bytes()])
    }

    pub fn build(self) -> Vec<u8> {
        self.0
    }
}

/// A seed input and what a run of it must show.
pub struct Seed {
    pub name: &'static str,
    pub input: Vec<u8>,
    pub check: fn(&Stats),
}

fn seed(name: &'static str, script: Script, check: fn(&Stats)) -> Seed {
    Seed {
        name,
        input: script.build(),
        check,
    }
}

/// Structured seeds: one per path of the consumer's validation.
pub fn seeds() -> Vec<Seed> {
    const INJECT: u8 = SETUP_INBOUND | (2 << SETUP_LIMIT_SHIFT);
    const QUERY: u8 = SETUP_INBOUND | (3 << SETUP_LIMIT_SHIFT);
    const SMALL: u8 = 1 << SETUP_LIMIT_SHIFT;
    vec![
        seed(
            "honest_wrap_and_pad",
            Script::new(0, 0)
                .publish(1, 0, 100, 1)
                .publish(2, 0x83, 1008, 2)
                .publish(2, 0, 1008, 3)
                .publish(2, 0, 1008, 4)
                .poll4()
                .mirror_tail()
                .publish(3, 0, 1008, 5)
                .poll()
                .poll(),
            |stats| {
                assert_eq!((stats.records, stats.clean_records), (5, 5));
                assert_eq!((stats.faults(), stats.empties), (0, 1));
            },
        ),
        seed(
            "honest_small_records",
            Script::new(0, 0)
                .publish(1, 0, 0, 0)
                .publish(1, 0, 1, 9)
                .publish(1, 0, 8, 9)
                .publish(1, 0, 9, 9)
                .publish(0xFF, 0, 8, 9)
                .publish(1, 0, 1030, 9)
                .poll4()
                .poll(),
            |stats| {
                assert_eq!((stats.published, stats.clean_records), (4, 4));
                assert_eq!(stats.faults(), 0);
            },
        ),
        seed(
            "full_then_trailing_gap",
            Script::new(0, 0)
                .publish(1, 0, 1008, 1)
                .publish(1, 0, 1008, 2)
                .publish(1, 0, 1008, 3)
                .publish(1, 0, 1008, 4)
                .publish(1, 0, 1008, 5)
                .poll4()
                .poll()
                .poll(),
            |stats| {
                assert_eq!((stats.full, stats.clean_records), (1, 4));
                assert_eq!((stats.gap_losses, stats.empties), (1, 1));
            },
        ),
        seed(
            "inject_ring_kinds",
            Script::new(INJECT, 0)
                .publish(1, 0, 200, 1)
                .publish(1, 0, 40, 2)
                .poll4()
                .publish(2, 0, 8, 3)
                .poll(),
            |stats| {
                assert_eq!(stats.clean_records, 2);
                assert_eq!(stats.fault(Fault::UnknownKind), 1);
            },
        ),
        seed(
            "query_ring_kinds",
            Script::new(QUERY, 0)
                .publish(1, 0, 136, 1)
                .publish(2, 0, 16, 2)
                .poll4()
                .publish(4, 0, 8, 3)
                .poll(),
            |stats| {
                assert_eq!(stats.clean_records, 2);
                assert_eq!(stats.fault(Fault::UnknownKind), 1);
            },
        ),
        seed(
            "inbound_flags",
            Script::new(SETUP_INBOUND, 0)
                .header(32, 1, 1, 0, true)
                .poll(),
            |stats| assert_eq!(stats.fault(Fault::BadFlags), 1),
        ),
        seed(
            "record_above_kind_limit",
            Script::new(SMALL, 0)
                .publish(1, 0, 48, 1)
                .poll()
                .publish(1, 0, 49, 1)
                .poll(),
            |stats| {
                assert_eq!(stats.records, 1);
                assert_eq!(stats.fault(Fault::BadLength), 1);
            },
        ),
        seed(
            "head_misaligned",
            Script::new(0, 0).head(TAIL_PLUS_BYTES, 8).poll(),
            |stats| {
                assert_eq!(stats.fault(Fault::BadHead), 1);
                assert_eq!(stats.zero_read_rejections, 1);
            },
        ),
        seed(
            "head_behind_tail",
            Script::new(0, 0)
                .publish(1, 0, 40, 1)
                .poll()
                .head(ABSOLUTE, 0)
                .poll()
                .head(TAIL_MINUS_BYTES, 16)
                .poll(),
            |stats| {
                assert_eq!(stats.records, 1);
                assert_eq!(stats.fault(Fault::BadHead), 2);
                assert_eq!(stats.zero_read_rejections, 2);
            },
        ),
        seed(
            "head_regressed",
            Script::new(0, 0)
                .header(32, 1, 0, 0, false)
                .head(TAIL_PLUS_RECORDS, 4)
                .poll()
                .head(TAIL_PLUS_RECORDS, 1)
                .poll(),
            |stats| {
                assert_eq!(stats.records, 1);
                assert_eq!(stats.fault(Fault::BadHead), 1);
            },
        ),
        seed(
            "overrun_feed_resyncs",
            Script::new(0, 0)
                .head(TAIL_PLUS_CAPACITY, 1)
                .next_seq(77)
                .poll()
                .poll()
                .poll(),
            |stats| {
                assert_eq!((stats.overrun_losses, stats.empties), (2, 1));
                assert_eq!(stats.zero_read_rejections, 1);
                assert_eq!((stats.unset_losses, stats.gap_losses), (1, 0));
            },
        ),
        seed(
            // The first record after the jump sets the expectation, though
            // its sequence is 20 below the mirror; the mirror is a trailing
            // gap again only after that.
            "overrun_then_record_seeds",
            Script::new(0, 0)
                .head(TAIL_PLUS_CAPACITY, 1)
                .next_seq(77)
                .poll()
                .header(32, 1, 0, -20, true)
                .poll()
                .poll()
                .poll()
                .poll(),
            |stats| {
                assert_eq!((stats.overrun_losses, stats.seeded_records), (2, 1));
                assert_eq!((stats.records, stats.gap_losses), (1, 1));
                assert_eq!((stats.empties, stats.faults()), (1, 0));
            },
        ),
        seed(
            // A `PAD` sets nothing; the empty ring behind it takes the
            // mirror, and what the mirror gains afterwards is a counted gap.
            "overrun_then_pad_only",
            Script::new(0, 0)
                .head(ABSOLUTE, CAPACITY + 4064)
                .poll()
                .header(32, KIND_PAD, 0, 0, true)
                .poll()
                .next_seq(9)
                .poll()
                .header(32, 1, 0, 0, true)
                .poll()
                .poll(),
            |stats| {
                assert_eq!((stats.overrun_losses, stats.unset_losses), (2, 1));
                assert_eq!((stats.seeded_records, stats.records), (0, 1));
                assert_eq!((stats.gap_losses, stats.faults()), (1, 0));
                assert_eq!(stats.empties, 1);
            },
        ),
        seed(
            "overrun_then_sequence_overflow",
            Script::new(0, 0)
                .head(TAIL_PLUS_CAPACITY, 1)
                .next_seq(u64::MAX)
                .poll()
                .header(32, 1, 0, 0, true)
                .poll(),
            |stats| {
                assert_eq!(stats.overrun_losses, 1);
                assert_eq!((stats.fault(Fault::SeqOverflow), stats.records), (1, 0));
            },
        ),
        seed(
            "overrun_inbound_faults",
            Script::new(SETUP_INBOUND, 0)
                .head(TAIL_PLUS_CAPACITY, 1)
                .poll(),
            |stats| {
                assert_eq!(stats.fault(Fault::Overrun), 1);
                assert_eq!(stats.zero_read_rejections, 1);
            },
        ),
        seed(
            "gap_then_stashed_record",
            Script::new(0, 0).header(48, 1, 0, 3, true).poll().poll(),
            |stats| assert_eq!((stats.gap_losses, stats.records), (1, 1)),
        ),
        seed(
            "header_changed_during_copy",
            Script::new(0, 0)
                .header(32, 1, 0, 0, true)
                .glitch(GLITCH_DATA, 2, 1 << 40)
                .poll(),
            |stats| assert_eq!(stats.fault(Fault::HeaderChanged), 1),
        ),
        seed(
            "payload_changed_during_copy",
            Script::new(0, 0)
                .header(48, 1, 0, 0, true)
                .glitch(GLITCH_DATA, 4, u64::MAX)
                .poll(),
            |stats| assert_eq!((stats.records, stats.faults()), (1, 0)),
        ),
        seed(
            "length_misaligned",
            Script::new(0, 0)
                .header(24, 1, 0, 0, false)
                .head(TAIL_PLUS_RECORDS, 2)
                .poll(),
            |stats| assert_eq!(stats.fault(Fault::BadLength), 1),
        ),
        seed(
            "length_beyond_committed",
            Script::new(0, 0)
                .header(0x0001_0000, 1, 0, 0, false)
                .head(TAIL_PLUS_RECORDS, 2)
                .poll(),
            |stats| assert_eq!(stats.fault(Fault::BadLength), 1),
        ),
        seed(
            "length_across_the_end",
            Script::new(0, 0)
                .start_at(ABSOLUTE, 4064, 0)
                .header(64, 1, 0, 0, true)
                .poll(),
            |stats| assert_eq!(stats.fault(Fault::BadLength), 1),
        ),
        seed(
            "pad_at_offset_zero",
            Script::new(0, 0).header(16, KIND_PAD, 0, 0, true).poll(),
            |stats| assert_eq!(stats.fault(Fault::BadPad), 1),
        ),
        seed(
            "pad_short_of_the_end",
            Script::new(0, 0)
                .start_at(ABSOLUTE, 4032, 0)
                .header(32, KIND_PAD, 0, 0, true)
                .poll(),
            |stats| assert_eq!(stats.fault(Fault::BadPad), 1),
        ),
        seed(
            "crafted_pad_then_record",
            Script::new(0, 0)
                .start_at(ABSOLUTE, 4064, 5)
                .header(32, KIND_PAD, 0, -5, true)
                .poll()
                .header(32, 9, 4, 0, true)
                .poll(),
            |stats| assert_eq!((stats.empties, stats.records), (1, 1)),
        ),
        seed(
            "sequence_regressed",
            Script::new(0, 0)
                .header(32, 1, 0, 0, true)
                .poll()
                .header(32, 1, 0, -1, true)
                .poll(),
            |stats| {
                assert_eq!(stats.records, 1);
                assert_eq!(stats.fault(Fault::SeqRegressed), 1);
            },
        ),
        seed(
            "sequence_overflow",
            Script::new(0, 0)
                .start_at(ABSOLUTE, 0, u64::MAX)
                .header(32, 1, 0, 0, true)
                .poll(),
            |stats| assert_eq!(stats.fault(Fault::SeqOverflow), 1),
        ),
        seed(
            "start_misaligned",
            Script::new(0, 0).start_at(ABSOLUTE, 24, 0).poll(),
            |stats| assert_eq!(stats.empties, 1),
        ),
        seed(
            "head_moves_while_empty",
            Script::new(0, 0).glitch(GLITCH_HEAD, 1, 16).poll(),
            |stats| assert_eq!(stats.fault(Fault::BadLength), 1),
        ),
        seed(
            "lapped_during_validation",
            Script::new(0, 0)
                .header(24, 1, 0, 0, false)
                .head(TAIL_PLUS_RECORDS, 2)
                .glitch(GLITCH_HEAD, 1, CAPACITY + 32)
                .poll(),
            |stats| assert_eq!(stats.overrun_losses, 1),
        ),
        seed(
            "raw_words",
            Script::new(0, 0)
                .word(0, 0x0001_0000_0020)
                .word(1, 0)
                .word(511, u64::MAX)
                .head(TAIL_PLUS_RECORDS, 2)
                .poll(),
            |stats| assert_eq!(stats.records, 1),
        ),
        seed(
            "epoch_inactive_active_stale",
            Script::new(SETUP_EPOCH, 1)
                .poll()
                .publish(1, 0, 40, 1)
                .epoch(EPOCH_CUTOVER, 1)
                .poll()
                .publish(1, 0, 40, 2)
                .publish(2, 0, 24, 3)
                .poll4()
                .mirror_tail()
                .epoch(EPOCH_CUTOVER, 2)
                .publish(1, 0, 40, 4)
                .poll()
                .poll(),
            |stats| {
                assert_eq!((stats.inactive, stats.clean_records), (1, 2));
                assert_eq!((stats.stale, stats.faults()), (2, 0));
                assert_eq!(stats.zero_read_rejections, 1);
            },
        ),
        seed(
            "epoch_other_generation",
            Script::new(SETUP_EPOCH, 2)
                .epoch(EPOCH_CUTOVER, 1)
                .publish(1, 0, 40, 1)
                .poll()
                .poll(),
            |stats| assert_eq!((stats.inactive, stats.zero_read_rejections), (2, 2)),
        ),
        seed(
            "epoch_start_misaligned",
            Script::new(SETUP_EPOCH, 1)
                .epoch(EPOCH_GENERATION, 1)
                .epoch(EPOCH_START_HEAD, 8)
                .poll(),
            |stats| {
                assert_eq!(stats.fault(Fault::BadStart), 1);
                assert_eq!(stats.zero_read_rejections, 1);
            },
        ),
        seed(
            "epoch_hostile_start",
            Script::new(SETUP_EPOCH, 3)
                .epoch(EPOCH_START_HEAD, 4096 + 64)
                .epoch(EPOCH_START_SEQ, 40)
                .epoch(EPOCH_GENERATION, 3)
                // An epoch consumer's expectation is private until it is
                // active: the sequence is given relative to the mirror (0).
                .header(32, 1, 0, 40, true)
                .poll()
                .poll(),
            |stats| assert_eq!((stats.records, stats.empties), (1, 1)),
        ),
        seed(
            "epoch_switched_during_poll",
            Script::new(SETUP_EPOCH, 1)
                .epoch(EPOCH_CUTOVER, 1)
                .publish(1, 0, 40, 1)
                .glitch(GLITCH_GENERATION, 2, 2)
                .poll()
                .poll(),
            |stats| assert_eq!((stats.stale, stats.records), (2, 0)),
        ),
        seed(
            "epoch_generation_zero",
            Script::new(SETUP_EPOCH, 0).poll(),
            |stats| assert_eq!(stats.polls, 0),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use {super::*, crate::input::XorShift};

    #[test]
    fn seeds_reach_their_paths() {
        for seed in seeds() {
            let stats = run(&seed.input);
            let checked = std::panic::catch_unwind(|| (seed.check)(&stats));
            assert!(checked.is_ok(), "seed {}: {stats:?}", seed.name);
        }
    }

    #[test]
    fn seeds_cover_every_fault_but_backing() {
        let mut total = [0u32; FAULTS];
        for seed in seeds() {
            let stats = run(&seed.input);
            for (sum, count) in total.iter_mut().zip(stats.faults) {
                *sum += count;
            }
        }
        assert_eq!(total[fault_index(Fault::Backing)], 0);
        let missing: Vec<usize> = (0..FAULTS - 1).filter(|index| total[*index] == 0).collect();
        assert!(missing.is_empty(), "faults never reached: {missing:?}");
    }

    #[test]
    fn short_inputs_do_nothing() {
        assert_eq!(run(&[]).polls, 0);
        assert_eq!(run(&[0]).polls, 0);
        assert_eq!(run(&[0, 0]).polls, 0);
        // A step whose arguments are cut off ends the script.
        assert_eq!(run(&[0, 0, OP_HEAD, 1]).polls, 0);
        assert_eq!(run(&[0, 0, OP_POLL]).polls, 1);
    }

    #[test]
    fn script_length_is_bounded() {
        let mut input = vec![0, 0];
        input.resize(2 + 1000, OP_POLL4);
        assert_eq!(run(&input).polls as usize, 4 * MAX_OPS);
    }

    #[test]
    fn every_setup_runs_every_seed_body() {
        // The same steps under every mode, limit and consumer type.
        for seed in seeds() {
            for setup in 0..16u8 {
                for generation in 0..4u8 {
                    let mut input = seed.input.clone();
                    input[0] = setup;
                    input[1] = generation;
                    run(&input);
                }
            }
        }
    }

    #[test]
    fn mutated_seeds_keep_the_invariants() {
        let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
        for seed in seeds() {
            for _ in 0..3000 {
                run(&rng.mutated(&seed.input));
            }
        }
    }

    #[test]
    fn spliced_seeds_keep_the_invariants() {
        let seeds = seeds();
        let mut rng = XorShift(0xD1B5_4A32_D192_ED03);
        for _ in 0..20_000 {
            let first = &seeds[(rng.next_u64() % seeds.len() as u64) as usize].input;
            let second = &seeds[(rng.next_u64() % seeds.len() as u64) as usize].input;
            let mut input = first.clone();
            input.extend_from_slice(&second[2..]);
            run(&rng.mutated(&input));
        }
    }

    #[test]
    fn random_scripts_keep_the_invariants() {
        let mut rng = XorShift(0x2545_F491_4F6C_DD1D);
        let mut input = [0u8; 256];
        for _ in 0..20_000 {
            for chunk in input.chunks_mut(8) {
                chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
            }
            let len = (rng.next_u64() % 257) as usize;
            run(&input[..len]);
        }
    }
}
