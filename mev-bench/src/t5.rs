//! T5 at ring level: throughput of one mev-api ring against `shaq::spsc`
//! with a synthetic fixed-size 256-byte record: the same 256 bytes in the
//! queue, the same checks on the consuming side and the same copies.
//!
//! The 256 bytes are, on both sides, the ring's `RecordHeader` (`len` u32 at
//! byte 0, `kind` u16 at 4, `flags` u16 at 6, `seq` u64 at 8) followed by 240
//! data bytes.
//!
//! Per record, on both sides, in every mode:
//!
//! | step | mev-api ring | shaq spsc |
//! |---|---|---|
//! | credit, before staging | `has_room` (cached tail, refreshed when it does not fit), waited for while full | private count of free slots, refilled from `capacity() - len()` when it reaches 0, waited for while full |
//! | 16 header bytes | written by the ring at commit | written by the bench into the private item |
//! | copy into shared memory | one `offer`, `append` of 240 bytes into the ring words, `commit`: header, then head store | one write of 256 bytes into the slot, then write-index store |
//! | wake check | `wake_after_publish` (consumer never parks) | shaq's own unconditional waiter check |
//! | copy out of shared memory | `poll`: 256 bytes into private scratch | 256 bytes into a private array |
//! | consume | header fields, sequence, all 240 data bytes compared, checksum | the same |
//! | retire | tail mirror per record | read-index store per record |
//!
//! Nothing is batched on either side. A full queue is waited for before the
//! record is staged, so each offered record is moved into the queue by
//! exactly one call; if that call still finds the queue full the record is
//! counted as dropped and the row is invalid.
//!
//! `MEV_BENCH_T5_WORK` selects the per-record code ([`Work`]):
//!
//! - `direct` (the default when unset): the primary optimized measurement.
//!   mev appends the 240 input bytes once, straight into the ring words;
//!   shaq patches the two sequence fields of a persistent preformatted item
//!   and copies it once into the reserved slot through the non-inlined
//!   `mev_bench_t5_shaq_slot_copy`. Both consumers copy once into private
//!   memory (shaq: one reserved slot, through the non-inlined
//!   `mev_bench_t5_shaq_read_copy`, retired before the copy is checked).
//! - `historical`: the post-cursor control. mev stages the 240 input bytes
//!   into a private array and appends that array; shaq runs the WP1 code (a
//!   fresh zeroed item per record, `try_write` by value, `try_read` and
//!   `black_box` by value). The WP1 mev code (scratch zero-fill and staging
//!   inside the reservation) no longer exists; only the baseline binary
//!   runs it.
//! - `matched-staged`: the equal-transport-copy control. mev stages as in
//!   `historical`; shaq stages into a persistent private item and transfers
//!   it in and out as in `direct`.

use {
    crate::{
        Options,
        cpu::{self, Plan},
        floor::{self, T5Backing},
        perfctl::{self, Bracket, PerfControl},
        rig::{GENERATION, Rig, announce_ready},
        stats::now_ns,
    },
    mev_api::{
        epoch::FeedPoll,
        park::{DeferredWake, TokenBucket, wake_after_publish},
        ring::ProducerError,
        shm::PublishError,
    },
    serde_json::{Value, json},
    std::{
        fs::File,
        hint::{black_box, spin_loop},
        mem::MaybeUninit,
        num::NonZeroUsize,
        os::fd::FromRawFd,
        sync::{
            Barrier,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        thread,
    },
};

pub const RECORD_BYTES: u32 = 256;
const HEADER_BYTES: usize = 16;
const DATA_BYTES: usize = 240;
const KIND: u16 = 1;
const FLAGS: u16 = 0;
type Item = [u8; RECORD_BYTES as usize];
type Data = [u8; DATA_BYTES];

/// Environment variable that selects the per-record work of both queues.
pub const ENV_WORK: &str = "MEV_BENCH_T5_WORK";

/// The per-record code of both queues in t5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Work {
    /// The primary optimized measurement, and the default. mev: the 240
    /// input bytes appended once, straight into the reservation's ring
    /// words; the ring writes the 16 header bytes at commit. shaq: a
    /// persistent private item preformatted once, only its two sequence
    /// fields patched per record, copied once into the reserved slot and
    /// once out of it.
    Direct,
    /// Post-cursor control. mev: the 240 input bytes staged into a private
    /// array, then appended (the scratch zero-fill of WP1 no longer exists).
    /// shaq: the WP1 code, a fresh zeroed item per record, `try_write` by
    /// value, `black_box` of the item read by value.
    Historical,
    /// Equal-transport-copy control. mev: staged as in `Historical`. shaq:
    /// one private stage into a persistent item, one copy into the reserved
    /// slot, one copy out of a reserved slot into a persistent private
    /// array, the slot retired before the copy is checked.
    MatchedStaged,
}

impl Work {
    /// Unset means `direct`; any value other than the three names is an
    /// error.
    pub fn from_env() -> Result<Self, String> {
        match std::env::var(ENV_WORK) {
            Err(std::env::VarError::NotPresent) => Ok(Self::Direct),
            Ok(value) if value == "direct" => Ok(Self::Direct),
            Ok(value) if value == "historical" => Ok(Self::Historical),
            Ok(value) if value == "matched-staged" => Ok(Self::MatchedStaged),
            Ok(value) => Err(format!(
                "{ENV_WORK}={value:?}: expected direct, historical or matched-staged"
            )),
            Err(error) => Err(format!("{ENV_WORK}: {error}")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Historical => "historical",
            Self::MatchedStaged => "matched-staged",
        }
    }

    /// The shaq shape constant of [`run_shaq`].
    const fn shape(self) -> u8 {
        match self {
            Self::Direct => SHAQ_DIRECT,
            Self::Historical => SHAQ_HISTORICAL,
            Self::MatchedStaged => SHAQ_MATCHED,
        }
    }
}

/// `run_shaq` shapes.
const SHAQ_HISTORICAL: u8 = 0;
const SHAQ_MATCHED: u8 = 1;
const SHAQ_DIRECT: u8 = 2;

fn work_of_shape(shape: u8) -> Work {
    match shape {
        SHAQ_DIRECT => Work::Direct,
        SHAQ_MATCHED => Work::MatchedStaged,
        _ => Work::Historical,
    }
}

/// The matched-staged shaq producer's only copy into the queue: the private
/// item into the slot `WriteBatch::try_as_mut` reserved, as one 256-byte
/// copy. Not inlined, so the copy is one call in the disassembly.
#[inline(never)]
#[unsafe(no_mangle)]
pub fn mev_bench_t5_shaq_slot_copy(slot: &mut MaybeUninit<Item>, item: &Item) {
    // SAFETY: `slot` is a valid, exclusive and aligned place for one `Item`
    // and `item` is one initialised `Item`; the two cannot overlap because
    // one is borrowed mutably and the other shared.
    unsafe { core::ptr::copy_nonoverlapping(item, slot.as_mut_ptr(), 1) };
}

/// The matched-staged shaq consumer's only copy out of the queue: the
/// reserved, published slot into the consumer's persistent private array, as
/// one 256-byte copy. Not inlined, so the copy is one call in the
/// disassembly. It only reads `slot`, which `ReadBatch::get` lent for the
/// life of the reservation.
#[inline(never)]
#[unsafe(no_mangle)]
pub fn mev_bench_t5_shaq_read_copy(private: &mut Item, slot: &Item) {
    // SAFETY: both are valid, aligned `Item`s; one is borrowed mutably and
    // the other shared, so they cannot overlap.
    unsafe { core::ptr::copy_nonoverlapping(slot, private, 1) };
}

/// The matched-staged and direct shaq producers' write: what `try_write`
/// does, with the item copied by one call. Synchronise (`write_batch`),
/// reserve (`try_as_mut`), copy into the slot, then on drop the Release
/// store of the write index and the unconditional waiter check.
#[inline(always)]
fn shaq_slot_write(producer: &mut shaq::spsc::Producer<Item>, item: &Item, side: &mut Side) {
    let mut batch = producer.write_batch();
    // SAFETY: a returned slot is fully initialised by the copy below before
    // the batch is dropped, and the copy cannot unwind.
    match unsafe { batch.try_as_mut() } {
        Some(slot) => {
            mev_bench_t5_shaq_slot_copy(slot, item);
            side.accepted += 1;
        }
        None => side.dropped += 1,
    }
    drop(batch);
}

/// Header fields of a shaq item, decoded from its first 16 bytes; matched
/// and direct modes only (the historical arm keeps its WP1 text). Same
/// decoding.
#[inline(always)]
fn shaq_header(head: &[u8]) -> Header {
    let word = |at: usize| -> [u8; 8] {
        head.get(at..at + 8)
            .and_then(|bytes| bytes.try_into().ok())
            .unwrap_or([0xFF; 8])
    };
    let first = word(0);
    Header {
        len: u32::from_le_bytes([first[0], first[1], first[2], first[3]]),
        kind: u16::from_le_bytes([first[4], first[5]]),
        flags: u16::from_le_bytes([first[6], first[7]]),
        seq: u64::from_le_bytes(word(8)),
    }
}

fn input() -> Data {
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    core::array::from_fn(|_| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as u8
    })
}

/// Reads every data byte.
#[inline(always)]
fn checksum(data: &[u8]) -> u64 {
    let (words, rest) = data.as_chunks::<8>();
    let mut sum = 0u64;
    for word in words {
        sum = sum.rotate_left(5) ^ u64::from_le_bytes(*word);
    }
    for byte in rest {
        sum = sum.wrapping_add(u64::from(*byte));
    }
    sum
}

/// The four header fields of a record, however the side obtained them.
#[derive(Clone, Copy)]
struct Header {
    len: u32,
    kind: u16,
    flags: u16,
    seq: u64,
}

/// The consuming side of both queues: checks the header, that the data is
/// the 240 bytes the producer staged for this sequence (the sequence in the
/// first eight, the reference input in the rest) and reads all of them into
/// the checksum. Returns whether the record is the expected one and its
/// checksum.
#[inline(always)]
fn consume(header: Header, data: &[u8], expect: u64, reference: &Data) -> (bool, u64) {
    let body = match (
        data.split_first_chunk::<8>(),
        reference.split_first_chunk::<8>(),
    ) {
        (Some((seq, rest)), Some((_, reference_rest))) => {
            data.len() == DATA_BYTES && u64::from_le_bytes(*seq) == expect && rest == reference_rest
        }
        _ => false,
    };
    let ok = body
        && header.len == RECORD_BYTES
        && header.kind == KIND
        && header.flags == FLAGS
        && header.seq == expect;
    (ok, checksum(data))
}

#[derive(Clone, Copy, Debug, Default)]
struct Side {
    offered: u64,
    accepted: u64,
    /// Offers that found the queue full although credit had been seen.
    dropped: u64,
    full_waits: u64,
    consumed: u64,
    corrupt: u64,
    /// Records the consumer was told it lost (mev ring only).
    lost: u64,
    checksum: u64,
    producer_ns: u64,
    end_to_end_ns: u64,
}

impl Side {
    fn json(&self, order: &str) -> Value {
        let secs = self.end_to_end_ns as f64 / 1e9;
        json!({
            "ran": order,
            "offered": self.offered,
            "accepted": self.accepted,
            "dropped_unexpected_full": self.dropped,
            "consumed": self.consumed,
            "corrupt": self.corrupt,
            "lost_reported_to_consumer": self.lost,
            "full_queue_waits": self.full_waits,
            "checksum": self.checksum,
            "producer_elapsed_s": self.producer_ns as f64 / 1e9,
            "elapsed_s": secs,
            "records_per_s": self.consumed as f64 / secs,
            "bytes_per_s": self.consumed as f64 * f64::from(RECORD_BYTES) / secs,
        })
    }

    fn rate(&self) -> f64 {
        self.consumed as f64 / (self.end_to_end_ns as f64 / 1e9)
    }
}

struct Start {
    barrier: Barrier,
    failed: AtomicBool,
    /// `u64::MAX` until the producer has finished; then the number of
    /// records it got into the queue. Read by the consumer only when it
    /// finds the queue empty.
    finished: AtomicU64,
}

impl Start {
    fn new() -> Self {
        Self {
            barrier: Barrier::new(2),
            failed: AtomicBool::new(false),
            finished: AtomicU64::new(u64::MAX),
        }
    }
}

/// What a consumer thread returns.
struct Taken {
    consumed: u64,
    corrupt: u64,
    lost: u64,
    sum: u64,
    end_ns: u64,
}

fn merge(mut side: Side, taken: Taken) -> Side {
    side.consumed = taken.consumed;
    side.corrupt = taken.corrupt;
    side.lost = taken.lost;
    side.checksum = taken.sum;
    // `end_to_end_ns` holds the producer's start until here.
    side.end_to_end_ns = taken.end_ns.saturating_sub(side.end_to_end_ns);
    side
}

/// `floors` (memcpy floors enabled) first-touches V from the producer CPU
/// (set-up only) and adds V's NUMA residency to the region report, sampled
/// after the run while V is still mapped. `perf` brackets the real loops
/// with the external counter control.
///
/// `STAGED` (the historical and matched-staged controls) copies the 240
/// input bytes into a private array before appending that array; otherwise
/// (`direct`) the input bytes are appended straight into the ring.
fn run_mev<const STAGED: bool>(
    plan: &Plan,
    ring_bytes: u64,
    records: u64,
    floors: bool,
    perf: Option<&PerfControl>,
) -> Result<(Side, Value), String> {
    let rig = floor::pinned_setup(floors, plan.producers[0], || Rig::new(1, ring_bytes))?;
    announce_ready(&rig)?;
    let start = Start::new();
    let deferred = DeferredWake::new();
    let bracket = Bracket::new(perf, 2);
    let (rig_ref, start, deferred, bracket) = (&rig, &start, &deferred, &bracket);
    let outcome = thread::scope(|scope| {
        let consumer = scope.spawn(move || -> Result<Taken, String> {
            let pinned = cpu::pin(plan.consumer);
            let ring = rig_ref.runner.take_ring(0).map_err(|e| format!("{e:?}"));
            if pinned.is_err() || ring.is_err() {
                start.failed.store(true, Ordering::SeqCst);
            }
            if !bracket.pass(start.barrier.wait()) {
                start.failed.store(true, Ordering::SeqCst);
            }
            pinned?;
            let mut ring = ring?;
            let reference = input();
            let (mut consumed, mut corrupt, mut lost, mut sum) = (0u64, 0u64, 0u64, 0u64);
            let mut expect = 0u64;
            while consumed < records {
                if start.failed.load(Ordering::Relaxed) {
                    return Err("aborted".into());
                }
                match ring.poll() {
                    Ok(FeedPoll::Record(view)) => {
                        let header = view.header();
                        let header = Header {
                            len: header.len,
                            kind: header.kind,
                            flags: header.flags,
                            seq: header.seq,
                        };
                        let (ok, record_sum) = consume(header, view.payload(), expect, &reference);
                        corrupt += u64::from(!ok);
                        expect = header.seq.wrapping_add(1);
                        sum = black_box(sum.wrapping_add(record_sum));
                        consumed += 1;
                        ring.mirror_tail();
                    }
                    Ok(FeedPoll::Loss(loss)) => {
                        lost = lost.saturating_add(loss.lost);
                        expect = expect.saturating_add(loss.lost);
                        ring.mirror_tail();
                    }
                    Ok(FeedPoll::Empty | FeedPoll::Inactive) => {
                        // Only records that were dropped are missing.
                        if start.finished.load(Ordering::SeqCst) <= consumed {
                            break;
                        }
                        spin_loop();
                    }
                    other => {
                        start.failed.store(true, Ordering::SeqCst);
                        return Err(format!("mev consumer: {other:?}"));
                    }
                }
            }
            Ok(Taken {
                consumed,
                corrupt,
                lost,
                sum,
                end_ns: now_ns(),
            })
        });
        let producer = scope.spawn(move || -> Result<Side, String> {
            let pinned = cpu::pin(plan.producers[0]);
            let setup = (|| {
                let producer = rig_ref
                    .region
                    .take_ring_producer(0)
                    .map_err(|e| format!("{e:?}"))?;
                let tail = rig_ref.session.ring_tail(0).map_err(|e| format!("{e:?}"))?;
                let vc = rig_ref.region.control().map_err(|e| format!("{e:?}"))?;
                let sc = rig_ref.session.control().map_err(|e| format!("{e:?}"))?;
                Ok::<_, String>((producer, tail, vc, sc))
            })();
            if pinned.is_err() || setup.is_err() {
                start.failed.store(true, Ordering::SeqCst);
            }
            if !bracket.pass(start.barrier.wait()) {
                start.failed.store(true, Ordering::SeqCst);
            }
            pinned?;
            let (mut producer, tail, vc, sc) = setup?;
            let mut input = input();
            // Staged controls only: the private array staged into.
            let mut staged: Data = [0; DATA_BYTES];
            let mut side = Side::default();
            let begin = now_ns();
            let mut bucket = TokenBucket::new(begin);
            for seq in 0..records {
                // Credit before staging: a full ring is waited for.
                while !producer.has_room(&tail, RECORD_BYTES).unwrap_or(false) {
                    if start.failed.load(Ordering::Relaxed) {
                        return Err("aborted".into());
                    }
                    side.full_waits += 1;
                    spin_loop();
                }
                input[..8].copy_from_slice(&seq.to_le_bytes());
                side.offered += 1;
                // One offer per record; it cannot find the ring full after
                // the credit check, and is a counted drop if it does.
                let mut reservation = match producer.offer(&tail, RECORD_BYTES) {
                    Ok(reservation) => reservation,
                    Err(PublishError::Ring(ProducerError::Full)) => {
                        side.dropped += 1;
                        continue;
                    }
                    Err(error) => return Err(format!("mev offer: {error:?}")),
                };
                let appended = if STAGED {
                    // Staging copy, private to private, then the staged
                    // bytes appended into the ring.
                    staged.copy_from_slice(black_box(&input));
                    reservation.append(black_box(&staged))
                } else {
                    // The input appended once, straight into the ring.
                    reservation.append(black_box(&input))
                };
                appended.map_err(|e| format!("mev append: {e:?}"))?;
                // The cursor is exactly at the end of the 240 data bytes.
                if reservation.written() != DATA_BYTES {
                    return Err("mev cursor is not at 240 bytes".into());
                }
                // Header, zero tail (none here) and publish.
                reservation
                    .commit(KIND, FLAGS)
                    .map_err(|e| format!("mev commit: {e:?}"))?;
                side.accepted += 1;
                black_box(wake_after_publish(
                    &vc.feed_wake,
                    &sc.feed_parked,
                    &mut bucket,
                    deferred,
                    begin,
                ));
            }
            side.producer_ns = now_ns() - begin;
            side.end_to_end_ns = begin;
            start.finished.store(side.accepted, Ordering::SeqCst);
            Ok(side)
        });
        let produced = producer
            .join()
            .unwrap_or_else(|_| Err("producer panicked".into()));
        if produced.is_err() {
            start.failed.store(true, Ordering::SeqCst);
        }
        let taken = consumer
            .join()
            .unwrap_or_else(|_| Err("consumer panicked".into()));
        Ok::<_, String>(merge(produced?, taken?))
    });
    // Both threads are joined: close the counter window before anything else.
    bracket.finish()?;
    let side = outcome?;
    let mut region = rig.json();
    floor::attach_named(
        &mut region,
        "producer_payload",
        json!(if STAGED {
            "240 input bytes staged into a private array, then appended from it"
        } else {
            "240 input bytes appended straight from the input"
        }),
    );
    if floors {
        floor::attach_named(
            &mut region,
            "v_numa_maps_after_run",
            floor::numa("memfd:mev-v"),
        );
        floor::attach_named(
            &mut region,
            "v_first_touch",
            json!({"cpu": plan.producers[0], "method": SETUP_FIRST_TOUCH}),
        );
    }
    if let Some(perf) = bracket.json() {
        floor::attach_named(&mut region, "perf_control", perf);
    }
    Ok((side, region))
}

const SETUP_FIRST_TOUCH: &str = "floors enabled: the calling thread was pinned to this CPU while \
                                 it created the memory (and, for V, write-touched every page), \
                                 and its previous affinity was restored before any thread was \
                                 spawned";

/// The 256-byte record of sequence 0, as both queues carry it: the header
/// bytes the ring writes at commit (and the bench writes into the shaq
/// item), then the 240 data bytes with the sequence in the first eight.
fn floor_template() -> Item {
    let mut data = input();
    data[..8].copy_from_slice(&0u64.to_le_bytes());
    let mut item: Item = [0; RECORD_BYTES as usize];
    item[..4].copy_from_slice(&RECORD_BYTES.to_le_bytes());
    item[4..6].copy_from_slice(&KIND.to_le_bytes());
    item[6..8].copy_from_slice(&FLAGS.to_le_bytes());
    item[8..16].copy_from_slice(&0u64.to_le_bytes());
    item[HEADER_BYTES..].copy_from_slice(&data);
    item
}

/// Floor next to one mev queue-round: the ring's capacity at offset 0 of a
/// mapping that is write-touched and locked like V, with V's page kind.
fn mev_floor(plan: &Plan, ring_bytes: u64, records: u64, region: &Value) -> Value {
    let huge = region.get("v_page_kind").and_then(Value::as_str) == Some("huge_2m");
    let locked = region.get("v_mlock_errno").is_some_and(Value::is_null);
    let bytes = ring_bytes as usize;
    let mut value = floor::t5_floor(
        plan,
        T5Backing::Mev { huge, locked },
        bytes,
        0,
        bytes,
        records,
        &floor_template(),
        region.get("v_numa_maps_after_run").unwrap_or(&Value::Null),
    );
    floor::attach_named(
        &mut value,
        "geometry",
        json!({
            "queue": "mev-api ring",
            "capacity_bytes": ring_bytes,
            "records_per_lap": ring_bytes / u64::from(RECORD_BYTES),
            "note": "the ring's data area starts on a 2 MiB multiple of V's file offset; the \
                     floor buffer starts at offset 0 of its own mapping. 256-byte records \
                     divide the capacity, so the real ring writes no PAD and rotates exactly \
                     like the floor",
            "v_page_kind": region.get("v_page_kind"),
            "v_mlock_errno": region.get("v_mlock_errno"),
            "v_first_touch": region.get("v_first_touch"),
            "primary_residency": "V's numa_maps, read after the real run while V was still \
                                  mapped; it is placement.primary_numa_maps",
        }),
    );
    value
}

/// Floor next to one shaq queue-round: a file of the same size, the item
/// buffer at the offset shaq puts it at.
fn shaq_floor(plan: &Plan, ring_bytes: u64, records: u64, region: &Value) -> Value {
    let requested = (ring_bytes / u64::from(RECORD_BYTES)) as usize;
    let field = |name: &str| region.get(name).and_then(Value::as_u64);
    let geometry = (|| {
        let minimum = shaq::spsc::try_minimum_file_size::<Item>(requested)
            .map_err(|e| format!("shaq size: {e:?}"))?;
        let file_bytes = field("file_bytes").ok_or("no shaq file size")? as usize;
        let items = field("capacity_items").ok_or("no shaq capacity")? as usize;
        let buffer_bytes = items
            .checked_mul(RECORD_BYTES as usize)
            .ok_or("shaq buffer size overflows")?;
        // shaq's minimum file size is its buffer offset plus the item
        // buffer (`checked_queue_size`), so the difference is the offset.
        let offset = minimum
            .checked_sub(buffer_bytes)
            .ok_or("shaq buffer is larger than its minimum file")?;
        Ok::<_, String>((file_bytes, offset, buffer_bytes, items, minimum))
    })();
    let (file_bytes, offset, buffer_bytes, items, minimum) = match geometry {
        Ok(geometry) => geometry,
        Err(error) => return json!({"valid": false, "error": error}),
    };
    let mut value = floor::t5_floor(
        plan,
        T5Backing::Shaq,
        file_bytes,
        offset,
        buffer_bytes,
        records,
        &floor_template(),
        region
            .get("shaq_numa_maps_after_run")
            .unwrap_or(&Value::Null),
    );
    floor::attach_named(
        &mut value,
        "geometry",
        json!({
            "queue": "shaq 5.1.1 spsc",
            "file_bytes": file_bytes,
            "capacity_items": items,
            "minimum_file_bytes": minimum,
            "item_buffer_offset": offset,
            "item_buffer_offset_derivation": "try_minimum_file_size::<Item>(capacity) minus \
                                              capacity_items * 256; shaq computes its minimum \
                                              file size as buffer offset + item buffer",
            "item_buffer_slots": buffer_bytes / RECORD_BYTES as usize,
            "shaq_first_touch": region.get("shaq_first_touch"),
            "primary_residency": "numa_maps of the real consumer endpoint's own mapping, read \
                                  after both real threads joined and the counter window \
                                  closed, before that endpoint was dropped; nothing was mapped \
                                  or read for it. The mapping lists only pages the consumer \
                                  touched, which may be fewer than the file. It is \
                                  placement.primary_numa_maps",
        }),
    );
    value
}

fn shaq_file(bytes: usize) -> Result<File, String> {
    // SAFETY: the name is a valid C string; no other preconditions.
    let fd = unsafe { libc::memfd_create(c"mev-bench-shaq".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(format!("memfd_create: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: `fd` is a new descriptor that nothing else owns.
    let file = unsafe { File::from_raw_fd(fd) };
    file.set_len(bytes as u64)
        .map_err(|e| format!("set_len: {e}"))?;
    Ok(file)
}

/// `floors` (memcpy floors enabled) runs create and join, which write the
/// queue's header page, from the producer CPU (set-up only) and adds the
/// file's NUMA residency after the run to the report. `perf` brackets the
/// real loops with the external counter control.
///
/// `SHAPE` is [`Work::shape`]: `SHAQ_HISTORICAL` is the WP1 code,
/// `SHAQ_MATCHED` stages per record and `SHAQ_DIRECT` patches a preformatted
/// item; both of the latter copy once into a reserved slot and once out of
/// one. The consumer endpoint stays here and the consumer thread borrows it,
/// so its mapping of the file is still live after both threads have joined:
/// that is where the file's residency is read.
fn run_shaq<const SHAPE: u8>(
    plan: &Plan,
    ring_bytes: u64,
    records: u64,
    floors: bool,
    perf: Option<&PerfControl>,
) -> Result<(Side, Value), String> {
    let capacity = (ring_bytes / u64::from(RECORD_BYTES)) as usize;
    let minimum = shaq::spsc::try_minimum_file_size::<Item>(capacity)
        .map_err(|e| format!("shaq size: {e:?}"))?;
    let file_bytes = minimum.next_multiple_of(4096);
    let (file, mut producer, mut consumer) =
        floor::pinned_setup(floors, plan.producers[0], || {
            let file = shaq_file(file_bytes)?;
            // SAFETY: this is the only initialisation of the file, the only
            // producer and (below) the only consumer; `Item` is plain bytes.
            let producer = unsafe { shaq::spsc::Producer::<Item>::create(&file, file_bytes) }
                .map_err(|e| format!("shaq create: {e:?}"))?;
            // SAFETY: as above: the only consumer of this queue, same `Item`.
            let consumer = unsafe { shaq::spsc::Consumer::<Item>::join(&file) }
                .map_err(|e| format!("shaq join: {e:?}"))?;
            Ok((file, producer, consumer))
        })?;
    // Both ends have mapped the file; the descriptor is not needed.
    drop(file);
    let shaq_capacity = producer.capacity();
    let start = Start::new();
    let start = &start;
    let bracket = Bracket::new(perf, 2);
    let bracket = &bracket;
    let endpoint = &mut consumer;
    let outcome = thread::scope(|scope| {
        let taker = scope.spawn(move || -> Result<Taken, String> {
            let pinned = cpu::pin(plan.consumer);
            if pinned.is_err() {
                start.failed.store(true, Ordering::SeqCst);
            }
            if !bracket.pass(start.barrier.wait()) {
                start.failed.store(true, Ordering::SeqCst);
            }
            pinned?;
            let reference = input();
            let (mut consumed, mut corrupt, mut sum) = (0u64, 0u64, 0u64);
            let mut expect = 0u64;
            if SHAPE != SHAQ_HISTORICAL {
                // Matched and direct: the persistent private array the one
                // copy out lands in.
                let mut private: Item = [0; RECORD_BYTES as usize];
                while consumed < records {
                    if start.failed.load(Ordering::Relaxed) {
                        return Err("aborted".into());
                    }
                    // Synchronise and reserve one published slot; on success
                    // this is try_read's sync and reservation. Unlike
                    // try_read, an empty queue returns None without storing
                    // the (unchanged) read index.
                    match endpoint.try_reserve_read_batch(NonZeroUsize::MIN) {
                        Some(batch) => {
                            let Some(slot) = batch.get(0) else {
                                return Err("shaq one-slot reservation is empty".into());
                            };
                            // The one copy out of shared memory, by one call.
                            mev_bench_t5_shaq_read_copy(&mut private, slot);
                            // Retire the slot (Release store of the read
                            // index) before anything looks at the copy; from
                            // here on only the private array is read.
                            drop(batch);
                            let item = black_box(&private);
                            let (head, data) = item.split_at(HEADER_BYTES);
                            let header = shaq_header(head);
                            let (ok, record_sum) = consume(header, data, expect, &reference);
                            corrupt += u64::from(!ok);
                            expect = header.seq.wrapping_add(1);
                            sum = black_box(sum.wrapping_add(record_sum));
                            consumed += 1;
                        }
                        None => {
                            // Only records that were dropped are missing.
                            if start.finished.load(Ordering::SeqCst) <= consumed {
                                break;
                            }
                            spin_loop();
                        }
                    }
                }
                return Ok(Taken {
                    consumed,
                    corrupt,
                    lost: 0,
                    sum,
                    end_ns: now_ns(),
                });
            }
            while consumed < records {
                if start.failed.load(Ordering::Relaxed) {
                    return Err("aborted".into());
                }
                // Copy out of shared memory into a private array; the read
                // index is stored (the slot is retired) before it returns.
                match endpoint.try_read() {
                    Some(item) => {
                        let item = black_box(item);
                        let (head, data) = item.split_at(HEADER_BYTES);
                        let word = |at: usize| -> [u8; 8] {
                            head.get(at..at + 8)
                                .and_then(|bytes| bytes.try_into().ok())
                                .unwrap_or([0xFF; 8])
                        };
                        let first = word(0);
                        let header = Header {
                            len: u32::from_le_bytes([first[0], first[1], first[2], first[3]]),
                            kind: u16::from_le_bytes([first[4], first[5]]),
                            flags: u16::from_le_bytes([first[6], first[7]]),
                            seq: u64::from_le_bytes(word(8)),
                        };
                        let (ok, record_sum) = consume(header, data, expect, &reference);
                        corrupt += u64::from(!ok);
                        expect = header.seq.wrapping_add(1);
                        sum = black_box(sum.wrapping_add(record_sum));
                        consumed += 1;
                    }
                    None => {
                        // Only records that were dropped are missing.
                        if start.finished.load(Ordering::SeqCst) <= consumed {
                            break;
                        }
                        spin_loop();
                    }
                }
            }
            Ok(Taken {
                consumed,
                corrupt,
                lost: 0,
                sum,
                end_ns: now_ns(),
            })
        });
        let producer = scope.spawn(move || -> Result<Side, String> {
            let pinned = cpu::pin(plan.producers[0]);
            if pinned.is_err() {
                start.failed.store(true, Ordering::SeqCst);
            }
            if !bracket.pass(start.barrier.wait()) {
                start.failed.store(true, Ordering::SeqCst);
            }
            pinned?;
            let mut input = input();
            let mut side = Side::default();
            // Matched: the persistent private item staged into per record.
            // Direct: the persistent private item, preformatted once here
            // (header and data of sequence 0); only its sequence fields
            // change per record.
            let mut staged: Item = if SHAPE == SHAQ_DIRECT {
                floor_template()
            } else {
                [0; RECORD_BYTES as usize]
            };
            // Free slots known to the producer. Conservative: the consumer
            // can only add to them.
            let mut credit = 0usize;
            let begin = now_ns();
            for seq in 0..records {
                // Credit before staging: a full queue is waited for.
                if credit == 0 {
                    // `len()` is the producer's cached view: its own write
                    // index and the read index as of its last
                    // synchronisation (every `try_write` synchronises).
                    credit = shaq_capacity.saturating_sub(producer.len());
                    while credit == 0 {
                        if start.failed.load(Ordering::Relaxed) {
                            return Err("aborted".into());
                        }
                        side.full_waits += 1;
                        spin_loop();
                        // Nothing in shaq's public API reloads the read
                        // index without a write except an empty batch: it
                        // synchronises, and on drop stores the unchanged
                        // write index. Only on this waiting path.
                        drop(producer.write_batch());
                        credit = shaq_capacity.saturating_sub(producer.len());
                    }
                }
                if SHAPE == SHAQ_DIRECT {
                    // Only the dynamic fields of the preformatted item: the
                    // header's seq and the first eight data bytes, exactly
                    // what the mev side's producer changes per record.
                    staged[8..16].copy_from_slice(&seq.to_le_bytes());
                    staged[HEADER_BYTES..HEADER_BYTES + 8].copy_from_slice(&seq.to_le_bytes());
                    side.offered += 1;
                    shaq_slot_write(&mut producer, black_box(&staged), &mut side);
                    credit -= 1;
                    continue;
                }
                input[..8].copy_from_slice(&seq.to_le_bytes());
                if SHAPE == SHAQ_MATCHED {
                    // Staging: the same 16 header bytes and 240-byte private
                    // copy, into the persistent item, observed by reference.
                    staged[..4].copy_from_slice(&RECORD_BYTES.to_le_bytes());
                    staged[4..6].copy_from_slice(&KIND.to_le_bytes());
                    staged[6..8].copy_from_slice(&FLAGS.to_le_bytes());
                    staged[8..16].copy_from_slice(&seq.to_le_bytes());
                    staged[HEADER_BYTES..].copy_from_slice(black_box(&input));
                    let _ = black_box(&staged);
                    side.offered += 1;
                    shaq_slot_write(&mut producer, &staged, &mut side);
                    credit -= 1;
                    continue;
                }
                // Staging: the 16 header bytes exactly as the ring writes
                // them, and the private copy of the input.
                let mut item: Item = [0; RECORD_BYTES as usize];
                item[..4].copy_from_slice(&RECORD_BYTES.to_le_bytes());
                item[4..6].copy_from_slice(&KIND.to_le_bytes());
                item[6..8].copy_from_slice(&FLAGS.to_le_bytes());
                item[8..16].copy_from_slice(&seq.to_le_bytes());
                item[HEADER_BYTES..].copy_from_slice(black_box(&input));
                let _ = black_box(&item);
                side.offered += 1;
                // One write per record: copy into the queue and publish. It
                // cannot find the queue full after the credit check, and is
                // a counted drop if it does.
                match producer.try_write(item) {
                    Ok(()) => side.accepted += 1,
                    Err(_) => side.dropped += 1,
                }
                credit -= 1;
            }
            side.producer_ns = now_ns() - begin;
            side.end_to_end_ns = begin;
            start.finished.store(side.accepted, Ordering::SeqCst);
            Ok(side)
        });
        let produced = producer
            .join()
            .unwrap_or_else(|_| Err("producer panicked".into()));
        if produced.is_err() {
            start.failed.store(true, Ordering::SeqCst);
        }
        let taken = taker
            .join()
            .unwrap_or_else(|_| Err("consumer panicked".into()));
        Ok::<_, String>(merge(produced?, taken?))
    });
    // Both threads are joined: close the counter window before anything else.
    let closed = bracket.finish();
    // Then, with floors, the file's residency while the consumer endpoint
    // still maps it (the producer endpoint went with its thread); then the
    // consumer endpoint goes. Nothing here is inside a measured window.
    let residency = floors.then(|| floor::numa("memfd:mev-bench-shaq"));
    drop(consumer);
    closed?;
    let side = outcome?;
    let mut region = json!({
        "backing": "memfd, regular 4 KiB pages; Producer::create and Consumer::join each \
                    map the file, so the two ends use two MAP_SHARED mappings of the same \
                    memfd",
        "file_bytes": file_bytes,
        "capacity_items": shaq_capacity,
        "item_bytes": RECORD_BYTES,
        "t5_work": work_of_shape(SHAPE).name(),
    });
    if let Some(residency) = residency {
        // The consumer endpoint's own mapping, read after the joins: only
        // pages the consumer has touched appear in it.
        floor::attach_named(&mut region, "shaq_numa_maps_after_run", residency);
        floor::attach_named(
            &mut region,
            "shaq_first_touch",
            json!({
                "header_cpu": plan.producers[0],
                "header_method": SETUP_FIRST_TOUCH,
                "item_pages": "first written by the real producer on its pinned CPU during \
                               the first lap of the timed run, as without floors; the \
                               consumer only reads slots after they were published",
            }),
        );
    }
    if let Some(perf) = bracket.json() {
        floor::attach_named(&mut region, "perf_control", perf);
    }
    Ok((side, region))
}

fn median(values: &mut [f64]) -> Option<f64> {
    values.sort_by(f64::total_cmp);
    values.get(values.len().checked_sub(1)? / 2).copied()
}

/// `rounds` rounds of `records` records through each queue. The queue that
/// runs first alternates: mev then shaq in the first round, shaq then mev in
/// the second, and so on. Every round is reported; the comparison uses the
/// medians.
pub fn run_t5(options: &Options, records: u64, rounds: u32) -> Result<Value, String> {
    let plan = cpu::plan(1, &options.cpus)?;
    let ring_bytes = options.t5_ring_bytes;
    let rounds = rounds.max(1);
    // The external counter control covers one queue's rounds per run.
    let scope_named = options
        .perf
        .as_ref()
        .is_none_or(|perf| matches!(perf.scope.as_deref(), Some("mev" | "shaq")));
    if !scope_named {
        return Err(format!(
            "t5 with the perf control needs {}=mev or shaq",
            perfctl::ENV_SCOPE
        ));
    }
    let perf_for = |queue: &str| {
        options
            .perf
            .as_ref()
            .filter(|perf| perf.scope.as_deref() == Some(queue))
    };
    let mut mev_rounds = Vec::new();
    let mut shaq_rounds = Vec::new();
    let mut order = Vec::new();
    let (mut mev_rate, mut shaq_rate) = (Vec::new(), Vec::new());
    let work = options.t5_work;
    // Chosen once, outside every timed loop.
    type RunQueue =
        fn(&Plan, u64, u64, bool, Option<&PerfControl>) -> Result<(Side, Value), String>;
    let (run_mev, run_shaq): (RunQueue, RunQueue) = match work {
        Work::Direct => (run_mev::<false>, run_shaq::<SHAQ_DIRECT>),
        Work::Historical => (run_mev::<true>, run_shaq::<SHAQ_HISTORICAL>),
        Work::MatchedStaged => (run_mev::<true>, run_shaq::<SHAQ_MATCHED>),
    };
    debug_assert_eq!(work_of_shape(work.shape()), work);
    let (mut mev_region, mut shaq_region) = (Value::Null, Value::Null);
    let mut valid = true;
    let mut floor_rounds = Vec::new();
    let mut floors_valid = true;
    for round in 0..rounds {
        let mev_first = round % 2 == 0;
        let ((mev, mev_json), (shaq, shaq_json)) = if mev_first {
            let mev = run_mev(&plan, ring_bytes, records, options.floors, perf_for("mev"))?;
            let shaq = run_shaq(&plan, ring_bytes, records, options.floors, perf_for("shaq"))?;
            (mev, shaq)
        } else {
            let shaq = run_shaq(&plan, ring_bytes, records, options.floors, perf_for("shaq"))?;
            let mev = run_mev(&plan, ring_bytes, records, options.floors, perf_for("mev"))?;
            (mev, shaq)
        };
        // Opt-in memcpy floors of this round, one per queue, after both
        // real queues have run (the pair stays adjacent, as without floors)
        // and in the order the queues ran.
        if options.floors {
            let (mev_value, shaq_value) = if mev_first {
                let mev_value = mev_floor(&plan, ring_bytes, records, &mev_json);
                let shaq_value = shaq_floor(&plan, ring_bytes, records, &shaq_json);
                (mev_value, shaq_value)
            } else {
                let shaq_value = shaq_floor(&plan, ring_bytes, records, &shaq_json);
                let mev_value = mev_floor(&plan, ring_bytes, records, &mev_json);
                (mev_value, shaq_value)
            };
            for value in [&mev_value, &shaq_value] {
                floors_valid &= value.get("valid") == Some(&Value::Bool(true));
            }
            floor_rounds.push(json!({
                "round": round + 1,
                "ran": if mev_first { "mev floor, shaq floor" } else { "shaq floor, mev floor" },
                "mev": mev_value,
                "shaq": shaq_value,
            }));
        }
        mev_region = mev_json;
        shaq_region = shaq_json;
        order.push(if mev_first { "mev, shaq" } else { "shaq, mev" });
        for side in [&mev, &shaq] {
            valid &= side.offered == records
                && side.accepted == records
                && side.consumed == records
                && side.dropped == 0
                && side.lost == 0
                && side.corrupt == 0;
        }
        // The same bytes reached both consumers.
        valid &= mev.checksum == shaq.checksum;
        mev_rate.push(mev.rate());
        shaq_rate.push(shaq.rate());
        let (mev_ran, shaq_ran) = if mev_first {
            ("first", "second")
        } else {
            ("second", "first")
        };
        mev_rounds.push(mev.json(mev_ran));
        shaq_rounds.push(shaq.json(shaq_ran));
    }
    let mev_median = median(&mut mev_rate);
    let shaq_median = median(&mut shaq_rate);
    let ratio = match (mev_median, shaq_median) {
        (Some(mev), Some(shaq)) if shaq > 0.0 => Some(mev / shaq),
        _ => None,
    };
    let floor = options.floors.then(|| {
        json!({
            "valid": floors_valid && floor_rounds.len() == rounds as usize,
            "kind": "per queue-round: one memcpy per record of the same 256 bytes into \
                     private memory with that queue's buffer geometry, on the producer CPU",
            "when": "after both real queues of the round have run, so the real pair stays \
                     adjacent exactly as without floors; never inside a real queue's timing",
            "rounds": floor_rounds,
            "copy_accounting": {
                "t5_work": work.name(),
                "source_level": "copies_per_record_each_side states what this binary's source \
                                 asks for in this mode",
                "machine_level": "not derived by this binary; transfers in the release \
                                  binary are stated only as the operator verified them in its \
                                  disassembly (and in the baseline binary's for the WP1 \
                                  behaviour)",
                "floor": "exactly one 256-byte copy per record and nothing else, so it is a \
                          floor for the producer-side copy into the queue of either \
                          implementation, not for a whole record transit",
            },
        })
    });
    let label = match work {
        Work::Direct => {
            "primary optimized ring-level throughput microbenchmark (outside the frozen 22 \
             baseline rows): one mev-api ring vs shaq 5.1.1 spsc, synthetic fixed-size payload, \
             equal copies: mev appends the 240 input bytes once, straight into the reservation's \
             ring words (header written at commit); shaq patches the sequence fields of a \
             persistent preformatted 256-byte item and copies it once into the reserved slot; each \
             consumer copies the record once into private memory"
        }
        Work::Historical => {
            "post-cursor historical control: one mev-api ring vs shaq 5.1.1 spsc, synthetic \
             fixed-size payload; mev stages the 240 input bytes into a private array and appends \
             them (the WP1 scratch zero-fill no longer exists), shaq runs the WP1 historical code \
             with its by-value moves. The original WP1 behaviour of both sides is measured only by \
             the baseline binary"
        }
        Work::MatchedStaged => {
            "matched transport copies (supplement, outside the 22 baseline rows): one mev-api ring \
             vs shaq 5.1.1 spsc, synthetic fixed-size payload, mev staging the 240 input bytes \
             into a private array and appending them, shaq producer staging into a persistent item \
             and copying it once into the reserved slot, shaq consumer copying one reserved slot \
             once into a persistent private array and retiring it before checking the copy"
        }
    };
    let copies = match work {
        Work::Direct => json!({
            "mev_producer": "240 input bytes appended once into the unpublished ring words \
                             (whole 8-byte words, relaxed atomic stores); 16 header bytes \
                             written at commit",
            "shaq_producer": "persistent private 256-byte item preformatted once; per record \
                              its two sequence fields (header seq, first eight data bytes) \
                              are patched and the item is copied once into the reserved slot \
                              by mev_bench_t5_shaq_slot_copy",
            "consumer_shared_to_private": "256 bytes on both sides (mev: poll into private \
                                           scratch; shaq: mev_bench_t5_shaq_read_copy into a \
                                           persistent private array, retired before checking)",
            "staging_copies": 0,
            "copies_into_shared": 1,
            "copies_out_of_shared": 1,
            "private_source": "observed through black_box by reference on both sides before \
                               the copy into shared memory",
        }),
        Work::Historical => json!({
            "mev_producer": "240 input bytes staged into a private array, then appended from \
                             it into the ring words; 16 header bytes written at commit; no \
                             zero-fill (removed with the scratch reservation)",
            "shaq_producer": "the WP1 code: a fresh zeroed 256-byte item, 16 header bytes and \
                              240 input bytes written into it, try_write(item) by value",
            "shaq_by_value_moves": "the WP1 shaq code is unchanged, so the by-value ABI moves \
                                    the reviewer found in the WP1 disassembly (the item passed \
                                    to try_write, the item read and black_boxed by value) are \
                                    expected here too; this binary states them only as the \
                                    operator verifies them in its disassembly",
            "consumer_shared_to_private": "256 bytes on both sides (mev: poll into private \
                                           scratch; shaq: try_read into a private array, then \
                                           black_box by value)",
            "private_source": "observed through black_box by reference on both sides before \
                               the copy into shared memory",
        }),
        Work::MatchedStaged => json!({
            "mev_producer": "240 input bytes staged into a private array, then appended from \
                             it into the ring words; 16 header bytes written at commit",
            "shaq_producer": "240 input bytes and 16 header bytes staged into a persistent \
                              private item, copied once into the reserved slot by \
                              mev_bench_t5_shaq_slot_copy",
            "consumer_shared_to_private": "256 bytes on both sides (mev: poll into private \
                                           scratch; shaq: mev_bench_t5_shaq_read_copy into a \
                                           persistent private array, retired before checking)",
            "staging_copies": 1,
            "copies_into_shared": 1,
            "copies_out_of_shared": 1,
            "private_source": "observed through black_box by reference on both sides before \
                               the copy into shared memory",
        }),
    };
    let mut row = json!({
        "row": "t5",
        "label": label,
        "t5_work": work.name(),
        "valid": valid,
        "generation": GENERATION,
        "record_bytes_including_16_header_bytes": RECORD_BYTES,
        "data_bytes": DATA_BYTES,
        "record_layout_both_queues": "len u32 at 0 (256), kind u16 at 4, flags u16 at 6, seq \
                                      u64 at 8, then 240 data bytes; the ring writes the 16 \
                                      header bytes at commit, the bench writes the same 16 \
                                      bytes into the shaq item",
        "records_per_round": records,
        "rounds": rounds,
        "round_order": order,
        "queue_bytes": ring_bytes,
        "copies_per_record_each_side": copies,
        "publish_and_retire": "per record on both sides: one publish (head / write-index \
                               store) and one retire (tail mirror / read-index store) per \
                               record; no batching",
        "credit": "before staging on both sides. mev: has_room before every offer (cached \
                   tail, refreshed when the record does not fit). shaq: a private count of \
                   free slots, refilled from capacity() - len() when it reaches 0; while that \
                   is 0 the producer waits and reloads the read index through an empty \
                   write_batch (which also stores the unchanged write index). Then exactly one \
                   offer / try_write per record. Waits are counted as full_queue_waits; an \
                   offer or try_write that still finds the queue full is counted as \
                   dropped_unexpected_full and makes the row invalid",
        "consumption": "on both sides: header len, kind, flags and seq checked, all 240 data \
                        bytes compared with what the producer staged, checksum over all 240 \
                        through black_box; the two checksums must be equal. The mev side takes \
                        the header fields from the ring's parsed RecordHeader, the shaq side \
                        decodes them from the first 16 bytes of the item",
        "elapsed": "from the producer's first offer to the consumer finishing the last record",
        "mev": {"rounds": mev_rounds, "median_records_per_s": mev_median, "region": mev_region},
        "shaq": {
            "rounds": shaq_rounds,
            "median_records_per_s": shaq_median,
            "region": shaq_region,
        },
        "mev_over_shaq_median_records_per_s": ratio,
        "pin_map": plan.json(),
    });
    if work != Work::Historical {
        let producers = if work == Work::Direct {
            "no staging copy on either side: mev appends its input bytes straight into the ring \
             words, shaq copies its preformatted item (only the two sequence fields patched per \
             record) straight into the slot"
        } else {
            "the same staging on both sides: 240 private bytes staged (+16 header bytes written \
             into the shaq item; the ring writes them at commit)"
        };
        floor::attach_named(
            &mut row,
            "matched_transport_copies",
            json!({
                "t5_work": work.name(),
                "producers": producers,
                "copies_per_record_each_side": "one 256-byte copy into shared memory, one \
                    256-byte copy out of it, each private source observed through black_box \
                    by reference. The shaq producer's copy into the slot is the one call to \
                    mev_bench_t5_shaq_slot_copy; its sequence otherwise is try_write's: \
                    synchronise (write_batch), reserve (try_as_mut), write, Release store of \
                    the write index and unconditional waiter check (the batch's drop). The \
                    shaq consumer reserves one published slot (try_reserve_read_batch(1): \
                    synchronise and reserve, as try_read), copies it into its persistent \
                    private array by the one call to mev_bench_t5_shaq_read_copy, retires it \
                    by dropping the batch (Release store of the read index), and only then \
                    observes and checks the private array; it never reads the slot after the \
                    retire",
                "shaq_empty_poll": "differs from try_read: on an empty queue \
                    try_reserve_read_batch returns None without the Release store of the \
                    unchanged read index that try_read makes; only polls that find the queue \
                    empty are affected",
                "mev_only_work": [
                    "append bounds check per call and commit-time tail zeroing (no tail words \
                     for a 256-byte record)",
                    "record header snapshot and recheck",
                    "session and epoch entry checks",
                    "record placement",
                    "two SeqCst mirror stores",
                    "fenced park-word load",
                    "epoch poll",
                    "head validation",
                    "SeqCst tail mirror store",
                ],
                "shaq_only_work": [
                    "read-index reload on every write and write-index reload on every read",
                    "Release stores of the write and read indices",
                    "unconditional waiter check on every write",
                ],
                "scope": "names the protocol work each side does beyond the matched copies; \
                          this row does not measure it",
            }),
        );
    }
    floor::attach(&mut row, floor);
    Ok(row)
}
