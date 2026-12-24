//! The real mev-api regions, endpoints and typed records the rows use.

use {
    crate::stats::now_ns,
    mev_api::{
        access::{Store32, Store64},
        epoch::FeedPoll,
        layout::{LayoutConfig, Limits, VALIDATOR_STATE_LIVE},
        park::{DeferredWake, TokenBucket, WakeAction, wake_after_publish},
        ring::{ProducerError, RecordHeader},
        shm::{
            PageKind, PublishError, RingProducer, RoU32, RunnerRegions, RunnerRing, SessionRegion,
            SessionRingTail, ValidatorRegion, WakeCell,
        },
        wire::{
            AccountWrite, AccountWriteRecord, FeedPrefix, Framing, KIND_ACCOUNT_WRITE,
            encode_account_write, encode_account_write_direct,
        },
    },
    serde_json::{Value, json},
    std::{hint::black_box, os::fd::AsRawFd},
};

pub const GENERATION: u64 = 1;
/// Record header + feed prefix + fixed `AccountWrite`.
const RECORD_OVERHEAD: u32 = 16 + 32 + 88;

/// Sizes of one benchmark record: an `ACCOUNT_WRITE` whose ring record is
/// exactly `record_bytes` long.
#[derive(Clone, Copy, Debug)]
pub struct RecordSpec {
    /// Whole ring record, 16-byte record header included.
    pub record_bytes: u32,
    /// Typed body: prefix, account and data (no outer padding is needed).
    pub body_bytes: u32,
    /// Account data bytes copied per record.
    pub data_bytes: u32,
}

impl RecordSpec {
    pub fn new(record_bytes: u32) -> Result<Self, String> {
        if !record_bytes.is_multiple_of(16) || record_bytes < RECORD_OVERHEAD + 8 {
            return Err(format!(
                "record size {record_bytes} must be a multiple of 16 and at least {}",
                RECORD_OVERHEAD + 8
            ));
        }
        Ok(Self {
            record_bytes,
            body_bytes: record_bytes - 16,
            data_bytes: record_bytes - RECORD_OVERHEAD,
        })
    }

    pub fn json(&self) -> Value {
        json!({
            "kind": "ACCOUNT_WRITE",
            "record_bytes_including_16_byte_header": self.record_bytes,
            "typed_body_bytes": self.body_bytes,
            "account_data_bytes": self.data_bytes,
        })
    }
}

/// V, one session's R and the runner's separate mappings of both, in one
/// process. The runner maps V read-only through its own mapping, exactly as
/// a second process would.
pub struct Rig {
    pub region: ValidatorRegion,
    pub session: SessionRegion,
    pub runner: RunnerRegions,
    pub ring_bytes: u64,
}

impl Rig {
    pub fn new(feed_rings: u32, ring_bytes: u64) -> Result<Self, String> {
        let config = LayoutConfig {
            feed_ring_count: feed_rings.max(4),
            feed_ring_bytes: ring_bytes,
            inject_ring_bytes: 1 << 20,
            query_ring_bytes: ring_bytes,
        };
        let limits = Limits {
            max_account_bytes: 1 << 20,
            max_record_bytes: 1 << 20,
            max_commit_call_bytes: 4 << 20,
        };
        let region =
            ValidatorRegion::create(&config, &limits).map_err(|e| format!("create V: {e:?}"))?;
        let session = region
            .new_session(GENERATION)
            .map_err(|e| format!("create R: {e:?}"))?;
        let v_fd = region
            .fd()
            .try_clone_to_owned()
            .map_err(|e| format!("dup V: {e}"))?;
        let r_fd = session
            .fd()
            .try_clone_to_owned()
            .map_err(|e| format!("dup R: {e}"))?;
        let runner =
            RunnerRegions::attach(v_fd, r_fd, &region.layout().welcome(), &limits, GENERATION)
                .map_err(|e| format!("attach: {e:?}"))?;
        let control = region.control().map_err(|e| format!("control: {e:?}"))?;
        // The validator's order: LIVE, then the generation.
        control.validator_state.store_seq_cst(VALIDATOR_STATE_LIVE);
        control.generation.store_seq_cst(GENERATION);
        Ok(Self {
            region,
            session,
            runner,
            ring_bytes,
        })
    }

    /// Page type, seals and sizes as actually obtained on this host.
    pub fn json(&self) -> Value {
        let report = self.region.report();
        let seals = |fd: i32| {
            // SAFETY: plain system call on a descriptor this process holds.
            let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
            format!("{seals:#x}")
        };
        json!({
            "v_page_kind": match report.page_kind {
                PageKind::Huge2M => "huge_2m",
                PageKind::Regular => "regular_4k",
            },
            "v_huge_fallback_reason": report.huge_error.map(|e| format!("{e:?}")),
            "v_mlock_errno": report.mlock_errno,
            "v_seals": seals(self.region.fd().as_raw_fd()),
            "r_seals": seals(self.session.fd().as_raw_fd()),
            "r_page_kind": "regular_4k",
            "v_bytes": self.region.layout().v_bytes(),
            "r_bytes": self.region.layout().r_bytes(),
            "feed_rings": self.region.layout().feed_ring_count(),
            "ring_capacity_bytes": self.ring_bytes,
            "mapping": "runner maps V read-only and R read-write through its own mappings",
        })
    }
}

/// What one timed publish did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted(WakeAction),
    /// The ring was full: counted by the ring as a drop.
    Dropped,
    Fault,
}

/// Producer-private input of the records: the "account" a tap would read.
pub struct Source {
    prefix: FeedPrefix,
    account: AccountWrite,
    data: Vec<u8>,
    spec: RecordSpec,
}

impl Source {
    pub fn new(spec: RecordSpec, producer: usize) -> Self {
        let mut state = (0x9E37_79B9_7F4A_7C15u64 ^ ((producer as u64) << 32)) | 1;
        let data = (0..spec.data_bytes)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        Self {
            prefix: FeedPrefix {
                slot: 1_000_000 + producer as u64,
                bank_id: producer as u64 + 1,
                ..FeedPrefix::ZERO
            },
            account: AccountWrite {
                pubkey: [producer as u8; 32],
                owner: [0xEE; 32],
                lamports: 1,
                data_len: spec.data_bytes,
                ..AccountWrite::ZERO
            },
            data,
            spec,
        }
    }

    /// Makes the next record identifiable: its sequence goes into the first
    /// eight data bytes (and into `commit_seq` when it is stamped). Untimed.
    #[inline(always)]
    pub fn prepare(&mut self, seq: u64) {
        self.data[..8].copy_from_slice(&seq.to_le_bytes());
        self.prefix.commit_seq = seq;
        self.account.lamports = seq | 1;
    }

    /// The complete ring record for `seq` stamped `publish_ns`, byte for byte
    /// as a commit stores it: the 16-byte record header, then the body from
    /// the real encoder. Used by the memcpy floors only, never while timing.
    pub fn record_image(&mut self, seq: u64, publish_ns: u64) -> Result<Vec<u8>, String> {
        self.prepare(seq);
        self.prefix.publish_ns = publish_ns;
        let [first, second] = RecordHeader {
            len: self.spec.record_bytes,
            kind: KIND_ACCOUNT_WRITE,
            flags: 0,
            seq,
        }
        .to_words();
        let mut image = vec![0u8; self.spec.record_bytes as usize];
        image[..8].copy_from_slice(&first.to_le_bytes());
        image[8..16].copy_from_slice(&second.to_le_bytes());
        let body = encode_account_write(&mut image[16..], &self.prefix, &self.account, &self.data)
            .map_err(|e| format!("encode: {e:?}"))?;
        if body != self.spec.body_bytes as usize {
            return Err(format!(
                "encoded body is {body} bytes, expected {}",
                self.spec.body_bytes
            ));
        }
        Ok(image)
    }

    /// The timed producer path: read the clock (the record's `publish_ns`),
    /// offer the ring for a reservation (exactly once), encode the typed
    /// record straight into the reservation's ring words (the prefix, the
    /// fixed account fields and the account data, whole words stored as
    /// they complete), commit (last word, zero tail, header, atomic head
    /// store) and run the wake-after-publish branch. Returns the elapsed
    /// nanoseconds, clock reads included (three reads, as before).
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    pub fn timed_publish(
        &mut self,
        producer: &mut RingProducer,
        tail: &SessionRingTail,
        wake: &WakeCell,
        parked: &RoU32,
        bucket: &mut TokenBucket,
        deferred: &DeferredWake,
    ) -> (u64, Outcome) {
        let t0 = now_ns();
        let stamp = now_ns();
        self.prefix.publish_ns = stamp;
        let outcome = match producer.offer(tail, self.spec.record_bytes) {
            Ok(mut reservation) => {
                let encoded = encode_account_write_direct(
                    &mut reservation,
                    &self.prefix,
                    &self.account,
                    black_box(&self.data),
                );
                match encoded {
                    Ok(_) => match reservation.commit(KIND_ACCOUNT_WRITE, 0) {
                        Ok(_) => Outcome::Accepted(wake_after_publish(
                            wake, parked, bucket, deferred, stamp,
                        )),
                        Err(_) => Outcome::Fault,
                    },
                    Err(_) => Outcome::Fault,
                }
            }
            Err(PublishError::Ring(ProducerError::Full)) => Outcome::Dropped,
            Err(_) => Outcome::Fault,
        };
        let t1 = now_ns();
        (t1.wrapping_sub(t0), outcome)
    }
}

/// Untimed credit check: whether a record of this size fits right now.
#[inline(always)]
pub fn has_credit(producer: &mut RingProducer, tail: &SessionRingTail, spec: RecordSpec) -> bool {
    producer.has_room(tail, spec.record_bytes).unwrap_or(false)
}

/// Counters of the consuming side.
#[derive(Clone, Copy, Debug, Default)]
pub struct Consumed {
    pub records: u64,
    pub record_bytes: u64,
    pub loss_events: u64,
    pub lost_records: u64,
    /// Records whose typed parse, sequence or data check failed.
    pub corrupt: u64,
    pub faults: u64,
    pub stale: u64,
    pub checksum: u64,
}

impl Consumed {
    pub fn json(&self) -> Value {
        json!({
            "consumed_records": self.records,
            "consumed_record_bytes": self.record_bytes,
            "loss_events": self.loss_events,
            "lost_records_reported": self.lost_records,
            "corrupt_records": self.corrupt,
            "ring_faults": self.faults,
            "stale_polls": self.stale,
            "checksum": self.checksum,
        })
    }
}

/// One consumer ring with the sequence it expects next.
pub struct Sink {
    pub ring: RunnerRing,
    expect: u64,
}

impl Sink {
    pub fn new(ring: RunnerRing) -> Self {
        Self { ring, expect: 0 }
    }

    /// Takes up to `budget` events: private copy-out by the ring consumer,
    /// then the callback (typed parse, sequence and data checks, sampled
    /// read of the data), then one tail mirror for the batch. Returns the
    /// number of records taken.
    #[inline(always)]
    pub fn drain(&mut self, budget: u32, out: &mut Consumed) -> u32 {
        let mut taken = 0;
        let mut polled = false;
        while taken < budget {
            match self.ring.poll() {
                Ok(FeedPoll::Record(view)) => {
                    polled = true;
                    taken += 1;
                    let payload = view.payload();
                    out.records += 1;
                    out.record_bytes += payload.len() as u64 + 16;
                    let ok = view.header().kind == KIND_ACCOUNT_WRITE
                        && callback(payload, &mut self.expect, &mut out.checksum);
                    out.corrupt += u64::from(!ok);
                }
                Ok(FeedPoll::Loss(loss)) => {
                    polled = true;
                    out.loss_events += 1;
                    out.lost_records = out.lost_records.saturating_add(loss.lost);
                    self.expect = self.expect.saturating_add(loss.lost);
                }
                Ok(FeedPoll::Empty | FeedPoll::Inactive) => break,
                Ok(FeedPoll::Stale) => {
                    out.stale += 1;
                    break;
                }
                Err(_) => {
                    out.faults += 1;
                    break;
                }
            }
        }
        if polled {
            self.ring.mirror_tail();
        }
        taken
    }
}

/// The module callback of the benchmark: parses the typed record from the
/// private copy, checks that it is the expected one and reads its data.
#[inline(always)]
fn callback(payload: &[u8], expect: &mut u64, checksum: &mut u64) -> bool {
    let Ok(record) = AccountWriteRecord::parse(payload, Framing::RingPayload) else {
        return false;
    };
    let seq = record.prefix.commit_seq;
    let data = record.write.data();
    let Some(head) = data.first_chunk::<8>() else {
        return false;
    };
    let ok = seq == *expect && u64::from_le_bytes(*head) == seq;
    *expect = seq.wrapping_add(1);
    let mut sum = record.prefix.publish_ns ^ record.write.fixed.lamports;
    for byte in data.iter().step_by(509) {
        sum = sum.wrapping_mul(31).wrapping_add(u64::from(*byte));
    }
    if let Some(last) = data.last() {
        sum = sum.wrapping_add(u64::from(*last));
    }
    *checksum = black_box(checksum.wrapping_add(sum));
    ok
}

/// Counts of what the wake-after-publish branch did.
#[derive(Clone, Copy, Debug, Default)]
pub struct WakeCounts {
    pub not_parked: u64,
    pub direct_hit: u64,
    pub direct_zero: u64,
    pub deferred: u64,
    pub failed: u64,
}

impl WakeCounts {
    #[inline(always)]
    pub fn add(&mut self, action: WakeAction) {
        match action {
            WakeAction::NotParked => self.not_parked += 1,
            WakeAction::Direct { woken: 0 } => self.direct_zero += 1,
            WakeAction::Direct { .. } => self.direct_hit += 1,
            WakeAction::Deferred => self.deferred += 1,
            WakeAction::Failed(_) => self.failed += 1,
        }
    }

    pub fn merge(&mut self, other: &Self) {
        self.not_parked += other.not_parked;
        self.direct_hit += other.direct_hit;
        self.direct_zero += other.direct_zero;
        self.deferred += other.deferred;
        self.failed += other.failed;
    }

    pub fn json(&self) -> Value {
        json!({
            "not_parked": self.not_parked,
            "direct_wake_kernel_woke_1": self.direct_hit,
            "direct_wake_kernel_woke_0": self.direct_zero,
            "deferred_to_helper": self.deferred,
            "futex_wake_failed": self.failed,
        })
    }
}

/// Clears `feed_parked` handling for spin-mode rows: nothing to do, the
/// runner never sets it. Kept as the single place that documents it.
pub fn spin_mode_note() -> &'static str {
    "consumer spins and never parks: feed_parked stays 0, so the wake branch is one SeqCst load \
     and NotParked"
}

/// Marks the runner ready, as the real runner does after attaching.
pub fn announce_ready(rig: &Rig) -> Result<(), String> {
    let control = rig
        .runner
        .control()
        .map_err(|e| format!("runner control: {e:?}"))?;
    control.announce_ready();
    control.feed_parked.store_seq_cst(0);
    Ok(())
}
