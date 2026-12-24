//! Producer cost when the consumer is really asleep in `FUTEX_WAIT` on the
//! shared wake word: the direct wake (`FUTEX_WAKE` on the producer) and the
//! suppressed wake (empty token bucket; a helper thread performs the wake).
//!
//! One producer, one consumer, 2 KiB records by default. Every sample is one
//! publish to a consumer that drained the ring and announced `feed_parked`.
//! Whether the consumer was truly asleep is taken from the kernel: a
//! `FUTEX_WAKE` that returns 1. Those samples ("kernel hits") are reported
//! separately from all attempts; nothing is discarded.

use {
    crate::{
        Options, cpu, floor,
        rig::{Consumed, Outcome, RecordSpec, Rig, Sink, Source, WakeCounts, announce_ready},
        stats::{now_ns, prefaulted, quantiles_json, spin_until},
    },
    mev_api::{
        access::Load32,
        park::{
            DeferredWake, PARK_TIMEOUT_CAP_NS, ParkOutcome, ServiceAction, TokenBucket,
            WaitOutcome, WakeAction, WakeWord, park,
        },
    },
    serde_json::{Value, json},
    std::{
        hint::spin_loop,
        sync::{
            Barrier,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        thread,
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// A full bucket for every sample: the producer wakes directly.
    Direct,
    /// `TokenBucket::exhausted` for every sample: the wake is deferred and
    /// the helper performs it, outside the producer's timed section.
    Suppressed,
}

#[derive(Default)]
struct Parks {
    ready: u64,
    woken: u64,
    eagain: u64,
    timed_out: u64,
    other: u64,
}

const SETTLE_START_NS: u64 = 2_000;
const SETTLE_MAX_NS: u64 = 200_000;
const SETTLE_WINDOW: u64 = 1_024;
const WAIT_LIMIT_NS: u64 = 10_000_000_000;

/// Runs until `hits` publishes found the consumer asleep (kernel-confirmed)
/// or `max_attempts` publishes were made.
pub fn run_wake(
    options: &Options,
    mode: Mode,
    record_bytes: u32,
    hits_wanted: u64,
    max_attempts: u64,
) -> Result<Value, String> {
    let spec = RecordSpec::new(record_bytes)?;
    let plan = cpu::plan(1, &options.cpus)?;
    // With floors enabled, V is first-touched from the producer CPU (set-up
    // only; the affinity is restored before any thread is spawned).
    let rig = floor::pinned_setup(options.floors, plan.producers[0], || {
        Rig::new(1, options.ring_bytes)
    })?;
    announce_ready(&rig)?;

    let barrier = Barrier::new(3);
    let stop = AtomicBool::new(false);
    let abort = AtomicBool::new(false);
    let deferred = DeferredWake::new();
    // Helper results, published in this order: hits, failures, then serviced.
    let helper_hits = AtomicU64::new(0);
    let helper_failed = AtomicU64::new(0);
    let helper_serviced = AtomicU64::new(0);
    let (rig_ref, plan_ref, barrier, stop, abort, deferred) =
        (&rig, &plan, &barrier, &stop, &abort, &deferred);
    let (helper_hits, helper_failed, helper_serviced) =
        (&helper_hits, &helper_failed, &helper_serviced);

    struct Produced {
        all: Vec<u64>,
        hit: Vec<u64>,
        /// One bit per accepted attempt, set when it was a kernel hit. Empty
        /// unless the memcpy floors are enabled; written only on the untimed
        /// side, after the timed section has returned.
        hit_mask: Vec<u64>,
        offered: u64,
        accepted: u64,
        dropped: u64,
        faults: u64,
        hits: u64,
        wake: WakeCounts,
        helper_zero: u64,
        /// Accepted publishes that took the other mode's wake action.
        opposite: u64,
        opposite_kernel_woke: u64,
        settle_ns: u64,
        settle_max_ns: u64,
        settle_total_ns: u64,
        wall_ns: u64,
    }

    // The producer runs on the calling thread; its affinity is put back
    // when the primary phase is over (before any floor memory is created)
    // or when this row returns early, on every path.
    let affinity = cpu::AffinityGuard::save()?;
    let (produced, consumed, parks) = thread::scope(|scope| {
        let consumer = scope.spawn(move || -> Result<(Consumed, Parks), String> {
            let pinned = cpu::pin(plan_ref.consumer);
            let setup = (|| {
                let ring = rig_ref.runner.take_ring(0).map_err(|e| format!("{e:?}"))?;
                let rc = rig_ref.runner.control().map_err(|e| format!("{e:?}"))?;
                Ok::<_, String>((Sink::new(ring), rc))
            })();
            if pinned.is_err() || setup.is_err() {
                abort.store(true, Ordering::SeqCst);
            }
            barrier.wait();
            pinned?;
            let (mut sink, rc) = setup?;
            let mut out = Consumed::default();
            let mut parks = Parks::default();
            while !stop.load(Ordering::Acquire) && !abort.load(Ordering::Acquire) {
                while sink.drain(64, &mut out) != 0 {}
                if out.faults != 0 {
                    abort.store(true, Ordering::SeqCst);
                    break;
                }
                // The real consumer park: snapshot, announce, re-check,
                // FUTEX_WAIT on the word in the read-only mapping of V.
                let outcome = park(&rc.feed_wake, &rc.feed_parked, PARK_TIMEOUT_CAP_NS, || {
                    !sink.ring.is_idle() || stop.load(Ordering::Acquire)
                });
                match outcome {
                    ParkOutcome::Ready => parks.ready += 1,
                    ParkOutcome::Waited(WaitOutcome::Woken) => parks.woken += 1,
                    ParkOutcome::Waited(WaitOutcome::Mismatch) => parks.eagain += 1,
                    ParkOutcome::Waited(WaitOutcome::TimedOut) => parks.timed_out += 1,
                    ParkOutcome::Waited(_) => parks.other += 1,
                }
            }
            while sink.drain(64, &mut out) != 0 {}
            Ok((out, parks))
        });

        let helper = scope.spawn(move || -> Result<(), String> {
            let pinned = cpu::pin(plan_ref.helper);
            let vc = rig_ref.region.control().map_err(|e| format!("{e:?}"));
            if pinned.is_err() || vc.is_err() {
                abort.store(true, Ordering::SeqCst);
            }
            barrier.wait();
            pinned?;
            let vc = vc?;
            // The helper tick, as tight as it can be: it services a deferred
            // wake as soon as it sees one.
            while !stop.load(Ordering::Acquire) && !abort.load(Ordering::Acquire) {
                match deferred.service(&vc.feed_wake) {
                    ServiceAction::Idle => spin_loop(),
                    ServiceAction::Woke { woken } => {
                        if woken > 0 {
                            helper_hits.fetch_add(1, Ordering::SeqCst);
                        }
                        helper_serviced.fetch_add(1, Ordering::SeqCst);
                    }
                    ServiceAction::Failed(_) => {
                        helper_failed.fetch_add(1, Ordering::SeqCst);
                        helper_serviced.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
            Ok(())
        });

        // The producer runs on this thread, pinned to the producer CPU.
        let produced = (|| -> Result<Produced, String> {
            let pinned = cpu::pin(plan_ref.producers[0]);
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
                abort.store(true, Ordering::SeqCst);
            }
            let mut out = Produced {
                all: prefaulted(max_attempts as usize),
                hit: prefaulted(hits_wanted as usize),
                hit_mask: if options.floors {
                    floor::touched_bitmap(max_attempts)
                } else {
                    Vec::new()
                },
                offered: 0,
                accepted: 0,
                dropped: 0,
                faults: 0,
                hits: 0,
                wake: WakeCounts::default(),
                helper_zero: 0,
                opposite: 0,
                opposite_kernel_woke: 0,
                settle_ns: SETTLE_START_NS,
                settle_max_ns: SETTLE_START_NS,
                settle_total_ns: 0,
                wall_ns: 0,
            };
            barrier.wait();
            pinned?;
            let (mut producer, tail, vc, sc) = setup?;
            if abort.load(Ordering::SeqCst) {
                return Err("launch aborted".into());
            }
            let mut source = Source::new(spec, 0);
            let start = now_ns();
            let (mut window_attempts, mut window_misses) = (0u64, 0u64);
            while out.hits < hits_wanted && out.offered < max_attempts {
                // Tight handshake, untimed: the consumer has drained the
                // ring and announced that it parks.
                let head = producer.state().head();
                let limit = now_ns() + WAIT_LIMIT_NS;
                while tail.load() != head || sc.feed_parked.load_seq_cst() != 1 {
                    if abort.load(Ordering::Relaxed) || now_ns() > limit {
                        abort.store(true, Ordering::SeqCst);
                        return Err("consumer did not drain and park within 10 s".into());
                    }
                    spin_loop();
                }
                // Give it time to get from the flag store into the kernel.
                spin_until(now_ns() + out.settle_ns);
                out.settle_total_ns += out.settle_ns;

                let serviced_before = helper_serviced.load(Ordering::SeqCst);
                let hits_before = helper_hits.load(Ordering::SeqCst);
                source.prepare(out.offered);
                // A fresh bucket per sample. Direct: full, so the take always
                // succeeds whatever timestamp the publish supplies.
                // Suppressed: empty, with the artificial reference time
                // u64::MAX; no publish timestamp is later than it, so the
                // take can never earn a token, however long this thread is
                // descheduled before the publish reads its clock.
                let mut bucket = match mode {
                    Mode::Direct => TokenBucket::new(now_ns()),
                    Mode::Suppressed => TokenBucket::exhausted(u64::MAX),
                };
                let (elapsed, outcome) = source.timed_publish(
                    &mut producer,
                    &tail,
                    &vc.feed_wake,
                    &sc.feed_parked,
                    &mut bucket,
                    deferred,
                );
                out.offered += 1;
                let action = match outcome {
                    Outcome::Accepted(action) => action,
                    Outcome::Dropped => {
                        out.dropped += 1;
                        continue;
                    }
                    Outcome::Fault => {
                        out.faults += 1;
                        break;
                    }
                };
                out.accepted += 1;
                out.wake.add(action);
                out.all.push(elapsed);
                // A deferred wake is always waited for, outside the timed
                // section, so that the helper's counters stay per sample.
                let helper_woke = if matches!(action, WakeAction::Deferred) {
                    let limit = now_ns() + WAIT_LIMIT_NS;
                    while helper_serviced.load(Ordering::SeqCst) == serviced_before {
                        if now_ns() > limit {
                            abort.store(true, Ordering::SeqCst);
                            return Err("helper did not service a deferred wake".into());
                        }
                        spin_loop();
                    }
                    let woke = helper_hits.load(Ordering::SeqCst) != hits_before;
                    out.helper_zero += u64::from(!woke);
                    woke
                } else {
                    false
                };
                // Kernel hits are attributed by mode only: the producer's
                // own positive FUTEX_WAKE in the direct row, a deferral plus
                // the helper's positive FUTEX_WAKE in the suppressed row.
                // The other mode's action is never a hit; it is counted and
                // makes the row invalid.
                let hit = match (mode, action) {
                    (Mode::Direct, WakeAction::Direct { woken }) => woken > 0,
                    (Mode::Suppressed, WakeAction::Deferred) => helper_woke,
                    (Mode::Direct, WakeAction::Deferred) => {
                        out.opposite += 1;
                        out.opposite_kernel_woke += u64::from(helper_woke);
                        false
                    }
                    (Mode::Suppressed, WakeAction::Direct { woken }) => {
                        out.opposite += 1;
                        out.opposite_kernel_woke += u64::from(woken > 0);
                        false
                    }
                    (_, WakeAction::NotParked | WakeAction::Failed(_)) => false,
                };
                if hit {
                    out.hits += 1;
                    out.hit.push(elapsed);
                    // Index of this sample in `all`, for the floor's replay.
                    let attempt = out.accepted - 1;
                    if let Some(word) = out.hit_mask.get_mut((attempt >> 6) as usize) {
                        *word |= 1 << (attempt & 63);
                    }
                }
                // Adaptive settling: lengthen it while publishes still beat
                // the consumer into the kernel, shorten it when none do.
                window_attempts += 1;
                window_misses += u64::from(!hit);
                if window_attempts == SETTLE_WINDOW {
                    if window_misses * 50 > SETTLE_WINDOW {
                        out.settle_ns = (out.settle_ns * 2).min(SETTLE_MAX_NS);
                    } else if window_misses == 0 {
                        out.settle_ns = (out.settle_ns * 7 / 8).max(250);
                    }
                    out.settle_max_ns = out.settle_max_ns.max(out.settle_ns);
                    (window_attempts, window_misses) = (0, 0);
                }
            }
            out.wall_ns = now_ns() - start;
            // Let the consumer take the last record before stopping it.
            let head = producer.state().head();
            let limit = now_ns() + WAIT_LIMIT_NS;
            while tail.load() != head && now_ns() < limit {
                spin_loop();
            }
            Ok(out)
        })();
        stop.store(true, Ordering::SeqCst);
        // Wake the consumer out of its park so that it sees `stop`.
        if let Ok(vc) = rig_ref.region.control() {
            vc.feed_wake.bump();
            let _ = vc.feed_wake.wake(1);
        }
        let consumed = consumer
            .join()
            .unwrap_or_else(|_| Err("consumer panicked".into()));
        let helped = helper
            .join()
            .unwrap_or_else(|_| Err("helper panicked".into()));
        let produced = produced?;
        helped?;
        let (consumed, parks) = consumed?;
        Ok::<_, String>((produced, consumed, parks))
    })?;
    // The calling thread gets back the affinity it had when it created V.
    drop(affinity);

    let Produced {
        mut all,
        mut hit,
        hit_mask,
        offered,
        accepted,
        dropped,
        faults,
        hits,
        wake,
        helper_zero,
        opposite,
        opposite_kernel_woke,
        settle_ns,
        settle_max_ns,
        settle_total_ns,
        wall_ns,
    } = produced;
    let helper_failures = helper_failed.load(Ordering::SeqCst);
    let valid = dropped == 0
        && faults == 0
        && opposite == 0
        && wake.failed == 0
        && helper_failures == 0
        && consumed.records == accepted
        && consumed.corrupt == 0
        && consumed.faults == 0
        && consumed.lost_records == 0;
    let reached = hits >= hits_wanted;
    // Opt-in memcpy floor, after the primary phase has finished: one copy
    // per accepted attempt, and the exact kernel-hit subset of them.
    let floor = options.floors.then(|| {
        floor::wake_floor(
            &rig,
            &plan,
            spec,
            options.ring_bytes,
            accepted,
            hits,
            &hit_mask,
        )
    });
    let mut row = json!({
        "row": match mode {
            Mode::Direct => "wake_direct",
            Mode::Suppressed => "wake_suppressed",
        },
        "label": "ring-level microbenchmark: publish to a consumer asleep in FUTEX_WAIT on the \
                  shared (non-private) wake word in V",
        "valid": valid,
        "producers": 1,
        "record": spec.json(),
        "budget_conditioning": match mode {
            Mode::Direct => "artificial: a full TokenBucket for every sample, so every publish \
                             that sees feed_parked takes the direct wake (bump + FUTEX_WAKE)",
            Mode::Suppressed => "artificial: TokenBucket::exhausted(u64::MAX) for every sample. \
                                 The reference time u64::MAX is not a clock reading: no \
                                 publish timestamp is later, so the bucket cannot refill and \
                                 every publish that sees feed_parked defers; a pinned helper \
                                 thread spins on DeferredWake::service and performs the real \
                                 FUTEX_WAKE outside the producer's timed section",
        },
        "attempts": offered,
        "attempts_by_action": {
            "dropped_ring_full": dropped,
            "producer_fault": faults,
            "accepted_not_parked": wake.not_parked,
            "accepted_direct_wake_kernel_woke_1": wake.direct_hit,
            "accepted_direct_wake_kernel_woke_0": wake.direct_zero,
            "accepted_deferred_to_helper": wake.deferred,
            "accepted_futex_wake_failed": wake.failed,
        },
        "opposite_action": {
            "what": match mode {
                Mode::Direct => "deferred to the helper although the bucket was full",
                Mode::Suppressed => "direct FUTEX_WAKE by the producer although the bucket \
                                     was empty",
            },
            "count": opposite,
            "of_which_kernel_woke_1": opposite_kernel_woke,
            "note": "never counted as kernel hits; any makes the row invalid. They remain in \
                     latency_all_accepted",
        },
        "timed_section": "as the publish row: clock, clock (publish_ns), offer, typed encode \
                          straight into the reservation's ring words, commit, \
                          wake_after_publish, clock",
        "kernel_hit": match mode {
            Mode::Direct => "only: the producer's own FUTEX_WAKE returned a positive count",
            Mode::Suppressed => "only: the publish deferred and the helper's FUTEX_WAKE for \
                                 that publish returned a positive count",
        },
        "offered": offered,
        "accepted": accepted,
        "dropped": dropped,
        "consumed": consumed.records,
        "producer_faults": faults,
        "kernel_hits": hits,
        "kernel_hits_wanted": hits_wanted,
        "kernel_hits_target_reached": reached,
        "shortfall_note": if reached {
            Value::Null
        } else {
            json!(format!(
                "only {hits} of {hits_wanted} publishes found the consumer asleep within the \
                 {max_attempts}-attempt limit; the others raced its way into the kernel"
            ))
        },
        "accepted_without_kernel_hit": accepted - hits,
        "wake_branch": wake.json(),
        "helper": {
            "serviced": helper_serviced.load(Ordering::SeqCst),
            "futex_wake_woke_1": helper_hits.load(Ordering::SeqCst),
            "futex_wake_woke_0_for_a_sample": helper_zero,
            "futex_wake_failed": helper_failures,
            "deferred_total": deferred.deferred(),
        },
        "consumer_parks": {
            "ready_without_syscall": parks.ready,
            "futex_wait_woken": parks.woken,
            "futex_wait_eagain": parks.eagain,
            "futex_wait_timed_out": parks.timed_out,
            "futex_wait_other": parks.other,
        },
        "consumer": consumed.json(),
        "settle": {
            "method": "busy wait after feed_parked is seen, adapted every 1024 attempts: \
                       doubled when more than 2% missed the sleeper, reduced by 1/8 when none \
                       did",
            "final_ns": settle_ns,
            "max_ns": settle_max_ns,
            "mean_ns": if offered == 0 { 0.0 } else { settle_total_ns as f64 / offered as f64 },
            "cap_ns": SETTLE_MAX_NS,
        },
        "wall_s": wall_ns as f64 / 1e9,
        "offered_per_s": offered as f64 / (wall_ns as f64 / 1e9),
        "latency_all_accepted": quantiles_json(&mut all),
        "latency_kernel_hits": quantiles_json(&mut hit),
        "pin_map": plan.json(),
        "region": rig.json(),
    });
    floor::attach(&mut row, floor);
    Ok(row)
}
