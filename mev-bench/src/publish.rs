//! Ring-level producer cost: stamp, typed encode, copy, publish and the
//! wake-after-publish branch, with a spinning consumer. Also the ring-full
//! (drop) row.

use {
    crate::{
        Options,
        cpu::{self, Plan},
        floor, perfctl,
        rig::{
            Consumed, Outcome, RecordSpec, Rig, Sink, Source, WakeCounts, announce_ready,
            has_credit, spin_mode_note,
        },
        stats::{now_ns, prefaulted, quantiles_json, spin_until},
    },
    mev_api::park::{DeferredWake, TokenBucket},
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

struct ProducerResult {
    cpu: usize,
    quota: u64,
    samples: Vec<u64>,
    offered: u64,
    accepted: u64,
    dropped: u64,
    faults: u64,
    credit_waits: u64,
    late: u64,
    wake: WakeCounts,
    start_ns: u64,
    end_ns: u64,
}

/// `producers` rings, one pinned producer each, one pinned consumer that
/// sweeps all of them. Exactly `total` records are offered: the remainder
/// of an uneven division goes to the first producers.
pub fn run_publish(
    options: &Options,
    producers: usize,
    record_bytes: u32,
    total: u64,
) -> Result<Value, String> {
    let spec = RecordSpec::new(record_bytes)?;
    let plan = cpu::plan(producers, &options.cpus)?;
    // With floors enabled, V is first-touched from the first producer CPU
    // (set-up only; the affinity is restored before any thread is spawned).
    let rig = floor::pinned_setup(options.floors, plan.producers[0], || {
        Rig::new(producers as u32, options.ring_bytes)
    })?;
    announce_ready(&rig)?;
    // Every producer gets `total / producers` records and the first
    // `total % producers` of them one more, so exactly `total` are offered.
    let base = total / producers as u64;
    let extra = total % producers as u64;
    if base == 0 {
        return Err(format!(
            "{total} samples cannot give each of {producers} producers at least one record"
        ));
    }
    let quota = move |index: usize| base + u64::from((index as u64) < extra);
    // 0 = closed loop.
    let interval_ns = 1_000_000_000u64
        .checked_div(options.rate_per_producer)
        .unwrap_or(0);

    let barrier = Barrier::new(producers + 1);
    let pin_failed = AtomicBool::new(false);
    let producers_done = AtomicU64::new(0);
    let deferred = DeferredWake::new();
    let (rig, plan_ref, barrier, pin_failed, producers_done, deferred) = (
        &rig,
        &plan,
        &barrier,
        &pin_failed,
        &producers_done,
        &deferred,
    );

    // Optional external counter control around the real loops; inert unless
    // selected.
    let bracket = perfctl::Bracket::new(options.perf.as_ref(), producers + 1);
    let bracket = &bracket;

    let outcome = thread::scope(|scope| {
        let consumer = scope.spawn(move || -> Result<(Consumed, u64), String> {
            let pinned = cpu::pin(plan_ref.consumer);
            let sinks: Result<Vec<Sink>, String> = (0..producers as u32)
                .map(|ring| {
                    rig.runner
                        .take_ring(ring)
                        .map(Sink::new)
                        .map_err(|e| format!("take ring {ring}: {e:?}"))
                })
                .collect();
            if pinned.is_err() || sinks.is_err() {
                pin_failed.store(true, Ordering::SeqCst);
            }
            if !bracket.pass(barrier.wait()) {
                pin_failed.store(true, Ordering::SeqCst);
            }
            pinned?;
            let mut sinks = sinks?;
            if pin_failed.load(Ordering::SeqCst) {
                return Err("launch aborted".into());
            }
            let mut out = Consumed::default();
            loop {
                let done = producers_done.load(Ordering::Acquire) == producers as u64;
                let mut taken = 0;
                for sink in sinks.iter_mut() {
                    taken += sink.drain(64, &mut out);
                }
                if taken == 0 {
                    if out.faults != 0 {
                        // Stops producers that wait for credit.
                        pin_failed.store(true, Ordering::SeqCst);
                        break;
                    }
                    if done {
                        break;
                    }
                    spin_loop();
                }
            }
            let mirror = sinks.iter().map(|sink| sink.ring.dropped()).sum();
            Ok((out, mirror))
        });

        let handles: Vec<_> = (0..producers)
            .map(|index| {
                let cpu = plan_ref.producers[index];
                let per_producer = quota(index);
                scope.spawn(move || -> Result<ProducerResult, String> {
                    let pinned = cpu::pin(cpu);
                    let setup = (|| {
                        let ring = index as u32;
                        let producer = rig
                            .region
                            .take_ring_producer(ring)
                            .map_err(|e| format!("take producer {ring}: {e:?}"))?;
                        let tail = rig
                            .session
                            .ring_tail(ring)
                            .map_err(|e| format!("tail {ring}: {e:?}"))?;
                        let vc = rig.region.control().map_err(|e| format!("{e:?}"))?;
                        let sc = rig.session.control().map_err(|e| format!("{e:?}"))?;
                        Ok::<_, String>((producer, tail, vc, sc))
                    })();
                    let samples = prefaulted(per_producer as usize);
                    let mut source = Source::new(spec, index);
                    if pinned.is_err() || setup.is_err() {
                        pin_failed.store(true, Ordering::SeqCst);
                    }
                    if !bracket.pass(barrier.wait()) {
                        pin_failed.store(true, Ordering::SeqCst);
                    }
                    let finish = |result| {
                        producers_done.fetch_add(1, Ordering::AcqRel);
                        result
                    };
                    if let Err(error) = pinned {
                        return finish(Err(error));
                    }
                    let (mut producer, tail, vc, sc) = match setup {
                        Ok(parts) => parts,
                        Err(error) => return finish(Err(error)),
                    };
                    if pin_failed.load(Ordering::SeqCst) {
                        return finish(Err("launch aborted".into()));
                    }
                    let mut result = ProducerResult {
                        cpu,
                        quota: per_producer,
                        samples,
                        offered: 0,
                        accepted: 0,
                        dropped: 0,
                        faults: 0,
                        credit_waits: 0,
                        late: 0,
                        wake: WakeCounts::default(),
                        start_ns: now_ns(),
                        end_ns: 0,
                    };
                    let mut bucket = TokenBucket::new(result.start_ns);
                    for seq in 0..per_producer {
                        if interval_ns != 0 {
                            let due = result.start_ns + seq * interval_ns;
                            if now_ns() > due + interval_ns {
                                result.late += 1;
                            }
                            spin_until(due);
                        }
                        // Private credit, outside the timed section: the
                        // offer below cannot find the ring full.
                        if !has_credit(&mut producer, &tail, spec) {
                            result.credit_waits += 1;
                            while !has_credit(&mut producer, &tail, spec) {
                                if pin_failed.load(Ordering::Relaxed) {
                                    // The consumer stopped on a fault.
                                    result.faults += 1;
                                    break;
                                }
                                spin_loop();
                            }
                            if result.faults != 0 {
                                break;
                            }
                        }
                        source.prepare(seq);
                        let (elapsed, outcome) = source.timed_publish(
                            &mut producer,
                            &tail,
                            &vc.feed_wake,
                            &sc.feed_parked,
                            &mut bucket,
                            deferred,
                        );
                        result.offered += 1;
                        match outcome {
                            Outcome::Accepted(action) => {
                                result.accepted += 1;
                                result.wake.add(action);
                                // Only accepted records have a latency.
                                result.samples.push(elapsed);
                            }
                            Outcome::Dropped => result.dropped += 1,
                            Outcome::Fault => {
                                result.faults += 1;
                                break;
                            }
                        }
                    }
                    result.end_ns = now_ns();
                    finish(Ok(result))
                })
            })
            .collect();

        let results: Vec<Result<ProducerResult, String>> = handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err("producer panicked".into()))
            })
            .collect();
        let consumed = consumer
            .join()
            .unwrap_or_else(|_| Err("consumer panicked".into()));
        let results: Result<Vec<ProducerResult>, String> = results.into_iter().collect();
        match (results, consumed) {
            (Ok(results), Ok((consumed, mirror))) => Ok((results, consumed, mirror)),
            (Err(error), _) | (_, Err(error)) => Err(error),
        }
    });
    // Every thread is joined: close the counter window before anything else.
    bracket.finish()?;
    let (results, consumed, dropped_mirror) = outcome?;

    // Opt-in memcpy floor, after the primary phase has finished and while V
    // is still mapped: the same CPUs, quotas and pacing.
    let floor = options.floors.then(|| {
        let quotas: Vec<u64> = (0..producers).map(quota).collect();
        floor::publish_floor(
            rig,
            plan_ref,
            spec,
            &quotas,
            options.ring_bytes,
            interval_ns,
        )
    });

    let mut all = Vec::with_capacity(total as usize);
    let (mut offered, mut accepted, mut dropped, mut faults) = (0u64, 0u64, 0u64, 0u64);
    let (mut credit_waits, mut late) = (0u64, 0u64);
    let mut wake = WakeCounts::default();
    let mut per_producer_json = Vec::new();
    let start = results.iter().map(|r| r.start_ns).min().unwrap_or(0);
    let end = results.iter().map(|r| r.end_ns).max().unwrap_or(0);
    for result in &results {
        offered += result.offered;
        accepted += result.accepted;
        dropped += result.dropped;
        faults += result.faults;
        credit_waits += result.credit_waits;
        late += result.late;
        wake.merge(&result.wake);
        all.extend_from_slice(&result.samples);
        let secs = (result.end_ns - result.start_ns) as f64 / 1e9;
        per_producer_json.push(json!({
            "cpu": result.cpu,
            "requested": result.quota,
            "offered": result.offered,
            "accepted": result.accepted,
            "dropped": result.dropped,
            "credit_waits": result.credit_waits,
            "elapsed_s": secs,
            "offered_per_s": result.offered as f64 / secs,
        }));
    }
    let wall_s = (end - start) as f64 / 1e9;
    let valid = dropped == 0
        && faults == 0
        && consumed.records == accepted
        && consumed.corrupt == 0
        && consumed.faults == 0
        && consumed.lost_records == 0
        && offered == total
        && accepted == total;
    let mut row = json!({
        "row": "publish",
        "label": "ring-level microbenchmark: stamp + typed encode + copy + publish + wake branch; \
                  not the production tap (no filter, no hooks)",
        "valid": valid,
        "producers": producers,
        "record": spec.json(),
        "timed_section": "clock read, clock read (publish_ns), RingProducer::offer, \
                          encode_account_write_direct into the reservation (prefix, fixed \
                          account fields and account data appended straight into V's \
                          unpublished ring words), Reservation::commit (last word, zero tail, \
                          header and SeqCst head store), wake_after_publish, clock read",
        "copies_per_record": "producer: data -> V ring (one copy, relaxed atomic word stores, \
                              no private staging); consumer: V ring -> private scratch",
        "consumer_mode": spin_mode_note(),
        "pacing": if interval_ns == 0 {
            json!("closed loop: as fast as private credit allows")
        } else {
            json!({"rate_per_producer_per_s": options.rate_per_producer, "late_starts": late})
        },
        "warm_up": "none excluded: every accepted record is a sample",
        "source_note": "artificial producer-private ACCOUNT_WRITE sources, one per independent \
                        ring; not the validator's ring ownership",
        "requested": total,
        "distribution": "requested / producers each; the first requested % producers \
                         producers offer one more",
        "offered": offered,
        "accepted": accepted,
        "dropped": dropped,
        "consumed": consumed.records,
        "producer_faults": faults,
        "ring_dropped_counter_seen_by_runner": dropped_mirror,
        "credit_waits_untimed": credit_waits,
        "consumer": consumed.json(),
        "wake_branch": wake.json(),
        "wall_s": wall_s,
        "offered_per_s_total": offered as f64 / wall_s,
        "accepted_bytes_per_s_total": accepted as f64 * f64::from(spec.record_bytes) / wall_s,
        "latency_accepted": quantiles_json(&mut all),
        "per_producer": per_producer_json,
        "pin_map": plan.json(),
        "region": rig.json(),
    });
    if let Some(perf) = bracket.json() {
        floor::attach_named(&mut row, "perf_control", perf);
    }
    floor::attach(&mut row, floor);
    Ok(row)
}

/// The ring-full path: the ring is filled while the consumer is held, then
/// `total` further records are offered and every one is dropped. The
/// consumer is released afterwards and drains the prefill; it must report
/// exactly the dropped records as lost.
pub fn run_full(options: &Options, record_bytes: u32, total: u64) -> Result<Value, String> {
    let spec = RecordSpec::new(record_bytes)?;
    let plan: Plan = cpu::plan(1, &options.cpus)?;
    let rig = floor::pinned_setup(options.floors, plan.producers[0], || {
        Rig::new(1, options.ring_bytes)
    })?;
    announce_ready(&rig)?;
    let barrier = Barrier::new(2);
    let release = AtomicBool::new(false);
    let prefilled = AtomicU64::new(0);
    let deferred = DeferredWake::new();
    let (rig_ref, plan_ref, barrier, release, prefilled, deferred) =
        (&rig, &plan, &barrier, &release, &prefilled, &deferred);

    struct Full {
        samples: Vec<u64>,
        prefill: u64,
        offered: u64,
        accepted: u64,
        dropped: u64,
        faults: u64,
        ring_dropped: u64,
        wall_ns: u64,
    }

    let (full, consumed, mirror) = thread::scope(|scope| {
        let consumer = scope.spawn(move || -> Result<(Consumed, u64), String> {
            let pinned = cpu::pin(plan_ref.consumer);
            let ring = rig_ref.runner.take_ring(0).map_err(|e| format!("{e:?}"));
            barrier.wait();
            pinned?;
            let mut sink = Sink::new(ring?);
            while !release.load(Ordering::Acquire) {
                spin_loop();
            }
            let want = prefilled.load(Ordering::Acquire);
            let mut out = Consumed::default();
            let deadline = now_ns() + 60_000_000_000;
            // Drain the prefill, then keep polling until the trailing loss
            // has been reported (or nothing more can come).
            let mut idle = 0u32;
            while out.faults == 0 && now_ns() < deadline {
                if sink.drain(64, &mut out) == 0 {
                    idle += 1;
                    if out.records >= want && idle > 1000 {
                        break;
                    }
                } else {
                    idle = 0;
                }
            }
            Ok((out, sink.ring.dropped()))
        });
        let producer = scope.spawn(move || -> Result<Full, String> {
            let pinned = cpu::pin(plan_ref.producers[0]);
            let samples = prefaulted(total as usize);
            barrier.wait();
            let run = (|| {
                pinned?;
                let mut producer = rig_ref
                    .region
                    .take_ring_producer(0)
                    .map_err(|e| format!("{e:?}"))?;
                let tail = rig_ref.session.ring_tail(0).map_err(|e| format!("{e:?}"))?;
                let vc = rig_ref.region.control().map_err(|e| format!("{e:?}"))?;
                let sc = rig_ref.session.control().map_err(|e| format!("{e:?}"))?;
                let mut source = Source::new(spec, 0);
                let mut bucket = TokenBucket::new(now_ns());
                let mut full = Full {
                    samples,
                    prefill: 0,
                    offered: 0,
                    accepted: 0,
                    dropped: 0,
                    faults: 0,
                    ring_dropped: 0,
                    wall_ns: 0,
                };
                // Prefill by credit, so the prefill itself drops nothing.
                while has_credit(&mut producer, &tail, spec) {
                    source.prepare(full.prefill);
                    let (_, outcome) = source.timed_publish(
                        &mut producer,
                        &tail,
                        &vc.feed_wake,
                        &sc.feed_parked,
                        &mut bucket,
                        deferred,
                    );
                    if !matches!(outcome, Outcome::Accepted(_)) {
                        return Err(format!("prefill: {outcome:?}"));
                    }
                    full.prefill += 1;
                }
                let start = now_ns();
                for index in 0..total {
                    source.prepare(full.prefill + index);
                    let (elapsed, outcome) = source.timed_publish(
                        &mut producer,
                        &tail,
                        &vc.feed_wake,
                        &sc.feed_parked,
                        &mut bucket,
                        deferred,
                    );
                    full.offered += 1;
                    match outcome {
                        Outcome::Dropped => {
                            full.dropped += 1;
                            full.samples.push(elapsed);
                        }
                        Outcome::Accepted(_) => full.accepted += 1,
                        Outcome::Fault => {
                            full.faults += 1;
                            break;
                        }
                    }
                }
                full.wall_ns = now_ns() - start;
                full.ring_dropped = producer.state().dropped();
                prefilled.store(full.prefill, Ordering::Release);
                Ok(full)
            })();
            release.store(true, Ordering::Release);
            run
        });
        let full = producer
            .join()
            .unwrap_or_else(|_| Err("producer panicked".into()));
        // Released on every path above; join cannot hang.
        let consumed = consumer
            .join()
            .unwrap_or_else(|_| Err("consumer panicked".into()));
        match (full, consumed) {
            (Ok(full), Ok((consumed, mirror))) => Ok((full, consumed, mirror)),
            (Err(error), _) | (_, Err(error)) => Err(error),
        }
    })?;

    // Opt-in floors, after the primary phase has finished.
    let floor = options.floors.then(|| {
        floor::full_floor(
            rig_ref,
            plan_ref,
            spec,
            options.ring_bytes,
            total,
            full.prefill,
        )
    });

    let mut samples = full.samples;
    let wall_s = full.wall_ns as f64 / 1e9;
    let valid = full.accepted == 0
        && full.faults == 0
        && full.dropped == full.offered
        && full.ring_dropped == full.dropped
        && mirror == full.dropped
        && consumed.records == full.prefill
        && consumed.lost_records == full.dropped
        && consumed.corrupt == 0
        && consumed.faults == 0;
    let mut row = json!({
        "row": "full_drop",
        "label": "ring-level microbenchmark of the ring-full path: every measured offer is a drop",
        "valid": valid,
        "producers": 1,
        "record": spec.json(),
        "timed_section": "clock read, clock read (publish_ns), RingProducer::offer returning \
                          Full (drop counted and mirrored), clock read; nothing is encoded",
        "prefill": {
            "accepted": full.prefill,
            "dropped": 0,
            "consumed_after_release": consumed.records,
            "note": "prefill records are not samples",
        },
        "offered": full.offered,
        "accepted": full.accepted,
        "dropped": full.dropped,
        "consumed": 0,
        "consumed_note": "none of the measured offers can be consumed; the consumer reports \
                          them as lost",
        "lost_records_reported_by_consumer": consumed.lost_records,
        "loss_events": consumed.loss_events,
        "ring_dropped_counter_producer": full.ring_dropped,
        "ring_dropped_counter_seen_by_runner": mirror,
        "producer_faults": full.faults,
        "consumer": consumed.json(),
        "wall_s": wall_s,
        "offered_per_s": full.offered as f64 / wall_s,
        "latency_dropped": quantiles_json(&mut samples),
        "pin_map": plan.json(),
        "region": rig.json(),
    });
    floor::attach(&mut row, floor);
    Ok(row)
}
