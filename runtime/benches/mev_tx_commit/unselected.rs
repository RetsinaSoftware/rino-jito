// `--unselected`: the bench's fixture under a subscription that does not
// select its transaction (design 26.4). Included into `imp` of
// `../mev_tx_commit.rs`; shares its helpers.
//
// The same bank, transaction, real execution, host, attached session,
// CPUs, warm-up count and bracket as a selected run of the same variant;
// only the subscription differs: one owner program and one account that
// the transfer does not touch. Every call is then the real gate, tap and
// lookup of a transaction nothing selects, and the expected outcome is
// another one: no record on any pool ring, no `commit_seq` reserved, no
// pool ring claimed, nothing published, charged, dropped or woken, and
// `taps == filtered ==` the timed calls. The producer is not paced (there
// is no record to wait for); the consumer polls the pool ring throughout
// and fails the run on anything it finds.

// `UNSELECTED_OWNER`, `UNSELECTED_ACCOUNT` and the pool-ring `watch` are
// in `lean.rs`, shared with the acceptance driver.

/// The producer of an unselected run: as [`producer`], without pacing,
/// fixed-prefix export or records to wait for.
fn producer_unselected<R: Route>(
    route: &R,
    fixture: &Fixture,
    host: &Host,
    options: &Options,
    shared: &Shared,
    to_main: &Sender<FromProducer>,
    from_main: &Receiver<ToProducer>,
) -> Result<ProducerReport, String> {
    let bank = &fixture.bank;
    let slot = bank.slot();
    let bank_id = bank.bank_id();
    let feature_set = &*bank.feature_set;
    let txs = fixture.txs.as_slice();
    let indexes = TransactionIndexes::CommittedFrom(0);
    let wait = Duration::from_secs(120);
    let mut phases = vec![("producer_start", now_ns())];

    // Sampled routes: the explicit seed before anything else.
    let sampler_seeded = prepare_sampler(route, options)?;
    // The service-window route: its transition log, reserved before the
    // first windowed call, and the state right after.
    let window_seeded = route.prepare_window(host)?;

    let results = execute(fixture)?;
    let oracle = tx_bench::staged_oracle(slot, bank_id, feature_set, &txs[0], &results[0], indexes)
        .ok_or("no oracle: no attached session")?;
    to_main
        .send(FromProducer::Oracle(Box::new(oracle)))
        .map_err(|_| "main is gone")?;
    phases.push(("executed", now_ns()));

    // The bank's own commit of the same transaction: its tap filters it.
    commit_anchor(fixture)?;
    to_main
        .send(FromProducer::AnchorCommitted)
        .map_err(|_| "main is gone")?;
    phases.push(("anchor_committed", now_ns()));

    match from_main.recv_timeout(wait) {
        Ok(ToProducer::Replay) => {}
        _ => return Err("expected the replay command".to_string()),
    }
    route.publish(slot, bank_id, feature_set, txs, &results, indexes);
    to_main
        .send(FromProducer::Replayed)
        .map_err(|_| "main is gone")?;
    phases.push(("replayed", now_ns()));

    let Ok(ToProducer::Run { warm, .. }) = from_main.recv_timeout(wait) else {
        return Err("expected the run command".to_string());
    };
    phases.push(("run_received", now_ns()));
    if options.pin {
        pin(options.producer_cpu)?;
    }
    let mut samples = vec![u32::MAX; options.count];
    let clock_pair_ns = clock_pair();

    phases.push(("warmup_start", now_ns()));
    for _ in 0..warm {
        route.publish(slot, bank_id, feature_set, txs, &results, indexes);
    }
    phases.push(("warmup_calls_end", now_ns()));
    // The declared phase (the service-window route only).
    let window_phase = window_phase(route, host, options, shared, &mut phases)?;

    let status = host.status();
    let before = status.totals;
    let zero_wakes_before = status.direct_zero_wakes;
    let usage_before = thread_usage();
    let mut sample_overflows = 0u64;
    let mut sum_ns = 0u64;
    let mut max_ns = 0u64;
    let sampler_before = route.sampler_state();
    let window_before = route.window_read(host);
    marker(options, b"MEV_TX_COMMIT_TIMED_BEGIN");
    let timed_start_ns = now_ns();
    for sample in samples.iter_mut() {
        let t0 = now_ns();
        route.publish(slot, bank_id, feature_set, txs, &results, indexes);
        let t1 = now_ns();
        let elapsed = t1.wrapping_sub(t0);
        sum_ns = sum_ns.wrapping_add(elapsed);
        max_ns = max_ns.max(elapsed);
        *sample = match u32::try_from(elapsed) {
            Ok(elapsed) => elapsed,
            Err(_) => {
                sample_overflows = sample_overflows.wrapping_add(1);
                u32::MAX
            }
        };
    }
    let timed_end_ns = now_ns();
    marker(options, b"MEV_TX_COMMIT_TIMED_END");
    let sampler_after = route.sampler_state();
    let window_after = route.window_read(host);
    let usage_after = thread_usage();
    let status = host.status();
    let window_log = route.window_log();
    shared.finished.0.store(true, Release);
    phases.push(("timed_start", timed_start_ns));
    phases.push(("timed_end", timed_end_ns));
    phases.push(("producer_end", now_ns()));
    Ok(ProducerReport {
        cpu: current_cpu(),
        samples,
        sample_overflows,
        sum_ns,
        max_ns,
        timed_start_ns,
        timed_end_ns,
        clock_pair_ns,
        before,
        after: status.totals,
        zero_wakes_before,
        zero_wakes_after: status.direct_zero_wakes,
        usage_before,
        usage_after,
        sampler_seeded,
        sampler_before,
        sampler_after,
        window_seeded,
        window_before,
        window_after,
        window_log,
        window_phase,
        phases,
    })
}

fn run_unselected<R: Route>(route: &R, options: &Options) -> Result<Value, String> {
    if options.pin {
        pin(options.helper_cpu)?;
    }
    let data_len = fixture_data_len(options)?;
    let fixture = fixture(options.fixture, data_len);

    // The host exactly as a selected run configures it.
    let dir = TestDir::new();
    let mut host_config = config(&dir);
    host_config.layout.feed_ring_count = FIRST_POOL_RING + 1;
    host_config.layout.feed_ring_bytes = options.ring_bytes;
    host_config.limits = mev_api::layout::Limits {
        max_account_bytes: 1 << 20,
        ..mev_api::layout::Limits::default()
    };
    let tap_share_ppm = host_config.timing.tap_share_ppm;
    let tap_share_window_ns = host_config.timing.tap_share_window_ns;
    host_config.status_cpu = options.status_cpu;
    let host_mode = route.host_mode();
    let host: Arc<Host> = start_host(host_mode, host_config)?;
    mev_host::install(&host);
    let mut runner = attach(&host, &dir.socket());
    let generation = runner.generation;
    let pool = runner.ring(FIRST_POOL_RING);
    let mut events = runner.ring(RING_EVENTS);
    runner.subscribe_with(1, 0, u32::MAX, &[UNSELECTED_OWNER], &[UNSELECTED_ACCOUNT]);
    wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
    wait_until("the hook gate", mev::enabled);
    let mut feed = Feed {
        runner,
        pool,
        events,
    };
    let at_start = host.status();
    let tail_start = host.session_ring_tail(generation, FIRST_POOL_RING);

    let shared = Shared {
        verified: Line(AtomicU64::new(0)),
        abort: Line(AtomicBool::new(false)),
        finished: Line(AtomicBool::new(false)),
    };
    let (to_main, from_producer) = channel::<FromProducer>();
    let (to_producer, from_main) = channel::<ToProducer>();
    let wait = Duration::from_secs(120);
    // The warm-up count of a selected run of the same `--record-bytes`.
    let laps = (2 * options.ring_bytes).div_ceil(u64::from(options.record_bytes));
    let warm = laps + 1024 + options.warmup_extra;
    let count = options.count as u64;

    let fixture = &fixture;
    let shared = &shared;
    let producer_host: &Host = &host;
    let outcome = thread::scope(|scope| {
        let producer_thread = scope.spawn(move || {
            let report = producer_unselected::<R>(
                route,
                fixture,
                producer_host,
                options,
                shared,
                &to_main,
                &from_main,
            );
            if report.is_err() {
                shared.abort.0.store(true, Release);
            }
            report
        });
        let watched = (|| -> Result<(Value, WatchReport), String> {
            let Ok(FromProducer::Oracle(oracle)) = from_producer.recv_timeout(wait) else {
                return Err("no oracle from the producer".to_string());
            };
            if oracle.selected || oracle.simple_vote {
                return Err(format!(
                    "the transaction is not an unselected non-vote: selected {}, simple vote {}",
                    oracle.selected, oracle.simple_vote
                ));
            }
            if (oracle.filter_owner_programs, oracle.filter_accounts) != (1, 1) {
                return Err("the subscription is not one owner and one account".to_string());
            }
            // Keys, header, instruction, stored accounts and the lookups by
            // role on the once-per-key decision (nothing selected).
            let geometry = check_geometry(fixture, &oracle, false)?;
            match from_producer.recv_timeout(wait) {
                Ok(FromProducer::AnchorCommitted) => {}
                _ => return Err("the anchor was not committed".to_string()),
            }
            to_producer
                .send(ToProducer::Replay)
                .map_err(|_| "the producer is gone")?;
            match from_producer.recv_timeout(wait) {
                Ok(FromProducer::Replayed) => {}
                _ => return Err("the replay did not run".to_string()),
            }
            let setup = json!({
                "event": "verified_setup",
                "expected_outcome": "no-match",
                "plan": {
                    "selected": oracle.selected,
                    "simple_vote": oracle.simple_vote,
                    "stored_accounts": oracle.stored_accounts,
                },
                "filter": {
                    "sub_version": oracle.filter_sub_version,
                    "owner_programs": oracle.filter_owner_programs,
                    "accounts": oracle.filter_accounts,
                    "owner": hex(&UNSELECTED_OWNER),
                    "account": hex(&UNSELECTED_ACCOUNT),
                    "selected_by": "nothing: neither key is touched by the transfer",
                },
                "fixture": geometry,
                "run": {
                    "warm_calls": warm,
                    "timed_calls": count,
                    "paced": false,
                },
            });
            emit(&setup);
            to_producer
                .send(ToProducer::Run { warm, window: 1 })
                .map_err(|_| "the producer is gone")?;
            if options.pin {
                pin(options.consumer_cpu)?;
            }
            let report = watch(&mut feed, shared)?;
            Ok((setup, report))
        })();
        if watched.is_err() {
            shared.abort.0.store(true, Release);
        }
        drop(to_producer);
        let produced = producer_thread
            .join()
            .unwrap_or_else(|_| Err("the producer panicked".to_string()));
        (watched, produced)
    });
    let (watched, produced) = outcome;
    let (mut produced, (setup, watched)) = match (produced, watched) {
        (Ok(produced), Ok(watched)) => (produced, watched),
        (Err(producer), Err(consumer)) => {
            return Err(format!("producer: {producer}; consumer: {consumer}"));
        }
        (Err(producer), Ok(_)) => return Err(format!("producer: {producer}")),
        (Ok(_), Err(consumer)) => return Err(format!("consumer: {consumer}")),
    };

    thread::sleep(Duration::from_millis(20));
    let extra = !matches!(feed.pool.poll(), Ok(FeedPoll::Empty | FeedPoll::Inactive));
    let tail_end = host.session_ring_tail(generation, FIRST_POOL_RING);
    let at_end = host.status();
    let ring_dropped = feed.pool.dropped();

    let before = produced.before;
    let after = produced.after;
    let timed = |field: fn(&FeedTotals) -> u64| field(&after).wrapping_sub(field(&before));
    let session =
        |field: fn(&FeedTotals) -> u64| field(&at_end.totals).wrapping_sub(field(&at_start.totals));
    let mut failures = Vec::new();
    let mut check = |ok: bool, what: &str| {
        if !ok {
            failures.push(what.to_string());
        }
    };
    check(!extra, "nothing on the pool ring after the run");
    check(
        timed(|t: &FeedTotals| t.taps) == count,
        "one tap per timed call",
    );
    check(
        timed(|t: &FeedTotals| t.filtered) == count,
        "one filtered transaction per timed call",
    );
    type Field = fn(&FeedTotals) -> u64;
    let zero: [(&str, Field); 11] = [
        ("published", |t: &FeedTotals| t.published),
        ("bytes", |t: &FeedTotals| t.bytes),
        ("call_bytes", |t: &FeedTotals| t.call_bytes),
        ("truncated", |t: &FeedTotals| t.truncated),
        ("floor_summaries", |t: &FeedTotals| t.floor_summaries),
        ("dropped_ring_full", |t: &FeedTotals| t.dropped_ring_full),
        ("dropped_no_ring", |t: &FeedTotals| t.dropped_no_ring),
        ("stale", |t: &FeedTotals| t.stale),
        ("wakes", |t: &FeedTotals| t.wakes),
        ("wakes_deferred", |t: &FeedTotals| t.wakes_deferred),
        ("tx_commit_plan_fallback_calls", |t: &FeedTotals| {
            t.tx_commit_plan_fallback_calls
        }),
    ];
    for (name, field) in zero {
        check(timed(field) == 0, &format!("timed {name} is zero"));
        check(session(field) == 0, &format!("session {name} is zero"));
    }
    // The anchor's commit and the replay are filtered as well.
    check(
        session(|t: &FeedTotals| t.filtered) == warm + count + 2,
        "every call of the session filtered its transaction",
    );
    check(
        at_end.commit_seq == at_start.commit_seq,
        "no commit_seq was reserved",
    );
    check(
        at_start.pool_rings_claimed == 0 && at_end.pool_rings_claimed == 0,
        "no pool ring was claimed",
    );
    check(tail_end == tail_start, "the pool ring's tail did not move");
    check(ring_dropped == 0, "the ring's own drop counter is zero");
    check(
        produced.zero_wakes_after == produced.zero_wakes_before,
        "no wake step",
    );
    check(
        at_end.attached && at_end.generation == generation,
        "the session stayed attached",
    );
    check(
        produced.sample_overflows == 0,
        "no sample exceeded u32 nanoseconds",
    );
    check(watched.polls > 0, "the consumer polled");

    if let Some(path) = &options.samples_out {
        let mut bytes = Vec::with_capacity(produced.samples.len() * 4);
        for sample in &produced.samples {
            bytes.extend_from_slice(&sample.to_le_bytes());
        }
        std::fs::write(path, bytes).map_err(|error| format!("{path}: {error}"))?;
    }
    // The windowed schedule needs the samples in call order.
    let window_schedule = window_schedule_for(
        host_mode,
        options,
        &mut produced,
        tap_share_window_ns,
        &mut failures,
    );
    let samples = &mut produced.samples;
    samples.sort_unstable();
    let over = |limit: u32| samples.len() - samples.partition_point(|sample| *sample <= limit);
    let elapsed_ns = produced.timed_end_ns.wrapping_sub(produced.timed_start_ns);
    let per_second = |amount: u64, ns: u64| {
        if ns == 0 {
            0.0
        } else {
            amount as f64 * 1e9 / ns as f64
        }
    };

    let sampler = sampler_json(
        options.sample_seed,
        produced.sampler_seeded,
        produced.sampler_before,
        produced.sampler_after,
        count,
        options.sample_positions_out.as_deref(),
        &mut failures,
    );
    let host_receipt = host_receipt(host_mode, &host, &mut failures);
    let assessments = assessments_json(
        host_mode,
        &host,
        generation,
        (produced.timed_start_ns, produced.timed_end_ns),
        &mut failures,
    );
    let service_threads = service_threads_json();

    mev_host::uninstall();
    host.shutdown();

    let ok = failures.is_empty();
    Ok(json!({
        "event": if ok { "result" } else { "error" },
        "ok": ok,
        "failures": failures,
        "label": options.label,
        "variant": R::LABEL,
        "path": R::PATH,
        "stream_at": options.stream_at,
        "fixture": options.fixture.name(),
        "fixture_explicit": options.fixture_explicit,
        "host_mode": host_receipt,
        "window_schedule": window_schedule,
        "service_assessments": assessments,
        "sample_seed": options.sample_seed.map(|seed| format!("{seed:#018x}")),
        "clock_phases": phases_json(&produced.phases),
        "expected_outcome": "no-match: no record, reserve, claim, charge, drop or wake",
        "bracket": "t0 = CLOCK_MONOTONIC; gate + this variant's publish_commits for one commit \
                    call of one executed transaction the subscription does not select; t1. No \
                    pacing; sample storage and every check are outside.",
        "setup": setup,
        "counts": {
            "offered": count,
            "accepted": timed(|t: &FeedTotals| t.published),
            "completed": 0,
            "taps": timed(|t: &FeedTotals| t.taps),
            "filtered": timed(|t: &FeedTotals| t.filtered),
            "consumer_polls": watched.polls,
            "consumer_polls_empty": watched.empty,
            "consumer_polls_inactive": watched.inactive,
            "consumer_records": 0,
            "ring_dropped": ring_dropped,
        },
        "ring": {
            "capacity_bytes": options.ring_bytes,
            "tail_before": tail_start,
            "tail_after": tail_end,
            "pool_rings_claimed": at_end.pool_rings_claimed,
        },
        "sequence": {
            "commit_seq_before": at_start.commit_seq,
            "commit_seq_after": at_end.commit_seq,
        },
        "latency_ns": {
            "count": samples.len(),
            "min": samples[0],
            "p50": rank(samples, 1, 2),
            "p90": rank(samples, 9, 10),
            "p99": rank(samples, 99, 100),
            "p99_9": rank(samples, 999, 1000),
            "p99_99": rank(samples, 9999, 10_000),
            "max": produced.max_ns,
            "mean": produced.sum_ns as f64 / samples.len() as f64,
            "over_150ns": over(150),
            "over_1us": over(1_000),
            "sample_overflows": produced.sample_overflows,
            "clock_pair_ns": produced.clock_pair_ns,
            "clock_note": "samples include one clock read pair; not subtracted",
        },
        "section_10": Value::Null,
        "sampler": sampler,
        // CLOCK_MONOTONIC around the timed loop, for joining rows of an
        // external /proc observer; nothing is read inside the loop for it.
        "timed_start_ns": produced.timed_start_ns,
        "timed_end_ns": produced.timed_end_ns,
        "throughput": {
            "elapsed_ns": elapsed_ns,
            "calls_per_s": per_second(count, elapsed_ns),
            "calls_per_s_in_bracket": per_second(count, produced.sum_ns),
        },
        "host": {
            "timed_delta": totals_delta(&before, &after),
            "session_delta": totals_delta(&at_start.totals, &at_end.totals),
            "direct_zero_wakes_timed": produced
                .zero_wakes_after
                .wrapping_sub(produced.zero_wakes_before),
            "tap_ns_per_call": after.tap_ns.wrapping_sub(before.tap_ns) as f64 / count as f64,
            "tap_ns_note": "staged (stock host): every miss charges its measured tap time (both \
                            tap clocks) and zero record bytes; service windows: exact-first \
                            misses charge measured prefix time, weighted-sample misses charge \
                            it x64, unsampled misses charge 0 tap ns and read no tap clock (see \
                            service_assessments).",
            "huge_pages": at_end.huge_pages,
            "mlocked": at_end.mlocked,
            "tap_share_ppm": tap_share_ppm,
            "tap_share_window_ns": tap_share_window_ns,
        },
        "threads": {
            "pinned": options.pin,
            "producer_cpu": produced.cpu,
            "consumer_cpu": watched.cpu,
            "helper_cpu": options.helper_cpu,
            "status_cpu_requested": options.status_cpu,
            "service_threads": service_threads,
            "producer_timed": usage_delta(produced.usage_before, produced.usage_after),
            "consumer_timed": usage_delta(watched.usage_before, watched.usage_after),
        },
        "machine": {
            "loadavg": file_text("/proc/loadavg"),
            "thp_enabled": file_text("/sys/kernel/mm/transparent_hugepage/enabled"),
            "thp_shmem": file_text("/sys/kernel/mm/transparent_hugepage/shmem_enabled"),
            // SAFETY: no preconditions.
            "page_size": unsafe { libc::sysconf(libc::_SC_PAGESIZE) },
        },
    }))
}
