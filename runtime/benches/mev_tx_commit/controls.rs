// Comparator and attribution controls of `mev_tx_commit` (design 26.1).
// Included into `imp` of `../mev_tx_commit.rs`; shares its helpers.
//
// Every control is a standalone measurement of one piece of work on the
// record bytes of the staged run. They are not additive: each has its own
// cache state, its own loop and its own clock pair.
//
// | variant       | timed work                                              | consumer |
// |---------------|---------------------------------------------------------|----------|
// | plain-append  | `RingProducer::offer`, `Reservation::append` of the     | spinning |
// |               | prebuilt body, `Reservation::commit` on a bare mev-api  | verifier |
// |               | ring: no host, session service, clock stamp, counters   |          |
// |               | or wake step                                            |          |
// | append-only   | the `Reservation::append` alone (offer before `t0`,     | spinning |
// |               | commit after `t1`), same ring                           | verifier |
// | private-copy  | one `memcpy` of the body (`Plan::total` bytes) to       | none     |
// |               | record offset + 16 of a rotating private buffer with    |          |
// |               | the ring's capacity, stride and wrap; PAD, header and   |          |
// |               | trailing zero bytes are written before `t0`             |          |
// | clear-only    | `fill(0)` of `plan.total` bytes holding the previous    | none     |
// |               | record                                                  |          |
// | encode-only   | the staged `Plan::encode` into private scratch          | none     |
// | plan-encode   | `Plan::new` then `Plan::encode`                         | none     |

use {
    mev_api::{
        access::{Store32 as _, Store64 as _},
        layout::{LayoutConfig, Limits, VALIDATOR_STATE_LIVE},
        ring::{KIND_PAD, RecordHeader},
        shm::{PageKind, RunnerRegions, ValidatorRegion},
    },
    std::hint::black_box,
};

/// The dynamic fields of the exported body, fixed for the controls.
const CONTROL_PUBLISH_NS: u64 = 1_000_000_000_000;
const CONTROL_COMMIT_SEQ: u64 = 1;

/// The staged run's record body, as exported with `--export-body`.
struct Body {
    /// The ring payload: the body, zero-padded to the record length.
    payload: Vec<u8>,
    /// Exact body length (`Plan::total`).
    total: usize,
    /// Ring record length, header included.
    record_bytes: u32,
}

fn load_body(options: &Options) -> Result<Body, String> {
    let path = options
        .body
        .as_ref()
        .ok_or("this variant needs --body (the file a staged run wrote with --export-body)")?;
    let mut payload = std::fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    let total = payload.len();
    if total < 144 || total % 8 != 0 {
        return Err(format!("{path}: {total} bytes is not a TX_COMMIT body"));
    }
    payload[0..8].copy_from_slice(&CONTROL_PUBLISH_NS.to_le_bytes());
    payload[24..32].copy_from_slice(&CONTROL_COMMIT_SEQ.to_le_bytes());
    let record_bytes = record_len(total).ok_or("the body has no record length")?;
    payload.resize(record_bytes as usize - 16, 0);
    // The ring payload exactly: the body and its zero record padding.
    match FeedRecord::parse_exact(KIND_TX_COMMIT, &payload) {
        Ok(FeedRecord::TxCommit(_)) => {}
        _ => return Err(format!("{path}: does not parse as TX_COMMIT")),
    }
    Ok(Body {
        payload,
        total,
        record_bytes,
    })
}

/// Opt-in (`--markers`): one failing `write(-1, ..)` on the calling thread,
/// so that a separate `strace -f` run can see where the timed window of the
/// producer thread starts and ends. A normal run makes no such call.
fn marker(options: &Options, text: &'static [u8]) {
    if options.markers {
        // SAFETY: `text` is valid for `text.len()` bytes; fd -1 fails with
        // EBADF and writes nothing.
        unsafe { libc::write(-1, text.as_ptr().cast(), text.len()) };
    }
}

fn clock_pair() -> u64 {
    let mut pairs = vec![0u64; 100_001];
    for pair in pairs.iter_mut() {
        let t0 = now_ns();
        let t1 = now_ns();
        *pair = t1.wrapping_sub(t0);
    }
    pairs.sort_unstable();
    pairs[pairs.len() / 2]
}

struct Timed {
    cpu: i64,
    samples: Vec<u32>,
    overflows: u64,
    sum_ns: u64,
    max_ns: u64,
    start_ns: u64,
    end_ns: u64,
    clock_pair_ns: u64,
    usage_before: Usage,
    usage_after: Usage,
}

/// `warm` unsampled steps, then `--count` sampled ones. `step(index)` does
/// its own waiting and checking outside its own `t0`/`t1` and returns the
/// nanoseconds between them.
fn drive(
    options: &Options,
    warm: u64,
    mut step: impl FnMut(u64) -> Result<u64, String>,
) -> Result<Timed, String> {
    // Every page written here, on the measuring CPU, before timing.
    let mut samples = vec![u32::MAX; options.count];
    let clock_pair_ns = clock_pair();
    for index in 0..warm {
        step(index)?;
    }
    let mut overflows = 0u64;
    let mut sum_ns = 0u64;
    let mut max_ns = 0u64;
    marker(options, b"MEV_TX_COMMIT_TIMED_BEGIN");
    let usage_before = thread_usage();
    let start_ns = now_ns();
    for (index, sample) in (warm..).zip(samples.iter_mut()) {
        let elapsed = step(index)?;
        sum_ns = sum_ns.wrapping_add(elapsed);
        max_ns = max_ns.max(elapsed);
        *sample = match u32::try_from(elapsed) {
            Ok(elapsed) => elapsed,
            Err(_) => {
                overflows = overflows.wrapping_add(1);
                u32::MAX
            }
        };
    }
    let end_ns = now_ns();
    let usage_after = thread_usage();
    marker(options, b"MEV_TX_COMMIT_TIMED_END");
    Ok(Timed {
        cpu: current_cpu(),
        samples,
        overflows,
        sum_ns,
        max_ns,
        start_ns,
        end_ns,
        clock_pair_ns,
        usage_before,
        usage_after,
    })
}

/// What a control verified over its timed steps.
#[derive(Default)]
struct Verified {
    records: u64,
    bytes: u64,
    checksum: u64,
}

/// The result line of a control: the positive checks every control shares,
/// the raw samples and the exact quantiles.
fn control_result(
    options: &Options,
    variant: &str,
    bracket: &str,
    consumer: &str,
    unit_bytes: u64,
    unit_checksum: u64,
    verified: &Verified,
    mut timed: Timed,
    mut failures: Vec<String>,
    detail: Value,
) -> Result<Value, String> {
    let count = options.count as u64;
    let mut check = |ok: bool, what: &str| {
        if !ok {
            failures.push(what.to_string());
        }
    };
    check(verified.records == count, "every timed output was verified");
    check(
        verified.bytes == count.wrapping_mul(unit_bytes),
        "verified bytes equal offered bytes",
    );
    check(
        verified.checksum == count.wrapping_mul(unit_checksum),
        "verified checksum equals the offered checksum",
    );
    check(timed.overflows == 0, "no sample exceeded u32 nanoseconds");

    if let Some(path) = &options.samples_out {
        let mut bytes = Vec::with_capacity(timed.samples.len() * 4);
        for sample in &timed.samples {
            bytes.extend_from_slice(&sample.to_le_bytes());
        }
        std::fs::write(path, bytes).map_err(|error| format!("{path}: {error}"))?;
    }
    let samples = &mut timed.samples;
    samples.sort_unstable();
    let over = |limit: u32| samples.len() - samples.partition_point(|sample| *sample <= limit);
    let elapsed_ns = timed.end_ns.wrapping_sub(timed.start_ns);
    let ok = failures.is_empty();
    Ok(json!({
        "event": if ok { "result" } else { "error" },
        "ok": ok,
        "failures": failures,
        "label": options.label,
        "variant": variant,
        "bracket": bracket,
        "consumer": consumer,
        "note": "standalone control: not additive with the other controls or with the \
                 staged row",
        "counts": {
            "offered": count,
            // A refused or failed step aborts the run: every offered step
            // that is counted here was accepted.
            "accepted": count,
            "verified": verified.records,
            "errors": 0,
            "offered_bytes": count.wrapping_mul(unit_bytes),
            "verified_bytes": verified.bytes,
            "offered_checksum": count.wrapping_mul(unit_checksum),
            "verified_checksum": verified.checksum,
        },
        "latency_ns": {
            "count": samples.len(),
            "min": samples[0],
            "p50": rank(samples, 1, 2),
            "p90": rank(samples, 9, 10),
            "p99": rank(samples, 99, 100),
            "p99_9": rank(samples, 999, 1000),
            "p99_99": rank(samples, 9999, 10_000),
            "max": timed.max_ns,
            "mean": timed.sum_ns as f64 / samples.len() as f64,
            "over_150ns": over(150),
            "over_1us": over(1_000),
            "sample_overflows": timed.overflows,
            "clock_pair_ns": timed.clock_pair_ns,
            "clock_note": "samples include one clock read pair; not subtracted",
        },
        "elapsed_ns": elapsed_ns,
        // CLOCK_MONOTONIC around the timed loop, for joining rows of an
        // external /proc observer; nothing is read inside the loop for it.
        "timed_start_ns": timed.start_ns,
        "timed_end_ns": timed.end_ns,
        "threads": {
            "pinned": options.pin,
            "measuring_cpu": timed.cpu,
            "measuring_timed": usage_delta(timed.usage_before, timed.usage_after),
        },
        "machine": {
            "loadavg": file_text("/proc/loadavg"),
            "thp_enabled": file_text("/sys/kernel/mm/transparent_hugepage/enabled"),
            "thp_shmem": file_text("/sys/kernel/mm/transparent_hugepage/shmem_enabled"),
        },
        "detail": detail,
    }))
}

fn body_json(body: &Body) -> Value {
    json!({
        "record_bytes": body.record_bytes,
        "body_bytes": body.total,
        "payload_bytes": body.payload.len(),
        "publish_ns": CONTROL_PUBLISH_NS,
        "commit_seq": CONTROL_COMMIT_SEQ,
        "payload_checksum": word_sum(&body.payload),
    })
}

// ----- plain-append, append-only: a bare mev-api ring -----

fn run_ring_control(options: &Options, append_only: bool) -> Result<Value, String> {
    if options.pin {
        pin(options.helper_cpu)?;
    }
    let body = load_body(options)?;
    let record_bytes = body.record_bytes;
    if u64::from(record_bytes) * 4 > options.ring_bytes {
        return Err("the record exceeds a quarter of the ring".to_string());
    }

    // The geometry and limits of the staged run's host, without the host.
    let config = LayoutConfig {
        feed_ring_count: FIRST_POOL_RING + 1,
        feed_ring_bytes: options.ring_bytes,
        inject_ring_bytes: 32_768,
        query_ring_bytes: 65_536,
    };
    let limits = Limits {
        max_account_bytes: 1 << 20,
        ..Limits::default()
    };
    let region =
        ValidatorRegion::create(&config, &limits).map_err(|error| format!("V: {error:?}"))?;
    let session = region
        .new_session(1)
        .map_err(|error| format!("R: {error:?}"))?;
    let v_fd = region
        .fd()
        .try_clone_to_owned()
        .map_err(|error| format!("dup V: {error}"))?;
    let r_fd = session
        .fd()
        .try_clone_to_owned()
        .map_err(|error| format!("dup R: {error}"))?;
    let runner = RunnerRegions::attach(v_fd, r_fd, &region.layout().welcome(), &limits, 1)
        .map_err(|error| format!("attach: {error:?}"))?;
    let control = region
        .control()
        .map_err(|error| format!("control: {error:?}"))?;
    // The validator's order: LIVE, then the generation.
    control.validator_state.store_seq_cst(VALIDATOR_STATE_LIVE);
    control.generation.store_seq_cst(1);
    let runner_control = runner
        .control()
        .map_err(|error| format!("runner control: {error:?}"))?;
    runner_control.announce_ready();
    runner_control.feed_parked.store_seq_cst(0);
    let mut ring = runner
        .take_ring(FIRST_POOL_RING)
        .map_err(|error| format!("take ring: {error:?}"))?;

    // As the staged run: window and unmirrored tail within a quarter each.
    let quarter = (options.ring_bytes / 4 / u64::from(record_bytes)).max(1);
    let window = options.window.unwrap_or(8).min(quarter);
    let mirror_every = quarter.min(64);
    let warm =
        (2 * options.ring_bytes).div_ceil(u64::from(record_bytes)) + 1024 + options.warmup_extra;
    let count = options.count as u64;
    let total_records = warm + count;
    let shared = Shared {
        verified: Line(AtomicU64::new(0)),
        abort: Line(AtomicBool::new(false)),
        finished: Line(AtomicBool::new(false)),
    };
    let (region, session, body, shared) = (&region, &session, &body, &shared);

    let (timed, consumed) = thread::scope(|scope| {
        let producer_thread = scope.spawn(move || {
            let run = || -> Result<Timed, String> {
                if options.pin {
                    pin(options.producer_cpu)?;
                }
                let mut producer = region
                    .take_ring_producer(FIRST_POOL_RING)
                    .map_err(|error| format!("take producer: {error:?}"))?;
                let tail = session
                    .ring_tail(FIRST_POOL_RING)
                    .map_err(|error| format!("tail: {error:?}"))?;
                let source = &body.payload[..body.total];
                drive(options, warm, |index| {
                    if index == warm {
                        // The timed phase starts from a drained ring.
                        pace(shared, warm.saturating_sub(1), 1)?;
                    }
                    pace(shared, index, window)?;
                    if append_only {
                        let Ok(mut reservation) = producer.offer(&tail, record_bytes) else {
                            return Err(format!("call {index}: the ring refused the offer"));
                        };
                        let t0 = now_ns();
                        let appended = reservation.append(black_box(source));
                        let t1 = now_ns();
                        if appended.is_err() || reservation.commit(KIND_TX_COMMIT, 0).is_err() {
                            return Err(format!("call {index}: append or commit failed"));
                        }
                        Ok(t1.wrapping_sub(t0))
                    } else {
                        let t0 = now_ns();
                        let published = match producer.offer(&tail, record_bytes) {
                            Ok(mut reservation) => {
                                reservation.append(black_box(source)).is_ok()
                                    && reservation.commit(KIND_TX_COMMIT, 0).is_ok()
                            }
                            Err(_) => false,
                        };
                        let t1 = now_ns();
                        if !published {
                            return Err(format!("call {index}: the ring refused the record"));
                        }
                        Ok(t1.wrapping_sub(t0))
                    }
                })
            };
            let timed = run();
            if timed.is_err() {
                shared.abort.0.store(true, Release);
            }
            timed
        });

        // The consumer: private copy-out by the ring consumer, then every
        // byte against the source.
        let mut consume = || -> Result<(Verified, u64, u64, i64, Usage, Usage), String> {
            if options.pin {
                pin(options.consumer_cpu)?;
            }
            let mut verified = Verified::default();
            let mut seq: Option<u64> = None;
            let mut first_seq = 0u64;
            let mut done = 0u64;
            let mut unmirrored = 0u64;
            let mut idle = 0u64;
            let mut idle_since = now_ns();
            let mut usage_before = thread_usage();
            while done < total_records {
                let got = match ring.poll() {
                    Ok(FeedPoll::Record(view)) => {
                        let header = view.header();
                        let payload = view.payload();
                        let want_seq = seq.map_or(header.seq, |seq| seq.wrapping_add(1));
                        if header.kind != KIND_TX_COMMIT
                            || header.flags != 0
                            || header.len != record_bytes
                            || header.seq != want_seq
                        {
                            return Err(format!(
                                "record {done}: header {header:?}, expected seq {want_seq}"
                            ));
                        }
                        if payload != body.payload.as_slice() {
                            let at = payload
                                .iter()
                                .zip(&body.payload)
                                .position(|(got, want)| got != want);
                            return Err(format!(
                                "record {done} differs from the source at payload byte {at:?} ({} \
                                 payload bytes)",
                                payload.len()
                            ));
                        }
                        seq = Some(want_seq);
                        if done >= warm {
                            if done == warm {
                                first_seq = want_seq;
                            }
                            verified.records += 1;
                            verified.bytes += u64::from(header.len);
                            verified.checksum = verified.checksum.wrapping_add(word_sum(payload));
                        }
                        true
                    }
                    Ok(FeedPoll::Empty | FeedPoll::Inactive) => false,
                    Ok(FeedPoll::Loss(loss)) => return Err(format!("record {done}: {loss:?}")),
                    Ok(FeedPoll::Stale) => return Err(format!("record {done}: stale ring")),
                    Err(fault) => return Err(format!("record {done}: ring fault {fault:?}")),
                };
                if got {
                    done += 1;
                    unmirrored += 1;
                    if unmirrored >= mirror_every {
                        ring.mirror_tail();
                        unmirrored = 0;
                    }
                    shared.verified.0.store(done, Release);
                    if done == warm {
                        usage_before = thread_usage();
                    }
                    idle = 0;
                } else {
                    if unmirrored != 0 {
                        ring.mirror_tail();
                        unmirrored = 0;
                    }
                    if idle == 0 {
                        idle_since = now_ns();
                    }
                    idle = idle.wrapping_add(1);
                    std::hint::spin_loop();
                    if idle & 0xF_FFFF == 0 {
                        if shared.abort.0.load(Relaxed) {
                            return Err(format!("aborted after {done} records"));
                        }
                        if now_ns().wrapping_sub(idle_since) > STALL_NS {
                            return Err(format!("no record for 30 s after {done} records"));
                        }
                    }
                }
            }
            ring.mirror_tail();
            Ok((
                verified,
                first_seq,
                seq.unwrap_or(0),
                current_cpu(),
                usage_before,
                thread_usage(),
            ))
        };
        let consumed = consume();
        if consumed.is_err() {
            shared.abort.0.store(true, Release);
        }
        let timed = producer_thread
            .join()
            .unwrap_or_else(|_| Err("the producer panicked".to_string()));
        (timed, consumed)
    });
    let (timed, (verified, first_seq, last_seq, consumer_cpu, usage_before, usage_after)) =
        match (timed, consumed) {
            (Ok(timed), Ok(consumed)) => (timed, consumed),
            (Err(producer), Err(consumer)) => {
                return Err(format!("producer: {producer}; consumer: {consumer}"));
            }
            (Err(producer), Ok(_)) => return Err(format!("producer: {producer}")),
            (Ok(_), Err(consumer)) => return Err(format!("consumer: {consumer}")),
        };

    let mut failures = Vec::new();
    thread::sleep(Duration::from_millis(20));
    if !matches!(ring.poll(), Ok(FeedPoll::Empty)) {
        failures.push("a record after the last expected one".to_string());
    }
    if ring.dropped() != 0 {
        failures.push("the ring counted a drop".to_string());
    }
    if last_seq.wrapping_sub(first_seq) != count - 1 {
        failures.push("ring sequences are not consecutive over the timed records".to_string());
    }
    let report = region.report();
    let detail = json!({
        "source": body_json(body),
        "ring": {
            "backend": "bare mev-api ValidatorRegion/SessionRegion/RunnerRegions, pool ring \
                        index of the staged run; no mev-host",
            "capacity_bytes": options.ring_bytes,
            "page_kind": match report.page_kind {
                PageKind::Huge2M => "huge_2m",
                PageKind::Regular => "regular_4k",
            },
            "mlock_errno": report.mlock_errno,
            "first_seq": first_seq,
            "last_seq": last_seq,
            "dropped": ring.dropped(),
        },
        "run": {
            "warm_calls": warm,
            "window": window,
            "mirror_every": mirror_every,
        },
        "not_included": "clock stamp, session and filter pin, sequence reservation, host \
                         counters, wake step, tap charge",
        "consumer_cpu": consumer_cpu,
        "consumer_timed": usage_delta(usage_before, usage_after),
    });
    let (variant, bracket) = if append_only {
        (
            "append-only",
            "t0; Reservation::append(prebuilt body); t1. RingProducer::offer before t0, \
             Reservation::commit after t1.",
        )
    } else {
        (
            "plain-append",
            "t0; RingProducer::offer, Reservation::append(prebuilt body), Reservation::commit; t1.",
        )
    };
    control_result(
        options,
        variant,
        bracket,
        "spinning verifier on the consumer CPU: ring copy-out, then every payload byte against \
         the source; lossless window as the staged run",
        u64::from(record_bytes),
        word_sum(&body.payload),
        &verified,
        timed,
        failures,
        detail,
    )
}

// ----- private-copy: the same bytes into a rotating private buffer -----

/// Anonymous private memory in regular 4 KiB pages, every page written by
/// the calling thread.
struct PrivatePages {
    ptr: *mut u8,
    len: usize,
    /// The whole mapping: `len` and both guard pages.
    map_len: usize,
    nohugepage_errno: Option<i32>,
    /// `--mlock-private`: `mlock` of the buffer was asked for.
    mlock_requested: bool,
    /// Its errno when it failed.
    mlock_errno: Option<i32>,
}

/// Largest private buffer this control maps: far above the 16 MiB ring it
/// mirrors, and small enough that no length or cursor arithmetic can
/// overflow.
const MAX_PRIVATE_BYTES: usize = 1 << 30;

/// One inaccessible page on each side of the buffer, so the kernel cannot
/// merge it with a neighbour: its mapping in procfs is exactly the buffer.
const GUARD: usize = 4096;

/// A `start-end` address range at the start of a procfs line.
fn proc_range(line: &str) -> Option<(usize, usize)> {
    let (start, end) = line.split_whitespace().next()?.split_once('-')?;
    Some((
        usize::from_str_radix(start, 16).ok()?,
        usize::from_str_radix(end, 16).ok()?,
    ))
}

impl PrivatePages {
    /// With `mlock`, the buffer is locked after this thread has written
    /// every page; a refusal is recorded, not hidden.
    fn new(len: usize, mlock: bool) -> Result<Self, String> {
        // The whole mapping, guards included: validated once, before any
        // mapping or pointer arithmetic, and used for the unmapping too.
        let map_len = len
            .checked_add(2 * GUARD)
            .filter(|total| {
                len != 0
                    && len.is_multiple_of(GUARD)
                    && len <= MAX_PRIVATE_BYTES
                    && *total <= isize::MAX as usize
            })
            .ok_or_else(|| {
                format!(
                    "a private buffer of {len} bytes is not whole pages of at most \
                     {MAX_PRIVATE_BYTES} bytes"
                )
            })?;
        // SAFETY: a fresh anonymous mapping of `map_len = len + 2 * GUARD`
        // bytes (no overflow, at most `isize::MAX`), owned by the returned
        // value or unmapped here; every pointer formed is within it, and it
        // is written only within the `len` bytes between the guards.
        unsafe {
            let base = libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            if base == libc::MAP_FAILED {
                return Err(format!("mmap: {}", std::io::Error::last_os_error()));
            }
            let ptr = base.cast::<u8>().add(GUARD);
            if libc::mprotect(base, GUARD, libc::PROT_NONE) != 0
                || libc::mprotect(ptr.add(len).cast(), GUARD, libc::PROT_NONE) != 0
            {
                // The errno first: the unmapping may change it.
                let error = std::io::Error::last_os_error();
                libc::munmap(base, map_len);
                return Err(format!("mprotect: {error}"));
            }
            let nohugepage_errno = (libc::madvise(ptr.cast(), len, libc::MADV_NOHUGEPAGE) != 0)
                .then(|| std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
            std::ptr::write_bytes(ptr, 0xA5, len);
            let mlock_errno = (mlock && libc::mlock(ptr.cast(), len) != 0)
                .then(|| std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
            Ok(Self {
                ptr,
                len,
                map_len,
                nohugepage_errno,
                mlock_requested: mlock,
                mlock_errno,
            })
        }
    }

    /// Pages of the buffer that are resident now.
    fn resident_pages(&self) -> Option<usize> {
        let mut pages = vec![0u8; self.len.div_ceil(4096)];
        // SAFETY: the buffer is `len` bytes and `pages` has one byte per
        // 4 KiB page of it.
        let rc = unsafe { libc::mincore(self.ptr.cast(), self.len, pages.as_mut_ptr()) };
        (rc == 0).then(|| pages.iter().filter(|page| **page & 1 == 1).count())
    }

    /// What the kernel says about the buffer now (`/proc/self/maps`,
    /// `smaps`, `numa_maps`, `mincore`), and why that is not "regular
    /// 4 KiB pages, all resident, all on `node`", if it is not.
    fn evidence(&self, node: Option<u64>, when: &str) -> (Value, Vec<String>) {
        let start = self.ptr as usize;
        let end = start + self.len;
        let pages = (self.len / 4096) as u64;
        let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
        let mut failures = Vec::new();

        let maps = read("/proc/self/maps");
        let maps_line = maps
            .lines()
            .find(|line| proc_range(line).is_some_and(|(from, to)| from <= start && start < to));
        let mapping = maps_line.and_then(proc_range);
        if mapping != Some((start, end)) {
            failures.push("the buffer is not exactly one mapping in /proc/self/maps".to_string());
        }

        // smaps: the fields of the mapping that contains the buffer.
        let smaps = read("/proc/self/smaps");
        let mut fields = Map::new();
        let mut inside = false;
        for line in smaps.lines() {
            if let Some((from, to)) = proc_range(line) {
                inside = from <= start && start < to;
            } else if inside
                && let Some((key, value)) = line.split_once(':')
                && matches!(
                    key,
                    "Size"
                        | "Rss"
                        | "Anonymous"
                        | "KernelPageSize"
                        | "MMUPageSize"
                        | "AnonHugePages"
                        | "Locked"
                        | "Swap"
                )
            {
                fields.insert(key.to_string(), json!(value.trim()));
            }
        }
        let kb = |key: &str| {
            fields
                .get(key)
                .and_then(Value::as_str)
                .and_then(|value| value.split_whitespace().next())
                .and_then(|value| value.parse::<u64>().ok())
        };
        if kb("KernelPageSize") != Some(4) || kb("MMUPageSize") != Some(4) {
            failures.push("smaps does not show 4 kB kernel and MMU pages".to_string());
        }
        if kb("AnonHugePages") != Some(0) {
            failures.push("smaps does not show AnonHugePages 0".to_string());
        }
        if kb("Rss") != Some(pages * 4) {
            failures.push("smaps Rss is not the whole buffer".to_string());
        }

        // numa_maps: the line of the mapping that starts at the buffer.
        let numa = read("/proc/self/numa_maps");
        let numa_line = numa.lines().find(|line| {
            line.split_whitespace()
                .next()
                .and_then(|address| usize::from_str_radix(address, 16).ok())
                == Some(start)
        });
        let mut nodes = Map::new();
        let mut numa_page_kb = None;
        for token in numa_line.unwrap_or("").split_whitespace() {
            let Some((key, value)) = token.split_once('=') else {
                continue;
            };
            let Ok(value) = value.parse::<u64>() else {
                continue;
            };
            if key == "kernelpagesize_kB" {
                numa_page_kb = Some(value);
            } else if let Some(id) = key.strip_prefix('N')
                && id.parse::<u64>().is_ok()
            {
                nodes.insert(id.to_string(), json!(value));
            }
        }
        let on_node = node.and_then(|node| nodes.get(&node.to_string()).and_then(Value::as_u64));
        if node.is_none() {
            failures.push("the measuring CPU's node is unknown".to_string());
        }
        if on_node != Some(pages) || nodes.len() != 1 {
            failures.push(format!(
                "numa_maps does not show all {pages} pages on node {node:?} only"
            ));
        }
        if numa_page_kb != Some(4) {
            failures.push("numa_maps does not show kernelpagesize_kB=4".to_string());
        }

        let resident = self.resident_pages();
        if resident != Some(pages as usize) {
            failures.push("mincore does not show every page resident".to_string());
        }
        // `--mlock-private`: the lock as the kernel shows it, not as asked.
        let locked_kb = kb("Locked");
        let locked =
            self.mlock_requested && self.mlock_errno.is_none() && locked_kb == Some(pages * 4);
        if self.mlock_requested && !locked {
            failures.push(format!(
                "--mlock-private: the buffer is not locked whole (mlock errno {:?}, smaps Locked \
                 {locked_kb:?} kB of {} kB)",
                self.mlock_errno,
                pages * 4
            ));
        }
        // SAFETY: an all-zero `rlimit` is valid and writable.
        let memlock_limit = unsafe {
            let mut limit: libc::rlimit = std::mem::zeroed();
            (libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut limit) == 0)
                .then(|| json!({ "soft": limit.rlim_cur, "hard": limit.rlim_max }))
        };
        let evidence = json!({
            "mlock": {
                "requested": self.mlock_requested,
                "errno": self.mlock_errno,
                "smaps_locked_kb": locked_kb,
                "locked_whole": locked,
                "rlimit_memlock": memlock_limit,
                "when": "after this thread wrote every page, before the warm-up",
            },
            "buffer_start": format!("{start:x}"),
            "buffer_end": format!("{end:x}"),
            "buffer_4k_pages": pages,
            "guard": "one PROT_NONE page before and after, so the mapping is the buffer only",
            "maps_line": maps_line,
            "mapping_is_exactly_the_buffer": mapping == Some((start, end)),
            "smaps": fields,
            "numa_maps_line": numa_line,
            "numa_pages_by_node": nodes,
            "numa_kernelpagesize_kb": numa_page_kb,
            "expected_node": node,
            "expected_node_source": "getcpu() on the measuring thread",
            "mincore_resident_pages": resident,
            "madvise_nohugepage_errno": self.nohugepage_errno,
            "valid": failures.is_empty(),
            "read": when,
        });
        (evidence, failures)
    }
}

impl Drop for PrivatePages {
    fn drop(&mut self) {
        // SAFETY: the mapping made in `new` with its guard pages, not used
        // afterwards.
        unsafe { libc::munmap(self.ptr.sub(GUARD).cast(), self.map_len) };
    }
}

/// The NUMA node the calling thread runs on.
fn current_node() -> Option<u64> {
    let mut cpu: libc::c_uint = 0;
    let mut node: libc::c_uint = 0;
    // SAFETY: both out-parameters are valid; the third argument is unused.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_getcpu,
            &raw mut cpu,
            &raw mut node,
            std::ptr::null_mut::<libc::c_void>(),
        )
    };
    (rc == 0).then(|| u64::from(node))
}

fn run_private_copy(options: &Options) -> Result<Value, String> {
    if options.pin {
        pin(options.producer_cpu)?;
    }
    let body = load_body(options)?;
    let record = body.record_bytes as usize;
    // At most `MAX_PRIVATE_BYTES`, so `capacity`, `record <= capacity / 4`
    // and every sum of two of them below stay far from overflow.
    let capacity = usize::try_from(options.ring_bytes)
        .ok()
        .filter(|capacity| {
            *capacity != 0
                && *capacity <= MAX_PRIVATE_BYTES
                && *capacity % 4096 == 0
                && record <= *capacity / 4
        })
        .ok_or_else(|| {
            format!(
                "--ring-bytes must be whole pages, at least four records and at most \
                 {MAX_PRIVATE_BYTES}"
            )
        })?;
    let pages = PrivatePages::new(capacity, options.mlock_private)?;
    // `--mlock-private` only: the mapping as the kernel shows it before the
    // warm-up as well (the default run reads it once, after timing).
    let memory_before = options
        .mlock_private
        .then(|| pages.evidence(current_node(), "before the warm-up, outside every bracket"));
    let destination = pages.ptr;
    let payload = body.payload.as_slice();
    // What is copied: the body, `Plan::total` bytes, as the bare append.
    let copied = body.total;
    let source = &payload[..copied];
    let warm = (2 * capacity as u64).div_ceil(record as u64) + 1024 + options.warmup_extra;

    let mut verified = Verified::default();
    let mut head = 0usize;
    let mut wraps = 0u64;
    let mut seq = 0u64;
    let mut pads = 0u64;
    let mut first_offset = 0usize;
    let mut last_offset = 0usize;
    let timed = drive(options, warm, |index| {
        // `head < capacity` always: the cursor is kept reduced, so it cannot
        // grow with the number of copies.
        let at = head;
        let pad = if at + record > capacity {
            capacity - at
        } else {
            0
        };
        let offset = if pad == 0 { at } else { 0 };
        let [first, second] = RecordHeader {
            len: body.record_bytes,
            kind: KIND_TX_COMMIT,
            flags: 0,
            seq,
        }
        .to_words();
        // Framing, untimed: the PAD (as the ring's commit writes it), the
        // record header and the zero bytes after the body up to the stride.
        // SAFETY: `at`, `offset` and the spans written are within the
        // buffer (`offset + record <= capacity`, `at + pad == capacity`);
        // offsets are multiples of 16 in a page-aligned buffer.
        unsafe {
            if pad != 0 {
                let [pad_first, pad_second] = RecordHeader {
                    len: pad as u32,
                    kind: KIND_PAD,
                    flags: 0,
                    seq: 0,
                }
                .to_words();
                destination.add(at).cast::<u64>().write(pad_first);
                destination.add(at + 8).cast::<u64>().write(pad_second);
                std::ptr::write_bytes(destination.add(at + 16), 0, pad - 16);
            }
            destination.add(offset).cast::<u64>().write(first);
            destination.add(offset + 8).cast::<u64>().write(second);
            std::ptr::write_bytes(
                destination.add(offset + 16 + copied),
                0,
                record - 16 - copied,
            );
        }
        // The bracket: one copy of the body, the bytes the bare append is
        // given, to the payload position of the record. Source and
        // destination go through `black_box`, so the copy is a real bulk
        // copy of `copied` bytes that the optimiser can neither see through
        // nor drop.
        let from = black_box(source.as_ptr());
        // SAFETY: `offset + 16 + copied <= offset + record <= capacity`.
        let to = black_box(unsafe { destination.add(offset + 16) });
        let t0 = now_ns();
        // SAFETY: `source` is `copied` bytes in a separate allocation; the
        // destination span is within the buffer.
        unsafe { std::ptr::copy_nonoverlapping(from, to, black_box(copied)) };
        black_box(to);
        let t1 = now_ns();

        // SAFETY: the record just written, within the mapping.
        let written = unsafe { std::slice::from_raw_parts(destination.add(offset), record) };
        if le_u64(&written[0..8]) != first
            || le_u64(&written[8..16]) != second
            || written[16..] != *payload
        {
            return Err(format!("copy {index} at offset {offset} is not the source"));
        }
        if index >= warm {
            if index == warm {
                first_offset = offset;
            }
            last_offset = offset;
            verified.records += 1;
            verified.bytes += copied as u64;
            verified.checksum = verified.checksum.wrapping_add(word_sum(&written[16..]));
            pads += u64::from(pad != 0);
        }
        // `offset + record <= capacity`; reaching the end is a wrap, as is
        // a PAD.
        head = offset + record;
        if pad != 0 {
            wraps += 1;
        }
        if head == capacity {
            head = 0;
            wraps += 1;
        }
        seq += 1;
        Ok(t1.wrapping_sub(t0))
    })?;

    // After timing: what the kernel reports for the buffer. A buffer that
    // is not shown to be regular resident pages on the measuring node makes
    // the row invalid.
    let (memory, mut failures) = pages.evidence(
        current_node(),
        "after the timed loop, outside every bracket",
    );
    let memory_before = match memory_before {
        Some((before, before_failures)) => {
            failures.extend(
                before_failures
                    .into_iter()
                    .map(|failure| format!("before the warm-up: {failure}")),
            );
            before
        }
        None => Value::Null,
    };
    let detail = json!({
        "source": body_json(&body),
        "destination": {
            "capacity_bytes": capacity,
            "copied_bytes_per_record": copied,
            "stride_bytes": record,
            "payload_offset_in_record": 16,
            "untimed_framing_bytes_per_record": record - copied,
            "pages": "anonymous private mmap, MADV_NOHUGEPAGE, every byte written by the \
                      measuring thread on its CPU before timing",
            "memory": memory,
            "memory_before": memory_before,
            "mlock_private": options.mlock_private,
            "first_timed_offset": first_offset,
            "last_timed_offset": last_offset,
            "timed_pads": pads,
            "wraps": wraps,
        },
        "run": { "warm_copies": warm },
        "not_included": "no ring protocol at all (no credit check, atomics, fences or \
                         sequence mirror); no consumer, so no cross-core cache-line \
                         transfers: this is a producer-only floor, not a queue",
    });
    control_result(
        options,
        "private-copy",
        "t0; one memcpy of the body (Plan::total bytes, the slice the bare append is given) to \
         record offset + 16 in the rotating buffer; t1. The PAD, the two header words and the \
         zero bytes after the body are written before t0.",
        "none: each record (header, body, zero padding) is read back and compared with the source \
         by the same thread after t1",
        copied as u64,
        word_sum(payload),
        &verified,
        timed,
        failures,
        detail,
    )
}

// ----- clear-only: the staged publisher's zero-fill -----

fn run_clear_only(options: &Options) -> Result<Value, String> {
    if options.pin {
        pin(options.producer_cpu)?;
    }
    let body = load_body(options)?;
    let source = &body.payload[..body.total];
    let mut scratch = vec![0xA5u8; body.total];
    let warm = 1024 + options.warmup_extra;
    let mut verified = Verified::default();
    let timed = drive(options, warm, |index| {
        // What the staged scratch holds when the next record is filled: the
        // previous record's encoding.
        scratch.copy_from_slice(source);
        let t0 = now_ns();
        black_box(scratch.as_mut_slice()).fill(0);
        black_box(scratch.as_ptr());
        let t1 = now_ns();
        if !scratch.iter().all(|byte| *byte == 0) {
            return Err(format!("clear {index} left a byte set"));
        }
        if index >= warm {
            verified.records += 1;
            verified.bytes += scratch.len() as u64;
        }
        Ok(t1.wrapping_sub(t0))
    })?;
    let detail = json!({
        "source": body_json(&body),
        "cleared_bytes": body.total,
        "scratch": "private heap buffer of plan.total bytes, rewritten with the record \
                    before every clear (untimed), so the clear runs on dirty, cached lines",
        "run": { "warm_clears": warm },
    });
    control_result(
        options,
        "clear-only",
        "t0; fill(0) of plan.total bytes (the publisher's `body.fill(0)`); t1.",
        "none: every byte is checked to be zero by the same thread after t1",
        body.total as u64,
        0,
        &verified,
        timed,
        Vec::new(),
        detail,
    )
}

// ----- encode-only, plan-encode: the real plan on the real session -----

fn run_encode(options: &Options, replan: bool) -> Result<Value, String> {
    if options.pin {
        pin(options.helper_cpu)?;
    }
    let data_len = fixture_data_len(options)?;
    // The staged run's fixture, host, session and subscription.
    let fixture = fixture(options.fixture, data_len);
    let dir = TestDir::new();
    let mut host_config = config(&dir);
    host_config.layout.feed_ring_count = FIRST_POOL_RING + 1;
    host_config.layout.feed_ring_bytes = options.ring_bytes;
    host_config.limits = Limits {
        max_account_bytes: 1 << 20,
        ..Limits::default()
    };
    let host: Arc<Host> = start(host_config);
    mev_host::install(&host);
    let mut runner = attach(&host, &dir.socket());
    let mut events = runner.ring(RING_EVENTS);
    runner.subscribe_with(1, 0, u32::MAX, &[fixture.owner.to_bytes()], &[]);
    wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
    wait_until("the hook gate", mev::enabled);

    let bank = &fixture.bank;
    let (slot, bank_id, feature_set) = (bank.slot(), bank.bank_id(), &*bank.feature_set);
    let indexes = TransactionIndexes::CommittedFrom(0);
    let results = execute(&fixture)?;
    if options.pin {
        pin(options.producer_cpu)?;
    }
    // The oracle and the encoder on the measuring thread's publisher.
    let oracle = tx_bench::staged_oracle(
        slot,
        bank_id,
        feature_set,
        &fixture.txs[0],
        &results[0],
        indexes,
    )
    .ok_or("no oracle: no attached session, or the plan did not encode")?;
    let template = oracle.body.as_slice();
    let total = oracle.total;
    let warm = 1024 + options.warmup_extra;
    let mut verified = Verified::default();
    let timed = tx_bench::with_staged_encode(
        slot,
        bank_id,
        feature_set,
        &fixture.txs[0],
        &results[0],
        indexes,
        |encoder| {
            // Never cleared: the encoder writes every byte it returns.
            let mut scratch = vec![0xA5u8; encoder.total()];
            let mut seq = 0u64;
            drive(options, warm, |index| {
                if index & 0xFFF == 0 {
                    runner.beat();
                }
                seq += 1;
                let out = black_box(scratch.as_mut_slice());
                let t0 = now_ns();
                let len = if replan {
                    encoder.plan_and_encode(t0, seq, out)
                } else {
                    encoder.encode(t0, seq, out)
                };
                let t1 = now_ns();
                black_box(scratch.as_ptr());
                if len != Some(total)
                    || scratch.len() != template.len()
                    || le_u64(&scratch[0..8]) != t0
                    || le_u64(&scratch[24..32]) != seq
                    || scratch[8..24] != template[8..24]
                    || scratch[32..] != template[32..]
                {
                    return Err(format!("encode {index} is not the oracle body"));
                }
                if index >= warm {
                    verified.records += 1;
                    verified.bytes += scratch.len() as u64;
                    verified.checksum = verified.checksum.wrapping_add(
                        word_sum(&scratch[8..24]).wrapping_add(word_sum(&scratch[32..])),
                    );
                }
                Ok(t1.wrapping_sub(t0))
            })
        },
    )
    .ok_or("no attached session for the encoder")??;
    mev_host::uninstall();
    host.shutdown();

    let detail = json!({
        "fixture": options.fixture.name(),
        "record_bytes": record_len(total),
        "body_bytes": total,
        "plan": {
            "writes": oracle.writes,
            "has_body": oracle.has_body,
            "body_len": oracle.body_len,
            "data_bytes": oracle.data_bytes,
            "truncated": oracle.truncated,
            "floor": oracle.floor,
        },
        "inputs": "the staged run's fixture: real executed result, the session's pinned \
                   filter and limits; publish_ns = t0, commit_seq counting from 1",
        "scratch": "private heap buffer of plan.total bytes holding the previous encoding; \
                    not cleared",
        "run": { "warm_encodes": warm },
        "not_included": "gate, publisher lookup, matching, sequence reservation, zero-fill, \
                         ring, counters, wake, charge",
    });
    let (variant, bracket) = if replan {
        (
            "plan-encode",
            "t0; Plan::new (two passes over the stored accounts, body_layout) then Plan::encode \
             into private scratch; t1.",
        )
    } else {
        (
            "encode-only",
            "t0; Plan::encode (the fill closure of publish_commits) into private scratch; t1.",
        )
    };
    control_result(
        options,
        variant,
        bracket,
        "none: every encoding is compared with the oracle body by the same thread after t1",
        total as u64,
        word_sum(&template[8..24]).wrapping_add(word_sum(&template[32..])),
        &verified,
        timed,
        Vec::new(),
        detail,
    )
}

fn run_control(options: &Options) -> Result<Value, String> {
    match options.variant.as_str() {
        "plain-append" => run_ring_control(options, false),
        "append-only" => run_ring_control(options, true),
        "private-copy" => run_private_copy(options),
        "clear-only" => run_clear_only(options),
        "encode-only" => run_encode(options, false),
        "plan-encode" => run_encode(options, true),
        other => Err(format!("unknown --variant {other}")),
    }
}
