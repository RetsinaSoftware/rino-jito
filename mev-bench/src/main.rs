//! Ring-level and gate microbenchmarks for the out-of-process MEV module
//! (design section 10, WP1 scope). Every row is one JSON object on one line
//! of stdout (and of `--out FILE` if given); progress goes to stderr.
//!
//! These are microbenchmarks of `mev-api`: no filter, no validator taps, no
//! subscription swap, detach or panic hook. They are not T1 or T7
//! acceptance.
// A benchmark binary: plain arithmetic on counters and sizes, and
// immediately invoked closures as `try` blocks around thread set-up.
#![allow(clippy::arithmetic_side_effects, clippy::redundant_closure_call)]

mod cpu;
mod floor;
mod gate;
mod perfctl;
mod publish;
mod rig;
mod stats;
mod t5;
mod wake;

use {
    serde_json::{Value, json},
    std::{ffi::CStr, io::Write},
};

const USAGE: &str = "\
usage: mev-bench MODE [OPTIONS]

modes:
  meta              host, kernel, allowed CPUs, huge pages, clock overhead
  publish           producer cost: stamp + typed encode + copy + publish + wake branch
  full              ring-full path: every measured offer is dropped
  wake-direct       publish to a consumer asleep in FUTEX_WAIT, direct FUTEX_WAKE
  wake-suppressed   the same with an exhausted wake budget; a helper thread wakes
  t5                one ring vs shaq spsc, 256-byte records
  gate              off / no-session gate: one relaxed load and a branch
  all               meta, publish at 2048/16384/65536/262144 bytes with 1 and 64
                    producers, full, wake-direct, wake-suppressed, t5, gate

options (defaults in brackets):
  --samples N          records, kernel hits (wake) or timed batches (gate) [10000000];
                       publish: the total over all producers (at least one each),
                       any remainder goes to the first producers
  --producers N        publish: producers, one ring each [1]
  --record-bytes N     publish/full/wake: ring record size, header included [2048]
  --ring-bytes N       capacity of each ring, power of two [16777216]
  --rate N             publish: records per second per producer, 0 = closed loop [0]
  --max-attempts N     wake: publish limit while collecting kernel hits [2 x samples]
  --batch N            gate: calls per timed batch [64]
  --rounds N           t5: alternating rounds [3]
  --t5-ring-bytes N    t5: queue size in bytes for both queues [1048576]
  --producer-cpus L    CPU list for producers, e.g. 6 or 9-40,57-88 [6, or automatic]
  --consumer-cpu N     [7]
  --helper-cpu N       [8]
  --out FILE           also append every row to FILE

environment:
  MEV_BENCH_FLOORS=1   after each publish, full, wake and t5 measurement, also measure
                       a plain memcpy of the same record bytes into private memory with
                       the ring's geometry and report it as the row's \"floor\"
  MEV_BENCH_PERF_CTL=FIFO MEV_BENCH_PERF_ACK=FIFO
                       publish, t5: bracket the real loops with enable/disable on the
                       control pair of `perf stat -D -1 --control=fifo:CTL,ACK`
  MEV_BENCH_PERF_SCOPE=mev|shaq
                       t5 with the perf control: the queue whose rounds are counted
  MEV_BENCH_T5_WORK=direct|historical|matched-staged
                       t5: both queues' per-record work [direct]. direct is the
                       primary optimized measurement, one copy into each queue and
                       one out, no staging; historical is the post-cursor control
                       (mev staged then appended, shaq the WP1 code); matched-staged
                       stages on both sides, then one copy in and one out

smoke test:  mev-bench all --samples 20000
full run:    mev-bench all
";

pub struct Options {
    pub samples: u64,
    pub producers: usize,
    pub record_bytes: u32,
    pub ring_bytes: u64,
    pub rate_per_producer: u64,
    pub max_attempts: Option<u64>,
    pub batch: u64,
    pub rounds: u32,
    pub t5_ring_bytes: u64,
    pub cpus: cpu::CpuOptions,
    pub out: Option<String>,
    /// `MEV_BENCH_FLOORS=1`: measure the memcpy floors next to the rows.
    pub floors: bool,
    /// `MEV_BENCH_PERF_CTL` / `MEV_BENCH_PERF_ACK`: external counter control.
    pub perf: Option<perfctl::PerfControl>,
    /// `MEV_BENCH_T5_WORK`: both queues' per-record work in t5.
    pub t5_work: t5::Work,
}

fn parse(args: &[String]) -> Result<(String, Options), String> {
    let mut options = Options {
        samples: 10_000_000,
        producers: 1,
        record_bytes: 2048,
        ring_bytes: 16 << 20,
        rate_per_producer: 0,
        max_attempts: None,
        batch: 64,
        rounds: 3,
        t5_ring_bytes: 1 << 20,
        cpus: cpu::CpuOptions::default(),
        out: None,
        floors: floor::enabled_from_env(),
        perf: perfctl::PerfControl::from_env()?,
        t5_work: t5::Work::from_env()?,
    };
    let mut iter = args.iter();
    let mode = iter.next().ok_or("missing MODE")?.clone();
    while let Some(flag) = iter.next() {
        let value = iter.next().ok_or_else(|| format!("{flag} needs a value"))?;
        let number = || -> Result<u64, String> {
            value
                .parse::<u64>()
                .map_err(|_| format!("{flag}: {value:?} is not a number"))
        };
        match flag.as_str() {
            "--samples" => options.samples = number()?,
            "--producers" => options.producers = number()? as usize,
            "--record-bytes" => {
                options.record_bytes =
                    u32::try_from(number()?).map_err(|_| "--record-bytes too large")?
            }
            "--ring-bytes" => options.ring_bytes = number()?,
            "--rate" => options.rate_per_producer = number()?,
            "--max-attempts" => options.max_attempts = Some(number()?),
            "--batch" => options.batch = number()?,
            "--rounds" => options.rounds = number()? as u32,
            "--t5-ring-bytes" => options.t5_ring_bytes = number()?,
            "--producer-cpus" => options.cpus.producers = Some(cpu::parse_cpu_list(value)?),
            "--consumer-cpu" => options.cpus.consumer = Some(number()? as usize),
            "--helper-cpu" => options.cpus.helper = Some(number()? as usize),
            "--out" => options.out = Some(value.clone()),
            other => return Err(format!("unknown option {other}")),
        }
    }
    if options.samples == 0 || options.producers == 0 {
        return Err("--samples and --producers must be positive".into());
    }
    if options.perf.is_some() && !matches!(mode.as_str(), "publish" | "t5") {
        return Err(format!(
            "{} is supported by the publish and t5 modes only",
            perfctl::ENV_CTL
        ));
    }
    Ok((mode, options))
}

fn field(bytes: &[libc::c_char]) -> String {
    // SAFETY: `uname` NUL-terminates every field it fills.
    unsafe { CStr::from_ptr(bytes.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

fn meminfo(key: &str) -> Option<String> {
    std::fs::read_to_string("/proc/meminfo")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix(':'))
        .map(|rest| rest.trim().to_string())
}

fn meta(args: &[String]) -> Value {
    // SAFETY: an all-zero utsname is a valid value for the kernel to fill.
    let mut uts: libc::utsname = unsafe { core::mem::zeroed() };
    // SAFETY: `uts` is valid and writable.
    unsafe { libc::uname(&raw mut uts) };
    json!({
        "row": "meta",
        "label": "mev-bench: ring-level and gate microbenchmarks of mev-api only",
        "not_measured": "filter, validator taps, subscription swap, detach, production panic \
                         hook, any validator integration",
        "args": args,
        "host": field(&uts.nodename),
        "kernel": format!("{} {}", field(&uts.sysname), field(&uts.release)),
        "machine": field(&uts.machine),
        "allowed_cpus": cpu::allowed().unwrap_or_default(),
        "hugepages_total": meminfo("HugePages_Total"),
        "hugepages_free": meminfo("HugePages_Free"),
        "hugepage_size": meminfo("Hugepagesize"),
        "clock": "CLOCK_MONOTONIC via clock_gettime",
        "clock_pair_overhead": stats::clock_pair_overhead(1_000_000),
        "quantiles": "exact nearest-rank over every sample, no histogram",
        "build": if cfg!(debug_assertions) { "debug (not for measurement)" } else { "release" },
        "memcpy_floors": {
            "enabled": floor::enabled_from_env(),
            "switch": "environment variable MEV_BENCH_FLOORS=1; the command line is the same \
                       with and without floors",
            "setup_affinity": "with floors enabled only, the thread that creates the regions \
                               is pinned to the first producer CPU while it creates and \
                               first-touches them and the floor memory, and restored before \
                               any thread is spawned or anything is timed",
        },
        "perf_control_selected": std::env::var(perfctl::ENV_CTL).is_ok(),
        "t5_work": t5::Work::from_env().map_or_else(|error| json!({"error": error}), |work| {
            json!(work.name())
        }),
    })
}

fn emit(row: &Value, out: Option<&str>) {
    let line = row.to_string();
    println!("{line}");
    if let Some(path) = out {
        let appended = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut file| writeln!(file, "{line}"));
        if let Err(error) = appended {
            eprintln!("mev-bench: cannot append to {path}: {error}");
        }
    }
}

fn wake_row(options: &Options, mode: wake::Mode) -> Result<Value, String> {
    let attempts = options
        .max_attempts
        .unwrap_or(options.samples.saturating_mul(2));
    wake::run_wake(
        options,
        mode,
        options.record_bytes,
        options.samples,
        attempts.max(options.samples),
    )
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mode, options) = match parse(&args) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("mev-bench: {error}\n\n{USAGE}");
            std::process::exit(2);
        }
    };
    type Row<'a> = (String, Box<dyn Fn() -> Result<Value, String> + 'a>);
    let options = &options;
    let publish = |producers: usize, record_bytes: u32| -> Row<'_> {
        (
            format!("publish {record_bytes} B x {producers}P"),
            Box::new(move || {
                publish::run_publish(options, producers, record_bytes, options.samples)
            }),
        )
    };
    let full = || -> Row<'_> {
        (
            "full".into(),
            Box::new(move || publish::run_full(options, options.record_bytes, options.samples)),
        )
    };
    let direct = || -> Row<'_> {
        (
            "wake-direct".into(),
            Box::new(move || wake_row(options, wake::Mode::Direct)),
        )
    };
    let suppressed = || -> Row<'_> {
        (
            "wake-suppressed".into(),
            Box::new(move || wake_row(options, wake::Mode::Suppressed)),
        )
    };
    let t5 = || -> Row<'_> {
        (
            "t5".into(),
            Box::new(move || t5::run_t5(options, options.samples, options.rounds)),
        )
    };
    let gate = || -> Row<'_> {
        (
            "gate".into(),
            Box::new(move || gate::run_gate(options, options.samples, options.batch)),
        )
    };
    let rows: Vec<Row<'_>> = match mode.as_str() {
        "meta" => Vec::new(),
        "publish" => vec![publish(options.producers, options.record_bytes)],
        "full" => vec![full()],
        "wake-direct" => vec![direct()],
        "wake-suppressed" => vec![suppressed()],
        "t5" => vec![t5()],
        "gate" => vec![gate()],
        "all" => {
            let mut rows = Vec::new();
            for producers in [1, 64] {
                for record_bytes in [2048, 16_384, 65_536, 262_144] {
                    rows.push(publish(producers, record_bytes));
                }
            }
            rows.extend([full(), direct(), suppressed(), t5(), gate()]);
            rows
        }
        other => {
            eprintln!("mev-bench: unknown mode {other}\n\n{USAGE}");
            std::process::exit(2);
        }
    };

    let out = options.out.as_deref();
    emit(&meta(&args), out);
    let mut failed = 0;
    for (name, run) in rows {
        eprintln!("mev-bench: running {name}");
        // Rows that pin the calling thread restore it themselves; this one
        // also covers any future row, so every row plans with the caller's
        // original cpuset.
        let affinity = cpu::AffinityGuard::save();
        if let Err(error) = &affinity {
            eprintln!("mev-bench: {name}: affinity not saved: {error}");
        }
        let result = run();
        drop(affinity);
        match result {
            Ok(mut row) => {
                if row.get("valid") != Some(&Value::Bool(true)) {
                    eprintln!("mev-bench: {name}: row is marked invalid, see its counters");
                    failed += 1;
                }
                if options.floors {
                    if name == "gate" && row.get("floor").is_none() {
                        // The gate row moves no record bytes. Every other
                        // row must carry its own measured floor.
                        floor::attach(
                            &mut row,
                            Some(json!({
                                "valid": true,
                                "applicable": false,
                                "reason": "the row copies no record bytes; there is no memcpy \
                                           floor for it",
                            })),
                        );
                    }
                    let floor_valid = row.get("floor").and_then(|floor| floor.get("valid"));
                    if floor_valid != Some(&Value::Bool(true)) {
                        eprintln!(
                            "mev-bench: {name}: memcpy floor is missing or invalid, see row.floor"
                        );
                        failed += 1;
                    }
                }
                emit(&row, out);
            }
            Err(error) => {
                eprintln!("mev-bench: {name}: {error}");
                emit(&json!({"row": name, "valid": false, "error": error}), out);
                failed += 1;
            }
        }
    }
    if failed != 0 {
        std::process::exit(1);
    }
}
