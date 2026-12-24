//! Clock and exact quantiles.

use serde_json::{Value, json};

/// `CLOCK_MONOTONIC` in nanoseconds (vDSO, no system call).
#[inline(always)]
pub fn now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) };
    (ts.tv_sec as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(ts.tv_nsec as u64)
}

/// Busy-waits until `deadline_ns`.
#[inline]
pub fn spin_until(deadline_ns: u64) {
    while now_ns() < deadline_ns {
        core::hint::spin_loop();
    }
}

/// Exact nearest-rank quantiles over every sample (no histogram).
#[derive(Clone, Copy, Debug)]
pub struct Quantiles {
    pub count: u64,
    pub min: u64,
    pub p50: u64,
    pub p99: u64,
    pub p999: u64,
    pub max: u64,
    pub mean: f64,
}

fn rank(sorted: &[u64], num: usize, den: usize) -> u64 {
    let n = sorted.len();
    let rank = (n * num).div_ceil(den).max(1);
    sorted[rank - 1]
}

/// Sorts `samples` in place. `None` when there are none.
pub fn quantiles(samples: &mut [u64]) -> Option<Quantiles> {
    if samples.is_empty() {
        return None;
    }
    samples.sort_unstable();
    let sum: u128 = samples.iter().map(|s| u128::from(*s)).sum();
    Some(Quantiles {
        count: samples.len() as u64,
        min: samples[0],
        p50: rank(samples, 1, 2),
        p99: rank(samples, 99, 100),
        p999: rank(samples, 999, 1000),
        max: samples[samples.len() - 1],
        mean: sum as f64 / samples.len() as f64,
    })
}

impl Quantiles {
    pub fn json(&self) -> Value {
        json!({
            "samples": self.count,
            "min_ns": self.min,
            "p50_ns": self.p50,
            "p99_ns": self.p99,
            "p99_9_ns": self.p999,
            "max_ns": self.max,
            "mean_ns": self.mean,
        })
    }

    /// The same quantiles divided by `divisor` (calls per timed batch).
    pub fn json_per(&self, divisor: u64) -> Value {
        let d = divisor as f64;
        json!({
            "samples": self.count,
            "min_ns": self.min as f64 / d,
            "p50_ns": self.p50 as f64 / d,
            "p99_ns": self.p99 as f64 / d,
            "p99_9_ns": self.p999 as f64 / d,
            "max_ns": self.max as f64 / d,
            "mean_ns": self.mean / d,
        })
    }
}

pub fn quantiles_json(samples: &mut [u64]) -> Value {
    quantiles(samples).map_or(Value::Null, |q| q.json())
}

/// Cost of one adjacent pair of clock reads, the floor of every latency
/// sample. Reported next to the results, never subtracted from them.
pub fn clock_pair_overhead(samples: usize) -> Value {
    let mut out = vec![0u64; samples.max(1)];
    for slot in out.iter_mut() {
        let t0 = now_ns();
        let t1 = now_ns();
        *slot = t1.wrapping_sub(t0);
    }
    quantiles_json(&mut out)
}

/// A sample buffer whose pages are touched before the measurement starts.
pub fn prefaulted(len: usize) -> Vec<u64> {
    let mut out = vec![0u64; len];
    for slot in out.iter_mut().step_by(512) {
        *slot = core::hint::black_box(1);
    }
    out.clear();
    out
}
