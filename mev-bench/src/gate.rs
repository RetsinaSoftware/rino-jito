//! T7 at gate level: the cost of a hook that finds the feature off, and of
//! one that finds it on with no session. Both are one relaxed atomic load
//! and one conditional branch to a cold, observable side.
//!
//! Symbols for disassembly (not inlined, not mangled):
//! `mev_bench_gate_disabled`, `mev_bench_gate_detached`,
//! `mev_bench_gate_baseline` and the cold side `mev_bench_gate_cold`.

use {
    crate::{
        Options, cpu,
        stats::{clock_pair_overhead, now_ns, prefaulted, quantiles},
    },
    serde_json::{Value, json},
    std::{
        hint::black_box,
        sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering},
    },
};

/// The words a tap looks at. Writable, at a stable address, and only ever
/// reached through `black_box`, so their values are not compile-time facts.
#[repr(C, align(64))]
pub struct Gate {
    /// 0 while the feature is off.
    pub enabled: AtomicU32,
    /// Null while no session is attached.
    pub session: AtomicPtr<u8>,
    /// Calls that took the cold side.
    pub cold_calls: AtomicU64,
}

static GATE: Gate = Gate {
    enabled: AtomicU32::new(0),
    session: AtomicPtr::new(core::ptr::null_mut()),
    cold_calls: AtomicU64::new(0),
};

/// What a hook does when it gets past the gate. Never taken while timing.
#[cold]
#[inline(never)]
#[unsafe(no_mangle)]
pub fn mev_bench_gate_cold(gate: &Gate) {
    gate.cold_calls.fetch_add(1, Ordering::Relaxed);
}

/// Hook with the feature off: one relaxed load of the flag and a branch.
#[inline(never)]
#[unsafe(no_mangle)]
pub fn mev_bench_gate_disabled(gate: &Gate) {
    if gate.enabled.load(Ordering::Relaxed) != 0 {
        mev_bench_gate_cold(gate);
    }
}

/// Hook with the feature on and no session: one relaxed load of the session
/// pointer and a branch.
#[inline(never)]
#[unsafe(no_mangle)]
pub fn mev_bench_gate_detached(gate: &Gate) {
    if !gate.session.load(Ordering::Relaxed).is_null() {
        mev_bench_gate_cold(gate);
    }
}

/// A call that does nothing, to show what the call itself costs.
#[inline(never)]
#[unsafe(no_mangle)]
pub fn mev_bench_gate_baseline(gate: &Gate) {
    black_box(gate);
}

/// Monomorphised per gate function, so the calls are direct.
fn time_batches<F: Fn(&Gate)>(gate_fn: F, batches: usize, batch: u64) -> Vec<u64> {
    let mut samples = prefaulted(batches);
    for _ in 0..batches {
        let t0 = now_ns();
        for _ in 0..batch {
            gate_fn(black_box(&GATE));
        }
        let t1 = now_ns();
        samples.push(t1.wrapping_sub(t0));
    }
    samples
}

fn report(name: &str, symbol: &str, mut samples: Vec<u64>, batch: u64) -> Value {
    let q = quantiles(&mut samples);
    json!({
        "path": name,
        "symbol": symbol,
        "timed_batches": samples.len(),
        "calls_per_batch": batch,
        "calls_exercised": samples.len() as u64 * batch,
        "batch_ns": q.map(|q| q.json()),
        "per_call_ns_batch_divided_by_calls": q.map(|q| q.json_per(batch)),
    })
}

/// `batches` timed batches of `batch` calls for each path.
pub fn run_gate(options: &Options, batches: u64, batch: u64) -> Result<Value, String> {
    let plan = cpu::plan(1, &options.cpus)?;
    // The calls are timed on the calling thread; its affinity is put back
    // when this row returns.
    let _affinity = cpu::AffinityGuard::save()?;
    cpu::pin(plan.producers[0])?;
    let batch = batch.max(1);
    let batches = batches as usize;
    GATE.enabled.store(black_box(0), Ordering::SeqCst);
    GATE.session
        .store(black_box(core::ptr::null_mut()), Ordering::SeqCst);
    let cold_before = GATE.cold_calls.load(Ordering::SeqCst);

    let baseline = time_batches(mev_bench_gate_baseline, batches, batch);
    let disabled = time_batches(mev_bench_gate_disabled, batches, batch);
    let detached = time_batches(mev_bench_gate_detached, batches, batch);
    let cold_during = GATE.cold_calls.load(Ordering::SeqCst) - cold_before;

    // The branches are real: flipping the words makes the same functions
    // take the cold side, visibly.
    let mut session_target = 0u8;
    GATE.enabled.store(black_box(1), Ordering::SeqCst);
    mev_bench_gate_disabled(black_box(&GATE));
    GATE.enabled.store(0, Ordering::SeqCst);
    GATE.session
        .store(black_box(&raw mut session_target), Ordering::SeqCst);
    mev_bench_gate_detached(black_box(&GATE));
    GATE.session.store(core::ptr::null_mut(), Ordering::SeqCst);
    let cold_after_flip = GATE.cold_calls.load(Ordering::SeqCst) - cold_before - cold_during;

    Ok(json!({
        "row": "gate",
        "label": "gate microbenchmark: one relaxed load and one branch; not the production \
                  hook (no filter, taps, swap, detach or panic hook)",
        "valid": cold_during == 0 && cold_after_flip == 2,
        "method": "each sample is one timed batch of calls to a non-inlined function; the \
                   per-call figure is the batch time divided by the calls in it. The clock \
                   pair is inside every batch and is not subtracted",
        "record_counters": "not applicable: no ring is touched; calls are counted instead",
        "cold_side_calls_while_timing": cold_during,
        "cold_side_calls_after_flipping_each_word": cold_after_flip,
        "clock_pair_overhead": clock_pair_overhead(1_000_000),
        "clock_pair_overhead_per_call_at_p50_note":
            "divide clock_pair_overhead by calls_per_batch for its share of a per-call figure",
        "paths": [
            report("disabled (flag is 0)", "mev_bench_gate_disabled", disabled, batch),
            report(
                "configured, no session (pointer is null)",
                "mev_bench_gate_detached",
                detached,
                batch
            ),
            report(
                "baseline: empty non-inlined call",
                "mev_bench_gate_baseline",
                baseline,
                batch
            ),
        ],
        "cpu": plan.producers[0],
    }))
}
