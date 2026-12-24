//! Optional benchmark-candidate diagnostics. Not a production row, not part of the `mev-bench` matrix, and no claim about
//! production latency: every buffer here is private to this process, never
//! shared with a peer, and no production control word, fence or ring is
//! touched except through the read-only loads of the `fence` positive
//! controls described below.
//!
//! Build and run (the binary checks that it is pinned to exactly one CPU):
//!
//! ```text
//! cargo build -p mev-bench --release --example ring_candidates
//! taskset -c 6 target/release/examples/ring_candidates [copy|fence|all]
//! ```
//!
//! Knobs (environment): `MEV_RING_CANDIDATES_REVOLUTIONS` (timed revolutions
//! of the 16 MiB destination per variant and round, default 32) and
//! `MEV_RING_CANDIDATES_FENCE_ITERS` (timed iterations per variant, context
//! and round, default 10 000 000). Every result is one JSON object on one
//! line of stdout; the first line is the `meta` record with the parameters,
//! the variant descriptions and the symbol addresses.
//!
//! # `copy`: memory-loop candidates
//!
//! For each record size (2, 16, 64 and 256 KiB) every variant publishes
//! records into its own private 16 MiB destination (`MAP_PRIVATE |
//! MAP_ANONYMOUS`, `MADV_NOHUGEPAGE`: regular pages), rotating slot by slot
//! so that every line of it is written once per revolution, and after every
//! record stores a simulated head (a private `AtomicU64`) with `SeqCst`.
//! Before every record two source words are stamped with the record's
//! sequence, so the copied data changes every record; the source itself is
//! seeded and fixed. Set-up (mapping, first touch on the pinned CPU, source),
//! one warm-up of two revolutions, and the final whole-destination checksum
//! are outside the timed block. One `Instant` pair times each block; there is
//! no per-record clock.
//!
//! Variants (each its own non-inlined, unmangled symbol):
//!
//! - `atomic`: `mev_bench_cand_atomic`. Eight relaxed `AtomicU64` stores per
//!   64-byte line, in order; no vector or narrower stores are possible for
//!   atomics. The control for every prefetch variant.
//! - `atomic_prefetchw_256`, `_512`, `_next_record`:
//!   `mev_bench_cand_atomic_prefetchw`. The same loop and the same stores,
//!   plus one `PREFETCHW` per line, issued before that line's stores, of the
//!   line 256 bytes, 512 bytes or one whole record ahead, taken modulo the
//!   destination (so the target is the next slot of the rotation at the end
//!   of a record and never outside the allocation). Built only on x86-64 when
//!   `/proc/cpuinfo` reports an AMD CPU with the `3dnowprefetch` flag (the
//!   PREFETCHW CPUID bit); the instruction is emitted by inline assembly, so
//!   it is `prefetchw` and not a compiler-chosen substitute.
//! - `plain`: `mev_bench_cand_plain`. Ordinary `u64` writes of the same words
//!   through a `&mut [u64]` view, never an atomic pointer. The compiler may
//!   vectorize this loop or turn it into a `memcpy` call; the assembly decides
//!   which, and the two are not assumed to differ.
//! - `memcpy`: `mev_bench_cand_memcpy`. `copy_from_slice` of the record.
//! - `movnti`: `mev_bench_cand_stream`, 64 and 256 KiB only, x86-64 only.
//!   One 64-bit `MOVNTI` per word through a `&mut [u64]` view (never an
//!   atomic pointer), then `SFENCE` after the last word of every record and
//!   before its `SeqCst` head store.
//!
//! The atomic and the ordinary variants run under different Rust memory
//! models; equal timings are not asserted and not implied. All variants of a
//! size run the same sequences, so their final destinations must be equal:
//! each checksum is compared with the `memcpy` variant's of the same round.
//!
//! # `fence`: cost of the `SeqCst` load barriers around the park check
//!
//! The real `mev_api::park::wake_after_publish` is called with `parked == 0`
//! (the producer's fast path) through a `Load32` whose `load_seq_cst` is a
//! relaxed load with `seq_cst_load_barrier` (the production barrier) both
//! before and after it (as the mapped `RoU32` does), before only, after only,
//! or neither. "Neither", "before" and "after" are diagnostic controls, not
//! valid `Load32` implementations. Positive controls: the production heap
//! cell (`HeapLoad32`) and a real mapped `RoU32` (the `feed_parked` word of
//! a private, never-attached session of a private validator region) with the
//! real mapped wake cell. The same is repeated for a named 64-bit load
//! (private modes, `HeapLoad64`, mapped `RoU64` `heartbeat`). `call_only` is
//! the cost of one non-inlined call that returns a constant.
//!
//! Two contexts: `bare` (the call alone), and `publish_256` (before every
//! call, one 256-byte record of relaxed atomic stores and the `SeqCst` head
//! store into a private 64 KiB destination through `mev_bench_cand_atomic`,
//! the same symbol as the copy diagnostic). `bare` isolates the synthetic
//! begin/end cost of the barriers; `publish_256` is the same check inside an
//! active publish phase. Neither is a production latency.
#![allow(clippy::arithmetic_side_effects)]

use {
    mev_api::{
        access::{
            HeapLoad32, HeapLoad64, Load32, Load64, heap_cell32, heap_cell64, seq_cst_load_barrier,
        },
        layout::{LayoutConfig, Limits},
        park::{
            DeferredWake, HeapWakeWord, TokenBucket, WakeAction, heap_futex, wake_after_publish,
        },
        shm::{RoU32, RoU64, SessionRegion, ShmError, ValidatorRegion, WakeCell},
    },
    serde_json::{Value, json},
    std::{
        hint::black_box,
        process::ExitCode,
        sync::atomic::{AtomicU32, AtomicU64, Ordering},
        time::{Duration, Instant},
    },
};

const USAGE: &str = "usage: taskset -c CPU ring_candidates [copy|fence|all]";
const REVOLUTIONS_ENV: &str = "MEV_RING_CANDIDATES_REVOLUTIONS";
const FENCE_ITERS_ENV: &str = "MEV_RING_CANDIDATES_FENCE_ITERS";

const LINE_WORDS: usize = 8;
const LINE_BYTES: usize = 64;
/// Private rotating destination of every copy variant.
const DEST_BYTES: usize = 16 << 20;
const SIZES: [usize; 4] = [2 << 10, 16 << 10, 64 << 10, 256 << 10];
/// Smallest record size of the streaming variant.
const STREAM_MIN: usize = 64 << 10;
const ROUNDS: usize = 3;
const DEFAULT_REVOLUTIONS: u64 = 32;
const WARMUP_REVOLUTIONS: u64 = 2;
/// First sequence of the warm-up; the timed rounds start at `round + 1 << 40`.
/// Small enough that no head value (`(seq + 1) * record bytes`) overflows.
const WARMUP_BASE: u64 = 1 << 44;
const DEFAULT_FENCE_ITERS: u64 = 10_000_000;
const FENCE_WARMUP_ITERS: u64 = 1_000_000;
/// Record of the `publish_256` fence context, and its private destination.
const PUBLISH_RECORD: usize = 256;
const PUBLISH_DEST: usize = 64 << 10;
const SEED: u64 = 0x6d65_765f_7269_6e67;

pub type Line = [u64; LINE_WORDS];
pub type AtomicLine = [AtomicU64; LINE_WORDS];

/// The simulated head: private, on its own lines.
#[repr(align(128))]
pub struct Head(AtomicU64);

// ---- copy variants ----

#[inline(always)]
fn store_line(dst: &AtomicLine, src: &Line) {
    for (word, value) in dst.iter().zip(src) {
        word.store(*value, Ordering::Relaxed);
    }
}

/// Whole-record relaxed atomic stores, then the `SeqCst` head store.
#[inline(never)]
#[unsafe(no_mangle)]
pub fn mev_bench_cand_atomic(
    lines: &[AtomicLine],
    start: usize,
    src: &[Line],
    head: &AtomicU64,
    value: u64,
) {
    if let Some(dst) = lines.get(start..start + src.len()) {
        for (line, words) in dst.iter().zip(src) {
            store_line(line, words);
        }
    }
    head.store(value, Ordering::SeqCst);
}

/// [`mev_bench_cand_atomic`] plus one `PREFETCHW` per line of the line
/// `ahead` lines further on, modulo `lines.len()` (a power of two).
///
/// # Safety
/// The CPU must implement `PREFETCHW`.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn mev_bench_cand_atomic_prefetchw(
    lines: &[AtomicLine],
    start: usize,
    src: &[Line],
    ahead: usize,
    head: &AtomicU64,
    value: u64,
) {
    let mask = lines.len().wrapping_sub(1);
    if let Some(dst) = lines.get(start..start + src.len()) {
        for (index, (line, words)) in dst.iter().zip(src).enumerate() {
            if let Some(target) = lines.get((start + index + ahead) & mask) {
                // SAFETY: PREFETCHW is a hint that neither reads nor writes
                // memory and never faults; the address is inside the live
                // allocation; the caller guarantees the CPU implements it.
                unsafe {
                    core::arch::asm!(
                        "prefetchw byte ptr [{line}]",
                        line = in(reg) target.as_ptr(),
                        options(nostack, preserves_flags, readonly),
                    );
                }
            }
            store_line(line, words);
        }
    }
    head.store(value, Ordering::SeqCst);
}

/// Ordinary writes of the same words, then the `SeqCst` head store.
#[inline(never)]
#[unsafe(no_mangle)]
pub fn mev_bench_cand_plain(
    lines: &mut [Line],
    start: usize,
    src: &[Line],
    head: &AtomicU64,
    value: u64,
) {
    if let Some(dst) = lines.get_mut(start..start + src.len()) {
        for (line, words) in dst.iter_mut().zip(src) {
            for (word, from) in line.iter_mut().zip(words) {
                *word = *from;
            }
        }
    }
    head.store(value, Ordering::SeqCst);
}

/// `memcpy` of the record, then the `SeqCst` head store.
#[inline(never)]
#[unsafe(no_mangle)]
pub fn mev_bench_cand_memcpy(
    lines: &mut [Line],
    start: usize,
    src: &[Line],
    head: &AtomicU64,
    value: u64,
) {
    if let Some(dst) = lines.get_mut(start..start + src.len()) {
        dst.copy_from_slice(src);
    }
    head.store(value, Ordering::SeqCst);
}

/// One `MOVNTI` per word, `SFENCE` after the last, then the `SeqCst` head
/// store.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
#[unsafe(no_mangle)]
pub fn mev_bench_cand_stream(
    lines: &mut [Line],
    start: usize,
    src: &[Line],
    head: &AtomicU64,
    value: u64,
) {
    if let Some(dst) = lines.get_mut(start..start + src.len()) {
        for (line, words) in dst.iter_mut().zip(src) {
            for (word, from) in line.iter_mut().zip(words) {
                // SAFETY: `word` is a valid, aligned and exclusively borrowed
                // `u64`; MOVNTI is SSE2, part of the x86-64 baseline. The
                // SFENCE below orders it before any later store.
                unsafe {
                    core::arch::x86_64::_mm_stream_si64(
                        core::ptr::from_mut(word).cast::<i64>(),
                        *from as i64,
                    );
                }
            }
        }
    }
    // SAFETY: SFENCE has no operands and only orders stores; it is SSE, part
    // of the x86-64 baseline. Without `nomem` it is also a compiler barrier.
    unsafe { core::arch::asm!("sfence", options(nostack, preserves_flags)) };
    head.store(value, Ordering::SeqCst);
}

// ---- private memory ----

/// A private anonymous mapping of regular pages, never shared. Each region
/// is used through one view only: atomic for the atomic variants, plain for
/// the others.
struct Region {
    base: *mut u8,
    bytes: usize,
    nohugepage_errno: Option<i32>,
}

impl Region {
    fn new(bytes: usize) -> Result<Self, String> {
        // SAFETY: a new private mapping at an address chosen by the kernel;
        // no existing memory is affected.
        let base = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(format!(
                "mmap of {bytes} bytes: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: exactly the mapping just created.
        let rc = unsafe { libc::madvise(base, bytes, libc::MADV_NOHUGEPAGE) };
        let nohugepage_errno =
            (rc != 0).then(|| std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
        Ok(Self {
            base: base.cast(),
            bytes,
            nohugepage_errno,
        })
    }

    fn lines(&self) -> usize {
        self.bytes / LINE_BYTES
    }

    fn atomic(&self) -> &[AtomicLine] {
        // SAFETY: the mapping is page aligned, `bytes` is a multiple of 64,
        // it lives as long as `self`, and atomic regions are only ever
        // accessed through this view.
        unsafe { core::slice::from_raw_parts(self.base.cast::<AtomicLine>(), self.lines()) }
    }

    fn plain(&mut self) -> &mut [Line] {
        // SAFETY: as in `atomic`, for regions only ever accessed through
        // this view; `&mut self` makes the borrow exclusive.
        unsafe { core::slice::from_raw_parts_mut(self.base.cast::<Line>(), self.lines()) }
    }

    fn plain_ref(&self) -> &[Line] {
        // SAFETY: as in `plain`, shared.
        unsafe { core::slice::from_raw_parts(self.base.cast::<Line>(), self.lines()) }
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: the mapping this region created; no view outlives `self`.
        unsafe { libc::munmap(self.base.cast(), self.bytes) };
    }
}

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn source(lines: usize, seed: u64) -> Vec<Line> {
    let mut state = seed;
    (0..lines)
        .map(|_| core::array::from_fn(|_| splitmix(&mut state)))
        .collect()
}

/// The per-record change of the source: its first and last word.
#[inline(always)]
fn stamp(src: &mut [Line], seq: u64) {
    if let Some(first) = src.first_mut() {
        first[0] = seq;
    }
    if let Some(last) = src.last_mut() {
        last[LINE_WORDS - 1] = seq.rotate_left(29) ^ SEED;
    }
}

fn fold(acc: u64, word: u64) -> u64 {
    (acc ^ word)
        .wrapping_mul(0x0000_0100_0000_01b3)
        .rotate_left(5)
}

fn checksum_atomic(lines: &[AtomicLine]) -> u64 {
    lines
        .iter()
        .flatten()
        .fold(SEED, |acc, word| fold(acc, word.load(Ordering::Relaxed)))
}

fn checksum_plain(lines: &[Line]) -> u64 {
    lines
        .iter()
        .flatten()
        .fold(SEED, |acc, word| fold(acc, *word))
}

// ---- host ----

struct Host {
    cpu: usize,
    vendor: String,
    model: String,
    prefetchw: bool,
    stream: bool,
}

/// The single CPU this process is allowed to run on.
fn pinned_cpu() -> Result<usize, String> {
    const MASK_WORDS: usize = 16;
    let mut mask = [0u64; MASK_WORDS];
    // SAFETY: `mask` is a writable bitmask of the size passed; 0 is this
    // thread.
    let rc = unsafe {
        libc::sched_getaffinity(
            0,
            core::mem::size_of_val(&mask),
            mask.as_mut_ptr().cast::<libc::cpu_set_t>(),
        )
    };
    if rc != 0 {
        return Err(format!(
            "sched_getaffinity: {}",
            std::io::Error::last_os_error()
        ));
    }
    let cpus: Vec<usize> = (0..MASK_WORDS * 64)
        .filter(|cpu| (mask[cpu / 64] >> (cpu % 64)) & 1 == 1)
        .collect();
    let [cpu] = cpus[..] else {
        return Err(format!(
            "not pinned to one CPU (allowed: {cpus:?}); run under taskset -c CPU"
        ));
    };
    // SAFETY: no preconditions.
    let on = unsafe { libc::sched_getcpu() };
    if usize::try_from(on).ok() != Some(cpu) {
        return Err(format!("pinned to CPU {cpu} but running on {on}"));
    }
    Ok(cpu)
}

fn host() -> Result<Host, String> {
    let cpu = pinned_cpu()?;
    let info = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let field = |name: &str| {
        info.lines()
            .find_map(|line| {
                let (key, value) = line.split_once(':')?;
                (key.trim() == name).then(|| value.trim().to_string())
            })
            .unwrap_or_default()
    };
    let vendor = field("vendor_id");
    let flags = field("flags");
    let prefetchw = cfg!(target_arch = "x86_64")
        && vendor == "AuthenticAMD"
        && flags.split_whitespace().any(|flag| flag == "3dnowprefetch");
    Ok(Host {
        cpu,
        model: field("model name"),
        vendor,
        prefetchw,
        stream: cfg!(target_arch = "x86_64"),
    })
}

fn env_u64(name: &str, default: u64) -> Result<u64, String> {
    match std::env::var(name) {
        Ok(text) => match text.parse::<u64>() {
            Ok(0) | Err(_) => Err(format!("{name}={text}: expected a positive integer")),
            Ok(value) => Ok(value),
        },
        Err(_) => Ok(default),
    }
}

/// Round 0 in list order, round 1 reversed, round 2 rotated by half.
fn order(count: usize, round: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..count).collect();
    match round % 3 {
        0 => {}
        1 => order.reverse(),
        _ => order.rotate_left(count / 2),
    }
    order
}

fn order_name(round: usize) -> &'static str {
    match round % 3 {
        0 => "forward",
        1 => "reversed",
        _ => "rotated by half",
    }
}

fn ns(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

fn hex(value: u64) -> String {
    format!("{value:#018x}")
}

fn emit(value: &Value) {
    println!("{value}");
}

// ---- copy diagnostic ----

#[derive(Clone, Copy)]
enum Ahead {
    Bytes256,
    Bytes512,
    NextRecord,
}

impl Ahead {
    fn lines(self, record_lines: usize) -> usize {
        match self {
            Self::Bytes256 => 256 / LINE_BYTES,
            Self::Bytes512 => 512 / LINE_BYTES,
            Self::NextRecord => record_lines,
        }
    }
}

#[derive(Clone, Copy)]
enum CopyKind {
    Atomic,
    Prefetchw(Ahead),
    Plain,
    Memcpy,
    Stream,
}

impl CopyKind {
    fn name(self) -> &'static str {
        match self {
            Self::Atomic => "atomic",
            Self::Prefetchw(Ahead::Bytes256) => "atomic_prefetchw_256",
            Self::Prefetchw(Ahead::Bytes512) => "atomic_prefetchw_512",
            Self::Prefetchw(Ahead::NextRecord) => "atomic_prefetchw_next_record",
            Self::Plain => "plain",
            Self::Memcpy => "memcpy",
            Self::Stream => "movnti",
        }
    }

    fn symbol(self) -> &'static str {
        match self {
            Self::Atomic => "mev_bench_cand_atomic",
            Self::Prefetchw(_) => "mev_bench_cand_atomic_prefetchw",
            Self::Plain => "mev_bench_cand_plain",
            Self::Memcpy => "mev_bench_cand_memcpy",
            Self::Stream => "mev_bench_cand_stream",
        }
    }

    fn is_atomic(self) -> bool {
        matches!(self, Self::Atomic | Self::Prefetchw(_))
    }

    fn describe(self) -> Value {
        let (stores, ordering, extra) = match self {
            Self::Atomic => (
                "8 x 64-bit relaxed AtomicU64 stores per line, in order",
                "SeqCst head store after the record",
                "control of the prefetchw variants (same loop, no prefetch)",
            ),
            Self::Prefetchw(_) => (
                "8 x 64-bit relaxed AtomicU64 stores per line, in order",
                "SeqCst head store after the record",
                "one PREFETCHW per line, before that line's stores, of the line `ahead` further \
                 on modulo the 16 MiB destination",
            ),
            Self::Plain => (
                "ordinary u64 writes through &mut [u64]; vectorization or a memcpy call is the \
                 compiler's choice",
                "SeqCst head store after the record",
                "never an atomic pointer",
            ),
            Self::Memcpy => (
                "copy_from_slice (memcpy) of the record",
                "SeqCst head store after the record",
                "never an atomic pointer",
            ),
            Self::Stream => (
                "8 x 64-bit MOVNTI per line through &mut [u64]",
                "SFENCE after the last word, then the SeqCst head store",
                "64 and 256 KiB only; never an atomic pointer",
            ),
        };
        let ahead = match self {
            Self::Prefetchw(ahead) => json!(
                SIZES
                    .iter()
                    .map(|size| {
                        let lines = ahead.lines(size / LINE_BYTES);
                        json!({"record_bytes": size, "ahead_lines": lines,
                               "ahead_bytes": lines * LINE_BYTES})
                    })
                    .collect::<Vec<_>>()
            ),
            _ => Value::Null,
        };
        json!({"variant": self.name(), "symbol": self.symbol(), "stores": stores,
               "ordering": ordering, "note": extra, "prefetch_distance": ahead})
    }
}

struct CopyVariant {
    kind: CopyKind,
    region: Region,
    head: Box<Head>,
}

impl CopyVariant {
    /// Maps and first-touches the destination on the pinned CPU.
    fn new(kind: CopyKind) -> Result<Self, String> {
        let mut region = Region::new(DEST_BYTES)?;
        if !region.lines().is_power_of_two() {
            return Err("destination lines must be a power of two".into());
        }
        if kind.is_atomic() {
            for line in region.atomic() {
                store_line(line, &[0x5a; LINE_WORDS]);
            }
        } else {
            region.plain().fill([0x5a; LINE_WORDS]);
        }
        Ok(Self {
            kind,
            region,
            head: Box::new(Head(AtomicU64::new(0))),
        })
    }

    fn checksum(&self) -> u64 {
        if self.kind.is_atomic() {
            checksum_atomic(self.region.atomic())
        } else {
            checksum_plain(self.region.plain_ref())
        }
    }

    /// `records` records with sequences `base..`, from slot 0. Timed.
    fn run(&mut self, src: &mut [Line], records: u64, base: u64) -> Duration {
        let record_lines = src.len();
        let slots = self.region.lines() / record_lines;
        let record_bytes = (record_lines * LINE_BYTES) as u64;
        let head = &self.head.0;
        match self.kind {
            CopyKind::Atomic => {
                let lines = self.region.atomic();
                drive(
                    src,
                    records,
                    base,
                    slots,
                    record_bytes,
                    |start, src, value| mev_bench_cand_atomic(lines, start, src, head, value),
                )
            }
            #[cfg(target_arch = "x86_64")]
            CopyKind::Prefetchw(ahead) => {
                let lines = self.region.atomic();
                let ahead = ahead.lines(record_lines);
                drive(
                    src,
                    records,
                    base,
                    slots,
                    record_bytes,
                    |start, src, value| {
                        // SAFETY: prefetchw variants are only built when the host
                        // reported PREFETCHW.
                        unsafe {
                            mev_bench_cand_atomic_prefetchw(lines, start, src, ahead, head, value)
                        }
                    },
                )
            }
            CopyKind::Plain => {
                let lines = self.region.plain();
                drive(
                    src,
                    records,
                    base,
                    slots,
                    record_bytes,
                    |start, src, value| mev_bench_cand_plain(lines, start, src, head, value),
                )
            }
            CopyKind::Memcpy => {
                let lines = self.region.plain();
                drive(
                    src,
                    records,
                    base,
                    slots,
                    record_bytes,
                    |start, src, value| mev_bench_cand_memcpy(lines, start, src, head, value),
                )
            }
            #[cfg(target_arch = "x86_64")]
            CopyKind::Stream => {
                let lines = self.region.plain();
                drive(
                    src,
                    records,
                    base,
                    slots,
                    record_bytes,
                    |start, src, value| mev_bench_cand_stream(lines, start, src, head, value),
                )
            }
            #[cfg(not(target_arch = "x86_64"))]
            CopyKind::Prefetchw(_) | CopyKind::Stream => {
                unreachable!("prefetchw and streaming variants are only built on x86-64")
            }
        }
    }
}

/// The timed block of one copy run: stamp, publish, next slot.
#[inline(always)]
fn drive(
    src: &mut [Line],
    records: u64,
    base: u64,
    slots: usize,
    record_bytes: u64,
    mut publish: impl FnMut(usize, &[Line], u64),
) -> Duration {
    let record_lines = src.len();
    let mut slot = 0usize;
    let begin = Instant::now();
    for index in 0..records {
        let seq = base + index;
        stamp(src, seq);
        publish(slot * record_lines, &*src, (seq + 1) * record_bytes);
        slot += 1;
        if slot == slots {
            slot = 0;
        }
    }
    begin.elapsed()
}

fn copy_kinds(host: &Host, size: usize) -> Vec<CopyKind> {
    let mut kinds = vec![CopyKind::Atomic];
    if host.prefetchw {
        kinds.extend([
            CopyKind::Prefetchw(Ahead::Bytes256),
            CopyKind::Prefetchw(Ahead::Bytes512),
            CopyKind::Prefetchw(Ahead::NextRecord),
        ]);
    }
    kinds.extend([CopyKind::Plain, CopyKind::Memcpy]);
    if host.stream && size >= STREAM_MIN {
        kinds.push(CopyKind::Stream);
    }
    kinds
}

/// Returns whether every result verified.
fn run_copy(host: &Host, revolutions: u64) -> Result<bool, String> {
    // Every variant any size uses, each with its own destination.
    let mut variants = copy_kinds(host, usize::MAX)
        .into_iter()
        .map(CopyVariant::new)
        .collect::<Result<Vec<_>, _>>()?;
    for variant in &variants {
        emit(&json!({
            "record": "copy_region", "variant": variant.kind.name(), "bytes": DEST_BYTES,
            "pages": "regular (MAP_PRIVATE|MAP_ANONYMOUS, MADV_NOHUGEPAGE)",
            "madv_nohugepage_errno": variant.region.nohugepage_errno,
            "first_touch_cpu": host.cpu,
        }));
    }

    let mut verified = true;
    for size in SIZES {
        let record_lines = size / LINE_BYTES;
        let slots = DEST_BYTES / size;
        let records = revolutions * slots as u64;
        let warmup = WARMUP_REVOLUTIONS * slots as u64;
        let mut src = source(record_lines, SEED ^ size as u64);
        let kinds = copy_kinds(host, size);
        let selected: Vec<usize> = kinds
            .iter()
            .filter_map(|kind| variants.iter().position(|v| v.kind.name() == kind.name()))
            .collect();

        for &index in &selected {
            variants[index].run(&mut src, warmup, WARMUP_BASE);
        }
        for round in 0..ROUNDS {
            let base = ((round as u64) + 1) << 40;
            let mut results = Vec::new();
            for (position, &slot) in order(selected.len(), round).iter().enumerate() {
                let variant = &mut variants[selected[slot]];
                let elapsed = variant.run(&mut src, records, base);
                let head = variant.head.0.load(Ordering::Relaxed);
                results.push((selected[slot], position, elapsed, head, variant.checksum()));
            }
            let reference = results
                .iter()
                .find(|result| matches!(variants[result.0].kind, CopyKind::Memcpy))
                .map(|result| result.4);
            let head_expected = (base + records) * size as u64;
            for (index, position, elapsed, head, checksum) in results {
                let kind = variants[index].kind;
                let ok = Some(checksum) == reference && head == head_expected;
                verified &= ok;
                let elapsed_ns = ns(elapsed);
                let bytes = records * size as u64;
                emit(&json!({
                    "record": "copy", "variant": kind.name(), "symbol": kind.symbol(),
                    "record_bytes": size, "round": round, "position": position,
                    "order": order_name(round),
                    "revolutions": revolutions, "slots": slots, "records": records,
                    "bytes": bytes, "ns": elapsed_ns,
                    "ns_per_record": elapsed_ns as f64 / records as f64,
                    "gb_per_s": bytes as f64 / elapsed_ns.max(1) as f64,
                    "prefetch_ahead_bytes": match kind {
                        CopyKind::Prefetchw(ahead) => json!(ahead.lines(record_lines) * LINE_BYTES),
                        _ => Value::Null,
                    },
                    "checksum": hex(checksum),
                    "reference_checksum": reference.map(hex),
                    "head": head, "head_expected": head_expected,
                    "verified": ok, "cpu": host.cpu,
                }));
            }
        }
    }
    Ok(verified)
}

// ---- fence diagnostic ----

const NEITHER: u8 = 0;
const BEFORE: u8 = 1;
const AFTER: u8 = 2;
const BOTH: u8 = BEFORE | AFTER;

/// A private 32-bit word whose `load_seq_cst` is a relaxed load with the
/// production barrier before and/or after it, as `MODE` says. Only `BOTH`
/// is what the mapped `RoU32` does; the others are diagnostic controls.
pub struct Private32<const MODE: u8>(AtomicU32);

impl<const MODE: u8> Load32 for Private32<MODE> {
    #[inline(always)]
    fn load_seq_cst(&self) -> u32 {
        if MODE & BEFORE != 0 {
            seq_cst_load_barrier();
        }
        let value = self.0.load(Ordering::Relaxed);
        if MODE & AFTER != 0 {
            seq_cst_load_barrier();
        }
        value
    }
}

/// The 64-bit counterpart of [`Private32`].
pub struct Private64<const MODE: u8>(AtomicU64);

impl<const MODE: u8> Private64<MODE> {
    #[inline(always)]
    fn load(&self) -> u64 {
        if MODE & BEFORE != 0 {
            seq_cst_load_barrier();
        }
        let value = self.0.load(Ordering::Relaxed);
        if MODE & AFTER != 0 {
            seq_cst_load_barrier();
        }
        value
    }
}

macro_rules! park_fn {
    ($name:ident, $wake:ty, $parked:ty) => {
        /// `wake_after_publish` with this park word, not inlined.
        #[inline(never)]
        #[unsafe(no_mangle)]
        pub fn $name(
            wake: &$wake,
            parked: &$parked,
            bucket: &mut TokenBucket,
            deferred: &DeferredWake,
            now_ns: u64,
        ) -> WakeAction {
            wake_after_publish(wake, parked, bucket, deferred, now_ns)
        }
    };
}

park_fn!(
    mev_bench_cand_park_neither,
    HeapWakeWord,
    Private32<NEITHER>
);
park_fn!(mev_bench_cand_park_before, HeapWakeWord, Private32<BEFORE>);
park_fn!(mev_bench_cand_park_after, HeapWakeWord, Private32<AFTER>);
park_fn!(mev_bench_cand_park_both, HeapWakeWord, Private32<BOTH>);
park_fn!(mev_bench_cand_park_heap, HeapWakeWord, HeapLoad32);
park_fn!(mev_bench_cand_park_mapped, WakeCell, RoU32);

macro_rules! load64_fn {
    ($name:ident, $word:ty, $load:ident) => {
        /// One named 64-bit control load, not inlined.
        #[inline(never)]
        #[unsafe(no_mangle)]
        pub fn $name(word: &$word) -> u64 {
            word.$load()
        }
    };
}

load64_fn!(mev_bench_cand_load64_neither, Private64<NEITHER>, load);
load64_fn!(mev_bench_cand_load64_before, Private64<BEFORE>, load);
load64_fn!(mev_bench_cand_load64_after, Private64<AFTER>, load);
load64_fn!(mev_bench_cand_load64_both, Private64<BOTH>, load);
load64_fn!(mev_bench_cand_load64_heap, HeapLoad64, load_seq_cst);
load64_fn!(mev_bench_cand_load64_mapped, RoU64, load_seq_cst);

/// One non-inlined call and nothing else.
#[inline(never)]
#[unsafe(no_mangle)]
pub fn mev_bench_cand_call_only() -> u64 {
    black_box(0)
}

#[derive(Clone, Copy)]
enum FenceKind {
    CallOnly,
    Park(u8),
    ParkHeap,
    ParkMapped,
    Load64(u8),
    Load64Heap,
    Load64Mapped,
}

const FENCE_KINDS: [FenceKind; 13] = [
    FenceKind::CallOnly,
    FenceKind::Park(NEITHER),
    FenceKind::Park(BEFORE),
    FenceKind::Park(AFTER),
    FenceKind::Park(BOTH),
    FenceKind::ParkHeap,
    FenceKind::ParkMapped,
    FenceKind::Load64(NEITHER),
    FenceKind::Load64(BEFORE),
    FenceKind::Load64(AFTER),
    FenceKind::Load64(BOTH),
    FenceKind::Load64Heap,
    FenceKind::Load64Mapped,
];

fn mode_name(mode: u8) -> &'static str {
    match mode {
        NEITHER => "neither",
        BEFORE => "before",
        AFTER => "after",
        _ => "both",
    }
}

impl FenceKind {
    fn name(self) -> String {
        match self {
            Self::CallOnly => "call_only".into(),
            Self::Park(mode) => format!("park32_{}", mode_name(mode)),
            Self::ParkHeap => "park32_heap".into(),
            Self::ParkMapped => "park32_mapped".into(),
            Self::Load64(mode) => format!("load64_{}", mode_name(mode)),
            Self::Load64Heap => "load64_heap".into(),
            Self::Load64Mapped => "load64_mapped".into(),
        }
    }

    fn symbol(self) -> String {
        format!("mev_bench_cand_{}", self.name().replace("32", ""))
    }

    fn describe(self) -> Value {
        let (backend, barriers, load) = match self {
            Self::CallOnly => ("none", "none", "none: returns black_box(0)"),
            Self::Park(mode) => (
                "private AtomicU32 (diagnostic Load32)",
                mode_name(mode),
                "relaxed 32-bit load inside wake_after_publish",
            ),
            Self::ParkHeap => (
                "production HeapLoad32 (heap Arc<AtomicU32>)",
                "both",
                "SeqCst 32-bit load inside wake_after_publish",
            ),
            Self::ParkMapped => (
                "production RoU32 feed_parked of a private session mapping; WakeCell wake",
                "both",
                "relaxed 32-bit load (bounds-checked mapping cell) inside wake_after_publish",
            ),
            Self::Load64(mode) => ("private AtomicU64", mode_name(mode), "relaxed 64-bit load"),
            Self::Load64Heap => (
                "production HeapLoad64 (heap Arc<AtomicU64>)",
                "both",
                "SeqCst 64-bit load",
            ),
            Self::Load64Mapped => (
                "production RoU64 heartbeat of a private session mapping",
                "both",
                "relaxed 64-bit load (bounds-checked mapping cell)",
            ),
        };
        json!({"variant": self.name(), "symbol": self.symbol(), "backend": backend,
               "seq_cst_load_barrier": barriers, "load": load})
    }

    /// The accumulated result each iteration must add.
    fn expected_per_call(self) -> u64 {
        match self {
            Self::CallOnly | Self::Load64Mapped => 0,
            _ => 1,
        }
    }
}

struct FenceRig {
    wake: HeapWakeWord,
    deferred: DeferredWake,
    bucket: TokenBucket,
    p32_neither: Private32<NEITHER>,
    p32_before: Private32<BEFORE>,
    p32_after: Private32<AFTER>,
    p32_both: Private32<BOTH>,
    heap32: HeapLoad32,
    p64_neither: Private64<NEITHER>,
    p64_before: Private64<BEFORE>,
    p64_after: Private64<AFTER>,
    p64_both: Private64<BOTH>,
    heap64: HeapLoad64,
    mapped_wake: WakeCell,
    mapped_parked: RoU32,
    mapped_word: RoU64,
    publish_region: Region,
    publish_src: Vec<Line>,
    head: Box<Head>,
    _session: SessionRegion,
    _region: ValidatorRegion,
}

impl FenceRig {
    fn new() -> Result<Self, String> {
        let shm = |error: ShmError| format!("{error:?}");
        let region = ValidatorRegion::create(
            &LayoutConfig {
                feed_ring_count: 4,
                feed_ring_bytes: 65_536,
                inject_ring_bytes: 32_768,
                query_ring_bytes: 65_536,
            },
            &Limits {
                max_record_bytes: 4096,
                ..Limits::default()
            },
        )
        .map_err(shm)?;
        let session = region.new_session(1).map_err(shm)?;
        let mapped_wake = region.control().map_err(shm)?.feed_wake;
        let session_control = session.control().map_err(shm)?;
        let publish_region = Region::new(PUBLISH_DEST)?;
        for line in publish_region.atomic() {
            store_line(line, &[0x5a; LINE_WORDS]);
        }
        Ok(Self {
            wake: heap_futex().0,
            deferred: DeferredWake::new(),
            bucket: TokenBucket::new(0),
            p32_neither: Private32(AtomicU32::new(0)),
            p32_before: Private32(AtomicU32::new(0)),
            p32_after: Private32(AtomicU32::new(0)),
            p32_both: Private32(AtomicU32::new(0)),
            heap32: heap_cell32(0).1,
            p64_neither: Private64(AtomicU64::new(1)),
            p64_before: Private64(AtomicU64::new(1)),
            p64_after: Private64(AtomicU64::new(1)),
            p64_both: Private64(AtomicU64::new(1)),
            heap64: heap_cell64(1).1,
            mapped_wake,
            mapped_parked: session_control.feed_parked,
            mapped_word: session_control.heartbeat,
            publish_region,
            publish_src: source(PUBLISH_RECORD / LINE_BYTES, SEED ^ 0x100),
            head: Box::new(Head(AtomicU64::new(0))),
            _session: session,
            _region: region,
        })
    }

    /// `iters` calls of `kind`, each preceded by a 256-byte publish when
    /// `publish` is set. Timed.
    fn run(&mut self, kind: FenceKind, iters: u64, publish: bool) -> (Duration, u64) {
        let Self {
            wake,
            deferred,
            bucket,
            p32_neither,
            p32_before,
            p32_after,
            p32_both,
            heap32,
            p64_neither,
            p64_before,
            p64_after,
            p64_both,
            heap64,
            mapped_wake,
            mapped_parked,
            mapped_word,
            publish_region,
            publish_src,
            head,
            ..
        } = self;
        let mut context = if publish {
            Some(Publish {
                lines: publish_region.atomic(),
                src: &mut publish_src[..],
                head: &head.0,
            })
        } else {
            None
        };
        let context = context.as_mut();
        let now = black_box(0u64);
        let not_parked = |action: WakeAction| u64::from(matches!(action, WakeAction::NotParked));
        match kind {
            FenceKind::CallOnly => fence_loop(iters, context, mev_bench_cand_call_only),
            FenceKind::Park(NEITHER) => fence_loop(iters, context, || {
                not_parked(mev_bench_cand_park_neither(
                    wake,
                    p32_neither,
                    bucket,
                    deferred,
                    now,
                ))
            }),
            FenceKind::Park(BEFORE) => fence_loop(iters, context, || {
                not_parked(mev_bench_cand_park_before(
                    wake, p32_before, bucket, deferred, now,
                ))
            }),
            FenceKind::Park(AFTER) => fence_loop(iters, context, || {
                not_parked(mev_bench_cand_park_after(
                    wake, p32_after, bucket, deferred, now,
                ))
            }),
            FenceKind::Park(_) => fence_loop(iters, context, || {
                not_parked(mev_bench_cand_park_both(
                    wake, p32_both, bucket, deferred, now,
                ))
            }),
            FenceKind::ParkHeap => fence_loop(iters, context, || {
                not_parked(mev_bench_cand_park_heap(
                    wake, heap32, bucket, deferred, now,
                ))
            }),
            FenceKind::ParkMapped => fence_loop(iters, context, || {
                not_parked(mev_bench_cand_park_mapped(
                    mapped_wake,
                    mapped_parked,
                    bucket,
                    deferred,
                    now,
                ))
            }),
            FenceKind::Load64(NEITHER) => fence_loop(iters, context, || {
                mev_bench_cand_load64_neither(p64_neither)
            }),
            FenceKind::Load64(BEFORE) => {
                fence_loop(iters, context, || mev_bench_cand_load64_before(p64_before))
            }
            FenceKind::Load64(AFTER) => {
                fence_loop(iters, context, || mev_bench_cand_load64_after(p64_after))
            }
            FenceKind::Load64(_) => {
                fence_loop(iters, context, || mev_bench_cand_load64_both(p64_both))
            }
            FenceKind::Load64Heap => {
                fence_loop(iters, context, || mev_bench_cand_load64_heap(heap64))
            }
            FenceKind::Load64Mapped => {
                fence_loop(iters, context, || mev_bench_cand_load64_mapped(mapped_word))
            }
        }
    }
}

struct Publish<'a> {
    lines: &'a [AtomicLine],
    src: &'a mut [Line],
    head: &'a AtomicU64,
}

/// The timed block of one fence run. Returns the elapsed time and the sum of
/// what the calls returned.
#[inline(always)]
fn fence_loop(
    iters: u64,
    publish: Option<&mut Publish<'_>>,
    mut call: impl FnMut() -> u64,
) -> (Duration, u64) {
    let mut acc = 0u64;
    let elapsed = match publish {
        None => {
            let begin = Instant::now();
            for _ in 0..iters {
                acc = acc.wrapping_add(call());
            }
            begin.elapsed()
        }
        Some(publish) => {
            let record_lines = publish.src.len();
            let slots = publish.lines.len() / record_lines;
            let mut slot = 0usize;
            let begin = Instant::now();
            for index in 0..iters {
                stamp(&mut *publish.src, index);
                mev_bench_cand_atomic(
                    publish.lines,
                    slot * record_lines,
                    &*publish.src,
                    publish.head,
                    (index + 1) * PUBLISH_RECORD as u64,
                );
                acc = acc.wrapping_add(call());
                slot += 1;
                if slot == slots {
                    slot = 0;
                }
            }
            begin.elapsed()
        }
    };
    (elapsed, acc)
}

/// Returns whether every result verified.
fn run_fence(host: &Host, iters: u64) -> Result<bool, String> {
    let mut rig = FenceRig::new()?;
    let mut verified = true;
    for (context, publish) in [("bare", false), ("publish_256", true)] {
        for kind in FENCE_KINDS {
            black_box(rig.run(kind, FENCE_WARMUP_ITERS, publish));
        }
        for round in 0..ROUNDS {
            for (position, &index) in order(FENCE_KINDS.len(), round).iter().enumerate() {
                let kind = FENCE_KINDS[index];
                let (elapsed, acc) = rig.run(kind, iters, publish);
                let expected = iters * kind.expected_per_call();
                let ok = acc == expected;
                verified &= ok;
                let elapsed_ns = ns(elapsed);
                emit(&json!({
                    "record": "fence", "context": context, "variant": kind.name(),
                    "symbol": kind.symbol(), "round": round, "position": position,
                    "order": order_name(round),
                    "iterations": iters, "ns": elapsed_ns,
                    "ns_per_op": elapsed_ns as f64 / iters as f64,
                    "publish_record_bytes": publish.then_some(PUBLISH_RECORD),
                    "sum": acc, "sum_expected": expected, "verified": ok, "cpu": host.cpu,
                }));
            }
        }
    }
    Ok(verified)
}

// ---- main ----

fn symbols() -> Value {
    let mut symbols = serde_json::Map::new();
    let mut add = |name: &str, address: usize| {
        symbols.insert(name.into(), json!(format!("{address:#x}")));
    };
    add(
        "mev_bench_cand_atomic",
        mev_bench_cand_atomic as *const () as usize,
    );
    #[cfg(target_arch = "x86_64")]
    add(
        "mev_bench_cand_atomic_prefetchw",
        mev_bench_cand_atomic_prefetchw as *const () as usize,
    );
    add(
        "mev_bench_cand_plain",
        mev_bench_cand_plain as *const () as usize,
    );
    add(
        "mev_bench_cand_memcpy",
        mev_bench_cand_memcpy as *const () as usize,
    );
    #[cfg(target_arch = "x86_64")]
    add(
        "mev_bench_cand_stream",
        mev_bench_cand_stream as *const () as usize,
    );
    add(
        "mev_bench_cand_call_only",
        mev_bench_cand_call_only as *const () as usize,
    );
    add(
        "mev_bench_cand_park_neither",
        mev_bench_cand_park_neither as *const () as usize,
    );
    add(
        "mev_bench_cand_park_before",
        mev_bench_cand_park_before as *const () as usize,
    );
    add(
        "mev_bench_cand_park_after",
        mev_bench_cand_park_after as *const () as usize,
    );
    add(
        "mev_bench_cand_park_both",
        mev_bench_cand_park_both as *const () as usize,
    );
    add(
        "mev_bench_cand_park_heap",
        mev_bench_cand_park_heap as *const () as usize,
    );
    add(
        "mev_bench_cand_park_mapped",
        mev_bench_cand_park_mapped as *const () as usize,
    );
    add(
        "mev_bench_cand_load64_neither",
        mev_bench_cand_load64_neither as *const () as usize,
    );
    add(
        "mev_bench_cand_load64_before",
        mev_bench_cand_load64_before as *const () as usize,
    );
    add(
        "mev_bench_cand_load64_after",
        mev_bench_cand_load64_after as *const () as usize,
    );
    add(
        "mev_bench_cand_load64_both",
        mev_bench_cand_load64_both as *const () as usize,
    );
    add(
        "mev_bench_cand_load64_heap",
        mev_bench_cand_load64_heap as *const () as usize,
    );
    add(
        "mev_bench_cand_load64_mapped",
        mev_bench_cand_load64_mapped as *const () as usize,
    );
    Value::Object(symbols)
}

fn run(copy: bool, fence: bool) -> Result<bool, String> {
    let host = host()?;
    let revolutions = env_u64(REVOLUTIONS_ENV, DEFAULT_REVOLUTIONS)?;
    let fence_iters = env_u64(FENCE_ITERS_ENV, DEFAULT_FENCE_ITERS)?;
    let copy_variants = [
        CopyKind::Atomic,
        CopyKind::Prefetchw(Ahead::Bytes256),
        CopyKind::Prefetchw(Ahead::Bytes512),
        CopyKind::Prefetchw(Ahead::NextRecord),
        CopyKind::Plain,
        CopyKind::Memcpy,
        CopyKind::Stream,
    ];
    emit(&json!({
        "record": "meta",
        "tool": "mev-bench example ring_candidates (optional candidate diagnostics; \
                 not a production row or latency)",
        "arch": std::env::consts::ARCH,
        "cpu": host.cpu, "vendor": host.vendor, "model": host.model,
        "prefetchw_variants": host.prefetchw,
        "prefetchw_gate": "x86_64 and vendor AuthenticAMD and /proc/cpuinfo flag 3dnowprefetch",
        "stream_variant": host.stream,
        "stream_gate": "x86_64, record sizes >= 64 KiB",
        "pin": "external (taskset); checked: exactly one allowed CPU and running on it, \
                at start and at end",
        "copy": {
            "enabled": copy, "record_bytes": SIZES, "destination_bytes": DEST_BYTES,
            "revolutions": revolutions, "warmup_revolutions": WARMUP_REVOLUTIONS,
            "rounds": ROUNDS, "orders": ["forward", "reversed", "rotated by half"],
            "per_record": "stamp 2 source words (outside the symbol), call the symbol: \
                           copy into the next slot, then the private SeqCst head store",
            "clock": "one Instant pair around each block of records",
            "verification": "whole-destination checksum equal to the memcpy variant's of \
                             the same round, and the final head value",
            "variants": copy_variants.iter().map(|kind| kind.describe()).collect::<Vec<_>>(),
            "no_parity": "atomic and ordinary variants use different Rust memory models; \
                          equal timings are neither asserted nor implied",
        },
        "fence": {
            "enabled": fence, "iterations": fence_iters, "warmup_iterations": FENCE_WARMUP_ITERS,
            "rounds": ROUNDS, "contexts": {
                "bare": "the measured call alone",
                "publish_256": "mev_bench_cand_atomic of one 256-byte record into a private \
                                64 KiB destination (relaxed stores, SeqCst head store), then \
                                the measured call",
            },
            "parked": 0, "now_ns": "constant",
            "variants": FENCE_KINDS.iter().map(|kind| kind.describe()).collect::<Vec<_>>(),
        },
        "symbols": symbols(),
        "symbol_addresses": "runtime addresses in this process (position independent)",
    }));
    let mut verified = true;
    if copy {
        verified &= run_copy(&host, revolutions)?;
    }
    if fence {
        verified &= run_fence(&host, fence_iters)?;
    }
    let cpu = pinned_cpu()?;
    if cpu != host.cpu {
        return Err(format!("started on CPU {} and ended on {cpu}", host.cpu));
    }
    emit(&json!({"record": "done", "verified": verified, "cpu": cpu}));
    Ok(verified)
}

fn main() -> ExitCode {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "all".into());
    let (copy, fence) = match mode.as_str() {
        "copy" => (true, false),
        "fence" => (false, true),
        "all" => (true, true),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(copy, fence) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            emit(&json!({"record": "error", "error": error}));
            ExitCode::from(2)
        }
    }
}
