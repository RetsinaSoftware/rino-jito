//! Opt-in hardware floors (design 16.3): next to a T1 or T5 row, the cost of
//! one plain `memcpy` of the same record bytes into a private buffer with the
//! ring's geometry, measured in the same invocation after the row's primary
//! phase has finished.
//!
//! Enabled by the environment variable `MEV_BENCH_FLOORS=1` only, so the
//! command line of a row is the same with and without floors. Without it no
//! floor memory exists, no floor code runs, no affinity is changed during
//! set-up and the rows carry no `floor` key.
//!
//! What a floor is, and is not:
//!
//! - One `memcpy` per measured operation, from a producer-private record
//!   image into a rotating destination inside a private, pre-faulted
//!   `MAP_SHARED` memfd mapping. The descriptor is closed right after the
//!   mapping is made and is never handed to another process, so no peer maps
//!   these pages in this run.
//! - The record image is the ring record itself: the 16-byte record header
//!   followed by the body the real encoder produces. The per-record fields
//!   (sequences, lamports, the first eight data bytes) are patched outside
//!   the timed section, as `Source::prepare` does; `publish_ns` is stored
//!   inside it, as the real path does.
//! - T1 floors use the timed envelope of `Source::timed_publish`: clock
//!   read, clock read (the stamp), the work, clock read.
//! - A floor has no consumer, no publication, no credit, no wake, no park and
//!   no protocol check. It never claims the cost of any of those.
//!
//! Placement. With floors enabled, the calling thread is pinned to the first
//! producer CPU while it creates and first-touches the primary regions and
//! the floor destination, and gets its affinity back before any thread is
//! spawned or anything is timed ([`pinned_setup`]). The floor then compares
//! the residency `numa_maps` reports for both; a floor whose pages are on
//! another node than the primary's, or of another page kind, is invalid.
//!
//! Symbols for disassembly (not inlined, not mangled):
//! `mev_bench_floor_memcpy` and `mev_bench_floor_memcpy_256`.

use {
    crate::{
        cpu::{self, Plan},
        rig::{RecordSpec, Rig, Source},
        stats::{now_ns, prefaulted, quantiles_json, spin_until},
    },
    mev_api::shm::PageKind,
    serde_json::{Value, json},
    std::{collections::BTreeMap, ffi::CStr, hint::black_box, sync::Barrier, thread},
};

/// Environment variable that enables the floors when it is exactly `1`.
pub const ENV: &str = "MEV_BENCH_FLOORS";

const PAGE: usize = 4096;
const HUGE_PAGE: usize = 2 << 20;
/// Alignment of every data area in V (design 15.2).
const AREA: usize = 2 << 20;
/// Record size of the T5 rows.
pub const T5_RECORD: usize = 256;

/// Byte offsets of the per-record fields inside an `ACCOUNT_WRITE` ring
/// record: record header (16), feed prefix (32), fixed account (88), data.
/// Checked against the real encoder before every floor run.
const HDR_SEQ: usize = 8;
const PUBLISH_NS: usize = 16;
const COMMIT_SEQ: usize = 16 + 24;
const LAMPORTS: usize = 16 + 32 + 64;
const DATA: usize = 16 + 32 + 88;

const SETUP_PIN: &str = "set-up only: the calling thread was pinned to this CPU while it created \
                         and first-touched the memory, and its previous affinity was restored \
                         before any thread was spawned or anything was timed";

pub fn enabled_from_env() -> bool {
    std::env::var(ENV).is_ok_and(|value| value == "1")
}

/// Runs `setup` with the calling thread pinned to `cpu` when `enabled`, and
/// restores the thread's previous affinity before returning. Used for the
/// first touch of the primary regions and of the floor destinations only;
/// with `enabled` false it is exactly `setup()`. A pin failure is an error.
pub fn pinned_setup<T>(
    enabled: bool,
    cpu: usize,
    setup: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    if !enabled {
        return setup();
    }
    let guard = cpu::AffinityGuard::save()?;
    cpu::pin(cpu).map_err(|error| format!("set-up pin: {error}"))?;
    let out = setup();
    drop(guard);
    out
}

/// Adds the floor to a finished row. Without a floor the row is untouched.
pub fn attach(row: &mut Value, floor: Option<Value>) {
    if let (Some(floor), Value::Object(map)) = (floor, row) {
        map.insert("floor".into(), floor);
    }
}

/// Adds `value` under `name` if `target` is a JSON object.
pub fn attach_named(target: &mut Value, name: &str, value: Value) {
    if let Value::Object(map) = target {
        map.insert(name.into(), value);
    }
}

fn wrap(result: Result<Value, String>) -> Value {
    match result {
        Ok(value) => value,
        Err(error) => json!({"valid": false, "error": error}),
    }
}

/// The one copy every floor operation performs.
///
/// # Safety
/// `src..src + len` must be readable, `dst..dst + len` writable, and the two
/// ranges must not overlap.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn mev_bench_floor_memcpy(dst: *mut u8, src: *const u8, len: usize) {
    // SAFETY: the caller's contract is exactly that of the copy.
    unsafe { core::ptr::copy_nonoverlapping(src, dst, len) };
}

/// The same copy with the T5 record size known at compile time, as it is in
/// both T5 queues.
///
/// # Safety
/// `dst..dst + 256` must be writable and must not overlap `src`.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn mev_bench_floor_memcpy_256(dst: *mut u8, src: &[u8; T5_RECORD]) {
    // SAFETY: the caller's contract is exactly that of the copy.
    unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst, T5_RECORD) };
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn current_cpu() -> i32 {
    // SAFETY: no preconditions.
    unsafe { libc::sched_getcpu() }
}

/// Creates a memfd of `len` bytes, maps it shared and read-write and closes
/// the descriptor.
fn map_memfd(name: &CStr, len: usize, huge: bool) -> Result<*mut u8, i32> {
    let mut flags = libc::MFD_CLOEXEC;
    if huge {
        flags |= libc::MFD_HUGETLB | libc::MFD_HUGE_2MB;
    }
    // SAFETY: `name` is a valid C string; no other preconditions.
    let fd = unsafe { libc::memfd_create(name.as_ptr(), flags) };
    if fd < 0 {
        return Err(errno());
    }
    let mapped = (|| {
        // SAFETY: plain system call on a descriptor this function owns.
        if unsafe { libc::ftruncate(fd, len as libc::off_t) } != 0 {
            return Err(errno());
        }
        // SAFETY: a new mapping at an address chosen by the kernel; no
        // existing memory is affected.
        let address = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if address == libc::MAP_FAILED {
            return Err(errno());
        }
        Ok(address.cast::<u8>())
    })();
    // SAFETY: `fd` is owned here and not used afterwards.
    unsafe { libc::close(fd) };
    mapped
}

/// A range of a [`FloorBuf`], handed to exactly one worker thread. The
/// buffer outlives every worker (scoped threads).
#[derive(Clone, Copy)]
pub struct Region {
    ptr: *mut u8,
    bytes: usize,
}

// SAFETY: a region is plain private memory; each one is used by one thread
// at a time and the buffer it points into outlives that thread.
unsafe impl Send for Region {}

impl Region {
    /// Write-touches every page of the range from the calling thread.
    fn prefault(&self) {
        for offset in (0..self.bytes).step_by(PAGE) {
            // SAFETY: `offset < bytes`, inside the live mapping.
            unsafe { self.ptr.wrapping_add(offset).write_volatile(0) };
        }
    }
}

/// Private destination memory of a floor.
pub struct FloorBuf {
    base: *mut u8,
    len: usize,
    name: String,
    huge: bool,
    huge_errno: Option<i32>,
    creator_touched: bool,
    creator_cpu: Option<i32>,
    mlock_attempted: bool,
    mlock_errno: Option<i32>,
}

impl FloorBuf {
    /// Maps `bytes` (rounded up to the page size). With `like_v` the calling
    /// thread write-touches every page and then tries to lock the mapping,
    /// as `ValidatorRegion::create` does for V; otherwise the pages are left
    /// to the worker that first writes them.
    fn create(name: &CStr, bytes: usize, want_huge: bool, like_v: bool) -> Result<Self, String> {
        if bytes == 0 {
            return Err("empty floor buffer".into());
        }
        let regular = |huge_errno: Option<i32>| {
            let len = bytes.next_multiple_of(PAGE);
            map_memfd(name, len, false)
                .map(|base| (base, len, false, huge_errno))
                .map_err(|errno| format!("floor memfd of {len} bytes: errno {errno}"))
        };
        let (base, len, huge, huge_errno) = if want_huge {
            let len = bytes.next_multiple_of(HUGE_PAGE);
            match map_memfd(name, len, true) {
                Ok(base) => (base, len, true, None),
                Err(errno) => regular(Some(errno))?,
            }
        } else {
            regular(None)?
        };
        let mut buf = Self {
            base,
            len,
            name: name.to_string_lossy().into_owned(),
            huge,
            huge_errno,
            creator_touched: false,
            creator_cpu: None,
            mlock_attempted: false,
            mlock_errno: None,
        };
        if like_v {
            buf.whole().prefault();
            buf.creator_touched = true;
            buf.creator_cpu = Some(current_cpu());
            // SAFETY: the range is exactly this live mapping.
            let locked = unsafe { libc::mlock(buf.base.cast_const().cast(), buf.len) };
            buf.mlock_attempted = true;
            buf.mlock_errno = (locked != 0).then(errno);
        }
        Ok(buf)
    }

    fn locked(&self) -> bool {
        self.mlock_attempted && self.mlock_errno.is_none()
    }

    fn numa_tag(&self) -> String {
        format!("memfd:{}", self.name)
    }

    fn whole(&self) -> Region {
        Region {
            ptr: self.base,
            bytes: self.len,
        }
    }

    fn region(&self, offset: usize, bytes: usize) -> Result<Region, String> {
        match offset.checked_add(bytes) {
            Some(end) if end <= self.len && bytes != 0 => Ok(Region {
                ptr: self.base.wrapping_add(offset),
                bytes,
            }),
            _ => Err(format!(
                "floor region {offset}+{bytes} is outside the {}-byte buffer",
                self.len
            )),
        }
    }

    fn json(&self) -> Value {
        let address = self.base as usize;
        json!({
            "backing": "private memfd, MAP_SHARED, read-write. The descriptor is closed right \
                        after mmap and is never handed to another process, so no peer maps \
                        these pages in this run",
            "memfd_name": self.name,
            "bytes": self.len,
            "page_kind": if self.huge { "huge_2m" } else { "regular_4k" },
            "huge_fallback_errno": self.huge_errno,
            "prefaulted_by_creator": self.creator_touched,
            "creator_cpu_at_prefault": self.creator_cpu,
            "mlock_attempted": self.mlock_attempted,
            "mlock_errno": self.mlock_errno,
            "locked": self.locked(),
            "mapping_address_mod_2mib": address % HUGE_PAGE,
            "mapping_address_mod_4096": address % PAGE,
            "mapping_address_mod_64": address % 64,
            "created": "after the row's primary phase had finished",
        })
    }
}

impl Drop for FloorBuf {
    fn drop(&mut self) {
        // SAFETY: exactly the mapping made in `create`; nothing uses it any
        // more.
        unsafe { libc::munmap(self.base.cast(), self.len) };
    }
}

fn node_pages(token: &str) -> Option<(&str, u64)> {
    let (node, pages) = token.split_once('=')?;
    let id = node.strip_prefix('N')?;
    if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((node, pages.parse().ok()?))
}

/// The `/proc/self/numa_maps` lines of the mappings whose backing file name
/// contains `tag`, with the pages per node summed over them. The kernel
/// counts per mapping, so only pages this process has touched through that
/// mapping appear.
pub fn numa(tag: &str) -> Value {
    let Ok(text) = std::fs::read_to_string("/proc/self/numa_maps") else {
        return json!({"available": false, "tag": tag});
    };
    let lines: Vec<&str> = text.lines().filter(|line| line.contains(tag)).collect();
    let mut nodes: BTreeMap<String, u64> = BTreeMap::new();
    for (node, pages) in lines
        .iter()
        .flat_map(|line| line.split_whitespace())
        .filter_map(node_pages)
    {
        *nodes.entry(node.to_string()).or_default() += pages;
    }
    let dominant = nodes
        .iter()
        .max_by_key(|(_, pages)| **pages)
        .map(|(node, _)| node.clone());
    json!({
        "available": true,
        "tag": tag,
        "lines": lines,
        "pages_by_node": nodes,
        "nodes_with_pages": nodes.len(),
        "dominant_node": dominant,
    })
}

fn dominant_matches(a: &Value, b: &Value) -> Option<bool> {
    match (
        a.get("dominant_node").and_then(Value::as_str),
        b.get("dominant_node").and_then(Value::as_str),
    ) {
        (Some(a), Some(b)) => Some(a == b),
        _ => None,
    }
}

/// Compares the floor's memory with the primary's. Returns whether the
/// floor may stand next to the primary, and the evidence.
fn placement_check(
    primary: &Value,
    floor: &Value,
    page_kind_matches: bool,
    locking_matches: bool,
) -> (bool, Value) {
    let residency = dominant_matches(primary, floor);
    let valid = page_kind_matches && residency != Some(false);
    let value = json!({
        "matched": residency == Some(true) && page_kind_matches && locking_matches,
        "residency_dominant_node_matches_primary": residency,
        "residency_inconclusive": residency.is_none(),
        "page_kind_matches_primary": page_kind_matches,
        "locking_matches_primary": locking_matches,
        "rule": "the floor is invalid when its pages are mostly on another NUMA node than the \
                 primary's or of another page kind. When numa_maps gives no node for either \
                 side the residency is inconclusive: the floor stays valid and matched is \
                 false. A locking difference (one side's mlock failed) leaves the floor valid, \
                 since every page was written before timing, and makes matched false",
        "primary_numa_maps": primary,
        "floor_numa_maps": floor,
    });
    (valid, value)
}

fn cache_bytes(cpu: usize, index: u32) -> Option<u64> {
    let path = format!("/sys/devices/system/cpu/cpu{cpu}/cache/index{index}/size");
    let text = std::fs::read_to_string(path).ok()?;
    let text = text.trim();
    if let Some(kib) = text.strip_suffix('K') {
        return kib.parse::<u64>().ok().map(|n| n * 1024);
    }
    if let Some(mib) = text.strip_suffix('M') {
        return mib.parse::<u64>().ok().map(|n| n * 1024 * 1024);
    }
    text.parse().ok()
}

/// Footprint of one worker's rotation against the caches of its CPU.
fn cache_json(cpu: usize, footprint: usize, workers: usize) -> Value {
    let l2 = cache_bytes(cpu, 2);
    let l3 = cache_bytes(cpu, 3);
    let footprint = footprint as u64;
    json!({
        "footprint_bytes_per_worker": footprint,
        "footprint_bytes_all_workers": footprint * workers as u64,
        "l2_bytes_of_first_worker_cpu": l2,
        "l3_bytes_of_first_worker_cpu": l3,
        "footprint_per_worker_exceeds_l2": l2.map(|size| footprint > size),
        "footprint_per_worker_exceeds_l3": l3.map(|size| footprint > size),
        "note": "the destination rotates over the ring's capacity exactly as the ring head \
                 does, so a line is rewritten once per lap. Whether it is still in L2 or L3 \
                 then follows from the footprint above and from what else shares the cache; \
                 nothing is flushed, and a footprint below the L3 size is not LLC-cold. The \
                 floor has no consumer, so no line is ever pulled to another core as it is in \
                 the real row",
    })
}

#[inline(always)]
fn put(image: &mut [u8], at: usize, value: u64) {
    if let Some(dst) = image.get_mut(at..at + 8) {
        dst.copy_from_slice(&value.to_le_bytes());
    }
}

/// What `Source::prepare` changes per record, applied to the record image.
#[inline(always)]
fn patch(image: &mut [u8], seq: u64) {
    put(image, HDR_SEQ, seq);
    put(image, COMMIT_SEQ, seq);
    put(image, LAMPORTS, seq | 1);
    put(image, DATA, seq);
}

fn digest(bytes: &[u8]) -> u64 {
    let (words, rest) = bytes.as_chunks::<8>();
    let mut sum = 0u64;
    for word in words {
        sum = sum.rotate_left(5) ^ u64::from_le_bytes(*word);
    }
    for byte in rest {
        sum = sum.wrapping_add(u64::from(*byte));
    }
    sum
}

struct Worker {
    cpu: usize,
    on_cpu: i32,
    affinity: Vec<usize>,
    ops: u64,
    /// Sequence of the first operation, as the real row prepared it.
    base: u64,
    copied: bool,
    samples: Vec<u64>,
    start_ns: u64,
    end_ns: u64,
    slots: usize,
    retained: u64,
    retained_ok: bool,
    last_record_matches_encoder: bool,
    digest: u64,
}

impl Worker {
    fn valid(&self) -> bool {
        self.samples.len() as u64 == self.ops
            && self.retained_ok
            && self.last_record_matches_encoder
            && self.on_cpu == self.cpu as i32
            && self.affinity == [self.cpu]
    }

    fn json(&self, record_bytes: u32) -> Value {
        let secs = self.end_ns.saturating_sub(self.start_ns) as f64 / 1e9;
        let bytes = if self.copied {
            self.ops as f64 * f64::from(record_bytes)
        } else {
            0.0
        };
        json!({
            "cpu": self.cpu,
            "observed_cpu": self.on_cpu,
            "observed_affinity": self.affinity,
            "operations": self.ops,
            "first_sequence": self.base,
            "samples": self.samples.len(),
            "elapsed_s": secs,
            "operations_per_s": self.ops as f64 / secs,
            "copied_bytes_per_operation": if self.copied { record_bytes } else { 0 },
            "bytes_per_s": bytes / secs,
            "destination_slots_per_lap": self.slots,
            "retained_records_checked": self.retained,
            "retained_records_ok": self.retained_ok,
            "last_record_equals_real_encoder_output": self.last_record_matches_encoder,
            "retained_digest": self.digest,
        })
    }
}

/// One floor worker with the T1 envelope. With `COPY` every operation copies
/// the record image into the next destination slot; without it the envelope
/// alone is timed (the ring-full row, where the real path copies nothing).
/// Operation `index` carries sequence `base + index` and goes to slot
/// `index % slots`.
#[allow(clippy::too_many_arguments)]
fn t1_worker<const COPY: bool>(
    spec: RecordSpec,
    worker: usize,
    cpu: usize,
    ops: u64,
    base: u64,
    region: Option<Region>,
    interval_ns: u64,
    barrier: &Barrier,
) -> Result<Worker, String> {
    let pinned = cpu::pin(cpu);
    let len = spec.record_bytes as usize;
    let setup = (|| {
        let mut source = Source::new(spec, worker);
        let image = source.record_image(base, 0)?;
        // The patch offsets against the real encoder, before anything is
        // timed.
        let stamp = 0x0102_0304_0506_0708;
        let other = base.wrapping_add(5);
        let truth = source.record_image(other, stamp)?;
        let mut probe = image.clone();
        patch(&mut probe, other);
        put(&mut probe, PUBLISH_NS, stamp);
        if probe != truth || image.len() != len {
            return Err(String::from(
                "floor record image does not follow the real encoder",
            ));
        }
        let (ptr, slots) = region.map_or((core::ptr::null_mut(), 0), |region| {
            (region.ptr, region.bytes / len)
        });
        if COPY && slots == 0 {
            return Err(String::from("floor destination holds no record"));
        }
        Ok::<_, String>((source, image, prefaulted(ops as usize), ptr, slots))
    })();
    barrier.wait();
    pinned?;
    let (mut source, mut image, mut samples, ptr, slots) = setup?;
    let on_cpu = current_cpu();
    let affinity = cpu::allowed().unwrap_or_default();

    let mut slot = 0usize;
    let mut last_stamp = 0u64;
    let start_ns = now_ns();
    for index in 0..ops {
        if interval_ns != 0 {
            spin_until(start_ns + index * interval_ns);
        }
        // Untimed, as `Source::prepare`.
        patch(&mut image, base + index);
        let dst = ptr.wrapping_add(slot * len);
        let t0 = now_ns();
        let stamp = now_ns();
        put(&mut image, PUBLISH_NS, stamp);
        if COPY {
            // SAFETY: `slot < slots` and `slots * len` is at most the size
            // of this worker's region, so the destination is inside it; the
            // image is `len` private bytes on the heap and cannot overlap
            // the mapping.
            unsafe { mev_bench_floor_memcpy(dst, image.as_ptr(), len) };
            black_box(dst);
        } else {
            black_box(&image);
        }
        let t1 = now_ns();
        samples.push(t1.wrapping_sub(t0));
        last_stamp = stamp;
        slot += 1;
        if slot >= slots {
            slot = 0;
        }
    }
    let end_ns = now_ns();

    // Retention, outside every timed section: each record still in the
    // destination is the one written for its sequence, and the last one is
    // byte for byte what the real encoder produces for that sequence.
    let (mut retained, mut retained_ok, mut last_ok, mut sum) = (0u64, true, true, 0u64);
    if COPY && ops != 0 {
        retained = ops.min(slots as u64);
        let mut expect = image.clone();
        for back in 0..retained {
            let index = ops - 1 - back;
            let at = (index % slots as u64) as usize * len;
            // SAFETY: inside this worker's region as above; the mapping is
            // private to this process and no thread writes it any more.
            let got =
                unsafe { core::slice::from_raw_parts(ptr.wrapping_add(at).cast_const(), len) };
            patch(&mut expect, base + index);
            retained_ok &= got.get(..PUBLISH_NS) == expect.get(..PUBLISH_NS)
                && got.get(PUBLISH_NS + 8..) == expect.get(PUBLISH_NS + 8..)
                && got.get(PUBLISH_NS..PUBLISH_NS + 8) != Some(&[0u8; 8][..]);
            sum = sum.wrapping_add(digest(got));
            if back == 0 {
                last_ok = got == source.record_image(base + index, last_stamp)?.as_slice();
            }
        }
    }
    Ok(Worker {
        cpu,
        on_cpu,
        affinity,
        ops,
        base,
        copied: COPY,
        samples,
        start_ns,
        end_ns,
        slots,
        retained,
        retained_ok,
        last_record_matches_encoder: last_ok,
        digest: sum,
    })
}

/// Runs one worker per CPU, all released by one barrier.
fn run_t1<const COPY: bool>(
    spec: RecordSpec,
    cpus: &[usize],
    quotas: &[u64],
    base: u64,
    regions: &[Option<Region>],
    interval_ns: u64,
) -> Result<Vec<Worker>, String> {
    let barrier = Barrier::new(cpus.len());
    let barrier = &barrier;
    thread::scope(|scope| {
        let handles: Vec<_> = cpus
            .iter()
            .copied()
            .enumerate()
            .map(|(worker, cpu)| {
                let ops = quotas.get(worker).copied().unwrap_or(0);
                let region = regions.get(worker).copied().flatten();
                scope.spawn(move || {
                    t1_worker::<COPY>(spec, worker, cpu, ops, base, region, interval_ns, barrier)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err("floor worker panicked".into()))
            })
            .collect()
    })
}

/// Counters, rates and exact quantiles over all workers of one floor run.
fn summary(workers: &[Worker], record_bytes: u32) -> (bool, Value) {
    let valid = !workers.is_empty() && workers.iter().all(Worker::valid);
    let ops: u64 = workers.iter().map(|worker| worker.ops).sum();
    let copied_ops: u64 = workers
        .iter()
        .filter(|worker| worker.copied)
        .map(|worker| worker.ops)
        .sum();
    let start = workers.iter().map(|w| w.start_ns).min().unwrap_or(0);
    let end = workers.iter().map(|w| w.end_ns).max().unwrap_or(0);
    let wall_s = end.saturating_sub(start) as f64 / 1e9;
    let mut all = Vec::with_capacity(ops as usize);
    for worker in workers {
        all.extend_from_slice(&worker.samples);
    }
    let value = json!({
        "valid": valid,
        "operations": ops,
        "wall_s": wall_s,
        "operations_per_s_total": ops as f64 / wall_s,
        "copied_bytes_per_s_total": copied_ops as f64 * f64::from(record_bytes) / wall_s,
        "latency": quantiles_json(&mut all),
        "per_producer": workers
            .iter()
            .map(|worker| worker.json(record_bytes))
            .collect::<Vec<_>>(),
    });
    (valid, value)
}

struct MevDest {
    buf: FloorBuf,
    regions: Vec<Option<Region>>,
    stride: usize,
    capacity: usize,
    setup_cpu: usize,
}

/// Destination with the geometry of `rings` feed rings of V: each ring's
/// capacity at a 2 MiB-aligned offset of one mapping, the page kind V got,
/// every page write-touched and the mapping locked best effort, by the
/// calling thread pinned to `setup_cpu` as it was when it created V.
fn mev_dest(rig: &Rig, rings: usize, ring_bytes: u64, setup_cpu: usize) -> Result<MevDest, String> {
    let capacity = usize::try_from(ring_bytes).map_err(|_| "ring too large")?;
    let stride = capacity.next_multiple_of(AREA);
    let bytes = stride
        .checked_mul(rings)
        .ok_or("floor buffer size overflows")?;
    let want_huge = rig.region.report().page_kind == PageKind::Huge2M;
    let buf = pinned_setup(true, setup_cpu, || {
        FloorBuf::create(c"mev-bench-floor-mev", bytes, want_huge, true)
    })?;
    let regions = (0..rings)
        .map(|ring| buf.region(ring * stride, capacity).map(Some))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(MevDest {
        buf,
        regions,
        stride,
        capacity,
        setup_cpu,
    })
}

/// How the floor memory compares with V, sampled while both are mapped.
fn mev_placement(rig: &Rig, dest: &MevDest) -> (bool, Value) {
    let report = rig.region.report();
    let v = numa("memfd:mev-v");
    let floor = numa(&dest.buf.numa_tag());
    let v_huge = report.page_kind == PageKind::Huge2M;
    let (valid, check) = placement_check(
        &v,
        &floor,
        v_huge == dest.buf.huge,
        report.mlock_errno.is_none() == dest.buf.locked(),
    );
    let value = json!({
        "check": check,
        "v_mlock_errno": report.mlock_errno,
        "floor_mlock_errno": dest.buf.mlock_errno,
        "first_touch_cpu": dest.setup_cpu,
        "first_touch": SETUP_PIN,
        "first_touch_scope": "V (and the session's R, created with it) and the floor buffer. \
                              Applied only because floors are enabled; a run without floors \
                              creates V with the row thread's own affinity, as WP1 did",
        "ring_stride_bytes": dest.stride,
        "ring_capacity_bytes": dest.capacity,
        "ring_offset_mod_2mib": 0,
        "v_geometry_note": "as in V, every ring's data area starts on a 2 MiB multiple of the \
                            file offset and the mapping base is page-aligned. V also holds its \
                            control page, ring headers and the rings a row does not use; the \
                            floor buffer holds the active rings only",
    });
    (valid, value)
}

const LIMITS: &str = "one memcpy per operation into private memory: no consumer and no cross-core \
                      line transfer, no publication, no credit, no wake or park, no protocol or \
                      bounds work, no typed encoding (the image is already encoded; only \
                      publish_ns is stored inside the timed section). The copy is one call to the \
                      non-inlined symbol mev_bench_floor_memcpy. Samples include the clock reads \
                      and are not corrected for them";

const ENVELOPE: &str = "as Source::timed_publish: clock read, clock read (publish_ns, stored into \
                        the record image), the copy, clock read. The per-record fields are \
                        patched before the first clock read, as Source::prepare does";

fn first_cpu(plan: &Plan) -> Result<usize, String> {
    plan.producers
        .first()
        .copied()
        .ok_or_else(|| String::from("no producer cpu"))
}

/// Floor of a spin-publish row: the same pinned CPUs, quotas and pacing,
/// released together, one copy per record the real row offered.
pub fn publish_floor(
    rig: &Rig,
    plan: &Plan,
    spec: RecordSpec,
    quotas: &[u64],
    ring_bytes: u64,
    interval_ns: u64,
) -> Value {
    wrap((|| -> Result<Value, String> {
        let cpus = plan
            .producers
            .get(..quotas.len())
            .ok_or("pin plan is shorter than the quotas")?;
        let dest = mev_dest(rig, cpus.len(), ring_bytes, first_cpu(plan)?)?;
        let workers = run_t1::<true>(spec, cpus, quotas, 0, &dest.regions, interval_ns)?;
        let (placed, placement) = mev_placement(rig, &dest);
        let (copied, copy) = summary(&workers, spec.record_bytes);
        let slots = workers.first().map_or(0, |worker| worker.slots);
        Ok(json!({
            "valid": copied && placed,
            "kind": "memcpy of the same record bytes, same producers, same quotas",
            "record": spec.json(),
            "timed_section": ENVELOPE,
            "copy": copy,
            "buffer": dest.buf.json(),
            "placement": placement,
            "cache": cache_json(
                cpus.first().copied().unwrap_or(0),
                slots * spec.record_bytes as usize,
                cpus.len(),
            ),
            "not_in_the_floor": LIMITS,
            "credit_waits": "none: the floor never waits; the real row's untimed credit waits \
                             have no counterpart",
        }))
    })())
}

/// Floors of the ring-full row. The real path copies nothing there (the
/// offer is refused before anything is encoded), so its lower bound is the
/// timed envelope alone; the 2 KiB copy per rejected offer is a reference
/// number, not a bound on that row. `base` is the sequence of the first
/// measured offer: the real row prepares `prefill + index`.
pub fn full_floor(
    rig: &Rig,
    plan: &Plan,
    spec: RecordSpec,
    ring_bytes: u64,
    ops: u64,
    base: u64,
) -> Value {
    wrap((|| -> Result<Value, String> {
        let cpus = plan.producers.get(..1).ok_or("no producer cpu")?;
        let no_region: [Option<Region>; 1] = [None];
        let envelope = run_t1::<false>(spec, cpus, &[ops], base, no_region.as_slice(), 0)?;
        let dest = mev_dest(rig, 1, ring_bytes, first_cpu(plan)?)?;
        let copies = run_t1::<true>(spec, cpus, &[ops], base, &dest.regions, 0)?;
        let (placed, placement) = mev_placement(rig, &dest);
        let (envelope_valid, envelope_json) = summary(&envelope, spec.record_bytes);
        let (copy_valid, copy_json) = summary(&copies, spec.record_bytes);
        let slots = copies.first().map_or(0, |worker| worker.slots);
        Ok(json!({
            "valid": envelope_valid && copy_valid && placed,
            "kind": "envelope-only baseline, plus a reference copy per rejected offer",
            "record": spec.json(),
            "timed_section": ENVELOPE,
            "sequences": {
                "first": base,
                "note": "the real row prepares prefill + index for its measured offers; both \
                         floor passes patch, check and retain exactly those sequences. The \
                         destination slot is index % slots",
            },
            "envelope_only": envelope_json,
            "envelope_only_note": "clock read, clock read and store of publish_ns, clock read: \
                                   what the full row times around an offer that copies no \
                                   record bytes. This is the row's floor; it copies zero bytes",
            "reference_copy_per_rejected_offer": copy_json,
            "reference_copy_note": "one memcpy of the record for every offer the real row \
                                    rejected. The real full path copies zero bytes, so this is \
                                    a reference for what accepting would have cost at least, \
                                    never a bound on the full row",
            "buffer": dest.buf.json(),
            "placement": placement,
            "cache": cache_json(
                cpus.first().copied().unwrap_or(0),
                slots * spec.record_bytes as usize,
                1,
            ),
            "not_in_the_floor": LIMITS,
        }))
    })())
}

/// Floor of a wake row: one copy per accepted attempt of the real row, in
/// the same order; the kernel-hit subset is the floor samples of exactly the
/// attempts the real row recorded as kernel hits (`hit_mask`, one bit per
/// accepted attempt; `hits` is the real row's count of them).
pub fn wake_floor(
    rig: &Rig,
    plan: &Plan,
    spec: RecordSpec,
    ring_bytes: u64,
    accepted: u64,
    hits: u64,
    hit_mask: &[u64],
) -> Value {
    wrap((|| -> Result<Value, String> {
        let cpus = plan.producers.get(..1).ok_or("no producer cpu")?;
        let dest = mev_dest(rig, 1, ring_bytes, first_cpu(plan)?)?;
        let workers = run_t1::<true>(spec, cpus, &[accepted], 0, &dest.regions, 0)?;
        let (placed, placement) = mev_placement(rig, &dest);
        let mask_bits: u64 = hit_mask
            .iter()
            .map(|word| u64::from(word.count_ones()))
            .sum();
        // In attempt order, before the summary sorts its own copy.
        let mut subset: Vec<u64> = workers
            .first()
            .map(|worker| {
                worker
                    .samples
                    .iter()
                    .enumerate()
                    .filter(|&(attempt, _)| {
                        hit_mask
                            .get(attempt >> 6)
                            .is_some_and(|word| (*word >> (attempt & 63)) & 1 == 1)
                    })
                    .map(|(_, sample)| *sample)
                    .collect()
            })
            .unwrap_or_default();
        let subset_len = subset.len() as u64;
        let replayed = workers.first().map_or(0, |worker| worker.samples.len()) as u64;
        let membership_ok = mask_bits == hits && subset_len == hits && replayed == accepted;
        let (copied, copy) = summary(&workers, spec.record_bytes);
        let slots = workers.first().map_or(0, |worker| worker.slots);
        Ok(json!({
            "valid": copied && placed && membership_ok,
            "kind": "memcpy of the same record bytes, one per accepted attempt of the real \
                     row, replayed in attempt order",
            "record": spec.json(),
            "timed_section": ENVELOPE,
            "all_accepted": copy,
            "kernel_hit_subset": {
                "samples": subset_len,
                "real_row_kernel_hits": hits,
                "bitmap_bits_set": mask_bits,
                "replayed_attempts": replayed,
                "real_row_accepted": accepted,
                "membership_ok": membership_ok,
                "membership": "exact: the floor samples of the attempts the real row counted \
                               as kernel hits, by attempt index. The indices were recorded as \
                               one bit per accepted attempt in a bitmap allocated and touched \
                               before the real row started, set on the untimed side after the \
                               real timed section had returned. The floor is invalid unless \
                               the bits set, the subset size and the real row's kernel hits \
                               are equal and every accepted attempt was replayed",
                "latency": quantiles_json(&mut subset),
            },
            "replay_note": "the floor runs its attempts back to back. It has no consumer, no \
                            park, no wake, no settle delay and no futex call, and claims the \
                            cost of none of them; the subset differs from the rest of the \
                            floor only in which attempts it selects",
            "buffer": dest.buf.json(),
            "placement": placement,
            "cache": cache_json(
                cpus.first().copied().unwrap_or(0),
                slots * spec.record_bytes as usize,
                1,
            ),
            "not_in_the_floor": LIMITS,
        }))
    })())
}

/// A bitmap of `bits` zero bits whose pages are touched now.
pub fn touched_bitmap(bits: u64) -> Vec<u64> {
    let mut words = vec![0u64; bits.div_ceil(64) as usize];
    for word in words.iter_mut().step_by(512) {
        *word = black_box(0);
    }
    words
}

/// Whose queue a T5 floor stands next to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum T5Backing {
    /// The mev ring's data area in V: write-touched and locked best effort
    /// by the thread that runs the row, with V's page kind. `locked` is
    /// whether V's own `mlock` succeeded.
    Mev { huge: bool, locked: bool },
    /// shaq's memfd: regular pages, not locked, first written by the
    /// producer.
    Shaq,
}

struct T5Out {
    on_cpu: i32,
    affinity: Vec<usize>,
    slots: usize,
    block_ns: u64,
    retained: u64,
    retained_ok: bool,
    digest: u64,
    samples: Vec<u64>,
    latency_wall_ns: u64,
}

fn t5_worker(
    cpu: usize,
    whole: Option<Region>,
    region: Region,
    records: u64,
    template: &[u8; T5_RECORD],
) -> Result<T5Out, String> {
    cpu::pin(cpu)?;
    if let Some(whole) = whole {
        whole.prefault();
    }
    let on_cpu = current_cpu();
    let affinity = cpu::allowed().unwrap_or_default();
    let slots = region.bytes / T5_RECORD;
    if slots == 0 {
        return Err("floor destination holds no record".into());
    }
    let ptr = region.ptr;
    let mut item = *template;
    let mut samples = prefaulted(records as usize);

    // Throughput block: no clock inside the loop, as in the primary rows.
    let mut slot = 0usize;
    let begin = now_ns();
    for seq in 0..records {
        // The sequence in the header and in the first eight data bytes, as
        // both real producers write it per record.
        put(&mut item, 8, seq);
        put(&mut item, 16, seq);
        // SAFETY: `slot < slots` and `slots * 256` is at most the region, so
        // the destination is inside this worker's region; `item` is on this
        // thread's stack.
        unsafe { mev_bench_floor_memcpy_256(ptr.wrapping_add(slot * T5_RECORD), &item) };
        black_box(ptr);
        slot += 1;
        if slot == slots {
            slot = 0;
        }
    }
    let block_ns = now_ns().saturating_sub(begin);

    // Retention of the block, untimed.
    let retained = records.min(slots as u64);
    let (mut retained_ok, mut sum) = (true, 0u64);
    let mut expect = *template;
    for back in 0..retained {
        let seq = records - 1 - back;
        let at = (seq % slots as u64) as usize * T5_RECORD;
        // SAFETY: inside the region as above; nothing writes it now.
        let got =
            unsafe { core::slice::from_raw_parts(ptr.wrapping_add(at).cast_const(), T5_RECORD) };
        put(&mut expect, 8, seq);
        put(&mut expect, 16, seq);
        retained_ok &= got == expect.as_slice();
        sum = sum.wrapping_add(digest(got));
    }

    // Separate phase: the cost of each copy between two clock reads.
    let latency_begin = now_ns();
    for seq in records..records.saturating_mul(2) {
        put(&mut item, 8, seq);
        put(&mut item, 16, seq);
        let dst = ptr.wrapping_add(slot * T5_RECORD);
        let t0 = now_ns();
        // SAFETY: as in the throughput block.
        unsafe { mev_bench_floor_memcpy_256(dst, &item) };
        black_box(dst);
        let t1 = now_ns();
        samples.push(t1.wrapping_sub(t0));
        slot += 1;
        if slot == slots {
            slot = 0;
        }
    }
    let latency_wall_ns = now_ns().saturating_sub(latency_begin);
    Ok(T5Out {
        on_cpu,
        affinity,
        slots,
        block_ns,
        retained,
        retained_ok,
        digest: sum,
        samples,
        latency_wall_ns,
    })
}

/// Floor of one T5 queue-round: `records` copies of the 256-byte record into
/// a private buffer with the queue's geometry (`file_bytes` mapped, the
/// queue's buffer at `buffer_offset`, `buffer_bytes` long), on the producer
/// CPU. `template` is the record with sequence 0; `primary_numa` is the
/// residency observed for the real queue's memory after its run.
#[allow(clippy::too_many_arguments)]
pub fn t5_floor(
    plan: &Plan,
    backing: T5Backing,
    file_bytes: usize,
    buffer_offset: usize,
    buffer_bytes: usize,
    records: u64,
    template: &[u8; T5_RECORD],
    primary_numa: &Value,
) -> Value {
    wrap((|| -> Result<Value, String> {
        let cpu = first_cpu(plan)?;
        let buf = match backing {
            T5Backing::Mev { huge, .. } => pinned_setup(true, cpu, || {
                FloorBuf::create(c"mev-bench-floor-mev", file_bytes, huge, true)
            })?,
            T5Backing::Shaq => FloorBuf::create(c"mev-bench-floor-shaq", file_bytes, false, false)?,
        };
        let region = buf.region(buffer_offset, buffer_bytes)?;
        // shaq's pages are first written by its producer; so are these.
        let whole = (backing == T5Backing::Shaq).then(|| buf.whole());
        let out = thread::scope(|scope| {
            scope
                .spawn(move || t5_worker(cpu, whole, region, records, template))
                .join()
                .unwrap_or_else(|_| Err("floor worker panicked".into()))
        })?;
        let floor_numa = numa(&buf.numa_tag());
        let (page_kind_matches, locking_matches) = match backing {
            T5Backing::Mev { huge, locked } => (huge == buf.huge, locked == buf.locked()),
            T5Backing::Shaq => (!buf.huge, !buf.locked()),
        };
        let (placed, check) = placement_check(
            primary_numa,
            &floor_numa,
            page_kind_matches,
            locking_matches,
        );
        let T5Out {
            on_cpu,
            affinity,
            slots,
            block_ns,
            retained,
            retained_ok,
            digest: retained_digest,
            mut samples,
            latency_wall_ns,
        } = out;
        let block_s = block_ns as f64 / 1e9;
        let valid = retained_ok
            && placed
            && samples.len() as u64 == records
            && on_cpu == cpu as i32
            && affinity == [cpu];
        Ok(json!({
            "valid": valid,
            "kind": "memcpy of the same 256-byte record into private memory with the queue's \
                     buffer geometry",
            "backing_like": match backing {
                T5Backing::Mev { .. } => "mev ring in V: write-touched and then locked best \
                                          effort by the thread that runs the row",
                T5Backing::Shaq => "shaq memfd: regular pages, not locked, first written by \
                                    the worker on the producer CPU before its timed block \
                                    (shaq itself does not pre-fault; its item pages are first \
                                    written by its producer during the first lap of the timed \
                                    run, and its header page by create/join)",
            },
            "first_touch": match backing {
                T5Backing::Mev { .. } => json!({"cpu": cpu, "method": SETUP_PIN}),
                T5Backing::Shaq => json!({
                    "cpu": cpu,
                    "method": "every page written by the floor worker, pinned to the producer \
                               CPU, before its first clock read",
                }),
            },
            "placement": check,
            "records": records,
            "throughput_block": {
                "timing": "one clock read before the first copy and one after the last; no \
                           clock inside the loop",
                "elapsed_s": block_s,
                "records_per_s": records as f64 / block_s,
                "bytes_per_s": records as f64 * T5_RECORD as f64 / block_s,
                "retained_records_checked": retained,
                "retained_records_ok": retained_ok,
                "retained_digest": retained_digest,
            },
            "copy_latency_separate_phase": {
                "timing": "a further pass of the same number of copies, each between two \
                           clock reads; not part of the throughput block",
                "wall_s": latency_wall_ns as f64 / 1e9,
                "latency": quantiles_json(&mut samples),
            },
            "per_record_work": "sequence stored into the header and the first eight data \
                                bytes of a persistent private 256-byte record, then one call \
                                to the non-inlined mev_bench_floor_memcpy_256",
            "destination_slots_per_lap": slots,
            "buffer_offset_in_file": buffer_offset,
            "buffer_offset_mod_4096": buffer_offset % PAGE,
            "buffer_offset_mod_256": buffer_offset % T5_RECORD,
            "buffer_offset_mod_64": buffer_offset % 64,
            "buffer_bytes": buffer_bytes,
            "cpu": cpu,
            "observed_cpu": on_cpu,
            "observed_affinity": affinity,
            "buffer": buf.json(),
            "cache": cache_json(cpu, slots * T5_RECORD, 1),
            "not_in_the_floor": "the consumer and its copy out of the queue, publication and \
                                 retirement stores, credit, the wake check, every validation \
                                 and the checksum. One producer-side copy only",
        }))
    })())
}
