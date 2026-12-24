//! `mev-probe-module`: a test-only module for the `mev-runner` end-to-end
//! fixtures, written against the raw C ABI (design 7) on purpose: it keeps
//! the runner's `MevHost` pointer and calls its function pointers itself,
//! before, inside and after `mev_destroy`, which the safe glue never does.
//! It is not a shipping component.
//!
//! Every payload is decoded with the exact WP1 codec
//! ([`FeedRecord::parse_exact`]), since it checks this version's producers:
//! a payload that does not decode exactly is reported as
//! `probe: decode-error ...`, never turned into default values.
//!
//! Everything it observes goes to the runner's stderr, through the host's
//! `log` while that is open and directly once it is closed:
//!
//! - at `mev_create`: `probe: create marker=<MARKER> generation=<g>`;
//! - at the first record: `probe: calls live ...` (statuses of `inject`,
//!   `query`, `subscribe` with a body the host must refuse as invalid, and
//!   whether `now_ns` runs);
//! - with `log_records=1`, one `probe: rec ...` line per callback, with the
//!   ring, cause and count of a decoded `LOSS`;
//! - with `hold_kind=<kind>`: the first record of that kind blocks inside
//!   the callback (`probe: hold begin` / `probe: hold end ... stable=<0|1>`,
//!   where `stable` says whether the payload still has the checksum it had
//!   at callback entry) until the file `hold_file=<path>` exists, or
//!   forever without `hold_file`;
//! - in `mev_destroy`: `probe: calls in-destroy ...` (a valid subscription
//!   body this time, so -3 can only mean closed);
//! - at process exit (an `atexit` handler of this library, which is still
//!   mapped because the runner never unloads it): `probe: calls
//!   after-destroy ...`.
//!
//! With `marker_dir=<dir>` it also reports out of band, by files in `<dir>`
//! (each written atomically, holding a process-wide sequence number, so
//! the test reads both presence and order without relying on stderr):
//!
//! - a background thread writes `bg_ready`, waits for the file `trigger`,
//!   writes `bg_calling`, calls the host's `log` once with 4096 bytes of
//!   0x01 (escaped by the runner to far more than `PIPE_BUF`) and, if that
//!   call ever returns, writes `bg_returned`;
//! - a watcher thread calls `subscribe` with a 3-byte body every
//!   millisecond: it writes `open_seen` at the first -2 (the table is open
//!   and validates) and `closed_seen` at the first -3 (close has begun);
//! - `mev_destroy` writes `destroy_entered` before doing anything else.
//!
//! With `record_dir=<dir>`, for every `TX_COMMIT` payload that decodes it
//! also writes `<dir>/rec-<seq>` (atomically, by rename): one line with the
//! ring, sequence and length, the FNV-1a checksum it computed of the
//! payload at callback entry, and the decoded fixed fields (`slot`,
//! `bank`, `commit_seq`, `publish_ns`, `tx_index`, `err`, `flags`, the
//! announced and decoded write counts, `body_len` and whether the body is
//! present), so a test compares them with its own decode of the bytes it
//! published. Nothing is logged for it.
//!
//! With `flood_ms=<ms>` it subscribes for real, as fast as it can for that
//! long from `mev_create` on, from `flood_threads=<n>` threads at once
//! (default 1) with `flood_accounts=<n>` accounts each (default 1). Every
//! call takes the next `sub_version` from one counter. At the end it logs
//! `probe: flood accepted=<n> refused=<n> last=<v>[,<v>...]`: the statuses 0
//! and all others, and the last version accepted from each thread. It also
//! logs `probe: active version=<v>` for every `SUBSCRIPTION_ACTIVE`.
//!
//! Unknown configuration keys are ignored, so it takes the placeholder's
//! configuration too. Without `flood_ms` it never subscribes for real, and
//! it never injects or queries for real.
//!
//! It exports no `mev_module_info`, so the runner shows it as a module
//! without one. `mev_abi_version` reports `MEV_PROBE_ABI_VERSION`
//! (`<major>.<minor>`) when that is set in the runner's environment, for
//! the version fixtures.
//!
//! With `MEV_PROBE_LOADED_FILE` set in the runner's environment, a
//! constructor of the library, the first module code that runs (inside
//! `dlopen`, before the runner has looked up anything), writes the
//! `NoNewPrivs` line of `/proc/self/status` to that file. Without the file,
//! no code of this library ran.
#![allow(clippy::arithmetic_side_effects, clippy::missing_safety_doc)]

use {
    core::ffi::c_void,
    mev_api::{
        abi::{Host, MEV_ABI_VERSION, MEV_CLOSED, MEV_INVALID, MEV_OK, MevHost, mev_version},
        wire::{
            FeedRecord, GateDecisionKind, InjectRequest, KIND_GET_BANKS, LeaderState, Origin,
            RequestStatus, SUB_FULL_WRITE_SET, SubscribeHeader, TxStatus, encode_subscribe,
        },
    },
    std::{
        path::{Path, PathBuf},
        sync::{
            OnceLock,
            atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering},
        },
        time::{Duration, Instant},
    },
};

/// Read by [`on_load`]: the file it writes.
pub const LOADED_FILE_ENV: &str = "MEV_PROBE_LOADED_FILE";

/// The constructor (see the module docs). Must not unwind.
extern "C" fn on_load() {
    let Some(file) = std::env::var_os(LOADED_FILE_ENV) else {
        return;
    };
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status
        .lines()
        .find(|line| line.starts_with("NoNewPrivs:"))
        .unwrap_or("no NoNewPrivs line");
    let _ = std::fs::write(file, line);
}

// SAFETY: an entry of `.init_array` is a pointer to a C function that the
// loader calls once; `on_load` ignores the arguments it is given.
#[unsafe(link_section = ".init_array")]
#[used]
static ON_LOAD: extern "C" fn() = on_load;

static MARKER_DIR: OnceLock<PathBuf> = OnceLock::new();
static MARKER_SEQ: AtomicU64 = AtomicU64::new(0);

/// Writes `<marker_dir>/<name>` holding the next sequence number; the file
/// appears complete (rename). Nothing without `marker_dir`; no stderr.
fn mark(name: &str) {
    if let Some(dir) = MARKER_DIR.get() {
        let seq = MARKER_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
        let staged = dir.join(format!(".{name}.tmp"));
        if std::fs::write(&staged, seq.to_string()).is_ok() {
            let _ = std::fs::rename(&staged, dir.join(name));
        }
    }
}

/// The background thread of `marker_dir`: one host `log` call that the
/// test can hold inside the runner's stderr write.
fn background_log(dir: PathBuf) {
    mark("bg_ready");
    let trigger = dir.join("trigger");
    while !trigger.exists() {
        std::thread::sleep(Duration::from_millis(1));
    }
    mark("bg_calling");
    let message = vec![0x01u8; 4096];
    if let Some(host) = host()
        && let Some(log) = host.log
    {
        // SAFETY: the host's own function with its context and a readable
        // message; may be called from any thread.
        unsafe { log(host.ctx, 2, message.as_ptr(), message.len()) };
    }
    mark("bg_returned");
}

/// The watcher of `marker_dir`: raw `subscribe` calls with a body the host
/// must refuse (-2) while open; the first -3 shows that close has begun.
fn watch_close() {
    let Some(subscribe) = host().and_then(|host| host.subscribe) else {
        return;
    };
    let junk = [0xEEu8; 3];
    let mut open_seen = false;
    loop {
        let Some(host) = host() else {
            return;
        };
        // SAFETY: the host's own function with its context and a readable
        // buffer; any thread.
        let status = unsafe { subscribe(host.ctx, junk.as_ptr(), junk.len()) };
        if status == MEV_INVALID && !open_seen {
            open_seen = true;
            mark("open_seen");
        }
        if status == MEV_CLOSED {
            mark("closed_seen");
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[derive(Clone, Copy)]
struct Flood {
    duration: Duration,
    threads: usize,
    accounts: u32,
}

/// The threads of `flood_ms` (see the module docs).
fn flood(flood: Flood) {
    let accounts: Vec<[u8; 32]> = (0..flood.accounts)
        .map(|n| {
            let mut key = [0x5Au8; 32];
            key[..4].copy_from_slice(&n.to_le_bytes());
            key
        })
        .collect();
    let mut body = vec![0u8; SubscribeHeader::SIZE + 32 * accounts.len()];
    let header = SubscribeHeader {
        num_accounts: flood.accounts,
        ..SubscribeHeader::ZERO
    };
    if let Err(error) = encode_subscribe(&mut body, &header, &[], &accounts) {
        log(&format!("probe: flood encode-error={error:?}"));
        return;
    }
    let next_version = AtomicU64::new(1);
    let end = Instant::now() + flood.duration;
    let results: Vec<(u64, u64, u64)> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..flood.threads)
            .map(|_| {
                let (mut body, next_version) = (body.clone(), &next_version);
                scope.spawn(move || {
                    let (mut accepted, mut refused, mut last) = (0, 0, 0);
                    let Some((host, subscribe)) =
                        host().and_then(|host| Some((host, host.subscribe?)))
                    else {
                        return (accepted, refused, last);
                    };
                    while Instant::now() < end {
                        let version = next_version.fetch_add(1, Ordering::SeqCst);
                        // The first field of the header.
                        body[..8].copy_from_slice(&version.to_le_bytes());
                        // SAFETY: the host's own function with its context
                        // and a readable buffer; any thread.
                        let status = unsafe { subscribe(host.ctx, body.as_ptr(), body.len()) };
                        if status == MEV_OK {
                            accepted += 1;
                            last = version;
                        } else {
                            refused += 1;
                        }
                    }
                    (accepted, refused, last)
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap_or_default())
            .collect()
    });
    let last: Vec<String> = results.iter().map(|(.., last)| last.to_string()).collect();
    log(&format!(
        "probe: flood accepted={} refused={} last={}",
        results.iter().map(|(accepted, ..)| accepted).sum::<u64>(),
        results.iter().map(|(_, refused, _)| refused).sum::<u64>(),
        last.join(",")
    ));
}

/// Identifies this module's code in the logs; differs from the
/// placeholder's `placeholder:` lines.
pub const MARKER: &str = "probe-r1";

static HOST: AtomicPtr<MevHost> = AtomicPtr::new(core::ptr::null_mut());
static DESTROYED: AtomicBool = AtomicBool::new(false);
static AT_EXIT: AtomicBool = AtomicBool::new(false);

struct InjectProbe {
    out_dir: PathBuf,
    tx_bytes: Vec<u8>,
    wait_sub: bool,
    sub_active: bool,
    host: Option<Host>,
    next_request_id: u64,
    in_flight: Option<u64>,
    executed: bool,
    gate_decision_sig_byte: Option<u8>,
    gate_decision_sent: bool,
}

fn write_atomic(dir: &Path, name: &str, contents: &str) {
    let staged = dir.join(format!(".{name}.tmp"));
    if std::fs::write(&staged, contents).is_ok() {
        let _ = std::fs::rename(&staged, dir.join(name));
    }
}

impl InjectProbe {
    fn build_request(generation: u64, request_id: u64, slot: u64, bank_id: u64) -> InjectRequest {
        InjectRequest {
            request_id,
            generation,
            target_slot: slot,
            target_bank_id: bank_id,
            ..InjectRequest::ZERO
        }
    }

    fn init(&mut self, raw_host: *const MevHost) {
        // SAFETY: `raw_host` was checked non-null by `mev_create` and is valid
        // for the life of the process.
        let Some(wrapped) = (unsafe { Host::from_raw(raw_host) }) else {
            write_atomic(&self.out_dir, "host_caps", "from_raw=None\n");
            return;
        };
        // SAFETY: `raw_host` is non-null and valid.
        let (size, abi_version) = unsafe { ((*raw_host).size, (*raw_host).abi_version) };
        write_atomic(
            &self.out_dir,
            "host_caps",
            &format!(
                "size={size} abi_version=0x{abi_version:08x} capabilities=0x{:x} \
                 inject_enabled={} gate_enabled={}\n",
                wrapped.capabilities(),
                u8::from(wrapped.inject_enabled()),
                u8::from(wrapped.gate_enabled()),
            ),
        );
        if self.wait_sub {
            let header = SubscribeHeader {
                sub_version: 1,
                flags: SUB_FULL_WRITE_SET,
                max_account_bytes: 4096,
                ..SubscribeHeader::ZERO
            };
            // Subscribe to System Program (`[0u8; 32]`) so system transfers
            // emit `TX_COMMIT` records on the feed.
            let _ = wrapped.subscribe(&header, &[[0u8; 32]], &[]);
        } else {
            self.sub_active = true;
        }
        if !wrapped.inject_enabled() {
            let req = Self::build_request(wrapped.generation(), 1, 1, 1);
            let res = wrapped.inject(&req, &[self.tx_bytes.as_slice()]);
            write_atomic(
                &self.out_dir,
                "inject_disabled_call",
                &format!("result={res:?}\n"),
            );
        }
        if !wrapped.gate_enabled() {
            let res = wrapped.gate_decision(1, [0x11; 64], GateDecisionKind::DoneNoArb);
            write_atomic(
                &self.out_dir,
                "gate_disabled_call",
                &format!("result={res:?}\n"),
            );
        }
        self.host = Some(wrapped);
    }

    fn on_bank_status(&mut self, st: &mev_api::wire::BankStatus) {
        let Some(wrapped) = &self.host else {
            return;
        };
        if !wrapped.inject_enabled()
            || !self.sub_active
            || self.executed
            || self.in_flight.is_some()
        {
            return;
        }
        if st.leader() != Some(LeaderState::LeaderBankActive)
            || st.tick_height.saturating_add(4) >= st.max_tick_height
        {
            return;
        }
        if let Some(sig_byte) = self.gate_decision_sig_byte
            && wrapped.gate_enabled()
            && !self.gate_decision_sent
        {
            let sig = [sig_byte; 64];
            let res = wrapped.gate_decision(st.prefix.slot, sig, GateDecisionKind::DoneNoArb);
            self.gate_decision_sent = true;
            write_atomic(
                &self.out_dir,
                "gate_decision_sent",
                &format!("slot={} result={res:?}\n", st.prefix.slot),
            );
        }
        let req_id = self.next_request_id;
        let req = Self::build_request(
            wrapped.generation(),
            req_id,
            st.prefix.slot,
            st.prefix.bank_id,
        );
        match wrapped.inject(&req, &[self.tx_bytes.as_slice()]) {
            Ok(()) => {
                self.next_request_id = self.next_request_id.saturating_add(1);
                self.in_flight = Some(req_id);
                write_atomic(
                    &self.out_dir,
                    "inject_sent",
                    &format!(
                        "request_id={req_id} slot={} bank_id={}\n",
                        st.prefix.slot, st.prefix.bank_id
                    ),
                );
            }
            Err(err) => {
                write_atomic(
                    &self.out_dir,
                    "inject_send_err",
                    &format!("error={err:?}\n"),
                );
            }
        }
    }

    fn on_inject_result(&mut self, res: &mev_api::wire::InjectResult) {
        if self.in_flight == Some(res.request_id) {
            self.in_flight = None;
        }
        let status = res.status();
        if status == Some(RequestStatus::Executed) {
            self.executed = true;
            write_atomic(
                &self.out_dir,
                "inject_result",
                &format!(
                    "request_id={} status={status:?} slot={} bank_id={} tx0={:?}\n",
                    res.request_id,
                    res.prefix.slot,
                    res.prefix.bank_id,
                    TxStatus::from_wire(res.tx_status[0]),
                ),
            );
        } else if !matches!(
            status,
            Some(RequestStatus::StaleBank | RequestStatus::NotLeader)
        ) {
            write_atomic(
                &self.out_dir,
                "inject_result",
                &format!(
                    "request_id={} status={status:?} slot={} bank_id={} tx0={:?}\n",
                    res.request_id,
                    res.prefix.slot,
                    res.prefix.bank_id,
                    TxStatus::from_wire(res.tx_status[0]),
                ),
            );
        }
    }

    fn on_tx_commit(&mut self, view: &mev_api::wire::TxCommitView<'_>) {
        if view.fixed.origin() == Some(Origin::MevInject) {
            write_atomic(
                &self.out_dir,
                "inject_tx_commit",
                &format!(
                    "slot={} bank_id={} commit_seq={} err_code={} origin=MevInject\n",
                    view.fixed.prefix.slot,
                    view.fixed.prefix.bank_id,
                    view.fixed.prefix.commit_seq,
                    view.fixed.err_code,
                ),
            );
        }
    }
}

struct Probe {
    log_records: bool,
    hold_kind: Option<u16>,
    hold_file: Option<PathBuf>,
    held: bool,
    calls_logged: bool,
    marker_dir: Option<PathBuf>,
    record_dir: Option<PathBuf>,
    flood: Flood,
    inject: Option<InjectProbe>,
}

/// `<dir>/rec-<seq>` for a decoded `TX_COMMIT` (see the module docs).
fn write_record(
    dir: &std::path::Path,
    view: &mev_api::wire::TxCommitView<'_>,
    ring_id: u32,
    seq: u64,
    len: usize,
    entry_checksum: u64,
) {
    let fixed = &view.fixed;
    let line = format!(
        "ring={ring_id} seq={seq} len={len} fnv={entry_checksum:016x} slot={} bank={} \
         commit_seq={} publish_ns={} tx_index={} err={} flags={} num_writes={} writes={} \
         body_len={} body={}\n",
        fixed.prefix.slot,
        fixed.prefix.bank_id,
        fixed.prefix.commit_seq,
        fixed.prefix.publish_ns,
        fixed.tx_index,
        fixed.err_code,
        fixed.tx_flags,
        fixed.num_writes,
        view.writes().count(),
        fixed.body_len,
        u8::from(view.body().is_some()),
    );
    let staged = dir.join(format!(".rec-{seq}.tmp"));
    if std::fs::write(&staged, line).is_ok() {
        let _ = std::fs::rename(&staged, dir.join(format!("rec-{seq}")));
    }
}

fn host() -> Option<&'static MevHost> {
    let host = HOST.load(Ordering::Acquire);
    // SAFETY: the runner's table lives for the whole process (design 7: the
    // pointer stays valid after `mev_destroy`).
    (!host.is_null()).then(|| unsafe { &*host })
}

fn log(message: &str) {
    if let Some(host) = host()
        && let Some(log) = host.log
    {
        // SAFETY: the host's own function with its context and a readable
        // message.
        unsafe { log(host.ctx, 2, message.as_ptr(), message.len()) };
    }
}

/// FNV-1a of the payload.
fn checksum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Raw calls of every host slot; `valid_subscribe` picks a well-formed
/// (empty) subscription body instead of a 3-byte one.
fn calls(host: &MevHost, valid_subscribe: bool) -> String {
    let junk = [0xEEu8; 64];
    let mut body = [0u8; SubscribeHeader::SIZE];
    let header = SubscribeHeader {
        sub_version: 1,
        ..SubscribeHeader::ZERO
    };
    let (sub_ptr, sub_len) = if valid_subscribe {
        match encode_subscribe(&mut body, &header, &[], &[]) {
            Ok(len) => (body.as_ptr(), len),
            Err(error) => return format!("encode-error={error:?}"),
        }
    } else {
        (junk.as_ptr(), 3)
    };
    // SAFETY: the host's functions with its context and readable buffers.
    unsafe {
        let inject = host
            .inject
            .map_or(i32::MIN, |f| f(host.ctx, junk.as_ptr(), junk.len()));
        let query = host.query.map_or(i32::MIN, |f| {
            f(host.ctx, KIND_GET_BANKS, junk.as_ptr(), junk.len())
        });
        let subscribe = host
            .subscribe
            .map_or(i32::MIN, |f| f(host.ctx, sub_ptr, sub_len));
        let now = host.now_ns.map_or(0, |f| f(host.ctx));
        format!(
            "inject={inject} query={query} subscribe={subscribe} now_ok={}",
            u8::from(now > 0)
        )
    }
}

extern "C" fn after_exit() {
    if !DESTROYED.load(Ordering::Acquire) {
        return;
    }
    if let Some(host) = host() {
        let line = format!("probe: calls after-destroy {}\n", calls(host, true));
        // SAFETY: plain write of a live buffer to stderr.
        unsafe { libc::write(2, line.as_ptr().cast(), line.len()) };
    }
}

fn parse(config: &[u8]) -> Probe {
    let mut probe = Probe {
        log_records: false,
        hold_kind: None,
        hold_file: None,
        held: false,
        calls_logged: false,
        marker_dir: None,
        record_dir: None,
        flood: Flood {
            duration: Duration::ZERO,
            threads: 1,
            accounts: 1,
        },
        inject: None,
    };
    let mut inject_out_dir: Option<PathBuf> = None;
    let mut inject_tx_file: Option<PathBuf> = None;
    let mut inject_wait_sub = false;
    let mut gate_decision_sig_byte: Option<u8> = None;
    for line in String::from_utf8_lossy(config).lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "log_records" => probe.log_records = value == "1",
            "hold_kind" => probe.hold_kind = value.parse().ok(),
            "hold_file" => probe.hold_file = Some(PathBuf::from(value)),
            "marker_dir" => probe.marker_dir = Some(PathBuf::from(value)),
            "record_dir" => probe.record_dir = Some(PathBuf::from(value)),
            "flood_ms" => {
                probe.flood.duration = Duration::from_millis(value.parse().unwrap_or(0));
            }
            "flood_threads" => probe.flood.threads = value.parse().unwrap_or(1),
            "flood_accounts" => probe.flood.accounts = value.parse().unwrap_or(1),
            "inject_out_dir" => inject_out_dir = Some(PathBuf::from(value)),
            "inject_tx_file" => inject_tx_file = Some(PathBuf::from(value)),
            "inject_wait_sub" => inject_wait_sub = value == "1",
            "gate_decision_sig_byte" => gate_decision_sig_byte = value.parse().ok(),
            _ => {}
        }
    }
    if let Some(out_dir) = inject_out_dir {
        let tx_bytes = inject_tx_file
            .and_then(|path| std::fs::read(path).ok())
            .unwrap_or_else(|| vec![1, 2, 3, 4]);
        probe.inject = Some(InjectProbe {
            out_dir,
            tx_bytes,
            wait_sub: inject_wait_sub,
            sub_active: false,
            host: None,
            next_request_id: 1,
            in_flight: None,
            executed: false,
            gate_decision_sig_byte,
            gate_decision_sent: false,
        });
    }
    probe
}

/// Read by `mev_abi_version`: `<major>.<minor>` to report instead of this
/// build's version. The runner asks before any configuration exists, so
/// the fixtures set it in the runner child's environment only.
pub const ABI_VERSION_ENV: &str = "MEV_PROBE_ABI_VERSION";

/// `MEV_PROBE_ABI_VERSION`, if set to `<major>.<minor>`.
fn abi_version_override() -> Option<u32> {
    let text = std::env::var(ABI_VERSION_ENV).ok()?;
    let (major, minor) = text.split_once('.')?;
    Some(mev_version(major.parse().ok()?, minor.parse().ok()?))
}

#[unsafe(no_mangle)]
pub extern "C" fn mev_abi_version() -> u32 {
    abi_version_override().unwrap_or(MEV_ABI_VERSION)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mev_create(
    host: *const MevHost,
    cfg: *const u8,
    cfg_len: usize,
) -> *mut c_void {
    if host.is_null() {
        return core::ptr::null_mut();
    }
    HOST.store(host.cast_mut(), Ordering::Release);
    let config = if cfg.is_null() || cfg_len == 0 {
        &[][..]
    } else {
        // SAFETY: the runner passes a buffer readable for `cfg_len` bytes.
        unsafe { core::slice::from_raw_parts(cfg, cfg_len) }
    };
    let mut probe = parse(config);
    if let Some(inject) = &mut probe.inject {
        inject.init(host);
    }
    if !AT_EXIT.swap(true, Ordering::AcqRel) {
        // SAFETY: registers a function of this never-unloaded library.
        unsafe { libc::atexit(after_exit) };
    }
    // SAFETY: checked non-null above; valid for the process.
    let generation = unsafe { (*host).generation };
    log(&format!(
        "probe: create marker={MARKER} generation={generation} log_records={} hold_kind={:?} \
         hold_file={}",
        probe.log_records,
        probe.hold_kind,
        probe.hold_file.is_some()
    ));
    if let Some(dir) = probe.marker_dir.clone()
        && MARKER_DIR.set(dir.clone()).is_ok()
    {
        // Detached on purpose: they live as long as the process.
        let _ = std::thread::Builder::new()
            .name("probe-bg-log".to_string())
            .spawn(move || background_log(dir));
        let _ = std::thread::Builder::new()
            .name("probe-watch".to_string())
            .spawn(watch_close);
    }
    if !probe.flood.duration.is_zero() {
        let settings = probe.flood;
        // Detached like the threads above.
        let _ = std::thread::Builder::new()
            .name("probe-flood".to_string())
            .spawn(move || flood(settings));
    }
    Box::into_raw(Box::new(probe)).cast()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mev_on_record(
    m: *mut c_void,
    kind: u16,
    _flags: u16,
    seq: u64,
    ring_id: u32,
    payload: *const u8,
    len: usize,
) {
    if m.is_null() {
        return;
    }
    // SAFETY: `m` came from `mev_create` and calls are serial.
    let probe = unsafe { &mut *m.cast::<Probe>() };
    let payload = if payload.is_null() || len == 0 {
        &[][..]
    } else {
        // SAFETY: readable and unchanged for `len` bytes during the call.
        unsafe { core::slice::from_raw_parts(payload, len) }
    };
    let entry_checksum = checksum(payload);
    if !probe.calls_logged {
        probe.calls_logged = true;
        if let Some(host) = host() {
            log(&format!("probe: calls live {}", calls(host, false)));
        }
    }
    let loss = match FeedRecord::parse_exact(kind, payload) {
        Ok(FeedRecord::Loss(loss)) => format!(
            " loss_ring={} cause={} lost={}",
            loss.ring_id, loss.cause, loss.lost
        ),
        Ok(FeedRecord::TxCommit(view)) => {
            if let Some(dir) = &probe.record_dir {
                write_record(dir, &view, ring_id, seq, len, entry_checksum);
            }
            if let Some(inject) = &mut probe.inject {
                inject.on_tx_commit(&view);
            }
            String::new()
        }
        Ok(FeedRecord::SubscriptionActive(active)) => {
            log(&format!("probe: active version={}", active.sub_version));
            if let Some(inject) = &mut probe.inject {
                inject.sub_active = true;
            }
            String::new()
        }
        Ok(FeedRecord::BankStatus(st)) => {
            if let Some(inject) = &mut probe.inject {
                inject.on_bank_status(&st);
            }
            String::new()
        }
        Ok(FeedRecord::InjectResult(res)) => {
            if let Some(inject) = &mut probe.inject {
                inject.on_inject_result(&res);
            }
            String::new()
        }
        Ok(_) => String::new(),
        Err(error) => {
            log(&format!(
                "probe: decode-error kind={kind} ring={ring_id} seq={seq} len={len} \
                 error={error:?}"
            ));
            return;
        }
    };
    if probe.log_records {
        log(&format!(
            "probe: rec kind={kind} ring={ring_id} seq={seq} len={len}{loss}"
        ));
    }
    if !probe.held && probe.hold_kind == Some(kind) {
        probe.held = true;
        log(&format!(
            "probe: hold begin kind={kind} ring={ring_id} seq={seq}"
        ));
        while !probe.hold_file.as_ref().is_some_and(|file| file.exists()) {
            std::thread::sleep(Duration::from_millis(1));
        }
        let stable =
            checksum(payload) == entry_checksum && FeedRecord::parse_exact(kind, payload).is_ok();
        log(&format!(
            "probe: hold end kind={kind} ring={ring_id} seq={seq} stable={}",
            u8::from(stable)
        ));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mev_destroy(m: *mut c_void) {
    // Before anything else: the test orders this against the other markers.
    mark("destroy_entered");
    if m.is_null() {
        return;
    }
    // SAFETY: `m` came from `mev_create` and is destroyed once.
    drop(unsafe { Box::from_raw(m.cast::<Probe>()) });
    if let Some(host) = host() {
        eprintln!("probe: calls in-destroy {}", calls(host, true));
    }
    DESTROYED.store(true, Ordering::Release);
}
