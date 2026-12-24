//! The module ABI from the outside: this file is its own crate, implements
//! `MevModule`, invokes `declare_mev_module!` and then drives the four
//! exported `extern "C"` functions the way a runner would, with a mock
//! host.
//!
//! Covered: the exported signatures, NULL and invalid arguments of
//! `mev_create` and `mev_on_record`, typed record views inside the callback,
//! typed host calls and their statuses, a module-owned thread that is joined
//! by `mev_destroy`, safe host handles (strong, weak and thread-owned) that
//! outlive `mev_destroy`, contained panics in create and drop, and the
//! abort on a panic in `on_record` (in a child process).
#![cfg(all(target_os = "linux", not(loom)))]
#![allow(clippy::arithmetic_side_effects)]

use {
    mev_api::{
        abi::{
            Config, FEED_VERSION_1_0, Host, HostBackend, HostError, HostTable, MEV_ABI_VERSION,
            MEV_CLOSED, MEV_DROPPED, MEV_INVALID, MEV_OK, MevHost, MevModule, Record, Refused,
            WeakHost, mev_version,
        },
        wire::{
            FeedItem, FeedPrefix, FeedRecord, Framing, GetAccountsView, GetBanks,
            KIND_ACCOUNT_WRITE, KIND_LOSS, KIND_SUBSCRIPTION_ACTIVE, Loss, LossCauseCode,
            SubscribeHeader, SubscribeView, SubscriptionActive, WireError,
        },
    },
    std::{
        ffi::c_void,
        os::unix::process::ExitStatusExt,
        process::Command,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering},
        },
        thread::{self, JoinHandle},
        time::Duration,
    },
};

/// What the module saw in one callback.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Seen {
    Active {
        seq: u64,
        ring_id: u32,
        flags: u16,
        sub_version: u64,
        watermark: u64,
    },
    Loss {
        ring_id: u32,
        lost: Option<u64>,
    },
    Other(u16),
    /// A kind the reader does not know, with the payload length it came
    /// with.
    Unknown {
        kind: u16,
        len: usize,
    },
    Bad {
        kind: u16,
        len: usize,
        error: WireError,
    },
}

/// What a thread that outlived `mev_destroy` got from its handle.
#[derive(Debug, PartialEq, Eq)]
struct Stray {
    closed: bool,
    inject: Result<(), HostError>,
    subscribe: Result<(), HostError>,
    query: Result<(), HostError>,
    banks: Result<(), HostError>,
    clock_runs: bool,
    generation: u64,
}

/// Shared between a test and the module instance it creates.
#[derive(Default)]
struct Shared {
    records: Mutex<Vec<Seen>>,
    /// Known records whose trailing bytes the reader ignored.
    ignored_trailing: AtomicU64,
    host: Mutex<Option<Host>>,
    weak: Mutex<Option<WeakHost>>,
    worker_calls: AtomicU64,
    worker_exited: AtomicBool,
    dropped: AtomicBool,
    release_stray: AtomicBool,
    stray: Mutex<Option<JoinHandle<Stray>>>,
}

static REGISTRY: Mutex<Vec<(String, Arc<Shared>)>> = Mutex::new(Vec::new());

fn register(name: &str) -> Arc<Shared> {
    let shared = Arc::new(Shared::default());
    REGISTRY
        .lock()
        .unwrap()
        .push((name.to_string(), Arc::clone(&shared)));
    shared
}

fn lookup(name: &str) -> Option<Arc<Shared>> {
    REGISTRY
        .lock()
        .unwrap()
        .iter()
        .find(|(known, _)| known == name)
        .map(|(_, shared)| Arc::clone(shared))
}

/// The module under test. Configuration:
/// `name=<registry key>` (required), `create=fail|panic`, `worker=1`,
/// `stray=1`, `record=panic`, `drop=panic`.
struct Probe {
    shared: Arc<Shared>,
    host: Host,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    panic_on_record: bool,
    panic_on_drop: bool,
}

impl MevModule for Probe {
    fn create(host: Host, config: Config<'_>) -> Option<Self> {
        let shared = lookup(config.get("name")?)?;
        *shared.host.lock().unwrap() = Some(host.clone());
        *shared.weak.lock().unwrap() = Some(host.downgrade());
        match config.get("create") {
            Some("fail") => return None,
            Some("panic") => panic!("probe: create failed on request"),
            _ => {}
        }
        let stop = Arc::new(AtomicBool::new(false));
        let worker = (config.get("worker") == Some("1")).then(|| {
            let (host, shared, stop) = (host.clone(), Arc::clone(&shared), Arc::clone(&stop));
            thread::spawn(move || {
                let mut query_id = 0;
                while !stop.load(Ordering::SeqCst) {
                    query_id += 1;
                    let _ = host.get_banks(query_id);
                    shared.worker_calls.fetch_add(1, Ordering::SeqCst);
                    thread::sleep(Duration::from_micros(200));
                }
                shared.worker_exited.store(true, Ordering::SeqCst);
            })
        });
        if config.get("stray") == Some("1") {
            // A thread the module does not join: against the contract, and
            // still harmless because all it holds is a `Host`.
            let (host, waiting) = (host.clone(), Arc::clone(&shared));
            let handle = thread::spawn(move || {
                while !waiting.release_stray.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(1));
                }
                let before = host.now_ns();
                host.log(1, "stray");
                Stray {
                    closed: host.is_closed(),
                    inject: host.inject_raw(&[1, 2, 3]),
                    subscribe: host.subscribe_raw(&[]),
                    query: host.query_raw(1, &[4]),
                    banks: host.get_banks(1),
                    clock_runs: before > 0 && host.now_ns() >= before,
                    generation: host.generation(),
                }
            });
            *shared.stray.lock().unwrap() = Some(handle);
        }
        Some(Self {
            shared,
            host,
            stop,
            worker,
            panic_on_record: config.get("record") == Some("panic"),
            panic_on_drop: config.get("drop") == Some("panic"),
        })
    }

    fn on_record(&mut self, record: Record<'_>) {
        if self.panic_on_record {
            panic!("probe: on_record failed on request");
        }
        // The module's reading: unknown kinds and trailing bytes are not
        // errors (design 28.2 item 5).
        let known = match record.parse() {
            Ok(FeedItem::Known {
                record: known,
                ignored_trailing,
            }) => {
                if ignored_trailing {
                    self.shared.ignored_trailing.fetch_add(1, Ordering::SeqCst);
                }
                Ok(known)
            }
            Ok(FeedItem::Unknown { kind, payload }) => {
                let seen = Seen::Unknown {
                    kind,
                    len: payload.len(),
                };
                self.shared.records.lock().unwrap().push(seen);
                return;
            }
            Err(error) => Err(error),
        };
        let seen = match known {
            Ok(FeedRecord::SubscriptionActive(active)) => {
                // Baseline reads are issued after the barrier arrives.
                let _ = self.host.get_accounts(record.seq, None, &[[7; 32]]);
                self.host.log(2, "active");
                Seen::Active {
                    seq: record.seq,
                    ring_id: record.ring_id,
                    flags: record.flags,
                    sub_version: active.sub_version,
                    watermark: active.watermark(),
                }
            }
            Ok(FeedRecord::Loss(loss)) => {
                // A loss: ask for a fresh barrier.
                let header = SubscribeHeader {
                    sub_version: 2,
                    ..SubscribeHeader::ZERO
                };
                let _ = self.host.subscribe(&header, &[[1; 32]], &[]);
                Seen::Loss {
                    ring_id: loss.ring_id,
                    lost: loss.lost_count(),
                }
            }
            Ok(other) => Seen::Other(other.kind()),
            Err(error) => Seen::Bad {
                kind: record.kind,
                len: record.payload.len(),
                error,
            },
        };
        self.shared.records.lock().unwrap().push(seen);
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        // The module's duty: stop and join its threads before
        // `mev_destroy` returns.
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.shared.dropped.store(true, Ordering::SeqCst);
        if self.panic_on_drop {
            panic!("probe: drop failed on request");
        }
    }
}

mev_api::declare_mev_module!(Probe);

/// The mock runner behind a `HostTable`.
#[derive(Default)]
struct Backend {
    calls: AtomicU64,
    injects: Mutex<Vec<Vec<u8>>>,
    subscribes: Mutex<Vec<Vec<u8>>>,
    queries: Mutex<Vec<(u16, Vec<u8>)>>,
    logs: Mutex<Vec<(u32, String)>>,
}

impl HostBackend for Backend {
    fn inject(&self, request: &[u8]) -> Result<(), Refused> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.injects.lock().unwrap().push(request.to_vec());
        Ok(())
    }

    fn subscribe(&self, body: &[u8]) -> Result<(), Refused> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.subscribes.lock().unwrap().push(body.to_vec());
        Ok(())
    }

    fn query(&self, kind: u16, request: &[u8]) -> Result<(), Refused> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.queries.lock().unwrap().push((kind, request.to_vec()));
        Ok(())
    }

    fn log(&self, level: u32, message: &[u8]) {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.logs
            .lock()
            .unwrap()
            .push((level, String::from_utf8_lossy(message).into_owned()));
    }
}

fn table() -> &'static HostTable<Backend> {
    HostTable::leak(Backend::default(), 42, [0x1D; 32], FEED_VERSION_1_0, 0)
}

fn create(host: *const MevHost, cfg: &str) -> *mut c_void {
    // SAFETY: `host` is NULL or a process-long table in every test, and
    // `cfg` is a live string.
    unsafe { mev_create(host, cfg.as_ptr(), cfg.len()) }
}

fn deliver(m: *mut c_void, kind: u16, flags: u16, seq: u64, ring_id: u32, payload: &[u8]) {
    // SAFETY: `m` is a live instance used by this test thread only, and
    // `payload` is a live slice.
    unsafe {
        mev_on_record(
            m,
            kind,
            flags,
            seq,
            ring_id,
            payload.as_ptr(),
            payload.len(),
        )
    }
}

fn destroy(m: *mut c_void) {
    // SAFETY: `m` is NULL or a live instance that is not used afterwards.
    unsafe { mev_destroy(m) }
}

#[test]
fn exports_have_the_c_signatures() {
    let version: extern "C" fn() -> u32 = mev_abi_version;
    let _create: unsafe extern "C" fn(*const MevHost, *const u8, usize) -> *mut c_void = mev_create;
    let _on_record: unsafe extern "C" fn(*mut c_void, u16, u16, u64, u32, *const u8, usize) =
        mev_on_record;
    let _destroy: unsafe extern "C" fn(*mut c_void) = mev_destroy;
    assert_eq!(version(), 0x1_0002);
    assert_eq!(version(), MEV_ABI_VERSION);
    assert_eq!(
        (MEV_OK, MEV_DROPPED, MEV_INVALID, MEV_CLOSED),
        (0, -1, -2, -3)
    );
}

#[test]
fn create_accepts_an_empty_config_and_refuses_bad_arguments() {
    let table = table();
    let shared = register("create-args");

    // cfg = NULL with length 0 is an empty configuration: the module is
    // reached and declines because it has no name.
    // SAFETY: a process-long table; the pointer is not read at length 0.
    let m = unsafe { mev_create(table.as_ptr(), core::ptr::null(), 0) };
    assert!(m.is_null());
    // The same with a real name creates an instance.
    let m = create(table.as_ptr(), "name=create-args\n");
    assert!(!m.is_null());
    assert!(shared.host.lock().unwrap().is_some());
    destroy(m);
    assert!(shared.dropped.load(Ordering::SeqCst));

    // A dangling but non-null pointer with length 0 is not read either.
    // SAFETY: as above.
    let m = unsafe { mev_create(table.as_ptr(), core::ptr::dangling(), 0) };
    assert!(m.is_null());

    let cfg = "name=create-args\n";
    // SAFETY: every call is refused before the offending argument is read.
    unsafe {
        // No host.
        assert!(mev_create(core::ptr::null(), cfg.as_ptr(), cfg.len()).is_null());
        // A misaligned host.
        let misaligned = table
            .as_ptr()
            .cast::<u8>()
            .wrapping_add(1)
            .cast::<MevHost>();
        assert!(mev_create(misaligned, cfg.as_ptr(), cfg.len()).is_null());
        // NULL config with a length, and a length no slice can have.
        assert!(mev_create(table.as_ptr(), core::ptr::null(), 4).is_null());
        assert!(mev_create(table.as_ptr(), cfg.as_ptr(), isize::MAX as usize + 1).is_null());
        assert!(mev_create(table.as_ptr(), cfg.as_ptr(), usize::MAX).is_null());
        // A table with a NULL callback.
        for missing in 0..5 {
            let mut bad = *table.as_ptr();
            match missing {
                0 => bad.inject = None,
                1 => bad.subscribe = None,
                2 => bad.query = None,
                3 => bad.log = None,
                _ => bad.now_ns = None,
            }
            assert!(mev_create(&raw const bad, cfg.as_ptr(), cfg.len()).is_null());
        }
    }
    // A table of another runner ABI or too short for this module: refused
    // before the module is reached. A later minor of the same major is
    // accepted.
    let versioned = register("create-version");
    let cfg = "name=create-version\n";
    for (abi_version, size, accepted, expected_caps) in [
        (mev_version(2, 0), 112, false, 0),
        (mev_version(0, 1), 112, false, 0),
        (1, 112, false, 0),
        (MEV_ABI_VERSION, 88, false, 0),
        (MEV_ABI_VERSION, 103, false, 0),
        (MEV_ABI_VERSION, 0, false, 0),
        // ABI 1.0 table (size == 104) is accepted with capabilities() == 0 / inject_enabled() == false.
        (mev_version(1, 0), 104, true, 0),
        (mev_version(1, 4), 104, true, 0),
        (
            mev_version(1, 4),
            112,
            true,
            mev_api::abi::MEV_HOST_CAP_INJECT,
        ),
    ] {
        // SAFETY: a process-long table.
        let mut other = unsafe { *table.as_ptr() };
        other.abi_version = abi_version;
        other.size = size;
        other.capabilities = mev_api::abi::MEV_HOST_CAP_INJECT;
        let m = create(&raw const other, cfg);
        assert_eq!(!m.is_null(), accepted, "{abi_version:#x} size {size}");
        assert_eq!(versioned.host.lock().unwrap().is_some(), accepted);
        if accepted {
            let host = versioned.host.lock().unwrap().take().unwrap();
            assert_eq!(host.runner_abi_version(), abi_version);
            assert_eq!(host.feed_version(), FEED_VERSION_1_0);
            assert_eq!(host.capabilities(), expected_caps);
            assert_eq!(host.inject_enabled(), expected_caps != 0);
            destroy(m);
        }
    }
    // Configuration that is not key=value text.
    for bad in ["name", "name=create-args\nflag\n", "=x\n"] {
        assert!(create(table.as_ptr(), bad).is_null(), "{bad:?}");
    }
    let not_utf8 = [b'a', b'=', 0xFF];
    // SAFETY: a live array and its length.
    assert!(unsafe { mev_create(table.as_ptr(), not_utf8.as_ptr(), 3) }.is_null());
    // Unknown name: the module itself declines.
    assert!(create(table.as_ptr(), "name=nobody\n").is_null());
    // None of this reached the host.
    assert_eq!(table.backend().calls.load(Ordering::SeqCst), 0);
}

#[test]
fn records_reach_the_module_as_checked_views() {
    let table = table();
    let shared = register("records");
    let m = create(table.as_ptr(), "name=records\n");
    assert!(!m.is_null());

    // SUBSCRIPTION_ACTIVE: a 40-byte body in a 48-byte ring payload.
    let mut active = [0u8; 48];
    let body = SubscriptionActive {
        prefix: FeedPrefix {
            publish_ns: 1,
            slot: 2,
            bank_id: 3,
            commit_seq: 99,
        },
        sub_version: 5,
    };
    assert_eq!(body.encode(&mut active), Ok(40));
    deliver(m, KIND_SUBSCRIPTION_ACTIVE, 0, 17, 3, &active);

    // LOSS: 48 bytes, no padding.
    let mut loss = [0u8; 48];
    assert_eq!(
        Loss::synthesised(9, 4, LossCauseCode::RingFullOrGap, 12).encode(&mut loss),
        Ok(48)
    );
    deliver(m, KIND_LOSS, 0, 0, 4, &loss);

    // A body cut short does not decode; the module is told so by the
    // reader, not by a crash.
    deliver(m, KIND_SUBSCRIPTION_ACTIVE, 0, 18, 3, &active[..32]);
    // Hostile payloads: wrong kind for the bytes, unknown kind (handed to
    // the module as such, not as an error), empty.
    deliver(m, KIND_ACCOUNT_WRITE, 0, 19, 5, &loss);
    deliver(m, 999, 0, 20, 5, &loss);
    deliver(m, KIND_LOSS, 0, 21, 5, &[]);

    // SAFETY: each pair is refused, or of length 0, before it is read;
    // `m` is live and used by this thread only.
    unsafe {
        // Length 0 with NULL is an empty payload and is delivered.
        mev_on_record(m, KIND_LOSS, 0, 22, 6, core::ptr::null(), 0);
        // Invalid pairs and a NULL module are ignored.
        mev_on_record(m, KIND_LOSS, 0, 23, 6, core::ptr::null(), 48);
        mev_on_record(
            m,
            KIND_LOSS,
            0,
            24,
            6,
            loss.as_ptr(),
            isize::MAX as usize + 1,
        );
        mev_on_record(
            core::ptr::null_mut(),
            KIND_LOSS,
            0,
            25,
            6,
            loss.as_ptr(),
            48,
        );
    }

    let empty = Seen::Bad {
        kind: KIND_LOSS,
        len: 0,
        error: WireError::Truncated,
    };
    let seen = shared.records.lock().unwrap().clone();
    assert_eq!(seen.len(), 7, "{seen:?}");
    assert_eq!(
        seen[0],
        Seen::Active {
            seq: 17,
            ring_id: 3,
            flags: 0,
            sub_version: 5,
            watermark: 99,
        }
    );
    assert_eq!(
        seen[1],
        Seen::Loss {
            ring_id: 4,
            lost: Some(12),
        }
    );
    assert_eq!(
        seen[2],
        Seen::Bad {
            kind: KIND_SUBSCRIPTION_ACTIVE,
            len: 32,
            error: WireError::Truncated,
        }
    );
    assert!(
        matches!(
            seen[3],
            Seen::Bad {
                kind: KIND_ACCOUNT_WRITE,
                len: 48,
                ..
            }
        ),
        "{:?}",
        seen[3]
    );
    assert_eq!(seen[4], Seen::Unknown { kind: 999, len: 48 });
    assert_eq!(seen[5], empty);
    assert_eq!(seen[6], empty);
    assert_eq!(shared.ignored_trailing.load(Ordering::SeqCst), 0);

    // What the callbacks sent to the host, through the typed API.
    let backend = table.backend();
    {
        let queries = backend.queries.lock().unwrap();
        assert_eq!(queries.len(), 1);
        assert_eq!(queries[0].0, 1);
        let view = GetAccountsView::parse(&queries[0].1, Framing::Exact).unwrap();
        assert_eq!(view.fixed.query_id, 17);
        assert_eq!(view.fixed.generation, 42);
        assert_eq!((view.fixed.bank_slot, view.fixed.bank_id), (0, 0));
        assert_eq!(view.keys.get(0), Some(&[7; 32]));
        let subscribes = backend.subscribes.lock().unwrap();
        assert_eq!(subscribes.len(), 1);
        let view = SubscribeView::parse(&subscribes[0]).unwrap();
        assert_eq!(view.header.sub_version, 2);
        assert_eq!(view.owner_programs.len(), 1);
        assert_eq!(*backend.logs.lock().unwrap(), [(2, "active".to_string())]);
    }

    destroy(m);
    destroy(core::ptr::null_mut());
    assert!(shared.dropped.load(Ordering::SeqCst));
}

/// A host written directly against the C table: answers every request with
/// the status it is told to.
struct RawHost {
    status: AtomicI32,
    calls: AtomicU64,
    last_kind: AtomicU32,
    last_len: AtomicU64,
}

unsafe extern "C" fn raw_request(ctx: *mut c_void, _bytes: *const u8, len: usize) -> i32 {
    // SAFETY: `ctx` is the leaked `RawHost` of `raw_table`.
    let host = unsafe { &*ctx.cast::<RawHost>() };
    host.calls.fetch_add(1, Ordering::SeqCst);
    host.last_len.store(len as u64, Ordering::SeqCst);
    host.status.load(Ordering::SeqCst)
}

unsafe extern "C" fn raw_query(ctx: *mut c_void, kind: u16, bytes: *const u8, len: usize) -> i32 {
    // SAFETY: as in `raw_request`.
    let host = unsafe { &*ctx.cast::<RawHost>() };
    host.last_kind.store(u32::from(kind), Ordering::SeqCst);
    // SAFETY: the same contract.
    unsafe { raw_request(ctx, bytes, len) }
}

unsafe extern "C" fn raw_log(ctx: *mut c_void, _level: u32, _msg: *const u8, _len: usize) {
    // SAFETY: as in `raw_request`.
    let host = unsafe { &*ctx.cast::<RawHost>() };
    host.calls.fetch_add(1, Ordering::SeqCst);
}

unsafe extern "C" fn raw_now_ns(_ctx: *mut c_void) -> u64 {
    777
}

fn raw_table() -> (&'static RawHost, &'static MevHost) {
    let host: &'static RawHost = Box::leak(Box::new(RawHost {
        status: AtomicI32::new(0),
        calls: AtomicU64::new(0),
        last_kind: AtomicU32::new(0),
        last_len: AtomicU64::new(0),
    }));
    let table: &'static MevHost = Box::leak(Box::new(MevHost {
        abi_version: MEV_ABI_VERSION,
        size: 120,
        feed_version: FEED_VERSION_1_0,
        shred_version: 0,
        ctx: core::ptr::from_ref(host).cast_mut().cast(),
        inject: Some(raw_request),
        subscribe: Some(raw_request),
        query: Some(raw_query),
        log: Some(raw_log),
        now_ns: Some(raw_now_ns),
        generation: 8,
        identity: [0xEE; 32],
        capabilities: 0,
        gate_decision: Some(raw_request),
    }));
    (host, table)
}

/// Design 28.2 item 5 through the exported `mev_on_record` and the safe
/// `Record::parse`: an unknown kind of any length is handed over as such,
/// unknown flag bits are not looked at, and bytes after a known body are
/// ignored and reported, while a body that does not decode stays an error.
#[test]
fn the_feed_rule_holds_at_the_module_boundary() {
    let table = table();
    let shared = register("feed-rule");
    let m = create(table.as_ptr(), "name=feed-rule\n");
    assert!(!m.is_null());

    // Unknown kinds: empty, shorter than any prefix, and ordinary.
    deliver(m, 0x7777, 0, 1, 5, &[]);
    deliver(m, 0x7777, 0, 2, 5, &[1, 2, 3]);
    deliver(m, 14, 0xFFFF, 3, 5, &[0xEE; 48]);

    // SUBSCRIPTION_ACTIVE, a 40-byte body.
    let mut body = [0u8; 40];
    let value = SubscriptionActive {
        prefix: FeedPrefix {
            publish_ns: 1,
            slot: 2,
            bank_id: 3,
            commit_seq: 4,
        },
        sub_version: 6,
    };
    assert_eq!(value.encode(&mut body), Ok(40));
    let with = |tail: &[u8]| [&body[..], tail].concat();
    let active = |seq: u64, flags: u16| Seen::Active {
        seq,
        ring_id: 3,
        flags,
        sub_version: 6,
        watermark: 4,
    };
    // Clean: the ring's zero padding, or none at all; an unknown flag bit.
    deliver(m, KIND_SUBSCRIPTION_ACTIVE, 0, 10, 3, &with(&[0; 8]));
    deliver(m, KIND_SUBSCRIPTION_ACTIVE, 0x8000, 11, 3, &body);
    assert_eq!(shared.ignored_trailing.load(Ordering::SeqCst), 0);
    // Ignored: a non-zero byte in the padding, zeros beyond it, and a field
    // a later minor appended.
    let mut dirty = with(&[0; 8]);
    dirty[47] = 1;
    deliver(m, KIND_SUBSCRIPTION_ACTIVE, 0, 12, 3, &dirty);
    deliver(m, KIND_SUBSCRIPTION_ACTIVE, 0, 13, 3, &with(&[0; 24]));
    // A 16-byte appended field, then the record's padding.
    let mut appended = with(&[0; 24]);
    appended[40..56].fill(0xAB);
    deliver(m, KIND_SUBSCRIPTION_ACTIVE, 0, 14, 3, &appended);
    assert_eq!(shared.ignored_trailing.load(Ordering::SeqCst), 3);
    // Still an error: a body cut short.
    deliver(m, KIND_SUBSCRIPTION_ACTIVE, 0, 15, 3, &body[..39]);

    let seen = shared.records.lock().unwrap().clone();
    assert_eq!(
        seen,
        [
            Seen::Unknown {
                kind: 0x7777,
                len: 0
            },
            Seen::Unknown {
                kind: 0x7777,
                len: 3
            },
            Seen::Unknown { kind: 14, len: 48 },
            active(10, 0),
            active(11, 0x8000),
            active(12, 0),
            active(13, 0),
            active(14, 0),
            Seen::Bad {
                kind: KIND_SUBSCRIPTION_ACTIVE,
                len: 39,
                error: WireError::Truncated,
            },
        ]
    );
    destroy(m);
}

#[test]
fn host_statuses_come_back_as_typed_errors() {
    let (raw, table) = raw_table();
    let shared = register("statuses");
    let m = create(table, "name=statuses\n");
    assert!(!m.is_null());
    let host = shared.host.lock().unwrap().clone().unwrap();
    assert_eq!(host.generation(), 8);
    assert_eq!(host.identity(), &[0xEE; 32]);
    assert_eq!(host.runner_abi_version(), MEV_ABI_VERSION);
    assert_eq!(host.feed_version(), FEED_VERSION_1_0);
    // Before destroy the handle uses the host's clock.
    assert_eq!(host.now_ns(), 777);

    for (status, expected) in [
        (0, Ok(())),
        (-1, Err(HostError::Dropped)),
        (-2, Err(HostError::Invalid)),
        (-3, Err(HostError::Closed)),
        (-9, Err(HostError::Other(-9))),
        (5, Err(HostError::Other(5))),
    ] {
        raw.status.store(status, Ordering::SeqCst);
        assert_eq!(host.inject_raw(&[0; 8]), expected, "inject {status}");
        assert_eq!(host.subscribe_raw(&[0; 24]), expected, "subscribe {status}");
        assert_eq!(host.query_raw(2, &[0; 16]), expected, "query {status}");
        assert_eq!(host.get_banks(1), expected, "get_banks {status}");
        assert_eq!(raw.last_kind.load(Ordering::SeqCst), 2);
        assert_eq!(host.get_accounts(1, None, &[[0; 32]]), expected);
        assert_eq!(raw.last_kind.load(Ordering::SeqCst), 1);
        assert_eq!(raw.last_len.load(Ordering::SeqCst), 72);
    }
    assert_eq!(raw.calls.load(Ordering::SeqCst), 30);
    // A status of -3 from the host does not close the handle by itself.
    assert!(!host.is_closed());

    raw.status.store(0, Ordering::SeqCst);
    destroy(m);
    // From here on the handle answers by itself.
    assert!(host.is_closed());
    assert_eq!(host.inject_raw(&[0; 8]), Err(HostError::Closed));
    assert_eq!(host.subscribe_raw(&[0; 24]), Err(HostError::Closed));
    assert_eq!(host.query_raw(2, &[0; 16]), Err(HostError::Closed));
    host.log(1, "late");
    assert_ne!(host.now_ns(), 777);
    assert_eq!(raw.calls.load(Ordering::SeqCst), 30);
}

#[test]
fn a_worker_thread_is_joined_and_handles_outlive_destroy() {
    let table = table();
    let shared = register("worker");
    let m = create(table.as_ptr(), "name=worker\nworker=1\n");
    assert!(!m.is_null());

    // The worker queries from its own thread while records arrive.
    let mut loss = [0u8; 48];
    Loss::synthesised(1, 4, LossCauseCode::Overrun, 0)
        .encode(&mut loss)
        .unwrap();
    while shared.worker_calls.load(Ordering::SeqCst) < 20 {
        deliver(m, KIND_LOSS, 0, 0, 4, &loss);
        thread::sleep(Duration::from_micros(100));
    }
    assert!(!shared.worker_exited.load(Ordering::SeqCst));
    let host = shared.host.lock().unwrap().clone().unwrap();
    let weak = shared.weak.lock().unwrap().clone().unwrap();
    assert!(!host.is_closed());

    // What a runner does: close the host, then destroy.
    table.close();
    destroy(m);
    // The module's thread is gone when `mev_destroy` returns.
    assert!(shared.worker_exited.load(Ordering::SeqCst));
    assert!(shared.dropped.load(Ordering::SeqCst));
    let backend = table.backend();
    let calls = backend.calls.load(Ordering::SeqCst);
    assert!(calls >= 20);
    let banks = backend.queries.lock().unwrap().clone();
    assert!(banks.iter().all(|(kind, _)| *kind == 2));
    let first = GetBanks::parse(&banks[0].1, Framing::Exact).unwrap();
    assert_eq!((first.query_id, first.generation), (1, 42));
    // An overrun has no count.
    assert_eq!(
        shared.records.lock().unwrap()[0],
        Seen::Loss {
            ring_id: 4,
            lost: None,
        }
    );

    // The strong handle the test kept is still valid, and closed.
    assert!(host.is_closed());
    assert_eq!(host.inject_raw(&[1]), Err(HostError::Closed));
    assert_eq!(host.get_banks(1), Err(HostError::Closed));
    assert_eq!(host.subscribe_raw(&[]), Err(HostError::Closed));
    host.log(1, "after destroy");
    let now = host.now_ns();
    assert!(now > 0 && host.now_ns() >= now);
    assert_eq!(host.generation(), 42);
    assert_eq!(host.identity(), &[0x1D; 32]);
    // The weak handle follows the strong ones.
    let upgraded = weak.upgrade().unwrap();
    assert!(upgraded.is_closed());
    assert_eq!(upgraded.query_raw(1, &[]), Err(HostError::Closed));
    drop(upgraded);
    drop(host);
    *shared.host.lock().unwrap() = None;
    assert!(weak.upgrade().is_none());
    // Nothing reached the host after destroy.
    thread::sleep(Duration::from_millis(5));
    assert_eq!(backend.calls.load(Ordering::SeqCst), calls);
}

#[test]
fn a_thread_that_outlives_destroy_holds_a_harmless_handle() {
    // Once against a host that closes itself and once against one that
    // does not: the handle's own gate is enough.
    for runner_closes in [true, false] {
        let table = table();
        let name = format!("stray-{runner_closes}");
        let shared = register(&name);
        let m = create(table.as_ptr(), &format!("name={name}\nstray=1\n"));
        assert!(!m.is_null());
        if runner_closes {
            table.close();
        }
        destroy(m);
        assert!(shared.dropped.load(Ordering::SeqCst));
        let calls = table.backend().calls.load(Ordering::SeqCst);

        // The thread is still alive and only now makes its calls.
        shared.release_stray.store(true, Ordering::SeqCst);
        let handle = shared.stray.lock().unwrap().take().unwrap();
        assert_eq!(
            handle.join().unwrap(),
            Stray {
                closed: true,
                inject: Err(HostError::Closed),
                subscribe: Err(HostError::Closed),
                query: Err(HostError::Closed),
                banks: Err(HostError::Closed),
                clock_runs: true,
                generation: 42,
            }
        );
        assert_eq!(table.backend().calls.load(Ordering::SeqCst), calls);
        assert!(table.backend().logs.lock().unwrap().is_empty());
        assert!(table.backend().injects.lock().unwrap().is_empty());
    }
}

#[test]
fn failures_in_create_and_drop_do_not_cross_the_boundary() {
    let table = table();

    for mode in ["fail", "panic"] {
        let name = format!("create-{mode}");
        let shared = register(&name);
        let m = create(table.as_ptr(), &format!("name={name}\ncreate={mode}\n"));
        assert!(m.is_null(), "{mode}");
        // Whatever the failed module kept is closed.
        let host = shared.host.lock().unwrap().clone().unwrap();
        assert!(host.is_closed());
        assert_eq!(host.inject_raw(&[1]), Err(HostError::Closed));
        assert!(!shared.dropped.load(Ordering::SeqCst));
    }

    let shared = register("drop-panic");
    let m = create(table.as_ptr(), "name=drop-panic\nworker=1\ndrop=panic\n");
    assert!(!m.is_null());
    while shared.worker_calls.load(Ordering::SeqCst) == 0 {
        thread::sleep(Duration::from_micros(100));
    }
    // Returns normally; the worker was joined before the panic.
    destroy(m);
    assert!(shared.dropped.load(Ordering::SeqCst));
    assert!(shared.worker_exited.load(Ordering::SeqCst));
    let host = shared.host.lock().unwrap().clone().unwrap();
    assert_eq!(host.get_banks(1), Err(HostError::Closed));
}

const ABORT_CHILD_ENV: &str = "MEV_API_ABI_ABORT_CHILD";

/// `mev_on_record` cannot report a failure and must not unwind into the
/// host, so a panicking module takes the process down. Runs the panicking
/// call in a re-executed copy of this test binary.
#[test]
fn a_panic_in_on_record_aborts_the_process() {
    if std::env::var_os(ABORT_CHILD_ENV).is_some() {
        // No core file for the intended abort.
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: a valid rlimit for this process.
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const none) };
        let table = table();
        register("abort");
        let m = create(table.as_ptr(), "name=abort\nrecord=panic\n");
        assert!(!m.is_null());
        deliver(m, KIND_LOSS, 0, 0, 0, &[]);
        // Not reached: a clean exit here fails the parent's check.
        std::process::exit(0);
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "a_panic_in_on_record_aborts_the_process",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ABORT_CHILD_ENV, "1")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.signal(),
        Some(libc::SIGABRT),
        "status {:?}, stderr: {stderr}",
        output.status
    );
    assert!(
        stderr.contains("probe: on_record failed on request"),
        "{stderr}"
    );
}
