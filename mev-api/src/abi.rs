//! The module ABI (design 7, 15.4, 15.6): the C types, the safe side a Rust
//! module is written against, and the pieces a runner can reuse to honour
//! the host half of the contract.
//!
//! The canonical declaration is `include/mev_module.h`; the `#[repr(C)]`
//! types here are asserted to have the same sizes and offsets.
//!
//! ```c
//! uint32_t mev_abi_version(void);
//! void*    mev_create(const MevHost* host, const uint8_t* cfg, size_t cfg_len);
//! void     mev_on_record(void* m, uint16_t kind, uint16_t flags, uint64_t seq,
//!                        uint32_t ring_id, const uint8_t* payload, size_t len);
//! void     mev_destroy(void* m);
//! /* optional */
//! MevModuleInfo mev_module_info(void);
//! ```
//!
//! # Versions
//!
//! A version is `(major << 16) | minor` ([`mev_version`]), written
//! `major.minor` ([`DottedVersion`]). A runner loads a module whose
//! `mev_abi_version()` has the runner's major and a minor not above the
//! runner's ([`abi_compatible`]), and checks that before it resolves any
//! other export. The table starts with the runner's `abi_version` and its
//! `size`; within a major fields are only appended, and [`Host::from_raw`]
//! checks both words before it copies the part of the table this crate
//! knows, and reads nothing beyond it.
//!
//! One module instance sees exactly one session: `generation`, `identity`
//! and `feed_version` are constant for its life (a guarantee of ABI major
//! 1). Feed rule for every module: ignore a kind you do not know, ignore
//! flag bits you do not know, treat payload bytes beyond the layout you know
//! as absent and never assume a record's size.
//!
//! `mev_module_info` is optional; [`crate::declare_mev_module_info!`]
//! exports it.
//!
//! # Writing a module
//!
//! Implement [`MevModule`] and invoke [`crate::declare_mev_module!`] once in a
//! `cdylib` crate. The module gets a [`Host`], a cheap, clonable, `Send +
//! Sync` handle that stays memory-safe for as long as any clone or thread
//! holds it, also after `mev_destroy`.
//!
//! # The contract between runner and module
//!
//! What the host (runner) guarantees, and the exported functions rely on:
//!
//! - **Lifetime.** The `MevHost` table, its callbacks and `ctx` are valid for
//!   the life of the process, and the module library is never unloaded
//!   (`dlclose` is never called). [`Host`] copies the table at `mev_create`
//!   and keeps no pointer to it, only `ctx` and the function pointers.
//! - **Threads.** `inject` and `query` may be called from any thread,
//!   concurrently; the runner serialises its ring writers. `now_ns` may be
//!   called from any thread. [`Host`] itself serialises `subscribe` and
//!   `log`, so the host sees at most one of those calls at a time, from
//!   whichever module thread makes it.
//! - **Pointers.** Every `(pointer, length)` pair passed in either direction
//!   is either length 0 (the pointer is then ignored and may be NULL) or a
//!   non-null pointer to `length` readable, initialised bytes that stay
//!   valid and unmodified for the duration of the call. `length` never
//!   exceeds `isize::MAX`. `uint8_t` has alignment 1, so there is no
//!   alignment requirement on byte pointers; `host` must be aligned for
//!   `MevHost`. The glue rejects what it can detect (NULL with a non-zero
//!   length, a length above `isize::MAX`, a NULL or misaligned `host`, a NULL
//!   callback) and cannot detect a dangling pointer or a wrong length.
//! - **Calls.** `mev_on_record` is called from one thread at a time (the
//!   feed thread) and never concurrently with `mev_destroy` or with itself;
//!   `m` is a pointer that `mev_create` of the same library returned and
//!   that has not been destroyed. `mev_destroy` is called at most once per
//!   instance. `payload` is valid during the call only; the glue lends it
//!   to the module for exactly that long. It is never a pointer into
//!   shared memory: the runner passes the ring consumer's private copy of
//!   the record (or a private buffer holding a record it synthesised, such
//!   as `LOSS`), which no peer can write and which stays in place and
//!   unchanged for the whole callback, also when the session is replaced
//!   or a ring is cut over meanwhile (design 3.2).
//! - **Once the host has closed**, so at the latest once `mev_destroy` has
//!   been entered, the host's `inject`, `subscribe` and `query` return -3,
//!   `log` does nothing and `now_ns` keeps returning the monotonic clock;
//!   none of them touches shared memory. The host therefore closes *before*
//!   it enters `mev_destroy`: it refuses new calls and waits for the ones
//!   already inside a callback. [`HostTable::close`] does exactly this for
//!   a runner. Independently, [`Host`] makes no new call to the host once
//!   the instance it belongs to is destroyed.
//! - **Shutdown.** When its session is replaced, the runner exits with
//!   code 2. An orderly shutdown ends the `mev_on_record` calls, closes the
//!   host and calls `mev_destroy`. One supervisor timer of about two
//!   seconds covers the outstanding `mev_on_record` call, the admitted host
//!   calls and `mev_destroy`. If a stop is pending during `mev_create`, the
//!   timer may already be running then. If it expires before `mev_destroy`
//!   is entered, the process exits without calling `mev_destroy`. If it
//!   expires while `mev_destroy` runs, the process exits before
//!   `mev_destroy` returns. Return promptly from `mev_create`,
//!   `mev_on_record` and `mev_destroy`. Do not rely on any particular time
//!   allowance. A module that needs durable state must persist it on its
//!   own threads during operation.
//! - **Failed creation.** When `mev_create` returns NULL, the runner skips
//!   `mev_destroy`. It normally exits with code 4. If a stop was already
//!   requested during creation, for example by SIGTERM or detach, that stop
//!   determines the exit code.
//!
//! What the module guarantees: it stops and joins its own threads before
//! `mev_destroy` returns (in Rust: in `Drop`), and it does not unwind into
//! the host. The glue enforces the second point: a panic in
//! [`MevModule::create`] makes `mev_create` return NULL, a panic in
//! [`MevModule::on_record`] aborts the process (the module's state can no
//! longer be trusted and `mev_on_record` cannot report a failure), and a
//! panic while the module is dropped in `mev_destroy` is contained.
//!
//! Return values of `inject`, `subscribe` and `query`: 0 accepted, -1
//! dropped (ring full; `inject` and `query` only), -2 invalid argument, -3
//! closed. -1 always means a known refusal before anything was published. A
//! runner backend that panics inside one of these callbacks, or inside
//! `log`, is a terminal runner fault: the process aborts, as it does for a
//! panic in `mev_on_record`, and no status is returned ([`HostTable`]).
//!
//! # Subscriptions
//!
//! A subscription replaces the whole filter. 0 from `subscribe` means
//! accepted, not applied: an accepted subscription is applied unless a newer
//! one is accepted first or the session ends. The runner keeps at most one
//! that it has not sent yet, a newer one takes its place, and it sends at
//! most one per 100 ms. So a module waits for the `SUBSCRIPTION_ACTIVE`
//! record with its newest `sub_version` and must not expect one for each
//! version. `subscribe` does not return -1. -2 changes nothing: what was
//! accepted before stays accepted. Of two calls at the same time either may
//! count as the newer one.
//!
//! # What stays with the runner
//!
//! No session, ring or socket is touched here. The runner assigns the ring
//! `seq`, checks that inject `request_id`s are strictly increasing under its
//! inject lock ([`InjectOrder`] is that check) and wraps the subscription
//! body into the socket frame
//! ([`crate::control::encode_subscribe_frame_from_body`]). It calls
//! [`HostTable::close`], which returns when no callback is inside the
//! backend any more, and only then enters `mev_destroy` or unmaps anything.

use {
    crate::wire::{
        ChangedScope, FeedItem, FeedRecord, GateDecision, GateDecisionKind, GetAccounts, GetBanks,
        GetChangedAccounts, InjectRequest, KIND_GET_ACCOUNTS, KIND_GET_BANKS,
        KIND_GET_CHANGED_ACCOUNTS, MAX_GET_CHANGED_ACCOUNTS_BYTES, MAX_SUBSCRIBE_ACCOUNTS,
        MAX_SUBSCRIBE_OWNER_PROGRAMS, Pad, SubscribeHeader, WireError, encode_get_accounts,
        encode_get_changed_accounts, encode_inject_request, encode_subscribe,
    },
    core::{
        ffi::c_void,
        mem::{align_of, offset_of, size_of},
        sync::atomic::{AtomicBool, AtomicU64, Ordering},
    },
    std::{
        panic::{AssertUnwindSafe, catch_unwind},
        sync::{Arc, Condvar, Mutex, PoisonError, Weak},
    },
};

/// `major.minor` packed as the ABI and the feed carry it: major in the high,
/// minor in the low 16 bits (`MEV_VERSION` of the header).
pub const fn mev_version(major: u16, minor: u16) -> u32 {
    (major as u32).wrapping_shl(16) | minor as u32
}

/// The major of a packed version.
pub const fn version_major(version: u32) -> u16 {
    version.wrapping_shr(16) as u16
}

/// The minor of a packed version.
pub const fn version_minor(version: u32) -> u16 {
    (version & 0xFFFF) as u16
}

/// A packed version that displays as `major.minor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DottedVersion(pub u32);

impl core::fmt::Display for DottedVersion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}", version_major(self.0), version_minor(self.0))
    }
}

/// ABI major of this crate's header.
pub const MEV_ABI_MAJOR: u16 = 1;
/// ABI minor of this crate's header.
pub const MEV_ABI_MINOR: u16 = 2;
/// Value of `mev_abi_version()` and of `MevHost::abi_version`: ABI 1.2.
pub const MEV_ABI_VERSION: u32 = mev_version(MEV_ABI_MAJOR, MEV_ABI_MINOR);
/// ABI 1.0 (`0x0001_0000`).
pub const MEV_ABI_VERSION_1_0: u32 = mev_version(1, 0);
/// ABI 1.1 (`0x0001_0001`).
pub const MEV_ABI_VERSION_1_1: u32 = mev_version(1, 1);
/// `MevHost::capabilities` bit 0 (ABI >= 1.1): the validator of this session
/// has `--mev-inject` enabled (`Welcome.capabilities` bit `WELCOME_CAP_INJECT`).
pub const MEV_HOST_CAP_INJECT: u64 = 1 << 0;
/// `MevHost::capabilities` bit 1 (ABI >= 1.2): the validator of this session
/// supports bounded market-gate signaling (`MevHost::gate_decision` /
/// `Welcome.capabilities` bit `WELCOME_CAP_GATE`).
pub const MEV_HOST_CAP_GATE: u64 = 1 << 1;

/// Feed format 1.0. Its own constant: the feed and the module ABI are
/// versioned independently. The runner sets the feed version from the
/// Welcome of its session (`Welcome::feed_version`, design 28.7), not from
/// the module's header, so a module may see a newer feed minor.
pub const FEED_VERSION_1_0: u32 = mev_version(1, 0);

/// The feed this crate's validator side writes and states in its Welcome.
pub const FEED_VERSION: u32 = FEED_VERSION_1_0;

/// Whether a runner of ABI `runner` may load a module built for ABI
/// `module`: the same major, and the module's minor not above the
/// runner's. The module side asks the same question of the table it is
/// given ([`Host::from_raw`]).
pub const fn abi_compatible(runner: u32, module: u32) -> bool {
    version_major(runner) == version_major(module) && version_minor(module) <= version_minor(runner)
}

/// Accepted.
pub const MEV_OK: i32 = 0;
/// Dropped: the ring is full. From `inject` and `query` only.
pub const MEV_DROPPED: i32 = -1;
/// Invalid argument.
pub const MEV_INVALID: i32 = -2;
/// Closed: the host does not take this call. A host may keep a callback
/// closed from the start; every one is closed once `mev_destroy` has been
/// entered.
pub const MEV_CLOSED: i32 = -3;
/// Not available: from `inject` and `query`, for a request that is valid
/// but that the validator of this session does not serve (`inject` without
/// `--mev-inject` or below protocol 1.5; `query` for a kind that came with a
/// later protocol minor than the session's negotiated minor). Nothing was
/// sent.
pub const MEV_UNAVAILABLE: i32 = -4;

/// `int32_t (*inject)(void* ctx, const uint8_t* req, size_t len)`.
pub type InjectFn = unsafe extern "C" fn(ctx: *mut c_void, req: *const u8, len: usize) -> i32;
/// `int32_t (*subscribe)(void* ctx, const uint8_t* sub, size_t len)`.
pub type SubscribeFn = unsafe extern "C" fn(ctx: *mut c_void, sub: *const u8, len: usize) -> i32;
/// `int32_t (*query)(void* ctx, uint16_t kind, const uint8_t* req, size_t len)`.
pub type QueryFn =
    unsafe extern "C" fn(ctx: *mut c_void, kind: u16, req: *const u8, len: usize) -> i32;
/// `void (*log)(void* ctx, uint32_t level, const uint8_t* msg, size_t len)`.
pub type LogFn = unsafe extern "C" fn(ctx: *mut c_void, level: u32, msg: *const u8, len: usize);
/// `uint64_t (*now_ns)(void* ctx)`.
pub type NowNsFn = unsafe extern "C" fn(ctx: *mut c_void) -> u64;
/// `int32_t (*gate_decision)(void* ctx, const uint8_t* req, size_t len)`.
pub type GateDecisionFn = unsafe extern "C" fn(ctx: *mut c_void, req: *const u8, len: usize) -> i32;

/// The host table of the C ABI. A callback is `None` exactly when the C
/// field is NULL, which the contract forbids and [`Host::from_raw`] rejects.
///
/// Within ABI major 1 fields are only appended: a runner of a later minor
/// fills a longer table and says so in `size`; this type is the part of it
/// this crate's minor knows.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MevHost {
    /// The runner's [`MEV_ABI_VERSION`].
    pub abi_version: u32,
    /// Bytes of the table the runner filled: its `size_of::<MevHost>()`.
    pub size: u32,
    /// The feed version the instance receives; constant for its life.
    pub feed_version: u32,
    /// The validator's shred version as the session's Welcome stated it
    /// (control protocol 1.3); 0 if the validator did not state it.
    /// Constant for the life of the instance. This word was reserved and
    /// 0 before anything of ABI 1.0 was released.
    pub shred_version: u32,
    pub ctx: *mut c_void,
    /// Any thread; non-blocking. Takes the 6.1 payload without a record
    /// header.
    pub inject: Option<InjectFn>,
    /// Cold path. Takes the 5.5 header and keys without the socket
    /// envelope. Accepted is not applied, and it does not return
    /// [`MEV_DROPPED`]: see "Subscriptions" in the module docs.
    pub subscribe: Option<SubscribeFn>,
    /// Any thread; the reply arrives through `mev_on_record`. `kind` is the
    /// kind on the query-request ring: 1 `GetAccounts`, 2 `GetBanks`,
    /// 3 `GetChangedAccounts`. [`MEV_UNAVAILABLE`] for a valid request that
    /// the validator of this session does not serve.
    pub query: Option<QueryFn>,
    pub log: Option<LogFn>,
    pub now_ns: Option<NowNsFn>,
    /// Constant for the life of the instance.
    pub generation: u64,
    pub identity: [u8; 32],
    /// Session capability flags, from ABI 1.1 (`size >= 112`); bit 0 is
    /// [`MEV_HOST_CAP_INJECT`], bit 1 (ABI 1.2) is [`MEV_HOST_CAP_GATE`],
    /// bits `2..63` are reserved and 0. Constant for the life of the instance.
    pub capabilities: u64,
    /// Optional non-blocking callback for bounded market-gate signaling,
    /// appended in ABI 1.2 (`size >= 120`). Takes an 88-byte encoded
    /// [`GateDecision`] body without a record header. May be `None` on hosts
    /// predating ABI 1.2 or hosts that do not expose it.
    pub gate_decision: Option<GateDecisionFn>,
}

/// `sizeof(MevHost)` in ABI 1.0 (before `capabilities` was appended at offset
/// 104 in ABI 1.1).
pub const MEV_HOST_V1_0_SIZE: u32 = 104;
/// `sizeof(MevHost)` in ABI 1.1 (before `gate_decision` was appended at offset
/// 112 in ABI 1.2).
pub const MEV_HOST_V1_1_SIZE: u32 = 112;

/// `sizeof(MevHost)` of this crate's header, as the table's `size` carries
/// it.
#[allow(clippy::cast_possible_truncation)]
pub const MEV_HOST_SIZE: u32 = size_of::<MevHost>() as u32;

const _: () = {
    assert!(size_of::<MevHost>() == 120);
    assert!(MEV_HOST_V1_0_SIZE == 104);
    assert!(MEV_HOST_V1_1_SIZE == 112);
    assert!(MEV_HOST_SIZE == 120);
    assert!(align_of::<MevHost>() == 8);
    assert!(offset_of!(MevHost, abi_version) == 0);
    assert!(offset_of!(MevHost, size) == 4);
    assert!(offset_of!(MevHost, feed_version) == 8);
    assert!(offset_of!(MevHost, shred_version) == 12);
    assert!(offset_of!(MevHost, ctx) == 16);
    assert!(offset_of!(MevHost, inject) == 24);
    assert!(offset_of!(MevHost, subscribe) == 32);
    assert!(offset_of!(MevHost, query) == 40);
    assert!(offset_of!(MevHost, log) == 48);
    assert!(offset_of!(MevHost, now_ns) == 56);
    assert!(offset_of!(MevHost, generation) == 64);
    assert!(offset_of!(MevHost, identity) == 72);
    assert!(offset_of!(MevHost, capabilities) == 104);
    assert!(offset_of!(MevHost, gate_decision) == 112);
    // A nullable C function pointer and a C data pointer.
    assert!(size_of::<Option<InjectFn>>() == 8);
    assert!(size_of::<Option<QueryFn>>() == 8);
    assert!(size_of::<Option<GateDecisionFn>>() == 8);
    assert!(size_of::<*mut c_void>() == 8);
    assert!(MEV_ABI_VERSION == 0x1_0002);
    assert!(MEV_ABI_VERSION_1_0 == 0x1_0000);
    assert!(MEV_ABI_VERSION_1_1 == 0x1_0001);
    assert!(MEV_HOST_CAP_INJECT == 1);
    assert!(MEV_HOST_CAP_GATE == 2);
    assert!(FEED_VERSION_1_0 == 0x1_0000);
};

/// What the optional `mev_module_info` returns: the module's name and
/// version as two `(pointer, length)` views of bytes the module owns and
/// never changes for the life of the process. A view of length 0 may have a
/// NULL pointer.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MevModuleInfo {
    pub name: *const u8,
    pub name_len: usize,
    pub version: *const u8,
    pub version_len: usize,
}

/// `MevModuleInfo (*)(void)`: the type of `mev_module_info`.
pub type ModuleInfoFn = unsafe extern "C" fn() -> MevModuleInfo;

const _: () = {
    assert!(size_of::<MevModuleInfo>() == 32);
    assert!(align_of::<MevModuleInfo>() == 8);
    assert!(offset_of!(MevModuleInfo, name) == 0);
    assert!(offset_of!(MevModuleInfo, name_len) == 8);
    assert!(offset_of!(MevModuleInfo, version) == 16);
    assert!(offset_of!(MevModuleInfo, version_len) == 24);
};

impl MevModuleInfo {
    /// Views of two `'static` strings, as `mev_module_info` returns them.
    pub const fn from_static(name: &'static str, version: &'static str) -> Self {
        Self {
            name: name.as_ptr(),
            name_len: name.len(),
            version: version.as_ptr(),
            version_len: version.len(),
        }
    }
}

/// Largest encoded inject request: the fixed part and four transactions of
/// 1232 bytes, each with its 8-byte header.
const MAX_INJECT_BODY_BYTES: usize = 5080;
/// Largest encoded `GetAccounts`: the header and 100 keys.
const MAX_GET_ACCOUNTS_BYTES: usize = 3240;

#[allow(clippy::arithmetic_side_effects)]
const _: () = {
    assert!(MAX_INJECT_BODY_BYTES == InjectRequest::SIZE + 4 * (8 + 1232));
    assert!(MAX_GET_ACCOUNTS_BYTES == GetAccounts::SIZE + 100 * 32);
};

/// `CLOCK_MONOTONIC` in nanoseconds: the clock `now_ns` returns.
pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec; CLOCK_MONOTONIC always
    // exists.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) };
    if rc != 0 {
        return 0;
    }
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(ts.tv_nsec).unwrap_or(0);
    secs.saturating_mul(1_000_000_000).saturating_add(nanos)
}

/// [`monotonic_ns`], read before any later load of this thread is made.
///
/// The clock read by itself is no barrier for the loads that follow it in
/// the program: the processor may make them before it samples the counter.
/// A caller that says "what I loaded was true at this time or later" needs
/// the barrier. It is an instruction that waits for the clock read and
/// holds back what follows: a data fence alone orders loads and stores,
/// and the read of the counter is neither.
///
/// The aarch64 path was not run on such a processor.
pub fn monotonic_ns_before_loads() -> u64 {
    let now_ns = monotonic_ns();
    // SAFETY: `lfence` is an instruction of SSE2, which every x86_64
    // processor has; it touches no memory.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::x86_64::_mm_lfence();
    }
    // SAFETY: `isb` is an instruction of every aarch64 processor; it
    // touches no memory and no register.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("isb", options(nostack, preserves_flags));
    }
    // For the compiler. On another architecture nothing more is known to
    // order the clock read before the loads.
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    now_ns
}

/// Borrows the bytes of a `(pointer, length)` pair of the ABI. `None` for a
/// pair the contract forbids and that can be detected: NULL with a non-zero
/// length, or a length above `isize::MAX`. With length 0 the pointer is not
/// looked at.
///
/// # Safety
///
/// If `len` is not 0 and `ptr` is not NULL, `ptr` must point to `len`
/// initialised bytes within one allocation that are neither written nor
/// freed during `'a`.
pub unsafe fn raw_bytes<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() || isize::try_from(len).is_err() {
        return None;
    }
    // SAFETY: non-null, `len` within `isize::MAX`, and readable for `len`
    // bytes for `'a` by the caller's contract; `u8` has alignment 1.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// Why a host call did not go through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostError {
    /// -1: the ring is full; the request was not taken. Not from a
    /// subscription.
    Dropped,
    /// -2: the host refused the argument.
    Invalid,
    /// -3: the host does not take this call: it keeps the callback closed
    /// (possibly from the start) or has closed, or this handle's instance
    /// is being or has been destroyed.
    Closed,
    /// -4: the request is valid, but the validator of this session does
    /// not serve its kind. Nothing was sent.
    Unavailable,
    /// The request could not be encoded; the host was not called.
    Encode(WireError),
    /// A status the ABI does not define.
    Other(i32),
}

impl HostError {
    /// The ABI status this error stands for, if it came from the host.
    pub fn status(&self) -> Option<i32> {
        match self {
            Self::Dropped => Some(MEV_DROPPED),
            Self::Invalid => Some(MEV_INVALID),
            Self::Closed => Some(MEV_CLOSED),
            Self::Unavailable => Some(MEV_UNAVAILABLE),
            Self::Encode(_) => None,
            Self::Other(code) => Some(*code),
        }
    }
}

impl From<WireError> for HostError {
    fn from(error: WireError) -> Self {
        Self::Encode(error)
    }
}

/// Maps a status returned by `inject`, `subscribe` or `query`.
pub fn status_to_result(status: i32) -> Result<(), HostError> {
    match status {
        MEV_OK => Ok(()),
        MEV_DROPPED => Err(HostError::Dropped),
        MEV_INVALID => Err(HostError::Invalid),
        MEV_CLOSED => Err(HostError::Closed),
        MEV_UNAVAILABLE => Err(HostError::Unavailable),
        other => Err(HostError::Other(other)),
    }
}

/// The host's `ctx`, opaque to the module.
struct Ctx(*mut c_void);

// SAFETY: the module never dereferences `ctx`; it only hands it back to the
// host's callbacks. The ABI contract (module docs, design 7 and 15.6) makes
// `ctx` valid for the life of the process and lets the callbacks be called
// from any module thread, so moving and sharing the pointer value between
// threads adds nothing the host has not agreed to.
unsafe impl Send for Ctx {}
// SAFETY: as above; `Ctx` has no interior state of its own.
unsafe impl Sync for Ctx {}

struct HostInner {
    ctx: Ctx,
    inject: InjectFn,
    subscribe: SubscribeFn,
    query: QueryFn,
    log: LogFn,
    now_ns: NowNsFn,
    gate_decision: Option<GateDecisionFn>,
    runner_abi_version: u32,
    feed_version: u32,
    shred_version: u32,
    generation: u64,
    identity: [u8; 32],
    capabilities: u64,
    /// Set when `mev_destroy` is entered (or `mev_create` fails). After
    /// that no callback of the host is called through this handle.
    closed: AtomicBool,
    /// Serialises the cold-path callbacks `subscribe` and `log`.
    cold: Mutex<()>,
}

/// The module's handle to the host. Clones share one state; any clone may
/// be moved to and used from any thread.
///
/// The handle owns a copy of the host table, so it is valid memory for as
/// long as it exists. Once the instance it was created for is destroyed,
/// [`Host::inject`], [`Host::subscribe`] and the queries return
/// [`HostError::Closed`], [`Host::log`] does nothing and [`Host::now_ns`]
/// reads the monotonic clock directly; the host is not called any more.
#[derive(Clone)]
pub struct Host(Arc<HostInner>);

/// A [`Host`] that does not keep the shared state alive.
#[derive(Clone)]
pub struct WeakHost(Weak<HostInner>);

impl WeakHost {
    /// The handle, if any [`Host`] clone still exists.
    pub fn upgrade(&self) -> Option<Host> {
        self.0.upgrade().map(Host)
    }
}

impl core::fmt::Debug for Host {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Host")
            .field(
                "runner_abi",
                &format_args!("{}", DottedVersion(self.0.runner_abi_version)),
            )
            .field(
                "feed",
                &format_args!("{}", DottedVersion(self.0.feed_version)),
            )
            .field("generation", &self.0.generation)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for WeakHost {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WeakHost").finish_non_exhaustive()
    }
}

impl Host {
    /// Copies the host table. `None` if `host` is NULL or misaligned, the
    /// runner's `abi_version` does not have major [`MEV_ABI_MAJOR`], its
    /// `size` is below [`MEV_HOST_V1_0_SIZE`] (`104`), or a callback is NULL.
    ///
    /// Only the two leading words are read before those checks; then only the
    /// prefix present in `size` (`104` bytes for an ABI 1.0 table with
    /// `104 <= size < 112`, or `112` bytes when `size >= 112`) is copied,
    /// never a byte beyond `min(size, size_of::<MevHost>())`. When
    /// `size < 112`, [`Self::capabilities`] is `0` and
    /// [`Self::inject_enabled`] is `false`.
    ///
    /// # Safety
    ///
    /// If `host` is not NULL, it must point to at least eight initialised,
    /// readable bytes, `abi_version` then `size`. If those words pass the
    /// checks above, `host` must point to at least `size` initialised,
    /// readable bytes laid out as `MevHost` (104 bytes for ABI 1.0, 112 bytes
    /// for ABI 1.1+). None of those bytes may be written during this call.
    /// The table's `ctx` and callbacks must obey the contract in the [module
    /// docs](self): valid for the life of the process, callable from any
    /// thread, and correct for every `(pointer, length)` pair this handle
    /// passes, which is always a non-null pointer to that many readable
    /// bytes.
    pub unsafe fn from_raw(host: *const MevHost) -> Option<Self> {
        if host.is_null() || !host.is_aligned() {
            return None;
        }
        // SAFETY: non-null and aligned, and the eight leading bytes are
        // readable by the caller's contract. They are read through raw
        // field pointers, without a reference to the whole table and
        // without reading anything else.
        let (abi_version, size) = unsafe {
            (
                (&raw const (*host).abi_version).read(),
                (&raw const (*host).size).read(),
            )
        };
        if !abi_compatible(abi_version, MEV_ABI_VERSION_1_0) || size < MEV_HOST_V1_0_SIZE {
            return None;
        }
        let table = if size >= MEV_HOST_SIZE {
            // SAFETY: `size >= size_of::<MevHost>()` (120), so all 120 bytes
            // are readable and initialised. Nothing beyond 120 is read.
            unsafe { host.read() }
        } else {
            // SAFETY: `104 <= size < 120` (ABI 1.0: 104 bytes; ABI 1.1: 112
            // bytes). Zeroing sets absent trailing fields (`capabilities` when
            // `size < 112`, `gate_decision` whenever `size < 120`) to zero/None
            // without reading a single byte past the caller's allocation.
            let copy_len = if size >= MEV_HOST_V1_1_SIZE {
                MEV_HOST_V1_1_SIZE as usize
            } else {
                MEV_HOST_V1_0_SIZE as usize
            };
            let mut raw = core::mem::MaybeUninit::<MevHost>::zeroed();
            unsafe {
                core::ptr::copy_nonoverlapping(
                    host.cast::<u8>(),
                    raw.as_mut_ptr().cast::<u8>(),
                    copy_len,
                );
                raw.assume_init()
            }
        };
        Some(Self(Arc::new(HostInner {
            ctx: Ctx(table.ctx),
            inject: table.inject?,
            subscribe: table.subscribe?,
            query: table.query?,
            log: table.log?,
            now_ns: table.now_ns?,
            gate_decision: table.gate_decision,
            runner_abi_version: table.abi_version,
            feed_version: table.feed_version,
            shred_version: table.shred_version,
            generation: table.generation,
            identity: table.identity,
            capabilities: table.capabilities,
            closed: AtomicBool::new(false),
            cold: Mutex::new(()),
        })))
    }

    fn open(&self) -> Result<(), HostError> {
        if self.is_closed() {
            Err(HostError::Closed)
        } else {
            Ok(())
        }
    }

    /// Whether the instance this handle belongs to has been destroyed.
    pub fn is_closed(&self) -> bool {
        self.0.closed.load(Ordering::SeqCst)
    }

    /// Stops this handle and all its clones from starting calls to the
    /// host. The glue does this when `mev_destroy` is entered; a module may
    /// do it earlier.
    ///
    /// This is a gate for new calls only and does not wait. A call that
    /// another thread already has in progress inside a host callback is
    /// not interrupted; it finishes, or is refused, under the host's own
    /// rules. Nothing is lost by that: the host has closed and drained
    /// before `mev_destroy` was entered ([`HostTable::close`]), so such a
    /// call can only be one the host refuses, and the module joins the
    /// thread that makes it before `mev_destroy` returns.
    pub fn close(&self) {
        self.0.closed.store(true, Ordering::SeqCst);
    }

    /// A handle that does not keep the shared state alive.
    pub fn downgrade(&self) -> WeakHost {
        WeakHost(Arc::downgrade(&self.0))
    }

    /// The session generation the host was created for. Constant for the
    /// life of the instance: one instance sees one session.
    pub fn generation(&self) -> u64 {
        self.0.generation
    }

    /// The runner's ABI version (`MevHost::abi_version`): same major as
    /// [`MEV_ABI_VERSION`], minor not below it.
    pub fn runner_abi_version(&self) -> u32 {
        self.0.runner_abi_version
    }

    /// The version of the feed this instance receives
    /// (`MevHost::feed_version`), for example [`FEED_VERSION_1_0`].
    /// Constant for the life of the instance.
    pub fn feed_version(&self) -> u32 {
        self.0.feed_version
    }

    /// The validator identity.
    pub fn identity(&self) -> &[u8; 32] {
        &self.0.identity
    }

    /// The validator's shred version (`MevHost::shred_version`), which
    /// names the cluster and its hard forks. `None` if the validator of
    /// this session did not state it (a validator before control protocol
    /// 1.3): the module then does not know which ledger it is fed from.
    /// Constant for the life of the instance.
    pub fn shred_version(&self) -> Option<u32> {
        (self.0.shred_version != 0).then_some(self.0.shred_version)
    }

    /// The session capability flags (`MevHost::capabilities`, ABI >= 1.1), or
    /// `0` if the runner's table predates ABI 1.1 (`size < 112`). Constant for
    /// the life of the instance.
    pub fn capabilities(&self) -> u64 {
        self.0.capabilities
    }

    /// Whether the validator of this session serves `inject`
    /// ([`MEV_HOST_CAP_INJECT`] in [`Self::capabilities`]); `false` when
    /// `--mev-inject` is off, the session runs below control protocol 1.5, or
    /// the runner's table predates ABI 1.1 (`size < 112`).
    pub fn inject_enabled(&self) -> bool {
        self.0.capabilities & MEV_HOST_CAP_INJECT != 0
    }

    /// Whether the validator and runner of this session support bounded
    /// market-gate signaling ([`MEV_HOST_CAP_GATE`] in [`Self::capabilities`]
    /// and a non-NULL `gate_decision` callback from an ABI >= 1.2 table).
    pub fn gate_enabled(&self) -> bool {
        self.0.capabilities & MEV_HOST_CAP_GATE != 0 && self.0.gate_decision.is_some()
    }

    /// Sends an encoded [`GateDecision`] body (88 bytes, without a record
    /// header). Returns [`HostError::Unavailable`] when the runner predates
    /// ABI 1.2 (`size < 120`), omits `gate_decision`, or the session does not
    /// advertise [`MEV_HOST_CAP_GATE`]. Any thread; does not block.
    pub fn gate_decision_raw(&self, decision: &[u8]) -> Result<(), HostError> {
        self.open()?;
        let Some(gate_decision) = self.0.gate_decision else {
            return Err(HostError::Unavailable);
        };
        // SAFETY: the callback and `ctx` are valid for the life of the
        // process and callable from any thread (contract of `from_raw`);
        // the pointer is non-null and readable for `len` bytes during the
        // call.
        let status = unsafe { gate_decision(self.0.ctx.0, decision.as_ptr(), decision.len()) };
        status_to_result(status)
    }

    /// Encodes and sends a [`GateDecision`] for `(slot, trigger_signature)` on
    /// this host's session generation. Any thread; does not block or allocate.
    pub fn gate_decision(
        &self,
        slot: u64,
        trigger_signature: [u8; 64],
        decision: GateDecisionKind,
    ) -> Result<(), HostError> {
        self.open()?;
        let body = GateDecision::new(self.0.generation, slot, trigger_signature, decision);
        let mut buf = [0u8; GateDecision::SIZE];
        let len = body.encode(&mut buf)?;
        self.gate_decision_raw(buf.get(..len).ok_or(WireError::Length)?)
    }

    /// Sends an encoded inject request (the 6.1 payload, without a record
    /// header). Any thread; does not block.
    pub fn inject_raw(&self, request: &[u8]) -> Result<(), HostError> {
        self.open()?;
        // SAFETY: the callback and `ctx` are valid for the life of the
        // process and callable from any thread (contract of `from_raw`);
        // the pointer is non-null and readable for `len` bytes during the
        // call.
        let status = unsafe { (self.0.inject)(self.0.ctx.0, request.as_ptr(), request.len()) };
        status_to_result(status)
    }

    /// Encodes and sends an inject request with `txs` (1 to 4 wire
    /// transactions of at most 1232 bytes). `generation` is set to this
    /// host's generation and `num_txs` to the number of transactions; the
    /// module chooses `request_id`, strictly increasing. Any thread; does
    /// not block or allocate.
    pub fn inject(&self, request: &InjectRequest, txs: &[&[u8]]) -> Result<(), HostError> {
        self.open()?;
        let mut fixed = *request;
        fixed.generation = self.0.generation;
        let mut buf = [0u8; MAX_INJECT_BODY_BYTES];
        let len = encode_inject_request(&mut buf, &fixed, txs)?;
        self.inject_raw(buf.get(..len).ok_or(WireError::Length)?)
    }

    /// Sends an encoded subscription body (the 5.5 header and keys, without
    /// the socket envelope). `Ok` means accepted, as for
    /// [`Self::subscribe`]. Cold path.
    pub fn subscribe_raw(&self, body: &[u8]) -> Result<(), HostError> {
        self.open()?;
        let _serialised = self.0.cold.lock().unwrap_or_else(PoisonError::into_inner);
        self.open()?;
        // SAFETY: as in `inject_raw`.
        let status = unsafe { (self.0.subscribe)(self.0.ctx.0, body.as_ptr(), body.len()) };
        status_to_result(status)
    }

    /// Encodes and sends a subscription: at most 256 owner programs and
    /// 65,536 accounts. The two counts of `header` are taken from the
    /// slices. A new `sub_version` requests a fresh activation barrier.
    /// `Ok` means accepted: the subscription is applied unless a newer one
    /// is accepted first or the session ends. Wait for `SUBSCRIPTION_ACTIVE`
    /// with the newest `sub_version`; there may be none for an older one.
    /// Cold path; allocates the body.
    pub fn subscribe(
        &self,
        header: &SubscribeHeader,
        owner_programs: &[[u8; 32]],
        accounts: &[[u8; 32]],
    ) -> Result<(), HostError> {
        self.open()?;
        // Bounds first: the allocation below is then at most about 2 MiB.
        let within = |len: usize, max: u32| u32::try_from(len).is_ok_and(|len| len <= max);
        if !within(owner_programs.len(), MAX_SUBSCRIBE_OWNER_PROGRAMS)
            || !within(accounts.len(), MAX_SUBSCRIBE_ACCOUNTS)
        {
            return Err(HostError::Encode(WireError::Count));
        }
        let len = owner_programs
            .len()
            .checked_add(accounts.len())
            .and_then(|keys| keys.checked_mul(32))
            .and_then(|keys| keys.checked_add(SubscribeHeader::SIZE))
            .ok_or(WireError::Count)?;
        let mut body = vec![0u8; len];
        let written = encode_subscribe(&mut body, header, owner_programs, accounts)?;
        self.subscribe_raw(body.get(..written).ok_or(WireError::Length)?)
    }

    /// Sends an encoded query request of `kind` on the query-request ring
    /// (1 `GetAccounts`, 2 `GetBanks`, 3 `GetChangedAccounts`). Any thread;
    /// does not block.
    pub fn query_raw(&self, kind: u16, request: &[u8]) -> Result<(), HostError> {
        self.open()?;
        // SAFETY: as in `inject_raw`.
        let status = unsafe { (self.0.query)(self.0.ctx.0, kind, request.as_ptr(), request.len()) };
        status_to_result(status)
    }

    /// Asks for up to 100 accounts as of `bank` (`(slot, bank_id)`), or as
    /// of the current root with `None`. The reply is one or more
    /// `QUERY_REPLY` records with this `query_id`. Any thread; does not
    /// block or allocate.
    pub fn get_accounts(
        &self,
        query_id: u64,
        bank: Option<(u64, u64)>,
        keys: &[[u8; 32]],
    ) -> Result<(), HostError> {
        self.open()?;
        let (bank_slot, bank_id) = bank.unwrap_or((0, 0));
        let fixed = GetAccounts {
            query_id,
            generation: self.0.generation,
            bank_slot,
            bank_id,
            num_keys: 0,
            _pad: Pad::ZERO,
        };
        let mut buf = [0u8; MAX_GET_ACCOUNTS_BYTES];
        let len = encode_get_accounts(&mut buf, &fixed, keys)?;
        self.query_raw(KIND_GET_ACCOUNTS, buf.get(..len).ok_or(WireError::Length)?)
    }

    /// Asks for every bank in bank forks. The reply is one or more
    /// `BANKS_REPLY` records with this `query_id`. Any thread; does not
    /// block or allocate.
    pub fn get_banks(&self, query_id: u64) -> Result<(), HostError> {
        self.open()?;
        let request = GetBanks {
            query_id,
            generation: self.0.generation,
        };
        let mut buf = [0u8; GetBanks::SIZE];
        let len = request.encode(&mut buf)?;
        self.query_raw(KIND_GET_BANKS, buf.get(..len).ok_or(WireError::Length)?)
    }

    /// Asks which accounts owned by one of `owners` (at most 120) were
    /// stored by the banks of `scope`: every bank above a slot, or one bank
    /// by slot and bank id. The reply is one or more `CHANGED_REPLY`
    /// records with this `query_id`. Any thread; does not block or
    /// allocate.
    ///
    /// [`HostError::Unavailable`], or [`HostError::Invalid`] from a runner
    /// older than the request, says that this session has no such request:
    /// the module then goes on as after a reply that was not available.
    pub fn get_changed_accounts(
        &self,
        query_id: u64,
        scope: ChangedScope,
        owners: &[[u8; 32]],
    ) -> Result<(), HostError> {
        self.open()?;
        let fixed = GetChangedAccounts::new(query_id, self.0.generation, scope);
        let mut buf = [0u8; MAX_GET_CHANGED_ACCOUNTS_BYTES];
        let len = encode_get_changed_accounts(&mut buf, &fixed, owners)?;
        self.query_raw(
            KIND_GET_CHANGED_ACCOUNTS,
            buf.get(..len).ok_or(WireError::Length)?,
        )
    }

    /// Hands a message to the host's log. `level` is passed through as it
    /// is: the design assigns no level values. Does nothing once closed.
    pub fn log(&self, level: u32, message: &str) {
        if self.is_closed() {
            return;
        }
        let _serialised = self.0.cold.lock().unwrap_or_else(PoisonError::into_inner);
        if self.is_closed() {
            return;
        }
        // SAFETY: as in `inject_raw`.
        unsafe { (self.0.log)(self.0.ctx.0, level, message.as_ptr(), message.len()) };
    }

    /// The host's monotonic clock in nanoseconds; once closed,
    /// `CLOCK_MONOTONIC` read directly, which is the same clock.
    pub fn now_ns(&self) -> u64 {
        if self.is_closed() {
            return monotonic_ns();
        }
        // SAFETY: as in `inject_raw`; `now_ns` takes no buffer.
        unsafe { (self.0.now_ns)(self.0.ctx.0) }
    }
}

/// Why module configuration is not `key=value\n` text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    NotUtf8,
    /// A non-empty line has no `=` or nothing in front of it.
    Line,
}

/// The module configuration: `key=value` lines separated by `\n`.
///
/// Empty lines are skipped, the key is everything before the first `=` of a
/// line and the value everything after it (it may be empty and may contain
/// `=`). Nothing is trimmed. A final `\n` is optional.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config<'a>(&'a str);

impl<'a> Config<'a> {
    /// Validates configuration bytes. Empty input is a valid, empty
    /// configuration.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ConfigError> {
        let text = core::str::from_utf8(bytes).map_err(|_| ConfigError::NotUtf8)?;
        for line in text.split('\n').filter(|line| !line.is_empty()) {
            match line.split_once('=') {
                Some((key, _)) if !key.is_empty() => {}
                _ => return Err(ConfigError::Line),
            }
        }
        Ok(Self(text))
    }

    /// The whole text.
    pub fn as_str(&self) -> &'a str {
        self.0
    }

    /// Every `(key, value)` pair, in order.
    pub fn entries(&self) -> impl Iterator<Item = (&'a str, &'a str)> + use<'a> {
        let text: &'a str = self.0;
        text.split('\n').filter_map(|line| line.split_once('='))
    }

    /// The value of `key`; the last one if the key is repeated.
    pub fn get(&self, key: &str) -> Option<&'a str> {
        self.entries()
            .filter(|(name, _)| *name == key)
            .map(|(_, value)| value)
            .last()
    }
}

/// One record as `mev_on_record` delivers it. `payload` is the module's to
/// read during the callback only.
#[derive(Clone, Copy, Debug)]
pub struct Record<'a> {
    pub kind: u16,
    /// The record's top-level flags. Bits this module does not know are
    /// ignored.
    pub flags: u16,
    /// The record's sequence on its ring.
    pub seq: u64,
    pub ring_id: u32,
    /// Everything after the record's header, as the runner copied it out of
    /// the ring: the body and its padding to 16 bytes. From a validator of
    /// a newer feed minor it may be a kind this module does not know, with
    /// any bytes, or a known body followed by appended fields, so neither
    /// its layout nor zero bytes after a known body are promised;
    /// [`Record::parse`] reads it accordingly.
    pub payload: &'a [u8],
}

impl<'a> Record<'a> {
    /// Reads the payload the way every module should (design 28.2 item 5):
    /// [`FeedRecord::parse`]. An unknown kind is [`FeedItem::Unknown`]; a
    /// known one is decoded with every check inside its body, and bytes
    /// after the body are ignored and reported. `flags` is not looked at.
    /// Borrows from the payload; nothing is copied or allocated.
    pub fn parse(&self) -> Result<FeedItem<'a>, WireError> {
        FeedRecord::parse(self.kind, self.payload)
    }

    /// The exact parse of the payload as a ring payload
    /// ([`FeedRecord::parse_exact`]), for validating a producer of this
    /// version.
    pub fn parse_exact(&self) -> Result<FeedRecord<'a>, WireError> {
        FeedRecord::parse_exact(self.kind, self.payload)
    }
}

/// A module, written in safe Rust. See the [module docs](self) for the
/// contract and [`crate::declare_mev_module!`] for the exports.
///
/// `Send` because the runner may create, feed and destroy the module on
/// different threads; it never does two of those at once.
pub trait MevModule: Send + Sized + 'static {
    /// Builds the module. `None` means initialisation failed: `mev_create`
    /// returns NULL and the runner normally exits with code 4; a stop
    /// already requested during creation determines the exit code instead.
    /// Return promptly. `host` may be cloned and kept, also by threads the
    /// module starts.
    fn create(host: Host, config: Config<'_>) -> Option<Self>;

    /// One record, on the feed thread. `record.payload` is valid during
    /// the call only, which the borrow enforces. Must not block for long:
    /// the feed thread also carries the heartbeat.
    fn on_record(&mut self, record: Record<'_>);

    // Shutdown is `Drop`: it runs inside `mev_destroy`, after the host has
    // been closed, and must stop and join every thread the module started.
}

/// What the exported functions do, generic over the module type. This is
/// what [`crate::declare_mev_module!`] expands to calls of; it is public so
/// that the expansion needs nothing but `$crate` paths.
pub mod glue {
    use {
        super::{Config, Host, MevHost, MevModule, Record, raw_bytes},
        core::ffi::c_void,
        std::panic::{AssertUnwindSafe, catch_unwind},
    };

    /// What `mev_create` returns a pointer to.
    struct Instance<T> {
        host: Host,
        module: T,
    }

    /// `mev_create`. Returns NULL if `host` is NULL or misaligned, its
    /// version or size is not compatible with this crate's, a callback is
    /// NULL, the configuration pair is invalid or is not
    /// `key=value` text, or [`MevModule::create`] returns `None` or panics.
    ///
    /// # Safety
    ///
    /// `host` must be NULL or satisfy [`Host::from_raw`]. `cfg` and
    /// `cfg_len` must satisfy [`raw_bytes`] for the duration of the call
    /// (`cfg_len == 0` with any pointer is an empty configuration).
    pub unsafe fn create<T: MevModule>(
        host: *const MevHost,
        cfg: *const u8,
        cfg_len: usize,
    ) -> *mut c_void {
        // SAFETY: forwarded from the caller.
        let Some(host) = (unsafe { Host::from_raw(host) }) else {
            return core::ptr::null_mut();
        };
        // SAFETY: forwarded from the caller.
        let config = unsafe { raw_bytes(cfg, cfg_len) }.and_then(|cfg| Config::parse(cfg).ok());
        let built = config.and_then(|config| {
            let for_module = host.clone();
            catch_unwind(AssertUnwindSafe(move || T::create(for_module, config)))
                .ok()
                .flatten()
        });
        match built {
            Some(module) => Box::into_raw(Box::new(Instance { host, module })).cast(),
            None => {
                // Whatever the failed module left behind gets `Closed`.
                host.close();
                core::ptr::null_mut()
            }
        }
    }

    /// `mev_on_record`. Does nothing if `m` is NULL or the payload pair is
    /// invalid. Aborts the process if the module panics.
    ///
    /// # Safety
    ///
    /// `m` must be NULL or a pointer returned by [`create`] for the same
    /// `T` that has not been passed to [`destroy`]. No other call with
    /// the same `m` may run concurrently. `payload` and `len` must satisfy
    /// [`raw_bytes`] for the duration of the call. To satisfy it the bytes
    /// must be private to the caller: the ring consumer's private copy of
    /// the record, or a private buffer with a synthesised record. A
    /// pointer into a shared mapping does not qualify, because a peer
    /// could write it during the call; the private copy also stays valid
    /// across a session replacement or ring cutover that happens while the
    /// callback runs (design 3.2).
    pub unsafe fn on_record<T: MevModule>(
        m: *mut c_void,
        kind: u16,
        flags: u16,
        seq: u64,
        ring_id: u32,
        payload: *const u8,
        len: usize,
    ) {
        // SAFETY: `m` is NULL or a live `Instance<T>` that nothing else
        // accesses during this call, so a unique borrow for the call is
        // sound.
        let Some(instance) = (unsafe { m.cast::<Instance<T>>().as_mut() }) else {
            return;
        };
        // SAFETY: forwarded from the caller; the borrow ends with the call.
        let Some(payload) = (unsafe { raw_bytes(payload, len) }) else {
            return;
        };
        let record = Record {
            kind,
            flags,
            seq,
            ring_id,
            payload,
        };
        let module = &mut instance.module;
        if catch_unwind(AssertUnwindSafe(move || module.on_record(record))).is_err() {
            // The module's state is unknown and this function cannot
            // report a failure. Unwinding into the host is not an option.
            std::process::abort();
        }
    }

    /// `mev_destroy`. Closes the host handle first, so module threads get
    /// `Closed` from here on, then drops the module, which joins them. A
    /// panic in that drop is contained. Does nothing if `m` is NULL.
    ///
    /// # Safety
    ///
    /// `m` must be NULL or a pointer returned by [`create`] for the same
    /// `T` that has not been passed to `destroy` before. No other call
    /// with the same `m` may run concurrently or afterwards.
    pub unsafe fn destroy<T: MevModule>(m: *mut c_void) {
        if m.is_null() {
            return;
        }
        // SAFETY: `m` came from `Box::into_raw` in `create` for the same
        // `T` and ownership returns here exactly once.
        let instance = unsafe { Box::from_raw(m.cast::<Instance<T>>()) };
        instance.host.close();
        // The payload of a caught panic is dropped inside the guard too.
        let _ = catch_unwind(AssertUnwindSafe(move || {
            let _ = catch_unwind(AssertUnwindSafe(move || drop(instance)));
        }));
    }
}

/// Exports `mev_abi_version`, `mev_create`, `mev_on_record` and
/// `mev_destroy` for a type that implements [`crate::abi::MevModule`]. Use
/// it once, in a `cdylib` crate:
///
/// ```ignore
/// struct Counter { host: mev_api::abi::Host, records: u64 }
///
/// impl mev_api::abi::MevModule for Counter {
///     fn create(host: mev_api::abi::Host, _config: mev_api::abi::Config<'_>) -> Option<Self> {
///         Some(Self { host, records: 0 })
///     }
///
///     fn on_record(&mut self, _record: mev_api::abi::Record<'_>) {
///         self.records += 1;
///     }
/// }
///
/// mev_api::declare_mev_module!(Counter);
/// ```
///
/// The expansion refers only to `$crate` and `::core` paths. It exports no
/// optional function; [`crate::declare_mev_module_info!`] adds
/// `mev_module_info`.
#[macro_export]
macro_rules! declare_mev_module {
    ($module:ty) => {
        /// The ABI version this module was built against.
        #[unsafe(no_mangle)]
        pub extern "C" fn mev_abi_version() -> ::core::primitive::u32 {
            $crate::abi::MEV_ABI_VERSION
        }

        /// Creates the module. NULL means initialisation failed.
        ///
        /// # Safety
        ///
        /// See `mev_api::abi::glue::create`.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn mev_create(
            host: *const $crate::abi::MevHost,
            cfg: *const ::core::primitive::u8,
            cfg_len: ::core::primitive::usize,
        ) -> *mut ::core::ffi::c_void {
            // SAFETY: the caller's contract is that of the glue function.
            unsafe { $crate::abi::glue::create::<$module>(host, cfg, cfg_len) }
        }

        /// Delivers one record on the feed thread.
        ///
        /// # Safety
        ///
        /// See `mev_api::abi::glue::on_record`.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn mev_on_record(
            m: *mut ::core::ffi::c_void,
            kind: ::core::primitive::u16,
            flags: ::core::primitive::u16,
            seq: ::core::primitive::u64,
            ring_id: ::core::primitive::u32,
            payload: *const ::core::primitive::u8,
            len: ::core::primitive::usize,
        ) {
            // SAFETY: the caller's contract is that of the glue function.
            unsafe {
                $crate::abi::glue::on_record::<$module>(m, kind, flags, seq, ring_id, payload, len)
            }
        }

        /// Destroys the module. Its threads are joined when this returns.
        ///
        /// # Safety
        ///
        /// See `mev_api::abi::glue::destroy`.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn mev_destroy(m: *mut ::core::ffi::c_void) {
            // SAFETY: the caller's contract is that of the glue function.
            unsafe { $crate::abi::glue::destroy::<$module>(m) }
        }
    };
}

/// Exports the optional `mev_module_info`, returning views of two string
/// literals (or other `&'static str` constants): the module's name and
/// version. Use it at most once, in the crate that uses
/// [`crate::declare_mev_module!`]:
///
/// ```ignore
/// mev_api::declare_mev_module_info!(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
/// ```
///
/// A runner shows at most the first 64 bytes of each, with every byte
/// outside printable ASCII as `?`.
#[macro_export]
macro_rules! declare_mev_module_info {
    ($name:expr, $version:expr $(,)?) => {
        /// The module's name and version, for the operator.
        #[unsafe(no_mangle)]
        pub extern "C" fn mev_module_info() -> $crate::abi::MevModuleInfo {
            const NAME: &'static ::core::primitive::str = $name;
            const VERSION: &'static ::core::primitive::str = $version;
            $crate::abi::MevModuleInfo::from_static(NAME, VERSION)
        }
    };
}

/// Why a host backend did not take a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The ring is full: -1. Not an answer to `subscribe`.
    Dropped,
    /// The request is not acceptable: -2.
    Invalid,
    /// The channel is closed: -3.
    Closed,
    /// The request is valid, but the validator of this session does not
    /// serve it (`inject` without `--mev-inject`, or `query` for a kind
    /// above the negotiated protocol minor): -4.
    Unavailable,
}

/// What a runner does with the module's calls. Implemented by the runner;
/// [`HostTable`] puts the ABI in front of it.
///
/// Every method may be called from any thread, concurrently.
///
/// `Err(Refused::Dropped)` says that the request was refused before
/// anything was published. A method must not panic: it may already have
/// published when it does, so no status would be true, and [`HostTable`]
/// aborts the process.
pub trait HostBackend: Send + Sync + 'static {
    /// The 6.1 payload, without a record header.
    fn inject(&self, request: &[u8]) -> Result<(), Refused>;
    /// The 5.5 header and keys, without the socket envelope. A newer one
    /// replaces one that was not sent yet, so this does not answer
    /// [`Refused::Dropped`].
    fn subscribe(&self, body: &[u8]) -> Result<(), Refused>;
    /// A request for the query-request ring; `kind` is its kind there.
    fn query(&self, kind: u16, request: &[u8]) -> Result<(), Refused>;
    fn log(&self, level: u32, message: &[u8]);
    /// An 88-byte [`GateDecision`] body without a record header (ABI 1.2).
    fn gate_decision(&self, _decision: &[u8]) -> Result<(), Refused> {
        Err(Refused::Unavailable)
    }
}

/// A `MevHost` table with the lifetime and closing rules of design 15.6 in
/// front of a [`HostBackend`].
///
/// - It is leaked: the table, `ctx` and the callbacks live as long as the
///   process.
/// - Every `inject`, `subscribe`, `query` and `log` is admitted before it
///   looks at its arguments and stays admitted until the backend has
///   returned. Admission is one atomic increment and one atomic load, so
///   calls from different threads still run in parallel.
/// - [`HostTable::close`] first refuses all new calls and then waits until
///   every admitted call has left. When it returns, the backend is not
///   running and is never called again: `inject`, `subscribe` and `query`
///   return -3 and `log` does nothing, without decoding their arguments.
/// - `now_ns` takes no part in this: it always returns `CLOCK_MONOTONIC`.
/// - A `(pointer, length)` pair that is NULL with a non-zero length, or
///   longer than `isize::MAX`, is answered with -2.
/// - A backend that panics, in `inject`, `subscribe`, `query` or `log`,
///   is a terminal runner fault: the process aborts, as for a panic in
///   `mev_on_record`. The call may already have published, so it is not
///   answered with -1, which means only a known refusal before
///   publication, and it does not unwind into the module.
///
/// # Order at the boundary
///
/// The runner calls `close` and enters `mev_destroy` only after it has
/// returned. A call that was admitted before `close` began is a call from
/// before the boundary: it completes normally, backend included, and
/// `close` waits for it. A call that arrives once `close` has begun is
/// refused, also while `close` is still waiting; it never waits itself. So
/// from the moment `mev_destroy` is entered no callback is inside the
/// backend and none can enter it, which is what "none of them touches
/// shared memory" requires; the runner may unmap after `close` without any
/// further waiting.
///
/// `close` blocks for as long as an admitted backend call runs; backends
/// are non-blocking by contract. It must not be called from inside a
/// backend method (it would wait for itself).
///
/// A runner that builds its own table owes the module the same: a closing
/// mark that every callback checks before it touches anything, set before
/// `mev_destroy` is entered, and a wait for the callbacks that passed the
/// check earlier, for example a counter like this one, or taking once
/// every lock those callbacks hold while they work.
pub struct HostTable<B> {
    table: MevHost,
    closed: AtomicBool,
    /// Calls that are between admission and return.
    in_flight: AtomicU64,
    /// `close` sleeps here while admitted calls are still running.
    drain_lock: Mutex<()>,
    drained: Condvar,
    backend: B,
}

// SAFETY: the only non-`Sync` part is the raw `ctx` inside `table`, which
// points at this very value, is written once before the value is shared
// and is only ever turned back into a shared reference. `backend` is
// `Sync` by the bound; the rest is atomics, a mutex and a condition
// variable.
unsafe impl<B: Sync> Sync for HostTable<B> {}

/// One admitted call. Its end is what `close` waits for.
struct Admitted<'a, B>(&'a HostTable<B>);

impl<B> Drop for Admitted<'_, B> {
    fn drop(&mut self) {
        let table = self.0;
        // Paired with the closer's "store closed, then load in_flight":
        // both are SeqCst, so either the closer sees this call or this
        // call sees `closed` and wakes the closer.
        if table.in_flight.fetch_sub(1, Ordering::SeqCst) == 1
            && table.closed.load(Ordering::SeqCst)
        {
            // Taking the lock orders this wake after the closer's check.
            drop(
                table
                    .drain_lock
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner),
            );
            table.drained.notify_all();
        }
    }
}

impl<B: HostBackend> HostTable<B> {
    /// Builds the table for a session (with `capabilities = 0`) and leaks it.
    pub fn leak(
        backend: B,
        generation: u64,
        identity: [u8; 32],
        feed_version: u32,
        shred_version: u32,
    ) -> &'static Self {
        Self::leak_with_capabilities(
            backend,
            generation,
            identity,
            feed_version,
            shred_version,
            0,
        )
    }

    /// Builds the table for a session and leaks it. The table carries this
    /// crate's [`MEV_ABI_VERSION`], its own size, `feed_version` (the feed
    /// version the validator stated in the session's Welcome, handed on
    /// unchanged), `shred_version` (0: not stated), and `capabilities`.
    pub fn leak_with_capabilities(
        backend: B,
        generation: u64,
        identity: [u8; 32],
        feed_version: u32,
        shred_version: u32,
        capabilities: u64,
    ) -> &'static Self {
        let raw = Box::into_raw(Box::new(Self {
            table: MevHost {
                abi_version: MEV_ABI_VERSION,
                size: MEV_HOST_SIZE,
                feed_version,
                shred_version,
                ctx: core::ptr::null_mut(),
                inject: Some(Self::inject),
                subscribe: Some(Self::subscribe),
                query: Some(Self::query),
                log: Some(Self::log),
                now_ns: Some(Self::now_ns),
                generation,
                identity,
                capabilities,
                gate_decision: Some(Self::gate_decision),
            },
            closed: AtomicBool::new(false),
            in_flight: AtomicU64::new(0),
            drain_lock: Mutex::new(()),
            drained: Condvar::new(),
            backend,
        }));
        // SAFETY: `raw` is the unique pointer to a live allocation that is
        // never freed. `ctx` is written through it before any reference
        // exists, and from here on the value is only read (everything that
        // changes has interior mutability).
        unsafe {
            (*raw).table.ctx = raw.cast();
            &*raw
        }
    }

    /// The table to pass to `mev_create`.
    pub fn as_ptr(&'static self) -> *const MevHost {
        &raw const self.table
    }

    /// Reference to the leaked `MevHost` table.
    pub fn table(&'static self) -> &'static MevHost {
        &self.table
    }

    /// Closes the table and waits until no call is inside the backend. Call
    /// it, and let it return, before entering `mev_destroy`, and on any
    /// other path after which the module must not reach the session again;
    /// see "Order at the boundary" in the type's docs. It may be called
    /// more than once and from several threads; every call returns only
    /// when the table is drained.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let mut guard = self
            .drain_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while self.in_flight.load(Ordering::SeqCst) != 0 {
            guard = self
                .drained
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Whether `close` has begun. New calls are refused from then on; only
    /// the return of `close` says that earlier ones have left.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Calls currently between admission and return.
    pub fn in_flight(&self) -> u64 {
        self.in_flight.load(Ordering::SeqCst)
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Admits a call on the table behind `ctx`, or says why not. Never
    /// blocks.
    ///
    /// # Safety
    ///
    /// `ctx` must be NULL or the `ctx` of a table built by [`Self::leak`]
    /// with the same `B`.
    unsafe fn open<'a>(ctx: *mut c_void) -> Result<Admitted<'a, B>, i32> {
        // SAFETY: by the caller's contract `ctx` is NULL or the address of
        // a leaked `Self`, which is never freed and only changes through
        // interior mutability.
        let this = unsafe { ctx.cast::<Self>().as_ref() }.ok_or(MEV_INVALID)?;
        // An arrival after `close` began leaves here: it neither joins the
        // counter nor takes the drain lock, so stray calls cannot delay a
        // closer however many there are.
        if this.closed.load(Ordering::SeqCst) {
            return Err(MEV_CLOSED);
        }
        // A `close` may begin between that load and this increment, so:
        // announce, then look again. If `close` stored `closed` before
        // the second load, the call is refused; if not, `close` loads
        // `in_flight` after this increment and waits for the call.
        this.in_flight.fetch_add(1, Ordering::SeqCst);
        let admitted = Admitted(this);
        if this.closed.load(Ordering::SeqCst) {
            // Dropping `admitted` withdraws the announcement.
            return Err(MEV_CLOSED);
        }
        Ok(admitted)
    }

    fn answer(result: Result<(), Refused>) -> i32 {
        match result {
            Ok(()) => MEV_OK,
            Err(Refused::Invalid) => MEV_INVALID,
            Err(Refused::Dropped) => MEV_DROPPED,
            Err(Refused::Closed) => MEV_CLOSED,
            Err(Refused::Unavailable) => MEV_UNAVAILABLE,
        }
    }

    /// Runs one backend method. A panic in it is a terminal runner fault
    /// (design 17.3): the backend may already have published, so no status
    /// can be reported truthfully, and unwinding into the module is not an
    /// option. The process aborts, as for a panic in `mev_on_record`.
    fn guarded<R>(call: impl FnOnce() -> R) -> R {
        match catch_unwind(AssertUnwindSafe(call)) {
            Ok(value) => value,
            Err(_) => std::process::abort(),
        }
    }

    unsafe extern "C" fn inject(ctx: *mut c_void, req: *const u8, len: usize) -> i32 {
        // SAFETY: `ctx` is the one this table handed out.
        let admitted = match unsafe { Self::open(ctx) } {
            Ok(admitted) => admitted,
            Err(status) => return status,
        };
        let this = admitted.0;
        // SAFETY: the ABI contract for `(req, len)`.
        let Some(request) = (unsafe { raw_bytes(req, len) }) else {
            return MEV_INVALID;
        };
        Self::answer(Self::guarded(|| this.backend.inject(request)))
    }

    unsafe extern "C" fn subscribe(ctx: *mut c_void, sub: *const u8, len: usize) -> i32 {
        // SAFETY: `ctx` is the one this table handed out.
        let admitted = match unsafe { Self::open(ctx) } {
            Ok(admitted) => admitted,
            Err(status) => return status,
        };
        let this = admitted.0;
        // SAFETY: the ABI contract for `(sub, len)`.
        let Some(body) = (unsafe { raw_bytes(sub, len) }) else {
            return MEV_INVALID;
        };
        Self::answer(Self::guarded(|| this.backend.subscribe(body)))
    }

    unsafe extern "C" fn query(ctx: *mut c_void, kind: u16, req: *const u8, len: usize) -> i32 {
        // SAFETY: `ctx` is the one this table handed out.
        let admitted = match unsafe { Self::open(ctx) } {
            Ok(admitted) => admitted,
            Err(status) => return status,
        };
        let this = admitted.0;
        // SAFETY: the ABI contract for `(req, len)`.
        let Some(request) = (unsafe { raw_bytes(req, len) }) else {
            return MEV_INVALID;
        };
        Self::answer(Self::guarded(|| this.backend.query(kind, request)))
    }

    unsafe extern "C" fn log(ctx: *mut c_void, level: u32, msg: *const u8, len: usize) {
        // SAFETY: `ctx` is the one this table handed out.
        let Ok(admitted) = (unsafe { Self::open(ctx) }) else {
            return;
        };
        let this = admitted.0;
        // SAFETY: the ABI contract for `(msg, len)`.
        let Some(message) = (unsafe { raw_bytes(msg, len) }) else {
            return;
        };
        Self::guarded(|| this.backend.log(level, message));
    }

    unsafe extern "C" fn now_ns(_ctx: *mut c_void) -> u64 {
        monotonic_ns()
    }

    unsafe extern "C" fn gate_decision(ctx: *mut c_void, req: *const u8, len: usize) -> i32 {
        // SAFETY: `ctx` is the one this table handed out.
        let admitted = match unsafe { Self::open(ctx) } {
            Ok(admitted) => admitted,
            Err(status) => return status,
        };
        let this = admitted.0;
        // SAFETY: the ABI contract for `(req, len)`.
        let Some(decision) = (unsafe { raw_bytes(req, len) }) else {
            return MEV_INVALID;
        };
        Self::answer(Self::guarded(|| this.backend.gate_decision(decision)))
    }
}

/// The runner's check that inject `request_id`s are strictly increasing
/// within a generation (design 15.4). Kept under the runner's inject lock,
/// one per session; what the runner returns for a refused id is its
/// decision.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InjectOrder {
    highest: Option<u64>,
}

impl InjectOrder {
    pub const fn new() -> Self {
        Self { highest: None }
    }

    /// Whether `request_id` is above every id admitted so far. If it is,
    /// it becomes the highest one; if not, nothing changes.
    pub fn admit(&mut self, request_id: u64) -> bool {
        if self.highest.is_some_and(|highest| request_id <= highest) {
            return false;
        }
        self.highest = Some(request_id);
        true
    }

    /// The highest id admitted so far.
    pub fn highest(&self) -> Option<u64> {
        self.highest
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod tests {
    use {
        super::*,
        crate::wire::{Framing, GetAccountsView, InjectRequestView, SubscribeView},
        std::{thread, time::Duration},
    };

    const HEADER: &str = include_str!("../include/mev_module.h");

    /// The header with every run of whitespace collapsed to one space.
    fn header_text() -> String {
        HEADER.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn header_declares_the_same_abi() {
        let text = header_text();
        for needle in [
            // The macros' behaviour, in #if and C expressions, is checked
            // by the C smoke test; here only that the constants agree.
            "#define MEV_ABI_MAJOR 1u",
            "#define MEV_ABI_MINOR 2u",
            "MEV_ABI_VERSION == 0x00010002u",
            "MEV_FEED_VERSION_1_0 == 0x10000u",
            "#define MEV_HOST_CAP_INJECT (UINT64_C(1) << 0)",
            "#define MEV_HOST_CAP_GATE (UINT64_C(1) << 1)",
            "#define MEV_GATE_DECISION_DONE_NO_ARB 0u",
            "#define MEV_GATE_DECISION_PENDING_BUILD 1u",
            "#define MEV_GATE_DECISION_BODY_BYTES 88u",
            "MevModuleInfo mev_module_info(void);",
            "const uint8_t* name; size_t name_len; const uint8_t* version; size_t version_len; } \
             MevModuleInfo;",
            "uint32_t abi_version;",
            "uint32_t size;",
            "uint32_t feed_version;",
            "uint32_t shred_version;",
            "#define MEV_OK 0",
            "#define MEV_DROPPED (-1)",
            "#define MEV_INVALID (-2)",
            "#define MEV_CLOSED (-3)",
            "#define MEV_UNAVAILABLE (-4)",
            "uint32_t mev_abi_version(void);",
            "void* mev_create(const MevHost* host, const uint8_t* cfg, size_t cfg_len);",
            "void mev_on_record(void* m, uint16_t kind, uint16_t flags, uint64_t seq, uint32_t \
             ring_id, const uint8_t* payload, size_t len);",
            "void mev_destroy(void* m);",
            "void* ctx;",
            "int32_t (*inject)(void* ctx, const uint8_t* req, size_t len);",
            "int32_t (*subscribe)(void* ctx, const uint8_t* sub, size_t len);",
            "int32_t (*query)(void* ctx, uint16_t kind, const uint8_t* req, size_t len);",
            "void (*log)(void* ctx, uint32_t level, const uint8_t* msg, size_t len);",
            "uint64_t (*now_ns)(void* ctx);",
            "uint64_t generation;",
            "uint8_t identity[32];",
            "uint64_t capabilities;",
            "int32_t (*gate_decision)(void* ctx, const uint8_t* req, size_t len);",
        ] {
            assert!(text.contains(needle), "header lacks: {needle}");
        }
        // The offsets the header asserts are the ones asserted for the
        // Rust type above.
        for (field, offset) in [
            ("abi_version", offset_of!(MevHost, abi_version)),
            ("size", offset_of!(MevHost, size)),
            ("feed_version", offset_of!(MevHost, feed_version)),
            ("shred_version", offset_of!(MevHost, shred_version)),
            ("ctx", offset_of!(MevHost, ctx)),
            ("inject", offset_of!(MevHost, inject)),
            ("subscribe", offset_of!(MevHost, subscribe)),
            ("query", offset_of!(MevHost, query)),
            ("log", offset_of!(MevHost, log)),
            ("now_ns", offset_of!(MevHost, now_ns)),
            ("generation", offset_of!(MevHost, generation)),
            ("identity", offset_of!(MevHost, identity)),
            ("capabilities", offset_of!(MevHost, capabilities)),
            ("gate_decision", offset_of!(MevHost, gate_decision)),
        ] {
            let needle = format!("offsetof(MevHost, {field}) == {offset}");
            assert!(text.contains(&needle), "header lacks: {needle}");
        }
        let needle = format!("sizeof(MevHost) == {}", size_of::<MevHost>());
        assert!(text.contains(&needle), "header lacks: {needle}");
        for (field, offset) in [
            ("name", offset_of!(MevModuleInfo, name)),
            ("name_len", offset_of!(MevModuleInfo, name_len)),
            ("version", offset_of!(MevModuleInfo, version)),
            ("version_len", offset_of!(MevModuleInfo, version_len)),
        ] {
            let needle = format!("offsetof(MevModuleInfo, {field}) == {offset}");
            assert!(text.contains(&needle), "header lacks: {needle}");
        }
        let needle = format!("sizeof(MevModuleInfo) == {}", size_of::<MevModuleInfo>());
        assert!(text.contains(&needle), "header lacks: {needle}");
        assert_eq!(MEV_ABI_VERSION, 0x1_0002);
        assert_eq!((MEV_ABI_MAJOR, MEV_ABI_MINOR), (1, 2));
        assert_eq!(MEV_HOST_CAP_INJECT, 1);
        assert_eq!(MEV_HOST_CAP_GATE, 2);
        assert_eq!(FEED_VERSION_1_0, 0x1_0000);
        assert_eq!(MEV_HOST_SIZE as usize, size_of::<MevHost>());
        assert_eq!(
            (
                MEV_OK,
                MEV_DROPPED,
                MEV_INVALID,
                MEV_CLOSED,
                MEV_UNAVAILABLE
            ),
            (0, -1, -2, -3, -4)
        );
        assert_eq!(
            (KIND_GET_ACCOUNTS, KIND_GET_BANKS, KIND_GET_CHANGED_ACCOUNTS),
            (1, 2, 3)
        );
        assert!(text.contains("#define MEV_QUERY_GET_CHANGED_ACCOUNTS 3"));
        assert!(text.contains("#define MEV_QUERY_GET_ACCOUNTS 1"));
        assert!(text.contains("#define MEV_QUERY_GET_BANKS 2"));
    }

    #[test]
    fn versions_pack_and_print_as_major_dot_minor() {
        assert_eq!(mev_version(1, 0), 0x1_0000);
        assert_eq!(mev_version(2, 7), 0x2_0007);
        assert_eq!(mev_version(u16::MAX, u16::MAX), u32::MAX);
        for (major, minor) in [(0, 0), (0, 1), (1, 0), (1, 65_535), (65_535, 3)] {
            let version = mev_version(major, minor);
            assert_eq!(
                (version_major(version), version_minor(version)),
                (major, minor)
            );
            assert_eq!(
                DottedVersion(version).to_string(),
                format!("{major}.{minor}")
            );
        }
        // The value a module built from the header before 1.0 returns.
        assert_eq!(DottedVersion(1).to_string(), "0.1");
    }

    #[test]
    fn a_module_loads_with_the_same_major_and_a_minor_not_above_the_runners() {
        let v = |major, minor| mev_version(major, minor);
        for (runner, module, loads) in [
            (v(1, 0), v(1, 0), true),
            // An older module on a newer runner of the same major.
            (v(1, 1), v(1, 0), true),
            (v(1, 7), v(1, 3), true),
            (v(1, 7), v(1, 7), true),
            // A newer module on an older runner.
            (v(1, 0), v(1, 1), false),
            (v(1, 3), v(1, 7), false),
            // Another major, either way.
            (v(1, 0), v(2, 0), false),
            (v(2, 0), v(1, 0), false),
            (v(1, 5), v(0, 1), false),
            (v(1, 0), 0, false),
            (v(1, 0), 1, false),
            (v(1, 0), u32::MAX, false),
        ] {
            assert_eq!(
                abi_compatible(runner, module),
                loads,
                "runner {} module {}",
                DottedVersion(runner),
                DottedVersion(module)
            );
        }
    }

    #[test]
    fn module_info_views_static_strings() {
        let info = MevModuleInfo::from_static("name", "1.2.3");
        assert_eq!((info.name_len, info.version_len), (4, 5));
        // SAFETY: views of two string literals.
        let (name, version) = unsafe {
            (
                core::slice::from_raw_parts(info.name, info.name_len),
                core::slice::from_raw_parts(info.version, info.version_len),
            )
        };
        assert_eq!((name, version), (&b"name"[..], &b"1.2.3"[..]));
    }

    #[test]
    fn statuses_map_both_ways() {
        assert_eq!(status_to_result(0), Ok(()));
        assert_eq!(status_to_result(-1), Err(HostError::Dropped));
        assert_eq!(status_to_result(-2), Err(HostError::Invalid));
        assert_eq!(status_to_result(-3), Err(HostError::Closed));
        assert_eq!(status_to_result(-4), Err(HostError::Unavailable));
        assert_eq!(HostError::Unavailable.status(), Some(-4));
        for other in [1, 7, -5, i32::MIN, i32::MAX] {
            assert_eq!(status_to_result(other), Err(HostError::Other(other)));
            assert_eq!(HostError::Other(other).status(), Some(other));
        }
        assert_eq!(HostError::Dropped.status(), Some(-1));
        assert_eq!(HostError::Invalid.status(), Some(-2));
        assert_eq!(HostError::Closed.status(), Some(-3));
        assert_eq!(HostError::Encode(WireError::Count).status(), None);
    }

    #[test]
    fn pointer_length_pairs() {
        let bytes = [1u8, 2, 3];
        let empty: &[u8] = &[];
        // SAFETY: a live array and its length.
        assert_eq!(unsafe { raw_bytes(bytes.as_ptr(), 3) }, Some(&bytes[..]));
        // SAFETY: length 0, the pointer is not read.
        assert_eq!(unsafe { raw_bytes(core::ptr::null(), 0) }, Some(empty));
        // SAFETY: length 0, the pointer is not read, even a wild one.
        assert_eq!(
            unsafe { raw_bytes(core::ptr::without_provenance(0xDEAD), 0) },
            Some(empty)
        );
        // SAFETY: both pairs are rejected before any access.
        unsafe {
            assert_eq!(raw_bytes(core::ptr::null(), 1), None);
            assert_eq!(raw_bytes(core::ptr::null(), usize::MAX), None);
            assert_eq!(raw_bytes(bytes.as_ptr(), isize::MAX as usize + 1), None);
            assert_eq!(raw_bytes(bytes.as_ptr(), usize::MAX), None);
        }
    }

    #[test]
    fn config_text() {
        let config = Config::parse(b"a=1\nb=two words\n\nc=\nd=x=y\na=3").unwrap();
        let entries: Vec<_> = config.entries().collect();
        assert_eq!(
            entries,
            [
                ("a", "1"),
                ("b", "two words"),
                ("c", ""),
                ("d", "x=y"),
                ("a", "3")
            ]
        );
        assert_eq!(config.get("a"), Some("3"));
        assert_eq!(config.get("c"), Some(""));
        assert_eq!(config.get("d"), Some("x=y"));
        assert_eq!(config.get("e"), None);
        assert_eq!(config.as_str(), "a=1\nb=two words\n\nc=\nd=x=y\na=3");

        let empty = Config::parse(b"").unwrap();
        assert_eq!(empty.entries().count(), 0);
        assert_eq!(Config::parse(b"\n\n").unwrap().entries().count(), 0);
        assert_eq!(Config::parse(b"k=v\n").unwrap().get("k"), Some("v"));
        // Nothing is trimmed.
        assert_eq!(Config::parse(b" k = v ").unwrap().get(" k "), Some(" v "));

        assert_eq!(Config::parse(b"novalue"), Err(ConfigError::Line));
        assert_eq!(Config::parse(b"a=1\nb\n"), Err(ConfigError::Line));
        assert_eq!(Config::parse(b"=v"), Err(ConfigError::Line));
        assert_eq!(Config::parse(b"a=\xFF"), Err(ConfigError::NotUtf8));
    }

    #[test]
    fn inject_order_is_strictly_increasing() {
        let mut order = InjectOrder::new();
        assert_eq!(order.highest(), None);
        // The first id may be anything, 0 included.
        assert!(order.admit(0));
        assert!(!order.admit(0));
        assert!(order.admit(1));
        assert!(order.admit(10));
        for stale in [0, 1, 9, 10] {
            assert!(!order.admit(stale));
            assert_eq!(order.highest(), Some(10));
        }
        assert!(order.admit(u64::MAX));
        assert!(!order.admit(u64::MAX));
        assert!(!order.admit(11));
        // A new generation starts a new order.
        assert!(InjectOrder::new().admit(5));
    }

    /// Counts and keeps what the module sent.
    #[derive(Default)]
    struct Recorder {
        calls: AtomicU64,
        injects: Mutex<Vec<Vec<u8>>>,
        subscribes: Mutex<Vec<Vec<u8>>>,
        queries: Mutex<Vec<(u16, Vec<u8>)>>,
        logs: Mutex<Vec<(u32, Vec<u8>)>>,
        refuse: Mutex<Option<Refused>>,
        panic: AtomicBool,
        /// Makes `inject` announce itself and stay inside the backend
        /// until released.
        hold: AtomicBool,
        held: AtomicBool,
        release: AtomicBool,
    }

    impl Recorder {
        /// Counts the call, then panics with a message that names `call`
        /// if asked to.
        fn enter(&self, call: &str) {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.panic.load(Ordering::SeqCst) {
                panic!("backend failure in {call}");
            }
        }

        fn result(&self, call: &str) -> Result<(), Refused> {
            self.enter(call);
            match *self.refuse.lock().unwrap() {
                Some(refused) => Err(refused),
                None => Ok(()),
            }
        }
    }

    impl HostBackend for Recorder {
        fn inject(&self, request: &[u8]) -> Result<(), Refused> {
            self.result("inject")?;
            if self.hold.load(Ordering::SeqCst) {
                self.held.store(true, Ordering::SeqCst);
                while !self.release.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_micros(100));
                }
            }
            self.injects.lock().unwrap().push(request.to_vec());
            Ok(())
        }

        fn subscribe(&self, body: &[u8]) -> Result<(), Refused> {
            self.result("subscribe")?;
            self.subscribes.lock().unwrap().push(body.to_vec());
            Ok(())
        }

        fn query(&self, kind: u16, request: &[u8]) -> Result<(), Refused> {
            self.result("query")?;
            self.queries.lock().unwrap().push((kind, request.to_vec()));
            Ok(())
        }

        fn log(&self, level: u32, message: &[u8]) {
            self.enter("log");
            self.logs.lock().unwrap().push((level, message.to_vec()));
        }
    }

    fn table() -> &'static HostTable<Recorder> {
        HostTable::leak(Recorder::default(), 77, [0xC3; 32], FEED_VERSION, 0xBEEF)
    }

    fn host(table: &'static HostTable<Recorder>) -> Host {
        // SAFETY: a leaked table is valid for the life of the process.
        unsafe { Host::from_raw(table.as_ptr()) }.unwrap()
    }

    #[test]
    fn typed_calls_reach_the_host_as_the_wire_encodings() {
        let table = table();
        let host = host(table);
        assert_eq!(host.generation(), 77);
        assert_eq!(host.identity(), &[0xC3; 32]);
        assert_eq!(host.runner_abi_version(), MEV_ABI_VERSION);
        assert_eq!(host.feed_version(), FEED_VERSION_1_0);

        let request = InjectRequest {
            request_id: 5,
            generation: 1, // overwritten with the host's generation
            target_slot: 300,
            target_bank_id: 9,
            req_flags: 2,
            ..InjectRequest::ZERO
        };
        let tx_a = [0xAA; 100];
        let tx_b = [0xBB; 1232];
        host.inject(&request, &[&tx_a, &tx_b]).unwrap();
        host.subscribe(
            &SubscribeHeader {
                sub_version: 4,
                flags: 1,
                max_account_bytes: 1000,
                num_owner_programs: 0,
                num_accounts: 0,
            },
            &[[1; 32]],
            &[[2; 32], [3; 32]],
        )
        .unwrap();
        host.get_accounts(11, Some((500, 6)), &[[7; 32], [8; 32]])
            .unwrap();
        host.get_accounts(12, None, &[]).unwrap();
        host.get_banks(13).unwrap();
        host.log(3, "hello");
        host.log(0, "");

        let backend = table.backend();
        let injects = backend.injects.lock().unwrap();
        assert_eq!(injects.len(), 1);
        let view = InjectRequestView::parse(&injects[0], Framing::Exact).unwrap();
        assert_eq!(view.fixed.request_id, 5);
        assert_eq!(view.fixed.generation, 77);
        assert_eq!(view.fixed.target_slot, 300);
        assert_eq!(view.fixed.num_txs, 2);
        assert!(view.fixed.require_trigger());
        let txs: Vec<&[u8]> = view.txs().collect();
        assert_eq!(txs, [&tx_a[..], &tx_b[..]]);

        let subscribes = backend.subscribes.lock().unwrap();
        assert_eq!(subscribes.len(), 1);
        assert_eq!(subscribes[0].len(), 24 + 3 * 32);
        let view = SubscribeView::parse(&subscribes[0]).unwrap();
        assert_eq!(view.header.sub_version, 4);
        assert_eq!(view.header.num_owner_programs, 1);
        assert_eq!(view.accounts.len(), 2);

        let queries = backend.queries.lock().unwrap();
        assert_eq!(queries.len(), 3);
        assert_eq!(queries[0].0, 1);
        let view = GetAccountsView::parse(&queries[0].1, Framing::Exact).unwrap();
        assert_eq!(view.fixed.query_id, 11);
        assert_eq!(view.fixed.generation, 77);
        assert_eq!((view.fixed.bank_slot, view.fixed.bank_id), (500, 6));
        assert_eq!(view.keys.len(), 2);
        assert_eq!(queries[1].0, 1);
        let view = GetAccountsView::parse(&queries[1].1, Framing::Exact).unwrap();
        assert_eq!((view.fixed.bank_slot, view.fixed.bank_id), (0, 0));
        assert!(view.keys.is_empty());
        assert_eq!(queries[2].0, 2);
        let banks = GetBanks::parse(&queries[2].1, Framing::Exact).unwrap();
        assert_eq!((banks.query_id, banks.generation), (13, 77));

        let logs = backend.logs.lock().unwrap();
        assert_eq!(*logs, [(3, b"hello".to_vec()), (0, Vec::new())]);
    }

    #[test]
    fn requests_that_cannot_be_encoded_never_reach_the_host() {
        let table = table();
        let host = host(table);
        let request = InjectRequest::ZERO;
        let big = [0u8; 1233];
        let ok = [0u8; 10];
        assert_eq!(
            host.inject(&request, &[]),
            Err(HostError::Encode(WireError::Count))
        );
        assert_eq!(
            host.inject(&request, &[&ok, &ok, &ok, &ok, &ok]),
            Err(HostError::Encode(WireError::Count))
        );
        assert_eq!(
            host.inject(&request, &[&big]),
            Err(HostError::Encode(WireError::TooLong))
        );
        // The largest request fits the stack buffer exactly.
        let max = [0x55u8; 1232];
        assert_eq!(host.inject(&request, &[&max, &max, &max, &max]), Ok(()));
        assert_eq!(
            table.backend().injects.lock().unwrap()[0].len(),
            MAX_INJECT_BODY_BYTES
        );

        let keys = vec![[1u8; 32]; 101];
        assert_eq!(
            host.get_accounts(1, None, &keys),
            Err(HostError::Encode(WireError::Count))
        );
        assert_eq!(host.get_accounts(1, None, &keys[..100]), Ok(()));
        assert_eq!(
            table.backend().queries.lock().unwrap()[0].1.len(),
            MAX_GET_ACCOUNTS_BYTES
        );

        let header = SubscribeHeader::ZERO;
        let owners = vec![[1u8; 32]; 257];
        let accounts = vec![[2u8; 32]; 65_537];
        assert_eq!(
            host.subscribe(&header, &owners, &[]),
            Err(HostError::Encode(WireError::Count))
        );
        assert_eq!(
            host.subscribe(&header, &[], &accounts),
            Err(HostError::Encode(WireError::Count))
        );
        assert_eq!(
            host.subscribe(&header, &owners[..256], &accounts[..65_536]),
            Ok(())
        );
        assert_eq!(
            table.backend().subscribes.lock().unwrap()[0].len(),
            24 + 32 * (256 + 65_536)
        );
        // Three accepted calls, and nothing for the six refused ones.
        assert_eq!(table.backend().calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn host_table_reports_refusals_as_statuses() {
        let table = table();
        let host = host(table);
        *table.backend().refuse.lock().unwrap() = Some(Refused::Dropped);
        assert_eq!(host.inject_raw(&[1]), Err(HostError::Dropped));
        assert_eq!(host.subscribe_raw(&[1]), Err(HostError::Dropped));
        assert_eq!(host.query_raw(1, &[1]), Err(HostError::Dropped));
        *table.backend().refuse.lock().unwrap() = Some(Refused::Invalid);
        assert_eq!(host.inject_raw(&[1]), Err(HostError::Invalid));
        assert_eq!(host.subscribe_raw(&[1]), Err(HostError::Invalid));
        assert_eq!(host.query_raw(9, &[1]), Err(HostError::Invalid));
        // A refusal is an ordinary answer: nothing was recorded, and the
        // table keeps working, clock included.
        assert_eq!(table.backend().calls.load(Ordering::SeqCst), 6);
        assert!(table.backend().injects.lock().unwrap().is_empty());
        assert!(table.backend().subscribes.lock().unwrap().is_empty());
        assert!(table.backend().queries.lock().unwrap().is_empty());
        *table.backend().refuse.lock().unwrap() = None;
        assert_eq!(host.inject_raw(&[1]), Ok(()));
        assert_eq!(host.subscribe_raw(&[2]), Ok(()));
        assert_eq!(host.query_raw(2, &[]), Ok(()));
        host.log(1, "kept");
        assert_eq!(table.backend().logs.lock().unwrap().len(), 1);
        assert!(host.now_ns() > 0);
        table.close();
        assert_eq!(host.inject_raw(&[1]), Err(HostError::Closed));
        assert!(host.now_ns() > 0);
    }

    /// A panic in a backend method may come after the request was
    /// published, so it is never turned into a status: the runner aborts.
    /// Each callback panics in its own re-executed copy of this test
    /// binary.
    #[cfg(unix)]
    #[test]
    fn a_panic_in_a_backend_callback_aborts_the_process() {
        use std::{os::unix::process::ExitStatusExt, process::Command};

        const BACKEND_PANIC_CHILD_ENV: &str = "MEV_API_ABI_BACKEND_PANIC_CHILD";
        const BACKEND_CALLS: [&str; 4] = ["inject", "subscribe", "query", "log"];

        if let Some(call) = std::env::var_os(BACKEND_PANIC_CHILD_ENV) {
            // No core file for the intended abort.
            let none = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: a valid rlimit for this process.
            unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const none) };
            let table = table();
            let host = host(table);
            // A refusal first: it is answered and nothing aborts.
            *table.backend().refuse.lock().unwrap() = Some(Refused::Dropped);
            assert_eq!(host.inject_raw(&[1]), Err(HostError::Dropped));
            *table.backend().refuse.lock().unwrap() = None;
            table.backend().panic.store(true, Ordering::SeqCst);
            match call.to_str() {
                Some("inject") => {
                    let _ = host.inject_raw(&[1]);
                }
                Some("subscribe") => {
                    let _ = host.subscribe_raw(&[1]);
                }
                Some("query") => {
                    let _ = host.query_raw(2, &[]);
                }
                Some("log") => host.log(1, "lost"),
                other => panic!("unknown callback {other:?}"),
            }
            // Not reached: a clean exit here fails the parent's check.
            std::process::exit(0);
        }
        for call in BACKEND_CALLS {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "abi::tests::a_panic_in_a_backend_callback_aborts_the_process",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(BACKEND_PANIC_CHILD_ENV, call)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                output.status.signal(),
                Some(libc::SIGABRT),
                "{call}: status {:?}, stderr: {stderr}",
                output.status
            );
            for other in BACKEND_CALLS {
                assert_eq!(
                    stderr.contains(&format!("backend failure in {other}")),
                    other == call,
                    "{call}: {stderr}"
                );
            }
        }
    }

    #[test]
    fn host_table_rejects_bad_pairs_and_goes_quiet_when_closed() {
        let table = table();
        // SAFETY: the table is leaked; reading it is always valid.
        let raw = unsafe { *table.as_ptr() };
        let (inject, subscribe, query, log, now_ns) = (
            raw.inject.unwrap(),
            raw.subscribe.unwrap(),
            raw.query.unwrap(),
            raw.log.unwrap(),
            raw.now_ns.unwrap(),
        );
        assert_eq!(raw.ctx.cast_const(), std::ptr::from_ref(table).cast());
        assert_eq!(raw.generation, 77);
        assert_eq!(raw.identity, [0xC3; 32]);
        assert_eq!(
            (
                raw.abi_version,
                raw.size,
                raw.feed_version,
                raw.shred_version,
                raw.capabilities,
            ),
            (MEV_ABI_VERSION, 120, FEED_VERSION_1_0, 0xBEEF, 0)
        );
        let bytes = [9u8; 4];
        let null = core::ptr::null::<u8>();
        let over = isize::MAX as usize + 1;
        // SAFETY: every pair is either valid, of length 0 or rejected
        // before it is read; `ctx` is the table's own.
        unsafe {
            assert_eq!(inject(raw.ctx, bytes.as_ptr(), 4), MEV_OK);
            assert_eq!(inject(raw.ctx, null, 0), MEV_OK);
            assert_eq!(inject(raw.ctx, null, 4), MEV_INVALID);
            assert_eq!(inject(raw.ctx, bytes.as_ptr(), over), MEV_INVALID);
            assert_eq!(subscribe(raw.ctx, null, 1), MEV_INVALID);
            assert_eq!(subscribe(raw.ctx, bytes.as_ptr(), usize::MAX), MEV_INVALID);
            assert_eq!(query(raw.ctx, 1, null, 1), MEV_INVALID);
            assert_eq!(query(raw.ctx, 2, bytes.as_ptr(), over), MEV_INVALID);
            assert_eq!(query(raw.ctx, 2, bytes.as_ptr(), 4), MEV_OK);
            log(raw.ctx, 1, null, 3);
            log(raw.ctx, 1, bytes.as_ptr(), 2);
            // A NULL ctx is answered, not dereferenced.
            assert_eq!(
                inject(core::ptr::null_mut(), bytes.as_ptr(), 4),
                MEV_INVALID
            );
            log(core::ptr::null_mut(), 1, bytes.as_ptr(), 4);
        }
        let backend = table.backend();
        assert_eq!(*backend.injects.lock().unwrap(), [vec![9u8; 4], Vec::new()]);
        assert_eq!(*backend.queries.lock().unwrap(), [(2, vec![9u8; 4])]);
        assert_eq!(*backend.logs.lock().unwrap(), [(1, vec![9u8; 2])]);
        let calls = backend.calls.load(Ordering::SeqCst);
        assert_eq!(calls, 4);

        // SAFETY: `now_ns` takes no buffer.
        let before = unsafe { now_ns(raw.ctx) };
        assert!(!table.is_closed());
        table.close();
        assert!(table.is_closed());
        // SAFETY: as above. After close nothing reaches the backend,
        // whatever the arguments are.
        unsafe {
            assert_eq!(inject(raw.ctx, bytes.as_ptr(), 4), MEV_CLOSED);
            assert_eq!(inject(raw.ctx, null, 4), MEV_CLOSED);
            assert_eq!(subscribe(raw.ctx, bytes.as_ptr(), 4), MEV_CLOSED);
            assert_eq!(query(raw.ctx, 1, bytes.as_ptr(), 4), MEV_CLOSED);
            assert_eq!(query(raw.ctx, 7, null, 0), MEV_CLOSED);
            log(raw.ctx, 1, bytes.as_ptr(), 4);
            let after = now_ns(raw.ctx);
            assert!(after >= before && before > 0);
            assert!(now_ns(core::ptr::null_mut()) >= after);
        }
        assert_eq!(backend.calls.load(Ordering::SeqCst), calls);
        assert_eq!(backend.logs.lock().unwrap().len(), 1);
    }

    /// Waits for `condition`, which the test's own threads make true.
    fn wait_for(what: &str, condition: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !condition() {
            assert!(std::time::Instant::now() < deadline, "timed out: {what}");
            thread::sleep(Duration::from_micros(100));
        }
    }

    #[test]
    fn close_refuses_new_calls_and_waits_for_the_admitted_one() {
        let table = table();
        let backend = table.backend();
        // SAFETY: the table is leaked; reading it is always valid.
        let now_ns = unsafe { (*table.as_ptr()).now_ns }.unwrap();
        // Two module-side handles with their own, open, gates: everything
        // below is decided by the table.
        let old = host(table);
        let new = host(table);

        // A call from before the boundary, held inside the backend.
        backend.hold.store(true, Ordering::SeqCst);
        let in_flight = thread::spawn(move || old.inject_raw(&[0xAA; 3]));
        wait_for("the call to enter the backend", || {
            backend.held.load(Ordering::SeqCst)
        });
        assert_eq!(table.in_flight(), 1);
        assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
        assert!(!table.is_closed());

        // The runner starts closing. `close` cannot return yet.
        let close_returned = Arc::new(AtomicBool::new(false));
        let closer = {
            let close_returned = Arc::clone(&close_returned);
            thread::spawn(move || {
                table.close();
                close_returned.store(true, Ordering::SeqCst);
            })
        };
        wait_for("close to begin", || table.is_closed());

        // While closing: further calls are refused at once, they neither
        // wait for the drain nor reach the backend, whatever they carry.
        for _ in 0..3 {
            assert_eq!(new.inject_raw(&[1]), Err(HostError::Closed));
            assert_eq!(new.subscribe_raw(&[2]), Err(HostError::Closed));
            assert_eq!(new.query_raw(1, &[3]), Err(HostError::Closed));
            assert_eq!(new.get_banks(9), Err(HostError::Closed));
            new.log(1, "while closing");
            // SAFETY: refused before the pair is looked at; `now_ns` takes
            // no buffer.
            unsafe {
                let raw = *table.as_ptr();
                assert_eq!(
                    raw.inject.unwrap()(raw.ctx, core::ptr::null(), 5),
                    MEV_CLOSED
                );
                assert!(now_ns(raw.ctx) > 0);
            }
            thread::sleep(Duration::from_millis(1));
        }
        // The old call is still inside, so close is still waiting, and
        // nothing but that call has reached the backend.
        assert!(!close_returned.load(Ordering::SeqCst));
        assert_eq!(table.in_flight(), 1);
        assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
        assert!(backend.injects.lock().unwrap().is_empty());
        assert!(backend.logs.lock().unwrap().is_empty());

        // The old call leaves: it completes normally, and only then does
        // close return.
        backend.release.store(true, Ordering::SeqCst);
        assert_eq!(in_flight.join().unwrap(), Ok(()));
        closer.join().unwrap();
        assert!(close_returned.load(Ordering::SeqCst));
        assert_eq!(table.in_flight(), 0);
        assert_eq!(*backend.injects.lock().unwrap(), [vec![0xAA; 3]]);

        // After close has returned the backend is never entered again,
        // not even by a call that would be held.
        // SAFETY: `now_ns` takes no buffer.
        let before = unsafe { now_ns(core::ptr::null_mut()) };
        assert_eq!(new.inject_raw(&[1]), Err(HostError::Closed));
        assert_eq!(new.subscribe_raw(&[2]), Err(HostError::Closed));
        assert_eq!(new.query_raw(2, &[3]), Err(HostError::Closed));
        new.log(1, "after close");
        thread::sleep(Duration::from_millis(2));
        assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.injects.lock().unwrap().len(), 1);
        assert!(backend.logs.lock().unwrap().is_empty());
        assert!(backend.queries.lock().unwrap().is_empty());
        assert_eq!(table.in_flight(), 0);
        // The clock is the real one and keeps advancing: at least the
        // 2 ms slept, bracketed by direct reads.
        let lower = monotonic_ns();
        // SAFETY: `now_ns` takes no buffer.
        let after = unsafe { now_ns(core::ptr::null_mut()) };
        let upper = monotonic_ns();
        assert!(after >= before + 2_000_000, "{before} {after}");
        assert!(lower <= after && after <= upper);
        assert!(new.now_ns() >= after);
        // Closing again is a no-op that returns at once.
        table.close();
    }

    #[test]
    fn calls_after_close_take_neither_the_counter_nor_the_drain_lock() {
        let table = table();
        table.close();
        assert_eq!(table.in_flight(), 0);
        // Hold the private drain lock, as a closer that is still waiting
        // would. A call that needed it could not return.
        let held = table.drain_lock.lock().unwrap();
        let (done, results) = std::sync::mpsc::channel();
        let caller = thread::spawn(move || {
            let host = host(table);
            let mut statuses = Vec::new();
            for _ in 0..1000 {
                statuses.push(host.inject_raw(&[1]));
                statuses.push(host.subscribe_raw(&[2]));
                statuses.push(host.query_raw(1, &[3]));
                host.log(1, "stray");
                // SAFETY: refused before the pair is looked at.
                let raw = unsafe {
                    let raw = *table.as_ptr();
                    raw.inject.unwrap()(raw.ctx, core::ptr::null(), 9)
                };
                assert_eq!(raw, MEV_CLOSED);
            }
            done.send(statuses).unwrap();
        });
        let statuses = results
            .recv_timeout(Duration::from_secs(30))
            .expect("a call after close waited for the drain lock");
        assert_eq!(statuses.len(), 3000);
        assert!(statuses.iter().all(|s| *s == Err(HostError::Closed)));
        // Still holding the lock: none of the 5000 calls joined the
        // counter or reached the backend.
        assert_eq!(table.in_flight(), 0);
        assert_eq!(table.backend().calls.load(Ordering::SeqCst), 0);
        drop(held);
        caller.join().unwrap();
        table.close();
    }

    #[test]
    fn close_waits_for_parallel_calls_of_every_kind() {
        // Not deterministic in its interleaving, deterministic in its
        // claim: whatever was accepted was recorded before close returned,
        // and nothing is recorded afterwards.
        for _ in 0..20 {
            let table = table();
            let stop = Arc::new(AtomicBool::new(false));
            let callers: Vec<_> = (0..4u8)
                .map(|id| {
                    let host = host(table);
                    let stop = Arc::clone(&stop);
                    thread::spawn(move || {
                        let mut accepted = 0u64;
                        while !stop.load(Ordering::SeqCst) {
                            let result = match id % 2 {
                                0 => host.inject_raw(&[id]),
                                _ => host.query_raw(1, &[id]),
                            };
                            match result {
                                Ok(()) => accepted += 1,
                                Err(HostError::Closed) => break,
                                Err(other) => panic!("{other:?}"),
                            }
                        }
                        accepted
                    })
                })
                .collect();
            wait_for("some calls", || {
                table.backend().calls.load(Ordering::SeqCst) > 50
            });
            table.close();
            let recorded = |backend: &Recorder| {
                backend.injects.lock().unwrap().len() + backend.queries.lock().unwrap().len()
            };
            let at_close = recorded(table.backend());
            let calls_at_close = table.backend().calls.load(Ordering::SeqCst);
            stop.store(true, Ordering::SeqCst);
            let accepted: u64 = callers.into_iter().map(|c| c.join().unwrap()).sum();
            // Not right after `close`: a call that comes late announces
            // itself before it sees that the table is closed and withdraws.
            assert_eq!(table.in_flight(), 0);
            assert_eq!(accepted as usize, at_close);
            assert_eq!(recorded(table.backend()), at_close);
            assert_eq!(table.backend().calls.load(Ordering::SeqCst), calls_at_close);
        }
    }

    #[test]
    fn a_closed_handle_stops_calling_the_host() {
        let table = table();
        let host = host(table);
        let clone = host.clone();
        let weak = host.downgrade();
        assert_eq!(host.inject_raw(&[1]), Ok(()));
        let calls = table.backend().calls.load(Ordering::SeqCst);

        // The handle's own gate, with the host still open.
        host.close();
        assert!(clone.is_closed() && !table.is_closed());
        assert_eq!(clone.inject_raw(&[1]), Err(HostError::Closed));
        assert_eq!(
            clone.inject(&InjectRequest::ZERO, &[&[1]]),
            Err(HostError::Closed)
        );
        assert_eq!(clone.subscribe_raw(&[1]), Err(HostError::Closed));
        assert_eq!(
            clone.subscribe(&SubscribeHeader::ZERO, &[], &[]),
            Err(HostError::Closed)
        );
        assert_eq!(clone.query_raw(1, &[1]), Err(HostError::Closed));
        assert_eq!(clone.get_accounts(1, None, &[]), Err(HostError::Closed));
        assert_eq!(clone.get_banks(1), Err(HostError::Closed));
        clone.log(1, "dropped");
        let a = clone.now_ns();
        let b = monotonic_ns();
        let c = weak.upgrade().unwrap().now_ns();
        assert!(0 < a && a <= b && b <= c);
        assert_eq!(table.backend().calls.load(Ordering::SeqCst), calls);
        assert_eq!(clone.generation(), 77);

        drop((host, clone));
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn a_table_with_a_missing_callback_or_a_bad_address_is_refused() {
        // SAFETY: the table is leaked; reading it is always valid.
        let good = unsafe { *table().as_ptr() };
        // SAFETY: each table is a live local value; NULL and a misaligned
        // address are rejected before any read.
        unsafe {
            assert!(Host::from_raw(&raw const good).is_some());
            assert!(Host::from_raw(core::ptr::null()).is_none());
            let misaligned = (&raw const good)
                .cast::<u8>()
                .wrapping_add(1)
                .cast::<MevHost>();
            assert!(Host::from_raw(misaligned).is_none());
            for missing in 0..5 {
                let mut bad = good;
                match missing {
                    0 => bad.inject = None,
                    1 => bad.subscribe = None,
                    2 => bad.query = None,
                    3 => bad.log = None,
                    _ => bad.now_ns = None,
                }
                assert!(
                    Host::from_raw(&raw const bad).is_none(),
                    "callback {missing}"
                );
            }
            // A NULL ctx is the host's business.
            let mut no_ctx = good;
            no_ctx.ctx = core::ptr::null_mut();
            assert!(Host::from_raw(&raw const no_ctx).is_some());
        }
    }

    /// A table of a later minor of the same runner major: the fields this
    /// crate knows, then fields it does not.
    #[repr(C)]
    struct LongerTable {
        known: MevHost,
        appended: [u64; 3],
    }

    #[test]
    fn a_table_is_checked_by_its_version_and_size_before_it_is_copied() {
        // SAFETY: the table is leaked; reading it is always valid.
        let good = unsafe { *table().as_ptr() };
        let v = mev_version;
        let with = |abi_version: u32, size: u32| MevHost {
            abi_version,
            size,
            ..good
        };
        // SAFETY: every table below is a live local `MevHost`, and every
        // table that passes the checks claims at least 104 bytes; a longer
        // table is the real `LongerTable` further down.
        unsafe {
            for (abi_version, size, accepted) in [
                (MEV_ABI_VERSION, 120, true),
                // ABI 1.1 table (112 bytes): accepted with gate_decision = None.
                (v(1, 1), 112, true),
                (MEV_ABI_VERSION, 112, true),
                // ABI 1.0 table (104 bytes): accepted with capabilities = 0, gate_decision = None.
                (v(1, 0), 104, true),
                (MEV_ABI_VERSION, 104, true),
                // A later minor of the runner.
                (v(1, 3), 120, true),
                // Another major, or the value of the header before 1.0.
                (v(2, 0), 120, false),
                (v(0, 1), 120, false),
                (1, 120, false),
                (0, 120, false),
                // Shorter than ABI 1.0's 104-byte table.
                (MEV_ABI_VERSION, 103, false),
                (MEV_ABI_VERSION, 88, false),
                (MEV_ABI_VERSION, 8, false),
                (MEV_ABI_VERSION, 0, false),
            ] {
                let table = with(abi_version, size);
                assert_eq!(
                    Host::from_raw(&raw const table).is_some(),
                    accepted,
                    "{} size {size}",
                    DottedVersion(abi_version)
                );
            }

            // ABI 1.1 `Host::from_raw` on a strict 104-byte ABI 1.0 allocation
            // reads only 104 bytes and reports capabilities = 0 / inject_enabled = false.
            #[repr(C)]
            #[derive(Clone, Copy)]
            struct MevHostV1_0 {
                abi_version: u32,
                size: u32,
                feed_version: u32,
                shred_version: u32,
                ctx: *mut c_void,
                inject: Option<InjectFn>,
                subscribe: Option<SubscribeFn>,
                query: Option<QueryFn>,
                log: Option<LogFn>,
                now_ns: Option<NowNsFn>,
                generation: u64,
                identity: [u8; 32],
            }
            assert_eq!(size_of::<MevHostV1_0>(), 104);
            let v1_0_only = Box::new(MevHostV1_0 {
                abi_version: v(1, 0),
                size: 104,
                feed_version: good.feed_version,
                shred_version: good.shred_version,
                ctx: good.ctx,
                inject: good.inject,
                subscribe: good.subscribe,
                query: good.query,
                log: good.log,
                now_ns: good.now_ns,
                generation: good.generation,
                identity: good.identity,
            });
            let host_on_1_0 = Host::from_raw((&raw const *v1_0_only).cast::<MevHost>()).unwrap();
            assert_eq!(host_on_1_0.runner_abi_version(), v(1, 0));
            assert_eq!(host_on_1_0.capabilities(), 0);
            assert!(!host_on_1_0.inject_enabled());
            assert!(!host_on_1_0.gate_enabled());
            assert_eq!(
                host_on_1_0.gate_decision(1, [0x11; 64], GateDecisionKind::DoneNoArb),
                Err(HostError::Unavailable)
            );
            assert_eq!(host_on_1_0.generation(), 77);

            // ABI 1.2 `Host::from_raw` on a strict 112-byte ABI 1.1 allocation
            // reads only 112 bytes: capabilities is preserved and gate_decision is None.
            #[repr(C)]
            #[derive(Clone, Copy)]
            struct MevHostV1_1 {
                v1_0: MevHostV1_0,
                capabilities: u64,
            }
            assert_eq!(size_of::<MevHostV1_1>(), 112);
            let v1_1_only = Box::new(MevHostV1_1 {
                v1_0: *v1_0_only,
                capabilities: MEV_HOST_CAP_INJECT,
            });
            let mut v1_1_hdr = *v1_1_only;
            v1_1_hdr.v1_0.abi_version = v(1, 1);
            v1_1_hdr.v1_0.size = 112;
            let v1_1_boxed = Box::new(v1_1_hdr);
            let host_on_1_1 = Host::from_raw((&raw const *v1_1_boxed).cast::<MevHost>()).unwrap();
            assert_eq!(host_on_1_1.runner_abi_version(), v(1, 1));
            assert_eq!(host_on_1_1.capabilities(), MEV_HOST_CAP_INJECT);
            assert!(host_on_1_1.inject_enabled());
            assert!(!host_on_1_1.gate_enabled());
            assert_eq!(
                host_on_1_1.gate_decision(1, [0x22; 64], GateDecisionKind::DoneNoArb),
                Err(HostError::Unavailable)
            );

            // Even if trailing memory has non-zero bits, `size < 112` yields capabilities = 0.
            let mut short_with_dirty_caps = good;
            short_with_dirty_caps.size = 104;
            short_with_dirty_caps.capabilities = MEV_HOST_CAP_INJECT | MEV_HOST_CAP_GATE;
            let host_short = Host::from_raw(&raw const short_with_dirty_caps).unwrap();
            assert_eq!(host_short.capabilities(), 0);
            assert!(!host_short.inject_enabled());
            assert!(!host_short.gate_enabled());

            // ABI 1.2 table (`size >= 120`) with `MEV_HOST_CAP_INJECT | MEV_HOST_CAP_GATE`
            // reports both inject_enabled = true and gate_enabled = true.
            let table_caps = HostTable::leak_with_capabilities(
                Recorder::default(),
                88,
                [0xA5; 32],
                FEED_VERSION,
                0xCAFE,
                MEV_HOST_CAP_INJECT | MEV_HOST_CAP_GATE,
            );
            let host_caps = Host::from_raw(table_caps.as_ptr()).unwrap();
            assert_eq!(
                host_caps.capabilities(),
                MEV_HOST_CAP_INJECT | MEV_HOST_CAP_GATE
            );
            assert!(host_caps.inject_enabled());
            assert!(host_caps.gate_enabled());
            assert_eq!(host_caps.shred_version(), Some(0xCAFE));
            // Default HostBackend returns Unavailable; closing turns it into Closed.
            assert_eq!(
                host_caps.gate_decision(42, [0xAB; 64], GateDecisionKind::PendingBuild),
                Err(HostError::Unavailable)
            );
            table_caps.close();
            assert_eq!(
                host_caps.gate_decision(42, [0xAB; 64], GateDecisionKind::DoneNoArb),
                Err(HostError::Closed)
            );

            // A runner of ABI 1.3 that filled 144 bytes: accepted, its own
            // version and the feed reported, nothing beyond 120 bytes used.
            let longer = LongerTable {
                known: MevHost {
                    abi_version: v(1, 3),
                    size: size_of::<LongerTable>() as u32,
                    feed_version: v(1, 2),
                    capabilities: MEV_HOST_CAP_INJECT | MEV_HOST_CAP_GATE,
                    ..good
                },
                appended: [u64::MAX; 3],
            };
            assert_eq!(size_of::<LongerTable>(), 144);
            let host = Host::from_raw((&raw const longer).cast::<MevHost>()).unwrap();
            assert_eq!(host.runner_abi_version(), v(1, 3));
            assert_eq!(host.feed_version(), v(1, 2));
            assert_eq!(host.capabilities(), MEV_HOST_CAP_INJECT | MEV_HOST_CAP_GATE);
            assert!(host.inject_enabled());
            assert!(host.gate_enabled());
            assert_eq!(host.generation(), 77);
            assert_eq!(host.inject_raw(&[1]), Ok(()));
            assert_eq!(longer.appended, [u64::MAX; 3]);
        }
    }

    #[test]
    fn handles_are_send_and_sync() {
        fn check<T: Send + Sync + 'static>() {}
        check::<Host>();
        check::<WeakHost>();
        check::<&'static HostTable<Recorder>>();
    }
}
